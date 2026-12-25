"""Cross-platform direct Google Play and App Store Connect delivery engine (#79).

Implements the shared 5-phase Store delivery contract on macOS, Windows and Linux:

    preflight -> prepare -> confirm -> execute -> reconcile

Design & security invariants (OD-02e, OD-22, #79, #82):
* Pure Python standard-library HTTPS only (no Ruby/Fastlane dependency required
  for direct REST delivery).
* Credentials are injected in-memory only via a callable token provider or
  ``AscTransport``; never read from arbitrary paths, never passed in argv or
  environment variables, and never emitted in errors, receipts, or reprs.
* Fixed HTTPS origin allowlist with redirect refusal (3xx fails closed):
  - Google Play: ``https://androidpublisher.googleapis.com`` only.
  - App Store Connect: ``https://api.appstoreconnect.apple.com`` only.
* Capability gate (#82): ``store_uploads_enabled=True`` is mandatory before any
  live mutating operation.
* Non-production safe defaults and hard production guardrails:
  - Google Play defaults to ``track="internal"``; ``track="production"`` is
    restricted to ``release_status="draft"`` only (auto-rollout refused);
    ``edits.commit`` enforces ``changesInReviewBehavior="ERROR_IF_IN_REVIEW"``
    (``CANCEL_IN_REVIEW_AND_SUBMIT`` is refused).
  - App Store Connect enforces ``releaseType="MANUAL"`` only (``AFTER_APPROVAL``
    and ``SCHEDULED`` are refused).
  - App Store Connect Build Uploads API 4.1 (``.ipa`` upload) is explicitly
    tagged ``unverified_until_live_64`` per OD-22 §7 and requires explicit
    opt-in until live-account verification in #64 completes.
* Single-use confirmation tokens bind the exact artifact SHA-256, target, and
  release mode; replaying or mutating a confirmed plan fails closed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import quote, urlencode, urlsplit
import zipfile

from ._desktop_github_engine import _decode_json, _JsonError

PLAY_ORIGIN = "https://androidpublisher.googleapis.com"
PLAY_HOST = "androidpublisher.googleapis.com"
PLAY_API_BASE = PLAY_ORIGIN + "/androidpublisher/v3"
PLAY_UPLOAD_BASE = PLAY_ORIGIN + "/upload/androidpublisher/v3"

ASC_ORIGIN = "https://api.appstoreconnect.apple.com"
ASC_HOST = "api.appstoreconnect.apple.com"
ASC_API_BASE = ASC_ORIGIN + "/v1"

DEFAULT_PLAY_TRACK = "internal"
PLAY_ALLOWED_STATUSES = frozenset({"draft", "completed", "inProgress", "halted"})
PLAY_PRODUCTION_ALLOWED_STATUSES = frozenset({"draft"})
PLAY_FORBIDDEN_REVIEW_BEHAVIORS = frozenset({"CANCEL_IN_REVIEW_AND_SUBMIT"})
PLAY_REQUIRED_REVIEW_BEHAVIOR = "ERROR_IF_IN_REVIEW"

ASC_ALLOWED_RELEASE_TYPES = frozenset({"MANUAL"})
ASC_OPERATIONS = frozenset({
    "testflight-beta-notes",
    "testflight-group-assign",
    "app-store-version-manual-draft",
    "ipa-build-upload",
})
ASC_BUILD_UPLOAD_VERIFICATION_STATUS = "unverified_until_live_64"

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety bound
MAX_MAPPING_BYTES = 256 * 1024 * 1024
DEFAULT_TIMEOUT = 60

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$", re.ASCII)
_TRACK_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$", re.ASCII)
_EDIT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$", re.ASCII)
_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$", re.ASCII)
_ASC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$", re.ASCII)
_VERSION_STRING_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,3}$", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_SAFE_REASON_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$", re.ASCII)


class DirectDeliveryError(ValueError):
    """Fixed sanitized delivery error. Never embeds tokens, keys, or raw HTML."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        provider: str | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.provider = provider
        self.reason = reason if (isinstance(reason, str) and _SAFE_REASON_RE.fullmatch(reason)) else None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.provider is not None:
            out["provider"] = self.provider
        if self.status is not None:
            out["status"] = self.status
        if self.reason is not None:
            out["reason"] = self.reason
        return out


def _need(condition: bool, code: str, message: str, *, provider: str | None = None) -> None:
    if not condition:
        raise DirectDeliveryError(code, message, provider=provider)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _safe_json_loads(raw: bytes, *, provider: str) -> Any:
    if not raw:
        return None
    try:
        return _decode_json(raw, limit=MAX_RESPONSE_BYTES, nodes=200_000, depth=64)
    except _JsonError:
        raise DirectDeliveryError("invalid-response", "Store response was not valid bounded JSON", provider=provider) from None


@dataclass(frozen=True, slots=True, repr=False)
class WireResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class WireTransport(Protocol):
    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        timeout: int | None = None,
    ) -> WireResponse: ...


class HardenedStoreHttpTransport:
    """Zero-dependency HTTPS transport pinned to fixed Store origins; redirects refused."""

    def __init__(self, allowed_hosts: frozenset[str], *, timeout: int = DEFAULT_TIMEOUT) -> None:
        _need(bool(allowed_hosts), "invalid-transport", "Allowed host set must be non-empty")
        _need(type(timeout) is int and 1 <= timeout <= 300, "invalid-timeout", "Timeout must be 1..300 seconds")
        self._allowed_hosts = allowed_hosts
        self._timeout = timeout

    def validate_url(self, url: str) -> tuple[str, str]:
        _need(type(url) is str and bool(url) and all(0x21 <= ord(c) != 0x7F for c in url),
              "invalid-url", "Store request URL contains forbidden characters")
        parts = urlsplit(url)
        _need(
            parts.scheme == "https"
            and parts.hostname in self._allowed_hosts
            and parts.port in (None, 443)
            and parts.username is None
            and parts.password is None
            and not parts.fragment
            and parts.path.startswith("/"),
            "forbidden-origin",
            "Store request URL escaped the fixed HTTPS origin allowlist",
        )
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        return parts.hostname, target

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        timeout: int | None = None,
    ) -> WireResponse:
        _need(method in ("GET", "POST", "PUT", "PATCH", "DELETE"), "invalid-method", "HTTP method refused")
        _need(type(body) is bytes, "invalid-body", "Request body must be bytes")
        host, target = self.validate_url(url)
        bound = self._timeout if timeout is None else min(self._timeout, timeout)
        _need(type(bound) is int and 1 <= bound <= 300, "invalid-timeout", "Timeout out of bounds")

        context = ssl.create_default_context()
        _need(bool(context.get_ca_certs()), "tls-trust-unavailable", "TLS trust store is empty")

        conn = http.client.HTTPSConnection(host, 443, timeout=bound, context=context)
        try:
            conn.request(method, target, body=body, headers=dict(headers))
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        except (OSError, http.client.HTTPException):
            raise DirectDeliveryError("network-error", "HTTPS request to Store origin failed") from None
        finally:
            conn.close()

        if len(raw) > MAX_RESPONSE_BYTES:
            raise DirectDeliveryError("response-too-large", "Store response exceeded maximum bound", status=resp.status)
        if 300 <= resp.status < 400:
            raise DirectDeliveryError(
                "redirect-refused",
                "Store HTTP redirects are refused to protect credentials",
                status=resp.status,
            )
        return WireResponse(status=resp.status, headers=resp_headers, body=raw)


def _decode_store_response(resp: WireResponse, *, provider: str) -> Any:
    if not isinstance(resp, WireResponse):
        raise DirectDeliveryError("invalid-response", "Unexpected transport response type", provider=provider)
    if 300 <= resp.status < 400:
        raise DirectDeliveryError(
            "redirect-refused",
            "Store HTTP redirects are refused to protect credentials",
            status=resp.status,
            provider=provider,
        )
    if len(resp.body) > MAX_RESPONSE_BYTES:
        raise DirectDeliveryError(
            "response-too-large",
            "Store response exceeded maximum bound",
            status=resp.status,
            provider=provider,
        )
    if resp.status < 200 or resp.status >= 300:
        reason = None
        try:
            parsed = _safe_json_loads(resp.body, provider=provider)
            if isinstance(parsed, dict):
                err = parsed.get("error")
                if isinstance(err, dict):
                    errs = err.get("errors")
                    if isinstance(errs, list) and errs and isinstance(errs[0], dict):
                        cand = errs[0].get("reason")
                        if isinstance(cand, str) and _SAFE_REASON_RE.fullmatch(cand):
                            reason = cand
                elif isinstance(parsed.get("errors"), list) and parsed["errors"]:
                    first = parsed["errors"][0]
                    if isinstance(first, dict):
                        cand = first.get("code")
                        if isinstance(cand, str) and _SAFE_REASON_RE.fullmatch(cand):
                            reason = cand
        except DirectDeliveryError:
            pass
        kind = {401: "unauthorized", 403: "forbidden", 404: "not-found", 409: "conflict", 429: "rate-limited"}.get(
            resp.status, "server-error" if resp.status >= 500 else "http-error"
        )
        raise DirectDeliveryError(
            kind,
            f"Store API returned HTTP {resp.status}",
            status=resp.status,
            provider=provider,
            reason=reason,
        )
    return _safe_json_loads(resp.body, provider=provider)


@dataclass(frozen=True, slots=True)
class CapabilityContext:
    """In-process snapshot of #82 user capability gates (never renderer-forged)."""

    store_uploads_enabled: bool = False
    platform_os: str = "unknown"


@dataclass(frozen=True, slots=True)
class PreflightReport:
    provider: str
    ready: bool
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]
    verification_status: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ready": self.ready,
            "blockers": list(self.blockers),
            "warnings": list(self.warnings),
            "verificationStatus": self.verification_status,
        }


@dataclass(slots=True)
class PreparedDelivery:
    """Single-use prepared delivery plan bound by SHA-256 confirmation digest."""

    provider: str
    operation: str
    app_identifier: str
    target: str
    release_mode: str
    artifact_sha256: str | None
    artifact_bytes: int
    confirmation_digest: str
    requires_production_confirm: bool
    verification_status: str
    payload: dict[str, Any] = field(repr=False)
    _confirmed: bool = field(default=False, repr=False)
    _consumed: bool = field(default=False, repr=False)

    def summary(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "operation": self.operation,
            "appIdentifier": self.app_identifier,
            "target": self.target,
            "releaseMode": self.release_mode,
            "artifactSha256": self.artifact_sha256,
            "artifactBytes": self.artifact_bytes,
            "confirmationDigest": self.confirmation_digest,
            "requiresProductionConfirm": self.requires_production_confirm,
            "verificationStatus": self.verification_status,
            "confirmed": self._confirmed,
            "consumed": self._consumed,
        }


@dataclass(frozen=True, slots=True)
class DeliveryReceipt:
    provider: str
    operation: str
    app_identifier: str
    target: str
    release_mode: str
    confirmation_digest: str
    verification_status: str
    outcome: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "operation": self.operation,
            "appIdentifier": self.app_identifier,
            "target": self.target,
            "releaseMode": self.release_mode,
            "confirmationDigest": self.confirmation_digest,
            "verificationStatus": self.verification_status,
            "outcome": dict(self.outcome),
        }


@dataclass(frozen=True, slots=True)
class ReconcileReport:
    provider: str
    app_identifier: str
    target: str
    matched: bool
    observed: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "appIdentifier": self.app_identifier,
            "target": self.target,
            "matched": self.matched,
            "observed": dict(self.observed),
        }


def confirm_delivery(
    plan: PreparedDelivery,
    *,
    expected_digest: str,
    explicit_confirm: bool,
    production_confirm: bool = False,
    production_target_echo: str | None = None,
) -> PreparedDelivery:
    """Explicitly confirm a prepared delivery plan before execution."""
    _need(isinstance(plan, PreparedDelivery), "invalid-plan", "Expected an authentic PreparedDelivery")
    _need(not plan._consumed, "plan-consumed", "Prepared delivery plan has already been executed", provider=plan.provider)
    _need(explicit_confirm is True, "confirmation-required", "Explicit user confirmation is required before live Store mutation", provider=plan.provider)
    _need(
        type(expected_digest) is str and expected_digest == plan.confirmation_digest,
        "confirmation-digest-mismatch",
        "Confirmation digest did not match the prepared delivery plan",
        provider=plan.provider,
    )
    if plan.requires_production_confirm:
        _need(
            production_confirm is True and production_target_echo == plan.target,
            "production-confirmation-required",
            "Production-target operations require explicit production confirmation and exact target echo",
            provider=plan.provider,
        )
    plan._confirmed = True
    return plan


class ReplayFence:
    """Durable 0600 file-backed single-use confirmation digest store."""

    MAX_DIGESTS = 2048

    def __init__(self, path: Path) -> None:
        self._path = path

    def claim(self, digest: str, *, provider: str) -> None:
        _need(type(digest) is str and len(digest) == 64, "invalid-digest", "Invalid confirmation digest", provider=provider)
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        if self._path.is_symlink():
            raise DirectDeliveryError("unsafe-replay-store", "Replay fence path must not be a symlink", provider=provider)
        digests: list[str] = []
        if self._path.exists():
            try:
                raw = self._path.read_bytes()
                parsed = _safe_json_loads(raw, provider=provider)
                if isinstance(parsed, dict) and isinstance(parsed.get("consumed"), list):
                    digests = [d for d in parsed["consumed"] if isinstance(d, str) and len(d) == 64]
            except (OSError, DirectDeliveryError):
                raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence is unreadable or corrupt", provider=provider) from None
        if digest in digests:
            raise DirectDeliveryError("plan-consumed", "Prepared delivery confirmation digest was already executed", provider=provider)
        digests.append(digest)
        if len(digests) > self.MAX_DIGESTS:
            digests = digests[-self.MAX_DIGESTS:]
        payload = _canonical_json({"schemaVersion": 1, "consumed": digests})
        fd, tmp_name = tempfile.mkstemp(prefix=".mrk-replay-", dir=str(parent))
        try:
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._path)
        except OSError:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise DirectDeliveryError("replay-store-error", "Failed to persist direct delivery replay fence", provider=provider) from None


def _validate_zip_artifact(data: bytes, *, ext: str, provider: str) -> tuple[str, int]:
    _need(type(data) is bytes and 4 <= len(data) <= MAX_ARTIFACT_BYTES,
          "invalid-artifact-bounds", f"{ext} artifact bytes out of bounds", provider=provider)
    _need(data[:4] == b"PK\x03\x04", "invalid-artifact-magic", f"{ext} artifact must be a valid ZIP archive", provider=provider)
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, RuntimeError, ValueError, OSError):
        raise DirectDeliveryError("invalid-artifact-archive", f"{ext} artifact is not a valid ZIP archive", provider=provider) from None
    if ext == "aab":
        _need(
            "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names,
            "invalid-aab-structure",
            "AAB archive is missing BundleConfig.pb / base/manifest/AndroidManifest.xml",
            provider=provider,
        )
    elif ext == "apk":
        _need(
            "AndroidManifest.xml" in names,
            "invalid-apk-structure",
            "APK archive is missing AndroidManifest.xml",
            provider=provider,
        )
    elif ext == "ipa":
        _need(
            any(re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n) for n in names),
            "invalid-ipa-structure",
            "IPA archive is missing Payload/<App>.app/Info.plist",
            provider=provider,
        )
    return _sha256(data), len(data)


def _validate_release_notes(notes: Mapping[str, str] | None, *, provider: str) -> list[dict[str, str]]:
    if notes is None:
        return []
    _need(isinstance(notes, Mapping) and len(notes) <= 64, "invalid-release-notes", "Release notes must be a bounded mapping", provider=provider)
    rows: list[dict[str, str]] = []
    for lang, text in sorted(notes.items()):
        _need(type(lang) is str and _LOCALE_RE.fullmatch(lang) is not None, "invalid-locale", "Invalid release-notes locale", provider=provider)
        _need(type(text) is str and 1 <= len(text) <= 500, "invalid-release-notes", "Release notes text must be 1..500 chars", provider=provider)
        rows.append({"language": lang, "text": text})
    return rows


class PlayDirectDelivery:
    """Direct Google Play Developer API v3 delivery client (cross-platform)."""

    PROVIDER = "google-play"

    def __init__(
        self,
        *,
        token_provider: Callable[[], str],
        transport: WireTransport | None = None,
        replay_store: Path | None = None,
    ) -> None:
        _need(callable(token_provider), "invalid-token-provider", "Google Play token provider must be callable", provider=self.PROVIDER)
        self._token_provider = token_provider
        self._transport: WireTransport = transport if transport is not None else HardenedStoreHttpTransport(frozenset({PLAY_HOST}))
        self._url_validator = HardenedStoreHttpTransport(frozenset({PLAY_HOST}))
        self._replay_fence = ReplayFence(replay_store) if replay_store is not None else None

    def _auth_headers(self, *, content_type: str = "application/json") -> dict[str, str]:
        token = self._token_provider()
        _need(
            type(token) is str and 1 <= len(token) <= 8192 and "\r" not in token and "\n" not in token and "\x00" not in token,
            "invalid-access-token",
            "Vault token provider returned an invalid access token",
            provider=self.PROVIDER,
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": content_type,
            "Accept": "application/json",
        }

    def _request(self, method: str, url: str, *, body: bytes = b"", content_type: str = "application/json") -> Any:
        self._url_validator.validate_url(url)
        resp = self._transport.send(method, url, self._auth_headers(content_type=content_type), body)
        return _decode_store_response(resp, provider=self.PROVIDER)

    def preflight(
        self,
        *,
        capability: CapabilityContext,
        package_name: str,
        track: str = DEFAULT_PLAY_TRACK,
        release_status: str = "draft",
        changes_in_review_behavior: str = PLAY_REQUIRED_REVIEW_BEHAVIOR,
    ) -> PreflightReport:
        blockers: list[str] = []
        warnings: list[str] = []
        if not capability.store_uploads_enabled:
            blockers.append("capability-disabled:storeUploads")
        if type(package_name) is not str or _PACKAGE_RE.fullmatch(package_name) is None:
            blockers.append("invalid-package-name")
        if type(track) is not str or _TRACK_RE.fullmatch(track) is None:
            blockers.append("invalid-track")
        if release_status not in PLAY_ALLOWED_STATUSES:
            blockers.append("invalid-release-status")
        if track == "production" and release_status not in PLAY_PRODUCTION_ALLOWED_STATUSES:
            blockers.append("production-requires-draft-only")
        if changes_in_review_behavior != PLAY_REQUIRED_REVIEW_BEHAVIOR:
            blockers.append("forbidden-changes-in-review-behavior")
        if track == "production":
            warnings.append("production-track-draft-only:requires-separate-production-confirmation")
        return PreflightReport(
            provider=self.PROVIDER,
            ready=len(blockers) == 0,
            blockers=tuple(blockers),
            warnings=tuple(warnings),
            verification_status="cross-platform-rest-ready-awaiting-live-64",
        )

    def prepare(
        self,
        *,
        capability: CapabilityContext,
        package_name: str,
        artifact_bytes: bytes,
        artifact_kind: str = "aab",
        track: str = DEFAULT_PLAY_TRACK,
        release_status: str = "draft",
        release_name: str | None = None,
        release_notes: Mapping[str, str] | None = None,
        mapping_bytes: bytes | None = None,
        deobfuscation_type: str = "proguard",
        changes_in_review_behavior: str = PLAY_REQUIRED_REVIEW_BEHAVIOR,
        changes_not_sent_for_review: bool = False,
    ) -> PreparedDelivery:
        _need(deobfuscation_type in ("proguard", "nativeCode"), "invalid-deobfuscation-type", "deobfuscation_type must be proguard or nativeCode", provider=self.PROVIDER)
        _need(capability.store_uploads_enabled, "capability-disabled", "storeUploads capability is disabled", provider=self.PROVIDER)
        _need(type(package_name) is str and _PACKAGE_RE.fullmatch(package_name) is not None,
              "invalid-package-name", "Invalid Android package name", provider=self.PROVIDER)
        _need(artifact_kind in ("aab", "apk"), "invalid-artifact-kind", "Artifact kind must be 'aab' or 'apk'", provider=self.PROVIDER)
        _need(type(track) is str and _TRACK_RE.fullmatch(track) is not None, "invalid-track", "Invalid Google Play track", provider=self.PROVIDER)
        _need(release_status in PLAY_ALLOWED_STATUSES, "invalid-release-status", "Invalid Google Play release status", provider=self.PROVIDER)
        if track == "production":
            _need(
                release_status in PLAY_PRODUCTION_ALLOWED_STATUSES,
                "production-requires-draft-only",
                "Production track uploads are restricted to status='draft' only; live rollout is refused",
                provider=self.PROVIDER,
            )
        _need(
            changes_in_review_behavior == PLAY_REQUIRED_REVIEW_BEHAVIOR
            and changes_in_review_behavior not in PLAY_FORBIDDEN_REVIEW_BEHAVIORS,
            "forbidden-changes-in-review-behavior",
            "edits.commit must enforce ERROR_IF_IN_REVIEW; CANCEL_IN_REVIEW_AND_SUBMIT is refused",
            provider=self.PROVIDER,
        )
        _need(type(changes_not_sent_for_review) is bool, "invalid-flag", "changes_not_sent_for_review must be bool", provider=self.PROVIDER)

        artifact_sha, artifact_len = _validate_zip_artifact(artifact_bytes, ext=artifact_kind, provider=self.PROVIDER)
        mapping_sha = None
        if mapping_bytes is not None:
            _need(type(mapping_bytes) is bytes and 1 <= len(mapping_bytes) <= MAX_MAPPING_BYTES,
                  "invalid-mapping-bytes", "Mapping file bytes out of bounds", provider=self.PROVIDER)
            mapping_sha = _sha256(mapping_bytes)

        notes_rows = _validate_release_notes(release_notes, provider=self.PROVIDER)
        if release_name is not None:
            _need(type(release_name) is str and 1 <= len(release_name) <= 100,
                  "invalid-release-name", "Release name must be 1..100 chars", provider=self.PROVIDER)

        digest_input = {
            "provider": self.PROVIDER,
            "operation": f"play-{artifact_kind}-upload",
            "packageName": package_name,
            "track": track,
            "releaseStatus": release_status,
            "releaseName": release_name,
            "releaseNotes": notes_rows,
            "artifactSha256": artifact_sha,
            "artifactBytes": artifact_len,
            "mappingSha256": mapping_sha,
            "deobfuscationType": deobfuscation_type,
            "changesInReviewBehavior": changes_in_review_behavior,
            "changesNotSentForReview": changes_not_sent_for_review,
        }
        conf_digest = _sha256(b"mrk-direct-store-delivery/v1\0" + _canonical_json(digest_input))
        return PreparedDelivery(
            provider=self.PROVIDER,
            operation=f"play-{artifact_kind}-upload",
            app_identifier=package_name,
            target=track,
            release_mode=release_status,
            artifact_sha256=artifact_sha,
            artifact_bytes=artifact_len,
            confirmation_digest=conf_digest,
            requires_production_confirm=(track == "production"),
            verification_status="cross-platform-rest-ready-awaiting-live-64",
            payload={
                "packageName": package_name,
                "artifactKind": artifact_kind,
                "artifactBytes": artifact_bytes,
                "mappingBytes": mapping_bytes,
                "deobfuscationType": deobfuscation_type,
                "track": track,
                "releaseStatus": release_status,
                "releaseName": release_name,
                "releaseNotes": notes_rows,
                "changesInReviewBehavior": changes_in_review_behavior,
                "changesNotSentForReview": changes_not_sent_for_review,
            },
        )

    def execute(self, plan: PreparedDelivery) -> DeliveryReceipt:
        _need(isinstance(plan, PreparedDelivery) and plan.provider == self.PROVIDER,
              "invalid-plan", "Expected a Google Play PreparedDelivery", provider=self.PROVIDER)
        _need(plan._confirmed, "confirmation-required", "Prepared delivery must be confirmed before execute", provider=self.PROVIDER)
        _need(not plan._consumed, "plan-consumed", "Prepared delivery plan was already executed", provider=self.PROVIDER)
        if self._replay_fence is not None:
            self._replay_fence.claim(plan.confirmation_digest, provider=self.PROVIDER)
        plan._consumed = True

        p = plan.payload
        pkg = quote(p["packageName"], safe="")
        track_quoted = quote(p["track"], safe="")
        edit_id: str | None = None
        commit_dispatched = False
        try:
            edit_obj = self._request("POST", f"{PLAY_API_BASE}/applications/{pkg}/edits", body=b"{}")
            _need(
                isinstance(edit_obj, dict) and type(edit_obj.get("id")) is str and _EDIT_ID_RE.fullmatch(edit_obj["id"]) is not None,
                "invalid-edit-id",
                "Google Play edits.insert did not return a valid edit id",
                provider=self.PROVIDER,
            )
            edit_id = edit_obj["id"]
            edit_q = quote(edit_id, safe="")

            upload_resource = "bundles" if p["artifactKind"] == "aab" else "apks"
            upload_url = f"{PLAY_UPLOAD_BASE}/applications/{pkg}/edits/{edit_q}/{upload_resource}?uploadType=media"
            uploaded = self._request("POST", upload_url, body=p["artifactBytes"], content_type="application/octet-stream")
            _need(
                isinstance(uploaded, dict) and type(uploaded.get("versionCode")) is int and uploaded["versionCode"] > 0,
                "invalid-upload-response",
                "Google Play artifact upload did not return a valid versionCode",
                provider=self.PROVIDER,
            )
            uploaded_sha = uploaded.get("sha256")
            if isinstance(uploaded_sha, str) and uploaded_sha.strip():
                _need(
                    uploaded_sha.strip().lower() == str(plan.artifact_sha256 or "").lower(),
                    "artifact-digest-mismatch",
                    "Google Play uploaded artifact SHA-256 did not match local artifact",
                    provider=self.PROVIDER,
                )
            version_code = uploaded["versionCode"]

            mapping_uploaded = False
            if p["mappingBytes"] is not None:
                deob_type = p.get("deobfuscationType") or "proguard"
                map_url = (
                    f"{PLAY_UPLOAD_BASE}/applications/{pkg}/edits/{edit_q}"
                    f"/apks/{version_code}/deobfuscationFiles/{quote(deob_type, safe='')}?uploadType=media"
                )
                self._request("POST", map_url, body=p["mappingBytes"], content_type="application/octet-stream")
                mapping_uploaded = True

            # Preserve existing active/live releases on the target track before updating.
            existing_releases: list[dict[str, Any]] = []
            try:
                existing_track = self._request(
                    "GET",
                    f"{PLAY_API_BASE}/applications/{pkg}/edits/{edit_q}/tracks/{track_quoted}",
                )
            except DirectDeliveryError as exc:
                if exc.status != 404:
                    raise
                existing_track = {}
            raw_existing = existing_track.get("releases", []) if isinstance(existing_track, dict) else []
            _need(isinstance(raw_existing, list), "invalid-track-response", "Google Play track response releases must be a list", provider=self.PROVIDER)
            for rel in raw_existing:
                if not isinstance(rel, dict):
                    continue
                codes = [str(c) for c in rel.get("versionCodes", [])]
                _need(
                    str(version_code) not in codes,
                    "duplicate-version-code",
                    "Target Google Play track already contains this versionCode",
                    provider=self.PROVIDER,
                )
                # Keep active/unrelated releases (e.g. live completed or inProgress rollouts).
                if rel.get("status") != p["releaseStatus"]:
                    existing_releases.append(rel)

            release_entry: dict[str, Any] = {
                "status": p["releaseStatus"],
                "versionCodes": [str(version_code)],
            }
            if p["releaseName"] is not None:
                release_entry["name"] = p["releaseName"]
            if p["releaseNotes"]:
                release_entry["releaseNotes"] = p["releaseNotes"]
            merged_releases = existing_releases + [release_entry]
            track_body = _canonical_json({"track": p["track"], "releases": merged_releases})
            self._request("PUT", f"{PLAY_API_BASE}/applications/{pkg}/edits/{edit_q}/tracks/{track_quoted}", body=track_body)

            self._request("POST", f"{PLAY_API_BASE}/applications/{pkg}/edits/{edit_q}:validate", body=b"")

            commit_params = urlencode({
                "changesInReviewBehavior": PLAY_REQUIRED_REVIEW_BEHAVIOR,
                "changesNotSentForReview": "true" if p["changesNotSentForReview"] else "false",
            })
            commit_dispatched = True
            committed = self._request("POST", f"{PLAY_API_BASE}/applications/{pkg}/edits/{edit_q}:commit?{commit_params}", body=b"")
            return DeliveryReceipt(
                provider=self.PROVIDER,
                operation=plan.operation,
                app_identifier=plan.app_identifier,
                target=plan.target,
                release_mode=plan.release_mode,
                confirmation_digest=plan.confirmation_digest,
                verification_status=plan.verification_status,
                outcome={
                    "editId": edit_id,
                    "versionCode": version_code,
                    "artifactSha256": plan.artifact_sha256,
                    "mappingUploaded": mapping_uploaded,
                    "preservedReleases": len(existing_releases),
                    "changesInReviewBehavior": PLAY_REQUIRED_REVIEW_BEHAVIOR,
                    "committed": True,
                    "commitId": committed.get("id") if isinstance(committed, dict) else edit_id,
                },
            )
        except Exception as exc:
            if edit_id is not None and not commit_dispatched:
                try:
                    self._request("DELETE", f"{PLAY_API_BASE}/applications/{pkg}/edits/{quote(edit_id, safe='')}")
                except DirectDeliveryError as cleanup_exc:
                    if cleanup_exc.status != 404 and isinstance(exc, DirectDeliveryError):
                        raise DirectDeliveryError(
                            exc.code,
                            f"{exc.message} (edit cleanup also failed)",
                            status=exc.status,
                            provider=exc.provider,
                            reason=exc.reason,
                        ) from None
                except Exception:
                    pass
            elif commit_dispatched and isinstance(exc, DirectDeliveryError) and (exc.code == "network-error" or (exc.status is not None and exc.status >= 500)):
                raise DirectDeliveryError(
                    "commit-outcome-ambiguous",
                    "Google Play edit commit outcome is ambiguous; reconcile the track before retrying",
                    status=exc.status,
                    provider=self.PROVIDER,
                    reason=exc.reason,
                ) from None
            raise

    def reconcile(self, *, package_name: str, track: str, expected_version_code: int, expected_status: str) -> ReconcileReport:
        _need(type(package_name) is str and _PACKAGE_RE.fullmatch(package_name) is not None,
              "invalid-package-name", "Invalid Android package name", provider=self.PROVIDER)
        _need(type(track) is str and _TRACK_RE.fullmatch(track) is not None, "invalid-track", "Invalid Google Play track", provider=self.PROVIDER)
        _need(type(expected_version_code) is int and expected_version_code > 0,
              "invalid-version-code", "Expected positive integer versionCode", provider=self.PROVIDER)

        pkg = quote(package_name, safe="")
        edit_obj = self._request("POST", f"{PLAY_API_BASE}/applications/{pkg}/edits", body=b"{}")
        _need(
            isinstance(edit_obj, dict) and type(edit_obj.get("id")) is str and _EDIT_ID_RE.fullmatch(edit_obj["id"]) is not None,
            "invalid-edit-id",
            "Google Play reconcile edit creation failed",
            provider=self.PROVIDER,
        )
        edit_id = edit_obj["id"]
        cleanup_failed = False
        try:
            track_obj = self._request(
                "GET",
                f"{PLAY_API_BASE}/applications/{pkg}/edits/{quote(edit_id, safe='')}/tracks/{quote(track, safe='')}",
            )
        finally:
            try:
                self._request("DELETE", f"{PLAY_API_BASE}/applications/{pkg}/edits/{quote(edit_id, safe='')}")
            except DirectDeliveryError as cleanup_exc:
                if cleanup_exc.status != 404:
                    cleanup_failed = True
            except Exception:
                cleanup_failed = True

        releases = track_obj.get("releases", []) if isinstance(track_obj, dict) else []
        matched = False
        observed_releases: list[dict[str, Any]] = []
        for rel in releases:
            if not isinstance(rel, dict):
                continue
            codes = [str(c) for c in rel.get("versionCodes", [])]
            status = rel.get("status")
            observed_releases.append({"status": status, "versionCodes": codes})
            if str(expected_version_code) in codes and status == expected_status:
                matched = True
        observed_payload: dict[str, Any] = {"track": track, "releases": observed_releases}
        if cleanup_failed:
            observed_payload["cleanupFailed"] = True
        return ReconcileReport(
            provider=self.PROVIDER,
            app_identifier=package_name,
            target=track,
            matched=matched,
            observed=observed_payload,
        )


class AscDirectDelivery:
    """Direct App Store Connect API delivery client (cross-platform REST)."""

    PROVIDER = "app-store-connect"

    def __init__(
        self,
        *,
        token_provider: Callable[[], str],
        transport: WireTransport | None = None,
        replay_store: Path | None = None,
    ) -> None:
        _need(callable(token_provider), "invalid-token-provider", "ASC JWT provider must be callable", provider=self.PROVIDER)
        self._token_provider = token_provider
        self._transport: WireTransport = transport if transport is not None else HardenedStoreHttpTransport(frozenset({ASC_HOST}))
        self._url_validator = HardenedStoreHttpTransport(frozenset({ASC_HOST}))
        self._replay_fence = ReplayFence(replay_store) if replay_store is not None else None

    def _auth_headers(self) -> dict[str, str]:
        jwt_token = self._token_provider()
        _need(
            type(jwt_token) is str and 1 <= len(jwt_token) <= 8192 and "\r" not in jwt_token and "\n" not in jwt_token and "\x00" not in jwt_token,
            "invalid-jwt",
            "Vault JWT provider returned an invalid bearer token",
            provider=self.PROVIDER,
        )
        return {
            "Authorization": f"Bearer {jwt_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(self, method: str, url: str, *, body: bytes = b"") -> Any:
        self._url_validator.validate_url(url)
        resp = self._transport.send(method, url, self._auth_headers(), body)
        return _decode_store_response(resp, provider=self.PROVIDER)

    def preflight(
        self,
        *,
        capability: CapabilityContext,
        operation: str,
        app_id: str,
        release_type: str = "MANUAL",
        allow_unverified_build_uploads_api: bool = False,
    ) -> PreflightReport:
        blockers: list[str] = []
        warnings: list[str] = []
        if not capability.store_uploads_enabled:
            blockers.append("capability-disabled:storeUploads")
        if operation not in ASC_OPERATIONS:
            blockers.append("invalid-operation")
        if type(app_id) is not str or _ASC_ID_RE.fullmatch(app_id) is None:
            blockers.append("invalid-app-id")
        if release_type not in ASC_ALLOWED_RELEASE_TYPES:
            blockers.append("automatic-release-refused:manual-only")
        verification_status = "cross-platform-rest-ready-awaiting-live-64"
        if operation == "ipa-build-upload":
            verification_status = ASC_BUILD_UPLOAD_VERIFICATION_STATUS
            warnings.append(
                "asc-build-uploads-api-4.1-unverified-until-live-64:use-macos-transporter-or-github-workflow-for-production"
            )
            if not allow_unverified_build_uploads_api:
                blockers.append("unverified-build-uploads-api-opt-in-required")
            blockers.append("ipa-build-upload-not-implemented")
        return PreflightReport(
            provider=self.PROVIDER,
            ready=len(blockers) == 0,
            blockers=tuple(blockers),
            warnings=tuple(warnings),
            verification_status=verification_status,
        )

    def prepare(
        self,
        *,
        capability: CapabilityContext,
        operation: str,
        app_id: str,
        release_type: str = "MANUAL",
        version_string: str | None = None,
        platform_name: str = "IOS",
        beta_localization_id: str | None = None,
        whats_new: str | None = None,
        beta_group_id: str | None = None,
        build_id: str | None = None,
        ipa_bytes: bytes | None = None,
        ipa_filename: str | None = None,
        allow_unverified_build_uploads_api: bool = False,
    ) -> PreparedDelivery:
        _need(capability.store_uploads_enabled, "capability-disabled", "storeUploads capability is disabled", provider=self.PROVIDER)
        _need(operation in ASC_OPERATIONS, "invalid-operation", "Unsupported App Store Connect operation", provider=self.PROVIDER)
        _need(type(app_id) is str and _ASC_ID_RE.fullmatch(app_id) is not None, "invalid-app-id", "Invalid App Store Connect app id", provider=self.PROVIDER)
        _need(
            release_type in ASC_ALLOWED_RELEASE_TYPES,
            "automatic-release-refused",
            "App Store Connect operations must use releaseType='MANUAL'; automatic release is refused",
            provider=self.PROVIDER,
        )

        artifact_sha: str | None = None
        artifact_len = 0
        requires_prod_confirm = False
        verification_status = "cross-platform-rest-ready-awaiting-live-64"
        payload: dict[str, Any] = {"operation": operation, "appId": app_id, "releaseType": "MANUAL"}
        target = operation

        if operation == "testflight-beta-notes":
            _need(type(beta_localization_id) is str and _ASC_ID_RE.fullmatch(beta_localization_id) is not None,
                  "invalid-beta-localization-id", "Invalid betaBuildLocalization id", provider=self.PROVIDER)
            _need(type(whats_new) is str and 1 <= len(whats_new) <= 4000,
                  "invalid-whats-new", "TestFlight whatsNew must be 1..4000 chars", provider=self.PROVIDER)
            target = f"testflight-localization:{beta_localization_id}"
            payload.update({"betaLocalizationId": beta_localization_id, "whatsNew": whats_new})
        elif operation == "testflight-group-assign":
            _need(type(beta_group_id) is str and _ASC_ID_RE.fullmatch(beta_group_id) is not None,
                  "invalid-beta-group-id", "Invalid betaGroup id", provider=self.PROVIDER)
            _need(type(build_id) is str and _ASC_ID_RE.fullmatch(build_id) is not None,
                  "invalid-build-id", "Invalid build id", provider=self.PROVIDER)
            target = f"testflight-group:{beta_group_id}"
            payload.update({"betaGroupId": beta_group_id, "buildId": build_id})
        elif operation == "app-store-version-manual-draft":
            _need(type(version_string) is str and _VERSION_STRING_RE.fullmatch(version_string) is not None,
                  "invalid-version-string", "Invalid App Store version string", provider=self.PROVIDER)
            _need(platform_name in ("IOS", "MAC_OS", "TV_OS", "VISION_OS"),
                  "invalid-platform", "Invalid App Store platform", provider=self.PROVIDER)
            target = f"app-store-version:{platform_name}:{version_string}"
            requires_prod_confirm = True
            payload.update({"versionString": version_string, "platform": platform_name})
        elif operation == "ipa-build-upload":
            verification_status = ASC_BUILD_UPLOAD_VERIFICATION_STATUS
            _need(
                allow_unverified_build_uploads_api is True,
                "unverified-build-uploads-api-opt-in-required",
                "ASC Build Uploads API 4.1 is marked unverified_until_live_64 (OD-22 §7); opt-in required",
                provider=self.PROVIDER,
            )
            _need(type(version_string) is str and _VERSION_STRING_RE.fullmatch(version_string) is not None,
                  "invalid-version-string", "Invalid build version string", provider=self.PROVIDER)
            _need(type(ipa_filename) is str and ipa_filename.endswith(".ipa") and "/" not in ipa_filename and "\\" not in ipa_filename and len(ipa_filename) <= 128,
                  "invalid-ipa-filename", "Invalid .ipa filename", provider=self.PROVIDER)
            _need(ipa_bytes is not None, "missing-ipa-bytes", "IPA bytes required for ipa-build-upload", provider=self.PROVIDER)
            artifact_sha, artifact_len = _validate_zip_artifact(ipa_bytes, ext="ipa", provider=self.PROVIDER)
            target = f"build-upload:{platform_name}:{version_string}"
            payload.update({
                "versionString": version_string,
                "platform": platform_name,
                "ipaFilename": ipa_filename,
                "ipaSha256": artifact_sha,
                "ipaBytes": artifact_len,
            })

        digest_input = {
            "provider": self.PROVIDER,
            "operation": operation,
            "appId": app_id,
            "target": target,
            "releaseType": "MANUAL",
            "artifactSha256": artifact_sha,
            "artifactBytes": artifact_len,
            "verificationStatus": verification_status,
            "params": {k: v for k, v in payload.items() if k != "ipaBytes"},
        }
        conf_digest = _sha256(b"mrk-direct-store-delivery/v1\0" + _canonical_json(digest_input))
        return PreparedDelivery(
            provider=self.PROVIDER,
            operation=operation,
            app_identifier=app_id,
            target=target,
            release_mode="MANUAL",
            artifact_sha256=artifact_sha,
            artifact_bytes=artifact_len,
            confirmation_digest=conf_digest,
            requires_production_confirm=requires_prod_confirm,
            verification_status=verification_status,
            payload=payload,
        )

    def execute(self, plan: PreparedDelivery) -> DeliveryReceipt:
        _need(isinstance(plan, PreparedDelivery) and plan.provider == self.PROVIDER,
              "invalid-plan", "Expected an App Store Connect PreparedDelivery", provider=self.PROVIDER)
        _need(plan._confirmed, "confirmation-required", "Prepared delivery must be confirmed before execute", provider=self.PROVIDER)
        _need(not plan._consumed, "plan-consumed", "Prepared delivery plan was already executed", provider=self.PROVIDER)
        if self._replay_fence is not None:
            self._replay_fence.claim(plan.confirmation_digest, provider=self.PROVIDER)
        plan._consumed = True

        p = plan.payload
        op = p["operation"]
        outcome: dict[str, Any]

        if op == "testflight-beta-notes":
            loc_id = quote(p["betaLocalizationId"], safe="")
            body = _canonical_json({
                "data": {
                    "type": "betaBuildLocalizations",
                    "id": p["betaLocalizationId"],
                    "attributes": {"whatsNew": p["whatsNew"]},
                }
            })
            resp = self._request("PATCH", f"{ASC_API_BASE}/betaBuildLocalizations/{loc_id}", body=body)
            outcome = {"betaLocalizationId": p["betaLocalizationId"], "updated": True, "resourceId": resp.get("data", {}).get("id") if isinstance(resp, dict) else p["betaLocalizationId"]}
        elif op == "testflight-group-assign":
            bld_id = quote(p["buildId"], safe="")
            detail_resp = self._request("GET", f"{ASC_API_BASE}/builds/{bld_id}/buildBetaDetail")
            detail_id = detail_resp.get("data", {}).get("id") if isinstance(detail_resp, dict) else None
            _need(
                type(detail_id) is str and _ASC_ID_RE.fullmatch(detail_id) is not None,
                "invalid-beta-detail-id",
                "ASC buildBetaDetail lookup did not return a valid id",
                provider=self.PROVIDER,
            )
            patch_body = _canonical_json({
                "data": {
                    "type": "buildBetaDetails",
                    "id": detail_id,
                    "attributes": {"autoNotifyEnabled": False},
                }
            })
            patched = self._request("PATCH", f"{ASC_API_BASE}/buildBetaDetails/{quote(detail_id, safe='')}", body=patch_body)
            patched_attrs = patched.get("data", {}).get("attributes", {}) if isinstance(patched, dict) else {}
            if "autoNotifyEnabled" in patched_attrs:
                _need(
                    patched_attrs.get("autoNotifyEnabled") is False,
                    "auto-notify-not-disabled",
                    "ASC refused to disable TestFlight autoNotifyEnabled before group assignment",
                    provider=self.PROVIDER,
                )
            grp_id = quote(p["betaGroupId"], safe="")
            body = _canonical_json({"data": [{"type": "builds", "id": p["buildId"]}]})
            self._request("POST", f"{ASC_API_BASE}/betaGroups/{grp_id}/relationships/builds", body=body)
            outcome = {"betaGroupId": p["betaGroupId"], "buildId": p["buildId"], "assigned": True, "autoNotifyEnabled": False}
        elif op == "app-store-version-manual-draft":
            body = _canonical_json({
                "data": {
                    "type": "appStoreVersions",
                    "attributes": {
                        "platform": p["platform"],
                        "versionString": p["versionString"],
                        "releaseType": "MANUAL",
                    },
                    "relationships": {
                        "app": {"data": {"type": "apps", "id": p["appId"]}},
                    },
                }
            })
            resp = self._request("POST", f"{ASC_API_BASE}/appStoreVersions", body=body)
            created_id = resp.get("data", {}).get("id") if isinstance(resp, dict) else None
            outcome = {"appStoreVersionId": created_id, "versionString": p["versionString"], "releaseType": "MANUAL"}
        elif op == "ipa-build-upload":
            raise DirectDeliveryError(
                "ipa-build-upload-not-implemented",
                "Direct ASC IPA chunked binary upload is not implemented; use macOS Transporter or the GitHub release workflow",
                provider=self.PROVIDER,
            )
        else:
            raise DirectDeliveryError("invalid-operation", "Unsupported ASC operation", provider=self.PROVIDER)

        return DeliveryReceipt(
            provider=self.PROVIDER,
            operation=plan.operation,
            app_identifier=plan.app_identifier,
            target=plan.target,
            release_mode=plan.release_mode,
            confirmation_digest=plan.confirmation_digest,
            verification_status=plan.verification_status,
            outcome=outcome,
        )

    def reconcile_version(self, *, app_store_version_id: str, expected_version_string: str) -> ReconcileReport:
        _need(type(app_store_version_id) is str and _ASC_ID_RE.fullmatch(app_store_version_id) is not None,
              "invalid-version-id", "Invalid App Store version id", provider=self.PROVIDER)
        resp = self._request("GET", f"{ASC_API_BASE}/appStoreVersions/{quote(app_store_version_id, safe='')}")
        attrs = resp.get("data", {}).get("attributes", {}) if isinstance(resp, dict) else {}
        observed = {
            "id": app_store_version_id,
            "versionString": attrs.get("versionString"),
            "appStoreState": attrs.get("appStoreState"),
            "releaseType": attrs.get("releaseType"),
        }
        matched = (
            observed["versionString"] == expected_version_string
            and observed["releaseType"] == "MANUAL"
        )
        return ReconcileReport(
            provider=self.PROVIDER,
            app_identifier=app_store_version_id,
            target=f"app-store-version:{expected_version_string}",
            matched=matched,
            observed=observed,
        )

    def reconcile_build(self, *, build_id: str) -> ReconcileReport:
        _need(type(build_id) is str and _ASC_ID_RE.fullmatch(build_id) is not None,
              "invalid-build-id", "Invalid build id", provider=self.PROVIDER)
        resp = self._request("GET", f"{ASC_API_BASE}/builds/{quote(build_id, safe='')}")
        attrs = resp.get("data", {}).get("attributes", {}) if isinstance(resp, dict) else {}
        observed = {
            "id": build_id,
            "version": attrs.get("version"),
            "processingState": attrs.get("processingState"),
            "expired": attrs.get("expired"),
        }
        return ReconcileReport(
            provider=self.PROVIDER,
            app_identifier=build_id,
            target=f"build:{build_id}",
            matched=(observed["processingState"] == "VALID" and observed["expired"] is not True),
            observed=observed,
        )
