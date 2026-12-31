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
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import errno
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import plistlib
import re
import ssl
import stat
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import quote, urlencode, urlsplit
import zipfile

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

from ._desktop_github_engine import _decode_json, _JsonError

PLAY_ORIGIN = "https://androidpublisher.googleapis.com"
PLAY_HOST = "androidpublisher.googleapis.com"
PLAY_API_BASE = PLAY_ORIGIN + "/androidpublisher/v3"
PLAY_UPLOAD_BASE = PLAY_ORIGIN + "/upload/androidpublisher/v3"

ASC_ORIGIN = "https://api.appstoreconnect.apple.com"
ASC_HOST = "api.appstoreconnect.apple.com"
ASC_API_BASE = ASC_ORIGIN + "/v1"

DEFAULT_PLAY_TRACK = "internal"
PLAY_BUILTIN_TRACKS = frozenset({"internal", "alpha", "beta", "production"})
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
ASC_ALLOWED_UPLOAD_HOST_SUFFIXES = (
    ".blobstore.apple.com",
    ".apple.com",
    ".mzstatic.com",
    ".icloud-content.com",
    ".cdn-apple.com",
    ".apple-cloudkit.com",
    ".amazonaws.com",
)
MAX_UPLOAD_OPERATIONS = 10_000
MAX_UPLOAD_CHUNK_BYTES = 256 * 1024 * 1024
MAX_UPLOAD_CHUNK_RETRIES = 2
MAX_RETRY_BACKOFF_SECONDS = 60.0
DEFAULT_UPLOAD_DEADLINE_SECONDS = 3600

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
_BUILD_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,3}$", re.ASCII)
_IPA_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.ipa$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_SAFE_REASON_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$", re.ASCII)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,128}$", re.ASCII)
_FORBIDDEN_UPLOAD_HEADERS = frozenset({
    "authorization",
    "host",
    "transfer-encoding",
    "proxy-authorization",
    "cookie",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
})
_IPA_INFO_PLIST_RE = re.compile(r"^Payload/[^/]+\.app/Info\.plist$")


def _normalize_play_track(track: str) -> str:
    lower = track.lower()
    return lower if lower in PLAY_BUILTIN_TRACKS else track


def _is_production_track(track: Any) -> bool:
    return isinstance(track, str) and track.lower() == "production"


def _parse_retry_after_seconds(value: str | None) -> float | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 128:
        return None
    if text.isdigit():
        return min(MAX_RETRY_BACKOFF_SECONDS, float(int(text)))
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = (dt - datetime.now(timezone.utc)).total_seconds()
    if not math.isfinite(delta):
        return None
    return min(MAX_RETRY_BACKOFF_SECONDS, max(0.0, delta))


def _retry_delay_seconds(attempt: int, retry_after_header: str | None, remaining_seconds: float) -> float:
    parsed_ra = _parse_retry_after_seconds(retry_after_header)
    base = min(MAX_RETRY_BACKOFF_SECONDS, float(1 << min(attempt, 6)))
    desired = parsed_ra if parsed_ra is not None else base
    return min(desired, max(0.0, remaining_seconds))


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


def validate_presigned_upload_url(url: str, *, provider: str = "app-store-connect") -> tuple[str, str]:
    """Validate an ASC presigned chunk upload URL (HTTPS storage host only, never ASC control plane)."""
    _need(
        type(url) is str and 1 <= len(url) <= 8192 and all(0x21 <= ord(c) != 0x7F for c in url),
        "invalid-upload-url",
        "Presigned upload URL contains forbidden characters or exceeds length bound",
        provider=provider,
    )
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    _need(
        parts.scheme == "https"
        and bool(host)
        and parts.port in (None, 443)
        and parts.username is None
        and parts.password is None
        and not parts.fragment
        and parts.path.startswith("/"),
        "invalid-upload-url",
        "Presigned upload URL must be a clean HTTPS URL on port 443 without credentials or fragments",
        provider=provider,
    )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise DirectDeliveryError("invalid-upload-url", "Presigned upload URL must not target an IP literal", provider=provider)
    _need(
        "." in host
        and len(host) <= 253
        and not host.startswith(".")
        and not host.endswith(".")
        and ".." not in host
        and all(_DNS_LABEL_RE.fullmatch(label) is not None for label in host.split("."))
        and host != ASC_HOST
        and host != PLAY_HOST
        and host != "localhost"
        and not host.endswith((".local", ".localhost", ".internal", ".home.arpa")),
        "invalid-upload-url",
        "Presigned upload URL targets a forbidden, malformed, or local host",
        provider=provider,
    )
    _need(
        any(host.endswith(suffix) and len(host) > len(suffix) for suffix in ASC_ALLOWED_UPLOAD_HOST_SUFFIXES),
        "invalid-upload-url",
        "Presigned upload URL host is outside the approved Apple/storage domain allowlist",
        provider=provider,
    )
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    return host, target


class PresignedUploadHttpTransport:
    """Zero-dependency HTTPS chunk upload transport for presigned URLs; never sends ASC Bearer JWT."""

    def __init__(self, *, timeout: int = DEFAULT_TIMEOUT) -> None:
        _need(type(timeout) is int and 1 <= timeout <= 300, "invalid-timeout", "Timeout must be 1..300 seconds")
        self._timeout = timeout

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        timeout: int | None = None,
    ) -> WireResponse:
        _need(method == "PUT", "invalid-method", "Presigned upload transport permits PUT only")
        _need(type(body) is bytes, "invalid-body", "Chunk body must be bytes")
        host, target = validate_presigned_upload_url(url)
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
            raise DirectDeliveryError("network-error", "HTTPS chunk upload to presigned storage failed") from None
        finally:
            conn.close()

        if len(raw) > MAX_RESPONSE_BYTES:
            raise DirectDeliveryError("response-too-large", "Storage response exceeded maximum bound", status=resp.status)
        if 300 <= resp.status < 400:
            raise DirectDeliveryError(
                "redirect-refused",
                "Presigned storage redirects are refused",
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
        _need(
            type(digest) is str and _SHA256_RE.fullmatch(digest) is not None,
            "invalid-digest",
            "Invalid confirmation digest",
            provider=provider,
        )
        _need(
            self._path.is_absolute()
            and ".." not in self._path.parts
            and bool(self._path.name)
            and self._path.name not in (".", ".."),
            "unsafe-replay-store",
            "Replay fence path must be absolute without parent traversal",
            provider=provider,
        )
        parent = self._path.parent
        parent_parts = parent.parts
        cur = Path(parent.anchor) if parent.anchor else Path(".")
        rel_parent_parts = parent_parts[1:] if parent.anchor else parent_parts
        tail_parts: tuple[str, ...] = ()
        for idx, part in enumerate(rel_parent_parts):
            cur = cur / part
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                tail_parts = rel_parent_parts[idx + 1:]
                break
            except OSError:
                raise DirectDeliveryError("unsafe-replay-store", "Replay fence parent could not be inspected", provider=provider) from None
            if _is_symlink_or_reparse(st):
                alias_dest = _is_checked_darwin_root_alias(cur, st) if stat.S_ISLNK(st.st_mode) else None
                if alias_dest is not None:
                    cur = alias_dest
                    continue
                raise DirectDeliveryError(
                    "unsafe-replay-store",
                    "Replay fence parent must not traverse symbolic links or reparse points",
                    provider=provider,
                )
            if not stat.S_ISDIR(st.st_mode):
                raise DirectDeliveryError(
                    "unsafe-replay-store",
                    "Replay fence parent component must be a directory",
                    provider=provider,
                )
        resolved_parent = cur.joinpath(*tail_parts) if tail_parts else cur
        try:
            resolved_parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            raise DirectDeliveryError("unsafe-replay-store", "Replay fence directory could not be created safely", provider=provider) from None
        safe_parent = _reject_ancestor_symlinks_path(
            resolved_parent,
            provider=provider,
            symlink_code="unsafe-replay-store",
            missing_code="unsafe-replay-store",
        )
        try:
            safe_parent_st = os.lstat(safe_parent)
        except OSError:
            raise DirectDeliveryError("unsafe-replay-store", "Replay fence directory could not be verified", provider=provider) from None
        if _is_symlink_or_reparse(safe_parent_st) or not stat.S_ISDIR(safe_parent_st.st_mode):
            raise DirectDeliveryError("unsafe-replay-store", "Replay fence parent must be a real directory", provider=provider)
        try:
            os.chmod(safe_parent, 0o700)
        except OSError:
            pass

        target_path = safe_parent / self._path.name
        lock_path = safe_parent / f"{self._path.name}.lock"
        lock_lstat = _lstat_not_symlink_or_reparse(lock_path, provider=provider, code="unsafe-replay-store")
        lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            lock_fd = os.open(str(lock_path), lock_flags, 0o600)
        except OSError:
            raise DirectDeliveryError("unsafe-replay-store", "Replay fence lock path could not be opened safely", provider=provider) from None
        locked = False
        try:
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode):
                raise DirectDeliveryError("unsafe-replay-store", "Replay fence lock path must be a regular file", provider=provider)
            if lock_lstat is not None and not os.path.samestat(lock_lstat, lock_st):
                raise DirectDeliveryError("unsafe-replay-store", "Replay fence lock path changed while opening", provider=provider)
            post_lock_lstat = _lstat_not_symlink_or_reparse(lock_path, provider=provider, code="unsafe-replay-store")
            if post_lock_lstat is None or not os.path.samestat(post_lock_lstat, lock_st):
                raise DirectDeliveryError("unsafe-replay-store", "Replay fence lock path changed while opening", provider=provider)
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(lock_fd, 0o600)
                except OSError:
                    pass
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:  # pragma: no cover - Windows
                os.lseek(lock_fd, 0, os.SEEK_SET)
                msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)
                locked = True

            digests: list[str] = []
            path_lstat = _lstat_not_symlink_or_reparse(target_path, provider=provider, code="unsafe-replay-store")
            read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            read_fd: int | None = None
            try:
                read_fd = os.open(str(target_path), read_flags)
            except FileNotFoundError:
                read_fd = None
            except OSError as exc:
                if target_path.is_symlink() or exc.errno == errno.ELOOP:
                    raise DirectDeliveryError("unsafe-replay-store", "Replay fence path must not be a symlink", provider=provider) from None
                raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence is unreadable or corrupt", provider=provider) from None

            if read_fd is not None:
                try:
                    st = os.fstat(read_fd)
                    if not stat.S_ISREG(st.st_mode):
                        os.close(read_fd)
                        read_fd = None
                        raise DirectDeliveryError("unsafe-replay-store", "Replay fence path must be a regular file", provider=provider)
                    if path_lstat is not None and not os.path.samestat(path_lstat, st):
                        os.close(read_fd)
                        read_fd = None
                        raise DirectDeliveryError("unsafe-replay-store", "Replay fence path changed while opening", provider=provider)
                    post_lstat = _lstat_not_symlink_or_reparse(target_path, provider=provider, code="unsafe-replay-store")
                    if post_lstat is None or not os.path.samestat(post_lstat, st):
                        os.close(read_fd)
                        read_fd = None
                        raise DirectDeliveryError("unsafe-replay-store", "Replay fence path changed while opening", provider=provider)
                    if st.st_size > MAX_RESPONSE_BYTES:
                        os.close(read_fd)
                        read_fd = None
                        raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence exceeds size bound", provider=provider)
                    with os.fdopen(read_fd, "rb") as handle:
                        read_fd = None
                        raw = handle.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence exceeds size bound", provider=provider)
                    parsed = _safe_json_loads(raw, provider=provider)
                except DirectDeliveryError:
                    raise
                except OSError:
                    raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence is unreadable or corrupt", provider=provider) from None
                finally:
                    if read_fd is not None:
                        os.close(read_fd)
                if (
                    not isinstance(parsed, dict)
                    or parsed.get("schemaVersion") != 1
                    or not isinstance(parsed.get("consumed"), list)
                ):
                    raise DirectDeliveryError("corrupt-replay-store", "Direct delivery replay fence schema is invalid", provider=provider)
                for entry in parsed["consumed"]:
                    if type(entry) is not str or _SHA256_RE.fullmatch(entry) is None:
                        raise DirectDeliveryError(
                            "corrupt-replay-store",
                            "Direct delivery replay fence contains malformed digest entry",
                            provider=provider,
                        )
                digests = list(parsed["consumed"])

            if digest in digests:
                raise DirectDeliveryError("plan-consumed", "Prepared delivery confirmation digest was already executed", provider=provider)
            digests.append(digest)
            if len(digests) > self.MAX_DIGESTS:
                digests = digests[-self.MAX_DIGESTS:]
            payload = _canonical_json({"schemaVersion": 1, "consumed": digests})
            fd, tmp_name = tempfile.mkstemp(prefix=".mrk-replay-", dir=str(safe_parent))
            try:
                with os.fdopen(fd, "wb") as handle:
                    if hasattr(os, "fchmod"):
                        try:
                            os.fchmod(handle.fileno(), 0o600)
                        except OSError:
                            pass
                    else:
                        try:
                            os.chmod(tmp_name, 0o600)
                        except OSError:
                            pass
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, target_path)
            except OSError:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise DirectDeliveryError("replay-store-error", "Failed to persist direct delivery replay fence", provider=provider) from None
        except DirectDeliveryError:
            raise
        except OSError:
            raise DirectDeliveryError("replay-store-error", "Failed to lock direct delivery replay fence", provider=provider) from None
        finally:
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:  # pragma: no cover - Windows
                        os.lseek(lock_fd, 0, os.SEEK_SET)
                        msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass


def _extract_ipa_cf_bundle_version(zf: zipfile.ZipFile) -> str | None:
    """Best-effort bounded extraction of CFBundleVersion from Payload/<App>.app/Info.plist."""
    plist_entry = next((n for n in zf.namelist() if _IPA_INFO_PLIST_RE.fullmatch(n)), None)
    if plist_entry is None:
        return None
    try:
        info = zf.getinfo(plist_entry)
        if info.file_size <= 0 or info.file_size > 1024 * 1024:
            return None
        with zf.open(info, "r") as handle:
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return None
        parsed = plistlib.loads(raw)
        if isinstance(parsed, dict):
            cand = parsed.get("CFBundleVersion")
            if isinstance(cand, str) and 1 <= len(cand) <= 18 and _BUILD_VERSION_RE.fullmatch(cand):
                return cand
    except Exception:
        return None
    return None


def _is_checked_darwin_root_alias(cur: Path, st: os.stat_result) -> Path | None:
    """Admit only macOS's root-owned /tmp -> private/tmp and /var -> private/var aliases."""
    if sys.platform != "darwin":
        return None
    if cur not in (Path("/tmp"), Path("/var")):
        return None
    name = cur.name
    if not stat.S_ISLNK(st.st_mode) or getattr(st, "st_uid", -1) != 0:
        return None
    try:
        target = os.readlink(cur)
    except OSError:
        return None
    if target not in (f"private/{name}", f"/private/{name}"):
        return None
    try:
        root_st = os.lstat("/")
        priv_st = os.lstat("/private")
        phys_st = os.lstat(f"/private/{name}")
    except OSError:
        return None
    if (
        not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != 0 or bool(root_st.st_mode & 0o022)
        or not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0 or bool(priv_st.st_mode & 0o022)
        or not stat.S_ISDIR(phys_st.st_mode) or phys_st.st_uid != 0
    ):
        return None
    if name == "var" and bool(phys_st.st_mode & 0o022):
        return None
    if name == "tmp" and bool(phys_st.st_mode & 0o022) and not bool(phys_st.st_mode & stat.S_ISVTX):
        return None
    return Path("/private") / name


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _lstat_not_symlink_or_reparse(path: Path, *, provider: str, code: str) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise DirectDeliveryError(code, "Path could not be inspected safely", provider=provider) from None
    if _is_symlink_or_reparse(st):
        raise DirectDeliveryError(code, "Path must not be a symbolic link or reparse point", provider=provider)
    return st


def _reject_ancestor_symlinks_path(
    path: Path,
    *,
    provider: str,
    symlink_code: str = "unsafe-artifact-path",
    missing_code: str = "missing-artifact",
) -> Path:
    parts = path.parts
    if not parts:
        raise DirectDeliveryError(missing_code, "Artifact file path could not be inspected", provider=provider)
    cur = Path(path.anchor) if path.anchor else Path(".")
    rel_parts = parts[1:] if path.anchor else parts
    for idx, part in enumerate(rel_parts):
        if part == "..":
            raise DirectDeliveryError(symlink_code, "Artifact file path must not contain parent traversal", provider=provider)
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            raise DirectDeliveryError(missing_code, "Artifact file path could not be inspected", provider=provider) from None
        if _is_symlink_or_reparse(st):
            is_ancestor = idx < len(rel_parts) - 1
            alias_dest = _is_checked_darwin_root_alias(cur, st) if (is_ancestor and stat.S_ISLNK(st.st_mode)) else None
            if alias_dest is not None:
                cur = alias_dest
                continue
            raise DirectDeliveryError(symlink_code, "Artifact file path must not traverse symbolic links", provider=provider)
    return cur


def _file_identity(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        int(st.st_dev),
        int(st.st_ino),
        int(st.st_size),
        int(getattr(st, "st_mtime_ns", 0)),
        int(getattr(st, "st_ctime_ns", 0)),
    )


def _open_regular_file_nofollow(path: Path, *, provider: str) -> tuple[int, tuple[int, int, int, int, int]]:
    _need(path.is_absolute(), "invalid-artifact-path", "IPA file path must be absolute", provider=provider)
    safe_path = _reject_ancestor_symlinks_path(path, provider=provider)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(safe_path), flags)
    except OSError:
        raise DirectDeliveryError("missing-artifact", "IPA file could not be opened safely", provider=provider) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DirectDeliveryError("unsafe-artifact-path", "IPA file must be a regular file", provider=provider)
        if st.st_size < 4 or st.st_size > MAX_ARTIFACT_BYTES:
            raise DirectDeliveryError("invalid-artifact-bounds", "ipa artifact bytes out of bounds", provider=provider)
        return fd, _file_identity(st)
    except Exception:
        os.close(fd)
        raise


def _validate_ipa_file_streaming(path: Path, *, provider: str) -> tuple[str, str, int, tuple[int, int, int, int, int], str | None]:
    """Stream-validate an on-disk IPA without loading large files into RAM."""
    fd, file_id = _open_regular_file_nofollow(path, provider=provider)
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    try:
        with os.fdopen(fd, "rb") as handle:
            magic = handle.read(4)
            _need(magic == b"PK\x03\x04", "invalid-artifact-magic", "ipa artifact must be a valid ZIP archive", provider=provider)
            sha.update(magic)
            md5.update(magic)
            total = 4
            while True:
                chunk = handle.read(256 * 1024)
                if not chunk:
                    break
                sha.update(chunk)
                md5.update(chunk)
                total += len(chunk)
                _need(total <= MAX_ARTIFACT_BYTES, "invalid-artifact-bounds", "ipa artifact bytes out of bounds", provider=provider)
            handle.seek(0)
            try:
                with zipfile.ZipFile(handle, "r") as zf:
                    names = zf.namelist()
                    _need(
                        any(_IPA_INFO_PLIST_RE.fullmatch(n) for n in names),
                        "invalid-ipa-structure",
                        "IPA archive is missing Payload/<App>.app/Info.plist",
                        provider=provider,
                    )
                    cf_bundle_version = _extract_ipa_cf_bundle_version(zf)
            except DirectDeliveryError:
                raise
            except (zipfile.BadZipFile, RuntimeError, ValueError, OSError):
                raise DirectDeliveryError("invalid-artifact-archive", "ipa artifact is not a valid ZIP archive", provider=provider) from None
            st_after = os.fstat(handle.fileno())
            _need(
                _file_identity(st_after) == file_id and total == file_id[2],
                "artifact-modified-during-prepare",
                "IPA file changed while preparing",
                provider=provider,
            )
    except DirectDeliveryError:
        raise
    except OSError:
        raise DirectDeliveryError("missing-artifact", "Failed reading IPA file", provider=provider) from None
    return sha.hexdigest(), md5.hexdigest(), total, file_id, cf_bundle_version


def _validate_ipa_bytes(data: bytes, *, provider: str) -> tuple[str, str, int, str | None]:
    artifact_sha, artifact_len = _validate_zip_artifact(data, ext="ipa", provider=provider)
    artifact_md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()
    cf_bundle_version: str | None = None
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        cf_bundle_version = _extract_ipa_cf_bundle_version(zf)
    return artifact_sha, artifact_md5, artifact_len, cf_bundle_version


@dataclass(frozen=True, slots=True)
class _AscUploadOp:
    url: str
    offset: int
    length: int
    headers: tuple[tuple[str, str], ...]


def _parse_and_validate_upload_operations(
    raw_ops: Any,
    *,
    file_size: int,
    asc_jwt: str,
    forbidden_tokens: tuple[str, ...] = (),
    provider: str,
) -> list[_AscUploadOp]:
    _need(
        isinstance(raw_ops, list) and 1 <= len(raw_ops) <= MAX_UPLOAD_OPERATIONS,
        "invalid-upload-operations",
        "ASC buildUploadFiles did not return a valid uploadOperations list",
        provider=provider,
    )
    tokens_to_block = tuple(t for t in (asc_jwt, *forbidden_tokens) if t)
    parsed: list[_AscUploadOp] = []
    for entry in raw_ops:
        _need(isinstance(entry, dict), "invalid-upload-operation", "Upload operation entry must be an object", provider=provider)
        method = entry.get("method")
        _need(method == "PUT", "invalid-upload-operation", "ASC upload operation must use HTTP PUT", provider=provider)
        url = entry.get("url")
        validate_presigned_upload_url(url, provider=provider)
        offset = entry.get("offset")
        length = entry.get("length")
        _need(
            type(offset) is int and type(length) is int and 0 <= offset < file_size
            and 1 <= length <= min(MAX_UPLOAD_CHUNK_BYTES, file_size)
            and offset + length <= file_size,
            "invalid-upload-operation",
            "ASC upload operation byte range is invalid or out of bounds",
            provider=provider,
        )
        raw_headers = entry.get("requestHeaders", [])
        if raw_headers is None:
            raw_headers = []
        _need(isinstance(raw_headers, list) and len(raw_headers) <= 64, "invalid-upload-operation", "Upload operation requestHeaders bound exceeded", provider=provider)
        clean_headers: list[tuple[str, str]] = []
        seen_headers: set[str] = set()
        for hdr in raw_headers:
            _need(isinstance(hdr, dict), "invalid-upload-operation", "Upload header must be an object", provider=provider)
            h_name = hdr.get("name")
            h_val = hdr.get("value")
            _need(
                type(h_name) is str and _HEADER_NAME_RE.fullmatch(h_name) is not None
                and type(h_val) is str and len(h_val) <= 8192
                and "\r" not in h_val and "\n" not in h_val and "\x00" not in h_val,
                "invalid-upload-operation",
                "Upload operation header name or value is invalid",
                provider=provider,
            )
            lower = h_name.lower()
            _need(lower not in seen_headers, "invalid-upload-operation", "Duplicate upload operation header", provider=provider)
            seen_headers.add(lower)
            _need(lower not in _FORBIDDEN_UPLOAD_HEADERS, "invalid-upload-operation", "Forbidden upload operation header", provider=provider)
            _need(
                all(tok not in h_val for tok in tokens_to_block),
                "invalid-upload-operation",
                "Upload operation header must not embed ASC JWT",
                provider=provider,
            )
            if lower == "content-length":
                _need(
                    h_val == str(length),
                    "invalid-upload-operation",
                    "Upload operation Content-Length header disagrees with chunk length",
                    provider=provider,
                )
            clean_headers.append((h_name, h_val))
        parsed.append(_AscUploadOp(url=url, offset=offset, length=length, headers=tuple(clean_headers)))

    parsed.sort(key=lambda op: (op.offset, op.length))
    cursor = 0
    for op in parsed:
        if op.offset < cursor:
            raise DirectDeliveryError("invalid-upload-operations-overlap", "ASC upload operations have overlapping byte ranges", provider=provider)
        if op.offset > cursor:
            raise DirectDeliveryError("invalid-upload-operations-gap", "ASC upload operations have a byte gap", provider=provider)
        cursor += op.length
    if cursor != file_size:
        raise DirectDeliveryError("invalid-upload-operations-incomplete", "ASC upload operations do not cover the entire IPA", provider=provider)
    return parsed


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
        user_fraction: float | None = None,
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
        if _is_production_track(track) and release_status not in PLAY_PRODUCTION_ALLOWED_STATUSES:
            blockers.append("production-requires-draft-only")
        if release_status == "inProgress":
            if (
                type(user_fraction) not in (int, float)
                or not math.isfinite(user_fraction)
                or not (0.0 < float(user_fraction) < 1.0)
            ):
                blockers.append("invalid-user-fraction")
        elif user_fraction is not None:
            blockers.append("invalid-user-fraction")
        if changes_in_review_behavior != PLAY_REQUIRED_REVIEW_BEHAVIOR:
            blockers.append("forbidden-changes-in-review-behavior")
        if _is_production_track(track):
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
        user_fraction: float | None = None,
        allow_replace_production_draft: bool = False,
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
        canonical_track = _normalize_play_track(track)
        _need(release_status in PLAY_ALLOWED_STATUSES, "invalid-release-status", "Invalid Google Play release status", provider=self.PROVIDER)
        if _is_production_track(canonical_track):
            _need(
                release_status in PLAY_PRODUCTION_ALLOWED_STATUSES,
                "production-requires-draft-only",
                "Production track uploads are restricted to status='draft' only; live rollout is refused",
                provider=self.PROVIDER,
            )
        normalized_fraction: float | None = None
        if release_status == "inProgress":
            _need(
                type(user_fraction) in (int, float)
                and math.isfinite(user_fraction)
                and 0.0 < float(user_fraction) < 1.0,
                "invalid-user-fraction",
                "inProgress releases require a finite userFraction strictly between 0 and 1",
                provider=self.PROVIDER,
            )
            normalized_fraction = float(user_fraction)
        else:
            _need(
                user_fraction is None,
                "invalid-user-fraction",
                "userFraction is only permitted when release_status='inProgress'",
                provider=self.PROVIDER,
            )
        _need(
            type(allow_replace_production_draft) is bool,
            "invalid-flag",
            "allow_replace_production_draft must be bool",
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

        target = f"track:{canonical_track}"
        digest_input: dict[str, Any] = {
            "provider": self.PROVIDER,
            "operation": f"play-{artifact_kind}-upload",
            "packageName": package_name,
            "track": canonical_track,
            "target": target,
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
        if normalized_fraction is not None:
            digest_input["userFraction"] = normalized_fraction
        if allow_replace_production_draft:
            digest_input["allowReplaceProductionDraft"] = True
        conf_digest = _sha256(b"mrk-direct-store-delivery/v1\0" + _canonical_json(digest_input))
        return PreparedDelivery(
            provider=self.PROVIDER,
            operation=f"play-{artifact_kind}-upload",
            app_identifier=package_name,
            target=target,
            release_mode=release_status,
            artifact_sha256=artifact_sha,
            artifact_bytes=artifact_len,
            confirmation_digest=conf_digest,
            requires_production_confirm=_is_production_track(canonical_track),
            verification_status="cross-platform-rest-ready-awaiting-live-64",
            payload={
                "packageName": package_name,
                "artifactKind": artifact_kind,
                "artifactBytes": artifact_bytes,
                "mappingBytes": mapping_bytes,
                "deobfuscationType": deobfuscation_type,
                "track": canonical_track,
                "releaseStatus": release_status,
                "userFraction": normalized_fraction,
                "allowReplaceProductionDraft": allow_replace_production_draft,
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
        p = plan.payload
        track_name = _normalize_play_track(str(p.get("track") or ""))
        if _is_production_track(track_name):
            _need(
                p.get("releaseStatus") in PLAY_PRODUCTION_ALLOWED_STATUSES,
                "production-requires-draft-only",
                "Production track uploads are restricted to status='draft' only; live rollout is refused",
                provider=self.PROVIDER,
            )
        if p.get("releaseStatus") == "inProgress":
            frac = p.get("userFraction")
            _need(
                type(frac) in (int, float) and math.isfinite(frac) and 0.0 < float(frac) < 1.0,
                "invalid-user-fraction",
                "inProgress releases require a finite userFraction strictly between 0 and 1",
                provider=self.PROVIDER,
            )
        if self._replay_fence is not None:
            self._replay_fence.claim(plan.confirmation_digest, provider=self.PROVIDER)
        plan._consumed = True

        pkg = quote(p["packageName"], safe="")
        track_quoted = quote(track_name, safe="")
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
            if p["artifactKind"] == "apk":
                binary_obj = uploaded.get("binary")
                uploaded_sha = (binary_obj.get("sha256") if isinstance(binary_obj, dict) else None) or uploaded.get("sha256")
            else:
                uploaded_sha = uploaded.get("sha256")
            _need(
                isinstance(uploaded_sha, str) and bool(uploaded_sha.strip()),
                "missing-upload-digest",
                "Google Play artifact upload response did not include a SHA-256 digest",
                provider=self.PROVIDER,
            )
            normalized_sha = uploaded_sha.strip().lower()
            _need(
                _SHA256_RE.fullmatch(normalized_sha) is not None
                and normalized_sha == str(plan.artifact_sha256 or "").lower(),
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
            incoming_status = p["releaseStatus"]
            for rel in raw_existing:
                _need(isinstance(rel, dict), "invalid-track-response", "Google Play track release entry must be an object", provider=self.PROVIDER)
                codes = [str(c) for c in rel.get("versionCodes", [])]
                _need(
                    str(version_code) not in codes,
                    "duplicate-version-code",
                    "Target Google Play track already contains this versionCode",
                    provider=self.PROVIDER,
                )
                existing_status = rel.get("status")
                if existing_status == "inProgress" and incoming_status in ("inProgress", "completed"):
                    raise DirectDeliveryError(
                        "track-conflict:existing-in-progress-rollout",
                        "Target Google Play track already has an active inProgress rollout; update or halt it explicitly before replacing",
                        provider=self.PROVIDER,
                    )
                if _is_production_track(track_name) and incoming_status == "draft" and existing_status == "draft":
                    if not p.get("allowReplaceProductionDraft", False):
                        raise DirectDeliveryError(
                            "track-conflict:existing-production-draft",
                            "Production track already has a draft release; opt in with allow_replace_production_draft=True to replace it",
                            provider=self.PROVIDER,
                        )
                    continue
                # Preserve all unrelated releases intact (e.g. live completed or inProgress rollouts with userFraction).
                if existing_status != incoming_status:
                    existing_releases.append(rel)

            release_entry: dict[str, Any] = {
                "status": incoming_status,
                "versionCodes": [str(version_code)],
            }
            if incoming_status == "inProgress":
                release_entry["userFraction"] = float(p["userFraction"])
            if p["releaseName"] is not None:
                release_entry["name"] = p["releaseName"]
            if p["releaseNotes"]:
                release_entry["releaseNotes"] = p["releaseNotes"]
            merged_releases = existing_releases + [release_entry]
            track_body = _canonical_json({"track": track_name, "releases": merged_releases})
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
        canonical_track = _normalize_play_track(track)
        _need(type(expected_version_code) is int and expected_version_code > 0,
              "invalid-version-code", "Expected positive integer versionCode", provider=self.PROVIDER)
        _need(expected_status in PLAY_ALLOWED_STATUSES, "invalid-release-status", "Invalid expected Google Play release status", provider=self.PROVIDER)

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
                f"{PLAY_API_BASE}/applications/{pkg}/edits/{quote(edit_id, safe='')}/tracks/{quote(canonical_track, safe='')}",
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
        observed_payload: dict[str, Any] = {"track": canonical_track, "releases": observed_releases}
        if cleanup_failed:
            observed_payload["cleanupFailed"] = True
        return ReconcileReport(
            provider=self.PROVIDER,
            app_identifier=package_name,
            target=f"track:{canonical_track}",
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
        upload_transport: WireTransport | None = None,
        replay_store: Path | None = None,
        cancel_check: Callable[[], bool] | None = None,
        upload_timeout: int = DEFAULT_UPLOAD_DEADLINE_SECONDS,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        _need(callable(token_provider), "invalid-token-provider", "ASC JWT provider must be callable", provider=self.PROVIDER)
        _need(type(upload_timeout) is int and 1 <= upload_timeout <= 86_400, "invalid-timeout", "Upload timeout out of bounds", provider=self.PROVIDER)
        _need(sleeper is None or callable(sleeper), "invalid-sleeper", "Sleeper must be callable", provider=self.PROVIDER)
        self._token_provider = token_provider
        self._transport: WireTransport = transport if transport is not None else HardenedStoreHttpTransport(frozenset({ASC_HOST}))
        if upload_transport is not None:
            self._upload_transport: WireTransport = upload_transport
        elif transport is not None:
            self._upload_transport = transport
        else:
            self._upload_transport = PresignedUploadHttpTransport()
        self._url_validator = HardenedStoreHttpTransport(frozenset({ASC_HOST}))
        self._replay_fence = ReplayFence(replay_store) if replay_store is not None else None
        self._cancel_check = cancel_check
        self._upload_timeout = upload_timeout
        self._clock = clock if clock is not None else time.monotonic
        self._sleep = sleeper if sleeper is not None else time.sleep

    def _auth_headers(self) -> dict[str, str]:
        jwt_token = self._token_provider()
        _need(
            type(jwt_token) is str and 1 <= len(jwt_token) <= 8192 and "\r" not in jwt_token and "\n" not in jwt_token and "\x00" not in jwt_token,
            "invalid-jwt",
            "Vault JWT provider returned an invalid token",
            provider=self.PROVIDER,
        )
        return {
            "Authorization": f"Bearer {jwt_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request_with_jwt(self, method: str, url: str, *, body: bytes = b"") -> tuple[Any, str]:
        self._url_validator.validate_url(url)
        headers = self._auth_headers()
        jwt_token = headers["Authorization"].removeprefix("Bearer ")
        resp = self._transport.send(method, url, headers, body)
        return _decode_store_response(resp, provider=self.PROVIDER), jwt_token

    def _request(self, method: str, url: str, *, body: bytes = b"") -> Any:
        data, _ = self._request_with_jwt(method, url, body=body)
        return data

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
            if allow_unverified_build_uploads_api is not True:
                blockers.append("unverified-build-uploads-api-opt-in-required")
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
        build_version: str | None = None,
        platform_name: str = "IOS",
        beta_localization_id: str | None = None,
        whats_new: str | None = None,
        beta_group_id: str | None = None,
        build_id: str | None = None,
        ipa_bytes: bytes | None = None,
        ipa_path: Path | str | None = None,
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
            _need(platform_name in ("IOS", "MAC_OS", "TV_OS", "VISION_OS"),
                  "invalid-platform", "Invalid App Store platform", provider=self.PROVIDER)
            _need(type(version_string) is str and _VERSION_STRING_RE.fullmatch(version_string) is not None,
                  "invalid-version-string", "Invalid build version string", provider=self.PROVIDER)
            _need(ipa_bytes is not None or ipa_path is not None, "missing-ipa-bytes", "IPA bytes or path required for ipa-build-upload", provider=self.PROVIDER)
            _need(not (ipa_bytes is not None and ipa_path is not None), "ambiguous-ipa-source", "Provide either ipa_bytes or ipa_path, not both", provider=self.PROVIDER)
            if ipa_path is not None:
                path_obj = Path(ipa_path)
                _need(
                    path_obj.suffix.lower() == ".ipa",
                    "invalid-artifact-extension",
                    "IPA artifact path must have a .ipa extension",
                    provider=self.PROVIDER,
                )
                if ipa_filename is None:
                    ipa_filename = path_obj.name
                artifact_sha, artifact_md5, artifact_len, file_id, plist_build_ver = _validate_ipa_file_streaming(path_obj, provider=self.PROVIDER)
                ipa_source: dict[str, Any] = {"kind": "path", "path": str(path_obj), "stat": file_id}
            else:
                assert ipa_bytes is not None
                artifact_sha, artifact_md5, artifact_len, plist_build_ver = _validate_ipa_bytes(ipa_bytes, provider=self.PROVIDER)
                ipa_source = {"kind": "bytes", "bytes": ipa_bytes}
            _need(
                type(ipa_filename) is str and _IPA_FILENAME_RE.fullmatch(ipa_filename) is not None,
                "invalid-ipa-filename",
                "Invalid .ipa filename",
                provider=self.PROVIDER,
            )
            effective_build_version = build_version if build_version is not None else (plist_build_ver or version_string)
            _need(
                type(effective_build_version) is str and 1 <= len(effective_build_version) <= 18
                and _BUILD_VERSION_RE.fullmatch(effective_build_version) is not None,
                "invalid-build-version",
                "Invalid CFBundleVersion string",
                provider=self.PROVIDER,
            )
            target = f"build-upload:{platform_name}:{version_string}"
            payload.update({
                "versionString": version_string,
                "cfBundleVersion": effective_build_version,
                "platform": platform_name,
                "ipaFilename": ipa_filename,
                "ipaSha256": artifact_sha,
                "ipaMd5": artifact_md5,
                "ipaBytes": artifact_len,
                "_ipaSource": ipa_source,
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
            "params": {k: v for k, v in payload.items() if k not in ("ipaBytes", "_ipaSource")},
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
            outcome = self._execute_ipa_build_upload(p)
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

    def _check_upload_limits(self, deadline: float) -> None:
        if self._cancel_check is not None and self._cancel_check():
            raise DirectDeliveryError("upload-cancelled", "ASC IPA upload was cancelled", provider=self.PROVIDER)
        if self._clock() >= deadline:
            raise DirectDeliveryError("upload-timeout", "ASC IPA upload exceeded overall deadline", provider=self.PROVIDER)

    def _execute_ipa_build_upload(self, p: dict[str, Any]) -> dict[str, Any]:
        deadline = self._clock() + self._upload_timeout
        self._check_upload_limits(deadline)
        expected_sha256: str = p["ipaSha256"]
        expected_md5: str = p["ipaMd5"]
        file_size: int = p["ipaBytes"]
        source = p.get("_ipaSource")
        _need(isinstance(source, dict) and source.get("kind") in ("bytes", "path"), "missing-ipa-bytes", "Prepared IPA source unavailable", provider=self.PROVIDER)

        # Step 1: POST /v1/buildUploads
        upload_body = _canonical_json({
            "data": {
                "type": "buildUploads",
                "attributes": {
                    "cfBundleShortVersionString": p["versionString"],
                    "cfBundleVersion": p["cfBundleVersion"],
                    "platform": p["platform"],
                },
                "relationships": {
                    "app": {"data": {"type": "apps", "id": p["appId"]}},
                },
            }
        })
        upload_resp, step1_jwt = self._request_with_jwt("POST", f"{ASC_API_BASE}/buildUploads", body=upload_body)
        upload_data = upload_resp.get("data") if isinstance(upload_resp, dict) else None
        build_upload_id = upload_data.get("id") if isinstance(upload_data, dict) else None
        _need(
            isinstance(upload_data, dict)
            and upload_data.get("type") == "buildUploads"
            and type(build_upload_id) is str
            and _ASC_ID_RE.fullmatch(build_upload_id) is not None,
            "invalid-build-upload-response",
            "ASC buildUploads did not return a valid buildUpload resource id",
            provider=self.PROVIDER,
        )

        # Step 2: POST /v1/buildUploadFiles
        self._check_upload_limits(deadline)
        file_body = _canonical_json({
            "data": {
                "type": "buildUploadFiles",
                "attributes": {
                    "assetType": "ASSET",
                    "fileName": p["ipaFilename"],
                    "fileSize": file_size,
                    "uti": "com.apple.ipa",
                },
                "relationships": {
                    "buildUpload": {"data": {"type": "buildUploads", "id": build_upload_id}},
                },
            }
        })
        file_resp, step2_jwt = self._request_with_jwt("POST", f"{ASC_API_BASE}/buildUploadFiles", body=file_body)
        file_data = file_resp.get("data") if isinstance(file_resp, dict) else None
        file_id = file_data.get("id") if isinstance(file_data, dict) else None
        file_attrs = file_data.get("attributes") if isinstance(file_data, dict) else None
        _need(
            isinstance(file_data, dict)
            and file_data.get("type") == "buildUploadFiles"
            and type(file_id) is str
            and _ASC_ID_RE.fullmatch(file_id) is not None
            and isinstance(file_attrs, dict),
            "invalid-build-upload-file-response",
            "ASC buildUploadFiles did not return a valid buildUploadFile resource",
            provider=self.PROVIDER,
        )
        forbidden_tokens = tuple(dict.fromkeys(t for t in (step2_jwt, step1_jwt) if t))
        operations = _parse_and_validate_upload_operations(
            file_attrs.get("uploadOperations"),
            file_size=file_size,
            asc_jwt=step2_jwt,
            forbidden_tokens=forbidden_tokens,
            provider=self.PROVIDER,
        )

        # Step 3: Stream exact byte slices & PUT chunks to presigned URLs (ZERO ASC Bearer JWT)
        stream_sha = hashlib.sha256()
        stream_md5 = hashlib.md5(usedforsecurity=False)
        file_handle = None
        default_chunk_timeout = getattr(self._upload_transport, "_timeout", DEFAULT_TIMEOUT)
        if type(default_chunk_timeout) is not int or not (1 <= default_chunk_timeout <= 300):
            default_chunk_timeout = DEFAULT_TIMEOUT
        try:
            if source["kind"] == "path":
                fd, opened_id = _open_regular_file_nofollow(Path(source["path"]), provider=self.PROVIDER)
                if opened_id != source["stat"]:
                    os.close(fd)
                    raise DirectDeliveryError(
                        "artifact-modified-during-upload",
                        "IPA file changed on disk between prepare and execute",
                        provider=self.PROVIDER,
                    )
                file_handle = os.fdopen(fd, "rb")
                mem_view = None
            else:
                raw_bytes = source["bytes"]
                _need(type(raw_bytes) is bytes and len(raw_bytes) == file_size, "artifact-modified-during-upload", "Prepared IPA byte buffer size drifted", provider=self.PROVIDER)
                mem_view = memoryview(raw_bytes)

            for idx, op in enumerate(operations):
                self._check_upload_limits(deadline)
                if file_handle is not None:
                    file_handle.seek(op.offset)
                    chunk = file_handle.read(op.length)
                    st_now = os.fstat(file_handle.fileno())
                    _need(
                        len(chunk) == op.length and _file_identity(st_now) == source["stat"],
                        "artifact-modified-during-upload",
                        "IPA file changed while streaming upload chunks",
                        provider=self.PROVIDER,
                    )
                else:
                    assert mem_view is not None
                    chunk = bytes(mem_view[op.offset : op.offset + op.length])
                    _need(len(chunk) == op.length, "artifact-modified-during-upload", "IPA chunk slice length mismatch", provider=self.PROVIDER)

                stream_sha.update(chunk)
                stream_md5.update(chunk)

                put_headers: dict[str, str] = {k: v for k, v in op.headers}
                if not any(k.lower() == "content-length" for k in put_headers):
                    put_headers["Content-Length"] = str(op.length)
                # Defense in depth: ensure no Authorization header or ASC JWT ever leaves on a chunk PUT.
                _need(
                    all(
                        k.lower() != "authorization" and all(tok not in v for tok in forbidden_tokens)
                        for k, v in put_headers.items()
                    ),
                    "invalid-upload-operation",
                    "Refused to send credentials on presigned chunk upload",
                    provider=self.PROVIDER,
                )

                last_status: int | None = None
                for attempt in range(MAX_UPLOAD_CHUNK_RETRIES + 1):
                    self._check_upload_limits(deadline)
                    remaining = deadline - self._clock()
                    if remaining <= 0:
                        raise DirectDeliveryError("upload-timeout", "ASC IPA upload exceeded overall deadline", provider=self.PROVIDER)
                    chunk_timeout = max(1, min(default_chunk_timeout, int(remaining)))
                    try:
                        resp = self._upload_transport.send("PUT", op.url, put_headers, chunk, timeout=chunk_timeout)
                    except DirectDeliveryError as exc:
                        if exc.code == "redirect-refused":
                            raise
                        if exc.code == "network-error" and attempt < MAX_UPLOAD_CHUNK_RETRIES:
                            rem_after = deadline - self._clock()
                            if rem_after <= 0:
                                raise DirectDeliveryError("upload-timeout", "ASC IPA upload exceeded overall deadline", provider=self.PROVIDER) from None
                            delay = _retry_delay_seconds(attempt, None, rem_after)
                            if delay > 0:
                                self._sleep(delay)
                            continue
                        raise DirectDeliveryError(
                            "chunk-upload-failed",
                            f"Presigned chunk {idx + 1}/{len(operations)} upload failed",
                            status=exc.status,
                            provider=self.PROVIDER,
                        ) from None
                    if not isinstance(resp, WireResponse):
                        raise DirectDeliveryError("invalid-response", "Unexpected presigned upload response type", provider=self.PROVIDER)
                    if 300 <= resp.status < 400:
                        raise DirectDeliveryError("redirect-refused", "Presigned storage redirects are refused", status=resp.status, provider=self.PROVIDER)
                    if 200 <= resp.status < 300:
                        last_status = resp.status
                        break
                    last_status = resp.status
                    if (resp.status == 429 or resp.status >= 500) and attempt < MAX_UPLOAD_CHUNK_RETRIES:
                        rem_after = deadline - self._clock()
                        if rem_after <= 0:
                            raise DirectDeliveryError("upload-timeout", "ASC IPA upload exceeded overall deadline", provider=self.PROVIDER)
                        retry_after_hdr = None
                        for hk, hv in resp.headers.items():
                            if hk.lower() == "retry-after":
                                retry_after_hdr = hv
                                break
                        delay = _retry_delay_seconds(attempt, retry_after_hdr, rem_after)
                        if delay > 0:
                            self._sleep(delay)
                        continue
                    raise DirectDeliveryError(
                        "chunk-upload-failed",
                        f"Presigned chunk {idx + 1}/{len(operations)} returned HTTP {resp.status}",
                        status=resp.status,
                        provider=self.PROVIDER,
                    )
                if last_status is None or not (200 <= last_status < 300):
                    raise DirectDeliveryError("chunk-upload-failed", f"Presigned chunk {idx + 1}/{len(operations)} did not succeed", status=last_status, provider=self.PROVIDER)
        finally:
            if file_handle is not None:
                file_handle.close()

        # Verify streamed digests match prepared digests BEFORE committing.
        actual_sha256 = stream_sha.hexdigest()
        actual_md5 = stream_md5.hexdigest()
        _need(
            actual_sha256 == expected_sha256 and actual_md5 == expected_md5,
            "checksum-mismatch",
            "Streamed IPA checksum did not match prepared digest; aborting before commit",
            provider=self.PROVIDER,
        )

        # Step 4: PATCH /v1/buildUploadFiles/{fileId} commit
        self._check_upload_limits(deadline)
        commit_body = _canonical_json({
            "data": {
                "type": "buildUploadFiles",
                "id": file_id,
                "attributes": {
                    "uploaded": True,
                    "sourceFileChecksums": {
                        "file": {
                            "hash": expected_sha256,
                            "algorithm": "SHA_256",
                        }
                    },
                },
            }
        })
        quoted_file_id = quote(file_id, safe="")
        try:
            self._request("PATCH", f"{ASC_API_BASE}/buildUploadFiles/{quoted_file_id}", body=commit_body)
        except DirectDeliveryError as exc:
            if exc.code in ("network-error", "server-error") or (exc.status is not None and exc.status >= 500):
                raise DirectDeliveryError(
                    "commit-outcome-ambiguous",
                    "ASC buildUploadFile commit outcome is ambiguous; reconcile buildUpload before retrying",
                    status=exc.status,
                    provider=self.PROVIDER,
                    reason=exc.reason,
                ) from None
            raise

        # Step 5: GET /v1/buildUploadFiles/{fileId} and GET /v1/buildUploads/{buildUploadId} readback
        self._check_upload_limits(deadline)
        file_rb = self._request("GET", f"{ASC_API_BASE}/buildUploadFiles/{quoted_file_id}")
        rb_data = file_rb.get("data") if isinstance(file_rb, dict) else None
        rb_attrs = rb_data.get("attributes") if isinstance(rb_data, dict) else None
        _need(
            isinstance(rb_data, dict)
            and rb_data.get("type") == "buildUploadFiles"
            and rb_data.get("id") == file_id
            and isinstance(rb_attrs, dict),
            "invalid-build-upload-file-response",
            "ASC buildUploadFile readback did not match committed file id",
            provider=self.PROVIDER,
        )
        if "uploaded" in rb_attrs:
            _need(rb_attrs.get("uploaded") is True, "build-upload-file-incomplete", "ASC buildUploadFile readback reports uploaded=false", provider=self.PROVIDER)
        delivery_state = rb_attrs.get("assetDeliveryState")
        _need(isinstance(delivery_state, dict), "build-upload-file-incomplete", "ASC buildUploadFile readback missing assetDeliveryState", provider=self.PROVIDER)
        file_state = delivery_state.get("state")
        file_errors = delivery_state.get("errors")
        first_file_err = file_errors[0].get("code") if isinstance(file_errors, list) and file_errors and isinstance(file_errors[0], dict) else None
        if file_state == "FAILED" or (isinstance(file_errors, list) and len(file_errors) > 0):
            raise DirectDeliveryError(
                "build-upload-file-failed",
                "ASC buildUploadFile delivery failed after commit",
                provider=self.PROVIDER,
                reason=first_file_err if isinstance(first_file_err, str) else None,
            )
        _need(
            file_state in ("UPLOAD_COMPLETE", "COMPLETE"),
            "build-upload-file-incomplete",
            "ASC buildUploadFile did not reach UPLOAD_COMPLETE or COMPLETE state",
            provider=self.PROVIDER,
        )
        checksums = rb_attrs.get("sourceFileChecksums")
        if isinstance(checksums, dict) and isinstance(checksums.get("file"), dict):
            file_ck = checksums["file"]
            algo = file_ck.get("algorithm")
            ck_hash = file_ck.get("hash")
            if algo == "SHA_256":
                _need(isinstance(ck_hash, str) and ck_hash.lower() == expected_sha256, "checksum-mismatch", "ASC readback SHA_256 checksum mismatch", provider=self.PROVIDER)
            elif algo == "MD5":
                _need(isinstance(ck_hash, str) and ck_hash.lower() == expected_md5, "checksum-mismatch", "ASC readback MD5 checksum mismatch", provider=self.PROVIDER)
            else:
                raise DirectDeliveryError("checksum-mismatch", "ASC readback returned an unsupported checksum algorithm", provider=self.PROVIDER)

        self._check_upload_limits(deadline)
        quoted_upload_id = quote(build_upload_id, safe="")
        upload_rb = self._request("GET", f"{ASC_API_BASE}/buildUploads/{quoted_upload_id}")
        up_data = upload_rb.get("data") if isinstance(upload_rb, dict) else None
        up_attrs = up_data.get("attributes") if isinstance(up_data, dict) else None
        _need(
            isinstance(up_data, dict)
            and up_data.get("type") == "buildUploads"
            and up_data.get("id") == build_upload_id
            and isinstance(up_attrs, dict),
            "invalid-build-upload-response",
            "ASC buildUpload readback did not match created buildUpload id",
            provider=self.PROVIDER,
        )
        raw_up_state = up_attrs.get("state")
        if isinstance(raw_up_state, dict):
            up_state = raw_up_state.get("state")
            up_errors = raw_up_state.get("errors")
        else:
            up_state = raw_up_state
            up_errors = None
        first_up_err = up_errors[0].get("code") if isinstance(up_errors, list) and up_errors and isinstance(up_errors[0], dict) else None
        if up_state == "FAILED" or (isinstance(up_errors, list) and len(up_errors) > 0):
            raise DirectDeliveryError(
                "build-upload-failed",
                "ASC buildUpload entered FAILED state",
                provider=self.PROVIDER,
                reason=first_up_err if isinstance(first_up_err, str) else None,
            )
        _need(
            up_state in ("PROCESSING", "COMPLETE"),
            "build-upload-incomplete",
            "ASC buildUpload did not enter PROCESSING or COMPLETE state",
            provider=self.PROVIDER,
        )

        return {
            "buildUploadId": build_upload_id,
            "buildUploadFileId": file_id,
            "versionString": p["versionString"],
            "cfBundleVersion": p["cfBundleVersion"],
            "platform": p["platform"],
            "ipaFilename": p["ipaFilename"],
            "ipaBytes": file_size,
            "ipaSha256": expected_sha256,
            "ipaMd5": expected_md5,
            "chunksUploaded": len(operations),
            "fileDeliveryState": file_state,
            "buildUploadState": up_state,
            "committed": True,
        }

    def reconcile_build_upload(self, *, build_upload_id: str) -> ReconcileReport:
        _need(type(build_upload_id) is str and _ASC_ID_RE.fullmatch(build_upload_id) is not None,
              "invalid-build-upload-id", "Invalid buildUpload id", provider=self.PROVIDER)
        resp = self._request("GET", f"{ASC_API_BASE}/buildUploads/{quote(build_upload_id, safe='')}")
        attrs = resp.get("data", {}).get("attributes", {}) if isinstance(resp, dict) else {}
        raw_state = attrs.get("state")
        state = raw_state.get("state") if isinstance(raw_state, dict) else raw_state
        observed = {
            "id": build_upload_id,
            "cfBundleShortVersionString": attrs.get("cfBundleShortVersionString"),
            "cfBundleVersion": attrs.get("cfBundleVersion"),
            "platform": attrs.get("platform"),
            "state": state,
        }
        return ReconcileReport(
            provider=self.PROVIDER,
            app_identifier=build_upload_id,
            target=f"build-upload:{build_upload_id}",
            matched=(state == "COMPLETE"),
            observed=observed,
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
