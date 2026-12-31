"""Cross-platform Desktop stdin/stdout worker for direct Store delivery (#79).

Wraps ``PlayDirectDelivery`` and ``AscDirectDelivery`` in a bounded,
credential-safe JSON protocol usable on macOS, Windows, and Linux.
Credentials (bearer access token or ASC JWT) are passed strictly via stdin
JSON and never echoed in outputs, errors, or reprs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Callable, Mapping

from .direct_store_delivery import (
    AscDirectDelivery,
    CapabilityContext,
    DirectDeliveryError,
    PlayDirectDelivery,
    WireTransport,
    _reject_ancestor_symlinks_path,
    _safe_json_loads,
    confirm_delivery,
)

MAX_STDIN_BYTES = 128 * 1024
_READ_CHUNK_BYTES = 1024 * 1024

DIRECT_DELIVERY_ASC_MAGIC = b"MRK-DIRECT-DELIVERY-ASC/1\n"
DIRECT_DELIVERY_PLAY_MAGIC = b"MRK-DIRECT-DELIVERY-PLAY/1\n"
DIRECT_DELIVERY_MATERIAL_MAGIC = b"MRK-DIRECT-DELIVERY-MATERIAL/1\n"
SEALED_JSON_LIMIT = 64 * 1024
SEALED_ASC_MATERIAL_LIMIT = 16 * 1024
SEALED_RESPONSE_LIMIT = 4 * 1024 * 1024

_FORBIDDEN_ENVELOPE_KEYS = frozenset({
    "accesstoken",
    "token",
    "bearertoken",
    "jwt",
    "privatekey",
    "privatekeybase64",
    "serviceaccount",
    "credentials",
    "clientsecret",
    "refreshtoken",
    "password",
    "secret",
    "authorization",
})


def _default_replay_store() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "mobile-release-kit" / "direct-delivery-replay.json"


def _reject_ancestor_symlinks(path: Path, *, field: str, provider: str) -> Path:
    return _reject_ancestor_symlinks_path(
        path,
        provider=provider,
        symlink_code=f"missing-{field}",
        missing_code=f"missing-{field}",
    )


def _read_optional_file(
    path_value: Any,
    *,
    field: str,
    provider: str,
    max_bytes: int,
    expected_suffix: str | None = None,
) -> bytes | None:
    if path_value is None:
        return None
    if not isinstance(path_value, str) or not path_value.strip() or "\x00" in path_value:
        raise DirectDeliveryError(f"invalid-{field}", f"Invalid {field}", provider=provider)
    path = Path(path_value)
    if not path.is_absolute():
        raise DirectDeliveryError(f"missing-{field}", f"Absolute non-symlink {field} file required", provider=provider)
    if expected_suffix is not None and path.suffix.lower() != expected_suffix:
        raise DirectDeliveryError(
            "invalid-artifact-extension",
            f"{field} must have a {expected_suffix} extension",
            provider=provider,
        )
    safe_path = _reject_ancestor_symlinks(path, field=field, provider=provider)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(safe_path), flags)
    except OSError:
        raise DirectDeliveryError(f"missing-{field}", f"Absolute non-symlink {field} file required", provider=provider) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise DirectDeliveryError(f"missing-{field}", f"Regular non-symlink {field} file required", provider=provider)
        if info.st_size <= 0 or info.st_size > max_bytes:
            raise DirectDeliveryError(f"invalid-{field}-size", f"{field} exceeds allowed bounds", provider=provider)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DirectDeliveryError(f"invalid-{field}-size", f"{field} exceeds allowed bounds", provider=provider)
            chunks.append(chunk)
        if total <= 0:
            raise DirectDeliveryError(f"invalid-{field}-size", f"{field} exceeds allowed bounds", provider=provider)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _dispatch_core(
    envelope: Mapping[str, Any],
    *,
    token_provider: Callable[[], str],
    transport: WireTransport | None = None,
    capability: CapabilityContext,
    replay_store: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(envelope, Mapping):
        return {"ok": False, "error": {"code": "invalid-request", "message": "Request must be a JSON object"}}
    provider = envelope.get("provider")
    phase = envelope.get("phase")
    if provider not in ("google-play", "app-store-connect"):
        return {"ok": False, "error": {"code": "invalid-provider", "message": "Provider must be google-play or app-store-connect"}}
    if phase not in ("preflight", "prepare", "execute", "reconcile"):
        return {"ok": False, "error": {"code": "invalid-phase", "message": "Phase must be preflight, prepare, execute, or reconcile"}}

    try:
        if provider == "google-play":
            client = PlayDirectDelivery(
                token_provider=token_provider,
                transport=transport,
                replay_store=replay_store,
            )
            package_name = envelope.get("packageName", "")
            track = envelope.get("track") or "internal"
            release_status = envelope.get("releaseStatus") or "draft"
            review_behavior = envelope.get("changesInReviewBehavior") or "ERROR_IF_IN_REVIEW"

            if phase == "preflight":
                report = client.preflight(
                    capability=capability,
                    package_name=package_name,
                    track=track,
                    release_status=release_status,
                    user_fraction=envelope.get("userFraction"),
                    changes_in_review_behavior=review_behavior,
                )
                return {"ok": True, "phase": "preflight", "data": report.as_dict()}

            if phase == "reconcile":
                expected_code = envelope.get("expectedVersionCode")
                if not isinstance(expected_code, int) or isinstance(expected_code, bool) or expected_code <= 0:
                    raise DirectDeliveryError("invalid-version-code", "Positive integer expectedVersionCode required", provider=provider)
                rec = client.reconcile(
                    package_name=package_name,
                    track=track,
                    expected_version_code=expected_code,
                    expected_status=release_status,
                )
                return {"ok": True, "phase": "reconcile", "data": rec.as_dict()}

            artifact_kind = str(envelope.get("artifactKind") or "aab")
            if artifact_kind not in ("aab", "apk"):
                raise DirectDeliveryError("invalid-artifact-kind", "Artifact kind must be 'aab' or 'apk'", provider=provider)
            artifact = _read_optional_file(
                envelope.get("artifactPath"),
                field="artifactPath",
                provider=provider,
                max_bytes=2 * 1024 * 1024 * 1024,
                expected_suffix=f".{artifact_kind}",
            )
            if artifact is None:
                raise DirectDeliveryError("missing-artifact", "artifactPath is required", provider=provider)
            mapping = _read_optional_file(
                envelope.get("mappingPath"),
                field="mappingPath",
                provider=provider,
                max_bytes=256 * 1024 * 1024,
            )
            plan = client.prepare(
                capability=capability,
                package_name=package_name,
                artifact_bytes=artifact,
                artifact_kind=artifact_kind,
                track=track,
                release_status=release_status,
                user_fraction=envelope.get("userFraction"),
                allow_replace_production_draft=(
                    False
                    if envelope.get("allowReplaceProductionDraft") is None
                    else envelope.get("allowReplaceProductionDraft")
                ),
                release_name=envelope.get("releaseName"),
                release_notes=envelope.get("releaseNotes"),
                mapping_bytes=mapping,
                deobfuscation_type=str(envelope.get("deobfuscationType") or "proguard"),
                changes_in_review_behavior=review_behavior,
                changes_not_sent_for_review=(
                    False
                    if envelope.get("changesNotSentForReview") is None
                    else envelope.get("changesNotSentForReview")
                ),
            )
            if phase == "prepare":
                return {"ok": True, "phase": "prepare", "data": plan.summary()}

            confirm_delivery(
                plan,
                expected_digest=str(envelope.get("confirmationDigest") or ""),
                explicit_confirm=(
                    False if envelope.get("explicitConfirm") is None else envelope.get("explicitConfirm")
                ),
                production_confirm=(
                    False if envelope.get("productionConfirm") is None else envelope.get("productionConfirm")
                ),
                production_target_echo=envelope.get("productionTargetEcho"),
            )
            receipt = client.execute(plan)
            return {"ok": True, "phase": "execute", "data": receipt.as_dict()}

        # App Store Connect
        client = AscDirectDelivery(
            token_provider=token_provider,
            transport=transport,
            replay_store=replay_store,
        )
        operation = str(envelope.get("operation") or "")
        app_id = envelope.get("appId", "")
        release_type = str(envelope.get("releaseType") or "MANUAL")
        allow_unverified = (
            False
            if envelope.get("allowUnverifiedBuildUploadsApi") is None
            else envelope.get("allowUnverifiedBuildUploadsApi")
        )

        if phase == "preflight":
            report = client.preflight(
                capability=capability,
                operation=operation,
                app_id=app_id,
                release_type=release_type,
                allow_unverified_build_uploads_api=allow_unverified,
            )
            return {"ok": True, "phase": "preflight", "data": report.as_dict()}

        if phase == "reconcile":
            targets = [k for k in ("appStoreVersionId", "buildUploadId", "buildId") if envelope.get(k)]
            if len(targets) == 0:
                raise DirectDeliveryError("missing-reconcile-target", "appStoreVersionId, buildUploadId, or buildId required", provider=provider)
            if len(targets) > 1:
                raise DirectDeliveryError("ambiguous-reconcile-target", "Specify exactly one of appStoreVersionId, buildUploadId, or buildId", provider=provider)
            if envelope.get("appStoreVersionId"):
                rec = client.reconcile_version(
                    app_store_version_id=str(envelope["appStoreVersionId"]),
                    expected_version_string=str(envelope.get("expectedVersionString") or ""),
                )
            elif envelope.get("buildUploadId"):
                rec = client.reconcile_build_upload(build_upload_id=str(envelope["buildUploadId"]))
            else:
                rec = client.reconcile_build(build_id=str(envelope["buildId"]))
            return {"ok": True, "phase": "reconcile", "data": rec.as_dict()}

        ipa_path = None
        ipa_filename = envelope.get("ipaFilename")
        if operation == "ipa-build-upload":
            raw_path = envelope.get("artifactPath")
            if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
                raise DirectDeliveryError("missing-artifact", "artifactPath must be an absolute path to a local .ipa file", provider=provider)
            ipa_path = Path(raw_path)
            if ipa_filename is None:
                ipa_filename = ipa_path.name

        plan = client.prepare(
            capability=capability,
            operation=operation,
            app_id=app_id,
            release_type=release_type,
            version_string=envelope.get("versionString"),
            build_version=envelope.get("buildVersion"),
            platform_name=str(envelope.get("platformName") or "IOS"),
            beta_localization_id=envelope.get("betaLocalizationId"),
            whats_new=envelope.get("whatsNew"),
            beta_group_id=envelope.get("betaGroupId"),
            build_id=envelope.get("buildId"),
            ipa_path=ipa_path,
            ipa_filename=ipa_filename,
            allow_unverified_build_uploads_api=allow_unverified,
        )
        if phase == "prepare":
            return {"ok": True, "phase": "prepare", "data": plan.summary()}

        confirm_delivery(
            plan,
            expected_digest=str(envelope.get("confirmationDigest") or ""),
            explicit_confirm=(
                False if envelope.get("explicitConfirm") is None else envelope.get("explicitConfirm")
            ),
            production_confirm=(
                False if envelope.get("productionConfirm") is None else envelope.get("productionConfirm")
            ),
            production_target_echo=envelope.get("productionTargetEcho"),
        )
        receipt = client.execute(plan)
        return {"ok": True, "phase": "execute", "data": receipt.as_dict()}
    except DirectDeliveryError as exc:
        return {"ok": False, "error": exc.as_dict()}


def dispatch(
    envelope: Mapping[str, Any],
    *,
    transport: WireTransport | None = None,
    trusted_capability: CapabilityContext | None = None,
    replay_store: Path | None = None,
) -> dict[str, Any]:
    """Execute one bounded direct-delivery request and return a sanitized dict."""
    if not isinstance(envelope, Mapping):
        return {"ok": False, "error": {"code": "invalid-request", "message": "Request must be a JSON object"}}
    provider = envelope.get("provider")
    phase = envelope.get("phase")
    if provider not in ("google-play", "app-store-connect"):
        return {"ok": False, "error": {"code": "invalid-provider", "message": "Provider must be google-play or app-store-connect"}}
    if phase not in ("preflight", "prepare", "execute", "reconcile"):
        return {"ok": False, "error": {"code": "invalid-phase", "message": "Phase must be preflight, prepare, execute, or reconcile"}}

    if trusted_capability is not None:
        capability = trusted_capability
    else:
        host_allowed = os.environ.get("MRK_ALLOW_STORE_UPLOADS") == "1"
        capability = CapabilityContext(
            store_uploads_enabled=host_allowed and (envelope.get("storeUploadsEnabled") is True),
            platform_os=sys.platform,
        )
    effective_replay_store = replay_store if replay_store is not None else (_default_replay_store() if phase == "execute" else None)
    token = envelope.get("accessToken")
    token_str = token if isinstance(token, str) and token.strip() else None

    def _token_provider() -> str:
        if not token_str:
            raise DirectDeliveryError(
                "credentials-required",
                "Store access credential is required for live execution or reconciliation",
                provider=provider,
            )
        return token_str

    return _dispatch_core(
        envelope,
        token_provider=_token_provider,
        transport=transport,
        capability=capability,
        replay_store=effective_replay_store,
    )


def _has_forbidden_secret_key(value: Any, *, depth: int = 0) -> bool:
    if depth > 32:
        return True
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                return True
            normalized = "".join(ch for ch in key.lower() if ch.isalnum())
            if normalized in _FORBIDDEN_ENVELOPE_KEYS:
                return True
            if _has_forbidden_secret_key(child, depth=depth + 1):
                return True
    elif isinstance(value, list):
        for child in value:
            if _has_forbidden_secret_key(child, depth=depth + 1):
                return True
    return False


def _parse_sealed_frame(
    body: bytes,
    *,
    max_material_bytes: int,
    provider: str,
) -> tuple[dict[str, Any], bytes]:
    if type(body) is not bytes or b"\n" not in body:
        raise DirectDeliveryError("invalid-request", "Sealed delivery frame is malformed", provider=provider)
    json_line, rest = body.split(b"\n", 1)
    if not json_line or len(json_line) > SEALED_JSON_LIMIT:
        raise DirectDeliveryError("invalid-request", "Sealed delivery JSON header exceeded bound", provider=provider)
    envelope = _safe_json_loads(json_line, provider=provider)
    if type(envelope) is not dict:
        raise DirectDeliveryError("invalid-request", "Sealed delivery header must be a JSON object", provider=provider)
    if _has_forbidden_secret_key(envelope):
        raise DirectDeliveryError("invalid-request", "Sealed delivery envelope must not carry secret fields", provider=provider)
    if not rest.startswith(DIRECT_DELIVERY_MATERIAL_MAGIC):
        raise DirectDeliveryError("invalid-credentials", "Sealed delivery material trailer is missing or invalid", provider=provider)
    after_magic = rest[len(DIRECT_DELIVERY_MATERIAL_MAGIC):]
    if len(after_magic) < 4:
        raise DirectDeliveryError("invalid-credentials", "Sealed delivery material header is truncated", provider=provider)
    mat_len = int.from_bytes(after_magic[:4], "big")
    material = after_magic[4:]
    if not (0 < mat_len <= max_material_bytes) or len(material) != mat_len:
        raise DirectDeliveryError("invalid-credentials", "Sealed delivery material length is invalid", provider=provider)
    return envelope, material


def _validate_sealed_replay_path(raw: Any, *, provider: str) -> Path:
    if type(raw) is not str or not raw or len(raw) > 4096 or "\x00" in raw:
        raise DirectDeliveryError("unsafe-replay-store", "Explicit absolute replayStorePath is required", provider=provider)
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts:
        raise DirectDeliveryError("unsafe-replay-store", "Explicit absolute replayStorePath is required", provider=provider)
    return path


def _encode_sealed_response(payload: dict[str, Any]) -> bytes:
    try:
        encoded = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
            + b"\n"
        )
    except (TypeError, ValueError, UnicodeError):
        return b'{"ok":false,"error":{"code":"internal-error","message":"Direct Store delivery response could not be encoded"}}\n'
    if len(encoded) > SEALED_RESPONSE_LIMIT:
        return b'{"ok":false,"error":{"code":"response-too-large","message":"Direct Store delivery response exceeded bound"}}\n'
    return encoded


def main_asc_sealed(
    body: bytes,
    *,
    started: float,
    token_provider_factory: Callable[[str, str, bytes], Callable[[], str]] | None = None,
    transport: WireTransport | None = None,
) -> int:
    """Sealed App Store Connect direct-delivery worker entry point."""
    del started
    material: bytes | None = None
    asc_transport = None
    try:
        from .asc_transport import AscCredentialError, AscCredentials, AscTransport, AscTransportError

        envelope, material = _parse_sealed_frame(
            body,
            max_material_bytes=SEALED_ASC_MATERIAL_LIMIT,
            provider="app-store-connect",
        )
        if envelope.get("provider") != "app-store-connect" or envelope.get("phase") not in ("execute", "reconcile"):
            raise DirectDeliveryError(
                "invalid-request",
                "Sealed ASC delivery accepts app-store-connect execute or reconcile only",
                provider="app-store-connect",
            )
        key_id = envelope.get("keyId")
        issuer_id = envelope.get("issuerId")
        if type(key_id) is not str or type(issuer_id) is not str or not key_id or not issuer_id:
            raise DirectDeliveryError(
                "invalid-credentials",
                "App Store Connect Key ID and Issuer ID are required",
                provider="app-store-connect",
            )
        replay_path = (
            _validate_sealed_replay_path(envelope.get("replayStorePath"), provider="app-store-connect")
            if envelope["phase"] == "execute"
            else None
        )
        capability = CapabilityContext(
            store_uploads_enabled=(envelope.get("trustedStoreUploadsEnabled") is True),
            platform_os=sys.platform,
        )
        try:
            if token_provider_factory is not None:
                raw_provider = token_provider_factory(key_id, issuer_id, material)
            else:
                creds = AscCredentials(key_id, issuer_id, material)
                asc_transport = AscTransport(creds)
                raw_provider = asc_transport.bearer_token
        except AscCredentialError:
            raise DirectDeliveryError(
                "invalid-credentials",
                "App Store Connect credentials were refused",
                provider="app-store-connect",
            ) from None
        except AscTransportError:
            raise DirectDeliveryError(
                "auth-failed",
                "App Store Connect authentication setup failed",
                provider="app-store-connect",
            ) from None

        def _token_provider() -> str:
            try:
                return raw_provider()
            except AscCredentialError:
                raise DirectDeliveryError(
                    "invalid-credentials",
                    "App Store Connect credentials were refused",
                    provider="app-store-connect",
                ) from None
            except AscTransportError:
                raise DirectDeliveryError(
                    "auth-failed",
                    "App Store Connect token signing failed",
                    provider="app-store-connect",
                ) from None

        result = _dispatch_core(
            envelope,
            token_provider=_token_provider,
            transport=transport,
            capability=capability,
            replay_store=replay_path,
        )
    except DirectDeliveryError as exc:
        result = {"ok": False, "error": exc.as_dict()}
    except Exception:
        result = {
            "ok": False,
            "error": {
                "code": "internal-error",
                "message": "App Store Connect direct delivery worker failed",
                "provider": "app-store-connect",
            },
        }
    finally:
        material = None
        if asc_transport is not None:
            close_fn = getattr(asc_transport, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
        asc_transport = None
    encoded = _encode_sealed_response(result)
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


def main_play_sealed(
    body: bytes,
    *,
    started: float,
    token_provider_factory: Callable[[str, bytes], Callable[[], str]] | None = None,
    transport: WireTransport | None = None,
) -> int:
    """Sealed Google Play direct-delivery worker entry point."""
    del started
    material: bytes | None = None
    provider_obj = None
    try:
        from .play_dashboard_auth import (
            ADC_LIMIT,
            PLAY_SCOPE,
            AuthError as PlayAuthError,
            PlayDashboardError,
            ProtocolError as PlayProtocolError,
            SERVICE_ACCOUNT_LIMIT,
            build_token_provider,
        )

        envelope, material = _parse_sealed_frame(
            body,
            max_material_bytes=max(SERVICE_ACCOUNT_LIMIT, ADC_LIMIT),
            provider="google-play",
        )
        if envelope.get("provider") != "google-play" or envelope.get("phase") not in ("execute", "reconcile"):
            raise DirectDeliveryError(
                "invalid-request",
                "Sealed Google Play delivery accepts google-play execute or reconcile only",
                provider="google-play",
            )
        auth_mode = envelope.get("authMode")
        if auth_mode not in ("vault", "adc"):
            raise DirectDeliveryError(
                "invalid-credentials",
                "Google Play authMode must be vault or adc",
                provider="google-play",
            )
        if auth_mode == "vault" and len(material) > SERVICE_ACCOUNT_LIMIT:
            raise DirectDeliveryError(
                "invalid-credentials",
                "Google Play vault credential material exceeded bound",
                provider="google-play",
            )
        if auth_mode == "adc" and len(material) > ADC_LIMIT:
            raise DirectDeliveryError(
                "invalid-credentials",
                "Google Play ADC credential material exceeded bound",
                provider="google-play",
            )
        replay_path = (
            _validate_sealed_replay_path(envelope.get("replayStorePath"), provider="google-play")
            if envelope["phase"] == "execute"
            else None
        )
        capability = CapabilityContext(
            store_uploads_enabled=(envelope.get("trustedStoreUploadsEnabled") is True),
            platform_os=sys.platform,
        )
        try:
            if token_provider_factory is not None:
                raw_provider = token_provider_factory(auth_mode, material)
            else:
                provider_obj = build_token_provider(
                    auth_mode,
                    vault_material=material if auth_mode == "vault" else None,
                    adc_credentials=material if auth_mode == "adc" else None,
                )
                raw_provider = lambda: provider_obj.provider((PLAY_SCOPE,))
        except PlayProtocolError:
            raise DirectDeliveryError(
                "invalid-credentials",
                "Google Play credentials were refused",
                provider="google-play",
            ) from None
        except (PlayAuthError, PlayDashboardError):
            raise DirectDeliveryError(
                "auth-failed",
                "Google Play authentication setup failed",
                provider="google-play",
            ) from None

        def _token_provider() -> str:
            try:
                return raw_provider()
            except PlayProtocolError:
                raise DirectDeliveryError(
                    "invalid-credentials",
                    "Google Play credentials were refused",
                    provider="google-play",
                ) from None
            except (PlayAuthError, PlayDashboardError):
                raise DirectDeliveryError(
                    "auth-failed",
                    "Google Play token exchange failed",
                    provider="google-play",
                ) from None

        result = _dispatch_core(
            envelope,
            token_provider=_token_provider,
            transport=transport,
            capability=capability,
            replay_store=replay_path,
        )
    except DirectDeliveryError as exc:
        result = {"ok": False, "error": exc.as_dict()}
    except Exception:
        result = {
            "ok": False,
            "error": {
                "code": "internal-error",
                "message": "Google Play direct delivery worker failed",
                "provider": "google-play",
            },
        }
    finally:
        material = None
        provider_obj = None
    encoded = _encode_sealed_response(result)
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw) > MAX_STDIN_BYTES:
        sys.stdout.write(json.dumps({"ok": False, "error": {"code": "request-too-large", "message": "Input exceeded size bound"}}) + "\n")
        return 1
    try:
        envelope = _safe_json_loads(raw, provider="engine")
    except DirectDeliveryError:
        sys.stdout.write(json.dumps({"ok": False, "error": {"code": "invalid-json", "message": "Request must be valid UTF-8 JSON"}}) + "\n")
        return 1
    result = dispatch(envelope)
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
