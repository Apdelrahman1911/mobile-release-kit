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
from typing import Any, Mapping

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

    try:
        if provider == "google-play":
            client = PlayDirectDelivery(
                token_provider=_token_provider,
                transport=transport,
                replay_store=effective_replay_store,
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
            token_provider=_token_provider,
            transport=transport,
            replay_store=effective_replay_store,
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
            if envelope.get("appStoreVersionId"):
                rec = client.reconcile_version(
                    app_store_version_id=str(envelope["appStoreVersionId"]),
                    expected_version_string=str(envelope.get("expectedVersionString") or ""),
                )
            elif envelope.get("buildUploadId"):
                rec = client.reconcile_build_upload(build_upload_id=str(envelope["buildUploadId"]))
            elif envelope.get("buildId"):
                rec = client.reconcile_build(build_id=str(envelope["buildId"]))
            else:
                raise DirectDeliveryError("missing-reconcile-target", "appStoreVersionId, buildUploadId, or buildId required", provider=provider)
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
