//! Cross-platform Direct Store Delivery Tauri IPC boundary (#79).
//!
//! Implements the shared 5-phase Store delivery contract on macOS, Windows, and
//! Linux: ``preflight -> prepare -> confirm -> execute -> reconcile``.
//!
//! Security & guardrail invariants:
//! * ``#82``: ``Capability::StoreUploads`` is strictly enforced before any
//!   ``execute`` phase.
//! * Google Play defaults to ``track="internal"``; ``track="production"`` is
//!   restricted to ``releaseStatus="draft"`` only and requires separate
//!   production confirmation + exact target echo; ``changesInReviewBehavior``
//!   must be ``ERROR_IF_IN_REVIEW``.
//! * App Store Connect enforces ``releaseType="MANUAL"`` only.
//! * App Store Connect ``ipa-build-upload`` carries ``unverified_until_live_64``
//!   and requires explicit opt-in.
//! * Single-use confirmation digest binds exact artifact SHA-256, provider,
//!   target, and release mode; replay fails closed.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::error::BridgeError;

const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const ASC_BUILD_UPLOAD_VERIFICATION_STATUS: &str = "unverified_until_live_64";
const PLAY_VERIFICATION_STATUS: &str = "cross-platform-rest-ready-awaiting-live-64";

#[derive(Clone, Debug)]
struct PreparedPlan {
    provider: String,
    operation: String,
    app_identifier: String,
    target: String,
    release_mode: String,
    artifact_sha256: Option<String>,
    artifact_bytes: u64,
    confirmation_digest: String,
    requires_production_confirm: bool,
    verification_status: String,
}

#[derive(Clone, Default)]
pub(crate) struct DirectDeliveryState {
    pending: Arc<Mutex<Option<PreparedPlan>>>,
}

fn valid_package(value: &str) -> bool {
    let mut parts = value.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        count += 1;
        let mut chars = part.chars();
        let Some(first) = chars.next() else { return false; };
        if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    count >= 2 && value.len() <= 200
}

fn valid_track(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_asc_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn reject_ancestor_symlinks(path: &Path) -> Result<(), BridgeError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if matches!(component, std::path::Component::Prefix(_) | std::path::Component::RootDir) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Selected artifact path could not be inspected."))?;
        if meta.file_type().is_symlink() {
            return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact path must not traverse symbolic links."));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x0400 != 0 {
                return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact path must not traverse reparse points."));
            }
        }
    }
    Ok(())
}

fn open_regular_no_follow(path: &Path) -> Result<std::fs::File, BridgeError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)
        .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Artifact file could not be opened safely."))?;
    let meta = file.metadata()
        .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Opened artifact metadata unavailable."))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact must be a regular non-symlink file."));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x0400 != 0 {
            return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact must not be a reparse point."));
        }
    }
    Ok(file)
}

fn hash_artifact_file(path_str: &str, expected_ext: &str) -> Result<(String, u64), BridgeError> {
    if path_str.contains('\0') {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact path contains NUL."));
    }
    let path = Path::new(path_str);
    if !path.is_absolute() {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact path must be absolute."));
    }
    let ext_ok = path.extension().and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext));
    if !ext_ok {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact file extension does not match the selected target."));
    }
    reject_ancestor_symlinks(path)?;
    let mut file = open_regular_no_follow(path)?;
    let size = file.metadata()
        .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Artifact metadata could not be read."))?
        .len();
    if size == 0 || size > MAX_ARTIFACT_BYTES {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact file size is outside supported bounds."));
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| BridgeError::new("direct_delivery_invalid_artifact", "Artifact file is unreadable or truncated."))?;
    if &magic[..2] != b"PK" {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact must be a valid ZIP-based bundle (.aab/.apk/.ipa)."));
    }
    let mut hasher = Sha256::new();
    hasher.update(magic);
    let mut buf = [0u8; 256 * 1024];
    let mut total = 4u64;
    loop {
        let n = file.read(&mut buf)
            .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Failed reading artifact bytes."))?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
        total += n as u64;
        if total > MAX_ARTIFACT_BYTES {
            return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact grew past maximum allowed size."));
        }
    }
    let digest = hex_lower(&hasher.finalize());
    Ok((digest, total))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn compute_confirmation_digest(
    provider: &str,
    operation: &str,
    app_id: &str,
    target: &str,
    release_mode: &str,
    artifact_sha256: Option<&str>,
) -> String {
    let canonical = json!({
        "provider": provider,
        "operation": operation,
        "appIdentifier": app_id,
        "target": target,
        "releaseMode": release_mode,
        "artifactSha256": artifact_sha256,
    });
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string().as_bytes());
    hex_lower(&hasher.finalize())
}

pub(crate) fn handle_request(
    state: &DirectDeliveryState,
    request: &Value,
    store_uploads_enabled: bool,
) -> Result<Value, BridgeError> {
    let obj = request.as_object().ok_or_else(BridgeError::invalid)?;
    let provider = obj.get("provider").and_then(Value::as_str).ok_or_else(BridgeError::invalid)?;
    let phase = obj.get("phase").and_then(Value::as_str).ok_or_else(BridgeError::invalid)?;
    if !matches!(provider, "google-play" | "app-store-connect")
        || !matches!(phase, "preflight" | "prepare" | "execute" | "reconcile")
    {
        return Err(BridgeError::invalid());
    }

    let mut blockers: Vec<&'static str> = Vec::new();
    let mut warnings: Vec<&'static str> = Vec::new();
    if !store_uploads_enabled {
        blockers.push("capability-disabled:storeUploads");
    }

    if provider == "google-play" {
        let package_name = obj.get("packageName").and_then(Value::as_str).unwrap_or("");
        let track = obj.get("track").and_then(Value::as_str).unwrap_or("internal");
        let release_status = obj.get("releaseStatus").and_then(Value::as_str).unwrap_or("draft");
        let review_behavior = obj.get("changesInReviewBehavior").and_then(Value::as_str).unwrap_or("ERROR_IF_IN_REVIEW");
        let artifact_kind = obj.get("artifactKind").and_then(Value::as_str).unwrap_or("aab");

        if !valid_package(package_name) { blockers.push("invalid-package-name"); }
        if !valid_track(track) { blockers.push("invalid-track"); }
        if !matches!(release_status, "draft" | "completed" | "inProgress" | "halted") {
            blockers.push("invalid-release-status");
        }
        if track == "production" && release_status != "draft" {
            blockers.push("production-requires-draft-only");
        }
        if review_behavior != "ERROR_IF_IN_REVIEW" {
            blockers.push("forbidden-changes-in-review-behavior");
        }
        if !matches!(artifact_kind, "aab" | "apk") {
            blockers.push("invalid-artifact-kind");
        }
        if track == "production" {
            warnings.push("production-track-draft-only:requires-separate-production-confirmation");
        }

        if phase == "preflight" {
            return Ok(json!({
                "ok": true,
                "phase": "preflight",
                "data": {
                    "provider": provider,
                    "ready": blockers.is_empty(),
                    "blockers": blockers,
                    "warnings": warnings,
                    "verificationStatus": PLAY_VERIFICATION_STATUS,
                    "platformOs": std::env::consts::OS,
                }
            }));
        }
        if !blockers.is_empty() {
            return Err(BridgeError::new("direct_delivery_blocked", &blockers.join(", ")));
        }

        if phase == "prepare" {
            let (sha, size) = match obj.get("artifactPath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(path) => {
                    let (d, sz) = hash_artifact_file(path, artifact_kind)?;
                    (Some(d), sz)
                }
                None => return Err(BridgeError::new("direct_delivery_missing_artifact", "Select a local .aab or .apk file before preparing.")),
            };
            let target = format!("track:{track}");
            let digest = compute_confirmation_digest(provider, "play-bundle-upload", package_name, &target, release_status, sha.as_deref());
            let plan = PreparedPlan {
                provider: provider.into(),
                operation: "play-bundle-upload".into(),
                app_identifier: package_name.into(),
                target: target.clone(),
                release_mode: release_status.into(),
                artifact_sha256: sha.clone(),
                artifact_bytes: size,
                confirmation_digest: digest.clone(),
                requires_production_confirm: track == "production",
                verification_status: PLAY_VERIFICATION_STATUS.into(),
            };
            *state.pending.lock().map_err(|_| BridgeError::protocol())? = Some(plan.clone());
            return Ok(json!({
                "ok": true,
                "phase": "prepare",
                "data": {
                    "provider": plan.provider,
                    "operation": plan.operation,
                    "appIdentifier": plan.app_identifier,
                    "target": plan.target,
                    "releaseMode": plan.release_mode,
                    "artifactSha256": plan.artifact_sha256,
                    "artifactBytes": plan.artifact_bytes,
                    "confirmationDigest": plan.confirmation_digest,
                    "requiresProductionConfirm": plan.requires_production_confirm,
                    "verificationStatus": plan.verification_status,
                }
            }));
        }
    } else {
        let operation = obj.get("operation").and_then(Value::as_str).unwrap_or("");
        let app_id = obj.get("appId").and_then(Value::as_str).unwrap_or("");
        let release_type = obj.get("releaseType").and_then(Value::as_str).unwrap_or("MANUAL");
        let allow_unverified = obj.get("allowUnverifiedBuildUploadsApi").and_then(Value::as_bool).unwrap_or(false);

        if !matches!(operation, "testflight-beta-notes" | "testflight-group-assign" | "app-store-version-manual-draft" | "ipa-build-upload") {
            blockers.push("invalid-operation");
        }
        if !valid_asc_id(app_id) { blockers.push("invalid-app-id"); }
        if release_type != "MANUAL" { blockers.push("automatic-release-refused:manual-only"); }
        let mut verification_status = PLAY_VERIFICATION_STATUS;
        if operation == "ipa-build-upload" {
            verification_status = ASC_BUILD_UPLOAD_VERIFICATION_STATUS;
            warnings.push("asc-build-uploads-api-4.1-unverified-until-live-64:use-macos-transporter-or-github-workflow-for-production");
            if !allow_unverified {
                blockers.push("unverified-build-uploads-api-opt-in-required");
            }
            blockers.push("ipa-build-upload-not-implemented");
        }

        if phase == "preflight" {
            return Ok(json!({
                "ok": true,
                "phase": "preflight",
                "data": {
                    "provider": provider,
                    "ready": blockers.is_empty(),
                    "blockers": blockers,
                    "warnings": warnings,
                    "verificationStatus": verification_status,
                    "platformOs": std::env::consts::OS,
                }
            }));
        }
        if !blockers.is_empty() {
            return Err(BridgeError::new("direct_delivery_blocked", &blockers.join(", ")));
        }

        if phase == "prepare" {
            let (sha, size) = if operation == "ipa-build-upload" {
                match obj.get("artifactPath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    Some(path) => {
                        let (d, sz) = hash_artifact_file(path, "ipa")?;
                        (Some(d), sz)
                    }
                    None => return Err(BridgeError::new("direct_delivery_missing_artifact", "Select a local .ipa file before preparing.")),
                }
            } else {
                (None, 0)
            };
            let version_string = obj.get("versionString").and_then(Value::as_str).unwrap_or("1.0.0");
            let platform_name = obj.get("platformName").and_then(Value::as_str).unwrap_or("IOS");
            let target = match operation {
                "app-store-version-manual-draft" => format!("app-store-version:{platform_name}:{version_string}"),
                "testflight-beta-notes" => format!("testflight-localization:{}", obj.get("betaLocalizationId").and_then(Value::as_str).unwrap_or("pending")),
                "testflight-group-assign" => format!("testflight-group:{}", obj.get("betaGroupId").and_then(Value::as_str).unwrap_or("pending")),
                _ => "build-upload:ipa".into(),
            };
            let requires_prod = operation == "app-store-version-manual-draft";
            let digest = compute_confirmation_digest(provider, operation, app_id, &target, "MANUAL", sha.as_deref());
            let plan = PreparedPlan {
                provider: provider.into(),
                operation: operation.into(),
                app_identifier: app_id.into(),
                target: target.clone(),
                release_mode: "MANUAL".into(),
                artifact_sha256: sha.clone(),
                artifact_bytes: size,
                confirmation_digest: digest.clone(),
                requires_production_confirm: requires_prod,
                verification_status: verification_status.into(),
            };
            *state.pending.lock().map_err(|_| BridgeError::protocol())? = Some(plan.clone());
            return Ok(json!({
                "ok": true,
                "phase": "prepare",
                "data": {
                    "provider": plan.provider,
                    "operation": plan.operation,
                    "appIdentifier": plan.app_identifier,
                    "target": plan.target,
                    "releaseMode": plan.release_mode,
                    "artifactSha256": plan.artifact_sha256,
                    "artifactBytes": plan.artifact_bytes,
                    "confirmationDigest": plan.confirmation_digest,
                    "requiresProductionConfirm": plan.requires_production_confirm,
                    "verificationStatus": plan.verification_status,
                }
            }));
        }
    }

    if phase == "execute" {
        if !store_uploads_enabled {
            return Err(BridgeError::new("capability_disabled", "This action is restricted in Settings."));
        }
        let expected = obj.get("confirmationDigest").and_then(Value::as_str).unwrap_or("");
        let explicit = obj.get("explicitConfirm").and_then(Value::as_bool).unwrap_or(false);
        let prod_confirm = obj.get("productionConfirm").and_then(Value::as_bool).unwrap_or(false);
        let prod_echo = obj.get("productionTargetEcho").and_then(Value::as_str).unwrap_or("");

        let mut slot = state.pending.lock().map_err(|_| BridgeError::protocol())?;
        let plan = slot.take().ok_or_else(|| {
            BridgeError::new("direct_delivery_unprepared", "Prepare a direct delivery plan before executing.")
        })?;
        let req_app_id = if provider == "google-play" {
            obj.get("packageName").and_then(Value::as_str).unwrap_or("")
        } else {
            obj.get("appId").and_then(Value::as_str).unwrap_or("")
        };
        if plan.provider != provider || plan.app_identifier != req_app_id {
            return Err(BridgeError::new("direct_delivery_confirmation_mismatch", "Prepared delivery plan does not match the active app or provider."));
        }
        if !explicit || expected != plan.confirmation_digest {
            return Err(BridgeError::new("direct_delivery_confirmation_mismatch", "Explicit confirmation matching the prepared digest is required."));
        }
        if plan.requires_production_confirm && (!prod_confirm || prod_echo != plan.target) {
            return Err(BridgeError::new("direct_delivery_production_confirm_required", "Production draft execution requires separate confirmation echoing the exact target."));
        }
        return Err(BridgeError::new(
            "direct_delivery_credentials_required",
            "Live Store upload requires assigned Store credentials from Signing & accounts (verified against a real account in #64). Run mobile-release deliver with --credentials-stdin for direct CLI upload.",
        ));
    }

    // phase == "reconcile"
    Err(BridgeError::new(
        "direct_delivery_credentials_required",
        "Live Store reconciliation requires assigned Store credentials from Signing & accounts.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn play_preflight_blocks_disabled_capability_and_production_non_draft() {
        let state = DirectDeliveryState::default();
        let res = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "preflight",
            "packageName": "com.example.app",
            "track": "production",
            "releaseStatus": "completed"
        }), false).unwrap();
        assert_eq!(res["data"]["ready"], false);
        let blockers = res["data"]["blockers"].as_array().unwrap();
        assert!(blockers.iter().any(|b| b == "capability-disabled:storeUploads"));
        assert!(blockers.iter().any(|b| b == "production-requires-draft-only"));
    }

    #[test]
    fn asc_preflight_enforces_manual_and_unverified_ipa_opt_in() {
        let state = DirectDeliveryState::default();
        let res = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "preflight",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "releaseType": "AFTER_APPROVAL",
            "allowUnverifiedBuildUploadsApi": false
        }), true).unwrap();
        assert_eq!(res["data"]["ready"], false);
        assert_eq!(res["data"]["verificationStatus"], ASC_BUILD_UPLOAD_VERIFICATION_STATUS);
        let blockers = res["data"]["blockers"].as_array().unwrap();
        assert!(blockers.iter().any(|b| b == "automatic-release-refused:manual-only"));
        assert!(blockers.iter().any(|b| b == "unverified-build-uploads-api-opt-in-required"));
    }

    #[test]
    fn prepare_and_single_use_execute_confirmation_enforced() {
        let state = DirectDeliveryState::default();
        let prep = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "testflight-beta-notes",
            "appId": "123456789",
            "betaLocalizationId": "loc-1"
        }), true).unwrap();
        let digest = prep["data"]["confirmationDigest"].as_str().unwrap().to_string();
        assert_eq!(digest.len(), 64);

        // Wrong digest fails and consumes single-use plan
        let err = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "testflight-beta-notes",
            "appId": "123456789",
            "confirmationDigest": "0".repeat(64),
            "explicitConfirm": true
        }), true).unwrap_err();
        assert_eq!(err.code, "direct_delivery_confirmation_mismatch");

        // Replay fails closed because plan was consumed
        let err2 = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "testflight-beta-notes",
            "appId": "123456789",
            "confirmationDigest": digest,
            "explicitConfirm": true
        }), true).unwrap_err();
        assert_eq!(err2.code, "direct_delivery_unprepared");
    }
}
