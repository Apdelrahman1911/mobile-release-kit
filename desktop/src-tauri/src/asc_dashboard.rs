//! Ready-to-wire App Store Connect dashboard owner and its bounded worker.
//!
//! This module is intentionally self-contained. It owns the renderer-visible
//! frame (exactly ``{"request":{"operation","args"}}``), a closed operation and
//! argument allowlist, mutation confirmation, one fixed one-shot worker
//! invocation and the bounded/sanitized response envelope. It does not resolve
//! a runtime, read an environment variable, inspect the current directory,
//! choose a saved credential path, or read a private key from the renderer.
//!
//! # External registration requirement
//!
//! This module is not active by itself. Building or testing it does not make
//! the command invocable. The actual signed installed runtime owner must do all
//! of the following when that owner is ready:
//!
//! 1. Implement [`Owner`] with the original document binding. `material()` must
//!    run the original passive document gate and the original selected `AscP8`
//!    assignment/currentness lookup for the active context. It must not select
//!    the first assignment by kind, inspect renderer input, read an environment
//!    map, argv or a saved path, or retain the key after the call.
//!    `runtime()` must return a [`SealedRuntime`] constructed from the runtime
//!    that the signed installed runtime owner already admitted; it must not
//!    fall back to a development, ambient or user-selected Python/core.
//! 2. Manage [`NativeState`] in that owner's Tauri setup:
//!    ``app.manage(asc_dashboard::NativeState::new(Arc::new(owner)));``.
//! 3. Register this exact command in the shell's ``generate_handler!``:
//!    ``crate::asc_dashboard::asc_dashboard``.
//! 4. Add ``"asc_dashboard"`` to ``desktop/src-tauri/build.rs`` `COMMANDS` and
//!    ``"allow-asc-dashboard"`` to ``desktop/src-tauri/capabilities/main.json``
//!    in the same change that activates the owner.
//!
//! The sealed runtime layout is fixed by [`SealedRuntime::new`]:
//! ``<cwd>/python/bin/python3`` (or ``<cwd>/python/python.exe`` on Windows),
//! ``<cwd>/asc_dashboard_bootstrap.py`` and ``<cwd>/core.zip``. The installed
//! owner's core must actually contain
//! ``mobile_release._desktop_asc_dashboard_engine``; packaging that bootstrap
//! and core remains the installed owner's release responsibility. There is no
//! development or ambient fallback in this module.
//!
//! The Python worker side is ``desktop/asc_dashboard_bootstrap.py`` plus
//! ``src/mobile_release/_desktop_asc_dashboard_engine.py``. The worker receives
//! the selected key, key ID and issuer ID only on stdin, and returns at most
//! [`MAX_ITEMS`] rows inside the [`RESPONSE_LIMIT`] byte budget.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::error::BridgeError;
use crate::dashboard_boundary::{fingerprint, Fingerprint, PreparedReply};

pub(crate) const REQUEST_LIMIT: usize = 64 * 1024;
pub(crate) const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ITEMS: usize = 2000;
pub(crate) const WORK_SECONDS: u64 = 90;
pub(crate) const STDERR_LIMIT: usize = 64 * 1024;
const PRIVATE_KEY_LIMIT: usize = 16 * 1024;
const MAX_PAGES: u64 = 10;
const MAX_REVIEW_BODY_CHARS: usize = 5970;
const MAX_ADDRESS_BYTES: usize = 16 * 1024;
const MAX_ITEM_DEPTH: usize = 10;
const MAX_ITEM_NODES: usize = 5000;
const MAX_ITEM_FIELDS: usize = 200;
const MAX_STRING_CHARS: usize = 16_384;
const MAX_WIRE_NODES: usize = 4096;
const MAX_WIRE_DEPTH: usize = 16;
#[cfg(feature = "desktop-shell")]
const MAIN_WINDOW: &str = "main";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) operation: String,
    pub(crate) args: Map<String, Value>,
}

/// Key material copied from the original asset session only for one worker run.
/// Drop zeroizes the scalar buffer; no serialization or payload Debug exists.
pub(crate) struct Material {
    key_id: String,
    issuer_id: String,
    private_key: Zeroizing<Vec<u8>>,
    selection: Fingerprint,
}

impl Material {
    pub(crate) fn new(key_id: String, issuer_id: String, private_key: Vec<u8>, selection: Fingerprint) -> Result<Self, BridgeError> {
        if key_id.len() != 10 || !key_id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || issuer_id.len() != 36
            || !issuer_id.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) { byte == b'-' } else { byte.is_ascii_hexdigit() }
            })
            || private_key.is_empty() || private_key.len() > PRIVATE_KEY_LIMIT
        {
            return Err(invalid());
        }
        Ok(Self { key_id, issuer_id, selection, private_key: Zeroizing::new(private_key) })
    }

    pub(crate) fn key_id(&self) -> &str { &self.key_id }
    pub(crate) fn issuer_id(&self) -> &str { &self.issuer_id }
    pub(crate) fn private_key(&self) -> &[u8] { self.private_key.as_slice() }
}

impl std::fmt::Debug for Material {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Material(private)")
    }
}

/// Runtime paths admitted by the signed installed runtime owner.
///
/// The constructor checks the layout. The owner authenticates the runtime
/// and keeps it valid for the lifetime of the worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedRuntime {
    python: PathBuf,
    bootstrap: PathBuf,
    core: PathBuf,
    cwd: PathBuf,
}

fn expected_python(cwd: &Path) -> PathBuf {
    #[cfg(windows)]
    { cwd.join("python").join("python.exe") }
    #[cfg(not(windows))]
    { cwd.join("python").join("bin").join("python3") }
}

impl SealedRuntime {
    pub(crate) fn new(python: PathBuf, bootstrap: PathBuf, core: PathBuf, cwd: PathBuf)
        -> Result<Self, BridgeError> {
        if !python.is_absolute() || !bootstrap.is_absolute() || !core.is_absolute() || !cwd.is_absolute()
            || python != expected_python(&cwd)
            || bootstrap.file_name() != Some(OsStr::new("asc_dashboard_bootstrap.py"))
            || core.file_name() != Some(OsStr::new("core.zip"))
            || bootstrap.parent() != Some(cwd.as_path())
            || core.parent() != Some(cwd.as_path())
        {
            return Err(unavailable());
        }
        Ok(Self { python, bootstrap, core, cwd })
    }

    pub(crate) fn to_verified_runtime(&self) -> crate::runtime::VerifiedRuntime {
        crate::runtime::VerifiedRuntime {
            python: self.python.clone(),
            bootstrap: self.bootstrap.clone(),
            core: self.core.clone(),
            cwd: self.cwd.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn cwd(&self) -> &Path { &self.cwd }
}

/// Trusted native handoff implemented by the signed installed runtime owner.
///
/// Both methods are called only after the renderer frame has been accepted.
/// `material()` is called before `runtime()`, so a missing/stale document never
/// selects or spawns a runtime.
pub(crate) trait Owner: Send + Sync {
    fn material(&self) -> Result<Material, BridgeError>;
    fn runtime(&self) -> Result<SealedRuntime, BridgeError>;
    fn store_uploads_enabled(&self) -> bool { true }
}

pub(crate) struct NativeState {
    approval: tokio::sync::Mutex<PreparedReply>,
    owner: Arc<dyn Owner>,
}

impl NativeState {
    pub(crate) fn new(owner: Arc<dyn Owner>) -> Self { Self { owner, approval: Default::default() } }
}

pub(crate) fn invalid() -> BridgeError {
    BridgeError::new("asc_dashboard_invalid", "The App Store Connect dashboard request is invalid.")
}

pub(crate) fn unavailable() -> BridgeError {
    BridgeError::new("asc_dashboard_unavailable",
        "The App Store Connect dashboard requires the original selected key and a qualified installed runtime.")
}

pub(crate) fn failed() -> BridgeError {
    BridgeError::new("asc_dashboard_failed", "The App Store Connect dashboard worker did not complete.")
}

pub(crate) fn timed_out() -> BridgeError {
    BridgeError::new("asc_dashboard_timeout", "The App Store Connect dashboard worker exceeded its bounded time.")
}

/// Safe bridge-shaped failure for owner/runtime/worker errors. Provider body,
/// key material, paths and process detail never enter this envelope.
pub(crate) fn error_value(error: &BridgeError) -> Value {
    serde_json::json!({"ok": false, "error": {"code": error.code, "message": error.message}})
}

pub(crate) enum RequestInput<'a> {
    Json(&'a Value),
    Raw(&'a [u8]),
}

impl RequestInput<'_> {
    fn parse(self) -> Result<Request, BridgeError> {
        match self {
            Self::Json(value) => parse_request(value),
            Self::Raw(bytes) => raw_request(bytes).and_then(|value| parse_request(&value)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgKind { Id, Vendor, Pages, ReviewBody, JsonBody, Confirmation }

struct OperationSpec {
    operation: &'static str,
    args: &'static [(&'static str, ArgKind)],
}

const OPERATIONS: &[OperationSpec] = &[
    OperationSpec { operation: "apps", args: &[("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "versions", args: &[
        ("appId", ArgKind::Id), ("versionId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "localizations", args: &[
        ("versionId", ArgKind::Id), ("localizationId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "appInfos", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "availability", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "pricing", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "screenshots", args: &[
        ("appId", ArgKind::Id), ("versionId", ArgKind::Id), ("localizationId", ArgKind::Id),
        ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "previews", args: &[
        ("appId", ArgKind::Id), ("versionId", ArgKind::Id), ("localizationId", ArgKind::Id),
        ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "builds", args: &[
        ("appId", ArgKind::Id), ("buildId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "betaGroups", args: &[
        ("appId", ArgKind::Id), ("groupId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "testers", args: &[
        ("appId", ArgKind::Id), ("groupId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "reviews", args: &[
        ("appId", ArgKind::Id), ("reviewId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "prepareResponse", args: &[
        ("reviewId", ArgKind::Id), ("body", ArgKind::ReviewBody)] },
    OperationSpec { operation: "submitResponse", args: &[
        ("reviewId", ArgKind::Id), ("responseId", ArgKind::Id), ("body", ArgKind::ReviewBody),
        ("confirmed", ArgKind::Confirmation)] },
    OperationSpec { operation: "prepareDelete", args: &[("responseId", ArgKind::Id)] },
    OperationSpec { operation: "deleteResponse", args: &[
        ("responseId", ArgKind::Id), ("confirmed", ArgKind::Confirmation)] },
    OperationSpec { operation: "purchases", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "subscriptionGroups", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "subscriptions", args: &[
        ("appId", ArgKind::Id), ("groupId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "sales", args: &[
        ("vendorNumber", ArgKind::Vendor), ("body", ArgKind::JsonBody), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "analyticsRequests", args: &[
        ("appId", ArgKind::Id), ("requestId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "analyticsReports", args: &[
        ("requestId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "analyticsInstances", args: &[
        ("reportId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "analyticsSegments", args: &[
        ("instanceId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "metrics", args: &[
        ("appId", ArgKind::Id), ("buildId", ArgKind::Id), ("body", ArgKind::JsonBody),
        ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "diagnostics", args: &[
        ("appId", ArgKind::Id), ("buildId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
    OperationSpec { operation: "capabilities", args: &[
        ("appId", ArgKind::Id), ("maxPages", ArgKind::Pages)] },
];

const ALIASES: &[(&str, &str)] = &[
    ("app_id", "appId"), ("version_id", "versionId"), ("localization_id", "localizationId"),
    ("build_id", "buildId"), ("group_id", "groupId"), ("request_id", "requestId"),
    ("report_id", "reportId"), ("instance_id", "instanceId"), ("review_id", "reviewId"),
    ("response_id", "responseId"), ("vendor_number", "vendorNumber"), ("max_pages", "maxPages"),
];

fn operation(operation: &str) -> Option<&'static OperationSpec> {
    OPERATIONS.iter().find(|spec| spec.operation == operation)
}

fn canonical(name: &str) -> &str {
    ALIASES.iter().find(|(alias, _)| *alias == name).map_or(name, |(_, value)| *value)
}

/// Strict outer bridge shape: exactly ``{"request":{"operation","args"}}``.
pub(crate) fn raw_request(bytes: &[u8]) -> Result<Value, BridgeError> {
    if !(1..=REQUEST_LIMIT).contains(&bytes.len()) {
        return Err(invalid());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if !wire_bounded(&value, 0, &mut 0) {
        return Err(invalid());
    }
    Ok(value)
}

pub(crate) fn parse_request(value: &Value) -> Result<Request, BridgeError> {
    if !wire_bounded(value, 0, &mut 0) {
        return Err(invalid());
    }
    let outer = value.as_object().filter(|object| object.len() == 1 && object.contains_key("request"))
        .ok_or_else(invalid)?;
    let inner = outer.get("request").and_then(Value::as_object)
        .filter(|object| object.len() == 2 && object.contains_key("operation") && object.contains_key("args"))
        .ok_or_else(invalid)?;
    let name = inner.get("operation").and_then(Value::as_str)
        .filter(|operation| !operation.is_empty() && operation.len() <= 80
            && operation.is_ascii() && operation.bytes().enumerate().all(|(index, byte)| {
                if index == 0 { byte.is_ascii_alphabetic() }
                else { byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' }
            }))
        .ok_or_else(invalid)?;
    let spec = operation(name).ok_or_else(invalid)?;
    let values = inner.get("args").and_then(Value::as_object).ok_or_else(invalid)?;
    let mut args = Map::new();
    for (key, value) in values {
        let name = canonical(key);
        let (_, kind) = spec.args.iter().find(|(allowed, _)| *allowed == name)
            .ok_or_else(invalid)?;
        if args.contains_key(name) || forbidden_key(key) || forbidden_keys(value) {
            return Err(invalid());
        }
        validate_arg(kind, value)?;
        args.insert(name.to_owned(), value.clone());
    }
    if spec.operation == "prepareDelete" && !args.contains_key("responseId") { return Err(invalid()); }
    if spec.operation == "submitResponse" {
        if args.get("confirmed") != Some(&Value::Bool(true))
            || !args.contains_key("reviewId") || !args.contains_key("body")
        {
            return Err(invalid());
        }
    } else if spec.operation == "deleteResponse" {
        if args.get("confirmed") != Some(&Value::Bool(true)) || !args.contains_key("responseId") {
            return Err(invalid());
        }
    } else if spec.operation == "prepareResponse"
        && (!args.contains_key("reviewId") || !args.contains_key("body"))
    {
        return Err(invalid());
    }
    let encoded = serde_json::to_vec(&Value::Object(args.clone())).map_err(|_| invalid())?;
    if encoded.len() > REQUEST_LIMIT / 2 {
        return Err(invalid());
    }
    Ok(Request { operation: spec.operation.to_owned(), args })
}

fn validate_arg(kind: &ArgKind, value: &Value) -> Result<(), BridgeError> {
    match kind {
        ArgKind::Id => {
            let text = value.as_str().ok_or_else(invalid)?;
            if !valid_id(text) {
                return Err(invalid());
            }
        }
        ArgKind::Vendor => {
            let text = value.as_str().ok_or_else(invalid)?;
            if !(1..=32).contains(&text.len())
                || !text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(invalid());
            }
        }
        ArgKind::Pages => {
            let pages = value.as_u64().ok_or_else(invalid)?;
            if !(1..=MAX_PAGES).contains(&pages) {
                return Err(invalid());
            }
        }
        ArgKind::ReviewBody => validate_review_body(value)?,
        ArgKind::JsonBody => validate_json_body(value)?,
        ArgKind::Confirmation => {
            if value.as_bool() != Some(true) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn valid_id(text: &str) -> bool {
    !text.is_empty() && text.len() <= 128 && text.is_ascii()
        && text.bytes().enumerate().all(|(index, byte)| {
            if index == 0 { byte.is_ascii_alphanumeric() }
            else { byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' }
        })
}

fn validate_review_body(value: &Value) -> Result<(), BridgeError> {
    let text = match value {
        Value::String(text) => text.as_str(),
        Value::Object(object) if object.len() == 1 => ["responseBody", "body", "text"].iter()
            .find_map(|key| object.get(*key)).and_then(Value::as_str)
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REVIEW_BODY_CHARS
        || text.chars().any(|character| (character as u32) < 32 && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_json_body(value: &Value) -> Result<(), BridgeError> {
    let object = value.as_object().ok_or_else(invalid)?;
    let encoded = serde_json::to_vec(object).map_err(|_| invalid())?;
    if encoded.len() > MAX_ADDRESS_BYTES || !body_bounded(value, 0, &mut 0) {
        return Err(invalid());
    }
    Ok(())
}

fn body_bounded(value: &Value, depth: usize, nodes: &mut usize) -> bool {
    *nodes += 1;
    if *nodes > MAX_ITEM_NODES || depth > MAX_ITEM_DEPTH {
        return false;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => text.chars().count() <= MAX_STRING_CHARS,
        Value::Array(items) => items.len() <= MAX_ITEM_FIELDS
            && items.iter().all(|item| body_bounded(item, depth + 1, nodes)),
        Value::Object(object) => object.len() <= MAX_ITEM_FIELDS
            && object.iter().all(|(key, item)| key.len() <= 128 && body_bounded(item, depth + 1, nodes)),
    }
}

fn forbidden_key(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(),
        "path" | "url" | "uri" | "executable" | "command" | "argv" | "file"
            | "key" | "keypath" | "privatekey" | "keyid" | "issuer" | "issuerid"
            | "token" | "authorization" | "secret" | "password"
            | "cwd" | "basedir" | "env" | "environment")
}

fn forbidden_keys(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, value)| forbidden_key(key) || forbidden_keys(value)),
        Value::Array(items) => items.iter().any(forbidden_keys),
        _ => false,
    }
}

fn wire_bounded(value: &Value, depth: usize, nodes: &mut usize) -> bool {
    *nodes += 1;
    if *nodes > MAX_WIRE_NODES || depth > MAX_WIRE_DEPTH {
        return false;
    }
    match value {
        Value::Array(items) => items.len() <= 128
            && items.iter().all(|item| wire_bounded(item, depth + 1, nodes)),
        Value::Object(object) => object.len() <= 128
            && object.iter().all(|(key, item)| key.len() <= 128 && wire_bounded(item, depth + 1, nodes)),
        Value::String(text) => text.len() <= REQUEST_LIMIT,
        _ => true,
    }
}

/// Worker envelopes are exactly ``{ok,data:{items,hasMore}}`` or
/// ``{ok,error:{code,message,retryAfter?}}``. No provider body or unknown field
/// reaches the renderer.
pub(crate) fn validate_response(value: &Value) -> Result<(), BridgeError> {
    let outer = value.as_object().filter(|object| object.len() == 2).ok_or_else(BridgeError::protocol)?;
    match outer.get("ok").and_then(Value::as_bool) {
        Some(true) => {
            if outer.contains_key("error") { return Err(BridgeError::protocol()); }
            let data = outer.get("data").and_then(Value::as_object)
                .filter(|data| data.len() == 2)
                .ok_or_else(BridgeError::protocol)?;
            let items = data.get("items").and_then(Value::as_array).ok_or_else(BridgeError::protocol)?;
            if items.len() > MAX_ITEMS || data.get("hasMore").and_then(Value::as_bool).is_none() {
                return Err(BridgeError::protocol());
            }
            for item in items {
                let row = item.as_object().ok_or_else(BridgeError::protocol)?;
                if row.get("id").and_then(Value::as_str).is_none_or(|id| {
                    id.is_empty() || id.chars().count() > 128
                        || id.chars().any(|character| character.is_control() || character.is_whitespace())
                }) || !body_bounded(item, 0, &mut 0) {
                    return Err(BridgeError::protocol());
                }
            }
            Ok(())
        }
        Some(false) => {
            if outer.contains_key("data") { return Err(BridgeError::protocol()); }
            let error = outer.get("error").and_then(Value::as_object)
                .filter(|error| (2..=3).contains(&error.len())
                    && error.contains_key("code") && error.contains_key("message")
                    && error.keys().all(|key| matches!(key.as_str(), "code" | "message" | "retryAfter")))
                .ok_or_else(BridgeError::protocol)?;
            safe_code(error.get("code").and_then(Value::as_str))
                .then_some(()).ok_or_else(BridgeError::protocol)?;
            let message = error.get("message").and_then(Value::as_str).ok_or_else(BridgeError::protocol)?;
            if message.is_empty() || message.chars().count() > 1024
                || message.chars().any(char::is_control)
            {
                return Err(BridgeError::protocol());
            }
            if let Some(retry) = error.get("retryAfter") {
                let seconds = retry.as_u64().ok_or_else(BridgeError::protocol)?;
                if seconds > 86_400 {
                    return Err(BridgeError::protocol());
                }
            }
            Ok(())
        }
        None => Err(BridgeError::protocol()),
    }
}

fn row_fields(shape: &str) -> &'static str {
    match shape {
        "apps" | "app" => "id type name bundleId sku primaryLocale contentRightsDeclaration isOrEverWasMadeForKids appStoreIcon builds appStoreVersions buildsIds buildsCount appStoreVersionsIds appStoreVersionsCount latestBuild latestBuildId latestBuildVersion latestBuildState liveVersion liveVersionId liveVersionString liveVersionState status versionString appStoreState platform iconUrl icon portfolioDetail",
        "versions" | "appStoreVersions" | "liveVersion" => "id type platform versionString appStoreState appVersionState copyright reviewType releaseType earliestReleaseDate downloadable createdDate build buildId appStoreVersionLocalizations appStoreVersionLocalizationsIds appStoreVersionLocalizationsCount",
        "localizations" | "appStoreVersionLocalizations" => "id type locale description keywords marketingUrl promotionalText supportUrl whatsNew appScreenshotSets appPreviewSets",
        "appInfos" => "id type appStoreState state appStoreAgeRating australiaAgeRating brazilAgeRating brazilAgeRatingV2 franceAgeRating koreaAgeRating appInfoLocalizations primaryCategory primaryCategoryId secondaryCategory secondaryCategoryId",
        "appInfoLocalizations" => "id type locale name subtitle privacyPolicyUrl privacyPolicyText privacyChoicesUrl",
        "availability" => "id type availableInNewTerritories territoryAvailabilities territoryCount availableTerritories territories",
        "territoryAvailabilities" => "id type available releaseDate preOrderEnabled preOrderPublishDate contentStatuses territoryCode territoryId",
        "pricing" => "id type prices priceCount manualPrices automaticPrices baseTerritory baseTerritoryId baseTerritoryCode baseTerritoryCurrency pricePointIds customerPrice",
        "prices" | "manualPrices" | "automaticPrices" => "id type manual startDate endDate appPricePoint appPricePointId territory territoryId territoryCode customerPrice",
        "territory" | "baseTerritory" | "appPricePoint" => "id type currency customerPrice",
        "screenshots" | "previews" | "appScreenshotSets" | "appPreviewSets" | "appScreenshots" | "appPreviews" => "id type screenshotDisplayType previewType screenshots screenshotsCount screenshotCount appScreenshotsCount previews previewsCount previewCount appPreviewsCount appScreenshots appPreviews fileName fileSize imageAsset assetToken assetType previewFrameTimeCode mimeType videoUrl sourceFileChecksum localizationId deviceType fileUrl imageUrl",
        "builds" | "build" | "latestBuild" => "id type version uploadedDate expirationDate expired minOsVersion lsMinimumSystemVersion computedMinMacOsVersion computedMinVisionOsVersion processingState buildAudienceType usesNonExemptEncryption preReleaseVersion preReleaseVersionId preReleaseVersionString buildBetaDetail betaDetail betaAppReviewSubmission review betaBuildLocalizations notes icons warnings iconUrl whatsNew notesLocales betaBuildLocalizationsCount",
        "preReleaseVersion" => "id type version platform",
        "buildBetaDetail" | "betaDetail" => "id type autoNotifyEnabled internalBuildState externalBuildState",
        "betaAppReviewSubmission" | "review" => "id type betaReviewState submittedDate",
        "betaBuildLocalizations" | "notes" => "id type whatsNew locale",
        "icons" | "appStoreIcon" => "id type iconAsset iconType masked name",
        "iconAsset" | "imageAsset" => "templateUrl width height",
        "warnings" => "code",
        "betaGroups" => "id type name createdDate isInternalGroup hasAccessToAllBuilds publicLinkEnabled publicLinkId publicLinkLimitEnabled publicLinkLimit publicLink feedbackEnabled app builds buildsCount betaTesters betaTestersCount testerCount buildCount",
        "testers" | "betaTesters" => "id type firstName lastName email inviteType state apps betaGroups builds appsIds appsCount betaGroupsIds betaGroupsCount buildsIds buildsCount displayName groupIds appIds groupCount appCount buildCount summary",
        "summary" => "state inviteType groups apps builds",
        "reviews" => "id type rating title body reviewerNickname createdDate territory response responseId hasResponse responseBody responseState",
        "response" | "submitResponse" => "id type responseBody lastModifiedDate state reviewId submitted",
        "deleteResponse" => "id responseId deleted",
        "purchases" => "id type name productId inAppPurchaseType state reviewNote familySharable contentHosting",
        "subscriptionGroups" => "id type referenceName subscriptions subscriptionsCount subscriptionCount",
        "subscriptions" => "id type name productId familySharable state subscriptionPeriod reviewNote groupLevel groupId groupName",
        "sales" => "id rowNumber reportType provider providerCountry sku developer title version productTypeIdentifier units developerProceeds beginDate endDate customerCurrency countryCode currencyOfProceeds appleIdentifier customerPrice promoCode parentIdentifier subscription period category device supportedPlatforms proceedsReason preservedPricing client orderType",
        "analyticsRequests" => "id type accessType stoppedDueToInactivity",
        "analyticsReports" => "id type name category",
        "analyticsInstances" => "id type granularity processingDate",
        "analyticsSegments" => "id type checksum sizeInBytes url",
        "metrics" => "id platform metricCategory version metrics insights identifier name type metric unit value datasets dataPoints count average percentile latestValue p50",
        "datasets" => "filterCriteria points",
        "filterCriteria" => "device deviceType platform percentile deviceFamily",
        "unit" => "identifier symbol name",
        "points" | "dataPoints" => "version value count average percentile",
        "insights" => "identifier unit value metricCategory metrics",
        "diagnostics" => "id type diagnosticType signature weight insight",
        "capabilities" => "id name operation label description kind roles roleSource consoleLinks limitations requiresConfirmation supported endpoints consoleUrl",
        "consoleLinks" => "label url",
        _ => "",
    }
}

fn reply_text(request: &Request) -> &str {
    let body = &request.args["body"];
    body.as_str().or_else(|| body.as_object()?.values().next()?.as_str())
        .expect("validated review body")
}

fn project_response(mut value: Value, request: &Request) -> Result<Value, BridgeError> {
    validate_response(&value)?;
    crate::dashboard_boundary::inspect(&value, 0)?;
    if value["ok"] == false {
        let error = &mut value["error"];
        if !matches!(error["code"].as_str(), Some("unauthorized" | "forbidden" | "not_found" |
            "rate_limited" | "rate-limited" | "review-response-conflict" | "invalid_credentials" |
            "invalid_request" | "invalid_response" | "response_too_large" | "redirect_refused" |
            "network_error" | "timeout" | "asc_transport_error" | "http_error" | "closed" |
            "clock_error" | "internal_error" | "protocol_error")) {
            error["code"] = Value::from("asc_dashboard_failed");
        }
        error["message"] = Value::from("The App Store Connect request did not complete.");
    } else if request.operation == "prepareResponse" {
        let id = &request.args["reviewId"];
        let expected = serde_json::json!({"ok":true,"data":{"hasMore":false,"items":[{
            "id":id,"reviewId":id,"method":"POST","path":"/v1/customerReviewResponses",
            "preview":true,"requiresConfirmation":true,"review":{"id":id},
            "body":{"data":{"type":"customerReviewResponses","attributes":{"responseBody":reply_text(request).trim()},
                "relationships":{"review":{"data":{"type":"customerReviews","id":id}}}}}
        }]}});
        if value != expected { return Err(BridgeError::protocol()); }
    } else {
        let items = value["data"]["items"].as_array().expect("validated page");
        match request.operation.as_str() {
            "submitResponse" if items.len() != 1 || items[0]["reviewId"] != request.args["reviewId"]
                || items[0]["submitted"] != true => return Err(BridgeError::protocol()),
            "deleteResponse" if items.len() != 1 || items[0]["responseId"] != request.args["responseId"]
                || items[0]["id"] != request.args["responseId"] || items[0]["deleted"] != true =>
                return Err(BridgeError::protocol()),
            _ => (),
        }
        for item in value["data"]["items"].as_array_mut().expect("validated page") {
            crate::dashboard_boundary::project(item, &request.operation, row_fields);
        }
    }
    Ok(value)
}

fn safe_code(value: Option<&str>) -> bool {
    value.is_some_and(|code| {
        !code.is_empty() && code.len() <= 64 && code.is_ascii()
            && code.bytes().enumerate().all(|(index, byte)| {
                if index == 0 { byte.is_ascii_alphabetic() }
                else { byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-') }
            })
    })
}

fn base64(raw: &[u8]) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity((raw.len() + 2) / 3 * 4);
    for chunk in raw.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (first << 16) | (second << 8) | third;
        output.push(TABLE[((value >> 18) & 63) as usize] as char);
        output.push(TABLE[((value >> 12) & 63) as usize] as char);
        output.push(if chunk.len() > 1 { TABLE[((value >> 6) & 63) as usize] as char } else { '=' });
        output.push(if chunk.len() > 2 { TABLE[(value & 63) as usize] as char } else { '=' });
    }
    Zeroizing::new(output)
}

fn worker_arguments(runtime: &SealedRuntime) -> [std::ffi::OsString; 5] {
    ["-I".into(), "-S".into(), "-B".into(), runtime.bootstrap.as_os_str().to_owned(),
        runtime.core.as_os_str().to_owned()]
}

fn frame(request: &Request, material: &Material) -> Result<Zeroizing<Vec<u8>>, BridgeError> {
    let encoded = base64(&material.private_key);
    let args = serde_json::to_vec(&Value::Object(request.args.clone())).map_err(|_| invalid())?;
    let capacity = 256usize.checked_add(encoded.len()).and_then(|n| n.checked_add(args.len()))
        .ok_or_else(invalid)?;
    if capacity > REQUEST_LIMIT { return Err(invalid()); }
    let mut output = Zeroizing::new(Vec::with_capacity(capacity));
    output.extend_from_slice(b"{\"schemaVersion\":1,\"keyId\":\"");
    output.extend_from_slice(material.key_id.as_bytes());
    output.extend_from_slice(b"\",\"issuerId\":\"");
    output.extend_from_slice(material.issuer_id.as_bytes());
    output.extend_from_slice(b"\",\"privateKeyBase64\":\"");
    output.extend_from_slice(encoded.as_bytes());
    output.extend_from_slice(b"\",\"request\":{\"operation\":\"");
    output.extend_from_slice(request.operation.as_bytes());
    output.extend_from_slice(b"\",\"args\":");
    output.extend_from_slice(&args);
    output.extend_from_slice(b"}}");
    Ok(output)
}

async fn read_bounded<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut output = Vec::new();
    let mut exceeded = false;
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 { break; }
        let room = limit.saturating_sub(output.len());
        if count > room {
            output.extend_from_slice(&buffer[..room]);
            exceeded = true;
        } else {
            output.extend_from_slice(&buffer[..count]);
        }
    }
    Ok((output, exceeded))
}

async fn run(runtime: &SealedRuntime, material: &Material, request: &Request)
    -> Result<Value, BridgeError> {
    let frame = frame(request, material)?;
    let mut command = Command::new(&runtime.python);
    command.args(worker_arguments(runtime))
        .current_dir(&runtime.cwd)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            if Path::new(&system_root).is_absolute() {
                command.env("SystemRoot", system_root);
            }
        }
    }
    let certificate = runtime.cwd.join("github-ca.pem");
    let cert_facts = std::fs::symlink_metadata(&certificate).map_err(|_| failed())?;
    if !cert_facts.is_file() || cert_facts.len() == 0 || cert_facts.len() > 2 * 1024 * 1024 {
        return Err(failed());
    }
    command.env("SSL_CERT_FILE", &certificate);
    let mut child = command.spawn().map_err(|_| failed())?;
    let mut stdin = child.stdin.take().ok_or_else(failed)?;
    let stdout = child.stdout.take().ok_or_else(failed)?;
    let stderr = child.stderr.take().ok_or_else(failed)?;
    let work = async {
        stdin.write_all(&frame).await.map_err(|_| failed())?;
        stdin.shutdown().await.map_err(|_| failed())?;
        drop(stdin);
        let (stdout, stderr) = tokio::join!(
            read_bounded(stdout, RESPONSE_LIMIT),
            read_bounded(stderr, STDERR_LIMIT),
        );
        let (output, output_exceeded) = stdout.map_err(|_| failed())?;
        let (_errors, _errors_exceeded) = stderr.map_err(|_| failed())?;
        let status = child.wait().await.map_err(|_| failed())?;
        if output_exceeded || !status.success() || output.is_empty() {
            return Err(failed());
        }
        let raw = output.strip_suffix(b"\n").unwrap_or(&output);
        let value = crate::protocol::strict_json_with_limits(raw, 200_000, 32)
            .map_err(|_| BridgeError::protocol())?;
        project_response(value, request)
    };
    match tokio::time::timeout(Duration::from_secs(WORK_SECONDS), work).await {
        Ok(result) => result,
        Err(_) => {
            let _ = child.kill().await;
            Err(timed_out())
        }
    }
}

/// The Tauri-side adapter used by the command and by owner tests. The material
/// is obtained before any runtime selection or spawn, and any owner-specific
/// failure becomes the fixed unavailable envelope rather than its detail.
pub(crate) async fn handle_request(state: &NativeState, input: RequestInput<'_>) -> Value {
    let parsed = match input.parse() {
        Ok(value) => value,
        Err(error) => return error_value(&error),
    };
    let mutation = matches!(parsed.operation.as_str(), "prepareResponse" | "submitResponse" | "prepareDelete" | "deleteResponse");
    if matches!(parsed.operation.as_str(), "submitResponse" | "deleteResponse") && !state.owner.store_uploads_enabled() {
        return error_value(&BridgeError::new("capability_disabled", "This action is restricted in Settings."));
    }
    let mut approval = if mutation {
        match state.approval.try_lock() {
            Ok(slot) => Some(slot),
            Err(_) => return error_value(&invalid()),
        }
    } else { None };
    let material = match state.owner.material() {
        Ok(value) => value,
        Err(_) => {
            if let Some(slot) = approval.as_mut() { slot.clear(); }
            return error_value(&unavailable());
        }
    };
    let mut prepared = None;
    if let Some(slot) = approval.as_mut() {
        let (kind, target, text) = match parsed.operation.as_str() {
            "prepareResponse" | "submitResponse" => ("publish", &parsed.args["reviewId"], reply_text(&parsed)),
            _ => ("delete", &parsed.args["responseId"], ""),
        };
        let subject = fingerprint(&[&material.selection, material.key_id.as_bytes(), material.issuer_id.as_bytes(),
            kind.as_bytes(), target.as_str().expect("validated target").as_bytes(), text.as_bytes()]);
        match parsed.operation.as_str() {
            "prepareDelete" => {
                slot.record(subject);
                return serde_json::json!({"ok":true,"data":{"items":[{"id":target}],"hasMore":false}});
            }
            "prepareResponse" => {
                slot.clear();
                prepared = Some(subject);
            }
            _ if !slot.consume(subject) => return error_value(&invalid()),
            _ => (),
        }
    }
    let runtime = match state.owner.runtime() {
        Ok(value) => value,
        Err(_) => return error_value(&unavailable()),
    };
    match run(&runtime, &material, &parsed).await {
        Ok(value) => {
            if let (Some(slot), Some(subject)) = (approval.as_mut(), prepared) {
                if value["ok"] == true { slot.record(subject); }
            }
            value
        }
        Err(error) => error_value(&error),
    }
}

/// Ready-to-register command. Registration is intentionally not performed here;
/// see the module-level external registration requirement.
#[cfg(feature = "desktop-shell")]
#[tauri::command]
pub(crate) async fn asc_dashboard(webview: tauri::Webview, request: tauri::ipc::Request<'_>,
    state: tauri::State<'_, NativeState>) -> Result<Value, BridgeError> {
    if webview.label() != MAIN_WINDOW {
        return Ok(error_value(&invalid()));
    }
    let input = match request.body() {
        tauri::ipc::InvokeBody::Json(value) => RequestInput::Json(value),
        tauri::ipc::InvokeBody::Raw(bytes) => RequestInput::Raw(bytes),
    };
    Ok(handle_request(&state, input).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_request_shape_and_closed_operation_allowlist_are_required() {
        let valid = json!({"request":{"operation":"apps","args":{"maxPages":2}}});
        let parsed = parse_request(&valid).unwrap();
        assert_eq!(parsed.operation, "apps");
        assert_eq!(parsed.args.get("maxPages"), Some(&json!(2)));

        let aliased = json!({"request":{"operation":"builds","args":{"app_id":"123","max_pages":3}}});
        let parsed = parse_request(&aliased).unwrap();
        assert_eq!(parsed.args.get("appId"), Some(&json!("123")));
        assert_eq!(parsed.args.get("maxPages"), Some(&json!(3)));

        for value in [
            json!({}),
            json!({"request":{"operation":"apps"}}),
            json!({"request":{"operation":"apps","args":{},"path":"/v1/users"}}),
            json!({"request":{"operation":"apps","args":[]}}),
            json!({"request":{"operation":"bad operation","args":{}}}),
            json!({"request":{"operation":"../v1/apps","args":{}}}),
            json!({"request":{"operation":"list_apps","args":{}}}),
            json!({"request":{"operation":"apps","args":{"path":"/v1/users"}}}),
            json!({"request":{"operation":"apps","args":{"privateKey":"x"}}}),
            json!({"request":{"operation":"apps","args":{"maxPages":0}}}),
            json!({"request":{"operation":"apps","args":{"maxPages":11}}}),
            json!({"request":{"operation":"apps","args":{"maxPages":true}}}),
            json!({"request":{"operation":"apps","args":{"appId":"123"}}}),
            json!({"request":{"operation":"apps","args":{}},"extra":true}),
            json!({"request":{"operation":"builds","args":{"appId":"123","app_id":"456"}}}),
            json!({"request":{"operation":"sales","args":{"vendorNumber":"12345678",
                "body":{"reportType":"SALES","path":"/v1/users"}}}}),
        ] {
            assert!(parse_request(&value).is_err(), "{value}");
        }
        assert!(raw_request(br#"{"request":{"operation":"apps","args":{}}}"#).is_ok());
        assert!(raw_request(&vec![b' '; REQUEST_LIMIT + 1]).is_err());
        assert!(raw_request(br#"{"request":{"operation":"apps","args":{}}} trailing"#).is_err());
    }

    #[test]
    fn mutations_require_literal_confirmation_and_a_bounded_review_body() {
        for value in [
            json!({"request":{"operation":"submitResponse","args":{"reviewId":"r1","body":"Thanks"}}}),
            json!({"request":{"operation":"submitResponse","args":{"reviewId":"r1","body":"Thanks","confirmed":false}}}),
            json!({"request":{"operation":"submitResponse","args":{"reviewId":"r1","confirmed":true}}}),
            json!({"request":{"operation":"deleteResponse","args":{"responseId":"x1"}}}),
            json!({"request":{"operation":"deleteResponse","args":{"responseId":"x1","confirmed":false}}}),
            json!({"request":{"operation":"apps","args":{"confirmed":true}}}),
        ] {
            assert!(parse_request(&value).is_err(), "{value}");
        }
        let submit = parse_request(&json!({"request":{"operation":"submitResponse","args":{
            "reviewId":"r1","body":"Thanks","confirmed":true}}})).unwrap();
        assert_eq!(submit.args.get("confirmed"), Some(&json!(true)));
        let delete = parse_request(&json!({"request":{"operation":"deleteResponse","args":{
            "responseId":"x1","confirmed":true}}})).unwrap();
        assert_eq!(delete.operation, "deleteResponse");

        let body = "x".repeat(MAX_REVIEW_BODY_CHARS + 1);
        assert!(parse_request(&json!({"request":{"operation":"prepareResponse","args":{
            "reviewId":"r1","body":body}}})).is_err());
        assert!(parse_request(&json!({"request":{"operation":"prepareResponse","args":{
            "reviewId":"r1","body":{"text":"ok","extra":true}}}})).is_err());
        assert!(parse_request(&json!({"request":{"operation":"prepareResponse","args":{
            "reviewId":"r1","body":"line\u{0}break"}}})).is_err());
    }

    #[test]
    fn response_cap_is_two_thousand_items_with_a_four_megabyte_frame_budget() {
        let items = (0..MAX_ITEMS).map(|index| json!({"id": format!("item-{index}")})).collect::<Vec<_>>();
        assert!(validate_response(&json!({"ok":true,"data":{"items":items,"hasMore":true}})).is_ok());
        let too_many = (0..=MAX_ITEMS).map(|index| json!({"id": format!("item-{index}")})).collect::<Vec<_>>();
        assert!(validate_response(&json!({"ok":true,"data":{"items":too_many,"hasMore":true}})).is_err());
        assert!(RESPONSE_LIMIT >= (2 * 1024 * 1024));
    }

    #[test]
    fn success_and_error_envelopes_are_bounded_and_sanitized() {
        assert!(validate_response(&json!({"ok":true,"data":{"items":[{"id":"1"}],"hasMore":false}})).is_ok());
        assert!(validate_response(&json!({"ok":false,"error":{"code":"rate_limited","message":"Wait.","retryAfter":9}})).is_ok());
        let nested = (0..=MAX_ITEM_DEPTH).fold(json!(1), |value, _| json!({"field": value}));
        for value in [
            json!({"ok":true,"data":{"items":[],"hasMore":"no"}}),
            json!({"ok":true,"data":{"items":[{"id":""}],"hasMore":false}}),
            json!({"ok":true,"data":{"items":[{"id":"has space"}],"hasMore":false}}),
            json!({"ok":true,"data":{"items":[{"name":"missing id"}],"hasMore":false}}),
            json!({"ok":true,"data":{"items":[],"hasMore":false,"extra":1}}),
            json!({"ok":true,"data":{"items":[],"hasMore":false},"extra":1}),
            json!({"ok":true,"data":{"items":[{"id":"1","nested":nested}],"hasMore":false}}),
            json!({"ok":false,"error":{"code":"bad code!","message":"x"}}),
            json!({"ok":false,"error":{"code":"x","message":"x","retryAfter":-1}}),
            json!({"ok":false,"error":{"code":"x","message":"x","retryAfter":86401}}),
            json!({"ok":false,"error":{"code":"x","message":"private\u{0}message"}}),
            json!({"ok":false,"error":{"code":"x","message":"x","path":"/tmp/key"}}),
        ] {
            assert!(validate_response(&value).is_err(), "{value}");
        }
    }

    #[test]
    fn material_and_worker_arguments_never_place_the_key_in_argv() {
        let material = Material::new("ABCDEFGHIJ".into(),
            "12345678-1234-1234-1234-123456789abc".into(), b"synthetic private key bytes".to_vec(), [0;32]).unwrap();
        assert_eq!(format!("{material:?}"), "Material(private)");
        assert!(Material::new("short".into(), "12345678-1234-1234-1234-123456789abc".into(), vec![1], [0;32]).is_err());
        let cwd = Path::new(crate::test_absolute_path!("/runtime"));
        let runtime = SealedRuntime::new(expected_python(cwd),
            cwd.join("asc_dashboard_bootstrap.py"), cwd.join("core.zip"), cwd.into()).unwrap();
        let arguments = worker_arguments(&runtime);
        assert!(!arguments.iter().any(|value| value.to_string_lossy().contains("synthetic private")));
        assert!(arguments.iter().any(|value| value.to_string_lossy().ends_with("asc_dashboard_bootstrap.py")));
        assert_eq!(runtime.cwd(), cwd);
    }

    #[test]
    fn sealed_runtime_refuses_any_layout_but_the_installed_one() {
        let cwd = Path::new(crate::test_absolute_path!("/runtime"));
        let other = Path::new(crate::test_absolute_path!("/other"));
        let python = expected_python(cwd);
        let wrong_platform_python = if cfg!(windows) {
            cwd.join("python/bin/python3")
        } else {
            cwd.join("python/python.exe")
        };
        let bootstrap = cwd.join("asc_dashboard_bootstrap.py");
        let core = cwd.join("core.zip");
        assert!(SealedRuntime::new(python.clone(), bootstrap.clone(), core.clone(), cwd.into()).is_ok());
        for (python, bootstrap, core, cwd) in [
            ("relative/python".into(), bootstrap.clone(), core.clone(), cwd),
            (expected_python(other), bootstrap.clone(), core.clone(), cwd),
            (wrong_platform_python, bootstrap.clone(), core.clone(), cwd),
            (python.clone(), cwd.join("bootstrap.py"), core.clone(), cwd),
            (python.clone(), bootstrap.clone(), cwd.join("other.zip"), cwd),
            (python, bootstrap, core, other),
        ] {
            assert!(SealedRuntime::new(python, bootstrap, core, cwd.into()).is_err());
        }
    }

    #[test]
    fn frame_is_private_stdin_json_for_the_fixed_worker() {
        let material = Material::new("ABCDEFGHIJ".into(),
            "12345678-1234-1234-1234-123456789abc".into(), b"synthetic private key bytes".to_vec(), [0;32]).unwrap();
        let request = parse_request(&json!({"request":{"operation":"apps","args":{"maxPages":1}}})).unwrap();
        let encoded = frame(&request, &material).unwrap();
        let value: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["keyId"], "ABCDEFGHIJ");
        assert_eq!(value["issuerId"], "12345678-1234-1234-1234-123456789abc");
        assert_eq!(value["request"]["operation"], "apps");
        assert!(value["privateKeyBase64"].as_str().is_some());
        assert!(!String::from_utf8_lossy(&encoded).contains("path"));
        assert_eq!(&*base64(b""), "");
        assert_eq!(&*base64(b"f"), "Zg==");
        assert_eq!(&*base64(b"fo"), "Zm8=");
        assert_eq!(&*base64(b"foo"), "Zm9v");
        assert_eq!(&*base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn error_value_carries_only_the_sanitized_code_and_message() {
        let value = error_value(&invalid());
        assert_eq!(value, json!({"ok":false,"error":{
            "code":"asc_dashboard_invalid",
            "message":"The App Store Connect dashboard request is invalid."}}));
    }

    #[test]
    fn worker_rows_are_projected_and_diagnostics_are_local() {
        let request = parse_request(&json!({"request":{"operation":"reviews","args":{}}})).unwrap();
        let row = |row: Value| json!({"ok":true,"data":{"items":[row],"hasMore":false}});
        assert_eq!(project_response(row(json!({"id":"r1","unlisted":"opaque",
            "response":{"responseBody":"Thank you","unlisted":"opaque"}})), &request).unwrap(),
            row(json!({"id":"r1","response":{"responseBody":"Thank you"}})));
        for suspect in [json!({"unknown":{"client_secret":"opaque"}}), json!("Bearer sensitive"),
            json!("-----BEGIN PRIVATE KEY-----"), json!("eyJabc.def.ghi"), json!("ya29.example")] {
            assert!(project_response(row(json!({"id":"r1","unknown":suspect})), &request).is_err());
        }
        let error = project_response(json!({"ok":false,"error":{"code":"opaque","message":"opaque"}}), &request).unwrap();
        assert!(!error.to_string().contains("opaque"));
    }

    #[tokio::test]
    async fn delete_preparation_is_scoped_and_spent_before_runtime_selection() {
        struct TestOwner(std::sync::atomic::AtomicU8);
        impl Owner for TestOwner {
            fn material(&self) -> Result<Material, BridgeError> {
                Material::new("ABCDEFGHIJ".into(), "12345678-1234-1234-1234-123456789abc".into(),
                    vec![1], [self.0.load(std::sync::atomic::Ordering::SeqCst); 32])
            }
            fn runtime(&self) -> Result<SealedRuntime, BridgeError> { Err(unavailable()) }
        }
        let owner = Arc::new(TestOwner(0.into()));
        let state = NativeState::new(owner.clone());
        let prepare = json!({"request":{"operation":"prepareDelete","args":{"responseId":"r1"}}});
        let delete = json!({"request":{"operation":"deleteResponse","args":{"responseId":"r1","confirmed":true}}});
        assert_eq!(handle_request(&state, RequestInput::Json(&delete)).await, error_value(&invalid()));
        assert_eq!(handle_request(&state, RequestInput::Json(&prepare)).await["ok"], true);
        owner.0.store(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(handle_request(&state, RequestInput::Json(&delete)).await, error_value(&invalid()));
        assert_eq!(handle_request(&state, RequestInput::Json(&prepare)).await["ok"], true);
        assert_eq!(handle_request(&state, RequestInput::Json(&delete)).await, error_value(&unavailable()));
        assert_eq!(handle_request(&state, RequestInput::Json(&delete)).await, error_value(&invalid()));
    }

    struct PanicOwner;
    impl Owner for PanicOwner {
        fn material(&self) -> Result<Material, BridgeError> {
            panic!("the owner must not be reached for an invalid frame")
        }
        fn runtime(&self) -> Result<SealedRuntime, BridgeError> {
            panic!("the runtime must not be selected for an invalid frame")
        }
    }

    #[tokio::test]
    async fn invalid_frames_never_reach_the_owner_or_select_a_runtime() {
        for input in [
            RequestInput::Raw(b"{}"),
            RequestInput::Raw(b"not-json"),
            RequestInput::Raw(br#"{"request":{"operation":"list_apps","args":{}}}"#),
        ] {
            let value = handle_request(&NativeState::new(Arc::new(PanicOwner)), input).await;
            assert_eq!(value["ok"], false);
        }
    }

    struct LeakyOwner;
    impl Owner for LeakyOwner {
        fn material(&self) -> Result<Material, BridgeError> {
            Err(BridgeError::new("leak", "/secret/private-key.p8"))
        }
        fn runtime(&self) -> Result<SealedRuntime, BridgeError> {
            panic!("the runtime must not be selected after material failure")
        }
    }

    #[tokio::test]
    async fn owner_failure_stops_before_runtime_and_is_sanitized() {
        let value = handle_request(&NativeState::new(Arc::new(LeakyOwner)),
            RequestInput::Raw(br#"{"request":{"operation":"apps","args":{}}}"#)).await;
        assert_eq!(value, error_value(&unavailable()));
        assert!(!value.to_string().contains("/secret"));
    }
}
