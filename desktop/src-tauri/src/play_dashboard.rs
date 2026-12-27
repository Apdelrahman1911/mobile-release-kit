//! Fixed Play dashboard bridge.
//!
//! The renderer supplies only a closed action/package/auth-mode request. Native
//! code selects the runtime, encrypted-vault or ADC material and the fixed mode;
//! no credential path, executable, URL or access token crosses this boundary.
//! The private Python child returns one bounded plain JSON result. Tokens never
//! appear in argv, environment, WebView DTOs, files or errors.
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
#[cfg(any(unix, all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::error::BridgeError;
use crate::runtime::VerifiedRuntime;

const REQUEST_LIMIT: usize = 64 * 1024;
const SERVICE_ACCOUNT_LIMIT: usize = 16 * 1024;
const ADC_LIMIT: usize = 64 * 1024;
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const MATERIAL_MAGIC: &[u8] = b"MRK-PLAY-DASHBOARD-MATERIAL/1\n";
const TRUST_LIMIT: u64 = 512 * 1024;
// The Python worker stops starting ordinary work at its own 90-second
// cooperative deadline and reserves 20 more seconds for Play edit cleanup.
// This is only the abnormal-settle ceiling; normal timeouts never reach it and
// therefore never cut Python's finally block off mid-cleanup.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(150);
const BUSY_MESSAGE: &str = "Another Google Play dashboard request is still running.";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AuthMode { Adc, Vault }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action { Snapshot, PrepareReply, SubmitReply }

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Request {
    pub(crate) action: Action,
    pub(crate) auth_mode: AuthMode,
    pub(crate) package_name: String,
    review_id: Option<String>,
    text: Option<String>,
    confirmed: bool,
    edit_consent: bool,
}

impl Request {
    pub(crate) fn parse(value: &Value) -> Result<Self, BridgeError> {
        let object = value.as_object().ok_or_else(BridgeError::invalid)?;
        let allowed = ["action", "packageName", "authMode", "reviewId", "text", "confirmed", "editConsent"];
        if object.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(BridgeError::invalid());
        }
        let action = match object.get("action").and_then(Value::as_str) {
            Some("snapshot") => Action::Snapshot,
            Some("prepareReply") => Action::PrepareReply,
            Some("submitReply") => Action::SubmitReply,
            _ => return Err(BridgeError::invalid()),
        };
        let auth_mode = match object.get("authMode").and_then(Value::as_str) {
            Some("adc") => AuthMode::Adc,
            Some("vault") => AuthMode::Vault,
            _ => return Err(BridgeError::invalid()),
        };
        let package_name = object.get("packageName").and_then(Value::as_str)
            .filter(|value| valid_package(value)).ok_or_else(BridgeError::invalid)?.to_owned();
        let review_id = match object.get("reviewId") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if valid_review_id(value) => Some(value.clone()),
            _ => return Err(BridgeError::invalid()),
        };
        let text = match object.get("text") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if valid_reply(value) => Some(value.clone()),
            _ => return Err(BridgeError::invalid()),
        };
        let confirmed = match object.get("confirmed") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            _ => return Err(BridgeError::invalid()),
        };
        let edit_consent = match object.get("editConsent") {
            Some(Value::Bool(true)) => true,
            None | Some(Value::Null) | Some(Value::Bool(false)) => false,
            _ => return Err(BridgeError::invalid()),
        };
        if action == Action::Snapshot {
            // Exact boolean true is required before any credential or API use.
            if !edit_consent || review_id.is_some() || text.is_some() {
                return Err(BridgeError::invalid());
            }
        } else {
            if object.contains_key("editConsent") || review_id.is_none() || text.is_none() {
                return Err(BridgeError::invalid());
            }
        }
        if action == Action::SubmitReply && !confirmed {
            return Err(BridgeError::invalid());
        }
        Ok(Self { action, auth_mode, package_name, review_id, text, confirmed, edit_consent })
    }

    pub(crate) fn package_name(&self) -> &str { &self.package_name }
    pub(crate) fn auth_mode(&self) -> AuthMode { self.auth_mode }

    fn payload(&self) -> Value {
        let mut object = Map::new();
        object.insert("action".into(), Value::String(match self.action {
            Action::Snapshot => "snapshot",
            Action::PrepareReply => "prepareReply",
            Action::SubmitReply => "submitReply",
        }.into()));
        object.insert("packageName".into(), Value::String(self.package_name.clone()));
        object.insert("authMode".into(), Value::String(match self.auth_mode {
            AuthMode::Adc => "adc",
            AuthMode::Vault => "vault",
        }.into()));
        if let Some(review_id) = &self.review_id {
            object.insert("reviewId".into(), Value::String(review_id.clone()));
        }
        if let Some(text) = &self.text {
            object.insert("text".into(), Value::String(text.clone()));
        }
        if self.action == Action::SubmitReply && self.confirmed {
            object.insert("confirmed".into(), Value::Bool(true));
        }
        if self.action == Action::Snapshot && self.edit_consent {
            object.insert("editConsent".into(), Value::Bool(true));
        }
        Value::Object(object)
    }
}

fn valid_package(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(1..=255).contains(&bytes.len()) || bytes[0].eq_ignore_ascii_case(&b'.') { return false; }
    let mut segments = 0usize;
    let mut at_start = true;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if byte == b'.' {
            if at_start { return false; }
            at_start = true;
            continue;
        }
        if at_start {
            if !byte.is_ascii_alphabetic() { return false; }
            segments += 1;
            at_start = false;
        } else if !(byte.is_ascii_alphanumeric() || byte == b'_') {
            return false;
        }
        if index == 0 && !byte.is_ascii_alphabetic() { return false; }
    }
    segments >= 2 && !at_start
}

fn valid_review_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
    })
}

fn valid_reply(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|byte| {
        byte == b'\n' || byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80
    })
}

fn material_limit(mode: AuthMode) -> usize {
    match mode { AuthMode::Vault => SERVICE_ACCOUNT_LIMIT, AuthMode::Adc => ADC_LIMIT }
}

fn read_bounded(mut reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut block = [0u8; 8192];
    loop {
        let count = reader.read(&mut block)?;
        if count == 0 { return Ok(output); }
        if output.len() + count > limit {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response bound"));
        }
        output.extend_from_slice(&block[..count]);
    }
}

fn join_reader(handle: std::thread::JoinHandle<std::io::Result<Vec<u8>>>) -> Result<Vec<u8>, BridgeError> {
    handle.join().map_err(|_| BridgeError::protocol())?.map_err(|_| BridgeError::protocol())
}

fn trust_path(runtime: &VerifiedRuntime) -> Result<PathBuf, BridgeError> {
    let path = runtime.cwd.join("github-ca.pem");
    let facts = std::fs::symlink_metadata(&path)
        .map_err(|_| BridgeError::unavailable("The Play dashboard runtime is unavailable."))?;
    if !facts.is_file() || facts.len() == 0 || facts.len() > TRUST_LIMIT {
        return Err(BridgeError::unavailable("The Play dashboard runtime is unavailable."));
    }
    Ok(path)
}

fn worker_failure(error: &Value) -> BridgeError {
    if error.get("code").and_then(Value::as_str) != Some("play_dashboard_refused") {
        return BridgeError::protocol();
    }
    let Some(kind) = known_failure(error["kind"].as_str()) else {
        return BridgeError::new("play_dashboard_refused", "The Google Play dashboard request was refused.");
    };
    let mut failure = BridgeError::new(&format!("play_dashboard_refused_{kind}"),
        "The Google Play dashboard request was refused.");
    failure.retryable = matches!(kind, "rate-limited" | "network-unavailable" | "transport-unavailable");
    failure
}

fn known_failure(value: Option<&str>) -> Option<&str> {
    match value {
        Some(kind @ ("auth-unavailable" | "transport-unavailable" | "unauthorized" | "forbidden" |
            "rate-limited" | "network-unavailable" | "not-found" | "invalid-response" |
            "response-too-large" | "approval-required" | "edit-conflict" | "deadline-exceeded" |
            "tls-failed" | "reply-outcome-unconfirmed" | "unavailable" | "not-run")) => Some(kind),
        _ => None,
    }
}

fn snapshot_fields(shape: &str) -> &'static str {
    match shape {
        "snapshot" => "packageName details tracks bundles apks listings images countries testers reviews reviewSummary products subscriptions vitals anomalies errorIssues warnings capabilities",
        "error" | "cleanupError" => "kind",
        "details" => "available error packageName defaultLanguage contactEmail developerEmail contactPhone contactWebsite websiteUrl title",
        "tracks" => "track releases countryAvailability",
        "releases" => "name versionCodes status userFraction inAppUpdatePriority releaseNotes countryTargeting countries",
        "releaseNotes" => "language text",
        "countryAvailability" | "countryTargeting" => "countries restOfWorld syncWithProduction includeRestOfWorld",
        "bundles" | "apks" => "versionCode sha1 sha256",
        "listings" => "language title shortDescription fullDescription video languageCode description benefits",
        "images" => "language imageType id url urls sha1 sha256",
        "testers" => "track googleGroups",
        "reviews" => "reviewId authorName starRating rating text originalText reviewerLanguage language device androidOsVersion appVersionCode appVersionName thumbsUpCount thumbsDownCount lastModified updatedAt replied developerComment reply developerReply",
        "developerComment" | "reply" | "developerReply" => "text lastModified",
        "reviewSummary" => "available complete total rated replied answered unreplied unanswered averageRating starDistribution ratingCounts replyRate error",
        "starDistribution" | "ratingCounts" => "1 2 3 4 5",
        "products" => "sku productId packageName title status purchaseType defaultLanguage defaultPrice price currency",
        "defaultPrice" | "price" => "currency priceMicros",
        "subscriptions" => "productId packageName title status listings basePlanIds basePlans",
        "basePlans" => "basePlanId id name state regionalConfigs installmentsBasePlanType autoRenewingBasePlanType prepaidBasePlanType offers offersAvailable offersError",
        "offers" => "offerId productId basePlanId state startTime endTime offerTags regionalConfigs phases",
        "regionalConfigs" => "regionCode newSubscriberAvailability price",
        "phases" => "duration recurrenceCount regionalConfigs",
        "vitals" => "crashRate anrRate slowStartRate slowRenderingRate lmkRate excessiveWakeupRate stuckBackgroundWakelockRate",
        "crashRate" | "anrRate" | "slowStartRate" | "slowRenderingRate" | "lmkRate" |
        "excessiveWakeupRate" | "stuckBackgroundWakelockRate" => "available rows value unit error",
        "rows" => "startTime aggregationPeriod dimensions metrics",
        "metrics" => "metric value confidenceInterval",
        "dimensions" => "dimension value label",
        "anomalies" => "name id title description severity status detectedAt metricSet metric timelineSpec dimensions",
        "timelineSpec" => "aggregationPeriod startTime endTime",
        "errorIssues" => "name id title description severity status detectedAt type cause location errorReportCount distinctUsers distinctUsersPercent firstAppVersion lastAppVersion firstOsVersion lastOsVersion lastErrorReportTime issueUri sampleErrorReports annotations",
        "firstAppVersion" | "lastAppVersion" => "versionCode",
        "firstOsVersion" | "lastOsVersion" => "apiLevel",
        "annotations" => "title body category",
        "capabilities" => "entries accountEnumeration bulkReports declarations consoleLinks scopes endpoints editSafety runtime packageName snapshot prepareReply submitReply replyRequiresEditConsent authModes",
        "entries" => "id area capability supported api reason workaround consoleUrl httpMethod endpoint scope conditional requiresGcsBucket bucketExamples",
        "accountEnumeration" => "publisher reportingAppsSearch",
        "publisher" => "supported reason knownPackages temporaryEdit",
        "reportingAppsSearch" => "supported httpMethod endpoint scope",
        "bulkReports" => "available conditional configured requiresGcsBucket bucketExamples reason consoleUrl",
        "declarations" => "supported areas",
        "scopes" | "endpoints" => "publisher reporting",
        "editSafety" => "readsRequireTemporaryEdit commitUsed cleanup",
        "runtime" => "publisher reporting partial",
        "temporaryEdit" => "created deleted consented cleanupError",
        "reporting" => "availableMetrics unavailableMetrics partial",
        _ => "",
    }
}

fn redact_section_error(error: &mut Value) {
    if !error.is_null() {
        *error = json!({"kind":known_failure(error["kind"].as_str()).unwrap_or("unavailable")});
    }
}

fn project_success(mut value: Value, request: &Request) -> Result<Value, BridgeError> {
    use crate::dashboard_boundary::{inspect, project};
    inspect(&value, 0)?;
    if value["packageName"].as_str() != Some(&request.package_name) {
        return Err(BridgeError::protocol());
    }
    match request.action {
        Action::Snapshot => {
            let lists = ["tracks", "bundles", "apks", "listings", "images", "countries", "testers",
                "reviews", "products", "subscriptions", "anomalies", "errorIssues", "warnings"];
            let records = ["details", "reviewSummary", "vitals", "capabilities"];
            if !value["reviews"].is_array() || !value["capabilities"].is_object()
                || lists.iter().any(|key| value.get(*key).is_some_and(|v| !v.is_array()))
                || records.iter().any(|key| value.get(*key).is_some_and(|v| !v.is_object())) {
                return Err(BridgeError::protocol());
            }
            // Diagnostics from partial reads have their own positions in a
            // successful snapshot. Keep local categories here as on failure.
            for path in ["/details/error", "/reviewSummary/error",
                "/capabilities/runtime/publisher/temporaryEdit/cleanupError"] {
                if let Some(error) = value.pointer_mut(path) { redact_section_error(error); }
            }
            if let Some(metrics) = value.get_mut("vitals").and_then(Value::as_object_mut) {
                for metric in metrics.values_mut() {
                    if let Some(error) = metric.get_mut("error") { redact_section_error(error); }
                }
            }
            if let Some(warnings) = value.get_mut("warnings").and_then(Value::as_array_mut) {
                for warning in warnings {
                    let safe = match warning.as_str() {
                        Some("Play temporary edit cleanup failed") => "Play temporary edit cleanup failed",
                        Some("Reviews limited to the first 20 pages returned by Google Play.") =>
                            "Reviews limited to the first 20 pages returned by Google Play.",
                        _ => "A Google Play dashboard section was unavailable.",
                    };
                    *warning = Value::from(safe);
                }
            }
            project(&mut value, "snapshot", snapshot_fields);
        }
        Action::PrepareReply => {
            let expected = json!({"packageName":request.package_name, "reviewId":request.review_id, "text":request.text});
            if value != expected { return Err(BridgeError::protocol()); }
        }
        Action::SubmitReply => {
            if value["reviewId"].as_str() != request.review_id.as_deref()
                || value["replyText"].as_str() != request.text.as_deref()
                || !(value["lastEdited"].is_null() || value["lastEdited"].as_str().is_some_and(|s| s.len() <= 80)) {
                return Err(BridgeError::protocol());
            }
            value = json!({"packageName":request.package_name, "reviewId":request.review_id,
                "replyText":request.text, "lastEdited":value["lastEdited"],
                "endpoint":format!("applications/{}/reviews/{}:reply",request.package_name,request.review_id.as_deref().unwrap())});
        }
    }
    Ok(value)
}

fn run_child(runtime: &VerifiedRuntime, request: &Request,
             material: Option<Zeroizing<Vec<u8>>>) -> Result<Value, BridgeError> {
    if !runtime.python.is_absolute() || !runtime.bootstrap.is_absolute()
        || !runtime.core.is_absolute() || !runtime.cwd.is_absolute()
    {
        return Err(BridgeError::unavailable("The Play dashboard runtime is unavailable."));
    }
    let trust = trust_path(runtime)?;
    let payload = serde_json::to_vec(&request.payload()).map_err(|_| BridgeError::invalid())?;
    if payload.is_empty() || payload.len() > REQUEST_LIMIT {
        return Err(BridgeError::invalid());
    }
    if let Some(bytes) = material.as_ref() {
        if bytes.is_empty() || bytes.len() > material_limit(request.auth_mode) {
            return Err(BridgeError::invalid());
        }
    }
    let mut command = Command::new(&runtime.python);
    command.args(["-I", "-S", "-B"])
        .arg(&runtime.bootstrap)
        .arg(&runtime.core)
        .current_dir(&runtime.cwd)
        .env_clear()
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("PYTHONIOENCODING", "utf-8")
        .env("SSL_CERT_FILE", &trust)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            if std::path::Path::new(&system_root).is_absolute() {
                command.env("SystemRoot", system_root);
            }
        }
    }
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let uid = mrk_macos_installed_native::real_user().map_err(|_| BridgeError::unavailable(
            "The Play dashboard runtime is unavailable."))?;
        command.env("__CF_USER_TEXT_ENCODING", format!("0x{uid:X}:0:0"));
    }
    let mut child = command.spawn().map_err(|_| BridgeError::unavailable(
        "The Play dashboard worker could not start."))?;
    let stdout = child.stdout.take().ok_or_else(BridgeError::protocol)?;
    let stderr = child.stderr.take().ok_or_else(BridgeError::protocol)?;
    let mut stdin = child.stdin.take().ok_or_else(BridgeError::protocol)?;
    let stdout_reader = std::thread::spawn(move || read_bounded(stdout, RESPONSE_LIMIT));
    let stderr_reader = std::thread::spawn(move || read_bounded(stderr, 64 * 1024));
    let request_owned = payload.clone();
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        stdin.write_all(&request_owned)?;
        stdin.write_all(b"\n")?;
        if let Some(bytes) = material.as_ref() {
            stdin.write_all(MATERIAL_MAGIC)?;
            stdin.write_all(&(bytes.len() as u32).to_be_bytes())?;
            stdin.write_all(bytes)?;
        }
        stdin.flush()?;
        drop(stdin);
        Ok(())
    });
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(BridgeError::new("play_dashboard_refused",
                    "The Google Play dashboard worker did not settle."));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(BridgeError::new("play_dashboard_refused",
                    "The Google Play dashboard worker did not settle."));
            }
        }
    };
    writer.join().map_err(|_| BridgeError::protocol())?.map_err(|_| BridgeError::protocol())?;
    let output = join_reader(stdout_reader)?;
    let error_output = join_reader(stderr_reader)?;
    if !matches!(status.code(), Some(0) | Some(1)) || !error_output.is_empty() || output.is_empty()
        || output.len() > RESPONSE_LIMIT || output.last() != Some(&b'\n')
        || output[..output.len() - 1].contains(&b'\n')
    {
        return Err(BridgeError::new("play_dashboard_refused",
            "The Google Play dashboard request was refused."));
    }
    let value = crate::protocol::strict_json_with_limits(&output[..output.len() - 1], 200_000, 32).map_err(|_| BridgeError::protocol())?;
    if !value.is_object() {
        return Err(BridgeError::protocol());
    }
    if let Some(error) = value.get("error") {
        crate::dashboard_boundary::inspect(&value, 0)?;
        return Err(worker_failure(error));
    }
    if !status.success() { return Err(BridgeError::protocol()); }
    project_success(value, request)
}

#[cfg(unix)]
fn adc_path() -> Result<PathBuf, BridgeError> {
    let path = match std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS") {
        Some(value) => {
            let path = PathBuf::from(value);
            if !path.is_absolute() { return Err(BridgeError::invalid()); }
            path
        }
        None => {
            let home = std::env::var_os("HOME").ok_or_else(|| BridgeError::invalid())?;
            let home = PathBuf::from(home);
            if !home.is_absolute() { return Err(BridgeError::invalid()); }
            home.join(".config/gcloud/application_default_credentials.json")
        }
    };
    if path.components().any(|part| matches!(part, std::path::Component::ParentDir))
        || path.as_os_str().len() > 4096
    {
        return Err(BridgeError::invalid());
    }
    Ok(path)
}

#[cfg(unix)]
fn read_adc_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, BridgeError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(
        nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BridgeError::invalid()),
    };
    let facts = file.metadata().map_err(|_| BridgeError::invalid())?;
    let uid = nix::unistd::getuid().as_raw();
    if !facts.is_file() || facts.len() == 0 || facts.len() > ADC_LIMIT as u64
        || facts.nlink() != 1 || facts.uid() != uid || facts.mode() & 0o077 != 0
    {
        return Err(BridgeError::invalid());
    }
    let identity = |value: &std::fs::Metadata| (
        value.dev(), value.ino(), value.mode(), value.nlink(), value.uid(),
        value.size(), value.mtime(), value.mtime_nsec(), value.ctime(), value.ctime_nsec());
    let before = identity(&facts);
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(facts.len() as usize).map_err(|_| BridgeError::invalid())?;
    let mut limited = (&mut file).take(ADC_LIMIT as u64 + 1);
    limited.read_to_end(&mut bytes).map_err(|_| BridgeError::invalid())?;
    drop(limited);
    let after = file.metadata().map_err(|_| BridgeError::invalid())?;
    if bytes.is_empty() || bytes.len() > ADC_LIMIT || bytes.len() as u64 != facts.len()
        || identity(&after) != before
    {
        return Err(BridgeError::invalid());
    }
    Ok(Some(bytes))
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
fn adc_path() -> Result<PathBuf, BridgeError> {
    let path = match std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS") {
        Some(value) => PathBuf::from(value),
        None => {
            let appdata = std::env::var_os("APPDATA").ok_or_else(BridgeError::invalid)?;
            PathBuf::from(appdata).join("gcloud").join("application_default_credentials.json")
        }
    };
    if crate::android_build_protocol::windows_native_path(&path).is_none() {
        return Err(BridgeError::invalid());
    }
    Ok(path)
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
fn read_adc_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, BridgeError> {
    use mrk_windows_installed_native::ntfs_private;

    if crate::android_build_protocol::windows_native_path(path).is_none() {
        return Err(BridgeError::invalid());
    }
    let mut file = match ntfs_private::open_file_nofollow(path, true, false, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BridgeError::invalid()),
    };
    let result = (|| -> Result<Zeroizing<Vec<u8>>, BridgeError> {
        let before = ntfs_private::file_key(&file).map_err(|_| BridgeError::invalid())?;
        if !before.is_regular() || before.is_reparse() || before.links != 1
            || before.size == 0 || before.size > ADC_LIMIT as u64
        {
            return Err(BridgeError::invalid());
        }
        if !ntfs_private::verify_owner_only_dacl(&file).map_err(|_| BridgeError::invalid())? {
            return Err(BridgeError::invalid());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(before.size as usize).map_err(|_| BridgeError::invalid())?;
        let mut limited = (&mut file).take(ADC_LIMIT as u64 + 1);
        limited.read_to_end(&mut bytes).map_err(|_| BridgeError::invalid())?;
        drop(limited);
        let after = ntfs_private::file_key(&file).map_err(|_| BridgeError::invalid())?;
        if bytes.is_empty() || bytes.len() > ADC_LIMIT
            || bytes.len() as u64 != before.size || after != before
        {
            return Err(BridgeError::invalid());
        }
        Ok(bytes)
    })();
    let closed = ntfs_private::close_file(file);
    match (result, closed) {
        (Ok(bytes), Ok(())) => Ok(Some(bytes)),
        _ => Err(BridgeError::invalid()),
    }
}

#[cfg(any(unix, all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
pub(crate) fn adc_material() -> Result<Option<Zeroizing<Vec<u8>>>, BridgeError> {
    read_adc_file(&adc_path()?)
}

#[cfg(not(any(unix, all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
pub(crate) fn adc_material() -> Result<Option<Zeroizing<Vec<u8>>>, BridgeError> {
    Err(unavailable())
}

pub(crate) fn unavailable() -> BridgeError {
    BridgeError::unavailable("Google Play dashboard access is unavailable in this desktop runtime profile.")
}

pub(crate) fn execute(runtime: &VerifiedRuntime, request: &Request,
                      material: Option<Zeroizing<Vec<u8>>>, account: crate::dashboard_boundary::Fingerprint,
                      approval: &mut crate::dashboard_boundary::PreparedReply) -> Result<Value, BridgeError> {
    let mode: &[u8] = match request.auth_mode { AuthMode::Adc => b"adc", AuthMode::Vault => b"vault" };
    let reply = crate::dashboard_boundary::fingerprint(&[&account, mode, request.package_name.as_bytes(),
        request.review_id.as_deref().unwrap_or_default().as_bytes(), request.text.as_deref().unwrap_or_default().as_bytes()]);
    if request.action == Action::SubmitReply && !approval.consume(reply) {
        return Err(BridgeError::new("play_dashboard_refused_reply-not-prepared", "Prepare the reply again before submitting."));
    }
    let result = run_child(runtime, request, material)?;
    if request.action == Action::PrepareReply { approval.record(reply); }
    Ok(result)
}

pub(crate) fn busy() -> BridgeError {
    BridgeError::new("play_dashboard_busy", BUSY_MESSAGE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(value: Value) -> Result<Request, BridgeError> { Request::parse(&value) }

    #[test]
    fn closed_action_package_review_and_consent_shape() {
        let snapshot = json!({"action":"snapshot", "packageName":"com.example.product",
            "authMode":"vault", "editConsent":true});
        let parsed = request(snapshot).unwrap();
        assert_eq!(parsed.action, Action::Snapshot);
        assert_eq!(parsed.edit_consent, true);
        assert_eq!(parsed.payload(), json!({"action":"snapshot",
            "packageName":"com.example.product", "authMode":"vault", "editConsent":true}));
        let prepare = request(json!({"action":"prepareReply", "packageName":"com.example.product",
            "authMode":"adc", "reviewId":"gp:abc", "text":"hello"})).unwrap();
        assert_eq!(prepare.action, Action::PrepareReply);
        let submit = request(json!({"action":"submitReply", "packageName":"com.example.product",
            "authMode":"adc", "reviewId":"gp:abc", "text":"hello", "confirmed":true})).unwrap();
        assert_eq!(submit.action, Action::SubmitReply);
        for value in [
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"adc", "extra":1}),
            json!({"action":"snapshot", "packageName":"single", "authMode":"adc"}),
            json!({"action":"snapshot", "packageName":"1.example", "authMode":"adc"}),
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"path"}),
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"adc"}),
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"adc", "editConsent":false}),
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"adc", "editConsent":1}),
            json!({"action":"snapshot", "packageName":"com.example.product", "authMode":"adc", "reviewId":"gp:abc"}),
            json!({"action":"prepareReply", "packageName":"com.example.product", "authMode":"adc", "reviewId":"bad/id", "text":"x"}),
            json!({"action":"prepareReply", "packageName":"com.example.product", "authMode":"adc", "reviewId":"gp:abc", "text":"x", "editConsent":true}),
            json!({"action":"submitReply", "packageName":"com.example.product", "authMode":"adc", "reviewId":"gp:abc", "text":"x"}),
            json!({"action":"submitReply", "packageName":"com.example.product", "authMode":"adc", "reviewId":"gp:abc", "text":"x", "confirmed":1}),
        ] { assert!(request(value).is_err()); }
    }

    #[test]
    fn worker_failure_exposes_only_closed_categories() {
        let failure = worker_failure(&json!({"code":"play_dashboard_refused",
            "kind":"rate-limited", "status":429, "reason":"rateLimitExceeded",
            "message":"Bearer SECRET-TOKEN"}));
        assert_eq!(failure.code, "play_dashboard_refused_rate-limited");
        assert!(failure.retryable);
        assert!(!failure.message.contains("HTTP 429"));
        assert!(!failure.message.contains("rateLimitExceeded"));
        assert!(!failure.message.contains("SECRET-TOKEN"));
        let hostile = worker_failure(&json!({"code":"play_dashboard_refused",
            "kind":"Bad Kind", "status":"401", "reason":"a\nb"}));
        assert_eq!(hostile.code, "play_dashboard_refused");
        assert!(!hostile.message.contains("a\nb"));
    }

    #[cfg(unix)]
    #[test]
    fn adc_file_requires_owner_only_mode_regular_file_and_no_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "mrk-play-dashboard-adc-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("application_default_credentials.json");
        std::fs::write(&path, b"{\"type\":\"authorized_user\"}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_adc_file(&path).unwrap().unwrap().as_slice(),
                   b"{\"type\":\"authorized_user\"}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_adc_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_adc_file(&link).is_err());
        assert!(read_adc_file(&root.join("missing.json")).unwrap().is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    #[test]
    fn windows_adc_file_requires_owner_only_dacl_regular_file_and_local_path() {
        use mrk_windows_installed_native::ntfs_private;

        let root = std::env::temp_dir().join(format!(
            "mrk-play-dashboard-adc-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        ntfs_private::create_private_dir(&root).unwrap();
        let path = root.join("application_default_credentials.json");
        let mut file = ntfs_private::open_file_nofollow(&path, true, true, true).unwrap();
        file.write_all(b"{\"type\":\"authorized_user\"}").unwrap();
        ntfs_private::sync_file(&file).unwrap();
        ntfs_private::close_file(file).unwrap();
        assert_eq!(read_adc_file(&path).unwrap().unwrap().as_slice(),
                   b"{\"type\":\"authorized_user\"}");
        assert!(read_adc_file(&root.join("missing.json")).unwrap().is_none());
        assert!(read_adc_file(Path::new(r"\\server\share\adc.json")).is_err());
        assert!(read_adc_file(&root.join("..\\escape.json")).is_err());
        assert!(read_adc_file(Path::new("relative\\adc.json")).is_err());
        ntfs_private::delete_file_exact(&path).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn worker_projection_checks_action_target_text_and_nested_data() {
        let mut input = json!({"action":"prepareReply","authMode":"adc",
            "packageName":"com.example.app","reviewId":"r","text":"Thank you"});
        let prepared = request(input.clone()).unwrap();
        let ok = json!({"packageName":"com.example.app","reviewId":"r","text":"Thank you"});
        assert_eq!(project_success(ok.clone(), &prepared).unwrap(), ok);
        let mut wrong = ok.clone();
        wrong["text"] = json!("different");
        assert!(project_success(wrong, &prepared).is_err());
        input["action"] = json!("submitReply");
        input["confirmed"] = json!(true);
        assert!(project_success(ok, &request(input).unwrap()).is_err());

        let snapshot = request(json!({"action":"snapshot","authMode":"vault",
            "packageName":"com.example.app","editConsent":true})).unwrap();
        let mut page = json!({"packageName":"com.example.app","reviews":[{"reviewId":"r",
            "developerReply":{"text":"Hello","extra":"opaque"}}],"capabilities":{"prepareReply":true},
            "warnings":["opaque"],"extra":"opaque"});
        let projected = project_success(page.clone(), &snapshot).unwrap();
        assert_eq!(projected["reviews"][0]["developerReply"], json!({"text":"Hello"}));
        assert!(!projected.to_string().contains("opaque"));
        page["extra"] = json!({"accessToken":"sensitive"});
        assert!(project_success(page, &snapshot).is_err());
    }

    #[test]
    fn private_payload_has_no_credential_or_token_fields() {
        let parsed = request(json!({"action":"submitReply", "packageName":"com.example.product",
            "authMode":"vault", "reviewId":"gp:abc", "text":"hello", "confirmed":true})).unwrap();
        let value = parsed.payload();
        assert_eq!(value, json!({"action":"submitReply", "packageName":"com.example.product",
            "authMode":"vault", "reviewId":"gp:abc", "text":"hello", "confirmed":true}));
        assert!(!format!("{value}").contains("access_token"));
    }
}
