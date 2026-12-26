//! Cross-platform Direct Store Delivery Tauri IPC boundary (#79, #176).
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
//! * App Store Connect ``ipa-build-upload`` implements Build Uploads API 4.1
//!   (``POST /v1/buildUploads`` -> ``POST /v1/buildUploadFiles`` -> presigned
//!   chunk ``PUT``s with zero ASC JWT -> ``PATCH /v1/buildUploadFiles/{id}`` ->
//!   readback verification), while remaining tagged ``unverified_until_live_64``
//!   and requiring explicit opt-in until live-account verification in ``#64``.
//! * Single-use confirmation digest binds exact artifact SHA-256, provider,
//!   target, and release mode; replay fails closed.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::BridgeError;

const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ZIP_CD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_IPA_INFO_PLIST_BYTES: u64 = 1024 * 1024;
const MAX_UPLOAD_OPERATIONS: usize = 10_000;
const MAX_UPLOAD_CHUNK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_UPLOAD_CHUNK_RETRIES: usize = 2;
const MAX_RETRY_BACKOFF_SECS: u64 = 60;
const UPLOAD_CHUNK_TIMEOUT_SECS: u64 = 300;
#[cfg(feature = "desktop-shell")]
const DEFAULT_UPLOAD_DEADLINE_SECS: u64 = 3600;
#[cfg(feature = "desktop-shell")]
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(feature = "desktop-shell")]
const ASC_DEFAULT_TIMEOUT_SECS: u64 = 60;

const ASC_API_BASE: &str = "https://api.appstoreconnect.apple.com/v1";
const ASC_HOST: &str = "api.appstoreconnect.apple.com";
const PLAY_HOST: &str = "androidpublisher.googleapis.com";
const ASC_BUILD_UPLOAD_VERIFICATION_STATUS: &str = "unverified_until_live_64";
const PLAY_VERIFICATION_STATUS: &str = "cross-platform-rest-ready-awaiting-live-64";

const ASC_ALLOWED_UPLOAD_HOST_SUFFIXES: &[&str] = &[
    ".blobstore.apple.com",
    ".apple.com",
    ".mzstatic.com",
    ".icloud-content.com",
    ".cdn-apple.com",
    ".apple-cloudkit.com",
    ".amazonaws.com",
];

const FORBIDDEN_UPLOAD_HEADERS: &[&str] = &[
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
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArtifactFileId {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[derive(Clone, Debug)]
struct ArtifactInfo {
    sha256: String,
    md5: String,
    size: u64,
    file_id: ArtifactFileId,
    cf_bundle_version: Option<String>,
}

#[derive(Clone, Debug)]
struct PreparedPlan {
    provider: String,
    operation: String,
    app_identifier: String,
    target: String,
    release_mode: String,
    artifact_sha256: Option<String>,
    artifact_md5: Option<String>,
    artifact_bytes: u64,
    artifact_path: Option<PathBuf>,
    artifact_file_id: Option<ArtifactFileId>,
    version_string: Option<String>,
    build_version: Option<String>,
    platform_name: Option<String>,
    ipa_filename: Option<String>,
    confirmation_digest: String,
    requires_production_confirm: bool,
    verification_status: String,
}

#[derive(Clone, Default)]
pub(crate) struct DirectDeliveryState {
    pending: Arc<Mutex<Option<PreparedPlan>>>,
}

#[derive(Clone, Debug)]
pub(crate) struct WireResponse {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<String>,
    pub(crate) body: Vec<u8>,
}

pub(crate) trait StoreHttpTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<WireResponse, BridgeError>;
}

pub(crate) struct AscExecutionContext<'a> {
    pub(crate) asc_transport: &'a dyn StoreHttpTransport,
    pub(crate) upload_transport: &'a dyn StoreHttpTransport,
    pub(crate) asc_jwt: &'a str,
    pub(crate) cancel_check: Option<&'a dyn Fn() -> bool>,
    pub(crate) upload_timeout: Duration,
    pub(crate) sleeper: Option<&'a dyn Fn(Duration)>,
}

#[cfg(feature = "desktop-shell")]
struct ReqwestStoreTransport {
    client: reqwest::blocking::Client,
    presigned_only: bool,
}

#[cfg(feature = "desktop-shell")]
impl ReqwestStoreTransport {
    fn new(timeout_secs: u64, presigned_only: bool) -> Result<Self, BridgeError> {
        let client = reqwest::blocking::Client::builder()
            .user_agent("Mobile-Release-Kit")
            .https_only(true)
            .no_proxy()
            .timeout(Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| BridgeError::new("network_error", "Failed to initialize hardened HTTPS transport."))?;
        Ok(Self { client, presigned_only })
    }
}

#[cfg(feature = "desktop-shell")]
impl StoreHttpTransport for ReqwestStoreTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<WireResponse, BridgeError> {
        if self.presigned_only {
            validate_presigned_upload_url(url)?;
            if headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                return Err(BridgeError::new(
                    "direct_delivery_invalid_upload_operation",
                    "Refused to send Authorization header to presigned storage origin.",
                ));
            }
        } else {
            validate_asc_control_url(url)?;
        }
        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| BridgeError::new("direct_delivery_invalid_method", "Unsupported HTTP method."))?;
        let mut builder = self.client.request(req_method, url);
        if let Some(req_timeout) = timeout {
            builder = builder.timeout(req_timeout);
        }
        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            builder = builder.body(body);
        }
        let response = builder
            .send()
            .map_err(|_| BridgeError::new("network_error", "HTTPS request to Store origin failed."))?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if (300..400).contains(&status) {
            return Err(BridgeError::new(
                "redirect_refused",
                "Store HTTP redirects are refused to protect credentials.",
            ));
        }
        let mut raw = Vec::new();
        response
            .take((MAX_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| BridgeError::new("network_error", "Failed reading Store HTTP response body."))?;
        if raw.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(BridgeError::new(
                "response_too_large",
                "Store HTTP response exceeded maximum allowed bound.",
            ));
        }
        Ok(WireResponse { status, retry_after, body: raw })
    }
}

#[cfg(feature = "desktop-shell")]
fn resolve_vault_asc_jwt() -> Option<zeroize::Zeroizing<String>> {
    // Vault-backed ASC ES256 JWT minting is gated on live account verification (#64).
    // Credentials are never accepted from renderer IPC JSON.
    None
}

/// Pure safe RFC 1321 MD5 implementation (used strictly for Apple ASC
/// Build Uploads API 4.1 checksum interoperability alongside SHA-256).
struct Md5 {
    state: [u32; 4],
    total_bytes: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Md5 {
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];

    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            total_bytes: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
        let mut w = [0u32; 16];
        for (i, slot) in w.iter_mut().enumerate() {
            let j = i * 4;
            *slot = u32::from_le_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = *state;
        for (i, (&k_i, &s_i)) in Self::K.iter().zip(Self::S.iter()).enumerate() {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let mixed = a
                .wrapping_add(f)
                .wrapping_add(k_i)
                .wrapping_add(w[g])
                .rotate_left(s_i);
            b = b.wrapping_add(mixed);
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            Self::compress(&mut self.state, &block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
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
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_production_track(value: &str) -> bool {
    value.eq_ignore_ascii_case("production")
}

fn normalize_play_track(value: &str) -> String {
    if value.eq_ignore_ascii_case("internal")
        || value.eq_ignore_ascii_case("alpha")
        || value.eq_ignore_ascii_case("beta")
        || value.eq_ignore_ascii_case("production")
    {
        value.to_ascii_lowercase()
    } else {
        value.to_owned()
    }
}

fn valid_asc_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn valid_version_string(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    let mut count = 0usize;
    for part in value.split('.') {
        count += 1;
        if count > 4 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn valid_ipa_filename(value: &str) -> bool {
    let Some(stem) = value.strip_suffix(".ipa") else {
        return false;
    };
    if stem.is_empty() || stem.len() > 124 {
        return false;
    }
    let bytes = stem.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= 8192 && !value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn valid_jwt(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8192
        && !value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn validate_asc_control_url(url: &str) -> Result<(), BridgeError> {
    if url.is_empty()
        || url.len() > 8192
        || !url.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || url.contains('#')
    {
        return Err(BridgeError::new(
            "direct_delivery_forbidden_origin",
            "ASC request URL contains forbidden characters.",
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(BridgeError::new(
            "direct_delivery_forbidden_origin",
            "ASC request URL must use HTTPS.",
        ));
    };
    let Some((authority, _path)) = rest.split_once('/') else {
        return Err(BridgeError::new(
            "direct_delivery_forbidden_origin",
            "ASC request URL missing path.",
        ));
    };
    if authority.contains('@') || authority.contains('?') || authority.contains('\\') {
        return Err(BridgeError::new(
            "direct_delivery_forbidden_origin",
            "ASC request URL authority is invalid.",
        ));
    }
    let host_ok = authority.eq_ignore_ascii_case(ASC_HOST)
        || authority.eq_ignore_ascii_case("api.appstoreconnect.apple.com:443");
    if !host_ok {
        return Err(BridgeError::new(
            "direct_delivery_forbidden_origin",
            "ASC request URL escaped the fixed HTTPS origin allowlist.",
        ));
    }
    Ok(())
}

pub(crate) fn validate_presigned_upload_url(url: &str) -> Result<(), BridgeError> {
    if url.is_empty()
        || url.len() > 8192
        || !url.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || url.contains('#')
    {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL contains forbidden characters or exceeds length bound.",
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL must use HTTPS.",
        ));
    };
    let Some((authority, _path)) = rest.split_once('/') else {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL must include a path.",
        ));
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('\\')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL authority is invalid.",
        ));
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return Err(BridgeError::new(
                    "direct_delivery_invalid_upload_url",
                    "Presigned upload URL must use port 443.",
                ));
            }
            h
        }
        None => authority,
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower.len() > 253
        || host_lower.starts_with('.')
        || host_lower.ends_with('.')
        || host_lower.contains("..")
        || host_lower == "localhost"
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
        || host_lower == ASC_HOST
        || host_lower == PLAY_HOST
        || host_lower.parse::<IpAddr>().is_ok()
    {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL host is disallowed.",
        ));
    }
    let valid_labels = host_lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !valid_labels {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL host contains invalid DNS labels.",
        ));
    }
    let suffix_ok = ASC_ALLOWED_UPLOAD_HOST_SUFFIXES
        .iter()
        .any(|suffix| host_lower.ends_with(suffix) && host_lower.len() > suffix.len());
    if !suffix_ok {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_url",
            "Presigned upload URL host is outside Apple/storage allowlist.",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct AscUploadOp {
    url: String,
    offset: u64,
    length: u64,
    headers: Vec<(String, String)>,
}

fn validate_upload_operations(
    raw_ops: Option<&Value>,
    file_size: u64,
    asc_jwt: &str,
) -> Result<Vec<AscUploadOp>, BridgeError> {
    let ops_arr = raw_ops.and_then(Value::as_array).ok_or_else(|| {
        BridgeError::new(
            "direct_delivery_invalid_upload_operations",
            "ASC buildUploadFiles did not return a valid uploadOperations list.",
        )
    })?;
    if ops_arr.is_empty() || ops_arr.len() > MAX_UPLOAD_OPERATIONS {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_operations",
            "ASC buildUploadFiles uploadOperations count is out of bounds.",
        ));
    }
    let max_chunk = MAX_UPLOAD_CHUNK_BYTES.min(file_size);
    let mut parsed = Vec::with_capacity(ops_arr.len());
    for entry in ops_arr {
        let obj = entry.as_object().ok_or_else(|| {
            BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "Upload operation entry must be a JSON object.",
            )
        })?;
        if obj.get("method").and_then(Value::as_str) != Some("PUT") {
            return Err(BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "ASC upload operation must use HTTP PUT.",
            ));
        }
        let url = obj.get("url").and_then(Value::as_str).ok_or_else(|| {
            BridgeError::new(
                "direct_delivery_invalid_upload_url",
                "ASC upload operation missing URL.",
            )
        })?;
        validate_presigned_upload_url(url)?;
        let offset = obj.get("offset").and_then(Value::as_u64).ok_or_else(|| {
            BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "ASC upload operation offset must be a non-negative integer.",
            )
        })?;
        let length = obj.get("length").and_then(Value::as_u64).ok_or_else(|| {
            BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "ASC upload operation length must be a positive integer.",
            )
        })?;
        if offset >= file_size
            || length == 0
            || length > max_chunk
            || offset.checked_add(length).is_none_or(|end| end > file_size)
        {
            return Err(BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "ASC upload operation byte range is invalid or out of bounds.",
            ));
        }
        let mut clean_headers = Vec::new();
        let mut seen_headers: HashSet<String> = HashSet::new();
        if let Some(raw_headers) = obj.get("requestHeaders") {
            if !raw_headers.is_null() {
                let hdr_arr = raw_headers.as_array().ok_or_else(|| {
                    BridgeError::new(
                        "direct_delivery_invalid_upload_operation",
                        "Upload operation requestHeaders must be an array.",
                    )
                })?;
                if hdr_arr.len() > 64 {
                    return Err(BridgeError::new(
                        "direct_delivery_invalid_upload_operation",
                        "Upload operation requestHeaders exceeded safety bound.",
                    ));
                }
                for hdr in hdr_arr {
                    let hobj = hdr.as_object().ok_or_else(|| {
                        BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation header must be an object.",
                        )
                    })?;
                    let name = hobj.get("name").and_then(Value::as_str).ok_or_else(|| {
                        BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation header missing name.",
                        )
                    })?;
                    let value = hobj.get("value").and_then(Value::as_str).ok_or_else(|| {
                        BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation header missing value.",
                        )
                    })?;
                    if !valid_header_name(name) || !valid_header_value(value) {
                        return Err(BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation header name or value is invalid.",
                        ));
                    }
                    let lower = name.to_ascii_lowercase();
                    if !seen_headers.insert(lower.clone()) {
                        return Err(BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Duplicate upload operation header refused.",
                        ));
                    }
                    if FORBIDDEN_UPLOAD_HEADERS.contains(&lower.as_str()) {
                        return Err(BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Forbidden upload operation header refused.",
                        ));
                    }
                    if !asc_jwt.is_empty() && value.contains(asc_jwt) {
                        return Err(BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation header must not embed ASC JWT.",
                        ));
                    }
                    if lower == "content-length" && value != length.to_string().as_str() {
                        return Err(BridgeError::new(
                            "direct_delivery_invalid_upload_operation",
                            "Upload operation Content-Length header disagrees with chunk length.",
                        ));
                    }
                    clean_headers.push((name.to_owned(), value.to_owned()));
                }
            }
        }
        parsed.push(AscUploadOp {
            url: url.to_owned(),
            offset,
            length,
            headers: clean_headers,
        });
    }

    parsed.sort_by_key(|op| (op.offset, op.length));
    let mut cursor = 0u64;
    for op in &parsed {
        if op.offset < cursor {
            return Err(BridgeError::new(
                "direct_delivery_invalid_upload_operations_overlap",
                "ASC upload operations have overlapping byte ranges.",
            ));
        }
        if op.offset > cursor {
            return Err(BridgeError::new(
                "direct_delivery_invalid_upload_operations_gap",
                "ASC upload operations have a byte gap.",
            ));
        }
        cursor = cursor.checked_add(op.length).ok_or_else(|| {
            BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "ASC upload operation range overflowed.",
            )
        })?;
    }
    if cursor != file_size {
        return Err(BridgeError::new(
            "direct_delivery_invalid_upload_operations_incomplete",
            "ASC upload operations do not cover the entire IPA.",
        ));
    }
    Ok(parsed)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, BridgeError> {
    let slice = bytes.get(offset..offset + 2).ok_or_else(|| {
        BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP header is truncated.")
    })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, BridgeError> {
    let slice = bytes.get(offset..offset + 4).ok_or_else(|| {
        BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP header is truncated.")
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, BridgeError> {
    let slice = bytes.get(offset..offset + 8).ok_or_else(|| {
        BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP64 header is truncated.")
    })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn is_ipa_info_plist(entry_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix("Payload/") else {
        return false;
    };
    let Some(app_name) = rest.strip_suffix(".app/Info.plist") else {
        return false;
    };
    !app_name.is_empty() && !app_name.contains('/')
}

struct DeflateBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> DeflateBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, byte_pos: 0, bit_buf: 0, bit_count: 0 }
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        if n > 16 {
            return None;
        }
        while self.bit_count < n {
            let b = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = (1u32 << n) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Some(val)
    }

    fn align_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_aligned_bytes(&mut self, n: usize) -> Option<Vec<u8>> {
        self.align_byte();
        let mut out = Vec::with_capacity(n);
        while self.bit_count >= 8 && out.len() < n {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
        let rem = n - out.len();
        if rem > 0 {
            let end = self.byte_pos.checked_add(rem)?;
            out.extend_from_slice(self.data.get(self.byte_pos..end)?);
            self.byte_pos = end;
        }
        Some(out)
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > 15 {
                return None;
            }
            if l > 0 {
                counts[l] = counts[l].checked_add(1)?;
                if l > max_len {
                    max_len = l;
                }
            }
        }
        if max_len == 0 {
            return Some(Self { counts, symbols: Vec::new(), max_len: 0 });
        }
        // Reject oversubscribed Huffman trees.
        let mut left: i32 = 1;
        for &c in &counts[1..=max_len] {
            left = left.checked_mul(2)?.checked_sub(i32::from(c))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for len in 1..=max_len {
            offsets[len] = total;
            total += usize::from(counts[len]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = u16::try_from(sym).ok()?;
                offsets[l] += 1;
            }
        }
        Some(Self { counts, symbols, max_len })
    }

    fn decode(&self, reader: &mut DeflateBitReader<'_>) -> Option<u16> {
        if self.max_len == 0 {
            return None;
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=self.max_len {
            code |= i32::try_from(reader.read_bits(1)?).ok()?;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = index.checked_add(usize::try_from(code - first).ok()?)?;
                return self.symbols.get(sym_idx).copied();
            }
            index += usize::from(self.counts[len]);
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn inflate_raw_deflate_bounded(compressed: &[u8], max_out: usize) -> Option<Vec<u8>> {
    const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    ];

    let mut reader = DeflateBitReader::new(compressed);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let hdr = reader.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return None;
                }
                let block_len = usize::from(len);
                if out.len().checked_add(block_len)? > max_out {
                    return None;
                }
                out.extend_from_slice(&reader.read_aligned_bytes(block_len)?);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    let mut lit_lens = [0u8; 288];
                    for slot in &mut lit_lens[0..144] { *slot = 8; }
                    for slot in &mut lit_lens[144..256] { *slot = 9; }
                    for slot in &mut lit_lens[256..280] { *slot = 7; }
                    for slot in &mut lit_lens[280..288] { *slot = 8; }
                    let dist_lens = [5u8; 32];
                    (HuffmanTree::from_lengths(&lit_lens)?, HuffmanTree::from_lengths(&dist_lens)?)
                } else {
                    let hlit = usize::try_from(reader.read_bits(5)?).ok()? + 257;
                    let hdist = usize::try_from(reader.read_bits(5)?).ok()? + 1;
                    let hclen = usize::try_from(reader.read_bits(4)?).ok()? + 4;
                    if hlit > 286 || hdist > 32 {
                        return None;
                    }
                    let mut cl_lens = [0u8; 19];
                    for &idx in &CL_ORDER[..hclen] {
                        cl_lens[idx] = u8::try_from(reader.read_bits(3)?).ok()?;
                    }
                    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
                    let total = hlit + hdist;
                    let mut lengths = Vec::with_capacity(total);
                    while lengths.len() < total {
                        let sym = cl_tree.decode(&mut reader)?;
                        match sym {
                            0..=15 => lengths.push(sym as u8),
                            16 => {
                                let prev = *lengths.last()?;
                                let repeat = usize::try_from(reader.read_bits(2)?).ok()? + 3;
                                if lengths.len() + repeat > total {
                                    return None;
                                }
                                lengths.resize(lengths.len() + repeat, prev);
                            }
                            17 => {
                                let repeat = usize::try_from(reader.read_bits(3)?).ok()? + 3;
                                if lengths.len() + repeat > total {
                                    return None;
                                }
                                lengths.resize(lengths.len() + repeat, 0);
                            }
                            18 => {
                                let repeat = usize::try_from(reader.read_bits(7)?).ok()? + 11;
                                if lengths.len() + repeat > total {
                                    return None;
                                }
                                lengths.resize(lengths.len() + repeat, 0);
                            }
                            _ => return None,
                        }
                    }
                    (
                        HuffmanTree::from_lengths(&lengths[..hlit])?,
                        HuffmanTree::from_lengths(&lengths[hlit..total])?,
                    )
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_out {
                                return None;
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let len_idx = usize::from(sym - 257);
                            let extra_bits = LEN_EXTRA[len_idx];
                            let extra = if extra_bits > 0 {
                                usize::try_from(reader.read_bits(extra_bits)?).ok()?
                            } else {
                                0
                            };
                            let copy_len = LEN_BASE[len_idx].checked_add(extra)?;
                            let dist_sym = usize::from(dist_tree.decode(&mut reader)?);
                            if dist_sym >= DIST_BASE.len() {
                                return None;
                            }
                            let dist_extra_bits = DIST_EXTRA[dist_sym];
                            let dist_extra = if dist_extra_bits > 0 {
                                usize::try_from(reader.read_bits(dist_extra_bits)?).ok()?
                            } else {
                                0
                            };
                            let dist = DIST_BASE[dist_sym].checked_add(dist_extra)?;
                            if dist == 0 || dist > out.len() || out.len().checked_add(copy_len)? > max_out {
                                return None;
                            }
                            for _ in 0..copy_len {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        if bfinal != 0 {
            break;
        }
    }
    Some(out)
}

fn extract_ipa_cf_bundle_version(
    file: &mut std::fs::File,
    size: u64,
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_offset: u32,
) -> Option<String> {
    if !matches!(method, 0 | 8)
        || uncomp_size == 0
        || u64::from(uncomp_size) > MAX_IPA_INFO_PLIST_BYTES
        || comp_size == 0
        || u64::from(comp_size) > MAX_IPA_INFO_PLIST_BYTES.saturating_mul(2)
        || (method == 0 && comp_size != uncomp_size)
        || local_offset == 0xFFFF_FFFF
    {
        return None;
    }
    let offset_u64 = u64::from(local_offset);
    if offset_u64.checked_add(30).is_none_or(|end| end > size) {
        return None;
    }
    file.seek(SeekFrom::Start(offset_u64)).ok()?;
    let mut lh = [0u8; 30];
    file.read_exact(&mut lh).ok()?;
    if &lh[..4] != b"PK\x03\x04" {
        return None;
    }
    let l_name_len = u64::from(u16::from_le_bytes([lh[26], lh[27]]));
    let l_extra_len = u64::from(u16::from_le_bytes([lh[28], lh[29]]));
    let data_start = offset_u64
        .checked_add(30)?
        .checked_add(l_name_len)?
        .checked_add(l_extra_len)?;
    let read_len = usize::try_from(comp_size).ok()?;
    if data_start
        .checked_add(u64::from(comp_size))
        .is_none_or(|end| end > size)
    {
        return None;
    }
    file.seek(SeekFrom::Start(data_start)).ok()?;
    let mut payload = vec![0u8; read_len];
    file.read_exact(&mut payload).ok()?;
    let raw = if method == 0 {
        payload
    } else {
        let inflated = inflate_raw_deflate_bounded(&payload, usize::try_from(uncomp_size).ok()?)?;
        if inflated.len() != usize::try_from(uncomp_size).ok()? {
            return None;
        }
        inflated
    };
    let dict = plist::Value::from_reader(Cursor::new(raw))
        .ok()?
        .into_dictionary()?;
    dict.get("CFBundleVersion")
        .and_then(plist::Value::as_string)
        .filter(|v| valid_version_string(v, 18))
        .map(str::to_owned)
}

fn validate_zip_artifact_entries(
    file: &mut std::fs::File,
    size: u64,
    expected_ext: &str,
) -> Result<Option<String>, BridgeError> {
    if size < 22 {
        return Err(BridgeError::new(
            "direct_delivery_invalid_artifact",
            "Artifact is too small to be a valid ZIP archive.",
        ));
    }
    let tail_len = usize::try_from(size.min(65_557)).unwrap_or(65_557);
    let tail_start = size - (tail_len as u64);
    file.seek(SeekFrom::Start(tail_start)).map_err(|_| {
        BridgeError::new("direct_delivery_invalid_artifact", "Could not seek artifact ZIP directory.")
    })?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).map_err(|_| {
        BridgeError::new("direct_delivery_invalid_artifact", "Could not read artifact ZIP tail.")
    })?;

    let mut eocd_pos: Option<usize> = None;
    for i in (0..=tail_len.saturating_sub(22)).rev() {
        if tail.get(i..i + 4) == Some(b"PK\x05\x06") {
            let comment_len = usize::from(read_u16_le(&tail, i + 20)?);
            if i + 22 + comment_len == tail_len {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd_idx = eocd_pos.ok_or_else(|| {
        BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP EOCD record missing.")
    })?;
    let mut cd_entries = u64::from(read_u16_le(&tail, eocd_idx + 10)?);
    let mut cd_size = u64::from(read_u32_le(&tail, eocd_idx + 12)?);
    let mut cd_offset = u64::from(read_u32_le(&tail, eocd_idx + 16)?);

    if cd_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd_idx < 20 || tail.get(eocd_idx - 20..eocd_idx - 16) != Some(b"PK\x06\x07") {
            return Err(BridgeError::new(
                "direct_delivery_invalid_artifact",
                "Artifact ZIP64 EOCD locator missing.",
            ));
        }
        let z64_offset = read_u64_le(&tail, eocd_idx - 12)?;
        if z64_offset.checked_add(56).is_none_or(|end| end > size) {
            return Err(BridgeError::new(
                "direct_delivery_invalid_artifact",
                "Artifact ZIP64 EOCD offset out of bounds.",
            ));
        }
        file.seek(SeekFrom::Start(z64_offset)).map_err(|_| {
            BridgeError::new("direct_delivery_invalid_artifact", "Failed seeking ZIP64 EOCD.")
        })?;
        let mut z64 = [0u8; 56];
        file.read_exact(&mut z64).map_err(|_| {
            BridgeError::new("direct_delivery_invalid_artifact", "Failed reading ZIP64 EOCD.")
        })?;
        if &z64[..4] != b"PK\x06\x06" {
            return Err(BridgeError::new(
                "direct_delivery_invalid_artifact",
                "Artifact ZIP64 EOCD signature invalid.",
            ));
        }
        cd_entries = read_u64_le(&z64, 32)?;
        cd_size = read_u64_le(&z64, 40)?;
        cd_offset = read_u64_le(&z64, 48)?;
    }

    if cd_size > MAX_ZIP_CD_BYTES
        || cd_offset.checked_add(cd_size).is_none_or(|end| end > size)
    {
        return Err(BridgeError::new(
            "direct_delivery_invalid_artifact",
            "Artifact ZIP central directory exceeds bounds.",
        ));
    }
    let cd_len = usize::try_from(cd_size).map_err(|_| {
        BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP central directory too large.")
    })?;
    file.seek(SeekFrom::Start(cd_offset)).map_err(|_| {
        BridgeError::new("direct_delivery_invalid_artifact", "Failed seeking ZIP central directory.")
    })?;
    let mut cd = vec![0u8; cd_len];
    file.read_exact(&mut cd).map_err(|_| {
        BridgeError::new("direct_delivery_invalid_artifact", "Failed reading ZIP central directory.")
    })?;

    let mut pos = 0usize;
    let mut seen_entries = 0u64;
    let mut structure_ok = false;
    let mut info_plist_entry: Option<(u16, u32, u32, u32)> = None;
    while pos < cd.len() {
        if cd.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(BridgeError::new(
                "direct_delivery_invalid_artifact",
                "Artifact ZIP central directory contains a corrupt entry.",
            ));
        }
        let method = read_u16_le(&cd, pos + 10)?;
        let comp_size = read_u32_le(&cd, pos + 20)?;
        let uncomp_size = read_u32_le(&cd, pos + 24)?;
        let name_len = usize::from(read_u16_le(&cd, pos + 28)?);
        let extra_len = usize::from(read_u16_le(&cd, pos + 30)?);
        let comment_len = usize::from(read_u16_le(&cd, pos + 32)?);
        let local_offset = read_u32_le(&cd, pos + 42)?;
        let name_start = pos + 46;
        let name_end = name_start.checked_add(name_len).ok_or_else(|| {
            BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP entry length overflow.")
        })?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| {
                BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP entry stride overflow.")
            })?;
        let name_bytes = cd.get(name_start..name_end).ok_or_else(|| {
            BridgeError::new("direct_delivery_invalid_artifact", "Artifact ZIP entry truncated.")
        })?;
        if let Ok(name) = std::str::from_utf8(name_bytes) {
            match expected_ext {
                "ipa" if is_ipa_info_plist(name) => {
                    structure_ok = true;
                    if info_plist_entry.is_none() {
                        info_plist_entry = Some((method, comp_size, uncomp_size, local_offset));
                    }
                }
                "aab" if name == "BundleConfig.pb" || name == "base/manifest/AndroidManifest.xml" => {
                    structure_ok = true;
                }
                "apk" if name == "AndroidManifest.xml" => structure_ok = true,
                _ => {}
            }
        }
        seen_entries += 1;
        pos = next_pos;
    }

    if seen_entries == 0 || (cd_entries > 0 && seen_entries != cd_entries) {
        return Err(BridgeError::new(
            "direct_delivery_invalid_artifact",
            "Artifact ZIP entry count did not match central directory.",
        ));
    }
    if !structure_ok {
        let msg = match expected_ext {
            "ipa" => "IPA archive is missing Payload/<App>.app/Info.plist.",
            "aab" => "AAB archive is missing BundleConfig.pb / base/manifest/AndroidManifest.xml.",
            "apk" => "APK archive is missing AndroidManifest.xml.",
            _ => "Artifact archive structure is invalid.",
        };
        return Err(BridgeError::new("direct_delivery_invalid_artifact", msg));
    }
    let cf_bundle_version = info_plist_entry.and_then(|(method, comp_size, uncomp_size, local_offset)| {
        extract_ipa_cf_bundle_version(file, size, method, comp_size, uncomp_size, local_offset)
    });
    Ok(cf_bundle_version)
}

fn file_identity(meta: &std::fs::Metadata) -> ArtifactFileId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ArtifactFileId {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ArtifactFileId {
            dev: meta.creation_time(),
            ino: meta.last_write_time(),
            size: meta.file_size(),
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ArtifactFileId {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
        }
    }
}

#[cfg(target_os = "macos")]
fn checked_darwin_root_alias(current: &Path, meta: &std::fs::Metadata) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let name = if current == Path::new("/tmp") {
        "tmp"
    } else if current == Path::new("/var") {
        "var"
    } else {
        return None;
    };
    if !meta.file_type().is_symlink() || meta.uid() != 0 {
        return None;
    }
    let target = std::fs::read_link(current).ok()?;
    let rel_expected = format!("private/{name}");
    let abs_expected = format!("/private/{name}");
    if target.as_path() != Path::new(&rel_expected) && target.as_path() != Path::new(&abs_expected) {
        return None;
    }
    let root_meta = std::fs::symlink_metadata("/").ok()?;
    let priv_meta = std::fs::symlink_metadata("/private").ok()?;
    let phys = PathBuf::from(format!("/private/{name}"));
    let phys_meta = std::fs::symlink_metadata(&phys).ok()?;
    if !root_meta.is_dir() || root_meta.uid() != 0 || (root_meta.mode() & 0o022) != 0 {
        return None;
    }
    if !priv_meta.is_dir() || priv_meta.uid() != 0 || (priv_meta.mode() & 0o022) != 0 {
        return None;
    }
    if !phys_meta.is_dir() || phys_meta.uid() != 0 {
        return None;
    }
    if name == "var" && (phys_meta.mode() & 0o022) != 0 {
        return None;
    }
    if name == "tmp" && (phys_meta.mode() & 0o022) != 0 && (phys_meta.mode() & 0o1000) == 0 {
        return None;
    }
    Some(phys)
}

fn reject_ancestor_symlinks(path: &Path) -> Result<PathBuf, BridgeError> {
    let components: Vec<std::path::Component<'_>> = path.components().collect();
    let last_idx = components.len().saturating_sub(1);
    let mut current = PathBuf::new();
    for (idx, component) in components.iter().enumerate() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(BridgeError::new(
                "direct_delivery_invalid_artifact",
                "Artifact path must not contain parent directory traversal.",
            ));
        }
        current.push(component);
        if matches!(component, std::path::Component::Prefix(_) | std::path::Component::RootDir) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Selected artifact path could not be inspected."))?;
        if meta.file_type().is_symlink() {
            let is_ancestor = idx < last_idx;
            #[cfg(target_os = "macos")]
            if is_ancestor {
                if let Some(alias_dest) = checked_darwin_root_alias(&current, &meta) {
                    current = alias_dest;
                    continue;
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = is_ancestor;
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
    Ok(current)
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

fn hash_artifact_file(path_str: &str, expected_ext: &str) -> Result<ArtifactInfo, BridgeError> {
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
    let safe_path = reject_ancestor_symlinks(path)?;
    let mut file = open_regular_no_follow(&safe_path)?;
    let meta_before = file.metadata()
        .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Artifact metadata could not be read."))?;
    let file_id = file_identity(&meta_before);
    let size = meta_before.len();
    if size < 4 || size > MAX_ARTIFACT_BYTES {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact file size is outside supported bounds."));
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| BridgeError::new("direct_delivery_invalid_artifact", "Artifact file is unreadable or truncated."))?;
    if &magic != b"PK\x03\x04" {
        return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact must be a valid ZIP-based bundle (.aab/.apk/.ipa)."));
    }
    let mut sha_hasher = Sha256::new();
    let mut md5_hasher = Md5::new();
    sha_hasher.update(magic);
    md5_hasher.update(&magic);
    let mut buf = [0u8; 256 * 1024];
    let mut total = 4u64;
    loop {
        let n = file.read(&mut buf)
            .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Failed reading artifact bytes."))?;
        if n == 0 {
            break;
        }
        sha_hasher.update(&buf[..n]);
        md5_hasher.update(&buf[..n]);
        total += n as u64;
        if total > MAX_ARTIFACT_BYTES {
            return Err(BridgeError::new("direct_delivery_invalid_artifact", "Artifact grew past maximum allowed size."));
        }
    }
    let cf_bundle_version = validate_zip_artifact_entries(&mut file, total, expected_ext)?;
    let meta_after = file.metadata()
        .map_err(|_| BridgeError::new("direct_delivery_missing_artifact", "Artifact metadata could not be re-verified."))?;
    if file_identity(&meta_after) != file_id || total != file_id.size {
        return Err(BridgeError::new(
            "direct_delivery_artifact_modified",
            "Artifact file changed on disk while preparing.",
        ));
    }
    Ok(ArtifactInfo {
        sha256: hex_lower(&sha_hasher.finalize()),
        md5: hex_lower(&md5_hasher.finalize()),
        size: total,
        file_id,
        cf_bundle_version,
    })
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

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn compute_confirmation_digest(
    provider: &str,
    operation: &str,
    app_id: &str,
    target: &str,
    release_mode: &str,
    artifact_sha256: Option<&str>,
    build_version: Option<&str>,
    ipa_filename: Option<&str>,
    user_fraction: Option<f64>,
) -> String {
    let mut map = serde_json::Map::new();
    map.insert("appIdentifier".into(), json!(app_id));
    map.insert("artifactSha256".into(), json!(artifact_sha256));
    if let Some(bv) = build_version {
        map.insert("buildVersion".into(), json!(bv));
    }
    if let Some(fname) = ipa_filename {
        map.insert("ipaFilename".into(), json!(fname));
    }
    map.insert("operation".into(), json!(operation));
    map.insert("provider".into(), json!(provider));
    map.insert("releaseMode".into(), json!(release_mode));
    map.insert("target".into(), json!(target));
    if let Some(frac) = user_fraction {
        map.insert("userFraction".into(), json!(frac));
    }
    let canonical = Value::Object(map);
    sha256_hex(canonical.to_string().as_bytes())
}

fn retry_backoff_duration(attempt: usize, retry_after: Option<&str>, remaining: Duration) -> Duration {
    let parsed_ra = retry_after
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .map(|secs| Duration::from_secs(secs.min(MAX_RETRY_BACKOFF_SECS)));
    let shift = u32::try_from(attempt).unwrap_or(6).min(6);
    let exp_secs = (1u64 << shift).min(MAX_RETRY_BACKOFF_SECS);
    let desired = parsed_ra.unwrap_or_else(|| Duration::from_secs(exp_secs));
    desired.min(remaining)
}

fn check_upload_limits(
    cancel_check: Option<&dyn Fn() -> bool>,
    deadline: Instant,
) -> Result<(), BridgeError> {
    if cancel_check.is_some_and(|check| check()) {
        return Err(BridgeError::new(
            "direct_delivery_upload_cancelled",
            "ASC IPA upload was cancelled.",
        ));
    }
    if Instant::now() >= deadline {
        return Err(BridgeError::new(
            "direct_delivery_upload_timeout",
            "ASC IPA upload exceeded overall deadline.",
        ));
    }
    Ok(())
}

fn asc_json_request(
    transport: &dyn StoreHttpTransport,
    asc_jwt: &str,
    method: &str,
    url: &str,
    body: Vec<u8>,
) -> Result<Value, BridgeError> {
    validate_asc_control_url(url)?;
    if !valid_jwt(asc_jwt) {
        return Err(BridgeError::new("direct_delivery_invalid_jwt", "ASC bearer JWT is invalid."));
    }
    let headers = vec![
        ("Authorization".to_owned(), format!("Bearer {asc_jwt}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];
    let resp = transport.send(method, url, &headers, body, None)?;
    if (300..400).contains(&resp.status) {
        return Err(BridgeError::new("redirect_refused", "ASC HTTP redirect refused."));
    }
    if resp.status == 401 {
        return Err(BridgeError::new("auth_expired", "ASC rejected authentication."));
    }
    if resp.status == 403 {
        return Err(BridgeError::new("forbidden", "ASC denied access to this resource."));
    }
    if resp.status == 429 {
        return Err(BridgeError::new("rate_limited", "ASC rate limit exceeded."));
    }
    if resp.status >= 500 {
        return Err(BridgeError::new("server_error", "ASC returned a server error."));
    }
    if !(200..300).contains(&resp.status) {
        return Err(BridgeError::new("store_request_rejected", "ASC rejected the request."));
    }
    if resp.body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&resp.body)
        .map_err(|_| BridgeError::new("invalid_response", "ASC returned malformed JSON."))
}

fn execute_asc_ipa_build_upload(
    plan: &PreparedPlan,
    ctx: &AscExecutionContext<'_>,
) -> Result<Value, BridgeError> {
    let deadline = Instant::now() + ctx.upload_timeout;
    check_upload_limits(ctx.cancel_check, deadline)?;

    let artifact_path = plan.artifact_path.as_ref().ok_or_else(|| {
        BridgeError::new("direct_delivery_missing_artifact", "Prepared IPA path unavailable.")
    })?;
    let expected_sha256 = plan.artifact_sha256.as_deref().ok_or_else(|| {
        BridgeError::new("direct_delivery_missing_artifact", "Prepared IPA SHA-256 unavailable.")
    })?;
    let expected_md5 = plan.artifact_md5.as_deref().ok_or_else(|| {
        BridgeError::new("direct_delivery_missing_artifact", "Prepared IPA MD5 unavailable.")
    })?;
    let expected_file_id = plan.artifact_file_id.ok_or_else(|| {
        BridgeError::new("direct_delivery_missing_artifact", "Prepared IPA file identity unavailable.")
    })?;
    let version_string = plan.version_string.as_deref().unwrap_or("1.0.0");
    let build_version = plan.build_version.as_deref().unwrap_or(version_string);
    let platform_name = plan.platform_name.as_deref().unwrap_or("IOS");
    let ipa_filename = plan.ipa_filename.as_deref().unwrap_or("App.ipa");
    let file_size = plan.artifact_bytes;

    // Step 1: POST /v1/buildUploads
    let upload_body = serde_json::to_vec(&json!({
        "data": {
            "type": "buildUploads",
            "attributes": {
                "cfBundleShortVersionString": version_string,
                "cfBundleVersion": build_version,
                "platform": platform_name,
            },
            "relationships": {
                "app": { "data": { "type": "apps", "id": plan.app_identifier } },
            },
        }
    }))
    .map_err(|_| BridgeError::protocol())?;
    let upload_resp = asc_json_request(
        ctx.asc_transport,
        ctx.asc_jwt,
        "POST",
        &format!("{ASC_API_BASE}/buildUploads"),
        upload_body,
    )?;
    let upload_data = upload_resp.get("data").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_response", "ASC buildUploads missing data object.")
    })?;
    let build_upload_id = upload_data.get("id").and_then(Value::as_str).unwrap_or("");
    if upload_data.get("type").and_then(Value::as_str) != Some("buildUploads")
        || !valid_asc_id(build_upload_id)
    {
        return Err(BridgeError::new(
            "invalid_build_upload_response",
            "ASC buildUploads did not return a valid buildUpload resource id.",
        ));
    }

    // Step 2: POST /v1/buildUploadFiles
    check_upload_limits(ctx.cancel_check, deadline)?;
    let file_body = serde_json::to_vec(&json!({
        "data": {
            "type": "buildUploadFiles",
            "attributes": {
                "assetType": "ASSET",
                "fileName": ipa_filename,
                "fileSize": file_size,
                "uti": "com.apple.ipa",
            },
            "relationships": {
                "buildUpload": { "data": { "type": "buildUploads", "id": build_upload_id } },
            },
        }
    }))
    .map_err(|_| BridgeError::protocol())?;
    let file_resp = asc_json_request(
        ctx.asc_transport,
        ctx.asc_jwt,
        "POST",
        &format!("{ASC_API_BASE}/buildUploadFiles"),
        file_body,
    )?;
    let file_data = file_resp.get("data").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_file_response", "ASC buildUploadFiles missing data object.")
    })?;
    let file_id = file_data.get("id").and_then(Value::as_str).unwrap_or("");
    let file_attrs = file_data.get("attributes").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_file_response", "ASC buildUploadFiles missing attributes.")
    })?;
    if file_data.get("type").and_then(Value::as_str) != Some("buildUploadFiles")
        || !valid_asc_id(file_id)
    {
        return Err(BridgeError::new(
            "invalid_build_upload_file_response",
            "ASC buildUploadFiles did not return a valid file resource.",
        ));
    }
    let operations = validate_upload_operations(
        file_attrs.get("uploadOperations"),
        file_size,
        ctx.asc_jwt,
    )?;

    // Step 3: Stream exact byte slices to presigned URLs (ZERO ASC Bearer JWT)
    let safe_path = reject_ancestor_symlinks(artifact_path)?;
    let mut file = open_regular_no_follow(&safe_path)?;
    let opened_meta = file.metadata().map_err(|_| {
        BridgeError::new("direct_delivery_missing_artifact", "Could not inspect IPA during execute.")
    })?;
    if file_identity(&opened_meta) != expected_file_id {
        return Err(BridgeError::new(
            "direct_delivery_artifact_modified",
            "IPA file changed on disk between prepare and execute.",
        ));
    }

    let mut stream_sha = Sha256::new();
    let mut stream_md5 = Md5::new();
    for op in &operations {
        check_upload_limits(ctx.cancel_check, deadline)?;
        let chunk_len = usize::try_from(op.length).map_err(|_| {
            BridgeError::new("direct_delivery_invalid_upload_operation", "Chunk length exceeds platform usize.")
        })?;

        let mut put_headers = op.headers.clone();
        if !put_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
            put_headers.push(("Content-Length".to_owned(), op.length.to_string()));
        }
        if put_headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                || (!ctx.asc_jwt.is_empty() && v.contains(ctx.asc_jwt))
        }) {
            return Err(BridgeError::new(
                "direct_delivery_invalid_upload_operation",
                "Refused to send credentials on presigned chunk upload.",
            ));
        }

        let mut chunk_ok = false;
        let mut first_chunk_sha: Option<String> = None;
        for attempt in 0..=MAX_UPLOAD_CHUNK_RETRIES {
            check_upload_limits(ctx.cancel_check, deadline)?;
            file.seek(SeekFrom::Start(op.offset)).map_err(|_| {
                BridgeError::new("direct_delivery_artifact_modified", "Failed seeking IPA chunk offset.")
            })?;
            let mut chunk = vec![0u8; chunk_len];
            file.read_exact(&mut chunk).map_err(|_| {
                BridgeError::new("direct_delivery_artifact_modified", "IPA file truncated while streaming chunks.")
            })?;
            let meta_now = file.metadata().map_err(|_| {
                BridgeError::new("direct_delivery_missing_artifact", "Failed re-verifying IPA metadata.")
            })?;
            if file_identity(&meta_now) != expected_file_id {
                return Err(BridgeError::new(
                    "direct_delivery_artifact_modified",
                    "IPA file changed while streaming upload chunks.",
                ));
            }
            let this_chunk_sha = sha256_hex(&chunk);
            if let Some(expected_chunk_sha) = &first_chunk_sha {
                if expected_chunk_sha != &this_chunk_sha {
                    return Err(BridgeError::new(
                        "direct_delivery_artifact_modified",
                        "IPA chunk contents changed while retrying upload.",
                    ));
                }
            } else {
                stream_sha.update(&chunk);
                stream_md5.update(&chunk);
                first_chunk_sha = Some(this_chunk_sha);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(BridgeError::new(
                    "direct_delivery_upload_timeout",
                    "ASC IPA upload exceeded overall deadline.",
                ));
            }
            let chunk_timeout = Duration::from_secs(remaining.as_secs().min(UPLOAD_CHUNK_TIMEOUT_SECS).max(1));

            match ctx.upload_transport.send("PUT", &op.url, &put_headers, chunk, Some(chunk_timeout)) {
                Ok(resp) => {
                    if (300..400).contains(&resp.status) {
                        return Err(BridgeError::new(
                            "redirect_refused",
                            "Presigned storage redirect refused.",
                        ));
                    }
                    if (200..300).contains(&resp.status) {
                        chunk_ok = true;
                        break;
                    }
                    if (resp.status == 429 || resp.status >= 500) && attempt < MAX_UPLOAD_CHUNK_RETRIES {
                        let rem_after = deadline.saturating_duration_since(Instant::now());
                        if rem_after.is_zero() {
                            return Err(BridgeError::new(
                                "direct_delivery_upload_timeout",
                                "ASC IPA upload exceeded overall deadline.",
                            ));
                        }
                        let backoff = retry_backoff_duration(attempt, resp.retry_after.as_deref(), rem_after);
                        if !backoff.is_zero() {
                            if let Some(sleep_fn) = ctx.sleeper {
                                sleep_fn(backoff);
                            } else {
                                std::thread::sleep(backoff);
                            }
                        }
                        continue;
                    }
                    return Err(BridgeError::new(
                        "chunk_upload_failed",
                        "Presigned chunk upload failed with non-2xx response.",
                    ));
                }
                Err(err) => {
                    if err.code == "redirect_refused" {
                        return Err(err);
                    }
                    if err.code == "network_error" && attempt < MAX_UPLOAD_CHUNK_RETRIES {
                        let rem_after = deadline.saturating_duration_since(Instant::now());
                        if rem_after.is_zero() {
                            return Err(BridgeError::new(
                                "direct_delivery_upload_timeout",
                                "ASC IPA upload exceeded overall deadline.",
                            ));
                        }
                        let backoff = retry_backoff_duration(attempt, None, rem_after);
                        if !backoff.is_zero() {
                            if let Some(sleep_fn) = ctx.sleeper {
                                sleep_fn(backoff);
                            } else {
                                std::thread::sleep(backoff);
                            }
                        }
                        continue;
                    }
                    return Err(BridgeError::new(
                        "chunk_upload_failed",
                        "Presigned chunk upload failed.",
                    ));
                }
            }
        }
        if !chunk_ok {
            return Err(BridgeError::new("chunk_upload_failed", "Presigned chunk upload did not succeed."));
        }
    }

    let actual_sha256 = hex_lower(&stream_sha.finalize());
    let actual_md5 = hex_lower(&stream_md5.finalize());
    if actual_sha256 != expected_sha256 || actual_md5 != expected_md5 {
        return Err(BridgeError::new(
            "checksum_mismatch",
            "Streamed IPA checksum did not match prepared digest; aborting before commit.",
        ));
    }

    // Step 4: PATCH /v1/buildUploadFiles/{fileId} commit
    check_upload_limits(ctx.cancel_check, deadline)?;
    let commit_body = serde_json::to_vec(&json!({
        "data": {
            "type": "buildUploadFiles",
            "id": file_id,
            "attributes": {
                "uploaded": true,
                "sourceFileChecksums": {
                    "file": {
                        "hash": expected_sha256,
                        "algorithm": "SHA_256",
                    }
                }
            }
        }
    }))
    .map_err(|_| BridgeError::protocol())?;
    let file_url = format!("{ASC_API_BASE}/buildUploadFiles/{file_id}");
    if let Err(err) = asc_json_request(ctx.asc_transport, ctx.asc_jwt, "PATCH", &file_url, commit_body) {
        if err.code == "network_error" || err.code == "server_error" {
            return Err(BridgeError::new(
                "commit_outcome_ambiguous",
                "ASC buildUploadFile commit outcome is ambiguous; reconcile buildUpload before retrying.",
            ));
        }
        return Err(err);
    }

    // Step 5: Readback verification of buildUploadFile and buildUpload
    check_upload_limits(ctx.cancel_check, deadline)?;
    let file_rb = asc_json_request(ctx.asc_transport, ctx.asc_jwt, "GET", &file_url, Vec::new())?;
    let rb_data = file_rb.get("data").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_file_response", "ASC file readback missing data.")
    })?;
    let rb_attrs = rb_data.get("attributes").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_file_response", "ASC file readback missing attributes.")
    })?;
    if rb_data.get("type").and_then(Value::as_str) != Some("buildUploadFiles")
        || rb_data.get("id").and_then(Value::as_str) != Some(file_id)
    {
        return Err(BridgeError::new(
            "invalid_build_upload_file_response",
            "ASC file readback type or id did not match committed file resource.",
        ));
    }
    if rb_attrs.get("uploaded").and_then(Value::as_bool) == Some(false) {
        return Err(BridgeError::new(
            "build_upload_file_incomplete",
            "ASC buildUploadFile readback reports uploaded=false.",
        ));
    }
    let delivery_state = rb_attrs.get("assetDeliveryState").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("build_upload_file_incomplete", "ASC file readback missing assetDeliveryState.")
    })?;
    let file_state = delivery_state.get("state").and_then(Value::as_str).unwrap_or("");
    let has_file_errors = delivery_state
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if file_state == "FAILED" || has_file_errors {
        return Err(BridgeError::new(
            "build_upload_file_failed",
            "ASC buildUploadFile delivery failed after commit.",
        ));
    }
    if !matches!(file_state, "UPLOAD_COMPLETE" | "COMPLETE") {
        return Err(BridgeError::new(
            "build_upload_file_incomplete",
            "ASC buildUploadFile did not reach UPLOAD_COMPLETE or COMPLETE state.",
        ));
    }
    if let Some(ck_file) = rb_attrs
        .get("sourceFileChecksums")
        .and_then(Value::as_object)
        .and_then(|c| c.get("file"))
        .and_then(Value::as_object)
    {
        let algo = ck_file.get("algorithm").and_then(Value::as_str).unwrap_or("");
        let ck_hash = ck_file.get("hash").and_then(Value::as_str).unwrap_or("");
        let matches = match algo {
            "SHA_256" => ck_hash.eq_ignore_ascii_case(expected_sha256),
            "MD5" => ck_hash.eq_ignore_ascii_case(expected_md5),
            _ => false,
        };
        if !matches {
            return Err(BridgeError::new(
                "checksum_mismatch",
                "ASC readback checksum did not match uploaded IPA.",
            ));
        }
    }

    check_upload_limits(ctx.cancel_check, deadline)?;
    let upload_url = format!("{ASC_API_BASE}/buildUploads/{build_upload_id}");
    let upload_rb = asc_json_request(ctx.asc_transport, ctx.asc_jwt, "GET", &upload_url, Vec::new())?;
    let up_data = upload_rb.get("data").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_response", "ASC buildUpload readback missing data.")
    })?;
    let up_attrs = up_data.get("attributes").and_then(Value::as_object).ok_or_else(|| {
        BridgeError::new("invalid_build_upload_response", "ASC buildUpload readback missing attributes.")
    })?;
    if up_data.get("type").and_then(Value::as_str) != Some("buildUploads")
        || up_data.get("id").and_then(Value::as_str) != Some(build_upload_id)
    {
        return Err(BridgeError::new(
            "invalid_build_upload_response",
            "ASC buildUpload readback type or id did not match created buildUpload resource.",
        ));
    }
    let (up_state, has_up_errors) = match up_attrs.get("state") {
        Some(Value::Object(obj)) => (
            obj.get("state").and_then(Value::as_str).unwrap_or(""),
            obj.get("errors").and_then(Value::as_array).is_some_and(|a| !a.is_empty()),
        ),
        Some(Value::String(s)) => (s.as_str(), false),
        _ => ("", false),
    };
    if up_state == "FAILED" || has_up_errors {
        return Err(BridgeError::new(
            "build_upload_failed",
            "ASC buildUpload entered FAILED state.",
        ));
    }
    if !matches!(up_state, "PROCESSING" | "COMPLETE") {
        return Err(BridgeError::new(
            "build_upload_incomplete",
            "ASC buildUpload did not enter PROCESSING or COMPLETE state.",
        ));
    }

    Ok(json!({
        "ok": true,
        "phase": "execute",
        "data": {
            "provider": plan.provider,
            "operation": plan.operation,
            "appIdentifier": plan.app_identifier,
            "target": plan.target,
            "releaseMode": plan.release_mode,
            "confirmationDigest": plan.confirmation_digest,
            "verificationStatus": plan.verification_status,
            "outcome": {
                "buildUploadId": build_upload_id,
                "buildUploadFileId": file_id,
                "versionString": version_string,
                "cfBundleVersion": build_version,
                "platform": platform_name,
                "ipaFilename": ipa_filename,
                "ipaBytes": file_size,
                "ipaSha256": expected_sha256,
                "ipaMd5": expected_md5,
                "chunksUploaded": operations.len(),
                "fileDeliveryState": file_state,
                "buildUploadState": up_state,
                "committed": true,
            }
        }
    }))
}

fn reconcile_asc_build_upload(
    build_upload_id: &str,
    ctx: &AscExecutionContext<'_>,
) -> Result<Value, BridgeError> {
    if !valid_asc_id(build_upload_id) {
        return Err(BridgeError::new("direct_delivery_invalid_id", "Invalid buildUpload id."));
    }
    let url = format!("{ASC_API_BASE}/buildUploads/{build_upload_id}");
    let resp = asc_json_request(ctx.asc_transport, ctx.asc_jwt, "GET", &url, Vec::new())?;
    let attrs = resp
        .get("data")
        .and_then(|d| d.get("attributes"))
        .and_then(Value::as_object);
    let state = attrs
        .and_then(|a| a.get("state"))
        .and_then(|s| match s {
            Value::Object(o) => o.get("state").and_then(Value::as_str),
            Value::String(st) => Some(st.as_str()),
            _ => None,
        });
    Ok(json!({
        "ok": true,
        "phase": "reconcile",
        "data": {
            "provider": "app-store-connect",
            "appIdentifier": build_upload_id,
            "target": format!("build-upload:{build_upload_id}"),
            "matched": state == Some("COMPLETE"),
            "observed": {
                "id": build_upload_id,
                "cfBundleShortVersionString": attrs.and_then(|a| a.get("cfBundleShortVersionString")).cloned().unwrap_or(Value::Null),
                "cfBundleVersion": attrs.and_then(|a| a.get("cfBundleVersion")).cloned().unwrap_or(Value::Null),
                "platform": attrs.and_then(|a| a.get("platform")).cloned().unwrap_or(Value::Null),
                "state": state,
            }
        }
    }))
}

pub(crate) fn handle_request(
    state: &DirectDeliveryState,
    request: &Value,
    store_uploads_enabled: bool,
) -> Result<Value, BridgeError> {
    handle_request_with_asc_context(state, request, store_uploads_enabled, None)
}

pub(crate) fn handle_request_with_asc_context(
    state: &DirectDeliveryState,
    request: &Value,
    store_uploads_enabled: bool,
    asc_ctx: Option<&AscExecutionContext<'_>>,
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

        if phase == "reconcile" {
            let mut rec_blockers: Vec<&'static str> = Vec::new();
            if !valid_package(package_name) { rec_blockers.push("invalid-package-name"); }
            if !valid_track(track) { rec_blockers.push("invalid-track"); }
            if let Some(code_val) = obj.get("expectedVersionCode").filter(|v| !v.is_null()) {
                if !code_val.as_u64().is_some_and(|v| v > 0) {
                    rec_blockers.push("invalid-version-code");
                }
            }
            if !rec_blockers.is_empty() {
                return Err(BridgeError::new("direct_delivery_blocked", &rec_blockers.join(", ")));
            }
            return Err(BridgeError::new(
                "direct_delivery_credentials_required",
                "Live Store reconciliation requires assigned Store credentials from Signing & accounts.",
            ));
        }

        if !valid_package(package_name) { blockers.push("invalid-package-name"); }
        if !valid_track(track) { blockers.push("invalid-track"); }
        if !matches!(release_status, "draft" | "completed" | "inProgress" | "halted") {
            blockers.push("invalid-release-status");
        }
        if is_production_track(track) && release_status != "draft" {
            blockers.push("production-requires-draft-only");
        }
        let mut parsed_user_fraction: Option<f64> = None;
        if release_status == "inProgress" {
            match obj.get("userFraction").and_then(Value::as_f64) {
                Some(frac) if frac.is_finite() && frac > 0.0 && frac < 1.0 => {
                    parsed_user_fraction = Some(frac);
                }
                _ => blockers.push("invalid-user-fraction"),
            }
        } else if obj.get("userFraction").is_some_and(|v| !v.is_null()) {
            blockers.push("invalid-user-fraction");
        }
        if review_behavior != "ERROR_IF_IN_REVIEW" {
            blockers.push("forbidden-changes-in-review-behavior");
        }
        if !matches!(artifact_kind, "aab" | "apk") {
            blockers.push("invalid-artifact-kind");
        }
        if is_production_track(track) {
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
            let info = match obj.get("artifactPath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(path) => hash_artifact_file(path, artifact_kind)?,
                None => return Err(BridgeError::new("direct_delivery_missing_artifact", "Select a local .aab or .apk file before preparing.")),
            };
            let canonical_track = normalize_play_track(track);
            let target = format!("track:{canonical_track}");
            let digest = compute_confirmation_digest(
                provider,
                "play-bundle-upload",
                package_name,
                &target,
                release_status,
                Some(&info.sha256),
                None,
                None,
                parsed_user_fraction,
            );
            let plan = PreparedPlan {
                provider: provider.into(),
                operation: "play-bundle-upload".into(),
                app_identifier: package_name.into(),
                target: target.clone(),
                release_mode: release_status.into(),
                artifact_sha256: Some(info.sha256.clone()),
                artifact_md5: Some(info.md5),
                artifact_bytes: info.size,
                artifact_path: obj.get("artifactPath").and_then(Value::as_str).map(PathBuf::from),
                artifact_file_id: Some(info.file_id),
                version_string: None,
                build_version: None,
                platform_name: None,
                ipa_filename: None,
                confirmation_digest: digest.clone(),
                requires_production_confirm: is_production_track(&canonical_track),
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

        if phase == "reconcile" {
            if let Some(build_upload_val) = obj.get("buildUploadId").filter(|v| !v.is_null()) {
                let build_upload_id = build_upload_val
                    .as_str()
                    .filter(|s| valid_asc_id(s))
                    .ok_or_else(|| BridgeError::new("direct_delivery_invalid_id", "Invalid buildUpload id."))?;
                if let Some(ctx) = asc_ctx {
                    return reconcile_asc_build_upload(build_upload_id, ctx);
                }
                #[cfg(feature = "desktop-shell")]
                if let Some(jwt) = resolve_vault_asc_jwt() {
                    let asc_http = ReqwestStoreTransport::new(ASC_DEFAULT_TIMEOUT_SECS, false)?;
                    let upload_http = ReqwestStoreTransport::new(UPLOAD_CHUNK_TIMEOUT_SECS, true)?;
                    let live_ctx = AscExecutionContext {
                        asc_transport: &asc_http,
                        upload_transport: &upload_http,
                        asc_jwt: jwt.as_str(),
                        cancel_check: None,
                        upload_timeout: Duration::from_secs(DEFAULT_UPLOAD_DEADLINE_SECS),
                        sleeper: None,
                    };
                    return reconcile_asc_build_upload(build_upload_id, &live_ctx);
                }
                return Err(BridgeError::new(
                    "direct_delivery_credentials_required",
                    "Live Store reconciliation requires assigned Store credentials from Signing & accounts.",
                ));
            }
            for key in ["appStoreVersionId", "buildId"] {
                if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                    if !val.as_str().is_some_and(valid_asc_id) {
                        return Err(BridgeError::new("direct_delivery_invalid_id", "Invalid App Store Connect resource id."));
                    }
                }
            }
            return Err(BridgeError::new(
                "direct_delivery_credentials_required",
                "Live Store reconciliation requires assigned Store credentials from Signing & accounts.",
            ));
        }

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
            let platform_name = match obj.get("platformName") {
                None | Some(Value::Null) => "IOS",
                Some(v) => v.as_str().ok_or_else(|| {
                    BridgeError::new("direct_delivery_blocked", "invalid-platform")
                })?,
            };
            let version_string_opt = match obj.get("versionString") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_str().ok_or_else(|| {
                    BridgeError::new("direct_delivery_blocked", "invalid-version-string")
                })?),
            };
            let version_string = version_string_opt.unwrap_or("1.0.0");
            let mut artifact_info: Option<ArtifactInfo> = None;
            let mut artifact_path: Option<PathBuf> = None;
            let mut ipa_filename: Option<String> = None;
            let mut build_version: Option<String> = None;

            if matches!(operation, "app-store-version-manual-draft" | "ipa-build-upload") {
                if !matches!(platform_name, "IOS" | "MAC_OS" | "TV_OS" | "VISION_OS") {
                    return Err(BridgeError::new("direct_delivery_blocked", "invalid-platform"));
                }
                let req_ver = version_string_opt.ok_or_else(|| {
                    BridgeError::new("direct_delivery_blocked", "invalid-version-string")
                })?;
                if !valid_version_string(req_ver, 64) {
                    return Err(BridgeError::new("direct_delivery_blocked", "invalid-version-string"));
                }
            }

            if operation == "ipa-build-upload" {
                let path_str = obj.get("artifactPath").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| {
                    BridgeError::new("direct_delivery_missing_artifact", "Select a local .ipa file before preparing.")
                })?;
                let info = hash_artifact_file(path_str, "ipa")?;
                let explicit_bv = match obj.get("buildVersion") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let s = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                            BridgeError::new("direct_delivery_blocked", "invalid-build-version")
                        })?;
                        Some(s)
                    }
                };
                let bv_owned = match explicit_bv {
                    Some(s) => s.to_owned(),
                    None => info
                        .cf_bundle_version
                        .clone()
                        .unwrap_or_else(|| version_string.to_owned()),
                };
                if !valid_version_string(&bv_owned, 18) {
                    return Err(BridgeError::new("direct_delivery_blocked", "invalid-build-version"));
                }
                build_version = Some(bv_owned);
                let fname = match obj.get("ipaFilename") {
                    None | Some(Value::Null) => Path::new(path_str)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_owned)
                        .unwrap_or_default(),
                    Some(v) => v.as_str().map(str::to_owned).unwrap_or_default(),
                };
                if !valid_ipa_filename(&fname) {
                    return Err(BridgeError::new("direct_delivery_invalid_artifact", "Invalid .ipa filename."));
                }
                artifact_info = Some(info);
                artifact_path = Some(PathBuf::from(path_str));
                ipa_filename = Some(fname);
            }

            let target = match operation {
                "app-store-version-manual-draft" => format!("app-store-version:{platform_name}:{version_string}"),
                "testflight-beta-notes" => {
                    let loc_id = match obj.get("betaLocalizationId") {
                        None | Some(Value::Null) => "pending",
                        Some(v) => v.as_str().filter(|s| valid_asc_id(s)).ok_or_else(|| {
                            BridgeError::new("direct_delivery_blocked", "invalid-beta-localization-id")
                        })?,
                    };
                    format!("testflight-localization:{loc_id}")
                }
                "testflight-group-assign" => {
                    let grp_id = match obj.get("betaGroupId") {
                        None | Some(Value::Null) => "pending",
                        Some(v) => v.as_str().filter(|s| valid_asc_id(s)).ok_or_else(|| {
                            BridgeError::new("direct_delivery_blocked", "invalid-beta-group-id")
                        })?,
                    };
                    format!("testflight-group:{grp_id}")
                }
                _ => format!("build-upload:{platform_name}:{version_string}"),
            };
            let requires_prod = operation == "app-store-version-manual-draft";
            let sha_ref = artifact_info.as_ref().map(|i| i.sha256.as_str());
            let digest = compute_confirmation_digest(
                provider,
                operation,
                app_id,
                &target,
                "MANUAL",
                sha_ref,
                build_version.as_deref(),
                ipa_filename.as_deref(),
                None,
            );
            let plan = PreparedPlan {
                provider: provider.into(),
                operation: operation.into(),
                app_identifier: app_id.into(),
                target: target.clone(),
                release_mode: "MANUAL".into(),
                artifact_sha256: artifact_info.as_ref().map(|i| i.sha256.clone()),
                artifact_md5: artifact_info.as_ref().map(|i| i.md5.clone()),
                artifact_bytes: artifact_info.as_ref().map_or(0, |i| i.size),
                artifact_path,
                artifact_file_id: artifact_info.as_ref().map(|i| i.file_id),
                version_string: Some(version_string.to_owned()),
                build_version,
                platform_name: Some(platform_name.to_owned()),
                ipa_filename,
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
        drop(slot);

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

        if plan.provider == "app-store-connect" && plan.operation == "ipa-build-upload" {
            if let Some(ctx) = asc_ctx {
                return execute_asc_ipa_build_upload(&plan, ctx);
            }
            #[cfg(feature = "desktop-shell")]
            if let Some(jwt) = resolve_vault_asc_jwt() {
                let asc_http = ReqwestStoreTransport::new(ASC_DEFAULT_TIMEOUT_SECS, false)?;
                let upload_http = ReqwestStoreTransport::new(UPLOAD_CHUNK_TIMEOUT_SECS, true)?;
                let live_ctx = AscExecutionContext {
                    asc_transport: &asc_http,
                    upload_transport: &upload_http,
                    asc_jwt: jwt.as_str(),
                    cancel_check: None,
                    upload_timeout: Duration::from_secs(DEFAULT_UPLOAD_DEADLINE_SECS),
                    sleeper: None,
                };
                return execute_asc_ipa_build_upload(&plan, &live_ctx);
            }
        }

        return Err(BridgeError::new(
            "direct_delivery_credentials_required",
            "Live Store upload requires assigned Store credentials from Signing & accounts (verified against a real account in #64). Run mobile-release deliver with --credentials-stdin for direct CLI upload.",
        ));
    }

    Err(BridgeError::invalid())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn make_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = data.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    struct TempIpa {
        dir: PathBuf,
        path: PathBuf,
        bytes: Vec<u8>,
    }

    impl TempIpa {
        fn create(label: &str) -> Self {
            Self::create_with_plist(label, b"bplist00-demo-payload-1234567890")
        }

        fn create_with_plist(label: &str, plist_bytes: &[u8]) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(1);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("mrk-dd-{label}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("Demo.ipa");
            let bytes = make_stored_zip(&[
                ("Payload/Demo.app/Info.plist", plist_bytes),
                ("Payload/Demo.app/Demo", b"binary-slice-data-abcdefghijklmnopqrstuvwxyz"),
            ]);
            std::fs::write(&path, &bytes).unwrap();
            Self { dir, path, bytes }
        }
    }

    impl Drop for TempIpa {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct TempAab {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempAab {
        fn create(label: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(1);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("mrk-dd-aab-{label}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("app-release.aab");
            let bytes = make_stored_zip(&[
                ("BundleConfig.pb", b"\x08\x01"),
                ("base/manifest/AndroidManifest.xml", b"\x00"),
            ]);
            std::fs::write(&path, &bytes).unwrap();
            Self { dir, path }
        }
    }

    impl Drop for TempAab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct FakeTransport<F> {
        handler: F,
    }

    impl<F> StoreHttpTransport for FakeTransport<F>
    where
        F: Fn(&str, &str, &[(String, String)], &[u8]) -> Result<WireResponse, BridgeError>,
    {
        fn send(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: Vec<u8>,
            _timeout: Option<Duration>,
        ) -> Result<WireResponse, BridgeError> {
            (self.handler)(method, url, headers, &body)
        }
    }

    struct FakeTimedTransport<F> {
        handler: F,
    }

    impl<F> StoreHttpTransport for FakeTimedTransport<F>
    where
        F: Fn(&str, &str, &[(String, String)], &[u8], Option<Duration>) -> Result<WireResponse, BridgeError>,
    {
        fn send(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: Vec<u8>,
            timeout: Option<Duration>,
        ) -> Result<WireResponse, BridgeError> {
            (self.handler)(method, url, headers, &body, timeout)
        }
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let hash_str = |s: &[u8]| {
            let mut m = Md5::new();
            m.update(s);
            hex_lower(&m.finalize())
        };
        assert_eq!(hash_str(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hash_str(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hash_str(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        let mut streamed = Md5::new();
        streamed.update(b"mess");
        streamed.update(b"age ");
        streamed.update(b"digest");
        assert_eq!(hex_lower(&streamed.finalize()), "f96b697d7cb7938d525a2f31aaf161d0");
    }

    #[test]
    fn validate_presigned_upload_url_enforces_strict_allowlist() {
        assert!(validate_presigned_upload_url("https://store-01.blobstore.apple.com/upload/part1?sig=abc").is_ok());
        assert!(validate_presigned_upload_url("https://bucket.s3.amazonaws.com/key?X-Amz-Signature=1").is_ok());
        assert!(validate_presigned_upload_url("https://p01-content.icloud-content.com:443/upload").is_ok());
        for bad in [
            "http://store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com:8443/upload",
            "https://api.appstoreconnect.apple.com/v1/buildUploads",
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://evil.example.com/upload",
            "https://user:pass@store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com/upload#frag",
            "https://store-01.blobstore.apple.com",
        ] {
            assert!(validate_presigned_upload_url(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn validate_upload_operations_enforces_contiguous_put_and_no_jwt() {
        let jwt = "eyJ.TEST-SECRET-JWT.sig";
        let ok = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/part2",
                    "offset": 10,
                    "length": 5,
                    "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}]
                },
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/part1",
                    "offset": 0,
                    "length": 10,
                    "requestHeaders": []
                }
            ])),
            15,
            jwt,
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].offset, 0);
        assert_eq!(ok[1].offset, 10);

        // Overlap rejected
        let err = validate_upload_operations(
            Some(&json!([
                {"method": "PUT", "url": "https://store-01.blobstore.apple.com/a", "offset": 0, "length": 10},
                {"method": "PUT", "url": "https://store-01.blobstore.apple.com/b", "offset": 9, "length": 6}
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err.code, "direct_delivery_invalid_upload_operations_overlap");

        // Gap rejected
        let err_gap = validate_upload_operations(
            Some(&json!([
                {"method": "PUT", "url": "https://store-01.blobstore.apple.com/a", "offset": 0, "length": 5},
                {"method": "PUT", "url": "https://store-01.blobstore.apple.com/b", "offset": 6, "length": 9}
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err_gap.code, "direct_delivery_invalid_upload_operations_gap");

        // Embedded JWT or Authorization header rejected
        let err_auth = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/a",
                    "offset": 0,
                    "length": 15,
                    "requestHeaders": [{"name": "Authorization", "value": "Bearer x"}]
                }
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err_auth.code, "direct_delivery_invalid_upload_operation");

        let err_jwt = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/a",
                    "offset": 0,
                    "length": 15,
                    "requestHeaders": [{"name": "X-Custom", "value": jwt}]
                }
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err_jwt.code, "direct_delivery_invalid_upload_operation");

        // Duplicate headers (case-insensitive) rejected
        let err_dup = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/a",
                    "offset": 0,
                    "length": 15,
                    "requestHeaders": [
                        {"name": "Content-Type", "value": "application/octet-stream"},
                        {"name": "content-type", "value": "application/octet-stream"}
                    ]
                }
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err_dup.code, "direct_delivery_invalid_upload_operation");

        // Hop-by-hop headers rejected
        for hop in ["Connection", "Upgrade", "TE", "Trailer", "Keep-Alive", "Proxy-Connection"] {
            let err_hop = validate_upload_operations(
                Some(&json!([
                    {
                        "method": "PUT",
                        "url": "https://store-01.blobstore.apple.com/a",
                        "offset": 0,
                        "length": 15,
                        "requestHeaders": [{"name": hop, "value": "x"}]
                    }
                ])),
                15,
                jwt,
            )
            .unwrap_err();
            assert_eq!(err_hop.code, "direct_delivery_invalid_upload_operation", "should reject {hop}");
        }

        // Mismatched Content-Length rejected, exact matching Content-Length accepted
        let err_cl = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/a",
                    "offset": 0,
                    "length": 15,
                    "requestHeaders": [{"name": "Content-Length", "value": "16"}]
                }
            ])),
            15,
            jwt,
        )
        .unwrap_err();
        assert_eq!(err_cl.code, "direct_delivery_invalid_upload_operation");

        let ok_cl = validate_upload_operations(
            Some(&json!([
                {
                    "method": "PUT",
                    "url": "https://store-01.blobstore.apple.com/a",
                    "offset": 0,
                    "length": 15,
                    "requestHeaders": [{"name": "Content-Length", "value": "15"}]
                }
            ])),
            15,
            jwt,
        );
        assert!(ok_cl.is_ok());
    }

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
        assert!(!blockers.iter().any(|b| b == "ipa-build-upload-not-implemented"));

        let ready = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "preflight",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "releaseType": "MANUAL",
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        assert_eq!(ready["data"]["ready"], true);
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

        let err = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "testflight-beta-notes",
            "appId": "123456789",
            "confirmationDigest": "0".repeat(64),
            "explicitConfirm": true
        }), true).unwrap_err();
        assert_eq!(err.code, "direct_delivery_confirmation_mismatch");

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

    #[test]
    fn asc_ipa_build_upload_five_step_chunked_success_retry_and_reconcile() {
        let ipa = TempIpa::create("ok");
        let total_len = ipa.bytes.len() as u64;
        let split = total_len / 2;
        let jwt = "eyJhbGciOiJFUzI1NiJ9.SECRET-RUST-JWT-NO-LEAK.sig";
        let state = DirectDeliveryState::default();

        let prep = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.2.4",
            "buildVersion": "108",
            "platformName": "IOS",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest = prep["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        let expected_sha = prep["data"]["artifactSha256"].as_str().unwrap().to_owned();

        let uploaded_chunks: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let part1_attempts = AtomicUsize::new(0);
        let expected_sha_clone = expected_sha.clone();

        let asc_transport = FakeTransport {
            handler: |method: &str, url: &str, headers: &[(String, String)], body: &[u8]| {
                assert!(headers.iter().any(|(k, v)| k == "Authorization" && v == &format!("Bearer {jwt}")));
                if method == "POST" && url.ends_with("/v1/buildUploads") {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    assert_eq!(req["data"]["attributes"]["cfBundleShortVersionString"], "1.2.4");
                    assert_eq!(req["data"]["attributes"]["cfBundleVersion"], "108");
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {"type": "buildUploads", "id": "bu-101"}
                        })).unwrap(),
                    });
                }
                if method == "POST" && url.ends_with("/v1/buildUploadFiles") {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    assert_eq!(req["data"]["attributes"]["fileSize"], total_len);
                    assert_eq!(req["data"]["attributes"]["uti"], "com.apple.ipa");
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploadFiles",
                                "id": "buf-202",
                                "attributes": {
                                    "uploadOperations": [
                                        {
                                            "method": "PUT",
                                            "url": "https://store-01.blobstore.apple.com/upload/part2?sig=2",
                                            "offset": split,
                                            "length": total_len - split,
                                            "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}]
                                        },
                                        {
                                            "method": "PUT",
                                            "url": "https://store-01.blobstore.apple.com/upload/part1?sig=1",
                                            "offset": 0,
                                            "length": split,
                                            "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}]
                                        }
                                    ]
                                }
                            }
                        })).unwrap(),
                    });
                }
                if method == "PATCH" && url.ends_with("/v1/buildUploadFiles/buf-202") {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    assert_eq!(req["data"]["attributes"]["uploaded"], true);
                    assert_eq!(req["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"], expected_sha_clone);
                    assert_eq!(req["data"]["attributes"]["sourceFileChecksums"]["file"]["algorithm"], "SHA_256");
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({"data": {"type": "buildUploadFiles", "id": "buf-202"}})).unwrap(),
                    });
                }
                if method == "GET" && url.ends_with("/v1/buildUploadFiles/buf-202") {
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploadFiles",
                                "id": "buf-202",
                                "attributes": {
                                    "uploaded": true,
                                    "assetDeliveryState": {"state": "UPLOAD_COMPLETE", "errors": []},
                                    "sourceFileChecksums": {
                                        "file": {"hash": expected_sha_clone, "algorithm": "SHA_256"}
                                    }
                                }
                            }
                        })).unwrap(),
                    });
                }
                if method == "GET" && url.ends_with("/v1/buildUploads/bu-101") {
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploads",
                                "id": "bu-101",
                                "attributes": {
                                    "cfBundleShortVersionString": "1.2.4",
                                    "cfBundleVersion": "108",
                                    "platform": "IOS",
                                    "state": {"state": "COMPLETE", "errors": []}
                                }
                            }
                        })).unwrap(),
                    });
                }
                panic!("unexpected ASC call: {method} {url}");
            },
        };

        let sleeps: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        let recorded_timeouts: Mutex<Vec<Option<Duration>>> = Mutex::new(Vec::new());
        let sleep_fn = |d: Duration| sleeps.lock().unwrap().push(d);
        let sleep_ref: &dyn Fn(Duration) = &sleep_fn;

        let upload_transport = FakeTimedTransport {
            handler: |method: &str, url: &str, headers: &[(String, String)], body: &[u8], timeout: Option<Duration>| {
                assert_eq!(method, "PUT");
                recorded_timeouts.lock().unwrap().push(timeout);
                // ZERO ASC Bearer JWT on presigned storage upload
                assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
                assert!(!headers.iter().any(|(_, v)| v.contains(jwt)));
                if url.contains("part1") && part1_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Ok(WireResponse { status: 503, retry_after: Some("3".to_owned()), body: b"retry".to_vec() });
                }
                uploaded_chunks.lock().unwrap().extend_from_slice(body);
                Ok(WireResponse { status: 200, retry_after: None, body: Vec::new() })
            },
        };

        let ctx = AscExecutionContext {
            asc_transport: &asc_transport,
            upload_transport: &upload_transport,
            asc_jwt: jwt,
            cancel_check: None,
            upload_timeout: Duration::from_secs(60),
            sleeper: Some(sleep_ref),
        };

        let receipt = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx)).unwrap();

        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["data"]["outcome"]["buildUploadId"], "bu-101");
        assert_eq!(receipt["data"]["outcome"]["buildUploadFileId"], "buf-202");
        assert_eq!(receipt["data"]["outcome"]["chunksUploaded"], 2);
        assert_eq!(receipt["data"]["outcome"]["committed"], true);
        assert_eq!(receipt["data"]["outcome"]["fileDeliveryState"], "UPLOAD_COMPLETE");
        assert_eq!(receipt["data"]["outcome"]["buildUploadState"], "COMPLETE");
        assert_eq!(*uploaded_chunks.lock().unwrap(), ipa.bytes);
        assert_eq!(part1_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(*sleeps.lock().unwrap(), vec![Duration::from_secs(3)]);
        assert!(recorded_timeouts.lock().unwrap().iter().all(|t| t.is_some_and(|d| d >= Duration::from_secs(1) && d <= Duration::from_secs(60))));
        assert!(!receipt.to_string().contains(jwt));

        // Replay must fail closed
        let replay = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx)).unwrap_err();
        assert_eq!(replay.code, "direct_delivery_unprepared");

        // Reconcile buildUpload
        let rec = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "reconcile",
            "buildUploadId": "bu-101"
        }), true, Some(&ctx)).unwrap();
        assert_eq!(rec["data"]["matched"], true);
        assert_eq!(rec["data"]["observed"]["state"], "COMPLETE");
    }

    #[test]
    fn asc_ipa_build_upload_fail_closed_on_cancel_redirect_commit_ambiguous_and_toctou() {
        let ipa = TempIpa::create("fail");
        let total_len = ipa.bytes.len() as u64;
        let jwt = "eyJ.TEST-JWT.sig";

        // 1. Cancellation fails closed before any HTTP call
        let state = DirectDeliveryState::default();
        let prep = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.0.0",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest = prep["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        let cancelled = AtomicBool::new(true);
        let cancel_fn = || cancelled.load(Ordering::SeqCst);
        let cancel_ref: &dyn Fn() -> bool = &cancel_fn;
        let panic_transport = FakeTransport {
            handler: |_: &str, _: &str, _: &[(String, String)], _: &[u8]| panic!("no HTTP allowed when cancelled"),
        };
        let cancel_ctx = AscExecutionContext {
            asc_transport: &panic_transport,
            upload_transport: &panic_transport,
            asc_jwt: jwt,
            cancel_check: Some(cancel_ref),
            upload_timeout: Duration::from_secs(60),
            sleeper: None,
        };
        let err = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&cancel_ctx)).unwrap_err();
        assert_eq!(err.code, "direct_delivery_upload_cancelled");

        // 2. Commit 500 -> commit_outcome_ambiguous
        let prep2 = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.0.0",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest2 = prep2["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        let asc_commit_500 = FakeTransport {
            handler: |method: &str, url: &str, _: &[(String, String)], _: &[u8]| {
                if method == "POST" && url.ends_with("/v1/buildUploads") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({"data": {"type": "buildUploads", "id": "bu-9"}})).unwrap(),
                    });
                }
                if method == "POST" && url.ends_with("/v1/buildUploadFiles") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploadFiles",
                                "id": "buf-9",
                                "attributes": {
                                    "uploadOperations": [{
                                        "method": "PUT",
                                        "url": "https://store-01.blobstore.apple.com/upload/only",
                                        "offset": 0,
                                        "length": total_len,
                                        "requestHeaders": []
                                    }]
                                }
                            }
                        })).unwrap(),
                    });
                }
                if method == "PATCH" {
                    return Ok(WireResponse { status: 502, retry_after: None, body: Vec::new() });
                }
                panic!("unexpected: {method} {url}");
            },
        };
        let ok_put = FakeTransport {
            handler: |_: &str, _: &str, _: &[(String, String)], _: &[u8]| {
                Ok(WireResponse { status: 200, retry_after: None, body: Vec::new() })
            },
        };
        let ctx_ambig = AscExecutionContext {
            asc_transport: &asc_commit_500,
            upload_transport: &ok_put,
            asc_jwt: jwt,
            cancel_check: None,
            upload_timeout: Duration::from_secs(60),
            sleeper: None,
        };
        let err_ambig = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest2,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx_ambig)).unwrap_err();
        assert_eq!(err_ambig.code, "commit_outcome_ambiguous");

        // 3. TOCTOU file mutation between prepare and execute -> direct_delivery_artifact_modified
        let prep3 = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.0.0",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest3 = prep3["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        let mut mutated = ipa.bytes.clone();
        mutated.push(0x00);
        std::fs::write(&ipa.path, &mutated).unwrap();
        let err_toctou = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest3,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx_ambig)).unwrap_err();
        assert_eq!(err_toctou.code, "direct_delivery_artifact_modified");
    }

    #[test]
    fn play_uppercase_production_and_user_fraction_guardrails_enforced() {
        let state = DirectDeliveryState::default();
        let pf = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "preflight",
            "packageName": "com.example.app",
            "track": "PRODUCTION",
            "releaseStatus": "completed"
        }), true).unwrap();
        assert_eq!(pf["data"]["ready"], false);
        let blockers = pf["data"]["blockers"].as_array().unwrap();
        assert!(blockers.iter().any(|b| b == "production-requires-draft-only"));
        let warnings = pf["data"]["warnings"].as_array().unwrap();
        assert!(warnings.iter().any(|w| w == "production-track-draft-only:requires-separate-production-confirmation"));

        let aab = TempAab::create("prod");
        let prep = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "prepare",
            "packageName": "com.example.app",
            "track": "PRODUCTION",
            "releaseStatus": "draft",
            "artifactPath": aab.path.to_str().unwrap()
        }), true).unwrap();
        assert_eq!(prep["data"]["target"], "track:production");
        assert_eq!(prep["data"]["requiresProductionConfirm"], true);

        // inProgress without valid userFraction blocked
        let pf_inprog = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "preflight",
            "packageName": "com.example.app",
            "track": "beta",
            "releaseStatus": "inProgress"
        }), true).unwrap();
        assert_eq!(pf_inprog["data"]["ready"], false);
        assert!(pf_inprog["data"]["blockers"].as_array().unwrap().iter().any(|b| b == "invalid-user-fraction"));

        let pf_inprog_ok = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "preflight",
            "packageName": "com.example.app",
            "track": "beta",
            "releaseStatus": "inProgress",
            "userFraction": 0.25
        }), true).unwrap();
        assert_eq!(pf_inprog_ok["data"]["ready"], true);
    }

    #[test]
    fn asc_prepare_validation_plist_cf_bundle_version_digest_binding_and_reconcile_parity() {
        let state = DirectDeliveryState::default();

        // Strict ipaFilename validation
        assert!(valid_ipa_filename("App_1.0-rc1.ipa"));
        for bad_name in [".ipa", "..ipa", "-app.ipa", "app name.ipa", "dir/App.ipa", "App\n.ipa", "App.IPA"] {
            assert!(!valid_ipa_filename(bad_name), "should reject {bad_name}");
        }

        // app-store-version-manual-draft validates platformName & versionString
        let err_plat = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "app-store-version-manual-draft",
            "appId": "123456789",
            "platformName": "ANDROID",
            "versionString": "1.0.0"
        }), true).unwrap_err();
        assert_eq!(err_plat.code, "direct_delivery_blocked");
        assert!(err_plat.message.contains("invalid-platform"));

        let err_ver = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "app-store-version-manual-draft",
            "appId": "123456789",
            "platformName": "IOS",
            "versionString": "not-a-version"
        }), true).unwrap_err();
        assert_eq!(err_ver.code, "direct_delivery_blocked");
        assert!(err_ver.message.contains("invalid-version-string"));

        // betaLocalizationId & betaGroupId validated with valid_asc_id
        let err_loc = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "testflight-beta-notes",
            "appId": "123456789",
            "betaLocalizationId": "../bad"
        }), true).unwrap_err();
        assert_eq!(err_loc.code, "direct_delivery_blocked");
        assert!(err_loc.message.contains("invalid-beta-localization-id"));

        let err_grp = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "testflight-group-assign",
            "appId": "123456789",
            "betaGroupId": "bad group"
        }), true).unwrap_err();
        assert_eq!(err_grp.code, "direct_delivery_blocked");
        assert!(err_grp.message.contains("invalid-beta-group-id"));

        // Extract CFBundleVersion from XML Info.plist & bind buildVersion + ipaFilename in digest
        let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleVersion</key><string>420</string></dict></plist>"#;
        let ipa = TempIpa::create_with_plist("plistver", plist_xml);
        let prep_a = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.2.4",
            "platformName": "IOS",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest_a = prep_a["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        {
            let guard = state.pending.lock().unwrap();
            assert_eq!(guard.as_ref().unwrap().build_version.as_deref(), Some("420"));
        }

        let prep_b = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.2.4",
            "buildVersion": "421",
            "platformName": "IOS",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest_b = prep_b["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        assert_ne!(digest_a, digest_b);

        let prep_c = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.2.4",
            "buildVersion": "421",
            "ipaFilename": "Renamed.ipa",
            "platformName": "IOS",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest_c = prep_c["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        assert_ne!(digest_b, digest_c);

        // Reconcile gating parity: neither Play nor ASC reconcile is blocked by store_uploads_enabled=false
        let play_rec = handle_request(&state, &json!({
            "provider": "google-play",
            "phase": "reconcile",
            "packageName": "com.example.app",
            "track": "production"
        }), false).unwrap_err();
        assert_eq!(play_rec.code, "direct_delivery_credentials_required");

        let asc_rec = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "reconcile",
            "buildUploadId": "bu-101"
        }), false).unwrap_err();
        assert_eq!(asc_rec.code, "direct_delivery_credentials_required");

        let asc_bad_rec = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "reconcile",
            "buildUploadId": "../bad"
        }), false).unwrap_err();
        assert_eq!(asc_bad_rec.code, "direct_delivery_invalid_id");
    }

    #[test]
    fn asc_ipa_build_upload_rejects_wrong_jsonapi_data_type_in_step2_and_step5() {
        let ipa = TempIpa::create("datatype");
        let total_len = ipa.bytes.len() as u64;
        let jwt = "eyJ.TEST-JWT.sig";
        let state = DirectDeliveryState::default();

        let prep = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.0.0",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest = prep["data"]["confirmationDigest"].as_str().unwrap().to_owned();

        let bad_step2 = FakeTransport {
            handler: |method: &str, url: &str, _: &[(String, String)], _: &[u8]| {
                if method == "POST" && url.ends_with("/v1/buildUploads") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({"data": {"type": "buildUploads", "id": "bu-1"}})).unwrap(),
                    });
                }
                if method == "POST" && url.ends_with("/v1/buildUploadFiles") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "wrongType",
                                "id": "buf-1",
                                "attributes": {"uploadOperations": []}
                            }
                        })).unwrap(),
                    });
                }
                panic!("unexpected: {method} {url}");
            },
        };
        let ok_put = FakeTransport {
            handler: |_: &str, _: &str, _: &[(String, String)], _: &[u8]| {
                Ok(WireResponse { status: 200, retry_after: None, body: Vec::new() })
            },
        };
        let ctx_s2 = AscExecutionContext {
            asc_transport: &bad_step2,
            upload_transport: &ok_put,
            asc_jwt: jwt,
            cancel_check: None,
            upload_timeout: Duration::from_secs(60),
            sleeper: None,
        };
        let err_s2 = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx_s2)).unwrap_err();
        assert_eq!(err_s2.code, "invalid_build_upload_file_response");

        // Wrong data.type in Step 5 buildUploads readback
        let prep2 = handle_request(&state, &json!({
            "provider": "app-store-connect",
            "phase": "prepare",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "versionString": "1.0.0",
            "artifactPath": ipa.path.to_str().unwrap(),
            "allowUnverifiedBuildUploadsApi": true
        }), true).unwrap();
        let digest2 = prep2["data"]["confirmationDigest"].as_str().unwrap().to_owned();
        let bad_step5 = FakeTransport {
            handler: |method: &str, url: &str, _: &[(String, String)], _: &[u8]| {
                if method == "POST" && url.ends_with("/v1/buildUploads") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({"data": {"type": "buildUploads", "id": "bu-1"}})).unwrap(),
                    });
                }
                if method == "POST" && url.ends_with("/v1/buildUploadFiles") {
                    return Ok(WireResponse {
                        status: 201,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploadFiles",
                                "id": "buf-1",
                                "attributes": {
                                    "uploadOperations": [{
                                        "method": "PUT",
                                        "url": "https://store-01.blobstore.apple.com/upload/only",
                                        "offset": 0,
                                        "length": total_len,
                                        "requestHeaders": []
                                    }]
                                }
                            }
                        })).unwrap(),
                    });
                }
                if method == "PATCH" {
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({"data": {"type": "buildUploadFiles", "id": "buf-1"}})).unwrap(),
                    });
                }
                if method == "GET" && url.ends_with("/v1/buildUploadFiles/buf-1") {
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "buildUploadFiles",
                                "id": "buf-1",
                                "attributes": {
                                    "uploaded": true,
                                    "assetDeliveryState": {"state": "UPLOAD_COMPLETE", "errors": []}
                                }
                            }
                        })).unwrap(),
                    });
                }
                if method == "GET" && url.ends_with("/v1/buildUploads/bu-1") {
                    return Ok(WireResponse {
                        status: 200,
                        retry_after: None,
                        body: serde_json::to_vec(&json!({
                            "data": {
                                "type": "notBuildUploads",
                                "id": "bu-1",
                                "attributes": {"state": {"state": "COMPLETE"}}
                            }
                        })).unwrap(),
                    });
                }
                panic!("unexpected: {method} {url}");
            },
        };
        let ctx_s5 = AscExecutionContext {
            asc_transport: &bad_step5,
            upload_transport: &ok_put,
            asc_jwt: jwt,
            cancel_check: None,
            upload_timeout: Duration::from_secs(60),
            sleeper: None,
        };
        let err_s5 = handle_request_with_asc_context(&state, &json!({
            "provider": "app-store-connect",
            "phase": "execute",
            "operation": "ipa-build-upload",
            "appId": "123456789",
            "confirmationDigest": digest2,
            "explicitConfirm": true,
            "allowUnverifiedBuildUploadsApi": true
        }), true, Some(&ctx_s5)).unwrap_err();
        assert_eq!(err_s5.code, "invalid_build_upload_response");
    }

    #[test]
    fn deflated_ipa_info_plist_extracts_cf_bundle_version() {
        // Real RFC 1951 dynamic-Huffman (btype=2) deflated XML Info.plist with CFBundleVersion=4209.
        let deflated: &[u8] = &[
            237, 146, 81, 79, 131, 48, 20, 133, 223, 253, 21, 181, 239, 244, 206, 101, 15, 106,
            58, 22, 7, 44, 33, 162, 146, 193, 76, 124, 68, 122, 231, 26, 11, 37, 165, 10, 251,
            247, 150, 177, 196, 16, 253, 5, 198, 215, 158, 115, 190, 115, 211, 28, 190, 234, 43,
            69, 62, 209, 180, 82, 215, 75, 122, 197, 102, 148, 96, 93, 106, 33, 235, 183, 37, 221,
            229, 27, 239, 154, 174, 252, 11, 126, 25, 62, 5, 249, 75, 26, 145, 70, 201, 214, 146,
            116, 183, 78, 226, 128, 80, 15, 224, 174, 105, 20, 2, 132, 121, 72, 210, 36, 206, 114,
            226, 24, 0, 209, 35, 37, 244, 96, 109, 115, 11, 208, 117, 29, 43, 6, 23, 43, 117, 53,
            24, 91, 72, 141, 110, 208, 216, 99, 226, 96, 158, 11, 48, 97, 5, 117, 53, 35, 125,
            114, 142, 207, 133, 44, 173, 207, 223, 241, 232, 7, 155, 245, 71, 45, 20, 198, 2, 107,
            43, 247, 18, 13, 135, 225, 157, 183, 214, 184, 131, 125, 199, 103, 216, 23, 213, 208,
            37, 176, 210, 28, 206, 194, 36, 157, 29, 180, 177, 207, 99, 71, 118, 210, 167, 148,
            57, 91, 176, 217, 239, 209, 115, 106, 234, 95, 204, 103, 55, 83, 123, 212, 91, 83,
            164, 133, 16, 63, 216, 15, 250, 85, 42, 220, 162, 194, 162, 197, 123, 105, 67, 220,
            171, 194, 98, 142, 238, 31, 254, 181, 191, 171, 125, 239, 3, 198, 57, 195, 105, 234,
            254, 23,
        ];
        let inflated = inflate_raw_deflate_bounded(deflated, 896).expect("deflate decode");
        assert_eq!(inflated.len(), 896);
        assert!(inflate_raw_deflate_bounded(deflated, 100).is_none());

        // Build a minimal valid ZIP containing the deflated Payload/Demo.app/Info.plist.
        let name = b"Payload/Demo.app/Info.plist";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
        zip.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        zip.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        zip.extend_from_slice(&896u32.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(deflated);
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        zip.extend_from_slice(&896u32.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(name);
        let cd_size = (zip.len() as u32) - cd_offset;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let tmp = std::env::temp_dir().join(format!("mrk-deflated-ipa-{}.ipa", std::process::id()));
        std::fs::write(&tmp, &zip).unwrap();
        let mut f = std::fs::File::open(&tmp).unwrap();
        let extracted = validate_zip_artifact_entries(&mut f, zip.len() as u64, "ipa").unwrap();
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(extracted.as_deref(), Some("4209"));
    }
}
