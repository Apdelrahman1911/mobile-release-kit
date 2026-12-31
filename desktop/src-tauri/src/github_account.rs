//! The GitHub App registration supplies a public client ID at build time.
//! Device codes and credentials stay native. Only the user code and account
//! display fields are sent back to Settings.
use std::{io::Read, sync::Mutex, time::{Duration, Instant}};
use reqwest::blocking::{Client, RequestBuilder};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Public OAuth client ID of the registered `Mobile Release Kit Desktop`
/// GitHub App (App ID 6042980). Public identifier only (no client secret).
pub(crate) const DEFAULT_GITHUB_APP_CLIENT_ID: &str = "Iv23liExIXzfVH1BpayU";
pub(crate) const CLIENT_ID: Option<&str> = option_env!("MRK_GITHUB_APP_CLIENT_ID");

pub(crate) fn effective_client_id() -> &'static str {
    CLIENT_ID.filter(|v| !v.is_empty()).unwrap_or(DEFAULT_GITHUB_APP_CLIENT_ID)
}
const REFUSED: &str = "GitHub returned an invalid response.";
const REAUTH: &str = "GitHub refused this credential. Sign in again.";
const VAULT: &str = "The OS credential vault is unavailable.";
const NETWORK: &str = "GitHub could not be reached.";
const BUSY: &str = "A GitHub account request is already running.";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub(crate) enum View {
    SignedOut,
    SignedIn { login: String, scopes: Option<Vec<String>> },
    Pending { code: String, seconds: u64 },
}

struct Device {
    secret: Zeroizing<String>,
    code: String,
    expires: Instant,
    next: Instant,
    interval: Duration,
}

static DEVICE: Mutex<Option<Device>> = Mutex::new(None);

pub(crate) trait CredentialVault {
    fn load(&self) -> Result<Option<Zeroizing<String>>>;
    fn save(&self, value: &str) -> Result<()>;
    fn remove(&self) -> Result<()>;
}

struct OsVault(os_keyring::Entry);
impl OsVault {
    fn open() -> Result<Self> {
        os_keyring::Entry::new("dev.mobile-release-kit.desktop.github", "github.com").map(Self).map_err(|_| VAULT)
    }
}
impl CredentialVault for OsVault {
    fn load(&self) -> Result<Option<Zeroizing<String>>> {
        match self.0.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(os_keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(VAULT),
        }
    }
    fn save(&self, token: &str) -> Result<()> { self.0.set_password(token).map_err(|_| VAULT) }
    fn remove(&self) -> Result<()> {
        match self.0.delete_credential() {
            Ok(()) | Err(os_keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(VAULT),
        }
    }
}

fn client() -> Result<Client> {
    Client::builder().user_agent("Mobile-Release-Kit").https_only(true).no_proxy()
        .timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none())
        .build().map_err(|_| NETWORK)
}

fn request<T: serde::de::DeserializeOwned>(builder: RequestBuilder, allow_bad_request: bool) -> Result<(T, Option<String>, bool)> {
    let response = builder.header("Accept", "application/json").send().map_err(|_| NETWORK)?;
    let status = response.status();
    if status.as_u16() == 401 { return Err(REAUTH); }
    if !(status.is_success() || allow_bad_request && status.as_u16() == 400) { return Err("GitHub refused the request. Check access and try again."); }
    let scopes = response.headers().get("x-oauth-scopes")
        .map(|v| v.to_str().map(str::to_owned).map_err(|_| REFUSED)).transpose()?;
    let mut bytes = Zeroizing::new(Vec::new());
    response.take(32769).read_to_end(&mut bytes).map_err(|_| NETWORK)?;
    if bytes.len() > 32768 { return Err(REFUSED); }
    serde_json::from_slice(&bytes).map(|body| (body, scopes, status.is_success())).map_err(|_| REFUSED)
}

fn valid_token(value: &str) -> bool {
    (1..=4096).contains(&value.len()) && value.bytes().all(|c| c.is_ascii_graphic())
}

fn identify(token: &str) -> Result<View> {
    #[derive(Deserialize)]
    struct User { login: String }
    if !valid_token(token) { return Err(REAUTH); }
    let (user, header, _): (User, _, _) = request(client()?.get("https://api.github.com/user").bearer_auth(token), false)?;
    if !(1..=39).contains(&user.login.len()) || !user.login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(REFUSED);
    }
    let scopes = header.map(|raw| {
        let items: Vec<_> = raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if items.len() > 32 || items.iter().any(|s| s.len() > 64 || !s.bytes().all(|b| b.is_ascii_lowercase() || b":_-".contains(&b))) {
            return Err(REFUSED);
        }
        Ok(items.into_iter().map(str::to_owned).collect())
    }).transpose()?;
    Ok(View::SignedIn { login: user.login, scopes })
}

fn sign_in(vault: &impl CredentialVault, token: &str, validate: impl FnOnce(&str) -> Result<View>) -> Result<View> {
    if !valid_token(token) { return Err(REAUTH); }
    let view = validate(token)?;
    vault.save(token)?;
    Ok(view)
}

pub(crate) fn saved<T>(use_token: impl FnOnce(&str) -> Result<T>) -> Result<T> {
    let _guard = DEVICE.try_lock().map_err(|_| BUSY)?;
    let token = OsVault::open()?.load()?.ok_or(REAUTH)?;
    use_token(&token)
}

fn deserialize_zeroizing_string<'de, D>(deserializer: D) -> std::result::Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn deserialize_opt_zeroizing_string<'de, D>(deserializer: D) -> std::result::Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
}

#[derive(Deserialize)]
struct DeviceCode {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Poll {
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing_string")]
    access_token: Option<Zeroizing<String>>,
    token_type: Option<String>,
    error: Option<String>,
    interval: Option<u64>,
}

fn begin(client_id: &str, now: Instant) -> Result<Device> {
    let (reply, _, _): (DeviceCode, _, _) = request(client()?.post("https://github.com/login/device/code").form(&[("client_id", client_id)]), false)?;
    let interval = reply.interval.unwrap_or(5);
    if reply.verification_uri != "https://github.com/login/device" || reply.user_code.len() != 9
        || !reply.user_code.bytes().enumerate().all(|(i,b)| if i==4 { b==b'-' } else { b.is_ascii_uppercase() || b.is_ascii_digit() })
        || !valid_token(&reply.device_code) || !(1..=900).contains(&reply.expires_in) || !(1..=900).contains(&interval) {
        return Err(REFUSED);
    }
    let interval = Duration::from_secs(interval.max(5));
    Ok(Device { secret: reply.device_code, code: reply.user_code, expires: now + Duration::from_secs(reply.expires_in), next: Instant::now() + interval, interval })
}

impl Device {
    fn pending(&self) -> View {
        let remaining = self.expires.saturating_duration_since(Instant::now());
        let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
        View::Pending { code: self.code.clone(), seconds }
    }
}

trait Provider {
    fn identify(&self, token: &str) -> Result<View>;
    fn begin(&self, now: Instant) -> Result<Device>;
    fn poll(&self, code: &str) -> Result<Poll>;
}
struct Github;
impl Provider for Github {
    fn identify(&self, token: &str) -> Result<View> { identify(token) }
    fn begin(&self, now: Instant) -> Result<Device> {
        begin(effective_client_id(), now)
    }
    fn poll(&self, code: &str) -> Result<Poll> {
        let (reply, _, ok): (Poll, _, _) = request(client()?.post("https://github.com/login/oauth/access_token").form(&[
            ("client_id", effective_client_id()), ("device_code", code), ("grant_type", GRANT)]), true)?;
        if (!ok && reply.error.is_none()) || (reply.error.is_some() && reply.access_token.is_some()) { return Err(REFUSED); }
        Ok(reply)
    }
}

pub(crate) fn account(action: &str, input: Option<Zeroizing<String>>, disconnect: impl FnOnce() -> Result<()>) -> Result<View> {
    let mut active = DEVICE.try_lock().map_err(|_| BUSY)?;
    update(&mut active, &OsVault::open()?, &Github, action, input.as_deref().map(String::as_str), disconnect)
}

fn update(active: &mut Option<Device>, vault: &impl CredentialVault, provider: &impl Provider, action: &str,
    input: Option<&str>, disconnect: impl FnOnce() -> Result<()>) -> Result<View> {
    match action {
        "status" => vault.load()?.map_or(Ok(View::SignedOut), |token| provider.identify(&token)),
        "cancel" => { *active = None; Ok(View::SignedOut) }
        "signOut" => {
            *active = None;
            let disconnected = disconnect();
            vault.remove()?;
            disconnected?;
            Ok(View::SignedOut)
        }
        "pat" => {
            let view = sign_in(vault, input.ok_or(REAUTH)?, |token| provider.identify(token))?;
            *active = None;
            Ok(view)
        }
        "begin" => {
            let now = Instant::now();
            if let Some(device) = active.as_ref().filter(|d| d.expires > now) { return Ok(device.pending()); }
            let device = provider.begin(now)?;
            let view = device.pending();
            *active = Some(device);
            Ok(view)
        }
        "check" => {
            let device = active.as_mut().ok_or("Request a new GitHub code.")?;
            if input != Some(device.code.as_str()) { return Err("Request the current GitHub code."); }
            if Instant::now() >= device.expires { *active = None; return Err("The code expired. Request a new GitHub code."); }
            if Instant::now() < device.next { return Ok(device.pending()); }
            device.next = Instant::now() + device.interval;
            let reply = provider.poll(&device.secret)?;
            if Instant::now() >= device.expires { *active = None; return Err("The code expired. Request a new GitHub code."); }
            match reply.error.as_deref() {
                Some("authorization_pending") => Ok(device.pending()),
                Some("slow_down") => {
                    device.interval = (device.interval + Duration::from_secs(5)).max(Duration::from_secs(reply.interval.unwrap_or(0).min(900)));
                    device.next = Instant::now() + device.interval;
                    Ok(device.pending())
                }
                Some(_) => { *active = None; Err("GitHub authorization ended. Request a new code to sign in.") }
                None => {
                    *active = None;
                    if !reply.token_type.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("bearer")) { return Err(REFUSED); }
                    let token = reply.access_token.ok_or(REFUSED)?;
                    sign_in(vault, &token, |token| provider.identify(token))
                }
            }
        }
        _ => Err("Invalid account action."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Vault(RefCell<Option<String>>);
    impl CredentialVault for Vault {
        fn load(&self) -> Result<Option<Zeroizing<String>>> { Ok(self.0.borrow().clone().map(Zeroizing::new)) }
        fn save(&self, token: &str) -> Result<()> { self.0.replace(Some(token.into())); Ok(()) }
        fn remove(&self) -> Result<()> { self.0.replace(None); Ok(()) }
    }
    struct Mock { polls: Cell<u8>, outcome: Option<&'static str> }
    impl Provider for Mock {
        fn identify(&self, token: &str) -> Result<View> {
            if token != "private-test-value" { return Err(REAUTH); }
            Ok(View::SignedIn { login: "fixture".into(), scopes: Some(vec![]) })
        }
        fn begin(&self, now: Instant) -> Result<Device> {
            Ok(Device { secret: Zeroizing::new("test-device".into()), code: "ABCD-1234".into(),
                expires: now + Duration::from_secs(300), next: now, interval: Duration::from_secs(5) })
        }
        fn poll(&self, code: &str) -> Result<Poll> {
            assert_eq!(code, "test-device");
            self.polls.set(self.polls.get()+1);
            Ok(Poll { access_token: self.outcome.is_none().then(|| Zeroizing::new("private-test-value".into())),
                token_type: Some("Bearer".into()), error: self.outcome.map(str::to_owned), interval: None })
        }
    }
    #[test]
    fn verified_pat_is_saved_and_restored_and_signout_removes_it() {
        let vault = Vault::default();
        let mock = Mock { polls: Cell::new(0), outcome: None };
        let mut device = None;
        for (action, input) in [("pat", Some("private-test-value")), ("status", None)] {
            let view = update(&mut device, &vault, &mock, action, input, || Ok(())).unwrap();
            assert_eq!(serde_json::to_value(view).unwrap(), serde_json::json!({"state":"signedIn","login":"fixture","scopes":[]}));
        }
        assert_eq!(update(&mut device, &vault, &mock, "pat", Some("invalid"), || Ok(())).err(), Some(REAUTH));
        assert!(vault.load().unwrap().is_some());
        update(&mut device, &vault, &mock, "signOut", None, || Ok(())).unwrap();
        assert!(vault.load().unwrap().is_none());
        vault.save("revoked").unwrap();
        assert_eq!(update(&mut device, &vault, &mock, "status", None, || Ok(())).err(), Some(REAUTH));
    }
    #[test]
    fn device_outcomes_own_the_original_code_and_never_publish_secrets() {
        for outcome in [None, Some("authorization_pending"), Some("slow_down"), Some("expired_token"), Some("access_denied")] {
            let vault = Vault::default();
            let mock = Mock { polls: Cell::new(0), outcome };
            let mut device = None;
            let view = update(&mut device, &vault, &mock, "begin", None, || Ok(())).unwrap();
            assert!(!serde_json::to_string(&view).unwrap().contains("test-device"));
            assert!(update(&mut device, &vault, &mock, "check", Some("WRONG"), || Ok(())).is_err());
            let original = device.as_mut().unwrap();
            original.next = Instant::now() + Duration::from_secs(5);
            assert!(matches!(update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())), Ok(View::Pending { .. })));
            assert_eq!(mock.polls.get(), 0);
            device.as_mut().unwrap().next = Instant::now();
            let result = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(()));
            assert_eq!(mock.polls.get(), 1);
            match outcome {
                None => assert!(matches!(result, Ok(View::SignedIn { .. }))),
                Some("authorization_pending" | "slow_down") => assert!(matches!(result, Ok(View::Pending { .. }))),
                _ => assert!(result.is_err()),
            }
            if outcome == Some("slow_down") { assert_eq!(device.as_ref().unwrap().interval, Duration::from_secs(10)); }
            assert_eq!(vault.load().unwrap().is_some(), outcome.is_none());
        }
    }
    #[test]
    fn default_registered_client_id_cancel_expiry_and_restart_recovery() {
        assert_eq!(effective_client_id(), "Iv23liExIXzfVH1BpayU");
        let vault = Vault::default();
        let mock = Mock { polls: Cell::new(0), outcome: None };
        let mut device = None;
        // Start then cancel: clears pending device without mutating vault
        let pending = update(&mut device, &vault, &mock, "begin", None, || Ok(())).unwrap();
        assert!(matches!(pending, View::Pending { .. }));
        let cancelled = update(&mut device, &vault, &mock, "cancel", None, || Ok(())).unwrap();
        assert!(matches!(cancelled, View::SignedOut));
        assert!(device.is_none() && vault.load().unwrap().is_none());
        assert!(update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())).is_err());

        // Expired device code fails closed and clears active state without polling
        let _ = update(&mut device, &vault, &mock, "begin", None, || Ok(())).unwrap();
        device.as_mut().unwrap().expires = Instant::now() - Duration::from_secs(1);
        let expired = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(()));
        assert_eq!(expired.err(), Some("The code expired. Request a new GitHub code."));
        assert!(device.is_none() && mock.polls.get() == 0);

        // Complete sign-in, simulate app restart (fresh device=None, persistent vault), then verify reconnect
        let _ = update(&mut device, &vault, &mock, "begin", None, || Ok(())).unwrap();
        device.as_mut().unwrap().next = Instant::now();
        let signed_in = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())).unwrap();
        assert!(matches!(signed_in, View::SignedIn { .. }));
        let mut restarted_device = None;
        let restored = update(&mut restarted_device, &vault, &mock, "status", None, || Ok(())).unwrap();
        assert_eq!(serde_json::to_value(restored).unwrap(), serde_json::json!({"state":"signedIn","login":"fixture","scopes":[]}));
    }

    #[test]
    fn sign_out_removes_vault_credential_even_if_disconnect_fails() {
        let vault = Vault::default();
        vault.save("private-test-value").unwrap();
        let mock = Mock { polls: Cell::new(0), outcome: None };
        let mut device = None;
        let err = update(&mut device, &vault, &mock, "signOut", None, || Err("Disconnect failed")).err();
        assert_eq!(err, Some("Disconnect failed"));
        assert!(vault.load().unwrap().is_none(), "Sign-out must remove stored credential even when session disconnect fails");
    }

    #[test]
    fn zeroizing_serde_deserializers_handle_device_code_and_optional_poll_token() {
        let dc: DeviceCode = serde_json::from_str(
            r#"{"device_code":"dev-secret","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"#
        ).unwrap();
        assert_eq!(dc.device_code.as_str(), "dev-secret");
        assert_eq!(dc.user_code, "ABCD-1234");

        let pending: Poll = serde_json::from_str(r#"{"error":"authorization_pending"}"#).unwrap();
        assert!(pending.access_token.is_none());
        assert_eq!(pending.error.as_deref(), Some("authorization_pending"));

        let null_tok: Poll = serde_json::from_str(r#"{"access_token":null,"error":"slow_down","interval":10}"#).unwrap();
        assert!(null_tok.access_token.is_none());
        assert_eq!(null_tok.interval, Some(10));

        let granted: Poll = serde_json::from_str(r#"{"access_token":"gho_secret","token_type":"bearer"}"#).unwrap();
        assert_eq!(granted.access_token.as_deref().map(String::as_str), Some("gho_secret"));
        assert_eq!(granted.token_type.as_deref(), Some("bearer"));
    }

    #[test]
    fn pending_reports_code_expiry_not_poll_cooldown_and_check_honors_interval() {
        struct ExpiringMock {
            polls: Cell<u8>,
            outcome: Cell<Option<&'static str>>,
        }
        impl Provider for ExpiringMock {
            fn identify(&self, token: &str) -> Result<View> {
                if token != "private-test-value" { return Err(REAUTH); }
                Ok(View::SignedIn { login: "fixture".into(), scopes: Some(vec![]) })
            }
            fn begin(&self, now: Instant) -> Result<Device> {
                Ok(Device {
                    secret: Zeroizing::new("test-device".into()),
                    code: "ABCD-1234".into(),
                    expires: now + Duration::from_secs(900),
                    next: now + Duration::from_secs(5),
                    interval: Duration::from_secs(5),
                })
            }
            fn poll(&self, code: &str) -> Result<Poll> {
                assert_eq!(code, "test-device");
                self.polls.set(self.polls.get() + 1);
                Ok(Poll {
                    access_token: None,
                    token_type: None,
                    error: self.outcome.get().map(str::to_owned),
                    interval: None,
                })
            }
        }

        let vault = Vault::default();
        let mock = ExpiringMock {
            polls: Cell::new(0),
            outcome: Cell::new(Some("authorization_pending")),
        };
        let mut device = None;

        // `begin` must report actual code expiry (~900s), not the 5s poll cooldown.
        let view = update(&mut device, &vault, &mock, "begin", None, || Ok(())).unwrap();
        let View::Pending { code, seconds } = view else {
            panic!("expected pending view");
        };
        assert_eq!(code, "ABCD-1234");
        assert!(
            (890..=900).contains(&seconds),
            "expected expiry countdown near 900s, got {seconds}s"
        );

        // Immediate `check` before `next` must skip polling (honoring 5s interval)
        // while still reporting actual code expiry remaining.
        let cooldown_view = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())).unwrap();
        assert_eq!(mock.polls.get(), 0, "poll cooldown must still be enforced");
        let View::Pending { seconds: cooldown_secs, .. } = cooldown_view else {
            panic!("expected pending view during cooldown");
        };
        assert!(
            (890..=900).contains(&cooldown_secs),
            "expected expiry countdown near 900s during cooldown, got {cooldown_secs}s"
        );

        // Once `next` elapses, `check` polls GitHub and still reports code expiry.
        device.as_mut().unwrap().next = Instant::now();
        let polled_view = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())).unwrap();
        assert_eq!(mock.polls.get(), 1);
        let View::Pending { seconds: polled_secs, .. } = polled_view else {
            panic!("expected pending view after authorization_pending");
        };
        assert!(
            (890..=900).contains(&polled_secs),
            "expected expiry countdown near 900s after poll, got {polled_secs}s"
        );

        // `slow_down` increases poll interval to 10s while still reporting code expiry.
        mock.outcome.set(Some("slow_down"));
        device.as_mut().unwrap().next = Instant::now();
        let slow_view = update(&mut device, &vault, &mock, "check", Some("ABCD-1234"), || Ok(())).unwrap();
        assert_eq!(mock.polls.get(), 2);
        assert_eq!(device.as_ref().unwrap().interval, Duration::from_secs(10));
        let View::Pending { seconds: slow_secs, .. } = slow_view else {
            panic!("expected pending view after slow_down");
        };
        assert!(
            (890..=900).contains(&slow_secs),
            "expected expiry countdown near 900s after slow_down, got {slow_secs}s"
        );
    }
}
