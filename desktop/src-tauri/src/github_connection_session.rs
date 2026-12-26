//! Bounded, session-only GitHub state under the actual DocumentBinding mutex.
//! This is not another process owner. Only the existing Supervisor's final
//! mailbox receipt releases an active read; a reply or Unknown never does.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use crate::asset_session::{GitHubAuthConnectionHold, GitHubAuthCustody};
#[cfg(test)]
use crate::github_connection_protocol::{self as wire, Account, Automation, Repository};
use crate::{error::BridgeError, github_connection_protocol::{
    Capability, ConnectTokenArgs, DeviceLogin, Fact, FactState, GitHubReadControl, GitHubReadFacts,
    GitHubReadOutcome, Operation, OperationKind, Phase, Reason, Session, SessionState,
    Status, UnobservedFacts}, supervisor::{GitHubReadReceipt, GitHubReadTicket, Supervisor}};

// Historical development entry stays closed. The separate normal installed
// selector below supplies capability DATA, not a substitute for original
// document/project registration, per-request runtime custody or finality.
#[path = "github_publication_session.rs"]
pub(crate) mod publication;
#[path = "github_repository_create_session.rs"]
pub(crate) mod repository_create;
#[path = "github_browser_session.rs"]
mod browser;
#[path = "github_activity_session.rs"]
pub(crate) mod activity;
#[path = "github_pull_request_session.rs"]
pub(crate) mod pull_request;
#[path = "github_actions_retry_session.rs"]
pub(crate) mod actions_retry;
#[path="github_play_cleanup_session.rs"]
pub(crate) mod play_cleanup;
#[path = "github_version_enrollment_session.rs"]
pub(crate) mod enrollment;
#[path="git_fetch_connection.rs"]
pub(crate) mod fetch;
#[path="git_push_connection.rs"]
pub(crate) mod push;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[path="github_version_reserve_session.rs"]
pub(crate) mod reserve;
#[path = "github_auth_provider.rs"]
pub(crate) mod auth_provider;

const GITHUB_CONNECTION_NATIVE_QUALIFIED: bool = false;
const LIFETIME: Duration = Duration::from_secs(60 * 60);
pub(crate) fn qualified() -> bool {
    GITHUB_CONNECTION_NATIVE_QUALIFIED && crate::runtime::GITHUB_TLS_PROFILE_QUALIFIED
        && cfg!(all(feature = "development-runtime", debug_assertions,
            target_os = "linux", target_arch = "x86_64", target_env = "gnu"))
}

// Only the actual document's Supervisor supplies installed availability. The
// same sealed profile is selected again inside its original inspection worker.
// Session-only memory neither depends on nor enables credential-asset storage.
pub(crate) fn qualified_for(supervisor: &Supervisor) -> bool {
    supervisor.github_readonly_profile_available() || qualified()
}

// Supplied private-session DATA for PG01 only. No ticket, socket, credential
// collection or GitHub qualification is minted by the offline registration.
#[cfg(all(test, debug_assertions, feature = "development-runtime", not(feature = "desktop-shell"),
    any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))))]
pub(crate) fn offline_fixture_private(permit: &crate::offline_preflight_owner::OfflineRegistrationPermit,
    owner: &crate::offline_preflight_owner::OfflinePreflightOwner) -> Result<ConnectionState, BridgeError> {
    let (id, _, generation) = permit.validate(owner)?;
    if !permit.gate_evidence() { return Err(crate::offline_preflight_owner::unavailable()); }
    let mut state = tests::fixture(Instant::now());
    let private = state.private.as_mut().ok_or_else(crate::offline_preflight_owner::unavailable)?;
    private.project_id = id.into(); private.generation = generation;
    let session = state.status.session.as_mut().ok_or_else(crate::offline_preflight_owner::unavailable)?;
    session.project_id = id.into(); session.state = SessionState::Connected;
    state.status.operation.as_mut().ok_or_else(crate::offline_preflight_owner::unavailable)?.phase = Phase::Settled;
    if state.native_work_pending() || state.registration() != Some((id, generation)) {
        return Err(crate::offline_preflight_owner::unavailable());
    }
    Ok(state)
}

/// These codes mean refusal before a NEW read ticket/session was installed.
/// Do not map an unknown IPC/framework failure or a post-admission outcome here.
pub(crate) fn refused(reason: Reason) -> BridgeError {
    let (code, message) = match reason {
        Reason::Unqualified => ("unqualified", "Read-only GitHub connection is not qualified in this build."),
        Reason::Busy => ("busy", "Finish or disconnect the original GitHub operation first."),
        Reason::RuntimeUnavailable => ("runtime_unavailable", "The fixed GitHub runtime is unavailable."),
        Reason::CleanupUnknown => ("cleanup_unknown", "Original cleanup is unconfirmed; keep the original session for retirement."),
        Reason::TargetChanged => ("target_changed", "The original project or GitHub target changed."),
        Reason::Expired => ("expired", "Disconnect the expired session before connecting again."),
        Reason::RateLimited => ("rate_limited", "The original GitHub read-not-before limit still applies."),
        Reason::Cancelled => ("cancelled", "This document is no longer accepting GitHub reads."),
        _ => ("invalid_input", "The GitHub request does not match the supported input or current session."),
    };
    BridgeError::new(&format!("github_connection_refused_{code}"), message)
}
fn admission_error(error: BridgeError) -> BridgeError {
    refused(match error.code.as_str() {
        "busy" => Reason::Busy, "cleanup_unknown" => Reason::CleanupUnknown,
        "runtime_unavailable" => Reason::RuntimeUnavailable, "shutting_down" | "cancelled" => Reason::Cancelled,
        _ => Reason::InvalidInput,
    })
}
fn gh_capture_error(failure: auth_provider::Failure) -> BridgeError {
    refused(match failure {
        auth_provider::Failure::Unknown => Reason::CleanupUnknown,
        auth_provider::Failure::Unavailable => Reason::RuntimeUnavailable,
        auth_provider::Failure::TimedOut => Reason::NetworkUnavailable,
        auth_provider::Failure::InvalidOutput | auth_provider::Failure::OutputLimit => Reason::ResponseInvalid,
        auth_provider::Failure::Changed => Reason::TargetChanged,
        auth_provider::Failure::Refused => Reason::InvalidInput,
    })
}
fn outcome_error(error: &BridgeError) -> Reason {
    match error.code.as_str() {
        "cleanup_unknown" => Reason::CleanupUnknown,
        "protocol_error" => Reason::ResponseInvalid,
        "output_limit" | "stdout_limit" | "stderr_limit" => Reason::ResponseLimit,
        "runtime_unavailable" => Reason::RuntimeUnavailable,
        "cancelled" | "shutting_down" => Reason::Cancelled,
        // A child/DNS/read deadline is not proof the credential expired.
        _ => Reason::NetworkUnavailable,
    }
}
fn retryable(reason: Reason) -> bool {
    matches!(reason, Reason::NetworkUnavailable | Reason::TlsFailed | Reason::ResponseLimit
        | Reason::RateLimited | Reason::Forbidden | Reason::NotFoundOrInaccessible)
}
fn retires(reason: Reason) -> bool {
    matches!(reason, Reason::Unauthorized | Reason::TargetChanged | Reason::ResponseInvalid
        | Reason::Expired | Reason::Cancelled)
}
fn unobserved<T>() -> Fact<T> {
    Fact { state: FactState::NotObserved, value: None, observed_at: None, reason: Reason::NotConnected }
}
fn unavailable<T>(reason: Reason) -> Fact<T> {
    Fact { state: FactState::Unavailable, value: None, observed_at: None, reason }
}
fn stale<T>(fact: &mut Fact<T>, reason: Reason) {
    if fact.value.is_some() { fact.state = FactState::Stale; fact.reason = reason; }
    else { *fact = unavailable(reason); }
}
fn merge<T>(old: Fact<T>, new: Fact<T>) -> Fact<T> {
    if new.state == FactState::Observed || old.value.is_none() { new }
    else { let mut old = old; stale(&mut old, new.reason); old }
}
fn empty_status(revision: u32, reason: Reason) -> Status {
    Status { schema_version: 1, revision,
        capability: Capability { read_only_session_available: reason == Reason::None, reason,
            device_login: if crate::github_device_protocol::configured().is_some(){DeviceLogin::NotQualified}else{DeviceLogin::PublisherUnconfigured}, storage: "session-only".into() },
        session: None, operation: None, account: unobserved(), repository: unobserved(), automation: unobserved(),
        facts: UnobservedFacts { remote_mutation_available: false, dispatch_available: false,
            repository_actions_settings_observation: "not-run".into(), environment_observation: "not-run".into(),
            secret_observation: "not-run".into(), variable_observation: "not-run".into(),
            protection_observation: "not-run".into(), runner_observation: "not-run".into(),
            template_compatibility: "unknown".into(), release_readiness: "unknown".into() } }
}

// Original subsecond clock pair. Later wall-clock samples, status ticks and
// refreshes cannot move this endpoint forward. Display UTC is not authority.
struct CredentialClock { admitted: Instant, wall: SystemTime, end: Instant, display: String }
impl CredentialClock {
    fn new(admitted: Instant, wall: SystemTime) -> Option<Self> {
        Some(Self { admitted, wall, end: admitted.checked_add(LIFETIME)?,
            display: display_utc(wall.checked_add(LIFETIME)?)? })
    }
    fn shorten(&mut self, timestamp: &str) -> bool {
        let Some(server) = parse_utc(timestamp) else { return false; };
        let end = match server.duration_since(self.wall) {
            Ok(delta) => match self.admitted.checked_add(delta) { Some(end) => end, None => return false },
            Err(_) => self.admitted,
        };
        if end < self.end { self.end = end; self.display = timestamp.into(); }
        true
    }
}
fn leap(year: u32) -> bool { year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) }
fn month_days(year: u32, month: u32) -> u32 {
    match month { 2 => if leap(year) { 29 } else { 28 }, 4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, _ => 0 }
}
fn parse_utc(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    if b.len() != 20 || !b.is_ascii() || b[4] != b'-' || b[7] != b'-' || b[10] != b'T'
        || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
        || b.iter().enumerate().any(|(i, v)| ![4, 7, 10, 13, 16, 19].contains(&i) && !v.is_ascii_digit()) { return None; }
    let n = |a: usize, z: usize| text.get(a..z)?.parse::<u32>().ok();
    let (y, m, d, h, minute, s) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if y == 0 || d == 0 || d > month_days(y, m) || h > 23 || minute > 59 || s > 59 { return None; }
    // Finite canonical years1..9999; do not add a permissive date parser.
    let before = |year: u32| { let v = i64::from(year - 1); 365 * v + v / 4 - v / 100 + v / 400 };
    let days = before(y) - before(1970) + (1..m).map(|month| i64::from(month_days(y, month))).sum::<i64>() + i64::from(d - 1);
    let seconds = days * 86400 + i64::from(h * 3600 + minute * 60 + s);
    if seconds < 0 { UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs())) }
    else { UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_gh_idle_epoch_ignores_own_status_churn_but_not_connection_generation() {
        let mut state = ConnectionState::new();
        let now = Instant::now();
        let original = state.gh_auth_idle_epoch().unwrap();
        let before = state.snapshot().revision;
        state.reconcile(now, Reason::None);
        state.reconcile(now, Reason::Busy); // The pending gh operation's own gate.
        assert!(state.snapshot().revision > before);
        assert_eq!(state.gh_auth_idle_epoch(), Some(original));
        state.reconcile(now, Reason::None);
        assert_eq!(state.gh_auth_idle_epoch(), Some(original));
        // Generation DATA only; no HTTP ticket or native settlement is forged.
        state.next_session += 1;
        assert_ne!(state.gh_auth_idle_epoch(), Some(original));
        state.unknown = true;
        assert_eq!(state.gh_auth_idle_epoch(), None);
    }
    use crate::github_connection_protocol::{Coverage, Permission, Permissions, Presence, Visibility, Workflow, WorkflowState};
    use crate::github_workflow_edit_protocol::WorkflowId;

    // Supplied DATA only. There is deliberately no runtime, fake Child, ticket
    // factory, socket, filesystem fixture or claim of native finality here.
    pub(super) fn fixture(at: Instant) -> ConnectionState {
        let mut state = ConnectionState::new();
        let clock = CredentialClock::new(at, parse_utc("2026-09-17T12:00:00Z").unwrap()).unwrap();
        state.private = Some(PrivateSession { id: "github-session-1".into(), project_id: "project-1".into(), repository: "owner/app".into(),
            generation: 2, stop_id: "github-disconnect-1".into(), unknown_id: "github-unknown-1".into(),
            clock, token: Some("INERT_NOT_A_CREDENTIAL".into()),
            gh_selection: None, gh_hold: None, account_pin: None, repository_pin: None, ticket: None, retirement: None, remove_after_settlement: false });
        state.status.session = Some(Session { id: "github-session-1".into(), project_id: "project-1".into(), target_repository: "owner/app".into(),
            state: SessionState::Checking, expires_at: Some("2026-09-17T13:00:00Z".into()) });
        state.status.operation = Some(Operation { id: "original-data-1".into(), kind: OperationKind::Connect, phase: Phase::Running, reason: Reason::None });
        state
    }
    fn observed<T>(value: T) -> Fact<T> { Fact { state: FactState::Observed, value: Some(value), observed_at: Some("2026-09-17T12:00:01Z".into()), reason: Reason::None } }
    fn result() -> GitHubReadOutcome {
        GitHubReadOutcome { facts: GitHubReadFacts { schema_version: 1,
            account: observed(Account { id: "11".into(), login: "owner".into() }),
            repository: observed(Repository { id: "22".into(), full_name: "owner/app".into(), default_branch: "main".into(), visibility: Visibility::Private,
                archived: false, permissions: Permissions { pull: Permission::ReportedAllowed, push: Permission::Unknown, admin: Permission::Unknown } }),
            automation: observed(Automation { coverage: Coverage::Complete, workflows: [WorkflowId::Preflight, WorkflowId::Candidate, WorkflowId::ExternalTesting, WorkflowId::ProductionSubmit]
                .into_iter().map(|id| Workflow { id, remote_id: None, presence: Presence::NotListed, state: WorkflowState::Unknown }).collect() }) },
            control: GitHubReadControl { reason: Reason::None, credential_expires_at: None, cooldown_seconds: None, cooldown_blocked: false } }
    }
    fn valid(state: &ConnectionState) {
        let bytes = serde_json::to_vec(&state.snapshot()).unwrap();
        assert!(wire::decode_status(&bytes).is_ok(), "native projection must obey the public DTO");
        assert!(!String::from_utf8(bytes).unwrap().contains("INERT_NOT_A_CREDENTIAL"));
    }
    fn settle(state: &mut ConnectionState, value: GitHubReadOutcome, original: Instant, observed: Instant, was_unknown: bool) {
        let before = state.status.clone(); state.accept_final(Ok(value), original, was_unknown, observed);
        state.capability(observed, Reason::None); state.finish(before); valid(state);
    }
    fn refresh_data(state: &mut ConnectionState) {
        state.status.operation = Some(Operation { id: "original-data-2".into(), kind: OperationKind::Refresh, phase: Phase::Running, reason: Reason::None });
        state.status.session.as_mut().unwrap().state = SessionState::Checking; state.fact_retirement(Reason::Stale);
    }

    #[test]
    fn saved_preflight_requires_explicit_disconnect_of_retained_private_session() {
        let at = Instant::now();
        assert!(ConnectionState::new().registration().is_none());
        let mut state = fixture(at); // Existing inert DATA, no original ticket.
        state.status.session.as_mut().unwrap().state = SessionState::Connected;
        state.status.operation.as_mut().unwrap().phase = Phase::Settled;
        assert!(!state.native_work_pending());
        assert!(!state.material_settled()); // The idle original still retains its token.
        assert_eq!(state.registration(), Some(("project-1", 2)));
        state.retire(Reason::Expired);
        assert!(state.material_settled()); // Token retirement is not Disconnect.
        assert!(!state.native_work_pending());
        assert_eq!(state.registration(), Some(("project-1", 2)));
        state.disconnect("github-session-1", at, Reason::None).unwrap();
        assert!(state.registration().is_none());
        assert!(state.snapshot().session.is_none());
        assert!(state.material_settled());
    }

    #[test]
    fn admission_pair_preserves_subseconds_and_server_expiry_can_only_shorten() {
        let at = Instant::now();
        let wall = parse_utc("2026-09-17T12:00:00Z").unwrap() + Duration::from_millis(750);
        let mut clock = CredentialClock::new(at, wall).unwrap();
        assert_eq!(clock.end, at + LIFETIME);
        assert_eq!(clock.display, "2026-09-17T13:00:00Z");
        assert!(clock.shorten("2026-09-17T12:00:10Z"));
        assert_eq!(clock.end, at + Duration::from_millis(9250));
        let end = clock.end;
        assert!(clock.shorten("2026-09-18T12:00:00Z")); assert_eq!(clock.end, end);
        assert!(clock.shorten("1900-01-01T00:00:00Z")); assert_eq!(clock.end, at);
        assert!(!clock.shorten("2025-02-29T00:00:00Z")); assert_eq!(clock.end, at);
        for value in ["1970-01-01T00:00:00Z", "2000-02-29T23:59:59Z", "9999-12-31T23:59:59Z"] {
            assert_eq!(display_utc(parse_utc(value).unwrap()).as_deref(), Some(value));
        }
    }
    #[test]
    fn native_gate_and_fixed_refusals_do_not_publish_private_material() {
        assert!(!qualified()); valid(&ConnectionState::new());
        let codes = [Reason::Unqualified, Reason::Busy, Reason::InvalidInput, Reason::RuntimeUnavailable,
            Reason::CleanupUnknown, Reason::TargetChanged, Reason::Expired, Reason::RateLimited, Reason::Cancelled]
            .map(|reason| { let error = refused(reason); assert!(!error.retryable); error.code });
        assert_eq!(codes.iter().collect::<std::collections::BTreeSet<_>>().len(), 9);
        assert!(codes.iter().all(|code| code.starts_with("github_connection_refused_")));
        assert!(!retryable(Reason::ResponseInvalid)); assert!(!retryable(Reason::Unauthorized));
    }
    #[test]
    fn supplied_final_facts_pin_identity_without_conflating_repository_access() {
        let at = Instant::now(); let mut state = fixture(at);
        settle(&mut state, result(), at, at, false);
        assert_eq!(state.private.as_ref().unwrap().account_pin.as_deref(), Some("11"));
        assert_eq!(state.private.as_ref().unwrap().repository_pin.as_deref(), Some("22"));
        refresh_data(&mut state);
        let mut inaccessible = result(); inaccessible.control.reason = Reason::Forbidden;
        inaccessible.facts.repository = unavailable(Reason::Forbidden); inaccessible.facts.automation = unavailable(Reason::Cancelled);
        settle(&mut state, inaccessible, at, at, false);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Connected);
        assert_eq!(state.status.repository.state, FactState::Stale); assert_eq!(state.status.automation.state, FactState::Stale);
        refresh_data(&mut state);
        let mut replaced = result(); replaced.facts.repository.value.as_mut().unwrap().id = "23".into();
        settle(&mut state, replaced, at, at, false);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Failed);
        assert_eq!(state.status.operation.as_ref().unwrap().reason, Reason::TargetChanged);
        assert_eq!(state.private.as_ref().unwrap().repository_pin.as_deref(), Some("22"));
        assert!(state.private.as_ref().unwrap().token.is_none());
    }
    #[test]
    fn gh_selected_login_must_match_original_http_account_before_immutable_pin() {
        let at = Instant::now(); let mut state = fixture(at);
        state.private.as_mut().unwrap().gh_selection = Some(auth_provider::SelectedAccount {
            login: "different-fixture".into(), account_revision: "synthetic-account-revision".into() });
        settle(&mut state, result(), at, at, false);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Failed);
        assert_eq!(state.status.operation.as_ref().unwrap().reason, Reason::TargetChanged);
        assert!(state.private.as_ref().unwrap().account_pin.is_none());
        assert!(state.private.as_ref().unwrap().repository_pin.is_none());
        assert!(state.private.as_ref().unwrap().token.is_none());
        assert_ne!(state.status.account.state, FactState::Observed);

        let mut selected = fixture(at);
        selected.private.as_mut().unwrap().gh_selection = Some(auth_provider::SelectedAccount {
            login: "OWNER".into(), account_revision: "synthetic-account-revision".into() });
        settle(&mut selected, result(), at, at, false);
        assert_eq!(selected.status.session.as_ref().unwrap().state, SessionState::Connected);
        assert_eq!(selected.private.as_ref().unwrap().account_pin.as_deref(), Some("11"));
        refresh_data(&mut selected);
        let mut replaced = result(); replaced.facts.account.value.as_mut().unwrap().id = "12".into();
        settle(&mut selected, replaced, at, at, false);
        assert_eq!(selected.status.operation.as_ref().unwrap().reason, Reason::TargetChanged);
        assert_eq!(selected.private.as_ref().unwrap().account_pin.as_deref(), Some("11"));
        assert!(selected.private.as_ref().unwrap().token.is_none());
    }
    #[test]
    fn known_cooldown_survives_invalid_expiry_disconnect_and_token_lifetime() {
        let at = Instant::now(); let mut state = fixture(at);
        let mut value = result(); value.control.reason = Reason::ResponseInvalid; value.control.cooldown_seconds = Some(7200);
        settle(&mut state, value, at, at + Duration::from_secs(5), false);
        assert!(state.private.as_ref().unwrap().token.is_none()); assert_eq!(state.cooldown, Some(at + Duration::from_secs(7200)));
        state.disconnect("github-session-1", at + Duration::from_secs(5), Reason::None).unwrap();
        assert!(state.status.session.is_none()); valid(&state);
        for seconds in [6, 3601, 7199] {
            state.reconcile(at + Duration::from_secs(seconds), Reason::None);
            assert_eq!(state.status.capability.reason, Reason::RateLimited);
            assert_eq!(state.cooldown, Some(at + Duration::from_secs(7200))); valid(&state);
        }
        state.reconcile(at + Duration::from_secs(7200), Reason::None); assert!(state.status.capability.read_only_session_available);
        let limit = GitHubReadControl { reason: Reason::RateLimited, credential_expires_at: None, cooldown_seconds: None, cooldown_blocked: true };
        assert!(state.apply_control(&limit, at));
        state.reconcile(at + Duration::from_secs(800000), Reason::None);
        assert_eq!(state.status.capability.reason, Reason::RateLimited); assert!(state.cooldown_blocked);
    }
    #[test]
    fn supplied_unknown_stays_absorbing_after_late_final_data_and_disconnect() {
        let at = Instant::now(); let mut state = fixture(at);
        let running_id = state.status.operation.as_ref().unwrap().id.clone();
        state.unknown(); valid(&state);
        assert_eq!(state.status.operation.as_ref().unwrap().id, running_id);
        settle(&mut state, result(), at, at, true);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::CleanupUnknown);
        assert_eq!(state.status.capability.reason, Reason::CleanupUnknown);
        assert_ne!(state.status.account.state, FactState::Observed);
        state.disconnect("github-session-1", at, Reason::None).unwrap(); valid(&state);
        assert!(state.unknown); assert!(state.status.session.is_some());
        assert!(state.material_settled()); // This supplied fixture had no native originals.
    }
    #[test]
    fn later_unknown_uses_reserved_identity_without_rewriting_terminal_operations() {
        let at = Instant::now();
        for terminal in [Reason::None, Reason::Expired, Reason::ResponseInvalid] {
            let mut state = fixture(at);
            let mut value = result();
            if terminal == Reason::ResponseInvalid { value.control.reason = terminal; }
            settle(&mut state, value, at, at, false);
            if terminal == Reason::Expired { state.reconcile(at + LIFETIME, Reason::None); }
            let completed = state.status.operation.clone().unwrap();
            let original_end = state.private.as_ref().unwrap().clock.end;
            assert_eq!(completed.phase, Phase::Settled); assert_eq!(completed.reason, terminal);

            state.unknown(); valid(&state);
            let unknown = state.status.operation.as_ref().unwrap();
            assert_ne!(unknown.id, completed.id);
            assert_eq!(unknown.id, "github-unknown-1");
            assert_eq!(unknown.kind, OperationKind::Disconnect);
            assert_eq!(unknown.phase, Phase::CleanupUnknown);
            assert_eq!(unknown.reason, Reason::CleanupUnknown);
            let retained = state.snapshot();
            state.unknown(); state.reconcile(at + LIFETIME, Reason::None);
            assert_eq!(state.snapshot(), retained);
            // Supplied final DATA only: not a forged native ticket/close proof.
            settle(&mut state, result(), at, at + LIFETIME, true);
            assert_eq!(state.snapshot(), retained);
            assert_eq!(state.private.as_ref().unwrap().clock.end, original_end);
            assert!(state.material_settled()); assert!(state.unknown);
        }
    }
    #[test]
    fn supplied_retirement_preserves_running_identity_until_final_data() {
        let at = Instant::now();
        for reason in [Reason::Expired, Reason::Cancelled, Reason::TargetChanged] {
            let mut state = fixture(at);
            // Finite projection DATA for an already-retiring read. This does
            // not exercise stop/wait/pipe custody, which needs native evidence.
            state.private.as_mut().unwrap().retirement = Some(reason);
            state.status.session.as_mut().unwrap().state = SessionState::Disconnecting;
            state.status.operation = Some(Operation { id: "github-disconnect-1".into(), kind: OperationKind::Disconnect,
                phase: Phase::Running, reason: Reason::None });
            state.fact_retirement(reason); state.capability(at, Reason::None); valid(&state);
            let running = state.status.operation.clone().unwrap();
            assert!(state.private.as_ref().unwrap().token.is_some());
            settle(&mut state, result(), at, at, false);
            let completed = state.status.operation.as_ref().unwrap();
            assert_eq!(completed.id, running.id); assert_eq!(completed.kind, running.kind);
            assert_eq!(completed.phase, Phase::Settled); assert_eq!(completed.reason, reason);
            assert_eq!(state.status.session.as_ref().unwrap().state,
                if reason == Reason::Expired { SessionState::Expired } else { SessionState::Failed });
            assert!(!state.status.capability.read_only_session_available);
            assert!(state.private.as_ref().unwrap().token.is_none());
        }
    }
    #[test]
    fn rejected_private_fact_veto_retires_only_after_supplied_final_receipt() {
        let at = Instant::now();
        for reason in ["unauthorized", "target-changed", "response-invalid", "rate-limited"] {
            let mut state = fixture(at); settle(&mut state, result(), at, at, false);
            refresh_data(&mut state);
            let before = state.snapshot();
            let unavailable = |reason: &str| serde_json::json!({"state":"unavailable", "value":null, "observedAt":null, "reason":reason});
            let frame = serde_json::json!({"protocol":wire::PRIVATE_PROTOCOL, "id":"original-data-2",
                "facts":{"schemaVersion":1,"account":unavailable(reason),"repository":unavailable("cancelled"),"automation":unavailable("cancelled")},
                "control":{"reason":"forbidden","credentialExpiresAt":null,"cooldownSeconds":null,"cooldownBlocked":false}});
            let mut bytes = serde_json::to_vec(&frame).unwrap(); bytes.push(b'\n');
            let decoded = wire::decode_private_response("original-data-2", &bytes);
            assert!(decoded.is_err());
            assert_eq!(state.snapshot(), before); assert!(state.private.as_ref().unwrap().token.is_some());
            state.accept_final(decoded, at, false, at);
            state.capability(at, Reason::None); state.finish(before); valid(&state);
            assert_eq!(state.status.operation.as_ref().unwrap().phase, Phase::Settled);
            assert_eq!(state.status.operation.as_ref().unwrap().reason, Reason::ResponseInvalid);
            assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Failed);
            assert!(!state.status.capability.read_only_session_available);
            assert!(state.private.as_ref().unwrap().token.is_none());
            assert_eq!(state.cooldown, None); // No selected-field salvage.
        }
    }
    #[test]
    fn expiry_retires_under_a_distinct_operation_and_never_resurrects() {
        let at = Instant::now(); let mut state = fixture(at); settle(&mut state, result(), at, at, false);
        let completed = state.status.operation.clone().unwrap();
        state.reconcile(at + LIFETIME, Reason::None); valid(&state);
        assert_eq!(completed.reason, Reason::None); assert_ne!(state.status.operation.as_ref().unwrap().id, completed.id);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Expired);
        let expired = state.snapshot();
        state.retire(Reason::TargetChanged); state.reconcile(at + LIFETIME + Duration::from_secs(1), Reason::None);
        assert_eq!(state.snapshot(), expired);
        state.disconnect("github-session-1", at + LIFETIME, Reason::None).unwrap(); valid(&state); assert!(state.status.session.is_none());
    }
    #[test]
    fn revision_exhaustion_has_one_redacted_nonwrapping_final_snapshot() {
        let at = Instant::now(); let mut state = fixture(at); settle(&mut state, result(), at, at, false);
        state.status.revision = u32::MAX - 1;
        assert!(state.room().is_err()); valid(&state);
        let final_status = state.snapshot(); assert_eq!(final_status.revision, u32::MAX); assert!(final_status.session.is_none());
        state.reconcile(at + LIFETIME, Reason::None); state.unknown();
        assert_eq!(state.snapshot(), final_status); assert!(state.exhausted); assert!(state.material_settled());
    }
    #[test]
    fn helper_work_deadline_is_not_credential_expiry_or_fresh_account_evidence() {
        let at = Instant::now(); let mut state = fixture(at); let mut value = result();
        value.control.reason = Reason::Expired;
        value.facts.account = unavailable(Reason::Expired); value.facts.repository = unavailable(Reason::Cancelled); value.facts.automation = unavailable(Reason::Cancelled);
        settle(&mut state, value, at, at, false);
        assert_eq!(state.status.operation.as_ref().unwrap().reason, Reason::NetworkUnavailable);
        assert_eq!(state.status.session.as_ref().unwrap().state, SessionState::Failed);
        assert_eq!(state.status.account.reason, Reason::NetworkUnavailable);
        assert!(state.private.as_ref().unwrap().token.is_some()); assert_eq!(state.private.as_ref().unwrap().clock.end, at + LIFETIME);
        assert!(retryable(state.status.operation.as_ref().unwrap().reason));
    }
    #[test]
    fn preflight_terminal_data_keeps_original_session_after_disconnect_without_credential() {
        // Supplied terminal DATA, no native ticket, run or cleanup receipt.
        use crate::github_preflight_protocol as p;
        let at = Instant::now(); let mut state = fixture(at); settle(&mut state, result(), at, at, false);
        state.preflight.view.session_id = Some("github-session-1".into());
        state.preflight.view.operation = Some(p::Operation { id: "preflight-original".into(), kind: p::Kind::Prepare,
            phase: p::Phase::Settled, reason: p::Reason::Cancelled, effect: p::Effect::None });
        let original = state.preflight.view.operation.clone();
        state.disconnect("github-session-1", at, Reason::None).unwrap();
        let retained = state.preflight_status(false, at, Reason::None);
        assert!(state.private.is_none() && state.material_settled());
        assert_eq!(retained.session_id.as_deref(), Some("github-session-1"));
        assert_eq!(retained.operation, original); assert!(!retained.available);
        assert!(!serde_json::to_string(&retained).unwrap().contains("INERT_NOT_A_CREDENTIAL"));
    }
    #[test]
    fn release_terminal_data_keeps_original_session_without_restoring_consent_or_token() {
        use crate::github_release_protocol as p;
        let at = Instant::now(); let mut state = fixture(at); settle(&mut state, result(), at, at, false);
        state.release.view.session_id = Some("github-session-1".into());
        state.release.view.operation = Some(p::Operation { id: "release-original".into(), kind: p::Kind::Dispatch,
            phase: p::Phase::Settled, reason: p::Reason::NetworkUnavailable, effect: p::Effect::PotentiallyApplied });
        let original = state.release.view.operation.clone();
        state.disconnect("github-session-1", at, Reason::None).unwrap();
        let retained = state.release_status(false, at, Reason::None);
        assert!(state.private.is_none() && state.material_settled());
        assert_eq!(retained.session_id.as_deref(), Some("github-session-1"));
        assert_eq!(retained.operation, original); assert!(!retained.available);
        assert!(retained.prepared.is_none() && state.release.consent.is_none());
        assert!(!serde_json::to_string(&retained).unwrap().contains("INERT_NOT_A_CREDENTIAL"));
    }
}
fn display_utc(time: SystemTime) -> Option<String> {
    let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let mut days = seconds / 86400;
    let mut year = 1970;
    while year <= 9999 {
        let count = if leap(year) { 366 } else { 365 };
        if days < count { break; } days -= count; year += 1;
    }
    if year > 9999 { return None; }
    let mut month = 1;
    while days >= u64::from(month_days(year, month)) { days -= u64::from(month_days(year, month)); month += 1; }
    let remainder = seconds % 86400;
    Some(format!("{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}Z", days + 1, remainder / 3600, remainder / 60 % 60, remainder % 60))
}

// No Debug/Clone/Serialize on private material. Dropping a ticket never stops
// its owner; we retain it until its actual Settled variant has been consumed.
struct PrivateSession {
    id: String, project_id: String, repository: String, generation: u32, stop_id: String, unknown_id: String,
    clock: CredentialClock, token: Option<String>, account_pin: Option<String>, repository_pin: Option<String>,
    gh_selection: Option<auth_provider::SelectedAccount>,
    gh_hold: Option<GitHubAuthConnectionHold>,
    ticket: Option<GitHubReadTicket>, retirement: Option<Reason>, remove_after_settlement: bool,
}
pub(crate) struct ConnectionState {
    status: Status, private: Option<PrivateSession>, next_session: u32,
    cooldown: Option<Instant>, cooldown_blocked: bool, unknown: bool, exhausted: bool,
    preflight: crate::github_preflight_session::State,
    release: crate::github_release_session::State,
    setup: crate::github_setup_session::State,
    publication: publication::State,
    repository_create: repository_create::State,
    activity: activity::State,
    pull_request: pull_request::State,
    actions_retry: actions_retry::State,
    play_cleanup: play_cleanup::State,
    enrollment: Option<enrollment::Hold>,
    fetch:Option<fetch::Hold>,
    push:Option<push::Hold>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    reserve: Option<reserve::Hold>,
    history: crate::github_history_session::State,
}
// Native-only comparison for a local read, not a credential/token loan. The
// original sequence is never reused; connected/disconnected states differ even
// before the next successful connection. No serializer or public constructor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalGitReadSession { sequence: u32, connected: bool }
impl ConnectionState {
    pub(crate) fn new() -> Self {
        Self { status: empty_status(1, Reason::Unqualified), private: None, next_session: 0,
            cooldown: None, cooldown_blocked: false, unknown: false, exhausted: false,
            preflight: crate::github_preflight_session::State::new(), release: crate::github_release_session::State::new(), setup: crate::github_setup_session::State::new(), publication:publication::State::new(), repository_create:repository_create::State::new(),activity:activity::State::new(),pull_request:pull_request::State::new(),actions_retry:actions_retry::State::new(),play_cleanup:play_cleanup::State::new(), enrollment:None,fetch:None,push:None,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            reserve:None, history: crate::github_history_session::State::new() }
    }
    pub(crate) fn snapshot(&self) -> Status { self.status.clone() }
    // Original idle-session generation, not a public status revision. Ordinary
    // capability reconciliation may change the latter while gh is pending.
    // A connect/disconnect ABA still advances this retained native generation.
    pub(crate) fn gh_auth_idle_epoch(&self) -> Option<u32> {
        (self.private.is_none() && !self.unknown && !self.exhausted && !self.native_work_pending())
            .then_some(self.next_session)
    }
    pub(crate) fn gh_auth_current(&self, original: &std::sync::Arc<crate::asset_session::OriginalWork>,
        context: &crate::github_auth_capture_wire::Context) -> bool {
        self.private.as_ref().is_some_and(|session| session.project_id == context.project_id
            && session.repository == context.repository && session.generation == context.generation
            && session.retirement.is_none() && session.ticket.is_some()
            && session.gh_hold.as_ref().is_some_and(|hold| hold.matches(original, context))
            && session.gh_selection.as_ref().is_some_and(|selected| selected.login == context.login && selected.account_revision == context.revision))
    }
    pub(crate) fn gh_auth_wait(&self, original: &std::sync::Arc<crate::asset_session::OriginalWork>,
        context: &crate::github_auth_capture_wire::Context) -> Option<crate::supervisor::GitHubAuthHttpWait> {
        if !self.gh_auth_current(original, context) { return None; }
        self.private.as_ref()?.ticket.as_ref().map(GitHubReadTicket::gh_auth_wait)
    }
    pub(crate) fn gh_auth_retains(&self, original: &std::sync::Arc<crate::asset_session::OriginalWork>,
        context: &crate::github_auth_capture_wire::Context) -> bool {
        self.private.as_ref().and_then(|session| session.gh_hold.as_ref())
            .is_some_and(|hold| hold.matches(original, context))
    }
    pub(crate) fn device_current(&self, original:&std::sync::Arc<crate::asset_session::OriginalWork>, context:&crate::github_device_protocol::Context)->bool{
        self.private.as_ref().is_some_and(|p|p.project_id==context.project_id&&p.repository==context.repository&&p.generation==context.generation
            &&p.retirement.is_none()&&p.ticket.is_some()&&p.gh_selection.is_none()&&p.gh_hold.as_ref().is_some_and(|h|h.device_matches(original,context)))
    }
    pub(crate) fn device_wait(&self,original:&std::sync::Arc<crate::asset_session::OriginalWork>,context:&crate::github_device_protocol::Context)->Option<crate::supervisor::GitHubAuthHttpWait>{
        if !self.device_current(original,context){return None}self.private.as_ref()?.ticket.as_ref().map(GitHubReadTicket::gh_auth_wait)
    }
    pub(crate) fn device_retains(&self,original:&std::sync::Arc<crate::asset_session::OriginalWork>,context:&crate::github_device_protocol::Context)->bool{
        self.private.as_ref().and_then(|p|p.gh_hold.as_ref()).is_some_and(|h|h.device_matches(original,context))
    }
    pub(crate) fn local_git_read_session(&self, project: &str, generation: u32, now: Instant) -> Option<LocalGitReadSession> {
        if self.unknown || self.exhausted || self.native_work_pending()
            || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted
            || self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted
            || self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted)
            || self.status.operation.as_ref().is_some_and(|o| o.phase != Phase::Settled || o.reason == Reason::CleanupUnknown) {
            return None;
        }
        let connected = if let Some(p) = &self.private {
            // Re-derived at each original read check. Stamp equality alone is
            // insufficient: pending refresh, expiry, retirement, stale facts or
            // a different private registration still refuse. No HTTP starts.
            if p.project_id != project || p.generation != generation || p.retirement.is_some()
                || p.remove_after_settlement || p.token.is_none() || now >= p.clock.end
                || self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end)
                || !self.status.session.as_ref().is_some_and(|s| s.id == p.id && s.project_id == project
                    && s.target_repository == p.repository && s.state == SessionState::Connected)
                || self.status.account.state != FactState::Observed || self.status.repository.state != FactState::Observed
                || !self.status.account.value.as_ref().is_some_and(|a| p.account_pin.as_deref() == Some(a.id.as_str()))
                || !self.status.repository.value.as_ref().is_some_and(|r| p.repository_pin.as_deref() == Some(r.id.as_str())
                    && r.full_name.eq_ignore_ascii_case(&p.repository)) { return None; }
            true
        } else {
            if self.status.session.is_some() { return None; }
            false
        };
        Some(LocalGitReadSession { sequence: self.next_session, connected })
    }
    pub(crate) fn registration(&self) -> Option<(&str, u32)> {
        self.private.as_ref().map(|s| (s.project_id.as_str(), s.generation))
    }
    // Comparison only, called under SAME Doc immediately AFTER the actual
    // matching Git hold finish returned. This cannot stand in for that call.
    pub(crate) fn git_remote_finish_known(&self) -> bool {
        !self.unknown && !self.exhausted && self.fetch.is_none() && self.push.is_none()
    }
    pub(crate) fn material_settled(&self) -> bool {
        self.private.as_ref().is_none_or(|s| s.token.is_none() && s.ticket.is_none() && s.gh_hold.is_none()) && !self.preflight.native_work_pending() && !self.release.native_work_pending() && !self.setup.native_work_pending() && !self.history.native_work_pending() && !(self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) && self.enrollment.is_none() && self.fetch.is_none() && self.push.is_none() && !self.version_reserve_pending()
    }
    fn version_reserve_pending(&self)->bool {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {self.reserve.is_some()}
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] {false}
    }
    pub(crate) fn native_work_pending(&self) -> bool { self.private.as_ref().is_some_and(|s| s.ticket.is_some() || s.gh_hold.is_some()) || self.preflight.native_work_pending() || self.release.native_work_pending() || self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() }
    fn fact_retirement(&mut self, reason: Reason) {
        stale(&mut self.status.account, reason); stale(&mut self.status.repository, reason); stale(&mut self.status.automation, reason);
    }
    fn finish(&mut self, before: Status) {
        if self.exhausted { self.status = empty_status(u32::MAX, Reason::Unqualified); return; }
        if self.status != before {
            if let Some(next) = before.revision.checked_add(1).filter(|v| *v < u32::MAX) { self.status.revision = next; }
            else { self.exhaust(); }
        }
    }
    fn room(&mut self) -> Result<(), BridgeError> {
        if self.exhausted || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) || self.status.revision >= u32::MAX - 1 { self.exhaust(); return Err(refused(Reason::CleanupUnknown)); }
        if self.unknown { return Err(refused(Reason::CleanupUnknown)); } Ok(())
    }
    pub(crate) fn exhaust(&mut self) {
        self.exhausted = true; self.unknown = true;
        self.retire_inner(Reason::CleanupUnknown, false);
        self.status = empty_status(u32::MAX, Reason::Unqualified);
    }
    pub(crate) fn unknown(&mut self) {
        let before = self.status.clone(); self.unknown_inner(); self.finish(before);
    }
    fn unknown_inner(&mut self) {
        self.unknown = true;
        self.preflight.unknown(); self.release.unknown();
        let history_before=self.history.snapshot();self.history.unknown();self.history.finish(history_before);
        let setup_before = self.setup.snapshot(); self.setup.unknown(); self.setup.finish(setup_before);
        self.publication.retired(Reason::CleanupUnknown);
        self.repository_create.retired(Reason::CleanupUnknown);
        self.activity.retired(Reason::CleanupUnknown);
        self.pull_request.retired(Reason::CleanupUnknown);
        self.actions_retry.retired(Reason::CleanupUnknown);self.play_cleanup.retired(Reason::CleanupUnknown);
        self.unknown_operation();
        self.retire_inner(Reason::CleanupUnknown, false);
        if let Some(session) = &mut self.status.session {
            session.state = SessionState::CleanupUnknown;
            self.status.capability.read_only_session_available = false; self.status.capability.reason = Reason::CleanupUnknown;
            self.fact_retirement(Reason::CleanupUnknown);
        } else {
            self.status.capability.read_only_session_available = false; self.status.capability.reason = Reason::RuntimeUnavailable;
        }
    }
    fn unknown_operation(&mut self) {
        let (Some(private), Some(operation)) = (&self.private, &mut self.status.operation) else { return; };
        // A published terminal receipt is immutable. Reserve this separate
        // identity before Connect admission, rather than minting replacement
        // operations on repeated Unknown or rewriting an earlier settlement.
        if operation.phase == Phase::Settled {
            operation.id = private.unknown_id.clone(); operation.kind = OperationKind::Disconnect;
        }
        operation.phase = Phase::CleanupUnknown; operation.reason = Reason::CleanupUnknown;
    }
    pub(crate) fn retire(&mut self, reason: Reason) {
        let before = self.status.clone(); self.retire_inner(reason, false); self.finish(before);
    }
    fn retire_inner(&mut self, reason: Reason, remove: bool) {
        self.preflight.stop(); self.release.stop();
        self.publication.retired(reason);
        self.repository_create.retired(reason);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(hold)=&self.reserve {hold.stop(reason==Reason::CleanupUnknown);}
        self.activity.retired(reason);
        self.pull_request.retired(reason);
        self.actions_retry.retired(reason);self.play_cleanup.retired(reason);
        if let Some(hold)=&self.enrollment { hold.stop(reason==Reason::CleanupUnknown); }
        if let Some(hold)=&self.fetch {hold.stop(reason==Reason::CleanupUnknown);}
        if let Some(hold)=&self.push {hold.stop(reason==Reason::CleanupUnknown);}
        let history_before=self.history.snapshot();
        if reason==Reason::CleanupUnknown{self.history.unknown();}else{self.history.stop();}
        self.history.finish(history_before);
        let setup_before = self.setup.snapshot();
        if reason == Reason::CleanupUnknown { self.setup.unknown(); } else { self.setup.stop(); }
        self.setup.finish(setup_before);
        let Some(private) = &mut self.private else { return; };
        private.remove_after_settlement |= remove;
        let first = private.retirement.is_none();
        if first { private.retirement = Some(reason); }
        if let Some(ticket) = &private.ticket { ticket.stop(); }
        if let Some(hold) = &private.gh_hold { hold.stop(reason); }
        if !self.unknown && (first || remove && self.status.operation.as_ref().is_none_or(|op| op.kind != OperationKind::Disconnect)) {
            self.status.operation = Some(Operation { id: private.stop_id.clone(), kind: OperationKind::Disconnect,
                phase: Phase::Running, reason: Reason::None });
        }
        let reason = private.retirement.unwrap_or(reason);
        if let Some(session) = &mut self.status.session { session.state = if self.unknown { SessionState::CleanupUnknown } else { SessionState::Disconnecting }; }
        self.fact_retirement(if self.unknown { Reason::CleanupUnknown } else { reason });
        if self.private.as_ref().is_some_and(|s| s.ticket.is_none()) && !self.preflight.native_work_pending() && !self.release.native_work_pending() && !self.setup.native_work_pending() && !self.history.native_work_pending() && !(self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) && self.enrollment.is_none() && self.fetch.is_none() && self.push.is_none() && !self.version_reserve_pending() { self.complete_retirement(); }
    }
    fn complete_retirement(&mut self) {
        let version_reserve_pending = self.version_reserve_pending();
        let Some(private) = &mut self.private else { return; };
        if private.ticket.is_some() || private.gh_hold.is_some() || self.preflight.native_work_pending() || self.release.native_work_pending() || self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || version_reserve_pending { return; }
        private.token = None;
        if self.unknown {
            if let Some(session) = &mut self.status.session { session.state = SessionState::CleanupUnknown; }
            self.unknown_operation();
            return;
        }
        if private.remove_after_settlement {
            self.private = None; self.status = empty_status(self.status.revision, self.status.capability.reason); return;
        }
        let reason = private.retirement.unwrap_or(Reason::Cancelled);
        if let Some(session) = &mut self.status.session { session.state = if reason == Reason::Expired { SessionState::Expired } else { SessionState::Failed }; }
        if let Some(op) = &mut self.status.operation {
            if op.phase == Phase::Running { op.phase = Phase::Settled; op.reason = reason; }
        }
    }
    fn apply_control(&mut self, control: &GitHubReadControl, settled_at: Instant) -> bool {
        // Independent read limits survive disconnect, token replacement and a
        // response-invalid expiry policy. Never base them on observation time.
        self.cooldown_blocked |= control.cooldown_blocked;
        if let Some(seconds) = control.cooldown_seconds {
            match settled_at.checked_add(Duration::from_secs(u64::from(seconds))) {
                Some(end) => self.cooldown = Some(self.cooldown.map_or(end, |old| old.max(end))),
                None => self.cooldown_blocked = true,
            }
        }
        if let Some(timestamp) = &control.credential_expires_at {
            let Some(private) = &mut self.private else { return false; };
            if !private.clock.shorten(timestamp) { return false; }
            if let Some(session) = &mut self.status.session { session.expires_at = Some(private.clock.display.clone()); }
        }
        true
    }
    fn capability(&mut self, now: Instant, external: Reason) {
        let reason = if self.unknown {
            if self.status.session.is_some() { Reason::CleanupUnknown } else { Reason::RuntimeUnavailable }
        } else if external != Reason::None { external }
        else if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { Reason::RateLimited }
        else if self.native_work_pending() { Reason::Busy }
        else if let Some(reason) = self.private.as_ref().and_then(|s| s.retirement) { reason }
        else { Reason::None };
        self.status.capability.reason = reason; self.status.capability.read_only_session_available = reason == Reason::None;
    }
    /// Observe only the ORIGINAL mailbox and fixed clocks. No inspection,
    /// network, spawn, timer, join replacement or callback into the document.
    pub(crate) fn reconcile(&mut self, now: Instant, external: Reason) {
        let before = self.status.clone();
        if self.private.as_ref().is_some_and(|s| s.retirement.is_none() && now >= s.clock.end) { self.retire_inner(Reason::Expired, false); }
        let custody = self.private.as_ref().and_then(|s| s.gh_hold.as_ref()).map(GitHubAuthConnectionHold::custody);
        if custody == Some(GitHubAuthCustody::Unknown) { self.unknown_inner(); }
        let receipt = self.private.as_ref().and_then(|s| s.ticket.as_ref()).map(GitHubReadTicket::receipt);
        match receipt {
            Some(GitHubReadReceipt::RetainedUnknown) => self.unknown_inner(),
            Some(GitHubReadReceipt::Settled { outcome, settled_at, was_unknown }) => {
                let retiring = self.private.as_ref().is_some_and(|s| s.retirement.is_some());
                // A pending quit question can delay positive publication; Cancel
                // does not destroy the earlier connection or extend any clock.
                if !matches!(custody, Some(GitHubAuthCustody::Pending | GitHubAuthCustody::Unknown))
                    && (external == Reason::None || retiring || self.unknown || was_unknown) {
                    self.accept_final(outcome, settled_at, was_unknown, now);
                }
            },
            Some(GitHubReadReceipt::Pending) | None => {},
        }
        self.reconcile_preflight(now, external); self.reconcile_release(now, external);
        self.capability(now, external); self.finish(before);
    }
    fn accept_final(&mut self, mut result: Result<GitHubReadOutcome, BridgeError>, settled_at: Instant, was_unknown: bool, now: Instant) {
        // This function is reached only via the actual Settled mailbox above.
        // It is also tested with explicitly supplied DATA, not a mock OS proof.
        let Some(private) = &mut self.private else { return; };
        // Original gh source/management finality is independent of the HTTP
        // terminal. No early /user pin or Connected while that hold is pending.
        match private.gh_hold.as_ref().map(GitHubAuthConnectionHold::custody) {
            Some(GitHubAuthCustody::Pending | GitHubAuthCustody::Unknown) => return,
            Some(GitHubAuthCustody::Refused(reason)) => { private.retirement.get_or_insert(reason); },
            Some(GitHubAuthCustody::Ready) | None => {},
        }
        private.gh_hold = None; private.ticket = None;
        let mut reason = result.as_ref().map_or_else(outcome_error, |v| v.control.reason);
        if let Ok(outcome) = &result { if !self.apply_control(&outcome.control, settled_at) { reason = Reason::ResponseInvalid; } }
        if was_unknown || reason == Reason::CleanupUnknown || self.unknown { self.unknown_inner(); return; }
        if self.private.as_ref().is_some_and(|s| s.retirement.is_some()) { self.complete_retirement(); return; }
        if self.private.as_ref().is_some_and(|s| now >= s.clock.end) { self.retire_inner(Reason::Expired, false); return; }
        if reason == Reason::Expired {
            reason = Reason::NetworkUnavailable;
            if let Ok(outcome) = &mut result {
                for fact_reason in [&mut outcome.facts.account.reason, &mut outcome.facts.repository.reason, &mut outcome.facts.automation.reason] {
                    if *fact_reason == Reason::Expired { *fact_reason = Reason::NetworkUnavailable; }
                }
            }
        }
        let mismatch = result.as_ref().is_ok_and(|v| {
            self.private.as_ref().is_some_and(|s|
                v.facts.account.value.as_ref().is_some_and(|v|
                    s.account_pin.as_ref().is_some_and(|pin| pin != &v.id)
                    || s.gh_selection.as_ref().is_some_and(|selected| !selected.login.eq_ignore_ascii_case(&v.login)))
                || v.facts.repository.value.as_ref().is_some_and(|v| !v.full_name.eq_ignore_ascii_case(&s.repository)
                    || s.repository_pin.as_ref().is_some_and(|pin| pin != &v.id)))
        });
        if mismatch { reason = Reason::TargetChanged; }
        if let Some(op) = &mut self.status.operation { op.phase = Phase::Settled; op.reason = reason; }
        if retires(reason) {
            if let Some(private) = &mut self.private { private.retirement = Some(reason); }
            self.fact_retirement(reason); self.complete_retirement(); return;
        }
        match result {
            Ok(outcome) => self.accept_facts(outcome.facts),
            Err(_) => self.fact_retirement(reason),
        }
        if let Some(session) = &mut self.status.session {
            session.state = if self.status.account.state == FactState::Observed { SessionState::Connected } else { SessionState::Failed };
        }
    }
    fn accept_facts(&mut self, facts: GitHubReadFacts) {
        if let Some(private) = &mut self.private {
            if private.account_pin.is_none() { private.account_pin = facts.account.value.as_ref().map(|v| v.id.clone()); }
            if private.repository_pin.is_none() { private.repository_pin = facts.repository.value.as_ref().map(|v| v.id.clone()); }
        }
        self.status.account = merge(std::mem::replace(&mut self.status.account, unobserved()), facts.account);
        self.status.repository = merge(std::mem::replace(&mut self.status.repository, unobserved()), facts.repository);
        self.status.automation = merge(std::mem::replace(&mut self.status.automation, unobserved()), facts.automation);
        if self.status.account.value.is_none() {
            self.status.repository = unavailable(self.status.account.reason); self.status.automation = unavailable(self.status.account.reason);
        } else if self.status.account.state != FactState::Observed {
            stale(&mut self.status.repository, self.status.account.reason); stale(&mut self.status.automation, self.status.account.reason);
        }
        if self.status.repository.value.is_none() { self.status.automation = unavailable(self.status.repository.reason); }
        else if self.status.repository.state != FactState::Observed { stale(&mut self.status.automation, self.status.repository.reason); }
    }
    pub(crate) fn connect(&mut self, args: ConnectTokenArgs, generation: u32, supervisor: &Supervisor,
        now: Instant, wall: SystemTime) -> Result<Status, BridgeError> {
        self.connect_selected(args, None, None, generation, supervisor, now, wall)
    }
    /// Native-only handoff: no token getter, renderer DTO, new process/HTTP
    /// owner or availability flag. The original capture owner checks selection
    /// again and retains its original leases through this HTTP handoff. Only
    /// the existing HTTP /user fact can pin immutable ID and mark Connected.
    pub(crate) fn connect_from_gh<O: auth_provider::CaptureOwner>(&mut self, project_id: String,
        repository: String, credential: auth_provider::NativeCredential, owner: &mut O,
        generation: u32, supervisor: &Supervisor, now: Instant, wall: SystemTime) -> Result<Status, BridgeError> {
        let (selected, mut token) = credential.into_connection_parts(owner, &project_id, &repository, generation).map_err(gh_capture_error)?;
        self.connect_selected(ConnectTokenArgs { project_id, repository, token: std::mem::take(&mut *token) },
                              Some(selected), None, generation, supervisor, now, wall)
    }
    /// The actual SAME Document has already rematched its retained registration,
    /// session identity, source-work completion and consent while holding its
    /// mutex. `prepared` and these current values are NOT admission authority.
    /// CaptureOwner checks ran outside that mutex: no callback/re-lock occurs
    /// here, only secondary exact binding and the existing HTTP admission.
    pub(crate) fn connect_prepared_gh(&mut self, prepared: auth_provider::PreparedGhConnection,
        project_id: String, repository: String, selected_login: &str, account_revision: &str,
        generation: u32, hold: GitHubAuthConnectionHold, supervisor: &Supervisor, now: Instant, wall: SystemTime) -> Result<Status, BridgeError> {
        if !hold.admitted_target_matches(&project_id, &repository, generation, selected_login, account_revision) {
            return Err(refused(Reason::TargetChanged));
        }
        let (selected, mut token) = prepared.into_connection_parts(&project_id, &repository, generation,
            selected_login, account_revision).map_err(gh_capture_error)?;
        self.connect_selected(ConnectTokenArgs { project_id, repository, token: std::mem::take(&mut *token) },
                              Some(selected), Some(hold), generation, supervisor, now, wall)
    }
    pub(crate) fn connect_device(&mut self,context:crate::github_device_protocol::Context,token:String,expiry:Option<Instant>,end:Instant,
        hold:GitHubAuthConnectionHold,supervisor:&Supervisor,now:Instant,wall:SystemTime)->Result<Status,BridgeError>{
        if !hold.device_target(&context,end)||!context.valid(){return Err(refused(Reason::TargetChanged))}
        let gate=hold.device_gate().ok_or_else(||refused(Reason::TargetChanged))?;
        self.connect_bound(ConnectTokenArgs{project_id:context.project_id,repository:context.repository,token},None,Some(hold),
            Some((end,expiry,gate)),context.generation,supervisor,now,wall)
    }
    fn connect_selected(&mut self, args: ConnectTokenArgs, gh_selection: Option<auth_provider::SelectedAccount>,
        gh_hold: Option<GitHubAuthConnectionHold>, generation: u32, supervisor: &Supervisor, now: Instant, wall: SystemTime) -> Result<Status, BridgeError> {
        self.connect_bound(args,gh_selection,gh_hold,None,generation,supervisor,now,wall)
    }
    fn connect_bound(&mut self,args:ConnectTokenArgs,gh_selection:Option<auth_provider::SelectedAccount>,gh_hold:Option<GitHubAuthConnectionHold>,
        device:Option<(Instant,Option<Instant>,crate::asset_session::GitHubDeviceGoGate)>,generation:u32,supervisor:&Supervisor,now:Instant,wall:SystemTime)->Result<Status,BridgeError>{
        self.room()?;
        if self.private.is_some() { return Err(refused(Reason::Busy)); }
        if !self.status.capability.read_only_session_available { return Err(refused(self.status.capability.reason)); }
        let Some(sequence) = self.next_session.checked_add(1) else { self.exhaust(); return Err(refused(Reason::CleanupUnknown)); };
        let mut clock = CredentialClock::new(now, wall).ok_or_else(|| refused(Reason::RuntimeUnavailable))?;
        if let Some((_,Some(expiry),_))=&device {
            if *expiry<=now{return Err(refused(Reason::Expired))}
            if *expiry<clock.end {clock.end=*expiry;clock.display=display_utc(wall.checked_add(expiry.duration_since(now)).ok_or_else(||refused(Reason::RuntimeUnavailable))?).ok_or_else(||refused(Reason::RuntimeUnavailable))?;}
        }
        // Allocate private/session/stop/unknown metadata before synchronous
        // admission. No fallible decode or registration follows ticket creation.
        let id = format!("github-session-{sequence}");
        let session = Session { id: id.clone(), project_id: args.project_id.clone(), target_repository: args.repository.clone(),
            state: SessionState::Checking, expires_at: Some(clock.display.clone()) };
        let mut private = PrivateSession { id, project_id: args.project_id, repository: args.repository,
            generation, stop_id: format!("github-disconnect-{sequence}"), unknown_id: format!("github-unknown-{sequence}"),
            clock, token: Some(args.token),
            gh_selection, gh_hold, account_pin: None, repository_pin: None, ticket: None, retirement: None, remove_after_settlement: false };
        let mut operation = Operation { id: String::with_capacity(64), kind: OperationKind::Connect, phase: Phase::Running, reason: Reason::None };
        let token=private.token.as_deref().ok_or_else(||refused(Reason::InvalidInput))?;
        let ticket=match device {Some((end,_,gate))=>supervisor.start_github_device_readonly(&private.repository,token,end,gate),
            None=>supervisor.start_github_readonly(&private.repository,None,None,token)}.map_err(admission_error)?;
        operation.id.push_str(ticket.operation_id());
        private.ticket = Some(ticket);
        self.private = Some(private); self.next_session = sequence;
        let preflight_before = self.preflight.snapshot();
        self.preflight.revoke_consent(); self.preflight.view.pending.clear(); self.preflight.view.run = None;
        self.preflight.view.operation = None; self.preflight.view.session_id = None;
        self.preflight.finish(preflight_before);
        let release_before = self.release.snapshot();
        self.release.revoke_consent(); self.release.view.pending.clear(); self.release.view.run = None;
        self.release.view.operation = None; self.release.view.session_id = None;
        self.release.finish(release_before);
        let history_before=self.history.snapshot();self.history.view.operation=None;
        self.history.view.session_id=None;self.history.view.result=None;self.history.finish(history_before);
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        let setup_before = self.setup.snapshot(); self.setup.revoke_consent();
        self.setup.view.operation = None; self.setup.view.session_id = None; self.setup.view.observed = None;
        self.publication.reset();
        self.repository_create.reset();
        self.activity.reset();
        self.pull_request.reset();
        self.actions_retry.reset();self.play_cleanup.reset();
        self.setup.finish(setup_before);
        let before = self.status.clone();
        self.status.session = Some(session); self.status.operation = Some(operation);
        self.status.account = unobserved(); self.status.repository = unobserved(); self.status.automation = unobserved();
        self.capability(now, Reason::None); self.finish(before); Ok(self.snapshot())
    }
    pub(crate) fn refresh(&mut self, id: &str, revision: u32, supervisor: &Supervisor, now: Instant) -> Result<Status, BridgeError> {
        self.room()?;
        if revision != self.status.revision { return Err(refused(Reason::TargetChanged)); }
        let private = self.private.as_ref().filter(|s| s.id == id).ok_or_else(|| refused(Reason::InvalidInput))?;
        if private.ticket.is_some() || private.gh_hold.is_some() || self.preflight.native_work_pending() || self.release.native_work_pending() || self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() { return Err(refused(Reason::Busy)); }
        if let Some(reason) = private.retirement { return Err(refused(reason)); }
        if !self.status.capability.read_only_session_available { return Err(refused(self.status.capability.reason)); }
        if now >= private.clock.end { self.retire(Reason::Expired); return Err(refused(Reason::Expired)); }
        let allowed = self.status.session.as_ref().is_some_and(|s| s.state == SessionState::Connected
            || s.state == SessionState::Failed && self.status.operation.as_ref().is_some_and(|op| op.phase == Phase::Settled && retryable(op.reason)));
        if !allowed { return Err(refused(Reason::InvalidInput)); }
        let mut operation = Operation { id: String::with_capacity(64), kind: OperationKind::Refresh, phase: Phase::Running, reason: Reason::None };
        let ticket = supervisor.start_github_readonly(&private.repository, private.account_pin.as_deref(), private.repository_pin.as_deref(),
            private.token.as_deref().ok_or_else(|| refused(Reason::Expired))?).map_err(admission_error)?;
        let preflight_before = self.preflight.snapshot(); self.preflight.revoke_consent(); self.preflight.finish(preflight_before);
        let release_before = self.release.snapshot(); self.release.revoke_consent(); self.release.finish(release_before);
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        let setup_before = self.setup.snapshot(); self.setup.revoke_consent(); self.setup.finish(setup_before);
        operation.id.push_str(ticket.operation_id());
        // There is no await or callback between the recheck and storing the
        // exact original ticket in this same document-owned state.
        if let Some(private) = &mut self.private { private.ticket = Some(ticket); }
        let before = self.status.clone();
        self.status.operation = Some(operation);
        if let Some(session) = &mut self.status.session { session.state = SessionState::Checking; }
        self.fact_retirement(Reason::Stale); self.capability(now, Reason::None); self.finish(before); Ok(self.snapshot())
    }
    pub(crate) fn disconnect(&mut self, id: &str, now: Instant, external: Reason) -> Result<Status, BridgeError> {
        if !self.private.as_ref().is_some_and(|s| s.id == id) { return Err(refused(Reason::InvalidInput)); }
        let before = self.status.clone();
        self.retire_inner(Reason::Cancelled, true); self.capability(now, external); self.finish(before);
        Ok(self.snapshot())
    }
}

// The action family shares THIS original session's token, monotonic endpoint,
// cooldown, registration and retirement. Its metadata module owns no credential.
impl ConnectionState {
    pub(crate) fn preflight_status(&mut self, qualified: bool, now: Instant, external: Reason) -> crate::github_preflight_protocol::Status {
        use crate::{github_preflight_protocol::Reason as R, github_preflight_session::connection_reason};
        let before = self.preflight.snapshot(); self.preflight.expire_consent(now);
        let reason = if self.unknown || self.exhausted || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { R::CleanupUnknown }
            else if external != Reason::None { connection_reason(external) }
            else if !crate::github_preflight_protocol::publisher_bound() { R::PublisherUnconfigured }
            else if !qualified { R::Unqualified }
            else if self.native_work_pending() { R::Busy }
            else if let Some(private) = &self.private {
                if let Some(reason) = private.retirement { connection_reason(reason) }
                else if now >= private.clock.end { R::Expired }
                else if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { R::RateLimited }
                else if private.token.is_none() || private.account_pin.is_none() || private.repository_pin.is_none()
                    || self.status.account.state != FactState::Observed || self.status.repository.state != FactState::Observed
                    || !self.status.session.as_ref().is_some_and(|s| s.state == SessionState::Connected) { R::NotConnected }
                else { R::None }
            } else { R::NotConnected };
        self.preflight.view.available = reason == R::None; self.preflight.view.reason = reason;
        // Preserve the original terminal operation's nonsecret session binding
        // after retirement. Otherwise a lost admission reply followed by an
        // exact settled event could never be correlated by its original UI.
        // A fresh Connect already clears the old operation and session view.
        if let Some(private) = &self.private { self.preflight.view.session_id = Some(private.id.clone()); }
        else if self.preflight.view.operation.is_none() { self.preflight.view.session_id = None; }
        self.preflight.finish(before); self.preflight.snapshot()
    }
    fn preflight_context(&mut self, session_id: &str, revision: u32, generation: u32,
        project_binding: &str, now: Instant) -> Result<(String, crate::github_preflight_protocol::Scope), BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        self.room().map_err(|_| s::refused(p::Reason::CleanupUnknown))?;
        if self.preflight.view.revision != revision { return Err(s::refused(p::Reason::TargetChanged)); }
        if self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        if !self.preflight.view.available { return Err(s::refused(self.preflight.view.reason)); }
        let private = self.private.as_ref().filter(|v| v.id == session_id && v.generation == generation)
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if now >= private.clock.end || private.token.is_none() || private.retirement.is_some() { return Err(s::refused(p::Reason::Expired)); }
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        let repository = self.status.repository.value.as_ref().filter(|v| v.full_name.eq_ignore_ascii_case(&private.repository))
            .ok_or_else(|| s::refused(p::Reason::NotConnected))?;
        let scope = p::Scope { project_binding: project_binding.into(), repository: repository.full_name.clone(),
            account_id: private.account_pin.clone().ok_or_else(|| s::refused(p::Reason::NotConnected))?,
            repository_id: private.repository_pin.clone().ok_or_else(|| s::refused(p::Reason::NotConnected))? };
        if !scope.valid() { return Err(s::refused(p::Reason::InvalidInput)); }
        Ok((private.project_id.clone(), scope))
    }
    fn preflight_start(&mut self, request: crate::github_preflight_protocol::Request, root: crate::asset_source::RegisteredRoot,
        mut gate: crate::asset_session::GitHubPreflightGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        if !supervisor.github_preflight_profile_available() || !p::publisher_bound() { return Err(s::refused(p::Reason::Unqualified)); }
        if !request.valid() || self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        let private = self.private.as_ref().ok_or_else(|| s::refused(p::Reason::NotConnected))?;
        let (session_id, project_id, generation) = (private.id.clone(), private.project_id.clone(), private.generation);
        // Register the original owner synchronously before exposing its ticket.
        // Native final GO waits for this same document lock; no token is copied.
        let agent=gate.agent().cloned();let stamp=gate.take_stamp();
        gate.agent_entering()?;
        let ticket = supervisor.start_github_preflight(request.clone(), gate).map_err(|error|
            s::refused(match error.code.as_str() { "busy" => p::Reason::Busy, "cleanup_unknown" => p::Reason::CleanupUnknown,
                "shutting_down" | "cancelled" => p::Reason::Cancelled, _ => p::Reason::RuntimeUnavailable }))?;
        let other = self.release.snapshot(); self.release.revoke_consent(); self.release.finish(other);
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        let setup_before = self.setup.snapshot(); self.setup.revoke_consent(); self.setup.finish(setup_before);
        self.preflight.start(s::Active { ticket, request, session_id, project_id, generation, root,agent,stamp });
        let before = self.status.clone(); self.capability(now, Reason::None); self.finish(before);
        Ok(self.preflight.snapshot())
    }
    pub(crate) fn preflight_prepare(&mut self, args: crate::github_preflight_protocol::PrepareArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, marker: String,
        gate: crate::asset_session::GitHubPreflightGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        if self.status.revision != args.expected_connection_revision { return Err(s::refused(p::Reason::TargetChanged)); }
        let (_, scope) = self.preflight_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let target = p::Target { project_binding: scope.project_binding, repository: scope.repository, account_id: scope.account_id,
            repository_id: scope.repository_id, branch: args.branch, tooling_repository: p::TOOLING_REPOSITORY.into(),
            tooling_sha: p::TOOLING_SHA.ok_or_else(|| s::refused(p::Reason::PublisherUnconfigured))?.into(), platform: args.platform, marker };
        if !target.publisher_bound() { return Err(s::refused(p::Reason::InvalidInput)); }
        self.preflight_start(p::Request { action: Some(p::Action { kind: p::Kind::Prepare, target, prepared: None, run_id: None }),
            pending_scope: None, home: None }, root, gate, supervisor, now)
    }
    pub(crate) fn preflight_dispatch(&mut self, args: crate::github_preflight_protocol::DispatchArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubPreflightGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        let (project_id, scope) = self.preflight_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let valid = self.preflight.consent.as_ref().is_some_and(|v| v.session_id == args.session_id && v.project_id == project_id
            && v.generation == generation && v.root == root && now < v.end && v.prepared.target.marker == args.consent_id
            && action_delegation::dispatch::producer_ready(&v.producer) && action_delegation::origin(&v.agent,gate.agent()) && scope.matches(&v.prepared.target) && v.prepared.publisher_bound() && args.confirm);
        if !valid { return Err(s::refused(p::Reason::ConsentExpired)); }
        let before = self.preflight.snapshot();
        let consent = self.preflight.consent.take().ok_or_else(|| s::refused(p::Reason::ConsentExpired))?;
        self.preflight.revoke_consent(); self.preflight.finish(before); // Consume even on later admission refusal.
        let action = p::Action { kind: p::Kind::Dispatch, target: consent.prepared.target.clone(), prepared: Some(consent.prepared), run_id: None };
        self.preflight_start(p::Request { action: Some(action), pending_scope: None, home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn preflight_observe(&mut self, kind: crate::github_preflight_protocol::Kind, args: crate::github_preflight_protocol::ObserveArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubPreflightGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        let (_, scope) = self.preflight_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let record = self.preflight.record(&args.marker).filter(|row| scope.matches(&row.prepared.target) && row.prepared.publisher_bound())
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?.clone();
        if !matches!(kind, p::Kind::Track | p::Kind::Reconcile) || (kind == p::Kind::Track) != record.run_id.is_some() {
            return Err(s::refused(p::Reason::InvalidInput));
        }
        let action = p::Action { kind, target: record.prepared.target.clone(), prepared: Some(record.prepared), run_id: record.run_id };
        self.preflight_start(p::Request { action: Some(action), pending_scope: None, home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn preflight_pending(&mut self, args: crate::github_preflight_protocol::ControlArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubPreflightGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        let (_, scope) = self.preflight_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        self.preflight_start(crate::github_preflight_protocol::Request { action: None, pending_scope: Some(scope), home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn preflight_cancel(&mut self, id: &str) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
        self.preflight.cancel(id)?; Ok(self.preflight.snapshot())
    }
    pub(crate) fn preflight_active_registration(&self) -> Option<(&str, u32, &crate::asset_source::RegisteredRoot)> {
        self.preflight.active.as_ref().map(|v| (v.project_id.as_str(), v.generation, &v.root))
    }
    // GO borrows the same moved witness; accepted return later moves it into Records.
    pub(crate) fn preflight_active_stamp(&self, id: &str, request: &crate::github_preflight_protocol::Request)
        -> Option<&crate::edit_owner::SavedEditStamp> {
        self.preflight.active.as_ref().filter(|v| v.ticket.operation_id() == id && &v.request == request)
            .and_then(|v| v.stamp.as_ref())
    }
    pub(crate) fn preflight_go(&self, id: &str, digest: &str, request: &crate::github_preflight_protocol::Request,
        now: Instant, claim: impl FnOnce() -> bool) -> Result<Vec<u8>, BridgeError> {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        let active = self.preflight.active.as_ref().filter(|v| v.ticket.operation_id() == id && &v.request == request)
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        let private = self.private.as_ref().filter(|v| v.id == active.session_id && v.project_id == active.project_id
            && v.generation == active.generation && v.ticket.is_none() && v.retirement.is_none() && v.token.is_some())
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if self.unknown || self.exhausted || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { return Err(s::refused(p::Reason::CleanupUnknown)); }
        if self.release.native_work_pending() || self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() { return Err(s::refused(p::Reason::Busy)); }
        if now >= private.clock.end { return Err(s::refused(p::Reason::Expired)); }
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        let (account, repository, coordinate) = request.action.as_ref().map(|a|
            (&a.target.account_id, &a.target.repository_id, &a.target.repository))
            .or_else(|| request.pending_scope.as_ref().map(|v| (&v.account_id, &v.repository_id, &v.repository)))
            .ok_or_else(BridgeError::protocol)?;
        if private.account_pin.as_ref() != Some(account) || private.repository_pin.as_ref() != Some(repository)
            || !coordinate.eq_ignore_ascii_case(&private.repository) { return Err(s::refused(p::Reason::TargetChanged)); }
        let bytes = p::encode_go(id, digest, if request.kind() == p::Kind::Pending { None } else { private.token.as_deref() }, request.kind())?;
        // The short claim runs under this same document lock, before returning
        // the sole writer buffer. It can win only once against revocation.
        if !claim() { return Err(s::refused(p::Reason::Cancelled)); } Ok(bytes)
    }
    fn reconcile_preflight(&mut self, now: Instant, external: Reason) {
        use crate::{github_preflight_protocol as p, github_preflight_session as s, supervisor::GitHubPreflightReceipt as R};
        let before = self.preflight.snapshot(); self.preflight.expire_consent(now);
        match self.preflight.receipt() {
            Some(R::RetainedUnknown) => self.unknown_inner(),
            Some(R::Settled { outcome, settled_at, was_unknown }) => {
                let retiring = self.private.as_ref().is_none_or(|v| v.retirement.is_some());
                if external == Reason::None || retiring || was_unknown || self.unknown {
                    self.accept_preflight(outcome, settled_at, was_unknown, now);
                }
            },
            Some(R::Pending) | None => {},
        }
        if self.unknown { self.preflight.unknown(); }
        else if external != Reason::None { self.preflight.view.available = false; self.preflight.view.reason = s::connection_reason(external); }
        if self.preflight.active.as_ref().is_some_and(|v| v.ticket.go_claimed()) {
            if let Some(op) = &mut self.preflight.view.operation {
                if op.kind == p::Kind::Dispatch && op.effect == p::Effect::NotSent { op.effect = p::Effect::PotentiallyApplied; }
            }
        }
        self.preflight.finish(before);
    }
    fn accept_preflight(&mut self, result: Result<crate::github_preflight_protocol::Reply, BridgeError>, settled_at: Instant,
        was_unknown: bool, now: Instant) {
        use crate::{github_preflight_protocol as p, github_preflight_session as s};
        let Some(mut active) = self.preflight.active.take() else { self.unknown_inner(); return; };
        let kind = active.request.kind(); let go_claimed = active.ticket.go_claimed();
        let mut reason = result.as_ref().map_or_else(s::outcome_reason, |reply| reply.result.as_ref().map_or(p::Reason::None, |v| v.reason));
        if let Ok(reply) = &result {
            if reply.result.as_ref().is_some_and(|v| !self.apply_control(&v.control, settled_at)) { reason = p::Reason::ResponseInvalid; }
        }
        if reason == p::Reason::Expired { reason = p::Reason::NetworkUnavailable; } // Helper deadline is not token expiry.
        if self.private.as_ref().is_some_and(|v| now >= v.clock.end && v.retirement.is_none()) { self.retire_inner(Reason::Expired, false); }
        let retirement = self.private.as_ref().and_then(|v| v.retirement);
        let unknown = was_unknown || self.unknown || reason == p::Reason::CleanupUnknown;
        let mut effect = if kind == p::Kind::Dispatch {
            if go_claimed { p::Effect::PotentiallyApplied } else { p::Effect::NotSent }
        } else { p::Effect::None };
        // An intent/known ID is only recovery DATA, never another dispatch
        // grant. Keep it even if a later channel/cleanup result was lost.
        if kind == p::Kind::Dispatch && go_claimed {
            if let Some(prepared) = active.request.action.as_ref().and_then(|a| a.prepared.clone()) {
                if self.preflight.retain_record(p::PendingRecord { prepared, run_id: None }).is_err() { reason = p::Reason::ResponseInvalid; }
            }
        }
        if unknown {
            self.unknown_inner();
            if let Some(op) = &mut self.preflight.view.operation { op.phase = p::Phase::CleanupUnknown; op.reason = p::Reason::CleanupUnknown; op.effect = effect; }
            self.complete_retirement();
            self.preflight_agent_return(&mut active,p::Reason::CleanupUnknown,effect,settled_at,now); return;
        }
        if let Some(retired) = retirement { reason = s::connection_reason(retired); }
        else if let Ok(reply) = result {
            if reason == p::Reason::None {
                let publication = (|| -> Result<(), BridgeError> {
                    if let Some(records) = reply.pending { self.preflight.view.pending = records; }
                    if let Some(outcome) = reply.result {
                        effect = outcome.effect;
                        if let Some(prepared) = outcome.prepared {
                            let private = self.private.as_ref().ok_or_else(BridgeError::protocol)?;
                            let end = settled_at.checked_add(Duration::from_secs(120)).ok_or_else(BridgeError::protocol)?.min(private.clock.end).min(active.agent.as_ref().map_or(private.clock.end,|e|e.scope().read.end()));
                            if now >= end { return Err(s::refused(p::Reason::ConsentExpired)); }
                            let wall = private.clock.wall.checked_add(end.duration_since(private.clock.admitted)).ok_or_else(BridgeError::protocol)?;
                            self.preflight.view.consent_expires_at = Some(display_utc(wall).ok_or_else(BridgeError::protocol)?);
                            self.preflight.view.prepared = Some(prepared.clone());
                            self.preflight.consent = Some(s::Consent { identity:std::sync::Arc::new(()),agent:None,producer:active.agent.as_ref().map(|e|action_delegation::dispatch::Producer::new(e,active.ticket.operation_id())),prepared, end, session_id: active.session_id.clone(),
                                project_id: active.project_id.clone(), generation: active.generation, root: active.root.clone() });
                        }
                        if let Some(run_id) = outcome.run_id {
                            let prepared = active.request.action.as_ref().and_then(|v| v.prepared.clone()).ok_or_else(BridgeError::protocol)?;
                            self.preflight.retain_record(p::PendingRecord { prepared, run_id: Some(run_id) })?;
                        }
                        self.preflight.view.run = outcome.run;
                    }
                    Ok(())
                })();
                if let Err(error) = publication { reason = s::outcome_reason(&error); self.preflight.revoke_consent(); self.preflight.view.run = None; }
            } else if let Some(outcome) = reply.result {
                // A positively settled helper can still prove it never entered
                // POST after branch/account refusal; a native failure cannot.
                if kind == p::Kind::Dispatch { effect = outcome.effect; }
            }
        }
        if reason != p::Reason::None && effect == p::Effect::Accepted { effect = p::Effect::PotentiallyApplied; }
        if let Some(op) = &mut self.preflight.view.operation { op.phase = p::Phase::Settled; op.reason = reason; op.effect = effect; }
        let retire = match reason {
            p::Reason::Unauthorized => Some(Reason::Unauthorized), p::Reason::TargetChanged => Some(Reason::TargetChanged),
            p::Reason::ResponseInvalid => Some(Reason::ResponseInvalid), p::Reason::Expired => Some(Reason::Expired),
            p::Reason::Cancelled => Some(Reason::Cancelled), _ => None,
        };
        if let Some(reason) = retire { self.retire_inner(reason, false); }
        if retirement.is_some() { self.complete_retirement(); }
        self.preflight_agent_return(&mut active,reason,effect,settled_at,now);
    }
}

// The action family shares THIS original session's token, monotonic endpoint,
// cooldown, registration and retirement. Its metadata module owns no credential.
impl ConnectionState {
    pub(crate) fn release_status(&mut self, qualified: bool, now: Instant, external: Reason) -> crate::github_release_protocol::Status {
        use crate::{github_release_protocol::Reason as R, github_release_session::connection_reason};
        let before = self.release.snapshot(); self.release.expire_consent(now);
        let reason = if self.unknown || self.exhausted || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { R::CleanupUnknown }
            else if external != Reason::None { connection_reason(external) }
            else if !crate::github_release_protocol::publisher_bound() { R::PublisherUnconfigured }
            else if !qualified { R::Unqualified }
            else if self.native_work_pending() { R::Busy }
            else if let Some(private) = &self.private {
                if let Some(reason) = private.retirement { connection_reason(reason) }
                else if now >= private.clock.end { R::Expired }
                else if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { R::RateLimited }
                else if private.token.is_none() || private.account_pin.is_none() || private.repository_pin.is_none()
                    || self.status.account.state != FactState::Observed || self.status.repository.state != FactState::Observed
                    || !self.status.session.as_ref().is_some_and(|s| s.state == SessionState::Connected) { R::NotConnected }
                else { R::None }
            } else { R::NotConnected };
        self.release.view.available = reason == R::None; self.release.view.reason = reason;
        // Preserve the original terminal operation's nonsecret session binding
        // after retirement. Otherwise a lost admission reply followed by an
        // exact settled event could never be correlated by its original UI.
        // A fresh Connect already clears the old operation and session view.
        if let Some(private) = &self.private { self.release.view.session_id = Some(private.id.clone()); }
        else if self.release.view.operation.is_none() { self.release.view.session_id = None; }
        self.release.finish(before); self.release.snapshot()
    }
    fn release_context(&mut self, session_id: &str, revision: u32, generation: u32,
        project_binding: &str, now: Instant) -> Result<(String, crate::github_release_protocol::Scope), BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        self.room().map_err(|_| s::refused(p::Reason::CleanupUnknown))?;
        if self.release.view.revision != revision { return Err(s::refused(p::Reason::TargetChanged)); }
        if self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        if !self.release.view.available { return Err(s::refused(self.release.view.reason)); }
        let private = self.private.as_ref().filter(|v| v.id == session_id && v.generation == generation)
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if now >= private.clock.end || private.token.is_none() || private.retirement.is_some() { return Err(s::refused(p::Reason::Expired)); }
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        let repository = self.status.repository.value.as_ref().filter(|v| v.full_name.eq_ignore_ascii_case(&private.repository))
            .ok_or_else(|| s::refused(p::Reason::NotConnected))?;
        let scope = p::Scope { project_binding: project_binding.into(), repository: repository.full_name.clone(),
            account_id: private.account_pin.clone().ok_or_else(|| s::refused(p::Reason::NotConnected))?,
            repository_id: private.repository_pin.clone().ok_or_else(|| s::refused(p::Reason::NotConnected))? };
        if !scope.valid() { return Err(s::refused(p::Reason::InvalidInput)); }
        Ok((private.project_id.clone(), scope))
    }
    fn release_start(&mut self, request: crate::github_release_protocol::Request, root: crate::asset_source::RegisteredRoot,
        mut gate: crate::asset_session::GitHubReleaseGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_release_protocol::Status, BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        if !supervisor.github_release_profile_available() || !p::publisher_bound() { return Err(s::refused(p::Reason::Unqualified)); }
        if !request.valid() || self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        // Refuse before installing an owner or consuming any send capability
        // if complete retained history plus a future bounded result cannot be
        // published. A successful POST must never create unpublishable DATA.
        if !self.release.view.fits_wire() || !p::complete_status_ceiling().is_some_and(|n| n <= p::RESPONSE_LIMIT) {
            return Err(s::refused(p::Reason::RuntimeUnavailable));
        }
        let private = self.private.as_ref().ok_or_else(|| s::refused(p::Reason::NotConnected))?;
        let (session_id, project_id, generation) = (private.id.clone(), private.project_id.clone(), private.generation);
        // Register the original owner synchronously before exposing its ticket.
        // Native final GO waits for this same document lock; no token is copied.
        let agent=gate.agent().cloned();let stamp=gate.take_stamp();
        gate.agent_entering()?;
        let ticket = supervisor.start_github_release(request.clone(), gate).map_err(|error|
            s::refused(match error.code.as_str() { "busy" => p::Reason::Busy, "cleanup_unknown" => p::Reason::CleanupUnknown,
                "shutting_down" | "cancelled" => p::Reason::Cancelled, _ => p::Reason::RuntimeUnavailable }))?;
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        let other = self.preflight.snapshot(); self.preflight.revoke_consent(); self.preflight.finish(other);
        let setup_before = self.setup.snapshot(); self.setup.revoke_consent(); self.setup.finish(setup_before);
        self.release.start(s::Active { ticket, request, session_id, project_id, generation, root,agent,stamp });
        let before = self.status.clone(); self.capability(now, Reason::None); self.finish(before);
        Ok(self.release.snapshot())
    }
    pub(crate) fn release_prepare(&mut self, args: crate::github_release_protocol::PrepareArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, marker: String,
        gate: crate::asset_session::GitHubReleaseGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_release_protocol::Status, BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        if self.status.revision != args.expected_connection_revision { return Err(s::refused(p::Reason::TargetChanged)); }
        let (_, scope) = self.release_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let target = p::Target { project_binding: scope.project_binding, repository: scope.repository, account_id: scope.account_id,
            repository_id: scope.repository_id, branch: args.branch, tooling_repository: p::TOOLING_REPOSITORY.into(),
            tooling_sha: p::TOOLING_SHA.ok_or_else(|| s::refused(p::Reason::PublisherUnconfigured))?.into(), platform: args.platform, marker, selection: args.selection };
        if !target.publisher_bound() { return Err(s::refused(p::Reason::InvalidInput)); }
        self.release_start(p::Request { action: Some(p::Action { kind: p::Kind::Prepare, target, prepared: None, run_id: None }),
            pending_scope: None, home: None }, root, gate, supervisor, now)
    }
    pub(crate) fn release_dispatch(&mut self, args: crate::github_release_protocol::DispatchArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubReleaseGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_release_protocol::Status, BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        let (project_id, scope) = self.release_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let valid = self.release.consent.as_ref().is_some_and(|v| v.session_id == args.session_id && v.project_id == project_id
            && v.generation == generation && v.root == root && now < v.end
            && action_delegation::dispatch::producer_ready(&v.producer) && action_delegation::origin(&v.agent,gate.agent()) && scope.matches(&v.prepared.target) && v.prepared.publisher_bound() && args.matches_review(&v.prepared));
        if !valid { return Err(s::refused(p::Reason::ConsentExpired)); }
        let before = self.release.snapshot();
        let consent = self.release.consent.take().ok_or_else(|| s::refused(p::Reason::ConsentExpired))?;
        self.release.revoke_consent(); self.release.finish(before); // Consume even on later admission refusal.
        let action = p::Action { kind: p::Kind::Dispatch, target: consent.prepared.target.clone(), prepared: Some(consent.prepared), run_id: None };
        self.release_start(p::Request { action: Some(action), pending_scope: None, home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn release_observe(&mut self, kind: crate::github_release_protocol::Kind, args: crate::github_release_protocol::ObserveArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubReleaseGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_release_protocol::Status, BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        let (_, scope) = self.release_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        let record = self.release.record(&args.marker).filter(|row| scope.matches(&row.prepared.target) && row.prepared.publisher_bound())
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?.clone();
        if !matches!(kind, p::Kind::Track | p::Kind::Reconcile) || (kind == p::Kind::Track) != record.run_id.is_some() {
            return Err(s::refused(p::Reason::InvalidInput));
        }
        let action = p::Action { kind, target: record.prepared.target.clone(), prepared: Some(record.prepared), run_id: record.run_id };
        self.release_start(p::Request { action: Some(action), pending_scope: None, home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn release_pending(&mut self, args: crate::github_release_protocol::ControlArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, project_binding: &str, home: String,
        gate: crate::asset_session::GitHubReleaseGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_release_protocol::Status, BridgeError> {
        let (_, scope) = self.release_context(&args.session_id, args.expected_revision, generation, project_binding, now)?;
        self.release_start(crate::github_release_protocol::Request { action: None, pending_scope: Some(scope), home: Some(home) }, root, gate, supervisor, now)
    }
    pub(crate) fn release_cancel(&mut self, id: &str) -> Result<crate::github_release_protocol::Status, BridgeError> {
        self.release.cancel(id)?; Ok(self.release.snapshot())
    }
    pub(crate) fn release_active_registration(&self) -> Option<(&str, u32, &crate::asset_source::RegisteredRoot)> {
        self.release.active.as_ref().map(|v| (v.project_id.as_str(), v.generation, &v.root))
    }
    // GO borrows the same moved witness; accepted return later moves it into Records.
    pub(crate) fn release_active_stamp(&self, id: &str, request: &crate::github_release_protocol::Request)
        -> Option<&crate::edit_owner::SavedEditStamp> {
        self.release.active.as_ref().filter(|v| v.ticket.operation_id() == id && &v.request == request)
            .and_then(|v| v.stamp.as_ref())
    }
    pub(crate) fn release_go(&self, id: &str, digest: &str, request: &crate::github_release_protocol::Request,
        now: Instant, claim: impl FnOnce() -> bool) -> Result<Vec<u8>, BridgeError> {
        use crate::{github_release_protocol as p, github_release_session as s};
        let active = self.release.active.as_ref().filter(|v| v.ticket.operation_id() == id && &v.request == request)
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        let private = self.private.as_ref().filter(|v| v.id == active.session_id && v.project_id == active.project_id
            && v.generation == active.generation && v.ticket.is_none() && v.retirement.is_none() && v.token.is_some())
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if self.unknown || self.exhausted || self.preflight.exhausted || self.release.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { return Err(s::refused(p::Reason::CleanupUnknown)); }
        if self.preflight.native_work_pending() || self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() { return Err(s::refused(p::Reason::Busy)); }
        if now >= private.clock.end { return Err(s::refused(p::Reason::Expired)); }
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        let (account, repository, coordinate) = request.action.as_ref().map(|a|
            (&a.target.account_id, &a.target.repository_id, &a.target.repository))
            .or_else(|| request.pending_scope.as_ref().map(|v| (&v.account_id, &v.repository_id, &v.repository)))
            .ok_or_else(BridgeError::protocol)?;
        if private.account_pin.as_ref() != Some(account) || private.repository_pin.as_ref() != Some(repository)
            || !coordinate.eq_ignore_ascii_case(&private.repository) { return Err(s::refused(p::Reason::TargetChanged)); }
        let bytes = p::encode_go(id, digest, if request.kind() == p::Kind::Pending { None } else { private.token.as_deref() }, request.kind())?;
        // The short claim runs under this same document lock, before returning
        // the sole writer buffer. It can win only once against revocation.
        if !claim() { return Err(s::refused(p::Reason::Cancelled)); } Ok(bytes)
    }
    fn reconcile_release(&mut self, now: Instant, external: Reason) {
        use crate::{github_release_protocol as p, github_release_session as s, supervisor::GitHubReleaseReceipt as R};
        let before = self.release.snapshot(); self.release.expire_consent(now);
        match self.release.receipt() {
            Some(R::RetainedUnknown) => self.unknown_inner(),
            Some(R::Settled { outcome, settled_at, was_unknown }) => {
                let retiring = self.private.as_ref().is_none_or(|v| v.retirement.is_some());
                if external == Reason::None || retiring || was_unknown || self.unknown {
                    self.accept_release(outcome, settled_at, was_unknown, now);
                }
            },
            Some(R::Pending) | None => {},
        }
        if self.unknown { self.release.unknown(); }
        else if external != Reason::None { self.release.view.available = false; self.release.view.reason = s::connection_reason(external); }
        if self.release.active.as_ref().is_some_and(|v| v.ticket.go_claimed()) {
            if let Some(op) = &mut self.release.view.operation {
                if op.kind == p::Kind::Dispatch && op.effect == p::Effect::NotSent { op.effect = p::Effect::PotentiallyApplied; }
            }
        }
        self.release.finish(before);
    }
    fn accept_release(&mut self, result: Result<crate::github_release_protocol::Reply, BridgeError>, settled_at: Instant,
        was_unknown: bool, now: Instant) {
        use crate::{github_release_protocol as p, github_release_session as s};
        let Some(mut active) = self.release.active.take() else { self.unknown_inner(); return; };
        let kind = active.request.kind(); let go_claimed = active.ticket.go_claimed();
        let mut reason = result.as_ref().map_or_else(s::outcome_reason, |reply| reply.result.as_ref().map_or(p::Reason::None, |v| v.reason));
        if let Ok(reply) = &result {
            if reply.result.as_ref().is_some_and(|v| !self.apply_control(&v.control, settled_at)) { reason = p::Reason::ResponseInvalid; }
        }
        if reason == p::Reason::Expired { reason = p::Reason::NetworkUnavailable; } // Helper deadline is not token expiry.
        if self.private.as_ref().is_some_and(|v| now >= v.clock.end && v.retirement.is_none()) { self.retire_inner(Reason::Expired, false); }
        let retirement = self.private.as_ref().and_then(|v| v.retirement);
        let unknown = was_unknown || self.unknown || reason == p::Reason::CleanupUnknown;
        let mut effect = if kind == p::Kind::Dispatch {
            if go_claimed { p::Effect::PotentiallyApplied } else { p::Effect::NotSent }
        } else { p::Effect::None };
        // An intent/known ID is only recovery DATA, never another dispatch
        // grant. Keep it even if a later channel/cleanup result was lost.
        if kind == p::Kind::Dispatch && go_claimed {
            if let Some(prepared) = active.request.action.as_ref().and_then(|a| a.prepared.clone()) {
                if self.release.retain_record(p::PendingRecord { prepared, run_id: None }).is_err() { reason = p::Reason::ResponseInvalid; }
            }
        }
        if unknown {
            self.unknown_inner();
            if let Some(op) = &mut self.release.view.operation { op.phase = p::Phase::CleanupUnknown; op.reason = p::Reason::CleanupUnknown; op.effect = effect; }
            self.complete_retirement();
            self.release_agent_return(&mut active,p::Reason::CleanupUnknown,effect,settled_at,now); return;
        }
        if let Some(retired) = retirement { reason = s::connection_reason(retired); }
        else if let Ok(reply) = result {
            if reason == p::Reason::None {
                let publication = (|| -> Result<(), BridgeError> {
                    if let Some(records) = reply.pending { self.release.view.pending = records; }
                    if let Some(outcome) = reply.result {
                        effect = outcome.effect;
                        if let Some(prepared) = outcome.prepared {
                            let private = self.private.as_ref().ok_or_else(BridgeError::protocol)?;
                            let end = settled_at.checked_add(Duration::from_secs(120)).ok_or_else(BridgeError::protocol)?.min(private.clock.end).min(active.agent.as_ref().map_or(private.clock.end,|e|e.scope().read.end()));
                            if now >= end { return Err(s::refused(p::Reason::ConsentExpired)); }
                            let wall = private.clock.wall.checked_add(end.duration_since(private.clock.admitted)).ok_or_else(BridgeError::protocol)?;
                            self.release.view.consent_expires_at = Some(display_utc(wall).ok_or_else(BridgeError::protocol)?);
                            self.release.view.prepared = Some(prepared.clone());
                            self.release.consent = Some(s::Consent { identity:std::sync::Arc::new(()),agent:None,producer:active.agent.as_ref().map(|e|action_delegation::dispatch::Producer::new(e,active.ticket.operation_id())),prepared, end, session_id: active.session_id.clone(),
                                project_id: active.project_id.clone(), generation: active.generation, root: active.root.clone() });
                        }
                        if let Some(run_id) = outcome.run_id {
                            let prepared = active.request.action.as_ref().and_then(|v| v.prepared.clone()).ok_or_else(BridgeError::protocol)?;
                            self.release.retain_record(p::PendingRecord { prepared, run_id: Some(run_id) })?;
                        }
                        self.release.view.run = outcome.run;
                    }
                    Ok(())
                })();
                if let Err(error) = publication { reason = s::outcome_reason(&error); self.release.revoke_consent(); self.release.view.run = None; }
            } else if let Some(outcome) = reply.result {
                // A positively settled helper can still prove it never entered
                // POST after branch/account refusal; a native failure cannot.
                if kind == p::Kind::Dispatch { effect = outcome.effect; }
            }
        }
        if reason != p::Reason::None && effect == p::Effect::Accepted { effect = p::Effect::PotentiallyApplied; }
        if let Some(op) = &mut self.release.view.operation { op.phase = p::Phase::Settled; op.reason = reason; op.effect = effect; }
        let retire = match reason {
            p::Reason::Unauthorized => Some(Reason::Unauthorized), p::Reason::TargetChanged => Some(Reason::TargetChanged),
            p::Reason::ResponseInvalid => Some(Reason::ResponseInvalid), p::Reason::Expired => Some(Reason::Expired),
            p::Reason::Cancelled => Some(Reason::Cancelled), _ => None,
        };
        if let Some(reason) = retire { self.retire_inner(reason, false); }
        if retirement.is_some() { self.complete_retirement(); }
        self.release_agent_return(&mut active,reason,effect,settled_at,now);
    }
}

// Repository settings share this private session and its ORIGINAL lifetime.
// The document supplies actual registry/edit witnesses, never renderer DATA.
impl ConnectionState {
    pub(crate) fn setup_status(&mut self, qualified: bool, now: Instant, external: Reason) -> crate::github_setup_protocol::Status {
        use crate::{github_setup_protocol::Reason as R, github_setup_session::connection_reason};
        let before = self.setup.snapshot(); self.setup.expire_consent(now); self.setup.observe_go();
        let reason = if self.unknown || self.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { R::CleanupUnknown }
            else if external != Reason::None { connection_reason(external) }
            else if !qualified { R::Unqualified }
            else if self.native_work_pending() { R::Busy }
            else if let Some(private) = &self.private {
                if let Some(reason) = private.retirement { connection_reason(reason) }
                else if now >= private.clock.end { R::Expired }
                else if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { R::RateLimited }
                else if private.token.is_none() || private.account_pin.is_none() || private.repository_pin.is_none()
                    || self.status.account.state != FactState::Observed || self.status.repository.state != FactState::Observed
                    || !self.status.session.as_ref().is_some_and(|s| s.state == SessionState::Connected) { R::NotConnected }
                else { R::None }
            } else { R::NotConnected };
        self.setup.view.available = reason == R::None; self.setup.view.reason = reason;
        if self.setup.view.operation.is_none() { self.setup.view.session_id = self.private.as_ref().map(|v| v.id.clone()); }
        self.setup.finish(before); self.setup.snapshot()
    }
    pub(crate) fn setup_context_changed(&mut self) {
        let before = self.setup.snapshot(); self.setup.stop(); self.setup.finish(before);
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
    }
    pub(crate) fn setup_ensure_idle(&self) -> Result<(), BridgeError> {
        if self.unknown || self.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::CleanupUnknown)); }
        if self.setup.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Busy)); }
        Ok(())
    }
    pub(crate) fn setup_secret_work_pending(&self)->bool{
        // Only the retained original Ticket, including stopping/unknown, owns
        // the working debit. Idle consent is not an active-work prohibition.
        self.setup.active.as_ref().is_some_and(|v|v.ticket.has_setup_material())
    }
    pub(crate) fn setup_secret_material(&self)->Option<&std::sync::Arc<crate::asset_session::GitHubSecretMaterial>>{
        self.setup.active.as_ref().and_then(|v|v.ticket.secret_material())
            .or_else(||self.setup.consent.as_ref().and_then(|v|v.material.as_ref().and_then(crate::github_setup_session::ConsentMaterial::secret).map(|v|&v.material)))
    }
    pub(crate) fn setup_variable_material(&self)->Option<&std::sync::Arc<crate::asset_session::GitHubVariableMaterial>>{
        self.setup.active.as_ref().and_then(|v|v.ticket.variable_material())
            .or_else(||self.setup.consent.as_ref().and_then(|v|v.material.as_ref().and_then(crate::github_setup_session::ConsentMaterial::variable)))
    }
    pub(crate) fn setup_has_material(&self)->bool{
        self.setup.active.as_ref().is_some_and(|v|v.ticket.has_setup_material())
            ||self.setup.consent.as_ref().is_some_and(|v|v.material.is_some())
    }
    pub(crate) fn setup_registered_project(&self) -> Option<&str> {
        self.setup.active.as_ref().map(|v| v.project_id.as_str())
            .or_else(|| self.setup.consent.as_ref().map(|v| v.project_id.as_str()))
    }
    fn setup_binding_matches(&self, generation: u32, root: &crate::asset_source::RegisteredRoot,
        edit: &crate::edit_owner::SavedEditGuard<'_>) -> bool {
        if let Some(v) = &self.setup.active { v.generation == generation && &v.root == root && edit.matches(&v.edit_stamp) }
        else if let Some(v) = &self.setup.consent { v.generation == generation && &v.root == root && edit.matches(&v.edit_stamp) }
        else { true }
    }
    fn setup_context(&mut self, id: &str, revision: u32, generation: u32, binding: &str,
        selection: crate::github_setup_protocol::Selection, now: Instant) -> Result<(String, crate::github_setup_protocol::Target), BridgeError> {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        self.room().map_err(|_| s::refused(p::Reason::CleanupUnknown))?;
        if self.setup.view.revision != revision { return Err(s::refused(p::Reason::TargetChanged)); }
        if self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        if !self.setup.view.available { return Err(s::refused(self.setup.view.reason)); }
        let private = self.private.as_ref().filter(|v| v.id == id && v.generation == generation
            && v.retirement.is_none() && v.token.is_some() && now < v.clock.end)
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        let account = self.status.account.value.as_ref().filter(|v| self.status.account.state == FactState::Observed
            && private.account_pin.as_ref() == Some(&v.id)).ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        let repository = self.status.repository.value.as_ref().filter(|v| self.status.repository.state == FactState::Observed
            && private.repository_pin.as_ref() == Some(&v.id) && v.full_name.eq_ignore_ascii_case(&private.repository))
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        let target = p::Target { project_binding: binding.into(), repository: repository.full_name.clone(),
            account_id: account.id.clone(), repository_id: repository.id.clone(), selection };
        if !target.valid() { return Err(s::refused(p::Reason::InvalidInput)); }
        Ok((private.project_id.clone(), target))
    }
    fn setup_start(&mut self, request: crate::github_setup_protocol::Request, root: crate::asset_source::RegisteredRoot,
        edit_stamp: crate::edit_owner::SavedEditStamp, consent_id: String, consent_end: Option<Instant>,
        material: Option<crate::supervisor::SetupNativeAdmission>,
        gate: crate::asset_session::GitHubSetupGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_setup_protocol::Status, BridgeError> {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        if !supervisor.github_setup_profile_available() { return Err(s::refused(p::Reason::Unqualified)); }
        if !request.valid() || !p::hex(&consent_id, 32) || (request.kind == p::Kind::Apply) != consent_end.is_some()
            || !self.setup.view.fits_wire() { return Err(s::refused(p::Reason::InvalidInput)); }
        self.room().map_err(|_| s::refused(p::Reason::CleanupUnknown))?;
        if self.native_work_pending() { return Err(s::refused(p::Reason::Busy)); }
        // Enough monotone status room for admission, GO, STOP, terminal receipt.
        if self.setup.view.revision >= p::LAST_REVISION - 8 { self.exhaust(); return Err(s::refused(p::Reason::CleanupUnknown)); }
        let private = self.private.as_ref().filter(|v| v.retirement.is_none() && v.token.is_some() && now < v.clock.end)
            .ok_or_else(|| s::refused(p::Reason::Expired))?;
        let (session_id, project_id, generation) = (private.id.clone(), private.project_id.clone(), private.generation);
        // Complete future wire shape and environment-only typed retention are
        // checked before this original. Existing repository settings keep their
        // old limits. Reserve the source capacities before making either clone,
        // then measure both actual clones before handing one to Supervisor.
        if !p::future_status_fits(&request, &session_id) { return Err(s::refused(p::Reason::InvalidInput)); }
        match &material {
            Some(v)=>v.encode_initial("github-setup-18446744073709551615",&request),
            None=>p::encode_initial("github-setup-18446744073709551615",&request),
        }.map_err(|_|s::refused(p::Reason::InvalidInput))?;
        let environment = matches!(&request.target.selection, p::Selection::Environment(_) | p::Selection::Secret(_) | p::Selection::Variable(_));
        let context_bytes = session_id.capacity().checked_add(project_id.capacity())
            .and_then(|v| v.checked_add(root.path.capacity())).and_then(|v| v.checked_add(consent_id.capacity()))
            .and_then(|v| v.checked_add(512)); // fixed operation/session display clone headroom
        let current_bytes = self.setup.retained_heap_bytes_if_quiescent();
        if environment && !p::environment_retention_fits(&[current_bytes, self.setup.view.retained_heap_bytes(),
            request.retained_heap_bytes(), request.retained_heap_bytes(), context_bytes]) {
            return Err(s::refused(p::Reason::ResponseLimit));
        }
        let setup_before = self.setup.snapshot();
        let worker_request = request.clone();
        if environment && !p::environment_retention_fits(&[current_bytes, setup_before.retained_heap_bytes(),
            request.retained_heap_bytes(), worker_request.retained_heap_bytes(), context_bytes]) {
            return Err(s::refused(p::Reason::ResponseLimit));
        }
        let agent = gate.agent().cloned();
        gate.agent_entering()?;
        let ticket = match material {Some(v)=>supervisor.start_github_setup_material(worker_request,gate,v),
            None=>supervisor.start_github_setup(worker_request,gate)}.map_err(|error|
            s::refused(match error.code.as_str() { "busy" => p::Reason::Busy, "cleanup_unknown" => p::Reason::CleanupUnknown,
                "shutting_down" | "cancelled" => p::Reason::Cancelled, _ => p::Reason::RuntimeUnavailable }))?;
        self.publication.context_changed();
        self.repository_create.context_changed();
        self.activity.context_changed();
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        let other = self.preflight.snapshot(); self.preflight.revoke_consent(); self.preflight.finish(other);
        let other = self.release.snapshot(); self.release.revoke_consent(); self.release.finish(other);
        self.setup.start(s::Active { ticket, request, session_id, project_id, generation, root, edit_stamp, consent_id, consent_end, agent }, setup_before);
        let before = self.status.clone(); self.capability(now, Reason::None); self.finish(before);
        Ok(self.setup.snapshot())
    }
    pub(crate) fn setup_prepare(&mut self, args: crate::github_setup_protocol::PrepareArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, binding: &str,
        edit_stamp: crate::edit_owner::SavedEditStamp, consent_id: String,
        gate: crate::asset_session::GitHubSetupGoGate, supervisor: &Supervisor, now: Instant) -> Result<crate::github_setup_protocol::Status, BridgeError> {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        if args.expected_connection_revision != self.status.revision { return Err(s::refused(p::Reason::TargetChanged)); }
        let (_, target) = self.setup_context(&args.session_id, args.expected_revision, generation, binding, args.selection, now)?;
        self.setup_start(p::Request { kind: p::Kind::Prepare, target, prepared: None }, root, edit_stamp, consent_id, None, None, gate, supervisor, now)
    }
    pub(crate) fn setup_secret_prepare(&mut self,args:crate::github_setup_protocol::PrepareArgs,
        generation:u32,root:crate::asset_source::RegisteredRoot,binding:&str,edit_stamp:crate::edit_owner::SavedEditStamp,
        consent_id:String,secret:crate::supervisor::SecretNativeAdmission,gate:crate::asset_session::GitHubSetupGoGate,
        supervisor:&Supervisor,now:Instant)->Result<crate::github_setup_protocol::Status,BridgeError>{
        use crate::{github_setup_protocol as p,github_setup_session as s};
        if args.expected_connection_revision!=self.status.revision{return Err(s::refused(p::Reason::TargetChanged))}
        let(_,target)=self.setup_context(&args.session_id,args.expected_revision,generation,binding,args.selection,now)?;
        if !matches!(&target.selection,p::Selection::Secret(v) if v==secret.material().selection()){
            return Err(s::refused(p::Reason::MaterialChanged));
        }
        self.setup_start(p::Request{kind:p::Kind::Prepare,target,prepared:None},root,edit_stamp,consent_id,None,Some(crate::supervisor::SetupNativeAdmission::Secret(secret)),gate,supervisor,now)
    }
    pub(crate) fn setup_variable_prepare(&mut self,args:crate::github_setup_protocol::PrepareArgs,
        generation:u32,root:crate::asset_source::RegisteredRoot,binding:&str,edit_stamp:crate::edit_owner::SavedEditStamp,
        consent_id:String,material:crate::supervisor::VariableNativeAdmission,gate:crate::asset_session::GitHubSetupGoGate,
        supervisor:&Supervisor,now:Instant)->Result<crate::github_setup_protocol::Status,BridgeError>{
        use crate::{github_setup_protocol as p,github_setup_session as s};
        if args.expected_connection_revision!=self.status.revision{return Err(s::refused(p::Reason::TargetChanged))}
        let(_,target)=self.setup_context(&args.session_id,args.expected_revision,generation,binding,args.selection,now)?;
        if !matches!(&target.selection,p::Selection::Variable(v) if v==material.material().selection()){
            return Err(s::refused(p::Reason::MaterialChanged));
        }
        self.setup_start(p::Request{kind:p::Kind::Prepare,target,prepared:None},root,edit_stamp,consent_id,None,
            Some(crate::supervisor::SetupNativeAdmission::Variable(material)),gate,supervisor,now)
    }
    pub(crate) fn setup_take_apply(&mut self, args: crate::github_setup_protocol::ApplyArgs,
        generation: u32, root: &crate::asset_source::RegisteredRoot, binding: &str,
        edit: &crate::edit_owner::SavedEditGuard<'_>, now: Instant)
        -> Result<(crate::github_setup_protocol::Target,crate::github_setup_session::Consent), BridgeError> {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        let selection = self.setup.consent.as_ref().map(|v| v.prepared.target().selection.clone())
            .ok_or_else(|| s::refused(p::Reason::ConsentExpired))?;
        let (project_id, target) = self.setup_context(&args.session_id, args.expected_revision, generation, binding, selection, now)?;
        if !args.confirm || !self.setup.consent.as_ref().is_some_and(|v| v.id == args.consent_id
            && v.session_id == args.session_id && v.project_id == project_id && v.generation == generation && v.root == *root
            && v.prepared.target() == &target && v.prepared.valid() && now < v.end && edit.matches(&v.edit_stamp)) {
            return Err(s::refused(p::Reason::ConsentExpired));
        }
        let before = self.setup.snapshot();
        let consent = self.setup.consent.take().ok_or_else(|| s::refused(p::Reason::ConsentExpired))?;
        self.setup.revoke_consent(); self.setup.finish(before); // One use, even if later admission refuses.
        Ok((target,consent))
    }
    pub(crate) fn setup_apply(&mut self, args: crate::github_setup_protocol::ApplyArgs,
        generation: u32, root: crate::asset_source::RegisteredRoot, binding: &str,
        edit: &crate::edit_owner::SavedEditGuard<'_>, gate: crate::asset_session::GitHubSetupGoGate,
        supervisor: &Supervisor, now: Instant) -> Result<crate::github_setup_protocol::Status, BridgeError> {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        let(target,consent)=self.setup_take_apply(args,generation,&root,binding,edit,now)?;
        if matches!(&target.selection,p::Selection::Secret(_) | p::Selection::Variable(_)){return Err(s::refused(p::Reason::RuntimeUnavailable))}
        self.setup_start(p::Request { kind: p::Kind::Apply, target, prepared: Some(consent.prepared) }, root,
            consent.edit_stamp, consent.id, Some(consent.end), None, gate, supervisor, now)
    }
    pub(crate) fn setup_secret_apply(&mut self,target:crate::github_setup_protocol::Target,
        consent:crate::github_setup_session::Consent,root:crate::asset_source::RegisteredRoot,
        secret:crate::supervisor::SecretNativeAdmission,gate:crate::asset_session::GitHubSetupGoGate,
        supervisor:&Supervisor,now:Instant)->Result<crate::github_setup_protocol::Status,BridgeError>{
        use crate::{github_setup_protocol as p,github_setup_session as s};
        if !matches!(&target.selection,p::Selection::Secret(v) if v==secret.material().selection())||consent.material.is_some(){
            return Err(s::refused(p::Reason::MaterialChanged))
        }
        self.setup_start(p::Request{kind:p::Kind::Apply,target,prepared:Some(consent.prepared)},root,
            consent.edit_stamp,consent.id,Some(consent.end),Some(crate::supervisor::SetupNativeAdmission::Secret(secret)),gate,supervisor,now)
    }
    pub(crate) fn setup_variable_apply(&mut self,target:crate::github_setup_protocol::Target,
        consent:crate::github_setup_session::Consent,root:crate::asset_source::RegisteredRoot,
        material:crate::supervisor::VariableNativeAdmission,gate:crate::asset_session::GitHubSetupGoGate,
        supervisor:&Supervisor,now:Instant)->Result<crate::github_setup_protocol::Status,BridgeError>{
        use crate::{github_setup_protocol as p,github_setup_session as s};
        if !matches!(&target.selection,p::Selection::Variable(v) if v==material.material().selection())||consent.material.is_some()
            ||!matches!(&consent.prepared,p::Prepared::Variable(v) if material.material().prepared_matches(v)){
            return Err(s::refused(p::Reason::MaterialChanged))
        }
        self.setup_start(p::Request{kind:p::Kind::Apply,target,prepared:Some(consent.prepared)},root,
            consent.edit_stamp,consent.id,Some(consent.end),Some(crate::supervisor::SetupNativeAdmission::Variable(material)),gate,supervisor,now)
    }
    pub(crate) fn setup_cancel(&mut self, id: &str) -> Result<crate::github_setup_protocol::Status, BridgeError> {
        self.setup.cancel(id)?; Ok(self.setup.snapshot())
    }
    pub(crate) fn setup_discard(&mut self, args: &crate::github_setup_protocol::DiscardArgs) -> Result<crate::github_setup_protocol::Status, BridgeError> {
        self.setup.discard(args)?; Ok(self.setup.snapshot())
    }
    fn setup_original_current(&self,id:&str,request:&crate::github_setup_protocol::Request,
        generation:u32,root:&crate::asset_source::RegisteredRoot,edit:&crate::edit_owner::SavedEditGuard<'_>,now:Instant)
        ->Result<(),BridgeError>{
        use crate::{github_setup_protocol as p, github_setup_session as s};
        let active = self.setup.active.as_ref().filter(|v| v.ticket.operation_id() == id && &v.request == request
            && v.generation == generation && &v.root == root && edit.matches(&v.edit_stamp))
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if self.unknown || self.exhausted || self.setup.exhausted || self.history.exhausted || (self.publication.exhausted || self.repository_create.exhausted || self.activity.exhausted || (self.pull_request.exhausted || (self.actions_retry.exhausted || self.play_cleanup.exhausted))) { return Err(s::refused(p::Reason::CleanupUnknown)); }
        if self.preflight.native_work_pending() || self.release.native_work_pending() || self.history.native_work_pending() || (self.publication.native_work_pending() || self.repository_create.native_work_pending() || self.activity.native_work_pending() || (self.pull_request.native_work_pending() || (self.actions_retry.native_work_pending() || self.play_cleanup.native_work_pending()))) || self.enrollment.is_some() || self.fetch.is_some() || self.push.is_some() || self.version_reserve_pending() { return Err(s::refused(p::Reason::Busy)); }
        if active.consent_end.is_some_and(|end| now >= end) { return Err(s::refused(p::Reason::ConsentExpired)); }
        let private = self.private.as_ref().filter(|v| v.id == active.session_id && v.project_id == active.project_id
            && v.generation == active.generation && v.ticket.is_none() && v.retirement.is_none() && v.token.is_some())
            .ok_or_else(|| s::refused(p::Reason::TargetChanged))?;
        if now >= private.clock.end { return Err(s::refused(p::Reason::Expired)); }
        if self.cooldown_blocked || self.cooldown.is_some_and(|end| now < end) { return Err(s::refused(p::Reason::RateLimited)); }
        if private.account_pin.as_ref() != Some(&request.target.account_id) || private.repository_pin.as_ref() != Some(&request.target.repository_id)
            || !request.target.repository.eq_ignore_ascii_case(&private.repository) { return Err(s::refused(p::Reason::TargetChanged)); }
        Ok(())
    }
    pub(crate) fn setup_go(&self,id:&str,digest:&str,request:&crate::github_setup_protocol::Request,
        generation:u32,root:&crate::asset_source::RegisteredRoot,edit:&crate::edit_owner::SavedEditGuard<'_>,
        now:Instant,claim:impl FnOnce()->bool)->Result<Vec<u8>,BridgeError>{
        use crate::{github_setup_protocol as p,github_setup_session as s};
        self.setup_original_current(id,request,generation,root,edit,now)?;
        let private=self.private.as_ref().ok_or_else(||s::refused(p::Reason::Expired))?;
        let token=private.token.as_deref().ok_or_else(||s::refused(p::Reason::Expired))?;
        let bytes=if request.kind==p::Kind::Apply&&matches!(&request.target.selection,p::Selection::Secret(_)){
            self.setup.active.as_ref().ok_or_else(||s::refused(p::Reason::TargetChanged))?.ticket.encode_secret_apply_go(id,digest,token)?
        }else if matches!(&request.target.selection,p::Selection::Variable(_)){
            self.setup.active.as_ref().ok_or_else(||s::refused(p::Reason::TargetChanged))?.ticket.encode_variable_go(id,digest,token)?
        }else{p::encode_go(id,digest,token)?};
        if !claim(){return Err(s::refused(p::Reason::Cancelled))}Ok(bytes)
    }
    pub(crate) fn setup_secret_current(&self,id:&str,request:&crate::github_setup_protocol::Request,
        material:&std::sync::Arc<crate::asset_session::GitHubSecretMaterial>,generation:u32,
        root:&crate::asset_source::RegisteredRoot,edit:&crate::edit_owner::SavedEditGuard<'_>,now:Instant)->Result<(),BridgeError>{
        self.setup_original_current(id,request,generation,root,edit,now)?;
        if request.kind!=crate::github_setup_protocol::Kind::Prepare
            ||!self.setup.active.as_ref().and_then(|v|v.ticket.secret_material()).is_some_and(|v|std::sync::Arc::ptr_eq(v,material)){
            return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::MaterialChanged));
        }Ok(())
    }
    pub(crate) fn reconcile_setup(&mut self, now: Instant, external: Reason,
        proof: Option<(u32, &crate::asset_source::RegisteredRoot, &crate::edit_owner::SavedEditGuard<'_>)>) {
        use crate::{github_setup_protocol as p, supervisor::GitHubSetupReceipt as R};
        let connection_before = self.status.clone();
        let before = self.setup.snapshot(); self.setup.expire_consent(now); self.setup.observe_go();
        let current = proof.is_some_and(|(generation, root, edit)| self.setup_binding_matches(generation, root, edit));
        if !current && self.setup_registered_project().is_some() { self.setup.stop(); }
        match self.setup.receipt() {
            Some(R::RetainedUnknown) => self.unknown_inner(),
            Some(R::Settled { outcome, settled_at, was_unknown }) => {
                self.accept_setup(outcome, settled_at, was_unknown, now, current && external == Reason::None);
            },
            Some(R::Pending) | None => {},
        }
        if self.unknown { self.setup.unknown(); }
        else if !current && self.setup_registered_project().is_some() { self.setup.view.reason = p::Reason::TargetChanged; self.setup.view.available = false; }
        self.setup.finish(before); self.capability(now, external); self.finish(connection_before);
    }
    fn accept_setup(&mut self, result: Result<crate::github_setup_protocol::Reply, BridgeError>, settled_at: Instant,
        was_unknown: bool, now: Instant, current: bool) {
        use crate::{github_setup_protocol as p, github_setup_session as s};
        let Some(active) = self.setup.active.take() else { self.unknown_inner(); return; };
        let agent = active.agent.clone();
        let agent_id = agent.as_ref().map(|_| active.ticket.operation_id().to_owned());
        let agent_selection = agent.as_ref().map(|_| active.request.target.selection.clone());
        let claimed = active.ticket.go_claimed(); let kind = active.request.kind;
        let mut effect = if kind == p::Kind::Apply && claimed { p::Effect::Unknown } else { p::Effect::NotStarted };
        let mut reason = result.as_ref().map_or_else(s::outcome_reason, |v| v.result.reason);
        let environment = matches!(&active.request.target.selection, p::Selection::Environment(_) | p::Selection::Secret(_) | p::Selection::Variable(_));
        let original_bytes = if environment { active.ticket.retained_setup_heap_bytes() } else { Some(0) };
        let context_bytes = active.session_id.capacity().checked_add(active.project_id.capacity())
            .and_then(|v| v.checked_add(active.root.path.capacity())).and_then(|v| v.checked_add(active.consent_id.capacity()))
            .and_then(|v| v.checked_add(512));
        if environment && result.as_ref().is_ok_and(|reply| !p::environment_retention_fits(&[
            self.setup.view.retained_heap_bytes(), active.request.retained_heap_bytes(), original_bytes,
            reply.retained_heap_bytes(), context_bytes])) {
            reason = p::Reason::ResponseLimit;
        }
        if let Ok(reply) = &result { if !self.apply_control(&reply.result.control, settled_at) { reason = p::Reason::ResponseInvalid; } }
        if reason == p::Reason::Expired { reason = p::Reason::NetworkUnavailable; }
        if self.private.as_ref().is_some_and(|v| now >= v.clock.end && v.retirement.is_none()) { self.retire_inner(Reason::Expired, false); }
        let retirement = self.private.as_ref().and_then(|v| v.retirement);
        if was_unknown || self.unknown || reason == p::Reason::CleanupUnknown {
            self.unknown_inner();
            if let Some(op) = &mut self.setup.view.operation { op.phase = p::Phase::CleanupUnknown; op.effect = effect; }
            self.complete_retirement();
            if let Some(e) = &agent { e.unknown(crate::service_github_action_protocol::Reason::CleanupUnknown); }
            return;
        }
        if let Some(retired) = retirement { reason = s::connection_reason(retired); }
        else if !current { reason = p::Reason::TargetChanged; }
        else if self.setup.view.operation.as_ref().is_some_and(|v| v.phase == p::Phase::Stopping || v.reason == p::Reason::Cancelled) {
            reason = p::Reason::Cancelled;
        } else if let Ok(reply) = result {
            let outcome = reply.result;
            if reason == outcome.reason {
                effect = outcome.effect; self.setup.view.observed = outcome.observed;
                if let Some(op) = &mut self.setup.view.operation { op.write_claimed = Some(outcome.write_claimed); op.write_acknowledged = Some(outcome.write_acknowledged); }
                if let Some(prepared) = outcome.prepared {
                    // Include both real consent copies, the current observation,
                    // and the still-retained original before publishing consent.
                    let retained = self.setup.view.retained_heap_bytes();
                    let copies_fit = |public: Option<usize>| !environment || p::environment_retention_fits(&[
                        retained, prepared.retained_heap_bytes(), public, original_bytes,
                        active.request.retained_heap_bytes(), context_bytes]);
                    let clone_allowed = copies_fit(prepared.retained_heap_bytes());
                    let public_prepared = if clone_allowed { Some(prepared.clone()) } else { None };
                    let publication = (|| -> Result<(Instant, String), BridgeError> {
                        if !public_prepared.as_ref().is_some_and(|v| copies_fit(v.retained_heap_bytes())) {
                            return Err(s::refused(p::Reason::ResponseLimit));
                        }
                        let private = self.private.as_ref().filter(|v| v.id == active.session_id && v.project_id == active.project_id
                            && v.generation == active.generation && v.retirement.is_none()).ok_or_else(BridgeError::protocol)?;
                        let end = settled_at.checked_add(Duration::from_secs(120)).ok_or_else(BridgeError::protocol)?.min(private.clock.end)
                            .min(agent.as_ref().map_or(private.clock.end, |e| e.scope().read.end()));
                        if now >= end { return Err(s::refused(p::Reason::ConsentExpired)); }
                        let wall = private.clock.wall.checked_add(end.duration_since(private.clock.admitted)).ok_or_else(BridgeError::protocol)?;
                        Ok((end, display_utc(wall).ok_or_else(BridgeError::protocol)?))
                    })();
                    match (publication, public_prepared) {
                        (Ok((end, expires_at)), Some(public_prepared)) => {
                            let material=match &prepared {
                                p::Prepared::Secret(_)=>match active.ticket.take_secret_sealed(){
                                    Ok(Some(v)) if v.retained_heap_bytes().is_some_and(|n|n<=p::RESPONSE_LIMIT+16384)=>Some(s::ConsentMaterial::Secret(v)),
                                    _=>{self.unknown_inner();self.setup.revoke_consent();if let Some(e)=&agent{e.unknown(crate::service_github_action_protocol::Reason::CleanupUnknown);}return;},
                                },
                                p::Prepared::Variable(prepared)=>match active.ticket.variable_material(){
                                    Some(v) if v.prepared_matches(prepared)=>Some(s::ConsentMaterial::Variable(v.clone())),
                                    _=>{self.unknown_inner();self.setup.revoke_consent();if let Some(e)=&agent{e.unknown(crate::service_github_action_protocol::Reason::CleanupUnknown);}return;},
                                },
                                p::Prepared::Repository(_)|p::Prepared::Environment(_)=>None,
                            };
                            self.setup.view.consent = Some(p::ConsentView { id: active.consent_id.clone(), expires_at, prepared: public_prepared });
                            self.setup.consent = Some(s::Consent { identity: std::sync::Arc::new(()), agent: None,
                                producer: agent.as_ref().map(|e| action_delegation::dispatch::Producer::new(e, active.ticket.operation_id())), material, id: active.consent_id, prepared, end, session_id: active.session_id,
                                project_id: active.project_id, generation: active.generation, root: active.root, edit_stamp: active.edit_stamp });
                        },
                        (Err(error), _) => { reason = if error.code == "github_remote_setup_refused_response_limit" { p::Reason::ResponseLimit } else { p::Reason::ConsentExpired }; self.setup.revoke_consent(); },
                        (Ok(_), None) => { reason = p::Reason::ResponseLimit; self.setup.revoke_consent(); },
                    }
                }
            }
        }
        if reason != p::Reason::None && matches!(effect,p::Effect::ReadbackConfirmed|p::Effect::AcceptedNotValueVerified) { effect = p::Effect::Unknown; self.setup.view.observed = None; }
        if let Some(op) = &mut self.setup.view.operation { op.phase = p::Phase::Settled; op.reason = reason; op.effect = effect; }
        let retire = match reason {
            p::Reason::Unauthorized => Some(Reason::Unauthorized), p::Reason::TargetChanged => Some(Reason::TargetChanged),
            p::Reason::ResponseInvalid => Some(Reason::ResponseInvalid), p::Reason::Expired => Some(Reason::Expired),
            p::Reason::Cancelled => Some(Reason::Cancelled), _ => None,
        };
        if let Some(reason) = retire { self.retire_inner(reason, false); }
        if retirement.is_some() { self.complete_retirement(); }
        if let (Some(id), Some(selection)) = (agent_id.as_deref(), agent_selection.as_ref()) {
            self.remote_agent_return(agent.as_ref(), id, kind, selection, reason, effect);
        }
    }
}

// Read-only History uses the same credential, document mutex and Supervisor.
// Neither nomination nor public Status is a source or settlement capability.
impl ConnectionState {
    pub(crate) fn history_work_pending(&self) -> bool { self.history.native_work_pending() }
    pub(crate) fn history_has_retained_data(&self) -> bool {
        self.history.view.session_id.is_some() || self.history.view.operation.is_some() || self.history.view.result.is_some()
    }
    pub(crate) fn history_registered_project(&self) -> Option<&str> {
        self.history.active.as_ref().map(|v|v.nomination.project_id.as_str())
    }
    pub(crate) fn history_status(&mut self, profile: crate::github_history_protocol::Reason,
        now: Instant, external: Reason) -> crate::github_history_protocol::Status {
        use crate::{github_history_protocol as p,github_history_session as s};
        let before=self.history.snapshot();
        let reason=if self.unknown||self.exhausted||self.history.exhausted {p::Reason::CleanupUnknown}
            else if external!=Reason::None {s::connection_reason(external)}
            else if !crate::github_preflight_protocol::publisher_bound() {p::Reason::PublisherUnconfigured}
            else if profile!=p::Reason::None {profile}
            else if self.native_work_pending() {p::Reason::Busy}
            else if let Some(private)=&self.private {
                if let Some(reason)=private.retirement {s::connection_reason(reason)}
                else if now>=private.clock.end {p::Reason::Expired}
                else if self.cooldown_blocked||self.cooldown.is_some_and(|end|now<end){p::Reason::RateLimited}
                else if private.token.is_none()||private.account_pin.is_none()||private.repository_pin.is_none()
                    || self.status.account.state!=FactState::Observed||self.status.repository.state!=FactState::Observed {p::Reason::NotConnected}
                else{p::Reason::None}
            }else{p::Reason::NotConnected};
        self.history.view.available=reason==p::Reason::None;self.history.view.reason=reason;
        if self.history.view.operation.is_none(){self.history.view.session_id=self.private.as_ref().map(|v|v.id.clone());}
        self.history.finish(before);self.history.snapshot()
    }
    pub(crate) fn history_nomination(&mut self,args:crate::github_history_protocol::StartArgs,
        generation:u32,root:crate::asset_source::RegisteredRoot,edit_stamp:crate::edit_owner::SavedEditStamp,
        binding:String,owner_generation:String,work_nonce:String,download:bool,now:Instant)
        ->Result<(std::sync::Arc<crate::github_history_session::Nomination>,Instant),BridgeError>{
        use crate::{github_history_protocol as p,github_history_session as s};
        self.room().map_err(|_|s::refused(p::Reason::CleanupUnknown))?;
        if self.history.view.revision!=args.expected_revision||self.status.revision!=args.expected_connection_revision{
            return Err(s::refused(p::Reason::TargetChanged));
        }
        if self.native_work_pending(){return Err(s::refused(p::Reason::Busy));}
        if !self.history.view.available{return Err(s::refused(self.history.view.reason));}
        if self.history.view.revision>=p::LAST_REVISION-8{self.exhaust();return Err(s::refused(p::Reason::CleanupUnknown));}
        let private=self.private.as_ref().filter(|v|v.id==args.session_id&&v.generation==generation)
            .ok_or_else(||s::refused(p::Reason::TargetChanged))?;
        if private.retirement.is_some()||private.token.is_none()||now>=private.clock.end{return Err(s::refused(p::Reason::Expired));}
        if self.cooldown_blocked||self.cooldown.is_some_and(|end|now<end){return Err(s::refused(p::Reason::RateLimited));}
        let account=self.status.account.value.as_ref().filter(|v|self.status.account.state==FactState::Observed
            &&private.account_pin.as_ref()==Some(&v.id)).ok_or_else(||s::refused(p::Reason::NotConnected))?;
        let repository=self.status.repository.value.as_ref().filter(|v|self.status.repository.state==FactState::Observed
            &&private.repository_pin.as_ref()==Some(&v.id)&&v.full_name.eq_ignore_ascii_case(&private.repository))
            .ok_or_else(||s::refused(p::Reason::NotConnected))?;
        let tooling_sha=crate::github_preflight_protocol::TOOLING_SHA.filter(|_|crate::github_preflight_protocol::publisher_bound())
            .ok_or_else(||s::refused(p::Reason::PublisherUnconfigured))?;
        if !args.selection.valid()||!p::hex(&binding,64)||!p::hex(&owner_generation,32)||!p::hex(&work_nonce,32){
            return Err(s::refused(p::Reason::InvalidInput));
        }
        let download=if download{Some(p::download::Trace::new(&args.selection)?)}else{None};
        let nomination=std::sync::Arc::new(s::Nomination{session_id:private.id.clone(),project_id:private.project_id.clone(),
            generation,root,edit_stamp,project_binding:binding,repository:repository.full_name.clone(),account_id:account.id.clone(),
            repository_id:repository.id.clone(),tooling_sha:tooling_sha.into(),selection:args.selection,owner_generation,work_nonce,download});
        Ok((nomination,private.clock.end))
    }
    pub(crate) fn history_start(&mut self,nomination:std::sync::Arc<crate::github_history_session::Nomination>,
        admission:crate::supervisor::GitHubHistoryAdmission,supervisor:&Supervisor,now:Instant)
        ->Result<crate::github_history_protocol::Status,BridgeError>{
        use crate::{github_history_protocol as p,github_history_session as s};
        if self.native_work_pending(){return Err(s::refused(p::Reason::Busy));}
        if self.unknown||self.exhausted||self.history.exhausted{return Err(s::refused(p::Reason::CleanupUnknown));}
        if !self.history_session_current(&nomination,now){return Err(s::refused(p::Reason::TargetChanged));}
        // Allocate the bounded projection before registration. After this call
        // succeeds only infallible moves publish the SAME original ticket.
        let before=self.history.snapshot();
        let ticket=supervisor.start_github_history(admission).map_err(history_admission_error)?;
        let other=self.preflight.snapshot();self.preflight.revoke_consent();self.preflight.finish(other);
        let other=self.release.snapshot();self.release.revoke_consent();self.release.finish(other);
        let other=self.setup.snapshot();self.setup.revoke_consent();self.setup.finish(other);
        self.pull_request.context_changed();
        self.actions_retry.context_changed();self.play_cleanup.context_changed();
        self.history.start(s::Active{ticket,nomination},before);
        let before=self.status.clone();self.capability(now,Reason::None);self.finish(before);Ok(self.history.snapshot())
    }
    fn history_session_current(&self,nomination:&crate::github_history_session::Nomination,now:Instant)->bool{
        !self.unknown&&!self.exhausted&&!self.history.exhausted
            &&!self.version_reserve_pending()
            &&!self.preflight.native_work_pending()&&!self.release.native_work_pending()&&!self.setup.native_work_pending()
            &&!self.cooldown_blocked&&!self.cooldown.is_some_and(|end|now<end)
            &&crate::github_preflight_protocol::TOOLING_SHA==Some(nomination.tooling_sha.as_str())
            &&crate::github_preflight_protocol::publisher_bound()
            &&self.private.as_ref().is_some_and(|v|v.id==nomination.session_id&&v.project_id==nomination.project_id
                &&v.generation==nomination.generation&&v.ticket.is_none()&&v.retirement.is_none()&&v.token.is_some()&&now<v.clock.end
                &&v.account_pin.as_ref()==Some(&nomination.account_id)&&v.repository_pin.as_ref()==Some(&nomination.repository_id)
                &&v.repository.eq_ignore_ascii_case(&nomination.repository))
    }
    fn history_current(&self,generation:u32,root:&crate::asset_source::RegisteredRoot,
        edit:&crate::edit_owner::SavedEditGuard<'_>,now:Instant)->bool{
        self.history.active.as_ref().is_some_and(|v|v.nomination.generation==generation&& &v.nomination.root==root
            &&edit.matches(&v.nomination.edit_stamp)&&self.history_session_current(&v.nomination,now))
    }
    pub(crate) fn history_go(&self,id:&str,digest:&str,nomination:&std::sync::Arc<crate::github_history_session::Nomination>,
        generation:u32,root:&crate::asset_source::RegisteredRoot,edit:&crate::edit_owner::SavedEditGuard<'_>,
        now:Instant,claim:impl FnOnce()->bool)->Result<Vec<u8>,BridgeError>{
        use crate::{github_history_protocol as p,github_history_session as s};
        if !self.history.active.as_ref().is_some_and(|v|v.ticket.operation_id()==id&&std::sync::Arc::ptr_eq(&v.nomination,nomination))
            ||!self.history_current(generation,root,edit,now){return Err(s::refused(p::Reason::TargetChanged));}
        let token=self.private.as_ref().and_then(|v|v.token.as_deref()).ok_or_else(||s::refused(p::Reason::Expired))?;
        let bytes=p::encode_go(id,digest,token)?;
        if !claim(){return Err(s::refused(p::Reason::Cancelled));}Ok(bytes)
    }
    pub(crate) fn history_download_current(&self,id:&str,nomination:&std::sync::Arc<crate::github_history_session::Nomination>,
        generation:u32,root:&crate::asset_source::RegisteredRoot,edit:&crate::edit_owner::SavedEditGuard<'_>,now:Instant)->bool{
        nomination.download.is_some()&&self.history.active.as_ref().is_some_and(|v|
            v.ticket.operation_id()==id&&v.ticket.go_claimed()&&std::sync::Arc::ptr_eq(&v.nomination,nomination))
            &&self.history_current(generation,root,edit,now)
    }
    pub(crate) fn history_cancel(&mut self,id:&str)->Result<crate::github_history_protocol::Status,BridgeError>{
        self.history.cancel(id)?;Ok(self.history.snapshot())
    }
    pub(crate) fn reconcile_history(&mut self,now:Instant,external:Reason,
        proof:Option<(u32,&crate::asset_source::RegisteredRoot,&crate::edit_owner::SavedEditGuard<'_>)>){
        use crate::{github_history_protocol as p,supervisor::GitHubHistoryReceipt as R};
        let before=self.status.clone();let history_before=self.history.snapshot();
        if external==Reason::CleanupUnknown{self.unknown_inner();}
        let current=proof.is_some_and(|(generation,root,edit)|self.history_current(generation,root,edit,now));
        if !current&&self.history.active.is_some(){self.history.stop();}
        let retiring=self.private.as_ref().is_none_or(|v|v.retirement.is_some()||v.token.is_none()||now>=v.clock.end);
        // Do not turn a temporary Quit question/Busy gate into a false target
        // change. This is only a mailbox read; the actual original stays owned.
        if history_receipt_may_publish(external,current,retiring,self.unknown){
            match self.history.receipt(){
                Some(R::RetainedUnknown)=>self.unknown_inner(),
                Some(R::Settled{outcome,was_unknown,..})=>{
                    let outcome=outcome.and_then(|reply|{
                        if reply.result.as_ref().is_none_or(|result|self.history.active.as_ref().is_some_and(|v|v.nomination.matches(&result.context))){
                            Ok(reply)
                        }else{Err(BridgeError::protocol())}
                    });
                    self.history.publish_settled(outcome,current&&external==Reason::None,was_unknown);
                    if self.history.view.reason==p::Reason::CleanupUnknown{self.unknown_inner();}
                    if retiring&&!self.history.native_work_pending(){self.complete_retirement();}
                },
                Some(R::Pending)|None=>{},
            }
        }else if matches!(self.history.receipt(),Some(R::RetainedUnknown)){self.unknown_inner();}
        if self.unknown{self.history.unknown();}
        self.history.finish(history_before);self.capability(now,external);self.finish(before);
    }
}
// This mapper is only used on synchronous failures before original registration.
// Preserve the fixed profile refusal produced by the actual native Supervisor;
// generic native errors are projected through the existing finite reason map.
pub(crate) fn history_admission_error(error:BridgeError)->BridgeError{
    if error.code.starts_with("github_history_refused_"){error}
    else{crate::github_history_session::refused(crate::github_history_session::outcome_reason(&error))}
}
fn history_receipt_may_publish(external:Reason,current:bool,retiring:bool,unknown:bool)->bool{
    external==Reason::None||!current||retiring||unknown||external==Reason::CleanupUnknown
}
#[cfg(test)]
pub(crate) fn github_history_connection_data_checks(){
    use crate::github_history_protocol as p;
    assert!(!history_receipt_may_publish(Reason::Busy,true,false,false));
    assert!(history_receipt_may_publish(Reason::None,true,false,false));
    assert!(history_receipt_may_publish(Reason::Busy,false,false,false));
    assert!(history_receipt_may_publish(Reason::Busy,true,true,false));
    assert!(history_receipt_may_publish(Reason::CleanupUnknown,true,false,false));
    assert_eq!(history_admission_error(BridgeError::timeout()).code,"github_history_refused_expired");
    assert_eq!(history_admission_error(BridgeError::new("busy","fixed DATA")).code,"github_history_refused_busy");
    let fixed=crate::github_history_session::refused(p::Reason::ProviderUnavailable);
    assert_eq!(history_admission_error(fixed).code,"github_history_refused_provider_unavailable");
    let mut state=ConnectionState::new();let before=state.retained_heap_bytes_if_quiescent().unwrap();
    state.history.view.session_id=Some(String::with_capacity(29));
    state.history.view.session_id.as_mut().unwrap().push_str("session-data");
    let retained=state.history.view.session_id.as_ref().unwrap().capacity();
    assert!(retained>=29);assert_eq!(state.retained_heap_bytes_if_quiescent(),Some(before+retained));
    assert!(state.history_has_retained_data());
    state.history.view.operation=Some(p::Operation{id:"history-data".into(),phase:p::Phase::Settled,
        reason:p::Reason::ArtifactMissing,download:None,selection:p::Selection{run_id:"1".into(),attempt:1,stage:p::Stage::Candidate,platform:p::Platform::Ios}});
    let original=state.history.view.operation.clone();state.unknown();
    assert_eq!(state.history.view.operation,original);assert!(state.retained_heap_bytes_if_quiescent().is_none());
    assert!(state.history.view.fits_wire());
}

// Read-only retained DATA capacities for the document installation census.
// Inline structs are charged by their owner. No clone, serializer, authority,
// credential copy, allocation, native call or settlement transition occurs here.
impl ConnectionState {
    pub(crate) fn retained_heap_bytes_if_quiescent(&self) -> Option<usize> {
        if self.unknown || self.exhausted || self.native_work_pending()
            || self.status.capability.reason == Reason::CleanupUnknown
            || [self.status.account.reason, self.status.repository.reason, self.status.automation.reason].contains(&Reason::CleanupUnknown)
            || self.status.session.as_ref().is_some_and(|session| matches!(session.state,
                SessionState::Checking | SessionState::Disconnecting | SessionState::CleanupUnknown))
            || self.status.operation.as_ref().is_some_and(|operation|
                operation.phase != Phase::Settled || operation.reason == Reason::CleanupUnknown) {
            return None;
        }
        let mut bytes = self.status.retained_heap_bytes()?
            .checked_add(self.preflight.retained_heap_bytes_if_quiescent()?)?
            .checked_add(self.release.retained_heap_bytes_if_quiescent()?.checked_add(self.setup.retained_heap_bytes_if_quiescent()?)?)?
            .checked_add(self.history.retained_heap_bytes_if_quiescent()?)?
            .checked_add(self.publication.heap()?)?
            .checked_add(self.repository_create.heap()?)?.checked_add(self.activity.heap()?)?.checked_add(self.pull_request.heap()?)?.checked_add(self.actions_retry.heap()?)?.checked_add(self.play_cleanup.heap()?)?;
        if let Some(private) = &self.private {
            if private.ticket.is_some() || private.gh_hold.is_some() || private.retirement == Some(Reason::CleanupUnknown) { return None; }
            // Borrow the private original. Never clone its token or print bytes.
            for value in [&private.id, &private.project_id, &private.repository, &private.stop_id,
                &private.unknown_id, &private.clock.display] {
                bytes = bytes.checked_add(value.capacity())?;
            }
            for value in [&private.token, &private.account_pin, &private.repository_pin] {
                bytes = bytes.checked_add(value.as_ref().map_or(0, String::capacity))?;
            }
            if let Some(selected) = &private.gh_selection {
                bytes = bytes.checked_add(selected.login.capacity())?.checked_add(selected.account_revision.capacity())?;
            }
        }
        Some(bytes)
    }
}

#[cfg(test)]
mod installation_memory_capacity_tests {
    use super::*;
    #[test]
    fn private_original_and_both_journal_capacities_are_borrowed_not_cloned() {
        let mut state = ConnectionState::new(); let before = state.retained_heap_bytes_if_quiescent().unwrap();
        let now = Instant::now();
        let private = PrivateSession { id: String::with_capacity(17), project_id: String::with_capacity(19),
            repository: String::with_capacity(23), generation: 0, stop_id: String::with_capacity(29), unknown_id: String::with_capacity(31),
            clock: CredentialClock { admitted: now, wall: UNIX_EPOCH, end: now, display: String::with_capacity(37) },
            token: Some(String::with_capacity(4097)), account_pin: Some(String::with_capacity(41)),
            repository_pin: Some(String::with_capacity(43)),
            gh_selection: Some(auth_provider::SelectedAccount { login: String::with_capacity(47), account_revision: String::with_capacity(53) }), gh_hold: None,
            ticket: None, retirement: None, remove_after_settlement: false };
        let extra = private.id.capacity() + private.project_id.capacity() + private.repository.capacity()
            + private.stop_id.capacity() + private.unknown_id.capacity() + private.clock.display.capacity()
            + private.token.as_ref().unwrap().capacity() + private.account_pin.as_ref().unwrap().capacity()
            + private.repository_pin.as_ref().unwrap().capacity() + private.gh_selection.as_ref().unwrap().login.capacity()
            + private.gh_selection.as_ref().unwrap().account_revision.capacity();
        let original = private.token.as_ref().unwrap().as_ptr();
        state.private = Some(private);
        assert_eq!(state.retained_heap_bytes_if_quiescent(), Some(before + extra));
        state.preflight.view.pending.reserve_exact(2); state.release.view.pending.reserve_exact(3);
        let journals = state.preflight.view.pending.capacity() * std::mem::size_of::<crate::github_preflight_protocol::PendingRecord>()
            + state.release.view.pending.capacity() * std::mem::size_of::<crate::github_release_protocol::PendingRecord>();
        assert_eq!(state.retained_heap_bytes_if_quiescent(), Some(before + extra + journals));
        assert_eq!(state.private.as_ref().unwrap().token.as_ref().unwrap().as_ptr(), original);
        state.unknown = true;
        assert!(state.retained_heap_bytes_if_quiescent().is_none());
        assert!(state.unknown && state.private.as_ref().unwrap().token.is_some());
    }
    #[test]
    fn connection_status_nested_spare_cells_and_strings_are_retained_data() {
        let mut status = ConnectionState::new().status; let before = status.retained_heap_bytes().unwrap();
        let account = Account { id: String::with_capacity(17), login: String::with_capacity(97) };
        let account_bytes = account.id.capacity() + account.login.capacity();
        status.account.value = Some(account); status.account.observed_at = Some(String::with_capacity(31));
        let automation = Automation { coverage: wire::Coverage::Complete, workflows: Vec::with_capacity(4) };
        let automation_bytes = automation.workflows.capacity() * std::mem::size_of::<wire::Workflow>();
        status.automation.value = Some(automation);
        assert_eq!(status.retained_heap_bytes(), Some(before + account_bytes
            + status.account.observed_at.as_ref().unwrap().capacity() + automation_bytes));
        status.operation = Some(Operation { id: String::with_capacity(53), kind: OperationKind::Connect,
            phase: Phase::Running, reason: Reason::None });
        let mut state = ConnectionState::new(); state.status = status;
        assert!(state.retained_heap_bytes_if_quiescent().is_none());
        assert_eq!(state.status.operation.as_ref().unwrap().phase, Phase::Running);
    }
}

#[path="github_action_delegation.rs"]
pub(crate) mod action_delegation;
