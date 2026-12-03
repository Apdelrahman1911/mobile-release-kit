//! Fixed project-save and unsigned-iOS observations of the installed AppKit/WK application.
//! The existing relay is the only controller. Its endpoint vetoes success and
//! actions; the separately reviewed original invocation owner bounds process
//! return/EOF. No replacement document, reply, cleanup owner or runtime exists.
use std::{ffi::OsStr, fs::OpenOptions, io::{Read, Write},
    os::{fd::AsFd, unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, atomic::{AtomicBool, AtomicU8, Ordering}},
    thread::ThreadId, time::{Duration, Instant}};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::Manager;
use crate::{asset_session::{DocumentBinding, InstalledMacProjectWitness, InstalledMacPickerWitness, NativeResponse,
        InstalledMacProjectSelectionData, InstalledMacSelectionCustody, installed_macos_selection_path_bounded,
        installed_macos_selection_saved_data_checks}, bridge::{AppInfo, Project},
    edit_owner::{EditOwner, InstalledConfigFinality, InstalledMacReviewWitness}, edit_protocol::{self as edit, ConfigEditStatus, EditProjection},
    error::BridgeError, git_read_protocol as git_read, supervisor::Supervisor};
use vault::upload_key::cli as backup_cli;
use super::owned_macos::observation::{observed_panel, observe_panel_action, prepare_open_input,
    ObservedPanel, OpenAction, OpenActionBody, OpenRecheckBody, OpenProgress, OpenRelease, PanelAction, PreparedOpenInput};

#[cfg(feature = "macos-local-git-acceptance")]
#[path = "installed_shell_observation_macos_local_git.rs"]
mod local_git_acceptance;

#[path = "installed_shell_observation_macos_ios.rs"]
pub(crate) mod ios;
#[path = "installed_shell_observation_macos_identity.rs"]
mod identity;
#[path = "installed_shell_observation_macos_recovery.rs"]
pub(crate) mod recovery;
#[path = "installed_shell_observation_macos_session.rs"]
pub(crate) mod session;
#[path = "installed_shell_observation_macos_project_fields.rs"]
pub(crate) mod project_fields;
#[path = "installed_shell_observation_macos_vault.rs"]
pub(crate) mod vault;
#[path = "installed_shell_observation_macos_installation.rs"]
pub(crate) mod installation_check;
#[path = "installed_shell_observation_macos_local_edits.rs"]
pub(crate) mod local_edits;
#[path = "installed_shell_observation_macos_checks.rs"]
pub(crate) mod checks;
#[path="installed_shell_observation_macos_tool_setup.rs"]
pub(crate) mod tool_setup;
#[path="installed_shell_observation_macos_git_fetch.rs"]
pub(crate) mod git_fetch;
#[path="installed_shell_observation_macos_git_push.rs"]
pub(crate) mod git_push;
#[path="installed_shell_observation_macos_cli.rs"]
mod cli;
#[path="installed_shell_observation_macos_git_upstream.rs"]
pub(crate) mod git_upstream;
#[path="installed_shell_observation_macos_git_cli.rs"]
pub(crate) mod git_cli;
pub(crate) use session::Command as SessionCommand;
// Fixed conservative DATA reservation for the nonshipping tool image only.
// No observer lock, IO, retired credit or change to ordinary/Git admission.
pub(crate) fn installed_cli_observation_bytes()->usize{if cli::admitted(){cli::BACKING}else{0}}

// Closed public categories only. The first winner is published before failure;
// no Record lock, native call, path, or arbitrary error text enters this latch.
const FAILURE_REASONS: &[&str] = &[
    "git-push-original-contract", "git-fetch-original-contract", "observer-invariant", "observer-deadline", "observer-record-unavailable", "observer-data-check",
    "identity-original-contract", "tool-setup-original-contract", "installed-cli-original-contract",
    "local-edits-original-contract", "local-edits-dom-contract", "local-edits-fixture-contract",
    "local-checks-original-contract", "local-checks-dom-contract", "local-checks-fixture-contract",
    "local-checks-unexpected-cancel", "local-checks-start-arrival",
    "dom-dispatch-refused", "dom-pending-custody", "dom-callback-size", "dom-callback-json",
    "dom-callback-object", "dom-callback-state", "picker-unexpected-result",
    "dom-evaluation-budget", "dom-project-chooser-data",
    "native-wrong-thread", "native-step", "native-pending-custody", "native-original-id",
    "native-kind", "native-not-started", "native-ineligible", "native-action-attempted",
    "native-action-returned", "native-callback-returned", "native-response-present",
    "native-selection-present", "native-close-attempted", "native-closed", "native-attachment-lost",
    "native-preaction-history", "native-dismissed", "native-duplicate-action",
    "native-ax-not-trusted", "native-ax-trust", "native-default-binding", "native-default-input", "native-default-custody", "native-default-deadline",
    "cancel-unexpected-project", "cancel-duplicate-result",
    "adapter-wrong-thread", "adapter-book-borrow", "adapter-original-call", "adapter-original-owner",
    "adapter-original-binding", "adapter-missing-facts", "adapter-missing-panel", "adapter-ineligible",
    "adapter-native-observation", "adapter-native-action",
    "asset_invalid_request", "asset_closed", "asset_unqualified", "asset_unsupported_platform",
    "asset_unsupported_filesystem", "asset_unsupported_format", "asset_busy", "asset_source_refused",
    "asset_source_changed", "asset_material_limit", "asset_parser_limit", "asset_project_overlap",
    "asset_exclusion_unconfirmed", "asset_capacity", "assessment_context_stale", "asset_user_cancelled",
    "asset_review_expired", "asset_deadline", "asset_document_lost", "asset_shutdown", "asset_cleanup_unknown",
    "project-result-shape", "project-result-order", "project-result-path", "project-result-name", "project-result-id",
    "snapshot-request-order", "snapshot-request-project",
    "snapshot-error-runtime", "snapshot-error-protocol", "snapshot-error-invalid", "snapshot-error-shutdown",
    "snapshot-error-timeout", "snapshot-error-cleanup", "snapshot-error-busy", "snapshot-error-unavailable",
    "snapshot-error-project", "snapshot-error-limit", "snapshot-error-io", "snapshot-error-engine", "snapshot-error-other",
    "snapshot-value-root", "snapshot-value-scope", "snapshot-config-path", "snapshot-value-assurance",
    "snapshot-value-issues", "snapshot-hints-android", "snapshot-hints-version", "snapshot-discovery-state",
    "snapshot-config-state", "snapshot-config-data", "snapshot-config-content", "snapshot-config-issues",
    "snapshot-return-order", "snapshot-return-project",
    "project-witness-identity", "project-witness-response", "project-witness-selection", "project-witness-callback",
    "edit-status-schema", "edit-status-generation", "edit-status-owner", "edit-status-projection",
    "relay-join-contract", "exit-edit-status", "exit-finality-contract", "observer-report-unavailable",
    "project-result-path-app-child", "project-result-path-descendant", "project-result-path-ancestor",
    "project-result-path-sibling", "project-result-path-tmp-spelling", "project-result-path-data-spelling",
    "native-completion-custody", "native-completion-data", "native-completion-unknown", "native-completion-selection",
    "ios-original-witness", "ios-request-contract", "ios-status-contract", "ios-version-contract",
    "ios-finality-contract", "ios-fixture-contract", "ios-dom-contract",
    "recovery-original-contract", "recovery-request-contract", "recovery-result-contract", "recovery-dom-contract", "recovery-fixture-contract",
    "session-request-contract", "session-result-contract", "session-original-contract", "session-dom-contract",
    "project-fields-request-contract", "project-fields-result-contract", "project-fields-original-contract",
    "project-fields-fixture-contract", "project-fields-dom-contract",
    "vault-request-contract", "vault-result-contract", "vault-original-contract", "vault-finality-contract", "upload-key-original-contract", "upload-key-expected-retention",
    "installation-request-contract", "installation-status-contract", "installation-first-read-contract",
    "installation-original-contract", "installation-finality-contract",
    "bootstrap-attach-thread", "bootstrap-attach-duplicate", "bootstrap-window-result",
    "bootstrap-navigation-untrusted", "bootstrap-navigation-unattached", "bootstrap-navigation-order",
    "bootstrap-load-untrusted", "bootstrap-load-unattached", "bootstrap-load-reload-order",
    "bootstrap-load-start-order", "bootstrap-load-finish-before-start", "bootstrap-load-finish-duplicate",
    "bootstrap-info-methods-shape", "bootstrap-info-actions-shape", "bootstrap-info-runtime-state",
    "bootstrap-info-runtime-mode", "bootstrap-info-runtime-reason", "bootstrap-info-app-name",
    "bootstrap-info-app-version", "bootstrap-info-project-selection", "bootstrap-info-project-reason",
    "bootstrap-info-project-fields", "bootstrap-info-method-count", "bootstrap-info-action-count",
    "bootstrap-info-available-count", "bootstrap-info-required-method", "bootstrap-info-method-availability",
    "bootstrap-info-action-availability", "bootstrap-info-duplicate", "bootstrap-info-reload",
    "bootstrap-catalog-info-order", "bootstrap-catalog-duplicate", "bootstrap-catalog-result",
    "bootstrap-catalog-fields", "bootstrap-catalog-field-count", "bootstrap-catalog-version-help",
    "bootstrap-catalog-reload", "bootstrap-close-request", "bootstrap-tick-main-thread",
    "git-upstream-original-contract","git-cli-original-contract",
];
const _: () = assert!(FAILURE_REASONS.len() < u8::MAX as usize);
fn latch_failure(first: &AtomicU8, failed: &AtomicBool, reason: &'static str) -> bool {
    // Unknown internal labels degrade only to generic failure, never raw text.
    // The generic reason need not be the first entry in the closed roster.
    let code = FAILURE_REASONS.iter().position(|label| *label == reason)
        .or_else(|| FAILURE_REASONS.iter().position(|label| *label == "observer-invariant"))
        .expect("fixed generic observer failure reason") as u8 + 1;
    let won = first.compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst).is_ok();
    failed.store(true, Ordering::SeqCst);
    won
}
fn first_failure_reason(first: &AtomicU8) -> Option<&'static str> {
    FAILURE_REASONS.get(usize::from(first.load(Ordering::SeqCst).checked_sub(1)?)).copied()
}
fn bootstrap_failure_reason(reason: &str) -> bool {
    reason.starts_with("bootstrap-") && FAILURE_REASONS.contains(&reason)
}
fn latch_bootstrap(first: &AtomicU8, failed: &AtomicBool, detail: &mut Option<BootstrapSample>, reason: &'static str, sample: BootstrapSample) {
    // The existing Record guard spans the one first-winner decision and its
    // DATA publication. Later errors/cleanup cannot attach or replace facts.
    if latch_failure(first, failed, reason) && bootstrap_failure_reason(reason) { *detail = Some(sample); }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitReadCheck {
    MissingOperation, MissingFixture, MissingOriginal, OriginalMismatch,
    TerminalPhase, TerminalOutcome, TerminalReason, ResultSchema, FixtureComparison, ReferenceRevision, CliOriginalReturn,
}
impl GitReadCheck {
    fn label(self) -> &'static str {
        match self {
            Self::MissingOperation => "missing-operation", Self::MissingFixture => "missing-fixture",
            Self::MissingOriginal => "missing-original", Self::OriginalMismatch => "original-mismatch",
            Self::TerminalPhase => "terminal-phase", Self::TerminalOutcome => "terminal-outcome",
            Self::TerminalReason => "terminal-reason", Self::ResultSchema => "result-schema",
            Self::FixtureComparison => "fixture-comparison", Self::ReferenceRevision => "reference-revision",
            Self::CliOriginalReturn => "cli-original-return",
        }
    }
}
// All four adapters call this only AFTER matching their retained read original.
// Stopping is first-failure retirement, not success or a renewed allowance. The
// existing owner/observer endpoints and actual terminal result remain required.
fn git_read_wait_terminal(p: &git_read::Projection) -> Result<bool, GitReadCheck> {
    if matches!(p.phase, git_read::Phase::Starting | git_read::Phase::Running | git_read::Phase::Stopping) {
        return Ok(false);
    }
    if p.phase != git_read::Phase::Settled { return Err(GitReadCheck::TerminalPhase); }
    if p.outcome != Some(git_read::Outcome::Ok) { return Err(GitReadCheck::TerminalOutcome); }
    if p.reason.is_some() { return Err(GitReadCheck::TerminalReason); }
    Ok(true)
}
fn git_read_failure_reason(step: Step) -> Option<&'static str> {
    match step {
        Step::GitCli(git_cli::Step::ReadWait|git_cli::Step::Prepared|git_cli::Step::Terminal) => Some("git-cli-original-contract"),
        Step::GitUpstream(git_upstream::Step::ReadWait) => Some("git-upstream-original-contract"),
        Step::GitFetch(git_fetch::Step::ReadWait) => Some("git-fetch-original-contract"),
        Step::GitPush(git_push::Step::ReadWait) => Some("git-push-original-contract"),
        _ => None,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitReadReason { Absent, Known(u8), Unrecognized }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GitCliWaitSample {
    step: Step, facts: crate::service_git_requests::InstalledCliReturnFacts,
}
impl GitCliWaitSample {
    fn capture(case: Case, step: Step, facts: Option<crate::service_git_requests::InstalledCliReturnFacts>) -> Option<Self> {
        if !matches!(case, Case::GitCli(_)) || !matches!(step, Step::GitCli(git_cli::Step::Prepared | git_cli::Step::Terminal)) { return None; }
        Some(Self { step, facts: facts? })
    }
    fn value(self) -> Value { json!({"sample":"same-original-last-poll", "facts":self.facts}) }
}
struct GitCliNativeProgressHandle {
    step: Step, data: Arc<crate::service_git_requests::installed_progress::ApplyProgress>,
}
#[derive(Clone, Copy)]
struct GitCliNativeProgressSample {
    step: Step, facts: crate::service_git_requests::installed_progress::Facts,
}
impl GitCliNativeProgressHandle {
    fn capture(case: Case, step: Step, data: Option<Arc<crate::service_git_requests::installed_progress::ApplyProgress>>) -> Option<Self> {
        if !matches!(case,Case::GitCli(_)) || step!=Step::GitCli(git_cli::Step::Terminal) {return None;}
        Some(Self {step,data:data?})
    }
    fn snapshot(&self)->GitCliNativeProgressSample {GitCliNativeProgressSample {step:self.step,facts:self.data.snapshot()}}
}
impl GitCliNativeProgressSample {
    fn value(self)->Value {json!({"sample":"same-original-frame-read","phase":"apply","facts":self.facts})}
}
#[derive(Clone, Copy)]
struct GitCliStepTimingSample {
    step: Step, facts: git_cli::timing::Facts,
}
impl GitCliStepTimingSample {
    fn value(self) -> Value {
        json!({"sample":"same-original-observer-step-entries","unit":"microseconds",
            "labels":git_cli::timing::LABELS,
            "priorStepElapsed":self.facts.prior_step_elapsed_micros,
            "current":git_cli::timing::LABELS[self.facts.current],
            "currentElapsed":self.facts.current_elapsed_micros,
            "nativeReceiptOrInvocationFinality":false})
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitReadOrdinal { BeforeCli, AfterCli }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GitReadOriginalSample {
    ordinal: GitReadOrdinal,
    first_owner_error: Option<git_read::InstalledReadOwnerFailure>,
}
impl GitReadOriginalSample {
    fn value(self) -> Value {
        json!({"ordinal":match self.ordinal { GitReadOrdinal::BeforeCli => "before-cli", GitReadOrdinal::AfterCli => "after-cli" },
            "firstOwnerError":self.first_owner_error})
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GitReadFailureSample {
    step: Step, check: GitReadCheck, phase: Option<git_read::Phase>, outcome: Option<git_read::Outcome>,
    reason: GitReadReason, result_valid: Option<bool>,
    provenance: Option<crate::error::GitReadFailureProvenance>,
    cli_return:Option<crate::service_git_requests::InstalledCliReturnFacts>,
    read_original: Option<GitReadOriginalSample>,
}
impl GitReadFailureSample {
    fn capture(step: Step, p: Option<&git_read::Projection>, check: GitReadCheck, result_valid: Option<bool>) -> Self {
        const _: () = assert!(git_read::REASONS.len() < u8::MAX as usize);
        let reason = match p.and_then(|p| p.reason.as_deref()) {
            None => GitReadReason::Absent,
            Some(reason) => git_read::REASONS.iter().position(|label| *label == reason)
                .map_or(GitReadReason::Unrecognized, |index| GitReadReason::Known(index as u8)),
        };
        // A missing/mismatched original must not attribute another read's
        // provenance to this failure. All remaining checks follow matching.
        let provenance = match check {
            GitReadCheck::MissingOperation | GitReadCheck::MissingFixture | GitReadCheck::MissingOriginal | GitReadCheck::OriginalMismatch => None,
            _ => p.and_then(|p| p.failure_provenance),
        };
        Self { step, check, phase: p.map(|p| p.phase), outcome: p.and_then(|p| p.outcome), reason, result_valid, provenance,cli_return:None,read_original:None }
    }
    fn with_read_original(mut self, original: Option<GitReadOriginalSample>) -> Self {
        if self.step == Step::GitCli(git_cli::Step::ReadWait)
            && !matches!(self.check, GitReadCheck::MissingOperation | GitReadCheck::MissingFixture | GitReadCheck::MissingOriginal | GitReadCheck::OriginalMismatch) {
            self.read_original = original;
        }
        self
    }
    fn value(self) -> Value {
        let reason = match self.reason {
            GitReadReason::Absent => None,
            GitReadReason::Known(index) => Some(git_read::REASONS.get(usize::from(index)).copied().unwrap_or("unrecognized")),
            GitReadReason::Unrecognized => Some("unrecognized"),
        };
        let mut value = json!({"check":self.check.label(),"phase":self.phase,"outcome":self.outcome,"reason":reason,"resultValid":self.result_valid});
        if let Some(facts)=self.cli_return {value["cliOriginalReturn"]=json!(facts);}
        if let Some(original)=self.read_original {value["readOriginal"]=original.value();}
        if let Some(provenance) = self.provenance {
            value["provenance"] = json!({"origin":provenance.origin,"goClaimedAtBoundary":provenance.go_claimed_at_boundary});
            if provenance.origin == crate::error::GitReadFailureOrigin::ChildTerminal {
                // The closed child terminal has no cancellation subcause.
                // Neither its generic authorization reason nor GO proves one.
                value["provenance"]["childSubcause"] = json!("unavailable");
                if let Some(command) = provenance.command_failure {
                    value["provenance"]["commandFailure"] = json!(command);
                }
            }
        }
        value
    }
}
fn latch_git_read_failure(first: &AtomicU8, failed: &AtomicBool, detail: &mut Option<GitReadFailureSample>,
    step: Step, reason: &'static str, sample: GitReadFailureSample) {
    // Existing Record guard spans first-winner selection and publication. Even
    // a mismatched best-effort sample must not suppress/relabel the failure.
    if latch_failure(first, failed, reason) && step == sample.step && git_read_failure_reason(step) == Some(reason) {
        *detail = Some(sample);
    }
}

// Original appInfo predicates: runtime status precedes nullable capability
// shape. Shape failures retain their no-Record route; other closed labels
// require the existing guarded first-failure snapshot, never capability DATA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootstrapAppInfoFailure { Shape(&'static str), Record(&'static str) }
fn bootstrap_app_info_failure(info: &AppInfo, expected_methods: usize,
    project_fields: bool) -> Result<usize, BootstrapAppInfoFailure> {
    use BootstrapAppInfoFailure::{Record, Shape};
    if info.runtime.state != "available" { return Err(Record("bootstrap-info-runtime-state")); }
    if info.runtime.mode != "bundled" { return Err(Record("bootstrap-info-runtime-mode")); }
    if info.runtime.reason.is_some() { return Err(Record("bootstrap-info-runtime-reason")); }
    let Some(methods) = info.capabilities.as_ref().and_then(|v| v["methods"].as_array()) else {
        return Err(Shape("bootstrap-info-methods-shape"));
    };
    let Some(actions) = info.capabilities.as_ref().and_then(|v| v["actions"].as_array()) else {
        return Err(Shape("bootstrap-info-actions-shape"));
    };
    if info.app_name != "Mobile Release Kit" { return Err(Record("bootstrap-info-app-name")); }
    if info.app_version != env!("CARGO_PKG_VERSION") { return Err(Record("bootstrap-info-app-version")); }
    if !info.project_selection.available { return Err(Record("bootstrap-info-project-selection")); }
    if info.project_selection.reason.is_some() { return Err(Record("bootstrap-info-project-reason")); }
    if info.project_path_selection.available != project_fields { return Err(Record("bootstrap-info-project-fields")); }
    if !(METHODS.len()..=64).contains(&methods.len()) { return Err(Record("bootstrap-info-method-count")); }
    if !(1..=64).contains(&actions.len()) { return Err(Record("bootstrap-info-action-count")); }
    let available = |m: &&Value| m["available"].as_bool() == Some(true);
    if methods.iter().filter(available).count() != expected_methods { return Err(Record("bootstrap-info-available-count")); }
    if !METHODS.iter().all(|name| methods.iter().filter(available).filter(|m| m["method"].as_str() == Some(*name)).count() == 1) {
        return Err(Record("bootstrap-info-required-method"));
    }
    if !methods.iter().all(|m| m["available"].is_boolean()) { return Err(Record("bootstrap-info-method-availability")); }
    if !actions.iter().all(|a| a["available"].as_bool() == Some(false)) { return Err(Record("bootstrap-info-action-availability")); }
    Ok(methods.len())
}
fn bootstrap_catalog_failure(result: &Result<Value, BridgeError>) -> Option<&'static str> {
    let Ok(value) = result else { return Some("bootstrap-catalog-result"); };
    let Some(fields) = value["fields"].as_array() else { return Some("bootstrap-catalog-fields"); };
    if fields.len() > 64 { return Some("bootstrap-catalog-field-count"); }
    if fields.iter().filter(|f| f["path"].as_str() == Some("version.source")
        && ["label", "requiredness", "what", "why", "where", "format", "requiredWhen", "failure"].iter().all(|k|
            f[*k].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 16384))).count() != 1 {
        return Some("bootstrap-catalog-version-help");
    }
    None
}

/// A read-only readiness predicate, never an action/close/finality permit.
fn panel_readiness(panel: &ObservedPanel, id: u32, kind: mrk_macos_installed_native::PanelKind, ever_attached: bool,
    same_action_returned: bool, preconfigured: bool) -> Result<bool, &'static str> {
    let native = &panel.native;
    if panel.id != id { return Err("native-original-id"); }
    if native.kind != kind { return Err("native-kind"); }
    if !native.started { return Err("native-not-started"); }
    if !panel.action_allowed { return Err("native-ineligible"); }
    if native.action_attempted { return Err("native-action-attempted"); }
    if native.action_returned { return Err("native-action-returned"); }
    if native.callback_returned { return Err("native-callback-returned"); }
    if native.response.is_some() { return Err("native-response-present"); }
    if native.selected.is_some() { return Err("native-selection-present"); }
    if native.close_attempted { return Err("native-close-attempted"); }
    if native.closed { return Err("native-closed"); }
    if !native.attached {
        if ever_attached { return Err("native-attachment-lost"); }
        let unexpected_setup = if preconfigured { !native.directory_bound || !native.directory_returned }
            else { native.directory_bound || native.directory_returned || native.directory_ready };
        if same_action_returned || unexpected_setup {
            return Err("native-preaction-history");
        }
        // A returned, identity-bound PRE-presentation setup may precede first
        // attachment. It is not an action history or permission to lose an
        // attachment; all other native response/close/history vetoes stay above.
        // dismissed is an instantaneous not-visible/not-parented sample.
        return Ok(false);
    }
    if native.dismissed { return Err("native-dismissed"); }
    Ok(true)
}

// Fixed current-core roster, independently checked against the Mac passive
// allowlist plus original-session assessment; never inferred from the reply.
const METHODS: [&str; 14] = ["capabilities", "catalog", "project.snapshot", "config.validate",
    "config.suggest", "config.preview", "environment.requirements", "github.setup.propose", "release.version.observe", "credentials.assess",
    "metadata.text.observe", "metadata.text.validate", "artifacts.candidate.observe", "release.evidence.observe"];
const APP_ID: &str = "org.example.mrk.observed";
const VERSION: &[u8] = b"VERSION_NAME=1.2.3\nBUILD_NUMBER=7\n";
const SOURCE: &[u8] = b"plugins { id(\"com.android.application\") }\nandroid { defaultConfig { applicationId = \"org.example.mrk.observed\" } }\n";
const KEEP: &[u8] = b"MRK_MACOS_AQUA_KEEP\n";
const IGNORE_PREFIX: &[u8] = b"# MRK Mac Aqua user ignore\nuser-output/\n";
const STALE_MARKER: &[u8] = b"# MRK Mac Aqua stale base\n";
const IGNORE_LINES: [&str; 13] = [".mobile-release/", ".mobile-release-init-prepare/", ".mobile-release-init/",
    ".mobile-release-init-cleanup/", ".mobile-release-metadata-text-prepare/", ".mobile-release-metadata-text/",
    ".mobile-release-metadata-text-cleanup/",
    ".mobile-release-version-prepare/", ".mobile-release-version/", ".mobile-release-version-cleanup/",
    ".mobile-release-metadata-images-prepare/", ".mobile-release-metadata-images/", ".mobile-release-metadata-images-cleanup/"];
// Fixed synthetic DATA shared with staging. This is not a second serializer:
// every real request/result is compared with these bytes, never manufactured.
const CONFIG: &[u8] = br#"{
  "android": {
    "applicationId": "org.example.mrk.observed",
    "enabled": true,
    "identityStatus": "unverified"
  },
  "ios": {
    "enabled": false
  },
  "metadata": {
    "androidLocales": [
      "en-US"
    ],
    "iosLocales": [],
    "root": "release/store"
  },
  "projectChecks": {
    "androidArtifact": [],
    "iosArtifact": [],
    "preflight": []
  },
  "schemaVersion": 1,
  "services": {
    "androidFirebase": "disabled",
    "iosFirebase": "disabled"
  },
  "source": {
    "candidateBranch": "main",
    "productionBranch": "main"
  },
  "version": {
    "buildKey": "BUILD_NUMBER",
    "nameKey": "VERSION_NAME",
    "source": "version.properties"
  }
}
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case { FirstSave, NoopStale, PickerLoss, SaveLoss, Ios(ios::Case), ProjectFields, Vault(vault::Case), Installation, PendingRecovery, LocalEdits(local_edits::Case), Checks(checks::Case), Identity(identity::Case), ToolSetup(tool_setup::Case), GitFetch(git_fetch::Case), GitPush(git_push::Case), GitUpstream, GitCli(git_cli::Case), Cli }
const FUNCTIONAL_SCOPE: &str = "original Document/core operations and genuine native selectors; UI navigation not tested; no Store, release, distribution or physical-device evidence";
impl Case {
    // Only these existing leaves are functional rather than renderer journeys.
    // Installation has its own no-project owner; UI cases keep their old route.
    fn functional_entry(self) -> Option<Step> {
        Some(match self {
            Self::Identity(_) => Step::Identity(identity::Step::Open),
            Self::GitCli(_) => Step::GitCli(git_cli::Step::Read),
            Self::GitUpstream => Step::GitUpstream(git_upstream::Step::Read),
            Self::GitPush(_) => Step::GitPush(git_push::Step::Connect),
            Self::GitFetch(_) => Step::GitFetch(git_fetch::Step::Connect),
            Self::Cli => Step::Cli(cli::Step::Allow),
            Self::ToolSetup(_) => Step::ToolSetup(tool_setup::Step::Context),
            Self::Vault(vault::Case::UploadKey(vault::upload_key::Case::ColdReopen)) =>
                Step::UploadKey(vault::upload_key::Step::Cold(vault::upload_key::restart::Step::Open)),
            Self::Vault(_) => Step::Vault(vault::Step::Open),
            _ => return None,
        })
    }
    fn name(self) -> &'static str { match self {
        Self::GitUpstream => git_upstream::NAME,
        Self::GitCli(case) => case.name(),
        Self::Cli => cli::NAME,
        Self::GitPush(case) => case.name(),
        Self::GitFetch(case) => case.name(),
        Self::ToolSetup(case) => case.name(),
        Self::FirstSave => "first-save", Self::NoopStale => "noop-stale",
        Self::PickerLoss => "picker-loss", Self::SaveLoss => "save-loss",
        Self::Ios(case) => case.name(),
        Self::ProjectFields => project_fields::NAME, Self::Vault(case) => case.name(),
        Self::Installation => installation_check::NAME, Self::PendingRecovery => recovery::NAME, Self::LocalEdits(case) => case.name(), Self::Checks(case) => case.name(), Self::Identity(case) => case.name(),
    }}
    fn project_name(self) -> &'static str { if let Self::Vault(vault::Case::UploadKey(case))=self { return case.fixture_name(); } if self == Self::PendingRecovery { "project" } else { self.name() } }
    fn selected_id(self) -> u32 { if self == Self::FirstSave { 2 } else { 1 } }
    fn quit_id(self) -> u32 { if let Self::Ios(case) = self { if case.inputs() { return session::quit_original(case); } }
        if let Self::Vault(case) = self { return case.maximum_original(); }
        if self == Self::Installation { installation_check::QUIT_ID }
        else if self == Self::ProjectFields { 12 } else if self == Self::FirstSave { 4 } else { 2 } }
    fn tool_index(self,id:u32)->Option<u8> {if let Self::ToolSetup(case)=self {case.picker(id)}else{None}}
    fn tool_kind(self, i: u8) -> Option<mrk_macos_installed_native::PanelKind> {
        if let Self::ToolSetup(case)=self {tool_setup::kind(case,i)}else{None}
    }
    fn inputs(self) -> bool { matches!(self, Self::Ios(case) if case.inputs()) }
    fn file_index(self, id: u32) -> Option<u8> { match self { Self::Ios(case) => session::file_index(case,id), _ => None } }
    fn input_id(self, i: u8) -> Option<u32> { match self { Self::Ios(case) => session::choose_id(case,i), _ => None } }
    fn input_accepted(self, i: u8) -> bool { matches!(self, Self::Ios(case) if session::accepted(case,i)) }
    fn field_index(self, id: u32) -> Option<u8> { (self == Self::ProjectFields).then(|| project_fields::index(id)).flatten() }
    fn accepted_id(self, id: u32) -> bool {
        !matches!(self, Self::PickerLoss | Self::Installation) && (id == self.selected_id() || self.file_index(id).is_some_and(|i| self.input_accepted(i))
            || backup_cli::selected(self) && matches!(id,6|10|13)
            || self.field_index(id).is_some_and(project_fields::accepts) || self.tool_index(id).is_some())
    }
    fn kind_name(self, id: u32) -> &'static str {
        self.tool_index(id).and_then(|i| if let Self::ToolSetup(case)=self {tool_setup::kind_name(case,i)}else{None}).or_else(||self.field_index(id).and_then(project_fields::kind_name)).unwrap_or(if self.file_index(id).is_some() { "file" } else { "project" })
    }
    fn open_id(self, step: Step) -> Option<u32> { match step {
        Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i))) if backup_cli::selected(self) => backup_cli::panel(i).map(|p|p.0),
        Step::ToolSetup(tool_setup::Step::Native(i)) if self.tool_index(u32::from(i)+2)==Some(i) => Some(u32::from(i)+2),
        Step::OpenProject if self != Self::Installation => Some(self.selected_id()), Step::Session(session::Step::Native(i)) if self.input_accepted(i) => self.input_id(i),
        Step::ProjectFields(project_fields::Step::Native(i)) if self == Self::ProjectFields && project_fields::accepts(i) => project_fields::id(i),
        _ => None,
    } }
    fn panel_index(self, step: Step) -> Option<usize> { match step {
        Step::CancelProject | Step::PickerPending => Some(0),
        Step::OpenProject => Some(if self == Self::FirstSave { 1 } else { 0 }),
        Step::QuitCancel => Some(2), Step::Quit => Some(if self == Self::FirstSave { 3 } else { 1 }), _ => None,
    } }
    fn methods(self) -> usize { METHODS.len() }
    fn loses_document(self) -> bool { matches!(self, Self::PickerLoss | Self::SaveLoss) }
    fn rounds(self) -> usize { match self { Self::FirstSave | Self::NoopStale => 2, Self::SaveLoss => 1, Self::PickerLoss | Self::Ios(_) | Self::ProjectFields | Self::Vault(_) | Self::Installation | Self::PendingRecovery | Self::LocalEdits(_) | Self::Checks(_) | Self::Identity(_) | Self::ToolSetup(_) | Self::GitFetch(_) | Self::GitPush(_) | Self::GitUpstream | Self::GitCli(_) | Self::Cli => 0 } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Cli(cli::Step),
    Bootstrap, Environment, ReadEnvironment, Dashboard, ChooseCancel, CancelProject, CancelSettled, ReadCancelled,
    ChooseProject, OpenProject, ProjectSettled, Snapshot, Settings, Suggest, Suggestion, Adopt, Draft,
    Validate, Validation, Preview, Previewed, RequirementsPage, LoadRequirements, Requirements,
    GitHubPage, GitHubRepository, GitHubSha, GitHubPropose, GitHubProposal, ReturnSettings,
    Prepare(usize), Review(usize), OpenConfirmation(usize), Confirmation(usize), KeepReviewing,
    KeptReview, Acknowledge(usize), Acknowledged(usize), Apply(usize), Applied(usize),
    ReadbackPage, Refresh, Readback, SavedSettings, ChangeDraft, ChangedDraft, MutateIgnore,
    CloseCancel, QuitCancel, QuitCancelled, RetainedReview, Close, Quit, Exit,
    PickerPending, Reload, Lost,
    Ios(ios::Step), Recovery(recovery::Step), Session(session::Step), ProjectFields(project_fields::Step), Vault(vault::Step), UploadKey(vault::upload_key::Step), Installation(installation_check::Step), LocalEdits(local_edits::Step), Checks(checks::Step), Identity(identity::Step), ToolSetup(tool_setup::Step), GitFetch(git_fetch::Step), GitPush(git_push::Step), GitUpstream(git_upstream::Step), GitCli(git_cli::Step),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DomDispatch { step: Step, sequence: u16 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending { Dom(DomDispatch), Native(Step), Accessibility(u32), Close(Step), Reload, FailureClose }

fn dom_step_entry(pending: Option<Pending>, current: Step, original: DomDispatch) -> bool {
    (1..=160).contains(&original.sequence) && current == original.step && pending == Some(Pending::Dom(original))
}
// Only the wrapper's actual synchronous body return authorizes this call. A
// successful body may already have advanced Step; the original marker remains.
fn retire_returned_dom(pending: &mut Option<Pending>, original: DomDispatch) -> bool {
    if !(1..=160).contains(&original.sequence) || *pending != Some(Pending::Dom(original)) { return false; }
    *pending = None; true
}

// Returned renderer DATA only. The original Step/sequence belongs to the
// native dispatch, not to a renderer field or a replacement callback.
const CHOOSER_REASON_FAMILIES: &[&str] = &[
    "none", "loading", "selection-pending", "offline-preflight", "android-build",
    "ios-archive", "project-recovery", "github-preflight", "github-release",
    "project-path", "version-edit", "metadata-images", "shutdown", "native-selection", "other",
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProjectChooserSample {
    original: DomDispatch, dashboard_selected: bool, button_disabled: Option<bool>, reason: &'static str,
}
impl ProjectChooserSample {
    fn value(self) -> Value {
        json!({"step":format!("{:?}", self.original.step), "sequence":self.original.sequence,
            "dashboardSelected":self.dashboard_selected, "buttonDisabled":self.button_disabled, "reason":self.reason})
    }
}
fn project_chooser_sample(original: DomDispatch, value: &Value) -> Option<ProjectChooserSample> {
    if !matches!(original.step, Step::ChooseCancel | Step::ChooseProject) || !(1..=160).contains(&original.sequence)
        || value.as_object()?.len() != 2 { return None; }
    let ready = match value.get("state")?.as_str()? { "wait" => false, "ready" => true, _ => return None };
    let sample = value.get("projectChooser")?.as_object()?;
    if sample.len() != 3 { return None; }
    let dashboard_selected = sample.get("dashboardSelected")?.as_bool()?;
    let button_disabled = match sample.get("buttonDisabled")? {
        Value::Null => None, Value::Bool(value) => Some(*value), _ => return None,
    };
    let reason = CHOOSER_REASON_FAMILIES.iter().copied().find(|reason| Some(*reason) == sample.get("reason").and_then(Value::as_str))?;
    // Before Dashboard there is no button/reason sample. An enabled control
    // has no rendered disabling reason; only its existing click may say ready.
    if !dashboard_selected && (button_disabled.is_some() || reason != "none")
        || button_disabled == Some(false) && reason != "none"
        || ready != (dashboard_selected && button_disabled == Some(false)) { return None; }
    Some(ProjectChooserSample { original, dashboard_selected, button_disabled, reason })
}
fn project_chooser_data_checks() -> bool {
    let original = DomDispatch { step: Step::ChooseProject, sequence: 160 };
    let reply = |dashboard, disabled: Option<bool>, reason: &str, state| json!({"state":state,
        "projectChooser":{"dashboardSelected":dashboard,"buttonDisabled":disabled,"reason":reason}});
    for (dashboard, disabled, reason, state) in [
        (false, None, "none", "wait"), (true, None, "none", "wait"),
        (true, Some(true), "loading", "wait"), (true, Some(true), "other", "wait"),
        (true, Some(false), "none", "ready"),
    ] {
        let Some(sample) = project_chooser_sample(original, &reply(dashboard, disabled, reason, state)) else { return false; };
        if sample.original != original || sample.dashboard_selected != dashboard || sample.button_disabled != disabled
            || sample.reason != reason || sample.value()["sequence"] != 160 { return false; }
    }
    for reason in CHOOSER_REASON_FAMILIES {
        if project_chooser_sample(original, &reply(true, Some(true), reason, "wait")).is_none() { return false; }
    }
    let good = reply(true, Some(false), "none", "ready");
    for invalid in [DomDispatch { sequence: 0, ..original }, DomDispatch { sequence: 161, ..original },
        DomDispatch { step: Step::Dashboard, ..original }] {
        if project_chooser_sample(invalid, &good).is_some() { return false; }
    }
    if project_chooser_sample(DomDispatch { step: Step::ChooseCancel, sequence: 1 }, &good).is_none() { return false; }
    for invalid in [
        reply(false, Some(false), "none", "wait"), reply(false, None, "loading", "wait"),
        reply(true, Some(false), "loading", "ready"), reply(true, Some(true), "loading", "ready"),
        reply(true, None, "none", "ready"), reply(true, Some(false), "none", "wait"),
        reply(true, Some(true), "unbounded-supplied-reason", "wait"), reply(true, None, "none", "error"),
        json!({"state":"wait"}), json!({"state":"ready","projectChooser":null}),
    ] {
        if project_chooser_sample(original, &invalid).is_some() { return false; }
    }
    for field in ["dashboardSelected", "buttonDisabled", "reason"] {
        let mut missing = good.clone(); missing["projectChooser"].as_object_mut().unwrap().remove(field);
        let mut wrong = good.clone(); wrong["projectChooser"][field] = json!(1);
        if project_chooser_sample(original, &missing).is_some() || project_chooser_sample(original, &wrong).is_some() { return false; }
    }
    let mut extra = good.clone(); extra["projectChooser"]["step"] = json!("ChooseProject");
    let mut raw = good.clone(); raw["reasonText"] = json!("private-supplied-text");
    if project_chooser_sample(original, &extra).is_some() || project_chooser_sample(original, &raw).is_some() { return false; }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProjectReturn { Lost, Cancelled, Selected }
fn project_return_route(case: Case, step: Step, reload_requested: bool, cancel_returned: bool,
    project_returned: bool, result: &Result<Option<Project>, crate::asset_commands::AssetError>) -> Result<ProjectReturn, &'static str> {
    // Deliberate document loss has its own original result contract, including
    // duplicate refusal. It must precede the ordinary error classification.
    if reload_requested && case == Case::PickerLoss {
        if project_returned || result.as_ref().is_ok_and(Option::is_some) { return Err("observer-invariant"); }
        return Ok(ProjectReturn::Lost);
    }
    let cancel = case == Case::FirstSave && matches!(step, Step::CancelProject | Step::CancelSettled);
    if cancel && cancel_returned { return Err("cancel-duplicate-result"); }
    match result {
        // The invoke error can precede the DOM acknowledgement of its click.
        // Reconstruct only the public Reason category, never supplied text/code.
        Err(error) => Err(crate::asset_commands::AssetError::new(error.reason).code),
        Ok(None) if cancel => Ok(ProjectReturn::Cancelled),
        Ok(Some(_)) if cancel => Err("cancel-unexpected-project"),
        Ok(Some(_)) if matches!(step, Step::OpenProject | Step::ProjectSettled) => Ok(ProjectReturn::Selected),
        _ => Err("picker-unexpected-result"),
    }
}

fn native_step_entry(on_main: bool, timely: bool) -> Result<bool, &'static str> {
    // Wrong-thread uncertainty survives even when the endpoint already failed.
    if !on_main { return Err("native-wrong-thread"); }
    Ok(timely)
}
// Called only after this synchronous native-step body actually returned. A
// late pre-action return is known no-action, not repair of an unknown dispatch.
fn retire_returned_native(pending: &mut Option<Pending>, current: Step, returned: Step) -> bool {
    if current != returned || *pending != Some(Pending::Native(returned)) { return false; }
    *pending = None; true
}
fn open_step_entry(case: Case, pending: Option<Pending>, current: Step, id: u32) -> bool {
    case.open_id(current) == Some(id) && pending == Some(Pending::Accessibility(id))
}
fn retire_returned_open(case: Case, pending: &mut Option<Pending>, current: Step, id: u32) -> bool {
    if !open_step_entry(case, *pending, current, id) { return false; }
    *pending = None; true
}
fn native_proof_value(p: mrk_macos_installed_native::IdentityBinding) -> Value {
    let c = p.checks;
    let mut value = json!({"returned":true,"attempted":p.attempted,"parent":p.parent,"panel":p.panel,
        "children":p.children,"originals":p.originals,"site":p.site,"error":p.error,
        "checks":{"eligible":c[0],"attached":c[1],"directory":c[2],"parentIdentifier":c[3],
            "panelIdentifier":c[4],"parentSingleton":c[5],"noNestedSheet":c[6],"nativeChild":c[7],
            "nativeParent":c[8],"nativeRole":c[9],"stableIdentifier":c[10],"finalEligibility":c[11]}});
    if p.purpose == "selection-parent" { value["purpose"] = json!(p.purpose); }
    value
}
fn file_filter_value(flags: Option<u32>) -> Value {
    let Some(flags) = flags.filter(|flags| *flags != 0) else { return Value::Null; };
    json!({"facts":flags,"allowedTypes":match flags & 12 { 4 => Some("unrestricted"), 8 => Some("restricted"), _ => None },
        "allowsOther":(flags & 16 != 0).then_some(flags & 32 != 0)})
}
fn selection_value(p: mrk_macos_installed_native::VersionSourceSelection) -> Value {
    let c = p.checks;
    json!({"checks":{"completeProjection":c[0],"uniqueEntry":c[1],"originalLabelChainRechecked":c[2],
        "attributeSettable":c[3],"singletonOriginalEntryReadback":c[4]},"attempted":p.attempted,"returned":p.returned,
        "selected":p.selected,"nodes":p.nodes,"matches":p.matches,"attribute":p.attribute,"lastRole":p.last_role,"depth":p.depth,
        "contentReadiness":p.content_readiness.map(|r| json!({"sample":r.sample,"callsBefore":r.calls_before,
            "cfBefore":r.cf_before,"wait":r.wait,"pending":&r.pending[..r.sample.saturating_sub(1) as usize]})),
        "projectionDiagnostic":p.projection_diagnostic.map(|r| json!({"version":r.version,"state":r.state,
            "normalFixtureMask":r.normal_fixture_mask,"callsBefore":r.calls_before,"callsAfter":r.calls_after,
            "cfBefore":r.cf_before,"cfAfter":r.cf_after,"eligibleFrontiers":r.eligible_frontiers,
            "attemptedFrontiers":r.attempted_frontiers,"addedNodes":r.added_nodes,"maxDepth":r.max_depth,
            "alternateValueMask":r.alternate_value_mask,"frontierLabelMask":r.frontier_label_mask,"outsideFieldMask":r.outside_field_mask,
            "alternateRoleMask":r.alternate_role_mask,"frontierRoleMask":r.frontier_role_mask,"unavailable":r.unavailable,
            "omissions":r.omissions,"duplicates":r.duplicates,"nonStringValues":r.non_string_values})),
        "limit":p.limit.map(|r| json!({"predicate":r.predicate,"observed":r.observed,"cap":r.cap,"queued":r.queued,"children":r.children})),
        "projectionSummary":p.projection_summary.map(|r| json!({"tableRoles":r.table_roles,"outlineRoles":r.outline_roles,
            "listRoles":r.list_roles,"entryRoots":r.entry_roots,"titlePresent":r.title_present,"titleAbsent":r.title_absent,
            "valuePresent":r.value_present,"outsideEntryRoleMask":r.outside_entry_role_mask,
            "fixtureLabelMask":r.fixture_label_mask,"expectedLabelRelations":r.expected_label_relations,
            "expectedLabelRoleMask":r.expected_label_role_mask}))})
}
fn prompt_button_value(p: mrk_macos_installed_native::ControlContainerButtonProof) -> Value {
    let c = p.checks;
    json!({"checks":{"parentBound":c[0],"sheetBound":c[1],"completeControlProjection":c[2],"uniquePromptButton":c[3],
        "enabled":c[4],"pressAdvertised":c[5],"sameOriginalControlPathRechecked":c[6]},"calls":p.calls,
        "initialNodesExamined":p.initial_nodes_examined,"recheckNodesExamined":p.recheck_nodes_examined,
        "lastRole":p.last_role,"lastDepth":p.last_depth,
        "cfSlots":p.cf_slots,"cfSlotsRetired":p.cf_slots_retired,"cleanupReturned":p.cleanup_returned,"axError":p.ax_error,
        "axFailure":p.ax_failure.map(|f| json!({"operation":f.operation,"attribute":f.attribute}))})
}
struct OpenActionReceipt { token: OpenAction, body: OpenActionBody, returned_at: Instant }
struct OpenRecheckReceipt { token: OpenAction, stage: u32, body: OpenRecheckBody, returned_at: Instant }
struct OpenRecheckSlot {
    receipt: Option<std::sync::mpsc::Receiver<OpenRecheckReceipt>>,
    dispatched: bool, uncertain: bool, returned: Option<OpenRecheckReceipt>,
}
impl OpenRecheckSlot {
    fn settled(&self, token: &OpenAction, stage: u32, end: Instant) -> bool {
        self.receipt.is_some() && !self.uncertain && (stage != 0 || token.identity().selects_version_source() || !self.dispatched)
            && if self.dispatched {
            self.returned.as_ref().is_some_and(|r| token.same(&r.token) && r.stage == stage
                && r.returned_at < end && r.body.custody_known())
        } else { self.returned.is_none() }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenWorkerReturn { Body, NoGo, ChannelClosed, Panicked }
fn worker_retirement_ready(worker: Option<OpenWorkerReturn>, same_receipt: bool,
    rechecks_settled: Option<bool>, body_known: bool, state: &str) -> bool {
    worker == Some(OpenWorkerReturn::Body) && same_receipt && rechecks_settled == Some(true)
        && body_known && state == "returned"
}
struct OpenFlight {
    input: PreparedOpenInput, token: OpenAction,
    receipt: std::sync::mpsc::Receiver<OpenActionReceipt>, returned: Option<OpenActionReceipt>,
    go: Option<std::sync::mpsc::SyncSender<Option<Instant>>>,
    worker: Option<std::thread::JoinHandle<OpenWorkerReturn>>, worker_returned: Option<OpenWorkerReturn>,
    // Only the worker acquires this during the armed allowance. Main sends
    // actual-body receipts without its lock; relay inspects only AFTER join.
    rechecks: Arc<Mutex<[OpenRecheckSlot; 3]>>,
    baseline: FailureSnapshot,
}
#[derive(Clone, Copy)]
struct OpenInputSample {
    id: u32, step: Step, selection: bool, prepared: bool, requested: bool, dispatch_attempted: bool, state: &'static str,
    entered: Option<bool>, native_entered: Option<bool>, returned: bool, joined: bool, retired: bool,
    expired: bool, timely: Option<bool>, custody_known: Option<bool>,
    attempted: Option<bool>, press_returned: Option<bool>, triggered: Option<bool>,
    worker_registered: bool, worker_joined: bool, rechecks_settled: Option<bool>,
    diagnostic: Option<mrk_macos_installed_native::OpenDiagnostic>, report: Option<mrk_macos_installed_native::OpenReport>,
    press_timing: Option<mrk_macos_installed_native::OpenPressTiming>,
}
impl OpenInputSample {
    fn preparing(id: u32, step: Step) -> Self {
        // Project/File retain the existing action-schema label. The new P2
        // rows carry their exact closed purpose/ordinal rather than borrowing
        // that historical Project action label.
        let step = if matches!(step, Step::ProjectFields(_) | Step::ToolSetup(_) | Step::UploadKey(vault::upload_key::Step::BackupCli(_))) { step } else { Step::OpenProject };
        let selection = matches!(step, Step::ProjectFields(project_fields::Step::Native(i))
            if project_fields::accepts(i) && project_fields::kind(i) == Some(mrk_macos_installed_native::PanelKind::VersionSource));
        Self { id, step, selection, prepared: false, requested: false, dispatch_attempted: false, state: "prepared",
            entered: Some(false), native_entered: Some(false), returned: false, joined: false, retired: false,
            expired: false, timely: None, custody_known: None, attempted: Some(false), press_returned: Some(false),
            triggered: None, worker_registered: false, worker_joined: false, rechecks_settled: None, diagnostic: None, report: None, press_timing: None }
    }
    fn requested(&mut self) {
        self.requested = true; self.state = "requested";
        self.entered = None; self.native_entered = None; self.attempted = None; self.press_returned = None;
    }
    fn reconciled(mut self, progress: OpenProgress) -> Self {
        // One atomic phase/history sample, never an acquisition of action or
        // native custody. Unknown vetoes permission without erasing real events.
        self.state = progress.state; self.requested |= progress.requested;
        self.dispatch_attempted |= progress.dispatched; self.entered = Some(self.entered == Some(true) || progress.entered);
        self.returned |= progress.returned; self.joined |= progress.joined; self.retired |= progress.retired;
        self.expired |= progress.expired;
        if self.expired { self.timely = Some(false); }
        if progress.state == "unknown" { self.custody_known = Some(false); }
        else if matches!(progress.state, "joined" | "retired") { self.custody_known = Some(true); }
        self
    }
    fn complete(&mut self, body: OpenActionBody, token: &OpenAction, timely: bool) {
        let progress = token.progress();
        self.native_entered = Some(body.native.is_some_and(|n| n.entered));
        self.timely = Some(timely); self.custody_known = Some(body.custody_known() && progress.state != "unknown");
        *self = self.reconciled(progress);
        self.report = body.native.and_then(|n| n.report);
        self.press_timing = body.native.and_then(|n| n.press_timing);
        if let Some(r) = self.report {
            self.attempted = Some(r.attempted); self.press_returned = Some(r.press_returned); self.triggered = r.triggered;
            self.diagnostic = Some(r.diagnostic);
        } else {
            self.attempted = body.native.is_none_or(|n| !n.entered).then_some(false); self.press_returned = self.attempted;
            self.diagnostic = Some(mrk_macos_installed_native::OpenDiagnostic { site: "admission",
                error: if !body.custody_known() { "custody" } else if self.expired { "deadline" } else { "ineligible" } });
        }
    }
    fn succeeded(self) -> bool {
        self.prepared && self.requested && self.dispatch_attempted && self.state == "retired"
            && self.worker_registered && self.worker_joined && self.rechecks_settled == Some(true)
            && self.entered == Some(true) && self.native_entered == Some(true) && self.returned && self.joined && self.retired
            && !self.expired && self.timely == Some(true) && self.custody_known == Some(true)
            && self.attempted == Some(true) && self.press_returned == Some(true) && self.triggered == Some(true)
            && self.report.is_some_and(|r| r.selection_mode == self.selection && r.succeeded() && self.diagnostic == Some(r.diagnostic))
    }
    fn failed_press_timing(self) -> Option<mrk_macos_installed_native::OpenPressTiming> {
        let report = self.report?; let timing = self.press_timing?;
        if self.entered != Some(true) || self.native_entered != Some(true) || !self.returned
            || self.attempted != Some(true) || self.press_returned != Some(true) || self.triggered != Some(false)
            || !report.attempted || !report.press_returned || report.triggered != Some(false)
            || report.selection_mode != self.selection || self.diagnostic != Some(report.diagnostic)
            || report.button.ax_error != -25204
            || report.button.ax_failure != Some(mrk_macos_installed_native::AxFailure {
                operation: "perform-action", attribute: None }) { return None; }
        Some(timing)
    }
    fn value(self) -> Value {
        let mechanism = if self.selection { "accessibility-version-source-selection-press-v8" }
            else { "accessibility-preconfigured-original-press-v5" };
        let mut value = json!({"mechanism":mechanism,"step":format!("{:?}",self.step),"id":self.id,
            "prepared":self.prepared,"requested":self.requested,"dispatchAttempted":self.dispatch_attempted,"state":self.state,
            "bodyEntered":self.entered,"nativeEntered":self.native_entered,"bodyReturned":self.returned,
            "receiptJoined":self.joined,"workerRegistered":self.worker_registered,"workerJoined":self.worker_joined,
            "rechecksSettled":self.rechecks_settled,"barrierRetired":self.retired,"expired":self.expired,"timely":self.timely,
            "custodyKnown":self.custody_known,"attempted":self.attempted,"pressReturned":self.press_returned,"triggered":self.triggered,
            "site":self.diagnostic.map(|d| d.site),"error":self.diagnostic.map(|d| d.error),
            "initialOriginalProof":self.report.and_then(|r| r.initial_proof).map(native_proof_value),
            "originalProof":self.report.and_then(|r| r.proof).map(native_proof_value),
            "promptChecks":{"initial":self.report.and_then(|r| r.prompt[0]),"final":self.report.and_then(|r| r.prompt[1])},
            "promptButton":self.report.map(|r| prompt_button_value(r.button))});
        if self.selection {
            value["selectionParentProof"] = self.report.and_then(|r| r.selection_parent).map(native_proof_value).unwrap_or(Value::Null);
            value["selectionParentPrompt"] = json!(self.report.and_then(|r| r.selection_prompt));
            value["selection"] = self.report.and_then(|r| r.selection).map(selection_value).unwrap_or(Value::Null);
        }
        value
    }
}
#[derive(Clone, Copy)]
struct IdentitySample {
    case: Case, id: u32, start_result: &'static str,
    configuration: mrk_macos_installed_native::IdentityConfiguration,
    binding: Option<mrk_macos_installed_native::IdentityBinding>,
}
impl IdentitySample {
    fn configured(self, id: u32) -> bool { self.id == id && self.start_result == "ok" && self.configuration.complete() }
    // Input binding is deliberately weaker than successful Open for kind4.
    fn input_bound(self, id: u32) -> bool { self.configured(id) && self.binding.is_some_and(|p|
        if self.case.kind_name(id) == "version-source" { p.selection_parent_matched() } else { p.matched() }) }
    fn value(self) -> Value {
        let c = self.configuration;
        let mechanism = if self.case.kind_name(self.id) == "version-source" { "selection-parent-original-sheet-v3" }
            else { "preconfigured-original-sheet-v2" };
        let mut value = json!({"mechanism":mechanism,"case":self.case.name(),"id":self.id,"kind":self.case.kind_name(self.id),
            "start":{"returned":true,"result":self.start_result},
            "configuration":{"attempted":c.attempted,"parentSetterEntered":c.parent_setter_entered,
                "parentSetterReturned":c.parent_setter_returned,"parent":c.parent,
                "promptSetterEntered":c.prompt_setter_entered,"promptSetterReturned":c.prompt_setter_returned,"prompt":c.prompt,
                "initialDirectorySetterEntered":c.initial_directory_setter_entered,
                "initialDirectorySetterReturned":c.initial_directory_setter_returned,
                "site":c.site,"error":c.error},
            "binding":self.binding.map(native_proof_value)});
        if c.file_panel {
            value["configuration"]["fileNameSetterEntered"] = json!(c.file_name_setter_entered);
            value["configuration"]["fileNameSetterReturned"] = json!(c.file_name_setter_returned);
        }
        value
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CompletionSample {
    case: Case, id: u32, timely: bool, returned: mrk_macos_installed_native::CompletionReturn,
}
impl CompletionSample {
    fn succeeded(self, id: u32) -> bool {
        self.case.accepted_id(self.id) && self.id == id
            && self.timely && self.returned.succeeded()
    }
    fn value(self) -> Value {
        json!({"mechanism":"original-ok-singleton-selection-v1","case":self.case.name(),"id":self.id,"kind":self.case.kind_name(self.id),
            "pollReturned":true,"pollResult":self.returned.poll_result,"timely":self.timely,
            "facts":self.returned.facts.map(|f| json!({"callbackEntered":f.callback_entered,
                "urlsReadEntered":f.urls_read_entered,"urlsReadReturned":f.urls_read_returned,
                "callbackReturned":f.callback_returned,"duplicate":f.duplicate,"nativeUnknown":f.native_unknown,
                "response":f.response,"selection":f.selection}))})
    }
}
fn publish_completion(slot: &mut Option<CompletionSample>, case: Case, id: u32,
    returned: mrk_macos_installed_native::CompletionReturn, timely: bool) -> Result<(), &'static str> {
    if !case.accepted_id(id) || slot.is_some() { return Err("native-completion-custody"); }
    *slot = Some(CompletionSample { case, id, timely, returned });
    Ok(()) // Actual returned DATA even on error/expiry; never cleanup authority.
}
#[derive(Clone, Copy)]
struct NativeDispatch { step: Step, entered: bool, returned: bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OriginalWindowSample {
    native_returned: bool, result: &'static str,
    state: Option<mrk_macos_installed_native::OriginalWindowState>, admitted: bool,
}
impl OriginalWindowSample {
    fn positive(self) -> bool {
        self.native_returned && self.result == "ok"
            && self.state.is_some_and(mrk_macos_installed_native::OriginalWindowState::ready)
    }
    fn value(self) -> Value {
        json!({"mechanism":"passive-original-window-callback-v1","accessorReturned":true,
            "nativeReturned":self.native_returned,"result":self.result,"admitted":self.admitted,
            "state":self.state.map(|s| json!({"applicationPresent":s.application_present,"active":s.active,
                "mainPresent":s.main_present,"originalMain":s.original_main,
                "ordinaryWindow":s.ordinary_window,"noAttachedSheet":s.no_attached_sheet}))})
    }
}
fn original_window_needed(attached: bool, step: Step, pending: Option<Pending>, sample: Option<OriginalWindowSample>) -> bool {
    attached && step == Step::Bootstrap && pending.is_none() && !sample.is_some_and(|s| s.admitted)
}
// Only after the accessor/native synchronous return. Keep returned scalar DATA
// even if the endpoint failed, but never convert that late return to readiness.
fn publish_original_window(slot: &mut Option<OriginalWindowSample>, mut returned: OriginalWindowSample,
    needed: bool, timely: bool, failed: bool) {
    if slot.is_some_and(|s| s.admitted) { return; }
    returned.admitted = needed && timely && !failed && returned.positive();
    *slot = Some(returned);
}
#[derive(Clone, Copy)]
struct NativeActionSample {
    step: Step, id: u32, diagnostic: mrk_macos_installed_native::PanelActionDiagnostic,
}
#[derive(Clone, Copy)]
struct PanelSample {
    step: Step, id: u32, kind: &'static str, parent_present: bool, panel_present: bool,
    parent_references_panel: Option<bool>, panel_references_parent: Option<bool>, panel_visible: Option<bool>,
    directory_bound: bool, directory_returned: bool, directory_ready: bool,
    directory_readiness: &'static str, wait_location: Option<&'static str>,
}
impl PanelSample {
    fn from_original(step: Step, panel: &ObservedPanel) -> Self {
        let native = &panel.native;
        Self { step, id: panel.id,
            kind: match native.kind { mrk_macos_installed_native::PanelKind::Project => "project",
                mrk_macos_installed_native::PanelKind::Quit => "quit", mrk_macos_installed_native::PanelKind::File => "file",
                mrk_macos_installed_native::PanelKind::VersionSource => "version-source", mrk_macos_installed_native::PanelKind::IosProject => "ios-project",
                mrk_macos_installed_native::PanelKind::IosWorkspace => "ios-workspace", mrk_macos_installed_native::PanelKind::MetadataRoot => "metadata-root",
                mrk_macos_installed_native::PanelKind::EvidenceFolder => "evidence-folder",
                mrk_macos_installed_native::PanelKind::PublicImages => "public-images",
                mrk_macos_installed_native::PanelKind::AndroidJdk => "android-jdk",
                mrk_macos_installed_native::PanelKind::AndroidSdk => "android-sdk",
                mrk_macos_installed_native::PanelKind::AndroidGradle => "android-gradle",
                mrk_macos_installed_native::PanelKind::ArtifactAab => "artifact-aab",
                mrk_macos_installed_native::PanelKind::ArtifactIpa => "artifact-ipa",
                mrk_macos_installed_native::PanelKind::ArtifactArchive => "artifact-archive",
                mrk_macos_installed_native::PanelKind::ArtifactDsyms => "artifact-dsyms",
                mrk_macos_installed_native::PanelKind::GitHubAuthExecutable => "github-auth-executable",
                mrk_macos_installed_native::PanelKind::EncryptedBackup => "encrypted-backup",
                mrk_macos_installed_native::PanelKind::RecoveryCode => "recovery-code",
                mrk_macos_installed_native::PanelKind::EncryptedDestination => "encrypted-destination",
                mrk_macos_installed_native::PanelKind::RecoveryDestination => "recovery-destination" },
            parent_present: native.parent_present, panel_present: native.panel_present,
            parent_references_panel: native.parent_references_panel,
            panel_references_parent: native.panel_references_parent, panel_visible: native.panel_visible,
            directory_bound: native.directory_bound, directory_returned: native.directory_returned,
            directory_ready: native.directory_ready, directory_readiness: native.directory_readiness,
            wait_location: None }
    }
}

fn same_panel_action_returned(step: Step, actions: &[bool; 4]) -> Result<bool, &'static str> {
    // Cancel, actual Open Press, Quit Cancel, Quit. No late-directory action.
    match step {
        Step::CancelProject => Ok(actions[0]),
        Step::OpenProject | Step::PickerPending => Ok(actions[1]),
        Step::QuitCancel => Ok(actions[2]), Step::Quit => Ok(actions[3]),
        _ => Err("native-step"),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileFact { identity: [u64; 9], sha256: String }
fn identity(m: &std::fs::Metadata) -> Result<[u64; 9], ()> {
    Ok([m.dev(), m.ino(), u64::from(m.mode()), u64::from(m.uid()), u64::from(m.gid()), m.nlink(), m.len(),
        u64::try_from(m.mtime()).map_err(|_| ())?.checked_mul(1_000_000_000).and_then(|v|
            u64::try_from(m.mtime_nsec()).ok().filter(|n| *n < 1_000_000_000).and_then(|n| v.checked_add(n))).ok_or(())?,
        u64::try_from(m.ctime()).map_err(|_| ())?.checked_mul(1_000_000_000).and_then(|v|
            u64::try_from(m.ctime_nsec()).ok().filter(|n| *n < 1_000_000_000).and_then(|n| v.checked_add(n))).ok_or(())?])
}
fn digest(bytes: &[u8]) -> String { format!("{:x}", Sha256::digest(bytes)) }
fn file_fact(path: &Path, expected: &[u8], uid: u32) -> Result<FileFact, ()> { file_fact_mode(path, expected, uid, 0o600) }
fn file_fact_mode(path: &Path, expected: &[u8], uid: u32, mode: u32) -> Result<FileFact, ()> {
    if !matches!(mode, 0o600 | 0o644) || expected.len() > 4096 { return Err(()); }
    let before = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if !before.is_file() || before.uid() != uid || before.mode() & 0o7777 != mode
        || before.nlink() != 1 || before.len() != expected.len() as u64 { return Err(()); }
    let mut file = OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path).map_err(|_| ())?;
    let result = (|| {
        let original = identity(&before)?;
        if identity(&file.metadata().map_err(|_| ())?)? != original { return Err(()); }
        mrk_macos_installed_native::empty_acl(file.as_fd()).map_err(|_| ())?;
        mrk_macos_installed_native::no_xattrs(file.as_fd()).map_err(|_| ())?;
        let mut bytes = Vec::with_capacity(expected.len() + 1);
        (&mut file).take(expected.len() as u64 + 1).read_to_end(&mut bytes).map_err(|_| ())?;
        if bytes != expected || identity(&file.metadata().map_err(|_| ())?)? != original
            || identity(&std::fs::symlink_metadata(path).map_err(|_| ())?)? != original { return Err(()); }
        Ok(FileFact { identity: original, sha256: digest(&bytes) })
    })();
    let closed = nix::unistd::close(std::os::fd::OwnedFd::from(file)).is_ok();
    if !closed { return Err(()); } result
}
fn directory(path: &Path, uid: u32, mode: u32, entries: &[&str]) -> Result<[u64; 6], ()> { directory_with_link(path, uid, mode, entries, None) }
fn directory_with_link(path: &Path, uid: u32, mode: u32, entries: &[&str], linked: Option<&str>) -> Result<[u64; 6], ()> {
    directory_rosters(path, uid, mode, entries, None, linked)
}
fn directory_roster_matches(actual: &[String], entries: &[&str], alternate: Option<&[&str]>) -> bool {
    let matches = |expected: &[&str]| {
        let mut expected = expected.to_vec(); expected.sort();
        actual.len() == expected.len() && actual.iter().zip(expected).all(|(a,b)| a.as_str() == b)
    };
    matches(entries) || alternate.is_some_and(matches)
}
fn directory_rosters(path: &Path, uid: u32, mode: u32, entries: &[&str], alternate: Option<&[&str]>, linked: Option<&str>) -> Result<[u64; 6], ()> {
    directory_scan(path, uid, mode, entries, alternate, linked, None)
}
/// The SAME closed scan for a user-selected disposable project root. Its only
/// difference: instead of no xattrs, the existing strict native reader admits
/// either none or exactly one bounded macOS `com.apple.macl` access tag (the
/// OS attaches it when the user selects the folder in the Open panel). Any
/// other or additional xattr is still refused. Returns the tag's digest.
fn selected_directory(path: &Path, uid: u32, mode: u32, entries: &[&str]) -> Result<([u64; 6], Option<String>), ()> {
    let mut tag = None;
    let identity = directory_scan(path, uid, mode, entries, None, None, Some(&mut tag))?;
    Ok((identity, tag))
}
fn directory_scan(path: &Path, uid: u32, mode: u32, entries: &[&str], alternate: Option<&[&str]>, linked: Option<&str>,
    mut selected: Option<&mut Option<String>>) -> Result<[u64; 6], ()> {
    // Optional closed-roster DATA is decided within this one original read
    // and close. A generic IO/native/close Err never starts another scan.
    if alternate.is_some() && linked.is_some() { return Err(()); }
    if selected.is_some() && (alternate.is_some() || linked.is_some()) { return Err(()); }
    if linked.is_some_and(|name| name != "linked.p12" || !entries.contains(&name)) { return Err(()); }
    let before = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if !before.is_dir() || before.uid() != uid || before.mode() & 0o7777 != mode { return Err(()); }
    let file = OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_DIRECTORY)
        .open(path).map_err(|_| ())?;
    let result = (|| {
        let original = identity(&before)?;
        if identity(&file.metadata().map_err(|_| ())?)? != original { return Err(()); }
        mrk_macos_installed_native::empty_acl(file.as_fd()).map_err(|_| ())?;
        match selected.as_deref_mut() {
            None => mrk_macos_installed_native::no_xattrs(file.as_fd()).map_err(|_| ())?,
            Some(tag) => {
                let mut bytes = [0u8; 1024];
                let used = mrk_macos_installed_native::existing_app_macl(file.as_fd(), &mut bytes).map_err(|_| ())?;
                *tag = (used > 0).then(|| digest(&bytes[..used]));
            },
        }
        // Reuse the installed native descriptor reader, not an unowned
        // fdopendir/Drop close. This private fixed roster has at most16 names.
        let mut buffer = vec![0u8;65536]; let mut actual = Vec::new(); let mut eof = false;
        for _ in 0..20 {
            let used = mrk_macos_installed_native::directory_block(file.as_fd(),&mut buffer).map_err(|_| ())?;
            if used == 0 { eof = true; break; }
            let mut offset = 0;
            while offset < used {
                if used - offset < 11 { return Err(()); }
                let inode = u64::from_ne_bytes(buffer[offset..offset+8].try_into().map_err(|_| ())?);
                let kind = buffer[offset+8];
                let length = usize::from(u16::from_ne_bytes([buffer[offset+9],buffer[offset+10]]));
                let next = offset.checked_add(11+length).filter(|v| *v <= used).ok_or(())?;
                let name = std::str::from_utf8(&buffer[offset+11..next]).map_err(|_| ())?; offset = next;
                if name == "." || name == ".." { continue; }
                if actual.len() >= 16 || inode == 0 || !(matches!(kind,nix::libc::DT_DIR|nix::libc::DT_REG) || kind == nix::libc::DT_LNK && linked == Some(name))
                    || !(entries.contains(&name) || alternate.is_some_and(|names| names.contains(&name)))
                    || actual.iter().any(|v| v == name) { return Err(()); }
                actual.push(name.to_owned());
            }
        }
        actual.sort();
        if !eof || !directory_roster_matches(&actual, entries, alternate) || identity(&file.metadata().map_err(|_| ())?)? != original
            || identity(&std::fs::symlink_metadata(path).map_err(|_| ())?)? != original { return Err(()); }
        Ok([before.dev(), before.ino(), u64::from(before.mode()), u64::from(before.uid()), u64::from(before.gid()), before.nlink()])
    })();
    if nix::unistd::close(std::os::fd::OwnedFd::from(file)).is_err() { return Err(()); } result
}
struct Fixture {
    root: PathBuf, uid: u32, root_identity: [u64; 6], app_identity: Option<[u64; 6]>,
    untouched: Option<[FileFact; 3]>, ignore: FileFact, config: Option<FileFact>, release: Option<[u64; 6]>,
    ios: Option<ios::Fixture>, project_fields: Option<project_fields::Fixture>, recovery: Option<recovery::Fixture>, local_edits: Option<local_edits::Fixture>, checks: Option<checks::Fixture>, identity: Option<identity::Fixture>,
    tools: Option<tool_setup::Fixture>,
    git_fetch:Option<git_fetch::Fixture>,
    git_push:Option<git_push::Fixture>,
    git_upstream:Option<git_upstream::Fixture>,
    git_cli:Option<git_cli::Fixture>,
    written: bool, mutated: bool,
}
impl Fixture {
    fn ignore_bytes(saved: bool, mutated: bool) -> Vec<u8> {
        let mut bytes = IGNORE_PREFIX.to_vec();
        if saved { for line in IGNORE_LINES { bytes.extend_from_slice(line.as_bytes()); bytes.push(b'\n'); } }
        if mutated { bytes.extend_from_slice(STALE_MARKER); } bytes
    }
    fn capture(root: PathBuf, uid: u32, case: Case) -> Result<Self, ()> {
        if let Case::GitCli(case)=case {
            let f=git_cli::Fixture::capture(&root,uid,case)?;
            return Ok(Self{root,uid,root_identity:f.root_identity(),app_identity:Some(f.app()),untouched:None,
                ignore:f.ignore(),config:Some(f.config()),release:Some(f.release()),ios:None,project_fields:None,recovery:None,
                local_edits:None,checks:None,identity:None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:Some(f),written:false,mutated:false});
        }
        if case==Case::GitUpstream {
            let f=git_upstream::Fixture::capture(&root,uid)?;
            return Ok(Self{root,uid,root_identity:f.root_identity(),app_identity:Some(f.app()),untouched:None,
                ignore:f.ignore(),config:Some(f.config()),release:Some(f.release()),ios:None,project_fields:None,recovery:None,
                local_edits:None,checks:None,identity:None,tools:None,git_fetch:None,git_push:None,git_upstream:Some(f),git_cli:None,written:false,mutated:false});
        }
        if let Case::GitPush(case)=case {
            let f=git_push::Fixture::capture(&root,uid,case)?;
            return Ok(Self{root,uid,root_identity:f.root_identity(),app_identity:Some(f.app()),untouched:None,
                ignore:f.ignore(),config:Some(f.config()),release:Some(f.release()),ios:None,project_fields:None,recovery:None,
                local_edits:None,checks:None,identity:None,tools:None,git_fetch:None,git_push:Some(f),git_upstream:None,git_cli:None,written:false,mutated:false});
        }
        if let Case::GitFetch(case)=case {
            let f=git_fetch::Fixture::capture(&root,uid,case)?;
            return Ok(Self{root,uid,root_identity:f.root_identity(),app_identity:Some(f.app()),untouched:None,
                ignore:f.ignore(),config:Some(f.config()),release:Some(f.release()),ios:None,project_fields:None,recovery:None,
                local_edits:None,checks:None,identity:None,tools:None,git_fetch:Some(f),git_push:None,git_upstream:None,git_cli:None,written:false,mutated:false});
        }
        if let Case::ToolSetup(case)=case {
            let f=tool_setup::Fixture::capture(&root,uid,case)?;
            return Ok(Self{root,uid,root_identity:f.root_identity(),app_identity:Some(f.app()),untouched:None,
                ignore:f.ignore(),config:Some(f.config()),release:Some(f.release()),ios:None,project_fields:None,recovery:None,local_edits:None,checks:None,identity:None,tools:Some(f),git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written:false,mutated:false});
        }
        if let Case::Identity(case)=case {
            let fixture=identity::Fixture::capture(&root,uid,case)?;
            return Ok(Self {root,uid,root_identity:fixture.root_identity()?,app_identity:fixture.dir("app"),untouched:None,
                ignore:fixture.ignore()?,config:fixture.file("release/mobile-release.json"),release:fixture.dir("release"),
                ios:None,project_fields:None,recovery:None,local_edits:None,checks:None,identity:Some(fixture),tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written:false,mutated:false});
        }
        if matches!(case,Case::Checks(_)|Case::Cli) {
            let case=if let Case::Checks(c)=case{c}else{checks::Case::Offline};
            let fixture=checks::Fixture::capture(&root,uid,case)?;
            return Ok(Self {root,uid,root_identity:fixture.dir(".").ok_or(())?,app_identity:fixture.dir("app"),
                untouched:None,ignore:fixture.file(".gitignore").ok_or(())?,config:fixture.file("release/mobile-release.json"),release:fixture.dir("release"),
                ios:None,project_fields:None,recovery:None,local_edits:None,checks: Some(fixture), identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written:false,mutated:false});
        }
        if let Case::LocalEdits(case)=case {
            let fixture=local_edits::Fixture::capture(&root,uid,case)?;
            return Ok(Self { root,uid,root_identity:fixture.root_identity()?,app_identity:fixture.dir("app"),
                untouched:None,ignore:fixture.ignore()?,config:fixture.file("release/mobile-release.json"),release:fixture.dir("release"),
                ios:None,project_fields:None,recovery:None,local_edits:Some(fixture),checks: None, identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written:false,mutated:false });
        }
        if case == Case::PendingRecovery {
            let fixture = recovery::Fixture::capture(&root, uid)?;
            return Ok(Self { root, uid, root_identity: fixture.root_identity(), app_identity: None, untouched: None,
                ignore: fixture.ignore(), config: None, release: None, ios: None, project_fields: None,
                recovery: Some(fixture), local_edits: None, checks: None, identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written: false, mutated: false });
        }
        if let Case::Ios(case) = case {
            let fixture = ios::Fixture::capture(&root, uid, case)?;
            let root_identity = directory(&root, uid, 0o700, &fixture.root_entries())?;
            return Ok(Self { root, uid, root_identity, app_identity: fixture.source_identity(), untouched: None,
                ignore: fixture.ignore(), config: fixture.config(), release: fixture.release_identity(),
                ios: Some(fixture), project_fields: None, recovery: None, local_edits: None, checks: None, identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written: false, mutated: false });
        }
        if case == Case::ProjectFields {
            let fixture = project_fields::Fixture::capture(&root, uid)?;
            return Ok(Self { root, uid, root_identity: fixture.dir(".").ok_or(())?,
                app_identity: fixture.dir("app"), untouched: None, ignore: fixture.file(".gitignore").ok_or(())?,
                config: fixture.file("release/mobile-release.json"), release: fixture.dir("release"),
                ios: None, project_fields: Some(fixture), recovery: None, local_edits: None, checks: None, identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written: false, mutated: false });
        }
        let saved = case == Case::NoopStale || matches!(case,Case::Vault(vault::Case::UploadKey(_)));
        let root_identity = directory(&root, uid, 0o700, if saved {
            &[".gitignore", "app", "keep.txt", "release", "version.properties"]
        } else { &[".gitignore", "app", "keep.txt", "version.properties"] })?;
        let app_identity = directory(&root.join("app"), uid, 0o700, &["build.gradle.kts"])?;
        let untouched = [file_fact(&root.join("app/build.gradle.kts"), SOURCE, uid)?,
            file_fact(&root.join("version.properties"), VERSION, uid)?, file_fact(&root.join("keep.txt"), KEEP, uid)?];
        let ignore = file_fact(&root.join(".gitignore"), &Self::ignore_bytes(saved, false), uid)?;
        let (config, release) = if saved { (Some(file_fact(&root.join("release/mobile-release.json"), CONFIG, uid)?),
            Some(directory(&root.join("release"), uid, 0o755, &["mobile-release.json"])?)) } else { (None, None) };
        Ok(Self { root, uid, root_identity, app_identity: Some(app_identity), untouched: Some(untouched), ignore, config, release,
            ios: None, project_fields: None, recovery: None, local_edits: None, checks: None, identity: None,tools:None,git_fetch:None,git_push:None,git_upstream:None,git_cli:None,written: false, mutated: false })
    }
    fn verify(&self, saved: bool) -> Result<(), ()> {
        // Tool fixtures are verified outside Record on the SAME relay, not
        // through the unrelated config-save fixture branch below.
        if self.tools.is_some()||self.git_fetch.is_some()||self.git_push.is_some()||self.git_upstream.is_some()||self.git_cli.is_some() {return Err(());}
        if let Some(fixture)=&self.identity{return fixture.verify(&self.root,self.uid);}
        if let Some(fixture)=&self.checks{return fixture.verify(&self.root,self.uid);}
        if let Some(fixture)=&self.local_edits{return fixture.verify(&self.root,self.uid);}
        if let Some(fixture) = &self.recovery { return fixture.verify(&self.root, self.uid); }
        if let Some(fixture) = &self.project_fields { return fixture.verify(&self.root, self.uid); }
        if let Some(ios) = &self.ios {
            if directory(&self.root, self.uid, 0o700, &ios.root_entries())?[..5] != self.root_identity[..5] { return Err(()); }
            return ios.verify(&self.root, self.uid);
        }
        let root = directory(&self.root, self.uid, 0o700, if saved { &[".gitignore", "app", "keep.txt", "release", "version.properties"] }
            else { &[".gitignore", "app", "keep.txt", "version.properties"] })?;
        if root[..5] != self.root_identity[..5] || Some(directory(&self.root.join("app"), self.uid, 0o700, &["build.gradle.kts"])?) != self.app_identity {
            return Err(());
        }
        for ((path, bytes), original) in [("app/build.gradle.kts", SOURCE), ("version.properties", VERSION), ("keep.txt", KEEP)]
            .into_iter().zip(self.untouched.as_ref().ok_or(())?) {
            if &file_fact(&self.root.join(path), bytes, self.uid)? != original { return Err(()); }
        }
        if file_fact(&self.root.join(".gitignore"), &Self::ignore_bytes(saved, self.mutated), self.uid)? != self.ignore { return Err(()); }
        if saved {
            if Some(file_fact(&self.root.join("release/mobile-release.json"), CONFIG, self.uid)?) != self.config
                || Some(directory(&self.root.join("release"), self.uid, 0o755, &["mobile-release.json"])?) != self.release { return Err(()); }
        } else if self.config.is_some() || self.release.is_some() { return Err(()); }
        Ok(())
    }
    fn saved(&mut self) -> Result<(), ()> {
        if self.written || self.mutated || self.config.is_some() || self.release.is_some() { return Err(()); }
        self.ignore = file_fact(&self.root.join(".gitignore"), &Self::ignore_bytes(true, false), self.uid)?;
        self.config = Some(file_fact(&self.root.join("release/mobile-release.json"), CONFIG, self.uid)?);
        self.release = Some(directory(&self.root.join("release"), self.uid, 0o755, &["mobile-release.json"])?);
        self.verify(true)?; self.written = true; Ok(())
    }
    fn mutate_ignore(&mut self, end: Instant, failed: &AtomicBool) -> Result<(), ()> {
        let current = || !failed.load(Ordering::SeqCst) && Instant::now() < end;
        if !current() { return Err(()); }
        if self.written || self.mutated || self.config.is_none() { return Err(()); }
        self.verify(true)?;
        let path = self.root.join(".gitignore");
        if !current() { return Err(()); }
        let mut file = OpenOptions::new().read(true).append(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(&path).map_err(|_| ())?;
        let result = (|| {
            if identity(&file.metadata().map_err(|_| ())?)? != self.ignore.identity
                || identity(&std::fs::symlink_metadata(&path).map_err(|_| ())?)? != self.ignore.identity { return Err(()); }
            mrk_macos_installed_native::empty_acl(file.as_fd()).map_err(|_| ())?;
            mrk_macos_installed_native::no_xattrs(file.as_fd()).map_err(|_| ())?;
            let old = Self::ignore_bytes(true, false); let mut observed = Vec::with_capacity(old.len() + 1);
            (&mut file).take(old.len() as u64 + 1).read_to_end(&mut observed).map_err(|_| ())?;
            if observed != old || identity(&file.metadata().map_err(|_| ())?)? != self.ignore.identity { return Err(()); }
            // One fixed append to the prebound original. A partial error is
            // absorbing; never retry, restore, rename or delete its evidence.
            // The prechecks may block. Recheck THIS original endpoint at the
            // last boundary before the only write, not just at relay entry.
            if !current() { return Err(()); }
            if file.write(STALE_MARKER).map_err(|_| ())? != STALE_MARKER.len() || !current() { return Err(()); }
            file.sync_all().map_err(|_| ())?;
            if !current() { return Err(()); }
            let after = identity(&file.metadata().map_err(|_| ())?)?;
            if after[..6] != self.ignore.identity[..6] || after[6] != (old.len() + STALE_MARKER.len()) as u64
                || identity(&std::fs::symlink_metadata(&path).map_err(|_| ())?)? != after { return Err(()); }
            Ok(after)
        })();
        let closed = nix::unistd::close(std::os::fd::OwnedFd::from(file)).is_ok();
        if !closed || !current() { return Err(()); }
        let after = result?;
        let checked = file_fact(&path, &Self::ignore_bytes(true, true), self.uid)?;
        if checked.identity != after || !current() { return Err(()); }
        self.ignore = checked; self.mutated = true; self.verify(true)?;
        current().then_some(()).ok_or(())
    }
}

// The marker is set only after the selected original fixture reader returned.
// It is not finality: finish still requires the original Exit/relay/panel gates.
fn final_fixture_route(case: Case, verified: Option<Case>) -> Result<bool, ()> {
    match case {
        Case::ToolSetup(_) | Case::GitFetch(_) | Case::GitPush(_) | Case::GitUpstream =>
            (verified == Some(case)).then_some(true).ok_or(()),
        _ => verified.is_none().then_some(false).ok_or(()),
    }
}

struct Session {
    projection: EditProjection, prepare_requested: bool, prepare_returned: bool,
    review: Option<Value>, review_visible: bool, confirmation_count: u8, acknowledged: bool,
    apply_requested: bool, apply_returned: bool, finality: Option<InstalledConfigFinality>,
}
impl Session {
    fn live_review(&self) -> bool { self.projection.phase == edit::Phase::Reviewing && self.projection.review_remaining_ms > 0
        && !self.projection.apply_submitted && self.projection.native_reason == edit::NativeEditReason::None
        && self.projection.native_finality == edit::NativeFinality::Pending && self.projection.core_outcome.is_none()
        && self.prepare_returned && self.review.is_some() && self.finality.is_none() }
}
struct OpenHistory { sample: OpenInputSample, identity: IdentitySample, completion: CompletionSample, progress: Arc<OpenRelease> }
struct Record {
    step: Step, pending: Option<Pending>, evaluations: u16, attached: bool, started: bool, loaded: bool,
    bootstrap_failure: Option<BootstrapSample>,
    vault_failure: Option<vault::FailureSample>,
    upload_failure: Option<vault::upload_key::FailureSample>,
    git_read_failure: Option<GitReadFailureSample>,
    git_cli_wait: Option<GitCliWaitSample>,
    git_cli_native_progress: Option<GitCliNativeProgressHandle>,
    last_project_chooser: Option<ProjectChooserSample>,
    original_window: Option<OriginalWindowSample>,
    native_dispatch: Option<NativeDispatch>, last_panel: Option<PanelSample>, native_action: Option<NativeActionSample>,
    ax_trusted: bool, prepared_open: Option<PreparedOpenInput>, accessibility: Option<OpenInputSample>,
    open_progress: Option<Arc<OpenRelease>>,
    identity_binding: Option<IdentitySample>, completion_selection: Option<CompletionSample>,
    initial_navigation: bool, info: bool, catalog: bool, methods: usize, capability: bool,
    project_calls: u8, cancel_returned: bool, project_returned: bool, project: Option<Project>,
    functional_project_id: Option<u32>, // Actual Document::choose_project return, never an invented ID.
    project_selection: Option<ProjectSelectionSample>,
    project_witness: Option<InstalledMacProjectWitness>, picker_witness: Option<InstalledMacPickerWitness>,
    cancel_settled: bool, project_settled: bool, panel_attached: [bool; 4],
    native_actions_returned: [bool; 4], snapshot_requests: u8, snapshot_pending: bool, snapshots: u8,
    suggestion_requested: bool, suggestion: Option<Value>, validation_requested: bool, validation: bool,
    preview_requested: bool, preview: Option<Value>, requirements_requested: bool, requirements: Option<Value>,
    github_requested: bool, workflows: Option<Value>, draft_visible: bool, guidance_visible: bool,
    sessions: Vec<Session>, open_pending: bool, prepare_pending: Option<usize>, generation: Option<String>, status_revision: Option<u32>,
    review_witness: Option<InstalledMacReviewWitness>,
    keep_reviewing: bool, saved_visible: bool, noop_visible: bool, stale_visible: bool, file_readback: bool,
    quit_cancelled: bool, close_count: u8, reload_requested: bool, reload_returned: bool, reload_navigation: bool,
    loss_seen: bool, loss_settled: bool, relay_joined: bool, actual_exit: bool, originals_final: bool,
    failure_close_requested: bool, failure_quit_attempted: bool,
    ios_record: Option<ios::Record>, session_record: Option<session::Record>, project_field_record: Option<project_fields::Record>,
    vault_record: Option<vault::Record>, installation_record: Option<installation_check::Record>, recovery_record: Option<recovery::Record>, local_edits: Option<local_edits::Record>, checks: Option<checks::Record>, identity: Option<identity::Record>, tool_setup: Option<tool_setup::Record>, git_fetch:Option<git_fetch::Record>, git_push:Option<git_push::Record>, cli:Option<cli::Record>, git_upstream:Option<git_upstream::Record>, git_cli:Option<git_cli::Record>,
    panel_history: Vec<OpenHistory>, file_attached: [bool; 7], file_actions: [bool; 7],
    field_attached: [bool; project_fields::COUNT], field_actions: [bool; project_fields::COUNT],
    fixture: Fixture,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BootstrapSample {
    step: Step, attached: bool, initial_navigation: bool, started: bool, loaded: bool,
    info: bool, catalog: bool, capability: bool, methods: usize,
    reload_requested: bool, reload_navigation: bool, loss_seen: bool, original_window_admitted: Option<bool>,
}
impl BootstrapSample {
    fn from_record(r: &Record) -> Self {
        Self { step: r.step, attached: r.attached, initial_navigation: r.initial_navigation,
            started: r.started, loaded: r.loaded, info: r.info, catalog: r.catalog, capability: r.capability,
            methods: r.methods, reload_requested: r.reload_requested, reload_navigation: r.reload_navigation,
            loss_seen: r.loss_seen, original_window_admitted: r.original_window.map(|s| s.admitted) }
    }
    fn value(self) -> Value {
        json!({"source":"first-failure-record", "step":format!("{:?}", self.step), "attached":self.attached,
            "initialNavigation":self.initial_navigation, "started":self.started, "loaded":self.loaded,
            "info":self.info, "catalog":self.catalog, "capability":self.capability, "methods":self.methods,
            "reloadRequested":self.reload_requested, "reloadNavigation":self.reload_navigation,
            "lossSeen":self.loss_seen, "originalWindowAdmitted":self.original_window_admitted})
    }
}
impl Record {
    fn action_returned(&self, step: Step) -> Result<bool, &'static str> {
        match step {
            Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i))) => self.vault_record.as_ref().and_then(|v|v.upload.cli.as_ref())
                .and_then(|c|c.actions.get(i as usize)).copied().ok_or("native-step"),
            Step::ToolSetup(tool_setup::Step::Native(i)) => self.tool_setup.as_ref().and_then(|r|r.actions.get(usize::from(i))).copied().ok_or("native-step"),
            Step::Session(session::Step::Native(i)) => self.file_actions.get(usize::from(i)).copied().ok_or("native-step"),
            Step::ProjectFields(project_fields::Step::Native(i)) => self.field_actions.get(usize::from(i)).copied().ok_or("native-step"),
            _ => same_panel_action_returned(step, &self.native_actions_returned),
        }
    }
    fn project_open(&self) -> Option<(OpenInputSample, IdentitySample, CompletionSample)> {
        if let Some(original) = self.panel_history.first() {
            return Some((original.sample.reconciled(original.progress.snapshot()), original.identity, original.completion));
        }
        Some((self.open_sample()?, self.identity_binding?, self.completion_selection?))
    }
    fn retain_open(&mut self, id: u32) -> bool {
        let (Some(sample), Some(identity), Some(completion), Some(progress)) =
            (self.open_sample(), self.identity_binding, self.completion_selection, self.open_progress.as_ref()) else { return false; };
        if self.panel_history.len() >= if self.project_field_record.is_some() { 9 } else { 7 }
            || self.panel_history.iter().any(|p| p.sample.id == id)
            || self.pending.is_some() || self.prepared_open.is_some() || !sample.succeeded() || sample.id != id
            || !identity.input_bound(id) || !completion.succeeded(id) || progress.snapshot().state != "retired" { return false; }
        self.panel_history.push(OpenHistory { sample, identity, completion, progress: progress.clone() });
        self.accessibility = None; self.identity_binding = None; self.completion_selection = None; self.open_progress = None; true
    }
    fn open_sample(&self) -> Option<OpenInputSample> {
        self.accessibility.map(|sample| self.open_progress.as_ref()
            .map_or(sample, |progress| sample.reconciled(progress.snapshot())))
    }
}
// Failure-only scalar projection. No native query, receipt substitute or permission.
fn project_field_return_scope(case: Case, step: Step, id: u32) -> bool {
    case == Case::ProjectFields && matches!(step, Step::ProjectFields(project_fields::Step::Native(i))
        if project_fields::id(i) == Some(id) && project_fields::accepts(i)
            && project_fields::kind(i) == Some(mrk_macos_installed_native::PanelKind::VersionSource))
}
fn input_publication_live(progress: OpenProgress) -> bool {
    progress.requested && progress.dispatched && progress.entered && !progress.joined && !progress.retired
        && match progress.state { "entered" => !progress.returned, "returned" => progress.returned, _ => false }
}
fn input_return_time_matches(returned_at: Instant, now: Instant, end: Instant) -> bool {
    returned_at <= now && returned_at < end && now < end
}
fn received_input_sample(mut sample: OpenInputSample, progress: OpenProgress,
    body: OpenActionBody, worker_joined: bool) -> Option<OpenInputSample> {
    let native = body.native?; let report = native.report?;
    if !native.entered || body.succeeded() || report.selection_mode != sample.selection
        || !sample.prepared || !sample.requested || !sample.worker_registered || sample.report.is_some()
        || !progress.requested || !progress.dispatched || !progress.entered || !progress.returned
        || progress.joined || progress.retired || !matches!(progress.state, "returned" | "unknown") { return None; }
    sample = sample.reconciled(progress);
    sample.native_entered = Some(true);
    // Body-return timing cannot establish the still-unjoined operation's timeliness.
    sample.timely = progress.expired.then_some(false);
    sample.custody_known = Some(body.custody_known() && progress.state != "unknown");
    sample.worker_joined = worker_joined; // Actual joined handle, never receipt arrival.
    sample.report = Some(report); sample.diagnostic = Some(report.diagnostic); sample.press_timing = native.press_timing;
    sample.attempted = Some(report.attempted); sample.press_returned = Some(report.press_returned);
    sample.triggered = report.triggered;
    Some(sample)
}

#[derive(Clone, Copy)]
struct FailureSnapshot {
    source: &'static str, step: Step, pending: Option<Pending>, native_dispatch: Option<NativeDispatch>,
    input_body_admission: Option<Option<bool>>,
    bootstrap: Option<BootstrapSample>,
    vault: Option<vault::FailureSample>,
    upload: Option<vault::upload_key::FailureSample>,
    tool_service: Option<tool_setup::ServiceFailureSample>,
    git_read_failure: Option<GitReadFailureSample>,
    git_cli_wait: Option<GitCliWaitSample>,
    git_cli_native_progress: Option<GitCliNativeProgressSample>,
    git_cli_step_timing: Option<GitCliStepTimingSample>,
    dom: Option<(u16, Option<ProjectChooserSample>)>,
    original_window: Option<OriginalWindowSample>,
    last_panel: Option<PanelSample>, native_action: Option<NativeActionSample>,
    accessibility: Option<OpenInputSample>, identity_binding: Option<IdentitySample>, completion_selection: Option<CompletionSample>,
    project_selection: Option<ProjectSelectionSample>,
    field_preparation: Option<(u8,mrk_macos_installed_native::ProjectFieldPreparation,Option<mrk_macos_installed_native::VersionSourceNamePreparation>)>,
}
impl FailureSnapshot {
    fn from_record(r: &Record) -> Self {
        Self { source: "record", step: r.step, pending: r.pending, native_dispatch: r.native_dispatch, input_body_admission: None,
            bootstrap: r.bootstrap_failure, vault: r.vault_failure, upload: r.upload_failure,
            tool_service: r.tool_setup.as_ref().and_then(tool_setup::Record::service_failure),
            git_read_failure: r.git_read_failure,
            git_cli_wait: r.git_cli_wait,
            git_cli_native_progress: r.git_cli_native_progress.as_ref().map(GitCliNativeProgressHandle::snapshot),
            git_cli_step_timing: r.git_cli.as_ref().and_then(|v|v.step_timing(r.step)),
            dom: Some((r.evaluations, r.last_project_chooser)), original_window: r.original_window,
            last_panel: r.last_panel, native_action: r.native_action, accessibility: r.open_sample(), identity_binding: r.identity_binding,
            project_selection: r.project_selection, completion_selection: r.completion_selection,
            field_preparation: match r.step {
                Step::ProjectFields(project_fields::Step::Native(i) | project_fields::Step::Chosen(i)) =>
                    r.project_field_record.as_ref().and_then(|record| record.preparation_sample(i)
                        .map(|data| (i,data,record.name_preparation_sample(i)))),
                _ => None,
            } }
    }
    fn at_expiry(mut self, progress: OpenProgress) -> Self {
        // Non-accessibility fields are the original pre-arm sample, NOT fresh
        // pending/panel absence observations. The schema labels this explicitly.
        self.source = "prearm-open-progress";
        self.input_body_admission = None;
        self.dom = None; // No fresh DOM/counter observation at this cached expiry.
        self.bootstrap = None; // A pre-arm cache is not the first failure's Record sample.
        self.upload = None;
        self.vault = None; // Never attach a later original vault sample to an earlier cache.
        self.tool_service = None; // A cached panel expiry did not sample Service status.
        self.git_read_failure = None; // Cached panel DATA did not observe this ReadWait failure.
        self.git_cli_wait = None; // A pre-arm cache did not observe this original CLI poll.
        self.git_cli_native_progress = None;
        self.git_cli_step_timing = None;
        self.project_selection = None; // Never attach fresh return DATA to a pre-arm snapshot.
        self.completion_selection = None;
        self.accessibility = self.accessibility.map(|sample| sample.reconciled(progress));
        self
    }
    fn received_input(self, case: Case, flight: &OpenFlight, now: Instant, end: Instant) -> Option<Self> {
        let receipt = flight.returned.as_ref()?; let token = &flight.token;
        let sample = self.accessibility?;
        if !project_field_return_scope(case, self.step, token.id) || sample.id != token.id || sample.step != self.step
            || !sample.selection || !token.identity().selects_version_source() || !token.same(&receipt.token)
            || !input_return_time_matches(receipt.returned_at, now, end)
            || self.pending != Some(Pending::Accessibility(token.id))
            || !self.native_dispatch.is_some_and(|native| native.step == self.step && native.entered && native.returned)
            || !self.last_panel.is_some_and(|panel| panel.step == self.step && panel.id == token.id && panel.kind == "version-source")
            || !self.identity_binding.is_some_and(|identity| identity.case == case && identity.input_bound(token.id)) { return None; }
        let progress = token.progress();
        let returned = received_input_sample(sample, progress, receipt.body, flight.worker_returned.is_some())?;
        let mut snapshot = self.at_expiry(progress);
        snapshot.source = "prearm-open-return";
        snapshot.input_body_admission = Some(receipt.body.admitted);
        snapshot.accessibility = Some(returned);
        Some(snapshot)
    }
    fn press_timing(&self) -> Option<mrk_macos_installed_native::OpenPressTiming> {
        let sample = self.accessibility?; let identity = self.identity_binding?;
        let native = self.native_dispatch?; let panel = self.last_panel?;
        let step = if matches!(native.step, Step::ProjectFields(_)) { native.step } else { Step::OpenProject };
        if !identity.input_bound(sample.id) || !identity.case.accepted_id(sample.id)
            || identity.case.open_id(native.step) != Some(sample.id) || !native.entered || !native.returned
            || panel.step != native.step || panel.id != sample.id || panel.kind != identity.case.kind_name(sample.id)
            || sample.step != step || sample.selection != (panel.kind == "version-source") { return None; }
        sample.failed_press_timing()
    }
    fn frame(mut self, reason: &'static str) -> Option<Vec<u8>> {
        // Only this nested service spelling changes. Preserve the existing
        // global step/context/frame bounds, including both original wait steps.
        let step = match self.step {
            Step::ToolSetup(tool) => tool_setup::service_failure_label(tool).map(str::to_owned)
                .unwrap_or_else(|| format!("{:?}", self.step)),
            step => format!("{step:?}"),
        };
        if step.len() > 32 || !step.is_ascii() || !FAILURE_REASONS.contains(&reason) { return None; }
        if self.input_body_admission.is_some() != (self.source == "prearm-open-return")
            || self.input_body_admission.is_some() && reason != "native-default-input" { return None; }
        if self.project_selection.is_some() && (self.source != "record" || !project_selection_failure_reason(reason)
            || !matches!(self.step, Step::OpenProject | Step::ProjectSettled)) { return None; }
        if self.bootstrap.is_some() && (self.source != "record" || !bootstrap_failure_reason(reason)) { return None; }
        if self.vault.is_some_and(|sample| self.source != "record" || reason != "vault-finality-contract"
            || self.step != Step::Vault(sample.step)) { return None; }
        if self.upload.is_some() && (self.source != "record" || reason != "upload-key-expected-retention" || !matches!(self.step,Step::UploadKey(_))) {return None;}
        // Best-effort returned-status DATA cannot suppress or relabel another
        // winning first failure. A mismatched sample is omitted, not accepted.
        self.tool_service = self.tool_service.filter(|sample| self.source == "record" && reason == "tool-setup-original-contract"
            && matches!(self.step, Step::ToolSetup(step) if sample.matches(step)));
        self.git_read_failure = self.git_read_failure.filter(|sample| self.source == "record"
            && self.step == sample.step && git_read_failure_reason(self.step) == Some(reason));
        // Last pending-poll DATA belongs only to this step's winning deadline.
        // It is neither the first failure instant nor return/finality evidence.
        self.git_cli_wait = self.git_cli_wait.filter(|sample| self.source == "record"
            && reason == "observer-deadline" && self.step == sample.step
            && matches!(self.step, Step::GitCli(git_cli::Step::Prepared | git_cli::Step::Terminal)));
        self.git_cli_native_progress = self.git_cli_native_progress.filter(|sample| self.source=="record"
            && reason=="observer-deadline" && self.step==sample.step);
        self.git_cli_step_timing = self.git_cli_step_timing.filter(|sample| self.source=="record"
            && matches!(reason,"observer-deadline"|"git-cli-original-contract")
            && self.step==sample.step && matches!(self.step,Step::GitCli(_)));
        let mut frame = format!("MRK_MACOS_AQUA_FAILURE_STEP={step}\nMRK_MACOS_AQUA_FAILURE_REASON={reason}\nMRK_MACOS_AQUA_FAILURE_CONTEXT=").into_bytes();
        let tail = b"\nMRK_MACOS_AQUA=failed\n";
        let context = bounded_failure_context(failure_context(&self), self.press_timing(), frame.len().checked_add(tail.len())?)?;
        frame.extend_from_slice(&context); frame.extend_from_slice(tail);
        (frame.len() <= 8448).then_some(frame)
    }
}
fn press_diagnostic_value(timing: mrk_macos_installed_native::OpenPressTiming) -> Option<Value> {
    if !(1..=100_000_000).contains(&timing.installed_allowance_ns) { return None; }
    // AX did not acknowledge success; actual effect is unknown. These are
    // existing permit/return-admission samples, not pure IPC time or a receipt.
    Some(json!({"acknowledgment":"not-acknowledged","effect":"unknown",
        "installedAllowanceNs":timing.installed_allowance_ns.to_string(),
        "lastPermitToReturnAdmissionNs":timing.last_permit_to_return_admission_ns.map(|ns| ns.to_string())}))
}
fn bounded_failure_context(mut value: Value, timing: Option<mrk_macos_installed_native::OpenPressTiming>,
    overhead: usize) -> Option<Vec<u8>> {
    let fits = |bytes: &[u8]| overhead.checked_add(bytes.len()).is_some_and(|total| total <= 8448);
    // The optional finite read sample cannot consume the original frame's
    // room. Serialize the unchanged context first and retain it on overflow.
    let git_read_failure = value.as_object_mut().and_then(|fields| fields.remove("gitReadFailure"));
    let git_cli_wait = value.as_object_mut().and_then(|fields| fields.remove("gitCliWait"));
    let git_cli_native_progress = value.as_object_mut().and_then(|fields| fields.remove("gitCliNativeProgress"));
    let git_cli_step_timing = value.as_object_mut().and_then(|fields| fields.remove("gitCliStepTiming"));
    let identity_failure = value.get_mut("toolService").and_then(Value::as_object_mut)
        .and_then(|fields| fields.remove("identityFailure"));
    let mut baseline = edit::bounded(&value, 8192).ok()?;
    if !baseline.is_ascii() || !fits(&baseline) { return None; }
    if let Some(sample) = git_read_failure {
        value["gitReadFailure"] = sample;
        if let Some(bytes) = edit::bounded(&value, 8192).ok().filter(|bytes| bytes.is_ascii() && fits(bytes)) {
            baseline = bytes;
        } else if let Some(fields) = value.as_object_mut() {
            fields.remove("gitReadFailure");
        }
    }
    if let Some(sample) = git_cli_wait {
        value["gitCliWait"] = sample;
        if let Some(bytes) = edit::bounded(&value, 8192).ok().filter(|bytes| bytes.is_ascii() && fits(bytes)) {
            baseline = bytes;
        } else if let Some(fields) = value.as_object_mut() {
            fields.remove("gitCliWait");
        }
    }
    if let Some(sample)=git_cli_native_progress {
        value["gitCliNativeProgress"]=sample;
        if let Some(bytes)=edit::bounded(&value,8192).ok().filter(|bytes|bytes.is_ascii() && fits(bytes)) {baseline=bytes;}
        else if let Some(fields)=value.as_object_mut() {fields.remove("gitCliNativeProgress");}
    }
    // The optional identity substage must never hide the original returned
    // Service status or failure frame when either unchanged bound is full.
    if let Some(sample) = identity_failure {
        value["toolService"]["identityFailure"] = sample;
        if let Some(bytes) = edit::bounded(&value, 8192).ok().filter(|bytes| bytes.is_ascii() && fits(bytes)) {
            baseline = bytes;
        } else if let Some(fields) = value.get_mut("toolService").and_then(Value::as_object_mut) {
            fields.remove("identityFailure");
        }
    }
    // Serialize baseline FIRST. Optional DATA can cost at most165 context
    // bytes and one additional8192B buffer, never the original failure frame.
    // Preserve every original optional field's priority and bounded baseline.
    // The last DATA addition uses the same context/frame limits and one more
    // bounded serialization; overflow returns the complete original baseline.
    let finish = |mut value: Value, baseline: Vec<u8>| {
        if let Some(sample) = git_cli_step_timing {
            value["gitCliStepTiming"] = sample;
            return Some(edit::bounded(&value,8192).ok()
                .filter(|bytes|bytes.is_ascii() && fits(bytes)).unwrap_or(baseline));
        }
        Some(baseline)
    };
    let Some(diagnostic) = timing.and_then(press_diagnostic_value) else { return finish(value,baseline); };
    let Some(accessibility) = value.get_mut("accessibility").and_then(Value::as_object_mut) else { return finish(value,baseline); };
    if accessibility.contains_key("pressDiagnostic") { return finish(value,baseline); }
    accessibility.insert("pressDiagnostic".into(), diagnostic);
    let baseline = edit::bounded(&value,8192).ok().filter(|bytes|bytes.is_ascii() && fits(bytes)).unwrap_or(baseline);
    finish(value,baseline)
}
fn failure_context(r: &FailureSnapshot) -> Value {
    let pending = r.pending.map(|pending| {
        let (kind, step) = match pending {
            Pending::Dom(original) => ("dom", Some(original.step)), Pending::Native(step) => ("native", Some(step)),
            Pending::Accessibility(_) => ("accessibility", Some(r.accessibility.map_or(Step::OpenProject, |s| s.step))),
            Pending::Close(step) => ("close", Some(step)), Pending::Reload => ("reload", None),
            Pending::FailureClose => ("failure-close", None),
        };
        json!({"kind":kind, "step":step.map(|step| format!("{step:?}"))})
    });
    // Only the last regular native-step dispatch/sample, not a history. These
    // body-return flags do not describe AppKit completion or cleanup/finality.
    let native = r.native_dispatch.map(|native| json!({"step":format!("{:?}", native.step),
        "entered":native.entered, "returned":native.returned}));
    let panel = r.last_panel.map(|panel| json!({"step":format!("{:?}", panel.step),
        "id":panel.id, "kind":panel.kind, "parentPresent":panel.parent_present, "panelPresent":panel.panel_present,
        "parentReferencesPanel":panel.parent_references_panel, "panelReferencesParent":panel.panel_references_parent,
        "panelVisible":panel.panel_visible, "directoryBound":panel.directory_bound,
        "directoryReturned":panel.directory_returned, "directoryReady":panel.directory_ready,
        "directoryReadiness":panel.directory_readiness, "waitLocation":panel.wait_location}));
    let action = r.native_action.map(|action| json!({"step":format!("{:?}", action.step), "id":action.id,
        "action":action.diagnostic.action, "domain":action.diagnostic.domain,
        "site":action.diagnostic.site, "error":action.diagnostic.error}));
    let mut value = json!({"snapshotSource":r.source,"pending":pending, "nativeHandler":native, "lastPanel":panel, "nativeAction":action,
        "originalWindow":r.original_window.map(OriginalWindowSample::value),
        "accessibility":r.accessibility.map(OpenInputSample::value),
        "accessibilityBinding":r.identity_binding.map(IdentitySample::value)});
    if let Some((evaluations, chooser)) = r.dom {
        value["dom"] = json!({"evaluations":evaluations, "lastProjectChooser":chooser.map(ProjectChooserSample::value)});
    }
    // Only this nested sample belongs to the first failure. The rest of this
    // context still describes the later report snapshot, not that earlier time.
    if let Some(sample) = r.bootstrap { value["bootstrap"] = sample.value(); }
    if let Some(sample) = r.vault { value["vault"] = sample.value(); }
    if let Some(sample) = r.upload { value["uploadKey"] = sample.value(); }
    if let Some(sample) = r.tool_service { value["toolService"] = sample.value(); }
    if let Some(sample) = r.git_read_failure { value["gitReadFailure"] = sample.value(); }
    if let Some(sample) = r.git_cli_wait { value["gitCliWait"] = sample.value(); }
    if let Some(sample)=r.git_cli_native_progress {value["gitCliNativeProgress"]=sample.value();}
    if let Some(sample)=r.git_cli_step_timing {value["gitCliStepTiming"]=sample.value();}
    if let Some(completion) = r.completion_selection { value["completionSelection"] = completion.value(); }
    if let Some(selection) = r.project_selection { value["projectSelection"] = selection.value(); }
    if let Some(admitted) = r.input_body_admission { value["inputBodyAdmission"] = json!(admitted); }
    if let Some((i,data,name)) = r.field_preparation {
        value["projectFieldPreparation"] = json!({"operationId":project_fields::id(i),"kind":project_fields::kind_name(i),
            "returned":true,"result":data.result,"facts":data.facts,"fileFilter":file_filter_value(data.file_filter),
            "nameFieldPreparation":name.map(|name| json!({"returned":true,"result":name.result,"facts":name.facts}))});
    }
    value
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagnosticReturn { Stopped, Written, OutputFailed, ChannelClosed, Panicked }
struct DiagnosticOwner {
    handle: Option<std::thread::JoinHandle<DiagnosticReturn>>, returned: Option<DiagnosticReturn>,
}
struct DiagnosticWriter {
    sender: std::sync::mpsc::SyncSender<Option<Vec<u8>>>,
    // Open=0, frame claimed=1, Stop claimed=2, refused handoff=3. Terminal
    // choices never reopen; successful try_send is submission, not delivery.
    claim: AtomicU8, owner: Mutex<DiagnosticOwner>,
}
impl DiagnosticWriter {
    fn new() -> Result<Self, ()> {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Option<Vec<u8>>>(1);
        let handle = std::thread::Builder::new().name("mrk-aqua-report".into()).spawn(move || {
            // Only immutable bounded DATA and this diagnostic receiver cross
            // into the writer. Sink locks/I/O never touch relay/action custody.
            match receiver.recv() {
                Ok(Some(frame)) => {
                    let mut out = std::io::stderr().lock();
                    if out.write_all(&frame).and_then(|_| out.flush()).is_ok() { DiagnosticReturn::Written }
                    else { DiagnosticReturn::OutputFailed }
                },
                Ok(None) => DiagnosticReturn::Stopped,
                Err(_) => DiagnosticReturn::ChannelClosed,
            }
        }).map_err(|_| ())?;
        // No fallible allocation or user callback after spawn and before the
        // actual handle is registered in its original owner.
        Ok(Self { sender, claim: AtomicU8::new(0), owner: Mutex::new(DiagnosticOwner { handle: Some(handle), returned: None }) })
    }
    fn available(&self) -> bool { self.claim.load(Ordering::SeqCst) == 0 }
    fn submit(&self, frame: Option<Vec<u8>>) {
        let frame = frame.filter(|frame| frame.len() <= 8448 && frame.is_ascii());
        let choice = if frame.is_some() { 1 } else { 3 };
        if self.claim.compare_exchange(0, choice, Ordering::SeqCst, Ordering::SeqCst).is_err() { return; }
        // Refused frame construction makes this sole message Stop, not a
        // second report/fallback. Output remains truthfully unreported.
        if self.sender.try_send(frame).is_err() {
            self.claim.store(3, Ordering::SeqCst);
        }
    }
    fn finish(&self, end: Instant) -> Option<DiagnosticReturn> {
        if self.claim.compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            && self.sender.try_send(None).is_err() { self.claim.store(3, Ordering::SeqCst); }
        let Ok(mut owner) = self.owner.try_lock() else { return None; };
        if owner.returned.is_some() { return owner.returned; }
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return None; } // Actual handle remains owned.
            if owner.handle.as_ref()?.is_finished() { break; }
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
        }
        let returned = match owner.handle.take()?.join() {
            Ok(returned) => returned,
            Err(payload) => { std::mem::forget(payload); DiagnosticReturn::Panicked },
        };
        owner.returned = Some(returned); // Actual result, including error/partial output.
        Some(returned) // Caller must recheck the SAME endpoint after actual join.
    }
}
pub(crate) struct Observation {
    // Only the original relay owns this lock; main never acquires it. Unknown
    // retains the exact receiver/token/owners here past the finite wait.
    open_custody: Mutex<Option<OpenFlight>>,
    case: Case, main: ThreadId, end: Instant, project_path: PathBuf, input_paths: Vec<PathBuf>, field_paths: Vec<PathBuf>, base: Value,
    recovery: Option<Arc<recovery::Control>>, ios: Option<Arc<ios::Control>>, project_fields: Option<Arc<project_fields::Control>>, vault: Option<Arc<vault::Control>>,
    tool_setup: Option<Arc<tool_setup::Control>>,
    git_fetch:Option<Arc<git_fetch::Control>>,
    git_push:Option<Arc<git_push::Control>>,
    git_upstream:Option<Arc<git_upstream::Control>>,
    git_cli:Option<Arc<git_cli::Control>>,
    failed: AtomicBool, failure_reason: AtomicU8, diagnostic: DiagnosticWriter, record: Mutex<Record>,
}
impl Observation {
    fn new(case: Case, fixture: Fixture) -> Result<Self, ()> {
        let local_config=if let Case::Identity(c)=case{Some(identity::config(c))}else if let Case::Checks(c)=case{Some(checks::config(c)?)}else if let Case::LocalEdits(c)=case{Some(local_edits::config(c)?)}else{None};
        let base = crate::protocol::strict_json(if let Some(bytes)=local_config.as_deref(){bytes}else if let Case::Ios(case) = case { ios::config(case) } else { CONFIG }).map_err(|_| ())?;
        let started = Instant::now();
        let cli=if case==Case::Cli{Some(cli::Record::new(&fixture.root,fixture.uid)?)}else{None};
        let end = started + Duration::from_secs(if case==Case::Cli{cli::SECONDS}else if matches!(case,Case::GitCli(_)){git_cli::SECONDS}else if case==Case::GitUpstream{git_upstream::SECONDS}else if matches!(case,Case::GitPush(_)){git_push::SECONDS}else if matches!(case,Case::GitFetch(_)){git_fetch::SECONDS}else if let Case::ToolSetup(c)=case{c.seconds()}else if let Case::Identity(c)=case{c.seconds()}else if let Case::Checks(c)=case { c.seconds() } else if let Case::LocalEdits(c)=case { c.seconds() } else if case == Case::Ios(ios::Case::RecoveryPending) { 515 } else if case == Case::PendingRecovery || matches!(case, Case::Ios(c) if !c.input_only()) { 315 } else if matches!(case, Case::Vault(vault::Case::UploadKey(_))) { 480 } else if matches!(case, Case::Vault(_)) { 120 } else if case == Case::Installation { 80 } else { 45 });
        let ios = if let Case::Ios(case) = case { Some(ios::Control::new(case)) } else { None };
        let project_fields = (case == Case::ProjectFields).then(project_fields::Control::new);
        let recovery = (case == Case::PendingRecovery).then(recovery::Control::new);
        let project_path = fixture.root.clone();
        let vault = if let Case::Vault(c) = case { Some(vault::Control::new(c, &project_path, fixture.uid)?) } else { None };
        let tool_setup=if let Case::ToolSetup(c)=case{Some(tool_setup::Control::new(c,&project_path,fixture.uid)?)}else{None};
        let git_fetch=if let Case::GitFetch(c)=case{Some(git_fetch::Control::new(c,&project_path,fixture.uid)?)}else{None};
        let git_cli=if let Case::GitCli(c)=case{Some(git_cli::Control::new(&project_path,fixture.uid,c)?)}else{None};
        let git_cli_record=if let Case::GitCli(c)=case{Some(git_cli::Record::new(&project_path,fixture.uid,c)?)}else{None};
        let git_upstream=if case==Case::GitUpstream{Some(git_upstream::Control::new(&project_path,fixture.uid)?)}else{None};
        let git_push=if let Case::GitPush(c)=case{Some(git_push::Control::new(c,&project_path,fixture.uid)?)}else{None};
        let input_paths = if let Case::Ios(c) = case { session::targets(&project_path, c).ok_or(())? } else { Vec::new() };
        let field_paths = if case == Case::ProjectFields { project_fields::targets(&project_path).ok_or(())? } else { Vec::new() };
        let mut vault_record=matches!(case,Case::Vault(_)).then(vault::Record::default);
        if backup_cli::selected(case) { vault_record.as_mut().ok_or(())?.upload.cli=Some(backup_cli::Record::new(&fixture.root,fixture.uid,vault.as_deref().ok_or(())?)?); }
        let tool_record = if let Case::ToolSetup(c)=case {Some(tool_setup::Record::new(c,&project_path,fixture.uid)?)}else{None};
        let record = Mutex::new(Record {
                step: Step::Bootstrap, pending: None, evaluations: 0, attached: false, started: false, loaded: false,
                bootstrap_failure: None, vault_failure: None, upload_failure: None, git_read_failure: None, git_cli_wait: None, git_cli_native_progress: None,
                last_project_chooser: None, original_window: None,
                native_dispatch: None, last_panel: None, native_action: None,
                ax_trusted: false, prepared_open: None, accessibility: None, open_progress: None, identity_binding: None, completion_selection: None,
                initial_navigation: false, info: false, catalog: false, methods: 0, capability: false,
                project_calls: 0, cancel_returned: false, project_returned: false, project: None,
                functional_project_id: None,
                project_selection: None,
                project_witness: None, picker_witness: None,
                cancel_settled: false, project_settled: false, panel_attached: [false; 4],
                native_actions_returned: [false; 4], snapshot_requests: 0, snapshot_pending: false, snapshots: 0,
                suggestion_requested: false, suggestion: None, validation_requested: false, validation: false,
                preview_requested: false, preview: None, requirements_requested: false, requirements: None,
                github_requested: false, workflows: None, draft_visible: false, guidance_visible: false,
                sessions: Vec::with_capacity(2), open_pending: false, prepare_pending: None, generation: None, status_revision: None,
                review_witness: None,
                keep_reviewing: false, saved_visible: false, noop_visible: false, stale_visible: false, file_readback: false,
                quit_cancelled: false, close_count: 0, reload_requested: false, reload_returned: false, reload_navigation: false,
                loss_seen: false, loss_settled: false, relay_joined: false, actual_exit: false, originals_final: false,
                failure_close_requested: false, failure_quit_attempted: false,
                ios_record: if let Case::Ios(c) = case { (!c.input_only()).then(|| ios::Record::new(c)) } else { None },
                session_record: ios.as_ref().filter(|c| c.case.inputs()).map(|c| session::Record::new(c.case)),
                project_field_record: (case == Case::ProjectFields).then(project_fields::Record::new),
                vault_record,
                installation_record: (case == Case::Installation).then(installation_check::Record::default),
                recovery_record: (case == Case::PendingRecovery).then(recovery::Record::default),
                local_edits: if let Case::LocalEdits(c)=case{Some(local_edits::Record::new(c))}else{None},
                checks: if let Case::Checks(c)=case{Some(checks::Record::new(c,started))}else{None},
                identity: if let Case::Identity(c)=case{Some(identity::Record::new(c))}else{None},
                tool_setup: tool_record,
                git_fetch:git_fetch.as_ref().map(|_|git_fetch::Record::default()),
                git_push:git_push.as_ref().map(|_|git_push::Record::default()), cli,
                git_upstream:git_upstream.as_ref().map(|_|git_upstream::Record::default()),git_cli:git_cli_record,
                panel_history: Vec::new(), file_attached: [false;7], file_actions: [false;7],
                field_attached: [false;project_fields::COUNT], field_actions: [false;project_fields::COUNT], fixture,
            });
        let diagnostic = DiagnosticWriter::new()?; // All fallible setup precedes spawn/registration.
        Ok(Self { open_custody: Mutex::new(None), case, main: std::thread::current().id(), end,
            project_path, input_paths, field_paths, base, ios, project_fields, vault, recovery, tool_setup,git_fetch,git_push,git_upstream,git_cli,
            failed: AtomicBool::new(false), failure_reason: AtomicU8::new(0), diagnostic, record })
    }
    fn fail(&self) { self.fail_with("observer-invariant"); }
    fn fail_with(&self, reason: &'static str) { latch_failure(&self.failure_reason, &self.failed, reason); }
    fn fail_git_read_wait(&self, r: &mut Record, reason: &'static str, sample: GitReadFailureSample) {
        latch_git_read_failure(&self.failure_reason, &self.failed, &mut r.git_read_failure, r.step, reason, sample);
    }
    fn fail_git_read_missing(&self, step: Step, reason: &'static str) {
        // Missing-operation previously failed before acquiring Record. A
        // diagnostic may use its available guard, never wait or replace that
        // first contract failure with a diagnostic lock error.
        if let Ok(mut r) = self.record.try_lock() {
            self.fail_git_read_wait(&mut r, reason, GitReadFailureSample::capture(step, None, GitReadCheck::MissingOperation, None));
        } else { self.fail_with(reason); }
    }
    fn fail_bootstrap(&self, r: &mut Record, reason: &'static str) {
        let sample = BootstrapSample::from_record(r);
        latch_bootstrap(&self.failure_reason, &self.failed, &mut r.bootstrap_failure, reason, sample);
    }
    fn record(&self) -> Option<MutexGuard<'_, Record>> {
        match self.record.lock() { Ok(r) => Some(r), Err(_) => { self.fail_with("observer-record-unavailable"); None } }
    }
    pub(super) fn timely(&self) -> bool {
        if self.failed.load(Ordering::SeqCst) { return false; }
        if Instant::now() >= self.end { self.fail_with("observer-deadline"); false } else { true }
    }
    pub(super) fn open_identity_scope(&self, id: u32, kind: mrk_macos_installed_native::PanelKind) -> bool {
        if backup_cli::selected(self.case) && matches!(id,6|10|13) {
            return self.vault.as_ref().is_some_and(|c|c.upload.cli.target(id,kind).is_some()
                && c.observation().is_some() && !c.completed());
        }
        if let Some(i)=self.case.tool_index(id) {
            return self.case.tool_kind(i)==Some(kind) && self.tool_setup.as_ref().is_some_and(|c|c.target(i).is_some() && c.observation().is_some() && !c.completed());
        }
        // The real command can construct before the ChooseProject DOM return.
        // Immutable case/id only: no step/project_calls/acknowledgement race.
        match kind {
            mrk_macos_installed_native::PanelKind::Project => !matches!(self.case, Case::PickerLoss | Case::Installation) && id == self.case.selected_id(),
            mrk_macos_installed_native::PanelKind::File => self.case.file_index(id).is_some_and(|i| self.case.input_accepted(i)),
            mrk_macos_installed_native::PanelKind::VersionSource
                | mrk_macos_installed_native::PanelKind::IosProject | mrk_macos_installed_native::PanelKind::IosWorkspace
                | mrk_macos_installed_native::PanelKind::MetadataRoot => self.case.field_index(id).is_some_and(|i|
                    project_fields::accepts(i) && project_fields::kind(i) == Some(kind)),
            mrk_macos_installed_native::PanelKind::Quit | mrk_macos_installed_native::PanelKind::EvidenceFolder
                | mrk_macos_installed_native::PanelKind::PublicImages | mrk_macos_installed_native::PanelKind::AndroidJdk
                | mrk_macos_installed_native::PanelKind::AndroidSdk | mrk_macos_installed_native::PanelKind::AndroidGradle
                | mrk_macos_installed_native::PanelKind::ArtifactAab
                | mrk_macos_installed_native::PanelKind::ArtifactIpa
                | mrk_macos_installed_native::PanelKind::ArtifactArchive
                | mrk_macos_installed_native::PanelKind::ArtifactDsyms
                | mrk_macos_installed_native::PanelKind::GitHubAuthExecutable
                | mrk_macos_installed_native::PanelKind::EncryptedBackup
                | mrk_macos_installed_native::PanelKind::RecoveryCode
                | mrk_macos_installed_native::PanelKind::EncryptedDestination
                | mrk_macos_installed_native::PanelKind::RecoveryDestination => false,
        }
    }
    pub(super) fn open_identity_target(&self, id: u32, kind: mrk_macos_installed_native::PanelKind) -> Option<&Path> {
        if !self.open_identity_scope(id, kind) { return None; }
        if backup_cli::selected(self.case) && matches!(id,6|10|13) {return self.vault.as_ref()?.upload.cli.target(id,kind);}
        if let Some(i)=self.case.tool_index(id) {return self.tool_setup.as_ref()?.target(i);}
        match kind {
            mrk_macos_installed_native::PanelKind::Project => Some(self.project_path.as_path()),
            mrk_macos_installed_native::PanelKind::File => self.input_paths.get(usize::from(self.case.file_index(id)?)).map(PathBuf::as_path),
            mrk_macos_installed_native::PanelKind::VersionSource
                | mrk_macos_installed_native::PanelKind::IosProject | mrk_macos_installed_native::PanelKind::IosWorkspace
                | mrk_macos_installed_native::PanelKind::MetadataRoot => self.field_paths.get(usize::from(self.case.field_index(id)?)).map(PathBuf::as_path),
            mrk_macos_installed_native::PanelKind::Quit | mrk_macos_installed_native::PanelKind::EvidenceFolder
                | mrk_macos_installed_native::PanelKind::PublicImages | mrk_macos_installed_native::PanelKind::AndroidJdk
                | mrk_macos_installed_native::PanelKind::AndroidSdk | mrk_macos_installed_native::PanelKind::AndroidGradle
                | mrk_macos_installed_native::PanelKind::ArtifactAab
                | mrk_macos_installed_native::PanelKind::ArtifactIpa
                | mrk_macos_installed_native::PanelKind::ArtifactArchive
                | mrk_macos_installed_native::PanelKind::ArtifactDsyms
                | mrk_macos_installed_native::PanelKind::GitHubAuthExecutable
                | mrk_macos_installed_native::PanelKind::EncryptedBackup
                | mrk_macos_installed_native::PanelKind::RecoveryCode
                | mrk_macos_installed_native::PanelKind::EncryptedDestination
                | mrk_macos_installed_native::PanelKind::RecoveryDestination => None,
        }
    }
    pub(super) fn completion_returned(&self, id: u32, returned: mrk_macos_installed_native::CompletionReturn) {
        // Adapter's SAME original poll/tick returned, including Err, and all
        // native/PANEL/GuiFacts guards are gone before this Record publication.
        let Some(mut r) = self.record() else { return; };
        let timely = Instant::now() < self.end;
        if let Err(reason) = publish_completion(&mut r.completion_selection, self.case, id, returned, timely) {
            self.fail_with(reason); return;
        }
        if !timely { self.fail_with("observer-deadline"); }
        else if returned.facts.is_none() { self.fail_with("native-completion-data"); }
        else if matches!(returned.poll_result, "error" | "invalid-return")
            || returned.facts.is_some_and(|f| f.native_unknown || f.duplicate) { self.fail_with("native-completion-unknown"); }
        else if returned.poll_result != "responded" { self.fail_with("native-completion-data"); }
        // Known wrong/empty/multiple/disagreeing URLs do not change ordinary
        // callback/cleanup. Preserve a wrong-path Project result's first reason;
        // the separate ProjectSettled/final gates below still forbid success.
    }
    pub(super) fn identity_start_returned(&self, id: u32, actual_kind: mrk_macos_installed_native::PanelKind, returned: mrk_macos_installed_native::IdentityStartReturn) {
        let Some(mut r) = self.record() else { return; };
        let Some(configuration) = returned.configuration else { self.fail_with("native-default-binding"); return; };
        let kind = if backup_cli::selected(self.case) && backup_cli::panel_index(id,actual_kind).is_some() {
            if configuration.file_panel!=matches!(actual_kind,mrk_macos_installed_native::PanelKind::EncryptedBackup|mrk_macos_installed_native::PanelKind::RecoveryCode) {self.fail_with("native-default-binding");return;}
            actual_kind
        } else if let Some(i)=self.case.tool_index(id) {
            if configuration.file_panel {self.fail_with("native-default-binding");return;}
            let Some(kind)=self.case.tool_kind(i) else {self.fail_with("native-default-binding");return;};kind
        } else if let Some(i) = self.case.field_index(id) {
            if configuration.file_panel { self.fail_with("native-default-binding"); return; }
            let Some(kind) = project_fields::kind(i) else { self.fail_with("native-default-binding"); return; }; kind
        } else if configuration.file_panel { mrk_macos_installed_native::PanelKind::File } else { mrk_macos_installed_native::PanelKind::Project };
        if kind!=actual_kind || !self.open_identity_scope(id, kind) || r.identity_binding.is_some() {
            self.fail_with("native-default-custody"); return;
        }
        r.identity_binding = Some(IdentitySample { case: self.case, id, start_result: returned.result, configuration,
            binding: None });
        // Saved original-return DATA precedes this latch/one-shot report. A
        // previous failure stays absorbing; none of this grants finality.
        if !returned.succeeded() { self.fail_with("native-default-binding"); }
    }
    fn report_failure(&self) {
        if !self.failed.load(Ordering::SeqCst) || !self.diagnostic.available() { return; }
        let Some(reason) = first_failure_reason(&self.failure_reason) else { return; };
        let Ok(r) = self.record.try_lock() else { return; };
        // This reason is latched only after the original action body returns.
        // Let its matching Record publication precede the one-shot report;
        // unrelated failures still report truthful unknown/nonreturned DATA.
        if (matches!(reason, "adapter-native-action" | "native-default-binding")
                || matches!(r.step, Step::ProjectFields(project_fields::Step::Native(_)))
                    && matches!(reason, "adapter-native-observation" | "project-fields-original-contract"))
            && r.pending == Some(Pending::Native(r.step))
            && r.native_dispatch.is_some_and(|native| native.step == r.step && native.entered && !native.returned) {
            return;
        }
        // Only this live original's publication gap may defer the generic frame.
        // Queued/no-GO/spawn errors, Unknown and the original endpoint never wait.
        if reason == "native-default-input" && Instant::now() < self.end && r.prepared_open.is_none()
            && r.accessibility.is_some_and(|sample| project_field_return_scope(self.case, r.step, sample.id)
                && r.pending == Some(Pending::Accessibility(sample.id)) && sample.step == r.step && sample.selection
                && sample.prepared && sample.requested && sample.worker_registered && sample.report.is_none()
                && sample.native_entered.is_none()
                && r.native_dispatch.is_some_and(|native| native.step == r.step && native.entered && native.returned)
                && r.identity_binding.is_some_and(|identity| identity.case == self.case && identity.input_bound(sample.id)))
            && r.open_progress.as_ref().is_some_and(|progress| input_publication_live(progress.snapshot())) { return; }
        let snapshot = FailureSnapshot::from_record(&r); drop(r);
        self.diagnostic.submit(snapshot.frame(reason));
    }
    fn report_expiry(&self, snapshot: FailureSnapshot, progress: OpenProgress) {
        if !self.failed.load(Ordering::SeqCst) || !self.diagnostic.available() { return; }
        if let Some(reason) = first_failure_reason(&self.failure_reason) {
            self.diagnostic.submit(snapshot.at_expiry(progress).frame(reason));
        }
    }
    fn report_open_return(&self, flight: &OpenFlight, expiry: bool) {
        if !self.failed.load(Ordering::SeqCst) || !self.diagnostic.available() { return; }
        if first_failure_reason(&self.failure_reason) == Some("native-default-input") {
            if let Some(snapshot) = flight.baseline.received_input(self.case, flight, Instant::now(), self.end) {
                self.diagnostic.submit(snapshot.frame("native-default-input"));
                return; // A refused/oversized frame still spends the same one-shot writer.
            }
        }
        if expiry { self.report_expiry(flight.baseline, flight.token.progress()); }
    }
    pub(super) fn attach(&self, _: &Supervisor) -> Result<(), BridgeError> {
        let Some(mut r) = self.record() else { return Err(BridgeError::cleanup_unknown()); };
        if std::thread::current().id() != self.main {
            self.fail_bootstrap(&mut r, "bootstrap-attach-thread"); return Err(BridgeError::invalid());
        }
        if r.attached { self.fail_bootstrap(&mut r, "bootstrap-attach-duplicate"); return Err(BridgeError::invalid()); }
        if !self.timely() { self.fail(); return Err(BridgeError::invalid()); }
        r.attached = true; Ok(())
    }
    pub(super) fn observe_original_window(&self, window: &tauri::Window) {
        if std::thread::current().id() != self.main || !mrk_macos_installed_native::main_thread() {
            self.fail_with("native-wrong-thread"); return;
        }
        if !self.timely() { return; }
        {
            let Some(r) = self.record() else { return; };
            if !original_window_needed(r.attached, r.step, r.pending, r.original_window) { return; }
        } // No record guard may span the synchronous accessor/native reads.
        if !self.timely() { return; }
        // The existing Tauri event callback borrows its captured original
        // Window. No label lookup, saved pointer, extra Window clone or task.
        let returned = match window.ns_window() {
            Ok(original) => {
                let sample = mrk_macos_installed_native::installed_original_window(original as usize);
                OriginalWindowSample { native_returned: true, result: sample.result, state: sample.state, admitted: false }
            },
            Err(_) => OriginalWindowSample { native_returned: false, result: "accessor-error", state: None, admitted: false },
        };
        let Some(mut r) = self.record() else { return; };
        if returned.result != "ok" { self.fail_bootstrap(&mut r, "bootstrap-window-result"); }
        // Actual calls returned. Recheck the SAME endpoint/absorbing failure;
        // nil/inactive/different-main are nonterminal unsatisfied snapshots.
        let needed = original_window_needed(r.attached, r.step, r.pending, r.original_window);
        let timely = self.timely();
        let failed = self.failed.load(Ordering::SeqCst);
        publish_original_window(&mut r.original_window, returned, needed, timely, failed);
    }
    pub(super) fn navigation(&self, trusted: bool, allowed: bool) {
        let Some(mut r) = self.record() else { return; };
        if !trusted { self.fail_bootstrap(&mut r, "bootstrap-navigation-untrusted"); return; }
        if !r.attached { self.fail_bootstrap(&mut r, "bootstrap-navigation-unattached"); return; }
        if !r.initial_navigation && !r.loaded && allowed { r.initial_navigation = true; return; }
        if self.case.loses_document() && r.reload_requested && !r.reload_navigation && r.loaded && !allowed {
            r.reload_navigation = true; return;
        }
        self.fail_bootstrap(&mut r, "bootstrap-navigation-order");
    }
    pub(super) fn page_load(&self, trusted: bool, finished: bool) {
        let Some(mut r) = self.record() else { return; };
        if !trusted { self.fail_bootstrap(&mut r, "bootstrap-load-untrusted"); return; }
        if !r.attached { self.fail_bootstrap(&mut r, "bootstrap-load-unattached"); return; }
        if r.reload_requested {
            // A real second Started can invalidate even if native navigation
            // ordering varies. Finished cannot bind or restore the original.
            if !finished && !r.loss_seen && r.loaded { r.loss_seen = true; return; }
            self.fail_bootstrap(&mut r, "bootstrap-load-reload-order"); return;
        }
        if finished {
            if !r.started { self.fail_bootstrap(&mut r, "bootstrap-load-finish-before-start"); return; }
            if r.loaded { self.fail_bootstrap(&mut r, "bootstrap-load-finish-duplicate"); return; }
        } else if r.started { self.fail_bootstrap(&mut r, "bootstrap-load-start-order"); return; }
        if finished { r.loaded = true; } else { r.started = true; }
    }
    pub(super) fn app_info(&self, info: &AppInfo) {
        // Classify the actual complete AppInfo before taking the Record guard.
        // Only healthy-runtime shape failures retain the original no-Record path.
        let classified = match bootstrap_app_info_failure(info, self.case.methods(), self.case == Case::ProjectFields
            || crate::runtime::INSTALLED_MAC_PROJECT_FIELDS_QUALIFIED) {
            Err(BootstrapAppInfoFailure::Shape(reason)) => { self.fail_with(reason); return; },
            Err(BootstrapAppInfoFailure::Record(reason)) => Err(reason),
            Ok(methods) => Ok(methods),
        };
        let Some(mut r) = self.record() else { return; };
        let methods = match classified {
            Ok(methods) => methods,
            Err(reason) => { self.fail_bootstrap(&mut r, reason); return; },
        };
        if r.info { self.fail_bootstrap(&mut r, "bootstrap-info-duplicate"); return; }
        if r.reload_requested { self.fail_bootstrap(&mut r, "bootstrap-info-reload"); return; }
        r.info = true; r.methods = methods;
    }
    pub(super) fn catalog(&self, result: &Result<Value, BridgeError>) {
        let failure = bootstrap_catalog_failure(result);
        let Some(mut r) = self.record() else { return; };
        if !r.info { self.fail_bootstrap(&mut r, "bootstrap-catalog-info-order"); return; }
        if r.catalog { self.fail_bootstrap(&mut r, "bootstrap-catalog-duplicate"); return; }
        if let Some(reason) = failure { self.fail_bootstrap(&mut r, reason); return; }
        if r.reload_requested { self.fail_bootstrap(&mut r, "bootstrap-catalog-reload"); return; }
        r.catalog = true;
    }
    pub(super) fn project_result(&self, result: &Result<Option<Project>, crate::asset_commands::AssetError>, selection: Option<&InstalledMacProjectSelectionData>) {
        let Some(mut r) = self.record() else { return; };
        match project_return_route(self.case, r.step, r.reload_requested, r.cancel_returned, r.project_returned, result) {
            Ok(ProjectReturn::Lost) => { r.project_returned = true; return; },
            Ok(ProjectReturn::Cancelled) => { r.cancel_returned = true; return; },
            Ok(ProjectReturn::Selected) => {},
            Err(reason) => { self.fail_with(reason); return; },
        }
        let Ok(Some(project)) = result else { self.fail_with("project-result-shape"); return; };
        if let Some(reason) = selected_project_failure(r.step, r.project.is_some(), project, &self.project_path, self.case.project_name()) {
            if project_selection_failure_reason(reason) {
                let sample = ProjectSelectionSample::from_data(selection, project, self.case, &r.fixture);
                // The Record guard coordinates the first CAS winner and its
                // fixed detail with report_failure's snapshot. No later winner
                // or cleanup can overwrite it, and no success field is filled.
                latch_project_selection(&self.failure_reason, &self.failed, &mut r.project_selection, reason, sample);
            } else { self.fail_with(reason); }
            return;
        }
        r.project_returned = true; r.project = Some(project.clone());
    }
    pub(super) fn snapshot_request(&self, project: &str) {
        let Some(mut r) = self.record() else { return; };
        let allowed = r.snapshot_requests == 0 && matches!(r.step, Step::OpenProject | Step::ProjectSettled | Step::Snapshot)
            || self.case == Case::FirstSave && r.snapshot_requests == 1 && matches!(r.step, Step::Refresh | Step::Readback);
        if !allowed || r.snapshot_pending || r.reload_requested {
            self.fail_with("snapshot-request-order"); return;
        }
        if !r.project.as_ref().is_some_and(|p| p.id == project) {
            self.fail_with("snapshot-request-project"); return;
        }
        r.snapshot_requests += 1; r.snapshot_pending = true;
    }
    pub(super) fn snapshot(&self, project: &str, result: &Result<Value, BridgeError>) {
        let Some(mut r) = self.record() else { return; };
        let saved = matches!(self.case, Case::NoopStale | Case::ProjectFields | Case::LocalEdits(_) | Case::Checks(_)
            | Case::Vault(vault::Case::UploadKey(_)) | Case::ToolSetup(_) | Case::Cli | Case::GitCli(_)
            | Case::GitFetch(_) | Case::GitPush(_) | Case::GitUpstream) || r.snapshot_requests == 2;
        let failure = match result {
            Ok(value) => if let Case::Identity(case)=self.case {
                    identity::snapshot_failure(value,&self.project_path,case,&self.base)
                } else if let Case::Checks(case)=self.case {
                    match checks::config(case){Ok(bytes)=>snapshot_value_failure_bytes(value,&self.project_path,true,&self.base,&bytes),Err(())=>Some("snapshot-config-content")}
                } else if let Case::LocalEdits(case)=self.case {
                    match local_edits::config(case) { Ok(bytes)=>snapshot_value_failure_bytes(value,&self.project_path,true,&self.base,&bytes),Err(())=>Some("snapshot-config-content") }
                } else if self.case == Case::PendingRecovery { recovery::snapshot_failure(value, &self.project_path) }
                else if let Case::Ios(case) = self.case { ios::snapshot_failure(value, &self.project_path, case, &self.base) }
                else { snapshot_value_failure(value, &self.project_path, saved, &self.base) },
            Err(error) => Some(snapshot_error_reason(&error.code)),
        };
        if let Some(reason) = failure { self.fail_with(reason); return; }
        if !r.snapshot_pending { self.fail_with("snapshot-return-order"); return; }
        if !r.project.as_ref().is_some_and(|p| p.id == project) {
            self.fail_with("snapshot-return-project"); return;
        }
        if r.snapshots + 1 != r.snapshot_requests { self.fail_with("snapshot-return-order"); return; }
        r.snapshot_pending = false; r.snapshots += 1;
    }
    pub(super) fn suggest_request(&self, hints: &Value) {
        let Some(mut r) = self.record() else { return; };
        if self.case == Case::NoopStale || !matches!(r.step, Step::Suggest | Step::Suggestion) || r.suggestion_requested
            || *hints != json!({"platforms":["android"],"androidApplicationId":APP_ID,
                "versionSource":"version.properties","versionNameKey":"VERSION_NAME","versionBuildKey":"BUILD_NUMBER"}) {
            self.fail(); return;
        } r.suggestion_requested = true;
    }
    pub(super) fn suggestion(&self, result: &Result<Value, BridgeError>) {
        let Some(mut r) = self.record() else { return; };
        let Some(v) = result.as_ref().ok().filter(|v| v["draft"] == self.base && v["schemaVersion"] == 1
            && v["platformSelectionRequired"] == false && format_valid(&v["validation"]) && assurance(v,"schema-policy")) else { self.fail(); return; };
        if !r.suggestion_requested || r.suggestion.is_some() { self.fail(); return; }
        let Some(rows) = v["provenance"].as_array().filter(|a| !a.is_empty() && a.len() <= 64) else { self.fail(); return; };
        let projected: Option<Vec<Value>> = rows.iter().map(|row| {
            let path = row["path"].as_str()?; let source = row["source"].as_str()?;
            (path.len() <= 128 && matches!(source,"hint"|"default"|"example")).then(|| json!({"path":path,"source":source}))
        }).collect();
        let Some(projected) = projected else { self.fail(); return; }; r.suggestion = Some(Value::Array(projected));
    }
    pub(super) fn validate_request(&self, draft: &Value) {
        let Some(mut r) = self.record() else { return; };
        if !r.draft_visible || r.validation_requested || !matches!(r.step, Step::Validate | Step::Validation) || *draft != self.base {
            self.fail(); return;
        } r.validation_requested = true;
    }
    pub(super) fn validation(&self, result: &Result<Value, BridgeError>) {
        let Some(mut r) = self.record() else { return; };
        if !r.validation_requested || r.validation || !result.as_ref().is_ok_and(format_valid) { self.fail(); return; } r.validation = true;
    }
    pub(super) fn preview_request(&self, base: &Value, draft: &Value) {
        if self.case == Case::ProjectFields { self.project_fields_preview_request(base, draft); return; }
        let Some(mut r) = self.record() else { return; };
        let expected = if self.case == Case::NoopStale { &self.base } else { &Value::Null };
        if !r.validation || r.preview_requested || !matches!(r.step, Step::Preview | Step::Previewed) || base != expected || draft != &self.base {
            self.fail(); return;
        } r.preview_requested = true;
    }
    pub(super) fn preview_result(&self, result: &Result<Value, BridgeError>) {
        if self.case == Case::ProjectFields { self.project_fields_preview_result(result); return; }
        let Some(mut r) = self.record() else { return; };
        let Some(v) = result.as_ref().ok().filter(|v| format_valid(&v["validation"]) && assurance(v,"schema-policy")
            && v["comparison"]["state"] == "complete" && v["comparison"]["unreviewedCount"] == 0
            && v["comparison"]["baseProvided"].as_bool() == Some(self.case == Case::NoopStale)) else { self.fail(); return; };
        if !r.preview_requested || r.preview.is_some() { self.fail(); return; }
        r.preview = Some(json!({"counts":v["comparison"]["counts"],"fields":v["fields"].as_array().map(Vec::len),
            "valid":v["validation"]["state"]}));
    }
    pub(super) fn requirements_request(&self, body: &Value) {
        let Some(mut r) = self.record() else { return; };
        if self.case != Case::FirstSave || r.requirements_requested || !matches!(r.step,Step::LoadRequirements|Step::Requirements)
            || *body != json!({"draft":self.base,"platform":"android","operation":"build"}) { self.fail(); return; }
        r.requirements_requested = true;
    }
    pub(super) fn requirements(&self, result: &Result<crate::environment::Requirements, BridgeError>) {
        let Some(mut r) = self.record() else { return; };
        let Some(v) = result.as_ref().ok().and_then(|r| edit::bounded(r, crate::environment::RESPONSE_LIMIT).ok())
            .and_then(|raw| crate::protocol::strict_json(&raw).ok()) else { self.fail(); return; };
        let Some(rows) = v["requirements"].as_array().filter(|rows| rows.len() == 3) else { self.fail(); return; };
        if !r.requirements_requested || r.requirements.is_some() || v["hostPlatform"] != "macos" || v["state"] != "requirements-only"
            || v["context"] != json!({"platform":"android","operation":"build"}) || !assurance(&v,"schema-policy")
            || !rows.iter().zip(["android-jdk","android-gradle-wrapper","android-sdk"]).all(|(row,id)|
                row["id"] == id && row["presence"] == "unknown" && row["inspection"] == "not-run" && row["versionState"] == "unknown") {
            self.fail(); return;
        }
        r.requirements = Some(json!(rows.iter().map(|row| json!({"label":row["help"]["label"],
            "where":format!("Where to find it: {}",row["help"]["where"].as_str().unwrap_or(""))})).collect::<Vec<_>>()));
    }
    pub(super) fn github_request(&self, body: &Value) {
        if self.local_case(){self.local_github_request(body);return;}
        let Some(mut r) = self.record() else { return; };
        if self.case != Case::FirstSave || r.github_requested || !matches!(r.step,Step::GitHubPropose|Step::GitHubProposal)
            || *body != json!({"draft":self.base,"toolingRepository":"example/toolkit","toolingSha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","suppliedSnapshot":null}) {
            self.fail(); return;
        } r.github_requested = true;
    }
    pub(super) fn github_proposal(&self, result: &Result<Value, BridgeError>) {
        if self.local_case(){self.local_github_proposal(result);return;}
        let Some(mut r) = self.record() else { return; };
        let Some(v) = result.as_ref().ok().filter(|v| v["state"] == "proposed" && format_valid(&v["validation"])
            && assurance(v,"schema-policy") && v["facts"]["githubContacted"] == false
            && v["facts"]["applyAvailable"] == false && v["facts"]["snapshotProvided"] == false) else { self.fail(); return; };
        let Some(rows) = v["workflows"].as_array().filter(|v| v.len() == 4) else { self.fail(); return; };
        if !r.github_requested || r.workflows.is_some() { self.fail(); return; }
        let expected_paths = [".github/workflows/mobile-preflight.yml",".github/workflows/mobile-candidate.yml",
            ".github/workflows/mobile-external-testing.yml",".github/workflows/mobile-production-submit.yml"];
        let mut expected = Vec::with_capacity(4);
        for (row,path) in rows.iter().zip(expected_paths) {
            let Some(content) = row["content"].as_str().filter(|s| s.len() <= 8192) else { self.fail(); return; };
            if row["path"] != path || row["byteLength"].as_u64() != Some(content.len() as u64)
                || row["sha256"].as_str() != Some(digest(content.as_bytes()).as_str()) || row["comparison"] != "not-supplied" { self.fail(); return; }
            expected.push(json!({"path":path,"content":content}));
        }
        r.workflows = Some(Value::Array(expected));
    }
    fn expected_base(&self, round: usize) -> &Value {
        if self.case == Case::NoopStale || round == 1 { &self.base } else { &Value::Null }
    }
    fn expected_draft(&self, round: usize) -> Value {
        let mut draft = self.base.clone();
        if self.case == Case::NoopStale && round == 1 { draft["version"]["source"] = json!("stale-version.properties"); }
        draft
    }
    fn revisions(&self, round: usize) -> (u32, u32) {
        match (self.case,round) { (Case::FirstSave,1) => (1,2), (Case::NoopStale,1) => (2,1), _ => (1,1) }
    }
    fn no_op(&self, round: usize) -> bool { self.case == Case::NoopStale && round == 0 || self.case == Case::FirstSave && round == 1 }
    fn review_sample(&self, view: &edit::PreparedConfigView, round: usize) -> Option<Value> {
        edit::bounded(view, 128 * 1024).ok()?;
        let create = self.case != Case::NoopStale && round == 0;
        let replace = self.case == Case::NoopStale && round == 1;
        let no_op = self.no_op(round);
        let before_ignore = Fixture::ignore_bytes(!create,false).len() as u32;
        let after_ignore = Fixture::ignore_bytes(true,false).len() as u32;
        if view.schema_version != 1 || view.files.len() != 2 || view.create_release_directory != create
            || view.rewrites_config_formatting != replace || !format_valid(&view.preview["validation"]) || !assurance(&view.preview,"schema-policy") {
            return None;
        }
        let config = &view.files[0]; let ignore = &view.files[1];
        if config.path != "release/mobile-release.json" || config.action != (if create { "create" } else if replace { "replace" } else { "preserve" })
            || config.before_bytes != (!create).then_some(CONFIG.len() as u32)
            || config.after_bytes != (CONFIG.len() as u32 + if replace { 6 } else { 0 })
            || ignore.path != ".gitignore" || ignore.action != (if create { "append" } else { "preserve" })
            || ignore.before_bytes != Some(before_ignore) || ignore.after_bytes != after_ignore
            || !view.ignore_additions.iter().map(String::as_str).eq(if create { IGNORE_LINES.as_slice() } else { &[] }.iter().copied()) {
            return None;
        }
        let c = &view.preview["comparison"];
        if c["baseProvided"].as_bool() != Some(!create) || c["state"] != "complete" || c["unreviewedCount"] != 0
            || c["semanticallyChanged"].as_bool() != Some(!no_op)
            || no_op && c["counts"] != json!({"added":0,"changed":0,"removed":0})
            || replace && c["counts"] != json!({"added":0,"changed":1,"removed":0}) { return None; }
        Some(json!({"files":view.files,"release":view.create_release_directory,"rewrite":view.rewrites_config_formatting,
            "ignore":view.ignore_additions,"counts":c["counts"],
            "basis":if no_op { "The native plan contains no file writes" } else { "Only this reviewed native inventory can be applied" },
            "badge":if no_op { "No writes planned" } else { "Explicit Apply required" }}))
    }
    pub(super) fn open_request(&self, project: &str) {
        let Some(mut r) = self.record() else { return; };
        let round = r.sessions.len();
        if round >= self.case.rounds() || !matches!(r.step,Step::Prepare(i)|Step::Review(i) if i == round)
            || !r.capability || !r.draft_visible || r.open_pending || r.reload_requested
            || !r.project.as_ref().is_some_and(|p| p.id == project)
            || round > 0 && !r.sessions[round - 1].finality.is_some() { self.fail(); return; }
        r.open_pending = true;
    }
    pub(super) fn open_result(&self, result: &Result<ConfigEditStatus, BridgeError>, edits: &EditOwner) {
        {
            let Some(mut r) = self.record() else { return; };
            let Some(owner) = result.as_ref().ok().and_then(|s| s.active.as_ref()) else { self.fail(); return; };
            if !r.open_pending || r.sessions.len() >= self.case.rounds() || owner.phase != edit::Phase::Opening
                || owner.checkout.is_some() || owner.prepared.is_some() || owner.apply_submitted
                || !r.project.as_ref().is_some_and(|p| p.id == owner.project_id)
                || r.sessions.iter().any(|s| s.projection.session_id == owner.session_id) { self.fail(); return; }
            r.open_pending = false;
            r.sessions.push(Session { projection: owner.clone(), prepare_requested: false, prepare_returned: false,
                review: None, review_visible: false, confirmation_count: 0, acknowledged: false,
                apply_requested: false, apply_returned: false, finality: None });
        }
        if let Ok(status) = result { self.edit_status(status,edits); }
    }
    pub(super) fn prepare_request(&self, args: &edit::PrepareConfigEdit) {
        let Some(mut r) = self.record() else { return; };
        let Some(round) = r.sessions.len().checked_sub(1) else { self.fail(); return; };
        let session = &r.sessions[round];
        if !matches!(r.step,Step::Prepare(i)|Step::Review(i) if i == round) || r.prepare_pending.is_some()
            || session.prepare_requested || session.projection.phase != edit::Phase::Editing
            || session.projection.session_id != args.session_id || r.reload_requested
            || !session.projection.checkout.as_ref().is_some_and(|c| c.revision == args.revision && c.base == args.expected_base)
            || args.expected_base != *self.expected_base(round) || args.draft != self.expected_draft(round)
            || (args.draft_revision,args.baseline_generation) != self.revisions(round) { self.fail(); return; }
        r.sessions[round].prepare_requested = true; r.prepare_pending = Some(round);
    }
    pub(super) fn prepare_result(&self, result: &Result<ConfigEditStatus, BridgeError>, edits: &EditOwner) {
        {
            let Some(mut r) = self.record() else { return; };
            let Some(round) = r.prepare_pending.take() else { self.fail(); return; };
            let Some(owner) = result.as_ref().ok().and_then(|s| s.active.as_ref()) else { self.fail(); return; };
            let session = &mut r.sessions[round];
            if session.prepare_returned || owner.phase != edit::Phase::Preparing || owner.apply_submitted
                || owner.prepared.is_some() || owner.session_id != session.projection.session_id
                || owner.checkout.as_ref().map(|c| &c.revision) != session.projection.checkout.as_ref().map(|c| &c.revision) { self.fail(); return; }
            session.prepare_returned = true;
        }
        if let Ok(status) = result { self.edit_status(status,edits); }
    }
    pub(super) fn apply_request(&self, id: &str, token: &str) {
        let Some(mut r) = self.record() else { return; };
        let round = match r.step { Step::Apply(i)|Step::Applied(i) => i, _ => { self.fail(); return; } };
        if self.case == Case::SaveLoss || r.reload_requested || self.case == Case::FirstSave && round != 0
            || self.case == Case::NoopStale && round == 1 && !r.fixture.mutated { self.fail(); return; }
        let Some(session) = r.sessions.get_mut(round) else { self.fail(); return; };
        if session.apply_requested || !session.acknowledged || !session.review_visible || !session.live_review()
            || session.projection.session_id != id || !session.projection.prepared.as_ref().is_some_and(|p| p.plan_token == token)
            || session.confirmation_count != (if self.case == Case::FirstSave { 2 } else { 1 }) { self.fail(); return; }
        session.apply_requested = true;
    }
    pub(super) fn apply_result(&self, result: &Result<ConfigEditStatus, BridgeError>, edits: &EditOwner) {
        {
            let Some(mut r) = self.record() else { return; };
            let Some(owner) = result.as_ref().ok().and_then(|s| s.active.as_ref()) else { self.fail(); return; };
            let Some(session) = r.sessions.iter_mut().find(|s| s.projection.session_id == owner.session_id) else { self.fail(); return; };
            if !session.apply_requested || session.apply_returned || owner.phase != edit::Phase::Applying || !owner.apply_submitted
                || owner.prepared.as_ref().map(|p| &p.plan_token) != session.projection.prepared.as_ref().map(|p| &p.plan_token) { self.fail(); return; }
            session.apply_returned = true;
        }
        if let Ok(status) = result { self.edit_status(status,edits); }
    }
    pub(super) fn close_request(&self) { self.fail_with("bootstrap-close-request"); } // Native Quit/loss, never synthetic Close IPC, owns EOF.
    pub(super) fn edit_status(&self, status: &ConfigEditStatus, edits: &EditOwner) {
        if self.local_case(){self.local_config_status(status);return;}
        let Some(mut r) = self.record() else { return; };
        if status.schema_version != 1 || !edit::token(&status.window_generation) { self.fail_with("edit-status-schema"); return; }
        if r.status_revision.is_some_and(|old| old > status.status_revision) { return; }
        if let Some(before) = &r.generation {
            if before != &status.window_generation && !r.reload_requested { self.fail_with("edit-status-generation"); return; }
        } else { r.generation = Some(status.window_generation.clone()); }
        if status.capability.available && status.capability.reason == edit::EditAvailability::Available && !r.reload_requested { r.capability = true; }
        for p in status.last_terminal.iter().chain(status.active.iter()) {
            let Some(round) = r.sessions.iter().position(|s| s.projection.session_id == p.session_id) else {
                if r.open_pending { continue; } self.fail_with("edit-status-owner"); return;
            };
            let old = &r.sessions[round].projection;
            if p.domain != edit::EditDomain::Configuration || p.workflow.is_some() || p.metadata_text.is_some()
                || p.project_id != old.project_id || p.owner_generation != old.owner_generation || p.late_settled
                || !edit::token(&p.session_id) || p.phase == edit::Phase::Unknown || p.native_finality == edit::NativeFinality::Unknown
                || phase(p.phase) < phase(old.phase) || p.apply_submitted && !r.sessions[round].apply_requested
                || old.apply_submitted && !p.apply_submitted { self.fail_with("edit-status-projection"); return; }
            if let Some(c) = &p.checkout {
                if !edit::token(&c.revision) || c.base != *self.expected_base(round)
                    || old.checkout.as_ref().is_some_and(|v| v.revision != c.revision || v.base != c.base) { self.fail_with("edit-status-projection"); return; }
            } else if old.checkout.is_some() { self.fail_with("edit-status-projection"); return; }
            if let Some(prepared) = &p.prepared {
                let Some(review) = self.review_sample(&prepared.view,round) else { self.fail_with("edit-status-projection"); return; };
                if !r.sessions[round].prepare_requested || !edit::token(&prepared.plan_token)
                    || !p.checkout.as_ref().is_some_and(|c| c.revision == prepared.revision)
                    || (prepared.draft_revision,prepared.baseline_generation) != self.revisions(round)
                    || old.prepared.as_ref().is_some_and(|v| v.plan_token != prepared.plan_token)
                    || r.sessions[round].review.as_ref().is_some_and(|v| v != &review) { self.fail_with("edit-status-projection"); return; }
                r.sessions[round].review = Some(review);
            } else if r.sessions[round].review.is_some() { self.fail_with("edit-status-projection"); return; }
            let cancelled = self.case == Case::SaveLoss || self.case == Case::FirstSave && round == 1;
            let expected_native = if cancelled && phase(p.phase) >= phase(edit::Phase::Finalizing) {
                if self.case == Case::SaveLoss { edit::NativeEditReason::WindowLost } else { edit::NativeEditReason::Shutdown }
            } else { edit::NativeEditReason::None };
            if p.native_reason != expected_native { self.fail_with("edit-status-projection"); return; }
            if let Some(core) = &p.core_outcome {
                let (effect,journal,reason) = if cancelled { (edit::Effect::NotStarted,edit::Journal::NotCreated,edit::CoreReason::Cancelled) }
                    else if self.case == Case::FirstSave { (edit::Effect::Committed,edit::Journal::Clean,edit::CoreReason::None) }
                    else if round == 0 { (edit::Effect::Unchanged,edit::Journal::NotCreated,edit::CoreReason::None) }
                    else { (edit::Effect::NotStarted,edit::Journal::NotCreated,edit::CoreReason::StaleRevision) };
                if core.effect != effect || core.journal != journal || core.reason != reason || core.resources != edit::ResourceState::Settled {
                    self.fail_with("edit-status-projection"); return;
                }
            }
            if p.phase == edit::Phase::Final {
                if p.native_finality != edit::NativeFinality::Settled || p.core_outcome.is_none() || p.prepared.is_none()
                    || p.apply_submitted != !cancelled || cancelled && !(r.reload_requested || r.close_count == 2) { self.fail_with("edit-status-projection"); return; }
                if r.sessions[round].finality.is_none() {
                    let Some(facts) = edits.installed_observation_final(&p.session_id) else { self.fail_with("edit-status-projection"); return; };
                    if !finality(&facts,p,if cancelled { 2 } else { 3 }) { self.fail_with("edit-status-projection"); return; }
                    r.sessions[round].finality = Some(facts);
                }
            }
            r.sessions[round].projection = p.clone();
        }
        r.status_revision = Some(status.status_revision);
    }
    // The SAME retained async relay calls this narrow prelude. Starting the
    // ordinary selector must return to its existing native/AX ticks; awaiting
    // the result while that picker still needs relay input would deadlock it.
    pub(super) async fn functional_project_tick(self: &Arc<Self>, app: &tauri::AppHandle) -> bool {
        if self.case.functional_entry().is_none() || !self.timely() { return false; }
        let step = {
            let Some(r) = self.record() else { return true; };
            if r.pending.is_some() || !matches!(r.step, Step::ChooseProject | Step::ProjectSettled | Step::Snapshot)
                || r.step == Step::ProjectSettled && r.project_returned
                || r.step == Step::Snapshot && r.snapshot_requests == 1 && !r.snapshot_pending && r.snapshots == 1 { return false; }
            r.step
        };
        if std::thread::current().id() == self.main { self.fail_with("bootstrap-tick-main-thread"); return true; }
        let Some(state) = app.try_state::<super::ShellState>() else { self.fail(); return true; };
        if state.observation.as_ref().is_none_or(|q| !Arc::ptr_eq(self, q)) { self.fail(); return true; }
        match step {
            Step::ChooseProject => {
                let Some(window) = app.get_webview_window(super::MAIN_WINDOW) else { self.fail(); return true; };
                if let Err(error) = super::asset_window(window.as_ref()).and_then(|()| crate::asset_commands::status(&json!({}))) {
                    self.project_result(&Err(error), None); return true;
                }
                {
                    let Some(mut r) = self.record() else { return true; };
                    if r.step != step || r.pending.is_some() || r.project_calls != 0 || r.functional_project_id.is_some()
                        || r.project_returned || r.project.is_some() || r.snapshot_requests != 0 { self.fail_with("project-result-order"); return true; }
                    if !self.timely() { return true; }
                    r.step = Step::OpenProject;
                }
                if !self.timely() { return true; }
                let result = state.document.choose_project(app.clone());
                {
                    let Some(mut r) = self.record() else { return true; };
                    // The actual synchronous admission returned. Its original
                    // worker remains retained by Document, including on failure.
                    r.project_calls += 1;
                    r.functional_project_id = result.as_ref().ok().copied();
                }
                match result {
                    Ok(id) if id == self.case.selected_id() => {},
                    Ok(_) => self.fail_with("native-original-id"),
                    Err(error) => self.project_result(&Err(error), None),
                }
            },
            Step::ProjectSettled => {
                let id = {
                    let Some(r) = self.record() else { return true; };
                    let Some(id) = r.functional_project_id else { self.fail_with("native-original-id"); return true; };
                    if id != self.case.selected_id() || r.project_calls != 1 || r.project_returned || r.project.is_some()
                        || !r.native_actions_returned[1] || r.prepared_open.is_some()
                        || !r.accessibility.is_some_and(|s| s.id == id && s.succeeded())
                        || !r.identity_binding.is_some_and(|s| s.input_bound(id)) { self.fail_with("project-result-order"); return true; }
                    // Input-worker retirement is not native callback completion.
                    // Wait on the existing ticks for that SAME returned sample.
                    let Some(completion) = r.completion_selection else { return true; };
                    if completion.case != self.case || completion.id != id || !completion.timely
                        || completion.returned.poll_result != "responded"
                        || !completion.returned.facts.is_some_and(|f| f.callback_returned && !f.duplicate && !f.native_unknown) {
                        self.fail_with("native-completion-data"); return true;
                    }
                    id
                };
                if !self.timely() { return true; }
                let mut selection = None;
                let result = state.document.installed_macos_project_result(id, &mut selection).await;
                // Preserve the ordinary result/path diagnostics before the
                // unchanged ProjectSettled witness checks. No guard spans await.
                self.project_result(&result, selection.as_ref());
            },
            Step::Snapshot => {
                let project_id = {
                    let Some(r) = self.record() else { return true; };
                    if r.functional_project_id != Some(self.case.selected_id()) || r.project_calls != 1
                        || !r.project_returned || !r.project_settled || r.snapshot_requests != 0
                        || r.snapshot_pending || r.snapshots != 0 { self.fail_with("snapshot-request-order"); return true; }
                    let Some(project) = &r.project else { self.fail_with("snapshot-request-project"); return true; };
                    project.id.clone()
                };
                if !self.timely() { return true; }
                // Reuse the actual command: original request/return callbacks,
                // registered-root core query and saved shared-state publication.
                let _ = super::project_snapshot(project_id, state).await;
            },
            _ => { self.fail(); },
        }
        // Actual returned DATA is not permission for a late/error continuation.
        self.timely();
        true
    }
    pub(super) fn tick(self: &Arc<Self>, app: &tauri::AppHandle) {
        if std::thread::current().id() == self.main { self.fail_with("bootstrap-tick-main-thread"); return; }
        // Drain the one prepared original even after failure/deadline: known
        // non-entry may retire its barrier, never dispatch a late Press.
        if self.accessibility_step(app) {
            if !self.timely() { self.report_failure(); self.failure_shutdown(app); }
            return;
        }
        if !self.timely() { self.report_failure(); self.failure_shutdown(app); return; }
        if self.identity_tick(app){return;}
        let state = app.state::<super::ShellState>();
        if self.local_case(){
            self.local_poll(&state.bridge.edits);
            if let Ok(status)=state.bridge.edits.status(){self.local_config_status(&status);}else{self.fail_with("local-edits-original-contract");}
            if !self.timely(){self.report_failure();self.failure_shutdown(app);return;}
        }
        if self.checks_case(){
            match self.case {
                Case::Checks(checks::Case::Tools)=>self.checks_tools_result(&state.document.environment_diagnostics_status(),false),
                Case::Checks(checks::Case::Offline)=>self.checks_offline_result(&state.document.offline_preflight_status(),None),_=>{}
            }
            if !self.timely(){self.report_failure();self.failure_shutdown(app);return;}
        }
        let recovery_sample = if self.case == Case::PendingRecovery {
            let step = { let Some(r) = self.record() else { return; };
                if r.pending.is_none() { if let Step::Recovery(step) = r.step {
                    r.recovery_record.as_ref().filter(|record|record.sample_ready(step)).map(|_|step)
                } else { None } } else { None } };
            if let Some(step) = step {
                let Ok(status) = state.document.project_recovery_status() else { self.fail_with("recovery-result-contract"); return; };
                let action = match step { recovery::Step::WaitInspect => Some(crate::project_recovery_protocol::Action::Inspect),
                    recovery::Step::WaitRecover => Some(crate::project_recovery_protocol::Action::Recover), _ => None };
                Some((step, status, action.and_then(|a| state.bridge.project_recovery.installed_observation_snapshot(a))))
            } else { None }
        } else { None };
        let step = {
            let Some(mut r) = self.record() else { return; };
            if !r.attached || !r.loaded || r.pending.is_some() { return; }
            if r.step == Step::Bootstrap {
                // Natural callbacks are opportunities only. No timely witness
                // is not proof of permanent inactivity; the same endpoint wins.
                if !r.original_window.is_some_and(|s| s.admitted) || !r.info || !r.catalog || !r.capability
                    || !state.document.installed_macos_live() { return; }
                if self.case.functional_entry().is_some() { r.step = Step::ChooseProject; return; }
                r.step = Step::Environment;
            }
            match r.step {
                Step::Checks(wait @ (checks::Step::ToolsWait(_)|checks::Step::Intent|checks::Step::OfflineWait))=>{
                    let Some(record)=r.checks.as_ref()else{self.fail_with("local-checks-original-contract");return;};
                    if record.waiting(wait){return;}r.step=Step::Checks(checks::Record::next_wait(wait));
                },
                Step::Checks(checks::Step::Run)=>{
                    if !r.checks.as_ref().is_some_and(|record|record.pre_dispatch(checks::Step::Run)){
                        self.fail_with("local-checks-start-arrival");return;
                    }
                },
                Step::LocalEdits(local_edits::Step::Mutate)=>{
                    if !r.local_edits.as_ref().is_some_and(local_edits::Record::stale_ready){self.fail_with("local-edits-original-contract");return;}
                    let root=r.fixture.root.clone();let uid=r.fixture.uid;
                    if r.fixture.local_edits.as_mut().is_none_or(|f|f.append_stale(&root,uid,self.end,&self.failed).is_err()){
                        self.fail_with("local-edits-fixture-contract");return;
                    }
                    if self.timely(){r.step=Step::LocalEdits(local_edits::Step::Confirm(2));}return;
                },
                Step::Recovery(step) => {
                    let Some((sample_step, status, snapshot)) = recovery_sample else { return; };
                    let Some(control) = self.recovery.as_ref() else { self.fail_with("recovery-original-contract"); return; };
                    let Some(record) = r.recovery_record.as_mut() else { self.fail_with("recovery-original-contract"); return; };
                    if sample_step != step { self.fail_with("recovery-original-contract"); return; }
                    let Some(next) = record.advance(step, control, &status, snapshot) else { return; };
                    r.step = Step::Recovery(next);
                },
                Step::Vault(step) => { drop(r); self.vault_tick(&state.document, step); return; },
                Step::Installation(step) => { drop(r); self.installation_tick(&state.document, step); return; },
                Step::CancelSettled => {
                    if !r.cancel_returned { return; }
                    let Some(w) = state.document.installed_macos_cancelled(1) else { return; };
                    if w.operation_id != 1 || w.response != NativeResponse::Decline || !w.callback_returned || w.selected.is_some() {
                        self.fail(); return;
                    }
                    r.cancel_settled = true; r.step = Step::ReadCancelled; return;
                },
                Step::Snapshot if self.case.functional_entry().is_some() => {
                    if r.snapshot_pending || r.snapshots != 1 { return; }
                    // This is the real registered snapshot, not a rendered-card
                    // acknowledgement. Existing functional leaves stay unchanged.
                    r.step = self.case.functional_entry().expect("closed functional case"); return;
                },
                Step::ProjectSettled => {
                    let Some(returned) = &r.project else { return; };
                    let Some((project,witness,response)) = state.document.installed_macos_project(self.case.selected_id()) else { return; };
                    if project.id != returned.id || project.path != returned.path || project.name != returned.name {
                        self.fail_with("project-witness-identity"); return;
                    }
                    if response.operation_id != self.case.selected_id() || response.response != NativeResponse::Accept {
                        self.fail_with("project-witness-response"); return;
                    }
                    if response.selected.as_deref() != Some(self.project_path.as_path()) {
                        self.fail_with("project-witness-selection"); return;
                    }
                    if !response.callback_returned { self.fail_with("project-witness-callback"); return; }
                    if !r.completion_selection.is_some_and(|s| s.succeeded(self.case.selected_id())) {
                        self.fail_with("native-completion-selection"); return;
                    }
                    r.project_witness = Some(witness); r.project_settled = true;
                    if (self.case.inputs() || self.case == Case::ProjectFields || matches!(self.case,Case::ToolSetup(_)|Case::GitFetch(_)|Case::GitPush(_)|Case::GitUpstream|Case::GitCli(_))) && !r.retain_open(self.case.selected_id()) {
                        self.fail_with(if self.case == Case::ProjectFields { "project-fields-original-contract" } else { "session-original-contract" }); return;
                    }
                    r.step = Step::Snapshot; return;
                },
                Step::PickerPending => {
                    let Some(witness) = state.document.installed_macos_picker_pending(1) else { return; };
                    if r.project.is_some() || r.project_returned { self.fail(); return; }
                    // Capture the same original before issuing a real reload.
                    if r.picker_witness.is_none() { r.picker_witness = Some(witness); }
                },
                Step::QuitCancelled => {
                    let Some(project) = &r.project_witness else { self.fail(); return; };
                    let Some(response) = state.document.installed_macos_quit_cancelled(3,project) else { return; };
                    if response.response != NativeResponse::Decline || !response.callback_returned || response.selected.is_some()
                        || response.operation_id != 3 || !r.sessions.get(1).is_some_and(Session::live_review) { self.fail(); return; }
                    let Some(witness) = r.review_witness.as_ref() else { self.fail(); return; };
                    // Publication/read-lock readiness is not a native failure.
                    // Keep polling under the SAME original tick deadline.
                    if !state.bridge.edits.installed_macos_review_retained(witness) { return; }
                    // The separately captured original review witness below
                    // must also prove its original deadline did not renew.
                    r.quit_cancelled = true; r.step = Step::RetainedReview; return;
                },
                Step::Lost => {
                    if !r.reload_returned || !(r.reload_navigation || r.loss_seen) { return; }
                    let settled = if self.case == Case::PickerLoss {
                        r.picker_witness.as_ref().is_some_and(|w| state.document.installed_macos_picker_lost(w))
                    } else {
                        r.project_witness.as_ref().is_some_and(|w| state.document.installed_macos_project_lost(w))
                            && r.sessions.first().is_some_and(|s| s.finality.is_some())
                            && r.review_witness.as_ref().is_some_and(|w| state.bridge.edits.installed_macos_lost(w))
                    };
                    if !settled { return; }
                    if r.fixture.verify(false).is_err() { self.fail(); return; }
                    r.loss_settled = true; r.file_readback = true; r.step = Step::Close; return;
                },
                Step::MutateIgnore => {
                    if self.case != Case::NoopStale || !r.sessions.get(1).is_some_and(|s| s.review_visible && s.live_review())
                        || r.fixture.mutate_ignore(self.end, &self.failed).is_err() { self.fail(); return; }
                    r.step = Step::OpenConfirmation(1); return;
                },
                Step::Applied(round) => {
                    let Some(session) = r.sessions.get(round) else { self.fail(); return; };
                    if !session.apply_returned || session.finality.is_none() { return; }
                    if !r.file_readback || round == 1 {
                        let checked = if self.case == Case::FirstSave { r.fixture.saved() } else { r.fixture.verify(true) };
                        if checked.is_err() { self.fail(); return; } r.file_readback = true;
                    }
                },
                Step::Ios(step) => {
                    let Some(control) = self.ios.as_ref() else { self.fail_with("ios-original-witness"); return; };
                    if step == ios::Step::MutateVersion {
                        let root = r.fixture.root.clone(); let uid = r.fixture.uid;
                        if r.fixture.ios.as_mut().is_none_or(|fixture| fixture.mutate_version(&root, uid, self.end, &self.failed).is_err()) {
                            self.fail_with("ios-fixture-contract"); return;
                        }
                        if !r.ios_record.as_mut().is_some_and(ios::Record::version_mutated) {
                            self.fail_with("ios-fixture-contract"); return;
                        }
                        r.step = Step::Ios(ios::Step::Start); return;
                    }
                    let Some(record) = r.ios_record.as_mut() else { self.fail_with("ios-original-witness"); return; };
                    let Some(next) = record.advance(step, control, &state.document) else { return; };
                    r.step = Step::Ios(next);
                    // ReleaseHold only releases its original DATA channel; no
                    // DOM call or replacement worker is allowed for Running.
                    if matches!(next, ios::Step::Running | ios::Step::AccountRunning) { return; }
                },
                Step::ProjectFields(step) => {
                    let Some(snapshot) = state.document.installed_macos_session_snapshot() else { return; };
                    let Some(record) = r.project_field_record.as_mut() else { self.fail_with("project-fields-original-contract"); return; };
                    if !record.observe(&snapshot) { self.fail_with("project-fields-original-contract"); return; }
                    if let project_fields::Step::Chosen(i) = step {
                        if !record.ready_for_native(i, &snapshot) { return; }
                        let Some(target) = self.field_paths.get(usize::from(i)) else { self.fail_with("project-fields-original-contract"); return; };
                        if !record.native_finished(i, &state.document, target) { self.fail_with("project-fields-original-contract"); return; }
                        if project_fields::accepts(i) {
                            if !r.retain_open(project_fields::id(i).unwrap_or(0)) { self.fail_with("project-fields-original-contract"); return; }
                        } else if r.open_sample().is_some() || r.identity_binding.is_some() || r.completion_selection.is_some() {
                            self.fail_with("project-fields-original-contract"); return;
                        }
                        // Only original source/GUI/child/coordinator settlement
                        // above permits restoration of our fixed fixture.
                        let root = r.fixture.root.clone(); let uid = r.fixture.uid;
                        if r.fixture.project_fields.as_mut().is_none_or(|fixture|
                            fixture.restore(i, &root, uid, self.end, &self.failed).is_err()) {
                            self.fail_with("project-fields-fixture-contract"); return;
                        }
                        if self.timely() { r.step = Step::ProjectFields(project_fields::Step::Read(i)); }
                        return;
                    }
                    if step == project_fields::Step::Done {
                        if snapshot.originals != 11 || !snapshot.originals_settled || !snapshot.empty
                            || r.fixture.project_fields.as_ref().is_none_or(|fixture| !fixture.restored())
                            || r.fixture.verify(true).is_err() { self.fail_with("project-fields-fixture-contract"); return; }
                        if self.timely() { r.file_readback = true; r.step = Step::Close; }
                        return;
                    }
                },
                Step::Session(step) => {
                    let Some(snapshot) = state.document.installed_macos_session_snapshot() else { return; };
                    let Some(session) = r.session_record.as_mut() else { self.fail_with("session-original-contract"); return; };
                    if !session.observe(&snapshot) { self.fail_with("session-original-contract"); return; }
                    if let session::Step::Chosen(i) = step {
                        if session.native_pending(i) {
                            if !session.ready_for_native(i, &snapshot) { return; }
                            let Some(target) = self.input_paths.get(usize::from(i)) else { self.fail_with("session-original-contract"); return; };
                            if !session.native_finished(i, &state.document, target) { self.fail_with("session-original-contract"); return; }
                            if self.case.input_accepted(i) && !r.retain_open(self.case.input_id(i).unwrap_or(0)) { self.fail_with("session-original-contract"); return; }
                            if !self.case.input_accepted(i) && (r.open_sample().is_some() || r.identity_binding.is_some() || r.completion_selection.is_some()) {
                                self.fail_with("session-original-contract"); return;
                            }
                        }
                    }
                    let Some(session) = r.session_record.as_mut() else { self.fail_with("session-original-contract"); return; };
                    if step == session::Step::Archive {
                        let Some(policy) = session.signing_policy() else { self.fail_with("session-original-contract"); return; };
                        if !r.ios_record.as_mut().is_some_and(|ios| ios.bind_signing(policy)) { self.fail_with("ios-original-witness"); return; }
                        r.step = Step::Ios(ios::Step::Navigate); return;
                    }
                    if step == session::Step::Done {
                        if !snapshot.empty || !snapshot.originals_settled || r.fixture.verify(true).is_err() { self.fail_with("session-original-contract"); return; }
                        r.file_readback = true; r.step = Step::Close; return;
                    }
                    if !matches!(step, session::Step::Native(_)) {
                        match session.advance(step, &snapshot) {
                            Ok(true) => {}, Ok(false) => return,
                            Err(()) => { self.fail_with("session-original-contract"); return; },
                        }
                    }
                },
                Step::Snapshot if r.snapshots != 1 => return,
                Step::Suggestion if r.suggestion.is_none() => return,
                Step::Validation if !r.validation => return,
                Step::Previewed if r.preview.is_none() => return,
                Step::Requirements if r.requirements.is_none() => return,
                Step::GitHubProposal if r.workflows.is_none() => return,
                Step::Review(i) if !r.sessions.get(i).is_some_and(|s| s.prepare_returned && s.live_review()) => return,
                Step::Readback if r.snapshots != 2 => return,
                Step::Exit => return,
                _ => {},
            }
            r.step
        };
        let Some(window) = app.get_webview_window(super::MAIN_WINDOW) else { self.fail(); return; };
        if matches!(step, Step::Close | Step::CloseCancel) {
            let Some(mut r) = self.record() else { return; };
            if !state.document.installed_macos_safe_quit() || step == Step::CloseCancel
                && (!r.sessions.get(1).is_some_and(|s| s.review_visible && s.live_review()) || r.close_count != 0) { self.fail(); return; }
            if step == Step::CloseCancel {
                if r.review_witness.is_some() { self.fail(); return; }
                // Do not mark or dispatch close before original publication.
                let Some(w) = state.bridge.edits.installed_macos_review(&r.sessions[1].projection.session_id) else { return; };
                r.review_witness = Some(w);
            }
            r.pending = Some(Pending::Close(step));
            r.step = if step == Step::CloseCancel { Step::QuitCancel } else { Step::Quit };
            drop(r);
            if !self.timely() {
                // No close was dispatched. Clear only this local pending
                // marker so ordinary failure shutdown may still be considered.
                if let Some(mut r) = self.record() {
                    if r.pending == Some(Pending::Close(step)) { r.pending = None; }
                }
                return;
            }
            if window.close().is_err() { self.fail(); } return;
        }
        if matches!(step,Step::CancelProject|Step::OpenProject|Step::QuitCancel|Step::Quit|Step::PickerPending
            |Step::Session(session::Step::Native(_))|Step::ProjectFields(project_fields::Step::Native(_))|Step::ToolSetup(tool_setup::Step::Native(_))|Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(_)))) {
            {
                let Some(mut r) = self.record() else { return; };
                // The entry check preceded this lock. A late tick must not
                // overwrite the first failure's returned sample or dispatch.
                if !self.timely() { return; }
                r.pending = Some(Pending::Native(step));
                r.native_dispatch = Some(NativeDispatch { step, entered: false, returned: false });
                r.last_panel = None; r.native_action = None;
            }
            let q = self.clone();
            if window.run_on_main_thread(move || q.native_step(step)).is_err() { self.fail(); } return;
        }
        if step == Step::Reload {
            {
                let Some(mut r) = self.record() else { return; };
                if !self.case.loses_document() || r.reload_requested { self.fail(); return; }
                if self.case == Case::SaveLoss {
                    let Some(session) = r.sessions.first().filter(|s| s.review_visible && s.live_review()) else { self.fail(); return; };
                    if r.review_witness.is_some() { self.fail(); return; }
                    // No reload flags or effect while the witness is not ready.
                    let Some(w) = state.bridge.edits.installed_macos_review(&session.projection.session_id) else { return; };
                    r.review_witness = Some(w);
                }
                r.reload_requested = true; r.pending = Some(Pending::Reload);
            }
            // A real WK reload attempt. The production navigation/Started
            // callback invalidates the existing document; no direct lost().
            let q = self.clone(); let reload = window.clone();
            if window.run_on_main_thread(move || {
                if !q.timely() { return; }
                // Established public Tauri eval dispatches a real WK reload.
                // The navigation/loss witness below, not this dispatch return,
                // proves the actual original-document invalidation.
                let result = reload.eval("window.location.reload()");
                let Some(mut r) = q.record() else { return; };
                if r.pending.take() != Some(Pending::Reload) || result.is_err() { q.fail(); return; }
                r.reload_returned = true; r.step = Step::Lost;
            }).is_err() { self.fail(); } return;
        }
        // A functional case must never fall back to decorative DOM navigation.
        if self.case.functional_entry().is_some() { self.fail(); return; }
        let original = {
            let Some(mut r) = self.record() else { return; };
            if r.evaluations >= 160 { self.fail_with("dom-evaluation-budget"); return; }
            r.evaluations += 1;
            let original = DomDispatch { step, sequence: r.evaluations };
            r.pending = Some(Pending::Dom(original)); original
        };
        let Some(script) = script(self.case, step) else { self.fail(); return; };
        let q = self.clone();
        // Only one unresolved callback. Dispatch Ok is not its completion;
        // missing callback remains pending rather than replaying a click.
        if !self.timely() {
            // The eval has not been called: this is known non-dispatch,
            // not the repair of an uncertain callback or a cleared failure.
            if let Some(mut r) = self.record() {
                if r.pending == Some(Pending::Dom(original)) { r.pending = None; }
            }
            return;
        }
        if window.eval_with_callback(script,move |value| q.dom(original,&value)).is_err() {
            self.fail_with("dom-dispatch-refused");
        }
    }
    fn action_original(&self, r: &Record, token: &OpenAction) -> bool {
        r.ax_trusted && self.case.open_id(r.step) == Some(token.id) && open_step_entry(self.case, r.pending, r.step, token.id)
            && r.open_progress.as_ref().is_some_and(|progress| token.same_progress(progress))
            && r.prepared_open.is_none() && r.accessibility.is_some_and(|s|
                s.id == token.id && s.selection == token.identity().selects_version_source() && s.prepared && s.requested) && r.action_returned(r.step) == Ok(false)
            && r.native_dispatch.is_some_and(|n| n.step == r.step && n.entered && n.returned)
            && r.identity_binding.is_some_and(|s| s.input_bound(token.id))
    }
    fn action_admission(&self, token: &OpenAction, after: bool) -> Option<bool> {
        if std::thread::current().id() != self.main { return None; }
        let allowed = {
            let r = self.record()?;
            if !self.action_original(&r, token) || token.state() != "entered" { return None; }
            token.admitted(after)?
        }; // All guards gone BEFORE the caller resumes any AppKit selector.
        Some(allowed && self.timely() && (after || !token.stopped() && !token.expired()))
    }
    fn action_recheck_main(self: &Arc<Self>, token: OpenAction, stage: u32, end: Instant,
        done: std::sync::mpsc::SyncSender<OpenRecheckReceipt>) {
        let body = if std::thread::current().id() != self.main {
            token.unknown(); self.fail_with("native-default-custody"); OpenRecheckBody::no_native(None)
        } else { token.recheck(end, stage, |after| self.action_admission(&token, after)) };
        // token.recheck ACTUALLY returned, including every native/TLS/owner
        // guard. A queued-main dispatch return never stands in for this receipt.
        if !body.custody_known() { token.unknown(); self.fail_with("native-default-custody"); }
        let receipt = OpenRecheckReceipt { token: token.clone(), stage, body, returned_at: Instant::now() };
        if done.try_send(receipt).is_err() { token.unknown(); self.fail_with("native-default-custody"); }
        // Successful send is last; no post-send native query or guard remains.
    }
    fn worker_admission(&self, token: &OpenAction, after: bool) -> Option<bool> {
        // This last-boundary permit is ONLY scalar/atomic/clock observation.
        // Owner/Record/GuiFacts locks belong to main's read-only recheck, never
        // to the AX client's final permit or the independent deadline relay.
        if std::thread::current().id() == self.main || token.state() != "entered" || Instant::now() >= self.end {
            return None; // Past original45s: retain CF/queued-main originals, never begin more cleanup calls.
        }
        Some(!self.failed.load(Ordering::SeqCst) && !token.expired() && (after || !token.stopped()))
    }
    fn worker_recheck(self: &Arc<Self>, app: &tauri::AppHandle, token: &OpenAction, stage: u32, end: Instant,
        rechecks: &Arc<Mutex<[OpenRecheckSlot; 3]>>,
        senders: &mut [Option<std::sync::mpsc::SyncSender<OpenRecheckReceipt>>; 3])
        -> Result<(mrk_macos_installed_native::OpenRecheckReturn, bool), u32> {
        if stage > 2 || stage == 0 && !token.identity().selects_version_source() { return Err(9); }
        if token.expired() || Instant::now() >= end { return Err(8); }
        match self.worker_admission(token, false) { Some(true) => {}, Some(false) => return Err(3), None => return Err(9) }
        let (done, receiver) = {
            let Ok(mut ledger) = rechecks.try_lock() else { return Err(9); };
            let slot = &mut ledger[stage as usize];
            if slot.dispatched || slot.returned.is_some() || slot.uncertain { return Err(9); }
            let Some(done) = senders[stage as usize].take() else { return Err(9); };
            let Some(receiver) = slot.receipt.take() else { return Err(9); };
            slot.dispatched = true;
            // Keep the exact preregistered receiver alive even on unwind or an
            // impossible restoration conflict. Missing custody cannot settle.
            (done, std::mem::ManuallyDrop::new(receiver))
        }; // NO ledger/Record/GuiFacts lock crosses dispatch or the native/main wait.
        let q = self.clone(); let original = token.clone();
        let dispatch_failed = app.run_on_main_thread(move || q.action_recheck_main(original, stage, end, done)).is_err();
        use std::sync::mpsc::RecvTimeoutError;
        let returned = if dispatch_failed {
            token.unknown(); self.fail_with("native-default-custody"); None
        } else { match receiver.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(receipt) => Some(receipt),
            Err(RecvTimeoutError::Disconnected) => None,
            Err(RecvTimeoutError::Timeout) => {
                token.expire(); self.fail_with("native-default-deadline");
                // Only this original queued body/receiver, only until original45s.
                receiver.recv_timeout(self.end.saturating_duration_since(Instant::now())).ok()
            },
        } };
        let Ok(mut ledger) = rechecks.try_lock() else {
            token.unknown(); self.fail_with("native-default-custody"); return Err(9);
        };
        let slot = &mut ledger[stage as usize];
        if !slot.dispatched || slot.receipt.is_some() || slot.returned.is_some() || slot.uncertain {
            slot.uncertain = true; token.unknown(); self.fail_with("native-default-custody"); return Err(9);
        }
        slot.receipt = Some(std::mem::ManuallyDrop::into_inner(receiver));
        slot.returned = returned; slot.uncertain = dispatch_failed;
        if !slot.settled(token, stage, self.end) {
            slot.uncertain = true; token.unknown(); self.fail_with("native-default-custody"); return Err(9);
        }
        let receipt = slot.returned.as_ref().expect("settled matching main receipt");
        if let Some(native) = receipt.body.native {
            // Preserve the actual proof even on late/STOP; the FFI callback
            // checks the same armed endpoint and its distinct proof purpose.
            return Ok((native, receipt.body.admitted == Some(true)));
        }
        Err(if token.expired() || Instant::now() >= end { 8 } else { 3 })
    }
    fn action_worker(self: &Arc<Self>, app: tauri::AppHandle, token: OpenAction,
        go: std::sync::mpsc::Receiver<Option<Instant>>, done: std::sync::mpsc::SyncSender<OpenActionReceipt>,
        rechecks: Arc<Mutex<[OpenRecheckSlot; 3]>>,
        mut senders: [Option<std::sync::mpsc::SyncSender<OpenRecheckReceipt>>; 3]) -> OpenWorkerReturn {
        let end = match go.recv() {
            Ok(Some(end)) => end,
            Ok(None) => return OpenWorkerReturn::NoGo,
            Err(_) => return OpenWorkerReturn::ChannelClosed,
        }; // No native body can precede original handle registration and GO.
        let entered = token.enter();
        let body = if !entered || std::thread::current().id() == self.main {
            OpenActionBody::no_native(None)
        } else if token.expired() || Instant::now() >= end {
            token.expire(); self.fail_with("native-default-deadline"); OpenActionBody::no_native(Some(false))
        } else {
            let native = mrk_macos_installed_native::installed_prompt_button(token.identity(), end,
                |after| self.worker_admission(&token, after),
                |stage| self.worker_recheck(&app, &token, stage, end, &rechecks, &mut senders));
            OpenActionBody { native: Some(native), admitted: self.worker_admission(&token, true) }
        };
        if Instant::now() >= end { token.expire(); self.fail_with("native-default-deadline"); }
        if !body.custody_known() { token.unknown(); self.fail_with("native-default-custody"); }
        else if !body.succeeded() { self.fail_with("native-default-input"); }
        if !token.returned() { self.fail_with("native-default-custody"); }
        let receipt = OpenActionReceipt { token: token.clone(), body, returned_at: Instant::now() };
        if done.try_send(receipt).is_err() { token.unknown(); self.fail_with("native-default-custody"); }
        // A receipt is NOT this thread's completion. The relay must separately
        // observe is_finished and join the registered handle before retirement.
        OpenWorkerReturn::Body
    }
    fn open_unknown(&self, token: &OpenAction) {
        token.unknown(); self.fail_with("native-default-custody");
        if let Ok(mut r) = self.record.try_lock() {
            if open_step_entry(self.case, r.pending, r.step, token.id) {
                if let Some(s) = r.accessibility.as_mut() { *s = s.reconciled(token.progress()); }
            }
        }
    }
    fn accessibility_step(self: &Arc<Self>, app: &tauri::AppHandle) -> bool {
        let prearm_refusal_at = Instant::now(); // Before any original-custody/Record wait.
        // Main never takes this private relay-custody lock. It retains the
        // original packet/receiver on every unknown path, including >45s.
        let Ok(mut custody) = self.open_custody.try_lock() else { self.fail_with("native-default-custody"); return true; };
        if custody.is_some() { return true; } // Unresolved original; no retry/replacement.
        let (input, token, baseline) = {
            let Some(mut r) = self.record() else { return true; };
            let Some(Pending::Accessibility(id)) = r.pending else { return false; };
            if self.case.open_id(r.step) != Some(id) || !open_step_entry(self.case, r.pending, r.step, id) {
                self.fail_with("native-default-custody"); return true;
            }
            let Some(input) = r.prepared_open.take() else { self.fail_with("native-default-custody"); return true; };
            let token = input.token();
            if input.id != id || !r.accessibility.is_some_and(|s| s.id == id && s.prepared && !s.requested && !s.returned)
                || !r.native_dispatch.is_some_and(|n| n.step == r.step && n.entered && n.returned) {
                self.open_unknown(&token); r.prepared_open = Some(input); return true;
            }
            let allowed = input.admitted(false); // Before the one action clock is armed.
            if !self.timely() || allowed != Some(true) {
                let observer_expired = Instant::now() >= self.end;
                let stop_at = if observer_expired { self.end } else { prearm_refusal_at };
                let reason = if observer_expired { crate::asset_commands::Reason::Deadline } else { crate::asset_commands::Reason::SourceRefused };
                let retired = input.no_entry(allowed.is_some() && input.admitted(true).is_some());
                if let Some(s) = r.accessibility.as_mut() {
                    s.state = token.state(); s.retired = retired; s.custody_known = Some(retired);
                    s.diagnostic = Some(mrk_macos_installed_native::OpenDiagnostic { site: "admission", error: "ineligible" });
                }
                self.fail_with("native-default-input");
                let current = r.step;
                if !retired || !retire_returned_open(self.case, &mut r.pending, current, id) {
                    token.unknown(); r.prepared_open = Some(input); self.fail_with("native-default-custody");
                    return true;
                }
                // No action endpoint exists in this pre-arm branch. Use the
                // captured refusal/original observer endpoint, never a new one.
                drop(r); drop(input); drop(custody);
                if token.refuse_original_at(stop_at, reason).is_err() { self.open_unknown(&token); }
                return true;
            }
            if !token.request() { r.prepared_open = Some(input); self.fail_with("native-default-custody"); return true; }
            if let Some(s) = r.accessibility.as_mut() { s.requested(); }
            (input, token, FailureSnapshot::from_record(&r))
        };
        let (done, receipt) = std::sync::mpsc::sync_channel(1);
        let (go, go_receipt) = std::sync::mpsc::sync_channel(1);
        let (parent_done, parent_receipt) = std::sync::mpsc::sync_channel(1);
        let (first_done, first_receipt) = std::sync::mpsc::sync_channel(1);
        let (final_done, final_receipt) = std::sync::mpsc::sync_channel(1);
        let rechecks = Arc::new(Mutex::new([
            OpenRecheckSlot { receipt: Some(parent_receipt), dispatched: false, uncertain: false, returned: None },
            OpenRecheckSlot { receipt: Some(first_receipt), dispatched: false, uncertain: false, returned: None },
            OpenRecheckSlot { receipt: Some(final_receipt), dispatched: false, uncertain: false, returned: None },
        ]));
        *custody = Some(OpenFlight { input, token: token.clone(), receipt, returned: None, go: Some(go),
            worker: None, worker_returned: None, rechecks: rechecks.clone(), baseline });
        let flight = custody.as_mut().expect("original stored before spawn");
        let q = self.clone(); let worker_token = token.clone(); let application = app.clone();
        let started = std::thread::Builder::new().name("mrk-aqua-open".into()).spawn(move ||
            q.action_worker(application, worker_token, go_receipt, done, rechecks, [Some(parent_done), Some(first_done), Some(final_done)]));
        match started {
            Ok(handle) => { flight.worker = Some(handle); } // Register ACTUAL handle before arming or GO.
            Err(_) => {
                // std::thread::spawn returned a definite failure: no worker/GO
                // or main recheck exists. This is not a dispatch ambiguity.
                self.fail_with("native-default-input");
                let Ok(mut r) = self.record.try_lock() else { self.open_unknown(&token); return true; };
                let retired = flight.input.no_entry(true);
                if !self.action_original(&r, &token) || !retired { self.open_unknown(&token); return true; }
                if let Some(sample) = r.accessibility.as_mut() {
                    *sample = sample.reconciled(token.progress()); sample.custody_known = Some(true);
                    sample.entered = Some(false); sample.native_entered = Some(false);
                    sample.attempted = Some(false); sample.press_returned = Some(false);
                    sample.diagnostic = Some(mrk_macos_installed_native::OpenDiagnostic { site: "admission", error: "ineligible" });
                }
                let current = r.step;
                if !retire_returned_open(self.case, &mut r.pending, current, token.id) { self.open_unknown(&token); return true; }
                drop(r); *custody = None; drop(custody);
                if token.refuse_original_at(prearm_refusal_at.min(self.end), crate::asset_commands::Reason::SourceRefused).is_err() {
                    self.open_unknown(&token);
                }
                return true;
            },
        }
        if let Some(sample) = flight.baseline.accessibility.as_mut() { sample.worker_registered = true; }
        let registered = if let Ok(mut r) = self.record.try_lock() {
            let original = self.action_original(&r, &token);
            if let Some(sample) = r.accessibility.as_mut().filter(|s| s.id == token.id) { sample.worker_registered = true; }
            original
        } else { false };
        // One endpoint includes GO, queued-main proofs, AX, cleanup, receipt,
        // actual worker join and scalar publication. No spawn or blocking
        // Record/PANEL/GuiFacts/owner lock is allowed on this armed relay.
        let end = self.end.min(Instant::now() + Duration::from_secs(2));
        let refusal_at = Instant::now();
        let mut go_published = false;
        let ready = registered && self.timely() && !token.stopped() && Instant::now() < end;
        if ready && token.queue() {
            if flight.go.take().is_some_and(|sender| sender.try_send(Some(end)).is_ok()) { go_published = true; }
            else { self.open_unknown(&token); }
        } else {
            if Instant::now() >= end { token.expire(); self.fail_with("native-default-deadline"); }
            else { self.fail_with("native-default-input"); }
            // Definite no-GO still needs the registered worker's ACTUAL return
            // and join. It has never entered the native/body state machine.
            if !flight.go.take().is_some_and(|sender| sender.try_send(None).is_ok()) { self.open_unknown(&token); }
        }
        if let Ok(mut r) = self.record.try_lock() {
            if let Some(s) = r.accessibility.as_mut().filter(|s| s.id == token.id) { *s = s.reconciled(token.progress()); }
        }
        let mut deadline_observed = false;
        loop {
            // Receipt arrival does not stop this independent deadline owner.
            // Latch BEFORE receiving, inspecting finality, reporting or joining.
            let now = Instant::now();
            let mut expiry_report = false;
            if now >= end && !deadline_observed {
                expiry_report = true;
                deadline_observed = true;
                token.expire(); self.fail_with("native-default-deadline");
            }
            if now >= self.end {
                if expiry_report { self.report_expiry(flight.baseline, token.progress()); }
                self.open_unknown(&token); return true;
            }
            if flight.returned.is_none() {
                if let Ok(receipt) = flight.receipt.try_recv() { flight.returned = Some(receipt); }
            }
            // The deadline latch precedes this existing nonblocking receipt choice.
            // Return DATA may explain a failure; it cannot settle the live worker.
            self.report_open_return(flight, expiry_report);
            if flight.worker.as_ref().is_some_and(|handle| handle.is_finished()) {
                let returned = match flight.worker.take().expect("positively finished original").join() {
                    Ok(returned) => returned,
                    Err(payload) => { std::mem::forget(payload); OpenWorkerReturn::Panicked },
                };
                flight.worker_returned = Some(returned); // Actual join, not a receipt or process exit.
                if Instant::now() >= end {
                    token.expire(); self.fail_with("native-default-deadline");
                    if Instant::now() < self.end && flight.returned.is_none() {
                        if let Ok(receipt) = flight.receipt.try_recv() { flight.returned = Some(receipt); }
                    }
                    self.report_open_return(flight, true);
                }
                break;
            }
            // A worker can remain alive AFTER its body receipt. Observe only
            // this same handle to the original2s/45s endpoints; never detach.
            let wait_end = if token.expired() { self.end } else { end };
            let remaining = wait_end.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                std::thread::sleep(remaining.min(Duration::from_millis(if token.expired() { 5 } else { 1 })));
            }
        }
        if flight.returned.is_none() {
            if let Ok(receipt) = flight.receipt.try_recv() { flight.returned = Some(receipt); }
        }
        // Only after actual worker join: no live worker holds the ledger. Main
        // never takes it; retained queued/uncertain stages cannot be lost here.
        let rechecks_settled = flight.rechecks.try_lock().ok().map(|ledger|
            ledger.iter().enumerate().all(|(index, slot)| slot.settled(&token, index as u32, self.end)));
        if let Ok(mut r) = self.record.try_lock() {
            if let Some(sample) = r.accessibility.as_mut().filter(|s| s.id == token.id) {
                sample.worker_registered = true; sample.worker_joined = true; sample.rechecks_settled = rechecks_settled;
            }
        } else { self.open_unknown(&token); return true; }
        if Instant::now() >= self.end || !flight.token.same(&token) || rechecks_settled != Some(true) {
            self.open_unknown(&token); return true;
        }
        if !go_published && flight.worker_returned == Some(OpenWorkerReturn::NoGo) && flight.returned.is_none() {
            let Ok(mut r) = self.record.try_lock() else { self.open_unknown(&token); return true; };
            let retired = flight.input.no_entry(true);
            if !self.action_original(&r, &token) || !retired { self.open_unknown(&token); return true; }
            if let Some(s) = r.accessibility.as_mut() {
                *s = s.reconciled(token.progress()); s.custody_known = Some(true);
                s.entered = Some(false); s.native_entered = Some(false); s.attempted = Some(false); s.press_returned = Some(false);
                s.diagnostic = Some(mrk_macos_installed_native::OpenDiagnostic { site: "admission",
                    error: if token.expired() { "deadline" } else { "ineligible" } });
            }
            let current = r.step;
            if !retire_returned_open(self.case, &mut r.pending, current, token.id) { self.open_unknown(&token); return true; }
            let deadline_first = first_failure_reason(&self.failure_reason) == Some("native-default-deadline");
            let stop_at = if deadline_first { end } else { refusal_at.min(end) };
            let reason = if deadline_first { crate::asset_commands::Reason::Deadline } else { crate::asset_commands::Reason::SourceRefused };
            drop(r); *custody = None; drop(custody);
            if token.refuse_original_at(stop_at, reason).is_err() { self.open_unknown(&token); }
            return true;
        }
        let Some(receipt) = flight.returned.as_ref() else { self.open_unknown(&token); return true; };
        let returned_at = receipt.returned_at;
        let body = receipt.body;
        let same = go_published && token.same(&receipt.token) && returned_at <= Instant::now() && returned_at < self.end;
        let known = worker_retirement_ready(flight.worker_returned, same, rechecks_settled, body.custody_known(), token.state());
        if !body.succeeded() { self.fail_with("native-default-input"); }
        let Ok(mut r) = self.record.try_lock() else { self.open_unknown(&token); return true; };
        if !self.action_original(&r, &token) { self.open_unknown(&token); return true; }
        let joined = known && token.joined();
        let retired = joined && token.retire();
        let timely = Instant::now() < end && !token.expired();
        if let Some(s) = r.accessibility.as_mut() {
            s.worker_joined = true; s.rechecks_settled = rechecks_settled; s.complete(body, &token, timely);
        }
        if !retired { self.open_unknown(&token); return true; }
        let current = r.step;
        if !retire_returned_open(self.case, &mut r.pending, current, token.id) { self.open_unknown(&token); return true; }
        // The exact same endpoint also includes scalar publication.
        if Instant::now() >= end {
            token.expire(); self.fail_with("native-default-deadline");
            if let Some(s) = r.accessibility.as_mut() { s.expired = true; s.timely = Some(false); }
        }
        let mut success = self.timely() && !token.stopped() && r.accessibility.is_some_and(OpenInputSample::succeeded);
        if success {
            if r.action_returned(r.step) != Ok(false) { self.fail_with("native-duplicate-action"); return true; }
            match r.step {
                Step::OpenProject => { r.native_actions_returned[1] = true; r.step = Step::ProjectSettled; },
                Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i))) => {
                    let Some(c)=r.vault_record.as_mut().and_then(|v|v.upload.cli.as_mut()) else {self.fail_with("native-step");return true;};
                    c.actions[i as usize]=true;r.step=Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Chosen(i)));
                },
                Step::ToolSetup(tool_setup::Step::Native(i)) => {
                    let Some(record)=r.tool_setup.as_mut() else {self.fail_with("tool-setup-original-contract");return true;};
                    record.actions[usize::from(i)]=true;r.step=Step::ToolSetup(tool_setup::Step::Chosen(i));
                },
                Step::Session(session::Step::Native(i)) if self.case.input_accepted(i) => {
                    r.file_actions[usize::from(i)] = true; r.step = Step::Session(session::Step::Chosen(i));
                },
                Step::ProjectFields(project_fields::Step::Native(i)) if project_fields::accepts(i) => {
                    r.field_actions[usize::from(i)] = true; r.step = Step::ProjectFields(project_fields::Step::Chosen(i));
                },
                _ => { self.fail_with("native-step"); return true; },
            }
        }
        if Instant::now() >= end {
            token.expire(); self.fail_with("native-default-deadline"); success = false;
            if let Some(s) = r.accessibility.as_mut() { s.expired = true; s.timely = Some(false); }
        }
        let failed = !success && self.failed.load(Ordering::SeqCst);
        // A timely known input failure predating a slow thread join keeps its
        // earlier original timestamp/reason; later expiry cannot overwrite it.
        let earlier_input_failure = !body.succeeded() && returned_at < end
            && first_failure_reason(&self.failure_reason) == Some("native-default-input");
        let deadline_first = token.expired() && !earlier_input_failure;
        let stop_at = if deadline_first { end } else { returned_at.min(end) };
        let reason = if deadline_first { crate::asset_commands::Reason::Deadline } else { crate::asset_commands::Reason::SourceRefused };
        // Body, main rechecks, CF cleanup, receipt AND actual input worker are
        // all known retired. Only now may ordinary same-original failure cleanup
        // acquire its document/GUI locks. No outer guard crosses that call.
        drop(r); *custody = None; drop(custody);
        if failed && token.refuse_original_at(stop_at, reason).is_err() { self.open_unknown(&token); }
        true
    }

    fn native_step(&self, step: Step) {
        let timely = self.timely();
        {
            let Some(mut r) = self.record() else { return; };
            if r.pending == Some(Pending::Native(step)) && r.step == step {
                if let Some(native) = r.native_dispatch.as_mut().filter(|native| native.step == step) { native.entered = true; }
            }
        }
        let mut action_diagnostic = None; let mut readiness_wait = None;
        let mut prepared_open = None; let mut open_sample = None; let mut binding_return = None;
        let mut field_preparation = None; let mut field_name_preparation = None;
        let result = self.native_step_body(step, timely, &mut action_diagnostic, &mut prepared_open, &mut open_sample,
            &mut binding_return, &mut field_preparation, &mut field_name_preparation, &mut readiness_wait);
        // Preserve the exact first refusal before any Record/cleanup failure.
        if let Err(reason) = result { self.fail_with(reason); }
        let Some(mut r) = self.record() else { return; };
        if r.pending != Some(Pending::Native(step)) || r.step != step { self.fail_with("native-pending-custody"); return; }
        if let Some(native) = r.native_dispatch.as_mut().filter(|native| native.step == step) { native.returned = true; }
        // Only the exact returned body's existing wait branch can mark this
        // same sample. No inference from preparation flags or a missing AX sample.
        if result == Ok(false) && r.native_dispatch.is_some_and(|n| n.step == step && n.entered && n.returned) {
            if let Some(panel) = r.last_panel.as_mut().filter(|p| p.step == step && readiness_wait == Some(p.id)) {
                panel.wait_location = Some("open-directory-readiness");
            }
        }
        if field_preparation.is_some() || field_name_preparation.is_some() {
            if field_preparation.is_some() && field_name_preparation.is_some()
                || !r.native_dispatch.is_some_and(|native| native.step == step && native.entered && native.returned) {
                self.fail_with("native-pending-custody"); return;
            }
        }
        if let Some((i, returned)) = field_preparation {
            if step != Step::ProjectFields(project_fields::Step::Native(i))
                || !r.project_field_record.as_mut().is_some_and(|record| record.preparation(i, returned)) {
                self.fail_with("project-fields-original-contract");
            }
        }
        if let Some((i, returned)) = field_name_preparation {
            if step != Step::ProjectFields(project_fields::Step::Native(i))
                || !r.project_field_record.as_mut().is_some_and(|record| record.name_preparation(i, returned)) {
                self.fail_with("project-fields-original-contract");
            }
        }
        if result == Err("adapter-native-action") && first_failure_reason(&self.failure_reason) == Some("adapter-native-action") {
            r.native_action = action_diagnostic; // This same first error's returned DATA only.
        }
        if let Some(sample) = open_sample {
            if r.accessibility.is_some() { self.fail_with("native-default-custody"); return; }
            r.accessibility = Some(sample);
        }
        if let Some(returned) = binding_return {
            let Some(id) = self.case.open_id(step) else { self.fail_with("native-default-custody"); return; };
            let Some(sample) = r.identity_binding.as_mut().filter(|sample|
                sample.configured(id) && sample.binding.is_none()
                    && sample.configuration == returned.configuration) else { self.fail_with("native-default-custody"); return; };
            sample.binding = Some(returned.binding);
        }
        // Keep the historical wrong-thread refusal conservative. Diagnostics
        // never authorize retirement; a different/unknown owner is untouched.
        if matches!(result, Err("native-wrong-thread" | "native-pending-custody")) { return; }
        let current = r.step;
        if !retire_returned_native(&mut r.pending, current, step) { self.fail_with("native-pending-custody"); return; }
        if let Some(input) = prepared_open {
            if self.case.open_id(step) != Some(input.id) || result != Ok(false) || r.prepared_open.is_some()
                || !r.native_dispatch.is_some_and(|n| n.step == step && n.entered && n.returned)
                || !r.identity_binding.is_some_and(|sample| sample.input_bound(input.id)) {
                self.fail_with("native-default-custody"); return;
            }
            // Publish only the returned preparation, not an action/dispatch
            // success. Nothing native runs after this handoff from the body.
            if r.open_progress.is_some() { self.fail_with("native-default-custody"); return; }
            r.open_progress = Some(input.progress_handle());
            r.pending = Some(Pending::Accessibility(input.id)); r.prepared_open = Some(input); return;
        }
        match result {
            Ok(false) => {},
            Err(_) => {},
            Ok(true) => {
                if let Step::ProjectFields(project_fields::Step::Native(i)) = step {
                    if !matches!(i,4|5) || r.field_actions[usize::from(i)]
                        || !r.project_field_record.as_ref().is_some_and(|record| record.prepared(i)) {
                        self.fail_with("native-duplicate-action"); return;
                    }
                    r.field_actions[usize::from(i)] = true; r.step = Step::ProjectFields(project_fields::Step::Chosen(i)); return;
                }
                if let Step::Session(session::Step::Native(i)) = step {
                    let Some(id) = self.case.input_id(i) else { self.fail_with("native-step"); return; };
                    if self.case.input_accepted(i) || self.case.file_index(id) != Some(i) || r.file_actions[usize::from(i)] {
                        self.fail_with("native-duplicate-action"); return;
                    }
                    r.file_actions[usize::from(i)] = true; r.step = Step::Session(session::Step::Chosen(i)); return;
                }
                let (index,next) = match step {
                    Step::CancelProject => (0,Step::CancelSettled), Step::QuitCancel => (2,Step::QuitCancelled),
                    Step::Quit => (3,Step::Exit), Step::PickerPending => { r.step = Step::Reload; return; },
                    _ => { self.fail_with("native-step"); return; },
                };
                if r.native_actions_returned[index] { self.fail_with("native-duplicate-action"); return; }
                r.native_actions_returned[index] = true;
                r.step = next;
            },
        }
    }
    fn native_step_body(&self, step: Step, timely: bool,
        action_diagnostic: &mut Option<NativeActionSample>, prepared_open: &mut Option<PreparedOpenInput>,
        open_sample: &mut Option<OpenInputSample>, binding_return: &mut Option<mrk_macos_installed_native::IdentityBindingReturn>,
        field_preparation: &mut Option<(u8,mrk_macos_installed_native::ProjectFieldPreparation)>,
        field_name_preparation: &mut Option<(u8,mrk_macos_installed_native::VersionSourceNamePreparation)>,
        readiness_wait: &mut Option<u32>) -> Result<bool, &'static str> {
        // This returned body has made no native query/action. Keep failed,
        // first reason, Step and original endpoint; only its matching slot may
        // retire in the caller, permitting ordinary failure shutdown to check.
        if !native_step_entry(std::thread::current().id() == self.main, timely)? { return Ok(false); }
        use mrk_macos_installed_native::PanelKind;
        let (id,kind) = match step {
            Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i))) if backup_cli::selected(self.case)=>{
                let(id,k,_)=backup_cli::panel(i).ok_or("native-step")?;(id,k)
            },
            Step::CancelProject | Step::PickerPending => (1,PanelKind::Project),
            Step::OpenProject => (self.case.selected_id(),PanelKind::Project),
            Step::ToolSetup(tool_setup::Step::Native(i)) if self.case.tool_index(u32::from(i)+2)==Some(i) => (u32::from(i)+2,self.case.tool_kind(i).ok_or("native-step")?),
            Step::Session(session::Step::Native(i)) => (self.case.input_id(i).ok_or("native-step")?,PanelKind::File),
            Step::ProjectFields(project_fields::Step::Native(i)) if self.case == Case::ProjectFields =>
                (project_fields::id(i).ok_or("native-step")?,project_fields::kind(i).ok_or("native-step")?),
            Step::QuitCancel => (3,PanelKind::Quit), Step::Quit => (self.quit_id(),PanelKind::Quit), _ => return Err("native-step"),
        };
        let open = self.case.open_id(step) == Some(id);
        {
            let r = self.record().ok_or("observer-record-unavailable")?;
            if r.pending != Some(Pending::Native(step)) || r.step != step { return Err("native-pending-custody"); }
        }
        let Some(mut panel) = observed_panel().map_err(|error| error.reason())? else { return Ok(false); };
        {
            let mut r = self.record().ok_or("observer-record-unavailable")?;
            if r.pending != Some(Pending::Native(step)) || r.step != step { return Err("native-pending-custody"); }
            r.last_panel = Some(PanelSample::from_original(step, &panel));
            let attached = if let Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i)))=step {
                r.vault_record.as_ref().and_then(|v|v.upload.cli.as_ref()).ok_or("native-step")?.attached[i as usize]
            } else if let Some(i)=self.case.tool_index(id) {r.tool_setup.as_ref().ok_or("native-step")?.attached[usize::from(i)]}
                else if let Some(i) = self.case.file_index(id) { r.file_attached[usize::from(i)] }
                else if let Some(i) = self.case.field_index(id) { r.field_attached[usize::from(i)] }
                else { r.panel_attached[self.case.panel_index(step).ok_or("native-step")?] };
            if !panel_readiness(&panel, id, kind, attached, r.action_returned(step)?,
                self.case.field_index(id).is_some() || open && r.identity_binding.is_some_and(|s| s.configured(id)))? {
                // Only this known never-attached/no-history phase may wait.
                // No action, progress fact, or renewed endpoint is produced.
                return Ok(false);
            }
            if let Step::UploadKey(vault::upload_key::Step::BackupCli(backup_cli::Step::Native(i)))=step {
                r.vault_record.as_mut().and_then(|v|v.upload.cli.as_mut()).ok_or("native-step")?.attached[i as usize]=true;
            } else if let Some(i)=self.case.tool_index(id) {r.tool_setup.as_mut().ok_or("native-step")?.attached[usize::from(i)]=true;}
            else if let Some(i) = self.case.file_index(id) { r.file_attached[usize::from(i)] = true; }
            else if let Some(i) = self.case.field_index(id) { r.field_attached[usize::from(i)] = true; }
            else { r.panel_attached[self.case.panel_index(step).ok_or("native-step")?] = true; }
        }
        if step == Step::PickerPending { return Ok(true); } // Observation only; never dismiss-as-Cancel.
        if let Some(i) = self.case.field_index(id) {
            let (navigation_prepared, prepared, name_pending) = {
                let r = self.record().ok_or("observer-record-unavailable")?;
                let record = r.project_field_record.as_ref().ok_or("project-fields-original-contract")?;
                (record.navigation_prepared(i), record.prepared(i), record.name_pending(i))
            };
            if !navigation_prepared {
                if !self.timely() { return Err("observer-deadline"); }
                let mut returned = None;
                let result = super::owned_macos::observation::prepare_project_field(id, kind, project_fields::accepts(i), &mut returned);
                *field_preparation = returned.map(|value| (i,value));
                result.map_err(|error| error.reason())?;
                // Publish actual initial-root/options/navigation DATA only
                // after this body returns. It is not final name/Open readiness.
                return Ok(false);
            }
            if !prepared {
                if !name_pending { return Err("project-fields-original-contract"); }
                if !panel.native.version_source_name_ready() { return Ok(false); }
                {
                    let r = self.record().ok_or("observer-record-unavailable")?;
                    if r.pending != Some(Pending::Native(step)) || r.step != step
                        || !r.project_field_record.as_ref().is_some_and(|record| record.name_pending(i)) {
                        return Err("native-pending-custody");
                    }
                }
                if !self.timely() { return Err("observer-deadline"); }
                let mut returned = None;
                let result = super::owned_macos::observation::prepare_version_source_name(id, panel, &mut returned);
                *field_name_preparation = returned.map(|value| (i,value));
                result.map_err(|error| error.reason())?;
                // The sole name phase returned, not selection or Open. A later
                // existing observation may emit only the separate parent ticket.
                return Ok(false);
            }
        }
        let selecting = open && kind == PanelKind::VersionSource;
        let input_ready = if selecting { panel.native.version_source_selection_ready() }
            else { panel.native.directory_ready && panel.native.directory_bound && panel.native.directory_returned };
        if open && !input_ready {
            *readiness_wait = Some(id);
            return Ok(false); // Before any Open action; original deadline remains unchanged.
        }
        if open {
            if !self.timely() { return Err("observer-deadline"); }
            {
                let r = self.record().ok_or("observer-record-unavailable")?;
                if !r.identity_binding.is_some_and(|sample| sample.configured(id) && sample.binding.is_none()) {
                    return Err("native-default-binding");
                }
            }
            let mut sample = OpenInputSample::preparing(id, step);
            let target = self.open_identity_target(id, kind).ok_or("native-default-binding")?;
            let selection = if selecting { Some(panel.native.version_source_selection_ready.take().ok_or("native-default-binding")?) } else { None };
            let prepared = prepare_open_input(id, target, selection, binding_return).map_err(|error| {
                sample.diagnostic = error.binding_diagnostic(); error.reason()
            });
            sample.prepared = prepared.is_ok(); *open_sample = Some(sample);
            *prepared_open = Some(prepared?);
            return Ok(false); // Deliberately NOT a native action return.
        }
        let action = match step {
            Step::CancelProject => PanelAction::ProjectCancel,
            Step::Session(session::Step::Native(i)) if self.case.input_id(i).is_some() && !self.case.input_accepted(i) => PanelAction::FileCancel,
            Step::ProjectFields(project_fields::Step::Native(4)) => PanelAction::FileCancel,
            Step::ProjectFields(project_fields::Step::Native(5)) => PanelAction::ProjectCancel,
            Step::QuitCancel => PanelAction::QuitCancel, Step::Quit => PanelAction::QuitConfirm, _ => return Err("native-step"),
        };
        if !self.timely() { return Err("observer-deadline"); }
        // The original native API rechecks exact attachment before action.
        observe_panel_action(id,action).map_err(|error| {
            *action_diagnostic = error.action_diagnostic().map(|diagnostic| NativeActionSample { step, id, diagnostic });
            error.reason()
        })
    }
    pub(super) fn close_prevented(&self) {
        let Some(mut r) = self.record() else { return; };
        if self.failed.load(Ordering::SeqCst) && r.failure_close_requested { return; }
        let Some(Pending::Close(request)) = r.pending else { self.fail(); return; };
        if !matches!((request,r.step),(Step::CloseCancel,Step::QuitCancel)|(Step::Close,Step::Quit)) {
            self.fail(); return;
        } r.pending = None; r.close_count += 1;
    }
    fn failure_shutdown(self: &Arc<Self>, app: &tauri::AppHandle) {
        let state = app.state::<super::ShellState>();
        let Some(window) = app.get_webview_window(super::MAIN_WINDOW) else { return; };
        let Some(mut r) = self.record() else { return; };
        if r.pending.is_some() || r.failure_quit_attempted { return; }
        if !r.failure_close_requested {
            if !state.document.installed_macos_safe_quit() { return; }
            r.pending = Some(Pending::FailureClose); drop(r);
            let q = self.clone(); let closing = window.clone();
            if window.run_on_main_thread(move || {
                // Document/GuiFacts admission is not TLS PANEL absence.
                // Observe on its actual main thread; any retained object or
                // uncertainty vetoes this sole ordinary shutdown request.
                let absent = matches!(observed_panel(), Ok(None));
                let admitted = absent && closing.state::<super::ShellState>().document.installed_macos_safe_quit();
                let Some(mut r) = q.record() else { return; };
                if r.pending.take() != Some(Pending::FailureClose) { q.fail(); return; }
                if !admitted { r.failure_quit_attempted = true; return; }
                r.failure_close_requested = true; drop(r);
                // Cleanup may run after the action endpoint, but can never
                // clear the failed latch or make this case successful.
                if closing.close().is_err() {
                    if let Some(mut r) = q.record() { r.failure_quit_attempted = true; }
                }
            }).is_err() {
                if let Some(mut r) = self.record() { r.failure_quit_attempted = true; }
            }
            return;
        }
        r.pending = Some(Pending::Native(Step::Quit)); drop(r);
        let q = self.clone();
        if window.run_on_main_thread(move || {
            let result = (|| -> Result<Option<u32>, ()> {
                let Some(p) = observed_panel().map_err(|_| ())? else { return Ok(None); };
                if !matches!(p.native.kind,mrk_macos_installed_native::PanelKind::Quit) || !p.action_allowed
                    || !p.native.started || !p.native.attached || p.native.action_attempted || p.native.close_attempted
                    || p.native.callback_returned || p.native.response.is_some() { return Err(()); }
                Ok(Some(p.id))
            })();
            let Some(mut r) = q.record() else { return; };
            r.pending = None;
            match result {
                Ok(None) => {}, // No object existed; no native action was attempted.
                Ok(Some(id)) => {
                    r.failure_quit_attempted = true; drop(r);
                    // No retry even if this ordinary Quit action is refused.
                    let _ = observe_panel_action(id,PanelAction::QuitConfirm);
                },
                Err(()) => r.failure_quit_attempted = true,
            }
        }).is_err() {
            if let Some(mut r) = self.record() { r.failure_quit_attempted = true; }
        }
    }
    fn dom(&self, original: DomDispatch, raw: &str) {
        let Some(mut r) = self.record() else { return; };
        if !dom_step_entry(r.pending, r.step, original) { self.fail_with("dom-pending-custody"); return; }
        // Keep this guard and marker throughout the body: no lock reacquisition,
        // second dispatch or substituted callback can acquire its custody. A
        // panic unwinds with the marker retained and poisons this Record lock.
        self.dom_body(&mut r, original, raw);
        // Known returned bookkeeping only, including late/malformed failures.
        // This does not restore success or establish native/invocation finality.
        if !retire_returned_dom(&mut r.pending, original) { self.fail_with("dom-pending-custody"); }
    }
    fn dom_body(&self, r: &mut Record, original: DomDispatch, raw: &str) {
        let step = original.step;
        if !self.timely() { return; }
        if raw.len() > 128 * 1024 { self.fail_with("dom-callback-size"); return; }
        let Ok(v) = crate::protocol::strict_json(raw.as_bytes()) else { self.fail_with("dom-callback-json"); return; };
        let Some(object) = v.as_object() else { self.fail_with("dom-callback-object"); return; };
        if matches!(step, Step::ChooseCancel | Step::ChooseProject) {
            let Some(sample) = project_chooser_sample(original, &v) else { self.fail_with("dom-project-chooser-data"); return; };
            if !self.timely() { return; }
            // Only the matching original callback under the SAME Record guard.
            // This returned DATA neither enables a control nor proves finality.
            r.last_project_chooser = Some(sample);
            if v["state"] == "wait" { return; }
        } else {
            if v["state"] == "wait" && object.len() == 1 { return; }
            if v["state"] != "ready" { self.fail_with("dom-callback-state"); return; }
        }
        if let Step::Checks(step)=step {
            let Some(record)=r.checks.as_mut()else{self.fail_with("local-checks-original-contract");return;};
            match record.dom(step,&v){
                Ok(checks::Dom::Next(next))=>{if self.timely(){r.step=Step::Checks(next);}},
                Ok(checks::Dom::Done)=>{
                    if r.fixture.checks.is_none()||r.fixture.verify(true).is_err()||record.readback().is_err(){self.fail_with("local-checks-fixture-contract");return;}
                    if self.timely(){r.file_readback=true;r.step=Step::Close;}
                },
                Err(())=>self.fail_with("local-checks-dom-contract"),
            }
            return;
        }
        if let Step::LocalEdits(step)=step {
            let Some(record)=r.local_edits.as_mut()else{self.fail_with("local-edits-original-contract");return;};
            let result=record.dom(step,&v);
            match result {
                Ok(local_edits::Dom::Wait)=>{},
                Ok(local_edits::Dom::Next(next))=>{if self.timely(){r.step=Step::LocalEdits(next);}},
                Ok(local_edits::Dom::Readback(index,next))=>{
                    let root=r.fixture.root.clone();let uid=r.fixture.uid;
                    let proposal=record.proposal();
                    if !self.timely()||r.fixture.local_edits.as_mut().is_none_or(|f|f.after(&root,uid,index,proposal).is_err()){
                        self.fail_with("local-edits-fixture-contract");return;
                    }
                    if !self.timely(){return;}
                    if record.readback_returned(index).is_err(){self.fail_with("local-edits-original-contract");return;}
                    r.step=Step::LocalEdits(next);
                },
                Ok(local_edits::Dom::Done)=>{
                    if !r.fixture.local_edits.as_ref().is_some_and(|f|record.report(f).is_some())||r.fixture.verify(true).is_err(){self.fail_with("local-edits-fixture-contract");return;}
                    if self.timely(){r.file_readback=true;r.step=Step::Close;}
                },
                Err(())=>self.fail_with("local-edits-dom-contract"),
            }
            return;
        }
        if let Step::Recovery(step) = step {
            let Some(record) = r.recovery_record.as_ref() else { self.fail_with("recovery-dom-contract"); return; };
            let mut observed = record.clone();
            match observed.dom(step, &v) {
                Ok(Some(next)) if self.timely() => { r.recovery_record = Some(observed); r.step = Step::Recovery(next); },
                Ok(Some(_)) => {},
                Ok(None) => {
                    let root = r.fixture.root.clone(); let uid = r.fixture.uid;
                    if r.fixture.recovery.as_mut().is_none_or(|fixture| fixture.finalize(&root,uid).is_err()) {
                        self.fail_with("recovery-fixture-contract"); return;
                    }
                    if !self.timely() { return; }
                    r.recovery_record = Some(observed); r.file_readback = true; r.step = Step::Close;
                },
                Err(()) => self.fail_with("recovery-dom-contract"),
            }
            return;
        }
        if let Step::Ios(step) = step {
            let Case::Ios(case) = self.case else { self.fail_with("ios-dom-contract"); return; };
            let Some(record) = r.ios_record.as_ref() else { self.fail_with("ios-dom-contract"); return; };
            // Comparison DATA only, not an owner/token. Validate a candidate
            // before publishing any ready flag at the same original cutoff.
            let mut observed = record.clone();
            match observed.dom(case, step, &v) {
                Ok(Some(next)) => {
                    if !self.timely() { return; }
                    r.ios_record = Some(observed); r.step = Step::Ios(next);
                },
                Ok(None) => {
                    let Some(snapshot) = observed.terminal().cloned() else { self.fail_with("ios-finality-contract"); return; };
                    let root = r.fixture.root.clone(); let uid = r.fixture.uid;
                    if r.fixture.ios.as_mut().is_none_or(|fixture| fixture.finalize(&root, uid, &snapshot).is_err())
                        || r.fixture.verify(true).is_err() { self.fail_with("ios-fixture-contract"); return; }
                    if !self.timely() { return; }
                    r.ios_record = Some(observed); r.file_readback = true;
                    r.step = if case.inputs() { Step::Session(session::Step::LockPage) } else { Step::Close };
                },
                Err(()) => self.fail_with("ios-dom-contract"),
            }
            return;
        }
        if let Step::Session(step) = step {
            let Some(session) = r.session_record.as_ref() else { self.fail_with("session-dom-contract"); return; };
            let mut observed = session.clone();
            match observed.dom(step, &v) {
                Ok(next) if self.timely() => { r.session_record = Some(observed); r.step = Step::Session(next); },
                Ok(_) => {}, Err(()) => self.fail_with("session-dom-contract"),
            }
            return;
        }
        if let Step::ProjectFields(step) = step {
            let Some(record) = r.project_field_record.as_ref() else { self.fail_with("project-fields-dom-contract"); return; };
            let mut observed = record.clone();
            match observed.dom(step, &v) {
                Ok(next) if self.timely() => { r.project_field_record = Some(observed); r.step = Step::ProjectFields(next); },
                Ok(_) => {}, Err(()) => self.fail_with("project-fields-dom-contract"),
            }
            return;
        }
        let review_round = match step { Step::Review(i) => Some(i), Step::KeptReview => Some(0), Step::RetainedReview => Some(1), _ => None };
        if let Some(i) = review_round {
            if !r.sessions.get(i).is_some_and(|s| s.live_review() && s.review.as_ref() == v.get("review"))
                || v["project"].as_str() != self.project_path.to_str() { self.fail(); return; }
            if matches!(step,Step::KeptReview|Step::RetainedReview) && r.fixture.verify(step == Step::RetainedReview).is_err() {
                self.fail(); return;
            }
        }
        let valid = match step {
            Step::ReadEnvironment => v["mode"] == "available" && v["title"] == "Bundled runtime"
                && v["platform"] == "macos" && v["rows"].as_u64() == Some(r.methods as u64)
                && v["available"].as_u64() == Some(self.case.methods() as u64) && v["unavailable"].as_u64() == Some((r.methods - self.case.methods()) as u64),
            Step::ReadCancelled => r.cancel_settled && v["unselected"] == true && v["chooseEnabled"] == true,
            Step::Snapshot => r.project_settled && r.snapshots == 1 && v["name"] == self.case.project_name()
                && v["configuration"] == (if matches!(self.case, Case::Ios(c) if c.recovery()) { "Not configured" }
                    else if matches!(self.case, Case::NoopStale | Case::Ios(_) | Case::ProjectFields | Case::LocalEdits(_) | Case::Checks(_)) { "Format-valid only" } else { "Not configured" }),
            Step::Suggestion => r.suggestion.as_ref() == v.get("provenance"),
            Step::Draft => v["source"] == "version.properties" && v["saveAvailable"] == true
                && v["dirty"].as_bool() == Some(self.case != Case::NoopStale),
            Step::Validation => r.validation && v["title"] == "Format validation complete" && v["issues"] == 0,
            Step::Previewed => r.preview.as_ref() == v.get("preview") && v["current"] == true,
            Step::Requirements => r.requirements.as_ref() == v.get("roles") && v["host"] == "Core host: macos"
                && v["notChecked"] == 3,
            Step::GitHubProposal => r.workflows.as_ref() == v.get("workflows") && v["localAvailable"] == false
                && v["remoteAvailable"] == false && v["badge"] == "GitHub not contacted",
            Step::Confirmation(i)|Step::Acknowledged(i) => {
                let Some(s) = r.sessions.get(i) else { self.fail(); return; };
                let acknowledged = matches!(step,Step::Acknowledged(_));
                s.live_review() && v["project"].as_str() == self.project_path.to_str()
                    && s.review.as_ref().is_some_and(|sample| v["files"] == sample["files"])
                    && v["title"] == (if self.no_op(i) { "Confirm the no-op plan?" } else { "Apply this configuration save?" })
                    && v["checked"].as_bool() == Some(acknowledged) && v["applyAvailable"].as_bool() == Some(acknowledged)
                    && v["draftRevision"].as_u64() == Some(self.revisions(i).0 as u64)
            },
            Step::Applied(i) => {
                let Some(s) = r.sessions.get(i) else { self.fail(); return; };
                let Some(core) = &s.projection.core_outcome else { self.fail(); return; };
                let expected = match (self.case,i) { (Case::FirstSave,0) => "Submitted configuration saved",
                    (Case::NoopStale,0) => "No changes needed", (Case::NoopStale,1) => "Save session ended; draft retained", _ => "" };
                s.finality.is_some() && v["title"] == expected && v["source"] == self.expected_draft(i)["version"]["source"]
                    && v["facts"] == json!([["Transaction effect",core.effect],["Journal",core.journal],
                        ["Core resources",core.resources],["Native finality","settled"]])
                    && (i != 1 || v["code"] == "stale_revision" && v["dirty"] == true)
            },
            Step::Readback => r.snapshots == 2 && v["name"] == self.case.name() && v["configuration"] == "Format-valid only"
                && v["applicationId"] == APP_ID && v["stale"] == false,
            Step::ChangedDraft => v["source"] == "stale-version.properties" && v["dirty"] == true && v["saveAvailable"] == true,
            _ => true,
        };
        if !valid { self.fail(); return; }
        // Parsing and witness/fixture checks spend the same original deadline.
        // Recheck immediately before any ready flags, counts or Step transition.
        if !self.timely() { return; }
        r.step = match step {
            Step::Environment => Step::ReadEnvironment,
            Step::ReadEnvironment => if self.case == Case::Installation { Step::Installation(installation_check::Step::StartCancelled) } else { Step::Dashboard },
            Step::Dashboard => if self.case == Case::FirstSave { Step::ChooseCancel } else { Step::ChooseProject },
            Step::ChooseCancel => { r.project_calls += 1; Step::CancelProject }, Step::ReadCancelled => Step::ChooseProject,
            Step::ChooseProject => { r.project_calls += 1; if self.case == Case::PickerLoss { Step::PickerPending } else { Step::OpenProject } },
            Step::Snapshot => if self.checks_case(){Step::Checks(checks::Step::Navigate)}else if self.local_case(){Step::LocalEdits(local_edits::Step::Navigate)}else if self.case == Case::PendingRecovery { Step::Recovery(recovery::Step::Navigate) }
                else if self.case.inputs() { Step::Session(session::Step::Navigate) }
                else if self.case == Case::Vault(vault::Case::UploadKey(vault::upload_key::Case::ColdReopen)) { Step::UploadKey(vault::upload_key::Step::Cold(vault::upload_key::restart::Step::Open)) }
                else if matches!(self.case, Case::Vault(_)) { Step::Vault(vault::Step::Open) }
                else if self.case == Case::ProjectFields { Step::ProjectFields(project_fields::Step::Navigate(0)) }
                else if matches!(self.case, Case::Ios(_)) { Step::Ios(ios::Step::Navigate) } else { Step::Settings },
            Step::Settings => if self.case == Case::NoopStale { Step::Draft } else { Step::Suggest },
            Step::Suggest => Step::Suggestion, Step::Suggestion => Step::Adopt, Step::Adopt => Step::Draft,
            Step::Draft => { r.draft_visible = true; Step::Validate }, Step::Validate => Step::Validation,
            Step::Validation => Step::Preview, Step::Preview => Step::Previewed,
            Step::Previewed => if self.case == Case::FirstSave { Step::RequirementsPage } else { Step::Prepare(0) },
            Step::RequirementsPage => Step::LoadRequirements, Step::LoadRequirements => Step::Requirements,
            Step::Requirements => Step::GitHubPage, Step::GitHubPage => Step::GitHubRepository,
            Step::GitHubRepository => Step::GitHubSha, Step::GitHubSha => Step::GitHubPropose,
            Step::GitHubPropose => Step::GitHubProposal, Step::GitHubProposal => { r.guidance_visible = true; Step::ReturnSettings },
            Step::ReturnSettings => Step::Prepare(0), Step::Prepare(i) => Step::Review(i),
            Step::Review(i) => {
                r.sessions[i].review_visible = true;
                if self.case == Case::SaveLoss { Step::Reload } else if i == 1 {
                    if self.case == Case::FirstSave { Step::CloseCancel } else { Step::MutateIgnore }
                } else { Step::OpenConfirmation(i) }
            },
            Step::OpenConfirmation(i) => { r.sessions[i].confirmation_count += 1; Step::Confirmation(i) },
            Step::Confirmation(i) => if self.case == Case::FirstSave && !r.keep_reviewing { Step::KeepReviewing } else { Step::Acknowledge(i) },
            Step::KeepReviewing => Step::KeptReview, Step::KeptReview => { r.keep_reviewing = true; Step::OpenConfirmation(0) },
            Step::Acknowledge(i) => Step::Acknowledged(i), Step::Acknowledged(i) => { r.sessions[i].acknowledged = true; Step::Apply(i) },
            Step::Apply(i) => Step::Applied(i),
            Step::Applied(i) => match (self.case,i) {
                (Case::FirstSave,0) => { r.saved_visible = true; Step::ReadbackPage },
                (Case::NoopStale,0) => { r.noop_visible = true; Step::ChangeDraft },
                (Case::NoopStale,1) => { r.stale_visible = true; Step::Close }, _ => { self.fail(); return; },
            },
            Step::ReadbackPage => Step::Refresh, Step::Refresh => Step::Readback, Step::Readback => Step::SavedSettings,
            Step::SavedSettings => Step::Prepare(1), Step::ChangeDraft => Step::ChangedDraft, Step::ChangedDraft => Step::Prepare(1),
            Step::RetainedReview => Step::Close, _ => { self.fail(); return; },
        };
    }
    pub(super) fn relay_joined(&self, joined: bool) {
        let Some(mut r) = self.record() else { return; };
        if !joined || r.relay_joined { self.fail_with("relay-join-contract"); return; } r.relay_joined = true;
    }
    pub(super) fn actual_exit(&self, ready: bool, document: &DocumentBinding, edits: &EditOwner) {
        if let Ok(status) = edits.status() { self.edit_status(&status,edits); } else { self.fail_with("exit-edit-status"); }
        let session = (self.case.inputs() || self.case == Case::ProjectFields).then(|| document.installed_macos_session_snapshot()).flatten();
        let vault_snapshot = self.vault.as_ref().and_then(|_| document.installed_macos_vault_snapshot());
        // Dedicated real no-project Quit; never manufacture a picker/project
        // witness to satisfy the existing selected-project finality getter.
        let installation_finality = if self.case == Case::Installation {
            let Some(r) = self.record() else { return; };
            let witness = r.installation_record.as_ref().and_then(installation_check::Record::witness);
            drop(r);
            Some(witness.as_ref().is_some_and(|witness|
                document.installed_macos_installation_final(installation_check::QUIT_ID, installation_check::MATCHING_ID, witness)))
        } else { None };
        let Some(mut r) = self.record() else { return; };
        let finality = installation_finality.unwrap_or_else(|| document.installed_macos_final(
            self.quit_id(),r.project_witness.as_ref(),r.picker_witness.as_ref(),self.case.loses_document()));
        if !ready || !finality || !r.relay_joined || r.actual_exit || r.step != Step::Exit || r.pending.is_some()
            || !r.native_actions_returned[3] || !r.sessions.iter().all(|s| s.finality.is_some())
            || self.case.inputs() && !r.session_record.as_mut().is_some_and(|record| session.as_ref().is_some_and(|s| record.final_originals(s)))
            || self.case == Case::ProjectFields && !r.project_field_record.as_mut().is_some_and(|record|
                session.as_ref().is_some_and(|s| record.final_originals(s)))
            || self.vault.as_ref().is_some_and(|control| !r.vault_record.as_mut().is_some_and(|record|
                vault_snapshot.as_ref().is_some_and(|s|record.final_originals(s, control))))
            || self.git_upstream.as_ref().is_some_and(|c|!r.git_upstream.as_mut().is_some_and(|v|v.final_originals(c,self.quit_id(),finality)))
            || self.git_cli.as_ref().is_some_and(|c|!r.git_cli.as_mut().is_some_and(|v|v.final_originals(c,self.quit_id(),finality)))
            || self.git_push.as_ref().is_some_and(|c|!r.git_push.as_mut().is_some_and(|v|v.final_originals(c,self.quit_id(),finality)))
            || self.git_fetch.as_ref().is_some_and(|c|!r.git_fetch.as_mut().is_some_and(|v|v.final_originals(c,self.quit_id(),finality)))
            || self.tool_setup.as_ref().is_some_and(|c|!r.tool_setup.as_mut().is_some_and(|v|v.final_originals(c,self.quit_id(),finality)))
            || self.checks_case()&&!r.checks.as_ref().zip(r.fixture.checks.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some())
            || self.local_case()&&!r.local_edits.as_ref().zip(r.fixture.local_edits.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some())
            || matches!(self.case,Case::Identity(_))&&!r.identity.as_ref().zip(r.fixture.identity.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some())
            || self.case == Case::Installation && !r.installation_record.as_mut().is_some_and(|record|
                record.final_originals(installation_check::QUIT_ID, installation_check::MATCHING_ID, finality)) {
            self.fail_with("exit-finality-contract"); return;
        }
        r.originals_final = true; r.actual_exit = true;
    }
    fn final_fixture_shape(&self, r: &Record) -> bool {
        self.timely() && r.step == Step::Exit && r.actual_exit && r.originals_final
            && r.relay_joined && r.pending.is_none() && r.file_readback
            && r.fixture.git_cli.is_none()
            && r.fixture.root == self.project_path
            && matches!(self.case, Case::ToolSetup(_) | Case::GitFetch(_) | Case::GitPush(_) | Case::GitUpstream)
            && r.fixture.tools.is_some() == matches!(self.case, Case::ToolSetup(_))
            && r.fixture.git_fetch.is_some() == matches!(self.case, Case::GitFetch(_))
            && r.fixture.git_push.is_some() == matches!(self.case, Case::GitPush(_))
            && r.fixture.git_upstream.is_some() == (self.case == Case::GitUpstream)
    }
    fn finish(&self) -> Option<Value> {
        if !self.timely() { return None; }
        let git_cli_readback = if let Some(c)=&self.git_cli {
            let r=self.record()?;
            let expected=git_cli::FinalReadback::capture(&r,c)?;
            drop(r);
            if !self.timely()||expected.verify().is_err(){return None;}
            Some(expected)
        }else{None};
        let installation_readback = if self.case == Case::Installation {
            let r = self.record()?;
            let expected = installation_check::FinalReadback::capture(&r)?;
            drop(r);
            if !self.timely() || expected.verify().is_err() { return None; }
            Some(expected)
        } else { None };
        // These fixtures intentionally refuse the unrelated config-save
        // verifier. Read the SAME original expectations outside Record, after
        // actual Quit, then rematch them before any report can be returned.
        let verified_fixture = match self.case {
            Case::ToolSetup(_) => { self.tool_final_fixture_readback()?; Some(self.case) }
            Case::GitFetch(_) => { self.git_fetch_final_fixture_readback()?; Some(self.case) }
            Case::GitPush(_) => { self.git_push_final_fixture_readback()?; Some(self.case) }
            Case::GitUpstream => { self.git_upstream_final_fixture_readback()?; Some(self.case) }
            _ => None,
        };
        let separate_fixture = final_fixture_route(self.case, verified_fixture).ok()?;
        let r = self.record()?;
        if !self.timely() { return None; }
        // The App has already returned. This is saved registration history,
        // not a renewed live-owner permission or a fabricated successful grant.
        let normal_registered = self.ios.as_ref().is_some_and(|control| control.normal_session_registered());
        let project_open = r.project_open();
        let accessibility = project_open.map(|p| p.0);
        let identity_binding = project_open.map(|p| p.1);
        let completion_selection = project_open.map(|p| p.2);
        let common = r.attached && r.loaded && r.info && r.catalog && r.capability && r.actual_exit && r.originals_final
            && (self.case.functional_entry().is_none() || r.functional_project_id == Some(self.case.selected_id())
                && r.evaluations == 0 && r.last_project_chooser.is_none())
            && r.original_window.is_some_and(|s| s.admitted && s.positive())
            && r.relay_joined && r.pending.is_none() && r.step == Step::Exit && r.file_readback
            && r.ax_trusted && r.prepared_open.is_none()
            && (if matches!(self.case, Case::PickerLoss | Case::Installation) { accessibility.is_none() && r.identity_binding.is_none() && r.completion_selection.is_none() }
                else { accessibility.is_some_and(|s| s.id == self.case.selected_id() && s.succeeded())
                    && identity_binding.is_some_and(|sample| sample.input_bound(self.case.selected_id()))
                    && completion_selection.is_some_and(|sample| sample.succeeded(self.case.selected_id())) })
            && r.sessions.len() == self.case.rounds() && r.sessions.iter().all(|s| s.review_visible && s.finality.is_some())
            && (self.case == Case::FirstSave || r.panel_attached == (if self.case == Case::Installation { [false,true,false,false] } else { [true,true,false,false] }))
            && r.project_calls == (if self.case == Case::Installation { 0 } else if self.case == Case::FirstSave { 2 } else { 1 });
        let specific = match self.case {
            Case::Cli => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.sessions.is_empty()
                &&r.cli.as_ref().is_some_and(|c|c.report().is_some()),
            Case::GitCli(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.sessions.is_empty()
                &&r.git_cli.as_ref().zip(self.git_cli.as_ref()).is_some_and(|(v,c)|v.report(c).is_some())
                &&r.panel_history.len()==1&&r.panel_history.iter().all(|p|p.sample.id==1&&p.sample.succeeded()
                    &&p.progress.snapshot().state=="retired"&&p.identity.input_bound(1)&&p.completion.succeeded(1)),
            Case::GitUpstream => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.sessions.is_empty()
                &&r.git_upstream.as_ref().zip(self.git_upstream.as_ref()).is_some_and(|(v,c)|v.report(c).is_some())
                &&r.panel_history.len()==1&&r.panel_history.iter().all(|p|p.sample.id==1&&p.sample.succeeded()
                    &&p.progress.snapshot().state=="retired"&&p.identity.input_bound(1)&&p.completion.succeeded(1)),
            Case::GitPush(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.sessions.is_empty()
                &&r.git_push.as_ref().zip(self.git_push.as_ref()).is_some_and(|(v,c)|v.report(c).is_some())
                &&r.panel_history.len()==1&&r.panel_history.iter().all(|p|p.sample.id==1&&p.sample.succeeded()
                    &&p.progress.snapshot().state=="retired"&&p.identity.input_bound(1)&&p.completion.succeeded(1)),
            Case::GitFetch(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.sessions.is_empty()
                &&r.git_fetch.as_ref().zip(self.git_fetch.as_ref()).is_some_and(|(v,c)|v.report(c).is_some())
                &&r.panel_history.len()==1&&r.panel_history.iter().all(|p|p.sample.id==1&&p.sample.succeeded()
                    &&p.progress.snapshot().state=="retired"&&p.identity.input_bound(1)&&p.completion.succeeded(1)),
            Case::ToolSetup(_) => r.project_settled && r.snapshots==1 && r.close_count==1 && !r.quit_cancelled
                && r.native_actions_returned==[false,true,false,true] && r.sessions.is_empty()
                && r.tool_setup.as_ref().zip(self.tool_setup.as_ref()).is_some_and(|(v,c)|v.report(c).is_some())
                && r.panel_history.len()==(self.quit_id()-1) as usize
                && r.panel_history.iter().enumerate().all(|(i,p)|p.sample.id as usize==i+1 && p.sample.succeeded()
                    && p.progress.snapshot().state=="retired" && p.identity.input_bound(p.sample.id) && p.completion.succeeded(p.sample.id)),
            Case::Identity(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.session_record.is_none()&&r.ios_record.is_none()
                &&r.identity.as_ref().zip(r.fixture.identity.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some()),
            Case::Checks(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.session_record.is_none()&&r.ios_record.is_none()
                &&r.checks.as_ref().zip(r.fixture.checks.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some()),
            Case::LocalEdits(_) => r.project_settled&&r.snapshots==1&&r.close_count==1&&!r.quit_cancelled
                &&r.native_actions_returned==[false,true,false,true]&&r.session_record.is_none()&&r.ios_record.is_none()
                &&r.local_edits.as_ref().zip(r.fixture.local_edits.as_ref()).is_some_and(|(record,fixture)|record.report(fixture).is_some()),
            Case::PendingRecovery => r.project_settled && r.snapshots == 1 && r.close_count == 1 && !r.quit_cancelled
                && r.native_actions_returned == [false,true,false,true] && r.session_record.is_none() && r.ios_record.is_none()
                && r.recovery_record.as_ref().zip(self.recovery.as_ref()).is_some_and(|(record,control)| record.report(control).is_some()),
            Case::Installation => installation_check::no_project(&r) && r.close_count == 1 && !r.quit_cancelled
                && r.native_actions_returned == [false,false,false,true]
                && r.installation_record.as_ref().is_some_and(|record| record.report().is_some()),
            Case::Vault(_) => r.project_settled && r.snapshots == 1 && r.close_count == 1
                && r.native_actions_returned == [false,true,false,true] && r.session_record.is_none() && r.ios_record.is_none()
                && r.vault_record.as_ref().zip(self.vault.as_ref()).is_some_and(|(record,control)|record.report(control).is_some()),
            Case::FirstSave => r.cancel_settled && r.project_settled && r.keep_reviewing && r.saved_visible && r.guidance_visible
                && r.snapshots == 2 && r.quit_cancelled && r.close_count == 2 && r.native_actions_returned == [true;4]
                && r.panel_attached == [true;4] && r.fixture.written && !r.fixture.mutated,
            Case::NoopStale => r.project_settled && r.noop_visible && r.stale_visible && r.fixture.mutated && !r.fixture.written
                && r.close_count == 1 && r.native_actions_returned == [false,true,false,true] && r.snapshots == 1,
            Case::PickerLoss => r.picker_witness.is_some() && r.project.is_none() && r.sessions.is_empty()
                && r.native_actions_returned == [false,false,false,true] && r.loss_settled && r.close_count == 1,
            Case::SaveLoss => r.project_settled && r.review_witness.is_some() && r.loss_settled && r.close_count == 1
                && r.native_actions_returned == [false,true,false,true] && r.sessions[0].apply_requested == false,
            Case::ProjectFields => r.project_settled && r.snapshots == 1 && r.close_count == 1
                && r.native_actions_returned == [false,true,false,true] && r.field_attached == [true;project_fields::COUNT]
                && r.field_actions == [true;project_fields::COUNT] && r.file_attached == [false;7] && r.file_actions == [false;7]
                && r.session_record.is_none() && r.ios_record.is_none()
                && r.project_field_record.as_ref().is_some_and(|record| record.report(
                    self.project_fields.as_ref().and_then(|c| c.registered()),
                    r.fixture.project_fields.as_ref().is_some_and(|f| f.restored())).is_some())
                && r.panel_history.len() == 9 && r.panel_history.iter().zip([1,2,3,4,5,8,9,10,11]).all(|(p,id)|
                    p.sample.id == id && p.sample.succeeded() && p.progress.snapshot().state == "retired"
                        && p.identity.input_bound(id) && p.completion.succeeded(id))
                && r.open_sample().is_none() && r.identity_binding.is_none() && r.completion_selection.is_none(),
            Case::Ios(case) => r.project_settled && r.snapshots == 1 && r.close_count == 1
                && r.native_actions_returned == [false,true,false,true]
                && (if case.input_only() { r.ios_record.is_none() }
                    else { r.ios_record.as_ref().is_some_and(|record| record.report(case).is_some()) })
                && (!case.inputs() || r.session_record.as_ref().is_some_and(|record| record.report(normal_registered).is_some())
                    && r.panel_history.len() == 1 + (0..session::count(case) as u8).filter(|i| session::accepted(case,*i)).count()
                    && r.panel_history.iter().enumerate().all(|(i,p)| p.sample.id == (if i == 0 { self.case.selected_id() }
                        else { session::choose_id(case, i as u8 - 1).unwrap_or(0) }) && p.sample.succeeded()
                        && p.progress.snapshot().state == "retired" && p.identity.input_bound(p.sample.id) && p.completion.succeeded(p.sample.id))
                    && r.file_attached.iter().enumerate().all(|(i,b)| *b == (i < session::count(case)))
                    && r.file_actions.iter().enumerate().all(|(i,b)| *b == (i < session::count(case)))
                    && r.open_sample().is_none() && r.identity_binding.is_none() && r.completion_selection.is_none()),
        };
        if !common || !specific { return None; }
        if self.case == Case::Installation {
            // Same completed originals/normal Quit and bounded fixture DATA
            // must survive the real final readback outside this Record guard.
            if !installation_readback.as_ref()?.matches(&r) { return None; }
        } else if let Some(c)=&self.git_cli {
            if !git_cli_readback.as_ref()?.matches(&r,c){return None;}
        } else if !separate_fixture && r.fixture.verify(matches!(self.case,Case::FirstSave|Case::NoopStale|Case::ProjectFields|Case::Vault(vault::Case::UploadKey(_)))).is_err() { return None; }
        let sessions: Vec<_> = r.sessions.iter().map(|s| {
            let f = s.finality.as_ref()?; let p = s.projection.prepared.as_ref()?;
            Some(json!({"draftRevision":p.draft_revision,"baselineGeneration":p.baseline_generation,
                "files":p.view.files,"createReleaseDirectory":p.view.create_release_directory,
                "reviewMatched":s.review_visible,"confirmationsOpened":s.confirmation_count,"acknowledged":s.acknowledged,
                "apply":s.apply_requested,"outcome":s.projection.core_outcome,"nativeReason":s.projection.native_reason,
                "nativeFinality":s.projection.native_finality,"writerFrames":f.writer_frames,"stdoutFrames":f.stdout_frames,
                "originalsJoined":finality(f,&s.projection,if s.apply_requested { 3 } else { 2 })}))
        }).collect::<Option<Vec<_>>>()?;
        let mut report = json!({"schemaVersion":1,"sourceCommit":option_env!("GITHUB_SHA"),"runId":option_env!("GITHUB_RUN_ID"),
            "runAttempt":option_env!("GITHUB_RUN_ATTEMPT"),"case":self.case.name(),"instrumentedEngineeringApp":true,
            "shippingBinaryQualified":false,"distributionQualified":false,"methods":"fourteen-passive-with-session-assessment","actionsAvailable":false,
            "native":{"projectCancelSettled":r.cancel_settled,"selectedPathMatched":r.project_settled && completion_selection.is_some_and(|s| s.succeeded(self.case.selected_id())),
                "originalWindow":r.original_window.map(OriginalWindowSample::value),
                "panelAttachments":r.panel_attached,"controlReturns":r.native_actions_returned,
                "accessibilityTrustedWithoutPrompt":r.ax_trusted,"projectOpenInput":accessibility.map(OpenInputSample::value),
                "projectOpenBinding":identity_binding.map(IdentitySample::value),
                "projectCompletionSelection":completion_selection.map(CompletionSample::value),
                "quitCancelKeptOriginalReview":r.quit_cancelled,"originalDocumentAndQuitSettled":r.originals_final},
            "saveSessions":sessions,"freshCoreReadback":self.case == Case::FirstSave && r.snapshots == 2,
            "syntheticFileReadback":r.file_readback,"staleMarkerWriterReturnedAndClosed":r.fixture.mutated,
            "reload":{"requested":r.reload_requested,"dispatchReturned":r.reload_returned,"navigationDenied":r.reload_navigation,
                "secondStarted":r.loss_seen,"originalLossSettled":r.loss_settled,"webProcessCrashTested":false},
            "originalRelayJoined":r.relay_joined,"actualExit":r.actual_exit,
            "scope":if self.case.functional_entry().is_some() { FUNCTIONAL_SCOPE }
                else { "programmatic genuine controls; no Store, release, distribution or physical-device evidence" }});
        #[cfg(feature = "macos-local-git-acceptance")]
        {
            let local = local_git_acceptance::current()?;
            report["localAcceptance"] = json!({"environment":"local-Mac-not-Actions",
                "baseCommit":local.base_commit,"workingTreeSha256":local.tree_sha256,"id":local.id});
        }
        if let Some(c)=&self.git_push {report["gitPush"]=r.git_push.as_ref()?.report(c)?;}
        if let Some(c)=&self.git_upstream {report["gitUpstream"]=r.git_upstream.as_ref()?.report(c)?;}
        if let Some(c)=&self.git_cli {report["gitCli"]=r.git_cli.as_ref()?.report(c)?;}
        if let Some(c)=&self.git_fetch {report["gitFetch"]=r.git_fetch.as_ref()?.report(c)?;}
        if let Some(c)=&self.tool_setup {report["toolSetup"]=r.tool_setup.as_ref()?.report(c)?;}
        if self.checks_case(){report["localChecks"]=r.checks.as_ref()?.report(r.fixture.checks.as_ref()?)?;}
        if self.local_case(){report["localEdits"]=r.local_edits.as_ref()?.report(r.fixture.local_edits.as_ref()?)?;}
        if let Some(control) = self.recovery.as_ref() { report["projectRecovery"] = r.recovery_record.as_ref()?.report(control)?; }
        if let Some(control) = self.vault.as_ref() { report["vaultHelper"] = r.vault_record.as_ref()?.report(control)?; }
        if self.case == Case::Installation { report["installationInspection"] = r.installation_record.as_ref()?.report()?; }
        if self.case==Case::Cli{report["installedCli"]=r.cli.as_ref()?.report()?;}
        if let Case::Ios(case) = self.case {
            if case.operation().is_some() { report["iosArchive"] = r.ios_record.as_ref()?.report(case)?; }
            if case.inputs() {
                report["signingInputs"] = r.session_record.as_ref()?.report(normal_registered)?;
            }
        }
        if self.case == Case::ProjectFields {
            report["projectFields"] = r.project_field_record.as_ref()?.report(
                self.project_fields.as_ref().and_then(|c| c.registered()),
                r.fixture.project_fields.as_ref().is_some_and(|f| f.restored()))?;
            report["projectFields"]["panelAttachments"] = json!(r.field_attached);
            report["projectFields"]["controlReturns"] = json!(r.field_actions);
            report["projectFields"]["acceptedOpenHistories"] = json!(r.panel_history.iter().map(|p| {
                let mut value = json!({"operationId":p.sample.id,"kind":self.case.kind_name(p.sample.id),
                    "originalInputSucceeded":p.sample.reconciled(p.progress.snapshot()).succeeded(),
                    "originalBarrierRetired":p.progress.snapshot().state == "retired",
                    "originalBindingMatched":p.identity.input_bound(p.sample.id),
                    "originalCompletionMatched":p.completion.succeeded(p.sample.id)});
                if p.sample.selection {
                    value["selectionInput"] = p.sample.reconciled(p.progress.snapshot()).value();
                    value["selectionBinding"] = p.identity.value();
                    value["selectionCompletion"] = p.completion.value();
                }
                value
            }).collect::<Vec<_>>());
        }
        if matches!(self.case,Case::Identity(_)) {
            report["projectIdentity"]=r.identity.as_ref()?.report(r.fixture.identity.as_ref()?)?;
        }
        self.timely().then_some(report)
    }
}

fn phase(p: edit::Phase) -> u8 { match p { edit::Phase::Opening => 0,edit::Phase::Editing => 1,edit::Phase::Preparing => 2,
    edit::Phase::Reviewing => 3,edit::Phase::Applying => 4,edit::Phase::Finalizing => 5,edit::Phase::Final => 6,edit::Phase::Unknown => 7 } }
fn finality(f: &InstalledConfigFinality, p: &EditProjection, frames: usize) -> bool {
    f.session_id == p.session_id && f.project_id == p.project_id && f.owner_generation == p.owner_generation
        && f.writer_frames == frames && f.stdout_frames == 3 && f.inspection_joined && f.acquisition_joined && f.child_waited_success
        && f.stdin_closed && f.stdout_eof_closed && f.stderr_eof_closed && f.io_joined
        && f.driver_joined && f.watchdog_joined && f.manager_joined && f.runtime_ledger_settled && f.runtime_settlement_joined
}
fn assurance(v: &Value, basis: &str) -> bool { v["assurance"]["basis"] == basis && v["assurance"]["releaseReadiness"] == "unknown"
    && ["projectCodeExecuted","toolsProbed","credentialsRead","gitObserved","storeContacted","writesPerformed"]
        .iter().all(|k| v["assurance"][*k] == false) }
fn format_valid(v: &Value) -> bool { v["valid"] == true && v["state"] == "format-valid" && v["issues"].as_array().is_some_and(Vec::is_empty)
    && v["requirements"].as_array().is_some_and(|r| r.len() <= 128 && r.iter().all(|r| r["state"] == "unknown")) && assurance(v,"schema-policy") }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordedSelectionObject { FixtureRoot, CapturedApp, CapturedRelease, MetadataChanged, Different, Unavailable }
impl RecordedSelectionObject {
    fn label(self) -> &'static str { match self {
        Self::FixtureRoot => "fixture-root-all5", Self::CapturedApp => "captured-app-all5",
        Self::CapturedRelease => "captured-release-all5", Self::MetadataChanged => "captured-object-metadata-changed",
        Self::Different => "different-object", Self::Unavailable => "unavailable",
    }}
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectionLocation { CurrentProject, CurrentApp, CurrentRelease, OtherCase, CaseCwd, CaseHome, CaseTmp,
    NamespaceOther, OutsideNamespace, Unavailable }
impl SelectionLocation {
    fn label(self) -> &'static str { match self {
        Self::CurrentProject => "current-project", Self::CurrentApp => "current-app", Self::CurrentRelease => "current-release",
        Self::OtherCase => "other-case", Self::CaseCwd => "case-cwd", Self::CaseHome => "case-home", Self::CaseTmp => "case-tmp",
        Self::NamespaceOther => "namespace-other", Self::OutsideNamespace => "outside-namespace", Self::Unavailable => "unavailable",
    }}
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProjectSelectionSample { custody: InstalledMacSelectionCustody, object: RecordedSelectionObject, location: SelectionLocation }
impl ProjectSelectionSample {
    fn from_data(data: Option<&InstalledMacProjectSelectionData>, returned: &Project, case: Case, fixture: &Fixture) -> Self {
        let (custody, identity, selected) = data.map_or((InstalledMacSelectionCustody::Unavailable, None, None),
            |data| data.for_result(case.selected_id(), returned));
        Self { custody, object: selection_recorded_object(identity, &fixture.root_identity, fixture.app_identity.as_ref(), fixture.release.as_ref()),
            location: selection_location(selected, &fixture.root, case) }
    }
    fn value(self) -> Value {
        json!({"custody":self.custody.label(), "recordedObject":self.object.label(), "lexicalLocation":self.location.label()})
    }
}
fn selection_recorded_object(identity: Option<[u64; 5]>, root: &[u64; 6], app: Option<&[u64; 6]>, release: Option<&[u64; 6]>) -> RecordedSelectionObject {
    let Some(identity) = identity else { return RecordedSelectionObject::Unavailable; };
    for (captured, matched) in [(Some(root), RecordedSelectionObject::FixtureRoot), (app, RecordedSelectionObject::CapturedApp),
        (release, RecordedSelectionObject::CapturedRelease)] {
        let Some(captured) = captured else { continue; };
        if identity[..2] == captured[..2] {
            // Exactly dev/ino/mode/uid/gid. The captured nlink at index5 has no
            // registry counterpart, and a metadata change is not a new object.
            return if identity[..] == captured[..5] { matched } else { RecordedSelectionObject::MetadataChanged };
        }
    }
    RecordedSelectionObject::Different
}
fn selection_location(selected: Option<&Path>, root: &Path, case: Case) -> SelectionLocation {
    let Some(selected) = selected.filter(|path| installed_macos_selection_path_bounded(path)) else { return SelectionLocation::Unavailable; };
    if !installed_macos_selection_path_bounded(root) || root.file_name() != Some(OsStr::new(case.project_name())) { return SelectionLocation::Unavailable; }
    let namespace = if case == Case::PendingRecovery { root.parent().and_then(Path::parent) } else { root.parent() };
    let Some(namespace) = namespace.filter(|path| *path != Path::new("/")) else { return SelectionLocation::Unavailable; };
    // Only fixed roles within the already bound fixture namespace. Component
    // comparisons do not treat lookalike prefixes or aliases as this location.
    if selected == root { return SelectionLocation::CurrentProject; }
    if selected == root.join("app").as_path() { return SelectionLocation::CurrentApp; }
    if selected == root.join("release").as_path() { return SelectionLocation::CurrentRelease; }
    for other in [Case::FirstSave, Case::NoopStale, Case::PickerLoss, Case::SaveLoss] {
        if other != case && selected.starts_with(namespace.join(other.name())) { return SelectionLocation::OtherCase; }
    }
    let cwd = namespace.join("state").join(case.name());
    if selected == cwd.as_path() { return SelectionLocation::CaseCwd; }
    if selected.starts_with(cwd.join("home")) { return SelectionLocation::CaseHome; }
    if selected.starts_with(cwd.join("tmp")) { return SelectionLocation::CaseTmp; }
    if selected.starts_with(namespace) { SelectionLocation::NamespaceOther } else { SelectionLocation::OutsideNamespace }
}
fn project_selection_failure_reason(reason: &str) -> bool {
    matches!(reason, "project-result-path" | "project-result-path-app-child" | "project-result-path-descendant"
        | "project-result-path-ancestor" | "project-result-path-sibling" | "project-result-path-tmp-spelling" | "project-result-path-data-spelling")
}
fn latch_project_selection(first: &AtomicU8, failed: &AtomicBool, detail: &mut Option<ProjectSelectionSample>, reason: &'static str, sample: ProjectSelectionSample) {
    // The caller holds Record until both publications are complete. No second
    // detail atomic, diagnostic writer, or independent first-winner decision.
    if latch_failure(first, failed, reason) && project_selection_failure_reason(reason) { *detail = Some(sample); }
}

fn project_selection_data_checks() -> bool {
    if !installed_macos_selection_saved_data_checks() { return false; }
    let root = [7, 100, 0o40700, 501, 20, 3];
    let app = [7, 101, 0o40700, 501, 20, 2];
    let release = [7, 102, 0o40755, 501, 20, 2];
    let first5 = |identity: [u64; 6]| [identity[0], identity[1], identity[2], identity[3], identity[4]];
    for (identity, expected) in [(Some(first5(root)), RecordedSelectionObject::FixtureRoot),
        (Some(first5(app)), RecordedSelectionObject::CapturedApp), (Some(first5(release)), RecordedSelectionObject::CapturedRelease),
        (Some([7, 999, 0o40700, 501, 20]), RecordedSelectionObject::Different), (None, RecordedSelectionObject::Unavailable)] {
        if selection_recorded_object(identity, &root, Some(&app), Some(&release)) != expected { return false; }
    }
    for captured in [root, app, release] {
        for index in 2..5 {
            let mut changed = first5(captured); changed[index] += 1;
            if selection_recorded_object(Some(changed), &root, Some(&app), Some(&release)) != RecordedSelectionObject::MetadataChanged { return false; }
        }
    }
    let mut changed_links = root; changed_links[5] = u64::MAX;
    if selection_recorded_object(Some(first5(root)), &changed_links, Some(&app), None) != RecordedSelectionObject::FixtureRoot
        || selection_recorded_object(Some(first5(release)), &root, Some(&app), None) != RecordedSelectionObject::Different
        || selection_recorded_object(Some([8, 100, 0o40700, 501, 20]), &root, Some(&app), None) != RecordedSelectionObject::Different { return false; }
    let path = Path::new("/private/tmp/mrk-selection-data/first-save");
    for (selected, expected) in [
        ("/private/tmp/mrk-selection-data/first-save", SelectionLocation::CurrentProject),
        ("/private/tmp/mrk-selection-data/first-save/app", SelectionLocation::CurrentApp),
        ("/private/tmp/mrk-selection-data/first-save/release", SelectionLocation::CurrentRelease),
        ("/private/tmp/mrk-selection-data/noop-stale/app", SelectionLocation::OtherCase),
        ("/private/tmp/mrk-selection-data/picker-loss", SelectionLocation::OtherCase),
        ("/private/tmp/mrk-selection-data/save-loss", SelectionLocation::OtherCase),
        ("/private/tmp/mrk-selection-data/state/first-save", SelectionLocation::CaseCwd),
        ("/private/tmp/mrk-selection-data/state/first-save/home", SelectionLocation::CaseHome),
        ("/private/tmp/mrk-selection-data/state/first-save/home/nested", SelectionLocation::CaseHome),
        ("/private/tmp/mrk-selection-data/state/first-save/tmp/nested", SelectionLocation::CaseTmp),
        ("/private/tmp/mrk-selection-data/state/first-save/home-other", SelectionLocation::NamespaceOther),
        ("/private/tmp/mrk-selection-data/noop-stale-other", SelectionLocation::NamespaceOther),
        ("/private/tmp/mrk-selection-data/state/noop-stale/home", SelectionLocation::NamespaceOther),
        ("/private/tmp/mrk-selection-data/first-save/app/nested", SelectionLocation::NamespaceOther),
        ("/private/tmp/mrk-selection-data", SelectionLocation::NamespaceOther),
        ("/private/tmp/mrk-selection-data-other/first-save", SelectionLocation::OutsideNamespace),
        ("/tmp/mrk-selection-data/first-save", SelectionLocation::OutsideNamespace),
        ("/System/Volumes/Data/private/tmp/mrk-selection-data/first-save", SelectionLocation::OutsideNamespace),
        ("/unrelated/private-location", SelectionLocation::OutsideNamespace),
        ("relative", SelectionLocation::Unavailable), ("/bad/../path", SelectionLocation::Unavailable),
        ("/bad//path", SelectionLocation::Unavailable), ("/bad/path/", SelectionLocation::Unavailable),
    ] {
        if selection_location(Some(Path::new(selected)), path, Case::FirstSave) != expected { return false; }
    }
    if selection_location(None, path, Case::FirstSave) != SelectionLocation::Unavailable
        || selection_location(Some(path), path, Case::NoopStale) != SelectionLocation::Unavailable { return false; }
    // Unequal spelling of the same recorded object and an unrelated object
    // stay distinct; neither removes the original lexical failure.
    let alias = Path::new("/tmp/mrk-selection-data/first-save");
    let same_object = ProjectSelectionSample { custody: InstalledMacSelectionCustody::Bound,
        object: selection_recorded_object(Some(first5(root)), &root, Some(&app), None), location: selection_location(Some(alias), path, Case::FirstSave) };
    let different = ProjectSelectionSample { object: RecordedSelectionObject::Different, ..same_object };
    if same_object == different || project_path_mismatch_reason(alias, path) != "project-result-path-tmp-spelling" { return false; }
    for first_reason in FAILURE_REASONS {
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
        latch_project_selection(&first, &failed, &mut detail, *first_reason, same_object);
        let expected = project_selection_failure_reason(first_reason).then_some(same_object);
        if detail != expected || !failed.load(Ordering::SeqCst) || first_failure_reason(&first) != Some(*first_reason) { return false; }
        latch_project_selection(&first, &failed, &mut detail, "project-result-path", different);
        latch_failure(&first, &failed, "observer-deadline");
        if detail != expected || first_failure_reason(&first) != Some(*first_reason) { return false; }
    }
    true
}

// Same selected-result/snapshot predicates, in their original order. Only a
// closed site label leaves these pure classifiers; never the supplied data.
fn project_path_mismatch_reason(actual: &Path, expected: &Path) -> &'static str {
    // Called only after the original path inequality already refused this
    // result. Relationships are lexical DATA, never object equivalence or a
    // replacement selection. No path, suffix or supplied name leaves here.
    const OTHER: &str = "project-result-path";
    let (Some(actual_text), Some(expected_text)) = (actual.to_str(), expected.to_str()) else { return OTHER; };
    let bounded = |text: &str| text.len() <= crate::asset_source::PATH_LIMIT && text.starts_with('/')
        && !text.as_bytes().contains(&0) && (text == "/" || text[1..].split('/').all(|part|
            !part.is_empty() && part != "." && part != ".." && part.len() <= 255));
    if !bounded(actual_text) || !bounded(expected_text) || actual == expected { return OTHER; }
    if let Ok(relative) = actual.strip_prefix(expected) {
        if relative == Path::new("app") { return "project-result-path-app-child"; }
        return "project-result-path-descendant";
    }
    if expected.starts_with(actual) { return "project-result-path-ancestor"; }
    if actual.parent() == expected.parent() { return "project-result-path-sibling"; }
    if expected_text.strip_prefix("/private/tmp/").is_some_and(|suffix| actual_text.strip_prefix("/tmp/") == Some(suffix)) {
        return "project-result-path-tmp-spelling";
    }
    if actual_text.strip_prefix("/System/Volumes/Data") == Some(expected_text) { return "project-result-path-data-spelling"; }
    OTHER
}
fn selected_project_failure(step: Step, already_selected: bool, project: &Project,
    expected_path: &Path, expected_name: &str) -> Option<&'static str> {
    if !matches!(step, Step::OpenProject | Step::ProjectSettled) || already_selected { return Some("project-result-order"); }
    if Path::new(&project.path) != expected_path { return Some(project_path_mismatch_reason(Path::new(&project.path), expected_path)); }
    if project.name != expected_name { return Some("project-result-name"); }
    if !crate::protocol::valid_id(&project.id) { return Some("project-result-id"); }
    None
}
fn snapshot_error_reason(code: &str) -> &'static str {
    // BridgeError contains arbitrary strings. Do not format or copy one into a
    // diagnostic, including when it resembles an allowed observer reason.
    match code {
        "runtime_unavailable" => "snapshot-error-runtime", "protocol_error" => "snapshot-error-protocol",
        "invalid_request" => "snapshot-error-invalid", "shutting_down" => "snapshot-error-shutdown",
        "query_timeout" => "snapshot-error-timeout", "cleanup_unknown" => "snapshot-error-cleanup",
        "busy" => "snapshot-error-busy", "unavailable" => "snapshot-error-unavailable",
        "unknown_project" => "snapshot-error-project", "output_limit" => "snapshot-error-limit",
        "io_error" => "snapshot-error-io", "engine_failed" => "snapshot-error-engine",
        _ => "snapshot-error-other",
    }
}
fn snapshot_value_failure(v: &Value, expected_path: &Path, saved: bool, base: &Value) -> Option<&'static str> {
    snapshot_value_failure_bytes(v, expected_path, saved, base, CONFIG)
}
fn snapshot_value_failure_bytes(v: &Value, expected_path: &Path, saved: bool, base: &Value, bytes: &[u8]) -> Option<&'static str> {
    let config = &v["config"]; let hints = &v["discovery"]["hints"];
    if v["root"].as_str() != expected_path.to_str() { return Some("snapshot-value-root"); }
    if v["observationScope"] != "single-request-non-atomic" { return Some("snapshot-value-scope"); }
    if config["path"] != "release/mobile-release.json" { return Some("snapshot-config-path"); }
    if !assurance(v, "static-text") { return Some("snapshot-value-assurance"); }
    if !v["issues"].as_array().is_some_and(Vec::is_empty) { return Some("snapshot-value-issues"); }
    if !(hints["android"]["applicationId"] == APP_ID && hints["android"]["module"] == ":app"
        && hints["android"]["buildFile"] == "app/build.gradle.kts") { return Some("snapshot-hints-android"); }
    if !(hints["versionSource"] == "version.properties" && hints["versionNameKey"] == "VERSION_NAME"
        && hints["versionBuildKey"] == "BUILD_NUMBER") { return Some("snapshot-hints-version"); }
    if !(v["discovery"]["partial"] == false && v["discovery"]["state"] == "unverified") { return Some("snapshot-discovery-state"); }
    if saved {
        if config["state"] != "format-valid" { return Some("snapshot-config-state"); }
        if config["data"] != *base { return Some("snapshot-config-data"); }
        if config["content"] != json!({"bytes":bytes.len(), "sha256":digest(bytes)}) { return Some("snapshot-config-content"); }
        if !config["issues"].as_array().is_some_and(Vec::is_empty) { return Some("snapshot-config-issues"); }
    } else {
        if config["state"] != "missing" { return Some("snapshot-config-state"); }
        if !config["data"].is_null() { return Some("snapshot-config-data"); }
        if !config["content"].is_null() { return Some("snapshot-config-content"); }
        if !config["issues"].as_array().is_some_and(|issues| issues.len() == 1 && issues[0]["code"] == "config.missing") {
            return Some("snapshot-config-issues");
        }
    }
    None
}
fn project_snapshot_failure_data_checks() -> bool {
    // Fixed synthetic values exercise only the classifiers. No native call,
    // Observation, writer, process, filesystem probe or ownership is created.
    if !project_path_mismatch_data_checks() { return false; }
    let root = Path::new("/synthetic/first-save");
    let mut project = Project { id: "project-1".into(), name: "first-save".into(), path: "/synthetic/first-save".into() };
    for step in [Step::OpenProject, Step::ProjectSettled] {
        if selected_project_failure(step, false, &project, root, "first-save").is_some()
            || selected_project_failure(step, true, &project, root, "first-save") != Some("project-result-order") { return false; }
    }
    for step in [Step::ChooseProject, Step::Dashboard, Step::Snapshot] {
        if selected_project_failure(step, false, &project, root, "first-save") != Some("project-result-order") { return false; }
    }
    project.path = "/synthetic/other".into(); project.name = "other".into(); project.id = "invalid id".into();
    if selected_project_failure(Step::ProjectSettled, true, &project, root, "first-save") != Some("project-result-order")
        || selected_project_failure(Step::ProjectSettled, false, &project, root, "first-save") != Some("project-result-path-sibling") { return false; }
    project.path = "/synthetic/first-save".into();
    if selected_project_failure(Step::ProjectSettled, false, &project, root, "first-save") != Some("project-result-name") { return false; }
    project.name = "first-save".into();
    if selected_project_failure(Step::ProjectSettled, false, &project, root, "first-save") != Some("project-result-id") { return false; }
    for (code, expected) in [
        ("runtime_unavailable", "snapshot-error-runtime"), ("protocol_error", "snapshot-error-protocol"),
        ("invalid_request", "snapshot-error-invalid"), ("shutting_down", "snapshot-error-shutdown"),
        ("query_timeout", "snapshot-error-timeout"), ("cleanup_unknown", "snapshot-error-cleanup"),
        ("busy", "snapshot-error-busy"), ("unavailable", "snapshot-error-unavailable"),
        ("unknown_project", "snapshot-error-project"), ("output_limit", "snapshot-error-limit"),
        ("io_error", "snapshot-error-io"), ("engine_failed", "snapshot-error-engine"),
        ("", "snapshot-error-other"), ("untrusted-private-code", "snapshot-error-other"),
        ("observer-deadline", "snapshot-error-other"), ("snapshot-error-runtime", "snapshot-error-other"),
    ] {
        let error = BridgeError::new(code, "untrusted-private-message");
        if snapshot_error_reason(&error.code) != expected { return false; }
    }
    let Ok(base) = crate::protocol::strict_json(CONFIG) else { return false; };
    let mutations: &[(&[&str], Value, &str)] = &[
        (&["root"], json!("/synthetic/other"), "snapshot-value-root"),
        (&["observationScope"], Value::Null, "snapshot-value-scope"),
        (&["config", "path"], Value::Null, "snapshot-config-path"),
        (&["assurance", "writesPerformed"], json!(true), "snapshot-value-assurance"),
        (&["issues"], json!([{}]), "snapshot-value-issues"),
        (&["discovery", "hints", "android", "applicationId"], Value::Null, "snapshot-hints-android"),
        (&["discovery", "hints", "versionSource"], Value::Null, "snapshot-hints-version"),
        (&["discovery", "partial"], json!(true), "snapshot-discovery-state"),
        (&["config", "state"], Value::Null, "snapshot-config-state"),
        (&["config", "data"], json!(false), "snapshot-config-data"),
        (&["config", "content"], json!(false), "snapshot-config-content"),
        (&["config", "issues"], json!(false), "snapshot-config-issues"),
        (&["config"], Value::Null, "snapshot-config-path"),
        (&["discovery"], json!([]), "snapshot-hints-android"),
    ];
    for saved in [false, true] {
        let value = json!({"root":"/synthetic/first-save", "observationScope":"single-request-non-atomic",
            "config":{"path":"release/mobile-release.json", "state":if saved { "format-valid" } else { "missing" },
                "data":if saved { base.clone() } else { Value::Null },
                "content":if saved { json!({"bytes":CONFIG.len(),"sha256":digest(CONFIG)}) } else { Value::Null },
                "issues":if saved { json!([]) } else { json!([{"code":"config.missing"}]) }},
            "discovery":{"state":"unverified", "partial":false, "hints":{
                "android":{"applicationId":APP_ID, "module":":app", "buildFile":"app/build.gradle.kts"},
                "versionSource":"version.properties", "versionNameKey":"VERSION_NAME", "versionBuildKey":"BUILD_NUMBER"}},
            "assurance":{"basis":"static-text", "releaseReadiness":"unknown", "projectCodeExecuted":false,
                "toolsProbed":false, "credentialsRead":false, "gitObserved":false, "storeContacted":false, "writesPerformed":false}, "issues":[]});
        if snapshot_value_failure(&value, root, saved, &base).is_some() { return false; }
        for (path, replacement, expected) in mutations {
            let mut changed = value.clone(); let mut field = &mut changed;
            for key in *path { field = &mut field[*key]; }
            *field = replacement.clone();
            if snapshot_value_failure(&changed, root, saved, &base) != Some(*expected) { return false; }
        }
        for (field, expected) in [("config", "snapshot-config-path"), ("discovery", "snapshot-hints-android")] {
            let mut missing = value.clone(); let Some(object) = missing.as_object_mut() else { return false; };
            object.remove(field);
            if snapshot_value_failure(&missing, root, saved, &base) != Some(expected) { return false; }
        }
        let mut changed = value.clone(); changed["root"] = json!("/synthetic/other"); changed["observationScope"] = Value::Null;
        if snapshot_value_failure(&changed, root, saved, &base) != Some("snapshot-value-root") { return false; }
    }
    true
}

fn project_path_mismatch_data_checks() -> bool {
    // Synthetic lexical inputs only; these names are never opened or selected.
    let root = Path::new("/private/tmp/mrk-path-data/first-save");
    let good = Project { id: "project-1".into(), name: "first-save".into(), path: "/private/tmp/mrk-path-data/first-save".into() };
    for step in [Step::OpenProject, Step::ProjectSettled] {
        if selected_project_failure(step, false, &good, root, "first-save").is_some() { return false; }
    }
    for (path, expected) in [
        ("/private/tmp/mrk-path-data/first-save/app", "project-result-path-app-child"),
        ("/private/tmp/mrk-path-data/first-save/app/nested", "project-result-path-descendant"),
        ("/private/tmp/mrk-path-data/first-save/apple", "project-result-path-descendant"),
        ("/private/tmp/mrk-path-data", "project-result-path-ancestor"),
        ("/", "project-result-path-ancestor"),
        ("/private/tmp/mrk-path-data/noop-stale", "project-result-path-sibling"),
        ("/private/tmp/mrk-path-data/first-save-more", "project-result-path-sibling"),
        ("/tmp/mrk-path-data/first-save", "project-result-path-tmp-spelling"),
        ("/System/Volumes/Data/private/tmp/mrk-path-data/first-save", "project-result-path-data-spelling"),
        ("/private/tmp/mrk-path", "project-result-path"),
        ("/tmp/mrk-path-data/first-save-more", "project-result-path"),
        ("/tmp/another-namespace/first-save", "project-result-path"),
        ("/System/Volumes/DataExtra/private/tmp/mrk-path-data/first-save", "project-result-path"),
        ("/System/Volumes/Data/private/tmp/mrk-path-data/first-save-more", "project-result-path"),
        ("/unrelated/other", "project-result-path"),
        ("relative/first-save", "project-result-path"),
        ("", "project-result-path"),
        ("/private/tmp/mrk-path-data/first-save/../app", "project-result-path"),
        ("/private/tmp/mrk-path-data/first-save/./app", "project-result-path"),
        ("/private/tmp/mrk-path-data/first-save//app", "project-result-path"),
        ("/private/tmp/mrk-path-data/first-save/app/", "project-result-path"),
        ("/private/tmp/mrk-path-data/first-save/\0app", "project-result-path"),
    ] {
        // Path still wins over the later name/id failures, but never over the
        // original phase/duplicate guard. No category can become acceptance.
        let project = Project { id: "invalid id".into(), name: "untrusted-name".into(), path: path.into() };
        for step in [Step::OpenProject, Step::ProjectSettled] {
            if selected_project_failure(step, false, &project, root, "first-save") != Some(expected)
                || selected_project_failure(step, true, &project, root, "first-save") != Some("project-result-order") { return false; }
        }
        if selected_project_failure(Step::Dashboard, false, &project, root, "first-save") != Some("project-result-order") { return false; }
    }
    let oversized = "/private/tmp/mrk-path-data/first-save/".to_owned() + &"x".repeat(crate::asset_source::PATH_LIMIT);
    let long_component = "/private/tmp/mrk-path-data/first-save/".to_owned() + &"x".repeat(256);
    if project_path_mismatch_reason(Path::new(&oversized), root) != "project-result-path"
        || project_path_mismatch_reason(Path::new(&long_component), root) != "project-result-path"
        || project_path_mismatch_reason(root, Path::new("relative/expected")) != "project-result-path"
        || project_path_mismatch_reason(root, root) != "project-result-path" { return false; }
    use std::os::unix::ffi::OsStrExt;
    if project_path_mismatch_reason(Path::new(OsStr::from_bytes(b"/private/tmp/mrk-path-data/first-save/\xff")), root)
        != "project-result-path" { return false; }
    true
}

// Synchronous expressions operate only existing production controls. No direct
// invoke/reducer access, DTO injection, synthetic event, Promise or hidden UI.
// `wait` is returned only before an action, so completed side effects never
// replay. Every returned read is from actual DOM/controller rendering.
fn script(case: Case, step: Step) -> Option<String> {
    if let Step::Checks(step)=step{let Case::Checks(case)=case else{return None;};return checks::script(case,step);}
    if let Step::LocalEdits(step)=step{let Case::LocalEdits(case)=case else{return None;};return local_edits::script(case,step);}
    if let Step::Recovery(step) = step { return (case == Case::PendingRecovery).then(|| recovery::script(step)).flatten(); }
    if let Step::Session(step) = step { let Case::Ios(input_case) = case else { return None; }; return session::script(input_case, step); }
    if let Step::ProjectFields(step) = step { return project_fields::script(step); }
    let body = match step {
        Step::Ios(step) => { let Case::Ios(case) = case else { return None; }; ios::script(case, step)? },
        Step::Environment|Step::RequirementsPage => "return nav('Environment');",
        Step::Dashboard|Step::ReadbackPage => "return nav('Dashboard');",
        Step::Settings|Step::ReturnSettings|Step::SavedSettings => "return nav('Project settings');",
        Step::GitHubPage => "return nav('GitHub');",
        Step::ReadEnvironment => r#"const card=document.querySelector('.runtime-card'),rows=[...document.querySelectorAll('.capability-list > div')];
            if (!selected('Environment')||!card||rows.length<9) return wait(); if(rows.length>64)throw 0;
            show(card);const versions=[...card.querySelectorAll('.runtime-versions strong')].map(text);if(versions.length!==3)throw 0;
            return {state:'ready',title:text(card.querySelector('h2')),mode:text(card.querySelector('.badge')),platform:versions[2],rows:rows.length,
                available:rows.filter(r=>text(r.querySelector('.badge'))==='Available · passive').length,
                unavailable:rows.filter(r=>text(r.querySelector('.badge'))==='Unavailable').length};"#,
        Step::ChooseCancel|Step::ChooseProject => r#"const projectChooser={dashboardSelected:selected('Dashboard'),buttonDisabled:null,reason:'none'};
            if(!projectChooser.dashboardSelected)return {state:'wait',projectChooser};
            const b=[...document.querySelectorAll('.page-heading button')].find(b=>text(b)==='Choose a project');
            projectChooser.buttonDisabled=b?b.disabled:null;
            const reasonText=text(document.getElementById('project-choose-reason'));
            const reasonFamilies=[
                ['loading',['Application capabilities are being loaded.']],
                ['selection-pending',['Finish the original project selection first.']],
                ['offline-preflight',['Offline-check ownership or finality','Saved offline checks hold','The original offline-check status']],
                ['android-build',['Android-build ownership or finality','The Android build holds','The original Android-build status']],
                ['ios-archive',['iOS-archive ownership or finality','The iOS archive holds','The original iOS-archive status']],
                ['project-recovery',['Project-recovery ownership or finality','Project build-input recovery holds','The original project-recovery status']],
                ['github-preflight',['The original GitHub preflight action']],
                ['github-release',['The original protected release workflow action']],
                ['project-path',['The original project-path outcome or cleanup','Finish the original project-path selection.']],
                ['version-edit',['Saved-version edit ownership','A saved-version edit is still owned.','This project needs separately authorized saved-version recovery.']],
                ['metadata-images',['Original image ownership or cleanup','An original image selection or local-copy review','This project needs a separate image recovery inspection.']],
                ['shutdown',['The application is shutting down.']],
                ['native-selection',['Project selection is not available in the current desktop runtime profile.',
                    'The native desktop bridge is unavailable.','Application capabilities have not been loaded.',
                    'Browser preview cannot select a native project folder.']]
            ];
            projectChooser.reason=reasonText===''?'none':reasonFamilies.find(([,prefixes])=>prefixes.some(prefix=>reasonText.startsWith(prefix)))?.[0]??'other';
            if(!b||b.disabled)return {state:'wait',projectChooser};show(b);b.click();return {state:'ready',projectChooser};"#,
        Step::ReadCancelled => r#"const b=[...document.querySelectorAll('.page-heading button')].find(b=>text(b)==='Choose a project');
            if(!b||b.disabled)return wait();show(b);return {state:'ready',chooseEnabled:!b.disabled,
                unselected:text(document.querySelector('.project-identity h2'))==='Your next release, organized.'&&!document.querySelector('.observation-facts,.draft-banner')};"#,
        Step::Snapshot => r#"const facts=document.querySelector('.observation-facts');if(!selected('Dashboard')||!facts)return wait();show(facts);
            return {state:'ready',name:text(document.querySelector('.project-identity h2')),configuration:text(document.querySelector('.project-badges .badge'))};"#,
        Step::Suggest => r#"const b=document.querySelector('.suggestion-card button[aria-describedby="suggestion-reason"]');
            if(!selected('Project settings')||!b||b.disabled)return wait();if(text(b)!=='Prepare suggested draft'||document.querySelector('.draft-banner,.suggestion-result'))throw 0;
            show(b);b.click();return ready();"#,
        Step::Suggestion => r#"const result=document.querySelector('.suggestion-result');if(!result)return wait();
            const rows=[...result.querySelectorAll('.provenance-list > li')];if(!rows.length||rows.length>64)throw 0;show(result);
            const codes={'Unverified hint':'hint','Core default':'default','Example only':'example'};
            return {state:'ready',provenance:rows.map(row=>({path:text(row.querySelector('code')),source:codes[text(row.querySelector('.badge'))]??'error'}))};"#,
        Step::Adopt => r#"const b=document.querySelector('.suggestion-adopt button');if(!b||b.disabled)return wait();
            if(text(b)!=='Use as an in-memory draft'||document.querySelector('.draft-banner'))throw 0;show(b);b.click();return ready();"#,
        Step::Draft|Step::ChangedDraft => r#"if(!selected('Project settings')||!document.querySelector('.draft-banner')||!field())return wait();return {state:'ready',...draft()};"#,
        Step::Validate => "return toolbar('draft-validation-reason','Validate only');",
        Step::Validation => r#"const card=document.querySelector('.validation-card');if(!card)return wait();show(card);
            return {state:'ready',title:text(card.querySelector('h2')),issues:card.querySelectorAll('.issues > li').length};"#,
        Step::Preview => "return toolbar('draft-review-reason','Review draft changes');",
        Step::Previewed => r#"const r=document.querySelector('.draft-review');if(!r)return wait();show(r);
            const detail=r.querySelector('.context-details'),nums=[...r.querySelectorAll('.review-counts > span > strong')].map(number);
            if(!detail||nums.length!==3)throw 0;const sections=r.querySelectorAll(':scope > .review-section-heading');if(sections.length!==2)throw 0;
            return {state:'ready',current:text(r.querySelector('.section-heading .badge'))==='Current draft · retained baseline',
                preview:{counts:{added:nums[0],changed:nums[1],removed:nums[2]},fields:detail.querySelectorAll('ul > li').length,valid:text(sections[1].querySelector('.badge'))}};"#,
        Step::LoadRequirements => r#"if(!selected('Environment'))return wait();const controls=document.querySelector('.environment-controls');if(!controls)return wait();
            const platform=controls.querySelector('#environment-platform'),op=controls.querySelector('#environment-operation');
            if(!platform||!op||platform.disabled||op.disabled||platform.value!=='android'||op.value!=='build')throw 0;
            const b=[...controls.closest('section.card').querySelectorAll('.button-row button')].find(b=>text(b)==='Load draft requirements');
            if(!b||b.disabled)return wait();show(b);b.click();return ready();"#,
        Step::Requirements => r#"const list=document.querySelector('.environment-requirements');if(!list)return wait();const card=list.closest('section.card');
            if(card.getAttribute('aria-busy')!=='false')return wait();const rows=[...list.querySelectorAll(':scope > article.tool-card')];if(rows.length!==3)throw 0;
            const roles=rows.map(row=>{show(row);const p=[...row.querySelectorAll(':scope > p')];if(p.length!==3)throw 0;
                const help=row.querySelector('.help-button');if(!help||help.disabled||help.getAttribute('aria-label')!=='Help: '+text(row.querySelector('h3')))throw 0;
                return {label:text(row.querySelector('h3')),where:text(p[2])}});
            return {state:'ready',roles,host:text(card.querySelector(':scope > .button-row .save-note')),
                notChecked:rows.filter(row=>text(row.querySelector('.button-row .badge'))==='Not checked').length};"#,
        Step::GitHubRepository => r#"if(!selected('GitHub')||!document.querySelector('form.github-form'))return wait();const g=github();if(g.repo.value!==''||g.sha.value!==''||g.comparison.checked)throw 0;
            insert(g.repo,'example/toolkit','');return ready();"#,
        Step::GitHubSha => r#"const g=github();if(g.repo.value!=='example/toolkit'||g.sha.value!==''||g.comparison.checked)throw 0;
            insert(g.sha,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','');return ready();"#,
        Step::GitHubPropose => r#"const g=github();if(g.repo.value!=='example/toolkit'||g.sha.value!=='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'||g.comparison.checked)throw 0;
            if(g.button.disabled)return wait();if(text(g.button)!=='Preview GitHub setup')throw 0;show(g.button);g.button.click();return ready();"#,
        Step::GitHubProposal => r#"const p=document.querySelector('.github-proposal');if(!p)return wait();const rows=[...p.querySelectorAll('details.github-workflow')];
            if(rows.length!==4)throw 0;const workflows=rows.map(row=>{const summary=row.querySelector(':scope > summary');if(!summary)throw 0;
                show(summary);if(!row.open)summary.click();if(!row.open)throw 0;const pre=row.querySelector('pre'),code=pre?.querySelector('code');
                if(!pre||!code||code.textContent.length>8192)throw 0;show(pre);return {path:text(summary.querySelector('code')),content:code.textContent}});
            const local=document.querySelector('button[aria-describedby="github-workflow-start-reason"]'),remote=[...document.querySelectorAll('.github-disabled-actions button')];
            if(!local||remote.length!==3)throw 0;return {state:'ready',workflows,localAvailable:!local.disabled,remoteAvailable:remote.some(b=>!b.disabled),badge:text(p.querySelector('.badge'))};"#,
        Step::Prepare(_) => "return toolbar('draft-save-reason','Prepare save review');",
        Step::Review(_)|Step::KeptReview|Step::RetainedReview => r#"if(document.querySelector('dialog'))return wait();const p=document.querySelector('.native-save-panel');
            const r=p?.querySelector('.save-review'),b=p?.querySelector('.save-actions button.primary');if(!r||!b||b.disabled)return wait();
            if(!['Apply reviewed save','Review no-op confirmation'].includes(text(b)))throw 0;
            const path=p.querySelectorAll(':scope > .save-project-path code');if(path.length!==1)throw 0;show(path[0]);
            return {state:'ready',project:text(path[0]),review:review(r)};"#,
        Step::OpenConfirmation(_) => r#"if(document.querySelector('dialog'))throw 0;const b=document.querySelector('.native-save-panel .save-actions button.primary');
            if(!b||b.disabled)return wait();if(!['Apply reviewed save','Review no-op confirmation'].includes(text(b)))throw 0;show(b);b.click();return ready();"#,
        Step::Confirmation(_)|Step::Acknowledged(_) => r#"const d=document.querySelector('dialog.save-confirm-dialog');if(!d||!d.open)return wait();const c=confirm();
            const p=c.dialog.querySelectorAll('.save-project-path code'),first=c.dialog.querySelector('.dialog-content > p');
            const revision=/^This confirms submitted draft revision ([0-9]{1,10}), not any later edits\. /.exec(text(first));if(p.length!==1||!revision)throw 0;
            return {state:'ready',project:text(p[0]),title:text(c.dialog.querySelector('h2')),files:inventory(c.dialog),draftRevision:Number(revision[1]),checked:c.check.checked,applyAvailable:!c.apply.disabled};"#,
        Step::KeepReviewing => r#"const c=confirm();if(c.check.checked||!c.apply.disabled)throw 0;show(c.keep);c.keep.click();return ready();"#,
        Step::Acknowledge(_) => r#"const c=confirm();if(c.check.checked||!c.apply.disabled)throw 0;show(c.check);c.check.click();return ready();"#,
        Step::Apply(_) => r#"const c=confirm();if(!c.check.checked||c.apply.disabled)throw 0;show(c.apply);c.apply.click();return ready();"#,
        Step::Applied(_) => r#"if(document.querySelector('dialog'))return wait();const p=document.querySelector('.native-save-panel'),f=p?.querySelector('.save-outcome-facts');
            if(!f)return wait();const rows=[...f.querySelectorAll(':scope > div')];if(rows.length!==4)throw 0;
            const d=draft();if(!d.saveAvailable)return wait();show(f);return {state:'ready',...d,title:text(p.querySelector('h2')),
                code:text(p.querySelector('.error-code')),facts:rows.map(row=>[text(row.querySelector('dt')),text(row.querySelector('dd'))])};"#,
        Step::Refresh => r#"if(!selected('Dashboard'))return wait();const b=[...document.querySelectorAll('.observation-card button')].find(b=>text(b)==='Refresh static view');
            if(!b||b.disabled)return wait();show(b);b.click();return ready();"#,
        Step::Readback => r#"if(!selected('Dashboard'))return wait();const id=document.querySelector('.identity-strip .identity-detail strong');if(!id)return wait();show(id);
            return {state:'ready',applicationId:text(id),name:text(document.querySelector('.project-identity h2')),configuration:text(document.querySelector('.project-badges .badge')),
                stale:[...document.querySelectorAll('.notice-info strong')].some(e=>text(e)==='This static observation predates the last settled save check')};"#,
        Step::ChangeDraft => r#"const f=field();if(!f)return wait();insert(f,'stale-version.properties','version.properties');return ready();"#,
        _ => return None,
    };
    Some(format!(r#"(() => {{try{{
        const ready=()=>({{state:'ready'}}),wait=()=>({{state:'wait'}}),text=e=>(e?.textContent??'').replace(/\s+/g,' ').trim();
        const visible=e=>!!e&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=='hidden';
        const show=e=>{{if(!e)throw 0;e.scrollIntoView({{block:'center'}});if(!visible(e))throw 0}};
        const selected=name=>!!document.querySelector('nav[aria-label="Workspace navigation"] button[aria-label="'+name+'"][aria-current="page"]');
        const nav=name=>{{const b=document.querySelector('nav[aria-label="Workspace navigation"] button[aria-label="'+name+'"]');if(!b)return wait();if(b.disabled)throw 0;show(b);b.click();return ready()}};
        const ios=()=>{{if(!selected('Releases'))return null;const rows=document.querySelectorAll('[data-mrk-ios-archive="status"]');
            if(rows.length!==1)return null;const r=rows[0];if(r.querySelector('[role="alert"]'))throw 0;return r}};
        const recovery=()=>{{if(!selected('Recovery'))return null;const rows=document.querySelectorAll('[data-mrk-ios-recovery="status"]');
            if(rows.length!==1)return null;const r=rows[0];if(r.querySelector('[role="alert"]'))throw 0;return r}};
        const number=e=>{{const s=text(e);if(!/^[0-9]{{1,7}}$/.test(s))throw 0;return Number(s)}};
        const field=()=>{{const rows=[...document.querySelectorAll('.form-field')].filter(f=>f.querySelector('.help-button')?.getAttribute('aria-label')==='Help: Committed version file');
            if(!rows.length)return null;if(rows.length!==1)throw 0;const input=rows[0].querySelector('input[type="text"]');if(!input||input.disabled||input.value.length>512)throw 0;return input}};
        const draft=()=>{{const f=field(),banner=document.querySelector('.draft-banner'),save=document.querySelector('.draft-toolbar button[aria-describedby="draft-save-reason"]');
            if(!f||!banner||!save||!selected('Project settings'))throw 0;show(f);return {{source:f.value,dirty:text(banner.querySelector('.badge'))==='Unsaved changes',saveAvailable:!save.disabled}}}};
        const toolbar=(reason,label)=>{{if(!selected('Project settings'))return wait();if(document.querySelector('dialog'))throw 0;const b=document.querySelector('.draft-toolbar button[aria-describedby="'+reason+'"]');
            if(!b||b.disabled)return wait();if(text(b)!==label)throw 0;show(b);b.click();return ready()}};
        const insert=(input,replacement,before)=>{{if(input.value!==before||input.disabled||input.readOnly)throw 0;show(input);input.focus();input.select();
            if(document.activeElement!==input||input.selectionStart!==0||input.selectionEnd!==before.length||!document.execCommand('insertText',false,replacement))throw 0}};
        const github=()=>{{const forms=document.querySelectorAll('form.github-form');
            if(!selected('GitHub')||forms.length!==1||document.querySelector('dialog,.github-assertions'))throw 0;
            const form=forms[0],repos=form.querySelectorAll('input#github-toolkit-repository'),shas=form.querySelectorAll('input#github-toolkit-sha');
            const comparison=form.querySelector('.github-comparison-toggle input[type="checkbox"]'),button=form.querySelector('.github-propose-action button[type="submit"]');
            if(repos.length!==1||shas.length!==1||!comparison||!button)throw 0;const repo=repos[0],sha=shas[0];
            if([repo,sha].some(i=>i.type!=='text'||i.disabled||i.readOnly)||repo.value.length>140||sha.value.length>40)throw 0;return {{repo,sha,comparison,button}}}};
        const inventory=root=>{{const tables=root.querySelectorAll('.save-files table');if(tables.length!==1)throw 0;const t=tables[0];
            if(text(t.querySelector('caption'))!=='Exact native destination inventory')throw 0;show(t);const rows=[...t.querySelectorAll('tbody > tr')];if(rows.length!==2)throw 0;
            const action={{'Create':'create','Replace document':'replace','Append fixed rules':'append','Preserve original':'preserve'}};
            const bytes=(e,absent)=>{{const s=text(e);if(absent&&s==='Observed absent')return null;const m=/^([0-9]{{1,7}}) bytes$/.exec(s);if(!m)throw 0;return Number(m[1])}};
            return rows.map(row=>{{const cells=row.querySelectorAll(':scope > td');if(cells.length!==3||!action[text(cells[0])])throw 0;
                return {{path:text(row.querySelector('th code')),action:action[text(cells[0])],beforeBytes:bytes(cells[1],true),afterBytes:bytes(cells[2],false)}}}})}};
        const review=r=>{{const files=inventory(r),ignore=[...r.querySelectorAll('.save-ignore li code')].map(text),counts=[...r.querySelectorAll('.review-counts > span > strong')].map(number);
            if(ignore.length>{ignore_limit}||counts.length!==3)throw 0;return {{files,release:[...r.querySelectorAll(':scope > .save-note code')].some(e=>text(e)==='release'),rewrite:!!r.querySelector(':scope > .notice-warning'),
                ignore,counts:{{added:counts[0],changed:counts[1],removed:counts[2]}},basis:text(r.querySelector('.review-basis strong')),badge:text(r.querySelector('.review-counts .badge'))}}}};
        const confirm=()=>{{const dialogs=document.querySelectorAll('dialog');if(dialogs.length!==1)throw 0;const d=dialogs[0];
            if(!d.classList.contains('save-confirm-dialog')||!d.open||!visible(d)||d.querySelector('[role="alert"]'))throw 0;
            const checks=d.querySelectorAll('.save-confirm-choice input[type="checkbox"]'),buttons=d.querySelectorAll('.button-row > button');
            if(checks.length!==1||checks[0].disabled||buttons.length!==2||buttons[0].disabled||text(buttons[0])!=='Keep reviewing'
                ||!['Apply reviewed save','Confirm no-op plan'].includes(text(buttons[1])))throw 0;return {{dialog:d,check:checks[0],keep:buttons[0],apply:buttons[1]}}}};
        {body}
    }}catch{{return {{state:'error'}}}}}})()"#, ignore_limit = IGNORE_LINES.len()))
}

const ANDROID_INPUT_ROSTER: &[&str] = &["android-inputs", "state"];
const PENDING_ACCOUNT_ROSTER: &[&str] = &["ios-recovery-pending", "state"];
const CURRENT_IOS_ROSTER: &[&str] = &["ios-toolchain-prerequisite","ios-version-stale","ios-unsigned-archive","ios-cancel","ios-finality",
    "ios-signing-inputs","ios-signed-refusal","ios-signed-cancel","ios-recovery-empty","state"];
const UNSIGNED_IOS_ROSTER: &[&str] = &["ios-toolchain-prerequisite","ios-version-stale","ios-unsigned-archive","ios-cancel","ios-finality","state"];
fn ios_alternate_roster(case: ios::Case) -> Option<&'static [&'static str]> {
    ios::Case::ALL[..5].contains(&case).then_some(UNSIGNED_IOS_ROSTER)
}
fn route(case: Case) -> Option<(PathBuf,u32)> {
    #[cfg(feature = "macos-local-git-acceptance")]
    {
        let Case::GitCli(c) = case else { return None; };
        local_git_acceptance::current()?;
        let expected = Path::new(crate::macos_install_paths::PAYLOAD_EXECUTABLE);
        if std::env::current_exe().ok()? != expected || !mrk_macos_installed_native::main_thread()
            || !git_cli::admitted() { return None; }
        let uid = mrk_macos_installed_native::real_user().ok()?;
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if uid == 0 || user.uid.as_raw() != uid { return None; }
        let root = git_cli::fixture_root(&user.dir, c)?;
        directory(&root, uid, 0o700, &[c.name(), "state"]).ok()?;
        Some((root, uid))
    }
    #[cfg(not(feature = "macos-local-git-acceptance"))]
    hosted_route(case)
}
fn hosted_route(case: Case) -> Option<(PathBuf,u32)> {
    let (source,run,attempt) = (option_env!("GITHUB_SHA")?,option_env!("GITHUB_RUN_ID")?,option_env!("GITHUB_RUN_ATTEMPT")?);
    let decimal = |s: &str| !s.is_empty() && s.len() <= 20 && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit());
    // The reviewed invocation owner checks its actual hosted source/ref/run
    // before launch. No Actions routing values enter the clean app environment;
    // only this immutable compiled tuple derives the fixed fixture namespace.
    if source.len() != 40 || !source.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !decimal(run) || !decimal(attempt) { return None; }
    let expected = Path::new(crate::macos_install_paths::PAYLOAD_EXECUTABLE);
    if std::env::current_exe().ok()? != expected || !mrk_macos_installed_native::main_thread() { return None; }
    let uid = mrk_macos_installed_native::real_user().ok()?;
    let upload_suffix;
    let suffix = if case==Case::Cli{"-installed-cli-local-check"}else if matches!(case,Case::ToolSetup(tool_setup::Case::ServicePreparation)){"-tool-service-prerequisite"}else if matches!(case,Case::ToolSetup(_)){"-tool-setup"}else if let Case::Vault(vault::Case::UploadKey(case))=case {upload_suffix=format!("-{}",case.fixture_name());upload_suffix.as_str()}else if matches!(case,Case::Identity(_)){"-project-identity-native"}else if matches!(case,Case::Checks(_)){"-doctor-preflight"}else if matches!(case,Case::LocalEdits(_)){"-local-edits"}else if case == Case::ProjectFields { "-project-fields" } else if matches!(case,Case::Vault(_)) { "-vault-helper" }
        else if case == Case::Installation { "-installation-inspection" } else if case == Case::PendingRecovery { "-project-recovery" } else { "" };
    let root = if let Case::GitCli(c)=case {
        if !git_cli::admitted(){return None;}
        let user=nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if user.uid.as_raw()!=uid{return None}git_cli::fixture_root(&user.dir,c)?
    } else if case==Case::GitUpstream {
        let user=nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if user.uid.as_raw()!=uid{return None}git_upstream::fixture_root(&user.dir)?
    } else if let Case::GitPush(c)=case {
        let user=nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if user.uid.as_raw()!=uid{return None}git_push::fixture_root(&user.dir,c)?
    } else if matches!(case,Case::GitFetch(_)) {
        let user=nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if user.uid.as_raw()!=uid{return None}git_fetch::fixture_root(&user.dir)?
    } else if let Case::ToolSetup(tool_case) = case {
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        if user.uid.as_raw() != uid { return None; }
        tool_setup::fixture_root(&user.dir, tool_case)?
    } else { PathBuf::from(format!("/private/tmp/mrk-macos-aqua-{source}-{run}-{attempt}{suffix}")) };
    if case==Case::Cli{
        if !cli::admitted(){return None;}
        directory(&root,uid,0o700,&[cli::NAME,"state"]).ok()?;
    } else if let Case::GitCli(c)=case {
        directory(&root,uid,0o700,&[c.name(),"state"]).ok()?;
    } else if case==Case::GitUpstream {
        directory(&root,uid,0o700,&[git_upstream::NAME,"state"]).ok()?;
    } else if let Case::GitPush(c)=case{
        directory(&root,uid,0o700,c.namespace()).ok()?;
    } else if matches!(case,Case::GitFetch(_)){
        directory(&root,uid,0o700,&[git_fetch::NAMES[0],git_fetch::NAMES[1],git_fetch::NAMES[2],git_fetch::NAMES[3],"state"]).ok()?;
    } else if matches!(case,Case::ToolSetup(tool_setup::Case::ServicePreparation)){
        directory(&root,uid,0o700,&[tool_setup::Case::ServicePreparation.name(),"state"]).ok()?;
    } else if matches!(case,Case::ToolSetup(c) if c.public_acquisition()){
        directory(&root,uid,0o700,&[tool_setup::PUBLIC_NAMES[0],tool_setup::PUBLIC_NAMES[1],"state"]).ok()?;
    } else if matches!(case,Case::ToolSetup(_)){
        directory(&root,uid,0o700,&[tool_setup::NAMES[0],tool_setup::NAMES[1],tool_setup::NAMES[2],"state"]).ok()?;
    } else if matches!(case,Case::Identity(_)){
        directory(&root,uid,0o700,&[identity::NAMES[0],identity::NAMES[1],identity::NAMES[2],identity::NAMES[3],"state"]).ok()?;
    } else if matches!(case,Case::Checks(_)){
        directory(&root,uid,0o700,&[checks::NAMES[0],checks::NAMES[1],"state"]).ok()?;
    } else if matches!(case,Case::LocalEdits(_)){
        directory(&root,uid,0o700,&[local_edits::NAMES[0],local_edits::NAMES[1],local_edits::NAMES[2],"state"]).ok()?;
    } else if let Case::Ios(case) = case {
        if case == ios::Case::AndroidInputs { directory(&root,uid,0o700,ANDROID_INPUT_ROSTER).ok()?; }
        else if case == ios::Case::RecoveryPending { directory(&root,uid,0o700,PENDING_ACCOUNT_ROSTER).ok()?; }
        else { directory_rosters(&root,uid,0o700,CURRENT_IOS_ROSTER,ios_alternate_roster(case),None).ok()?; }
    } else if let Case::Vault(vault::Case::UploadKey(case))=case {
        directory(&root,uid,0o700,&[case.fixture_name(),"state"]).ok()?;
    } else if matches!(case,Case::Vault(_)) {
        directory(&root,uid,0o700,&["vault-helper-roundtrip","vault-helper-stop-before-go","vault-helper-stop-after-add","state"]).ok()?;
    } else if case == Case::ProjectFields {
        directory(&root,uid,0o700,&[project_fields::NAME,"state"]).ok()?;
    } else if case == Case::PendingRecovery {
        directory(&root,uid,0o700,&[recovery::NAME,"state"]).ok()?;
        directory(&root.join(recovery::NAME),uid,0o700,&["project"]).ok()?;
    } else if case == Case::Installation {
        directory(&root,uid,0o700,&[installation_check::NAME,"state"]).ok()?;
    } else { directory(&root,uid,0o700,&["first-save","noop-stale","picker-loss","save-loss","state"]).ok()?; }
    Some((root,uid))
}

// Pure regression checks in the already-required instrumented native entry.
// These do not call AppKit, acquire files, dispatch actions, or supply receipts.
fn press_diagnostic_data_check(full: OpenInputSample) -> bool {
    // Synthetic scalar/JSON DATA, never an AX duration, receipt or native effect.
    use mrk_macos_installed_native::{AxFailure, ControlContainerButtonProof, IdentityConfiguration,
        OpenDiagnostic, OpenInputReturn, OpenPressTiming, OpenReport};
    let Some(original) = full.report else { return false; };
    let timing = OpenPressTiming { installed_allowance_ns: 100_000_000,
        last_permit_to_return_admission_ns: Some(u64::MAX) };
    let report = OpenReport { triggered: Some(false), diagnostic: OpenDiagnostic { site: "press", error: "cannot-complete" },
        button: ControlContainerButtonProof { ax_error: -25204,
            ax_failure: Some(AxFailure { operation: "perform-action", attribute: None }), ..original.button }, ..original };
    let failed = OpenInputSample { report: Some(report), diagnostic: Some(report.diagnostic),
        triggered: Some(false), press_timing: Some(timing), ..full };
    if failed.failed_press_timing() != Some(timing) || failed.succeeded() || full.failed_press_timing().is_some()
        || failed.value().get("pressDiagnostic").is_some() || full.value() != (OpenInputSample { press_timing: Some(timing), ..full }).value()
        || !(OpenInputSample { state: "unknown", expired: true, timely: Some(false), custody_known: Some(false), ..failed })
            .failed_press_timing().is_some_and(|t| t == timing) { return false; }
    let mut before = OpenInputSample::preparing(2, Step::OpenProject);
    before.prepared = true; before.requested(); before.worker_registered = true;
    let progress = OpenProgress { state: "unknown", requested: true, dispatched: true, entered: true,
        returned: true, joined: false, retired: false, expired: true };
    let body = OpenActionBody { native: Some(OpenInputReturn {
        entered: true, report: Some(report), custody_known: true, press_timing: Some(timing) }), admitted: None };
    let Some(received) = received_input_sample(before, progress, body, false) else { return false; };
    if received.press_timing != Some(timing) || received.failed_press_timing() != Some(timing)
        || received.timely != Some(false) || received.custody_known != Some(false) || received.succeeded()
        || received.joined || received.retired || received.worker_joined { return false; }
    let configuration = IdentityConfiguration { attempted: true, parent_setter_entered: true, parent_setter_returned: true,
        prompt_setter_entered: true, prompt_setter_returned: true,
        initial_directory_setter_entered: true, initial_directory_setter_returned: true,
        file_panel: false, file_name_setter_entered: false, file_name_setter_returned: false,
        parent: Some("match"), prompt: Some("match"), site: Some("complete"), error: Some("none") };
    let identity = IdentitySample { case: Case::FirstSave, id: 2, start_result: "ok", configuration, binding: report.initial_proof };
    let native = NativeDispatch { step: Step::OpenProject, entered: true, returned: true };
    let panel = PanelSample { step: Step::OpenProject, id: 2, kind: "project", parent_present: true, panel_present: true,
        parent_references_panel: Some(true), panel_references_parent: Some(true), panel_visible: Some(true),
        directory_bound: true, directory_returned: true, directory_ready: true, directory_readiness: "ready", wait_location: None };
    let snapshot = FailureSnapshot { source: "record", step: Step::OpenProject, pending: None, native_dispatch: Some(native),
        input_body_admission: None, bootstrap: None, vault: None, upload:None, tool_service:None, git_read_failure:None, git_cli_wait: None, git_cli_native_progress: None, git_cli_step_timing: None, dom: None, original_window: None, last_panel: Some(panel),
        native_action: None, accessibility: Some(failed), identity_binding: Some(identity),
        completion_selection: None, project_selection: None, field_preparation: None };
    if snapshot.press_timing() != Some(timing) || snapshot.frame("native-default-input").is_none() { return false; }
    for invalid in [FailureSnapshot { native_dispatch: None, ..snapshot },
        FailureSnapshot { native_dispatch: Some(NativeDispatch { returned: false, ..native }), ..snapshot },
        FailureSnapshot { last_panel: Some(PanelSample { id: 3, ..panel }), ..snapshot },
        FailureSnapshot { last_panel: Some(PanelSample { kind: "file", ..panel }), ..snapshot },
        FailureSnapshot { identity_binding: Some(IdentitySample { case: Case::NoopStale, ..identity }), ..snapshot },
        FailureSnapshot { accessibility: Some(full), ..snapshot }] {
        if invalid.press_timing().is_some() { return false; }
    }
    let base = FailureSnapshot { accessibility: Some(OpenInputSample { press_timing: None, ..failed }), ..snapshot };
    let Some(context) = edit::bounded(&failure_context(&base), 8192).ok() else { return false; };
    let mut expected = b"MRK_MACOS_AQUA_FAILURE_STEP=OpenProject\nMRK_MACOS_AQUA_FAILURE_REASON=native-default-input\nMRK_MACOS_AQUA_FAILURE_CONTEXT=".to_vec();
    expected.extend_from_slice(&context); expected.extend_from_slice(b"\nMRK_MACOS_AQUA=failed\n");
    if base.frame("native-default-input") != Some(expected) { return false; }
    let value = json!({"accessibility":{"inert":null}});
    let Some(baseline) = edit::bounded(&value, 8192).ok() else { return false; };
    let Some(enriched) = bounded_failure_context(value.clone(), Some(timing), 0) else { return false; };
    let Some(diagnostic) = press_diagnostic_value(timing).and_then(|v| edit::bounded(&v, 146).ok()) else { return false; };
    if diagnostic.len() != 146 || enriched.len() != baseline.len() + 165
        || bounded_failure_context(value.clone(), Some(timing), 8448 - baseline.len()) != Some(baseline.clone())
        || bounded_failure_context(value.clone(), Some(timing), usize::MAX).is_some()
        || bounded_failure_context(value.clone(), Some(OpenPressTiming { installed_allowance_ns: 0, ..timing }), 0) != Some(baseline) { return false; }
    let mut near = json!({"accessibility":{},"padding":""});
    let Some(length) = edit::bounded(&near, 8192).ok().map(|b| b.len()) else { return false; };
    near["padding"] = json!("x".repeat(8192 - length));
    let Some(baseline) = edit::bounded(&near, 8192).ok() else { return false; };
    if baseline.len() != 8192 || bounded_failure_context(near.clone(), Some(timing), 256) != Some(baseline) { return false; }
    near["padding"] = json!("x".repeat(8193 - length));
    if bounded_failure_context(near, Some(timing), 0).is_some()
        || bounded_failure_context(json!({"accessibility":{},"note":"\u{e9}"}), Some(timing), 0).is_some() { return false; }
    let missing = json!({"accessibility":null});
    bounded_failure_context(missing.clone(), Some(timing), 0) == edit::bounded(&missing, 8192).ok()
        && press_diagnostic_value(OpenPressTiming { installed_allowance_ns: 1, last_permit_to_return_admission_ns: None })
            .is_some_and(|v| v["lastPermitToReturnAdmissionNs"].is_null() && v["effect"] == "unknown")
}
fn native_recheck_data_check() -> bool {
    use mrk_macos_installed_native::{ControlContainerButtonProof, IdentityBinding, OpenDiagnostic, OpenReport};
    let proof = IdentityBinding { purpose: "full-open", attempted: true, parent: Some("match"), panel: Some("match"), checks: [Some(true); 12],
        children: Some(1), originals: Some("one"), site: "complete", error: "none" };
    let button = ControlContainerButtonProof { checks: [true; 7], calls: 101, initial_nodes_examined: 4, recheck_nodes_examined: 4,
        last_role: "Button", last_depth: 2,
        cf_slots: 60, cf_slots_retired: 60, cleanup_returned: true, ax_error: 0, ax_failure: None };
    let report = OpenReport { diagnostic: OpenDiagnostic { site: "press", error: "none" }, attempted: true,
        press_returned: true, triggered: Some(true), custody_known: true, initial_proof: Some(proof), proof: Some(proof),
        prompt: [Some(true); 2], button, selection_mode: false, selection: None, selection_parent: None, selection_prompt: None };
    let full = OpenInputSample { id: 2, step: Step::OpenProject, selection: false, prepared: true, requested: true, dispatch_attempted: true, state: "retired",
        entered: Some(true), native_entered: Some(true), returned: true, joined: true, retired: true, expired: false,
        timely: Some(true), custody_known: Some(true), attempted: Some(true), press_returned: Some(true), triggered: Some(true),
        worker_registered: true, worker_joined: true, rechecks_settled: Some(true),
        diagnostic: Some(report.diagnostic), report: Some(report), press_timing: None };
    if !press_diagnostic_data_check(full) { return false; }
    let value = full.value();
    if !full.succeeded() || value.get("confirmReturned").is_some()
        || value["mechanism"] != "accessibility-preconfigured-original-press-v5"
        || value.get("rowSelection").is_some() || value.get("selectedTarget").is_some()
        || value["promptButton"]["initialNodesExamined"] != 4 || value["promptButton"]["recheckNodesExamined"] != 4
        || value["promptButton"]["lastRole"] != "Button" || value["promptButton"]["lastDepth"] != 2
        || value["promptButton"].get("directChildrenExamined").is_some()
        || value["promptButton"].get("nodes").is_some()
        || value["promptButton"]["checks"].get("completeSearch").is_some()
        || value["promptButton"]["checks"]["completeControlProjection"] != true
        || value["promptButton"]["checks"]["uniquePromptButton"] != true
        || value["promptButton"]["checks"]["sameOriginalControlPathRechecked"] != true { return false; }
    let mutations: [fn(&mut OpenInputSample); 15] = [|s| s.expired = true, |s| s.timely = Some(false),
        |s| s.joined = false, |s| s.returned = false, |s| s.entered = None, |s| s.native_entered = Some(false),
        |s| s.retired = false, |s| s.state = "unknown", |s| s.custody_known = Some(false),
        |s| s.requested = false, |s| s.dispatch_attempted = false, |s| s.report = None,
        |s| s.worker_registered = false, |s| s.worker_joined = false, |s| s.rechecks_settled = None];
    for mutation in mutations { let mut failed = full; mutation(&mut failed); if failed.succeeded() { return false; } }
    for report in [OpenReport { triggered: Some(false), ..report }, OpenReport { press_returned: false, ..report },
        OpenReport { custody_known: false, ..report }, OpenReport { proof: None, ..report },
        OpenReport { initial_proof: None, ..report }, OpenReport { prompt: [Some(true), Some(false)], ..report },
        OpenReport { button: ControlContainerButtonProof { cleanup_returned: false, ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { initial_nodes_examined: 0, ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { recheck_nodes_examined: 17, ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { last_role: "Group", ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { last_depth: 9, ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { checks: [true, true, true, true, true, true, false], ..button }, ..report },
        OpenReport { button: ControlContainerButtonProof { checks: [true, true, true, false, false, false, false], ..button }, ..report }] {
        if (OpenInputSample { report: Some(report), ..full }).succeeded() { return false; }
    }
    // The exact live retirement predicate: an actual matching body receipt
    // before worker completion cannot authorize join/barrier retirement.
    for worker in [None, Some(OpenWorkerReturn::Body), Some(OpenWorkerReturn::NoGo),
        Some(OpenWorkerReturn::ChannelClosed), Some(OpenWorkerReturn::Panicked)] {
        for receipt in [false, true] { for settled in [None, Some(false), Some(true)] {
            for known in [false, true] { for state in ["entered", "returned", "unknown"] {
                let expected = worker == Some(OpenWorkerReturn::Body) && receipt && settled == Some(true) && known && state == "returned";
                if worker_retirement_ready(worker, receipt, settled, known, state) != expected { return false; }
            } }
        } }
    }
    let unknown = full.reconciled(OpenProgress { state: "unknown", requested: true, dispatched: true,
        entered: true, returned: true, joined: true, retired: true, expired: true });
    if unknown.succeeded() || !unknown.joined || !unknown.retired || unknown.custody_known != Some(false)
        || unknown.timely != Some(false) || unknown.report != full.report { return false; }
    let mut baseline = OpenInputSample::preparing(2, Step::OpenProject); baseline.prepared = true; baseline.requested(); baseline.worker_registered = true;
    let progress = OpenProgress { state: "unknown", requested: true, dispatched: true, entered: true,
        returned: true, joined: false, retired: false, expired: true };
    let sample = baseline.reconciled(progress);
    if !sample.dispatch_attempted || sample.entered != Some(true) || !sample.returned || sample.worker_joined
        || sample.custody_known != Some(false) || sample.native_entered.is_some() || sample.report.is_some() { return false; }
    // Returned-body diagnostics are DATA only, not original token/worker receipts.
    for i in 0..project_fields::COUNT as u8 {
        let step = Step::ProjectFields(project_fields::Step::Native(i)); let id = u32::from(i) + 2;
        let expected = matches!(i, 0 | 6 | 7 | 8);
        if project_field_return_scope(Case::ProjectFields, step, id) != expected
            || project_field_return_scope(Case::FirstSave, step, id)
            || project_field_return_scope(Case::ProjectFields, step, id + 1) { return false; }
    }
    let base_progress = OpenProgress { state: "entered", requested: true, dispatched: true, entered: true,
        returned: false, joined: false, retired: false, expired: false };
    if !input_publication_live(base_progress)
        || !input_publication_live(OpenProgress { state: "returned", returned: true, ..base_progress }) { return false; }
    for state in ["prepared", "requested", "queued", "joined", "retired", "unknown"] {
        if input_publication_live(OpenProgress { state, ..base_progress }) { return false; }
    }
    for change in [OpenProgress { entered: false, ..base_progress }, OpenProgress { dispatched: false, ..base_progress },
        OpenProgress { joined: true, ..base_progress }, OpenProgress { retired: true, ..base_progress },
        OpenProgress { state: "returned", ..base_progress }, OpenProgress { returned: true, ..base_progress }] {
        if input_publication_live(change) { return false; }
    }
    let now = Instant::now(); let end = now + Duration::from_secs(1);
    if !input_return_time_matches(now, now, end) || input_return_time_matches(end, now, end)
        || input_return_time_matches(end, end, end) || input_return_time_matches(now, end, end) { return false; }
    let returned_progress = OpenProgress { state: "returned", returned: true, ..base_progress };
    let mut before_return = OpenInputSample::preparing(2, Step::OpenProject);
    before_return.prepared = true; before_return.requested(); before_return.worker_registered = true;
    let native_body = mrk_macos_installed_native::OpenInputReturn { entered: true, report: Some(report), custody_known: true, press_timing: None };
    for admitted in [None, Some(false)] {
        let body = OpenActionBody { native: Some(native_body), admitted };
        let progress = if admitted.is_none() { OpenProgress { state: "unknown", ..returned_progress } } else { returned_progress };
        let Some(sample) = received_input_sample(before_return, progress, body, false) else { return false; };
        if sample.report != Some(report) || sample.native_entered != Some(true) || sample.timely.is_some()
            || sample.joined || sample.retired || sample.worker_joined || sample.rechecks_settled.is_some()
            || sample.succeeded() || sample.custody_known != Some(admitted.is_some()) { return false; }
        let Some(expired) = received_input_sample(before_return, OpenProgress { expired: true, ..progress }, body, true) else { return false; };
        if expired.timely != Some(false) || !expired.worker_joined || expired.joined || expired.retired { return false; }
    }
    for body in [OpenActionBody { native: Some(native_body), admitted: Some(true) },
        OpenActionBody { native: Some(mrk_macos_installed_native::OpenInputReturn { report: None, ..native_body }), admitted: Some(false) },
        OpenActionBody::no_native(Some(false))] {
        if received_input_sample(before_return, returned_progress, body, false).is_some() { return false; }
    }
    // Channel DATA only: exercise the real one-shot handoff without a worker,
    // sink, sleep or a fake completion/JoinHandle. Native runs own the actual one.
    let writer = || {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        (DiagnosticWriter { sender, claim: AtomicU8::new(0), owner: Mutex::new(DiagnosticOwner { handle: None, returned: None }) }, receiver)
    };
    let (sink, receiver) = writer();
    sink.submit(Some(b"first".to_vec())); sink.submit(Some(b"second".to_vec()));
    if receiver.try_recv() != Ok(Some(b"first".to_vec())) || receiver.try_recv().is_ok()
        || sink.available() || sink.finish(Instant::now()).is_some() { return false; }
    for refused in [None, Some(vec![b'x'; 8449]), Some(vec![0xff])] {
        let (sink, receiver) = writer(); sink.submit(refused); sink.submit(Some(b"later".to_vec()));
        if receiver.try_recv() != Ok(None) || receiver.try_recv().is_ok() || sink.claim.load(Ordering::SeqCst) != 3 { return false; }
    }
    let (sink, receiver) = writer();
    if sink.finish(Instant::now()).is_some() { return false; }
    sink.submit(Some(b"post-stop".to_vec()));
    if receiver.try_recv() != Ok(None) || receiver.try_recv().is_ok() || sink.claim.load(Ordering::SeqCst) != 2 { return false; }
    true
}
fn git_read_wait_data_checks() -> bool {
    // Actual shared classifier, inert returned DATA only: no read, owner,
    // endpoint, fixture or success receipt is constructed by these checks.
    let mut p = git_read::Projection { operation_id: "not-exported".into(),
        context: git_read::Context { project_id: "not-exported".into(), generation: 1, revision: "not-exported".into() },
        action: git_read::Action { kind: git_read::Kind::Observe, expected_revision: None, paths: Vec::new(), staged: false },
        phase: git_read::Phase::Starting, outcome: None, reason: None, result: Value::Null, failure_provenance: None };
    for phase in [git_read::Phase::Starting, git_read::Phase::Running, git_read::Phase::Stopping,
        git_read::Phase::Settled, git_read::Phase::CleanupUnknown] {
        for outcome in [None, Some(git_read::Outcome::Ok), Some(git_read::Outcome::Refused),
            Some(git_read::Outcome::Cancelled), Some(git_read::Outcome::TimedOut), Some(git_read::Outcome::CleanupUnknown)] {
            for reason in [None, Some("command-failed")] {
                p.phase = phase; p.outcome = outcome; p.reason = reason.map(str::to_owned);
                let expected = match phase {
                    git_read::Phase::Starting | git_read::Phase::Running | git_read::Phase::Stopping => Ok(false),
                    git_read::Phase::CleanupUnknown => Err(GitReadCheck::TerminalPhase),
                    git_read::Phase::Settled if outcome != Some(git_read::Outcome::Ok) => Err(GitReadCheck::TerminalOutcome),
                    git_read::Phase::Settled if reason.is_some() => Err(GitReadCheck::TerminalReason),
                    git_read::Phase::Settled => Ok(true),
                };
                if git_read_wait_terminal(&p) != expected { return false; }
            }
        }
    }
    true
}
fn git_cli_step_timing_data_checks(snapshot: FailureSnapshot) -> bool {
    use std::time::{Duration, Instant};
    if !git_cli::timing::contract_data() { return false; }
    let start = Instant::now();
    let mut timing = git_cli::timing::Timing::default();
    for (slot, step, count) in [(0, git_cli::Step::Read, 0), (1, git_cli::Step::ReadWait, 0),
        (2, git_cli::Step::Allow, 1), (3, git_cli::Step::Submitted, 1),
        (4, git_cli::Step::Prepared, 1), (5, git_cli::Step::Started, 1),
        (6, git_cli::Step::Terminal, 1)] {
        let Some(at) = start.checked_add(Duration::from_micros(slot * 10)) else { return false; };
        timing.observe(step, count, at);
    }
    let Some(at) = start.checked_add(Duration::from_micros(65)) else { return false; };
    let Some(facts) = timing.snapshot(git_cli::Step::Terminal, 1, at) else { return false; };
    let step = Step::GitCli(git_cli::Step::Terminal);
    let sample = GitCliStepTimingSample { step, facts };
    let value = sample.value();
    if value["current"] != json!("terminal") || value["currentElapsed"] != json!(5)
        || value["nativeReceiptOrInvocationFinality"] != json!(false)
        || serde_json::to_vec(&value).map_or(true, |bytes| bytes.len() > 1024 || !bytes.is_ascii()) { return false; }
    let current = FailureSnapshot { step, git_cli_step_timing: Some(sample), ..snapshot };
    fn context(snapshot: FailureSnapshot, reason: &'static str) -> Option<Value> {
        let frame = snapshot.frame(reason)?;
        let row = frame.split(|byte| *byte == b'\n')
            .find_map(|row| row.strip_prefix(b"MRK_MACOS_AQUA_FAILURE_CONTEXT="))?;
        if frame.len() > 8448 || row.len() > 8192 || !frame.is_ascii() { return None; }
        serde_json::from_slice(row).ok()
    }
    for reason in ["observer-deadline", "git-cli-original-contract"] {
        let Some(context) = context(current, reason) else { return false; };
        if context.get("gitCliStepTiming") != Some(&value) { return false; }
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false);
        latch_failure(&first, &failed, reason);
        latch_failure(&first, &failed, "observer-invariant");
        if first_failure_reason(&first) != Some(reason) { return false; }
    }
    for (source, step, reason) in [("prearm-open-progress", step, "observer-deadline"),
        ("record", Step::OpenProject, "observer-deadline"),
        ("record", snapshot.step, "observer-deadline"),
        ("record", step, "observer-invariant")] {
        let Some(context) = context(FailureSnapshot { source, step, ..current }, reason) else { return false; };
        if context.get("gitCliStepTiming").is_some() { return false; }
    }
    let expired = current.at_expiry(OpenProgress { state: "unknown", requested: false, dispatched: false,
        entered: false, returned: false, joined: false, retired: false, expired: true });
    if expired.git_cli_step_timing.is_some() { return false; }
    // The complete original baseline and every older optional field win when
    // either unchanged bound is full. Added scheduling DATA cannot hide them.
    let older = json!({"accessibility":{}, "toolService":{"identityFailure":{"phase":"data"}},
        "gitReadFailure":{"check":"data"}, "gitCliWait":{"facts":[true]},
        "gitCliNativeProgress":{"facts":{"mask":1}}, "padding":""});
    let press = mrk_macos_installed_native::OpenPressTiming { installed_allowance_ns: 100_000_000,
        last_permit_to_return_admission_ns: Some(1) };
    let Some(base) = bounded_failure_context(older.clone(), Some(press), 256) else { return false; };
    let mut with = older.clone(); with["gitCliStepTiming"] = value.clone();
    let Some(added) = bounded_failure_context(with, Some(press), 256) else { return false; };
    let Ok(mut added_value) = serde_json::from_slice::<Value>(&added) else { return false; };
    if added_value.as_object_mut().and_then(|v| v.remove("gitCliStepTiming")) != Some(value.clone())
        || serde_json::to_vec(&added_value).ok() != Some(base.clone()) { return false; }
    let mut near = older; near["padding"] = json!("x".repeat(8192 - base.len()));
    let Some(base) = bounded_failure_context(near.clone(), Some(press), 256) else { return false; };
    if base.len() != 8192 { return false; }
    near["gitCliStepTiming"] = value.clone();
    if bounded_failure_context(near, Some(press), 256) != Some(base) { return false; }
    let mut with = json!({"padding":""});
    let Some(base) = bounded_failure_context(with.clone(), None, 256) else { return false; };
    with["gitCliStepTiming"] = value;
    if bounded_failure_context(with, None, 8448 - base.len()) != Some(base) { return false; }
    true
}
fn git_cli_wait_data_checks() -> bool {
    // Same memory-only original Entry predicate and actual bounded serializer.
    // These facts cannot change the first error, wait, native work or finality.
    let snapshot = FailureSnapshot { source: "record", step: Step::GitCli(git_cli::Step::Prepared),
        pending: None, native_dispatch: None, input_body_admission: None, bootstrap: None, vault: None, upload: None,
        tool_service: None, git_read_failure: None, git_cli_wait: None, git_cli_native_progress: None, git_cli_step_timing: None, dom: None, original_window: None,
        last_panel: None, native_action: None, accessibility: None, identity_binding: None,
        completion_selection: None, project_selection: None, field_preparation: None };
    if !git_cli_step_timing_data_checks(snapshot) { return false; }
    fn frame_has(snapshot: FailureSnapshot, reason: &'static str, sample: Option<Value>) -> bool {
        let Some(frame) = snapshot.frame(reason) else { return false; };
        let Some(row) = frame.split(|byte| *byte == b'\n').find_map(|row| row.strip_prefix(b"MRK_MACOS_AQUA_FAILURE_CONTEXT=")) else { return false; };
        let Ok(context) = serde_json::from_slice::<Value>(row) else { return false; };
        frame.len() <= 8448 && row.len() <= 8192 && frame.is_ascii()
            && context.get("gitCliWait") == sample.as_ref()
            && context.get("gitReadFailure").is_none()
    }
    let data=crate::service_git_requests::installed_cli_native_progress_data();
    let terminal=Step::GitCli(git_cli::Step::Terminal);
    let Some(handle)=GitCliNativeProgressHandle::capture(Case::GitCli(git_cli::Case::Index),terminal,Some(data.clone())) else {return false;};
    let earlier=handle.snapshot();
    data.boundary(crate::service_git_requests::installed_progress::Boundary::ReadyHandoffRequested);
    data.control(crate::service_git_requests::installed_progress::Control::CandidateReceiverReturned);
    let current=handle.snapshot();
    if earlier.facts==current.facts {return false;}
    let value=current.value();
    if value["facts"]["controlMask"]!=json!((1u32<<31)|(1u32<<8)|(1u32<<6)) {return false;}
    if serde_json::to_string(&value).map_or(true,|raw|raw.len()>=512 || raw.contains("requestId") || raw.contains("projectId")) {return false;}
    let current=FailureSnapshot {step:terminal,git_cli_native_progress:Some(current),..snapshot};
    let Some(frame)=current.frame("observer-deadline") else {return false;};
    let Some(row)=frame.split(|byte|*byte==b'\n').find_map(|row|row.strip_prefix(b"MRK_MACOS_AQUA_FAILURE_CONTEXT=")) else {return false;};
    let Ok(context)=serde_json::from_slice::<Value>(row) else {return false;};
    if frame.len()>8448 || row.len()>8192 || context.get("gitCliNativeProgress")!=Some(&value) {return false;}
    for (source,step,reason) in [("prearm-open-progress",terminal,"observer-deadline"),
        ("record",Step::OpenProject,"observer-deadline"),("record",terminal,"observer-invariant")] {
        let Some(frame)=(FailureSnapshot {source,step,..current}).frame(reason) else {return false;};
        if frame.windows(b"gitCliNativeProgress".len()).any(|row|row==b"gitCliNativeProgress") {return false;}
    }
    if GitCliNativeProgressHandle::capture(Case::FirstSave,terminal,Some(data.clone())).is_some()
        || GitCliNativeProgressHandle::capture(Case::GitCli(git_cli::Case::Index),snapshot.step,Some(data)).is_some()
        || GitCliNativeProgressHandle::capture(Case::GitCli(git_cli::Case::Index),terminal,None).is_some() {return false;}
    let mut near=json!({"padding":""});let Ok(empty)=edit::bounded(&near,8192) else {return false;};
    near["padding"]=json!("x".repeat(8192-empty.len()));let Ok(baseline)=edit::bounded(&near,8192) else {return false;};
    near["gitCliNativeProgress"]=value.clone();
    if bounded_failure_context(near,None,256)!=Some(baseline) {return false;}
    let small=json!({"padding":""});let Ok(baseline)=edit::bounded(&small,8192) else {return false;};
    let mut with=small;with["gitCliNativeProgress"]=value;
    if bounded_failure_context(with,None,8448-baseline.len())!=Some(baseline) {return false;}
    for apply in [false, true] {
        let facts = crate::service_git_requests::installed_cli_wait_data_facts(apply);
        let step = Step::GitCli(if apply {git_cli::Step::Terminal}else{git_cli::Step::Prepared});
        for case in [git_cli::Case::Index, git_cli::Case::Branch] {
            let Some(sample) = GitCliWaitSample::capture(Case::GitCli(case), step, Some(facts)) else { return false; };
            let value = sample.value();
            if value != json!({"sample":"same-original-last-poll", "facts":facts})
                || serde_json::to_string(&value).map_or(true, |raw| raw.len() >= 1024 || raw.contains("requestId")
                    || raw.contains("projectId") || raw.contains("git-local-")) { return false; }
            let current = FailureSnapshot { step, git_cli_wait: Some(sample), ..snapshot };
            if !frame_has(current, "observer-deadline", Some(value.clone())) { return false; }
            for reason in ["git-cli-original-contract", "observer-invariant", "native-default-input"] {
                if !frame_has(current, reason, None) { return false; }
                let first = AtomicU8::new(0); let failed = AtomicBool::new(false);
                latch_failure(&first, &failed, reason);
                latch_failure(&first, &failed, "observer-deadline");
                if first_failure_reason(&first) != Some(reason) { return false; }
            }
            for other in [Step::OpenProject, Step::GitCli(git_cli::Step::ReadWait),
                Step::GitCli(if apply {git_cli::Step::Prepared}else{git_cli::Step::Terminal})] {
                if !frame_has(FailureSnapshot { step: other, ..current }, "observer-deadline", None) { return false; }
            }
            if !frame_has(FailureSnapshot { source: "prearm-open-progress", ..current }, "observer-deadline", None)
                || (FailureSnapshot { source: "prearm-open-return", ..current }).frame("observer-deadline").is_some() { return false; }
            let expired = current.at_expiry(OpenProgress {state:"unknown",requested:false,dispatched:false,
                entered:false,returned:false,joined:false,retired:false,expired:true});
            if expired.git_cli_wait.is_some() || !frame_has(expired, "observer-deadline", None) { return false; }
            let mut near = json!({"padding":""});
            let Ok(empty) = edit::bounded(&near, 8192) else { return false; };
            near["padding"] = json!("x".repeat(8192 - empty.len()));
            let Ok(baseline) = edit::bounded(&near, 8192) else { return false; };
            near["gitCliWait"] = value.clone();
            if bounded_failure_context(near, None, 256) != Some(baseline) { return false; }
            let mut small = json!({"padding":""});
            let Ok(baseline) = edit::bounded(&small, 8192) else { return false; };
            small["gitCliWait"] = value;
            if bounded_failure_context(small, None, 8448 - baseline.len()) != Some(baseline) { return false; }
        }
        if GitCliWaitSample::capture(Case::FirstSave, step, Some(facts)).is_some()
            || GitCliWaitSample::capture(Case::GitCli(git_cli::Case::Index), Step::OpenProject, Some(facts)).is_some()
            || GitCliWaitSample::capture(Case::GitCli(git_cli::Case::Index), step, None).is_some()
            || !frame_has(FailureSnapshot { step, ..snapshot }, "observer-deadline", None) { return false; }
    }
    true
}
fn git_read_failure_data_checks() -> bool {
    // The real first-error latch/frame over finite DATA. Never a second status
    // query, fixture/result validator, native controller or finality witness.
    fn frame_matches(snapshot: FailureSnapshot, reason: &'static str, sample: Option<Value>) -> bool {
        let Some(frame) = snapshot.frame(reason) else { return false; };
        let mut context = json!({"snapshotSource":snapshot.source,"pending":null,"nativeHandler":null,"lastPanel":null,
            "nativeAction":null,"originalWindow":null,"accessibility":null,"accessibilityBinding":null});
        if let Some(sample) = sample { context["gitReadFailure"] = sample; }
        let Ok(bytes) = serde_json::to_vec(&context) else { return false; };
        let mut expected = format!("MRK_MACOS_AQUA_FAILURE_STEP={:?}\nMRK_MACOS_AQUA_FAILURE_REASON={reason}\nMRK_MACOS_AQUA_FAILURE_CONTEXT=", snapshot.step).into_bytes();
        expected.extend_from_slice(&bytes); expected.extend_from_slice(b"\nMRK_MACOS_AQUA=failed\n");
        bytes.len() <= 8192 && frame.len() <= 8448 && frame.is_ascii() && frame == expected
    }
    let snapshot = FailureSnapshot { source: "record", step: Step::GitCli(git_cli::Step::ReadWait),
        pending: None, native_dispatch: None, input_body_admission: None, bootstrap: None, vault: None, upload: None,
        tool_service: None, git_read_failure: None, git_cli_wait: None, git_cli_native_progress: None, git_cli_step_timing: None, dom: None, original_window: None, last_panel: None,
        native_action: None, accessibility: None, identity_binding: None, completion_selection: None,
        project_selection: None, field_preparation: None };
    let mut p = git_read::Projection { operation_id: "private-operation-never-exported".into(),
        context: git_read::Context { project_id: "private-project-never-exported".into(), generation: 1, revision: "private-revision-never-exported".into() },
        action: git_read::Action { kind: git_read::Kind::Observe, expected_revision: None, paths: Vec::new(), staged: false },
        phase: git_read::Phase::Settled, outcome: Some(git_read::Outcome::Refused), reason: Some("command-failed".into()),
        result: json!({"private":"never-exported"}), failure_provenance: None };
    for step in [Step::GitCli(git_cli::Step::ReadWait), Step::GitUpstream(git_upstream::Step::ReadWait),
        Step::GitFetch(git_fetch::Step::ReadWait), Step::GitPush(git_push::Step::ReadWait)] {
        let Some(reason) = git_read_failure_reason(step) else { return false; };
        let sample = GitReadFailureSample::capture(step, Some(&p), GitReadCheck::TerminalOutcome, None);
        let expected = json!({"check":"terminal-outcome","phase":"settled","outcome":"refused","reason":"command-failed","resultValid":null});
        if sample.value() != expected { return false; }
        let current = FailureSnapshot { step, git_read_failure: Some(sample), ..snapshot };
        if !frame_matches(current, reason, Some(expected))
            || !frame_matches(current, "observer-deadline", None)
            || !frame_matches(FailureSnapshot { step: Step::OpenProject, ..current }, reason, None)
            || !frame_matches(FailureSnapshot { source: "prearm-open-progress", ..current }, reason, None) { return false; }
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
        latch_git_read_failure(&first, &failed, &mut detail, step, reason, sample);
        let later = GitReadFailureSample::capture(step, None, GitReadCheck::MissingOperation, None);
        latch_git_read_failure(&first, &failed, &mut detail, step, reason, later);
        latch_failure(&first, &failed, "observer-deadline");
        if detail != Some(sample) || first_failure_reason(&first) != Some(reason) || !failed.load(Ordering::SeqCst) { return false; }
        for earlier in ["observer-deadline", reason] {
            let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
            latch_failure(&first, &failed, earlier);
            latch_git_read_failure(&first, &failed, &mut detail, step, reason, sample);
            if detail.is_some() || first_failure_reason(&first) != Some(earlier) { return false; }
        }
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
        latch_git_read_failure(&first, &failed, &mut detail, Step::OpenProject, reason, sample);
        if detail.is_some() || first_failure_reason(&first) != Some(reason) || !failed.load(Ordering::SeqCst) { return false; }
        let expired = current.at_expiry(OpenProgress { state: "unknown", requested: false, dispatched: false, entered: false,
            returned: false, joined: false, retired: false, expired: true });
        if expired.git_read_failure.is_some() || failure_context(&expired).get("gitReadFailure").is_some()
            || !frame_matches(expired, reason, None) { return false; }
    }
    let missing = GitReadFailureSample::capture(snapshot.step, None, GitReadCheck::MissingOperation, None);
    if missing.value() != json!({"check":"missing-operation","phase":null,"outcome":null,"reason":null,"resultValid":null}) { return false; }
    for (check, label) in [(GitReadCheck::MissingOperation,"missing-operation"), (GitReadCheck::MissingFixture,"missing-fixture"),
        (GitReadCheck::MissingOriginal,"missing-original"), (GitReadCheck::OriginalMismatch,"original-mismatch"),
        (GitReadCheck::TerminalPhase,"terminal-phase"), (GitReadCheck::TerminalOutcome,"terminal-outcome"),
        (GitReadCheck::TerminalReason,"terminal-reason"), (GitReadCheck::ResultSchema,"result-schema"),
        (GitReadCheck::FixtureComparison,"fixture-comparison"), (GitReadCheck::ReferenceRevision,"reference-revision"),
        (GitReadCheck::CliOriginalReturn,"cli-original-return")] {
        for valid in [None, Some(false), Some(true)] {
            let sample = GitReadFailureSample::capture(snapshot.step, Some(&p), check, valid);
            if sample.value()["check"] != label || sample.value()["resultValid"] != json!(valid)
                || !frame_matches(FailureSnapshot { git_read_failure: Some(sample), ..snapshot }, "git-cli-original-contract", Some(sample.value())) { return false; }
        }
    }
    for reason in git_read::REASONS.iter().copied().chain(["private/path-and-secret-never-exported"]) {
        p.reason = Some(reason.into());
        let sample = GitReadFailureSample::capture(snapshot.step, Some(&p), GitReadCheck::TerminalOutcome, None);
        if sample.value()["reason"] != if git_read::REASONS.contains(&reason) { reason } else { "unrecognized" } { return false; }
    }
    p.reason = None;
    if !GitReadFailureSample::capture(snapshot.step, Some(&p), GitReadCheck::TerminalOutcome, None).value()["reason"].is_null() { return false; }
    use crate::error::{GitReadFailureOrigin as Origin, GitReadFailureProvenance};
    let Ok(public) = serde_json::to_value(&p) else { return false; };
    for origin in [Origin::ExplicitCancel, Origin::DocumentStop, Origin::Shutdown, Origin::DriverStop,
        Origin::SourceInspectOwnerFailed, Origin::SourceInspectStopFlag, Origin::SourceInspectExpired,
        Origin::SourcePostOwnerFailed, Origin::SourcePostStopFlag, Origin::SourcePostExpired, Origin::ChildTerminal] {
        for go in [None, Some(false), Some(true)] {
            p.failure_provenance = Some(GitReadFailureProvenance { origin, go_claimed_at_boundary: go, command_failure: None });
            if p.clone().failure_provenance != p.failure_provenance || serde_json::to_value(&p).ok().as_ref() != Some(&public) { return false; }
            let mut expected = json!({"origin":origin,"goClaimedAtBoundary":go});
            if origin == Origin::ChildTerminal { expected["childSubcause"] = json!("unavailable"); }
            for step in [Step::GitCli(git_cli::Step::ReadWait), Step::GitUpstream(git_upstream::Step::ReadWait),
                Step::GitFetch(git_fetch::Step::ReadWait), Step::GitPush(git_push::Step::ReadWait)] {
                let reason = git_read_failure_reason(step).unwrap();
                let sample = GitReadFailureSample::capture(step, Some(&p), GitReadCheck::TerminalOutcome, None);
                if sample.value()["provenance"] != expected
                    || !frame_matches(FailureSnapshot { step, git_read_failure: Some(sample), ..snapshot }, reason, Some(sample.value())) { return false; }
                // A later provenance-bearing sample cannot decorate an older
                // untagged observer failure, even with the same coarse reason.
                let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
                let untagged = GitReadFailureSample { provenance: None, ..sample };
                latch_git_read_failure(&first, &failed, &mut detail, step, reason, untagged);
                latch_git_read_failure(&first, &failed, &mut detail, step, reason, sample);
                if detail != Some(untagged) { return false; }
            }
            for check in [GitReadCheck::MissingOperation, GitReadCheck::MissingFixture, GitReadCheck::MissingOriginal, GitReadCheck::OriginalMismatch] {
                if GitReadFailureSample::capture(snapshot.step, Some(&p), check, None).value().get("provenance").is_some() { return false; }
            }
        }
    }
    let command_data = json!({"category":"process", "reason":"incomplete-output", "command":"index", "ordinal":3,
        "dispatched":true, "contained":true, "cleanupComplete":true, "failureMask":52, "ownerFinality":[1,1,0,0,52]});
    let Ok(command) = serde_json::from_value::<crate::error::GitReadCommandFailure>(command_data.clone()) else { return false; };
    p.phase = git_read::Phase::Settled; p.outcome = Some(git_read::Outcome::Refused); p.reason = Some("command-failed".into());
    p.failure_provenance = None;
    let Ok(undecorated) = serde_json::to_value(&p) else { return false; };
    p.failure_provenance = Some(GitReadFailureProvenance { origin: Origin::ChildTerminal,
        go_claimed_at_boundary: Some(true), command_failure: Some(command) });
    if serde_json::to_value(&p).ok().as_ref() != Some(&undecorated) { return false; }
    let detailed = GitReadFailureSample::capture(snapshot.step, Some(&p), GitReadCheck::TerminalOutcome, None);
    if detailed.value()["provenance"]["commandFailure"] != command_data { return false; }
    let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
    let original = GitReadFailureSample { provenance: None, ..detailed };
    let reason = git_read_failure_reason(snapshot.step).unwrap();
    latch_git_read_failure(&first, &failed, &mut detail, snapshot.step, reason, original);
    latch_git_read_failure(&first, &failed, &mut detail, snapshot.step, reason, detailed);
    if detail != Some(original) { return false; }
    // Optional diagnostic overflow must return the unchanged failure context.
    let tagged = GitReadFailureSample::capture(snapshot.step, Some(&p), GitReadCheck::TerminalOutcome, None).value();
    let mut near = json!({"padding":""});
    let Ok(empty) = edit::bounded(&near, 8192) else { return false; };
    near["padding"] = json!("x".repeat(8192 - empty.len()));
    let Ok(baseline) = edit::bounded(&near, 8192) else { return false; };
    near["gitReadFailure"] = tagged.clone();
    if bounded_failure_context(near, None, 256) != Some(baseline) { return false; }
    let mut small = json!({"padding":""});
    let Ok(baseline) = edit::bounded(&small, 8192) else { return false; };
    small["gitReadFailure"] = tagged;
    bounded_failure_context(small, None, 8448 - baseline.len()) == Some(baseline)
}
#[cfg(test)]
#[test]
fn git_read_wait_and_first_failure_frame_preserve_pending_and_bounded_data() {
    assert!(git_read_wait_data_checks());
    assert!(git_read_failure_data_checks());
    assert!(git_cli_wait_data_checks());
}
fn tool_service_failure_data_checks(sample: tool_setup::ServiceFailureSample, steps: [tool_setup::Step; 5]) -> bool {
    // Real frame/serializer over inert returned-status DATA. No Control, native
    // owner, fixture, service query, writer thread or permission is constructed.
    fn frame_matches(snapshot: FailureSnapshot, step: &str, reason: &'static str, sample: Option<Value>) -> bool {
        let Some(frame) = snapshot.frame(reason) else { return false; };
        let mut context = json!({"snapshotSource":snapshot.source,"pending":null,"nativeHandler":null,"lastPanel":null,
            "nativeAction":null,"originalWindow":null,"accessibility":null,"accessibilityBinding":null});
        if let Some(sample) = sample { context["toolService"] = sample; }
        let Ok(bytes) = serde_json::to_vec(&context) else { return false; };
        let mut expected = format!("MRK_MACOS_AQUA_FAILURE_STEP={step}\nMRK_MACOS_AQUA_FAILURE_REASON={reason}\nMRK_MACOS_AQUA_FAILURE_CONTEXT=").into_bytes();
        expected.extend_from_slice(&bytes); expected.extend_from_slice(b"\nMRK_MACOS_AQUA=failed\n");
        step.len() <= 32 && bytes.len() <= 8192 && frame.len() <= 8448 && frame.is_ascii() && frame == expected
    }
    let reason = "tool-setup-original-contract";
    let snapshot = FailureSnapshot { source: "record", step: Step::ToolSetup(steps[0]), pending: None, native_dispatch: None,
        input_body_admission: None, bootstrap: None, vault: None, upload: None, tool_service: None, git_read_failure: None, git_cli_wait: None, git_cli_native_progress: None, git_cli_step_timing: None, dom: None,
        original_window: None, last_panel: None, native_action: None, accessibility: None, identity_binding: None,
        completion_selection: None, project_selection: None, field_preparation: None };
    for (i, (step, label)) in steps.into_iter().zip(["ToolService(Request)","ToolService(RequestWait)","ToolService(Check)",
        "ToolService(CheckWait)","ToolService(Finish)"]).enumerate() {
        let current = FailureSnapshot { step: Step::ToolSetup(step), ..snapshot };
        if !frame_matches(current, label, reason, None)
            || !frame_matches(FailureSnapshot { tool_service: Some(sample), ..current }, label, reason,
                matches!(i, 1 | 3).then(|| sample.value())) { return false; }
    }
    let wait = FailureSnapshot { step: Step::ToolSetup(steps[1]), tool_service: Some(sample), ..snapshot };
    if !frame_matches(FailureSnapshot { source: "prearm-open-progress", ..wait }, "ToolService(RequestWait)", reason, None)
        || !frame_matches(FailureSnapshot { step: Step::ToolSetup(tool_setup::Step::Context), ..wait }, "ToolSetup(Context)", reason, None) { return false; }
    let first = AtomicU8::new(0); let failed = AtomicBool::new(false);
    latch_failure(&first, &failed, "observer-deadline");
    latch_failure(&first, &failed, reason);
    if first_failure_reason(&first) != Some("observer-deadline") || !failed.load(Ordering::SeqCst)
        || !frame_matches(wait, "ToolService(RequestWait)", "observer-deadline", None) { return false; }
    let expired = wait.at_expiry(OpenProgress { state: "unknown", requested: false, dispatched: false, entered: false,
        returned: false, joined: false, retired: false, expired: true });
    if expired.tool_service.is_some() || failure_context(&expired).get("toolService").is_some()
        || !frame_matches(expired, "ToolService(RequestWait)", reason, None) { return false; }
    let mut service = sample.value();
    let Some(identity) = service.as_object_mut().and_then(|fields| fields.remove("identityFailure")) else { return true; };
    let mut near = json!({"padding":"","toolService":service});
    let Ok(empty) = edit::bounded(&near, 8192) else { return false; };
    near["padding"] = json!("x".repeat(8192 - empty.len()));
    let Ok(baseline) = edit::bounded(&near, 8192) else { return false; };
    near["toolService"]["identityFailure"] = identity.clone();
    if bounded_failure_context(near, None, 256) != Some(baseline) { return false; }
    let mut small = json!({"toolService":service});
    let Ok(baseline) = edit::bounded(&small, 8192) else { return false; };
    small["toolService"]["identityFailure"] = identity;
    bounded_failure_context(small, None, 8448 - baseline.len()) == Some(baseline)
}
fn bootstrap_diagnostic_data_checks() -> bool {
    // Inert DATA only: no Record/native fixture, thread, endpoint or receipt.
    let sample = BootstrapSample { step: Step::Bootstrap, attached: true, initial_navigation: true,
        started: true, loaded: true, info: false, catalog: false, capability: true, methods: 0,
        reload_requested: false, reload_navigation: false, loss_seen: false, original_window_admitted: Some(true) };
    let later = BootstrapSample { step: Step::Environment, info: true, methods: METHODS.len(), ..sample };
    for reason in FAILURE_REASONS {
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
        latch_bootstrap(&first, &failed, &mut detail, *reason, sample);
        let expected = bootstrap_failure_reason(reason).then_some(sample);
        if detail != expected || !failed.load(Ordering::SeqCst) || first_failure_reason(&first) != Some(*reason) { return false; }
        latch_bootstrap(&first, &failed, &mut detail, "bootstrap-info-duplicate", later);
        latch_failure(&first, &failed, "observer-deadline");
        if detail != expected || first_failure_reason(&first) != Some(*reason) { return false; }
    }
    let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
    latch_bootstrap(&first, &failed, &mut detail, "bootstrap-unrecognized", sample);
    if detail.is_some() || first_failure_reason(&first) != Some("observer-invariant") || !failed.load(Ordering::SeqCst) { return false; }
    // No Record at the first failure means no later callback can manufacture
    // the missing first-time flags, even if that callback holds Record now.
    let first = AtomicU8::new(0); let failed = AtomicBool::new(false); let mut detail = None;
    latch_failure(&first, &failed, "bootstrap-info-methods-shape");
    latch_bootstrap(&first, &failed, &mut detail, "bootstrap-info-duplicate", later);
    if detail.is_some() || first_failure_reason(&first) != Some("bootstrap-info-methods-shape") { return false; }
    let snapshot = FailureSnapshot { source: "record", step: Step::Bootstrap, pending: None, native_dispatch: None, input_body_admission: None,
        bootstrap: Some(sample), vault: None, upload:None, tool_service:None, git_read_failure:None, git_cli_wait: None, git_cli_native_progress: None, git_cli_step_timing: None, dom: Some((0, None)), original_window: None, last_panel: None, native_action: None,
        accessibility: None, identity_binding: None, completion_selection: None, project_selection: None, field_preparation: None };
    if snapshot.frame("bootstrap-info-available-count").is_none() || snapshot.frame("observer-invariant").is_some()
        || (FailureSnapshot { source: "prearm-open-progress", ..snapshot }).frame("bootstrap-info-available-count").is_some() { return false; }
    let expired = snapshot.at_expiry(OpenProgress { state: "unknown", requested: false, dispatched: false, entered: false,
        returned: false, joined: false, retired: false, expired: true });
    if expired.bootstrap.is_some() || expired.dom.is_some() || failure_context(&expired).get("bootstrap").is_some() { return false; }
    // The classifier receives actual AppInfo capability DATA, not detached
    // arrays that could hide runtime-unavailable's legitimate None response.
    let info = |methods: &[Value], actions: &[Value]| AppInfo { app_name: "Mobile Release Kit", app_version: env!("CARGO_PKG_VERSION"),
        runtime: crate::runtime::RuntimeStatus { state: "available", reason: None, mode: "bundled" },
        xcode_setup: None,
        local_build_platforms: crate::capabilities::LocalBuildPlatforms::current(),
        capabilities: Some(json!({"methods":methods,"actions":actions})),
        project_selection: crate::bridge::ProjectSelectionAvailability { available: true, reason: None },
        project_path_selection: crate::bridge::ProjectPathSelectionAvailability { available: false, reason: None }, installation: None };
    let methods: Vec<Value> = METHODS.iter().map(|name| json!({"method":name,"available":true})).collect();
    let actions = [json!({"available":false})];
    let classify = |value: &AppInfo| bootstrap_app_info_failure(value, METHODS.len(), false);
    if classify(&info(&methods, &actions)) != Ok(METHODS.len()) { return false; }
    for (capabilities, shape) in [
        (None, "bootstrap-info-methods-shape"),
        (Some(Value::Null), "bootstrap-info-methods-shape"),
        (Some(json!({"methods":false,"actions":[{"available":false}]})), "bootstrap-info-methods-shape"),
        (Some(json!({"methods":methods.clone()})), "bootstrap-info-actions-shape"),
        (Some(json!({"methods":methods.clone(),"actions":false})), "bootstrap-info-actions-shape"),
    ] {
        for state in ["unavailable", "disabled"] {
            let mut value = info(&methods, &actions);
            value.runtime.state = state; value.runtime.mode = "other"; value.runtime.reason = Some("inert".into());
            value.capabilities = capabilities.clone();
            if classify(&value) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-runtime-state")) { return false; }
        }
        let mut value = info(&methods, &actions); value.capabilities = capabilities.clone();
        value.runtime.mode = "other"; value.runtime.reason = Some("inert".into());
        if classify(&value) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-runtime-mode")) { return false; }
        value.runtime.mode = "bundled";
        if classify(&value) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-runtime-reason")) { return false; }
        value.runtime.reason = None;
        if classify(&value) != Err(BootstrapAppInfoFailure::Shape(shape)) { return false; }
    }
    for change in 0..8 {
        let mut value = info(&methods, &actions);
        let reason = match change {
            0 => { value.runtime.state = "unavailable"; value.runtime.mode = "other"; "bootstrap-info-runtime-state" },
            1 => { value.runtime.mode = "other"; value.runtime.reason = Some("inert".into()); "bootstrap-info-runtime-mode" },
            2 => { value.runtime.reason = Some("inert".into()); "bootstrap-info-runtime-reason" },
            3 => { value.app_name = "inert"; "bootstrap-info-app-name" },
            4 => { value.app_version = "inert"; "bootstrap-info-app-version" },
            5 => { value.project_selection.available = false; value.project_selection.reason = Some("inert"); "bootstrap-info-project-selection" },
            6 => { value.project_selection.reason = Some("inert"); "bootstrap-info-project-reason" },
            _ => { value.project_path_selection.available = true; "bootstrap-info-project-fields" },
        };
        if classify(&value) != Err(BootstrapAppInfoFailure::Record(reason)) { return false; }
    }
    for count in [0, METHODS.len() - 1, 65] {
        if classify(&info(&vec![methods[0].clone(); count], &[]))
            != Err(BootstrapAppInfoFailure::Record("bootstrap-info-method-count")) { return false; }
    }
    for count in [0, 65] {
        if classify(&info(&methods, &vec![actions[0].clone(); count]))
            != Err(BootstrapAppInfoFailure::Record("bootstrap-info-action-count")) { return false; }
    }
    let mut unavailable = methods.clone(); unavailable[0]["available"] = Value::Bool(false);
    let mut duplicate = methods.clone(); duplicate[0] = duplicate[1].clone();
    let mut malformed = methods.clone(); malformed.push(json!({"method":"inert","available":null}));
    for (values, reason) in [(&unavailable, "bootstrap-info-available-count"), (&duplicate, "bootstrap-info-required-method"),
        (&malformed, "bootstrap-info-method-availability")] {
        if classify(&info(values, &actions)) != Err(BootstrapAppInfoFailure::Record(reason)) { return false; }
    }
    for name in ["metadata.text.observe", "metadata.text.validate", "artifacts.candidate.observe", "release.evidence.observe"] {
        let Some(index) = METHODS.iter().position(|expected| *expected == name) else { return false; };
        let mut missing = methods.clone(); missing[index]["available"] = Value::Bool(false);
        if classify(&info(&missing, &actions)) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-available-count")) { return false; }
        for replacement in ["unexpected.method", METHODS[0]] {
            let mut changed = methods.clone(); changed[index]["method"] = json!(replacement);
            if classify(&info(&changed, &actions)) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-required-method")) { return false; }
        }
    }
    let mut extra_available = methods.clone(); extra_available.push(json!({"method":"unexpected.method","available":true}));
    if classify(&info(&extra_available, &actions)) != Err(BootstrapAppInfoFailure::Record("bootstrap-info-available-count")) { return false; }
    for available in [Value::Bool(true), Value::Null] {
        if classify(&info(&methods, &[json!({"available":available})]))
            != Err(BootstrapAppInfoFailure::Record("bootstrap-info-action-availability")) { return false; }
    }
    let mut extended = methods.clone(); extended.resize(64, json!({"method":"inert","available":false}));
    if classify(&info(&extended, &actions)) != Ok(64) { return false; }
    let field = json!({"path":"version.source","label":"inert","requiredness":"inert","what":"inert",
        "why":"inert","where":"inert","format":"inert","requiredWhen":"inert","failure":"inert"});
    if bootstrap_catalog_failure(&Ok(json!({"fields":[field.clone()]}))).is_some()
        || bootstrap_catalog_failure(&Err(BridgeError::invalid())) != Some("bootstrap-catalog-result")
        || bootstrap_catalog_failure(&Ok(Value::Null)) != Some("bootstrap-catalog-fields")
        || bootstrap_catalog_failure(&Ok(json!({"fields":vec![field.clone(); 65]}))) != Some("bootstrap-catalog-field-count")
        || bootstrap_catalog_failure(&Ok(json!({"fields":[field.clone(), field.clone()]}))) != Some("bootstrap-catalog-version-help") { return false; }
    for invalid in [Value::Null, Value::String(String::new()), Value::String("x".repeat(16385))] {
        let mut changed = field.clone(); changed["where"] = invalid;
        if bootstrap_catalog_failure(&Ok(json!({"fields":[changed]}))) != Some("bootstrap-catalog-version-help") { return false; }
    }
    true
}
fn original_window_witness_data_check() -> bool {
    // Inert returned DATA/policy only; no Window, callback, native query or
    // fabricated sample from this check is published as runtime evidence.
    use mrk_macos_installed_native::OriginalWindowState;
    let state = OriginalWindowState { application_present: true, active: true, main_present: true,
        original_main: true, ordinary_window: true, no_attached_sheet: true };
    let positive = OriginalWindowSample { native_returned: true, result: "ok", state: Some(state), admitted: false };
    let negative = OriginalWindowSample { state: Some(OriginalWindowState { active: false, ..state }), ..positive };
    let mut slot = None;
    if original_window_needed(false, Step::Bootstrap, None, slot)
        || original_window_needed(true, Step::Environment, None, slot)
        || original_window_needed(true, Step::Bootstrap, Some(Pending::FailureClose), slot)
        || !original_window_needed(true, Step::Bootstrap, None, slot) { return false; }
    publish_original_window(&mut slot, negative, true, true, false);
    if slot.is_some_and(|s| s.admitted || s.positive())
        || !original_window_needed(true, Step::Bootstrap, None, slot) { return false; }
    // A later natural callback may succeed; no second-focus/timer obligation.
    publish_original_window(&mut slot, positive, true, true, false);
    if !slot.is_some_and(|s| s.admitted && s.positive())
        || original_window_needed(true, Step::Bootstrap, None, slot) { return false; }
    let original = slot;
    publish_original_window(&mut slot, negative, false, false, true);
    if slot != original { return false; }
    for (needed, timely, failed) in [(false, true, false), (true, false, false),
        (true, true, true), (true, false, true)] {
        let mut refused = None;
        publish_original_window(&mut refused, positive, needed, timely, failed);
        if !refused.is_some_and(|s| s.positive() && !s.admitted) { return false; }
    }
    for (native_returned, result) in [(false, "accessor-error"), (true, "entry-refused"),
        (true, "native-error"), (true, "invalid-return")] {
        let mut refused = None;
        publish_original_window(&mut refused,
            OriginalWindowSample { native_returned, result, state: None, admitted: false }, true, true, false);
        if !refused.is_some_and(|s| !s.admitted && !s.positive()) { return false; }
    }
    let first = AtomicU8::new(0); let failed = AtomicBool::new(false);
    latch_failure(&first, &failed, "observer-deadline");
    let mut refused = None;
    publish_original_window(&mut refused, positive, true, true, failed.load(Ordering::SeqCst));
    refused.is_some_and(|s| !s.admitted) && failed.load(Ordering::SeqCst)
        && first_failure_reason(&first) == Some("observer-deadline")
}
fn completion_ownership_data_check() -> bool {
    use mrk_macos_installed_native::{CompletionReturn, CompletionSelection};
    // Inert saved DATA, not a native callback/return or a substitute owner.
    let facts = CompletionSelection { callback_entered: true, urls_read_entered: true, urls_read_returned: true,
        callback_returned: true, duplicate: false, native_unknown: false, response: Some("accept"), selection: Some("match") };
    let returned = CompletionReturn { poll_result: "responded", facts: Some(facts) };
    let mut slot = None;
    if publish_completion(&mut slot, Case::FirstSave, 2, returned, true).is_err()
        || !slot.is_some_and(|s| s.succeeded(2) && !s.succeeded(1)) { return false; }
    let original = slot;
    for (case, id) in [(Case::FirstSave, 1), (Case::FirstSave, 3), (Case::PickerLoss, 1)] {
        let mut unbound = None;
        if publish_completion(&mut unbound, case, id, returned, true) != Err("native-completion-custody")
            || unbound.is_some() { return false; }
    }
    if publish_completion(&mut slot, Case::FirstSave, 2, returned, false) != Err("native-completion-custody")
        || slot != original { return false; }
    let mut late = None;
    if publish_completion(&mut late, Case::FirstSave, 2, returned, false).is_err()
        || !late.is_some_and(|s| s.returned == returned && !s.succeeded(2)) { return false; }
    for selection in [None, Some("empty"), Some("malformed"), Some("multiple"), Some("different"), Some("ordinary-path-disagreement")] {
        let failed = CompletionReturn { facts: Some(CompletionSelection { selection, ..facts }), ..returned };
        let mut saved = None;
        if publish_completion(&mut saved, Case::FirstSave, 2, failed, true).is_err()
            || !saved.is_some_and(|s| !s.succeeded(2) && s.returned.facts.is_some_and(|f| !f.native_unknown)) { return false; }
    }
    for facts in [CompletionSelection { urls_read_entered: false, urls_read_returned: false, selection: None, native_unknown: true, ..facts },
        CompletionSelection { urls_read_returned: false, selection: None, native_unknown: true, ..facts },
        CompletionSelection { selection: None, native_unknown: true, ..facts },
        CompletionSelection { duplicate: true, native_unknown: true, ..facts },
        CompletionSelection { selection: Some("different"), native_unknown: true, ..facts }] {
        let failed = CompletionReturn { poll_result: "error", facts: Some(facts) };
        let mut saved = None;
        if publish_completion(&mut saved, Case::FirstSave, 2, failed, true).is_err()
            || !saved.is_some_and(|s| !s.succeeded(2) && s.value()["facts"]["nativeUnknown"] == true
                && s.value()["pollResult"] == "error" && s.value()["pollReturned"] == true) { return false; }
    }
    for failed in [CompletionReturn { facts: None, ..returned }, CompletionReturn { poll_result: "showing", ..returned },
        CompletionReturn { poll_result: "closed", ..returned }, CompletionReturn { poll_result: "error", ..returned }] {
        if (CompletionSample { case: Case::FirstSave, id: 2, timely: true, returned: failed }).succeeded(2) { return false; }
    }
    let value = original.unwrap().value();
    value["mechanism"] == "original-ok-singleton-selection-v1" && value["facts"]["selection"] == "match"
        && value.get("rowSelection").is_none() && value.get("selectedTarget").is_none()
}
fn final_fixture_readback_data_check() -> bool {
    // Only routing DATA: no native read, fixture, successful owner or receipt.
    let cases: Vec<_> = tool_setup::Case::ALL.into_iter()
        .chain([tool_setup::Case::ServicePreparation, tool_setup::Case::ColdWarm, tool_setup::Case::CancelInTransfer])
        .map(Case::ToolSetup)
        .chain(git_fetch::Case::ALL.into_iter().map(Case::GitFetch))
        .chain(git_push::Case::ALL.into_iter().map(Case::GitPush))
        .chain([Case::GitUpstream]).collect();
    for case in &cases {
        if final_fixture_route(*case, None) != Err(()) { return false; }
        for verified in &cases {
            let expected = if case == verified { Ok(true) } else { Err(()) };
            if final_fixture_route(*case, Some(*verified)) != expected { return false; }
        }
    }
    for ordinary in [Case::FirstSave, Case::NoopStale, Case::Installation, Case::PickerLoss, Case::Cli] {
        if final_fixture_route(ordinary, None) != Ok(false)
            || final_fixture_route(ordinary, Some(ordinary)) != Err(()) { return false; }
        for case in &cases {
            if final_fixture_route(ordinary, Some(*case)) != Err(())
                || final_fixture_route(*case, Some(ordinary)) != Err(()) { return false; }
        }
    }
    true
}
#[cfg(test)]
#[test]
fn final_fixture_readback_requires_matching_verified_case() {
    assert!(final_fixture_readback_data_check());
}
macro_rules! data_contract_failure {
    () => {{
        // Fixed source location only, before any fixture/native/UI admission.
        super::diagnostic(concat!("MRK_MACOS_DATA_CONTRACT_FAILURE=",line!(),"\n").as_bytes());
        false
    }};
}
fn observer_data_checks() -> bool {
    use mrk_macos_installed_native::{PanelKind, PanelObservation, PanelResponse};
    if !final_fixture_readback_data_check() { return data_contract_failure!(); }
    if !git_read_wait_data_checks() || !git_read_failure_data_checks() || !git_cli_wait_data_checks() { return data_contract_failure!(); }
    if !crate::supervisor::installed_git_read_first_failure_data_check()
        || !git_cli::read_original_failure_data_checks() { return data_contract_failure!(); }
    if !git_cli::Fixture::selected_root_data_checks() { return data_contract_failure!(); }
    if !project_chooser_data_checks() { return data_contract_failure!(); }
    crate::asset_session::assert_project_selection_gate_contract();
    // SAME inert bodies as the libtest regressions, before any fixture/native
    // admission. Both fresh signed producers execute this existing DATA cut.
    crate::asset_session::assert_git_prepare_epoch_reconciliation_contracts();
    crate::service_git_requests::assert_installed_transition_contracts();
    crate::macos_existing_app_metadata::assert_existing_app_metadata_bounds();
    crate::macos_existing_app_metadata::assert_existing_app_metadata_conservation();
    crate::macos_applications_launcher::assert_recorded_stage_identity_data_contract();
    // harness=false does not discover private #[test] functions. These exact
    // inert DATA bodies are shared with their ordinary libtest wrappers.
    // Exercise the positive normal-Mac description; no Finder/native call.
    if !crate::installation::NORMAL_MAC_PROFILE { return data_contract_failure!(); }
    crate::installation::assert_installation_description_contract();
    crate::installation::assert_installation_reveal_request_contract();
    crate::installation::assert_installation_inspection_wire_contract();
    crate::asset_session::assert_installation_owner_contracts();
    crate::asset_session::assert_installation_reveal_document_gate_contract();
    crate::macos_install_record::assert_installation_record_data_contract();
    crate::android_build_protocol::assert_macos_toolchain_data_contract();
    crate::android_toolchain_catalog::assert_catalog_data_contract();
    crate::android_toolchain_macos_policy::assert_macos_toolchain_policy_data_contract();
    if !crate::installed_runtime::installed_android_data_check()
        || !crate::installed_runtime::common_acl_data_check()
        || !crate::supervisor::common_acl_owner_data_check() { return data_contract_failure!(); }
    crate::runtime::assert_installed_session_selection_contract();
    if !crate::runtime::installed_macos_offline_profile_data_check()
        || !crate::installed_runtime::installed_offline_slots_data_check()
        || !crate::saved_command_owner::installed_offline_owner_data_check() { return data_contract_failure!(); }
    if !crate::runtime::installed_macos_doctor_recovery_profile_data_check()
        || !crate::installed_runtime::installed_doctor_recovery_slots_data_check()
        || !crate::environment_diagnostics_owner::installed_environment_owner_data_check()
        || !crate::saved_command_owner::installed_project_recovery_owner_data_check() { return data_contract_failure!(); }
    // This target has harness=false; run these inert contracts explicitly.
    // They prove routing/refusal DATA only, not native Apply or worker finality.
    crate::runtime::assert_installed_workflow_profile_contract();
    crate::runtime::assert_installed_macos_text_version_profile_contract();
    crate::edit_owner::assert_installed_configuration_owner_contract();
    crate::edit_owner::assert_installed_workflow_owner_contract();
    crate::edit_owner::assert_installed_metadata_owner_contract();
    crate::edit_owner::assert_installed_version_owner_contract();
    crate::edit_owner::assert_installed_images_owner_contract();
    crate::asset_source::assert_installed_macos_images_source_contract();
    crate::asset_session::DocumentBinding::assert_installed_macos_images_control_contract();
    crate::runtime::macos_github_readonly_profile_contract();
    crate::supervisor::macos_github_readonly_original_contract();
    crate::runtime::macos_github_actions_profile_contract();
    crate::supervisor::macos_github_actions_original_contract();
    if !crate::installed_runtime::installed_github_actions_slots_data_check() { return data_contract_failure!(); }
    crate::asset_session::assert_installed_evidence_gate_contract();
    crate::bridge::assert_native_capability_intersection_contract();
    if !crate::runtime::installed_macos_evidence_profile_data_check()
        || !super::owned_macos::evidence_folder_routing_data_check()
        || !crate::runtime::installed_macos_images_profile_data_check()
        || !super::owned_macos::public_images_routing_data_check() { return data_contract_failure!(); }
    // Compiled profile DATA only: this inert path is never resolved or opened.
    // The real builder must still establish every installed/native original.
    let profile = crate::runtime::RuntimeConfig::packaged(PathBuf::from("/inert-mrk-profile-not-opened"));
    if !profile.project_selection_profile_available() || profile.project_path_selection_profile_available() != crate::runtime::INSTALLED_MAC_PROJECT_FIELDS_QUALIFIED
        || !profile.evidence_selection_profile_available() { return data_contract_failure!(); }
    if !mrk_macos_installed_native::installed_observation_flags_data_check()
        || !super::owned_macos::observation::open_release_data_check() || !native_recheck_data_check()
        || !original_window_witness_data_check() || !completion_ownership_data_check() || !ios::data_checks()
        || !session::data_checks() || !project_fields::data_checks() || !vault::data_checks()
        || !installation_check::data_checks() || !recovery::data_checks() || !local_edits::data_checks() || !checks::data_checks() || !identity::data_checks() || !tool_setup::service_data_checks() { return data_contract_failure!(); }
    let inspection = Case::Installation;
    if inspection.quit_id() != 3 || inspection.rounds() != 0 || inspection.loses_document()
        || inspection.inputs() || inspection.accepted_id(1) || inspection.open_id(Step::OpenProject).is_some()
        || inspection.panel_index(Step::Quit) != Some(1) { return data_contract_failure!(); }
    for ios_case in ios::Case::ALL {
        let case = Case::Ios(ios_case);
        if case.panel_index(Step::Quit) != Some(1) || case.quit_id() != if ios_case.inputs() { session::quit_original(ios_case) } else { 2 } { return data_contract_failure!(); }
        // One captured DATA roster, not a second native scan after refusal.
        let primary = if ios_case == ios::Case::AndroidInputs { ANDROID_INPUT_ROSTER }
            else if ios_case == ios::Case::RecoveryPending { PENDING_ACCOUNT_ROSTER } else { CURRENT_IOS_ROSTER };
        let mut current: Vec<String> = primary.iter().map(|v| (*v).to_owned()).collect(); current.sort();
        let mut unsigned: Vec<String> = UNSIGNED_IOS_ROSTER.iter().map(|v| (*v).to_owned()).collect(); unsigned.sort();
        let alternate = ios_alternate_roster(ios_case);
        if !directory_roster_matches(&current, primary, alternate)
            || directory_roster_matches(&unsigned, primary, alternate) != ios::Case::ALL[..5].contains(&ios_case) { return data_contract_failure!(); }
        for mut invalid in [current[..current.len()-1].to_vec(), unsigned[..unsigned.len()-1].to_vec(), current.clone()] {
            invalid.push("unrecognized".to_owned()); invalid.sort();
            if directory_roster_matches(&invalid, primary, alternate) { return data_contract_failure!(); }
        }
        for i in 0..session::count(ios_case) as u8 {
            let Some(id) = case.input_id(i) else { return data_contract_failure!(); };
            let step = Step::Session(session::Step::Native(i));
            if (case.open_id(step) == Some(id)) != case.input_accepted(i)
                || case.panel_index(step).is_some() || case.file_index(id) != Some(i)
                || open_step_entry(case, Some(Pending::Accessibility(id)), step, id) != case.input_accepted(i) { return data_contract_failure!(); }
        }
    }
    let p2 = Case::ProjectFields;
    if p2.quit_id() != 12 || p2.rounds() != 0 || p2.inputs() || p2.field_index(1).is_some() || p2.field_index(12).is_some() { return data_contract_failure!(); }
    for i in 0..project_fields::COUNT as u8 {
        let Some(id) = project_fields::id(i) else { return data_contract_failure!(); }; let step = Step::ProjectFields(project_fields::Step::Native(i));
        if p2.field_index(id) != Some(i) || p2.file_index(id).is_some() || p2.panel_index(step).is_some()
            || (p2.open_id(step) == Some(id)) != project_fields::accepts(i)
            || p2.accepted_id(id) != project_fields::accepts(i)
            || open_step_entry(p2, Some(Pending::Accessibility(id)), step, id) != project_fields::accepts(i)
            || open_step_entry(p2, Some(Pending::Accessibility(id + 1)), step, id + 1) { return data_contract_failure!(); }
    }
    let mut prepared = OpenInputSample::preparing(2, Step::OpenProject);
    prepared.prepared = true;
    if prepared.succeeded() || prepared.entered != Some(false) || prepared.attempted != Some(false) || prepared.returned { return data_contract_failure!(); }
    prepared.requested();
    if prepared.succeeded() || prepared.entered.is_some() || prepared.attempted.is_some() || prepared.press_returned.is_some()
        || prepared.returned || prepared.retired { return data_contract_failure!(); }
    for id in [1, 2] {
        let case = if id == 1 { Case::NoopStale } else { Case::FirstSave };
        let mut pending = Some(Pending::Accessibility(id));
        if !open_step_entry(case, pending, Step::OpenProject, id)
            || retire_returned_open(case, &mut pending, Step::ProjectSettled, id)
            || retire_returned_open(case, &mut pending, Step::OpenProject, 3 - id)
            || pending != Some(Pending::Accessibility(id))
            || !retire_returned_open(case, &mut pending, Step::OpenProject, id) || pending.is_some() { return data_contract_failure!(); }
    }
    for pending in [None, Some(Pending::Native(Step::OpenProject)), Some(Pending::Accessibility(0)),
        Some(Pending::Accessibility(3)), Some(Pending::Close(Step::OpenProject)), Some(Pending::FailureClose)] {
        let mut unchanged = pending;
        if open_step_entry(Case::FirstSave, unchanged, Step::OpenProject, 2) || retire_returned_open(Case::FirstSave, &mut unchanged, Step::OpenProject, 2)
            || unchanged != pending { return data_contract_failure!(); }
    }
    let fresh = || ObservedPanel { id: 1, action_allowed: true, native: PanelObservation {
        kind: PanelKind::Project, started: true, attached: false, directory_bound: false,
        parent_present: true, panel_present: true, parent_references_panel: Some(false),
        panel_references_parent: Some(false), panel_visible: Some(false),
        directory_returned: false, directory_ready: false, directory_readiness: "not-ready", version_source_parent_ready: None, version_source_selection_ready: None,
        action_attempted: false, action_returned: false,
        callback_returned: false, response: None, selected: None, close_attempted: false, dismissed: false, closed: false,
    }};
    for dismissed in [false, true] {
        let mut panel = fresh(); panel.native.dismissed = dismissed;
        if panel_readiness(&panel, 1, mrk_macos_installed_native::PanelKind::Project, false, false, false) != Ok(false) { return data_contract_failure!(); }
        if panel_readiness(&panel, 1, mrk_macos_installed_native::PanelKind::Project, true, false, false) != Err("native-attachment-lost") { return data_contract_failure!(); }
        if panel_readiness(&panel, 1, mrk_macos_installed_native::PanelKind::Project, false, true, false) != Err("native-preaction-history") { return data_contract_failure!(); }
        panel.native.attached = true;
        panel.native.parent_references_panel = Some(true); panel.native.panel_references_parent = Some(true);
        panel.native.panel_visible = Some(true);
        let expected = if dismissed { Err("native-dismissed") } else { Ok(true) };
        if panel_readiness(&panel, 1, mrk_macos_installed_native::PanelKind::Project, false, false, false) != expected { return data_contract_failure!(); }
    }
    let mut preconfigured = fresh();
    preconfigured.native.directory_bound = true; preconfigured.native.directory_returned = true;
    for ready in [false, true] {
        preconfigured.native.directory_ready = ready;
        if panel_readiness(&preconfigured, 1, mrk_macos_installed_native::PanelKind::Project, false, false, true) != Ok(false)
            || panel_readiness(&preconfigured, 1, mrk_macos_installed_native::PanelKind::Project, true, false, true) != Err("native-attachment-lost")
            || panel_readiness(&preconfigured, 1, mrk_macos_installed_native::PanelKind::Project, false, true, true) != Err("native-preaction-history")
            || panel_readiness(&preconfigured, 1, mrk_macos_installed_native::PanelKind::Project, false, false, false) != Err("native-preaction-history") { return data_contract_failure!(); }
    }
    let mutations: [fn(&mut ObservedPanel); 14] = [
        |p| p.id = 2, |p| p.native.kind = PanelKind::Quit, |p| p.native.started = false,
        |p| p.action_allowed = false, |p| p.native.action_attempted = true, |p| p.native.action_returned = true,
        |p| p.native.callback_returned = true, |p| p.native.response = Some(PanelResponse::Decline),
        |p| p.native.selected = Some(PathBuf::from("/synthetic")), |p| p.native.close_attempted = true,
        |p| p.native.closed = true, |p| p.native.directory_bound = true,
        |p| p.native.directory_returned = true, |p| p.native.directory_ready = true,
    ];
    for mutation in mutations {
        let mut panel = fresh(); mutation(&mut panel);
        if panel_readiness(&panel, 1, mrk_macos_installed_native::PanelKind::Project, false, false, false).is_ok() { return data_contract_failure!(); }
    }
    for (step, original) in [(Step::CancelProject, 0), (Step::OpenProject, 1),
        (Step::PickerPending, 1), (Step::QuitCancel, 2), (Step::Quit, 3)] {
        let mut prior = [true; 4]; prior[original] = false;
        if same_panel_action_returned(step, &prior) != Ok(false) { return data_contract_failure!(); }
        prior[original] = true;
        if same_panel_action_returned(step, &prior) != Ok(true) { return data_contract_failure!(); }
    }
    for pending in [None, Some(Pending::Native(Step::Quit)), Some(Pending::Accessibility(2)),
        Some(Pending::Dom(DomDispatch { step: Step::CancelProject, sequence: 1 })),
        Some(Pending::Close(Step::CancelProject)), Some(Pending::Reload), Some(Pending::FailureClose)] {
        let mut original = pending;
        if retire_returned_native(&mut original, Step::CancelProject, Step::CancelProject) || original != pending { return data_contract_failure!(); }
    }
    let mut original = Some(Pending::Native(Step::CancelProject));
    if retire_returned_native(&mut original, Step::Quit, Step::CancelProject)
        || original != Some(Pending::Native(Step::CancelProject)) { return data_contract_failure!(); }
    if !retire_returned_native(&mut original, Step::CancelProject, Step::CancelProject) || original.is_some() { return data_contract_failure!(); }
    for (on_main, timely, expected) in [(false, false, Err("native-wrong-thread")),
        (false, true, Err("native-wrong-thread")), (true, false, Ok(false)), (true, true, Ok(true))] {
        let result = native_step_entry(on_main, timely);
        if result != expected { return data_contract_failure!(); }
        let mut pending = Some(Pending::Native(Step::CancelProject));
        // The same entry result and refusal rule as native_step: late main
        // no-action may retire; either wrong-thread refusal must stay pending.
        if result == Ok(false) && !retire_returned_native(&mut pending, Step::CancelProject, Step::CancelProject) { return data_contract_failure!(); }
        if pending.is_none() != (on_main && !timely) { return data_contract_failure!(); }
    }
    let first_dom = DomDispatch { step: Step::ChooseCancel, sequence: 1 };
    let next_dom = DomDispatch { sequence: 2, ..first_dom };
    for pending in [None, Some(Pending::Native(first_dom.step)), Some(Pending::Close(first_dom.step)), Some(Pending::Accessibility(2)),
        Some(Pending::Reload), Some(Pending::FailureClose), Some(Pending::Dom(next_dom)),
        Some(Pending::Dom(DomDispatch { step: Step::ChooseProject, ..first_dom }))] {
        let mut unchanged = pending;
        if dom_step_entry(unchanged, first_dom.step, first_dom)
            || retire_returned_dom(&mut unchanged, first_dom) || unchanged != pending { return data_contract_failure!(); }
    }
    for sequence in [0, 161] {
        let invalid = DomDispatch { sequence, ..first_dom };
        let mut pending = Some(Pending::Dom(invalid));
        if dom_step_entry(pending, invalid.step, invalid) || retire_returned_dom(&mut pending, invalid)
            || pending != Some(Pending::Dom(invalid)) { return data_contract_failure!(); }
    }
    for returned in [first_dom, next_dom, DomDispatch { sequence: 160, ..first_dom }] {
        let mut pending = Some(Pending::Dom(returned));
        let mut current = returned.step;
        if !dom_step_entry(pending, current, returned) { return data_contract_failure!(); }
        current = Step::CancelProject; // A successful body may advance Step.
        if dom_step_entry(pending, current, returned) || pending != Some(Pending::Dom(returned))
            || !retire_returned_dom(&mut pending, returned) || pending.is_some() { return data_contract_failure!(); }
    }
    // Repeated polls at the same Step have distinct original custody. A stale
    // callback cannot enter or retire the next poll, even if its body had failed.
    let mut pending = Some(Pending::Dom(next_dom));
    if dom_step_entry(pending, next_dom.step, first_dom) || retire_returned_dom(&mut pending, first_dom)
        || pending != Some(Pending::Dom(next_dom)) || !dom_step_entry(pending, next_dom.step, next_dom)
        || !retire_returned_dom(&mut pending, next_dom) { return data_contract_failure!(); }

    use crate::asset_commands::{AssetError, Reason};
    let empty = Ok(None);
    let selected = Ok(Some(Project { id: "synthetic".into(), name: "synthetic".into(), path: "/synthetic".into() }));
    let error = Err(AssetError { code: "untrusted-supplied-code", message: "untrusted-supplied-message",
        retryable: true, ..AssetError::new(Reason::SourceRefused) });
    for step in [Step::ChooseCancel, Step::ChooseProject, Step::Snapshot] {
        if project_return_route(Case::FirstSave, step, false, false, false, &error) != Err("asset_source_refused") { return data_contract_failure!(); }
        for result in [&empty, &selected] {
            if project_return_route(Case::FirstSave, step, false, false, false, result) != Err("picker-unexpected-result") { return data_contract_failure!(); }
        }
    }
    for step in [Step::CancelProject, Step::CancelSettled] {
        if project_return_route(Case::FirstSave, step, false, false, false, &empty) != Ok(ProjectReturn::Cancelled)
            || project_return_route(Case::FirstSave, step, false, false, false, &selected) != Err("cancel-unexpected-project")
            || project_return_route(Case::FirstSave, step, false, false, false, &error) != Err("asset_source_refused") { return data_contract_failure!(); }
        for result in [&empty, &selected, &error] {
            if project_return_route(Case::FirstSave, step, false, true, false, result) != Err("cancel-duplicate-result") { return data_contract_failure!(); }
        }
    }
    for step in [Step::OpenProject, Step::ProjectSettled] {
        if project_return_route(Case::FirstSave, step, false, false, false, &selected) != Ok(ProjectReturn::Selected)
            || project_return_route(Case::FirstSave, step, false, false, false, &empty) != Err("picker-unexpected-result")
            || project_return_route(Case::FirstSave, step, false, false, false, &error) != Err("asset_source_refused") { return data_contract_failure!(); }
    }
    for result in [&empty, &error] {
        if project_return_route(Case::PickerLoss, Step::Lost, true, false, false, result) != Ok(ProjectReturn::Lost) { return data_contract_failure!(); }
    }
    for result in [&empty, &selected, &error] {
        if project_return_route(Case::PickerLoss, Step::Lost, true, false, true, result) != Err("observer-invariant") { return data_contract_failure!(); }
    }
    if project_return_route(Case::PickerLoss, Step::Lost, true, false, false, &selected) != Err("observer-invariant")
        || project_return_route(Case::PickerLoss, Step::PickerPending, false, false, false, &error) != Err("asset_source_refused")
        || project_return_route(Case::SaveLoss, Step::Lost, true, false, false, &error) != Err("asset_source_refused") { return data_contract_failure!(); }

    if !project_selection_data_checks() { return data_contract_failure!(); }
    if !project_snapshot_failure_data_checks() { return data_contract_failure!(); }
    if !bootstrap_diagnostic_data_checks() { return data_contract_failure!(); }
    // Every closed reason survives later generic cleanup/deadline failures.
    for reason in FAILURE_REASONS {
        if !reason.is_ascii() || reason.len() > 48 { return data_contract_failure!(); }
        let first = AtomicU8::new(0); let failed = AtomicBool::new(false);
        if first_failure_reason(&first).is_some() { return data_contract_failure!(); }
        latch_failure(&first, &failed, *reason);
        if !failed.load(Ordering::SeqCst) || first_failure_reason(&first) != Some(*reason) { return data_contract_failure!(); }
        latch_failure(&first, &failed, "observer-invariant");
        latch_failure(&first, &failed, "observer-deadline");
        latch_failure(&first, &failed, "native-wrong-thread");
        let mut pending = Some(Pending::Dom(first_dom));
        // DATA for a known returned body after failure/deadline; retirement
        // changes only this marker, never the first failure or success latch.
        if !retire_returned_dom(&mut pending, first_dom) || pending.is_some()
            || !failed.load(Ordering::SeqCst) || first_failure_reason(&first) != Some(*reason) { return data_contract_failure!(); }
    }
    true
}
fn observe(q: &Arc<Observation>) -> Option<Vec<u8>> {
    let trusted = mrk_macos_installed_native::installed_accessibility_trusted();
    if trusted != Ok(true) {
        q.fail_with(if trusted == Ok(false) { "native-ax-not-trusted" } else { "native-ax-trust" });
        return None;
    }
    if let Some(mut r) = q.record() { r.ax_trusted = true; } else { return None; }
    if !q.timely() { return None; }
    // All original success/fixture validation and serialization finish BEFORE
    // the idle diagnostic writer may be stopped at the common main exit.
    let returned = super::run_builder(super::builder().manage(q.clone()));
    let report = matches!(returned, Ok(0)).then(|| q.finish()).flatten()?;
    let report = edit::bounded(&report, 16 * 1024 - 1).ok()?;
    q.timely().then_some(report)
}
pub(crate) fn main() -> std::process::ExitCode {
    if !observer_data_checks() {
        super::diagnostic(b"MRK_MACOS_AQUA_FAILURE_REASON=observer-data-check\nMRK_MACOS_AQUA=failed\n");
        return std::process::ExitCode::FAILURE;
    }
    let mut args = std::env::args_os().skip(1);
    let case = match args.next().as_deref() {
        Some(v) if v == OsStr::new("data-contracts") && args.next().is_none() => {
            // This test-only main returns before fixture, native admission or UI entry.
            let mut out = std::io::stdout().lock();
            return if out.write_all(b"MRK_MACOS_DATA_CONTRACTS=passed\n").and_then(|_| out.flush()).is_ok() {
                std::process::ExitCode::SUCCESS
            } else { std::process::ExitCode::FAILURE };
        },
        Some(v) if v == OsStr::new("first-save") => Case::FirstSave, Some(v) if v == OsStr::new("noop-stale") => Case::NoopStale,
        Some(v) if v == OsStr::new("picker-loss") => Case::PickerLoss, Some(v) if v == OsStr::new("save-loss") => Case::SaveLoss,
        Some(v) if v == OsStr::new(cli::NAME) && cli::admitted() => Case::Cli,
        Some(v) if v == OsStr::new(project_fields::NAME) => Case::ProjectFields,
        Some(v) if v == OsStr::new(installation_check::NAME) => Case::Installation,
        Some(v) if v == OsStr::new(recovery::NAME) => Case::PendingRecovery,
        Some(v) if v.to_str().and_then(checks::Case::parse).is_some()=>Case::Checks(checks::Case::parse(v.to_str().expect("fixed checks selector")).expect("exact checks selector")),
        Some(v) if v.to_str().and_then(identity::Case::parse).is_some()=>Case::Identity(identity::Case::parse(v.to_str().expect("fixed ASCII identity selector")).expect("exact identity selector")),
        Some(v) if v.to_str().and_then(local_edits::Case::parse).is_some()=>Case::LocalEdits(local_edits::Case::parse(v.to_str().expect("fixed ASCII local selector")).expect("exact local selector")),
        Some(v) if v==git_upstream::NAME=>Case::GitUpstream,
        Some(v) if v.to_str().and_then(git_cli::Case::parse).is_some()=>Case::GitCli(git_cli::Case::parse(v.to_str().expect("fixed ASCII Git CLI case")).expect("fixed Git CLI case")),
        Some(v) if git_push::Case::parse(v).is_some()=>Case::GitPush(git_push::Case::parse(v).expect("exact Push case")),
        Some(v) if git_fetch::Case::parse(v).is_some()=>Case::GitFetch(git_fetch::Case::parse(v).expect("exact fetch case")),
        Some(v) if tool_setup::Case::parse(v).is_some()=>Case::ToolSetup(tool_setup::Case::parse(v).expect("exact tool case")),
        Some(v) if vault::Case::parse(v).is_some() => Case::Vault(vault::Case::parse(v).expect("exact vault selector")),
        Some(v) if ios::Case::parse(v).is_some() => Case::Ios(ios::Case::parse(v).expect("exact iOS selector")),
        _ => { super::diagnostic(b"MRK_MACOS_AQUA=route-refused\n"); return std::process::ExitCode::FAILURE; },
    };
    let input = route(case).filter(|_| args.next().is_none()).and_then(|(root,uid)| Fixture::capture(if case == Case::PendingRecovery { root.join(case.name()).join("project") } else { root.join(case.project_name()) },uid,case).ok())
        .and_then(|fixture| Observation::new(case,fixture).ok());
    let Some(q) = input.map(Arc::new) else { super::diagnostic(b"MRK_MACOS_AQUA=fixture-refused\n"); return std::process::ExitCode::FAILURE; };
    let report = observe(&q);
    if report.is_none() { q.fail_with("observer-report-unavailable"); q.report_failure(); }
    // One cleanup path for every post-construction return. Receipt submission
    // never counts as writer return/join, nor does process containment.
    let returned = q.diagnostic.finish(q.end);
    let input_clear = q.open_custody.try_lock().map(|custody| custody.is_none()).unwrap_or(false);
    if returned.is_none() || !input_clear {
        // Even a JOINED diagnostic writer does not dispose of an unresolved
        // input handle, queued-main receipt, native original or CF ledger.
        // Preserve their exact common owner through process lifetime.
        std::mem::forget(q);
        return std::process::ExitCode::FAILURE;
    }
    let returned = returned.expect("diagnostic join observed above");
    if returned != DiagnosticReturn::Stopped || !q.timely() { return std::process::ExitCode::FAILURE; }
    let Some(report) = report else { return std::process::ExitCode::FAILURE; };
    // A post-Stop deadline/output failure is truthfully unreported. No new
    // writer, stderr fallback, receipt retry or success allowance is created.
    let mut out = std::io::stdout().lock();
    if out.write_all(b"MRK_MACOS_AQUA_RESULT=").and_then(|_| out.write_all(&report)).and_then(|_| out.write_all(b"\n"))
        .and_then(|_| out.flush()).is_ok() && q.timely() { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE }
}
