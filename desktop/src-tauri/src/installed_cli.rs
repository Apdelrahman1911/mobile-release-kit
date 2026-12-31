//! Installed agent CLI frontend. No Python/Rust installation is needed by the
//! installed binary. Read and action grants remain separate. Ordinary actions
//! use the running Desktop; explicit foreground history uses the same Service
//! without fresh observations, documents or execution authority.
use crate::service_protocol as p;
use p::{Error, Id};
use std::{ffi::OsString, io::Write, path::PathBuf};
#[path = "installed_cli_identity.rs"]
mod identity;
#[path="installed_cli_configuration.rs"]
mod configuration;
#[path="installed_cli_initialization.rs"]
mod initialization;
#[path="installed_cli_workflow_edit.rs"]
mod workflow_edit;
#[path="installed_cli_metadata_images_prepare.rs"]
mod metadata_images_prepare;
#[path="installed_cli_metadata_images.rs"]
mod metadata_images;
#[path="installed_cli_local_history.rs"]
mod local_history;
#[path="installed_cli_metadata_text.rs"]
mod metadata_text;
#[path = "installed_cli_identity_actions.rs"]
mod identity_actions;
#[path = "installed_cli_local_checks.rs"]
mod local_checks;
#[path = "installed_cli_android_build.rs"]
mod android_build;
#[path="installed_cli_build_requests.rs"]
mod build_requests;
#[path="installed_cli_ios_archive.rs"]
mod ios_archive;
#[path="installed_cli_git_index.rs"]
mod git_index;
#[path="installed_cli_git_commit.rs"]
mod git_commit;
#[path="installed_cli_git_repository.rs"]
mod git_repository;
#[path="installed_cli_git_remote.rs"]
mod git_remote;
#[path="installed_cli_version_reserve.rs"]
mod version_reserve;
#[path="installed_cli_version_edit.rs"]
mod version_edit;
#[path="installed_cli_store.rs"]
mod store;
#[path="installed_cli_apple_provisioning.rs"]
mod apple_provisioning;
#[path="installed_cli_github_action.rs"]
mod github_action;
#[path="installed_cli_tool_setup.rs"]
mod tool_setup;
#[path="installed_cli_play_cleanup.rs"]
mod play_cleanup;

// Local static catalogue output, including its newline. This is not an IPC
// frame, operation/Document quota, or total allocator bound. Keep complete
// compiled capabilities instead of silently omitting newly supported families.
const CAPABILITIES_BYTES: usize = 32 * 1024;
#[path="installed_cli_upload_key.rs"]
mod upload_key;

const HELP: &str = "Mobile Release Kit agent CLI\n\n\
Usage:\n\
  mrk capabilities [--json]\n\
  mrk remove-data [--dry-run | --confirm DELETE-MY-MOBILE-RELEASE-KIT-DATA] [--json]\n\
  mrk version-tag-submit PROJECT_ID SERVICE_INSTANCE CONSENT_ID --reviewed [--json]\n\
  mrk version-tag-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk version-tag-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk github-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n\
  mrk github-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk github-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk play-cleanup-submit PROJECT_ID SERVICE_INSTANCE CONSENT_ID --reviewed [--json]\n\
  mrk play-cleanup-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk play-cleanup-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk upload-key-scope PROJECT_ID [--json]\n\
  mrk upload-key-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n\
  mrk upload-key-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk upload-key-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk credential-scope PROJECT_ID [--json]\n\
  mrk credential-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n\
  mrk credential-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk credential-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk metadata-images-read PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk metadata-images-prepare PROJECT_ID SERVICE_INSTANCE REQUEST_ID --stdin [--json]\n\
  mrk metadata-images-scope PROJECT_ID [--json]\n\
  mrk metadata-images-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n\
  mrk metadata-images-status|metadata-images-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk metadata-text-read PROJECT_ID OBSERVATION_REVISION android|ios LOCALE [--json]\n\
  mrk metadata-text-prepare PROJECT_ID SERVICE_INSTANCE REQUEST_ID --stdin [--json]\n\
  mrk metadata-text-apply PROJECT_ID SERVICE_INSTANCE REQUEST_ID SESSION_ID OWNER_GENERATION REVISION PLAN_TOKEN --reviewed [--json]\n\
  mrk metadata-text-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk metadata-text-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk initialization-prepare PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk workflow-edit-prepare PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk initialization-apply PROJECT_ID SERVICE_INSTANCE REQUEST_ID SESSION_ID OWNER_GENERATION REVISION PLAN_TOKEN --reviewed [--json]\n\
  mrk workflow-edit-apply PROJECT_ID SERVICE_INSTANCE REQUEST_ID SESSION_ID OWNER_GENERATION REVISION PLAN_TOKEN --reviewed [--json]\n\
  mrk initialization-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk workflow-edit-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk initialization-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk workflow-edit-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk configuration-read PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk configuration-prepare PROJECT_ID SERVICE_INSTANCE REQUEST_ID SESSION_ID OWNER_GENERATION REVISION --stdin [--json]\n\
  mrk configuration-apply PROJECT_ID SERVICE_INSTANCE REQUEST_ID SESSION_ID OWNER_GENERATION REVISION PLAN_TOKEN --reviewed [--json]\n\
  mrk configuration-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk configuration-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk apple-provisioning-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID SCOPE_ID --reviewed [--json]\n\
  mrk apple-provisioning-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk apple-provisioning-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk apple-provisioning-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk tool-setup-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk tool-setup-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk tool-setup-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk store-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk store-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk store-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk store-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk store-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk version-edit-prepare PROJECT_ID SERVICE_INSTANCE (--manual NAME BUILD | --reserved RESERVATION_ID) [--json]\n\
  mrk version-edit-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID SESSION_ID PLAN_TOKEN --reviewed [--json]\n\
  mrk version-edit-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk version-edit-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk version-reserve-review PROJECT_ID SERVICE_INSTANCE --stdin [--json]\n\
  mrk version-reserve-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk version-reserve-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk version-reserve-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk status [--json]\n\
  mrk projects [--json]\n\
  mrk observe PROJECT_ID [--json]\n\
  mrk android-tools PROJECT_ID [--json]\n\
  mrk requests PROJECT_ID [--json]\n\
  mrk repository PROJECT_ID [--json]\n\
  mrk git-index-scope PROJECT_ID [--json]\n\
  mrk git-index-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID [--json]\n\
  mrk git-index-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID PREPARE_OPERATION_ID REVIEW_ID [--json]\n\
  mrk git-index-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-index-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-commit-scope PROJECT_ID [--json]\n\
  mrk git-commit-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID [--json]\n\
  mrk git-commit-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID PREPARE_OPERATION_ID REVIEW_ID [--json]\n\
  mrk git-commit-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-commit-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-repository-scope PROJECT_ID [--json]\n\
  mrk git-repository-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID [--json]\n\
  mrk git-repository-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID PREPARE_OPERATION_ID REVIEW_ID [--json]\n\
  mrk git-repository-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-repository-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-remote-scope PROJECT_ID [--json]\n\
  mrk git-remote-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID [--json]\n\
  mrk git-remote-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID PREPARE_OPERATION_ID REVIEW_ID [--json]\n\
  mrk git-remote-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk git-remote-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk local-history-prepare PROJECT_ID SERVICE_INSTANCE KIND [UUID [--android|--ios]] [--json]\n\
  mrk local-history-scope PROJECT_ID [--json]\n\
  mrk local-history-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n\
  mrk local-history-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk local-history-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk operations PROJECT_ID [--json]\n\
  mrk operation PROJECT_ID OPERATION_ID [--json]\n\
  mrk identity-request PROJECT_ID OBSERVATION_REVISION --stdin [--json]\n\
  mrk identity-request-status PROJECT_ID SERVICE_INSTANCE INTENT_ID [--json]\n\
  mrk identity-prepare PROJECT_ID SERVICE_INSTANCE INTENT_ID [--json]\n\
  mrk identity-start PROJECT_ID SERVICE_INSTANCE INTENT_ID SESSION_ID OWNER_GENERATION REVISION PLAN_TOKEN --reviewed [--json]\n\
  mrk identity-status PROJECT_ID SERVICE_INSTANCE INTENT_ID [--json]\n\
  mrk identity-cancel PROJECT_ID SERVICE_INSTANCE INTENT_ID [--json]\n\
  mrk local-check PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk local-check-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk local-check-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk android-build-prepare PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk android-build-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID OPERATION_ID OWNER_GENERATION [--json]\n\
  mrk android-build-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk android-build-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk ios-archive-prepare PROJECT_ID OBSERVATION_REVISION [--json]\n\
  mrk ios-archive-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID OPERATION_ID OWNER_GENERATION [--json]\n\
  mrk ios-archive-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk ios-archive-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n\
  mrk serve-history --project ABSOLUTE_PATH --allow-history-read-seconds 1..3600\n\
  mrk --version\n\
  mrk --help\n\n\
Capabilities describe this CLI without opening Desktop or reading project data.\n\
Client commands normally need Desktop agent read access. On macOS, explicit foreground serve-history also serves status/projects/observe/operations/operation, always stale and read-only.\n\
Reads return observations; they do not rerun actions or validate a release.\n\
requests lists retained local-check/build, Git, identity and version request IDs in this Desktop instance, not complete history or replay permission.\n\
android-tools returns historical Desktop catalogue labels, not current tools or project compatibility.\n\
Tool setup starts one separately approved existing Desktop step; Desktop still prepares sources, grants, service registration and catalogue selection. No unattended chain.\n\
repository returns historical Desktop Git counts; local refs only, no inspection, fetch or current-checkout claim.\n\
observe --json may include optional setup state codes, not a passed check or release approval.\n\
Identity requests additionally need the separate 15-minute Desktop request permission.\n\
In Desktop, read the requested source, then either continue locally or allow only that exact change once.\n\
Stdin is one closed JSON object: selection {platform,target,project}, desiredIdentity, identityIntent.\n\
Local checks require a separate one-use 15-minute project permission in Desktop.\n\
Configured project checks may run programs, modify files or contact the network; this is not a sandbox.\n\
Keep the printed instance/request IDs: inspect or cancel the same original, never replay it.\n\
Android build preparation and Start are separate, one-use requests for the exact saved inputs approved in Desktop.\n\
The separately approved signed Android mode reuses the assigned upload key; no password, key generation, Store action or automatic recovery is accepted from CLI.\n\
iOS uses the same four archive commands for unsigned archive, signed export, or separately approved local recovery. Recovery needs no saved configuration; each restore requires the original Desktop inspection and new consent. No candidate or material arguments.\n\
The 15-minute grant authorizes START, not renewed run time. Project code can have file/network/signing effects.\n\
Delegated identity edits need the original Desktop source review and separate one-use exact-change permission.\n\
Closed configuration settings use the original Desktop editor; Apply needs exact one-use Desktop preview permission.\n\
Supported changes: source branches, enabled Android/iOS build selections, or metadata root/languages (32 total across both platforms; no asset creation/move/upload).\n\
configuration-read requires fresh format-valid saved settings. Use observe PROJECT_ID --json for existing saved state/setup guidance; fix missing/invalid settings or refresh stale/unavailable observations in Desktop. Omitted metadata is not a default.\n\
Release-project initialization uses the running Desktop's explicit valid draft and toolkit selection, not CLI paths/JSON or Git init. Full native preview and separate Apply consent are required; differing existing targets refuse, recovery stays in Desktop.\n\
Local workflow editing via CLI is macOS-only. READ prepares the original four canonical callers from Desktop draft/toolkit; separate exact native-preview consent permits Apply. No arbitrary YAML, Git push, provider or CI action; recovery stays in Desktop.\n\
No arbitrary edits, credential arguments or unrestricted signing/Store commands are supported.\n\
Delegated key and Store steps require exact one-use Desktop approval; Store steps can upload/promote/submit.\n\
Apple key-recover verifies only the selected original durably saved key and may record a local verification association; no replacement key, restored-new reference, provider request or automatic next step.\n\
There is no public-release command.\n";

struct Options { request: p::Request, json: bool }
enum Parsed { Help, Version, Capabilities { json: bool }, RemoveData { confirm: Option<String>, json: bool }, Request(Options) }
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed, Error> {
    let args: Vec<OsString> = args.into_iter().take(8).collect();
    if args.len() > 5 { return Err(Error::InvalidRequest); }
    let mut words: Vec<&str> = args.iter().map(|a| a.to_str().ok_or(Error::InvalidRequest)).collect::<Result<_, _>>()?;
    if words.is_empty() || words == ["--help"] || words == ["-h"] { return Ok(Parsed::Help); }
    if words == ["--version"] { return Ok(Parsed::Version); }
    let json = words.last() == Some(&"--json");
    if json { words.pop(); }
    // Capability inspection is local static DATA, not an authenticated service
    // request. In particular it needs no request ID, state path or runtime.
    if words == ["capabilities"] { return Ok(Parsed::Capabilities { json }); }
    if words == ["remove-data"] || words == ["remove-data", "--dry-run"] {
        return Ok(Parsed::RemoveData { confirm: None, json });
    }
    if words.len() == 3 && words[0] == "remove-data" && words[1] == "--confirm" {
        return Ok(Parsed::RemoveData { confirm: Some(words[2].to_owned()), json });
    }
    let request = match words.as_slice() {
        ["status"] => p::RequestBody::Info(p::Empty {}),
        ["projects"] => p::RequestBody::Projects(p::Empty {}),
        ["observe", project] => p::RequestBody::Observe(p::ProjectQuery { project_id: Id::parse(project)? }),
        ["android-tools", project] => p::RequestBody::AndroidTools(p::ProjectQuery { project_id: Id::parse(project)? }),
        ["requests", project] => p::RequestBody::Requests(p::ProjectQuery { project_id: Id::parse(project)? }),
        ["repository", project] => p::RequestBody::Repository(p::ProjectQuery { project_id: Id::parse(project)? }),
        ["operations", project] => p::RequestBody::Operations(p::ProjectQuery { project_id: Id::parse(project)? }),
        ["operation", project, operation] => p::RequestBody::Operation(p::OperationQuery { project_id: Id::parse(project)?, operation_id: Id::parse(operation)? }),
        _ => return Err(Error::InvalidRequest),
    };
    Ok(Parsed::Request(Options { request: p::Request { version: p::VERSION, request_id: Id::random()?, request }, json }))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CommandCapability {
    command: &'static str,
    arguments: &'static [&'static str],
    description: &'static str,
}
const READ_COMMANDS: [CommandCapability; 8] = [
    CommandCapability { command: "status", arguments: &[], description: "Read current service access." },
    CommandCapability { command: "projects", arguments: &[], description: "List READ-granted projects." },
    CommandCapability { command: "observe", arguments: &["PROJECT_ID"], description: "Read saved, possibly stale setup/observation DATA." },
    CommandCapability { command: "android-tools", arguments: &["PROJECT_ID"], description: "Read historical tool labels; no inspection." },
    CommandCapability { command: "requests", arguments: &["PROJECT_ID"], description: "Discover retained IDs; no history/replay." },
    CommandCapability { command: "repository", arguments: &["PROJECT_ID"], description: "Read saved local-Git counts." },
    CommandCapability { command: "operations", arguments: &["PROJECT_ID"], description: "List saved operation DATA." },
    CommandCapability { command: "operation", arguments: &["PROJECT_ID", "OPERATION_ID"], description: "Read saved DATA, not finality." },
];
const LOCAL_CHECK_COMMANDS: [CommandCapability; 3] = [
    CommandCapability { command: "local-check", arguments: &["PROJECT_ID", "OBSERVATION_REVISION"], description: "Run one approved saved check." },
    CommandCapability { command: "local-check-status", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "Observe original; no replay." },
    CommandCapability { command: "local-check-cancel", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "STOP is not settlement." },
];
const ANDROID_BUILD_COMMANDS: [CommandCapability; 4] = [
    CommandCapability { command: "android-build-prepare", arguments: &["PROJECT_ID", "OBSERVATION_REVISION"], description: "Preview saved inputs; no GO." },
    CommandCapability { command: "android-build-start", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID", "OPERATION_ID", "OWNER_GENERATION"], description: "Start original once." },
    CommandCapability { command: "android-build-status", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "Observe original; no replay." },
    CommandCapability { command: "android-build-cancel", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "STOP is not settlement." },
];
const GIT_INDEX_COMMANDS: [CommandCapability;5] = [
    CommandCapability {command:"git-index-scope",arguments:&["PROJECT_ID"],description:"Read selected grant; no Git IO."},
    CommandCapability {command:"git-index-prepare",arguments:&["PROJECT_ID","SERVICE_INSTANCE","GRANT_ID"],description:"Preview selected review; no Apply."},
    CommandCapability {command:"git-index-start",arguments:&["PROJECT_ID","SERVICE_INSTANCE","REQUEST_ID","PREPARE_OPERATION_ID","REVIEW_ID"],description:"Apply selected index once."},
    CommandCapability {command:"git-index-status",arguments:&["PROJECT_ID","SERVICE_INSTANCE","REQUEST_ID"],description:"Observe original; no replay."},
    CommandCapability {command:"git-index-cancel",arguments:&["PROJECT_ID","SERVICE_INSTANCE","REQUEST_ID"],description:"STOP is not cleanup."},
];
const IOS_ARCHIVE_COMMANDS: [CommandCapability; 4] = [
    CommandCapability { command: "ios-archive-prepare", arguments: &["PROJECT_ID", "OBSERVATION_REVISION"], description: "Preview Desktop-approved archive/export/recovery; no GO." },
    CommandCapability { command: "ios-archive-start", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID", "OPERATION_ID", "OWNER_GENERATION"], description: "Start original once." },
    CommandCapability { command: "ios-archive-status", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "Observe original; no replay." },
    CommandCapability { command: "ios-archive-cancel", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "REQUEST_ID"], description: "STOP is not settlement." },
];
const IDENTITY_REQUEST_COMMANDS: [CommandCapability; 2] = [
    CommandCapability { command: "identity-request", arguments: &["PROJECT_ID", "OBSERVATION_REVISION", "--stdin"], description: "Propose for Desktop review; no Apply." },
    CommandCapability { command: "identity-request-status", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID"], description: "Observe proposal, not its operation." },
];

const IDENTITY_ACTION_COMMANDS: [CommandCapability; 4] = [
    CommandCapability { command: "identity-prepare", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID"], description: "Preview delegated, source-read proposal." },
    CommandCapability { command: "identity-start", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID", "SESSION_ID", "OWNER_GENERATION", "REVISION", "PLAN_TOKEN", "--reviewed"], description: "Apply once; never replay lost ACK." },
    CommandCapability { command: "identity-status", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID"], description: "Observe edit, not saved history." },
    CommandCapability { command: "identity-cancel", arguments: &["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID"], description: "STOP ACK is not cleanup." },
];

/// A bounded description of this compiled interface, never a live ServiceInfo
/// response or a grant. Missing/unavailable Desktop is deliberately irrelevant.
fn capabilities(json: bool) -> Result<Vec<u8>, Error> {
    let local_builds = crate::capabilities::LocalBuildPlatforms::current();
    let xcode_setup = crate::capabilities::xcode_setup();
    let mut bytes = if json {
        serde_json::to_vec(&serde_json::json!({
            "protocolVersion": p::VERSION,
            "scope": "compiled-interface",
            "runtimeChecked": false,
            "localBuildPlatforms": local_builds,
            "xcodeSetup": xcode_setup,
            "serviceTransportImplemented": cfg!(any(target_os = "linux", target_os = "macos", target_os = "windows")),
            "supportsDirectMutationCommands": false,
            "supportsExactDelegatedIdentityEdits": true,
            "supportsNamedProjectExecution": true,
            "operationsRequire": {"runningDesktop": true, "projectReadGrant": true},
            "foregroundHistory": {"command":"serve-history", "platform":"macos", "autostart":false,
                "freshReads":false, "commands":["status","projects","observe","operations","operation"]},
            "observationScope": "saved-data-not-live-validation-or-native-authority",
            "idFormat": "32 lowercase hexadecimal characters; all-zero IDs are invalid",
            "jsonOption": "--json (last argument)",
            "commands": READ_COMMANDS,
            "androidTools": {"scope":"desktop-catalogue-observation", "freshness":"historical-not-revalidated",
                "projectCompatibility":"not-checked", "startsInspection":false, "persistsObservation":false},
            "localChecks": {
                "scope": "saved-local-android-project-checks", "defaultEnabled": false, "oneUse": true,
                "maxLeaseSeconds": crate::agent_local_checks::LIFETIME.as_secs(), "maxRetainedRequests": crate::agent_local_checks::LIMIT,
                "projectCodeEffectsPossible": true, "readGrantAuthorizesExecution": false,
                "requires": {"runningDesktop": true, "projectReadGrant": true, "separateProjectExecutionPermission": true},
                "commands": LOCAL_CHECK_COMMANDS,
            },
            "androidBuilds": {
                "scope": "saved-android-build-structure-and-version", "scopes": ["saved-android-build-structure-and-version", "saved-android-local-upload-key-sign", "saved-android-candidate-inputs"], "defaultEnabled": false, "oneUse": true,
                "candidateScope":{"scope":"saved-android-candidate-inputs","createOnly":true,"requiresSeparateCandidateConsent":true,"requiresOriginalReadThroughCompletion":true,"requiresEnrolledLocalHistory":true,"summaryBytes":crate::agent_candidate_build::BYTES,"storePublishing":false,"nativeAvailabilityChecked":false},
                "signedScope":{"scope":"saved-android-local-upload-key-sign","toolkitSigning":true,"separateConsent":true,"existingAssignedKeyOnly":true,"originalReadStopsWork":true,"cliSecrets":false,"keyGeneration":false,"nativeAvailabilityChecked":false},
                "maxStartWindowSeconds": crate::agent_android_build::START_WINDOW.as_secs(), "maxRetainedRequests": crate::agent_android_build::LIMIT,
                "prepareStartsBuild": false, "projectCodeEffectsPossible": true, "toolkitSigning": false, "storePublishing": false,
                "readGrantAuthorizesExecution": false, "nativeAvailabilityChecked": false,
                "requires": {"runningDesktop": true, "projectReadGrant": true, "separateSavedInputBuildPermission": true, "qualifiedSelectedTools": true},
                "commands": ANDROID_BUILD_COMMANDS,
            },
            "iosArchives": {
                "scope": "saved-ios-archive", "defaultEnabled": false, "oneUse": true,
                "modes": {"saved-ios-unsigned-archive":{"toolkitSigning":false},
                    "saved-ios-signed-export":{"toolkitSigning":true,"requiresSeparateSigningConsent":true,"requiresOriginalReadThroughCompletion":true},
                    "saved-ios-candidate-inputs":{"toolkitSigning":true,"createOnly":true,"requiresSeparateCandidateConsent":true,"requiresOriginalReadThroughCompletion":true,"requiresEnrolledLocalHistory":true,"summaryBytes":crate::agent_candidate_build::BYTES},
                    "local-ios-recovery":{"toolkitSigning":false,"requiresSeparateRecoveryConsent":true,"requiresOriginalReadThroughCompletion":true,
                        "requiresSavedConfiguration":false,"restoreRequiresOriginalInspection":true,"automaticFollowOn":false,"manualRecovery":false}},
                "maxStartWindowSeconds": crate::agent_build_requests::START_WINDOW.as_secs(), "maxRetainedRequests": crate::agent_build_requests::LIMIT,
                "prepareStartsBuild": false, "projectCodeEffectsPossible": true, "storePublishing": false,
                "readGrantAuthorizesExecution": false, "nativeAvailabilityChecked": false,
                "requires": {"runningDesktop": true, "projectReadGrant": true, "separateSavedInputBuildPermission": true, "qualifiedMacXcodeRuntime": true},
                "commands": IOS_ARCHIVE_COMMANDS, "archiveDigestAvailable": false,
                "sharesBuildGrantAndRequestLimitWithAndroid": true,
            },
            "identityActions": {
                "scope": "already-read-exact-identity-proposal", "defaultEnabled": false, "oneUse": true,
                "nativeAvailabilityChecked": false, "readGrantAuthorizesEdits": false, "proposalGrantAuthorizesEdits": false,
                "maxStartWindowSeconds": crate::agent_identity_requests::LIFETIME.as_secs(),
                "sharesProposalTombstones": true, "maxRetainedRequests": crate::agent_identity_requests::LIMIT,
                "requires": {"runningDesktop":true,"projectReadGrant":true,"originalNativeSourceRead":true,"separateExactChangeConsent":true},
                "commands": IDENTITY_ACTION_COMMANDS,
            },
            "metadataImages":{"commands":["metadata-images-read","metadata-images-prepare","metadata-images-scope","metadata-images-submit","metadata-images-status","metadata-images-cancel"],"desktopPreparedImportOnly":false,"nativeOpenedCliProfileOnly":true,"read":true,"scalarIdsOnly":true,"oneUseSeparateApproval":true,"nativeAvailabilityChecked":false,"chooseFiles":false,"prepare":true,"recovery":false,"storeUpload":false,"headless":false},
            "metadataText":{"commands":["metadata-text-read","metadata-text-prepare","metadata-text-apply","metadata-text-status","metadata-text-cancel"],"alreadyConfiguredLocaleOnly":true,"stdinBytes":crate::service_metadata_text_protocol::STDIN_BYTES,"prepareRequestBytes":crate::service_metadata_text_protocol::REQUEST_BYTES,"nativeAvailabilityChecked":false,"completeOrderedFields":true,"desktopNativePreviewRequired":true,"applyRequiresSeparateConsent":true,"noAutomaticReloadOrRecovery":true,"images":false,"localeCreation":false,"storePublication":false,"headless":false},
            "initialization":{"commands":["initialization-prepare","initialization-apply","initialization-status","initialization-cancel"],"arguments":"see --help","requiresSelectedDesktopDraftAndToolkit":true,"readAuthorizesPrepareOnly":true,"applyRequiresSeparateNativePreviewConsent":true,"existingTargetOverwrite":false,"recovery":false,"headless":false,"nativeAvailabilityChecked":false},
            "workflowEdit":{"commands":["workflow-edit-prepare","workflow-edit-apply","workflow-edit-status","workflow-edit-cancel"],"arguments":"see --help","platform":"macos","fixedCanonicalCallers":4,"requiresSelectedDesktopDraftAndToolkit":true,"readAuthorizesPrepareOnly":true,"applyRequiresSeparateNativePreviewConsent":true,"customizedYamlConflict":true,"arbitraryFiles":false,"gitPush":false,"providerOrCiActions":false,"recovery":false,"headless":false,"nativeAvailabilityChecked":false},
            "configuration":{"groups":["source-branches","enabled-android-build-selection","enabled-ios-build-selection","metadata-root-locales"],
                "commands":["configuration-read","configuration-prepare","configuration-apply","configuration-status","configuration-cancel"],"arguments":"see --help","readAuthorizesPrepareOnly":true,"applyRequiresDesktopPreview":true,
                "requiresFreshFormatValidSavedConfiguration":true,"metadataLocalesTotal":32,"metadataAssetsChanged":false,"configurationRepair":false,
                "excludes":["identity","version","enabled-platforms","commands","credentials","signing","recovery"],"nativeAvailabilityChecked":false},
            "gitIndex": {"scope":"desktop-selected-stage-or-unstage", "defaultEnabled":false,"oneUse":true,
                "maxStartWindowSeconds":crate::service_git_protocol::START_WINDOW.as_secs(),"maxRetainedRequests":crate::service_git_protocol::REQUEST_LIMIT,
                "readGrantAuthorizesWrites":false,"prepareApplies":false,"nativeAvailabilityChecked":false,
                "commit":false,"branchChanges":false,"push":false,"credentials":false,"requiresRunningDesktop":true,"commands":GIT_INDEX_COMMANDS},
            "versionEdit": {"scope":"existing-source-version-prepare-and-separately-approved-save","commands":version_edit::COMMANDS,"defaultEnabled":false,"oneUse":true,
                "requiresRunningDesktop":true,"requiresProjectReadGrant":true,"requiresSeparateExactDesktopConsent":true,
                "cliOpenPrepare":true,"readGrantAuthorizesEdits":false,"reservedHandoffReconstructed":false,"automaticRetry":false,"nativeAvailabilityChecked":false},
            "versionTag": {"scope":"desktop-reviewed-future-tag-binding","commands":play_cleanup::TAG_COMMANDS,
                "defaultEnabled":false,"oneUse":true,"requiresRunningDesktop":true,"requiresProjectReadGrant":true,
                "oldCleanupGrantAuthorizes":false,"tagTriggeredBuilds":false,"force":false,"automaticRetry":false,
                "dispatchAcknowledgementIsTagReceipt":false,"nativeAvailabilityChecked":false},
            "githubActions":{"scope":"one-desktop-approved-github-action-or-activity-read","commands":github_action::COMMANDS,
                "kinds":["repository-create","draft-pr-create","pr-create","failed-jobs-retry","setup-publish","setup-reconcile","activity-overview","preflight-prepare","preflight-dispatch","preflight-pending","preflight-observe","release-prepare","release-dispatch","release-pending","release-observe","setup-prepare","counter-prepare","counter-create","publication-pending","counter-reconcile","counter-enrollment-review","counter-enrollment-connect","remote-setup-prepare","remote-setup-apply","repository-prepare","repository-pending","repository-reconcile","pr-prepare","pr-pending","pr-reconcile","failed-jobs-prepare","failed-jobs-pending","failed-jobs-reconcile"],"defaultEnabled":false,"oneUse":true,
                "requiresRunningDesktop":true,"requiresProjectReadGrant":true,"requiresExactDesktopConsent":true,
                "mutating":true,"readOnlyKinds":["setup-reconcile","activity-overview","preflight-pending","preflight-observe","release-pending","release-observe","publication-pending","counter-reconcile","counter-enrollment-review","repository-prepare","repository-pending","repository-reconcile","pr-prepare","pr-pending","pr-reconcile","failed-jobs-prepare","failed-jobs-pending","failed-jobs-reconcile","remote-setup-prepare"],"counterEnrollment":{"reviewRequiresSeparateConsent":true,"connectRequiresNewConsent":true,"explicitCheckAfterSubmit":true,"reviewGrantWithdrawalBeforeConnect":true,"localMappingOnly":true,"counterCreation":false,"reservation":false,"automaticConnect":false},"remoteSettings":{"separatePrepareAndApply":true,"secrets":false,"arbitraryVariables":false,"automaticApply":false},"counterSetup":true,"firstCounterOnly":true,"counterPrepareMayCreateLocalState":true,"cliPendingLoad":true,
                "cliPrepare":true,"prepareKinds":["preflight-prepare","release-prepare","counter-prepare","setup-prepare","repository-prepare","pr-prepare","failed-jobs-prepare","remote-setup-prepare"],"operationPendingRows":32,"operationReconcileRequiresOriginalRow":true,"prepareAuthorizesDispatch":false,"privateArguments":false,"readGrantAuthorizesWrites":false,
                "normalPrCreation":true,"merge":false,"workflowDispatch":true,"dispatchMayRunProjectCode":true,"automaticRetry":false,"nativeAvailabilityChecked":false,"freshActivityOverview":true,"activityReadRequiresSeparateConsent":true,"activityRowsPerSection":30,"activityIncludesHeadsJobsLogsArtifacts":false},
            "playCleanup": {"scope":"desktop-reviewed-known-id-hosted-cleanup","commands":play_cleanup::COMMANDS,
                "defaultEnabled":false,"oneUse":true,"requiresRunningDesktop":true,"requiresProjectReadGrant":true,
                "readGrantAuthorizesDispatch":false,"publishing":false,"mutating":true,"dispatchAcknowledgementIsCleanup":false,
                "privateEditIdInput":false,"automaticRetry":false,"nativeAvailabilityChecked":false},
            "androidUploadKey": {"actions":["prepare-existing","generate-new","bind-reviewed","backup-encrypted","restore-encrypted"],"defaultEnabled":false,"oneUse":true,
                "maxAllowSeconds":crate::service_upload_key_protocol::ALLOW_SECONDS,"maxRetainedRequests":crate::service_upload_key_protocol::REQUEST_LIMIT,
                "requiresRunningDesktop":true,"requiresProjectReadGrant":true,"requiresSeparateExactDesktopConsent":true,
                "privateArguments":false,"backup":true,"restore":true,"backupRequiresNativePickers":true,
                "backupRestoreScope":"android-keystore-only","restoreNewUnassigned":true,"implicitAssignment":false,
                "rememberAssignment":false,"recoveryAcknowledgment":false,
                "automaticRetry":false,"nativeAvailabilityChecked":false,"commands":upload_key::COMMANDS},
            "credentials":{"actions":["credential-import-prepared","credential-assess-existing","credential-assign-reviewed"],
                "commands":upload_key::CREDENTIAL_COMMANDS,"namespace":"android-upload-key","sharedInbox":"androidUploadKey","maxRetainedRequestsShared":crate::service_upload_key_protocol::REQUEST_LIMIT,
                "defaultEnabled":false,"oneUse":true,"requiresRunningDesktop":true,"requiresProjectReadGrant":true,"requiresSeparateExactDesktopConsent":true,
                "desktopChooseAndPrivateFieldsRequired":true,"cliChoose":false,"headless":false,"preparedImportNewOnly":true,"freshAssessmentBeforeAssignment":true,
                "privateArguments":false,"automaticFollowOn":false,"replace":false,"rememberAssignment":false,"accountVerification":false,"nativeAvailabilityChecked":false},
            "appleProvisioning":{"scope":"one-desktop-selected-preparation-or-prepared-apple-step","commands":apple_provisioning::COMMANDS,
                "modeCount":16,"requiresDesktop":true,"requiresProjectReadGrant":true,"cliPrepare":true,"prepareRequiresDesktopSelection":true,"prepareIsStart":false,"headless":false,
                "privateArguments":false,"requiresExactOneUseDesktopConsent":true,"maxRetainedRequests":32,
                "maxPreparedMs":300000,"nativeWorkMs":1200000,"nativeHardMs":1210000,"providerEffectsPossible":true,
                "savedIsAssigned":false,"statusGrantsNextStep":false,"keyRecover":true,"keyRecoverScope":"known-durable-original-reference","p12Reconcile":false},
            "toolSetup": {"scope":"one-desktop-approved-tool-step","commands":tool_setup::COMMANDS,
                "kinds":["doctor","inspect-requirements","acquire-missing","inspect-picked-sources","register-reviewed-sources","inspect-saved-requirements","acquire-reviewed-missing"],
                "readGrantRequired":true,"oneUseApprovalRequired":true,"requiresRunningDesktop":true,
                "cliPrepare":false,"prepareSavedInspectOnSubmit":true,"prepareReviewedAcquireOnSubmit":true,"privateArguments":false,"automaticNextStep":false,"publicationIsSelection":false},
            "localHistory":{"scope":"local-history-prepare-and-separately-approved-start","commands":local_history::COMMANDS,"actions":["enroll","verify","review-inputs","review-prepared","review-execution","review-reconcile","review-recovery","review-stage-prepared","review-stage-execution","review-external-readiness"],"oneUse":true,"requiresRunningDesktop":true,"requiresProjectReadGrant":true,"cliPrepare":true,"prepareIsStart":false,"abandonInputs":false,"contextCount":16,"storeAuthority":false,"savedConfigRequired":false,"maxRetainedRequestsSharedWithStore":32,"nativeAvailabilityChecked":false},
            "store": {"scope":"one-existing-desktop-prepared-exact-store-step","commands":store::COMMANDS,
                "kinds":["access-check","candidate-prepare","execute","reconcile"],"defaultEnabled":false,"oneUse":true,"requiresRunningDesktop":true,
                "requiresProjectReadGrant":true,"readGrantAuthorizesExecution":false,"maxIntentMs":crate::service_store_protocol::INTENT_MS,
                "maxRetainedRequests":crate::service_store_protocol::REQUEST_LIMIT,"androidAccessUsesTemporaryEdit":true,"localJournalWrites":true,
                "nativePrepareCommand":"store-prepare","separateStartCommand":"store-start","prepareAuthorizesStart":false,
                "nativePrepareKinds":["android-access","ios-access","android-candidate","ios-candidate","android-versions","ios-versions","paired-versions","android-external-testing","ios-external-testing","android-production-submit","ios-production-submit","android-candidate-upload","ios-candidate-upload","android-external-testing-execute","ios-external-testing-execute","android-production-submit-execute","ios-production-submit-execute","android-current-internal","ios-current-internal","android-recovery-settlement","ios-external-readiness"],"stagePreparationIsExecution":false,
                "currentInventory":["android","ios","paired"],"inventoryIsAllocationAuthority":false,"pairedInventoryRequiresTwoCurrentLoans":true,
                "execute":true,"reconcile":true,"upload":true,"promotion":true,"requiresSeparateExactModeConsent":true,
                "oldAccessPrepareGrantsAuthorizeRelease":false,"automaticRetry":false,"publicRelease":false,"queryVariants":true,"oldSubmitQueryVariants":false,"nativeAvailabilityChecked":false},
            "versionReservation": {"scope":"one-desktop-native-review", "defaultEnabled":false,"oneUse":true,
                "maxReviewMs":crate::service_version_reserve_protocol::REVIEW_MS,"maxRetainedRequests":crate::service_version_reserve_protocol::REQUEST_LIMIT,
                "requiresProjectReadGrant":true,"requiresRunningDesktop":true,"readGrantAuthorizesReserve":false,
                "appliesSourceEdits":false,"sourceReviewUnderRead":true,"reviewQueriesStore":false,"reserveNeedsSeparateDesktopAllow":true,"nativeAvailabilityChecked":false,"commands":version_reserve::COMMANDS},
            "gitCommits": {"scope":"desktop-approved-whole-staged-index", "defaultEnabled":false,"oneUse":true,
                "maxStartWindowSeconds":crate::service_git_protocol::START_WINDOW.as_secs(),"maxRetainedRequests":crate::service_git_protocol::REQUEST_LIMIT,
                "sharesGrantAndRequestLimitWithGitIndex":true,"readOrIndexGrantAuthorizesCommit":false,"prepareApplies":false,"nativeAvailabilityChecked":false,
                "includesPrivateDraft":false,"hooks":false,"signing":false,"branchChanges":false,"push":false,"credentials":false,"requiresRunningDesktop":true,"commands":git_commit::COMMANDS},
            "gitRepository": {"actions":["initialize","branch-create","branch-switch","branch-rename","fast-forward","set-upstream"],
                "defaultEnabled":false,"oneUse":true,"sharesGitGrantAnd32Requests":true,"requiresRunningDesktop":true,
                "readGrantAuthorizesWrites":false,"prepareApplies":false,"fetch":false,"push":false,"nativeAvailabilityChecked":false,
                "commands":git_repository::COMMANDS},
            "gitRemote": {"actions":["fetch","push","push-new-branch"],"commands":git_remote::NAMES,
                "argumentPattern":"gitRepository.commands by position","defaultEnabled":false,"oneUse":true,
                "sharesGitGrantAnd32Requests":true,"requiresDesktopConnection":true,"force":false,"automaticRetry":false,
                "nativeAvailabilityChecked":false,"credentialExport":false,"activityRecovery":"separate-explicit-desktop-read"},
            "repository": {"scope":"captured-desktop-git-observation", "freshness":"historical-not-revalidated", "basis":"local-refs-no-fetch", "startsInspection":false, "includesPaths":false},
            "requestDiscovery": {"schemaVersion":2, "scope":"current-host-retained-requests", "maxRequests":crate::service_request_catalogue::LIMIT, "families":["local-check","android-build","ios-archive","git-index","git-commit","git-repository","git-remote","identity","version-reservation","android-upload-key","configuration","initialization","workflow-edit","metadata-text","metadata-images","store","local-history","play-cleanup","apple-provisioning","version-edit","version-tag",crate::service_request_catalogue::AdditionalFamily::GitHubAction,"tool-setup"], "savedHistory":false, "includesReports":false, "grantsExecution":false},
            "identityRequests": {
                "scope": "desktop-reviewed-proposal",
                "defaultEnabled": false,
                "cliApply": false,
                "maxLeaseSeconds": crate::agent_identity_requests::LIFETIME.as_secs(),
                "maxRetainedRequests": crate::agent_identity_requests::LIMIT,
                "requires": {"runningDesktop": true, "projectReadGrant": true, "separateProjectRequestPermission": true},
                "commands": IDENTITY_REQUEST_COMMANDS,
            },
        })).map_err(|_| Error::StateUnknown)?
    } else {
        let mut text = String::from("Compiled CLI capabilities (Desktop availability not checked).\n\
            Reads require explicit consent: Desktop, or foreground mrk serve-history on macOS for the five cached-history commands only.\n\
            Saved observations are not live validation or native operation authority.\n\
            Android tool-catalogue labels are historical; this query does not inspect tools or check project compatibility.\n\
            No arbitrary edits, credential arguments or unrestricted signing/Store commands are supported.\n\
            Delegated key and Store steps require exact one-use Desktop approval; Store steps can upload/promote/submit.\n\
            There is no public-release command.\n\
            iOS archive/export and local recovery share the one-use build grant. Configless recovery requires separate Desktop consent; every restore matches the original inspected session, never report-only authority.\n\
            A saved Android build needs a separate one-use exact-input Desktop START grant and selected qualified tools.\n\
            Prepare never starts a build; project code may have file/network/signing effects.\n\
            A named local check needs a separate one-use Desktop grant. Configured project code may have effects.\n\
            Identity proposals require a separate Desktop permission and explicit Desktop review/apply or exact one-use delegation.\n\
            Delegated edits reuse the same native source read and original session, never a headless writer.\n\n");
        if !cfg!(any(target_os = "linux", target_os = "macos", target_os = "windows")) {
            text.push_str("The local Desktop service transport is not implemented on this platform.\n\n");
        }
        text.push_str(&format!("Local build platform support: Android {}, iOS {}. Tool and project checks run in Desktop.\n",
            if local_builds.android { "supported" } else { "unsupported" },
            if local_builds.ios { "supported" } else { "unsupported" }));
        if let Some(setup) = xcode_setup {
            text.push_str(setup.guidance);
            text.push('\n');
        }
        for command in READ_COMMANDS.iter().chain(IDENTITY_REQUEST_COMMANDS.iter()).chain(IDENTITY_ACTION_COMMANDS.iter()).chain(LOCAL_CHECK_COMMANDS.iter()).chain(ANDROID_BUILD_COMMANDS.iter()).chain(IOS_ARCHIVE_COMMANDS.iter()).chain(GIT_INDEX_COMMANDS.iter()).chain(git_commit::COMMANDS.iter()).chain(git_repository::COMMANDS.iter()).chain(git_remote::COMMANDS.iter()).chain(configuration::COMMANDS.iter()).chain(initialization::COMMANDS.iter()).chain(workflow_edit::COMMANDS.iter()).chain(metadata_text::COMMANDS.iter()).chain(metadata_images::COMMANDS.iter()).chain(metadata_images_prepare::COMMANDS.iter()).chain(local_history::COMMANDS.iter()) {
            text.push_str("  mrk "); text.push_str(command.command);
            for argument in command.arguments { text.push(' '); text.push_str(argument); }
            text.push_str(" [--json]\n    "); text.push_str(command.description); text.push('\n');
        }
        text.push_str("\nStore steps: store-prepare installs a real native Prepared but cannot Start. Candidate-upload preparation requires the original reviewed intent, current credential and native tools; a fresh separate Store Start permission authorizes the internal upload. Later Execute and current/recovery/readiness Reconcile preparation also retain the exact original intent and credentials, without HTTP; a fresh separate Start approves only the reviewed promotion/draft/submission or readback/checkpoint. Checkpoints do not prove earlier finality or permit retry. Current inventory requires separate Start consent (Android/paired may create and delete a temporary Play edit); it is not historical uniqueness or version-allocation authority. Existing store-submit uses separate Desktop one-use approval of one exact returned native review: access, candidate preparation, Execute or Reconcile. Execute can upload/promote/submit the reviewed mode; old access/prepare grants never authorize it. Reconcile can use a temporary Play edit or an explicitly reviewed local recovery/readiness checkpoint. No automatic retry or public release; keep Desktop open.\n  mrk store-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n  mrk store-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID GRANT_ID REVIEW_ID --reviewed [--json]\n  mrk store-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n  mrk store-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk store-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("\nVersion preparation opens the existing saved source in the current Desktop. Review and allow its exact Save separately; no automatic allocation.\n  mrk version-edit-prepare PROJECT_ID SERVICE_INSTANCE (--manual NAME BUILD | --reserved RESERVATION_ID) [--json]\n  mrk version-edit-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID SESSION_ID PLAN_TOKEN --reviewed [--json]\n  mrk version-edit-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk version-edit-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("\nVersion reservation uses one already-reviewed native Desktop request; no source Apply or upload authority.\n");
        text.push_str("GitHub actions: github-submit/status/cancel use one exact Desktop permission and IDs only. Prepare the selected empty repository, Draft/Ready PR, actual Activity failed-job retry, ordinary five-file setup, preflight/release or FIRST Counter through the original owner; separately approve Publish, Dispatch or Create. Pending returns the full original bounded roster. Select its actual returned row in Desktop for Reconcile; public IDs alone are not authority. Pending/Observe/Reconcile never resend. Completed preparation permission must be explicitly revoked/checked before a new Create/Retry grant; PR text and run credentials remain private. Counter enrollment uses separate Review and Connect permissions. For counter enrollment, after github-submit, Check its retained Desktop permission to run it once. After the original Review/caller/history return, Revoke and Check that old permission before approving a fresh Connect. Connect saves only this computer’s mapping to that exact reviewed counter/account; it neither creates a counter nor reserves a version. No token/URL/file payloads; nonsecret remote settings use separate Prepare and Apply permissions; macOS local workflow editing uses the separate workflow-edit commands and exact Desktop preview. Uncertain requests must not be replayed.\n");
        text.push_str("Hosted Play cleanup: explicit Desktop review/one-use permission; mutating, not publishing. A dispatch ACK never confirms cleanup.\n  mrk play-cleanup-submit PROJECT_ID SERVICE_INSTANCE CONSENT_ID --reviewed [--json]\n  mrk play-cleanup-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk play-cleanup-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("Future version tag: separate Desktop review/one-use permission; create-only hosted tag at the exact version commit, branch-triggered build unchanged. ACK is not tag confirmation.\n  mrk version-tag-submit PROJECT_ID SERVICE_INSTANCE CONSENT_ID --reviewed [--json]\n  mrk version-tag-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk version-tag-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("  mrk upload-key-scope PROJECT_ID [--json]\n  mrk upload-key-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n  mrk upload-key-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk upload-key-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("  mrk credential-scope PROJECT_ID [--json]\n  mrk credential-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID --reviewed [--json]\n  mrk credential-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk credential-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("  mrk version-reserve-review PROJECT_ID SERVICE_INSTANCE --stdin [--json]\n  mrk version-reserve-submit PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]\n  mrk version-reserve-status PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n  mrk version-reserve-cancel PROJECT_ID SERVICE_INSTANCE REQUEST_ID [--json]\n");
        text.push_str("\nLocal Git index changes need a separate one-use native Desktop selection. No commit, branch or push grant.\nUse service/project/request IDs returned by Desktop; native Git operation/review IDs are opaque strings.\n");
        text.into_bytes()
    };
    if json { bytes.push(b'\n'); }
    if bytes.len() > CAPABILITIES_BYTES { return Err(Error::StateUnknown); }
    Ok(bytes)
}

/// Fixed platform app-data convention, matching Tauri app_local_data_dir().
/// These environment paths are ordinary native user context, never credentials
/// or request-controlled endpoint flags. The IPC reader checks full no-follow
/// ancestry, owner, reservation and exact private endpoint identity afterwards.
fn application_data() -> Result<PathBuf, Error> {
    #[cfg(target_os = "linux")]
    {
        let base = match std::env::var_os("XDG_DATA_HOME") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => PathBuf::from(std::env::var_os("HOME").ok_or(Error::Unavailable)?).join(".local/share"),
        };
        if !base.is_absolute() { return Err(Error::Unavailable); }
        Ok(base.join("dev.mobile-release-kit.desktop"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or(Error::Unavailable)?);
        if !home.is_absolute() { return Err(Error::Unavailable); }
        Ok(home.join("Library/Application Support/dev.mobile-release-kit.desktop"))
    }
    #[cfg(target_os = "windows")]
    {
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(Error::Unavailable)?);
        let text = base.to_str().ok_or(Error::Unavailable)?;
        let bytes = text.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\'
            || text.contains('/') || text.contains("\\\\") || text[2..].contains(':') {
            return Err(Error::Unavailable);
        }
        Ok(base.join("dev.mobile-release-kit.desktop"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { Err(Error::UnsupportedPlatform) }
}

fn exit_code(error: Error) -> u8 {
    match error {
        Error::InvalidRequest => 2,
        Error::Unavailable | Error::UnsupportedPlatform => 3,
        Error::AccessDenied | Error::Expired => 4,
        Error::Busy | Error::Conflict | Error::RecoveryRequired => 5,
        Error::StateUnknown => 6,
    }
}
fn error_bytes(error: Error, json: bool) -> Vec<u8> {
    if json {
        // Only fixed literals and enum values, never exception/path/arguments.
        let value = serde_json::json!({"version":p::VERSION,"ok":false,"error":error,"message":error.message()});
        let mut bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"state_unknown\"}".to_vec());
        bytes.push(b'\n'); bytes
    } else { format!("{}\n", error.message()).into_bytes() }
}
fn human(response: &p::ResponseBody) -> String {
    fn project(project: &p::ProjectObservation) -> String {
        let state = match &project.observation {
            None => "no saved observation; open this project in Desktop",
            Some(observation) if observation.stale => "saved observation is stale; refresh in Desktop",
            Some(observation) => match observation.configuration.state {
                p::ConfigurationState::Missing => "saved release configuration is missing",
                p::ConfigurationState::Invalid => "saved release configuration has errors",
                p::ConfigurationState::FormatValid => "saved release configuration is format-valid (not release validation)",
                p::ConfigurationState::Unavailable => "saved release configuration could not be observed",
            },
        };
        format!("{}  {state}\n", project.project_id.as_str())
    }
    fn operation(operation: &p::OperationObservation) -> String {
        let state = match operation.state {
            p::OperationState::Prepared => "prepared", p::OperationState::Running => "running",
            p::OperationState::Succeeded => "succeeded", p::OperationState::Failed => "failed",
            p::OperationState::CancellationRequested => "cancellation requested", p::OperationState::Cancelled => "cancelled after settlement",
            p::OperationState::RecoveryRequired => "recovery required", p::OperationState::Unknown => "unknown",
        };
        format!("{}  {state}{} (reported observation, not authority)\n", operation.operation_id.as_str(), if operation.stale { "; stale" } else { "" })
    }
    match response {
        p::ResponseBody::Info(info) => p::cli_status_text(info.read_only, info.requires_running_desktop).to_owned(),
        p::ResponseBody::Projects(projects) => if projects.is_empty() { "No projects are allowed for this read session.\n".to_owned() } else { projects.iter().map(project).collect() },
        p::ResponseBody::Observation(value) => {
            let mut text = project(value);
            match value.observation.as_ref().filter(|saved| !saved.stale).and_then(|saved|
                saved.setup_analysis.as_ref().filter(|analysis| analysis.matches(saved.configuration.state, saved.discovery_partial))) {
                Some(analysis) => text.push_str(&format!("  Setup guidance: {} saved requirement states; not checks or release approval. Use --json for codes.\n", analysis.requirements.len())),
                None => text.push_str("  Setup guidance unavailable for a current saved observation.\n"),
            }
            text
        },
        p::ResponseBody::Operations(operations) => if operations.is_empty() { "No operation observations have been published for this project.\n".to_owned() } else { operations.iter().map(operation).collect() },
        p::ResponseBody::Operation(value) => operation(value),
        p::ResponseBody::AndroidTools(value) => crate::service_android_tools::human(value),
        p::ResponseBody::Requests(value) => crate::service_request_catalogue::human(value),
        p::ResponseBody::Repository(value) => crate::service_repository_summary::human(value),
        p::ResponseBody::UploadKeyAccess(_) | p::ResponseBody::UploadKeyRequest(_) => "Use upload-key-status with the same original request IDs; no automatic retry.\n".into(),
        p::ResponseBody::ConfigurationRequest(s)=>configuration::human(s),
        p::ResponseBody::InitializationRequest(s)=>initialization::human(s),
        p::ResponseBody::WorkflowEditRequest(s)=>workflow_edit::human(s),
        p::ResponseBody::AppleProvisioningRequest(_)|p::ResponseBody::AppleProvisioningPreparation(_)=>"Use apple-provisioning-status with the same original request IDs.\n".into(),
        p::ResponseBody::MetadataImagesPreparation(s)=>metadata_images_prepare::human(s),
        p::ResponseBody::MetadataImagesRequest(s)=>metadata_images::human(s),
        p::ResponseBody::MetadataImagesAccess(_)=>"Prepared image-copy permission DATA; review the full preview in Desktop. No Store upload.\n".into(),
        p::ResponseBody::MetadataTextRequest(s)=>metadata_text::human(s),
        p::ResponseBody::ToolSetupRequest(_)=>"Use tool-setup-status with the same original request IDs; never replay.\n".into(),
        p::ResponseBody::LocalHistoryPreparation(_)=>"Use local-history-status; Prepare is comparison only. Review and separately approve Start in Desktop.\n".into(),
        p::ResponseBody::LocalHistoryAccess(_)=>"Use local-history-scope; Desktop must prepare and allow the exact action.\n".into(),
        p::ResponseBody::LocalHistoryRequest(_)=>"Use local-history-status with the original IDs; never replay an uncertain request.\n".into(),
        p::ResponseBody::StorePreparation(_)=>"Use store-status with the original request; Prepare never authorizes Start.\n".into(),
        p::ResponseBody::StoreRequest(_)=>"Use store-status with the same original request IDs.\n".into(),
        p::ResponseBody::VersionReserveReview(_) | p::ResponseBody::VersionReserveRequest(_) => "Use version-reserve-status with the same original request IDs.\n".into(),
        p::ResponseBody::VersionEditRequest(_) => "Use version-edit-status with the same original request IDs; never resend Apply.\n".into(),
        p::ResponseBody::VersionEditPreparation(_) => "Use version-edit-status with the same original request ID. Review and allow Save separately in Desktop.\n".into(),
        p::ResponseBody::GitHubActionRequest(_) => "Use github-status with the retained original IDs; never replay an unconfirmed GitHub action.\n".into(),
        p::ResponseBody::PlayCleanupRequest(value) => match value.origin.purpose {
            crate::service_play_cleanup_protocol::Purpose::PlayCleanup => "Use play-cleanup-status with the same original request IDs; dispatch is not cleanup confirmation.\n".into(),
            crate::service_play_cleanup_protocol::Purpose::VersionTag => "Use version-tag-status with the same original request IDs; dispatch is not tag-creation confirmation.\n".into(),
        },
        p::ResponseBody::GitRemoteScope(_) | p::ResponseBody::GitRemoteRequest(_) =>
            "Use git-remote-status with the same original request IDs; do not repeat a send.\n".into(),
        p::ResponseBody::GitRepositoryScope(_) | p::ResponseBody::GitRepositoryRequest(_) =>
            "Use git-repository-status with the same original request IDs.\n".into(),
        p::ResponseBody::GitCommitScope(_) | p::ResponseBody::GitCommitRequest(_) =>
            "Use the named git-commit command and its exact original request IDs to inspect this response.\n".into(),
        p::ResponseBody::GitIndexScope(_) | p::ResponseBody::GitIndexRequest(_) =>
            "Use the named git-index command and its exact original request IDs to inspect this response.\n".into(),
        p::ResponseBody::Error(error) => format!("{}\n", error.message()),
        p::ResponseBody::IdentityIntent(value) => identity::human(value),
        p::ResponseBody::IdentityAction(value) => identity_actions::human(value),
        p::ResponseBody::LocalCheck(value) => local_checks::human(value),
        p::ResponseBody::AndroidBuildRequest(value) => android_build::human(value),
        p::ResponseBody::IosArchiveRequest(value) => ios_archive::human(value),
    }
}

// Preserve the longest closed command (Start plus --json is ten words), and
// one rejection sentinel. No child may silently accept a truncated prefix.
fn collect_arguments(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    args.into_iter().take(11).collect()
}

/// Root wires the separate installed `mrk` executable to this single entry.
/// stdout has one bounded JSON document in --json mode; diagnostics are fixed.
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    // Remember only the presence of the non-secret output switch. Rejected
    // argument contents are neither echoed nor included in a public response.
    let args = collect_arguments(args);
    let json = args.iter().any(|a| a == "--json");
    if configuration::recognizes(&args){return configuration::run(args);}
    if initialization::recognizes(&args){return initialization::run(args);}
    if workflow_edit::recognizes(&args){return workflow_edit::run(args);}
    if metadata_images_prepare::recognizes(&args){return metadata_images_prepare::run(args);}
    if metadata_images::recognizes(&args){return metadata_images::run(args);}
    if metadata_text::recognizes(&args){return metadata_text::run(args);}
    if identity::recognizes(&args) { return identity::run(args); }
    if upload_key::recognizes(&args) { return upload_key::run(args); }
    if version_edit::recognizes(&args) { return version_edit::run(args); }
    if version_reserve::recognizes(&args) { return version_reserve::run(args); }
    if local_history::recognizes(&args){return local_history::run(args);}
    if store::recognizes(&args){return store::run(args);}
    if apple_provisioning::recognizes(&args){return apple_provisioning::run(args);}
    if github_action::recognizes(&args){return github_action::run(args);}
    if tool_setup::recognizes(&args){return tool_setup::run(args);}
    if play_cleanup::recognizes(&args) {return play_cleanup::run(args);}
    if git_index::recognizes(&args) { return git_index::run(args); }
    if git_commit::recognizes(&args) { return git_commit::run(args); }
    if git_repository::recognizes(&args) { return git_repository::run(args); }
    if git_remote::recognizes(&args) { return git_remote::run(args); }
    if identity_actions::recognizes(&args) { return identity_actions::run(args); }
    if local_checks::recognizes(&args) { return local_checks::run(args); }
    if android_build::recognizes(&args) { return android_build::run(args); }
    if ios_archive::recognizes(&args) { return ios_archive::run(args); }
    let output = match parse(args) {
        Ok(Parsed::Help) => { let _ = std::io::stdout().write_all(HELP.as_bytes()); return 0; }
        Ok(Parsed::Version) => { let _ = std::io::stdout().write_all(b"mrk application-observation protocol 1\n"); return 0; }
        Ok(Parsed::Capabilities { json }) => capabilities(json).map(|bytes| (0, bytes)),
        Ok(Parsed::RemoveData { confirm, json }) => {
            let report = match confirm {
                Some(token) => crate::retained_data::remove(&token),
                None => crate::retained_data::preview(),
            };
            let code = if report.status == "complete" { 0 } else if report.status == "refused" { 2 } else { 1 };
            let bytes = if json {
                let mut v = serde_json::to_vec(&report).unwrap_or_else(|_| b"{\"status\":\"incomplete\"}".to_vec());
                v.push(b'\n');
                v
            } else {
                format!(
                    "mode: {}\nstatus: {}\ncredential_store: {}\npresent: {}\nremoved: {}\n{}",
                    report.mode,
                    report.status,
                    report.credential_store,
                    report.present.join(", "),
                    report.removed.join(", "),
                    report.error.as_deref().map(|e| format!("error: {e}\n")).unwrap_or_default(),
                ).into_bytes()
            };
            Ok((code, bytes))
        }
        Ok(Parsed::Request(options)) => execute(options),
        Err(error) => Err(error),
    };
    let (code, bytes) = match output {
        Ok((code, bytes)) => (code, bytes), Err(error) => (exit_code(error), error_bytes(error, json)),
    };
    if std::io::stdout().write_all(&bytes).is_err() { return 6; }
    code
}
fn execute(options: Options) -> Result<(u8, Vec<u8>), Error> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let path = application_data()?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| Error::Unavailable)?;
        let response = runtime.block_on(crate::installed_cli_ipc::request(&path, &options.request))?;
        let code = match response.response { p::ResponseBody::Error(error) => exit_code(error), _ => 0 };
        let mut bytes = if options.json { p::encode_response(&response)? } else { human(&response.response).into_bytes() };
        if options.json { bytes.push(b'\n'); }
        Ok((code, bytes))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = options; Err(Error::UnsupportedPlatform) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<OsString> { values.iter().map(OsString::from).collect() }
    #[test]
    fn repository_is_a_closed_historical_query_without_git_action_parameters() {
        let id = "11111111111111111111111111111111";
        let Parsed::Request(options) = parse(args(&["repository", id, "--json"])).unwrap() else { panic!("wrong command") };
        let wire = p::encode_request(&options.request).unwrap();
        assert!(matches!(p::decode_request(&wire).unwrap().request, p::RequestBody::Repository(_)));
        for extra in ["--fetch", "--diff", "--root", "--run", "--remote"] {
            assert!(parse(args(&["repository", id, extra])).is_err());
        }
        let mut input: serde_json::Value = serde_json::from_slice(&wire).unwrap(); input["request"]["params"]["fetch"] = serde_json::json!(true);
        assert!(p::decode_request(&serde_json::to_vec(&input).unwrap()).is_err());
        let data = crate::service_repository_summary::ObservationSlot::default();
        let source = crate::service_repository_summary::tests::source(); data.publish(source.clone(), crate::service_repository_summary::tests::captured(1));
        let mut response = p::Response { version: p::VERSION, request_id: options.request.request_id,
            service_instance: Id::parse(id).unwrap(), client_id: Id::parse(id).unwrap(), session_id: Id::parse(id).unwrap(),
            response: p::ResponseBody::Repository(data.view(Id::parse(id).unwrap(), &source.runtime_id, &source.canonical_root, source.device, source.inode)) };
        let bytes = p::encode_response(&response).unwrap(); assert!(bytes.len() < crate::service_repository_summary::VIEW_BYTES);
        assert!(human(&response.response).contains("historical") && human(&response.response).contains("no fetch"));
        if let p::ResponseBody::Repository(view) = &mut response.response { view.capture = crate::service_repository_summary::Capture::Unavailable; }
        assert!(p::encode_response(&response).is_err());
        let caps: serde_json::Value = serde_json::from_slice(&capabilities(true).unwrap()).unwrap();
        assert_eq!(caps["repository"]["startsInspection"], false); assert_eq!(caps["repository"]["includesPaths"], false);
    }
    #[test]
    fn requests_is_discovery_only_and_rejects_action_parameters_and_foreign_instance() {
        let id = "11111111111111111111111111111111";
        let Parsed::Request(options) = parse(args(&["requests", id, "--json"])).unwrap() else { panic!("wrong command") };
        let wire = p::encode_request(&options.request).unwrap();
        assert!(matches!(p::decode_request(&wire).unwrap().request, p::RequestBody::Requests(_)));
        for extra in ["start", "cancel", "--report", "--root", "--all-projects"] {
            assert!(parse(args(&["requests", id, extra])).is_err());
        }
        let view = crate::service_request_catalogue::Catalogue {
            schema_version: 1, scope: crate::service_request_catalogue::Scope::CurrentHostRetainedRequests,
            sampling: crate::service_request_catalogue::Sampling::PerRequestNotAtomic,
            service_instance: Id::parse(id).unwrap(), project_id: Id::parse(id).unwrap(),
            do_not_replay: true, requests: vec![], additional_requests: None,
        };
        let mut response = p::Response { version: p::VERSION, request_id: options.request.request_id,
            service_instance: Id::parse(id).unwrap(), client_id: Id::parse(id).unwrap(), session_id: Id::parse(id).unwrap(),
            response: p::ResponseBody::Requests(view) };
        assert!(p::encode_response(&response).is_ok());
        assert!(human(&response.response).contains("restart does not prove earlier work settled"));
        response.service_instance = Id::parse("22222222222222222222222222222222").unwrap();
        assert!(p::encode_response(&response).is_err());
        let caps: serde_json::Value = serde_json::from_slice(&capabilities(true).unwrap()).unwrap();
        assert_eq!(caps["requestDiscovery"]["grantsExecution"], false);
        assert_eq!(caps["requestDiscovery"]["includesReports"], false);
        assert_eq!(caps["requestDiscovery"]["maxRequests"], crate::service_request_catalogue::LIMIT);
        assert!(caps["requestDiscovery"]["families"].as_array().unwrap().iter().any(|family| family == "play-cleanup"));
        for family in [crate::service_request_catalogue::AdditionalFamily::MetadataText,
            crate::service_request_catalogue::AdditionalFamily::VersionEdit,
            crate::service_request_catalogue::AdditionalFamily::VersionTag,
            crate::service_request_catalogue::AdditionalFamily::GitHubAction,
            crate::service_request_catalogue::AdditionalFamily::ToolSetup] {
            assert!(caps["requestDiscovery"]["families"].as_array().unwrap()
                .contains(&serde_json::to_value(family).unwrap()));
        }
    }
    #[test]
    fn android_tools_is_a_closed_historical_read_with_no_action_parameters() {
        let id = "11111111111111111111111111111111";
        let Parsed::Request(options) = parse(args(&["android-tools", id, "--json"])).unwrap() else { panic!("wrong command") };
        assert!(matches!(&options.request.request, p::RequestBody::AndroidTools(_)));
        let wire = p::encode_request(&options.request).unwrap();
        assert!(matches!(p::decode_request(&wire).unwrap().request, p::RequestBody::AndroidTools(_)));
        let mut action: serde_json::Value = serde_json::from_slice(&wire).unwrap();
        action["request"]["params"]["inspect"] = serde_json::json!(true);
        assert!(p::decode_request(&serde_json::to_vec(&action).unwrap()).is_err());
        for words in [vec!["android-tools", id, "--inspect"], vec!["android-tools", id, "--select", id],
            vec!["android-tools", "project-1"], vec!["android-tools", id, "--root", "/private/sentinel"]] {
            assert!(parse(args(&words)).is_err());
        }
        let slot = crate::service_android_tools::ObservationSlot::default();
        slot.publish(crate::service_android_tools::tests::catalogue());
        let response = p::ResponseBody::AndroidTools(slot.view(Id::parse(id).unwrap()));
        let text = human(&response);
        assert!(text.contains("historical") && text.contains("not checked") && text.contains("not current-tool"));
        let mut framed = p::Response { version: p::VERSION, request_id: Id::parse(id).unwrap(),
            service_instance: Id::parse(id).unwrap(), client_id: Id::parse(id).unwrap(), session_id: Id::parse(id).unwrap(), response };
        assert!(p::encode_response(&framed).is_ok());
        if let p::ResponseBody::AndroidTools(view) = &mut framed.response { view.capture = crate::service_android_tools::Capture::Unavailable; }
        assert!(p::encode_response(&framed).is_err());
        let caps: serde_json::Value = serde_json::from_slice(&capabilities(true).unwrap()).unwrap();
        assert_eq!(caps["androidTools"]["startsInspection"], false);
        assert_eq!(caps["androidTools"]["projectCompatibility"], "not-checked");
    }
    #[test]
    fn installed_cli_has_only_closed_read_verbs_and_stable_json_errors() {
        assert!(matches!(parse(args(&["--help"])).unwrap(), Parsed::Help));
        assert!(matches!(parse(args(&["--version"])).unwrap(), Parsed::Version));
        for expected in [
            "mrk --version",
            "mrk capabilities [--json]",
            "mrk remove-data",
            "mrk store-prepare PROJECT_ID SERVICE_INSTANCE GRANT_ID REVIEW_ID --reviewed [--json]",
            "mrk store-start PROJECT_ID SERVICE_INSTANCE REQUEST_ID GRANT_ID REVIEW_ID --reviewed [--json]",
        ] {
            assert!(HELP.contains(expected), "HELP missing {expected}");
        }
        assert!(matches!(parse(args(&["projects", "--json"])).unwrap(), Parsed::Request(_)));
        assert!(matches!(parse(args(&["capabilities"])).unwrap(), Parsed::Capabilities { json: false }));
        assert!(matches!(parse(args(&["capabilities", "--json"])).unwrap(), Parsed::Capabilities { json: true }));
        for input in [args(&["shell", "private sentinel"]), args(&["status", "--endpoint", "private sentinel"]),
            args(&["credentials", "--password", "private sentinel"]), args(&["observe", "project-1"]),
            args(&["capabilities", "private sentinel", "--json"]), args(&["--json", "capabilities"]),
            args(&["capabilities", "--json", "--json"]), args(&["build"]), args(&["release"])] {
            assert!(parse(input).is_err());
        }
        assert!(!String::from_utf8(error_bytes(Error::InvalidRequest, true)).unwrap().contains("sentinel"));
        assert_eq!(exit_code(Error::StateUnknown), 6);
    }

    #[test]
    fn capabilities_keep_read_grants_separate_from_desktop_reviewed_proposals() {
        let bytes = capabilities(true).unwrap();
        assert!(bytes.len() <= CAPABILITIES_BYTES && bytes.ends_with(b"\n"));
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["protocolVersion"], p::VERSION);
        assert_eq!(value["scope"], "compiled-interface");
        assert_eq!(value["runtimeChecked"], false);
        assert_eq!(value["localBuildPlatforms"],
                   serde_json::json!(crate::capabilities::LocalBuildPlatforms::current()));
        let credentials = &value["credentials"];
        assert_eq!(credentials["actions"], serde_json::json!(["credential-import-prepared", "credential-assess-existing", "credential-assign-reviewed"]));
        assert_eq!(credentials["commands"], serde_json::json!(upload_key::CREDENTIAL_COMMANDS));
        assert_eq!(credentials["maxRetainedRequestsShared"], value["androidUploadKey"]["maxRetainedRequests"]);
        for field in ["defaultEnabled", "cliChoose", "headless", "privateArguments", "automaticFollowOn", "replace", "rememberAssignment", "accountVerification", "nativeAvailabilityChecked"] {
            assert_eq!(credentials[field], false);
        }
        for field in ["desktopChooseAndPrivateFieldsRequired", "preparedImportNewOnly", "freshAssessmentBeforeAssignment", "requiresSeparateExactDesktopConsent"] {
            assert_eq!(credentials[field], true);
        }
        assert_eq!(value["supportsDirectMutationCommands"], false);
        assert_eq!(value["supportsNamedProjectExecution"], true);
        assert_eq!(value["localChecks"]["oneUse"], true);
        assert_eq!(value["localChecks"]["defaultEnabled"], false);
        assert_eq!(value["localChecks"]["readGrantAuthorizesExecution"], false);
        assert_eq!(value["localChecks"]["projectCodeEffectsPossible"], true);
        assert_eq!(value["localChecks"]["maxLeaseSeconds"], crate::agent_local_checks::LIFETIME.as_secs());
        assert_eq!(value["localChecks"]["maxRetainedRequests"], crate::agent_local_checks::LIMIT);
        assert_eq!(value["localChecks"]["commands"].as_array().unwrap().len(), 3);
        assert_eq!(value["androidBuilds"]["commands"].as_array().unwrap().len(), 4);
        assert_eq!(value["androidBuilds"]["prepareStartsBuild"], false);
        assert_eq!(value["androidBuilds"]["toolkitSigning"], false); // Original default scope is unchanged.
        let signing=&value["androidBuilds"]["signedScope"];
        assert_eq!(signing["scope"],"saved-android-local-upload-key-sign");assert_eq!(signing["existingAssignedKeyOnly"],true);
        assert_eq!(signing["separateConsent"],true);assert_eq!(signing["originalReadStopsWork"],true);
        assert_eq!(signing["cliSecrets"],false);assert_eq!(signing["keyGeneration"],false);
        assert_eq!(value["androidBuilds"]["maxStartWindowSeconds"], crate::agent_android_build::START_WINDOW.as_secs());
        assert_eq!(value["operationsRequire"], serde_json::json!({"runningDesktop":true,"projectReadGrant":true}));
        assert_eq!(value["foregroundHistory"]["commands"], serde_json::json!(["status","projects","observe","operations","operation"]));
        assert_eq!(value["foregroundHistory"]["autostart"], false);
        assert_eq!(value["foregroundHistory"]["freshReads"], false);
        assert!(value.get("serviceInstance").is_none() && value.get("requestId").is_none());
        let commands = value["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 8);
        // Each advertised command/argument order is accepted by the actual
        // parser, not a separate documentation-only command implementation.
        for command in commands {
            let mut words = vec![command["command"].as_str().unwrap()];
            for argument in command["arguments"].as_array().unwrap() {
                assert!(matches!(argument.as_str(), Some("PROJECT_ID" | "OPERATION_ID")));
                words.push("11111111111111111111111111111111");
            }
            words.push("--json");
            assert!(matches!(parse(args(&words)).unwrap(), Parsed::Request(_)));
        }
        let human = String::from_utf8(capabilities(false).unwrap()).unwrap();
        let actions = &value["identityActions"];
        assert_eq!(actions["defaultEnabled"], false); assert_eq!(actions["oneUse"], true);
        assert_eq!(actions["readGrantAuthorizesEdits"], false); assert_eq!(actions["proposalGrantAuthorizesEdits"], false);
        assert_eq!(actions["nativeAvailabilityChecked"], false); assert_eq!(actions["commands"].as_array().unwrap().len(), 4);
        assert_eq!(actions["requires"]["originalNativeSourceRead"], true);
        let identity = &value["identityRequests"];
        assert_eq!(identity["scope"], "desktop-reviewed-proposal");
        assert_eq!(identity["defaultEnabled"], false);
        assert_eq!(identity["cliApply"], false);
        assert_eq!(identity["maxLeaseSeconds"], crate::agent_identity_requests::LIFETIME.as_secs());
        assert_eq!(identity["maxRetainedRequests"], crate::agent_identity_requests::LIMIT);
        assert_eq!(identity["requires"]["separateProjectRequestPermission"], true);
        assert_eq!(identity["commands"].as_array().unwrap().len(), 2);
        assert_eq!(identity["commands"][0]["command"], "identity-request");
        assert_eq!(identity["commands"][0]["arguments"], serde_json::json!(["PROJECT_ID", "OBSERVATION_REVISION", "--stdin"]));
        assert_eq!(identity["commands"][1]["command"], "identity-request-status");
        assert_eq!(identity["commands"][1]["arguments"], serde_json::json!(["PROJECT_ID", "SERVICE_INSTANCE", "INTENT_ID"]));
        assert!(human.contains("mrk ios-archive-prepare") && human.contains("mrk android-build-prepare"));
        let ios=&value["iosArchives"];
        assert_eq!(ios["defaultEnabled"],false);assert_eq!(ios["oneUse"],true);
        assert_eq!(ios["nativeAvailabilityChecked"],false);
        assert_eq!(ios["modes"]["saved-ios-unsigned-archive"]["toolkitSigning"],false);
        assert_eq!(ios["modes"]["saved-ios-signed-export"]["toolkitSigning"],true);
        assert_eq!(ios["modes"]["saved-ios-signed-export"]["requiresSeparateSigningConsent"],true);
        assert_eq!(ios["modes"]["saved-ios-signed-export"]["requiresOriginalReadThroughCompletion"],true);
        let recovery=&ios["modes"]["local-ios-recovery"];
        assert_eq!(recovery["requiresSeparateRecoveryConsent"],true);
        assert_eq!(recovery["requiresOriginalReadThroughCompletion"],true);
        assert_eq!(recovery["requiresSavedConfiguration"],false);
        assert_eq!(recovery["restoreRequiresOriginalInspection"],true);
        assert_eq!(recovery["automaticFollowOn"],false);assert_eq!(recovery["manualRecovery"],false);
        assert!(HELP.contains("separately approved local recovery")&&human.contains("Configless recovery"));
        assert_eq!(ios["commands"].as_array().unwrap().len(),4);
        assert_eq!(ios["storePublishing"],false);assert_eq!(ios["archiveDigestAvailable"],false);
        for candidate in [&value["androidBuilds"]["candidateScope"], &ios["modes"]["saved-ios-candidate-inputs"]] {
            assert_eq!(candidate["createOnly"],true);assert_eq!(candidate["requiresSeparateCandidateConsent"],true);
            assert_eq!(candidate["requiresOriginalReadThroughCompletion"],true);assert_eq!(candidate["requiresEnrolledLocalHistory"],true);
            assert_eq!(candidate["summaryBytes"],crate::agent_candidate_build::BYTES);
        }

        assert_eq!(ios["maxRetainedRequests"],value["androidBuilds"]["maxRetainedRequests"]);
        assert_eq!(ios["sharesBuildGrantAndRequestLimitWithAndroid"],true);
        for command in ios["commands"].as_array().unwrap() {
            let mut words=vec![command["command"].as_str().unwrap()];
            for argument in command["arguments"].as_array().unwrap() {
                words.push(if argument=="OBSERVATION_REVISION" {"1"} else {"11111111111111111111111111111111"});
            }
            words.push("--json");assert!(build_requests::parse(crate::agent_ios_archive::FAMILY,&args(&words)).is_ok());
        }
        assert!(human.contains("mrk identity-request PROJECT_ID OBSERVATION_REVISION --stdin") && human.contains("explicit Desktop review/apply"));
    }

    #[test]
    fn setup_guidance_cli_is_optional_saved_data_and_stale_is_unavailable() {
        use crate::service_setup_guidance as guidance;
        let source = guidance::fixture(&[guidance::Platform::Android], p::ConfigurationState::FormatValid, false);
        let mut project = p::ProjectObservation {
            project_id: Id::parse(&"1".repeat(32)).unwrap(), registered_in_current_host: true,
            observation: Some(p::SavedObservation { revision: 1, stale: false,
                configuration: p::SavedConfiguration { state: p::ConfigurationState::FormatValid, bytes: None, sha256: None },
                discovery_partial: false, issue_count: 0,
                setup_analysis: guidance::project(Some(&source), p::ConfigurationState::FormatValid, false) }),
        };
        assert!(human(&p::ResponseBody::Observation(project.clone())).contains("not checks or release approval"));
        project.observation.as_mut().unwrap().stale = true;
        assert!(human(&p::ResponseBody::Observation(project.clone())).contains("Setup guidance unavailable"));
        project.observation.as_mut().unwrap().stale = false;
        project.observation.as_mut().unwrap().setup_analysis = None;
        assert!(human(&p::ResponseBody::Observation(project.clone())).contains("Setup guidance unavailable"));
        let old = serde_json::to_value(project).unwrap();
        assert!(old["observation"].get("setupAnalysis").is_none());
        let decoded: p::ProjectObservation = serde_json::from_value(old).unwrap();
        assert!(decoded.observation.unwrap().setup_analysis.is_none());
    }
}
