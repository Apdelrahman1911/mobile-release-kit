# Prioritized remaining work

[Handover index](HANDOVER.md) · [Diagnosis index](KNOWN-ISSUES.md) · [Verification checklist](TEST-MATRIX.md) · [Release gates](RELEASE-0213-STATUS.md)

**P0** blocks safe current release acceptance. **P1** closes an advertised path or its material error/recovery tests. **P2** is conditional scope, explicitly deferred work, or larger feature breadth with its own decision. **P3** is an optional improvement. A scope decision belongs to the owner and cannot be used to silently waive applicable rows.

## Critical path and concurrency

Start **MRK-01** on the qualification branch while validating **MRK-00** and triaging **MRK-02/MRK-03** with read-only original data. On the same candidate, run device-independent subcases for **MRK-04, MRK-08–10**. Prepare schedules for **MRK-05–07** without exposing account or signing inputs. Put verified compatible changes into a coherent protected PR. The path to publication is **MRK-00–10 → MRK-11 → MRK-12**, with actual device acceptance for supported scope and written disposition of any externally constrained capability. Preserve immutable current bytes while the successor work runs. The issue trackers below remain open until separate owner authorization.

<a id="mrk-00"></a>

## MRK-00 · P0 · Integrate the advisory remediation

**Status and cause.** Implemented in unmerged `f2aef6e2`. Signed package still ships older cookie and URL dependency versions. The configured unsigned Apple Silicon release profile check succeeded. The initial no-release-ID invocation correctly refused, so it cannot count as a compiler defect.

**Seams and approach.** Compare [native lockfile](desktop/src-tauri/Cargo.lock) and [packaged image lockfile](desktop/helpers/macos-desktop-image/Cargo.lock), pins, graph and advisory reachability. Preserve protected macOS origin/IPC boundaries and source-bind image flags. Keep broad dependency upgrades separate. Track [#30](https://github.com/Apdelrahman1911/mobile-release-kit/issues/30).

**Acceptance.** Confirm exact lock consistency, updated affected deps and residual advisories, appropriate unsigned/source and protected checks, and verify actual signed successor runtime graph and origins. Include clean negative trusted-origin controls.

**Execution.** Local read/compile and hosted CI can proceed independently. No physical Mac/admin for source. Protected signing environment and final exact media required to close.

<a id="mrk-01"></a>

## MRK-01 · P0 · Delegated Version Prepare owner reaches Review

**Status and cause.** Original signed path fails before Review; same app/process/descriptor identity and several READ endpoints denied. Root cause unproved. Authenticated error preservation already landed in #109. See [CLI-01](KNOWN-ISSUES.md) and [the investigation](handover/HISTORY-AND-TECHNICAL-NOTES.md#delegated-cli-version-prepare).

**Seams and approach.** Instrument [service host](desktop/src-tauri/src/application_service_host.rs), [original edit owner](desktop/src-tauri/src/edit_owner_service_version_prepare.rs), [Prepare request](desktop/src-tauri/src/service_version_edit_prepare_requests.rs), [renderer](desktop/src/releaseVersionEditController.ts) and relevant grant/registered-root/owner state transition. Record classification and exact order without secrets or broad tracing. Hold one original review owner across native publication and independent status.

**Acceptance.** Granted READ, selected project, original Prepare checkout then matching Review. Denial/revocation/TTL/foreign request remains effective. Cancel preserves bytes. Explicit separately approved Save writes only reviewed bytes and survives quit/reload. Duplicate/no-op, stale original and interruption result remain fail closed. Include `C02–C06, C14, C17` controls.

**Execution.** Focused Rust/renderer plus disposable signed hosted app. Independent of real providers or signing keys before the integration run. Physical Mac optional for early reproduction, admin unnecessary for ordinary review.

<a id="mrk-02"></a>

## MRK-02 · P0 · Git writes and original native finality

**Status and cause.** Real stage and unstage selected pass; Refresh disabled after Stage. Rename and both switch types ended `cleanup-unknown`. Original refs/index/tree preserved. Later actual Create without switch passed. GitCli deadline #17 remains separately open. See [GIT-01](KNOWN-ISSUES.md).

**Seams and approach.** [Git asset session](desktop/src-tauri/src/asset_session_git_local.rs), [protocol](desktop/src-tauri/src/git_local_protocol.rs), [renderer](desktop/src/gitLocalController.ts), [Core owner](src/mobile_release/desktop_git_local.py). Correlate native terminal owner and registered root, read grant, original repo observation and state publication before/after write. Separate actual refresh from an old app instance or stale driver.

**Acceptance.** One controlled staging/unstaging, branch create without switching, rename, switch same- and differing-tip, explicit commit. Verify exact HEAD/ref/index/working-tree/locks and correct refresh. Repeat cancel and negative foreign race, ref conflict, nonadmitted branch and recover unknown or interrupted output without replaying stale approval.

**Execution.** Independent disposable native/source lane. Hosted for local cases, no admin/physical normally. Authenticated remote paths also require MRK-07 protected scope.

<a id="mrk-03"></a>

## MRK-03 · P0 · Signed artifact Inspector completes original report

**Status and cause.** Actual AAB picker and review succeeded then `protocol-error`. No accepted original report or data mutation. Standalone patched AAB/IPA checks passed. Root cause in report path unconfirmed.

**Seams and approach.** Start from [Core AndroidZIP](src/mobile_release/android_zip.py), [iOS artifact policy](src/mobile_release/ios_artifacts.py), [Desktop capability policies](docs/desktop.md#inspect-local-release-evidence) and [native saved owner](desktop/src-tauri/src/saved_command_owner.rs). Trace original producer→observation→event validation→last close. Reuse genuine allowed fixtures. Do not swap in reported results from another path.

**Acceptance.** Positive genuine selected report with complete verified parsed bytes/identity/finality. Wrong format, safe malformed fixture, cancelled picker and stale/foreign source refusal preserve files and expose grounded status. Include signed reimport on Android and iOS when other tool gates permit.

**Execution.** Independent initial signed AAB path in hosted; iOS full sign depends on MRK-06. No admin for Inspector itself.

<a id="mrk-04"></a>

## MRK-04 · P0 · Original runtime, installer, helper and recovery lifecycle

**Status and cause.** Hosted original install/update/remove and absent-helper Prepare and Quit pass. Fresh cold CLI denial timeout, archived retry and some unknown exact installation assertions still open. Nothing establishes physical .13 lifecycle. No Android helper success. See [LIFE-01](KNOWN-ISSUES.md) and [I03/I07/I12–I16](handover/BEHAVIOR-LEDGER.md#installation-lifecycle-and-distribution).

**Seams and approach.** [Installed runtime](desktop/src-tauri/src/installed_runtime_macos.rs), [installer](desktop/native/macos-installed-native/src/install_producer.rs), [maintenance owner](desktop/src-tauri/src/asset_session_macos_maintenance.rs), [remover](desktop/native/macos-installed-native/src/removal_coordinator.rs), [native observation fixtures](tests/desktop/test_macos_installation_observation.py). Diagnose cold scope and exact finality for helper and source/archive records. Keep normal versus interrupted admission distinct.

**Acceptance.** Clean launch and actual engine diagnostic readback, app restart, original helper-present service lifecycle, cross-reboot power/state, refusal with occupied/foreign/tampered input, interrupted install→safe retry, interrupted remove→preserved Keep and explicit retry, user data/decoy/Keychain hashes and exact package custody. Finish notices and retention/integrity display negatives. Repeat genuine physical suite through MRK-11.

**Execution.** Source/hosted positives and safe negatives in parallel. System/Admin and reboot require attended disposable Apple Silicon. Helper-present depends on MRK-05 native enrollment. Track [#46](https://github.com/Apdelrahman1911/mobile-release-kit/issues/46), [#47](https://github.com/Apdelrahman1911/mobile-release-kit/issues/47), [#49](https://github.com/Apdelrahman1911/mobile-release-kit/issues/49), [#65](https://github.com/Apdelrahman1911/mobile-release-kit/issues/65).

<a id="mrk-05"></a>

## MRK-05 · P0 · Installed Android enrollment, Build, Sign and Export

**Status and cause.** Consent/initial status reads, partial history, but unavailable native helper after original approval. No genuine full Desktop APK/AAB flow. Native exit 65 and absence of pending System Settings prompt leave registration cause open. Core verified signed fixture independently. [AND-01](KNOWN-ISSUES.md)

**Seams and approach.** [Android registration](desktop/src-tauri/src/saved_command_android_registration.rs), [native service](desktop/native/macos-installed-native/src/android_service_management.rs), [Android build design](docs/desktop-android-build.md), [Android Core verify](tests/unit/test_android_upload_validation.py). Observe service identity and privilege handoff; keep status retry accepted only when original is known. Verify isolated key ownership and sign only in stated sandbox.

**Acceptance.** Original enrolled and settled helper, correct history/data readback, Build and Sign a synthetic project on the real signed installed app, export APK/AAB per offered scope, exact signer/manifest/package and safe missing tools, wrong keys, cancellation, restart and reimport. Verify no project damage.

**Execution.** Standalone/hosted guarded receipt work independent. A positive helper case may require actual physical System Settings/admin. MRK-03 needed for original artifact report. [#62](https://github.com/Apdelrahman1911/mobile-release-kit/issues/62)

<a id="mrk-06"></a>

## MRK-06 · P0 · Installed iOS archive, sign, export and reimport

**Status and cause.** On-host supported Xcode choice and exact hosted runtime refusal are distinct blockers. Current signed UI kept protected input partially but failed original runtime. Exact standalone signed IPA passes. [IOS-01](KNOWN-ISSUES.md)

**Seams and approach.** [Native admission](desktop/src-tauri/src/installed_runtime_macos.rs), [Xcode admission](desktop/tools/macos_xcode_host_preparation.py), [saved original owner](desktop/src-tauri/src/saved_command_owner.rs), [iOS Core validator](src/mobile_release/ios_artifacts.py). Use stock root-owned Xcode 26.3 build 17C529, correct SDK and protected existing sandbox identity on an isolated profile; trace refusal before proceeding. Absent separate Xcode companion is conditional, not a required launch dependency.

**Acceptance.** Original review/approval, archive, matched profile/certificate and entitlement checks, original IPA export/reimport/staging, safe altered fixture/missing SDK refusals, cancellation/restart and ownership/cleanup. Check `xcshareddata` archive inventory. Keep Store writes outside run.

**Execution.** Source/Core/diagnostics independent. Full practical 26.3 physical lane needs authorized device/admin to prepare Xcode. Separate scoped signing credentials on allowed lane. MRK-03 for Inspector. [#63](https://github.com/Apdelrahman1911/mobile-release-kit/issues/63)

<a id="mrk-07"></a>

## MRK-07 · P1 · Positive installed provider reads and remote Git operations

**Status and cause.** Hosted provider-only GitHub PAT and Google WIF success. Actual installed GitHub secure input and Apple Keychain assignment plus final reads are incomplete. Installed Google local intake and WIF are different contracts. [AUTH-01](KNOWN-ISSUES.md)

**Seams and approach.** [GitHub connection](docs/desktop-github-connection.md), [Play credential contract](desktop/src-tauri/src/credential_google.rs), [application service](desktop/src-tauri/src/application_service.rs), [Store runtime](docs/desktop-store-runtime.md). Use approved nonpublishing sandbox. Restore original field and context ownership, retain read-only boundary. A reviewed local keyless change or separately approved compatible auth is the Google path. Do not implement side-channel token injection.

**Acceptance.** Exact installed app auth/revoke, authorized GitHub/Apple and intended Google reads, expected sandbox authority and records, denied identities, provider errors, consent and secure field masking. Remote Git create/fetch/push/upstream and PR review flows only under scoped disposable authorization with original SHA permissions and recovery. Keep Store writes out.

**Execution.** Independent provider-only and negative test controls. Full secure-field and app readback needs protected setup, perhaps attended; no admin for routine reads. Depends on original Vault/custody when required. [#64](https://github.com/Apdelrahman1911/mobile-release-kit/issues/64)

<a id="mrk-08"></a>

## MRK-08 · P1 · Version ENOSPC, initialization, configuration and metadata writes

**Status and cause.** #110 exact signed image recovery passed; tiny version fixture left usable 642 blocks and actual Save succeeded, so no original version ENOSPC. Selected initialization/metadata positives passed. Races, recovery and remaining digest comparisons still open.

**Seams and approach.** [Transaction](src/mobile_release/init_transaction.py), [version renderer](desktop/src/releaseVersionEditController.ts), [init tests](desktop/tests/project-initialization.test.mjs), [metadata](desktop/tests/metadata-images.test.mjs). Drive large enough writes and measure actual writer failure. Distinguish preview contract semantic JSON vs byte-exact caller and metadata bytes. Fresh review per modified root source.

**Acceptance.** Exact original version write hits ENOSPC and settles correctly, matching rollback, fresh safe retry. Test init negative/short/PIN stale/foreign cases, all four workflow previews and exact writes, recovery across user or process interruption. Finish image ordering, replacement, delete and metadata locale/Store roots. Verify persisted bytes and protected journals/reloads.

**Execution.** Independent current signed image/metadata and hosted APFS/trigger. No admin for constrained disposable test volumes. Actual system Installer fault separate in MRK-04.

<a id="mrk-09"></a>

## MRK-09 · P1 · Current Vault state, account boundaries and recovery

**Status and cause.** Fresh encrypted unassigned persistence verified. Same-version populated assignment/unlock/discard/selection/negative Keychain states and current owner restore partial. Older populated Vault upgrade excluded. #106 corrected premature source fact publication relative to native revision.

**Seams and approach.** [Current Vault](desktop/src-tauri/src/asset_session_vault.rs), [macOS store](desktop/src-tauri/src/vault_store_macos.rs), [macOS Keychain](desktop/src-tauri/src/vault_keyring_macos.rs). Keep exact revision association and original selected scope. Disposable synthetic profiles and credentials only. Routine new provider material uses existing protected custody.

**Acceptance.** Safe initialized positive, current same-version save/reopen/decrypt scoped original, exact assignment, discard and recovery with initial failure/refusal identity, nonleakage and restart/history. Wrong Keychain owner and corruption stay refused. Complete upload key and Apple provisioning readback when compatible with MRK-05–07.

**Execution.** Independent synthetic hosted cases, credential-bound secure/admin cases require owner scope. Backup code feature V07 has separate disabled gate MRK-13.

<a id="mrk-10"></a>

## MRK-10 · P1 · Whole-workspace, CLI, history and accessibility residuals

**Status and cause.** Manual version/ten-screen/picker/selected original CLI grant verified. Remaining independent cases are partial. Release review and recovery details in the ledger avoid duplicate investigation.

**Seams and approach.** [Frontend controllers](desktop/src), [service/native owners](desktop/src-tauri/src), [workspace driver](desktop/tools/macos_release_ui.py). Verify fresh original process and heading for every active proof. Keep precise result and original file/application identities. Run accessible-driver alternatives safely.

**Acceptance.** Finish routed workspace menus, editor and selection, remote evidence/preflight/reimport, version-source summaries, CLI projections/Inbox, stale competing/expired guards, WebContent crash preservation, host storage and assistive-keyboard/AX focus. Check resource budgets as originally specified. Add only retained per-row evidence.

**Execution.** Parallel by fixture/owner; hosted original UI and native source controls, attended keyboard/device UI if needed. Depends on corresponding owner fixes for failed delegated pathways. [#66](https://github.com/Apdelrahman1911/mobile-release-kit/issues/66)

<a id="mrk-11"></a>

## MRK-11 · P0 · Protected integration and physical acceptance

**Status.** Current candidate authenticity is complete. Next unmerged fixes and final native/device coverage pending. Physical Apple Silicon macOS 26.x install/admin/reboot/removal receipt is absent.

**Approach and acceptance.** Batch compatible fixes into exact-head protected review. Use preflight, validation signing and carrier declared in [release runbook](DEVELOPMENT-RUNBOOK.md#protected-release-operations). On approved spare physical Mac, validate digests and scoped fixtures, normal signing prompts and explicit maintenance, reboot, upgrade/refusal/recovery, correct Keep/Delete and readback. Use [manual guide](docs/desktop-macos-manual-test-guide.md) and correct separate matching media. Report all applicable 119 rows and historic 95 subset for those exact bytes. Common problem device isn't a substitute for reconstructing current product baseline.

**Execution.** CI covers source and hosted exact signed app. Physical operator/admin needed for I13 and some actual mobile tooling. Depends on MRK-00–06 and other in-scope fixes/tests. Owner approval for protected merge/signing. [#60](https://github.com/Apdelrahman1911/mobile-release-kit/issues/60)

<a id="mrk-12"></a>

## MRK-12 · P0 · Draft reconciliation and publication authorization

**Status.** Current draft filenames and checked digests differ from exact tested validation media. Good attestations do not fix this. No final tag. Signing of changed product remains outstanding.

**Approach and acceptance.** Complete MRK-11, [release sequence](RELEASE-0213-STATUS.md#publication-sequence) and owner exact production approval. Reconcile all published filenames, frozen identities, signed role/payload data, tag SHA and proof receipts. Promotion must preserve bytes. Verify true public-read publication after authorized action. No release-source mutation or Store operations by implication.

**Execution.** GitHub with protected approvals after actual device check. No routine local admin for metadata read. [#52](https://github.com/Apdelrahman1911/mobile-release-kit/issues/52) · [#53–#57 delivery](PROJECT-STATUS.md#broader-issue-inventory) · [#69](https://github.com/Apdelrahman1911/mobile-release-kit/issues/69)

<a id="mrk-13"></a>

## MRK-13 · P2 · Conditional, explicit-authority and exclusions

**Status.** G09 lacks configured device-flow client, V07 native recovery-code backup is disabled, T11 has no separate Xcode companion, G20/A07 require separate publication/Store authority, I06 older populated Vault upgrade deliberately excluded. Full ledger still carries them.

**Approach and acceptance.** Decide advertised scope. For G09 use approved registered sandbox device-flow client, real original consent/account switching and revocation. V07 needs reviewed enablement and helper-backed lifecycle plus fail-closed restore tests before a claim. T11 requires a separately approved companion release if needed. G20/A07 cannot run under current authority. Do not expand I06 on your own. [Device auth settings](desktop/src-tauri/src/github_device_protocol.rs) · [Backup capability](desktop/src-tauri/src/credential_backup_desktop.rs)

**Execution.** Developer investigations independent. External prerequisites team/provider or actual signed native device; separate operator/authority for each. Gates that remain out of scope must be explicitly recorded.

<a id="mrk-14"></a>

## MRK-14 · P2/P3 · Broader platforms and optional efficiency

Keep Windows production MSI/Authenticode, platform credential and CLI, Linux package/distro/OS-backed keyring, Intel and macOS 15 acceptance independent of this Apple Silicon draft. For each platform use capability gating and disposable hosts, require exact published support claims, host/operator authorization and signed provenance. Efficiency work may tune retained signed batch group, archives, focused build feedback, and native-driver pins without weakening safety. Telemetry, branch deletion and cross-platform Store mutating workflow are optional or separate scope. See [issue inventory](PROJECT-STATUS.md#broader-issue-inventory) and [CI constraints](DEVELOPMENT-RUNBOOK.md#ci-and-efficiency).

## Remaining 102 behavior rows

The cross-reference below is generated from the verified current ledger. Each row retains its own ID, exact installed/source evidence, remaining assertion, and environment/authority in the canonical ledger. Use the parent card below for implementation, platform/admin/independence and related prerequisites. The 17 full rows are regression locks before final signature rather than a new unresolved backlog.

| ID and exact evidence/remaining criteria | Candidate state | Lead work card |
| --- | --- | --- |
| [I03 Cold start and connection recovery](handover/BEHAVIOR-LEDGER.md#i03) | Partially tested | [MRK-04](#mrk-04) |
| [I06 Populated encrypted vault across upgrade](handover/BEHAVIOR-LEDGER.md#i06) | Untested | [MRK-13](#mrk-13) |
| [I07 Archived upgrade journal reconciliation](handover/BEHAVIOR-LEDGER.md#i07) | Partially tested | [MRK-04](#mrk-04) |
| [I12 Prepare and Quit with registered helper](handover/BEHAVIOR-LEDGER.md#i12) | Partially tested | [MRK-04](#mrk-04) |
| [I13 Exact-media physical installer and reboot](handover/BEHAVIOR-LEDGER.md#i13) | Blocked | [MRK-11](#mrk-11) |
| [I14 Damaged media, mismatched producer and unsafe install target](handover/BEHAVIOR-LEDGER.md#i14) | Partially tested | [MRK-04](#mrk-04) |
| [I15 Interruption, archive identity and disk pressure in Installer](handover/BEHAVIOR-LEDGER.md#i15) | Partially tested | [MRK-04](#mrk-04) |
| [I16 Installation details and integrity display](handover/BEHAVIOR-LEDGER.md#i16) | Partially tested | [MRK-04](#mrk-04) |
| [I18 Sustained active work and contention](handover/BEHAVIOR-LEDGER.md#i18) | Partially tested | [MRK-10](#mrk-10) |
| [I19 Native certificate trust and issuer-fetch boundaries](handover/BEHAVIOR-LEDGER.md#i19) | Partially tested | [MRK-04](#mrk-04) |
| [I20 Signed product notices and packaging inventory](handover/BEHAVIOR-LEDGER.md#i20) | Partially tested | [MRK-04](#mrk-04) |
| [W02 Window resizing, minimize and reopen](handover/BEHAVIOR-LEDGER.md#w02) | Partially tested | [MRK-10](#mrk-10) |
| [W03 Contextual help, technical details, tabs and keyboard focus](handover/BEHAVIOR-LEDGER.md#w03) | Partially tested | [MRK-10](#mrk-10) |
| [W04 Native File and Edit menus](handover/BEHAVIOR-LEDGER.md#w04) | Partially tested | [MRK-10](#mrk-10) |
| [W06 Project recognition, alternate roots and invalid paths](handover/BEHAVIOR-LEDGER.md#w06) | Partially tested | [MRK-10](#mrk-10) |
| [W07 Saved-project switching and selected-project isolation](handover/BEHAVIOR-LEDGER.md#w07) | Partially tested | [MRK-10](#mrk-10) |
| [W08 Separate unsaved drafts through switch and discard](handover/BEHAVIOR-LEDGER.md#w08) | Partially tested | [MRK-10](#mrk-10) |
| [W09 Start empty or suggested configuration](handover/BEHAVIOR-LEDGER.md#w09) | Partially tested | [MRK-08](#mrk-08) |
| [W10 Initialize release files and callers](handover/BEHAVIOR-LEDGER.md#w10) | Partially tested | [MRK-08](#mrk-08) |
| [W11 Configuration field catalog, help, search and validation](handover/BEHAVIOR-LEDGER.md#w11) | Partially tested | [MRK-10](#mrk-10) |
| [W12 Config preview, file save, ignore and reload](handover/BEHAVIOR-LEDGER.md#w12) | Partially tested | [MRK-08](#mrk-08) |
| [W13 Platform App ID and script/scheme settings](handover/BEHAVIOR-LEDGER.md#w13) | Partially tested | [MRK-08](#mrk-08) |
| [W15 Store versions, paired allocations and import hosted evidence](handover/BEHAVIOR-LEDGER.md#w15) | Partially tested | [MRK-07](#mrk-07) |
| [W16 Shared version counter, enrollment and future tags](handover/BEHAVIOR-LEDGER.md#w16) | Partially tested | [MRK-10](#mrk-10) |
| [W17 Overview task guidance and readback cards](handover/BEHAVIOR-LEDGER.md#w17) | Partially tested | [MRK-10](#mrk-10) |
| [M01 Metadata native folder selection](handover/BEHAVIOR-LEDGER.md#m01) | Partially tested | [MRK-08](#mrk-08) |
| [M02 Android title edit and validation](handover/BEHAVIOR-LEDGER.md#m02) | Partially tested | [MRK-08](#mrk-08) |
| [M03 Other text fields, iOS metadata and locale isolation](handover/BEHAVIOR-LEDGER.md#m03) | Partially tested | [MRK-08](#mrk-08) |
| [M04 Metadata image import, order and delete](handover/BEHAVIOR-LEDGER.md#m04) | Partially tested | [MRK-08](#mrk-08) |
| [M05 Saved Store-root configuration isolation](handover/BEHAVIOR-LEDGER.md#m05) | Partially tested | [MRK-08](#mrk-08) |
| [V01 Vault initialization, cancel, lock and empty reopen](handover/BEHAVIOR-LEDGER.md#v01) | Partially tested | [MRK-09](#mrk-09) |
| [V03 Profile assignment, lock, reopen and decrypt populated record](handover/BEHAVIOR-LEDGER.md#v03) | Partially tested | [MRK-09](#mrk-09) |
| [V04 Memory-only credential session and secure entry](handover/BEHAVIOR-LEDGER.md#v04) | Partially tested | [MRK-09](#mrk-09) |
| [V05 Wrong Keychain owner, unavailable key and corruption](handover/BEHAVIOR-LEDGER.md#v05) | Partially tested | [MRK-09](#mrk-09) |
| [V06 Android upload key generate, import, fingerprint and reuse](handover/BEHAVIOR-LEDGER.md#v06) | Partially tested | [MRK-05](#mrk-05) |
| [V07 Credential backup, recovery code and restore](handover/BEHAVIOR-LEDGER.md#v07) | Blocked | [MRK-13](#mrk-13) |
| [V08 P12 and provisioning intake, authorize, rename and remove](handover/BEHAVIOR-LEDGER.md#v08) | Partially tested | [MRK-06](#mrk-06) |
| [V09 Dependency token, conditional Firebase files and provider credentials](handover/BEHAVIOR-LEDGER.md#v09) | Partially tested | [MRK-07](#mrk-07) |
| [G01 Local Git status, working diff and unchanged files](handover/BEHAVIOR-LEDGER.md#g01) | Partially tested | [MRK-02](#mrk-02) |
| [G02 Review, cancel, stage and unstage one path](handover/BEHAVIOR-LEDGER.md#g02) | Partially tested | [MRK-02](#mrk-02) |
| [G03 Index conflict, multi-path/binary and racing edits](handover/BEHAVIOR-LEDGER.md#g03) | Partially tested | [MRK-02](#mrk-02) |
| [G04 Local Git commit](handover/BEHAVIOR-LEDGER.md#g04) | Partially tested | [MRK-02](#mrk-02) |
| [G06 Switch, create and rename branches, upstream and fast-forward](handover/BEHAVIOR-LEDGER.md#g06) | Partially tested | [MRK-02](#mrk-02) |
| [G07 GitHub PAT, repository select and disconnect](handover/BEHAVIOR-LEDGER.md#g07) | Partially tested | [MRK-07](#mrk-07) |
| [G08 GitHub CLI authorization and native tool admission](handover/BEHAVIOR-LEDGER.md#g08) | Partially tested | [MRK-07](#mrk-07) |
| [G09 GitHub App device flow and account switching](handover/BEHAVIOR-LEDGER.md#g09) | Blocked | [MRK-13](#mrk-13) |
| [G10 Create repository and set remote/upstream](handover/BEHAVIOR-LEDGER.md#g10) | Partially tested | [MRK-07](#mrk-07) |
| [G11 Fetch authenticated repository](handover/BEHAVIOR-LEDGER.md#g11) | Partially tested | [MRK-07](#mrk-07) |
| [G12 Push reviewed branch or new branch](handover/BEHAVIOR-LEDGER.md#g12) | Partially tested | [MRK-07](#mrk-07) |
| [G13 Workflow proposal, optional preview and refusal](handover/BEHAVIOR-LEDGER.md#g13) | Partially tested | [MRK-08](#mrk-08) |
| [G14 Apply workflow files and recover interrupted write](handover/BEHAVIOR-LEDGER.md#g14) | Partially tested | [MRK-08](#mrk-08) |
| [G15 Repository settings, permissions, environments and inputs](handover/BEHAVIOR-LEDGER.md#g15) | Partially tested | [MRK-07](#mrk-07) |
| [G16 GitHub activity and hosted evidence history](handover/BEHAVIOR-LEDGER.md#g16) | Partially tested | [MRK-07](#mrk-07) |
| [G17 Nonpublishing preflight dispatch and retry](handover/BEHAVIOR-LEDGER.md#g17) | Partially tested | [MRK-07](#mrk-07) |
| [G18 PR creation, management and follow-up](handover/BEHAVIOR-LEDGER.md#g18) | Partially tested | [MRK-07](#mrk-07) |
| [G19 Hosted candidate download and reimport](handover/BEHAVIOR-LEDGER.md#g19) | Partially tested | [MRK-03](#mrk-03) |
| [G20 GitHub draft setup publication and mobile release lanes](handover/BEHAVIOR-LEDGER.md#g20) | Blocked | [MRK-13](#mrk-13) |
| [T01 Build tools requirements, platform and operation selector](handover/BEHAVIOR-LEDGER.md#t01) | Partially tested | [MRK-10](#mrk-10) |
| [T02 Native Android source selection](handover/BEHAVIOR-LEDGER.md#t02) | Partially tested | [MRK-05](#mrk-05) |
| [T03 Android tool preparation, helper installation and activation](handover/BEHAVIOR-LEDGER.md#t03) | Partially tested | [MRK-05](#mrk-05) |
| [T04 iOS native tool diagnostics](handover/BEHAVIOR-LEDGER.md#t04) | Partially tested | [MRK-06](#mrk-06) |
| [T05 Offline local checks and original result](handover/BEHAVIOR-LEDGER.md#t05) | Partially tested | [MRK-10](#mrk-10) |
| [T06 Local Android unsigned build and owned output](handover/BEHAVIOR-LEDGER.md#t06) | Partially tested | [MRK-05](#mrk-05) |
| [T07 Local Android signing, artifact validation and reimport](handover/BEHAVIOR-LEDGER.md#t07) | Partially tested | [MRK-05](#mrk-05) |
| [T08 Android build cancel, restart and output recovery](handover/BEHAVIOR-LEDGER.md#t08) | Partially tested | [MRK-05](#mrk-05) |
| [T09 Unsigned iOS archive with versioned SDK alias](handover/BEHAVIOR-LEDGER.md#t09) | Partially tested | [MRK-06](#mrk-06) |
| [T10 iOS archive cancellation, restart and missing/substituted SDK](handover/BEHAVIOR-LEDGER.md#t10) | Partially tested | [MRK-06](#mrk-06) |
| [T11 Prepare protected Xcode and inspect original owner](handover/BEHAVIOR-LEDGER.md#t11) | Partially tested | [MRK-13](#mrk-13) |
| [T12 Local iOS distribution signing and IPA export](handover/BEHAVIOR-LEDGER.md#t12) | Partially tested | [MRK-06](#mrk-06) |
| [T13 Reimport IPA and reconcile Apple signing interruption](handover/BEHAVIOR-LEDGER.md#t13) | Partially tested | [MRK-06](#mrk-06) |
| [T14 Artifact and evidence picker, inspection and original custody](handover/BEHAVIOR-LEDGER.md#t14) | Partially tested | [MRK-03](#mrk-03) |
| [T15 Results, local release history and rehearsal](handover/BEHAVIOR-LEDGER.md#t15) | Partially tested | [MRK-10](#mrk-10) |
| [A01 Apple Bundle ID lookup and registration](handover/BEHAVIOR-LEDGER.md#a01) | Partially tested | [MRK-06](#mrk-06) |
| [A02 Apple distribution key, CSR and certificate setup](handover/BEHAVIOR-LEDGER.md#a02) | Partially tested | [MRK-06](#mrk-06) |
| [A03 Apple provisioning profiles and original recovery](handover/BEHAVIOR-LEDGER.md#a03) | Partially tested | [MRK-06](#mrk-06) |
| [A04 App Store Connect account and version lookup](handover/BEHAVIOR-LEDGER.md#a04) | Partially tested | [MRK-07](#mrk-07) |
| [A05 Google Play federation, read and denied identities](handover/BEHAVIOR-LEDGER.md#a05) | Partially tested | [MRK-07](#mrk-07) |
| [A06 Store local prepare, preflight and release readiness](handover/BEHAVIOR-LEDGER.md#a06) | Partially tested | [MRK-07](#mrk-07) |
| [A07 Store candidate upload, external testing and production staging](handover/BEHAVIOR-LEDGER.md#a07) | Blocked | [MRK-13](#mrk-13) |
| [A08 Store reconcile, failed/ambiguous attempts and cleanup](handover/BEHAVIOR-LEDGER.md#a08) | Partially tested | [MRK-07](#mrk-07) |
| [C03 CLI scoped observations and history summaries](handover/BEHAVIOR-LEDGER.md#c03) | Partially tested | [MRK-01](#mrk-01) |
| [C05 Foreground CLI history and exact single-operation details](handover/BEHAVIOR-LEDGER.md#c05) | Partially tested | [MRK-10](#mrk-10) |
| [C06 CLI configuration and initialization prepare/apply](handover/BEHAVIOR-LEDGER.md#c06) | Partially tested | [MRK-08](#mrk-08) |
| [C07 CLI app identity proposal and original start](handover/BEHAVIOR-LEDGER.md#c07) | Partially tested | [MRK-08](#mrk-08) |
| [C08 CLI local checks and tool setup](handover/BEHAVIOR-LEDGER.md#c08) | Partially tested | [MRK-10](#mrk-10) |
| [C09 CLI Android build, credentials and upload-key actions](handover/BEHAVIOR-LEDGER.md#c09) | Partially tested | [MRK-05](#mrk-05) |
| [C10 CLI iOS archive, signing and recovery](handover/BEHAVIOR-LEDGER.md#c10) | Partially tested | [MRK-06](#mrk-06) |
| [C11 CLI local Git index, commit and repository actions](handover/BEHAVIOR-LEDGER.md#c11) | Partially tested | [MRK-02](#mrk-02) |
| [C12 CLI remote Git and GitHub actions](handover/BEHAVIOR-LEDGER.md#c12) | Partially tested | [MRK-07](#mrk-07) |
| [C13 CLI metadata text and image access](handover/BEHAVIOR-LEDGER.md#c13) | Partially tested | [MRK-08](#mrk-08) |
| [C14 CLI version edit, reserve and future tag](handover/BEHAVIOR-LEDGER.md#c14) | Partially tested | [MRK-01](#mrk-01) |
| [C15 CLI workflow edits and local result history delegation](handover/BEHAVIOR-LEDGER.md#c15) | Partially tested | [MRK-08](#mrk-08) |
| [C16 CLI Store stage and Play cleanup](handover/BEHAVIOR-LEDGER.md#c16) | Partially tested | [MRK-07](#mrk-07) |
| [C17 Automation review inbox and attention routing](handover/BEHAVIOR-LEDGER.md#c17) | Partially tested | [MRK-01](#mrk-01) |
| [R01 Saved-version interruption and original Inspect/recovery](handover/BEHAVIOR-LEDGER.md#r01) | Partially tested | [MRK-08](#mrk-08) |
| [R02 Recover work for config, initialization, workflow, build and Store](handover/BEHAVIOR-LEDGER.md#r02) | Partially tested | [MRK-08](#mrk-08) |
| [R03 Resolve stale task and duplicate or competing requests](handover/BEHAVIOR-LEDGER.md#r03) | Partially tested | [MRK-10](#mrk-10) |
| [R04 Network loss, expired access and recovery during actions](handover/BEHAVIOR-LEDGER.md#r04) | Partially tested | [MRK-07](#mrk-07) |
| [R05 Display exact protected diagnostic details during fault](handover/BEHAVIOR-LEDGER.md#r05) | Partially tested | [MRK-10](#mrk-10) |
| [R06 WebView crash while a review modal is open](handover/BEHAVIOR-LEDGER.md#r06) | Partially tested | [MRK-10](#mrk-10) |
| [R07 Actual host low-storage and inaccessible account folder migration](handover/BEHAVIOR-LEDGER.md#r07) | Partially tested | [MRK-04](#mrk-04) |
| [R08 Full keyboard and assistive-technology journey](handover/BEHAVIOR-LEDGER.md#r08) | Partially tested | [MRK-10](#mrk-10) |
