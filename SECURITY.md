# Security policy

Production use is **NOT READY until** remediation verification and a new comprehensive
production-readiness audit pass;
see [preparation status](README.md#preparation-status).

## Reporting a vulnerability

Report security vulnerabilities privately through GitHub Private Vulnerability Reporting:

1. Open this repository's **Security** tab.
2. Select **Report a vulnerability**.

Direct link: <https://github.com/Apdelrahman1911/mobile-release-kit/security/advisories/new>

Do not open a public issue, pull request or discussion for a vulnerability. Public
issues are for ordinary bugs and questions; see [SUPPORT.md](SUPPORT.md).

Please include:

- the affected component: Mobile Release Kit Desktop, the CLI toolkit, or the
  shared workflows;
- the version (desktop app version, CLI version, or the full commit SHA you pinned);
- your operating system and how you installed the app or toolkit;
- the steps to reproduce, what you expected and what happened;
- the impact you believe the issue has.

Never include secrets in a report, even a private one. This means no passwords,
tokens, API keys, keystores, P12 files, provisioning profiles, P8 keys,
service-account JSON keys, demo credentials, private Store responses, tester
identities or reviewer contacts. Replace personal paths, user names and machine
names with placeholders. No maintainer will ask for any of these to reproduce an
issue; use sanitized fixtures instead.

If private reporting is unavailable, contact the repository owner through a private
channel listed on the GitHub account and include only enough non-secret detail to
establish contact.

## Security boundary

Mobile Release Kit protects the binding among reviewed source, final signed artifacts, Store build IDs, protected promotions, and readback evidence. It cannot prove:

- that an application owner’s legal/privacy/content declarations are truthful;
- that Store agreements, banking, tax, pricing, territories, or tester eligibility are correct;
- that Google, Apple, GitHub, or a runner is uncompromised;
- that a project-specific build script is safe merely because it was configured;
- that a public release should occur.

The final public-release decision is intentionally outside automation.

### Local Google credentials and GitHub identity

The Desktop local credential mode accepts only an explicitly selected, bounded
Google `service_account` JSON key through its private native file owner. It does
not discover ambient ADC/gcloud files or accept external/executable credential
sources or custom token endpoints. The JSON and key remain in private session or
encrypted-vault backing, not previews, logs, or GitHub secrets. Switching between
local and GitHub contexts revokes assessments and assigned-material loans.

GitHub automation continues to require its existing keyless WIF identity and CI
authorization. A local file's format check does not authenticate the account,
prove Play Console permissions, or authorize Store mutations. Direct local Store
operations additionally require their reviewed execution owner, explicit consent,
owned credential snapshot, and separate local provenance/recovery authority.

### Desktop credential storage boundary

Persistent OS-backed credential storage is implemented per platform:

- **macOS:** Apple Keychain (`mrk-vault-keychain`) with private APFS vault storage and explicit key/checkpoint services (`dev.mobile-release-kit.desktop/vault/wrapping-key/v1`, `/local-release/key/v1`, `/local-release/checkpoint/v1`, `.github`).
- **Windows:** Per-user DPAPI (`CryptProtectData` / `CryptUnprotectData`) encrypted vault storage with atomic `MoveFileExW` replacement, buffer zeroization on all exit paths, and Credential Manager scoping (`dev.mobile-release-kit.desktop*`). Launching the desktop GUI shell under an elevated token fails closed (`#81`, `docs/security/windows-elevated-mode-threat-model.md`).
- **Linux:** Secret Service D-Bus keyring (`GNOME Keyring` / compatible Secret Service daemon) with `secret-tool` fallback in cleanup helpers. The persistent Linux/GNOME profile assumes a trusted operating system, current ordinary desktop-user session, and original session bus. Its held package, process, and bus-owner checks are bounded profile/change-detection checkpoints, not atomic prevention of executable changes or cryptographic process attestation.

Session credentials and encrypted credentials remain distinct modes; the application never treats a missing key as permission to replace or repair an existing vault. Credential storage does not protect secrets from a compromised OS/session bus, malware in the same unlocked account, debuggers/memory access, swap/core dumps, or storage-history disclosure. Refused permissions or an unsupported provider fail closed; the app does not raise privileges or relax daemon protections to gain access.

Vault lock revokes use immediately, but closure is reported only after actual original work and cleanup have joined. An affected encrypted operation's first failure/cancellation also requests relocking; durable files and uncertain state are preserved. Encryption does not certify that a credential is correct or that a Store/build operation is authorized. Saved descriptors require a separate stored-payload authentication, current assessment, and explicit assignment.

### Direct Store Delivery, capability gates, and retained-data removal

- **Capability gates (`#82`):** Live direct Store uploads (`mobile-release deliver` / `DirectDeliveryPanel`) require both an explicit host-side `Capability::StoreUploads` allowlist grant (never renderer-forged) and a single-use SHA-256 confirmation digest recorded in a `0600` durable replay fence. Production targets are restricted to non-public drafts (`draft` on Google Play; `MANUAL` release type on App Store Connect) and require explicit confirmation echoing the exact target.
- **Retained-data removal (`#83`):** `Settings → Remove app data` and `mrk remove-data` preview and remove only account-scoped application data and OS vault/keyring entries across macOS, Linux, and Windows, failing closed if keyring cleanup errors instead of reporting credentials cleared. Project repositories and unrelated credentials are never touched.
- See [docs/security/security-review-0.2.15.md](docs/security/security-review-0.2.15.md) for the Desktop 0.2.15 security review.

## Credential rules

- The shared repository and fixtures contain no real credential or account/application identifier.
- Consumers configure fixed environment-scoped names; reusable steps explicitly bind them and
  `secrets: inherit` is forbidden.
- Google CI uses OIDC/Workload Identity Federation rather than exported JSON keys.
- Apple P8, P12, profile, and Android keystore material are scoped to jobs that need them.
- Promotion/production jobs never receive build-signing assets.
- Candidate application build jobs have neither Store credentials nor `id-token: write`; Store/OIDC jobs never invoke application build, prepare, or project-check commands.
- Signed build output crosses to a fresh Store runner through an immutable fixed-name handoff.
  Original preparation verifies its trusted build-output/service digest, safe layout, file hashes,
  final identity and signing. Recovery additionally requires the original attested intent's complete
  artifact binding; artifact names and adjacent checksums alone cannot authorize Store access.
- Fresh iOS preparation inspects the required IPA/archive and supplied symbols on private
  immutable input snapshots. Every native image, bundle/resource counterpart and present dSYM
  must correspond. Signature-neutral hashes permit only bounded signing changes; complete signed
  artifact hashes authenticate the actual retained bytes, including signature-allocation slack
  that native codesign may not cover. UUIDs alone do not authenticate binaries or debug data.
  Under `retain`/`required`, retained dSYMs must cover every unique installed native slice,
  including extensions, frameworks, dylibs and helpers; there is no vendor/installed-Swift exemption.
  Under `disabled`, every present symbol still must be known, valid and unique. Detached symbols
  must equal the archive inventory and cannot repair an incomplete archive.
  Original archive/symbol bindings remain mandatory for incomplete-operation execution/recovery.
- Every iOS signed entitlement is compared with its own app/extension's modern DER profile
  content, with typed allowlist rules and explicit architecture selection. Profileless code cannot
  borrow parent grants. Fresh per-slice certificate extraction prevents stale-leaf reuse.
  Both profile CMS layers additionally require real signatures and the exact production Apple
  iOS provisioning issuer under independently pinned roots, with keychain/network lookup disabled.
  Native workers require independent parent-liveness/deadline/process-group containment
  and no inherited Store/signing capabilities; see the process-ownership contract below.
  This is offline issuance, not live revocation status;
  see [profile authority](docs/ios-profile-authority.md). Signed iOS build preflight holds an
  account-wide private lease before credential/application work. Original locked-descriptor
  loans, durable command generations and original-custodian settlement fences constrain
  recovery; a recorded PID or current filename cannot authorize it. Uncertain ownership is
  preserved, not reset by loading a journal; see [local recovery](docs/local-signing.md).
  Atomic profile installation alone is not a lifetime lease. The separate outer build-input owner
  reserves the environment, admits the applicable account, then holds the project before private
  or application work. Offline/signing skip-builds still holds the project; online holds only the
  environment reservation. Inner signing cleanup does not substitute for project-input settlement;
  see [project-input recovery](docs/build-inputs-recovery.md).
- Historical Android recovery retains authenticated original signing/identity evidence rather than
  requiring an accepted build to remain eligible for a new upload. Every actual new AAB send repeats
  current pinned native validation in a credential-free child, full Store-state classification and a
  final exact-byte check. It cannot fall back to APK/batch/default discovery or a retrying Supply
  upload. The owned request disables logical retries without replacing Google's resumable protocol.
- Expected public certificate fingerprints are reviewed application policy.
- Private external inputs are bounded regular files outside the project with restrictive permissions.
  Darwin alone permits root-owned direct `/tmp` → `/private/tmp` and `/var` → `/private/var`
  aliases with protected physical ancestry; lower/leaf links, indirect/crossed aliases and `..`
  are rejected. Checked acquisition binds descriptor/path identity through the final close;
  consumers use selected bytes or an owned snapshot, never a later reopen of the original name.
  This is not a blanket hardlink ban or protection from hostile same-user namespace changes.
  See [external input rules](docs/credentials.md#local-credential-file).
- Initialization uses a root-directory lock and private recoverable staging on supported local
  Linux/macOS filesystems. Never commit/upload `.mobile-release-init-prepare/`,
  `.mobile-release-init/` or `.mobile-release-init-cleanup/`: their backups can contain original
  configuration. Ignore installation itself can be interrupted. Preserve pending state and use
  `init --recover`; unknown journals and intervening edits are conflicts, not authorization to
  overwrite or delete user files. This coordinates cooperating commands, not a hostile same-user
  process or a compromised filesystem. See [initialization recovery](docs/init-recovery.md).
- Temporary credential cleanup is attempted on catchable exit paths and failures are reported.
  Profile/signing/authentication and outer build-input owners share the original cancellation
  ledger, protect default main-thread cleanup entry, and preserve the first interruption.
  Build-input replacement preserves admitted original inode/bytes/exact mode and restores only
  into absence after retiring unchanged owned publications. Foreign edits, changed backups/parents
  and unknown entries are retained. Scratch cleanup uses a finite inventory, not recursive deletion;
  uncertain consumers retain possibly used inputs while independent safe cleanup is attempted.
  Environment frames restore only unchanged installed values in owner-bound LIFO order;
  unresolved environment ownership stops reuse in that process. Descriptors are retired before
  their sole close attempt. Caller input/readback destinations are never adopted for deletion.
  Hard termination/power loss cannot run cleanup; private residual paths and global local-signing
  state require owned cleanup or hosted-runner disposal, not a blanket guarantee of deletion.
  Normal project recovery needs original persisted consumer finality. Its narrow TTY manual
  confirmation adds an exact-worker operator fact, not repaired containment. A valid terminal
  control permits metadata retirement only, never another read/restore of current application files.
- Secret values and private identities are not logged, summarized, cached, attested, or uploaded as artifacts.
- Store jobs remove preparation ADC files before intent attestation/upload, then separately acquire
  execution credentials and remove them before diagnostics/final actions. Apple P8/review/HMAC values
  are step-scoped. Deleting an ADC file is not revoking the Store job's OIDC capability: all pinned
  Actions in an `id-token: write` job remain within that privileged trusted-computing boundary.
- Private Apple review equality uses domain-separated HMAC-SHA256 under a dedicated protected
  256-bit key. Neither private values nor guessable plain hashes enter evidence. Retain its original
  key version for recovery; rotation is an explicit owner responsibility.

## Native validation process ownership

The QA-007 contract applies to current AAB/IPA validation and the private profile
authentication capture. It is not a generic subprocess API or protection from a
hostile same-process reaper. The outer→custodian, custodian→keeper and
keeper→validator edges each require exclusive consumption of the original direct
child's status and continuing waitability, from before native creation through
libc startup/error cleanup and final accounting. Open3 waiters, `Process.detach`,
catch-all waits and implicit subprocess cleanup must not acquire those statuses.
Cooperating callers may wait their own different exact children.

Admission reads native `sigaction(SIGCHLD, NULL, ...)` without changing caller
policy. `SIG_IGN`, `SA_NOCLDWAIT`, unknown ABI or failed inspection rejects before
creation. Blocking SIGCHLD alone is not automatic status disposal; a nonreaping
custom handler need not be replaced. Only fixed helpers reset their own policy
and assert it again. Callers must maintain this prerequisite: an admission
snapshot is not a universal detector of future status theft or policy changes.

The fixed outer owner, custodian, keeper and validator have separate lifetimes.
The custodian owns a private session. The keeper establishes the validator group
with its original PID, starts the validator there, then moves out before READY.
Its live or unreaped original identity reserves that group until the custodian
permanently retires **every** group signal/probe, including signal zero. The
custodian alone may then consume the keeper's status. A saved PID, observed exit,
permission error or success-shaped result is not lifetime authority.

Before the first potentially consuming direct-child wait, including a nonblocking
poll, its numeric signal/probe route is permanently retired and the in-flight
wait is recorded. Only an actually returned no-result permits another poll.
`ECHILD`, lost publication or ambiguous consumption is absorbing **UNKNOWN**,
not permission to probe, signal or wait a guessed replacement identity.

Public `posix_spawn` admission uses Ruby Fiddle with `need_gvl: false` or
CPython `ctypes.CDLL`, rooted native buffers and explicit creator/descriptor custody.
Intended sources are atomically duplicated CLOEXEC at descriptors >=8; there is no
non-atomic fallback. Child file actions install only helper descriptors 0–7 or
validator descriptors 0–2, closing other inherited copies before interpreter
execution. The owner must never enumerate, close or change foreign descriptors
to simulate this boundary. Imports do not acquire capture processes/descriptors,
tasks or native admission. Unknown native-call settlement retains the required
buffers and leases instead of freeing resources still in use.

Cleanup begins on validator termination, failure, cancellation or deadline,
without waiting for result EOF or COMMIT. Unused Ruby writers close after handoff;
profile output closes after descendant finality and **before** COMMIT. A FINAL
frame is only an offer: acceptance requires genuine original validator/keeper/
custodian wait receipts from their respective owners, group absence before
retirement, actual EOFs, owned closes, joined tasks and final
error/cancellation/deadline checks. Failure or proved no-attempt branches need no
success-only COMMIT and invent no status.

Producer finality and validation success are separate. A positively settled
lifecycle failure is not automatically UNKNOWN. Only genuine custodian/keeper
exits `0` (settled normal/rejection handling) and `2` (positively settled lifecycle
failure) can support finality; exit `1`, other codes and signals cannot. A failed
FINAL needs genuine custodian exit `2` and every finality obligation above, not
just the exit code. This helper-only convention does not change the validator's
application exit codes or authorize successful validation. A custodian/keeper
error, cancellation, deadline or uncertain close after its terminal offer must
force the unconfirmed helper outcome, not a positively finalized failure. Final
outer caller-error and cancellation checks still veto validation acceptance
after settled cleanup.

Deadlines and the first failure's single cleanup grace cannot be renewed by a
late result or repeated cancellation. Original caller interruption is preserved
separately from cleanup errors; private native output and automatic task exception
reports are not diagnostics. A native syscall that outlives its cutoff is not a
joined task or a successful cleanup. The deadline owner remains runnable; it does
not forcibly cancel a thread that still holds native resources.

Private profile scratch has an explicit mode-0700 owner, not an automatic
temporary-directory finalizer. Removal requires genuine no-producer/finalized
evidence and the unchanged exact directory identity. UNKNOWN survives exceptions,
garbage collection and outer unwind, retaining still-required task/native/FD
custody and preventing silent reuse in that process. End that process and establish
producer finality before exact-owned-path cleanup or use disposable-runner teardown;
never infer safe deletion from a marker, empty process snapshot or similar name.
Cleanup is bounded and no-follow, not recursive deletion of unexpected content.
This requires a cooperative namespace: a final identity recheck is not an atomic
conditional unlink against hostile concurrent same-UID pathname replacement.

Verification controls that intentionally retain UNKNOWN have no exception to this
custody rule. A passing negative assertion or a nested driver's wait/EOF cannot
clear retained records, authorize reuse/removal or supply a missing native receipt.
They require genuine enclosing-domain disposal, not a newly acquired observer.

These are implementation and verification requirements, not a native pass or an
overall READY verdict. Required source/installed-platform evidence remains
separate from fixture readiness and VM disposal. The account-signing lifetime
uses its own command owner and durable recovery protocol; it cannot borrow a
profile decoder's finality or replace the outer build-input owner's separate settlement evidence.

## Supply-chain rules

- Consumers explicitly select the shared repository, pin its workflows by full commit SHA, and
  provide that same SHA as `tooling_sha`; the reusable core contains no personal account default.
- Shared workflows pin every third-party action by full commit SHA.
- Every reusable job aborts its steps unless `runner.environment == github-hosted`, as defense in
  depth. This first-step assertion is not a server-side scheduling control and cannot prove that an
  eligible malicious runner never received a job payload or secrets.
- Before activation, a repository or organization administrator must verify and preserve runner
  policy/inventory so no self-hosted runner can match the pinned `ubuntu-24.04` or `macos-26`
  labels. Trusted custom runner groups are outside the shared contract.
- Workflow Python calls use safe-path mode and `python -P`, preventing an application package in the current directory from shadowing the pinned release module.
- Runtime dependencies are locked and upgraded through reviewed pull requests.
- Store jobs and capture require exact Ruby 3.3.12, Fiddle 1.1.2 and Bundler 4.0.16
  with the Gem checksums recorded by the lockfile. Missing dependencies reject;
  capture does not install gems or select another runtime. Runtime/ABI upgrades
  require reviewed source and genuine native revalidation.
- Store runtime probes and lanes pin `BUNDLER_VERSION=4.0.16`,
  `BUNDLE_IGNORE_CONFIG=1`, `BUNDLE_AUTO_INSTALL=false` and `BUNDLE_FROZEN=true`
  after environment allowlisting. Explicit admitted bundle locations remain
  supported; ambient configuration cannot authorize automatic installation or
  lockfile rewriting. Admission checks both the isolated helper's default Fiddle
  and the locked bundle's actual loaded origin, not one version string for both.
- A candidate records repository ID, commit, Git tree, configuration/metadata hashes, final artifact hashes, public signers, Store build IDs, and original authorization/actual execution/final producer identities.
- Fresh source authority requires successful full HEAD/tree observations and `dirty is False`.
  Git runs with inherited routing/configuration overrides removed and hooks/fsmonitor/replacements
  disabled; equal successful starting/ending HEAD observations bracket the read. Failed/malformed
  identity, failed status or observed drift fails closed. `GITHUB_SHA` remains a separate dispatch
  comparison, never fallback source authority. Linked/detached worktrees are supported; this is
  not an atomic checkout snapshot or protection against hostile same-user ABA changes.
- Promotion never rebuilds.
- Reruns fail closed when source, bytes, signer, Store identity, or receipts disagree.
- Before mutation, an attested immutable intent must already exist as a retained service artifact.
  Every final package retains the original intent proof and complete predecessor chain.
- Promotion authenticates fixed-path workflow-dispatch producers in the current application
  repository at their exact run attempt/job and pinned reusable workflow. It does not equate the
  producer with the latest attempt, nor reject a completed platform solely because another job
  failed. Application source, operation checkout, and current recovery dispatch are distinct claims.
- Workflow sidecars authenticate the complete payload inventory, including raw receipts. GitHub's
  service artifact API does not independently identify the uploader job. ZIP digest, producer
  attestation, exact job interval, immutable service selection, and complete chain are all checked;
  none alone is equivalent to the full authority proof.
- Complete final evidence is reused without reissue. Incomplete operations reconcile only under
  original intent and exact bytes. No missing-artifact fallback rebuild, overwrite, or silent Store
  adoption is allowed. See [recovery limitations](docs/recovery.md).
- Apple candidate reconciliation may require explicit owner attribution because Apple supplies no
  uploaded IPA digest. Later-process absence cannot authorize another create/upload request.
  Recovery is not a generic exactly-once network guarantee and never enables public release.

## Supported versions

Security fixes are made only for:

| Component | Supported version |
| --- | --- |
| Mobile Release Kit Desktop | the latest published desktop release |
| CLI toolkit and shared workflows | the latest published CLI toolkit release |

Older releases do not receive fixes; upgrade to the latest release first and check
whether the problem remains. Consumers stay pinned and must upgrade deliberately;
security advisories name the affected versions and the fixed release or commit.
