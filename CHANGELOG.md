# Changelog

All notable changes to Mobile Release Kit are documented here. The project follows Semantic Versioning after the initial `0.x` pilot series.

## Desktop 0.2.15 (Draft Release Candidate)

### Added

- **Unified 3-platform release pipeline and provenance attestations** (`#26`, `#53`, `#54`, `#55`, `#57`):
  - macOS Apple Silicon (ARM64) Install & Remove `.dmg`s + `RELEASE-MANIFEST.json`, built, Developer ID signed, notarized, stapled, and attested on `ubuntu-24.04` via `macos-release-linux.yml` and live-verified on `macos-26`.
  - Windows x64 production `.msi` (plus Store-ready unsigned `.msix`, Store submission disabled) built, attested, and E2E-verified on `windows-2025` via `windows-production-qualification.yml`, including N-1 upgrade from `0.2.13`, downgrade refusal, repair, CLI, UI smoke, bundled Python engine + Android `jarsigner` E2E, and abrupt-kill crash recovery (`#33`, `#36`, `#38`, `#39`, `#62`, `#65`, `#66`).
  - Linux x86_64 `.deb`, `.rpm` (`#75`), and portable `.tar.gz` (`#76`) packages targeting `glibc >= 2.39` (Ubuntu 24.04+, Debian 13+, Fedora 40+, AlmaLinux 10+, Arch Linux, openSUSE Tumbleweed), built once and attested via `desktop-linux-installer-candidate.yml`, verified across Linux distro containers (runtime execution on all 6 `glibc >= 2.39` distros; `.deb` layout-only verification on older Ubuntu 22.04 and Debian 12; portable `.tar.gz` installs user-scoped binaries without running the root-owned `mrk-runtime-publish` system runtime publisher) and E2E-verified on an installed Ubuntu desktop session (cold/warm launch, bundled Python engine, Android signing, live GNOME Secret Service D-Bus vault, `SIGKILL` crash recovery, N-1 upgrade, purge) (`#77`, `#89`).
- **Native Windows DPAPI secret vault** (`#37`): per-user `CryptProtectData` / `CryptUnprotectData` encrypted credential storage with atomic writes and Windows Credential Manager cleanup.
- **Windows Authenticode signing hook** (`#32`): production-ready hook (`Invoke-WindowsAuthenticodeSign.ps1`) supporting PFX certificate Authenticode signing with ephemeral `CurrentUser\My` certificate-store import and HTTPS RFC 3161 timestamping once owner credentials are provisioned (`#22`).
- **Direct Store Delivery** (`#79`): end-to-end Google Play and App Store Connect direct delivery preflight & upload flow across Python core (`mobile-release deliver`), Rust IPC (`direct_store_delivery.rs`), and Desktop UI (`DirectDeliveryPanel.tsx`) with `Capability::StoreUploads` (`#82`) and manual-public-release guardrails.
- **Safe in-app and CLI retained-data removal** (`#83`): `Settings → Remove app data` and `mrk remove-data` preview and delete account-scoped data and credential entries across macOS, Linux, and Windows.
- **Darwinkit `v1.2.5`, `ui-test-actions v5.9.0`, & macOS 15 Intel verification** (`#29`, `#41`, `#42`, `#43`, `#90`): upgraded all macOS-on-Linux and reusable iOS workflows to `ios-linux/darwinkit@v1.2.5` (`d2a54a0b2b9c3f6f09b22bc6617dc8d45e6e9a79`) and all 3-OS UI audit workflows/tools to `ui-test-actions@v5.9.0` (`08b217d7d09cf1504d99a7dc920212b2a0a669c5`).
- **Desktop version single source of truth & security review** (`#27`, `#28`, `#30`, `#81`): unified `desktop/tools/desktop_version.py`, zero pre-release wording in shipping UI/packaging, `#81` elevated allowlist tests, and [docs/security/security-review-0.2.15.md](docs/security/security-review-0.2.15.md).

### Hardened (Whole-Repo Audit)

- **Core release engine & Fastlane:** prevented Google Play track overwrite in direct delivery (preserves unrelated releases, validates edits, rejects duplicate `versionCode`, verifies upload SHA-256 readback, never blindly deletes edits on ambiguous commit), fail-closed unimplemented ASC `ipa-build-upload`, added durable `0600` confirmation digest replay fence, enforced `autoNotifyEnabled: false` before TestFlight beta group assignment, fail-closed missing signer fingerprints in Android/iOS validators, eliminated Groovy string interpolation in discovery, fixed Mach-O 4-byte short reads, removed infinite sliding TTL in `asc_transport.py`, and hardened Fastlane `apple_production.rb`/`Fastfile` state-machine resets and bounded non-symlink file reads.
- **Desktop native, auth (`#71`), and cross-OS packaging:** zeroized GitHub OAuth device codes/tokens, fixed sign-out lockout, moved direct delivery IPC off the Tauri async runtime with symlink-safe opens, wired OS keyring cleanup into `mrk remove-data` with fail-closed reporting, fixed Windows MajorUpgrade runtime-manifest deadlock and 4096-byte pipe cliff in `transaction.cpp`, hardened `windows_vault.rs` atomic `MoveFileExW` + zero-scrub, upgraded `Invoke-WindowsAuthenticodeSign.ps1` to HTTPS timestamp + ephemeral cert import, added RPM `%post` runtime publication and SVG icons across Linux packages, expanded Debian 13/Manjaro/Arch/CachyOS/Fedora support, and lowered macOS 15 observer guards from `== 26` to `>= 15`.
- **Desktop UI, accessibility & CI:** removed duplicate disabled `GitHubDeviceConnection` UI, fixed `StoreConsole` auth-mode controller teardown, removed placeholder `1234567890` App Store ID, hardened all native `<dialog>` components and `MutationDialog` focus traps, added RTL tab arrow handling, bumped dark-mode border contrast and sub-11px shell typography, gated macOS signing artifact uploads on wipe+guard success with archive member scanning, made Windows N-1 upgrade CI self-healing, and expanded 3-OS live visual QA to 100% of screens, tabs, and modals.

### Performance

- **Core, IPC, artifact, and Build Tools UI optimization campaign** (`PR #141`, tracked by `perf-benchmark.yml`):
  - Mach-O zero-padding verification (`macho.py`): **31.90 ms → 0.62 ms (51.5× faster)** via `memoryview` `memcmp`.
  - Python API cold boot (`api/__init__.py`): **152.76 ms → 38.71–47.36 ms (3.2×–3.95× faster)** via lazy PEP 562 exports.
  - Project discovery walk (`discovery.py`): single-pass pruned `os.walk` (**0.79 ms** across 12,000 ignored files).
  - Build Tools panel (`ProgressiveDisclosure.tsx`): latched lazy-mount reduced initial DOM nodes **562 → 82 (-85.4%)**, interactive accessibility nodes **71 → 14 (-80.3%)**, and initial HTML payload **40,045 → 7,708 bytes (-80.8%)**.
  - Streaming SHA-256 (`hashlib.file_digest`), buffered ZIP central-directory reads, 128 KiB Android integrity reads, and stack hex encoding in `installed_runtime_macos.rs`.

## Unreleased

### Added

- v0.3 two-phase Store operations: strict immutable intents are attested and retained before
  mutation; final evidence retains original authorization, raw readback, predecessor proofs and
  actual producer run/attempt/job inventories. Candidate schema v2, receipt schema v3 and intent
  schema v1 intentionally reject earlier evidence rather than silently migrating it.
- Read-only recovery resolution, 90-day original handoffs/intents, explicit `recovery_run_id`, and
  per-platform evidence references for partial Android/iOS success. Complete authenticated finals
  are reused unchanged without Store access, binary retention, new attestations or replacement
  uploads. Incomplete operations never rebuild, re-sign or allocate new versions.
- Resource-granular Google Play and Apple reconciliation, private-review HMAC commitments,
  bounded Apple asset handling and explicit new operator grants for ambiguous uploads/creates.
  Before/target/readback checks preserve unrelated Store state and the manual-public-release boundary.
- Current iOS upload eligibility immediately before every Transporter dispatch; authenticated
  original validation remains usable to reconcile already accepted builds after signing expiry.
- Credential-free actual-lane cross-language contracts, failure-injection and workflow lifecycle
  tests, plus recovery/credential/upgrade documentation.
- Persistent native-active signing crash/recovery verification with independent
  fictional ownership, bounded Linux/macOS source/wheel shards, and mandatory
  cross-cell reconciliation of actual executions, including partial CI reruns.

### Fixed

- Serialize local signed-iOS preflight across an entire macOS account, before
  credential/application work. Journal original ownership before native dispatch,
  preserve unrelated keychain/profile state, contain owned synchronous workers
  and add explicit locked status/recovery with resumable terminal cleanup. Borrow
  exact signal guards and relinquish inherited fork/GC resources, including late
  handle handoffs. Preserve fatal resource/handler failures across manual recovery,
  independent cleanup and cancellation; retain original pending ownership without
  replaying ambiguous work. Bind profile bytes, actual read identity and complete
  observed metadata through admission/terminal recovery; preserve per-name conflicts
  across cleanup owners without implicit retry, including ambiguous setup-stage
  inspection/removal. Keep EEXIST borrowed cleanup role-exclusive. Account signing
  and outer project build-input recovery remain distinct ownership protocols.
- Own the complete outer build-input lifetime, including temporary service-file
  replacement, cancellation-safe independent cleanup and exact-session recovery.
  Preserve intervening project changes and retain ambiguous resource state without
  automatic replay or broad deletion.
- Revalidate the exact selected Android/iOS Firebase client bytes before build-input
  publication; a previous validation cannot authorize a subsequently replaced client.
- Keep private Store staging ancestry compatible from preparation through later
  evidence publication, and emit CI completion only after the outer owner exits.
- Reject nondefault `init --apply` configuration destinations before changing the
  project because generated workflow callers use `release/mobile-release.json`.
- Require actual successful HEAD, tree and clean-status observations for fresh source
  authority. Dispatch metadata cannot substitute for an unavailable checkout read;
  authenticated historical recovery keeps its original source identity.
- Support only macOS's checked system-owned `/tmp` and `/var` aliases when reading
  external inputs. Retain descriptor-bound ancestry, private-file and terminal
  identity checks; lower symbolic links and ambiguous cleanup still fail closed.
- Require complete retained-symbol coverage for every installed native slice under
  `retain` or `required`, including nested code. Reject duplicate, missing and
  unrecognized DWARF identities while preserving exact artifact correspondence.
- Retain application-private publication and Store-lane resource ownership through
  cancellation and terminal cleanup. Keep synchronous Play metadata helpers within
  the guarded edit lifetime; no public release or automatic Store retry is added.
- Authenticate both provisioning-profile CMS signatures and the exact production
  Apple iOS profile issuer under pinned public roots, with offline native policy,
  isolated bounded workers, cancellation containment and exact-byte no-clobber
  local installation. Add required credential-free macOS/installed-wheel gates;
  retain original accepted-candidate recovery. Atomic installation alone is not
  the account lifetime lease provided by the separate local-signing correction.
- Compare every iOS signed entitlement with its own modern DER profile grants using
  strict typed subsets and capability-specific wildcards. Inspect every native slice,
  reject profileless nested claims, malformed/duplicate encodings and stale certificate
  outputs; retain historical accepted-build recovery. Independent Apple profile
  issuer authentication is an additional gate; content comparison alone is not authority.
- Validate complete original binary plist structure before conversion; reject unsupported
  integer/date precision and overlong XML references, and preserve real signed zero in
  archive/IPA resource comparisons without rewriting artifacts.
- Make `init --apply` recoverable across all configuration, caller, metadata and ignore writes,
  including forced replacements. Stage complete output before installation, restore original
  inodes on precommit rollback, serialize cooperating commands, reject path aliases, and preserve
  existing metadata/ignore bytes. Add explicit `init --recover` for interrupted transactions;
  committed cleanup never rewrites destinations. Require local Linux/macOS filesystem semantics
  for mutation, leaving preview portable; document private-state retention and conflict handling.
- Require and correlate iOS IPA/archive native images, typed bundle metadata, resources and every
  present retained dSYM on private snapshots before candidate authorization. Bind archive/symbol
  hashes at execution, reject source-path ABA/substitution, and disable export stripping/thinning.
  Preserve signature-only changes and authenticated historical recovery. Complete
  retained-symbol coverage is additionally enforced according to the configured policy.
- Require bounded, reviewed Android release notes for every configured locale before candidate
  creation and production preparation. Generate an owner-completed default stub, bind exact raw
  text to the production intent, and use immutable validated notes in Supply workers without
  changing unrelated historical releases or retry/reconciliation behavior.
- Replace Supply's destructive one-release Google Play track writes with a guarded adapter that
  preserves every unrelated release, validates the complete source/destination state before
  commit, commits once without transport retries, and verifies the exact committed state through a
  fresh edit while allowing only Play's documented target-only source deactivation.
- Bind Store receipts to explicit mutation/reconciliation/observation outcomes and complete
  Play track-state relationships; v0.3 also binds original operation authority and raw observations.
- Retain a private per-attempt Play state journal after Google credentials are removed so an
  ambiguous or post-commit failure can be investigated without exposing credentials or binaries.

## 0.1.3 - 2026-08-22

### Fixed

- Restrict every GitHub OIDC-generated Google ADC file to owner-only mode `0600` before the shared
  private-credential validator or a Play Store adapter can read it, while retaining bounded-path,
  non-symlink, and unconditional-cleanup checks.

## 0.1.2 - 2026-08-21

### Fixed

- Canonicalize the final signed AAB with `jarsigner` so strict verification sees the same signed entries through both JAR stream and central-directory readers.

## 0.1.1 - 2026-08-21

### Fixed

- Query effective Android Debug application IDs through the modern Android Components API while retaining the legacy variant fallback.

## 0.1.0 - 2026-08-21

### Added

- Strict project, immutable candidate, and Store-receipt schemas.
- Sanitized configuration and evidence fixtures.
- Local discovery, credential inventory, preflight, artifact validation, and evidence contracts.
- Reusable preflight, candidate, external-testing, and production-submission workflow contracts.
- Pinned Fastlane boundary for Store upload, promotion, submission, and readback.
- Integration, credential, lifecycle, troubleshooting, security, and upgrade documentation.

### Safety defaults

- One committed cross-platform version/build source.
- Build once and promote exact Store build IDs.
- Separate Debug and canonical Store identities.
- Google production ends as a non-served draft.
- App Store production ends at review submission with automatic release disabled.
- Public release remains a manual Store-console decision.
- TestFlight production eligibility requires an externally assigned build read back as available to testers; pending Beta Review evidence cannot authorize production.
- App Store production reruns adopt only the exact already-submitted manual-release build and refuse ambiguous partial state.
- Candidate Store gates, application build/signing, and Store upload/evidence run as separate jobs;
  application code never shares a job with Store credentials or OIDC authority.
- Fixed-name same-run candidate handoffs are artifact-digest/checksum bound and independently
  revalidated for final identity and signature before upload.
- Candidate artifacts retain the exact manifest-bound metadata archive and signing/project-check validation report.
- Tooling repository ownership is a consumer input; the reusable core has no personal GitHub
  coordinate and binds itself through GitHub's resolved reusable-workflow repository/SHA context.
- Promotion verifies predecessor workflow identity, exact head SHA, and successful completion before
  consuming uploaded evidence.
- Project initialization safely ensures generated `.mobile-release/` state is ignored without
  replacing an existing root `.gitignore`.
- Candidate mutation credentials are acquired only by the Store job after the signed handoff and
  never coexist with a Gradle, Xcode, or project-check invocation.
- Every reusable job aborts its steps when `runner.environment` is not `github-hosted`, with an
  explicit activation prerequisite that administrators prevent self-hosted runners from being
  eligible for the pinned labels because the first-step guard is not a scheduling boundary.
- Python safe-path mode prevents application-owned packages from shadowing the pinned shared CLI.
- `symbols.policy: retain` validates and retains exact dSYMs; automated third-party symbol upload is
  intentionally absent, and `required` blocks as an activation sentinel.
