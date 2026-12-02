# Cross-platform Phase 2 roadmap

**As of 2026-12-02, Desktop 0.2.13 is on hold for publication.** Its validation media target Apple Silicon on macOS 26. Windows, Linux, Intel and macOS 15 each require implementation and installed acceptance on their target systems.

Scope includes shared GitHub device and PAT sign-in ([#70], [#71]); macOS 15/Intel ([#72], [#73], [#84]); Windows x64 MSI, Authenticode,
credential vault, installed CLI and Android build ([#31]–[#39], [#80], [#81]);
Linux Debian/RPM/other distro packaging, Secret Service, Btrfs/kernel admission,
local Android build ([#40]–[#44], [#74]–[#78], [#89]).

The owner decision recorded in closed [#19] requires **complete functionality on
Windows, macOS and Linux**, with no intentionally reduced or read-only platform
edition. It sets Windows 11 x64; macOS 15+ on Apple Silicon and Intel; and the
widest practical Linux distribution support. Existing Windows/Linux read-only or
closed surfaces are therefore implementation gaps, not an approved reduced
scope. [Issue #19 decision](https://github.com/Apdelrahman1911/mobile-release-kit/issues/19)

## 1. How to read the evidence

Issue states and run conclusions were read from the public tracker on 2026-12-02
and can change. The repository already distinguishes evidence classes; this
roadmap keeps them separate:

| Class | What it proves | What it does not prove |
| --- | --- | --- |
| Source/build check | The selected source compiles and its library/protocol tests pass | Installability, packaging, native IPC, or installed user journeys |
| Hosted candidate run | The named workflow ran its packaged/installed smoke cases on the named commit | Production artifact eligibility, signing, real hardware, or broader OS/distro support |
| Signed/production artifact | Exact bytes passed signing, notarization, attestation, hashes and scoped installed checks | A different OS, architecture or feature set |
| Physical acceptance | A real user machine completed the named checklist | Untested platforms or features |
| Issue research | A documented assessment or design decision | Installation or functional qualification |

The authoritative current scope is explicit: “Supported release currently
**Apple Silicon only, macOS 26.0+**. Linux, Windows and Intel CI prove
source/build suite for their selected jobs. Installed Intel/macOS 15 support and
other binary publication are separately open.” [TEST-MATRIX.md](../TEST-MATRIX.md#L39)
The backlog already keeps these efforts independent of the Apple Silicon draft.
[REMAINING-WORK.md](../REMAINING-WORK.md#L175) macOS-specific defects and
exclusions remain in [KNOWN-ISSUES.md](../KNOWN-ISSUES.md) and are not
reclassified by this roadmap.

### Branch verification on `qualification/0213-continuation`

Source and line references below use `a08eee24`. The packaging changes in `fdae6c46` and `c06f44ed` are merged. These local checks used that source on macOS. The installed runs in §8 identify their own, earlier commits.

| Track | Verification on this tree |
| --- | --- |
| Debian and RPM | **251 tests run, 249 passed, 2 Linux xattr checks skipped on macOS.** Under `tests/desktop/`, [test_linux_packaging_phase2.py](../tests/desktop/test_linux_packaging_phase2.py#L19) covers Debian version/control, host admission, AppStream, maintainer scripts and the fail-closed RPM template (6). The other suites are `test_ubuntu_assembly.py` (6), `test_ubuntu_deb_staging.py` (6), `test_ubuntu_lifecycle_source_pins.py` (4), `test_ubuntu_publication_ci.py` (23), `test_ubuntu_publication_lifecycle.py` (195) and `test_ubuntu_workflow_source.py` (11). |
| Windows | **36 passed** in [test_windows_packaging_phase2.py](../tests/desktop/test_windows_packaging_phase2.py#L26) (2) and [test_windows_msi_preparation.py](../tests/desktop/test_windows_msi_preparation.py#L24) (34). They exercise package identity, machine-owned uninstall scope and inert MSI inputs built from the existing roster. |
| GitHub | **47 passed** in [github-device-connection.test.mjs](../desktop/tests/github-device-connection.test.mjs) (18) and [github-connection.test.mjs](../desktop/tests/github-connection.test.mjs) (29). These exercise controller and protocol behavior with test bindings. |
| macOS | **2 focused staging tests passed** for [per-target release selection](../tests/desktop/test_macos_installed_staging.py#L13007) and [manifest digest and bootstrap inventory](../tests/desktop/test_macos_installed_staging.py#L13066). Both architectures use the current dashboard scripts. |

The Ubuntu publisher now checks the current Desktop version and the seven local Cargo package paths. Its supplier notice inventory and the workflow's lifecycle-entry digest were refreshed alongside the pinned core sources. Rebuild and install the resulting DEB on Ubuntu x86_64 to qualify those inputs. Fedora/RHEL payload staging still stops at `%install`. [Cargo admission](../desktop/tools/ci_ubuntu_publication.py#L1772) · [Notice inputs](../desktop/packaging/debian/native-notices/inputs.json) · [Core pins](../desktop/tools/ubuntu_publication_lifecycle.py#L2272) · [Workflow digest](../.github/workflows/desktop-ubuntu-publication.yml#L72) · [RPM build gate](../desktop/packaging/rpm/mobile-release-kit-desktop.spec.in#L15)

## 2. Current disposition at a glance

| Platform / target | Tracked implementation | Most relevant current evidence | Not established | Open work |
| --- | --- | --- | --- | --- |
| macOS 26 Apple Silicon | Signed installer, remover, bundled runtime, installed `mrk` | Signed 0.2.13 validation candidate, hashes and attestations | Final physical acceptance; publication | Separate 0.2.13 gate, not this roadmap |
| macOS 15 | Declared minimum and runtime gate are still 26.0 | None on macOS 15 | Install/use on macOS 15 | [#72], [#84] |
| macOS Intel | Intel compile/staging inputs and preview path exist | Intel source/build jobs; fixed Intel DATA selection | Signed production Intel package; installed Intel use | [#73], [#61] |
| Windows x64 | Native SYSTEM transaction owner, WiX assembly, installed smoke, passive profile | Candidate-branch lifecycle and installed-app smoke using a validation transform | Ordinary production MSI; signing; installed features; CLI; elevated mode | [#31]–[#39], [#80], [#81] |
| Linux Ubuntu 24.04 amd64 | Runtime publisher, Debian assembly, install cases, installed smoke | Candidate-branch `0.2.0-1` DEB build/install/launch/remove | Production metadata; upgrade/purge; Secret Service; Btrfs; local Android; CLI | [#40]–[#44] |
| Linux other distros | Fedora/RHEL x86_64 spec metadata | #74 research and source-level RPM template checks | Every install/use claim outside Ubuntu 24.04 | [#74]–[#77], [#89] |
| Cross-platform source | Desktop CI matrix | Run [46378388428](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428) on `61f6a0ce`: Linux, Windows, macOS ARM and macOS Intel jobs passed | Any package/install claim | [#26] |

**Do not infer readiness from the green cross-platform source matrix.** That run
executes library tests and one embedded-frontend shell build per native target;
it does not build or install the Windows MSI or Linux DEB. [desktop-ci.yml](../.github/workflows/desktop-ci.yml#L203)

### GitHub Device Flow and optional PAT ([#70], [#71])

1. **Register the app.** The owner enables device flow on the GitHub App, chooses repository permissions and supplies its public client ID and a test installation. The Rust source currently sets `CLIENT_ID = None`. The worker requests the OAuth `repo` scope and its decoder expects an OAuth-style token response. Align request, consent text and response handling with the registered App's permission and token-expiry policy. Keep the client ID and verification URL build-controlled. [Rust configuration](../desktop/src-tauri/src/github_device_protocol.rs#L12) · [Worker protocol](../src/mobile_release/github_device_protocol.py#L154)
2. **Wire each installed runtime.** Preserve the controller’s explicit start, browser-open, check and cancel actions. The device runtime checks macOS bindings today. Add verified Windows/Linux runtime and browser adapters, with the same project, repository and operation binding. PAT entry already performs a single native handoff and clears the field. Update the current session-only UX when adding vault-backed retention. Store retained credentials only in the qualified Keychain, Windows vault (#37) or Secret Service (#43). Keep tokens out of status replies, logs, fixtures and project files. [Device controller](../desktop/src/githubDeviceConnectionController.ts#L22) · [Installed gate](../desktop/src-tauri/src/runtime.rs#L2033) · [PAT form](../desktop/src/components/GitHubConnection.tsx#L75) · [Native PAT entry](../desktop/src-tauri/src/asset_session.rs#L4738)
3. **Exit gate.** On installed macOS, Windows 11 x64 and Linux x86_64, use both methods to verify the selected account and repository. Exercise pending/slow-down, denial, expiry, cancellation, changed project, insufficient permissions and locked vault. Verify disconnect and restart behavior against the chosen retention policy, inspect redacted diagnostics, and record the build and platform for each method. [Acceptance scope](release/AGENT-ASSIGNMENTS.md#L785)

## 3. macOS 15 and Intel

### 3.1 macOS 15 ([#72], [#84])

**Implementation in the tracked tree**

- The declared app minimum is still `26.0` in the Tauri macOS overlay
  ([tauri.macos.conf.json](../desktop/src-tauri/tauri.macos.conf.json#L7)), both
  installed plists ([Info.plist](../desktop/macos-installed-inputs/Info.plist#L15),
  [EntryInfo.plist](../desktop/macos-installed-inputs/EntryInfo.plist#L15)), the
  launcher plist
  ([Info.plist](../desktop/native/macos-applications-launcher/Info.plist#L15)),
  the normal UI plist
  ([engineering-main-app.plist](../desktop/native/macos-normal-ui/engineering-main-app.plist#L12))
  and the Xcode project
  ([project.pbxproj](../desktop/native/macos-normal-ui/MRKNormalAppUI.xcodeproj/project.pbxproj#L58)).
- Installer product gates still require 26.0 in
  [Distribution.xml](../desktop/macos-installed-inputs/Distribution.xml#L10) and
  the Xcode setup package
  ([Distribution.xml](../desktop/macos-xcode-setup-inputs/Distribution.xml#L7)).
- Native compilation still passes `-mmacosx-version-min=26.0` in the installed
  native build ([build.rs](../desktop/native/macos-installed-native/build.rs#L245))
  and both helper build scripts
  ([macos-android-register/build.rs](../desktop/helpers/macos-android-register/build.rs#L17),
  [macos-desktop-image/build.rs](../desktop/helpers/macos-desktop-image/build.rs#L12)).
- The runtime platform gate still requires a product major version of at least
  26 (`major >= 26`) in
  [native.m](../desktop/native/macos-installed-native/src/native.m#L98), and the
  installed entry facade calls that gate before proceeding
  ([resident_facade.c](../desktop/native/macos-installed-entry/resident_facade.c#L240)).
  The same file still uses `RENAME_RESOLVE_BENEATH`
  ([native.m](../desktop/native/macos-installed-native/src/native.m#L424)), which
  the #72 inventory identified as the one API change required for 15.0.
- CI enforces the same deployment target: Desktop CI exports
  `MACOSX_DEPLOYMENT_TARGET=26.0`
  ([desktop-ci.yml](../.github/workflows/desktop-ci.yml#L200)), and the packaged
  macOS workflow sets it at job and script level, for example
  [desktop-macos-installed.yml](../.github/workflows/desktop-macos-installed.yml#L295).
- The current release guide scopes 0.2.13 to Apple Silicon/macOS 26 and explicitly
  places Intel, earlier macOS and Windows/Linux outside the release’s
  qualification ([macos-install-update-remove.md](../desktop/packaging/macos-install-update-remove.md#L3)).
  The signed candidate is `aarch64-apple-darwin` only
  ([RELEASE-0213-STATUS.md](../RELEASE-0213-STATUS.md#L5)).

**Remaining gaps**

- Lower every bundle/package/build/workflow minimum from 26.0 to 15.0, including
  the installed, entry, launcher, normal-UI, Store/CPython, Android-helper and
  verifier paths inventoried in [#72].
- Replace the 26-major runtime gate with the reviewed 15+ predicate and complete
  the availability/API changes, including the `RENAME_RESOLVE_BENEATH` case.
- Add macOS 15 hosted/VM coverage and the packaging/CI host gates. The Desktop CI matrix currently selects macOS 26 for both architectures.
- Keep the Xcode distinction explicit: the #72 inventory notes that pinned Xcode
  26.3 needs macOS 15.6, while the app target is macOS 15.0. iOS build/sign
  capability must therefore be detected separately ([#90]) rather than inferred
  from the macOS minimum.
- [#84] is the real install/use acceptance gate and is blocked by [#72] and
  [#57]. It has not started; #72’s hosted evidence is a prerequisite, not a
  substitute for an interactive macOS 15 desktop run.

**Qualification evidence**

There is no tracked macOS 15 install, launch, feature, upgrade or uninstall
receipt. The current 0.2.13 release ledger is macOS 26 Apple Silicon only;
historical Intel trials and preview artifacts are not current production
qualification. The macOS 15 claim remains unsupported until #72 is implemented
and #84 runs on a real or faithful macOS 15 system.

**External prerequisites**

A macOS 15 machine or VM and owner/operator participation for #84; the unified
candidate from #57; the owner device/account inventory from [#24].

**Sequence**

`#72 (minimums/API/runtime gate/CI) → #57 unified candidate → #84 macOS 15
acceptance`. #90 capability detection should land with the Xcode/minimum work so
unsupported iOS features are not exposed on a supported macOS 15 host.

For #72, change the staged CPython minimum and final plist verifier alongside the declarations above. On macOS 15 exercise the state-file swap with both original files held, atomic exchange and symlink refusal. Verify each bundled Mach-O deployment minimum and run fresh install, upgrade, launch and removal on 15 and 26. Record host OS, CPU and package hash. [CPython lock](../desktop/tools/stage_macos_installed.py#L1116) · [Bundle verifier](../desktop/tools/stage_macos_installed.py#L3737) · [Native state swap](../desktop/native/macos-installed-native/src/native.m#L395)

### 3.2 macOS Intel ([#73], [#61])

**Implementation in the tracked tree**

- Intel build inputs exist:
  [build-release-intel.json](../desktop/macos-installed-inputs/build-release-intel.json)
  pins package version `0.2.13` and release `macos26-x86_64-desktop-19`.
- Desktop CI has a `macos-26-intel` matrix job and a separate
  `macos-intel` selection
  ([desktop-ci.yml](../.github/workflows/desktop-ci.yml#L167)).
- The component workflow has an Intel “resident release build without signing”
  job ([desktop-macos-components.yml](../.github/workflows/desktop-macos-components.yml#L138)).
- The installed candidate workflow accepts both `aarch64-apple-darwin` and
  `x86_64-apple-darwin` as a target input
  ([desktop-macos-installed.yml](../.github/workflows/desktop-macos-installed.yml#L49)),
  and the preview guide describes separate Apple Silicon and Intel packages
  ([macos-preview.md](../desktop/packaging/macos-preview.md#L10)).
- Local source tests read both 0.2.13 release inputs, reject cross-target release
  prefixes and check the current bootstrap inventory, including
  `asc_dashboard_bootstrap.py` and `play_dashboard_bootstrap.py`. The scripts
  are shared Python inputs. The target map selects separate release files, runner
  architectures and Mach-O CPU types. [Platform map](../desktop/macos-installed-inputs/platforms-v1.json)
- Intel-specific source-slot workflow exists, but its own job name states
  “Fixed Intel DATA selection (not installed or supplier qualification)”
  ([desktop-macos-intel-source-slots.yml](../.github/workflows/desktop-macos-intel-source-slots.yml#L33)).

**Remaining gaps**

- The protected production path is still ARM-only: main-release preflight/build,
  local desktop carrier, attestation and update-parts main-release gates require
  `aarch64-apple-darwin`
  ([desktop-macos-installed.yml](../.github/workflows/desktop-macos-installed.yml#L3649),
  [local carrier](../.github/workflows/desktop-macos-installed.yml#L3662),
  [attestation](../.github/workflows/desktop-macos-installed.yml#L3673),
  [update parts](../.github/workflows/desktop-macos-installed.yml#L3700)).
- 0.2.13’s signed distributable and release notes are Apple Silicon only. Intel
  preview/compile artifacts do not establish a production Intel package.
- No tracked installed Intel acceptance exists for the production 0.2.13
  package, installer, remover, helper, runtime or `mrk`. [#61] is the
  acceptance issue.
- #73 requires the production artifact decision (universal or separate Intel
  package), signing/notarization, architecture/`lipo` evidence and installed
  verification on an Intel host.

**Qualification evidence**

- Run [46378388428](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428)
  passed the `macos-26-intel` Desktop CI job on `61f6a0ce`; this is source/build
  only.
- Run [37957086412](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/37957086412)
  passed the Intel fixed-DATA source-slot workflow at `49298d94…`; the workflow
  explicitly says it is not installed or supplier qualification.
- The component “resident-compile” job is measurement without signing. None of
  these are an installed Intel package receipt.

**External prerequisites**

An Intel Mac or hosted Intel runner for installed acceptance; Apple
Developer ID/notary access for the Intel package; #57 candidate; #24 device
confirmation.

**Sequence**

`#72 shared deployment-target/API work → #73 production Intel package →
#61 installed Intel acceptance`. Issue #73’s recorded blocker is [#26]; #61 is
also blocked by #57. Coordinate #72 and #73 so the Intel package does not ship a
different minimum or API set from ARM.

For #73, stage Intel from the current x86_64 supplier inputs, retain the target check on historical inputs and bind each production carrier, attestation and update to its own target and digest. On an Intel Mac inspect the slices of the app, helpers and bundled Python, verify Developer ID signatures, notarization and stapled tickets, then install, run the app and CLI, upgrade and remove that same package. [Target map](../desktop/macos-installed-inputs/platforms-v1.json#L12) · [Supplier selection](../desktop/tools/stage_macos_installed.py#L2283)

## 4. Windows x64

### 4.1 Implementation in the tracked tree

- A Windows-native installed-runtime crate exists, with documented original
  handle custody, token/DACL inspection, project read facts, publication and
  qualification contracts. Its README is explicit that it is “not a complete
  installed-runtime adapter, capability, QualifiedRuntime, command builder, or
  process-creation API” and that it does not enable the Windows profile, Save,
  COM or UI integration
  ([README.md](../desktop/native/windows-installed-native/README.md#L3)).
- The installer is a real native SYSTEM transaction design: a deferred,
  nonimpersonating custom action guards before `ProcessComponents`, publishes
  after `InstallFiles`, and a separate validation transform removes the
  test-only launch block for lifecycle cases
  ([build_windows_transaction.py](../desktop/tools/build_windows_transaction.py#L150),
  [create_windows_validation_transform.py](../desktop/tools/create_windows_validation_transform.py#L2)).
- The workflow binds an exact push, run attempt, repository, workflow SHA and
  source tree, builds the shell and runtime publisher, creates the
  `NONSHIPPING` MSI and runs ten isolated SYSTEM lifecycle cases plus an
  installed-app smoke
  ([windows-installer-native-transaction.yml](../.github/workflows/windows-installer-native-transaction.yml#L100)).
- The current runtime preparer includes the Play and App Store Connect dashboard
  bootstraps. Both are absent from the native publisher's fixed 65-file roster.
  The producer checks the prepared paths before compiling the publisher or shell.
  Bringing the roster, loader and native transaction into agreement is a
  prerequisite for building the 0.2.13 MSI. [Publisher roster](../desktop/native/windows-installed-native/src/publication.rs)
- Before generating the disposable transform, the producer now checks the
  compiled MSI property table against its bound product version, product code,
  upgrade family, manufacturer, product name and per-machine scope. It also
  verifies the NONSHIPPING launch refusal. A production signing run still needs
  verified, timestamped publisher binaries before hashing, followed by signing
  and verifying the final MSI under [#22] and [#32]. [Property checks](../desktop/tools/create_windows_validation_transform.py)
- The installed Windows profile exposes the passive six-method surface
  `capabilities`, `catalog`, `project.snapshot`, `config.validate`,
  `config.suggest` and `config.preview`, plus `credentials.assess` only when the
  original installed session is present
  ([runtime_windows_version.rs](../desktop/src-tauri/src/runtime_windows_version.rs#L179),
  [runtime.rs](../desktop/src-tauri/src/runtime.rs#L1571)). It does not expose
  save, vault, GitHub, diagnostics or Android operations.
- Native security facts admit only an ordinary non-elevated primary token with
  medium integrity, deny-only trusted groups and no unapproved privileges
  ([security.rs](../desktop/native/windows-installed-native/src/security.rs#L245)).

**#31 roster reconciliation.** Add the two [prepared dashboard scripts](../desktop/tools/prepare_runtime.py#L94) in sorted order to the [publisher roster](../desktop/native/windows-installed-native/src/publication.rs#L15) and [loader requirements](../desktop/src-tauri/src/runtime_windows_version.rs#L11). This gives 67 runtime files including the manifest, and 69 MSI inputs including shell and publisher. The manifest's zero-based ordinal moves from 23 to 24. Bind that ordinal and all copy, seal, readback and diagnostic bounds to the reviewed roster in both the [native publisher](../desktop/native/windows-installed-native/src/publication.rs#L1147) and [safe publisher](../desktop/src-tauri/src/runtime_publication_windows.rs#L130).

Update the [MSI roster parser and traversal caps](../desktop/tools/prepare_windows_msi.py#L234), [generated C++ array](../desktop/tools/build_windows_transaction.py#L33) and [WiX fixture counts](../tests/desktop/test_windows_msi_preparation.py#L49) together. Keep exact path, size and hash equality in the [pre-build comparison](../desktop/tools/prepare_windows_transaction_run.py#L115) and [native transaction](../desktop/packaging/windows/native-transaction/transaction.cpp#L175). Gate on missing, extra and modified files refusing, followed by all ten SYSTEM lifecycle cases and installed smoke on Windows x64. A shipping receipt also requires the ordinary MSI path, timestamped Authenticode under #22/#32 and an installed N-1 upgrade with retained data.

### 4.2 Remaining gaps by issue

| Issue | Current gap |
| --- | --- |
| [#31] Production MSI | The generated package still has `LaunchCondition 0` with “NONSHIPPING” text ([prepare_windows_msi.py](../desktop/tools/prepare_windows_msi.py#L326)); `--build` still refuses qualification ([same](../desktop/tools/prepare_windows_msi.py#L389)). The tested MSI is renamed `MobileReleaseKit-NONSHIPPING.msi` and installed only through `DISPOSABLE-VALIDATION-ONLY.mst`. |
| [#32] Authenticode | No signing step exists in the Windows workflow. The build binds hashes before packaging; signing would have to preserve that ordering. External identity is [#22], protected environment is [#52]. |
| [#33] Project selection/engine | `project.snapshot` is admitted, but the installed-app smoke only installs, launches, observes text/screenshot, closes, reopens and uninstalls ([Invoke-InstalledAppSmoke.ps1](../desktop/packaging/windows/Invoke-InstalledAppSmoke.ps1#L4)). It does not select a fixture project or read engine-backed data. |
| [#34] Upgrade/repair/data | The lifecycle `msi` case exercises install, repair, uninstall and reinstall of the *same* build. There is no N-1 install, user-data seed, upgrade and preservation case. Data lives under the user’s Local AppData; no tracked upgrade receipt exists. |
| [#35] Visible startup refusal | `startup_refusal` still writes fixed text through `diagnostic()` to stderr ([shell_windows.rs](../desktop/src-tauri/src/shell_windows.rs#L363)). The GUI-subsystem executable has no message box, so the user may see nothing. |
| [#36] Save/edit paths | The installed profile has no `config.save`, version edit, metadata text/image save or edit-owner path. It remains read-only drafting. |
| [#37] Credential vault | Windows selects the closed vault module ([asset_session.rs](../desktop/src-tauri/src/asset_session.rs#L112)); the closed module is an uninhabited capability surface, not a store ([asset_session_vault_windows_closed.rs](../desktop/src-tauri/src/asset_session_vault_windows_closed.rs#L1)). No DPAPI/Credential Manager implementation is present in tracked sources. |
| [#38] GitHub connection/workflow | The installed profile does not expose GitHub auth, repository, workflow or release methods; the passive surface above is the only exposed family. |
| [#39] Diagnostics/Android | The installed profile does not expose environment diagnostics or Android build/sign. Windows falls through to `false` for the Android installed-runtime availability check ([runtime.rs](../desktop/src-tauri/src/runtime.rs#L1524)). |
| [#80] Installed `mrk` CLI | The MSI packages the Desktop shell and runtime publisher; the Windows packaging README says so explicitly ([README.md](../desktop/packaging/windows/README.md#L5)). The `mrk` Cargo binary exists but requires `installed-cli` ([Cargo.toml](../desktop/src-tauri/Cargo.toml#L33)); it is not built or installed by the Windows package. |
| [#81] Elevated mode | Token admission requires `elevated == 0` and default/limited elevation type ([security.rs](../desktop/native/windows-installed-native/src/security.rs#L245)). Elevated launches are refused; there is no user-controlled relaunch/elevated session. |

### 4.3 Qualification evidence

- Run [43743261196](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/43743261196)
  (run 34) completed successfully at `a224d81c51aaeb71180bff2bb145a6b64c4162a1`.
  The build job, all ten `lifecycle (…)` jobs and the `installed-app` job passed.
  This is the only successful Windows candidate lifecycle/installed-app run
  identified at this date.
- That run is **not** production qualification: it is on
  `verify/desktop-windows-installer-candidate-014`, uses the NONSHIPPING MSI and
  the disposable validation transform, has no signing step, and the installed
  smoke records `shippingQualified = $false`
  ([Invoke-InstalledAppSmoke.ps1](../desktop/packaging/windows/Invoke-InstalledAppSmoke.ps1#L118)).
- The current-main Desktop CI Windows job ([46378388428](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428))
  passed library tests and the shell build only. It is not an MSI or installed
  feature receipt.
- No tracked receipt establishes an ordinary production MSI install, a signed
  Windows artifact, project selection/engine readback, N-1 upgrade/data
  preservation, a Windows vault, GitHub/Android Windows operations, elevated
  mode or an installed Windows `mrk`.

### 4.4 External prerequisites

- [#22] owner-procured Authenticode identity usable from CI; [#52] protected
  signing environment.
- [#24] real Windows 11 x64 machine, test project and accounts; [#58] acceptance.
- System-managed WebView2 availability/distribution decision and the ordinary
  per-machine MSI prerequisites expected by #31.
- [#70]/[#71] registered GitHub App/device flow for the GitHub sign-in scope
  recorded in #19.

### 4.5 Sequence

The recorded dependency spine is
`#26 → #31 → #33 → #35 → #36 → #37 → #38/#39`.
[AGENT-ASSIGNMENTS.md](release/AGENT-ASSIGNMENTS.md#L154)

Recommended ordering:

1. **#31** production MSI and ordinary install path, keeping #32 signing hooks
   separate.
2. In parallel, resolve **#22** and **#52**, then **#32** sign the shell,
   publisher, custom-action DLL and MSI.
3. **#33** fixture project + engine readback, then **#35** visible refusal.
4. **#36** installed save/edit owner, then **#37** OS-backed vault, then
   **#38/#39** GitHub and diagnostics/Android.
5. **#34** N-1 upgrade/repair/uninstall/data preservation after #33/#35 (and
   #83 for user-data policy).
6. **#81** elevated mode after #35; **#80** Windows `mrk` after #31, with the
   Linux half after #44.
7. **#58** Windows 11 x64 real-machine acceptance after #57/#80/#81.

Do not treat the ten SYSTEM lifecycle cases as ordinary MSI acceptance. They are
designed to run through the validation transform while the shipping refusal is
preserved.

## 5. Linux

### 5.1 Implementation in the tracked tree

- The Ubuntu 24.04 amd64 packaging path exists but calls itself incomplete and
  “not a qualified desktop distribution”. It owns the non-elevated launcher,
  the Rust runtime publisher and an inert runtime input; it owns no user data
  under `/var/lib` ([README.md](../desktop/packaging/debian/README.md#L3)).
- The package manager invokes only the fixed publisher on `configure`
  ([postinst](../desktop/packaging/debian/postinst#L1)); `prerm`/`postrm` retain
  published versions and do not reclaim them
  ([prerm](../desktop/packaging/debian/prerm#L1),
  [postrm](../desktop/packaging/debian/postrm#L1)).
- The base installed runtime admits Linux x86_64 release strings from kernel 6.8
  onward, with the native mount/namespace/identity/inventory checks still
  required ([installed_runtime_data.rs](../desktop/src-tauri/src/installed_runtime_data.rs#L179)).
- Mount observation uses the reviewed `statmount` ABI through a read-only,
  target-gated crate ([linux-mount-observation/lib.rs](../desktop/native/linux-mount-observation/src/lib.rs#L1)).
- Preparation, build receipt, ELF dependency overrides, filename and installed
  version checks use the Desktop version plus Debian revision 1. Both Desktop
  manifests currently select `mobile-release-kit-desktop_0.2.13-1_amd64.deb`.
  Assembly admits Ubuntu 24.04 x86_64. [Package metadata](../desktop/tools/linux_package_metadata.py)
- The candidate workflow builds the DEB and runs eleven install-record cases
  plus an installed launch/close/reopen/remove smoke
  ([desktop-linux-installer-candidate.yml](../.github/workflows/desktop-linux-installer-candidate.yml#L80)).
- Linux source includes Secret Service/vault code:
  [vault_keyring_linux.rs](../desktop/src-tauri/src/vault_keyring_linux.rs#L1)
  and [vault_store_linux.rs](../desktop/src-tauri/src/vault_store_linux.rs#L1).
  The keyring module’s own header says endpoint/provider qualification and
  native qualification remain **OFF**.
- Linux source also includes an Android `LinuxX64` build profile
  ([android_build_protocol.rs](../desktop/src-tauri/src/android_build_protocol.rs#L380))
  and Linux Android toolchain custody
  ([android_toolchain.rs](../desktop/src-tauri/src/android_toolchain.rs#L233)).
  The previously exercised `0.2.0` DEB runtime is explicitly limited to the read-only passive
  family; configuration/workflow edits, GitHub, metadata/version writes,
  recovery, diagnostics and sessions remain closed on that runtime
  ([runtime.rs](../desktop/src-tauri/src/runtime.rs#L795)).

### 5.2 Remaining gaps by issue

| Issue | Current gap |
| --- | --- |
| [#40] Remove exact-kernel pin | The base runtime floor is 6.8+, but the installed feature profiles still compare the release string to `6.17.0-1022-azure` exactly; the file contains 46 occurrences, starting at [runtime.rs](../desktop/src-tauri/src/runtime.rs#L836). The user’s Ubuntu GA/HWE/cloud kernel and even the current CI kernel can still fall back to read-only drafting. |
| [#89] Btrfs/oo7/portable kernel | `protected_mount` accepts only ext4 or XFS ([installed_runtime_data.rs](../desktop/src-tauri/src/installed_runtime_data.rs#L101)); `parse_root_mount` maps only `ext4`/`xfs` and refuses other root filesystems ([same](../desktop/src-tauri/src/installed_runtime_data.rs#L344)). The Linux keyring provider still hashes one exact `/usr/bin/gnome-keyring-daemon` build plus its systemd unit/socket ([vault_keyring_linux.rs](../desktop/src-tauri/src/vault_keyring_linux.rs#L1920)); this is the provider-identity problem called out by #43/#89 (GNOME Keyring, oo7, KWallet). |
| [#43] Secret Service vault | Source files exist, but the keyring header says provider/native qualification remain off ([vault_keyring_linux.rs](../desktop/src-tauri/src/vault_keyring_linux.rs#L3)), and no installed Linux receipt covers initialize, import, replace, delete, restart, locked/unavailable keyring or a non-GNOME provider. |
| [#44] Production Debian metadata | Staging includes the project copyright under the binary package name and AppStream metadata linked to the installed launcher. The candidate maintainer mailbox still needs owner approval or replacement. Rebuild and inspect the DEB on Ubuntu and qualify the N-1 upgrade and purge before release. |
| [#41] Upgrade/remove/purge/data | The candidate matrix installs one build and runs install-record failure cases; there is no N-1 package, apt upgrade, remove/purge/reinstall preservation or package-database-state case. `prerm`/`postrm` intentionally retain published versions. |
| [#42] Installed save/workflow | The installed smoke only launches, closes, reopens and removes ([installed_app_smoke.py](../desktop/packaging/linux/installed_app_smoke.py#L1)). It does not execute configuration save, workflow apply or metadata save. |
| [#78] Linux Android build/sign | Linux protocol/toolchain scaffolding exists, but there is no installed Linux receipt for SDK/JDK discovery, Gradle build, signing through the Linux vault, export, cancellation or recovery. |
| [#74] Strategy/matrix | The research result is a GitHub issue comment, not a tracked repository matrix. It contains no installation evidence. Its 2026-11-16 assessment found Fedora/openSUSE blocked by Btrfs, kernel-string, pinned keyring and provider differences; OD-21 subsequently chose expanded support via #89 rather than accepting that limit. |
| [#75] RPM | Render the [spec template](../desktop/packaging/rpm/mobile-release-kit-desktop.spec.in) with `python3 desktop/tools/linux_package_metadata.py rpm-spec`. It declares x86_64, the project license, homepage and distribution release suffix. The build stops at payload staging. Fedora and RHEL each need a native dependency and bundled-license inventory, kernel/mount and publisher acceptance, and install, upgrade and erase tests with retained user data. |
| [#76] Other distro format | No `desktop/packaging/arch/**` or other format tree exists. The #74 research says Flatpak/AppImage cannot carry the privileged design; the chosen format and any documented exclusion are still needed. |
| [#77] Wider Debian family | The package and admission checks target Ubuntu 24.04 only; there are no Ubuntu 22.04/26.04 or Debian 12/13 jobs. `ubuntu_2404` still requires `ID=ubuntu` and `VERSION_ID=24.04` ([installed_runtime_data.rs](../desktop/src-tauri/src/installed_runtime_data.rs#L364)). |
| [#80] Installed `mrk` CLI | The DEB owns the launcher and runtime publisher but not the `mrk` CLI ([README.md](../desktop/packaging/debian/README.md#L13)); no Linux package installs or puts `mrk` on `PATH`. |

**Distribution checks for the next candidate**

| Target | Packaging input | Installed evidence still needed |
| --- | --- | --- |
| Ubuntu 24.04 amd64 | DEB with dependencies computed from the final ELF files | 0.2.13 install, N-1 upgrade, purge and reinstall with project data and published runtimes retained |
| Fedora x86_64 | RPM metadata template | Fedora-built payload, dependency and notice closure, default Btrfs root, kernel and Secret Service provider acceptance |
| RHEL-compatible x86_64 | Same template with a distribution-specific release suffix | Select and record a target major version, verify its WebKitGTK/GTK ABI and kernel capabilities, then exercise publisher, upgrade and erase on an admitted filesystem |

**#89 implementation and exit gates**

- **Btrfs.** Extend native filesystem magic and the root-subvolume model together. The parser currently requires the mount root field to be `/`, which excludes a default Btrfs subvolume such as `/@`. Bind the admitted subvolume and device to the original descriptor and mount namespace. Preserve ID-mapped, noexec and unknown-attribute refusals. Update both Python observers with the same criteria. On a default Btrfs VM exercise the publisher, reject a substituted subvolume or bind mount, and rerun ext4/XFS cases. [Native observation](../desktop/native/linux-mount-observation/src/lib.rs#L97) · [Root parsing](../desktop/src-tauri/src/installed_runtime_data.rs#L341) · [Hosted preparation](../desktop/tools/prepare_hosted_ubuntu_data.py#L296) · [Installed observer](../desktop/tools/ubuntu_publication_lifecycle.py#L7334)
- **Kernel.** Replace the repeated Azure release comparisons with a shared installed capability check. Probe the required syscall, mount identity and namespace facts on the running kernel. Enable each feature only after its own runtime checks pass. Test GA, HWE and cloud kernels on x86_64, including missing or denied observations. [Base floor](../desktop/src-tauri/src/installed_runtime_data.rs#L179) · [Feature predicate](../desktop/src-tauri/src/runtime.rs#L836) · [statmount query](../desktop/native/linux-mount-observation/src/lib.rs#L123)
- **Secret Service.** Extend provider acquisition to reviewed distro packages for oo7 and GNOME Keyring, and qualify KWallet wherever selected. Bind the live D-Bus unique owner, UID and process image to the package and activation unit, then recheck on use. Independently review the identity design. On each default desktop test create, replace, restart, unlock and delete, plus unavailable service, owner replacement and cancellation before enabling #43. [Provider acquisition](../desktop/src-tauri/src/vault_keyring_linux.rs#L1906) · [Process binding](../desktop/src-tauri/src/vault_keyring_linux.rs#L1989)

### 5.3 Qualification evidence

- Run [43719430392](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/43719430392)
  (run 14) completed successfully at `86d8be4941eba8e1e6e9c8d30c3c6b97ba4393e1`.
  The build, eleven `install (…)` cases and `installed-app` job passed.
- Limits: the workflow triggers only on
  `verify/desktop-linux-installer-candidate-014`
  ([desktop-linux-installer-candidate.yml](../.github/workflows/desktop-linux-installer-candidate.yml#L4));
  the package is the `0.2.0-1` validation assembly; the run is Ubuntu 24.04
  amd64 only; it does not test N-1 upgrade, purge, Secret Service, Btrfs, local
  Android or the `mrk` CLI; and the installed smoke records
  `shippingQualified: False`
  ([installed_app_smoke.py](../desktop/packaging/linux/installed_app_smoke.py#L13)).
- The current-main Desktop CI Linux job ([46378388428](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428))
  passed library tests/typecheck/shell build. It is not a DEB or installed
  feature receipt.
- The #74 research comment is a strategy input, not installation evidence.

### 5.4 External prerequisites

- [#24] real Ubuntu desktop and the distribution matrix machines; [#59] Linux
  acceptance.
- Fedora, openSUSE, RHEL-compatible, Arch and additional Debian/Ubuntu VMs or
  hosted runners for #75/#76/#77/#89.
- A real Secret Service provider environment (GNOME Keyring, oo7, KWallet) for
  #43/#89, including locked/unavailable-keyring cases.
- Owner-selected maintainer contact, version/tag/channel decision [#20] and
  version source [#27] for #44.
- The owner provides Linux x86_64 package builders and approves the distribution signing identity and protected key access under [#52]. Verify the distributed signatures and bind each DEB/RPM hash to its tested build in [#53]–[#57].
- [#83] safe explicit removal of retained user data, which #41 depends on.

### 5.5 Sequence

The recorded dependency spine is
`#74 → #75/#76/#77` and `#40 + #89 → #43 → #42/#78`.
[AGENT-ASSIGNMENTS.md](release/AGENT-ASSIGNMENTS.md#L154)

Recommended ordering:

1. **#74** formalise the support matrix as a tracked document and choose formats
   from evidence; do not treat the research comment as a support claim.
2. **#40** replace exact-kernel profile pins with the reviewed capability/range
   rule, keeping every native check.
3. **#89** add Btrfs root support and portable provider/kernel identity without
   weakening mount/ownership/namespace checks.
4. **#43** qualify Secret Service initialization/import/replace/delete/restart
   and locked/unavailable providers.
5. **#44** production Debian metadata/naming after #20/#27; **#77** widen
   Debian-family coverage after #40/#74/#89.
6. **#75** RPM for Fedora/RHEL-compatible after #40/#74/#89, and **#76** the
   researched additional format after #74 and the format decision. If a format
   cannot carry the privileged design, record the evidence and owner escalation
   rather than shipping reduced functionality silently.
7. **#42** installed configuration/workflow/metadata cases after #40 (and #71
   for GitHub workflow scope); **#78** local Android build/sign after #40/#43.
8. **#41** N-1 upgrade/remove/purge/data preservation after #44/#83.
9. **#80** Linux `mrk` after #44; **#59** distribution-matrix acceptance after
   #57 and all packaging choices.

## 6. Cross-cutting prerequisites and gates

| Gate | Why it blocks platform work | Current state |
| --- | --- | --- |
| [#26] Green release-branch baseline | Windows/Linux package workflows are still bound to verification branches; Phase 2 needs one commit green on all platform pipelines | Open; recorded as “ready” with #72/#74, and the first integration prerequisite |
| [#20] Version/tag/channel decision | MSI ProductVersion, Debian version, macOS package version and release naming all depend on it | Open owner decision |
| [#27] Single version source | Prevents package versions diverging from the Desktop version | Open |
| [#29] Third-party notices | Windows and macOS packages need complete notices before distribution | Open |
| [#30] Security/dependency review | Must cover new platform surfaces and the existing advisory remediation | Open |
| [#22] Windows Authenticode identity | Required for #32 and production Windows distribution | Open external owner procurement |
| [#52] Protected signing environments | Required before release signing; currently deferred with open security risk | Open owner/security gate |
| [#53]–[#57] Release assembly/provenance/candidate | Unified candidate and draft release for Phase 4 acceptance | Open |
| [#24] Acceptance devices/projects/accounts | Real Windows 11, Ubuntu desktop, Apple Silicon, Intel and mobile fixtures | Open external owner confirmation |
| [#70]/[#71] GitHub App/device flow | Cross-platform GitHub sign-in scope | Open external registration/implementation |
| [#83] Safe retained-data removal | Linux/Windows removal and upgrade preservation | Open |
| [#90] Capability detection | Hide/refuse unsupported operations; required for macOS 15/iOS and Windows/Linux feature gating | Open |

The repository’s dependency plan already states: “Strictly sequential:
`#26 → everything in Phase 2`; `#31 → #33 → #35 → #36 → #37 → #38/#39`;
`#40 + #89 → #43 → #42/#78`; `#74 → #75/#76/#77`.”
[AGENT-ASSIGNMENTS.md](release/AGENT-ASSIGNMENTS.md#L154) The critical path
adds [#71], [#79], [#28], [#30], [#57] and the Phase 4 acceptance gates.
[Same](release/AGENT-ASSIGNMENTS.md#L155)

## 7. Recommended Phase 2/4 sequence

This is a dependency-aware recommendation, not a commitment to dates or a
readiness claim. Platform streams can run in parallel; #72 and #74 are already
recorded as ready to start, while package/build integration follows #26. Shared
files (`runtime.rs`, workflows) must remain serialized per the existing
ownership rules.

| Stage | Work | Exit evidence | Depends on |
| --- | --- | --- | --- |
| 0. Decisions and baseline | #20, #26, #27, #29, #30, #52 planning, #24 inventory | One green release-branch baseline; recorded version/tag/channel; protected signing plan | Owner decisions |
| 1a. macOS foundation | #72 macOS 15 minimum/API/runtime gate/CI (can start now); #73 Intel production package | macOS 15 and Intel signed/notarized packages with architecture evidence | #26 for #73, #52 |
| 1b. Windows foundation | #31 production MSI; #22/#32 signing; #33 engine/project; #35 visible refusal | Ordinary unsigned MSI installs; signed MSI verifies; installed project/engine readback | #26, #22, #52 |
| 1c. Linux foundation | #74 matrix (can start now); #40 kernel profiles; #89 Btrfs/provider identity; #43 Secret Service | Matrix document; installed runtime admits reviewed distro defaults; vault lifecycle on supported providers | #26 for build/install work |
| 2a. Windows features | #36 save/edit, #37 vault, #38 GitHub, #39 diagnostics/Android, #34 lifecycle, #81 elevated, #80 CLI | Installed Windows fixture journeys; N-1 upgrade/data; CLI on PATH; both privilege modes | #31/#33/#35, #83 |
| 2b. Linux features | #44 metadata, #77 Debian widening, #75 RPM, #76 other format, #42 installed cases, #78 Android, #41 lifecycle, #80 CLI | Installed DEB/RPM/other-format journeys; upgrade/purge; local Android; CLI on PATH | #40/#43/#74, #83 |
| 2c. GitHub sign-in | [#71] Device Flow and optional PAT across installed builds | Both sign-in methods verified on all three platforms, including permission and vault refusal cases | #26, owner registration #70, qualified platform vaults |
| 3. Unified candidate | [#57] draft candidate from verified platform runs; [#53]–[#56] provenance/docs | One exact candidate with platform artifacts and hashes | All Phase 2 |
| 4. Real acceptance | [#58] Windows 11 x64; [#59] Linux matrix; [#61] macOS Intel; [#84] macOS 15 (plus [#60] Apple Silicon) | Physical/VM acceptance on the exact candidate | #24, #57 |
| 5. Publication | [#67] final docs/status; [#68] merge; [#69] tag/release | Exact approved bytes published; draft reconciled | Stage 4 and owner authorization |

## 8. Qualification evidence ledger

| Evidence | Exact identity | What it supports | What it does not support |
| --- | --- | --- | --- |
| Desktop CI main run | [46378388428](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428), source `61f6a0ce` | Linux/Windows/macOS ARM/macOS Intel library tests, typecheck and shell builds | MSI/DEB install, signing, installed features, macOS 15/Intel acceptance |
| Windows candidate run | [43743261196](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/43743261196), head `a224d81c…` | NONSHIPPING MSI build, ten SYSTEM lifecycle cases, installed launch/close/reopen/uninstall | Ordinary MSI admission, signing, project/engine, upgrade/data, vault, CLI, elevated mode |
| Linux candidate run | [43719430392](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/43719430392), head `86d8be49…` | Ubuntu 24.04 `0.2.0-1` DEB build, eleven install-record cases, installed launch/close/reopen/remove | Upgrade/purge, Secret Service, Btrfs, local Android, CLI, other distros |
| Intel source slots | [37957086412](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/37957086412), head `49298d94…` | Fixed Intel DATA selection | Installed or supplier qualification (workflow says so) |
| Signed 0.2.13 candidate | [46399475759](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759), source `61f6a0ce` | Apple Silicon/macOS 26 signed validation media, hashes/attestations | Intel, macOS 15, Windows or Linux |
| #74 research | [Issue comment](https://github.com/Apdelrahman1911/mobile-release-kit/issues/74) | Distribution/dependency assessment and proposed matrix | Any installation or support claim |
| #72 inventory | [Issue comment](https://github.com/Apdelrahman1911/mobile-release-kit/issues/72) | Enumerated 26.0 declarations, runtime gate and API work | A macOS 15 install/use result |

[#19]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/19
[#20]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/20
[#22]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/22
[#24]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/24
[#26]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/26
[#27]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/27
[#28]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/28
[#29]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/29
[#30]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/30
[#31]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/31
[#32]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/32
[#33]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/33
[#34]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/34
[#35]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/35
[#36]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/36
[#37]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/37
[#38]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/38
[#39]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/39
[#40]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/40
[#41]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/41
[#42]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/42
[#43]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/43
[#44]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/44
[#52]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/52
[#53]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/53
[#54]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/54
[#55]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/55
[#56]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/56
[#57]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/57
[#58]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/58
[#59]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/59
[#60]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/60
[#61]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/61
[#67]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/67
[#68]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/68
[#69]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/69
[#70]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/70
[#71]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/71
[#72]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/72
[#73]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/73
[#74]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/74
[#75]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/75
[#76]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/76
[#77]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/77
[#78]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/78
[#79]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/79
[#80]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/80
[#81]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/81
[#83]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/83
[#84]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/84
[#89]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/89
[#90]: https://github.com/Apdelrahman1911/mobile-release-kit/issues/90
