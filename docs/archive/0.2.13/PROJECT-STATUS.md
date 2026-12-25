# Project status

[Handover index](HANDOVER.md) · [Prioritized work](REMAINING-WORK.md) · [Release decision](RELEASE-0213-STATUS.md)

**Snapshot 2026-12-02 UTC.** Desktop 0.2.13 is an Apple Silicon validation candidate. The release decision is **HOLD**. GitHub draft `460076477` is unpublished. The owner Mac reports Desktop 0.2.12. This is a documentation handoff after storage cleanup. It includes no product changes, fresh signing, or new product acceptance results.

## Objective and definition of done

Mobile Release Kit coordinates committed version intent, discovery, build validation, signing, candidate recording and carefully authorized promotion for Gradle Android and Xcode iOS projects. Local tooling and reusable workflows share configuration and evidence. The Desktop adds ordinary native controls, an installed `mrk` observation and delegation client, scoped Git and GitHub, a credential Vault, platform tool custody and an installer that survives interrupted maintenance. The standalone Python distribution is version **0.3.0**. Desktop and its embedded runtime use separate identity and release records.

The near-term objective is a safe, source-bound 0.2.13 on supported Apple Silicon Macs. Complete independent work in large shared-install batches, then test one final immutable signed candidate against the 119-row inventory. The intended user journeys are Git writes, initialization, listing images, Android, iOS and authenticated read-only provider integration. Keep the fixed historical 95-row checklist visible. The first-public-release scope excludes populated Vault upgrades from older versions. All supported destructive or remote write actions retain independent consent. Approval to publish is a separate action. Broader Windows, Linux, Intel, macOS 15 and cross-platform Store goals remain separate. [Product scope](README.md) · [Desktop packaging scope](desktop/packaging/macos-install-update-remove.md)

## Exact baselines

| Reference | SHA | Meaning |
| --- | --- | --- |
| `main` | `61f6a0ce34ac3ed496f9c14026574a9e4c5ee783` | Protected main, strict required `test` status. Signed source tree `a718efa9d1c045ba86bf6faae899a6d9014169fe`. |
| Qualification product baseline | `3af23f78747b631a9e1fa0ad4fb846d4d0de7f15` | Same main plus advisory fix `f2aef6e216eb77c194a018416ca5193032ab7f12` and UI driver pin. No signed candidate uses these changes yet. |
| Independently recovered pre-handoff checkout | `90283bc6abef94571024e733f9b77a703541bbcb` | Start of this documentation turn, verified clean at `~/Projects/mobile-release-kit-fresh-0213`. Tree `e9f429a2ae9f58f451aff2910f6379ef50478688`. New documentation descends from this SHA and preserves its product tree. |
| Last signed predecessor in 0.2.13 | `511c6b6d11e88f7aacc290b5df3d13d46da372f9` | Prior selected evidence only. Main merged `#109` here. |
| Hosted 0.2.12 upgrade predecessor | `3aa536dfbb23f846377112a2e217f84dd44d83f5` | Release `macos26-arm64-desktop-18`, build `45599087818`. Exact source in hosted upgrade receipts. Separate from the observed version on the owner's physical Mac. |

Resume on `qualification/0213-release-gates` at the verified documentation commit in the final handoff. Product-level start is `3af23f78`. Keep both source commits intact. Prior docs-only `812c95927a5f95a220a938978b0918d2dbc9452d` preserved the sanitized qualification handover, and `90283bc` recorded immutable media recovery. The older checkout has private audit files and unredacted context. It is a preservation source. The fresh checkout is the development start. The release gate is still protected main, never a qualification or test harness head.

| Earlier branch | Verified head | Purpose |
| --- | --- | --- |
| `qualification/0213-apfs-recovery` | `3f24e6269c400eaf3e95c9c876a7aae82ab7ef0f` | Approved APFS change, merged as `61f6a0ce` with same tree. |
| `qualification/batched-0213` | `f4f0d44a8ebfaaedacfadbc82b25686064dffb58` | #109 standalone IPA, capacity and CLI response checks, merged as `511c6b6d`. |
| `qualification/macos-0213` | `596d63abf4d260161995d8abf547a3fd96020b4a` | #108 AAB bounds and test harness consolidation, merged as `c1c5af9a`. |
| `verify/desktop-macos-candidate-consume` | `e2d11882da019030ec7779f5799642d8eb529715` | Exact frozen-app consume, including Android enrollment. |
| `release/desktop-production` | `c52b57a5ef2d877e03be66387301266729aaa36d` | Historical platform release work. |
| `fix/macos-difficulty5` | `a4b54c932c728cd7562f93e2f543dbefc4d5cbf1` | Open #92 maintenance/update branch against previous release target, with failing checks. |

The product is [Apdelrahman1911/mobile-release-kit](https://github.com/Apdelrahman1911/mobile-release-kit). The [qualification sandbox](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213) and [legacy replay](https://github.com/Apdelrahman1911/mobile-release-kit-legacy-acceptance-0213) are public test repositories. Signing access is scoped to protected workflow jobs, not the fact that a repository is public. The only open product PR at this snapshot is [#92](https://github.com/Apdelrahman1911/mobile-release-kit/pull/92). There is no successor product PR for the unmerged security and UI pin changes. No active workflow was returned for the product or these two test repositories. Prior merge approvals applied to their exact review and commit history.

## Implementation and verification

| Area | Implemented | Test or verification status | Residual |
| --- | --- | --- | --- |
| Install, update, removal | Signed ordinary Desktop, bundled engine, Installer and remover, archive-backed recovery, explicit retention/destroy policies | Exact hosted fresh install, reinstall, .12 upgrade/downgrade refusal, Keep and Delete, cancel and absent-helper Prepare and Quit verified | Physical installer/admin/reboot, archived maintenance, interruption/low-storage actual Installer, helper-present path, cold runtime checks |
| Workspace | Selection/navigation, project settings, configuration, version, initialization, metadata text/images and file recovery | Ten screens and picker, manual version Save and some initialization, images and rollback journeys verified | Text and locale variants, cancellation/recovery breadth, configuration negative/control assertions and accessibility |
| CLI | Signed `mrk` and versioned IPC, read grants, operation review scopes and save separation | Installed roster, default denial, grant/revoke, expiry/restart and selected native result receipts verified | Delegated Version Prepare loses original READ before review. Other delegated writes and Inbox paths remain partial. |
| Vault | Keychain-wrapped vault, synthetic profile persistence, scoped intake, assignment/lock flow | Signed unassigned profile survives fresh save/readback; partial assignment | Unlock/discard, populated current Vault reopen, physical recipient custody. Recovery-code backup is disabled. Older populated Vault upgrade is excluded. |
| Git & GitHub | Local and remote controllers, exact review actors, PAT and tool flows, draft and lifecycle APIs | Signed repo init, selective stage/unstage and branch creation confirmed. Protected provider reads worked. | Refresh, rename/switch finality, exact commit and recovery, original Desktop PAT readback, remote permissions and lifecycle. Device OAuth requires configured client. |
| Android | Toolchain acquisition/registration, selected build/sign/reimport owners | Standalone packaged Core accepts genuine signed artifacts and refuses negatives. Installed consent and original genesis/history subchecks witnessed. | Native helper approval/registration settles, actual installed Build/Sign/Export/reimport, cancellation/recovery and output custody. |
| iOS | SDK/tool admission, archive/sign/export/reimport and Apple credential/provisioning owners | Real exact packaged Core IPA positive and integrity negatives, no complete installed workflow | Hosted product runtime refusal, root-owned supported Xcode and original retained identity, Apple assignment and readback. |
| Store | Core workflow contracts, protected provider access, installed native credential consent and app inventory paths | Hosted Google WIF and GitHub PAT readbacks, selected Apple intake and grant refusal | Original public-app signed UI positive read for all permitted provider paths; local keyless design and permissions. Store uploads/rollouts explicitly outside present authority. |
| Security/provenance | Shipping media verification, permission and finality guards, exact maintenance and source authority | Exact signatures, notarization, Gatekeeper, attested bytes verified. Proposed advisory dependency fix compiled unsigned. | Promote the dependency fix through protected CI and validation bytes, reconcile notices and validate final device and security gates. |

Coverage for exact `61f6a0ce` is **17 fully / 96 partially / 1 untested / 5 blocked** of 119. The fixed historical 95 subset is **3 / 86 / 1 / 5**. Currently applicable rows are **17 / 95 / 0 / 3** of 115. This is an evidence classification, with source, packaged component, provider-only and real installed UI evidence kept distinct. [Canonical ledger](handover/BEHAVIOR-LEDGER.md) · [Verification overview](TEST-MATRIX.md)

## Issues and approvals

- Current release-critical leads are [#17](https://github.com/Apdelrahman1911/mobile-release-kit/issues/17), [#30](https://github.com/Apdelrahman1911/mobile-release-kit/issues/30), [#46](https://github.com/Apdelrahman1911/mobile-release-kit/issues/46), [#47](https://github.com/Apdelrahman1911/mobile-release-kit/issues/47), [#49](https://github.com/Apdelrahman1911/mobile-release-kit/issues/49), [#60](https://github.com/Apdelrahman1911/mobile-release-kit/issues/60), and [#62–#66 tracking](REMAINING-WORK.md). Do not equate closed #45 and #50 with resolution of later signed native failures.
- Required owner decisions are exact next integration/signing authorization, physical disposable Mac/admin participation, credential or sandbox authorization only if proven essential, and final publication approval. Separate authority is still needed for actual GitHub/Store publication effects. Decide what to advertise for feature-disabled, OAuth and excluded platform behavior before expanding the release scope.
- Release hold is due to incomplete actual installed critical journeys, physical lifecycle and security/retest gates and nonmatching release draft assets. See [full gate sequence](RELEASE-0213-STATUS.md#publication-sequence).
- Public and private evidence differ. The exact candidate and compact receipts remain local even after the GitHub Actions retention window. Side archives contain source history and recovery state. [Backup map](BACKUP-AND-RECOVERY.md)

## Broader issue inventory

The snapshot issue index at the end of this file groups work by platform. These are tracker states, with priorities assigned only in the backlog. Broader issues do not silently turn into 0.2.13 platform claims.

### Current macOS and release execution

- [#17 Diagnose GitCli(Checked) deadline locally before further CI verification](https://github.com/Apdelrahman1911/mobile-release-kit/issues/17)
- [#24 External: confirm acceptance devices, test projects and accounts](https://github.com/Apdelrahman1911/mobile-release-kit/issues/24)
- [#26 Run all platform pipelines on the release branch and establish a green baseline](https://github.com/Apdelrahman1911/mobile-release-kit/issues/26)
- [#27 Single source of truth for the Desktop version across all packages](https://github.com/Apdelrahman1911/mobile-release-kit/issues/27)
- [#28 Replace pre-release wording in the app UI with production status text](https://github.com/Apdelrahman1911/mobile-release-kit/issues/28)
- [#29 Include complete third-party licence notices in the Windows and macOS packages](https://github.com/Apdelrahman1911/mobile-release-kit/issues/29)
- [#30 Security and dependency review of the release configuration](https://github.com/Apdelrahman1911/mobile-release-kit/issues/30)
- [#46 macOS: fix the installed runtime showing "unavailable" on first connection](https://github.com/Apdelrahman1911/mobile-release-kit/issues/46)
- [#47 macOS: fix the failed "Prepare and quit" maintenance shutdown](https://github.com/Apdelrahman1911/mobile-release-kit/issues/47)
- [#49 macOS: verify in-place update with data preservation](https://github.com/Apdelrahman1911/mobile-release-kit/issues/49)
- [#52 Release infra: protect the signing environments (DEFERRED until before release — open security risk)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/52)
- [#53 Release infra: workflow that assembles a draft GitHub Release from verified platform runs](https://github.com/Apdelrahman1911/mobile-release-kit/issues/53)
- [#54 Release infra: publish SHA256SUMS with verification instructions](https://github.com/Apdelrahman1911/mobile-release-kit/issues/54)
- [#55 Release infra: build-provenance attestations for every platform artifact](https://github.com/Apdelrahman1911/mobile-release-kit/issues/55)
- [#56 Docs: install, upgrade and uninstall guides plus release-notes template](https://github.com/Apdelrahman1911/mobile-release-kit/issues/56)
- [#57 Build the unified release candidate into a draft GitHub Release](https://github.com/Apdelrahman1911/mobile-release-kit/issues/57)
- [#60 Acceptance: macOS Apple Silicon owner install and use](https://github.com/Apdelrahman1911/mobile-release-kit/issues/60)
- [#62 Acceptance: Android project journeys on each supported platform](https://github.com/Apdelrahman1911/mobile-release-kit/issues/62)
- [#63 Acceptance: iOS project journeys on macOS](https://github.com/Apdelrahman1911/mobile-release-kit/issues/63)
- [#64 Acceptance: GitHub and Store journeys with real accounts (non-publishing)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/64)
- [#65 Acceptance: crash, interruption and data-integrity recovery on installed builds](https://github.com/Apdelrahman1911/mobile-release-kit/issues/65)
- [#66 Acceptance: performance and resource baseline of installed builds](https://github.com/Apdelrahman1911/mobile-release-kit/issues/66)
- [#67 Final documentation and status update for the release](https://github.com/Apdelrahman1911/mobile-release-kit/issues/67)
- [#68 Merge the release branch into main and validate the merged commit](https://github.com/Apdelrahman1911/mobile-release-kit/issues/68)
- [#69 Tag and publish the production GitHub Release](https://github.com/Apdelrahman1911/mobile-release-kit/issues/69)

### Separate platform and broader product work

- [#18 EPIC: Mobile Release Kit Desktop — Complete Production Readiness & Multi-Platform Release](https://github.com/Apdelrahman1911/mobile-release-kit/issues/18)
- [#20 Decision: Desktop version, tag namespace, installers and channel (tag and release label PENDING)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/20)
- [#22 External: obtain a Windows Authenticode code-signing identity usable from CI](https://github.com/Apdelrahman1911/mobile-release-kit/issues/22)
- [#31 Windows: convert the NONSHIPPING MSI into an installable production MSI](https://github.com/Apdelrahman1911/mobile-release-kit/issues/31)
- [#32 Windows: Authenticode-sign the executables, custom-action DLL and MSI in CI](https://github.com/Apdelrahman1911/mobile-release-kit/issues/32)
- [#33 Windows: verify project selection and engine connection in the installed app](https://github.com/Apdelrahman1911/mobile-release-kit/issues/33)
- [#34 Windows: test MSI upgrade, repair and uninstall with user-data preservation](https://github.com/Apdelrahman1911/mobile-release-kit/issues/34)
- [#35 Windows: show startup refusals in a visible dialog (and point to the elevated mode)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/35)
- [#36 Windows: enable configuration, release-version and metadata saving in the installed app](https://github.com/Apdelrahman1911/mobile-release-kit/issues/36)
- [#37 Windows: implement an OS-backed credential vault](https://github.com/Apdelrahman1911/mobile-release-kit/issues/37)
- [#38 Windows: enable GitHub connection and workflow features in the installed app](https://github.com/Apdelrahman1911/mobile-release-kit/issues/38)
- [#39 Windows: enable environment diagnostics and Android build/sign operations](https://github.com/Apdelrahman1911/mobile-release-kit/issues/39)
- [#40 Linux: remove the exact-kernel pin from the installed feature profiles](https://github.com/Apdelrahman1911/mobile-release-kit/issues/40)
- [#41 Linux: test package upgrade, removal and purge with user-data preservation](https://github.com/Apdelrahman1911/mobile-release-kit/issues/41)
- [#42 Linux: run the installed workflow-apply, metadata-save and configuration-save cases](https://github.com/Apdelrahman1911/mobile-release-kit/issues/42)
- [#43 Linux: implement an OS-backed credential vault (Secret Service)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/43)
- [#44 Linux: production Debian package metadata and naming](https://github.com/Apdelrahman1911/mobile-release-kit/issues/44)
- [#58 Acceptance: Windows 11 x64 real-machine install and use](https://github.com/Apdelrahman1911/mobile-release-kit/issues/58)
- [#59 Acceptance: Linux distribution matrix install and use](https://github.com/Apdelrahman1911/mobile-release-kit/issues/59)
- [#61 Acceptance: macOS Intel install and use](https://github.com/Apdelrahman1911/mobile-release-kit/issues/61)
- [#70 External: register the GitHub App for desktop sign-in (device flow)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/70)
- [#71 GitHub sign-in on all platforms: App device flow plus optional personal access token](https://github.com/Apdelrahman1911/mobile-release-kit/issues/71)
- [#72 macOS: support macOS 15 and newer (deployment target, APIs, packaging)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/72)
- [#73 macOS: production Intel (x86_64) build in the distributable package](https://github.com/Apdelrahman1911/mobile-release-kit/issues/73)
- [#74 Linux: multi-distribution packaging strategy and evidence-based support matrix](https://github.com/Apdelrahman1911/mobile-release-kit/issues/74)
- [#75 Linux: RPM package for the Fedora / RHEL family](https://github.com/Apdelrahman1911/mobile-release-kit/issues/75)
- [#76 Linux: package for distributions outside the Debian and Fedora families (format chosen by research)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/76)
- [#77 Linux: widen Debian-family support (Ubuntu and Debian versions)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/77)
- [#78 Linux: enable local Android build and signing in the installed app](https://github.com/Apdelrahman1911/mobile-release-kit/issues/78)
- [#79 Direct Google Play and App Store Connect operations from the desktop app on every capable platform](https://github.com/Apdelrahman1911/mobile-release-kit/issues/79)
- [#80 Windows and Linux: ship and verify the installed `mrk` CLI](https://github.com/Apdelrahman1911/mobile-release-kit/issues/80)
- [#81 Windows: user-controlled elevated (administrator) mode](https://github.com/Apdelrahman1911/mobile-release-kit/issues/81)
- [#82 App permission configuration: user-configurable capability restrictions](https://github.com/Apdelrahman1911/mobile-release-kit/issues/82)
- [#83 All platforms: safe, explicit removal of retained user data](https://github.com/Apdelrahman1911/mobile-release-kit/issues/83)
- [#84 Acceptance: macOS 15 (oldest supported version) install and use](https://github.com/Apdelrahman1911/mobile-release-kit/issues/84)
- [#85 Decision (deferred to the end): optional diagnostics, telemetry and crash reporting](https://github.com/Apdelrahman1911/mobile-release-kit/issues/85)
- [#87 Clean up obsolete development branches after their history is preserved](https://github.com/Apdelrahman1911/mobile-release-kit/issues/87)
- [#89 Linux: Btrfs root, oo7/new keyring services and portable kernel detection (security-reviewed)](https://github.com/Apdelrahman1911/mobile-release-kit/issues/89)
- [#90 All platforms: automatic capability detection — show only supported operations, enforce in the backend](https://github.com/Apdelrahman1911/mobile-release-kit/issues/90)
