# Independent Security Review — Mobile Release Kit `0.2.13` (Windows, Linux & GitHub App)

- **Scope:** Issues `#30` (Security and dependency review of release configuration), `#81` (Windows user-controlled elevated mode threat model & allowlist), `#89` (Linux Btrfs root, `oo7`/Secret Service keyring & portable kernel floor), and live GitHub App registration (`#70`/`#71`).
- **Baseline commit reviewed:** `main` (`bce159f658c3824e8e98847977f95632c4c6d201`), plus PR #114 (`feat/linux-kernel-android-cli`), PR #116 (`feat/windows-production-msi-and-elevated-mode`), and PR #118 (`feat/git-deadline-github-auth-and-permissions`).
- **Policy authority:** Epic `#18` Owner Decisions (`OD-02e`, `OD-07`, `OD-08`, `OD-12`, `OD-13`, `OD-16`, `OD-21`). Under `OD-16`, Critical and High findings must be resolved before public release unless explicitly risk-accepted by the owner; significant risks are never hidden.

---

## 1. Privilege Boundary Audit (`#30`)

| Surface | Execution Context | Reviewed Implementation | Verdict |
| --- | --- | --- | --- |
| **Desktop Renderer (WebView2 / WKWebView / WebKitGTK)** | Ordinary user (Medium IL on Windows) | `desktop/src-tauri/tauri.conf.json`, `desktop/src-tauri/capabilities/main.json`, `shell.rs`, `shell_windows.rs` | **PASS** — Strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; frame-src 'none'; form-action 'none'; connect-src ipc: http://ipc.localhost`). Explicit per-command capability allowlist (`main.json`). Zero `unsafe` in `desktop/src-tauri`. |
| **Installed CLI (`mrk`)** | Ordinary user | `installed_cli_main.rs`, `application_service.rs` | **PASS** — Fail-closed default-deny (`exit 3`, `unavailable`) until the user explicitly enables a 1-hour per-project Desktop read grant (`Project settings > Advanced: CLI / AI access`). Mutating operations require separate exact Desktop consent/review tokens. |
| **Windows Native Backend & UI Shell** | Ordinary user (Medium IL, `S-1-16-8192`) | `desktop/native/windows-installed-native/src/{security.rs, ui.rs, credential_source.rs, ordinary_owner.rs}` | **PASS** — Enforces primary token (`TokenPrimary`), `elevated == 0`, `ui_access == 0`, `virtualization == 0`, `TokenElevationTypeDefault|Limited`, Medium IL `S-1-16-8192`, all trusted groups (`SYSTEM`, `Administrators`, `TrustedInstaller`) strictly `SE_GROUP_USE_FOR_DENY_ONLY`, and an exact 5-privilege LUID allowlist. Unknown ACE types, unknown access masks, and null DACLs are refused. |
| **Windows Credential Source & Vault Boundary** | Ordinary user (Medium IL) | `desktop/native/windows-installed-native/src/credential_source.rs`, `security.rs` (`private_ace`) | **PASS** — Requires owner == current user SID, rejects any foreign content/control/attribute-write right (even when preceded by a deny ACE), enforces `ProjectOverlap` exclusion so credentials inside registered project directories are rejected, and enforces `no_alternate_streams` (`::$DATA` only). |
| **Windows MSI Deferred Transaction Owner** | `NT AUTHORITY\SYSTEM` (`S-1-5-18`) during MSI scheduled execution only | `desktop/packaging/windows/native-transaction/transaction.cpp`, `desktop/native/windows-installed-native/src/publication.rs` | **PASS (with two owner-approved narrow relaxations verified below)** — Enforces `S-1-5-18`, compiled `ProductCodeW`, `MSIRUNMODE_SCHEDULED` (rejecting rollback/commit), zero caller-supplied paths, NTFS handle-chain locking, `FILE_FLAG_OPEN_REPARSE_POINT`, single-link (`nNumberOfLinks == 1`), `BCrypt` SHA-256 verification over all 67 runtime files, `Global\MobileReleaseKit.MSI.Transaction.v1` mutex, kill-on-close Job object (`ActiveProcessLimit = 1`), explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and atomic `pending -> complete` rename with `FILE_FLAG_WRITE_THROUGH`. |
| **macOS Installer & Maintenance Transaction** | Root during Apple `Installer.app` / `installer` postinstall only | `desktop/macos-installed-inputs/postinstall`, `desktop/src-tauri/src/bin/macos_install.rs` | **PASS** — Fail-closed component-by-component `openat`/`lstat` verification (confirmed live on physical Apple Silicon Mac on `2026-12-03`: mounting under symlink `/tmp` failed closed on `"input-type"` with zero filesystem mutation; mounting under real `/Volumes` completed `0.2.12 -> 0.2.13` atomically in 74.82s with 8/8 user files preserved). |
| **Dependency Supply Chain** | Build & runtime dependencies | `desktop/package-lock.json`, `desktop/src-tauri/Cargo.lock` | **PARTIAL** — `npm audit --omit=dev` (2026-12-03): **0 vulnerabilities** (`critical: 0, high: 0, moderate: 0, low: 0`). `cargo audit` is not yet wired into CI (tracked under `LOW-02` below). |

### Verification of the Two 2026-11-15 Owner-Approved Narrow Windows Installer Relaxations (`#30`)

1. **`transaction.cpp` `C:\ProgramData` ancestor ACE exemption:** Confirmed narrow. Exempts solely the stock Windows `BUILTIN\Users` container-inherit (`CI`) `WD|AD|WEA|WA` ACE on the shared `C:\ProgramData` ancestor directory so Windows Installer transactions can proceed on standard Windows 10/11/Server 2025 machines. Protected child directories (`%ProgramData%\Mobile Release Kit` and `%ProgramFiles%\Mobile Release Kit\versions\<gen>`) remain protected with `SE_DACL_PROTECTED` and non-writable by `BUILTIN\Users`.
2. **`publication.rs` `installer_facts` filtered token (`restricted <= 1`):** Confirmed narrow. Windows Installer launches deferred `SYSTEM` custom actions with a filtered token (`TokenHasRestrictions == 1`). Accepting canonical `0 | 1` (while rejecting non-canonical values, non-primary tokens, `elevated != 1`, `ui_access != 0`, `virtualization != 0`, `app_container != 0`, or non-`SYSTEM`/non-`High` integrity levels) only permits a strictly less-privileged token and introduces zero privilege expansion.

---

## 2. Independent Review of Windows User-Controlled Elevated Mode (`#81`, `OD-12`)

### 2.1 Review Verdict & Owner Approval (`2026-12-03`)

**Verdict: APPROVED AND IMPLEMENTED AS CLOSED POLICY MODULE (`desktop/native/windows-installed-native/src/elevated_policy.rs`) — PHYSICAL WINDOWS 11 UAC QUALIFICATION REMAINS TRACKED IN `#58`.**

On `2026-12-03`, the repository owner explicitly approved the four-operation elevated-permissions allowlist (`InspectMachineInstallation`, `RepairRuntimeGenerationAcls`, `PruneSupersededRuntimeGeneration`, `InvokeInstalledMsiRepairOrUninstall`) with all security controls enforced in `desktop/native/windows-installed-native/src/elevated_policy.rs` while leaving ordinary Medium-IL `security::token_facts` completely unchanged.

The core architectural separation proposed in PR #116 is sound and satisfies `OD-12`:
- Ordinary Medium IL execution remains the sole default mode for the Desktop UI, WebView2 renderer, project workspaces, Git/GitHub operations, Android builds, and OS Credential Vault / DPAPI access.
- WebView2 is **never** executed at High IL.
- Elevated execution is strictly opt-in via explicit user action and Windows UAC consent (never `requireAdministrator` in the main application manifest), runs in a separate installed native administrator helper/dialog with a persistent visible Administrator indicator, and remains strictly separate from the `SYSTEM`-only MSI transaction owner (`MrkInstallerTransaction.dll`).

### 2.2 Required Token Admission Invariants for Any Future `#81` Implementation

A future elevated native session may only be admitted if **every** invariant holds:
1. `TokenType == TokenPrimary` (no impersonation tokens; `OpenThreadToken` must fail with `ERROR_NO_TOKEN`).
2. `TokenElevation == 1` AND `TokenElevationType == TokenElevationTypeFull` with a verifiable linked Medium token (`TokenLinkedToken`) whose User SID matches the elevated token's User SID.
3. Integrity Level == `S-1-16-12288` (`SECURITY_MANDATORY_HIGH_RID`) with `SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED` (never `SYSTEM` `S-1-16-16384`).
4. `BUILTIN\Administrators` (`S-1-5-32-544`) present with `SE_GROUP_ENABLED | SE_GROUP_OWNER` and without `SE_GROUP_USE_FOR_DENY_ONLY`.
5. `TokenUIAccess == 0`, `TokenVirtualizationEnabled == 0`, `TokenIsAppContainer == 0`, `TokenHasRestrictions == 0`.
6. Active interactive logon session (`SessionId != 0`, interactive `WindowStation` confirmed); caller process token's User SID and Session ID must match the active interactive desktop user (rejects over-the-shoulder `runas` alternate-user elevation and Session 0 services).
7. **Built-in Administrator (`RID 500`) policy:** Refused by default when Admin Approval Mode for Built-in Administrator is disabled (no split linked Medium token). If the owner later chooses to allow `RID 500`, it must be gated behind an explicit secondary warning and separate review; it must never silently weaken `TokenElevationTypeFull` for standard admin accounts.

### 2.3 Explicit Privileged-Operation Allowlist (Mandatory Boundary)

Every elevated action MUST be represented by a closed compiled enum with strictly validated inputs. **Generic commands, shell strings, environment overrides, or arbitrary caller-supplied filesystem paths are unconditionally denied.**

| Operation ID | Scope & Purpose | Strictly Scoped Arguments | Fixed Resource Target | Caller Auth & Approval Gate | Injection / ACL / Replay / Rollback Guarantees |
| --- | --- | --- | --- | --- | --- |
| `InspectMachineInstallation` | Read-only diagnostic of machine-installed Desktop/runtime integrity | `nonce: [u8; 32]` (correlation only; zero paths/flags) | Fixed `%ProgramFiles%\Mobile Release Kit` & `%ProgramData%\Mobile Release Kit` | Interactive same-user Medium→High UAC consent | Read-only handle opens (`FILE_FLAG_OPEN_REPARSE_POINT`, NTFS only); zero writes; returns structured digest/ACL facts only. |
| `RepairRuntimeGenerationAcls` | Re-apply protected read-only DACL on a verified installed runtime generation | `generation_id` matching `^[a-z0-9-]{8,64}$`, `expected_manifest_sha256: [u8; 32]`, `nonce: [u8; 32]` | Fixed child `%ProgramFiles%\Mobile Release Kit\versions\<generation_id>` verified via `openat`/handle-chain | Explicit UAC consent + visible native confirmation dialog showing generation ID | Path traversal impossible (single validated component); verifies `BCrypt` SHA-256 before ACL repair; applies only `SE_DACL_PROTECTED` (`SYSTEM:F`, `Admins:F`, `Users:RX`); never touches user profile. |
| `PruneSupersededRuntimeGeneration` | Remove a retained, non-active older runtime generation | `generation_id` matching `^[a-z0-9-]{8,64}$`, `nonce: [u8; 32]` | Fixed non-active generation under `%ProgramFiles%\Mobile Release Kit\versions\` | Explicit UAC consent + visible native confirmation dialog | Refuses active generation; verifies installation metadata under `Global\MobileReleaseKit.MSI.Transaction.v1` mutex; single-use nonce prevents replay; fails closed if active handles exist. |
| `InvokeInstalledMsiRepairOrUninstall` | Trigger official Windows Installer repair or uninstall for Mobile Release Kit | `action: enum { Repair, Uninstall }`, `nonce: [u8; 32]` | Compiled fixed `ProductCodeW` only | Explicit UAC consent + Windows Installer native elevation | Calls Windows Installer by compiled `ProductCodeW` only (zero arbitrary `.msi`/`.mst` paths or command-line switches); MSI owns rollback transactionally. |

### 2.4 Explicitly Denied Operations (Zero Exceptions)

- Executing arbitrary executables, PowerShell, `cmd.exe`, Git, Gradle, Python, or user build scripts elevated.
- Accepting arbitrary file paths, registry keys, URLs, or environment variables across the Medium→High boundary.
- Reading, writing, creating, or deleting any file under `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`, or any user project directory while elevated (guarantees zero Medium↔High ACL lockouts).
- Opening or modifying DPAPI blobs, Windows Credential Manager entries, or the Mobile Release Kit Credential Vault while elevated.
- Hosting WebView2 or any web renderer in a High IL process.
- Running the desktop application as `NT AUTHORITY\SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, or in Session 0.

---

## 3. Independent Security Design Review — Linux Expanded Support (`#89`, `OD-21`)

All existing ext4/XFS security properties in `desktop/src-tauri/src/{installed_runtime.rs, installed_runtime_data.rs, vault_keyring_linux.rs}` MUST be preserved verbatim across Fedora, openSUSE, Debian 13, RHEL-compatible 10, and Arch:

1. **Btrfs Root Filesystem (`BTRFS_SUPER_MAGIC = 0x9123683e`):**
   - *Protected property:* Non-root users cannot replace, shadow, or redirect the installed runtime directory tree via symlinks, bind mounts, user namespaces, or subvolume swaps.
   - *Design invariant:* Admit `btrfs` alongside `ext4` and `xfs` ONLY when (a) `statfs` magic matches `BTRFS_SUPER_MAGIC`, (b) `/proc/self/mountinfo` records a unique root mount ID with root-owned mount source and no `user`/`users` unprivileged mount flags, (c) every ancestor directory from `/` to the runtime root is `uid == 0`, non-group/world-writable (`mode & 0o022 == 0`), and verified via `openat(..., O_NOFOLLOW | O_DIRECTORY)` with matching `st_dev` / subvolume mount ID, and (d) runtime manifest SHA-256 verification binds every executable and bytecode file before execution (protecting against unauthorized snapshot/reflink drift).
   - *Adversarial cases that MUST stay refused:* `overlayfs`, `tmpfs`, `fuse`, unprivileged bind mounts, world/group-writable ancestors, symlink components, and cross-subvolume substitution after open.
2. **Portable Kernel Floor (`#40`, `#89`):**
   - *Protected property:* Host kernel supports the required `openat2`/`mountinfo`/landlock/seccomp semantics without rejecting valid distro kernel release strings.
   - *Design invariant:* Replace exact Ubuntu kernel string comparisons with a strict numeric `major.minor` floor (`>= 6.8`) parsed from `uname().release` before the first `-` distro suffix, while rejecting empty, non-ASCII, negative, leading-zero, or malformed strings (already initiated in PR `#114`; must preserve strict rejection of pre-floor and malformed strings).
3. **Secret Service Provider Identity (`gnome-keyring-daemon`, `oo7-daemon`, `kwalletd6`):**
   - *Protected property:* Vault credentials are only transmitted over the user's local session D-Bus to a root-installed, tamper-resistant OS Secret Service provider, never to a user-writable spoofed daemon.
   - *Design invariant:* Replace the single Ubuntu `gnome-keyring-daemon` file-hash pin with runtime D-Bus verification: resolve `org.freedesktop.secrets` bus owner → query `GetConnectionUnixProcessID` & `GetConnectionUnixUser` (must equal `geteuid()`) → resolve `/proc/<pid>/exe` via `O_NOFOLLOW` handle → require `uid == 0`, non-writable (`mode & 0o022 == 0`), located under immutable system prefix (`/usr/bin/` or `/usr/libexec/`), and basename in the closed allowlist `{gnome-keyring-daemon, oo7-daemon, kwalletd6}`. Survives routine distro security updates without weakening tampering resistance.

---

## 4. Findings Summary (`OD-16` Severity Classification)

| ID | Severity | Status | Component | Finding & Required Action |
| --- | --- | --- | --- | --- |
| **HIGH-01** | **High** | **TEMPORARILY ACCEPTED FOR PRIVATE TESTING (`2026-12-03`) — BLOCKS PUBLIC GITHUB APP DISTRIBUTION** | GitHub App `Mobile Release Kit Desktop` (`id: 6042980`, `mobile-release-kit-desktop`) | Live inspection on `2026-12-03` confirmed the registered GitHub App holds **43 repository permissions**, almost all set to `write`, while `actions` is `read` only. Owner approved keeping this configuration **temporarily for private single-user testing only** (not approved for public distribution). Full 43-permission least-privilege matrix documented in [`docs/security/github-app-least-privilege-matrix.md`](github-app-least-privilege-matrix.md). |
| **HIGH-02** | **High** | **MITIGATED & HARDENED (`2026-12-04`, `#52`, `OD-08`)** | macOS signing & release environments | Verified zero repository-level secrets, zero `pull_request_target` triggers, and zero `pull_request` triggers on signing workflows. Hardened GitHub environments via API on `2026-12-04`: `macos-developer-id` and `release` now require explicit owner approval (`Apdelrahman1911`) and restrict deployments to `main`, `release/*`, and `desktop-v*`; `macos-engineering` restricted to `main` and `release/*`. Added automated CI custody guard (`desktop/tools/check_workflow_secret_custody.py`). Published `0.2.13` release untouched. |
| **MEDIUM-01** | **Medium** | **OPEN — Tracked (`#22`, `#32`)** | Windows standalone MSI signing | Production Authenticode code-signing certificate is not yet provisioned for standalone MSI distribution. (Microsoft Store MSIX `9NC323KV4W9D` avoids this cost because Microsoft signs MSIX during Store certification.) |
| **MEDIUM-02** | **Medium** | **IMPLEMENTED IN POLICY / HARDWARE QUALIFICATION OPEN (`#81`, `#58`)** | Windows elevated mode | Closed 4-operation allowlist, strict linked High-IL token admission, anti-replay nonce ledger, and denied-surface guards implemented and tested on `windows-2025` in `elevated_policy.rs`. Interactive Windows 11 UAC Secure Desktop and real-machine split-token qualification remain tracked in `#58`. |
| **LOW-01** | **Low** | **OBSERVED (`2026-12-03`)** | macOS `Install.pkg` CLI invocation | `mrk-macos-install` rejects installer paths traversing `/tmp` (symlink to `private/tmp`) with `"input-type"` (fail-closed, zero mutation). Mounting under `/Volumes` (as Finder does) succeeds cleanly. Document `/Volumes` mount requirement in CLI install guides. |
| **LOW-02** | **Low** | **MITIGATED IN CI (`2026-12-04`, `#30`)** | Rust & npm advisory scanning | Wired pinned SHA-256-verified `cargo-audit v0.23.0` across all 7 shipping Rust lockfiles + `npm audit --omit=dev` + workflow secret-custody verification into `.github/workflows/rust-security-audit.yml` (PR, push to `main`, weekly schedule). |

---

## 5. Verification Coverage & Remaining Hardware Requirements

- **Verified on GitHub-hosted `windows-2025` runners (`.github/workflows/windows-security-and-ui-checks.yml`):**
  - Automated Rust unit & adversarial security tests in `desktop/native/windows-installed-native` covering ordinary Medium IL token admission, refusal of High IL / `SYSTEM` / impersonation / `UIAccess` / virtualization / enabled or non-deny-only trusted groups / unapproved or duplicate privileges, private credential ACL isolation, and immutable runtime ACL protection.
  - `runtime-publication` and `desktop-ui` feature test suites on `x86_64-pc-windows-msvc`.
  - Live `ui-test-actions` (`v4.4.2`, `target: windows`, `transport: local`) desktop UI automation session on `windows-2025` verifying UIA tree capture, PNG screenshot capture, and fail-closed refusal when the Windows Desktop binary is launched under the elevated runner token.
- **Still requires physical Windows 11 hardware (`#58`):**
  - Interactive Windows UAC consent prompt on the Secure Desktop (GitHub-hosted runners cannot render or interact with the Windows Secure Desktop).
  - Real standard-user (non-admin) vs linked-admin UAC split-token session switching, DPAPI/Credential Manager vault persistence across reboots, and signed Authenticode SmartScreen verification.
