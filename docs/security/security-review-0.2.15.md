# Mobile Release Kit Desktop 0.2.15 — Security and Dependency Review (#30)

Date: 2026-12-17  
Scope: Multi-platform release candidate (`macOS`, `Windows`, `Linux`), Desktop Tauri/Rust shell, bundled Python Core engine, `mrk` CLI, installers, and GitHub Actions release pipelines.

## 1. Dependency & Supply-Chain Audit

| Ecosystem | Manifest / Lockfile Scope | Mechanism | Status |
| --- | --- | --- | --- |
| **Rust (7 shipping lockfiles)** | `desktop/src-tauri/Cargo.lock`, `windows-installed-native`, `macos-installed-native`, `macos-desktop-image`, `macos-github-seal`, `macos-android-register`, `macos-vault-helper` | Pinned `cargo-audit 0.23.0` (SHA-256 verified) in `.github/workflows/rust-security-audit.yml` | Verified green on `main` |
| **JavaScript / Frontend** | `desktop/package-lock.json` | `npm audit --omit=dev --audit-level=moderate` in `.github/workflows/rust-security-audit.yml` | Verified green on `main` |
| **Python Core Runtime** | `pyproject.toml` | Zero third-party runtime Python dependencies (pure Python stdlib only, asserted in CI) | Verified green |
| **Workflow Secret Custody** | `.github/workflows/*.yml` | `desktop/tools/check_workflow_secret_custody.py` + unit tests | Verified green (`#52`) |
| **Third-Party Notices** | macOS, Windows, Linux packages | `desktop/tools/macos_third_party_notices.py check` + Debian copyright checks | Verified green (`#29`) |
| **GitHub Actions Toolchains** | `ios-linux/darwinkit`, `actions/*` | Full 40-char commit SHA pins everywhere | Verified green |

## 2. Architecture & Privilege Boundaries Verified

1. **WebView & IPC Capability Isolation (`desktop/src-tauri/capabilities/main.json`):**
   - `local: true`, `windows: ["main"]`, zero `remote` URL grants, strict CSP.
   - Every command registered in `shell.rs` `generate_handler![]` is 1:1 asserted against `build.rs` `COMMANDS` and `capabilities/main.json` (`tests/desktop/test_github_connection_native_contract.py`).
2. **User-Configurable Capability Restrictions (`#82`):**
   - Default-open, marker-directory backed under `<app_local_data_dir>/disabled-capabilities/`.
   - Enforced fail-closed in the native Rust backend for Store uploads (`direct_store_delivery` execute, `local_store_execute`, `play_dashboard` `submitReply`, `asc_dashboard` `submitResponse`/`deleteResponse`), GitHub writes, local builds, signing, and CLI agent access.
3. **Credential Protection & Retained-Data Removal (`#37`, `#43`, `#71`, `#83`, `#89`):**
   - Native OS secret storage on macOS (Keychain), Linux (Secret Service / GNOME Keyring / `oo7-daemon`), and Windows (DPAPI / Credential Manager).
   - Credentials never cross argv, environment variables, logs, or WebView DTOs; stdin-only pipes with `zeroize::Zeroizing` buffers in Rust.
   - Explicit retained-data removal requires confirmation token `DELETE-MY-MOBILE-RELEASE-KIT-DATA`, validates symlink/reparse-point safety before deletion, cleans app data + app keyring/Credential Manager entries (including `#71` GitHub token), and never touches user projects.
4. **Direct Store Delivery Guardrails (`#79`):**
   - Pure stdlib HTTPS with strict origin allowlist (`androidpublisher.googleapis.com`, `api.appstoreconnect.apple.com`), 3xx redirect refusal, `#82` capability gate, Play `internal` default / production `draft`-only / `ERROR_IF_IN_REVIEW`, ASC `MANUAL` release type only, single-use confirmation tokens bound to artifact SHA-256, and explicit opt-in for `ipa-build-upload` (`unverified_until_live_64`).
5. **Windows Elevated Maintenance Allowlist (`#81`):**
   - Default non-elevated execution; privileged maintenance restricted to the 4-operation allowlist in `elevated_policy.rs` with anti-replay nonces and interactive token verification.
6. **Build Provenance & Release Integrity (`#53`, `#54`, `#55`):**
   - Platform release artifacts carry `SHA256SUMS` and GitHub build-provenance attestations verified via `gh attestation verify --deny-self-hosted-runners`.

## 3. Open Owner-Gated Security Items (Tracked Separately)

- **#70 / #71 (HIGH-01 — Owner Web UI):** Trim excess permissions on GitHub App `6042980` per `docs/security/github-app-least-privilege-matrix.md`.
- **#22 / #32 (Owner Certificate):** Provision a Windows Authenticode signing identity in the `windows-signing` environment to remove unsigned SmartScreen warnings on Windows MSI/MSIX.
