# Physical Windows 11 Hardware Acceptance Checklist (`#58`, `#81`, `#22`, `#32`)

GitHub-hosted `windows-2025` runners validate the real MSI build, protected runtime ACLs, `mrk.exe` CLI on PATH, MSI repair/reinstall/uninstall, elevated startup refusal dialog, standard-user (`CreateProcessWithLogonW`) desktop launch, real MSIX sideloading, `#81` policy unit/adversarial tests, and `ui-test-actions` UIA automation.

Because hosted runners execute as the built-in Administrator (`RID 500`, non-split token) inside an ephemeral VM without Secure Desktop UI interactivity, **physical Windows 11 hardware is still required** for the scenarios below before claiming full Windows hardware qualification:

---

## 1. Interactive UAC Secure Desktop & Linked Split-Token Qualification (`#58`, `#81`)

- [ ] **Standard-user default launch:** Log into a standard (non-Administrator) Windows 11 account. Install `MobileReleaseKit-<version>-windows-x64.msi` (UAC prompt shown and approved once). Launch from Start Menu; verify ordinary Medium IL (`whoami /groups` shows `Medium Mandatory Level`), zero UAC prompt on normal launch, and full UI rendering.
- [ ] **Linked-admin split-token ordinary launch:** Log into a normal Administrator account (UAC enabled, NOT built-in `RID 500`). Launch normally from Start Menu; verify app admits the filtered Medium IL token (`TokenElevationTypeLimited`).
- [ ] **Elevated launch refusal dialog (`#35`):** Right-click Mobile Release Kit → *Run as administrator* → approve UAC on the Secure Desktop. Verify the visible error dialog displays the exact refusal message and exits with code `1` without creating user files at High IL.
- [ ] **UAC refusal / cancel handling:** Trigger MSI repair/uninstall or elevated maintenance and click **No** on the Secure Desktop UAC prompt. Verify fail-closed handling with zero partial filesystem mutation.
- [ ] **Cross-session file ACL integrity:** After elevated maintenance / repair completes, return to the standard-user session and verify all files in `%LOCALAPPDATA%\Mobile Release Kit` remain readable/writable by the ordinary user (no `Administrators`-only ACL lockout).

## 2. Reboot-Persistent DPAPI & Windows Credential Manager Vault (`#37`, `#58`)

- [ ] Store a test credential in the Windows Credential Vault under the standard user account.
- [ ] Perform a full Windows 11 reboot (`shutdown /r /t 0`).
- [ ] Log back into the same user account, reopen Mobile Release Kit, and verify the Vault unlocks and retrieves the stored credential cleanly.
- [ ] Perform an MSI in-place upgrade (`msiexec /i` with newer build) and verify Vault credentials and `%LOCALAPPDATA%\Mobile Release Kit` state survive byte-for-byte.
- [ ] Sign out / delete credential and verify removal from Windows Credential Manager.

## 3. Production Authenticode Signing & Microsoft SmartScreen (`#22`, `#32`)

- **Standalone MSI:** Requires an approved Authenticode code-signing certificate (e.g., Azure Trusted Signing or EV/OV hardware token) before public standalone MSI release so SmartScreen does not block end users.
- **Microsoft Store MSIX (`9NC323KV4W9D`):** Microsoft signs the MSIX package during Store certification (no third-party Authenticode certificate purchase required). Store submission remains disabled until explicitly approved by the owner.
