# Windows User-Controlled Elevated Mode — Threat Model & Boundary Proposal (#81)

> **Status:** Design and threat-model proposal drafted for independent security review. **No runtime Windows elevated-token admission check has been relaxed or modified yet.** Normal non-elevated execution remains the sole admitted desktop session mode until an independent security review approves this boundary and the owner confirms which concrete machine-level administrator operation(s) require elevation.

## 1. Security Objective (OD-12)

Keep normal non-elevated execution (Medium Integrity Level) as the default for Mobile Release Kit Desktop on Windows, while defining a fail-closed, explicitly user-initiated boundary for optional administrator operations without weakening credential vault isolation, user-profile file ACLs, or WebView2 isolation.

## 2. Proposed Privilege Boundary

| Responsibility | Execution Context | Integrity / Token | Allowed Operations |
|---|---|---|---|
| Desktop UI, WebView2 host, project files, Git/GitHub, Android builds, credential vault | Ordinary user session (default) | Medium IL, standard interactive user token | All everyday Desktop workflows; exclusively owns user-profile writes and OS credential vault access |
| Machine-level administrator session (explicitly opt-in via UAC) | Separate installed native administrator session | Interactive High IL, full linked UAC token matching the same interactive user's SID and logon session | Fixed, allowlisted machine-level operations only, with a persistent visible Administrator banner/indicator |
| MSI install, upgrade, repair, runtime publication | Windows Installer deferred custom action (`MrkInstallerTransaction.dll`) | `NT AUTHORITY\SYSTEM` (`S-1-5-18`) | Existing immutable runtime publication & guard transaction (remains completely separate) |

## 3. Token & Session Admission Invariants (Proposed)

An elevated session may only be admitted when **all** of the following hold:

1. **Explicit user intent**: Launched only via explicit user action / UAC consent (never auto-elevated via `requireAdministrator` manifest).
2. **Interactive High IL linked token**: `TokenElevationTypeFull` with a valid linked Medium token (`TokenLinkedToken`), enabled `BUILTIN\Administrators` (`S-1-5-32-544`), and active interactive logon session (`WindowStation` interactive check).
3. **Same-user SID & session binding**: The elevated token's user SID and Terminal Services session ID must match the active interactive user session.
4. **Explicitly rejected tokens (fail-closed)**:
   - `NT AUTHORITY\SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, or any non-interactive service session (Session 0).
   - Over-the-shoulder / alternate-credential elevation (`runas` as a different user).
   - Impersonation tokens, restricted tokens, AppContainer tokens, or UIAccess tokens.
   - Built-in Administrator account (`RID 500`) by default unless explicitly opted in and approved in security review (since `RID 500` runs with no split Medium linked token when Admin Approval Mode for Built-in Administrator is disabled).

## 4. Threat Analysis & Required Mitigations

### 4.1 Credential Vault Isolation (DPAPI / Windows Credential Manager)
- **Risk**: An elevated session accessing or rewriting DPAPI-protected / Credential Manager secrets could silently broaden exposure or confuse cross-user credentials.
- **Mitigation**: Keep credential vault reads/writes strictly in the Medium IL user session. Elevated native operations receive zero vault handles and never touch user credentials.

### 4.2 File Ownership & ACL Compatibility
- **Risk**: Files or directories created by an High IL / Administrators process in `%LOCALAPPDATA%` or a user's project directory can inherit Administrators-only owner/DACLs, rendering them unwritable or undeletable by the ordinary Medium IL session.
- **Mitigation**: Elevated code must **never** write inside `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`, or user project workspaces. If any machine-scope log or receipt must be readable by the ordinary session, write it under a dedicated machine-owned path (`%ProgramData%\Mobile Release Kit\`) with explicit read-only ACLs for the interactive user SID and no write path from Medium IL.

### 4.3 Elevated WebView2 Surface
- **Risk**: Running Chromium/WebView2 at High IL expands browser renderer/plugin/IPC attack surface and risks mixing Medium/High WebView2 user-data folders (causing lock/ACL corruption).
- **Mitigation**: Do **not** run WebView2 at High IL. Keep the entire WebView2 UI strictly in the Medium IL session; use a small, fixed native administrator UI/dialog or narrowly scoped native helper for any approved machine-level action.

### 4.4 Command & Path Injection
- **Risk**: Allowing arbitrary commands, arbitrary environment variables, or arbitrary executable/project paths across the Medium→High boundary turns the elevated mode into a local privilege escalation gadget.
- **Mitigation**: Never accept generic commands, shell strings, or untrusted filesystem paths from callers. Every elevated action must be a fixed, compiled operation identifier with validated parameters.

## 5. Open Decisions Required Before Implementation

1. **Concrete administrator operation roster**: Issue #81 does not yet enumerate which specific machine-level operations require elevated execution beyond the existing `SYSTEM` MSI installer. The owner must name the exact allowlisted operation(s) before admission code is written.
2. **Built-in Administrator (`RID 500`) policy**: Confirm whether `RID 500` remains refused (recommended) or requires an explicit secondary warning when no linked Medium token exists.
3. **Independent security review (#30)**: An independent security review must sign off on this boundary and any explicit check adjustments before modifying `desktop/native/windows-installed-native/` or `desktop/src-tauri/src/shell_windows.rs`.
