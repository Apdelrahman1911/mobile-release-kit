# Mobile Release Kit on Windows

Mobile Release Kit Desktop `0.2.15` ships an ordinary Windows x64 MSI installer (`MobileReleaseKit-0.2.15-windows-x64.msi`) and a Microsoft Store-ready MSIX package (`MobileReleaseKit-0.2.15-windows-x64.msix`, Store submission disabled by default) targeting x64 Windows with the managed Microsoft Edge WebView2 Evergreen runtime and an interactive desktop. Launch the app as an ordinary user; elevated startup is refused by default and controlled elevated operations are bounded by the Windows elevated-mode policy (`elevated_policy.rs`).

> **Note on Windows Authenticode signing:** The CI Authenticode signing hook (`Invoke-WindowsAuthenticodeSign.ps1`) is integrated and automatically signs when a code-signing certificate is configured; until a production Authenticode certificate is provisioned by the release owner (#22, #32), verify downloads strictly via GitHub Build Provenance Attestations and `SHA256SUMS`.

1. Download the MSI from the GitHub release and [verify its checksum and provenance](verification.md). Run the MSI and follow the Windows Installer prompts.
2. Open **Mobile Release Kit** as your signed-in user (or run `mrk --version` / `mrk capabilities --json` from PowerShell). If startup reports a missing WebView2 runtime, install the managed Evergreen runtime before retrying.
3. Credentials are stored using the native Windows DPAPI OS-backed credential vault (`CryptProtectData` / `CryptUnprotectData` with per-user scope and entropy binding). Local Android build/signing workflows (`keytool`, `jarsigner`, bundled Python engine, Direct Store Delivery) run directly on Windows.
4. To upgrade, save your work, quit the app, and run the verified replacement MSI. N-1 upgrades preserve user data, downgrades are refused, and MSI repair is verified in CI.
5. To uninstall, open **Settings → Apps → Installed apps**, select **Mobile Release Kit**, and choose **Uninstall**. User settings and project folders are retained. To remove retained data, use **Settings → Remove app data**, `mrk remove-data`, or see [Retained data](retained-data.md).

Apple Xcode / local iOS signing requires macOS; Android builds, signing, Git/GitHub workflows, and Direct Store Delivery are supported natively on Windows.
