# Mobile Release Kit on Windows

The installer targets x64 Windows with the managed Microsoft Edge WebView2 Evergreen runtime and an interactive desktop. Launch the app as an ordinary user. It refuses elevated sessions and the built-in Administrator. The minimum Windows client version and ordinary MSI lifecycle await [Windows installer qualification](https://github.com/Apdelrahman1911/mobile-release-kit/issues/31).

Use these steps when the desktop release lists a production MSI for your version. The current NONSHIPPING MSI and disposable test transform are for installer testing.

1. Download the MSI from that release and [verify its checksum and provenance](verification.md). Open the MSI and follow the Windows Installer prompts.
2. Open **Mobile Release Kit** as your signed-in user. If startup reports a missing WebView2 runtime, install the managed Evergreen runtime before retrying.
3. To upgrade, save your work, quit the app and check the supported upgrade paths in the new release notes. Run the verified replacement MSI and reopen the app.
4. To uninstall, open **Settings → Apps → Installed apps**, select **Mobile Release Kit** and choose **Uninstall**. User settings and project folders are retained. See [Retained data](retained-data.md) for optional removal.

Apple signing and the private Apple vault are unavailable on Windows. The current test package has no supported end-user install path.
