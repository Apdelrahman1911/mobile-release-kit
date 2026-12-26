# Mobile Release Kit on macOS

Mobile Release Kit Desktop `0.2.15` ships signed, Apple-notarized, and stapled Install and Remove disk images built on `ubuntu-24.04` via `macos-release-linux.yml` with `ios-linux/darwinkit@v1.2.5` and verified on hosted macOS runners. Primary release media targets Apple Silicon (`arm64`) Macs on macOS 26+, with macOS 15.0 and Intel (`x86_64`) cross-build verification automated in CI. Use the Install and Remove disk images from the same GitHub release.

1. Follow [Verify your download](verification.md) for both disk images. Open the Install image and double-click **Install.pkg**. Keep its signed sidecars beside the package and follow macOS Installer.
2. Open **Mobile Release Kit** from Applications. Allow the bundled runtime to initialize. If Gatekeeper refuses the package, stop and check the release and verification results.
3. To upgrade, save work and choose **Prepare and Quit**. Check that the release notes list your installed version as an accepted predecessor. Run the new Install package and reopen the app. Unknown installs and downgrades are refused.
4. To uninstall, open the matching Remove image and launch **Uninstall Mobile Release Kit** (universal `arm64` + `x86_64` Swift app). Choose **Uninstall App (Keep My Data)** and wait for the completion report. Keep the matching media if removal is interrupted.
5. To erase retained app data, use **Uninstall App & Delete All Data** (or **Settings → Remove app data** / `mrk remove-data` before uninstalling). For cleanup after a previous uninstall, see [Retained data](retained-data.md).

The [macOS qualification record](../../desktop/packaging/macos-release-qualification.md) distinguishes hosted verification from physical-device acceptance.
