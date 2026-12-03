# Mobile Release Kit on macOS

The signed 0.2.13 candidate targets Apple Silicon and macOS 26.0 or later. Intel and earlier macOS versions await qualification. Use the Install and Remove disk images from the same published desktop release.

1. Follow [Verify your download](verification.md) for both disk images. Open the Install image and double-click **Install.pkg**. Keep its signed sidecars beside the package and follow macOS Installer.
2. Open **Mobile Release Kit** from Applications. Allow the bundled runtime to initialize. If Gatekeeper refuses the package, stop and check the release and the verification results.
3. To upgrade, save work and choose **Prepare and Quit**. Check that the release notes list your installed version as an accepted predecessor. Run the new Install package and reopen the app. The 0.2.13 candidate supports the enrolled signed 0.2.12 upgrade. Unknown installs and downgrades can be refused.
4. To uninstall, open the matching Remove image and launch **Uninstall Mobile Release Kit**. Choose **Uninstall App (Keep My Data)** and wait for the completion report. Keep the matching media if removal is interrupted.
5. To erase retained app data, use **Uninstall App & Delete All Data** and confirm the second prompt. For cleanup after a previous uninstall, see [Retained data](retained-data.md).

The [macOS qualification record](../../desktop/packaging/macos-release-qualification.md) distinguishes hosted tests from physical-device results.
