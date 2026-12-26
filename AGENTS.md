# Agent notes

## macOS builds and releases

- Build, sign, notarize, staple and package every macOS artifact on `ubuntu-24.04` with `.github/workflows/macos-release-linux.yml` ([docs/macos-release-on-linux.md](docs/macos-release-on-linux.md)). This covers the app, `Install.pkg`, `Remove.pkg`, the Install and Remove images and the uninstaller.
- Use `macos-*` runners only to verify the Linux-built output (codesign, stapler, spctl, pkgutil, hdiutil) and for live install tests (`[live]`). Do not add build, signing or notarization steps to macOS jobs.
- Do not run builds, packaging or tests on a developer Mac. Locally, edit, use `git`/`gh`, and dispatch or inspect Actions runs.
- Build Swift macOS helpers with `ios-linux/darwinkit` (`v1.2.5`) `setup-apple-sdk` (`sdk_mode: apple-clt`, `install_swift: 'true'`) and `$SWIFTC $SWIFT_MACOS_*_FLAGS`. Sign universal binaries with an explicit `rcodesign --binary-identifier` so both slices carry the same identifier.
- File toolchain, SDK, signing, packaging or notarization problems on `ios-linux/darwinkit` (`ios-linux/ios-on-linux`), and UI test harness problems on `ui-test-actions/ui-test-actions` (`v5.9.0`), each with the run URL and logs. Do not file issues on other upstreams.
- Stage tags go in the head commit message only, never in a commit body. Batch related fixes into one run, and reuse the pinned runs (`MRK_LINUX_*_RUN`) instead of rebuilding unchanged stages.
- Never weaken signature, notarization, descriptor or provenance checks. Never leave key material in an artifact: keep `macos-linux-wipe-keys` and `macos-linux-artifact-guard` before every upload.
- Published releases and their source commits are immutable: never retag, re-upload or overwrite them.
