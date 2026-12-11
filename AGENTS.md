# Agent notes

## macOS builds and releases

- Build, sign, notarize, staple and package every macOS artifact on `ubuntu-24.04` with `.github/workflows/macos-release-linux.yml` ([docs/macos-release-on-linux.md](docs/macos-release-on-linux.md)). This covers the app, `Install.pkg`, `Remove.pkg`, the Install and Remove images and the uninstaller.
- Use `macos-*` runners only to verify the Linux-built output (codesign, stapler, spctl, pkgutil, hdiutil) and for live install tests (`[live]`). Do not add build, signing or notarization steps to macOS jobs.
- Do not run builds, packaging or tests on a developer Mac. Locally, edit, use `git`/`gh`, and dispatch or inspect Actions runs.
- Write macOS helpers in C or Objective-C until `ios-on-linux` supports Swift in `apple-clt` mode ([ios-linux/ios-on-linux#10](https://github.com/ios-linux/ios-on-linux/issues/10)).
- Stage tags go in the head commit message only, never in a commit body. Batch related fixes into one run, and reuse the pinned runs (`MRK_LINUX_*_RUN`) instead of rebuilding unchanged stages.
- Never weaken signature, notarization, descriptor or provenance checks. Never leave key material in an artifact: keep `macos-linux-wipe-keys` and `macos-linux-artifact-guard` before every upload.
- Published releases and their source commits are immutable: never retag, re-upload or overwrite them.
