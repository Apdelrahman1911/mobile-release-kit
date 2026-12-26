# macOS release on Linux

Since Desktop 0.2.14, every macOS release artifact is built, signed, notarized and stapled on `ubuntu-24.04`. This covers the app, the installer chain, `Install.pkg`, `Remove.pkg`, both UDZO images and the guided uninstaller. `macOS` runners are used only to verify the Linux-built output and to run live install tests. The workflow is `.github/workflows/macos-release-linux.yml`.

## Toolchain

- [`ios-linux/darwinkit`](https://github.com/ios-linux/darwinkit) (`v1.2.5`), pinned by commit (`IOL_SHA`):
  - `setup-toolchain` (cargo-zigbuild, rcodesign, packaging tools);
  - `setup-apple-sdk` with `sdk_mode: apple-clt` (Apple CLT `MacOSX.sdk`; the license is accepted in the workflow).
- `rcodesign` handles Developer ID code signing (hardened runtime), Installer signing of flat packages, signing of UDIF images, notary submission and stapling.
- Flat packages are written by `desktop/tools/macos_linux_package.py`. It produces the xar layout with the TOC in document order, the cpio/gzip members, and the Distribution in productbuild's output form (`#MobileReleaseKit.pkg`).
- Images are made with `mkfs.hfsplus`, `hfsplus` and `dmg`. The Install and Remove sidecars carry the Finder invisible flag, which macOS reports as `UF_HIDDEN` (`macos_linux_package.py hfs-hide`).
- Swift: `setup-apple-sdk` with `install_swift: 'true'` stages the CLT Swift runtime and modules and a matching swift.org Linux `swiftc` ([ios-linux/ios-on-linux#10](https://github.com/ios-linux/ios-on-linux/issues/10)). The Applications launcher (`desktop/native/macos-applications-launcher/main.swift`) is built for the release's target architecture, because the stager admits a thin Mach-O for that target. The guided uninstaller (`desktop/native/macos-uninstaller/main.swift`, a port of `main.applescript`'s dialogs and flow) is built as a universal arm64 + x86_64 `Contents/MacOS/applet` by `desktop/tools/macos_linux_swift_uninstaller.sh` and signed with one identifier for both slices.

## Stages

Each job runs only when its tag is in the head commit message (never put a tag in a commit body). The tags are:

| Tag | Job | Runner |
|---|---|---|
| `[compile]` | cross-compile every shipping native component (`aarch64-apple-darwin`) plus universal Swift uninstaller, unsigned, and validate every Mach-O with `macos_linux_release.py probe --require-uninstaller` | ubuntu |
| `[compile-x86_64]` | cross-compile every shipping native component (`x86_64-apple-darwin` Intel) plus universal Swift uninstaller, unsigned (`macos_min` `26.0` or `15.0`), and validate every Mach-O with `macos_linux_release.py probe --require-uninstaller` | ubuntu |
| `[prepare]` | runtime/Store selection, signed Python projection, Store restore, runtime composition, packaging selection, Android support | ubuntu |
| `[tools]` | cross-build `mrk-github-seal` + extract immutable `desktop-v0.2.14` `gh`, Developer ID sign both (`rcodesign`), strict `codesign` & probes on `macos-26`, emit Linux-signed GitHub tools capsule | ubuntu (+ macos-26 verify) |
| `[store]` | cross-build Ruby 3.3.14 + OpenSSL 3.5.9 + libyaml 0.2.5 + Bundler 4.0.16 + Fastlane 2.235.0, Developer ID sign every Mach-O (`rcodesign`), strict `codesign` & `verify_macos_store_runtime.rb` probes on `macos-26`, emit Linux-signed Store capsule | ubuntu (+ macos-26 verify) |
| `[build]` | cross-compile, Developer ID sign and stage the app on `ubuntu-24.04` | ubuntu |
| `[notarize]` | notarize and staple app, payload and launcher; final ticket-bound input | ubuntu |
| `[package]` | `mrk-macos-install`, scripts-only component, product, Installer sign, notarize, staple | ubuntu |
| `[image]` | producer descriptor and signature, Install image, sign, notarize, staple | ubuntu |
| `[remove]` | Remove package, remove descriptor, uninstaller app, Remove image | ubuntu |
| `app-verify` | `macos-26` verification of the signed and notarized app (`codesign`, `stapler`, `spctl`, root ticket CDHash coverage, `syspolicy_check`) running immediately after `[notarize]` (in parallel with `[package]`, before `Install.pkg` notarization) | macos-26 |
| `media-verify` | consolidated `macos-26` verification pass covering `pkgutil`, `stapler`, `spctl`, `codesign`, `hdiutil`, `lipo`, `otool`, and producer signature verification for `Install.pkg`, `Install.dmg`, `Remove.pkg`, and `Remove.dmg` | macos-26 |
| `[live]` | live install tests (`fresh`, `update` from the previous release, `remove`, `uninstaller`, `delete-data`) with `desktop/tools/macos_update_check.py` | macos-26 |
| `[release]` | on protected `main` only, and only when every stage, macOS check and live mode passed in the same run: binds both descriptors to the packages, writes `RELEASE-MANIFEST.json` and `SHA256SUMS`, attests the media and creates the draft `desktop-vX.Y.Z` release (environment `release`). On `release/macos-on-linux` it is a dry run on the pinned runs that creates nothing. | ubuntu-24.04 |

The stages chain inside one run. When a commit omits an earlier stage, a later stage reuses the run pinned in the workflow `env` (`MRK_LINUX_*_RUN`). Each verify job can also reuse its pinned run by itself (`[pkgverify]`, `[imgverify]`).

## Credentials and approvals

- The jobs that use secrets run in the `macos-developer-id` environment. The secret names are unchanged: `MRK_MACOS_DEVELOPER_ID_P12_*`, `MRK_MACOS_INSTALLER_P12_*` and `MRK_MACOS_NOTARY_API_KEY_BASE64`.
- `.github/actions/macos-linux-identities` materializes the keys. `macos-linux-wipe-keys` (with `if: always()`) and `macos-linux-artifact-guard` run before every upload.
- Each producer descriptor is signed with the Developer ID Application key (RSA PKCS#1 v1.5, SHA-256) and verified against `desktop/packaging/macos-install-producer-certificates/leaf.der` before upload.

## Version bump

1. Edit `desktop/macos-installed-inputs/build-release.json`: set `packageVersion` and the next `macos26-arm64-desktop-NN`. Project the version into the fields listed by `desktop/tools/desktop_version.py`, and update the release id in the Intel row and in `REMOVAL_RELEASES`.
2. Append the previous published release (`N-1`) to `producer-history.json` `acceptedPredecessors` (dropping the oldest row when needed to stay within the 12-entry cap) and update the `live-media` `previous` selection in `.github/workflows/macos-release-linux.yml` to match. Take the row from that release's Install image `producer.json` (`releaseSet.current`); its sha256 must equal `descriptorSha256` in the release manifest. `tests/desktop/test_macos_update_check.py` enforces this N-1 continuity and workflow alignment automatically in `Desktop CI`.
3. Push one commit with all of `[prepare] [build] [notarize] [package] [image] [remove] [live] [lint]`. Once it passes, pin the run ids.
4. After the pull request is merged, dispatch the workflow on `main` with `stages` set to all of those plus `[release]`. Check the draft's asset digests against `RELEASE-MANIFEST.json`, then publish it. Published releases are never edited or replaced.

## Permanent live-test reference & retired Mac-runner workflows

- `live-media` / `live-install` (`update` and `fresh-published`) fetch the immediate predecessor published release's `Install.dmg` (currently `desktop-v0.2.14`) directly from the immutable GitHub Release (`releaseTag` + pinned `imageSha256` + `packageSha256`) rather than expiring GitHub Actions build artifacts.
- The 27 retired Mac-runner build, signing, packaging, and `verify/*` workflows (`desktop-macos-*.yml`, excluding the active Linux/macOS hybrid `desktop-macos-native-compatibility.yml`) have been removed and superseded by `.github/workflows/macos-release-linux.yml`.
- Cross-platform 3-OS UI & visual geometry verification (`.github/workflows/desktop-ui-audit-3os.yml`, using `ui-test-actions@v5.9.0`) is gated to `workflow_dispatch` so routine PRs stay at zero automatic `macos-*` runners.
