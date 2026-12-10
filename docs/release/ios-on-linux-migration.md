# ios-on-linux migration: Apple targets on ubuntu-24.04

Status: **macOS app compiles, links, signs (ad-hoc) and packages on ubuntu-24.04;
it cannot replace the Developer ID release.** ios-on-linux `df4a624` closed #1–#3
(public toolchain assets, `setup-apple-sdk` `apple-clt` MacOSX.sdk, `package-macos`).
With the owner's acceptance of Apple's Xcode and Apple SDKs Agreement, a full
0.2.15 macOS test app was built on Linux and installed side-by-side on the owner's
Mac. Its shell refuses to start outside the Developer ID installed-entry chain, by
design. Developer ID signing, notarization and the installed-entry/pkg chain stay
on macOS. Details and remaining gaps are below.

- Integration branch: `integration/ios-on-linux-0.2.14` (isolated, Desktop
  version 0.2.14). `desktop-v0.2.13` and its `bce159f6` provenance are untouched.
- Workflow: `.github/workflows/ios-on-linux-apple-targets.yml`. It uses zero
  secrets, no macOS runners, and does no signing or publishing.
- ios-on-linux under test: `ios-linux/ios-on-linux@b7ccfaf25aca877266545f978450154569652add`.
  - x86sim release `v0.11.0-wave-l`, AppImage
    `x86sim-0.11.0-276-g93913fca-x86_64.AppImage`, SHA-256 `e7bc2198…f885e`.
  - xtool source pin `ios-linux/xtool@280c93a8c2d8258a190359c17171e059df085c2b`.
  - xtool OCI `ghcr.io/ios-linux/qualification-xtool-ci@sha256:f4ea0766…c5ca`.
- Runner image: `ubuntu-24.04`, image version `20261129.29.1`.

## What MRK is, and what ios-on-linux can serve

Mobile Release Kit is a **desktop** application (Tauri/Rust, macOS/Windows/Linux)
that drives *users'* iOS and Android projects. MRK itself ships no iOS app.
ios-on-linux cross-builds and simulates **iOS** apps. It does not provide a
macOS SDK, macOS app linking, or Developer ID signing and notarization. So the
MRK targets split like this:

| MRK target | Can run on ubuntu-24.04 with ios-on-linux? | Result |
|---|---|---|
| ios-on-linux toolchain fetch and verify (x86sim AppImage, components, xtool pin) | Yes | **PASS**, 35 s job |
| SDK-free ARM64 Apple Mach-O codegen (iOS sim, iOS device, macOS arm64/x86_64 objects) | Yes (clang-18 recipe) | **PASS** |
| Pull the pinned xtool binary (OCI) | No, gap **IOL-1** | **GAP** |
| Provision a MacOSX SDK through ios-on-linux (owner Xcode archive, xtool, x86sim AppImage) | No: no archive secret exists; xtool and the ios-on-linux tree ship no SDK; x86sim has only a 57-file iOS `nosdk` stub, gap **IOL-2** | **GAP** (measured) |
| Compile `macos-installed-native` and `mobile-release-kit-desktop` for `aarch64-apple-darwin` / `x86_64-apple-darwin` with `SDKROOT`/`--sysroot` wired | Attempted against the only Darwin tree available (x86sim `nosdk`): fails at `Security/Security.h`, **IOL-2** | **GAP** |
| Link a macOS `mrk` / desktop binary | Attempted with lld-18 and the same sysroot: stops at the same missing headers (no libSystem/framework `.tbd` stubs either), **IOL-2** | **GAP** |
| Boot the iOS 27.2 simulator (x86sim) for MRK's iOS project journeys | No: needs Apple-licensed `XcodeSystemResources.pkg`, gap **IOL-3** | **GAP** |
| Developer ID signing, notarization, stapling of the macOS package | No. Out of scope: secrets stay in the protected `macos-developer-id` environment (required reviewer, `main`/`release/*`/`desktop-v*` only) | Not attempted, by design |
| Desktop 0.2.14 Linux build (mrk CLI + shell) with SHA256SUMS and SLSA provenance | Yes (plain ubuntu-24.04, not ios-on-linux) | **PASS**, 17.1 min (run 48456789671) |

## Runs

| Run | Commit | Notes |
|---|---|---|
| [48454313911](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48454313911) | `e7f76daa` | First run: Rust Apple jobs refused by MRK build script (compiler tuple), cancelled by the next push |
| [48454713204](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48454713204) | `0a77938b` | Toolchain job **PASS** (35 s); Rust Apple jobs: IOL-2 (cc-rs `stdint.h` → `bits/libc-header-start.h` not found) |
| [48455280788](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48455280788) | `aa7b99b8` | Superseded: that check compiled with **no** SDK wired (Linux glibc headers), so its `bits/libc-header-start.h` error proved nothing about ios-on-linux |
| [48456530292](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48456530292) | `8f4d0c03` | SDK provisioning across all three ios-on-linux routes: no MacOSX SDK; x86sim `nosdk` tree found (3 of 22 required items) |
| [48456789671](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48456789671) | `e4c1d645` | Real compile with `SDKROOT`/`-isysroot`/`--sysroot` wired to the x86sim `nosdk` tree, both Apple targets, 4 units each: `fatal error: 'Security/Security.h' file not found` |
| same run, job "Desktop 0.2.14 Linux build" | `e4c1d645` | **PASS** in 17.1 min: `mrk` exits 3 for `status --json`; SHA-256 `mrk` `9d37a8f9…74a9f`, `mobile-release-kit-desktop` `c96ef265…8233e`; build provenance attestation [79018680](https://github.com/Apdelrahman1911/mobile-release-kit/attestations/79018680) (unsigned, not published) |

### Timings compared with macOS runners

| Job | Runner | Wall time | Queue before start |
|---|---|---|---|
| ios-on-linux toolchain (fetch, verify, unpack 289 MB AppImage, Mach-O codegen) | ubuntu-24.04 | 35 s | < 1 min |
| SDK provisioning + Apple-target compile attempts (stops at IOL-2) | ubuntu-24.04 | 3.5–3.8 min | < 1 min |
| `Native tests and build (macos-26)`, Desktop CI, PR #126 run 47352169353 | macos-26 | 23.9 min | ~93 min after the Ubuntu job started |
| `Native tests and build (macos-26-intel)`, same run | macos-26-intel | 60.0 min | ~80 min |
| `macOS / main-release-build` (signed and notarized 0.2.13), run 47041354590 | macOS | 5 h 37 min end to end | n/a |

The Linux lane is much faster and has no macOS queue. It only covers the parts
listed as PASS above, though, so it **does not replace** the macOS build,
signing, notarization, or acceptance runs.


## macOS 0.2.15 test app built entirely on ubuntu-24.04 (after ios-on-linux `df4a624`)

- **Workflow:** `.github/workflows/macos-app-on-linux.yml`. Run
  [48469509057](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48469509057),
  commit `0497d4f5`, ubuntu-24.04, ios-on-linux `df4a6240`
  (`setup-toolchain`, `setup-apple-sdk` `sdk_mode: apple-clt` with
  `accept_apple_clt_license: true` accepted by the repository owner, `package-macos`).
- **SDK:** Apple MacOSX.sdk 27.2 (CLT). Security.h, AuthSession.h, AppKit.h,
  ServiceManagement.h and bsm/libbsm.h are present. IOL-2 is resolved upstream (ios-linux/ios-on-linux#3).
- **Real compile and link for `aarch64-apple-darwin`:** `macos-installed-native`
  (C/ObjC through cc-rs), `mrk` (`installed-cli`) and `mobile-release-kit-desktop`
  (`desktop-shell,custom-protocol`, frontend embedded) in 17.2 min. Both outputs are
  ARM64 `MH_EXECUTE`, macOS minos 15.0, sdk 27.2.
- **Bundle:** "Mobile Release Kit Linux Test.app", `CFBundleIdentifier`
  `dev.mobile-release-kit.desktop.linuxtest` (side-by-side, never the 0.2.13 data
  folder), version 0.2.15, rcodesign **ad-hoc** signature (no Team ID, not
  notarized), `.dmg` and flat `.pkg`, SHA256SUMS, build provenance
  [79048967](https://github.com/Apdelrahman1911/mobile-release-kit/attestations/79048967).
  - `.dmg` `8e8bee1f0c7586d69277dc11121be415a7508fbfde6ec76ba20e83e49820d56f`
  - `.pkg` `11663fd7132e75c837346202f9491ddb38c30f790f2d53f4d2510785365b5602`
  - main executable `0ddceab43319c23265d7b05cb30e3c8b33bcb57084b1a7d932da916cd21e615a`
  - `Contents/Resources/mrk` `9ff244bb121a839cc3b06dd8301b108b5caa7a1b8574dd2b6c5f66b46f479a08`
- **Installed on the owner's Mac (macOS 27.0, arm64), with the owner's approval, side-by-side:**
  - The downloaded `.dmg` SHA-256 equals CI, and the installed executable and `mrk` hashes equal CI.
  - `codesign --verify --deep` reports valid with the designated requirement satisfied.
    `--strict` fails only on `com.apple.FinderInfo` xattrs that the hybrid DMG adds
    (ios-linux/ios-on-linux#5).
  - `spctl` rejects the app (ad-hoc, not notarized). No quarantine attribute was present
    and nothing was stripped.
  - `/Applications/Mobile Release Kit.app` (0.2.13), its user data folder and
    `/Library/Application Support/MobileReleaseKit` were snapshotted before and after
    the launch attempts: **unchanged**.
- **Launch result:** `open` and a direct exec both exit **1 with no window or output**.
  `shell::run()` on macOS admits the ordinary GUI only through
  `mrk_macos_installed_native::installed_entry::admit_once()`, the C/exec handoff
  from the Developer ID installed entry, and the shipping image is the separate
  `macos-installed-desktop-image` cdylib, never this bin. There is no runtime bypass,
  and none was added. A launchable Linux-built GUI would need the installed-entry,
  desktop-image and pkg chain, plus Developer ID signing so its
  `anchor apple generic … certificate leaf[subject.OU]` requirements can be
  satisfied. That stays a macOS-runner, `macos-developer-id` job.
- **`mrk --version`** prints the CLI protocol line (`mrk application-observation
  protocol 1`), not the app version. The 0.2.15 version is in `Info.plist`.
- **Upstream defects filed:** ios-linux/ios-on-linux#4 (`make_dmg` fails when
  `app_name` is longer than 32 characters, the xorriso volume id limit) and #5 (FinderInfo xattrs in the DMG).

## Defect and gap reports

### IOL-1: pinned xtool OCI image cannot be pulled outside the `ios-linux` org (toolchain distribution defect)

- **Issue:** https://github.com/ios-linux/ios-on-linux/issues/1
- **Run:** 48454713204, job "ios-on-linux toolchain", step "Try to pull the pinned xtool OCI image".
  Commit `0a77938b`, image ubuntu-24.04 `20261129.29.1`, ios-on-linux `b7ccfaf2`.
- **Command:** `oras manifest fetch ghcr.io/ios-linux/qualification-xtool-ci@sha256:f4ea07662d0179453a23ffae018bba1fbe478012990da68b97773c0499a5c5ca`
  after `oras login ghcr.io` with the workflow `GITHUB_TOKEN` (`packages: read`).
- **Error:** `Error response from registry: failed to fetch the content of "ghcr.io/ios-linux/qualification-xtool-ci@sha256:f4ea…c5ca": … not found`
- **Root cause (toolchain side, not MRK config):** the `qualification-xtool-ci`
  and `qualification-x86sim-ci` packages have visibility **private** and are
  linked to `ios-linux/ios-linux-qualification`. Another repository's
  `GITHUB_TOKEN` cannot read them. ios-on-linux publishes a public release
  mirror for x86sim only. There is no public xtool binary, so the documented
  reusable `build-ios-linux.yml` (`uses: ios-linux/ios-on-linux/.github/workflows/build-ios-linux.yml@main`)
  cannot work for any external caller.
- **Minimal reproduction:** in any repository outside `ios-linux`, run
  `oras login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$GITHUB_TOKEN"; oras manifest fetch <XTOOL_IMAGE>`.
- **Proposed fix:** publish the pinned xtool AppImage as a public release asset
  with `SHA256SUMS`, as was done for x86sim in `v0.11.0-wave-l`, or make the
  `qualification-xtool-ci` package public. Then point `build-ios-linux.yml` at it.
- Filed upstream: see the final report (only in `ios-linux/ios-on-linux`).

### IOL-2: no MacOSX SDK available through ios-on-linux (filed ios-linux/ios-on-linux#3; RESOLVED upstream in `df4a624`, see the 0.2.15 section)

- **Issue:** https://github.com/ios-linux/ios-on-linux/issues/3
- **Run:** [48456789671](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/48456789671),
  commit `e4c1d645`, runner `ubuntu-24.04` image `20261129.29.1`, ios-on-linux
  `b7ccfaf2`, x86sim `0.11.0-276-g93913fca`, xtool source `280c93a8`.
- **Provisioning, every documented route (step "Provision a MacOSX SDK through every ios-on-linux route"):**
  1. Owner Xcode archive (`XCODE_SDK_TAR_ZST_URL`, README section 2.B and
     `build-ios-linux.yml`): this secret is not set in the repository or in
     any of its environments, so the route is absent.
  2. xtool: `SDKBuilder` builds MacOSX/iPhoneOS/iPhoneSimulator SDKs only from
     an `Xcode.xip`/`Xcode.app` input. The pinned xtool source ships 0 SDK
     files (`*.sdk/`, `*.tbd`, `*.framework/Headers/`). The ios-on-linux tree also ships 0.
  3. x86sim AppImage (39,684 files): there is no `*.sdk`. Its only Darwin header root
     is `payload/tools/dev/nosdk/headers`, 57 files of iOS-app stubs (UIKit,
     SafariServices, UserNotifications, CoreFoundation, partial Foundation,
     about 17 libc headers).
- **Command** (`SDKROOT` = the x86sim `nosdk` tree, since no real SDK exists):
  `CC_aarch64_apple_darwin=clang-18`; `CFLAGS_*`, `OBJCFLAGS_*` and
  `BINDGEN_EXTRA_CLANG_ARGS_*` all set to
  `--target=arm64-apple-macosx15.0 -isysroot $SDKROOT --sysroot=$SDKROOT -mmacosx-version-min=15.0`;
  `CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=clang-18` with `-fuse-ld=lld` and
  sysroot link args; then
  `cargo build --locked --release --manifest-path desktop/native/macos-installed-native/Cargo.toml --target aarch64-apple-darwin`.
  The same was done for the desktop `cargo check`, the `mrk` link and the desktop link,
  and for `x86_64-apple-darwin`.
- **Error (all 8 attempts):** `src/install_producer.m:7:10: fatal error: 'Security/Security.h' file not found`.
- **Missing MacOSX SDK surface (measured by `.github/scripts/iol_sdk_survey.py`):**
  - Framework headers: Security (incl. `AuthSession.h`), AppKit, ApplicationServices, ServiceManagement.
  - `.tbd` link stubs: all six frameworks, `libSystem`, `libbsm`.
  - Headers: `stdint.h`, `pthread.h`, `sys/{acl,event,vnode,attr,xattr,mount}.h`,
    `membership.h`, `bsm/libbsm.h`, `mach-o/dyld.h`, `Block.h`, `uuid/uuid.h`,
    `CommonCrypto/CommonDigest.h`.
  - Present: CoreFoundation.h, Foundation.h (partial), `dispatch/dispatch.h`,
    `TargetConditionals.h`.
- **Root cause:** a toolchain-scope and licensing limit, not an MRK defect. ios-on-linux
  targets iOS apps, and a full SDK comes only from an Apple-licensed Xcode archive that
  the user supplies. The earlier run 48455280788 compiled with no SDK wired, so its
  glibc error is superseded by this measurement.
- **Proposed fix:** ios-on-linux documents the macOS route and exports
  `SDKROOT` from `xtool sdk install --slim` (issue #3). For MRK, there are two options, and choosing one is the owner's call:
  provide an authorized Xcode SDK archive as a protected secret (the lane above
  then wires it automatically and the compile becomes real), or keep the macOS
  compile on macOS runners (current state).

### IOL-3: x86sim simulator boot needs Apple-licensed simulator resources

- **Requirement (from `run-ios-x86sim.yml` / README):**
  `x86sim ctl xip applesim ./XcodeSystemResources.pkg` before
  `x86sim runtime fetch 24B8117`.
- **Root cause:** licensing input, not a defect. MRK has no
  `XCODE_SYSTEM_RESOURCES_PKG_URL`.
- **Proposed fix (owner decision):** provide the package as a protected secret
  to qualify MRK's iOS project journeys (#63) on Linux, or keep them on macOS.

### IOL-4: ios-on-linux README misstates Mobile Release Kit's qualification (documentation defect)

- **Issue:** https://github.com/ios-linux/ios-on-linux/issues/2
- **Where:** `README.md` §4.1, row 02, in `ios-linux/ios-on-linux@b7ccfaf2`. It
  lists "Mobile Release Kit … Rust/Tauri 2 + ObjC/Cocoa (macOS target) … PASS
  signed ARM64 `.app` + `.dmg` … Qualified".
- **Root cause:** MRK's signed `.app`/`.dmg` is built, signed, and notarized
  on macOS runners (`macOS / main-release-build`, run 47041354590) with
  Developer ID secrets. ios-on-linux cannot build or sign macOS apps (IOL-2),
  and this run shows MRK's macOS target does not build on the Linux toolchain.
- **Proposed fix:** mark MRK as "Out of scope (macOS desktop target)" or "SDK-free codegen only".

## Security and provenance controls kept

- Workflow permissions are `contents: read`. The 0.2.14 Linux build job alone
  adds `id-token: write` and `attestations: write` for SLSA build provenance.
- The x86sim AppImage is verified against both the release `SHA256SUMS` and an
  independently pinned SHA-256 before unpacking. The ios-on-linux and xtool
  sources are pinned by full commit SHA.
- No signing material is used. No signature is produced, faked, or bypassed.
  Developer ID signing and notarization stay in the protected environment.
