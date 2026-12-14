# Development and operations runbook

[Handover index](HANDOVER.md) · [Current state](PROJECT-STATUS.md) · [Verification](TEST-MATRIX.md)

## Recover the starting checkout

The supplied physical checkout is `~/Projects/mobile-release-kit-fresh-0213`. Its pre-handoff baseline was verified clean and exact at `90283bc6abef94571024e733f9b77a703541bbcb`. The new handover commit descends from it and only changes Markdown. Use the final published documentation HEAD from the handoff, on `qualification/0213-release-gates`. Product source baseline is still `3af23f78747b631a9e1fa0ad4fb846d4d0de7f15`, signed baseline `61f6a0ce34ac3ed496f9c14026574a9e4c5ee783`.

```sh
git clone --single-branch --branch qualification/0213-release-gates \
  https://github.com/Apdelrahman1911/mobile-release-kit.git mobile-release-kit-resume
cd mobile-release-kit-resume
git status --short --branch
git log -6 --oneline
git rev-parse HEAD 'HEAD^{tree}'
git merge-base --is-ancestor 90283bc6abef94571024e733f9b77a703541bbcb HEAD
git merge-base --is-ancestor f2aef6e216eb77c194a018416ca5193032ab7f12 HEAD
git merge-base --is-ancestor 3af23f78747b631a9e1fa0ad4fb846d4d0de7f15 HEAD
git diff --exit-code 3af23f78747b631a9e1fa0ad4fb846d4d0de7f15 HEAD -- desktop src tests .github
git fsck --connectivity-only --no-dangling
git ls-remote origin refs/heads/main refs/heads/qualification/0213-release-gates \
  refs/tags/desktop-v0.2.13 refs/tags/v0.2.13
```

Before any unrelated local tool setup, read [verification owner and process rules](docs/verification.md), [repository README](README.md#development) and [Desktop resource rules](docs/desktop.md#verification-and-resource-rules). Keep the current primary physical app and its state outside test operations. A failing native/privileged check is not authority to change OS policy. Use explicitly disposable hosted jobs for broad native, process, Store-lane or Installer tests.

## Toolchain and safe focused development

| Tool | Agreed requirements and observed environment |
| --- | --- |
| Python Core | `>=3.11` as published in [pyproject](pyproject.toml). Exact Desktop frontend CI uses CPython `3.14.7`. Earlier exact proof used 3.14.6. Physical default `python3` returned 3.9.6, with `python3.14` independently available on PATH. Select explicitly. |
| Desktop JS | Node `>=22.12.0`, CI Node `24.20.0`. Physical readback `v24.12.0`. Lockfile includes Tauri JS 2.11.1, React 19.3, TypeScript 5.9.3, Vite 7.3.1. Use locked install with lifecycle scripts disabled. |
| Rust | [Source pin](desktop/rust-toolchain.toml) `1.98.0`, [Desktop CI](.github/workflows/desktop-ci.yml) overrides to `1.98.1` for macOS and `1.98.0` otherwise. Match the purpose/profile and target. Ordinary signed native build should run through reviewed workflows. |
| Apple environment | Physical host arm64/macOS 27.0/Xcode 27.0 `27A266a`. Hosted signed acceptance used macOS 26.x arm64 `macos-26`. Original iOS archive positive lane needs admitted Apple Xcode 26.3 `17C529` and its expected SDK/root-owned tool layout. Keep owner Xcode configuration. Intel source lane uses `macos-26-intel`. |
| Android | Synthetic Gradle wrapper project and the repo-selected JDK/SDK/catalogue/install helper. Run pinned tool acquisition from approved sandbox and record actual tool authority. Desktop helper approval is separate from Core's packaged validation. |
| Store | Standalone Core contract and Desktop bundled component are versioned separately. README names Ruby 3.3.12/Fiddle 1.1.2/Bundler 4.0.16 for Core native capture, while the current [Desktop runtime](docs/desktop-store-runtime.md) documents Ruby 3.3.14 and pinned native sources. Follow exact lane pins. Do not substitute homebrew Ruby or install a missing runtime during a release run. |

Examples below are for reviewed narrow, credential-free local work. Inspect actual imports and command scripts first. Arm64 application build/install, owner operations and mixed process test discovery go to disposable hosted queues. No build or product tests were run to make this handoff.

```sh
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
mobile-release --help
python -m unittest discover -s tests/desktop -p test_macos_release_media.py

(
  cd desktop
  npm ci --ignore-scripts
  npm run typecheck
  node --experimental-strip-types --test --test-isolation=none --test-concurrency=1 \
    tests/release-version-edit.test.mjs tests/service-version-prepare.test.mjs
  npm run build
)
git diff --check
```

The Vite command builds the frontend only. Review the bundled tool build policy first. Use a supported Python in the environment for any frontend tests that invoke Python. On explicit ownership fixtures use the canonical `TMPDIR=/private/tmp`, and honor source guidance. A source build does not prove a packaged app, Gatekeeper, privilege, hardware or genuine signed E2E case. Do not use `npm run dev` to test original installed identity.

## CI and efficiency

| Workflow | Runner and purpose | Useful inputs |
| --- | --- | --- |
| [`ci.yml`](.github/workflows/ci.yml) | Release Kit source + installed wheel, Linux `ubuntu-24.04`, macOS native profiles and 48 local-signing shards per supported test OS with guarded aggregate `test` | `verification_target=full` for protected gate; targeted `linux`, `macos`, `play-lanes`, `store-lane-macos`, `signing-adapter[-linux/-macos]`, `signing-matrix-canary` for early feedback. |
| [`desktop-ci.yml`](.github/workflows/desktop-ci.yml) | Linux frontend; native Linux, macOS arm64 + Intel and Windows 2025 builds/verification. Automatic triggers use source path filters. | `platform=macos-arm`, `macos-intel`, `macos`, `linux`, `windows`, `all`. |
| [`desktop-macos-installed.yml`](.github/workflows/desktop-macos-installed.yml) | Protected source preflight, signed parts/full build, persisted carrier, candidate tests, diagnostics. Signing `macos-developer-id`; exact protected main checks in YAML. | `operation`, `target`, `expected_sha`, `preflight_run`, `prepared_source`, `prepared_run`, `test_group`. |
| [`desktop-macos-release-ui.yml`](.github/workflows/desktop-macos-release-ui.yml) | Ordinary signed installed driver with exact original media and independent suite. | `expected_sha`, `build_run`, `carrier_run`, `carrier_attempt`, `qualification_run`, `suite` from `workspace`, `metadata`, `projects`, `cli-read`, `vault-lifecycle`. |
| [`desktop-macos-candidate-consume.yml`](.github/workflows/desktop-macos-candidate-consume.yml) and [`desktop-macos-update-check.yml`](.github/workflows/desktop-macos-update-check.yml) | Existing package consumption, original ordinary app, predecessor, independent maintenance/removal and qualification. Mac target constraints differ per job. | Read exact workflow input and originating ref, prepared IDs and specific consumed artifact. No mutable draft substitution. |
| [Reusable preflight and candidate](.github/workflows/reusable-candidate.yml), [testing](.github/workflows/reusable-external-testing.yml), [production-submit](.github/workflows/reusable-production-submit.yml) | Project callers enforce protected version/project/source and exact committed build. Separate signing/build from Store/OIDC and publishing. | Current task allows only protected sandbox reads/fixture validation. These workflows have authority-sensitive inputs beyond Desktop publication. |
| Sandbox [hosted runs](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions) and [legacy replay](https://github.com/Apdelrahman1911/mobile-release-kit-legacy-acceptance-0213/actions) | Independently verified carrier/installed orchestration, original app and synthetic states, protected provider reads. Legacy pinned .014 fixture. | Each workflow has its own immutable URI, run, attempt and input schemas. Use the retained run's action metadata without inventing an invocation. |

Exact current successful source/ref runs `46378388142` and `46378388428`, signing `46379704766`, preflight `46378421926` and carrier `46399475759` are linked in [the gate ledger](RELEASE-0213-STATUS.md). Main predecessor carrier `46302659259` refused default test group; the retry carried **the same** source bytes. Latest sampled actual sandbox success includes [branch creation and invalid image](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46417944024). Suite failures with valid individual subcases and explicit duplicate cancellations are indexed by [run roster](handover/EXACT-CANDIDATE-EVIDENCE.md#run-inventory). No queued jobs were observed. Prefer `gh run view RUN_ID --json status,conclusion,headSha,url`, exact artifact, then original job. Green branch CI is not an installed case. A source or docs branch push is not protected release authority.

- Batch by compatible user state and setup. One exact signed installation for workspace, metadata, CLI or Vault lanes. Independent Git, provider read, tool and host lanes can progress at once. Sequence fixture-dependent mutation, avoid shared state, retain smallest evidence. Use current exact package and scoped test harness to iterate. Trigger full protected/signing jobs once at a qualified coherent change. Source+installed-wheel control gates do not require any signing secret.
- Original signing took roughly **2 h 11 min** with queue churn plus carrier **22 min**. If run metadata lags, re-read the same exact run and preserve custody instead of signing duplicate bytes. Requires actual-main provenance, even if a product commit matches a reviewed PR tree.
- Source `3af23f78` pins UI Test Actions v4.4.2 in workflow and Python harness. The signed source's workflow pin is v4.2.4. Upstream latest observed in this handoff was [v4.5.2](https://github.com/ui-test-actions/ui-test-actions/releases/tag/v4.5.2) at signed `7c4cbb734494ebc7a11e1c4a0af9861dc84cd14d`. Evaluate compatibility and pass real original replay before changing pinned tools. Core product defects are not resolved by upstream tag changes.

## Protected release operations

Use this command template **only after the applicable new approval**. Run separate commands sequentially and replace shell variables with verified returned IDs. The carrier must reuse the same protected signing result. See [release criteria](RELEASE-0213-STATUS.md#publication-sequence).

```sh
repo=Apdelrahman1911/mobile-release-kit
expected_sha=$(gh api "repos/$repo/branches/main" --jq '.commit.sha')
target=aarch64-apple-darwin
gh workflow run desktop-macos-installed.yml -R "$repo" --ref main \
  -f operation=main-release-preflight -f expected_sha="$expected_sha" -f target="$target"

# After verifying exact successful preflight metadata and approval
gh workflow run desktop-macos-installed.yml -R "$repo" --ref main \
  -f operation=main-release-build -f expected_sha="$expected_sha" \
  -f preflight_run="$preflight_run" -f target="$target"

# After verifying exact successful signed build
gh workflow run desktop-macos-installed.yml -R "$repo" --ref main \
  -f operation=local-desktop-carrier -f prepared_source="$expected_sha" \
  -f prepared_run="$build_run" -f test_group=service-cli -f target="$target"
```

Verify artifact name/attempt, run ID, expected source commit, source tree, GitHub digest, size, unchanged signed bytes and manifest. Download via `gh api "repos/$repo/actions/artifacts/$artifact_id/zip" > "$private_zip"` or a successful `gh run download`; direct bounded API recovered prior timeout. Validate wrapper before any extraction. Exact per-file source/ref/signer workflow plus hosted requirement for attestations and local Apple role checks are in [candidate verification commands](handover/EXACT-CANDIDATE-EVIDENCE.md#continuation-commands-and-paths). Confirm no tag or draft publication. Install/uninstall only on authorized disposable profiles with real standard macOS prompts.

### Protected input names

- macOS signing uses `MRK_MACOS_DEVELOPER_ID_P12_BASE64` and `MRK_MACOS_DEVELOPER_ID_P12_PASSWORD`, separate `MRK_MACOS_INSTALLER_P12_BASE64` and `MRK_MACOS_INSTALLER_P12_PASSWORD`, and `MRK_MACOS_NOTARY_API_KEY_BASE64` in protected workflow scope. Release metadata `MRK_MACOS_INSTALL_SOURCE_COMMIT` and `MRK_IMAGE_RELEASE_ID` are build contracts, not permission. The unsigned advisory check used exact local source and a local validation label. Never reuse that label as release provenance.
- Approved sandbox GitHub reads use protected `PAT_GITHUB_TOKEN`. Google CI WIF uses names such as `MOBILE_RELEASE_GOOGLE_WIF_PROVIDER` and `MOBILE_RELEASE_GOOGLE_SERVICE_ACCOUNT` in the selected protected lane. No need for a new long-lived key. Desktop local auth is a distinct contract.
- Apple product sandbox input names in reusable contracts include `MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_BASE64`, `MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_PASSWORD`, `MOBILE_RELEASE_APPLE_PROVISIONING_PROFILE_BASE64`, `MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64` and `MOBILE_RELEASE_ASC_ISSUER_ID` / `MOBILE_RELEASE_ASC_KEY_ID`. Android `MOBILE_RELEASE_ANDROID_KEYSTORE_BASE64`, `MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD`, `MOBILE_RELEASE_ANDROID_KEY_PASSWORD` and `MOBILE_RELEASE_ANDROID_KEY_ALIAS`. The actual workflow declares applicable fields and scopes. Never expose values. Store mutating workflow keys such as `MOBILE_RELEASE_OPERATION_COMMITMENT_KEY_BASE64` and `MOBILE_RELEASE_PLAY_EDIT_RECOVERY_KEY_BASE64` are outside present authority.
- GitHub CLI sign-in and actual Mac Administrator permission must use secure tool/native prompts. Never put a password or key in command lines, logs, screenshots, Markdown or commits. Keep source workflows, secret/value scopes, permissions and environments under exact reviewed owner controls.

## Workflow file inventory

Names below come from the checked source. Treat each file as the owner of its triggering, targeted branch, native surface and credential admission. Selection, field meanings and release authority remain constrained by the preceding steps.

| File | Checked workflow name |
| --- | --- |
| [ci.yml](.github/workflows/ci.yml) | Release kit CI |
| [desktop-ci.yml](.github/workflows/desktop-ci.yml) | Desktop CI |
| [desktop-cpython-source-build.yml](.github/workflows/desktop-cpython-source-build.yml) | Conventional CPython source build |
| [desktop-environment-diagnostics-native.yml](.github/workflows/desktop-environment-diagnostics-native.yml) | Desktop environment diagnostics native verification |
| [desktop-foundation.yml](.github/workflows/desktop-foundation.yml) | Desktop foundation verification |
| [desktop-github-connection-native.yml](.github/workflows/desktop-github-connection-native.yml) | Desktop GitHub connection native verification |
| [desktop-github-connection-tls.yml](.github/workflows/desktop-github-connection-tls.yml) | Desktop GitHub TLS T1-T3 and T6 with T4-T5 native verification |
| [desktop-github-workflow-apply-native.yml](.github/workflows/desktop-github-workflow-apply-native.yml) | Desktop GitHub workflow Apply native verification |
| [desktop-gnome-session-native.yml](.github/workflows/desktop-gnome-session-native.yml) | Desktop foreground GNOME SESSION native verification |
| [desktop-linux-installer-candidate.yml](.github/workflows/desktop-linux-installer-candidate.yml) | Linux installer candidate (no publication) |
| [desktop-macos-android-dependencies.yml](.github/workflows/desktop-macos-android-dependencies.yml) | Mac Android dependency preparation B (engineering DATA only) |
| [desktop-macos-android-support-signing.yml](.github/workflows/desktop-macos-android-support-signing.yml) | Once-signed macOS Android support supplier |
| [desktop-macos-aqua.yml](.github/workflows/desktop-macos-aqua.yml) | Desktop macOS genuine Aqua engineering verification |
| [desktop-macos-candidate-consume.yml](.github/workflows/desktop-macos-candidate-consume.yml) | Mac candidate recovery and removal package |
| [desktop-macos-candidate-preflight.yml](.github/workflows/desktop-macos-candidate-preflight.yml) | macOS candidate input preflight |
| [desktop-macos-candidate-python-sign.yml](.github/workflows/desktop-macos-candidate-python-sign.yml) | Desktop macOS candidate Python signed derivation |
| [desktop-macos-candidate-python-source.yml](.github/workflows/desktop-macos-candidate-python-source.yml) | Desktop macOS candidate Python source refresh |
| [desktop-macos-candidate-tests.yml](.github/workflows/desktop-macos-candidate-tests.yml) | macOS saved-candidate test groups |
| [desktop-macos-components.yml](.github/workflows/desktop-macos-components.yml) | Mac native components |
| [desktop-macos-cpython-source-build-intel.yml](.github/workflows/desktop-macos-cpython-source-build-intel.yml) | Desktop macOS Intel fresh CPython source supplier |
| [desktop-macos-cpython-source-build.yml](.github/workflows/desktop-macos-cpython-source-build.yml) | Desktop macOS fresh CPython source supplier |
| [desktop-macos-g2-certificate-enrollment.yml](.github/workflows/desktop-macos-g2-certificate-enrollment.yml) | Fixed G2 public certificate enrollment only |
| [desktop-macos-github-seal.yml](.github/workflows/desktop-macos-github-seal.yml) | Canonical Mac sealed-box helper |
| [desktop-macos-installed.yml](.github/workflows/desktop-macos-installed.yml) | Desktop Mac candidate build and independent checks |
| [desktop-macos-installer-certificate-enrollment.yml](.github/workflows/desktop-macos-installer-certificate-enrollment.yml) | Fixed Installer public certificate enrollment only |
| [desktop-macos-intel-source-slots.yml](.github/workflows/desktop-macos-intel-source-slots.yml) | Mac Intel fixed compiler and DATA |
| [desktop-macos-local-signing.yml](.github/workflows/desktop-macos-local-signing.yml) | Desktop macOS changed local-signing verification |
| [desktop-macos-maintenance-fixture.yml](.github/workflows/desktop-macos-maintenance-fixture.yml) | Desktop macOS fixed maintenance fixture |
| [desktop-macos-normal-compile.yml](.github/workflows/desktop-macos-normal-compile.yml) | Mac normal compilation and fixed DATA |
| [desktop-macos-notary-inspect.yml](.github/workflows/desktop-macos-notary-inspect.yml) | Read-only Mac notarization diagnosis |
| [desktop-macos-p0-readonly-enrollment.yml](.github/workflows/desktop-macos-p0-readonly-enrollment.yml) | Fixed read-only P0 enrollment (never executes installed payloads) |
| [desktop-macos-python-runtime-signing.yml](.github/workflows/desktop-macos-python-runtime-signing.yml) | Fixed Python hardened engineering or configured signed derivation |
| [desktop-macos-release-ui.yml](.github/workflows/desktop-macos-release-ui.yml) | Signed macOS release UI journeys |
| [desktop-macos-store-runtime.yml](.github/workflows/desktop-macos-store-runtime.yml) | Mac Store runtime component |
| [desktop-macos-update-check.yml](.github/workflows/desktop-macos-update-check.yml) | Desktop macOS in-place update check |
| [desktop-macos-update-parts.yml](.github/workflows/desktop-macos-update-parts.yml) | Focused ordinary Desktop update parts |
| [desktop-macos-vault-startup.yml](.github/workflows/desktop-macos-vault-startup.yml) | Desktop macOS actual helper startup diagnosis only |
| [desktop-session-gtk-compile.yml](.github/workflows/desktop-session-gtk-compile.yml) | Desktop GTK session compilation |
| [desktop-ubuntu-publication.yml](.github/workflows/desktop-ubuntu-publication.yml) | Installed production shell verification |
| [release-attestation-verify.yml](.github/workflows/release-attestation-verify.yml) | Verify published Desktop release attestations |
| [reusable-candidate.yml](.github/workflows/reusable-candidate.yml) | Reusable internal mobile candidate |
| [reusable-external-testing.yml](.github/workflows/reusable-external-testing.yml) | Reusable external mobile testing promotion |
| [reusable-preflight.yml](.github/workflows/reusable-preflight.yml) | Reusable mobile release preflight |
| [reusable-production-submit.yml](.github/workflows/reusable-production-submit.yml) | Reusable mobile production preparation |
| [windows-installer-native-transaction.yml](.github/workflows/windows-installer-native-transaction.yml) | Windows installer native transaction validation |
