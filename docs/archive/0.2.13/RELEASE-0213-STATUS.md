# Release 0.2.13 status

[Handover index](HANDOVER.md) · [Verification matrix](TEST-MATRIX.md) · [Exact run and hash ledger](handover/EXACT-CANDIDATE-EVIDENCE.md)

**Publication decision is HOLD.** Owner Mac runs Desktop **0.2.12**. The tested signed **0.2.13** is a validation package for Apple Silicon/macOS 26.0 or later. Signing is complete for that exact candidate. Production acceptance and new signing for any changed product source are open. Intel CI and Windows/Linux builds do not expand this candidate's support claims. [Distribution contract](desktop/packaging/macos-install-update-remove.md)

## Immutable candidate identity

- Protected source `61f6a0ce34ac3ed496f9c14026574a9e4c5ee783` and source tree `a718efa9d1c045ba86bf6faae899a6d9014169fe`. Approved #110 head `3f24e6269c400eaf3e95c9c876a7aae82ab7ef0f` has the same root tree and shared history. Target `aarch64-apple-darwin`, producer `macos26-arm64-desktop-19`, package ID `dev.mobile-release-kit.desktop.installed`.
- Keep `~/Projects/mobile-release-kit-macos-remaining-essential-evidence/qualification-0.2.13-61f6a0ce/FROZEN-ACTIONS-TRANSPORT.zip` with its `VERIFIED-VALIDATION-MEDIA.json`, `MEDIA-VERIFICATION.log`, and `SIGNED-CANDIDATE-PROVENANCE.md`. SHA-256 `270f8b9008e6ab076ed69d2ff4c7c36dab3f15dd974e34db8118775d88a06f1a`. Local wrapper and recovery archives were independently rehashed during this handoff. Until GitHub expiration, [original Actions artifact](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759/artifacts/15371281055) is the matching transport. Verified metadata shows expiry `2026-12-30T10:43:53Z`.
- Developer ID Application protects the signed code and app layout. Developer ID Installer protects the two nested packages. Apple notarization, staple and Gatekeeper were recorded on the exact artifacts. The repository's [public Installer leaf](desktop/packaging/macos-installer-certificates/leaf.der) has SHA-256 fingerprint `76880822154a840386b3a309382069568262ad79a84611d1281b823312e9fe04` and public Team ID `7CGZ2343AA`. This identity metadata is not signing authority. Code-specific verification and signature/receipt role remain mandatory.
- [Protected preflight](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378421926), [signed build](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46379704766), [immutable carrier and four attestations](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759), [Desktop CI](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428), and [Release Kit CI](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388142) all succeeded at that source. [Wrong-source and tampered-media checks](handover/EXACT-CANDIDATE-EVIDENCE.md#current-immutable-apple-silicon-0213-candidate) were separate negatives.

| Asset | Exact SHA-256 |
| --- | --- |
| Install DMG | `91a1570fabea740fad923382949f9bc6df522fe71258b1e3c9ef62121d9b9d0c` |
| Remove DMG | `cee1c612e26ca9edbc113b13c1448ad905111a68b508832ed83ddec6bc5a939d` |
| `Install.pkg` | `cdebd642cafa19179951aa3ed98fb9a59cd1190388ae520f934e02e8d1d9c1dc` |
| `Remove.pkg` | `c34f11c49a6bb9d14b8841027c395088f8adfc9d3429dea721de8fb12a4b64b4` |
| Packaged Core ZIP | `35fccd6ef7c0f5ceaacded78c2c1855247eef71e2297a6d16627e2d456932103` |
| `RELEASE-MANIFEST.json` | `497c57c9869c7a24f0a5ff1192a7495574db5ac6b370db3ac1bd8d677433cf58` |
| `SHA256SUMS` | `8fac7498fec70f0938798e979bd86d72122879d4581f4e94efff4444a2ead59d` |

**Draft `460076477` is different.** GitHub reports its Install digest beginning `c774ad32` and Remove digest beginning `c2e761d7`. The manifest and sums also differ. Filename equality is insufficient. Both final refs `refs/tags/desktop-v0.2.13` and `refs/tags/v0.2.13` were absent. Keep the draft held. A future publish must consume the exact final approved frozen bytes and reconcile all four asset digests.

## 0.2.12 to 0.2.13

The hosted .12 predecessor was producer `macos26-arm64-desktop-18` from `3aa536dfbb23f846377112a2e217f84dd44d83f5` and Install.pkg SHA-256 `0b0b77dc8168194622d230af72e75d112458ff3831130fb069d4a06d0a2cbab2`. It was observed in the actual upgrade receipt. This is distinct from the owner's installed .12 version observation. The two built source heads have shared base `dddc25916bf9e89eb4a31c558382e0822bbe3b94`. Their comparison is a **two-tree diff**, because the packaged .12 head is not the first-parent .13 release series. At this handoff, `git diff --shortstat <.12 SHA> <.13 SHA>` reported 228 changed files. [Hosted predecessor build](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/45599087818) · [Exact signed upgrade and downgrade refusal](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15370389423)

0.2.13 incorporates protected main integration and matching removal proof (#93–#95), Vault admission and workspace navigation (#96), protected UI harness, saved-file settlement, Store text and selected project checks (#97–#101), project-scoped CLI revocation (#102), Apple profile and Xcode SDK alias admission (#103), APFS iOS work-directory disposal (#104), original artifact-picker settlement (#105), Vault observation revision (#106), manual publisher/initialization consent (#107), standalone AAB integrity (#108), standalone IPA, CLI authenticated errors and pre-READY version plan capacity recovery (#109), and owned listing staging disk exhaustion (#110). These commits include source and verification changes. The [historical technical account](handover/HISTORY-AND-TECHNICAL-NOTES.md) distinguishes what each change actually fixed and tested.

The desktop already contains native app/project workflows, encrypted Vault, software/tool diagnostics, Git/GitHub and Store preparation, native installer/remover and installed `mrk`. Their state ranges from verified complete hosted behaviors to gates and implemented-but-incomplete journeys. No claim that all are fully available on all platforms follows from this package. The two additional development commits `f2aef6e2` and `3af23f78` are **outside** these signed bytes.

## Gate disposition

| Gate | Pass or required work |
| --- | --- |
| Exact source, original signing and component verification | Passed at `61f6a0ce` only. Changes to product require an exact new signed candidate. |
| Hosted lifecycle | Original clean install, native picker, .12 upgrade/downgrade refusal, same-package reinstall, cancellation, Keep/restore, Delete scoped to disposable state, helper-absent Prepare and Quit, one hour idle. |
| Hosted critical paths | Some legitimate passes and safe refusals. Remaining work includes delegated owner loss, Git write finality, Inspector protocol, regular Android enrollment and build, supported Xcode/real iOS, signed Desktop provider readback, version writer ENOSPC and broader recovery. See [remaining work](REMAINING-WORK.md). |
| Physical Mac | Owner Mac Apple Silicon with visible .12. Read-only receipt verification and earlier distinct owner/build investigation exist. No exact .13 ordinary install/admin/reboot/removal result on physical hardware. Requires owner-authorized spare system and attended local consent. |
| Security and approvals | New dependency fix pending integration, no release criteria waiver. Verify signing-environment protections, macOS policy, exact final manifest and worktree. Original unauthorized publication operation remains out of scope. |
| Final publish | Requires closed gates, exact candidate, reverified assets and explicit user production authorization. Asset mismatch blocks promotion even if all test cases pass. |

## Publication sequence

1. Complete the prioritized product work on the qualification branch and keep independently verifiable receipts for actual native failure→success. Run narrowly reviewed regressions, then one coherent protected PR. Get exact integration and signing approval. Require full `test` and relevant Desktop CI; do not transfer an earlier exact-SHA approval.
2. After normal protected merge, check actual-main CI and full source/tree equality. Use source-bound `main-release-preflight`, then `main-release-build` using that exact successful preflight run on protected main. Request validation signing only. Freeze original existing build using `local-desktop-carrier` with `service-cli`. [Dispatch contract](DEVELOPMENT-RUNBOOK.md#protected-release-operations)
3. Verify Developer IDs, architecture, version, nested signatures, notarization, Gatekeeper, SHA-256 and GitHub attestation identity. Run hosted signed-install and targeted domain results on those immutable bytes. Complete physical gates with named scope and custody.
4. Update all applicable ledger statuses and the historical checklist, attach short exact receipts and conclude readiness. Confirm established conditional/excluded behavior and any unresolved applicable blockers. Have the owner approve the exact version, full source/tree, selected artifact set, and publication.
5. Only under new publication authority, promote the **same** frozen bytes to the approved draft and reconcile every asset digest/readback and exact tag target. Use the proposed `desktop-v0.2.13` namespace after final decision. Verify published files and provenance. Do not sign again, repoint a tag, use an unrelated run, or upload to a mobile Store as part of Desktop publication.
