# Backup and recovery

[Handover index](HANDOVER.md) · [Exact signed transport](RELEASE-0213-STATUS.md)

## Cleanup outcome and effect on continuation

The two measured evidence folders initially contained **84.74 GiB** including the separately measured protected roots. The final measured scope, including both roots, MRK temporary evidence and audit files, was **4.27 GiB (4,579,549,184 bytes)**. Available disk increased from **10.07 GiB** to **81.93 GiB** at cleanup measurement. Net gain **71.86 GiB (77,158,682,624 bytes)**. The clean current product checkout is separate from those evidence measurements. Post-cleanup documentation did not create a new evidence bundle or candidate.

- Initial approved manifest had 66,418 rows and 59.42 GiB. 63,117 rows completed, 58.01 GiB of original manifest accounting. Regular/admin retries left **3,301 approved entries totaling 1,507,024,896 allocated bytes (1.40 GiB)** due to permission denial and unsuccessful administrator authentication. No mode changes to original protected data. These are cleanup holds, not app release gates. Use the exact local holds list if separately authorized to retry.
- Historic source and undecided records were independently restored and compared before deleting original paths. **23.04 GiB** of protected originals and about **510 MiB** of undecided original allocation were processed. All **596,625** archived filesystem entries matched. Original recovery/credential paths, held metadata exceptions and archive prerequisites remained in place. In this cleanup the two archives reported zero restore comparison mismatches.
- Superseded 0.1.x signed copies, old transportation staging, redundant 0.2.13 expanded DMGs, old bulk WebKit/process captures, duplicate PNG/GIF, and generated compiler, Gradle/Xcode, SDK and synthetic APFS output were dropped where the audit established replacement or reproducibility. Exact original installer and media receipts remain. The previous stage ZIP and independent signed evidence on the current candidate should be used instead of trying to reconstruct discarded raw noise.
- The 22 root-owned directories are earlier `installed-authorized-20261116` root backup/held/apply/restore and installed-source artifacts from issue #17/#45. Read-only owner authorization inspected 73 files, including byte-identical groups of archived original code. They measured **994,840,576 bytes**. They remain potentially irreplaceable owner rollback/custody material pending a verified private preservation decision. Current development, clean checkout and ordinary hosted .13 qualification do not depend on them. Keep them intact unless a separate rollback plan requires them. They confer no app acceptance result.
- Private records are `EVIDENCE-CLEANUP-AUDIT.md`, `EVIDENCE-CLEANUP-MANIFEST.tsv` and `EVIDENCE-CLEANUP-RESULTS.md` in the earlier development checkout. Exact holds, source-head reachability, measurements and root inventory live in the private retention folder. Keep them local/private. Public docs use compact technical findings and public run IDs.

## What to restore from where

| Material | Canonical location | Recovery condition |
| --- | --- | --- |
| Current source and sanitized handover | [Qualification branch](https://github.com/Apdelrahman1911/mobile-release-kit/tree/qualification/0213-release-gates) · `~/Projects/mobile-release-kit-fresh-0213` | Clean clone previously verified `90283bc` and its subsequent documentation-only descendants. Source commits `f2aef6e2`/`3af23f78` remain available. |
| Latest exact signed 0.2.13 | `~/Projects/mobile-release-kit-macos-remaining-essential-evidence/qualification-0.2.13-61f6a0ce/FROZEN-ACTIONS-TRANSPORT.zip` plus `VERIFIED-VALIDATION-MEDIA.json` and compact receipts | Verify SHA `270f8b9008e6ab076ed69d2ff4c7c36dab3f15dd974e34db8118775d88a06f1a`. Re-extract into a new scratch directory; old expanded frozen duplicate was removed. GitHub Actions [matching transport](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759/artifacts/15371281055) expires 2026-12-30. Draft assets have different hashes. |
| Prior signed release and old genuine .014 | [Predecessor .13 transport](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043) expires in December. [Legacy .014 pinned Git fixture](https://github.com/Apdelrahman1911/mobile-release-kit-legacy-acceptance-0213/tree/76b17e0eef8cf4d9e70724835e4dfc696ae08e4e/legacy-fixture) is durable repository content. | Original 0.1.4 `ac506bb3aa663b1389f21d2cc2ff4b9b21ad96e3` Install.pkg SHA `ed44a41a0b286ce831fe18c36e5178afbab492ce12e77aff294ce3dfaa0a4f15`. Two Git blob sizes/hashes matched both removed local package copies. Reassemble in pinned sequence; verify signature and hash. |
| Historical source, unmerged edits, working snapshots and nested Git objects/refs | Both private archives below | Some historical Git metadata has no independently proven GitHub equivalent. Audited 97 HEAD records, 24 proved reachable, 24 not proved remotely reachable, 49 unresolved query. Exact working files and metadata are preserved. Do not run arbitrary archive scripts for verification. |
| Compact exact/old receipts | `qualification-0.2.13-61f6a0ce` and `qualification-0.2.13-511c6b6d` under the same evidence root plus canonical handover ledger | Keep exact authority, hashes, compact known failures, notary and signature verdict, run metadata. GitHub artifacts are subject to retention, some older artifacts already missing. Partial log describes only tested path. |
| Synthetic targets and build caches | Regenerate from reviewed fixture or exact workflow | Rust targets, npm cache, tested SDK, DerivedData and synthetic disk images need no historical byte preservation unless explicitly serving an original failure reproduction. Do not regenerate signed release bytes to substitute for the archived original. |

## Two verified private archives

Both live under `~/Projects/mobile-release-kit-macos-remaining-essential-evidence`, on this Mac now. **Before any disk erase, copy both archive directories, the exact signed wrapper, compact receipts and any owner recovery originals to a secure off-device destination.** Verify the copies independently. Neither private archive is public. A fresh GitHub clone satisfies the current development path, while private archives are needed for historical unique recovery.

| Relative path from the evidence root | SHA-256 | Restore proof |
| --- | --- | --- |
| `retained-history-20261202/historical-source-and-evidence.tar.zst` | `c0f7b31f3820fb18a218530d11e748566aa93a4b30362cbc6b6375a44e1f580a` | 459,729,517 bytes; 251,129 entries compared. Older source, metadata, undecided originals and historical records. |
| `retained-source-snapshots-20261202/nested-source-snapshots.tar.zst` | `36d8b2fbb28b6e2cff05835b16ba9de0f68e11a9b9d89b066db17ad075bccfca` | 173,136,520 bytes; 345,496 entries compared. Nested source/worktree snapshots, original Git metadata and local changes. Credential/recovery leaves remain at original locations. |

Each archive folder contains `RESTORE-RECEIPT.json` and `RESTORE-CHECKSUMS.tsv.gz` with per-file SHA-256 and original counts. The first also has `RESTORE.md`, `CLEANUP-MEASUREMENTS.json`, `CLEANUP-HOLDS.tsv`, `protected-root-inventory.json` and `source-head-reachability.tsv`. Directory paths were validated before deletion. Comparisons used file bytes, modes, types and extended metadata handling. The native macOS archive records permissions and Apple metadata. Recheck before reattaching a historical worktree because some pointers were absolute. Keep copies private as archive content may carry local history or environment-specific files.

```sh
evidence_root="$HOME/Projects/mobile-release-kit-macos-remaining-essential-evidence"
first="$evidence_root/retained-history-20261202/historical-source-and-evidence.tar.zst"
second="$evidence_root/retained-source-snapshots-20261202/nested-source-snapshots.tar.zst"

printf '%s  %s\n' c0f7b31f3820fb18a218530d11e748566aa93a4b30362cbc6b6375a44e1f580a "$first" \
  | shasum -a 256 -c || exit 1
printf '%s  %s\n' 36d8b2fbb28b6e2cff05835b16ba9de0f68e11a9b9d89b066db17ad075bccfca "$second" \
  | shasum -a 256 -c || exit 1
restore_dir=$(mktemp -d /private/tmp/mrk-restored-evidence.XXXXXXXX)
set -o pipefail
for archive in "$first" "$second"; do
  zstd --long=28 -t "$archive" || exit 1
  zstd --long=28 -dc "$archive" |
    /usr/bin/tar -xp --acls --xattrs --fflags --mac-metadata -C "$restore_dir" -f - || exit 1
done
```

Archives use paths relative to the original Projects folder. This restores historic source into new scratch and requires adequate temporary storage. Compare selected files with gzip checksum index after extraction. Restore to original canonical paths or repair worktree pointers deliberately after inspecting old linkage. The current clean checkout remains independent of this restoration. Keep original archive and receipts in place until a verified off-device copy exists.
