#!/usr/bin/env python3
"""Set deterministic content-derived mtimes on local Rust path dependencies.

`Swatinem/rust-cache` preserves compiled artifacts for path dependencies outside
the workspace root (`desktop/catalogues`, `desktop/vendor`, `desktop/native`),
including the large embedded Android catalogue crates (`mrk-android-catalogue-*`,
which otherwise take 3-5+ minutes to recompile on every CI run). However,
`actions/checkout` stamps fresh checkout mtimes onto every file, causing Cargo's
fingerprint check to treat unchanged path dependencies as modified and recompile
them from scratch on every cache hit.

This helper hashes each file's bytes with SHA-256 and sets a deterministic past
timestamp in 2020-2023 (50 bits of content entropy at exact 100ns resolution,
lossless across Linux ext4, macOS APFS, and Windows NTFS). Unchanged path-dep
files produce byte-identical mtimes across runners and commits so Cargo reuses
cached `.rlib` artifacts, while any 1-byte source change produces a distinct
mtime and triggers an immediate rebuild.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import time

REPO_ROOT = Path(__file__).resolve().parents[2]

TARGET_PATHS = (
    "desktop/catalogues",
    "desktop/vendor",
    "desktop/native",
    "desktop/macos-installed-inputs",
    "desktop/macos-xcode-setup-inputs",
    "desktop/packaging/macos-install-producer-signing.profile",
    "desktop/packaging/macos-android-service-signing.profile",
    "desktop/packaging/macos-install-producer-certificates",
    "desktop/src-tauri/tauri.conf.json",
    "desktop/src-tauri/src/android_supplier_macos_catalogue.rs",
    "desktop/src-tauri/src/android_supplier_macos_catalogue_assets",
    "desktop/src-tauri/src/android_supplier_macos_catalogue_binary.rs",
    "desktop/src-tauri/src/android_supplier_macos_intel_catalogue.rs",
    "desktop/src-tauri/src/macos_install_fixed_paths.rs",
    "desktop/src-tauri/src/macos_build_release.rs",
)

SKIP_DIRS = {"target", ".git", "__pycache__", "node_modules"}


def _content_timestamp_ns(path: Path) -> int:
    digest = hashlib.sha256(path.read_bytes()).digest()
    hi = int.from_bytes(digest[0:8], "big")
    lo = int.from_bytes(digest[8:16], "big")
    # 2020-09-13 .. 2023-11-14: strictly older than any build artifact mtime.
    sec = 1_600_000_000 + (hi % 100_000_000)
    # 100ns granularity is exact on Windows NTFS FILETIME as well as ext4/APFS.
    nsec = (lo % 10_000_000) * 100
    return sec * 1_000_000_000 + nsec


def _normalize_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    ts_ns = _content_timestamp_ns(path)
    os.utime(path, ns=(ts_ns, ts_ns))
    return True


def main() -> int:
    started = time.monotonic()
    count = 0
    for rel in TARGET_PATHS:
        target = REPO_ROOT / rel
        if not target.exists():
            continue
        if target.is_file():
            if _normalize_file(target):
                count += 1
            continue
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            base = Path(dirpath)
            for name in filenames:
                if _normalize_file(base / name):
                    count += 1
    elapsed = time.monotonic() - started
    print(f"Normalized deterministic content mtimes for {count} path-dependency files in {elapsed:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
