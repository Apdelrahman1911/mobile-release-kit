#!/usr/bin/env python3
"""Linux-hosted Darwin ABI & Mach-O verification powered by ios-linux/darwinkit.

Runs on ubuntu-24.04 with MacOSX.sdk (setup-apple-sdk) and rcodesign (setup-toolchain),
verifying Darwin C header layouts (_Static_assert) and real cross-compiled Mach-O /
FAT / dSYM / rcodesign invariants without consuming a macOS runner.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from mobile_release import local_signing as signing
from mobile_release.macho import inspect_macho


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"darwinkit-linux-check-failed: {msg}")


def find_tool(*candidates: str) -> str:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit(f"darwinkit-linux-check-failed: missing tool ({', '.join(candidates)})")


def run_cmd(argv: list[str], *, cwd: Path, label: str) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=120, check=False)
    if done.returncode != 0:
        detail = ((done.stdout or "") + "\n" + (done.stderr or ""))[-4000:]
        raise SystemExit(f"darwinkit-linux-check-failed: {label} rc={done.returncode}\n{detail}")
    return done


def check_darwin_header_abi(root: Path, clang: str, sdkroot: str) -> dict:
    """Compile-time C11 _Static_assert verification against real Apple MacOSX.sdk headers."""
    statfs_size = ctypes.sizeof(signing._Statfs64)
    flags_off = signing._Statfs64.flags.offset
    fstype_off = signing._Statfs64.fstypename.offset
    source = f"""#define _DARWIN_C_SOURCE 1
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <sys/mount.h>
#include <sys/stat.h>

_Static_assert(sizeof(mode_t) == 2, "Darwin mode_t must be unsigned 16-bit");
_Static_assert((mode_t)-1 > 0, "Darwin mode_t must be unsigned");
_Static_assert(_Generic(&mkfifoat, int (*)(int, const char *, mode_t): 1, default: 0), "mkfifoat signature differs");
_Static_assert(sizeof(struct statfs) == {statfs_size}, "struct statfs size differs from ctypes _Statfs64");
_Static_assert(offsetof(struct statfs, f_flags) == {flags_off}, "statfs.f_flags offset differs");
_Static_assert(offsetof(struct statfs, f_fstypename) == {fstype_off}, "statfs.f_fstypename offset differs");
_Static_assert(MNT_LOCAL == 0x1000, "MNT_LOCAL differs");
_Static_assert(sizeof(posix_spawn_file_actions_t) == 8, "posix_spawn_file_actions_t size differs");
_Static_assert(sizeof(posix_spawnattr_t) == 8, "posix_spawnattr_t size differs");
_Static_assert(sizeof(struct sigaction) == 16, "struct sigaction size differs");
_Static_assert(NSIG == 32, "Darwin NSIG must be 32");
"""
    c_path = root / "darwin_abi_check.c"
    c_path.write_text(source, encoding="utf-8")
    checked_targets = []
    for target in ("arm64-apple-macos15.0", "x86_64-apple-macos15.0"):
        run_cmd(
            [clang, f"--target={target}", "-isysroot", sdkroot, "-std=c11", "-fsyntax-only", str(c_path)],
            cwd=root,
            label=f"abi-static-assert-{target}",
        )
        checked_targets.append(target)
    return {
        "targets": checked_targets,
        "statfsSize": statfs_size,
        "statfsFlagsOffset": flags_off,
        "statfsFstypeOffset": fstype_off,
        "mntLocal": 0x1000,
        "nsig": 32,
    }


def check_macho_fat_dsym_and_rcodesign(root: Path, clang: str, lipo: str, dsymutil: str | None,
                                       rcodesign: str, sdkroot: str) -> dict:
    """Cross-compile arm64/x86_64 Mach-O, FAT, dSYM, and rcodesign mutations on Linux."""
    src = root / "sample.c"
    src.write_text("int exported_fn(void) { return 7; }\nint main(void) { return exported_fn(); }\n", encoding="utf-8")

    def compile_bin(name: str, arch: str, *, dylib: bool = False) -> Path:
        obj = root / f"{name}.o"
        out = root / name
        target = f"{arch}-apple-macos15.0"
        run_cmd([clang, f"--target={target}", "-isysroot", sdkroot, "-g", "-c", str(src), "-o", str(obj)],
                cwd=root, label=f"compile-obj-{name}")
        link = [clang, f"--target={target}", "-isysroot", sdkroot, "-fuse-ld=lld", "-g", str(obj)]
        if dylib:
            link.append("-dynamiclib")
        link += ["-o", str(out)]
        run_cmd(link, cwd=root, label=f"link-{name}")
        return out

    def sign(path: Path, identifier: str) -> None:
        signed = path.with_name(path.name + ".signed")
        run_cmd([rcodesign, "sign", "--binary-identifier", identifier, str(path), str(signed)],
                cwd=root, label=f"rcodesign-{path.name}")
        os.replace(signed, path)

    # 1. Single-arch executable & dylib: unsigned -> long ID -> short ID keeps inspect_macho identity
    for dylib in (False, True):
        p = compile_bin("libsample.dylib" if dylib else "app-arm64", "arm64", dylib=dylib)
        orig = inspect_macho(p)
        require(len(orig) == 1, f"expected 1 slice for {p.name}")
        sign(p, "com.example." + "long" * 80)
        require(inspect_macho(p) == orig, f"long-id resign changed inspect_macho identity for {p.name}")
        sign(p, "com.example.short")
        require(inspect_macho(p) == orig, f"short-id resign changed inspect_macho identity for {p.name}")

    # 2. Universal FAT binary (arm64 + x86_64): resigning relocates slices without changing images
    arm_bin = compile_bin("fat-arm64", "arm64")
    x64_bin = compile_bin("fat-x86_64", "x86_64")
    fat = root / "universal-app"
    run_cmd([lipo, "-create", str(arm_bin), str(x64_bin), "-output", str(fat)], cwd=root, label="lipo-universal")
    orig_fat = inspect_macho(fat)
    require(len(orig_fat) == 2, f"expected 2 slices in universal binary, got {len(orig_fat)}")

    # 2b. dSYM UUID correlation before rcodesign (when llvm-dsymutil / dsymutil is present)
    dsym_checked = False
    if dsymutil:
        dsym_bin_dir = root / "tool-shims"
        dsym_bin_dir.mkdir(exist_ok=True)
        lipo_shim = dsym_bin_dir / "lipo"
        if not lipo_shim.exists():
            lipo_shim.symlink_to(lipo)
        dsym_env = {**os.environ, "PATH": f"{dsym_bin_dir}:{os.environ.get('PATH', '')}"}
        dsym_dir = root / "universal-app.dSYM"
        done = subprocess.run([dsymutil, str(fat), "-o", str(dsym_dir)], cwd=str(root), env=dsym_env,
                              capture_output=True, text=True, timeout=120, check=False)
        if done.returncode != 0:
            raise SystemExit(f"darwinkit-linux-check-failed: dsymutil-universal rc={done.returncode}\n{(done.stdout or '')}\n{(done.stderr or '')}")
        dwarf_bin = dsym_dir / "Contents/Resources/DWARF/universal-app"
        require(dwarf_bin.is_file(), f"missing DWARF output: {dwarf_bin}")
        try:
            dsym_slices = inspect_macho(dwarf_bin, dsym=True)
        except Exception as exc:
            objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump")
            detail = ""
            if objdump:
                dump = subprocess.run([objdump, "--macho", "--private-headers", str(dwarf_bin)],
                                      cwd=str(root), capture_output=True, text=True, timeout=60, check=False)
                detail = f"\n--- llvm-objdump --macho --private-headers ---\n{(dump.stdout or '')[:6000]}"
            raise SystemExit(f"darwinkit-linux-check-failed: inspect_macho(dsym=True) failed: {exc}{detail}") from exc
        require(len(dsym_slices) == 2, f"expected 2 dSYM slices, got {len(dsym_slices)}: {dsym_slices!r}")
        # On x86_64 MH_EXECUTE, lld sets CPU_SUBTYPE_LIB64 (0x80000000) while
        # dsymutil clears capability bits on MH_DSYM; mask caps for universal
        # executable comparison and also assert exact unmasked key match on arm64.
        norm_dsym = {(s.cpu, s.subtype & 0x00FFFFFF, s.uuid) for s in dsym_slices}
        norm_app = {(s.cpu, s.subtype & 0x00FFFFFF, s.uuid) for s in orig_fat}
        require(norm_dsym == norm_app, f"dSYM slice keys differ from universal app: dsym={dsym_slices!r} app={orig_fat!r}")
        arm_orig = inspect_macho(arm_bin)
        arm_dsym_dir = root / "fat-arm64.dSYM"
        arm_done = subprocess.run([dsymutil, str(arm_bin), "-o", str(arm_dsym_dir)], cwd=str(root), env=dsym_env,
                                  capture_output=True, text=True, timeout=120, check=False)
        if arm_done.returncode != 0:
            raise SystemExit(f"darwinkit-linux-check-failed: dsymutil-arm64 rc={arm_done.returncode}\n{(arm_done.stdout or '')}\n{(arm_done.stderr or '')}")
        arm_dsym_slices = inspect_macho(arm_dsym_dir / "Contents/Resources/DWARF/fat-arm64", dsym=True)
        require({s.key for s in arm_dsym_slices} == {s.key for s in arm_orig},
                f"arm64 dSYM slice keys differ: dsym={arm_dsym_slices!r} app={arm_orig!r}")
        dsym_checked = True

    sign(fat, "com.example." + "large" * 200)
    require(inspect_macho(fat) == orig_fat, "universal large-id resign changed inspect_macho identity")
    sign(fat, "com.example.small")
    require(inspect_macho(fat) == orig_fat, "universal small-id resign changed inspect_macho identity")

    # 3. Same-UUID __TEXT mutation + resign must produce a different content digest with same key
    mut_bin = compile_bin("mut-arm64", "arm64")
    sign(mut_bin, "com.example.mut")
    orig_mut = inspect_macho(mut_bin)
    raw = bytearray(mut_bin.read_bytes())
    ncmds = struct.unpack_from("<I", raw, 16)[0]
    pos = 32
    text_offset = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmd == 0x19 and raw[pos + 8:pos + 24].rstrip(b"\0") == b"__TEXT":
            text_offset = struct.unpack_from("<I", raw, pos + 72 + 48)[0]
            break
        pos += cmdsize
    require(text_offset is not None, "missing __TEXT section offset in Mach-O")
    raw[text_offset] ^= 1
    mut_bin.write_bytes(raw)
    sign(mut_bin, "com.example.mut")
    after_mut = inspect_macho(mut_bin)
    require(after_mut[0].key == orig_mut[0].key, "expected same UUID key after __TEXT flip")
    require(after_mut != orig_mut, "inspect_macho failed to detect __TEXT content mutation")

    return {
        "singleArchChecked": True,
        "universalSlices": len(orig_fat),
        "textMutationDetected": True,
        "dsymChecked": dsym_checked,
    }


def main() -> int:
    sdkroot = os.environ.get("SDKROOT") or os.environ.get("MACOSX_SDKROOT")
    require(bool(sdkroot) and Path(sdkroot).is_dir(), f"missing SDKROOT/MACOSX_SDKROOT: {sdkroot!r}")
    clang = find_tool("clang-18", "clang")
    lipo = find_tool("llvm-lipo-18", "llvm-lipo", "lipo")
    dsymutil = shutil.which("dsymutil-18") or shutil.which("dsymutil") or shutil.which("llvm-dsymutil")
    rcodesign = find_tool("rcodesign")

    tmp = Path(tempfile.mkdtemp(prefix="mrk-darwinkit-linux-"))
    try:
        abi = check_darwin_header_abi(tmp, clang, sdkroot)
        macho = check_macho_fat_dsym_and_rcodesign(tmp, clang, lipo, dsymutil, rcodesign, sdkroot)
        report = {"passed": True, "platform": sys.platform, "abi": abi, "macho": macho}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
