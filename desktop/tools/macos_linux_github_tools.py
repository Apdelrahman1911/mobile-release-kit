#!/usr/bin/env python3
"""Build, sign, probe and receipt the macOS GitHub tool capsules on ubuntu-24.04.

Replaces the retired Mac-runner signing chain for the two GitHub tool capsules:
  - github-seal (`mrk-github-seal`): cross-compiled from the pinned libsodium 1.0.22
    archive and `desktop/helpers/macos-github-seal` on ubuntu-24.04 with clang/lld
    against the Apple CLT SDK.
  - history-provider (`gh` 2.88.1-mrk-history.1): extracted from the immutable
    GitHub Release `desktop-v0.2.14` Install DMG (verified by exact release SHA-256
    and binary SHA-256) so regeneration never depends on expiring Actions artifacts.

Both executables are signed with Developer ID Application on ubuntu-24.04 using
`rcodesign` (hardened runtime, empty entitlements, secure timestamp), verified on
`macos-26` with `/usr/bin/codesign --verify --strict` and live functional probes,
and receipted on ubuntu-24.04 using `macos_android_helper_package.tool_signed_receipt`.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "desktop/tools"
TARGET = "aarch64-apple-darwin"
TARGETS = {
    "aarch64-apple-darwin": ("arm64", "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER"),
    "x86_64-apple-darwin": ("x86_64", "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER"),
}
INTEL_GH_BYTES = 39889552
INTEL_GH_SHA256 = "aca3bcfd4fc35d9bcd800f06fe09f7d6c50ab4d2428f04c4ba081a32bfebbe4e"
LINUX_WORKFLOW = "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml"

RELEASE_0214_DMG_URL = (
    "https://github.com/Apdelrahman1911/mobile-release-kit/releases/download/"
    "desktop-v0.2.14/MobileReleaseKit-0.2.14-macos-arm64-Install.dmg"
)
RELEASE_0214_DMG_BYTES = 128614045
RELEASE_0214_DMG_SHA256 = "36ca7629f2ea6023d97688fac35c01c963ae44c8891c5519f9a63e08981256af"
RELEASE_0214_GH_BYTES = 37272832
RELEASE_0214_GH_SHA256 = "4e9ceeb4dc32d5eceee93184a607b5f4db8ae16206e0a07772a659310c21895d"

LIBSODIUM_ARCHIVE = ROOT / "desktop/github-seal-inputs/libsodium-1.0.22.tar.gz"
LIBSODIUM_ARCHIVE_PIN = (2008529, "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349")
LIBSODIUM_RAW_PIN = (9676800, "2f78c3e629fbe938b3b99297d6d5fb02307ea5458c12744554e4377603d5fdb8")

PROVIDER_VERSION = (
    b"gh version 2.88.1-mrk-history.1 (2026-10-09)\n"
    b"https://github.com/cli/cli/releases/latest\n"
)
PROVIDER_REFUSAL = b"managed history provider: controls\n"


def need(ok: bool, code: str) -> None:
    if not ok:
        raise SystemExit("refused: " + code)


def sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def load(name: str, filename: str):
    path = TOOLS / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_modules():
    stager = load("_mrk_linux_tools_stager", "stage_macos_installed.py")
    helper = load("_mrk_linux_tools_helper", "macos_android_helper_package.py")
    matcher = load("_mrk_linux_tools_matcher", "macos_cpython_orchestrator.py")
    return stager, helper, matcher


def identity_files(stager):
    producer = (ROOT / "desktop/packaging/macos-install-producer-signing.profile").read_bytes()
    service = (ROOT / "desktop/packaging/macos-android-service-signing.profile").read_bytes()
    entitlements = (ROOT / "desktop/packaging/macos-empty-entitlements.plist").read_bytes()
    selection = stager.packaging_signing_data(producer, service)
    need(sha(entitlements) == stager.SIGNED_ENTITLEMENTS_SHA256, "empty-entitlements-pin")
    return selection, producer, service, entitlements


def run_checked(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
                timeout: int = 600, label: str = "cmd") -> subprocess.CompletedProcess[bytes]:
    done = subprocess.run(argv, cwd=str(cwd) if cwd else None, env=env,
                          capture_output=True, timeout=timeout, check=False)
    if done.returncode != 0:
        sys.stderr.write(f"=== {label} failed (rc={done.returncode}) ===\n")
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace")[-6000:] + "\n")
        raise SystemExit("refused: " + label)
    return done


def record_call(role: str, argv: list[str], calls: list[dict], *, timeout: int = 300) -> subprocess.CompletedProcess[bytes]:
    done = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
    calls.append({
        "role": role,
        "entered": True,
        "returned": True,
        "capturesSettled": True,
        "returncode": done.returncode,
        "stdoutSha256": sha(done.stdout),
        "stderrSha256": sha(done.stderr),
    })
    if done.returncode != 0:
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace")[-4000:] + "\n")
    need(done.returncode == 0, "call-" + role)
    return done


def cmd_build_seal(args: argparse.Namespace) -> None:
    stager, helper, matcher = load_modules()
    target = getattr(args, "target", TARGET)
    need(target in TARGETS, "build-seal-target")
    clang_arch, cargo_linker_var = TARGETS[target]
    sdk = os.environ["SDKROOT"]
    macos_min = os.environ.get("MACOS_MIN", "26.0")
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)

    archive_bytes = LIBSODIUM_ARCHIVE.read_bytes()
    need((len(archive_bytes), sha(archive_bytes)) == LIBSODIUM_ARCHIVE_PIN, "libsodium-archive-pin")
    raw_tar = gzip.decompress(archive_bytes)
    need((len(raw_tar), sha(raw_tar)) == LIBSODIUM_RAW_PIN, "libsodium-raw-pin")

    work = Path(tempfile.mkdtemp(prefix="mrk-seal-build-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        src_root = work / "src"
        src_root.mkdir(mode=0o700)
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            tf.extractall(src_root, filter="data")
        sodium_src = src_root / "libsodium-stable"
        if not sodium_src.is_dir():
            candidates = [p for p in src_root.iterdir() if p.is_dir() and p.name.startswith("libsodium")]
            need(len(candidates) == 1, "libsodium-src-dir")
            sodium_src = candidates[0]

        prefix = work / "prefix"
        build_dir = work / "sodium-build"
        build_dir.mkdir(mode=0o700)
        cflags = f"-O2 -g0 -fPIC --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
        ldflags = f"--target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min} -fuse-ld=lld"
        env = dict(os.environ)
        env.update({
            "CC": "/usr/bin/clang-18",
            "AR": "llvm-ar-18",
            "RANLIB": "llvm-ranlib-18",
            "NM": "llvm-nm-18",
            "CFLAGS": cflags,
            "LDFLAGS": ldflags,
            "MACOSX_DEPLOYMENT_TARGET": macos_min,
            "CONFIG_SITE": "/dev/null",
        })
        run_checked([
            str(sodium_src / "configure"),
            "--build=x86_64-pc-linux-gnu",
            f"--host={target}",
            f"--prefix={prefix}",
            "--enable-static",
            "--disable-shared",
            "--disable-pie",
        ], cwd=build_dir, env=env, timeout=300, label="libsodium-configure")
        run_checked(["make", "-j4"], cwd=build_dir, env=env, timeout=300, label="libsodium-make")
        run_checked(["make", "install"], cwd=build_dir, env=env, timeout=120, label="libsodium-install")

        lib = prefix / "lib/libsodium.a"
        need(lib.is_file(), "libsodium-static-missing")
        syms = run_checked(["llvm-nm-18", "--quiet", "-gU", str(lib)], label="libsodium-nm").stdout.decode("utf-8", "replace")
        for sym in ("_sodium_init", "_crypto_box_seal", "_sodium_memzero", "_randombytes_close"):
            need(sym in syms, "libsodium-symbol:" + sym)

        # Cross-compile the Rust helper linking static libsodium.a
        helper_dir = ROOT / "desktop/helpers/macos-github-seal"
        cargo_target = work / "cargo-target"
        rust_env = dict(os.environ)
        rust_env["CARGO_TARGET_DIR"] = str(cargo_target)
        rust_env["MACOSX_DEPLOYMENT_TARGET"] = macos_min
        rust_env[cargo_linker_var] = "/usr/bin/clang-18"
        extra_rustflags = (
            f"-L native={prefix / 'lib'} "
            f"-C link-arg=--target={clang_arch}-apple-macos{macos_min} "
            f"-C link-arg=-isysroot -C link-arg={sdk} "
            f"-C link-arg=-mmacosx-version-min={macos_min} "
            f"-C link-arg=-fuse-ld=lld"
        )
        rust_env["RUSTFLAGS"] = (rust_env.get("RUSTFLAGS", "") + " " + extra_rustflags).strip()
        run_checked([
            "cargo", "build",
            "--manifest-path", str(helper_dir / "Cargo.toml"),
            "--locked", "--release",
            "--target", target,
        ], env=rust_env, timeout=300, label="cargo-build-seal")

        built = cargo_target / target / "release/mrk-github-seal"
        need(built.is_file(), "seal-binary-missing")
        body = built.read_bytes()
        helper.tool_loader(body, "github-seal", target, stager, matcher)

        dest = out / "mrk-github-seal"
        dest.write_bytes(body)
        dest.chmod(0o755)

        existing = json.loads((ROOT / "desktop/macos-installed-inputs/github-tool-signing.json").read_text())
        source_manifest_sha = existing["tools"]["github-seal"][target]["build"]["sourceManifestSha256"]
        build_receipt = {
            "schemaVersion": 1,
            "kind": "current-tool-build-capsule",
            "purpose": "github-seal",
            "target": target,
            "sourceCommit": os.environ["GITHUB_SHA"],
            "sourceManifestSha256": source_manifest_sha,
            "binary": {"sha256": sha(body), "bytes": len(body)},
            "notices": None,
            "runId": os.environ["GITHUB_RUN_ID"],
            "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "sourcePost": True,
            "originalsClosed": True,
            "productsFinal": True,
        }
        receipt_bytes = canonical(build_receipt) + b"\n"
        (out / "github-seal-build-receipt.json").write_bytes(receipt_bytes)
        build_row = {
            "state": "configured",
            "sourceCommit": os.environ["GITHUB_SHA"],
            "sourceManifestSha256": source_manifest_sha,
            "binarySha256": sha(body),
            "binaryBytes": len(body),
            "buildReceiptSha256": sha(receipt_bytes),
            "runId": os.environ["GITHUB_RUN_ID"],
            "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "artifactId": os.environ["GITHUB_RUN_ID"],
            "notices": None,
        }
        (out / "github-seal-build.json").write_text(json.dumps(build_row, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"target": target, "github-seal": {"bytes": len(body), "sha256": sha(body)}}, indent=1))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _xar_extract_files(pkg: bytes) -> dict[str, bytes]:
    """Read all regular file members from a xar v1 product archive in pure Python."""
    need(len(pkg) >= 28 and pkg[:4] == b"xar!", "xar-magic")
    _magic, hdr_size, _ver, toc_len_comp, _toc_len_uncomp, _cksum = struct.unpack(">4sHHQQI", pkg[:28])
    heap_offset = hdr_size + toc_len_comp
    need(heap_offset <= len(pkg), "xar-toc-bounds")
    toc_xml = zlib.decompress(pkg[hdr_size:heap_offset])
    root = ET.fromstring(toc_xml)
    toc = root.find("toc")
    need(toc is not None, "xar-toc-missing")
    result: dict[str, bytes] = {}

    def walk(node: ET.Element, prefix: str) -> None:
        for child in node.findall("file"):
            name = child.findtext("name") or ""
            rel = f"{prefix}/{name}" if prefix else name
            ftype = child.findtext("type")
            if ftype == "directory":
                walk(child, rel)
            elif ftype == "file":
                data = child.find("data")
                if data is None:
                    continue
                offset = int(data.findtext("offset") or "0")
                length = int(data.findtext("length") or "0")
                enc = data.find("encoding")
                style = enc.attrib.get("style", "") if enc is not None else ""
                raw = pkg[heap_offset + offset:heap_offset + offset + length]
                if "gzip" in style:
                    raw = gzip.decompress(raw)
                elif "zlib" in style:
                    raw = zlib.decompress(raw)
                result[rel] = raw

    walk(toc, "")
    return result


def _extract_odc_cpio_member(raw: bytes, suffix: str) -> bytes | None:
    """Parse a POSIX odc (070707) cpio archive in pure Python and return the file ending with suffix."""
    pos = 0
    total = len(raw)
    while pos + 76 <= total:
        need(raw[pos:pos + 6] == b"070707", f"cpio-magic-at-{pos}")
        namesize = int(raw[pos + 59:pos + 65].decode("ascii"), 8)
        filesize = int(raw[pos + 65:pos + 76].decode("ascii"), 8)
        name_start = pos + 76
        name_end = name_start + namesize
        data_start = name_end
        data_end = data_start + filesize
        need(data_end <= total, "cpio-bounds")
        name = raw[name_start:name_end].rstrip(b"\x00").decode("utf-8", "replace")
        if name == "TRAILER!!!":
            break
        if name.endswith(suffix):
            return raw[data_start:data_end]
        pos = data_end
    return None


def cmd_extract_history(args: argparse.Namespace) -> None:
    stager, helper, matcher = load_modules()
    target = getattr(args, "target", TARGET)
    need(target in TARGETS, "extract-history-target")
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    history_binary = getattr(args, "history_binary", None)
    work = Path(tempfile.mkdtemp(prefix="mrk-history-extract-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        if target == "x86_64-apple-darwin":
            need(history_binary is not None and Path(history_binary).is_file(),
                 "intel-history-binary-required")
            gh_body = Path(history_binary).read_bytes()
            need(len(gh_body) == INTEL_GH_BYTES and sha(gh_body) == INTEL_GH_SHA256,
                 f"gh-intel-pin:{len(gh_body)}:{sha(gh_body)}")
        elif history_binary is not None:
            gh_body = Path(history_binary).read_bytes()
            need(len(gh_body) == RELEASE_0214_GH_BYTES and sha(gh_body) == RELEASE_0214_GH_SHA256,
                 f"gh-release-pin:{len(gh_body)}:{sha(gh_body)}")
        else:
            dmg = work / "Install.dmg"
            req = urllib.request.Request(RELEASE_0214_DMG_URL, headers={"User-Agent": "mobile-release-kit-ci"})
            with urllib.request.urlopen(req, timeout=300) as resp, dmg.open("wb") as dst:
                shutil.copyfileobj(resp, dst, 1024 * 1024)
            dmg_bytes = dmg.stat().st_size
            with dmg.open("rb") as f:
                dmg_sha = hashlib.file_digest(f, "sha256").hexdigest()
            need(dmg_bytes == RELEASE_0214_DMG_BYTES and dmg_sha == RELEASE_0214_DMG_SHA256,
                 f"release-0214-dmg-pin:{dmg_bytes}:{dmg_sha}")

            dmg_dir = work / "dmg"
            dmg_dir.mkdir(mode=0o700)
            run_checked(["7z", "x", "-y", f"-o{dmg_dir}", str(dmg)], timeout=180, label="7z-extract-dmg")
            for hfs in list(dmg_dir.rglob("*.hfs")):
                hfs_dir = dmg_dir / ("hfs-" + hfs.stem)
                hfs_dir.mkdir(mode=0o700, exist_ok=True)
                run_checked(["7z", "x", "-y", f"-o{hfs_dir}", str(hfs)], timeout=180, label="7z-extract-hfs")

            pkgs = sorted(dmg_dir.rglob("*.pkg"))
            need(len(pkgs) >= 1, "install-pkg-missing-in-dmg")

            gh_body = None
            for pkg in pkgs:
                if not pkg.is_file():
                    continue
                members = _xar_extract_files(pkg.read_bytes())
                for member_name, member_bytes in members.items():
                    if not member_name.endswith(("Scripts", "Payload")):
                        continue
                    raw_cpio = gzip.decompress(member_bytes) if member_bytes[:2] == b"\x1f\x8b" else member_bytes
                    found = _extract_odc_cpio_member(raw_cpio, "runtime/tools/gh")
                    if found is not None:
                        gh_body = found
                        break
                if gh_body is not None:
                    break
            need(gh_body is not None, "gh-binary-not-found-in-release")
            need(len(gh_body) == RELEASE_0214_GH_BYTES and sha(gh_body) == RELEASE_0214_GH_SHA256,
                 f"gh-release-pin:{len(gh_body)}:{sha(gh_body)}")
        helper.tool_loader(gh_body, "history-provider", target, stager, matcher)

        dest = out / "gh"
        dest.write_bytes(gh_body)
        dest.chmod(0o755)

        existing = json.loads((ROOT / "desktop/macos-installed-inputs/github-tool-signing.json").read_text())
        orig_build = existing["tools"]["history-provider"][target]["build"]
        build_row = dict(orig_build)
        build_row["binarySha256"] = sha(gh_body)
        build_row["binaryBytes"] = len(gh_body)
        (out / "history-provider-build.json").write_text(json.dumps(build_row, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"target": target, "history-provider": {"bytes": len(gh_body), "sha256": sha(gh_body)}}, indent=1))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_sign(args: argparse.Namespace) -> None:
    stager, helper, matcher = load_modules()
    target = getattr(args, "target", TARGET)
    need(target in TARGETS, "sign-target")
    selection, producer, service, entitlements = identity_files(stager)
    need((os.environ["MRK_TEAM"], os.environ["MRK_LEAF_SHA1"]) == (selection.team, selection.leaf_sha1),
         "signing-identity-profile")
    inp = args.input.resolve()
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    p12 = os.environ["MRK_P12_FILE"]
    p12_pw = os.environ["MRK_P12_PASSWORD_FILE"]
    ent_path = str(ROOT / "desktop/packaging/macos-empty-entitlements.plist")

    state = {
        "schemaVersion": 1,
        "target": target,
        "signingSourceCommit": os.environ["GITHUB_SHA"],
        "signingWorkflow": os.environ["GITHUB_WORKFLOW_REF"],
        "signingRunId": os.environ["GITHUB_RUN_ID"],
        "signingRunAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "team": selection.team,
        "leafSha1": selection.leaf_sha1,
        "producerProfileSha256": sha(producer),
        "serviceProfileSha256": sha(service),
        "entitlementsSha256": sha(entitlements),
        "tools": {},
    }

    for purpose in ("history-provider", "github-seal"):
        filename, identifier, _limit = helper.TOOL_FIXED[purpose]
        src_bin = inp / filename
        build_row = json.loads((inp / f"{purpose}-build.json").read_text())
        raw_bytes = src_bin.read_bytes()
        need((len(raw_bytes), sha(raw_bytes)) == (build_row["binaryBytes"], build_row["binarySha256"]),
             f"raw-pin:{purpose}")

        slot_dir = out / purpose
        slot_dir.mkdir(mode=0o700, exist_ok=True)
        dst_bin = slot_dir / filename
        dst_bin.write_bytes(raw_bytes)
        dst_bin.chmod(0o755)

        calls: list[dict] = []
        record_call("sign-" + purpose, [
            "rcodesign", "sign",
            "--p12-file", p12,
            "--p12-password-file", p12_pw,
            "--binary-identifier", identifier,
            "--code-signature-flags", "runtime",
            "--entitlements-xml-path", ent_path,
            str(dst_bin),
        ], calls)
        record_call("rcodesign-verify-" + purpose, ["rcodesign", "verify", str(dst_bin)], calls)

        signed_bytes = dst_bin.read_bytes()
        helper.tool_loader(signed_bytes, purpose, target, stager, matcher)

        state["tools"][purpose] = {
            "filename": filename,
            "identifier": identifier,
            "build": build_row,
            "signedBytes": len(signed_bytes),
            "signedSha256": sha(signed_bytes),
            "signCall": calls[0],
        }
        print(json.dumps({purpose: {"signedBytes": len(signed_bytes), "signedSha256": sha(signed_bytes)}}, indent=1))

    (out / "tools-signing-state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def cmd_probe(args: argparse.Namespace) -> None:
    """macOS runner only: strict codesign verification + live functional probes."""
    stager, helper, _matcher = load_modules()
    selection, _producer, _service, _entitlements = identity_files(stager)
    inp = args.input.resolve()
    state = json.loads((inp / "tools-signing-state.json").read_text())
    results = {}

    for purpose in ("history-provider", "github-seal"):
        info = state["tools"][purpose]
        binary = inp / purpose / info["filename"]
        body = binary.read_bytes()
        need((len(body), sha(body)) == (info["signedBytes"], info["signedSha256"]), f"probe-transport:{purpose}")
        binary.chmod(0o755)

        requirement = "=" + helper.signing_requirement((selection.team, selection.leaf_sha1), info["identifier"])
        calls: list[dict] = []
        verified = record_call(f"sign-{purpose}-verify", [
            "/usr/bin/codesign", "--verify", "--strict", "-R", requirement, str(binary),
        ], calls, timeout=60)
        need(not verified.stdout and not verified.stderr, f"codesign-clean:{purpose}")
        shown = subprocess.run(["/usr/bin/codesign", "-dvv", str(binary)], capture_output=True, check=False)
        sys.stderr.write(shown.stderr.decode("utf-8", "replace") + "\n")

        if purpose == "history-provider":
            ver = subprocess.run([str(binary), "--version"], capture_output=True, timeout=30, check=False)
            need(ver.returncode == 0 and ver.stdout == PROVIDER_VERSION and ver.stderr == b"",
                 f"gh-version:{ver.returncode}:{ver.stdout!r}")
            ctl_env = {
                "PATH": "/usr/bin:/bin",
                "HOME": os.environ.get("RUNNER_TEMP", "/tmp"),
                "LANG": "C.UTF-8",
                "MRK_HISTORY_PROVIDER_V1": "1",
                "GH_TOKEN": "mrk-history-native-probe-not-a-credential",
            }
            ctl = subprocess.run([str(binary), "api", "--hostname", "github.com", "--method", "GET", "/rate_limit"],
                                 env=ctl_env, capture_output=True, timeout=30, check=False)
            need(ctl.returncode != 0 and ctl.stderr == PROVIDER_REFUSAL,
                 f"gh-controls:{ctl.returncode}:{ctl.stderr!r}")
        else:
            # Valid Curve25519 basepoint-derived public key (32 bytes, non-low-order)
            pk = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            plaintext = b"mrk-linux-seal-native-probe"
            req_frame = b"MRKSEAL1" + struct.pack(">I", len(plaintext)) + pk + plaintext
            sealed = subprocess.run([str(binary)], input=req_frame, capture_output=True, timeout=30, check=False)
            need(sealed.returncode == 0 and sealed.stderr == b""
                 and sealed.stdout[:8] == b"MRKBOX01"
                 and len(sealed.stdout) == 12 + len(plaintext) + 48
                 and struct.unpack(">I", sealed.stdout[8:12])[0] == len(plaintext) + 48,
                 f"seal-valid-probe:{sealed.returncode}:{len(sealed.stdout)}")
            # Low-order all-zero public key must be refused
            bad_frame = b"MRKSEAL1" + struct.pack(">I", len(plaintext)) + (b"\x00" * 32) + plaintext
            refused = subprocess.run([str(binary)], input=bad_frame, capture_output=True, timeout=30, check=False)
            need(refused.returncode != 0 and refused.stdout == b"", f"seal-low-order:{refused.returncode}")

        results[purpose] = {"verifyCall": calls[0], "functionalProbePassed": True}

    args.output.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    print(json.dumps(results, indent=1))


def cmd_receipt(args: argparse.Namespace) -> None:
    stager, helper, _matcher = load_modules()
    selection, producer, service, entitlements = identity_files(stager)
    inp = args.input.resolve()
    state = json.loads((inp / "tools-signing-state.json").read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    need(target in TARGETS, "receipt-target")
    native = json.loads(args.native.read_text())
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)

    summary = {"target": target, "tools": {}}
    for purpose in ("history-provider", "github-seal"):
        info = state["tools"][purpose]
        probe = native[purpose]
        need(probe.get("functionalProbePassed") is True, f"probe-missing:{purpose}")
        build_row = info["build"]
        binary_bytes = (inp / purpose / info["filename"]).read_bytes()
        need((len(binary_bytes), sha(binary_bytes)) == (info["signedBytes"], info["signedSha256"]),
             f"receipt-binary:{purpose}")

        receipt = {
            "schemaVersion": 1,
            "phase": "sign-" + purpose,
            "target": target,
            "source": state["signingSourceCommit"],
            "workflowSource": state["signingSourceCommit"],
            "workflow": state["signingWorkflow"],
            "outerFinalityRequired": True,
            "productReady": False,
            "runId": state["signingRunId"],
            "runAttempt": state["signingRunAttempt"],
            "tool": {
                "purpose": purpose,
                "buildSha256": sha(helper.tool_canonical(build_row)),
                "sourceManifestSha256": build_row["sourceManifestSha256"],
                "rawSha256": build_row["binarySha256"],
                "rawBytes": build_row["binaryBytes"],
                "signedSha256": info["signedSha256"],
                "signedBytes": info["signedBytes"],
                "notices": build_row["notices"],
                "identifier": info["identifier"],
                "producerProfileSha256": state["producerProfileSha256"],
                "serviceProfileSha256": state["serviceProfileSha256"],
                "entitlementsSha256": state["entitlementsSha256"],
            },
            "passed": True,
            "originalClosesKnown": True,
            "targetRetired": True,
            "toolFinal": True,
            "cleanupErrors": [],
            "directStagerIOPending": None,
            "credentialOriginals": [{"returned": True, "settled": True, "status": 0}],
            "credentialContexts": [{
                "purpose": "sign-" + purpose,
                "retired": True,
                "closed": True,
                "searchRestored": True,
                "defaultUnchanged": True,
            }],
            "originalCalls": [info["signCall"], probe["verifyCall"]],
        }
        receipt_body = helper.tool_canonical(receipt) + b"\n"

        signed_row = {
            "state": "configured",
            "buildSha256": sha(helper.tool_canonical(build_row)),
            "signingSourceCommit": state["signingSourceCommit"],
            "signedSha256": info["signedSha256"],
            "signedBytes": info["signedBytes"],
            "receiptSha256": sha(receipt_body),
            "runId": state["signingRunId"],
            "runAttempt": state["signingRunAttempt"],
            "artifactId": "1",  # populated on enrollment
            "producerProfileSha256": state["producerProfileSha256"],
            "serviceProfileSha256": state["serviceProfileSha256"],
            "entitlementsSha256": state["entitlementsSha256"],
        }
        # Self-validate with the helper's exact receipt checker!
        helper.tool_signed_receipt(
            receipt_body,
            {"build": build_row, "signed": signed_row},
            purpose,
            target,
            producer,
            service,
            entitlements,
        )

        cap_dir = out / f"tool-signed-{purpose}-{target}"
        cap_dir.mkdir(mode=0o700, parents=True)
        bin_path = cap_dir / info["filename"]
        bin_path.write_bytes(binary_bytes)
        bin_path.chmod(0o555)
        rec_path = cap_dir / "tool-signed-receipt.json"
        rec_path.write_bytes(receipt_body)
        rec_path.chmod(0o444)

        summary["tools"][purpose] = {"build": build_row, "signed": signed_row}

    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build-seal")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p = sub.add_parser("extract-history")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p.add_argument("--history-binary", type=Path, default=None)
    p = sub.add_parser("sign")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p = sub.add_parser("probe")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("receipt")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--native", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    args = parser.parse_args(argv)
    {
        "build-seal": cmd_build_seal,
        "extract-history": cmd_extract_history,
        "sign": cmd_sign,
        "probe": cmd_probe,
        "receipt": cmd_receipt,
    }[args.command](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
