#!/usr/bin/env python3
"""Linux-hosted macOS release helpers (ubuntu-24.04 + ios-on-linux + rcodesign).

This tool replaces only the Mac-host operations of the macOS release chain
(codesign, notarytool/stapler, pkgbuild/xar/productbuild, hdiutil). Every
data decision stays with the existing reviewed tools: inputs are admitted by
``stage_macos_installed.py`` validators, unchanged.

Subcommands:
  probe        Run the stager's own Mach-O and cargo-record validators against the
               Linux-compiled components in a work directory and report each one.
  sign-file    Developer ID sign one Mach-O in place with rcodesign (hardened runtime,
               the fixed empty entitlements, Apple timestamp), then prove only the
               signature changed and re-admit it with the stager's validator.
  single-link  Give one cargo output its own single-link file, as the Mac route's
               part artifacts do, without changing a byte.
  sign-bundle  Sign one bundle's main executable and seal its resources like codesign
               without --deep (rcodesign --shallow, every nested path excluded), then
               prove no other file changed, nested code is not re-signed, and the
               only new file is Contents/_CodeSignature/CodeResources.
  notarize-payload  The Mac notarize-payload phase on Linux: the stager's own preflight
               input copy, a ditto-style zip of it, rcodesign notary-submit --wait,
               staple the launcher, payload and outer app, then the stager's final
               ticket-bound input, whose inventorySha256 the installer embeds.
sign-file and sign-bundle print sha256=<hex> of the signed main Mach-O, and need MRK_P12_FILE and
MRK_P12_PASSWORD_FILE from the macos-linux-identities action.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import sys

TOOLS = Path(__file__).absolute().parent
TARGET = "aarch64-apple-darwin"
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
TARGET_ARCH = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
ENTITLEMENTS = TOOLS.parent / "packaging/macos-empty-entitlements.plist"
CODE_RESOURCES = "Contents/_CodeSignature/CodeResources"


def load_stager():
    spec = importlib.util.spec_from_file_location("stage_macos_installed", TOOLS / "stage_macos_installed.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def parse_fat_slices(body: bytes) -> dict[str, bytes]:
    """Parse a universal FAT Mach-O binary into {arch_name: thin_slice_bytes}."""
    need(len(body) >= 8, "universal-fat-header")
    magic, count = struct.unpack_from(">II", body, 0)
    need(magic == 0xCAFEBABE and count == 2 and len(body) >= 8 + count * 20, "universal-fat-two-slices")
    cpu_names = {0x0100000C: "arm64", 0x01000007: "x86_64"}
    slices: dict[str, bytes] = {}
    for index in range(count):
        cpu, _subtype, offset, size, _align = struct.unpack_from(">IIIII", body, 8 + index * 20)
        name = cpu_names.get(cpu)
        need(name is not None and name not in slices and offset >= 8 + count * 20 and size >= 32 and offset + size <= len(body),
             "universal-fat-slice")
        slices[name] = body[offset:offset + size]
    need(set(slices) == {"arm64", "x86_64"}, "universal-fat-archs")
    return slices


def _macho_min_version_check(stager, body: bytes, *, system_only: bool, target: str, allowed_kinds: tuple[int, ...], major_min: int):
    complete, minimum, _records = stager._macho_commands(body, system_only=system_only, target=target, allowed_kinds=allowed_kinds)
    stager.need(complete and minimum == [(1, major_min << 16)], f"macho-minimum-macos{major_min}")


def _image_macho_min_version_check(stager, body: bytes, role: str, *, target: str, major_min: int):
    """Validate an MH_DYLIB shipping image (allowing LC_ID_DYLIB 0xD) at the requested macOS minOS."""
    expected_cpu, expected_subtype = stager.target_machine(target)
    stager.need(role in stager.IMAGE_INSTALL_NAMES and type(body) is bytes and len(body) >= 32, "image-role-header")
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from("<8I", body)
    stager.need(
        magic == 0xFEEDFACF and cpu == expected_cpu and subtype == expected_subtype and kind == 6 and reserved == 0
        and 0 < count <= 128 and size <= 65536 and 32 + size <= len(body)
        and flags & (0x4 | 0x80) == (0x4 | 0x80) and not flags & 0x20000,
        "image-dylib-target",
    )
    allowed = {
        0x19, 0x2, 0xB, 0xC, 0xD, 0x1B, 0x32, 0x2A,
        0x26, 0x29, 0x1D, 0x2E, 0x80000022, 0x80000033, 0x80000034,
    }
    offset, identifiers, libraries, minimum = 32, [], [], []
    for _ in range(count):
        stager.need(offset + 8 <= 32 + size, "image-command")
        command, length = struct.unpack_from("<II", body, offset)
        stager.need(command in allowed and length >= 8 and length % 8 == 0 and offset + length <= 32 + size, "image-loader-command")
        if command in (0xC, 0xD):
            stager.need(length >= 24, "image-library-command")
            start = struct.unpack_from("<I", body, offset + 8)[0]
            stager.need(24 <= start < length, "image-library-offset")
            raw = body[offset + start:offset + length]
            stager.need(b"\0" in raw, "image-library-termination")
            name, padding = raw.split(b"\0", 1)
            stager.need(not any(padding), "image-library-padding")
            if command == 0xD:
                identifiers.append(name)
            else:
                stager.need(
                    name.startswith((b"/System/Library/", b"/usr/lib/"))
                    and all(32 < byte < 127 for byte in name)
                    and all(part not in (b"", b".", b"..") for part in name.split(b"/")[1:]),
                    "image-absolute-apple-system-dependency",
                )
                libraries.append(name)
        elif command == 0x19:
            stager.need(length >= 72, "image-segment-command")
            sections = struct.unpack_from("<I", body, offset + 64)[0]
            stager.need(sections <= 256 and length == 72 + 80 * sections, "image-segment-sections")
        elif command == 0x32:
            stager.need(length >= 24, "image-build-version")
            minimum.append(struct.unpack_from("<II", body, offset + 8))
        offset += length
    stager.need(
        offset == 32 + size and minimum == [(1, major_min << 16)]
        and identifiers == [stager.IMAGE_INSTALL_NAMES[role].encode("ascii")]
        and len(libraries) == len(set(libraries))
        and libraries.count(b"/usr/lib/libSystem.B.dylib") == 1,
        f"image-fixed-install-name-and-macos{major_min}",
    )


def probe(
    work: Path,
    package_version: str,
    *,
    target: str = TARGET,
    macos_min: str = "26.0",
    require_uninstaller: bool = False,
) -> int:
    need(target in TARGETS, "probe-target")
    need(macos_min in ("26.0", "15.0"), "probe-macos-min")
    stager = load_stager()
    release = work / "targets"
    rows = []

    def check(name, path, function):
        row = {"component": name, "path": str(path.relative_to(work))}
        try:
            body = path.read_bytes()
            row.update(bytes=len(body), sha256=digest(body))
            result = function(body)
            row["ok"] = True
            if isinstance(result, dict):
                row["qualification"] = result.get("qualification")
        except Exception as error:  # report every validator, never stop at the first
            row.update(ok=False, error=f"{type(error).__name__}: {error}")
        rows.append(row)

    def messages(name):
        return (work / (name + "-build.jsonl")).read_bytes()

    out = work / "components"
    major_min = int(macos_min.split(".", 1)[0])
    if macos_min == "26.0":
        check("entry", out / "mrk-macos-entry", lambda b: stager.entry_macho(b, target=target))
        check("desktop-facade", out / "mobile-release-kit-desktop", lambda b: stager.entry_macho(b, target=target))
        check("resident-facade", out / "mrk-android-register", lambda b: stager.entry_macho(b, target=target))
        resident = release / "resident" / target / "release/libmrk_resident_image.dylib"
        check("resident-image", resident, lambda b: stager.image_macho(b, "resident", target=target))
        desktop_dir = release / "desktop-image"
        desktop = desktop_dir / target / "release/libmrk_desktop_image.dylib"
        check("desktop-image", desktop, lambda b: stager.image_cargo_artifact(
            messages("normal"), desktop, desktop_dir, b, "desktop", target=target, package_version=package_version))
        remover_dir = work / "remover-target"
        remover = remover_dir / target / "release/mrk-macos-remove"
        check("remover", remover, lambda b: stager.remover_cargo_artifact(
            messages("remover"), remover, remover_dir, b, target=target, package_version=package_version))
        cli_dir = work / "installed-cli-target"
        cli = cli_dir / target / "release/mrk"
        check("installed-cli", cli, lambda b: stager.installed_cli_cargo_artifact(
            messages("installed-cli"), cli, cli_dir, b, target=target, package_version=package_version))
        check("vault-helper", work / "vault-helper-target" / target / "release/mrk-vault-keychain",
              lambda b: stager.macho(b, system_only=True, target=target))
        check("root-installer", release / "installer" / target / "release/mrk-macos-install",
              lambda b: stager.macho(b, system_only=True, target=target))
        check("launcher", out / "MobileReleaseKitLauncher.app/Contents/MacOS/mrk-macos-launcher",
              lambda b: stager.macho(b, system_only=True, target=target))
    else:
        # Compatibility target (macOS 15.0): validate exact Mach-O target, system-only loads, and minOS == 15.0.
        check("entry", out / "mrk-macos-entry", lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        check("desktop-facade", out / "mobile-release-kit-desktop", lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        check("resident-facade", out / "mrk-android-register", lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        resident = release / "resident" / target / "release/libmrk_resident_image.dylib"
        check("resident-image", resident, lambda b: _image_macho_min_version_check(stager, b, "resident", target=target, major_min=major_min))
        desktop_dir = release / "desktop-image"
        desktop = desktop_dir / target / "release/libmrk_desktop_image.dylib"
        check("desktop-image", desktop, lambda b: _image_macho_min_version_check(stager, b, "desktop", target=target, major_min=major_min))
        remover = work / "remover-target" / target / "release/mrk-macos-remove"
        check("remover", remover, lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        cli = work / "installed-cli-target" / target / "release/mrk"
        check("installed-cli", cli, lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        check("vault-helper", work / "vault-helper-target" / target / "release/mrk-vault-keychain",
              lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        check("root-installer", release / "installer" / target / "release/mrk-macos-install",
              lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
        check("launcher", out / "MobileReleaseKitLauncher.app/Contents/MacOS/mrk-macos-launcher",
              lambda b: _macho_min_version_check(stager, b, system_only=True, target=target, allowed_kinds=(2,), major_min=major_min))
    uninstaller = out / "mrk-macos-uninstaller"
    if uninstaller.is_file() or require_uninstaller:
        def check_universal(body: bytes):
            slices = parse_fat_slices(body)
            _macho_min_version_check(stager, slices["arm64"], system_only=True, target="aarch64-apple-darwin", allowed_kinds=(2,), major_min=major_min)
            _macho_min_version_check(stager, slices["x86_64"], system_only=True, target="x86_64-apple-darwin", allowed_kinds=(2,), major_min=major_min)
        check("uninstaller-universal", uninstaller, check_universal)
    print(json.dumps(rows, indent=1))
    failed = [row["component"] for row in rows if not row["ok"]]
    print("validators: %d passed, %d failed %s" % (len(rows) - len(failed), len(failed), failed or ""))
    return 1 if failed else 0


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def need(value, reason):
    if not value:
        raise SystemExit("MRK_LINUX_SIGNING_REFUSED=" + reason)


def rcodesign(stager, extra, path):
    body = ENTITLEMENTS.read_bytes()
    need(digest(body) == stager.SIGNED_ENTITLEMENTS_SHA256, "empty-entitlements-profile")
    command = ["rcodesign", "sign", "--p12-file", os.environ["MRK_P12_FILE"],
               "--p12-password-file", os.environ["MRK_P12_PASSWORD_FILE"],
               "--code-signature-flags", "runtime", "--entitlements-xml-path", str(ENTITLEMENTS), *extra, str(path)]
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    sys.stderr.write(result.stdout.decode("utf-8", "replace")[-6000:])
    need(result.returncode == 0, "rcodesign-status-%d" % result.returncode)


def validator(stager, role, target: str = TARGET):
    return {"macho": lambda b: stager.macho(b, system_only=True, target=target),
            "entry": lambda b: stager.entry_macho(b, target=target),
            "resident-image": lambda b: stager.image_macho(b, "resident", target=target),
            "desktop-image": lambda b: stager.image_macho(b, "desktop", target=target)}[role]


def regular(path):
    info = os.lstat(path)
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "regular-file")
    return path.read_bytes(), stat.S_IMODE(info.st_mode)


def unlink_cargo_hardlink(path: Path):
    """Cargo hard-links release/<bin> to deps/<bin>-<hash>; codesign writes a new
    file, so give the signer the same single-link original with the same bytes and mode."""
    info = os.lstat(path)
    need(stat.S_ISREG(info.st_mode), "regular-file")
    if info.st_nlink == 1:
        return
    body = path.read_bytes()
    temporary = path.with_name("." + path.name + ".single-link")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat.S_IMODE(info.st_mode))
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)
    os.chmod(temporary, stat.S_IMODE(info.st_mode))
    os.replace(temporary, path)
    need(path.read_bytes() == body and os.lstat(path).st_nlink == 1, "single-link-copy")
    sys.stderr.write("replaced the cargo hard link %s with a single-link copy of the same bytes\n" % path.name)


def sign_file(path: Path, identifier: str, role: str, target: str = TARGET) -> int:
    stager = load_stager()
    matcher = load("_mrk_linux_signing_matcher", TOOLS / "macos_cpython_orchestrator.py")
    unlink_cargo_hardlink(path)
    before, mode = regular(path)
    if target == "universal":
        before_slices = parse_fat_slices(before)
        for arch, tgt in (("arm64", "aarch64-apple-darwin"), ("x86_64", "x86_64-apple-darwin")):
            validator(stager, role, tgt)(before_slices[arch])
        rcodesign(stager, ["--binary-identifier", identifier], path)
        after, after_mode = regular(path)
        need(after_mode == mode, "mode-changed")
        after_slices = parse_fat_slices(after)
        for arch, tgt in (("arm64", "aarch64-apple-darwin"), ("x86_64", "x86_64-apple-darwin")):
            matcher.macho_content_valid(before_slices[arch], after_slices[arch], arch, signing=True)
            validator(stager, role, tgt)(after_slices[arch])
    else:
        need(target in TARGETS, "sign-file-target")
        arch = TARGET_ARCH[target]
        validator(stager, role, target)(before)
        rcodesign(stager, ["--binary-identifier", identifier], path)
        after, after_mode = regular(path)
        need(after_mode == mode, "mode-changed")
        matcher.macho_content_valid(before, after, arch, signing=True)
        validator(stager, role, target)(after)
    print("sha256=" + digest(after))
    sys.stderr.write("signed %s (%s) as %s: %d -> %d bytes\n" % (path.name, target, identifier, len(before), len(after)))
    return 0


def snapshot(root: Path):
    files = {}
    for directory, names, leaves in os.walk(root):
        for name in names + leaves:
            full = Path(directory) / name
            need(not full.is_symlink(), "bundle-symlink")
        for name in leaves:
            full = Path(directory) / name
            files[full.relative_to(root).as_posix()] = regular(full)
    return files


def sign_bundle(bundle: Path, role: str, target: str = TARGET) -> int:
    need(target in TARGETS, "sign-bundle-target")
    arch = TARGET_ARCH[target]
    stager = load_stager()
    matcher = load("_mrk_linux_signing_matcher", TOOLS / "macos_cpython_orchestrator.py")
    before = snapshot(bundle)
    need(CODE_RESOURCES not in before, "bundle-already-sealed")
    info = plistlib.loads(before["Contents/Info.plist"][0])
    main_name = "Contents/MacOS/" + info["CFBundleExecutable"]
    expected = {"launcher": "dev.mobile-release-kit.desktop.launcher", "payload": stager.BUNDLE_ID,
                "root": stager.ENTRY_BUNDLE_ID}[role]
    need(info.get("CFBundleIdentifier") == expected and main_name in before, "bundle-identity")
    check = validator(stager, "macho" if role == "launcher" else "entry", target)
    check(before[main_name][0])
    rcodesign(stager, ["--shallow", "--exclude", "**"], bundle)
    after = snapshot(bundle)
    need(set(after) == set(before) | {CODE_RESOURCES}, "bundle-roster-changed")
    for name, (body, mode) in before.items():
        if name == main_name:
            need(after[name][1] == mode, "main-mode-changed")
            matcher.macho_content_valid(body, after[name][0], arch, signing=True)
        else:
            need(after[name] == (body, mode), "nested-or-resource-changed:" + name)
    check(after[main_name][0])
    sealed = plistlib.loads(after[CODE_RESOURCES][0])
    need(type(sealed) is dict and "files2" in sealed, "code-resources-shape")
    print("sha256=" + digest(after[main_name][0]))
    sys.stderr.write("sealed %s (%s, %s): %d files, CodeResources %s\n"
                     % (bundle.name, expected, target, len(after), digest(after[CODE_RESOURCES][0])))
    return 0


def zip_keep_parent(source: Path, archive: Path):
    import zipfile
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as out:
        for directory, names, leaves in os.walk(source):
            names.sort()
            for name in names + sorted(leaves):
                full = Path(directory) / name
                info = os.lstat(full)
                need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), "zip-entry-type")
                arcname = (source.name / full.relative_to(source)).as_posix() + ("/" if stat.S_ISDIR(info.st_mode) else "")
                entry = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
                entry.external_attr = (info.st_mode & 0xFFFF) << 16
                entry.create_system = 3
                if stat.S_ISDIR(info.st_mode):
                    out.writestr(entry, b"")
                else:
                    entry.compress_type = zipfile.ZIP_DEFLATED
                    out.writestr(entry, full.read_bytes())


def notary_tool(arguments, timeout):
    result = subprocess.run(["rcodesign", *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout)
    text = result.stdout.decode("utf-8", "replace")
    sys.stderr.write(text[-20000:])
    need(result.returncode == 0, "rcodesign-%s-status-%d" % (arguments[0], result.returncode))
    return text


def input_arguments(stager, work: Path, env, target: str = TARGET) -> dict:
    """The stager input_command arguments shared by the notary preflight and the final ticket-bound input."""
    need(target in TARGETS, "input-arguments-target")
    app = work / "app" / stager.APP_NAME
    launcher = app / stager.LAUNCHER_BUNDLE
    return dict(target=target, package_role=env["MRK_MACOS_PACKAGE_ROLE"], current_runtime=True,
                  expected_entry=env["MRK_MACOS_SIGNED_ENTRY_SHA256"], expected_app_binary=env["MRK_MACOS_SIGNED_PAYLOAD_SHA256"],
                  expected_vault_helper=env["MRK_MACOS_VAULT_HELPER_SHA256"], expected_installed_cli=env["MRK_MACOS_INSTALLED_CLI_SHA256"],
                  expected_github_seal=env["MRK_MACOS_GITHUB_SEAL_SHA256"], expected_github_seal_bytes=int(env["MRK_MACOS_GITHUB_SEAL_BYTES"]),
                  expected_remover=env["MRK_MACOS_REMOVER_SHA256"], expected_android_helper=env["MRK_MACOS_ANDROID_HELPER_SHA256"],
                  expected_resident_image=env["MRK_MACOS_RESIDENT_IMAGE_SHA256"],
                  expected_desktop_image=env["MRK_MACOS_SIGNED_DESKTOP_IMAGE_SHA256"],
                  expected_manifest=env["MRK_BUNDLED_RUNTIME_MANIFEST_SHA256"], app=app, runtime=work / "runtime",
                  applications_launcher=launcher, expected_applications_launcher=env["MRK_MACOS_APPLICATIONS_LAUNCHER_SHA256"])


def final_input(work: Path, target: str = TARGET) -> int:
    """Rebuild the final ticket-bound installer input from an already stapled app (a reused notarize run).

    Requires the three stapled ticket digests recorded by notarize-payload and the recorded inventory,
    so the rebuilt input is the same input the notarize run bound; nothing is re-signed or re-stapled."""
    import argparse as _argparse
    stager = load_stager()
    env = os.environ
    common = input_arguments(stager, work, env, target=target)
    record = json.loads((work / "payload-notarization.json").read_text())
    tickets = record["tickets"]
    app = common["app"]
    for row in tickets:
        body, mode = regular(app / row["path"])
        need(mode & 0o7133 == 0 and len(body) == row["bytes"] and digest(body) == row["sha256"], "final-input-ticket")
    need(not os.path.lexists(work / "input"), "final-input-occupied")
    args = _argparse.Namespace(**common, output=work / "input", expected_applications_launcher_ticket=tickets[2]["sha256"])
    result = stager.input_command(args, ticket_expectations=tickets)
    need(result.get("qualification") == "fresh-install-input-not-installed"
         and result.get("inventorySha256") == env["MRK_MACOS_INSTALL_INVENTORY_SHA256"]
         and result.get("inventorySha256") == record["input"]["inventorySha256"], "final-input-inventory")
    print(json.dumps(result, sort_keys=True))
    return 0


NOTARY_APP_NAME = "MobileReleaseKit.app"  # macos_android_helper_package.NOTARY_APP_NAME


def rename_notary_copy(copy: Path) -> None:
    """Mirror the Mac route's notary_rename_copy: in the disposable notary copy only, rename the
    root app directory "app" to "MobileReleaseKit.app". Apple's notary service recognizes a bundle by
    its .app name; under "app" it tickets the root's main executable alone, so the stapled root ticket
    omits the nested CLI and helpers and Gatekeeper's offline deep check rejects the root."""
    before_parent, before_child = os.lstat(copy), os.lstat(copy / "app")
    need(stat.S_ISDIR(before_parent.st_mode) and stat.S_ISDIR(before_child.st_mode)
         and stat.S_IMODE(before_parent.st_mode) == stat.S_IMODE(before_child.st_mode) == 0o555
         and not os.path.lexists(copy / NOTARY_APP_NAME), "notary-copy-sealed-directories")
    os.chmod(copy, 0o755)
    try:
        os.rename(copy / "app", copy / NOTARY_APP_NAME)
    finally:
        os.chmod(copy, 0o555)
    after_parent, after_child = os.lstat(copy), os.lstat(copy / NOTARY_APP_NAME)
    need((after_child.st_dev, after_child.st_ino, after_child.st_mode) == (before_child.st_dev, before_child.st_ino, before_child.st_mode)
         and (after_parent.st_dev, after_parent.st_ino, after_parent.st_mode) == (before_parent.st_dev, before_parent.st_ino, before_parent.st_mode)
         and not os.path.lexists(copy / "app"), "notary-copy-rename-original")
    sys.stderr.write("notary copy: renamed the root app directory to %s (disposable copy only)\n" % NOTARY_APP_NAME)


def notarize_payload(work: Path, target: str = TARGET) -> int:
    import argparse as _argparse
    stager = load_stager()
    env = os.environ
    common = input_arguments(stager, work, env, target=target)
    app, launcher = common["app"], common["applications_launcher"]
    target_dir = work / target
    target_dir.mkdir(mode=0o700)
    preflight = stager.input_command(_argparse.Namespace(**common, output=target_dir / "payload-input"))
    need(preflight.get("qualification") == "fresh-install-input-not-installed", "preflight-input")
    sys.stderr.write("preflight input: %d files, inventory %s\n" % (preflight["fileCount"], preflight["inventorySha256"]))
    rename_notary_copy(target_dir / "payload-input")
    archive = target_dir / "MobileReleaseKit-notary-payload.zip"
    zip_keep_parent(target_dir / "payload-input", archive)
    archive_sha = digest(archive.read_bytes())
    sys.stderr.write("notary submission zip: %d bytes, sha256 %s\n" % (archive.stat().st_size, archive_sha))
    log = notary_tool(["notary-submit", "--api-key-file", str(Path(env["MRK_KEYS"]) / "notary.json"),
                       "--wait", "--max-wait-seconds", "3600", str(archive)], 4000)
    need("Accepted" in log and "Invalid" not in log, "notary-not-accepted")
    for path in (launcher, app / stager.PAYLOAD_RELATIVE, app):
        notary_tool(["staple", str(path)], 600)
    tickets = []
    for relative in ("Contents/CodeResources", stager.PAYLOAD_CONTENTS + "CodeResources", stager.LAUNCHER_BUNDLE + "/Contents/CodeResources"):
        body, mode = regular(app / relative)
        need(mode & 0o7133 == 0, "ticket-mode")
        tickets.append({"path": relative, "bytes": len(body), "sha256": digest(body)})
    final_args = _argparse.Namespace(**common, output=work / "input",
                                     expected_applications_launcher_ticket=tickets[2]["sha256"])
    result = stager.input_command(final_args, ticket_expectations=tickets)
    need(result.get("qualification") == "fresh-install-input-not-installed" and stager.sha(result.get("inventorySha256")), "final-input")
    record = {"schemaVersion": 1, "archiveSha256": archive_sha, "archiveBytes": archive.stat().st_size,
              "tickets": tickets, "input": result}
    (work / "input-result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    (work / "payload-notarization.json").write_text(json.dumps(record, sort_keys=True, indent=1) + "\n")
    print(json.dumps(record, sort_keys=True))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("probe")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package-version", required=True)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p.add_argument("--macos-min", choices=("26.0", "15.0"), default="26.0")
    p.add_argument("--require-uninstaller", action="store_true",
                   help="fail if components/mrk-macos-uninstaller is absent")
    p = sub.add_parser("sign-file")
    p.add_argument("--path", required=True, type=Path)
    p.add_argument("--identifier", required=True)
    p.add_argument("--role", required=True, choices=("macho", "entry", "resident-image", "desktop-image"))
    p.add_argument("--target", choices=(*TARGETS, "universal"), default=TARGET)
    p = sub.add_parser("single-link", help="replace a cargo hard link with a single-link copy of the same bytes (no signing)")
    p.add_argument("--path", required=True, type=Path)
    p = sub.add_parser("sign-bundle")
    p.add_argument("--path", required=True, type=Path)
    p.add_argument("--role", required=True, choices=("launcher", "payload", "root"))
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("notarize-payload")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("final-input", help="rebuild the final ticket-bound input from a stapled app (reused notarize run)")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    args = parser.parse_args(argv)
    if args.command == "final-input":
        return final_input(args.work.absolute(), target=args.target)
    if args.command == "notarize-payload":
        return notarize_payload(args.work.absolute(), target=args.target)
    if args.command == "sign-file":
        return sign_file(args.path.absolute(), args.identifier, args.role, target=args.target)
    if args.command == "single-link":
        unlink_cargo_hardlink(args.path.absolute())
        print("sha256=" + digest(regular(args.path.absolute())[0]))
        return 0
    if args.command == "sign-bundle":
        return sign_bundle(args.path.absolute(), args.role, target=args.target)
    if args.command == "probe":
        return probe(
            args.work.absolute(),
            args.package_version,
            target=args.target,
            macos_min=args.macos_min,
            require_uninstaller=args.require_uninstaller,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
