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
import subprocess
import sys

TOOLS = Path(__file__).absolute().parent
TARGET = "aarch64-apple-darwin"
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


def probe(work: Path, package_version: str) -> int:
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
    check("entry", out / "mrk-macos-entry", lambda b: stager.entry_macho(b, target=TARGET))
    check("desktop-facade", out / "mobile-release-kit-desktop", lambda b: stager.entry_macho(b, target=TARGET))
    check("resident-facade", out / "mrk-android-register", lambda b: stager.entry_macho(b, target=TARGET))
    resident = release / "resident" / TARGET / "release/libmrk_resident_image.dylib"
    check("resident-image", resident, lambda b: stager.image_macho(b, "resident", target=TARGET))
    desktop_dir = release / "desktop-image"
    desktop = desktop_dir / TARGET / "release/libmrk_desktop_image.dylib"
    check("desktop-image", desktop, lambda b: stager.image_cargo_artifact(
        messages("normal"), desktop, desktop_dir, b, "desktop", target=TARGET, package_version=package_version))
    remover_dir = work / "remover-target"
    remover = remover_dir / TARGET / "release/mrk-macos-remove"
    check("remover", remover, lambda b: stager.remover_cargo_artifact(
        messages("remover"), remover, remover_dir, b, target=TARGET, package_version=package_version))
    cli_dir = work / "installed-cli-target"
    cli = cli_dir / TARGET / "release/mrk"
    check("installed-cli", cli, lambda b: stager.installed_cli_cargo_artifact(
        messages("installed-cli"), cli, cli_dir, b, target=TARGET, package_version=package_version))
    check("vault-helper", work / "vault-helper-target" / TARGET / "release/mrk-vault-keychain",
          lambda b: stager.macho(b, system_only=True, target=TARGET))
    check("root-installer", release / "installer" / TARGET / "release/mrk-macos-install",
          lambda b: stager.macho(b, system_only=True, target=TARGET))
    check("launcher", out / "MobileReleaseKitLauncher.app/Contents/MacOS/mrk-macos-launcher",
          lambda b: stager.macho(b, system_only=True, target=TARGET))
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


def validator(stager, role):
    return {"macho": lambda b: stager.macho(b, system_only=True, target=TARGET),
            "entry": lambda b: stager.entry_macho(b, target=TARGET),
            "resident-image": lambda b: stager.image_macho(b, "resident", target=TARGET),
            "desktop-image": lambda b: stager.image_macho(b, "desktop", target=TARGET)}[role]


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


def sign_file(path: Path, identifier: str, role: str) -> int:
    stager = load_stager()
    matcher = load("_mrk_linux_signing_matcher", TOOLS / "macos_cpython_orchestrator.py")
    unlink_cargo_hardlink(path)
    before, mode = regular(path)
    validator(stager, role)(before)
    rcodesign(stager, ["--binary-identifier", identifier], path)
    after, after_mode = regular(path)
    need(after_mode == mode, "mode-changed")
    matcher.macho_content_valid(before, after, "arm64", signing=True)
    validator(stager, role)(after)
    print("sha256=" + digest(after))
    sys.stderr.write("signed %s as %s: %d -> %d bytes\n" % (path.name, identifier, len(before), len(after)))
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


def sign_bundle(bundle: Path, role: str) -> int:
    stager = load_stager()
    matcher = load("_mrk_linux_signing_matcher", TOOLS / "macos_cpython_orchestrator.py")
    before = snapshot(bundle)
    need(CODE_RESOURCES not in before, "bundle-already-sealed")
    info = plistlib.loads(before["Contents/Info.plist"][0])
    main_name = "Contents/MacOS/" + info["CFBundleExecutable"]
    expected = {"launcher": "dev.mobile-release-kit.desktop.launcher", "payload": stager.BUNDLE_ID,
                "root": stager.ENTRY_BUNDLE_ID}[role]
    need(info.get("CFBundleIdentifier") == expected and main_name in before, "bundle-identity")
    check = validator(stager, "macho" if role == "launcher" else "entry")
    check(before[main_name][0])
    rcodesign(stager, ["--shallow", "--exclude", "**"], bundle)
    after = snapshot(bundle)
    need(set(after) == set(before) | {CODE_RESOURCES}, "bundle-roster-changed")
    for name, (body, mode) in before.items():
        if name == main_name:
            need(after[name][1] == mode, "main-mode-changed")
            matcher.macho_content_valid(body, after[name][0], "arm64", signing=True)
        else:
            need(after[name] == (body, mode), "nested-or-resource-changed:" + name)
    check(after[main_name][0])
    sealed = plistlib.loads(after[CODE_RESOURCES][0])
    need(type(sealed) is dict and "files2" in sealed, "code-resources-shape")
    print("sha256=" + digest(after[main_name][0]))
    sys.stderr.write("sealed %s (%s): %d files, CodeResources %s\n"
                     % (bundle.name, expected, len(after), digest(after[CODE_RESOURCES][0])))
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


def input_arguments(stager, work: Path, env) -> dict:
    """The stager input_command arguments shared by the notary preflight and the final ticket-bound input."""
    app = work / "app" / stager.APP_NAME
    launcher = app / stager.LAUNCHER_BUNDLE
    return dict(target=TARGET, package_role=env["MRK_MACOS_PACKAGE_ROLE"], current_runtime=True,
                  expected_entry=env["MRK_MACOS_SIGNED_ENTRY_SHA256"], expected_app_binary=env["MRK_MACOS_SIGNED_PAYLOAD_SHA256"],
                  expected_vault_helper=env["MRK_MACOS_VAULT_HELPER_SHA256"], expected_installed_cli=env["MRK_MACOS_INSTALLED_CLI_SHA256"],
                  expected_github_seal=env["MRK_MACOS_GITHUB_SEAL_SHA256"], expected_github_seal_bytes=int(env["MRK_MACOS_GITHUB_SEAL_BYTES"]),
                  expected_remover=env["MRK_MACOS_REMOVER_SHA256"], expected_android_helper=env["MRK_MACOS_ANDROID_HELPER_SHA256"],
                  expected_resident_image=env["MRK_MACOS_RESIDENT_IMAGE_SHA256"],
                  expected_desktop_image=env["MRK_MACOS_SIGNED_DESKTOP_IMAGE_SHA256"],
                  expected_manifest=env["MRK_BUNDLED_RUNTIME_MANIFEST_SHA256"], app=app, runtime=work / "runtime",
                  applications_launcher=launcher, expected_applications_launcher=env["MRK_MACOS_APPLICATIONS_LAUNCHER_SHA256"])


def final_input(work: Path) -> int:
    """Rebuild the final ticket-bound installer input from an already stapled app (a reused notarize run).

    Requires the three stapled ticket digests recorded by notarize-payload and the recorded inventory,
    so the rebuilt input is the same input the notarize run bound; nothing is re-signed or re-stapled."""
    import argparse as _argparse
    stager = load_stager()
    env = os.environ
    common = input_arguments(stager, work, env)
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


def notarize_payload(work: Path) -> int:
    import argparse as _argparse
    stager = load_stager()
    env = os.environ
    common = input_arguments(stager, work, env)
    app, launcher = common["app"], common["applications_launcher"]
    target_dir = work / TARGET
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
    p = sub.add_parser("sign-file")
    p.add_argument("--path", required=True, type=Path)
    p.add_argument("--identifier", required=True)
    p.add_argument("--role", required=True, choices=("macho", "entry", "resident-image", "desktop-image"))
    p = sub.add_parser("single-link", help="replace a cargo hard link with a single-link copy of the same bytes (no signing)")
    p.add_argument("--path", required=True, type=Path)
    p = sub.add_parser("sign-bundle")
    p.add_argument("--path", required=True, type=Path)
    p.add_argument("--role", required=True, choices=("launcher", "payload", "root"))
    p = sub.add_parser("notarize-payload")
    p.add_argument("--work", required=True, type=Path)
    p = sub.add_parser("final-input", help="rebuild the final ticket-bound input from a stapled app (reused notarize run)")
    p.add_argument("--work", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "final-input":
        return final_input(args.work.absolute())
    if args.command == "notarize-payload":
        return notarize_payload(args.work.absolute())
    if args.command == "sign-file":
        return sign_file(args.path.absolute(), args.identifier, args.role)
    if args.command == "single-link":
        unlink_cargo_hardlink(args.path.absolute())
        print("sha256=" + digest(regular(args.path.absolute())[0]))
        return 0
    if args.command == "sign-bundle":
        return sign_bundle(args.path.absolute(), args.role)
    if args.command == "probe":
        return probe(args.work.absolute(), args.package_version)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
