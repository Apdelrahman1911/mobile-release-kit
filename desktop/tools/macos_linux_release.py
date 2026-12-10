#!/usr/bin/env python3
"""Linux-hosted macOS release helpers (ubuntu-24.04 + ios-on-linux + rcodesign).

This tool replaces only the Mac-host operations of the macOS release chain
(codesign, notarytool/stapler, pkgbuild/xar/productbuild, hdiutil). Every
data decision stays with the existing reviewed tools: inputs are admitted by
``stage_macos_installed.py`` validators, unchanged.

Subcommands:
  probe   Run the stager's own Mach-O and cargo-record validators against the
          Linux-compiled components in a work directory and report each one.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

TOOLS = Path(__file__).absolute().parent
TARGET = "aarch64-apple-darwin"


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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("probe")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package-version", required=True)
    args = parser.parse_args(argv)
    if args.command == "probe":
        return probe(args.work.absolute(), args.package_version)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
