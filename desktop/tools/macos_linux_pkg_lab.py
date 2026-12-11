#!/usr/bin/env python3
"""Diagnostic lab for the Linux-built Install package (not a release step).

Writes unsigned variants of the product that each change one thing against the stager-audited
product in WORK/package-unsigned, so that notarizing them side by side shows which part of the
Linux package Apple's notary service cannot extract. Nothing written here is distributed.

  product-iolxar    the same members, written by ios-on-linux's xar writer
  product-iolcpio   Scripts re-archived by ios-on-linux's odc cpio writer
  product-small     Scripts holding only postinstall and the signed root installer
  component         the scripts-only component package on its own
"""

import argparse
import importlib.util
import os
import shutil
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def members(path: Path) -> list:
    """(path, stored bytes) of every file member of a xar, in TOC document order."""
    body = path.read_bytes()
    _, header, _, compressed, _, _ = struct.unpack_from(">IHHQQI", body)
    toc = ET.fromstring(zlib.decompress(body[header:header + compressed]))
    heap = header + compressed
    found = []

    def walk(element, prefix):
        for child in element.findall("file"):
            name = prefix + child.findtext("name")
            if child.findtext("type") == "directory":
                walk(child, name + "/")
                continue
            offset, length = int(child.findtext("data/offset")), int(child.findtext("data/length"))
            found.append((name, body[heap + offset:heap + offset + length]))

    walk(toc.find("toc"), "")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--iol-script", type=Path, required=True)
    parser.add_argument("--installer", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    package = load("macos_linux_package", HERE / "macos_linux_package.py")
    iol = load("iol_package_macos_bundle", args.iol_script)
    work, out = args.work.absolute(), args.output.absolute()
    out.mkdir(mode=0o700)
    product = members(work / "package-unsigned" / package.COMPONENT)
    modes = {name: (0o444 if name.endswith("/PackageInfo") else 0o644) for name, _ in product}
    print("product members:", [(name, len(body)) for name, body in product])

    iol._write_xar(out / "product-iolxar.pkg", product)

    scripts_iol, count, _ = iol._make_odc_cpio_gz(work / "scripts", normalize_root_owner=True)
    print("ios-on-linux cpio members:", count)
    package.write_xar(out / "product-iolcpio.pkg", [
        (name, scripts_iol if name.endswith("/Scripts") else body, modes[name]) for name, body in product])

    small = out / "small-scripts"
    small.mkdir(mode=0o755)
    shutil.copy2(work / "scripts" / "postinstall", small / "postinstall")
    shutil.copy2(args.installer, small / "mrk-macos-install")
    os.chmod(small / "postinstall", 0o555)
    os.chmod(small / "mrk-macos-install", 0o555)
    scripts_small = package.gzip_bytes(package.odc_cpio(small, (0, 0)))
    package.write_xar(out / "product-small.pkg", [
        (name, scripts_small if name.endswith("/Scripts") else body, modes[name]) for name, body in product])

    shutil.copyfile(work / "package-component" / package.COMPONENT, out / "component.pkg")
    for path in sorted(out.glob("*.pkg")):
        print("%s %d bytes" % (path.name, path.stat().st_size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
