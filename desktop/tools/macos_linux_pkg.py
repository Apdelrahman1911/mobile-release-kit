#!/usr/bin/env python3
"""Build a macOS Installer product archive (.pkg) on Linux.

Replaces pkgbuild + productbuild for the Linux-hosted macOS pipeline. The output
is an unsigned flat (xar v1) product archive:

    Distribution
    <name>.pkg/PackageInfo
    <name>.pkg/Bom          (bomutils mkbom, root:wheel)
    <name>.pkg/Payload      (gzip odc cpio, root:wheel, "./" relative paths)
    <name>.pkg/Scripts      (optional, gzip odc cpio of the scripts folder)

Sign the result with `rcodesign sign` using the Developer ID Installer identity.
Only the Python standard library and mkbom are used.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr


def cpio_gz(root: Path) -> tuple[bytes, int, int]:
    """Return gzip(odc cpio) of root, owned root:wheel (0:0), plus file count and KiB.

    Entry names are "." and "./<path>", exactly as pkgbuild writes them, so the
    Payload paths match the Bom that mkbom writes for the same root.
    """
    out = bytearray()
    count = 0
    kbytes = 0
    ino = 1

    def emit(name: str, mode: int, data: bytes, nlink: int) -> None:
        nonlocal ino
        encoded = name.encode("utf-8") + b"\0"
        out.extend(("070707" + "%06o" % 0 + "%06o" % (ino & 0o777777) + "%06o" % mode + "%06o" % 0 + "%06o" % 0
                    + "%06o" % nlink + "%06o" % 0 + "%011o" % 0 + "%06o" % len(encoded) + "%011o" % len(data)).encode())
        out.extend(encoded)
        out.extend(data)
        ino += 1

    entries = [(".", root)]
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        for name in sorted(dirnames + filenames):
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            entries.append(("./" + rel, root / rel))
    for name, path in entries:
        st = os.lstat(path)
        if os.path.islink(path):
            data = os.readlink(path).encode()
        elif os.path.isdir(path):
            data = b""
        else:
            data = path.read_bytes()
            kbytes += (len(data) + 1023) // 1024
        emit(name, st.st_mode & 0o177777, data, 2 if os.path.isdir(path) and not os.path.islink(path) else 1)
        count += 1
    emit("TRAILER!!!", 0, b"", 1)
    return gzip.compress(bytes(out), compresslevel=9, mtime=0), count, max(kbytes, 1)


class Xar:
    """Minimal xar v1 writer with directories, sha1 TOC and data checksums."""

    def __init__(self) -> None:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or int(datetime.now(timezone.utc).timestamp())
        self.stamp = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.root = ET.Element("xar")
        self.toc = ET.SubElement(self.root, "toc")
        ET.SubElement(self.toc, "creation-time").text = self.stamp
        self.heap = bytearray()
        self.next_id = 1
        self.dirs: dict[str, ET.Element] = {}

    def _meta(self, el: ET.Element, kind: str, mode: str, name: str) -> None:
        # rcodesign's XAR reader requires creation-time plus POSIX metadata.
        for tag in ("ctime", "mtime", "atime"):
            ET.SubElement(el, tag).text = self.stamp
        for tag, value in (("group", "wheel"), ("gid", "0"), ("user", "root"), ("uid", "0"), ("mode", mode),
                           ("deviceno", "0"), ("inode", el.get("id")), ("type", kind), ("name", name)):
            ET.SubElement(el, tag).text = value

    def _parent(self, path: str) -> ET.Element:
        parts = path.split("/")[:-1]
        parent = self.toc
        acc = ""
        for part in parts:
            acc = f"{acc}/{part}" if acc else part
            if acc not in self.dirs:
                el = ET.SubElement(parent, "file", id=str(self.next_id)); self.next_id += 1
                self._meta(el, "directory", "0755", part)
                self.dirs[acc] = el
            parent = self.dirs[acc]
        return parent

    def add(self, path: str, data: bytes, mode: str = "0644") -> None:
        parent = self._parent(path)
        el = ET.SubElement(parent, "file", id=str(self.next_id)); self.next_id += 1
        self._meta(el, "file", mode, path.split("/")[-1])
        d = ET.SubElement(el, "data")
        ET.SubElement(d, "offset").text = str(len(self.heap))
        ET.SubElement(d, "size").text = str(len(data))
        ET.SubElement(d, "length").text = str(len(data))
        ET.SubElement(d, "encoding", style="application/octet-stream")
        digest = hashlib.sha1(data).hexdigest()
        ET.SubElement(d, "extracted-checksum", style="sha1").text = digest
        ET.SubElement(d, "archived-checksum", style="sha1").text = digest
        self.heap.extend(data)

    def write(self, out: Path) -> None:
        checksum = ET.Element("checksum", style="sha1")
        ET.SubElement(checksum, "offset").text = "0"
        ET.SubElement(checksum, "size").text = "20"
        self.toc.insert(1, checksum)
        for off in self.toc.iter("offset"):
            if off is not checksum.find("offset"):
                off.text = str(int(off.text) + 20)
        toc_xml = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(self.root, encoding="utf-8")
        toc_z = zlib.compress(toc_xml, 9)
        header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(toc_z), len(toc_xml), 1)
        out.write_bytes(header + toc_z + hashlib.sha1(toc_z).digest() + bytes(self.heap))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True, help="payload root, laid out as installed under install-location")
    ap.add_argument("--identifier", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--install-location", default="/")
    ap.add_argument("--scripts", type=Path, help="folder with preinstall/postinstall (made executable)")
    ap.add_argument("--min-os", default="15.0")
    ap.add_argument("--host-arch", default="arm64")
    ap.add_argument("--bundle", action="append", default=[],
                    help="relative app path inside root to record in PackageInfo bundle-version (repeatable)")
    ap.add_argument("--mkbom", default=shutil.which("mkbom") or "mkbom")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()

    if not a.root.is_dir():
        sys.exit("macos_linux_pkg: --root is not a directory")
    comp = a.identifier.rsplit(".", 1)[-1] + ".pkg"
    payload, nfiles, kbytes = cpio_gz(a.root)
    with tempfile.TemporaryDirectory() as t:
        bom = Path(t) / "Bom"
        subprocess.run([a.mkbom, "-u", "0", "-g", "0", str(a.root), str(bom)], check=True, timeout=120)
        bom_bytes = bom.read_bytes()

    bundles = "".join(
        f'    <bundle id={quoteattr(a.identifier)} path={quoteattr("./" + b.lstrip("./"))}/>\n' for b in a.bundle)
    scripts_attr = ""
    scripts_bytes = None
    if a.scripts:
        for p in a.scripts.iterdir():
            p.chmod(0o755)
        scripts_bytes, _, _ = cpio_gz(a.scripts)
        names = {p.name for p in a.scripts.iterdir()}
        scripts_attr = "  <scripts>\n" + "".join(
            f'    <{n} file="./{n}"/>\n' for n in ("preinstall", "postinstall") if n in names) + "  </scripts>\n"
    pkg_info = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<pkg-info overwrite-permissions="true" relocatable="false" format-version="2" '
        f'identifier={quoteattr(a.identifier)} version={quoteattr(a.version)} generator-version="mrk-linux-1" '
        f'install-location={quoteattr(a.install_location)} auth="root">\n'
        f'  <payload numberOfFiles="{nfiles}" installKBytes="{kbytes}"/>\n'
        f'  <bundle-version>\n{bundles}  </bundle-version>\n'
        f'{scripts_attr}'
        '</pkg-info>\n').encode()
    dist = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<installer-gui-script minSpecVersion="2">\n'
        f'  <title>{escape(a.title)}</title>\n'
        f'  <options customize="never" require-scripts="false" hostArchitectures={quoteattr(a.host_arch)}/>\n'
        '  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>\n'
        f'  <volume-check><allowed-os-versions><os-version min={quoteattr(a.min_os)}/></allowed-os-versions></volume-check>\n'
        '  <choices-outline><line choice="default"><line choice=' + quoteattr(a.identifier) + '/></line></choices-outline>\n'
        '  <choice id="default"/>\n'
        f'  <choice id={quoteattr(a.identifier)} visible="false"><pkg-ref id={quoteattr(a.identifier)}/></choice>\n'
        f'  <pkg-ref id={quoteattr(a.identifier)} version={quoteattr(a.version)} onConclusion="none" '
        f'installKBytes="{kbytes}">#{escape(comp)}</pkg-ref>\n'
        '</installer-gui-script>\n').encode()

    x = Xar()
    x.add("Distribution", dist)
    x.add(f"{comp}/PackageInfo", pkg_info)
    x.add(f"{comp}/Bom", bom_bytes)
    x.add(f"{comp}/Payload", payload)
    if scripts_bytes is not None:
        x.add(f"{comp}/Scripts", scripts_bytes)
    x.write(a.out)
    print(f"pkg: {a.out} component={comp} files={nfiles} installKBytes={kbytes} scripts={scripts_bytes is not None}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
