#!/usr/bin/env python3
"""Linux port of the macOS Install package stage (pkgbuild/tar/xar/productbuild on ubuntu-24.04).

Mirrors the Mac route in .github/workflows/desktop-macos-installed.yml ("Build the fixed one-shot
root Installer and scripts-only package") and the helper's finalize-package productbuild, writing
the same archive shapes the stager's own pure-Python audits admit:

  component   stager `scripts` -> original pkg (xar PackageInfo + Scripts, odc cpio owned by the
              packager, like pkgbuild --nopayload) -> stager `prepare-package` -> final component
              (Scripts odc cpio gz owned by 0:0, xar with no compression) -> stager `audit`.
  product     stager prepare_install_product_command -> product xar (Distribution,
              Resources/InstallerReadMe.html, MobileReleaseKit.pkg/{PackageInfo,Scripts}, as
              productbuild lays it out) -> stager audit_install_product_command.
  audit       re-run audit_install_product_command on a signed/stapled product (rcodesign adds
              only the xar signature/x-signature TOC elements; every member must be unchanged).

Signing (rcodesign, Developer ID Installer), notarization and stapling are separate rcodesign
steps in the workflow. Nothing here is installed or executed.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import re
import stat
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = "aarch64-apple-darwin"
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
# Fixed archive timestamp (2026-01-01T00:00:00Z): the stager audits no times; fixed values keep the
# archives reproducible from the same inputs.
EPOCH = 1767225600
EPOCH_ISO = "2026-01-01T00:00:00"
PACKAGE_ID = "dev.mobile-release-kit.desktop.installed"
COMPONENT = "MobileReleaseKit.pkg"


class Refused(SystemExit):
    pass


def need(condition, code):
    if not condition:
        raise Refused("MRK_LINUX_PACKAGE_REFUSED=" + code)


def load_stager():
    spec = importlib.util.spec_from_file_location("stage_macos_installed", ROOT / "desktop/tools/stage_macos_installed.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(body):
    return hashlib.sha256(body).hexdigest()


def package_info(version: str, identifier: str = PACKAGE_ID) -> bytes:
    """pkgbuild --nopayload --scripts --identifier --version --install-location / output shape
    (observed on the Mac-built 0.2.13 component), without a claimed generator-version."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<pkg-info overwrite-permissions="true" relocatable="false" identifier="%s" postinstall-action="none" '
        'version="%s" format-version="2" install-location="/" auth="root">\n'
        '    <bundle-version/>\n'
        '    <upgrade-bundle/>\n'
        '    <update-bundle/>\n'
        '    <atomic-update-bundle/>\n'
        '    <strict-identifier/>\n'
        '    <relocate/>\n'
        '    <scripts>\n'
        '        <postinstall file="./postinstall" timeout="600"/>\n'
        '    </scripts>\n'
        '</pkg-info>\n' % (identifier, version)).encode("ascii")


def odc_cpio(root: Path, owner) -> bytes:
    """POSIX odc (070707) archive of a scripts tree, "." first then sorted "./path" entries, like
    BSD tar --format=odc. Every member must be a directory or a single-link regular file."""
    uid, gid = owner
    out = bytearray()
    inode = 0

    def emit(name, mode, links, data):
        nonlocal inode
        inode += 1
        raw = name.encode("ascii") + b"\0"
        out.extend(b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
            0, inode & 0o777777, mode, uid, gid, links, 0, EPOCH, len(raw), len(data)))
        out.extend(raw)
        out.extend(data)

    info = os.lstat(root)
    need(stat.S_ISDIR(info.st_mode), "scripts-root")
    emit(".", info.st_mode, 2, b"")
    for directory, names, files in os.walk(root):
        names.sort()
        files.sort()
        for name in names + files:
            path = Path(directory) / name
            info = os.lstat(path)
            relative = "./" + path.relative_to(root).as_posix()
            if stat.S_ISDIR(info.st_mode):
                emit(relative, info.st_mode, 2, b"")
            else:
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "scripts-member-type")
                emit(relative, info.st_mode, 1, path.read_bytes())
    trailer = b"TRAILER!!!\0"
    out.extend(b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (0, 0, 0, 0, 0, 1, 0, 0, len(trailer), 0))
    out.extend(trailer)
    return bytes(out)


def gzip_bytes(body: bytes) -> bytes:
    return gzip.compress(body, compresslevel=9, mtime=0)


def write_xar(path: Path, entries) -> None:
    """xar v1, SHA-1 TOC checksum at heap offset 0, members stored uncompressed (octet-stream, as
    `xar --compression=none`). entries: list of (relative path, bytes, mode); parent directories
    are created in order of first appearance. File ids follow TOC document order and member data
    is laid out in that same order, as Apple's xar writes it: a reader that streams the heap
    (Apple's notary service) cannot seek back to a member stored before an earlier TOC entry."""
    tree = {}
    for relative, body, mode in entries:
        parts = relative.split("/")
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            need(isinstance(node, dict), "xar-path-conflict")
        need(parts[-1] not in node, "xar-duplicate-member")
        node[parts[-1]] = (body, mode)
    xar = ET.Element("xar")
    toc = ET.SubElement(xar, "toc")
    check = ET.SubElement(toc, "checksum", style="sha1")
    ET.SubElement(check, "offset").text = "0"
    ET.SubElement(check, "size").text = "20"
    ET.SubElement(toc, "creation-time").text = EPOCH_ISO
    heap = bytearray()
    next_id = [1]

    def metadata(element, kind, mode, name):
        identifier = element.get("id")
        for tag, value in (("name", name), ("type", kind), ("mode", "%04o" % mode), ("uid", "0"), ("gid", "0"),
                           ("user", "root"), ("group", "wheel"), ("atime", EPOCH_ISO + "Z"), ("ctime", EPOCH_ISO + "Z"),
                           ("mtime", EPOCH_ISO + "Z"), ("inode", identifier), ("deviceno", "0")):
            ET.SubElement(element, tag).text = value

    def emit(parent, node):
        for name, value in node.items():
            element = ET.SubElement(parent, "file", id=str(next_id[0]))
            next_id[0] += 1
            if isinstance(value, dict):
                metadata(element, "directory", 0o755, name)
                emit(element, value)
                continue
            body, mode = value
            data = ET.SubElement(element, "data")
            ET.SubElement(data, "length").text = str(len(body))
            ET.SubElement(data, "offset").text = str(20 + len(heap))
            ET.SubElement(data, "size").text = str(len(body))
            ET.SubElement(data, "encoding", style="application/octet-stream")
            sha1 = hashlib.sha1(body).hexdigest()
            ET.SubElement(data, "archived-checksum", style="sha1").text = sha1
            ET.SubElement(data, "extracted-checksum", style="sha1").text = sha1
            metadata(element, "file", mode, name)
            heap.extend(body)

    emit(toc, tree)
    toc_xml = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(xar, encoding="utf-8")
    packed = zlib.compress(toc_xml, 9)
    need(len(packed) <= 1024 * 1024 and len(toc_xml) <= 2 * 1024 * 1024, "xar-toc-bound")
    header = struct.pack(">IHHQQI", 0x78617221, 28, 1, len(packed), len(toc_xml), 1)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(header + packed + hashlib.sha1(packed).digest() + bytes(heap))


def component(args) -> int:
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    version = stager.source_build_selection(target).package_version
    scripts = work / "scripts"
    result = stager.scripts_command(argparse.Namespace(
        target=target, fixture=False, store_runtime=True, input=work / "input", installer=args.installer.absolute(),
        expected_inventory=os.environ["MRK_MACOS_INSTALL_INVENTORY_SHA256"], expected_source=args.source, output=scripts))
    sys.stderr.write("scripts: %s\n" % json.dumps(result, sort_keys=True))
    info = package_info(version)
    owner = (os.getuid(), os.getgid())
    original = work / "MobileReleaseKit-original.pkg"
    write_xar(original, [("PackageInfo", info, 0o644), ("Scripts", gzip_bytes(odc_cpio(scripts, owner)), 0o644)])
    prepared = stager.prepare_package_command(argparse.Namespace(
        target=target, fixture=False, store_runtime=True, scripts=scripts, package=original, output=work / "package-parts"))
    need(prepared.get("packageIdentifier") == PACKAGE_ID, "prepare-package")
    parts_info = (work / "package-parts" / "PackageInfo").read_bytes()
    need(parts_info == info, "prepared-package-info")
    (work / "package-component").mkdir(mode=0o700)
    final = work / "package-component" / COMPONENT
    write_xar(final, [("PackageInfo", parts_info, 0o444), ("Scripts", gzip_bytes(odc_cpio(scripts, (0, 0))), 0o644)])
    audit = stager.audit_command(argparse.Namespace(
        target=target, fixture=False, store_runtime=True, scripts=scripts, package=final, original_package=original))
    print(json.dumps({"scripts": result, "prepared": prepared, "componentAudit": audit}, sort_keys=True))
    return 0


def productbuild_distribution(source: bytes, component: str = COMPONENT, identifier: str = PACKAGE_ID) -> bytes:
    """The Distribution productbuild writes into the product from the committed definition: the
    component reference becomes "#<component>" (inside this product; without "#" Installer and
    Apple's notary look for the component beside the product), gains installKBytes/updateKBytes,
    and a trailing bundle-version pkg-ref is added. This is the form the stager's
    install_product_distribution audit admits, as in the Mac-built 0.2.13 Install.pkg."""
    text = source.decode("utf-8")
    pattern = re.compile(r'(<pkg-ref id="%s" version="[0-9A-Za-z.+-]+" auth="root")>%s(</pkg-ref>)(\s*</installer-gui-script>\s*)$'
                         % (re.escape(identifier), re.escape(component)))
    found = pattern.search(text)
    need(found is not None and len(pattern.findall(text)) == 1, "product-distribution-reference")
    replacement = ('%s installKBytes="0" updateKBytes="0">#%s%s\n  <pkg-ref id="%s">\n    <bundle-version/>\n  </pkg-ref>%s'
                   % (found.group(1), component, found.group(2), identifier, found.group(3)))
    return (text[:found.start()] + replacement).encode("utf-8")


def product(args) -> int:
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    product_input = work / target / "product-input"
    product_input.parent.mkdir(mode=0o700, exist_ok=True)
    prepared = stager.prepare_install_product_command(argparse.Namespace(target=target, output=product_input))
    distribution = (product_input / "Distribution").read_bytes()
    readme = (product_input / "resources" / "InstallerReadMe.html").read_bytes()
    need(digest(distribution) == prepared["distributionSha256"] and digest(readme) == prepared["readMeSha256"], "product-presentation")
    members = stager.xar_members((work / "package-component" / COMPONENT).read_bytes())
    (work / "package-unsigned").mkdir(mode=0o700)
    unsigned = work / "package-unsigned" / COMPONENT
    # productbuild's member order (as in the Mac-built 0.2.13 Install.pkg): component, Resources, Distribution.
    write_xar(unsigned, [(COMPONENT + "/PackageInfo", members["PackageInfo"], 0o444),
                         (COMPONENT + "/Scripts", xar_raw_member(work / "package-component" / COMPONENT, "Scripts"), 0o644),
                         ("Resources/InstallerReadMe.html", readme, 0o644),
                         ("Distribution", productbuild_distribution(distribution), 0o644)])
    audit = product_audit(stager, work, unsigned, target=target)
    print(json.dumps({"presentation": prepared, "productAudit": audit}, sort_keys=True))
    return 0


def xar_raw_member(path: Path, name: str) -> bytes:
    """The stored (still gzip-compressed) bytes of one top-level member of our own component xar."""
    body = path.read_bytes()
    _, header, _, compressed, expanded, _ = struct.unpack_from(">IHHQQI", body)
    toc = ET.fromstring(zlib.decompress(body[header:header + compressed]))
    for element in toc.findall("toc/file"):
        if element.findtext("name") == name:
            offset, length = int(element.findtext("data/offset")), int(element.findtext("data/length"))
            start = header + compressed + offset
            return body[start:start + length]
    raise Refused("MRK_LINUX_PACKAGE_REFUSED=component-member")


def product_audit(stager, work: Path, package: Path, *, target: str = TARGET) -> dict:
    return stager.audit_install_product_command(argparse.Namespace(
        target=target, fixture=False, remove=False, store_runtime=True, scripts=work / "scripts",
        package=package, original_package=work / "MobileReleaseKit-original.pkg"))


def audit(args) -> int:
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    result = product_audit(stager, work, args.package.absolute(), target=target)
    if args.expect_same_as:
        before = json.loads(args.expect_same_as.read_text())
        keep = lambda value: {k: v for k, v in value.items() if k not in ("packageSha256", "packageSize")}
        need(keep(result) == keep(before), "signed-product-audit-changed")
    print(json.dumps(result, sort_keys=True))
    return 0


def producer(args) -> int:
    """Install image root: the stapled Install.pkg and the producer descriptor the Mac
    package-install phase builds (stager packaging_descriptor_data), both 0444. producer.sig is
    made afterwards with the Developer ID Application key over these exact descriptor bytes."""
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    body = args.package.read_bytes()
    recorded = json.loads(args.package_audit.read_text())
    need(recorded.get("packageSha256") == digest(body) and recorded.get("packageSize") == len(body), "image-package-audit-binding")
    selection = stager.source_build_selection(target)
    source = stager.packaging_signing_data(stager.source_packaging_input("producer-profile"),
                                           stager.source_packaging_input("service-profile"))
    need(source.leaf_sha1 == os.environ["MRK_LEAF_SHA1"], "image-producer-signer")
    inventory_hash = os.environ["MRK_MACOS_INSTALL_INVENTORY_SHA256"]
    manifest_hash = os.environ["MRK_BUNDLED_RUNTIME_MANIFEST_SHA256"]
    inventory = (work / "input" / stager.INSTALLATION_INVENTORY_NAME).read_bytes()
    stager.observation_inventory_bytes(inventory, inventory_hash, manifest_hash, selection=selection)
    descriptor = stager.packaging_descriptor_data(stager.source_packaging_input("history"), source, selection,
        source_commit=args.source, manifest=manifest_hash, inventory=inventory_hash, package=digest(body))
    root = args.output.absolute()
    root.mkdir(mode=0o755)
    for name, value in (("Install.pkg", body), ("producer.json", descriptor)):
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
        os.chmod(root / name, 0o444)
    print(json.dumps({"packageSha256": digest(body), "descriptorSha256": digest(descriptor), "descriptorBytes": len(descriptor),
                      "release": selection.release, "packageVersion": selection.package_version,
                      "leafCertificateSha1": source.leaf_sha1}, sort_keys=True))
    return 0


def layout(args) -> int:
    """The stager's closed three-file roster check of the image root (names, bytes, 0444)."""
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    root = args.root.absolute()
    names = sorted(os.listdir(root))
    actual = {name: ((root / name).read_bytes(), stat.S_IMODE(os.lstat(root / name).st_mode)) for name in names}
    expected = {name: value for name, (value, _) in actual.items()}
    stager.distribution_layout_data(names, "Install.pkg", expected, actual)
    producer_data = stager.maintenance_producer_data(actual["producer.json"][0], target=target)
    need(producer_data["releaseSet"]["current"]["packageSha256"] == digest(actual["Install.pkg"][0]), "image-producer-package-binding")
    print(json.dumps({name: digest(value) for name, value in expected.items()}, sort_keys=True))
    return 0


REMOVE_ID = "dev.mobile-release-kit.desktop.remove"
REMOVER_IN_INPUT = "input/app/Contents/Helpers/MobileReleaseKitPayload.app/Contents/Helpers/mrk-macos-remove"


def remove_arguments(*, target: str = TARGET, **values):
    return argparse.Namespace(target=target, fixture=False, remove=True, store_runtime=False, **values)


def remove_component(args) -> int:
    """The Mac 'Prepare the fixed two-file removal package' step: stager remove-scripts, pkgbuild
    --nopayload (id dev.mobile-release-kit.desktop.remove), prepare-remove-package, the final
    PackageInfo + root-owned Scripts component, audit-remove-package."""
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    version = stager.source_build_selection(target).package_version
    scripts = work / "remove-scripts"
    remover = work / REMOVER_IN_INPUT
    result = stager.remove_scripts_command(argparse.Namespace(target=target, remover=remover,
        expected_remover=args.expected_remover, output=scripts))
    info = package_info(version, REMOVE_ID)
    owner = (os.getuid(), os.getgid())
    original = work / "Remove-original.pkg"
    write_xar(original, [("PackageInfo", info, 0o644), ("Scripts", gzip_bytes(odc_cpio(scripts, owner)), 0o644)])
    prepared = stager.prepare_package_command(remove_arguments(target=target, expected_remover=args.expected_remover,
        scripts=scripts, package=original, output=work / "remove-package-parts"))
    need(prepared.get("packageIdentifier") == REMOVE_ID, "prepare-remove-package")
    parts_info = (work / "remove-package-parts" / "PackageInfo").read_bytes()
    need(parts_info == info, "prepared-remove-package-info")
    (work / "remove-package-unsigned").mkdir(mode=0o700)
    final = work / "remove-package-unsigned" / "Remove.pkg"
    write_xar(final, [("PackageInfo", parts_info, 0o444), ("Scripts", gzip_bytes(odc_cpio(scripts, (0, 0))), 0o644)])
    audit = stager.audit_command(remove_arguments(target=target, expected_remover=args.expected_remover,
        scripts=scripts, package=final, original_package=original))
    print(json.dumps({"removeScripts": result, "prepared": prepared, "removeAudit": audit}, sort_keys=True))
    return 0


def remove_audit(args) -> int:
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    result = stager.audit_command(remove_arguments(target=target, expected_remover=args.expected_remover, scripts=work / "remove-scripts",
        package=args.package.absolute(), original_package=work / "Remove-original.pkg"))
    if args.expect_same_as:
        before = json.loads(args.expect_same_as.read_text())["removeAudit"]
        keep = lambda value: {k: v for k, v in value.items() if k not in ("packageSha256", "packageSize")}
        need(keep(result) == keep(before), "remove-audit-changed")
    print(json.dumps(result, sort_keys=True))
    return 0


def remove_producer(args) -> int:
    """The stager's remove-input over the installed producer pair, the final inventory, the signed
    remover and the stapled Remove.pkg; the Remove image root gets Remove.pkg and
    remove-producer.json (0444). remove-producer.sig is made afterwards over these exact bytes."""
    stager = load_stager()
    target = getattr(args, "target", TARGET)
    work = args.work.absolute()
    emitter = work / "remove-emitter-input"
    result = stager.remove_input_command(argparse.Namespace(target=target,
        installed_producer=args.installed_producer.absolute(), installed_signature=args.installed_signature.absolute(),
        inventory=work / "input" / stager.INSTALLATION_INVENTORY_NAME, remover=work / REMOVER_IN_INPUT,
        package=args.package.absolute(), output=emitter, expected_source=args.source,
        expected_manifest=os.environ["MRK_BUNDLED_RUNTIME_MANIFEST_SHA256"]))
    descriptor = (emitter / "remove-descriptor-input.json").read_bytes()
    need(digest(descriptor) == result["descriptorSha256"], "remove-descriptor-readback")
    root = args.output.absolute()
    root.mkdir(mode=0o755)
    for name, value in (("Remove.pkg", args.package.read_bytes()), ("remove-producer.json", descriptor)):
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
        os.chmod(root / name, 0o444)
    print(json.dumps(result, sort_keys=True))
    return 0


def remove_layout(args) -> int:
    """The stager's closed Remove roster check of the image root (three files, 0444), optionally
    with the uninstaller app beside them."""
    stager = load_stager()
    root = args.root.absolute()
    files = ("Remove.pkg", "remove-producer.json", "remove-producer.sig")
    names = sorted(os.listdir(root))
    actual = {name: ((root / name).read_bytes(), stat.S_IMODE(os.lstat(root / name).st_mode)) for name in files}
    uninstaller = "Uninstall Mobile Release Kit.app" if "Uninstall Mobile Release Kit.app" in names else None
    stager.removal_distribution_layout_data(names, {n: v for n, (v, _) in actual.items()}, actual, uninstaller=uninstaller)
    print(json.dumps({name: digest(value) for name, (value, _) in actual.items()}, sort_keys=True))
    return 0


FINDER_INVISIBLE = 0x4000  # kIsInvisible; macOS HFS+ reports it as UF_HIDDEN


def hfs_hide(args) -> int:
    """Set the Finder invisible flag (UF_HIDDEN on macOS) on named files in the
    root folder of an unmounted, non-journaled HFS+ volume, like the Mac route's
    fchflags(UF_HIDDEN) on the image sidecars before imaging. Only fdFlags of
    the named catalog file records change."""
    image = args.image
    wanted = set(args.names)
    with open(image, "r+b") as handle:
        handle.seek(1024)
        header = handle.read(512)
        if header[:2] != b"H+":
            raise ValueError("hfs-signature")
        if struct.unpack(">I", header[4:8])[0] & 0x2000:
            raise ValueError("hfs-journaled")
        block = struct.unpack(">I", header[40:44])[0]
        fork = header[272:352]
        logical, _, total = struct.unpack(">QII", fork[:16])
        extents = [struct.unpack(">II", fork[16 + 8 * i:24 + 8 * i]) for i in range(8)]
        extents = [(start, count) for start, count in extents if count]
        if sum(count for _, count in extents) != total:
            raise ValueError("hfs-catalog-overflow-extents")

        def file_offset(offset):
            for start, count in extents:
                if offset < count * block:
                    return start * block + offset
                offset -= count * block
            raise ValueError("hfs-catalog-offset")

        def read(offset, size):
            handle.seek(file_offset(offset))
            return bytearray(handle.read(size))

        head = read(0, 512)
        node_size = struct.unpack(">H", head[32:34])[0]
        node = struct.unpack(">I", head[24:28])[0]
        changed = set()
        while node:
            data = read(node * node_size, node_size)
            forward, _, kind, _, count = struct.unpack(">IIbBH", data[:12])
            if kind != -1:
                raise ValueError("hfs-leaf-kind")
            offsets = [struct.unpack(">H", data[node_size - 2 * (i + 1):node_size - 2 * i])[0] for i in range(count)]
            dirty = False
            for at in offsets:
                key_length, parent, name_length = struct.unpack(">HIH", data[at:at + 8])
                name = bytes(data[at + 8:at + 8 + 2 * name_length]).decode("utf-16-be")
                record = at + 2 + key_length
                if parent == 2 and name in wanted and struct.unpack(">h", data[record:record + 2])[0] == 2:
                    flags = struct.unpack(">H", data[record + 56:record + 58])[0]
                    data[record + 56:record + 58] = struct.pack(">H", flags | FINDER_INVISIBLE)
                    changed.add(name)
                    dirty = True
            if dirty:
                handle.seek(file_offset(node * node_size))
                handle.write(data)
            node = forward
        if changed != wanted:
            raise ValueError("hfs-hide-missing:" + ",".join(sorted(wanted - changed)))
    print(json.dumps({"hidden": sorted(changed), "catalogBytes": logical, "nodeSize": node_size}, sort_keys=True))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("component")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--installer", required=True, type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("product")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("audit")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package", required=True, type=Path)
    p.add_argument("--expect-same-as", type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("producer")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package", required=True, type=Path)
    p.add_argument("--package-audit", required=True, type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("layout")
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("remove-component")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--expected-remover", required=True)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("remove-audit")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package", required=True, type=Path)
    p.add_argument("--expected-remover", required=True)
    p.add_argument("--expect-same-as", type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("remove-producer")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--package", required=True, type=Path)
    p.add_argument("--installed-producer", required=True, type=Path)
    p.add_argument("--installed-signature", required=True, type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("remove-layout")
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    p = sub.add_parser("hfs-hide")
    p.add_argument("--image", required=True, type=Path)
    p.add_argument("names", nargs="+")
    args = parser.parse_args(argv)
    try:
        return {"component": component, "product": product, "audit": audit, "producer": producer, "layout": layout,
                "remove-component": remove_component, "remove-audit": remove_audit, "remove-producer": remove_producer,
                "remove-layout": remove_layout, "hfs-hide": hfs_hide}[args.command](args)
    except SystemExit:
        raise
    except BaseException as error:  # stager Refused and others: surface only the reason code
        code = getattr(error, "args", ("",))[0] if getattr(error, "args", None) else type(error).__name__
        print("MRK_LINUX_PACKAGE_REFUSED=%s %s" % (type(error).__name__, str(code)[:200]), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
