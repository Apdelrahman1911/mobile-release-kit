"""Unit tests for Linux-built macOS pkg/xar/cpio packaging & Windows signing hook hygiene."""
from __future__ import annotations

import gzip
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop/tools"))
import macos_linux_package as pkg


class MacosLinuxPackageTests(unittest.TestCase):
    def test_package_info_xml_structure_and_version(self):
        xml_bytes = pkg.package_info("0.2.15")
        root = ET.fromstring(xml_bytes)
        self.assertEqual(root.tag, "pkg-info")
        self.assertEqual(root.attrib["identifier"], pkg.PACKAGE_ID)
        self.assertEqual(root.attrib["version"], "0.2.15")
        self.assertEqual(root.attrib["auth"], "root")
        scripts = root.find("scripts")
        self.assertIsNotNone(scripts)
        self.assertIsNotNone(scripts.find("postinstall"))

    def test_productbuild_distribution_rewrites_pkg_ref_and_keeps_valid_xml(self):
        sample = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<installer-gui-script minSpecVersion="2">\n'
            f'  <pkg-ref id="{pkg.PACKAGE_ID}" version="0.2.15" auth="root">{pkg.COMPONENT}</pkg-ref>\n'
            '</installer-gui-script>\n'
        ).encode("utf-8")
        out = pkg.productbuild_distribution(sample)
        root = ET.fromstring(out)
        self.assertEqual(root.tag, "installer-gui-script")
        refs = [el.text for el in root.findall("pkg-ref") if el.text]
        self.assertIn(f"#{pkg.COMPONENT}", refs)

    def test_odc_cpio_and_write_xar_roundtrip(self):
        with tempfile.TemporaryDirectory(prefix="mrk-xar-test-") as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            postinstall = scripts / "postinstall"
            postinstall.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            postinstall.chmod(0o755)

            raw_cpio = pkg.odc_cpio(scripts, (0, 0))
            self.assertTrue(raw_cpio.startswith(b"070707"))
            self.assertIn(b"postinstall", raw_cpio)
            self.assertIn(b"TRAILER!!!", raw_cpio)

            gz = pkg.gzip_bytes(raw_cpio)
            self.assertEqual(gzip.decompress(gz), raw_cpio)

            xar_path = root / "test.pkg"
            info = pkg.package_info("0.2.15")
            pkg.write_xar(xar_path, [("PackageInfo", info, 0o444), ("Scripts", gz, 0o644)])
            self.assertEqual(xar_path.read_bytes()[:4], b"xar!")
            self.assertEqual(pkg.xar_raw_member(xar_path, "PackageInfo"), info)
            self.assertEqual(pkg.xar_raw_member(xar_path, "Scripts"), gz)


class WindowsAuthenticodeHookHygieneTests(unittest.TestCase):
    def test_authenticode_script_uses_https_timestamp_no_argv_password_and_receipt_sync(self):
        script = (ROOT / "desktop/packaging/windows/Invoke-WindowsAuthenticodeSign.ps1").read_text(encoding="utf-8")
        self.assertIn("https://timestamp.digicert.com", script)
        self.assertNotIn("http://timestamp.digicert.com", script)
        self.assertNotIn("/p $pfxPass", script)
        self.assertIn("Import-PfxCertificate", script)
        self.assertIn("UpdateReceiptPath", script)
        self.assertIn("PropertiesJsonPath", script)
        self.assertIn("Array]::Clear", script)


if __name__ == "__main__":
    unittest.main()
