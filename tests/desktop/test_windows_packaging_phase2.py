"""Check the final transaction WiX and the compiled-property verification seam."""
import json
from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

DESKTOP = Path(__file__).resolve().parents[2] / "desktop"
with patch.object(sys, "path", [str(DESKTOP / "tools"), *sys.path]):
    import build_windows_transaction as transaction
    import create_windows_validation_transform as transform

prep = transaction.prep
W = "{" + prep.NS + "}"


class WindowsPackaging(unittest.TestCase):
    def setUp(self):
        self.version = json.loads((DESKTOP / "package.json").read_bytes())["version"]
        files = [prep.SHELL, prep.PUBLISHER, prep.CLI, *("runtime/" + p for p in prep.roster(DESKTOP.parent))]
        self.binding = dict(version=self.version, manifestSha256="a" * 64, files=dict.fromkeys(files))
        self.package = ET.fromstring(transaction.assembly(self.binding)).find(W + "Package")

    def test_compiled_properties_match_wix_and_stable_upgrade_family(self):
        package = self.package
        cargo = tomllib.loads((DESKTOP / "src-tauri/Cargo.toml").read_text())
        self.assertEqual(self.version, cargo["package"]["version"])
        self.assertEqual(package.get("UpgradeCode"), "3B7C0AA3-377F-5599-82EE-FDFC458F7AEC")
        self.assertEqual(package.find(W + "MajorUpgrade").get("Schedule"), "afterInstallExecute")
        props = dict(ProductName=package.get("Name"), Manufacturer=package.get("Manufacturer"),
                     ProductVersion=package.get("Version"), ProductCode="{" + package.get("ProductCode") + "}",
                     UpgradeCode="{" + package.get("UpgradeCode") + "}", ALLUSERS="1")
        transform.verify_product_properties(props, self.binding)
        for key in props:
            with self.subTest(key=key), self.assertRaises(prep.Refused):
                transform.verify_product_properties({**props, key: "wrong"}, self.binding)
        previous = prep.identity({**self.binding, "version": "0.2.12"})
        self.assertNotEqual(previous["productCode"], package.get("ProductCode"))
        self.assertEqual(previous["upgradeCode"], package.get("UpgradeCode"))

    def test_cli_and_machine_path_share_a_stable_upgrade_component(self):
        def cli_component(package):
            return package.find(".//{0}Directory[@Id='MRKApp']/{0}Component/{0}File[@Name='mrk.exe']/..".format(W))
        original = cli_component(self.package)
        self.assertIsNotNone(original)
        updated = ET.fromstring(transaction.assembly({**self.binding, "version": "0.2.14"})).find(W + "Package")
        self.assertEqual(original.get("Guid"), cli_component(updated).get("Guid"))
        path, = self.package.iter(W + "Environment")
        self.assertIn(path, list(original))
        self.assertEqual((path.get("Name"), path.get("Value"), path.get("Part"),
                          path.get("Permanent"), path.get("System")), ("PATH", "[MRKApp]", "last", "no", "yes"))

    def test_uninstall_owns_only_packaged_inputs_and_machine_shortcut(self):
        package = self.package
        self.assertEqual(package.get("Scope"), "perMachine")
        dirs = {d.get("Id"): d for d in package.findall(W + "StandardDirectory")}
        self.assertEqual(set(dirs), {"ProgramFiles64Folder", "ProgramMenuFolder"})
        folder = dirs["ProgramFiles64Folder"]
        for directory, name in (("MRKApp", "Mobile Release Kit"), ("MRKInput", "runtime-input"),
                                ("MRKTarget", prep.TARGET), ("MRKManifest", self.binding["manifestSha256"]),
                                ("MRKPython", "python")):
            folder, = folder.findall(W + "Directory")
            self.assertEqual((folder.get("Id"), folder.get("Name")), (directory, name))
        self.assertEqual(len(list(package.iter(W + "Directory"))), 5)
        files = dirs["ProgramFiles64Folder"].findall(".//" + W + "File")
        self.assertEqual(len(files), len(package.findall(".//" + W + "File")))
        self.assertEqual({f.get("Source") for f in files}, {"payload/" + p for p in (*self.binding["files"], prep.NOTICES_NAME)})
        self.assertEqual([r.get("Root") for r in package.iter(W + "RegistryValue")], ["HKLM"])
        for tag in ("RemoveFile", "RemoveFolder", "RemoveRegistryKey", "RemoveRegistryValue"):
            self.assertFalse(package.findall(".//" + W + tag))
        seq = package.find(W + "InstallExecuteSequence")
        self.assertEqual({c.get("Action"): c.get("Condition") for c in seq}, {
            "GuardRuntime": "1", "PublishRuntime": 'NOT REMOVE~="ALL"',
        })
        launch, = package.findall(W + "Launch")
        self.assertEqual(launch.get("Condition"), "VersionNT64")
        self.assertFalse(launch.get("Message").startswith("NONSHIPPING:"))
        self.assertEqual(prep.msi_filename(self.version), f"MobileReleaseKit-{self.version}-windows-x64.msi")
