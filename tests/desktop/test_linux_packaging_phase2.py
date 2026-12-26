"""Offline checks for the Debian candidate and the Fedora/RHEL spec template."""
import configparser
from email.parser import BytesParser
import json
import re
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from desktop.tools import assemble_ubuntu_deb as assembly

metadata = assembly.metadata
debian = assembly.S.TEMPLATES


class InstalledKernelProfiles(unittest.TestCase):
    def test_each_linux_profile_delegates_its_complete_uname_tuple(self):
        runtime = (Path(__file__).resolve().parents[2] / "desktop/src-tauri/src/runtime.rs").read_text()
        for name in (
            "Passive", "GitHubWorkflow", "GitHubReadOnly", "GitHubPreflight", "GitHubRelease",
            "MetadataText", "ReleaseVersion", "MetadataImages", "ProjectRecovery",
            "EnvironmentDiagnostics", "OfflinePreflight", "Configuration",
        ):
            with self.subTest(profile=name):
                blocks = re.findall(r"impl " + name + r"InstalledProfile \{(.*?)^\}", runtime, re.M | re.S)
                checks = [body for body in blocks if "fn accepts_platform" in body]
                self.assertEqual(len(checks), 1)
                self.assertRegex(checks[0], r"fn accepts_platform[^{}]+\{\s*"
                                 r"crate::installed_runtime::supported_kernel\(sysname, machine, release\)\s*\}")


class LinuxPackaging(unittest.TestCase):
    def test_debian_control_and_filename_agree(self):
        control = BytesParser().parsebytes(assembly.S.controls(metadata.deb_version(), "libc6 (>= 2.39)", 5))
        cargo = tomllib.loads((metadata.DESKTOP / "src-tauri/Cargo.toml").read_text())
        self.assertEqual(control["Version"], cargo["package"]["version"] + "-1")
        self.assertEqual(control["Package"], metadata.PACKAGE)
        self.assertEqual(control["Architecture"], "amd64")
        self.assertEqual(metadata.deb_filename(), f'{control["Package"]}_{control["Version"]}_amd64.deb')
        self.assertEqual(control["Installed-Size"], "5")
        self.assertEqual(control["Depends"], "libc6 (>= 2.39)")
        self.assertEqual(control["Maintainer"], "abdelrahman Fahmy awad <abdelrahmanfahmy.dev@gmail.com>")
        self.assertEqual(control["Section"], "devel")
        self.assertIn("Android and iOS", control["Description"])
        self.assertNotIn("development package", control["Description"])

    def test_candidate_host_requires_exact_distro_arch_and_release(self):
        for system, machine, distro, version, admitted in (
            ("Linux", "x86_64", "ubuntu", "24.04", True),
            ("Linux", "x86_64", "ubuntu", "22.04", False),
            ("Linux", "x86_64", "fedora", "24.04", False),
            ("Linux", "aarch64", "ubuntu", "24.04", False),
            ("Darwin", "x86_64", "ubuntu", "24.04", False),
        ):
            with (
                self.subTest(system=system, distro=distro, machine=machine, version=version),
                patch.object(metadata.platform, "system", return_value=system),
                patch.object(metadata.platform, "machine", return_value=machine),
                patch.object(metadata.platform, "freedesktop_os_release", return_value={"ID": distro, "VERSION_ID": version}),
            ):
                if admitted:
                    metadata.require_ubuntu_candidate_host()
                else:
                    with self.assertRaises(ValueError):
                        metadata.require_ubuntu_candidate_host()

    def test_version_drift_and_invalid_version_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(metadata, "DESKTOP", Path(tmp)):
            tauri = Path(tmp, "src-tauri/tauri.conf.json")
            tauri.parent.mkdir()
            for app, native in [("0.2.13", "0.2.0"), ("0.2.13\n", "0.2.13\n")]:
                Path(tmp, "package.json").write_text(json.dumps(dict(name=metadata.PACKAGE, version=app)))
                tauri.write_text(json.dumps(dict(version=native)))
                with self.assertRaises(ValueError):
                    metadata.desktop_version()

    def test_appstream_describes_installed_launcher(self):
        path, = debian.glob("*.metainfo.xml")
        component = ET.parse(path).getroot()
        self.assertEqual(component.get("type"), "desktop-application")
        self.assertEqual(path.name, component.findtext("id") + ".metainfo.xml")
        self.assertEqual(component.findtext("metadata_license"), "MIT")
        self.assertEqual(component.findtext("project_license"), "MIT")
        self.assertEqual(component.find("releases/release").get("version"), metadata.desktop_version())
        entry = configparser.ConfigParser()
        entry.read(debian / component.findtext("launchable[@type='desktop-id']"))
        self.assertEqual(entry["Desktop Entry"]["Name"], component.findtext("name"))
        self.assertEqual(entry["Desktop Entry"]["Icon"], metadata.PACKAGE)
        self.assertEqual(entry["Desktop Entry"]["Exec"], "/" + assembly.S.BINARIES[metadata.PACKAGE])
        control = BytesParser().parsebytes(assembly.S.controls(metadata.deb_version(), "libc6", 5))
        self.assertEqual(component.findtext("url[@type='homepage']"), control["Homepage"])

    def test_debian_maintenance_only_exits_on_remove_upgrade_and_purge(self):
        # Inspect the complete command bodies. Running a regressed removal script
        # on the developer's host could touch real data at its absolute paths.
        for name, actions in {
            "prerm": {"remove", "upgrade", "deconfigure", "failed-upgrade"},
            "postrm": {"remove", "purge", "upgrade", "failed-upgrade", "abort-install", "abort-upgrade", "disappear"},
        }.items():
            with self.subTest(script=name):
                commands = [line.strip() for line in (debian / name).read_text().splitlines()
                            if line.strip() and not line.lstrip().startswith("#")]
                setup, case, accepted, fallback, end = commands
                self.assertEqual((setup, case, fallback, end), ("set -eu", 'case "${1-}" in', "*) exit 1 ;;", "esac"))
                patterns, body = accepted.split(")", 1)
                self.assertEqual(set(patterns.split("|")), actions)
                self.assertEqual(body.strip(), "exit 0 ;;")

    def test_rpm_metadata_and_build_spec(self):
        spec = metadata.rpm_spec()
        preamble, sections = spec.split("%description\n")
        fields = dict(line.split(":", 1) for line in preamble.splitlines() if line and not line.startswith("#") and ":" in line)
        self.assertEqual(fields["Name"].strip(), metadata.PACKAGE)
        self.assertEqual(fields["Version"].strip(), metadata.desktop_version())
        self.assertEqual(fields["License"].strip(), "MIT")
        self.assertEqual(fields["Release"].strip(), "1%{?dist}")
        self.assertEqual(fields["ExclusiveArch"].strip(), "x86_64")
        self.assertEqual(fields["URL"].strip(), "https://github.com/Apdelrahman1911/mobile-release-kit")
        self.assertIn("dbus-libs", preamble)
        scriptlets, files = sections.split("%files\n")
        self.assertEqual([line for line in scriptlets.splitlines() if line.startswith("%")], ["%install", "%post", "%postun"])
        self.assertIn("%{mrk_stage_root}", scriptlets)
        self.assertIn("mrk-runtime-publish", scriptlets)
        self.assertNotIn("exit 1", scriptlets)
        self.assertEqual(set(files.splitlines()), {
            "%{_bindir}/mrk", "%{_bindir}/mobile-release-kit-desktop", "%{_prefix}/lib/mobile-release-kit/",
            "%{_datadir}/applications/mobile-release-kit.desktop",
            "%{_datadir}/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg",
            "%{_datadir}/metainfo/dev.mobile_release_kit.desktop.metainfo.xml",
            "%{_docdir}/mobile-release-kit/", "%license %{_licensedir}/%{name}/LICENSE",
        })

    def test_portable_tarball_assembly_and_scripts(self):
        import tarfile
        from desktop.tools import build_linux_portable as portable

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            usr = root / "usr"
            (usr / "bin").mkdir(parents=True)
            (usr / "lib/mobile-release-kit").mkdir(parents=True)
            (usr / "share/applications").mkdir(parents=True)
            (usr / "share/icons/hicolor/scalable/apps").mkdir(parents=True)
            (usr / "share/metainfo").mkdir(parents=True)
            (usr / "share/doc/mobile-release-kit").mkdir(parents=True)
            (usr / "bin/mobile-release-kit-desktop").write_bytes(b"#!/bin/sh\n")
            (usr / "bin/mrk").write_bytes(b"#!/bin/sh\n")
            (usr / "lib/mobile-release-kit/runtime.txt").write_text("ok")
            (usr / "share/applications/mobile-release-kit.desktop").write_text(
                "[Desktop Entry]\nExec=/usr/bin/mobile-release-kit-desktop\nTryExec=/usr/bin/mobile-release-kit-desktop\n"
            )
            (usr / "share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg").write_text("<svg/>")
            (usr / "share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml").write_text("<component/>")
            (usr / "share/doc/mobile-release-kit/copyright").write_text("MIT")

            out = root / "out"
            receipt = portable.build_portable_from_dir(usr, out, version="0.2.14", source_commit="a" * 40, source_tree="b" * 40)
            self.assertEqual(receipt["format"], "portable-tar-gz")
            self.assertEqual(receipt["artifact"], "mobile-release-kit-desktop-0.2.14-linux-x86_64.tar.gz")
            tar_path = out / receipt["artifact"]
            self.assertTrue(tar_path.is_file())
            with tarfile.open(tar_path, "r:gz") as tf:
                members = tf.getmembers()
                names = {m.name for m in members}
                for m in members:
                    self.assertEqual((m.uid, m.gid, m.uname, m.gname, m.mtime), (0, 0, "root", "root", 0))
                install_script = tf.extractfile("mobile-release-kit-desktop-0.2.14-linux-x86_64/install.sh").read().decode()
            self.assertIn("mobile-release-kit-desktop-0.2.14-linux-x86_64/install.sh", names)
            self.assertIn("mobile-release-kit-desktop-0.2.14-linux-x86_64/uninstall.sh", names)
            self.assertIn("mobile-release-kit-desktop-0.2.14-linux-x86_64/bin/mrk", names)
            self.assertIn("mobile-release-kit-desktop-0.2.14-linux-x86_64/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg", names)
            self.assertIn("mobile-release-kit-desktop-0.2.14-linux-x86_64/LICENSE", names)
            self.assertIn("TryExec=", install_script)
            self.assertNotIn("awk ", install_script)

            # Verify install.sh and uninstall.sh execute cleanly without awk.
            import subprocess
            extract_dir = root / "extracted"
            prefix = root / "prefix"
            extract_dir.mkdir()
            with tarfile.open(tar_path, "r:gz") as tf:
                tf.extractall(extract_dir, filter="data")
            bundle_dir = extract_dir / "mobile-release-kit-desktop-0.2.14-linux-x86_64"
            subprocess.run(["bash", str(bundle_dir / "install.sh"), str(prefix)], check=True, capture_output=True, text=True)
            desktop_text = (prefix / "share/applications/mobile-release-kit.desktop").read_text()
            self.assertIn(f"Exec={prefix}/bin/mobile-release-kit-desktop\n", desktop_text)
            self.assertIn(f"TryExec={prefix}/bin/mobile-release-kit-desktop\n", desktop_text)
            self.assertTrue((prefix / "share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg").is_file())
            subprocess.run(["bash", str(bundle_dir / "uninstall.sh"), str(prefix)], check=True, capture_output=True, text=True)
            self.assertFalse((prefix / "bin/mrk").exists())
            self.assertFalse((prefix / "share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg").exists())

            # Verify prefixes containing whitespace quote Exec= per Desktop Entry Spec while keeping TryExec= unquoted.
            spaced_prefix = root / "my prefix"
            subprocess.run(["bash", str(bundle_dir / "install.sh"), str(spaced_prefix)], check=True, capture_output=True, text=True)
            spaced_desktop = (spaced_prefix / "share/applications/mobile-release-kit.desktop").read_text()
            self.assertIn(f'Exec="{spaced_prefix}/bin/mobile-release-kit-desktop"\n', spaced_desktop)
            self.assertIn(f'TryExec={spaced_prefix}/bin/mobile-release-kit-desktop\n', spaced_desktop)
            subprocess.run(["bash", str(bundle_dir / "uninstall.sh"), str(spaced_prefix)], check=True, capture_output=True, text=True)
            self.assertFalse((spaced_prefix / "bin/mrk").exists())
