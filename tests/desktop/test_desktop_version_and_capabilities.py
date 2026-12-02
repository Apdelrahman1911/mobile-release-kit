"""Desktop release projections, Core compatibility, and Store Console IPC scope."""
import json
import tomllib
import unittest
from pathlib import Path

from mobile_release import __version__

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "desktop"


class DesktopVersionAndCapabilities(unittest.TestCase):
    def test_desktop_release_projections(self):
        package = json.loads((DESKTOP / "package.json").read_text())
        cargo = tomllib.loads((DESKTOP / "src-tauri/Cargo.toml").read_text())["package"]
        locked = tomllib.loads((DESKTOP / "src-tauri/Cargo.lock").read_text())["package"]
        npm = json.loads((DESKTOP / "package-lock.json").read_text())
        release = DESKTOP / "macos-installed-inputs"
        version = json.loads((release / "build-release.json").read_text())["packageVersion"]
        projections = {
            "npm": package["version"],
            "npm lock": npm["version"],
            "npm lock root": npm["packages"][""]["version"],
            "Cargo": cargo["version"],
            "Tauri": json.loads((DESKTOP / "src-tauri/tauri.conf.json").read_text())["version"],
            "Intel": json.loads((release / "build-release-intel.json").read_text())["packageVersion"],
        }
        for name, value in projections.items():
            with self.subTest(source=name):
                self.assertEqual(value, version)
        self.assertEqual([p["version"] for p in locked if p["name"] == cargo["name"]], [version])

    def test_desktop_embeds_current_core_version(self):
        core = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.assertEqual(__version__, core)
        inputs = (DESKTOP / "src-tauri/src/runtime_publication_inputs.rs").read_text()
        self.assertIn(f'pub const CORE_VERSION: &str = "{core}";', inputs.splitlines())

    def test_store_permissions_belong_only_to_the_local_main_window(self):
        permissions = {"allow-asc-dashboard", "allow-play-dashboard"}
        holders = {}
        for path in (DESKTOP / "src-tauri/capabilities").glob("*.json"):
            capability = json.loads(path.read_text())
            grants = {item if isinstance(item, str) else item["identifier"]
                      for item in capability["permissions"]}
            if granted := permissions & grants:
                holders[path.name] = granted
                self.assertTrue(capability["local"])
                self.assertEqual(capability["windows"], ["main"])
                self.assertNotIn("remote", capability)
        self.assertEqual(holders, {"main.json": permissions})
