"""Desktop release projections, Core compatibility, and Store Console IPC scope."""
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

from desktop.tools import desktop_version
from mobile_release import __version__

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "desktop"


class DesktopVersionAndCapabilities(unittest.TestCase):
    def test_desktop_release_projections(self):
        self.assertEqual(desktop_version.project(DESKTOP),
                         json.loads((DESKTOP / desktop_version.SOURCE).read_bytes())["packageVersion"])

    def test_sync_updates_every_projection_after_editing_one_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            desktop = Path(tmp)
            for name in {desktop_version.SOURCE, *(p for p, _ in desktop_version.projections())}:
                (desktop / name).parent.mkdir(parents=True, exist_ok=True)
                (desktop / name).write_bytes((DESKTOP / name).read_bytes())
            source = desktop / desktop_version.SOURCE
            build = json.loads(source.read_bytes())
            build["packageVersion"] = "1.23.456"
            source.write_text(json.dumps(build))
            with self.assertRaisesRegex(ValueError, "Desktop version drift"):
                desktop_version.project(desktop)
            desktop_version.project(desktop, sync=True)
            self.assertEqual(desktop_version.project(desktop), "1.23.456")
            npm = json.loads((desktop / "package-lock.json").read_bytes())
            self.assertEqual(npm["version"], npm["packages"][""]["version"])
            self.assertEqual(npm["packages"]["node_modules/react"],
                             json.loads((DESKTOP / "package-lock.json").read_bytes())["packages"]["node_modules/react"])
            msix = Path(tmp) / "AppxManifest.xml"
            msix.write_bytes((ROOT / "packaging/microsoft-store/AppxManifest.xml").read_bytes())
            with self.assertRaisesRegex(ValueError, "Desktop version drift"):
                desktop_version.project_msix_manifest(msix, "1.23.456")
            desktop_version.project_msix_manifest(msix, "1.23.456", sync=True)
            self.assertEqual(desktop_version.project_msix_manifest(msix, "1.23.456"), "1.23.456.0")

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
