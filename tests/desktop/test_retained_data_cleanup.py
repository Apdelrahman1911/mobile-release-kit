from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop/tools"))
import retained_data_cleanup as clean


class CleanupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.local = self.home / "AppData/Local"
        self.project = self.home / "project"
        self.project.mkdir()
        (self.project / "key").write_text("keep")

    def test_platform_directory_rosters(self):
        self.assertEqual(
            clean.locations("win32", self.home, {}, self.local),
            [self.local / clean.APP, self.local / clean.REPLAY_FILE, self.local / clean.REPLAY_LOCK_FILE],
        )
        paths = clean.locations("darwin", self.home, {})
        self.assertEqual(len(paths), 26)
        for domain in (clean.APP, clean.APP+".entry", clean.APP+".launcher"):
            for filename in ("Preferences/"+domain+".plist", "Saved Application State/"+domain+".savedState",
                             "HTTPStorages/"+domain+".binarycookies"):
                self.assertIn(self.home / "Library" / filename, paths)
        self.assertIn(self.home / ".local/state" / clean.REPLAY_FILE, paths)
        self.assertIn(self.home / ".local/state" / clean.REPLAY_LOCK_FILE, paths)
        paths = clean.locations("linux", self.home, {"XDG_DATA_HOME": str(self.home / "storage")})
        self.assertEqual(paths, [self.home/"storage"/clean.APP, self.home/".cache"/clean.APP,
                                 self.home/".config"/clean.APP, self.home/".local/state"/clean.REPLAY_FILE,
                                 self.home/".local/state"/clean.REPLAY_LOCK_FILE])

    def test_refuses_relative_external_nested_or_traversal_roots(self):
        for var in ("XDG_DATA_HOME", "XDG_STATE_HOME"):
            for value in ("relative", "/", str(self.home/"x/../project"), str(self.home/".cache"/clean.APP/"nested")):
                with self.subTest(var=var, value=value), self.assertRaises(ValueError):
                    clean.locations("linux", self.home, {var: value})
        with self.assertRaises(ValueError):
            clean.locations("unknown", self.home, {})

    def invoke(self, platform, *args, credentials=None):
        output = StringIO()
        cleanup = clean.cleanup
        # Patch platform selection after obtaining native Path objects. File
        # operations still use the host implementation and disposable paths.
        with patch.object(clean, "user_folders", return_value=(self.home, self.local)), \
                patch.object(clean, "cleanup", side_effect=lambda a, r: cleanup(a, r, platform)), patch.dict(os.environ, {}, clear=True), \
                patch.object(clean, "credentials", credentials or Mock()), patch.object(clean.subprocess, "run"), \
                redirect_stdout(output):
            result = clean.main([*args, "--json"])
        return result, json.loads(output.getvalue())

    def test_default_confirmation_and_project_preservation(self):
        for platform in ("linux", "win32", "darwin"):
            target = clean.locations(platform, self.home, {}, self.local)[0]
            child = target / "nested/history"
            child.parent.mkdir(parents=True)
            child.write_text("fixture")
            credentials = Mock()
            result, report = self.invoke(platform, credentials=credentials)
            self.assertEqual((result, report["mode"]), (0, "dry-run"), report)
            self.assertTrue(child.exists())
            credentials.assert_not_called()
            result, report = self.invoke(platform, "--confirm", clean.TOKEN, credentials=credentials)
            self.assertEqual(result, 0, report)
            self.assertIn(str(target.relative_to(self.home)), report["removed"])
            credentials.assert_called_once_with(platform)
            self.assertFalse(target.exists())
            self.assertEqual((self.project/"key").read_text(), "keep")
            self.assertEqual(self.invoke(platform, "--dry-run")[1]["present"], [])

    def test_invalid_confirmation(self):
        for args in (["--confirm", "yes"], ["--dry-run", "--confirm", clean.TOKEN]):
            with redirect_stderr(StringIO()), patch.object(clean, "cleanup") as cleanup, self.assertRaises(SystemExit):
                clean.main(args)
            cleanup.assert_not_called()

    @unittest.skipIf(os.name == "nt", "POSIX symlink fixture")
    def test_links_refused_before_any_deletion(self):
        target = self.home / ".local/share" / clean.APP
        target.mkdir(parents=True)
        keep = target / "history"
        keep.touch()
        other = self.home/".cache"/clean.APP
        other.mkdir(parents=True)
        link = other / "link"
        link.symlink_to(self.project, target_is_directory=True)
        credentials = Mock()
        self.assertEqual(self.invoke("darwin", "--dry-run")[0], 0)
        for candidate in (link, other, other.parent):
            if not candidate.is_symlink():
                candidate.rmdir()
                candidate.symlink_to(self.project, target_is_directory=True)
            result, report = self.invoke("linux", "--confirm", clean.TOKEN, credentials=credentials)
            self.assertEqual(result, 1, report)
            credentials.assert_not_called()
            self.assertTrue(keep.exists())
            candidate.unlink()
        self.assertTrue((self.project/"key").exists())

    @unittest.skipUnless(os.name == "nt", "Windows junction fixture")
    def test_windows_junction_preserves_project(self):
        target = self.local / clean.APP
        target.mkdir(parents=True)
        link = target / "redirect"
        subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(link), str(self.project)],
                       check=True, capture_output=True)
        try:
            result, report = self.invoke("win32", "--confirm", clean.TOKEN)
            self.assertEqual(result, 1, report)
            self.assertIn("reparse point", report.get("error", ""), report)
            self.assertTrue((self.project / "key").exists())
        finally:
            link.rmdir()

    def test_wrong_target_type_is_preserved(self):
        leaf = self.home / "Library/Preferences" / (clean.APP + ".plist")
        leaf.mkdir(parents=True)
        (leaf / "unexpected-content").touch()
        rc, report = self.invoke("darwin", "--confirm", clean.TOKEN)
        self.assertEqual(rc, 1, report)
        self.assertTrue(leaf.is_dir())

    def test_special_entries_and_reparse_points(self):
        for mode, attributes in [(stat.S_IFDIR, 0x400), (stat.S_IFSOCK, 0), (stat.S_IFLNK, 0)]:
            with self.assertRaises(ValueError):
                clean.check_entry(SimpleNamespace(st_mode=mode, st_file_attributes=attributes))

    def test_credential_failure_preserves_files(self):
        target = self.local / clean.APP
        target.mkdir(parents=True)
        rc, report = self.invoke("win32", "--confirm", clean.TOKEN, credentials=Mock(side_effect=OSError("locked")))
        self.assertEqual((rc, report["status"]), (1, "incomplete"))
        self.assertTrue(target.exists())

    def test_linux_keyring_filter(self):
        vault_item = Mock()
        vault_item.get_attributes.return_value = dict(clean.ATTRIBUTES, **{"vault-id": "a"*32, "generation-id": "b"*32})
        github_item = Mock()
        github_item.get_attributes.return_value = dict(clean.GITHUB_ATTRIBUTES)
        store = Mock()
        store.Collection.return_value.search_items.side_effect = [[vault_item], [], [github_item], []]
        with patch.dict(sys.modules, secretstorage=store):
            clean.credentials("linux")
        self.assertEqual(store.Collection.call_args.args[1], "/org/freedesktop/secrets/collection/login")
        vault_item.delete.assert_called_once()
        vault_item.get_secret.assert_not_called()
        github_item.delete.assert_called_once()
        github_item.get_secret.assert_not_called()
        self.assertEqual([c.args for c in store.Collection.return_value.search_items.call_args_list],
                         [(clean.ATTRIBUTES,), (clean.ATTRIBUTES,), (clean.GITHUB_ATTRIBUTES,), (clean.GITHUB_ATTRIBUTES,)])

    def test_mac_keychain_only_exact_services_and_propagates_refusal(self):
        returns = [SimpleNamespace(returncode=n) for n in (0, 44, 44, 44, 1)]
        with patch.object(clean.subprocess, "run", side_effect=returns) as run, self.assertRaises(ValueError):
            clean.credentials("darwin")
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], [clean.SERVICES[0], *clean.SERVICES])
        self.assertTrue(all(c.kwargs.get("timeout") == clean.SUBPROCESS_TIMEOUT_SECONDS for c in run.call_args_list))

    def test_mac_keychain_loop_caps_at_128_iterations_and_fails_closed(self):
        with patch.object(clean.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run, \
                self.assertRaisesRegex(ValueError, "maximum deletion limit"):
            clean.credentials("darwin")
        self.assertEqual(run.call_count, clean.MAX_KEYCHAIN_DELETIONS)
        self.assertTrue(all(c.kwargs.get("timeout") == clean.SUBPROCESS_TIMEOUT_SECONDS for c in run.call_args_list))

    def test_replay_file_is_removed_and_directory_type_is_refused(self):
        for platform, replay, lock_file in (
            ("linux", self.home / ".local/state" / clean.REPLAY_FILE, self.home / ".local/state" / clean.REPLAY_LOCK_FILE),
            ("darwin", self.home / ".local/state" / clean.REPLAY_FILE, self.home / ".local/state" / clean.REPLAY_LOCK_FILE),
            ("win32", self.local / clean.REPLAY_FILE, self.local / clean.REPLAY_LOCK_FILE),
        ):
            with self.subTest(platform=platform):
                replay.parent.mkdir(parents=True, exist_ok=True)
                replay.write_text('{"entries":[]}')
                lock_file.write_text("")
                rc, report = self.invoke(platform, "--confirm", clean.TOKEN)
                self.assertEqual(rc, 0, report)
                self.assertIn(str(replay.relative_to(self.home)), report["removed"])
                self.assertIn(str(lock_file.relative_to(self.home)), report["removed"])
                self.assertFalse(replay.exists())
                self.assertFalse(lock_file.exists())

        wrong_type = self.home / ".local/state" / clean.REPLAY_FILE
        wrong_type.mkdir(parents=True, exist_ok=True)
        rc, report = self.invoke("linux", "--confirm", clean.TOKEN)
        self.assertEqual(rc, 1, report)
        self.assertTrue(wrong_type.is_dir())

    def test_secret_tool_and_mac_gate_use_bounded_timeout(self):
        with patch.dict(sys.modules, {"secretstorage": None}), \
                patch.object(clean.shutil, "which", return_value="/usr/bin/secret-tool"), \
                patch.object(clean.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            clean.credentials("linux")
        self.assertEqual(run.call_count, 2)
        self.assertTrue(all(c.kwargs.get("timeout") == clean.SUBPROCESS_TIMEOUT_SECONDS for c in run.call_args_list))

        output = StringIO()
        cleanup = clean.cleanup
        with patch.object(clean, "user_folders", return_value=(self.home, self.local)), \
                patch.object(clean, "cleanup", side_effect=lambda a, r: cleanup(a, r, "darwin")), \
                patch.dict(os.environ, {}, clear=True), \
                patch.object(clean, "credentials"), \
                patch.object(clean.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run, \
                redirect_stdout(output):
            rc = clean.main(["--confirm", clean.TOKEN, "--json"])
        self.assertEqual(rc, 0)
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs.get("timeout"), clean.SUBPROCESS_TIMEOUT_SECONDS)
