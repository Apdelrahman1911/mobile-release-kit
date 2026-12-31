"""Unit checks for the hosted in-place update check (#49); no Installer runs."""
import ast
import copy
import importlib.util
import json
import plistlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("macos_update_check", ROOT / "desktop/tools/macos_update_check.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

VALID = {"schemaVersion": 1,
         "previous": {"runId": "42930321870", "artifactId": "13821079751", "carrierArtifactId": "13822869472", "packageSha256": "e" * 64,
                      "packageVersion": "0.1.4", "release": "macos26-arm64-desktop-04"},
         "next": {"runId": "43900000000", "artifactId": "14200000000", "carrierArtifactId": "14200000001", "packageSha256": "f" * 64,
                  "packageVersion": "0.1.5", "release": "macos26-arm64-desktop-05"}}


_TEMP_DIR = tempfile.TemporaryDirectory(prefix="mrk-update-check-tests-")
_TEMP_COUNTER = 0


def write(value):
    global _TEMP_COUNTER
    _TEMP_COUNTER += 1
    path = Path(_TEMP_DIR.name) / f"case-{_TEMP_COUNTER}.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


class UpdateCheckSelectionTests(unittest.TestCase):
    def test_valid_upgrade_selection(self):
        self.assertEqual(M.load_selection(write(VALID))["next"]["release"], "macos26-arm64-desktop-05")

    def test_immutable_release_reference_selection_validated_strictly(self):
        rel = copy.deepcopy(VALID)
        rel["previous"] = {
            "releaseTag": "desktop-v0.2.13",
            "imageName": "MobileReleaseKit-0.2.13-macos-arm64-Install.dmg",
            "imageSha256": "a" * 64,
            "packageSha256": "b" * 64,
            "packageVersion": "0.2.13",
            "release": "macos26-arm64-desktop-19",
        }
        rel["next"]["packageVersion"] = "0.2.14"
        rel["next"]["release"] = "macos26-arm64-desktop-20"
        self.assertEqual(M.load_selection(write(rel))["previous"]["releaseTag"], "desktop-v0.2.13")
        for mut in (
            lambda r: r["previous"].update(releaseTag="desktop-v0.2.12"),
            lambda r: r["previous"].update(imageName="Other-0.2.13.dmg"),
            lambda r: r["previous"].update(imageSha256="A" * 64),
            lambda r: r["previous"].update(runId="12345"),
        ):
            bad = copy.deepcopy(rel)
            mut(bad)
            with self.assertRaises(M.Failed):
                M.load_selection(write(bad))

    def test_refuses_non_upgrade_and_malformed_rows(self):
        cases = []
        same = copy.deepcopy(VALID); same["next"]["packageVersion"] = "0.1.4"; cases.append(same)
        down = copy.deepcopy(VALID); down["next"]["packageVersion"] = "0.1.3"; cases.append(down)
        extra = copy.deepcopy(VALID); extra["next"]["url"] = "https://example.invalid"; cases.append(extra)
        bad_sha = copy.deepcopy(VALID); bad_sha["previous"]["packageSha256"] = "E" * 64; cases.append(bad_sha)
        bad_release = copy.deepcopy(VALID); bad_release["next"]["release"] = "macos26-x86_64-desktop-05"; cases.append(bad_release)
        bad_run = copy.deepcopy(VALID); bad_run["next"]["runId"] = "0"; cases.append(bad_run)
        for case in cases:
            with self.subTest(case=case), self.assertRaises(M.Failed):
                M.load_selection(write(case))

    def test_committed_selection_is_the_installed_ac506_predecessor(self):
        path = ROOT / "desktop/macos-installed-inputs/update-check-selection.json"
        selection = M.load_selection(path)
        previous = selection["previous"]
        self.assertEqual((previous["packageVersion"], previous["release"], previous["packageSha256"]),
                         ("0.1.4", "macos26-arm64-desktop-04",
                          "ed44a41a0b286ce831fe18c36e5178afbab492ce12e77aff294ce3dfaa0a4f15"))
        # Signing and hosted verification use separate refs. This committed
        # historical selection stays fixed until the check ref is prepared.
        self.assertEqual((selection["next"]["packageVersion"], selection["next"]["release"],
                          selection["next"]["packageSha256"]),
                         ("0.1.5", "macos26-arm64-desktop-05",
                          "4cb8eb69140a7870da7bfb19892fa5c7ff77c4214e8548ee3838e25f9364a7a7"))

    def test_producer_history_enrolls_immediate_predecessor_and_matches_live_workflow(self):
        build_release = json.loads((ROOT / "desktop/macos-installed-inputs/build-release.json").read_text())
        history = json.loads((ROOT / "desktop/macos-installed-inputs/producer-history.json").read_text())
        accepted = history["targets"]["aarch64-apple-darwin"]["acceptedPredecessors"]

        self.assertGreaterEqual(len(accepted), 1)
        self.assertLessEqual(len(accepted), 12)
        self.assertEqual(len({row["packageSha256"] for row in accepted}), len(accepted))

        release_match = re.fullmatch(r"(macos26-arm64-desktop-)(\d+)", build_release["release"])
        self.assertIsNotNone(release_match, f"unexpected build release identifier: {build_release['release']}")
        prefix, current_number = release_match.group(1), int(release_match.group(2))
        expected_previous_release = f"{prefix}{current_number - 1:02d}"

        latest = accepted[-1]
        self.assertEqual(latest["release"], expected_previous_release)
        current_version = tuple(int(part) for part in build_release["packageVersion"].split("."))
        previous_version = tuple(int(part) for part in latest["packageVersion"].split("."))
        self.assertLess(previous_version, current_version)

        workflow = (ROOT / ".github/workflows/macos-release-linux.yml").read_text()
        match = re.search(r"(?m)^\s*previous\s*=\s*(\{.*?\})\s*$", workflow, re.DOTALL)
        self.assertIsNotNone(match, "live-media previous selection not found in macos-release-linux.yml")
        workflow_previous = ast.literal_eval(match.group(1))
        matching = [row for row in accepted if row["release"] == workflow_previous["release"]]
        self.assertEqual(
            len(matching),
            1,
            f"live-media previous release {workflow_previous['release']} not enrolled in producer-history.json",
        )
        enrolled_previous = matching[0]
        enrolled_version = tuple(int(part) for part in enrolled_previous["packageVersion"].split("."))
        self.assertLess(enrolled_version, current_version)
        self.assertEqual(workflow_previous["releaseTag"], f"desktop-v{enrolled_previous['packageVersion']}")
        self.assertEqual(
            workflow_previous["imageName"],
            f"MobileReleaseKit-{enrolled_previous['packageVersion']}-macos-arm64-Install.dmg",
        )
        self.assertEqual(workflow_previous["release"], enrolled_previous["release"])
        self.assertEqual(workflow_previous["packageVersion"], enrolled_previous["packageVersion"])
        self.assertEqual(workflow_previous["packageSha256"], enrolled_previous["packageSha256"])


class LaunchSmokeSourceTests(unittest.TestCase):
    def test_window_query_uses_no_apple_events_or_privacy_prompts(self):
        self.assertIn("CGWindowListCopyWindowInfo", M.WINDOWS_JXA)
        for forbidden in ("tell application", "System Events", "Application(", "doShellScript"):
            self.assertNotIn(forbidden, M.WINDOWS_JXA)

    def test_both_modes_are_wired_in_the_workflow(self):
        workflow = (ROOT / ".github/workflows/macos-release-linux.yml").read_text()
        self.assertIn("mode: [fresh, update, remove, uninstaller, delete-data, fresh-published, prepare-quit]", workflow)
        self.assertIn('desktop/tools/macos_update_check.py --selection "$work/selection.json" --work "$work" --mode "$mode"', workflow)
        source = (ROOT / "desktop/tools/macos_update_check.py").read_text()
        self.assertIn('choices=("update", "fresh", "remove", "uninstaller",', source)
        # The installed-only uninstaller mode never runs or claims a live removal.
        installed = source.split("def uninstaller_installed_check(", 1)[1].split("\ndef ", 1)[0]
        self.assertNotIn("live_remove(", installed)
        self.assertIn("uninstaller_while_installed(", installed)
        # The launch smoke runs only after every user-data comparison in update mode.
        update = source.split("def main():", 1)[1]
        self.assertLess(update.index('"user-data-changed-by-downgrade-attempt"'), update.index('launch_smoke("after-update"'))

    def test_remove_mode_confirms_only_the_exact_sheet_and_checks_before_reinstall(self):
        self.assertIn("'Continue and Quit'", M.SHEET_JXA)
        self.assertIn("'Quit and prepare to remove Mobile Release Kit?'", M.SHEET_JXA)
        self.assertIn("names.length !== 2", M.SHEET_JXA)
        self.assertIn("proc.frontmost = true;", M.SHEET_JXA)
        text = (ROOT / "desktop/tools/macos_update_check.py").read_text()
        live = text.split("def live_remove(", 1)[1].split("\ndef ", 1)[0]
        order = [live.index(marker) for marker in ('"removal-sheet-not-confirmed"', '"remove-returned-nonzero"',
                 '"removal-left-app-objects"')]
        self.assertEqual(order, sorted(order))
        source = text.split("def remove_check(", 1)[1].split("\ndef ", 1)[0]
        order = [source.index(marker) for marker in ('live_remove(mount, work, evidence, steps, "remove",',
                 '"user-data-changed-by-removal"', 'install("reinstall"',
                 '"user-data-changed-by-reinstall"', 'launch_smoke("after-reinstall"', "uninstaller_check(", '"detach"')]
        self.assertEqual(order, sorted(order))

    def test_open_quarantined_removal_image_waits_for_mount_before_checking_writeable(self):
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "MobileReleaseKit-Remove.dmg"
            image.write_bytes(b"dmg")
            resolved = str(image.resolve())
            attaching = plistlib.dumps({"images": [{"image-path": resolved, "system-entities": []}]})
            mounted_ro = plistlib.dumps({
                "images": [{
                    "image-path": resolved,
                    "writeable": False,
                    "system-entities": [{"mount-point": "/Volumes/MRK-Remove"}],
                }]
            })
            mounted_rw = plistlib.dumps({
                "images": [{
                    "image-path": resolved,
                    "writeable": True,
                    "system-entities": [{"mount-point": "/Volumes/MRK-Remove"}],
                }]
            })
            steps = []
            with mock.patch.object(M, "run", return_value=(mock.Mock(returncode=0), {"role": "open"})), \
                 mock.patch.object(M.time, "sleep"), \
                 mock.patch.object(M.subprocess, "run", side_effect=[
                     mock.Mock(returncode=0, stdout=attaching),
                     mock.Mock(returncode=0, stdout=mounted_ro),
                 ]):
                self.assertEqual(M.open_quarantined_removal_image(image, steps), Path("/Volumes/MRK-Remove"))

            with mock.patch.object(M, "run", return_value=(mock.Mock(returncode=0), {"role": "open"})), \
                 mock.patch.object(M.time, "sleep"), \
                 mock.patch.object(M.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=mounted_rw)), \
                 self.assertRaisesRegex(M.Failed, "removal-image-writable"):
                M.open_quarantined_removal_image(image, [])

    def test_uninstaller_check_covers_cancel_recovery_refusal_and_scoped_deletion(self):
        self.assertEqual(M.REMOVAL_SIDECARS, ("Remove.pkg", "remove-producer.json", "remove-producer.sig"))
        self.assertEqual(M.UNINSTALLER, "Uninstall Mobile Release Kit.app")
        source = (ROOT / "desktop/tools/macos_update_check.py").read_text()
        image = source.split("def removal_image(", 1)[1].split("\ndef ", 1)[0]
        for marker in ('"removal-image-hidden-sidecars"', '"uninstaller-codesign"', '"uninstaller-gatekeeper"',
                       '"Notarized Developer ID"', "stat.UF_HIDDEN"):
            self.assertIn(marker, image)
        installed = source.split("def uninstaller_while_installed(", 1)[1].split("\ndef ", 1)[0]
        confirmed = source.split("def uninstaller_check(", 1)[1].split("\ndef ", 1)[0]
        # The confirmed path first runs every installed-app path, then removes.
        self.assertLess(confirmed.index("uninstaller_while_installed("),
                        confirmed.index('live_remove(mount, work, evidence, steps, "remove-again")'))
        deletion = source.split("def confirmed_data_deletion(", 1)[1].split("\ndef ", 1)[0]
        self.assertIn("confirmed_data_deletion(", confirmed)
        check = installed + confirmed + deletion
        order = [check.index(marker) for marker in ('"uninstall-cancel-delete"', '"uninstall-cancel-keep"',
                 '"uninstall-installer-quit"', "p.returncode == 65", 'live_remove(mount, work, evidence, steps, "remove-again")',
                 '"user-data-changed-by-second-removal"', '"uninstall-delete"', '"delete-all-data-left-app-data"',
                 '"delete-all-data-removed-decoy-keychain-item"', '"delete-all-data-touched-other-files"')]
        self.assertEqual(order, sorted(order))
        # Cancels are pinned to the exact dialog, never the first "Cancel" seen.
        self.assertIn('("Cancel", "Delete All Data")', check)
        self.assertIn('("Cancel", "Continue")', check)
        # Decoys include a look-alike sibling, a project, gh config and link targets.
        self.assertTrue(any("desktop.decoy" in d for d in M.DECOY_FILES))
        self.assertTrue(any(d.startswith("Projects/") for d in M.DECOY_FILES))
        self.assertTrue(any(d.startswith(".config/gh/") for d in M.DECOY_FILES))
        self.assertNotIn(M.DECOY_SERVICE, M.KEYCHAIN_SERVICES)

    def test_uninstaller_sources_match_the_harness(self):
        folder = ROOT / "desktop/macos-installed-inputs/uninstaller"
        script = (folder / "removal-data-v1.sh").read_text()
        applet = (folder / "main.applescript").read_text()
        for service in M.KEYCHAIN_SERVICES:
            self.assertIn(f"'{service}'", script)
        for app_id in M.APP_IDS:
            self.assertIn(app_id, script)
        self.assertIn("exit 65", script)
        self.assertIn("exit 66", script)
        self.assertIn("MobileReleaseKit-RemovalComplete-v1-$state_hash", script)
        self.assertLess(script.index("if ! removal_confirmed; then"), script.index('home=${HOME:-}'))
        self.assertLess(script.index('[ "$1" = --delete-data ] || exit 0'), script.index('home=${HOME:-}'))
        self.assertIn("rm -r -f -x --", script)
        self.assertNotIn("sudo", script)
        for label in (M.KEEP_LABEL, M.DELETE_LABEL, "Delete All Data", "still installed, so none of your data was deleted",
                      "was removed, but some data was kept"):
            self.assertIn(label, applet)
        self.assertIn("default button keepLabel", applet)
        self.assertIn('default button "Cancel" cancel button "Cancel"', applet)
        self.assertIn('" --check-removal"', applet)
        self.assertIn('if deleteData then set dataOperation to " --delete-data"', applet)
        self.assertEqual(applet.count('set report to do shell script "/bin/sh '), 1)
        self.assertIn('if completion is "status=66" or completion is "status=64" then', applet)
        self.assertIn('if detail starts with "kept " or detail starts with "could not delete:" then', applet)
        self.assertIn("current application's NSBundle's mainBundle()", applet)
        self.assertIn('URLByAppendingPathComponent:"Remove.pkg"', applet)
        self.assertIn('URLByAppendingPathComponent:"removal-data-v1.sh"', applet)
        self.assertNotIn('"delete-data.sh"', applet)
        self.assertNotIn("path to me", applet)
        self.assertNotIn("path to resource", applet)
        # No top-level state an applet would save into its signed bundle.
        self.assertNotRegex(applet, r"(?m)^\s*(property|global)\s")

    def test_removal_data_helper_requires_one_explicit_operation(self):
        script = ROOT / "desktop/macos-installed-inputs/uninstaller/removal-data-v1.sh"
        for arguments in ([], ["--unknown"], ["--check-removal", "--delete-data"]):
            with self.subTest(arguments=arguments):
                returned = subprocess.run(["/bin/sh", str(script), *arguments], capture_output=True, timeout=5)
                self.assertEqual((returned.returncode, returned.stdout, returned.stderr), (64, b"", b""))

    def test_removal_selection_is_optional_and_strict(self):
        import tempfile
        base = json.loads((ROOT / "desktop/macos-installed-inputs/update-check-selection.json").read_text())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "selection.json"
            for removal, ok in ((None, True), ({"runId": "1", "artifactId": "2", "imageSha256": "a" * 64}, True),
                                ({"runId": "1", "artifactId": "2"}, False)):
                value = dict(base) if removal is None else dict(base, removal=removal)
                path.write_text(json.dumps(value))
                if ok:
                    M.load_selection(path)
                else:
                    with self.assertRaises(M.Failed):
                        M.load_selection(path)



class PrepareQuitObservationTests(unittest.TestCase):
    def test_app_disappearance_without_confirmed_quit_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, \
             mock.patch.object(M, "recent_crashes", return_value=[]), \
             mock.patch.object(M, "start_app_window", return_value=123), \
             mock.patch.object(M, "click_when_ready", side_effect=lambda pid, work, title, *args: {"clicked": title}), \
             mock.patch.object(M, "payload_pids", return_value=[]), \
             mock.patch.object(M.subprocess, "run"), \
             self.assertRaisesRegex(M.Failed, "prepare-quit-sheet-unconfirmed"):
            M.exercise_prepare_quit(Path(folder), Path(folder), [], {})

    def test_confirmed_cleanup_requires_absent_service_and_empty_census(self):
        for status, process, expected in [(113, "", None), (0, "", "helper-still-registered"),
                                          (113, str(M.APP / "Contents/MacOS/helper"), "left-installed-processes")]:
            with self.subTest(status=status, process=process), \
                 mock.patch.object(M, "android_helper_status", return_value=status), \
                 mock.patch.object(M, "run", return_value=(mock.Mock(returncode=0, stdout=process), {})):
                if expected:
                    with self.assertRaisesRegex(M.Failed, expected):
                        M.confirm_prepare_cleanup({})
                else:
                    result = {}
                    M.confirm_prepare_cleanup(result)
                    self.assertEqual(result, {"helperStatusAfterPrepare": 113, "remainingInstalledProcesses": 0})

    def test_failed_process_lookup_is_not_absence(self):
        with mock.patch.object(M.subprocess, "run", return_value=mock.Mock(returncode=2)), \
             self.assertRaisesRegex(M.Failed, "payload-process-query-failed"):
            M.payload_pids()


class FirstLaunchObservationTests(unittest.TestCase):
    """#45/#46/#50 first-launch evidence; no app, osascript or CLI runs."""

    def test_ui_script_only_reads_or_clicks_a_named_element(self):
        for forbidden in ("keystroke", "doShellScript", "setValue", "value =", ".value(", "delete", "privilege"):
            if forbidden == ".value(":
                self.assertEqual(M.UI_JXA.count(".value("), 1)  # the single static-text read
                continue
            self.assertNotIn(forbidden, M.UI_JXA)
        self.assertIn("e.click()", M.UI_JXA)
        self.assertIn("AXStaticText", M.UI_JXA)

    def observe(self, overview, tools, cli_rc=3, cli_text="... CLI / AI access ...", followups=()):
        clock = iter(range(0, 120, 3))
        replies = iter([overview, {"clicked": "Build tools", "role": "AXLink"}, tools, *followups])
        cli = mock.Mock(returncode=cli_rc, stdout=cli_text, stderr="")
        with tempfile.TemporaryDirectory() as folder, \
             mock.patch.object(M, "ui_query", side_effect=lambda *a, **k: next(replies, {"error": "no-window"})), \
             mock.patch.object(M.time, "monotonic", side_effect=lambda: next(clock)), \
             mock.patch.object(M.time, "sleep"), \
             mock.patch.object(M.subprocess, "run", return_value=cli):
            return M.first_launch_observe(123, Path(folder), Path(folder), "first-launch")

    def test_runtime_card_classification(self):
        ok = self.observe({"texts": ["Get your app ready."]}, {"texts": ["CORE RUNTIME", "Bundled runtime", "available"]})
        self.assertEqual((ok["runtimeCard"], ok["workspaceErrorMarkers"], ok["cliStatus"]),
                         ("bundled", [], {"returncode": 3, "guidance": True}))
        bad = self.observe({"texts": []}, {"texts": ["CORE RUNTIME", "Runtime unavailable"]})
        self.assertEqual(bad["runtimeCard"], "unavailable")
        unseen = self.observe({"error": "timeout"}, {"error": "no-window"})
        self.assertEqual((unseen["runtimeCard"], unseen["overviewError"]), ("not-observed", "timeout"))

    def test_cold_loading_card_settles_on_original_connection(self):
        observed = self.observe({}, {"texts": ["Runtime unavailable", "Not loaded"]},
                                followups=[{"texts": ["Bundled runtime", "available"]}])
        self.assertEqual(observed["runtimeCard"], "bundled")

    def test_collapsed_card_is_opened_despite_stale_overview_text(self):
        observed = self.observe({"texts": ["Runtime unavailable"]}, {"texts": []},
                                followups=[{"clicked": M.RUNTIME_DETAILS_LABEL}, {"texts": ["Bundled runtime"]}])
        self.assertEqual(observed["runtimeCard"], "bundled")
        self.assertEqual(observed["runtimeDetails"]["clicked"], M.RUNTIME_DETAILS_LABEL)

    def test_workspace_error_and_cli_guidance_are_recorded(self):
        value = self.observe({"texts": ["Minified React error #185"]}, {"texts": ["Bundled runtime"]},
                             cli_rc=0, cli_text="{}")
        self.assertEqual(value["workspaceErrorMarkers"], ["Minified React error"])
        self.assertEqual(value["cliStatus"], {"returncode": 0, "guidance": False})

    def test_fresh_check_requires_observed_first_connection(self):
        source = (ROOT / "desktop/tools/macos_update_check.py").read_text()
        fresh = source[source.index("def fresh_check"):source.index("SHEET_JXA = ")]
        for reason in ('"fresh-first-launch-runtime-unavailable"', '"fresh-first-launch-workspace-error"',
                       '"fresh-cli-status-guidance"'):
            self.assertIn(reason, fresh)
        self.assertIn('observe=first_launch_observe', fresh)
        self.assertIn('need(ui.get("runtimeCard") == "bundled", "fresh-first-launch-runtime-unobserved")', fresh)


if __name__ == "__main__":
    unittest.main()
