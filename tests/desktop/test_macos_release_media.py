import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from desktop.tools import macos_release_media as media
from desktop.tools import macos_release_ui as ui


class FrozenMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.names = media.image_names("0.2.13")
        for name in self.names:
            (self.root / name).write_text(name)
        self.package = dict(bytes=10, sha256="e" * 64, descriptorSha256="f" * 64,
                            signatureSha256="1" * 64, developerIdApplicationLeafSha256="2" * 64)
        self.manifest = dict(schemaVersion=1, version="0.2.13", release="macos26-arm64-desktop-19",
                             target=media.TARGET, sourceCommit="a" * 40, sourceTree="b" * 40,
                             buildRun="100", buildAttempt="1", carrierRun="101", carrierAttempt="1",
                             images={name: media.record(self.root / name) for name in self.names},
                             packages={role + ".pkg": self.package.copy() for role in ("Install", "Remove")})
        self.write_manifest()

    def write_manifest(self):
        (self.root / media.MANIFEST).write_bytes(media.dump(self.manifest))
        (self.root / media.CHECKSUMS).write_bytes(media.checksum_bytes(self.root, (*self.names, media.MANIFEST)))

    def verify(self, source="a" * 40, tree="b" * 40, build="100", carrier="101"):
        return media.verify_frozen(self.root, source, tree, build, carrier)

    def test_rejects_wrong_source_tree_or_original_run(self):
        self.assertEqual(self.verify(), self.manifest)
        for changed in ({"source": "c" * 40}, {"tree": "c" * 40}, {"build": "109"}, {"carrier": "109"}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "release-manifest-source"):
                self.verify(**changed)

    def test_rejects_modified_media_and_unknown_asset(self):
        (self.root / "stale.dmg").write_bytes(b"another candidate")
        with self.assertRaisesRegex(ValueError, "release-asset-roster"):
            self.verify()
        (self.root / "stale.dmg").unlink()
        (self.root / self.names[0]).write_bytes(b"a replacement installer")
        with self.assertRaisesRegex(ValueError, "release-image-digests"):
            self.verify()

    def test_checksums_and_strict_media_leaves(self):
        (self.root / media.CHECKSUMS).write_text("wrong\n")
        with self.assertRaisesRegex(ValueError, "release-checksums"):
            self.verify()
        self.write_manifest()
        image = self.root / self.names[0]
        original = self.root / "original"
        image.rename(original)
        image.symlink_to(original)
        with self.assertRaises(OSError):
            media.record(image)

    def test_ui_qualification_binds_the_complete_proof_and_modes(self):
        manifest = self.verify()
        frozen = {key: manifest[key] for key in ("sourceCommit", "sourceTree", "buildRun", "carrierRun", "carrierAttempt")}
        frozen.update(manifestSha256=media.record(self.root / media.MANIFEST)["sha256"],
                      installSha256=self.package["sha256"], removeSha256=self.package["sha256"])
        modes = ["fresh", "update-credentials", "archived-upgrade", "uninstaller", "delete-data", "performance-long",
                 "workspace-xctest", "recovery-xctest", "core-recovery", "post-reinstall-prepare"]
        proof = dict(qualificationRun="102", qualificationAttempt="1", frozenRelease=frozen, modes=modes)
        path = self.root / "QUALIFIED.json"

        def verify(value, carrier_attempt="1"):
            path.write_bytes(media.dump(value))
            media.verify_qualification(self.root, manifest, path, "102", "1", carrier_attempt)

        verify(proof)
        for key, value in frozen.items():
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "release-qualification-identity"):
                verify(dict(proof, frozenRelease=dict(frozen, **{key: "0" * len(value)})))
        for changed in ({"qualificationRun": "103"}, {"qualificationAttempt": "2"}, {"unexpected": True}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "release-qualification-identity"):
                verify(dict(proof, **changed))
        with self.assertRaisesRegex(ValueError, "release-qualification-identity"):
            verify(proof, carrier_attempt="2")
        for invalid in (modes[:-1], modes[:-1] + modes[:1], modes[:-1] + ["unknown"], modes[:-1] + [{}]):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "release-qualification-modes"):
                verify(dict(proof, modes=invalid))

    def test_ui_result_binds_selected_suite_and_requires_its_exact_roster(self):
        evidence = self.root / "evidence"
        evidence.mkdir()
        (self.root / "observer-status").write_text("0\n")
        (evidence / "trace.jsonl").write_text('{}\n')
        result = {key: self.manifest[key] for key in ("sourceCommit", "sourceTree", "buildRun", "carrierRun")}
        result.update(manifestSha256=ui.file_hash(self.root / media.MANIFEST),
                      packageSha256=self.package["sha256"], removeSha256=self.package["sha256"],
                      uiTestActionsRevision=ui.UI_TEST_ACTION_REVISION,
                      suite="metadata", scenarios={name: {"status": "Passed"} for name in ui.SUITE_SCENARIOS["metadata"]})

        def verify(value, suite="metadata"):
            (evidence / "RESULT.json").write_bytes(media.dump(value))
            with patch.dict("os.environ", {"GITHUB_SHA": "3" * 40}), patch("builtins.print"):
                ui.verify_observation(self.root, self.root, suite)

        verify(result)
        with self.assertRaisesRegex(AssertionError, "observation-driver-identity"):
            verify(dict(result, uiTestActionsRevision="0" * 40))
        with self.assertRaisesRegex(AssertionError, "observation-suite-identity"):
            verify(result, "projects")
        with self.assertRaisesRegex(AssertionError, "observation-scenario-roster"):
            verify(dict(result, scenarios=dict(result["scenarios"], unexpected={"status": "Passed"})))
        row = "metadata-negative-cancel-save-readback"
        missing_row = {name: value for name, value in result["scenarios"].items() if name != row}
        with self.assertRaisesRegex(AssertionError, "observation-scenario-roster"):
            verify(dict(result, scenarios=missing_row))
        with self.assertRaisesRegex(AssertionError, "observation-scenario-failure"):
            verify(dict(result, scenarios=dict(result["scenarios"], **{row: {"status": "Failed"}})))

    def test_workspace_requires_store_console_and_shell_observations(self):
        self.assertIn("sidebar-and-appearance", ui.SUITE_SCENARIOS["workspace"])
        self.assertIn("nav-store-console", ui.SUITE_SCENARIOS["workspace"])
        drive = ui.UI(None, self.root, {})
        with patch.object(drive, "click") as click, patch.object(drive, "node") as node:
            drive.page("Store Console")
            click.assert_called_once_with("Store Console", category="button", region="Workspace navigation")
            node.assert_called_once_with("Store Console", category="heading")

    def test_shell_requires_a_structural_change_and_pressed_appearance(self):
        drive = ui.UI(None, self.root, {})
        changed = {"from_generation": 10, "mode": "diff", "unchanged": False}
        for diff, pressed, failure in [({}, "1", "no-structural-diff"),
                                       (dict(changed, unchanged=True), "1", "no-structural-diff"),
                                       (changed, "0", "appearance-selection")]:
            with self.subTest(diff=diff, pressed=pressed), patch.object(drive, "command", return_value={"nodes": []}), \
                    patch.object(drive, "click", return_value={"diff": diff}), patch.object(drive, "keys"), \
                    patch.object(drive, "node", return_value=("s", {"text": pressed})), self.assertRaisesRegex(AssertionError, failure):
                drive.exercise_shell()

    def test_ui_folder_picker_cancel_expects_the_current_project(self):
        drive = ui.UI(None, self.root, {})
        for project, button, heading in (
            (None, "Choose project folder", ui.PAGE_HEADINGS["Overview"]),
            ("Original project", "Open another project folder", "Original project"),
        ):
            with self.subTest(project=project), patch.object(drive, "expand_sidebar") as expand, \
                    patch.object(drive, "click") as click, patch.object(drive, "node") as node:
                drive.project_name = project
                drive.pick(self.root / "Other project", cancel=True)
                self.assertEqual(expand.call_count, int(project is not None))
                self.assertEqual(click.call_args_list[0].args, (button,))
                click.assert_called_with("Cancel", category="button")
                node.assert_called_with(heading, category="heading")
                self.assertEqual(drive.project_name, project)

    def test_ui_click_reobserves_only_a_rejected_stale_snapshot(self):
        class DriverError(Exception):
            def __init__(self, status, code):
                self.status = status
                self.code = code
                self.payload = {"error": {"code": code}}

        drive = ui.UI(None, self.root, {})
        first = ("first", {"id": "mac:123:0.2"})
        refreshed = ("refreshed", {"id": "mac:123:0.3"})
        stale = DriverError(409, "stale_snapshot")
        with patch.object(drive, "reveal", side_effect=[first, refreshed]), \
                patch.object(drive, "command", side_effect=[stale, None]) as command:
            drive.click("Original target", category="button")
            self.assertEqual([call.args[0] for call in command.call_args_list], ["element.click"] * 2)
            self.assertEqual(command.call_args_list[0].kwargs["snapshot_id"], "first")
            self.assertEqual(command.call_args.kwargs, {
                "id": "mac:123:0.3", "snapshot_id": "refreshed", "settle": "fast",
                "settle_timeout_ms": 2000, "return_diff": True,
            })
        for failure in (DriverError(409, "replay_unavailable"), DriverError(504, "driver_timeout")):
            with self.subTest(failure=failure.payload), patch.object(drive, "reveal", return_value=first), \
                    patch.object(drive, "command", side_effect=failure) as command, self.assertRaises(DriverError):
                drive.click("Original target", category="button")
            self.assertEqual(command.call_count, 1)

    def test_ui_does_not_click_an_unscoped_match_with_the_same_label(self):
        drive = ui.UI(None, self.root, {})
        other_window = {"snapshot_id": "snapshot", "nodes": [
            {"id": "mac:321:0.8", "label": "Save", "visible": True, "enabled": True,
             "bounds": {"width": 80, "height": 24}}
        ]}
        with patch.object(drive, "payload_pid", return_value=123), \
                patch.object(drive, "command", return_value=other_window) as command, \
                self.assertRaisesRegex(AssertionError, "original-focused-app-window-or-sheet"):
            drive.click("Save", category="button", region="Original review")
        command.assert_called_once_with("element.find", selector={
            "label": "Save", "role": "button", "enabled": True, "within": {"label": "Original review"},
        })

    def test_ui_scrolls_within_the_original_region_then_reobserves_before_click(self):
        drive = ui.UI(None, self.root, {})
        error = RuntimeError("offscreen")
        error.status = 422
        error.code = "element_not_actionable"
        error.details = {"reason": "offscreen"}
        first = ("first", {"id": "mac:123:0.2"})
        refreshed = ("refreshed", {"id": "mac:123:0.3"})
        with patch.object(drive, "reveal", side_effect=[first, refreshed]), \
                patch.object(drive, "command", side_effect=[error, None, None]) as command:
            drive.click("Recover work", category="button", region="Workspace navigation")
        scroll = command.call_args_list[1]
        self.assertEqual(scroll.args, ("element.scroll_into_view",))
        self.assertEqual(scroll.kwargs, {
            "selector": {"label": "Recover work", "role": "button", "enabled": True,
                         "within": {"label": "Workspace navigation"}},
            "container_selector": {"label": "Workspace navigation"}, "max_scrolls": 12,
        })
        self.assertEqual(command.call_args.kwargs["snapshot_id"], "refreshed")
        self.assertEqual(command.call_args.kwargs["id"], "mac:123:0.3")

    def test_ui_does_not_mutate_after_takeover_or_ownership_conflict(self):
        for status, code in ((423, "human_takeover_active"), (409, "device_in_use")):
            error = RuntimeError(code)
            error.status = status
            error.payload = {"error": {"code": code}}
            client = Mock()
            client.command.side_effect = error
            drive = ui.UI(client, self.root, {})
            with self.subTest(code=code), self.assertRaisesRegex(ui.Blocked, code):
                drive.command("element.click", ref="@e1-s1")
            with self.assertRaisesRegex(ui.Blocked, code):
                drive.command("keyboard.press", keys=["return"])
            client.command.assert_called_once()

    def test_window_focus_requires_the_original_receipt_and_live_tree(self):
        original = {"id": "original", "title": "Mobile Release Kit", "process_id": 123}
        foreign = {"nodes": [{"id": "mac:321:0", "role": "application"}]}
        focused = {"nodes": [
            {"id": "mac:123:0", "role": "window", "name": "Mobile Release Kit"},
            {"id": "mac:123:0.2", "parent_id": "mac:123:0"},
        ]}
        verified = {"focused": True, "verified": True, "process_id": 123, "frontmost_pid": 123, "window_id": "original"}

        def once(operation, timeout, reason):
            result = operation()
            ui.need(result, reason)
            return result

        for receipt, tree, reason in (
            (verified, focused, None),
            ({**verified, "frontmost_pid": 321}, focused, "unverified-original-window-focus-receipt"),
            (verified, foreign, "the-driver-did-not-observe-the-original-window"),
        ):
            with self.subTest(receipt=receipt, tree=tree):
                drive = ui.UI(Mock(), self.root, {})
                replies = [{"windows": [original]}, foreign, receipt, tree, *([{"nodes": []}] * 3)]
                probe = Mock(stdout=b'{"workspaceReportsPayload":true}')
                with patch.object(drive, "payload_pid", return_value=123), \
                     patch.object(drive, "command", side_effect=replies), \
                     patch.object(ui, "until", side_effect=once), patch.object(ui, "call", return_value=probe) as native:
                    if reason is None:
                        result = drive.attach_original_window()
                        self.assertTrue(result["focusedOriginalPayload"])
                        self.assertTrue(result["nativeParentLinksAvailable"])
                        native.assert_not_called()
                    else:
                        with self.assertRaisesRegex(AssertionError, reason):
                            drive.attach_original_window()
                        native.assert_called_once()
                evidence = json.loads((self.root / "macos-focus.json").read_text())
                self.assertEqual(evidence["windowFocusSettled"], reason is None)
                self.assertEqual(evidence["verifiedFocusReceipt"], receipt == verified)
                if reason:
                    self.assertTrue(evidence["nativeReadback"]["workspaceReportsPayload"])

    def test_remove_producer_must_link_the_exact_install(self):
        source = "a" * 40
        version = self.manifest["version"]
        release = self.manifest["release"]
        current = dict(sourceCommit=source, release=release, packageVersion=version,
                       packageSha256=self.package["sha256"], inventorySha256="3" * 64,
                       signingPolicySha256="4" * 64)
        install = {}, self.package, dict(target=media.TARGET, releaseSet={"current": current})
        removal = dict(current, target=media.TARGET, installedProducerSha256=self.package["descriptorSha256"],
                       installedInventorySha256=current["inventorySha256"])
        def pair(descriptor):
            media.package_identities(install, ({}, self.package, descriptor),
                                     source=source, release=release, version=version)
        pair(removal)
        for key in ("installedProducerSha256", "installedInventorySha256", "signingPolicySha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "release-matching-pair"):
                pair(dict(removal, **{key: "0" * 64}))

    def test_draft_must_be_private_and_each_asset_must_match_the_frozen_roster(self):
        expected = {path.name: media.record(path) for path in self.root.iterdir()}
        rows = [dict(id=index, name=name, state="uploaded", size=record["bytes"], digest="sha256:" + record["sha256"])
                for index, (name, record) in enumerate(expected.items(), 1)]
        draft = dict(draft=True, prerelease=True, published_at=None, tag_name="desktop-v0.2.13",
                     target_commitish=self.manifest["sourceCommit"], assets=rows)
        self.assertEqual(media.draft_assets(draft, self.manifest, expected), rows)
        for changed in (dict(draft=False), dict(prerelease=False), dict(target_commitish="main"),
                        dict(assets=rows + [dict(rows[0], name="old.dmg")]),
                        dict(assets=[dict(rows[0], digest="sha256:" + "0" * 64), *rows[1:]])):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "release-(private-)?draft"):
                media.draft_assets(dict(draft, **changed), self.manifest, expected)
