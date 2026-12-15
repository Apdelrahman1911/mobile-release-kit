"""Regression checks for 100% Linux-built/signed macOS capsules (GitHub tools + Store runtime)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ROOT / "desktop/macos-installed-inputs"
PACKAGING = ROOT / "desktop/packaging"

LEGACY_MAC_RETAINED_IDS = frozenset({
    "14247431467",
    "14248535358",
    "14693417053",
    "14694359352",
    "14694464701",
    "14694658093",
})


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


HELPER = load("_mrk_linux_capsules_helper", "desktop/tools/macos_android_helper_package.py")
STAGE = load("_mrk_linux_capsules_stage", "desktop/tools/stage_macos_installed.py")
STORE = load("_mrk_linux_capsules_store", "desktop/tools/macos_store_component.py")


class LinuxMacosCapsulesEnrollmentTests(unittest.TestCase):
    def test_arm64_enrolled_capsules_have_zero_legacy_mac_retained_artifacts(self):
        tools = json.loads((INPUTS / "github-tool-signing.json").read_text())
        store = json.loads((INPUTS / "store-signed-component.json").read_text())
        retained = json.loads((INPUTS / "store-signed-retained-transport.json").read_text())
        python_binding = json.loads((INPUTS / "python-signed-runtime-binding.json").read_text())

        arm_store = store["targets"][STAGE.ARM_TARGET]
        self.assertEqual(arm_store["runId"], "49519459286")
        self.assertEqual(arm_store["artifactId"], "16868298049")
        self.assertIsNone(retained["targets"][STAGE.ARM_TARGET])

        for purpose in ("history-provider", "github-seal"):
            signed = tools["tools"][purpose][STAGE.ARM_TARGET]["signed"]
            self.assertEqual(signed["state"], "configured")
            self.assertEqual(signed["runId"], "49511085096")
            self.assertEqual(signed["artifactId"], "16864612780")

        arm_python = python_binding["targets"][STAGE.ARM_TARGET]
        self.assertEqual(arm_python["signingRunId"], "48660555838")
        self.assertEqual(arm_python["signingArtifactId"], "16462032640")

        serialized = json.dumps([tools, store, retained, python_binding])
        for legacy_id in LEGACY_MAC_RETAINED_IDS:
            self.assertNotIn(legacy_id, serialized)

    def test_tool_signed_receipt_admits_linux_workflow_and_refuses_foreign_workflows(self):
        producer = (PACKAGING / "macos-install-producer-signing.profile").read_bytes()
        service = (PACKAGING / "macos-android-service-signing.profile").read_bytes()
        entitlements = (PACKAGING / "macos-empty-entitlements.plist").read_bytes()
        tools = json.loads((INPUTS / "github-tool-signing.json").read_text())
        row = json.loads(json.dumps(tools["tools"]["github-seal"][STAGE.ARM_TARGET]))
        build, signed = row["build"], row["signed"]

        def make_receipt(workflow: str) -> bytes:
            payload = {
                "schemaVersion": 1,
                "phase": "sign-github-seal",
                "target": STAGE.ARM_TARGET,
                "source": signed["signingSourceCommit"],
                "workflowSource": signed["signingSourceCommit"],
                "workflow": workflow,
                "outerFinalityRequired": True,
                "productReady": False,
                "runId": signed["runId"],
                "runAttempt": signed["runAttempt"],
                "tool": {
                    "purpose": "github-seal",
                    "buildSha256": HELPER.digest(HELPER.tool_canonical(build)),
                    "sourceManifestSha256": build["sourceManifestSha256"],
                    "rawSha256": build["binarySha256"],
                    "rawBytes": build["binaryBytes"],
                    "signedSha256": signed["signedSha256"],
                    "signedBytes": signed["signedBytes"],
                    "notices": build["notices"],
                    "identifier": HELPER.TOOL_FIXED["github-seal"][1],
                    "producerProfileSha256": HELPER.digest(producer),
                    "serviceProfileSha256": HELPER.digest(service),
                    "entitlementsSha256": HELPER.digest(entitlements),
                },
                "passed": True,
                "originalClosesKnown": True,
                "targetRetired": True,
                "toolFinal": True,
                "cleanupErrors": [],
                "directStagerIOPending": None,
                "credentialOriginals": [{"returned": True, "settled": True, "status": 0}],
                "credentialContexts": [{
                    "purpose": "sign-github-seal",
                    "closed": True,
                    "retired": True,
                    "searchRestored": True,
                    "defaultUnchanged": True,
                }],
                "originalCalls": [
                    {"role": "sign-github-seal", "entered": True, "returned": True, "capturesSettled": True, "returncode": 0},
                    {"role": "sign-github-seal-verify", "entered": True, "returned": True, "capturesSettled": True, "returncode": 0},
                ],
            }
            return HELPER.tool_canonical(payload) + b"\n"

        for allowed in (
            "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml@refs/heads/main",
            "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml@refs/heads/release/macos-on-linux",
        ):
            body = make_receipt(allowed)
            trial = json.loads(json.dumps(row))
            trial["signed"]["receiptSha256"] = hashlib.sha256(body).hexdigest()
            parsed = HELPER.tool_signed_receipt(
                body, trial, "github-seal", STAGE.ARM_TARGET, producer, service, entitlements
            )
            self.assertEqual(parsed["workflow"], allowed)

        for rejected in (
            "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml@refs/pull/132/merge",
            "Apdelrahman1911/mobile-release-kit/.github/workflows/foreign.yml@refs/heads/main",
            "foreign/repo/.github/workflows/macos-release-linux.yml@refs/heads/main",
        ):
            body = make_receipt(rejected)
            trial = json.loads(json.dumps(row))
            trial["signed"]["receiptSha256"] = hashlib.sha256(body).hexdigest()
            with self.assertRaises(HELPER.Refused):
                HELPER.tool_signed_receipt(
                    body, trial, "github-seal", STAGE.ARM_TARGET, producer, service, entitlements
                )

    def test_store_signed_origin_admits_linux_workflow_and_refuses_foreign_branch(self):
        source = "7b3ff3361784f9e502db126ae98cd10097a01945"
        run_id = 49519459286
        artifact_id = 16868298049
        digest = "sha256:" + ("a" * 64)

        def fake_api(branch: str):
            responses = {
                f"actions/artifacts/{artifact_id}": {
                    "id": artifact_id,
                    "name": "store-signed-aarch64-apple-darwin-linux",
                    "expired": False,
                    "size_in_bytes": 26114290,
                    "digest": digest,
                    "workflow_run": {"id": run_id, "head_sha": source},
                },
                f"actions/runs/{run_id}": {
                    "id": run_id,
                    "repository": {"full_name": STORE.REPOSITORY},
                    "head_repository": {"full_name": STORE.REPOSITORY},
                    "head_branch": branch,
                    "event": "push",
                    "head_sha": source,
                    "workflow_id": 999,
                },
                "actions/workflows/macos-release-linux.yml": {
                    "id": 999,
                    "path": ".github/workflows/macos-release-linux.yml",
                },
                "actions/workflows/desktop-macos-python-runtime-signing.yml": {
                    "id": 111,
                    "path": ".github/workflows/desktop-macos-python-runtime-signing.yml",
                },
                f"actions/runs/{run_id}/attempts/1/jobs?per_page=100": {
                    "total_count": 1,
                    "jobs": [{
                        "name": "Store signing receipt (ubuntu-24.04)",
                        "run_id": run_id,
                        "run_attempt": 1,
                        "head_sha": source,
                        "status": "completed",
                        "conclusion": "success",
                    }],
                },
            }
            return lambda route: responses[route]

        for ok_branch in ("main", "release/macos-on-linux"):
            with patch.object(STORE, "api", side_effect=fake_api(ok_branch)):
                origin = STORE._signed_origin(run_id, source, "arm64", artifact_id, expected_attempt=1)
                self.assertEqual(origin["artifactId"], str(artifact_id))
                self.assertEqual(origin["runId"], str(run_id))

        with patch.object(STORE, "api", side_effect=fake_api("feat/untrusted-pr")):
            with self.assertRaises(ValueError):
                STORE._signed_origin(run_id, source, "arm64", artifact_id, expected_attempt=1)


if __name__ == "__main__":
    unittest.main()
