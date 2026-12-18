"""Candidate signing admission and receipt DATA; never credentials or signing."""
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


HELPER = load("_mrk_candidate_sign_helper", "desktop/tools/macos_android_helper_package.py")
STAGE = load("_mrk_candidate_sign_stage", "desktop/tools/stage_macos_installed.py")
BUILD = load("_mrk_candidate_sign_source", "desktop/tools/macos_cpython_source_build.py")
FIXTURES = load("_mrk_candidate_sign_receipt_fixture", "tests/desktop/test_macos_fresh_python_consumer.py")


class CandidatePythonSigningTests(unittest.TestCase):
    def environment(self):
        source = "a" * 40
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "macOS",
                "RUNNER_ARCH": "ARM64", "GITHUB_REPOSITORY": "Apdelrahman1911/mobile-release-kit",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": HELPER.CANDIDATE_REF,
                "GITHUB_WORKFLOW_REF": "Apdelrahman1911/mobile-release-kit/.github/workflows/desktop-macos-installed.yml@" + HELPER.CANDIDATE_REF,
                "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
                "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "signed-python",
                "GITHUB_WORKSPACE": str(ROOT), "MRK_EXPECTED_SHA": source,
                "MRK_MACOS_INSTALL_SOURCE_COMMIT": source, "DEVELOPER_DIR": "/Library/Developer/CommandLineTools",
                "MACOSX_DEPLOYMENT_TARGET": "26.0", "MRK_MACOS_PYTHON_SIGNING_SCOPE": "candidate-only",
                "MRK_MACOS_WORK": str(HELPER.WORK_PARENT / "mrk-macos-python-signing.ABCDEFGH")}

    def admitted(self, environment, *, phase="python-shipping", target=STAGE.ARM_TARGET):
        # Actual local host observation, inert environment/path DATA only.
        # No owner creation, credential access, child, or local qualification.
        with patch.object(HELPER, "CHECKOUT", ROOT):
            return HELPER.admit(environment, phase=phase, target=target)

    def test_exact_arm_candidate_derivation_is_admitted_as_data(self):
        env = self.environment()
        self.assertTrue(HELPER.candidate_python_signing_context(env, "python-shipping", STAGE.ARM_TARGET))
        self.assertEqual(self.admitted(env), Path(env["MRK_MACOS_WORK"]))

    def test_foreign_source_event_job_and_purpose_fail_before_owner_creation(self):
        env = self.environment()
        for field, value in (("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_NAME", "pull_request"),
                             ("GITHUB_REF", "refs/heads/main"), ("GITHUB_JOB", "producer"),
                             ("GITHUB_WORKFLOW_REF", env["GITHUB_WORKFLOW_REF"].replace("installed.yml", "foreign.yml")),
                             ("GITHUB_REPOSITORY", "foreign/repository"), ("GITHUB_WORKFLOW_SHA", "b" * 40),
                             ("MRK_EXPECTED_SHA", "b" * 40), ("GITHUB_RUN_ID", "0"),
                             ("MRK_MACOS_PYTHON_SIGNING_SCOPE", "disabled")):
            with self.subTest(field=field, value=value), self.assertRaises(HELPER.Refused):
                self.admitted({**env, field: value})
        for phase in ("python-engineering", "sign-desktop-image", "package-install"):
            with self.subTest(phase=phase), self.assertRaises(HELPER.Refused):
                self.admitted(env, phase=phase)
        self.assertFalse(HELPER.candidate_python_signing_context(env, "python-shipping", STAGE.INTEL_TARGET))

    def test_candidate_scope_cannot_borrow_install_notary_or_native_authority(self):
        env = self.environment()
        for field, value in (("MRK_MACOS_NATIVE_SCOPE", "tool-setup"), ("MRK_MACOS_PREPARED_RESUME", "true"),
                             ("MRK_MACOS_SAME_PACKAGE_SCOPE", HELPER.SAME_PACKAGE_PHASE),
                             ("MRK_MACOS_XCODE_SETUP_SCOPE", "companion-only"),
                             ("MRK_MACOS_PACKAGE_ROLE", "ordinary-image"),
                             *((name, "INERT NOT A CREDENTIAL") for name in
                               HELPER.INSTALLER_CREDENTIAL_VARIABLES + (HELPER.NOTARY_KEY_VARIABLE,))):
            with self.subTest(field=field), self.assertRaises(HELPER.Refused):
                self.admitted({**env, field: value})

    def test_original_push_purposes_remain_admitted(self):
        for phase in HELPER.PYTHON_PHASES:
            env = self.environment()
            env.pop("MRK_MACOS_PYTHON_SIGNING_SCOPE")
            ref = "refs/heads/verify/desktop-macos-python-runtime-signing-" + phase[len("python-"):]
            env.update(GITHUB_EVENT_NAME="push", GITHUB_REF=ref,
                       GITHUB_WORKFLOW_REF="Apdelrahman1911/mobile-release-kit/.github/workflows/desktop-macos-python-runtime-signing.yml@" + ref)
            self.assertEqual(self.admitted(env, phase=phase), Path(env["MRK_MACOS_WORK"]))
            with self.assertRaises(HELPER.Refused):
                self.admitted({**env, "GITHUB_EVENT_NAME": "workflow_dispatch"}, phase=phase)

    def test_helper_stager_and_workflow_bind_one_complete_verified_supplier(self):
        self.assertEqual(HELPER.PYTHON_SUPPLIERS, STAGE.SIGNED_ORIGINAL_SUPPLIERS)
        pins = HELPER.PYTHON_SUPPLIERS[STAGE.ARM_TARGET]
        self.assertEqual(pins, {"receiptSha256": "8560f8b2c269532649e112e606ed358a9549b50a0a5203ab69e63dba55f3283e",
                               "tarSha256": "4e2d96210af9693b13d29d32f46332673162a37e08498ec22e000d7330829935",
                               "sourceCommit": "9150d995eb3e2d789830c9e84fe4fbf8e1838e7e", "runId": "48659438823",
                               "runAttempt": "1", "artifactId": "16462243991"})
        workflow = (ROOT / ".github/workflows/macos-release-linux.yml").read_text()
        self.assertIn("run-id: '" + pins["runId"] + "'", workflow)
        self.assertIn("artifact-ids: '" + pins["artifactId"] + "'", workflow)
        self.assertEqual(STAGE.signed_python_workflow(STAGE.ARM_TARGET),
                         "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml@refs/heads/release/macos-on-linux")
        self.assertEqual(STAGE.SIGNED_ORIGINAL_SUPPLIERS[STAGE.INTEL_TARGET]["sourceCommit"],
                         "a2f7a10b4c86305f5ee65c6779ceaf6b128cd8fa")

    def test_actual_receipt_parser_rejects_foreign_and_historical_arm_signer(self):
        for target in (STAGE.ARM_TARGET, STAGE.INTEL_TARGET):
            fixture = FIXTURES.signed_fixture_data(target)
            parser = FIXTURES.TOOL
            with patch.object(parser, "SIGNED_ORIGINAL_SUPPLIERS", {target: fixture.nomination}):
                def parse(body):
                    options = SimpleNamespace(target=target, **fixture.options)
                    options.expected_signing_receipt = parser.digest(body)
                    return parser.signed_python_receipt(body, fixture.signed, options, fixture.original,
                        fixture.original_receipt, fixture.producer, fixture.service, fixture.empty)
                self.assertEqual(parse(fixture.body)["signer"]["workflow"], STAGE.signed_python_workflow(target))
                for workflow in (STAGE.signed_python_workflow(target).replace("Apdelrahman1911", "foreign"),
                                 STAGE.signed_python_workflow(STAGE.INTEL_TARGET if target == STAGE.ARM_TARGET else STAGE.ARM_TARGET)):
                    value = json.loads(fixture.body); value["signer"]["workflow"] = workflow
                    with self.subTest(target=target, workflow=workflow), self.assertRaises(parser.Refused):
                        parse(parser.canonical(value) + b"\n")


if __name__ == "__main__":
    unittest.main()
