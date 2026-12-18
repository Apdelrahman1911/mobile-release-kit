from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mobile_release.stores import _play_state_journal_path

from .workflow_harness import evaluate_condition, load_workflow, step_by_id


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
TEMPLATES = ROOT / "templates" / "workflows"
README = ROOT / "README.md"
LIFECYCLE = ROOT / "docs" / "lifecycle.md"
INTEGRATION = ROOT / "docs" / "integration.md"
CLI = ROOT / "src" / "mobile_release" / "cli.py"
PREFLIGHT_SOURCE = ROOT / "src" / "mobile_release" / "preflight.py"
CREDENTIAL_SOURCE = ROOT / "src" / "mobile_release" / "credentials.py"

REUSABLE = {
    "preflight": WORKFLOWS / "reusable-preflight.yml",
    "candidate": WORKFLOWS / "reusable-candidate.yml",
    "external-testing": WORKFLOWS / "reusable-external-testing.yml",
    "production-submit": WORKFLOWS / "reusable-production-submit.yml",
}
SHARED_CI = WORKFLOWS / "ci.yml"

CALLERS = {
    "preflight": TEMPLATES / "mobile-preflight.yml",
    "candidate": TEMPLATES / "mobile-candidate.yml",
    "external-testing": TEMPLATES / "mobile-external-testing.yml",
    "production-submit": TEMPLATES / "mobile-production-submit.yml",
}

MUTATING = ("candidate", "external-testing", "production-submit")
PROMOTION_ONLY = ("external-testing", "production-submit")
VERSION_ALLOCATION_SECRETS = {
    "version_allocation_app_id": "${{ secrets.MOBILE_RELEASE_VERSION_APP_ID }}",
    "version_allocation_app_private_key": "${{ secrets.MOBILE_RELEASE_VERSION_APP_PRIVATE_KEY }}",
}
PLAY_RECOVERY_SECRETS = {
    "MOBILE_RELEASE_PLAY_SERVICE_ACCOUNT_JSON_BASE64",
    "MOBILE_RELEASE_PLAY_EDIT_RECOVERY_KEY_BASE64",
}
ENVIRONMENT_SECRETS = {
    "candidate": {
        "MOBILE_RELEASE_ANDROID_GOOGLE_SERVICES_JSON_BASE64",
        "MOBILE_RELEASE_ANDROID_KEYSTORE_BASE64",
        "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD",
        "MOBILE_RELEASE_ANDROID_KEY_PASSWORD",
        "MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_BASE64",
        "MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_PASSWORD",
        "MOBILE_RELEASE_APPLE_PROVISIONING_PROFILE_BASE64",
        "MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64",
        "MOBILE_RELEASE_IOS_GOOGLE_SERVICE_INFO_PLIST_BASE64",
        "MOBILE_RELEASE_PROJECT_READ_TOKEN",
        *PLAY_RECOVERY_SECRETS,
    },
    "external-testing": {
        "MOBILE_RELEASE_OPERATION_COMMITMENT_KEY_BASE64",
        "MOBILE_RELEASE_APPLE_DEMO_ACCOUNT_PASSWORD",
        "MOBILE_RELEASE_APPLE_DEMO_ACCOUNT_USERNAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_EMAIL",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_FIRST_NAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_LAST_NAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_PHONE",
        "MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64",
    },
    "production-submit": {
        "MOBILE_RELEASE_OPERATION_COMMITMENT_KEY_BASE64",
        "MOBILE_RELEASE_APPLE_DEMO_ACCOUNT_PASSWORD",
        "MOBILE_RELEASE_APPLE_DEMO_ACCOUNT_USERNAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_EMAIL",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_FIRST_NAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_LAST_NAME",
        "MOBILE_RELEASE_APPLE_REVIEW_CONTACT_PHONE",
        "MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64",
    },
}
FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
USES_LINE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def job_block(text: str, job: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        text,
    )
    if match is None:
        raise AssertionError(f"workflow job is missing: {job}")
    return match.group(1)


def workflow_uses(text: str) -> list[str]:
    return USES_LINE.findall(text)


def external_uses_reference_is_immutable(reference: str) -> bool:
    if reference.startswith("./") or reference.startswith("docker://"):
        return True
    if "@" not in reference:
        return False
    revision = reference.rsplit("@", 1)[1]
    return bool(FULL_SHA.fullmatch(revision))


class ReusableWorkflowContractTests(unittest.TestCase):
    def test_required_reusable_workflows_exist(self) -> None:
        for name, path in REUSABLE.items():
            with self.subTest(workflow=name):
                self.assertTrue(path.is_file(), f"missing {path.relative_to(ROOT)}")

    def test_reusable_workflows_are_call_only(self) -> None:
        for name, path in REUSABLE.items():
            text = read(path)
            with self.subTest(workflow=name):
                self.assertRegex(text, r"(?m)^\s*workflow_call\s*:")
                self.assertNotRegex(text, r"(?m)^\s*(push|pull_request|schedule)\s*:")

    def test_all_external_actions_are_pinned_to_full_sha(self) -> None:
        for path in (*REUSABLE.values(), SHARED_CI):
            for reference in workflow_uses(read(path)):
                with self.subTest(workflow=path.name, reference=reference):
                    self.assertTrue(
                        external_uses_reference_is_immutable(reference),
                        f"{path.relative_to(ROOT)} has mutable/unversioned uses: {reference}",
                    )

    def test_linux_runners_are_version_pinned(self) -> None:
        for path in (*REUSABLE.values(), SHARED_CI):
            runners = re.findall(r"(?m)^\s*runs-on:\s*(ubuntu-[^\s#]+)", read(path))
            with self.subTest(workflow=path.name):
                self.assertTrue(runners)
                self.assertEqual({"ubuntu-24.04"}, set(runners))

    def test_every_reusable_job_aborts_steps_when_runner_reports_self_hosted(self) -> None:
        declaration = "MOBILE_RELEASE_RUNNER_ENVIRONMENT: ${{ runner.environment }}"
        assertion = '[[ "$MOBILE_RELEASE_RUNNER_ENVIRONMENT" == "github-hosted" ]]'
        for name, path in REUSABLE.items():
            text = read(path)
            jobs = len(re.findall(r"(?m)^\s+runs-on:\s*", text))
            with self.subTest(workflow=name):
                self.assertGreaterEqual(jobs, 3)
                self.assertEqual(jobs, text.count(declaration))
                self.assertEqual(jobs, text.count(assertion))

    def test_invalid_direct_platform_inputs_fail_in_an_unconditional_job(self) -> None:
        allowed = {
            "preflight": "^(android|ios|both)$",
            "candidate": "^(android|ios|both)$",
            "external-testing": "^(android|ios|both)$",
            "production-submit": "^(android|ios)$",
        }
        for name, pattern in allowed.items():
            text = read(REUSABLE[name])
            gate = job_block(text, "validate-platform")
            with self.subTest(workflow=name):
                self.assertNotRegex(gate, r"(?m)^\s+if:")
                self.assertIn("permissions: {}", gate)
                self.assertIn(pattern, gate)
                self.assertEqual(3 if name == "candidate" else 2, text.count("needs: validate-platform"))

    def test_no_workflow_inherits_all_secrets(self) -> None:
        for path in REUSABLE.values():
            with self.subTest(workflow=path.name):
                self.assertNotRegex(read(path), r"(?i)secrets\s*:\s*inherit")

    def test_preflight_is_secretless_and_has_no_environment(self) -> None:
        text = read(REUSABLE["preflight"])
        self.assertNotRegex(text, r"(?m)^\s*environment\s*:")
        self.assertNotIn("secrets:", text)
        self.assertNotIn("MOBILE_RELEASE_ANDROID_KEYSTORE", text)
        self.assertNotIn("MOBILE_RELEASE_APPLE_DISTRIBUTION_P12", text)
        self.assertNotIn("MOBILE_RELEASE_ASC_PRIVATE_KEY", text)

    def test_public_preflight_defers_only_explicit_private_dependency_builds(self) -> None:
        text = read(REUSABLE["preflight"])
        self.assertEqual(
            2,
            text.count("jq -e '.source.projectReadTokenRequired == true'"),
        )
        self.assertEqual(2, text.count("build_flag=--run-builds"))
        self.assertEqual(2, text.count("build_flag=--skip-builds"))
        for platform in ("android", "ios"):
            job = load_workflow(REUSABLE["preflight"])["jobs"][platform]
            run = next(step["run"] for step in job["steps"] if step["name"].startswith("Run credential-free"))
            self.assertIn(f"python -P -m mobile_release.workflow write-deferred-report --app-root . --platform {platform}", run)
            self.assertNotIn("mkdir", run)
            self.assertNotIn("jq -n", run)
            self.assertLess(run.index("build_flag=--skip-builds"), run.index("write-deferred-report"))
            self.assertLess(run.index("write-deferred-report"), run.index("python -P -m mobile_release preflight"))
        self.assertEqual(2, text.count("credentialed build validation will run"))

    def test_mutations_share_non_cancelling_concurrency(self) -> None:
        for name in MUTATING:
            text = read(REUSABLE[name])
            with self.subTest(workflow=name):
                self.assertIn("mobile-release-store-mutations", text)
                self.assertRegex(text, r"(?i)cancel-in-progress\s*:\s*false")

    def test_mutations_use_only_fixed_environments(self) -> None:
        expected = {
            "candidate": "mobile-candidate",
            "external-testing": "mobile-external-testing",
            "production-submit": "mobile-production",
        }
        allowed = set(expected.values())
        for name, environment in expected.items():
            text = read(REUSABLE[name])
            with self.subTest(workflow=name):
                actual = set(re.findall(r"(?m)^\s*environment:\s*([^\s#]+)", text))
                self.assertEqual({environment}, actual)
                self.assertLessEqual(actual, allowed)

    def test_workflow_authority_is_bound_to_the_resolved_reusable_workflow(self) -> None:
        for name, path in REUSABLE.items():
            text = read(path)
            with self.subTest(workflow=name):
                self.assertIn("job.workflow_repository", text)
                self.assertIn("job.workflow_sha", text)
                self.assertIn("job.workflow_ref", text)
                self.assertIn("repository: ${{ job.workflow_repository }}", text)
                self.assertIn("ref: ${{ job.workflow_sha }}", text)
                self.assertIn(
                    f'$MOBILE_RELEASE_WORKFLOW_REPOSITORY/.github/workflows/reusable-{name}.yml@',
                    text,
                )
                self.assertIn('MOBILE_RELEASE_SOURCE_SHA" == "$MOBILE_RELEASE_CALLER_SHA', text)
                self.assertNotRegex(text, r"(?m)^\s*repository:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\s*$")

    def test_configuration_path_is_fixed(self) -> None:
        for name, path in REUSABLE.items():
            text = read(path)
            with self.subTest(workflow=name):
                self.assertIn("release/mobile-release.json", text)
                self.assertNotRegex(text, r"(?m)^\s+config_path\s*:")

    def test_shared_ci_is_credential_free(self) -> None:
        from .test_ci_verification import ci_module, controller_module, coordinator_shell, fixture_paths

        text = read(SHARED_CI)
        self.assertNotIn("secrets.", text)
        self.assertNotRegex(text, r"(?m)^\s*environment\s*:")
        workflow = load_workflow(SHARED_CI)
        for platform, job, scope in (("linux", "test-linux", None), ("macos", "test-native-profiles", "native-python"),
                                     ("macos", "test-native-support", "native-support")):
            self.assertEqual(workflow["jobs"][job]["steps"][-1]["run"], coordinator_shell(platform, scope=scope))
        controller = controller_module()
        paths = fixture_paths(controller)
        catalog = controller.catalog(paths, "linux", deadline=12345.0)
        gates = {step.id: step for step in catalog}
        self.assertEqual(len(gates), len(catalog))
        python = gates["python-full"]
        self.assertEqual(python.argv[:6], (str(paths.source_python), "-I", "-B", str(paths.checks), "--check", "python-full"))
        self.assertEqual(dict(python.env)["MOBILE_RELEASE_REQUIRE_RUBY_CONTRACTS"], "1")
        self.assertEqual(dict(python.env)["FASTLANE_SKIP_UPDATE_CHECK"], "true")
        ruby = {Path(step.argv[len(paths.bundle) + 2]).name for step in catalog if step.id.startswith("ruby-")}
        self.assertEqual(ruby, {
            "test_metadata_image_catalog.rb", "test_local_store_intent.rb", "test_local_store_execution_runtime.rb",
            "test_fastlane_support.rb", "test_play_store.rb", "test_play_lanes.rb", "test_apple_store.rb",
            "test_apple_lanes.rb", "test_apple_production.rb", "test_apple_production_lane.rb",
            "test_apple_asset_upload.rb", "test_ios_upload_validation.rb", "test_android_upload_validation.rb",
            "test_native_upload_validation.rb", "test_native_signal_observation.rb",
            "test_native_process_spawn.rb", "test_native_upload_process.rb", "test_installed_ruby_capture.rb",
            "test_workflow_yaml.rb", "test_supply_wif.rb",
            "test_store_document.rb", "test_store_lane_lifetime.rb", "test_store_lane_nested_validation.rb",
            "test_store_lane_resources.rb", "test_store_lane_runtime.rb",
        })
        self.assertEqual(gates["fastfile"].argv, (*paths.bundle, "exec", str(paths.ruby),
                                              str(ROOT / "fastlane/run_lane.rb"), "--validate"))
        lock = json.loads(read(ROOT / ".github/verification-tools.json"))
        self.assertEqual(lock["actionlint"]["version"], "1.7.12")
        self.assertEqual(lock["actionlint"]["sha256"], "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8")
        lint = gates["actionlint"].argv
        self.assertEqual(lint[:6], (str(paths.inputs / "actionlint/actionlint"), "-no-color", "-ignore",
                                  'property "workflow_(repository|sha|ref)" is not defined in object type',
                                  "-config-file", str(ROOT / ".github/actionlint.yaml")))
        self.assertEqual(gates["actionlint"].cwd, ROOT)
        self.assertEqual(lint[6:], tuple(map(str, sorted(WORKFLOWS.glob("*.yml")) + sorted(TEMPLATES.glob("*.yml")))))
        build = gates["wheel-build"]
        self.assertEqual(build.argv, (str(paths.source_python), "-I", "-B", "-m", "pip", "wheel", "--no-index",
                                     "--find-links", str(paths.inputs / "python"), "--no-deps", "--wheel-dir",
                                     str(paths.work / "wheels"), str(paths.work / "wheel-build")))
        self.assertNotIn("PIP_NO_BUILD_ISOLATION", dict(build.env))
        smoke = gates["wheel-smoke"]
        self.assertEqual(smoke.argv[:6], (str(paths.wheel_python), "-I", "-B", str(paths.checks), "--check", "wheel-smoke"))
        self.assertEqual(smoke.argv[smoke.argv.index("--wheel") + 1], str(paths.wheel))
        self.assertEqual(smoke.parser, "check")
        self.assertFalse(smoke.cwd.is_relative_to(ROOT))
        ids = [step.id for step in catalog]
        self.assertLess(ids.index("wheel-build"), ids.index("wheel-inspect"))
        self.assertLess(ids.index("wheel-inspect"), ids.index("wheel-install"))
        self.assertLess(ids.index("wheel-install"), ids.index("wheel-smoke"))
        checks = ci_module("ci_checks")
        self.assertEqual(checks.TOOLING_REPOSITORY, "example/mobile-release-kit")
        self.assertEqual(checks.TOOLING_SHA, "1" * 40)
        self.assertEqual(set(checks.TOOLING_FILES), {
            "Gemfile", "Gemfile.lock", "fastlane/Fastfile", "fastlane/play_store.rb", "fastlane/apple_store.rb",
            "fastlane/apple_provisioning.rb", "fastlane/apple_provisioning_bundle_registration.rb",
            "fastlane/apple_provisioning_bundle_read.rb", "fastlane/apple_provisioning_profile_read.rb",
            "fastlane/apple_provisioning_p12.rb", "fastlane/apple_provisioning_p12_assemble.rb",
            "fastlane/apple_provisioning_signing.rb", "fastlane/apple_provisioning_certificate_issuance.rb",
            "fastlane/apple_distribution_key.rb", "fastlane/apple_distribution_key_verify.rb",
            "fastlane/apple_distribution_certificate_policy.rb", "fastlane/apple_distribution_certificate_prepare.rb",
            "fastlane/apple_distribution_certificate_verify.rb", "fastlane/apple_store_versions.rb",
            "fastlane/android_store_versions.rb", "fastlane/play_edit_recovery.rb",
            "fastlane/apple_production.rb", "fastlane/apple_asset_upload.rb", "fastlane/apple_create_retry.rb",
            "fastlane/ios_upload_validation.rb", "fastlane/android_upload_validation.rb", "fastlane/native_upload_validation.rb",
            "fastlane/native_process_spawn.rb", "fastlane/native_upload_process.rb",
            "fastlane/store_document.rb", "fastlane/store_lane_lifetime.rb",
            "fastlane/store_lane_resources.rb", "fastlane/store_lane_runtime.rb",
            "fastlane/store_lane_fastlane_bridges.rb",
            "fastlane/release_support.rb", "fastlane/run_lane.rb", "schemas/project.schema.json", "schemas/candidate.schema.json",
            "schemas/receipt.schema.json", "schemas/store-operation-intent.schema.json", "templates/mobile-release.json",
            "templates/workflows/mobile-preflight.yml", "templates/workflows/mobile-candidate.yml",
            "templates/workflows/mobile-external-testing.yml", "templates/workflows/mobile-production-submit.yml",
        })

    def test_android_play_state_journals_are_retained_after_credential_cleanup(self) -> None:
        for workflow, receipt in (("candidate", "android-internal.json"), ("external-testing", "android-external.json"), ("production-submit", "android-production-draft.json")):
            job = load_workflow(REUSABLE[workflow])["jobs"]["android_store" if workflow == "candidate" else "android"]
            cleanup = step_by_id(job, "google_execute_cleanup")
            journal = _play_state_journal_path(Path(receipt)).name
            retained = [step for step in job["steps"] if step.get("with", {}).get("path") == f"app/.mobile-release/store/{journal}"]
            with self.subTest(workflow=workflow):
                self.assertEqual(1, len(retained))
                step = retained[0]
                self.assertLess(job["steps"].index(cleanup), job["steps"].index(step))
                self.assertIn("steps.google_execute_cleanup.outcome == 'success'", step["if"])
                self.assertIn("always()", step["if"])
                self.assertIn(f"hashFiles('app/.mobile-release/store/{journal}')", step["if"])
                self.assertIs(step["with"]["include-hidden-files"], True)

    def test_reusable_workflows_execute_exact_checkout_without_package_install(self) -> None:
        forbidden = (
            "pip install",
            "python -m pip",
            "pipx install",
            "poetry install",
            "uv pip",
            "uv sync",
            "cache: pip",
        )
        for name, path in REUSABLE.items():
            text = read(path)
            with self.subTest(workflow=name):
                self.assertIn("PYTHONPATH: ${{ github.workspace }}/tooling/src", text)
                for command in forbidden:
                    self.assertNotIn(command, text)

    def test_store_workflows_disable_fastlane_update_network_checks(self) -> None:
        for name in MUTATING:
            text = read(REUSABLE[name])
            with self.subTest(workflow=name):
                self.assertIn("FASTLANE_SKIP_UPDATE_CHECK: 'true'", text)
                self.assertIn("FASTLANE_OPT_OUT_USAGE: 'true'", text)

    def test_promotions_cannot_build_or_receive_signing_material(self) -> None:
        forbidden = (
            "gradlew",
            "assembleRelease",
            "bundleRelease",
            "xcodebuild archive",
            "MOBILE_RELEASE_ANDROID_KEYSTORE_BASE64",
            "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD",
            "MOBILE_RELEASE_ANDROID_KEY_PASSWORD",
            "MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_BASE64",
            "MOBILE_RELEASE_APPLE_DISTRIBUTION_P12_PASSWORD",
            "MOBILE_RELEASE_APPLE_PROVISIONING_PROFILE_BASE64",
        )
        for name in PROMOTION_ONLY:
            text = read(REUSABLE[name])
            for token in forbidden:
                with self.subTest(workflow=name, forbidden=token):
                    self.assertNotIn(token, text)

    def test_promotions_download_evidence_not_candidate_binaries(self) -> None:
        for name in PROMOTION_ONLY:
            text = read(REUSABLE[name])
            with self.subTest(workflow=name):
                self.assertIn("mobile_release.workflow", text)
                self.assertIn("--candidate-run-id", text)
                self.assertIn(".mobile-release/input/candidate/candidate-manifest.json", text)
                self.assertNotIn("candidate-binaries", text)
                self.assertNotIn("app-release.aab", text)
                self.assertNotIn("app.ipa", text)

    def test_prior_evidence_attestations_bind_workflow_and_tooling_digest(self) -> None:
        helper = read(ROOT / "src/mobile_release/workflow.py")
        for flag in ("--signer-workflow", "--signer-digest", "--source-digest", "--source-ref", "--deny-self-hosted-runners"):
            self.assertIn(flag, helper)
        for name in PROMOTION_ONLY:
            for platform in ("android", "ios"):
                job = load_workflow(REUSABLE[name])["jobs"][platform]
                resolve = step_by_id(job, "resolve")
                self.assertIn("python -P -m mobile_release.workflow", resolve["run"])
                self.assertLess(job["steps"].index(resolve), job["steps"].index(step_by_id(job, "prepare")))
                self.assertEqual("${{ github.token }}", resolve["env"]["GH_TOKEN"])

    def test_predecessors_use_authenticated_producer_attempts_not_run_success(self) -> None:
        helper = read(ROOT / "src/mobile_release/workflow.py")
        self.assertIn("/attempts/{attempt}", helper)
        self.assertIn("/attempts/{authority['attempt']}/jobs", helper)
        self.assertIn("runInvocationURI", helper)
        self.assertIn('type(job.get("run_attempt")) is int', helper)
        self.assertIn('job["run_attempt"] == authority["attempt"]', helper)
        self.assertIn('result.get("event") == "workflow_dispatch"', helper)
        self.assertIn('result.get("path") == authority["callerPath"]', helper)
        for name in PROMOTION_ONLY:
            text = read(REUSABLE[name])
            self.assertNotIn('.conclusion == "success"', text)
            self.assertNotIn('.run_attempt == $attempt', text)
            for platform in ("android", "ios"):
                self.assertIn(f"inputs.candidate_{platform}_run_id", text)
        # Behavioral fake-API cases cover job/attempt/certificate mismatches;
        # the workflows must reach that helper rather than inline jq guesses.

    def test_release_evidence_uses_the_audited_provenance_action(self) -> None:
        expected = (
            "actions/attest-build-provenance@"
            "4d101475d8b20a2381f78447822ac1eab6504dd8"
        )
        for name in MUTATING:
            text = read(REUSABLE[name])
            with self.subTest(workflow=name):
                self.assertIn(expected, text)
                self.assertNotIn("uses: actions/attest@", text)

    def test_production_resolves_original_source_before_staging_or_store_execution(self) -> None:
        for platform in ("android", "ios"):
            job = load_workflow(REUSABLE["production-submit"])["jobs"][platform]
            checkout = next(step for step in job["steps"] if step.get("with", {}).get("path") == "app")
            self.assertEqual("${{ steps.resolve.outputs.source_sha }}", checkout["with"]["ref"])
            self.assertEqual(0, checkout["with"]["fetch-depth"])
            stage = next(step for step in job["steps"] if "mobile_release.workflow stage" in step.get("run", ""))
            self.assertIn('git -C app rev-parse HEAD', stage["run"])
            self.assertIn("git -C app rev-parse 'HEAD^{tree}'", stage["run"])
            self.assertLess(job["steps"].index(stage), job["steps"].index(step_by_id(job, "prepare")))
            self.assertNotIn("GITHUB_SHA=", read(REUSABLE["production-submit"]))

    def test_candidate_uses_verified_bundletool_and_one_ephemeral_ios_signing_owner(self) -> None:
        text = read(REUSABLE["candidate"])
        self.assertIn("BUNDLETOOL_VERSION: 1.18.3", text)
        self.assertIn("a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29", text)
        self.assertIn("sha256sum --check --status", text)
        self.assertNotIn("security import", text)
        self.assertNotIn("security create-keychain", text)
        self.assertNotIn("base64 --decode", text)
        build = load_workflow(REUSABLE["candidate"])["jobs"]["ios_build"]
        signing = [step for step in build["steps"] if "--signing" in step.get("run", "")]
        self.assertEqual(1, len(signing))
        self.assertIn("--run-builds", signing[0]["run"])
        self.assertIn("--platform ios", signing[0]["run"])
        self.assertIn("def _temporary_apple_signing_environment", read(CREDENTIAL_SOURCE))

    def test_actual_consumer_toolchains_are_pinned(self) -> None:
        for name, path in REUSABLE.items():
            text = read(path)
            document = load_workflow(path)
            for key, job in document["jobs"].items():
                runs_on = str(job["runs-on"])
                if runs_on == "macos-26" or "'macos-26'" in runs_on:
                    with self.subTest(workflow=name, job=key, tool="xcode"):
                        scripts = "\n".join(step.get("run", "") for step in job["steps"])
                        self.assertEqual("/Applications/Xcode_26.3.app/Contents/Developer", job["env"]["DEVELOPER_DIR"])
                        self.assertIn('== "Xcode 26.3"', scripts)
                        self.assertIn('== "Build version 17C529"', scripts)
                if (name, key) in {
                    ("external-testing", "ios"),
                    ("production-submit", "ios"),
                    ("candidate", "ios_online"),
                    ("candidate", "version_reserve"),
                }:
                    with self.subTest(workflow=name, job=key, tool="ubuntu"):
                        scripts = "\n".join(step.get("run", "") for step in job["steps"])
                        self.assertEqual("ubuntu-24.04", runs_on)
                        self.assertNotIn("xcodebuild", scripts)
                        self.assertNotIn("DEVELOPER_DIR", job.get("env", {}))
            if name in ("preflight", "candidate"):
                self.assertIn("XCODEGEN_VERSION: 2.45.4", text)
                self.assertIn("090ec29491aad50aec10631bf6e62253fed733c50f3aab0f5ffc86bc170bdbef", text)
                java = [step["with"]["java-version"] for job in document["jobs"].values() for step in job["steps"] if "actions/setup-java@" in step.get("uses", "")]
                self.assertGreaterEqual(len(java), 2)
                self.assertEqual({"21"}, set(java))
        for path in (*REUSABLE.values(), SHARED_CI):
            ruby = [step["with"]["ruby-version"] for job in load_workflow(path)["jobs"].values() for step in job["steps"] if "ruby/setup-ruby@" in step.get("uses", "")]
            if ruby:
                self.assertEqual({"3.3.12"}, set(ruby))

    def test_android_project_build_cannot_inherit_google_play_adc(self) -> None:
        text = read(REUSABLE["candidate"])
        online = job_block(text, "android_online")
        build = job_block(text, "android_build")
        store = job_block(text, "android_store")
        self.assertIn("Authenticate to Google Play for non-publishing online gate", online)
        self.assertIn("Remove online-gate Google Play credentials", online)
        jobs = load_workflow(REUSABLE["candidate"])["jobs"]
        self.assertIn("android_online", jobs["android_build"]["needs"])
        self.assertIn("android_build", jobs["android_store"]["needs"])
        self.assertIn("Build, sign, and validate Android candidate without Store authority", build)
        for token in ("id-token: write", "google-github-actions/auth@", "GOOGLE_APPLICATION_CREDENTIALS", "MOBILE_RELEASE_GOOGLE_WIF_PROVIDER", "--execute-store"):
            self.assertNotIn(token, build)
        self.assertIn("Authenticate to Google Play for execute", store)
        self.assertIn("--execute-store", store)
        self.assertNotIn("--run-builds", store)
        self.assertNotIn("./gradlew", store)
        self.assertIn("cache-disabled: true", text)

    def test_google_adc_is_removed_before_non_store_postprocessing(self) -> None:
        for stage in MUTATING:
            job = load_workflow(REUSABLE[stage])["jobs"]["android_store" if stage == "candidate" else "android"]
            for phase, consumer in (("prepare", "prepare"), ("execute", "execute")):
                with self.subTest(workflow=stage, phase=phase):
                    cleanup = step_by_id(job, f"google_{phase}_cleanup")
                    self.assertLess(job["steps"].index(step_by_id(job, consumer)), job["steps"].index(cleanup))
                    self.assertIn("always()", cleanup["if"])
                    self.assertIn(f"steps.google_{phase}_auth.outputs.credentials_file_path", cleanup["if"])
                    self.assertIn('rm -f -- "$MOBILE_RELEASE_GOOGLE_ADC_PATH"', cleanup["run"])
                    self.assertIn('[[ ! -e "$MOBILE_RELEASE_GOOGLE_ADC_PATH" && ! -L "$MOBILE_RELEASE_GOOGLE_ADC_PATH" ]]', cleanup["run"])

    def test_every_generated_google_adc_is_restricted_before_use(self) -> None:
        jobs = [(load_workflow(REUSABLE[stage])["jobs"]["android_store" if stage == "candidate" else "android"], ("prepare", "execute")) for stage in MUTATING]
        jobs.append((load_workflow(REUSABLE["candidate"])["jobs"]["android_online"], ("online",)))
        for job, phases in jobs:
            for phase in phases:
                auth = step_by_id(job, f"google_{phase}_auth")
                consumer = next(step for step in job["steps"] if ("--online" in step.get("run", "") if phase == "online" else step.get("id") == phase))
                between = job["steps"][job["steps"].index(auth) + 1 : job["steps"].index(consumer)]
                restrictions = [step for step in between if 'chmod 600 -- "$MOBILE_RELEASE_GOOGLE_ADC_PATH"' in step.get("run", "")]
                self.assertEqual(1, len(restrictions))
                restricted = restrictions[0]
                self.assertIn(f"steps.google_{phase}_auth.outputs.credentials_file_path", restricted["env"]["MOBILE_RELEASE_GOOGLE_ADC_PATH"])
                for fragment in ('[[ -f "$MOBILE_RELEASE_GOOGLE_ADC_PATH"', '! -L "$MOBILE_RELEASE_GOOGLE_ADC_PATH"', "stat -c '%a'", '"$GITHUB_WORKSPACE"/*|"$RUNNER_TEMP"/*'):
                    self.assertIn(fragment, restricted["run"])

    def test_candidate_store_credentials_cannot_reenter_project_code(self) -> None:
        candidate = read(REUSABLE["candidate"])
        for platform, window in (
            ("android-online", job_block(candidate, "android_online")),
            ("android-store", job_block(candidate, "android_store")),
            ("ios-online", job_block(candidate, "ios_online")),
            ("ios-store", job_block(candidate, "ios_store")),
        ):
            with self.subTest(platform=platform):
                self.assertNotIn("./gradlew", window)
                self.assertNotIn("--run-builds", window)
                self.assertNotIn("prepareCommand", window)
                self.assertNotIn("projectChecks", window)

        for platform, window in (
            ("android", job_block(candidate, "android_build")),
            ("ios", job_block(candidate, "ios_build")),
        ):
            with self.subTest(platform=f"{platform}-build"):
                self.assertIn("--run-builds", window)
                self.assertNotIn("id-token: write", window)
                self.assertNotIn("MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64", window)
                self.assertNotIn("google-github-actions/auth@", window)
                self.assertNotIn("--execute-store", window)

        tree = ast.parse(read(CLI))
        policy = next(
            node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_require_ci_policy"
        )
        direct_calls = {
            node.func.id
            for node in ast.walk(policy)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertEqual(
            {"ValidationError", "doctor", "metadata_findings"},
            direct_calls,
            "mutation-time CI policy must stay static and must not execute application code",
        )

    def test_online_preflight_returns_before_any_project_or_build_execution(self) -> None:
        tree = ast.parse(read(PREFLIGHT_SOURCE))

        def only(nodes, role):
            self.assertEqual(1, len(nodes), role)
            return nodes[0]

        def is_call(node, name):
            if not isinstance(node, ast.Call):
                return False
            target = node.func
            return (isinstance(target, ast.Name) and target.id == name or
                    isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and
                    f"{target.value.id}.{target.attr}" == name)

        def calls(node, name):
            return [child for child in ast.walk(node) if is_call(child, name)]

        online_test = ast.dump(ast.parse('mode == "online"', mode="eval").body)

        def online_guard(node):
            return isinstance(node, ast.If) and ast.dump(node.test) == online_test

        functions = {
            name: only([node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name], name)
            for name in ("preflight", "_preflight")
        }
        wrapper, implementation = functions["preflight"], functions["_preflight"]
        forbidden = ("run_project_checks", "effective_identity_findings", "validate_signing_material",
                     "materialize_build_inputs", "run_android_build", "run_ios_build",
                     "local_signing_lease", "invocation.project")

        # Online delegates inside the original custody, before any project or
        # signing admission. Inspect this public route as well as its callee.
        custody = only([node for node in ast.walk(wrapper) if isinstance(node, ast.With) and
                        any(is_call(item.context_expr, "invocation_custody") for item in node.items)],
                       "public invocation custody")
        custody_name = only([item.optional_vars for item in custody.items
                             if is_call(item.context_expr, "invocation_custody")], "original invocation binding")
        self.assertIsInstance(custody_name, ast.Name)
        self.assertEqual("invocation", custody_name.id)
        entry = only([node for node in custody.body if online_guard(node)], "public online branch")
        delegation = only(entry.body, "unconditional public online delegation")
        self.assertIsInstance(delegation, ast.Return)
        self.assertTrue(is_call(delegation.value, "_preflight"))
        original = only([item.value for item in delegation.value.keywords if item.arg == "invocation"],
                        "delegated original invocation")
        self.assertIsInstance(original, ast.Name)
        self.assertEqual("invocation", original.id)
        for name in forbidden:
            admissions = calls(wrapper, name)
            if name in ("invocation.project", "local_signing_lease"):
                self.assertTrue(admissions, name)
            for call in admissions:
                owner = only([node for node in custody.body if call in ast.walk(node)], name)
                self.assertLess(custody.body.index(entry), custody.body.index(owner), name)

        guards = [node for node in implementation.body if online_guard(node)]
        project_checks = [call for call in calls(implementation, "run_project_checks") if len(call.args) > 1 and
                          isinstance(call.args[1], ast.Constant) and call.args[1].value == "preflight"]
        self.assertTrue(project_checks, "actual preflight project checks")
        project_gate = only([node for node in guards if any(call in ast.walk(statement)
                             for statement in node.orelse for call in project_checks)], "online project-check bypass")
        local_gate = only([node for node in implementation.body if isinstance(node, ast.If)
                           and ast.unparse(node.test) == "scope == 'local-project'"], "offline local-project branch")
        self.assertIsInstance(local_gate.body[-1], ast.Return)
        scope_check = only(calls(implementation, "_preflight_scope"), "local-project admission")
        self.assertIn(scope_check, [node.value for node in implementation.body[:implementation.body.index(local_gate)]
                                    if isinstance(node, ast.Expr)])
        self.assertEqual(set(project_checks), set(calls(local_gate, "run_project_checks")) |
                         {call for statement in project_gate.orelse for call in calls(statement, "run_project_checks")})

        from mobile_release.errors import ValidationError
        from mobile_release.preflight import preflight

        with self.assertRaisesRegex(ValidationError, "local project checks require offline Android"):
            preflight(None, mode="online", platforms=("android",), run_builds=False, scope="local-project")

        # The prerequisite-only online branch has conditional returns too.
        # Only the actual query branch's direct tail return blocks all fallthrough.
        self.assertEqual(1, len(calls(implementation, "online_preflight_findings")))
        query_gate = only([node for node in guards if calls(node, "online_preflight_findings")],
                          "actual online query branch")
        online_return = query_gate.body[-1]
        self.assertIsInstance(online_return, ast.Return)
        self.assertIsInstance(online_return.value, ast.Name)
        self.assertEqual("report", online_return.value.id)
        for guard in (entry, project_gate, query_gate):
            for statement in guard.body:
                for name in forbidden:
                    self.assertFalse(calls(statement, name), name)

        for name in ("effective_identity_findings", "run_android_build", "run_ios_build"):
            downstream = calls(implementation, name)
            self.assertTrue(downstream, name)
            for call in downstream:
                owner = only([node for node in implementation.body if call in ast.walk(node)], name)
                self.assertLess(implementation.body.index(query_gate), implementation.body.index(owner), name)
        build_gate = only([node for node in implementation.body if isinstance(node, ast.If) and
                           isinstance(node.test, ast.Name) and node.test.id == "run_builds" and
                           calls(node, "run_android_build") and calls(node, "run_ios_build")], "actual build loop")
        self.assertLess(implementation.body.index(query_gate), implementation.body.index(build_gate))

    def test_candidate_handoff_is_fixed_checksum_bound_and_revalidated(self) -> None:
        for platform, primary in (("android", "app-release.aab"), ("ios", "app.ipa")):
            build = load_workflow(REUSABLE["candidate"])["jobs"][f"{platform}_build"]
            store = load_workflow(REUSABLE["candidate"])["jobs"][f"{platform}_store"]
            with self.subTest(platform=platform):
                handoff = step_by_id(build, "upload_handoff")
                self.assertEqual(f"mobile-release-candidate-handoff-{platform}", handoff["with"]["name"])
                self.assertEqual(90, handoff["with"]["retention-days"])
                self.assertIn("artifact-digest", build["outputs"]["handoff_digest"])
                resolve = step_by_id(store, "resolve")
                self.assertEqual("${{ needs." + platform + "_build.outputs.handoff_digest }}", resolve["env"]["MOBILE_RELEASE_HANDOFF_DIGEST"])
                self.assertIn("--handoff-digest", resolve["run"])
                self.assertIn('[[ "$MOBILE_RELEASE_HANDOFF_DIGEST" =~ ^[0-9a-f]{64}$ ]]', resolve["run"])
                normalize = next(step for step in build["steps"] if step["name"].startswith("Normalize and checksum"))
                self.assertEqual("app", normalize["working-directory"])
                self.assertEqual("set -euo pipefail\n" +
                                 f"python -P -m mobile_release.workflow normalize-handoff --app-root . --platform {platform}",
                                 normalize["run"].strip())
                self.assertLess(build["steps"].index(normalize), build["steps"].index(handoff))
                signed = next(step for step in build["steps"] if step["name"].startswith("Build, sign, and validate"))
                self.assertLess(build["steps"].index(signed), build["steps"].index(normalize))
                self.assertIn(primary, step_by_id(store, "prepare")["run"])
                self.assertIn("--execute-store", step_by_id(store, "execute")["run"])

    def test_tooling_commit_is_rechecked_in_each_store_authenticated_python_step(self) -> None:
        jobs = (
            ("candidate", "android_online", "python -P -m mobile_release preflight"),
            ("candidate", "ios_online", "python -P -m mobile_release preflight"),
            ("candidate", "android_store", "python -P -m mobile_release ci candidate"),
            ("candidate", "ios_store", "python -P -m mobile_release ci candidate"),
            (
                "external-testing",
                "android",
                "python -P -m mobile_release ci external-testing",
            ),
            (
                "external-testing",
                "ios",
                "python -P -m mobile_release ci external-testing",
            ),
            (
                "production-submit",
                "android",
                "python -P -m mobile_release ci production-submit",
            ),
            (
                "production-submit",
                "ios",
                "python -P -m mobile_release ci production-submit",
            ),
        )
        check = '[[ "$(git -C ../tooling rev-parse HEAD)" == "$MOBILE_RELEASE_TOOLING_SHA" ]]'
        for workflow, job, command in jobs:
            body = job_block(read(REUSABLE[workflow]), job)
            mutation = body.index(command)
            step_start = body.rfind("set -euo pipefail", 0, mutation)
            with self.subTest(workflow=workflow, job=job):
                self.assertGreaterEqual(step_start, 0)
                self.assertIn(check, body[step_start:mutation])

    def test_pinned_tooling_cannot_be_shadowed_by_an_application_package(self) -> None:
        for name, path in (*REUSABLE.items(), ("ci", SHARED_CI)):
            text = read(path)
            with self.subTest(workflow=name):
                self.assertIn("PYTHONSAFEPATH: '1'", text)
                self.assertNotRegex(text, r"(?<!-P )python -m mobile_release")

        with tempfile.TemporaryDirectory() as temporary:
            cwd = Path(temporary)
            hostile = cwd / "mobile_release"
            hostile.mkdir()
            (hostile / "__init__.py").write_text(
                "raise RuntimeError('APP_PACKAGE_EXECUTED')\n", encoding="utf-8"
            )
            environ = os.environ.copy()
            environ["PYTHONPATH"] = str(ROOT / "src")
            environ["PYTHONSAFEPATH"] = "1"
            result = subprocess.run(
                [
                    sys.executable,
                    "-P",
                    "-c",
                    "import mobile_release; print(mobile_release.__file__)",
                ],
                cwd=cwd,
                env=environ,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertNotIn("APP_PACKAGE_EXECUTED", result.stderr + result.stdout)
            self.assertEqual(
                (ROOT / "src/mobile_release/__init__.py").resolve(),
                Path(result.stdout.strip()).resolve(),
            )

    def test_generated_fastlane_artifacts_never_belong_to_the_source_tree(self) -> None:
        ignored = read(ROOT / ".gitignore").splitlines()
        for relative in (
            "fastlane/report.xml",
            "fastlane/Preview.html",
            "fastlane/screenshots",
            "fastlane/test_output",
        ):
            with self.subTest(path=relative):
                self.assertFalse((ROOT / relative).exists())
        for pattern in (
            "fastlane/report.xml",
            "fastlane/Preview.html",
            "fastlane/screenshots/",
            "fastlane/test_output/",
        ):
            self.assertIn(pattern, ignored)

    def test_cheap_doctor_gate_precedes_expensive_project_tool_setup(self) -> None:
        for workflow in ("preflight", "candidate"):
            text = read(REUSABLE[workflow])
            with self.subTest(workflow=workflow, platform="android"):
                self.assertLess(text.index("Diagnose Android"), text.index("Set up Java"))
                self.assertLess(text.index("Diagnose Android"), text.index("Install pinned bundletool"))
            with self.subTest(workflow=workflow, platform="ios"):
                self.assertLess(text.index("Diagnose iOS"), text.index("Install pinned XcodeGen"))
        preflight = read(REUSABLE["preflight"])
        self.assertEqual(2, preflight.count("if: always()"))
        self.assertEqual(2, preflight.count("if-no-files-found: warn"))

    def test_every_app_writing_job_establishes_a_non_symlink_private_root(self) -> None:
        expected = {
            "preflight": {"android", "ios"},
            "candidate": {"android_online", "android_build", "android_store",
                          "ios_online", "ios_build", "ios_store"},
            "external-testing": {"android", "ios"},
            "production-submit": {"android", "ios"},
        }
        condition = "success() && (steps.resolve.outputs.mode == 'prepare' || steps.resolve.outputs.mode == 'resume')"
        script = "\n".join((
            "set -euo pipefail",
            'workspace_root="$(cd "$GITHUB_WORKSPACE" && pwd -P)"',
            'app_root="$(cd app && pwd -P)"',
            '[[ ! -L app && "$app_root" == "$workspace_root/app" ]]',
            'python -P -m mobile_release.workflow prepare-app-private --app-root "$app_root" --role empty-root',
        ))
        for workflow, names in expected.items():
            jobs = load_workflow(REUSABLE[workflow])["jobs"]
            app_jobs = {key for key, job in jobs.items()
                        if any(step.get("with", {}).get("path") == "app" for step in job["steps"])}
            if workflow == "candidate":
                # The version-only job reads the checkout and calls fixed
                # tooling. It does not write the app's private workflow area.
                app_jobs.remove("version_reserve")
                version_steps = jobs["version_reserve"]["steps"]
                self.assertIn('[[ "$MOBILE_RELEASE_SOURCE_SHA" == "$MOBILE_RELEASE_CALLER_SHA" ]]', version_steps[0]["run"])
                self.assertEqual([
                    "python -P -m mobile_release.version_hosted reserve",
                    "python -P -m mobile_release.version_hosted bind-version-tag",
                    "python -P -m mobile_release.version_hosted_play_recovery cleanup",
                ], [step["run"] for step in version_steps[1:] if "run" in step])
            self.assertEqual(names, app_jobs)
            for key in sorted(names):
                with self.subTest(workflow=workflow, job=key):
                    steps = jobs[key]["steps"]
                    roots = [step for step in steps if step["name"] == "Establish safe private workflow output directory"]
                    self.assertEqual(1, len(roots))
                    root = roots[0]
                    self.assertEqual(script, root["run"].strip())
                    self.assertNotIn("working-directory", root)
                    root_index = steps.index(root)
                    checkout = next(step for step in steps if step.get("with", {}).get("path") == "app")
                    tooling = next(step for step in steps if step.get("with", {}).get("path") == "tooling")
                    python = next(step for step in steps if step["name"] == "Set up Python")
                    self.assertEqual("${{ job.workflow_sha }}", tooling["with"]["ref"])
                    self.assertEqual("${{ job.workflow_repository }}", tooling["with"]["repository"])
                    for prerequisite in (checkout, tooling, python):
                        self.assertLess(steps.index(prerequisite), root_index)
                    verified = [index for index, step in enumerate(steps[:root_index])
                                if '[[ "$(git -C tooling rev-parse HEAD)" == "$MOBILE_RELEASE_TOOLING_SHA" ]]' in step.get("run", "")]
                    self.assertTrue(verified, "private setup must run only from the verified tooling checkout")
                    self.assertLess(steps.index(tooling), verified[-1])
                    staging = workflow in PROMOTION_ONLY or key.endswith("_store")
                    if staging:
                        self.assertEqual(condition, root["if"])
                        self.assertEqual(condition, checkout["if"])
                        stage = next(step for step in steps if "mobile_release.workflow stage" in step.get("run", ""))
                        self.assertEqual(condition, stage["if"])
                        self.assertLess(steps.index(step_by_id(jobs[key], "resolve")), steps.index(checkout))
                        self.assertLess(root_index, steps.index(stage))
                        for mode in ("fresh", "prepare", "resume", "complete"):
                            context = {"steps": {"resolve": {"outputs": {"mode": mode}}}}
                            self.assertEqual(mode in {"prepare", "resume"}, evaluate_condition(root["if"], context, success=True, cancelled=False))
                            self.assertFalse(evaluate_condition(root["if"], context, success=False, cancelled=False))
                    else:
                        self.assertNotIn("if", root)
                    for index, step in enumerate(steps):
                        run = step.get("run", "")
                        if (step.get("uses", "").startswith("google-github-actions/auth@") or
                                any(command in run for command in ("mobile_release doctor", "mobile_release preflight", "mobile_release ci"))):
                            self.assertLess(root_index, index)

    def test_candidate_retains_exact_manifest_bound_metadata_and_validation_report(self) -> None:
        for platform in ("android", "ios"):
            job = load_workflow(REUSABLE["candidate"])["jobs"][f"{platform}_store"]
            for identifier in ("prepare", "execute"):
                self.assertIn(f"--artifact validation-report=.mobile-release/artifacts/{platform}/validation-report.json", step_by_id(job, identifier)["run"])
            intent = step_by_id(job, "upload_intent")
            self.assertEqual("app/.mobile-release/operation", intent["with"]["path"])
            final = step_by_id(job, "upload_final")
            self.assertEqual(f"app/.mobile-release/package/candidate/{platform}", final["with"]["path"])
        helper = read(ROOT / "src/mobile_release/workflow.py")
        self.assertIn("store-metadata.zip", helper)
        self.assertNotIn("candidate-binaries", read(REUSABLE["candidate"]))

    def test_every_new_receipt_is_chain_validated_before_attestation(self) -> None:
        for stage in MUTATING:
            for platform in ("android", "ios"):
                job = load_workflow(REUSABLE[stage])["jobs"][platform + ("_store" if stage == "candidate" else "")]
                package = step_by_id(job, "package")
                attest = next(step for step in job["steps"] if step["name"] == "Attest complete final evidence and authenticated inventory")
                self.assertIn("mobile_release.workflow package-final", package["run"])
                self.assertIn(f"--evidence-dir app/.mobile-release/staging/{stage}/{platform}", package["run"])
                self.assertLess(job["steps"].index(package), job["steps"].index(attest))
                self.assertIn(f"/{stage}-receipt.json", attest["with"]["subject-path"])
                self.assertIn("/workflow-provenance.json", attest["with"]["subject-path"])
                self.assertIn("/store-receipt.json", attest["with"]["subject-path"])

    def test_local_bundletool_pin_matches_candidate_workflow(self) -> None:
        workflow = read(REUSABLE["candidate"])
        integration = read(INTEGRATION)
        version = "1.18.3"
        digest = "a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29"
        for document in (workflow, integration):
            self.assertIn(version, document)
            self.assertIn(digest, document)
        self.assertIn(
            "github.com/google/bundletool/releases/download/1.18.3/"
            "bundletool-all-1.18.3.jar",
            integration,
        )

    def test_production_has_no_automatic_public_release_setting(self) -> None:
        text = read(REUSABLE["production-submit"])
        self.assertNotRegex(text, r"(?i)automatic[_-]release\s*[:=]\s*true")
        self.assertNotRegex(text, r"(?i)(release_status|track_promote_release_status)\s*[:=]\s*completed")

    def test_expected_receipt_directories_are_explicit(self) -> None:
        for stage in MUTATING:
            for platform in ("android", "ios"):
                text = read(REUSABLE[stage])
                self.assertIn(f".mobile-release/staging/{stage}/{platform}", text)
                self.assertIn(f".mobile-release/package/{stage}/{platform}", text)


class CallerTemplateContractTests(unittest.TestCase):
    def test_required_caller_templates_exist(self) -> None:
        for name, path in CALLERS.items():
            with self.subTest(template=name):
                self.assertTrue(path.is_file(), f"missing {path.relative_to(ROOT)}")

    def test_mutating_callers_are_manual_only(self) -> None:
        for name in MUTATING:
            text = read(CALLERS[name])
            with self.subTest(template=name):
                self.assertRegex(text, r"(?m)^\s*workflow_dispatch\s*:")
                self.assertNotRegex(text, r"(?m)^\s*(push|pull_request|schedule)\s*:")

    def test_callers_do_not_inherit_secrets(self) -> None:
        for name, path in CALLERS.items():
            with self.subTest(template=path.name):
                text = read(path)
                self.assertNotRegex(text, r"(?i)secrets\s*:\s*inherit")
                actual = {key: job["secrets"] for key, job in load_workflow(path)["jobs"].items() if "secrets" in job}
                expected = {"reserve_version": VERSION_ALLOCATION_SECRETS} if name == "candidate" else {}
                self.assertEqual(expected, actual)

    def test_environment_secrets_are_not_declared_as_caller_inputs(self) -> None:
        for name in MUTATING:
            with self.subTest(workflow=name):
                workflow = load_workflow(REUSABLE[name])
                call = (workflow.get("on") or workflow["true"])["workflow_call"]
                expected = (set(VERSION_ALLOCATION_SECRETS) | {"xcode_sdk_tar_zst_url"}) if name == "candidate" else set()
                declarations = call.get("secrets", {})
                self.assertEqual(expected, set(declarations))
                self.assertTrue(all(secret["required"] is False for secret in declarations.values()))

    def test_fixed_environment_secret_matrices_are_exact_and_explicit(self) -> None:
        for name, expected in ENVIRONMENT_SECRETS.items():
            text = read(REUSABLE[name])
            actual = set(re.findall(r"secrets\.([A-Z0-9_]+)", text))
            with self.subTest(workflow=name):
                self.assertEqual(expected, actual)
                for secret in expected:
                    self.assertIn(f"{secret}: ${{{{ secrets.{secret} }}}}", text)
                if name == "candidate":
                    steps = load_workflow(REUSABLE[name])["jobs"]["version_reserve"]["steps"]
                    reserve = next(step for step in steps if step.get("run") == "python -P -m mobile_release.version_hosted reserve")
                    cleanup = next(step for step in steps if step.get("run") == "python -P -m mobile_release.version_hosted_play_recovery cleanup")
                    self.assertEqual("inputs.operation == 'recover-play-edit'", cleanup["if"])
                    for secret in PLAY_RECOVERY_SECRETS:
                        self.assertEqual(f"${{{{ (inputs.platform == 'android' || inputs.platform == 'both') && secrets.{secret} || '' }}}}",
                                         reserve["env"][secret])
                        self.assertEqual(f"${{{{ secrets.{secret} }}}}", cleanup["env"][secret])
                        self.assertEqual(2, text.count(f"secrets.{secret}"))

    def test_candidate_lint_exceptions_match_only_protected_environment_secrets(self) -> None:
        config = load_workflow(ROOT / ".github/actionlint.yaml")
        workflows = load_workflow(REUSABLE["candidate"])
        expected = ENVIRONMENT_SECRETS["candidate"]
        self.assertEqual(config["paths"], {
            ".github/workflows/reusable-candidate.yml": {
                "ignore": [
                    f'^property "{secret}" is not defined in object type'
                    for secret in sorted(name.lower() for name in expected)
                ],
            },
        })
        for name, job in workflows["jobs"].items():
            references = set(re.findall(r"(?i)secrets\.([a-z0-9_]+)", json.dumps(job)))
            if {reference.upper() for reference in references} & expected:
                with self.subTest(job=name):
                    self.assertEqual(job.get("environment"), "mobile-candidate")

    def test_templates_pin_uses_and_tooling_sha_to_same_placeholder(self) -> None:
        placeholder = "__MOBILE_RELEASE_KIT_SHA__"
        repository = "__MOBILE_RELEASE_KIT_REPOSITORY__"
        for name, path in CALLERS.items():
            text = read(path)
            with self.subTest(template=name):
                self.assertIn(f"uses: {repository}/.github/workflows/", text)
                self.assertIn(f"@{placeholder}", text)
                self.assertRegex(
                    text,
                    rf"(?m)^\s*tooling_sha\s*:\s*['\"]?{placeholder}['\"]?\s*$",
                )

    def test_callers_always_use_the_dispatched_commit_as_source(self) -> None:
        for name, path in CALLERS.items():
            with self.subTest(template=name):
                expected = "${{ inputs.desktop_source_sha || github.sha }}" if name == "preflight" else "${{ github.sha }}"
                for job in load_workflow(path)["jobs"].values():
                    self.assertEqual(expected, job["with"]["source_sha"])
                if name == "preflight":
                    gate = job_block(read(REUSABLE[name]), "validate-platform")
                    self.assertIn('[[ "$MOBILE_RELEASE_DESKTOP_SOURCE_SHA" == "$MOBILE_RELEASE_SOURCE_SHA" ]]', gate)
                    self.assertIn('[[ "$MOBILE_RELEASE_DESKTOP_SOURCE_SHA" == "$MOBILE_RELEASE_CALLER_SHA" ]]', gate)
                    self.assertIn('[[ "$MOBILE_RELEASE_DESKTOP_EXPECTED_REF" == "$MOBILE_RELEASE_CALLER_REF" ]]', gate)


class DocumentationContractTests(unittest.TestCase):
    def test_quick_start_requires_explicit_tooling_repository_and_sha(self) -> None:
        readme = read(README)
        integration = read(INTEGRATION)
        for document in (readme, integration):
            self.assertIn("--tooling-repository <TOOLING_OWNER>/<TOOLING_REPOSITORY>", document)
            self.assertIn("--tooling-sha", document)

    def test_status_is_documented_as_evidence_only(self) -> None:
        readme = read(README)
        lifecycle = read(LIFECYCLE)
        self.assertIn(
            "`mobile-release status` | none | Validate and summarize recorded evidence; "
            "it does not query either Store.",
            readme,
        )
        self.assertIn("status` validates recorded evidence only", lifecycle)
        self.assertIn(
            "Later asynchronous progress requires a separate non-publishing Console or API check",
            lifecycle,
        )
        self.assertNotIn("a later `status` run records progress", lifecycle)

    def test_single_profile_scope_is_explicit(self) -> None:
        readme = read(README)
        integration = read(INTEGRATION)
        for document in (readme, integration):
            with self.subTest(document=document[:40]):
                self.assertIn("one provisioning profile", document)
                self.assertIn("main application Bundle ID", document)
                self.assertIn("project-owned signing", document)

    def test_runner_guard_is_documented_as_defense_in_depth(self) -> None:
        documents = (read(README), read(INTEGRATION), read(ROOT / "SECURITY.md"))
        for document in documents:
            with self.subTest(document=document[:40]):
                self.assertIn("not a server-side", document)
                self.assertIn("self-hosted runner", document)
                self.assertIn("ubuntu-24.04", document)
                self.assertIn("macos-26", document)


if __name__ == "__main__":
    unittest.main()
