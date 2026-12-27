"""Inert Android protocol regressions; source only until separate admission.

All IDs, observations, lifetime flags and stream counters below are invented
predicate DATA. They prove no file custody, process execution, cleanup, native
finality or qualification. No project/file/process/native owner is acquired.
"""
from __future__ import annotations

import copy
import json
import stat
import unittest
from unittest.mock import patch

from mobile_release import _desktop_android_build_protocol as wire
from mobile_release.reporting import Finding, Report, Status


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8") + b"\n"


def request_data():
    identity = {"device": "1", "inode": "2", "mode": stat.S_IFDIR | 0o700, "uid": 123, "gid": 123}
    return {"protocol": wire.PROTOCOL, "operationId": "a" * 32, "ownerGeneration": "b" * 32,
            "context": {"projectId": "inert-android", "draftRevision": 2, "baselineGeneration": 3,
                        "savedConfig": {"bytes": 512, "sha256": "c" * 64},
                        "savedVersion": {"source": "release/version.properties", "bytes": 41,
                                         "sha256": "d" * 64, "name": "1.2.3", "build": 42},
                        "platform": "android", "operation": "android-build-inspect",
                        "artifactValidation": {"mode": "structure-and-version", "uploadCertificateSha256": None}},
            "native": {"profile": "linux-gnu-x86_64", "projectRoot": "/PRIVATE_PROJECT", "cwd": "/PRIVATE_CWD",
                       "rootIdentity": dict(identity), "toolchain": {"schemaVersion": 1,
                       "profile": wire.TOOLCHAIN_PROFILE, "root": "/PRIVATE_TOOLCHAIN", "rootIdentity": dict(identity),
                       "inventorySha256": "e" * 64}}}


def signed_request_data(*, firebase=False):
    value = request_data()
    value["context"].update(operation="android-build-sign", signing={
        "mode": "local-upload-key", "assignments": [
            {"kind": kind, "recordId": letter * 32, "recordRevision": 1, "contextRevision": 2}
            for kind, letter in (("android-keystore", "a"),) + ((("android-firebase", "b"),) if firebase else ())]})
    value["context"]["artifactValidation"] = {"mode": "upload-signature", "uploadCertificateSha256": "ab" * 32}
    selected = {"instance": "f" * 32, "ownerUid": 501, "catalogGeneration": 1,
                "recordSha256": "0" * 64, "inventorySha256": "e" * 64, "osProviderSha256": "1" * 64}
    value["native"].update(profile="macos-arm64", signingContext=copy.deepcopy(value["context"]["savedConfig"]))
    value["native"]["toolchain"].update(schemaVersion=2, profile=wire.MAC_TOOLCHAIN_PROFILE,
        root=f'{wire.MAC_TOOLCHAIN_PREFIX}/501/{selected["instance"]}', selection=selected,
        rootIdentity={"device": "1", "inode": "3", "mode": stat.S_IFDIR | 0o555, "uid": 0, "gid": 0})
    return value


def linux_signed_request_data(*, firebase=False):
    value = request_data()
    value["context"].update(operation="android-build-sign", signing={
        "mode": "local-upload-key", "assignments": [
            {"kind": kind, "recordId": letter * 32, "recordRevision": 1, "contextRevision": 2}
            for kind, letter in (("android-keystore", "a"),) + ((("android-firebase", "b"),) if firebase else ())]})
    value["context"]["artifactValidation"] = {"mode": "upload-signature", "uploadCertificateSha256": "ab" * 32}
    value["native"]["signingContext"] = copy.deepcopy(value["context"]["savedConfig"])
    return value


def windows_request_data():
    identity = {"device": "1", "inode": "2", "mode": stat.S_IFDIR | 0o700, "uid": 0, "gid": 0}
    value = request_data()
    value["native"] = {
        "profile": wire.WINDOWS_PROFILE,
        "projectRoot": r"C:\PRIVATE_PROJECT",
        "cwd": r"C:\PRIVATE_CWD",
        "rootIdentity": dict(identity),
        "toolchain": {
            "schemaVersion": 1,
            "profile": wire.WINDOWS_TOOLCHAIN_PROFILE,
            "root": r"C:\PRIVATE_TOOLCHAIN\inert-data",
            "rootIdentity": dict(identity),
            "inventorySha256": "e" * 64,
        },
    }
    return value


def windows_signed_request_data(*, firebase=False):
    value = windows_request_data()
    value["context"].update(operation="android-build-sign", signing={
        "mode": "local-upload-key", "assignments": [
            {"kind": kind, "recordId": letter * 32, "recordRevision": 1, "contextRevision": 2}
            for kind, letter in (("android-keystore", "a"),) + ((("android-firebase", "b"),) if firebase else ())]})
    value["context"]["artifactValidation"] = {"mode": "upload-signature", "uploadCertificateSha256": "ab" * 32}
    value["native"]["signingContext"] = copy.deepcopy(value["context"]["savedConfig"])
    return value


def selection():
    return {"module": ":app", "variant": "release", "applicationId": "org.example.app", "task": ":app:bundleRelease"}


def report(rows=None):
    value = Report("PRIVATE_COMMAND", context={"path": "/PRIVATE_CONTEXT", "password": "PRIVATE_SECRET"})
    rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", Status.PASS),
            ("android.aab.signer", Status.SKIP)] if rows is None else rows
    for code, status in rows:
        value.add(code, status, "PRIVATE_MESSAGE", category="PRIVATE_CATEGORY",
                  details={"stdout": "PRIVATE_OUTPUT", "argv": ["PRIVATE_ARG"]}, remediation="PRIVATE_REMEDIATION")
    return value


def artifact():
    return wire.project_artifact({"logicalName": "android-aab", "platform": "android", "kind": "aab",
                                  "fileName": "app-release.aab", "size": 1024, "sha256": "f" * 64,
                                  "architectures": ["arm64-v8a"]}, unknown_abi=False)


def complete(request, findings=None):
    activity = wire.project_activity(report() if findings is None else findings, stage="disposing-work",
                                     selection=selection(), command={"outcome": "exited", "exitCode": 0})
    result = wire.project_result(activity, artifact(), used_config=request.context["savedConfig"],
                                 used_version=request.context["savedVersion"], toolchain_profile=request.native["toolchain"]["profile"],
                                 toolchain_selection=request.native["toolchain"].get("selection"),
                                 validation=request.context["artifactValidation"], signed=wire.is_signed(request.context))
    return {"schemaVersion": 1, "context": copy.deepcopy(request.context), "outcome": "complete", "reason": "none",
            "activity": activity, "disposition": {"work": "removed", "artifacts": "retained-local-result"}, "result": result,
            "lifetime": {"complete": True, "fatal": False, "contained": True, "commandDispatched": True,
                         "commands": 2, "profileCalls": 0, "inputClosed": True, "handlersRestored": True,
                         "invocationClosed": True, "artifactsClosed": True, "toolsClosed": True,
                         "namespaceClosed": True, "stopObserved": "none"}}


def command_failure(request, code=7):
    value = complete(request)
    value.update(outcome="failed", reason="command-failed", result=None)
    value["activity"] = wire.project_activity(None, stage="disposing-work", selection=selection(),
                                             command={"outcome": "exited", "exitCode": code})
    value["disposition"]["artifacts"] = "not-created"
    value["lifetime"]["commands"] = 1
    return value


def upload_complete(*, signature=Status.PASS, signer=Status.PASS, manifest=Status.PASS):
    data = request_data()
    data["context"]["artifactValidation"] = {"mode": "upload-signature", "uploadCertificateSha256": "aB" * 32}
    request = wire.parse_request(encoded(data))
    rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", manifest),
            ("android.aab.signature", signature)]
    if signer is not None:
        rows.append(("android.aab.signer", signer))
    value = complete(request, report(rows))
    value["lifetime"]["commands"] = 3 if signer is None else 4
    return request, value


class AndroidBuildProtocolTests(unittest.TestCase):
    def setUp(self):
        self.request = wire.parse_request(encoded(request_data()))

    def test_v3_choice_is_required_closed_transport_and_not_a_fingerprint_override(self):
        self.assertEqual((wire.PROTOCOL, wire.CONSENT), ("mrk-android-build/3", "saved-android-build-inspect-v3"))
        for comparison in ({"mode": "structure-and-version", "uploadCertificateSha256": None},
                           {"mode": "upload-signature", "uploadCertificateSha256": "aB" * 32},
                           {"mode": "upload-signature", "uploadCertificateSha256": ":".join(["aB"] * 32)}):
            data = request_data()
            data["context"]["artifactValidation"] = comparison
            self.assertEqual(wire.parse_request(encoded(data)).context["artifactValidation"], comparison)
        for comparison in (None, {}, {"mode": "upload-signature"},
                           {"mode": "upload-signature", "uploadCertificateSha256": None},
                           {"mode": "structure-and-version", "uploadCertificateSha256": "a" * 64},
                           {"mode": "sign", "uploadCertificateSha256": "a" * 64},
                           {"mode": "upload-signature", "uploadCertificateSha256": "a" * 96},
                           {"mode": "upload-signature", "uploadCertificateSha256": "a" * 64 + "\n"}):
            data = request_data()
            data["context"]["artifactValidation"] = comparison
            with self.subTest(comparison=comparison), self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded(data))
        data = request_data()
        del data["context"]["artifactValidation"]
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded(data))
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded({**request_data(), "protocol": "mrk-android-build/1"}))
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded({**request_data(), "protocol": "mrk-android-build/2"}))

    def test_signed_request_is_closed_across_supported_profiles_and_not_an_unsigned_context_extension(self):
        for builder in (signed_request_data, linux_signed_request_data, windows_signed_request_data):
            for firebase in (False, True):
                data = builder(firebase=firebase)
                self.assertTrue(wire.is_signed(wire.parse_request(encoded(data)).context))
        for change in (lambda v: v["context"].update(operation="android-build-inspect"),
                       lambda v: v["context"].update(signing=None),
                       lambda v: v["context"]["signing"].update(mode="ambient"),
                       lambda v: v["context"]["signing"]["assignments"][0].update(kind="apple-p12"),
                       lambda v: v["context"]["signing"]["assignments"][0].update(recordRevision=True),
                       lambda v: v["context"]["signing"]["assignments"][0].update(path="PRIVATE"),
                       lambda v: v["context"].update(artifactValidation=request_data()["context"]["artifactValidation"]),
                       lambda v: v["native"].pop("signingContext"),
                       lambda v: v.update(native=request_data()["native"])):
            data = signed_request_data(); change(data)
            with self.subTest(change=change), self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded(data))

    def test_linux_signed_terminal_uses_linux_toolchain_profile_and_rejects_candidate_history(self):
        request = wire.parse_request(encoded(linux_signed_request_data()))
        self.assertEqual(request.native["profile"], "linux-gnu-x86_64")
        self.assertEqual(request.native["toolchain"]["profile"], wire.TOOLCHAIN_PROFILE)
        rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", Status.PASS),
                ("android.aab.signature", Status.PASS), ("android.aab.signer", Status.PASS)]
        terminal = complete(request, report(rows))
        terminal["lifetime"].update(commands=6, buildInputsClosed=True, materialRetired=True)
        self.assertEqual(terminal["result"]["schemaVersion"], 1)
        self.assertEqual(terminal["result"]["toolchainProfile"], wire.TOOLCHAIN_PROFILE)
        self.assertNotIn("toolchainSelection", terminal["result"])
        self.assertEqual(terminal["result"]["signing"], "local-upload-key")
        wire.validate_terminal(terminal, request)
        self.assertEqual(terminal["result"]["assurances"]["toolkitSigning"], "local-upload-key-verified")
        stream = wire.AndroidBuildFrames(request)
        stream.response("accepted", {"schemaVersion": 1, "context": request.context})
        for stage in wire.SIGNED_STAGES:
            stream.response("progress", {"schemaVersion": 1, "stage": stage})
        stream.response("terminal", terminal)
        self.assertEqual(stream._frames, 10)
        # Linux signed requests cannot import macOS toolchainSelection or candidateHistory.
        mac_result = copy.deepcopy(terminal)
        mac_result["result"]["toolchainProfile"] = wire.MAC_TOOLCHAIN_PROFILE
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(mac_result, request)
        candidate = linux_signed_request_data()
        candidate["protocol"] = wire.CANDIDATE_PROTOCOL
        candidate["operationId"] = "a" * 12 + "4" + "a" * 3 + "8" + "a" * 15
        candidate["context"].update(operation="android-candidate-inputs", action="create")
        candidate["native"]["candidateHistory"] = {
            "home": "/PRIVATE_HOME", "leaseFd": 3, "nonce": "c" * 32,
            "clock": {"workEndNs": "1000", "hardEndNs": "2000"},
        }
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded(candidate))

    def test_signed_success_needs_six_commands_both_material_closes_and_every_final_check(self):
        request = wire.parse_request(encoded(signed_request_data()))
        rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", Status.PASS),
                ("android.aab.signature", Status.PASS), ("android.aab.signer", Status.PASS)]
        terminal = complete(request, report(rows))
        terminal["lifetime"].update(commands=6, buildInputsClosed=True, materialRetired=True)
        wire.validate_terminal(terminal, request)
        self.assertEqual(terminal["result"]["assurances"]["toolkitSigning"], "local-upload-key-verified")
        for field, value in (("commands", 4), ("commands", 7), ("profileCalls", 1),
                             ("buildInputsClosed", False), ("materialRetired", False)):
            other = copy.deepcopy(terminal); other["lifetime"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(other, request)
        for index in range(len(rows)):
            failing = list(rows); failing[index] = (rows[index][0], Status.FAIL)
            with self.subTest(check=rows[index][0]), self.assertRaises(wire.ProtocolError):
                complete(request, report(failing))
        stream = wire.AndroidBuildFrames(request)
        stream.response("accepted", {"schemaVersion": 1, "context": request.context})
        for stage in wire.SIGNED_STAGES:
            stream.response("progress", {"schemaVersion": 1, "stage": stage})
        stream.response("terminal", terminal)
        self.assertEqual(stream._frames, 10)

    def test_unsigned_frames_reject_signing_stages_and_early_signing_failure_counts_dispatch(self):
        for stage in ("validating-signing", "signing", "restoring-inputs"):
            stream = wire.AndroidBuildFrames(self.request)
            stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})
            with self.assertRaises(wire.ProtocolError):
                stream.response("progress", {"schemaVersion": 1, "stage": stage})
        request = wire.parse_request(encoded(signed_request_data()))
        value = {"schemaVersion": 1, "context": request.context, "outcome": "failed",
                 "reason": "signing-validation-failed", "result": None,
                 "activity": wire.project_activity(None, stage="validating-signing", selection=selection(),
                     command={"outcome": "unknown", "exitCode": None}),
                 "disposition": {"work": "removed", "artifacts": "not-created"},
                 "lifetime": {**complete(self.request)["lifetime"], "commands": 1,
                              "buildInputsClosed": True, "materialRetired": True}}
        wire.validate_terminal(value, request)
        value["outcome"] = "refused"
        with self.assertRaises(wire.ProtocolError): wire.validate_terminal(value, request)

    def test_upload_assurances_require_both_actual_signature_and_signer_pass(self):
        for signature, signer, expected_signature, expected_signer, commands in (
            (Status.PASS, Status.PASS, "passed", "matches-saved-upload-certificate", 4),
            (Status.PASS, Status.FAIL, "passed", "failed", 4),
            (Status.FAIL, None, "failed", "not-checked", 3),
        ):
            request, value = upload_complete(signature=signature, signer=signer)
            wire.validate_terminal(value, request)
            self.assertEqual(value["result"]["assurances"]["signature"], expected_signature)
            self.assertEqual(value["result"]["assurances"]["signer"], expected_signer)
            self.assertNotIn("artifact-signer-not-inspected", value["result"]["limitations"])
            for count in range(6):
                changed = copy.deepcopy(value)
                changed["lifetime"]["commands"] = count
                if count == commands:
                    wire.validate_terminal(changed, request)
                else:
                    with self.subTest(signature=signature, signer=signer, count=count), self.assertRaises(wire.ProtocolError):
                        wire.validate_terminal(changed, request)
        request, value = upload_complete(manifest=Status.FAIL)
        wire.validate_terminal(value, request)
        self.assertEqual(value["result"]["assurances"]["applicationVersion"], "not-established")
        self.assertEqual(value["result"]["assurances"]["signer"], "matches-saved-upload-certificate")
        # Valid content comparison does not upgrade independent manifest policy.
        invalid = complete(request, report([("android.aab.structure", Status.FAIL)]))
        invalid["lifetime"]["commands"] = 1
        wire.validate_terminal(invalid, request)
        self.assertEqual(invalid["result"]["assurances"]["signature"], "not-checked")

    def test_basic_mode_or_wrong_bound_certificate_cannot_import_signature_success(self):
        request, value = upload_complete()
        for field, replacement in (("mode", "structure-and-version"), ("uploadCertificateSha256", "cd" * 32)):
            changed = copy.deepcopy(value)
            changed["result"]["artifactValidation"][field] = replacement
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(changed, request)
        basic = complete(self.request)
        basic["activity"] = copy.deepcopy(value["activity"])
        basic["result"] = copy.deepcopy(value["result"])
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(basic, self.request)
        for rows in ([('android.aab.signer', Status.PASS)],
                     [('android.aab.signature', Status.FAIL), ('android.aab.signer', Status.PASS)],
                     [('android.aab.signature', Status.PASS)],
                     [('android.aab.signature', Status.PASS), ('android.aab.signature', Status.FAIL), ('android.aab.signer', Status.PASS)]):
            with self.subTest(rows=rows), self.assertRaises(wire.ProtocolError):
                complete(request, report([('android.aab.structure', Status.PASS), ('android.aab.manifest', Status.PASS), *rows]))

    def test_upload_result_still_requires_original_closes_and_cannot_renew_context(self):
        request, value = upload_complete()
        for field in ("inputClosed", "handlersRestored", "invocationClosed", "artifactsClosed", "toolsClosed", "namespaceClosed"):
            changed = copy.deepcopy(value)
            changed["lifetime"][field] = False
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(changed, request)
            changed.update(outcome="unknown", reason="cleanup-unknown", result=None)
            changed["disposition"]["artifacts"] = "retained-incomplete"
            wire.validate_terminal(changed, request)
        stream = wire.AndroidBuildFrames(request)
        stream.response("accepted", {"schemaVersion": 1, "context": request.context})
        request.context["artifactValidation"]["uploadCertificateSha256"] = "cd" * 32
        with self.assertRaises(wire.ProtocolError):
            stream.response("progress", {"schemaVersion": 1, "stage": "inputs-bound"})

    def test_closed_request_domains_cannot_authorize_offline_argv_or_signing(self):
        data = request_data()
        self.assertEqual(self.request.context, data["context"])
        self.assertEqual(self.request.native, data["native"])
        for location, field in (((), "argv"), (("context",), "root"), (("context",), "module"),
                                (("context",), "signed"), (("native",), "environment"),
                                (("native", "toolchain"), "roles"), (("native", "toolchain"), "qualified")):
            other = copy.deepcopy(data)
            target = other
            for key in location:
                target = target[key]
            target[field] = "PRIVATE_VALUE"
            with self.subTest(location=location, field=field), self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded(other))
        for field, bad in (("protocol", "mrk-offline-preflight/1"), ("operationId", "../PRIVATE")):
            with self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded({**data, field: bad}))
        for parent, field, bad in (("context", "operation", "offline-preflight"), ("context", "platform", "ios"),
                                    ("native", "profile", "macos-arm64"), ("native", "profile", "linux-gnu-aarch64")):
            other = copy.deepcopy(data)
            other[parent][field] = bad
            with self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded(other))

    def test_raw_duplicate_encoding_numeric_and_structural_limits_fail_closed(self):
        raw = encoded(request_data())
        bad_values = [raw.replace(b'"sha256":', b'"sha256":"duplicate","sha256":', 1),
                      b"\xef\xbb\xbf" + raw, raw + b"\n", raw[:-1], b" " * (wire.REQUEST_LIMIT + 1),
                      raw.replace(b'"draftRevision":2', b'"draftRevision":NaN'),
                      raw.replace(b'"draftRevision":2', b'"draftRevision":Infinity'),
                      raw.replace(b'"draftRevision":2', b'"draftRevision":2.0'),
                      raw.replace(b'"draftRevision":2', b'"draftRevision":9007199254740992'),
                      raw.replace(b'"projectId":"inert-android"', b'"projectId":"\\ud800"')]
        nested = 0
        for _ in range(20):
            nested = [nested]
        for extra in (nested, [0] * 8200, "x" * 4097):
            bad_values.append(encoded({**request_data(), "extra": extra}))
        for raw in bad_values:
            with self.subTest(size=len(raw)), self.assertRaises(wire.ProtocolError) as rejected:
                wire.parse_request(raw)
            self.assertEqual(str(rejected.exception), "Invalid saved Android build protocol")

    def test_prepare_is_bounded_saved_pair_data_not_release_policy_or_native_authority(self):
        value = {key: item for key, item in self.request.context.items() if key not in {"platform", "operation"}}
        self.assertEqual(wire.parse_prepare(encoded(value).rstrip(b"\n")), value)
        other = copy.deepcopy(value)
        other["savedVersion"]["name"] = "not-a-marketing-version"
        # The original core selection must still run its shared release policy.
        self.assertEqual(wire.prepare(other)["savedVersion"]["name"], "not-a-marketing-version")
        for field, bad in (("draftRevision", True), ("baselineGeneration", 2**32 - 1)):
            with self.assertRaises(wire.ProtocolError):
                wire.prepare({**value, field: bad})
        for path in ("/PRIVATE_VERSION", "../version.properties", ".mobile-release/private/version", "release/credentials/version"):
            other = copy.deepcopy(value)
            other["savedVersion"]["source"] = path
            with self.assertRaises(wire.ProtocolError):
                wire.prepare(other)
        other = copy.deepcopy(value)
        other["savedVersion"]["bytes"] = wire.MAX_VERSION_BYTES + 1
        with self.assertRaises(wire.ProtocolError):
            wire.prepare(other)
        with self.assertRaises(wire.ProtocolError):
            wire.prepare({**value, "native": request_data()["native"]})

    def test_terminal_binds_both_byte_pairs_source_and_displayed_name_build(self):
        base = complete(self.request)
        wire.validate_terminal(base, self.request)
        for parent, field, different in (("usedConfig", "bytes", 513), ("usedConfig", "sha256", "a" * 64),
                ("usedVersion", "bytes", 42), ("usedVersion", "sha256", "a" * 64),
                ("usedVersion", "source", "release/another.properties"), ("usedVersion", "name", "1.2.4"),
                ("usedVersion", "build", 43)):
            value = copy.deepcopy(base)
            value["result"][parent][field] = different
            with self.subTest(parent=parent, field=field), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        value = copy.deepcopy(base)
        value["activity"]["selection"]["task"] = ":other:bundleRelease"
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)  # Standalone result and activity cannot disagree.

    def test_projection_never_reads_or_relays_private_reports_native_paths_or_logs(self):
        findings = report()
        for status in Status:
            findings.add("PRIVATE_CODE", status, "PRIVATE_" * 4096, details={"password": "PRIVATE_PASSWORD"})
        with patch.object(Report, "as_dict", side_effect=AssertionError("raw report serialization")), \
                patch.object(Finding, "as_dict", side_effect=AssertionError("raw finding serialization")):
            value = complete(self.request, findings)
            raw = wire.response(self.request, "terminal", value, sequence=1)
        self.assertNotIn(b"PRIVATE_", raw)
        self.assertNotIn(b"rootIdentity", raw)
        self.assertNotIn(b"inventorySha256", raw)
        self.assertEqual(set(value["activity"]["summary"]["counts"]), set(wire.STATUSES))
        self.assertEqual(value["result"]["assurances"]["sourceBinding"], "not-established")
        self.assertEqual(value["result"]["assurances"]["releaseReadiness"], "not-assessed")
        self.assertIn("may have signed", wire.SIGNER_MESSAGE)

    def test_known_command_failure_and_unknown_outcome_are_not_interchangeable(self):
        for code in (7, -9):
            wire.validate_terminal(command_failure(self.request, code), self.request)
        value = command_failure(self.request)
        value["activity"]["command"] = {"outcome": "unknown", "exitCode": None}
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)
        value["reason"] = "command-incomplete"
        wire.validate_terminal(value, self.request)  # Settled cleanup can coexist with no usable return code.
        value.update(outcome="unknown", reason="cleanup-unknown")
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)  # Unknown command status alone is not unknown cleanup.
        value["lifetime"]["inputClosed"] = False
        wire.validate_terminal(value, self.request)
        self.assertIn("Possible causes", wire.reason_guidance("command-failed"))
        self.assertIn("no exit code", wire.reason_guidance("command-incomplete"))
        self.assertIn("further execution stays blocked", wire.reason_guidance("cleanup-unknown"))
        with self.assertRaises(wire.ProtocolError):
            wire.project_activity(report(), stage="disposing-work", selection=selection(),
                                  command={"outcome": "exited", "exitCode": 7})

    def test_no_effect_refusal_and_original_cleanup_uncertainty_remain_distinct(self):
        value = command_failure(self.request)
        value.update(outcome="refused", reason="module-required")
        value["activity"] = wire.project_activity(None, stage="accepted", selection=None,
                                                 command={"outcome": "not-dispatched", "exitCode": None})
        value["lifetime"].update(commands=0, commandDispatched=False)
        value["disposition"] = {"work": "not-created", "artifacts": "not-created"}
        wire.validate_terminal(value, self.request)
        value["lifetime"]["invocationClosed"] = False
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)
        value.update(outcome="unknown", reason="cleanup-unknown")
        wire.validate_terminal(value, self.request)

    def test_negative_reason_cannot_invent_capture_or_deny_a_known_return(self):
        for code in (0, 7, -9):
            value = command_failure(self.request, code)
            value["reason"] = "command-incomplete"
            with self.subTest(code=code), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        for reason in ("artifact-missing", "artifact-ambiguous", "artifact-unsafe", "artifact-changed"):
            value = command_failure(self.request, 0)
            value["reason"] = reason
            wire.validate_terminal(value, self.request)  # Genuine post-zero capture failure DATA.
            value["activity"]["command"]["exitCode"] = 7
            with self.subTest(reason=reason), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
            value.update(outcome="refused")
            value["activity"] = wire.project_activity(None, stage="accepted", selection=None,
                                                      command={"outcome": "not-dispatched", "exitCode": None})
            value["lifetime"].update(commands=0, commandDispatched=False)
            value["disposition"] = {"work": "not-created", "artifacts": "not-created"}
            with self.subTest(noBuild=reason), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)

    def test_stop_reason_needs_observed_stop_without_rewriting_earlier_primary(self):
        for reason, expected in (("cancelled", "cancelled"), ("context-changed", "cancelled"),
                                 ("document-lost", "cancelled"), ("shutdown", "cancelled"),
                                 ("timed-out", "timed-out")):
            value = command_failure(self.request)
            value["reason"] = reason
            with self.subTest(reason=reason), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
            value["lifetime"]["stopObserved"] = expected
            wire.validate_terminal(value, self.request)
        value = command_failure(self.request)
        value["lifetime"]["stopObserved"] = "cancelled"
        value["disposition"]["work"] = "retained-work"
        wire.validate_terminal(value, self.request)  # First known failure remains primary.

    def test_every_original_close_and_ledger_fact_vetoes_complete(self):
        for field, bad in (("complete", False), ("fatal", True), ("contained", False), ("inputClosed", False),
                ("handlersRestored", False), ("invocationClosed", False), ("artifactsClosed", False),
                ("toolsClosed", False), ("namespaceClosed", False)):
            value = complete(self.request)
            value["lifetime"][field] = bad
            with self.subTest(field=field), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
            value.update(outcome="unknown", reason="cleanup-unknown", result=None)
            value["disposition"]["artifacts"] = "retained-incomplete"
            wire.validate_terminal(value, self.request)
        for field, bad in (("profileCalls", 1), ("commands", 3), ("commands", True), ("inputClosed", 1)):
            value = complete(self.request)
            value["lifetime"][field] = bad
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        value = complete(self.request)
        value["lifetime"]["commands"] = 1
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)  # Native-checked requires both original command records.

    def test_late_stop_or_unknown_disposition_cannot_leave_success_artifacts(self):
        for stop in ("cancelled", "timed-out"):
            value = complete(self.request)
            value["lifetime"]["stopObserved"] = stop
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
            value.update(outcome=stop, reason=stop, result=None)
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
            value["disposition"]["artifacts"] = "retained-incomplete"
            wire.validate_terminal(value, self.request)
        value = complete(self.request)
        value["disposition"]["work"] = "unknown"
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)
        value.update(outcome="unknown", reason="cleanup-unknown", result=None)
        value["disposition"]["artifacts"] = "retained-incomplete"
        wire.validate_terminal(value, self.request)

    def test_known_retained_work_is_failed_not_clean_and_not_an_unknown_close(self):
        value = complete(self.request)
        value.update(outcome="failed", reason="work-retained", result=None)
        value["disposition"] = {"work": "retained-work", "artifacts": "retained-incomplete"}
        wire.validate_terminal(value, self.request)
        value.update(outcome="unknown", reason="cleanup-unknown")
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)
        value["lifetime"]["namespaceClosed"] = False
        wire.validate_terminal(value, self.request)

    def test_failed_inspection_can_complete_without_native_or_release_approval(self):
        rows = [("android.aab.structure", Status.FAIL)]
        value = complete(self.request, report(rows))
        value["lifetime"]["commands"] = 1
        wire.validate_terminal(value, self.request)
        self.assertEqual(value["result"]["assurances"]["structure"], "failed")
        self.assertEqual(value["result"]["assurances"]["nativeManifest"], "not-checked")
        for suffix in ([("android.aab.manifest", Status.SKIP)],
                       [("android.aab.manifest", Status.PASS), ("android.aab.package", Status.FAIL)],
                       [("android.aab.manifest", Status.PASS), ("android.aab.manifest", Status.PASS)]):
            value = complete(self.request, report([("android.aab.structure", Status.PASS), *suffix, ("android.aab.signer", Status.SKIP)]))
            wire.validate_terminal(value, self.request)
            self.assertEqual(value["result"]["assurances"]["applicationVersion"], "not-established")
        findings = report([("android.aab.structure", Status.PASS), ("android.build.process-lifetime", Status.FAIL)])
        with self.assertRaises(wire.ProtocolError):
            complete(self.request, findings)  # Lifecycle failure is not ordinary failed inspection completion.

    def test_no_native_signer_freshness_or_optional_artifact_claim_can_be_injected(self):
        base = complete(self.request)
        for field, forged in (("signer", "approved"), ("toolkitSigning", "unsigned"), ("storeOperation", "impossible"),
                               ("sourceBinding", "verified"), ("releaseReadiness", "ready")):
            value = copy.deepcopy(base)
            value["result"]["assurances"][field] = forged
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        for field, bad in (("fileName", "/PRIVATE_PATH.aab"), ("logicalName", "android-mapping"),
                           ("freshness", "new-location"), ("architectures", ["PRIVATE_ARCHIVE_PATH"]),
                           ("size", wire.MAX_AAB_BYTES + 1)):
            value = copy.deepcopy(base)
            value["result"]["artifacts"][0][field] = bad
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        value = copy.deepcopy(base)
        value["result"]["artifacts"].append(artifact())
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(value, self.request)
        for location in ((), ("lifetime",), ("result",)):
            value = copy.deepcopy(base)
            target = value
            for key in location:
                target = target[key]
            target["nativeFinality"] = True
            with self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(value, self.request)
        with self.assertRaises(wire.ProtocolError):
            complete(self.request, report([("android.aab.signer", Status.PASS)]))

    def test_finding_limit_is_refusal_not_truncation_that_hides_failed_inspection(self):
        findings = report()
        while len(findings.findings) < wire.MAX_FINDINGS:
            findings.add("PRIVATE_CODE", Status.PASS, "PRIVATE_TEXT")
        value = complete(self.request, findings)
        wire.validate_terminal(value, self.request)
        self.assertEqual(value["result"]["summary"]["omitted"], 0)
        self.assertEqual(value["result"]["summary"]["total"], wire.MAX_FINDINGS)
        findings.add("android.aab.package", Status.FAIL, "PRIVATE_WRONG_ID")
        with self.assertRaises(wire.ProtocolError):
            complete(self.request, findings)

    def test_stream_is_contiguous_monotone_single_terminal_and_nonreflective(self):
        stream = wire.AndroidBuildFrames(self.request)
        frames = [stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})]
        for stage in wire.STAGES:
            frames.append(stream.response("progress", {"schemaVersion": 1, "stage": stage}))
        frames.append(stream.response("terminal", complete(self.request)))
        self.assertEqual([json.loads(frame)["sequence"] for frame in frames], list(range(len(frames))))
        self.assertLessEqual(len(frames), wire.MAX_FRAMES)
        self.assertLessEqual(sum(map(len, frames)), wire.RESPONSE_LIMIT)
        self.assertNotIn(b"PRIVATE_", b"".join(frames))
        with self.assertRaises(wire.ProtocolError):
            stream.response("terminal", complete(self.request))

    def test_failed_stream_step_or_changed_request_cannot_be_replayed_or_rearmed(self):
        stream = wire.AndroidBuildFrames(self.request)
        stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})
        stream.response("progress", {"schemaVersion": 1, "stage": "building"})
        with self.assertRaises(wire.ProtocolError):
            stream.response("progress", {"schemaVersion": 1, "stage": "inputs-bound"})
        with self.assertRaises(wire.ProtocolError):
            stream.response("terminal", complete(self.request))
        stream = wire.AndroidBuildFrames(self.request)
        stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})
        self.request.context["savedVersion"]["build"] += 1
        with self.assertRaises(wire.ProtocolError):
            stream.response("progress", {"schemaVersion": 1, "stage": "inputs-bound"})

    def test_progress_and_aggregate_budget_veto_late_positive_data(self):
        stream = wire.AndroidBuildFrames(self.request)
        stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})
        stream.response("progress", {"schemaVersion": 1, "stage": "disposing-work"})
        value = command_failure(self.request)
        value["activity"]["stage"] = "building"
        with self.assertRaises(wire.ProtocolError):
            stream.response("terminal", value)
        stream = wire.AndroidBuildFrames(self.request)
        stream.response("accepted", {"schemaVersion": 1, "context": self.request.context})
        stream._bytes = wire.RESPONSE_LIMIT - 1  # Charged-count predicate only, never transport evidence.
        with self.assertRaises(wire.ProtocolError):
            stream.response("progress", {"schemaVersion": 1, "stage": "building"})
        with self.assertRaises(wire.ProtocolError):
            stream.response("terminal", complete(self.request))
        with self.assertRaises(wire.ProtocolError):
            wire.AndroidBuildFrames(self.request).response("terminal", complete(self.request))


class MacAndroidBuildContractTests(unittest.TestCase):
    """Predicate DATA only; no native registration/build/qualification."""
    CASES = (
        ("macos-arm64", "android-registered-macos-arm64-v1", "android-registered-macos-x86_64-v1", "arm64"),
        ("macos-x86_64", "android-registered-macos-x86_64-v1", "android-registered-macos-arm64-v1", "x86_64"),
    )

    @staticmethod
    def selected():
        return {"instance": "c" * 32, "ownerUid": 501, "catalogGeneration": 1,
                "recordSha256": "d" * 64, "inventorySha256": "e" * 64, "osProviderSha256": "f" * 64}

    def mac_request(self, native="macos-arm64", toolchain="android-registered-macos-arm64-v1"):
        data = request_data()
        selected = self.selected()
        data["native"]["profile"] = native
        data["native"]["toolchain"] = {"schemaVersion": 2, "profile": toolchain,
            "root": f'{wire.MAC_TOOLCHAIN_PREFIX}/{selected["ownerUid"]}/{selected["instance"]}',
            "rootIdentity": {"device": "1", "inode": "2", "mode": stat.S_IFDIR | 0o555, "uid": 0, "gid": 0},
            "inventorySha256": selected["inventorySha256"], "selection": selected}
        return data

    def mac_complete(self, request):
        value = complete(request)
        value["result"] = wire.project_result(value["activity"], artifact(),
            used_config=request.context["savedConfig"], used_version=request.context["savedVersion"],
            toolchain_profile=request.native["toolchain"]["profile"],
            toolchain_selection=request.native["toolchain"]["selection"], validation=request.context["artifactValidation"])
        return value

    def test_native_profile_root_and_anchor_agree(self):
        for native, toolchain, opposite, machine in self.CASES:
            with self.subTest(native=native):
                data = self.mac_request(native, toolchain)
                parsed = wire.parse_request(encoded(data))
                self.assertEqual(parsed.native["profile"], native)
                self.assertEqual(parsed.native["toolchain"]["profile"], toolchain)
                self.assertEqual(wire.PROFILES[native], ("macos", machine))
                for field, replacement in (("root", "/tmp/borrowed"), ("schemaVersion", 1),
                                           ("inventorySha256", "1" * 64), ("profile", wire.TOOLCHAIN_PROFILE),
                                           ("profile", opposite), ("profile", "android-registered-macos-unknown-v1")):
                    changed = copy.deepcopy(data)
                    changed["native"]["toolchain"][field] = replacement
                    with self.subTest(field=field, value=replacement), self.assertRaises(wire.ProtocolError):
                        wire.parse_request(encoded(changed))
                for foreign in ("linux-gnu-x86_64", "macos-unknown"):
                    changed = copy.deepcopy(data)
                    changed["native"]["profile"] = foreign
                    with self.assertRaises(wire.ProtocolError):
                        wire.parse_request(encoded(changed))
                signed = signed_request_data()
                signed["native"]["profile"] = native
                signed["native"]["toolchain"]["profile"] = toolchain
                wire.parse_request(encoded(signed))
                del signed["native"]["signingContext"]
                with self.assertRaises(wire.ProtocolError):
                    wire.parse_request(encoded(signed))

    def test_mac_terminal_requires_the_actual_request_selection_not_just_profile(self):
        for native, toolchain, opposite, _machine in self.CASES:
            with self.subTest(native=native):
                request = wire.parse_request(encoded(self.mac_request(native, toolchain)))
                value = self.mac_complete(request)
                wire.validate_terminal(value, request)
                for field, replacement in (("instance", "1" * 32), ("ownerUid", 502), ("catalogGeneration", 2),
                                           ("recordSha256", "1" * 64), ("inventorySha256", "2" * 64), ("osProviderSha256", "3" * 64)):
                    changed = copy.deepcopy(value)
                    changed["result"]["toolchainSelection"][field] = replacement
                    wire.validate_result(changed["result"])
                    with self.subTest(field=field), self.assertRaises(wire.ProtocolError):
                        wire.validate_terminal(changed, request)
                opposite_target = copy.deepcopy(value)
                opposite_target["result"]["toolchainProfile"] = opposite
                wire.validate_result(opposite_target["result"])  # Same anchors; separately valid target.
                with self.assertRaises(wire.ProtocolError):
                    wire.validate_terminal(opposite_target, request)
                stream = wire.AndroidBuildFrames(request)
                stream.response("accepted", {"schemaVersion": 1, "context": request.context})
                with self.assertRaises(wire.ProtocolError):
                    stream.response("terminal", opposite_target)
                with self.assertRaises(wire.ProtocolError):
                    stream.response("terminal", value)  # Failure cannot be cleared by correcting the target.
                missing_selection = copy.deepcopy(value)
                del missing_selection["result"]["toolchainSelection"]
                with self.assertRaises(wire.ProtocolError):
                    wire.validate_terminal(missing_selection, request)
                linux_result = complete(wire.parse_request(encoded(request_data())))["result"]
                wire.validate_result(linux_result)
                wrong_profile = copy.deepcopy(value)
                wrong_profile["result"] = linux_result
                with self.assertRaises(wire.ProtocolError):
                    wire.validate_terminal(wrong_profile, request)
                with self.assertRaises(wire.ProtocolError):
                    wire.validate_terminal(value, wire.parse_request(encoded(request_data())))

    def test_linux_cannot_import_mac_result_fields_or_schema(self):
        request = wire.parse_request(encoded(request_data()))
        value = complete(request)["result"]
        wire.validate_result(value)
        for change in ({"toolchainSelection": self.selected()}, {"schemaVersion": 2},
                       {"toolchainProfile": "android-registered-macos-arm64-v1"},
                       {"toolchainProfile": "android-registered-macos-x86_64-v1"}):
            with self.subTest(change=change), self.assertRaises(wire.ProtocolError):
                wire.validate_result({**value, **change})


class WindowsAndroidBuildContractTests(unittest.TestCase):
    """Closed Windows x86_64 wire contract regressions; predicate DATA only."""

    def test_windows_unsigned_and_signed_requests_and_terminals_validate(self):
        self.assertEqual(wire.PROFILES[wire.WINDOWS_PROFILE], ("windows", "x86_64"))
        unsigned = wire.parse_request(encoded(windows_request_data()))
        self.assertEqual(unsigned.native["profile"], wire.WINDOWS_PROFILE)
        self.assertEqual(unsigned.native["toolchain"]["profile"], wire.WINDOWS_TOOLCHAIN_PROFILE)
        unsigned_terminal = complete(unsigned)
        self.assertEqual(unsigned_terminal["result"]["schemaVersion"], 1)
        self.assertEqual(unsigned_terminal["result"]["toolchainProfile"], wire.WINDOWS_TOOLCHAIN_PROFILE)
        self.assertNotIn("toolchainSelection", unsigned_terminal["result"])
        self.assertNotIn("signing", unsigned_terminal["result"])
        wire.validate_terminal(unsigned_terminal, unsigned)

        for firebase in (False, True):
            with self.subTest(firebase=firebase):
                signed = wire.parse_request(encoded(windows_signed_request_data(firebase=firebase)))
                self.assertTrue(wire.is_signed(signed.context))
                rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", Status.PASS),
                        ("android.aab.signature", Status.PASS), ("android.aab.signer", Status.PASS)]
                terminal = complete(signed, report(rows))
                terminal["lifetime"].update(commands=6, buildInputsClosed=True, materialRetired=True)
                self.assertEqual(terminal["result"]["schemaVersion"], 1)
                self.assertEqual(terminal["result"]["toolchainProfile"], wire.WINDOWS_TOOLCHAIN_PROFILE)
                self.assertEqual(terminal["result"]["signing"], "local-upload-key")
                self.assertNotIn("toolchainSelection", terminal["result"])
                wire.validate_terminal(terminal, signed)
                self.assertEqual(terminal["result"]["assurances"]["toolkitSigning"], "local-upload-key-verified")
                self.assertEqual(terminal["result"]["assurances"]["signer"], "matches-saved-upload-certificate")
                stream = wire.AndroidBuildFrames(signed)
                stream.response("accepted", {"schemaVersion": 1, "context": signed.context})
                for stage in wire.SIGNED_STAGES:
                    stream.response("progress", {"schemaVersion": 1, "stage": stage})
                stream.response("terminal", terminal)
                self.assertEqual(stream._frames, 10)

    def test_windows_path_validation_refuses_unc_device_ads_traversal_dos_names_and_slashes(self):
        for valid in ("C:\\", r"D:\a\project", r"c:\Users\runner\My Project\app"):
            data = windows_request_data()
            data["native"]["projectRoot"] = valid
            self.assertEqual(wire.parse_request(encoded(data)).native["projectRoot"], valid)

        bad_paths = (
            r"\\server\share",
            r"\\server\share\proj",
            r"\\?\C:\foo",
            r"\\.\C:\foo",
            r"\\?\UNC\server\share",
            r"C:\foo:bar",
            r"C:\foo:stream:$DATA",
            r"C:\dir\file.txt:zone",
            r"C:\a\..\b",
            r"C:\a\.\b",
            r"C:\..",
            r"C:\a\b.",
            r"C:\a\b ",
            r"C:\foo.\bar",
            r"C:\foo \bar",
            "C:/foo",
            r"C:\foo/bar",
            "/PRIVATE_PROJECT",
            r"C:\foo\\bar",
            "C:\\foo\\",
            "C:\\\\",
            "C:\\foo\x00bar",
            "C:\\foo\nbar",
            "C:\\foo\x7fbar",
            r"C:\foo<bar",
            r"C:\foo>bar",
            'C:\\foo"bar',
            r"C:\foo|bar",
            r"C:\foo?bar",
            r"C:\foo*bar",
            r"C:\CON\app",
            r"C:\con",
            r"C:\PRN\app",
            r"C:\AUX.txt",
            r"C:\nul.json",
            r"C:\com1\app",
            r"C:\COM9.log",
            r"C:\lpt1",
            r"C:\LPT9.txt",
            r"C:\CON .txt",
            r"1:\foo",
            "Ä:\\foo",
            r"foo\bar",
            "",
            "C:",
            "C:\\" + "a" * 4096,
        )
        for field in ("projectRoot", "cwd", "toolchain"):
            for bad in bad_paths:
                data = windows_request_data()
                if field == "toolchain":
                    data["native"]["toolchain"]["root"] = bad
                else:
                    data["native"][field] = bad
                with self.subTest(field=field, bad=bad), self.assertRaises(wire.ProtocolError):
                    wire.parse_request(encoded(data))

    def test_windows_rejects_cross_profile_contamination_and_candidate_operation(self):
        request = wire.parse_request(encoded(windows_signed_request_data()))
        rows = [("android.aab.structure", Status.PASS), ("android.aab.manifest", Status.PASS),
                ("android.aab.signature", Status.PASS), ("android.aab.signer", Status.PASS)]
        terminal = complete(request, report(rows))
        terminal["lifetime"].update(commands=6, buildInputsClosed=True, materialRetired=True)

        # Windows cannot import Linux or macOS toolchain profiles or macOS selection.
        for bad_tc in (wire.TOOLCHAIN_PROFILE, wire.MAC_TOOLCHAIN_PROFILE, wire.MAC_X64_TOOLCHAIN_PROFILE):
            data = windows_request_data()
            data["native"]["toolchain"]["profile"] = bad_tc
            with self.subTest(bad_tc=bad_tc), self.assertRaises(wire.ProtocolError):
                wire.parse_request(encoded(data))
            bad_term = copy.deepcopy(terminal)
            bad_term["result"]["toolchainProfile"] = bad_tc
            with self.subTest(term_tc=bad_tc), self.assertRaises(wire.ProtocolError):
                wire.validate_terminal(bad_term, request)

        with_selection = windows_request_data()
        with_selection["native"]["toolchain"]["selection"] = MacAndroidBuildContractTests.selected()
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded(with_selection))

        # Windows result cannot carry schemaVersion 2 or toolchainSelection.
        for change in ({"schemaVersion": 2}, {"toolchainSelection": MacAndroidBuildContractTests.selected()}):
            with self.subTest(change=change), self.assertRaises(wire.ProtocolError):
                wire.validate_result({**terminal["result"], **change})

        # Linux/macOS requests cannot import Windows toolchain profile.
        linux_req = wire.parse_request(encoded(request_data()))
        win_unsigned = complete(wire.parse_request(encoded(windows_request_data())))
        with self.assertRaises(wire.ProtocolError):
            wire.validate_terminal(win_unsigned, linux_req)

        # Candidate creation remains macOS-only and is refused on Windows.
        candidate = windows_signed_request_data()
        candidate["protocol"] = wire.CANDIDATE_PROTOCOL
        candidate["operationId"] = "a" * 12 + "4" + "a" * 3 + "8" + "a" * 15
        candidate["context"].update(operation="android-candidate-inputs", action="create")
        candidate["native"]["candidateHistory"] = {
            "home": "/PRIVATE_HOME", "leaseFd": 3, "nonce": "c" * 32,
            "clock": {"workEndNs": "1000", "hardEndNs": "2000"},
        }
        with self.assertRaises(wire.ProtocolError):
            wire.parse_request(encoded(candidate))
