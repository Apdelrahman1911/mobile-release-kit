"""Unit and security-contract tests for direct Google Play & App Store Connect delivery (#79)."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

from mobile_release.direct_store_delivery import (
    ASC_BUILD_UPLOAD_VERIFICATION_STATUS,
    ASC_HOST,
    PLAY_HOST,
    AscDirectDelivery,
    CapabilityContext,
    DirectDeliveryError,
    HardenedStoreHttpTransport,
    PlayDirectDelivery,
    ReplayFence,
    WireResponse,
    confirm_delivery,
)


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


VALID_AAB = _make_zip({"BundleConfig.pb": b"\x08\x01", "base/manifest/AndroidManifest.xml": b"\x00"})
VALID_APK = _make_zip({"AndroidManifest.xml": b"\x03\x00\x08\x00", "classes.dex": b"dex\n035\x00"})
VALID_IPA = _make_zip({"Payload/Demo.app/Info.plist": b"bplist00"})
VALID_ZIP = VALID_AAB
VALID_AAB_SHA256 = hashlib.sha256(VALID_AAB).hexdigest()
VALID_APK_SHA256 = hashlib.sha256(VALID_APK).hexdigest()
SECRET_PLAY_TOKEN = "ya29.TEST-SECRET-PLAY-BEARER-DO-NOT-LEAK-987654"
SECRET_ASC_JWT = "eyJhbGciOiJFUzI1NiJ9.TEST-SECRET-ASC-JWT-DO-NOT-LEAK.sig"


class _FakeTransport:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str, dict[str, str], bytes]] = []
        self.timeouts: list[int | None] = []

    def send(self, method, url, headers, body, *, timeout=None):
        self.calls.append((method, url, dict(headers), body))
        self.timeouts.append(timeout)
        return self.handler(method, url, headers, body)


class PlayDirectDeliveryTests(unittest.TestCase):
    def _cap(self, enabled: bool = True) -> CapabilityContext:
        return CapabilityContext(store_uploads_enabled=enabled, platform_os="darwin")

    def test_internal_aab_five_phase_delivery_and_reconcile(self):
        track_state = [{"status": "completed", "versionCodes": ["107"]}]

        def handler(method, url, headers, body):
            self.assertEqual(headers["Authorization"], f"Bearer {SECRET_PLAY_TOKEN}")
            if method == "POST" and url.endswith("/applications/com.example.app/edits"):
                return WireResponse(200, {}, json.dumps({"id": "edit-42"}).encode())
            if method == "POST" and "/edits/edit-42/bundles?uploadType=media" in url:
                self.assertEqual(headers["Content-Type"], "application/octet-stream")
                self.assertEqual(body, VALID_ZIP)
                return WireResponse(200, {}, json.dumps({"versionCode": 108, "sha256": VALID_AAB_SHA256}).encode())
            if method == "POST" and "/apks/108/deobfuscationFiles/proguard?uploadType=media" in url:
                return WireResponse(200, {}, json.dumps({"symbolFile": {"symbolType": "proguard"}}).encode())
            if method == "GET" and url.endswith("/edits/edit-42/tracks/internal"):
                return WireResponse(200, {}, json.dumps({
                    "track": "internal",
                    "releases": list(track_state),
                }).encode())
            if method == "PUT" and url.endswith("/edits/edit-42/tracks/internal"):
                payload = json.loads(body.decode())
                self.assertEqual(payload["track"], "internal")
                # Existing completed release MUST be preserved alongside the new draft release.
                self.assertEqual(len(payload["releases"]), 2)
                self.assertEqual(payload["releases"][0], {"status": "completed", "versionCodes": ["107"]})
                self.assertEqual(payload["releases"][1]["status"], "draft")
                self.assertEqual(payload["releases"][1]["versionCodes"], ["108"])
                track_state[:] = payload["releases"]
                return WireResponse(200, {}, body)
            if method == "POST" and url.endswith("/edits/edit-42:validate"):
                return WireResponse(200, {}, json.dumps({"id": "edit-42"}).encode())
            if method == "POST" and "/edits/edit-42:commit?" in url:
                self.assertIn("changesInReviewBehavior=ERROR_IF_IN_REVIEW", url)
                self.assertIn("changesNotSentForReview=false", url)
                return WireResponse(200, {}, json.dumps({"id": "edit-42"}).encode())
            if method == "DELETE" and url.endswith("/edits/edit-42"):
                return WireResponse(204, {}, b"")
            raise AssertionError(f"Unexpected call: {method} {url}")

        transport = _FakeTransport(handler)
        client = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN, transport=transport)

        pf = client.preflight(capability=self._cap(), package_name="com.example.app")
        self.assertTrue(pf.ready)
        self.assertEqual(pf.blockers, ())

        plan = client.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            mapping_bytes=b"com.example.A -> a:\n",
            release_name="1.2.4 (108)",
            release_notes={"en-US": "Bug fixes and stability improvements."},
        )
        self.assertEqual(plan.target, "track:internal")
        self.assertFalse(plan.requires_production_confirm)
        self.assertNotIn(SECRET_PLAY_TOKEN, json.dumps(plan.summary()))

        # Must refuse execute before confirm
        with self.assertRaises(DirectDeliveryError) as ctx:
            client.execute(plan)
        self.assertEqual(ctx.exception.code, "confirmation-required")

        confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
        receipt = client.execute(plan)
        self.assertTrue(receipt.outcome["committed"])
        self.assertEqual(receipt.outcome["versionCode"], 108)
        self.assertEqual(receipt.outcome["preservedReleases"], 1)
        self.assertTrue(receipt.outcome["mappingUploaded"])
        self.assertEqual(receipt.outcome["changesInReviewBehavior"], "ERROR_IF_IN_REVIEW")
        self.assertNotIn(SECRET_PLAY_TOKEN, json.dumps(receipt.as_dict()))

        # Replay of consumed plan must fail closed
        with self.assertRaises(DirectDeliveryError) as replay_ctx:
            client.execute(plan)
        self.assertEqual(replay_ctx.exception.code, "plan-consumed")

        rec = client.reconcile(
            package_name="com.example.app",
            track="internal",
            expected_version_code=108,
            expected_status="draft",
        )
        self.assertTrue(rec.matched)
        self.assertEqual(rec.target, "track:internal")
        self.assertNotIn(SECRET_PLAY_TOKEN, json.dumps(rec.as_dict()))

    def test_production_safety_guardrails_and_review_behavior(self):
        client = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)

        for bad_status in ("completed", "inProgress", "halted"):
            pf = client.preflight(
                capability=self._cap(),
                package_name="com.example.app",
                track="production",
                release_status=bad_status,
            )
            self.assertFalse(pf.ready)
            self.assertIn("production-requires-draft-only", pf.blockers)
            with self.assertRaises(DirectDeliveryError) as ctx:
                client.prepare(
                    capability=self._cap(),
                    package_name="com.example.app",
                    artifact_bytes=VALID_ZIP,
                    track="production",
                    release_status=bad_status,
                )
            self.assertEqual(ctx.exception.code, "production-requires-draft-only")

        with self.assertRaises(DirectDeliveryError) as ctx:
            client.prepare(
                capability=self._cap(),
                package_name="com.example.app",
                artifact_bytes=VALID_ZIP,
                changes_in_review_behavior="CANCEL_IN_REVIEW_AND_SUBMIT",
            )
        self.assertEqual(ctx.exception.code, "forbidden-changes-in-review-behavior")

        # Production draft is allowed ONLY with separate production confirmation + exact target echo
        prod_plan = client.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            track="production",
            release_status="draft",
        )
        self.assertTrue(prod_plan.requires_production_confirm)
        with self.assertRaises(DirectDeliveryError) as ctx:
            confirm_delivery(prod_plan, expected_digest=prod_plan.confirmation_digest, explicit_confirm=True)
        self.assertEqual(ctx.exception.code, "production-confirmation-required")
        with self.assertRaises(DirectDeliveryError) as ctx:
            confirm_delivery(
                prod_plan,
                expected_digest=prod_plan.confirmation_digest,
                explicit_confirm=True,
                production_confirm=True,
                production_target_echo="internal",
            )
        self.assertEqual(ctx.exception.code, "production-confirmation-required")
        confirm_delivery(
            prod_plan,
            expected_digest=prod_plan.confirmation_digest,
            explicit_confirm=True,
            production_confirm=True,
            production_target_echo="track:production",
        )
        self.assertTrue(prod_plan.summary()["confirmed"])

    def test_uppercase_production_track_cannot_bypass_guardrails(self):
        client = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
        for prod_variant in ("PRODUCTION", "Production", "pRoDuCtIoN"):
            for bad_status in ("completed", "inProgress", "halted"):
                pf = client.preflight(
                    capability=self._cap(),
                    package_name="com.example.app",
                    track=prod_variant,
                    release_status=bad_status,
                )
                self.assertFalse(pf.ready)
                self.assertIn("production-requires-draft-only", pf.blockers)
                self.assertIn("production-track-draft-only:requires-separate-production-confirmation", pf.warnings)
                with self.assertRaises(DirectDeliveryError) as ctx:
                    client.prepare(
                        capability=self._cap(),
                        package_name="com.example.app",
                        artifact_bytes=VALID_ZIP,
                        track=prod_variant,
                        release_status=bad_status,
                    )
                self.assertEqual(ctx.exception.code, "production-requires-draft-only")

            plan = client.prepare(
                capability=self._cap(),
                package_name="com.example.app",
                artifact_bytes=VALID_ZIP,
                track=prod_variant,
                release_status="draft",
            )
            self.assertEqual(plan.target, "track:production")
            self.assertEqual(plan.payload["track"], "production")
            self.assertTrue(plan.requires_production_confirm)

    def test_play_in_progress_user_fraction_and_rollout_draft_conflicts(self):
        # 1. inProgress requires validated 0 < userFraction < 1
        client_no_net = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
        for bad_frac in (None, 0, 0.0, 1, 1.0, -0.2, 1.5, True, False, "0.5", float("nan"), float("inf")):
            pf = client_no_net.preflight(
                capability=self._cap(),
                package_name="com.example.app",
                track="beta",
                release_status="inProgress",
                user_fraction=bad_frac,  # type: ignore[arg-type]
            )
            self.assertFalse(pf.ready)
            self.assertIn("invalid-user-fraction", pf.blockers)
            with self.assertRaises(DirectDeliveryError) as ctx:
                client_no_net.prepare(
                    capability=self._cap(),
                    package_name="com.example.app",
                    artifact_bytes=VALID_ZIP,
                    track="beta",
                    release_status="inProgress",
                    user_fraction=bad_frac,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.code, "invalid-user-fraction")

        # userFraction disallowed on non-inProgress statuses
        with self.assertRaises(DirectDeliveryError) as ctx_non_inprog:
            client_no_net.prepare(
                capability=self._cap(),
                package_name="com.example.app",
                artifact_bytes=VALID_ZIP,
                track="beta",
                release_status="draft",
                user_fraction=0.5,
            )
        self.assertEqual(ctx_non_inprog.exception.code, "invalid-user-fraction")

        # 2. Active inProgress rollout conflict fails closed (inProgress and completed) and cleans up edit
        def make_track_client(existing_releases: list[dict], *, put_capture: list[dict] | None = None, deleted: list[str] | None = None):
            def handler(method, url, headers, body):
                if method == "POST" and url.endswith("/edits"):
                    return WireResponse(200, {}, json.dumps({"id": "edit-10"}).encode())
                if method == "POST" and "/bundles?" in url:
                    return WireResponse(200, {}, json.dumps({"versionCode": 200, "sha256": VALID_AAB_SHA256}).encode())
                if method == "GET" and "/tracks/" in url:
                    return WireResponse(200, {}, json.dumps({"track": "beta", "releases": existing_releases}).encode())
                if method == "PUT" and "/tracks/" in url:
                    if put_capture is not None:
                        put_capture.append(json.loads(body.decode()))
                    return WireResponse(200, {}, body)
                if method == "POST" and ":validate" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-10"}).encode())
                if method == "POST" and ":commit" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-10"}).encode())
                if method == "DELETE" and url.endswith("/edits/edit-10"):
                    if deleted is not None:
                        deleted.append(url)
                    return WireResponse(204, {}, b"")
                raise AssertionError(f"Unexpected call: {method} {url}")
            return PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN, transport=_FakeTransport(handler))

        active_rollout = [{"status": "inProgress", "versionCodes": ["199"], "userFraction": 0.2}]
        deleted_1: list[str] = []
        c1 = make_track_client(active_rollout, deleted=deleted_1)
        p_inprog = c1.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            track="beta",
            release_status="inProgress",
            user_fraction=0.5,
        )
        confirm_delivery(p_inprog, expected_digest=p_inprog.confirmation_digest, explicit_confirm=True)
        with self.assertRaises(DirectDeliveryError) as ctx_conflict:
            c1.execute(p_inprog)
        self.assertEqual(ctx_conflict.exception.code, "track-conflict:existing-in-progress-rollout")
        self.assertEqual(len(deleted_1), 1)

        # Valid inProgress on clean track submits userFraction
        puts_ok: list[dict] = []
        c_ok = make_track_client([{"status": "completed", "versionCodes": ["198"]}], put_capture=puts_ok)
        p_ok = c_ok.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            track="beta",
            release_status="inProgress",
            user_fraction=0.25,
        )
        confirm_delivery(p_ok, expected_digest=p_ok.confirmation_digest, explicit_confirm=True)
        c_ok.execute(p_ok)
        self.assertEqual(puts_ok[0]["releases"][0], {"status": "completed", "versionCodes": ["198"]})
        self.assertEqual(puts_ok[0]["releases"][1]["status"], "inProgress")
        self.assertEqual(puts_ok[0]["releases"][1]["userFraction"], 0.25)

        # 3. Existing production draft fails closed unless allow_replace_production_draft=True; preserves inProgress rollout
        prod_existing = [
            {"status": "inProgress", "versionCodes": ["199"], "userFraction": 0.1},
            {"status": "draft", "versionCodes": ["198"], "name": "Curated Draft"},
        ]
        deleted_prod: list[str] = []
        c_prod_refuse = make_track_client(prod_existing, deleted=deleted_prod)
        p_prod = c_prod_refuse.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            track="production",
            release_status="draft",
        )
        confirm_delivery(
            p_prod,
            expected_digest=p_prod.confirmation_digest,
            explicit_confirm=True,
            production_confirm=True,
            production_target_echo="track:production",
        )
        with self.assertRaises(DirectDeliveryError) as ctx_draft:
            c_prod_refuse.execute(p_prod)
        self.assertEqual(ctx_draft.exception.code, "track-conflict:existing-production-draft")
        self.assertEqual(len(deleted_prod), 1)

        # Explicit allow_replace_production_draft=True replaces draft while preserving inProgress rollout with userFraction
        puts_prod: list[dict] = []
        c_prod_allow = make_track_client(prod_existing, put_capture=puts_prod)
        p_prod_allow = c_prod_allow.prepare(
            capability=self._cap(),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
            track="production",
            release_status="draft",
            allow_replace_production_draft=True,
        )
        confirm_delivery(
            p_prod_allow,
            expected_digest=p_prod_allow.confirmation_digest,
            explicit_confirm=True,
            production_confirm=True,
            production_target_echo="track:production",
        )
        c_prod_allow.execute(p_prod_allow)
        self.assertEqual(puts_prod[0]["releases"][0], {"status": "inProgress", "versionCodes": ["199"], "userFraction": 0.1})
        self.assertEqual(puts_prod[0]["releases"][1]["status"], "draft")
        self.assertEqual(puts_prod[0]["releases"][1]["versionCodes"], ["200"])

    def test_play_apk_and_aab_sha256_readback_fail_closed(self):
        def run_upload(artifact_kind: str, artifact_bytes: bytes, upload_response: dict):
            deleted: list[str] = []

            def handler(method, url, headers, body):
                if method == "POST" and url.endswith("/edits"):
                    return WireResponse(200, {}, json.dumps({"id": "edit-sha"}).encode())
                if method == "POST" and ("/bundles?" in url or "/apks?" in url):
                    return WireResponse(200, {}, json.dumps(upload_response).encode())
                if method == "GET" and "/tracks/" in url:
                    return WireResponse(200, {}, json.dumps({"track": "internal", "releases": []}).encode())
                if method == "PUT" and "/tracks/" in url:
                    return WireResponse(200, {}, body)
                if method == "POST" and ":validate" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-sha"}).encode())
                if method == "POST" and ":commit" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-sha"}).encode())
                if method == "DELETE" and url.endswith("/edits/edit-sha"):
                    deleted.append(url)
                    return WireResponse(204, {}, b"")
                raise AssertionError(f"Unexpected call: {method} {url}")

            client = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN, transport=_FakeTransport(handler))
            plan = client.prepare(
                capability=self._cap(),
                package_name="com.example.app",
                artifact_bytes=artifact_bytes,
                artifact_kind=artifact_kind,
            )
            confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
            return client.execute(plan), deleted

        # APK with binary.sha256 succeeds
        receipt, _ = run_upload("apk", VALID_APK, {"versionCode": 55, "binary": {"sha256": VALID_APK_SHA256}})
        self.assertTrue(receipt.outcome["committed"])
        self.assertEqual(receipt.outcome["versionCode"], 55)

        # Missing / empty / non-string digests fail closed with missing-upload-digest
        for kind, data, resp in (
            ("aab", VALID_AAB, {"versionCode": 55}),
            ("aab", VALID_AAB, {"versionCode": 55, "sha256": ""}),
            ("aab", VALID_AAB, {"versionCode": 55, "sha256": 12345}),
            ("apk", VALID_APK, {"versionCode": 55}),
            ("apk", VALID_APK, {"versionCode": 55, "binary": {}}),
            ("apk", VALID_APK, {"versionCode": 55, "binary": {"sha256": "   "}}),
            ("apk", VALID_APK, {"versionCode": 55, "binary": {"sha256": None}}),
        ):
            with self.assertRaises(DirectDeliveryError) as ctx:
                run_upload(kind, data, resp)
            self.assertEqual(ctx.exception.code, "missing-upload-digest", f"kind={kind} resp={resp}")

        # Mismatched digests fail closed with artifact-digest-mismatch
        for kind, data, resp in (
            ("aab", VALID_AAB, {"versionCode": 55, "sha256": "0" * 64}),
            ("apk", VALID_APK, {"versionCode": 55, "binary": {"sha256": "0" * 64}}),
            ("apk", VALID_APK, {"versionCode": 55, "sha256": "0" * 64}),
        ):
            with self.assertRaises(DirectDeliveryError) as ctx:
                run_upload(kind, data, resp)
            self.assertEqual(ctx.exception.code, "artifact-digest-mismatch", f"kind={kind} resp={resp}")

    def test_midflight_error_deletes_edit_and_redacts_token(self):
        deleted: list[str] = []

        def handler(method, url, headers, body):
            if method == "POST" and url.endswith("/edits"):
                return WireResponse(200, {}, json.dumps({"id": "edit-99"}).encode())
            if method == "POST" and "/bundles?" in url:
                return WireResponse(403, {}, json.dumps({
                    "error": {"errors": [{"reason": "insufficientPermissions", "message": SECRET_PLAY_TOKEN}]}
                }).encode())
            if method == "DELETE" and url.endswith("/edits/edit-99"):
                deleted.append(url)
                return WireResponse(204, {}, b"")
            raise AssertionError(f"Unexpected call: {method} {url}")

        transport = _FakeTransport(handler)
        client = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN, transport=transport)
        plan = client.prepare(capability=self._cap(), package_name="com.example.app", artifact_bytes=VALID_ZIP)
        confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)

        with self.assertRaises(DirectDeliveryError) as ctx:
            client.execute(plan)
        self.assertEqual(ctx.exception.code, "forbidden")
        self.assertEqual(ctx.exception.reason, "insufficientPermissions")
        self.assertNotIn(SECRET_PLAY_TOKEN, str(ctx.exception))
        self.assertNotIn(SECRET_PLAY_TOKEN, json.dumps(ctx.exception.as_dict()))
        self.assertEqual(len(deleted), 1)


class AscDirectDeliveryTests(unittest.TestCase):
    def _cap(self, enabled: bool = True) -> CapabilityContext:
        return CapabilityContext(store_uploads_enabled=enabled, platform_os="darwin")

    def test_manual_release_enforcement_and_testflight_ops(self):
        def handler(method, url, headers, body):
            self.assertEqual(headers["Authorization"], f"Bearer {SECRET_ASC_JWT}")
            if method == "PATCH" and url.endswith("/v1/betaBuildLocalizations/loc-1"):
                return WireResponse(200, {}, json.dumps({"data": {"id": "loc-1", "type": "betaBuildLocalizations"}}).encode())
            if method == "GET" and url.endswith("/v1/builds/bld-7/buildBetaDetail"):
                return WireResponse(200, {}, json.dumps({"data": {"id": "det-7", "type": "buildBetaDetails"}}).encode())
            if method == "PATCH" and url.endswith("/v1/buildBetaDetails/det-7"):
                data = json.loads(body.decode())
                self.assertIs(data["data"]["attributes"]["autoNotifyEnabled"], False)
                return WireResponse(200, {}, json.dumps({
                    "data": {"id": "det-7", "type": "buildBetaDetails", "attributes": {"autoNotifyEnabled": False}}
                }).encode())
            if method == "POST" and url.endswith("/v1/betaGroups/grp-1/relationships/builds"):
                data = json.loads(body.decode())
                self.assertEqual(data, {"data": [{"type": "builds", "id": "bld-7"}]})
                return WireResponse(204, {}, b"")
            if method == "POST" and url.endswith("/v1/appStoreVersions"):
                data = json.loads(body.decode())
                self.assertEqual(data["data"]["attributes"]["releaseType"], "MANUAL")
                return WireResponse(201, {}, json.dumps({"data": {"id": "ver-55"}}).encode())
            if method == "GET" and url.endswith("/v1/appStoreVersions/ver-55"):
                return WireResponse(200, {}, json.dumps({
                    "data": {"id": "ver-55", "attributes": {
                        "versionString": "1.2.4",
                        "appStoreState": "PREPARE_FOR_SUBMISSION",
                        "releaseType": "MANUAL",
                    }}
                }).encode())
            raise AssertionError(f"Unexpected call: {method} {url}")

        transport = _FakeTransport(handler)
        client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT, transport=transport)

        # Automatic release types must be hard-refused
        for bad_release in ("AFTER_APPROVAL", "SCHEDULED"):
            pf = client.preflight(
                capability=self._cap(),
                operation="app-store-version-manual-draft",
                app_id="app123",
                release_type=bad_release,
            )
            self.assertFalse(pf.ready)
            self.assertIn("automatic-release-refused:manual-only", pf.blockers)
            with self.assertRaises(DirectDeliveryError) as ctx:
                client.prepare(
                    capability=self._cap(),
                    operation="app-store-version-manual-draft",
                    app_id="app123",
                    release_type=bad_release,
                    version_string="1.2.4",
                )
            self.assertEqual(ctx.exception.code, "automatic-release-refused")

        # TestFlight beta notes
        notes_plan = client.prepare(
            capability=self._cap(),
            operation="testflight-beta-notes",
            app_id="app123",
            beta_localization_id="loc-1",
            whats_new="TestFlight build notes.",
        )
        confirm_delivery(notes_plan, expected_digest=notes_plan.confirmation_digest, explicit_confirm=True)
        notes_receipt = client.execute(notes_plan)
        self.assertTrue(notes_receipt.outcome["updated"])
        self.assertNotIn(SECRET_ASC_JWT, json.dumps(notes_receipt.as_dict()))

        # TestFlight group assign disables autoNotifyEnabled before assigning build
        grp_plan = client.prepare(
            capability=self._cap(),
            operation="testflight-group-assign",
            app_id="app123",
            beta_group_id="grp-1",
            build_id="bld-7",
        )
        confirm_delivery(grp_plan, expected_digest=grp_plan.confirmation_digest, explicit_confirm=True)
        grp_receipt = client.execute(grp_plan)
        self.assertTrue(grp_receipt.outcome["assigned"])
        self.assertIs(grp_receipt.outcome["autoNotifyEnabled"], False)

        # App Store manual draft version requires production confirmation + exact target echo
        ver_plan = client.prepare(
            capability=self._cap(),
            operation="app-store-version-manual-draft",
            app_id="app123",
            version_string="1.2.4",
            platform_name="IOS",
        )
        self.assertTrue(ver_plan.requires_production_confirm)
        confirm_delivery(
            ver_plan,
            expected_digest=ver_plan.confirmation_digest,
            explicit_confirm=True,
            production_confirm=True,
            production_target_echo="app-store-version:IOS:1.2.4",
        )
        ver_receipt = client.execute(ver_plan)
        self.assertEqual(ver_receipt.outcome["appStoreVersionId"], "ver-55")
        self.assertEqual(ver_receipt.outcome["releaseType"], "MANUAL")

        rec = client.reconcile_version(app_store_version_id="ver-55", expected_version_string="1.2.4")
        self.assertTrue(rec.matched)

    def test_build_uploads_api_4_1_marked_unverified_until_live_64(self):
        client = AscDirectDelivery(
            token_provider=lambda: SECRET_ASC_JWT,
            transport=_FakeTransport(lambda *a: (_ for _ in ()).throw(AssertionError("No ASC call permitted"))),
        )

        pf_default = client.preflight(capability=self._cap(), operation="ipa-build-upload", app_id="app123")
        self.assertFalse(pf_default.ready)
        self.assertEqual(pf_default.verification_status, ASC_BUILD_UPLOAD_VERIFICATION_STATUS)
        self.assertIn("unverified-build-uploads-api-opt-in-required", pf_default.blockers)
        self.assertNotIn("ipa-build-upload-not-implemented", pf_default.blockers)

        pf_opt_in = client.preflight(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            allow_unverified_build_uploads_api=True,
        )
        self.assertTrue(pf_opt_in.ready)
        self.assertEqual(pf_opt_in.blockers, ())
        self.assertEqual(pf_opt_in.verification_status, ASC_BUILD_UPLOAD_VERIFICATION_STATUS)

        with self.assertRaises(DirectDeliveryError) as ctx:
            client.prepare(
                capability=self._cap(),
                operation="ipa-build-upload",
                app_id="app123",
                version_string="1.2.4",
                ipa_filename="App.ipa",
                ipa_bytes=VALID_IPA,
            )
        self.assertEqual(ctx.exception.code, "unverified-build-uploads-api-opt-in-required")

    def test_asc_ipa_build_upload_five_step_chunked_bytes_and_reconcile(self):
        ipa_bytes = _make_zip({
            "Payload/Demo.app/Info.plist": b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleVersion</key><string>420</string></dict></plist>",
            "Payload/Demo.app/Demo": b"A" * 256,
        })
        expected_sha = hashlib.sha256(ipa_bytes).hexdigest()
        expected_md5 = hashlib.md5(ipa_bytes, usedforsecurity=False).hexdigest()
        split = len(ipa_bytes) // 2
        received_chunks: list[bytes] = []
        part1_attempts = 0

        def asc_handler(method, url, headers, body):
            self.assertEqual(headers["Authorization"], f"Bearer {SECRET_ASC_JWT}")
            if method == "POST" and url.endswith("/v1/buildUploads"):
                req = json.loads(body.decode())
                self.assertEqual(req["data"]["type"], "buildUploads")
                self.assertEqual(req["data"]["attributes"]["cfBundleShortVersionString"], "1.2.4")
                self.assertEqual(req["data"]["attributes"]["cfBundleVersion"], "420")
                self.assertEqual(req["data"]["attributes"]["platform"], "IOS")
                self.assertEqual(req["data"]["relationships"]["app"]["data"]["id"], "app123")
                return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-1"}}).encode())
            if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                req = json.loads(body.decode())
                self.assertEqual(req["data"]["attributes"]["fileName"], "App.ipa")
                self.assertEqual(req["data"]["attributes"]["fileSize"], len(ipa_bytes))
                self.assertEqual(req["data"]["attributes"]["uti"], "com.apple.ipa")
                self.assertEqual(req["data"]["attributes"]["assetType"], "ASSET")
                return WireResponse(201, {}, json.dumps({
                    "data": {
                        "type": "buildUploadFiles",
                        "id": "buf-1",
                        "attributes": {
                            "uploadOperations": [
                                {
                                    "method": "PUT",
                                    "url": "https://store-01.blobstore.apple.com/upload/part2?sig=2",
                                    "offset": split,
                                    "length": len(ipa_bytes) - split,
                                    "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}],
                                },
                                {
                                    "method": "PUT",
                                    "url": "https://store-01.blobstore.apple.com/upload/part1?sig=1",
                                    "offset": 0,
                                    "length": split,
                                    "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}],
                                },
                            ]
                        },
                    }
                }).encode())
            if method == "PATCH" and url.endswith("/v1/buildUploadFiles/buf-1"):
                req = json.loads(body.decode())
                self.assertIs(req["data"]["attributes"]["uploaded"], True)
                self.assertEqual(req["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"], expected_sha)
                self.assertEqual(req["data"]["attributes"]["sourceFileChecksums"]["file"]["algorithm"], "SHA_256")
                return WireResponse(200, {}, json.dumps({"data": {"id": "buf-1"}}).encode())
            if method == "GET" and url.endswith("/v1/buildUploadFiles/buf-1"):
                return WireResponse(200, {}, json.dumps({
                    "data": {
                        "type": "buildUploadFiles",
                        "id": "buf-1",
                        "attributes": {
                            "uploaded": True,
                            "assetDeliveryState": {"state": "UPLOAD_COMPLETE", "errors": []},
                            "sourceFileChecksums": {"file": {"hash": expected_sha, "algorithm": "SHA_256"}},
                        },
                    }
                }).encode())
            if method == "GET" and url.endswith("/v1/buildUploads/bu-1"):
                return WireResponse(200, {}, json.dumps({
                    "data": {
                        "type": "buildUploads",
                        "id": "bu-1",
                        "attributes": {
                            "cfBundleShortVersionString": "1.2.4",
                            "cfBundleVersion": "420",
                            "platform": "IOS",
                            "state": {"state": "COMPLETE", "errors": []},
                        },
                    }
                }).encode())
            raise AssertionError(f"Unexpected ASC call: {method} {url}")

        sleeps: list[float] = []

        def upload_handler(method, url, headers, body):
            nonlocal part1_attempts
            self.assertEqual(method, "PUT")
            self.assertFalse(any(k.lower() == "authorization" for k in headers))
            self.assertFalse(any(SECRET_ASC_JWT in v for v in headers.values()))
            if "part1" in url:
                part1_attempts += 1
                if part1_attempts == 1:
                    return WireResponse(503, {"retry-after": "3"}, b"transient error")
            received_chunks.append(body)
            return WireResponse(200, {}, b"")

        upload_transport = _FakeTransport(upload_handler)
        client = AscDirectDelivery(
            token_provider=lambda: SECRET_ASC_JWT,
            transport=_FakeTransport(asc_handler),
            upload_transport=upload_transport,
            sleeper=sleeps.append,
        )
        plan = client.prepare(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            version_string="1.2.4",
            ipa_filename="App.ipa",
            ipa_bytes=ipa_bytes,
            allow_unverified_build_uploads_api=True,
        )
        self.assertEqual(plan.verification_status, ASC_BUILD_UPLOAD_VERIFICATION_STATUS)
        self.assertEqual(plan.payload["cfBundleVersion"], "420")
        confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
        receipt = client.execute(plan)
        self.assertEqual(receipt.outcome["buildUploadId"], "bu-1")
        self.assertEqual(receipt.outcome["buildUploadFileId"], "buf-1")
        self.assertEqual(receipt.outcome["chunksUploaded"], 2)
        self.assertEqual(receipt.outcome["ipaSha256"], expected_sha)
        self.assertEqual(receipt.outcome["ipaMd5"], expected_md5)
        self.assertEqual(receipt.outcome["fileDeliveryState"], "UPLOAD_COMPLETE")
        self.assertEqual(receipt.outcome["buildUploadState"], "COMPLETE")
        self.assertTrue(receipt.outcome["committed"])
        self.assertEqual(b"".join(received_chunks), ipa_bytes)
        self.assertEqual(part1_attempts, 2)
        self.assertEqual(sleeps, [3.0])
        self.assertTrue(all(isinstance(t, int) and 1 <= t <= 60 for t in upload_transport.timeouts))
        self.assertNotIn(SECRET_ASC_JWT, json.dumps(receipt.as_dict()))

        # Replay fails closed
        with self.assertRaises(DirectDeliveryError) as replay_ctx:
            client.execute(plan)
        self.assertEqual(replay_ctx.exception.code, "plan-consumed")

        rec = client.reconcile_build_upload(build_upload_id="bu-1")
        self.assertTrue(rec.matched)
        self.assertEqual(rec.observed["state"], "COMPLETE")

    def test_asc_ipa_build_upload_streaming_path_and_toctou_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa_path = Path(tmp) / "Release.ipa"
            ipa_path.write_bytes(VALID_IPA)
            expected_sha = hashlib.sha256(VALID_IPA).hexdigest()
            uploaded: list[bytes] = []

            def asc_handler(method, url, headers, body):
                if method == "POST" and url.endswith("/v1/buildUploads"):
                    return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-stream"}}).encode())
                if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                    return WireResponse(201, {}, json.dumps({
                        "data": {
                            "type": "buildUploadFiles",
                            "id": "buf-stream",
                            "attributes": {
                                "uploadOperations": [{
                                    "method": "PUT",
                                    "url": "https://bucket.s3.amazonaws.com/key?X-Amz-Signature=1",
                                    "offset": 0,
                                    "length": len(VALID_IPA),
                                    "requestHeaders": [],
                                }]
                            },
                        }
                    }).encode())
                if method == "PATCH":
                    return WireResponse(200, {}, json.dumps({"data": {"id": "buf-stream"}}).encode())
                if method == "GET" and "/buildUploadFiles/" in url:
                    return WireResponse(200, {}, json.dumps({
                        "data": {"type": "buildUploadFiles", "id": "buf-stream", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "COMPLETE"}}}
                    }).encode())
                if method == "GET" and "/buildUploads/" in url:
                    return WireResponse(200, {}, json.dumps({
                        "data": {"type": "buildUploads", "id": "bu-stream", "attributes": {"state": "PROCESSING"}}
                    }).encode())
                raise AssertionError(f"Unexpected: {method} {url}")

            client = AscDirectDelivery(
                token_provider=lambda: SECRET_ASC_JWT,
                transport=_FakeTransport(asc_handler),
                upload_transport=_FakeTransport(lambda m, u, h, b: (uploaded.append(b), WireResponse(200, {}, b""))[1]),
            )
            plan = client.prepare(
                capability=self._cap(),
                operation="ipa-build-upload",
                app_id="app123",
                version_string="2.0.0",
                build_version="200",
                ipa_path=ipa_path,
                allow_unverified_build_uploads_api=True,
            )
            confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
            receipt = client.execute(plan)
            self.assertEqual(receipt.outcome["ipaSha256"], expected_sha)
            self.assertEqual(receipt.outcome["buildUploadState"], "PROCESSING")
            self.assertEqual(b"".join(uploaded), VALID_IPA)

            # Mutating file on disk between prepare and execute fails closed (TOCTOU)
            plan2 = client.prepare(
                capability=self._cap(),
                operation="ipa-build-upload",
                app_id="app123",
                version_string="2.0.0",
                build_version="201",
                ipa_path=ipa_path,
                allow_unverified_build_uploads_api=True,
            )
            confirm_delivery(plan2, expected_digest=plan2.confirmation_digest, explicit_confirm=True)
            ipa_path.write_bytes(VALID_IPA + b"\x00")
            with self.assertRaises(DirectDeliveryError) as toctou_ctx:
                client.execute(plan2)
            self.assertEqual(toctou_ctx.exception.code, "artifact-modified-during-upload")

    def test_asc_ipa_build_upload_fail_closed_security_and_error_cases(self):
        from mobile_release.direct_store_delivery import validate_presigned_upload_url

        # URL allowlist & RFC 1035 DNS label checks
        for bad_url in (
            "http://store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com:8443/upload",
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://api.appstoreconnect.apple.com/v1/buildUploads",
            "https://androidpublisher.googleapis.com/upload",
            "https://evil.example.com/upload",
            "https://evil..apple.com/upload",
            "https://a..b.blobstore.apple.com/upload",
            "https://-bad.blobstore.apple.com/upload",
            "https://bad-.blobstore.apple.com/upload",
            "https://bad_label.blobstore.apple.com/upload",
            f"https://{'a' * 64}.blobstore.apple.com/upload",
            "https://user:pass@store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com/upload#frag",
        ):
            with self.assertRaises(DirectDeliveryError) as uctx:
                validate_presigned_upload_url(bad_url)
            self.assertEqual(uctx.exception.code, "invalid-upload-url", f"url={bad_url}")

        def make_client_with_ops(ops, *, upload_fn=None, commit_resp=None, file_rb=None, upload_rb=None, cancel=None, clock=None, sleeper=None):
            def asc_handler(method, url, headers, body):
                if method == "POST" and url.endswith("/v1/buildUploads"):
                    return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-x"}}).encode())
                if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                    return WireResponse(201, {}, json.dumps({
                        "data": {"type": "buildUploadFiles", "id": "buf-x", "attributes": {"uploadOperations": ops}}
                    }).encode())
                if method == "PATCH":
                    if callable(commit_resp):
                        return commit_resp()
                    return commit_resp or WireResponse(200, {}, json.dumps({"data": {"type": "buildUploadFiles", "id": "buf-x"}}).encode())
                if method == "GET" and "/buildUploadFiles/" in url:
                    return file_rb or WireResponse(200, {}, json.dumps({
                        "data": {"type": "buildUploadFiles", "id": "buf-x", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "UPLOAD_COMPLETE"}}}
                    }).encode())
                if method == "GET" and "/buildUploads/" in url:
                    return upload_rb or WireResponse(200, {}, json.dumps({
                        "data": {"type": "buildUploads", "id": "bu-x", "attributes": {"state": {"state": "COMPLETE"}}}
                    }).encode())
                raise AssertionError(f"Unexpected: {method} {url}")

            return AscDirectDelivery(
                token_provider=lambda: SECRET_ASC_JWT,
                transport=_FakeTransport(asc_handler),
                upload_transport=_FakeTransport(upload_fn or (lambda m, u, h, b: WireResponse(200, {}, b""))),
                cancel_check=cancel,
                clock=clock,
                sleeper=sleeper if sleeper is not None else (lambda _: None),
                upload_timeout=10,
            )

        def run_exec(client):
            p = client.prepare(
                capability=self._cap(),
                operation="ipa-build-upload",
                app_id="app123",
                version_string="1.0.0",
                ipa_filename="App.ipa",
                ipa_bytes=VALID_IPA,
                allow_unverified_build_uploads_api=True,
            )
            confirm_delivery(p, expected_digest=p.confirmation_digest, explicit_confirm=True)
            return client.execute(p)

        n = len(VALID_IPA)
        good_op = {"method": "PUT", "url": "https://store-01.blobstore.apple.com/p1", "offset": 0, "length": n, "requestHeaders": []}

        # Invalid uploadOperations variants
        for bad_ops, expected_code in (
            ([], "invalid-upload-operations"),
            ([{**good_op, "method": "POST"}], "invalid-upload-operation"),
            ([{**good_op, "offset": True}], "invalid-upload-operation"),
            ([{**good_op, "length": n + 1}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Authorization", "value": "Bearer x"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "X-Foo", "value": SECRET_ASC_JWT}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Host", "value": "evil.com"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Connection", "value": "keep-alive"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Upgrade", "value": "h2c"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "TE", "value": "trailers"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Trailer", "value": "X-Foo"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Keep-Alive", "value": "timeout=5"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Proxy-Connection", "value": "keep-alive"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Content-Type", "value": "a"}, {"name": "content-type", "value": "b"}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "Content-Length", "value": str(n + 1)}]}], "invalid-upload-operation"),
            ([{**good_op, "requestHeaders": [{"name": "X-Bad", "value": "a\r\nb"}]}], "invalid-upload-operation"),
            ([
                {**good_op, "offset": 0, "length": 10},
                {**good_op, "offset": 9, "length": n - 9},
            ], "invalid-upload-operations-overlap"),
            ([
                {**good_op, "offset": 0, "length": 10},
                {**good_op, "offset": 11, "length": n - 11},
            ], "invalid-upload-operations-gap"),
            ([{**good_op, "offset": 0, "length": n - 1}], "invalid-upload-operations-incomplete"),
        ):
            with self.assertRaises(DirectDeliveryError) as ctx:
                run_exec(make_client_with_ops(bad_ops))
            self.assertEqual(ctx.exception.code, expected_code, f"ops={bad_ops}")

        # Presigned chunk 302 redirect refused
        with self.assertRaises(DirectDeliveryError) as ctx_redir:
            run_exec(make_client_with_ops([good_op], upload_fn=lambda *a: WireResponse(302, {"location": "https://evil.example.com"}, b"")))
        self.assertEqual(ctx_redir.exception.code, "redirect-refused")

        # Presigned chunk 403 fails closed immediately
        with self.assertRaises(DirectDeliveryError) as ctx_403:
            run_exec(make_client_with_ops([good_op], upload_fn=lambda *a: WireResponse(403, {}, b"denied")))
        self.assertEqual(ctx_403.exception.code, "chunk-upload-failed")

        # Commit 502 -> commit-outcome-ambiguous
        with self.assertRaises(DirectDeliveryError) as ctx_ambig:
            run_exec(make_client_with_ops([good_op], commit_resp=WireResponse(502, {}, b"bad gateway")))
        self.assertEqual(ctx_ambig.exception.code, "commit-outcome-ambiguous")

        # Readback FAILED on buildUploadFile
        with self.assertRaises(DirectDeliveryError) as ctx_file_fail:
            run_exec(make_client_with_ops(
                [good_op],
                file_rb=WireResponse(200, {}, json.dumps({
                    "data": {"type": "buildUploadFiles", "id": "buf-x", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "FAILED", "errors": [{"code": "CHECKSUM_MISMATCH"}]}}}
                }).encode()),
            ))
        self.assertEqual(ctx_file_fail.exception.code, "build-upload-file-failed")

        # Readback checksum mismatch on buildUploadFile
        with self.assertRaises(DirectDeliveryError) as ctx_ck:
            run_exec(make_client_with_ops(
                [good_op],
                file_rb=WireResponse(200, {}, json.dumps({
                    "data": {
                        "type": "buildUploadFiles",
                        "id": "buf-x",
                        "attributes": {
                            "uploaded": True,
                            "assetDeliveryState": {"state": "UPLOAD_COMPLETE"},
                            "sourceFileChecksums": {"file": {"algorithm": "SHA_256", "hash": "0" * 64}},
                        },
                    }
                }).encode()),
            ))
        self.assertEqual(ctx_ck.exception.code, "checksum-mismatch")

        # Readback FAILED on buildUpload
        with self.assertRaises(DirectDeliveryError) as ctx_up_fail:
            run_exec(make_client_with_ops(
                [good_op],
                upload_rb=WireResponse(200, {}, json.dumps({
                    "data": {"type": "buildUploads", "id": "bu-x", "attributes": {"state": {"state": "FAILED", "errors": [{"code": "INVALID_BINARY"}]}}}
                }).encode()),
            ))
        self.assertEqual(ctx_up_fail.exception.code, "build-upload-failed")

        # Step 5 wrong JSON:API data.type rejected
        with self.assertRaises(DirectDeliveryError) as ctx_bad_rb_file_type:
            run_exec(make_client_with_ops(
                [good_op],
                file_rb=WireResponse(200, {}, json.dumps({
                    "data": {"type": "wrongType", "id": "buf-x", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "UPLOAD_COMPLETE"}}}
                }).encode()),
            ))
        self.assertEqual(ctx_bad_rb_file_type.exception.code, "invalid-build-upload-file-response")

        with self.assertRaises(DirectDeliveryError) as ctx_bad_rb_up_type:
            run_exec(make_client_with_ops(
                [good_op],
                upload_rb=WireResponse(200, {}, json.dumps({
                    "data": {"type": "wrongType", "id": "bu-x", "attributes": {"state": {"state": "COMPLETE"}}}
                }).encode()),
            ))
        self.assertEqual(ctx_bad_rb_up_type.exception.code, "invalid-build-upload-response")

        # Exact matching Content-Length header succeeds
        rec_cl = run_exec(make_client_with_ops([
            {**good_op, "requestHeaders": [{"name": "Content-Length", "value": str(n)}]}
        ]))
        self.assertTrue(rec_cl.outcome["committed"])

        # Backoff: exponential [1.0, 2.0] when Retry-After absent, and Retry-After capped by remaining deadline
        exp_sleeps: list[float] = []
        exp_attempts = 0

        def flaky_exp(*args):
            nonlocal exp_attempts
            exp_attempts += 1
            if exp_attempts <= 2:
                return WireResponse(503, {}, b"busy")
            return WireResponse(200, {}, b"")

        run_exec(make_client_with_ops([good_op], upload_fn=flaky_exp, clock=lambda: 100.0, sleeper=exp_sleeps.append))
        self.assertEqual(exp_sleeps, [1.0, 2.0])

        capped_sleeps: list[float] = []
        cap_attempts = 0

        def flaky_retry_after(*args):
            nonlocal cap_attempts
            cap_attempts += 1
            if cap_attempts == 1:
                return WireResponse(429, {"Retry-After": "120"}, b"slow down")
            return WireResponse(200, {}, b"")

        # upload_timeout=10, start=100.0 -> deadline=110.0, clock returns 105.0 on retry -> remaining=5.0 -> capped to 5.0
        cap_ticks = iter([100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 105.0])
        run_exec(make_client_with_ops([good_op], upload_fn=flaky_retry_after, clock=lambda: next(cap_ticks, 105.0), sleeper=capped_sleeps.append))
        self.assertEqual(capped_sleeps, [5.0])

        # Cancellation fails closed
        with self.assertRaises(DirectDeliveryError) as ctx_cancel:
            run_exec(make_client_with_ops([good_op], cancel=lambda: True))
        self.assertEqual(ctx_cancel.exception.code, "upload-cancelled")

        # Overall deadline timeout fails closed
        ticks = iter([100.0, 200.0])
        with self.assertRaises(DirectDeliveryError) as ctx_timeout:
            run_exec(make_client_with_ops([good_op], clock=lambda: next(ticks, 200.0)))
        self.assertEqual(ctx_timeout.exception.code, "upload-timeout")

    def test_asc_step2_jwt_leak_no_eager_auth_and_data_type_check(self):
        # Rotating JWT provider must be called 0 times if cancelled, 5 times on full run (no eager pre-Step-1 call),
        # and Step-2's exact JWT must be rejected if echoed in uploadOperations headers.
        token_calls: list[str] = []

        def rotating_token() -> str:
            tok = f"eyJhbGciOiJFUzI1NiJ9.ROTATING-JWT-{len(token_calls) + 1}.sig"
            token_calls.append(tok)
            return tok

        # 0 calls when cancelled immediately
        cancelled_client = AscDirectDelivery(
            token_provider=rotating_token,
            transport=_FakeTransport(lambda *a: (_ for _ in ()).throw(AssertionError("no HTTP"))),
            cancel_check=lambda: True,
        )
        p_cancel = cancelled_client.prepare(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            version_string="1.0.0",
            ipa_filename="App.ipa",
            ipa_bytes=VALID_IPA,
            allow_unverified_build_uploads_api=True,
        )
        confirm_delivery(p_cancel, expected_digest=p_cancel.confirmation_digest, explicit_confirm=True)
        with self.assertRaises(DirectDeliveryError) as ctx_c:
            cancelled_client.execute(p_cancel)
        self.assertEqual(ctx_c.exception.code, "upload-cancelled")
        self.assertEqual(token_calls, [])

        # Step-2 exact JWT leaked in uploadOperations is rejected
        def leak_step2_handler(method, url, headers, body):
            if method == "POST" and url.endswith("/v1/buildUploads"):
                return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-rot"}}).encode())
            if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                step2_jwt = headers["Authorization"].removeprefix("Bearer ")
                return WireResponse(201, {}, json.dumps({
                    "data": {
                        "type": "buildUploadFiles",
                        "id": "buf-rot",
                        "attributes": {
                            "uploadOperations": [{
                                "method": "PUT",
                                "url": "https://store-01.blobstore.apple.com/p1",
                                "offset": 0,
                                "length": len(VALID_IPA),
                                "requestHeaders": [{"name": "X-Leaked", "value": step2_jwt}],
                            }]
                        },
                    }
                }).encode())
            raise AssertionError(f"Unexpected: {method} {url}")

        leak_client = AscDirectDelivery(token_provider=rotating_token, transport=_FakeTransport(leak_step2_handler))
        p_leak = leak_client.prepare(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            version_string="1.0.0",
            ipa_filename="App.ipa",
            ipa_bytes=VALID_IPA,
            allow_unverified_build_uploads_api=True,
        )
        confirm_delivery(p_leak, expected_digest=p_leak.confirmation_digest, explicit_confirm=True)
        with self.assertRaises(DirectDeliveryError) as ctx_l:
            leak_client.execute(p_leak)
        self.assertEqual(ctx_l.exception.code, "invalid-upload-operation")
        self.assertEqual(len(token_calls), 2)  # Exactly Step 1 + Step 2, zero eager call!

        # Step 2 wrong data.type rejected
        def bad_type_step2(method, url, headers, body):
            if method == "POST" and url.endswith("/v1/buildUploads"):
                return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-t"}}).encode())
            if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                return WireResponse(201, {}, json.dumps({
                    "data": {"type": "wrongType", "id": "buf-t", "attributes": {"uploadOperations": []}}
                }).encode())
            raise AssertionError(f"Unexpected: {method} {url}")

        bad_type_client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT, transport=_FakeTransport(bad_type_step2))
        p_bt = bad_type_client.prepare(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            version_string="1.0.0",
            ipa_filename="App.ipa",
            ipa_bytes=VALID_IPA,
            allow_unverified_build_uploads_api=True,
        )
        confirm_delivery(p_bt, expected_digest=p_bt.confirmation_digest, explicit_confirm=True)
        with self.assertRaises(DirectDeliveryError) as ctx_bt:
            bad_type_client.execute(p_bt)
        self.assertEqual(ctx_bt.exception.code, "invalid-build-upload-file-response")

    def test_ipa_filename_extension_fifo_mtime_toctou_and_darwin_alias(self):
        from mobile_release.direct_store_delivery import _reject_ancestor_symlinks_path

        client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT)

        # Strict ipaFilename regex
        for bad_name in (".ipa", "..ipa", "-app.ipa", "App Name.ipa", "App\n.ipa", "App.IPA", "a" * 125 + ".ipa"):
            with self.assertRaises(DirectDeliveryError) as ctx:
                client.prepare(
                    capability=self._cap(),
                    operation="ipa-build-upload",
                    app_id="app123",
                    version_string="1.0.0",
                    ipa_filename=bad_name,
                    ipa_bytes=VALID_IPA,
                    allow_unverified_build_uploads_api=True,
                )
            self.assertEqual(ctx.exception.code, "invalid-ipa-filename", f"bad_name={bad_name!r}")

        # ipa_path suffix enforced even when ipa_filename is explicitly provided
        with tempfile.TemporaryDirectory() as tmp:
            wrong_ext = Path(tmp) / "not-an-ipa.zip"
            wrong_ext.write_bytes(VALID_IPA)
            with self.assertRaises(DirectDeliveryError) as ctx_ext:
                client.prepare(
                    capability=self._cap(),
                    operation="ipa-build-upload",
                    app_id="app123",
                    version_string="1.0.0",
                    ipa_path=wrong_ext,
                    ipa_filename="App.ipa",
                    allow_unverified_build_uploads_api=True,
                )
            self.assertEqual(ctx_ext.exception.code, "invalid-artifact-extension")

            # FIFO path does not hang (O_NONBLOCK) and fails closed
            if hasattr(os, "mkfifo"):
                fifo_path = Path(tmp) / "trap.ipa"
                os.mkfifo(fifo_path)
                with self.assertRaises(DirectDeliveryError) as ctx_fifo:
                    client.prepare(
                        capability=self._cap(),
                        operation="ipa-build-upload",
                        app_id="app123",
                        version_string="1.0.0",
                        ipa_path=fifo_path,
                        allow_unverified_build_uploads_api=True,
                    )
                self.assertIn(ctx_fifo.exception.code, ("unsafe-artifact-path", "missing-artifact"))

            # Same-size in-place mtime mutation caught by (st_mtime_ns, st_ctime_ns) in file_id
            ipa_path = Path(tmp) / "SameSize.ipa"
            ipa_path.write_bytes(VALID_IPA)

            def asc_stub(method, url, headers, body):
                if method == "POST" and url.endswith("/v1/buildUploads"):
                    return WireResponse(201, {}, json.dumps({"data": {"type": "buildUploads", "id": "bu-m"}}).encode())
                if method == "POST" and url.endswith("/v1/buildUploadFiles"):
                    return WireResponse(201, {}, json.dumps({
                        "data": {
                            "type": "buildUploadFiles",
                            "id": "buf-m",
                            "attributes": {
                                "uploadOperations": [{
                                    "method": "PUT",
                                    "url": "https://store-01.blobstore.apple.com/p1",
                                    "offset": 0,
                                    "length": len(VALID_IPA),
                                    "requestHeaders": [],
                                }]
                            },
                        }
                    }).encode())
                raise AssertionError(f"Unexpected: {method} {url}")

            mtime_client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT, transport=_FakeTransport(asc_stub))
            plan_m = mtime_client.prepare(
                capability=self._cap(),
                operation="ipa-build-upload",
                app_id="app123",
                version_string="1.0.0",
                ipa_path=ipa_path,
                allow_unverified_build_uploads_api=True,
            )
            confirm_delivery(plan_m, expected_digest=plan_m.confirmation_digest, explicit_confirm=True)
            st_before = os.stat(ipa_path)
            os.utime(ipa_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns + 1_000_000_000))
            with self.assertRaises(DirectDeliveryError) as ctx_mtime:
                mtime_client.execute(plan_m)
            self.assertEqual(ctx_mtime.exception.code, "artifact-modified-during-upload")

        # Checked root-owned Darwin /tmp -> private/tmp alias admitted, non-root refused
        def make_stat(mode: int, uid: int = 0):
            return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))

        fake_stats_ok = {
            Path("/"): make_stat(stat.S_IFDIR | 0o755, 0),
            Path("/tmp"): make_stat(stat.S_IFLNK | 0o777, 0),
            Path("/private"): make_stat(stat.S_IFDIR | 0o755, 0),
            Path("/private/tmp"): make_stat(stat.S_IFDIR | stat.S_ISVTX | 0o777, 0),
            Path("/private/tmp/work"): make_stat(stat.S_IFDIR | 0o700, 501),
            Path("/private/tmp/work/App.ipa"): make_stat(stat.S_IFREG | 0o600, 501),
        }
        with mock.patch("mobile_release.direct_store_delivery.sys.platform", "darwin"), \
             mock.patch("mobile_release.direct_store_delivery.os.lstat", side_effect=lambda p: fake_stats_ok[Path(p)]), \
             mock.patch("mobile_release.direct_store_delivery.os.readlink", return_value="private/tmp"):
            resolved = _reject_ancestor_symlinks_path(Path("/tmp/work/App.ipa"), provider="app-store-connect")
            self.assertEqual(resolved, Path("/private/tmp/work/App.ipa"))

        fake_stats_bad_uid = dict(fake_stats_ok)
        fake_stats_bad_uid[Path("/tmp")] = make_stat(stat.S_IFLNK | 0o777, 501)
        with mock.patch("mobile_release.direct_store_delivery.sys.platform", "darwin"), \
             mock.patch("mobile_release.direct_store_delivery.os.lstat", side_effect=lambda p: fake_stats_bad_uid[Path(p)]), \
             mock.patch("mobile_release.direct_store_delivery.os.readlink", return_value="private/tmp"):
            with self.assertRaises(DirectDeliveryError) as ctx_bad_uid:
                _reject_ancestor_symlinks_path(Path("/tmp/work/App.ipa"), provider="app-store-connect")
            self.assertEqual(ctx_bad_uid.exception.code, "unsafe-artifact-path")

    def test_asc_midflight_error_redacts_jwt_and_handles_429_500_malformed(self):
        for status, body, expected_code in (
            (429, json.dumps({"errors": [{"code": "RATE_LIMIT_EXCEEDED", "detail": SECRET_ASC_JWT}]}).encode(), "rate-limited"),
            (500, json.dumps({"errors": [{"code": "INTERNAL_ERROR", "detail": SECRET_ASC_JWT}]}).encode(), "server-error"),
            (200, b"NOT JSON " + SECRET_ASC_JWT.encode(), "invalid-response"),
        ):
            client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT, transport=_FakeTransport(lambda *a, s=status, b=body: WireResponse(s, {}, b)))
            plan = client.prepare(
                capability=self._cap(),
                operation="testflight-beta-notes",
                app_id="app123",
                beta_localization_id="loc-1",
                whats_new="notes",
            )
            confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
            with self.assertRaises(DirectDeliveryError) as ctx:
                client.execute(plan)
            self.assertEqual(ctx.exception.code, expected_code)
            self.assertNotIn(SECRET_ASC_JWT, str(ctx.exception))
            self.assertNotIn(SECRET_ASC_JWT, json.dumps(ctx.exception.as_dict()))


class DirectDeliverySecurityBoundaryTests(unittest.TestCase):
    def test_capability_gate_refuses_when_store_uploads_disabled(self):
        disabled = CapabilityContext(store_uploads_enabled=False, platform_os="darwin")
        play = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
        asc = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT)

        self.assertFalse(play.preflight(capability=disabled, package_name="com.example.app").ready)
        with self.assertRaises(DirectDeliveryError) as ctx:
            play.prepare(capability=disabled, package_name="com.example.app", artifact_bytes=VALID_ZIP)
        self.assertEqual(ctx.exception.code, "capability-disabled")

        self.assertFalse(asc.preflight(capability=disabled, operation="testflight-beta-notes", app_id="app123").ready)
        with self.assertRaises(DirectDeliveryError) as ctx:
            asc.prepare(
                capability=disabled,
                operation="testflight-beta-notes",
                app_id="app123",
                beta_localization_id="loc-1",
                whats_new="notes",
            )
        self.assertEqual(ctx.exception.code, "capability-disabled")

    def test_origin_allowlist_and_redirect_refusal(self):
        play_http = HardenedStoreHttpTransport(frozenset({PLAY_HOST}))
        asc_http = HardenedStoreHttpTransport(frozenset({ASC_HOST}))

        for bad_url in (
            "http://androidpublisher.googleapis.com/androidpublisher/v3/applications/a.b/edits",
            "https://evil.example.com/androidpublisher/v3/applications/a.b/edits",
            "https://user:pass@androidpublisher.googleapis.com/androidpublisher/v3/edits",
            "https://androidpublisher.googleapis.com:8443/androidpublisher/v3/edits",
            "https://api.appstoreconnect.apple.com/v1/apps#frag",
        ):
            with self.assertRaises(DirectDeliveryError) as ctx:
                play_http.validate_url(bad_url)
            self.assertEqual(ctx.exception.code, "forbidden-origin")
        asc_http.validate_url("https://api.appstoreconnect.apple.com/v1/apps")

        # 302 redirect on transport must fail closed with redirect-refused
        redirect_transport = _FakeTransport(lambda *a: WireResponse(302, {"location": "https://evil.example.com"}, b""))
        play = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN, transport=redirect_transport)
        plan = play.prepare(
            capability=CapabilityContext(store_uploads_enabled=True),
            package_name="com.example.app",
            artifact_bytes=VALID_ZIP,
        )
        confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
        with self.assertRaises(DirectDeliveryError) as ctx:
            play.execute(plan)
        self.assertEqual(ctx.exception.code, "redirect-refused")

    def test_corrupt_non_zip_artifact_refused(self):
        play = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
        with self.assertRaises(DirectDeliveryError) as ctx:
            play.prepare(
                capability=CapabilityContext(store_uploads_enabled=True),
                package_name="com.example.app",
                artifact_bytes=b"NOT-A-ZIP-FILE",
            )
        self.assertEqual(ctx.exception.code, "invalid-artifact-magic")

        # 4-byte fake ZIP magic with invalid structure must also fail closed
        with self.assertRaises(DirectDeliveryError) as ctx2:
            play.prepare(
                capability=CapabilityContext(store_uploads_enabled=True),
                package_name="com.example.app",
                artifact_bytes=b"PK\x03\x04" + b"\x00" * 64,
            )
        self.assertEqual(ctx2.exception.code, "invalid-artifact-archive")

        # Valid ZIP lacking AAB manifest/BundleConfig must fail closed
        with self.assertRaises(DirectDeliveryError) as ctx3:
            play.prepare(
                capability=CapabilityContext(store_uploads_enabled=True),
                package_name="com.example.app",
                artifact_bytes=_make_zip({"hello.txt": b"hi"}),
            )
        self.assertEqual(ctx3.exception.code, "invalid-aab-structure")

    def test_cross_invocation_replay_fence_and_forged_capability_refused(self):
        from mobile_release._desktop_direct_store_delivery_engine import dispatch

        # Renderer JSON alone cannot forge storeUploadsEnabled without trusted host capability
        forged = dispatch({
            "provider": "app-store-connect",
            "phase": "preflight",
            "storeUploadsEnabled": True,
            "operation": "testflight-beta-notes",
            "appId": "app123",
        })
        self.assertTrue(forged["ok"])
        self.assertFalse(forged["data"]["ready"])
        self.assertIn("capability-disabled:storeUploads", forged["data"]["blockers"])

        # Cross-invocation replay fence rejects second execute with same confirmation digest
        calls = 0

        def handler(method, url, headers, body):
            nonlocal calls
            calls += 1
            return WireResponse(200, {}, json.dumps({"data": {"id": "loc-1"}}).encode())

        with tempfile.TemporaryDirectory() as tmp:
            fence = Path(tmp) / "replay.json"
            cap = CapabilityContext(store_uploads_enabled=True, platform_os="linux")
            prep = dispatch(
                {
                    "provider": "app-store-connect",
                    "phase": "prepare",
                    "operation": "testflight-beta-notes",
                    "appId": "app123",
                    "betaLocalizationId": "loc-1",
                    "whatsNew": "Release notes",
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertTrue(prep["ok"])
            digest = prep["data"]["confirmationDigest"]
            exec_env = {
                "provider": "app-store-connect",
                "phase": "execute",
                "operation": "testflight-beta-notes",
                "appId": "app123",
                "betaLocalizationId": "loc-1",
                "whatsNew": "Release notes",
                "confirmationDigest": digest,
                "explicitConfirm": True,
                "accessToken": SECRET_ASC_JWT,
            }
            first = dispatch(exec_env, transport=_FakeTransport(handler), trusted_capability=cap, replay_store=fence)
            self.assertTrue(first["ok"])
            second = dispatch(exec_env, transport=_FakeTransport(handler), trusted_capability=cap, replay_store=fence)
            self.assertFalse(second["ok"])
            self.assertEqual(second["error"]["code"], "plan-consumed")
            self.assertEqual(calls, 1)

    def test_cli_symlink_artifact_rejected(self):
        from mobile_release import cli
        from contextlib import redirect_stdout
        from io import StringIO

        with tempfile.TemporaryDirectory() as tmp:
            real_aab = Path(tmp) / "real.aab"
            real_aab.write_bytes(VALID_AAB)
            link_aab = Path(tmp) / "link.aab"
            link_aab.symlink_to(real_aab)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = cli.main([
                    "deliver",
                    "--provider", "google-play",
                    "--phase", "prepare",
                    "--package-name", "com.example.demo",
                    "--artifact", str(link_aab),
                    "--allow-store-uploads",
                    "--format", "json",
                ])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"], "missing-artifactPath")


class DirectStoreDeliveryEngineAndCliTests(unittest.TestCase):
    def test_engine_dispatch_preflight_prepare_and_execute(self):
        from mobile_release._desktop_direct_store_delivery_engine import dispatch
        from mobile_release import cli
        import tempfile
        from pathlib import Path
        from contextlib import redirect_stdout
        from io import StringIO

        out = dispatch({
            "provider": "google-play",
            "phase": "preflight",
            "storeUploadsEnabled": False,
            "packageName": "com.example.demo",
            "track": "production",
            "releaseStatus": "completed",
        })
        self.assertTrue(out["ok"])
        self.assertFalse(out["data"]["ready"])
        self.assertIn("capability-disabled:storeUploads", out["data"]["blockers"])
        self.assertIn("production-requires-draft-only", out["data"]["blockers"])

        with tempfile.TemporaryDirectory() as tmp:
            aab = Path(tmp) / "app-release.aab"
            aab.write_bytes(VALID_ZIP)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = cli.main([
                    "deliver",
                    "--provider", "google-play",
                    "--phase", "prepare",
                    "--package-name", "com.example.demo",
                    "--track", "internal",
                    "--release-status", "draft",
                    "--artifact", str(aab),
                    "--allow-store-uploads",
                    "--format", "json",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["phase"], "prepare")
            self.assertEqual(len(payload["data"]["confirmationDigest"]), 64)
            self.assertEqual(payload["data"]["target"], "track:internal")

            # Engine refuses mismatched artifact suffix (.zip for aab, .aab for apk)
            bad_ext = Path(tmp) / "wrong.zip"
            bad_ext.write_bytes(VALID_ZIP)
            res_bad_ext = dispatch(
                {
                    "provider": "google-play",
                    "phase": "prepare",
                    "packageName": "com.example.demo",
                    "artifactKind": "aab",
                    "artifactPath": str(bad_ext),
                },
                trusted_capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"),
            )
            self.assertFalse(res_bad_ext["ok"])
            self.assertEqual(res_bad_ext["error"]["code"], "invalid-artifact-extension")

            res_apk_mismatch = dispatch(
                {
                    "provider": "google-play",
                    "phase": "prepare",
                    "packageName": "com.example.demo",
                    "artifactKind": "apk",
                    "artifactPath": str(aab),
                },
                trusted_capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"),
            )
            self.assertFalse(res_apk_mismatch["ok"])
            self.assertEqual(res_apk_mismatch["error"]["code"], "invalid-artifact-extension")

        buf2 = StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main([
                "deliver",
                "--provider", "app-store-connect",
                "--phase", "preflight",
                "--operation", "ipa-build-upload",
                "--app-id", "123456789",
                "--allow-store-uploads",
                "--format", "json",
            ])
        self.assertEqual(rc2, 0)
        payload2 = json.loads(buf2.getvalue())
        self.assertFalse(payload2["data"]["ready"])
        self.assertEqual(payload2["data"]["verificationStatus"], ASC_BUILD_UPLOAD_VERIFICATION_STATUS)
        self.assertIn("unverified-build-uploads-api-opt-in-required", payload2["data"]["blockers"])

    def test_replay_fence_locking_strict_hex_nofollow_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            fence_path = Path(tmp) / "replay.json"
            fence = ReplayFence(fence_path)
            digest_a = "a" * 64
            digest_b = "b" * 64

            # Invalid non-hex digest refused
            with self.assertRaises(DirectDeliveryError) as ctx_bad:
                fence.claim("Z" * 64, provider="google-play")
            self.assertEqual(ctx_bad.exception.code, "invalid-digest")

            # Concurrent claims of same digest allow strictly one winner
            results: list[str] = []
            lock = threading.Lock()
            barrier = threading.Barrier(6)

            def worker():
                barrier.wait()
                try:
                    fence.claim(digest_a, provider="google-play")
                    with lock:
                        results.append("ok")
                except DirectDeliveryError as exc:
                    with lock:
                        results.append(exc.code)

            threads = [threading.Thread(target=worker) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results.count("ok"), 1)
            self.assertEqual(results.count("plan-consumed"), 5)

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(fence_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(Path(tmp) / "replay.json.lock").st_mode), 0o600)

            # Corrupt / non-64-hex consumed entries fail closed
            fence_path.write_text(json.dumps({"schemaVersion": 1, "consumed": ["not-a-sha256"]}), encoding="utf-8")
            with self.assertRaises(DirectDeliveryError) as ctx_corrupt:
                fence.claim(digest_b, provider="google-play")
            self.assertEqual(ctx_corrupt.exception.code, "corrupt-replay-store")

            fence_path.write_text(json.dumps({"schemaVersion": 1, "consumed": ["A" * 64]}), encoding="utf-8")
            with self.assertRaises(DirectDeliveryError) as ctx_upper:
                fence.claim(digest_b, provider="google-play")
            self.assertEqual(ctx_upper.exception.code, "corrupt-replay-store")

            # Corrupt schema fails closed
            fence_path.write_text(json.dumps({"schemaVersion": 2, "consumed": []}), encoding="utf-8")
            with self.assertRaises(DirectDeliveryError) as ctx_schema:
                fence.claim(digest_b, provider="google-play")
            self.assertEqual(ctx_schema.exception.code, "corrupt-replay-store")

            # Symlink replay fence fails closed
            target_file = Path(tmp) / "other.json"
            target_file.write_text(json.dumps({"schemaVersion": 1, "consumed": []}), encoding="utf-8")
            sym_fence_path = Path(tmp) / "sym-replay.json"
            sym_fence_path.symlink_to(target_file)
            with self.assertRaises(DirectDeliveryError) as ctx_sym:
                ReplayFence(sym_fence_path).claim(digest_b, provider="google-play")
            self.assertEqual(ctx_sym.exception.code, "unsafe-replay-store")

    def test_engine_dispatch_refuses_truthy_string_boolean_gates(self):
        from mobile_release._desktop_direct_store_delivery_engine import dispatch
        from unittest import mock

        with mock.patch.dict(os.environ, {"MRK_ALLOW_STORE_UPLOADS": "1"}):
            # Truthy string "false" must NOT enable storeUploadsEnabled
            out_cap = dispatch({
                "provider": "google-play",
                "phase": "preflight",
                "storeUploadsEnabled": "false",
                "packageName": "com.example.demo",
                "track": "internal",
                "releaseStatus": "draft",
            })
            self.assertTrue(out_cap["ok"])
            self.assertFalse(out_cap["data"]["ready"])
            self.assertIn("capability-disabled:storeUploads", out_cap["data"]["blockers"])

            # Truthy string "false" must NOT opt into unverified ASC Build Uploads API 4.1
            out_asc_pre = dispatch({
                "provider": "app-store-connect",
                "phase": "preflight",
                "storeUploadsEnabled": True,
                "operation": "ipa-build-upload",
                "appId": "123456789",
                "allowUnverifiedBuildUploadsApi": "false",
            })
            self.assertTrue(out_asc_pre["ok"])
            self.assertFalse(out_asc_pre["data"]["ready"])
            self.assertIn("unverified-build-uploads-api-opt-in-required", out_asc_pre["data"]["blockers"])

        cap = CapabilityContext(store_uploads_enabled=True, platform_os="linux")
        with tempfile.TemporaryDirectory() as tmp:
            aab = Path(tmp) / "app.aab"
            aab.write_bytes(VALID_AAB)
            fence = Path(tmp) / "replay.json"
            prep_play = dispatch(
                {
                    "provider": "google-play",
                    "phase": "prepare",
                    "packageName": "com.example.demo",
                    "track": "production",
                    "releaseStatus": "draft",
                    "artifactKind": "aab",
                    "artifactPath": str(aab),
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertTrue(prep_play["ok"])
            digest_play = prep_play["data"]["confirmationDigest"]

            # Truthy string "false" must NOT satisfy explicitConfirm
            bad_explicit = dispatch(
                {
                    "provider": "google-play",
                    "phase": "execute",
                    "packageName": "com.example.demo",
                    "track": "production",
                    "releaseStatus": "draft",
                    "artifactKind": "aab",
                    "artifactPath": str(aab),
                    "confirmationDigest": digest_play,
                    "explicitConfirm": "false",
                    "productionConfirm": True,
                    "productionTargetEcho": "track:production",
                    "accessToken": SECRET_PLAY_TOKEN,
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertFalse(bad_explicit["ok"])
            self.assertEqual(bad_explicit["error"]["code"], "confirmation-required")

            # Truthy string "false" must NOT satisfy productionConfirm
            bad_prod = dispatch(
                {
                    "provider": "google-play",
                    "phase": "execute",
                    "packageName": "com.example.demo",
                    "track": "production",
                    "releaseStatus": "draft",
                    "artifactKind": "aab",
                    "artifactPath": str(aab),
                    "confirmationDigest": digest_play,
                    "explicitConfirm": True,
                    "productionConfirm": "false",
                    "productionTargetEcho": "track:production",
                    "accessToken": SECRET_PLAY_TOKEN,
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertFalse(bad_prod["ok"])
            self.assertEqual(bad_prod["error"]["code"], "production-confirmation-required")

            # ASC execute with truthy string explicitConfirm must fail closed
            prep_asc = dispatch(
                {
                    "provider": "app-store-connect",
                    "phase": "prepare",
                    "operation": "testflight-beta-notes",
                    "appId": "app123",
                    "betaLocalizationId": "loc-1",
                    "whatsNew": "Notes",
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertTrue(prep_asc["ok"])
            bad_asc_explicit = dispatch(
                {
                    "provider": "app-store-connect",
                    "phase": "execute",
                    "operation": "testflight-beta-notes",
                    "appId": "app123",
                    "betaLocalizationId": "loc-1",
                    "whatsNew": "Notes",
                    "confirmationDigest": prep_asc["data"]["confirmationDigest"],
                    "explicitConfirm": "0",
                    "accessToken": SECRET_ASC_JWT,
                },
                trusted_capability=cap,
                replay_store=fence,
            )
            self.assertFalse(bad_asc_explicit["ok"])
            self.assertEqual(bad_asc_explicit["error"]["code"], "confirmation-required")


class SealedDirectDeliveryWorkerTests(unittest.TestCase):
    @staticmethod
    def _build_sealed_body(envelope: dict, material: bytes) -> bytes:
        from mobile_release._desktop_direct_store_delivery_engine import DIRECT_DELIVERY_MATERIAL_MAGIC

        header = json.dumps(envelope, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        return header + DIRECT_DELIVERY_MATERIAL_MAGIC + len(material).to_bytes(4, "big") + material

    def test_sealed_frame_parser_bounds_and_secret_key_refusal(self):
        from mobile_release._desktop_direct_store_delivery_engine import (
            DIRECT_DELIVERY_MATERIAL_MAGIC,
            _parse_sealed_frame,
        )

        body = self._build_sealed_body({"provider": "google-play", "phase": "reconcile"}, b"material-bytes")
        env, mat = _parse_sealed_frame(body, max_material_bytes=1024, provider="google-play")
        self.assertEqual(env["provider"], "google-play")
        self.assertEqual(mat, b"material-bytes")

        # Secret keys in JSON envelope must be refused (top-level and nested)
        for bad_env in (
            {"provider": "google-play", "accessToken": "ya29.secret"},
            {"provider": "app-store-connect", "privateKey": "-----BEGIN PRIVATE KEY-----"},
            {"provider": "google-play", "nested": {"client_secret": "xyz"}},
            {"provider": "google-play", "items": [{"authorization": "Bearer x"}]},
        ):
            with self.assertRaises(DirectDeliveryError) as ctx:
                _parse_sealed_frame(self._build_sealed_body(bad_env, b"ok"), max_material_bytes=1024, provider="google-play")
            self.assertEqual(ctx.exception.code, "invalid-request")

        # Missing/corrupt material framing and length mismatch refused
        for bad_raw in (
            b"no-newline",
            b"{}\nWRONG-MAGIC\x00\x00\x00\x02ok",
            b"{}\n" + DIRECT_DELIVERY_MATERIAL_MAGIC + b"\x00\x00",
            b"{}\n" + DIRECT_DELIVERY_MATERIAL_MAGIC + (0).to_bytes(4, "big"),
            b"{}\n" + DIRECT_DELIVERY_MATERIAL_MAGIC + (6).to_bytes(4, "big") + b"short",
            b"{}\n" + DIRECT_DELIVERY_MATERIAL_MAGIC + (4).to_bytes(4, "big") + b"short",
            b"{}\n" + DIRECT_DELIVERY_MATERIAL_MAGIC + (2000).to_bytes(4, "big") + b"x" * 2000,
        ):
            with self.assertRaises(DirectDeliveryError):
                _parse_sealed_frame(bad_raw, max_material_bytes=1024, provider="google-play")

    def test_main_asc_sealed_execute_reconcile_replay_and_auth_sanitization(self):
        from mobile_release._desktop_direct_store_delivery_engine import main_asc_sealed
        from mobile_release.asc_transport import AscCredentialError, AscTransportError

        class _BufOut:
            def __init__(self):
                self.buffer = io.BytesIO()

        def run_asc(body: bytes, *, factory=None, transport=None):
            fake_out = _BufOut()
            with mock.patch("mobile_release._desktop_direct_store_delivery_engine.sys.stdout", fake_out):
                rc = main_asc_sealed(body, started=0.0, token_provider_factory=factory, transport=transport)
            raw = fake_out.buffer.getvalue()
            self.assertEqual(rc, 0)
            self.assertTrue(raw.endswith(b"\n"))
            self.assertNotIn(b"\n", raw[:-1])
            return json.loads(raw.decode("ascii"))

        with tempfile.TemporaryDirectory() as tmp:
            replay_path = Path(tmp) / "direct-delivery-replay.json"
            asc = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT)
            plan = asc.prepare(
                capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"),
                operation="testflight-beta-notes",
                app_id="123456789",
                beta_localization_id="loc-1",
                whats_new="Sealed TestFlight notes",
            )

            seen_material: list[tuple[str, str, bytes]] = []

            def fake_factory(key_id: str, issuer_id: str, p8: bytes):
                seen_material.append((key_id, issuer_id, p8))
                return lambda: SECRET_ASC_JWT

            def asc_handler(method, url, headers, body):
                self.assertEqual(headers["Authorization"], f"Bearer {SECRET_ASC_JWT}")
                if method == "PATCH" and url.endswith("/v1/betaBuildLocalizations/loc-1"):
                    return WireResponse(200, {}, json.dumps({"data": {"id": "loc-1"}}).encode())
                if method == "GET" and url.endswith("/v1/buildUploads/bu-55"):
                    return WireResponse(200, {}, json.dumps({
                        "data": {"id": "bu-55", "attributes": {"state": {"state": "COMPLETE"}}}
                    }).encode())
                raise AssertionError(f"Unexpected: {method} {url}")

            exec_env = {
                "provider": "app-store-connect",
                "phase": "execute",
                "keyId": "ABCDEFGHIJ",
                "issuerId": "12345678-1234-1234-1234-123456789abc",
                "trustedStoreUploadsEnabled": True,
                "replayStorePath": str(replay_path),
                "operation": "testflight-beta-notes",
                "appId": "123456789",
                "releaseType": "MANUAL",
                "betaLocalizationId": "loc-1",
                "whatsNew": "Sealed TestFlight notes",
                "confirmationDigest": plan.confirmation_digest,
                "explicitConfirm": True,
            }
            p8_bytes = b"SYNTHETIC-P8-SECRET-MATERIAL"
            res = run_asc(
                self._build_sealed_body(exec_env, p8_bytes),
                factory=fake_factory,
                transport=_FakeTransport(asc_handler),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["phase"], "execute")
            self.assertTrue(res["data"]["outcome"]["updated"])
            self.assertEqual(seen_material, [("ABCDEFGHIJ", "12345678-1234-1234-1234-123456789abc", p8_bytes)])
            self.assertNotIn(SECRET_ASC_JWT, json.dumps(res))
            self.assertNotIn("SYNTHETIC-P8-SECRET-MATERIAL", json.dumps(res))

            # Replay against the same replayStorePath fails closed
            res_replay = run_asc(
                self._build_sealed_body(exec_env, p8_bytes),
                factory=fake_factory,
                transport=_FakeTransport(asc_handler),
            )
            self.assertFalse(res_replay["ok"])
            self.assertEqual(res_replay["error"]["code"], "plan-consumed")

            # Missing or relative replayStorePath fails closed
            for bad_replay in (None, "relative/replay.json", "/tmp/../escape.json"):
                bad_env = dict(exec_env)
                bad_env["replayStorePath"] = bad_replay
                res_bad_rp = run_asc(
                    self._build_sealed_body(bad_env, p8_bytes),
                    factory=fake_factory,
                    transport=_FakeTransport(asc_handler),
                )
                self.assertFalse(res_bad_rp["ok"])
                self.assertEqual(res_bad_rp["error"]["code"], "unsafe-replay-store")

            # ReplayFence rejects symlinked or reparse-point parent directories (mocked across all OSes + real symlink on POSIX)
            import types
            from mobile_release.direct_store_delivery import ReplayFence
            fake_sym_stat = types.SimpleNamespace(
                st_mode=stat.S_IFLNK | 0o777,
                st_uid=1000,
                st_file_attributes=0,
            )
            fake_reparse_stat = types.SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700,
                st_uid=1000,
                st_file_attributes=0x400,
            )
            real_lstat = os.lstat
            sym_parent = Path(tmp).resolve() / "sym-parent"
            for injected_stat in (fake_sym_stat, fake_reparse_stat):
                with mock.patch(
                    "mobile_release.direct_store_delivery.os.lstat",
                    side_effect=lambda p, _s=injected_stat: _s if Path(p) == sym_parent else real_lstat(p),
                ):
                    with self.assertRaises(DirectDeliveryError) as ctx_sym_parent:
                        ReplayFence(sym_parent / "replay.json").claim(plan.confirmation_digest, provider="app-store-connect")
                    self.assertEqual(ctx_sym_parent.exception.code, "unsafe-replay-store")
            if os.name == "posix":
                real_dir = Path(tmp) / "real-replay-dir"
                real_dir.mkdir()
                link_dir = Path(tmp) / "link-replay-dir"
                os.symlink(real_dir, link_dir)
                with self.assertRaises(DirectDeliveryError) as ctx_real_sym:
                    ReplayFence(link_dir / "replay.json").claim(plan.confirmation_digest, provider="app-store-connect")
                self.assertEqual(ctx_real_sym.exception.code, "unsafe-replay-store")
                with self.assertRaises(DirectDeliveryError) as ctx_nested_sym:
                    ReplayFence(link_dir / "nested" / "replay.json").claim(plan.confirmation_digest, provider="app-store-connect")
                self.assertEqual(ctx_nested_sym.exception.code, "unsafe-replay-store")

            # Reconcile succeeds even when trustedStoreUploadsEnabled=False
            rec_env = {
                "provider": "app-store-connect",
                "phase": "reconcile",
                "keyId": "ABCDEFGHIJ",
                "issuerId": "12345678-1234-1234-1234-123456789abc",
                "trustedStoreUploadsEnabled": False,
                "buildUploadId": "bu-55",
            }
            res_rec = run_asc(
                self._build_sealed_body(rec_env, p8_bytes),
                factory=fake_factory,
                transport=_FakeTransport(asc_handler),
            )
            self.assertTrue(res_rec["ok"])
            self.assertEqual(res_rec["phase"], "reconcile")
            self.assertTrue(res_rec["data"]["matched"])

            # Auth errors from AscCredentials / AscTransport are sanitized (no secret echo)
            res_cred_err = run_asc(
                self._build_sealed_body(rec_env, p8_bytes),
                factory=lambda *_: (_ for _ in ()).throw(AscCredentialError("SECRET-KEY-DETAIL")),
                transport=_FakeTransport(asc_handler),
            )
            self.assertFalse(res_cred_err["ok"])
            self.assertEqual(res_cred_err["error"]["code"], "invalid-credentials")
            self.assertNotIn("SECRET-KEY-DETAIL", json.dumps(res_cred_err))

            res_auth_err = run_asc(
                self._build_sealed_body(rec_env, p8_bytes),
                factory=lambda *_: (lambda: (_ for _ in ()).throw(AscTransportError("SECRET-SIGN-DETAIL"))),
                transport=_FakeTransport(asc_handler),
            )
            self.assertFalse(res_auth_err["ok"])
            self.assertEqual(res_auth_err["error"]["code"], "auth-failed")
            self.assertNotIn("SECRET-SIGN-DETAIL", json.dumps(res_auth_err))

    def test_main_play_sealed_vault_execute_adc_reconcile_and_auth_sanitization(self):
        from mobile_release._desktop_direct_store_delivery_engine import main_play_sealed
        from mobile_release.play_dashboard_auth import AuthError, ProtocolError

        class _BufOut:
            def __init__(self):
                self.buffer = io.BytesIO()

        def run_play(body: bytes, *, factory=None, transport=None):
            fake_out = _BufOut()
            with mock.patch("mobile_release._desktop_direct_store_delivery_engine.sys.stdout", fake_out):
                rc = main_play_sealed(body, started=0.0, token_provider_factory=factory, transport=transport)
            raw = fake_out.buffer.getvalue()
            self.assertEqual(rc, 0)
            self.assertTrue(raw.endswith(b"\n"))
            self.assertNotIn(b"\n", raw[:-1])
            return json.loads(raw.decode("ascii"))

        with tempfile.TemporaryDirectory() as tmp:
            aab_path = Path(tmp) / "app-release.aab"
            aab_path.write_bytes(VALID_AAB)
            replay_path = Path(tmp) / "direct-delivery-replay.json"

            play = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
            plan = play.prepare(
                capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"),
                package_name="com.example.app",
                artifact_bytes=VALID_AAB,
                artifact_kind="aab",
                track="internal",
                release_status="draft",
            )

            def play_handler(method, url, headers, body):
                self.assertEqual(headers["Authorization"], f"Bearer {SECRET_PLAY_TOKEN}")
                if method == "POST" and url.endswith("/edits"):
                    return WireResponse(200, {}, json.dumps({"id": "edit-sealed"}).encode())
                if method == "POST" and "/bundles?uploadType=media" in url:
                    return WireResponse(200, {}, json.dumps({"versionCode": 301, "sha256": VALID_AAB_SHA256}).encode())
                if method == "GET" and "/tracks/internal" in url:
                    return WireResponse(200, {}, json.dumps({"track": "internal", "releases": [{"status": "draft", "versionCodes": ["301"]}]}).encode())
                if method == "PUT" and "/tracks/internal" in url:
                    return WireResponse(200, {}, body)
                if method == "POST" and ":validate" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-sealed"}).encode())
                if method == "POST" and ":commit?" in url:
                    return WireResponse(200, {}, json.dumps({"id": "edit-sealed"}).encode())
                if method == "DELETE" and url.endswith("/edits/edit-sealed"):
                    return WireResponse(204, {}, b"")
                raise AssertionError(f"Unexpected: {method} {url}")

            # First GET returns empty track so execute doesn't see duplicate 301; reconcile sees 301
            track_calls = 0

            def stateful_handler(method, url, headers, body):
                nonlocal track_calls
                if method == "GET" and "/tracks/internal" in url:
                    track_calls += 1
                    if track_calls == 1:
                        return WireResponse(200, {}, json.dumps({"track": "internal", "releases": []}).encode())
                return play_handler(method, url, headers, body)

            exec_env = {
                "provider": "google-play",
                "phase": "execute",
                "authMode": "vault",
                "trustedStoreUploadsEnabled": True,
                "replayStorePath": str(replay_path),
                "packageName": "com.example.app",
                "track": "internal",
                "releaseStatus": "draft",
                "artifactKind": "aab",
                "artifactPath": str(aab_path),
                "changesInReviewBehavior": "ERROR_IF_IN_REVIEW",
                "confirmationDigest": plan.confirmation_digest,
                "explicitConfirm": True,
            }
            sa_bytes = b'{"type":"service_account","secret":"DO-NOT-ECHO"}'
            res_exec = run_play(
                self._build_sealed_body(exec_env, sa_bytes),
                factory=lambda mode, mat: (self.assertEqual(mode, "vault"), self.assertEqual(mat, sa_bytes), (lambda: SECRET_PLAY_TOKEN))[2],
                transport=_FakeTransport(stateful_handler),
            )
            self.assertTrue(res_exec["ok"])
            self.assertEqual(res_exec["data"]["outcome"]["versionCode"], 301)
            self.assertNotIn(SECRET_PLAY_TOKEN, json.dumps(res_exec))
            self.assertNotIn("DO-NOT-ECHO", json.dumps(res_exec))

            # ADC reconcile succeeds even when trustedStoreUploadsEnabled=False
            rec_env = {
                "provider": "google-play",
                "phase": "reconcile",
                "authMode": "adc",
                "trustedStoreUploadsEnabled": False,
                "packageName": "com.example.app",
                "track": "internal",
                "releaseStatus": "draft",
                "expectedVersionCode": 301,
            }
            adc_bytes = b'{"type":"authorized_user","refresh_token":"DO-NOT-ECHO"}'
            res_rec = run_play(
                self._build_sealed_body(rec_env, adc_bytes),
                factory=lambda mode, mat: (self.assertEqual(mode, "adc"), self.assertEqual(mat, adc_bytes), (lambda: SECRET_PLAY_TOKEN))[2],
                transport=_FakeTransport(stateful_handler),
            )
            self.assertTrue(res_rec["ok"])
            self.assertTrue(res_rec["data"]["matched"])

            # Play auth errors are sanitized
            res_proto = run_play(
                self._build_sealed_body(rec_env, adc_bytes),
                factory=lambda *_: (_ for _ in ()).throw(ProtocolError("SECRET-PROTO")),
                transport=_FakeTransport(stateful_handler),
            )
            self.assertFalse(res_proto["ok"])
            self.assertEqual(res_proto["error"]["code"], "invalid-credentials")
            self.assertNotIn("SECRET-PROTO", json.dumps(res_proto))

            res_auth = run_play(
                self._build_sealed_body(rec_env, adc_bytes),
                factory=lambda *_: (lambda: (_ for _ in ()).throw(AuthError("SECRET-AUTH"))),
                transport=_FakeTransport(stateful_handler),
            )
            self.assertFalse(res_auth["ok"])
            self.assertEqual(res_auth["error"]["code"], "auth-failed")
            self.assertNotIn("SECRET-AUTH", json.dumps(res_auth))

    def test_isolated_bootstraps_dispatch_sealed_direct_delivery_frames(self):
        import subprocess
        import sys
        from mobile_release._desktop_direct_store_delivery_engine import (
            DIRECT_DELIVERY_ASC_MAGIC,
            DIRECT_DELIVERY_PLAY_MAGIC,
        )

        root = Path(__file__).resolve().parents[2]

        # 1. ASC bootstrap dispatches DIRECT_DELIVERY_ASC_MAGIC into main_asc_sealed cleanly
        asc_frame = DIRECT_DELIVERY_ASC_MAGIC + self._build_sealed_body(
            {
                "provider": "app-store-connect",
                "phase": "reconcile",
                "keyId": "ABCDEFGHIJ",
                "issuerId": "12345678-1234-1234-1234-123456789abc",
                "trustedStoreUploadsEnabled": False,
                "buildUploadId": "bu-1",
            },
            b"NOT-A-VALID-P8-SECRET-SENTINEL",
        )
        asc_proc = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(root / "desktop/asc_dashboard_bootstrap.py"), str(root / "src")],
            input=asc_frame,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(asc_proc.returncode, 0)
        self.assertEqual(asc_proc.stderr, b"")
        asc_out = json.loads(asc_proc.stdout.decode("ascii"))
        self.assertFalse(asc_out["ok"])
        self.assertEqual(asc_out["error"]["code"], "invalid-credentials")
        self.assertNotIn("SECRET-SENTINEL", asc_proc.stdout.decode("ascii"))

        # 2. Play bootstrap dispatches DIRECT_DELIVERY_PLAY_MAGIC into main_play_sealed cleanly
        play_frame = DIRECT_DELIVERY_PLAY_MAGIC + self._build_sealed_body(
            {
                "provider": "google-play",
                "phase": "reconcile",
                "authMode": "vault",
                "trustedStoreUploadsEnabled": False,
                "packageName": "com.example.app",
                "track": "internal",
                "releaseStatus": "draft",
                "expectedVersionCode": 108,
            },
            b'{"not":"valid","secret":"PLAY-SECRET-SENTINEL"}',
        )
        play_proc = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(root / "desktop/play_dashboard_bootstrap.py"), str(root / "src")],
            input=play_frame,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(play_proc.returncode, 0)
        self.assertEqual(play_proc.stderr, b"")
        play_out = json.loads(play_proc.stdout.decode("ascii"))
        self.assertFalse(play_out["ok"])
        self.assertEqual(play_out["error"]["code"], "invalid-credentials")
        self.assertNotIn("PLAY-SECRET-SENTINEL", play_proc.stdout.decode("ascii"))

    def test_rust_python_confirmation_digest_exact_parity_vectors(self):
        import struct

        def make_stored_zip(entries):
            out = bytearray()
            central = bytearray()
            for name, data in entries:
                local_offset = len(out)
                name_bytes = name.encode("utf-8")
                size = len(data)
                out += b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, size, size, len(name_bytes), 0) + name_bytes + data
                central += b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, 0, size, size, len(name_bytes), 0, 0, 0, 0, 0, local_offset) + name_bytes
            cd_offset = len(out)
            cd_size = len(central)
            out += central
            out += b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, len(entries), len(entries), cd_size, cd_offset, 0)
            return bytes(out)

        aab = make_stored_zip([
            ("BundleConfig.pb", b"\x08\x01"),
            ("base/manifest/AndroidManifest.xml", b"\x00"),
        ])
        ipa = make_stored_zip([
            ("Payload/Demo.app/Info.plist", b"bplist00-demo-payload-1234567890"),
            ("Payload/Demo.app/Demo", b"binary-slice-data-abcdefghijklmnopqrstuvwxyz"),
        ])
        cap = CapabilityContext(store_uploads_enabled=True, platform_os="linux")
        play = PlayDirectDelivery(token_provider=lambda: SECRET_PLAY_TOKEN)
        asc = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT)

        p1 = play.prepare(
            capability=cap,
            package_name="com.example.app",
            artifact_bytes=aab,
            artifact_kind="aab",
            track="beta",
            release_status="inProgress",
            user_fraction=0.25,
            release_name="1.2.4 (108)",
            release_notes={"ja-JP": "修正 🚀", "en-US": 'Fixes & "polish"\nline2'},
            mapping_bytes=b"com.example.A -> a:\n",
            deobfuscation_type="proguard",
            changes_not_sent_for_review=True,
        )
        self.assertEqual(p1.confirmation_digest, "374fdb9f68dccb08f071a76716ecbfc09a273e2c3297eeaf58e13d86c1de21fb")

        p2 = play.prepare(
            capability=cap,
            package_name="com.example.app",
            artifact_bytes=aab,
            artifact_kind="aab",
            track="PRODUCTION",
            release_status="draft",
            allow_replace_production_draft=True,
        )
        self.assertEqual(p2.confirmation_digest, "10951b324a00d0e079d76dd5691fe978d69320d92d475b4fce980b7a1542b401")

        p3 = play.prepare(
            capability=cap,
            package_name="com.example.app",
            artifact_bytes=aab,
            artifact_kind="aab",
            track="beta",
            release_status="inProgress",
            user_fraction=1e-5,
        )
        self.assertEqual(p3.confirmation_digest, "d0a9b02878548d67da783efe03983b8ccf4c580da552ab39bad25275f8dec256")

        a1 = asc.prepare(
            capability=cap,
            operation="testflight-beta-notes",
            app_id="123456789",
            beta_localization_id="loc-1",
            whats_new='Café 日本語 🚀 "quote" \\slash\nline2',
        )
        self.assertEqual(a1.confirmation_digest, "e87d8e8e3fb5d68c7f4bc79ab6a1c9d1c8ded0ce6bece79c89e3dcb0e15da027")

        a2 = asc.prepare(
            capability=cap,
            operation="testflight-group-assign",
            app_id="123456789",
            beta_group_id="grp-42",
            build_id="bld-77",
        )
        self.assertEqual(a2.confirmation_digest, "8154506a7f50838a4e6c41ee15c0ab79e55418417cef90bf7aedb5924bb1fb14")

        a3 = asc.prepare(
            capability=cap,
            operation="app-store-version-manual-draft",
            app_id="123456789",
            version_string="2.1.0",
            platform_name="MAC_OS",
        )
        self.assertEqual(a3.confirmation_digest, "1089861dd2674088ef2431793752ac6a90ed3f0dea09bee7f243a4a2e7cd46ea")

        a4 = asc.prepare(
            capability=cap,
            operation="ipa-build-upload",
            app_id="123456789",
            version_string="1.2.4",
            build_version="108",
            platform_name="IOS",
            ipa_filename="Demo.ipa",
            ipa_bytes=ipa,
            allow_unverified_build_uploads_api=True,
        )
        self.assertEqual(a4.confirmation_digest, "beb4c679e8ea8133dbb54a50ded2ecfc37a54bab99d2b9abd82b9e5f25ce044c")


if __name__ == "__main__":
    unittest.main()
