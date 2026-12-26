"""Unit and security-contract tests for direct Google Play & App Store Connect delivery (#79)."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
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
VALID_IPA = _make_zip({"Payload/Demo.app/Info.plist": b"bplist00"})
VALID_ZIP = VALID_AAB
VALID_AAB_SHA256 = hashlib.sha256(VALID_AAB).hexdigest()
SECRET_PLAY_TOKEN = "ya29.TEST-SECRET-PLAY-BEARER-DO-NOT-LEAK-987654"
SECRET_ASC_JWT = "eyJhbGciOiJFUzI1NiJ9.TEST-SECRET-ASC-JWT-DO-NOT-LEAK.sig"


class _FakeTransport:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str, dict[str, str], bytes]] = []

    def send(self, method, url, headers, body, *, timeout=None):
        self.calls.append((method, url, dict(headers), body))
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
        self.assertEqual(plan.target, "internal")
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
            production_target_echo="production",
        )
        self.assertTrue(prod_plan.summary()["confirmed"])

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

        def upload_handler(method, url, headers, body):
            nonlocal part1_attempts
            self.assertEqual(method, "PUT")
            self.assertFalse(any(k.lower() == "authorization" for k in headers))
            self.assertFalse(any(SECRET_ASC_JWT in v for v in headers.values()))
            if "part1" in url:
                part1_attempts += 1
                if part1_attempts == 1:
                    return WireResponse(503, {}, b"transient error")
            received_chunks.append(body)
            return WireResponse(200, {}, b"")

        client = AscDirectDelivery(
            token_provider=lambda: SECRET_ASC_JWT,
            transport=_FakeTransport(asc_handler),
            upload_transport=_FakeTransport(upload_handler),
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
                        "data": {"id": "buf-stream", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "COMPLETE"}}}
                    }).encode())
                if method == "GET" and "/buildUploads/" in url:
                    return WireResponse(200, {}, json.dumps({
                        "data": {"id": "bu-stream", "attributes": {"state": "PROCESSING"}}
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

        # URL allowlist checks
        for bad_url in (
            "http://store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com:8443/upload",
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://api.appstoreconnect.apple.com/v1/buildUploads",
            "https://evil.example.com/upload",
            "https://user:pass@store-01.blobstore.apple.com/upload",
            "https://store-01.blobstore.apple.com/upload#frag",
        ):
            with self.assertRaises(DirectDeliveryError) as uctx:
                validate_presigned_upload_url(bad_url)
            self.assertEqual(uctx.exception.code, "invalid-upload-url")

        def make_client_with_ops(ops, *, upload_fn=None, commit_resp=None, file_rb=None, upload_rb=None, cancel=None, clock=None):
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
                    return commit_resp or WireResponse(200, {}, json.dumps({"data": {"id": "buf-x"}}).encode())
                if method == "GET" and "/buildUploadFiles/" in url:
                    return file_rb or WireResponse(200, {}, json.dumps({
                        "data": {"id": "buf-x", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "UPLOAD_COMPLETE"}}}
                    }).encode())
                if method == "GET" and "/buildUploads/" in url:
                    return upload_rb or WireResponse(200, {}, json.dumps({
                        "data": {"id": "bu-x", "attributes": {"state": {"state": "COMPLETE"}}}
                    }).encode())
                raise AssertionError(f"Unexpected: {method} {url}")

            return AscDirectDelivery(
                token_provider=lambda: SECRET_ASC_JWT,
                transport=_FakeTransport(asc_handler),
                upload_transport=_FakeTransport(upload_fn or (lambda m, u, h, b: WireResponse(200, {}, b""))),
                cancel_check=cancel,
                clock=clock,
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
                    "data": {"id": "buf-x", "attributes": {"uploaded": True, "assetDeliveryState": {"state": "FAILED", "errors": [{"code": "CHECKSUM_MISMATCH"}]}}}
                }).encode()),
            ))
        self.assertEqual(ctx_file_fail.exception.code, "build-upload-file-failed")

        # Readback checksum mismatch on buildUploadFile
        with self.assertRaises(DirectDeliveryError) as ctx_ck:
            run_exec(make_client_with_ops(
                [good_op],
                file_rb=WireResponse(200, {}, json.dumps({
                    "data": {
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
                    "data": {"id": "bu-x", "attributes": {"state": {"state": "FAILED", "errors": [{"code": "INVALID_BINARY"}]}}}
                }).encode()),
            ))
        self.assertEqual(ctx_up_fail.exception.code, "build-upload-failed")

        # Cancellation fails closed
        with self.assertRaises(DirectDeliveryError) as ctx_cancel:
            run_exec(make_client_with_ops([good_op], cancel=lambda: True))
        self.assertEqual(ctx_cancel.exception.code, "upload-cancelled")

        # Overall deadline timeout fails closed
        ticks = iter([100.0, 200.0])
        with self.assertRaises(DirectDeliveryError) as ctx_timeout:
            run_exec(make_client_with_ops([good_op], clock=lambda: next(ticks, 200.0)))
        self.assertEqual(ctx_timeout.exception.code, "upload-timeout")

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
            self.assertEqual(payload["data"]["target"], "internal")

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


if __name__ == "__main__":
    unittest.main()
