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
        client = AscDirectDelivery(token_provider=lambda: SECRET_ASC_JWT, transport=_FakeTransport(lambda *a: (_ for _ in ()).throw(AssertionError("No ASC call permitted"))))

        pf_default = client.preflight(capability=self._cap(), operation="ipa-build-upload", app_id="app123")
        self.assertFalse(pf_default.ready)
        self.assertEqual(pf_default.verification_status, ASC_BUILD_UPLOAD_VERIFICATION_STATUS)
        self.assertIn("unverified-build-uploads-api-opt-in-required", pf_default.blockers)
        self.assertIn("ipa-build-upload-not-implemented", pf_default.blockers)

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

        plan = client.prepare(
            capability=self._cap(),
            operation="ipa-build-upload",
            app_id="app123",
            version_string="1.2.4",
            ipa_filename="App.ipa",
            ipa_bytes=VALID_IPA,
            allow_unverified_build_uploads_api=True,
        )
        self.assertEqual(plan.verification_status, ASC_BUILD_UPLOAD_VERIFICATION_STATUS)
        confirm_delivery(plan, expected_digest=plan.confirmation_digest, explicit_confirm=True)
        # Must fail closed rather than returning ok:True after transmitting 0 bytes.
        with self.assertRaises(DirectDeliveryError) as exec_ctx:
            client.execute(plan)
        self.assertEqual(exec_ctx.exception.code, "ipa-build-upload-not-implemented")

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
