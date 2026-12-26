"""Offline regressions for the Store identity and credential boundary."""
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

import verify


class ManifestTests(unittest.TestCase):
    def test_identity(self):
        verify.check_manifest(verify.ROOT / "AppxManifest.xml")

    def test_listing_draft_valid(self):
        verify.check_listing(verify.ROOT / "listing-draft.json")

    def test_listing_draft_refuses_enabled_submission_or_bad_limits(self):
        base = verify.json.loads((verify.ROOT / "listing-draft.json").read_text(encoding="utf-8"))
        cases = [
            (dict(base, submission_enabled=True), "submission gate"),
            (dict(base, product_id="WRONGPRODUCT"), "listing product ID"),
            (dict(base, short_description="x" * 201), "short_description"),
            (dict(base, support_url="http://example.invalid"), "support_url"),
        ]
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "listing-draft.json")
            for payload, expected in cases:
                with self.subTest(expected=expected):
                    path.write_text(verify.json.dumps(payload), encoding="utf-8")
                    with self.assertRaisesRegex(SystemExit, expected):
                        verify.check_listing(path)

    def test_changed_publisher_or_store_version_refused(self):
        manifest = (verify.ROOT / "AppxManifest.xml").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "AppxManifest.xml")
            for before, after in [
                (verify.IDENTITY["publisher"], "CN=Unexpected"),
                ('Version="1.0.0.0"', 'Version="1.0.0.1"'),
                ('Alias="mrk.exe"', 'Alias="powershell.exe"'),
                ('Alias="MobileReleaseKit.exe"', 'Alias="cmd.exe"'),
                ('AppListEntry="none"', 'AppListEntry="default"'),
                ('Category="windows.appExecutionAlias"', 'Category="windows.startupTask"'),
            ]:
                with self.subTest(after=after):
                    path.write_text(manifest.replace(before, after), encoding="utf-8")
                    with self.assertRaises(SystemExit):
                        verify.check_manifest(path)


class AccessTests(unittest.TestCase):
    environment = {
        "MICROSOFT_STORE_PRODUCT_ID": verify.IDENTITY["product_id"],
        "MICROSOFT_TENANT_ID": "00000000-0000-0000-0000-000000000001",
        "MICROSOFT_CLIENT_ID": "00000000-0000-0000-0000-000000000002",
    }
    app = {
        "id": verify.IDENTITY["product_id"],
        "packageIdentityName": verify.IDENTITY["package_name"],
        "publisherName": verify.IDENTITY["publisher"],
        "packageFamilyName": verify.IDENTITY["package_family_name"],
    }

    def test_oidc_posts_only_to_entra_then_gets_exact_app(self):
        replies = [{"access_token": "fake-access-token"}, self.app]
        with (patch.dict(os.environ, self.environment, clear=True),
              patch.object(verify, "github_assertion", return_value="fake-assertion"),
              patch.object(verify, "request_json", side_effect=replies) as request):
            verify.check_access(cli=None)
        exchange, app = request.call_args_list
        self.assertTrue(exchange.args[1].endswith("/oauth2/v2.0/token"))
        self.assertEqual(exchange.kwargs["form"]["scope"], verify.STORE + "/.default")
        self.assertEqual(exchange.kwargs["form"]["client_assertion"], "fake-assertion")
        self.assertEqual(app.args[1], verify.STORE + "/v1.0/my/applications/" + self.app["id"])
        self.assertEqual(app.kwargs, {"bearer": "fake-access-token"})

    def test_client_secret_fallback_refuses_wrong_identity(self):
        env = dict(self.environment, MICROSOFT_AUTH_MODE="client-secret",
                   MICROSOFT_CLIENT_SECRET="fake-client-secret")
        replies = [{"access_token": "fake-access-token"}, dict(self.app, publisherName="CN=Other")]
        with (patch.dict(os.environ, env, clear=True),
              patch.object(verify, "request_json", side_effect=replies) as request,
              self.assertRaisesRegex(SystemExit, "publisherName mismatch")):
            verify.check_access(cli=None)
        exchange = request.call_args_list[0]
        self.assertTrue(exchange.args[1].endswith("/oauth2/token"))
        self.assertEqual(exchange.kwargs["form"]["resource"], verify.STORE)
        self.assertEqual(exchange.kwargs["form"]["client_secret"], "fake-client-secret")

    def test_wrong_product_or_missing_secret_fails_before_request(self):
        configuration = [
            (dict(self.environment, MICROSOFT_STORE_PRODUCT_ID="DIFFERENTAPP"), "product ID mismatch"),
            (dict(self.environment, MICROSOFT_AUTH_MODE="client-secret"), "MICROSOFT_CLIENT_SECRET"),
        ]
        for env, message in configuration:
            with (self.subTest(message=message), patch.dict(os.environ, env, clear=True),
                  patch.object(verify, "request_json") as request,
                  self.assertRaisesRegex(SystemExit, message)):
                verify.check_access(cli=None)
            request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
