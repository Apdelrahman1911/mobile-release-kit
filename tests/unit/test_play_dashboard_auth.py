"""Synthetic-only Play dashboard authentication/client contract tests.

No live Google account, key generation, network, installed runtime or vault is
used. The private key below is a disposable fixture with no account. The real
CLI/worker -> real PlayDashboardClient path is exercised with an injected
synthetic transport.
"""
from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

from mobile_release import play_dashboard as dashboard
from mobile_release import play_dashboard_auth as auth
from mobile_release import play_dashboard_cli as cli
from mobile_release._play_dashboard_http import HttpResponse as PlayResponse

KEY = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC9kD1EqRJadIGg
Esyc3H66O97KFNV5aBITsTNjVW+7vnELiudq3Snqy2lsX1pWwoKAEoaeBeXkZwDK
JF9viIrIxb+c7HF5MWpj058BJzqK6VbKL2s5lWu4Pm1Iy8W2VrDj9E8EVbDIl0KS
eXihzVf/H1brnQCaEkRDP5mDBhgtZaIaeBMo3YJcDOkmND75TmMiVfOV+mX2jo03
AqRr8YMlbUW4gcIkQ1Ba56ppIGv0nBGayuqSuUjM2ARvgR7F0LaPT/M4yNR0blBV
7NBQzJR7+4hglmvI91Q2potvE+kAKLC2v0cV5L8rEamdmwy6ow563ZkV54wQTGYY
xYY5o5HTAgMBAAECggEAAaK5nVbPCWYqcIfJewkisCEc6FCv8p5xPCeoVDAnDL/A
3I+TFfkPOlm/wj6RO0HedfjdneNDM33WdXOxvcha1CYOeyv/9kpw9Ji0pYX94yxK
f3ORmKWSSpXfEYeUtZrxGcvEQe1okZu7yVmFsssatGUNxXZBrYcElG+aceMB2SA7
0GXraP8pyx1TM7+WMPZ3zPTK3QpWs5ntm/dm2F3dXOoYAn2KQFUg8N0nlF43hiu6
NNxsaaPH8nyLR3DUxpm/XfL2CTHF82NMNmO8JgsRuHn4COYRnLPzwV3PNCfeZ1eo
nysL6OnZ/fRAhpYFKPiCEcDKDlsrAhRN5lBJbTYq6QKBgQD6cF/oeKi1+XAsinW7
SQF9eHsLTnYgXc+LloRdD3bhZWk6tpvAwjxIqcvkoHhVnCGhNVX/CzY2DyLArD3z
aA7qKHJNjQKsgU7T+cpf3OdRCjtrG4BNLU3XNqar69jyDb2iH5aPath/VVhnj/dW
Vu9p/AIpUUvyfDV/O/7CPg/vDwKBgQDBxdEHANurKCU+LGCci3E4kGnMTQIzWdKV
U4qg2wMdmqxViTOaqXc7ohy14XgppnovmS2ccPebOm7tNMmbtAdWloMqw/2+/8vO
SnYnDLdtYa0Bnli9AjLuht7eeNqSjkXQXBKtgdX+mHhUs4zc3DCyDfooAnH20hCu
4sFsV9aw/QKBgQCoEPP8IcUu4ifKbF0YA6VxW4JPkycpD2uyBJ/th+xC1Piqg1PB
J1indvOzCZHX+gCDnDSLBS4rVzr+TFkC2Wlw8RXMP3504A5TqUWL0caWlyRK+9i9
clLTxARUSeF8h4Ykn8g9lPmXcmHyliXplkvzN0EIE1vBbmPEcDHGjznINwKBgCiy
6M1kw762RuRBI+WdcCFmS6JqhkzMz+snSdWxSn08UHgCwkD42R9AVHFrMvbkjYNT
0/2oyIjlBAl0befzLxtjr5ca5T/psB/bCef3xssFmfXeEVtZi+MHluX5Ukc39Lfn
rtCclZrM4XFA6RQ2d0/ema0vnkouIuzomaGs7V3tAoGBAJsfDJqONcrhyW+0rrb0
VB6M6ZHR4mai2GMXDHosro3FFPxKpVWHEr3KSjQOqNx8Mzd4chjUJFlTsBnMeEam
qZpni++3IuyzvL/TFNLGyvQo92cR2b8AvXrjdDF69us1GAexjHZGdTu1996TBeDs
aUBMkYtWjTKzjA4pT21NPKLG
-----END PRIVATE KEY-----
"""

PACKAGE = "com.example.product"


def account(**changes):
    value = {
        "type": "service_account",
        "project_id": "example-project",
        "private_key_id": "a" * 40,
        "private_key": KEY,
        "client_email": "release@example-project.iam.gserviceaccount.com",
        "client_id": "123456789012345678901",
        "token_uri": auth.TOKEN_ENDPOINT,
    }
    value.update(changes)
    return value


def authorized_user(**changes):
    value = {
        "type": "authorized_user",
        "client_id": "764086051850-example.apps.googleusercontent.com",
        "client_secret": "INERT-CLIENT-SECRET",
        "refresh_token": "1//INERT-REFRESH-TOKEN",
    }
    value.update(changes)
    return value


def body(value, status=200):
    return auth.HttpResponse(status, json.dumps(value, separators=(",", ":")).encode())


def token_reply(token="INERT-ACCESS-TOKEN", expires=3600, status=200):
    return body({"access_token": token, "expires_in": expires, "token_type": "Bearer"}, status)


class Transport:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout=None):
        self.calls.append((method, url, dict(headers), body))
        if not self.replies:
            raise AssertionError("unexpected Google request")
        reply = self.replies.pop(0)
        return reply(method, url, headers, body) if callable(reply) else reply


def verify_signature(key, signature, message):
    public = subprocess.run([auth.OPENSSL, "pkey", "-pubout"], input=key.encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    with tempfile.NamedTemporaryFile() as certificate, tempfile.NamedTemporaryFile() as signed:
        certificate.write(public.stdout)
        certificate.flush()
        signed.write(signature)
        signed.flush()
        result = subprocess.run(
            [auth.OPENSSL, "dgst", "-sha256", "-verify", certificate.name,
             "-signature", signed.name],
            input=message, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.returncode == 0


class PrivateKeyTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and os.path.isfile(auth.OPENSSL),
                         "requires the fixed platform OpenSSL primitive")
    def test_pkcs8_rsa_fixture_is_validated_and_signed_by_openssl(self):
        key = auth.parse_rsa_private_key(KEY)
        self.assertEqual(key, KEY)
        message = b"synthetic"
        signature = auth._sign_rs256(key, message)
        self.assertEqual(len(signature), 256)
        self.assertTrue(verify_signature(KEY, signature, message))
        self.assertFalse(verify_signature(KEY, signature, b"different"))

    @unittest.skipUnless(os.name == "posix" and os.path.isfile(auth.OPENSSL),
                         "requires the fixed platform OpenSSL primitive")
    def test_private_key_never_enters_argv_environment_or_files(self):
        with patch.object(auth.subprocess, "Popen", wraps=auth.subprocess.Popen) as spawn:
            auth._sign_rs256(KEY, b"synthetic")
        arguments, keywords = spawn.call_args
        command = " ".join(arguments[0])
        self.assertNotIn("BEGIN PRIVATE KEY", command)
        self.assertNotIn("MIIEvg", command)
        self.assertTrue(any(argument.startswith("/dev/fd/") for argument in arguments[0]))
        self.assertFalse(any("BEGIN PRIVATE KEY" in str(value)
                             for value in keywords.get("env", {}).values()))

    def test_malformed_non_rsa_or_small_keys_are_refused(self):
        for value in ("not a key", KEY.replace("PRIVATE KEY", "RSA PRIVATE KEY"),
                      KEY[:-10], KEY.replace("MIIEvg", "MIIEvw")):
            with self.subTest(value=value[:20]), self.assertRaises(auth.PlayDashboardError):
                auth.parse_rsa_private_key(value)


class ServiceAccountTests(unittest.TestCase):
    def test_fixed_document_shape_and_no_credential_selected_endpoint(self):
        auth.parse_service_account(json.dumps(account()).encode())
        cases = [
            account(type="external_account"),
            account(token_uri="https://example.invalid/token"),
            account(auth_uri="https://example.invalid/auth"),
            account(universe_domain="example.invalid"),
            account(client_email="release@other-project.iam.gserviceaccount.com"),
            account(private_key_id="x" * 40),
            account(client_id="12x"),
            account(extra="unused"),
            account(credential_source={"executable": {"command": "unused"}}),
            account(private_key="not a key"),
        ]
        for value in cases:
            with self.subTest(keys=sorted(value)), self.assertRaises(auth.PlayDashboardError):
                auth.parse_service_account(json.dumps(value).encode())

    def test_duplicate_fields_and_oversize_document_are_refused(self):
        raw = json.dumps(account()).encode()
        duplicate = raw[:-1] + b',"type":"service_account"}'
        with self.assertRaises(auth.PlayDashboardError):
            auth.parse_service_account(duplicate)
        with self.assertRaises(auth.PlayDashboardError):
            auth.parse_service_account(b" " + b"x" * auth.SERVICE_ACCOUNT_LIMIT)

    def test_jwt_exchange_scope_fixed_endpoint_and_token_cache(self):
        transport = Transport(token_reply())
        provider = auth.ServiceAccountTokenProvider(json.dumps(account()).encode(),
                                                    transport=transport, clock=lambda: 1000.0)
        token = provider.provider((auth.PLAY_SCOPE,))
        self.assertEqual(token, "INERT-ACCESS-TOKEN")
        self.assertEqual(len(transport.calls), 1)
        method, url, headers, raw = transport.calls[0]
        self.assertEqual((method, url), ("POST", auth.TOKEN_ENDPOINT))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        values = dict(parse_qsl(raw.decode(), strict_parsing=True))
        self.assertEqual(values["grant_type"], auth.JWT_BEARER_GRANT)
        header, claims, signature = values["assertion"].split(".")
        self.assertTrue(header and claims and signature)
        padding = "=" * (-len(claims) % 4)
        text = base64.urlsafe_b64decode(claims + padding).decode()
        claims_value = json.loads(text)
        self.assertEqual(claims_value["iss"], "release@example-project.iam.gserviceaccount.com")
        self.assertEqual(claims_value["scope"], auth.PLAY_SCOPE)
        self.assertEqual(claims_value["aud"], auth.TOKEN_ENDPOINT)
        self.assertEqual(claims_value["exp"] - claims_value["iat"], 3600)
        padding = "=" * (-len(signature) % 4)
        self.assertTrue(verify_signature(KEY, base64.urlsafe_b64decode(signature + padding),
                                         (header + "." + claims).encode("ascii")))
        self.assertNotIn("INERT-ACCESS-TOKEN", repr(provider))
        self.assertEqual(provider.provider((auth.PLAY_SCOPE,)), token)
        self.assertEqual(len(transport.calls), 1)

    def test_invalid_token_reply_is_refused_without_forwarding_body(self):
        for value in ({"access_token": "x", "expires_in": 0},
                      {"access_token": "", "expires_in": 3600},
                      {"access_token": "x y", "expires_in": 3600},
                      {"access_token": "x", "expires_in": 3600, "token_type": "Basic"},
                      {"access_token": "x", "expires_in": True}):
            with self.subTest(value=value), self.assertRaises(auth.PlayDashboardError):
                auth.ServiceAccountTokenProvider(
                    json.dumps(account()).encode(), transport=Transport(body(value, 200)),
                    clock=lambda: 1000.0).provider((auth.PLAY_SCOPE,))
        with self.assertRaises(auth.PlayDashboardError):
            auth.ServiceAccountTokenProvider(
                json.dumps(account()).encode(), transport=Transport(auth.HttpResponse(500, b"private")),
                clock=lambda: 1000.0).provider((auth.PLAY_SCOPE,))


class AuthorizedUserTests(unittest.TestCase):
    def test_standard_authorized_user_refreshes_only_the_fixed_endpoint(self):
        transport = Transport(token_reply("AUTHORIZED-USER-TOKEN"))
        provider = auth.AdcTokenProvider(json.dumps(authorized_user()).encode(),
                                         transport=transport, clock=lambda: 1000.0)
        self.assertEqual(provider.provider((dashboard.PUBLISHER_SCOPE,)), "AUTHORIZED-USER-TOKEN")
        method, url, headers, raw = transport.calls[0]
        self.assertEqual((method, url), ("POST", auth.TOKEN_ENDPOINT))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        values = dict(parse_qsl(raw.decode(), strict_parsing=True))
        self.assertEqual(values, {
            "grant_type": "refresh_token",
            "client_id": "764086051850-example.apps.googleusercontent.com",
            "client_secret": "INERT-CLIENT-SECRET",
            "refresh_token": "1//INERT-REFRESH-TOKEN",
        })
        self.assertEqual(provider.provider((dashboard.PUBLISHER_SCOPE,)), "AUTHORIZED-USER-TOKEN")
        self.assertEqual(len(transport.calls), 1)

    def test_authorized_user_document_shape_is_closed(self):
        for value in (
            authorized_user(type="service_account"),
            authorized_user(token_url="https://example.invalid/token"),
            authorized_user(client_id="has space"),
            authorized_user(client_secret=""),
            authorized_user(client_secret="line\nbreak"),
            authorized_user(refresh_token=""),
            authorized_user(refresh_token="line\nbreak"),
            authorized_user(universe_domain="example.invalid"),
            authorized_user(extra="unused"),
        ):
            with self.subTest(value=value), self.assertRaises(auth.PlayDashboardError):
                auth.AdcTokenProvider(json.dumps(value).encode(), transport=Transport(),
                                      clock=lambda: 1000.0)

    def test_authorized_user_adc_file_requires_private_owner_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "application_default_credentials.json"
            path.write_text(json.dumps(authorized_user()))
            path.chmod(0o644)
            with self.assertRaises(auth.PlayDashboardError):
                auth.AdcTokenProvider(transport=Transport(token_reply()),
                                      clock=lambda: 1000.0,
                                      default_path=str(path)).provider((auth.PLAY_SCOPE,))
            path.chmod(0o600)
            provider = auth.AdcTokenProvider(transport=Transport(token_reply("FROM-FILE")),
                                             clock=lambda: 1000.0, default_path=str(path))
            self.assertEqual(provider.provider((auth.PLAY_SCOPE,)), "FROM-FILE")


class ExternalAccountTests(unittest.TestCase):
    def external(self, directory, **changes):
        subject = Path(directory) / "subject.jwt"
        subject.write_text("INERT-SUBJECT-TOKEN\n")
        subject.chmod(0o600)
        value = {
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/pool/providers/provider",
            "subject_token_type": auth.JWT_TOKEN_TYPE,
            "token_url": auth.STS_ENDPOINT,
            "credential_source": {"file": str(subject), "format": {"type": "text"}},
        }
        value.update(changes)
        return value

    def test_keyless_sts_and_iam_impersonation_use_only_fixed_origins(self):
        with tempfile.TemporaryDirectory() as directory:
            value = self.external(directory, service_account_impersonation_url=(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                "release@example-project.iam.gserviceaccount.com:generateAccessToken"))
            transport = Transport(token_reply("STS-TOKEN"), body({"accessToken": "IAM-TOKEN"}))
            provider = auth.AdcTokenProvider(json.dumps(value).encode(), transport=transport,
                                             clock=lambda: 1000.0)
            self.assertEqual(provider.provider((auth.PLAY_SCOPE,)), "IAM-TOKEN")
            self.assertEqual([call[1] for call in transport.calls], [
                auth.STS_ENDPOINT,
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                "release@example-project.iam.gserviceaccount.com:generateAccessToken",
            ])
            sts = json.loads(transport.calls[0][3])
            self.assertEqual(sts["audience"], value["audience"])
            self.assertEqual(sts["subjectToken"], "INERT-SUBJECT-TOKEN")
            self.assertEqual(sts["scope"], auth.CLOUD_SCOPE)
            iam = json.loads(transport.calls[1][3])
            self.assertEqual(iam["scope"], [auth.PLAY_SCOPE])
            self.assertEqual(transport.calls[1][2]["Authorization"], "Bearer STS-TOKEN")
            self.assertNotIn("IAM-TOKEN", repr(provider))

    def test_direct_wif_without_impersonation_returns_sts_token(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = Transport(token_reply("DIRECT-WIF"))
            provider = auth.AdcTokenProvider(json.dumps(self.external(directory)).encode(),
                                             transport=transport, clock=lambda: 1000.0)
            self.assertEqual(provider.provider((auth.PLAY_SCOPE,)), "DIRECT-WIF")
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(json.loads(transport.calls[0][3])["scope"], auth.PLAY_SCOPE)

    def test_malformed_unicode_credentials_have_private_diagnostics(self):
        for parse in (auth.parse_service_account, auth.AdcTokenProvider):
            with self.subTest(parse=parse.__name__):
                with self.assertRaises(auth.ProtocolError) as caught:
                    parse("fixture-marker-\ud800")
                self.assertNotIn("fixture-marker", repr(caught.exception))

    def test_subject_token_file_errors_keep_path_private(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "fixture-marker")
            value = self.external(directory, credential_source={"file": path})
            with self.assertRaises(auth.ProtocolError) as caught:
                auth.AdcTokenProvider(value).provider((auth.PLAY_SCOPE,))
            self.assertNotIn("fixture-marker", str(caught.exception))
            self.assertNotIn("fixture-marker", repr(caught.exception))

    def test_arbitrary_or_executable_credential_sources_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = [
                self.external(directory, token_url="https://example.invalid/token"),
                self.external(directory, service_account_impersonation_url="https://example.invalid/x"),
                self.external(directory, credential_source={"executable": {"command": "sh"}}),
                self.external(directory, credential_source={"url": "https://example.invalid/subject"}),
                self.external(directory, credential_source={"file": "relative"}),
                self.external(directory, audience="//example.invalid/projects/1"),
                self.external(directory, subject_token_type="urn:unfixed"),
                self.external(directory, subject_token_type=[]),
            ]
            for value in cases:
                with self.subTest(value=value), self.assertRaises(auth.PlayDashboardError):
                    auth.AdcTokenProvider(json.dumps(value).encode(), transport=Transport(),
                                          clock=lambda: 1000.0)

    def test_subject_token_file_mode_and_text_json_shapes_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            value = self.external(directory)
            path = value["credential_source"]["file"]
            os.chmod(path, 0o644)
            with self.assertRaises(auth.PlayDashboardError):
                auth.AdcTokenProvider(json.dumps(value).encode(), transport=Transport(),
                                      clock=lambda: 1000.0).provider((auth.PLAY_SCOPE,))
            os.chmod(path, 0o600)
            Path(path).write_text("INERT-SUBJECT-TOKEN\n")
            json_value = self.external(directory, credential_source={
                "file": path, "format": {"type": "json", "subject_token_field_name": "token"}})
            Path(path).write_text(json.dumps({"token": "JSON-SUBJECT"}))
            transport = Transport(token_reply("DIRECT"))
            provider = auth.AdcTokenProvider(json.dumps(json_value).encode(), transport=transport,
                                             clock=lambda: 1000.0)
            self.assertEqual(provider.provider((auth.PLAY_SCOPE,)), "DIRECT")
            self.assertEqual(json.loads(transport.calls[0][3])["subjectToken"], "JSON-SUBJECT")


def _json(value, status=200):
    return PlayResponse(status, {}, json.dumps(value, separators=(",", ":")).encode())


class SyntheticPlayTransport:
    """Deterministic fake Google transport for the real CLI/client path."""

    def __init__(self):
        self.calls = []
        self.reply_failure = None

    def __call__(self, method, url, headers, payload, timeout=None):
        self.calls.append(SimpleNamespace(kind="token", method=method, url=url,
                                          headers=dict(headers), body=payload, timeout=timeout))
        if url != auth.TOKEN_ENDPOINT:
            raise AssertionError("unexpected credential request")
        return token_reply()

    def request_json(self, method, url, headers, payload, *, timeout=None):
        self.calls.append(SimpleNamespace(kind="play", method=method, url=url,
                                          headers=dict(headers), body=payload, timeout=timeout))
        path = urlsplit(url).path
        base = "/androidpublisher/v3/applications/" + PACKAGE
        if path == base + "/reviews":
            return _json({"reviews": [{
                "reviewId": "review-1", "authorName": "Fixture",
                "comments": [{"userComment": {"text": "hello", "starRating": 4,
                                              "reviewerLanguage": "en",
                                              "lastModified": {"seconds": "1700000000"}}}]}]})
        if path == base + "/edits" and method == "POST":
            return _json({"id": "edit_1"})
        if path == base + "/edits/edit_1" and method == "DELETE":
            return PlayResponse(204, {}, b"")
        if path == base + "/edits/edit_1/details":
            return _json({"defaultLanguage": "en-US", "contactEmail": "support@example.com"})
        if path == base + "/edits/edit_1/tracks":
            return _json({"tracks": []})
        if path == base + "/edits/edit_1/bundles":
            return _json({"bundles": []})
        if path == base + "/edits/edit_1/apks":
            return _json({"apks": []})
        if path == base + "/edits/edit_1/listings":
            return _json({"listings": []})
        if path == base + "/inappproducts":
            return _json({"inappproduct": []})
        if path == base + "/subscriptions":
            return _json({"subscriptions": []})
        if path.endswith(":query"):
            return _json({"rows": []})
        if path.endswith("/anomalies"):
            return _json({"anomalies": []})
        if path.endswith("/errorIssues:search"):
            return _json({"errorIssues": []})
        if path == base + "/reviews/review-1:reply" and method == "POST":
            if self.reply_failure is not None:
                return self.reply_failure
            return _json({"result": {"replyText": "thanks",
                                     "lastEdited": {"seconds": "1700000000"}}})
        raise AssertionError("unexpected Play request: " + method + " " + path)


def frame(material: bytes) -> bytes:
    return cli.MATERIAL_MAGIC + len(material).to_bytes(4, "big") + material


def run_main(request, *, material=None, transport):
    raw = json.dumps(request, separators=(",", ":")).encode() + b"\n"
    if material is not None:
        raw += frame(material)
    stdout = io.BytesIO()

    class Input:
        buffer = io.BytesIO(raw)

    class Output:
        buffer = stdout

    with patch.object(cli.sys, "stdin", Input()), patch.object(cli.sys, "stdout", Output()):
        code = cli.main(started=time.monotonic(), transport=transport, clock=lambda: 1000.0)
    return code, json.loads(stdout.getvalue())


def assertion_claims(call):
    values = dict(parse_qsl(call.body.decode(), strict_parsing=True))
    claims = values["assertion"].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))


class RealWorkerIntegrationTests(unittest.TestCase):
    def request(self, **changes):
        value = {"action": "snapshot", "packageName": PACKAGE, "authMode": "vault",
                 "editConsent": True}
        value.update(changes)
        if value["action"] != "snapshot":
            value.pop("editConsent", None)
        return value

    def test_real_cli_main_snapshot_uses_real_client_and_publisher_reporting_scopes(self):
        transport = SyntheticPlayTransport()
        code, value = run_main(self.request(), material=json.dumps(account()).encode(),
                               transport=transport)
        self.assertEqual(code, 0)
        self.assertEqual(value["packageName"], PACKAGE)
        self.assertEqual(value["details"]["contactEmail"], "support@example.com")
        self.assertEqual(value["reviews"][0]["reviewId"], "review-1")
        self.assertTrue(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["deleted"])
        self.assertNotIn("INERT-ACCESS-TOKEN", json.dumps(value))
        token_calls = [call for call in transport.calls if call.kind == "token"]
        self.assertEqual({assertion_claims(call)["scope"] for call in token_calls},
                         {dashboard.PUBLISHER_SCOPE, dashboard.REPORTING_SCOPE})
        self.assertTrue(all(call.url == auth.TOKEN_ENDPOINT for call in token_calls))
        self.assertTrue(all(call.timeout and call.timeout <= 30 for call in transport.calls))
        deletes = [call for call in transport.calls
                   if call.kind == "play" and call.method == "DELETE"]
        self.assertEqual(len(deletes), 1)
        self.assertFalse(any(call.method == "POST" and call.url.endswith(":commit")
                             for call in transport.calls))

    def test_real_cli_main_accepts_standard_authorized_user_adc_refresh(self):
        transport = SyntheticPlayTransport()
        code, value = run_main(
            self.request(authMode="adc"), material=json.dumps(authorized_user()).encode(),
            transport=transport)
        self.assertEqual(code, 0)
        self.assertEqual(value["reviews"][0]["starRating"], 4)
        token_calls = [call for call in transport.calls if call.kind == "token"]
        forms = [dict(parse_qsl(call.body.decode(), strict_parsing=True)) for call in token_calls]
        self.assertTrue(all(form["grant_type"] == "refresh_token" for form in forms))
        self.assertTrue(all(form["refresh_token"] == "1//INERT-REFRESH-TOKEN" for form in forms))
        self.assertTrue(all(call.url == auth.TOKEN_ENDPOINT for call in token_calls))

    def test_real_cli_main_denied_consent_refuses_before_credentials_or_network(self):
        for denied in ("missing", False, 1):
            with self.subTest(denied=denied):
                transport = SyntheticPlayTransport()
                request = self.request()
                if denied == "missing":
                    request.pop("editConsent")
                else:
                    request["editConsent"] = denied
                raw = json.dumps(request, separators=(",", ":")).encode() + b"\n"
                stdout = io.BytesIO()

                class Input:
                    buffer = io.BytesIO(raw)

                class Output:
                    buffer = stdout

                with patch.object(cli.sys, "stdin", Input()), \
                        patch.object(cli.sys, "stdout", Output()):
                    self.assertEqual(cli.main(started=time.monotonic(),
                                              transport=transport), 1)
                self.assertEqual(json.loads(stdout.getvalue()),
                                 {"error": {"code": "play_dashboard_refused"}})
                self.assertEqual(transport.calls, [])
                with self.assertRaises(cli.PlayDashboardError):
                    cli.run_request(request, material=json.dumps(account()).encode(),
                                    transport=transport)

    def test_real_cli_main_prepares_and_submits_only_with_exact_confirmation(self):
        transport = SyntheticPlayTransport()
        code, value = run_main(
            self.request(action="submitReply", reviewId="review-1", text="thanks",
                         confirmed=True),
            material=json.dumps(account()).encode(), transport=transport)
        self.assertEqual(code, 0)
        self.assertEqual((value["packageName"], value["reviewId"], value["replyText"]),
                         (PACKAGE, "review-1", "thanks"))
        self.assertEqual(value["endpoint"], "applications/" + PACKAGE + "/reviews/review-1:reply")
        self.assertEqual([call.method for call in transport.calls if call.kind == "play"], ["POST"])
        self.assertEqual(json.loads(transport.calls[-1].body), {"replyText": "thanks"})
        self.assertNotIn("INERT-ACCESS-TOKEN", json.dumps(value))

        denied = self.request(action="submitReply", reviewId="review-1", text="thanks",
                              confirmed=False)
        denied_transport = SyntheticPlayTransport()
        code, value = run_main(denied, material=json.dumps(account()).encode(),
                               transport=denied_transport)
        self.assertEqual(code, 1)
        self.assertEqual(value, {"error": {"code": "play_dashboard_refused"}})
        self.assertEqual(denied_transport.calls, [])

    def test_real_cli_main_returns_only_safe_status_and_reason_on_play_failure(self):
        transport = SyntheticPlayTransport()
        transport.reply_failure = PlayResponse(
            403, {}, b'{"error":{"errors":[{"reason":"forbidden"}],"message":"Bearer SECRET-TOKEN"}}')
        code, value = run_main(
            self.request(action="submitReply", reviewId="review-1", text="thanks",
                         confirmed=True),
            material=json.dumps(account()).encode(), transport=transport)
        self.assertEqual(code, 1)
        self.assertEqual(value["error"]["code"], "play_dashboard_refused")
        self.assertEqual(value["error"]["kind"], "forbidden")
        self.assertEqual(value["error"]["status"], 403)
        self.assertEqual(value["error"]["reason"], "forbidden")
        self.assertNotIn("SECRET-TOKEN", json.dumps(value))


class TlsTrustTests(unittest.TestCase):
    def test_empty_trust_store_is_refused_before_any_request(self):
        class EmptyContext:
            def get_ca_certs(self):
                return []

        with patch.object(auth.ssl, "create_default_context", return_value=EmptyContext()):
            with self.assertRaises(auth.PlayDashboardError) as raised:
                auth.https_request("POST", auth.TOKEN_ENDPOINT,
                                   {"Content-Type": "application/x-www-form-urlencoded"}, b"x")
        self.assertIn("trust store", str(raised.exception))
        self.assertNotIn("INERT", str(raised.exception))


class WorkerFrameTests(unittest.TestCase):
    def test_request_actions_modes_and_unknown_fields_are_closed(self):
        raw = lambda value: (json.dumps(value, separators=(",", ":")) + "\n").encode()
        for value in ({"action": "snapshot", "packageName": PACKAGE, "authMode": "vault",
                       "editConsent": True},
                      {"action": "prepareReply", "packageName": PACKAGE, "authMode": "vault",
                       "reviewId": "gp:abcdef", "text": "thanks"},
                      {"action": "submitReply", "packageName": PACKAGE, "authMode": "vault",
                       "reviewId": "gp:abcdef", "text": "thanks", "confirmed": True}):
            self.assertEqual(cli.parse_request(raw(value))["action"], value["action"])
        for value in (
            {"action": "snapshot", "packageName": PACKAGE, "authMode": "vault"},
            {"action": "snapshot", "packageName": PACKAGE, "authMode": "vault",
             "editConsent": False},
            {"action": "snapshot", "packageName": PACKAGE, "authMode": "vault",
             "editConsent": 1},
            {"action": "snapshot", "packageName": PACKAGE, "authMode": "vault",
             "editConsent": True, "reviewId": "gp:abcdef"},
            {"action": "prepareReply", "packageName": PACKAGE, "authMode": "vault",
             "reviewId": "gp:abcdef", "text": "thanks", "editConsent": True},
            {"action": "delete", "packageName": PACKAGE, "authMode": "vault"},
            {"action": "snapshot", "packageName": PACKAGE, "authMode": "path",
             "editConsent": True},
            {"action": "snapshot", "packageName": "bad", "authMode": "vault",
             "editConsent": True},
            {"action": "prepareReply", "packageName": PACKAGE, "authMode": "vault",
             "reviewId": "bad/id", "text": "x"},
            {"action": "prepareReply", "packageName": PACKAGE, "authMode": "vault",
             "reviewId": "gp:abcdef", "text": ""},
            {"action": "submitReply", "packageName": PACKAGE, "authMode": "vault",
             "reviewId": "gp:abcdef", "text": "x", "confirmed": False},
        ):
            with self.subTest(value=value), self.assertRaises(cli.PlayDashboardError):
                cli.parse_request(raw(value))

    def test_material_frame_is_exact_bounded_and_mode_bound(self):
        material = json.dumps(account()).encode()
        frame_value = frame(material)
        self.assertEqual(cli._material(frame_value, "vault"), material)
        for value in (b"x", cli.MATERIAL_MAGIC, cli.MATERIAL_MAGIC + b"\x00" * 5,
                      cli.MATERIAL_MAGIC + (len(material) + 1).to_bytes(4, "big") + material):
            with self.subTest(value=value[:20]), self.assertRaises(cli.PlayDashboardError):
                cli._material(value, "vault")

    def test_fixed_play_bootstrap_loads_isolated_prepare_reply(self):
        import sys
        root = Path(__file__).resolve().parents[2]
        req = json.dumps({
            "action": "prepareReply",
            "packageName": PACKAGE,
            "authMode": "vault",
            "reviewId": "gp:abc",
            "text": "Thanks!",
        }, separators=(",", ":")).encode("ascii") + b"\n"
        completed = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(root / "desktop/play_dashboard_bootstrap.py"),
             str(root / "src")],
            input=req, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(completed.stderr, b"")
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(
            json.loads(completed.stdout),
            {"packageName": PACKAGE, "reviewId": "gp:abc", "text": "Thanks!"},
        )


if __name__ == "__main__":
    unittest.main()
