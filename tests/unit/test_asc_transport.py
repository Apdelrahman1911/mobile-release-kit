"""Synthetic-only App Store Connect transport/auth/cache/pagination tests."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import mobile_release.asc_transport as transport_module
from mobile_release.asc_transport import (
    APPLE_HOST,
    APPLE_ORIGIN,
    MEDIA_TYPE_JSON,
    MEDIA_TYPE_PERF_POWER,
    MEDIA_TYPE_SALES_GZIP,
    OPENSSL,
    AscAuthenticationError,
    AscCredentialError,
    AscCredentials,
    AscForbiddenError,
    AscInvalidRequestError,
    AscNotFoundError,
    AscProtocolError,
    AscRateLimitError,
    AscRedirectRefusedError,
    AscResponseTooLargeError,
    AscTimeoutError,
    AscTransport,
    AscTransportError,
    parse_private_key,
    sign_es256,
    verify_es256,
)

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# A synthetic test-only P-256 key. It is not an account credential and was
# generated solely for deterministic, offline unit tests.
SYNTHETIC_P8 = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgx1K6kB/kbW0ezwuN
7/L4hhBhVa5EA+mS9y/dU+5pDOehRANCAASHk10/pkokL3lX4pfJNGnbAEUuhpXs
OU+fgx6uwilweY7Rq+1dmJZ4b0sU8UBYU55CmVWB/6C4H1I6hkgsiUBj
-----END PRIVATE KEY-----
"""
KEY_ID = "ABCDEFGHIJ"
ISSUER = "12345678-1234-1234-1234-123456789abc"


def credentials():
    return AscCredentials(KEY_ID, ISSUER, SYNTHETIC_P8)


class FakeHTTP:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, target, headers, body, timeout):
        self.calls.append({"method": method, "target": target, "headers": dict(headers),
                           "body": body, "timeout": timeout})
        if not self.responses:
            raise AssertionError("unexpected synthetic request")
        response = self.responses.pop(0)
        if callable(response):
            return response(method, target, headers, body, timeout)
        return response


def page(rows=None, next_link=None, included=None):
    return {"data": rows or [], "included": included or [],
            "links": ({"next": next_link} if next_link is not None else {})}


def json_response(value, status=200, headers=None):
    return status, headers or {}, json.dumps(value, separators=(",", ":")).encode()


def _pipe_value(value):
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, value)
    finally:
        os.close(write_fd)
    return read_fd


def _der_length(length):
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(encoded),)) + encoded


def _der_integer(value):
    raw = value.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _der_length(len(raw)) + raw


def jose_to_der(signature):
    """Test-only conversion; independent of the transport's verify path."""
    if len(signature) != 64:
        raise ValueError("not a JOSE ES256 signature")
    body = _der_integer(int.from_bytes(signature[:32], "big"))
    body += _der_integer(int.from_bytes(signature[32:], "big"))
    return b"\x30" + _der_length(len(body)) + body


def platform_public_pem(private_pem):
    if isinstance(private_pem, str):
        private_pem = private_pem.encode("ascii")
    completed = subprocess.run([OPENSSL, "pkey", "-pubout"], input=private_pem,
                               capture_output=True, timeout=30, check=False)
    if completed.returncode != 0:
        raise AssertionError("platform public key derivation failed")
    return completed.stdout


def platform_sign(private_pem, message):
    if isinstance(private_pem, str):
        private_pem = private_pem.encode("ascii")
    read_fd = _pipe_value(private_pem)
    try:
        completed = subprocess.run(
            [OPENSSL, "dgst", "-sha256", "-sign", f"/dev/fd/{read_fd}"],
            input=message, capture_output=True, timeout=30, check=False,
            pass_fds=(read_fd,))
    finally:
        os.close(read_fd)
    if completed.returncode != 0:
        raise AssertionError("platform signing failed")
    raw = completed.stdout
    if len(raw) < 8 or raw[0] != 0x30 or raw[1] != len(raw) - 2:
        raise AssertionError("unexpected platform DER signature")
    body = raw[2:]
    values = []
    position = 0
    while position < len(body):
        if body[position] != 0x02 or position + 2 > len(body):
            raise AssertionError("unexpected platform INTEGER")
        length = body[position + 1]
        value = body[position + 2:position + 2 + length]
        if not value or len(value) > 33 or value[0] & 0x80:
            raise AssertionError("unexpected platform INTEGER length")
        values.append(int.from_bytes(value, "big"))
        position += 2 + length
    if len(values) != 2 or position != len(body):
        raise AssertionError("unexpected platform signature shape")
    return values[0].to_bytes(32, "big") + values[1].to_bytes(32, "big")


def platform_verify(public_pem, message, signature):
    """Independent verification through the fixed platform binary."""
    key_fd = _pipe_value(public_pem)
    signature_fd = _pipe_value(jose_to_der(signature))
    try:
        completed = subprocess.run(
            [OPENSSL, "dgst", "-sha256", "-verify", f"/dev/fd/{key_fd}",
             "-signature", f"/dev/fd/{signature_fd}"],
            input=message, capture_output=True, timeout=30, check=False,
            pass_fds=(key_fd, signature_fd))
    finally:
        os.close(key_fd)
        os.close(signature_fd)
    return completed.returncode == 0 and completed.stdout.strip() == b"Verified OK"


class CredentialTests(unittest.TestCase):
    def test_es256_signature_verifies_and_wrong_message_does_not(self):
        subject = credentials()
        signature = subject.sign(b"synthetic message")
        self.assertEqual(len(signature), 64)
        self.assertTrue(subject.verify(b"synthetic message", signature))
        self.assertFalse(subject.verify(b"different message", signature))
        self.assertTrue(verify_es256(subject.public_point, b"synthetic message", signature))

    def test_platform_openssl_independently_verifies_the_signature(self):
        subject = credentials()
        message = b"synthetic platform verification"
        signature = subject.sign(message)
        public_pem = platform_public_pem(SYNTHETIC_P8)
        self.assertTrue(platform_verify(public_pem, message, signature))
        self.assertFalse(platform_verify(public_pem, b"tampered message", signature))
        # A signature produced outside this module is accepted by both the
        # credentials object and the standalone verifier.
        platform_signature = platform_sign(SYNTHETIC_P8, message)
        self.assertTrue(subject.verify(message, platform_signature))
        self.assertTrue(verify_es256(subject.public_point, message, platform_signature))

    def test_signature_is_jose_sized_and_low_s(self):
        signature = credentials().sign(b"low s")
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        self.assertTrue(1 <= r < P256_N)
        self.assertTrue(1 <= s <= P256_N // 2)

    def test_tampered_and_malformed_signatures_are_refused(self):
        subject = credentials()
        signature = bytearray(subject.sign(b"synthetic message"))
        signature[-1] ^= 1
        self.assertFalse(subject.verify(b"synthetic message", bytes(signature)))
        for bad in (b"", b"\x00" * 64, b"\x01" * 63, b"\xff" * 64):
            self.assertFalse(subject.verify(b"synthetic message", bad))
        self.assertFalse(verify_es256((1, 1), b"synthetic message", b"\x01" * 64))

    def test_pkcs8_der_and_sec1_inputs_are_accepted(self):
        pem_material, point = parse_private_key(SYNTHETIC_P8)
        self.assertTrue(pem_material.startswith(b"-----BEGIN PRIVATE KEY-----"))
        self.assertEqual(credentials().public_point, point)
        body = b"".join(line for line in SYNTHETIC_P8.encode("ascii").splitlines()
                        if not line.startswith(b"-----"))
        der = base64.b64decode(body)
        self.assertEqual(parse_private_key(der), (pem_material, point))
        self.assertEqual(AscCredentials(KEY_ID, ISSUER, der).public_point, point)
        if os.path.isfile(OPENSSL):
            sec1 = subprocess.run([OPENSSL, "ec", "-inform", "PEM"], input=SYNTHETIC_P8.encode(),
                                  capture_output=True, timeout=30, check=True).stdout
            sec1_der = subprocess.run([OPENSSL, "ec", "-inform", "PEM", "-outform", "DER"],
                                      input=sec1, capture_output=True, timeout=30, check=True).stdout
            self.assertEqual(AscCredentials(KEY_ID, ISSUER, sec1).public_point, point)
            self.assertEqual(AscCredentials(KEY_ID, ISSUER, sec1_der).public_point, point)

    def test_non_p256_keys_are_refused(self):
        if not os.path.isfile(OPENSSL):
            self.skipTest("the fixed platform helper is unavailable")
        for arguments in (
            ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
            ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        ):
            with self.subTest(arguments=arguments):
                key = subprocess.run([OPENSSL] + arguments, capture_output=True,
                                     timeout=30, check=True).stdout
                with self.assertRaises(AscCredentialError):
                    AscCredentials(KEY_ID, ISSUER, key)

    def test_private_key_is_not_placed_in_argv_or_environment(self):
        original_popen = subprocess.Popen
        with patch.object(transport_module.subprocess, "Popen", wraps=original_popen) as popen:
            credentials().sign(b"private argument")
        self.assertTrue(popen.call_args_list)
        for call in popen.call_args_list:
            argv = call.args[0]
            environment = call.kwargs["env"]
            self.assertEqual(argv[0], OPENSSL)
            for argument in argv:
                self.assertNotIn("BEGIN PRIVATE KEY", argument)
                self.assertNotIn("PRIVATE KEY", argument)
                self.assertNotIn("synthetic", argument)
            self.assertFalse(any("PRIVATE KEY" in value for value in environment.values()))
            self.assertFalse(any("synthetic" in value for value in environment.values()))

    def test_scalar_signing_input_is_refused(self):
        for value in (1, object(), None):
            with self.assertRaises(AscCredentialError):
                sign_es256(value, b"synthetic message")

    def test_invalid_key_id_issuer_and_key_are_refused(self):
        for key_id, issuer in (("short", ISSUER), (KEY_ID, "not-a-uuid"),
                               (KEY_ID.lower(), ISSUER)):
            with self.assertRaises(ValueError):
                AscCredentials(key_id, issuer, SYNTHETIC_P8)
        for bad in (b"", b"not a key", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
            with self.assertRaises(ValueError):
                AscCredentials(KEY_ID, ISSUER, bad)

    def test_invalid_unicode_key_has_a_private_diagnostic(self):
        with self.assertRaises(AscCredentialError) as caught:
            parse_private_key("fixture-marker-é")
        self.assertNotIn("fixture-marker", repr(caught.exception))

    def test_repr_and_pickle_do_not_reveal_key_material(self):
        subject = credentials()
        self.assertEqual(repr(subject), "<AscCredentials private>")
        with self.assertRaises(TypeError):
            subject.__reduce__()


class AuthTests(unittest.TestCase):
    def test_short_lived_es256_jwt_has_expected_header_and_claims(self):
        clock = {"now": 1_700_000_000.0}
        transport = AscTransport(credentials(), clock=lambda: clock["now"], http=lambda *_: (204, {}, b""))
        token = transport.bearer_token()
        header64, claims64, signature64 = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(header64 + "=="))
        claims = json.loads(base64.urlsafe_b64decode(claims64 + "=="))
        signature = base64.urlsafe_b64decode(signature64 + "==")
        self.assertEqual(header, {"alg": "ES256", "kid": KEY_ID, "typ": "JWT"})
        self.assertEqual(claims["iss"], ISSUER)
        self.assertEqual(claims["aud"], "appstoreconnect-v1")
        self.assertEqual(claims["iat"], 1_700_000_000)
        self.assertEqual(claims["exp"] - claims["iat"], transport.jwt_ttl)
        self.assertLessEqual(transport.jwt_ttl, 1200)
        self.assertTrue(verify_es256(credentials().public_point,
                                     (header64 + "." + claims64).encode("ascii"), signature))
        # A token is reused only while it remains short-lived.
        self.assertEqual(transport.bearer_token(), token)
        clock["now"] += transport.jwt_ttl - 1
        self.assertNotEqual(transport.bearer_token(), token)

    def test_authorization_header_is_bearer_and_missing_credentials_refuse_signing(self):
        transport = AscTransport(credentials(), clock=lambda: 10.0, http=lambda *_: (204, {}, b""))
        self.assertTrue(transport.authorization_header().startswith("Bearer "))
        bare = AscTransport(clock=lambda: 10.0, http=lambda *_: (204, {}, b""))
        with self.assertRaises(AscTransportError) as caught:
            bare.request("GET", "/v1/apps")
        self.assertEqual(caught.exception.code, "invalid_credentials")


class RequestTests(unittest.TestCase):
    def transport(self, http, **kwargs):
        return AscTransport(credentials(), http=http, clock=lambda: 1000.0, **kwargs)

    def test_request_uses_official_path_and_decodes_json(self):
        http = FakeHTTP([json_response({"data": []})])
        transport = self.transport(http)
        self.assertEqual(transport.request("GET", "/v1/apps", {"limit": 200}), {"data": []})
        call = http.calls[0]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["target"], "/v1/apps?limit=200")
        self.assertTrue(call["headers"]["Authorization"].startswith("Bearer "))
        self.assertEqual(call["headers"]["Accept"], "application/json")
        self.assertEqual(APPLE_ORIGIN, "https://" + APPLE_HOST)
        self.assertEqual(call["timeout"], transport.timeout)

    def test_raw_response_is_bytes_and_empty_is_none(self):
        http = FakeHTTP([(200, {}, b'{"data":[]}'), (204, {}, b"")])
        transport = self.transport(http)
        self.assertEqual(transport.request("GET", "/v1/apps", raw=True), b'{"data":[]}')
        self.assertIsNone(transport.request("DELETE", "/v1/apps/1"))

    def test_status_mapping_headers_and_retry_after_are_safe(self):
        cases = [
            (401, AscAuthenticationError, "unauthorized", None),
            (403, AscForbiddenError, "forbidden", None),
            (404, AscNotFoundError, "not_found", None),
            (429, AscRateLimitError, "rate_limited", 17),
        ]
        for status, kind, code, retry in cases:
            headers = {"Retry-After": str(retry)} if retry is not None else {}
            http = FakeHTTP([(status, headers, b'{"errors":"private-body"}')])
            transport = self.transport(http)
            with self.assertRaises(kind) as caught:
                transport.request("GET", "/v1/apps")
            error = caught.exception
            self.assertEqual(error.status, status)
            self.assertEqual(error.code, code)
            self.assertEqual(error.headers, {name.lower(): value for name, value in headers.items()})
            self.assertEqual(error.retry_after, retry)
            self.assertNotIn("private-body", error.message)
            self.assertNotIn("private-body", json.dumps(error.as_error()))
            self.assertNotIn("Bearer", repr(error))

    def test_rate_limit_headers_are_parsed_into_bounded_sanitized_fields(self):
        direct = AscTransportError("safe", headers={"X-Rate-Limit": "User-Hour-Rem: 5"})
        self.assertEqual(direct.rate_limit, {"remaining": 5})
        cases = (
            ("user-hour-lim:3600;user-hour-rem:3599", {"limit": 3600, "remaining": 3599}),
            ("USER-HOUR-LIM: 100, USER-HOUR-REM: 0", {"limit": 100, "remaining": 0}),
            ("user-hour-rem:7;user-hour-lim:8;future-field:9", {"limit": 8, "remaining": 7}),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                http = FakeHTTP([(429, {"X-Rate-Limit": value}, b"{}")])
                with self.assertRaises(AscRateLimitError) as caught:
                    self.transport(http).request("GET", "/v1/apps")
                error = caught.exception
                self.assertEqual(error.rate_limit, expected)
                self.assertEqual(error.user_hour_limit, expected.get("limit"))
                self.assertEqual(error.user_hour_remaining, expected.get("remaining"))
                self.assertEqual(error.user_hour_lim, expected.get("limit"))
                self.assertEqual(error.user_hour_rem, expected.get("remaining"))
                self.assertNotIn("rateLimit", error.as_error())
                self.assertNotIn("user-hour", json.dumps(error.as_error()))
        for value in (
            "user-hour-lim:-1;user-hour-rem:1",
            "user-hour-lim:00000000",
            "user-hour-lim:10000000",
            "user-hour-lim:1;user-hour-rem:2;user-hour-rem:3",
            "user-hour-lim:1;user-hour-rem:" + "9" * 600,
            "user-hour-lim:1;user-hour-rem:2\nInjected: value",
        ):
            with self.subTest(value=value):
                http = FakeHTTP([(403, {"X-Rate-Limit": value}, b"{}")])
                with self.assertRaises(AscForbiddenError) as caught:
                    self.transport(http).request("GET", "/v1/apps")
                error = caught.exception
                self.assertIsNone(error.rate_limit)
                self.assertIsNone(error.user_hour_limit)
                self.assertNotIn("rateLimit", error.as_error())
                self.assertNotIn("Injected", json.dumps(error.as_error()))
                self.assertNotIn("user-hour", json.dumps(error.as_error()))

    def test_documented_media_types_are_used_for_sales_and_metrics(self):
        cases = (
            ("/v1/apps", False, MEDIA_TYPE_JSON),
            ("/v1/salesReports", True, MEDIA_TYPE_SALES_GZIP),
            ("/v1/apps/123/perfPowerMetrics", False, MEDIA_TYPE_PERF_POWER),
            ("/v1/builds/456/perfPowerMetrics", False, MEDIA_TYPE_PERF_POWER),
        )
        for path, raw, expected in cases:
            with self.subTest(path=path):
                http = FakeHTTP([(200, {}, b"" if raw else b'{"data":[]}')])
                self.transport(http).request("GET", path, raw=raw)
                self.assertEqual(http.calls[0]["headers"]["Accept"], expected)
        http = FakeHTTP([(200, {}, b'{"data":[]}'), (200, {}, b'{"data":[]}')])
        subject = self.transport(http)
        subject.request("GET", "/v1/apps", accept=MEDIA_TYPE_JSON)
        subject.request("GET", "/v1/apps", accept=MEDIA_TYPE_JSON)
        self.assertEqual(len(http.calls), 1)  # Same media type shares the cache.
        subject.request("GET", "/v1/apps", accept=MEDIA_TYPE_SALES_GZIP)
        self.assertEqual(len(http.calls), 2)  # A different media type is not reused.
        with self.assertRaises(AscInvalidRequestError):
            subject.request("GET", "/v1/apps", accept="text/html")

    def test_redirects_are_refused_not_followed(self):
        http = FakeHTTP([(302, {"Location": "https://evil.example/steal"}, b"")])
        transport = self.transport(http)
        with self.assertRaises(AscRedirectRefusedError):
            transport.request("GET", "/v1/apps")
        self.assertEqual(len(http.calls), 1)

    def test_invalid_methods_paths_queries_and_bodies_are_refused(self):
        transport = self.transport(FakeHTTP([]))
        for method in ("TRACE", "", None):
            with self.assertRaises(AscInvalidRequestError):
                transport.request(method, "/v1/apps")
        for path in ("", "https://evil.example/v1/apps", "//evil.example/v1", "/v1/../secret",
                     "/v1/apps?x=1", "/v1/apps#x", "/v1\\apps"):
            with self.assertRaises(AscInvalidRequestError):
                transport.request("GET", path)
        with self.assertRaises(AscInvalidRequestError):
            transport.request("GET", "/v1/apps", {"bad name": "x"})
        with self.assertRaises(AscInvalidRequestError):
            transport.request("GET", "/v1/apps", {"limit": object()})
        with self.assertRaises(AscInvalidRequestError):
            transport.request("GET", "/v1/apps", body={"x": 1})

    def test_unencodable_text_body_has_private_diagnostic(self):
        with self.assertRaises(AscInvalidRequestError) as caught:
            self.transport(FakeHTTP([])).request("POST", "/v1/apps", body="fixture-marker-\ud800")
        self.assertNotIn("fixture-marker", repr(caught.exception))

    def test_response_and_body_bounds(self):
        transport = self.transport(FakeHTTP([(200, {}, b"x" * 65)]), max_response_bytes=64)
        with self.assertRaises(AscResponseTooLargeError):
            transport.request("GET", "/v1/apps")
        tiny_body = self.transport(FakeHTTP([]), max_response_bytes=64)
        with self.assertRaises(AscInvalidRequestError):
            tiny_body.request("POST", "/v1/apps", body=b"x" * (1024 * 1024 + 1))

    def test_timeout_and_network_errors_are_safe(self):
        def slow(*_):
            raise TimeoutError("private host detail")
        transport = self.transport(slow)
        with self.assertRaises(AscTimeoutError) as caught:
            transport.request("GET", "/v1/apps")
        self.assertNotIn("private", caught.exception.message)

        def broken(*_):
            raise OSError("private socket detail")
        transport = self.transport(broken)
        with self.assertRaises(AscTransportError) as caught:
            transport.request("GET", "/v1/apps")
        self.assertEqual(caught.exception.code, "network_error")
        self.assertNotIn("private", caught.exception.message)

    def test_malformed_or_non_object_json_is_refused(self):
        for body in (b'{"n":1e400}', b'{"n":1,"n":2}', br'{"s":"\ud800"}', b'{"n":"\xff"}', b'{"n":"a\0b"}',
                     b"not json", b"[]", b"null", b'"text"'):
            transport = self.transport(FakeHTTP([(200, {}, body)]))
            with self.assertRaises(AscProtocolError):
                transport.request("GET", "/v1/apps")


class CacheTests(unittest.TestCase):
    def transport(self, http, clock, ttl=30.0):
        return AscTransport(credentials(), http=http, clock=lambda: clock[0], cache_ttl=ttl)

    def test_etag_304_returns_cached_value_and_refreshes_ttl(self):
        clock = [100.0]
        http = FakeHTTP([
            json_response({"data": [1]}, headers={"ETag": '"v1"'}),
            (304, {}, b""),
        ])
        transport = self.transport(http, clock)
        self.assertEqual(transport.request("GET", "/v1/apps"), {"data": [1]})
        self.assertEqual(transport.request("GET", "/v1/apps"), {"data": [1]})
        self.assertEqual(http.calls[1]["headers"]["If-None-Match"], '"v1"')
        self.assertEqual(len(http.calls), 2)

    def test_ttl_expiry_forces_a_full_request(self):
        clock = [100.0]
        http = FakeHTTP([
            json_response({"data": [1]}, headers={"ETag": "v1"}),
            json_response({"data": [2]}, headers={"ETag": "v2"}),
        ])
        transport = self.transport(http, clock, ttl=10)
        self.assertEqual(transport.request("GET", "/v1/apps"), {"data": [1]})
        clock[0] += 11
        self.assertEqual(transport.request("GET", "/v1/apps"), {"data": [2]})
        self.assertNotIn("If-None-Match", http.calls[1]["headers"])

    def test_mutation_and_errors_invalidate_cache(self):
        clock = [100.0]
        http = FakeHTTP([
            json_response({"data": [1]}, headers={"ETag": "v1"}),
            (200, {}, b"{}"),
            json_response({"data": [2]}, headers={"ETag": "v2"}),
            (429, {"Retry-After": "3"}, b""),
            json_response({"data": [3]}, headers={"ETag": "v3"}),
        ])
        transport = self.transport(http, clock)
        transport.request("GET", "/v1/apps")
        transport.request("POST", "/v1/apps", body={"data": {}})
        transport.request("GET", "/v1/apps")
        self.assertNotIn("If-None-Match", http.calls[2]["headers"])
        with self.assertRaises(AscRateLimitError):
            transport.request("GET", "/v1/apps")
        transport.request("GET", "/v1/apps")
        self.assertNotIn("If-None-Match", http.calls[4]["headers"])

    def test_invalidation_uses_the_same_query_order_as_cache_lookup(self):
        http = FakeHTTP([json_response({"data": [1]}), json_response({"data": [2]})])
        transport = self.transport(http, [100.0])
        query = {"limit": 10, "cursor": "first"}
        transport.request("GET", "/v1/apps", query)
        transport.invalidate_cache("/v1/apps", query)
        self.assertEqual(transport.request("GET", "/v1/apps", query)["data"], [2])

    def test_explicit_invalidation_and_close_clear_memory_cache(self):
        clock = [100.0]
        http = FakeHTTP([
            json_response({"data": [1]}, headers={"ETag": "v1"}),
            json_response({"data": [2]}, headers={"ETag": "v2"}),
        ])
        transport = self.transport(http, clock)
        transport.request("GET", "/v1/apps")
        transport.invalidate_cache("/v1/apps")
        self.assertEqual(transport.request("GET", "/v1/apps"), {"data": [2]})
        transport.close()
        with self.assertRaises(AscTransportError):
            transport.request("GET", "/v1/apps")


class PaginationTests(unittest.TestCase):
    def transport(self, http):
        return AscTransport(credentials(), http=http, clock=lambda: 1000.0)

    def test_follows_same_origin_next_and_reports_has_more(self):
        next_link = "https://api.appstoreconnect.apple.com/v1/apps?limit=2&cursor=abc"
        http = FakeHTTP([
            json_response(page([{"id": "1"}], next_link=next_link)),
            json_response(page([{"id": "2"}])),
        ])
        result = self.transport(http).pages("/v1/apps", {"limit": 2}, max_pages=2)
        self.assertEqual([row["id"] for row in result["data"]], ["1", "2"])
        self.assertFalse(result["hasMore"])
        self.assertIn("cursor=abc", http.calls[1]["target"])

    def test_next_link_restores_original_filters_even_when_apple_omits_them(self):
        next_link = "/v1/apps?cursor=abc"
        http = FakeHTTP([
            json_response(page([{"id": "1"}], next_link=next_link)),
            json_response(page([{"id": "2"}])),
        ])
        result = self.transport(http).pages(
            "/v1/apps", {"limit": 2, "fields[apps]": "name,bundleId"}, max_pages=2)
        self.assertEqual([row["id"] for row in result["data"]], ["1", "2"])
        first = parse_qs(urlsplit(http.calls[0]["target"]).query)
        second = parse_qs(urlsplit(http.calls[1]["target"]).query)
        self.assertEqual(second["limit"], ["2"])
        self.assertEqual(second["fields[apps]"], ["name,bundleId"])
        self.assertEqual(second["cursor"], ["abc"])
        self.assertEqual(first["limit"], ["2"])
        with self.assertRaises(AscProtocolError):
            missing = FakeHTTP([
                json_response(page([{"id": "1"}], next_link="/v1/apps?cursor=x&limit=9")),
                json_response(page([{"id": "2"}])),
            ])
            self.transport(missing).pages("/v1/apps", {"limit": 2}, max_pages=2)

    def test_invalid_next_query_at_page_limit_is_refused(self):
        for link in ("/v1/apps?cursor=%00", "/v1/apps?cursor=%FF"):
            http = FakeHTTP([json_response(page(next_link=link))])
            with self.subTest(link=link), self.assertRaises(AscProtocolError):
                self.transport(http).pages("/v1/apps", max_pages=1)
            self.assertEqual(len(http.calls), 1)

    def test_cycle_at_page_limit_is_refused(self):
        http = FakeHTTP([json_response(page(next_link="/v1/apps?cursor=B")),
                         json_response(page(next_link="/v1/apps?cursor=A"))])
        with self.assertRaises(AscProtocolError):
            self.transport(http).pages("/v1/apps", {"cursor": "A"}, max_pages=2)
        self.assertEqual(len(http.calls), 2)

    def test_max_pages_stops_and_reports_has_more(self):
        next_link = "/v1/apps?limit=1&cursor=next"
        http = FakeHTTP([json_response(page([{"id": "1"}], next_link=next_link))])
        result = self.transport(http).pages("/v1/apps", {"limit": 1}, max_pages=1)
        self.assertTrue(result["hasMore"])
        self.assertEqual(len(http.calls), 1)

    def test_foreign_origin_path_change_repeat_and_cycle_are_refused(self):
        for link, kind in (
            ("https://evil.example/v1/apps?cursor=x", AscRedirectRefusedError),
            ("/v1/builds?cursor=x", AscProtocolError),
            ("/v1/apps?limit=1&limit=2", AscProtocolError),
        ):
            http = FakeHTTP([json_response(page([{"id": "1"}], next_link=link))])
            with self.assertRaises(kind):
                self.transport(http).pages("/v1/apps", {"limit": 1}, max_pages=2)
        repeat = "/v1/apps?limit=1"
        http = FakeHTTP([json_response(page([{"id": "1"}], next_link=repeat)),
                         json_response(page([{"id": "2"}], next_link=repeat))])
        with self.assertRaises(AscProtocolError):
            self.transport(http).pages("/v1/apps", {"limit": 1}, max_pages=3)

    def test_page_shape_and_bounds_are_checked(self):
        for value in ({"data": None}, {"data": [], "included": None},
                      {"data": [], "included": [], "links": []}):
            http = FakeHTTP([json_response(value)])
            with self.assertRaises(AscProtocolError):
                self.transport(http).pages("/v1/apps")
        with self.assertRaises(AscInvalidRequestError):
            self.transport(FakeHTTP([])).pages("/v1/apps", max_pages=0)
        with self.assertRaises(AscInvalidRequestError):
            self.transport(FakeHTTP([])).pages("/v1/apps", max_pages=51)


class WorkerEngineTests(unittest.TestCase):
    def frame(self, operation, args):
        import base64
        return json.dumps({
            "schemaVersion": 1,
            "keyId": KEY_ID,
            "issuerId": ISSUER,
            "privateKeyBase64": base64.b64encode(SYNTHETIC_P8.encode("ascii")).decode("ascii"),
            "request": {"operation": operation, "args": args},
        }, separators=(",", ":")).encode("ascii")

    def test_private_worker_wraps_flat_dashboard_results_without_network(self):
        from mobile_release._desktop_asc_dashboard_engine import dispatch
        result = dispatch(self.frame("capabilities", {}))
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["hasMore"], False)
        self.assertIsInstance(result["data"]["items"], list)
        self.assertGreater(len(result["data"]["items"]), 0)
        self.assertEqual(set(result["data"]), {"items", "hasMore"})

    def test_fixed_bootstrap_loads_the_worker_from_an_isolated_core_path(self):
        import subprocess
        import sys
        from pathlib import Path
        root = Path(__file__).resolve().parents[2]
        completed = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(root / "desktop/asc_dashboard_bootstrap.py"),
             str(root / "src")],
            input=self.frame("capabilities", {}), capture_output=True, timeout=30,
            check=False,
        )
        self.assertEqual(completed.stderr, b"")
        if sys.platform not in {"darwin", "linux", "win32"}:
            self.assertEqual(completed.returncode, 78)
            self.assertEqual(completed.stdout, b"")
            return
        self.assertEqual(completed.returncode, 0)
        result = json.loads(completed.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(set(result["data"]), {"items", "hasMore"})

    def test_isolated_worker_signs_with_platform_crypto(self):
        import subprocess
        import sys
        from pathlib import Path
        root = Path(__file__).resolve().parents[2]
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from mobile_release.asc_transport import AscCredentials\n"
            "key = sys.stdin.buffer.read(16384)\n"
            "subject = AscCredentials('ABCDEFGHIJ', '12345678-1234-1234-1234-123456789abc', key)\n"
            "sys.stdout.buffer.write(subject.sign(b'isolated message').hex().encode('ascii'))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", code, str(root / "src")],
            input=SYNTHETIC_P8.encode("ascii"), capture_output=True, timeout=30, check=False)
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, b"")
        signature = bytes.fromhex(completed.stdout.decode("ascii"))
        self.assertEqual(len(signature), 64)
        self.assertTrue(platform_verify(platform_public_pem(SYNTHETIC_P8),
                                        b"isolated message", signature))

    def test_private_worker_refuses_invalid_or_path_bearing_requests(self):
        from mobile_release._desktop_asc_dashboard_engine import dispatch
        bad = json.loads(self.frame("apps", {"path": "/v1/users"}))
        result = dispatch(json.dumps(bad).encode("ascii"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "invalid_request")
        self.assertNotIn("path", result["error"]["message"].lower())
        for raw in (b"", b"{}", b"not-json", b'{"schemaVersion":1}'):
            result = dispatch(raw)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "invalid_request")


class DashboardCompatibilityTests(unittest.TestCase):
    def test_dashboard_facade_reexport_is_lazy_and_read_only(self):
        from mobile_release.asc_transport import AscDashboard as Reexported
        from mobile_release.asc_dashboard import AscDashboard as Original
        self.assertIs(Reexported, Original)
        self.assertTrue(issubclass(Original, AscTransport))

    def test_dashboard_dispatch_uses_the_transport_page_contract(self):
        from mobile_release.asc_dashboard import AscDashboard
        http = FakeHTTP([json_response(page([{"id": "1"}]))])
        dashboard = AscDashboard(credentials(), http=http, clock=lambda: 1000.0)
        result = dashboard.dispatch("capabilities", {})
        self.assertIn("items", result)
        self.assertIn("hasMore", result)
        self.assertFalse(result["hasMore"])
        # Dashboard operation names are its own closed vocabulary; the
        # transport still only exposes fixed Apple paths.
        self.assertTrue(all(call["target"].startswith("/v1/") for call in http.calls))


if __name__ == "__main__":
    unittest.main()
