"""Bounded App Store Connect transport and ES256 request authentication.

This module is deliberately *transport only*. It does not own a selected P8,
an installed runtime, a Store consent, or a native operation receipt. The
Desktop worker supplies the selected key material over a private stdin frame;
the frontend never supplies a key, path or executable.

Security properties:

* the only wire origin is ``https://api.appstoreconnect.apple.com``;
* redirects are refused rather than followed, so credentials cannot be
  forwarded to another origin;
* response bodies, pagination, query fields and JWT lifetime are bounded;
* ETag/TTL caching is memory-only and is invalidated by mutations/errors;
* JWTs are short-lived ES256 tokens signed with the selected P8;
* ``X-Rate-Limit`` user-hour fields are parsed into bounded integers, and
  sales report/performance metric requests use Apple's documented media types.

The implementation intentionally has no third-party dependency. It uses the
standard library HTTPS client, TLS verification and the fixed platform OpenSSL
binary (``/usr/bin/openssl``) for P-256 key validation, ECDSA signing and
verification. Key material crosses private pipes only; it never enters argv,
the environment, a log, a temporary file or an HTTP request header. Tests use
synthetic keys and synthetic HTTP callables only.
"""
from __future__ import annotations

import base64
import copy
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from ._desktop_github_engine import _decode_json, _JsonError, _JsonLimit

APPLE_ORIGIN = "https://api.appstoreconnect.apple.com"
APPLE_HOST = "api.appstoreconnect.apple.com"
APPLE_PORT = 443
JWT_AUDIENCE = "appstoreconnect-v1"

DEFAULT_TIMEOUT = 20.0
MAX_TIMEOUT = 60.0
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_CACHE_ENTRIES = 64
MAX_CACHE_BYTES = 16 * 1024 * 1024
DEFAULT_CACHE_TTL = 30.0
DEFAULT_JWT_TTL = 600
MAX_JWT_TTL = 1200
JWT_REFRESH_SKEW = 60.0
MAX_PAGES = 50
MAX_JSON_NODES = 200_000
MAX_JSON_DEPTH = 64
MAX_PATH = 2048
MAX_QUERY_FIELDS = 32
MAX_QUERY_VALUE = 4096
MAX_BODY_BYTES = 1024 * 1024
MAX_PRIVATE_KEY_BYTES = 16 * 1024
MAX_PAGE_RECORDS = 10_000
MAX_SIGNED_MESSAGE_BYTES = 64 * 1024
MAX_RATE_LIMIT_HEADER = 512
MAX_RATE_LIMIT_VALUE = 1_000_000
OPENSSL = "/usr/bin/openssl"
OPENSSL_TIMEOUT = 10.0
MAX_OPENSSL_OUTPUT = 4096
MEDIA_TYPE_JSON = "application/json"
MEDIA_TYPE_SALES_GZIP = "application/a-gzip"
MEDIA_TYPE_PERF_POWER = "application/vnd.apple.xcode-metrics+json"
MEDIA_TYPES = frozenset({MEDIA_TYPE_JSON, MEDIA_TYPE_SALES_GZIP, MEDIA_TYPE_PERF_POWER})
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_PARAM_NAME = re.compile(r"[A-Za-z0-9_.\[\]-]{1,80}\Z", re.ASCII)
_KEY_ID = re.compile(r"[A-Z0-9]{10}\Z", re.ASCII)
_ISSUER = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\Z", re.ASCII)
_SAFE_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*\Z", re.ASCII)
_RATE_LIMIT_PAIR = re.compile(r"(user-hour-lim|user-hour-rem)\s*:\s*([0-9]{1,7})\Z",
                              re.ASCII | re.IGNORECASE)


class AscTransportError(Exception):
    """A safe public transport failure.

    ``message`` never contains an Authorization header, private key, response
    body or provider HTML. Callers may surface the code/message/status.
    ``X-Rate-Limit`` user-hour values are exposed as bounded integer fields in
    ``rate_limit``/``user_hour_limit``/``user_hour_remaining``; the native wire
    schema remains code/message/retryAfter.
    """

    code = "asc_transport_error"
    status: int | None = None

    def __init__(self, message: str, *, status: int | None = None,
                 headers: dict[str, str] | None = None,
                 retry_after: int | None = None, code: str | None = None,
                 rate_limit: Mapping | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        # Only parsed throttling metadata belongs on a public exception.
        self.headers = {"retry-after": str(retry_after)} if retry_after is not None else {}
        self.retry_after = retry_after
        self.rate_limit = _sanitize_rate_limit(rate_limit) if rate_limit is not None else _rate_limit(headers)
        if code is not None:
            self.code = code

    @property
    def user_hour_limit(self) -> int | None:
        return None if self.rate_limit is None else self.rate_limit.get("limit")

    @property
    def user_hour_remaining(self) -> int | None:
        return None if self.rate_limit is None else self.rate_limit.get("remaining")

    @property
    def user_hour_lim(self) -> int | None:
        return self.user_hour_limit

    @property
    def user_hour_rem(self) -> int | None:
        return self.user_hour_remaining

    def as_error(self) -> dict:
        # The native bridge schema admits code, message and retryAfter only.
        # Rate-limit fields remain sanitized attributes for Python callers.
        value: dict = {"code": self.code, "message": self.message}
        if self.retry_after is not None:
            value["retryAfter"] = self.retry_after
        return value


class AscCredentialError(AscTransportError, ValueError):
    code = "invalid_credentials"


class AscInvalidRequestError(AscTransportError, ValueError):
    code = "invalid_request"


class AscAuthenticationError(AscTransportError):
    code = "unauthorized"


class AscForbiddenError(AscTransportError):
    code = "forbidden"


class AscNotFoundError(AscTransportError):
    code = "not_found"


class AscRateLimitError(AscTransportError):
    code = "rate_limited"


class AscResponseError(AscTransportError):
    code = "http_error"


class AscProtocolError(AscTransportError):
    code = "invalid_response"


class AscResponseTooLargeError(AscProtocolError):
    code = "response_too_large"


class AscTimeoutError(AscTransportError):
    code = "timeout"


class AscNetworkError(AscTransportError):
    code = "network_error"


class AscTransportClosedError(AscTransportError):
    code = "closed"


class AscRedirectRefusedError(AscTransportError):
    code = "redirect_refused"


class AscResponseShapeError(AscProtocolError):
    pass


# ---------------------------------------------------------------------------
# Strict DER helpers and the fixed platform P-256 implementation
# ---------------------------------------------------------------------------

_OID_EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")
_OID_PRIME256V1 = bytes.fromhex("06082a8648ce3d030107")
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_FD_ROOTS = ("/dev/fd", "/proc/self/fd")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _canonical_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    if offset < 0 or offset + 2 > len(data):
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    else:
        count = first & 0x7F
        if count > 4 or offset + count > len(data):
            raise AscCredentialError("The selected App Store Connect key is malformed.")
        length = int.from_bytes(data[offset:offset + count], "big")
        if length < 0x80:
            raise AscCredentialError("The selected App Store Connect key is malformed.")
        offset += count
    end = offset + length
    if end > len(data):
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    return tag, offset, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    result = []
    position = start
    while position < end:
        tag, value, finish = _read_tlv(data, position)
        if finish > end:
            raise AscCredentialError("The selected App Store Connect key is malformed.")
        result.append((tag, value, finish))
        position = finish
    if position != end:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    return result


def _der_length(length: int) -> bytes:
    if type(length) is not int or not 0 <= length < 0x1000000:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(encoded),)) + encoded


def _der_uint(raw: bytes, start: int, end: int) -> int:
    if end <= start or end - start > 33 or raw[start] & 0x80:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    if end - start > 1 and raw[start] == 0 and raw[start + 1] < 0x80:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    return int.from_bytes(raw[start:end], "big")


def _pem_body(value: bytes | str) -> tuple[str, bytes]:
    if isinstance(value, str):
        if not value.isascii():
            raise AscCredentialError("The selected App Store Connect key is malformed.")
        value = value.encode("ascii")
    if not isinstance(value, (bytes, bytearray)) or not value or len(value) > MAX_PRIVATE_KEY_BYTES:
        raise AscCredentialError("The selected App Store Connect key is missing or too large.")
    raw_value = bytes(value)
    text = raw_value.replace(b"\r\n", b"\n").strip()
    if text[:1] == b"\x30" and b"-----" not in text[:64]:
        # Some callers hand us already-decoded DER. It is treated as the same
        # bounded key input; no path or file is involved. SEC1 and PKCS#8 differ
        # by their version integer and second element, so pick the PEM label
        # that lets the platform helper re-read the canonical encoding.
        label = "PRIVATE KEY"
        try:
            tag, start, end = _read_tlv(text, 0)
            rows = _children(text, start, end) if tag == 0x30 and end == len(text) else []
            if (len(rows) >= 2 and rows[0][0] == 0x02
                    and text[rows[0][1]:rows[0][2]] == b"\x01" and rows[1][0] == 0x04):
                label = "EC PRIVATE KEY"
        except AscCredentialError:
            pass
        return label, text
    labels = ("PRIVATE KEY", "EC PRIVATE KEY")
    matches = []
    for label in labels:
        begin = b"-----BEGIN " + label.encode() + b"-----"
        finish = b"-----END " + label.encode() + b"-----"
        if text.startswith(begin):
            if not text.endswith(finish):
                raise AscCredentialError("The selected App Store Connect key is malformed.")
            body = text[len(begin):-len(finish)].strip()
            matches.append((label, body))
    if len(matches) != 1 or b"-----" in matches[0][1]:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    label, body = matches[0]
    compact = re.sub(rb"\s+", b"", body)
    if not compact or not re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    try:
        raw = base64.b64decode(compact, validate=True)
    except (ValueError, TypeError):
        raise AscCredentialError("The selected App Store Connect key is malformed.") from None
    if not raw or len(raw) > MAX_PRIVATE_KEY_BYTES or _canonical_b64(raw).encode("ascii") != compact:
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    return label, raw


def _canonical_pem(label: str, raw: bytes) -> bytes:
    if (label not in ("PRIVATE KEY", "EC PRIVATE KEY") or not raw
            or len(raw) > MAX_PRIVATE_KEY_BYTES):
        raise AscCredentialError("The selected App Store Connect key is malformed.")
    body = base64.b64encode(raw).decode("ascii")
    lines = [body[index:index + 64] for index in range(0, len(body), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines)
            + f"\n-----END {label}-----\n").encode("ascii")


def _openssl_environment() -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C",
            "OPENSSL_CONF": "/dev/null"}


def _fd_path(fd: int) -> str:
    for root in _FD_ROOTS:
        if os.path.isdir(root):
            return f"{root}/{fd}"
    raise AscCredentialError("The platform crypto helper is unavailable.")


def _close_quietly(fd: int | None) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise OSError("short private pipe write")
        view = view[count:]


def _run_openssl(argv_template: tuple[str, ...], pipes: tuple[bytes, ...],
                 input_data: bytes) -> tuple[int, bytes]:
    """Run the fixed platform helper with private pipe inputs and bounded output.

    Only fixed arguments and inherited file-descriptor numbers enter argv. The
    key, public point and signature travel over anonymous pipes; stderr is
    discarded, no temporary file is created, and no environment variable carries
    credential material.
    """
    if not os.path.isfile(OPENSSL):
        raise AscCredentialError("The platform crypto helper is unavailable.")
    read_fds: list[int | None] = []
    write_fds: list[int | None] = []
    process = None
    try:
        for _ in pipes:
            try:
                read_fd, write_fd = os.pipe()
            except OSError:
                raise AscCredentialError("The platform crypto helper is unavailable.") from None
            read_fds.append(read_fd)
            write_fds.append(write_fd)
        fds = iter(read_fds)
        argv = []
        for part in argv_template:
            if part == "@FD@":
                fd = next(fds, None)
                if fd is None:
                    raise AscCredentialError("The platform crypto helper is unavailable.")
                argv.append(_fd_path(fd))
            else:
                argv.append(part)
        try:
            process = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=_openssl_environment(), cwd="/",
                close_fds=True, pass_fds=tuple(fd for fd in read_fds if fd is not None),
                shell=False,
            )
        except (OSError, ValueError):
            raise AscCredentialError("The platform crypto helper is unavailable.") from None
        for index in range(len(read_fds)):
            _close_quietly(read_fds[index])
            read_fds[index] = None
        write_failed = False
        for index, data in enumerate(pipes):
            write_fd = write_fds[index]
            if write_fd is None or write_failed:
                continue
            try:
                _write_all(write_fd, data)
            except OSError:
                write_failed = True
            finally:
                _close_quietly(write_fd)
                write_fds[index] = None
        try:
            stdout, _ = process.communicate(input=input_data, timeout=OPENSSL_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.communicate(timeout=1)
            except (subprocess.TimeoutExpired, OSError):
                pass
            raise AscCredentialError("The platform crypto helper exceeded its bounded time.") from None
        except (OSError, ValueError):
            raise AscCredentialError("The platform crypto helper failed safely.") from None
        if type(stdout) is not bytes or len(stdout) > MAX_OPENSSL_OUTPUT:
            raise AscCredentialError("The platform crypto helper returned unsafe output.")
        return process.returncode, stdout
    finally:
        for fd in read_fds:
            _close_quietly(fd)
        for fd in write_fds:
            _close_quietly(fd)
        if process is not None and process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass


def _point_on_curve(point: tuple[int, int]) -> bool:
    x, y = point
    return 0 <= x < _P and 0 <= y < _P and (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _parse_p256_spki(raw: bytes) -> tuple[int, int]:
    try:
        tag, start, end = _read_tlv(raw, 0)
        if tag != 0x30 or end != len(raw):
            raise AscCredentialError("The App Store Connect public key is malformed.")
        rows = _children(raw, start, end)
        if len(rows) != 2 or rows[0][0] != 0x30 or rows[1][0] != 0x03:
            raise AscCredentialError("The App Store Connect public key is malformed.")
        algorithm = _children(raw, rows[0][1], rows[0][2])
        if (len(algorithm) != 2 or algorithm[0][0] != 0x06
                or raw[algorithm[0][1]:algorithm[0][2]] != _OID_EC_PUBLIC_KEY[2:]
                or algorithm[1][0] != 0x06
                or raw[algorithm[1][1]:algorithm[1][2]] != _OID_PRIME256V1[2:]):
            raise AscCredentialError("The App Store Connect key is not a P-256 key.")
        bits = raw[rows[1][1]:rows[1][2]]
        if len(bits) != 66 or bits[0] != 0 or bits[1] != 0x04:
            raise AscCredentialError("The App Store Connect public key is malformed.")
        point = (int.from_bytes(bits[2:34], "big"), int.from_bytes(bits[34:66], "big"))
        if not _point_on_curve(point):
            raise AscCredentialError("The App Store Connect key is not a valid P-256 key.")
        return point
    except AscCredentialError:
        raise
    except (IndexError, TypeError, ValueError):
        raise AscCredentialError("The App Store Connect public key is malformed.") from None


def _spki_from_point(point: tuple[int, int]) -> bytes:
    if (type(point) not in (tuple, list) or len(point) != 2
            or any(type(coordinate) is not int for coordinate in point)):
        raise AscCredentialError("The App Store Connect public key is malformed.")
    value = (point[0], point[1])
    if not _point_on_curve(value):
        raise AscCredentialError("The App Store Connect key is not a valid P-256 key.")
    oid_pair = _OID_EC_PUBLIC_KEY + _OID_PRIME256V1
    algorithm = b"\x30" + _der_length(len(oid_pair)) + oid_pair
    public_bits = (b"\x03\x42\x00\x04" + value[0].to_bytes(32, "big")
                   + value[1].to_bytes(32, "big"))
    body = algorithm + public_bits
    return b"\x30" + _der_length(len(body)) + body


def _openssl_public_der(private_pem: bytes) -> bytes:
    if sys.platform == "win32":
        from . import _windows_libcrypto as win_crypto
        try:
            return win_crypto.extract_p256_public_der(private_pem)
        except (win_crypto.WindowsLibcryptoError, OSError, ValueError):
            raise AscCredentialError("The selected App Store Connect key is not a valid P-256 key.") from None
    code, output = _run_openssl(
        (OPENSSL, "pkey", "-in", "@FD@", "-pubout", "-outform", "DER"),
        (private_pem,), b"")
    if code != 0 or not output:
        raise AscCredentialError("The selected App Store Connect key is not a valid P-256 key.")
    return output


def _signature_integers(signature: bytes) -> tuple[int, int]:
    if type(signature) is not bytes or len(signature) != 64:
        raise AscCredentialError("The App Store Connect signature is malformed.")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        raise AscCredentialError("The App Store Connect signature is malformed.")
    return r, s


def _der_signature_to_jose(raw: bytes) -> bytes:
    if type(raw) is not bytes or not (8 <= len(raw) <= 80):
        raise AscCredentialError("The selected App Store Connect key could not sign the request.")
    try:
        tag, start, end = _read_tlv(raw, 0)
        if tag != 0x30 or end != len(raw):
            raise AscCredentialError("The platform signature is malformed.")
        rows = _children(raw, start, end)
        if len(rows) != 2 or rows[0][0] != 0x02 or rows[1][0] != 0x02:
            raise AscCredentialError("The platform signature is malformed.")
        r = _der_uint(raw, rows[0][1], rows[0][2])
        s = _der_uint(raw, rows[1][1], rows[1][2])
        if not (1 <= r < _N and 1 <= s < _N):
            raise AscCredentialError("The platform signature is malformed.")
        if s > _N // 2:
            s = _N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    except AscCredentialError:
        raise AscCredentialError("The selected App Store Connect key could not sign the request.") from None
    except (IndexError, TypeError, ValueError):
        raise AscCredentialError("The selected App Store Connect key could not sign the request.") from None


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _der_length(len(raw)) + raw


def _jose_signature_to_der(signature: bytes) -> bytes:
    r, s = _signature_integers(signature)
    body = _der_integer(r) + _der_integer(s)
    return b"\x30" + _der_length(len(body)) + body


def parse_private_key(value: bytes | str) -> tuple[bytes, tuple[int, int]]:
    """Return canonical PEM key material and its P-256 public point.

    The platform helper parses the key and derives the public point. No scalar
    multiplication or signing formula is implemented in Python. SEC1 keys carry
    an embedded public point, so one platform sign/verify probe confirms that
    the point belongs to the private scalar.
    """
    label, raw = _pem_body(value)
    private_pem = _canonical_pem(label, raw)
    point = _parse_p256_spki(_openssl_public_der(private_pem))
    if label == "EC PRIVATE KEY":
        probe = b"MobileReleaseKit SEC1 key consistency."
        try:
            consistent = verify_es256(point, probe, sign_es256(private_pem, probe))
        except AscCredentialError:
            consistent = False
        if not consistent:
            raise AscCredentialError("The selected App Store Connect key public point differs.")
    return private_pem, point


def sign_es256(private: bytes | str, message: bytes) -> bytes:
    """Return a JOSE ``r || s`` ES256 signature (low-S form)."""
    if type(message) is not bytes or not (0 < len(message) <= MAX_SIGNED_MESSAGE_BYTES):
        raise AscInvalidRequestError("An ES256 message is required.")
    label, raw = _pem_body(private)
    private_pem = _canonical_pem(label, raw)
    if sys.platform == "win32":
        from . import _windows_libcrypto as win_crypto
        try:
            return win_crypto.sign_es256_p1363(private_pem, message)
        except (win_crypto.WindowsLibcryptoError, OSError, ValueError):
            raise AscCredentialError("The selected App Store Connect key could not sign the request.") from None
    code, output = _run_openssl(
        (OPENSSL, "dgst", "-sha256", "-sign", "@FD@"), (private_pem,), message)
    if code != 0:
        raise AscCredentialError("The selected App Store Connect key could not sign the request.")
    return _der_signature_to_jose(output)


def verify_es256(public_point: tuple[int, int], message: bytes, signature: bytes) -> bool:
    """Verify a JOSE ES256 signature with the fixed platform helper."""
    if (type(message) is not bytes or not message
            or type(signature) is not bytes or len(signature) != 64):
        return False
    try:
        public_der = _spki_from_point(public_point)
        der_signature = _jose_signature_to_der(signature)
        if sys.platform == "win32":
            from . import _windows_libcrypto as win_crypto
            return win_crypto.verify_es256_der(public_der, message, der_signature)
        code, _ = _run_openssl(
            (OPENSSL, "dgst", "-sha256", "-verify", "@FD@", "-keyform", "DER",
             "-signature", "@FD@"),
            (public_der, der_signature), message)
    except (AscCredentialError, OSError, ValueError, TypeError, RuntimeError):
        return False
    return code == 0


class AscCredentials:
    """A validated selected ES256 key identity. Never render or serialize it."""

    __slots__ = ("key_id", "issuer_id", "_private", "_public")

    def __init__(self, key_id: str, issuer_id: str, private_key: bytes | str) -> None:
        if type(key_id) is not str or _KEY_ID.fullmatch(key_id) is None:
            raise AscCredentialError("The App Store Connect Key ID is invalid.")
        if type(issuer_id) is not str or _ISSUER.fullmatch(issuer_id) is None:
            raise AscCredentialError("The App Store Connect Issuer ID is invalid.")
        private, public = parse_private_key(private_key)
        self.key_id = key_id
        self.issuer_id = issuer_id
        self._private = private
        self._public = public

    def __repr__(self) -> str:
        return "<AscCredentials private>"

    def __reduce__(self):
        raise TypeError("App Store Connect credentials are not serializable")

    @property
    def public_point(self) -> tuple[int, int]:
        return self._public

    def sign(self, message: bytes) -> bytes:
        return sign_es256(self._private, message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        return verify_es256(self._public, message, signature)


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


class AscTransport:
    """Bounded App Store Connect JSON transport.

    Subclasses may override :meth:`_send` (or construct with ``http=``) to
    supply synthetic responses. The default implementation only opens the
    official Apple HTTPS origin and refuses redirects.
    """

    def __init__(
        self,
        credentials: AscCredentials | Mapping | str | None = None,
        issuer_id: str | None = None,
        private_key: bytes | str | None = None,
        *,
        key_id: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        max_cache_entries: int = MAX_CACHE_ENTRIES,
        jwt_ttl: int = DEFAULT_JWT_TTL,
        clock=time.time,
        http=None,
    ) -> None:
        if type(credentials) is str and (issuer_id is not None or private_key is not None):
            # Also accept the natural AscTransport(key_id, issuer_id, p8) form.
            if key_id is not None:
                raise AscInvalidRequestError("Supply either credentials or key fields, not both.")
            key_id, credentials = credentials, None
        elif isinstance(credentials, Mapping):
            if key_id is not None or issuer_id is not None or private_key is not None:
                raise AscInvalidRequestError("Supply either credentials or key fields, not both.")
            key_id = credentials.get("key_id", credentials.get("keyId"))
            issuer_id = credentials.get("issuer_id", credentials.get("issuerId"))
            private_key = credentials.get("private_key", credentials.get("privateKey"))
            credentials = None
        if credentials is not None:
            if key_id is not None or issuer_id is not None or private_key is not None:
                raise AscInvalidRequestError("Supply either credentials or key fields, not both.")
            if not isinstance(credentials, AscCredentials):
                raise AscCredentialError("The selected App Store Connect credentials are invalid.")
        elif key_id is not None or issuer_id is not None or private_key is not None:
            if key_id is None or issuer_id is None or private_key is None:
                raise AscCredentialError("Key ID, Issuer ID and P8 private key are all required.")
            credentials = AscCredentials(key_id, issuer_id, private_key)
        if type(timeout) not in (int, float) or not (0 < timeout <= MAX_TIMEOUT):
            raise AscInvalidRequestError("The App Store Connect timeout is outside its bound.")
        if type(max_response_bytes) is not int or not (1 <= max_response_bytes <= DEFAULT_MAX_RESPONSE_BYTES):
            raise AscInvalidRequestError("The App Store Connect response bound is invalid.")
        if type(max_total_bytes) is not int or not (1 <= max_total_bytes <= 4 * DEFAULT_MAX_TOTAL_BYTES):
            raise AscInvalidRequestError("The App Store Connect total bound is invalid.")
        if type(cache_ttl) not in (int, float) or not (0 <= cache_ttl <= 3600):
            raise AscInvalidRequestError("The App Store Connect cache TTL is invalid.")
        if type(max_cache_entries) is not int or not (0 <= max_cache_entries <= MAX_CACHE_ENTRIES):
            raise AscInvalidRequestError("The App Store Connect cache size is invalid.")
        if type(jwt_ttl) is not int or not (60 <= jwt_ttl <= MAX_JWT_TTL):
            raise AscInvalidRequestError("The App Store Connect JWT lifetime is invalid.")
        if not callable(clock) or (http is not None and not callable(http)):
            raise AscInvalidRequestError("The App Store Connect transport seam is invalid.")
        self.credentials = credentials
        self.timeout = float(timeout)
        self.max_response_bytes = max_response_bytes
        self.max_total_bytes = max_total_bytes
        self.cache_ttl = float(cache_ttl)
        self.max_cache_entries = max_cache_entries
        self.jwt_ttl = jwt_ttl
        self._clock = clock
        self._http = http
        self._lock = threading.RLock()
        self._token: str | None = None
        self._token_issued: float | None = None
        self._token_expiry: float | None = None
        self._cache: OrderedDict[tuple, dict] = OrderedDict()
        self._cache_bytes = 0
        self._closed = False

    def __repr__(self) -> str:
        return "<AscTransport official-origin>"

    @property
    def key_id(self) -> str | None:
        return None if self.credentials is None else self.credentials.key_id

    @property
    def issuer_id(self) -> str | None:
        return None if self.credentials is None else self.credentials.issuer_id

    # -- auth ---------------------------------------------------------------

    def _now(self) -> float:
        value = self._clock()
        if type(value) not in (int, float) or value != value or value in (float("inf"), float("-inf")):
            raise AscTransportError("The App Store Connect clock is unavailable.", code="clock_error")
        return float(value)

    def _mint_token(self, now: float) -> str:
        if self.credentials is None:
            raise AscCredentialError("The selected App Store Connect key is unavailable.")
        issued = int(now)
        expiry = issued + self.jwt_ttl
        header = {"alg": "ES256", "kid": self.credentials.key_id, "typ": "JWT"}
        claims = {"iss": self.credentials.issuer_id, "iat": issued, "exp": expiry, "aud": JWT_AUDIENCE}
        encoded = (
            _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii"))
            + "."
            + _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii"))
        )
        signature = self.credentials.sign(encoded.encode("ascii"))
        return encoded + "." + _b64url(signature)

    def bearer_token(self) -> str:
        """Return the current short-lived token, refreshing only when needed."""
        with self._lock:
            self._require_open()
            now = self._now()
            if (self._token is not None and self._token_issued is not None and self._token_expiry is not None
                    and now >= self._token_issued and now < self._token_expiry - JWT_REFRESH_SKEW):
                return self._token
            token = self._mint_token(now)
            self._token = token
            self._token_issued = now
            self._token_expiry = float(int(now) + self.jwt_ttl)
            return token

    def authorization_header(self) -> str:
        return "Bearer " + self.bearer_token()

    # Compatibility aliases kept intentionally small and explicit.
    def token(self) -> str:
        return self.bearer_token()

    def jwt(self) -> str:
        return self.bearer_token()

    # -- public request surface --------------------------------------------

    def request(self, method: str, path: str, params=None, body=None, *, raw: bool = False,
                accept: str | None = None):
        """Perform one bounded request.

        Returns a decoded JSON object (or ``None`` for an empty/204 response),
        or bytes when ``raw=True``. Safe transport failures raise an
        :class:`AscTransportError` subclass with status/headers/retryAfter and
        bounded ``X-Rate-Limit`` fields. ``accept`` selects one of the closed
        Apple media types; sales reports and performance metrics default to
        their documented non-JSON media types.
        """
        self._require_open()
        if type(method) is not str or method.upper() not in METHODS:
            raise AscInvalidRequestError("The App Store Connect method is not supported.")
        method = method.upper()
        path = self._validate_path(path)
        query = self._normalize_params(params)
        if body is not None and method in {"GET", "HEAD"}:
            raise AscInvalidRequestError("A read request cannot carry a body.")
        media_type = self._accept(accept) if accept is not None else _default_accept(path)
        encoded_body, content_type = self._encode_body(body)
        key = self._cache_key(method, path, query, bool(raw), media_type)
        if method not in {"GET", "HEAD"}:
            self.invalidate_cache()
        conditional = None
        with self._lock:
            entry = self._cache.get(key) if method == "GET" and self.cache_ttl > 0 else None
            if entry is not None:
                if self._now() >= entry["expires"]:
                    self._drop_cache(key)
                    entry = None
                else:
                    conditional = entry.get("etag") or None
                    if conditional is None:
                        return copy.deepcopy(entry["value"])
        headers = {
            "Accept": media_type,
            "Authorization": self.authorization_header(),
            "User-Agent": "MobileReleaseKit/1",
            "Connection": "close",
        }
        if encoded_body is not None:
            headers["Content-Type"] = content_type or "application/octet-stream"
            headers["Content-Length"] = str(len(encoded_body))
        if conditional is not None:
            headers["If-None-Match"] = conditional
        target = path + (("?" + urlencode(query, doseq=True, quote_via=quote)) if query else "")
        try:
            status, response_headers, response_body = self._send(method, target, headers, encoded_body, self.timeout)
        except AscTransportError:
            self._invalidate_key(key)
            raise
        except (socket.timeout, TimeoutError):
            self._invalidate_key(key)
            raise AscTimeoutError("App Store Connect did not answer within the bounded timeout.") from None
        except (OSError, ssl.SSLError, http.client.HTTPException):
            self._invalidate_key(key)
            raise AscNetworkError("App Store Connect could not be reached safely.") from None
        headers_map = self._headers(response_headers)
        if type(status) is not int or not (100 <= status <= 599):
            self._invalidate_key(key)
            raise AscProtocolError("App Store Connect returned an invalid status.")
        if type(response_body) is not bytes:
            self._invalidate_key(key)
            raise AscProtocolError("App Store Connect returned an invalid body.")
        if len(response_body) > self.max_response_bytes:
            self._invalidate_key(key)
            raise AscResponseTooLargeError("The App Store Connect response exceeds its bound.")
        if status == 304:
            if conditional is None:
                self._invalidate_key(key)
                raise AscProtocolError("App Store Connect returned an unsolicited 304 response.")
            with self._lock:
                entry = self._cache.get(key)
                if entry is None:
                    raise AscProtocolError("The cached App Store Connect response is unavailable.")
                entry["expires"] = self._now() + self.cache_ttl
                return copy.deepcopy(entry["value"])
        if 300 <= status < 400:
            self._invalidate_key(key)
            raise AscRedirectRefusedError("App Store Connect redirected the request; credentials are not forwarded.")
        if status in {401, 403, 404, 429} or not 200 <= status < 300:
            self._invalidate_key(key)
            error_type = {
                401: AscAuthenticationError,
                403: AscForbiddenError,
                404: AscNotFoundError,
                429: AscRateLimitError,
            }.get(status, AscResponseError)
            message = {
                401: "App Store Connect rejected the selected API key.",
                403: "The selected App Store Connect key is not permitted for this request.",
                404: "The requested App Store Connect resource was not found.",
                429: "App Store Connect asked this client to slow down.",
            }.get(status, f"App Store Connect returned HTTP {status}.")
            raise error_type(message, status=status, headers=headers_map,
                             retry_after=_retry_after(headers_map),
                             rate_limit=_rate_limit(headers_map))
        if raw:
            value = response_body
        else:
            value = self._decode(response_body)
        if method == "GET" and self.cache_ttl > 0 and self.max_cache_entries > 0:
            self._store_cache(key, headers_map.get("etag", ""), value, len(response_body))
        return value

    def pages(self, path: str, params=None, *, max_pages: int = 1) -> dict:
        """Traverse at most ``max_pages`` same-origin pages.

        Returns exactly ``{"data": [...], "included": [...], "hasMore": bool}``.
        ``hasMore`` is true when a validated next-page link remains after the
        caller's page bound. Cycles, foreign origins, changed paths and oversized
        traversals are refused rather than returned as partial success.
        """
        self._require_open()
        if type(max_pages) is not int or not (1 <= max_pages <= MAX_PAGES):
            raise AscInvalidRequestError("The App Store Connect page bound is invalid.")
        path = self._validate_path(path)
        query = self._normalize_params(params)
        data: list = []
        included: list = []
        total_bytes = 0
        total_records = 0
        seen: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
        current_path, current_query = path, query
        has_more = False
        for index in range(max_pages):
            marker = (current_path, tuple(sorted(current_query.items())))
            seen.add(marker)
            page = self.request("GET", current_path, current_query)
            if type(page) is not dict:
                raise AscResponseShapeError("An App Store Connect page is not an object.")
            rows = page.get("data")
            extra = page.get("included", [])
            if type(rows) is not list or type(extra) is not list:
                raise AscResponseShapeError("An App Store Connect page lacks bounded data/included lists.")
            total_records += len(rows)
            if total_records > MAX_PAGE_RECORDS:
                raise AscResponseShapeError("The App Store Connect traversal exceeds its record bound.")
            data.extend(rows)
            included.extend(extra)
            try:
                size = len(json.dumps(page, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii"))
            except (TypeError, ValueError, UnicodeError):
                raise AscResponseShapeError("An App Store Connect page is not bounded JSON.") from None
            total_bytes += size
            if total_bytes > getattr(self, "max_total_bytes", DEFAULT_MAX_TOTAL_BYTES):
                raise AscResponseTooLargeError("The App Store Connect traversal exceeds its total bound.")
            next_path, next_query = self._next_page(current_path, current_query, page)
            if next_path is None:
                has_more = False
                break
            if (next_path, tuple(sorted(next_query.items()))) in seen:
                raise AscProtocolError("The App Store Connect pagination repeated a page.")
            current_path, current_query = next_path, next_query
            if index + 1 == max_pages:
                has_more = True
                break
        return {"data": data, "included": included, "hasMore": has_more}

    # -- cache --------------------------------------------------------------

    def invalidate_cache(self, path: str | None = None, params=None) -> None:
        """Drop cached GET values; all values when ``path`` is omitted."""
        with self._lock:
            if path is None:
                self._cache.clear()
                self._cache_bytes = 0
                return
            try:
                normalized = self._validate_path(path)
                query = self._normalize_params(params)
            except AscTransportError:
                self._cache.clear()
                self._cache_bytes = 0
                return
            query_key = tuple(sorted(query.items()))
            for key in [key for key in self._cache if key[1] == normalized and key[2] == query_key]:
                self._drop_cache(key)

    # Alias used by callers that think in terms of a single key.
    def invalidate(self, path: str | None = None, params=None) -> None:
        self.invalidate_cache(path, params)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._token = None
            self._token_issued = None
            self._token_expiry = None
            self._cache.clear()
            self._cache_bytes = 0
            self.credentials = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # -- internals ----------------------------------------------------------

    def _require_open(self) -> None:
        if getattr(self, "_closed", False):
            raise AscTransportClosedError("The App Store Connect transport is closed.")

    @staticmethod
    def _validate_path(path: str) -> str:
        if (type(path) is not str or not (1 <= len(path) <= MAX_PATH)
                or not path.startswith("/") or path.startswith("//")
                or "?" in path or "#" in path or "\\" in path
                or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path)
                or _SAFE_PATH.fullmatch(path) is None):
            raise AscInvalidRequestError("The App Store Connect path is invalid.")
        segments = path.split("/")
        if any(segment in {".", ".."} for segment in segments):
            raise AscInvalidRequestError("The App Store Connect path is invalid.")
        return path

    @staticmethod
    def _accept(value: str) -> str:
        if type(value) is not str or value not in MEDIA_TYPES:
            raise AscInvalidRequestError("The App Store Connect media type is invalid.")
        return value

    @staticmethod
    def _normalize_params(params) -> dict[str, str]:
        if params is None:
            return {}
        if not isinstance(params, Mapping):
            raise AscInvalidRequestError("The App Store Connect query parameters are invalid.")
        if len(params) > MAX_QUERY_FIELDS:
            raise AscInvalidRequestError("The App Store Connect query has too many fields.")
        result: dict[str, str] = {}
        for name, value in params.items():
            if type(name) is not str or _PARAM_NAME.fullmatch(name) is None:
                raise AscInvalidRequestError("An App Store Connect query name is invalid.")
            if type(value) in (list, tuple):
                if not (1 <= len(value) <= 20) or any(type(item) is not str for item in value):
                    raise AscInvalidRequestError("An App Store Connect query list is invalid.")
                text = ",".join(value)
            elif type(value) is bool:
                text = "true" if value else "false"
            elif type(value) in (str, int):
                text = str(value)
            else:
                raise AscInvalidRequestError("An App Store Connect query value is invalid.")
            if len(text) > MAX_QUERY_VALUE or not text.isascii() or "\0" in text:
                raise AscInvalidRequestError("An App Store Connect query value is too large.")
            result[name] = text
        return result

    @staticmethod
    def _encode_body(body) -> tuple[bytes | None, str | None]:
        if body is None:
            return None, None
        if isinstance(body, bytes):
            value, content_type = body, "application/octet-stream"
        elif isinstance(body, str):
            try:
                value = body.encode("utf-8")
            except UnicodeError:
                raise AscInvalidRequestError("The App Store Connect request body is invalid.") from None
            content_type = "text/plain; charset=utf-8"
        elif isinstance(body, (dict, list)):
            try:
                value = json.dumps(body, separators=(",", ":"), ensure_ascii=True,
                                   allow_nan=False).encode("ascii")
            except (TypeError, ValueError):
                raise AscInvalidRequestError("The App Store Connect request body is invalid.") from None
            content_type = "application/json"
        else:
            raise AscInvalidRequestError("The App Store Connect request body is invalid.")
        if len(value) > MAX_BODY_BYTES:
            raise AscInvalidRequestError("The App Store Connect request body exceeds its bound.")
        return value, content_type

    @staticmethod
    def _cache_key(method: str, path: str, query: dict[str, str], raw: bool,
                   media_type: str = MEDIA_TYPE_JSON):
        return (method, path, tuple(sorted(query.items())), bool(raw), media_type)

    def _store_cache(self, key, etag: str, value, size: int) -> None:
        with self._lock:
            self._drop_cache(key)
            entry_size = size + len(etag.encode("ascii", "ignore")) + 128
            if entry_size > self.max_response_bytes:
                return
            while self._cache and (len(self._cache) >= self.max_cache_entries
                                   or self._cache_bytes + entry_size > MAX_CACHE_BYTES):
                oldest = next(iter(self._cache))
                self._drop_cache(oldest)
            self._cache[key] = {"etag": etag, "expires": self._now() + self.cache_ttl,
                                "value": value, "size": entry_size}
            self._cache_bytes += entry_size

    def _drop_cache(self, key) -> None:
        entry = self._cache.pop(key, None)
        if entry is not None:
            self._cache_bytes = max(0, self._cache_bytes - int(entry.get("size", 0)))

    def _invalidate_key(self, key) -> None:
        with self._lock:
            self._drop_cache(key)

    @staticmethod
    def _headers(value) -> dict[str, str]:
        if value is None:
            return {}
        try:
            rows = value.items()
        except AttributeError:
            return {}
        result = {}
        for name, item in rows:
            if type(name) is not str:
                continue
            key = name.lower()
            if isinstance(item, (list, tuple)):
                text = ", ".join(str(part) for part in item)
            else:
                text = str(item)
            if len(text) <= 8192 and "\0" not in text:
                result[key] = text
        return result

    def _decode(self, body: bytes):
        if not body:
            return None
        try:
            value = _decode_json(body, limit=self.max_response_bytes, nodes=MAX_JSON_NODES,
                                 depth=MAX_JSON_DEPTH)
        except _JsonLimit:
            raise AscResponseShapeError("The App Store Connect JSON response exceeds its bound.") from None
        except _JsonError:
            raise AscProtocolError("App Store Connect returned malformed JSON.") from None
        if type(value) is not dict:
            raise AscResponseShapeError("App Store Connect returned a non-object JSON response.")
        return value

    def _next_page(self, path: str, query: dict[str, str], page: dict):
        links = page.get("links", {})
        if type(links) is not dict:
            raise AscResponseShapeError("The App Store Connect pagination links are invalid.")
        link = links.get("next")
        if link is None:
            return None, None
        if type(link) is not str or not (1 <= len(link) <= 4096) or not link.isascii():
            raise AscResponseShapeError("The App Store Connect next-page link is invalid.")
        try:
            parsed = urlsplit(link)
            port = parsed.port
        except ValueError:
            raise AscResponseShapeError("The App Store Connect next-page link is invalid.") from None
        if parsed.scheme or parsed.netloc:
            if (parsed.scheme != "https" or parsed.hostname != APPLE_HOST
                    or port not in (None, APPLE_PORT)
                    or parsed.username is not None or parsed.password is not None
                    or parsed.fragment):
                raise AscRedirectRefusedError("The App Store Connect next-page link leaves the official origin.")
        if parsed.fragment or parsed.username is not None or parsed.password is not None:
            raise AscRedirectRefusedError("The App Store Connect next-page link is not safe.")
        if parsed.path != path:
            raise AscProtocolError("The App Store Connect next-page link changed the requested path.")
        try:
            pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                              max_num_fields=MAX_QUERY_FIELDS, errors="strict")
        except ValueError:
            raise AscResponseShapeError("The App Store Connect next-page query is invalid.") from None
        if len(pairs) != len(dict(pairs)):
            raise AscResponseShapeError("The App Store Connect next-page query repeats a field.")
        next_query = dict(pairs)
        # The next link may add or advance a cursor but may not silently change
        # caller-selected filters. Apple sometimes omits fields it repeated on
        # earlier pages; the original filters are restored before the request.
        for name, value in query.items():
            if name == "cursor":
                continue
            if name in next_query and next_query[name] != value:
                raise AscProtocolError("The App Store Connect next-page filters changed.")
            next_query[name] = value
        try:
            return path, self._normalize_params(next_query)
        except AscInvalidRequestError:
            raise AscResponseShapeError("The App Store Connect next-page query is invalid.") from None

    def _send(self, method: str, target: str, headers: dict[str, str],
              body: bytes | None, timeout: float):
        if self._http is not None:
            return self._http(method, target, dict(headers), body, timeout)
        return _https_request(method, target, headers, body, timeout, self.max_response_bytes)


def _default_accept(path: str) -> str:
    if path == "/v1/salesReports":
        return MEDIA_TYPE_SALES_GZIP
    if path.endswith("/perfPowerMetrics"):
        return MEDIA_TYPE_PERF_POWER
    return MEDIA_TYPE_JSON


def _sanitize_rate_limit(value: Mapping | None) -> dict[str, int] | None:
    if not isinstance(value, Mapping) or not value:
        return None
    result: dict[str, int] = {}
    aliases = {"limit": "user-hour-lim", "remaining": "user-hour-rem"}
    for name, alias in aliases.items():
        item = value.get(name)
        if item is None:
            item = value.get(alias)
        if item is None:
            continue
        if type(item) is not int or not 0 <= item <= MAX_RATE_LIMIT_VALUE:
            return None
        result[name] = item
    return result or None


def _rate_limit(headers: Mapping | None) -> dict[str, int] | None:
    if not isinstance(headers, Mapping):
        return None
    raw = headers.get("x-rate-limit")
    if raw is None:
        for name, value in headers.items():
            if type(name) is str and name.lower() == "x-rate-limit":
                raw = value
                break
    if type(raw) is not str or not raw or len(raw) > MAX_RATE_LIMIT_HEADER:
        return None
    result: dict[str, int] = {}
    for part in re.split(r"[;,]", raw):
        part = part.strip()
        if not part:
            continue
        match = _RATE_LIMIT_PAIR.fullmatch(part)
        if match is None:
            # Unknown Apple fields are ignored; only the documented user-hour
            # pair is interpreted. Malformed known fields are rejected below.
            if "user-hour-" in part.lower():
                return None
            continue
        name = "limit" if match.group(1).lower() == "user-hour-lim" else "remaining"
        value = int(match.group(2))
        if value > MAX_RATE_LIMIT_VALUE:
            return None
        if name in result and result[name] != value:
            return None
        result[name] = value
    return result or None


def _retry_after(headers: dict[str, str]) -> int | None:
    value = headers.get("retry-after")
    if value is None:
        return None
    value = value.strip()
    if value.isdigit():
        if not value.isascii() or len(value) > 6:
            return None
        seconds = int(value)
        return seconds if 0 <= seconds <= 86_400 else None
    try:
        moment = parsedate_to_datetime(value)
        seconds = int(moment.timestamp() - time.time())
        return max(0, min(86_400, seconds))
    except (TypeError, ValueError, OverflowError):
        return None


def _https_request(method: str, target: str, headers: dict[str, str],
                   body: bytes | None, timeout: float, limit: int):
    if not target.startswith("/") or target.startswith("//"):
        raise AscInvalidRequestError("The App Store Connect wire target is invalid.")
    context = ssl.create_default_context()
    deadline = time.monotonic() + timeout
    connection = http.client.HTTPSConnection(APPLE_HOST, APPLE_PORT, timeout=timeout, context=context)
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        status = response.status
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) > limit:
                    raise AscResponseTooLargeError("The App Store Connect response exceeds its bound.")
            except ValueError:
                raise AscProtocolError("App Store Connect returned an invalid Content-Length.") from None
        chunks = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AscTimeoutError("App Store Connect did not finish within the bounded timeout.")
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            chunk = response.read(min(64 * 1024, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise AscResponseTooLargeError("The App Store Connect response exceeds its bound.")
            chunks.append(chunk)
        return status, response_headers, b"".join(chunks)
    finally:
        connection.close()


def __getattr__(name: str):
    """Lazy compatibility re-export of the read-only dashboard facade."""
    if name == "AscDashboard":
        from .asc_dashboard import AscDashboard
        return AscDashboard
    raise AttributeError(name)
