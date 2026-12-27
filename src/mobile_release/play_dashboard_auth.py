"""Private Google Play dashboard authentication and read/mutation client.

The module deliberately has no configuration-selected endpoint, executable
credential source, ambient proxy, token file or logging surface. Credential
documents are parsed into fixed shapes; token/STS/IAM/Play origins are source
constants. An access token or signed assertion lives only in this process and
is never returned through a renderer-facing projection.

Two keyless/private custody forms are supported by the same provider contract:

* Service-account material already decrypted by the native encrypted vault
  (``ServiceAccountTokenProvider`` / ``VaultServiceAccountTokenProvider``),
  exchanged for an access token with a fixed RS256 JWT bearer request.
* Application Default Credentials containing a service account, a standard
  ``authorized_user`` refresh document, or an external-account (Workload
  Identity Federation) document. External accounts use the fixed STS endpoint
  and, when requested by the selected document, the fixed IAM credentials
  generateAccessToken endpoint for impersonation. Authorized users refresh
  only against the fixed Google token endpoint.

A credential document may never choose an arbitrary token, STS, IAM, or
credential-source URL, and may never select an executable subject-token source.

RSA signatures use the platform OpenSSL implementation, never hand-written
modular arithmetic or DER parsing. The private key is delivered to the child on
an anonymous pipe; it never enters argv, the environment, a filesystem file or
a log line.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping
from urllib.parse import quote, urlencode, urlsplit

TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
STS_ENDPOINT = "https://sts.googleapis.com/v1/token"
IAM_ORIGIN = "https://iamcredentials.googleapis.com"
PLAY_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
CLOUD_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
SAML2_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:saml2"

SERVICE_ACCOUNT_LIMIT = 16 * 1024
ADC_LIMIT = 64 * 1024
SUBJECT_TOKEN_LIMIT = 1024 * 1024
RESPONSE_LIMIT = 4 * 1024 * 1024
TOKEN_LIMIT = 8192
REQUEST_TIMEOUT = 30
TOKEN_LIFETIME = 3600
TOKEN_EARLY_EXPIRY = 60
OPENSSL = "/usr/bin/openssl"
OPENSSL_OUTPUT_LIMIT = 64 * 1024
ADMIN_TIMEOUT_LIMIT = 300

_AUTHORIZED_USER_FIELDS = {
    "type", "client_id", "client_secret", "refresh_token", "universe_domain",
    "quota_project_id", "account",
}

_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", re.ASCII)
_REVIEW_ID = re.compile(r"[A-Za-z0-9._:-]{1,512}", re.ASCII)
_SCOPE = re.compile(r"[A-Za-z0-9:/._-]{1,256}", re.ASCII)
_EDIT_ID = re.compile(r"[A-Za-z0-9_-]{1,256}", re.ASCII)
_SERVICE_EMAIL = re.compile(
    r"[A-Za-z0-9._-]{1,64}@[a-z][a-z0-9-]{4,61}[a-z0-9]\.iam\.gserviceaccount\.com", re.ASCII)
_WIF_AUDIENCE = re.compile(
    r"//iam\.googleapis\.com/projects/[1-9][0-9]*/locations/global/"
    r"workloadIdentityPools/[A-Za-z0-9_-]+/providers/[A-Za-z0-9_-]+", re.ASCII)
_IMPERSONATION = re.compile(
    r"https://iamcredentials\.googleapis\.com/v1/projects/-/serviceAccounts/"
    r"([A-Za-z0-9._-]{1,64}@[a-z][a-z0-9-]{4,61}[a-z0-9]\.iam\.gserviceaccount\.com)"
    r":generateAccessToken", re.ASCII)


class PlayDashboardError(ValueError):
    """A fixed diagnostic. Never contains a credential, token or response body."""


class ProtocolError(PlayDashboardError):
    pass


class AuthError(PlayDashboardError):
    pass


def _require(condition: bool, message: str = "The Google credential was refused") -> None:
    if not condition:
        raise ProtocolError(message)


def _fixed_error(message: str) -> AuthError:
    return AuthError(message)


def _text(value: object, maximum: int) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise ProtocolError("The Google credential text was refused")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise ProtocolError("The Google credential text was refused") from None
    _require(size <= maximum)
    return value


def _scopes(value: object) -> tuple[str, ...]:
    _require(type(value) is tuple and 0 < len(value) <= 32,
             "The Google OAuth scopes were refused")
    result: list[str] = []
    for scope in value:
        _require(type(scope) is str and _SCOPE.fullmatch(scope) is not None
                 and " " not in scope, "The Google OAuth scopes were refused")
        if scope not in result:
            result.append(scope)
    _require(bool(result), "The Google OAuth scopes were refused")
    return tuple(result)


def validate_package_name(value: object) -> str:
    _require(type(value) is str and len(value) <= 255
             and _PACKAGE.fullmatch(value) is not None, "The Play package name was refused")
    return value


def validate_review_id(value: object) -> str:
    _require(type(value) is str and _REVIEW_ID.fullmatch(value) is not None,
             "The Play review id was refused")
    return value


def _pairs(items):
    result = {}
    for key, value in items:
        _require(key not in result, "The Google JSON document was refused")
        result[key] = value
    return result


def _decode_json(raw: bytes, *, limit: int, depth_limit: int = 6, nodes_limit: int = 256):
    _require(type(raw) is bytes and 0 < len(raw) <= limit,
             "The Google JSON document was refused")
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: _require(False))
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("The Google JSON document was refused") from None
    pending, nodes = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        _require(nodes <= nodes_limit and depth <= depth_limit,
                 "The Google JSON document was refused")
        if type(item) is dict:
            _require(len(item) <= 64, "The Google JSON document was refused")
            for key, child in item.items():
                _require(type(key) is str and 0 < len(key) <= 128,
                         "The Google JSON document was refused")
                pending.append((child, depth + 1))
        elif type(item) is list:
            _require(len(item) <= 512, "The Google JSON document was refused")
            pending.extend((child, depth + 1) for child in item)
        else:
            _require(type(item) in (str, int, bool, type(None)),
                     "The Google JSON document was refused")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class HttpResponse:
    status: int
    body: bytes


def _tls_context() -> ssl.SSLContext:
    """Default verification with a non-empty packaged/system trust store."""
    context = ssl.create_default_context()
    _require(bool(context.get_ca_certs()),
             "The Google TLS trust store was unavailable")
    return context


def https_request(method: str, url: str, headers: Mapping[str, str], body: bytes,
                  timeout: int | None = None) -> HttpResponse:
    """One fixed-origin HTTPS request with no proxy, redirect or token logging."""
    if timeout is None:
        timeout = REQUEST_TIMEOUT
    _require(type(timeout) is int and 1 <= timeout <= ADMIN_TIMEOUT_LIMIT,
             "The Google request timeout was refused")
    _require(method in ("GET", "POST", "DELETE") and type(body) is bytes
             and len(body) <= RESPONSE_LIMIT, "The Google request was refused")
    _require(type(url) is str and url.startswith("https://") and len(url) <= 8192
             and all(0x21 <= ord(c) <= 0x7e for c in url),
             "The Google request was refused")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise ProtocolError("The Google request was refused") from None
    _require(port in (None, 443), "The Google request was refused")
    _require(parsed.scheme == "https" and parsed.hostname is not None and parsed.username is None
             and parsed.password is None and not parsed.fragment,
             "The Google request was refused")
    if parsed.hostname == "oauth2.googleapis.com":
        _require(parsed.path == "/token" and not parsed.query, "The Google request was refused")
    elif parsed.hostname == "sts.googleapis.com":
        _require(parsed.path == "/v1/token" and not parsed.query, "The Google request was refused")
    elif parsed.hostname == "iamcredentials.googleapis.com":
        _require(parsed.path.startswith("/v1/projects/-/serviceAccounts/")
                 and parsed.path.endswith(":generateAccessToken") and not parsed.query,
                 "The Google request was refused")
    elif parsed.hostname == "androidpublisher.googleapis.com":
        _require(parsed.path.startswith("/androidpublisher/v3/applications/"),
                 "The Google request was refused")
    else:
        raise ProtocolError("The Google request was refused")
    _require(all(type(key) is str and type(value) is str
                 and "\r" not in key + value and "\n" not in key + value
                 for key, value in headers.items()), "The Google request was refused")
    connection = http.client.HTTPSConnection(
        parsed.hostname, 443, timeout=timeout,
        context=_tls_context())
    try:
        target = parsed.path + (("?" + parsed.query) if parsed.query else "")
        connection.request(method, target, body=body, headers=dict(headers))
        response = connection.getresponse()
        raw = response.read(RESPONSE_LIMIT + 1)
        _require(len(raw) <= RESPONSE_LIMIT, "The Google response exceeded its bound")
        return HttpResponse(response.status, raw)
    except (OSError, ssl.SSLError, http.client.HTTPException):
        raise _fixed_error("The Google request did not complete") from None
    finally:
        try:
            connection.close()
        except OSError:
            pass


def _response(result) -> HttpResponse:
    if type(result) is HttpResponse:
        return result
    if type(result) is tuple and len(result) == 2 and type(result[0]) is int and type(result[1]) is bytes:
        return HttpResponse(result[0], result[1])
    raise _fixed_error("The Google response was refused")


def _json_response(result, *, limit: int = RESPONSE_LIMIT, statuses=(200,)):
    response = _response(result)
    _require(type(response.status) is int and response.status in statuses
             and type(response.body) is bytes and 0 < len(response.body) <= limit,
             "The Google response was refused")
    return _decode_json(response.body, limit=limit, depth_limit=8, nodes_limit=4096)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _private_key_pem(value: object) -> str:
    """Admit only one bounded unencrypted PKCS#8 PEM envelope.

    The envelope is DATA. RSA validation and signing are delegated to the
    platform OpenSSL primitive, not reimplemented here.
    """
    _require(type(value) is str and 0 < len(value) <= SERVICE_ACCOUNT_LIMIT,
             "The service-account private key was refused")
    _require(value.startswith("-----BEGIN PRIVATE KEY-----\n")
             and value.rstrip().endswith("-----END PRIVATE KEY-----"),
             "The service-account private key was refused")
    body = value.split("-----BEGIN PRIVATE KEY-----\n", 1)[1].rsplit("-----END PRIVATE KEY-----", 1)[0]
    _require("\r" not in body and all(c == "\n" or c.isalnum() or c in "+/=" for c in body),
             "The service-account private key was refused")
    try:
        raw = base64.b64decode("".join(body.split()), validate=True)
    except (ValueError, TypeError):
        raise ProtocolError("The service-account private key was refused") from None
    _require(0 < len(raw) <= SERVICE_ACCOUNT_LIMIT,
             "The service-account private key was refused")
    return value


def _openssl(arguments: list[str], key_pem: str, *, data: bytes = b"",
             timeout: int = REQUEST_TIMEOUT) -> bytes:
    """Run one fixed OpenSSL command with the key on an anonymous pipe.

    The key is never placed in argv, the environment, a filesystem file or log
    output. The child receives only the pipe descriptor path.
    """
    _require(os.name == "posix" and os.path.isfile(OPENSSL),
             "The service-account signing primitive was unavailable")
    _require(type(timeout) is int and 1 <= timeout <= ADMIN_TIMEOUT_LIMIT,
             "The service-account signing deadline was refused")
    try:
        key = key_pem.encode("ascii", "strict")
    except UnicodeError:
        raise ProtocolError("The service-account private key was refused") from None
    read_fd, write_fd = os.pipe()

    def provide() -> None:
        try:
            view = memoryview(key)
            while view:
                written = os.write(write_fd, view)
                if written <= 0:
                    break
                view = view[written:]
        except OSError:
            pass
        finally:
            try:
                os.close(write_fd)
            except OSError:
                pass

    writer = threading.Thread(target=provide, name="play-dashboard-key", daemon=True)
    writer.start()
    process = None
    try:
        command = [OPENSSL] + [
            f"/dev/fd/{read_fd}" if argument == "{key}" else argument
            for argument in arguments]
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LC_ALL": "C", "LANG": "C"}, close_fds=True, pass_fds=(read_fd,))
        stdout, _ = process.communicate(input=data, timeout=timeout)
    except (OSError, subprocess.SubprocessError, ValueError):
        if process is not None:
            try:
                process.kill()
                process.communicate()
            except (OSError, subprocess.SubprocessError):
                pass
        raise ProtocolError("The service-account signing primitive was unavailable") from None
    finally:
        try:
            os.close(read_fd)
        except OSError:
            pass
        writer.join(timeout=1)
    if process is None or process.returncode != 0:
        raise ProtocolError("The service-account private key was refused")
    _require(0 < len(stdout) <= OPENSSL_OUTPUT_LIMIT,
             "The service-account private key was refused")
    return stdout


def parse_rsa_private_key(pem: str) -> str:
    """Validate a bounded RSA key with OpenSSL and return its original PEM."""
    key = _private_key_pem(pem)
    if sys.platform == "win32":
        from . import _windows_libcrypto as win_crypto
        try:
            key_bytes = key.encode("ascii", "strict")
            bits = win_crypto.validate_rsa_private_key(key_bytes)
        except (win_crypto.WindowsLibcryptoError, UnicodeError, OSError, ValueError):
            raise ProtocolError("The service-account private key was refused") from None
        _require(2048 <= bits <= 8192, "The service-account private key was refused")
        return key
    output = _openssl(["rsa", "-in", "{key}", "-check", "-noout", "-modulus"], key)
    match = re.search(rb"(?:^|\n)Modulus=([0-9A-F]+)(?:\n|$)", output)
    _require(match is not None, "The service-account private key was refused")
    modulus = int(match.group(1), 16)
    _require(2048 <= modulus.bit_length() <= 8192 and modulus % 2 == 1,
             "The service-account private key was refused")
    return key


def _sign_rs256(key: str, message: bytes, *, timeout: int = REQUEST_TIMEOUT) -> bytes:
    _require(type(message) is bytes and 0 < len(message) <= RESPONSE_LIMIT,
             "The service-account signing input was refused")
    if sys.platform == "win32":
        from . import _windows_libcrypto as win_crypto
        try:
            key_bytes = key.encode("ascii", "strict")
            signature = win_crypto.sign_rs256(key_bytes, message)
        except (win_crypto.WindowsLibcryptoError, UnicodeError, OSError, ValueError):
            raise ProtocolError("The service-account private key was refused") from None
        _require(0 < len(signature) <= OPENSSL_OUTPUT_LIMIT,
                 "The service-account private key was refused")
        return signature
    return _openssl(["dgst", "-sha256", "-sign", "{key}"], key, data=message, timeout=timeout)


@dataclass(frozen=True, slots=True, repr=False)
class ServiceAccount:
    project_id: str
    client_email: str
    key: str


_SERVICE_ACCOUNT_FIELDS = {
    "type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "token_uri",
    "auth_uri", "auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain",
}


def _credential_bytes(raw: object, limit: int) -> bytes:
    try:
        if type(raw) is str:
            raw = raw.encode("utf-8")
        elif type(raw) is dict:
            raw = json.dumps(raw, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        raise ProtocolError("The Google credential document was refused") from None
    _require(type(raw) is bytes and 0 < len(raw) <= limit,
             "The Google credential document was refused")
    return raw


def parse_service_account(raw: bytes | str | Mapping[str, object]) -> ServiceAccount:
    raw = _credential_bytes(raw, SERVICE_ACCOUNT_LIMIT)
    value = _decode_json(raw, limit=SERVICE_ACCOUNT_LIMIT, depth_limit=4, nodes_limit=64)
    _require(type(value) is dict and set(value) <= _SERVICE_ACCOUNT_FIELDS,
             "The service-account document was refused")
    required = {"type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "token_uri"}
    _require(required <= value.keys(), "The service-account document was refused")
    _require(all(type(value[name]) is str for name in value),
             "The service-account document was refused")
    project = value["project_id"]
    _require(re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", project, re.ASCII) is not None,
             "The service-account document was refused")
    email = value["client_email"]
    _require(_SERVICE_EMAIL.fullmatch(email) is not None
             and email.endswith("@" + project + ".iam.gserviceaccount.com"),
             "The service-account document was refused")
    _require(value["type"] == "service_account"
             and value["token_uri"] == TOKEN_ENDPOINT
             and re.fullmatch(r"[a-fA-F0-9]{40}", value["private_key_id"], re.ASCII) is not None
             and re.fullmatch(r"[0-9]{1,32}", value["client_id"], re.ASCII) is not None,
             "The service-account document was refused")
    _require(value.get("auth_uri", "https://accounts.google.com/o/oauth2/auth")
             == "https://accounts.google.com/o/oauth2/auth"
             and value.get("auth_provider_x509_cert_url", "https://www.googleapis.com/oauth2/v1/certs")
             == "https://www.googleapis.com/oauth2/v1/certs"
             and value.get("universe_domain", "googleapis.com") == "googleapis.com",
             "The service-account document was refused")
    certificate = value.get("client_x509_cert_url")
    if certificate is not None:
        base = "https://www.googleapis.com/robot/v1/metadata/x509/"
        _require(certificate in (base + email, base + email.replace("@", "%40")),
                 "The service-account document was refused")
    return ServiceAccount(project, email, parse_rsa_private_key(value["private_key"]))


def _service_account_assertion(account: ServiceAccount, scopes: tuple[str, ...], now: int,
                               *, timeout: int = REQUEST_TIMEOUT) -> str:
    header = _b64url(b'{"alg":"RS256","typ":"JWT"}')
    claims = _b64url(json.dumps({
        "iss": account.client_email,
        "scope": " ".join(scopes),
        "aud": TOKEN_ENDPOINT,
        "iat": now,
        "exp": now + TOKEN_LIFETIME,
    }, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii"))
    signing_input = (header + "." + claims).encode("ascii")
    return header + "." + claims + "." + _b64url(
        _sign_rs256(account.key, signing_input, timeout=timeout))


def _token_value(value: object) -> tuple[str, int]:
    _require(type(value) is dict, "The Google token response was refused")
    token = value.get("access_token")
    expires = value.get("expires_in")
    _require(type(token) is str and 0 < len(token) <= TOKEN_LIMIT
             and all(0x21 <= ord(character) <= 0x7e for character in token),
             "The Google token response was refused")
    _require(type(expires) is int and 1 <= expires <= 24 * 60 * 60,
             "The Google token response was refused")
    _require("token_type" not in value or type(value["token_type"]) is str
             and value["token_type"].lower() == "bearer",
             "The Google token response was refused")
    return token, expires


class _TokenProviderBase:
    def __init__(self, *, transport: Callable | None = None, clock: Callable[[], float] | None = None):
        self._transport = transport or https_request
        self._clock = clock or time.time
        self._tokens: dict[tuple[str, ...], tuple[str, float]] = {}

    def _cached(self, scopes: tuple[str, ...]) -> str | None:
        item = self._tokens.get(scopes)
        if item is not None and item[1] - TOKEN_EARLY_EXPIRY > self._clock():
            return item[0]
        self._tokens.pop(scopes, None)
        return None

    def _remember(self, scopes: tuple[str, ...], token: str, expires: int) -> str:
        self._tokens[scopes] = (token, self._clock() + expires)
        return token

    def provider(self, scopes: tuple[str, ...], *, timeout: int | None = None) -> str:
        normalized = _scopes(scopes)
        if timeout is not None:
            _require(type(timeout) is int and 1 <= timeout <= ADMIN_TIMEOUT_LIMIT,
                     "The Google token request timeout was refused")
        token = self._cached(normalized)
        return token if token is not None else self._exchange(normalized, timeout=timeout)

    def _exchange(self, scopes: tuple[str, ...], *, timeout: int | None = None) -> str:
        raise NotImplementedError

    def __repr__(self) -> str:  # Never expose a token or credential document.
        return f"<{type(self).__name__} private>"


class ServiceAccountTokenProvider(_TokenProviderBase):
    """In-memory service-account assertion exchange with cached short tokens."""

    def __init__(self, service_account: bytes | str | Mapping[str, object], *,
                 transport: Callable | None = None, clock: Callable[[], float] | None = None):
        super().__init__(transport=transport, clock=clock)
        self._account = parse_service_account(service_account)

    def _exchange(self, scopes: tuple[str, ...], *, timeout: int | None = None) -> str:
        now = int(self._clock())
        _require(now > 0, "The Google credential clock was refused")
        assertion = _service_account_assertion(
            self._account, scopes, now, timeout=timeout or REQUEST_TIMEOUT)
        body = urlencode({
            "grant_type": JWT_BEARER_GRANT,
            "assertion": assertion,
        }).encode("ascii")
        result = self._transport("POST", TOKEN_ENDPOINT, {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }, body, timeout=timeout or REQUEST_TIMEOUT)
        token, expires = _token_value(_json_response(result, limit=ADC_LIMIT, statuses=(200,)))
        return self._remember(scopes, token, expires)


class VaultServiceAccountTokenProvider(ServiceAccountTokenProvider):
    """Service-account material already decrypted by the native encrypted vault.

    This class accepts only bounded in-memory material. It never reads a path,
    writes plaintext, generates a key, or chooses a token endpoint.
    """

    def __init__(self, material: bytes, *, transport: Callable | None = None,
                 clock: Callable[[], float] | None = None):
        _require(type(material) is bytes and 0 < len(material) <= SERVICE_ACCOUNT_LIMIT,
                 "The encrypted-vault service-account loan was refused")
        super().__init__(material, transport=transport, clock=clock)


def _valid_local_credential_path(path: object) -> str:
    if sys.platform == "win32":
        from . import _windows_ntfs_custody as win_ntfs
        _require(type(path) is str and 0 < len(path) <= 4096 and "\x00" not in path,
                 "The Google credential file was refused")
        try:
            return win_ntfs.validate_windows_local_path(path)
        except OSError:
            raise ProtocolError("The Google credential file was refused") from None
    _require(type(path) is str and 0 < len(path) <= 4096 and path.startswith("/")
             and "\x00" not in path, "The Google credential file was refused")
    return path


def _read_private_file(path: str, *, maximum: int) -> bytes:
    validated = _valid_local_credential_path(path)
    if sys.platform == "win32":
        from . import _windows_ntfs_custody as win_ntfs
        try:
            descriptor = win_ntfs.open_fd_nofollow(
                validated, directory=False, read=True, write=False, create_new=False
            )
            try:
                before = win_ntfs.stat_identity_from_fd(
                    descriptor, directory=False, stable_contents=True
                )
                size = before[6]
                _require(
                    0 < size <= maximum and win_ntfs.verify_owner_only_dacl_fd(descriptor),
                    "The Google credential file was refused",
                )
                blocks, total = [], 0
                while True:
                    block = os.read(descriptor, min(32768, maximum + 1 - total))
                    if not block:
                        break
                    blocks.append(block)
                    total += len(block)
                    _require(total <= maximum, "The Google credential file was refused")
                after = win_ntfs.stat_identity_from_fd(
                    descriptor, directory=False, stable_contents=True
                )
                _require(
                    total == size and total > 0 and after == before,
                    "The Google credential file was refused",
                )
                raw = b"".join(blocks)
            finally:
                os.close(descriptor)
        except ProtocolError:
            raise
        except (OSError, UnicodeError):
            raise ProtocolError("The Google credential file was refused") from None
        return raw
    try:
        descriptor = os.open(validated, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            facts = os.fstat(descriptor)
            _require(stat.S_ISREG(facts.st_mode) and facts.st_size > 0 and facts.st_size <= maximum
                     and facts.st_uid == os.getuid() and facts.st_mode & 0o077 == 0,
                     "The Google credential file was refused")
            blocks, total = [], 0
            while True:
                block = os.read(descriptor, min(32768, maximum + 1 - total))
                if not block:
                    break
                blocks.append(block)
                total += len(block)
                _require(total <= maximum, "The Google credential file was refused")
            _require(total == facts.st_size and total > 0, "The Google credential file was refused")
            raw = b"".join(blocks)
        finally:
            os.close(descriptor)
    except (OSError, UnicodeError):
        raise ProtocolError("The Google credential file was refused") from None
    return raw


_EXTERNAL_FIELDS = {
    "type", "audience", "subject_token_type", "credential_source", "token_url",
    "service_account_impersonation_url", "service_account_impersonation",
    "universe_domain",
}
_CREDENTIAL_SOURCE_FIELDS = {"file", "format"}
_SUBJECT_TOKEN_TYPES = {JWT_TOKEN_TYPE, ID_TOKEN_TYPE, ACCESS_TOKEN_TYPE, SAML2_TOKEN_TYPE}


@dataclass(frozen=True, slots=True, repr=False)
class _ExternalAccount:
    audience: str
    subject_token_type: str
    file: str
    field: str | None
    impersonation_email: str | None
    lifetime: int


def _external_account(value: dict) -> _ExternalAccount:
    _require(set(value) <= _EXTERNAL_FIELDS, "The ADC credential document was refused")
    audience = value.get("audience")
    if type(audience) is str and audience.startswith("https://iam.googleapis.com/"):
        audience = "//iam.googleapis.com/" + audience[len("https://iam.googleapis.com/"):]
    _require(value.get("type") == "external_account"
             and type(audience) is str
             and _WIF_AUDIENCE.fullmatch(audience) is not None
             and type(value.get("subject_token_type")) is str
             and value["subject_token_type"] in _SUBJECT_TOKEN_TYPES
             and value.get("token_url", STS_ENDPOINT) == STS_ENDPOINT
             and value.get("universe_domain", "googleapis.com") == "googleapis.com",
             "The ADC credential document was refused")
    source = value.get("credential_source")
    _require(type(source) is dict and set(source) <= _CREDENTIAL_SOURCE_FIELDS
             and "file" in source
             and not any(name in source for name in
                         ("url", "executable", "environment_id", "region_url",
                          "regional_cred_verification_url", "headers")),
             "The ADC credential document was refused")
    file = _valid_local_credential_path(source["file"])
    field = None
    if "format" in source:
        fmt = source["format"]
        _require(type(fmt) is dict and fmt.get("type") in ("text", "json")
                 and set(fmt) <= {"type", "subject_token_field_name"},
                 "The ADC credential document was refused")
        if fmt["type"] == "json":
            field = fmt.get("subject_token_field_name")
            _require(type(field) is str and 0 < len(field) <= 128,
                     "The ADC credential document was refused")
    email = None
    lifetime = TOKEN_LIFETIME
    impersonation = value.get("service_account_impersonation_url")
    configured = value.get("service_account_impersonation")
    if impersonation is not None:
        _require(type(impersonation) is str, "The ADC credential document was refused")
        match = _IMPERSONATION.fullmatch(impersonation)
        _require(match is not None, "The ADC credential document was refused")
        email = match.group(1)
    if configured is not None:
        _require(type(configured) is dict
                 and set(configured) <= {"token_lifetime_seconds"}
                 and type(configured.get("token_lifetime_seconds", TOKEN_LIFETIME)) is int
                 and 1 <= configured.get("token_lifetime_seconds", TOKEN_LIFETIME) <= TOKEN_LIFETIME,
                 "The ADC credential document was refused")
        lifetime = configured.get("token_lifetime_seconds", TOKEN_LIFETIME)
        _require(email is not None, "The ADC credential document was refused")
    return _ExternalAccount(audience, value["subject_token_type"], file, field,
                            email, lifetime)


def _subject_token(account: _ExternalAccount) -> str:
    raw = _read_private_file(account.file, maximum=SUBJECT_TOKEN_LIMIT)
    value: object = raw
    if account.field is not None:
        value = _decode_json(raw, limit=SUBJECT_TOKEN_LIMIT, depth_limit=6, nodes_limit=256)
        _require(type(value) is dict and account.field in value,
                 "The ADC subject token was refused")
        value = value[account.field]
    else:
        try:
            value = raw.decode("utf-8", "strict")
        except UnicodeError:
            raise ProtocolError("The ADC subject token was refused") from None
    _require(type(value) is str, "The ADC subject token was refused")
    token = value.strip() if account.field is None else value
    return _text(token, SUBJECT_TOKEN_LIMIT)


@dataclass(frozen=True, slots=True, repr=False)
class _AuthorizedUser:
    client_id: str
    client_secret: str
    refresh_token: str


def _authorized_user(value: dict) -> _AuthorizedUser:
    """Admit the standard gcloud authorized_user ADC refresh document."""
    _require(set(value) <= _AUTHORIZED_USER_FIELDS
             and value.get("type") == "authorized_user"
             and value.get("universe_domain", "googleapis.com") == "googleapis.com",
             "The ADC credential document was refused")
    client_id = value.get("client_id")
    client_secret = value.get("client_secret")
    refresh_token = value.get("refresh_token")
    _require(type(client_id) is str and re.fullmatch(
                 r"[A-Za-z0-9._-]{1,256}", client_id, re.ASCII) is not None,
             "The ADC credential document was refused")
    _require(type(client_secret) is str and 0 < len(client_secret) <= 1024
             and all(0x21 <= ord(character) <= 0x7e for character in client_secret),
             "The ADC credential document was refused")
    _require(type(refresh_token) is str and 0 < len(refresh_token) <= TOKEN_LIMIT
             and all(0x21 <= ord(character) <= 0x7e for character in refresh_token),
             "The ADC credential document was refused")
    project = value.get("quota_project_id")
    _require(project is None or type(project) is str
             and re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", project, re.ASCII) is not None,
             "The ADC credential document was refused")
    account = value.get("account")
    _require(account is None or type(account) is str and 0 < len(account) <= 512
             and "\x00" not in account,
             "The ADC credential document was refused")
    return _AuthorizedUser(client_id, client_secret, refresh_token)


def _authorized_user_exchange(account: _AuthorizedUser, *, transport: Callable,
                              timeout: int | None = None) -> tuple[str, int]:
    body = urlencode({
        "grant_type": "refresh_token",
        "client_id": account.client_id,
        "client_secret": account.client_secret,
        "refresh_token": account.refresh_token,
    }).encode("ascii")
    result = transport("POST", TOKEN_ENDPOINT, {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }, body, timeout=timeout or REQUEST_TIMEOUT)
    return _token_value(_json_response(result, limit=ADC_LIMIT, statuses=(200,)))


class AdcTokenProvider(_TokenProviderBase):
    """ADC document (service_account, authorized_user or fixed keyless WIF)."""

    def __init__(self, credentials: bytes | str | Mapping[str, object] | None = None, *,
                 transport: Callable | None = None, clock: Callable[[], float] | None = None,
                 default_path: str | None = None):
        super().__init__(transport=transport, clock=clock)
        if credentials is None:
            path = default_path or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
            if path is None:
                if sys.platform == "win32":
                    appdata = os.environ.get("APPDATA")
                    _require(type(appdata) is str and bool(appdata),
                             "The ADC credential document was refused")
                    path = os.path.join(
                        appdata, "gcloud", "application_default_credentials.json")
                else:
                    path = os.path.join(
                        os.path.expanduser("~"), ".config", "gcloud",
                        "application_default_credentials.json")
            path = _valid_local_credential_path(path)
            credentials = _read_private_file(path, maximum=ADC_LIMIT)
        credentials = _credential_bytes(credentials, ADC_LIMIT)
        value = _decode_json(credentials, limit=ADC_LIMIT, depth_limit=8, nodes_limit=512)
        _require(type(value) is dict, "The ADC credential document was refused")
        self._service_account: ServiceAccount | None = None
        self._authorized_user: _AuthorizedUser | None = None
        self._external: _ExternalAccount | None = None
        if value.get("type") == "service_account":
            self._service_account = parse_service_account(credentials)
        elif value.get("type") == "authorized_user":
            self._authorized_user = _authorized_user(value)
        elif value.get("type") == "external_account":
            self._external = _external_account(value)
        else:
            raise ProtocolError("The ADC credential document was refused")

    def _exchange(self, scopes: tuple[str, ...], *, timeout: int | None = None) -> str:
        if self._service_account is not None:
            return self._remember(scopes, *_service_account_exchange(
                self._service_account, scopes, transport=self._transport, clock=self._clock,
                timeout=timeout))
        if self._authorized_user is not None:
            return self._remember(scopes, *_authorized_user_exchange(
                self._authorized_user, transport=self._transport, timeout=timeout))
        assert self._external is not None
        external = self._external
        subject = _subject_token(external)
        exchange_scopes = (CLOUD_SCOPE,) if external.impersonation_email is not None else scopes
        payload: dict[str, object] = {
            "audience": external.audience,
            "grantType": TOKEN_EXCHANGE_GRANT,
            "requestedTokenType": ACCESS_TOKEN_TYPE,
            "scope": " ".join(exchange_scopes),
            "subjectToken": subject,
            "subjectTokenType": external.subject_token_type,
        }
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        _require(len(body) <= SUBJECT_TOKEN_LIMIT, "The ADC subject token was refused")
        result = self._transport("POST", STS_ENDPOINT, {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }, body, timeout=timeout or REQUEST_TIMEOUT)
        token, expires = _token_value(_json_response(result, limit=ADC_LIMIT, statuses=(200,)))
        if external.impersonation_email is not None:
            target = IAM_ORIGIN + "/v1/projects/-/serviceAccounts/" + quote(
                external.impersonation_email, safe="@._-") + ":generateAccessToken"
            request = json.dumps({"scope": list(scopes), "lifetime": f"{external.lifetime}s"},
                                 ensure_ascii=True, separators=(",", ":")).encode("ascii")
            result = self._transport("POST", target, {
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            }, request, timeout=timeout or REQUEST_TIMEOUT)
            value = _json_response(result, limit=ADC_LIMIT, statuses=(200,))
            token = value.get("accessToken") if type(value) is dict else None
            _require(type(token) is str and 0 < len(token) <= TOKEN_LIMIT
                     and all(0x21 <= ord(character) <= 0x7e for character in token),
                     "The Google token response was refused")
            expires = external.lifetime
        return self._remember(scopes, token, expires)


def _service_account_exchange(account: ServiceAccount, scopes: tuple[str, ...], *,
                              transport: Callable, clock: Callable[[], float],
                              timeout: int | None = None) -> tuple[str, int]:
    now = int(clock())
    _require(now > 0, "The Google credential clock was refused")
    assertion = _service_account_assertion(
        account, scopes, now, timeout=timeout or REQUEST_TIMEOUT)
    body = urlencode({"grant_type": JWT_BEARER_GRANT, "assertion": assertion}).encode("ascii")
    result = transport("POST", TOKEN_ENDPOINT, {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }, body, timeout=timeout or REQUEST_TIMEOUT)
    return _token_value(_json_response(result, limit=ADC_LIMIT, statuses=(200,)))


def build_token_provider(auth_mode: str, *, vault_material: bytes | None = None,
                         adc_credentials: bytes | None = None,
                         transport: Callable | None = None,
                         clock: Callable[[], float] | None = None) -> _TokenProviderBase:
    """Select a provider from a fixed mode, never from a path or renderer value."""
    _require(auth_mode in ("adc", "vault"), "The Google authentication mode was refused")
    if auth_mode == "vault":
        _require(vault_material is not None, "The encrypted-vault service-account loan was refused")
        return VaultServiceAccountTokenProvider(vault_material, transport=transport, clock=clock)
    return AdcTokenProvider(adc_credentials, transport=transport, clock=clock)



# Compatibility names for callers that describe the selected custody form
# rather than the implementation class. They all retain the same fixed policy.
GoogleServiceAccountTokenProvider = ServiceAccountTokenProvider
GoogleTokenProvider = ServiceAccountTokenProvider
VaultTokenProvider = VaultServiceAccountTokenProvider
WorkloadIdentityTokenProvider = AdcTokenProvider
build_provider = build_token_provider
