"""Bounded HTTPS transport for the Play dashboard; tokens never enter errors."""

from __future__ import annotations

import http.client
import json
import math
import re
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_ORIGINS = {
    "androidpublisher.googleapis.com",
    "playdeveloperreporting.googleapis.com",
}


class PlayTransportError(ValueError):
    """Fixed transport diagnostic with no request/token/body text."""


def _require(condition: bool, message: str = "The Google Play response was refused") -> None:
    if not condition:
        raise PlayTransportError(message)


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: dict
    body: bytes


def _pairs(items):
    result = {}
    for key, value in items:
        _require(key not in result, "The Google Play response was refused")
        result[key] = value
    return result


def _json(raw: bytes):
    _require(type(raw) is bytes, "The Google Play response was refused")
    try:
        return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: _require(False))
    except (ValueError, UnicodeError, RecursionError):
        raise PlayTransportError("The Google Play response was refused") from None


def _safe_reason(value: object) -> str | None:
    return value if type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value, re.ASCII) else None


def _retry_after(headers: dict) -> int | None:
    for key, value in headers.items():
        if type(key) is str and key.lower() == "retry-after":
            if type(value) is str and re.fullmatch(r"[0-9]{1,6}", value):
                return min(int(value), 86_400)
            if type(value) is int and 0 <= value <= 86_400:
                return value
    return None


def _kind(status: int) -> str:
    return {401: "unauthorized", 403: "forbidden", 404: "not-found",
            429: "rate-limited"}.get(status, "server-error" if status >= 500 else "http-error")


def decode_http_response(response: object, *, endpoint: str | None = None):
    """Validate a returned response; raise only closed, sanitized facts."""
    if type(response) is not HttpResponse:
        raise PlayTransportError("The Google Play response was refused")
    _require(type(response.status) is int and 100 <= response.status <= 599
             and type(response.headers) is dict and type(response.body) is bytes,
             "The Google Play response was refused")
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise _error("response-too-large", response, None, endpoint)
    if response.status < 200 or response.status >= 300:
        value = None
        try:
            value = _json(response.body)
        except PlayTransportError:
            pass
        reason = None
        if type(value) is dict and type(value.get("error")) is dict:
            errors = value["error"].get("errors")
            if type(errors) is list and errors and type(errors[0]) is dict:
                reason = _safe_reason(errors[0].get("reason"))
        raise _error(_kind(response.status), response, reason, endpoint)
    if not response.body:
        return None
    try:
        return _json(response.body)
    except PlayTransportError:
        raise _error("invalid-response", response, None, endpoint) from None


def _error(kind: str, response: HttpResponse, reason: str | None,
           endpoint: str | None):
    # Imported lazily to keep the transport leaf independent of client policy.
    from .play_dashboard import PlayApiError
    return PlayApiError(kind, "The Google Play request was refused", status=response.status,
                        reason=reason, retry_after=_retry_after(response.headers),
                        endpoint=endpoint)


def _tls_context() -> ssl.SSLContext:
    """Default verification with a non-empty packaged/system trust store."""
    context = ssl.create_default_context()
    _require(bool(context.get_ca_certs()), "The Google Play TLS trust store was unavailable")
    return context


class PlayHttpTransport:
    def __init__(self, *, timeout: int = 30):
        _require(type(timeout) is int and 1 <= timeout <= 300, "The Google Play timeout was refused")
        self.timeout = timeout

    def send(self, method: str, url: str, headers: dict, body: bytes, *,
             timeout: int | None = None) -> HttpResponse:
        _require(method in ("GET", "POST", "DELETE") and type(url) is str
                 and type(headers) is dict and type(body) is bytes,
                 "The Google Play request was refused")
        _require(timeout is None or type(timeout) is int and 1 <= timeout <= 300,
                 "The Google Play timeout was refused")
        bound = self.timeout if timeout is None else min(self.timeout, timeout)
        _require(all(ord(char) >= 0x21 and ord(char) != 0x7f for char in url),
                 "The Google Play request was refused")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            raise PlayTransportError("The Google Play request was refused") from None
        _require(parsed.scheme == "https" and parsed.hostname in _ORIGINS
                 and port in (None, 443) and not parsed.netloc.endswith(":")
                 and parsed.username is None and parsed.password is None,
                 "The Google Play request was refused")
        connection = http.client.HTTPSConnection(parsed.hostname, 443,
                                                 timeout=bound, context=_tls_context())
        try:
            target = parsed.path + (("?" + parsed.query) if parsed.query else "")
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            return HttpResponse(response.status, dict(response.getheaders()), raw)
        except (OSError, ssl.SSLError, http.client.HTTPException):
            raise PlayTransportError("The Google Play request did not complete") from None
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def request_json(self, method: str, url: str, headers: dict, body: bytes, *,
                     timeout: int | None = None):
        # A caller deadline may narrow, never widen, the transport's own bound.
        response = self.send(method, url, headers, body, timeout=timeout)
        return decode_http_response(response, endpoint=urlsplit(url).path)
