"""Private one-shot worker for the Desktop ASC dashboard bridge.

The Desktop owner supplies the selected P8, Key ID and Issuer ID over stdin.
Nothing in this module reads a credential path, environment variable, argv,
file or log. The only output is one bounded JSON response envelope.
"""
from __future__ import annotations

import base64
import json
import sys

from ._desktop_github_engine import _JsonError, _JsonLimit, _decode_json
from .asc_dashboard import AscDashboard, AscDashboardError
from .asc_transport import AscTransportError

SCHEMA_VERSION = 1
REQUEST_LIMIT = 128 * 1024
RESPONSE_LIMIT = 4 * 1024 * 1024
# Apple returns at most 200 rows per page, but the dashboard may read up to
# MAX_PAGES. Returning only the first 200 rows made later pages inaccessible.
MAX_ITEMS = 2000
# Keep the encoded rows below the response frame budget so a large page set is
# truncated with hasMore=True rather than replaced by a response_too_large error.
ITEM_BYTE_BUDGET = 3 * 1024 * 1024
MAX_KEY_BYTES = 16 * 1024
_KEYS = {
    "schemaVersion", "keyId", "issuerId", "privateKeyBase64",
    "timeoutSeconds", "maxResponseBytes", "maxTotalBytes", "cacheTtlSeconds",
    "request",
}
_REQUIRED = {"schemaVersion", "keyId", "issuerId", "privateKeyBase64", "request"}
_REQUEST_KEYS = {"operation", "args"}


class _InputError(ValueError):
    pass


def _need(value: bool) -> None:
    if not value:
        raise _InputError()


def _text(value: object, maximum: int) -> str:
    _need(type(value) is str and 0 < len(value) <= maximum and value.isascii()
          and "\0" not in value)
    return value


def _number(value: object, *, minimum: float, maximum: float) -> float:
    _need(type(value) in (int, float) and minimum <= value <= maximum)
    return float(value)


def _integer(value: object, *, minimum: int, maximum: int) -> int:
    _need(type(value) is int and minimum <= value <= maximum)
    return value


def parse_request(raw: bytes):
    _need(type(raw) is bytes and 0 < len(raw) <= REQUEST_LIMIT)
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    _need(bool(raw))
    try:
        value = _decode_json(raw, limit=REQUEST_LIMIT, nodes=2048, depth=16, exact=True)
    except (_JsonError, _JsonLimit, ValueError, TypeError, RecursionError):
        raise _InputError() from None
    _need(type(value) is dict and _REQUIRED <= set(value) <= _KEYS)
    _need(type(value["schemaVersion"]) is int and value["schemaVersion"] == SCHEMA_VERSION)
    key_id = _text(value["keyId"], 10)
    issuer_id = _text(value["issuerId"], 36)
    encoded = _text(value["privateKeyBase64"], 4 * ((MAX_KEY_BYTES + 2) // 3))
    try:
        private = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise _InputError() from None
    _need(0 < len(private) <= MAX_KEY_BYTES
          and base64.b64encode(private).decode("ascii") == encoded)
    timeout = _number(value.get("timeoutSeconds", 20), minimum=1, maximum=60)
    response_bytes = _integer(value.get("maxResponseBytes", 4 * 1024 * 1024),
                              minimum=1024, maximum=4 * 1024 * 1024)
    total_bytes = _integer(value.get("maxTotalBytes", 16 * 1024 * 1024),
                           minimum=1024, maximum=64 * 1024 * 1024)
    cache_ttl = _number(value.get("cacheTtlSeconds", 30), minimum=0, maximum=3600)
    request = value["request"]
    _need(type(request) is dict and set(request) in ({"operation"}, _REQUEST_KEYS)
          and type(request["operation"]) is str and 0 < len(request["operation"]) <= 80
          and request["operation"].isascii())
    args = request.get("args")
    _need(args is None or type(args) is dict)
    return (key_id, issuer_id, private, timeout, response_bytes, total_bytes,
            cache_ttl, {"operation": request["operation"], "args": args})


def _bounded_items(items: list) -> tuple[list, bool]:
    """Keep at most MAX_ITEMS rows inside ITEM_BYTE_BUDGET encoded bytes."""
    kept = items[:MAX_ITEMS]
    truncated = len(items) > MAX_ITEMS
    used = 0
    for index, item in enumerate(kept):
        size = len(json.dumps(item, separators=(",", ":"), ensure_ascii=True,
                              allow_nan=False).encode("ascii"))
        if used + size > ITEM_BYTE_BUDGET:
            return kept[:index], True
        used += size
    return kept, truncated


def dispatch(raw: bytes) -> dict:
    try:
        (key_id, issuer_id, private, timeout, response_bytes, total_bytes,
         cache_ttl, request) = parse_request(raw)
        dashboard = AscDashboard(
            key_id=key_id, issuer_id=issuer_id, private_key=private,
            timeout=timeout, max_response_bytes=response_bytes,
            max_total_bytes=total_bytes, cache_ttl=cache_ttl,
        )
        result = dashboard.dispatch(request["operation"], request["args"])
        items = result.get("items") if type(result) is dict else None
        has_more = result.get("hasMore") if type(result) is dict else None
        _need(type(items) is list and type(has_more) is bool)
        items, truncated = _bounded_items(items)
        data = {"items": items, "hasMore": has_more or truncated}
        return {"ok": True, "data": data}
    except AscTransportError as error:
        return {"ok": False, "error": error.as_error()}
    except AscDashboardError:
        return {"ok": False, "error": {
            "code": "invalid_request",
            "message": "The App Store Connect dashboard request was refused.",
        }}
    except _InputError:
        return {"ok": False, "error": {
            "code": "invalid_request",
            "message": "The App Store Connect dashboard request is invalid.",
        }}
    except Exception:
        return {"ok": False, "error": {
            "code": "internal_error",
            "message": "The App Store Connect dashboard request could not be completed.",
        }}


def encode_response(value: dict) -> bytes:
    try:
        raw = json.dumps(value, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii") + b"\n"
    except (TypeError, ValueError, UnicodeError):
        raw = b'{"ok":false,"error":{"code":"internal_error","message":"The App Store Connect dashboard response could not be encoded."}}\n'
    if len(raw) > RESPONSE_LIMIT:
        raw = b'{"ok":false,"error":{"code":"response_too_large","message":"The App Store Connect dashboard response exceeds its bound."}}\n'
    return raw


def main(*, started: float) -> int:
    # The process clock is not a provider deadline here; the Rust owner enforces
    # the process timeout. ``started`` remains part of the fixed entry shape.
    try:
        raw = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
        if raw.startswith(b"MRK-DIRECT-DELIVERY-ASC/1\n"):
            from ._desktop_direct_store_delivery_engine import (
                DIRECT_DELIVERY_ASC_MAGIC,
                main_asc_sealed,
            )
            return main_asc_sealed(raw[len(DIRECT_DELIVERY_ASC_MAGIC):], started=started)
        del started
        response = encode_response(dispatch(raw))
        if len(response) > RESPONSE_LIMIT:
            return 70
        sys.stdout.buffer.write(response)
        sys.stdout.buffer.flush()
        return 0
    except BaseException:
        return 70


if __name__ == "__main__":
    raise SystemExit(main(started=0.0))
