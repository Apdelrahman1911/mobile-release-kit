"""Fixed one-request Play dashboard worker for the installed Desktop bridge.

stdin carries one bounded JSON request line and, for either fixed auth mode, an
optional bounded credential-material frame. The native owner chooses the mode
and supplies vault-decrypted or ADC material; no renderer path, argv token,
environment token, executable source or arbitrary URL is accepted.

stdout carries one plain snapshot/prepared/reply JSON frame. Access tokens and
signed assertions never leave this process except on the fixed HTTPS requests.
"""

from __future__ import annotations

import json
import sys
import time

from .play_dashboard_auth import (
    ADC_LIMIT,
    PlayDashboardError,
    SERVICE_ACCOUNT_LIMIT,
    build_token_provider,
    validate_package_name,
    validate_review_id,
)
from .play_dashboard import PlayApiError, PlayDashboardClient

PROTOCOL = "mrk-play-dashboard/1"
REQUEST_LIMIT = 64 * 1024
RESPONSE_LIMIT = 8 * 1024 * 1024
MATERIAL_MAGIC = b"MRK-PLAY-DASHBOARD-MATERIAL/1\n"
MATERIAL_HEADER = 4
MATERIAL_LIMIT = max(ADC_LIMIT, SERVICE_ACCOUNT_LIMIT)
WORKER_DEADLINE_SECONDS = 90
CLEANUP_RESERVE_SECONDS = 20
_ACTIONS = ("snapshot", "prepareReply", "submitReply")
_AUTH_MODES = ("adc", "vault")
_ALLOWED = {"action", "packageName", "authMode", "reviewId", "text", "confirmed", "editConsent"}


class WorkerRefused(PlayDashboardError):
    pass


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise WorkerRefused("The Play dashboard request was refused")
        result[key] = value
    return result


def _decode(raw: bytes) -> dict:
    if type(raw) is not bytes or not 0 < len(raw) <= REQUEST_LIMIT:
        raise WorkerRefused("The Play dashboard request was refused")
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise WorkerRefused("The Play dashboard request was refused") from None
    if type(value) is not dict:
        raise WorkerRefused("The Play dashboard request was refused")
    return value


def parse_request(raw: bytes) -> dict:
    value = _decode(raw)
    if not set(value) <= _ALLOWED:
        raise WorkerRefused("The Play dashboard request was refused")
    action = value.get("action")
    auth = value.get("authMode")
    if action not in _ACTIONS or auth not in _AUTH_MODES:
        raise WorkerRefused("The Play dashboard request was refused")
    package = validate_package_name(value.get("packageName"))
    request = {"action": action, "authMode": auth, "packageName": package}
    if action == "snapshot":
        # Exact boolean true is required BEFORE any credential or network use.
        if value.get("editConsent") is not True:
            raise WorkerRefused("The Play dashboard edit consent was refused")
        request["editConsent"] = True
        if "reviewId" in value or "text" in value or "confirmed" in value:
            raise WorkerRefused("The Play dashboard request was refused")
    else:
        if "editConsent" in value:
            raise WorkerRefused("The Play dashboard request was refused")
        review = validate_review_id(value.get("reviewId"))
        text = value.get("text")
        if type(text) is not str or not text or len(text.encode("utf-8")) > 4096:
            raise WorkerRefused("The Play dashboard request was refused")
        if any((ord(character) < 32 and character not in "\n\t") or ord(character) == 127
               for character in text):
            raise WorkerRefused("The Play dashboard request was refused")
        request.update(reviewId=review, text=text)
        if action == "submitReply":
            if value.get("confirmed") is not True:
                raise WorkerRefused("The Play dashboard request was refused")
            request["confirmed"] = True
        elif "confirmed" in value:
            raise WorkerRefused("The Play dashboard request was refused")
    return request


def _material(raw: bytes, mode: str) -> bytes | None:
    if not raw:
        return None
    size = len(raw)
    if size < len(MATERIAL_MAGIC) + MATERIAL_HEADER or size > len(MATERIAL_MAGIC) + MATERIAL_HEADER + MATERIAL_LIMIT:
        raise WorkerRefused("The Play dashboard credential material was refused")
    if not raw.startswith(MATERIAL_MAGIC):
        raise WorkerRefused("The Play dashboard credential material was refused")
    header = raw[len(MATERIAL_MAGIC):len(MATERIAL_MAGIC) + MATERIAL_HEADER]
    try:
        length = int.from_bytes(header, "big")
    except (TypeError, ValueError):
        raise WorkerRefused("The Play dashboard credential material was refused") from None
    body = raw[len(MATERIAL_MAGIC) + MATERIAL_HEADER:]
    if not 0 < length <= MATERIAL_LIMIT or length != len(body):
        raise WorkerRefused("The Play dashboard credential material was refused")
    if mode == "vault" and length > SERVICE_ACCOUNT_LIMIT:
        raise WorkerRefused("The Play dashboard credential material was refused")
    if mode == "adc" and length > ADC_LIMIT:
        raise WorkerRefused("The Play dashboard credential material was refused")
    return body


def run_request(request: dict, *, material: bytes | None = None, transport=None,
                clock=None, started: float | None = None) -> dict:
    """Actual request execution used by the worker and by synthetic tests."""
    if type(request) is not dict:
        raise WorkerRefused("The Play dashboard request was refused")
    action = request.get("action")
    if action not in _ACTIONS or request.get("authMode") not in _AUTH_MODES:
        raise WorkerRefused("The Play dashboard request was refused")
    package = validate_package_name(request.get("packageName"))
    if action == "snapshot":
        # No provider construction, credential read or network request happens
        # unless the original caller supplied the exact boolean consent.
        if request.get("editConsent") is not True:
            raise WorkerRefused("The Play dashboard edit consent was refused")
    else:
        if "editConsent" in request:
            raise WorkerRefused("The Play dashboard request was refused")
        prepared = PlayDashboardClient.prepare_review_reply(package, request.get("reviewId"),
                                                            request.get("text"))
        if action == "prepareReply":
            return prepared
        if request.get("confirmed") is not True:
            raise WorkerRefused("The Play dashboard request was refused")
    deadline = (started if started is not None else time.monotonic()) + WORKER_DEADLINE_SECONDS
    provider = build_token_provider(request["authMode"], vault_material=material
                                   if request["authMode"] == "vault" else None,
                                   adc_credentials=material
                                   if request["authMode"] == "adc" else None,
                                   transport=transport, clock=clock)
    client = PlayDashboardClient(provider, transport=transport, clock=clock, deadline=deadline,
                                 cleanup_reserve=CLEANUP_RESERVE_SECONDS)
    if action == "snapshot":
        return client.snapshot(package, edit_consent=True)
    return client.submit_review_reply(prepared, confirmed=True)


def _read_payload(source) -> tuple[bytes, bytes]:
    raw = source.read(REQUEST_LIMIT + MATERIAL_HEADER + MATERIAL_LIMIT + len(MATERIAL_MAGIC) + 1)
    if type(raw) is not bytes or len(raw) > (REQUEST_LIMIT + MATERIAL_HEADER + MATERIAL_LIMIT
                                             + len(MATERIAL_MAGIC) + 1):
        raise WorkerRefused("The Play dashboard request was refused")
    if b"\n" not in raw:
        raise WorkerRefused("The Play dashboard request was refused")
    line, rest = raw.split(b"\n", 1)
    if not line or len(line) + 1 > REQUEST_LIMIT:
        raise WorkerRefused("The Play dashboard request was refused")
    return line + b"\n", rest


def main(*, started: float | None = None, transport=None, clock=None) -> int:
    # The native subprocess owner supplies its own original clock. Its hard
    # settle bound leaves room for this cooperative deadline plus edit cleanup.
    started = time.monotonic() if started is None else started
    material = None
    try:
        play_magic = b"MRK-DIRECT-DELIVERY-PLAY/1\n"
        dashboard_limit = REQUEST_LIMIT + MATERIAL_HEADER + MATERIAL_LIMIT + len(MATERIAL_MAGIC)
        sealed_limit = (
            len(play_magic)
            + REQUEST_LIMIT
            + 1
            + len(b"MRK-DIRECT-DELIVERY-MATERIAL/1\n")
            + MATERIAL_HEADER
            + MATERIAL_LIMIT
        )
        raw = sys.stdin.buffer.read(max(dashboard_limit, sealed_limit) + 1)
        if type(raw) is bytes and raw.startswith(play_magic):
            from ._desktop_direct_store_delivery_engine import main_play_sealed
            wire_transport = transport if (transport is not None and hasattr(transport, "send")) else None
            return main_play_sealed(
                raw[len(play_magic):],
                started=started,
                transport=wire_transport,
            )
        if type(raw) is not bytes or len(raw) > dashboard_limit or b"\n" not in raw:
            raise WorkerRefused("The Play dashboard request was refused")
        line, rest = raw.split(b"\n", 1)
        if not line or len(line) + 1 > REQUEST_LIMIT:
            raise WorkerRefused("The Play dashboard request was refused")
        request = parse_request(line + b"\n")
        material = _material(rest, request["authMode"])
        result = run_request(request, material=material, transport=transport,
                             clock=clock, started=started)
        encoded = (json.dumps(result, ensure_ascii=True, separators=(",", ":"),
                              allow_nan=False, sort_keys=True) + "\n").encode("ascii")
        if len(encoded) > RESPONSE_LIMIT:
            raise WorkerRefused("The Play dashboard response exceeded its bound")
    except PlayApiError as error:
        # Closed safe facts only: no input, token, assertion or response body.
        failure = {"code": "play_dashboard_refused"}
        failure.update(error.safe())
        encoded = (json.dumps({"error": failure}, separators=(",", ":"),
                              sort_keys=True) + "\n").encode("ascii")
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return 1
    except (PlayDashboardError, ValueError, TypeError, OSError, KeyError):
        # Fixed category only. Never echo input, provider text, assertions or tokens.
        encoded = (json.dumps({"error": {"code": "play_dashboard_refused"}},
                              separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return 1
    finally:
        material = None
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 78  # Never print private exceptions, tokens, keys or input.
    raise SystemExit(code)
