#!/usr/bin/env python3
"""Read-only Apple notary log comparison (diagnostic; makes no submission).

Lists this team's recent notary submissions of the fixed payload archive name through the
App Store Connect notary API, fetches each selected submission's developer log and prints
only the log status, the issues and the ticketContents rows outside the bundled runtime
store (the app, launcher, payload and installer code), so two submissions' ticket groupings
can be compared. The API key is read from the rcodesign unified key file named by
--api-key-file; the token is signed with openssl and never printed.
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

API = "https://appstoreconnect.apple.com/notary/v2/submissions"
ARCHIVE = "MobileReleaseKit-notary-payload.zip"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
APPROVED_HOST_SUFFIXES = (".apple.com", ".amazonaws.com")
_RFC1035_HOSTNAME_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SystemExit(f"MRK_NOTARY_LOG_REFUSED=redirect-{code}")


def _build_https_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


_OPENER = _build_https_opener()


def validate_notary_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in url):
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    try:
        port = parsed.port
    except ValueError:
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url") from None
    if port not in (None, 443):
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    raw_host = parsed.netloc.split(":", 1)[0]
    host = parsed.hostname
    if (
        not host
        or raw_host.lower() != host
        or len(host) > 253
        or not _RFC1035_HOSTNAME_RE.fullmatch(host)
        or not any(host.endswith(suffix) for suffix in APPROVED_HOST_SUFFIXES)
    ):
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=untrusted-url")
    return url


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw(der: bytes) -> bytes:
    if der[0] != 0x30:
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=signature-shape")
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    parts = []
    for _ in range(2):
        if der[i] != 0x02:
            raise SystemExit("MRK_NOTARY_LOG_REFUSED=signature-shape")
        n = der[i + 1]
        value = der[i + 2:i + 2 + n].lstrip(b"\x00")
        parts.append(value.rjust(32, b"\x00"))
        i += 2 + n
    return b"".join(parts)


def _scrub_file(path: str) -> None:
    if not os.path.exists(path):
        return
    try:
        size = os.path.getsize(path)
        if size > 0:
            with open(path, "r+b") as handle:
                handle.write(b"\0" * size)
                handle.flush()
                os.fsync(handle.fileno())
    finally:
        if os.path.exists(path):
            os.unlink(path)


def token(key_file: str) -> str:
    with open(key_file, encoding="utf-8") as key_handle:
        key = json.load(key_handle)
    issuer, key_id, pem = key["issuer_id"], key["key_id"], key["private_key"]
    now = int(time.time())
    header = b64url(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}).encode())
    claims = b64url(json.dumps({"iss": issuer, "iat": now, "exp": now + 900, "aud": "appstoreconnect-v1"}).encode())
    signing_input = (header + "." + claims).encode()
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(key_file))) as scratch:
        path = os.path.join(scratch, "k.pem")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                if "-----BEGIN" not in pem:  # rcodesign stores the PKCS#8 key as bare base64 DER
                    body = "".join(pem.split())
                    pem = (
                        "-----BEGIN PRIVATE KEY-----\n"
                        + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
                        + "\n-----END PRIVATE KEY-----"
                    )
                handle.write(pem if pem.endswith("\n") else pem + "\n")
            der = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", path],
                input=signing_input,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            if der.returncode != 0:
                raise SystemExit("MRK_NOTARY_LOG_REFUSED=token-signing " + der.stderr.decode("utf-8", "replace")[:300])
            der = der.stdout
        finally:
            _scrub_file(path)
    return signing_input.decode() + "." + b64url(der_to_raw(der))


def get(url: str, bearer: str | None = None):
    validate_notary_url(url)
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + bearer} if bearer else {})
    with _OPENER.open(request, timeout=60) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise SystemExit("MRK_NOTARY_LOG_REFUSED=response-too-large")
    return json.loads(body)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-key-file", required=True)
    parser.add_argument("--created-prefix", action="append", required=True,
                        help="createdDate prefix (UTC, e.g. 2026-12-03) of submissions to fetch; repeatable")
    parser.add_argument("--name", action="append")
    args = parser.parse_args(argv)
    bearer = token(args.api_key_file)
    listing = get(API + "?limit=100", bearer)
    rows = [(item["id"], item["attributes"]) for item in listing.get("data", [])]
    print("recent submissions:")
    for ident, attributes in rows:
        print("  %s %s %s %s" % (attributes.get("createdDate"), attributes.get("status"), attributes.get("name"), ident))
    for ident, attributes in rows:
        created = attributes.get("createdDate") or ""
        if attributes.get("name") not in (args.name or [ARCHIVE]) or not any(created.startswith(p) for p in args.created_prefix):
            continue
        url = get("%s/%s/logs" % (API, ident), bearer)["data"]["attributes"]["developerLogUrl"]
        log = get(url)
        tickets = log.get("ticketContents") or []
        print("===== submission %s created %s status %s statusSummary %s" % (ident, created, log.get("status"), log.get("statusSummary")))
        print("issues: %s" % json.dumps(log.get("issues")))
        print("ticket rows: %d (runtime/store rows: %d)" % (len(tickets), sum("/runtime/" in row["path"] for row in tickets)))
        for row in sorted(tickets, key=lambda row: row["path"]):
            if "/runtime/" not in row["path"]:
                print("  %s %s %s" % (row["cdhash"], row.get("arch"), row["path"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
