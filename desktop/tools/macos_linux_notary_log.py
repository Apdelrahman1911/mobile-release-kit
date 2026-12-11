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
import subprocess
import sys
import tempfile
import time
import urllib.request

API = "https://appstoreconnect.apple.com/notary/v2/submissions"
ARCHIVE = "MobileReleaseKit-notary-payload.zip"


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


def token(key_file: str) -> str:
    key = json.load(open(key_file))
    issuer, key_id, pem = key["issuer_id"], key["key_id"], key["private_key"]
    now = int(time.time())
    header = b64url(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}).encode())
    claims = b64url(json.dumps({"iss": issuer, "iat": now, "exp": now + 900, "aud": "appstoreconnect-v1"}).encode())
    signing_input = (header + "." + claims).encode()
    with tempfile.TemporaryDirectory(dir=os.path.dirname(key_file)) as scratch:
        path = os.path.join(scratch, "k.pem")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            if "-----BEGIN" not in pem:  # rcodesign stores the PKCS#8 key as bare base64 DER
                body = "".join(pem.split())
                pem = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END PRIVATE KEY-----"
            handle.write(pem if pem.endswith("\n") else pem + "\n")
        try:
            der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", path], input=signing_input,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            if der.returncode != 0:
                raise SystemExit("MRK_NOTARY_LOG_REFUSED=token-signing " + der.stderr.decode("utf-8", "replace")[:300])
            der = der.stdout
        finally:
            with open(path, "r+b") as handle:
                handle.write(b"\0" * os.path.getsize(path))
            os.unlink(path)
    return signing_input.decode() + "." + b64url(der_to_raw(der))


def get(url: str, bearer: str = None):
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + bearer} if bearer else {})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read())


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
