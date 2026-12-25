#!/usr/bin/env python3
"""Linux (ubuntu-24.04 + rcodesign) producers for the signed macOS supplier inputs.

The macOS-runner producers used /usr/bin/codesign. These producers reuse the same
pure-Python archive, Mach-O and signature checks from the existing tools and only
replace the signing call with rcodesign, using the same Developer ID Application
identity, identifiers, hardened-runtime choice, empty entitlements and secure
timestamp. Every output is verified with the same checks before it is written.

Credentials are read from files named by environment variables; nothing secret is
printed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DESKTOP = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location("mrk_" + name, DESKTOP / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def need(ok, reason):
    if not ok:
        raise SystemExit("refused: " + reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


CALLS = []


def recorded(role, command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    CALLS.append({"role": role, "returncode": result.returncode,
                  "stdoutSha256": sha(result.stdout), "stderrSha256": sha(result.stderr)})
    if result.returncode:
        sys.stderr.write((result.stdout + result.stderr).decode(errors="replace")[-4000:])
    need(result.returncode == 0, "rcodesign-" + role)


def rcodesign_verify(role, path):
    recorded(role, ["rcodesign", "verify", str(path)])


def rcodesign_sign(path, identifier, *, runtime, role):
    p12, password = os.environ["MRK_P12_FILE"], os.environ["MRK_P12_PASSWORD_FILE"]
    command = ["rcodesign", "sign", "--p12-file", p12, "--p12-password-file", password,
               "--binary-identifier", identifier]
    if runtime:
        command += ["--code-signature-flags", "runtime",
                    "--entitlements-xml-path", str(DESKTOP / "packaging/macos-empty-entitlements.plist")]
    command.append(str(path))
    recorded(role, command)


def download(args):
    import urllib.request
    tool = load("macos_android_support_signing")
    out = Path(args.output)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for spec in tool.SPECS:
        with urllib.request.urlopen(spec["url"], timeout=120) as response:
            body = response.read(spec["size"] + 1)
        need(len(body) == spec["size"] and sha(body) == spec["sha256"], "download-exact-" + spec["name"])
        (out / spec["name"]).write_bytes(body)
        print(spec["name"], sha(body))


def android_support(args):
    tool = load("macos_android_support_signing")
    out = Path(args.output)
    out.mkdir(mode=0o755, parents=True, exist_ok=False)
    nomination = (DESKTOP / "macos-installed-inputs/android-support.json").read_bytes()
    need(sha(nomination) == "3450a83882cecdc9d8e402380ccf21e6dc5cec65382cbc7c18b4e6ff6a9aeb8f", "support-upstream-source")
    originals, audits = {}, {}
    for spec in tool.SPECS:
        body = Path(args.originals, spec["name"]).read_bytes()
        need(len(body) == spec["size"] and sha(body) == spec["sha256"], "support-exact-upstream-" + spec["name"])
        audit = tool.zip_data(body)
        need(set(audit["native"]) == {m[1] for m in spec["members"]}, "support-exact-native-members")
        originals[spec["name"]], audits[spec["name"]] = body, audit
    signed, native_rows = {}, []
    with tempfile.TemporaryDirectory() as scratch:
        for role, member, size, digest in tool.MEMBERS:
            spec = next(s for s in tool.SPECS if any(m[0] == role for m in s["members"]))
            before = audits[spec["name"]]["native"][member]
            need(len(before) == size and sha(before) == digest, "support-native-original-" + role)
            tool.macho_slices(before)
            path = Path(scratch, role)
            path.write_bytes(before)
            path.chmod(0o755)
            runtime = role != "bundletool-jna"
            rcodesign_sign(path, tool.IDENTIFIERS[role], runtime=runtime, role=role + "-sign")
            body = path.read_bytes()
            rcodesign_verify(role + "-verify", path)
            tool.content_unchanged(before, body)
            facts = tool.signature_data(body, runtime)
            signed[role] = body
            native_rows.append({"role": role, "member": member, "originalBytes": size, "originalSha256": digest,
                "signedBytes": len(body), "signedSha256": sha(body), "slices": facts,
                "identifier": tool.IDENTIFIERS[role], "runtimeRequired": runtime, "timestampRequested": True})
    archive_rows = []
    for spec in tool.SPECS:
        replacement = {m[1]: signed[m[0]] for m in spec["members"]}
        body = tool.repack(originals[spec["name"]], replacement)
        audit = tool.zip_data(body)
        for role, member, *_ in spec["members"]:
            need(audit["native"][member] == signed[role], "support-final-extraction-" + role)
            with tempfile.TemporaryDirectory(prefix="mrk-supplier-verify-") as verify_dir:
                final = Path(verify_dir, "native")
                final.write_bytes(audit["native"][member])
                rcodesign_verify(role + "-final-verify", final)
        (out / spec["name"]).write_bytes(body)
        (out / spec["name"]).chmod(0o444)
        archive_rows.append({"name": spec["name"], "upstreamUrl": spec["url"], "originalBytes": spec["size"],
            "originalSha256": spec["sha256"], "originalInventorySha256": audits[spec["name"]]["inventorySha256"],
            "derivedBytes": len(body), "derivedSha256": sha(body), "derivedInventorySha256": audit["inventorySha256"],
            "nonNativeUnchanged": True})
    producer = (DESKTOP / "packaging/macos-install-producer-signing.profile").read_bytes()
    service = (DESKTOP / "packaging/macos-android-service-signing.profile").read_bytes()
    version = subprocess.run(["rcodesign", "--version"], stdout=subprocess.PIPE, check=True).stdout.decode().strip()
    receipt = {"schemaVersion": 1, "kind": "macos-android-support-signed-linux-v1", "source": os.environ["GITHUB_SHA"],
        "sourceTree": args.source_tree, "workflow": os.environ["GITHUB_WORKFLOW_REF"],
        "runId": os.environ["GITHUB_RUN_ID"], "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "sourceNominationSha256": sha(nomination),
        "signer": {"teamIdentifier": args.team, "certificateSha1": args.leaf_sha1,
                   "producerProfileSha256": sha(producer), "serviceProfileSha256": sha(service)},
        "archives": archive_rows, "nativeMembers": native_rows, "notarizationQualified": False,
        "productReady": False, "signingTool": version, "nativeOriginals": CALLS}
    body = canonical(receipt) + b"\n"
    (out / "android-support-signed-receipt.json").write_bytes(body)
    print(json.dumps({"receiptSha256": sha(body), "archives": {r["name"]: r["derivedSha256"] for r in archive_rows},
                      "natives": {r["role"]: r["signedSha256"] for r in native_rows}}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("download-android-support")
    fetch.add_argument("--output", required=True)
    support = commands.add_parser("android-support")
    support.add_argument("--originals", required=True)
    support.add_argument("--output", required=True)
    support.add_argument("--source-tree", required=True)
    support.add_argument("--team", required=True)
    support.add_argument("--leaf-sha1", required=True)
    args = parser.parse_args()
    {"android-support": android_support, "download-android-support": download}[args.command](args)


if __name__ == "__main__":
    main()
