#!/usr/bin/env python3
"""Produce the static CPython supplier for macOS 26 arm64 from an ubuntu-24.04 cross build.

The interpreter is a genuine arm64 Mach-O linked with clang/lld against the
Apple SDK. Nothing Linux is relabeled as Mac: the toolchain evidence records
the Linux host, and the runtime evidence (modules, loader, TLS, cancellation,
relocation) comes from executing that interpreter on a macOS runner with the
unchanged ``macos_cpython_source_probe.py``.

The admission, source inventory, stdlib projection, link-map interpretation
and supplier tar writer are the existing Mac producer's own functions, loaded
from ``macos_cpython_source_build.py`` and ``macos_cpython_source_recipe.py``.
The only Linux substitution is the compiler and linker flag spelling.

Subcommands, in order:
  admit      check the configured build against the Mac producer's admission
  project    write the payload tree from the verified sources and build outputs
  seal       re-read the signed interpreter, check its Mach-O, seal the tree
  probe      (macOS runner) execute the native probes and write their evidence
  receipt    write the evidence, receipt and supplier.tar; check it as the stager does
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import lzma
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "desktop/tools"
TARGET = "aarch64-apple-darwin"
TARGETS = {
    "aarch64-apple-darwin": "arm64",
    "x86_64-apple-darwin": "x86_64",
}
MIB = 1024 * 1024
LINUX_WORKFLOW = ".github/workflows/macos-release-linux.yml"
PYTHON_IDENTIFIER = "org.mobile-release-kit.python.source"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


build = load("_mrk_linux_cpython_build", TOOLS / "macos_cpython_source_build.py")
recipe = load("_mrk_linux_cpython_recipe", TOOLS / "macos_cpython_source_recipe.py")
probe = load("_mrk_linux_cpython_probe", TOOLS / "macos_cpython_source_probe.py")
need, digest, canonical, decode = build.need, build.digest, build.canonical, build.decode


def linux_compiler_flags(sdk, target=TARGET):
    need(target in TARGETS, "linux-target")
    arch = TARGETS[target]
    return f"-O2 -g0 -fPIC --target={arch}-apple-macos26.0 -isysroot {sdk} -mmacosx-version-min=26.0"


def linux_linker_flags(sdk, target=TARGET):
    need(target in TARGETS, "linux-target")
    arch = TARGETS[target]
    return f"--target={arch}-apple-macos26.0 -isysroot {sdk} -mmacosx-version-min=26.0 -fuse-ld=lld"


# The Mac producer spells the same target as "-arch arm64"/"-arch x86_64" with Apple's
# clang/ld64; clang on Linux needs the explicit triple and lld. The rest of
# the admission (module roster, inittab, platform features, ffi, expat,
# OpenSSL and zlib seams) is applied unchanged.
build.compiler_flags = linux_compiler_flags
build.linker_flags = linux_linker_flags


def lock(target=TARGET):
    binding = recipe.source_binding(target)
    body = (ROOT / binding["path"]).read_bytes()
    need((len(body), digest(body)) == (binding["bytes"], binding["sha256"]), "source-lock-pin")
    return body, recipe.source_nomination(body, target)


def archive_members(path, source):
    """Verified archive -> {relative name: bytes}, rejecting links and specials."""
    body = path.read_bytes()
    need((len(body), digest(body)) == (source.size, source.sha256), "archive-pin:" + source.component)
    raw = lzma.decompress(body) if source.url.endswith(".xz") else __import__("gzip").decompress(body)
    members = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for item in archive:
            if not item.isreg():
                continue  # Only named regular files are read; links and directories are never followed.
            name = item.name.split("/", 1)[1] if "/" in item.name else ""
            need(name and name not in members, "archive-member-name:" + item.name)
            members[name] = archive.extractfile(item).read()
    return raw, members


def configuration_files(directory):
    names = ("Makefile", "pyconfig.h", "Modules/config.c", "Modules/Setup.local")
    return {name: (directory / name).read_bytes() for name in names}


def cmd_admit(args):
    target = getattr(args, "target", TARGET)
    files = configuration_files(args.build)
    setup = (TOOLS / "macos_cpython_source_setup.local").read_bytes().replace(b"@MRK_PREFIX@", str(args.prefix).encode())
    need(files["Modules/Setup.local"] == setup, "python-setup-changed")
    value = build.python_configuration(files, args.prefix, args.sdk, args.cc, args.orchestrator, target)
    args.output.write_text(json.dumps(value, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"admission": "passed", **value}, indent=1))


def cmd_project(args):
    target = getattr(args, "target", TARGET)
    lock_body, inputs = lock(target)
    sources = {source.component: source for source in inputs}
    trees = {}
    cpython_tar = None
    for component, source in sources.items():
        raw, trees[component] = archive_members(args.archives / source.url.rsplit("/", 1)[1], source)
        if component == "cpython":
            cpython_tar = raw
    provenance = decode((ROOT / build.PROVENANCE[0]).read_bytes())
    modes = next(row for row in provenance["sources"] if row["id"] == "cpython")["modeProjection"]
    cpython = sources["cpython"]
    if cpython.archive_inventory is not None:
        need((len(cpython_tar), digest(cpython_tar)) == (cpython.archive_inventory["decodedTar"]["size"],
                                                       cpython.archive_inventory["decodedTar"]["sha256"]),
             "decoded-source-identity")
        inventory_body, _ = build.derive_source_inventory(cpython_tar, cpython, modes, lambda: None)
    else:
        need(cpython.inventory_path is not None, "cpython-inventory-path-missing")
        inventory_body = (ROOT / cpython.inventory_path).read_bytes()
        need((len(inventory_body), digest(inventory_body)) == (cpython.inventory_size, cpython.inventory_sha256),
             "cpython-inventory-pin")
    rows = build.inventory(inventory_body, cpython)
    stdlib = recipe.stdlib_projection(lock_body, inventory_body, target)
    configuration = json.loads(args.config.read_text())

    payload = args.out
    payload.mkdir(mode=0o700)
    files = {}

    def add(name, body, mode=0o444):
        need(name.startswith("python/") and name not in files, "payload-projection-collision")
        build.source_name(name)
        path = payload / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        files[name] = {"path": name, **build.write(path, body, mode)}

    for directory, subdirs, names in os.walk(args.build):
        need(not any((Path(directory) / name).is_symlink() for name in subdirs + names), "python-build-alias")
        need(not any(name.endswith((".so", ".dylib", ".pyd", ".dll")) or ".so." in name for name in names),
             "python-unselected-native-output")
    add("python/bin/python3", (args.build / configuration["executable"]).read_bytes(), 0o555)
    for row in stdlib:
        body = trees["cpython"][row.source]
        need((len(body), digest(body)) == (row.size, row.sha256), "stdlib-byte-binding:" + row.source)
        add(row.destination, body)
    generated = (args.build / "pybuilddir.txt").read_bytes()
    need(build.re.fullmatch(rb"build/[A-Za-z0-9._+\-]+", generated), "python-generated-route")
    generated_root = args.build / generated.decode("ascii")
    names = {entry.name for entry in generated_root.iterdir()}
    need(names == set(configuration["generated"]), "python-generated-complete-roster:" + ",".join(sorted(names)))
    for name in configuration["generated"]:
        add("python/lib/python3.14/" + name, (generated_root / name).read_bytes())
    add("python/lib/python3.14/lib-dynload/README.mrk", b"All selected extension modules are built in.\n")
    notices = []
    lock_value = decode(lock_body)
    for row in lock_value["requiredPublicNoticeInputs"]:
        name = "python/licenses/" + row["component"] + "-" + row["path"].replace("/", "-")
        body = trees[row["component"]][row["path"]]
        need((len(body), digest(body)) == (row["bytes"], row["sha256"]), "notice-byte-binding:" + name)
        add(name, body)
        notices.append(name)
    hacl = []
    for name, row in rows.items():
        if name.startswith("Modules/_hacl/") and name.endswith((".c", ".h")):
            target = "python/licenses/hacl-source-" + name[len("Modules/_hacl/"):].replace("/", "-") + ".txt"
            body = trees["cpython"][name]
            need((len(body), digest(body)) == (row["size"], row["sha256"]), "hacl-byte-binding")
            add(target, body)
            notices.append(target)
            hacl.append({"source": name, "sourceSha256": row["sha256"], "notice": target})
    need(hacl, "hacl-original-notices-missing")
    link_map = args.link_map.read_bytes()
    objects, components = build.link_map_objects(link_map, args.prefix, args.build, args.sdk)
    notice_evidence = {"sixPublicInputs": lock_value["requiredPublicNoticeInputs"], "haclOriginals": hacl,
        "privateLibffi": "source-nominated/not-incorporated; LICENSE retained conservatively",
        "systemReferences": "Apple frameworks/system libffi are not bundled bytes",
        "objects": objects, "incorporated": components, "linkMapSha256": digest(link_map)}
    state = {"target": target, "files": sorted(files.values(), key=lambda row: row["path"]), "notices": sorted(notices),
             "noticeEvidence": notice_evidence, "configuration": configuration,
             "linkMapSha256": digest(link_map)}
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"target": target, "files": len(files), "stdlib": len(stdlib), "notices": len(notices),
                      "incorporated": components, "generated": configuration["generated"]}, indent=1))


def cmd_seal(args):
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    executable = args.payload / "python/bin/python3"
    os.chmod(executable, 0o555)
    signed = executable.read_bytes()
    facts = probe.macho(signed, target)
    rows = {row["path"]: row for row in state["files"]}
    rows["python/bin/python3"].update(size=len(signed), sha256=digest(signed))
    state["target"] = target
    state["files"] = sorted(rows.values(), key=lambda row: row["path"])
    build.seal(args.payload)
    actual = build.tree_rows(args.payload, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
    need(list(actual.values()) == state["files"], "supplier-complete-byte-mode-correspondence")
    state["macho"] = facts
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"target": target, "python3": rows["python/bin/python3"], "macho": facts,
                      "inventorySha256": digest(canonical(state["files"]))}, indent=1))


def cmd_probe(args):
    """macOS runner only: the shipped interpreter runs the unchanged probe roles."""
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    work = args.work.resolve()
    payload = (work / "supplier").resolve(strict=True)
    scratch = work / "probe-scratch"
    scratch.mkdir(mode=0o700)
    script = str(TOOLS / "macos_cpython_source_probe.py")
    clean = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    clean.update(LANG="C", LC_ALL="C", TZ="UTC")
    actual = build.tree_rows(payload, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
    need(list(actual.values()) == state["files"], "probe-payload-correspondence")

    def run_set(label, root, roles):
        context = {"schemaVersion": 1, "target": target, "payload": str(root), "checkout": str(ROOT),
                   "scratch": str(scratch.resolve()), "sourceCommit": args.source_commit,
                   "builtins": state["configuration"]["builtins"], "files": state["files"],
                   "sourceFiles": state["sourceFiles"]}
        path = work / (label + "-probe-context.json")
        path.write_bytes(canonical(context))
        results = {}
        for role in roles:
            done = subprocess.run([str(root / "python/bin/python3"), "-I", "-S", "-B", script, role, target, str(path)],
                                  env=clean, capture_output=True, timeout=120, check=False)
            print(f"{label}-{role}: exit {done.returncode}", file=sys.stderr)
            if done.returncode:
                sys.stderr.write(done.stderr.decode("utf-8", "replace")[-4000:])
            need(done.returncode == 0, "native-probe-exit:" + label + "-" + role)
            results[role] = build.probe_result(done.stdout, role, target, probe)
        after = build.tree_rows(root, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
        need(list(after.values()) == state["files"], label + "-payload-post")
        return results

    original = run_set("original", payload, ("modules", "loader", "tls", "cancellation"))
    parent = work / "relocated parent with spaces"
    parent.mkdir(mode=0o700)
    relocated = parent / "supplier"
    # A directory changing parent needs write access to itself on macOS.
    os.chmod(payload, 0o755)
    payload.rename(relocated)
    os.chmod(relocated, 0o555)
    need(not payload.exists(), "payload-original-not-retired")
    moved = run_set("relocated", relocated.resolve(strict=True), ("modules", "loader", "tls"))
    native = {key: original[key] for key in ("modules", "loader", "tls", "cancellation")}
    native["relocation"] = {"original": str(payload), "relocated": str(relocated), "originalAbsent": True,
                            "modules": moved["modules"], "loader": moved["loader"], "tls": moved["tls"]}
    inventory = digest(canonical(state["files"]))
    args.evidence.mkdir(mode=0o700, exist_ok=True)
    for role, result in native.items():
        (args.evidence / (role + ".json")).write_bytes(
            canonical({"sourceCommit": args.source_commit, "inventorySha256": inventory, "result": result}))
    os.chmod(relocated, 0o755)
    relocated.rename(payload)
    os.chmod(payload, 0o555)
    print(json.dumps({"probes": sorted(native), "inventorySha256": inventory}, indent=1))


def source_binding(target=TARGET):
    names = [LINUX_WORKFLOW, "desktop/tools/macos_linux_cpython_supplier.py",
             "desktop/tools/macos_cpython_source_build.py", "desktop/tools/macos_cpython_source_probe.py",
             "desktop/tools/macos_cpython_source_setup.local", "desktop/tools/macos_cpython_source_recipe.py",
             recipe.source_binding(target)["path"], build.PROVENANCE[0]]
    names += ["desktop/cpython-source-inputs/" + name + "-source-inventory.json" for name in ("libffi", "zlib")]
    names += ["desktop/src-tauri/tests/fixtures/github_tls/" + name for name in
              ("api-valid.pem", "root-ca.pem", "other-root-ca.pem", "server-key.pem")]
    # Same roster as the Mac producer's source_snapshot: the probes import the
    # mobile_release owner and check each imported file against this binding.
    names += ["desktop/tools/macos_cpython_orchestrator.py", "desktop/tools/macos_aqua_qualification.py",
              "desktop/cpython-source-inputs/cpython-source-inventory.json",
              "desktop/cpython-source-inputs/openssl-source-inventory.json"]
    names += [path.relative_to(ROOT).as_posix() for path in sorted((ROOT / "src/mobile_release").rglob("*.py"))]
    result = {}
    for name in sorted(names):
        body = (ROOT / name).read_bytes()
        result[name] = {"size": len(body), "sha256": digest(body)}
    return result


def cmd_sources(args):
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    state["target"] = target
    state["sourceBinding"] = source_binding(target)
    state["sourceFiles"] = {name: row["sha256"] for name, row in state["sourceBinding"].items()}
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def cmd_receipt(args):
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    lock_body, inputs = lock(target)
    need(state["sourceBinding"] == source_binding(target), "producer-source-drift")
    evidence = {}
    for role in ("modules", "loader", "tls", "cancellation", "relocation"):
        evidence[role + ".json"] = (args.native / (role + ".json")).read_bytes()
        value = decode(evidence[role + ".json"])
        need(value["inventorySha256"] == digest(canonical(state["files"]))
             and value["sourceCommit"] == args.source_commit, "native-evidence-binding:" + role)
    toolchain = json.loads(args.toolchain.read_text())
    toolchain.update(host="ubuntu-24.04 (Linux cross build; Mach-O output)", target=target,
                     systemLibffi="Apple SDK headers/system dylib; private source 3.4.8 not incorporated")
    evidence["toolchain.json"] = canonical(toolchain)
    evidence["build.json"] = canonical({"sourceCommit": args.source_commit, "configuration": state["configuration"],
        "linkMapSha256": state["linkMapSha256"], "pythonVersion": inputs[0].version, "gil": True,
        "machO": state["macho"], "dependencies": {"openssl": next(s.version for s in inputs if s.component == "openssl") + " static",
                                                   "zlib": "1.3.2 static", "libffi": "Apple system"}})
    evidence["notices.json"] = canonical(state["noticeEvidence"])
    evidence["source-binding.json"] = canonical({"sourceCommit": args.source_commit, "files": state["sourceBinding"]})
    export = args.out
    (export / "evidence").mkdir(mode=0o700, parents=True)
    for name, body in sorted(evidence.items()):
        build.write(export / "evidence" / name, body, 0o444)
    receipt = {"schemaVersion": 1, "kind": "mrk-macos-cpython-source-supplier-v1", "target": target,
               "pythonVersion": inputs[0].version, "gil": True,
               "sourceLockSha256": digest(lock_body),
               "producerSourceSha256": state["sourceBinding"]["desktop/tools/macos_linux_cpython_supplier.py"]["sha256"],
               "recipeSha256": digest(canonical({name: row["sha256"] for name, row in state["sourceBinding"].items()})),
               "toolchainSha256": digest(evidence["toolchain.json"]),
               "inventorySha256": digest(canonical(state["files"])), "files": state["files"], "notices": state["notices"],
               "nativeEvidence": {role: digest(evidence[role + ".json"]) for role in build.EVIDENCE_ROLES}}
    body = canonical(receipt)
    need(len(body) <= MIB, "supplier-receipt-bound")
    record = build.supplier_tar(args.payload, export / "supplier.tar", state["files"],
                                deadline=build.time.monotonic() + build.CLEANUP_SECONDS)
    build.write(export / "evidence/supplier-archive.json", canonical(record), 0o444)
    build.write(export / "supplier-receipt.json", body, 0o444)
    stager = load("_mrk_linux_stager", TOOLS / "stage_macos_installed.py")
    value, rows = stager.fresh_supplier_receipt(body, digest(body), lock_body, target=target)
    need(len(rows) == len(state["files"]), "stager-receipt-roster")
    summary = {"receiptSha256": digest(body), "tarSha256": record["sha256"], "tarBytes": record["size"],
               "files": record["files"], "inventorySha256": receipt["inventorySha256"],
               "python3Sha256": next(r["sha256"] for r in state["files"] if r["path"] == "python/bin/python3"),
               "stagerReceiptCheck": "passed"}
    (export / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))


# ---------------------------------------------------------------------------
# Signed derivation: the supplier's python3 signed with the Developer ID
# Application identity (rcodesign on Linux), verified and probed on macOS, and
# described by the stager's mrk-macos-python-signed-derivation-v1 receipt.
# ---------------------------------------------------------------------------

def _signing_modules():
    stager = load("_mrk_linux_signing_stager", TOOLS / "stage_macos_installed.py")
    helper = load("_mrk_linux_signing_helper", TOOLS / "macos_android_helper_package.py")
    transport = load("_mrk_linux_signing_transport", TOOLS / "macos_python_supplier_transport.py")
    matcher = load("_mrk_linux_signing_matcher", TOOLS / "macos_cpython_orchestrator.py")
    return stager, helper, transport, matcher


def _original_supplier(stager, transport, directory, target=TARGET):
    pins = stager.SIGNED_ORIGINAL_SUPPLIERS[target]
    receipt = (directory / "supplier-receipt.json").read_bytes()
    archive = (directory / "supplier.tar").read_bytes()
    need(digest(receipt) == pins["receiptSha256"] and digest(archive) == pins["tarSha256"], "python-original-six-pins")
    lock_body, _ = lock(target)
    provenance, rows = stager.fresh_supplier_receipt(receipt, pins["receiptSha256"], lock_body, target=target)
    original = transport.project_archive(archive, rows, stager)
    need(set(original) == set(rows), "python-original-complete-inventory")
    return pins, receipt, provenance, original


def _record(role, command, calls, *, timeout=300):
    done = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    calls.append({"role": role, "returncode": done.returncode,
                  "stdoutSha256": digest(done.stdout), "stderrSha256": digest(done.stderr)})
    if done.returncode:
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace")[-4000:])
    need(done.returncode == 0, "call-" + role)
    return done


def _identity(stager):
    producer = (ROOT / "desktop/packaging/macos-install-producer-signing.profile").read_bytes()
    service = (ROOT / "desktop/packaging/macos-android-service-signing.profile").read_bytes()
    entitlements = (ROOT / "desktop/packaging/macos-empty-entitlements.plist").read_bytes()
    selection = stager.packaging_signing_data(producer, service)
    need(digest(entitlements) == stager.SIGNED_ENTITLEMENTS_SHA256, "python-empty-entitlement-source")
    return selection, producer, service, entitlements


def cmd_sign_python(args):
    target = getattr(args, "target", TARGET)
    arch = TARGETS[target]
    stager, helper, transport, matcher = _signing_modules()
    pins, _receipt, provenance, original = _original_supplier(stager, transport, args.supplier, target=target)
    selection, _producer, _service, _entitlements = _identity(stager)
    need((os.environ["MRK_TEAM"], os.environ["MRK_LEAF_SHA1"]) == (selection.team, selection.leaf_sha1),
         "python-signing-identity-profile")
    python = original[stager.SIGNED_PYTHON_PATH][0]
    out = args.out
    (out / "slot").mkdir(mode=0o700, parents=True)
    slot = out / "slot/python3"
    build.write(slot, python, 0o755)
    calls = []
    _record("python-sign", ["rcodesign", "sign", "--p12-file", os.environ["MRK_P12_FILE"],
                            "--p12-password-file", os.environ["MRK_P12_PASSWORD_FILE"],
                            "--binary-identifier", helper.PYTHON_IDENTIFIER, "--code-signature-flags", "runtime",
                            "--entitlements-xml-path", str(ROOT / "desktop/packaging/macos-empty-entitlements.plist"),
                            str(slot)], calls)
    signed = slot.read_bytes()
    matcher.macho_content_valid(python, signed, arch, signing=True)
    flags = helper.python_code_flags(signed, arch, "python-shipping", matcher)
    payload = out / "signed-payload"
    payload.mkdir(mode=0o700)
    derived = dict(original)
    derived[stager.SIGNED_PYTHON_PATH] = (signed, 0o555)
    for name, (body, mode) in sorted(derived.items()):
        path = payload / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        build.write(path, body, mode)
    build.seal(payload)
    row = lambda body: {"path": stager.SIGNED_PYTHON_PATH, "size": len(body), "mode": 0o555, "sha256": digest(body)}
    state = {"target": target, "pins": pins, "originalInventorySha256": provenance["inventorySha256"],
             "originalPython": row(python), "signedPython": row(signed), "codeDirectoryFlags": flags,
             "files": [{"path": name, "size": len(body), "sha256": digest(body), "mode": mode}
                       for name, (body, mode) in sorted(derived.items())],
             "calls": calls, "team": selection.team, "leafSha1": selection.leaf_sha1,
             "signingWorkflow": os.environ["GITHUB_WORKFLOW_REF"], "signingRunId": os.environ["GITHUB_RUN_ID"],
             "signingRunAttempt": os.environ["GITHUB_RUN_ATTEMPT"], "signingSourceCommit": os.environ["GITHUB_SHA"],
             "sourceBinding": source_binding(target)}
    state["sourceFiles"] = {name: value["sha256"] for name, value in state["sourceBinding"].items()}
    (out / "signing-state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"target": target, "signedPython": state["signedPython"], "codeDirectoryFlags": flags}, indent=1))


def cmd_sign_probe(args):
    """macOS runner only: native strict verification against the designated requirement, then the probes."""
    stager, helper, _transport, _matcher = _signing_modules()
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    selection, _producer, _service, _entitlements = _identity(stager)
    work = args.work.resolve()
    payload = (work / "signed-payload").resolve(strict=True)
    executable = payload / stager.SIGNED_PYTHON_PATH
    need(digest(executable.read_bytes()) == state["signedPython"]["sha256"], "python-signed-transport")
    actual = build.tree_rows(payload, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
    need(list(actual.values()) == state["files"], "python-signed-payload-correspondence")
    calls = []
    requirement = helper.signing_requirement((selection.team, selection.leaf_sha1), helper.PYTHON_IDENTIFIER)
    verified = _record("python-verify", ["/usr/bin/codesign", "--verify", "--strict", "--all-architectures",
                                         "--test-requirement", "=" + requirement, str(executable)], calls, timeout=60)
    need(not verified.stdout and not verified.stderr, "python-strict-signature-original")
    shown = subprocess.run(["/usr/bin/codesign", "-dvv", str(executable)], capture_output=True, check=False)
    sys.stderr.write(shown.stderr.decode("utf-8", "replace"))
    scratch = work / "probe-scratch"
    scratch.mkdir(mode=0o700)
    builtins = sorted(set(build.BOOTSTRAP + build.INTRINSIC + build.OPTIONAL))
    need(len(builtins) == 61, "python-exact-builtin-roster")
    context = {"schemaVersion": 1, "target": target, "payload": str(payload), "checkout": str(ROOT),
               "scratch": str(scratch.resolve()), "sourceCommit": state["signingSourceCommit"], "builtins": builtins,
               "files": state["files"], "sourceFiles": state["sourceFiles"]}
    context_path = work / "python-probe-context.json"
    context_path.write_bytes(canonical(context))
    clean = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    clean.update(LANG="C", LC_ALL="C", TZ="UTC")
    for role in ("modules", "loader", "tls", "cancellation"):
        done = subprocess.run([str(executable), "-I", "-S", "-B", str(TOOLS / "macos_cpython_source_probe.py"),
                               role, target, str(context_path)], env=clean, capture_output=True, timeout=120, check=False)
        calls.append({"role": "python-" + role, "returncode": done.returncode,
                      "stdoutSha256": digest(done.stdout), "stderrSha256": digest(done.stderr)})
        print("python-" + role + ": exit", done.returncode, file=sys.stderr)
        if done.returncode:
            sys.stderr.write(done.stderr.decode("utf-8", "replace")[-4000:])
        need(done.returncode == 0, "native-probe-exit:" + role)
        build.probe_result(done.stdout, role, target, probe)
    after = build.tree_rows(payload, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
    need(list(after.values()) == state["files"], "python-signed-payload-post")
    args.output.write_text(json.dumps(calls, indent=1, sort_keys=True) + "\n")
    print(json.dumps(calls, indent=1))


def cmd_sign_receipt(args):
    stager, _helper, transport, _matcher = _signing_modules()
    state = json.loads(args.state.read_text())
    target = getattr(args, "target", None) or state.get("target") or TARGET
    pins, original_receipt, _provenance, original = _original_supplier(stager, transport, args.supplier, target=target)
    need(state["pins"] == pins and state["sourceBinding"] == source_binding(target), "python-signing-state-drift")
    selection, producer, service, entitlements = _identity(stager)
    signed = args.signed.read_bytes()
    calls = state["calls"] + json.loads(args.native.read_text())
    roles = [call["role"] for call in calls]
    need(roles == ["python-sign", "python-verify", "python-modules", "python-loader", "python-tls", "python-cancellation"]
         and all(call["returncode"] == 0 for call in calls), "python-evidence-roster")
    receipt = {"schemaVersion": 1, "kind": stager.SIGNED_PYTHON_KIND, "purpose": "configured-shipping",
               "target": target, "pythonVersion": stager.supplier_python_version(target), "originalSupplier": pins,
               "originalInventorySha256": state["originalInventorySha256"], "originalPython": state["originalPython"],
               "signedPython": state["signedPython"],
               "signer": {"sourceCommit": state["signingSourceCommit"], "workflow": state["signingWorkflow"],
                          "runId": state["signingRunId"], "runAttempt": state["signingRunAttempt"],
                          "identifier": stager.SIGNED_PYTHON_IDENTIFIER, "teamIdentifier": selection.team,
                          "leafCertificateSha1": selection.leaf_sha1, "producerProfileSha256": digest(producer),
                          "serviceProfileSha256": digest(service), "entitlementsSha256": digest(entitlements),
                          "codeDirectoryFlags": state["codeDirectoryFlags"], "timestampRequested": True},
               "nativeEvidence": {call["role"]: {"stdoutSha256": call["stdoutSha256"], "stderrSha256": call["stderrSha256"]}
                                  for call in calls},
               "originalsKnown": True, "sourcePost": True, "supplierPost": True, "nonimagePost": True,
               "targetRetired": True, "closesKnown": True, "outerExitRequired": True,
               "assurance": "pinned-native-signature-and-probes-not-notarization-or-installed-authority"}
    body = stager.canonical(receipt)
    check = argparse.Namespace(target=target, expected_signing_receipt=digest(body), expected_signed_python=digest(signed),
                               expected_supplier=pins["receiptSha256"], expected_signing_source=state["signingSourceCommit"],
                               expected_signing_run=state["signingRunId"], expected_signing_attempt=state["signingRunAttempt"])
    stager.signed_python_receipt(body, signed, check, original, original_receipt, producer, service, entitlements)
    args.out.mkdir(mode=0o700, parents=True)
    build.write(args.out / "python3", signed, 0o644)
    build.write(args.out / "python-signed-receipt.json", body, 0o644)
    summary = {"signedPythonSha256": digest(signed), "signingReceiptSha256": digest(body),
               "signingSourceCommit": state["signingSourceCommit"], "signingRunId": state["signingRunId"],
               "signingRunAttempt": state["signingRunAttempt"], "producerProfileSha256": digest(producer),
               "serviceProfileSha256": digest(service), "stagerReceiptCheck": "passed"}
    print(json.dumps(summary, indent=1, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("admit")
    for name in ("build", "prefix", "sdk", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--cc", required=True)
    p.add_argument("--orchestrator", required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p = sub.add_parser("project")
    for name in ("build", "prefix", "sdk", "archives", "config", "link-map", "out", "state"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p = sub.add_parser("sources")
    p.add_argument("--state", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("seal")
    for name in ("payload", "state"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("probe")
    for name in ("work", "state", "evidence"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--source-commit", required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("receipt")
    for name in ("payload", "state", "native", "toolchain", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--source-commit", required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("sign-python")
    for name in ("supplier", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS), default=TARGET)
    p = sub.add_parser("sign-probe")
    for name in ("work", "state", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    p = sub.add_parser("sign-receipt")
    for name in ("supplier", "state", "signed", "native", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGETS))
    args = parser.parse_args()
    try:
        {"admit": cmd_admit, "project": cmd_project, "sources": cmd_sources, "seal": cmd_seal,
         "probe": cmd_probe, "receipt": cmd_receipt, "sign-python": cmd_sign_python,
         "sign-probe": cmd_sign_probe, "sign-receipt": cmd_sign_receipt}[args.command](args)
    except build.BuildRefused as error:
        print("refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
