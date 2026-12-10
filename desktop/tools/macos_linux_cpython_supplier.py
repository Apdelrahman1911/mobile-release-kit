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
    need(target == TARGET, "linux-target")
    return f"-O2 -g0 -fPIC --target=arm64-apple-macos26.0 -isysroot {sdk} -mmacosx-version-min=26.0"


def linux_linker_flags(sdk, target=TARGET):
    need(target == TARGET, "linux-target")
    return f"--target=arm64-apple-macos26.0 -isysroot {sdk} -mmacosx-version-min=26.0 -fuse-ld=lld"


# The Mac producer spells the same target as "-arch arm64" with Apple's
# clang/ld64; clang on Linux needs the explicit triple and lld. The rest of
# the admission (module roster, inittab, platform features, ffi, expat,
# OpenSSL and zlib seams) is applied unchanged.
build.compiler_flags = linux_compiler_flags
build.linker_flags = linux_linker_flags


def lock():
    body = (ROOT / "desktop/macos-cpython-source-inputs/source-lock.json").read_bytes()
    binding = recipe.source_binding(TARGET)
    need((len(body), digest(body)) == (binding["bytes"], binding["sha256"]), "source-lock-pin")
    return body, recipe.source_nomination(body, TARGET)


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
    files = configuration_files(args.build)
    setup = (TOOLS / "macos_cpython_source_setup.local").read_bytes().replace(b"@MRK_PREFIX@", str(args.prefix).encode())
    need(files["Modules/Setup.local"] == setup, "python-setup-changed")
    value = build.python_configuration(files, args.prefix, args.sdk, args.cc, args.orchestrator, TARGET)
    args.output.write_text(json.dumps(value, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"admission": "passed", **value}, indent=1))


def cmd_project(args):
    lock_body, inputs = lock()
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
    need((len(cpython_tar), digest(cpython_tar)) == (cpython.archive_inventory["decodedTar"]["size"],
                                                   cpython.archive_inventory["decodedTar"]["sha256"]),
         "decoded-source-identity")
    inventory_body, _ = build.derive_source_inventory(cpython_tar, cpython, modes, lambda: None)
    rows = build.inventory(inventory_body, cpython)
    stdlib = recipe.stdlib_projection(lock_body, inventory_body, TARGET)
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
    state = {"files": sorted(files.values(), key=lambda row: row["path"]), "notices": sorted(notices),
             "noticeEvidence": notice_evidence, "configuration": configuration,
             "linkMapSha256": digest(link_map)}
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"files": len(files), "stdlib": len(stdlib), "notices": len(notices),
                      "incorporated": components, "generated": configuration["generated"]}, indent=1))


def cmd_seal(args):
    state = json.loads(args.state.read_text())
    executable = args.payload / "python/bin/python3"
    os.chmod(executable, 0o555)
    signed = executable.read_bytes()
    facts = probe.macho(signed, TARGET)
    rows = {row["path"]: row for row in state["files"]}
    rows["python/bin/python3"].update(size=len(signed), sha256=digest(signed))
    state["files"] = sorted(rows.values(), key=lambda row: row["path"])
    build.seal(args.payload)
    actual = build.tree_rows(args.payload, maximum=build.PAYLOAD_LIMIT, max_files=build.PAYLOAD_FILES)
    need(list(actual.values()) == state["files"], "supplier-complete-byte-mode-correspondence")
    state["macho"] = facts
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"python3": rows["python/bin/python3"], "macho": facts,
                      "inventorySha256": digest(canonical(state["files"]))}, indent=1))


def cmd_probe(args):
    """macOS runner only: the shipped interpreter runs the unchanged probe roles."""
    state = json.loads(args.state.read_text())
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
        context = {"schemaVersion": 1, "target": TARGET, "payload": str(root), "checkout": str(ROOT),
                   "scratch": str(scratch.resolve()), "sourceCommit": args.source_commit,
                   "builtins": state["configuration"]["builtins"], "files": state["files"],
                   "sourceFiles": state["sourceFiles"]}
        path = work / (label + "-probe-context.json")
        path.write_bytes(canonical(context))
        results = {}
        for role in roles:
            done = subprocess.run([str(root / "python/bin/python3"), "-I", "-S", "-B", script, role, TARGET, str(path)],
                                  env=clean, capture_output=True, timeout=120, check=False)
            print(f"{label}-{role}: exit {done.returncode}", file=sys.stderr)
            if done.returncode:
                sys.stderr.write(done.stderr.decode("utf-8", "replace")[-4000:])
            need(done.returncode == 0, "native-probe-exit:" + label + "-" + role)
            results[role] = build.probe_result(done.stdout, role, TARGET, probe)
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


def source_binding():
    names = [LINUX_WORKFLOW, "desktop/tools/macos_linux_cpython_supplier.py",
             "desktop/tools/macos_cpython_source_build.py", "desktop/tools/macos_cpython_source_probe.py",
             "desktop/tools/macos_cpython_source_setup.local", "desktop/tools/macos_cpython_source_recipe.py",
             "desktop/macos-cpython-source-inputs/source-lock.json", build.PROVENANCE[0]]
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
    state["sourceBinding"] = source_binding()
    state["sourceFiles"] = {name: row["sha256"] for name, row in state["sourceBinding"].items()}
    args.state.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def cmd_receipt(args):
    state = json.loads(args.state.read_text())
    lock_body, inputs = lock()
    need(state["sourceBinding"] == source_binding(), "producer-source-drift")
    evidence = {}
    for role in ("modules", "loader", "tls", "cancellation", "relocation"):
        evidence[role + ".json"] = (args.native / (role + ".json")).read_bytes()
        value = decode(evidence[role + ".json"])
        need(value["inventorySha256"] == digest(canonical(state["files"]))
             and value["sourceCommit"] == args.source_commit, "native-evidence-binding:" + role)
    toolchain = json.loads(args.toolchain.read_text())
    toolchain.update(host="ubuntu-24.04 (Linux cross build; Mach-O output)", target=TARGET,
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
    receipt = {"schemaVersion": 1, "kind": "mrk-macos-cpython-source-supplier-v1", "target": TARGET,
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
    value, rows = stager.fresh_supplier_receipt(body, digest(body), lock_body, target=TARGET)
    need(len(rows) == len(state["files"]), "stager-receipt-roster")
    summary = {"receiptSha256": digest(body), "tarSha256": record["sha256"], "tarBytes": record["size"],
               "files": record["files"], "inventorySha256": receipt["inventorySha256"],
               "python3Sha256": next(r["sha256"] for r in state["files"] if r["path"] == "python/bin/python3"),
               "stagerReceiptCheck": "passed"}
    (export / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("admit")
    for name in ("build", "prefix", "sdk", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--cc", required=True)
    p.add_argument("--orchestrator", required=True)
    p = sub.add_parser("project")
    for name in ("build", "prefix", "sdk", "archives", "config", "link-map", "out", "state"):
        p.add_argument("--" + name, type=Path, required=True)
    p = sub.add_parser("sources")
    p.add_argument("--state", type=Path, required=True)
    p = sub.add_parser("seal")
    for name in ("payload", "state"):
        p.add_argument("--" + name, type=Path, required=True)
    p = sub.add_parser("probe")
    for name in ("work", "state", "evidence"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--source-commit", required=True)
    p = sub.add_parser("receipt")
    for name in ("payload", "state", "native", "toolchain", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    try:
        {"admit": cmd_admit, "project": cmd_project, "sources": cmd_sources, "seal": cmd_seal,
         "probe": cmd_probe, "receipt": cmd_receipt}[args.command](args)
    except build.BuildRefused as error:
        print("refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
