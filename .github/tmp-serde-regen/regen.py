"""TEMPORARY (remove before review): serde_json 1.0.157 notice/catalogue regeneration.

Runs on a GitHub-hosted runner after the four lockfiles were updated. Updates
the Debian native notice inputs, the GNOME archived supplier roster and the
dependent SHA-256 pins. Fails closed on any drift it does not expect.
"""
import glob
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path.cwd()
MODE = sys.argv[1] if len(sys.argv) > 1 else "apply"
LICENSE_FILE = re.compile(r"(?i)^(licen[cs]e|copying|notice|unlicense|copyright|copyrights|authors|patents|third[-_]party)([-_. ].*)?$")
ALLOWED_REMOVED = {("serde_json", "1.0.145"), ("ryu", "1.0.23")}
ALLOWED_ADDED_NAMES = {"serde_json", "zmij"}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def need(ok, message):
    if not ok:
        raise SystemExit("REFUSED: " + message)


def json_format(raw):
    value = json.loads(raw)
    for kw in (dict(indent=2, sort_keys=True), dict(indent=2, sort_keys=True, ensure_ascii=False),
               dict(indent=2), dict(indent=2, ensure_ascii=False)):
        if (json.dumps(value, **kw) + "\n").encode() == raw:
            return kw
    raise SystemExit("REFUSED: cannot reproduce existing JSON formatting")


def registry_packages(features):
    argv = ["cargo", "metadata", "--locked", "--format-version", "1", "--no-default-features", *features,
            "--filter-platform", "x86_64-unknown-linux-gnu",
            "--manifest-path", str(ROOT / "desktop/src-tauri/Cargo.toml")]
    metadata = json.loads(subprocess.run(argv, check=True, capture_output=True, timeout=900).stdout)
    return {(p["name"], p["version"]): p for p in metadata["packages"] if p["source"] is not None}


def lock_checksums():
    lock = tomllib.loads((ROOT / "desktop/src-tauri/Cargo.lock").read_text())
    return {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}


def crate_archive(name, version, checksum):
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    found = glob.glob(str(home / "registry/cache/*" / f"{name}-{version}.crate"))
    need(len(found) == 1, f"crate archive for {name} {version} not found exactly once")
    body = Path(found[0]).read_bytes()
    need(sha(body) == checksum, f"crate archive checksum differs from Cargo.lock for {name} {version}")
    return body


def archive_licenses(name, version, body):
    prefix = f"{name}-{version}/"
    rows = {}
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as archive:
        for member in archive.getmembers():
            need(member.name.startswith(prefix), "foreign archive member path")
            rest = member.name[len(prefix):]
            if member.isfile() and "/" not in rest and LICENSE_FILE.match(rest):
                rows[rest] = archive.extractfile(member).read()
    return rows


def debian(report):
    notices = ROOT / "desktop/packaging/debian/native-notices"
    raw = (notices / "inputs.json").read_bytes()
    kw = json_format(raw)
    data = json.loads(raw)
    crates = data["crates"]
    keyed = [(c["name"], c["version"]) for c in crates]
    need(keyed == sorted(keyed), "debian crate roster is not in (name, version) order")
    need([f["path"] for f in data["files"]] == sorted(f["path"] for f in data["files"]), "debian files not sorted")
    expected = set(keyed)
    publisher = registry_packages(["--features", "ubuntu-runtime-publisher"])
    candidate = registry_packages([])
    report.append(f"debian: roster {len(expected)}; publisher registry {len(publisher)}; candidate registry {len(candidate)}")
    report.append(f"debian: publisher-candidate difference: {sorted(set(publisher) ^ set(candidate))}")
    removed, added = sorted(expected - set(publisher)), sorted(set(publisher) - expected)
    report.append(f"debian: removed {removed}; added {added}")
    if MODE == "report":
        return
    need(set(publisher) == set(candidate), "publisher and installed-candidate registry sets differ")
    need(set(removed) <= ALLOWED_REMOVED and {n for n, _ in added} <= ALLOWED_ADDED_NAMES,
         "unexpected Linux roster drift beyond serde_json/ryu/zmij")
    text = (notices / "NOTICE.txt").read_text()

    def line(c):
        return f"- {c['name']} {c['version']}: {c['license']}; notices/crates/{c['name']}-{c['version']}/"
    block = "\n".join(line(c) for c in crates) + "\n"
    need(block in text, "NOTICE.txt crate block is not the rendering of the roster")
    checksums = lock_checksums()
    old_members = {}
    for name, version in removed:
        prefix = f"notices/crates/{name}-{version}/"
        old_members[name] = sorted(f["path"][len(prefix):] for f in data["files"] if f["path"].startswith(prefix))
        for f in [f for f in data["files"] if f["path"].startswith(prefix)]:
            (notices / f["path"]).unlink()
        (notices / prefix).rmdir()
        data["files"] = [f for f in data["files"] if not f["path"].startswith(prefix)]
        crates[:] = [c for c in crates if (c["name"], c["version"]) != (name, version)]
    for name, version in added:
        checksum = checksums.get((name, version))
        need(checksum is not None, f"{name} {version} missing from Cargo.lock")
        files = archive_licenses(name, version, crate_archive(name, version, checksum))
        need(files, f"no licence files in {name} {version}")
        if name in old_members:
            need(sorted(files) == old_members[name], f"{name} licence member set changed: {sorted(files)}")
        members = []
        for leaf, body in sorted(files.items()):
            path = f"notices/crates/{name}-{version}/{leaf}"
            target = notices / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
            os.chmod(target, 0o644)
            members.append({"member": f"{name}-{version}/{leaf}", "noticePath": path, "sha256": sha(body), "size": len(body)})
            data["files"].append({"path": path, "sha256": sha(body), "size": len(body)})
        license_value = publisher[(name, version)].get("license") or ""
        need(license_value, f"{name} {version} declares no licence")
        crates.append({"archiveSha256": checksum, "license": license_value, "name": name,
                       "noticeMembers": members, "version": version})
        report.append(f"debian: admitted {name} {version} ({license_value}) members {sorted(files)}")
    crates.sort(key=lambda c: (c["name"], c["version"]))
    text = text.replace(block, "\n".join(line(c) for c in crates) + "\n")
    (notices / "NOTICE.txt").write_text(text)
    notice = (notices / "NOTICE.txt").read_bytes()
    for f in data["files"]:
        if f["path"] == "NOTICE.txt":
            f["sha256"], f["size"] = sha(notice), len(notice)
    data["files"].sort(key=lambda f: f["path"])
    for f in data["files"]:
        body = (notices / f["path"]).read_bytes()
        need(sha(body) == f["sha256"] and len(body) == f["size"], "debian file record differs: " + f["path"])
    body = (json.dumps(data, **kw) + "\n").encode()
    (notices / "inputs.json").write_bytes(body)
    publication = ROOT / "desktop/tools/ci_ubuntu_publication.py"
    source = publication.read_text()
    old = sha(raw)
    need(source.count(f'NOTICE_INPUTS_SHA256 = "{old}"') == 1, "NOTICE_INPUTS_SHA256 pin not found")
    publication.write_text(source.replace(f'NOTICE_INPUTS_SHA256 = "{old}"', f'NOTICE_INPUTS_SHA256 = "{sha(body)}"'))
    report.append(f"debian: inputs.json {old} -> {sha(body)}")
    return removed, added


def gnome(report, removed, added):
    path = ROOT / "desktop/tools/gnome_session_native/runtime-suppliers.json"
    raw = path.read_bytes()
    kw = json_format(raw)
    data = json.loads(raw)
    rows, names = data["cargoPackages"], data["registryPackages"]
    need([r["package"] + "@" + r["version"] for r in rows] == sorted(r["package"] + "@" + r["version"] for r in rows), "cargoPackages not sorted")
    need(names == sorted(names), "registryPackages not sorted")
    checksums = lock_checksums()
    for name, version in removed:
        before = len(rows)
        rows[:] = [r for r in rows if (r["package"], r["version"]) != (name, version)]
        need(len(rows) == before - 1, f"{name} {version} not in cargoPackages")
        need(f"{name}@{version}" in names, f"{name}@{version} not in registryPackages")
        names.remove(f"{name}@{version}")
    for name, version in added:
        body = crate_archive(name, version, checksums[(name, version)])
        rows.append({"bytes": len(body), "package": name, "sha256": sha(body), "version": version})
        names.append(f"{name}@{version}")
    rows.sort(key=lambda r: r["package"] + "@" + r["version"])
    names.sort()
    need(len(rows) == len(names) == 102, "archived supplier count is no longer 102")
    unbound = sorted((r["package"], r["version"]) for r in rows
                     if checksums.get((r["package"], r["version"])) != r["sha256"])
    need(not set(unbound) & set(added), "a changed supplier row is not bound to Cargo.lock")
    report.append(f"gnome: pre-existing rows not in the current Cargo.lock (left unchanged): {unbound}")
    body = (json.dumps(data, **kw) + "\n").encode()
    path.write_bytes(body)
    workflow = ROOT / ".github/workflows/desktop-gnome-session-native.yml"
    text = workflow.read_text()
    old = f"{sha(raw)}  desktop/tools/gnome_session_native/runtime-suppliers.json"
    need(text.count(old) == 1, "runtime-suppliers pin not found")
    workflow.write_text(text.replace(old, f"{sha(body)}  desktop/tools/gnome_session_native/runtime-suppliers.json"))
    report.append(f"gnome: runtime-suppliers.json {sha(raw)} -> {sha(body)}")


def main():
    report = []
    result = debian(report)
    if MODE != "report":
        gnome(report, *result)
    print("\n".join(report))
    with open(os.environ.get("REPORT_FILE", "/dev/null"), "a") as handle:
        handle.write(f"## regen.py {MODE}\n" + "\n".join(report) + "\n")


if __name__ == "__main__":
    main()
