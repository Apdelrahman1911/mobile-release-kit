#!/usr/bin/env python3
"""CI-only enrollment of a Linux-signed Android support capsule.

Runs the repository's existing pure signed-support derivation
(macos_android_supplier_catalogue.derive_signed_support) against the two pinned
historical catalogue preimages and the new signed capsule, writes the regenerated
catalogue sources and packed assets, then replaces every old pin (hash, size,
asset name, producer fact) with its new value across tracked text files. Every
replacement is printed; leftover old sizes are reported for review. The result is
committed only after review; tests then run in PR CI.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop/tools"))
import macos_android_supplier_catalogue as cat  # noqa: E402

SRC = ROOT / "desktop/src-tauri/src"
PROFILES = {
    "arm64": ("648c8f1c0966606d219e576a49d5b992727c2200", "android_supplier_macos_catalogue.rs"),
    "x86_64": ("a59110f4a7599917debc16778d10668e07374151", "android_supplier_macos_intel_catalogue.rs"),
}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout


def main(capsule, old_selection_rev):
    capsule = Path(capsule)
    inputs = {
        "android-support.json": (ROOT / "desktop/macos-installed-inputs/android-support.json").read_bytes(),
        "android-support-signed.json": (ROOT / "desktop/macos-installed-inputs/android-support-signed.json").read_bytes(),
        "android-support-signed-receipt.json": (capsule / "android-support-signed-receipt.json").read_bytes(),
        "producer-profile.json": (ROOT / "desktop/packaging/macos-install-producer-signing.profile").read_bytes(),
        "service-profile.json": (ROOT / "desktop/packaging/macos-android-service-signing.profile").read_bytes(),
        "bundletool-all-1.18.3.jar": (capsule / "bundletool-all-1.18.3.jar").read_bytes(),
        "aapt2-8.9.2-12782657-osx.jar": (capsule / "aapt2-8.9.2-12782657-osx.jar").read_bytes(),
    }
    replacements = {}  # old string -> new string
    sizes = {}         # old size -> new size, only near a replaced hash
    old_sel = json.loads(git("show", old_selection_rev + ":desktop/macos-installed-inputs/android-support-signed.json"))
    new_sel = json.loads(inputs["android-support-signed.json"])
    for a, b in zip(old_sel["archives"], new_sel["archives"]):
        replacements[a["derived"]["sha256"]] = b["derived"]["sha256"]
        replacements[a["inventorySha256"]] = b["inventorySha256"]
        sizes[a["derived"]["size"]] = b["derived"]["size"]
    for a, b in zip(old_sel["members"], new_sel["members"]):
        replacements[a["derived"]["sha256"]] = b["derived"]["sha256"]
        sizes[a["derived"]["size"]] = b["derived"]["size"]
    replacements[old_sel["receipt"]["sha256"]] = new_sel["receipt"]["sha256"]
    sizes[old_sel["receipt"]["size"]] = new_sel["receipt"]["size"]
    for key in ("sourceCommit", "sourceTree", "runId", "artifactId", "artifactSha256"):  # workflow/name edited by hand
        replacements[old_sel["producer"][key]] = new_sel["producer"][key]
    old_raw = git("show", old_selection_rev + ":desktop/macos-installed-inputs/android-support-signed.json")
    replacements[sha(old_raw)] = sha(inputs["android-support-signed.json"])
    sizes[len(old_raw)] = len(inputs["android-support-signed.json"])
    for rel in ("desktop/tools/macos_android_support_signed.py",):
        replacements[sha(git("show", old_selection_rev + ":" + rel))] = sha((ROOT / rel).read_bytes())

    for profile, (commit, name) in PROFILES.items():
        preimage = git("show", commit + ":desktop/src-tauri/src/" + name)
        current = (SRC / name).read_bytes()
        old_assets = re.findall(rb'include_bytes!\("(android_supplier_macos_catalogue_assets/[^"]+)"\)', current)
        source, assets = [], {}

        def asset_sink(path, offset, chunk):
            value = assets.setdefault(path, bytearray())
            assert offset == len(value)
            value.extend(chunk)

        result = cat.derive_signed_support(preimage, inputs, source.append, asset_sink=asset_sink, profile=profile)
        body = b"".join(x if isinstance(x, bytes) else x.encode("ascii") for x in source)
        (SRC / name).write_bytes(body)
        replacements[sha(current)] = sha(body)
        sizes[len(current)] = len(body)
        for path in old_assets:
            old = SRC / path.decode()
            replacements[sha(old.read_bytes())] = None  # filled from new asset of same kind below
        new_names = {}
        for path, raw in assets.items():
            (SRC / path).write_bytes(bytes(raw))
            new_names[path.split("/")[-1].rsplit("_", 1)[0]] = (path, bytes(raw))
        for path in old_assets:
            old = SRC / path.decode()
            raw = old.read_bytes()
            kind = path.decode().split("/")[-1].rsplit("_", 1)[0]
            new_path, new_raw = new_names[kind]
            replacements.pop(sha(raw))
            if new_path != path.decode():
                replacements[path.decode().split("/")[-1]] = new_path.split("/")[-1]
                replacements[sha(raw)] = sha(new_raw)
                sizes[len(raw)] = len(new_raw)
                old.unlink()
        print(json.dumps({"profile": profile, "source": {"bytes": len(body), "sha256": sha(body)},
                          "assets": {p: {"bytes": len(r), "sha256": sha(bytes(r))} for p, r in assets.items()},
                          "regions": len(result.get("regions", []))}, sort_keys=True))

    replacements = {k: v for k, v in replacements.items() if v is not None and k != v}
    print("replacements:", json.dumps(replacements, indent=1, sort_keys=True))
    print("sizes:", json.dumps(sizes, sort_keys=True))
    keep = {"desktop/tools/macos_android_supplier_catalogue.py", "desktop/tools/macos_linux_enroll_android.py"}
    for rel in git("ls-files").decode().splitlines():
        path = ROOT / rel
        if rel in keep or rel.endswith(".bin") or not path.is_file() or rel.startswith("docs/desktop-macos-android-catalogue-provenance"):
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        hits = [k for k in replacements if k in text]
        if not hits:
            continue
        lines = text.split("\n")
        touched = set()
        for index, line in enumerate(lines):
            if any(k in line for k in hits):
                touched.update(range(max(0, index - 3), min(len(lines), index + 4)))
        for index in sorted(touched):
            line = lines[index]
            for old, new in sizes.items():
                pattern = r"(?<![0-9])" + str(old) + r"(?![0-9])"
                if re.search(pattern, line):
                    line = re.sub(pattern, str(new), line)
                    print(f"size {rel}:{index + 1}: {old} -> {new}")
            lines[index] = line
        text = "\n".join(lines)
        for old in hits:
            print(f"hash {rel}: {old[:16]} x{text.count(old)}")
            text = text.replace(old, replacements[old])
        path.write_text(text)
        for old in sizes:
            for m in re.finditer(r"(?<![0-9])" + str(old) + r"(?![0-9])", text):
                line = text.count("\n", 0, m.start()) + 1
                print(f"LEFTOVER size {old} in {rel}:{line}")


if __name__ == "__main__":
    main(*sys.argv[1:])
