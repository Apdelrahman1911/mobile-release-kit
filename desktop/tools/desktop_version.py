"""Check or sync package projections after editing build-release.json's packageVersion.

The release owner separately regenerates lockfile-bound notices and reviews
artifact bindings when cutting a new version. Never rewrite those attestations.
"""
import argparse
import json
from pathlib import Path
import re

DESKTOP = Path(__file__).resolve().parents[1]
SOURCE = "macos-installed-inputs/build-release.json"
APP = "mobile-release-kit-desktop"


def projections():
    # Replace just the version field, retaining manifest formatting and every
    # other package's version (including older AppStream release history).
    for path in ("package.json", "package-lock.json", "src-tauri/tauri.conf.json"):
        yield path, r'^  "version": "([^"]+)"'
    yield "package-lock.json", r'^    "": \{\s*"name": "' + APP + r'",\s*"version": "([^"]+)"'
    for path in ("src-tauri/Cargo.toml", "src-tauri/Cargo.lock",
                 "helpers/macos-desktop-image/Cargo.lock", "helpers/macos-android-register/Cargo.lock"):
        yield path, rf'^name = "{APP}"\s+version = "([^"]+)"'
    yield "macos-installed-inputs/build-release-intel.json", r'^  "packageVersion": "([^"]+)"'
    for path in ("macos-installed-inputs/EntryInfo.plist", "macos-installed-inputs/Info.plist",
                 "native/macos-applications-launcher/Info.plist"):
        for key in ("CFBundleVersion", "CFBundleShortVersionString"):
            yield path, rf'<key>{key}</key>\s*<string>([^<]+)</string>'
    yield "packaging/debian/dev.mobile_release_kit.desktop.metainfo.xml", r'<releases>\s*<release version="([^"]+)"'


def project(desktop, sync=False):
    version = json.loads((desktop / SOURCE).read_bytes())["packageVersion"]
    if not isinstance(version, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}", version):
        raise ValueError(f"Invalid Desktop version in {SOURCE}")
    if any(int(part) > maximum for part, maximum in zip(version.split("."), (255, 255, 65535))):
        raise ValueError("Desktop version exceeds MSI ProductVersion limits")
    changes = {}
    for path, pattern in projections():
        file = desktop / path
        body = changes[file] if file in changes else file.read_bytes()
        matches = list(re.finditer(pattern.encode(), body, re.MULTILINE))
        if len(matches) != 1:
            raise ValueError(f"Expected one Desktop version field in {path}")
        match, = matches
        if match[1] != version.encode():
            changes[file] = body[:match.start(1)] + version.encode() + body[match.end(1):]
    if changes and not sync:
        raise ValueError("Desktop version drift in " + ", ".join(str(p.relative_to(desktop)) for p in changes))
    for file, data in changes.items():
        file.write_bytes(data)
    msix = desktop.parent / "packaging/microsoft-store/AppxManifest.xml"
    if msix.is_file():
        project_msix_manifest(msix, version, sync=sync)
    return version


def project_msix_manifest(manifest_path: Path, version: str, *, sync: bool = False) -> str:
    # Microsoft Store requires MSIX major version >= 1 ending in .0. Pre-1.0
    # Desktop releases pin 1.0.0.0; 1.x.y+ projects directly to <version>.0.
    major = int(version.split(".", 1)[0])
    msix_version = "1.0.0.0" if major == 0 else f"{version}.0"
    body = manifest_path.read_bytes()
    matches = list(re.finditer(rb'(<Identity\b[^>]*\bVersion=")([^"]+)(")', body, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"Expected one Identity Version field in {manifest_path.name}")
    match, = matches
    if match.group(2) != msix_version.encode():
        if not sync:
            raise ValueError(f"Desktop version drift in {manifest_path.name}")
        manifest_path.write_bytes(body[:match.start(2)] + msix_version.encode() + body[match.end(2):])
    return msix_version


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "sync"))
    try:
        print(project(DESKTOP, sync=parser.parse_args().action == "sync"))
    except ValueError as error:
        parser.exit(1, str(error) + "\n")
