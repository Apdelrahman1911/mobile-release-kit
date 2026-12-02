"""Display candidate package metadata from the desktop release inputs."""
import argparse
import json
from pathlib import Path
import platform
import re

DESKTOP = Path(__file__).resolve().parents[1]
PACKAGE = "mobile-release-kit-desktop"


def require_ubuntu_candidate_host():
    if platform.system() == "Linux" and platform.machine() == "x86_64":
        release = platform.freedesktop_os_release()
        if release.get("ID") == "ubuntu" and release.get("VERSION_ID") == "24.04":
            return
    raise ValueError("Ubuntu 24.04 x86_64 candidate host required")


def desktop_version():
    package = json.loads((DESKTOP / "package.json").read_bytes())
    tauri = json.loads((DESKTOP / "src-tauri/tauri.conf.json").read_bytes())
    version = package["version"]
    if package["name"] != PACKAGE or version != tauri["version"] or not isinstance(version, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", version
    ):
        raise ValueError("Desktop package identity or version differs")
    return version


def deb_version():
    return desktop_version() + "-1"


def deb_filename():
    return f"{PACKAGE}_{deb_version()}_amd64.deb"


def rpm_spec():
    template = DESKTOP / "packaging/rpm/mobile-release-kit-desktop.spec.in"
    return template.read_text().replace("@VERSION@", desktop_version())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format", choices=("deb-filename", "rpm-spec"))
    args = parser.parse_args()
    print(deb_filename() if args.format == "deb-filename" else rpm_spec().rstrip())
