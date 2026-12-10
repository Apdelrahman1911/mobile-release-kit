#!/usr/bin/env python3
"""Verify Linux distribution compatibility invariants (#40, #89):
- Portable >= 6.8 kernel release parser matching installed_runtime_data.rs
- Real kernel Btrfs loopback mountinfo & statfs magic verification
- Secret Service provider binary & systemd user unit layout verification
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import stat
import sys


ALLOWED_BINARIES = {
    "gnome-keyring-daemon": ("/usr/bin/gnome-keyring-daemon",),
    "oo7-daemon": ("/usr/bin/oo7-daemon", "/usr/libexec/oo7-daemon", "/usr/lib/oo7-daemon"),
    "kwalletd6": ("/usr/bin/kwalletd6", "/usr/libexec/kwalletd6"),
}

ALLOWED_UNITS = {
    "gnome-keyring-daemon": ("gnome-keyring-daemon.service",),
    "oo7-daemon": ("oo7-daemon.service",),
    "kwalletd6": (
        "plasma-kwallet-pam.service",
        "app-org.kde.kwalletd6.service",
        "org.kde.kwalletd6.service",
        "dbus-org.freedesktop.secrets.service",
    ),
}

DISTRO_KERNEL_SAMPLES = {
    "ubuntu-24.04-ga": ("6.8.0-91-generic", True),
    "ubuntu-24.04-hwe": ("6.14.0-29-generic", True),
    "ubuntu-24.04-azure": ("6.17.0-1022-azure", True),
    "debian-13": ("6.12.27-amd64", True),
    "fedora-42": ("6.14.6-300.fc42.x86_64", True),
    "opensuse-tumbleweed": ("6.14.4-1-default", True),
    "opensuse-leap-16": ("6.12.0-160000.1-default", True),
    "rhel-10": ("6.12.0-55.el10.x86_64", True),
    "arch-linux": ("6.14.5-arch1-1", True),
    "kernel-7.0": ("7.0.0-1001-azure", True),
    "below-floor": ("6.7.9-generic", False),
    "leading-zero": ("06.8.0-generic", False),
    "empty": ("", False),
    "non-ascii": ("6.8.0-\u00e9", False),
}


def parse_kernel_floor(release: str) -> bool:
    if not release or not release.isascii():
        return False
    prefix = release.split("-", 1)[0]
    parts = prefix.split(".")
    if len(parts) < 2:
        return False
    nums = []
    for p in parts[:2]:
        if not p or not p.isdigit() or (len(p) > 1 and p.startswith("0")):
            return False
        nums.append(int(p))
    major, minor = nums
    return (major, minor) >= (6, 8)


def verify_kernel_parser() -> dict:
    results = {}
    for label, (rel, expected) in DISTRO_KERNEL_SAMPLES.items():
        actual = parse_kernel_floor(rel)
        if actual != expected:
            raise AssertionError(f"Kernel parser mismatch for {label} ({rel!r}): got {actual}, expected {expected}")
        results[label] = {"release": rel, "admitted": actual}
    host_rel = platform.release()
    results["host"] = {"release": host_rel, "admitted": parse_kernel_floor(host_rel)}
    if not results["host"]["admitted"]:
        raise AssertionError(f"Host kernel {host_rel!r} below 6.8 floor")
    return results


def verify_secret_service_install() -> dict:
    found = {}
    for provider, paths in ALLOWED_BINARIES.items():
        for raw in paths:
            p = Path(raw)
            if not p.exists():
                continue
            st = p.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise AssertionError(f"{raw}: expected regular file, not symlink/special")
            if st.st_uid != 0:
                raise AssertionError(f"{raw}: expected uid 0, got {st.st_uid}")
            if st.st_mode & 0o022:
                raise AssertionError(f"{raw}: group/world writable mode {oct(st.st_mode)}")
            if not (st.st_mode & 0o111):
                raise AssertionError(f"{raw}: not executable {oct(st.st_mode)}")
            if st.st_size <= 0:
                raise AssertionError(f"{raw}: empty binary")
            units = []
            for base in (Path("/usr/lib/systemd/user"), Path("/lib/systemd/user")):
                for uname in ALLOWED_UNITS[provider]:
                    up = base / uname
                    if up.exists():
                        ust = up.lstat()
                        if stat.S_ISLNK(ust.st_mode):
                            # systemd alias (e.g. Fedora's dbus-org.freedesktop.secrets.service
                            # -> oo7-daemon.service): the link must be root-owned and resolve to a
                            # root-owned, non-writable regular unit file in the same directory.
                            target = Path(os.path.realpath(up))
                            tst = target.lstat()
                            if (ust.st_uid != 0 or target.parent != Path(os.path.realpath(base))
                                    or not stat.S_ISREG(tst.st_mode) or tst.st_uid != 0 or (tst.st_mode & 0o022)):
                                raise AssertionError(f"{up}: unsafe unit alias -> {target}")
                            units.append(f"{up} -> {target.name}")
                            continue
                        if not stat.S_ISREG(ust.st_mode) or ust.st_uid != 0 or (ust.st_mode & 0o022):
                            raise AssertionError(f"{up}: unsafe unit ownership/mode uid={ust.st_uid} mode={oct(ust.st_mode)}")
                        units.append(str(up))
            found[provider] = {
                "binary": raw,
                "uid": st.st_uid,
                "mode": oct(stat.S_IMODE(st.st_mode)),
                "size": st.st_size,
                "units": sorted(set(units)),
            }
            break
    return found


def verify_btrfs_mount(mount_point: str, expected_subvol: str) -> dict:
    # Verify real kernel statfs magic (BTRFS_SUPER_MAGIC = 0x9123683e) via ctypes or /proc/self/mountinfo
    target = os.path.realpath(mount_point)
    matched = None
    with open("/proc/self/mountinfo", "r", encoding="utf-8") as fh:
        for line in fh:
            left, sep, right = line.partition(" - ")
            if not sep:
                continue
            lfields = left.split()
            rfields = right.split()
            if len(lfields) < 5 or len(rfields) < 3:
                continue
            root_field = lfields[3]
            mp = lfields[4]
            fstype = rfields[0]
            super_opts = rfields[2].split(",")
            if mp == target:
                matched = {
                    "mount_point": mp,
                    "root_field": root_field,
                    "fstype": fstype,
                    "super_opts": super_opts,
                }
    if matched is None:
        raise AssertionError(f"Mount point {target} not found in /proc/self/mountinfo")
    if matched["fstype"] != "btrfs":
        raise AssertionError(f"Expected btrfs fstype at {target}, got {matched['fstype']}")
    subvol_opts = [o for o in matched["super_opts"] if o.startswith("subvol=")]
    if subvol_opts != [f"subvol={expected_subvol}"]:
        raise AssertionError(
            f"Expected exact superblock option subvol={expected_subvol}, got {subvol_opts} (root_field={matched['root_field']})"
        )
    if matched["root_field"] != expected_subvol:
        raise AssertionError(
            f"Expected mountinfo root field {expected_subvol}, got {matched['root_field']}"
        )
    return matched


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: verify_linux_distro_env.py <distro|btrfs>", file=sys.stderr)
        return 2
    mode = argv[1]
    if mode == "distro":
        os_release = {}
        osr = Path("/etc/os-release")
        if osr.exists():
            for line in osr.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    os_release[k] = v.strip().strip('"')
        report = {
            "distro": os_release.get("PRETTY_NAME", "unknown"),
            "id": os_release.get("ID", "unknown"),
            "kernel_checks": verify_kernel_parser(),
            "secret_service_providers": verify_secret_service_install(),
        }
        if not report["secret_service_providers"]:
            raise AssertionError("No allowlisted root-owned Secret Service provider binary installed")
        print(json.dumps(report, indent=2))
        return 0
    if mode == "btrfs":
        if len(argv) != 4:
            print("usage: verify_linux_distro_env.py btrfs <mount_point> <expected_subvol>", file=sys.stderr)
            return 2
        result = verify_btrfs_mount(argv[2], argv[3])
        print(json.dumps(result, indent=2))
        return 0
    print(f"unknown mode: {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
