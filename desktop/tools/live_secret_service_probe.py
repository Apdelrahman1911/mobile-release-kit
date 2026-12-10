#!/usr/bin/env python3
"""Live Secret Service provider probe for the #89 multi-distro matrix.

Runs INSIDE a disposable CI container/VM under ``dbus-run-session``. It starts
one allowlisted provider daemon the way its packaged systemd user unit would,
then checks, against the live session bus, the same identity facts the desktop
app's ``vault_keyring_linux`` lookup relies on:

* the packaged binary is root-owned, regular, not group/world writable;
* the packaged user unit (if any) is root-owned under /usr/lib/systemd/user and
  its ExecStart argv is admitted by a mirror of the app's per-provider policy
  (``check_provider_exec_start``);
* ``org.freedesktop.secrets`` is owned by a connection whose Unix UID is ours
  and whose PID's ``/proc/<pid>/exe`` is that same packaged inode;
* ``org.freedesktop.Secret.Service.OpenSession("plain")`` returns a session.

It never reads, writes or prints secrets, and never runs outside CI. The JSON
report states plainly which facts held. ``--expect-unit`` turns a missing
packaged user unit into a failure, because the app requires a systemd unit with
an exact MainPID before it admits a provider.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import time

PROVIDERS = {
    "gnome-keyring-daemon": {
        "binaries": ("/usr/bin/gnome-keyring-daemon",),
        "units": ("gnome-keyring-daemon.service",),
        "fallback_args": ("--foreground", "--components=secrets"),
    },
    "oo7-daemon": {
        "binaries": ("/usr/bin/oo7-daemon", "/usr/libexec/oo7-daemon", "/usr/lib/oo7-daemon"),
        "units": ("oo7-daemon.service",),
        "fallback_args": (),
    },
    "kwalletd6": {
        "binaries": ("/usr/bin/kwalletd6", "/usr/libexec/kwalletd6"),
        "units": (
            "plasma-kwallet-pam.service",
            "app-org.kde.kwalletd6.service",
            "org.kde.kwalletd6.service",
            "dbus-org.freedesktop.secrets.service",
        ),
        "fallback_args": (),
    },
    # KDE Frameworks >= 6.11 split the Secret Service API out of kwalletd6
    # into ksecretd. The app does NOT admit it yet; probed report-only so the
    # gap shows up as evidence.
    "ksecretd": {
        "binaries": ("/usr/bin/ksecretd", "/usr/libexec/ksecretd"),
        "units": ("plasma-ksecretd.service", "app-org.kde.ksecretd.service", "org.kde.ksecretd.service"),
        "fallback_args": (),
    },
}

UNIT_DIRS = (Path("/usr/lib/systemd/user"), Path("/lib/systemd/user"))


def _gnome_components_ok(value: str) -> bool:
    parts = value.split(",")
    return bool(parts) and "secrets" in parts and all(p in ("secrets", "pkcs11", "ssh") for p in parts)


def exec_start_admitted(provider: str, path: str, argv: list[str], control_argument: str) -> bool:
    """Mirror of bounded_reply::check_provider_exec_start (keep in step)."""
    if not argv or argv[0] != path or len(argv) > 8:
        return False
    rest = argv[1:]
    if provider == "gnome-keyring-daemon":
        if path != "/usr/bin/gnome-keyring-daemon":
            return False
        for arg in rest:
            if arg in ("--foreground", "--start", "--daemonize", "--login", "--replace"):
                continue
            if arg.startswith("--components=") and _gnome_components_ok(arg[len("--components="):]):
                continue
            if arg.startswith("--control-directory=") and arg == control_argument:
                continue
            return False
        return True
    if provider == "oo7-daemon":
        return path in PROVIDERS["oo7-daemon"]["binaries"] and all(
            a in ("--replace", "--login", "--verbose", "-v") for a in rest
        )
    if provider == "kwalletd6":
        return path in PROVIDERS["kwalletd6"]["binaries"] and all(
            a in ("--pam-login", "--no-systemd") or (0 < len(a) <= 8 and a.isdigit()) for a in rest
        )
    return False  # includes ksecretd: not in the app's allowlist


def root_executable(path: str) -> dict:
    st = os.lstat(path)
    ok = (
        stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and not (st.st_mode & 0o022)
        and bool(st.st_mode & 0o111)
        and st.st_size > 0
    )
    return {"path": path, "ok": ok, "uid": st.st_uid, "mode": oct(stat.S_IMODE(st.st_mode)),
            "dev": st.st_dev, "ino": st.st_ino}


def find_unit(provider: str) -> dict | None:
    for base in UNIT_DIRS:
        for name in PROVIDERS[provider]["units"]:
            unit = base / name
            if not unit.exists():
                continue
            st = unit.lstat()
            exec_lines = []
            for line in unit.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("ExecStart="):
                    exec_lines.append(line[len("ExecStart="):])
            return {
                "path": str(unit),
                "root_owned_not_writable": stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o022),
                "exec_start": exec_lines,
            }
    return None


def dbus_call(*args: str) -> str:
    out = subprocess.run(
        ["dbus-send", "--session", "--print-reply", "--type=method_call", *args],
        check=True, capture_output=True, text=True, timeout=10,
    )
    return out.stdout


def name_owner() -> str | None:
    try:
        reply = dbus_call("--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                          "org.freedesktop.DBus.GetNameOwner", "string:org.freedesktop.secrets")
    except subprocess.CalledProcessError:
        return None
    for line in reply.splitlines():
        line = line.strip()
        if line.startswith('string "'):
            return line.split('"')[1]
    return None


def uint_reply(method: str, owner: str) -> int:
    reply = dbus_call("--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                      f"org.freedesktop.DBus.{method}", f"string:{owner}")
    for line in reply.splitlines():
        line = line.strip()
        if line.startswith("uint32 "):
            return int(line.split()[1])
    raise RuntimeError(f"{method}: no uint32 in reply")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("provider", choices=sorted(PROVIDERS))
    ap.add_argument("--expect-unit", action="store_true")
    ap.add_argument("--timeout", type=float, default=20.0)
    ns = ap.parse_args()
    provider = ns.provider
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    report: dict = {"provider": provider, "checks": {}, "result": "fail"}
    failures: list[str] = []

    binary = next((b for b in PROVIDERS[provider]["binaries"] if os.path.exists(b)), None)
    if binary is None:
        report["error"] = "provider binary not installed at any allowlisted path"
        print(json.dumps(report, indent=2))
        return 1
    report["binary"] = root_executable(binary)
    if not report["binary"]["ok"]:
        failures.append("binary-not-root-executable")

    unit = find_unit(provider)
    report["unit"] = unit
    args = list(PROVIDERS[provider]["fallback_args"])
    control_argument = f"--control-directory={runtime}/keyring"
    if unit is None:
        report["checks"]["packaged_user_unit"] = False
        if ns.expect_unit:
            failures.append("no-packaged-user-unit")
    else:
        report["checks"]["packaged_user_unit"] = True
        if not unit["root_owned_not_writable"]:
            failures.append("unit-not-root-owned")
        if len(unit["exec_start"]) != 1:
            failures.append("unit-exec-start-count")
        else:
            raw = unit["exec_start"][0].lstrip("@-:+!")
            argv = [a.replace("%t", runtime) for a in shlex.split(raw)]
            admitted = exec_start_admitted(provider, argv[0] if argv else "", argv, control_argument)
            report["checks"]["unit_exec_start_admitted"] = admitted
            report["unit_argv"] = argv
            if not admitted:
                failures.append("unit-exec-start-refused-by-app-policy")
            elif argv and argv[0] == binary:
                args = argv[1:]

    env = dict(os.environ)
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    log_path = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / f"{provider}-live.log"
    with open(log_path, "wb") as log:
        proc = subprocess.Popen([binary, *args], stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
    report["started"] = {"argv": [binary, *args], "pid": proc.pid}
    try:
        owner = None
        deadline = time.monotonic() + ns.timeout
        while time.monotonic() < deadline:
            owner = name_owner()
            if owner:
                break
            if proc.poll() is not None and not args.count("--daemonize"):
                break
            time.sleep(0.2)
        report["checks"]["owns_org_freedesktop_secrets"] = bool(owner)
        if not owner:
            failures.append("did-not-acquire-org.freedesktop.secrets")
            report["daemon_exit"] = proc.poll()
            report["daemon_log_tail"] = log_path.read_text(errors="replace")[-1500:]
        else:
            uid = uint_reply("GetConnectionUnixUser", owner)
            pid = uint_reply("GetConnectionUnixProcessID", owner)
            exe = os.path.realpath(f"/proc/{pid}/exe")
            exe_st = os.stat(f"/proc/{pid}/exe")
            same_inode = (exe_st.st_dev, exe_st.st_ino) == (report["binary"]["dev"], report["binary"]["ino"])
            report["owner"] = {"unique_name": owner, "uid": uid, "pid": pid, "exe": exe}
            report["running_as_root"] = os.geteuid() == 0
            report["checks"]["owner_uid_is_caller"] = uid == os.geteuid()
            report["checks"]["owner_exe_is_packaged_inode"] = same_inode and exe == binary
            report["checks"]["owner_pid_is_started_daemon"] = pid == proc.pid
            if not report["checks"]["owner_exe_is_packaged_inode"]:
                failures.append("owner-exe-mismatch")
            if not report["checks"]["owner_uid_is_caller"]:
                failures.append("owner-uid-mismatch")
            session = dbus_call("--dest=org.freedesktop.secrets", "/org/freedesktop/secrets",
                                "org.freedesktop.Secret.Service.OpenSession", "string:plain", "variant:string:")
            opened = "/org/freedesktop/secrets/session/" in session
            report["checks"]["open_session_plain"] = opened
            if not opened:
                failures.append("open-session-failed")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    report["failures"] = failures
    report["result"] = "pass" if not failures else "fail"
    print(json.dumps(report, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
