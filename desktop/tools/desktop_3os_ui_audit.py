"""Unified 3-OS native desktop UI audit observer using ui-test-actions v5.6.0 (local loopback).

Runs on macOS (macos_ax), Windows (windows_uia_worker), and Linux (linux_atspi_worker),
capturing launch timings, native accessibility trees, high-resolution screenshots across
screens/themes/window dimensions, and installed CLI capability telemetry.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

PINNED_UI_ACTION_SHA = "aade6360de4e7c91c26607ce370ec293f663fd6a"  # v5.6.0

QUICK_JUMP_ROUTES = [
    ("project-settings", "Project settings"),
    ("github", "GitHub"),
    ("store-console", "Store Console"),
    ("build-tools", "Build tools"),
    ("signing-accounts", "Signing & accounts"),
    ("build-release", "Build & release"),
    ("store-listing", "Store listing"),
    ("build-files", "Build files"),
    ("recover-work", "Recover work"),
    ("automation", "Automation"),
    ("overview", "Overview"),
]


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def wait_for_connection(runner_temp: Path, previous: set[str], timeout_s: float = 360.0) -> Path:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        found = [
            path for path in runner_temp.glob("ui-session-*/connection.json")
            if str(path) not in previous
        ]
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            return sorted(found, key=lambda p: p.stat().st_mtime)[-1]
        time.sleep(0.5)
    raise RuntimeError("ui-action-never-ready")


def load_ui_client(action_dir: Path, connection_path: Path, token_path: Path, expected_target: str):
    revision = subprocess.check_output(
        ["git", "-C", str(action_dir), "rev-parse", "HEAD"],
        text=True,
        timeout=15,
    ).strip()
    require(revision == PINNED_UI_ACTION_SHA, f"unexpected-ui-action-revision:{revision}")
    spec = importlib.util.spec_from_file_location("pinned_ui_client", action_dir / "agent.py")
    require(spec is not None and spec.loader is not None, "missing-ui-agent-module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    connection = json.loads(connection_path.read_text(encoding="utf-8"))
    require(connection.get("transport") == "local", "non-local-transport")
    require(connection.get("target") == expected_target, f"unexpected-target:{connection.get('target')}")
    url = connection.get("url", "")
    require(bool(re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", url)), f"non-loopback-url:{url}")
    client = module.Client(connection, token_path)
    return connection, client


def call_cmd(client, name: str, **params):
    response = client.command(name, params)
    return response


def capture_screen(client, evidence: Path, slug: str) -> dict:
    t0 = time.monotonic()
    resp = call_cmd(client, "screenshot.capture", bind_snapshot=True, timeout_ms=10000)
    if not resp.get("ok"):
        return {"ok": False, "error": resp.get("error")}
    meta = resp.get("result") or {}
    png = client.fetch("/v2/screenshot/latest")
    require(png.startswith(b"\x89PNG\r\n\x1a\n"), f"invalid-png:{slug}")
    actual = hashlib.sha256(png).hexdigest()
    out_file = evidence / f"{slug}.png"
    out_file.write_bytes(png)
    return {
        "ok": True,
        "file": out_file.name,
        "bytes": len(png),
        "sha256": actual,
        "elapsedMs": round((time.monotonic() - t0) * 1000, 1),
        "width": meta.get("width"),
        "height": meta.get("height"),
    }


def capture_tree(client, evidence: Path, slug: str) -> dict:
    t0 = time.monotonic()
    resp = call_cmd(client, "tree.snapshot", format="compact", limit=250)
    if not resp.get("ok"):
        return {"ok": False, "error": resp.get("error")}
    tree = resp.get("result") or {}
    out_file = evidence / f"{slug}-tree.json"
    out_file.write_text(json.dumps(tree, indent=2) + "\n", encoding="utf-8")
    nodes = tree.get("nodes") if isinstance(tree, dict) else None
    return {
        "ok": True,
        "file": out_file.name,
        "nodeCount": len(nodes) if isinstance(nodes, list) else None,
        "elapsedMs": round((time.monotonic() - t0) * 1000, 1),
    }


def find_app_window(client) -> dict | None:
    resp = call_cmd(client, "windows.list")
    if not resp.get("ok"):
        return None
    windows = (resp.get("result") or {}).get("windows") or []
    for win in windows:
        title = str(win.get("title") or "")
        owner = str(win.get("owner_app") or win.get("app") or "")
        if "Mobile Release Kit" in title or "mobile-release-kit" in owner.lower() or "mobile release kit" in owner.lower():
            return win
    return windows[0] if windows else None


def probe_cli(cli_path: Path | None) -> dict:
    if cli_path is None or not cli_path.is_file():
        return {"checked": False, "reason": "cli-not-provided"}
    out: dict[str, object] = {"checked": True, "path": str(cli_path)}
    for label, argv in (("version", [str(cli_path), "--version"]), ("capabilities", [str(cli_path), "capabilities"])):
        t0 = time.monotonic()
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        out[label] = {
            "returncode": proc.returncode,
            "elapsedMs": round((time.monotonic() - t0) * 1000, 1),
            "stdoutHead": proc.stdout.strip()[:400],
            "stderrHead": proc.stderr.strip()[:200],
        }
    return out


def run_audit(work: Path, action_dir: Path, target: str, cli_path: Path | None) -> int:
    evidence = work / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    runner_temp = Path(os.environ["RUNNER_TEMP"])
    previous = set(json.loads((work / "previous-sessions.json").read_text(encoding="utf-8")))
    token_path = work / "token"

    t_connect = time.monotonic()
    connection_path = wait_for_connection(runner_temp, previous)
    connection, client = load_ui_client(action_dir, connection_path, token_path, target)
    connect_ms = round((time.monotonic() - t_connect) * 1000, 1)

    report: dict[str, object] = {
        "schemaVersion": 1,
        "target": target,
        "uiTestActionsRevision": PINNED_UI_ACTION_SHA,
        "connectWaitMs": connect_ms,
        "cli": probe_cli(cli_path),
        "screens": {},
        "resizes": {},
        "themes": {},
    }

    mod = "Command" if target == "macos" else "Control"

    try:
        capabilities = json.loads(client.fetch("/v2/capabilities"))
        report["capabilities"] = {
            "screen": capabilities.get("screen"),
            "backend": capabilities.get("backend"),
        }

        # Wait up to 20s for the Mobile Release Kit window to appear and settle.
        app_win = None
        t_win_start = time.monotonic()
        for _ in range(40):
            app_win = find_app_window(client)
            if app_win and "Mobile Release Kit" in str(app_win.get("title") or ""):
                break
            time.sleep(0.5)
        report["windowDetectMs"] = round((time.monotonic() - t_win_start) * 1000, 1)
        report["initialWindow"] = app_win

        if app_win and app_win.get("id"):
            call_cmd(client, "windows.focus", id=str(app_win["id"]))
            call_cmd(client, "ui.target", window_id=str(app_win["id"]), scope="window")
            time.sleep(0.6)

        # Capture initial launch state
        report["screens"]["00-launch"] = {
            "screenshot": capture_screen(client, evidence, f"{target}-00-launch"),
            "tree": capture_tree(client, evidence, f"{target}-00-launch"),
        }

        # Click inside the window center once to guarantee webview keyboard focus
        if app_win and isinstance(app_win.get("bounds"), dict):
            b = app_win["bounds"]
            cx = int(b.get("x", 0) + b.get("width", 1200) * 0.5)
            cy = int(b.get("y", 0) + min(120, b.get("height", 800) * 0.15))
            call_cmd(client, "pointer.click", x=cx, y=cy)
            time.sleep(0.3)

        # Navigate across workspace screens via Quick Jump (Cmd/Ctrl+K -> type -> Return)
        for idx, (slug, query) in enumerate(QUICK_JUMP_ROUTES, start=1):
            t_nav = time.monotonic()
            call_cmd(client, "keyboard.press", keys=[mod, "k"])
            time.sleep(0.35)
            call_cmd(client, "text.insert", text=query)
            time.sleep(0.25)
            call_cmd(client, "keyboard.press", keys=["Return"])
            time.sleep(0.55)
            call_cmd(client, "ui.settle", quiet_ms=250, timeout_ms=3000)
            nav_ms = round((time.monotonic() - t_nav) * 1000, 1)
            prefix = f"{target}-{idx:02d}-{slug}"
            report["screens"][slug] = {
                "navMs": nav_ms,
                "screenshot": capture_screen(client, evidence, prefix),
                "tree": capture_tree(client, evidence, prefix),
            }

        # Sidebar collapse / expand shortcut (Cmd/Ctrl+B)
        call_cmd(client, "keyboard.press", keys=[mod, "b"])
        time.sleep(0.4)
        report["screens"]["sidebar-collapsed"] = {
            "screenshot": capture_screen(client, evidence, f"{target}-sidebar-collapsed"),
        }
        call_cmd(client, "keyboard.press", keys=[mod, "b"])
        time.sleep(0.35)

        # Dark theme via Quick Jump -> "Dark theme"
        call_cmd(client, "keyboard.press", keys=[mod, "k"])
        time.sleep(0.3)
        call_cmd(client, "text.insert", text="Dark theme")
        time.sleep(0.2)
        call_cmd(client, "keyboard.press", keys=["Return"])
        time.sleep(0.5)
        report["themes"]["dark"] = capture_screen(client, evidence, f"{target}-theme-dark")

        # Return to Light theme
        call_cmd(client, "keyboard.press", keys=[mod, "k"])
        time.sleep(0.3)
        call_cmd(client, "text.insert", text="Light theme")
        time.sleep(0.2)
        call_cmd(client, "keyboard.press", keys=["Return"])
        time.sleep(0.45)

        # Window resizing across compact (920x640), default (1280x840), and wide (1440x900)
        if app_win and app_win.get("id"):
            wid = str(app_win["id"])
            for label, w, h in (("compact-920x640", 920, 640), ("default-1280x840", 1280, 840), ("wide-1440x900", 1440, 900)):
                res = call_cmd(client, "windows.move_resize", id=wid, x=20, y=40, width=w, height=h)
                time.sleep(0.45)
                report["resizes"][label] = {
                    "resizeOk": bool(res.get("ok")),
                    "screenshot": capture_screen(client, evidence, f"{target}-size-{label}"),
                }

        # Collect performance observations if supported
        perf = call_cmd(client, "performance.observations")
        if perf.get("ok"):
            report["performanceObservations"] = perf.get("result")

        report["passed"] = True
        (evidence / f"{target}-ui-audit-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"DESKTOP_3OS_UI_AUDIT_OK target={target} screens={len(report['screens'])}")
        return 0
    except Exception as exc:
        report["passed"] = False
        report["error"] = f"{type(exc).__name__}: {exc}"
        (evidence / f"{target}-ui-audit-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"DESKTOP_3OS_UI_AUDIT_FAILED target={target} error={report['error']}", file=sys.stderr)
        return 1
    finally:
        try:
            client.close_session()
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass
        (connection_path.parent / "stop").touch()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--action", required=True, type=Path)
    parser.add_argument("--target", required=True, choices=("macos", "windows", "linux"))
    parser.add_argument("--cli", type=Path, default=None)
    args = parser.parse_args()
    return run_audit(args.work, args.action, args.target, args.cli)


if __name__ == "__main__":
    raise SystemExit(main())
