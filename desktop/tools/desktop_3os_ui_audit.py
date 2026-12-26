"""Unified 3-OS native desktop UI audit observer using ui-test-actions v5.9.0 (local loopback).

Runs on macOS (macos_ax), Windows (windows_uia_worker), and Linux (linux_atspi_worker),
capturing launch timings, native accessibility trees, high-resolution screenshots across
ALL 11 workspace screens, Store Console tabs, Quick Jump modal, Light/Dark themes, sidebar
collapse, 3 window dimensions, and installed CLI capability telemetry. Fails closed if
window discovery, navigation, screenshot capture, or CLI verification fails.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

PINNED_UI_ACTION_SHA = "08b217d7d09cf1504d99a7dc920212b2a0a669c5"  # v5.9.0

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

STORE_CONSOLE_TABS = [
    ("app-store", "App Store Connect"),
    ("google-play", "Google Play"),
    ("direct-delivery", "Direct Delivery"),
    ("portfolio", "Portfolio"),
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


def call_cmd(client, command_name: str, /, **params):
    try:
        return client.command(command_name, params)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def require_cmd(client, command_name: str, /, **params):
    resp = call_cmd(client, command_name, **params)
    require(bool(resp.get("ok")), f"{command_name}-failed:{resp.get('error')}")
    return resp


def capture_screen(client, evidence: Path, slug: str) -> dict:
    t0 = time.monotonic()
    resp = call_cmd(client, "screenshot.capture", bind_snapshot=True, timeout_ms=10000)
    require(bool(resp.get("ok")), f"screenshot-capture-failed:{slug}:{resp.get('error')}")
    meta = resp.get("result") or {}
    png = client.fetch("/v2/screenshot/latest")
    require(png.startswith(b"\x89PNG\r\n\x1a\n"), f"invalid-png:{slug}")
    require(len(png) >= 4096, f"suspiciously-small-png:{slug}:{len(png)}")
    actual = hashlib.sha256(png).hexdigest()
    ihdr_w, ihdr_h = struct.unpack(">II", png[16:24]) if len(png) >= 24 else (None, None)
    out_file = evidence / f"{slug}.png"
    out_file.write_bytes(png)
    return {
        "ok": True,
        "file": out_file.name,
        "bytes": len(png),
        "sha256": actual,
        "elapsedMs": round((time.monotonic() - t0) * 1000, 1),
        "width": meta.get("width") or ihdr_w,
        "height": meta.get("height") or ihdr_h,
    }


def capture_tree(client, evidence: Path, slug: str) -> dict:
    t0 = time.monotonic()
    resp = call_cmd(client, "tree.snapshot", format="compact", limit=350)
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
    return None


def try_click_named_control(client, label: str) -> tuple[bool, str | None]:
    """Attempt to locate and click a named button/tab via native AX/UIA/AT-SPI (ui-test-actions v5.9.0)."""
    # Map ARIA role="tab" across all 3 OS accessibility bridges:
    # Windows UIA -> tabitem, Linux AT-SPI -> page tab, macOS AX -> radiobutton,
    # plus a role-agnostic selector fallback for WebKit/AT-SPI variants.
    selectors: list[dict[str, str]] = [
        {"label": label, "role": role}
        for role in ("tab", "tabitem", "page tab", "radiobutton", "button")
    ]
    selectors.append({"label": label})
    last_error: str | None = None
    for selector in selectors:
        resp = call_cmd(client, "element.find", selector=selector)
        if not resp.get("ok"):
            last_error = str(resp.get("error") or "element.find-failed")
            continue
        res = resp.get("result") or {}
        snapshot_id = res.get("snapshot_id") if isinstance(res, dict) else None
        nodes = res.get("nodes") if isinstance(res, dict) else None
        node = nodes[0] if isinstance(nodes, list) and nodes else (res.get("node") if isinstance(res, dict) else None)
        if not isinstance(node, dict):
            continue
        node_id = node.get("id")
        if node_id and snapshot_id:
            click = call_cmd(
                client,
                "element.click",
                snapshot_id=str(snapshot_id),
                id=str(node_id),
                settle="fast",
                settle_timeout_ms=1500,
            )
            if click.get("ok"):
                return True, None
            last_error = str(click.get("error") or "element.click-failed")
        bounds = node.get("bounds")
        if isinstance(bounds, dict) and bounds.get("width", 0) > 0 and bounds.get("height", 0) > 0:
            cx = int(bounds["x"] + bounds["width"] / 2)
            cy = int(bounds["y"] + bounds["height"] / 2)
            click = call_cmd(client, "pointer.click", x=cx, y=cy)
            if click.get("ok"):
                return True, None
            last_error = str(click.get("error") or "pointer.click-failed")
    return False, last_error or "not-found"


def probe_cli(cli_path: Path | None) -> dict:
    if cli_path is None:
        return {"checked": False, "reason": "cli-not-provided"}
    require(cli_path.is_file(), f"cli-missing:{cli_path}")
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
        require(proc.returncode == 0, f"cli-{label}-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    return out


def navigate_quick_jump(client, mod: str, query: str, *, capture_open_modal: tuple[Path, str] | None = None) -> tuple[float, dict | None]:
    t_nav = time.monotonic()
    require_cmd(client, "keyboard.press", keys=[mod, "k"])
    time.sleep(0.45)
    modal_shot = None
    if capture_open_modal is not None:
        evidence, slug = capture_open_modal
        modal_shot = capture_screen(client, evidence, slug)
    require_cmd(client, "text.insert", text=query)
    time.sleep(0.3)
    require_cmd(client, "keyboard.press", keys=["Return"])
    time.sleep(0.85)
    return round((time.monotonic() - t_nav) * 1000, 1), modal_shot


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
        "schemaVersion": 2,
        "target": target,
        "uiTestActionsRevision": PINNED_UI_ACTION_SHA,
        "connectWaitMs": connect_ms,
        "cli": probe_cli(cli_path),
        "screens": {},
        "storeConsoleTabs": {},
        "modals": {},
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

        # Wait up to 30s for the Mobile Release Kit window to appear and settle.
        app_win = None
        t_win_start = time.monotonic()
        for _ in range(60):
            app_win = find_app_window(client)
            if app_win and "Mobile Release Kit" in str(app_win.get("title") or ""):
                break
            time.sleep(0.5)
        report["windowDetectMs"] = round((time.monotonic() - t_win_start) * 1000, 1)
        report["initialWindow"] = app_win
        require(app_win is not None, f"mobile-release-kit-window-not-detected:{target}")

        if app_win.get("id"):
            call_cmd(client, "windows.focus", id=str(app_win["id"]))
            time.sleep(0.5)

        # Wait up to 20s for the WebView DOM to finish initial mount & first paint
        # so 00-launch captures the rendered Overview rather than an unmounted white frame.
        for _ in range(40):
            snap = call_cmd(client, "tree.snapshot", format="compact", limit=150)
            text = str(((snap.get("result") or {}).get("text") or "")) if snap.get("ok") else ""
            if "Overview" in text and ("Store Console" in text or "Project settings" in text):
                break
            time.sleep(0.5)
        time.sleep(0.8)

        # Capture initial launch state
        report["screens"]["00-launch"] = {
            "screenshot": capture_screen(client, evidence, f"{target}-00-launch"),
            "tree": capture_tree(client, evidence, f"{target}-00-launch"),
        }

        # Click inside the window content area once to guarantee webview keyboard focus
        if isinstance(app_win.get("bounds"), dict):
            b = app_win["bounds"]
            cx = int(b.get("x", 0) + b.get("width", 1200) * 0.5)
            cy = int(b.get("y", 0) + min(120, b.get("height", 800) * 0.15))
            call_cmd(client, "pointer.click", x=cx, y=cy)
            time.sleep(0.35)

        # Navigate across ALL 11 workspace screens via Quick Jump (Cmd/Ctrl+K -> type -> Return)
        route_hashes: set[str] = set()
        for idx, (slug, query) in enumerate(QUICK_JUMP_ROUTES, start=1):
            modal_target = (evidence, f"{target}-modal-quick-jump") if idx == 1 else None
            nav_ms, modal_shot = navigate_quick_jump(client, mod, query, capture_open_modal=modal_target)
            if modal_shot is not None:
                report["modals"]["quick-jump"] = modal_shot
            prefix = f"{target}-{idx:02d}-{slug}"
            shot = capture_screen(client, evidence, prefix)
            route_hashes.add(shot["sha256"])
            report["screens"][slug] = {
                "navMs": nav_ms,
                "screenshot": shot,
                "tree": capture_tree(client, evidence, prefix),
            }

            # While on Store Console, exercise Store Console tabs via native AX/UIA/AT-SPI if exposed
            if slug == "store-console":
                for tab_slug, tab_label in STORE_CONSOLE_TABS:
                    clicked, err = try_click_named_control(client, tab_label)
                    time.sleep(0.45)
                    report["storeConsoleTabs"][tab_slug] = {
                        "clicked": clicked,
                        "error": err,
                        "screenshot": capture_screen(client, evidence, f"{target}-store-console--{tab_slug}") if clicked else None,
                    }

        report["distinctPageScreenshots"] = len(route_hashes)
        require(
            len(route_hashes) >= 6,
            f"navigation-did-not-render-distinct-pages:got-{len(route_hashes)}-of-{len(QUICK_JUMP_ROUTES)}",
        )

        # Sidebar collapse / expand shortcut (Cmd/Ctrl+B): inspect actual state so
        # sidebar-collapsed always captures the collapsed icon rail (even on <=1120px screens).
        snap_before = call_cmd(client, "tree.snapshot", format="compact", limit=150)
        tree_text = str(((snap_before.get("result") or {}).get("text") or "")) if snap_before.get("ok") else ""
        started_collapsed = "Expand sidebar" in tree_text and "Collapse sidebar" not in tree_text
        if started_collapsed:
            report["screens"]["sidebar-collapsed"] = {
                "screenshot": capture_screen(client, evidence, f"{target}-sidebar-collapsed"),
            }
            require_cmd(client, "keyboard.press", keys=[mod, "b"])
            time.sleep(0.45)
            report["screens"]["sidebar-expanded"] = {
                "screenshot": capture_screen(client, evidence, f"{target}-sidebar-expanded"),
            }
            require_cmd(client, "keyboard.press", keys=[mod, "b"])
            time.sleep(0.4)
        else:
            require_cmd(client, "keyboard.press", keys=[mod, "b"])
            time.sleep(0.45)
            report["screens"]["sidebar-collapsed"] = {
                "screenshot": capture_screen(client, evidence, f"{target}-sidebar-collapsed"),
            }
            require_cmd(client, "keyboard.press", keys=[mod, "b"])
            time.sleep(0.4)

        # Dark theme via Quick Jump -> "Dark theme", then inspect 3 distinct dark screens
        navigate_quick_jump(client, mod, "Dark theme")
        report["themes"]["dark-overview"] = capture_screen(client, evidence, f"{target}-theme-dark-overview")
        navigate_quick_jump(client, mod, "Store Console")
        report["themes"]["dark-store-console"] = capture_screen(client, evidence, f"{target}-theme-dark-store-console")
        navigate_quick_jump(client, mod, "Project settings")
        report["themes"]["dark-project-settings"] = capture_screen(client, evidence, f"{target}-theme-dark-project-settings")

        # Return to Light theme + Overview for resize pass
        navigate_quick_jump(client, mod, "Light theme")
        navigate_quick_jump(client, mod, "Overview")

        # Window resizing across compact (920x640), default (1280x840), and wide (1440x900)
        if app_win.get("id"):
            wid = str(app_win["id"])
            screen_info = capabilities.get("screen") or {}
            screen_w = int(screen_info.get("width") or 1440)
            screen_h = int(screen_info.get("height") or 900)
            for label, w, h in (("compact-920x640", 920, 640), ("default-1280x840", 1280, 840), ("wide-1440x900", 1440, 900)):
                pos_x = 0 if w >= screen_w - 40 else 20
                pos_y = 0 if h >= screen_h - 60 else 40
                res = call_cmd(client, "windows.move_resize", id=wid, x=pos_x, y=pos_y, width=w, height=h)
                time.sleep(0.5)
                actual_win = find_app_window(client)
                report["resizes"][label] = {
                    "resizeOk": bool(res.get("ok")),
                    "requested": {"x": pos_x, "y": pos_y, "width": w, "height": h},
                    "actualBounds": actual_win.get("bounds") if isinstance(actual_win, dict) else None,
                    "clampedByDisplay": w > screen_w or h > screen_h,
                    "screenshot": capture_screen(client, evidence, f"{target}-size-{label}"),
                }

        report["passed"] = True
        (evidence / f"{target}-ui-audit-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            f"DESKTOP_3OS_UI_AUDIT_OK target={target} screens={len(report['screens'])} "
            f"distinctPages={report['distinctPageScreenshots']}"
        )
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
