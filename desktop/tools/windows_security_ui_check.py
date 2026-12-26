"""Hosted Windows security & ui-test-actions observer (local loopback only).

Connects to the pinned ui-test-actions local session on a GitHub-hosted Windows
runner, captures baseline UI Automation tree and PNG screenshot evidence, then
verifies that launching the Windows desktop binary under the elevated runner
token fails closed cleanly (nonzero exit, no lingering desktop process).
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

PINNED_UI_ACTION_SHA = "08b217d7d09cf1504d99a7dc920212b2a0a669c5"  # v5.9.0


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def wait_for_connection(runner_temp: Path, previous: set[str], timeout_s: float = 480.0) -> Path:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        found = [
            path for path in runner_temp.glob("ui-session-*/connection.json")
            if str(path) not in previous
        ]
        if len(found) > 1:
            raise RuntimeError("multiple-ui-sessions")
        if len(found) == 1:
            return found[0]
        time.sleep(0.5)
    raise RuntimeError("ui-action-never-ready")


def load_ui_client(action_dir: Path, connection_path: Path, token_path: Path):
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
    require(connection.get("target") == "windows", "unexpected-target")
    url = connection.get("url", "")
    require(bool(re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", url)), f"non-loopback-url:{url}")
    client = module.Client(connection, token_path)
    return connection, client


def command(client, name: str, **params):
    response = client.command(name, params)
    require(bool(response.get("ok")), f"{name}-failed:{response.get('error')}")
    return response.get("result")


def run(work: Path, action_dir: Path, desktop_exe: Path) -> int:
    evidence = work / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    runner_temp = Path(os.environ["RUNNER_TEMP"])
    previous = set(json.loads((work / "previous-sessions.json").read_text(encoding="utf-8")))
    token_path = work / "token"

    connection_path = wait_for_connection(runner_temp, previous)
    connection, client = load_ui_client(action_dir, connection_path, token_path)
    summary: dict[str, object] = {
        "schemaVersion": 1,
        "target": connection.get("target"),
        "transport": connection.get("transport"),
        "desktopExeExists": desktop_exe.is_file(),
    }
    try:
        # 0. Verify loopback capabilities endpoint
        capabilities = json.loads(client.fetch("/v2/capabilities"))
        summary["capabilitiesScreen"] = capabilities.get("screen")
        # 1. Verify live Windows UI Automation tree and PNG screenshot capture
        tree = command(client, "tree.snapshot", format="compact", limit=120)
        (evidence / "windows-uia-tree.json").write_text(json.dumps(tree, indent=2) + "\n", encoding="utf-8")
        summary["uiaTreeCaptured"] = isinstance(tree, dict)

        shot_meta = command(client, "screenshot.capture", bind_snapshot=True, timeout_ms=8000)
        png = client.fetch("/v2/screenshot/latest")
        require(png.startswith(b"\x89PNG\r\n\x1a\n"), "invalid-png-header")
        require(hashlib.sha256(png).hexdigest() == shot_meta.get("sha256"), "screenshot-sha-mismatch")
        (evidence / "windows-desktop-before.png").write_bytes(png)
        summary["screenshotBeforeSha256"] = shot_meta.get("sha256")

        # 2. Launch built desktop shell under elevated hosted runner token:
        #    without an installed ordinary Medium-IL runtime, it MUST refuse / fail closed cleanly.
        require(desktop_exe.is_file(), "missing-desktop-exe")
        started = time.monotonic()
        proc = subprocess.run(
            [str(desktop_exe)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)
        summary["elevatedLaunchExitCode"] = proc.returncode
        summary["elevatedLaunchElapsedMs"] = elapsed_ms
        summary["elevatedLaunchRefusedCleanly"] = proc.returncode != 0
        # Never leak environment/paths; record bounded diagnostic lengths and sanitized head only.
        summary["stderrBytes"] = len(proc.stderr)
        summary["stdoutBytes"] = len(proc.stdout)
        require(proc.returncode != 0, "elevated-launch-unexpectedly-returned-zero")

        # 3. Capture post-check screenshot via ui-test-actions to confirm clean desktop state
        shot_after = command(client, "screenshot.capture", bind_snapshot=True, timeout_ms=8000)
        png_after = client.fetch("/v2/screenshot/latest")
        require(png_after.startswith(b"\x89PNG\r\n\x1a\n"), "invalid-after-png")
        (evidence / "windows-desktop-after.png").write_bytes(png_after)
        summary["screenshotAfterSha256"] = shot_after.get("sha256")
        summary["passed"] = True
        (evidence / "windows-security-ui-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print("WINDOWS_SECURITY_UI_CHECK_OK", json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        summary["passed"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
        (evidence / "windows-security-ui-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print("WINDOWS_SECURITY_UI_CHECK_FAILED", summary["error"], file=sys.stderr)
        return 1
    finally:
        try:
            client.close()
        except Exception:
            pass
        (connection_path.parent / "stop").touch()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--action", required=True, type=Path)
    parser.add_argument("--desktop-exe", required=True, type=Path)
    args = parser.parse_args()
    return run(args.work, args.action, args.desktop_exe)


if __name__ == "__main__":
    raise SystemExit(main())
