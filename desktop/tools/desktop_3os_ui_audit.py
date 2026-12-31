"""Unified 3-OS native desktop UI audit observer using ui-test-actions v5.9.2 (local loopback).

Runs on macOS (macos_ax), Windows (windows_uia_worker), and Linux (linux_atspi_worker),
capturing launch timings, native accessibility trees, high-resolution screenshots across
ALL 11 workspace screens, Store Console tabs, Quick Jump modal, Light/Dark themes, sidebar
collapse, 3 window dimensions, and installed CLI capability telemetry. Fails closed if
window discovery, navigation, screenshot capture, or CLI verification fails.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

PINNED_UI_ACTION_SHA = "293b7f7bb77a01f71385c9ea00350a412f3999c2"  # v5.9.2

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

SIGNING_ACCOUNTS_TABS = [
    ("vault-storage", "Vault & Storage"),
    ("android", "Android"),
    ("apple", "Apple"),
    ("providers", "Providers"),
]

BUILD_RELEASE_TABS = [
    ("version-readiness", "Version & Readiness"),
    ("local-builds", "Local Builds"),
    ("store-release", "Store Release"),
    ("history", "History"),
]

FORBIDDEN_AX_TEXTS = (
    "Windows and other unsupported",
    "Windows is not supported",
    "Protected Android tools on this Mac",
    "Choose GitHub Actions or this Mac",
    "unavailable for this host profile",
    "unavailable on this host",
    "unavailable on this platform",
    "is unavailable in this desktop runtime profile",
    "Private input is currently unavailable",
)

FORBIDDEN_SIGNING_ACCOUNTS_AX_TEXTS = (
    "Storage closed",
)

_ALERT_ROLE_RE = re.compile(r"\balert\b|applicationalert", re.IGNORECASE)
_TEXT_FIELDS = ("name", "label", "text", "value", "title", "description", "help", "summary")
_GENERIC_CONTROL_LABELS = frozenset({"retry", "close", "cancel", "ok", "done"})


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
    """Attempt to locate and click a named button/tab via native AX/UIA/AT-SPI (ui-test-actions v5.9.2)."""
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


def _normalize_text(value: str) -> str:
    return " ".join(value.split()).strip()


def extract_tree_texts(tree: object) -> list[str]:
    """Extract all visible/accessible text strings from a captured AX/UIA/AT-SPI tree."""
    texts: list[str] = []
    if not isinstance(tree, dict):
        return texts
    raw_text = tree.get("text")
    if isinstance(raw_text, str) and raw_text.strip():
        texts.append(raw_text)
    nodes = tree.get("nodes")
    if isinstance(nodes, list):
        stack = list(nodes)
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            for key in _TEXT_FIELDS:
                val = node.get(key)
                if isinstance(val, str) and val.strip():
                    texts.append(val)
            children = node.get("children")
            if isinstance(children, list):
                stack.extend(children)
    return texts


def find_forbidden_ax_texts(tree: object, tree_name: str) -> list[dict[str, str]]:
    """Return any forbidden regression text matches found in a captured AX tree."""
    combined_lower = "\n".join(extract_tree_texts(tree)).lower()
    phrases = list(FORBIDDEN_AX_TEXTS)
    if "signing-accounts" in tree_name.lower():
        phrases.extend(FORBIDDEN_SIGNING_ACCOUNTS_AX_TEXTS)
    return [
        {"tree": tree_name, "forbiddenText": phrase}
        for phrase in phrases
        if phrase.lower() in combined_lower
    ]


def _is_alert_node(node: dict) -> bool:
    for key in ("role", "category", "aria_role", "subrole", "localized_control_type", "control_type"):
        val = node.get(key)
        if isinstance(val, str) and _ALERT_ROLE_RE.search(val):
            return True
    return False


def _node_own_fragments(node: dict) -> list[str]:
    seen: set[str] = set()
    fragments: list[str] = []
    for key in _TEXT_FIELDS:
        val = node.get(key)
        if isinstance(val, str):
            norm = _normalize_text(val)
            if norm and norm.lower() not in seen:
                seen.add(norm.lower())
                fragments.append(norm)
    return fragments


def find_duplicate_alerts(tree: object, tree_name: str) -> list[dict[str, object]]:
    """Detect duplicate alert AX nodes displaying identical error text on a screen."""
    if not isinstance(tree, dict):
        return []

    alerts: list[dict[str, object]] = []
    nodes = tree.get("nodes")
    if isinstance(nodes, list) and nodes:
        all_nodes: list[dict] = []
        id_to_node: dict[str, dict] = {}
        parent_map: dict[str, str] = {}
        children_map: dict[str, list[str]] = {}

        def register(node: dict, parent_key: str | None) -> None:
            raw_id = node.get("id")
            node_key = str(raw_id) if raw_id is not None else f"_obj_{id(node)}"
            if node_key in id_to_node:
                return
            id_to_node[node_key] = node
            all_nodes.append(node)
            explicit_parent = node.get("parent_id")
            effective_parent = str(explicit_parent) if explicit_parent is not None else parent_key
            if effective_parent is not None:
                parent_map[node_key] = effective_parent
                children_map.setdefault(effective_parent, []).append(node_key)
            children = node.get("children")
            if isinstance(children, list):
                for child in children:
                    if isinstance(child, dict):
                        register(child, node_key)

        for item in nodes:
            if isinstance(item, dict):
                register(item, None)

        alert_keys = {
            key for key, node in id_to_node.items()
            if _is_alert_node(node)
        }
        top_alert_keys: list[str] = []
        for key in alert_keys:
            ancestor = parent_map.get(key)
            has_alert_ancestor = False
            visited: set[str] = set()
            while ancestor is not None and ancestor not in visited:
                visited.add(ancestor)
                if ancestor in alert_keys:
                    has_alert_ancestor = True
                    break
                ancestor = parent_map.get(ancestor)
            if not has_alert_ancestor:
                top_alert_keys.append(key)

        for key in top_alert_keys:
            fragments: list[str] = []
            seen_lower: set[str] = set()
            queue = [key]
            visited_sub: set[str] = set()
            while queue:
                cur = queue.pop(0)
                if cur in visited_sub:
                    continue
                visited_sub.add(cur)
                cur_node = id_to_node.get(cur)
                if cur_node is not None:
                    for frag in _node_own_fragments(cur_node):
                        if frag.lower() not in seen_lower:
                            seen_lower.add(frag.lower())
                            fragments.append(frag)
                queue.extend(children_map.get(cur, ()))
            full_text = _normalize_text(" ".join(fragments))
            if full_text:
                alerts.append({"id": key, "fullText": full_text, "fragments": fragments})

    if not alerts and isinstance(tree.get("text"), str):
        for idx, line in enumerate(tree["text"].splitlines()):
            if not _ALERT_ROLE_RE.search(line):
                continue
            quoted = [_normalize_text(m) for m in re.findall(r'"([^"]+)"', line) if _normalize_text(m)]
            full_text = _normalize_text(" ".join(quoted))
            if full_text:
                alerts.append({"id": f"line-{idx}", "fullText": full_text, "fragments": quoted})

    duplicates: list[dict[str, object]] = []
    reported: set[tuple[str, str]] = set()
    for i in range(len(alerts)):
        left = alerts[i]
        left_full = str(left["fullText"]).lower()
        left_frags = {
            str(frag).lower(): str(frag)
            for frag in left["fragments"]
            if len(str(frag)) >= 4 and str(frag).lower() not in _GENERIC_CONTROL_LABELS
        }
        for j in range(i + 1, len(alerts)):
            right = alerts[j]
            right_full = str(right["fullText"]).lower()
            right_frags = {
                str(frag).lower(): str(frag)
                for frag in right["fragments"]
                if len(str(frag)) >= 4 and str(frag).lower() not in _GENERIC_CONTROL_LABELS
            }
            shared_text: str | None = None
            if len(left_full) >= 4 and left_full == right_full:
                shared_text = str(left["fullText"])
            elif len(left_full) >= 12 and left_full in right_frags:
                shared_text = str(left["fullText"])
            elif len(right_full) >= 12 and right_full in left_frags:
                shared_text = str(right["fullText"])
            else:
                common = [
                    text for key, text in left_frags.items()
                    if key in right_frags and len(key) >= 20
                ]
                if common:
                    shared_text = max(common, key=len)
            if shared_text is not None:
                pair_key = (str(left["id"]), str(right["id"]))
                if pair_key not in reported:
                    reported.add(pair_key)
                    duplicates.append({
                        "tree": tree_name,
                        "firstId": left["id"],
                        "secondId": right["id"],
                        "duplicateText": shared_text,
                    })
    return duplicates


def probe_windows_process_integrity(preferred_pid: int | None = None) -> dict[str, object]:
    """Query the running mobile-release-kit-desktop.exe token IL via Win32 GetTokenInformation."""
    pid_filter = int(preferred_pid) if isinstance(preferred_pid, int) and preferred_pid > 0 else 0
    ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class MrkAuditProcessIntegrity {{
  const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
  const uint TOKEN_QUERY = 0x0008;
  const int TokenElevation = 20;
  const int TokenIntegrityLevel = 25;

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool CloseHandle(IntPtr hObject);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool GetTokenInformation(
    IntPtr TokenHandle, int TokenInformationClass,
    IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

  [StructLayout(LayoutKind.Sequential)]
  struct SID_AND_ATTRIBUTES {{
    public IntPtr Sid;
    public uint Attributes;
  }}

  [StructLayout(LayoutKind.Sequential)]
  struct TOKEN_MANDATORY_LABEL {{
    public SID_AND_ATTRIBUTES Label;
  }}

  public sealed class Info {{
    public string Level;
    public uint Rid;
    public string RidHex;
    public bool Elevated;
  }}

  static string LevelFromRid(uint rid) {{
    if (rid < 0x1000) return "Untrusted";
    if (rid < 0x2000) return "Low";
    if (rid < 0x2100) return "Medium";
    if (rid < 0x3000) return "MediumPlus";
    if (rid < 0x4000) return "High";
    return "System";
  }}

  public static Info Query(int pid) {{
    IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
    if (hProc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess");
    IntPtr hToken = IntPtr.Zero;
    IntPtr ilBuf = IntPtr.Zero;
    IntPtr elevBuf = IntPtr.Zero;
    try {{
      if (!OpenProcessToken(hProc, TOKEN_QUERY, out hToken)) {{
        throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken");
      }}
      int needed = 0;
      GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, out needed);
      if (needed <= 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel,size)");
      ilBuf = Marshal.AllocHGlobal(needed);
      if (!GetTokenInformation(hToken, TokenIntegrityLevel, ilBuf, needed, out needed)) {{
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel)");
      }}
      var tml = (TOKEN_MANDATORY_LABEL)Marshal.PtrToStructure(ilBuf, typeof(TOKEN_MANDATORY_LABEL));
      if (tml.Label.Sid == IntPtr.Zero) throw new InvalidOperationException("missing-integrity-sid");
      IntPtr countPtr = GetSidSubAuthorityCount(tml.Label.Sid);
      if (countPtr == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSidSubAuthorityCount");
      byte subAuthCount = Marshal.ReadByte(countPtr);
      if (subAuthCount == 0) throw new InvalidOperationException("empty-integrity-sid");
      IntPtr ridPtr = GetSidSubAuthority(tml.Label.Sid, (uint)(subAuthCount - 1));
      if (ridPtr == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSidSubAuthority");
      uint rid = unchecked((uint)Marshal.ReadInt32(ridPtr));

      int elevLen = 4;
      elevBuf = Marshal.AllocHGlobal(elevLen);
      bool elevated = false;
      if (!GetTokenInformation(hToken, TokenElevation, elevBuf, elevLen, out elevLen)) {{
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenElevation)");
      }}
      elevated = Marshal.ReadInt32(elevBuf) != 0;

      return new Info {{
        Level = LevelFromRid(rid),
        Rid = rid,
        RidHex = string.Format("0x{{0:X4}}", rid),
        Elevated = elevated,
      }};
    }} finally {{
      if (elevBuf != IntPtr.Zero) Marshal.FreeHGlobal(elevBuf);
      if (ilBuf != IntPtr.Zero) Marshal.FreeHGlobal(ilBuf);
      if (hToken != IntPtr.Zero) CloseHandle(hToken);
      CloseHandle(hProc);
    }}
  }}
}}
'@

$preferredPid = {pid_filter}
$proc = $null
if ($preferredPid -gt 0) {{
  $proc = Get-Process -Id $preferredPid -ErrorAction SilentlyContinue
  if ($null -ne $proc -and $proc.ProcessName -ne 'mobile-release-kit-desktop') {{
    $proc = $null
  }}
}}
if ($null -eq $proc) {{
  $candidates = @(Get-Process -Name 'mobile-release-kit-desktop' -ErrorAction SilentlyContinue)
  $proc = $candidates | Where-Object {{ $_.MainWindowHandle -ne [IntPtr]::Zero }} | Select-Object -First 1
  if ($null -eq $proc) {{ $proc = $candidates | Select-Object -First 1 }}
}}
if ($null -eq $proc) {{
  throw 'mobile-release-kit-desktop.exe process not found'
}}
$info = [MrkAuditProcessIntegrity]::Query($proc.Id)
[PSCustomObject]@{{
  ok = $true
  pid = $proc.Id
  processName = $proc.ProcessName
  integrityLevel = $info.Level
  integrityRid = [int]$info.Rid
  integrityRidHex = $info.RidHex
  elevated = [bool]$info.Elevated
}} | ConvertTo-Json -Compress
"""
    ps_exe = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
    encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    try:
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if proc.returncode != 0:
        return {
            "ok": False,
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }
    try:
        parsed = json.loads(proc.stdout.strip())
        if isinstance(parsed, dict):
            return parsed
        return {"ok": False, "error": f"unexpected-json:{proc.stdout.strip()[:200]}"}
    except Exception as exc:
        return {"ok": False, "error": f"invalid-json:{exc}:{proc.stdout.strip()[:200]}"}


def _run_cli_probe(argv: list[str]) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    return proc, elapsed_ms


def _parse_json_object(raw: str, label: str) -> dict[str, object]:
    try:
        parsed = json.loads(raw)
    except Exception as exc:
        raise RuntimeError(f"cli-{label}-invalid-json:{exc}:{raw.strip()[:200]}") from exc
    require(isinstance(parsed, dict), f"cli-{label}-json-not-object:{type(parsed).__name__}")
    return parsed


def probe_cli(cli_path: Path | None) -> dict:
    if cli_path is None:
        return {"checked": False, "reason": "cli-not-provided"}
    require(cli_path.is_file(), f"cli-missing:{cli_path}")
    out: dict[str, object] = {"checked": True, "path": str(cli_path)}

    # 1. mrk --version
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "--version"])
    out["version"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "stdoutHead": proc.stdout.strip()[:400],
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(proc.returncode == 0, f"cli-version-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    require("mrk" in proc.stdout.lower(), f"cli-version-missing-mrk:{proc.stdout.strip()[:200]}")

    # 2. mrk --help
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "--help"])
    required_help_tokens = ("--version", "capabilities", "remove-data", "store-prepare", "store-start")
    missing_help = [token for token in required_help_tokens if token not in proc.stdout]
    out["help"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "stdoutBytes": len(proc.stdout.encode("utf-8")),
        "missingTokens": missing_help,
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(proc.returncode == 0, f"cli-help-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    require(not missing_help, f"cli-help-missing-tokens:{','.join(missing_help)}")

    # 3. mrk capabilities (human-readable)
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "capabilities"])
    out["capabilities"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "stdoutHead": proc.stdout.strip()[:400],
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(proc.returncode == 0, f"cli-capabilities-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    require(bool(proc.stdout.strip()), "cli-capabilities-empty")

    # 4. mrk capabilities --json
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "capabilities", "--json"])
    require(proc.returncode == 0, f"cli-capabilities-json-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    caps = _parse_json_object(proc.stdout, "capabilities-json")
    proto_ver = caps.get("protocolVersion")
    read_commands = [
        item["command"]
        for item in (caps.get("commands") if isinstance(caps.get("commands"), list) else [])
        if isinstance(item, dict) and isinstance(item.get("command"), str)
    ]
    store_obj = caps.get("store") if isinstance(caps.get("store"), dict) else {}
    store_commands = [
        cmd
        for cmd in (store_obj.get("commands") if isinstance(store_obj.get("commands"), list) else [])
        if isinstance(cmd, str)
    ]
    out["capabilitiesJson"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "protocolVersion": proto_ver,
        "scope": caps.get("scope"),
        "readCommands": read_commands,
        "storeCommands": store_commands,
        "localBuildPlatforms": caps.get("localBuildPlatforms"),
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(proto_ver == 1, f"cli-capabilities-json-unexpected-version:{proto_ver!r}")
    missing_read = [cmd for cmd in ("status", "projects") if cmd not in read_commands]
    require(not missing_read, f"cli-capabilities-json-missing-read-commands:{','.join(missing_read)}")
    missing_store = [cmd for cmd in ("store-prepare", "store-start") if cmd not in store_commands]
    require(not missing_store, f"cli-capabilities-json-missing-store-commands:{','.join(missing_store)}")

    # 5. mrk status --json (Desktop IPC read access is off by default -> exit 0, 3, or 4 with versioned JSON)
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "status", "--json"])
    status_data = _parse_json_object(proc.stdout, "status-json")
    out["statusJson"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "version": status_data.get("version"),
        "ok": status_data.get("ok"),
        "error": status_data.get("error"),
        "stdoutHead": proc.stdout.strip()[:400],
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(status_data.get("version") == 1, f"cli-status-json-unexpected-version:{status_data.get('version')!r}")
    require(
        proc.returncode in (0, 3, 4),
        f"cli-status-json-unexpected-exit:{proc.returncode}:{proc.stdout.strip()[:200]}",
    )
    if proc.returncode == 0:
        require(isinstance(status_data.get("response"), dict), "cli-status-json-missing-response")
    else:
        require(
            status_data.get("ok") is False
            and status_data.get("error") in ("unavailable", "access_denied", "expired"),
            f"cli-status-json-unexpected-error:{status_data!r}",
        )

    # 6. mrk remove-data --json (non-destructive dry-run preview without --confirm)
    proc, elapsed_ms = _run_cli_probe([str(cli_path), "remove-data", "--json"])
    require(proc.returncode == 0, f"cli-remove-data-failed:{proc.returncode}:{proc.stderr.strip()[:200]}")
    rd = _parse_json_object(proc.stdout, "remove-data-json")
    present_list = rd.get("present")
    removed_list = rd.get("removed")
    home_raw = os.environ.get("USERPROFILE") if os.name == "nt" else os.environ.get("HOME")
    missing_after_preview: list[str] = []
    if home_raw and isinstance(present_list, list):
        home_dir = Path(home_raw)
        for rel in present_list:
            if not isinstance(rel, str) or rel.endswith(".lock"):
                continue
            target_path = Path(rel) if Path(rel).is_absolute() else home_dir / rel
            if not target_path.exists():
                missing_after_preview.append(rel)
    out["removeDataPreview"] = {
        "returncode": proc.returncode,
        "elapsedMs": elapsed_ms,
        "mode": rd.get("mode"),
        "status": rd.get("status"),
        "credentialStore": rd.get("credentialStore"),
        "presentCount": len(present_list) if isinstance(present_list, list) else None,
        "removed": removed_list,
        "credentialsChecked": rd.get("credentialsChecked"),
        "missingAfterPreview": missing_after_preview,
        "stderrHead": proc.stderr.strip()[:200],
    }
    require(rd.get("mode") == "dry-run", f"cli-remove-data-unexpected-mode:{rd.get('mode')!r}")
    require(rd.get("status") == "complete", f"cli-remove-data-unexpected-status:{rd.get('status')!r}")
    require(removed_list == [], f"cli-remove-data-removed-nonempty:{removed_list!r}")
    require(rd.get("credentialsChecked") is False, f"cli-remove-data-checked-credentials:{rd.get('credentialsChecked')!r}")
    require(isinstance(present_list, list), f"cli-remove-data-present-invalid:{present_list!r}")
    require(not missing_after_preview, f"cli-remove-data-deleted-files:{missing_after_preview!r}")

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
        "signingAccountsTabs": {},
        "buildReleaseTabs": {},
        "modals": {},
        "resizes": {},
        "themes": {},
        "axAssertions": {},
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

        if target == "windows":
            raw_pid = app_win.get("pid") if isinstance(app_win, dict) else None
            preferred_pid = int(str(raw_pid)) if raw_pid is not None and str(raw_pid).isdigit() else None
            il_info = probe_windows_process_integrity(preferred_pid)
            report["processIntegrityLevel"] = il_info.get("integrityLevel")
            report["processIntegrityDetails"] = il_info
            require(
                il_info.get("ok") is True,
                f"windows-process-integrity-query-failed:{il_info.get('error')}",
            )
            rid = il_info.get("integrityRid")
            require(
                not il_info.get("elevated") and isinstance(rid, int) and rid < 0x3000,
                "windows-process-elevated-or-high-il:"
                f"level={il_info.get('integrityLevel')},"
                f"rid={il_info.get('integrityRidHex')},"
                f"elevated={il_info.get('elevated')}",
            )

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
                    time.sleep(0.7 if tab_slug == "app-store" else 0.45)
                    tab_prefix = f"{target}-store-console--{tab_slug}"
                    report["storeConsoleTabs"][tab_slug] = {
                        "clicked": clicked,
                        "error": err,
                        "screenshot": capture_screen(client, evidence, tab_prefix) if clicked else None,
                        "tree": capture_tree(client, evidence, tab_prefix) if clicked else None,
                    }

            if slug == "signing-accounts":
                for tab_slug, tab_label in SIGNING_ACCOUNTS_TABS:
                    clicked, err = try_click_named_control(client, tab_label)
                    time.sleep(0.45)
                    tab_prefix = f"{target}-signing-accounts--{tab_slug}"
                    report["signingAccountsTabs"][tab_slug] = {
                        "clicked": clicked,
                        "error": err,
                        "screenshot": capture_screen(client, evidence, tab_prefix) if clicked else None,
                        "tree": capture_tree(client, evidence, tab_prefix) if clicked else None,
                    }

            if slug == "build-release":
                for tab_slug, tab_label in BUILD_RELEASE_TABS:
                    clicked, err = try_click_named_control(client, tab_label)
                    time.sleep(0.45)
                    tab_prefix = f"{target}-build-release--{tab_slug}"
                    report["buildReleaseTabs"][tab_slug] = {
                        "clicked": clicked,
                        "error": err,
                        "screenshot": capture_screen(client, evidence, tab_prefix) if clicked else None,
                        "tree": capture_tree(client, evidence, tab_prefix) if clicked else None,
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
                # On Linux X11 (Openbox), a decorated window receives a ~40px titlebar frame;
                # clamp requested client height so the bottom edge stays visible on 1440x900 Xvfb.
                req_h = min(h, max(480, screen_h - 48)) if target == "linux" else h
                pos_x = 0 if w >= screen_w - 40 else 20
                pos_y = 0 if req_h >= screen_h - 60 else 40
                res = call_cmd(client, "windows.move_resize", id=wid, x=pos_x, y=pos_y, width=w, height=req_h)
                time.sleep(0.5)
                actual_win = find_app_window(client)
                report["resizes"][label] = {
                    "resizeOk": bool(res.get("ok")),
                    "requested": {"x": pos_x, "y": pos_y, "width": w, "height": req_h},
                    "actualBounds": actual_win.get("bounds") if isinstance(actual_win, dict) else None,
                    "clampedByDisplay": w > screen_w or req_h > screen_h,
                    "screenshot": capture_screen(client, evidence, f"{target}-size-{label}"),
                }

        checked_trees: list[str] = []
        forbidden_matches: list[dict[str, str]] = []
        duplicate_alerts: list[dict[str, object]] = []
        for tree_path in sorted(evidence.glob("*-tree.json")):
            checked_trees.append(tree_path.name)
            tree_data = json.loads(tree_path.read_text(encoding="utf-8"))
            forbidden_matches.extend(find_forbidden_ax_texts(tree_data, tree_path.name))
            if "store-console--app-store" in tree_path.name or tree_path.name.endswith("-store-console-tree.json"):
                duplicate_alerts.extend(find_duplicate_alerts(tree_data, tree_path.name))
        report["axAssertions"] = {
            "checkedTreeFiles": checked_trees,
            "forbiddenMatches": forbidden_matches,
            "duplicateAlerts": duplicate_alerts,
        }
        require(
            len(checked_trees) >= len(QUICK_JUMP_ROUTES),
            f"insufficient-ax-trees-captured:got-{len(checked_trees)}",
        )
        require(
            not forbidden_matches,
            "forbidden-ax-regression-text:" + json.dumps(forbidden_matches, ensure_ascii=True),
        )
        require(
            not duplicate_alerts,
            "duplicate-alert-on-store-console:" + json.dumps(duplicate_alerts, ensure_ascii=True),
        )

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
