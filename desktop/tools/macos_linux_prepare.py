#!/usr/bin/env python3
"""ubuntu-24.04 route for the DATA-only preparation phases of the macOS release.

The signing helper (``macos_android_helper_package.py``) fixes the macOS runner's
checkout and temporary-directory paths as module constants and admits only
macOS runners. Its DATA phases (GitHub tool selection and projection of the
already-signed tool capsules) neither execute nor sign anything. This route
loads the unchanged helper source with only those two path constants set to the
ubuntu runner's paths, performs its own route admission for the Linux
workflow, and then calls the helper's own selection and projection functions,
so every byte, receipt and signature-anchor check is the original one.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "desktop/tools"
TARGET = "aarch64-apple-darwin"
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
REPOSITORY = "Apdelrahman1911/mobile-release-kit"
WORKFLOW = REPOSITORY + "/.github/workflows/macos-release-linux.yml@"
REFS = ("refs/heads/main", "refs/heads/release/macos-on-linux")
MAC_CHECKOUT = 'CHECKOUT = Path("/Users/runner/work/mobile-release-kit/mobile-release-kit")'
MAC_WORK_PARENT = 'WORK_PARENT = Path("/Users/runner/work/_temp")'


class Refused(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise Refused(code)


def admit():
    env = os.environ
    need(sys.platform == "linux" and os.getuid() != 0, "linux-route-platform")
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and env.get("RUNNER_OS") == "Linux" and env.get("GITHUB_REPOSITORY") == REPOSITORY
         and env.get("GITHUB_REF") in REFS and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW + env.get("GITHUB_REF", "")
         and Path(env.get("GITHUB_WORKSPACE", "")).resolve() == ROOT, "linux-route-context")
    need(re.fullmatch(r"[0-9a-f]{40}", env.get("GITHUB_SHA", "")) is not None, "linux-route-source")


def load(name, filename, replacements=()):
    path = TOOLS / filename
    source = path.read_text(encoding="utf-8")
    for old, new in replacements:
        need(source.count(old) == 1, "linux-route-constant:" + filename)
        source = source.replace(old, new)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader=None, origin=str(path)))
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def helper():
    work_parent = Path(os.environ["RUNNER_TEMP"]).resolve()
    return load("_mrk_linux_route_helper", "macos_android_helper_package.py", (
        (MAC_CHECKOUT, "CHECKOUT = Path(" + repr(str(ROOT)) + ")"),
        (MAC_WORK_PARENT, "WORK_PARENT = Path(" + repr(str(work_parent)) + ")"),
    ))


def emit(module, value):
    body = module.tool_canonical(value) + b"\n"
    need(len(body) <= module.TOOL_RECEIPT_LIMIT, "tool-selection-output-bound")
    sys.stdout.write(body.decode("ascii"))
    sys.stdout.flush()


def stager_main(argv):
    """Run the unchanged stager command; on refusal also print its fixed refusal code."""
    stager = load("_mrk_linux_route_stager_cli", "stage_macos_installed.py")
    try:
        return stager.main(argv) or 0
    except stager.Refused as error:
        print("MRK_LINUX_STAGER_REFUSED=" + "/".join(str(item) for item in error.args), file=sys.stderr)
        return 1
    except SystemExit as exit_:
        cause = exit_.__context__
        if isinstance(cause, stager.Refused):
            print("MRK_LINUX_STAGER_REFUSED=" + "/".join(str(item) for item in cause.args), file=sys.stderr)
        return exit_.code if isinstance(exit_.code, int) else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["stager"]:
        return stager_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p_sel = sub.add_parser("select-github-tools-signed")
    p_sel.add_argument("--target", choices=TARGETS, default=TARGET)
    sub.add_parser("stager", help="unchanged stage_macos_installed.py command, printing its refusal code on refusal")
    p = sub.add_parser("project-tool")
    p.add_argument("purpose", choices=("history-provider", "github-seal"))
    p.add_argument("--target", choices=TARGETS, default=TARGET)
    args = parser.parse_args(argv)
    admit()
    module = helper()
    stager = module.load_data(ROOT, "stage_macos_installed.py", "_mrk_linux_route_stager")
    target = args.target
    if args.command == "select-github-tools-signed":
        selected, _ = module.tool_selected(stager, target)
        emit(module, {"schemaVersion": 1, "target": target, "tools": selected, "nativeAuthority": False})
    else:
        emit(module, module.tool_project_signed(stager, args.purpose, target, os.environ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
