#!/usr/bin/env python3
"""Survey an unpacked ios-on-linux artifact tree for Darwin/MacOSX SDK roots that
can satisfy desktop/native/macos-installed-native (headers + link stubs).
Usage: iol_sdk_survey.py <tree> <out.json>; prints the best root on stdout ('' if none)."""
import json, os, sys
from pathlib import Path

HEADERS = [
    "usr/include/stdint.h", "usr/include/pthread.h", "usr/include/sys/acl.h", "usr/include/sys/event.h",
    "usr/include/sys/vnode.h", "usr/include/sys/attr.h", "usr/include/sys/xattr.h", "usr/include/sys/mount.h",
    "usr/include/membership.h", "usr/include/bsm/libbsm.h", "usr/include/dispatch/dispatch.h",
    "usr/include/mach-o/dyld.h", "usr/include/Block.h", "usr/include/uuid/uuid.h",
    "usr/include/CommonCrypto/CommonDigest.h",
]
DARWIN_MARKERS = ["usr/include/TargetConditionals.h", "usr/include/mach/mach.h"]
FRAMEWORKS = {  # framework -> umbrella header MRK includes
    "CoreFoundation": "CoreFoundation.h", "Foundation": "Foundation.h", "Security": "Security.h",
    "AppKit": "AppKit.h", "ApplicationServices": "ApplicationServices.h", "ServiceManagement": "ServiceManagement.h",
}
EXTRA = ["System/Library/Frameworks/Security.framework/Headers/AuthSession.h"]
STUBS = ["usr/lib/libSystem.tbd", "usr/lib/libSystem.B.tbd", "usr/lib/libSystem.B.dylib", "usr/lib/libbsm.tbd", "usr/lib/libbsm.0.tbd"]


def score(root: Path) -> dict:
    present = {h: (root / h).is_file() for h in HEADERS}
    fw = {}
    for name, umbrella in FRAMEWORKS.items():
        d = root / "System/Library/Frameworks" / f"{name}.framework"
        fw[name] = {
            "headers": (d / "Headers" / umbrella).is_file(),
            "link_stub": (d / f"{name}.tbd").is_file() or (d / name).exists(),
        }
    extra = {e: (root / e).is_file() for e in EXTRA}
    stubs = {s: (root / s).exists() for s in STUBS}
    darwin = any((root / m).is_file() for m in DARWIN_MARKERS)
    n = sum(present.values()) + sum(v["headers"] for v in fw.values()) + sum(extra.values())
    missing = [h for h, ok in present.items() if not ok]
    missing += [f"{k}.framework/Headers/{FRAMEWORKS[k]}" for k, v in fw.items() if not v["headers"]]
    missing += [f"{k}.framework link stub" for k, v in fw.items() if not v["link_stub"]]
    missing += [e for e, ok in extra.items() if not ok]
    if not any(stubs.values()):
        missing.append("usr/lib/libSystem.tbd (libSystem link stub)")
    return {"root": str(root), "darwin": darwin, "missing": missing, "headers": present, "frameworks": fw, "extra": extra, "link_stubs": stubs,
            "satisfied": n, "required": len(HEADERS) + len(FRAMEWORKS) + len(EXTRA)}


def main() -> int:
    tree, out = Path(sys.argv[1]), Path(sys.argv[2])
    candidates = set()
    sdk_dirs = []
    umbrella_hits = {}
    for dirpath, dirnames, filenames in os.walk(tree, followlinks=False):
        p = Path(dirpath)
        if p.name.endswith(".sdk"):
            sdk_dirs.append(str(p)); candidates.add(p)
        if p.name == "include" and p.parent.name == "usr" and "stdint.h" in filenames:
            candidates.add(p.parent.parent)
        if p.name == "Headers" and p.parent.name.endswith(".framework"):
            fwname = p.parent.name[:-len(".framework")]
            if fwname in FRAMEWORKS and FRAMEWORKS[fwname] in filenames:
                umbrella_hits.setdefault(fwname, []).append(str(p))
                if p.parent.parent.name == "Frameworks":
                    candidates.add(p.parent.parent.parent.parent.parent)
    results = sorted((score(c) for c in candidates), key=lambda r: (-r["darwin"], -r["satisfied"]))
    report = {"tree": str(tree), "required_headers": HEADERS, "required_frameworks": sorted(FRAMEWORKS), "sdk_dirs": sorted(sdk_dirs)[:50], "framework_header_hits": umbrella_hits,
              "candidates": results[:10]}
    out.write_text(json.dumps(report, indent=2))
    best = results[0] if results else None
    print(best["root"] if best and best["darwin"] and best["headers"].get("usr/include/stdint.h") else "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
