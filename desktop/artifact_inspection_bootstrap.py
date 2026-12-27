"""Fixed isolated byte inspection entry; no build/signing/Store fallback."""
import os
import sys
import time


def main() -> int:
    started = time.monotonic()
    platform_ok = (
        sys.platform.startswith("linux")
        or sys.platform == "darwin"
        or (sys.platform == "win32" and getattr(os, "name", None) == "nt")
    )
    if (len(sys.argv) != 2 or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode or sys.version_info < (3, 11)
            or not platform_ok
            or not os.path.isabs(sys.argv[1])
            or not os.path.isabs(__file__)):
        return 78
    sys.path.insert(0, sys.argv[1])
    from mobile_release._desktop_artifact_inspection_engine import main as run_engine
    return run_engine(started=started)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 78
    raise SystemExit(code)
