"""Fixed isolated App Store Connect dashboard entry; no CLI/environment fallback."""
import os
import sys
import time


def main() -> int:
    started = time.monotonic()  # Imports consume the same bounded worker run.
    if (len(sys.argv) != 2 or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode or sys.version_info < (3, 11)
            or sys.platform not in {"darwin", "linux", "win32"}
            or (sys.platform == "win32" and sys.maxsize != 2**63 - 1)
            or not os.path.isabs(sys.argv[1])
            or not os.path.isabs(__file__)):
        return 78
    sys.path.insert(0, sys.argv[1])  # The original installed owner's held core ZIP.
    from mobile_release._desktop_asc_dashboard_engine import main as run_engine
    return run_engine(started=started)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 78  # No provider output, key, account/path or traceback.
    raise SystemExit(code)
