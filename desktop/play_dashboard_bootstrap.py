"""Fixed isolated Play dashboard worker entry; no CLI/runtime fallback.

The native owner supplies the already-qualified core path, fixed auth mode and
bounded credential material over stdin. No renderer path, argv token, ambient
credential file, executable source or arbitrary URL selects authentication.

This worker is intentionally POSIX-only: RSA signing uses the platform OpenSSL
primitive with the key on `/dev/fd`, and the fixed runtime must provide SSL plus
a non-empty packaged/system trust store. The installed native profile is macOS;
debug development is admitted only on macOS/Linux.
"""
import os
import sys
import time


def main() -> int:
    started = time.monotonic()
    if (len(sys.argv) != 2 or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode or sys.version_info < (3, 11)
            or sys.platform not in {"linux", "darwin"} or not os.path.isabs(sys.argv[1])
            or not os.path.isabs(__file__)):
        return 78
    sys.path.insert(0, sys.argv[1])
    from mobile_release.play_dashboard_cli import main as run_worker
    return run_worker(started=started)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 78  # Never print private exceptions, tokens, keys or input.
    raise SystemExit(code)
