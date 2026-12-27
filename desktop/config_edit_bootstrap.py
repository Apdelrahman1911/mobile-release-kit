"""Dedicated fixed main-thread edit bootstrap. No project imports or fallback."""
import os
import sys
import time


def main() -> int:
    started = time.monotonic()
    domain = "configuration" if len(sys.argv) == 2 else sys.argv[2] if len(sys.argv) == 3 else None
    platform_ok = (
        sys.platform in {"linux", "darwin"}
        or (sys.platform == "win32" and getattr(os, "name", None) == "nt")
        or (domain == "configuration" and sys.platform.startswith("linux"))
    )
    if (domain not in {"configuration", "github_workflows", "metadata_text", "release_version", "metadata_images", "project_initialization", "project_identity"}
            or len(sys.argv) == 3 and domain == "configuration"
            or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode or not os.path.isabs(sys.argv[1])
            or sys.version_info < (3, 11)
            or not platform_ok):
        return 78
    sys.path.insert(0, sys.argv[1])
    from mobile_release._desktop_edit_engine import main as run_engine
    return run_engine(started=started, domain=domain)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 78  # No traceback, private file content, argv or native path.
    raise SystemExit(code)
