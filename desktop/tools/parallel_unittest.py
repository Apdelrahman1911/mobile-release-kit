#!/usr/bin/env python3
"""Run explicit unittest targets in parallel isolated Python subprocesses.

Each target executes in its own fresh `python -B -m unittest <target>` process,
preserving per-module isolation while saturating multi-core CI runners.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import subprocess
import sys
import time


def _run_target(target: str) -> tuple[str, int, float, str]:
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", target],
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - started
    output = (proc.stdout or "") + (proc.stderr or "")
    return target, proc.returncode, elapsed, output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, min(4, os.cpu_count() or 1)),
        help="Maximum concurrent unittest subprocesses (default: min(4, cpu_count)).",
    )
    parser.add_argument("targets", nargs="+", help="Unittest module or test targets.")
    args = parser.parse_args(argv)

    workers = max(1, min(args.workers, len(args.targets)))
    wall_start = time.monotonic()
    failures: list[tuple[str, int, float, str]] = []
    timings: list[tuple[float, str]] = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_run_target, target): target for target in args.targets}
        for future in as_completed(futures):
            target, code, elapsed, output = future.result()
            timings.append((elapsed, target))
            status = "PASS" if code == 0 else f"FAIL({code})"
            print(f"[{status}] {elapsed:6.2f}s  {target}", flush=True)
            if code != 0:
                failures.append((target, code, elapsed, output))

    wall_elapsed = time.monotonic() - wall_start
    timings.sort(reverse=True)
    top = ", ".join(f"{name}={sec:.1f}s" for sec, name in timings[:5])
    print(
        f"Ran {len(args.targets)} unittest target(s) with {workers} workers in "
        f"{wall_elapsed:.2f}s wall (slowest: {top})",
        flush=True,
    )

    if failures:
        for target, code, elapsed, output in failures:
            print(f"\n=== FAILURE: {target} (exit {code}, {elapsed:.2f}s) ===", file=sys.stderr)
            print(output, file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
