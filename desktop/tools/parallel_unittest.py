#!/usr/bin/env python3
"""Run explicit unittest targets in parallel isolated Python subprocesses.

Each target (or shard) executes in its own fresh `python -B -m unittest ...`
process with an isolated per-worker `TMPDIR` pre-created under a fixed parent
directory. Pre-creating worker temp slots avoids mutating `/tmp` (or any shared
ancestor directory) while tests run, preserving strict ancestor-metadata checks
such as `stage_macos_installed.py`'s `ancestor-changed` invariant.

Passing `--shard MODULE:N` discovers the test methods of `MODULE` and splits
them round-robin into `N` balanced subprocess invocations so a single slow
module does not bottleneck multi-core CI runners without paying one-process-
per-method startup overhead.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


def _expand_test_methods(module_name: str) -> list[str]:
    suite = unittest.defaultTestLoader.loadTestsFromName(module_name)
    methods: list[str] = []

    def walk(node: unittest.TestSuite | unittest.TestCase) -> None:
        if isinstance(node, unittest.TestSuite):
            for child in node:
                walk(child)
        else:
            methods.append(node.id())

    walk(suite)
    if not methods:
        raise ValueError(f"No unittest methods discovered for --shard target {module_name!r}")
    return sorted(methods)


def _parse_shard_spec(spec: str) -> tuple[str, int]:
    if ":" not in spec:
        raise ValueError(f"Invalid --shard value {spec!r}; expected MODULE:N (e.g. test_foo:3)")
    module_name, raw_count = spec.rsplit(":", 1)
    count = int(raw_count)
    if not module_name or count < 2:
        raise ValueError(f"Invalid --shard value {spec!r}; N must be >= 2")
    return module_name, count


def _build_jobs(targets: list[str], shard_specs: list[str]) -> list[tuple[str, list[str]]]:
    shard_map: dict[str, int] = {}
    for spec in shard_specs:
        mod, count = _parse_shard_spec(spec)
        shard_map[mod] = count

    sharded_jobs: list[tuple[str, list[str]]] = []
    regular_jobs: list[tuple[str, list[str]]] = []

    for target in targets:
        if target in shard_map:
            count = shard_map[target]
            methods = _expand_test_methods(target)
            buckets = [methods[i::count] for i in range(count)]
            non_empty = [b for b in buckets if b]
            total = len(non_empty)
            for idx, bucket in enumerate(non_empty, start=1):
                sharded_jobs.append((f"{target}[{idx}/{total}]", bucket))
        else:
            regular_jobs.append((target, [target]))

    # Schedule sharded (longest) work first so tail latency stays balanced.
    return sharded_jobs + regular_jobs


def _run_job(
    label: str,
    unittest_args: list[str],
    slot_pool: queue.Queue[str],
) -> tuple[str, int, float, str]:
    slot_dir = slot_pool.get()
    try:
        env = os.environ.copy()
        env["TMPDIR"] = slot_dir
        env["TEMP"] = slot_dir
        env["TMP"] = slot_dir
        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", *unittest_args],
            capture_output=True,
            text=True,
            env=env,
        )
        elapsed = time.monotonic() - started
        output = (proc.stdout or "") + (proc.stderr or "")
        return label, proc.returncode, elapsed, output
    finally:
        slot_pool.put(slot_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, min(4, os.cpu_count() or 1)),
        help="Maximum concurrent unittest subprocesses (default: min(4, cpu_count)).",
    )
    parser.add_argument(
        "--shard",
        action="append",
        default=[],
        metavar="MODULE:N",
        help="Split MODULE's discovered test methods into N balanced subprocesses.",
    )
    parser.add_argument("targets", nargs="+", help="Unittest module or test targets.")
    args = parser.parse_args(argv)

    jobs = _build_jobs(args.targets, args.shard)
    workers = max(1, min(args.workers, len(jobs)))

    # Pre-create one isolated temp directory per worker slot before spawning
    # any subprocesses so workers never mutate `/tmp` or shared ancestors.
    base_tmp = tempfile.mkdtemp(prefix="mrk-par-unit-")
    slot_pool: queue.Queue[str] = queue.Queue()
    for idx in range(workers):
        slot_dir = os.path.join(base_tmp, f"w{idx}")
        os.makedirs(slot_dir, mode=0o700)
        slot_pool.put(slot_dir)

    wall_start = time.monotonic()
    failures: list[tuple[str, int, float, str]] = []
    timings: list[tuple[float, str]] = []

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_run_job, label, unittest_args, slot_pool): label
                for label, unittest_args in jobs
            }
            for future in as_completed(futures):
                label, code, elapsed, output = future.result()
                timings.append((elapsed, label))
                status = "PASS" if code == 0 else f"FAIL({code})"
                print(f"[{status}] {elapsed:6.2f}s  {label}", flush=True)
                if code != 0:
                    failures.append((label, code, elapsed, output))
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)

    wall_elapsed = time.monotonic() - wall_start
    timings.sort(reverse=True)
    top = ", ".join(f"{name}={sec:.1f}s" for sec, name in timings[:5])
    print(
        f"Ran {len(jobs)} unittest job(s) with {workers} workers in "
        f"{wall_elapsed:.2f}s wall (slowest: {top})",
        flush=True,
    )

    if failures:
        for label, code, elapsed, output in failures:
            print(f"\n=== FAILURE: {label} (exit {code}, {elapsed:.2f}s) ===", file=sys.stderr)
            print(output, file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
