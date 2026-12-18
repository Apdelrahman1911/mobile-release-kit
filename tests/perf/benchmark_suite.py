"""Reproducible Phase 3 performance benchmark suite for Mobile Release Kit.

Measures real hot paths across Python runtime boot, project discovery, Git
context scanning, Mach-O zero-padding validation, ZIP central directory
inspection, Android AAB ZIP CRC integrity, and streaming SHA-256 hashing.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def _median_ms(fn, *, runs: int = 5, warmup: int = 1) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    return {
        "medianMs": round(statistics.median(samples), 2),
        "minMs": round(samples[0], 2),
        "maxMs": round(samples[-1], 2),
        "runs": runs,
    }


def bench_python_api_cold_boot() -> dict[str, float]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    cmd = [
        sys.executable, "-I", "-S", "-B", "-c",
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from mobile_release import api; "
        "res = api.execute('capabilities', {}); "
        "assert res['apiVersion'] == 1",
        str(ROOT / "src"),
    ]

    def run():
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)

    return _median_ms(run, runs=7, warmup=1)


def bench_discover_project() -> dict[str, float]:
    from mobile_release.discovery import discover_project

    with tempfile.TemporaryDirectory(prefix="mrk-bench-disc-") as tmp:
        repo = Path(tmp)
        # Realistic mobile repo layout + 12,000 ignored files in node_modules/Pods/build/.git
        (repo / "android/app").mkdir(parents=True)
        (repo / "android/settings.gradle.kts").write_text('rootProject.name = "BenchApp"\n')
        (repo / "android/app/build.gradle.kts").write_text(
            'android { defaultConfig { applicationId = "com.example.bench"; versionCode = 10; versionName = "1.0.10" } }\n'
        )
        (repo / "ios/BenchApp.xcodeproj").mkdir(parents=True)
        (repo / "ios/BenchApp.xcodeproj/project.pbxproj").write_text("// !$*UTF8*$!\n")
        for ignored_root, dirs, files_per_dir in (
            ("node_modules", 80, 100),   # 8,000 files
            ("ios/Pods", 25, 80),        # 2,000 files
            ("android/build", 20, 100),  # 2,000 files
        ):
            base = repo / ignored_root
            for d in range(dirs):
                sub = base / f"pkg_{d}"
                sub.mkdir(parents=True)
                for f in range(files_per_dir):
                    (sub / f"file_{f}.js").write_bytes(b"x")

        return _median_ms(lambda: discover_project(repo, include_git=False), runs=5, warmup=1)


def bench_git_context() -> dict[str, float]:
    from mobile_release.discovery import git_context

    with tempfile.TemporaryDirectory(prefix="mrk-bench-git-") as tmp:
        repo = Path(tmp)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "bench@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "MRK Bench"], check=True)
        (repo / "README.md").write_text("bench\n")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
        return _median_ms(lambda: git_context(repo), runs=7, warmup=1)


def bench_macho_zero_padding() -> dict[str, float]:
    from mobile_release.macho import _Reader
    from mobile_release.ios_artifacts import InspectionDeadline

    size = 8 * 1024 * 1024  # 8 MiB zero padding
    with tempfile.TemporaryFile() as f:
        f.write(b"\x00" * size)
        f.flush()
        fd = f.fileno()

        def run():
            reader = _Reader(fd, 0, size, InspectionDeadline())
            reader.zero(0, size)

        return _median_ms(run, runs=5, warmup=1)


def bench_zip_central_dir() -> dict[str, float]:
    from mobile_release.ios_artifacts import _zip_directory_bound, InspectionDeadline

    with tempfile.TemporaryDirectory(prefix="mrk-bench-zip-") as tmp:
        archive = Path(tmp) / "app.ipa"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for i in range(3000):
                zf.writestr(f"Payload/App.app/assets/item_{i:04d}.txt", f"payload-{i}")

        def run():
            count = _zip_directory_bound(archive, deadline=InspectionDeadline())
            assert count == 3000

        return _median_ms(run, runs=5, warmup=1)


def bench_aab_zip_integrity() -> dict[str, float]:
    from mobile_release.android_zip_integrity import inspect_zip_integrity

    with tempfile.TemporaryDirectory(prefix="mrk-bench-aab-") as tmp:
        archive = Path(tmp) / "app.aab"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for i in range(1200):
                zf.writestr(f"base/res/raw/asset_{i:04d}.bin", (f"asset-{i}-" * 32).encode())
        size = archive.stat().st_size

        def run():
            with archive.open("rb") as handle:
                res = inspect_zip_integrity(handle, archive_bytes=size, checkpoint=lambda: None)
                assert len(res.metadata.entries) == 1200

        return _median_ms(run, runs=5, warmup=1)


def bench_sha256_file() -> dict[str, float]:
    from mobile_release.provenance import sha256_file

    with tempfile.TemporaryDirectory(prefix="mrk-bench-sha-") as tmp:
        blob = Path(tmp) / "bundle.bin"
        chunk = os.urandom(1024 * 1024)
        with blob.open("wb") as f:
            for _ in range(64):  # 64 MiB
                f.write(chunk)

        return _median_ms(lambda: sha256_file(blob), runs=5, warmup=1)


def bench_capabilities_warm() -> dict[str, float]:
    from mobile_release import api
    return _median_ms(lambda: api.execute("capabilities", {}), runs=25, warmup=3)


def main() -> int:
    results = {
        "pythonApiColdBoot": bench_python_api_cold_boot(),
        "capabilitiesWarm": bench_capabilities_warm(),
        "discoverProject12kIgnored": bench_discover_project(),
        "gitContext": bench_git_context(),
        "machoZeroPadding8MiB": bench_macho_zero_padding(),
        "zipCentralDir3kEntries": bench_zip_central_dir(),
        "aabZipIntegrity1200Entries": bench_aab_zip_integrity(),
        "sha256File64MiB": bench_sha256_file(),
        "peakRssKiB": int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
    }
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
