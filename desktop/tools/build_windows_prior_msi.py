"""Build a genuine N-1 (major.minor.(patch-1)) predecessor Windows MSI for CI cross-version upgrade checks.

Used ONLY as a fallback in `windows-production-qualification.yml` when no unexpired
earlier-release Windows MSI artifact exists on `main`. Never uploaded as release media.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


def compute_prior_version(current_version: str) -> str:
    parts = [int(x) for x in current_version.strip().split(".")]
    if len(parts) != 3:
        raise ValueError(f"Expected 3-part semver, got {current_version!r}")
    major, minor, patch = parts
    if patch > 0:
        return f"{major}.{minor}.{patch - 1}"
    if minor > 0:
        return f"{major}.{minor - 1}.99"
    if major > 0:
        return f"{major - 1}.99.99"
    raise ValueError(f"Cannot compute a lower version than {current_version!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--current-build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    source = args.source.resolve()
    current_build = args.current_build.resolve()
    output = args.output.resolve()
    if output.exists():
        raise RuntimeError(f"Fresh output directory required: {output}")
    output.mkdir(parents=True)

    current_binding = json.loads((current_build / "binding.json").read_text(encoding="utf-8"))
    current_version = str(current_binding["version"])
    prior_version = compute_prior_version(current_version)

    prior_source = output / "source"
    prior_source.mkdir()
    for rel in sorted(current_binding["sourceFiles"].keys()):
        src_file = source / rel
        dst_file = prior_source / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)

    # Lower ONLY the desktop package/Tauri version metadata to N-1 so prepare_windows_msi.py
    # produces a genuine distinct ProductCode, ProductVersion, and MrkInstallerTransaction.dll.
    patched_files = ("desktop/package.json", "desktop/src-tauri/tauri.conf.json")
    prior_source_files = dict(current_binding["sourceFiles"])
    for rel in patched_files:
        path = prior_source / rel
        data = json.loads(path.read_text(encoding="utf-8"))
        data["version"] = prior_version
        raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
        path.write_bytes(raw)
        prior_source_files[rel] = hashlib.sha256(raw).hexdigest()

    prior_binding = dict(current_binding)
    prior_binding["version"] = prior_version
    prior_binding["sourceFiles"] = prior_source_files
    binding_bytes = (json.dumps(prior_binding, sort_keys=True, indent=2) + "\n").encode("utf-8")
    binding_path = output / "binding.json"
    binding_path.write_bytes(binding_bytes)
    binding_sha = hashlib.sha256(binding_bytes).hexdigest()

    msi_out = output / "msi"
    subprocess.run(
        [
            sys.executable,
            str(source / "desktop/tools/build_windows_transaction.py"),
            "--source",
            str(prior_source),
            "--inputs",
            str(current_build / "inputs"),
            "--binding",
            str(binding_path),
            "--binding-sha256",
            binding_sha,
            "--output",
            str(msi_out),
            "--compile",
        ],
        check=True,
    )

    shutil.copy2(binding_path, msi_out / "binding.json")
    (msi_out / "prior-meta.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "priorIsRepackagedCurrent": True,
                "priorVersion": prior_version,
                "currentVersion": current_version,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Built fallback N-1 MSI: MobileReleaseKit-{prior_version}-windows-x64.msi")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
