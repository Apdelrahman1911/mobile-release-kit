"""Build a Fedora/RHEL x86_64 RPM package from the verified staged Linux payload (#75)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_package_metadata as metadata

ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stage_from_deb(deb_path: Path, stage_root: Path) -> None:
    stage_root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["dpkg-deb", "-x", str(deb_path), str(stage_root)], check=True, timeout=120)
    license_src = ROOT / "LICENSE"
    if not license_src.is_file():
        raise FileNotFoundError(f"Repository LICENSE not found at {license_src}")
    shutil.copy2(license_src, stage_root / "LICENSE")
    # Verify required payload members exist before calling rpmbuild.
    required = [
        "usr/bin/mobile-release-kit-desktop",
        "usr/bin/mrk",
        "usr/lib/mobile-release-kit",
        "usr/share/applications/mobile-release-kit.desktop",
        "usr/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg",
        "usr/share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml",
        "usr/share/doc/mobile-release-kit",
        "LICENSE",
    ]
    for rel in required:
        if not (stage_root / rel).exists():
            raise FileNotFoundError(f"Missing required payload entry for RPM: {rel}")


def build_rpm(deb_path: Path, output_dir: Path, *, source_commit: str = "", source_tree: str = "") -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    version = metadata.desktop_version()
    spec_text = metadata.rpm_spec()
    with tempfile.TemporaryDirectory(prefix="mrk-rpm-") as tmp_str:
        tmp = Path(tmp_str)
        stage_root = tmp / "stage"
        topdir = tmp / "rpmbuild"
        for sub in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (topdir / sub).mkdir(parents=True, exist_ok=True)
        stage_from_deb(deb_path, stage_root)
        spec_file = topdir / "SPECS" / f"{metadata.PACKAGE}.spec"
        spec_file.write_text(spec_text, encoding="utf-8")
        subprocess.run(
            [
                "rpmbuild",
                "-bb",
                "--target", "x86_64",
                "--define", f"_topdir {topdir}",
                "--define", f"mrk_stage_root {stage_root}",
                "--define", "dist .linux",
                str(spec_file),
            ],
            check=True,
            timeout=120,
        )
        rpms = list((topdir / "RPMS").rglob("*.rpm"))
        if len(rpms) != 1:
            raise RuntimeError(f"Expected 1 built RPM, found {len(rpms)}: {rpms}")
        built = rpms[0]
        dest_name = f"{metadata.PACKAGE}-{version}-1.x86_64.rpm"
        dest = output_dir / dest_name
        shutil.copy2(built, dest)

    info = subprocess.check_output(["rpm", "-qp", "--info", str(dest)], text=True, timeout=120)
    files = subprocess.check_output(["rpm", "-qpl", str(dest)], text=True, timeout=120).splitlines()
    for expected in ("/usr/bin/mobile-release-kit-desktop", "/usr/bin/mrk"):
        if expected not in files:
            raise RuntimeError(f"Built RPM missing {expected}")
    receipt = {
        "schema": 1,
        "format": "rpm",
        "package": metadata.PACKAGE,
        "version": version,
        "artifact": dest_name,
        "size": dest.stat().st_size,
        "sha256": sha256_file(dest),
        "fileCount": len(files),
        "sourceCommit": source_commit,
        "sourceTree": source_tree,
        "rpmInfoSummary": "\n".join(info.splitlines()[:12]),
    }
    (output_dir / "rpm-assembly.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deb", type=Path, required=True, help="Path to built verified .deb archive")
    parser.add_argument("--output", type=Path, required=True, help="Directory to write .rpm and rpm-assembly.json")
    parser.add_argument("--commit", default="", help="Source commit SHA")
    parser.add_argument("--tree", default="", help="Source tree SHA")
    args = parser.parse_args(argv)
    receipt = build_rpm(args.deb, args.output, source_commit=args.commit, source_tree=args.tree)
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
