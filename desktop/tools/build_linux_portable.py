"""Build a portable Linux x86_64 tarball for Arch, openSUSE, and other distros (#76)."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_package_metadata as metadata

ROOT = Path(__file__).resolve().parents[2]

INSTALL_SH = r"""#!/usr/bin/env bash
set -euo pipefail
PREFIX="${1:-${HOME}/.local}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$PREFIX/bin" "$PREFIX/lib/mobile-release-kit" "$PREFIX/share/applications" "$PREFIX/share/icons/hicolor/scalable/apps" "$PREFIX/share/metainfo" "$PREFIX/share/doc/mobile-release-kit"
install -m 0755 "$HERE/bin/mobile-release-kit-desktop" "$PREFIX/bin/mobile-release-kit-desktop"
install -m 0755 "$HERE/bin/mrk" "$PREFIX/bin/mrk"
cp -a "$HERE/lib/mobile-release-kit/." "$PREFIX/lib/mobile-release-kit/"
cp -a "$HERE/share/doc/mobile-release-kit/." "$PREFIX/share/doc/mobile-release-kit/"
install -m 0644 "$HERE/LICENSE" "$PREFIX/share/doc/mobile-release-kit/LICENSE"
if [[ -f "$HERE/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg" ]]; then
  install -m 0644 "$HERE/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg" \
    "$PREFIX/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg"
fi
EXEC_BIN="$PREFIX/bin/mobile-release-kit-desktop"
DESKTOP_TRY_EXEC="${EXEC_BIN//\\/\\\\}"
case "$PREFIX" in
  *[[:space:]]*)
    ESCAPED_BIN="${EXEC_BIN//\\/\\\\}"
    ESCAPED_BIN="${ESCAPED_BIN//\"/\\\"}"
    DESKTOP_EXEC="\"$ESCAPED_BIN\""
    ;;
  *)
    DESKTOP_EXEC="$EXEC_BIN"
    ;;
esac
{
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      Exec=*) printf 'Exec=%s\n' "$DESKTOP_EXEC" ;;
      TryExec=*) printf 'TryExec=%s\n' "$DESKTOP_TRY_EXEC" ;;
      *) printf '%s\n' "$line" ;;
    esac
  done
} < "$HERE/share/applications/mobile-release-kit.desktop" > "$PREFIX/share/applications/mobile-release-kit.desktop"
chmod 0644 "$PREFIX/share/applications/mobile-release-kit.desktop"
install -m 0644 "$HERE/share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml" \
  "$PREFIX/share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml"

echo "Installed Mobile Release Kit into $PREFIX"
echo "Ensure $PREFIX/bin is in your PATH to invoke mrk and mobile-release-kit-desktop."
"""

UNINSTALL_SH = """#!/usr/bin/env bash
set -euo pipefail
PREFIX="${1:-${HOME}/.local}"

echo "Note: retained user settings, caches, and credentials are preserved by default (OD-05c)."
if [[ -x "$PREFIX/bin/mrk" ]]; then
  echo "If you want to remove retained user data, run this BEFORE uninstalling or keep a copy of mrk:"
  echo "  $PREFIX/bin/mrk remove-data --confirm DELETE-MY-MOBILE-RELEASE-KIT-DATA"
fi

rm -f "$PREFIX/bin/mobile-release-kit-desktop" "$PREFIX/bin/mrk"
rm -f "$PREFIX/share/applications/mobile-release-kit.desktop"
rm -f "$PREFIX/share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg"
rm -f "$PREFIX/share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml"
rm -rf "$PREFIX/lib/mobile-release-kit" "$PREFIX/share/doc/mobile-release-kit"

echo "Removed Mobile Release Kit binaries and runtime from $PREFIX."
"""


def _normalize_tarinfo(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo:
    tarinfo.uid = 0
    tarinfo.gid = 0
    tarinfo.uname = "root"
    tarinfo.gname = "root"
    tarinfo.mtime = 0
    tarinfo.pax_headers = {}
    return tarinfo


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_portable_from_dir(
    extracted_usr: Path,
    output_dir: Path,
    *,
    version: str | None = None,
    source_commit: str = "",
    source_tree: str = "",
) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    version = version or metadata.desktop_version()
    bundle_name = f"{metadata.PACKAGE}-{version}-linux-x86_64"
    tar_name = f"{bundle_name}.tar.gz"
    dest = output_dir / tar_name

    with tempfile.TemporaryDirectory(prefix="mrk-portable-") as tmp_str:
        bundle_root = Path(tmp_str) / bundle_name
        (bundle_root / "bin").mkdir(parents=True)
        (bundle_root / "lib/mobile-release-kit").mkdir(parents=True)
        (bundle_root / "share/applications").mkdir(parents=True)
        (bundle_root / "share/icons/hicolor/scalable/apps").mkdir(parents=True)
        (bundle_root / "share/metainfo").mkdir(parents=True)
        (bundle_root / "share/doc/mobile-release-kit").mkdir(parents=True)

        shutil.copy2(extracted_usr / "bin/mobile-release-kit-desktop", bundle_root / "bin/mobile-release-kit-desktop")
        shutil.copy2(extracted_usr / "bin/mrk", bundle_root / "bin/mrk")
        shutil.copytree(extracted_usr / "lib/mobile-release-kit", bundle_root / "lib/mobile-release-kit", dirs_exist_ok=True)
        shutil.copy2(
            extracted_usr / "share/applications/mobile-release-kit.desktop",
            bundle_root / "share/applications/mobile-release-kit.desktop",
        )
        icon_src = extracted_usr / "share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg"
        if icon_src.is_file():
            shutil.copy2(icon_src, bundle_root / "share/icons/hicolor/scalable/apps/mobile-release-kit-desktop.svg")
        shutil.copy2(
            extracted_usr / "share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml",
            bundle_root / "share/metainfo/dev.mobile_release_kit.desktop.metainfo.xml",
        )
        shutil.copytree(
            extracted_usr / "share/doc/mobile-release-kit",
            bundle_root / "share/doc/mobile-release-kit",
            dirs_exist_ok=True,
        )
        shutil.copy2(ROOT / "LICENSE", bundle_root / "LICENSE")

        for name, body in (("install.sh", INSTALL_SH), ("uninstall.sh", UNINSTALL_SH)):
            script = bundle_root / name
            script.write_text(body, encoding="utf-8")
            script.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

        with dest.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for item in sorted(bundle_root.rglob("*")):
                    arcname = f"{bundle_name}/{item.relative_to(bundle_root).as_posix()}"
                    tf.add(item, arcname=arcname, recursive=False, filter=_normalize_tarinfo)

    receipt = {
        "schema": 1,
        "format": "portable-tar-gz",
        "package": metadata.PACKAGE,
        "version": version,
        "artifact": tar_name,
        "size": dest.stat().st_size,
        "sha256": sha256_file(dest),
        "sourceCommit": source_commit,
        "sourceTree": source_tree,
    }
    (output_dir / "portable-assembly.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def build_portable(deb_path: Path, output_dir: Path, *, source_commit: str = "", source_tree: str = "") -> dict:
    with tempfile.TemporaryDirectory(prefix="mrk-deb-extract-") as tmp_str:
        tmp = Path(tmp_str)
        subprocess.run(["dpkg-deb", "-x", str(deb_path), str(tmp)], check=True, timeout=120)
        return build_portable_from_dir(tmp / "usr", output_dir, source_commit=source_commit, source_tree=source_tree)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deb", type=Path, required=True, help="Path to built verified .deb archive")
    parser.add_argument("--output", type=Path, required=True, help="Directory to write portable .tar.gz and receipt")
    parser.add_argument("--commit", default="", help="Source commit SHA")
    parser.add_argument("--tree", default="", help="Source tree SHA")
    args = parser.parse_args(argv)
    receipt = build_portable(args.deb, args.output, source_commit=args.commit, source_tree=args.tree)
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
