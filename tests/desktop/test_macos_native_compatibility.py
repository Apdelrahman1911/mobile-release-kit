"""Compile the native lifecycle seam for 15.0 and exercise the host kernel."""
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parents[2] / "desktop/native/macos-installed-native/src"

# Use the production selectors on the real host. Only the two disposable test
# leaves are swapped. The production caller separately requires root custody.
PROBE = r"""
#include "native.m"
int main(int argc, char **argv) {
    if (argc != 2 || mrk_platform()) return 1;
    unsigned flags = mrk_install_swap_flags();
    unsigned expected = RENAME_SWAP | RENAME_NOFOLLOW_ANY;
    if (!strcmp(argv[1], "beneath")) expected |= 0x20;
    if (flags != expected) return 2;
    return renameatx_np(AT_FDCWD, "a", AT_FDCWD, "b", flags) != 0;
}
"""


@unittest.skipUnless(sys.platform == "darwin", "requires Darwin SDK and kernel")
class MacosNativeCompatibilityTests(unittest.TestCase):
    def clang(self, *args, cwd=None):
        sdk = os.environ.get("SDKROOT") or subprocess.check_output(
            ["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
        subprocess.run(["xcrun", "clang", "-isysroot", sdk, "-mmacosx-version-min=15.0",
                        "-Werror=unguarded-availability", "-Werror=unguarded-availability-new",
                        "-fblocks", "-fno-objc-arc", *args], check=True, cwd=cwd, timeout=90)

    def test_native_sources_compile_for_both_architectures(self):
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                self.clang("-arch", arch, "-fsyntax-only", NATIVE / "native.m", NATIVE / "android_registration.m")

    def test_host_selects_supported_flags_and_swaps_atomically(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            source = work / "probe.m"
            source.write_text(PROBE)
            self.clang("-I", NATIVE, source, "-framework", "Foundation", "-framework", "AppKit",
                       "-o", work / "probe", cwd=work)
            a, b = work / "a", work / "b"
            a.touch()
            b.touch()
            before = (a.stat().st_ino, b.stat().st_ino)
            major = int(platform.mac_ver()[0].split(".")[0])
            subprocess.run([work / "probe", "beneath" if major >= 26 else "base"], cwd=work, check=True)
            self.assertEqual((b.stat().st_ino, a.stat().st_ino), before)
