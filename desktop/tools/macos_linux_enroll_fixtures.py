"""CI-only: replace the Intel header fixtures embedded in the Rust tests with the
exact bytes of the enrolled Linux-signed Android support capsule.

Each PREFIX_n is the first 4096 bytes of the signed member and each COMMANDS_n is
the x86_64 slice's Mach-O header plus load commands. The script refuses unless the
fixture being replaced hashes to the previously enrolled pin and the new bytes hash
to the pin already committed next to it, so it can only move a fixture from the
old enrolled bytes to the new enrolled bytes.

usage: python3 -I desktop/tools/macos_linux_enroll_fixtures.py CAPSULE_DIR
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
import zipfile
from pathlib import Path

SOURCE = Path("desktop/src-tauri/src/android_native_macos_intel_tools.rs")
BUNDLETOOL = "bundletool-all-1.18.3.jar"
AAPT2 = "aapt2-8.9.2-12782657-osx.jar"
# (constant, jar, member, region, previously enrolled sha256, newly enrolled sha256)
ROWS = (
    ("PREFIX_0", AAPT2, "aapt2", "prefix",
     "660ebcb765bffb0a838cd74a921da15744fa8917da502314ae5c119bbc23458e",
     "7232b73ab04c567ecd8e3d2106f2df09a01c536d0179fab5db07ac6e77af74dd"),
    ("COMMANDS_0", AAPT2, "aapt2", "commands",
     "67a2953a9b4896ee58dbbb27d30877dc165a3f4c3c21280b9818289b5f77ead3",
     "dfe6a84b0811fe758a5f7858409139d3e4533f6e7b8e4b82953ce955e40bfad6"),
    ("PREFIX_5", BUNDLETOOL, "com/sun/jna/darwin/libjnidispatch.jnilib", "prefix",
     "83e1b118811ef01b4228b5f56cd91aca73ce72d99e090b0051b8e3a040d13398",
     "c0d1a7fcad2fc91dc0052ea39bd74d6dff579ef5ea20abc39d2ab1cea3c2456a"),
    ("COMMANDS_5", BUNDLETOOL, "com/sun/jna/darwin/libjnidispatch.jnilib", "commands",
     "6ac348ffebf22c44e30d69a6b7421db7dd201465cff1c589e6b8d10a671eb00c",
     "03ffaa8635d40d8698e5d8693b49a551df869dba283f751bb128dded45ee6efc"),
    ("PREFIX_6", BUNDLETOOL, "macos/aapt2", "prefix",
     "3e426bf96704fdf2839b0dcc5abc6aa7312fc3984f601119a6697439dbfd219c",
     "3f13c96ee3e6e313099113728d5942dd4b67212a555e530513edd61138809593"),
    ("COMMANDS_6", BUNDLETOOL, "macos/aapt2", "commands",
     "ce703e58ae5f4b1c50ba7a31a5912674dd2703af356a13353470bf36d0ad75b9",
     "cb85d3c4ae199da00813020ac106e234bee7c284dd98564cddd3a13748d51618"),
)


def need(ok: bool, label: str) -> None:
    if not ok:
        raise SystemExit("refused: " + label)


def x86_64_commands(raw: bytes) -> bytes:
    need(raw[:4] == b"\xca\xfe\xba\xbe", "fat")
    for index in range(struct.unpack_from(">I", raw, 4)[0]):
        cpu, _, offset, size, _ = struct.unpack_from(">iiIII", raw, 8 + 20 * index)
        if cpu == 0x01000007:
            need(struct.unpack_from("<I", raw, offset)[0] == 0xFEEDFACF, "x86_64 magic")
            commands = struct.unpack_from("<I", raw, offset + 20)[0]
            need(32 + commands <= size, "x86_64 commands")
            return raw[offset:offset + 32 + commands]
    raise SystemExit("refused: no x86_64 slice")


def body(data: bytes) -> str:
    return "".join("    " + ",".join(map(str, data[at:at + 32])) + ",\n" for at in range(0, len(data), 32))


def main(capsule: str) -> None:
    text = SOURCE.read_text()
    for name, jar, member, region, old, new in ROWS:
        raw = zipfile.ZipFile(Path(capsule) / jar).read(member)
        data = raw[:4096] if region == "prefix" else x86_64_commands(raw)
        need(hashlib.sha256(data).hexdigest() == new, name + " new bytes differ from the committed pin")
        need(text.count('"' + new + '"') >= 1, name + " new pin is not committed beside the fixture")
        match = re.search(r"const " + name + r": &\[u8\] = &\[\n(.*?)\];", text, re.S)
        need(match is not None, name + " fixture")
        current = bytes(int(value, 0) for value in re.findall(r"0x[0-9a-fA-F]+|\d+", match.group(1)))
        need(hashlib.sha256(current).hexdigest() == old, name + " is not the previously enrolled fixture")
        text = text[:match.start(1)] + body(data) + text[match.end(1):]
        print(name, len(current), "->", len(data), new)
    SOURCE.write_text(text)


if __name__ == "__main__":
    need(len(sys.argv) == 2, "usage")
    main(sys.argv[1])
