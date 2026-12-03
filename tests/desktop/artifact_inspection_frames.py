"""Emit the original isolated Core stdout for the Rust/renderer protocol test."""
import hashlib
import json
import os
from pathlib import Path
import select
import platform
import plistlib
import runpy
import selectors
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def fixture(path, format_name, native_image):
    built_aab = os.environ.get("MRK_ARTIFACT_TEST_AAB")
    if format_name == "aab" and built_aab:
        shutil.copyfile(built_aab, path)
        return
    with zipfile.ZipFile(path, "w") as archive:
        if format_name == "aab":
            for member in ("BundleConfig.pb", "base/manifest/AndroidManifest.xml", "base/dex/classes.dex"):
                info = zipfile.ZipInfo(member)
                info.create_system = 3
                info.create_version = info.extract_version = 0
                archive.writestr(info, b"fixture", compress_type=zipfile.ZIP_DEFLATED)
        else:
            app = "Payload/Reader.app/"
            archive.writestr(app + "Info.plist", plistlib.dumps(dict(
                CFBundleIdentifier="org.mrk.iosfixture", CFBundleShortVersionString="1.0.0",
                CFBundleVersion="1", CFBundleExecutable="Reader")))
            archive.writestr(app + "Reader", native_image())
            archive.writestr(app + "_CodeSignature/CodeResources", b"fixture")
            archive.writestr(app + "embedded.mobileprovision", b"fixture")


def inspect(format_name, scenario):
    from mobile_release._desktop_artifact_inspection_selection import _identity

    sys.path.insert(0, str(ROOT / "tests/unit"))
    from ios_artifact_helpers import native_image

    platform_name = "android" if format_name == "aab" else "ios"
    source = ROOT / f"tests/fixtures/macos_{platform_name}_journey"
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory).resolve()
        project = base / "project"
        raw = (source / "release/mobile-release.json").read_bytes()
        for relative in ("release/mobile-release.json", json.loads(raw)["version"]["source"]):
            (project / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / relative, project / relative)
        path = base / f"selected.{format_name}"
        fixture(path, format_name, native_image)
        cancel = scenario == "cancelled"
        if scenario == "damaged":
            with zipfile.ZipFile(path) as archive:
                entry = archive.getinfo("BundleConfig.pb")
                start = entry.header_offset
            with path.open("r+b") as data:
                data.seek(start + 26)
                name_length = int.from_bytes(data.read(2), "little")
                extra_length = int.from_bytes(data.read(2), "little")
                offset = start + 30 + name_length + extra_length
                data.seek(offset)
                original = data.read(1)[0]
                data.seek(offset)
                data.write(bytes([original ^ 0xff]))
        with path.open("rb") as data:
            digest = hashlib.file_digest(data, "sha256").hexdigest()
        saved = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        stat = project.stat()
        context = dict(projectId="project-1", draftRevision=1, baselineGeneration=1,
                       savedConfig=saved, format=format_name,
                       selections=dict(artifact="1"*32, archive=None, dsyms=None))
        native = dict(profile="macos-arm64" if platform.machine() == "arm64" else "macos-x86_64",
                      projectRoot=str(project), cwd=str(base), parentDescriptorReservation=8,
                      rootIdentity=dict(device=str(stat.st_dev), inode=str(stat.st_ino), mode=stat.st_mode,
                                        uid=stat.st_uid, gid=stat.st_gid),
                      originals=[dict(role="artifact", path=str(path), identity=_identity(path.stat()),
                                      kind="file", selectionId="1"*32)], tools=dict(android=None, ios=None))
        request = dict(protocol="mrk-artifact-inspection/1", operationId="a"*32,
                       ownerGeneration="b"*32, context=context, native=native)
        with subprocess.Popen([sys.executable, "-I", "-S", "-B", __file__, "engine", *([] if not cancel else ["cancel"])],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              bufsize=0, cwd=base) as child:
            control, child.stdin = child.stdin, None
            try:
                control.write(json.dumps(request).encode() + b"\n")
                prefix = b""
                if cancel:
                    with selectors.DefaultSelector() as poll:
                        poll.register(child.stdout, selectors.EVENT_READ)
                        assert poll.select(10), "missing accepted frame"
                    prefix = child.stdout.readline()
                    with selectors.DefaultSelector() as poll:
                        poll.register(child.stderr, selectors.EVENT_READ)
                        assert poll.select(10), "missing capacity sample"
                    assert child.stderr.readline() == b"sampling\n"
                    control.close()  # EOF on the held command pipe is STOP.
                stdout, stderr = child.communicate(timeout=15)
                frames = prefix + stdout
                assert not stderr
                assert child.returncode == 0, child.returncode
            finally:
                control.close()
                child.kill()
                child.wait()
        with path.open("rb") as data:
            assert hashlib.file_digest(data, "sha256").hexdigest() == digest
        if not cancel:
            terminal = json.loads(frames.splitlines()[-1])["payload"]
            assert terminal["outcome"] == "complete", (terminal["outcome"], terminal["reason"], terminal["lifetime"])
            assert terminal["result"]["artifacts"][0]["identity"]["sha256"] == digest
        return frames


if __name__ == "__main__":
    if sys.argv[1] == "engine":
        from mobile_release import darwin_memory
        from unittest.mock import patch
        # Capacity is the only fixture seam. Keep archive IO, frames, EOF,
        # process exit and all other admission checks on the original path.
        cancel = "cancel" in sys.argv[2:]

        def sample_capacity(*, check):
            if cancel:
                # Synchronize EOF with this admission point after the accepted
                # frame. This signal never enters the production stdout stream.
                print("sampling", file=sys.stderr, flush=True)
                assert select.select([0], [], [], 10)[0]
            check()
            return 8 << 30

        sys.argv = [str(ROOT / "desktop/artifact_inspection_bootstrap.py"), str(ROOT / "src")]
        with patch.object(darwin_memory, "sampled_free_bytes", side_effect=sample_capacity):
            runpy.run_path(sys.argv[0], run_name="__main__")
    else:
        sys.stdout.buffer.write(inspect(sys.argv[1], sys.argv[2]))
