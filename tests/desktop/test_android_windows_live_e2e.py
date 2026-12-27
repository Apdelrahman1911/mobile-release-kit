"""Cross-platform Windows custody unit tests and LIVE Windows Android build+sign E2E tests.

Cross-platform tests run on Linux, macOS, and Windows to verify:
- Bit-for-bit Rust parity of 128-bit NTFS FileId folding (lo ^ hi.rotate_left(13), zero guard)
- Windows Named Pipe / anonymous pipe non-blocking PeekNamedPipe control & EOF semantics
- Windows NTFS custody helpers in build_inputs and _desktop_android_build_files
- AAB fixture structural integrity (ZIP32 + required AAB entries + protobuf manifest)

WindowsLiveAndroidBuildAndSignE2ETests runs on real Windows (win32) with a real JDK
(java.exe, javac.exe, jar.exe, keytool.exe, jarsigner.exe), a real compiled
org.gradle.launcher.GradleMain JAR, and the real desktop/android_build_bootstrap.py
production entry point over real Windows stdin/stdout pipes.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.request
import zipfile
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath
from unittest.mock import Mock, patch

from mobile_release import (
    _desktop_android_build_files as build_files,
    _desktop_android_build_protocol as wire,
    _desktop_android_build_selection as selection_module,
    _desktop_android_signing_material as signing_material,
    _desktop_saved_command_control as control,
    _desktop_saved_command_engine as engine_module,
    _windows_ntfs_custody as win_ntfs,
    android_build_tools as common_tools,
    android_build_tools_windows as win_tools,
    android_zip,
    android_zip_integrity,
    build_inputs,
    owned_process,
    toolchain_policy,
)
from mobile_release._desktop_android_build_control import AndroidBuildInput
from mobile_release.cancellation import DefaultCancellation


REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_PATH = REPO_ROOT / "desktop" / "android_build_bootstrap.py"
SRC_DIR = REPO_ROOT / "src"

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    v = value & 0xFFFFFFFFFFFFFFFF
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_tag(field_number: int, wire_type: int) -> bytes:
    return _pb_varint((field_number << 3) | wire_type)


def _pb_bytes(field_number: int, data: bytes) -> bytes:
    return _pb_tag(field_number, 2) + _pb_varint(len(data)) + data


def _pb_str(field_number: int, text: str) -> bytes:
    return _pb_bytes(field_number, text.encode("utf-8"))


def _pb_varint_field(field_number: int, value: int) -> bytes:
    return _pb_tag(field_number, 0) + _pb_varint(value)


def build_proto_android_manifest(package: str, version_code: int, version_name: str) -> bytes:
    """Encode a valid binary aapt.pb.XmlNode AndroidManifest.xml for real bundletool.

    Follows exact AOSP tools/aapt2/Resources.proto field numbers:
      XmlNode.element = 1
      XmlElement.{namespace_declaration=1, namespace_uri=2, name=3, attribute=4, child=5}
      XmlNamespace.{prefix=1, uri=2}
      XmlAttribute.{namespace_uri=1, name=2, value=3, source=4, resource_id=5, compiled_item=6}
      Item.prim = 7
      Primitive.{int_decimal_value=6, boolean_value=8}
    """
    # <application android:debuggable="false" />
    debuggable_prim = _pb_varint_field(8, 0)  # Primitive.boolean_value = false
    debuggable_item = _pb_bytes(7, debuggable_prim)  # Item.prim
    debuggable_attr = (
        _pb_str(1, ANDROID_NS)
        + _pb_str(2, "debuggable")
        + _pb_str(3, "false")
        + _pb_varint_field(5, 0x0101000F)  # android.R.attr.debuggable
        + _pb_bytes(6, debuggable_item)  # XmlAttribute.compiled_item
    )
    app_elem = _pb_str(3, "application") + _pb_bytes(4, debuggable_attr)
    app_node = _pb_bytes(1, app_elem)

    # <manifest xmlns:android="..." package="..." android:versionCode="..." android:versionName="...">
    ns_decl = _pb_str(1, "android") + _pb_str(2, ANDROID_NS)
    pkg_attr = _pb_str(2, "package") + _pb_str(3, package)
    vc_prim = _pb_varint_field(6, version_code)  # Primitive.int_decimal_value
    vc_item = _pb_bytes(7, vc_prim)  # Item.prim
    vc_attr = (
        _pb_str(1, ANDROID_NS)
        + _pb_str(2, "versionCode")
        + _pb_str(3, str(version_code))
        + _pb_varint_field(5, 0x0101021B)  # android.R.attr.versionCode
        + _pb_bytes(6, vc_item)  # XmlAttribute.compiled_item
    )
    vn_attr = (
        _pb_str(1, ANDROID_NS)
        + _pb_str(2, "versionName")
        + _pb_str(3, version_name)
        + _pb_varint_field(5, 0x0101021C)  # android.R.attr.versionName
    )
    manifest_elem = (
        _pb_bytes(1, ns_decl)
        + _pb_str(3, "manifest")
        + _pb_bytes(4, pkg_attr)
        + _pb_bytes(4, vc_attr)
        + _pb_bytes(4, vn_attr)
        + _pb_bytes(5, app_node)
    )
    return _pb_bytes(1, manifest_elem)


def build_proto_bundle_config(bundletool_version: str = toolchain_policy.BUNDLETOOL_VERSION) -> bytes:
    """Encode a minimal valid android.bundle.BundleConfig protobuf."""
    bt = _pb_str(2, bundletool_version)
    return _pb_bytes(1, bt)


def build_aab_bytes(package: str, version_code: int, version_name: str) -> bytes:
    """Build a valid ZIP32 Android App Bundle fixture passing android_zip_integrity + bundletool."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        entries = (
            ("BundleConfig.pb", build_proto_bundle_config()),
            ("base/manifest/AndroidManifest.xml", build_proto_android_manifest(package, version_code, version_name)),
            ("base/dex/classes.dex", b"dex\n035\x00" + b"\x00" * 32),
            ("base/lib/arm64-v8a/libapp.so", b"\x7fELF" + b"\x00" * 28),
        )
        for name, content in entries:
            info = zipfile.ZipInfo(name, date_time=(2025, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0
            zf.writestr(info, content)
    return buf.getvalue()


def build_project_config_and_version(
    *, upload_cert_sha256: str | None = None
) -> tuple[dict[str, object], bytes, bytes]:
    """Build schema-valid mobile-release.json and release/version.properties fixtures."""
    android_section: dict[str, object] = {
        "enabled": True,
        "module": ":app",
        "variant": "release",
        "applicationId": "com.example.winlive",
        "identityStatus": "unverified",
    }
    if upload_cert_sha256 is not None:
        android_section["uploadCertificateSha256"] = upload_cert_sha256
    config_data: dict[str, object] = {
        "schemaVersion": 1,
        "version": {
            "source": "release/version.properties",
            "nameKey": "VERSION_NAME",
            "buildKey": "BUILD_NUMBER",
        },
        "source": {"candidateBranch": "main", "productionBranch": "main"},
        "android": android_section,
        "ios": {"enabled": False},
        "metadata": {"root": "release/store", "androidLocales": ["en-US"], "iosLocales": []},
        "services": {"androidFirebase": "disabled", "iosFirebase": "disabled"},
        "projectChecks": {"preflight": [], "androidArtifact": [], "iosArtifact": []},
    }
    config_raw = (json.dumps(config_data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    version_raw = b"VERSION_NAME=1.2.3\nBUILD_NUMBER=42\n"
    return config_data, config_raw, version_raw


class WindowsNtfsCustodyParityTests(unittest.TestCase):
    """Cross-platform unit tests for _windows_ntfs_custody parity and source hygiene."""

    def test_fold_file_id_128_matches_rust_ntfs_private_bit_for_bit(self) -> None:
        # Exact Rust formula: lo ^ hi.rotate_left(13); 1 if mixed == 0 and file_id != 0.
        def rust_ref(file_id: bytes) -> int:
            lo = int.from_bytes(file_id[:8], "little")
            hi = int.from_bytes(file_id[8:16], "little")
            rot = ((hi << 13) | (hi >> (64 - 13))) & 0xFFFFFFFFFFFFFFFF
            mixed = lo ^ rot
            return 1 if mixed == 0 else mixed

        vectors = [
            b"\x01" + b"\x00" * 15,
            b"\x00" * 8 + b"\x01" + b"\x00" * 7,
            bytes(range(16)),
            b"\xff" * 16,
            (0xDEADBEEFCAFEBABE).to_bytes(8, "little") + (0xFEDCBA9876543210).to_bytes(8, "little"),
            # High bits in top 13 bits of hi to verify exact wrap-around rotation:
            (0x123456789ABCDEF0).to_bytes(8, "little") + (0xFFF8000000000001).to_bytes(8, "little"),
        ]
        for raw in vectors:
            with self.subTest(raw=raw.hex()):
                self.assertEqual(win_ntfs.fold_file_id_128(raw), rust_ref(raw))

        # Exact collision vector: non-zero 128-bit ID where lo == hi.rotate_left(13) -> maps to 1.
        hi = 0x0123456789ABCDEF
        rot_hi = ((hi << 13) | (hi >> 51)) & 0xFFFFFFFFFFFFFFFF
        colliding = rot_hi.to_bytes(8, "little") + hi.to_bytes(8, "little")
        self.assertEqual(win_ntfs.fold_file_id_128(colliding), 1)

        # All-zero 128-bit FileId fails closed.
        with self.assertRaises(OSError):
            win_ntfs.fold_file_id_128(b"\x00" * 16)

        # Invalid lengths fail closed.
        for bad in (b"", b"\x01" * 15, b"\x01" * 17):
            with self.assertRaises(ValueError):
                win_ntfs.fold_file_id_128(bad)

    def test_windows_path_and_component_validation_rejects_traversal_ads_and_reserved(self) -> None:
        self.assertEqual(win_ntfs.validate_windows_local_path(r"C:\Users\runner\proj"), r"C:\Users\runner\proj")
        self.assertEqual(win_ntfs.win_join_checked(r"C:\proj", "app-release.aab"), r"C:\proj\app-release.aab")
        for bad_path in (
            r"\\server\share\file",
            r"\\?\C:\proj",
            r"relative\path",
            r"C:\proj\..\escape",
            r"C:\proj\file:ads",
            r"C:\proj\CON",
            r"C:\proj\CONIN$",
            "C:\\proj\\COM\u00b9",
            r"C:\proj\trailing.",
            r"C:\proj\trailing ",
        ):
            with self.subTest(bad_path=bad_path), self.assertRaises(OSError):
                win_ntfs.validate_windows_local_path(bad_path)
        for bad_comp in ("", ".", "..", "a\\b", "a/b", "a:b", "NUL", "LPT1.txt", "bad.", "bad "):
            with self.subTest(bad_comp=bad_comp), self.assertRaises(OSError):
                win_ntfs.validate_windows_component(bad_comp)

    def test_filetime_to_unix_ns_matches_epoch(self) -> None:
        # 1970-01-01T00:00:00Z = 116444736000000000 100-ns ticks since 1601-01-01
        ticks = 116444736000000000 + 10_000_000  # 1 second after Unix epoch
        low = ticks & 0xFFFFFFFF
        high = (ticks >> 32) & 0xFFFFFFFF
        self.assertEqual(win_ntfs.filetime_to_unix_ns(low, high), 1_000_000_000)

    def test_windows_ntfs_module_source_hygiene(self) -> None:
        source = (SRC_DIR / "mobile_release" / "_windows_ntfs_custody.py").read_text(encoding="utf-8")
        self.assertNotIn("ctypes.windll", source)
        self.assertNotIn("shell=True", source)
        self.assertNotIn("cmd.exe", source.lower())
        self.assertIn('WinDLL("kernel32", use_last_error=True)', source)
        self.assertIn('WinDLL("advapi32", use_last_error=True)', source)

    def test_generated_aab_fixture_passes_core_zip_integrity(self) -> None:
        raw = build_aab_bytes("com.example.winlive", 42, "1.2.3")
        stream = io.BytesIO(raw)
        observed = android_zip_integrity.inspect_zip_integrity(
            stream, archive_bytes=len(raw), checkpoint=lambda: None
        )
        names = [entry.name for entry in observed.metadata.entries]
        android_zip.require_aab_content_names(names)
        self.assertIn("base/lib/arm64-v8a/libapp.so", names)

    def test_live_e2e_config_and_version_fixtures_pass_saved_selection_policy(self) -> None:
        cert_sha = "a1" * 32
        for signed, cert in ((False, None), (True, cert_sha)):
            with self.subTest(signed=signed):
                cfg_data, cfg_raw, ver_raw = build_project_config_and_version(upload_cert_sha256=cert)
                expected_cfg = {"bytes": len(cfg_raw), "sha256": hashlib.sha256(cfg_raw).hexdigest()}
                parsed_data, selected = selection_module.select_saved_android_configuration(cfg_raw, expected_cfg)
                self.assertEqual(parsed_data["android"]["applicationId"], "com.example.winlive")
                validation = {
                    "mode": "upload-signature" if signed else "structure-and-version",
                    "uploadCertificateSha256": cert,
                }
                self.assertIs(selection_module.bind_saved_android_validation(selected, validation), signed)
                expected_ver = {
                    "source": "release/version.properties",
                    "bytes": len(ver_raw),
                    "sha256": hashlib.sha256(ver_raw).hexdigest(),
                    "name": "1.2.3",
                    "build": 42,
                }
                bound = selection_module.bind_saved_android_version(selected, ver_raw, expected_ver)
                self.assertEqual((bound.release.name, bound.release.build), ("1.2.3", 42))


class WindowsSavedCommandPipeTests(unittest.TestCase):
    """Cross-platform unit tests for Windows PeekNamedPipe control in saved-command lifecycle."""

    def test_acquire_poll_request_and_output_on_win32_never_call_set_blocking_or_select(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "test win pipe")
        inp = AndroidBuildInput(time.monotonic())
        fake_stat = types.SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFIFO | 0o600)

        with patch.object(control.sys, "platform", "win32"), \
             patch.object(control.os, "fstat", return_value=fake_stat), \
             patch.object(control.os, "set_blocking", side_effect=AssertionError("os.set_blocking called on win32"), create=True), \
             patch.object(win_ntfs, "is_windows_pipe", return_value=True):
            inp.acquire()
            self.assertTrue(inp.acquired)
            self.assertEqual(inp.fd, 0)

        inp.bind(guard)

        # 1. Zero available bytes, not broken -> non-blocking immediate return (zero os.read)
        with patch.object(control.sys, "platform", "win32"), \
             patch.object(control.os, "fstat", return_value=fake_stat), \
             patch.object(control.os, "read", side_effect=AssertionError("os.read called with 0 available")), \
             patch.object(win_ntfs, "peek_named_pipe", return_value=(0, False)):
            inp.poll(guard)
            self.assertEqual(inp.stop_reason, "none")
            self.assertEqual(bytes(inp.buffer), b"")

        # 2. Available bytes -> reads min(limit, available)
        with patch.object(control.sys, "platform", "win32"), \
             patch.object(control.os, "fstat", return_value=fake_stat), \
             patch.object(control.os, "read", return_value=b'{"hello":1}\n') as mock_read, \
             patch.object(win_ntfs, "peek_named_pipe", return_value=(12, False)):
            inp.poll(guard)
            mock_read.assert_called_once_with(0, 12)
            self.assertEqual(bytes(inp.buffer), b'{"hello":1}\n')

        # 3. Broken pipe (ERROR_BROKEN_PIPE) -> clean EOF stop without os.read
        with patch.object(control.sys, "platform", "win32"), \
             patch.object(control.os, "fstat", return_value=fake_stat), \
             patch.object(control.os, "read", side_effect=AssertionError("os.read called on broken pipe")), \
             patch.object(win_ntfs, "peek_named_pipe", return_value=(0, True)):
            inp.poll(guard)
            self.assertEqual(inp.stop_reason, "cancelled")
            self.assertTrue(guard.cancelled)

        # 4. _Engine._acquire_output on win32 skips os.set_blocking and sets PIPE_NOWAIT
        from mobile_release._desktop_android_build_engine import _Engine as AndroidEngine
        eng = AndroidEngine(time.monotonic())
        with patch.object(engine_module.sys, "platform", "win32"), \
             patch.object(engine_module.os, "fstat", return_value=fake_stat), \
             patch.object(engine_module.os, "set_blocking", side_effect=AssertionError("os.set_blocking called"), create=True), \
             patch.object(win_ntfs, "is_windows_pipe", return_value=True), \
             patch.object(win_ntfs, "set_pipe_nowait") as mock_nowait:
            eng._acquire_output(eng.output)
            mock_nowait.assert_called_once_with(eng.output.number)
            self.assertTrue(eng.output.owned)
            self.assertEqual(eng.output.identity, (1, 2, stat.S_IFIFO | 0o600))

    def test_request_on_win32_polls_peek_named_pipe_without_select(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "test win req")
        inp = AndroidBuildInput(time.monotonic())
        fake_stat = types.SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFIFO | 0o600)
        cfg_data, cfg_raw, ver_raw = build_project_config_and_version()
        req_doc = {
            "protocol": wire.PROTOCOL,
            "operationId": "a" * 32,
            "ownerGeneration": "b" * 32,
            "context": {
                "platform": "android",
                "operation": "android-build-inspect",
                "projectId": "win-live-project",
                "draftRevision": 1,
                "baselineGeneration": 1,
                "savedConfig": {"bytes": len(cfg_raw), "sha256": hashlib.sha256(cfg_raw).hexdigest()},
                "savedVersion": {
                    "source": "release/version.properties",
                    "bytes": len(ver_raw),
                    "sha256": hashlib.sha256(ver_raw).hexdigest(),
                    "name": "1.2.3",
                    "build": 42,
                },
                "artifactValidation": {"mode": "structure-and-version", "uploadCertificateSha256": None},
            },
            "native": {
                "profile": wire.WINDOWS_PROFILE,
                "projectRoot": r"C:\proj",
                "rootIdentity": {"device": "999999999999", "inode": "888888888888", "mode": stat.S_IFDIR | 0o777, "uid": 0, "gid": 0},
                "cwd": r"C:\cwd",
                "toolchain": {
                    "schemaVersion": 1,
                    "profile": win_tools.PROFILE,
                    "root": r"C:\tools\win-live-v1",
                    "rootIdentity": {"device": "999999999999", "inode": "777777777777", "mode": stat.S_IFDIR | 0o777, "uid": 0, "gid": 0},
                    "inventorySha256": "e" * 64,
                },
            },
        }
        payload = json.dumps(req_doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        pending = bytearray(payload)
        peek_calls = [0]

        def fake_peek(_fd: int) -> tuple[int, bool]:
            peek_calls[0] += 1
            if peek_calls[0] <= 3:
                return 0, False
            return len(pending), False

        def fake_read(_fd: int, amount: int) -> bytes:
            take = bytes(pending[:amount])
            del pending[:amount]
            return take

        guard.install()
        try:
            with patch.object(control.sys, "platform", "win32"), \
                 patch.object(control.os, "fstat", return_value=fake_stat), \
                 patch.object(control.os, "read", side_effect=fake_read), \
                 patch.object(control.select, "select", side_effect=AssertionError("select.select called on win32")), \
                 patch.object(control.time, "sleep") as slept, \
                 patch.object(win_ntfs, "is_windows_pipe", return_value=True), \
                 patch.object(win_ntfs, "peek_named_pipe", side_effect=fake_peek):
                inp.acquire()
                guard._install_android_build_source(inp)
                guard.activate()
                parsed = inp.request()
                self.assertEqual(parsed.operation_id, "a" * 32)
                self.assertEqual(parsed.native["profile"], wire.WINDOWS_PROFILE)
                self.assertGreaterEqual(slept.call_count, 1)
        finally:
            if inp.acquired and not inp.close_claimed:
                with patch.object(control.os, "fstat", return_value=fake_stat), \
                     patch.object(control.os, "close"):
                    inp.close()
            guard.restore()


class WindowsCustodyLogicTests(unittest.TestCase):
    """Cross-platform unit tests for Windows 64-bit FileIdInfo custody in build_inputs & files."""

    def test_root_identity_wire_preserves_full_64bit_volume_and_folded_inode(self) -> None:
        vol64 = 0x9876543210ABCDEF
        ino64 = 0xFEDCBA9876543210
        fake_ident = (vol64, ino64, stat.S_IFDIR | 0o777, 0, 0, 0x10)
        with patch.object(build_inputs.sys, "platform", "win32"), \
             patch.object(win_ntfs, "stat_identity_from_fd", return_value=fake_ident):
            result = build_inputs._root_identity_wire(7)
        self.assertEqual(
            result,
            {
                "device": str(vol64),
                "inode": str(ino64),
                "mode": stat.S_IFDIR | 0o777,
                "uid": 0,
                "gid": 0,
            },
        )
        self.assertGreater(int(result["device"]), 2**32)
        self.assertGreater(int(result["inode"]), 2**32)

    def test_store_namespace_admits_canonical_windows_drive_root_and_refuses_unc(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "test ns")
        with patch.object(build_inputs.sys, "platform", "win32"):
            ns = build_inputs._StoreNamespace(Path(r"C:\proj\app"), guard, include_store=False)
            self.assertEqual(ns.components, (".mobile-release",))
            for bad in (Path(r"\\server\share\app"), Path(r"relative\app")):
                with self.subTest(bad=bad), self.assertRaises(build_inputs.BuildInputError):
                    build_inputs._StoreNamespace(bad, guard, include_store=False)

    def test_delete_record_on_win32_closes_slot_before_exact_delete_and_verifies_absence(self) -> None:
        events: list[str] = []
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "test del")
        guard.depth = 1

        fake_slot = types.SimpleNamespace(number=42, open_state="OPEN", close_state="NOT_ATTEMPTED")
        record = build_files._FileRecord(
            parent=10,
            name="temp.bin",
            slot=fake_slot,
            identity={"device": 0x1234567890, "inode": 0xABCDEF1234, "uid": 0, "gid": 0, "mode": 0o666, "links": 1, "size": 5, "mtime": 1, "ctime": 1},
        )
        files = Mock()
        files.guard = guard
        files._close_slot = Mock(side_effect=lambda s: events.append("close_slot"))

        def fake_delete(path: str, *, expected_identity=None) -> None:
            events.append(f"delete:{path}:{expected_identity}")

        deleter = build_files._DeleteRecord(files=files, original=record, directory=False)
        with patch.object(build_files.sys, "platform", "win32"), \
             patch.object(build_files, "_win_child_path", return_value=r"C:\proj\.mobile-release\work\temp.bin"), \
             patch.object(win_ntfs, "delete_file_exact", side_effect=fake_delete), \
             patch.object(win_ntfs, "path_entry_identity", return_value=None):
            deleter.remove()

        self.assertEqual(
            events,
            [
                "close_slot",
                f"delete:C:\\proj\\.mobile-release\\work\\temp.bin:({0x1234567890}, {0xABCDEF1234})",
            ],
        )
        self.assertTrue(record.deleted)
        self.assertEqual(deleter.state, "DELETED")


def _find_windows_jdk() -> Path:
    """Locate a real JDK installation containing java.exe, javac.exe, jar.exe, keytool.exe, jarsigner.exe."""
    candidates: list[Path] = []
    for env_key in ("JAVA_HOME", "JAVA_HOME_17_X64", "JAVA_HOME_21_X64"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val))
    java_in_path = shutil.which("java.exe") or shutil.which("java")
    if java_in_path:
        candidates.append(Path(java_in_path).resolve().parent.parent)
    required = ("java.exe", "javac.exe", "jar.exe", "keytool.exe", "jarsigner.exe")
    for root in candidates:
        bin_dir = root / "bin"
        if all((bin_dir / exe).is_file() for exe in required):
            return root
    raise unittest.SkipTest("Real Windows JDK with java/javac/jar/keytool/jarsigner not found")


def _create_windows_junction(link_dir: Path, target_dir: Path) -> None:
    """Create a real NTFS directory junction using Win32 DeviceIoControl(FSCTL_SET_REPARSE_POINT); zero cmd.exe."""
    import ctypes
    from ctypes import wintypes

    FSCTL_SET_REPARSE_POINT = 0x000900A4
    IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
    GENERIC_WRITE = 0x40000000

    link_dir.mkdir(parents=True, exist_ok=False)
    subst = f"\\??\\{str(target_dir)}".encode("utf-16-le")
    print_name = str(target_dir).encode("utf-16-le")
    # MountPointReparseBuffer layout:
    # SubstOffset (2), SubstLen (2), PrintOffset (2), PrintLen (2), PathBuffer (subst + \0\0 + print + \0\0)
    path_buf = subst + b"\x00\x00" + print_name + b"\x00\x00"
    data_len = 8 + len(path_buf)
    header = struct.pack(
        "<IHHHHHH",
        IO_REPARSE_TAG_MOUNT_POINT,
        data_len,
        0,  # Reserved
        0,  # SubstituteNameOffset
        len(subst),
        len(subst) + 2,  # PrintNameOffset
        len(print_name),
    )
    payload = header + path_buf

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    handle = int(
        k32.CreateFileW(
            str(link_dir),
            GENERIC_WRITE,
            win_ntfs.FILE_SHARE_ALL,
            None,
            win_ntfs.OPEN_EXISTING,
            win_ntfs.FILE_FLAG_BACKUP_SEMANTICS | win_ntfs.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        or 0
    )
    invalid = ctypes.c_void_p(-1).value
    if not handle or handle == invalid:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        returned = wintypes.DWORD(0)
        buf = ctypes.create_string_buffer(payload, len(payload))
        ok = k32.DeviceIoControl(
            wintypes.HANDLE(handle),
            FSCTL_SET_REPARSE_POINT,
            ctypes.byref(buf),
            len(payload),
            None,
            0,
            ctypes.byref(returned),
            None,
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k32.CloseHandle(wintypes.HANDLE(handle))


_GRADLE_MAIN_JAVA = r"""
package org.gradle.launcher;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class GradleMain {
    private static void addStored(ZipOutputStream zos, String name, byte[] data) throws Exception {
        ZipEntry entry = new ZipEntry(name);
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(data.length);
        entry.setCompressedSize(data.length);
        CRC32 crc = new CRC32();
        crc.update(data);
        entry.setCrc(crc.getValue());
        zos.putNextEntry(entry);
        zos.write(data);
        zos.closeEntry();
    }

    public static void main(String[] args) throws Exception {
        // Verify Gradle NEVER receives signing passwords in env.
        if (System.getenv("MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD") != null
                || System.getenv("MOBILE_RELEASE_ANDROID_KEY_PASSWORD") != null) {
            System.err.println("SECRET LEAKED INTO GRADLE ENV");
            System.exit(99);
        }
        if (!"false".equals(System.getenv("MOBILE_RELEASE_REQUIRE_SIGNING"))) {
            System.err.println("Expected MOBILE_RELEASE_REQUIRE_SIGNING=false");
            System.exit(98);
        }
        String gradleHome = System.getenv("GRADLE_USER_HOME");
        if (gradleHome != null && !gradleHome.isEmpty()) {
            Path marker = Path.of(gradleHome, "caches", "gradle-ran.txt");
            Files.createDirectories(marker.getParent());
            Files.writeString(marker, "ran-direct-jvm\n", StandardCharsets.UTF_8);
        }
        // Emit noisy stdout to prove capture=False redirects to DEVNULL and never corrupts NDJSON!
        System.out.println("> Task :app:bundleRelease");
        System.out.println("BUILD SUCCESSFUL in 1s");

        byte[] bundleConfig = Base64.getDecoder().decode("__BUNDLE_CONFIG_B64__");
        byte[] manifestPb = Base64.getDecoder().decode("__MANIFEST_PB_B64__");
        byte[] dexBytes = new byte[40];
        byte[] dexMagic = "dex\n035\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(dexMagic, 0, dexBytes, 0, dexMagic.length);
        byte[] soBytes = new byte[32];
        soBytes[0] = 0x7f; soBytes[1] = 'E'; soBytes[2] = 'L'; soBytes[3] = 'F';

        Path outDir = Path.of("app", "build", "outputs", "bundle", "release");
        Files.createDirectories(outDir);
        Path aabPath = outDir.resolve("app-release.aab");
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(aabPath.toFile()))) {
            addStored(zos, "BundleConfig.pb", bundleConfig);
            addStored(zos, "base/manifest/AndroidManifest.xml", manifestPb);
            addStored(zos, "base/dex/classes.dex", dexBytes);
            addStored(zos, "base/lib/arm64-v8a/libapp.so", soBytes);
        }
    }
}
"""

_MINI_BUNDLETOOL_JAVA = r"""
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class MiniBundletool {
    public static void main(String[] args) throws Exception {
        String bundle = null;
        for (String arg : args) {
            if (arg.startsWith("--bundle=")) {
                bundle = arg.substring("--bundle=".length());
            }
        }
        if (bundle == null) {
            System.exit(2);
        }
        try (ZipFile zf = new ZipFile(bundle)) {
            ZipEntry entry = zf.getEntry("base/manifest/AndroidManifest.xml");
            if (entry == null) {
                System.exit(3);
            }
            try (InputStream is = zf.getInputStream(entry)) {
                byte[] raw = is.readAllBytes();
                if (raw.length == 0) {
                    System.exit(4);
                }
            }
        }
        System.out.println(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            + "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" "
            + "package=\"com.example.winlive\" android:versionCode=\"42\" android:versionName=\"1.2.3\">"
            + "<application android:debuggable=\"false\"/></manifest>"
        );
    }
}
"""


@unittest.skipUnless(sys.platform == "win32", "Windows live E2E")
class WindowsLiveAndroidBuildAndSignE2ETests(unittest.TestCase):
    """LIVE Windows end-to-end local Android build & upload-key signing through android_build_bootstrap.py."""

    @classmethod
    def setUpClass(cls) -> None:
        import secrets

        cls.jdk_root = _find_windows_jdk()
        # Stage inside canonical LocalAppData\Temp with a protected owner-only OICI DACL
        # (matching Rust android_toolchain_windows.rs::Scratch::new) so runner temp ACLs on D:\
        # cannot contaminate project or toolchain custody.
        temp_parent = Path(win_ntfs.default_user_temp_dir())
        cls.base = temp_parent / f"mrk-win-live-e2e-{os.getpid()}-{secrets.token_hex(6)}"
        win_ntfs.create_private_dir(str(cls.base))
        cls.addClassCleanup(shutil.rmtree, cls.base, ignore_errors=True)
        cls.neutral_cwd = cls.base / "neutral-cwd"
        cls.neutral_cwd.mkdir()

        # Acquire real pinned bundletool.jar if available (env or GitHub), else compile offline fallback.
        cls.bundletool_jar, cls.bundletool_sha256, cls.using_real_bundletool = cls._prepare_bundletool()
        if cls.using_real_bundletool:
            cls.core_src_dir = SRC_DIR
        else:
            cls.core_src_dir = cls.base / "core-src"
            shutil.copytree(SRC_DIR / "mobile_release", cls.core_src_dir / "mobile_release")
            tp = cls.core_src_dir / "mobile_release" / "toolchain_policy.py"
            text = tp.read_text(encoding="utf-8")
            text = text.replace(toolchain_policy.BUNDLETOOL_SHA256, cls.bundletool_sha256)
            tp.write_text(text, encoding="utf-8")

        # Build a real pinned Windows toolchain directory with copied JDK + compiled GradleMain JAR.
        cls.toolchain_root = cls.base / "toolchain" / "win-live-v1"
        cls.toolchain_manifest_sha256 = cls._build_toolchain(cls.toolchain_root)

        # Generate a real JKS upload keystore via real keytool.exe (distinct store/key passwords).
        cls.store_password = "WinLiveStoreSecret!987654321"
        cls.key_password = "WinLiveKeySecret!123456789"
        cls.key_alias = "win-live-upload"
        cls.keystore_path = cls.base / "upload-keystore.jks"
        cls.upload_cert_sha256 = cls._generate_upload_keystore()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "base") and cls.base.exists():
            shutil.rmtree(cls.base, ignore_errors=True)

    @classmethod
    def _prepare_bundletool(cls) -> tuple[Path, str, bool]:
        env_jar = os.environ.get("MOBILE_RELEASE_BUNDLETOOL_JAR")
        if env_jar and Path(env_jar).is_file():
            raw = Path(env_jar).read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if digest == toolchain_policy.BUNDLETOOL_SHA256:
                return Path(env_jar), digest, True

        downloaded = cls.base / "bundletool-all-1.18.3.jar"
        url = (
            f"https://github.com/google/bundletool/releases/download/"
            f"{toolchain_policy.BUNDLETOOL_VERSION}/bundletool-all-{toolchain_policy.BUNDLETOOL_VERSION}.jar"
        )
        last_error: Exception | None = None
        for _ in range(2):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "mobile-release-kit-ci/1.0"})
                with urllib.request.urlopen(req, timeout=45) as resp:
                    data = resp.read(toolchain_policy.BUNDLETOOL_MAX_BYTES + 1)
                if len(data) <= toolchain_policy.BUNDLETOOL_MAX_BYTES:
                    digest = hashlib.sha256(data).hexdigest()
                    if digest == toolchain_policy.BUNDLETOOL_SHA256:
                        downloaded.write_bytes(data)
                        return downloaded, digest, True
                    last_error = RuntimeError(f"bundletool SHA-256 mismatch: {digest}")
                else:
                    last_error = RuntimeError("bundletool download exceeded size limit")
            except Exception as exc:
                last_error = exc
        if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") == "true":
            raise RuntimeError(f"CI requires real pinned bundletool {toolchain_policy.BUNDLETOOL_VERSION}: {last_error}")

        # Offline fallback: compile a real tiny Java bundletool.jar with javac.exe + jar.exe.
        bt_build = cls.base / "mini-bt-build"
        bt_build.mkdir()
        (bt_build / "MiniBundletool.java").write_text(_MINI_BUNDLETOOL_JAVA, encoding="utf-8")
        subprocess.run(
            [str(cls.jdk_root / "bin" / "javac.exe"), str(bt_build / "MiniBundletool.java")],
            check=True,
            cwd=str(bt_build),
        )
        jar_out = cls.base / "mini-bundletool.jar"
        subprocess.run(
            [
                str(cls.jdk_root / "bin" / "jar.exe"),
                "cfe",
                str(jar_out),
                "MiniBundletool",
                "-C",
                str(bt_build),
                "MiniBundletool.class",
            ],
            check=True,
        )
        digest = hashlib.sha256(jar_out.read_bytes()).hexdigest()
        return jar_out, digest, False

    @classmethod
    def _compile_gradle_launcher_jar(cls, output_jar: Path) -> None:
        import base64

        build_dir = cls.base / "gradle-main-build"
        if build_dir.exists():
            shutil.rmtree(build_dir)
        pkg_dir = build_dir / "org" / "gradle" / "launcher"
        pkg_dir.mkdir(parents=True)
        bundle_cfg_b64 = base64.b64encode(build_proto_bundle_config()).decode("ascii")
        manifest_pb_b64 = base64.b64encode(
            build_proto_android_manifest("com.example.winlive", 42, "1.2.3")
        ).decode("ascii")
        java_src = (
            _GRADLE_MAIN_JAVA
            .replace("__BUNDLE_CONFIG_B64__", bundle_cfg_b64)
            .replace("__MANIFEST_PB_B64__", manifest_pb_b64)
        )
        java_file = pkg_dir / "GradleMain.java"
        java_file.write_text(java_src, encoding="utf-8")
        subprocess.run(
            [str(cls.jdk_root / "bin" / "javac.exe"), str(java_file)],
            check=True,
            cwd=str(build_dir),
        )
        output_jar.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                str(cls.jdk_root / "bin" / "jar.exe"),
                "cf",
                str(output_jar),
                "-C",
                str(build_dir),
                "org",
            ],
            check=True,
        )

    @classmethod
    def _build_toolchain(cls, root: Path) -> str:
        root.mkdir(parents=True, exist_ok=True)
        # Copy required runtime subdirectories of the real JDK (skip huge jmods/demo/src.zip/legal).
        jdk_dst = root / "jdk"
        jdk_dst.mkdir()
        for sub in ("bin", "conf", "lib"):
            src_sub = cls.jdk_root / sub
            if src_sub.is_dir():
                shutil.copytree(src_sub, jdk_dst / sub, symlinks=False)
        release_file = cls.jdk_root / "release"
        if release_file.is_file():
            shutil.copy2(release_file, jdk_dst / "release")
        # Prune any empty subdirectories copied from the JDK so every directory
        # in the tree is backed by at least one inventoried file entry.
        for dirpath, dirnames, filenames in os.walk(jdk_dst, topdown=False):
            if not dirnames and not filenames:
                os.rmdir(dirpath)

        # Real compiled org.gradle.launcher.GradleMain JAR.
        launcher_rel = "gradle/lib/gradle-launcher-8.10.2.jar"
        cls._compile_gradle_launcher_jar(root / Path(launcher_rel))

        # Pinned aapt2.exe placeholder (non-empty) & sdk license file.
        aapt2_path = root / Path(win_tools.AAPT2_PATH)
        aapt2_path.parent.mkdir(parents=True, exist_ok=True)
        aapt2_path.write_bytes(b"MZ" + b"\x00" * 62)

        sdk_lic = root / "sdk" / "licenses" / "android-sdk-license"
        sdk_lic.parent.mkdir(parents=True, exist_ok=True)
        sdk_lic.write_text("24333f8a63b6825ea9c5514f83c2829b004d1fee\n", encoding="utf-8")

        bt_dst = root / "bundletool" / "bundletool.jar"
        bt_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cls.bundletool_jar, bt_dst)

        files_entries: list[dict[str, object]] = []
        for dirpath, _, filenames in os.walk(root):
            for fname in filenames:
                full = Path(dirpath) / fname
                rel = full.relative_to(root).as_posix()
                if rel == common_tools.MANIFEST_NAME:
                    continue
                data = full.read_bytes()
                is_exec = rel.lower().endswith(".exe") or rel.lower().endswith(".dll")
                files_entries.append({
                    "path": rel,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "mode": 0o555 if is_exec else 0o444,
                })
        files_entries.sort(key=lambda item: str(item["path"]))

        manifest_doc = {
            "schemaVersion": 1,
            "profile": win_tools.PROFILE,
            "target": win_tools.TARGET,
            "instance": root.name,
            "launchContract": win_tools.LAUNCH_CONTRACT,
            "versions": {
                "jdkVendor": "temurin",
                "jdkVersion": "17.0.12",
                "gradleVersion": "8.10.2",
                "agpVersion": "8.7.2",
                "sdkPlatform": "android-35",
                "sdkPlatformRevision": "1",
                "sdkBuildToolsVersion": "35.0.0",
            },
            "gradleDistribution": {
                "url": "https://services.gradle.org/distributions/gradle-8.10.2-bin.zip",
                "sha256": "b" * 64,
            },
            "bundletool": {
                "version": toolchain_policy.BUNDLETOOL_VERSION,
                "sha256": cls.bundletool_sha256,
            },
            "roles": {
                **win_tools.TOOL_ROLES_FIXED,
                "gradle": launcher_rel,
            },
            "files": files_entries,
        }
        raw_manifest = json.dumps(
            manifest_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        manifest_sha = hashlib.sha256(raw_manifest).hexdigest()
        # Self-check manifest validity in setUpClass so any schema/filename issue surfaces immediately.
        ident = win_ntfs.stat_path_nofollow_identity(str(root), directory=True, stable_contents=False)
        win_tools.parse_manifest(
            raw_manifest,
            win_tools.binding(
                {
                    "schemaVersion": 1,
                    "profile": win_tools.PROFILE,
                    "root": str(root),
                    "rootIdentity": {
                        "device": str(ident[0]),
                        "inode": str(ident[1]),
                        "mode": ident[2],
                        "uid": 0,
                        "gid": 0,
                    },
                    "inventorySha256": manifest_sha,
                }
            ),
        )
        (root / common_tools.MANIFEST_NAME).write_bytes(raw_manifest)
        return manifest_sha

    @classmethod
    def _generate_upload_keystore(cls) -> str:
        keytool = str(cls.jdk_root / "bin" / "keytool.exe")
        env = os.environ.copy()
        env["MRK_TEST_STOREPASS"] = cls.store_password
        env["MRK_TEST_KEYPASS"] = cls.key_password
        subprocess.run(
            [
                keytool,
                "-genkeypair",
                "-v",
                "-keystore",
                str(cls.keystore_path),
                "-storetype",
                "JKS",
                "-alias",
                cls.key_alias,
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "365",
                "-dname",
                "CN=WinLiveTest, OU=Eng, O=MobileReleaseKit, L=Seattle, ST=WA, C=US",
                "-storepass:env",
                "MRK_TEST_STOREPASS",
                "-keypass:env",
                "MRK_TEST_KEYPASS",
            ],
            check=True,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        listed = subprocess.run(
            [
                keytool,
                "-list",
                "-v",
                "-keystore",
                str(cls.keystore_path),
                "-alias",
                cls.key_alias,
                "-storepass:env",
                "MRK_TEST_STOREPASS",
            ],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )
        match = re.search(r"SHA256:\s*([0-9A-Fa-f:]{64,95})", listed.stdout)
        if not match:
            raise AssertionError(f"Could not extract SHA256 from keytool output: {listed.stdout}")
        return match.group(1).replace(":", "").lower()

    def _dir_root_identity(self, path: Path) -> dict[str, object]:
        ident = win_ntfs.stat_path_nofollow_identity(str(path), directory=True, stable_contents=False)
        return {
            "device": str(ident[0]),
            "inode": str(ident[1]),
            "mode": ident[2],
            "uid": 0,
            "gid": 0,
        }

    def _create_project(self, name: str, *, include_upload_cert: bool) -> tuple[Path, bytes, bytes, dict]:
        project = self.base / name
        project.mkdir(parents=True)
        (project / ".gitignore").write_bytes(b".mobile-release/\n")
        (project / "release").mkdir()
        (project / "gradle" / "wrapper").mkdir(parents=True)
        (project / "app").mkdir()

        config_data, config_raw, version_raw = build_project_config_and_version(
            upload_cert_sha256=self.upload_cert_sha256 if include_upload_cert else None
        )
        (project / "release" / "mobile-release.json").write_bytes(config_raw)
        (project / "release" / "version.properties").write_bytes(version_raw)

        # Write exact CRLF bytes via write_bytes() — write_text() on Windows translates
        # "\r\n" to "\r\r\n", which _properties() rightly refuses as a lone CR control char!
        wrapper_bytes = (
            b"distributionUrl=https\\://services.gradle.org/distributions/gradle-8.10.2-bin.zip\r\n"
            + f"distributionSha256Sum={'b' * 64}\r\n".encode("ascii")
        )
        (project / "gradle" / "wrapper" / "gradle-wrapper.properties").write_bytes(wrapper_bytes)
        return project, config_raw, version_raw, config_data

    def _build_request(
        self,
        project: Path,
        config_raw: bytes,
        version_raw: bytes,
        config_data: dict,
        *,
        operation_id: str,
        signed: bool,
        toolchain_root: Path | None = None,
        toolchain_sha: str | None = None,
    ) -> dict:
        tc_root = self.toolchain_root if toolchain_root is None else toolchain_root
        tc_sha = self.toolchain_manifest_sha256 if toolchain_sha is None else toolchain_sha
        context: dict[str, object] = {
            "platform": "android",
            "operation": "android-build-sign" if signed else "android-build-inspect",
            "projectId": "win-live-project",
            "draftRevision": 1,
            "baselineGeneration": 1,
            "savedConfig": {"bytes": len(config_raw), "sha256": hashlib.sha256(config_raw).hexdigest()},
            "savedVersion": {
                "source": "release/version.properties",
                "bytes": len(version_raw),
                "sha256": hashlib.sha256(version_raw).hexdigest(),
                "name": "1.2.3",
                "build": 42,
            },
            "artifactValidation": {
                "mode": "upload-signature" if signed else "structure-and-version",
                "uploadCertificateSha256": self.upload_cert_sha256 if signed else None,
            },
        }
        if signed:
            context["signing"] = {
                "mode": "local-upload-key",
                "assignments": [
                    {
                        "kind": "android-keystore",
                        "recordId": "1" * 32,
                        "recordRevision": 1,
                        "contextRevision": 1,
                    }
                ],
            }

        native: dict[str, object] = {
            "profile": wire.WINDOWS_PROFILE,
            "projectRoot": str(project),
            "rootIdentity": self._dir_root_identity(project),
            "cwd": str(self.neutral_cwd),
            "toolchain": {
                "schemaVersion": 1,
                "profile": win_tools.PROFILE,
                "root": str(tc_root),
                "rootIdentity": self._dir_root_identity(tc_root),
                "inventorySha256": tc_sha,
            },
        }
        if signed:
            canonical = json.dumps(
                config_data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            native["signingContext"] = {
                "bytes": len(canonical),
                "sha256": hashlib.sha256(canonical).hexdigest(),
            }
        return {
            "protocol": wire.PROTOCOL,
            "operationId": operation_id,
            "ownerGeneration": "f" * 32,
            "context": context,
            "native": native,
        }

    def _material_frame(self) -> bytes:
        keystore_bytes = self.keystore_path.read_bytes()
        parts = (
            ("android-keystore", keystore_bytes),
            ("store-password", self.store_password.encode("utf-8")),
            ("key-alias", self.key_alias.encode("utf-8")),
            ("key-password", self.key_password.encode("utf-8")),
        )
        header = json.dumps(
            {
                "schemaVersion": 1,
                "files": [{"role": role, "bytes": len(data)} for role, data in parts],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii") + b"\n"
        return signing_material.PREFIX + header + b"".join(data for _, data in parts) + signing_material.SUFFIX

    def _run_bootstrap(
        self, request_doc: dict, *, material: bytes | None = None, minimal_env: bool = False
    ) -> tuple[int, list[dict], bytes, bytes]:
        request_line = json.dumps(
            request_doc, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ).encode("ascii") + b"\n"

        if minimal_env:
            # Exact spawn_android_original() native Rust child environment (no TEMP/TMP/WINDIR).
            env = {
                "LANG": "C",
                "LC_ALL": "C",
                "SystemRoot": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            }
        else:
            env = {
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
                "WINDIR": os.environ.get("WINDIR", r"C:\Windows"),
                "TEMP": str(self.base),
                "TMP": str(self.base),
            }
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", str(BOOTSTRAP_PATH), str(self.core_src_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.neutral_cwd),
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stderr_chunks: list[bytes] = []

        def drain_stderr() -> None:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                stderr_chunks.append(chunk)

        err_thread = threading.Thread(target=drain_stderr, daemon=True)
        err_thread.start()

        frames: list[dict] = []
        raw_stdout_lines: list[bytes] = []
        try:
            # Write request (+ private material for signed builds) and KEEP STDIN OPEN
            # until the terminal frame arrives (closing stdin early signals STOP/EOF!).
            proc.stdin.write(request_line)
            if material is not None:
                proc.stdin.write(material)
            proc.stdin.flush()

            while True:
                line = proc.stdout.readline()
                if not line:
                    break
                raw_stdout_lines.append(line)
                frame = json.loads(line.decode("utf-8"))
                frames.append(frame)
                if frame.get("kind") == "terminal":
                    break
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            exit_code = proc.wait(timeout=60)
            err_thread.join(timeout=10)
            try:
                proc.stdout.close()
                proc.stderr.close()
            except OSError:
                pass

        return exit_code, frames, b"".join(raw_stdout_lines), b"".join(stderr_chunks)

    def test_a_live_unsigned_android_build_completes_over_windows_pipes(self) -> None:
        op_id = "11" * 16
        project, cfg_raw, ver_raw, cfg_data = self._create_project("proj-unsigned", include_upload_cert=False)
        req_doc = self._build_request(project, cfg_raw, ver_raw, cfg_data, operation_id=op_id, signed=False)
        parsed = wire.parse_request(
            json.dumps(req_doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        )

        # Use exact spawn_android_original() minimal env (no TEMP/TMP) to enforce native-env parity!
        code, frames, raw_out, raw_err = self._run_bootstrap(req_doc, minimal_env=True)
        self.assertEqual(code, 0, f"stderr={raw_err!r}, frames={frames!r}")
        self.assertEqual(raw_err, b"")
        self.assertGreaterEqual(len(frames), 2)
        self.assertEqual(frames[0]["kind"], "accepted")
        self.assertEqual(frames[-1]["kind"], "terminal")
        for seq, frame in enumerate(frames):
            self.assertEqual(frame["protocol"], wire.PROTOCOL)
            self.assertEqual(frame["operationId"], op_id)
            self.assertEqual(frame["sequence"], seq)

        terminal = frames[-1]["payload"]
        wire.validate_terminal(terminal, parsed)
        self.assertEqual(terminal["outcome"], "complete", f"terminal={terminal!r} frames={frames!r}")
        self.assertEqual(terminal["reason"], "none", f"terminal={terminal!r}")
        self.assertEqual(terminal["disposition"], {"work": "removed", "artifacts": "retained-local-result"})
        self.assertTrue(terminal["lifetime"]["complete"])
        self.assertFalse(terminal["lifetime"]["fatal"])
        self.assertTrue(terminal["lifetime"]["contained"])

        op_root = project / ".mobile-release" / "desktop-android-build" / op_id
        self.assertFalse((op_root / "work").exists())
        aab = op_root / "artifacts" / "app-release.aab"
        self.assertTrue(aab.is_file())
        self.assertEqual(terminal["result"]["artifacts"][0]["sha256"], hashlib.sha256(aab.read_bytes()).hexdigest())
        self.assertEqual(terminal["result"]["artifacts"][0]["architectures"], ["arm64-v8a"])

    def test_b_and_c_live_signed_android_build_verifies_signature_and_leaks_zero_secrets(self) -> None:
        op_id = "22" * 16
        project, cfg_raw, ver_raw, cfg_data = self._create_project("proj-signed", include_upload_cert=True)
        req_doc = self._build_request(project, cfg_raw, ver_raw, cfg_data, operation_id=op_id, signed=True)
        parsed = wire.parse_request(
            json.dumps(req_doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        )

        code, frames, raw_out, raw_err = self._run_bootstrap(req_doc, material=self._material_frame())
        self.assertEqual(code, 0, f"stderr={raw_err!r}, frames={frames!r}")
        self.assertEqual(raw_err, b"")
        self.assertEqual(frames[0]["kind"], "accepted")
        self.assertEqual(frames[-1]["kind"], "terminal")
        stages_seen = [f["payload"]["stage"] for f in frames if f["kind"] == "progress"]
        self.assertEqual(stages_seen, list(wire.SIGNED_STAGES), f"frames={frames!r}")

        terminal = frames[-1]["payload"]
        wire.validate_terminal(terminal, parsed)
        self.assertEqual(terminal["outcome"], "complete", f"terminal={terminal!r} frames={frames!r}")
        self.assertEqual(terminal["reason"], "none", f"terminal={terminal!r}")
        self.assertEqual(terminal["disposition"], {"work": "removed", "artifacts": "retained-local-result"})
        self.assertTrue(terminal["lifetime"]["buildInputsClosed"])
        self.assertTrue(terminal["lifetime"]["materialRetired"])
        self.assertEqual(terminal["result"]["assurances"]["signature"], "passed")
        self.assertEqual(terminal["result"]["assurances"]["signer"], "matches-saved-upload-certificate")
        self.assertEqual(terminal["result"]["assurances"]["toolkitSigning"], "local-upload-key-verified")

        # Independent jarsigner.exe -verify -strict and keytool.exe -printcert -jarfile checks!
        op_root = project / ".mobile-release" / "desktop-android-build" / op_id
        aab = op_root / "artifacts" / "app-release.aab"
        self.assertTrue(aab.is_file())
        self.assertFalse((op_root / "work").exists())
        self.assertFalse((project / ".mobile-release" / "build-inputs").exists())

        aab_handle = win_ntfs.open_handle_nofollow(
            str(aab), directory=False, read=True, write=False, create_new=False
        )
        try:
            self.assertTrue(win_ntfs.verify_owner_only_dacl(aab_handle))
        finally:
            win_ntfs.close_handle(aab_handle)

        verify_res = subprocess.run(
            [str(self.jdk_root / "bin" / "jarsigner.exe"), "-verify", "-strict", str(aab)],
            capture_output=True,
            text=True,
        )
        self.assertIn(verify_res.returncode, {0, 4}, verify_res.stdout + verify_res.stderr)
        self.assertRegex(verify_res.stdout + verify_res.stderr, r"(?i)\bjar verified")

        cert_res = subprocess.run(
            [str(self.jdk_root / "bin" / "keytool.exe"), "-printcert", "-jarfile", str(aab)],
            check=True,
            capture_output=True,
            text=True,
        )
        match = re.search(r"SHA256:\s*([0-9A-Fa-f:]{64,95})", cert_res.stdout)
        self.assertIsNotNone(match, cert_res.stdout)
        assert match is not None
        self.assertEqual(match.group(1).replace(":", "").lower(), self.upload_cert_sha256)

        # Zero secret passwords anywhere in stdout, stderr, or retained .mobile-release tree.
        for secret in (self.store_password.encode("utf-8"), self.key_password.encode("utf-8")):
            self.assertNotIn(secret, raw_out)
            self.assertNotIn(secret, raw_err)
            for dirpath, _, filenames in os.walk(project / ".mobile-release"):
                for fname in filenames:
                    self.assertNotIn(secret, (Path(dirpath) / fname).read_bytes())

    def test_d_concurrent_lockfileex_project_conflict_fails_closed(self) -> None:
        op_id = "33" * 16
        project, cfg_raw, ver_raw, cfg_data = self._create_project("proj-locked", include_upload_cert=False)
        req_doc = self._build_request(project, cfg_raw, ver_raw, cfg_data, operation_id=op_id, signed=False)

        # Hold the real Win32 LockFileEx project lock in-process while spawning a concurrent worker!
        with patch.dict(os.environ, {"TEMP": str(self.base), "TMP": str(self.base)}):
            with build_inputs.invocation_custody(project, mode="build") as inv:
                with inv.project(signing_lease=None):
                    code, frames, _, raw_err = self._run_bootstrap(req_doc)

        self.assertEqual(code, 0, f"stderr={raw_err!r}, frames={frames!r}")
        self.assertEqual(frames[-1]["kind"], "terminal")
        terminal = frames[-1]["payload"]
        self.assertEqual(terminal["outcome"], "refused")
        self.assertEqual(terminal["reason"], "project-admission-refused")
        self.assertEqual(terminal["activity"]["command"]["outcome"], "not-dispatched")
        self.assertEqual(terminal["lifetime"]["commands"], 0)
        self.assertTrue(terminal["lifetime"]["complete"])
        self.assertFalse(terminal["lifetime"]["fatal"])

    def test_e_reparse_point_junction_in_toolchain_and_custody_fails_closed(self) -> None:
        # 1. Direct NTFS custody refuses a real directory junction inside a private work dir.
        real_target = self.base / "junction-target"
        real_target.mkdir()
        (real_target / "secret.txt").write_text("do-not-follow", encoding="utf-8")
        priv_work = self.base / "private-work-reparse"
        win_ntfs.create_private_dir(str(priv_work))
        junction_path = priv_work / "injected-junction"
        _create_windows_junction(junction_path, real_target)
        try:
            with self.assertRaises(PermissionError):
                win_ntfs.open_handle_nofollow(
                    str(junction_path), directory=True, read=True, write=False, create_new=False
                )
            with self.assertRaises(PermissionError):
                win_ntfs.stat_path_nofollow_identity(str(junction_path), directory=True)
            with self.assertRaises(PermissionError):
                win_ntfs.path_entry_identity(str(junction_path))
            # Verify target contents remain completely untouched.
            self.assertEqual((real_target / "secret.txt").read_text(encoding="utf-8"), "do-not-follow")
        finally:
            os.rmdir(junction_path)
            os.rmdir(priv_work)

        # 2. Toolchain with an NTFS junction as its root fails closed before Gradle dispatch.
        tc_junction = self.base / "toolchain-junction"
        _create_windows_junction(tc_junction, self.toolchain_root)
        try:
            op_id = "44" * 16
            project, cfg_raw, ver_raw, cfg_data = self._create_project("proj-reparse", include_upload_cert=False)
            # Supply real toolchain_root identity so the failure is specifically the reparse-point check!
            req_doc = self._build_request(
                project, cfg_raw, ver_raw, cfg_data,
                operation_id=op_id, signed=False,
                toolchain_root=self.toolchain_root,
                toolchain_sha=self.toolchain_manifest_sha256,
            )
            req_doc["native"]["toolchain"]["root"] = str(tc_junction)
            code, frames, _, raw_err = self._run_bootstrap(req_doc)
            self.assertEqual(code, 0, f"stderr={raw_err!r}, frames={frames!r}")
            self.assertEqual(frames[-1]["kind"], "terminal")
            terminal = frames[-1]["payload"]
            self.assertEqual(terminal["outcome"], "refused", f"terminal={terminal!r}")
            self.assertIn(terminal["reason"], {"toolchain-unavailable", "toolchain-mismatch"}, f"terminal={terminal!r}")
            self.assertEqual(terminal["activity"]["command"]["outcome"], "not-dispatched")
            self.assertEqual(terminal["lifetime"]["commands"], 0)
        finally:
            os.rmdir(tc_junction)


class WindowsOwnedProcessContainmentTests(unittest.TestCase):
    """Cross-platform unit tests for _run_owned_windows containment & run_owned fail-closed guards."""

    def _fake_proc(self, *, exit_after_polls: int | None = None, returncode: int = 0, hang_stdout: bool = False):
        import io

        class FakeStream:
            def __init__(self, hang: bool):
                self.hang = hang
                self.closed = False
                self._released = threading.Event()
                self._buf = io.BytesIO(b"hello\n")

            def read(self, n: int = -1) -> bytes:
                if self.hang:
                    self._released.wait(timeout=3.0)
                    return b""
                return self._buf.read(n)

            def close(self) -> None:
                self.closed = True

        class FakeProc:
            def __init__(self):
                self.pid = 4242
                self._handle = 999
                self.returncode: int | None = None
                self._polls = 0
                self.terminated = 0
                self.killed = 0
                self.stdout = FakeStream(hang_stdout)
                self.stderr = FakeStream(False)

            def poll(self):
                if self.returncode is not None:
                    return self.returncode
                self._polls += 1
                if exit_after_polls is not None and self._polls >= exit_after_polls:
                    self.returncode = returncode
                return self.returncode

            def terminate(self):
                self.terminated += 1
                self.returncode = 1

            def kill(self):
                self.killed += 1
                self.returncode = 1

            def wait(self, timeout=None):
                if self.returncode is None:
                    self.returncode = 1
                return self.returncode

        return FakeProc()

    def _fake_job_cls(self, *, assign_ok: bool = True, terminate_ok: bool = True):
        events: list[tuple[str, object]] = []

        class FakeJob:
            def __init__(self):
                events.append(("init", None))

            def assign(self, handle: int) -> bool:
                events.append(("assign", handle))
                return assign_ok

            def terminate(self, code: int = 1) -> bool:
                events.append(("terminate", code))
                return terminate_ok

            def close(self) -> None:
                events.append(("close", None))

        return FakeJob, events

    def _call_win(self, guard, *, on_start=None):
        return owned_process._run_owned_windows(
            ["tool.exe"],
            environ=None,
            cwd=None,
            timeout=5,
            capture=True,
            text=True,
            output_limit=4096,
            cancellation=guard,
            on_start=on_start,
        )

    def test_cancellation_process_cleanup_error_terminates_tree_without_unbound_local(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "stdin abort")
        proc = self._fake_proc(exit_after_polls=None)
        job_cls, events = self._fake_job_cls(assign_ok=True, terminate_ok=True)
        with patch.object(owned_process, "_WindowsJobObject", job_cls), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc), \
             patch.object(guard, "check", side_effect=[None, owned_process.ProcessCleanupError("stdin identity changed")]):
            with self.assertRaises(owned_process.ProcessCleanupError) as caught:
                self._call_win(guard)
        self.assertTrue(caught.exception.dispatched)
        self.assertTrue(caught.exception.contained)
        self.assertIn(("terminate", 1), events)
        self.assertIn(("close", None), events)
        self.assertTrue(proc.stdout.closed and proc.stderr.closed)

    def test_job_assign_failure_terminates_once_and_does_not_unbound_local(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "job assign")
        proc = self._fake_proc(exit_after_polls=None)
        job_cls, events = self._fake_job_cls(assign_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc):
            with self.assertRaises(owned_process.ProcessError) as caught:
                self._call_win(guard)
        self.assertTrue(caught.exception.dispatched)
        self.assertEqual(proc.terminated, 1)
        self.assertIn(("close", None), events)

    def test_on_start_exception_terminates_job_tree_and_marks_uncontained_on_terminate_failure(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "on_start boom")
        proc = self._fake_proc(exit_after_polls=None)
        job_cls, events = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc):
            with self.assertRaisesRegex(RuntimeError, "on_start failed"):
                self._call_win(
                    guard,
                    on_start=lambda _pid: (_ for _ in ()).throw(RuntimeError("on_start failed")),
                )
        self.assertIn(("terminate", 1), events)
        self.assertIn(("close", None), events)
        verdict = guard.lifetime_ledger.verdict()
        self.assertFalse(verdict.contained)
        self.assertTrue(verdict.fatal)
        self.assertFalse(verdict.cleanup_complete)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard.check()

    def test_job_terminate_failure_after_normal_exit_fails_closed(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "exit desc")
        proc = self._fake_proc(exit_after_polls=1, returncode=0)
        job_cls, events = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc):
            with self.assertRaises(owned_process.ProcessError) as caught:
                self._call_win(guard)
        self.assertTrue(caught.exception.dispatched)
        self.assertFalse(caught.exception.contained)
        self.assertFalse(caught.exception.cleanup_complete)
        self.assertIn(("terminate", 0), events)
        self.assertIn(("close", None), events)
        verdict = guard.lifetime_ledger.verdict()
        self.assertFalse(verdict.contained)
        self.assertTrue(verdict.fatal)
        self.assertFalse(verdict.cleanup_complete)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard.check()

    def test_stuck_drain_thread_on_real_buffered_pipe_closes_job_without_deadlock(self) -> None:
        guard = DefaultCancellation(owned_process.ProcessCleanupError, "stuck drain")
        proc = self._fake_proc(exit_after_polls=1, returncode=0, hang_stdout=False)
        r_fd, w_fd = os.pipe()
        real_reader = os.fdopen(r_fd, "rb")
        proc.stdout = real_reader
        job_cls, events = self._fake_job_cls(assign_ok=True, terminate_ok=True)
        orig_thread = owned_process.threading.Thread

        class FastJoinThread(orig_thread):
            def join(self, timeout=None):
                super().join(timeout=0.05)

        try:
            started = time.monotonic()
            with patch.object(owned_process, "_WindowsJobObject", job_cls), \
                 patch.object(owned_process.subprocess, "Popen", return_value=proc), \
                 patch.object(owned_process.threading, "Thread", FastJoinThread):
                with self.assertRaises(owned_process.ProcessError) as caught:
                    self._call_win(guard)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 2.0, "finally must not deadlock on real io.BufferedReader")
            self.assertTrue(caught.exception.dispatched)
            self.assertFalse(caught.exception.contained)
            self.assertFalse(caught.exception.cleanup_complete)
            self.assertIn(("close", None), events)
            verdict = guard.lifetime_ledger.verdict()
            self.assertFalse(verdict.contained)
            self.assertTrue(verdict.fatal)
            self.assertFalse(verdict.cleanup_complete)
            with self.assertRaises(owned_process.ProcessCleanupError):
                guard.check()
        finally:
            os.close(w_fd)
            # Drain thread now observes EOF and closes real_reader promptly.
            for _ in range(40):
                if real_reader.closed:
                    break
                time.sleep(0.02)
            if not real_reader.closed:
                real_reader.close()

    def test_except_base_exception_branches_abort_ledger_when_uncontained(self) -> None:
        # 1. ProcessError raised during polling with terminate_ok=False
        guard1 = DefaultCancellation(owned_process.ProcessCleanupError, "poll process error")
        proc1 = self._fake_proc(exit_after_polls=None)
        job_cls1, events1 = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls1), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc1), \
             patch.object(guard1, "check", side_effect=[None, owned_process.ProcessError("poll error")]):
            with self.assertRaises(owned_process.ProcessError) as caught1:
                self._call_win(guard1)
        self.assertTrue(caught1.exception.dispatched)
        self.assertFalse(caught1.exception.contained)
        self.assertFalse(caught1.exception.cleanup_complete)
        self.assertIn(("terminate", 1), events1)
        self.assertIn(("close", None), events1)
        self.assertTrue(guard1.lifetime_ledger.verdict().fatal)
        self.assertFalse(guard1.lifetime_ledger.verdict().cleanup_complete)

        # 2. ProcessInterrupted raised from on_start (exercises except BaseException: with already_terminated=False)
        guard2 = DefaultCancellation(owned_process.ProcessCleanupError, "on_start interrupted")
        proc2 = self._fake_proc(exit_after_polls=None)
        job_cls2, events2 = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls2), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc2):
            with self.assertRaises(owned_process.ProcessInterrupted) as caught2:
                self._call_win(
                    guard2,
                    on_start=lambda _pid: (_ for _ in ()).throw(
                        owned_process.ProcessInterrupted(dispatched=False, contained=True)
                    ),
                )
        self.assertTrue(caught2.exception.dispatched)
        self.assertFalse(caught2.exception.contained)
        self.assertIn(("terminate", 1), events2)
        self.assertIn(("close", None), events2)
        self.assertTrue(guard2.lifetime_ledger.verdict().fatal)
        self.assertFalse(guard2.lifetime_ledger.verdict().cleanup_complete)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard2.check()

        # 3. OSError raised after dispatch (even if root already exited while job_assigned=True)
        guard3 = DefaultCancellation(owned_process.ProcessCleanupError, "oserror after dispatch")
        proc3 = self._fake_proc(exit_after_polls=1, returncode=0)
        proc3.returncode = 0  # Root already exited, but job_assigned=True must still terminate job tree!
        job_cls3, events3 = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls3), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc3):
            with self.assertRaises(owned_process.ProcessError) as caught3:
                self._call_win(
                    guard3,
                    on_start=lambda _pid: (_ for _ in ()).throw(OSError(5, "access denied")),
                )
        self.assertTrue(caught3.exception.dispatched)
        self.assertFalse(caught3.exception.contained)
        self.assertFalse(caught3.exception.cleanup_complete)
        self.assertIn(("terminate", 1), events3)
        self.assertIn(("close", None), events3)
        self.assertTrue(guard3.lifetime_ledger.verdict().fatal)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard3.check()

    def test_interrupt_during_cleanup_preserves_uncontained_abort_and_closes_job(self) -> None:
        # Path A: job.terminate(0) returns False on normal exit, then KeyboardInterrupt
        # interrupts thread.join() — uncontained state & fatal abort must NOT be erased.
        guard_a = DefaultCancellation(owned_process.ProcessCleanupError, "path a interrupt")
        proc_a = self._fake_proc(exit_after_polls=1, returncode=0)
        job_cls_a, events_a = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        orig_thread = owned_process.threading.Thread
        interrupt_once = [True]

        class InterruptFirstJoinThread(orig_thread):
            def join(self, timeout=None):
                if interrupt_once[0]:
                    interrupt_once[0] = False
                    raise KeyboardInterrupt("simulated interrupt during join")
                super().join(timeout=timeout)

        with patch.object(owned_process, "_WindowsJobObject", job_cls_a), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc_a), \
             patch.object(owned_process.threading, "Thread", InterruptFirstJoinThread):
            with self.assertRaises(KeyboardInterrupt):
                self._call_win(guard_a)
        verdict_a = guard_a.lifetime_ledger.verdict()
        self.assertFalse(verdict_a.contained)
        self.assertTrue(verdict_a.fatal)
        self.assertFalse(verdict_a.cleanup_complete)
        self.assertIn(("terminate", 0), events_a)
        self.assertIn(("close", None), events_a)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard_a.check()

        # Path B: on_start fails, then KeyboardInterrupt interrupts proc.wait() inside
        # except BaseException: cleanup — ledger must abort and job.close() must still run.
        guard_b = DefaultCancellation(owned_process.ProcessCleanupError, "path b interrupt")
        proc_b = self._fake_proc(exit_after_polls=None)
        proc_b.wait = Mock(side_effect=KeyboardInterrupt("simulated interrupt during wait"))
        job_cls_b, events_b = self._fake_job_cls(assign_ok=True, terminate_ok=False)
        with patch.object(owned_process, "_WindowsJobObject", job_cls_b), \
             patch.object(owned_process.subprocess, "Popen", return_value=proc_b):
            with self.assertRaises(KeyboardInterrupt):
                self._call_win(
                    guard_b,
                    on_start=lambda _pid: (_ for _ in ()).throw(RuntimeError("on_start failed")),
                )
        verdict_b = guard_b.lifetime_ledger.verdict()
        self.assertFalse(verdict_b.contained)
        self.assertTrue(verdict_b.fatal)
        self.assertFalse(verdict_b.cleanup_complete)
        self.assertIn(("terminate", 1), events_b)
        self.assertIn(("close", None), events_b)
        with self.assertRaises(owned_process.ProcessCleanupError):
            guard_b.check()

    def test_run_owned_on_win32_fails_closed_on_unsupported_scope_or_cleanup_args(self) -> None:
        with patch.object(owned_process.sys, "platform", "win32"):
            for kwargs in (
                {"cleanup": True},
                {"execution_scope": object()},
                {"journal_binding": object()},
                {"_evidence": object()},
            ):
                with self.subTest(kwargs=kwargs), self.assertRaises(owned_process.ProcessError) as caught:
                    owned_process.run_owned(["tool.exe"], **kwargs)
                self.assertFalse(caught.exception.dispatched)


@unittest.skipUnless(sys.platform == "win32", "live bundled libcrypto-3.dll signing runs on Windows only")
class LiveWindowsLibcryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        from mobile_release import _windows_libcrypto as libcrypto

        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._exe_patch = None
        exe_dir = Path(sys.executable).resolve(strict=True).parent
        direct = exe_dir / "libcrypto-3.dll"
        if not direct.is_file():
            # Standard CPython Windows installs (e.g. GitHub Actions setup-python)
            # store libcrypto-3.dll under <prefix>\DLLs; stage a real copy in an
            # owner-only temp runtime dir so production locate_bundled_libcrypto()
            # remains strictly pinned to sys.executable's parent directory.
            dlls_candidate = exe_dir / "DLLs" / "libcrypto-3.dll"
            if not dlls_candidate.is_file():
                self.skipTest("libcrypto-3.dll is not present in this Windows Python installation")
            self._temp_dir = tempfile.TemporaryDirectory(
                prefix="mrk-win-libcrypto-", ignore_cleanup_errors=True
            )
            staged_dir = Path(self._temp_dir.name) / "runtime"
            win_ntfs.create_private_dir(str(staged_dir))
            staged_exe = staged_dir / "python.exe"
            shutil.copy2(sys.executable, staged_exe)
            shutil.copy2(dlls_candidate, staged_dir / "libcrypto-3.dll")
            for extra in ("vcruntime140.dll", "vcruntime140_1.dll"):
                extra_src = exe_dir / extra
                if extra_src.is_file():
                    shutil.copy2(extra_src, staged_dir / extra)
            self._exe_patch = patch.object(sys, "executable", str(staged_exe))
            self._exe_patch.start()

    def tearDown(self) -> None:
        from mobile_release import _windows_libcrypto as libcrypto

        if self._exe_patch is not None:
            self._exe_patch.stop()
        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()
        if self._temp_dir is not None:
            self._temp_dir.cleanup()

    def test_live_es256_and_rs256_sign_and_verify_with_bundled_libcrypto(self) -> None:
        import base64
        from mobile_release import _windows_libcrypto as libcrypto
        from mobile_release import asc_transport, play_dashboard_auth

        # Disposable synthetic test-only P-256 and RSA-2048 keys (same fixtures as unit tests).
        SYNTHETIC_P256_PEM = b"""-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgx1K6kB/kbW0ezwuN
7/L4hhBhVa5EA+mS9y/dU+5pDOehRANCAASHk10/pkokL3lX4pfJNGnbAEUuhpXs
OU+fgx6uwilweY7Rq+1dmJZ4b0sU8UBYU55CmVWB/6C4H1I6hkgsiUBj
-----END PRIVATE KEY-----
"""
        SYNTHETIC_RSA_PEM = b"""-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC9kD1EqRJadIGg
Esyc3H66O97KFNV5aBITsTNjVW+7vnELiudq3Snqy2lsX1pWwoKAEoaeBeXkZwDK
JF9viIrIxb+c7HF5MWpj058BJzqK6VbKL2s5lWu4Pm1Iy8W2VrDj9E8EVbDIl0KS
eXihzVf/H1brnQCaEkRDP5mDBhgtZaIaeBMo3YJcDOkmND75TmMiVfOV+mX2jo03
AqRr8YMlbUW4gcIkQ1Ba56ppIGv0nBGayuqSuUjM2ARvgR7F0LaPT/M4yNR0blBV
7NBQzJR7+4hglmvI91Q2potvE+kAKLC2v0cV5L8rEamdmwy6ow563ZkV54wQTGYY
xYY5o5HTAgMBAAECggEAAaK5nVbPCWYqcIfJewkisCEc6FCv8p5xPCeoVDAnDL/A
3I+TFfkPOlm/wj6RO0HedfjdneNDM33WdXOxvcha1CYOeyv/9kpw9Ji0pYX94yxK
f3ORmKWSSpXfEYeUtZrxGcvEQe1okZu7yVmFsssatGUNxXZBrYcElG+aceMB2SA7
0GXraP8pyx1TM7+WMPZ3zPTK3QpWs5ntm/dm2F3dXOoYAn2KQFUg8N0nlF43hiu6
NNxsaaPH8nyLR3DUxpm/XfL2CTHF82NMNmO8JgsRuHn4COYRnLPzwV3PNCfeZ1eo
nysL6OnZ/fRAhpYFKPiCEcDKDlsrAhRN5lBJbTYq6QKBgQD6cF/oeKi1+XAsinW7
SQF9eHsLTnYgXc+LloRdD3bhZWk6tpvAwjxIqcvkoHhVnCGhNVX/CzY2DyLArD3z
aA7qKHJNjQKsgU7T+cpf3OdRCjtrG4BNLU3XNqar69jyDb2iH5aPath/VVhnj/dW
Vu9p/AIpUUvyfDV/O/7CPg/vDwKBgQDBxdEHANurKCU+LGCci3E4kGnMTQIzWdKV
U4qg2wMdmqxViTOaqXc7ohy14XgppnovmS2ccPebOm7tNMmbtAdWloMqw/2+/8vO
SnYnDLdtYa0Bnli9AjLuht7eeNqSjkXQXBKtgdX+mHhUs4zc3DCyDfooAnH20hCu
4sFsV9aw/QKBgQCoEPP8IcUu4ifKbF0YA6VxW4JPkycpD2uyBJ/th+xC1Piqg1PB
J1indvOzCZHX+gCDnDSLBS4rVzr+TFkC2Wlw8RXMP3504A5TqUWL0caWlyRK+9i9
clLTxARUSeF8h4Ykn8g9lPmXcmHyliXplkvzN0EIE1vBbmPEcDHGjznINwKBgCiy
6M1kw762RuRBI+WdcCFmS6JqhkzMz+snSdWxSn08UHgCwkD42R9AVHFrMvbkjYNT
0/2oyIjlBAl0befzLxtjr5ca5T/psB/bCef3xssFmfXeEVtZi+MHluX5Ukc39Lfn
rtCclZrM4XFA6RQ2d0/ema0vnkouIuzomaGs7V3tAoGBAJsfDJqONcrhyW+0rrb0
VB6M6ZHR4mai2GMXDHosro3FFPxKpVWHEr3KSjQOqNx8Mzd4chjUJFlTsBnMeEam
qZpni++3IuyzvL/TFNLGyvQo92cR2b8AvXrjdDF69us1GAexjHZGdTu1996TBeDs
aUBMkYtWjTKzjA4pT21NPKLG
-----END PRIVATE KEY-----
"""

        # 1. ES256 (App Store Connect P-256)
        p256_spki = libcrypto.extract_p256_public_der(SYNTHETIC_P256_PEM)
        self.assertGreater(len(p256_spki), 64)
        es_msg = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0"
        es_sig = libcrypto.sign_es256_p1363(SYNTHETIC_P256_PEM, es_msg)
        self.assertEqual(len(es_sig), 64)
        s_int = int.from_bytes(es_sig[32:], "big")
        self.assertTrue(1 <= s_int <= libcrypto.P256_ORDER // 2)
        der_sig = asc_transport._jose_signature_to_der(es_sig)
        self.assertTrue(libcrypto.verify_es256_der(p256_spki, es_msg, der_sig))
        self.assertFalse(libcrypto.verify_es256_der(p256_spki, b"tampered", der_sig))

        # Full AscCredentials + AscTransport JWT minting & verification
        creds = asc_transport.AscCredentials(
            "ABCDEFGHIJ", "12345678-1234-1234-1234-123456789abc", SYNTHETIC_P256_PEM
        )
        transport = asc_transport.AscTransport(creds, clock=lambda: 1_700_000_000.0, http=lambda *_: (204, {}, b""))
        jwt = transport.bearer_token()
        hdr, claims, sig_b64 = jwt.split(".")
        raw_sig = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
        self.assertTrue(creds.verify((hdr + "." + claims).encode("ascii"), raw_sig))

        # 2. RS256 (Google Play Service Account RSA-2048)
        self.assertEqual(libcrypto.validate_rsa_private_key(SYNTHETIC_RSA_PEM), 2048)
        rsa_spki = libcrypto.extract_public_key_der(SYNTHETIC_RSA_PEM)
        rs_msg = b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ0ZXN0In0"
        rs_sig = libcrypto.sign_rs256(SYNTHETIC_RSA_PEM, rs_msg)
        self.assertEqual(len(rs_sig), 256)
        self.assertTrue(libcrypto.verify_rs256(rsa_spki, rs_msg, rs_sig))
        self.assertFalse(libcrypto.verify_rs256(rsa_spki, b"tampered", rs_sig))

        # Full Play ServiceAccountTokenProvider assertion signing
        sa_doc = json.dumps({
            "type": "service_account",
            "project_id": "example-project",
            "private_key_id": "a" * 40,
            "private_key": SYNTHETIC_RSA_PEM.decode("ascii"),
            "client_email": "release@example-project.iam.gserviceaccount.com",
            "client_id": "123456789012345678901",
            "token_uri": play_dashboard_auth.TOKEN_ENDPOINT,
        }).encode("ascii")
        account = play_dashboard_auth.parse_service_account(sa_doc)
        assertion = play_dashboard_auth._service_account_assertion(account, (play_dashboard_auth.PLAY_SCOPE,), 1000)
        a_hdr, a_claims, a_sig_b64 = assertion.split(".")
        a_sig = base64.urlsafe_b64decode(a_sig_b64 + "=" * (-len(a_sig_b64) % 4))
        self.assertTrue(libcrypto.verify_rs256(rsa_spki, (a_hdr + "." + a_claims).encode("ascii"), a_sig))

        # 3. Cross-algorithm and malformed key refusal
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.sign_es256_p1363(SYNTHETIC_RSA_PEM, es_msg)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.sign_rs256(SYNTHETIC_P256_PEM, rs_msg)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.validate_rsa_private_key(SYNTHETIC_P256_PEM)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.sign_rs256(b"not-a-valid-pem", rs_msg)

    def test_live_windows_metadata_text_and_release_version_observe(self) -> None:
        from mobile_release import api

        caps = api.execute("capabilities", {})
        methods = {row["method"]: row["available"] for row in caps["methods"]}
        self.assertTrue(methods["metadata.text.observe"])
        self.assertTrue(methods["release.version.observe"])

        with tempfile.TemporaryDirectory(prefix="mrk-win-observe-", ignore_cleanup_errors=True) as tmpdir:
            proj = Path(tmpdir).resolve(strict=True) / "proj-observe"
            (proj / "release" / "metadata" / "android" / "en-US").mkdir(parents=True)
            cfg_data, cfg_raw, ver_raw = build_project_config_and_version()
            cfg_data["metadata"] = {"root": "release/metadata", "androidLocales": ["en-US"], "iosLocales": []}
            cfg_bytes = json.dumps(cfg_data, indent=2).encode("utf-8")
            (proj / "release" / "mobile-release.json").write_bytes(cfg_bytes)
            (proj / "release" / "version.properties").write_bytes(ver_raw)
            (proj / "release" / "metadata" / "android" / "en-US" / "title.txt").write_bytes(b"Live Windows Title")

            meta = api.execute("metadata.text.observe", {
                "root": str(proj), "platform": "android", "locale": "en-US",
            })
            by_id = {row["id"]: row for row in meta["fields"]}
            self.assertEqual(by_id["title.txt"]["state"], "present")
            self.assertEqual(by_id["title.txt"]["text"], "Live Windows Title")
            self.assertEqual(by_id["short_description.txt"]["state"], "absent")

            ver = api.execute("release.version.observe", {"root": str(proj)})
            self.assertEqual(ver["version"], {"name": "1.2.3", "build": 42})
            self.assertEqual(ver["savedConfig"]["bytes"], len(cfg_bytes))
            self.assertEqual(ver["savedVersion"]["bytes"], len(ver_raw))


if __name__ == "__main__":
    unittest.main()
