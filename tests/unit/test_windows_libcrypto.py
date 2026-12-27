"""Unit and Windows live tests for bundled libcrypto-3.dll JWT signing.

Covers:
* Pure-Python strict ASN.1 DER -> IEEE P1363 ECDSA conversion (round-trip,
  zero-padding, low-S normalization, and malformed/oversized/negative refusal).
* Strict bundled DLL path pinning to ``Path(sys.executable).resolve().parent / 'libcrypto-3.dll'``
  with reparse-point, symlink, cross-volume, DACL, and PATH/System32 refusal.
* Mocked OpenSSL 3.x EVP signing, verification, type/size checks, and
  guaranteed ``finally:`` handle/context release + ``OPENSSL_cleanse``.
* ``asc_transport`` and ``play_dashboard_auth`` dispatch on ``win32`` without
  invoking ``/usr/bin/openssl``.
* Live Windows ``libcrypto-3.dll`` real-key ES256 and RS256 signing +
  verification (guarded by ``@unittest.skipUnless(sys.platform == "win32", ...)``).
"""
from __future__ import annotations

import ast
import base64
import ctypes
import json
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from mobile_release import _windows_libcrypto as libcrypto
from mobile_release import _windows_ntfs_custody as win_ntfs
from mobile_release import asc_transport, play_dashboard_auth

# Synthetic test-only P-256 key (same disposable fixture as test_asc_transport.py).
SYNTHETIC_P256_PEM = b"""-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgx1K6kB/kbW0ezwuN
7/L4hhBhVa5EA+mS9y/dU+5pDOehRANCAASHk10/pkokL3lX4pfJNGnbAEUuhpXs
OU+fgx6uwilweY7Rq+1dmJZ4b0sU8UBYU55CmVWB/6C4H1I6hkgsiUBj
-----END PRIVATE KEY-----
"""

# Synthetic test-only 2048-bit RSA key (same disposable fixture as test_play_dashboard_auth.py).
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


def _encode_der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes((n,))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _encode_der_len(len(raw)) + raw


def _encode_der_sig(r: int, s: int) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    return b"\x30" + _encode_der_len(len(body)) + body


class EcdsaDerToP1363Tests(unittest.TestCase):
    def test_round_trip_high_bit_short_and_custom_widths(self):
        cases = [
            (1, 1, 32),
            (0x7F, 0x80, 32),
            ((1 << 255) + 0x12345678, libcrypto.P256_ORDER - 1, 32),
            (0x010203, (1 << 256) - 1, 32),
            ((1 << 383) + 9, 42, 48),
        ]
        for r, s, width in cases:
            with self.subTest(width=width, r_bits=r.bit_length(), s_bits=s.bit_length()):
                der = _encode_der_sig(r, s)
                p1363 = libcrypto.ecdsa_der_to_p1363(der, coordinate_bytes=width)
                self.assertEqual(len(p1363), 2 * width)
                self.assertEqual(int.from_bytes(p1363[:width], "big"), r)
                self.assertEqual(int.from_bytes(p1363[width:], "big"), s)

    def test_low_s_normalization_with_p256_order(self):
        r = 0x123456789ABCDEF0
        low = libcrypto.P256_ORDER // 2
        high = low + 1
        out_low = libcrypto.ecdsa_der_to_p1363(
            _encode_der_sig(r, low), coordinate_bytes=32, curve_order=libcrypto.P256_ORDER, low_s=True
        )
        self.assertEqual(int.from_bytes(out_low[32:], "big"), low)
        out_high = libcrypto.ecdsa_der_to_p1363(
            _encode_der_sig(r, high), coordinate_bytes=32, curve_order=libcrypto.P256_ORDER, low_s=True
        )
        self.assertEqual(int.from_bytes(out_high[:32], "big"), r)
        self.assertEqual(int.from_bytes(out_high[32:], "big"), libcrypto.P256_ORDER - high)
        self.assertLessEqual(int.from_bytes(out_high[32:], "big"), libcrypto.P256_ORDER // 2)

    def test_malformed_negative_zero_non_canonical_and_oversized_der_refused(self):
        valid = _encode_der_sig(12345, 67890)
        bad_inputs = [
            b"",
            b"\x30\x00",
            valid[:-1],  # truncated
            valid + b"\x00",  # trailing byte
            b"\x31" + valid[1:],  # wrong outer tag (SET instead of SEQUENCE)
            b"\x30\x80\x02\x01\x01\x02\x01\x01\x00\x00",  # indefinite length
            b"\x30\x81\x06\x02\x01\x01\x02\x01\x01",  # non-minimal long length (< 0x80)
            b"\x30\x03\x02\x01\x01",  # only one INTEGER
            b"\x30\x09\x02\x01\x01\x02\x01\x01\x02\x01\x01",  # three INTEGERs
            b"\x30\x06\x04\x01\x01\x02\x01\x01",  # wrong child tag
            b"\x30\x06\x02\x01\x80\x02\x01\x01",  # negative r (high bit set, no 0x00)
            b"\x30\x06\x02\x01\x01\x02\x01\xff",  # negative s
            b"\x30\x07\x02\x02\x00\x7f\x02\x01\x01",  # non-canonical leading zero
            b"\x30\x06\x02\x01\x00\x02\x01\x01",  # r == 0
            b"\x30\x06\x02\x01\x01\x02\x01\x00",  # s == 0
            b"\x30\x05\x02\x00\x02\x01\x01",  # empty INTEGER
            _encode_der_sig(1 << 256, 1),  # oversized r (> 32 bytes)
            _encode_der_sig(1, 1 << 256),  # oversized s (> 32 bytes)
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad.hex()), self.assertRaises(libcrypto.WindowsLibcryptoError):
                libcrypto.ecdsa_der_to_p1363(bad, coordinate_bytes=32)
        for bad_type in (None, "3006020101020101", bytearray(valid)):
            with self.assertRaises(libcrypto.WindowsLibcryptoError):
                libcrypto.ecdsa_der_to_p1363(bad_type)  # type: ignore[arg-type]
        # Order overflow refused when curve_order is given.
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.ecdsa_der_to_p1363(
                _encode_der_sig(libcrypto.P256_ORDER, 1),
                coordinate_bytes=32,
                curve_order=libcrypto.P256_ORDER,
            )
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            libcrypto.ecdsa_der_to_p1363(valid, coordinate_bytes=32, low_s=True)


class _FakeWindowsPath:
    """Minimal stand-in for Path(validated_exe).resolve(strict=True) on non-Windows unit hosts."""

    def __init__(self, text: str) -> None:
        self._p = PureWindowsPath(text)

    def resolve(self, strict: bool = False) -> _FakeWindowsPath:
        return self

    @property
    def parent(self) -> _FakeWindowsPath:
        return _FakeWindowsPath(str(self._p.parent))

    @property
    def name(self) -> str:
        return self._p.name

    def __str__(self) -> str:
        return str(self._p)

    def __eq__(self, other: object) -> bool:
        return str(self) == str(other)


class PathPinningAndCustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()

    def tearDown(self) -> None:
        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()

    def test_non_win32_refuses_location(self):
        with patch.object(libcrypto.sys, "platform", "linux"):
            with self.assertRaises(libcrypto.WindowsLibcryptoError):
                libcrypto.locate_bundled_libcrypto()

    def _run_locate(
        self,
        *,
        exe: str = r"C:\Program Files\MobileReleaseKit\python\python.exe",
        dir_mode: int = stat.S_IFDIR | 0o755,
        dir_attrs: int = libcrypto.FILE_ATTRIBUTE_DIRECTORY,
        dir_vol: int = 100,
        dir_dacl: bool = True,
        dll_mode: int = stat.S_IFREG | 0o644,
        dll_attrs: int = 0x80,
        dll_size: int = 4_000_000,
        dll_vol: int = 100,
        dll_dacl: bool = True,
        dll_missing: bool = False,
    ):
        runtime_dir = str(PureWindowsPath(exe).parent)
        dll_str = runtime_dir + r"\libcrypto-3.dll"
        closed_handles: list[int] = []

        def fake_lstat(p: str):
            if p == runtime_dir:
                return types.SimpleNamespace(st_mode=dir_mode, st_size=0, st_file_attributes=dir_attrs)
            if p == dll_str:
                if dll_missing:
                    raise FileNotFoundError(p)
                return types.SimpleNamespace(st_mode=dll_mode, st_size=dll_size, st_file_attributes=dll_attrs)
            raise AssertionError(f"unexpected lstat path: {p}")

        def fake_open_handle(path: str, *, directory: bool, read: bool, write: bool, create_new: bool, **_kw):
            self.assertFalse(read)
            self.assertFalse(write)
            self.assertFalse(create_new)
            if directory and path == runtime_dir:
                return 101
            if not directory and path == dll_str:
                return 202
            raise AssertionError(f"unexpected open_handle_nofollow: {path!r} dir={directory}")

        def fake_file_info(handle: int):
            if handle == 101:
                return (dir_vol, 1, b"\x01" * 16, dir_attrs, 1, 0, 0, 0)
            if handle == 202:
                return (dll_vol, 2, b"\x02" * 16, dll_attrs, 1, dll_size, 0, 0)
            raise AssertionError(f"unexpected handle: {handle}")

        def fake_dacl(handle: int) -> bool:
            if handle == 101:
                return dir_dacl
            if handle == 202:
                return dll_dacl
            raise AssertionError(f"unexpected dacl handle: {handle}")

        with (
            patch.object(libcrypto.sys, "platform", "win32"),
            patch.object(libcrypto.sys, "executable", exe),
            patch.object(libcrypto, "Path", _FakeWindowsPath),
            patch.object(libcrypto.os, "lstat", side_effect=fake_lstat),
            patch.object(win_ntfs, "open_handle_nofollow", side_effect=fake_open_handle),
            patch.object(win_ntfs, "handle_file_info", side_effect=fake_file_info),
            patch.object(win_ntfs, "verify_immutable_or_owner_only_dacl", side_effect=fake_dacl),
            patch.object(win_ntfs, "close_handle", side_effect=closed_handles.append),
        ):
            return libcrypto.locate_bundled_libcrypto(), closed_handles

    def test_valid_bundled_dll_passes_and_closes_handles(self):
        located, closed = self._run_locate()
        self.assertEqual(str(located), r"C:\Program Files\MobileReleaseKit\python\libcrypto-3.dll")
        self.assertEqual(closed, [101, 202])

    def test_refuses_relative_unc_reparse_symlink_cross_volume_dacl_missing_and_oversized(self):
        cases = [
            ("relative_exe", {"exe": r"python\python.exe"}),
            ("unc_exe", {"exe": r"\\server\share\python\python.exe"}),
            ("missing_dll", {"dll_missing": True}),
            ("dll_reparse_attr", {"dll_attrs": libcrypto.FILE_ATTRIBUTE_REPARSE_POINT}),
            ("dll_symlink_mode", {"dll_mode": stat.S_IFLNK | 0o777}),
            ("dir_reparse_attr", {"dir_attrs": libcrypto.FILE_ATTRIBUTE_DIRECTORY | libcrypto.FILE_ATTRIBUTE_REPARSE_POINT}),
            ("dir_unsafe_dacl", {"dir_dacl": False}),
            ("dll_unsafe_dacl", {"dll_dacl": False}),
            ("cross_volume", {"dir_vol": 100, "dll_vol": 200}),
            ("dll_is_dir", {"dll_mode": stat.S_IFDIR | 0o755}),
            ("dll_empty", {"dll_size": 0}),
            ("dll_oversized", {"dll_size": libcrypto.MAX_DLL_BYTES + 1}),
        ]
        for label, kwargs in cases:
            with self.subTest(case=label), self.assertRaises(libcrypto.WindowsLibcryptoError):
                self._run_locate(**kwargs)

    def test_load_uses_windll_with_use_last_error_and_restricted_winmode(self):
        calls = []

        class _FakeFn:
            argtypes = None
            restype = None

        class _FakeDll:
            def __getattr__(self, name: str):
                fn = _FakeFn()
                setattr(self, name, fn)
                return fn

        def fake_windll(path, *, use_last_error=False, winmode=0):
            calls.append((path, use_last_error, winmode))
            return _FakeDll()

        expected = r"C:\Program Files\MobileReleaseKit\python\libcrypto-3.dll"
        with (
            patch.object(libcrypto, "locate_bundled_libcrypto", return_value=_FakeWindowsPath(expected)),
            patch.object(libcrypto.ctypes, "WinDLL", side_effect=fake_windll, create=True),
        ):
            first = libcrypto._load_libcrypto()
            second = libcrypto._load_libcrypto()
        self.assertIs(first, second)
        self.assertEqual(calls, [(expected, True, libcrypto.LIBCRYPTO_WINMODE)])
        # Ensure module code never accesses ctypes.windll (check AST, not docstring).
        tree = ast.parse(Path(libcrypto.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotEqual(node.attr, "windll")
            elif isinstance(node, ast.Name):
                self.assertNotEqual(node.id, "windll")


class MockedEvpSigningAndCleanupTests(unittest.TestCase):
    def _make_mock_dll(
        self,
        *,
        alg: bytes = b"EC",
        bits: int = 256,
        group: bytes = b"prime256v1",
        pkey_check_rc: int = 1,
        sign_output: bytes | None = None,
        sign_fail: bool = False,
        verify_rc: int = 1,
        spki_der: bytes = b"\x30\x03\x05\x00",
    ):
        events: list[str] = []
        cleansed: list[bytes] = []

        class _MockDll:
            pass

        dll = _MockDll()

        def mk(fn):
            fn.argtypes = None
            fn.restype = None
            return fn

        def bio_new(ptr, length):
            events.append("BIO_new_mem_buf")
            return 1001

        def bio_free(bio):
            events.append(f"BIO_free:{bio}")
            return 1

        def pem_read(bio, x, cb, u):
            events.append(f"PEM_read_bio_PrivateKey:{bio}")
            # Confirm passphrase callback refuses prompting by returning -1.
            self.assertEqual(cb(None, 0, 0, None), -1)
            return 2002

        def pkey_free(pkey):
            events.append(f"EVP_PKEY_free:{pkey}")

        def pkey_is_a(pkey, name):
            return 1 if name == alg else 0

        def pkey_get_bits(pkey):
            return bits

        def pkey_get_utf8(pkey, key_name, out_buf, max_sz, out_len_ptr):
            if key_name == b"group":
                out_buf.value = group
                out_len_ptr._obj.value = len(group)
                return 1
            return 0

        def pkey_ctx_new(libctx, pkey, propq):
            events.append("EVP_PKEY_CTX_new_from_pkey")
            return 3003

        def pkey_ctx_free(ctx):
            events.append(f"EVP_PKEY_CTX_free:{ctx}")

        def pkey_check(ctx):
            events.append("EVP_PKEY_check")
            return pkey_check_rc

        def i2d_pubkey(pkey, pp):
            if pp is None:
                return len(spki_der)
            addr = pp._obj.value
            ctypes.memmove(addr, spki_der, len(spki_der))
            pp._obj.value = addr + len(spki_der)
            return len(spki_der)

        def d2i_pubkey(a, pp, length):
            events.append("d2i_PUBKEY")
            pp._obj.value = pp._obj.value + length
            return 2099

        def md_ctx_new():
            events.append("EVP_MD_CTX_new")
            return 4004

        def md_ctx_free(ctx):
            events.append(f"EVP_MD_CTX_free:{ctx}")

        def evp_sha256():
            return 5005

        def sign_init(ctx, pctx, md, engine, pkey):
            events.append("EVP_DigestSignInit")
            return 1

        def digest_sign(ctx, sigret, siglen_ptr, tbs, tbslen):
            if sign_fail:
                return 0
            payload = sign_output if sign_output is not None else _encode_der_sig(0x1111, 0x2222)
            if sigret is None:
                siglen_ptr._obj.value = len(payload)
                return 1
            ctypes.memmove(sigret.value, payload, len(payload))
            siglen_ptr._obj.value = len(payload)
            return 1

        def verify_init(ctx, pctx, md, engine, pkey):
            events.append("EVP_DigestVerifyInit")
            return 1

        def digest_verify(ctx, sigret, siglen, tbs, tbslen):
            events.append("EVP_DigestVerify")
            return verify_rc

        def cleanse(ptr, length):
            events.append(f"OPENSSL_cleanse:{length}")
            cleansed.append(ctypes.string_at(ptr.value, length))
            ctypes.memset(ptr.value, 0, length)

        def clear_error():
            events.append("ERR_clear_error")

        for name, fn in [
            ("BIO_new_mem_buf", bio_new),
            ("BIO_free", bio_free),
            ("PEM_read_bio_PrivateKey", pem_read),
            ("EVP_PKEY_free", pkey_free),
            ("EVP_PKEY_is_a", pkey_is_a),
            ("EVP_PKEY_get_bits", pkey_get_bits),
            ("EVP_PKEY_get_utf8_string_param", pkey_get_utf8),
            ("EVP_PKEY_CTX_new_from_pkey", pkey_ctx_new),
            ("EVP_PKEY_CTX_free", pkey_ctx_free),
            ("EVP_PKEY_check", pkey_check),
            ("i2d_PUBKEY", i2d_pubkey),
            ("d2i_PUBKEY", d2i_pubkey),
            ("EVP_MD_CTX_new", md_ctx_new),
            ("EVP_MD_CTX_free", md_ctx_free),
            ("EVP_sha256", evp_sha256),
            ("EVP_DigestSignInit", sign_init),
            ("EVP_DigestSign", digest_sign),
            ("EVP_DigestVerifyInit", verify_init),
            ("EVP_DigestVerify", digest_verify),
            ("OPENSSL_cleanse", cleanse),
            ("ERR_clear_error", clear_error),
        ]:
            setattr(dll, name, mk(fn))

        return libcrypto._LibCrypto(dll), events, cleansed

    def test_mocked_es256_signing_cleanses_and_frees_on_success_and_failure(self):
        high_s = libcrypto.P256_ORDER - 99
        wrapper, events, cleansed = self._make_mock_dll(
            alg=b"EC", bits=256, group=b"prime256v1", sign_output=_encode_der_sig(77, high_s)
        )
        sig = wrapper.sign_es256_p1363(SYNTHETIC_P256_PEM, b"jwt-header.jwt-claims")
        self.assertEqual(len(sig), 64)
        self.assertEqual(int.from_bytes(sig[:32], "big"), 77)
        self.assertEqual(int.from_bytes(sig[32:], "big"), 99)
        self.assertIn("EVP_MD_CTX_free:4004", events)
        self.assertIn("EVP_PKEY_free:2002", events)
        self.assertIn("BIO_free:1001", events)
        self.assertIn(f"OPENSSL_cleanse:{len(SYNTHETIC_P256_PEM)}", events)
        self.assertIn("ERR_clear_error", events)
        self.assertEqual(cleansed, [SYNTHETIC_P256_PEM])

        # Failure path still frees EVP_MD_CTX, EVP_PKEY, BIO and cleanses PEM buffer.
        fail_wrapper, fail_events, _ = self._make_mock_dll(alg=b"EC", bits=256, sign_fail=True)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            fail_wrapper.sign_es256_p1363(SYNTHETIC_P256_PEM, b"msg")
        self.assertIn("EVP_MD_CTX_free:4004", fail_events)
        self.assertIn("EVP_PKEY_free:2002", fail_events)
        self.assertIn("BIO_free:1001", fail_events)
        self.assertIn(f"OPENSSL_cleanse:{len(SYNTHETIC_P256_PEM)}", fail_events)

    def test_mocked_rs256_signing_and_validation_enforce_algorithm_and_bit_bounds(self):
        raw_sig = b"\xAB" * 256
        wrapper, events, _ = self._make_mock_dll(alg=b"RSA", bits=2048, sign_output=raw_sig)
        self.assertEqual(wrapper.validate_rsa_private_key(SYNTHETIC_RSA_PEM), 2048)
        self.assertIn("EVP_PKEY_CTX_free:3003", events)
        self.assertEqual(wrapper.sign_rs256(SYNTHETIC_RSA_PEM, b"rs256-input"), raw_sig)
        self.assertTrue(wrapper._verify_sha256(b"\x30\x03\x05\x00", b"rs256-input", raw_sig, expect_alg=b"RSA"))

        # Reject weak 1024-bit RSA key, failed EVP_PKEY_check, and wrong algorithm.
        weak, _, _ = self._make_mock_dll(alg=b"RSA", bits=1024, sign_output=b"\x01" * 128)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            weak.validate_rsa_private_key(SYNTHETIC_RSA_PEM)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            weak.sign_rs256(SYNTHETIC_RSA_PEM, b"msg")
        bad_check, bad_events, _ = self._make_mock_dll(alg=b"RSA", bits=2048, pkey_check_rc=0)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            bad_check.validate_rsa_private_key(SYNTHETIC_RSA_PEM)
        self.assertIn("EVP_PKEY_CTX_free:3003", bad_events)
        wrong_alg, _, _ = self._make_mock_dll(alg=b"EC", bits=256)
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            wrong_alg.sign_rs256(SYNTHETIC_P256_PEM, b"msg")
        wrong_curve, _, _ = self._make_mock_dll(alg=b"EC", bits=256, group=b"secp256k1")
        with self.assertRaises(libcrypto.WindowsLibcryptoError):
            wrong_curve.sign_es256_p1363(SYNTHETIC_P256_PEM, b"msg")

    def test_asc_and_play_dispatch_to_windows_libcrypto_without_spawning_openssl(self):
        fake_sig = b"\x01" * 32 + b"\x02" * 32
        with (
            patch.object(asc_transport.sys, "platform", "win32"),
            patch.object(asc_transport, "_run_openssl", side_effect=AssertionError("must not invoke /usr/bin/openssl")),
            patch.object(libcrypto, "sign_es256_p1363", return_value=fake_sig) as sign_mock,
            patch.object(libcrypto, "verify_es256_der", return_value=True) as verify_mock,
        ):
            self.assertEqual(asc_transport.sign_es256(SYNTHETIC_P256_PEM, b"hello"), fake_sig)
            sign_mock.assert_called_once()
            self.assertTrue(asc_transport.verify_es256(
                (0x87935D3FA64A242F7957E297C93469DB00452E8695EC394F9F831EAEC2297079,
                 0x8ED1ABED5D9896786F4B14F14058539E42995581FFA0B81F523A86482C894063),
                b"hello",
                fake_sig,
            ))
            verify_mock.assert_called_once()

        fake_rsa_sig = b"\xCC" * 256
        with (
            patch.object(play_dashboard_auth.sys, "platform", "win32"),
            patch.object(play_dashboard_auth, "_openssl", side_effect=AssertionError("must not invoke /usr/bin/openssl")),
            patch.object(libcrypto, "validate_rsa_private_key", return_value=2048) as val_mock,
            patch.object(libcrypto, "sign_rs256", return_value=fake_rsa_sig) as rs_mock,
        ):
            rsa_text = SYNTHETIC_RSA_PEM.decode("ascii")
            self.assertEqual(play_dashboard_auth.parse_rsa_private_key(rsa_text), rsa_text)
            val_mock.assert_called_once()
            self.assertEqual(play_dashboard_auth._sign_rs256(rsa_text, b"jwt-input"), fake_rsa_sig)
            rs_mock.assert_called_once()


@unittest.skipUnless(sys.platform == "win32", "live bundled libcrypto-3.dll signing runs on Windows only")
class LiveWindowsLibcryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._exe_patch = None
        exe_dir = Path(sys.executable).resolve(strict=True).parent
        direct = exe_dir / "libcrypto-3.dll"
        if not direct.is_file():
            # Standard CPython Windows installs (e.g. GitHub Actions setup-python)
            # store libcrypto-3.dll under <prefix>\DLLs; stage a real copy in a
            # private temp runtime dir so production locate_bundled_libcrypto()
            # remains strictly pinned to sys.executable's parent directory.
            dlls_candidate = exe_dir / "DLLs" / "libcrypto-3.dll"
            if not dlls_candidate.is_file():
                self.skipTest("libcrypto-3.dll is not present in this Windows Python installation")
            self._temp_dir = tempfile.TemporaryDirectory(prefix="mrk-win-libcrypto-")
            staged_dir = Path(self._temp_dir.name)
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
        if self._exe_patch is not None:
            self._exe_patch.stop()
        with libcrypto._CACHE_LOCK:
            libcrypto._LIB_CACHE.clear()
        if self._temp_dir is not None:
            self._temp_dir.cleanup()

    def test_live_es256_and_rs256_sign_and_verify_with_bundled_libcrypto(self):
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


if __name__ == "__main__":
    unittest.main()
