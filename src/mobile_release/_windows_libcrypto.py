"""Windows bundled OpenSSL 3.x (libcrypto-3.dll) EVP JWT signing primitive.

Loads ``libcrypto-3.dll`` EXCLUSIVELY from the embedded CPython runtime
directory next to ``sys.executable`` after verifying via ``lstat`` and
``_windows_ntfs_custody`` that both the runtime directory and DLL are ordinary
non-reparse local NTFS objects with protected/immutable or owner-only DACLs.

Never searches ``PATH``, ``System32``, ``DLLs``, or the current working
directory for ``libcrypto-3.dll``. Never uses ``ctypes.windll``. Always loads
via ``ctypes.WinDLL(..., use_last_error=True, winmode=...)`` with strict
``argtypes``/``restype`` declarations and deterministic ``finally:`` cleanup
plus ``OPENSSL_cleanse`` scrubbing of private-key buffers.
"""
from __future__ import annotations

import ctypes
import os
import stat
import sys
import threading
from pathlib import Path, PureWindowsPath
from typing import Any

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# Restrict DLL dependency resolution strictly to the bundled runtime directory
# (e.g. VCRUNTIME140.dll) and System32 (KERNEL32/WS2_32/CRYPT32/BCRYPT/UCRT);
# never search CWD or ambient PATH.
LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x00000100
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
LIBCRYPTO_WINMODE = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32

FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

MAX_DLL_BYTES = 64 * 1024 * 1024
MAX_PRIVATE_KEY_BYTES = 32 * 1024
MAX_PUBLIC_DER_BYTES = 16 * 1024
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_ECDSA_DER_BYTES = 128
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192

_P256_GROUP_NAMES = frozenset({b"prime256v1", b"P-256", b"secp256r1"})

_CACHE_LOCK = threading.Lock()
_LIB_CACHE: dict[str, _LibCrypto] = {}


class WindowsLibcryptoError(RuntimeError):
    """Fixed private diagnostic; never exposes key bytes, signatures or paths."""


# ---------------------------------------------------------------------------
# Pure-Python strict ASN.1 DER -> IEEE P1363 ECDSA signature conversion
# ---------------------------------------------------------------------------


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    if offset < 0 or offset + 2 > len(data):
        raise WindowsLibcryptoError("Malformed ECDSA DER signature.")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise WindowsLibcryptoError("Malformed ECDSA DER signature.")
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise WindowsLibcryptoError("Indefinite-length ECDSA DER signature is refused.")
    else:
        count = first & 0x7F
        if count > 4 or offset + count > len(data):
            raise WindowsLibcryptoError("Malformed ECDSA DER signature length.")
        if data[offset] == 0:
            raise WindowsLibcryptoError("Non-canonical ECDSA DER length encoding.")
        length = int.from_bytes(data[offset:offset + count], "big")
        if length < 0x80:
            raise WindowsLibcryptoError("Non-canonical ECDSA DER length encoding.")
        offset += count
    end = offset + length
    if end > len(data):
        raise WindowsLibcryptoError("Truncated ECDSA DER signature.")
    return tag, offset, end


def _parse_der_positive_int(data: bytes, start: int, end: int, coordinate_bytes: int) -> int:
    width = end - start
    if width <= 0 or width > coordinate_bytes + 1:
        raise WindowsLibcryptoError("ECDSA DER integer length is out of bounds.")
    if data[start] & 0x80:
        raise WindowsLibcryptoError("Negative ECDSA DER integer is refused.")
    if width > 1 and data[start] == 0x00 and (data[start + 1] & 0x80) == 0:
        raise WindowsLibcryptoError("Non-canonical leading zero in ECDSA DER integer.")
    value = int.from_bytes(data[start:end], "big")
    if value <= 0 or value >= (1 << (8 * coordinate_bytes)):
        raise WindowsLibcryptoError("ECDSA DER integer is out of range.")
    return value


def ecdsa_der_to_p1363(
    der: bytes,
    coordinate_bytes: int = 32,
    *,
    curve_order: int | None = None,
    low_s: bool = False,
) -> bytes:
    """Convert strict ASN.1 DER ``SEQUENCE { INTEGER r, INTEGER s }`` to IEEE P1363 ``r || s``.

    Rejects trailing bytes, non-minimal DER lengths, indefinite lengths,
    negative or zero integers, non-canonical leading zeros, and oversized
    coordinates. When ``curve_order`` is provided, requires ``1 <= r, s < curve_order``.
    When ``low_s`` is True, normalizes ``s`` into ``[1, curve_order // 2]``.
    """
    if type(coordinate_bytes) is not int or not (1 <= coordinate_bytes <= 128):
        raise WindowsLibcryptoError("Invalid ECDSA coordinate size.")
    if curve_order is not None and (type(curve_order) is not int or curve_order <= 2):
        raise WindowsLibcryptoError("Invalid ECDSA curve order.")
    if low_s and curve_order is None:
        raise WindowsLibcryptoError("Low-S normalization requires an explicit curve order.")
    max_der = 8 + 2 * (coordinate_bytes + 4)
    if type(der) is not bytes or not (6 <= len(der) <= max_der):
        raise WindowsLibcryptoError("ECDSA DER signature length is out of bounds.")
    outer_tag, body_start, body_end = _read_der_tlv(der, 0)
    if outer_tag != 0x30 or body_end != len(der):
        raise WindowsLibcryptoError("ECDSA DER signature must be an exact SEQUENCE.")
    r_tag, r_start, r_end = _read_der_tlv(der, body_start)
    if r_tag != 0x02 or r_end >= body_end:
        raise WindowsLibcryptoError("ECDSA DER signature is missing INTEGER r.")
    s_tag, s_start, s_end = _read_der_tlv(der, r_end)
    if s_tag != 0x02 or s_end != body_end:
        raise WindowsLibcryptoError("ECDSA DER signature must contain exactly two INTEGERs.")
    r = _parse_der_positive_int(der, r_start, r_end, coordinate_bytes)
    s = _parse_der_positive_int(der, s_start, s_end, coordinate_bytes)
    if curve_order is not None:
        if not (1 <= r < curve_order and 1 <= s < curve_order):
            raise WindowsLibcryptoError("ECDSA signature integer exceeds curve order.")
        if low_s and s > curve_order // 2:
            s = curve_order - s
    return r.to_bytes(coordinate_bytes, "big") + s.to_bytes(coordinate_bytes, "big")


# ---------------------------------------------------------------------------
# Strict bundled libcrypto-3.dll location and custody verification
# ---------------------------------------------------------------------------


def _require_win32() -> None:
    if sys.platform != "win32":
        raise WindowsLibcryptoError("Windows bundled libcrypto-3.dll is only available on Windows.")


def locate_bundled_libcrypto() -> Path:
    """Locate and verify ``Path(sys.executable).resolve().parent / 'libcrypto-3.dll'``.

    Refuses non-Windows hosts, relative paths, UNC/device paths, reparse points,
    cross-volume targets, and writable non-owner DACLs. Never searches ``PATH``
    or ``System32``.
    """
    _require_win32()
    from . import _windows_ntfs_custody as win_ntfs

    exe_raw = sys.executable
    if type(exe_raw) is not str or not exe_raw or "\x00" in exe_raw:
        raise WindowsLibcryptoError("Bundled Python executable path is unavailable.")
    try:
        validated_exe = win_ntfs.validate_windows_local_path(exe_raw)
    except OSError:
        raise WindowsLibcryptoError("Bundled Python executable path is not a valid local path.") from None
    try:
        exe_resolved = Path(validated_exe).resolve(strict=True)
    except OSError:
        raise WindowsLibcryptoError("Bundled Python executable path could not be resolved.") from None

    runtime_dir = exe_resolved.parent
    try:
        runtime_dir_str = win_ntfs.validate_windows_local_path(str(runtime_dir))
    except OSError:
        raise WindowsLibcryptoError("Bundled Python runtime directory is invalid.") from None

    try:
        dir_lstat = os.lstat(runtime_dir_str)
    except OSError:
        raise WindowsLibcryptoError("Bundled Python runtime directory could not be inspected.") from None
    if (
        not stat.S_ISDIR(dir_lstat.st_mode)
        or stat.S_ISLNK(dir_lstat.st_mode)
        or (getattr(dir_lstat, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    ):
        raise WindowsLibcryptoError("Bundled Python runtime directory is unsafe.")

    try:
        dir_handle = win_ntfs.open_handle_nofollow(
            runtime_dir_str, directory=True, read=False, write=False, create_new=False
        )
    except OSError:
        raise WindowsLibcryptoError("Bundled Python runtime directory custody check failed.") from None
    try:
        dir_vol, _, _, dir_attrs, _, _, _, _ = win_ntfs.handle_file_info(dir_handle)
        if (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 or (dir_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0:
            raise WindowsLibcryptoError("Bundled Python runtime directory is a reparse point.")
        if not win_ntfs.verify_immutable_or_owner_only_dacl(dir_handle):
            raise WindowsLibcryptoError("Bundled Python runtime directory permissions are unsafe.")
    except WindowsLibcryptoError:
        raise
    except OSError:
        raise WindowsLibcryptoError("Bundled Python runtime directory custody check failed.") from None
    finally:
        try:
            win_ntfs.close_handle(dir_handle)
        except OSError:
            pass

    try:
        dll_str = win_ntfs.win_join_checked(runtime_dir_str, "libcrypto-3.dll")
    except OSError:
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll path is invalid.") from None
    dll_win = PureWindowsPath(dll_str)
    if dll_win.parent != PureWindowsPath(runtime_dir_str) or dll_win.name != "libcrypto-3.dll":
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll path escaped runtime directory.")
    dll_path = Path(dll_str)

    try:
        dll_lstat = os.lstat(dll_str)
    except OSError:
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll is missing from the Python runtime.") from None
    if (
        not stat.S_ISREG(dll_lstat.st_mode)
        or stat.S_ISLNK(dll_lstat.st_mode)
        or (getattr(dll_lstat, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        or not (0 < dll_lstat.st_size <= MAX_DLL_BYTES)
    ):
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll is not an ordinary regular file.")

    try:
        dll_handle = win_ntfs.open_handle_nofollow(
            dll_str, directory=False, read=False, write=False, create_new=False
        )
    except OSError:
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll custody check failed.") from None
    try:
        dll_vol, _, _, dll_attrs, _, dll_size, _, _ = win_ntfs.handle_file_info(dll_handle)
        if (
            (dll_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            or (dll_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            or dll_vol != dir_vol
            or not (0 < dll_size <= MAX_DLL_BYTES)
        ):
            raise WindowsLibcryptoError("Bundled libcrypto-3.dll failed NTFS identity checks.")
        if not win_ntfs.verify_immutable_or_owner_only_dacl(dll_handle):
            raise WindowsLibcryptoError("Bundled libcrypto-3.dll permissions are unsafe.")
    except WindowsLibcryptoError:
        raise
    except OSError:
        raise WindowsLibcryptoError("Bundled libcrypto-3.dll custody check failed.") from None
    finally:
        try:
            win_ntfs.close_handle(dll_handle)
        except OSError:
            pass

    return dll_path


# ---------------------------------------------------------------------------
# Explicitly typed OpenSSL 3.x EVP wrapper
# ---------------------------------------------------------------------------


_PEM_PASSWORD_CB = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
)


def _refuse_passphrase(_buf: Any, _size: int, _rwflag: int, _userdata: Any) -> int:
    # Always fail encrypted PEM decryption immediately; never prompt a console/TTY.
    return -1


class _LibCrypto:
    """Strictly typed OpenSSL 3.x ``libcrypto-3.dll`` EVP binding."""

    def __init__(self, dll: Any) -> None:
        self._dll = dll
        self._no_passphrase_cb = _PEM_PASSWORD_CB(_refuse_passphrase)

        dll.BIO_new_mem_buf.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.BIO_new_mem_buf.restype = ctypes.c_void_p

        dll.BIO_free.argtypes = [ctypes.c_void_p]
        dll.BIO_free.restype = ctypes.c_int

        dll.PEM_read_bio_PrivateKey.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            _PEM_PASSWORD_CB,
            ctypes.c_void_p,
        ]
        dll.PEM_read_bio_PrivateKey.restype = ctypes.c_void_p

        dll.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        dll.EVP_PKEY_free.restype = None

        dll.EVP_PKEY_is_a.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        dll.EVP_PKEY_is_a.restype = ctypes.c_int

        dll.EVP_PKEY_get_bits.argtypes = [ctypes.c_void_p]
        dll.EVP_PKEY_get_bits.restype = ctypes.c_int

        dll.EVP_PKEY_get_utf8_string_param.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        dll.EVP_PKEY_get_utf8_string_param.restype = ctypes.c_int

        dll.EVP_PKEY_CTX_new_from_pkey.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_char_p,
        ]
        dll.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p

        dll.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
        dll.EVP_PKEY_CTX_free.restype = None

        dll.EVP_PKEY_check.argtypes = [ctypes.c_void_p]
        dll.EVP_PKEY_check.restype = ctypes.c_int

        dll.i2d_PUBKEY.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        dll.i2d_PUBKEY.restype = ctypes.c_int

        dll.d2i_PUBKEY.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_long,
        ]
        dll.d2i_PUBKEY.restype = ctypes.c_void_p

        dll.EVP_MD_CTX_new.argtypes = []
        dll.EVP_MD_CTX_new.restype = ctypes.c_void_p

        dll.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        dll.EVP_MD_CTX_free.restype = None

        dll.EVP_sha256.argtypes = []
        dll.EVP_sha256.restype = ctypes.c_void_p

        dll.EVP_DigestSignInit.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        dll.EVP_DigestSignInit.restype = ctypes.c_int

        dll.EVP_DigestSign.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        dll.EVP_DigestSign.restype = ctypes.c_int

        dll.EVP_DigestVerifyInit.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        dll.EVP_DigestVerifyInit.restype = ctypes.c_int

        dll.EVP_DigestVerify.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        dll.EVP_DigestVerify.restype = ctypes.c_int

        dll.OPENSSL_cleanse.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        dll.OPENSSL_cleanse.restype = None

        dll.ERR_clear_error.argtypes = []
        dll.ERR_clear_error.restype = None

    def _clear_errors(self) -> None:
        try:
            self._dll.ERR_clear_error()
        except Exception:
            pass

    def _cleanse(self, backing: bytearray, cbuf: Any) -> None:
        try:
            if len(backing) > 0:
                self._dll.OPENSSL_cleanse(ctypes.c_void_p(ctypes.addressof(cbuf)), len(backing))
        except Exception:
            pass
        finally:
            for idx in range(len(backing)):
                backing[idx] = 0

    def _load_private_key(self, pem_buf: Any, pem_len: int) -> tuple[int, int]:
        bio = self._dll.BIO_new_mem_buf(ctypes.c_void_p(ctypes.addressof(pem_buf)), pem_len)
        if not bio:
            raise WindowsLibcryptoError("Failed to allocate OpenSSL BIO for private key.")
        pkey = self._dll.PEM_read_bio_PrivateKey(bio, None, self._no_passphrase_cb, None)
        if not pkey:
            try:
                self._dll.BIO_free(bio)
            except Exception:
                pass
            raise WindowsLibcryptoError("Private key PEM could not be parsed.")
        return bio, pkey

    def _check_pkey(self, pkey: int) -> None:
        pctx = self._dll.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        if not pctx:
            raise WindowsLibcryptoError("OpenSSL key validation context could not be created.")
        try:
            if self._dll.EVP_PKEY_check(pctx) != 1:
                raise WindowsLibcryptoError("Private key failed cryptographic consistency check.")
        finally:
            self._dll.EVP_PKEY_CTX_free(pctx)

    def _require_p256(self, pkey: int) -> None:
        if self._dll.EVP_PKEY_is_a(pkey, b"EC") != 1:
            raise WindowsLibcryptoError("Private key is not an EC key.")
        if self._dll.EVP_PKEY_get_bits(pkey) != 256:
            raise WindowsLibcryptoError("EC private key is not P-256.")
        group_buf = ctypes.create_string_buffer(64)
        group_len = ctypes.c_size_t(0)
        ok = self._dll.EVP_PKEY_get_utf8_string_param(
            pkey, b"group", group_buf, len(group_buf), ctypes.byref(group_len)
        )
        if ok != 1 or group_buf.value not in _P256_GROUP_NAMES:
            raise WindowsLibcryptoError("EC private key curve is not prime256v1 (P-256).")

    def _require_rsa(self, pkey: int) -> int:
        if self._dll.EVP_PKEY_is_a(pkey, b"RSA") != 1:
            raise WindowsLibcryptoError("Private key is not an RSA key.")
        bits = int(self._dll.EVP_PKEY_get_bits(pkey))
        if not (MIN_RSA_BITS <= bits <= MAX_RSA_BITS):
            raise WindowsLibcryptoError("RSA key size is outside the permitted range.")
        return bits

    def _digest_sign_sha256(self, pkey: int, message: bytes, *, min_sig: int, max_sig: int) -> bytes:
        md = self._dll.EVP_sha256()
        if not md:
            raise WindowsLibcryptoError("OpenSSL SHA-256 digest is unavailable.")
        ctx = self._dll.EVP_MD_CTX_new()
        if not ctx:
            raise WindowsLibcryptoError("OpenSSL digest context could not be created.")
        try:
            if self._dll.EVP_DigestSignInit(ctx, None, md, None, pkey) != 1:
                raise WindowsLibcryptoError("EVP_DigestSignInit failed.")
            msg_buf = (ctypes.c_ubyte * len(message)).from_buffer_copy(message)
            msg_ptr = ctypes.c_void_p(ctypes.addressof(msg_buf))
            sig_len = ctypes.c_size_t(0)
            if self._dll.EVP_DigestSign(ctx, None, ctypes.byref(sig_len), msg_ptr, len(message)) != 1:
                raise WindowsLibcryptoError("EVP_DigestSign length query failed.")
            allocated = int(sig_len.value)
            if not (min_sig <= allocated <= max_sig):
                raise WindowsLibcryptoError("EVP_DigestSign signature size is out of bounds.")
            sig_buf = (ctypes.c_ubyte * allocated)()
            sig_ptr = ctypes.c_void_p(ctypes.addressof(sig_buf))
            if self._dll.EVP_DigestSign(ctx, sig_ptr, ctypes.byref(sig_len), msg_ptr, len(message)) != 1:
                raise WindowsLibcryptoError("EVP_DigestSign failed.")
            actual = int(sig_len.value)
            if not (min_sig <= actual <= allocated):
                raise WindowsLibcryptoError("EVP_DigestSign returned an unexpected signature length.")
            return bytes(sig_buf[:actual])
        finally:
            self._dll.EVP_MD_CTX_free(ctx)

    def _extract_spki_der(self, pkey: int) -> bytes:
        der_len = int(self._dll.i2d_PUBKEY(pkey, None))
        if not (0 < der_len <= MAX_PUBLIC_DER_BYTES):
            raise WindowsLibcryptoError("Public key DER length is out of bounds.")
        out_buf = (ctypes.c_ubyte * der_len)()
        out_ptr = ctypes.c_void_p(ctypes.addressof(out_buf))
        written = int(self._dll.i2d_PUBKEY(pkey, ctypes.byref(out_ptr)))
        if written != der_len:
            raise WindowsLibcryptoError("Public key DER serialization failed.")
        return bytes(out_buf)

    def extract_public_key_der(self, private_key_pem: bytes, *, require_p256: bool = False) -> bytes:
        _check_pem_input(private_key_pem)
        pem_backing = bytearray(private_key_pem)
        pem_buf = (ctypes.c_ubyte * len(pem_backing)).from_buffer(pem_backing)
        bio = 0
        pkey = 0
        try:
            bio, pkey = self._load_private_key(pem_buf, len(pem_backing))
            if require_p256:
                self._require_p256(pkey)
                self._check_pkey(pkey)
            return self._extract_spki_der(pkey)
        finally:
            if pkey:
                try:
                    self._dll.EVP_PKEY_free(pkey)
                except Exception:
                    pass
            if bio:
                try:
                    self._dll.BIO_free(bio)
                except Exception:
                    pass
            self._cleanse(pem_backing, pem_buf)
            self._clear_errors()

    def sign_es256_p1363(self, private_key_pem: bytes, message: bytes) -> bytes:
        _check_pem_input(private_key_pem)
        _check_message_input(message)
        pem_backing = bytearray(private_key_pem)
        pem_buf = (ctypes.c_ubyte * len(pem_backing)).from_buffer(pem_backing)
        bio = 0
        pkey = 0
        try:
            bio, pkey = self._load_private_key(pem_buf, len(pem_backing))
            self._require_p256(pkey)
            der_sig = self._digest_sign_sha256(pkey, message, min_sig=8, max_sig=MAX_ECDSA_DER_BYTES)
            return ecdsa_der_to_p1363(der_sig, coordinate_bytes=32, curve_order=P256_ORDER, low_s=True)
        finally:
            if pkey:
                try:
                    self._dll.EVP_PKEY_free(pkey)
                except Exception:
                    pass
            if bio:
                try:
                    self._dll.BIO_free(bio)
                except Exception:
                    pass
            self._cleanse(pem_backing, pem_buf)
            self._clear_errors()

    def validate_rsa_private_key(self, private_key_pem: bytes) -> int:
        _check_pem_input(private_key_pem)
        pem_backing = bytearray(private_key_pem)
        pem_buf = (ctypes.c_ubyte * len(pem_backing)).from_buffer(pem_backing)
        bio = 0
        pkey = 0
        try:
            bio, pkey = self._load_private_key(pem_buf, len(pem_backing))
            bits = self._require_rsa(pkey)
            self._check_pkey(pkey)
            return bits
        finally:
            if pkey:
                try:
                    self._dll.EVP_PKEY_free(pkey)
                except Exception:
                    pass
            if bio:
                try:
                    self._dll.BIO_free(bio)
                except Exception:
                    pass
            self._cleanse(pem_backing, pem_buf)
            self._clear_errors()

    def sign_rs256(self, private_key_pem: bytes, message: bytes) -> bytes:
        _check_pem_input(private_key_pem)
        _check_message_input(message)
        pem_backing = bytearray(private_key_pem)
        pem_buf = (ctypes.c_ubyte * len(pem_backing)).from_buffer(pem_backing)
        bio = 0
        pkey = 0
        try:
            bio, pkey = self._load_private_key(pem_buf, len(pem_backing))
            bits = self._require_rsa(pkey)
            expected_len = (bits + 7) // 8
            sig = self._digest_sign_sha256(pkey, message, min_sig=expected_len, max_sig=expected_len)
            if len(sig) != expected_len:
                raise WindowsLibcryptoError("RS256 signature length did not match RSA modulus size.")
            return sig
        finally:
            if pkey:
                try:
                    self._dll.EVP_PKEY_free(pkey)
                except Exception:
                    pass
            if bio:
                try:
                    self._dll.BIO_free(bio)
                except Exception:
                    pass
            self._cleanse(pem_backing, pem_buf)
            self._clear_errors()

    def _verify_sha256(
        self, public_spki_der: bytes, message: bytes, signature: bytes, *, expect_alg: bytes
    ) -> bool:
        if (
            type(public_spki_der) is not bytes
            or not (0 < len(public_spki_der) <= MAX_PUBLIC_DER_BYTES)
            or type(message) is not bytes
            or not (0 < len(message) <= MAX_MESSAGE_BYTES)
            or type(signature) is not bytes
            or not (0 < len(signature) <= 1024)
        ):
            return False
        der_buf = (ctypes.c_ubyte * len(public_spki_der)).from_buffer_copy(public_spki_der)
        der_start = ctypes.addressof(der_buf)
        der_ptr = ctypes.c_void_p(der_start)
        pkey = 0
        ctx = 0
        try:
            pkey = self._dll.d2i_PUBKEY(None, ctypes.byref(der_ptr), len(public_spki_der))
            if not pkey or der_ptr.value != der_start + len(public_spki_der):
                return False
            if expect_alg == b"EC":
                self._require_p256(pkey)
            elif expect_alg == b"RSA":
                self._require_rsa(pkey)
            else:
                return False
            md = self._dll.EVP_sha256()
            if not md:
                return False
            ctx = self._dll.EVP_MD_CTX_new()
            if not ctx:
                return False
            if self._dll.EVP_DigestVerifyInit(ctx, None, md, None, pkey) != 1:
                return False
            sig_buf = (ctypes.c_ubyte * len(signature)).from_buffer_copy(signature)
            msg_buf = (ctypes.c_ubyte * len(message)).from_buffer_copy(message)
            rc = self._dll.EVP_DigestVerify(
                ctx,
                ctypes.c_void_p(ctypes.addressof(sig_buf)),
                len(signature),
                ctypes.c_void_p(ctypes.addressof(msg_buf)),
                len(message),
            )
            return rc == 1
        except WindowsLibcryptoError:
            return False
        finally:
            if ctx:
                try:
                    self._dll.EVP_MD_CTX_free(ctx)
                except Exception:
                    pass
            if pkey:
                try:
                    self._dll.EVP_PKEY_free(pkey)
                except Exception:
                    pass
            self._clear_errors()


def _check_pem_input(private_key_pem: bytes) -> None:
    if type(private_key_pem) is not bytes or not (0 < len(private_key_pem) <= MAX_PRIVATE_KEY_BYTES):
        raise WindowsLibcryptoError("Private key PEM input is invalid or exceeds its size bound.")


def _check_message_input(message: bytes) -> None:
    if type(message) is not bytes or not (0 < len(message) <= MAX_MESSAGE_BYTES):
        raise WindowsLibcryptoError("Signing message input is invalid or exceeds its size bound.")


def _load_libcrypto() -> _LibCrypto:
    dll_path = locate_bundled_libcrypto()
    key = str(dll_path)
    with _CACHE_LOCK:
        cached = _LIB_CACHE.get(key)
        if cached is not None:
            return cached
        try:
            dll = ctypes.WinDLL(key, use_last_error=True, winmode=LIBCRYPTO_WINMODE)
        except OSError:
            raise WindowsLibcryptoError("Bundled libcrypto-3.dll could not be loaded.") from None
        instance = _LibCrypto(dll)
        _LIB_CACHE[key] = instance
        return instance


def extract_p256_public_der(private_key_pem: bytes) -> bytes:
    """Derive SubjectPublicKeyInfo DER from a validated P-256 private key PEM."""
    return _load_libcrypto().extract_public_key_der(private_key_pem, require_p256=True)


def extract_public_key_der(private_key_pem: bytes) -> bytes:
    """Derive SubjectPublicKeyInfo DER from a private key PEM."""
    return _load_libcrypto().extract_public_key_der(private_key_pem, require_p256=False)


def sign_es256_p1363(private_key_pem: bytes, message: bytes) -> bytes:
    """Sign ``message`` with SHA-256 / ECDSA P-256 and return 64-byte low-S IEEE P1363 ``r || s``."""
    return _load_libcrypto().sign_es256_p1363(private_key_pem, message)


def verify_es256_der(public_spki_der: bytes, message: bytes, der_signature: bytes) -> bool:
    """Verify a DER-encoded ECDSA SHA-256 signature against a P-256 SPKI DER public key."""
    return _load_libcrypto()._verify_sha256(public_spki_der, message, der_signature, expect_alg=b"EC")


def validate_rsa_private_key(private_key_pem: bytes) -> int:
    """Validate an unencrypted RSA private key (2048..8192 bits) via EVP_PKEY_check."""
    return _load_libcrypto().validate_rsa_private_key(private_key_pem)


def sign_rs256(private_key_pem: bytes, message: bytes) -> bytes:
    """Sign ``message`` with RSASSA-PKCS1-v1_5 + SHA-256 using bundled ``libcrypto-3.dll``."""
    return _load_libcrypto().sign_rs256(private_key_pem, message)


def verify_rs256(public_spki_der: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 + SHA-256 signature against an RSA SPKI DER public key."""
    return _load_libcrypto()._verify_sha256(public_spki_der, message, signature, expect_alg=b"RSA")
