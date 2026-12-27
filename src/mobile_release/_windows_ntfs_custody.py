"""Audited Win32 NTFS and Named Pipe custody primitives for Windows x86_64.

All Win32 calls use ctypes.WinDLL(..., use_last_error=True) with explicit
wintypes argtypes/restype and ctypes.get_last_error() (no cached global DLL loader).
Every raw HANDLE and LocalAlloc security descriptor is freed in a finally block.
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import sys
from typing import Any

from ._desktop_android_build_protocol import ProtocolError, _WINDOWS_RESERVED_NAMES, _windows_path

FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

FILE_FLAG_WRITE_THROUGH = 0x80000000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000

FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
FILE_SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE

FILE_LIST_DIRECTORY = 0x00000001
FILE_WRITE_DATA = 0x00000002
FILE_APPEND_DATA = 0x00000004
FILE_WRITE_EA = 0x00000010
FILE_DELETE_CHILD = 0x00000040
FILE_READ_ATTRIBUTES = 0x00000080
FILE_WRITE_ATTRIBUTES = 0x00000100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_WRITE = 0x00120116
FILE_GENERIC_EXECUTE = 0x001200A0
FILE_ALL_ACCESS = 0x001F01FF
GENERIC_ALL = 0x10000000
GENERIC_EXECUTE = 0x20000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000

OBJECT_INHERIT_ACE = 0x01
CONTAINER_INHERIT_ACE = 0x02
NO_PROPAGATE_INHERIT_ACE = 0x04
INHERIT_ONLY_ACE = 0x08
INHERITED_ACE = 0x10

CREATE_NEW = 1
OPEN_EXISTING = 3
OPEN_ALWAYS = 4

FileBasicInfo = 0
FileDispositionInfo = 4
FileIdInfo = 18
FileDispositionInfoEx = 21

FILE_DISPOSITION_DELETE = 0x00000001
FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002

PIPE_NOWAIT = 0x00000001
FILE_TYPE_PIPE = 3

ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_ACCESS_DENIED = 5
ERROR_LOCK_VIOLATION = 33
ERROR_NOT_SUPPORTED = 50
ERROR_FILE_EXISTS = 80
ERROR_INVALID_PARAMETER = 87
ERROR_BROKEN_PIPE = 109
ERROR_ALREADY_EXISTS = 183
ERROR_NO_DATA = 232

LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002

MOVEFILE_REPLACE_EXISTING = 0x00000001
MOVEFILE_WRITE_THROUGH = 0x00000008

TOKEN_QUERY = 0x0008
TokenUser = 1
TokenOwner = 4

SDDL_REVISION_1 = 1
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
AclSizeInformation = 2
ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
MAX_ACE_COUNT = 2048
MAX_TOKEN_USER_BYTES = 512

_EPOCH_DIFF_100NS = 116444736000000000
_MASK_U64 = 0xFFFFFFFFFFFFFFFF
_WIN32_API: _Win32Api | None = None


def fold_file_id_128(file_id: bytes) -> int:
    """Fold a 16-byte NTFS FileId into a non-zero 64-bit integer.

    Matches Rust ntfs_private.rs::file_key and ProjectIdentity::Windows::service_identity()
    bit-for-bit: lo ^ hi.rotate_left(13), mapped to 1 if mixed == 0 for a non-zero FileId.
    """
    if type(file_id) is not bytes or len(file_id) != 16:
        raise ValueError("NTFS 128-bit file identifier must be 16 bytes")
    if file_id == b"\x00" * 16:
        raise OSError(errno.EINVAL, "zero NTFS 128-bit file identifier")
    lo = int.from_bytes(file_id[:8], "little")
    hi = int.from_bytes(file_id[8:16], "little")
    mixed = lo ^ (((hi << 13) | (hi >> 51)) & _MASK_U64)
    return 1 if (mixed == 0 and any(file_id)) else mixed


def filetime_to_unix_ns(low: int, high: int) -> int:
    ticks = ((high & 0xFFFFFFFF) << 32) | (low & 0xFFFFFFFF)
    return (ticks - _EPOCH_DIFF_100NS) * 100


def validate_windows_local_path(path: str) -> str:
    try:
        return _windows_path(path)
    except ProtocolError:
        raise OSError(errno.EINVAL, "invalid Windows local path") from None


def validate_windows_component(name: str) -> str:
    if (
        type(name) is not str
        or not name
        or name in {".", ".."}
        or name.endswith((".", " "))
        or any(ord(ch) < 32 or ord(ch) == 127 or ch in '/\\:<>"|?*' for ch in name)
    ):
        raise OSError(errno.EINVAL, "invalid Windows filename component")
    try:
        if len(name.encode("utf-8")) > 255:
            raise OSError(errno.ENAMETOOLONG, "Windows filename component too long")
    except UnicodeError:
        raise OSError(errno.EINVAL, "invalid UTF-8 in Windows filename component") from None
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise OSError(errno.EINVAL, "reserved Windows device filename")
    return name


def win_join_checked(parent_path: str, name: str) -> str:
    parent = validate_windows_local_path(parent_path)
    child = validate_windows_component(name)
    joined = parent.rstrip("\\") + "\\" + child
    return validate_windows_local_path(joined)


def _require_win32() -> None:
    if sys.platform != "win32":
        raise OSError(errno.ENOSYS, "Windows NTFS custody requires win32")


def _win_error(code: int, message: str = "") -> OSError:
    import ctypes

    if hasattr(ctypes, "WinError"):
        return ctypes.WinError(code)
    return OSError(code, message or f"Win32 error {code}")


class _Win32Api:
    """Lazily initialized, explicitly typed Win32 ctypes bindings."""

    def __init__(self) -> None:
        _require_win32()
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.wintypes = wintypes
        self.INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class FILETIME(ctypes.Structure):
            _fields_ = [
                ("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD),
            ]

        class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("dwFileAttributes", wintypes.DWORD),
                ("ftCreationTime", FILETIME),
                ("ftLastAccessTime", FILETIME),
                ("ftLastWriteTime", FILETIME),
                ("dwVolumeSerialNumber", wintypes.DWORD),
                ("nFileSizeHigh", wintypes.DWORD),
                ("nFileSizeLow", wintypes.DWORD),
                ("nNumberOfLinks", wintypes.DWORD),
                ("nFileIndexHigh", wintypes.DWORD),
                ("nFileIndexLow", wintypes.DWORD),
            ]

        class FILE_ID_INFO(ctypes.Structure):
            _fields_ = [
                ("VolumeSerialNumber", ctypes.c_uint64),
                ("FileId", ctypes.c_ubyte * 16),
            ]

        class FILE_DISPOSITION_INFO(ctypes.Structure):
            _fields_ = [
                ("DeleteFile", ctypes.c_ubyte),
            ]

        class FILE_DISPOSITION_INFO_EX(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
            ]

        class FILE_BASIC_INFO(ctypes.Structure):
            _fields_ = [
                ("CreationTime", ctypes.c_int64),
                ("LastAccessTime", ctypes.c_int64),
                ("LastWriteTime", ctypes.c_int64),
                ("ChangeTime", ctypes.c_int64),
                ("FileAttributes", wintypes.DWORD),
            ]

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        class OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_size_t),
                ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        class ACL_SIZE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD),
            ]

        class ACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", ctypes.c_ushort),
            ]

        class ACCESS_ALLOWED_ACE(ctypes.Structure):
            _fields_ = [
                ("Header", ACE_HEADER),
                ("Mask", wintypes.DWORD),
                ("SidStart", wintypes.DWORD),
            ]

        class SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Sid", ctypes.c_void_p),
                ("Attributes", wintypes.DWORD),
            ]

        class TOKEN_USER(ctypes.Structure):
            _fields_ = [
                ("User", SID_AND_ATTRIBUTES),
            ]

        class TOKEN_OWNER(ctypes.Structure):
            _fields_ = [
                ("Owner", ctypes.c_void_p),
            ]

        self.FILETIME = FILETIME
        self.BY_HANDLE_FILE_INFORMATION = BY_HANDLE_FILE_INFORMATION
        self.FILE_ID_INFO = FILE_ID_INFO
        self.FILE_DISPOSITION_INFO = FILE_DISPOSITION_INFO
        self.FILE_DISPOSITION_INFO_EX = FILE_DISPOSITION_INFO_EX
        self.FILE_BASIC_INFO = FILE_BASIC_INFO
        self.GUID = GUID
        self.SECURITY_ATTRIBUTES = SECURITY_ATTRIBUTES
        self.OVERLAPPED = OVERLAPPED
        self.ACL_SIZE_INFORMATION = ACL_SIZE_INFORMATION
        self.ACE_HEADER = ACE_HEADER
        self.ACCESS_ALLOWED_ACE = ACCESS_ALLOWED_ACE
        self.TOKEN_USER = TOKEN_USER
        self.TOKEN_OWNER = TOKEN_OWNER

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        a32 = ctypes.WinDLL("advapi32", use_last_error=True)

        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE

        k32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
        k32.CreateDirectoryW.restype = wintypes.BOOL

        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p

        k32.GetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(BY_HANDLE_FILE_INFORMATION),
        ]
        k32.GetFileInformationByHandle.restype = wintypes.BOOL

        k32.GetFileInformationByHandleEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.GetFileInformationByHandleEx.restype = wintypes.BOOL

        k32.SetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.SetFileInformationByHandle.restype = wintypes.BOOL

        k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        k32.FlushFileBuffers.restype = wintypes.BOOL

        k32.LockFileEx.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(OVERLAPPED),
        ]
        k32.LockFileEx.restype = wintypes.BOOL

        k32.UnlockFileEx.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(OVERLAPPED),
        ]
        k32.UnlockFileEx.restype = wintypes.BOOL

        k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        k32.MoveFileExW.restype = wintypes.BOOL

        k32.GetFileType.argtypes = [wintypes.HANDLE]
        k32.GetFileType.restype = wintypes.DWORD

        k32.PeekNamedPipe.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.PeekNamedPipe.restype = wintypes.BOOL

        k32.SetNamedPipeHandleState.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.SetNamedPipeHandleState.restype = wintypes.BOOL

        k32.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        k32.WriteFile.restype = wintypes.BOOL

        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE

        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(GUID),
            wintypes.DWORD,
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None
        self.shell32 = shell32
        self.ole32 = ole32

        a32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        a32.OpenProcessToken.restype = wintypes.BOOL

        a32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        a32.GetTokenInformation.restype = wintypes.BOOL

        a32.IsValidSid.argtypes = [ctypes.c_void_p]
        a32.IsValidSid.restype = wintypes.BOOL

        a32.GetLengthSid.argtypes = [ctypes.c_void_p]
        a32.GetLengthSid.restype = wintypes.DWORD

        a32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        a32.EqualSid.restype = wintypes.BOOL

        a32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        a32.ConvertSidToStringSidW.restype = wintypes.BOOL

        a32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        a32.ConvertStringSidToSidW.restype = wintypes.BOOL

        a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        a32.GetSecurityInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        a32.GetSecurityInfo.restype = wintypes.DWORD

        a32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_int,
        ]
        a32.GetAclInformation.restype = wintypes.BOOL

        a32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        a32.GetAce.restype = wintypes.BOOL

        self.k32 = k32
        self.a32 = a32


def _api() -> _Win32Api:
    global _WIN32_API
    if _WIN32_API is None:
        _WIN32_API = _Win32Api()
    return _WIN32_API


def _valid_handle(handle: int) -> bool:
    api = _api()
    return type(handle) is int and handle != 0 and handle != api.INVALID_HANDLE_VALUE


def close_handle(handle: int) -> None:
    api = _api()
    if not _valid_handle(handle):
        return
    if not api.k32.CloseHandle(api.wintypes.HANDLE(handle)):
        raise _win_error(api.ctypes.get_last_error(), "CloseHandle failed")


def _query_token_sid_bytes(token_class: int) -> bytes:
    api = _api()
    ctypes = api.ctypes
    wintypes = api.wintypes
    token = wintypes.HANDLE()
    if not api.a32.OpenProcessToken(api.k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise _win_error(ctypes.get_last_error(), "OpenProcessToken failed")
    token_val = int(token.value or 0)
    try:
        buf = (ctypes.c_ubyte * MAX_TOKEN_USER_BYTES)()
        needed = wintypes.DWORD(0)
        if not api.a32.GetTokenInformation(
            wintypes.HANDLE(token_val), token_class, ctypes.byref(buf), MAX_TOKEN_USER_BYTES, ctypes.byref(needed)
        ):
            raise _win_error(ctypes.get_last_error(), "GetTokenInformation failed")
        needed_len = int(needed.value)
        if needed_len > MAX_TOKEN_USER_BYTES:
            raise OSError(errno.EINVAL, "unexpected token information buffer length")
        buf_start = ctypes.addressof(buf)
        buf_end = buf_start + needed_len
        if token_class == TokenUser:
            if needed_len < ctypes.sizeof(api.TOKEN_USER):
                raise OSError(errno.EINVAL, "TokenUser buffer too small")
            sid_ptr = api.TOKEN_USER.from_buffer(buf).User.Sid
        elif token_class == TokenOwner:
            if needed_len < ctypes.sizeof(api.TOKEN_OWNER):
                raise OSError(errno.EINVAL, "TokenOwner buffer too small")
            sid_ptr = api.TOKEN_OWNER.from_buffer(buf).Owner
        else:
            raise OSError(errno.EINVAL, "unsupported token information class")
        if not sid_ptr or sid_ptr < buf_start or (buf_end - sid_ptr) < 8:
            raise OSError(errno.EINVAL, "SID pointer outside token buffer")
        if not api.a32.IsValidSid(ctypes.c_void_p(sid_ptr)):
            raise OSError(errno.EINVAL, "invalid SID in token")
        sid_len = int(api.a32.GetLengthSid(ctypes.c_void_p(sid_ptr)))
        if sid_len < 8 or sid_ptr + sid_len > buf_end:
            raise OSError(errno.EINVAL, "invalid SID byte length")
        return ctypes.string_at(sid_ptr, sid_len)
    finally:
        close_handle(token_val)


def current_user_sid_string() -> str:
    api = _api()
    ctypes = api.ctypes
    sid_bytes = _query_token_sid_bytes(TokenUser)
    sid_buf = ctypes.create_string_buffer(sid_bytes, len(sid_bytes))
    raw_ptr = ctypes.c_void_p(0)
    if not api.a32.ConvertSidToStringSidW(ctypes.byref(sid_buf), ctypes.byref(raw_ptr)):
        raise _win_error(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
    if not raw_ptr.value:
        raise OSError(errno.EINVAL, "null SID string")
    try:
        sid_str = ctypes.wstring_at(raw_ptr.value)
        if not sid_str or not sid_str.startswith("S-1-") or len(sid_str) > 256:
            raise OSError(errno.EINVAL, "unexpected SID string format")
        return sid_str
    finally:
        api.k32.LocalFree(raw_ptr)


def current_user_sid_hash() -> str:
    return hashlib.sha256(_query_token_sid_bytes(TokenUser)).hexdigest()[:16]


def owner_only_sddl(*, container: bool) -> str:
    sid = current_user_sid_string()
    if container:
        return f"O:{sid}D:P(A;OICI;FA;;;{sid})"
    return f"O:{sid}D:P(A;;FA;;;{sid})"


def file_id_info(handle: int) -> tuple[int, int, bytes]:
    """Return (volume_serial_64, folded_inode_64, raw_16_byte_file_id) via FileIdInfo (18)."""
    api = _api()
    ctypes = api.ctypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")
    id_info = api.FILE_ID_INFO()
    ok = api.k32.GetFileInformationByHandleEx(
        api.wintypes.HANDLE(handle),
        FileIdInfo,
        ctypes.byref(id_info),
        ctypes.sizeof(id_info),
    )
    if not ok:
        raise _win_error(ctypes.get_last_error(), "GetFileInformationByHandleEx(FileIdInfo) failed")
    raw_id = bytes(id_info.FileId)
    folded = fold_file_id_128(raw_id)
    return int(id_info.VolumeSerialNumber), folded, raw_id


def handle_file_info(handle: int) -> tuple[int, int, bytes, int, int, int, int, int]:
    """Query full 64-bit volume, folded 128-bit inode, attributes, links, size and timestamps."""
    api = _api()
    ctypes = api.ctypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")
    info = api.BY_HANDLE_FILE_INFORMATION()
    if not api.k32.GetFileInformationByHandle(api.wintypes.HANDLE(handle), ctypes.byref(info)):
        raise _win_error(ctypes.get_last_error(), "GetFileInformationByHandle failed")
    volume_64, folded_inode_64, raw_id = file_id_info(handle)
    attrs = int(info.dwFileAttributes)
    links = int(info.nNumberOfLinks)
    size = (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow)
    mtime_ns = filetime_to_unix_ns(int(info.ftLastWriteTime.dwLowDateTime), int(info.ftLastWriteTime.dwHighDateTime))
    ctime_ns = filetime_to_unix_ns(int(info.ftCreationTime.dwLowDateTime), int(info.ftCreationTime.dwHighDateTime))
    return volume_64, folded_inode_64, raw_id, attrs, links, size, mtime_ns, ctime_ns


def open_handle_nofollow(
    path: str,
    *,
    directory: bool,
    read: bool,
    write: bool,
    create_new: bool,
    delete_access: bool = False,
    private_dacl: bool = False,
    open_always: bool = False,
) -> int:
    """Open a regular file or directory without following reparse points/symlinks/junctions."""
    api = _api()
    ctypes = api.ctypes
    wintypes = api.wintypes
    validated = validate_windows_local_path(path)

    access = FILE_READ_ATTRIBUTES | READ_CONTROL
    if directory:
        if read:
            access |= FILE_LIST_DIRECTORY
    else:
        if read:
            access |= FILE_GENERIC_READ
        if write:
            access |= FILE_GENERIC_WRITE
    if delete_access:
        access |= DELETE

    flags = FILE_FLAG_OPEN_REPARSE_POINT
    if directory:
        flags |= FILE_FLAG_BACKUP_SEMANTICS
    elif write or create_new:
        flags |= FILE_FLAG_WRITE_THROUGH

    if create_new:
        disposition = CREATE_NEW
    elif open_always:
        disposition = OPEN_ALWAYS
    else:
        disposition = OPEN_EXISTING

    sd_ptr = ctypes.c_void_p(0)
    sa_ptr: Any = None
    try:
        if private_dacl and (create_new or open_always):
            sddl = owner_only_sddl(container=directory)
            if not api.a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, ctypes.byref(sd_ptr), None
            ) or not sd_ptr.value:
                raise _win_error(ctypes.get_last_error(), "ConvertStringSecurityDescriptorToSecurityDescriptorW failed")
            sa = api.SECURITY_ATTRIBUTES(
                nLength=ctypes.sizeof(api.SECURITY_ATTRIBUTES),
                lpSecurityDescriptor=sd_ptr.value,
                bInheritHandle=0,
            )
            sa_ptr = ctypes.byref(sa)

        raw = api.k32.CreateFileW(
            validated,
            access,
            FILE_SHARE_ALL,
            sa_ptr,
            disposition,
            flags,
            None,
        )
        handle = int(raw or 0)
        if not _valid_handle(handle):
            raise _win_error(ctypes.get_last_error(), "CreateFileW failed")
    finally:
        if sd_ptr.value:
            api.k32.LocalFree(sd_ptr)

    try:
        _, _, _, attrs, _, _, _, _ = handle_file_info(handle)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PermissionError(errno.EACCES, "refused Windows reparse point")
        is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
        if is_dir != directory:
            raise PermissionError(errno.EACCES, "opened handle type did not match expected directory/file")
    except BaseException:
        try:
            close_handle(handle)
        except OSError:
            pass
        raise
    return handle


def open_fd_nofollow(
    path: str,
    *,
    directory: bool,
    read: bool,
    write: bool,
    create_new: bool,
    private_dacl: bool = False,
    open_always: bool = False,
) -> int:
    """Open a non-reparse Win32 handle and wrap it into a non-inheritable CRT file descriptor."""
    _require_win32()
    import msvcrt

    handle = open_handle_nofollow(
        path,
        directory=directory,
        read=read,
        write=write,
        create_new=create_new,
        private_dacl=private_dacl,
        open_always=open_always,
    )
    crt_flags = 0 if directory else getattr(os, "O_BINARY", 0)
    if directory or (read and not write):
        crt_flags |= os.O_RDONLY
    elif write and not read:
        crt_flags |= os.O_WRONLY
    elif read and write:
        crt_flags |= os.O_RDWR
    else:
        crt_flags |= os.O_RDONLY
    try:
        fd = msvcrt.open_osfhandle(handle, crt_flags)
    except BaseException:
        try:
            close_handle(handle)
        except OSError:
            pass
        raise
    return fd


def create_private_dir(path: str) -> None:
    """Create a directory with a protected owner-only DACL: O:<sid>D:P(A;OICI;FA;;;<sid>)."""
    api = _api()
    ctypes = api.ctypes
    validated = validate_windows_local_path(path)
    sddl = owner_only_sddl(container=True)
    sd_ptr = ctypes.c_void_p(0)
    if not api.a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(sd_ptr), None
    ) or not sd_ptr.value:
        raise _win_error(ctypes.get_last_error(), "ConvertStringSecurityDescriptorToSecurityDescriptorW failed")
    try:
        sa = api.SECURITY_ATTRIBUTES(
            nLength=ctypes.sizeof(api.SECURITY_ATTRIBUTES),
            lpSecurityDescriptor=sd_ptr.value,
            bInheritHandle=0,
        )
        if not api.k32.CreateDirectoryW(validated, ctypes.byref(sa)):
            raise _win_error(ctypes.get_last_error(), "CreateDirectoryW failed")
    finally:
        api.k32.LocalFree(sd_ptr)


def verify_owner_only_dacl(handle: int) -> bool:
    """Verify owner is current TokenUser/TokenOwner and every allow ACE is strictly user/SYSTEM/Admins."""
    api = _api()
    ctypes = api.ctypes
    wintypes = api.wintypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")

    user_sid_bytes = _query_token_sid_bytes(TokenUser)
    try:
        token_owner_sid_bytes: bytes | None = _query_token_sid_bytes(TokenOwner)
    except OSError:
        token_owner_sid_bytes = None
    user_sid_buf = ctypes.create_string_buffer(user_sid_bytes, len(user_sid_bytes))
    token_owner_buf = (
        ctypes.create_string_buffer(token_owner_sid_bytes, len(token_owner_sid_bytes))
        if token_owner_sid_bytes is not None
        else None
    )

    system_sid = ctypes.c_void_p(0)
    admins_sid = ctypes.c_void_p(0)
    sd_ptr = ctypes.c_void_p(0)
    try:
        if not api.a32.ConvertStringSidToSidW("S-1-5-18", ctypes.byref(system_sid)) or not system_sid.value:
            raise _win_error(ctypes.get_last_error(), "ConvertStringSidToSidW(SYSTEM) failed")
        if not api.a32.ConvertStringSidToSidW("S-1-5-32-544", ctypes.byref(admins_sid)) or not admins_sid.value:
            raise _win_error(ctypes.get_last_error(), "ConvertStringSidToSidW(Administrators) failed")

        owner_sid = ctypes.c_void_p(0)
        dacl_ptr = ctypes.c_void_p(0)
        status = api.a32.GetSecurityInfo(
            wintypes.HANDLE(handle),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sd_ptr),
        )
        if status != ERROR_SUCCESS:
            raise _win_error(int(status), "GetSecurityInfo failed")
        if not sd_ptr.value:
            raise OSError(errno.EINVAL, "null security descriptor from GetSecurityInfo")
        if not owner_sid.value or not dacl_ptr.value:
            return False

        owner_ok = bool(api.a32.EqualSid(owner_sid, ctypes.byref(user_sid_buf)))
        if not owner_ok and token_owner_buf is not None:
            owner_ok = bool(api.a32.EqualSid(owner_sid, ctypes.byref(token_owner_buf)))
        if not owner_ok:
            return False

        acl_info = api.ACL_SIZE_INFORMATION()
        if not api.a32.GetAclInformation(
            dacl_ptr,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            AclSizeInformation,
        ):
            raise _win_error(ctypes.get_last_error(), "GetAclInformation failed")
        ace_count = int(acl_info.AceCount)
        if ace_count == 0 or ace_count > MAX_ACE_COUNT:
            return False

        sid_offset = api.ACCESS_ALLOWED_ACE.SidStart.offset
        min_ace_size = ctypes.sizeof(api.ACCESS_ALLOWED_ACE)
        for idx in range(ace_count):
            ace_ptr = ctypes.c_void_p(0)
            if not api.a32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                raise _win_error(ctypes.get_last_error(), "GetAce failed")
            header = api.ACE_HEADER.from_address(ace_ptr.value)
            ace_type = int(header.AceType)
            ace_size = int(header.AceSize)
            if ace_type == ACCESS_ALLOWED_ACE_TYPE:
                if ace_size < min_ace_size:
                    return False
                trustee_sid = ctypes.c_void_p(ace_ptr.value + sid_offset)
                if not api.a32.IsValidSid(trustee_sid):
                    return False
                sid_len = int(api.a32.GetLengthSid(trustee_sid))
                if sid_len < 8 or sid_offset + sid_len > ace_size:
                    return False
                allowed = (
                    bool(api.a32.EqualSid(trustee_sid, ctypes.byref(user_sid_buf)))
                    or bool(api.a32.EqualSid(trustee_sid, system_sid))
                    or bool(api.a32.EqualSid(trustee_sid, admins_sid))
                )
                if not allowed:
                    return False
            elif ace_type == ACCESS_DENIED_ACE_TYPE:
                if ace_size < min_ace_size:
                    return False
                continue
            else:
                return False
        return True
    finally:
        if sd_ptr.value:
            api.k32.LocalFree(sd_ptr)
        if admins_sid.value:
            api.k32.LocalFree(admins_sid)
        if system_sid.value:
            api.k32.LocalFree(system_sid)


def verify_owner_only_dacl_fd(fd: int) -> bool:
    _require_win32()
    import msvcrt

    return verify_owner_only_dacl(int(msvcrt.get_osfhandle(fd)))


def verify_immutable_or_owner_only_dacl(handle: int, *, require_current_user_owner: bool = False) -> bool:
    """Verify open handle is owned by a trusted owner (or strictly current user when
    require_current_user_owner=True) and grants zero write/append/delete/ACL-modify
    rights to any non-trusted trustee."""
    api = _api()
    ctypes = api.ctypes
    wintypes = api.wintypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")

    user_sid_bytes = _query_token_sid_bytes(TokenUser)
    user_sid_buf = ctypes.create_string_buffer(user_sid_bytes, len(user_sid_bytes))
    try:
        token_owner_bytes = _query_token_sid_bytes(TokenOwner)
        token_owner_buf = ctypes.create_string_buffer(token_owner_bytes, len(token_owner_bytes))
    except OSError:
        token_owner_buf = None

    system_sid = ctypes.c_void_p(0)
    admins_sid = ctypes.c_void_p(0)
    ti_sid = ctypes.c_void_p(0)
    sd_ptr = ctypes.c_void_p(0)
    try:
        if not api.a32.ConvertStringSidToSidW("S-1-5-18", ctypes.byref(system_sid)) or not system_sid.value:
            raise _win_error(ctypes.get_last_error(), "ConvertStringSidToSidW(SYSTEM) failed")
        if not api.a32.ConvertStringSidToSidW("S-1-5-32-544", ctypes.byref(admins_sid)) or not admins_sid.value:
            raise _win_error(ctypes.get_last_error(), "ConvertStringSidToSidW(Administrators) failed")
        if not api.a32.ConvertStringSidToSidW(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            ctypes.byref(ti_sid),
        ) or not ti_sid.value:
            raise _win_error(ctypes.get_last_error(), "ConvertStringSidToSidW(TrustedInstaller) failed")

        owner_sid = ctypes.c_void_p(0)
        dacl_ptr = ctypes.c_void_p(0)
        status = api.a32.GetSecurityInfo(
            wintypes.HANDLE(handle),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sd_ptr),
        )
        if status != ERROR_SUCCESS:
            raise _win_error(int(status), "GetSecurityInfo failed")
        if not sd_ptr.value:
            raise OSError(errno.EINVAL, "null security descriptor from GetSecurityInfo")
        if not owner_sid.value or not dacl_ptr.value:
            return False

        if require_current_user_owner:
            owner_ok = (
                bool(api.a32.EqualSid(owner_sid, ctypes.byref(user_sid_buf)))
                or (token_owner_buf is not None and bool(api.a32.EqualSid(owner_sid, ctypes.byref(token_owner_buf))))
            )
        else:
            owner_ok = (
                bool(api.a32.EqualSid(owner_sid, ctypes.byref(user_sid_buf)))
                or bool(api.a32.EqualSid(owner_sid, system_sid))
                or bool(api.a32.EqualSid(owner_sid, admins_sid))
                or bool(api.a32.EqualSid(owner_sid, ti_sid))
                or (token_owner_buf is not None and bool(api.a32.EqualSid(owner_sid, ctypes.byref(token_owner_buf))))
            )
        if not owner_ok:
            return False

        acl_info = api.ACL_SIZE_INFORMATION()
        if not api.a32.GetAclInformation(
            dacl_ptr,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            AclSizeInformation,
        ):
            raise _win_error(ctypes.get_last_error(), "GetAclInformation failed")
        ace_count = int(acl_info.AceCount)
        if ace_count == 0 or ace_count > MAX_ACE_COUNT:
            return False

        allowed_flags = (
            OBJECT_INHERIT_ACE
            | CONTAINER_INHERIT_ACE
            | NO_PROPAGATE_INHERIT_ACE
            | INHERIT_ONLY_ACE
            | INHERITED_ACE
        )
        generic = GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL
        dangerous = (
            DELETE
            | FILE_DELETE_CHILD
            | WRITE_DAC
            | WRITE_OWNER
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | FILE_WRITE_DATA
            | FILE_APPEND_DATA
        )
        sid_offset = api.ACCESS_ALLOWED_ACE.SidStart.offset
        min_ace_size = ctypes.sizeof(api.ACCESS_ALLOWED_ACE)
        for idx in range(ace_count):
            ace_ptr = ctypes.c_void_p(0)
            if not api.a32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                raise _win_error(ctypes.get_last_error(), "GetAce failed")
            header = api.ACE_HEADER.from_address(ace_ptr.value)
            ace_type = int(header.AceType)
            ace_flags = int(header.AceFlags)
            ace_size = int(header.AceSize)
            if ace_flags & ~allowed_flags:
                return False
            if (ace_flags & (NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE)) and not (
                ace_flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
            ):
                return False
            if ace_type == ACCESS_ALLOWED_ACE_TYPE:
                if ace_size < min_ace_size:
                    return False
                ace = api.ACCESS_ALLOWED_ACE.from_address(ace_ptr.value)
                mask = int(ace.Mask)
                if mask & ~(generic | FILE_ALL_ACCESS):
                    return False
                trustee_sid = ctypes.c_void_p(ace_ptr.value + sid_offset)
                if not api.a32.IsValidSid(trustee_sid):
                    return False
                sid_len = int(api.a32.GetLengthSid(trustee_sid))
                if sid_len < 8 or sid_offset + sid_len > ace_size:
                    return False
                if ace_flags & INHERIT_ONLY_ACE:
                    continue
                trusted = (
                    bool(api.a32.EqualSid(trustee_sid, ctypes.byref(user_sid_buf)))
                    or bool(api.a32.EqualSid(trustee_sid, system_sid))
                    or bool(api.a32.EqualSid(trustee_sid, admins_sid))
                    or (not require_current_user_owner and bool(api.a32.EqualSid(trustee_sid, ti_sid)))
                )
                if trusted:
                    continue
                effective = mask & ~generic
                if mask & GENERIC_READ:
                    effective |= FILE_GENERIC_READ
                if mask & GENERIC_WRITE:
                    effective |= FILE_GENERIC_WRITE
                if mask & GENERIC_EXECUTE:
                    effective |= FILE_GENERIC_EXECUTE
                if mask & GENERIC_ALL:
                    effective |= FILE_ALL_ACCESS
                if effective & dangerous:
                    return False
            elif ace_type == ACCESS_DENIED_ACE_TYPE:
                if ace_size < min_ace_size:
                    return False
                ace = api.ACCESS_ALLOWED_ACE.from_address(ace_ptr.value)
                if int(ace.Mask) & ~(generic | FILE_ALL_ACCESS):
                    return False
            else:
                return False
        return True
    finally:
        if sd_ptr.value:
            api.k32.LocalFree(sd_ptr)
        if ti_sid.value:
            api.k32.LocalFree(ti_sid)
        if admins_sid.value:
            api.k32.LocalFree(admins_sid)
        if system_sid.value:
            api.k32.LocalFree(system_sid)


def verify_immutable_or_owner_only_dacl_fd(fd: int, *, require_current_user_owner: bool = False) -> bool:
    _require_win32()
    import msvcrt

    return verify_immutable_or_owner_only_dacl(
        int(msvcrt.get_osfhandle(fd)),
        require_current_user_owner=require_current_user_owner,
    )


def default_user_temp_dir() -> str:
    """Resolve current user's LocalAppData\\Temp via SHGetKnownFolderPath (safe under env_clear())."""
    api = _api()
    ctypes = api.ctypes
    # FOLDERID_LocalAppData = {F1B32785-6FBA-4FCF-9D55-7B8E7F157091}
    guid = api.GUID(
        0xF1B32785,
        0x6FBA,
        0x4FCF,
        (ctypes.c_ubyte * 8)(0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91),
    )
    path_ptr = ctypes.c_void_p(0)
    hr = int(api.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path_ptr)))
    try:
        if hr != 0 or not path_ptr.value:
            raise OSError(errno.ENOENT, f"SHGetKnownFolderPath(LocalAppData) failed: {hr:#x}")
        local_app_data = ctypes.wstring_at(path_ptr.value)
    finally:
        if path_ptr.value:
            api.ole32.CoTaskMemFree(path_ptr)
    temp_dir = validate_windows_local_path(local_app_data.rstrip("\\") + "\\Temp")
    try:
        create_private_dir(temp_dir)
    except FileExistsError:
        pass
    return temp_dir


def lock_exclusive_nonblocking(handle: int) -> bool:
    """Acquire non-blocking exclusive Win32 byte-range lock on the full file."""
    api = _api()
    ctypes = api.ctypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")
    overlapped = api.OVERLAPPED()
    ok = api.k32.LockFileEx(
        api.wintypes.HANDLE(handle),
        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
        0,
        0xFFFFFFFF,
        0xFFFFFFFF,
        ctypes.byref(overlapped),
    )
    if ok:
        return True
    err = ctypes.get_last_error()
    if err == ERROR_LOCK_VIOLATION:
        return False
    raise _win_error(err, "LockFileEx failed")


def unlock_file(handle: int) -> None:
    """Release exclusive Win32 byte-range lock acquired by lock_exclusive_nonblocking."""
    api = _api()
    ctypes = api.ctypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")
    overlapped = api.OVERLAPPED()
    ok = api.k32.UnlockFileEx(
        api.wintypes.HANDLE(handle),
        0,
        0xFFFFFFFF,
        0xFFFFFFFF,
        ctypes.byref(overlapped),
    )
    if not ok:
        raise _win_error(ctypes.get_last_error(), "UnlockFileEx failed")


def _mark_handle_delete(api: _Win32Api, handle: int, *, clear_readonly: bool = False) -> None:
    ctypes = api.ctypes
    if clear_readonly:
        _, _, _, attrs, _, _, _, _ = handle_file_info(handle)
        if attrs & FILE_ATTRIBUTE_READONLY:
            if not verify_immutable_or_owner_only_dacl(handle, require_current_user_owner=True):
                raise PermissionError(errno.EACCES, "refused clearing readonly on non-owner or writable file")
            basic = api.FILE_BASIC_INFO(0, 0, 0, 0, (attrs & ~FILE_ATTRIBUTE_READONLY) or 0x80)
            if not api.k32.SetFileInformationByHandle(
                api.wintypes.HANDLE(handle),
                FileBasicInfo,
                ctypes.byref(basic),
                ctypes.sizeof(basic),
            ):
                raise _win_error(ctypes.get_last_error(), "SetFileInformationByHandle(FileBasicInfo) failed")
    disp_ex = api.FILE_DISPOSITION_INFO_EX(Flags=FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS)
    if api.k32.SetFileInformationByHandle(
        api.wintypes.HANDLE(handle),
        FileDispositionInfoEx,
        ctypes.byref(disp_ex),
        ctypes.sizeof(disp_ex),
    ):
        return
    err = ctypes.get_last_error()
    if err not in (ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED):
        raise _win_error(err, "SetFileInformationByHandle(FileDispositionInfoEx) failed")
    disposition = api.FILE_DISPOSITION_INFO(DeleteFile=1)
    if not api.k32.SetFileInformationByHandle(
        api.wintypes.HANDLE(handle),
        FileDispositionInfo,
        ctypes.byref(disposition),
        ctypes.sizeof(disposition),
    ):
        raise _win_error(ctypes.get_last_error(), "SetFileInformationByHandle(FileDispositionInfo) failed")


def delete_file_exact(path: str, *, expected_identity: tuple[int, int] | None = None) -> None:
    """Delete a regular non-reparse file via FileDispositionInfoEx (POSIX semantics) on an open handle."""
    api = _api()
    ctypes = api.ctypes
    validated = validate_windows_local_path(path)
    raw = api.k32.CreateFileW(
        validated,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    handle = int(raw or 0)
    if not _valid_handle(handle):
        raise _win_error(ctypes.get_last_error(), "CreateFileW(delete_file_exact) failed")
    try:
        vol, ino, _, attrs, _, _, _, _ = handle_file_info(handle)
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) or (attrs & FILE_ATTRIBUTE_DIRECTORY):
            raise PermissionError(errno.EACCES, "refused reparse point or directory in delete_file_exact")
        if expected_identity is not None and (vol, ino) != expected_identity:
            raise PermissionError(errno.EACCES, "file identity changed before deletion")
        _mark_handle_delete(api, handle, clear_readonly=True)
    finally:
        close_handle(handle)


def remove_dir_exact(path: str, *, expected_identity: tuple[int, int] | None = None) -> None:
    """Delete an empty non-reparse directory via FileDispositionInfoEx (POSIX semantics) on an open handle."""
    api = _api()
    ctypes = api.ctypes
    validated = validate_windows_local_path(path)
    raw = api.k32.CreateFileW(
        validated,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    handle = int(raw or 0)
    if not _valid_handle(handle):
        raise _win_error(ctypes.get_last_error(), "CreateFileW(remove_dir_exact) failed")
    try:
        vol, ino, _, attrs, _, _, _, _ = handle_file_info(handle)
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) or not (attrs & FILE_ATTRIBUTE_DIRECTORY):
            raise PermissionError(errno.EACCES, "refused reparse point or non-directory in remove_dir_exact")
        if expected_identity is not None and (vol, ino) != expected_identity:
            raise PermissionError(errno.EACCES, "directory identity changed before deletion")
        _mark_handle_delete(api, handle, clear_readonly=True)
    finally:
        close_handle(handle)


def atomic_publish_new(src: str, dst: str) -> None:
    """Atomically move src to non-existent dst (fails with FileExistsError if dst exists)."""
    api = _api()
    ctypes = api.ctypes
    src_checked = validate_windows_local_path(src)
    dst_checked = validate_windows_local_path(dst)
    if not api.k32.MoveFileExW(src_checked, dst_checked, MOVEFILE_WRITE_THROUGH):
        err = ctypes.get_last_error()
        if err in (ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS):
            raise FileExistsError(errno.EEXIST, "destination already exists")
        raise _win_error(err, "MoveFileExW failed")


def sync_handle(handle: int, *, directory: bool = False) -> None:
    """Flush buffers; tolerates ERROR_ACCESS_DENIED on read-only NTFS directory handles."""
    api = _api()
    ctypes = api.ctypes
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 handle")
    if api.k32.FlushFileBuffers(api.wintypes.HANDLE(handle)):
        return
    err = ctypes.get_last_error()
    if directory and err == ERROR_ACCESS_DENIED:
        return
    raise _win_error(err, "FlushFileBuffers failed")


def sync_fd(fd: int, *, directory: bool = False) -> None:
    _require_win32()
    import msvcrt

    sync_handle(int(msvcrt.get_osfhandle(fd)), directory=directory)


def is_windows_pipe(fd: int) -> bool:
    """Return True iff CRT fd wraps a Win32 pipe handle (FILE_TYPE_PIPE)."""
    _require_win32()
    import msvcrt

    api = _api()
    try:
        handle = int(msvcrt.get_osfhandle(fd))
    except OSError:
        return False
    if not _valid_handle(handle):
        return False
    return int(api.k32.GetFileType(api.wintypes.HANDLE(handle))) == FILE_TYPE_PIPE


def peek_named_pipe(fd: int) -> tuple[int, bool]:
    """Non-blocking check on a Windows pipe FD returning (bytes_available, broken_pipe)."""
    _require_win32()
    import msvcrt

    api = _api()
    ctypes = api.ctypes
    handle = int(msvcrt.get_osfhandle(fd))
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 pipe handle")
    available = api.wintypes.DWORD(0)
    ok = api.k32.PeekNamedPipe(
        api.wintypes.HANDLE(handle),
        None,
        0,
        None,
        ctypes.byref(available),
        None,
    )
    if ok:
        return int(available.value), False
    err = ctypes.get_last_error()
    if err == ERROR_BROKEN_PIPE:
        return 0, True
    raise _win_error(err, "PeekNamedPipe failed")


def set_pipe_nowait(fd: int) -> None:
    """Configure a Windows pipe FD for non-blocking PIPE_NOWAIT writes."""
    _require_win32()
    import msvcrt

    api = _api()
    ctypes = api.ctypes
    handle = int(msvcrt.get_osfhandle(fd))
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 pipe handle")
    mode = api.wintypes.DWORD(PIPE_NOWAIT)
    if not api.k32.SetNamedPipeHandleState(api.wintypes.HANDLE(handle), ctypes.byref(mode), None, None):
        raise _win_error(ctypes.get_last_error(), "SetNamedPipeHandleState(PIPE_NOWAIT) failed")


def write_pipe_nonblocking(fd: int, data: bytes) -> int:
    """Write bytes to a PIPE_NOWAIT Windows pipe FD, raising BlockingIOError when pipe buffer is full."""
    _require_win32()
    import msvcrt

    api = _api()
    ctypes = api.ctypes
    handle = int(msvcrt.get_osfhandle(fd))
    if not _valid_handle(handle):
        raise OSError(errno.EBADF, "invalid Win32 pipe handle")
    if not data:
        return 0
    written = api.wintypes.DWORD(0)
    buf = ctypes.create_string_buffer(data, len(data))
    ok = api.k32.WriteFile(
        api.wintypes.HANDLE(handle),
        buf,
        len(data),
        ctypes.byref(written),
        None,
    )
    if ok:
        count = int(written.value)
        if count == 0:
            raise BlockingIOError(errno.EAGAIN, "Windows pipe buffer full")
        return count
    err = ctypes.get_last_error()
    if err == ERROR_NO_DATA:
        raise BlockingIOError(errno.EAGAIN, "Windows pipe buffer full")
    if err == ERROR_BROKEN_PIPE:
        raise BrokenPipeError(errno.EPIPE, "Windows pipe closed")
    raise _win_error(err, "WriteFile(pipe) failed")


def stat_identity_from_handle(
    handle: int, *, directory: bool, stable_contents: bool = True,
    require_immutable_dacl: bool = False,
) -> tuple[int, ...]:
    """Return canonical 64-bit volume + folded 128-bit inode identity tuple from a Win32 handle."""
    volume_64, folded_inode_64, _, attrs, links, size, mtime_ns, ctime_ns = handle_file_info(handle)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError(errno.EACCES, "refused Windows reparse point")
    is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
    if is_dir != directory:
        raise PermissionError(errno.EACCES, "unexpected file/directory type")
    if not directory and links != 1:
        raise PermissionError(errno.EACCES, "hardlinked file refused")
    if require_immutable_dacl and not verify_immutable_or_owner_only_dacl(handle):
        raise PermissionError(errno.EACCES, "refused writable or untrusted NTFS DACL")
    mode = (stat.S_IFDIR | 0o777) if directory else (stat.S_IFREG | 0o666)
    base = (volume_64, folded_inode_64, mode, 0, 0)
    if stable_contents:
        return base + (links, size, mtime_ns, ctime_ns, attrs)
    return base + (attrs,)


def stat_identity_from_fd(
    fd: int, *, directory: bool, stable_contents: bool = True,
    require_immutable_dacl: bool = False,
) -> tuple[int, ...]:
    _require_win32()
    import msvcrt

    return stat_identity_from_handle(
        int(msvcrt.get_osfhandle(fd)), directory=directory, stable_contents=stable_contents,
        require_immutable_dacl=require_immutable_dacl,
    )


def stat_path_nofollow_identity(
    path: str, *, directory: bool, stable_contents: bool = True,
    require_immutable_dacl: bool = False,
) -> tuple[int, ...]:
    """Inspect a Windows path via a non-reparse handle (FILE_READ_ATTRIBUTES | READ_CONTROL)."""
    handle = open_handle_nofollow(
        path, directory=directory, read=False, write=False, create_new=False
    )
    try:
        return stat_identity_from_handle(
            handle, directory=directory, stable_contents=stable_contents,
            require_immutable_dacl=require_immutable_dacl,
        )
    finally:
        close_handle(handle)


def fd_dir_identity(fd: int) -> dict[str, int]:
    """Return build_inputs._directory-compatible dict from an open Windows directory FD."""
    ident = stat_identity_from_fd(fd, directory=True, stable_contents=False)
    return {
        "device": ident[0],
        "inode": ident[1],
        "uid": 0,
        "gid": 0,
        "mode": stat.S_IMODE(ident[2]),
    }


def fd_file_identity(fd: int) -> dict[str, int]:
    """Return build_inputs._file-compatible dict from an open Windows regular file FD."""
    _require_win32()
    import msvcrt

    volume_64, folded_inode_64, _, attrs, links, size, mtime_ns, ctime_ns = handle_file_info(
        int(msvcrt.get_osfhandle(fd))
    )
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError(errno.EACCES, "refused Windows reparse point")
    if attrs & FILE_ATTRIBUTE_DIRECTORY:
        raise PermissionError(errno.EACCES, "expected regular file, got directory")
    return {
        "device": volume_64,
        "inode": folded_inode_64,
        "uid": 0,
        "gid": 0,
        "mode": 0o666,
        "links": links,
        "size": size,
        "mtime": mtime_ns,
        "ctime": ctime_ns,
    }


def path_dir_identity(path: str) -> dict[str, int]:
    """Return build_inputs._directory-compatible dict for a Windows directory path (no reparse)."""
    ident = stat_path_nofollow_identity(path, directory=True, stable_contents=False)
    return {
        "device": ident[0],
        "inode": ident[1],
        "uid": 0,
        "gid": 0,
        "mode": stat.S_IMODE(ident[2]),
    }


def path_file_identity(path: str) -> dict[str, int]:
    """Return build_inputs._file-compatible dict for a Windows regular file path (no reparse)."""
    handle = open_handle_nofollow(
        path, directory=False, read=False, write=False, create_new=False
    )
    try:
        volume_64, folded_inode_64, _, attrs, links, size, mtime_ns, ctime_ns = handle_file_info(handle)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT or (attrs & FILE_ATTRIBUTE_DIRECTORY):
            raise PermissionError(errno.EACCES, "expected regular non-reparse file")
        return {
            "device": volume_64,
            "inode": folded_inode_64,
            "uid": 0,
            "gid": 0,
            "mode": 0o666,
            "links": links,
            "size": size,
            "mtime": mtime_ns,
            "ctime": ctime_ns,
        }
    finally:
        close_handle(handle)


def path_entry_identity(path: str) -> tuple[bool, dict[str, int]] | None:
    """Inspect a file OR directory path without following reparse points; returns None if absent."""
    api = _api()
    ctypes = api.ctypes
    validated = validate_windows_local_path(path)
    raw = api.k32.CreateFileW(
        validated,
        FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    handle = int(raw or 0)
    if not _valid_handle(handle):
        err = ctypes.get_last_error()
        if err in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
            return None
        raise _win_error(err, "CreateFileW failed")
    try:
        volume_64, folded_inode_64, _, attrs, links, size, mtime_ns, ctime_ns = handle_file_info(handle)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PermissionError(errno.EACCES, "refused Windows reparse point")
        is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
        if is_dir:
            return True, {
                "device": volume_64,
                "inode": folded_inode_64,
                "uid": 0,
                "gid": 0,
                "mode": 0o777,
                "mtime": mtime_ns,
                "ctime": ctime_ns,
            }
        return False, {
            "device": volume_64,
            "inode": folded_inode_64,
            "uid": 0,
            "gid": 0,
            "mode": 0o666,
            "links": links,
            "size": size,
            "mtime": mtime_ns,
            "ctime": ctime_ns,
        }
    finally:
        close_handle(handle)


def fd_dir_timestamps(fd: int) -> tuple[int, int]:
    """Return (mtime_ns, ctime_ns) from an open Windows directory FD."""
    _require_win32()
    import msvcrt

    _, _, _, attrs, _, _, mtime_ns, ctime_ns = handle_file_info(int(msvcrt.get_osfhandle(fd)))
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT or not (attrs & FILE_ATTRIBUTE_DIRECTORY):
        raise PermissionError(errno.EACCES, "expected non-reparse directory")
    return mtime_ns, ctime_ns
