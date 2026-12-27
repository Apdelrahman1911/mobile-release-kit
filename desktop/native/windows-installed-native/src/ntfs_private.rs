//! Audited Win32 NTFS private-storage and Named Pipe security primitives.
//!
//! All raw HANDLE, LocalAlloc, Security Descriptor, and impersonation states
//! are bounded by RAII guards or explicit single-consumption helpers so no
//! handle, buffer, or impersonation context can leak on any exit path.
#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#![allow(unsafe_code)] // Small audited FFI boundary; desktop/src-tauri forbids unsafe.
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::{addr_of, null, null_mut};

use windows_sys::Win32::Foundation as F;
use windows_sys::Win32::Security as S;
use windows_sys::Win32::Security::Authorization as SA;
use windows_sys::Win32::Storage::FileSystem as FS;
use windows_sys::Win32::System::IO;
use windows_sys::Win32::System::Pipes as SP;
use windows_sys::Win32::System::SystemServices as SS;
use windows_sys::Win32::System::Threading as T;

/// Win32 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` for Named Pipe clients.
/// Limits server impersonation strictly to client SID identification (no delegation).
pub const PIPE_CLIENT_SECURITY_QOS_FLAGS: u32 = 0x0010_0000 | 0x0001_0000;

const MAX_SDDL_LEN: usize = 256;
const MAX_TOKEN_USER_BYTES: usize = 512;
const MAX_ACE_COUNT: u32 = 2048;

/// Immutable NTFS object identity and metadata captured from an open file/directory handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtfsFileKey {
    pub volume: u64,
    pub inode: u64,
    pub file_id: [u8; 16],
    pub attributes: u32,
    pub links: u64,
    pub size: u64,
    pub modified: (i64, i64),
    pub changed: (i64, i64),
}

impl NtfsFileKey {
    pub fn is_reparse(self) -> bool {
        self.attributes & FS::FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    pub fn is_dir(self) -> bool {
        !self.is_reparse() && (self.attributes & FS::FILE_ATTRIBUTE_DIRECTORY != 0)
    }

    pub fn is_regular(self) -> bool {
        !self.is_reparse() && (self.attributes & FS::FILE_ATTRIBUTE_DIRECTORY == 0)
    }
}

struct OwnedHandle(F::HANDLE);

impl OwnedHandle {
    fn raw(&self) -> F::HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != F::INVALID_HANDLE_VALUE {
            // SAFETY: OwnedHandle exclusively owns a valid Win32 handle.
            let _ = unsafe { F::CloseHandle(self.0) };
        }
    }
}

struct LocalAllocGuard(*mut c_void);

impl LocalAllocGuard {
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by a Win32 API via LocalAlloc and is freed once.
            let _ = unsafe { F::LocalFree(self.0 as F::HLOCAL) };
        }
    }
}

struct ImpersonationGuard {
    active: bool,
}

impl ImpersonationGuard {
    fn impersonate(pipe: F::HANDLE) -> io::Result<Self> {
        // SAFETY: `pipe` is validated non-null and non-INVALID_HANDLE_VALUE by caller.
        let ok = unsafe { SP::ImpersonateNamedPipeClient(pipe) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { active: true })
    }

    fn revert(mut self) -> io::Result<()> {
        self.active = false;
        // SAFETY: Thread is currently impersonating after ImpersonateNamedPipeClient succeeded.
        let ok = unsafe { S::RevertToSelf() };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Guarantees RevertToSelf executes on every early-return or unwind path.
            let _ = unsafe { S::RevertToSelf() };
            self.active = false;
        }
    }
}

fn validate_absolute_local_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be absolute",
        ));
    }
    let mut saw_disk = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {
                    saw_disk = true;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UNC and device paths are refused",
                    ));
                }
            },
            Component::RootDir => {}
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 path component")
                })?;
                if !crate::decode::component(text) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid path component",
                    ));
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "dot and parent traversal components are refused",
                ));
            }
        }
    }
    if !saw_disk {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local drive prefix is required",
        ));
    }
    Ok(())
}

fn validate_single_component(name: &str) -> io::Result<()> {
    if !crate::decode::component(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid single filename component",
        ));
    }
    Ok(())
}

fn wide_nul(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut out = Vec::new();
    for unit in s.encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interior NUL in path",
            ));
        }
        out.push(unit);
    }
    out.push(0);
    Ok(out)
}

fn filetime_pair(ft: F::FILETIME) -> (i64, i64) {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    let secs = (ticks / 10_000_000) as i64;
    let nanos = ((ticks % 10_000_000) * 100) as i64;
    (secs, nanos)
}

#[repr(C, align(8))]
struct AlignedTokenBuf {
    bytes: [u8; MAX_TOKEN_USER_BYTES],
}

/// 8-byte aligned, heap-owned copy of a validated Windows SID.
/// Self-contained bytes with zero internal pointers, safe to move across frames.
struct OwnedSid {
    words: Vec<u64>,
    len: usize,
}

impl OwnedSid {
    /// Copy a validated SID from `sid` while the backing buffer is still live.
    ///
    /// # Safety
    /// `sid` must point to a readable, valid Windows SID residing within `[buf_start, buf_end)`.
    unsafe fn copy_from_bounded_psid(
        sid: S::PSID,
        buf_start: usize,
        buf_end: usize,
    ) -> io::Result<Self> {
        if sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "null SID in token",
            ));
        }
        let sid_addr = sid as usize;
        if sid_addr < buf_start || buf_end.saturating_sub(sid_addr) < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SID pointer outside token buffer",
            ));
        }
        // SAFETY: `sid` is non-null and within the live GetTokenInformation buffer.
        if unsafe { S::IsValidSid(sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SID in token",
            ));
        }
        // SAFETY: `sid` was validated by IsValidSid above.
        let sid_len = unsafe { S::GetLengthSid(sid) } as usize;
        let sid_end = sid_addr.checked_add(sid_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "SID pointer length overflow")
        })?;
        if sid_len < 8 || sid_end > buf_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SID byte length",
            ));
        }
        let word_len = sid_len.div_ceil(size_of::<u64>());
        let mut words = vec![0u64; word_len];
        // SAFETY: `sid` is valid for `sid_len` bytes within `[buf_start, buf_end)` and
        // `words` is exclusively owned, 8-byte aligned, and at least `sid_len` bytes long.
        unsafe {
            std::ptr::copy_nonoverlapping(
                sid.cast::<u8>(),
                words.as_mut_ptr().cast::<u8>(),
                sid_len,
            );
        }
        Ok(Self {
            words,
            len: sid_len,
        })
    }

    fn as_psid(&self) -> S::PSID {
        self.words.as_ptr() as S::PSID
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `words` is initialized for `self.words.len() * 8 >= self.len` bytes.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }
}

fn query_token_sid(token: F::HANDLE, class: S::TOKEN_INFORMATION_CLASS) -> io::Result<OwnedSid> {
    let mut buf = AlignedTokenBuf {
        bytes: [0u8; MAX_TOKEN_USER_BYTES],
    };
    let mut needed: u32 = 0;
    let buf_len = u32::try_from(buf.bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "buffer size overflow"))?;
    // SAFETY: `token` is a valid TOKEN_QUERY handle; `buf.bytes` is 8-byte aligned and writable for `buf_len` bytes.
    let ok = unsafe {
        S::GetTokenInformation(
            token,
            class,
            buf.bytes.as_mut_ptr().cast(),
            buf_len,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let needed_len = needed as usize;
    if needed_len > buf.bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected token information buffer length",
        ));
    }
    let sid = match class {
        S::TokenUser => {
            if needed_len < size_of::<S::TOKEN_USER>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TokenUser buffer too small",
                ));
            }
            // SAFETY: `buf.bytes` is live in this frame, 8-byte aligned, and populated with TOKEN_USER.
            unsafe { (*buf.bytes.as_ptr().cast::<S::TOKEN_USER>()).User.Sid }
        }
        S::TokenOwner => {
            if needed_len < size_of::<S::TOKEN_OWNER>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TokenOwner buffer too small",
                ));
            }
            // SAFETY: `buf.bytes` is live in this frame, 8-byte aligned, and populated with TOKEN_OWNER.
            unsafe { (*buf.bytes.as_ptr().cast::<S::TOKEN_OWNER>()).Owner }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported token information class",
            ));
        }
    };
    let buf_start = buf.bytes.as_ptr() as usize;
    let buf_end = buf_start + needed_len;
    // Copy the SID bytes BEFORE `buf` leaves this stack frame so no internal pointer can dangle.
    // SAFETY: `buf` is still live and `sid` was just returned by GetTokenInformation into `buf`.
    unsafe { OwnedSid::copy_from_bounded_psid(sid, buf_start, buf_end) }
}

fn open_current_process_token() -> io::Result<OwnedHandle> {
    let mut token: F::HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle; `token` receives the opened handle.
    let ok = unsafe { T::OpenProcessToken(T::GetCurrentProcess(), S::TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() || token == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(token))
}

fn current_process_user_sid() -> io::Result<OwnedSid> {
    let token = open_current_process_token()?;
    query_token_sid(token.raw(), S::TokenUser)
}

fn current_process_owner_sid() -> io::Result<OwnedSid> {
    let token = open_current_process_token()?;
    query_token_sid(token.raw(), S::TokenOwner)
}

/// Deterministic non-zero `u32` user identifier derived from the current process user SID.
/// Guaranteed `!= 0 && != u32::MAX`.
pub fn current_user_uid() -> io::Result<u32> {
    let sid = current_process_user_sid()?;
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in sid.as_bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    Ok(match hash {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        other => other,
    })
}

/// Current process user SID formatted as a canonical SDDL string (e.g. `S-1-5-21-...`).
pub fn current_user_sid_string() -> io::Result<String> {
    let sid = current_process_user_sid()?;
    let mut raw_ptr: *mut u16 = null_mut();
    // SAFETY: `sid` is a live validated OwnedSid; ConvertSidToStringSidW allocates a LocalAlloc UTF-16 string.
    let ok = unsafe { SA::ConvertSidToStringSidW(sid.as_psid(), &mut raw_ptr) };
    if ok == 0 || raw_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalAllocGuard(raw_ptr.cast());
    let mut len = 0usize;
    while len < MAX_SDDL_LEN {
        // SAFETY: `raw_ptr` points to a NUL-terminated UTF-16 string allocated by Windows.
        let unit = unsafe { *raw_ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 || len == MAX_SDDL_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated or oversized SID string",
        ));
    }
    // SAFETY: `raw_ptr` is valid for `len` UTF-16 code units before the NUL terminator.
    let units = unsafe { std::slice::from_raw_parts(raw_ptr, len) };
    String::from_utf16(units)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 SID string"))
}

/// Protected owner-only SDDL DACL granting Full Access strictly to the current user SID.
/// Explicitly sets `O:{sid}` so newly created directories/files/pipes are owned by the
/// process user SID even when running under an elevated token whose default TokenOwner
/// is `BUILTIN\Administrators`.
pub fn owner_only_dacl_sddl(container: bool) -> io::Result<String> {
    let sid = current_user_sid_string()?;
    if container {
        Ok(format!("O:{sid}D:P(A;OICI;FA;;;{sid})"))
    } else {
        Ok(format!("O:{sid}D:P(A;;FA;;;{sid})"))
    }
}

fn sddl_to_security_descriptor(sddl: &str) -> io::Result<LocalAllocGuard> {
    let sddl_w = wide_nul(OsStr::new(sddl))?;
    let mut sd: S::PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16; output SD is freed via LocalAllocGuard.
    let ok = unsafe {
        SA::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SA::SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocGuard(sd))
}

fn string_sid_to_owned_sid(sddl_sid: &str) -> io::Result<LocalAllocGuard> {
    let sid_w = wide_nul(OsStr::new(sddl_sid))?;
    let mut sid: S::PSID = null_mut();
    // SAFETY: `sid_w` is NUL-terminated UTF-16; output SID is freed via LocalAllocGuard.
    let ok = unsafe { SA::ConvertStringSidToSidW(sid_w.as_ptr(), &mut sid) };
    if ok == 0 || sid.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocGuard(sid))
}

/// Create a private NTFS directory with a protected owner-only DACL.
/// Refuses non-absolute, UNC, or `..`/`.` paths.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    validate_absolute_local_path(path)?;
    let sddl = owner_only_dacl_sddl(true)?;
    let sd = sddl_to_security_descriptor(&sddl)?;
    let sa = S::SECURITY_ATTRIBUTES {
        nLength: size_of::<S::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let path_w = wide_nul(path.as_os_str())?;
    // SAFETY: `path_w` is NUL-terminated UTF-16 and `sa` points to a live SD for this call.
    let ok = unsafe { FS::CreateDirectoryW(path_w.as_ptr(), &sa) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Query immutable NTFS identity and metadata directly from an open handle.
/// Uses `FileIdInfo` (`GetFileInformationByHandleEx`) so `volume` carries the full
/// 64-bit `VolumeSerialNumber` and `file_id` carries the full 128-bit `FileId`,
/// matching `ProjectBook` / `ProjectIdentity::Windows::service_identity()`.
pub fn file_key(file: &File) -> io::Result<NtfsFileKey> {
    let handle = file.as_raw_handle() as F::HANDLE;
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain C struct initialized by Win32.
    let mut info: FS::BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `handle` is borrowed from a live `File`; `info` is valid writable storage.
    let ok = unsafe { FS::GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: FILE_ID_INFO is a plain C struct initialized by Win32.
    let mut id_info: FS::FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: `handle` is borrowed from a live `File`; `id_info` is valid writable storage for FileIdInfo.
    let id_ok = unsafe {
        FS::GetFileInformationByHandleEx(
            handle,
            FS::FileIdInfo,
            (&mut id_info as *mut FS::FILE_ID_INFO).cast(),
            size_of::<FS::FILE_ID_INFO>() as u32,
        )
    };
    if id_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let file_id = id_info.FileId.Identifier;
    if file_id == [0u8; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero NTFS 128-bit file identifier",
        ));
    }
    let volume = id_info.VolumeSerialNumber;
    let mut low = [0u8; 8];
    low.copy_from_slice(&file_id[..8]);
    let mut high = [0u8; 8];
    high.copy_from_slice(&file_id[8..16]);
    let mixed = u64::from_le_bytes(low) ^ u64::from_le_bytes(high).rotate_left(13);
    let inode = if mixed == 0 { 1 } else { mixed };
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok(NtfsFileKey {
        volume,
        inode,
        file_id,
        attributes: info.dwFileAttributes,
        links: u64::from(info.nNumberOfLinks),
        size,
        modified: filetime_pair(info.ftLastWriteTime),
        changed: filetime_pair(info.ftCreationTime),
    })
}

/// Open an existing directory without following reparse points/symlinks/junctions.
/// Immediately verifies via `file_key` that the opened handle is a non-reparse directory.
pub fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    validate_absolute_local_path(path)?;
    let path_w = wide_nul(path.as_os_str())?;
    let share = FS::FILE_SHARE_READ | FS::FILE_SHARE_WRITE | FS::FILE_SHARE_DELETE;
    let flags = FS::FILE_FLAG_BACKUP_SEMANTICS | FS::FILE_FLAG_OPEN_REPARSE_POINT;
    // SAFETY: `path_w` is NUL-terminated UTF-16; returned handle is immediately wrapped in `File`.
    let handle = unsafe {
        FS::CreateFileW(
            path_w.as_ptr(),
            FS::FILE_LIST_DIRECTORY | FS::FILE_READ_ATTRIBUTES | FS::READ_CONTROL,
            share,
            null(),
            FS::OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a newly opened, valid, exclusively owned Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let key = file_key(&file)?;
    if key.is_reparse() || !key.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused reparse point or non-directory",
        ));
    }
    Ok(file)
}

/// Open or exclusively create a regular file without following reparse points/symlinks.
/// When `create_new` is true, applies an owner-only protected DACL at creation time.
/// Immediately verifies the opened handle is neither a reparse point nor a directory.
pub fn open_file_nofollow(
    path: &Path,
    read: bool,
    write: bool,
    create_new: bool,
) -> io::Result<File> {
    validate_absolute_local_path(path)?;
    if !read && !write {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "must request read or write access",
        ));
    }
    let path_w = wide_nul(path.as_os_str())?;
    let mut access = FS::FILE_READ_ATTRIBUTES | FS::READ_CONTROL;
    if read {
        access |= FS::FILE_GENERIC_READ;
    }
    if write {
        access |= FS::FILE_GENERIC_WRITE;
    }
    let share = FS::FILE_SHARE_READ | FS::FILE_SHARE_WRITE | FS::FILE_SHARE_DELETE;
    let disposition = if create_new {
        FS::CREATE_NEW
    } else {
        FS::OPEN_EXISTING
    };
    let mut flags = FS::FILE_FLAG_OPEN_REPARSE_POINT;
    if create_new || write {
        flags |= FS::FILE_FLAG_WRITE_THROUGH;
    }

    let _sd_guard: Option<LocalAllocGuard>;
    let sa: S::SECURITY_ATTRIBUTES;
    let sa_ptr: *const S::SECURITY_ATTRIBUTES = if create_new {
        let sddl = owner_only_dacl_sddl(false)?;
        let sd = sddl_to_security_descriptor(&sddl)?;
        sa = S::SECURITY_ATTRIBUTES {
            nLength: size_of::<S::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.as_ptr(),
            bInheritHandle: 0,
        };
        _sd_guard = Some(sd);
        &sa
    } else {
        _sd_guard = None;
        null()
    };

    // SAFETY: `path_w` is NUL-terminated UTF-16; `sa_ptr` is null or points to a live SD.
    let handle = unsafe {
        FS::CreateFileW(
            path_w.as_ptr(),
            access,
            share,
            sa_ptr,
            disposition,
            flags,
            null_mut(),
        )
    };
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a newly opened, valid, exclusively owned Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let key = file_key(&file)?;
    if key.is_reparse() || !key.is_regular() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused reparse point or directory",
        ));
    }
    Ok(file)
}

fn verify_dacl_for_user(
    handle: F::HANDLE,
    object_type: SA::SE_OBJECT_TYPE,
    user_sid: &OwnedSid,
    alt_owner_sid: Option<&OwnedSid>,
) -> io::Result<bool> {
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid handle",
        ));
    }
    let system_sid = string_sid_to_owned_sid("S-1-5-18")?;
    let admins_sid = string_sid_to_owned_sid("S-1-5-32-544")?;

    let mut owner_sid: S::PSID = null_mut();
    let mut dacl: *mut S::ACL = null_mut();
    let mut sd: S::PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is valid; GetSecurityInfo writes `sd` (freed below) with internal pointers.
    let status = unsafe {
        SA::GetSecurityInfo(
            handle,
            object_type,
            S::OWNER_SECURITY_INFORMATION | S::DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if status != F::ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if sd.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null security descriptor returned by GetSecurityInfo",
        ));
    }
    let _sd_guard = LocalAllocGuard(sd);

    if owner_sid.is_null() || dacl.is_null() {
        return Ok(false);
    }
    // SAFETY: `owner_sid` points into live `sd` and `user_sid`/`alt_owner_sid` are live OwnedSids.
    let owner_matches_token = unsafe { S::EqualSid(owner_sid, user_sid.as_psid()) != 0 }
        || alt_owner_sid.is_some_and(|tok_owner| {
            // Also accept the verified same-user token's TokenOwner SID (e.g. BUILTIN\Administrators
            // on elevated CI runners when inspecting pre-existing parent dirs or elevated server pipes).
            // SAFETY: Both `owner_sid` and `tok_owner` are live validated SIDs.
            unsafe { S::EqualSid(owner_sid, tok_owner.as_psid()) != 0 }
        });
    if !owner_matches_token {
        return Ok(false);
    }

    // SAFETY: ACL_SIZE_INFORMATION is a plain C struct initialized by GetAclInformation.
    let mut acl_info: S::ACL_SIZE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `dacl` is a non-null ACL inside live `sd`.
    let got_info = unsafe {
        S::GetAclInformation(
            dacl,
            (&mut acl_info as *mut S::ACL_SIZE_INFORMATION).cast(),
            size_of::<S::ACL_SIZE_INFORMATION>() as u32,
            S::AclSizeInformation,
        )
    };
    if got_info == 0 {
        return Err(io::Error::last_os_error());
    }
    if acl_info.AceCount == 0 || acl_info.AceCount > MAX_ACE_COUNT {
        return Ok(false);
    }

    for idx in 0..acl_info.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `dacl` is valid and `idx < acl_info.AceCount`.
        if unsafe { S::GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Every ACE begins with an `ACE_HEADER` within the validated ACL.
        let header = unsafe { *ace_ptr.cast::<S::ACE_HEADER>() };
        let ace_size = usize::from(header.AceSize);
        match u32::from(header.AceType) {
            SS::ACCESS_ALLOWED_ACE_TYPE => {
                if ace_size < size_of::<S::ACCESS_ALLOWED_ACE>() {
                    return Ok(false);
                }
                // SAFETY: AceType == ACCESS_ALLOWED_ACE_TYPE and AceSize >= sizeof(ACCESS_ALLOWED_ACE).
                let trustee_sid = unsafe {
                    let allow = ace_ptr.cast::<S::ACCESS_ALLOWED_ACE>();
                    addr_of!((*allow).SidStart) as S::PSID
                };
                // SAFETY: `trustee_sid` lies within the validated ACE header bounds.
                let sid_ok = unsafe {
                    S::IsValidSid(trustee_sid) != 0
                        && offset_of!(S::ACCESS_ALLOWED_ACE, SidStart)
                            .saturating_add(S::GetLengthSid(trustee_sid) as usize)
                            <= ace_size
                };
                if !sid_ok {
                    return Ok(false);
                }
                // SAFETY: `trustee_sid` is validated and bounded inside the ACE; comparison SIDs are live.
                let allowed = unsafe {
                    S::EqualSid(trustee_sid, user_sid.as_psid()) != 0
                        || S::EqualSid(trustee_sid, system_sid.as_ptr()) != 0
                        || S::EqualSid(trustee_sid, admins_sid.as_ptr()) != 0
                };
                if !allowed {
                    return Ok(false);
                }
            }
            SS::ACCESS_DENIED_ACE_TYPE => {
                if ace_size < size_of::<S::ACCESS_DENIED_ACE>() {
                    return Ok(false);
                }
            }
            _ => {
                // Fail closed on any unrecognized/callback/object ACE type.
                return Ok(false);
            }
        }
    }

    Ok(true)
}

fn verify_owner_only_dacl_raw(handle: F::HANDLE, object_type: SA::SE_OBJECT_TYPE) -> io::Result<bool> {
    let user_sid = current_process_user_sid()?;
    let owner_sid = current_process_owner_sid().ok();
    verify_dacl_for_user(handle, object_type, &user_sid, owner_sid.as_ref())
}

/// Verify that an open file/directory handle is owned by the current user and
/// has a non-null DACL whose allow ACEs grant access strictly to the current user,
/// `SYSTEM` (`S-1-5-18`), or Builtin Administrators (`S-1-5-32-544`).
pub fn verify_owner_only_dacl(file: &File) -> io::Result<bool> {
    verify_owner_only_dacl_raw(file.as_raw_handle() as F::HANDLE, SA::SE_FILE_OBJECT)
}

/// Verify that an open file/directory handle is protected against modification by
/// non-trusted principals: owned by `SYSTEM`, Builtin Administrators, `TrustedInstaller`,
/// or the current user, with a non-null DACL where any allow ACE for a non-trusted
/// principal grants strictly read/execute rights (zero write, append, delete, or
/// ACL/owner-modification bits, failing closed on unknown mask bits or ACE types).
pub fn verify_immutable_or_owner_only_dacl(file: &File) -> io::Result<bool> {
    let handle = file.as_raw_handle() as F::HANDLE;
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid handle",
        ));
    }
    let user_sid = current_process_user_sid()?;
    let alt_owner_sid = current_process_owner_sid().ok();
    let system_sid = string_sid_to_owned_sid("S-1-5-18")?;
    let admins_sid = string_sid_to_owned_sid("S-1-5-32-544")?;
    let trusted_installer_sid =
        string_sid_to_owned_sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?;

    let mut owner_sid: S::PSID = null_mut();
    let mut dacl: *mut S::ACL = null_mut();
    let mut sd: S::PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is borrowed from a live `File`; GetSecurityInfo writes `sd` (freed below).
    let status = unsafe {
        SA::GetSecurityInfo(
            handle,
            SA::SE_FILE_OBJECT,
            S::OWNER_SECURITY_INFORMATION | S::DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if status != F::ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if sd.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null security descriptor returned by GetSecurityInfo",
        ));
    }
    let _sd_guard = LocalAllocGuard(sd);
    if owner_sid.is_null() || dacl.is_null() {
        return Ok(false);
    }

    // SAFETY: `owner_sid` points inside live `sd`; all comparison SIDs are live validated SIDs.
    let owner_trusted = unsafe {
        S::EqualSid(owner_sid, user_sid.as_psid()) != 0
            || S::EqualSid(owner_sid, system_sid.as_ptr()) != 0
            || S::EqualSid(owner_sid, admins_sid.as_ptr()) != 0
            || S::EqualSid(owner_sid, trusted_installer_sid.as_ptr()) != 0
            || alt_owner_sid
                .as_ref()
                .is_some_and(|tok| S::EqualSid(owner_sid, tok.as_psid()) != 0)
    };
    if !owner_trusted {
        return Ok(false);
    }

    // SAFETY: ACL_SIZE_INFORMATION is a plain C struct initialized by GetAclInformation.
    let mut acl_info: S::ACL_SIZE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `dacl` is a non-null ACL inside live `sd`.
    if unsafe {
        S::GetAclInformation(
            dacl,
            (&mut acl_info as *mut S::ACL_SIZE_INFORMATION).cast(),
            size_of::<S::ACL_SIZE_INFORMATION>() as u32,
            S::AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if acl_info.AceCount == 0 || acl_info.AceCount > MAX_ACE_COUNT {
        return Ok(false);
    }

    let allowed_flags = S::OBJECT_INHERIT_ACE
        | S::CONTAINER_INHERIT_ACE
        | S::NO_PROPAGATE_INHERIT_ACE
        | S::INHERIT_ONLY_ACE
        | S::INHERITED_ACE;
    let generic = F::GENERIC_READ | F::GENERIC_WRITE | F::GENERIC_EXECUTE | F::GENERIC_ALL;
    let dangerous = FS::DELETE
        | FS::FILE_DELETE_CHILD
        | FS::WRITE_DAC
        | FS::WRITE_OWNER
        | FS::FILE_WRITE_EA
        | FS::FILE_WRITE_ATTRIBUTES
        | FS::FILE_WRITE_DATA
        | FS::FILE_APPEND_DATA;

    for idx in 0..acl_info.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `dacl` is valid and `idx < acl_info.AceCount`.
        if unsafe { S::GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Every ACE begins with an `ACE_HEADER` within the validated ACL.
        let header = unsafe { *ace_ptr.cast::<S::ACE_HEADER>() };
        let flags = u32::from(header.AceFlags);
        if flags & !allowed_flags != 0 {
            return Ok(false);
        }
        if flags & (S::NO_PROPAGATE_INHERIT_ACE | S::INHERIT_ONLY_ACE) != 0
            && flags & (S::OBJECT_INHERIT_ACE | S::CONTAINER_INHERIT_ACE) == 0
        {
            return Ok(false);
        }
        let ace_size = usize::from(header.AceSize);
        match u32::from(header.AceType) {
            SS::ACCESS_ALLOWED_ACE_TYPE => {
                if ace_size < size_of::<S::ACCESS_ALLOWED_ACE>() {
                    return Ok(false);
                }
                // SAFETY: AceType == ACCESS_ALLOWED_ACE_TYPE and AceSize >= sizeof(ACCESS_ALLOWED_ACE).
                let (mask, trustee_sid) = unsafe {
                    let allow = ace_ptr.cast::<S::ACCESS_ALLOWED_ACE>();
                    ((*allow).Mask, addr_of!((*allow).SidStart) as S::PSID)
                };
                if mask & !(generic | FS::FILE_ALL_ACCESS) != 0 {
                    return Ok(false);
                }
                // SAFETY: `trustee_sid` lies within the validated ACE header bounds.
                let sid_ok = unsafe {
                    S::IsValidSid(trustee_sid) != 0
                        && offset_of!(S::ACCESS_ALLOWED_ACE, SidStart)
                            .saturating_add(S::GetLengthSid(trustee_sid) as usize)
                            <= ace_size
                };
                if !sid_ok {
                    return Ok(false);
                }
                if flags & S::INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                // SAFETY: `trustee_sid` is validated and bounded inside the ACE; comparison SIDs are live.
                let trusted = unsafe {
                    S::EqualSid(trustee_sid, user_sid.as_psid()) != 0
                        || S::EqualSid(trustee_sid, system_sid.as_ptr()) != 0
                        || S::EqualSid(trustee_sid, admins_sid.as_ptr()) != 0
                        || S::EqualSid(trustee_sid, trusted_installer_sid.as_ptr()) != 0
                };
                if trusted {
                    continue;
                }
                let mut effective = mask & !generic;
                for (flag, rights) in [
                    (F::GENERIC_READ, FS::FILE_GENERIC_READ),
                    (F::GENERIC_WRITE, FS::FILE_GENERIC_WRITE),
                    (F::GENERIC_EXECUTE, FS::FILE_GENERIC_EXECUTE),
                    (F::GENERIC_ALL, FS::FILE_ALL_ACCESS),
                ] {
                    if mask & flag != 0 {
                        effective |= rights;
                    }
                }
                if effective & dangerous != 0 {
                    return Ok(false);
                }
            }
            SS::ACCESS_DENIED_ACE_TYPE => {
                if ace_size < size_of::<S::ACCESS_DENIED_ACE>() {
                    return Ok(false);
                }
                // SAFETY: AceType == ACCESS_DENIED_ACE_TYPE and AceSize >= sizeof(ACCESS_DENIED_ACE).
                let mask = unsafe { (*ace_ptr.cast::<S::ACCESS_DENIED_ACE>()).Mask };
                if mask & !(generic | FS::FILE_ALL_ACCESS) != 0 {
                    return Ok(false);
                }
            }
            _ => {
                return Ok(false);
            }
        }
    }

    Ok(true)
}

/// Inspect a single direct child entry under `dir` without following reparse points.
/// Returns `Ok(None)` when the entry does not exist.
pub fn named_key(dir: &Path, name: &str) -> io::Result<Option<NtfsFileKey>> {
    validate_absolute_local_path(dir)?;
    validate_single_component(name)?;
    let full = dir.join(name);
    let path_w = wide_nul(full.as_os_str())?;
    let share = FS::FILE_SHARE_READ | FS::FILE_SHARE_WRITE | FS::FILE_SHARE_DELETE;
    let flags = FS::FILE_FLAG_OPEN_REPARSE_POINT | FS::FILE_FLAG_BACKUP_SEMANTICS;
    // SAFETY: `path_w` is NUL-terminated UTF-16; returned handle is immediately wrapped in `File`.
    let handle = unsafe {
        FS::CreateFileW(
            path_w.as_ptr(),
            FS::FILE_READ_ATTRIBUTES | FS::READ_CONTROL,
            share,
            null(),
            FS::OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        let code = err.raw_os_error().map(|v| v as u32);
        if matches!(
            code,
            Some(F::ERROR_FILE_NOT_FOUND) | Some(F::ERROR_PATH_NOT_FOUND)
        ) {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `handle` is a newly opened, valid, exclusively owned Win32 handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let key = file_key(&file)?;
    Ok(Some(key))
}

/// Acquire a non-blocking exclusive Win32 byte-range lock on the entire file.
/// Returns `Ok(false)` on `ERROR_LOCK_VIOLATION` (already locked by another handle).
pub fn lock_exclusive_nonblocking(file: &File) -> io::Result<bool> {
    // SAFETY: All-zero OVERLAPPED denotes byte offset 0 and no event handle.
    let mut overlapped: IO::OVERLAPPED = unsafe { zeroed() };
    // SAFETY: `file` holds a valid handle and `overlapped` lives across the synchronous call.
    let ok = unsafe {
        FS::LockFileEx(
            file.as_raw_handle() as F::HANDLE,
            FS::LOCKFILE_EXCLUSIVE_LOCK | FS::LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error().map(|v| v as u32) == Some(F::ERROR_LOCK_VIOLATION) {
        return Ok(false);
    }
    Err(err)
}

/// Release the exclusive Win32 byte-range lock acquired by `lock_exclusive_nonblocking`.
pub fn unlock_file(file: &File) -> io::Result<()> {
    // SAFETY: All-zero OVERLAPPED matches the offset 0 range locked above.
    let mut overlapped: IO::OVERLAPPED = unsafe { zeroed() };
    // SAFETY: `file` holds a valid handle and `overlapped` lives across the synchronous call.
    let ok = unsafe {
        FS::UnlockFileEx(
            file.as_raw_handle() as F::HANDLE,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically replace `dst` with `src` using NTFS write-through move semantics.
pub fn atomic_replace(src: &Path, dst: &Path) -> io::Result<()> {
    validate_absolute_local_path(src)?;
    validate_absolute_local_path(dst)?;
    let src_w = wide_nul(src.as_os_str())?;
    let dst_w = wide_nul(dst.as_os_str())?;
    // SAFETY: Both pointers are NUL-terminated UTF-16 strings valid for this synchronous call.
    let ok = unsafe {
        FS::MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            FS::MOVEFILE_REPLACE_EXISTING | FS::MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically publish `src` to a non-existent `dst` (fails if `dst` already exists).
pub fn atomic_publish_new(src: &Path, dst: &Path) -> io::Result<()> {
    validate_absolute_local_path(src)?;
    validate_absolute_local_path(dst)?;
    let src_w = wide_nul(src.as_os_str())?;
    let dst_w = wide_nul(dst.as_os_str())?;
    // SAFETY: Both pointers are NUL-terminated UTF-16 strings valid for this synchronous call.
    let ok = unsafe { FS::MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), FS::MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Delete a regular file via an open handle verified not to be a reparse point
/// or directory (`FILE_FLAG_OPEN_REPARSE_POINT` + `FileDispositionInfo`),
/// eliminating path-based check-then-delete TOCTOU windows.
pub fn delete_file_exact(path: &Path) -> io::Result<()> {
    validate_absolute_local_path(path)?;
    let path_w = wide_nul(path.as_os_str())?;
    let share = FS::FILE_SHARE_READ | FS::FILE_SHARE_WRITE | FS::FILE_SHARE_DELETE;
    // SAFETY: `path_w` is a NUL-terminated UTF-16 string; handle is immediately wrapped in `File`.
    let handle = unsafe {
        FS::CreateFileW(
            path_w.as_ptr(),
            FS::DELETE | FS::FILE_READ_ATTRIBUTES | FS::READ_CONTROL,
            share,
            null(),
            FS::OPEN_EXISTING,
            FS::FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle.is_null() || handle == F::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a newly opened, valid, exclusively owned Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let key = file_key(&file)?;
    if key.is_reparse() || !key.is_regular() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused deleting reparse point or directory",
        ));
    }
    let disposition = FS::FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `file` holds a valid handle opened with DELETE; `disposition` lives across the call.
    let ok = unsafe {
        FS::SetFileInformationByHandle(
            file.as_raw_handle() as F::HANDLE,
            FS::FileDispositionInfo,
            (&disposition as *const FS::FILE_DISPOSITION_INFO).cast(),
            size_of::<FS::FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    close_file(file)
}

/// Explicitly consume and close a `File`, returning the actual `CloseHandle` outcome.
pub fn close_file(file: File) -> io::Result<()> {
    let raw = file.into_raw_handle() as F::HANDLE;
    // SAFETY: `into_raw_handle` transferred sole ownership of the Win32 handle to us.
    let ok = unsafe { F::CloseHandle(raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Flush file data and metadata to disk via `FlushFileBuffers`.
pub fn sync_file(file: &File) -> io::Result<()> {
    // SAFETY: `file` holds a valid writable Win32 file handle.
    let ok = unsafe { FS::FlushFileBuffers(file.as_raw_handle() as F::HANDLE) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Flush directory buffers when permitted; read-only NTFS directory handles
/// return `ERROR_ACCESS_DENIED` while mutations already committed write-through.
pub fn sync_dir(file: &File) -> io::Result<()> {
    // SAFETY: `file` holds a valid Win32 directory handle.
    let ok = unsafe { FS::FlushFileBuffers(file.as_raw_handle() as F::HANDLE) };
    if ok != 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error().map(|v| v as u32) == Some(F::ERROR_ACCESS_DENIED) {
        return Ok(());
    }
    Err(err)
}

/// Apply an explicit current-user owner and protected owner-only DACL
/// (`O:<sid>D:P(A;;GA;;;<sid>)`) directly to a Named Pipe server handle opened
/// with `WRITE_DAC | WRITE_OWNER`, and verify it back.
/// Safe wrapper for callers in crates that forbid `unsafe_code`.
pub fn apply_owner_only_pipe_dacl(pipe_handle: isize) -> io::Result<()> {
    if pipe_handle == 0 || pipe_handle == F::INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid named pipe handle",
        ));
    }
    let handle = pipe_handle as F::HANDLE;
    let user_sid = current_process_user_sid()?;
    let sid_str = current_user_sid_string()?;
    let sddl = format!("O:{sid_str}D:P(A;;GA;;;{sid_str})");
    let sd = sddl_to_security_descriptor(&sddl)?;
    let mut present: i32 = 0;
    let mut dacl: *mut S::ACL = null_mut();
    let mut defaulted: i32 = 0;
    // SAFETY: `sd` is a valid security descriptor owned by `sd`.
    let got = unsafe {
        S::GetSecurityDescriptorDacl(sd.as_ptr(), &mut present, &mut dacl, &mut defaulted)
    };
    if got == 0 || present == 0 || dacl.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid pipe handle, `user_sid` is a live OwnedSid, and `dacl` points inside live `sd`.
    let status = unsafe {
        SA::SetSecurityInfo(
            handle,
            SA::SE_KERNEL_OBJECT,
            S::OWNER_SECURITY_INFORMATION
                | S::DACL_SECURITY_INFORMATION
                | S::PROTECTED_DACL_SECURITY_INFORMATION,
            user_sid.as_psid(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if status != F::ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if !verify_owner_only_dacl_raw(handle, SA::SE_KERNEL_OBJECT)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "named pipe DACL verification failed",
        ));
    }
    Ok(())
}

/// Verify on the client side that a connected Named Pipe server belongs to the
/// exact same Windows user SID as the current process AND that the pipe kernel
/// object carries a protected owner-only DACL (defending against multi-user
/// pipe squatting before any capability bytes are written).
pub fn verify_pipe_server_same_user(pipe_handle: isize) -> io::Result<bool> {
    if pipe_handle == 0 || pipe_handle == F::INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid named pipe handle",
        ));
    }
    let handle = pipe_handle as F::HANDLE;
    let mut server_pid: u32 = 0;
    // SAFETY: `handle` is a validated client named pipe handle.
    if unsafe { SP::GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if server_pid == 0 {
        return Ok(false);
    }
    // SAFETY: Requesting only PROCESS_QUERY_LIMITED_INFORMATION for server token user comparison.
    let raw_proc = unsafe { T::OpenProcess(T::PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
    if raw_proc.is_null() || raw_proc == F::INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        if err.raw_os_error().map(|v| v as u32) == Some(F::ERROR_ACCESS_DENIED) {
            return Ok(false);
        }
        return Err(err);
    }
    let proc_handle = OwnedHandle(raw_proc);
    let mut raw_token: F::HANDLE = null_mut();
    // SAFETY: `proc_handle` is a valid PROCESS_QUERY_LIMITED_INFORMATION handle.
    let ok = unsafe { T::OpenProcessToken(proc_handle.raw(), S::TOKEN_QUERY, &mut raw_token) };
    if ok == 0 || raw_token.is_null() || raw_token == F::INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        if err.raw_os_error().map(|v| v as u32) == Some(F::ERROR_ACCESS_DENIED) {
            return Ok(false);
        }
        return Err(err);
    }
    let server_token = OwnedHandle(raw_token);
    let server_user_sid = query_token_sid(server_token.raw(), S::TokenUser)?;
    let server_owner_sid = query_token_sid(server_token.raw(), S::TokenOwner).ok();
    let current_user_sid = current_process_user_sid()?;
    // SAFETY: Both OwnedSid instances hold live validated SIDs.
    if unsafe { S::EqualSid(server_user_sid.as_psid(), current_user_sid.as_psid()) == 0 } {
        return Ok(false);
    }
    verify_dacl_for_user(
        handle,
        SA::SE_KERNEL_OBJECT,
        &current_user_sid,
        server_owner_sid.as_ref(),
    )
}

/// Non-blocking check for unexpected trailing bytes queued on a Named Pipe handle.
pub fn pipe_has_unread_bytes(pipe_handle: isize) -> io::Result<bool> {
    if pipe_handle == 0 || pipe_handle == F::INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid named pipe handle",
        ));
    }
    let mut avail: u32 = 0;
    // SAFETY: `pipe_handle` is validated non-null and non-INVALID_HANDLE_VALUE.
    let ok = unsafe {
        SP::PeekNamedPipe(
            pipe_handle as F::HANDLE,
            null_mut(),
            0,
            null_mut(),
            &mut avail,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(avail > 0)
}

/// Verify that the connected Named Pipe client belongs to the exact same Windows user
/// SID as the current process. Uses an RAII guard so `RevertToSelf` runs on every path.
pub fn verify_named_pipe_client_same_user(pipe_handle: isize) -> io::Result<bool> {
    if pipe_handle == 0 || pipe_handle == F::INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid named pipe handle",
        ));
    }
    let process_user_sid = current_process_user_sid()?;

    let client_token = {
        let guard = ImpersonationGuard::impersonate(pipe_handle as F::HANDLE)?;
        let mut raw_token: F::HANDLE = null_mut();
        // SAFETY: Current thread is impersonating the pipe client; OpenAsSelf = TRUE (1).
        let opened = unsafe {
            T::OpenThreadToken(T::GetCurrentThread(), S::TOKEN_QUERY, 1, &mut raw_token)
        };
        let open_err = if opened == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // Wrap any returned handle immediately so an error on RevertToSelf never leaks it.
        let token_guard = if !raw_token.is_null() && raw_token != F::INVALID_HANDLE_VALUE {
            Some(OwnedHandle(raw_token))
        } else {
            None
        };
        // Revert immediately before inspecting token data or returning errors.
        let revert_res = guard.revert();
        if let Some(err) = open_err {
            let _ = revert_res;
            return Err(err);
        }
        revert_res?;
        token_guard.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid impersonated thread token",
            )
        })?
    };

    let client_user_sid = query_token_sid(client_token.raw(), S::TokenUser)?;
    // SAFETY: Both OwnedSid instances hold live validated SIDs.
    Ok(unsafe { S::EqualSid(client_user_sid.as_psid(), process_user_sid.as_psid()) != 0 })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "mrk-ntfs-private-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn current_user_uid_and_sid_sddl_are_deterministic_and_valid() {
        let uid1 = current_user_uid().unwrap();
        let uid2 = current_user_uid().unwrap();
        assert_eq!(uid1, uid2);
        assert_ne!(uid1, 0);
        assert_ne!(uid1, u32::MAX);

        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-"));
        assert_eq!(
            owner_only_dacl_sddl(true).unwrap(),
            format!("O:{sid}D:P(A;OICI;FA;;;{sid})")
        );
        assert_eq!(
            owner_only_dacl_sddl(false).unwrap(),
            format!("O:{sid}D:P(A;;FA;;;{sid})")
        );
    }

    #[test]
    fn private_dir_and_owner_only_dacl_and_reparse_refusal() {
        let scratch = Scratch::new();
        let priv_dir = scratch.0.join("priv");
        create_private_dir(&priv_dir).unwrap();
        let dir_file = open_dir_nofollow(&priv_dir).unwrap();
        let dir_key = file_key(&dir_file).unwrap();
        assert!(dir_key.is_dir());
        assert!(!dir_key.is_reparse());
        assert!(verify_owner_only_dacl(&dir_file).unwrap());
        close_file(dir_file).unwrap();

        // Reject relative, parent traversal, and UNC paths
        assert!(create_private_dir(Path::new("relative\\dir")).is_err());
        assert!(create_private_dir(&scratch.0.join("..\\escape")).is_err());
        assert!(create_private_dir(Path::new(r"\\server\share\dir")).is_err());

        // Create private file, verify DACL, named_key, and delete_file_exact
        let fpath = priv_dir.join("secret.bin");
        let mut f = open_file_nofollow(&fpath, true, true, true).unwrap();
        f.write_all(b"hello-ntfs").unwrap();
        sync_file(&f).unwrap();
        let fk = file_key(&f).unwrap();
        assert!(fk.is_regular());
        assert_eq!(fk.size, 10);
        assert_eq!(fk.links, 1);
        assert!(verify_owner_only_dacl(&f).unwrap());
        assert_eq!(named_key(&priv_dir, "secret.bin").unwrap(), Some(fk));
        assert_eq!(named_key(&priv_dir, "absent.bin").unwrap(), None);
        assert!(named_key(&priv_dir, "..").is_err());
        assert!(named_key(&priv_dir, "a\\b").is_err());
        assert!(named_key(&priv_dir, "a:stream").is_err());
        close_file(f).unwrap();

        // Read back and delete
        let mut r = open_file_nofollow(&fpath, true, false, false).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello-ntfs");
        close_file(r).unwrap();

        delete_file_exact(&fpath).unwrap();
        assert_eq!(named_key(&priv_dir, "secret.bin").unwrap(), None);
    }

    #[test]
    fn exclusive_lock_and_atomic_replace_work_on_ntfs() {
        let scratch = Scratch::new();
        let priv_dir = scratch.0.join("locktest");
        create_private_dir(&priv_dir).unwrap();

        let lock_path = priv_dir.join("owner.lock");
        let f1 = open_file_nofollow(&lock_path, true, true, true).unwrap();
        assert!(lock_exclusive_nonblocking(&f1).unwrap());

        let f2 = open_file_nofollow(&lock_path, true, true, false).unwrap();
        assert!(!lock_exclusive_nonblocking(&f2).unwrap());

        unlock_file(&f1).unwrap();
        assert!(lock_exclusive_nonblocking(&f2).unwrap());
        unlock_file(&f2).unwrap();
        close_file(f2).unwrap();
        close_file(f1).unwrap();

        // Atomic publish new & atomic replace
        let src1 = priv_dir.join("cand1");
        let dst = priv_dir.join("state");
        let mut s1 = open_file_nofollow(&src1, true, true, true).unwrap();
        s1.write_all(b"v1").unwrap();
        sync_file(&s1).unwrap();
        close_file(s1).unwrap();
        atomic_publish_new(&src1, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"v1");

        let src2 = priv_dir.join("cand2");
        let mut s2 = open_file_nofollow(&src2, true, true, true).unwrap();
        s2.write_all(b"v2").unwrap();
        sync_file(&s2).unwrap();
        close_file(s2).unwrap();
        assert!(atomic_publish_new(&src2, &dst).is_err());
        atomic_replace(&src2, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"v2");
    }

    #[test]
    fn path_validation_rejects_ads_reserved_names_and_trailing_dots_and_file_key_uses_full_ids() {
        let scratch = Scratch::new();
        for bad in [
            scratch.0.join("file:stream"),
            scratch.0.join("CON"),
            scratch.0.join("CONIN$"),
            scratch.0.join("COM1.txt"),
            scratch.0.join("trailing."),
            scratch.0.join("trailing "),
        ] {
            assert!(create_private_dir(&bad).is_err(), "{bad:?}");
        }
        let priv_dir = scratch.0.join("full-id");
        create_private_dir(&priv_dir).unwrap();
        let dir_file = open_dir_nofollow(&priv_dir).unwrap();
        let key = file_key(&dir_file).unwrap();
        assert_ne!(key.file_id, [0u8; 16]);
        assert_ne!(key.inode, 0);
        close_file(dir_file).unwrap();
    }
}
