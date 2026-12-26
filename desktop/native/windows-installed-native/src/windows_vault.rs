//! Native Windows OS-backed credential vault using Windows DPAPI (#37).
//!
//! Protects per-user vault wrapping keys and credential records via Windows
//! Data Protection API (``CryptProtectData`` / ``CryptUnprotectData``) with:
//! * Per-user scope (no ``CRYPTPROTECT_LOCAL_MACHINE`` flag),
//! * ``CRYPTPROTECT_UI_FORBIDDEN`` (non-interactive fail-closed),
//! * Domain-bound optional entropy tying ciphertext to Mobile Release Kit's
//!   exact vault & generation identity,
//! * Explicit memory scrubbing of plaintext buffers before drop,
//! * Zero secret bytes in ``Debug``, ``Display``, or error variants,
//! * Symlink / reparse-point refusal on durable vault record files.
#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::ntfs_private;

const ENTROPY_DOMAIN: &[u8] = b"dev.mobile-release-kit.desktop/vault/dpapi/v1\0";
const MAX_SECRET_BYTES: usize = 64 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultError {
    InvalidInput,
    Bounds,
    UnsafePath,
    NotFound,
    ProtectFailed,
    UnprotectFailed,
    IoFailed,
}

/// Plaintext secret buffer that scrubs its bytes with volatile writes on drop.
/// Deliberately omits secret material from ``Debug``.
pub struct SecretBytes {
    buf: Vec<u8>,
}

impl SecretBytes {
    pub fn new(buf: Vec<u8>) -> Result<Self, VaultError> {
        if buf.is_empty() || buf.len() > MAX_SECRET_BYTES {
            return Err(VaultError::Bounds);
        }
        Ok(Self { buf })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in &mut self.buf {
            // SAFETY: writing zero to a valid mutable byte reference owned by self.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn build_entropy(vault_id: &str, record_id: &str) -> Result<Vec<u8>, VaultError> {
    if !valid_id(vault_id) || !valid_id(record_id) {
        return Err(VaultError::InvalidInput);
    }
    let mut out = Vec::with_capacity(ENTROPY_DOMAIN.len() + vault_id.len() + record_id.len() + 2);
    out.extend_from_slice(ENTROPY_DOMAIN);
    out.extend_from_slice(vault_id.as_bytes());
    out.push(b':');
    out.extend_from_slice(record_id.as_bytes());
    Ok(out)
}

/// Encrypt secret bytes for the current Windows user with DPAPI.
pub fn dpapi_protect(
    vault_id: &str,
    record_id: &str,
    plaintext: &SecretBytes,
) -> Result<Vec<u8>, VaultError> {
    let mut entropy = build_entropy(vault_id, record_id)?;
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.buf.len()).map_err(|_| VaultError::Bounds)?,
        pbData: plaintext.buf.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| VaultError::Bounds)?,
        pbData: entropy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: All pointers are valid for the duration of the synchronous FFI call;
    // output buffer allocated by DPAPI is released via LocalFree below.
    let ok = unsafe {
        CryptProtectData(
            &data_in,
            null(),
            &mut entropy_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(VaultError::ProtectFailed);
    }
    let len = data_out.cbData as usize;
    let result = if len == 0 || len > MAX_CIPHERTEXT_BYTES {
        Err(VaultError::Bounds)
    } else {
        // SAFETY: DPAPI returned success with pbData valid for len bytes.
        let slice = unsafe { std::slice::from_raw_parts(data_out.pbData, len) };
        Ok(slice.to_vec())
    };
    // SAFETY: DPAPI allocates pbData with LocalAlloc; LocalFree releases it.
    unsafe { LocalFree(data_out.pbData as _) };
    result
}

/// Decrypt DPAPI-protected bytes for the current Windows user and matching vault/record ID.
pub fn dpapi_unprotect(
    vault_id: &str,
    record_id: &str,
    ciphertext: &[u8],
) -> Result<SecretBytes, VaultError> {
    if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::Bounds);
    }
    let mut entropy = build_entropy(vault_id, record_id)?;
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).map_err(|_| VaultError::Bounds)?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| VaultError::Bounds)?,
        pbData: entropy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: All pointers are valid for the duration of the synchronous FFI call;
    // plaintext output buffer is zeroed and freed via LocalFree before returning.
    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            null_mut(),
            &mut entropy_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(VaultError::UnprotectFailed);
    }
    let len = data_out.cbData as usize;
    let result = if len == 0 {
        Err(VaultError::Bounds)
    } else {
        // SAFETY: DPAPI returned success with pbData valid for len bytes.
        let slice = unsafe { std::slice::from_raw_parts_mut(data_out.pbData, len) };
        let res = if len > MAX_SECRET_BYTES {
            Err(VaultError::Bounds)
        } else {
            SecretBytes::new(slice.to_vec())
        };
        for b in slice.iter_mut() {
            // SAFETY: always scrub DPAPI-allocated plaintext before LocalFree (including oversize errors).
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        res
    };
    // SAFETY: DPAPI allocates pbData with LocalAlloc; LocalFree releases it.
    unsafe { LocalFree(data_out.pbData as _) };
    result
}

/// Durable DPAPI-backed per-user record store under an isolated vault directory.
pub struct WindowsDpapiVault {
    root: PathBuf,
    vault_id: String,
}

fn map_open_err(err: &std::io::Error) -> VaultError {
    match err.kind() {
        std::io::ErrorKind::NotFound => VaultError::NotFound,
        std::io::ErrorKind::PermissionDenied => VaultError::UnsafePath,
        std::io::ErrorKind::InvalidInput => VaultError::InvalidInput,
        _ => VaultError::IoFailed,
    }
}

fn ensure_private_root(root: &Path) -> Result<(), VaultError> {
    let mut missing = Vec::new();
    let mut cursor = root.to_path_buf();
    loop {
        match ntfs_private::open_dir_nofollow(&cursor) {
            Ok(dir) => {
                ntfs_private::close_file(dir).map_err(|_| VaultError::IoFailed)?;
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cursor.clone());
                match cursor.parent() {
                    Some(parent) if parent != cursor => cursor = parent.to_path_buf(),
                    _ => return Err(VaultError::UnsafePath),
                }
            }
            Err(err) => return Err(map_open_err(&err)),
        }
    }
    for dir_path in missing.into_iter().rev() {
        match ntfs_private::create_private_dir(&dir_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(map_open_err(&err)),
        }
    }
    let dir = ntfs_private::open_dir_nofollow(root).map_err(|e| map_open_err(&e))?;
    let key = ntfs_private::file_key(&dir).map_err(|_| VaultError::IoFailed)?;
    ntfs_private::close_file(dir).map_err(|_| VaultError::IoFailed)?;
    if !key.is_dir() || key.is_reparse() {
        return Err(VaultError::UnsafePath);
    }
    Ok(())
}

impl WindowsDpapiVault {
    pub fn open(root: PathBuf, vault_id: &str) -> Result<Self, VaultError> {
        if !valid_id(vault_id) || !root.is_absolute() {
            return Err(VaultError::InvalidInput);
        }
        ensure_private_root(&root)?;
        Ok(Self {
            root,
            vault_id: vault_id.to_owned(),
        })
    }

    fn record_name(record_id: &str) -> Result<String, VaultError> {
        if !valid_id(record_id) {
            return Err(VaultError::InvalidInput);
        }
        Ok(format!("{record_id}.dpapi"))
    }

    fn record_path(&self, record_id: &str) -> Result<(String, PathBuf), VaultError> {
        let name = Self::record_name(record_id)?;
        let path = self.root.join(&name);
        Ok((name, path))
    }

    pub fn store(&self, record_id: &str, secret: &SecretBytes) -> Result<(), VaultError> {
        let (name, path) = self.record_path(record_id)?;
        if let Some(existing) = ntfs_private::named_key(&self.root, &name).map_err(|e| map_open_err(&e))? {
            if !existing.is_regular() || existing.is_reparse() {
                return Err(VaultError::UnsafePath);
            }
        }
        let ciphertext = dpapi_protect(&self.vault_id, record_id, secret)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{record_id}.{}.{seq}.dpapi.tmp", std::process::id());
        let tmp = self.root.join(&tmp_name);
        if let Some(existing) = ntfs_private::named_key(&self.root, &tmp_name).map_err(|e| map_open_err(&e))? {
            if !existing.is_regular() || existing.is_reparse() {
                return Err(VaultError::UnsafePath);
            }
        }
        let mut f = ntfs_private::open_file_nofollow(&tmp, false, true, true)
            .map_err(|e| map_open_err(&e))?;
        let write_result = f.write_all(&ciphertext).and_then(|()| ntfs_private::sync_file(&f));
        let close_result = ntfs_private::close_file(f);
        if write_result.is_err() || close_result.is_err() {
            let _ = ntfs_private::delete_file_exact(&tmp);
            return Err(VaultError::IoFailed);
        }
        if ntfs_private::atomic_replace(&tmp, &path).is_err() {
            let _ = ntfs_private::delete_file_exact(&tmp);
            return Err(VaultError::IoFailed);
        }
        Ok(())
    }

    pub fn read(&self, record_id: &str) -> Result<SecretBytes, VaultError> {
        let (_, path) = self.record_path(record_id)?;
        let mut file = ntfs_private::open_file_nofollow(&path, true, false, false)
            .map_err(|e| map_open_err(&e))?;
        let key = ntfs_private::file_key(&file).map_err(|_| VaultError::IoFailed)?;
        if !key.is_regular() || key.is_reparse() {
            let _ = ntfs_private::close_file(file);
            return Err(VaultError::UnsafePath);
        }
        if key.size == 0 || key.size > MAX_CIPHERTEXT_BYTES as u64 {
            let _ = ntfs_private::close_file(file);
            return Err(VaultError::Bounds);
        }
        let mut ciphertext = Vec::with_capacity(key.size as usize);
        let read_res = std::io::Read::by_ref(&mut file)
            .take(MAX_CIPHERTEXT_BYTES as u64 + 1)
            .read_to_end(&mut ciphertext);
        let close_res = ntfs_private::close_file(file);
        if read_res.is_err() || close_res.is_err() {
            return Err(VaultError::IoFailed);
        }
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(VaultError::Bounds);
        }
        dpapi_unprotect(&self.vault_id, record_id, &ciphertext)
    }

    pub fn delete(&self, record_id: &str) -> Result<(), VaultError> {
        let (_, path) = self.record_path(record_id)?;
        match ntfs_private::delete_file_exact(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(VaultError::UnsafePath),
            Err(_) => Err(VaultError::IoFailed),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "mrk-win-vault-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dpapi_vault_store_read_replace_delete_and_entropy_isolation() {
        let scratch = Scratch::new();
        let vault = WindowsDpapiVault::open(scratch.0.join("vault"), "vault-01").unwrap();
        let secret = SecretBytes::new(b"synthetic-signing-credential-material-v1".to_vec()).unwrap();
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");

        vault.store("rec-1", &secret).unwrap();
        let raw_disk = fs::read(scratch.0.join("vault/rec-1.dpapi")).unwrap();
        assert!(
            !raw_disk.windows(9).any(|w| w == b"synthetic"),
            "DPAPI ciphertext on disk must never contain plaintext"
        );

        let loaded = vault.read("rec-1").unwrap();
        assert_eq!(loaded.as_slice(), secret.as_slice());

        // Different vault_id or record_id entropy must fail closed
        assert_eq!(dpapi_unprotect("vault-02", "rec-1", &raw_disk).err(), Some(VaultError::UnprotectFailed));
        assert_eq!(dpapi_unprotect("vault-01", "rec-2", &raw_disk).err(), Some(VaultError::UnprotectFailed));

        // Replace and verify updated secret
        let updated = SecretBytes::new(b"rotated-signing-credential-material-v2".to_vec()).unwrap();
        vault.store("rec-1", &updated).unwrap();
        assert_eq!(vault.read("rec-1").unwrap().as_slice(), updated.as_slice());

        // Delete and verify NotFound
        vault.delete("rec-1").unwrap();
        assert_eq!(vault.read("rec-1").err(), Some(VaultError::NotFound));
    }

    #[test]
    fn dpapi_vault_rejects_path_traversal_and_invalid_ids() {
        let scratch = Scratch::new();
        assert_eq!(WindowsDpapiVault::open(scratch.0.join("v"), "../bad").err(), Some(VaultError::InvalidInput));
        let vault = WindowsDpapiVault::open(scratch.0.join("v"), "vault-ok").unwrap();
        let secret = SecretBytes::new(b"ok".to_vec()).unwrap();
        assert_eq!(vault.store("..\\escape", &secret).err(), Some(VaultError::InvalidInput));
        assert_eq!(vault.read("bad/id").err(), Some(VaultError::InvalidInput));
    }

    #[test]
    fn dpapi_vault_enforces_bounds_corrupt_blobs_and_idempotent_delete() {
        let scratch = Scratch::new();
        let vault = WindowsDpapiVault::open(scratch.0.join("v2"), "vault-02").unwrap();
        assert_eq!(SecretBytes::new(Vec::new()).err(), Some(VaultError::Bounds));
        assert_eq!(SecretBytes::new(vec![0u8; MAX_SECRET_BYTES + 1]).err(), Some(VaultError::Bounds));
        assert_eq!(vault.delete("missing-record"), Ok(()));

        let corrupt_path = scratch.0.join("v2/corrupt.dpapi");
        fs::write(&corrupt_path, b"not-valid-dpapi-ciphertext").unwrap();
        assert_eq!(vault.read("corrupt").err(), Some(VaultError::UnprotectFailed));
    }
}
