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

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

const ENTROPY_DOMAIN: &[u8] = b"dev.mobile-release-kit.desktop/vault/dpapi/v1\0";
const MAX_SECRET_BYTES: usize = 64 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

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
    let result = if len == 0 || len > MAX_SECRET_BYTES {
        Err(VaultError::Bounds)
    } else {
        // SAFETY: DPAPI returned success with pbData valid for len bytes.
        let slice = unsafe { std::slice::from_raw_parts_mut(data_out.pbData, len) };
        let copied = slice.to_vec();
        for b in slice.iter_mut() {
            // SAFETY: scrubbing DPAPI-allocated plaintext before LocalFree.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        SecretBytes::new(copied)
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

impl WindowsDpapiVault {
    pub fn open(root: PathBuf, vault_id: &str) -> Result<Self, VaultError> {
        if !valid_id(vault_id) || !root.is_absolute() {
            return Err(VaultError::InvalidInput);
        }
        if !root.exists() {
            fs::create_dir_all(&root).map_err(|_| VaultError::IoFailed)?;
        }
        let meta = fs::symlink_metadata(&root).map_err(|_| VaultError::IoFailed)?;
        if !meta.is_dir() || meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
            return Err(VaultError::UnsafePath);
        }
        Ok(Self {
            root,
            vault_id: vault_id.to_owned(),
        })
    }

    fn record_path(&self, record_id: &str) -> Result<PathBuf, VaultError> {
        if !valid_id(record_id) {
            return Err(VaultError::InvalidInput);
        }
        Ok(self.root.join(format!("{record_id}.dpapi")))
    }

    fn verify_not_reparse(path: &Path) -> Result<(), VaultError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.is_file() || meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
                    return Err(VaultError::UnsafePath);
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(VaultError::IoFailed),
        }
    }

    pub fn store(&self, record_id: &str, secret: &SecretBytes) -> Result<(), VaultError> {
        let path = self.record_path(record_id)?;
        Self::verify_not_reparse(&path)?;
        let ciphertext = dpapi_protect(&self.vault_id, record_id, secret)?;
        let tmp = self.root.join(format!("{record_id}.dpapi.tmp"));
        Self::verify_not_reparse(&tmp)?;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|_| VaultError::IoFailed)?;
        f.write_all(&ciphertext).map_err(|_| VaultError::IoFailed)?;
        f.sync_all().map_err(|_| VaultError::IoFailed)?;
        drop(f);
        if path.exists() {
            fs::remove_file(&path).map_err(|_| VaultError::IoFailed)?;
        }
        fs::rename(&tmp, &path).map_err(|_| VaultError::IoFailed)?;
        Ok(())
    }

    pub fn read(&self, record_id: &str) -> Result<SecretBytes, VaultError> {
        let path = self.record_path(record_id)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotFound
            } else {
                VaultError::IoFailed
            }
        })?;
        if !meta.is_file() || meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
            return Err(VaultError::UnsafePath);
        }
        if meta.len() == 0 || meta.len() > MAX_CIPHERTEXT_BYTES as u64 {
            return Err(VaultError::Bounds);
        }
        let ciphertext = fs::read(&path).map_err(|_| VaultError::IoFailed)?;
        dpapi_unprotect(&self.vault_id, record_id, &ciphertext)
    }

    pub fn delete(&self, record_id: &str) -> Result<(), VaultError> {
        let path = self.record_path(record_id)?;
        Self::verify_not_reparse(&path)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(VaultError::IoFailed),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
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
}
