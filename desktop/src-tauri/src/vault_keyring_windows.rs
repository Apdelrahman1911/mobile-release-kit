//! One OriginalWork-owned Windows DPAPI wrapping-key attempt.
//!
//! Stores per-user DPAPI-protected 32-byte vault wrapping keys under
//! `<LOCALAPPDATA>\dev.mobile-release-kit.desktop\vault-keys\`.
//! No detached runner, launch retry, secret logging, or UI key API exists here.
#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mrk_windows_installed_native::ntfs_private;
use mrk_windows_installed_native::windows_vault::{SecretBytes, VaultError, WindowsDpapiVault};
use zeroize::{Zeroize, Zeroizing};

use crate::asset_session::KeyringMemoryAdmission;
use crate::vault_format as format;

const APP_DIR: &str = "dev.mobile-release-kit.desktop";
const VAULT_KEYS_DIR: &str = "vault-keys";
const FAILURE_CLEANUP: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    Interrupted,
    CleanupUnknown,
    Capacity,
    Locked,
    MissingKey,
    Denied,
    UnsupportedProvider,
    Unavailable,
    InvalidInput,
    IdentityMismatch,
    Crypto,
    Protocol,
}

pub(crate) struct LookupInput {
    identity: format::Identity,
    proposal: Option<crate::vault_crypto::InitializationKey>,
    root_override: Option<PathBuf>,
}

impl LookupInput {
    pub(crate) fn unlock(identity: format::Identity) -> Result<Self, Problem> {
        format::Identity::new(identity.vault, identity.generation)
            .map_err(|_| Problem::InvalidInput)?;
        Ok(Self {
            identity,
            proposal: None,
            root_override: None,
        })
    }

    pub(crate) fn initialize(
        admission: crate::asset_session::KeyringInitializationAdmission,
        proposal: crate::vault_crypto::InitializationKey,
    ) -> Result<Self, Problem> {
        let identity = admission.into_identity();
        format::Header::parse(proposal.header(), identity)
            .map_err(|_| Problem::IdentityMismatch)?;
        Ok(Self {
            identity,
            proposal: Some(proposal),
            root_override: None,
        })
    }

    #[cfg(test)]
    fn with_root(mut self, root: PathBuf) -> Self {
        self.root_override = Some(root);
        self
    }
}

/// Constructed only after original DPAPI lookup/initialize and blocking-child finality.
/// Deliberately implements no `Clone`, `Debug`, `Serialize`, or raw key getter.
pub(crate) struct WrappingKeyCandidate {
    bytes: Zeroizing<[u8; 32]>,
}

impl WrappingKeyCandidate {
    pub(crate) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }

    pub(crate) fn consume<R>(self, authenticate: impl FnOnce(&[u8; 32]) -> R) -> R {
        authenticate(&self.bytes)
    }
}

pub(crate) struct LookupBook {
    entered: bool,
    driver_entered: bool,
    driver_returned: bool,
    joined: bool,
    driver_result: Option<Result<(), Problem>>,
    charge: Option<KeyringMemoryAdmission>,
    input: Option<LookupInput>,
    initialize: bool,
    creation_attempted: bool,
    work: Option<Instant>,
    cleanup: Option<Instant>,
    first: Option<(Problem, Instant)>,
    uncertain: bool,
    staged_key: Option<Zeroizing<[u8; 32]>>,
    candidate: Option<WrappingKeyCandidate>,
    disposed: bool,
}

pub(crate) const LOOKUP_CONTROL_BYTES: usize =
    std::mem::size_of::<LookupBook>() + std::mem::size_of::<LookupInput>() + 8192;

// Conservative wire/DPAPI ceiling: max 256 KiB DPAPI ciphertext + entropy/path/control scratch.
pub(crate) const LOOKUP_WIRE_BYTES: usize = 256 * 1024 + 64 * 1024 + 16 * 1024;

fn map_vault_error(err: VaultError) -> Problem {
    match err {
        VaultError::InvalidInput => Problem::InvalidInput,
        VaultError::Bounds => Problem::Capacity,
        VaultError::UnsafePath | VaultError::UnprotectFailed => Problem::Denied,
        VaultError::NotFound => Problem::MissingKey,
        VaultError::ProtectFailed | VaultError::IoFailed => Problem::Unavailable,
    }
}

fn key_vault_id(identity: format::Identity) -> String {
    format!("v-{}", identity.vault.token())
}

fn key_record_id(identity: format::Identity) -> String {
    format!("g-{}", identity.generation.token())
}

fn ensure_private_dir(path: &Path, require_owner_dacl: bool) -> Result<(), Problem> {
    match ntfs_private::open_dir_nofollow(path) {
        Ok(dir) => {
            if require_owner_dacl {
                let owner_only =
                    ntfs_private::verify_owner_only_dacl(&dir).map_err(|_| Problem::Denied)?;
                let _ = ntfs_private::close_file(dir);
                if !owner_only {
                    return Err(Problem::Denied);
                }
            } else {
                let _ = ntfs_private::close_file(dir);
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ntfs_private::create_private_dir(path).map_err(|_| Problem::Unavailable)?;
            let dir = ntfs_private::open_dir_nofollow(path).map_err(|_| Problem::Denied)?;
            let owner_only =
                ntfs_private::verify_owner_only_dacl(&dir).map_err(|_| Problem::Denied)?;
            let _ = ntfs_private::close_file(dir);
            if !owner_only {
                return Err(Problem::Denied);
            }
            Ok(())
        }
        Err(_) => Err(Problem::Denied),
    }
}

fn resolve_vault_keys_root(override_root: Option<&Path>) -> Result<PathBuf, Problem> {
    if let Some(root) = override_root {
        ensure_private_dir(root, true)?;
        return Ok(root.to_path_buf());
    }
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or(Problem::UnsupportedProvider)?;
    // Verify LOCALAPPDATA exists and is not a reparse point before descending.
    let base_dir = ntfs_private::open_dir_nofollow(&local_app_data)
        .map_err(|_| Problem::UnsupportedProvider)?;
    let _ = ntfs_private::close_file(base_dir);

    let app_root = local_app_data.join(APP_DIR);
    ensure_private_dir(&app_root, false)?;
    let keys_root = app_root.join(VAULT_KEYS_DIR);
    ensure_private_dir(&keys_root, true)?;
    Ok(keys_root)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (x, y)| diff | (x ^ y))
        == 0
}

impl LookupBook {
    pub(crate) fn new() -> Self {
        Self {
            entered: false,
            driver_entered: false,
            driver_returned: false,
            joined: false,
            driver_result: None,
            charge: None,
            input: None,
            initialize: false,
            creation_attempted: false,
            work: None,
            cleanup: None,
            first: None,
            uncertain: false,
            staged_key: None,
            candidate: None,
            disposed: false,
        }
    }

    pub(crate) fn started(&self) -> bool {
        self.entered
    }

    pub(crate) fn memory_held(&self) -> bool {
        self.charge.is_some()
    }

    pub(crate) fn problem(&self) -> Option<Problem> {
        self.first.map(|(p, _)| p)
    }

    pub(crate) fn problem_at(&self) -> Option<Instant> {
        self.first.map(|(_, at)| at)
    }

    fn latch_failure(
        first: &mut Option<(Problem, Instant)>,
        cleanup: &mut Option<Instant>,
        uncertain: &mut bool,
        p: Problem,
        at: Instant,
    ) {
        if first.is_none_or(|(old_p, old)| {
            at < old || (at == old && old_p == Problem::Unavailable && p != Problem::Unavailable)
        }) {
            *first = Some((p, at));
        }
        let earlier = at.checked_add(FAILURE_CLEANUP);
        *cleanup = match (*cleanup, earlier) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => {
                *uncertain = true;
                None
            }
        };
        if p == Problem::CleanupUnknown {
            *uncertain = true;
        }
    }

    pub(crate) fn fail_at(&mut self, p: Problem, at: Instant) {
        Self::latch_failure(
            &mut self.first,
            &mut self.cleanup,
            &mut self.uncertain,
            p,
            at,
        );
        self.candidate = None;
        if let Some(mut key) = self.staged_key.take() {
            key.zeroize();
        }
        if let Some(input) = self.input.as_mut() {
            input.proposal = None;
        }
    }

    pub(crate) fn fail(&mut self, p: Problem) {
        self.fail_at(p, Instant::now());
    }

    pub(crate) fn interrupt(&mut self) {
        if self.first.is_none() {
            self.fail(Problem::Interrupted);
        }
    }

    pub(crate) fn constrain_cleanup_endpoint(&mut self, first: Instant, end: Instant) {
        if end < first || end.duration_since(first) > FAILURE_CLEANUP {
            self.fail(Problem::CleanupUnknown);
            return;
        }
        self.fail_at(self.problem().unwrap_or(Problem::Interrupted), first);
        self.cleanup = self.cleanup.map(|old| old.min(end));
    }

    pub(crate) fn can_begin(&self) -> bool {
        !self.entered && self.allocations_released() && self.first.is_none()
    }

    pub(crate) fn begin(
        &mut self,
        input: LookupInput,
        end: Instant,
        charge: KeyringMemoryAdmission,
    ) -> Result<(), Problem> {
        if !self.can_begin() {
            return Err(Problem::CleanupUnknown);
        }
        self.entered = true;
        self.initialize = input.proposal.is_some();
        self.charge = Some(charge);
        self.input = Some(input);
        self.work = Some(end);
        self.cleanup = end.checked_add(FAILURE_CLEANUP);
        if self.cleanup.is_none() {
            self.fail(Problem::CleanupUnknown);
            return Err(Problem::CleanupUnknown);
        }
        Ok(())
    }

    pub(crate) fn dispatch_ready(&self) -> bool {
        self.entered
            && !self.driver_entered
            && !self.driver_returned
            && !self.joined
            && self.memory_held()
    }

    pub(crate) fn enter_driver(&mut self) -> Result<(), Problem> {
        if !self.dispatch_ready() {
            self.fail(Problem::CleanupUnknown);
            return Err(Problem::CleanupUnknown);
        }
        self.driver_entered = true;
        Ok(())
    }

    fn deadline_expired(&self) -> bool {
        self.work.is_none_or(|end| Instant::now() >= end)
    }

    /// Execute the single synchronous per-user DPAPI lookup or initialize step
    /// on the registered blocking worker thread.
    pub(crate) fn execute_dpapi(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<(), Problem> {
        if !self.driver_entered || self.driver_returned {
            self.fail(Problem::CleanupUnknown);
            return Err(Problem::CleanupUnknown);
        }
        let result = (|| -> Result<(), Problem> {
            if let Some(problem) = self.problem() {
                return Err(problem);
            }
            if stop() || self.deadline_expired() {
                return Err(Problem::Interrupted);
            }
            let input = self.input.take().ok_or(Problem::CleanupUnknown)?;
            let keys_root = resolve_vault_keys_root(input.root_override.as_deref())?;
            let vault_id = key_vault_id(input.identity);
            let record_id = key_record_id(input.identity);
            let vault = WindowsDpapiVault::open(keys_root, &vault_id).map_err(map_vault_error)?;

            if stop() || self.deadline_expired() {
                return Err(Problem::Interrupted);
            }

            if let Some(proposal) = input.proposal {
                // Never overwrite an already-existing generation wrapping key.
                match vault.read(&record_id) {
                    Err(VaultError::NotFound) => {}
                    Ok(_) => return Err(Problem::IdentityMismatch),
                    Err(err) => return Err(map_vault_error(err)),
                }
                if stop() || self.deadline_expired() {
                    return Err(Problem::Interrupted);
                }
                let mut proposed_key = Zeroizing::new([0u8; 32]);
                let _ = proposal.consume_for_transport(|key| proposed_key.copy_from_slice(key));
                if proposed_key.iter().all(|&b| b == 0) {
                    return Err(Problem::Crypto);
                }
                let secret =
                    SecretBytes::new(proposed_key.to_vec()).map_err(map_vault_error)?;
                // Record creation attempt BEFORE writing to disk so interruption
                // can never claim creation was impossible.
                self.creation_attempted = true;
                vault.store(&record_id, &secret).map_err(map_vault_error)?;
                drop(secret);

                if stop() || self.deadline_expired() {
                    return Err(Problem::Interrupted);
                }
                // Round-trip DPAPI unprotect verification before staging candidate.
                let loaded = vault.read(&record_id).map_err(map_vault_error)?;
                if loaded.as_slice().len() != 32 {
                    return Err(Problem::Crypto);
                }
                let mut verified = Zeroizing::new([0u8; 32]);
                verified.copy_from_slice(loaded.as_slice());
                drop(loaded);
                if !constant_time_eq_32(&proposed_key, &verified) {
                    return Err(Problem::Crypto);
                }
                if stop() || self.deadline_expired() {
                    return Err(Problem::Interrupted);
                }
                self.staged_key = Some(verified);
                Ok(())
            } else {
                let loaded = vault.read(&record_id).map_err(map_vault_error)?;
                if loaded.as_slice().len() != 32 {
                    return Err(Problem::Crypto);
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(loaded.as_slice());
                drop(loaded);
                if key.iter().all(|&b| b == 0) {
                    return Err(Problem::Crypto);
                }
                if stop() || self.deadline_expired() {
                    return Err(Problem::Interrupted);
                }
                self.staged_key = Some(key);
                Ok(())
            }
        })();

        if let Err(problem) = result {
            self.fail(problem);
        }
        self.driver_returned = true;
        let final_result = if self.uncertain {
            Err(Problem::CleanupUnknown)
        } else if let Some(problem) = self.problem() {
            Err(problem)
        } else {
            Ok(())
        };
        self.driver_result = Some(final_result);
        final_result
    }

    pub(crate) fn child_joined(&mut self, actual: Result<(), Problem>) {
        if self.joined || !self.driver_returned || self.driver_result != Some(actual) {
            self.fail(Problem::CleanupUnknown);
            return;
        }
        self.joined = true;
        if self.first.is_none() && self.deadline_expired() {
            let at = self.work.unwrap_or_else(Instant::now);
            self.fail_at(Problem::Interrupted, at);
        }
        if actual.is_ok() && self.first.is_none() && !self.uncertain && !self.deadline_expired() {
            if let Some(bytes) = self.staged_key.take() {
                self.candidate = Some(WrappingKeyCandidate { bytes });
            } else {
                self.fail(Problem::Unavailable);
            }
        } else if let Some(mut key) = self.staged_key.take() {
            key.zeroize();
        }
    }

    pub(crate) fn child_not_started(&mut self) {
        self.fail(Problem::CleanupUnknown);
    }

    pub(crate) fn creation_possible(&self) -> bool {
        self.initialize && self.creation_attempted
    }

    pub(crate) fn resources_settled(&self) -> bool {
        if !self.entered {
            return true;
        }
        self.driver_returned && self.joined && !self.uncertain && self.staged_key.is_none()
    }

    pub(crate) fn cleanup_unknown(&self) -> bool {
        self.uncertain
    }

    pub(crate) fn document_cleanup_unknown(&self) -> bool {
        self.cleanup_unknown()
    }

    pub(crate) fn allocations_released(&self) -> bool {
        self.charge.is_none()
            && self.input.is_none()
            && self.staged_key.is_none()
            && self.candidate.is_none()
    }

    pub(crate) fn take_candidate(&mut self) -> Result<WrappingKeyCandidate, Problem> {
        if !self.resources_settled()
            || !self.memory_held()
            || self.first.is_some()
            || !self.joined
            || self.deadline_expired()
        {
            return Err(self.problem().unwrap_or(Problem::CleanupUnknown));
        }
        self.candidate.take().ok_or(Problem::MissingKey)
    }

    pub(crate) fn consume_settled_key<R>(
        &mut self,
        authenticate: impl FnOnce(WrappingKeyCandidate) -> R,
    ) -> Result<R, Problem> {
        let candidate = self.take_candidate()?;
        Ok(authenticate(candidate))
    }

    pub(crate) fn dispose_settled_storage(&mut self) -> bool {
        if self.disposed || !self.memory_held() || !self.resources_settled() {
            return false;
        }
        self.input = None;
        if let Some(mut key) = self.staged_key.take() {
            key.zeroize();
        }
        self.candidate = None;
        self.charge.take();
        self.disposed = true;
        true
    }

    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        if (self.driver_entered && !self.driver_returned) || self.uncertain {
            return None;
        }
        LOOKUP_CONTROL_BYTES.checked_add(LOOKUP_WIRE_BYTES)
    }
}

#[cfg(test)]
impl LookupBook {
    pub(crate) fn constructor_refusal_data() -> Self {
        let mut book = Self::new();
        book.charge = KeyringMemoryAdmission::data(0, 0).ok();
        book.first = Some((Problem::Unavailable, Instant::now()));
        book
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
                "mrk-win-keyring-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            ntfs_private::create_private_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn identity() -> format::Identity {
        let vault = format::Id::from_bytes([0x11; 16]).unwrap();
        let generation = format::Id::from_bytes([0x22; 16]).unwrap();
        format::Identity::new(vault, generation).unwrap()
    }

    #[test]
    fn dpapi_lookup_book_initialize_unlock_and_refuse_duplicate_or_interrupted() {
        let scratch = Scratch::new();
        let id = identity();
        let proposal = crate::vault_crypto::InitializationKey::generate(id).unwrap();
        let header = *proposal.header();
        let end = Instant::now() + Duration::from_secs(10);

        // Initialize wrapping key
        let mut init_book = LookupBook::new();
        assert!(init_book.can_begin() && !init_book.started() && init_book.resources_settled());
        let charge = KeyringMemoryAdmission::data(0, 0).unwrap();
        let input = LookupInput {
            identity: id,
            proposal: Some(proposal),
            root_override: Some(scratch.0.clone()),
        };
        init_book.begin(input, end, charge).unwrap();
        assert!(init_book.started() && init_book.memory_held() && init_book.dispatch_ready());
        init_book.enter_driver().unwrap();
        init_book.execute_dpapi(&mut || false).unwrap();
        assert!(init_book.creation_possible());
        init_book.child_joined(Ok(()));
        assert!(init_book.resources_settled());
        let key = init_book
            .consume_settled_key(|cand| {
                assert_eq!(cand.retained_bytes(), std::mem::size_of::<WrappingKeyCandidate>());
                crate::vault_crypto::VaultKey::authenticate_candidate(cand, id, &header)
            })
            .unwrap()
            .unwrap();
        assert_eq!(key.identity(), id);
        assert!(init_book.dispose_settled_storage());
        assert!(init_book.allocations_released());

        // Unlock wrapping key
        let mut unlock_book = LookupBook::new();
        let charge2 = KeyringMemoryAdmission::data(0, 0).unwrap();
        let unlock_input = LookupInput::unlock(id).unwrap().with_root(scratch.0.clone());
        unlock_book.begin(unlock_input, end, charge2).unwrap();
        unlock_book.enter_driver().unwrap();
        unlock_book.execute_dpapi(&mut || false).unwrap();
        assert!(!unlock_book.creation_possible());
        unlock_book.child_joined(Ok(()));
        let key2 = unlock_book
            .consume_settled_key(|cand| {
                crate::vault_crypto::VaultKey::authenticate_candidate(cand, id, &header)
            })
            .unwrap()
            .unwrap();
        assert_eq!(key2.identity(), id);
        assert!(unlock_book.dispose_settled_storage());

        // Duplicate initialize must fail with IdentityMismatch
        let dup_proposal = crate::vault_crypto::InitializationKey::generate(id).unwrap();
        let mut dup_book = LookupBook::new();
        let charge3 = KeyringMemoryAdmission::data(0, 0).unwrap();
        let dup_input = LookupInput {
            identity: id,
            proposal: Some(dup_proposal),
            root_override: Some(scratch.0.clone()),
        };
        dup_book.begin(dup_input, end, charge3).unwrap();
        dup_book.enter_driver().unwrap();
        let dup_res = dup_book.execute_dpapi(&mut || false);
        assert_eq!(dup_res, Err(Problem::IdentityMismatch));
        dup_book.child_joined(dup_res);
        assert!(!dup_book.creation_possible());
        assert!(dup_book.take_candidate().is_err());
        assert!(dup_book.dispose_settled_storage());

        // Missing key returns MissingKey
        let missing_id = format::Identity::new(
            format::Id::from_bytes([0x33; 16]).unwrap(),
            format::Id::from_bytes([0x44; 16]).unwrap(),
        )
        .unwrap();
        let mut miss_book = LookupBook::new();
        let charge4 = KeyringMemoryAdmission::data(0, 0).unwrap();
        miss_book
            .begin(
                LookupInput::unlock(missing_id)
                    .unwrap()
                    .with_root(scratch.0.clone()),
                end,
                charge4,
            )
            .unwrap();
        miss_book.enter_driver().unwrap();
        let miss_res = miss_book.execute_dpapi(&mut || false);
        assert_eq!(miss_res, Err(Problem::MissingKey));
        miss_book.child_joined(miss_res);
        assert!(miss_book.dispose_settled_storage());
    }
}
