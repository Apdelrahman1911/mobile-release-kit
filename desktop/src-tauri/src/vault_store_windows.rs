//! Original Windows NTFS handle custody for the fixed application-private vault directory.
//!
//! This book is retained outside the blocking worker by OriginalWork. There is
//! no Drop-based close receipt, path-suffix cleanup, automatic repair, or retry.
#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#![forbid(unsafe_code)]

use super::*;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::ManuallyDrop;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use mrk_windows_installed_native::ntfs_private::{self, NtfsFileKey};
use sha2::{Digest, Sha256};

const APPLICATION: &str = "dev.mobile-release-kit.desktop";
const VAULT: &str = "credential-vault-v1";
const COMPONENTS: usize = 128;
const ORIGINALS: usize = COMPONENTS + 8;
const BLOCK: usize = 64 * 1024;
const FAILURE_CLEANUP: Duration = Duration::from_secs(2);

fn check(stop: &mut dyn FnMut() -> bool) -> Result<()> {
    if stop() {
        Err(Problem::Stopped)
    } else {
        Ok(())
    }
}

fn need(condition: bool, problem: Problem) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(problem)
    }
}

fn native_io(error: std::io::Error) -> Problem {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        Problem::Busy
    } else {
        Problem::Native
    }
}

fn namespace_fold(name: &[u8]) -> Result<Vec<u8>> {
    // Vault format uses ASCII names only. Non-ASCII or path separators are refused.
    need(
        !name.is_empty()
            && name.len() <= 255
            && name.is_ascii()
            && !name.contains(&0)
            && !name.contains(&b'/')
            && !name.contains(&b'\\')
            && !name.contains(&b':')
            && name != b"."
            && name != b"..",
        Problem::UnsupportedEntry,
    )?;
    Ok(name.to_ascii_lowercase())
}

fn first_failure_expired(first: Option<Instant>, now: Instant) -> bool {
    first.is_some_and(|at| at.checked_add(FAILURE_CLEANUP).is_none_or(|end| now >= end))
}

fn cleanup_expired_at(first: Option<Instant>, original: &mut dyn FnMut() -> bool) -> bool {
    original() || first_failure_expired(first, Instant::now())
}

/// Rust's application-local-data resolution supplies this; no IPC command takes
/// a pathname. Only the final app directory and fixed vault child may be created.
pub(crate) struct Location {
    root_prefix: PathBuf,
    path: PathBuf,
    components: Vec<String>,
}

impl Location {
    pub(crate) fn application_data(path: &Path) -> Result<Self> {
        let raw = path.to_str().ok_or(Problem::Identity)?;
        need(
            raw.len() <= 4096 - VAULT.len() - 1
                && !raw.contains('\0')
                && !raw.ends_with('\\')
                && !raw.ends_with('/')
                && path.is_absolute(),
            Problem::Identity,
        )?;
        let mut root_prefix: Option<PathBuf> = None;
        let mut saw_root = false;
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {
                        root_prefix = Some(PathBuf::from(component.as_os_str()));
                    }
                    _ => return Err(Problem::Identity),
                },
                Component::RootDir => {
                    saw_root = true;
                }
                Component::Normal(part) => {
                    let name = part.to_str().ok_or(Problem::Identity)?;
                    need(
                        !name.is_empty()
                            && name.len() <= 255
                            && name != "."
                            && name != ".."
                            && !name.contains('/')
                            && !name.contains('\\')
                            && !name.contains('\0')
                            && components.len() < COMPONENTS - 2,
                        Problem::Identity,
                    )?;
                    components.push(name.to_owned());
                }
                Component::CurDir | Component::ParentDir => return Err(Problem::Identity),
            }
        }
        let mut prefix_root = root_prefix.ok_or(Problem::Identity)?;
        need(saw_root, Problem::Identity)?;
        prefix_root.push(std::path::MAIN_SEPARATOR_STR);
        need(
            components.len() >= 2
                && components.last().is_some_and(|name| name == APPLICATION),
            Problem::Identity,
        )?;
        components.push(VAULT.to_owned());
        Ok(Self {
            root_prefix: prefix_root,
            path: path.join(VAULT),
            components,
        })
    }

    fn path_through(&self, count: usize) -> PathBuf {
        let mut p = self.root_prefix.clone();
        for name in self.components.iter().take(count) {
            p.push(name);
        }
        p
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectoryKey {
    dev: u64,
    ino: u64,
    file_id: [u8; 16],
    attributes: u32,
    uid: u32,
}

impl DirectoryKey {
    fn of(key: NtfsFileKey, uid: u32) -> Result<Self> {
        need(key.is_dir() && key.inode != 0, Problem::Identity)?;
        Ok(Self {
            dev: key.volume,
            ino: key.inode,
            file_id: key.file_id,
            attributes: key.attributes,
            uid,
        })
    }

    fn same_object(self, other: Self) -> bool {
        self.dev == other.dev && self.ino == other.ino && self.file_id == other.file_id
    }
}

fn exclude_project_ancestors(
    ancestors: impl Iterator<Item = DirectoryKey>,
    projects: &[crate::asset_source::DirectoryIdentity],
    stop: &mut dyn FnMut() -> bool,
) -> Result<()> {
    check(stop)?;
    for ancestor in ancestors {
        let held = crate::asset_source::DirectoryIdentity::vault_original(
            ancestor.dev,
            ancestor.ino,
            ancestor.attributes,
            ancestor.uid,
            0,
        );
        for project in projects {
            check(stop)?;
            need(!held.same_object(*project), Problem::Identity)?;
        }
    }
    check(stop)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileKey {
    common: DirectoryKey,
    links: u64,
    bytes: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileKey {
    fn of(key: NtfsFileKey, uid: u32) -> Result<Self> {
        need(
            key.is_regular() && key.inode != 0 && key.links == 1,
            Problem::Identity,
        )?;
        Ok(Self {
            common: DirectoryKey {
                dev: key.volume,
                ino: key.inode,
                file_id: key.file_id,
                attributes: key.attributes,
                uid,
            },
            links: key.links,
            bytes: key.size,
            mtime: key.modified,
            ctime: key.changed,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OriginalState {
    Reserved,
    Entered,
    Owned,
    NoHandle,
    Closing,
    Closed,
    Unknown,
}

struct Original {
    file: Option<ManuallyDrop<File>>,
    path: PathBuf,
    state: OriginalState,
    parent: Option<usize>,
    name: String,
    directory: Option<DirectoryKey>,
    private: bool,
    exclusive: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    Inspect,
    PrepareInitialize,
    ReserveIdentity,
    PublishHeader,
    ReadRecord,
    RecheckRoot,
    RecheckRecord,
    RecheckAppleKeyInventory,
    Mutate,
}

struct MutationFiles {
    prefix: format::IntentPrefix,
    expected: Option<ReadWitness>,
    target: Option<usize>,
    candidate: Option<usize>,
    intent: Option<usize>,
    candidate_ready: Option<FileKey>,
    intent_ready: Option<FileKey>,
    candidate_removed: bool,
    candidate_cleanup_sync: bool,
    intent_removed: bool,
    effect_returned: Option<bool>,
    effect_verified: bool,
}

/// Non-owning metadata from actual held directory originals, never a reusable
/// handle or authority to reopen a source file.
#[derive(Clone)]
pub(crate) struct RootWitness {
    path: PathBuf,
    root: DirectoryKey,
    ancestry: Vec<DirectoryKey>,
}

impl RootWitness {
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        std::mem::size_of::<Self>()
            .checked_add(self.path.capacity())?
            .checked_add(
                self.ancestry
                    .capacity()
                    .checked_mul(std::mem::size_of::<DirectoryKey>())?,
            )
    }

    pub(crate) fn registered(&self) -> crate::asset_source::RegisteredRoot {
        crate::asset_source::RegisteredRoot {
            path: self.path.clone(),
            identity: crate::asset_source::ProjectIdentity::Windows {
                volume: self.root.dev,
                file_id: self.root.file_id,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadWitness {
    root: DirectoryKey,
    file: FileKey,
    record: Id,
    revision: format::Revision,
}

#[cfg(test)]
impl ReadWitness {
    /// Inert projection/census DATA only: no file, handle, or storage owner is acquired.
    pub(crate) fn lifecycle_data(record: Id, revision: format::Revision) -> Self {
        let root = DirectoryKey {
            dev: 0,
            ino: 0,
            file_id: [0; 16],
            attributes: 0,
            uid: 0,
        };
        let file = FileKey {
            common: root,
            links: 0,
            bytes: 0,
            mtime: (0, 0),
            ctime: (0, 0),
        };
        Self {
            root,
            file,
            record,
            revision,
        }
    }
}

enum FixedRecordRead<'a> {
    AppleKeyStored(&'a ReadWitness),
    AppleKeyNew {
        record: Id,
        revision: format::Revision,
        length: usize,
    },
    AppleP12New {
        record: Id,
        revision: format::Revision,
        length: usize,
    },
    Stored(&'a ReadWitness),
    New {
        record: Id,
        revision: format::Revision,
        length: usize,
    },
}

struct FixedRecordBody {
    witness: ReadWitness,
    capacity_limit: usize,
}

fn apple_key_read_limit(length: usize, allowance: usize) -> Result<usize> {
    need(
        allowance <= crate::vault_crypto::APPLE_KEY_CRYPTO_BYTES,
        Problem::Bounds,
    )?;
    let limit = allowance
        .checked_sub(crate::vault_crypto::CONTROL_BYTES)
        .ok_or(Problem::Bounds)?;
    need(
        (format::RECORD_PREFIX_BYTES..=format::RECORD_LIMIT).contains(&length) && length <= limit,
        Problem::Bounds,
    )?;
    Ok(limit)
}

fn ordinary_record_read_limit(length: usize, allowance: usize) -> Result<usize> {
    need(allowance <= format::WORKING_BYTES, Problem::Bounds)?;
    let limit = allowance
        .checked_sub(crate::vault_crypto::CONTROL_BYTES)
        .ok_or(Problem::Bounds)?;
    need(
        (format::RECORD_PREFIX_BYTES..=format::RECORD_LIMIT).contains(&length) && length <= limit,
        Problem::Bounds,
    )?;
    Ok(limit)
}

fn fixed_record_read_bound(
    expected: FixedRecordRead<'_>,
    actual: ReadWitness,
    length: usize,
    allowance: usize,
) -> Result<FixedRecordBody> {
    let capacity_limit = match expected {
        FixedRecordRead::AppleP12New { .. } => {
            need(
                allowance <= crate::vault_crypto::APPLE_P12_CRYPTO_BYTES,
                Problem::Bounds,
            )?;
            let limit = allowance
                .checked_sub(crate::vault_crypto::CONTROL_BYTES)
                .ok_or(Problem::Bounds)?;
            need(
                (format::RECORD_PREFIX_BYTES..=format::RECORD_LIMIT).contains(&length)
                    && length <= limit,
                Problem::Bounds,
            )?;
            limit
        }
        FixedRecordRead::Stored(_) | FixedRecordRead::New { .. } => {
            ordinary_record_read_limit(length, allowance)?
        }
        _ => apple_key_read_limit(length, allowance)?,
    };
    need(actual.file.bytes == length as u64, Problem::Identity)?;
    match expected {
        FixedRecordRead::AppleKeyStored(witness) | FixedRecordRead::Stored(witness) => {
            need(actual == *witness, Problem::Identity)?
        }
        FixedRecordRead::AppleKeyNew {
            record,
            revision,
            length: known,
        }
        | FixedRecordRead::AppleP12New {
            record,
            revision,
            length: known,
        }
        | FixedRecordRead::New {
            record,
            revision,
            length: known,
        } => need(
            actual.record == record && actual.revision == revision && length == known,
            Problem::Identity,
        )?,
    }
    Ok(FixedRecordBody {
        witness: actual,
        capacity_limit,
    })
}

impl FixedRecordBody {
    fn before(
        &self,
        root: Option<DirectoryKey>,
        file: FileKey,
        name: &[u8],
        length: usize,
        full: bool,
    ) -> Result<()> {
        need(
            full && root == Some(self.witness.root)
                && file == self.witness.file
                && name == self.witness.record.record_name().as_bytes()
                && length as u64 == file.bytes
                && length <= self.capacity_limit,
            Problem::Identity,
        )
    }

    fn capacity(&self, actual: usize) -> Result<()> {
        need(actual <= self.capacity_limit, Problem::Bounds)
    }
}

fn new_record_read_intent(
    prefix: &format::IntentPrefix,
    record: Id,
    revision: format::Revision,
    length: usize,
) -> bool {
    prefix.operation == Mutation::New
        && prefix.record == record
        && prefix.expected.is_none()
        && prefix.proposed == Some(revision)
        && prefix.candidate_length == length
}

#[cfg(all(test, debug_assertions))]
#[path = "vault_store_bound_read_tests.rs"]
mod bound_read_tests;

pub(crate) struct ReadOriginal {
    bytes: Vec<u8>,
    witness: ReadWitness,
    complete: bool,
}

impl ReadOriginal {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn complete(&self) -> bool {
        self.complete
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, ReadWitness, bool) {
        (self.bytes, self.witness, self.complete)
    }
}

pub(crate) struct Observation {
    pub(crate) state: Inspection,
    pub(crate) reservation: Option<[u8; format::RESERVATION_BYTES]>,
    pub(crate) header: Option<[u8; format::HEADER_BYTES]>,
    pub(crate) records: Vec<Id>,
    pub(crate) root: Option<RootWitness>,
}

pub(crate) struct StoreBook {
    originals: Vec<Original>,
    location: Option<Location>,
    uid: Option<u32>,
    root: Option<usize>,
    lock: Option<usize>,
    retained: usize,
    consumed: u64,
    started: bool,
    retired: bool,
    close_failed: bool,
    lock_held: bool,
    prepared: Option<format::Identity>,
    reserved: Option<format::Identity>,
    reservation_sync: bool,
    header_sync: bool,
    reservation_entered: bool,
    reservation_applied: bool,
    header_entered: bool,
    header_applied: bool,
    reservation_original: Option<FileKey>,
    header_original: Option<FileKey>,
    first: Option<Problem>,
    first_at: Option<Instant>,
    in_flight: Option<Work>,
    mutation: Option<MutationProgress>,
    mutation_files: Option<MutationFiles>,
}

impl StoreBook {
    pub(crate) fn new() -> Self {
        Self {
            originals: Vec::new(),
            location: None,
            uid: None,
            root: None,
            lock: None,
            retained: 0,
            consumed: 0,
            started: false,
            retired: false,
            close_failed: false,
            lock_held: false,
            prepared: None,
            reserved: None,
            reservation_sync: false,
            header_sync: false,
            reservation_entered: false,
            reservation_applied: false,
            header_entered: false,
            header_applied: false,
            reservation_original: None,
            header_original: None,
            first: None,
            first_at: None,
            in_flight: None,
            mutation: None,
            mutation_files: None,
        }
    }

    pub(crate) fn not_started(&self) -> bool {
        !self.started
            && self.originals.is_empty()
            && self.first.is_none()
            && self.in_flight.is_none()
    }

    pub(crate) fn settled(&self) -> bool {
        self.retired
            && !self.close_failed
            && self.originals.iter().all(|original| {
                original.file.is_none()
                    && matches!(
                        original.state,
                        OriginalState::Closed | OriginalState::NoHandle
                    )
            })
    }

    pub(crate) fn lease_held(&self) -> bool {
        self.started && !self.retired && !self.close_failed && self.root.is_some() && self.lock_held
    }

    pub(crate) fn problem(&self) -> Option<Problem> {
        self.first
    }

    pub(crate) fn problem_at(&self) -> Option<Instant> {
        self.first_at
    }

    pub(crate) fn initialization_effects(&self) -> ((bool, bool), (bool, bool)) {
        (
            (self.reservation_entered, self.reservation_applied),
            (self.header_entered, self.header_applied),
        )
    }

    pub(crate) fn initialization_durability(&self) -> (bool, bool) {
        (self.reservation_sync, self.header_sync)
    }

    pub(crate) fn operation_quiescent(&self) -> bool {
        self.in_flight.is_none()
            && !self.close_failed
            && self.retained <= self.originals.len()
            && self.originals[..self.retained]
                .iter()
                .all(|original| match original.state {
                    OriginalState::Owned => original.file.is_some(),
                    OriginalState::Closed | OriginalState::NoHandle => original.file.is_none(),
                    _ => false,
                })
            && self.originals[self.retained..].iter().all(|original| {
                original.file.is_none()
                    && matches!(
                        original.state,
                        OriginalState::Closed | OriginalState::NoHandle
                    )
            })
    }

    pub(crate) fn storage_outcome(&self) -> Option<StorageOutcome> {
        self.mutation.as_ref().map(|progress| progress.outcome)
    }

    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        let mut count = std::mem::size_of::<Self>().checked_add(
            self.originals
                .capacity()
                .checked_mul(std::mem::size_of::<Original>())?,
        )?;
        for original in &self.originals {
            count = count
                .checked_add(original.name.capacity())?
                .checked_add(original.path.capacity())?;
        }
        if let Some(location) = &self.location {
            count = count
                .checked_add(location.root_prefix.capacity())?
                .checked_add(location.path.capacity())?
                .checked_add(
                    location
                        .components
                        .capacity()
                        .checked_mul(std::mem::size_of::<String>())?,
                )?;
            for name in &location.components {
                count = count.checked_add(name.capacity())?;
            }
        }
        Some(count)
    }

    fn fail(&mut self, problem: Problem) {
        if self.first.is_none() {
            self.first = Some(problem);
            self.first_at = Some(Instant::now());
        }
        if let Some(progress) = &mut self.mutation {
            if problem == Problem::Stopped {
                progress.stop();
            } else {
                progress.fail(problem);
            }
        }
    }

    fn begin(&mut self, work: Work) -> Result<()> {
        if let Some(problem) = self.first {
            return Err(problem);
        }
        if self.retired
            || !self.operation_quiescent()
            || self
                .mutation
                .as_ref()
                .is_some_and(|progress| !progress.success())
        {
            self.fail(Problem::State);
            return Err(Problem::State);
        }
        self.in_flight = Some(work);
        Ok(())
    }

    fn finish<T>(&mut self, result: Result<T>, stop: &mut dyn FnMut() -> bool) -> Result<T> {
        if let Err(problem) = &result {
            self.fail(*problem);
        }
        if stop() {
            self.fail(Problem::Stopped);
        }
        self.in_flight = None;
        match self.first {
            Some(problem) => Err(problem),
            None => result,
        }
    }

    fn work<T>(
        &mut self,
        work: Work,
        stop: &mut dyn FnMut() -> bool,
        run: impl FnOnce(&mut Self, &mut dyn FnMut() -> bool) -> Result<T>,
    ) -> Result<T> {
        self.begin(work)?;
        let result = check(stop).and_then(|()| run(self, stop));
        self.finish(result, stop)
    }

    fn uid(&self) -> Result<u32> {
        self.uid.ok_or(Problem::State)
    }

    fn file(&self, index: usize) -> Result<&File> {
        self.originals
            .get(index)
            .filter(|o| o.state == OriginalState::Owned)
            .and_then(|o| o.file.as_ref())
            .map(|f| &**f)
            .ok_or(Problem::CleanupUnknown)
    }

    fn file_mut(&mut self, index: usize) -> Result<&mut File> {
        self.originals
            .get_mut(index)
            .filter(|o| o.state == OriginalState::Owned)
            .and_then(|o| o.file.as_mut())
            .map(|f| &mut **f)
            .ok_or(Problem::CleanupUnknown)
    }

    fn path_of(&self, index: usize) -> Result<&Path> {
        self.originals
            .get(index)
            .map(|o| o.path.as_path())
            .ok_or(Problem::State)
    }

    fn root_path(&self) -> Result<&Path> {
        self.path_of(self.root.ok_or(Problem::State)?)
    }

    fn arm(
        &mut self,
        parent: Option<usize>,
        name: &str,
        path: PathBuf,
        private: bool,
    ) -> Result<usize> {
        need(
            !self.close_failed && !self.retired && self.originals.len() < ORIGINALS,
            Problem::State,
        )?;
        need(
            parent.is_none()
                || (!name.is_empty()
                    && name.len() <= 255
                    && !name.contains('/')
                    && !name.contains('\\')
                    && !name.contains('\0')),
            Problem::Identity,
        )?;
        self.originals.try_reserve(1).map_err(|_| Problem::Bounds)?;
        let index = self.originals.len();
        self.originals.push(Original {
            file: None,
            path,
            state: OriginalState::Reserved,
            parent,
            name: name.to_owned(),
            directory: None,
            private,
            exclusive: false,
        });
        Ok(index)
    }

    fn open_dir_index(
        &mut self,
        parent: Option<usize>,
        name: &str,
        path: PathBuf,
        private: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<usize> {
        check(stop)?;
        if let Some(parent) = parent {
            self.file(parent)?;
        }
        let index = self.arm(parent, name, path.clone(), private)?;
        self.originals[index].state = OriginalState::Entered;
        match ntfs_private::open_dir_nofollow(&path) {
            Ok(file) => {
                self.originals[index].file = Some(ManuallyDrop::new(file));
                self.originals[index].state = OriginalState::Owned;
            }
            Err(err) => {
                self.originals[index].state = OriginalState::NoHandle;
                return Err(native_io(err));
            }
        }
        check(stop)?;
        Ok(index)
    }

    fn open_file_armed(
        &mut self,
        index: usize,
        read: bool,
        write: bool,
        create_new: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        check(stop)?;
        let original = self.originals.get(index).ok_or(Problem::State)?;
        need(
            original.state == OriginalState::Reserved && original.file.is_none(),
            Problem::State,
        )?;
        let parent = original.parent;
        let path = original.path.clone();
        let name = original.name.clone();
        if let Some(parent) = parent {
            self.file(parent)?;
        }
        self.originals[index].exclusive = create_new;
        let is_reservation =
            create_new && parent == self.root && name == format::RESERVATION_NAME;
        let is_header = create_new && parent == self.root && name == format::HEADER_NAME;
        if is_reservation {
            self.reservation_entered = true;
        }
        if is_header {
            self.header_entered = true;
        }
        self.originals[index].state = OriginalState::Entered;
        match ntfs_private::open_file_nofollow(&path, read, write, create_new) {
            Ok(file) => {
                self.originals[index].file = Some(ManuallyDrop::new(file));
                self.originals[index].state = OriginalState::Owned;
                if is_reservation {
                    self.reservation_applied = true;
                }
                if is_header {
                    self.header_applied = true;
                }
            }
            Err(err) => {
                self.originals[index].state = OriginalState::NoHandle;
                return Err(native_io(err));
            }
        }
        check(stop)
    }

    fn open_file(
        &mut self,
        parent: usize,
        name: &str,
        read: bool,
        write: bool,
        create_new: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<usize> {
        check(stop)?;
        self.file(parent)?;
        let path = self.path_of(parent)?.join(name);
        let index = self.arm(Some(parent), name, path, false)?;
        self.open_file_armed(index, read, write, create_new, stop)?;
        Ok(index)
    }

    fn named(
        &self,
        parent: usize,
        name: &str,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Option<NtfsFileKey>> {
        check(stop)?;
        let parent_path = self.path_of(parent)?;
        let result = ntfs_private::named_key(parent_path, name).map_err(native_io)?;
        check(stop)?;
        Ok(result)
    }

    fn stat(&self, index: usize, stop: &mut dyn FnMut() -> bool) -> Result<NtfsFileKey> {
        check(stop)?;
        let returned = ntfs_private::file_key(self.file(index)?).map_err(native_io)?;
        check(stop)?;
        Ok(returned)
    }

    fn verify_dacl(&self, index: usize, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        check(stop)?;
        let ok = ntfs_private::verify_owner_only_dacl(self.file(index)?).map_err(native_io)?;
        check(stop)?;
        need(ok, Problem::Identity)
    }

    fn private_leaf(&self, index: usize, stop: &mut dyn FnMut() -> bool) -> Result<FileKey> {
        let before = self.stat(index, stop)?;
        let key = FileKey::of(before, self.uid()?)?;
        self.verify_dacl(index, stop)?;
        let after = self.stat(index, stop)?;
        need(FileKey::of(after, self.uid()?)? == key, Problem::Identity)?;
        Ok(key)
    }

    fn directory(
        &mut self,
        parent: Option<usize>,
        name: &str,
        path: PathBuf,
        private: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<usize> {
        let before = match parent {
            Some(parent) => self.named(parent, name, stop)?.ok_or(Problem::Identity)?,
            None => {
                // Root drive (e.g. `C:\`) opened directly with open_dir_nofollow below.
                let f = ntfs_private::open_dir_nofollow(&path).map_err(native_io)?;
                let k = ntfs_private::file_key(&f).map_err(native_io)?;
                ntfs_private::close_file(f).map_err(|_| Problem::CleanupUnknown)?;
                k
            }
        };
        let expected = DirectoryKey::of(before, self.uid()?)?;
        let index = self.open_dir_index(parent, name, path.clone(), private, stop)?;
        let held = self.stat(index, stop)?;
        need(
            DirectoryKey::of(held, self.uid()?)?.same_object(expected),
            Problem::Identity,
        )?;
        if private {
            self.verify_dacl(index, stop)?;
        }
        let after_held = self.stat(index, stop)?;
        need(
            DirectoryKey::of(after_held, self.uid()?)?.same_object(expected),
            Problem::Identity,
        )?;
        if let Some(parent) = parent {
            let after_named = self.named(parent, name, stop)?.ok_or(Problem::Identity)?;
            need(
                DirectoryKey::of(after_named, self.uid()?)?.same_object(expected),
                Problem::Identity,
            )?;
        }
        self.originals[index].directory = Some(DirectoryKey::of(after_held, self.uid()?)?);
        Ok(index)
    }

    fn check_roots(&self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        need(!self.close_failed && !self.retired, Problem::CleanupUnknown)?;
        for (index, original) in self.originals.iter().enumerate().take(self.retained) {
            let Some(expected) = original.directory else {
                continue;
            };
            let held = self.stat(index, stop)?;
            need(
                DirectoryKey::of(held, self.uid()?)?.same_object(expected),
                Problem::Identity,
            )?;
            if original.private {
                self.verify_dacl(index, stop)?;
            }
            if let Some(parent) = original.parent {
                let named = self
                    .named(parent, &original.name, stop)?
                    .ok_or(Problem::Identity)?;
                need(
                    DirectoryKey::of(named, self.uid()?)?.same_object(expected),
                    Problem::Identity,
                )?;
            }
        }
        if let Some(lock) = self.lock {
            let root = self.root.ok_or(Problem::State)?;
            let held = self.private_leaf(lock, stop)?;
            let named = FileKey::of(
                self.named(root, format::LOCK_NAME, stop)?
                    .ok_or(Problem::Identity)?,
                self.uid()?,
            )?;
            need(
                self.lock_held && held == named && held.bytes == 0,
                Problem::Identity,
            )?;
        }
        Ok(())
    }

    fn lock(&mut self, create: bool, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        need(self.lock.is_none() && !self.lock_held, Problem::State)?;
        let root = self.root.ok_or(Problem::State)?;
        let existing = self.named(root, format::LOCK_NAME, stop)?;
        let create_new = existing.is_none() && create;
        need(existing.is_some() || create, Problem::Corrupt)?;
        if let Some(stat) = existing {
            need(FileKey::of(stat, self.uid()?)?.bytes == 0, Problem::Identity)?;
        }
        let index = self.open_file(root, format::LOCK_NAME, true, true, create_new, stop)?;
        let held = self.private_leaf(index, stop)?;
        let named = FileKey::of(
            self.named(root, format::LOCK_NAME, stop)?
                .ok_or(Problem::Identity)?,
            self.uid()?,
        )?;
        let uid = self.uid()?;
        need(
            held == named
                && held.bytes == 0
                && existing.is_none_or(|before| {
                    FileKey::of(before, uid).is_ok_and(|before| before == held)
                }),
            Problem::Identity,
        )?;
        check(stop)?;
        let acquired = ntfs_private::lock_exclusive_nonblocking(self.file(index)?)
            .map_err(native_io)?;
        if !acquired {
            return Err(Problem::Busy);
        }
        self.lock = Some(index);
        self.lock_held = true;
        self.retained = self.originals.len();
        check(stop)
    }

    pub(crate) fn inspect(
        &mut self,
        location: Location,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Observation> {
        self.work(Work::Inspect, stop, |book, stop| {
            book.inspect_inner(location, stop)
        })
    }

    fn inspect_inner(
        &mut self,
        location: Location,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Observation> {
        need(
            !self.started && self.originals.is_empty() && !self.retired,
            Problem::State,
        )?;
        check(stop)?;
        let uid = ntfs_private::current_user_uid().map_err(native_io)?;
        check(stop)?;
        self.started = true;
        self.uid = Some(uid);
        let root_prefix = location.root_prefix.clone();
        let count = location.components.len();
        self.location = Some(location);
        let drive_name = root_prefix.to_string_lossy().into_owned();
        let mut parent = self.directory(None, &drive_name, root_prefix, false, stop)?;
        for at in 0..count {
            let (name, path) = {
                let loc = self.location.as_ref().ok_or(Problem::State)?;
                (loc.components[at].clone(), loc.path_through(at + 1))
            };
            if self.named(parent, &name, stop)?.is_none() {
                need(at >= count - 2, Problem::Identity)?;
                self.retained = self.originals.len();
                self.check_roots(stop)?;
                return Ok(Observation {
                    state: Inspection::Uninitialized,
                    reservation: None,
                    header: None,
                    records: Vec::new(),
                    root: None,
                });
            }
            parent = self.directory(Some(parent), &name, path, at == count - 1, stop)?;
        }
        self.root = Some(parent);
        self.retained = self.originals.len();
        let inventory = self.inventory(stop)?;
        if inventory.names.is_empty() {
            self.check_roots(stop)?;
            return Ok(Observation {
                state: Inspection::Uninitialized,
                reservation: None,
                header: None,
                records: Vec::new(),
                root: Some(self.witness()?),
            });
        }
        self.lock(false, stop)?;
        self.observe_locked(stop)
    }

    fn witness(&self) -> Result<RootWitness> {
        let root = self
            .root
            .and_then(|index| self.originals.get(index))
            .and_then(|original| original.directory)
            .ok_or(Problem::State)?;
        let location = self.location.as_ref().ok_or(Problem::State)?;
        Ok(RootWitness {
            path: location.path.clone(),
            root,
            ancestry: self
                .originals
                .iter()
                .take(self.retained)
                .filter_map(|original| original.directory)
                .collect(),
        })
    }

    fn inventory(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<Inventory> {
        self.inventory_with_apple_key_witnesses(None, stop)
    }

    fn inventory_with_apple_key_witnesses(
        &mut self,
        expected_rows: Option<(&[ReadWitness], Option<&ReadWitness>)>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Inventory> {
        let root = self.root.ok_or(Problem::State)?;
        need(self.originals.len() == self.retained, Problem::State)?;
        self.check_roots(stop)?;
        let before = self.stat(root, stop)?;
        let root_key = DirectoryKey::of(before, self.uid()?)?;
        let root_path = self.root_path()?.to_path_buf();

        let mut inventory = Inventory::new();
        let mut folded = BTreeSet::new();
        let mut physical = BTreeSet::new();
        let mut observed = Vec::new();
        observed
            .try_reserve_exact(ENTRY_COUNT)
            .map_err(|_| Problem::Bounds)?;

        let dir_iter = std::fs::read_dir(&root_path).map_err(native_io)?;
        for entry in dir_iter {
            check(stop)?;
            let entry = entry.map_err(native_io)?;
            let file_name = entry.file_name();
            let name = file_name.to_str().ok_or(Problem::UnsupportedEntry)?;
            let lower = namespace_fold(name.as_bytes())?;
            need(
                folded.insert(lower) && inventory.names.len() < ENTRY_COUNT,
                Problem::Bounds,
            )?;
            let expected = FileKey::of(
                self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                self.uid()?,
            )?;
            need(
                expected.common.dev == root_key.dev
                    && physical.insert((expected.common.dev, expected.common.ino)),
                Problem::Identity,
            )?;
            if let Some((rows, added)) = expected_rows {
                if let Name::Record(record) = Name::parse(name.as_bytes())? {
                    need(
                        apple_key_inventory_file(rows, added, record, root_key, expected),
                        Problem::Identity,
                    )?;
                }
            }
            let index = self.open_file(root, name, true, false, false, stop)?;
            need(self.private_leaf(index, stop)? == expected, Problem::Identity)?;
            need(
                FileKey::of(
                    self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == expected,
                Problem::Identity,
            )?;
            self.close(index)?;
            self.discard_closed_leaves()?;
            inventory.add(name.as_bytes(), expected.bytes, true)?;
            observed.push((name.to_owned(), expected));
        }

        for (name, expected) in &observed {
            need(
                FileKey::of(
                    self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == *expected,
                Problem::Identity,
            )?;
        }
        let after = self.stat(root, stop)?;
        need(
            DirectoryKey::of(after, self.uid()?)?.same_object(root_key)
                && before.modified == after.modified
                && before.changed == after.changed,
            Problem::Identity,
        )?;
        self.check_roots(stop)?;
        Ok(inventory)
    }

    fn read_leaf(
        &mut self,
        name: &str,
        length: usize,
        full: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<(Vec<u8>, FileKey)> {
        self.read_leaf_with_record_bound(name, length, full, None, stop)
    }

    fn read_leaf_with_record_bound(
        &mut self,
        name: &str,
        length: usize,
        full: bool,
        key: Option<&FixedRecordBody>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<(Vec<u8>, FileKey)> {
        need(self.originals.len() == self.retained, Problem::State)?;
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let before = FileKey::of(
            self.named(root, name, stop)?.ok_or(Problem::Identity)?,
            self.uid()?,
        )?;
        need(
            length <= format::RECORD_LIMIT
                && if full {
                    before.bytes == length as u64
                } else {
                    before.bytes >= length as u64
                },
            Problem::Bounds,
        )?;
        if let Some(key) = key {
            key.before(
                self.originals[root].directory,
                before,
                name.as_bytes(),
                length,
                full,
            )?;
        }
        let index = self.open_file(root, name, true, false, false, stop)?;
        let bytes = self.read_held_with_record_bound(index, name, before, length, full, key, stop)?;
        self.close(index)?;
        self.discard_closed_leaves()?;
        self.check_roots(stop)?;
        need(
            FileKey::of(
                self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                self.uid()?,
            )? == before,
            Problem::Identity,
        )?;
        Ok((bytes, before))
    }

    fn read_held(
        &mut self,
        index: usize,
        name: &str,
        before: FileKey,
        length: usize,
        full: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<u8>> {
        self.read_held_with_record_bound(index, name, before, length, full, None, stop)
    }

    fn read_held_with_record_bound(
        &mut self,
        index: usize,
        name: &str,
        before: FileKey,
        length: usize,
        full: bool,
        key: Option<&FixedRecordBody>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<u8>> {
        let root = self.root.ok_or(Problem::State)?;
        if let Some(key) = key {
            key.before(
                self.originals[root].directory,
                before,
                name.as_bytes(),
                length,
                full,
            )?;
        }
        need(
            length <= format::RECORD_LIMIT
                && if full {
                    before.bytes == length as u64
                } else {
                    before.bytes >= length as u64
                },
            Problem::Bounds,
        )?;
        need(self.private_leaf(index, stop)? == before, Problem::Identity)?;
        check(stop)?;
        need(
            self.file_mut(index)?
                .seek(SeekFrom::Start(0))
                .map_err(native_io)?
                == 0,
            Problem::Identity,
        )?;
        check(stop)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| Problem::Bounds)?;
        if let Some(key) = key {
            key.capacity(bytes.capacity())?;
        }
        bytes.resize(length, 0);
        let mut read = 0;
        while read < length {
            check(stop)?;
            let end = (read + BLOCK).min(length);
            let got = self
                .file_mut(index)?
                .read(&mut bytes[read..end])
                .map_err(native_io)?;
            need(got > 0 && got <= end - read, Problem::Identity)?;
            read += got;
            check(stop)?;
        }
        if full {
            let mut extra = [0u8; 1];
            check(stop)?;
            let count = self.file_mut(index)?.read(&mut extra).map_err(native_io)?;
            check(stop)?;
            need(count == 0, Problem::Identity)?;
        }
        need(
            FileKey::of(self.stat(index, stop)?, self.uid()?)? == before
                && FileKey::of(
                    self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == before,
            Problem::Identity,
        )?;
        self.check_roots(stop)?;
        Ok(bytes)
    }

    fn observe_locked(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<Observation> {
        need(self.lease_held(), Problem::State)?;
        let inventory = self.inventory(stop)?;
        let mut state = inventory.inspection();
        let reservation: Option<[u8; format::RESERVATION_BYTES]> =
            if inventory.reservation && !inventory.malformed {
                let (bytes, original) = self.read_leaf(
                    format::RESERVATION_NAME,
                    format::RESERVATION_BYTES,
                    true,
                    stop,
                )?;
                self.reservation_original = Some(original);
                Some(bytes.try_into().map_err(|_| Problem::Corrupt)?)
            } else {
                None
            };
        let header: Option<[u8; format::HEADER_BYTES]> =
            if inventory.header && !inventory.malformed {
                let (bytes, original) =
                    self.read_leaf(format::HEADER_NAME, format::HEADER_BYTES, true, stop)?;
                self.header_original = Some(original);
                Some(bytes.try_into().map_err(|_| Problem::Corrupt)?)
            } else {
                None
            };
        if let Some(reservation) = &reservation {
            match format::Identity::parse_reservation(reservation) {
                Ok(identity) => {
                    self.reserved = Some(identity);
                    if header
                        .as_ref()
                        .is_some_and(|bytes| format::Header::parse(bytes, identity).is_err())
                    {
                        state = Inspection::Corrupt;
                    }
                }
                Err(_) => {
                    state = Inspection::Corrupt;
                }
            }
        }
        self.check_roots(stop)?;
        Ok(Observation {
            state,
            reservation,
            header,
            records: inventory.records,
            root: Some(self.witness()?),
        })
    }

    pub(crate) fn prepare_initialize(
        &mut self,
        proposed: format::Identity,
        exclusion: &crate::asset_source::VaultAbsentExclusion,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<RootWitness> {
        self.work(Work::PrepareInitialize, stop, |book, stop| {
            book.prepare_initialize_inner(proposed, exclusion, stop)
        })
    }

    fn prepare_initialize_inner(
        &mut self,
        proposed: format::Identity,
        exclusion: &crate::asset_source::VaultAbsentExclusion,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<RootWitness> {
        need(
            self.started && !self.retired && self.prepared.is_none() && self.reserved.is_none(),
            Problem::State,
        )?;
        self.check_roots(stop)?;
        exclude_project_ancestors(
            self.originals
                .iter()
                .take(self.retained)
                .filter_map(|original| original.directory),
            exclusion.roots(),
            stop,
        )?;
        let count = self.location.as_ref().ok_or(Problem::State)?.components.len();
        let mut present = self
            .originals
            .iter()
            .filter(|o| o.directory.is_some())
            .count()
            .checked_sub(1)
            .ok_or(Problem::State)?;
        let mut parent = self
            .originals
            .iter()
            .enumerate()
            .rev()
            .find(|(_, o)| o.directory.is_some())
            .map(|(i, _)| i)
            .ok_or(Problem::State)?;
        while present < count {
            need(present >= count - 2, Problem::Identity)?;
            let (name, path) = {
                let loc = self.location.as_ref().ok_or(Problem::State)?;
                (loc.components[present].clone(), loc.path_through(present + 1))
            };
            need(self.named(parent, &name, stop)?.is_none(), Problem::Identity)?;
            check(stop)?;
            ntfs_private::create_private_dir(&path).map_err(native_io)?;
            check(stop)?;
            let child =
                self.directory(Some(parent), &name, path, present == count - 1, stop)?;
            self.sync(parent, stop)?;
            parent = child;
            present += 1;
            self.retained = self.originals.len();
        }
        self.root = Some(parent);
        self.retained = self.originals.len();
        if self.lock.is_none() {
            self.lock(true, stop)?;
        }
        let inventory = self.inventory(stop)?;
        need(
            inventory.inspection() == Inspection::Uninitialized
                && inventory.names.len() == 1
                && inventory.lock,
            Problem::Interrupted,
        )?;
        self.sync(parent, stop)?;
        self.check_roots(stop)?;
        self.prepared = Some(proposed);
        self.witness()
    }

    pub(crate) fn cancel_initialize_preview(&mut self) {
        self.prepared = None;
        if self.in_flight.is_some() {
            self.fail(Problem::State);
        }
    }

    pub(crate) fn reserve_prepared_identity(
        &mut self,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<format::Identity> {
        self.work(Work::ReserveIdentity, stop, Self::reserve_prepared_identity_inner)
    }

    fn reserve_prepared_identity_inner(
        &mut self,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<format::Identity> {
        need(self.lease_held() && self.reserved.is_none(), Problem::State)?;
        let proposed = self.prepared.take().ok_or(Problem::State)?;
        let inventory = self.inventory(stop)?;
        need(
            inventory.inspection() == Inspection::Uninitialized
                && inventory.names.len() == 1
                && inventory.lock,
            Problem::Interrupted,
        )?;
        let bytes = proposed.reservation();
        self.reserved = Some(proposed);
        let original = self.write_control(format::RESERVATION_NAME, &bytes, stop)?;
        self.reservation_original = Some(original);
        self.sync_initialization(false, stop)?;
        check(stop)?;
        Ok(proposed)
    }

    pub(crate) fn publish_header(
        &mut self,
        bytes: &[u8; format::HEADER_BYTES],
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        self.work(Work::PublishHeader, stop, |book, stop| {
            book.publish_header_inner(bytes, stop)
        })
    }

    fn publish_header_inner(
        &mut self,
        bytes: &[u8; format::HEADER_BYTES],
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        need(
            self.lease_held() && self.reservation_sync && !self.header_sync,
            Problem::State,
        )?;
        let identity = self.reserved.ok_or(Problem::State)?;
        format::Header::parse(bytes, identity).map_err(|_| Problem::Corrupt)?;
        self.check_roots(stop)?;
        let (reservation, original) = self.read_leaf(
            format::RESERVATION_NAME,
            format::RESERVATION_BYTES,
            true,
            stop,
        )?;
        need(
            reservation == identity.reservation() && Some(original) == self.reservation_original,
            Problem::Identity,
        )?;
        let inventory = self.inventory(stop)?;
        need(
            inventory.names.len() == 2
                && inventory.lock
                && inventory.reservation
                && !inventory.header
                && !inventory.debris
                && !inventory.intent
                && !inventory.malformed,
            Problem::Interrupted,
        )?;
        let original = self.write_control(format::HEADER_NAME, bytes, stop)?;
        self.header_original = Some(original);
        self.sync_initialization(true, stop)?;
        check(stop)
    }

    pub(crate) fn read_record(
        &mut self,
        record: Id,
        complete: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            book.read_record_inner(record, complete, stop)
        })
    }

    pub(crate) fn read_apple_key_record(
        &mut self,
        expected: &ReadWitness,
        allowance: usize,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            book.read_record_inner_with_bound(
                expected.record,
                true,
                Some((FixedRecordRead::AppleKeyStored(expected), allowance)),
                stop,
            )
        })
    }

    pub(crate) fn read_new_apple_key_record(
        &mut self,
        record: Id,
        revision: format::Revision,
        length: usize,
        allowance: usize,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            need(
                book.mutation.as_ref().is_some_and(MutationProgress::success)
                    && new_record_read_intent(&book.mutation_files()?.prefix, record, revision, length),
                Problem::State,
            )?;
            book.read_record_inner_with_bound(
                record,
                true,
                Some((
                    FixedRecordRead::AppleKeyNew {
                        record,
                        revision,
                        length,
                    },
                    allowance,
                )),
                stop,
            )
        })
    }

    pub(crate) fn read_new_apple_p12_record(
        &mut self,
        record: Id,
        revision: format::Revision,
        length: usize,
        allowance: usize,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            need(
                book.mutation.as_ref().is_some_and(MutationProgress::success)
                    && new_record_read_intent(&book.mutation_files()?.prefix, record, revision, length),
                Problem::State,
            )?;
            book.read_record_inner_with_bound(
                record,
                true,
                Some((
                    FixedRecordRead::AppleP12New {
                        record,
                        revision,
                        length,
                    },
                    allowance,
                )),
                stop,
            )
        })
    }

    pub(crate) fn read_bound_record(
        &mut self,
        expected: &ReadWitness,
        allowance: usize,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            book.read_record_inner_with_bound(
                expected.record,
                true,
                Some((FixedRecordRead::Stored(expected), allowance)),
                stop,
            )
        })
    }

    pub(crate) fn read_new_bound_record(
        &mut self,
        record: Id,
        revision: format::Revision,
        length: usize,
        allowance: usize,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.work(Work::ReadRecord, stop, |book, stop| {
            need(
                book.mutation.as_ref().is_some_and(MutationProgress::success)
                    && new_record_read_intent(&book.mutation_files()?.prefix, record, revision, length),
                Problem::State,
            )?;
            book.read_record_inner_with_bound(
                record,
                true,
                Some((
                    FixedRecordRead::New {
                        record,
                        revision,
                        length,
                    },
                    allowance,
                )),
                stop,
            )
        })
    }

    fn read_record_inner(
        &mut self,
        record: Id,
        complete: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        self.read_record_inner_with_bound(record, complete, None, stop)
    }

    fn read_record_inner_with_bound(
        &mut self,
        record: Id,
        complete: bool,
        key: Option<(FixedRecordRead<'_>, usize)>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<ReadOriginal> {
        need(self.lease_held(), Problem::State)?;
        self.check_controls(stop)?;
        let identity = self.reserved.ok_or(Problem::State)?;
        let name = record.record_name();
        let (prefix, original) = self.read_leaf(&name, format::RECORD_PREFIX_BYTES, false, stop)?;
        let prefix = format::RecordPrefix::parse(&prefix, identity).map_err(|_| Problem::Corrupt)?;
        need(
            prefix.record == record
                && prefix.total_length().map_err(|_| Problem::Bounds)? as u64 == original.bytes,
            Problem::Corrupt,
        )?;
        let length = if complete {
            prefix.total_length().map_err(|_| Problem::Bounds)?
        } else {
            232 + prefix.descriptor_length
        };
        let key = if let Some((expected, allowance)) = key {
            need(complete, Problem::State)?;
            let root = self
                .root
                .and_then(|index| self.originals[index].directory)
                .ok_or(Problem::State)?;
            Some(fixed_record_read_bound(
                expected,
                ReadWitness {
                    root,
                    file: original,
                    record,
                    revision: prefix.revision,
                },
                length,
                allowance,
            )?)
        } else {
            None
        };
        let (bytes, current) =
            self.read_leaf_with_record_bound(&name, length, complete, key.as_ref(), stop)?;
        need(
            current == original && bytes.get(..168) == Some(prefix.bytes().as_slice()),
            Problem::Identity,
        )?;
        let root = self
            .root
            .and_then(|index| self.originals[index].directory)
            .ok_or(Problem::State)?;
        Ok(ReadOriginal {
            bytes,
            witness: ReadWitness {
                root,
                file: original,
                record,
                revision: prefix.revision,
            },
            complete,
        })
    }

    pub(crate) fn recheck_root(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<RootWitness> {
        self.work(Work::RecheckRoot, stop, |book, stop| {
            book.check_roots(stop)?;
            book.witness()
        })
    }

    pub(crate) fn recheck_record(
        &mut self,
        expected: &ReadWitness,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        self.work(Work::RecheckRecord, stop, |book, stop| {
            let current = book.read_record_inner(expected.record, false, stop)?;
            need(current.witness == *expected, Problem::Identity)
        })
    }

    pub(crate) fn recheck_apple_key_inventory(
        &mut self,
        expected: &[ReadWitness],
        added: Option<&ReadWitness>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        self.work(Work::RecheckAppleKeyInventory, stop, |book, stop| {
            let count = apple_key_roster_count(expected, added)?;
            need(book.lease_held() && book.prepared.is_none(), Problem::State)?;
            book.check_controls(stop)?;
            let before = book.inventory_with_apple_key_witnesses(Some((expected, added)), stop)?;
            need(
                before.inspection() == Inspection::Locked
                    && before.records.len() == count
                    && before.names.len() == count + 3,
                Problem::Identity,
            )?;
            for witness in expected.iter().chain(added.into_iter()) {
                let current = book.read_record_inner(witness.record, false, stop)?;
                need(current.witness == *witness, Problem::Identity)?;
            }
            let after = book.inventory_with_apple_key_witnesses(Some((expected, added)), stop)?;
            need(
                after.inspection() == Inspection::Locked
                    && after.records.len() == count
                    && after.names == before.names
                    && after.bytes == before.bytes,
                Problem::Identity,
            )?;
            book.check_controls(stop)?;
            book.check_roots(stop)
        })
    }

    fn check_controls(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        let identity = self.reserved.ok_or(Problem::State)?;
        let (reservation, original) = self.read_leaf(
            format::RESERVATION_NAME,
            format::RESERVATION_BYTES,
            true,
            stop,
        )?;
        need(
            Some(original) == self.reservation_original && reservation == identity.reservation(),
            Problem::Identity,
        )?;
        let (header, original) =
            self.read_leaf(format::HEADER_NAME, format::HEADER_BYTES, true, stop)?;
        need(Some(original) == self.header_original, Problem::Identity)?;
        format::Header::parse(&header, identity).map_err(|_| Problem::Corrupt)?;
        Ok(())
    }

    fn check_control_names(&self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        for (name, original) in [
            (format::RESERVATION_NAME, self.reservation_original),
            (format::HEADER_NAME, self.header_original),
        ] {
            let original = original.ok_or(Problem::State)?;
            need(
                FileKey::of(
                    self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == original,
                Problem::Identity,
            )?;
        }
        Ok(())
    }

    pub(crate) fn mutate(
        &mut self,
        intent: &[u8; format::INTENT_BYTES],
        candidate: Option<&[u8]>,
        expected: Option<&ReadWitness>,
        work_stop: &mut dyn FnMut() -> bool,
        cleanup_expired: &mut dyn FnMut() -> bool,
    ) -> Result<StorageOutcome> {
        self.begin(Work::Mutate)?;
        self.mutation = None;
        self.mutation_files = None;
        let result =
            check(work_stop).and_then(|()| self.mutate_inner(intent, candidate, expected, work_stop));
        if let Err(problem) = result {
            self.fail(problem);
        }
        if work_stop() {
            self.fail(Problem::Stopped);
        }
        let first_at = self.first_at;
        let cleanup = self.cleanup_mutation(&mut || cleanup_expired_at(first_at, cleanup_expired));
        if let Err(problem) = cleanup {
            self.fail(problem);
        }
        let leaves_known = self.close_operation_leaves(cleanup_expired);
        if let Some(progress) = &mut self.mutation {
            progress.cleanup_returned(cleanup.is_ok() && leaves_known);
        }
        if !leaves_known {
            self.fail(Problem::CleanupUnknown);
        }
        if work_stop() {
            self.fail(Problem::Stopped);
        }
        self.in_flight = None;
        if let Some(problem) = self.first {
            return Err(problem);
        }
        if !self.mutation.as_ref().is_some_and(MutationProgress::success) {
            self.fail(Problem::CleanupUnknown);
            return Err(Problem::CleanupUnknown);
        }
        Ok(self.mutation.as_ref().ok_or(Problem::State)?.outcome)
    }

    fn progress(&mut self) -> Result<&mut MutationProgress> {
        self.mutation.as_mut().ok_or(Problem::State)
    }

    fn mutation_files(&self) -> Result<&MutationFiles> {
        self.mutation_files.as_ref().ok_or(Problem::State)
    }

    fn mutation_files_mut(&mut self) -> Result<&mut MutationFiles> {
        self.mutation_files.as_mut().ok_or(Problem::State)
    }

    fn mutate_inner(
        &mut self,
        intent: &[u8; format::INTENT_BYTES],
        candidate: Option<&[u8]>,
        expected: Option<&ReadWitness>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        need(
            self.lease_held() && self.originals.len() == self.retained && self.prepared.is_none(),
            Problem::State,
        )?;
        let identity = self.reserved.ok_or(Problem::State)?;
        let (prefix, _, _) =
            format::IntentPrefix::parse_frame(intent, identity).map_err(|_| Problem::Corrupt)?;
        self.mutation = Some(MutationProgress::new(prefix.operation));
        self.mutation_files = Some(MutationFiles {
            prefix,
            expected: expected.copied(),
            target: None,
            candidate: None,
            intent: None,
            candidate_ready: None,
            intent_ready: None,
            candidate_removed: false,
            candidate_cleanup_sync: false,
            intent_removed: false,
            effect_returned: None,
            effect_verified: false,
        });
        mutation_input(self.mutation_files()?, candidate, stop)?;
        let inventory = self.inventory(stop)?;
        inventory.candidate_budget(candidate.map_or(0, <[u8]>::len))?;
        let files = self.mutation_files()?;
        need(
            if files.prefix.operation == Mutation::New {
                inventory.records.len() < DESCRIPTOR_COUNT
                    && !inventory.records.contains(&files.prefix.record)
            } else {
                inventory.records.contains(&files.prefix.record)
            },
            Problem::State,
        )?;
        self.check_controls(stop)?;
        self.hold_mutation_target(stop)?;
        if let Some(bytes) = candidate {
            let name = self.mutation_files()?.prefix.fence.candidate_name();
            let index = self.arm_mutation_leaf(&name, false, stop)?;
            self.mutation_files_mut()?.candidate = Some(index);
            self.open_file_armed(index, true, true, true, stop)?;
            let original = self.write_held(index, bytes, stop)?;
            self.mutation_files_mut()?.candidate_ready = Some(original);
        }
        self.check_control_names(stop)?;
        self.progress()?.begin_intent()?;
        let intent_index = self.arm_mutation_leaf(format::INTENT_NAME, false, stop)?;
        self.mutation_files_mut()?.intent = Some(intent_index);
        self.open_file_armed(intent_index, true, true, true, stop)?;
        let intent_original = self.write_held(intent_index, intent, stop)?;
        self.mutation_files_mut()?.intent_ready = Some(intent_original);
        check(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let dir_synced = ntfs_private::sync_dir(self.file(root)?);
        if dir_synced.is_ok() {
            self.progress()?.intent_durable_returned()?;
        }
        dir_synced.map_err(|_| Problem::DurabilityUnknown)?;
        check(stop)?;
        self.target_unchanged(stop)?;
        self.check_control_names(stop)?;
        let (operation, name, candidate_name, candidate_idx, candidate_ready, target_idx) = {
            let files = self.mutation_files()?;
            (
                files.prefix.operation,
                files.prefix.record.record_name(),
                files.prefix.fence.candidate_name(),
                files.candidate,
                files.candidate_ready,
                files.target,
            )
        };
        if operation != Mutation::Delete {
            self.check_owned_leaf(
                candidate_idx.ok_or(Problem::State)?,
                &candidate_name,
                candidate_ready,
                stop,
            )?;
        }
        self.check_owned_leaf(
            intent_index,
            format::INTENT_NAME,
            Some(intent_original),
            stop,
        )?;
        check(stop)?;

        // Explicitly close leaf handles before NTFS rename/delete so no
        // STATUS_DELETE_PENDING entry lingers, then re-verify exact named keys.
        if let Some(c_idx) = candidate_idx {
            self.close(c_idx)?;
        }
        if let Some(t_idx) = target_idx {
            self.close(t_idx)?;
        }
        check(stop)?;
        if let Some(ready) = candidate_ready {
            need(
                FileKey::of(
                    self.named(root, &candidate_name, stop)?
                        .ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == ready,
                Problem::Identity,
            )?;
        }
        if let Some(expected_witness) = self.mutation_files()?.expected {
            need(
                FileKey::of(
                    self.named(root, &name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == expected_witness.file,
                Problem::Identity,
            )?;
        } else {
            need(self.named(root, &name, stop)?.is_none(), Problem::Identity)?;
        }

        let root_path = self.root_path()?.to_path_buf();
        let src_path = root_path.join(&candidate_name);
        let dst_path = root_path.join(&name);

        self.progress()?.enter_effect()?;
        let returned = match operation {
            Mutation::New => ntfs_private::atomic_publish_new(&src_path, &dst_path).map_err(native_io),
            Mutation::Replace => ntfs_private::atomic_replace(&src_path, &dst_path).map_err(native_io),
            Mutation::Delete => ntfs_private::delete_file_exact(&dst_path).map_err(native_io),
        };
        self.mutation_files_mut()?.effect_returned = Some(returned.is_ok());
        if returned.is_ok() {
            self.progress()?.applied_returned()?;
        }
        returned?;

        self.progress()?.enter_effect_sync()?;
        check(stop)?;
        let synced = ntfs_private::sync_dir(self.file(root)?);
        self.progress()?.effect_sync_returned(synced.is_ok())?;
        synced.map_err(|_| Problem::DurabilityUnknown)?;
        check(stop)
    }

    fn arm_mutation_leaf(
        &mut self,
        name: &str,
        existing: bool,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<usize> {
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        need(
            self.named(root, name, stop)?.is_some() == existing,
            Problem::Identity,
        )?;
        let path = self.path_of(root)?.join(name);
        self.arm(Some(root), name, path, false)
    }

    fn hold_mutation_target(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        let (record, expected) = {
            let files = self.mutation_files()?;
            (files.prefix.record, files.expected)
        };
        let name = record.record_name();
        if let Some(expected) = expected {
            let root_key = self
                .root
                .and_then(|index| self.originals[index].directory)
                .ok_or(Problem::State)?;
            need(root_key == expected.root, Problem::Identity)?;
            let index = self.arm_mutation_leaf(&name, true, stop)?;
            self.mutation_files_mut()?.target = Some(index);
            self.open_file_armed(index, true, false, false, stop)?;
        }
        self.target_unchanged(stop)
    }

    fn target_unchanged(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let (name, expected, target_idx, identity) = {
            let files = self.mutation_files()?;
            (
                files.prefix.record.record_name(),
                files.expected,
                files.target,
                files.prefix.identity,
            )
        };
        if let Some(expected) = expected {
            need(
                self.originals[root].directory == Some(expected.root),
                Problem::Identity,
            )?;
            if let Some(index) = target_idx.filter(|&i| {
                self.originals
                    .get(i)
                    .is_some_and(|o| o.state == OriginalState::Owned)
            }) {
                let raw = self.read_held(
                    index,
                    &name,
                    expected.file,
                    format::RECORD_PREFIX_BYTES,
                    false,
                    stop,
                )?;
                let prefix =
                    format::RecordPrefix::parse(&raw, identity).map_err(|_| Problem::Corrupt)?;
                need(
                    prefix.record == expected.record
                        && prefix.revision == expected.revision
                        && prefix.total_length().map_err(|_| Problem::Bounds)? as u64
                            == expected.file.bytes,
                    Problem::Identity,
                )
            } else {
                let current = FileKey::of(
                    self.named(root, &name, stop)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )?;
                need(current == expected.file, Problem::Identity)
            }
        } else {
            need(self.named(root, &name, stop)?.is_none(), Problem::Identity)
        }
    }

    fn check_owned_leaf(
        &self,
        index: usize,
        name: &str,
        expected: Option<FileKey>,
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<FileKey> {
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let original = self.originals.get(index).ok_or(Problem::State)?;
        need(
            original.exclusive && original.parent == Some(root) && original.name == name,
            Problem::Identity,
        )?;
        let held = self.private_leaf(index, stop)?;
        let named = FileKey::of(
            self.named(root, name, stop)?.ok_or(Problem::Identity)?,
            self.uid()?,
        )?;
        need(
            held == named && expected.is_none_or(|expected| held == expected),
            Problem::Identity,
        )?;
        Ok(held)
    }

    fn write_held(
        &mut self,
        index: usize,
        bytes: &[u8],
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<FileKey> {
        need(
            !bytes.is_empty() && bytes.len() <= format::RECORD_LIMIT,
            Problem::Bounds,
        )?;
        let name = self.originals.get(index).ok_or(Problem::State)?.name.clone();
        let fresh = self.check_owned_leaf(index, &name, None, stop)?;
        need(fresh.bytes == 0, Problem::Identity)?;
        let mut offset = 0;
        while offset < bytes.len() {
            check(stop)?;
            let end = (offset + BLOCK).min(bytes.len());
            let count = self
                .file_mut(index)?
                .write(&bytes[offset..end])
                .map_err(native_io)?;
            need(count > 0 && count <= end - offset, Problem::Native)?;
            offset += count;
            check(stop)?;
        }
        self.sync(index, stop)?;
        let after = self.check_owned_leaf(index, &name, None, stop)?;
        need(
            after.common.same_object(fresh.common) && after.bytes == bytes.len() as u64,
            Problem::Identity,
        )?;
        check(stop)?;
        need(
            self.file_mut(index)?
                .seek(SeekFrom::Start(0))
                .map_err(native_io)?
                == 0,
            Problem::Identity,
        )?;
        check(stop)?;
        let mut buffer = [0u8; BLOCK];
        let mut offset = 0;
        while offset < bytes.len() {
            check(stop)?;
            let wanted = (bytes.len() - offset).min(buffer.len());
            let count = self
                .file_mut(index)?
                .read(&mut buffer[..wanted])
                .map_err(native_io)?;
            need(
                count > 0 && count <= wanted && buffer[..count] == bytes[offset..offset + count],
                Problem::Identity,
            )?;
            offset += count;
            check(stop)?;
        }
        check(stop)?;
        let extra = self
            .file_mut(index)?
            .read(&mut buffer[..1])
            .map_err(native_io)?;
        check(stop)?;
        need(
            extra == 0 && self.check_owned_leaf(index, &name, Some(after), stop)? == after,
            Problem::Identity,
        )?;
        Ok(after)
    }

    fn verify_applied(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        self.check_control_names(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let files = self.mutation_files()?;
        need(files.effect_returned == Some(true), Problem::State)?;
        let name = files.prefix.record.record_name();
        let candidate_name = files.prefix.fence.candidate_name();
        if files.prefix.operation == Mutation::Delete {
            need(self.named(root, &name, stop)?.is_none(), Problem::Identity)?;
        } else {
            let expected = files.candidate_ready.ok_or(Problem::State)?;
            let current = FileKey::of(
                self.named(root, &name, stop)?.ok_or(Problem::Identity)?,
                self.uid()?,
            )?;
            need(
                current.common.same_object(expected.common)
                    && current.bytes == expected.bytes
                    && current.mtime == expected.mtime
                    && self.named(root, &candidate_name, stop)?.is_none(),
                Problem::Identity,
            )?;
        }
        self.check_roots(stop)?;
        self.mutation_files_mut()?.effect_verified = true;
        Ok(())
    }

    fn cleanup_mutation(&mut self, expired: &mut dyn FnMut() -> bool) -> Result<()> {
        let Some(progress) = &self.mutation else {
            return Ok(());
        };
        let effect = progress.outcome.effect;
        let durability = progress.outcome.durability;
        if effect == Effect::KnownApplied {
            if durability != Durability::Confirmed {
                return Ok(());
            }
            self.verify_applied(expired)?;
            return self.clear_intent(expired);
        }
        let files = self.mutation_files()?;
        if files.candidate.is_none()
            && files.intent.is_none()
            && files.effect_returned.is_none()
            && self
                .mutation
                .as_ref()
                .is_some_and(|progress| progress.fence == Fence::Absent)
        {
            return Ok(());
        }
        self.target_unchanged(expired)?;
        self.cleanup_candidate(expired)?;
        self.target_unchanged(expired)?;
        self.progress()?.no_effect_proved(&NoEffectProof {
            target_original_unchanged: true,
            candidate_cleanup_known: true,
        })?;
        self.clear_intent(expired)
    }

    fn cleanup_candidate(&mut self, expired: &mut dyn FnMut() -> bool) -> Result<()> {
        let (index, name, ready, removed) = {
            let files = self.mutation_files()?;
            (
                files.candidate,
                files.prefix.fence.candidate_name(),
                files.candidate_ready,
                files.candidate_removed,
            )
        };
        need(!removed, Problem::State)?;
        let root = self.root.ok_or(Problem::State)?;
        let Some(index) = index else {
            return Ok(());
        };
        if self.no_original(index)? {
            need(
                self.named(root, &name, expired)?.is_none(),
                Problem::CleanupUnknown,
            )?;
            return Ok(());
        }
        if self.originals[index].state == OriginalState::Owned {
            self.check_owned_leaf(index, &name, ready, expired)?;
            self.close(index)?;
        } else if let Some(expected) = ready {
            need(
                FileKey::of(
                    self.named(root, &name, expired)?.ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == expected,
                Problem::Identity,
            )?;
        }
        check(expired)?;
        let candidate_path = self.root_path()?.join(&name);
        let returned = ntfs_private::delete_file_exact(&candidate_path);
        if returned.is_ok() {
            self.mutation_files_mut()?.candidate_removed = true;
        }
        returned.map_err(native_io)?;
        check(expired)?;
        let synced = ntfs_private::sync_dir(self.file(root)?);
        if synced.is_ok() {
            self.mutation_files_mut()?.candidate_cleanup_sync = true;
        }
        synced.map_err(|_| Problem::DurabilityUnknown)?;
        check(expired)?;
        need(
            self.named(root, &name, expired)?.is_none(),
            Problem::CleanupUnknown,
        )?;
        self.check_roots(expired)
    }

    fn no_original(&self, index: usize) -> Result<bool> {
        let original = self.originals.get(index).ok_or(Problem::State)?;
        match original.state {
            OriginalState::Reserved | OriginalState::NoHandle if original.file.is_none() => {
                Ok(true)
            }
            OriginalState::Owned if original.file.is_some() => Ok(false),
            OriginalState::Closed if original.file.is_none() => Ok(false),
            _ => Err(Problem::CleanupUnknown),
        }
    }

    fn clear_intent(&mut self, expired: &mut dyn FnMut() -> bool) -> Result<()> {
        if self
            .mutation
            .as_ref()
            .is_some_and(|progress| progress.fence == Fence::Absent)
        {
            return Ok(());
        }
        let (index, ready, removed) = {
            let files = self.mutation_files()?;
            (files.intent, files.intent_ready, files.intent_removed)
        };
        need(!removed, Problem::State)?;
        let root = self.root.ok_or(Problem::State)?;
        let absent = match index {
            Some(index) => self.no_original(index)?,
            None => true,
        };
        if absent {
            self.check_roots(expired)?;
            need(
                self.named(root, format::INTENT_NAME, expired)?.is_none(),
                Problem::CleanupUnknown,
            )?;
            check(expired)?;
            ntfs_private::sync_dir(self.file(root)?).map_err(|_| Problem::DurabilityUnknown)?;
            check(expired)?;
            need(
                self.named(root, format::INTENT_NAME, expired)?.is_none(),
                Problem::CleanupUnknown,
            )?;
            self.progress()?.absent_intent_proved(&AbsentIntentProof {
                no_intent_original: true,
                current_absence_confirmed: true,
                directory_sync_confirmed: true,
            })?;
            return self.check_roots(expired);
        }
        let intent_idx = index.ok_or(Problem::State)?;
        if self.originals[intent_idx].state == OriginalState::Owned {
            self.check_owned_leaf(intent_idx, format::INTENT_NAME, ready, expired)?;
            self.close(intent_idx)?;
        } else if let Some(expected) = ready {
            need(
                FileKey::of(
                    self.named(root, format::INTENT_NAME, expired)?
                        .ok_or(Problem::Identity)?,
                    self.uid()?,
                )? == expected,
                Problem::Identity,
            )?;
        }
        check(expired)?;
        self.progress()?.enter_clear(true)?;
        let intent_path = self.root_path()?.join(format::INTENT_NAME);
        let returned = ntfs_private::delete_file_exact(&intent_path);
        if returned.is_ok() {
            self.mutation_files_mut()?.intent_removed = true;
        }
        returned.map_err(native_io)?;
        check(expired)?;
        let synced = ntfs_private::sync_dir(self.file(root)?);
        self.progress()?.clear_sync_returned(synced.is_ok())?;
        synced.map_err(|_| Problem::DurabilityUnknown)?;
        check(expired)?;
        need(
            self.named(root, format::INTENT_NAME, expired)?.is_none(),
            Problem::CleanupUnknown,
        )?;
        self.check_roots(expired)
    }

    fn close_operation_leaves(&mut self, expired: &mut dyn FnMut() -> bool) -> bool {
        if self.retained > self.originals.len() {
            self.close_failed = true;
            return false;
        }
        let mut known = true;
        for index in (self.retained..self.originals.len()).rev() {
            if matches!(
                self.originals[index].state,
                OriginalState::Reserved | OriginalState::NoHandle | OriginalState::Closed
            ) && self.originals[index].file.is_none()
            {
                if let Err(problem) = self.close(index) {
                    self.fail(problem);
                    known = false;
                }
                continue;
            }
            if cleanup_expired_at(self.first_at, expired) {
                self.fail(Problem::Stopped);
                known = false;
                continue;
            }
            if let Err(problem) = self.close(index) {
                self.fail(problem);
                known = false;
            }
            if cleanup_expired_at(self.first_at, expired) {
                self.fail(Problem::Stopped);
                known = false;
            }
        }
        if known && self.discard_closed_leaves().is_err() {
            known = false;
        }
        known
    }

    fn sync(&self, index: usize, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        check(stop)?;
        let is_file = self
            .originals
            .get(index)
            .ok_or(Problem::State)?
            .directory
            .is_none();
        if is_file {
            ntfs_private::sync_file(self.file(index)?).map_err(native_io)?;
        } else {
            ntfs_private::sync_dir(self.file(index)?).map_err(native_io)?;
        }
        check(stop)
    }

    fn sync_initialization(&mut self, header: bool, stop: &mut dyn FnMut() -> bool) -> Result<()> {
        check(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        let returned = ntfs_private::sync_dir(self.file(root)?);
        if returned.is_ok() {
            if header {
                self.header_sync = true;
            } else {
                self.reservation_sync = true;
            }
        }
        returned.map_err(|_| Problem::DurabilityUnknown)?;
        check(stop)
    }

    fn write_control(
        &mut self,
        name: &str,
        bytes: &[u8],
        stop: &mut dyn FnMut() -> bool,
    ) -> Result<FileKey> {
        let expected = match Name::parse(name.as_bytes())? {
            Name::Reservation => format::RESERVATION_BYTES,
            Name::Header => format::HEADER_BYTES,
            _ => return Err(Problem::State),
        };
        need(
            bytes.len() == expected && self.originals.len() == self.retained,
            Problem::State,
        )?;
        self.check_roots(stop)?;
        let root = self.root.ok_or(Problem::State)?;
        need(self.named(root, name, stop)?.is_none(), Problem::Identity)?;
        let index = self.open_file(root, name, true, true, true, stop)?;
        let after = self.write_held(index, bytes, stop)?;
        self.close(index)?;
        self.discard_closed_leaves()?;
        self.check_roots(stop)?;
        need(
            FileKey::of(
                self.named(root, name, stop)?.ok_or(Problem::Identity)?,
                self.uid()?,
            )? == after,
            Problem::Identity,
        )?;
        Ok(after)
    }

    fn close(&mut self, index: usize) -> Result<()> {
        let original = self.originals.get_mut(index).ok_or(Problem::State)?;
        match original.state {
            OriginalState::Reserved => {
                original.state = OriginalState::NoHandle;
                return Ok(());
            }
            OriginalState::NoHandle | OriginalState::Closed => return Ok(()),
            OriginalState::Owned => {}
            _ => {
                self.close_failed = true;
                return Err(Problem::CleanupUnknown);
            }
        }
        let consumed = match self.consumed.checked_add(1) {
            Some(value) => value,
            None => {
                self.close_failed = true;
                return Err(Problem::Bounds);
            }
        };
        original.state = OriginalState::Closing;
        let Some(file) = original.file.take() else {
            original.state = OriginalState::Unknown;
            self.close_failed = true;
            return Err(Problem::CleanupUnknown);
        };
        let returned = ntfs_private::close_file(ManuallyDrop::into_inner(file));
        self.consumed = consumed;
        if returned.is_err() {
            original.state = OriginalState::Unknown;
            self.close_failed = true;
            return Err(Problem::CleanupUnknown);
        }
        original.state = OriginalState::Closed;
        Ok(())
    }

    fn discard_closed_leaves(&mut self) -> Result<()> {
        need(
            !self.close_failed
                && self.retained <= self.originals.len()
                && self.originals[self.retained..].iter().all(|original| {
                    original.file.is_none()
                        && matches!(
                            original.state,
                            OriginalState::Closed | OriginalState::NoHandle
                        )
                }),
            Problem::CleanupUnknown,
        )?;
        self.originals.truncate(self.retained);
        Ok(())
    }

    pub(crate) fn release(&mut self, expired: &mut dyn FnMut() -> bool) -> bool {
        if self.retired {
            return self.settled();
        }
        self.prepared = None;
        if self.in_flight.is_some() {
            self.fail(Problem::CleanupUnknown);
        }
        for index in (0..self.originals.len()).rev() {
            if matches!(
                self.originals[index].state,
                OriginalState::Reserved | OriginalState::NoHandle | OriginalState::Closed
            ) && self.originals[index].file.is_none()
            {
                if let Err(problem) = self.close(index) {
                    self.fail(problem);
                }
                continue;
            }
            if cleanup_expired_at(self.first_at, expired) {
                self.fail(Problem::Stopped);
                continue;
            }
            if let Err(problem) = self.close(index) {
                self.fail(problem);
            }
            if cleanup_expired_at(self.first_at, expired) {
                self.fail(Problem::Stopped);
            }
        }
        self.retired = true;
        if self.settled() {
            self.lock_held = false;
        }
        self.settled()
    }
}

fn mutation_input(
    files: &MutationFiles,
    candidate: Option<&[u8]>,
    stop: &mut dyn FnMut() -> bool,
) -> Result<()> {
    check(stop)?;
    let prefix = &files.prefix;
    need(
        files.expected.map(|expected| expected.revision) == prefix.expected
            && files
                .expected
                .is_none_or(|expected| expected.record == prefix.record),
        Problem::Identity,
    )?;
    if prefix.operation == Mutation::Delete {
        return need(candidate.is_none(), Problem::Identity);
    }
    let candidate = candidate.ok_or(Problem::Identity)?;
    need(
        candidate.len() == prefix.candidate_length && candidate.len() <= format::RECORD_LIMIT,
        Problem::Bounds,
    )?;
    let record = format::RecordPrefix::parse(
        candidate
            .get(..format::RECORD_PREFIX_BYTES)
            .ok_or(Problem::Corrupt)?,
        prefix.identity,
    )
    .map_err(|_| Problem::Corrupt)?;
    need(
        record.record == prefix.record
            && Some(record.revision) == prefix.proposed
            && record.total_length().map_err(|_| Problem::Bounds)? == candidate.len(),
        Problem::Identity,
    )?;
    let mut digest = Sha256::new();
    for block in candidate.chunks(BLOCK) {
        check(stop)?;
        digest.update(block);
    }
    need(
        <[u8; 32]>::from(digest.finalize()) == prefix.candidate_digest,
        Problem::Identity,
    )?;
    check(stop)
}

fn apple_key_roster_count(
    expected: &[ReadWitness],
    added: Option<&ReadWitness>,
) -> Result<usize> {
    let count = expected
        .len()
        .checked_add(usize::from(added.is_some()))
        .filter(|count| *count <= DESCRIPTOR_COUNT)
        .ok_or(Problem::Bounds)?;
    need(
        expected.iter().enumerate().all(|(index, witness)| {
            expected[..index]
                .iter()
                .all(|prior| prior.record != witness.record)
        }) && added.is_none_or(|new| expected.iter().all(|prior| prior.record != new.record)),
        Problem::Identity,
    )?;
    Ok(count)
}

fn apple_key_inventory_file(
    expected: &[ReadWitness],
    added: Option<&ReadWitness>,
    record: Id,
    root: DirectoryKey,
    file: FileKey,
) -> bool {
    expected
        .iter()
        .chain(added.into_iter())
        .any(|witness| witness.record == record && witness.root == root && witness.file == file)
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn windows_location_validates_local_drive_and_rejects_unc_or_traversal() {
        assert!(Location::application_data(Path::new(
            r"C:\Users\alice\AppData\Local\dev.mobile-release-kit.desktop"
        ))
        .is_ok());
        assert!(Location::application_data(Path::new(
            r"\\server\share\dev.mobile-release-kit.desktop"
        ))
        .is_err());
        assert!(Location::application_data(Path::new(
            r"C:\Users\..\dev.mobile-release-kit.desktop"
        ))
        .is_err());
        assert!(Location::application_data(Path::new(r"C:\Users\alice\wrong")).is_err());
        assert!(Location::application_data(Path::new("dev.mobile-release-kit.desktop")).is_err());
    }

    #[test]
    fn windows_book_first_failure_and_release_semantics() {
        let mut book = StoreBook::new();
        let before = book.retained_bytes().unwrap();
        assert!(before >= std::mem::size_of::<StoreBook>());
        assert!(book.operation_quiescent() && book.not_started() && !book.settled());
        book.fail(Problem::Native);
        let first = book.problem_at().unwrap();
        book.fail(Problem::Stopped);
        assert_eq!(book.problem_at(), Some(first));
        assert_eq!(book.problem(), Some(Problem::Native));
        assert!(book
            .reserve_prepared_identity(&mut || panic!("failure must refuse before work"))
            .is_err());
        assert!(book.release(&mut || false));
        assert!(book.settled());
        assert_eq!(book.problem_at(), Some(first));
    }
}
