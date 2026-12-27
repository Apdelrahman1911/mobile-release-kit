//! Original read-only source custody. Platform credential/project adapters
//! are separate; no pathname is renderer authority.
//! The operation retains SourceBook outside its worker. A panic/uncertain close
//! therefore cannot erase its original acquisition facts or authorize a retry.
use std::{path::{Path, PathBuf}, sync::Arc};
use crate::{asset_commands::{ProjectPathField, Reason}, credential_format::FileKind};

pub(crate) const PATH_LIMIT: usize = 4096;
const COMPONENT_LIMIT: usize = 128;
pub(crate) const DESCRIPTOR_LIMIT: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryIdentity { dev: u64, ino: u64, mode: u32, uid: u32, gid: u32 }
impl DirectoryIdentity {
    /// Native service placement checks compare the actual selected directory,
    /// not its spelling (macOS firmlinks/case aliases can name the same inode).
    pub(crate) fn service_identity(self) -> (u64, u64) { (self.dev, self.ino) }
    // Only a private store's actual held Linux/macOS directory observation calls
    // this bridge. It is not renderer input, a synthetic source or write lease.
    #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    pub(crate) fn vault_original(dev: u64, ino: u64, mode: u32, uid: u32, gid: u32) -> Self {
        Self { dev, ino, mode, uid, gid }
    }
    #[cfg(test)]
    pub(crate) fn synthetic_evidence_identity() -> Self {
        // Predicate DATA only: no path is opened and no native proof is issued.
        Self { dev: 1, ino: 2, mode: 0o40700, uid: 123, gid: 123 }
    }
    pub(crate) fn same_object(self, other: Self) -> bool { self.dev == other.dev && self.ino == other.ino }
    pub(crate) fn preflight_identity(self) -> crate::offline_preflight_protocol::RootIdentity {
        // Projection of the actual registered native directory, never a path
        // hint, evidence test identity or descriptor/cleanup permission.
        crate::offline_preflight_protocol::RootIdentity {
            device: self.dev.to_string(), inode: self.ino.to_string(), mode: self.mode, uid: self.uid, gid: self.gid,
        }
    }
    pub(crate) fn evidence_identity(self) -> crate::candidate_evidence_protocol::RootIdentity {
        crate::candidate_evidence_protocol::RootIdentity {
            device: self.dev.to_string(), inode: self.ino.to_string(), mode: self.mode, uid: self.uid, gid: self.gid,
        }
    }
    pub(crate) fn workflow_identity(self) -> crate::github_workflow_edit_protocol::RegisteredIdentity {
        // This closed private authority DTO is not the test-only projection.
        // Preserve full st_mode and both ownership fields, with lossless u64s.
        crate::github_workflow_edit_protocol::RegisteredIdentity {
            device: self.dev.to_string(), inode: self.ino.to_string(), mode: self.mode, uid: self.uid, gid: self.gid,
        }
    }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(crate) fn fixture_value(self) -> serde_json::Value {
        serde_json::json!({"device":self.dev.to_string(),"inode":self.ino.to_string(),"mode":self.mode,"owner":self.uid})
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity { common: DirectoryIdentity, nlink: u64, size: u64, mtime: (i64, i64), ctime: (i64, i64) }
/// A completed native selection, not a continuing directory lease or write
/// authority. Windows keeps its full native ID; it never invents POSIX facts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectIdentity {
    Posix(DirectoryIdentity),
    Windows { volume: u64, file_id: [u8; 16] },
}
impl ProjectIdentity {
    pub(crate) fn posix(self) -> Result<DirectoryIdentity, Reason> {
        match self { Self::Posix(identity) => Ok(identity), Self::Windows { .. } => Err(Reason::UnsupportedPlatform) }
    }
    pub(crate) fn service_identity(self) -> (u64, u64) {
        match self {
            Self::Posix(identity) => identity.service_identity(),
            Self::Windows { volume, file_id } => {
                let mut low = [0u8; 8];
                low.copy_from_slice(&file_id[..8]);
                let mut high = [0u8; 8];
                high.copy_from_slice(&file_id[8..16]);
                let lo = u64::from_le_bytes(low);
                let hi = u64::from_le_bytes(high);
                let mixed = lo ^ hi.rotate_left(13);
                (volume, if mixed == 0 && file_id != [0u8; 16] { 1 } else { mixed })
            }
        }
    }
    pub(crate) fn binding_bytes(self) -> Result<Vec<u8>, Reason> {
        match self {
            Self::Posix(identity) => serde_json::to_vec(&identity.preflight_identity()).map_err(|_| Reason::InvalidRequest),
            Self::Windows { volume, file_id } => {
                let mut hex = String::with_capacity(32);
                for byte in file_id {
                    use std::fmt::Write;
                    let _ = write!(&mut hex, "{byte:02x}");
                }
                serde_json::to_vec(&serde_json::json!({
                    "volume": volume.to_string(),
                    "fileId": hex,
                })).map_err(|_| Reason::InvalidRequest)
            }
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RegisteredRoot { pub(crate) path: PathBuf, pub(crate) identity: ProjectIdentity }

/// Point-in-time result of the SAME native SourceBook. It is not a continuing
/// ancestry lease. The private-store owner must match the existing parent and
/// expected Missing/Existing application directory before its first write.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) struct ApplicationDirectoryExclusion {
    path: PathBuf, projects: Vec<RegisteredRoot>, parent: DirectoryIdentity,
    existing: Option<DirectoryIdentity>,
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) type ApplicationDirectoryFields = (u64, u64, u32, u32, u32);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl ApplicationDirectoryExclusion {
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        let mut bytes = std::mem::size_of::<Self>().checked_add(self.path.capacity())?
            .checked_add(self.projects.capacity().checked_mul(std::mem::size_of::<RegisteredRoot>())?)?;
        for project in &self.projects { bytes = bytes.checked_add(project.path.capacity())?; }
        Some(bytes)
    }
    pub(crate) fn matches(&self, path: &Path, projects: &[RegisteredRoot]) -> bool {
        self.path == path && self.projects == projects
    }
    pub(crate) fn store_expectation(&self, path: &Path, projects: &[RegisteredRoot])
        -> Result<(ApplicationDirectoryFields, Option<ApplicationDirectoryFields>), Reason> {
        if !self.matches(path, projects) { return Err(Reason::ExclusionUnconfirmed); }
        // Complete native metadata across the source/store module boundary.
        // Neither subsystem imports the other's executable ownership graph.
        let project = |id: DirectoryIdentity| (id.dev, id.ino, id.mode, id.uid, id.gid);
        Ok((project(self.parent), self.existing.map(project)))
    }
}

/// Produced only by a completed original project-directory roster probe. When
/// the vault does not exist yet, its owner must additionally compare these
/// roots with its held existing ancestors before creating either private edge.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
pub(crate) struct VaultAbsentExclusion { project_roots: Vec<DirectoryIdentity> }
#[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
impl VaultAbsentExclusion { pub(crate) fn roots(&self) -> &[DirectoryIdentity] { &self.project_roots } }

/// Test-only registration from an actually held fixture directory. This is not
/// a ProjectProbe or a picker/asset qualification, and no synthetic identity is
/// accepted. The caller retains this original directory through native joins.
#[cfg(all(test, debug_assertions, feature = "development-runtime", not(feature = "desktop-shell"),
    any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))))]
pub(crate) fn offline_fixture_root(held: &std::fs::File, path: &Path) -> Result<RegisteredRoot, Reason> {
    use std::os::unix::fs::MetadataExt;
    let actual = held.metadata().map_err(|_| Reason::SourceRefused)?;
    let named = std::fs::symlink_metadata(path).map_err(|_| Reason::SourceRefused)?;
    if !path.is_absolute() || !actual.is_dir() || !named.is_dir() || actual.uid() == 0 || actual.mode() & 0o7777 != 0o700
        || (actual.dev(), actual.ino(), actual.mode(), actual.uid(), actual.gid())
            != (named.dev(), named.ino(), named.mode(), named.uid(), named.gid()) {
        return Err(Reason::SourceRefused);
    }
    Ok(RegisteredRoot { path: path.to_path_buf(), identity: ProjectIdentity::Posix(DirectoryIdentity {
        dev: actual.dev(), ino: actual.ino(), mode: actual.mode(), uid: actual.uid(), gid: actual.gid(),
    }) })
}

// Native-only metadata hint. Not serialized, hashed into an ID, or a capability
// to recapture bytes. Every later registration probe must match fresh originals.
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
#[derive(Clone, PartialEq, Eq)]
struct OriginAlias { name: Vec<u8>, target: Vec<u8>, identity: FileIdentity }
pub(crate) struct PosixOriginWitness { path: PathBuf, ancestry: Vec<DirectoryIdentity>, leaf: FileIdentity,
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    alias: Option<OriginAlias>,
}
#[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
pub(crate) type OriginWitness = PosixOriginWitness;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
pub(crate) type OriginWitness = mrk_windows_installed_native::CredentialOrigin;
pub(crate) struct CapturedSource { pub(crate) bytes: Vec<u8>, pub(crate) origin: Arc<OriginWitness> }
// A separate public-image purpose, not a credential Kind or vault record. These
// values are native-only and deliberately have no Clone/Serialize implementation.
// Every descriptor has already passed its original terminal comparison/close
// before a batch can leave capture_public_images.
pub(crate) const PUBLIC_IMAGE_FILES: usize = 10;
pub(crate) const PUBLIC_IMAGE_FILE_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const PUBLIC_IMAGE_BATCH_BYTES: usize = 24 * 1024 * 1024;
pub(crate) struct CapturedPublicImage {
    pub(crate) item_id: String, pub(crate) display_name: String, pub(crate) bytes: Vec<u8>, pub(crate) sha256: String,
    origin: PosixOriginWitness,
}
impl CapturedPublicImage {
    // Private native-to-core exclusion DATA only. A target which aliases this
    // original object must not be replaced even via an alternate mount path.
    // These identifiers never enter a renderer DTO, log or public evidence.
    pub(crate) fn source_object(&self) -> (u64, u64) { (self.origin.leaf.common.dev, self.origin.leaf.common.ino) }
}
pub(crate) struct CapturedPublicImageBatch {
    pub(crate) images: Vec<CapturedPublicImage>, pub(crate) protected_sources: Vec<String>,
}
impl CapturedPublicImageBatch {
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        let mut bytes = std::mem::size_of::<Self>()
            .checked_add(self.images.capacity().checked_mul(std::mem::size_of::<CapturedPublicImage>())?)?
            .checked_add(self.protected_sources.capacity().checked_mul(std::mem::size_of::<String>())?)?;
        for image in &self.images {
            bytes = bytes.checked_add(image.item_id.capacity())?.checked_add(image.display_name.capacity())?
                .checked_add(image.bytes.capacity())?.checked_add(image.sha256.capacity())?
                .checked_add(image.origin.path.capacity())?
                .checked_add(image.origin.ancestry.capacity().checked_mul(std::mem::size_of::<DirectoryIdentity>())?)?;
            #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if let Some(alias) = &image.origin.alias {
                bytes = bytes.checked_add(alias.name.capacity())?.checked_add(alias.target.capacity())?;
            }
        }
        for path in &self.protected_sources { bytes = bytes.checked_add(path.capacity())?; }
        Some(bytes)
    }
}
#[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"))))]
impl OriginWitness {
    // Pure retained DATA accounting; this neither reopens nor qualifies a path.
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        let bytes = std::mem::size_of::<Self>().checked_add(self.path.capacity())?
            .checked_add(self.ancestry.capacity().checked_mul(std::mem::size_of::<DirectoryIdentity>())?)?;
        #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
        let bytes = match &self.alias { Some(alias) => bytes.checked_add(alias.name.capacity())?.checked_add(alias.target.capacity())?, None => bytes };
        Some(bytes)
    }
}
#[cfg(all(test, any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"),
    all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))))]
impl CapturedSource {
    pub(crate) fn memory_data(bytes: Vec<u8>) -> Self {
        // Inert census DATA, not source-custody/identity or native test evidence.
        let common = DirectoryIdentity { dev: 1, ino: 2, mode: 0o100600, uid: 123, gid: 123 };
        Self { bytes, origin: Arc::new(OriginWitness { path: "/inert/census".into(), ancestry: Vec::new(),
            leaf: FileIdentity { common, nlink: 1, size: 0, mtime: (0, 0), ctime: (0, 0) },
            #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
            alias: None,
        }) }
    }
}
#[cfg(all(test, target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
impl CapturedSource {
    pub(crate) fn memory_data(bytes: Vec<u8>) -> Self {
        Self { bytes, origin: Arc::new(mrk_windows_installed_native::CredentialOrigin::inert_census_data()) }
    }
}
pub(crate) struct ProjectProbe {
    path: PathBuf, identity: ProjectIdentity,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    application_exclusion: Option<RegisteredRoot>,
}
impl ProjectProbe {
    pub(crate) fn path(&self) -> &Path { &self.path }
    pub(crate) fn identity(&self) -> ProjectIdentity { self.identity }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn excludes_application(&self, current: Option<&RegisteredRoot>) -> bool {
        self.application_exclusion.as_ref() == current
    }
}
// Metadata-only, point-in-time descendant proof. No native absolute path,
// payload, source witness or reusable file/write authority reaches the DTO.
/// Metadata from one actually settled picker probe, not a retained FD/snapshot.
pub(crate) struct ArtifactProbe {
    pub(crate) path: PathBuf, pub(crate) label: String,
    pub(crate) kind: crate::artifact_inspection_protocol::Kind,
    pub(crate) identity: crate::artifact_inspection_protocol::OriginalIdentity,
}
pub(crate) struct ProjectPathProbe { relative_path: String }
impl ProjectPathProbe { pub(crate) fn into_relative_path(self) -> String { self.relative_path } }

#[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"),
    not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
#[derive(Default)]
pub(crate) struct InstalledCaptureCheckpoint {
    reached: std::sync::atomic::AtomicBool, released: std::sync::atomic::AtomicBool,
}
#[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"),
    not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
impl InstalledCaptureCheckpoint {
    pub(crate) fn reached(&self) -> bool { self.reached.load(std::sync::atomic::Ordering::SeqCst) }
    pub(crate) fn release(&self) -> bool { !self.released.swap(true, std::sync::atomic::Ordering::SeqCst) }
    fn wait(&self, stop: &mut dyn FnMut() -> bool) {
        self.reached.store(true, std::sync::atomic::Ordering::SeqCst);
        while !self.released.load(std::sync::atomic::Ordering::SeqCst) && !stop() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}
#[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"),
    not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InstalledSourceFacts {
    pub(crate) begun: bool, pub(crate) originals: usize, pub(crate) closes: usize, pub(crate) no_handle: usize,
    pub(crate) reads: u32, pub(crate) eof: bool, pub(crate) bytes: usize,
    pub(crate) terminal_checked: bool, pub(crate) terminal_matched: bool, pub(crate) settled: bool,
}

pub(crate) fn material_limit(kind: FileKind) -> usize {
    match kind { FileKind::GoogleServiceAccount => 16 * 1024, FileKind::AndroidKeystore | FileKind::AppleP12 => 32 * 1024 * 1024,
        FileKind::AndroidFirebase | FileKind::IosFirebase | FileKind::AppleProfile | FileKind::AscP8 => 4 * 1024 * 1024 }
}
fn private_file(mode: u32) -> bool { mode & 0o077 == 0 }
fn roster_limit(counts: impl IntoIterator<Item = usize>, leaf: usize) -> Result<usize, Reason> {
    let mut total = 1usize.checked_add(leaf).ok_or(Reason::Capacity)?;
    for count in counts { total = total.checked_add(count).ok_or(Reason::Capacity)?; }
    if total > DESCRIPTOR_LIMIT { return Err(Reason::Capacity); } Ok(total)
}

// Pure image limits/naming and leaf policy shared by the two POSIX adapters.
// Private and public leaf permissions are intentionally not interchangeable.
// The credential entry always selects Private; only the closed image entry
// can select PublicImage, and both still require an actual regular file.
#[derive(Clone, Copy)]
enum LeafPolicy { Private, PublicImage, Artifact, SavedConfiguration }
impl LeafPolicy {
    fn permits(self, identity: FileIdentity) -> bool {
        match self {
            Self::Private => private_file(identity.common.mode),
            // Refuse hardlinks. The separately retained original dev/ino
            // excludes mount aliases from later target replacement too.
            // Read permission is checked by the original read-only open;
            // ordinary public 0644/0664 files need not be credential-private.
            Self::PublicImage | Self::Artifact | Self::SavedConfiguration => identity.nlink == 1 && identity.common.mode & 0o7000 == 0,
        }
    }
}
fn public_image_display_name(name: &[u8], ordinal: usize) -> Result<String, Reason> {
    let extension = name.rsplit(|byte| *byte == b'.').next().ok_or(Reason::UnsupportedFormat)?;
    let format = if extension.eq_ignore_ascii_case(b"png") { "png" }
        else if extension.eq_ignore_ascii_case(b"jpg") || extension.eq_ignore_ascii_case(b"jpeg") { "jpg" }
        else { return Err(Reason::UnsupportedFormat); };
    if !name.contains(&b'.') { return Err(Reason::UnsupportedFormat); }
    // Display DATA, not a destination. Core derives portable target names
    // and shows any rename before Apply. No absolute source spelling leaks.
    if let Ok(name) = std::str::from_utf8(name) {
        if !name.is_empty() && name.len() <= 255 && !name.contains(['/', '\\'])
            && !name.chars().any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
            return Ok(name.to_owned());
        }
    }
    Ok(format!("selected-image-{:02}.{format}", ordinal + 1))
}
fn public_image_size(total: usize, size: u64) -> Result<(usize, usize), Reason> {
    let size = usize::try_from(size).map_err(|_| Reason::MaterialLimit)?;
    let total = total.checked_add(size).ok_or(Reason::MaterialLimit)?;
    if size == 0 || size > PUBLIC_IMAGE_FILE_BYTES || total > PUBLIC_IMAGE_BATCH_BYTES { return Err(Reason::MaterialLimit); }
    Ok((size, total))
}
fn public_image_token(stop: &mut dyn FnMut() -> bool) -> Result<String, Reason> {
    if stop() { return Err(Reason::UserCancelled); }
    let mut bytes = [0u8; 16]; getrandom::fill(&mut bytes).map_err(|_| Reason::SourceRefused)?;
    if stop() { return Err(Reason::UserCancelled); }
    let mut token = String::new(); token.try_reserve_exact(32).map_err(|_| Reason::Capacity)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes { token.push(char::from(HEX[usize::from(byte >> 4)])); token.push(char::from(HEX[usize::from(byte & 15)])); }
    Ok(token)
}
fn public_protected_source(path: &Path, root: &RegisteredRoot, root_depth: usize,
    ancestry: &[DirectoryIdentity], root_id: DirectoryIdentity) -> Result<Option<String>, Reason> {
    let physical = ancestry.iter().position(|identity| identity.same_object(root_id));
    let lexical = path.strip_prefix(&root.path).ok();
    match (physical, lexical) {
        (None, None) => Ok(None),
        (Some(depth), Some(relative)) if depth == root_depth => {
            let relative = relative.to_str().filter(|value| !value.is_empty() && value.len() <= PATH_LIMIT
                && !value.contains('\\') && !value.chars().any(char::is_control)
                && value.split('/').all(|part| !matches!(part, "" | "." | "..")))
                .ok_or(Reason::SourceRefused)?;
            Ok(Some(relative.to_owned()))
        },
        // Bind-mount/ancestry aliases cannot hide an original project file
        // from the core's preserve-source roster. Refuse rather than guess.
        _ => Err(Reason::SourceRefused),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
mod linux {
    use super::*;
    use std::{os::{fd::OwnedFd, unix::ffi::OsStrExt}, ffi::OsStr};
    use nix::{fcntl::{self, AtFlags, OFlag}, sys::{stat::{self, FileStat, Mode, SFlag}, statfs}, unistd};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum OriginalState { Reserved, Acquiring, Owned, NoHandle, Closing, Closed, Unknown }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Identity { Directory(DirectoryIdentity), File(FileIdentity) }
    // Observation only. These cells neither own descriptors nor influence the
    // production custody state. Fixed counters are recorded at the real calls.
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
    #[derive(Default)]
    struct FixtureTrace { sequence: std::cell::Cell<u32>, failed: std::cell::Cell<bool>, reads: std::cell::Cell<u32>, eof: std::cell::Cell<Option<(u32, usize)>> }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
    impl FixtureTrace {
        fn next(&self) -> u32 {
            let next = self.sequence.get().checked_add(1).filter(|n| *n <= 8192);
            match next { Some(n) => { self.sequence.set(n); n }, None => { self.failed.set(true); 0 } }
        }
    }
    macro_rules! fixture_mark {
        ($book:expr, $index:expr, $event:expr) => {
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
            { $book.slots[$index].trace[$event].set($book.trace.next()); }
        };
    }
    struct Descriptor {
        state: OriginalState, fd: Option<OwnedFd>, parent: Option<usize>, name: Vec<u8>, identity: Option<Identity>,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
        trace: [std::cell::Cell<u32>; 7],
    }
    struct LeafProbe { parent: usize, name: Vec<u8>, identity: FileIdentity }

    pub(crate) struct SourceBook {
        slots: Vec<Descriptor>, probes: Vec<LeafProbe>, begun: bool, terminal: bool,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
        trace: FixtureTrace,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
        installed: InstalledSourceFacts,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
        installed_checkpoint: Option<Arc<InstalledCaptureCheckpoint>>,
    }
    impl SourceBook {
        pub(crate) fn new() -> Self { Self { slots: Vec::new(), probes: Vec::new(), begun: false, terminal: false,
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
            trace: FixtureTrace::default(),
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
            installed: InstalledSourceFacts::default(),
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
            installed_checkpoint: None,
        } }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
        pub(crate) fn installed_checkpoint(&mut self, checkpoint: Arc<InstalledCaptureCheckpoint>) -> bool {
            if self.begun || self.installed_checkpoint.is_some() { return false; }
            self.installed_checkpoint = Some(checkpoint); true
        }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
        pub(crate) fn installed_facts(&self) -> InstalledSourceFacts {
            // Closed states are written only by the one consuming close. A
            // failed/no-handle acquisition is distinct, never counted a close.
            InstalledSourceFacts { begun: self.begun, originals: self.slots.len(),
                closes: self.slots.iter().filter(|slot| slot.state == OriginalState::Closed && slot.fd.is_none()).count(),
                no_handle: self.slots.iter().filter(|slot| slot.state == OriginalState::NoHandle && slot.fd.is_none()).count(),
                settled: self.not_started() || self.settled(), ..self.installed }
        }
        pub(crate) fn settled(&self) -> bool {
            self.terminal && self.slots.iter().all(|slot| matches!(slot.state, OriginalState::Closed | OriginalState::NoHandle) && slot.fd.is_none())
        }
        pub(crate) fn not_started(&self) -> bool { !self.begun && self.slots.is_empty() }
        // Heap backing only; the census separately includes this fixed book,
        // mutex and Arc cells. settled()/not_started() NEVER imply zero capacity.
        pub(crate) fn retained_bytes(&self) -> Option<usize> {
            let slots = self.slots.capacity().checked_mul(std::mem::size_of::<Descriptor>())?;
            let probes = self.probes.capacity().checked_mul(std::mem::size_of::<LeafProbe>())?;
            let mut bytes = slots.checked_add(probes)?;
            for slot in &self.slots { bytes = bytes.checked_add(slot.name.capacity())?; }
            for probe in &self.probes { bytes = bytes.checked_add(probe.name.capacity())?; }
            Some(bytes)
        }
        #[cfg(test)]
        pub(crate) fn unstarted_backing_data() -> Self {
            // Model the capacity retained if the second reservation refuses.
            // No original descriptor, native call or settlement is fabricated.
            let mut book = Self::new(); book.slots.try_reserve_exact(4).unwrap(); book
        }
        fn begin(&mut self, capacity: usize, probes: usize) -> Result<(), Reason> {
            if self.begun || !self.slots.is_empty() { return Err(Reason::CleanupUnknown); }
            if capacity > DESCRIPTOR_LIMIT || probes > 32 { return Err(Reason::Capacity); }
            self.slots.try_reserve_exact(capacity).map_err(|_| Reason::Capacity)?;
            self.probes.try_reserve_exact(probes).map_err(|_| Reason::Capacity)?;
            self.begun = true; Ok(())
        }
        fn reserve(&mut self, parent: Option<usize>, name: &[u8]) -> Result<usize, Reason> {
            if self.slots.len() >= self.slots.capacity() || self.slots.len() >= DESCRIPTOR_LIMIT { return Err(Reason::Capacity); }
            let name = copy_bytes(name)?;
            let index = self.slots.len();
            self.slots.push(Descriptor { state: OriginalState::Reserved, fd: None, parent, name, identity: None,
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
                trace: std::array::from_fn(|_| std::cell::Cell::new(0)),
            });
            fixture_mark!(self, index, 0);
            Ok(index)
        }
        fn fd(&self, index: usize) -> Result<&OwnedFd, Reason> { self.slots.get(index).and_then(|slot| slot.fd.as_ref()).ok_or(Reason::CleanupUnknown) }
        fn directory(&self, index: usize) -> Result<DirectoryIdentity, Reason> {
            match self.slots.get(index).and_then(|slot| slot.identity) { Some(Identity::Directory(id)) => Ok(id), _ => Err(Reason::SourceRefused) }
        }
        fn adopt(&mut self, index: usize, result: nix::Result<OwnedFd>) -> Result<(), Reason> {
            match result {
                Ok(fd) => { self.slots[index].fd = Some(fd); self.slots[index].state = OriginalState::Owned;
                    fixture_mark!(self, index, 2); Ok(()) }
                Err(_) => { self.slots[index].state = OriginalState::NoHandle; Err(Reason::SourceRefused) }
            }
        }
        fn root(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<usize, Reason> {
            checkpoint(stop)?;
            let index = self.reserve(None, b"/")?;
            let before = stat::stat(Path::new("/")).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            let before = directory_identity(&before)?;
            self.slots[index].state = OriginalState::Acquiring;
            fixture_mark!(self, index, 1);
            let result = fcntl::open(Path::new("/"), directory_flags(), Mode::empty());
            self.adopt(index, result)?; // Adopt before observing late STOP.
            checkpoint(stop)?;
            filesystem(self.fd(index)?, stop)?;
            let opened = stat::fstat(self.fd(index)?).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            let after = stat::stat(Path::new("/")).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            if before != directory_identity(&opened)? || before != directory_identity(&after)? { return Err(Reason::SourceChanged); }
            self.slots[index].identity = Some(Identity::Directory(before));
            fixture_mark!(self, index, 3); Ok(index)
        }
        fn child(&mut self, parent: usize, name: &[u8], file: bool, stop: &mut dyn FnMut() -> bool) -> Result<usize, Reason> {
            self.child_policy(parent, name, file, LeafPolicy::Private, stop)
        }
        fn child_policy(&mut self, parent: usize, name: &[u8], file: bool, policy: LeafPolicy, stop: &mut dyn FnMut() -> bool) -> Result<usize, Reason> {
            checkpoint(stop)?;
            let index = self.reserve(Some(parent), name)?;
            let before = stat::fstatat(self.fd(parent)?, OsStr::from_bytes(name), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            let expected = if file { Identity::File(file_identity(&before)?) } else { Identity::Directory(directory_identity(&before)?) };
            if let Identity::File(identity) = expected { if !policy.permits(identity) { return Err(Reason::SourceRefused); } }
            self.slots[index].state = OriginalState::Acquiring;
            fixture_mark!(self, index, 1);
            let flags = if file { OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK } else { directory_flags() };
            let result = fcntl::openat(self.fd(parent)?, OsStr::from_bytes(name), flags, Mode::empty());
            self.adopt(index, result)?;
            checkpoint(stop)?;
            filesystem(self.fd(index)?, stop)?;
            let opened = stat::fstat(self.fd(index)?).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            let after = stat::fstatat(self.fd(parent)?, OsStr::from_bytes(name), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            if identity(&opened, file)? != expected || identity(&after, file)? != expected { return Err(Reason::SourceChanged); }
            self.slots[index].identity = Some(expected);
            fixture_mark!(self, index, 3); Ok(index)
        }
        fn chain(&mut self, components: &[&[u8]], stop: &mut dyn FnMut() -> bool) -> Result<Vec<usize>, Reason> {
            let mut indices = Vec::new(); indices.try_reserve_exact(components.len() + 1).map_err(|_| Reason::Capacity)?;
            indices.push(0);
            let mut parent = 0;
            for component in components { parent = self.child(parent, component, false, stop)?; indices.push(parent); }
            Ok(indices)
        }
        fn terminal_check(&self, stop: &mut dyn FnMut() -> bool) -> Result<(), Reason> {
            for probe in self.probes.iter().rev() {
                checkpoint(stop)?;
                let metadata = stat::fstatat(self.fd(probe.parent)?, OsStr::from_bytes(&probe.name), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::SourceChanged)?;
                checkpoint(stop)?;
                if file_identity(&metadata)? != probe.identity { return Err(Reason::SourceChanged); }
            }
            for (index, slot) in self.slots.iter().enumerate().rev() {
                checkpoint(stop)?;
                let expected = slot.identity.ok_or(Reason::SourceChanged)?;
                filesystem(self.fd(index)?, stop)?;
                let metadata = stat::fstat(self.fd(index)?).map_err(|_| Reason::SourceChanged)?;
                checkpoint(stop)?;
                let file = matches!(expected, Identity::File(_));
                if identity(&metadata, file)? != expected { return Err(Reason::SourceChanged); }
                let entry = if let Some(parent) = slot.parent {
                    stat::fstatat(self.fd(parent)?, OsStr::from_bytes(&slot.name), AtFlags::AT_SYMLINK_NOFOLLOW)
                } else { stat::stat(Path::new("/")) }.map_err(|_| Reason::SourceChanged)?;
                checkpoint(stop)?;
                if identity(&entry, file)? != expected { return Err(Reason::SourceChanged); }
                fixture_mark!(self, index, 4);
            }
            Ok(())
        }
        fn close_all(&mut self) -> bool { self.close_all_observing(&mut |_| {}) }
        /// Cleanup-only for the host's retained startup probe. This never
        /// retries a consumed/unknown descriptor or renews an admission.
        pub(crate) fn retire_application_probe(&mut self) -> bool {
            self.not_started() || self.settled() || self.close_all()
        }
        fn close_all_observing(&mut self, failed: &mut dyn FnMut(Reason)) -> bool {
            let mut known = true;
            for slot in self.slots.iter_mut().rev() {
                match slot.state {
                    OriginalState::Reserved => { slot.state = OriginalState::NoHandle; }
                    OriginalState::NoHandle | OriginalState::Closed => {},
                    OriginalState::Owned => {
                        // Retire the stored OwnedFd before the consuming call.
                        // Never retry even EINTR or reconstruct a numeric fd.
                        slot.state = OriginalState::Closing;
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
                        slot.trace[5].set(self.trace.next());
                        match slot.fd.take() {
                            Some(fd) => match unistd::close(fd) {
                                Ok(()) => {
                                    slot.state = OriginalState::Closed;
                                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
                                    slot.trace[6].set(self.trace.next());
                                },
                                Err(_) => { slot.state = OriginalState::Unknown; known = false; failed(Reason::CleanupUnknown); }
                            },
                            None => { slot.state = OriginalState::Unknown; known = false; failed(Reason::CleanupUnknown); }
                        }
                    }
                    OriginalState::Acquiring | OriginalState::Closing | OriginalState::Unknown => { known = false; failed(Reason::CleanupUnknown); }
                }
            }
            self.terminal = true;
            known && self.settled()
        }
        fn finish<T>(&mut self, result: Result<T, Reason>, stop: &mut dyn FnMut() -> bool) -> Result<T, Reason> {
            let result = result.and_then(|value| {
                let terminal = self.terminal_check(stop);
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
                { self.installed.terminal_checked = true; self.installed.terminal_matched = terminal.is_ok(); }
                terminal?; Ok(value)
            });
            // Independent original closes run despite another close's failure.
            if !self.close_all() { return Err(Reason::CleanupUnknown); }
            checkpoint(stop)?; result
        }
        fn finish_public_images<T>(&mut self, result: Result<T, Reason>, stop: &mut dyn FnMut() -> bool,
            failed: &mut dyn FnMut(Reason)) -> Result<T, Reason> {
            let result = result.and_then(|value| { self.terminal_check(stop)?; Ok(value) });
            // The image-only observer latches the original STOP/timestamp
            // before ANY consuming close. It only writes a small OriginalWork
            // cell, never re-enters this source or the document mutex. A later
            // close/join cannot postpone the first observed failure deadline.
            if let Err(reason) = &result { failed(*reason); }
            if !self.close_all_observing(failed) { return Err(Reason::CleanupUnknown); }
            match result {
                Err(reason) => Err(reason), // Preserve the error which set STOP.
                Ok(value) => match checkpoint(stop) {
                    Ok(()) => Ok(value), Err(reason) => { failed(reason); Err(reason) },
                },
            }
        }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
        pub(crate) fn fixture_facts(&self) -> Option<serde_json::Value> {
            // Read closed observations only. No fd/path is reopened, duplicated
            // or returned; FileBook counts never stand in for these originals.
            if self.trace.failed.get() { return None; }
            if self.not_started() {
                return (!self.terminal && self.trace.sequence.get() == 0 && self.trace.reads.get() == 0 && self.trace.eof.get().is_none())
                    .then(|| serde_json::json!({"notStarted":true,"originals":[],"reads":0,"eof":null}));
            }
            if !self.settled() || !self.probes.is_empty() || self.slots.len() > 40 { return None; }
            let mut originals = Vec::new();
            let mut previous_close = u32::MAX;
            for (index, slot) in self.slots.iter().enumerate() {
                let order: [u32; 7] = std::array::from_fn(|i| slot.trace[i].get());
                if slot.state != OriginalState::Closed || slot.fd.is_some() || order[0] == 0
                    || !order.windows(2).all(|pair| pair[0] < pair[1]) || order[6] >= previous_close { return None; }
                previous_close = order[5]; // Reverse, nonoverlapping consuming close attempts.
                let (common, size) = match slot.identity? {
                    Identity::Directory(id) => (id, None), Identity::File(id) => (id.common, Some(id.size)),
                };
                if slot.parent.is_some_and(|parent| parent >= index) { return None; }
                originals.push(serde_json::json!({"slot":index,"parent":slot.parent,"identity":common.fixture_value(),"size":size,"order":order}));
            }
            let eof = self.trace.eof.get().map(|(ordinal, bytes)| serde_json::json!({"ordinal":ordinal,"bytes":bytes}));
            Some(serde_json::json!({"notStarted":false,"originals":originals,"reads":self.trace.reads.get(),"eof":eof}))
        }
    }
    fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Reason> {
        let mut result = Vec::new(); result.try_reserve_exact(bytes.len()).map_err(|_| Reason::Capacity)?;
        result.extend_from_slice(bytes); Ok(result)
    }
    fn checkpoint(stop: &mut dyn FnMut() -> bool) -> Result<(), Reason> { if stop() { Err(Reason::UserCancelled) } else { Ok(()) } }
    fn directory_flags() -> OFlag { OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_DIRECTORY }
    fn common(stat: &FileStat) -> DirectoryIdentity { DirectoryIdentity { dev: stat.st_dev, ino: stat.st_ino, mode: stat.st_mode, uid: stat.st_uid, gid: stat.st_gid } }
    fn directory_identity(stat: &FileStat) -> Result<DirectoryIdentity, Reason> {
        if stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFDIR.bits() { return Err(Reason::SourceRefused); } Ok(common(stat))
    }
    fn file_identity(stat: &FileStat) -> Result<FileIdentity, Reason> {
        if stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFREG.bits() { return Err(Reason::SourceRefused); }
        Ok(FileIdentity { common: common(stat), nlink: stat.st_nlink, size: u64::try_from(stat.st_size).map_err(|_| Reason::SourceRefused)?,
            mtime: (stat.st_mtime, stat.st_mtime_nsec), ctime: (stat.st_ctime, stat.st_ctime_nsec) })
    }
    fn identity(stat: &FileStat, file: bool) -> Result<Identity, Reason> {
        if file { file_identity(stat).map(Identity::File) } else { directory_identity(stat).map(Identity::Directory) }
    }
    fn filesystem(fd: &OwnedFd, stop: &mut dyn FnMut() -> bool) -> Result<(), Reason> {
        checkpoint(stop)?;
        let observed = statfs::fstatfs(fd).map_err(|_| Reason::UnsupportedFilesystem)?;
        checkpoint(stop)?;
        if observed.filesystem_type() != statfs::EXT4_SUPER_MAGIC { return Err(Reason::UnsupportedFilesystem); } Ok(())
    }
    fn parts(path: &Path) -> Result<Vec<&[u8]>, Reason> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() > PATH_LIMIT || bytes[0] != b'/' || bytes.contains(&0) { return Err(Reason::SourceRefused); }
        let mut components = Vec::new(); components.try_reserve_exact(COMPONENT_LIMIT - 1).map_err(|_| Reason::Capacity)?;
        if bytes == b"/" { return Ok(components); }
        for component in bytes[1..].split(|byte| *byte == b'/') {
            if component.is_empty() || component == b"." || component == b".." || components.len() >= COMPONENT_LIMIT - 1 { return Err(Reason::SourceRefused); }
            components.push(component);
        }
        Ok(components)
    }
    pub(crate) fn path_hint(path: &Path) -> Result<(), Reason> { parts(path).map(|_| ()) }
    pub(crate) fn suffix(kind: FileKind, path: &Path) -> Result<(), Reason> {
        let names = parts(path)?;
        let leaf = names.last().ok_or(Reason::SourceRefused)?;
        let suffix = leaf.rsplit(|byte| *byte == b'.').next().ok_or(Reason::SourceRefused)?;
        let matches = match kind {
            FileKind::AndroidKeystore => suffix.eq_ignore_ascii_case(b"jks") || suffix.eq_ignore_ascii_case(b"keystore"),
            FileKind::AndroidFirebase => suffix.eq_ignore_ascii_case(b"json"),
            FileKind::IosFirebase => suffix.eq_ignore_ascii_case(b"plist"),
            FileKind::AscP8 => suffix.eq_ignore_ascii_case(b"p8"),
            FileKind::GoogleServiceAccount => suffix.eq_ignore_ascii_case(b"json"),
            FileKind::AppleP12 => suffix.eq_ignore_ascii_case(b"p12") || suffix.eq_ignore_ascii_case(b"pfx"),
            FileKind::AppleProfile => suffix.eq_ignore_ascii_case(b"mobileprovision"),
        };
        if !matches || !leaf.contains(&b'.') { return Err(Reason::UnsupportedFormat); } Ok(())
    }
    pub(crate) fn capture(book: &mut SourceBook, path: PathBuf, roots: &[RegisteredRoot], kind: FileKind, stop: &mut dyn FnMut() -> bool) -> Result<CapturedSource, Reason> {
        suffix(kind, &path)?;
        if roots.len() > 64 { return Err(Reason::Capacity); }
        let source = parts(&path)?;
        let (leaf_name, parents) = source.split_last().ok_or(Reason::SourceRefused)?;
        let mut root_parts = Vec::new(); root_parts.try_reserve_exact(roots.len()).map_err(|_| Reason::Capacity)?;
        for root in roots { root.identity.posix()?; root_parts.push(parts(&root.path)?); }
        let capacity = roster_limit(root_parts.iter().map(Vec::len).chain(std::iter::once(parents.len())), 1)?;
        book.begin(capacity, 0)?;
        let result = (|| {
            book.root(stop)?;
            let mut root_ids = Vec::new(); root_ids.try_reserve_exact(roots.len()).map_err(|_| Reason::Capacity)?;
            for (root, components) in roots.iter().zip(&root_parts) {
                let chain = book.chain(components, stop)?;
                let id = book.directory(*chain.last().ok_or(Reason::SourceRefused)?)?;
                if ProjectIdentity::Posix(id) != root.identity { return Err(Reason::SourceChanged); } root_ids.push(id);
            }
            let ancestry_indices = book.chain(parents, stop)?;
            let mut ancestry = Vec::new(); ancestry.try_reserve_exact(ancestry_indices.len()).map_err(|_| Reason::Capacity)?;
            for index in &ancestry_indices {
                let id = book.directory(*index)?;
                if root_ids.iter().any(|root| id.same_object(*root)) { return Err(Reason::ProjectOverlap); }
                ancestry.push(id);
            }
            let parent = *ancestry_indices.last().ok_or(Reason::SourceRefused)?;
            let leaf = book.child(parent, leaf_name, true, stop)?;
            let file = match book.slots[leaf].identity { Some(Identity::File(file)) => file, _ => return Err(Reason::SourceRefused) };
            let size = usize::try_from(file.size).map_err(|_| Reason::MaterialLimit)?;
            if size == 0 || size > material_limit(kind) { return Err(Reason::MaterialLimit); }
            let capacity = size.checked_add(1).ok_or(Reason::MaterialLimit)?;
            let mut bytes = Vec::new(); bytes.try_reserve_exact(capacity).map_err(|_| Reason::Capacity)?; bytes.resize(capacity, 0);
            let mut used = 0usize;
            loop {
                checkpoint(stop)?;
                let end = capacity.min(used.saturating_add(1024 * 1024));
                let read = unistd::read(book.fd(leaf)?, &mut bytes[used..end]).map_err(|_| Reason::SourceRefused)?;
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
                {
                    book.installed.reads = book.installed.reads.checked_add(1).ok_or(Reason::Capacity)?;
                    if read == 0 { book.installed.eof = true; book.installed.bytes = used; }
                }
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime"))]
                {
                    let reads = book.trace.reads.get().checked_add(1).filter(|n| *n <= 4096);
                    match reads { Some(n) => book.trace.reads.set(n), None => book.trace.failed.set(true) }
                    if read == 0 {
                        if book.trace.eof.get().is_some() { book.trace.failed.set(true); }
                        book.trace.eof.set(Some((book.trace.next(), used)));
                    }
                }
                checkpoint(stop)?;
                if read == 0 { if used != size { return Err(Reason::SourceChanged); } break; }
                used = used.checked_add(read).ok_or(Reason::SourceChanged)?;
                if used > size { return Err(Reason::SourceChanged); }
            }
            bytes.truncate(size); // Capacity still charges size+1; no whole-file clone.
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher")))]
            if let Some(checkpoint) = &book.installed_checkpoint {
                // After this ORIGINAL EOF, before its terminal identity check.
                // Receipt/relay loss cannot prevent STOP releasing the borrower.
                checkpoint.wait(stop);
            }
            Ok(CapturedSource { bytes, origin: Arc::new(OriginWitness { path: path.clone(), ancestry, leaf: file }) })
        })();
        book.finish(result, stop)
    }
    fn public_image_name(path: &Path, ordinal: usize) -> Result<String, Reason> {
        let components = parts(path)?;
        public_image_display_name(components.last().ok_or(Reason::SourceRefused)?, ordinal)
    }
    pub(crate) fn capture_public_images(book: &mut SourceBook, paths: Vec<PathBuf>, root: &RegisteredRoot, byte_limit: usize,
        stop: &mut dyn FnMut() -> bool, failed: &mut dyn FnMut(Reason)) -> Result<CapturedPublicImageBatch, Reason> {
        use sha2::{Digest, Sha256};
        if !(1..=PUBLIC_IMAGE_FILES).contains(&paths.len()) || paths.capacity() > PUBLIC_IMAGE_FILES
            || paths.iter().any(|path| path.capacity() > PATH_LIMIT)
            || !(1..=PUBLIC_IMAGE_BATCH_BYTES).contains(&byte_limit) { return Err(Reason::MaterialLimit); }
        let expected_root = root.identity.posix()?;
        let root_parts = parts(&root.path)?;
        let mut spellings = Vec::new(); spellings.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
        let mut names = Vec::new(); names.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
        for (ordinal, path) in paths.iter().enumerate() {
            names.push(public_image_name(path, ordinal)?);
            let spelling = parts(path)?;
            if spelling.is_empty() { return Err(Reason::SourceRefused); }
            spellings.push(spelling);
        }
        let capacity = roster_limit(std::iter::once(root_parts.len())
            .chain(spellings.iter().map(|parts| parts.len() - 1)), paths.len())?;
        // The complete finite roster is checked before the first syscall. One
        // book owns all files, so terminal checks cover the complete batch while
        // all original parents/leaves remain held; capture is never repeated.
        book.begin(capacity, 0)?;
        let result = (|| {
            book.root(stop)?;
            let root_chain = book.chain(&root_parts, stop)?;
            let root_id = book.directory(*root_chain.last().ok_or(Reason::SourceRefused)?)?;
            if root_id != expected_root { return Err(Reason::SourceChanged); }
            let mut originals = Vec::new(); originals.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
            let mut protected_sources = Vec::new(); protected_sources.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
            let mut total = 0;
            for (path, spelling) in paths.iter().zip(&spellings) {
                let (name, parents) = spelling.split_last().ok_or(Reason::SourceRefused)?;
                let chain = book.chain(parents, stop)?;
                let mut ancestry = Vec::new(); ancestry.try_reserve_exact(chain.len()).map_err(|_| Reason::Capacity)?;
                for index in &chain { ancestry.push(book.directory(*index)?); }
                let parent = *chain.last().ok_or(Reason::SourceRefused)?;
                let leaf = book.child_policy(parent, name, true, LeafPolicy::PublicImage, stop)?;
                let file = match book.slots[leaf].identity { Some(Identity::File(identity)) => identity, _ => return Err(Reason::SourceRefused) };
                if originals.iter().any(|(_, previous, _): &(usize, FileIdentity, Vec<DirectoryIdentity>)|
                    previous.common.same_object(file.common)) { return Err(Reason::SourceRefused); }
                let (_, next) = public_image_size(total, file.size)?; total = next;
                if total > byte_limit { return Err(Reason::MaterialLimit); }
                if let Some(relative) = public_protected_source(path, root, root_parts.len(), &ancestry, root_id)? {
                    protected_sources.push(relative);
                }
                originals.push((leaf, file, ancestry));
            }
            let mut images = Vec::new(); images.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
            // All selected sizes/identities are admitted before allocating any
            // payload. Aggregate buffers retain at most 24MiB + ten EOF bytes.
            for ((path, display_name), (leaf, file, ancestry)) in paths.iter().zip(names).zip(originals) {
                let (size, _) = public_image_size(0, file.size)?;
                let capacity = size.checked_add(1).ok_or(Reason::MaterialLimit)?;
                let mut bytes = Vec::new(); bytes.try_reserve_exact(capacity).map_err(|_| Reason::Capacity)?; bytes.resize(capacity, 0);
                let mut used = 0usize; let mut hash = Sha256::new();
                loop {
                    checkpoint(stop)?;
                    let end = capacity.min(used.saturating_add(1024 * 1024));
                    let read = unistd::read(book.fd(leaf)?, &mut bytes[used..end]).map_err(|_| Reason::SourceRefused)?;
                    checkpoint(stop)?;
                    if read == 0 { if used != size { return Err(Reason::SourceChanged); } break; }
                    let next = used.checked_add(read).ok_or(Reason::SourceChanged)?;
                    if next > size { return Err(Reason::SourceChanged); }
                    hash.update(&bytes[used..next]); used = next;
                }
                bytes.truncate(size);
                let item_id = public_image_token(stop)?;
                if images.iter().any(|image: &CapturedPublicImage| image.item_id == item_id) { return Err(Reason::SourceRefused); }
                images.push(CapturedPublicImage { item_id, display_name, bytes, sha256: format!("{:x}", hash.finalize()),
                    origin: OriginWitness { path: path.clone(), ancestry, leaf: file } });
            }
            Ok(CapturedPublicImageBatch { images, protected_sources })
        })();
        book.finish_public_images(result, stop, failed)
    }
    pub(crate) fn probe_project(book: &mut SourceBook, path: PathBuf, origins: &[Arc<OriginWitness>], stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
        probe_project_excluding_vault(book, path, origins, None, stop)
    }
    pub(crate) fn probe_project_excluding_vault(book: &mut SourceBook, path: PathBuf, origins: &[Arc<OriginWitness>], vault: Option<&RegisteredRoot>, stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
        probe_project_excluding_private_roots(book, path, origins, vault, None, stop)
    }
    pub(crate) fn probe_project_excluding_private_roots(book: &mut SourceBook, path: PathBuf,
        origins: &[Arc<OriginWitness>], vault: Option<&RegisteredRoot>, application: Option<&RegisteredRoot>,
        stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
        if origins.len() > 32 || path.to_str().is_none() { return Err(Reason::SourceRefused); }
        let project_parts = parts(&path)?;
        let mut origin_parts = Vec::new(); origin_parts.try_reserve_exact(origins.len()).map_err(|_| Reason::Capacity)?;
        for origin in origins { origin_parts.push(parts(&origin.path)?); }
        let vault_parts = vault.map(|root| parts(&root.path)).transpose()?;
        let application_parts = application.map(|root| parts(&root.path)).transpose()?;
        let capacity = roster_limit(std::iter::once(project_parts.len()).chain(origin_parts.iter().map(|parts| parts.len().saturating_sub(1)))
            .chain(vault_parts.iter().map(Vec::len)).chain(application_parts.iter().map(Vec::len)), 0)?;
        book.begin(capacity, origins.len())?;
        let result = (|| {
            book.root(stop)?;
            let project_chain = book.chain(&project_parts, stop)?;
            let project = book.directory(*project_chain.last().ok_or(Reason::SourceRefused)?)?;
            if let (Some(vault), Some(components)) = (vault, &vault_parts) {
                let vault_chain = book.chain(components, stop)?;
                let current = book.directory(*vault_chain.last().ok_or(Reason::ExclusionUnconfirmed)?)?;
                if ProjectIdentity::Posix(current) != vault.identity { return Err(Reason::ExclusionUnconfirmed); }
                reject_ancestry_overlap(book, &project_chain, &vault_chain)?;
            }
            if let (Some(application), Some(components)) = (application, &application_parts) {
                let chain = book.chain(components, stop)?;
                if ProjectIdentity::Posix(book.directory(*chain.last().ok_or(Reason::ExclusionUnconfirmed)?)?) != application.identity {
                    return Err(Reason::ExclusionUnconfirmed);
                }
                reject_ancestry_overlap(book, &project_chain, &chain)?;
            }
            for (origin, components) in origins.iter().zip(&origin_parts) {
                let (leaf_name, parents) = components.split_last().ok_or(Reason::SourceRefused)?;
                let chain = book.chain(parents, stop)?;
                if chain.len() != origin.ancestry.len() { return Err(Reason::ExclusionUnconfirmed); }
                for (index, expected) in chain.iter().zip(&origin.ancestry) {
                    let current = book.directory(*index)?;
                    if current != *expected { return Err(Reason::ExclusionUnconfirmed); }
                    if current.same_object(project) { return Err(Reason::ProjectOverlap); }
                }
                let parent = *chain.last().ok_or(Reason::SourceRefused)?;
                checkpoint(stop)?;
                // Metadata through the fresh original parent ONLY. No source
                // leaf open/read/hash and no recapture of its retained snapshot.
                let metadata = stat::fstatat(book.fd(parent)?, OsStr::from_bytes(leaf_name), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::ExclusionUnconfirmed)?;
                checkpoint(stop)?;
                if file_identity(&metadata)? != origin.leaf { return Err(Reason::ExclusionUnconfirmed); }
                book.probes.push(LeafProbe { parent, name: copy_bytes(leaf_name)?, identity: origin.leaf });
            }
            Ok(ProjectProbe { path: path.clone(), identity: ProjectIdentity::Posix(project), application_exclusion: application.cloned() })
        })();
        book.finish(result, stop)
    }

    fn reject_ancestry_overlap(book: &SourceBook, project: &[usize], vault: &[usize]) -> Result<(), Reason> {
        let project_root = book.directory(*project.last().ok_or(Reason::ExclusionUnconfirmed)?)?;
        let vault_root = book.directory(*vault.last().ok_or(Reason::ExclusionUnconfirmed)?)?;
        for index in project { if book.directory(*index)?.same_object(vault_root) { return Err(Reason::ProjectOverlap); } }
        for index in vault { if book.directory(*index)?.same_object(project_root) { return Err(Reason::ProjectOverlap); } }
        Ok(())
    }

    /// Fresh original directory chains, complete bounded project roster, both
    /// ancestor directions. Called by the existing original blocking child;
    /// neither a pathname prefix nor a prior generation is a physical proof.
    pub(crate) fn probe_vault_exclusion(book: &mut SourceBook, vault: Option<&RegisteredRoot>, projects: &[RegisteredRoot], stop: &mut dyn FnMut() -> bool) -> Result<VaultAbsentExclusion, Reason> {
        if projects.len() > 32 { return Err(Reason::Capacity); }
        let vault_parts = vault.map(|root| parts(&root.path)).transpose()?;
        let project_parts: Vec<_> = projects.iter().map(|project| parts(&project.path)).collect::<Result<_, _>>()?;
        let capacity = roster_limit(vault_parts.iter().map(Vec::len).chain(project_parts.iter().map(Vec::len)), 0)?;
        book.begin(capacity, 0)?;
        let result = (|| {
            book.root(stop)?;
            let vault_chain = if let (Some(vault), Some(components)) = (vault, &vault_parts) {
                let chain = book.chain(components, stop)?;
                if ProjectIdentity::Posix(book.directory(*chain.last().ok_or(Reason::ExclusionUnconfirmed)?)?) != vault.identity {
                    return Err(Reason::ExclusionUnconfirmed);
                }
                Some(chain)
            } else { None };
            let mut project_roots = Vec::new();
            project_roots.try_reserve_exact(projects.len()).map_err(|_| Reason::Capacity)?;
            for (project, components) in projects.iter().zip(&project_parts) {
                let project_chain = book.chain(components, stop)?;
                let current = book.directory(*project_chain.last().ok_or(Reason::ExclusionUnconfirmed)?)?;
                if ProjectIdentity::Posix(current) != project.identity {
                    return Err(Reason::ExclusionUnconfirmed);
                }
                if let Some(vault_chain) = &vault_chain { reject_ancestry_overlap(book, &project_chain, vault_chain)?; }
                project_roots.push(current);
            }
            Ok(VaultAbsentExclusion { project_roots })
        })();
        book.finish(result, stop)
    }

    /// Fresh full-roster exclusion before service state exists. The absent leaf
    /// is observed through its original existing parent; no path is created.
    pub(crate) fn probe_application_directory_exclusion(book: &mut SourceBook, app_data: &Path,
        projects: &[RegisteredRoot], stop: &mut dyn FnMut() -> bool) -> Result<ApplicationDirectoryExclusion, Reason> {
        if projects.len() > 64 || app_data.file_name().and_then(|v| v.to_str()) != Some("dev.mobile-release-kit.desktop") {
            return Err(Reason::SourceRefused);
        }
        let app_parts = parts(app_data)?;
        if !(2..=96).contains(&app_parts.len()) { return Err(Reason::Capacity); }
        let (name, parents) = app_parts.split_last().ok_or(Reason::SourceRefused)?;
        let project_parts: Vec<_> = projects.iter().map(|root| parts(&root.path)).collect::<Result<_, _>>()?;
        let capacity = roster_limit(std::iter::once(app_parts.len()).chain(project_parts.iter().map(Vec::len)), 0)?;
        book.begin(capacity, 0)?;
        let result = (|| {
            book.root(stop)?;
            let mut app_chain = book.chain(parents, stop)?;
            let parent_index = *app_chain.last().ok_or(Reason::SourceRefused)?;
            let parent = book.directory(parent_index)?;
            checkpoint(stop)?;
            let named = stat::fstatat(book.fd(parent_index)?, OsStr::from_bytes(name), AtFlags::AT_SYMLINK_NOFOLLOW);
            checkpoint(stop)?;
            let existing = match named {
                Ok(value) => {
                    let expected = directory_identity(&value)?;
                    let child = book.child(parent_index, name, false, stop)?;
                    if book.directory(child)? != expected { return Err(Reason::SourceChanged); }
                    app_chain.push(child); Some(expected)
                }
                Err(nix::errno::Errno::ENOENT) => None,
                Err(_) => return Err(Reason::SourceRefused),
            };
            for (project, components) in projects.iter().zip(&project_parts) {
                let chain = book.chain(components, stop)?;
                let actual = book.directory(*chain.last().ok_or(Reason::ExclusionUnconfirmed)?)?;
                if ProjectIdentity::Posix(actual) != project.identity { return Err(Reason::ExclusionUnconfirmed); }
                if existing.is_some() { reject_ancestry_overlap(book, &chain, &app_chain)?; }
                else {
                    // A genuinely absent leaf cannot contain a project. Its
                    // original parent chain must still not be inside one.
                    for index in &app_chain {
                        if book.directory(*index)?.same_object(actual) { return Err(Reason::ProjectOverlap); }
                    }
                }
            }
            if existing.is_none() {
                checkpoint(stop)?;
                let named = stat::fstatat(book.fd(parent_index)?, OsStr::from_bytes(name), AtFlags::AT_SYMLINK_NOFOLLOW);
                checkpoint(stop)?;
                if !matches!(named, Err(nix::errno::Errno::ENOENT)) { return Err(Reason::SourceChanged); }
            }
            Ok(ApplicationDirectoryExclusion { path: app_data.to_owned(), projects: projects.to_vec(), parent, existing })
        })();
        book.finish(result, stop)
    }

    fn artifact_identity(s: &FileStat, kind: crate::artifact_inspection_protocol::Kind) -> Result<crate::artifact_inspection_protocol::OriginalIdentity, Reason> {
        use crate::artifact_inspection_protocol::OriginalIdentity;
        let observed = OriginalIdentity {
            device: s.st_dev.to_string(),
            inode: s.st_ino.to_string(),
            mode: s.st_mode,
            uid: s.st_uid,
            gid: s.st_gid,
            nlink: s.st_nlink.to_string(),
            bytes: u64::try_from(s.st_size).map_err(|_| Reason::SourceRefused)?.to_string(),
            mtime_seconds: s.st_mtime.to_string(),
            mtime_nanos: u32::try_from(s.st_mtime_nsec).map_err(|_| Reason::SourceRefused)?,
            ctime_seconds: s.st_ctime.to_string(),
            ctime_nanos: u32::try_from(s.st_ctime_nsec).map_err(|_| Reason::SourceRefused)?,
            flags: 0,
        };
        if !observed.valid(kind) { return Err(Reason::SourceRefused); }
        Ok(observed)
    }
    /// Same existing SourceBook, retained OUTSIDE the worker by its OriginalWork.
    /// Captures no artifact bytes and creates no continuous descriptor lease.
    pub(crate) fn probe_artifact(book: &mut SourceBook, root: &RegisteredRoot, path: PathBuf,
        role: crate::artifact_inspection_protocol::Role, stop: &mut dyn FnMut() -> bool) -> Result<ArtifactProbe, Reason> {
        use crate::artifact_inspection_protocol::{self as wire, Kind, Role};
        if path.capacity() > PATH_LIMIT { return Err(Reason::Capacity); }
        let root_identity = root.identity.posix()?;
        let root_parts = parts(&root.path)?;
        let selected = parts(&path)?;
        let (name, parents) = selected.split_last().ok_or(Reason::SourceRefused)?;
        let label = std::str::from_utf8(name).ok().filter(|s| wire::label(s)).ok_or(Reason::SourceRefused)?.to_owned();
        if label.capacity() > 255 { return Err(Reason::Capacity); }
        if role == Role::Artifact {
            let ext = name.rsplit(|byte| *byte == b'.').next().ok_or(Reason::UnsupportedFormat)?;
            if !name.contains(&b'.') || !(ext.eq_ignore_ascii_case(b"aab") || ext.eq_ignore_ascii_case(b"apk") || ext.eq_ignore_ascii_case(b"ipa")) {
                return Err(Reason::UnsupportedFormat);
            }
        }
        let capacity = roster_limit([root_parts.len(), parents.len()], 1)?;
        book.begin(capacity, 0)?;
        let result = (|| {
            book.root(stop)?;
            let project = book.chain(&root_parts, stop)?;
            if book.directory(*project.last().ok_or(Reason::SourceRefused)?)? != root_identity { return Err(Reason::SourceChanged); }
            let chain = book.chain(parents, stop)?;
            let parent = *chain.last().ok_or(Reason::SourceRefused)?;
            checkpoint(stop)?;
            let before = stat::fstatat(book.fd(parent)?, OsStr::from_bytes(name), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            let kind = match before.st_mode & SFlag::S_IFMT.bits() {
                v if v == SFlag::S_IFREG.bits() => Kind::File,
                v if v == SFlag::S_IFDIR.bits() && role != Role::Artifact => Kind::Directory,
                _ => return Err(Reason::SourceRefused),
            };
            let expected = artifact_identity(&before, kind)?;
            let leaf = book.child_policy(parent, name, kind == Kind::File, LeafPolicy::Artifact, stop)?;
            checkpoint(stop)?;
            let held = stat::fstat(book.fd(leaf)?).map_err(|_| Reason::SourceRefused)?;
            checkpoint(stop)?;
            if artifact_identity(&held, kind)? != expected { return Err(Reason::SourceChanged); }
            Ok(ArtifactProbe { path: path.clone(), label, kind, identity: expected })
        })();
        book.finish(result, stop)
    }

    struct ProjectPathSpelling<'a> { components: Vec<&'a [u8]>, root_depth: usize, relative_path: String }
    fn project_path_spelling<'a>(root: &Path, path: &'a Path, field: ProjectPathField) -> Result<ProjectPathSpelling<'a>, Reason> {
        // Compare exact admitted component bytes BEFORE any SourceBook effect.
        // Path::components/strip_prefix/canonicalize would normalize spellings
        // this route must refuse. In particular /project2 is not /project.
        let root_parts = parts(root)?;
        let components = parts(path)?;
        if root.to_str().is_none() || path.to_str().is_none() || components.len() <= root_parts.len()
            || !components.starts_with(&root_parts) { return Err(Reason::SourceRefused); }
        let start = root.as_os_str().as_bytes().len() + usize::from(!root_parts.is_empty());
        let relative = std::str::from_utf8(&path.as_os_str().as_bytes()[start..]).map_err(|_| Reason::SourceRefused)?;
        if !crate::release_version_protocol::relative_display_path(relative)
            || !field.accepts_basename(relative.rsplit('/').next().ok_or(Reason::SourceRefused)?) { return Err(Reason::SourceRefused); }
        let relative_path = crate::asset_commands::copy_text(relative).map_err(|error| error.reason)?;
        Ok(ProjectPathSpelling { components, root_depth: root_parts.len(), relative_path })
    }
    fn project_path_file_leaf(file: FileIdentity, parent: DirectoryIdentity) -> bool {
        file.common.mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits()
            && file.nlink == 1 && file.common.dev == parent.dev
    }
    pub(crate) fn probe_project_path(book: &mut SourceBook, root: &RegisteredRoot, path: PathBuf, field: ProjectPathField,
        stop: &mut dyn FnMut() -> bool) -> Result<ProjectPathProbe, Reason> {
        let root_identity = root.identity.posix()?;
        let spelling = project_path_spelling(&root.path, &path, field)?;
        let file = !field.directory();
        let capacity = roster_limit([spelling.components.len() - usize::from(file)], 0)?;
        book.begin(capacity, usize::from(file))?;
        let result = (|| {
            book.root(stop)?;
            let root_chain = book.chain(&spelling.components[..spelling.root_depth], stop)?;
            let mut parent = *root_chain.last().ok_or(Reason::SourceRefused)?;
            if book.directory(parent)? != root_identity { return Err(Reason::SourceChanged); }
            let (leaf, parents) = spelling.components[spelling.root_depth..].split_last().ok_or(Reason::SourceRefused)?;
            // Descendants continue from the SAME checked registered-root
            // descriptor, never a second pathname traversal or fresh parent.
            for name in parents { parent = book.child(parent, name, false, stop)?; }
            if field.directory() {
                book.child(parent, leaf, false, stop)?;
            } else {
                let name = copy_bytes(leaf)?;
                let parent_identity = book.directory(parent)?;
                checkpoint(stop)?;
                // No child(..., true), open/read/hash, extension requirement or
                // credential private_file change. Only no-follow leaf metadata.
                let metadata = stat::fstatat(book.fd(parent)?, OsStr::from_bytes(leaf), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| Reason::SourceRefused)?;
                checkpoint(stop)?;
                let identity = file_identity(&metadata)?;
                if !project_path_file_leaf(identity, parent_identity) { return Err(Reason::SourceRefused); }
                book.probes.push(LeafProbe { parent, name, identity });
            }
            Ok(ProjectPathProbe { relative_path: spelling.relative_path })
        })();
        // Includes the original no-follow leaf probe and directory checks,
        // then every original consuming close, even after refusal/STOP.
        book.finish(result, stop)
    }

    #[cfg(test)]
    pub(crate) fn assert_project_path_source_contracts() {
        // Pure spelling, policy and custody-model contracts only. No stat,
        // descriptor, real filesystem proof or native qualification is created.
        let root = Path::new("/inert/project");
        for (path, field, relative) in [
            ("/inert/project/VERSION", ProjectPathField::VersionSource, "VERSION"),
            ("/inert/project/config/release.json", ProjectPathField::VersionSource, "config/release.json"),
            ("/inert/project/ios/App.xcodeproj", ProjectPathField::IosProject, "ios/App.xcodeproj"),
            ("/inert/project/ios/App.xcworkspace", ProjectPathField::IosWorkspace, "ios/App.xcworkspace"),
            ("/inert/project/metadata/en-US", ProjectPathField::MetadataRoot, "metadata/en-US"),
        ] {
            let spelling = project_path_spelling(root, Path::new(path), field).expect("contained spelling");
            assert_eq!(spelling.relative_path, relative); assert_eq!(spelling.root_depth, 2);
            assert_eq!(spelling.components[spelling.root_depth..].join(&b'/'), relative.as_bytes());
        }
        assert_eq!(project_path_spelling(Path::new("/"), Path::new("/release/VERSION"), ProjectPathField::VersionSource)
            .expect("root descendant").relative_path, "release/VERSION");
        assert_eq!(project_path_spelling(Path::new("/inert/prøject"), Path::new("/inert/prøject/versión"), ProjectPathField::VersionSource)
            .expect("exact UTF-8").relative_path, "versión");
        for path in ["/inert/project", "/inert/project2/VERSION", "/inert/other/VERSION", "/VERSION", "relative/VERSION",
            "/inert/project//VERSION", "/inert/project/./VERSION", "/inert/project/../VERSION", "/inert/project/VERSION/",
            "/inert/project/.hidden", "/inert/project/PrIvAtE/VERSION", "/inert/project/secrets/VERSION",
            "/inert/project/dir/a\0b", "/inert/project/dir/a\nb", "/inert/project/dir/name ", "/inert/project/dir/name.",
            "/inert/project/dir/NUL.txt", "/inert/project/dir/a\\b", "/inert/project/dir/a:b"] {
            assert!(project_path_spelling(root, Path::new(path), ProjectPathField::VersionSource).is_err());
        }
        for bad_root in ["relative", "/inert//project", "/inert/./project", "/inert/project/"] {
            assert!(project_path_spelling(Path::new(bad_root), Path::new("/inert/project/VERSION"), ProjectPathField::VersionSource).is_err());
        }
        assert!(project_path_spelling(root, Path::new(OsStr::from_bytes(b"/inert/project/bad\xff")), ProjectPathField::VersionSource).is_err());
        assert!(project_path_spelling(Path::new(OsStr::from_bytes(b"/inert/pr\xffject")),
            Path::new(OsStr::from_bytes(b"/inert/pr\xffject/VERSION")), ProjectPathField::VersionSource).is_err());
        let twelve = format!("/inert/project/{}", vec!["a"; 12].join("/"));
        assert!(project_path_spelling(root, Path::new(&twelve), ProjectPathField::MetadataRoot).is_ok());
        assert!(project_path_spelling(root, Path::new(&format!("{twelve}/a")), ProjectPathField::MetadataRoot).is_err());
        let exactly_512 = format!("{}/{}/c", "a".repeat(255), "b".repeat(254));
        assert!(project_path_spelling(root, Path::new(&format!("/inert/project/{exactly_512}")), ProjectPathField::VersionSource).is_ok());
        assert!(project_path_spelling(root, Path::new(&format!("/inert/project/{exactly_512}d")), ProjectPathField::VersionSource).is_err());
        assert!(project_path_spelling(root, Path::new(&format!("/inert/project/{}", "é".repeat(128))), ProjectPathField::VersionSource).is_err());
        assert!(project_path_spelling(root, Path::new(&format!("/inert/project/{}", "a".repeat(PATH_LIMIT))), ProjectPathField::VersionSource).is_err());
        for (field, path) in [(ProjectPathField::IosProject, "/inert/project/App.XCODEPROJ"),
            (ProjectPathField::IosWorkspace, "/inert/project/App.xcodeproj"),
            (ProjectPathField::IosProject, "/inert/project/App.xcodeproj/child")] {
            assert!(project_path_spelling(root, Path::new(path), field).is_err());
        }

        let parent = DirectoryIdentity { dev: 1, ino: 2, mode: 0o40755, uid: 123, gid: 456 };
        let file = FileIdentity { common: DirectoryIdentity { ino: 3, mode: 0o100644, ..parent }, nlink: 1, size: 0, mtime: (1, 2), ctime: (3, 4) };
        assert!(project_path_file_leaf(file, parent));
        assert!(!private_file(file.common.mode)); // Version metadata is not a weakening of credential capture.
        for nlink in [0, 2, u64::MAX] { assert!(!project_path_file_leaf(FileIdentity { nlink, ..file }, parent)); }
        assert!(!project_path_file_leaf(FileIdentity { common: DirectoryIdentity { dev: 2, ..file.common }, ..file }, parent));
        for mode in [0o040755, 0o120777, 0o010600, 0o020600, 0o060600, 0o140600] {
            assert!(!project_path_file_leaf(FileIdentity { common: DirectoryIdentity { mode, ..file.common }, ..file }, parent));
        }
        assert!(project_path_file_leaf(FileIdentity { size: u64::MAX, ..file }, parent)); // No invented content/size policy.
        for changed in [FileIdentity { nlink: 2, ..file }, FileIdentity { size: 1, ..file },
            FileIdentity { mtime: (2, 2), ..file }, FileIdentity { ctime: (3, 5), ..file },
            FileIdentity { common: DirectoryIdentity { ino: 4, ..file.common }, ..file }] { assert!(changed != file); }
        for changed in [DirectoryIdentity { dev: 2, ..parent }, DirectoryIdentity { ino: 3, ..parent },
            DirectoryIdentity { mode: 0o40700, ..parent }, DirectoryIdentity { uid: 456, ..parent },
            DirectoryIdentity { gid: 123, ..parent }] { assert!(changed != parent); }

        // The real probe rejects these before even SourceBook::begin. A
        // permanently-STOPped callback additionally forbids any native effect
        // if that lexical barrier regresses; this test never issues a syscall.
        let registered = RegisteredRoot { path: root.to_path_buf(), identity: ProjectIdentity::Posix(parent) };
        for (path, field) in [("/inert/outside/VERSION", ProjectPathField::VersionSource),
            ("/inert/project2/VERSION", ProjectPathField::VersionSource), ("/inert/project", ProjectPathField::MetadataRoot),
            ("/inert/project/App.XCODEPROJ", ProjectPathField::IosProject)] {
            let mut book = SourceBook::new();
            let result = probe_project_path(&mut book, &registered, PathBuf::from(path), field, &mut || true);
            assert!(matches!(result, Err(Reason::SourceRefused))); assert!(book.not_started() && !book.settled());
        }
        let mut book = SourceBook::new(); book.begin(1, 1).expect("bounded model reservation");
        book.reserve(None, b"/").expect("model slot"); book.slots[0].state = OriginalState::Acquiring; book.terminal = true;
        assert!(!book.settled()); book.slots[0].state = OriginalState::Unknown; assert!(!book.settled());
        // A spent/uncertain close is never retried or changed to a known receipt.
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn public_images_do_not_relax_credential_permissions_or_source_alias_exclusion() {
            let root_id = DirectoryIdentity { dev: 1, ino: 2, mode: 0o40755, uid: 123, gid: 123 };
            let private = FileIdentity { common: DirectoryIdentity { ino: 3, mode: 0o100600, ..root_id },
                nlink: 1, size: 12, mtime: (1, 2), ctime: (3, 4) };
            for mode in [0o100644, 0o100664] {
                let public = FileIdentity { common: DirectoryIdentity { mode, ..private.common }, ..private };
                assert!(LeafPolicy::PublicImage.permits(public)); assert!(!LeafPolicy::Private.permits(public));
            }
            assert!(LeafPolicy::Private.permits(private));
            assert!(!LeafPolicy::PublicImage.permits(FileIdentity { nlink: 2, ..private }));
            assert!(!LeafPolicy::PublicImage.permits(FileIdentity { common: DirectoryIdentity { mode: 0o104644, ..private.common }, ..private }));
            let system = DirectoryIdentity { ino: 1, ..root_id };
            let root = RegisteredRoot { path: "/project".into(), identity: ProjectIdentity::Posix(root_id) };
            assert_eq!(public_protected_source(Path::new("/project/images/a.png"), &root, 1,
                &[system, root_id, DirectoryIdentity { ino: 4, ..root_id }], root_id).unwrap(), Some("images/a.png".into()));
            assert_eq!(public_protected_source(Path::new("/elsewhere/a.png"), &root, 1, &[system], root_id).unwrap(), None);
            assert!(public_protected_source(Path::new("/alias/a.png"), &root, 1, &[system, root_id], root_id).is_err());
            assert!(public_protected_source(Path::new("/project/a.png"), &root, 1, &[system], root_id).is_err());
        }
        #[test]
        fn public_image_limits_and_lexical_refusals_precede_any_source_open() {
            assert_eq!(public_image_size(PUBLIC_IMAGE_BATCH_BYTES - PUBLIC_IMAGE_FILE_BYTES,
                PUBLIC_IMAGE_FILE_BYTES as u64), Ok((PUBLIC_IMAGE_FILE_BYTES, PUBLIC_IMAGE_BATCH_BYTES)));
            for (sum, size) in [(0, 0), (0, PUBLIC_IMAGE_FILE_BYTES as u64 + 1), (PUBLIC_IMAGE_BATCH_BYTES, 1), (usize::MAX, 1), (0, u64::MAX)] {
                assert!(public_image_size(sum, size).is_err());
            }
            assert_eq!(public_image_name(Path::new("/inert/Screen.PNG"), 0).unwrap(), "Screen.PNG");
            assert_eq!(public_image_name(Path::new("/inert/a\nb.jpeg"), 1).unwrap(), "selected-image-02.jpg");
            for path in ["/inert/file.p12", "/inert//a.png", "/inert/../a.png", "relative/a.png", "/inert/png"] {
                assert!(public_image_name(Path::new(path), 0).is_err());
            }
            let root = RegisteredRoot { path: "/inert/project".into(), identity: ProjectIdentity::Posix(DirectoryIdentity::synthetic_evidence_identity()) };
            let mut overallocated = Vec::with_capacity(PUBLIC_IMAGE_FILES + 1); overallocated.push(PathBuf::from("/inert/a.png"));
            let mut retained_path = PathBuf::with_capacity(PATH_LIMIT + 1); retained_path.push("/inert/a.png");
            for paths in [Vec::new(), vec![PathBuf::from("/inert/a.png"); PUBLIC_IMAGE_FILES + 1],
                vec![PathBuf::from("/inert/file.p12")], overallocated, vec![retained_path]] {
                let mut book = SourceBook::new();
                assert!(capture_public_images(&mut book, paths, &root, PUBLIC_IMAGE_BATCH_BYTES, &mut || true, &mut |_| {}).is_err());
                assert!(book.not_started()); assert!(!book.settled());
            }
        }
        #[test]
        fn image_failure_is_reported_before_independent_cleanup_uncertainty() {
            // Inert invalid-state DATA, no native fd, source open or invented
            // successful close. The cleanup uncertainty must be reported too,
            // after the original source error, while finality stays false.
            let mut book = SourceBook::new(); book.begin(1, 0).unwrap();
            let index = book.reserve(None, b"/inert").unwrap();
            book.slots[index].state = OriginalState::Unknown;
            let mut failures = Vec::new();
            let result = book.finish_public_images::<()>(Err(Reason::SourceChanged), &mut || false,
                &mut |reason| failures.push(reason));
            assert_eq!(failures, [Reason::SourceChanged, Reason::CleanupUnknown]);
            assert_eq!(result, Err(Reason::CleanupUnknown)); assert!(!book.settled());
        }
        #[test]
        fn lookup_source_charge_includes_refused_and_closed_retained_names() {
            let mut book = SourceBook::unstarted_backing_data();
            assert!(book.not_started() && !book.settled());
            let cells = book.slots.capacity() * std::mem::size_of::<Descriptor>();
            assert_eq!(book.retained_bytes(), Some(cells)); assert!(cells > 0);
            book.begin(4, 1).unwrap(); book.reserve(None, b"/inert").unwrap();
            let common = DirectoryIdentity { dev: 1, ino: 2, mode: 0o100600, uid: 123, gid: 123 };
            let mut name = Vec::with_capacity(91); name.extend_from_slice(b"data"); name.clear();
            book.probes.push(LeafProbe { parent: 0, name,
                identity: FileIdentity { common, nlink: 1, size: 0, mtime: (0, 0), ctime: (0, 0) } });
            let retained = book.slots.capacity() * std::mem::size_of::<Descriptor>()
                + book.probes.capacity() * std::mem::size_of::<LeafProbe>()
                + book.slots[0].name.capacity() + book.probes[0].name.capacity();
            // Closed/NoHandle are in-memory predicate inputs, NOT close receipts.
            book.slots[0].state = OriginalState::NoHandle; book.terminal = true;
            assert!(book.settled()); assert_eq!(book.retained_bytes(), Some(retained));
            assert!(book.retained_bytes().unwrap() > cells);
            book.slots.clear(); book.probes.clear();
            assert!(book.retained_bytes().unwrap() >= cells); // Vec capacity remains.
        }
        #[test]
        fn project_path_containment_type_and_original_custody_are_conservative() { assert_project_path_source_contracts(); }
        #[test]
        fn native_spelling_subset_is_byte_exact_without_resolving_anything() {
            for bad in ["relative/a.jks", "/tmp//a.jks", "/tmp/./a.jks", "/tmp/../a.jks", "/tmp/a.jks/", "/tmp/a\0.jks"] { assert!(parts(Path::new(bad)).is_err()); }
            assert!(parts(Path::new("/")).is_ok());
            assert!(suffix(FileKind::AndroidKeystore, Path::new("/fictional/STORE.JKS")).is_ok());
            assert!(suffix(FileKind::AndroidKeystore, Path::new("/fictional/store.p12")).is_err());
            assert!(suffix(FileKind::AndroidFirebase, Path::new("/fictional/google-services.JSON")).is_ok());
            assert!(suffix(FileKind::IosFirebase, Path::new("/fictional/GoogleService-Info.PLIST")).is_ok());
            assert!(suffix(FileKind::IosFirebase, Path::new("/fictional/google-services.json")).is_err());
            assert!(suffix(FileKind::IosFirebase, Path::new("/fictional/GoogleService-Info.plist.p12")).is_err());
            assert_eq!(material_limit(FileKind::IosFirebase), 4 * 1024 * 1024);
            assert_eq!(material_limit(FileKind::AscP8), 4 * 1024 * 1024);
            assert!(suffix(FileKind::AscP8, Path::new("/fictional/AuthKey.P8")).is_ok());
            for bad in ["/fictional/p8", "/fictional/key.pem", "/fictional/key.p8.p12"] {
                assert!(suffix(FileKind::AscP8, Path::new(bad)).is_err());
            }
            assert!(suffix(FileKind::AppleP12, Path::new("/fictional/certificate.p12")).is_ok());
            assert!(suffix(FileKind::AppleP12, Path::new("/fictional/certificate.pfx")).is_ok());
            assert!(suffix(FileKind::AppleProfile, Path::new("/fictional/app.mobileprovision")).is_ok());
            assert!(suffix(FileKind::GoogleServiceAccount, Path::new("/fictional/play.json")).is_ok());
        }
        #[test]
        fn unconfirmed_originals_are_not_relabelled_as_known_settlement() {
            let mut book = SourceBook::new();
            assert!(book.not_started()); assert!(!book.settled());
            assert!(book.begin(1, 0).is_ok());
            let index = book.reserve(None, b"/"); assert!(index.is_ok());
            book.slots[0].state = OriginalState::Acquiring;
            book.terminal = true;
            assert!(!book.settled()); // No fake fd, native open, or close is run.
            book.slots[0].state = OriginalState::Unknown;
            assert!(!book.settled());
        }
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
pub(crate) use linux::{SourceBook, capture, capture_public_images, probe_artifact, probe_project, probe_project_path, suffix, path_hint};
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
pub(crate) use linux::{probe_project_excluding_vault, probe_project_excluding_private_roots, probe_vault_exclusion,
    probe_application_directory_exclusion};
#[cfg(all(test, target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
pub(crate) use linux::assert_project_path_source_contracts;

#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
#[path = "asset_source_macos.rs"]
mod macos;
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::{SourceBook, capture, capture_public_images, probe_artifact, probe_project, probe_project_path, probe_project_excluding_vault,
    probe_project_excluding_private_roots, probe_vault_exclusion, probe_application_directory_exclusion, suffix, path_hint};
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::PUBLIC_IMAGES_SOURCE_CONTROL_BYTES;
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::{HistorySources,LocalHistorySources,GhAuthSources,GitReadSources,GitLocalSources};
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::{BackupSources, BackupDestinations};
#[cfg(all(test, debug_assertions, target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::ComponentPair;
#[cfg(all(test, target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use macos::assert_installed_macos_images_source_contract;

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "asset_source_windows.rs"]
mod windows;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
pub(crate) use windows::{SourceBook, capture, capture_public_images, probe_artifact, probe_project, probe_project_excluding_vault,
    probe_project_excluding_private_roots, probe_vault_exclusion, probe_application_directory_exclusion,
    probe_project_path, suffix, path_hint};

#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
mod unsupported {
    use super::*;
    pub(crate) struct SourceBook;
    impl SourceBook { pub(crate) fn new() -> Self { Self } pub(crate) fn settled(&self) -> bool { true } pub(crate) fn not_started(&self) -> bool { true } }
    pub(crate) fn suffix(_: FileKind, _: &Path) -> Result<(), Reason> { Err(Reason::UnsupportedPlatform) }
    pub(crate) fn path_hint(_: &Path) -> Result<(), Reason> { Err(Reason::UnsupportedPlatform) }
    pub(crate) fn capture(_: &mut SourceBook, _: PathBuf, _: &[RegisteredRoot], _: FileKind, _: &mut dyn FnMut() -> bool) -> Result<CapturedSource, Reason> { Err(Reason::UnsupportedPlatform) }
    pub(crate) fn probe_project(_: &mut SourceBook, _: PathBuf, _: &[Arc<OriginWitness>], _: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> { Err(Reason::UnsupportedPlatform) }
    pub(crate) fn probe_project_path(_: &mut SourceBook, _: &RegisteredRoot, _: PathBuf, _: ProjectPathField, _: &mut dyn FnMut() -> bool) -> Result<ProjectPathProbe, Reason> { Err(Reason::UnsupportedPlatform) }
}
#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
pub(crate) use unsupported::{SourceBook, capture, probe_project, probe_project_path, suffix, path_hint};

// Public-image platform adapters are purpose-specific. A project probe or a
// credential picker never qualifies this separate multi-file operation.
#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
pub(crate) fn capture_public_images(_: &mut SourceBook, _: Vec<PathBuf>, _: &RegisteredRoot, _: usize,
    _: &mut dyn FnMut() -> bool, _: &mut dyn FnMut(Reason)) -> Result<CapturedPublicImageBatch, Reason> { Err(Reason::UnsupportedPlatform) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permission_rule_is_not_owner_or_single_link_policy() {
        assert!(private_file(0o100400)); assert!(private_file(0o100600)); assert!(private_file(0o100700));
        assert!(!private_file(0o100640)); assert!(!private_file(0o100604));
        let identity = DirectoryIdentity { dev: 1, ino: 2, mode: 0o100600, uid: 9876, gid: 4321 };
        let file = FileIdentity { common: identity, nlink: 9, size: 12, mtime: (1, 2), ctime: (3, 4) };
        assert!(private_file(file.common.mode)); assert!(file.nlink > 1);
    }
    #[test]
    fn physical_directory_identity_ignores_sibling_timestamp_and_link_churn() {
        let a = DirectoryIdentity { dev: 1, ino: 2, mode: 0o40755, uid: 1, gid: 1 };
        let mut b = a; assert!(a == b); b.ino = 3; assert!(!a.same_object(b));
        b = a; b.mode = 0o40700; assert!(a.same_object(b)); assert!(a != b);
    }
    #[test]
    fn complete_roster_is_refused_before_any_open_when_over_capacity() {
        assert!(roster_limit([510], 1).is_ok()); assert!(roster_limit([511], 1).is_err());
        assert!(roster_limit([127; 32], 0).is_err());
    }
    #[test]
    fn workflow_registration_compares_full_native_facts_path_and_generation() {
        use crate::edit_owner::WorkflowRegistration;
        let identity = DirectoryIdentity { dev:u64::MAX,ino:u64::MAX,mode:0o40750,uid:u32::MAX,gid:u32::MAX-1 };
        let wire = identity.workflow_identity();
        assert_eq!(wire.device,u64::MAX.to_string()); assert_eq!(wire.inode,u64::MAX.to_string());
        assert_eq!((wire.mode,wire.uid,wire.gid),(0o40750,u32::MAX,u32::MAX-1));
        let original = WorkflowRegistration { generation:7,root:RegisteredRoot { path:PathBuf::from("/inert/project"),identity: ProjectIdentity::Posix(identity) } };
        assert!(original == original.clone());
        for altered in [DirectoryIdentity { dev:1,..identity },DirectoryIdentity { ino:1,..identity },
            DirectoryIdentity { mode:0o40700,..identity },DirectoryIdentity { uid:1,..identity },DirectoryIdentity { gid:1,..identity }] {
            let mut changed = original.clone(); changed.root.identity = ProjectIdentity::Posix(altered); assert!(original != changed);
        }
        let mut changed = original.clone(); changed.root.path = PathBuf::from("/inert/other"); assert!(original != changed);
        let mut changed = original.clone(); changed.generation += 1; assert!(original != changed);
        // Value comparisons only: no stat/open, filesystem or registration.
    }
    #[test]
    fn windows_project_ids_preserve_all_bits_and_cannot_project_posix_authority() {
        let original = ProjectIdentity::Windows { volume: u64::MAX, file_id: [0xff; 16] };
        assert!(original.posix().is_err());
        for byte in 0..16 {
            let mut changed = [0xff; 16]; changed[byte] = 0xfe;
            assert!(original != ProjectIdentity::Windows { volume: u64::MAX, file_id: changed });
        }
        assert!(original != ProjectIdentity::Windows { volume: u64::MAX - 1, file_id: [0xff; 16] });
        let posix = DirectoryIdentity::synthetic_evidence_identity();
        assert!(ProjectIdentity::Posix(posix).posix().is_ok_and(|actual| actual == posix));
        assert!(original != ProjectIdentity::Posix(posix));
        let posix_root = RegisteredRoot { path: PathBuf::from(if cfg!(windows) { r"C:\inert-project" } else { "/inert-project" }),
            identity: ProjectIdentity::Posix(posix) };
        assert!(crate::candidate_evidence_protocol::params(&posix_root).is_ok());
        let win_root = RegisteredRoot { path: PathBuf::from(r"C:\inert-project"), identity: original.clone() };
        let win_params = crate::candidate_evidence_protocol::params(&win_root).unwrap();
        assert_eq!(win_params["expectedRoot"]["mode"], 0o040777);
        assert_eq!(win_params["expectedRoot"]["uid"], 0);
        assert_eq!(win_params["expectedRoot"]["gid"], 0);
        // Cross-platform POSIX path with Windows identity and zero Windows file_id are refused.
        let mismatched = RegisteredRoot { path: PathBuf::from("/inert-project"), identity: original };
        assert!(crate::candidate_evidence_protocol::params(&mismatched).is_err());
        let zero_id = RegisteredRoot { path: PathBuf::from(r"C:\inert-project"),
            identity: ProjectIdentity::Windows { volume: 1, file_id: [0; 16] } };
        assert!(crate::candidate_evidence_protocol::params(&zero_id).is_err());
    }
}
