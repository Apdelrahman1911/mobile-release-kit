//! Read-only Windows project and credential-source custody, not a write backend.
use super::*;
use mrk_windows_installed_native as native;

// The existing operation owns this book outside its blocking worker. Native
// output cells/handles survive a worker panic or uncertain completion here.
pub(crate) struct SourceBook { project: native::ProjectBook }
impl SourceBook {
    pub(crate) fn new() -> Self { Self { project: native::ProjectBook::new() } }
    pub(crate) fn settled(&self) -> bool { self.project.settled() }
    pub(crate) fn not_started(&self) -> bool { self.project.never_started() }
    pub(crate) fn retained_bytes(&self) -> Option<usize> { Some(std::mem::size_of::<Self>()) }
    pub(crate) fn retire_application_probe(&mut self) -> bool { self.settled() || self.not_started() }
    #[cfg(test)]
    pub(crate) fn unstarted_backing_data() -> Self { Self::new() }
}
fn reason(error: native::Error) -> Reason {
    match error {
        native::Error::Unknown | native::Error::State => Reason::CleanupUnknown,
        native::Error::Bounds => Reason::Capacity,
        native::Error::Unavailable | native::Error::Unsafe => Reason::SourceRefused,
    }
}
fn source_reason(error: native::CredentialError) -> Reason {
    match error {
        native::CredentialError::Native(error) => reason(error),
        native::CredentialError::SourceChanged => Reason::SourceChanged,
        native::CredentialError::ProjectOverlap => Reason::ProjectOverlap,
        native::CredentialError::ExclusionUnconfirmed => Reason::ExclusionUnconfirmed,
        native::CredentialError::MaterialLimit => Reason::MaterialLimit,
    }
}
fn completed<T>(result: Result<T, native::CredentialError>, cancelled: bool) -> Result<T, Reason> {
    // Definite cancellation is not proof that an uncertain original retired.
    if matches!(result, Err(native::CredentialError::Native(native::Error::Unknown | native::Error::State))) {
        return Err(Reason::CleanupUnknown);
    }
    if cancelled { return Err(Reason::UserCancelled); }
    result.map_err(source_reason)
}
pub(crate) fn path_hint(path: &Path) -> Result<(), Reason> {
    let path = path.to_str().ok_or(Reason::SourceRefused)?;
    native::project_path_hint(path).map_err(reason)
}
pub(crate) fn probe_project(book: &mut SourceBook, path: PathBuf, origins: &[Arc<OriginWitness>],
    stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
    if origins.len() > 32 { return Err(Reason::Capacity); }
    let spelling = path.to_str().ok_or(Reason::SourceRefused)?;
    let mut borrowed = Vec::new(); borrowed.try_reserve_exact(origins.len()).map_err(|_| Reason::Capacity)?;
    for origin in origins { borrowed.push(origin.as_ref()); }
    let mut cancelled = false;
    let result = book.project.probe_excluding_credentials_once(spelling, &borrowed, &mut || {
        let stopped = stop(); cancelled |= stopped; stopped
    });
    let identity = completed(result, cancelled)?;
    Ok(ProjectProbe {
        path,
        identity: ProjectIdentity::Windows { volume: identity.volume_serial, file_id: identity.file_id },
        application_exclusion: None,
    })
}

fn ntfs_dir_identity(key: native::ntfs_private::NtfsFileKey, uid: u32) -> DirectoryIdentity {
    DirectoryIdentity::vault_original(key.volume, key.inode, key.attributes, uid, 0)
}

fn open_windows_dir_chain(path: &Path, stop: &mut dyn FnMut() -> bool) -> Result<Vec<DirectoryIdentity>, Reason> {
    use std::path::Component;
    if stop() { return Err(Reason::UserCancelled); }
    path_hint(path)?;
    let uid = native::ntfs_private::current_user_uid().map_err(|_| Reason::SourceRefused)?;
    let mut built = PathBuf::new();
    let mut chain = Vec::new();
    for component in path.components() {
        if stop() { return Err(Reason::UserCancelled); }
        match component {
            Component::Prefix(prefix) => { built.push(prefix.as_os_str()); }
            Component::RootDir => {
                built.push(component.as_os_str());
                let file = native::ntfs_private::open_dir_nofollow(&built).map_err(|_| Reason::ExclusionUnconfirmed)?;
                let key = native::ntfs_private::file_key(&file).map_err(|_| Reason::ExclusionUnconfirmed)?;
                let _ = native::ntfs_private::close_file(file);
                chain.push(ntfs_dir_identity(key, uid));
            }
            Component::Normal(name) => {
                built.push(name);
                let file = native::ntfs_private::open_dir_nofollow(&built).map_err(|_| Reason::ExclusionUnconfirmed)?;
                let key = native::ntfs_private::file_key(&file).map_err(|_| Reason::ExclusionUnconfirmed)?;
                let _ = native::ntfs_private::close_file(file);
                chain.push(ntfs_dir_identity(key, uid));
            }
            Component::CurDir | Component::ParentDir => return Err(Reason::SourceRefused),
        }
    }
    if chain.is_empty() { return Err(Reason::SourceRefused); }
    Ok(chain)
}

fn matches_registered_windows(actual: DirectoryIdentity, registered: &RegisteredRoot) -> bool {
    let (dev, ino) = registered.identity.service_identity();
    actual.service_identity() == (dev, ino)
}

fn reject_windows_overlap(project_chain: &[DirectoryIdentity], other_chain: &[DirectoryIdentity]) -> Result<(), Reason> {
    let project_root = *project_chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
    let other_root = *other_chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
    for ancestor in project_chain {
        if ancestor.same_object(other_root) { return Err(Reason::ProjectOverlap); }
    }
    for ancestor in other_chain {
        if ancestor.same_object(project_root) { return Err(Reason::ProjectOverlap); }
    }
    Ok(())
}

pub(crate) fn probe_project_excluding_vault(book: &mut SourceBook, path: PathBuf, origins: &[Arc<OriginWitness>],
    vault: Option<&RegisteredRoot>, stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
    probe_project_excluding_private_roots(book, path, origins, vault, None, stop)
}

pub(crate) fn probe_project_excluding_private_roots(book: &mut SourceBook, path: PathBuf,
    origins: &[Arc<OriginWitness>], vault: Option<&RegisteredRoot>, application: Option<&RegisteredRoot>,
    stop: &mut dyn FnMut() -> bool) -> Result<ProjectProbe, Reason> {
    let mut probe = probe_project(book, path.clone(), origins, stop)?;
    let project_chain = open_windows_dir_chain(&path, stop)?;
    if let Some(vault) = vault {
        let vault_chain = open_windows_dir_chain(&vault.path, stop)?;
        let actual = *vault_chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
        if !matches_registered_windows(actual, vault) { return Err(Reason::ExclusionUnconfirmed); }
        reject_windows_overlap(&project_chain, &vault_chain)?;
    }
    if let Some(application) = application {
        let app_chain = open_windows_dir_chain(&application.path, stop)?;
        let actual = *app_chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
        if !matches_registered_windows(actual, application) { return Err(Reason::ExclusionUnconfirmed); }
        reject_windows_overlap(&project_chain, &app_chain)?;
    }
    probe.application_exclusion = application.cloned();
    Ok(probe)
}

pub(crate) fn probe_vault_exclusion(_book: &mut SourceBook, vault: Option<&RegisteredRoot>,
    projects: &[RegisteredRoot], stop: &mut dyn FnMut() -> bool) -> Result<VaultAbsentExclusion, Reason> {
    if projects.len() > 32 { return Err(Reason::Capacity); }
    let vault_chain = if let Some(vault) = vault {
        let chain = open_windows_dir_chain(&vault.path, stop)?;
        let actual = *chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
        if !matches_registered_windows(actual, vault) { return Err(Reason::ExclusionUnconfirmed); }
        Some(chain)
    } else { None };
    let mut project_roots = Vec::new();
    project_roots.try_reserve_exact(projects.len()).map_err(|_| Reason::Capacity)?;
    for project in projects {
        let chain = open_windows_dir_chain(&project.path, stop)?;
        let actual = *chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
        if !matches_registered_windows(actual, project) { return Err(Reason::ExclusionUnconfirmed); }
        if let Some(vault_chain) = &vault_chain { reject_windows_overlap(&chain, vault_chain)?; }
        project_roots.push(actual);
    }
    Ok(VaultAbsentExclusion { project_roots })
}

pub(crate) fn probe_application_directory_exclusion(_book: &mut SourceBook, app_data: &Path,
    projects: &[RegisteredRoot], stop: &mut dyn FnMut() -> bool) -> Result<ApplicationDirectoryExclusion, Reason> {
    if projects.len() > 64 || app_data.file_name().and_then(|v| v.to_str()) != Some("dev.mobile-release-kit.desktop") {
        return Err(Reason::SourceRefused);
    }
    path_hint(app_data)?;
    let parent_path = app_data.parent().ok_or(Reason::SourceRefused)?;
    let mut app_chain = open_windows_dir_chain(parent_path, stop)?;
    let parent = *app_chain.last().ok_or(Reason::SourceRefused)?;
    let uid = native::ntfs_private::current_user_uid().map_err(|_| Reason::SourceRefused)?;
    let leaf_name = app_data.file_name().and_then(|v| v.to_str()).ok_or(Reason::SourceRefused)?;
    if stop() { return Err(Reason::UserCancelled); }
    let existing = match native::ntfs_private::named_key(parent_path, leaf_name).map_err(|_| Reason::SourceRefused)? {
        Some(key) => {
            if !key.is_dir() || key.is_reparse() { return Err(Reason::SourceRefused); }
            let leaf_file = native::ntfs_private::open_dir_nofollow(app_data).map_err(|_| Reason::SourceChanged)?;
            let leaf_key = native::ntfs_private::file_key(&leaf_file).map_err(|_| Reason::SourceChanged)?;
            let _ = native::ntfs_private::close_file(leaf_file);
            if leaf_key.volume != key.volume || leaf_key.inode != key.inode { return Err(Reason::SourceChanged); }
            let id = ntfs_dir_identity(leaf_key, uid);
            app_chain.push(id);
            Some(id)
        }
        None => None,
    };
    for project in projects {
        let project_chain = open_windows_dir_chain(&project.path, stop)?;
        let actual = *project_chain.last().ok_or(Reason::ExclusionUnconfirmed)?;
        if !matches_registered_windows(actual, project) { return Err(Reason::ExclusionUnconfirmed); }
        if existing.is_some() {
            reject_windows_overlap(&project_chain, &app_chain)?;
        } else {
            for ancestor in &app_chain {
                if ancestor.same_object(actual) { return Err(Reason::ProjectOverlap); }
            }
        }
    }
    if existing.is_none() {
        if stop() { return Err(Reason::UserCancelled); }
        if native::ntfs_private::named_key(parent_path, leaf_name).map_err(|_| Reason::SourceChanged)?.is_some() {
            return Err(Reason::SourceChanged);
        }
    }
    Ok(ApplicationDirectoryExclusion { path: app_data.to_owned(), projects: projects.to_vec(), parent, existing })
}

/// Full cross-platform credential file kinds on Windows.
pub(crate) fn suffix(kind: FileKind, path: &Path) -> Result<(), Reason> {
    let allowed: &[&str] = match kind {
        FileKind::AndroidKeystore => &["jks", "keystore"],
        FileKind::AndroidFirebase => &["json"],
        FileKind::IosFirebase => &["plist"],
        FileKind::AppleP12 => &["p12"],
        FileKind::AppleProfile => &["mobileprovision"],
        FileKind::AscP8 => &["p8"],
        FileKind::GoogleServiceAccount => &["json"],
    };
    let extension = path.extension().and_then(|extension| extension.to_str()).ok_or(Reason::UnsupportedFormat)?;
    if !allowed.iter().any(|allowed| extension.eq_ignore_ascii_case(allowed)) { return Err(Reason::UnsupportedFormat); }
    path_hint(path)
}
pub(crate) fn capture(book: &mut SourceBook, path: PathBuf, roots: &[RegisteredRoot], kind: FileKind,
    stop: &mut dyn FnMut() -> bool) -> Result<CapturedSource, Reason> {
    suffix(kind, &path)?;
    if roots.len() > 64 { return Err(Reason::Capacity); }
    let spelling = path.to_str().ok_or(Reason::SourceRefused)?;
    let mut projects = Vec::new(); projects.try_reserve_exact(roots.len()).map_err(|_| Reason::Capacity)?;
    for root in roots {
        let identity = match root.identity {
            ProjectIdentity::Windows { volume, file_id } => native::FileIdentity { volume_serial: volume, file_id },
            ProjectIdentity::Posix(_) => return Err(Reason::UnsupportedPlatform),
        };
        projects.push(native::RegisteredProject { path: root.path.to_str().ok_or(Reason::SourceRefused)?, identity });
    }
    let mut cancelled = false;
    let result = book.project.capture_credential_once(spelling, &projects, material_limit(kind), &mut || {
        let stopped = stop(); cancelled |= stopped; stopped
    });
    let captured = completed(result, cancelled)?;
    Ok(CapturedSource { bytes: captured.bytes, origin: Arc::new(captured.origin) })
}

// A credential source is not a metadata descendant-selector or a write lease.
// That separate picker route remains refused before native acquisition.
pub(crate) fn probe_project_path(_: &mut SourceBook, _: &RegisteredRoot, _: PathBuf, _: ProjectPathField,
    _: &mut dyn FnMut() -> bool) -> Result<ProjectPathProbe, Reason> { Err(Reason::UnsupportedPlatform) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_source_suffixes_are_scoped_and_never_normalize_a_path() {
        for (kind, path) in [
            (FileKind::AndroidKeystore, r"C:\private\release.JKS"),
            (FileKind::AndroidKeystore, r"C:\private\release.keystore"),
            (FileKind::AndroidFirebase, r"C:\private\google-services.json"),
            (FileKind::IosFirebase, r"C:\private\GoogleService-Info.plist"),
        ] { assert!(suffix(kind, Path::new(path)).is_ok()); }
        for path in [r"C:\private\release.p12", r"C:\private\release.jks.", r"C:\private\..\release.jks",
            r"\\server\private\release.jks", r"C:\private\release.jks:stream", r"C:\private\\release.jks"] {
            assert!(suffix(FileKind::AndroidKeystore, Path::new(path)).is_err());
        }
        assert!(suffix(FileKind::AscP8, Path::new(r"C:\private\AuthKey.p8")).is_ok());
        assert!(suffix(FileKind::AppleP12, Path::new(r"C:\private\dist.p12")).is_ok());
        assert!(suffix(FileKind::AppleProfile, Path::new(r"C:\private\app.mobileprovision")).is_ok());
        assert!(suffix(FileKind::GoogleServiceAccount, Path::new(r"C:\private\play.json")).is_ok());
    }
    #[test]
    fn windows_source_refusals_preserve_no_acquisition_and_descendant_scope() {
        let mut source = SourceBook::new();
        let path = PathBuf::from(r"C:\project");
        let root = RegisteredRoot { path: path.clone(), identity: ProjectIdentity::Windows { volume: 1, file_id: [1; 16] } };
        assert!(capture(&mut source, path.clone(), &[root.clone()], FileKind::AndroidFirebase, &mut || false).is_err());
        assert!(probe_project_path(&mut source, &root, path, ProjectPathField::VersionSource, &mut || false).is_err());
        assert!(source.not_started()); assert!(!source.settled());
    }
    #[test]
    fn windows_source_unknown_dominates_stop_and_errors_remain_specific() {
        for error in [native::Error::Unknown, native::Error::State] {
            assert_eq!(completed::<()>(Err(native::CredentialError::Native(error)), true), Err(Reason::CleanupUnknown));
        }
        assert_eq!(completed(Ok(()), true), Err(Reason::UserCancelled));
        assert_eq!(completed::<()>(Err(native::CredentialError::Native(native::Error::Unsafe)), false), Err(Reason::SourceRefused));
        assert_eq!(completed::<()>(Err(native::CredentialError::ProjectOverlap), false), Err(Reason::ProjectOverlap));
        assert_eq!(completed::<()>(Err(native::CredentialError::ExclusionUnconfirmed), false), Err(Reason::ExclusionUnconfirmed));
        assert_eq!(completed::<()>(Err(native::CredentialError::MaterialLimit), false), Err(Reason::MaterialLimit));
    }
}
