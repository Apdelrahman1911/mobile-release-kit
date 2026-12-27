//! Read-only Windows project and credential-source custody, not a write backend.
use super::*;
use std::io::Read;
use mrk_windows_installed_native as native;

// The existing operation owns this book outside its blocking worker. Native
// output cells/handles survive a worker panic or uncertain completion here.
pub(crate) struct SourceBook {
    project: native::ProjectBook,
    ntfs_begun: bool,
    ntfs_settled: bool,
}
impl SourceBook {
    pub(crate) fn new() -> Self {
        Self { project: native::ProjectBook::new(), ntfs_begun: false, ntfs_settled: false }
    }
    pub(crate) fn settled(&self) -> bool {
        if self.ntfs_begun { self.ntfs_settled } else { self.project.settled() }
    }
    pub(crate) fn not_started(&self) -> bool {
        !self.ntfs_begun && self.project.never_started()
    }
    fn begin_ntfs(&mut self) -> Result<(), Reason> {
        if self.ntfs_begun || !self.project.never_started() { return Err(Reason::CleanupUnknown); }
        self.ntfs_begun = true;
        Ok(())
    }
    fn finish_ntfs(&mut self, all_closed: bool) -> Result<(), Reason> {
        if all_closed { self.ntfs_settled = true; Ok(()) }
        else { self.ntfs_settled = false; Err(Reason::CleanupUnknown) }
    }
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
        FileKind::AppleP12 => &["p12", "pfx"],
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

fn ntfs_file_identity(key: native::ntfs_private::NtfsFileKey, uid: u32) -> FileIdentity {
    FileIdentity {
        common: DirectoryIdentity::vault_original(key.volume, key.inode, key.attributes, uid, 0),
        nlink: key.links,
        size: key.size,
        mtime: key.modified,
        ctime: key.changed,
    }
}

fn close_tracked_files(handles: &mut Vec<std::fs::File>, failed: &mut dyn FnMut(Reason)) -> bool {
    let mut all_closed = true;
    while let Some(file) = handles.pop() {
        if native::ntfs_private::close_file(file).is_err() {
            all_closed = false;
            failed(Reason::CleanupUnknown);
        }
    }
    all_closed
}

fn open_windows_dir_chain_tracked(
    path: &Path,
    uid: u32,
    handles: &mut Vec<std::fs::File>,
    stop: &mut dyn FnMut() -> bool,
) -> Result<(Vec<DirectoryIdentity>, Vec<native::ntfs_private::NtfsFileKey>), Reason> {
    use std::path::Component;
    if stop() { return Err(Reason::UserCancelled); }
    path_hint(path)?;
    let mut built = PathBuf::new();
    let mut chain = Vec::new();
    let mut keys = Vec::new();
    for component in path.components() {
        if stop() { return Err(Reason::UserCancelled); }
        match component {
            Component::Prefix(prefix) => { built.push(prefix.as_os_str()); }
            Component::RootDir | Component::Normal(_) => {
                built.push(component.as_os_str());
                let file = native::ntfs_private::open_dir_nofollow(&built).map_err(|_| Reason::SourceRefused)?;
                let key = match native::ntfs_private::file_key(&file) {
                    Ok(key) => key,
                    Err(_) => { handles.push(file); return Err(Reason::SourceRefused); }
                };
                handles.push(file);
                if !key.is_dir() || key.is_reparse() { return Err(Reason::SourceRefused); }
                chain.push(ntfs_dir_identity(key, uid));
                keys.push(key);
            }
            Component::CurDir | Component::ParentDir => return Err(Reason::SourceRefused),
        }
    }
    if chain.is_empty() { return Err(Reason::SourceRefused); }
    Ok((chain, keys))
}

fn windows_artifact_identity(key: native::ntfs_private::NtfsFileKey, uid: u32) -> Result<crate::artifact_inspection_protocol::OriginalIdentity, Reason> {
    use crate::artifact_inspection_protocol::{Kind, OriginalIdentity};
    if !key.is_regular() || key.is_reparse() || key.links != 1 || key.inode == 0 {
        return Err(Reason::SourceRefused);
    }
    let mtime_nanos = u32::try_from(key.modified.1).map_err(|_| Reason::SourceRefused)?;
    let ctime_nanos = u32::try_from(key.changed.1).map_err(|_| Reason::SourceRefused)?;
    let observed = OriginalIdentity {
        device: key.volume.to_string(),
        inode: key.inode.to_string(),
        mode: 0o100600,
        uid,
        gid: 0,
        nlink: key.links.to_string(),
        bytes: key.size.to_string(),
        mtime_seconds: key.modified.0.to_string(),
        mtime_nanos,
        ctime_seconds: key.changed.0.to_string(),
        ctime_nanos,
        flags: key.attributes,
    };
    if !observed.valid(Kind::File) { return Err(Reason::SourceRefused); }
    Ok(observed)
}

fn windows_artifact_suffix(path: &Path) -> Result<String, Reason> {
    path_hint(path)?;
    let leaf = path.file_name().and_then(|v| v.to_str()).ok_or(Reason::SourceRefused)?;
    if !crate::artifact_inspection_protocol::label(leaf) { return Err(Reason::SourceRefused); }
    let ext = path.extension().and_then(|v| v.to_str()).ok_or(Reason::UnsupportedFormat)?;
    if !(ext.eq_ignore_ascii_case("aab") || ext.eq_ignore_ascii_case("apk") || ext.eq_ignore_ascii_case("ipa")) {
        return Err(Reason::UnsupportedFormat);
    }
    let mut label = String::new();
    label.try_reserve_exact(leaf.len()).map_err(|_| Reason::Capacity)?;
    label.push_str(leaf);
    if label.capacity() > 255 { return Err(Reason::Capacity); }
    Ok(label)
}

/// Same existing SourceBook, retained OUTSIDE the worker by its OriginalWork.
/// Enforces non-reparse regular file, `.aab`/`.apk`/`.ipa` suffix, and owner/immutable DACL.
pub(crate) fn probe_artifact(
    book: &mut SourceBook,
    root: &RegisteredRoot,
    path: PathBuf,
    role: crate::artifact_inspection_protocol::Role,
    stop: &mut dyn FnMut() -> bool,
) -> Result<ArtifactProbe, Reason> {
    use crate::artifact_inspection_protocol::{Kind, Role};
    if role != Role::Artifact { return Err(Reason::UnsupportedPlatform); }
    if path.capacity() > PATH_LIMIT { return Err(Reason::Capacity); }
    path_hint(&root.path)?;
    let label = windows_artifact_suffix(&path)?;
    let parent_path = path.parent().ok_or(Reason::SourceRefused)?;
    path_hint(parent_path)?;
    if stop() { return Err(Reason::UserCancelled); }
    book.begin_ntfs()?;
    let mut handles: Vec<std::fs::File> = Vec::new();
    let result = (|| {
        let uid = native::ntfs_private::current_user_uid().map_err(|_| Reason::SourceRefused)?;
        let (root_chain, _) = open_windows_dir_chain_tracked(&root.path, uid, &mut handles, stop)?;
        let actual_root = *root_chain.last().ok_or(Reason::SourceRefused)?;
        if !matches_registered_windows(actual_root, root) { return Err(Reason::SourceChanged); }
        let _ = open_windows_dir_chain_tracked(parent_path, uid, &mut handles, stop)?;
        if stop() { return Err(Reason::UserCancelled); }
        let before = native::ntfs_private::named_key(parent_path, &label)
            .map_err(|_| Reason::SourceRefused)?
            .ok_or(Reason::SourceRefused)?;
        if !before.is_regular() || before.is_reparse() || before.links != 1 {
            return Err(Reason::SourceRefused);
        }
        let file = native::ntfs_private::open_file_nofollow(&path, true, false, false)
            .map_err(|_| Reason::SourceRefused)?;
        let key = match native::ntfs_private::file_key(&file) {
            Ok(key) => key,
            Err(_) => { handles.push(file); return Err(Reason::SourceRefused); }
        };
        if key != before {
            handles.push(file);
            return Err(Reason::SourceChanged);
        }
        let dacl_ok = match native::ntfs_private::verify_immutable_or_owner_only_dacl(&file) {
            Ok(ok) => ok,
            Err(_) => { handles.push(file); return Err(Reason::SourceRefused); }
        };
        if !dacl_ok {
            handles.push(file);
            return Err(Reason::SourceRefused);
        }
        let identity = match windows_artifact_identity(key, uid) {
            Ok(id) => id,
            Err(reason) => { handles.push(file); return Err(reason); }
        };
        if stop() {
            handles.push(file);
            return Err(Reason::UserCancelled);
        }
        let after_handle = match native::ntfs_private::file_key(&file) {
            Ok(k) => k,
            Err(_) => { handles.push(file); return Err(Reason::SourceChanged); }
        };
        handles.push(file);
        let after_named = native::ntfs_private::named_key(parent_path, &label)
            .map_err(|_| Reason::SourceChanged)?
            .ok_or(Reason::SourceChanged)?;
        if after_handle != before || after_named != before {
            return Err(Reason::SourceChanged);
        }
        Ok(ArtifactProbe { path: path.clone(), label, kind: Kind::File, identity })
    })();
    let all_closed = close_tracked_files(&mut handles, &mut |_| {});
    book.finish_ntfs(all_closed)?;
    if stop() { return Err(Reason::UserCancelled); }
    result
}

fn windows_relative_under_root(root: &Path, path: &Path) -> Result<Option<String>, Reason> {
    path_hint(root)?;
    path_hint(path)?;
    let root_str = root.to_str().ok_or(Reason::SourceRefused)?;
    let path_str = path.to_str().ok_or(Reason::SourceRefused)?;
    let root_parts: Vec<&str> = root_str.split('\\').filter(|s| !s.is_empty()).collect();
    let path_parts: Vec<&str> = path_str.split('\\').filter(|s| !s.is_empty()).collect();
    if path_parts.len() <= root_parts.len()
        || !path_parts[..root_parts.len()].iter().zip(&root_parts).all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return Ok(None);
    }
    let relative = path_parts[root_parts.len()..].join("/");
    if relative.is_empty() || relative.len() > PATH_LIMIT || relative.contains('\\')
        || relative.chars().any(char::is_control)
        || relative.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(Reason::SourceRefused);
    }
    Ok(Some(relative))
}

fn windows_project_path_spelling(root: &Path, path: &Path, field: ProjectPathField) -> Result<(Vec<String>, String), Reason> {
    let Some(relative) = windows_relative_under_root(root, path)? else {
        return Err(Reason::SourceRefused);
    };
    if !crate::release_version_protocol::relative_display_path(&relative)
        || !field.accepts_basename(relative.rsplit('/').next().ok_or(Reason::SourceRefused)?)
    {
        return Err(Reason::SourceRefused);
    }
    let relative_path = crate::asset_commands::copy_text(&relative).map_err(|error| error.reason)?;
    let tail: Vec<String> = relative.split('/').map(str::to_owned).collect();
    Ok((tail, relative_path))
}

/// Validates a project-relative directory or file descendant on Windows using
/// non-reparse NTFS handle traversal and explicit handle settlement.
pub(crate) fn probe_project_path(
    book: &mut SourceBook,
    root: &RegisteredRoot,
    path: PathBuf,
    field: ProjectPathField,
    stop: &mut dyn FnMut() -> bool,
) -> Result<ProjectPathProbe, Reason> {
    if path.capacity() > PATH_LIMIT { return Err(Reason::Capacity); }
    let (tail, relative_path) = windows_project_path_spelling(&root.path, &path, field)?;
    let (leaf_name, parent_tail) = tail.split_last().ok_or(Reason::SourceRefused)?;
    if stop() { return Err(Reason::UserCancelled); }
    book.begin_ntfs()?;
    let mut handles: Vec<std::fs::File> = Vec::new();
    let result = (|| {
        let uid = native::ntfs_private::current_user_uid().map_err(|_| Reason::SourceRefused)?;
        let (root_chain, root_keys) = open_windows_dir_chain_tracked(&root.path, uid, &mut handles, stop)?;
        let actual_root = *root_chain.last().ok_or(Reason::SourceRefused)?;
        let root_volume = root_keys.last().ok_or(Reason::SourceRefused)?.volume;
        if !matches_registered_windows(actual_root, root) { return Err(Reason::SourceChanged); }
        let mut current = root.path.clone();
        for part in parent_tail {
            if stop() { return Err(Reason::UserCancelled); }
            current.push(part);
            let dir = native::ntfs_private::open_dir_nofollow(&current).map_err(|_| Reason::SourceRefused)?;
            let key = match native::ntfs_private::file_key(&dir) {
                Ok(key) => key,
                Err(_) => { handles.push(dir); return Err(Reason::SourceRefused); }
            };
            handles.push(dir);
            if !key.is_dir() || key.is_reparse() || key.volume != root_volume {
                return Err(Reason::SourceRefused);
            }
        }
        let parent_dir = current.clone();
        current.push(leaf_name);
        if stop() { return Err(Reason::UserCancelled); }
        let before = native::ntfs_private::named_key(&parent_dir, leaf_name)
            .map_err(|_| Reason::SourceRefused)?
            .ok_or(Reason::SourceRefused)?;
        if before.is_reparse() || before.volume != root_volume {
            return Err(Reason::SourceRefused);
        }
        if field.directory() {
            if !before.is_dir() { return Err(Reason::SourceRefused); }
            let leaf = native::ntfs_private::open_dir_nofollow(&current).map_err(|_| Reason::SourceRefused)?;
            let key = match native::ntfs_private::file_key(&leaf) {
                Ok(k) => k,
                Err(_) => { handles.push(leaf); return Err(Reason::SourceRefused); }
            };
            handles.push(leaf);
            if !key.is_dir() || key.is_reparse() || key.volume != before.volume || key.inode != before.inode {
                return Err(Reason::SourceChanged);
            }
            let after = native::ntfs_private::named_key(&parent_dir, leaf_name)
                .map_err(|_| Reason::SourceChanged)?
                .ok_or(Reason::SourceChanged)?;
            if after.volume != before.volume || after.inode != before.inode || !after.is_dir() {
                return Err(Reason::SourceChanged);
            }
        } else {
            if !before.is_regular() || before.links != 1 { return Err(Reason::SourceRefused); }
            let leaf = native::ntfs_private::open_file_nofollow(&current, true, false, false)
                .map_err(|_| Reason::SourceRefused)?;
            let key = match native::ntfs_private::file_key(&leaf) {
                Ok(k) => k,
                Err(_) => { handles.push(leaf); return Err(Reason::SourceRefused); }
            };
            handles.push(leaf);
            if key != before { return Err(Reason::SourceChanged); }
            let after = native::ntfs_private::named_key(&parent_dir, leaf_name)
                .map_err(|_| Reason::SourceChanged)?
                .ok_or(Reason::SourceChanged)?;
            if after != before { return Err(Reason::SourceChanged); }
        }
        Ok(ProjectPathProbe { relative_path })
    })();
    let all_closed = close_tracked_files(&mut handles, &mut |_| {});
    book.finish_ntfs(all_closed)?;
    if stop() { return Err(Reason::UserCancelled); }
    result
}

/// Bounded read-only capture of non-reparse `.png`/`.jpg`/`.jpeg` public store
/// listing images on Windows, retaining explicit handle settlement and source
/// object exclusion metadata.
pub(crate) fn capture_public_images(
    book: &mut SourceBook,
    paths: Vec<PathBuf>,
    root: &RegisteredRoot,
    byte_limit: usize,
    stop: &mut dyn FnMut() -> bool,
    failed: &mut dyn FnMut(Reason),
) -> Result<CapturedPublicImageBatch, Reason> {
    use sha2::{Digest, Sha256};
    if !(1..=PUBLIC_IMAGE_FILES).contains(&paths.len())
        || paths.capacity() > PUBLIC_IMAGE_FILES
        || paths.iter().any(|path| path.capacity() > PATH_LIMIT)
        || !(1..=PUBLIC_IMAGE_BATCH_BYTES).contains(&byte_limit)
    {
        return Err(Reason::MaterialLimit);
    }
    path_hint(&root.path)?;
    let mut names = Vec::new();
    names.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
    let mut leaf_names = Vec::new();
    leaf_names.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
    for (ordinal, path) in paths.iter().enumerate() {
        path_hint(path)?;
        let leaf = path.file_name().and_then(|v| v.to_str()).ok_or(Reason::SourceRefused)?;
        names.push(public_image_display_name(leaf.as_bytes(), ordinal)?);
        leaf_names.push(leaf.to_owned());
    }
    book.begin_ntfs()?;
    let mut dir_handles: Vec<std::fs::File> = Vec::new();
    let mut file_handles: Vec<std::fs::File> = Vec::new();
    let result = (|| {
        let uid = native::ntfs_private::current_user_uid().map_err(|_| Reason::SourceRefused)?;
        let (root_chain, _) = open_windows_dir_chain_tracked(&root.path, uid, &mut dir_handles, stop)?;
        let root_id = *root_chain.last().ok_or(Reason::SourceRefused)?;
        if !matches_registered_windows(root_id, root) { return Err(Reason::SourceChanged); }
        let root_depth = root_chain.len() - 1;
        let mut admitted = Vec::new();
        admitted.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
        let mut protected_sources = Vec::new();
        protected_sources.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
        let mut total = 0usize;
        for (index, (path, leaf_name)) in paths.iter().zip(&leaf_names).enumerate() {
            let parent_path = path.parent().ok_or(Reason::SourceRefused)?;
            let (ancestry, _) = open_windows_dir_chain_tracked(parent_path, uid, &mut dir_handles, stop)?;
            if stop() { return Err(Reason::UserCancelled); }
            let before = native::ntfs_private::named_key(parent_path, leaf_name)
                .map_err(|_| Reason::SourceRefused)?
                .ok_or(Reason::SourceRefused)?;
            if !before.is_regular() || before.is_reparse() || before.links != 1 {
                return Err(Reason::SourceRefused);
            }
            let file = native::ntfs_private::open_file_nofollow(path, true, false, false)
                .map_err(|_| Reason::SourceRefused)?;
            let key = match native::ntfs_private::file_key(&file) {
                Ok(k) => k,
                Err(_) => { file_handles.push(file); return Err(Reason::SourceRefused); }
            };
            file_handles.push(file);
            if key != before { return Err(Reason::SourceChanged); }
            let file_id = ntfs_file_identity(key, uid);
            if admitted.iter().any(|(_, prev, _, _): &(usize, FileIdentity, native::ntfs_private::NtfsFileKey, Vec<DirectoryIdentity>)|
                prev.common.same_object(file_id.common))
            {
                return Err(Reason::SourceRefused);
            }
            let (_, next_total) = public_image_size(total, key.size)?;
            total = next_total;
            if total > byte_limit { return Err(Reason::MaterialLimit); }
            let physical = ancestry.iter().position(|id| id.same_object(root_id));
            let lexical = windows_relative_under_root(&root.path, path)?;
            match (physical, lexical) {
                (None, None) => {}
                (Some(depth), Some(rel)) if depth == root_depth => protected_sources.push(rel),
                _ => return Err(Reason::SourceRefused),
            }
            admitted.push((index, file_id, key, ancestry));
        }
        let mut images = Vec::new();
        images.try_reserve_exact(paths.len()).map_err(|_| Reason::Capacity)?;
        for ((path, display_name), (handle_index, file_id, expected_key, ancestry)) in paths.iter().zip(names).zip(&admitted) {
            let (size, _) = public_image_size(0, expected_key.size)?;
            let capacity = size.checked_add(1).ok_or(Reason::MaterialLimit)?;
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(capacity).map_err(|_| Reason::Capacity)?;
            bytes.resize(capacity, 0);
            let mut used = 0usize;
            let mut hash = Sha256::new();
            let file = file_handles.get_mut(*handle_index).ok_or(Reason::CleanupUnknown)?;
            loop {
                if stop() { return Err(Reason::UserCancelled); }
                let end = capacity.min(used.saturating_add(1024 * 1024));
                let read = file.read(&mut bytes[used..end]).map_err(|_| Reason::SourceRefused)?;
                if stop() { return Err(Reason::UserCancelled); }
                if read == 0 {
                    if used != size { return Err(Reason::SourceChanged); }
                    break;
                }
                let next = used.checked_add(read).ok_or(Reason::SourceChanged)?;
                if next > size { return Err(Reason::SourceChanged); }
                hash.update(&bytes[used..next]);
                used = next;
            }
            bytes.truncate(size);
            let item_id = public_image_token(stop)?;
            if images.iter().any(|img: &CapturedPublicImage| img.item_id == item_id) {
                return Err(Reason::SourceRefused);
            }
            images.push(CapturedPublicImage {
                item_id,
                display_name,
                bytes,
                sha256: format!("{:x}", hash.finalize()),
                origin: PosixOriginWitness { path: path.clone(), ancestry: ancestry.clone(), leaf: *file_id },
            });
        }
        // Terminal identity check on all held image handles before close.
        for ((path, leaf_name), (handle_index, _, expected_key, _)) in paths.iter().zip(&leaf_names).zip(&admitted) {
            if stop() { return Err(Reason::UserCancelled); }
            let file = file_handles.get(*handle_index).ok_or(Reason::CleanupUnknown)?;
            let after_handle = native::ntfs_private::file_key(file).map_err(|_| Reason::SourceChanged)?;
            let parent_path = path.parent().ok_or(Reason::SourceChanged)?;
            let after_named = native::ntfs_private::named_key(parent_path, leaf_name)
                .map_err(|_| Reason::SourceChanged)?
                .ok_or(Reason::SourceChanged)?;
            if after_handle != *expected_key || after_named != *expected_key {
                return Err(Reason::SourceChanged);
            }
        }
        Ok(CapturedPublicImageBatch { images, protected_sources })
    })();
    if let Err(reason) = &result { failed(*reason); }
    let files_closed = close_tracked_files(&mut file_handles, failed);
    let dirs_closed = close_tracked_files(&mut dir_handles, failed);
    book.finish_ntfs(files_closed && dirs_closed)?;
    match result {
        Err(reason) => Err(reason),
        Ok(batch) => if stop() { failed(Reason::UserCancelled); Err(Reason::UserCancelled) } else { Ok(batch) },
    }
}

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
        assert!(suffix(FileKind::AppleP12, Path::new(r"C:\private\dist.pfx")).is_ok());
        assert!(suffix(FileKind::AppleProfile, Path::new(r"C:\private\app.mobileprovision")).is_ok());
        assert!(suffix(FileKind::GoogleServiceAccount, Path::new(r"C:\private\play.json")).is_ok());
        for path in [r"C:\build\app.aab", r"C:\build\app.APK", r"C:\build\app.ipa"] {
            assert!(windows_artifact_suffix(Path::new(path)).is_ok());
        }
        for path in [r"C:\build\app.zip", r"C:\build\..\app.aab", r"\\server\build\app.aab", r"C:\build\app.aab:stream"] {
            assert!(windows_artifact_suffix(Path::new(path)).is_err());
        }
    }
    #[test]
    fn windows_source_refusals_preserve_no_acquisition_and_descendant_scope() {
        let mut source = SourceBook::new();
        let path = PathBuf::from(r"C:\project");
        let root = RegisteredRoot { path: path.clone(), identity: ProjectIdentity::Windows { volume: 1, file_id: [1; 16] } };
        assert!(capture(&mut source, path.clone(), &[root.clone()], FileKind::AndroidFirebase, &mut || false).is_err());
        assert!(probe_project_path(&mut source, &root, path.clone(), ProjectPathField::VersionSource, &mut || false).is_err());
        assert!(probe_project_path(&mut source, &root, PathBuf::from(r"C:\project2\VERSION"), ProjectPathField::VersionSource, &mut || false).is_err());
        assert!(probe_artifact(&mut source, &root, PathBuf::from(r"C:\build\app.zip"), crate::artifact_inspection_protocol::Role::Artifact, &mut || false).is_err());
        assert!(capture_public_images(&mut source, vec![PathBuf::from(r"C:\images\bad.p12")], &root, PUBLIC_IMAGE_BATCH_BYTES, &mut || true, &mut |_| {}).is_err());
        assert!(source.not_started()); assert!(!source.settled());
        let (_, relative) = windows_project_path_spelling(Path::new(r"C:\project"), Path::new(r"C:\project\config\release.json"), ProjectPathField::VersionSource).unwrap();
        assert_eq!(relative, "config/release.json");
        assert!(windows_project_path_spelling(Path::new(r"C:\project"), Path::new(r"C:\project2\VERSION"), ProjectPathField::VersionSource).is_err());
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
