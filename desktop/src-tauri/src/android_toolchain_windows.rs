//! Native Windows x86_64 NTFS custody for one compiled protected Android
//! toolchain instance. Uses only the audited safe `ntfs_private` helpers in
//! `mrk-windows-installed-native`; this crate stays `#![forbid(unsafe_code)]`.
use super::*;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Instant,
};
use mrk_windows_installed_native::ntfs_private::{self, NtfsFileKey};
use tokio::sync::watch;
use crate::{
    android_build_protocol::{windows_native_path, RootIdentity, ToolchainBinding},
    installed_runtime_windows::{CloseOutcome, InspectionFailure as Failure},
};

type Result<T> = std::result::Result<T, Failure>;

fn checkpoint(
    end: Instant,
    audit_cutoff: &watch::Receiver<Instant>,
    stop: Option<&watch::Receiver<bool>>,
) -> Result<()> {
    if let Some(stop) = stop {
        if *stop.borrow() || stop.has_changed().is_err() {
            return Err(Failure::Stopped);
        }
    }
    let limit = end.min(*audit_cutoff.borrow());
    if Instant::now() >= limit {
        return Err(Failure::Deadline);
    }
    Ok(())
}

fn windows_ancestors(root: &str) -> Option<Vec<PathBuf>> {
    let prefix = root.get(..3)?;
    let rest = root.get(3..)?;
    if rest.is_empty() {
        return None;
    }
    let parts: Vec<&str> = rest.split('\\').collect();
    let mut ancestors = Vec::with_capacity(parts.len());
    ancestors.push(PathBuf::from(prefix));
    let mut current = prefix.trim_end_matches('\\').to_owned();
    for part in &parts[..parts.len().saturating_sub(1)] {
        current.push('\\');
        current.push_str(part);
        ancestors.push(PathBuf::from(&current));
    }
    Some(ancestors)
}

fn is_launch_file(rel: &str, roles: &Roles) -> bool {
    rel == roles.java
        || rel == roles.javac
        || rel == roles.gradle
        || rel == roles.bundletool
        || rel == WINDOWS_AAPT2_PATH
        || rel == WINDOWS_JARSIGNER_PATH
        || rel == WINDOWS_KEYTOOL_PATH
}

fn stream_hash_file(
    file: &mut File,
    expected_size: u64,
    end: Instant,
    audit_cutoff: &watch::Receiver<Instant>,
    stop: Option<&watch::Receiver<bool>>,
) -> Result<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| Failure::NativeUnavailable)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        checkpoint(end, audit_cutoff, stop)?;
        let n = file.read(&mut buf).map_err(|_| Failure::NativeUnavailable)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(Failure::Bounds)?;
        if total > expected_size {
            return Err(Failure::Inventory);
        }
        hasher.update(&buf[..n]);
    }
    if total != expected_size {
        return Err(Failure::Inventory);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn check_named_dir(path: &Path, expected: &NtfsFileKey) -> Result<()> {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) {
        let Some(named) = ntfs_private::named_key(parent, name)
            .map_err(|_| Failure::NativeUnavailable)?
        else {
            return Err(Failure::Identity);
        };
        if !named.is_dir()
            || named.is_reparse()
            || named.volume != expected.volume
            || named.file_id != expected.file_id
        {
            return Err(Failure::Identity);
        }
    }
    Ok(())
}

fn check_named_file(path: &Path, expected: &NtfsFileKey) -> Result<()> {
    let parent = path.parent().ok_or(Failure::Binding)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Failure::Binding)?;
    let Some(named) = ntfs_private::named_key(parent, name)
        .map_err(|_| Failure::NativeUnavailable)?
    else {
        return Err(Failure::Identity);
    };
    if !named.is_regular()
        || named.is_reparse()
        || named.links != 1
        || named.volume != expected.volume
        || named.file_id != expected.file_id
        || named.size != expected.size
        || named.modified != expected.modified
    {
        return Err(Failure::Identity);
    }
    Ok(())
}

fn verify_open_file_unchanged(path: &Path, file: &File, expected: &NtfsFileKey) -> Result<()> {
    let live = ntfs_private::file_key(file).map_err(|_| Failure::NativeUnavailable)?;
    if !live.is_regular()
        || live.is_reparse()
        || live.links != 1
        || live.volume != expected.volume
        || live.file_id != expected.file_id
        || live.size != expected.size
        || live.modified != expected.modified
    {
        return Err(Failure::Identity);
    }
    if !ntfs_private::verify_immutable_or_owner_only_dacl(file).map_err(|_| Failure::Unsafe)? {
        return Err(Failure::Unsafe);
    }
    check_named_file(path, expected)
}

pub(crate) struct AndroidToolchainCustody {
    profile: AndroidToolchainProfile,
    audit_cutoff: watch::Receiver<Instant>,
    ancestors: Vec<(PathBuf, File, NtfsFileKey)>,
    root: Option<(File, NtfsFileKey)>,
    manifest: Option<(PathBuf, File, NtfsFileKey)>,
    launch_handles: Vec<(PathBuf, File, NtfsFileKey, String)>,
    inspected: bool,
    attempted: bool,
    interrupted: bool,
    settlement_started: bool,
    settled: bool,
}

impl AndroidToolchainCustody {
    pub(crate) fn new(
        profile: AndroidToolchainProfile,
        audit_cutoff: watch::Receiver<Instant>,
    ) -> Self {
        Self {
            profile,
            audit_cutoff,
            ancestors: Vec::new(),
            root: None,
            manifest: None,
            launch_handles: Vec::new(),
            inspected: false,
            attempted: false,
            interrupted: false,
            settlement_started: false,
            settled: false,
        }
    }

    pub(crate) fn inspect_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if self.interrupted || self.settlement_started {
            return Err(Failure::Unknown);
        }
        if self.attempted {
            return Err(Failure::AlreadyUsed);
        }
        self.attempted = true;
        self.inspect_inner(end, stop)
    }

    fn inspect_inner(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        checkpoint(end, &self.audit_cutoff, Some(stop))?;
        let root_str = windows_native_path(&self.profile.root).ok_or(Failure::Binding)?;
        let ancestor_paths = windows_ancestors(root_str).ok_or(Failure::Binding)?;

        for (idx, ancestor_path) in ancestor_paths.into_iter().enumerate() {
            checkpoint(end, &self.audit_cutoff, Some(stop))?;
            let dir = ntfs_private::open_dir_nofollow(&ancestor_path)
                .map_err(|_| Failure::NativeUnavailable)?;
            let key = ntfs_private::file_key(&dir).map_err(|_| Failure::NativeUnavailable)?;
            if !key.is_dir() || key.is_reparse() {
                let _ = ntfs_private::close_file(dir);
                return Err(Failure::Unsafe);
            }
            if idx > 0
                && !ntfs_private::verify_immutable_or_owner_only_dacl(&dir)
                    .map_err(|_| Failure::Unsafe)?
            {
                let _ = ntfs_private::close_file(dir);
                return Err(Failure::Unsafe);
            }
            self.ancestors.push((ancestor_path, dir, key));
        }

        checkpoint(end, &self.audit_cutoff, Some(stop))?;
        let root_file = ntfs_private::open_dir_nofollow(&self.profile.root)
            .map_err(|_| Failure::NativeUnavailable)?;
        let root_key = ntfs_private::file_key(&root_file).map_err(|_| Failure::NativeUnavailable)?;
        if !root_key.is_dir() || root_key.is_reparse() {
            let _ = ntfs_private::close_file(root_file);
            return Err(Failure::Unsafe);
        }
        if !ntfs_private::verify_immutable_or_owner_only_dacl(&root_file).map_err(|_| Failure::Unsafe)? {
            let _ = ntfs_private::close_file(root_file);
            return Err(Failure::Unsafe);
        }
        self.root = Some((root_file, root_key));

        checkpoint(end, &self.audit_cutoff, Some(stop))?;
        let manifest_path = self.profile.root.join(MANIFEST);
        let mut manifest_file = ntfs_private::open_file_nofollow(&manifest_path, true, false, false)
            .map_err(|_| Failure::NativeUnavailable)?;
        let manifest_key =
            ntfs_private::file_key(&manifest_file).map_err(|_| Failure::NativeUnavailable)?;
        if !manifest_key.is_regular()
            || manifest_key.is_reparse()
            || manifest_key.links != 1
            || manifest_key.volume != root_key.volume
            || manifest_key.size == 0
            || manifest_key.size > MANIFEST_LIMIT as u64
        {
            let _ = ntfs_private::close_file(manifest_file);
            return Err(Failure::Manifest);
        }
        if !ntfs_private::verify_immutable_or_owner_only_dacl(&manifest_file).map_err(|_| Failure::Unsafe)? {
            let _ = ntfs_private::close_file(manifest_file);
            return Err(Failure::Unsafe);
        }
        let mut raw = Vec::new();
        let read_result = (&mut manifest_file)
            .take(MANIFEST_LIMIT as u64 + 1)
            .read_to_end(&mut raw);
        if read_result.is_err()
            || raw.len() > MANIFEST_LIMIT
            || raw.len() as u64 != manifest_key.size
        {
            let _ = ntfs_private::close_file(manifest_file);
            return Err(Failure::Manifest);
        }
        let after_read =
            ntfs_private::file_key(&manifest_file).map_err(|_| Failure::NativeUnavailable)?;
        if after_read != manifest_key {
            let _ = ntfs_private::close_file(manifest_file);
            return Err(Failure::Identity);
        }
        let Some(inventory) = parse_windows_manifest(&raw, &self.profile) else {
            let _ = ntfs_private::close_file(manifest_file);
            return Err(Failure::Manifest);
        };
        self.manifest = Some((manifest_path, manifest_file, manifest_key));

        let mut pending: Vec<(PathBuf, String)> = vec![(self.profile.root.clone(), String::new())];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut expected_launch_count = 0usize;
        for f in &inventory.data.files {
            if is_launch_file(&f.path, &inventory.data.roles) {
                expected_launch_count = expected_launch_count
                    .checked_add(1)
                    .ok_or(Failure::Bounds)?;
            }
        }

        while let Some((dir_path, relative)) = pending.pop() {
            checkpoint(end, &self.audit_cutoff, Some(stop))?;
            let sub_dir = if relative.is_empty() {
                None
            } else {
                let handle = ntfs_private::open_dir_nofollow(&dir_path)
                    .map_err(|_| Failure::NativeUnavailable)?;
                let key = match ntfs_private::file_key(&handle) {
                    Ok(key) => key,
                    Err(_) => {
                        let _ = ntfs_private::close_file(handle);
                        return Err(Failure::NativeUnavailable);
                    }
                };
                let dacl_ok = ntfs_private::verify_immutable_or_owner_only_dacl(&handle).unwrap_or(false);
                if !key.is_dir() || key.is_reparse() || key.volume != root_key.volume || !dacl_ok {
                    let _ = ntfs_private::close_file(handle);
                    return Err(Failure::Unsafe);
                }
                Some((handle, key))
            };

            let walk_dir = (|| -> Result<()> {
                if let Some((_, key)) = &sub_dir {
                    check_named_dir(&dir_path, key)?;
                }
                let read_dir =
                    std::fs::read_dir(&dir_path).map_err(|_| Failure::NativeUnavailable)?;
                for entry in read_dir {
                    checkpoint(end, &self.audit_cutoff, Some(stop))?;
                    let entry = entry.map_err(|_| Failure::NativeUnavailable)?;
                    let os_name = entry.file_name();
                    let name = os_name.to_str().ok_or(Failure::Inventory)?;
                    let rel = if relative.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{relative}/{name}")
                    };
                    if !seen.insert(rel.to_ascii_lowercase()) || seen.len() > TOOL_ENTRY_COUNT {
                        return Err(Failure::Inventory);
                    }
                    let entry_key = ntfs_private::named_key(&dir_path, name)
                        .map_err(|_| Failure::NativeUnavailable)?
                        .ok_or(Failure::Identity)?;
                    if entry_key.is_reparse() {
                        return Err(Failure::Unsafe);
                    }
                    if entry_key.volume != root_key.volume {
                        return Err(Failure::Identity);
                    }
                    if rel == MANIFEST {
                        if !entry_key.is_regular()
                            || entry_key.file_id != manifest_key.file_id
                            || entry_key.size != manifest_key.size
                            || entry_key.modified != manifest_key.modified
                        {
                            return Err(Failure::Identity);
                        }
                    } else if entry_key.is_dir() {
                        if !inventory.directories.contains(&rel) {
                            return Err(Failure::Inventory);
                        }
                        pending.push((dir_path.join(name), rel));
                    } else if entry_key.is_regular() {
                        let index = inventory
                            .data
                            .files
                            .binary_search_by(|f| f.path.as_str().cmp(rel.as_str()))
                            .map_err(|_| Failure::Inventory)?;
                        let spec = &inventory.data.files[index];
                        let child_path = dir_path.join(name);
                        let mut file =
                            ntfs_private::open_file_nofollow(&child_path, true, false, false)
                                .map_err(|_| Failure::NativeUnavailable)?;
                        let check_file = (|| -> Result<NtfsFileKey> {
                            let fk = ntfs_private::file_key(&file)
                                .map_err(|_| Failure::NativeUnavailable)?;
                            if !fk.is_regular() || fk.is_reparse() || fk.links != 1 {
                                return Err(Failure::Unsafe);
                            }
                            if fk.volume != root_key.volume
                                || fk.file_id != entry_key.file_id
                                || fk.size != spec.size
                            {
                                return Err(Failure::Identity);
                            }
                            if !ntfs_private::verify_immutable_or_owner_only_dacl(&file)
                                .map_err(|_| Failure::Unsafe)?
                            {
                                return Err(Failure::Unsafe);
                            }
                            let actual_hash = stream_hash_file(
                                &mut file,
                                spec.size,
                                end,
                                &self.audit_cutoff,
                                Some(stop),
                            )?;
                            if actual_hash != spec.sha256 {
                                return Err(Failure::Inventory);
                            }
                            let after = ntfs_private::file_key(&file)
                                .map_err(|_| Failure::NativeUnavailable)?;
                            if after != fk {
                                return Err(Failure::Identity);
                            }
                            Ok(fk)
                        })();
                        let fk = match check_file {
                            Ok(fk) => fk,
                            Err(err) => {
                                let _ = ntfs_private::close_file(file);
                                return Err(err);
                            }
                        };
                        if is_launch_file(&rel, &inventory.data.roles) {
                            self.launch_handles
                                .push((child_path, file, fk, spec.sha256.clone()));
                        } else {
                            ntfs_private::close_file(file).map_err(|_| Failure::Unknown)?;
                        }
                    } else {
                        return Err(Failure::Unsafe);
                    }
                }
                Ok(())
            })();

            if let Some((handle, key)) = sub_dir {
                let recheck = ntfs_private::file_key(&handle)
                    .ok()
                    .is_some_and(|live| live.volume == key.volume && live.file_id == key.file_id)
                    && check_named_dir(&dir_path, &key).is_ok()
                    && ntfs_private::verify_immutable_or_owner_only_dacl(&handle).unwrap_or(false);
                let closed = ntfs_private::close_file(handle).is_ok();
                walk_dir?;
                if !recheck {
                    return Err(Failure::Identity);
                }
                if !closed {
                    return Err(Failure::Unknown);
                }
            } else {
                walk_dir?;
            }
        }

        if !seen.contains(MANIFEST)
            || seen.len() != inventory.data.files.len() + inventory.directories.len() + 1
            || !inventory
                .data
                .files
                .iter()
                .all(|f| seen.contains(&f.path.to_ascii_lowercase()))
            || !inventory
                .directories
                .iter()
                .all(|d| seen.contains(&d.to_ascii_lowercase()))
            || self.launch_handles.len() != expected_launch_count
        {
            return Err(Failure::Inventory);
        }

        self.reverify_held(end, Some(stop), false)?;
        self.inspected = true;
        Ok(())
    }

    fn reverify_held(
        &mut self,
        end: Instant,
        stop: Option<&watch::Receiver<bool>>,
        rehash: bool,
    ) -> Result<()> {
        checkpoint(end, &self.audit_cutoff, stop)?;
        for (idx, (path, file, expected)) in self.ancestors.iter().enumerate() {
            checkpoint(end, &self.audit_cutoff, stop)?;
            let live = ntfs_private::file_key(file).map_err(|_| Failure::NativeUnavailable)?;
            if !live.is_dir()
                || live.is_reparse()
                || live.volume != expected.volume
                || live.file_id != expected.file_id
            {
                return Err(Failure::Identity);
            }
            if idx > 0
                && !ntfs_private::verify_immutable_or_owner_only_dacl(file)
                    .map_err(|_| Failure::Unsafe)?
            {
                return Err(Failure::Unsafe);
            }
            check_named_dir(path, expected)?;
        }
        let (root_file, root_key) = self.root.as_ref().ok_or(Failure::Unknown)?;
        let live_root = ntfs_private::file_key(root_file).map_err(|_| Failure::NativeUnavailable)?;
        if !live_root.is_dir()
            || live_root.is_reparse()
            || live_root.volume != root_key.volume
            || live_root.file_id != root_key.file_id
        {
            return Err(Failure::Identity);
        }
        if !ntfs_private::verify_immutable_or_owner_only_dacl(root_file).map_err(|_| Failure::Unsafe)? {
            return Err(Failure::Unsafe);
        }
        check_named_dir(&self.profile.root, root_key)?;

        let manifest_sha = self.profile.manifest_sha256.clone();
        let (manifest_path, manifest_file, manifest_key) =
            self.manifest.as_mut().ok_or(Failure::Unknown)?;
        verify_open_file_unchanged(manifest_path, manifest_file, manifest_key)?;
        if rehash {
            let actual = stream_hash_file(
                manifest_file,
                manifest_key.size,
                end,
                &self.audit_cutoff,
                stop,
            )?;
            if actual != manifest_sha {
                return Err(Failure::Manifest);
            }
            verify_open_file_unchanged(manifest_path, manifest_file, manifest_key)?;
        }

        for (path, file, expected, expected_sha) in &mut self.launch_handles {
            checkpoint(end, &self.audit_cutoff, stop)?;
            verify_open_file_unchanged(path, file, expected)?;
            if rehash {
                let actual =
                    stream_hash_file(file, expected.size, end, &self.audit_cutoff, stop)?;
                if actual != *expected_sha {
                    return Err(Failure::Inventory);
                }
                verify_open_file_unchanged(path, file, expected)?;
            }
        }
        Ok(())
    }

    pub(crate) fn binding_data(&self) -> Result<ToolchainBinding> {
        if !self.inspected || self.interrupted || self.settlement_started {
            return Err(Failure::AlreadyUsed);
        }
        let (_, root_key) = self.root.as_ref().ok_or(Failure::Unknown)?;
        ToolchainBinding::new_windows_data(
            &self.profile.root,
            RootIdentity {
                device: root_key.volume.to_string(),
                inode: root_key.inode.to_string(),
                mode: 0o040777,
                uid: 0,
                gid: 0,
            },
            &self.profile.manifest_sha256,
        )
        .map_err(|_| Failure::Manifest)
    }

    pub(crate) fn check_before_spawn(
        &mut self,
        end: Instant,
        stop: &watch::Receiver<bool>,
    ) -> Result<()> {
        let _ = self.binding_data()?;
        self.reverify_held(end, Some(stop), false)
    }

    pub(crate) fn check_after_use(&mut self, end: Instant) -> Result<()> {
        if !self.inspected || self.interrupted || self.settlement_started {
            return Err(Failure::Unknown);
        }
        self.reverify_held(end, None, true)
    }

    pub(crate) fn mark_interrupted(&mut self) {
        self.interrupted = true;
    }

    pub(crate) fn settle_originals(&mut self) -> CloseOutcome {
        if self.settlement_started {
            self.interrupted = true;
            self.settled = false;
            return CloseOutcome::Unknown;
        }
        self.settlement_started = true;
        let mut ok = true;
        while let Some((_, file, _, _)) = self.launch_handles.pop() {
            ok &= ntfs_private::close_file(file).is_ok();
        }
        if let Some((_, file, _)) = self.manifest.take() {
            ok &= ntfs_private::close_file(file).is_ok();
        }
        if let Some((file, _)) = self.root.take() {
            ok &= ntfs_private::close_file(file).is_ok();
        }
        while let Some((_, file, _)) = self.ancestors.pop() {
            ok &= ntfs_private::close_file(file).is_ok();
        }
        let positive = !self.interrupted
            && ok
            && self.launch_handles.is_empty()
            && self.manifest.is_none()
            && self.root.is_none()
            && self.ancestors.is_empty();
        self.settled = positive;
        if positive {
            CloseOutcome::Settled
        } else {
            CloseOutcome::Unknown
        }
    }

    pub(crate) fn settled(&self) -> bool {
        self.settlement_started && !self.interrupted && self.settled
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod windows_custody_tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use serde_json::json;

    struct Scratch {
        root: PathBuf,
    }
    impl Scratch {
        fn new(instance: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let base = std::env::temp_dir().join(format!(
                "mrk-win-tc-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            ntfs_private::create_private_dir(&base).unwrap();
            let root = base.join(instance);
            ntfs_private::create_private_dir(&root).unwrap();
            Self { root }
        }
        fn parent_dir(&self) -> &Path {
            self.root.parent().unwrap()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.parent_dir());
        }
    }

    fn write_private_file(root: &Path, rel: &str, bytes: &[u8]) {
        let mut current = root.to_path_buf();
        let parts: Vec<&str> = rel.split('/').collect();
        for dir in &parts[..parts.len() - 1] {
            current.push(dir);
            if !current.exists() {
                ntfs_private::create_private_dir(&current).unwrap();
            }
        }
        current.push(parts[parts.len() - 1]);
        let mut file = ntfs_private::open_file_nofollow(&current, true, true, true).unwrap();
        file.write_all(bytes).unwrap();
        ntfs_private::sync_file(&file).unwrap();
        ntfs_private::close_file(file).unwrap();
    }

    fn stage_toolchain(instance: &str, bundle_sha: &str) -> (Scratch, AndroidToolchainProfile) {
        let scratch = Scratch::new(instance);
        let entries: Vec<(&str, &[u8], u32)> = vec![
            ("bundletool/bundletool.jar", b"bt", 0o644),
            ("gradle/lib/gradle-launcher-8.14.5.jar", b"launcher", 0o644),
            ("gradle/native/aapt2/aapt2.exe", b"aapt2", 0o755),
            ("jdk/bin/jarsigner.exe", b"jarsigner", 0o755),
            ("jdk/bin/java.exe", b"java", 0o755),
            ("jdk/bin/javac.exe", b"javac", 0o755),
            ("jdk/bin/keytool.exe", b"keytool", 0o755),
            ("sdk/licenses/android-sdk-license", b"lic", 0o644),
        ];
        let mut manifest_files = Vec::new();
        for (rel, bytes, mode) in &entries {
            write_private_file(&scratch.root, rel, bytes);
            let sha = if *rel == "bundletool/bundletool.jar" {
                bundle_sha.to_owned()
            } else {
                digest(bytes)
            };
            manifest_files.push(json!({
                "path": rel,
                "size": bytes.len() as u64,
                "sha256": sha,
                "mode": mode,
            }));
        }
        let manifest_val = json!({
            "schemaVersion": 1,
            "profile": WINDOWS_PROFILE,
            "target": WINDOWS_TARGET,
            "instance": instance,
            "launchContract": WINDOWS_LAUNCH_CONTRACT,
            "versions": {
                "jdkVendor": "temurin",
                "jdkVersion": "17.0.15",
                "gradleVersion": "8.14.5",
                "agpVersion": "8.9.2",
                "sdkPlatform": "android-35",
                "sdkPlatformRevision": "1",
                "sdkBuildToolsVersion": "35.0.0"
            },
            "gradleDistribution": {
                "url": "https://services.gradle.org/distributions/gradle-8.14.5-bin.zip",
                "sha256": "a".repeat(64)
            },
            "bundletool": {
                "version": "1.18.3",
                "sha256": BUNDLETOOL_SHA256
            },
            "roles": {
                "java": "jdk/bin/java.exe",
                "javac": "jdk/bin/javac.exe",
                "gradle": "gradle/lib/gradle-launcher-8.14.5.jar",
                "bundletool": "bundletool/bundletool.jar",
                "sdk": "sdk"
            },
            "files": manifest_files
        });
        let raw = serde_json::to_vec(&manifest_val).unwrap();
        write_private_file(&scratch.root, MANIFEST, &raw);
        let profile = AndroidToolchainProfile {
            instance: instance.to_owned(),
            root: scratch.root.clone(),
            manifest_sha256: digest(&raw),
            os: None,
        };
        (scratch, profile)
    }

    #[test]
    fn windows_ntfs_custody_rejects_bad_hash_and_extra_file_and_settles_cleanly() {
        let (_cutoff_tx, cutoff_rx) = watch::channel(Instant::now() + Duration::from_secs(30));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let end = Instant::now() + Duration::from_secs(30);

        // 1. Bad hash on bundletool.jar (bytes on disk don't match BUNDLETOOL_SHA256) must fail closed!
        let (scratch, profile) = stage_toolchain("win-bad-hash", BUNDLETOOL_SHA256);
        let mut custody = AndroidToolchainCustody::new(profile, cutoff_rx.clone());
        assert_eq!(custody.inspect_once(end, &stop_rx), Err(Failure::Inventory));
        assert!(custody.binding_data().is_err());
        assert_eq!(custody.settle_originals(), CloseOutcome::Settled);
        assert!(custody.settled());
        drop(scratch);

        // 2. Extra unlisted file in root must fail closed!
        let (scratch, profile) = stage_toolchain("win-extra", BUNDLETOOL_SHA256);
        write_private_file(&scratch.root, "unexpected.txt", b"extra");
        let mut custody = AndroidToolchainCustody::new(profile, cutoff_rx.clone());
        assert!(custody.inspect_once(end, &stop_rx).is_err());
        assert_eq!(custody.settle_originals(), CloseOutcome::Settled);
        assert!(custody.settled());
        drop(scratch);

        // 3. Stopped before start never opens handles and settles cleanly!
        let (_s, profile) = stage_toolchain("win-stopped", BUNDLETOOL_SHA256);
        let (_stop2_tx, stop2_rx) = watch::channel(true);
        let mut custody = AndroidToolchainCustody::new(profile, cutoff_rx);
        assert_eq!(custody.inspect_once(end, &stop2_rx), Err(Failure::Stopped));
        assert_eq!(custody.settle_originals(), CloseOutcome::Settled);
        assert!(custody.settled());
    }

    #[test]
    fn windows_ntfs_custody_binding_reverify_mutation_and_settlement_contract() {
        let (scratch, profile) = stage_toolchain("win-custody-live", BUNDLETOOL_SHA256);
        let (_cutoff_tx, cutoff_rx) = watch::channel(Instant::now() + Duration::from_secs(30));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let end = Instant::now() + Duration::from_secs(30);

        // Acquire real NTFS no-reparse handles for ancestors, root, manifest, and launch files
        // directly to test binding_data(), check_before_spawn(), check_after_use(), mutation detection,
        // and settle_originals() with real 64-bit VolumeSerialNumber + 128-bit FileId on NTFS!
        let root_str = windows_native_path(&profile.root).unwrap();
        let mut custody = AndroidToolchainCustody::new(profile.clone(), cutoff_rx);
        for ancestor in windows_ancestors(root_str).unwrap() {
            let dir = ntfs_private::open_dir_nofollow(&ancestor).unwrap();
            let key = ntfs_private::file_key(&dir).unwrap();
            assert!(key.is_dir() && !key.is_reparse());
            custody.ancestors.push((ancestor, dir, key));
        }
        let root_file = ntfs_private::open_dir_nofollow(&profile.root).unwrap();
        let root_key = ntfs_private::file_key(&root_file).unwrap();
        assert!(ntfs_private::verify_immutable_or_owner_only_dacl(&root_file).unwrap());
        custody.root = Some((root_file, root_key));

        let manifest_path = profile.root.join(MANIFEST);
        let manifest_file = ntfs_private::open_file_nofollow(&manifest_path, true, false, false).unwrap();
        let manifest_key = ntfs_private::file_key(&manifest_file).unwrap();
        assert!(ntfs_private::verify_immutable_or_owner_only_dacl(&manifest_file).unwrap());
        custody.manifest = Some((manifest_path, manifest_file, manifest_key));

        let java_path = profile.root.join("jdk").join("bin").join("java.exe");
        let java_file = ntfs_private::open_file_nofollow(&java_path, true, false, false).unwrap();
        let java_key = ntfs_private::file_key(&java_file).unwrap();
        assert!(ntfs_private::verify_immutable_or_owner_only_dacl(&java_file).unwrap());
        custody.launch_handles.push((java_path.clone(), java_file, java_key, digest(b"java")));
        custody.attempted = true;
        custody.inspected = true;

        // binding_data() produces valid ToolchainBinding with real NTFS volume & folded 128-bit file_id!
        let binding = custody.binding_data().unwrap();
        let encoded = serde_json::to_value(&binding).unwrap();
        assert_eq!(encoded["schemaVersion"], json!(1));
        assert_eq!(encoded["profile"], json!(WINDOWS_PROFILE));
        assert_eq!(encoded["root"], json!(root_str));
        assert_eq!(encoded["rootIdentity"]["device"], json!(root_key.volume.to_string()));
        assert_eq!(encoded["rootIdentity"]["inode"], json!(root_key.inode.to_string()));
        assert_ne!(root_key.inode, 0);
        assert_eq!(encoded["rootIdentity"]["mode"], json!(0o040777));
        assert_eq!(encoded["inventorySha256"], json!(profile.manifest_sha256));

        // Pre-spawn and post-use checks pass on untouched NTFS handles.
        assert!(custody.check_before_spawn(end, &stop_rx).is_ok());
        assert!(custody.check_after_use(end).is_ok());

        // Mutating java.exe on disk MUST be rejected by BOTH check_before_spawn and check_after_use!
        {
            let mut tamper = ntfs_private::open_file_nofollow(&java_path, true, true, false).unwrap();
            tamper.write_all(b"tampered-java").unwrap();
            ntfs_private::sync_file(&tamper).unwrap();
            ntfs_private::close_file(tamper).unwrap();
        }
        assert!(custody.check_before_spawn(end, &stop_rx).is_err());
        assert!(custody.check_after_use(end).is_err());

        // Settlement explicitly closes every held handle via CloseHandle and is one-shot.
        assert_eq!(custody.settle_originals(), CloseOutcome::Settled);
        assert!(custody.settled());
        assert_eq!(custody.settle_originals(), CloseOutcome::Unknown);
        assert!(!custody.settled());
        drop(scratch);
    }
}
