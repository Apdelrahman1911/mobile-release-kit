//! User restrictions are an additional admission check. Each disabled capability
//! owns one empty directory so independent changes never overwrite one another.
use std::{fs, io, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Capability { StoreUploads, GithubWrites, Signing, LocalBuilds, CliAgent }

use Capability::*;
pub(crate) const ALL: [Capability; 5] = [StoreUploads, GithubWrites, Signing, LocalBuilds, CliAgent];

impl Capability {
    pub(crate) fn key(self) -> &'static str {
        match self {
            StoreUploads => "storeUploads", GithubWrites => "githubWrites", Signing => "signing",
            LocalBuilds => "localBuilds", CliAgent => "cliAgent",
        }
    }

    pub(crate) fn enabled(self, app_data: &Path) -> io::Result<bool> {
        let root = app_data.join("disabled-capabilities");
        match fs::symlink_metadata(&root) {
            Ok(meta) if !meta.is_dir() => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let marker = root.join(self.key());
        match fs::symlink_metadata(marker) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn set(self, app_data: &Path, enabled: bool) -> io::Result<()> {
        let root = app_data.join("disabled-capabilities");
        self.enabled(app_data)?; // Refuse a malformed settings directory before writes.
        let marker = root.join(self.key());
        if enabled {
            return match fs::remove_dir(marker) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            };
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        { use std::os::unix::fs::DirBuilderExt; builder.mode(0o700); }
        builder.create(root)?;
        match fs::create_dir(marker) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }
}

// Status, cancellation, reconciliation, and revocation remain reachable while
// new effects are restricted, including after a change during an operation.
pub(crate) fn required(command: &str) -> &'static [Capability] {
    match command {
        "prepare_local_store_execute" | "start_local_store_execute" => &[StoreUploads],
        "github_preflight_dispatch" | "github_release_dispatch" | "github_remote_setup_apply"
        | "github_repository_create_create" | "github_pull_request_create" | "github_actions_retry_start"
        | "github_play_cleanup_start" | "github_setup_publication_publish" | "version_reserve_start"
        | "version_enrollment_confirm" | "agent_version_enrollment_confirm" => &[GithubWrites],
        "prepare_android_build" | "start_android_build" | "prepare_ios_archive" | "start_ios_archive" => &[LocalBuilds],
        "prepare_apple_provisioning" | "start_apple_provisioning" | "upload_key_prepare" | "upload_key_create" => &[Signing],
        "allow_application_read" | "github_play_cleanup_allow_agent" => &[CliAgent],
        cmd if cmd.starts_with("allow_agent_") => &[CliAgent],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::atomic::{AtomicUsize, Ordering}, path::PathBuf};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!("mrk-capability-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }

    #[test]
    fn each_preference_is_independent_and_survives_reopening() {
        let scratch = Scratch::new();
        for cap in ALL {
            assert!(cap.enabled(&scratch.0).unwrap());
            cap.set(&scratch.0, false).unwrap();
            cap.set(&scratch.0, false).unwrap();
            for other in ALL { assert_eq!(other.enabled(&scratch.0.clone()).unwrap(), other != cap); }
            cap.set(&scratch.0, true).unwrap();
            cap.set(&scratch.0, true).unwrap();
        }
    }
    #[test]
    fn malformed_storage_refuses_without_replacing_files() {
        let scratch = Scratch::new();
        let path = scratch.0.join("disabled-capabilities");
        fs::write(&path, b"fixture").unwrap();
        assert!(Signing.enabled(&scratch.0).is_err());
        assert!(Signing.set(&scratch.0, true).is_err());
        assert_eq!(fs::read(path).unwrap(), b"fixture");
    }
    #[test]
    fn commands_require_their_capabilities_while_cleanup_remains_available() {
        for (command, cap) in [("start_android_build", LocalBuilds), ("github_preflight_dispatch", GithubWrites),
            ("upload_key_create", Signing), ("start_local_store_execute", StoreUploads), ("allow_agent_store", CliAgent)] {
            assert_eq!(required(command), &[cap]);
        }
        for command in ["cancel_android_build", "github_release_reconcile", "vault_lock", "revoke_application_read", "capability_settings"] {
            assert!(required(command).is_empty());
        }
    }
}
