//! Cross-platform safe, explicit removal of retained user data (#83).
//!
//! Only touches Mobile Release Kit's own private per-user directories and
//! application-scoped keyring entries. Never touches user project directories,
//! refuses symbolic links or reparse points, and requires the explicit
//! confirmation token ``DELETE-MY-MOBILE-RELEASE-KIT-DATA`` for any write.
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const APP_ID: &str = "dev.mobile-release-kit.desktop";
pub(crate) const CONFIRM_TOKEN: &str = "DELETE-MY-MOBILE-RELEASE-KIT-DATA";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RetainedDataReport {
    pub(crate) mode: &'static str,
    pub(crate) status: &'static str,
    pub(crate) credential_store: &'static str,
    pub(crate) present: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) credentials_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

fn platform_credential_store() -> &'static str {
    #[cfg(target_os = "macos")]
    { "macOS Keychain" }
    #[cfg(target_os = "linux")]
    { "Linux Secret Service (login collection)" }
    #[cfg(target_os = "windows")]
    { "Windows Credential Manager" }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    { "Unsupported platform" }
}

fn candidate_locations() -> Result<(PathBuf, Vec<PathBuf>), String> {
    #[cfg(target_os = "macos")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME directory is unavailable")?);
        if !home.is_absolute() { return Err("HOME must be an absolute path".into()); }
        let mut paths = Vec::new();
        for domain in [APP_ID, "dev.mobile-release-kit.desktop.entry", "dev.mobile-release-kit.desktop.launcher"] {
            for dir in ["Application Support", "Caches", "WebKit", "HTTPStorages", "Saved Application State", "Logs", "Preferences"] {
                let leaf = match dir {
                    "Preferences" => format!("{domain}.plist"),
                    "Saved Application State" => format!("{domain}.savedState"),
                    _ => domain.to_string(),
                };
                paths.push(home.join("Library").join(dir).join(leaf));
                if dir == "HTTPStorages" {
                    paths.push(home.join("Library").join(dir).join(format!("{domain}.binarycookies")));
                }
            }
        }
        return Ok((home, paths));
    }
    #[cfg(target_os = "linux")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME directory is unavailable")?);
        if !home.is_absolute() { return Err("HOME must be an absolute path".into()); }
        let resolve = |var: &str, fallback: &str| -> Result<PathBuf, String> {
            let base = match std::env::var_os(var) {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => home.join(fallback),
            };
            if !base.is_absolute() || !base.starts_with(&home) {
                return Err(format!("{var} outside user profile layout"));
            }
            Ok(base.join(APP_ID))
        };
        let paths = vec![
            resolve("XDG_DATA_HOME", ".local/share")?,
            resolve("XDG_CACHE_HOME", ".cache")?,
            resolve("XDG_CONFIG_HOME", ".config")?,
        ];
        return Ok((home, paths));
    }
    #[cfg(target_os = "windows")]
    {
        let home = PathBuf::from(std::env::var_os("USERPROFILE").ok_or("USERPROFILE is unavailable")?);
        let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?);
        if !home.is_absolute() || !local.is_absolute() || !local.starts_with(&home) {
            return Err("Windows profile directory outside local profile layout".into());
        }
        return Ok((home, vec![local.join(APP_ID)]));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    { Err("Unsupported platform".into()) }
}

fn ensure_no_symlinks_in_tree(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "Failed to inspect retained data entry".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Refused symbolic link inside retained app data".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Refused reparse point inside retained app data".into());
        }
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|_| "Failed to list retained data directory".to_string())? {
            let entry = entry.map_err(|_| "Failed to read retained data directory entry".to_string())?;
            ensure_no_symlinks_in_tree(&entry.path())?;
        }
    } else if !meta.is_file() {
        return Err("Refused special filesystem entry inside retained app data".into());
    }
    Ok(())
}

fn remove_safe_tree(path: &Path) -> Result<(), String> {
    ensure_no_symlinks_in_tree(path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| "Failed to inspect retained data entry".to_string())?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|_| "Failed to list retained data directory".to_string())? {
            let entry = entry.map_err(|_| "Failed to read retained data entry".to_string())?;
            remove_safe_tree(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|_| "Failed to remove retained data directory".to_string())?;
    } else {
        fs::remove_file(path).map_err(|_| "Failed to remove retained data file".to_string())?;
    }
    Ok(())
}

fn clear_platform_credentials() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        for service in [
            "dev.mobile-release-kit.desktop/vault/wrapping-key/v1",
            "dev.mobile-release-kit.desktop/local-release/key/v1",
            "dev.mobile-release-kit.desktop/local-release/checkpoint/v1",
            "dev.mobile-release-kit.desktop.github",
        ] {
            for _ in 0..128 {
                let output = std::process::Command::new("/usr/bin/security")
                    .args(["delete-generic-password", "-s", service])
                    .output()
                    .map_err(|_| "Failed to execute macOS Keychain cleanup".to_string())?;
                match output.status.code() {
                    Some(44) => break, // errSecItemNotFound
                    Some(0) => continue,
                    _ => return Err("macOS Keychain refused credential removal".into()),
                }
            }
        }
    }
    #[cfg(all(
        any(feature = "desktop-shell", feature = "installed-cli"),
        any(target_os = "macos", target_os = "linux", target_os = "windows")
    ))]
    {
        let entry = os_keyring::Entry::new("dev.mobile-release-kit.desktop.github", "github.com")
            .map_err(|_| "OS credential store could not be opened for cleanup".to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(os_keyring::Error::NoEntry) => {}
            Err(_) => return Err("OS credential store refused GitHub credential removal".into()),
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        all(
            any(feature = "desktop-shell", feature = "installed-cli"),
            any(target_os = "linux", target_os = "windows")
        )
    )))]
    {
        Err("OS credential store cleanup is unavailable in this build configuration".into())
    }
    #[cfg(any(
        target_os = "macos",
        all(
            any(feature = "desktop-shell", feature = "installed-cli"),
            any(target_os = "linux", target_os = "windows")
        )
    ))]
    Ok(())
}

pub(crate) fn preview() -> RetainedDataReport {
    run_with_locations(false, None, clear_platform_credentials)
}

pub(crate) fn remove(confirm_token: &str) -> RetainedDataReport {
    if confirm_token != CONFIRM_TOKEN {
        return RetainedDataReport {
            mode: "remove",
            status: "refused",
            credential_store: platform_credential_store(),
            present: Vec::new(),
            removed: Vec::new(),
            credentials_checked: false,
            error: Some("Explicit confirmation token DELETE-MY-MOBILE-RELEASE-KIT-DATA is required.".into()),
        };
    }
    run_with_locations(true, None, clear_platform_credentials)
}

fn run_with_locations(
    apply: bool,
    override_scope: Option<(PathBuf, Vec<PathBuf>)>,
    clear_credentials: impl FnOnce() -> Result<(), String>,
) -> RetainedDataReport {
    let mode = if apply { "remove" } else { "dry-run" };
    let (home, candidates) = match override_scope {
        Some(v) => v,
        None => match candidate_locations() {
            Ok(v) => v,
            Err(err) => {
                return RetainedDataReport {
                    mode,
                    status: "incomplete",
                    credential_store: platform_credential_store(),
                    present: Vec::new(),
                    removed: Vec::new(),
                    credentials_checked: false,
                    error: Some(err),
                };
            }
        },
    };
    let mut existing = Vec::new();
    for path in candidates {
        if fs::symlink_metadata(&path).is_ok() {
            if let Err(err) = ensure_no_symlinks_in_tree(&path) {
                return RetainedDataReport {
                    mode,
                    status: "incomplete",
                    credential_store: platform_credential_store(),
                    present: Vec::new(),
                    removed: Vec::new(),
                    credentials_checked: false,
                    error: Some(err),
                };
            }
            existing.push(path);
        }
    }
    let present: Vec<String> = existing
        .iter()
        .map(|p| p.strip_prefix(&home).unwrap_or(p).to_string_lossy().into_owned())
        .collect();
    let mut removed = Vec::new();
    let mut credentials_checked = false;
    if apply {
        if let Err(err) = clear_credentials() {
            return RetainedDataReport {
                mode,
                status: "incomplete",
                credential_store: platform_credential_store(),
                present,
                removed,
                credentials_checked: false,
                error: Some(err),
            };
        }
        credentials_checked = true;
        for path in &existing {
            if let Err(err) = remove_safe_tree(path) {
                return RetainedDataReport {
                    mode,
                    status: "incomplete",
                    credential_store: platform_credential_store(),
                    present,
                    removed,
                    credentials_checked,
                    error: Some(err),
                };
            }
            removed.push(path.strip_prefix(&home).unwrap_or(path).to_string_lossy().into_owned());
        }
    }
    RetainedDataReport {
        mode,
        status: "complete",
        credential_store: platform_credential_store(),
        present,
        removed,
        credentials_checked,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!("mrk-retained-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn refuses_wrong_confirmation_token() {
        let report = remove("WRONG-TOKEN");
        assert_eq!(report.status, "refused");
        assert!(report.removed.is_empty());
    }

    #[test]
    fn dry_run_and_apply_preserve_project_files() {
        let scratch = Scratch::new();
        let app_dir = scratch.0.join(".local/share").join(APP_ID);
        let project_dir = scratch.0.join("my-project");
        fs::create_dir_all(app_dir.join("nested")).unwrap();
        fs::write(app_dir.join("nested/state.json"), b"{}").unwrap();
        fs::create_dir_all(&project_dir).unwrap();
        fs::write(project_dir.join("keep.txt"), b"safe").unwrap();

        let dry = run_with_locations(false, Some((scratch.0.clone(), vec![app_dir.clone()])), || Ok(()));
        assert_eq!(dry.status, "complete");
        assert_eq!(dry.present.len(), 1);
        assert!(app_dir.exists());

        let failed_creds = run_with_locations(
            true,
            Some((scratch.0.clone(), vec![app_dir.clone()])),
            || Err("keyring locked".into()),
        );
        assert_eq!(failed_creds.status, "incomplete");
        assert!(!failed_creds.credentials_checked);
        assert!(app_dir.exists(), "Directories must not be deleted when credential removal fails");

        let applied = run_with_locations(true, Some((scratch.0.clone(), vec![app_dir.clone()])), || Ok(()));
        assert_eq!(applied.status, "complete");
        assert!(applied.credentials_checked);
        assert_eq!(applied.removed.len(), 1);
        assert!(!app_dir.exists());
        assert_eq!(fs::read_to_string(project_dir.join("keep.txt")).unwrap(), "safe");
    }
}
