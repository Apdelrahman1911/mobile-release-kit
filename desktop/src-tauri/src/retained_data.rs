//! Cross-platform safe, explicit removal of retained user data (#83).
//!
//! Only touches Mobile Release Kit's own private per-user directories and
//! application-scoped keyring entries. Never touches user project directories,
//! refuses symbolic links or reparse points, and requires the explicit
//! confirmation token ``DELETE-MY-MOBILE-RELEASE-KIT-DATA`` for any write.
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(crate) const APP_ID: &str = "dev.mobile-release-kit.desktop";
pub(crate) const CONFIRM_TOKEN: &str = "DELETE-MY-MOBILE-RELEASE-KIT-DATA";
#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
const REPLAY_DIR: &str = "mobile-release-kit";
#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
const REPLAY_FILE: &str = "direct-delivery-replay.json";
#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
const REPLAY_LOCK_FILE: &str = "direct-delivery-replay.json.lock";
#[cfg(any(test, target_os = "windows"))]
const MSIX_PACKAGE_FAMILY: &str = "Abdelrahmanfahmyawad.MobileReleaseKit_vgwanhnc69znr";
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_VAULT_KEYS_DIR: &str = "vault-keys";
#[cfg(any(test, all(target_os = "linux", any(feature = "desktop-shell", feature = "installed-cli"))))]
const LINUX_VAULT_PURPOSE: &str = "vault-wrapping-key-v1";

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

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|component| matches!(component, Component::ParentDir))
}

fn check_not_symlink_or_reparse(meta: &fs::Metadata, message: &'static str) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(message.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(message.into());
        }
    }
    Ok(())
}

fn ensure_no_ancestor_symlinks(home: &Path, target: &Path) -> Result<(), String> {
    if !home.is_absolute() || has_parent_dir_component(home) {
        return Err("Profile root path is invalid".into());
    }
    if !target.is_absolute() || has_parent_dir_component(target) || !target.starts_with(home) {
        return Err("Retained data path outside user profile layout".into());
    }
    let mut current = home.to_path_buf();
    match fs::symlink_metadata(&current) {
        Ok(meta) => {
            check_not_symlink_or_reparse(&meta, "Refused symbolic link or reparse point in user profile root")?;
            if !meta.is_dir() {
                return Err("User profile root is not a directory".into());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("Failed to inspect user profile root".into()),
    }
    let rel = target
        .strip_prefix(home)
        .map_err(|_| "Retained data path outside user profile layout".to_string())?;
    let mut components = rel.components().peekable();
    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                check_not_symlink_or_reparse(
                    &meta,
                    "Refused symbolic link or reparse point in retained data ancestry",
                )?;
                if components.peek().is_some() && !meta.is_dir() {
                    return Err("Non-directory ancestor in retained data path".into());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err("Failed to inspect retained data ancestry".into()),
        }
    }
    Ok(())
}

#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
fn validate_confined_base(home: &Path, base: &Path, label: &str) -> Result<(), String> {
    if !home.is_absolute()
        || has_parent_dir_component(home)
        || !base.is_absolute()
        || has_parent_dir_component(base)
        || !base.starts_with(home)
        || base == home
    {
        return Err(format!("{label} outside user profile layout"));
    }
    ensure_no_ancestor_symlinks(home, base)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn resolve_confined_env_base(home: &Path, var: &str, fallback: &str) -> Result<PathBuf, String> {
    let base = match std::env::var_os(var) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => home.join(fallback),
    };
    validate_confined_base(home, &base, var)?;
    Ok(base)
}

#[cfg(any(test, target_os = "windows"))]
fn normalize_windows_local_app_data(local: &Path) -> PathBuf {
    if let Some(raw) = local.to_str() {
        let redirect_suffix = format!("\\Packages\\{MSIX_PACKAGE_FAMILY}\\LocalCache\\Local");
        if raw.len() > redirect_suffix.len() {
            let start = raw.len() - redirect_suffix.len();
            if raw.as_bytes()[start..].eq_ignore_ascii_case(redirect_suffix.as_bytes()) {
                return PathBuf::from(&raw[..start]);
            }
        }
    }
    local.to_path_buf()
}

#[cfg(any(test, target_os = "windows"))]
fn windows_vault_key_dirs(home: &Path, local: &Path) -> Result<Vec<PathBuf>, String> {
    validate_confined_base(home, local, "LOCALAPPDATA")?;
    let host_local = normalize_windows_local_app_data(local);
    if host_local != local {
        validate_confined_base(home, &host_local, "LOCALAPPDATA")?;
    }
    let msix_root = host_local.join("Packages").join(MSIX_PACKAGE_FAMILY);
    Ok(vec![
        host_local.join(APP_ID).join(WINDOWS_VAULT_KEYS_DIR),
        msix_root
            .join("LocalState")
            .join(APP_ID)
            .join(WINDOWS_VAULT_KEYS_DIR),
        msix_root
            .join("LocalCache")
            .join("Local")
            .join(APP_ID)
            .join(WINDOWS_VAULT_KEYS_DIR),
    ])
}

#[cfg(any(test, target_os = "windows"))]
fn clear_windows_dpapi_vault_keys_in(home: &Path, local: &Path) -> Result<(), String> {
    let dirs = windows_vault_key_dirs(home, local)?;
    let mut existing = Vec::new();
    for dir in dirs {
        if existing.contains(&dir) {
            continue;
        }
        ensure_no_ancestor_symlinks(home, &dir)?;
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                check_not_symlink_or_reparse(
                    &meta,
                    "Refused symbolic link or reparse point in Windows DPAPI vault keys directory",
                )?;
                if !meta.is_dir() {
                    return Err("Windows DPAPI vault keys path is not a directory".into());
                }
                ensure_no_symlinks_in_tree(&dir)?;
                for entry in fs::read_dir(&dir)
                    .map_err(|_| "Failed to list Windows DPAPI vault keys directory".to_string())?
                {
                    let entry = entry
                        .map_err(|_| "Failed to read Windows DPAPI vault key entry".to_string())?;
                    let child_meta = inspect_safe_entry(&entry.path())?;
                    if !child_meta.is_file() {
                        return Err(
                            "Refused non-file entry inside Windows DPAPI vault keys directory"
                                .into(),
                        );
                    }
                }
                existing.push(dir);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Failed to inspect Windows DPAPI vault keys directory".into()),
        }
    }
    for dir in existing {
        ensure_no_ancestor_symlinks(home, &dir)?;
        remove_safe_tree(&dir)?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn clear_windows_dpapi_vault_keys() -> Result<(), String> {
    let home = PathBuf::from(std::env::var_os("USERPROFILE").ok_or("USERPROFILE is unavailable")?);
    let local =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?);
    clear_windows_dpapi_vault_keys_in(&home, &local)
}

#[cfg(any(test, target_os = "windows"))]
fn windows_candidate_paths(home: &Path, local: &Path) -> Result<Vec<PathBuf>, String> {
    validate_confined_base(home, local, "LOCALAPPDATA")?;
    let host_local = normalize_windows_local_app_data(local);
    if host_local != local {
        validate_confined_base(home, &host_local, "LOCALAPPDATA")?;
    }
    let msix_root = host_local.join("Packages").join(MSIX_PACKAGE_FAMILY);
    Ok(vec![
        host_local.join(APP_ID),
        host_local.join(REPLAY_DIR).join(REPLAY_FILE),
        host_local.join(REPLAY_DIR).join(REPLAY_LOCK_FILE),
        msix_root.join("LocalState").join(APP_ID),
        msix_root.join("LocalCache").join("Local").join(APP_ID),
        msix_root
            .join("LocalCache")
            .join("Local")
            .join(REPLAY_DIR)
            .join(REPLAY_FILE),
        msix_root
            .join("LocalCache")
            .join("Local")
            .join(REPLAY_DIR)
            .join(REPLAY_LOCK_FILE),
    ])
}

fn candidate_locations() -> Result<(PathBuf, Vec<PathBuf>), String> {
    #[cfg(target_os = "macos")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME directory is unavailable")?);
        if !home.is_absolute() || has_parent_dir_component(&home) {
            return Err("HOME must be an absolute path without parent traversal".into());
        }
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
        let state_base = resolve_confined_env_base(&home, "XDG_STATE_HOME", ".local/state")?;
        paths.push(state_base.join(REPLAY_DIR).join(REPLAY_FILE));
        paths.push(state_base.join(REPLAY_DIR).join(REPLAY_LOCK_FILE));
        return Ok((home, paths));
    }
    #[cfg(target_os = "linux")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME directory is unavailable")?);
        if !home.is_absolute() || has_parent_dir_component(&home) {
            return Err("HOME must be an absolute path without parent traversal".into());
        }
        let state_base = resolve_confined_env_base(&home, "XDG_STATE_HOME", ".local/state")?;
        let paths = vec![
            resolve_confined_env_base(&home, "XDG_DATA_HOME", ".local/share")?.join(APP_ID),
            resolve_confined_env_base(&home, "XDG_CACHE_HOME", ".cache")?.join(APP_ID),
            resolve_confined_env_base(&home, "XDG_CONFIG_HOME", ".config")?.join(APP_ID),
            state_base.join(REPLAY_DIR).join(REPLAY_FILE),
            state_base.join(REPLAY_DIR).join(REPLAY_LOCK_FILE),
        ];
        return Ok((home, paths));
    }
    #[cfg(target_os = "windows")]
    {
        let home = PathBuf::from(std::env::var_os("USERPROFILE").ok_or("USERPROFILE is unavailable")?);
        let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?);
        let paths = windows_candidate_paths(&home, &local)?;
        return Ok((home, paths));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    { Err("Unsupported platform".into()) }
}

fn inspect_safe_entry(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "Failed to inspect retained data entry".to_string())?;
    check_not_symlink_or_reparse(&meta, "Refused symbolic link or reparse point inside retained app data")?;
    if !meta.is_dir() && !meta.is_file() {
        return Err("Refused special filesystem entry inside retained app data".into());
    }
    Ok(meta)
}

fn ensure_no_symlinks_in_tree(path: &Path) -> Result<(), String> {
    let meta = inspect_safe_entry(path)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|_| "Failed to list retained data directory".to_string())? {
            let entry = entry.map_err(|_| "Failed to read retained data directory entry".to_string())?;
            ensure_no_symlinks_in_tree(&entry.path())?;
        }
    }
    Ok(())
}

fn remove_safe_tree_inner(path: &Path) -> Result<(), String> {
    let meta = inspect_safe_entry(path)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|_| "Failed to list retained data directory".to_string())? {
            let entry = entry.map_err(|_| "Failed to read retained data entry".to_string())?;
            remove_safe_tree_inner(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|_| "Failed to remove retained data directory".to_string())?;
    } else {
        fs::remove_file(path).map_err(|_| "Failed to remove retained data file".to_string())?;
    }
    Ok(())
}

fn remove_safe_tree(path: &Path) -> Result<(), String> {
    ensure_no_symlinks_in_tree(path)?;
    remove_safe_tree_inner(path)
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        any(feature = "desktop-shell", feature = "installed-cli")
    )
))]
fn is_valid_linux_vault_key_attrs(attrs: &std::collections::HashMap<String, String>) -> bool {
    fn valid_hex_id(value: Option<&String>) -> Option<&str> {
        let s = value.map(String::as_str)?;
        if s.len() == 32
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && s.bytes().any(|b| b != b'0')
        {
            Some(s)
        } else {
            None
        }
    }
    if attrs.get("application").map(String::as_str) != Some(APP_ID)
        || attrs.get("purpose").map(String::as_str) != Some(LINUX_VAULT_PURPOSE)
    {
        return false;
    }
    match (valid_hex_id(attrs.get("vault-id")), valid_hex_id(attrs.get("generation-id"))) {
        (Some(vault), Some(generation)) => vault != generation,
        _ => false,
    }
}

#[cfg(all(target_os = "linux", any(feature = "desktop-shell", feature = "installed-cli")))]
fn run_bounded_async<F>(future: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let bounded = async move {
        tokio::time::timeout(std::time::Duration::from_secs(30), future)
            .await
            .map_err(|_| "Linux Secret Service vault key cleanup timed out".to_string())?
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(bounded)
    } else {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "Failed to initialize runtime for Linux Secret Service cleanup".to_string())?;
        runtime.block_on(bounded)
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    any(feature = "desktop-shell", feature = "installed-cli")
))]
fn clear_linux_vault_wrapping_keys() -> Result<(), String> {
    run_bounded_async(async {
        let ss = secret_service::SecretService::connect(secret_service::EncryptionType::Plain)
            .await
            .map_err(|_| "Linux Secret Service could not be opened for vault key cleanup".to_string())?;
        let query = std::collections::HashMap::from([
            ("application", APP_ID),
            ("purpose", LINUX_VAULT_PURPOSE),
        ]);
        let found = ss
            .search_items(query.clone())
            .await
            .map_err(|_| "Linux Secret Service refused vault key search".to_string())?;
        if !found.locked.is_empty() {
            return Err(
                "Linux Secret Service vault wrapping keys are locked; unlock the login keyring and retry"
                    .into(),
            );
        }
        for item in found.unlocked {
            let attrs = item
                .get_attributes()
                .await
                .map_err(|_| "Linux Secret Service refused vault key attribute inspection".to_string())?;
            if !is_valid_linux_vault_key_attrs(&attrs) {
                return Err("Unrecognized Linux Secret Service vault key item".into());
            }
            item.delete()
                .await
                .map_err(|_| "Linux Secret Service refused vault key removal".to_string())?;
        }
        let remaining = ss
            .search_items(query)
            .await
            .map_err(|_| "Linux Secret Service refused vault key verification".to_string())?;
        if !remaining.unlocked.is_empty() || !remaining.locked.is_empty() {
            return Err("Linux Secret Service vault key cleanup incomplete".into());
        }
        Ok(())
    })
}

#[cfg(all(
    target_os = "linux",
    not(all(target_arch = "x86_64", target_env = "gnu")),
    any(feature = "desktop-shell", feature = "installed-cli")
))]
fn clear_linux_vault_wrapping_keys() -> Result<(), String> {
    run_bounded_async(async {
        let mut cmd = tokio::process::Command::new("secret-tool");
        cmd.args([
            "clear",
            "application",
            APP_ID,
            "purpose",
            LINUX_VAULT_PURPOSE,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|_| "Linux Secret Service vault key cleanup requires secret-tool".to_string())?;
        let status = child
            .wait()
            .await
            .map_err(|_| "Failed to execute Linux Secret Service vault key cleanup".to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err("Linux Secret Service refused vault key removal".into())
        }
    })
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
            let mut cleared = false;
            for _ in 0..128 {
                let output = std::process::Command::new("/usr/bin/security")
                    .args(["delete-generic-password", "-s", service])
                    .output()
                    .map_err(|_| "Failed to execute macOS Keychain cleanup".to_string())?;
                match output.status.code() {
                    Some(44) => {
                        cleared = true;
                        break;
                    } // errSecItemNotFound
                    Some(0) => continue,
                    _ => return Err("macOS Keychain refused credential removal".into()),
                }
            }
            if !cleared {
                return Err("macOS Keychain cleanup exceeded item limit".into());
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
    #[cfg(all(target_os = "linux", any(feature = "desktop-shell", feature = "installed-cli")))]
    {
        clear_linux_vault_wrapping_keys()?;
    }
    #[cfg(target_os = "windows")]
    {
        clear_windows_dpapi_vault_keys()?;
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        all(
            any(feature = "desktop-shell", feature = "installed-cli"),
            target_os = "linux"
        )
    )))]
    {
        Err("OS credential store cleanup is unavailable in this build configuration".into())
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        all(
            any(feature = "desktop-shell", feature = "installed-cli"),
            target_os = "linux"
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
    let mut deduped = Vec::with_capacity(candidates.len());
    for path in candidates {
        if !deduped.contains(&path) {
            deduped.push(path);
        }
    }
    let mut existing = Vec::new();
    for path in deduped {
        if let Err(err) = ensure_no_ancestor_symlinks(&home, &path) {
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
            if let Err(err) = ensure_no_ancestor_symlinks(&home, path).and_then(|()| remove_safe_tree(path)) {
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
        let replay_file = scratch.0.join(".local/state").join(REPLAY_DIR).join(REPLAY_FILE);
        let project_dir = scratch.0.join("my-project");
        fs::create_dir_all(app_dir.join("nested")).unwrap();
        fs::write(app_dir.join("nested/state.json"), b"{}").unwrap();
        if let Some(parent) = replay_file.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        assert!(fs::write(&replay_file, b"{\"replays\":[]}").is_ok());
        fs::create_dir_all(&project_dir).unwrap();
        fs::write(project_dir.join("keep.txt"), b"safe").unwrap();

        let targets = vec![app_dir.clone(), replay_file.clone()];
        let dry = run_with_locations(false, Some((scratch.0.clone(), targets.clone())), || Ok(()));
        assert_eq!(dry.status, "complete");
        assert_eq!(dry.present.len(), 2);
        assert!(app_dir.exists());
        assert!(replay_file.exists());

        let failed_creds = run_with_locations(
            true,
            Some((scratch.0.clone(), targets.clone())),
            || Err("keyring locked".into()),
        );
        assert_eq!(failed_creds.status, "incomplete");
        assert!(!failed_creds.credentials_checked);
        assert!(app_dir.exists(), "Directories must not be deleted when credential removal fails");
        assert!(replay_file.exists(), "Replay state must not be deleted when credential removal fails");

        let applied = run_with_locations(true, Some((scratch.0.clone(), targets)), || Ok(()));
        assert_eq!(applied.status, "complete");
        assert!(applied.credentials_checked);
        assert_eq!(applied.removed.len(), 2);
        assert!(!app_dir.exists());
        assert!(!replay_file.exists());
        assert_eq!(fs::read_to_string(project_dir.join("keep.txt")).unwrap(), "safe");
    }

    #[test]
    fn rejects_parent_dir_traversal_and_home_root_escape() {
        let scratch = Scratch::new();
        let home = &scratch.0;
        assert!(validate_confined_base(home, &home.join("x/../../outside"), "XDG_DATA_HOME").is_err());
        assert!(validate_confined_base(home, &home.join("x/../project"), "LOCALAPPDATA").is_err());
        assert!(validate_confined_base(home, home, "XDG_DATA_HOME").is_err());
        assert!(validate_confined_base(home, Path::new("relative/dir"), "XDG_DATA_HOME").is_err());
        assert!(validate_confined_base(home, &home.join(".local/share"), "XDG_DATA_HOME").is_ok());

        let escaped = run_with_locations(
            true,
            Some((home.clone(), vec![home.join("x/../../outside").join(APP_ID)])),
            || Ok(()),
        );
        assert_eq!(escaped.status, "incomplete");
        assert!(!escaped.credentials_checked);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_ancestor_and_nested_symlinks_without_deleting_targets() {
        use std::os::unix::fs::symlink;

        let scratch = Scratch::new();
        let home = &scratch.0;
        let outside = Scratch::new();
        let outside_keep = outside.0.join("important.txt");
        assert!(fs::write(&outside_keep, b"preserve").is_ok());

        // Symlinked ancestor directory under home must be rejected by validate_confined_base
        // and by run_with_locations before credential cleanup or deletion.
        let linked_cache = home.join(".cache");
        assert!(symlink(&outside.0, &linked_cache).is_ok());
        assert!(validate_confined_base(home, &linked_cache, "XDG_CACHE_HOME").is_err());

        let good_dir = home.join(".local/share").join(APP_ID);
        assert!(fs::create_dir_all(&good_dir).is_ok());
        let keep_marker = good_dir.join("marker.txt");
        assert!(fs::write(&keep_marker, b"stay").is_ok());
        let report = run_with_locations(
            true,
            Some((home.clone(), vec![good_dir.clone(), linked_cache.join(APP_ID)])),
            || panic!("credentials must not be touched when an ancestor symlink is detected"),
        );
        assert_eq!(report.status, "incomplete");
        assert!(!report.credentials_checked);
        assert!(keep_marker.exists());
        assert!(outside_keep.exists());

        // Direct remove_safe_tree on a nested tree containing a symlink must refuse
        // without deleting sibling files or the symlink target.
        let nested_sibling = good_dir.join("a/b/c/keep.txt");
        assert!(fs::create_dir_all(good_dir.join("a/b/c")).is_ok());
        assert!(fs::write(&nested_sibling, b"still-here").is_ok());
        let nested_link = good_dir.join("a/b/escape");
        assert!(symlink(&outside.0, &nested_link).is_ok());
        assert!(remove_safe_tree(&good_dir).is_err());
        assert!(nested_sibling.exists());
        assert!(outside_keep.exists());

        // Removing the symlink allows linear remove_safe_tree to remove the entire tree.
        assert!(fs::remove_file(&nested_link).is_ok());
        assert!(remove_safe_tree(&good_dir).is_ok());
        assert!(!good_dir.exists());
        assert!(outside_keep.exists());
    }

    #[test]
    fn windows_candidate_paths_cover_msix_and_replay_and_normalize_redirect() {
        let scratch = Scratch::new();
        let home = &scratch.0;
        let local = home.join("AppData/Local");
        let Ok(paths) = windows_candidate_paths(home, &local) else {
            panic!("confined local path should be accepted");
        };
        let msix = local.join("Packages").join(MSIX_PACKAGE_FAMILY);
        assert_eq!(
            paths,
            vec![
                local.join(APP_ID),
                local.join(REPLAY_DIR).join(REPLAY_FILE),
                local.join(REPLAY_DIR).join(REPLAY_LOCK_FILE),
                msix.join("LocalState").join(APP_ID),
                msix.join("LocalCache").join("Local").join(APP_ID),
                msix.join("LocalCache").join("Local").join(REPLAY_DIR).join(REPLAY_FILE),
                msix.join("LocalCache").join("Local").join(REPLAY_DIR).join(REPLAY_LOCK_FILE),
            ]
        );

        let redirected = format!(
            "C:\\Users\\alice\\AppData\\Local\\packages\\{}\\localcache\\local",
            MSIX_PACKAGE_FAMILY.to_ascii_lowercase()
        );
        assert_eq!(
            normalize_windows_local_app_data(Path::new(&redirected)),
            PathBuf::from(r"C:\Users\alice\AppData\Local")
        );
        // Non-ASCII path longer than 78 bytes must never panic when checking redirect suffix.
        let unicode_local = Path::new("C:\\Users\\日本語の長いユーザー名テスト環境アプリケーション設定フォルダ\\AppData\\Local");
        assert_eq!(normalize_windows_local_app_data(unicode_local), unicode_local.to_path_buf());
    }

    #[test]
    fn windows_dpapi_vault_key_cleanup_covers_host_and_msix_and_refuses_subdirs() {
        let scratch = Scratch::new();
        let home = &scratch.0;
        let local = home.join("AppData/Local");
        let msix = local.join("Packages").join(MSIX_PACKAGE_FAMILY);
        let host_keys = local.join(APP_ID).join(WINDOWS_VAULT_KEYS_DIR);
        let msix_state_keys = msix.join("LocalState").join(APP_ID).join(WINDOWS_VAULT_KEYS_DIR);
        let msix_cache_keys = msix
            .join("LocalCache")
            .join("Local")
            .join(APP_ID)
            .join(WINDOWS_VAULT_KEYS_DIR);

        for dir in [&host_keys, &msix_state_keys, &msix_cache_keys] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("g-11111111111111111111111111111111.dpapi"), b"dpapi-blob").unwrap();
        }
        // Unexpected subdirectory inside vault-keys must fail closed before any deletion.
        let bad_subdir = host_keys.join("unexpected-dir");
        fs::create_dir(&bad_subdir).unwrap();
        assert!(clear_windows_dpapi_vault_keys_in(home, &local).is_err());
        assert!(host_keys.exists() && msix_state_keys.exists() && msix_cache_keys.exists());

        fs::remove_dir(&bad_subdir).unwrap();
        assert!(clear_windows_dpapi_vault_keys_in(home, &local).is_ok());
        assert!(!host_keys.exists() && !msix_state_keys.exists() && !msix_cache_keys.exists());
        // Idempotent when already absent.
        assert!(clear_windows_dpapi_vault_keys_in(home, &local).is_ok());
    }

    #[test]
    fn linux_vault_key_attrs_require_valid_distinct_hex_ids() {
        let valid = std::collections::HashMap::from([
            ("application".to_string(), APP_ID.to_string()),
            ("purpose".to_string(), LINUX_VAULT_PURPOSE.to_string()),
            ("vault-id".to_string(), "a".repeat(32)),
            ("generation-id".to_string(), "b".repeat(32)),
        ]);
        assert!(is_valid_linux_vault_key_attrs(&valid));

        for (key, value) in [
            ("application", "other.app".to_string()),
            ("purpose", "other-purpose".to_string()),
            ("vault-id", "0".repeat(32)),
            ("generation-id", "0".repeat(32)),
            ("generation-id", "a".repeat(32)),
            ("vault-id", "A".repeat(32)),
            ("vault-id", "short".to_string()),
        ] {
            let mut mutated = valid.clone();
            mutated.insert(key.to_string(), value);
            assert!(!is_valid_linux_vault_key_attrs(&mutated), "expected refusal for {key}");
        }
    }
}
