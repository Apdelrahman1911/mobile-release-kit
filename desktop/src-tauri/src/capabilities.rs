//! Platform eligibility is independent of the passive engine connection. The
//! build owners still check the current runtime, tools, inputs and consent.
use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalBuildPlatforms {
    pub android: bool,
    pub android_signing: bool,
    pub ios: bool,
}

impl LocalBuildPlatforms {
    pub(crate) fn current() -> Self {
        let ios = cfg!(all(
            target_os = "macos",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ));
        let android = ios
            || cfg!(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_env = "gnu"
            ));
        Self {
            android,
            android_signing: ios,
            ios,
        }
    }
}

pub(crate) const IOS_PLATFORM_GUIDANCE: &str =
    "Local iOS building and signing require macOS. Open the project on an Apple silicon or Intel Mac.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{android_build_protocol, ios_archive_protocol};

    #[test]
    fn platform_inventory_matches_native_operation_profiles() {
        let host = LocalBuildPlatforms::current();
        assert_eq!(host.ios, ios_archive_protocol::Profile::current().is_some());
        assert_eq!(
            host.android_signing,
            matches!(
                android_build_protocol::Profile::current(),
                Some(
                    android_build_protocol::Profile::MacArm64
                        | android_build_protocol::Profile::MacX64
                )
            )
        );
        assert_eq!(
            host.android,
            android_build_protocol::Profile::current().is_some()
        );
    }
}

/// A setup hint captured for display. Execution separately checks the original
/// developer directory, SDK, tool identities and actual xcodebuild output.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum XcodeSetup {
    CheckInstallation,
    UpdateMacos,
    InstallFullXcode,
    SelectPinnedVersion,
    InstallIosSdk,
    Detected,
}

#[derive(Serialize)]
pub struct XcodeObservation {
    pub state: XcodeSetup,
    pub guidance: &'static str,
}

impl XcodeSetup {
    fn observation(self) -> XcodeObservation {
        let guidance = match self {
            Self::CheckInstallation => "Open Build tools and check the selected Xcode installation.",
            Self::UpdateMacos => "Update this Mac to macOS 15.6 or later to use Xcode 26.3.",
            Self::InstallFullXcode => "Install full Xcode 26.3 (17C529) in Applications and complete its first-launch setup.",
            Self::SelectPinnedVersion => "Select Xcode 26.3 (17C529) for this installation. Open Build tools for the supported Xcode locations.",
            Self::InstallIosSdk => "Open Xcode Settings and install iOS platform support, then reload the desktop connection.",
            Self::Detected => "Xcode 26.3 (17C529) and the iOS SDK were found. Your build will check the selected tools and project inputs.",
        };
        XcodeObservation {
            state: self,
            guidance,
        }
    }
}

#[cfg(target_os = "macos")]
#[path = "../../native/macos-installed-native/src/ios_sdk_selection.rs"]
mod sdk_selection;

#[cfg(target_os = "macos")]
mod mac {
    use super::{sdk_selection, XcodeSetup};
    use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
    use std::{
        fs,
        io::{self, Read},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
    };

    const APPLICATIONS: &str = "/Applications";
    const MANAGED_PARENT: &str = "/Library";
    const MANAGED_NAMESPACE: &str = "MobileReleaseKitDeveloper";
    const MANAGED_PENDING: &str = ".pending";
    const MANAGED_ATTEMPT: &str = "attempt.json";
    const STANDARD_APP: &str = "Xcode.app";

    fn sibling_target(value: &str) -> Option<&str> {
        let name = value.strip_prefix("/Applications/").unwrap_or(value);
        (name != STANDARD_APP
            && name.len() <= 255
            && name.starts_with("Xcode")
            && name.ends_with(".app")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
        .then_some(name)
    }

    fn version_data(path: &Path) -> Option<plist::Dictionary> {
        const LIMIT: u64 = 64 * 1024;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > LIMIT {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 != meta.len() {
            return None;
        }
        plist::Value::from_reader(io::Cursor::new(bytes))
            .ok()?
            .into_dictionary()
    }

    fn selected_contents() -> io::Result<PathBuf> {
        let namespace = Path::new(MANAGED_PARENT).join(MANAGED_NAMESPACE);
        let present = |path: &Path| match fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        if let Some(meta) = present(&namespace)? {
            if !meta.is_dir()
                || present(&namespace.join(MANAGED_PENDING))?.is_some()
                || present(&namespace.join(MANAGED_ATTEMPT))?.is_some()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let managed = namespace.join(STANDARD_APP);
            if let Some(meta) = present(&managed)? {
                if !meta.is_dir() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(managed.join("Contents"));
            }
        }
        let app = Path::new(APPLICATIONS).join(STANDARD_APP);
        let app = if fs::symlink_metadata(&app)?.is_symlink() {
            let link = fs::read_link(&app)?;
            let name = link
                .to_str()
                .and_then(sibling_target)
                .ok_or(io::ErrorKind::InvalidData)?;
            Path::new(APPLICATIONS).join(name)
        } else {
            app
        };
        Ok(app.join("Contents"))
    }

    pub(super) fn observe() -> XcodeSetup {
        let os = version_data(Path::new(
            "/System/Library/CoreServices/SystemVersion.plist",
        ));
        let version = os
            .as_ref()
            .and_then(|d| d.get("ProductVersion"))
            .and_then(plist::Value::as_string);
        let Some(supported) = super::macos_supports_xcode(version) else {
            return XcodeSetup::CheckInstallation;
        };
        if !supported {
            return XcodeSetup::UpdateMacos;
        }
        let contents = match selected_contents() {
            Ok(path) => path,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return XcodeSetup::InstallFullXcode,
            Err(_) => return XcodeSetup::CheckInstallation,
        };
        let Some(version) = version_data(&contents.join("version.plist")) else {
            return XcodeSetup::CheckInstallation;
        };
        if version
            .get("CFBundleShortVersionString")
            .and_then(plist::Value::as_string)
            != Some("26.3")
            || version
                .get("ProductBuildVersion")
                .and_then(plist::Value::as_string)
                != Some("17C529")
        {
            return XcodeSetup::SelectPinnedVersion;
        }
        let developer = contents.join("Developer");
        if !developer.join("usr/bin/xcodebuild").is_file() {
            return XcodeSetup::InstallFullXcode;
        }
        if !sdk_selection::SDK_COMPONENTS
            .iter()
            .fold(developer, |path, part| path.join(part))
            .is_dir()
        {
            return XcodeSetup::InstallIosSdk;
        }
        XcodeSetup::Detected
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_supports_xcode(value: Option<&str>) -> Option<bool> {
    let mut parts = value?.split('.');
    let major = parts.next()?.parse::<u16>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u16>().ok()?;
    if let Some(patch) = parts.next() {
        patch.parse::<u16>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor) >= (15, 6))
}

pub(crate) fn xcode_setup() -> Option<XcodeObservation> {
    #[cfg(target_os = "macos")]
    {
        Some(mac::observe().observation())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(test)]
#[test]
fn macos_version_is_numeric_and_unknown_is_preserved() {
    for (value, expected) in [
        ("14.9", false),
        ("15.5.9", false),
        ("15.6", true),
        ("15.10", true),
        ("26", true),
    ] {
        assert_eq!(macos_supports_xcode(Some(value)), Some(expected));
    }
    assert_eq!(macos_supports_xcode(None), None);
    for invalid in ["15.beta", "15.6.beta", "15.6.0.1"] {
        assert_eq!(macos_supports_xcode(Some(invalid)), None);
    }
}
