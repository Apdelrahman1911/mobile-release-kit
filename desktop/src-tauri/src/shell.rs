use std::{sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::Duration};
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, State, Webview, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::{watch, oneshot, Mutex as AsyncMutex};
use crate::{
    asset_commands::{self, AssetError, CommandError, Reason},
    asset_session::{AssetStatus, DocumentBinding, NativeResponse, OriginalWork},
    bridge::{AppInfo, DesktopBridge, Project},
    edit_commands, edit_owner::EditOwner, edit_protocol::ConfigEditStatus,
    github_workflow_edit_protocol::WorkflowEditStatus,
    metadata_text_commands, metadata_text_edit_protocol::{self as metadata_text_wire, MetadataTextEditStatus},
    metadata_images_commands, metadata_images_edit_protocol::{self as images_wire, MetadataImagesEditStatus},
    release_version_edit_commands, release_version_edit_protocol::{self as release_version_wire, ReleaseVersionEditStatus},
    github_connection_protocol::{self as github_connection_wire, Status as GitHubConnectionStatus, Reason as GitHubConnectionReason},
    github_connection_session,
    error::BridgeError,
};

#[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
#[path = "session_gtk_qualification.rs"]
pub(crate) mod qualification;
#[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
#[cfg_attr(target_os = "linux", path = "installed_shell_observation.rs")]
#[cfg_attr(target_os = "macos", path = "installed_shell_observation_macos.rs")]
#[cfg_attr(target_os = "windows", path = "installed_shell_observation_windows.rs")]
pub(crate) mod installed_observation;
// Only the installed Linux observer sees these calls. Ordinary builds retain
// the same typed IPC and original document owners, with no qualification token.
macro_rules! installed_command_request {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if let Some(q) = &$state.observation { q.commands_request(installed_observation::commands::Command::$kind, $value); }
    };
}
macro_rules! installed_command_result {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if let Some(q) = &$state.observation { q.commands_result(installed_observation::commands::Command::$kind, $value); }
    };
}
macro_rules! installed_recovery_request {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$state.observation { q.recovery_request(installed_observation::recovery::Command::$kind, $value); }
    };
}
macro_rules! installed_recovery_result {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$state.observation { q.recovery_result(installed_observation::recovery::Command::$kind, $value); }
    };
}
// The fixed installed Mac observer sees the same real command body/result.
// These taps do not synthesize a request or admit an ordinary shipping build.
macro_rules! installed_ios_request {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
        if let Some(q) = &$state.observation { q.ios_request(installed_observation::ios::Command::$kind, $value); }
    };
}
macro_rules! installed_ios_result {
    ($state:expr, $kind:ident, $value:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
        if let Some(q) = &$state.observation { q.ios_result(installed_observation::ios::Command::$kind, $value); }
    };
}
macro_rules! fixture_command {
    ($state:expr, $kind:ident, $observed:ident, $error:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        let $observed = match &$state.fixture {
            Some(context) => Some(context.command(qualification::Command::$kind).map_err(|_| $error)?),
            None => None,
        };
    };
}
macro_rules! fixture_result {
    ($observed:ident, $method:ident, $result:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if let Some(observed) = $observed { observed.$method($result); }
    };
}
#[cfg(target_os = "linux")]
macro_rules! gtk_fixture {
    ($call:expr, $kind:ident, $detail:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        $call.fixture_event(qualification::EventKind::$kind, $detail);
    };
}
macro_rules! installed_session_command {
    ($state:expr, $kind:ident, $observed:ident) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        let $observed = $state.observation.clone();
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$observed { q.session_request(installed_observation::SessionCommand::$kind); }
    };
}
macro_rules! installed_session_result {
    ($observed:ident, Prepare, $result:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$observed { q.session_prepare_result($result); }
    };
    ($observed:ident, $kind:ident, $result:expr) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$observed { q.session_result(installed_observation::SessionCommand::$kind,$result); }
    };
}
macro_rules! installed_session_input {
    ($observed:ident, $method:ident, $($arg:expr),+) => {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &$observed { q.$method($($arg),+); }
    };
}

const MAIN_WINDOW: &str = "main";
const QUIT_MENU_ID: &str = "mrk-file-quit";
const EDIT_EVENT: &str = "config-edit-state";
const WORKFLOW_EDIT_EVENT: &str = "github-workflow-edit-status";
const ASSET_EVENT: &str = "asset-session-state";

struct ShellState {
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    fixture: Option<Arc<qualification::Qualification>>,
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    observation: Option<Arc<installed_observation::Observation>>,
    bridge: Arc<DesktopBridge>, document: DocumentBinding,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] picker: Arc<AtomicBool>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] closing: AtomicBool,
    exit_ready: AtomicBool,
    relay_stop: watch::Sender<bool>,
    relay: AsyncMutex<RelayBook>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] exit_observer: Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
}
struct RelayBook { handle: Option<tauri::async_runtime::JoinHandle<()>>, settled: bool,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] version_reserve: Arc<crate::asset_session::ReserveRelay>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key:Arc<crate::asset_session::UploadKeyRelay> }

#[tauri::command]
fn application_read_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::application_service::empty_request(request_body(&request)?)?;
        serde_json::to_value(state.document.application_read_status()?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (request, state); Err(BridgeError::unavailable("CLI read access is not supported on this platform yet.")) }
}

#[tauri::command]
async fn allow_application_read(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let (id, expected) = crate::asset_session::application_service::allow_request(request_body(&request)?)?;
        let id = id.to_owned();
        let app_data = app.path().app_local_data_dir().map_err(|_| BridgeError::unavailable("The application's private data folder is unavailable."))?;
        let status = state.document.allow_application_read(&id, expected, &app_data).await?;
        serde_json::to_value(status).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (app, request, state); Err(BridgeError::unavailable("CLI read access is not supported on this platform yet.")) }
}

#[tauri::command]
fn revoke_application_read(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::application_service::empty_request(request_body(&request)?)?;
        serde_json::to_value(state.document.revoke_application_read()?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (request, state); Err(BridgeError::unavailable("CLI read access is not supported on this platform yet.")) }
}

pub(crate) fn diagnostic(line: &'static [u8]) {
    use std::io::Write;
    // Fixed status only. A closed diagnostic channel must not panic, change
    // admission, or substitute for the original query/cleanup result.
    let _ = std::io::stderr().write_all(line);
}

#[tauri::command]
async fn github_account_action(webview: Webview, state: State<'_, ShellState>, action: String,
    input: Option<String>) -> Result<crate::github_account::View, &'static str> {
    edit_window(&webview).map_err(|_| "The installed window is unavailable.")?;
    if !webview.url().is_ok_and(|url| trusted_document(&url)) { return Err("The installed window is unavailable."); }
    let document = state.document.clone();
    let input = input.map(zeroize::Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        crate::github_account::account(&action, input, || {
            if let Some(session) = document.github_connection_status().session {
                document.github_connection_disconnect(&serde_json::json!({"sessionId":session.id}))
                    .map_err(|_| "Disconnect the repository session and try signing out again.")?;
            }
            Ok(())
        })
    }).await.map_err(|_| "The GitHub account request did not complete.")?
}

#[tauri::command]
async fn github_account_connect(webview: Webview, state: State<'_, ShellState>, project_id: String,
    repository: String) -> Result<(), &'static str> {
    edit_window(&webview).map_err(|_| "The installed window is unavailable.")?;
    if !webview.url().is_ok_and(|url| trusted_document(&url)) { return Err("The installed window is unavailable."); }
    let document = state.document.clone();
    tauri::async_runtime::spawn_blocking(move || crate::github_account::saved(|token| {
        let mut request = serde_json::json!({"token": token, "repository":repository, "projectId":project_id});
        let result = document.github_connection_connect_token(&request);
        if let Some(Value::String(secret)) = request.get_mut("token") { zeroize::Zeroize::zeroize(secret); }
        result.map(|_| ()).map_err(|_| "This repository connection is unavailable. Check the selected project and native connection status.")
    })).await.map_err(|_| "The GitHub account request did not complete.")?
}

fn preferences_error() -> BridgeError {
    BridgeError::new("capability_unavailable", "Capability settings could not be read or saved.")
}

fn preferences_root(webview: &Webview) -> Result<std::path::PathBuf, BridgeError> {
    edit_window(webview)?;
    webview.path().app_local_data_dir().map_err(|_| preferences_error())
}

#[tauri::command]
fn capability_settings(webview: Webview) -> Result<Value, BridgeError> {
    let root = preferences_root(&webview)?;
    let mut values = serde_json::Map::new();
    for cap in crate::capability_preferences::ALL {
        values.insert(cap.key().into(), Value::Bool(cap.enabled(&root).map_err(|_| preferences_error())?));
    }
    Ok(Value::Object(values))
}

#[tauri::command]
fn set_capability(webview: Webview, capability: String, enabled: bool) -> Result<Value, BridgeError> {
    let root = preferences_root(&webview)?;
    let cap = crate::capability_preferences::ALL.into_iter().find(|v| v.key() == capability)
        .ok_or_else(BridgeError::invalid)?;
    cap.set(&root, enabled).map_err(|_| preferences_error())?;
    capability_settings(webview)
}

fn parse_window_theme(theme: &str) -> Result<Option<tauri::Theme>, BridgeError> {
    match theme {
        "light" => Ok(Some(tauri::Theme::Light)),
        "dark" => Ok(Some(tauri::Theme::Dark)),
        "system" => Ok(None),
        _ => Err(BridgeError::new("invalid_request", "Unsupported window theme.")),
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_window_theme(window: &tauri::Window, next: Option<tauri::Theme>) {
    use std::cell::RefCell;
    use gtk::prelude::*;

    thread_local! {
        static DARK_MENU_CSS: RefCell<Option<(gtk::gdk::Screen, gtk::CssProvider)>> = const { RefCell::new(None) };
    }
    const DARK_MENU_STYLESHEET: &[u8] = b"\
menubar, menu { background-color: #141414; background-image: none; color: #fafafa; }\
menubar { box-shadow: inset 0 -1px #262626; border-bottom: 1px solid #262626; }\
menubar > menuitem, menubar > menuitem > label, menu > menuitem, menu > menuitem > label { background-color: transparent; color: #fafafa; }\
menubar > menuitem:hover, menubar > menuitem:selected, menu > menuitem:hover, menu > menuitem:selected { background-color: #262626; color: #ffffff; }\
menubar > menuitem:hover > label, menubar > menuitem:selected > label, menu > menuitem:hover > label, menu > menuitem:selected > label { color: #ffffff; }\
";

    if !gtk::is_initialized_main_thread() {
        return;
    }
    let settings = gtk::Settings::default();
    let use_dark_menu = match next {
        Some(tauri::Theme::Dark) => {
            if let Some(settings) = &settings {
                settings.set_gtk_application_prefer_dark_theme(true);
            }
            true
        }
        Some(tauri::Theme::Light) => {
            if let Some(settings) = &settings {
                settings.set_gtk_application_prefer_dark_theme(false);
            }
            false
        }
        None => {
            let system_dark = match window.theme() {
                Ok(tauri::Theme::Dark) => true,
                Ok(_) => false,
                Err(_) => settings
                    .as_ref()
                    .is_some_and(|settings| settings.is_gtk_application_prefer_dark_theme()),
            };
            if let Some(settings) = &settings {
                settings.set_gtk_application_prefer_dark_theme(system_dark);
            }
            system_dark
        }
        Some(_) => false,
    };
    DARK_MENU_CSS.with(|slot| {
        let mut slot = slot.borrow_mut();
        if use_dark_menu {
            let Some(screen) = window
                .gtk_window()
                .ok()
                .and_then(|w| gtk::prelude::GtkWindowExt::screen(&w))
            else {
                return;
            };
            if let Some((prev_screen, provider)) = slot.take() {
                if prev_screen == screen {
                    *slot = Some((prev_screen, provider));
                    return;
                }
                gtk::StyleContext::remove_provider_for_screen(&prev_screen, &provider);
                gtk::StyleContext::add_provider_for_screen(
                    &screen,
                    &provider,
                    gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
                );
                *slot = Some((screen, provider));
                return;
            }
            let provider = gtk::CssProvider::new();
            if provider.load_from_data(DARK_MENU_STYLESHEET).is_ok() {
                gtk::StyleContext::add_provider_for_screen(
                    &screen,
                    &provider,
                    gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
                );
                *slot = Some((screen, provider));
            }
        } else if let Some((prev_screen, provider)) = slot.take() {
            gtk::StyleContext::remove_provider_for_screen(&prev_screen, &provider);
        }
    });
}

#[tauri::command]
fn set_window_theme(webview: Webview, theme: String) -> Result<(), BridgeError> {
    edit_window(&webview)?;
    let next = parse_window_theme(&theme)?;
    let window = webview.window();
    let _ = window.set_theme(next);
    #[cfg(target_os = "linux")]
    {
        let window_for_main = window.clone();
        let _ = window.run_on_main_thread(move || {
            apply_linux_window_theme(&window_for_main, next);
        });
    }
    Ok(())
}

#[tauri::command]
async fn retained_data_preview(webview: Webview) -> Result<crate::retained_data::RetainedDataReport, BridgeError> {
    edit_window(&webview)?;
    tauri::async_runtime::spawn_blocking(crate::retained_data::preview)
        .await
        .map_err(|_| BridgeError::protocol())
}

#[tauri::command]
async fn retained_data_remove(webview: Webview, confirm_token: String) -> Result<crate::retained_data::RetainedDataReport, BridgeError> {
    edit_window(&webview)?;
    tauri::async_runtime::spawn_blocking(move || crate::retained_data::remove(&confirm_token))
        .await
        .map_err(|_| BridgeError::protocol())
}

struct ShellDirectDeliveryOwner {
    bridge: Arc<DesktopBridge>,
    document: DocumentBinding,
    replay_store: std::path::PathBuf,
}

impl crate::direct_store_delivery::LiveDeliveryOwner for ShellDirectDeliveryOwner {
    fn asc_runtime(&self) -> Result<crate::runtime::VerifiedRuntime, BridgeError> {
        self.bridge
            .asc_dashboard_runtime()
            .map(|r| r.to_verified_runtime())
    }

    fn play_runtime(&self) -> Result<crate::runtime::VerifiedRuntime, BridgeError> {
        self.bridge.play_dashboard_runtime()
    }

    fn asc_material(&self) -> Result<crate::asc_dashboard::Material, BridgeError> {
        crate::runtime::RuntimeConfig::installed_store_dashboard_root()
            .ok_or_else(crate::asc_dashboard::unavailable)?;
        self.document.asc_dashboard_material().map_err(|_| {
            BridgeError::new(
                "direct_delivery_credentials_required",
                "Live App Store Connect delivery requires an assigned App Store Connect API key (.p8) in Signing & accounts.",
            )
        })
    }

    fn play_material(
        &self,
        package_name: &str,
        auth_mode: crate::direct_store_delivery::PlayAuthMode,
    ) -> Result<crate::direct_store_delivery::PlayCredentialMaterial, BridgeError> {
        match auth_mode {
            crate::direct_store_delivery::PlayAuthMode::Vault => {
                let (_fingerprint, bytes) = self
                    .document
                    .play_dashboard_service_account(package_name, false)
                    .map_err(|_| {
                        BridgeError::new(
                            "direct_delivery_credentials_required",
                            "Live Google Play delivery requires an assigned Google Play service account for this package in Signing & accounts.",
                        )
                    })?;
                let bytes = bytes.ok_or_else(|| {
                    BridgeError::new(
                        "direct_delivery_credentials_required",
                        "Live Google Play delivery requires an assigned Google Play service account for this package in Signing & accounts.",
                    )
                })?;
                Ok(crate::direct_store_delivery::PlayCredentialMaterial::Vault(bytes))
            }
            crate::direct_store_delivery::PlayAuthMode::Adc => {
                let bytes = crate::play_dashboard::adc_material()
                    .map_err(|_| {
                        BridgeError::new(
                            "direct_delivery_credentials_required",
                            "Google Application Default Credentials (ADC) could not be read safely (must be an owner-only regular JSON file).",
                        )
                    })?
                    .ok_or_else(|| {
                        BridgeError::new(
                            "direct_delivery_credentials_required",
                            "Google Application Default Credentials (ADC) were not found. Run gcloud auth application-default login or switch to Vault credentials.",
                        )
                    })?;
                Ok(crate::direct_store_delivery::PlayCredentialMaterial::Adc(bytes))
            }
        }
    }

    fn replay_store_path(&self) -> std::path::PathBuf {
        self.replay_store.clone()
    }
}

#[tauri::command]
async fn direct_store_delivery(
    webview: Webview,
    request: Value,
    state: State<'_, ShellState>,
    delivery_state: State<'_, crate::direct_store_delivery::DirectDeliveryState>,
) -> Result<Value, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let root = preferences_root(&webview)?;
    let store_uploads_enabled = crate::capability_preferences::Capability::StoreUploads
        .enabled(&root)
        .unwrap_or(false);
    if request.get("phase").and_then(Value::as_str) == Some("execute") && !store_uploads_enabled {
        return Err(BridgeError::new(
            "capability_disabled",
            "This action is restricted in Settings.",
        ));
    }
    let needs_play_guard = request.get("provider").and_then(Value::as_str) == Some("google-play")
        && matches!(
            request.get("phase").and_then(Value::as_str),
            Some("execute" | "reconcile")
        );
    let play_guard = if needs_play_guard {
        Some(state.bridge.play_dashboard_guard()?)
    } else {
        None
    };
    let owner = ShellDirectDeliveryOwner {
        bridge: state.bridge.clone(),
        document: state.document.clone(),
        replay_store: root.join("direct-delivery-replay.json"),
    };
    let state_handle = delivery_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _play_guard = play_guard;
        crate::direct_store_delivery::handle_request_with_owner(
            &state_handle,
            &request,
            store_uploads_enabled,
            Some(&owner),
        )
    })
    .await
    .map_err(|_| BridgeError::protocol())?
}

#[tauri::command]
async fn app_info(state: State<'_, ShellState>) -> Result<AppInfo, BridgeError> {
    diagnostic(b"MRKDBG_DESKTOP_BOOTSTRAP=app-info-enter\n");
    fixture_command!(state, AppInfo, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let info = state.bridge.app_info(&state.document).await;
    diagnostic(if info.runtime.state == "available" && info.capabilities.is_some() {
        b"MRK_DESKTOP_CAPABILITIES=available\n"
    } else { b"MRK_DESKTOP_CAPABILITIES=unavailable\n" });
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.app_info(&info); }
    let result = Ok(info);
    fixture_result!(observed, info, &result);
    result
}
#[tauri::command]
fn reveal_installation(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::RevealRequestSent, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    crate::installation::reveal_request(request_body(&request)?)?;
    state.document.reveal_installation()
}
#[tauri::command]
fn installation_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::CheckStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    crate::installation::inspect_request(request_body(&request)?)?;
    state.document.installation_status()
}
#[tauri::command]
fn inspect_installation(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::CheckStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    crate::installation::inspect_request(request_body(&request)?)?;
    state.document.inspect_installation()
}
#[tauri::command]
fn cancel_installation(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::CheckStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let id = crate::installation::cancel_inspection_request(request_body(&request)?)?;
    state.document.cancel_installation(id)
}
#[tauri::command]
fn installation_preparation_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::PreparationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    crate::installation::inspect_request(request_body(&request)?)?;
    state.document.installation_preparation_status()
}
#[tauri::command]
async fn prepare_installation_quit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::installation::PreparationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let confirmation = crate::installation::preparation_request(request_body(&request)?)?;
    state.document.prepare_installation_quit(confirmation)
}
#[tauri::command]
async fn catalog(state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    diagnostic(b"MRKDBG_DESKTOP_BOOTSTRAP=catalog-enter\n");
    fixture_command!(state, Catalog, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let result = state.bridge.catalog(&state.document).await;
    diagnostic(if result.is_ok() { b"MRK_DESKTOP_CATALOGUE=returned\n" } else { b"MRK_DESKTOP_CATALOGUE=refused\n" });
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.catalog(&result); }
    fixture_result!(observed, value, &result);
    result
}
#[tauri::command]
async fn environment_requirements(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::environment::Requirements, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let body = request_body(&request)?;
    let args = crate::environment::request(body)?;
    not_closing(&state)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.requirements_request(body); }
    let result = state.bridge.environment_requirements(&state.document, args).await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.requirements(&result); }
    result
}
#[tauri::command]
async fn start_environment_diagnostics(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::environment_diagnostics_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let value = request_body(&request)?;
    let args = crate::environment_diagnostics_protocol::start(value)?;
    installed_command_request!(state, ToolsStart, value);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_tools_request(value); }
    let result = state.document.start_environment_diagnostics(args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_tools_result(&result, true); }
    installed_command_result!(state, ToolsStart, &result);
    result
}
#[tauri::command]
async fn environment_diagnostics_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::environment_diagnostics_protocol::Status, BridgeError> {
    fixture_command!(state, EnvironmentStatus, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; crate::environment_diagnostics_protocol::status_request(request_body(&request)?)?;
    let result = state.document.environment_diagnostics_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_tools_result(&result, false); }
    fixture_result!(observed, environment_status_returned, &result);
    result
}
#[tauri::command]
async fn cancel_environment_diagnostics(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::environment_diagnostics_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let value = request_body(&request)?;
    let args = crate::environment_diagnostics_protocol::cancel(value)?;
    installed_command_request!(state, ToolsCancel, value);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_cancel_request(); }
    let result = state.document.cancel_environment_diagnostics(args);
    installed_command_result!(state, ToolsCancel, &result);
    result
}
#[tauri::command]
async fn prepare_local_release_history(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_release_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_release_history_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_release_history_protocol::invalid()); };
    let value = crate::local_release_history_protocol::raw_request(bytes)?;
    let args = crate::local_release_history_protocol::prepare(&value)?;
    state.document.prepare_local_release_history(args)
}
#[tauri::command]
async fn start_local_release_history(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_release_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_release_history_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_release_history_protocol::invalid()); };
    let value = crate::local_release_history_protocol::raw_request(bytes)?;
    let args = crate::local_release_history_protocol::start(&value)?;
    state.document.start_local_release_history(args)
}
#[tauri::command]
async fn local_release_history_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_release_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_release_history_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_release_history_protocol::invalid()); };
    let value = crate::local_release_history_protocol::raw_request(bytes)?;
    crate::local_release_history_protocol::status_request(&value)?;
    state.document.local_release_history_status()
}
#[tauri::command]
async fn cancel_local_release_history(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_release_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_release_history_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_release_history_protocol::invalid()); };
    let value = crate::local_release_history_protocol::raw_request(bytes)?;
    let args = crate::local_release_history_protocol::cancel(&value)?;
    state.document.cancel_local_release_history(args)
}
#[tauri::command]
async fn prepare_apple_provisioning(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::apple_provisioning_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::apple_provisioning_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::apple_provisioning_protocol::invalid()); };
    let value = crate::apple_provisioning_protocol::raw_request(bytes)?;
    let app_data = app.path().app_local_data_dir().map_err(|_| BridgeError::unavailable("The application's private data folder is unavailable."))?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if value.get("intent").is_some(){
        let q=crate::asset_session::apple_provisioning::agent::prepare::address(value)?;
        return state.document.prepare_agent_apple(webview.label(),q,&app_data).await;
    }
    let args = crate::apple_provisioning_protocol::prepare(&value)?;
    state.document.prepare_apple_provisioning(args, &app_data).await
}
#[tauri::command]
async fn start_apple_provisioning(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::apple_provisioning_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::apple_provisioning_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::apple_provisioning_protocol::invalid()); };
    let value = crate::apple_provisioning_protocol::raw_request(bytes)?;
    let args = crate::apple_provisioning_protocol::start(&value)?;
    state.document.start_apple_provisioning(args)
}
#[tauri::command]
async fn apple_provisioning_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::apple_provisioning_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::apple_provisioning_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::apple_provisioning_protocol::invalid()); };
    let value = crate::apple_provisioning_protocol::raw_request(bytes)?;
    crate::apple_provisioning_protocol::status_request(&value)?;
    state.document.status_apple_provisioning()
}
#[tauri::command]
async fn cancel_apple_provisioning(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::apple_provisioning_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::apple_provisioning_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::apple_provisioning_protocol::invalid()); };
    let value = crate::apple_provisioning_protocol::raw_request(bytes)?;
    let args = crate::apple_provisioning_protocol::cancel(&value)?;
    state.document.cancel_apple_provisioning(args)
}
#[tauri::command]
async fn prepare_local_store_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_preflight_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_preflight_protocol::invalid()); };
    let value = crate::local_store_preflight_protocol::raw_request(bytes)?;
    let args = crate::local_store_preflight_protocol::prepare(&value)?;
    state.document.prepare_local_store_preflight(args)
}
#[tauri::command]
async fn prepare_local_store_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_prepare_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_prepare_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_prepare_protocol::invalid()); };
    let value = crate::local_store_prepare_protocol::raw_request(bytes)?;
    let args = crate::local_store_prepare_protocol::prepare(&value)?;
    state.document.prepare_local_store_prepare(args)
}
#[tauri::command]
async fn prepare_local_store_execute(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_execute_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_execute_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_execute_protocol::invalid()); };
    let value = crate::local_store_execute_protocol::raw_request(bytes)?;
    let args = crate::local_store_execute_protocol::prepare(&value)?;
    state.document.prepare_local_store_execute(args)
}
#[tauri::command]
async fn prepare_local_store_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_reconcile_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_reconcile_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_reconcile_protocol::invalid()); };
    let value = crate::local_store_reconcile_protocol::raw_request(bytes)?;
    let args = crate::local_store_reconcile_protocol::prepare(&value)?;
    state.document.prepare_local_store_reconcile(args)
}
#[tauri::command]
async fn start_local_store_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_preflight_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_preflight_protocol::invalid()); };
    let value = crate::local_store_preflight_protocol::raw_request(bytes)?;
    let args = crate::local_store_preflight_protocol::start(&value)?;
    state.document.start_local_store_preflight(args)
}
#[tauri::command]
async fn start_local_store_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_prepare_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_prepare_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_prepare_protocol::invalid()); };
    let value = crate::local_store_prepare_protocol::raw_request(bytes)?;
    let args = crate::local_store_prepare_protocol::start(&value)?;
    state.document.start_local_store_prepare(args)
}
#[tauri::command]
async fn start_local_store_execute(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_execute_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_execute_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_execute_protocol::invalid()); };
    let value = crate::local_store_execute_protocol::raw_request(bytes)?;
    let args = crate::local_store_execute_protocol::start(&value)?;
    state.document.start_local_store_execute(args)
}
#[tauri::command]
async fn start_local_store_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_reconcile_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_reconcile_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_reconcile_protocol::invalid()); };
    let value = crate::local_store_reconcile_protocol::raw_request(bytes)?;
    let args = crate::local_store_reconcile_protocol::start(&value)?;
    state.document.start_local_store_reconcile(args)
}
#[tauri::command]
async fn local_store_preflight_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_preflight_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_preflight_protocol::invalid()); };
    let value = crate::local_store_preflight_protocol::raw_request(bytes)?;
    crate::local_store_preflight_protocol::status_request(&value)?;
    state.document.local_store_preflight_status()
}
#[tauri::command]
async fn local_store_prepare_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_prepare_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_prepare_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_prepare_protocol::invalid()); };
    let value = crate::local_store_prepare_protocol::raw_request(bytes)?;
    crate::local_store_prepare_protocol::status_request(&value)?;
    state.document.local_store_prepare_status()
}
#[tauri::command]
async fn local_store_execute_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_execute_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_execute_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_execute_protocol::invalid()); };
    let value = crate::local_store_execute_protocol::raw_request(bytes)?;
    crate::local_store_execute_protocol::status_request(&value)?;
    state.document.local_store_execute_status()
}
#[tauri::command]
async fn local_store_reconcile_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_reconcile_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_reconcile_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_reconcile_protocol::invalid()); };
    let value = crate::local_store_reconcile_protocol::raw_request(bytes)?;
    crate::local_store_reconcile_protocol::status_request(&value)?;
    state.document.local_store_reconcile_status()
}
#[tauri::command]
async fn cancel_local_store_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_preflight_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_preflight_protocol::invalid()); };
    let value = crate::local_store_preflight_protocol::raw_request(bytes)?;
    let args = crate::local_store_preflight_protocol::cancel(&value)?;
    state.document.cancel_local_store_preflight(args)
}
#[tauri::command]
async fn cancel_local_store_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_prepare_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_prepare_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_prepare_protocol::invalid()); };
    let value = crate::local_store_prepare_protocol::raw_request(bytes)?;
    let args = crate::local_store_prepare_protocol::cancel(&value)?;
    state.document.cancel_local_store_prepare(args)
}
#[tauri::command]
async fn cancel_local_store_execute(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_execute_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_execute_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_execute_protocol::invalid()); };
    let value = crate::local_store_execute_protocol::raw_request(bytes)?;
    let args = crate::local_store_execute_protocol::cancel(&value)?;
    state.document.cancel_local_store_execute(args)
}
#[tauri::command]
async fn cancel_local_store_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::local_store_reconcile_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::local_store_reconcile_protocol::invalid())?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(crate::local_store_reconcile_protocol::invalid()); };
    let value = crate::local_store_reconcile_protocol::raw_request(bytes)?;
    let args = crate::local_store_reconcile_protocol::cancel(&value)?;
    state.document.cancel_local_store_reconcile(args)
}
#[tauri::command]
async fn prepare_offline_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::offline_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::offline_preflight_protocol::invalid())?;
    let value = preflight_request_body(request.body())?;
    let args = crate::offline_preflight_protocol::prepare(&value)?;
    installed_command_request!(state, OfflinePrepare, &value);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_prepare_request(&value); }
    let result = state.document.prepare_offline_preflight(args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_offline_result(&result, Some("prepare")); }
    installed_command_result!(state, OfflinePrepare, &result);
    result
}
#[tauri::command]
async fn start_offline_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::offline_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::offline_preflight_protocol::invalid())?;
    let value = preflight_request_body(request.body())?;
    let args = crate::offline_preflight_protocol::start(&value)?;
    installed_command_request!(state, OfflineStart, &value);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_start_request(&value); }
    let result = state.document.start_offline_preflight(args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_offline_result(&result, Some("start")); }
    installed_command_result!(state, OfflineStart, &result);
    result
}
#[tauri::command]
async fn offline_preflight_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::offline_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::offline_preflight_protocol::invalid())?;
    let value = preflight_request_body(request.body())?;
    crate::offline_preflight_protocol::status_request(&value)?;
    let result = state.document.offline_preflight_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_offline_result(&result, None); }
    result
}
#[tauri::command]
async fn cancel_offline_preflight(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::offline_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::offline_preflight_protocol::invalid())?;
    let value = preflight_request_body(request.body())?;
    let args = crate::offline_preflight_protocol::cancel(&value)?;
    installed_command_request!(state, OfflineCancel, &value);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))]
    if let Some(q) = &state.observation { q.checks_cancel_request(); }
    let result = state.document.cancel_offline_preflight(args);
    installed_command_result!(state, OfflineCancel, &result);
    result
}
#[tauri::command]
async fn prepare_tool_acquisition(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::tool_acquisition_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::tool_acquisition_protocol::invalid())?;
    let value = tool_acquisition_request_body(request.body())?;
    let args = crate::tool_acquisition_protocol::prepare(&value)?;
    state.document.prepare_tool_acquisition(args)
}
#[tauri::command]
async fn start_tool_acquisition(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::tool_acquisition_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::tool_acquisition_protocol::invalid())?;
    let value = tool_acquisition_request_body(request.body())?;
    let args = crate::tool_acquisition_protocol::start(&value)?;
    state.document.start_tool_acquisition(args)
}
#[tauri::command]
async fn tool_acquisition_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::tool_acquisition_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::tool_acquisition_protocol::invalid())?;
    let value = tool_acquisition_request_body(request.body())?;
    crate::tool_acquisition_protocol::status_request(&value)?;
    state.document.tool_acquisition_status()
}
#[tauri::command]
async fn cancel_tool_acquisition(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::tool_acquisition_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::tool_acquisition_protocol::invalid())?;
    let value = tool_acquisition_request_body(request.body())?;
    let args = crate::tool_acquisition_protocol::cancel(&value)?;
    state.document.cancel_tool_acquisition(args)
}
#[tauri::command]
async fn prepare_android_build(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_build_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_build_protocol::invalid())?;
    let value = android_build_request_body(request.body())?;
    let args = crate::android_build_protocol::prepare(&value)?;
    installed_command_request!(state, AndroidPrepare, &value);
    let result = state.document.prepare_android_build(args);
    installed_command_result!(state, AndroidPrepare, &result);
    result
}
#[tauri::command]
async fn start_android_build(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_build_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_build_protocol::invalid())?;
    let value = android_build_request_body(request.body())?;
    let args = crate::android_build_protocol::start(&value)?;
    installed_command_request!(state, AndroidStart, &value);
    let result = state.document.start_android_build(args);
    installed_command_result!(state, AndroidStart, &result);
    result
}
#[tauri::command]
async fn android_build_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_build_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_build_protocol::invalid())?;
    let value = android_build_request_body(request.body())?;
    crate::android_build_protocol::status_request(&value)?;
    state.document.android_build_status()
}
#[tauri::command]
async fn cancel_android_build(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_build_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_build_protocol::invalid())?;
    let value = android_build_request_body(request.body())?;
    let args = crate::android_build_protocol::cancel(&value)?;
    installed_command_request!(state, AndroidCancel, &value);
    let result = state.document.cancel_android_build(args);
    installed_command_result!(state, AndroidCancel, &result);
    result
}
#[tauri::command]
async fn android_tool_sources_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_tool_sources::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_tool_sources::invalid())?;
    crate::android_tool_sources::parse_empty(android_sources_request_body(request.body())?)?;
    state.document.android_tool_sources_status()
}
#[tauri::command]
async fn choose_android_tool_source(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_tool_sources::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_tool_sources::invalid())?;
    let input = crate::android_tool_sources::Choose::parse(android_sources_request_body(request.body())?)?;
    state.document.choose_android_tool_source(app, input)
}
#[tauri::command]
async fn cancel_android_tool_source(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_tool_sources::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_tool_sources::invalid())?;
    let input = crate::android_tool_sources::Cancel::parse(android_sources_request_body(request.body())?)?;
    state.document.cancel_android_tool_source(input)
}
#[tauri::command]
async fn android_tool_registration_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_registration_app_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_registration_app_protocol::invalid())?;
    crate::android_registration_app_protocol::status_request(android_registration_request_body(request.body())?)?;
    state.document.android_tool_registration_status()
}
#[tauri::command]
async fn inspect_android_tool_sources(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_registration_app_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_registration_app_protocol::invalid())?;
    let input = crate::android_registration_app_protocol::Inspect::parse(android_registration_request_body(request.body())?)?;
    state.document.inspect_android_tool_sources(input)
}
#[tauri::command]
async fn register_android_tool_sources(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_registration_app_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_registration_app_protocol::invalid())?;
    let input = crate::android_registration_app_protocol::Register::parse(android_registration_request_body(request.body())?)?;
    state.document.register_android_tool_sources(input)
}
#[tauri::command]
async fn cancel_android_tool_registration(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_registration_app_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_registration_app_protocol::invalid())?;
    let input = crate::android_registration_app_protocol::Cancel::parse(android_registration_request_body(request.body())?)?;
    state.document.cancel_android_tool_registration(input)
}
#[tauri::command]
async fn android_tool_service_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::android_registration_app_protocol::ServiceStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    crate::android_registration_app_protocol::status_request(android_registration_request_body(request.body())?).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    state.document.android_tool_service_status()
}
#[tauri::command]
async fn check_android_tool_service(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::android_registration_app_protocol::ServiceStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    let input=crate::android_registration_app_protocol::ServiceRequest::check(android_registration_request_body(request.body())?)?;
    state.document.android_tool_service_action(input)
}
#[tauri::command]
async fn request_android_tool_service_registration(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::android_registration_app_protocol::ServiceStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    let input=crate::android_registration_app_protocol::ServiceRequest::request_registration(android_registration_request_body(request.body())?)?;
    state.document.android_tool_service_action(input)
}
#[tauri::command]
async fn open_android_tool_service_approval_settings(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::android_registration_app_protocol::ServiceStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    let input=crate::android_registration_app_protocol::ServiceRequest::open_approval_settings(android_registration_request_body(request.body())?)?;
    state.document.android_tool_service_action(input)
}
#[tauri::command]
async fn cancel_android_tool_service(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::android_registration_app_protocol::ServiceStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_|crate::android_registration_app_protocol::service_invalid())?;
    let input=crate::android_registration_app_protocol::ServiceCancel::parse(android_registration_request_body(request.body())?)?;
    state.document.cancel_android_tool_service(input)
}
#[tauri::command]
async fn android_toolchain_catalog_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_toolchain_catalog::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_toolchain_catalog::invalid())?;
    crate::android_toolchain_catalog::parse_empty(android_catalog_request_body(request.body())?)?;
    state.document.android_toolchain_catalog_status()
}
#[tauri::command]
async fn refresh_android_toolchain_catalog(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_toolchain_catalog::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_toolchain_catalog::invalid())?;
    crate::android_toolchain_catalog::parse_empty(android_catalog_request_body(request.body())?)?;
    state.document.refresh_android_toolchain_catalog()
}
#[tauri::command]
async fn recover_android_toolchain(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_toolchain_catalog::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_toolchain_catalog::invalid())?;
    let input=crate::android_toolchain_catalog::Recover::parse(android_catalog_request_body(request.body())?)?;
    state.document.recover_android_toolchain(input)
}
#[tauri::command]
async fn select_android_toolchain(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_toolchain_catalog::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_toolchain_catalog::invalid())?;
    let input=crate::android_toolchain_catalog::Select::parse(android_catalog_request_body(request.body())?)?;
    state.document.select_android_toolchain(input)
}
#[tauri::command]
async fn cancel_android_toolchain_catalog(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::android_toolchain_catalog::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::android_toolchain_catalog::invalid())?;
    let input=crate::android_toolchain_catalog::Cancel::parse(android_catalog_request_body(request.body())?)?;
    state.document.cancel_android_toolchain_catalog(input)
}
#[tauri::command]
async fn prepare_project_recovery(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_recovery_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::project_recovery_protocol::invalid())?;
    let value = project_recovery_request_body(request.body())?;
    let args = crate::project_recovery_protocol::prepare(&value)?;
    installed_recovery_request!(state, Prepare, &value);
    let result = state.document.prepare_project_recovery(args);
    installed_recovery_result!(state, Prepare, &result);
    result
}
#[tauri::command]
async fn start_project_recovery(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_recovery_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::project_recovery_protocol::invalid())?;
    let value = project_recovery_request_body(request.body())?;
    let args = crate::project_recovery_protocol::start(&value)?;
    installed_recovery_request!(state, Start, &value);
    let result = state.document.start_project_recovery(args);
    installed_recovery_result!(state, Start, &result);
    result
}
#[tauri::command]
async fn project_recovery_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_recovery_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::project_recovery_protocol::invalid())?;
    let value = project_recovery_request_body(request.body())?;
    crate::project_recovery_protocol::status_request(&value)?;
    installed_recovery_request!(state, Status, &value);
    let result = state.document.project_recovery_status();
    installed_recovery_result!(state, Status, &result);
    result
}
#[tauri::command]
async fn cancel_project_recovery(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_recovery_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::project_recovery_protocol::invalid())?;
    let value = project_recovery_request_body(request.body())?;
    let args = crate::project_recovery_protocol::cancel(&value)?;
    installed_recovery_request!(state, Cancel, &value);
    let result = state.document.cancel_project_recovery(args);
    installed_recovery_result!(state, Cancel, &result);
    result
}
#[tauri::command]
async fn prepare_ios_archive(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::ios_archive_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::ios_archive_protocol::invalid())?;
    let value = ios_archive_request_body(request.body())?;
    let args = crate::ios_archive_protocol::prepare(&value)?;
    installed_ios_request!(state, Prepare, &value);
    let result = state.document.prepare_ios_archive(args);
    installed_ios_result!(state, Prepare, &result);
    result
}
#[tauri::command]
async fn start_ios_archive(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::ios_archive_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::ios_archive_protocol::invalid())?;
    let value = ios_archive_request_body(request.body())?;
    let args = crate::ios_archive_protocol::start(&value)?;
    installed_ios_request!(state, Start, &value);
    let result = state.document.start_ios_archive(args);
    installed_ios_result!(state, Start, &result);
    result
}
#[tauri::command]
async fn ios_archive_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::ios_archive_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::ios_archive_protocol::invalid())?;
    let value = ios_archive_request_body(request.body())?;
    crate::ios_archive_protocol::status_request(&value)?;
    installed_ios_request!(state, Status, &value);
    let result = state.document.ios_archive_status();
    installed_ios_result!(state, Status, &result);
    result
}
#[tauri::command]
async fn cancel_ios_archive(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::ios_archive_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::ios_archive_protocol::invalid())?;
    let value = ios_archive_request_body(request.body())?;
    let args = crate::ios_archive_protocol::cancel(&value)?;
    installed_ios_request!(state, Cancel, &value);
    let result = state.document.cancel_ios_archive(args);
    installed_ios_result!(state, Cancel, &result);
    result
}
#[tauri::command]
async fn artifact_inspection_pick(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    let args = crate::artifact_inspection_protocol::pick(&value)?;
    state.document.artifact_inspection_pick(app, args)
}
#[tauri::command]
async fn artifact_inspection_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    let args = crate::artifact_inspection_protocol::prepare(&value)?;
    state.document.artifact_inspection_prepare(args)
}
#[tauri::command]
async fn artifact_inspection_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    let args = crate::artifact_inspection_protocol::start(&value)?;
    state.document.artifact_inspection_start(args)
}
#[tauri::command]
async fn artifact_inspection_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    let args = crate::artifact_inspection_protocol::cancel(&value)?;
    state.document.artifact_inspection_cancel(args)
}
#[tauri::command]
async fn artifact_inspection_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    crate::artifact_inspection_protocol::status_request(&value)?;
    state.document.artifact_inspection_status()
}
#[tauri::command]
async fn artifact_inspection_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::artifact_inspection_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(|_| crate::artifact_inspection_protocol::invalid())?;
    let value = artifact_inspection_request_body(request.body())?;
    let args = crate::artifact_inspection_protocol::discard(&value)?;
    state.document.artifact_inspection_discard(args)
}
#[tauri::command]
async fn artifact_evidence_choose(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::candidate_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?; crate::candidate_evidence_protocol::empty_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.unexpected(); } // Legacy IPC is not the lifecycle witness.
    let result = state.document.artifact_evidence_choose(app);
    result
}
#[tauri::command]
async fn artifact_evidence_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::candidate_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?; crate::candidate_evidence_protocol::empty_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.unexpected(); }
    let result = state.document.artifact_evidence_status();
    result
}
#[tauri::command]
async fn artifact_evidence_observe(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::candidate_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?; let args = crate::candidate_evidence_protocol::observe_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.unexpected(); }
    let result = state.document.artifact_evidence_observe(args);
    result
}
#[tauri::command]
async fn artifact_evidence_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::candidate_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let args = crate::candidate_evidence_protocol::cancel_request(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.unexpected(); } // Wrong-family probes use native owner endpoints, not injected IPC.
    state.document.artifact_evidence_cancel(args)
}
#[tauri::command]
async fn release_evidence_choose(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::lifecycle_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?;
    let args = crate::lifecycle_evidence_protocol::choose_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_choose_request(body); }
    let result = state.document.release_evidence_choose(app, args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_choose_result(&result); }
    result
}
#[tauri::command]
async fn release_evidence_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::lifecycle_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?; crate::lifecycle_evidence_protocol::empty_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_status_request(body); }
    let result = state.document.release_evidence_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_status_result(&result); }
    result
}
#[tauri::command]
async fn release_evidence_observe(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::lifecycle_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?;
    let args = crate::lifecycle_evidence_protocol::observe_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_observe_request(body); }
    let result = state.document.release_evidence_observe(args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_observe_result(&result); }
    result
}
#[tauri::command]
async fn release_evidence_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::lifecycle_evidence_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?; let body = request_body(&request)?;
    let args = crate::lifecycle_evidence_protocol::cancel_request(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_cancel_request(body); }
    let result = state.document.release_evidence_cancel(args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.lifecycle_evidence_cancel_result(&result); }
    result
}
#[tauri::command(rename_all = "camelCase")]
async fn project_snapshot(project_id: String, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    let observed_project = {
        if let Some(q) = &state.observation { q.snapshot_request(&project_id); }
        project_id.clone()
    };
    let result = state.bridge.project_snapshot(&state.document, project_id).await;
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.snapshot(&observed_project, &result); }
    result
}
struct ShellAscDashboardOwner {
    bridge: Arc<DesktopBridge>,
    document: DocumentBinding,
    app_local_data_dir: Option<std::path::PathBuf>,
}

impl crate::asc_dashboard::Owner for ShellAscDashboardOwner {
    fn material(&self) -> Result<crate::asc_dashboard::Material, BridgeError> {
        // Refuse an unsupported profile before borrowing any selected key.
        crate::runtime::RuntimeConfig::installed_store_dashboard_root()
            .ok_or_else(crate::asc_dashboard::unavailable)?;
        self.document.asc_dashboard_material()
    }

    fn runtime(&self) -> Result<crate::asc_dashboard::SealedRuntime, BridgeError> {
        self.bridge.asc_dashboard_runtime()
    }

    fn store_uploads_enabled(&self) -> bool {
        self.app_local_data_dir
            .as_deref()
            .and_then(|dir| crate::capability_preferences::Capability::StoreUploads.enabled(dir).ok())
            .unwrap_or(false)
    }
}

#[tauri::command]
async fn play_dashboard(webview: Webview, request: Value, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let input = crate::play_dashboard::Request::parse(&request)?;
    if input.action == crate::play_dashboard::Action::SubmitReply {
        let root = preferences_root(&webview)?;
        if !crate::capability_preferences::Capability::StoreUploads.enabled(&root).unwrap_or(false) {
            return Err(BridgeError::new("capability_disabled", "This action is restricted in Settings."));
        }
    }
    let bridge = state.bridge.clone();
    let document = state.document.clone();
    // The guard is held across the blocking child lifetime so two dashboard
    // calls cannot open/clean temporary edits against the same account.
    let guard = bridge.play_dashboard_guard()?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = guard;
        let mut approval = std::mem::take(&mut *guard);
        // A failed new prepare/read also retires the previous draft.
        if input.action != Action::SubmitReply { approval.clear(); }
        let runtime = bridge.play_dashboard_runtime()?;
        use crate::play_dashboard::{Action, AuthMode};
        let prepare = input.action == Action::PrepareReply;
        let (account, material) = match input.auth_mode() {
            AuthMode::Vault => document.play_dashboard_service_account(input.package_name(), prepare)?,
            AuthMode::Adc => {
                let bytes = crate::play_dashboard::adc_material()?.ok_or_else(crate::play_dashboard::unavailable)?;
                (crate::dashboard_boundary::fingerprint(&[bytes.as_slice()]), if prepare { None } else { Some(bytes) })
            }
        };
        let result = crate::play_dashboard::execute(&runtime, &input, material, account, &mut approval)?;
        *guard = approval;
        Ok(result)
    }).await.map_err(|_| BridgeError::protocol())?
}

#[tauri::command]
async fn validate_config(draft: Value, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.unexpected(); }
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.validate_request(&draft); }
    let result = state.bridge.validate_config(&state.document, draft).await;
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.validation(&result); }
    result
}
#[tauri::command]
async fn suggest_config(hints: Value, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.suggest_request(&hints); }
    let result = state.bridge.suggest_config(&state.document, hints).await;
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.suggestion(&result); }
    result
}
#[tauri::command]
async fn preview_config(base: Value, draft: Value, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.preview_request(&base,&draft); }
    let result = state.bridge.preview_config(&state.document, base, draft).await;
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.preview_result(&result); }
    result
}
#[tauri::command]
async fn propose_github_setup(request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let body = request_body(&request)?;
    let input = crate::github_commands::proposal(body)?;
    not_closing(&state)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.github_request(body); }
    let result = state.bridge.propose_github_setup(&state.document, input).await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.github_proposal(&result); }
    result
}

fn edit_window(webview: &Webview) -> Result<&str, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    Ok(webview.label())
}
fn project_identity_request_bytes<'a>(request: &'a tauri::ipc::Request<'_>) -> Result<&'a [u8], BridgeError> {
    // Tauri Json has already discarded duplicate-key evidence. No fallback.
    match request.body() {
        tauri::ipc::InvokeBody::Raw(bytes) if bytes.len() <= crate::project_identity_edit_protocol::REQUEST_LIMIT => Ok(bytes),
        _ => Err(BridgeError::invalid()),
    }
}
fn request_body<'a>(request: &'a tauri::ipc::Request<'_>) -> Result<&'a Value, BridgeError> {
    match request.body() {
        tauri::ipc::InvokeBody::Json(value) => Ok(value),
        tauri::ipc::InvokeBody::Raw(_) => Err(BridgeError::invalid()),
    }
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn version_edit_agent_request_body(body:&tauri::ipc::InvokeBody)->Result<Value,BridgeError>{
    match body {
        tauri::ipc::InvokeBody::Raw(bytes)=>crate::asset_session::agent_version_edit::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_)=>Err(BridgeError::invalid()),
    }
}
fn artifact_inspection_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        tauri::ipc::InvokeBody::Raw(bytes) => crate::artifact_inspection_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::artifact_inspection_protocol::invalid()),
    }
}
fn preflight_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        // Original length and duplicate-aware parsing precede all DTO copying.
        tauri::ipc::InvokeBody::Raw(bytes) => crate::offline_preflight_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::offline_preflight_protocol::invalid()),
    }
}
fn tool_acquisition_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        // The original 8192-byte limit and duplicate-aware parser run before
        // any DTO. Tauri Json has already lost evidence and is not a fallback.
        tauri::ipc::InvokeBody::Raw(bytes) => crate::tool_acquisition_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::tool_acquisition_protocol::invalid()),
    }
}
fn android_build_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        // Preserve the original IPC byte limit and duplicate keys; a Tauri
        // Json value has already lost that evidence and is not admitted here.
        tauri::ipc::InvokeBody::Raw(bytes) => crate::android_build_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::android_build_protocol::invalid()),
    }
}
fn android_sources_request_body(body: &tauri::ipc::InvokeBody) -> Result<&[u8], BridgeError> {
    match body {
        tauri::ipc::InvokeBody::Raw(bytes) if bytes.len() <= crate::android_tool_sources::REQUEST_LIMIT => Ok(bytes),
        _ => Err(crate::android_tool_sources::invalid()),
    }
}
fn android_registration_request_body(body: &tauri::ipc::InvokeBody) -> Result<&[u8], BridgeError> {
    match body {
        // Raw bytes preserve duplicate-key evidence and the native request cap.
        tauri::ipc::InvokeBody::Raw(bytes) if bytes.len() <= crate::android_registration_app_protocol::REQUEST_LIMIT => Ok(bytes),
        _ => Err(crate::android_registration_app_protocol::invalid()),
    }
}
fn android_catalog_request_body(body: &tauri::ipc::InvokeBody) -> Result<&[u8], BridgeError> {
    match body {
        // Native duplicate-key and original-byte bounds precede DTO copying.
        tauri::ipc::InvokeBody::Raw(bytes) if bytes.len() <= crate::android_toolchain_catalog::REQUEST_LIMIT => Ok(bytes),
        _ => Err(crate::android_toolchain_catalog::invalid()),
    }
}
fn project_recovery_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        // Preserve the original IPC byte limit and duplicate keys; a Tauri
        // Json value has already lost that evidence and is not admitted here.
        tauri::ipc::InvokeBody::Raw(bytes) => crate::project_recovery_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::project_recovery_protocol::invalid()),
    }
}
fn ios_archive_request_body(body: &tauri::ipc::InvokeBody) -> Result<Value, BridgeError> {
    match body {
        // Preserve the original IPC byte limit and duplicate keys; a Tauri
        // Json value has already lost that evidence and is not admitted here.
        tauri::ipc::InvokeBody::Raw(bytes) => crate::ios_archive_protocol::raw_request(bytes),
        tauri::ipc::InvokeBody::Json(_) => Err(crate::ios_archive_protocol::invalid()),
    }
}
#[cfg(test)]
#[path = "offline_preflight_shell_tests.rs"]
mod offline_preflight_shell_tests;
#[cfg(test)]
#[path = "android_build_shell_tests.rs"]
mod android_build_shell_tests;

#[cfg(test)]
mod tool_acquisition_shell_tests {
    use super::tool_acquisition_request_body;
    use tauri::ipc::InvokeBody;

    // Original InvokeBody DATA only: no window, native owner or dispatch.
    #[test]
    fn raw_tool_commands_refuse_json_and_preserve_original_limits() {
        assert!(tool_acquisition_request_body(&InvokeBody::Json(serde_json::json!({}))).is_err());
        assert!(tool_acquisition_request_body(&InvokeBody::Raw(b"{}".to_vec())).is_ok());
        for raw in [b"".as_slice(), b"{\"a\":1,\"a\":2}", b"{\"a\":{\"b\":1,\"b\":2}}", b"{}{}", b"{\"a\":1e0}"] {
            assert!(tool_acquisition_request_body(&InvokeBody::Raw(raw.to_vec())).is_err());
        }
        assert_eq!(crate::tool_acquisition_protocol::IPC_LIMIT, 8192);
        let mut boundary = vec![b' '; crate::tool_acquisition_protocol::IPC_LIMIT - 2];
        boundary.extend_from_slice(b"{}");
        assert!(tool_acquisition_request_body(&InvokeBody::Raw(boundary.clone())).is_ok());
        boundary.push(b' ');
        assert!(tool_acquisition_request_body(&InvokeBody::Raw(boundary)).is_err());
    }
}

#[cfg(test)]
mod relay_dedup_shell_tests {
    use super::{parse_window_theme, serialized_status_changed};
    use crate::edit_protocol::{Capability, ConfigEditStatus, EditAvailability};
    use crate::error::BridgeError;
    use crate::github_workflow_edit_protocol::{WorkflowEditStatus, DOMAIN};

    #[test]
    fn window_theme_parser_is_closed_to_light_dark_and_system() {
        assert_eq!(parse_window_theme("light"), Ok(Some(tauri::Theme::Light)));
        assert_eq!(parse_window_theme("dark"), Ok(Some(tauri::Theme::Dark)));
        assert_eq!(parse_window_theme("system"), Ok(None));
        for rejected in ["", "auto", "Dark", "Light", " high-contrast"] {
            assert_eq!(
                parse_window_theme(rejected),
                Err(BridgeError::new("invalid_request", "Unsupported window theme.")),
            );
        }
    }

    #[test]
    fn edit_and_workflow_status_relay_suppresses_idle_duplicates_and_emits_changes() {
        let capability = Capability { available: true, reason: EditAvailability::Available };
        let mut config_sent = None;
        let mut config = ConfigEditStatus {
            schema_version: 1,
            window_generation: "00000000000000000000000000000001".into(),
            status_revision: 0,
            capability: capability.clone(),
            active: None,
            last_terminal: None,
        };
        assert!(serialized_status_changed(&mut config_sent, &config));
        assert!(!serialized_status_changed(&mut config_sent, &config));
        config.status_revision = 1;
        assert!(serialized_status_changed(&mut config_sent, &config));
        assert!(!serialized_status_changed(&mut config_sent, &config));

        let mut workflow_sent = None;
        let mut workflow = WorkflowEditStatus {
            schema_version: 1,
            domain: DOMAIN,
            window_generation: "00000000000000000000000000000001".into(),
            status_revision: 0,
            capability,
            active: None,
            last_terminal: None,
        };
        assert!(serialized_status_changed(&mut workflow_sent, &workflow));
        assert!(!serialized_status_changed(&mut workflow_sent, &workflow));
        workflow.status_revision = 2;
        assert!(serialized_status_changed(&mut workflow_sent, &workflow));
        assert!(!serialized_status_changed(&mut workflow_sent, &workflow));

        let mut countdown_sent = None;
        assert!(serialized_status_changed(&mut countdown_sent, &serde_json::json!({ "reviewRemainingMs": 5000 })));
        assert!(serialized_status_changed(&mut countdown_sent, &serde_json::json!({ "reviewRemainingMs": 4900 })));
        assert!(!serialized_status_changed(&mut countdown_sent, &serde_json::json!({ "reviewRemainingMs": 4900 })));
    }
}
fn not_closing(state: &ShellState) -> Result<(), BridgeError> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    { return state.document.not_quitting(); }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
    if state.closing.load(Ordering::SeqCst) {
        return Err(BridgeError::new("quit_pending", "Finish or cancel the quit confirmation before starting another action."));
    }
    state.bridge.preflight.ensure_idle()?;
    state.bridge.android_build.ensure_idle()?;
    state.bridge.tool_acquisition.ensure_idle()?;
    state.bridge.project_recovery.ensure_idle()?;
    state.bridge.ios_archive.ensure_idle()?;
    Ok(())
    }
}

// Async Tauri entrypoints enter the application runtime, but admission itself
// is synchronous. No invoke future owns the registered operation's lifetime.
// No renderer-receipt acknowledgment is claimed or required.
#[tauri::command]
async fn open_config_edit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ConfigEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = match edit_commands::configuration_open(request_body(&request)?)? {
        edit_commands::ConfigurationOpen::Agent(args)=>{
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            return state.document.agent_configuration_command(window,args.origin,crate::service_configuration_requests::Kind::Read);
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {let _=args;return Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."));}
        },
        edit_commands::ConfigurationOpen::Edit(args) => args,
        edit_commands::ConfigurationOpen::Recover(args) => return state.bridge.open_configuration_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.open_request(&args.project_id); }
    // The same real document gate checks quit and retires saved consent/STOP
    // before checking idle. An outer idle-only gate would skip retirement.
    let result = state.document.configuration_edit_admit_published(|bridge, publisher| bridge.open_config_edit_published(publisher, window, args.project_id));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.open_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn prepare_config_edit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ConfigEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = match edit_commands::configuration_prepare(request_body(&request)?)? {
        edit_commands::ConfigurationPrepare::Agent(args)=>{
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            return state.document.agent_configuration_command(window,args.origin,crate::service_configuration_requests::Kind::Prepare);
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {let _=args;return Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."));}
        },
        edit_commands::ConfigurationPrepare::Edit(args) => args,
        edit_commands::ConfigurationPrepare::Recover(args) => return state.bridge.prepare_configuration_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.prepare_request(&args); }
    let result = state.document.configuration_edit_admit_published(|bridge, publisher| bridge.edits.prepare_published(publisher, window, args));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.prepare_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn apply_config_edit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ConfigEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = match edit_commands::configuration_apply(request_body(&request)?)? {
        edit_commands::ConfigurationApply::Agent(args)=>{
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            return state.document.agent_configuration_command(window,args.origin,crate::service_configuration_requests::Kind::Apply);
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {let _=args;return Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."));}
        },
        edit_commands::ConfigurationApply::Edit(args) => args,
        edit_commands::ConfigurationApply::Recover(args) => return state.bridge.apply_configuration_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.apply_request(&args.session_id, &args.plan_token); }
    let result = state.document.configuration_edit_admit_published(|bridge, publisher| bridge.edits.apply_published(publisher, window, &args.session_id, &args.plan_token));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.apply_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn close_config_edit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ConfigEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation {
        if state.bridge.edits.normal_configuration_session(window, &args.session_id) { q.close_request(); }
    }
    // The original document may stop during quit. Document loss already sends
    // STOP from native lifecycle handling; later renderers have status only.
    state.bridge.edits.close(window, &args.session_id)
}
#[tauri::command]
async fn config_edit_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ConfigEditStatus, BridgeError> {
    fixture_command!(state, EditStatus, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let result = async {
        edit_window(&webview)?;
        edit_commands::status(request_body(&request)?)?;
        state.bridge.edits.status()
    }.await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let (Some(q), Ok(status)) = (&state.observation, &result) {
        if status.active.iter().chain(status.last_terminal.iter()).all(|projection| projection.recovery.is_none()) {
            q.edit_status(status, &state.bridge.edits);
        }
    }
    fixture_result!(observed, edit, &result);
    result
}

#[tauri::command]
async fn project_initialization_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_initialization_edit_protocol::InitializationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_initialization::raw_request(bytes,crate::service_initialization_requests::Kind::Open)?;
        drop(request); // release original RAW bytes/tree before Session/reader install
        return state.document.agent_initialization_command(window,q,input);
    }
    let args = edit_commands::initialization_open(request_body(&request)?)?;
    state.bridge.open_project_initialization(&state.document, window, args)
}
#[tauri::command]
async fn project_initialization_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_initialization_edit_protocol::InitializationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_initialization::raw_request(bytes,crate::service_initialization_requests::Kind::Prepare)?;
        drop(request); // release original RAW bytes/tree before Session/reader install
        return state.document.agent_initialization_command(window,q,input);
    }
    let args = edit_commands::initialization_prepare(request_body(&request)?)?;
    state.bridge.prepare_project_initialization(&state.document, window, args)
}
#[tauri::command]
async fn project_initialization_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_initialization_edit_protocol::InitializationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_initialization::raw_request(bytes,crate::service_initialization_requests::Kind::Apply)?;
        drop(request); // release original RAW bytes/tree before Session/reader install
        return state.document.agent_initialization_command(window,q,input);
    }
    let args = edit_commands::initialization_apply(request_body(&request)?)?;
    state.bridge.apply_project_initialization(&state.document, window, args)
}
#[tauri::command]
async fn project_initialization_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_initialization_edit_protocol::InitializationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    state.bridge.edits.close_initialization(window, &args.session_id)
}
#[tauri::command]
async fn project_initialization_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_initialization_edit_protocol::InitializationStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    state.bridge.edits.initialization_status()
}

#[tauri::command]
async fn github_workflow_edit_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<WorkflowEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_workflow_edit::raw_request(bytes,crate::service_workflow_edit_requests::Kind::Open)?;
        drop(request); // Original bounded RAW graph ends before the native step.
        return state.document.agent_workflow_edit_command(window,q,input);
    }
    let args = edit_commands::workflow_open(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_open_request(args.project_id()); }
    let result = match args {
        edit_commands::WorkflowOpen::Edit(args) => state.bridge.open_workflow_edit(&state.document, window, args.project_id),
        edit_commands::WorkflowOpen::Recover(args) => state.bridge.open_workflow_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_open_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn github_workflow_edit_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<WorkflowEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_workflow_edit::raw_request(bytes,crate::service_workflow_edit_requests::Kind::Prepare)?;
        drop(request); // Original bounded RAW graph ends before the native step.
        return state.document.agent_workflow_edit_command(window,q,input);
    }
    let args = edit_commands::workflow_prepare_request(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let (Some(q), edit_commands::WorkflowPrepare::Edit(args)) = (&state.observation, &args) { q.workflow_prepare_request(args); }
    let result = match args {
        edit_commands::WorkflowPrepare::Edit(args) => state.bridge.prepare_workflow_edit(&state.document, window, args),
        edit_commands::WorkflowPrepare::Recover(args) => state.bridge.prepare_workflow_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_prepare_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn github_workflow_edit_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<WorkflowEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let (q,input)=crate::asset_session::agent_workflow_edit::raw_request(bytes,crate::service_workflow_edit_requests::Kind::Apply)?;
        drop(request); // Original bounded RAW graph ends before the native step.
        return state.document.agent_workflow_edit_command(window,q,input);
    }
    let args = edit_commands::workflow_apply(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_apply_request(args.session_id(), args.plan_token()); }
    let result = match args {
        edit_commands::WorkflowApply::Edit(args) => state.bridge.apply_workflow_edit(&state.document, window, &args.session_id, &args.plan_token),
        edit_commands::WorkflowApply::Recover(args) => state.bridge.apply_workflow_recovery(&state.document, window, args),
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_apply_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn github_workflow_edit_close(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<WorkflowEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.workflow_close_request(); }
    // STOP remains available to the original document during quit; loss has
    // already stopped this same owner. No new root lookup/claim is involved.
    state.bridge.edits.close_workflow(window, &args.session_id)
}
#[tauri::command]
async fn github_workflow_edit_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<WorkflowEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    let result = state.bridge.edits.workflow_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let (Some(q), Ok(status)) = (&state.observation, &result) { q.workflow_status(status, &state.bridge.edits); }
    result
}

#[tauri::command]
async fn release_version_observe(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::release_version_protocol::Observation, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview).map_err(crate::release_version_protocol::public_error)?;
    let body = request_body(&request).map_err(crate::release_version_protocol::public_error)?;
    let args = crate::release_version_protocol::request(body)?;
    not_closing(&state).map_err(crate::release_version_protocol::public_error)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { #[cfg(target_os="linux")] q.release_version_request(body);
        #[cfg(target_os="macos")] if q.local_case(){q.local_release_version_request(body);}else{q.release_version_request(body);} }
    let result = state.bridge.observe_release_version(&state.document, args).await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { #[cfg(target_os="linux")] q.release_version(&result);
        #[cfg(target_os="macos")] if q.local_case(){q.local_release_version(&result);}else{q.release_version(&result);} }
    result
}
#[tauri::command]
async fn metadata_text_observe(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<metadata_text_wire::Observation, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let _window=edit_window(&webview)?;
    let body = request_body(&request)?;
    if request_body(&request)?.get("intent").and_then(Value::as_str)==Some("agent-metadata-text"){
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {let args=metadata_text_commands::agent(request_body(&request)?)?;return state.document.agent_metadata_text_read(_window,args.origin).await;}
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."));
    }
    let args = metadata_text_commands::open(body)?;
    not_closing(&state)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_request(body); }
    let result = state.bridge.observe_metadata_text(&state.document, args).await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_observation(&result); }
    result
}
#[tauri::command]
async fn metadata_text_validate(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<metadata_text_wire::ValidationResult, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let body = request_body(&request)?;
    let args = metadata_text_commands::validate(body)?;
    not_closing(&state)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_validation_request(body); }
    let result = state.bridge.validate_metadata_text(&state.document, args).await;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_validation(&result); }
    result
}
#[tauri::command]
async fn metadata_text_edit_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataTextEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    if request_body(&request)?.get("intent").and_then(Value::as_str)==Some("agent-metadata-text"){
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {let args=metadata_text_commands::agent(request_body(&request)?)?;return state.document.agent_metadata_text_command(window,args.origin,crate::service_metadata_text_requests::Kind::Open);}
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."));
    }
    let args = match metadata_text_commands::open_request(request_body(&request)?)? {
        metadata_text_commands::OpenRequest::Recover(args) => return state.bridge.open_metadata_text_recovery(&state.document, window, args),
        metadata_text_commands::OpenRequest::Edit(args) => args,
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_open_request(&args); }
    let result = state.bridge.open_metadata_text_edit(&state.document, window, args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_open_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn metadata_text_edit_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataTextEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    if request_body(&request)?.get("intent").and_then(Value::as_str)==Some("agent-metadata-text"){
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {let args=metadata_text_commands::agent(request_body(&request)?)?;return state.document.agent_metadata_text_command(window,args.origin,crate::service_metadata_text_requests::Kind::Prepare);}
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."));
    }
    let args = match metadata_text_commands::prepare_request(request_body(&request)?)? {
        metadata_text_commands::PrepareRequest::Recover(args) => return state.bridge.prepare_metadata_text_recovery(&state.document, window, args),
        metadata_text_commands::PrepareRequest::Edit(args) => args,
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_prepare_request(&args); }
    let result = state.bridge.prepare_metadata_text_edit(&state.document, window, args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_prepare_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn metadata_text_edit_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataTextEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    if request_body(&request)?.get("intent").and_then(Value::as_str)==Some("agent-metadata-text"){
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {let args=metadata_text_commands::agent(request_body(&request)?)?;return state.document.agent_metadata_text_command(window,args.origin,crate::service_metadata_text_requests::Kind::Apply);}
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."));
    }
    let body = request_body(&request)?;
    if body.get("intent").is_some() {
        return state.bridge.apply_metadata_text_recovery(&state.document, window, crate::saved_text_recovery_protocol::apply(body)?);
    }
    let args = edit_commands::apply(body)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_apply_request(&args.session_id, &args.plan_token); }
    let result = state.bridge.apply_metadata_text_edit(&state.document, window, &args.session_id, &args.plan_token);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_apply_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn metadata_text_edit_close(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataTextEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_close_request(&args.session_id); }
    // Original STOP remains available during quit without a new root lookup.
    let result = state.bridge.edits.close_metadata_text(window, &args.session_id);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.metadata_close_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn metadata_text_edit_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataTextEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    let result = state.bridge.edits.metadata_text_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let (Some(q), Ok(status)) = (&state.observation, &result) { q.metadata_edit_status(status, &state.bridge.edits); }
    result
}

#[tauri::command]
async fn metadata_images_catalog(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    not_closing(&state)?;
    images_wire::catalog()
}
#[tauri::command]
async fn metadata_images_choose(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<images_wire::SelectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let args = (|| {
        edit_window(&webview)?;
        let args = metadata_images_commands::choose(request_body(&request)?)?;
        not_closing(&state)?;
        Ok(args)
    })().map_err(metadata_images_commands::selection_not_admitted)?;
    state.document.metadata_images_selection_start(webview.app_handle().clone(), args)
}
#[tauri::command]
async fn metadata_images_selection_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<images_wire::SelectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    state.document.metadata_images_selection_status()
}
#[tauri::command]
async fn metadata_images_selection_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<images_wire::SelectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    let args = metadata_images_commands::selection_cancel(request_body(&request)?)?;
    state.document.metadata_images_selection_cancel(args)
}
#[tauri::command]
async fn metadata_images_edit_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let (window, args) = (|| {
        let window = edit_window(&webview)?;
        let args = metadata_images_commands::open(request_body(&request)?)?;
        not_closing(&state)?;
        Ok((window, args))
    })().map_err(metadata_images_commands::import_not_matched)?;
    state.bridge.open_metadata_images_edit(&state.document, window, args)
}
#[tauri::command]
async fn metadata_images_recovery_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let (window, args) = (|| {
        let window = edit_window(&webview)?;
        let args = metadata_images_commands::recovery_open(request_body(&request)?)?;
        not_closing(&state)?;
        Ok((window, args))
    })().map_err(metadata_images_commands::recovery_not_admitted)?;
    state.bridge.open_metadata_images_recovery(&state.document, window, args)
}
#[tauri::command]
async fn metadata_images_edit_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        if value.get("intent").is_some(){
            let q=crate::asset_session::agent_metadata_images_prepare::prepare_request(value)?;
            not_closing(&state)?;return state.document.prepare_agent_metadata_images(window,&q);
        }
    }
    let args = metadata_images_commands::prepare(request_body(&request)?)?;
    not_closing(&state)?;
    state.bridge.prepare_metadata_images_edit(&state.document, window, args)
}
#[tauri::command]
async fn metadata_images_edit_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let tauri::ipc::InvokeBody::Raw(bytes)=request.body(){
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        if value.get("intent").is_some(){
            let q=crate::asset_session::agent_metadata_images::apply_request(value)?;
            not_closing(&state)?;return state.document.apply_agent_metadata_images(window,&q);
        }
    }
    let args = edit_commands::apply(request_body(&request)?)?;
    not_closing(&state)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if state.bridge.edits.images_has_lease(&args.session_id){return state.document.apply_images_permitted(window,&args.session_id,&args.plan_token,None)}
    state.bridge.apply_metadata_images_edit(&state.document, window, &args.session_id, &args.plan_token)
}
#[tauri::command]
async fn metadata_images_edit_close(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    // Original STOP is still available during Quit, without fresh root lookup.
    state.bridge.edits.close_metadata_images(window, &args.session_id)
}
#[tauri::command]
async fn metadata_images_edit_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<MetadataImagesEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    state.bridge.edits.metadata_images_status()
}
#[tauri::command]
async fn agent_local_check_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_local_check_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local checks are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_local_check(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_local_checks::Allow = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_local_check(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local checks are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_local_check(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_local_check(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local checks are not supported on this platform.")) }
}
#[tauri::command]
async fn agent_upload_key_access(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body(){tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        crate::asset_session::agent_upload_key::decode_empty(raw)?;
        serde_json::to_value(state.document.agent_upload_key_access(window)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Upload-key delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_upload_key(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body(){tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_upload_key::decode_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_upload_key(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Upload-key delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_upload_key(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body(){tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_upload_key::decode_revoke(raw)?;
        serde_json::to_value(state.document.revoke_agent_upload_key(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Upload-key delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn agent_version_edit_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let body=version_edit_agent_request_body(request.body())?;
        if body.get("intent").is_some(){let args=crate::asset_session::agent_version_prepare::status_request(body)?;
            return serde_json::to_value(state.document.agent_version_prepare_status(args.as_ref())?).map_err(|_|BridgeError::protocol());}
        let args=crate::asset_session::agent_version_edit::status_request(body)?;serde_json::to_value(state.document.agent_version_edit_status(args.as_ref())?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(request,state);Err(BridgeError::unavailable("Version delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_version_edit_apply(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let args=crate::asset_session::agent_version_edit::allow_request(version_edit_agent_request_body(request.body())?)?;serde_json::to_value(state.document.allow_agent_version_edit_apply(window,args)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Version delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_version_edit(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let body=version_edit_agent_request_body(request.body())?;
        if body.get("intent").is_some(){let origin=crate::asset_session::agent_version_prepare::open_request(body)?;
            return serde_json::to_value(state.document.cancel_agent_version_prepare(window,&origin)?).map_err(|_|BridgeError::protocol());}
        let args=crate::asset_session::agent_version_edit::revoke_request(body)?;serde_json::to_value(state.document.revoke_agent_version_edit(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Version delegation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_initialization_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Initialization delegation has no fixture admission."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_initialization_status(request_body(&request)?)?;serde_json::to_value(state.document.agent_initialization_status(q.as_ref())?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(request,state);Err(BridgeError::unavailable("Initialization delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_initialization(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Initialization delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_initialization_allow(request_body(&request)?)?;serde_json::to_value(state.document.allow_agent_initialization(window,q)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Initialization delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_initialization(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Initialization delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_initialization_query(request_body(&request)?)?;serde_json::to_value(state.document.revoke_agent_initialization(window,q)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Initialization delegation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_workflow_edit_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("WorkflowEdit delegation has no fixture admission."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_workflow_edit_status(request_body(&request)?)?;serde_json::to_value(state.document.agent_workflow_edit_status(q.as_ref())?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(request,state);Err(BridgeError::unavailable("WorkflowEdit delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_workflow_edit(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("WorkflowEdit delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_workflow_edit_allow(request_body(&request)?)?;serde_json::to_value(state.document.allow_agent_workflow_edit(window,q)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("WorkflowEdit delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_workflow_edit(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("WorkflowEdit delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=edit_commands::agent_workflow_edit_query(request_body(&request)?)?;serde_json::to_value(state.document.revoke_agent_workflow_edit(window,q)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("WorkflowEdit delegation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_configuration_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let origin=edit_commands::agent_configuration_status(request_body(&request)?)?;serde_json::to_value(state.document.agent_configuration_status(origin.as_ref())?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(request,state);Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_configuration_apply(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let args=edit_commands::agent_configuration_allow(request_body(&request)?)?;serde_json::to_value(state.document.allow_agent_configuration_apply(window,args)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_configuration(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let args=edit_commands::agent_configuration_query(request_body(&request)?)?;serde_json::to_value(state.document.revoke_agent_configuration(window,args)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Configuration delegation is unavailable on this platform."))}
}


#[tauri::command]
async fn agent_metadata_images_prepare_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image preparation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        let _=window;let q=crate::asset_session::agent_metadata_images::status_request(value)?;
        serde_json::to_value(state.document.agent_metadata_images_prepare_status(q.as_ref())?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Image preparation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_metadata_images_inspect(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image preparation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        not_closing(&state)?;let args=crate::asset_session::agent_metadata_images_prepare::inspect_request(value)?;
        serde_json::to_value(state.document.inspect_agent_metadata_images(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Image preparation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_metadata_images_prepare_cancel(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image preparation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        let _=window;let q=crate::asset_session::agent_metadata_images::status_request(value)?.ok_or_else(BridgeError::invalid)?;
        serde_json::to_value(state.document.cancel_agent_metadata_images_preparation(&q)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Image preparation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_metadata_images_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _=window;
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        let arg=crate::asset_session::agent_metadata_images::status_request(value)?;
        serde_json::to_value(state.document.agent_metadata_images_status(arg.as_ref())?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Prepared-image delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_metadata_images_apply(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _=window;
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        let arg=crate::asset_session::agent_metadata_images::allow_request(value)?;
        serde_json::to_value(state.document.allow_agent_metadata_images_apply(window,arg)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Prepared-image delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_metadata_images(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Image delegation has no fixture admission."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _=window;
        let tauri::ipc::InvokeBody::Raw(bytes)=request.body()else{return Err(BridgeError::invalid())};
        let value=crate::asset_session::agent_metadata_images::raw_request(bytes)?;
        let arg=crate::asset_session::agent_metadata_images::revoke_request(value)?;
        serde_json::to_value(state.document.revoke_agent_metadata_images(arg)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Prepared-image delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn agent_metadata_text_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let origin=metadata_text_commands::agent_status(request_body(&request)?)?;serde_json::to_value(state.document.agent_metadata_text_status(origin.as_ref())?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(request,state);Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_metadata_text_apply(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let args=metadata_text_commands::agent_allow(request_body(&request)?)?;serde_json::to_value(state.document.allow_agent_metadata_text_apply(window,args)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_metadata_text(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let args=metadata_text_commands::agent_query(request_body(&request)?)?;serde_json::to_value(state.document.revoke_agent_metadata_text(window,args)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,request,state);Err(BridgeError::unavailable("Metadata text delegation is unavailable on this platform."))}
}

#[tauri::command]
async fn agent_version_reserve_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        crate::asset_session::decode_agent_version_reserve_empty(raw)?;
        serde_json::to_value(state.document.agent_version_reserve_access(window)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _=(window,request,state); Err(BridgeError::unavailable("Agent version reservation is unavailable on this platform.")) }
}
#[tauri::command]
async fn agent_version_reserve_review_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::unavailable("Source review has no fixture admission."));
    let window=edit_window(&webview)?;let raw=match request.body(){tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=crate::asset_session::decode_agent_version_reserve_review_status(raw)?;serde_json::to_value(state.document.agent_version_reserve_review_status(window,q.as_ref())?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,raw,state);Err(BridgeError::invalid())}
}
#[tauri::command]
async fn cancel_agent_version_reserve_review(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::unavailable("Source review has no fixture admission."));
    let window=edit_window(&webview)?;let raw=match request.body(){tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {let q=crate::asset_session::decode_agent_version_reserve_review_status(raw)?.ok_or_else(BridgeError::invalid)?;serde_json::to_value(state.document.cancel_agent_version_reserve_review(window,&q)?).map_err(|_|BridgeError::protocol())}
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {let _=(window,raw,state);Err(BridgeError::invalid())}
}
#[tauri::command]
async fn allow_agent_version_reserve(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::decode_agent_version_reserve_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_version_reserve(window, args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _=(window,request,state); Err(BridgeError::unavailable("Agent version reservation is unavailable on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_version_reserve(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        crate::asset_session::decode_agent_version_reserve_empty(raw)?;
        serde_json::to_value(state.document.revoke_agent_version_reserve(window)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _=(window,request,state); Err(BridgeError::unavailable("Agent version reservation is unavailable on this platform.")) }
}
#[tauri::command]
async fn agent_git_index_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_git_index_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git index changes are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_git_index(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_git_index::decode_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_git_index(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git index changes are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_git_index(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_git_index(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git index changes are not supported on this platform.")) }
}
#[tauri::command]
async fn agent_git_commit_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_git_commit_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git commits are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_git_commit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_git_index::decode_commit_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_git_commit(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git commits are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_git_commit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_git_commit(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Git commits are not supported on this platform.")) }
}
#[tauri::command]
async fn agent_git_repository_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::agent_git_index::decode_repository_empty(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_git_repository_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local Git repository changes are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_git_repository(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_git_index::decode_repository_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_git_repository(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local Git repository changes are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_git_repository(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::agent_git_index::decode_repository_empty(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_git_repository(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent local Git repository changes are not supported on this platform.")) }
}
#[tauri::command]
async fn agent_git_remote_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::agent_git_index::decode_repository_empty(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_git_remote_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent remote Git actions are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_git_remote(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let raw=match request.body() {tauri::ipc::InvokeBody::Raw(bytes)=>bytes.as_slice(),_=>return Err(BridgeError::invalid())};
        let args=crate::asset_session::agent_git_index::decode_remote_allow(raw)?;
        serde_json::to_value(state.document.allow_agent_git_remote(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent remote Git actions are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_git_remote(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::asset_session::agent_git_index::decode_repository_empty(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_git_remote(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent remote Git actions are not supported on this platform.")) }
}
// The largest action is the original bounded copied Doctor draft. RAW only;
// Tauri JSON has already lost duplicate-field evidence and is not accepted.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn tool_setup_request_bytes<'a>(request:&'a tauri::ipc::Request<'_>)->Result<&'a [u8],BridgeError>{
    match request.body(){tauri::ipc::InvokeBody::Raw(bytes) if bytes.len()<=crate::environment_diagnostics_protocol::REQUEST_LIMIT=>Ok(bytes),_=>Err(BridgeError::invalid())}
}
#[tauri::command]
async fn agent_tool_setup_access(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::new("sg1_fixture_refused","This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]{
        let _args:crate::asset_session::agent_identity::Empty=crate::asset_session::agent_tool_setup::decode(tool_setup_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_tool_setup_access(window)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]{let _=(window,request,state);Err(BridgeError::unavailable("Tool delegation is not supported on this platform."))}
}
#[tauri::command]
async fn allow_agent_tool_setup(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::new("sg1_fixture_refused","This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]{
        serde_json::to_value(state.document.allow_agent_tool_setup(window,tool_setup_request_bytes(&request)?)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]{let _=(window,request,state);Err(BridgeError::unavailable("Tool delegation is not supported on this platform."))}
}
#[tauri::command]
async fn revoke_agent_tool_setup(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::new("sg1_fixture_refused","This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]{
        let args:crate::asset_session::agent_tool_setup::Revoke=crate::asset_session::agent_tool_setup::decode(tool_setup_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_tool_setup(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]{let _=(window,request,state);Err(BridgeError::unavailable("Tool delegation is not supported on this platform."))}
}
#[tauri::command]
async fn agent_tool_setup_request_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::new("sg1_fixture_refused","This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]{
        let args:crate::service_tool_setup_protocol::Query=crate::asset_session::agent_tool_setup::decode(tool_setup_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_tool_setup_request_status(window,args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]{let _=(window,request,state);Err(BridgeError::unavailable("Tool delegation is not supported on this platform."))}
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
type GithubActionMainAccess = crate::service_github_action_protocol::activity::MainAccess;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
type GithubActionMainAccess = Value;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
type GithubActionMainStatus = crate::service_github_action_protocol::Status;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
type GithubActionMainStatus = Value;
#[tauri::command]
async fn agent_github_action_access(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<GithubActionMainAccess,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
        let _args:crate::asset_session::agent_identity::Empty=crate::asset_session::agent_github_action::decode(project_identity_request_bytes(&request)?)?;
        state.document.agent_github_action_access(window)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] {let _=(window,request,state);Err(BridgeError::unavailable("GitHub delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn allow_agent_github_action(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<GithubActionMainAccess,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
        let bytes=match request.body() {
            tauri::ipc::InvokeBody::Raw(bytes) if bytes.len()<=16*1024+512=>bytes.as_slice(),
            _=>return Err(BridgeError::invalid()),
        };
        let args:crate::asset_session::agent_github_action::Allow=crate::asset_session::agent_github_action::decode_allow(bytes)?;
        // Only this closed PR MAIN arm can exceed16KiB. The decoder retains all
        // old variant limits. No original RAW/copy lives across off-Doc Allow.
        drop(request);
        state.document.allow_agent_github_action(window,args)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] {let _=(window,request,state);Err(BridgeError::unavailable("GitHub delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_github_action(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<GithubActionMainAccess,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
        let _args:crate::asset_session::agent_identity::Empty=crate::asset_session::agent_github_action::decode(project_identity_request_bytes(&request)?)?;
        state.document.revoke_agent_github_action(window)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] {let _=(window,request,state);Err(BridgeError::unavailable("GitHub delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn agent_github_action_request_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<GithubActionMainStatus,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
        let args:crate::service_github_action_protocol::Query=crate::asset_session::agent_github_action::decode(project_identity_request_bytes(&request)?)?;
        state.document.agent_github_action_request_status(window,&args)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] {let _=(window,request,state);Err(BridgeError::unavailable("GitHub delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn revoke_agent_store_preparation(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_store::preparation::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_store_preparation(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn agent_store_preparation_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_store::preparation::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_store_preparation_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_store_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_store::preparation::AllowPrepare = crate::asset_session::agent_store::preparation::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_store_prepare(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_store_preparation_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_store::preparation::AllowStart = crate::asset_session::agent_store::preparation::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_store_preparation_start(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn agent_store_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_store::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_store_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_store(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_store::Allow = crate::asset_session::agent_store::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_store(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_store(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_store::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_store(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Store delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn agent_local_history_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_local_history::AccessQuery = crate::asset_session::agent_local_history::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_local_history_access(window,args.exact())?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Local history delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_local_history(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_local_history::Allow = crate::asset_session::agent_local_history::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_local_history(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Local history delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_local_history(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_local_history::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_local_history(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Local history delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn agent_apple_provisioning_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let bytes=project_identity_request_bytes(&request)?;
        let value=crate::apple_provisioning_protocol::raw_request(bytes)?;
        if value.get("intent").is_some(){
            crate::asset_session::apple_provisioning::agent::prepare::access_request(value)?;
            return serde_json::to_value(state.document.agent_apple_prepare_access(window)?).map_err(|_|BridgeError::protocol());
        }
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::apple_provisioning::agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_apple_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Apple CLI delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_apple_provisioning(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let bytes=project_identity_request_bytes(&request)?;
        let value=crate::apple_provisioning_protocol::raw_request(bytes)?;
        if value.get("intent").is_some(){
            let args=crate::asset_session::apple_provisioning::agent::prepare::decode_value(value)?;
            return serde_json::to_value(state.document.allow_agent_apple_prepare(window,args)?).map_err(|_|BridgeError::protocol());
        }
        let args: crate::asset_session::apple_provisioning::agent::Allow = crate::asset_session::apple_provisioning::agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_apple(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Apple CLI delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_apple_provisioning(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let bytes=project_identity_request_bytes(&request)?;
        let value=crate::apple_provisioning_protocol::raw_request(bytes)?;
        if value.get("intent").is_some(){
            let args=crate::asset_session::apple_provisioning::agent::prepare::decode_value(value)?;
            return serde_json::to_value(state.document.revoke_agent_apple_prepare(window,args)?).map_err(|_|BridgeError::protocol());
        }
        let args: crate::asset_session::apple_provisioning::agent::Revoke = crate::asset_session::apple_provisioning::agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_apple(window,args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Apple CLI delegation is not supported on this platform.")) }
}
#[tauri::command]
async fn agent_apple_provisioning_request_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<Value,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window=edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]{
        let bytes=project_identity_request_bytes(&request)?;
        let value=crate::apple_provisioning_protocol::raw_request(bytes)?;
        if value.get("intent").is_some(){
            let q=crate::asset_session::apple_provisioning::agent::prepare::address(value)?;
            return serde_json::to_value(state.document.agent_apple_preparation_status(window,&q)?).map_err(|_|BridgeError::protocol());
        }

        let args:crate::service_apple_provisioning_protocol::Query=crate::asset_session::apple_provisioning::agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_apple_request_status(window,&args)?).map_err(|_|BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]{let _=(window,request,state);Err(BridgeError::unavailable("Apple CLI delegation is unavailable on this platform."))}
}
#[tauri::command]
async fn agent_android_build_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_android_build_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Android builds are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_android_build(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_android_build::Allow = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_android_build(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Android builds are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_android_build(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_android_build(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent Android builds are not supported on this platform.")) }
}
#[tauri::command]
async fn agent_ios_archive_access(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_ios_archive_access(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent iOS archives are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_ios_archive(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args: crate::asset_session::agent_ios_archive::Allow = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_ios_archive(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent iOS archives are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_ios_archive(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _args: crate::asset_session::agent_identity::Empty = crate::asset_session::agent_identity::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_ios_archive(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent iOS archives are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_identity_action(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::actions::Allow = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_identity_action(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Delegated identity edits are not supported on this platform.")) }
}

#[tauri::command]
async fn agent_identity_action_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::IntentRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_identity_action_status(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Delegated identity edits are not supported on this platform.")) }
}

#[tauri::command]
async fn revoke_agent_identity_action(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::IntentRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_identity_action(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Delegated identity edits are not supported on this platform.")) }
}

#[tauri::command]
async fn agent_identity_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let _args: agent::Empty = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.agent_identity_status(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn allow_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::PermitRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.allow_agent_identity(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn revoke_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let _args: agent::Empty = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.revoke_agent_identity(window)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn decline_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::IntentRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.decline_agent_identity(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn review_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let args: agent::IntentRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.review_agent_identity(window, args)?).map_err(|_| BridgeError::protocol())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn prepare_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let result = (|| { let args: agent::PrepareRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.prepare_agent_identity(window, args)?).map_err(|_| BridgeError::protocol()) })();
        // Match the original endpoint's stale/malformed-request retirement.
        if result.is_err() { state.bridge.edits.retire_identity_request(window); }
        result
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn apply_agent_identity(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        use crate::asset_session::agent_identity as agent;
        let result = (|| { let args: agent::ApplyRequest = agent::decode(project_identity_request_bytes(&request)?)?;
        serde_json::to_value(state.document.apply_agent_identity(window, args)?).map_err(|_| BridgeError::protocol()) })();
        // Match the original endpoint's stale/malformed-request retirement.
        if result.is_err() { state.bridge.edits.retire_identity_request(window); }
        result
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (window, request, state); Err(BridgeError::unavailable("Agent identity requests are not supported on this platform.")) }
}
#[tauri::command]
async fn project_identity_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_identity_edit_protocol::IdentityStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = crate::project_identity_commands::open(project_identity_request_bytes(&request)?)?;
    state.bridge.open_project_identity(&state.document, window, args)
}
#[tauri::command]
async fn project_identity_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_identity_edit_protocol::IdentityStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let result = project_identity_request_bytes(&request).and_then(crate::project_identity_commands::prepare)
        .and_then(|args| state.bridge.prepare_project_identity(&state.document, window, args));
    if result.is_err() { state.bridge.edits.retire_identity_request(window); }
    result
}
#[tauri::command]
async fn project_identity_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_identity_edit_protocol::IdentityStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let result = project_identity_request_bytes(&request).and_then(crate::project_identity_commands::apply)
        .and_then(|args| state.bridge.apply_project_identity(&state.document, window, args));
    if result.is_err() { state.bridge.edits.retire_identity_request(window); }
    result
}
#[tauri::command]
async fn project_identity_close(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_identity_edit_protocol::IdentityStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = crate::project_identity_commands::close(project_identity_request_bytes(&request)?)?;
    // Original STOP remains available during Quit; no new root/history lookup.
    state.bridge.edits.close_identity(window, &args.session_id)
}
#[tauri::command]
async fn project_identity_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::project_identity_edit_protocol::IdentityStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    crate::project_identity_commands::status(project_identity_request_bytes(&request)?)?;
    state.bridge.edits.identity_status()
}
#[tauri::command]
async fn release_version_edit_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        if matches!(request.body(),tauri::ipc::InvokeBody::Raw(_)){
            let q=crate::asset_session::agent_version_prepare::open_request(version_edit_agent_request_body(request.body())?)?;
            return state.document.open_agent_version_prepare(window,q);
        }
        state.bridge.edits.version_preparation_manual()?;
    }
    let args = match release_version_edit_commands::open_request(request_body(&request)?)? {
        release_version_edit_commands::OpenRequest::Recover(args) => return state.bridge.open_release_version_recovery(&state.document, window, args),
        release_version_edit_commands::OpenRequest::Edit(args) => args,
    };
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_open_request(&args); }
    let result = state.bridge.open_release_version_edit(&state.document, window, args);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_open_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn release_version_edit_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        if matches!(request.body(),tauri::ipc::InvokeBody::Raw(_)){
            let (q,counters)=crate::asset_session::agent_version_prepare::prepare_request(version_edit_agent_request_body(request.body())?)?;
            return state.document.prepare_agent_version_prepare(window,q,counters);
        }
        // A losing ordinary/foreign request never enters publication or this
        // function's common retire-on-error tail for the delegated original.
        state.bridge.edits.version_preparation_manual()?;
    }
    let args = request_body(&request).and_then(release_version_edit_commands::prepare_request);
    let args = match args {
        Ok(release_version_edit_commands::PrepareRequest::Recover(args)) => {
            let result = state.bridge.prepare_release_version_recovery(&state.document, window, args);
            if result.is_err() { state.bridge.edits.retire_release_version_request(window); }
            return result;
        },
        Ok(release_version_edit_commands::PrepareRequest::Edit(args)) => Ok(args),
        Err(error) => Err(error),
    };
    let result = args.and_then(|args| {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &state.observation { q.version_prepare_request(&args); }
        state.bridge.prepare_release_version_edit(&state.document, window, args)
    });
    if result.is_err() { state.bridge.edits.retire_release_version_request(window); }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_prepare_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn release_version_edit_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if matches!(request.body(),tauri::ipc::InvokeBody::Raw(_)) {
        let origin=crate::asset_session::agent_version_edit::apply_request(version_edit_agent_request_body(request.body())?)?;
        return state.document.apply_agent_version_edit(window,&origin);
    }
    let body = request_body(&request);
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if state.bridge.edits.version_preparation_active(){
        let args=body.and_then(edit_commands::apply)?;
        return state.document.apply_version_edit_permitted(window,&args.session_id,&args.plan_token,None);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if body.as_ref().is_ok_and(|v|v.get("intent").is_none()&&v["sessionId"].as_str().is_some_and(|id|state.bridge.edits.version_edit_has_lease(id))) {
        let args=body.and_then(edit_commands::apply)?;
        return state.document.apply_version_edit_permitted(window,&args.session_id,&args.plan_token,None);
    }
    if body.as_ref().is_ok_and(|body| body.get("intent").is_some()) {
        let result = body.and_then(crate::saved_text_recovery_protocol::apply)
            .and_then(|args| state.bridge.apply_release_version_recovery(&state.document, window, args));
        if result.is_err() { state.bridge.edits.retire_release_version_request(window); }
        return result;
    }
    let result = body.and_then(edit_commands::apply)
        .and_then(|args| {
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &state.observation { q.version_apply_request(&args.session_id, &args.plan_token); }
        state.bridge.apply_release_version_edit(&state.document, window, &args.session_id, &args.plan_token)
    });
    if result.is_err() { state.bridge.edits.retire_release_version_request(window); }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_apply_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn release_version_edit_close(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    let window = edit_window(&webview)?;
    let args = edit_commands::close(request_body(&request)?)?;
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_close_request(&args.session_id); }
    // Original STOP stays available during quit without another root lookup.
    let result = state.bridge.edits.close_release_version(window, &args.session_id);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.version_close_result(&result, &state.bridge.edits); }
    result
}
#[tauri::command]
async fn release_version_edit_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::new("sg1_fixture_refused", "This fixture does not admit that action."));
    edit_window(&webview)?;
    edit_commands::status(request_body(&request)?)?;
    let result = state.bridge.edits.release_version_status();
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let (Some(q), Ok(status)) = (&state.observation, &result) { q.version_edit_status(status, &state.bridge.edits); }
    result
}

fn github_connection_body<'a>(webview: &Webview, request: &'a tauri::ipc::Request<'_>) -> Result<&'a Value, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(github_connection_session::refused(GitHubConnectionReason::InvalidInput)); }
    request_body(request).map_err(|_| github_connection_session::refused(GitHubConnectionReason::InvalidInput))
}
fn version_enrollment_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>) -> Result<crate::version_enrollment_protocol::Command, BridgeError> {
    edit_window(webview)?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    crate::version_enrollment_protocol::decode_command(name, bytes)
}
#[tauri::command]
async fn version_enrollment_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    version_enrollment_command("version_enrollment_status", &webview, &request)?;
    Ok(state.document.version_enrollment_status())
}
#[tauri::command]
async fn version_enrollment_review(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    let crate::version_enrollment_protocol::Command::Review(project) = version_enrollment_command("version_enrollment_review", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    state.document.review_version_enrollment(&project).await
}
#[tauri::command]
async fn version_enrollment_confirm(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    let crate::version_enrollment_protocol::Command::Confirm { project_id, review_id } = version_enrollment_command("version_enrollment_confirm", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    // Native fixed path only, resolved before the explicit Document admission.
    // It is never an input supplied by the renderer or a service grant.
    let location = app.path().app_local_data_dir().map_err(|_| crate::version_enrollment_protocol::not_started(
        crate::version_enrollment_protocol::refused(crate::version_enrollment_protocol::Reason::RuntimeUnavailable)))?;
    state.document.confirm_version_enrollment(&project_id, &review_id, &location).await
}
#[tauri::command]
async fn agent_version_enrollment_review(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args:crate::asset_session::agent_github_action::enrollment::ReviewArgs =
            crate::asset_session::agent_github_action::decode(project_identity_request_bytes(&request)?)?;
        state.document.agent_version_enrollment_review(args).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _=(request,state); Err(BridgeError::unavailable("Counter enrollment delegation is unavailable.")) }
}
#[tauri::command]
async fn agent_version_enrollment_confirm(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    edit_window(&webview)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let args:crate::asset_session::agent_github_action::enrollment::ConnectArgs =
            crate::asset_session::agent_github_action::decode(project_identity_request_bytes(&request)?)?;
        let location = app.path().app_local_data_dir().map_err(|_| crate::version_enrollment_protocol::not_started(
            crate::version_enrollment_protocol::refused(crate::version_enrollment_protocol::Reason::RuntimeUnavailable)))?;
        state.document.agent_version_enrollment_confirm(args, &location).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _=(app,request,state); Err(BridgeError::unavailable("Counter enrollment delegation is unavailable.")) }
}
#[tauri::command]
async fn version_enrollment_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_enrollment_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Counter enrollment has no fixture admission."));
    let crate::version_enrollment_protocol::Command::Cancel(id) = version_enrollment_command("version_enrollment_cancel", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    state.document.cancel_version_enrollment(&id)
}

// One closed reserve dialogue. The separate Edit command transfers only a
// native retained reservation into the SAME existing version EditOwner.
fn version_reserve_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>) -> Result<crate::version_reserve_protocol::Command, BridgeError> {
    edit_window(webview)?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    crate::version_reserve_protocol::decode(name, bytes)
}
#[tauri::command]
async fn version_reserve_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_reserve_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Version reservations have no fixture admission."));
    version_reserve_command("version_reserve_status", &webview, &request)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    { Ok(state.document.version_reserve_status()) }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = state; Err(crate::version_reserve_protocol::unavailable()) }
}
#[tauri::command]
async fn version_reserve_review(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_reserve_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Version reservations have no fixture admission."));
    let command=version_reserve_command("version_reserve_review", &webview, &request)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let crate::version_reserve_protocol::Command::AgentReview(origin)=&command {
        return state.document.review_requested_version_reservation(edit_window(&webview)?,origin).await;
    }
    let crate::version_reserve_protocol::Command::Review(input)=command else{return Err(BridgeError::invalid())};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    { state.document.review_version_reservation(input).await }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (input, state); Err(crate::version_reserve_protocol::not_started(crate::version_reserve_protocol::unavailable())) }
}
#[tauri::command]
async fn version_reserve_start(app: tauri::AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_reserve_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Version reservations have no fixture admission."));
    let crate::version_reserve_protocol::Command::Reserve { project_id, review_id } = version_reserve_command("version_reserve_start", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        // Fixed native app-data location only; no renderer path or CLI grant.
        let location = app.path().app_local_data_dir().map_err(|_| crate::version_reserve_protocol::not_started(crate::version_reserve_protocol::unavailable()))?;
        state.document.reserve_version(&project_id, &review_id, &location).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (app, project_id, review_id, state); Err(crate::version_reserve_protocol::not_started(crate::version_reserve_protocol::unavailable())) }
}
#[tauri::command]
async fn version_reserve_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::version_reserve_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Version reservations have no fixture admission."));
    let crate::version_reserve_protocol::Command::Cancel(id) = version_reserve_command("version_reserve_cancel", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    { state.document.cancel_version_reserve(&id) }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (id, state); Err(crate::version_reserve_protocol::unavailable()) }
}
#[tauri::command]
async fn version_reserve_edit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<ReleaseVersionEditStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Version reservations have no fixture admission."));
    let crate::version_reserve_protocol::Command::Edit { project_id, reservation_id } = version_reserve_command("version_reserve_edit", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    { state.document.edit_reserved_version(&project_id, &reservation_id) }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    { let _ = (project_id, reservation_id, state); Err(crate::version_reserve_protocol::unavailable()) }
}

fn git_read_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>) -> Result<crate::git_read_protocol::Command, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    crate::git_read_protocol::decode_command(name, bytes)
}
#[tauri::command]
async fn git_read_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::git_read_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Git reads have no fixture admission."));
    git_read_command("git_read_status", &webview, &request)?;
    Ok(state.document.git_read_status())
}
#[tauri::command]
async fn git_read_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::git_read_protocol::StartResult, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Git reads have no fixture admission."));
    let crate::git_read_protocol::Command::Start(input) = git_read_command("git_read_start", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    state.document.git_read_start(input)
}
#[tauri::command]
async fn git_read_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::git_read_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Git reads have no fixture admission."));
    let crate::git_read_protocol::Command::Cancel(id) = git_read_command("git_read_cancel", &webview, &request)?
        else { return Err(BridgeError::invalid()); };
    state.document.git_read_cancel(&id)
}

// Closed RAW-only local Git commands. No caller process/path or persisted
// review DTO can replace the original native review/selection/publisher.
fn git_local_command(name:&str,webview:&Webview,request:&tauri::ipc::Request<'_>)->Result<crate::git_local_protocol::Command,BridgeError> {
    if webview.label()!=MAIN_WINDOW {return Err(BridgeError::invalid());}
    let tauri::ipc::InvokeBody::Raw(bytes)=request.body() else {return Err(BridgeError::invalid());};
    crate::git_local_protocol::decode_command(name,bytes)
}
#[tauri::command]
async fn git_local_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::git_local_protocol::Status,BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Local Git writes have no fixture admission."));
    git_local_command("git_local_status",&webview,&request)?;
    Ok(state.document.git_local_status())
}
#[tauri::command]
async fn git_local_prepare(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::git_local_protocol::StartResult,BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Local Git writes have no fixture admission."));
    let crate::git_local_protocol::Command::Prepare(args)=git_local_command("git_local_prepare",&webview,&request)? else {return Err(BridgeError::invalid());};
    state.document.git_local_prepare(args)
}
#[tauri::command]
async fn git_local_apply(app:AppHandle,webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::git_local_protocol::StartResult,BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Local Git writes have no fixture admission."));
    let crate::git_local_protocol::Command::Apply(args)=git_local_command("git_local_apply",&webview,&request)? else {return Err(BridgeError::invalid());};
    let app_data=app.path().app_local_data_dir().map_err(|_|BridgeError::unavailable("The application's private data folder is unavailable."))?;
    state.document.git_local_apply(args,&app_data)
}
#[tauri::command]
async fn git_local_discard(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::git_local_protocol::Status,BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Local Git writes have no fixture admission."));
    let crate::git_local_protocol::Command::Discard(id)=git_local_command("git_local_discard",&webview,&request)? else {return Err(BridgeError::invalid());};
    state.document.git_local_discard(&id)
}
#[tauri::command]
async fn git_local_cancel(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::git_local_protocol::Status,BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Local Git writes have no fixture admission."));
    let crate::git_local_protocol::Command::Cancel(id)=git_local_command("git_local_cancel",&webview,&request)? else {return Err(BridgeError::invalid());};
    state.document.git_local_cancel(&id)
}

// Distinct fixed device OAuth roles. Raw bytes and the original main window
// are checked before registration. Installed fixtures have no login authority.
fn github_device_command(name:&str,webview:&Webview,request:&tauri::ipc::Request<'_>)->Result<crate::github_device_protocol::Command,BridgeError>{
    if webview.label()!=MAIN_WINDOW{return Err(BridgeError::invalid())}
    let tauri::ipc::InvokeBody::Raw(raw)=request.body()else{return Err(BridgeError::invalid())};
    crate::github_device_protocol::command(name,raw)
}
#[tauri::command]
async fn github_device_status(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::github_device_protocol::Status,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Device login has no fixture admission."));
    github_device_command("github_device_status",&webview,&request)?;Ok(state.document.github_device_status())
}
#[tauri::command]
async fn github_device_start(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::github_device_protocol::Status,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Device login has no fixture admission."));
    let crate::github_device_protocol::Command::Start(value)=github_device_command("github_device_start",&webview,&request)?else{return Err(BridgeError::invalid())};
    let observer=state.document.github_device_start(value)?;drop(state);observer.returned().await
}
#[tauri::command]
async fn github_device_check(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::github_device_protocol::Status,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Device login has no fixture admission."));
    let crate::github_device_protocol::Command::Check(value)=github_device_command("github_device_check",&webview,&request)?else{return Err(BridgeError::invalid())};
    let observer=state.document.github_device_check(value)?;drop(state);observer.returned().await
}
#[tauri::command]
async fn github_device_cancel(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::github_device_protocol::Status,BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Device login has no fixture admission."));
    let crate::github_device_protocol::Command::Cancel(id)=github_device_command("github_device_cancel",&webview,&request)?else{return Err(BridgeError::invalid())};
    state.document.github_device_cancel(&id)
}
#[tauri::command]
fn github_device_open(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<(),BridgeError>{
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Device login has no fixture admission."));
    let crate::github_device_protocol::Command::Open(value)=github_device_command("github_device_open",&webview,&request)?else{return Err(BridgeError::invalid())};
    state.document.github_device_open(value)
}

fn github_auth_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>) -> Result<crate::github_auth_entry_protocol::Command, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(github_connection_session::refused(GitHubConnectionReason::InvalidInput)); }
    // These three new routes admit RAW UTF-8 JSON only. Tauri's JSON Value
    // cannot establish the original byte bound or detect duplicate keys.
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body()
        else { return Err(github_connection_session::refused(GitHubConnectionReason::InvalidInput)); };
    crate::github_auth_entry_protocol::decode_command(name, bytes)
        .map_err(|_| github_connection_session::refused(GitHubConnectionReason::InvalidInput))
}
#[tauri::command]
async fn github_auth_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_auth_accounts::PublicStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    github_auth_command("github_auth_status", &webview, &request)?;
    Ok(state.document.github_auth_public_status())
}
#[tauri::command]
async fn github_auth_accounts(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_auth_accounts::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(raw) = request.body() else { return Err(BridgeError::invalid()); };
    let input = crate::github_auth_accounts::decode(raw)?;
    let observer = state.document.github_auth_accounts(input)?;
    drop(request); drop(state); drop(webview);
    observer.returned().await
}
#[tauri::command]
async fn github_auth_connect(app: AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_auth_entry_protocol::ConnectResult, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    let crate::github_auth_entry_protocol::Command::Connect(input) =
        github_auth_command("github_auth_connect", &webview, &request)?
        else { return Err(github_connection_session::refused(GitHubConnectionReason::InvalidInput)); };
    // Synchronous SAME Document registration precedes any native dispatch.
    // Invoke only observes bounded result DATA; dropping it cannot end custody.
    let observer = state.document.github_connect_selected_gh(app, input)?;
    drop(request); drop(state); drop(webview);
    observer.returned().await
}
#[tauri::command]
async fn github_auth_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_auth_accounts::PublicStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    let crate::github_auth_entry_protocol::Command::Cancel { operation_id } =
        github_auth_command("github_auth_cancel", &webview, &request)?
        else { return Err(github_connection_session::refused(GitHubConnectionReason::InvalidInput)); };
    // No stale observation revision can make STOP unreachable.
    state.document.github_auth_public_cancel(&operation_id)
}

#[tauri::command]
async fn github_connection_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<GitHubConnectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    let body = github_connection_body(&webview, &request)?;
    github_connection_wire::decode_command_value("github_connection_status", body)
        .map_err(|_| github_connection_session::refused(GitHubConnectionReason::InvalidInput))?;
    let result = Ok(state.document.github_connection_status());
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.github_result(installed_observation::github::Command::Status, &result); }
    result
}
#[tauri::command]
async fn github_connection_connect_token(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<GitHubConnectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    // No await before native synchronous registration. Qualification/admission
    // is checked by that SAME document gate before its decoder copies a token.
    let result = state.document.github_connection_connect_token(github_connection_body(&webview, &request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.github_result(installed_observation::github::Command::Connect, &result); }
    result
}
#[tauri::command]
async fn github_connection_refresh(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<GitHubConnectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    let result = state.document.github_connection_refresh(github_connection_body(&webview, &request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.github_result(installed_observation::github::Command::Refresh, &result); }
    result
}
#[tauri::command]
async fn github_connection_disconnect(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<GitHubConnectionStatus, BridgeError> {
    fixture_command!(state, Forbidden, observed, github_connection_session::refused(GitHubConnectionReason::Unqualified));
    let result = state.document.github_connection_disconnect(github_connection_body(&webview, &request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.github_result(installed_observation::github::Command::Disconnect, &result); }
    result
}

#[tauri::command]
async fn github_preflight_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_status", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_status", &result); }
    result
}

#[tauri::command]
async fn github_preflight_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_prepare", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_prepare", &result); }
    result
}

#[tauri::command]
async fn github_preflight_dispatch(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_dispatch", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_dispatch", &result); }
    result
}

#[tauri::command]
async fn github_preflight_track(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_track", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_track", &result); }
    result
}

#[tauri::command]
async fn github_preflight_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_reconcile", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_reconcile", &result); }
    result
}

#[tauri::command]
async fn github_preflight_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_pending", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_pending", &result); }
    result
}

#[tauri::command]
async fn github_preflight_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_preflight_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_preflight_session::refused(crate::github_preflight_protocol::Reason::InvalidInput)); }
    let result = state.document.github_preflight_command("github_preflight_cancel", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.preflight_result("github_preflight_cancel", &result); }
    result
}


#[tauri::command]
async fn github_history_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_history_session::refused(crate::github_history_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_history_session::refused(crate::github_history_protocol::Reason::InvalidInput)); }
    state.document.github_history_command("github_history_status", request_body(&request)?)
}

#[tauri::command]
async fn github_history_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_history_session::refused(crate::github_history_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_history_session::refused(crate::github_history_protocol::Reason::InvalidInput)); }
    state.document.github_history_command("github_history_start", request_body(&request)?)
}

#[tauri::command]
async fn github_history_download_primary(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_history_session::refused(crate::github_history_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_history_session::refused(crate::github_history_protocol::Reason::InvalidInput)); }
    state.document.github_history_command("github_history_download_primary", request_body(&request)?)
}

#[tauri::command]
async fn github_history_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_history_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_history_session::refused(crate::github_history_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_history_session::refused(crate::github_history_protocol::Reason::InvalidInput)); }
    state.document.github_history_command("github_history_cancel", request_body(&request)?)
}

#[tauri::command]
async fn github_remote_setup_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_setup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::InvalidInput)); }
    state.document.github_remote_setup_command("github_remote_setup_status", request_body(&request)?)
}

#[tauri::command]
async fn github_remote_setup_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_setup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::InvalidInput)); }
    state.document.github_remote_setup_command("github_remote_setup_prepare", request_body(&request)?)
}

#[tauri::command]
async fn github_remote_setup_apply(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_setup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::InvalidInput)); }
    state.document.github_remote_setup_command("github_remote_setup_apply", request_body(&request)?)
}

#[tauri::command]
async fn github_remote_setup_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_setup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::InvalidInput)); }
    state.document.github_remote_setup_command("github_remote_setup_discard", request_body(&request)?)
}

#[tauri::command]
async fn github_remote_setup_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_setup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_setup_session::refused(crate::github_setup_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_setup_session::refused(crate::github_setup_protocol::Reason::InvalidInput)); }
    state.document.github_remote_setup_command("github_remote_setup_cancel", request_body(&request)?)
}

// Closed empty-repository requests only; the original document derives the
// account, project, native home and token. No URL/body/private input route.
fn repository_create_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>, state: &ShellState) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    let value = crate::github_repository_create_protocol::raw_input(bytes)?;
    state.document.repository_create_command(name, &value)
}
#[tauri::command]
async fn github_repository_create_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_status", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_prepare", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_create(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_create", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_pending", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_reconcile", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_discard", &webview, &request, &state)
}
#[tauri::command]
async fn github_repository_create_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_repository_create_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Repository creation has no fixture admission."));
    repository_create_command("github_repository_create_cancel", &webview, &request, &state)
}

fn pull_request_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>, state: &ShellState) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    let value = crate::github_pull_request_protocol::raw_input(name, bytes)?;
    state.document.pull_request_command(name, &value)
}
#[tauri::command]
async fn github_pull_request_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_status", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_prepare", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_create(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_create", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_pending", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_reconcile", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_discard", &webview, &request, &state)
}
#[tauri::command]
async fn github_pull_request_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_pull_request_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Draft pull requests have no fixture admission."));
    pull_request_command("github_pull_request_cancel", &webview, &request, &state)
}


fn actions_retry_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>, state: &ShellState) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    let value = crate::github_actions_retry_protocol::raw_input(name, bytes)?;
    state.document.actions_retry_command(name, &value)
}
#[tauri::command]
async fn github_actions_retry_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_status", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_prepare", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_start", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_pending", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_reconcile", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_discard", &webview, &request, &state)
}
#[tauri::command]
async fn github_actions_retry_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_actions_retry_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Actions retry has no fixture admission."));
    actions_retry_command("github_actions_retry_cancel", &webview, &request, &state)
}

fn play_cleanup_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>, state: &ShellState) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    let value = crate::github_play_cleanup_protocol::raw_input(name, bytes)?;
    state.document.play_cleanup_command(name, &value)
}
#[tauri::command]
async fn github_play_cleanup_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_status", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_prepare", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_start(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_start", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_pending", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_observe(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_observe", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_discard", &webview, &request, &state)
}
#[tauri::command]
async fn github_play_cleanup_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_play_cleanup_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_cancel", &webview, &request, &state)
}

#[tauri::command]
async fn github_play_cleanup_allow_agent(webview:Webview,request:tauri::ipc::Request<'_>,state:State<'_,ShellState>)->Result<crate::github_play_cleanup_protocol::Status,BridgeError>{
    fixture_command!(state,Forbidden,observed,BridgeError::unavailable("Hosted Play cleanup has no fixture admission."));
    play_cleanup_command("github_play_cleanup_allow_agent",&webview,&request,&state)
}

// Non-async: Tauri executes this original command on the main thread. The
// native shim checks that again; no dispatch queue can outlive the Doc gate.
#[tauri::command]
fn github_browser_open(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_browser_protocol::RequestSent, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Browser handoff has no fixture admission."));
    edit_window(&webview)?;
    let tauri::ipc::InvokeBody::Raw(bytes)=request.body() else {return Err(BridgeError::invalid());};
    let selected=crate::github_browser_protocol::decode(bytes)?;
    state.document.github_browser_open(&selected)
}

fn github_activity_command(name: &str, webview: &Webview, request: &tauri::ipc::Request<'_>, state: &ShellState) -> Result<crate::github_activity_protocol::Status, BridgeError> {
    if webview.label() != MAIN_WINDOW { return Err(BridgeError::invalid()); }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err(BridgeError::invalid()); };
    let value = crate::github_activity_protocol::raw_input(bytes)?;
    state.document.github_activity_command(name, &value)
}
#[tauri::command]
async fn github_activity_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_activity_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Activity reads have no fixture admission."));
    github_activity_command("github_activity_status", &webview, &request, &state)
}
#[tauri::command]
async fn github_activity_read(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_activity_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Activity reads have no fixture admission."));
    github_activity_command("github_activity_read", &webview, &request, &state)
}
#[tauri::command]
async fn github_activity_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_activity_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, BridgeError::unavailable("Activity reads have no fixture admission."));
    github_activity_command("github_activity_cancel", &webview, &request, &state)
}

#[tauri::command]
async fn github_setup_publication_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command("github_setup_publication_status", request_body(&request)?)
}

#[tauri::command]
async fn github_setup_publication_prepare(app: AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command_at("github_setup_publication_prepare", request_body(&request)?, app.path().app_local_data_dir().ok())
}

#[tauri::command]
async fn github_setup_publication_publish(app: AppHandle, webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command_at("github_setup_publication_publish", request_body(&request)?, app.path().app_local_data_dir().ok())
}

#[tauri::command]
async fn github_setup_publication_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command("github_setup_publication_pending", request_body(&request)?)
}

#[tauri::command]
async fn github_setup_publication_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command("github_setup_publication_reconcile", request_body(&request)?)
}

#[tauri::command]
async fn github_setup_publication_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command("github_setup_publication_discard", request_body(&request)?)
}

#[tauri::command]
async fn github_setup_publication_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_publication_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_connection_session::publication::refused(crate::github_publication_protocol::Reason::InvalidInput)); }
    state.document.github_publication_command("github_setup_publication_cancel", request_body(&request)?)
}

#[tauri::command]
async fn github_release_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_status", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_status", &result); }
    result
}

#[tauri::command]
async fn github_release_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_prepare", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_prepare", &result); }
    result
}

#[tauri::command]
async fn github_release_dispatch(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_dispatch", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_dispatch", &result); }
    result
}

#[tauri::command]
async fn github_release_track(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_track", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_track", &result); }
    result
}

#[tauri::command]
async fn github_release_reconcile(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_reconcile", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_reconcile", &result); }
    result
}

#[tauri::command]
async fn github_release_pending(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_pending", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_pending", &result); }
    result
}

#[tauri::command]
async fn github_release_cancel(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<crate::github_release_protocol::Status, BridgeError> {
    fixture_command!(state, Forbidden, observed, crate::github_release_session::refused(crate::github_release_protocol::Reason::Unqualified));
    if webview.label() != MAIN_WINDOW { return Err(crate::github_release_session::refused(crate::github_release_protocol::Reason::InvalidInput)); }
    let result = state.document.github_release_command("github_release_cancel", request_body(&request)?);
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(q) = &state.observation { q.release_result("github_release_cancel", &result); }
    result
}

fn asset_window(webview: &Webview) -> Result<(), AssetError> {
    if webview.label() == MAIN_WINDOW { Ok(()) } else { Err(AssetError::invalid()) }
}
fn asset_body<'a>(request: &'a tauri::ipc::Request<'_>) -> Result<&'a Value, AssetError> {
    match request.body() { tauri::ipc::InvokeBody::Json(value) => Ok(value), tauri::ipc::InvokeBody::Raw(_) => Err(AssetError::invalid()) }
}

#[tauri::command]
async fn vault_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, AssetStatus, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Status, session_observed);
    let result = async {
        asset_window(&webview)?; asset_commands::status(asset_body(&request)?)?; Ok(state.document.status())
    }.await;
    fixture_result!(observed, asset, &result);
    installed_session_result!(session_observed, Status, &result);
    result
}
#[tauri::command]
async fn vault_open(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Open, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Open, session_observed);
    let result = async {
        asset_window(&webview)?;
        match asset_commands::open(asset_body(&request)?)? {
            asset_commands::OpenMode::Session => state.document.open_session(),
            asset_commands::OpenMode::Encrypted => {
                #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                {
                    // Native application-data resolution only. No renderer
                    // filename/path or project location chooses the vault root.
                    let location = app.path().app_local_data_dir().map_err(|_| AssetError::new(Reason::ExclusionUnconfirmed))?;
                    state.document.open_encrypted(&location)
                }
                #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
                { let _ = &app; Err(AssetError::new(Reason::UnsupportedPlatform)) }
            },
        }
    }.await;
    fixture_result!(observed, asset, &result);
    installed_session_result!(session_observed, Open, &result);
    result
}
#[tauri::command]
async fn vault_prepare_initialize(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    asset_window(&webview)?; asset_commands::status(asset_body(&request)?)?;
    #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    { state.document.prepare_vault_initialize() }
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
    { let _ = &state; Err(AssetError::new(Reason::UnsupportedPlatform)) }
}
#[tauri::command]
async fn vault_unlock(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    asset_window(&webview)?; asset_commands::status(asset_body(&request)?)?;
    #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    { state.document.unlock_vault() }
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
    { let _ = &state; Err(AssetError::new(Reason::UnsupportedPlatform)) }
}
#[tauri::command]
async fn asset_context(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Context, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Context, session_observed);
    let result = async {
        asset_window(&webview)?; let args = asset_commands::context(asset_body(&request)?)?;
        installed_session_input!(session_observed,session_context_input,&args);
        state.document.context(args)
    }.await;
    fixture_result!(observed, asset, &result);
    installed_session_result!(session_observed, Context, &result);
    result
}
#[tauri::command]
async fn asset_choose(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Choose, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Choose, session_observed);
    let result = async {
        asset_window(&webview)?; let args = asset_commands::choose(asset_body(&request)?)?;
        installed_session_input!(session_observed,session_choose_input,&args);
        state.document.choose(app, args)
    }.await;
    fixture_result!(observed, asset, &result);
    installed_session_result!(session_observed, Choose, &result);
    result
}
#[tauri::command]
async fn credential_prepare(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, CommandError> {
    fixture_command!(state, Forbidden, observed, CommandError::from(AssetError::new(Reason::Unqualified)));
    installed_session_command!(state, Prepare, session_observed);
    let result = async {
        asset_window(&webview)?; let args = asset_commands::prepare(asset_body(&request)?)?;
        installed_session_input!(session_observed,session_prepare_input,&args);
        let id = state.document.prepare(args)?;
        let document = state.document.clone(); drop(state); drop(request);
        // This waiter owns neither Fields nor an original operation handle.
        // Keep request-drop-before-await; Tauri may still retain its admitted
        // IPC body, so this is not a prompt physical-erasure claim.
        document.prepared(id).await
    }.await;
    installed_session_result!(session_observed, Prepare, &result); result
}
// Only this fixed nonsecret status DTO is serialized. On unsupported targets
// the vault child is absent and the whole closed command refuses; no fallback
// tool, key material, path or generic process API is admitted.
#[tauri::command]
async fn upload_key_status(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    {
        let args = crate::asset_session::upload_key_controls::context_request(asset_body(&request)?)?;
        serde_json::to_value(state.document.upload_key_status(args)?).map_err(|_| AssetError::invalid())
    }
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))))]
    { let _ = (request, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}
#[tauri::command]
async fn upload_key_prepare(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper")))]
    {
        let args = crate::asset_session::upload_key_controls::context_request(asset_body(&request)?)?;
        let location = app.path().app_local_data_dir().map_err(|_| AssetError::new(Reason::ExclusionUnconfirmed))?;
        let document = state.document.clone(); drop(state); drop(request);
        let result = document.prepare_upload_key_setup(args, &location).await?;
        serde_json::to_value(result).map_err(|_| AssetError::invalid())
    }
    #[cfg(not(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper"))))]
    { let _ = (app, request, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}
#[tauri::command]
async fn upload_key_create(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper")))]
    {
        let args = crate::asset_session::upload_key_controls::create_request(asset_body(&request)?)?;
        serde_json::to_value(state.document.create_upload_key(args)?).map_err(|_| AssetError::invalid())
    }
    #[cfg(not(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper"))))]
    { let _ = (request, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}

#[tauri::command]
async fn upload_key_recover(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Value, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper")))]
    {
        let args = crate::asset_session::upload_key_controls::recovery_request(asset_body(&request)?)?;
        serde_json::to_value(state.document.recover_upload_key(args)?).map_err(|_| AssetError::invalid())
    }
    #[cfg(not(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper"))))]
    { let _ = (request, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}

#[tauri::command]
async fn vault_backup_export(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    let args = asset_commands::backup_export(asset_body(&request)?)?;
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    { state.document.choose_credential_backup_export(app, args.context_revision, args.record) }
    #[cfg(not(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    { let _ = (app, args, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}
#[tauri::command]
async fn vault_backup_import(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    asset_window(&webview)?;
    let args = asset_commands::backup_import(asset_body(&request)?)?;
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    { state.document.choose_credential_backup_import(app, args.context_revision) }
    #[cfg(not(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    { let _ = (app, args, state); Err(AssetError::new(Reason::UnsupportedPlatform)) }
}

#[tauri::command]
async fn vault_prepare_delete(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Delete, session_observed);
    let result=async { asset_window(&webview)?; let args = asset_commands::delete(asset_body(&request)?)?; state.document.prepare_delete(args) }.await;
    installed_session_result!(session_observed, Delete, &result); result
}
#[tauri::command]
async fn vault_commit(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Commit, session_observed);
    let result=async { asset_window(&webview)?; let token = asset_commands::preview_token(asset_body(&request)?)?;
        installed_session_input!(session_observed,session_confirmation_input,token,false); state.document.commit(token) }.await;
    installed_session_result!(session_observed, Commit, &result); result
}
#[tauri::command]
async fn vault_bind(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Bind, session_observed);
    let result=async { asset_window(&webview)?; let token = asset_commands::preview_token(asset_body(&request)?)?;
        installed_session_input!(session_observed,session_confirmation_input,token,true); state.document.bind(token) }.await;
    installed_session_result!(session_observed, Bind, &result); result
}
#[tauri::command]
async fn vault_discard(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Discard, session_observed);
    let result=async { asset_window(&webview)?; let id = asset_commands::discard(asset_body(&request)?)?; state.document.discard(id) }.await;
    installed_session_result!(session_observed, Discard, &result); result
}
#[tauri::command]
async fn vault_lock(webview: Webview, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<AssetStatus, AssetError> {
    fixture_command!(state, Forbidden, observed, AssetError::new(Reason::Unqualified));
    installed_session_command!(state, Lock, session_observed);
    let result=async { asset_window(&webview)?; asset_commands::lock(asset_body(&request)?)?; state.document.lock_session() }.await;
    installed_session_result!(session_observed, Lock, &result); result
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct PickerGuard { flag: Arc<AtomicBool>, document: Option<DocumentBinding> }
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl Drop for PickerGuard { fn drop(&mut self) { if let Some(document) = &self.document { document.compatibility_picker_end(); } self.flag.store(false, Ordering::SeqCst); } }
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[tauri::command]
async fn choose_project(state: State<'_, ShellState>) -> Result<Option<Project>, BridgeError> {
    not_closing(&state)?;
    if state.bridge.supervisor.stopping() || state.bridge.edits.stopping() { return Err(BridgeError::shutdown()); }
    if state.picker.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return Err(BridgeError::new("busy", "A native project picker is already open."));
    }
    let mut guard = PickerGuard { flag: state.picker.clone(), document: None };
    state.document.compatibility_picker_begin()?;
    guard.document = Some(state.document.clone());
    not_closing(&state)?;
    let document = state.document.clone();
    // A renderer going away cannot abandon the Rust picker/selection owner.
    tauri::async_runtime::spawn(async move {
        let _guard = guard;
        match rfd::AsyncFileDialog::new().set_title("Choose a mobile project folder").pick_folder().await {
            None => Ok(None),
            Some(folder) => document.compatibility_picker_publish(folder.path().to_path_buf()).map(Some),
        }
    }).await.map_err(|_| BridgeError::new("picker_failed", "The native project picker did not settle normally."))?
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[tauri::command]
async fn choose_project(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Option<Project>, AssetError> {
    fixture_command!(state, Project, observed, AssetError::new(Reason::Unqualified));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"),
        target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    let mut selection = None;
    let result = async {
        asset_window(&webview)?; asset_commands::status(asset_body(&request)?)?;
        let id = state.document.choose_project(app)?;
        // Only an observer of the retained original operation; no path or native
        // handle belongs to this invoke future, even if the renderer disappears.
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation",
            not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"),
            target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
        { state.document.installed_macos_project_result(id, &mut selection).await }
        #[cfg(not(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation",
            not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"),
            target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"))))]
        { state.document.project_result(id).await }
    }.await;
    fixture_result!(observed, project, &result);
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.project_result(&result); }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation",
        not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"),
        target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    // The original result released its document guard before this Record
    // callback. Never look up a possibly replaced slot from the observer.
    if let Some(q) = &state.observation { q.project_result(&result, selection.as_ref()); }
    result
}

#[tauri::command]
async fn choose_project_path(webview: Webview, app: tauri::AppHandle, request: tauri::ipc::Request<'_>, state: State<'_, ShellState>) -> Result<Option<asset_commands::ProjectPathResult>, BridgeError> {
    fixture_command!(state, Forbidden, observed, asset_commands::project_path_error(Reason::Unqualified));
    let result: Result<Option<asset_commands::ProjectPathResult>, AssetError> = async {
        asset_window(&webview)?;
        let args = asset_commands::choose_project_path(asset_body(&request)?)?;
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
            any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"),
                feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
        if let Some(q) = &state.observation { q.path_request(&args); }
        let owner = state.document.choose_project_path(app, args)?;
        state.document.project_path_result(owner).await
    }.await;
    let result = result.map_err(|error| asset_commands::project_path_error(error.reason));
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
        any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"),
            feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
    if let Some(q) = &state.observation { q.path_result(&result); }
    result
}

fn trusted_document(url: &tauri::Url) -> bool {
    // Tauri special-cases App("index.html") to the base app URL. Accept its
    // native empty/root-path normalization, not arbitrary same-origin assets.
    let origin = if cfg!(windows) {
        url.scheme() == "http" && url.host_str() == Some("tauri.localhost")
    } else {
        url.scheme() == "tauri" && url.host_str() == Some("localhost")
    };
    origin && url.username().is_empty() && url.password().is_none() && url.port().is_none()
        && url.query().is_none() && url.fragment().is_none() && matches!(url.path(), "" | "/")
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct RepositorySummaryRelayGuard { document: DocumentBinding, closed: bool }
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for RepositorySummaryRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.repository_summary_relay_lost(); } }
}
struct LocalHistoryRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for LocalHistoryRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.local_release_history_relay_lost(); } }
}
struct AppleProvisioningRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for AppleProvisioningRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.apple_provisioning_relay_lost(); } }
}
struct StorePreflightRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for StorePreflightRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.local_store_preflight_relay_lost(); } }
}
struct StorePrepareRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for StorePrepareRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.local_store_prepare_relay_lost(); } }
}
struct StoreExecuteRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for StoreExecuteRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.local_store_execute_relay_lost(); } }
}
struct StoreReconcileRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for StoreReconcileRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.local_store_reconcile_relay_lost(); } }
}
struct PreflightRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for PreflightRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.offline_preflight_relay_lost(); } }
}
struct ProjectRecoveryRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for ProjectRecoveryRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.project_recovery_relay_lost(); } }
}
struct ToolAcquisitionRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for ToolAcquisitionRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.tool_acquisition_relay_lost(); } }
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct AgentStoreRelayGuard {document:DocumentBinding,closed:bool}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for AgentStoreRelayGuard{fn drop(&mut self){if !self.closed{self.document.agent_store_relay_lost();self.document.agent_tool_setup_relay_lost();}}}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct AgentAppleRelayGuard {document:DocumentBinding,closed:bool}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for AgentAppleRelayGuard{fn drop(&mut self){if !self.closed{self.document.agent_apple_relay_lost();}}}
struct AndroidBuildRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for AndroidBuildRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.android_build_relay_lost(); } }
}
struct IOSArchiveRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for IOSArchiveRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.ios_archive_relay_lost(); } }
}
struct ArtifactInspectionRelayGuard { document: DocumentBinding, closed: bool }
impl Drop for ArtifactInspectionRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.artifact_inspection_relay_lost(); } }
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct GitIndexRelayGuard { document: DocumentBinding, closed: bool }
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for GitIndexRelayGuard {fn drop(&mut self){if !self.closed {self.document.git_index_relay_lost();}}}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct IdentityActionsRelayGuard { document: DocumentBinding, closed: bool }
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for IdentityActionsRelayGuard {
    fn drop(&mut self) { if !self.closed { self.document.identity_actions_relay_lost(); } }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct VersionReserveRelayGuard { document:DocumentBinding, slot:Arc<crate::asset_session::ReserveRelay>, closed:bool }
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for VersionReserveRelayGuard {fn drop(&mut self){if !self.closed {self.slot.lost(&self.document);}}}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct GitHubActionRelayGuard {document:DocumentBinding,closed:bool}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for GitHubActionRelayGuard {fn drop(&mut self){if !self.closed {self.document.github_action_agent_relay_closed();}}}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct PlayCleanupRelayGuard {document:DocumentBinding,closed:bool}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for PlayCleanupRelayGuard {fn drop(&mut self){if !self.closed {self.document.play_cleanup_agent_relay_closed();}}}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct UploadKeyRelayGuard {document:DocumentBinding,slot:Arc<crate::asset_session::UploadKeyRelay>,closed:bool}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for UploadKeyRelayGuard {fn drop(&mut self){if !self.closed{self.slot.lost(&self.document);}}}
#[deny(unused_variables, unused_assignments)]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct VersionEditAgentRelayGuard(crate::asset_session::DocumentBinding);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for VersionEditAgentRelayGuard{fn drop(&mut self){self.0.agent_version_edit_relay_lost();}}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct ConfigurationAgentRelayGuard(crate::asset_session::DocumentBinding);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for ConfigurationAgentRelayGuard{fn drop(&mut self){self.0.agent_configuration_relay_lost();self.0.agent_initialization_relay_lost();self.0.agent_workflow_edit_relay_lost();self.0.agent_metadata_text_relay_lost();self.0.agent_metadata_images_relay_lost();}}

fn serialized_status_changed<T: serde::Serialize>(sent: &mut Option<Vec<u8>>, status: &T) -> bool {
    match serde_json::to_vec(status) {
        Ok(bytes) if sent.as_deref() == Some(bytes.as_slice()) => false,
        Ok(bytes) => {
            *sent = Some(bytes);
            true
        }
        Err(_) => true,
    }
}

fn start_relay(app: tauri::AppHandle, edits: EditOwner, document: DocumentBinding, mut stop: watch::Receiver<bool>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] reserve:Arc<crate::asset_session::ReserveRelay>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key:Arc<crate::asset_session::UploadKeyRelay>) -> (tauri::async_runtime::JoinHandle<()>, oneshot::Sender<()>) {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let reserve_guard=VersionReserveRelayGuard {document:document.clone(),slot:reserve.clone(),closed:false};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let play_cleanup_guard=PlayCleanupRelayGuard{document:document.clone(),closed:false};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let github_action_guard=GitHubActionRelayGuard{document:document.clone(),closed:false};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let upload_key_guard=UploadKeyRelayGuard {document:document.clone(),slot:upload_key.clone(),closed:false};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let identity_actions_guard = IdentityActionsRelayGuard { document: document.clone(), closed: false };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let git_index_guard = GitIndexRelayGuard { document: document.clone(), closed: false };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let repository_summary_guard = RepositorySummaryRelayGuard { document: document.clone(), closed: false };
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let configuration_guard=ConfigurationAgentRelayGuard(document.clone());
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let version_edit_guard=VersionEditAgentRelayGuard(document.clone());
    let mut revisions = edits.subscribe();
    let mut assets = document.subscribe();
    let mut diagnostics = document.environment_diagnostics_subscribe();
    let mut local_history = document.local_release_history_subscribe();
    let local_history_guard = LocalHistoryRelayGuard { document: document.clone(), closed: false };
    let mut apple_provisioning = document.apple_provisioning_subscribe();
    let apple_provisioning_guard = AppleProvisioningRelayGuard { document: document.clone(), closed: false };
    let mut local_store = document.local_store_preflight_subscribe();
    let mut local_store_prepare = document.local_store_prepare_subscribe();
    let mut local_store_execute = document.local_store_execute_subscribe();
    let mut local_store_reconcile = document.local_store_reconcile_subscribe();
    let local_store_guard = StorePreflightRelayGuard { document: document.clone(), closed: false };
    let local_store_prepare_guard = StorePrepareRelayGuard { document: document.clone(), closed: false };
    let local_store_execute_guard = StoreExecuteRelayGuard { document: document.clone(), closed: false };
    let local_store_reconcile_guard = StoreReconcileRelayGuard { document: document.clone(), closed: false };
    let mut preflight = document.offline_preflight_subscribe();
    let preflight_guard = PreflightRelayGuard { document: document.clone(), closed: false }; // Before spawn/unpolled task loss.
    let mut project_recovery = document.project_recovery_subscribe();
    let project_recovery_guard = ProjectRecoveryRelayGuard { document: document.clone(), closed: false };
    let mut android_build = document.android_build_subscribe();
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let agent_store_guard=AgentStoreRelayGuard{document:document.clone(),closed:false};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let agent_apple_guard=AgentAppleRelayGuard{document:document.clone(),closed:false};
    let android_build_guard = AndroidBuildRelayGuard { document: document.clone(), closed: false }; // Before spawn/unpolled task loss.
    let mut tool_acquisition = document.tool_acquisition_subscribe();
    let tool_acquisition_guard = ToolAcquisitionRelayGuard { document: document.clone(), closed: false }; // Same retained relay, before spawn.
    let mut artifact_inspection = document.artifact_inspection_subscribe();
    let artifact_inspection_guard = ArtifactInspectionRelayGuard { document: document.clone(), closed: false };
    let mut ios_archive = document.ios_archive_subscribe();
    let ios_archive_guard = IOSArchiveRelayGuard { document: document.clone(), closed: false }; // Before spawn/unpolled task loss.
    #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
    let removal_notice=document.removal_notice_runtime();
    let (start, enter) = oneshot::channel();
    let handle = tauri::async_runtime::spawn(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut identity_actions_guard = identity_actions_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut reserve_guard=reserve_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut play_cleanup_guard=play_cleanup_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut github_action_guard=github_action_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut upload_key_guard=upload_key_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut git_index_guard = git_index_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut repository_summary_guard = repository_summary_guard;
        let mut local_history_guard = local_history_guard;
        let mut local_history_revision = None;
        let mut local_history_relay_failed = false;
        let mut apple_provisioning_guard = apple_provisioning_guard;
        let mut apple_provisioning_revision = None;
        let mut apple_provisioning_relay_failed = false;
        let mut local_store_guard = local_store_guard;
        let mut local_store_prepare_guard = local_store_prepare_guard;
        let mut local_store_execute_guard = local_store_execute_guard;
        let mut local_store_reconcile_guard = local_store_reconcile_guard;
        let mut local_store_revision = None;
        let mut local_store_prepare_revision = None;
        let mut local_store_execute_revision = None;
        let mut local_store_reconcile_revision = None;
        let mut local_store_relay_failed = false;
        let mut local_store_prepare_relay_failed = false;
        let mut local_store_execute_relay_failed = false;
        let mut local_store_reconcile_relay_failed = false;
        let mut preflight_guard = preflight_guard;
        let mut android_build_guard = android_build_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut agent_store_guard=agent_store_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut agent_apple_guard=agent_apple_guard;
        let mut tool_acquisition_guard = tool_acquisition_guard;
        let mut project_recovery_guard = project_recovery_guard;
        let mut artifact_inspection_guard = artifact_inspection_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let _configuration_guard=configuration_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let _version_edit_guard=version_edit_guard;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut version_edit_key=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut version_prepare_key=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut version_reserve_review_key=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut apple_prepare_key=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut configuration_revision=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut initialization_agent_revision=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut workflow_edit_agent_revision=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut metadata_text_revision=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut metadata_images_agent_snapshot=None;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut metadata_images_prepare_key=None;
        let mut ios_archive_guard = ios_archive_guard;
        if enter.await.is_err() { return; }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let application_history = app.state::<ShellState>().bridge.application_service.clone();
        let mut initialization_revision = None;
        let mut metadata_revision = None;
        let mut images_edit_revision = None;
        let mut images_selection_revision = None;
        let mut release_version_revision = None;
        let mut project_identity_revision = None;
        let mut diagnostics_revision = None;
        let mut github_preflight_revision = None;
        // #66 / #186: these statuses have no relay revision key (or carry live
        // review countdowns); emit only when the serialized payload changes
        // (subscribers read Status explicitly after subscribing, so suppressed
        // idle duplicates carry no information).
        let mut edit_status_sent: Option<Vec<u8>> = None;
        let mut workflow_edit_status_sent: Option<Vec<u8>> = None;
        let mut asset_status_sent: Option<Vec<u8>> = None;
        let mut github_connection_sent: Option<Vec<u8>> = None;
        let mut github_release_revision = None;
        let mut github_setup_revision = None;
        let mut github_publication_revision = None;
        let mut repository_create_revision = None;
        let mut pull_request_revision = None;
        let mut actions_retry_revision = None;
        let mut play_cleanup_revision=None;
        let mut github_activity_revision = None;
        let mut github_history_revision = None;
        let mut preflight_revision = None;
        let mut preflight_relay_failed = false;
        let mut project_recovery_revision = None;
        let mut project_recovery_relay_failed = false;
        let mut android_build_revision = None;
        let mut android_catalog_revision = None;
        let mut android_sources_revision = None;
        let mut android_registration_revision = None;
        let mut android_service_revision = None;
        let mut android_build_relay_failed = false;
        let mut tool_acquisition_revision = None;
        let mut tool_acquisition_relay_failed = false;
        let mut artifact_inspection_revision = None;
        let mut artifact_inspection_relay_failed = false;
        let mut ios_archive_revision = None;
        let mut ios_archive_relay_failed = false;
        #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
        let mut removal_notice_open=removal_notice.is_some();
        loop {
            if *stop.borrow() {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
                    document.play_cleanup_agent_relay_closed(); play_cleanup_guard.closed=true; document.github_action_agent_relay_closed();github_action_guard.closed=true; agent_store_guard.closed=true;agent_apple_guard.closed=true;
                    reserve.close(&document); reserve.join_finished(&document).await; reserve_guard.closed=true;
                    upload_key.close(&document); upload_key.join_finished(&document).await; upload_key_guard.closed=upload_key.returned().await;
                }
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] { identity_actions_guard.closed = true; git_index_guard.closed = true; repository_summary_guard.closed = true; } preflight_guard.closed = true; apple_provisioning_guard.closed = true; local_store_guard.closed = true; local_store_prepare_guard.closed = true; local_store_execute_guard.closed = true; local_store_reconcile_guard.closed = true; local_history_guard.closed = true; android_build_guard.closed = true; project_recovery_guard.closed = true; ios_archive_guard.closed = true; artifact_inspection_guard.closed = true; tool_acquisition_guard.closed = true; return; }
            #[cfg(all(target_os="macos",target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"),feature="macos-installed-desktop-image"))]
            document.finish_macos_maintenance(app.clone());
            // Optional history performs bounded synchronous service IO only
            // here, with no Document/Edit registry/Host inbox mutex held. This
            // SAME retained relay owns the call; no detached writer is created.
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let _ = application_history.publish_identity_history();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(status)=document.agent_version_edit_status(None){
                let key=(status.grant_id.clone(),status.live,status.request.as_ref().map(|r|(r.origin.request_id.clone(),r.revision,r.phase)));
                if version_edit_key.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,"mrk:agent-version-edit",&status);version_edit_key=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_version_reserve_review_status(MAIN_WINDOW,None){
                let key=(status.origin.clone(),status.revision);
                if version_reserve_review_key.as_ref()!=Some(&key){let _=app.emit_to(MAIN_WINDOW,"mrk:agent-version-reserve-review",&status);version_reserve_review_key=Some(key);}
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_version_prepare_status(None){
                let key=(status.origin.clone(),status.revision);
                if version_prepare_key.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,"mrk:agent-version-edit",serde_json::json!({"kind":"preparation","request":status}));version_prepare_key=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_initialization_relay(){
                let key=(status.service_instance.clone(),status.request.as_ref().map(|s|(s.origin.clone(),s.revision)));
                if initialization_agent_revision.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,crate::service_initialization_protocol::EVENT,&status);initialization_agent_revision=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_workflow_edit_relay(){
                let key=(status.service_instance.clone(),status.request.as_ref().map(|s|(s.origin.clone(),s.revision)));
                if workflow_edit_agent_revision.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,crate::service_workflow_edit_protocol::EVENT,&status);workflow_edit_agent_revision=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_configuration_relay(){
                let key=(status.service_instance.clone(),status.revision);
                if configuration_revision.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,"mrk:agent-configuration",&status);
                    configuration_revision=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_metadata_text_relay(){
                let key=(status.service_instance.clone(),status.revision);
                if metadata_text_revision.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,"mrk:agent-metadata-text",&status);
                    metadata_text_revision=Some(key);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_metadata_images_relay(){
                let mut comparison=status.clone();comparison.remaining_ms=0;
                if metadata_images_agent_snapshot.as_ref()!=Some(&comparison){
                    let _=app.emit_to(MAIN_WINDOW,crate::service_metadata_images_protocol::EVENT,&status);
                    metadata_images_agent_snapshot=Some(comparison);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(Some(status))=document.agent_metadata_images_prepare_status(None){
                let key=(status.origin.clone(),status.revision);
                if metadata_images_prepare_key.as_ref()!=Some(&key){
                    let _=app.emit_to(MAIN_WINDOW,crate::service_metadata_images_prepare_protocol::EVENT,&status);
                    metadata_images_prepare_key=Some(key);
                }
            }
            // Fixed DATA tap in this SAME retained relay; no new task, Git
            // command, status IPC, Store write or native read is introduced.
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.service_repository_summary_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.service_identity_actions_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.play_cleanup_agent_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.github_action_agent_tick(app.path().app_local_data_dir().ok());
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            upload_key.tick(&document, &app).await;
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            match app.path().app_local_data_dir() {
                Ok(location)=>reserve.tick(&document,&location).await,
                Err(_)=>reserve.lost(&document),
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            match app.path().app_local_data_dir() {Ok(location)=>document.service_git_index_tick(&location),Err(_)=>document.git_index_relay_lost()};
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if !preflight_relay_failed { document.service_local_checks_tick(); }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if !android_build_relay_failed { document.service_android_builds_tick(); }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.service_store_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.service_apple_provisioning_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Ok(access)=document.agent_apple_prepare_access(MAIN_WINDOW){
                if let Some(status)=access.status{
                    let key=(status.origin.clone(),status.revision);
                    if apple_prepare_key.as_ref()!=Some(&key){
                        if app.emit_to(MAIN_WINDOW,crate::service_apple_provisioning_prepare_protocol::EVENT,&status).is_err(){document.agent_apple_relay_lost();}
                        apple_prepare_key=Some(key);
                    }
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            document.service_tool_setup_tick();
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if !ios_archive_relay_failed { document.service_ios_archives_tick(); }
            // status() releases its native locks before any renderer callback.
            // Events are best effort: the UI subscribes then fetches status and
            // orders both by native revision, never by arrival time.
            if let Ok(status) = edits.status() {
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
                if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.edit_status(&status, &edits); }
                if serialized_status_changed(&mut edit_status_sent, &status) {
                    let _ = app.emit_to(MAIN_WINDOW, EDIT_EVENT, &status);
                }
            }
            #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() {
                #[cfg(target_os="macos")] q.tick_original(&app).await;
                #[cfg(not(target_os="macos"))] q.tick(&app);
            }
            if let Ok(status) = edits.workflow_status() {
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
                if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.workflow_status(&status, &edits); }
                if serialized_status_changed(&mut workflow_edit_status_sent, &status) {
                    let _ = app.emit_to(MAIN_WINDOW, WORKFLOW_EDIT_EVENT, &status);
                }
            }
            // Public before/after text can be large. Emit metadata only when
            // original owner state changes, not on each 100ms observer tick.
            // Clients subscribe first, fetch status, and count down from that
            // receipt. Native deadlines still belong to the original owner.
            let revision = *revisions.borrow();
            if initialization_revision != Some(revision) {
                if let Ok(status) = edits.initialization_status() {
                    initialization_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, crate::project_initialization_edit_protocol::EVENT, &status);
                }
            }
            if metadata_revision != Some(revision) {
                if let Ok(status) = edits.metadata_text_status() {
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
                    if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.metadata_edit_status(&status, &edits); }
                    metadata_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, metadata_text_wire::EVENT, &status);
                }
            }
            if project_identity_revision != Some(revision) {
                if let Ok(status) = edits.identity_status() {
                    project_identity_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, crate::project_identity_edit_protocol::EVENT, &status);
                }
            }
            if release_version_revision != Some(revision) {
                if let Ok(status) = edits.release_version_status() {
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))))]
                    if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.version_edit_status(&status, &edits); }
                    release_version_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, release_version_wire::EVENT, &status);
                }
            }
            if images_edit_revision != Some(revision) {
                if let Ok(status) = edits.metadata_images_status() {
                    images_edit_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, images_wire::EVENT, &status);
                }
            }
            // The existing relay observes BOTH edit and document subscriptions.
            // Capability-only changes synchronize the image selection revision;
            // neither an event nor this observer creates selection authority.
            if let Ok(status) = document.metadata_images_selection_status() {
                if images_selection_revision != Some(status.status_revision) {
                    images_selection_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, images_wire::SELECTION_EVENT, &status);
                }
            }
            let status = document.status();
            if let Ok(bytes) = serde_json::to_vec(&status) {
                if asset_status_sent.as_deref() != Some(bytes.as_slice()) {
                    let _ = app.emit_to(MAIN_WINDOW, ASSET_EVENT, &status); asset_status_sent = Some(bytes);
                }
            } else { let _ = app.emit_to(MAIN_WINDOW, ASSET_EVENT, &status); }
            let status = document.github_connection_status();
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.github_status(&status); q.github_relay(&app).await; }
            if let Ok(bytes) = serde_json::to_vec(&status) {
                if github_connection_sent.as_deref() != Some(bytes.as_slice()) {
                    let _ = app.emit_to(MAIN_WINDOW, github_connection_wire::EVENT, &status); github_connection_sent = Some(bytes);
                }
            } else { let _ = app.emit_to(MAIN_WINDOW, github_connection_wire::EVENT, &status); }
            let status = document.github_preflight_status();
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.preflight_status(&status); }
            if github_preflight_revision != Some(status.revision) {
                github_preflight_revision = Some(status.revision);
                let _ = app.emit_to(MAIN_WINDOW, crate::github_preflight_protocol::EVENT, &status);
            }
            let status = document.github_release_status();
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol",
                not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"),
                target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() { q.release_status(&status); }
            if github_release_revision != Some(status.revision) {
                github_release_revision = Some(status.revision);
                let _ = app.emit_to(MAIN_WINDOW, crate::github_release_protocol::EVENT, &status);
            }
            let status = document.github_remote_setup_status();
            if github_setup_revision != Some(status.revision) {
                github_setup_revision = Some(status.revision);
                let _ = app.emit_to(MAIN_WINDOW, crate::github_setup_protocol::EVENT, &status);
            }
            let status=document.github_publication_status();
            if github_publication_revision!=Some(status.revision){
                github_publication_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_publication_protocol::EVENT,&status);
            }
            let status=document.repository_create_status();
            if repository_create_revision!=Some(status.revision){
                repository_create_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_repository_create_protocol::EVENT,&status);
            }
            let status=document.pull_request_status();
            if pull_request_revision!=Some(status.revision){
                pull_request_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_pull_request_protocol::EVENT,&status);
            }
            let status=document.actions_retry_status();
            if actions_retry_revision!=Some(status.revision){
                actions_retry_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_actions_retry_protocol::EVENT,&status);
            }
            let status=document.play_cleanup_status();
            if play_cleanup_revision!=Some(status.revision){
                play_cleanup_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_play_cleanup_protocol::EVENT,&status);
            }
            let status=document.github_activity_status();
            if github_activity_revision!=Some(status.revision){
                github_activity_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_activity_protocol::EVENT,&status);
            }
            let status=document.github_history_status();
            if github_history_revision!=Some(status.revision){
                github_history_revision=Some(status.revision);
                let _=app.emit_to(MAIN_WINDOW,crate::github_history_protocol::EVENT,&status);
            }
            if let Ok(status) = document.environment_diagnostics_status() {
                if diagnostics_revision != Some(status.status_revision) {
                    diagnostics_revision = Some(status.status_revision);
                    let _ = app.emit_to(MAIN_WINDOW, crate::environment_diagnostics_protocol::EVENT, &status);
                }
            }
            if !local_history_relay_failed {
                match document.local_release_history_status() {
                    Ok(status) => if local_history_revision != Some(status.status_revision) {
                        local_history_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::local_release_history_protocol::EVENT, &status).is_err() {
                            local_history_relay_failed=true;document.local_release_history_relay_lost();
                        }
                    },
                    Err(_) => {local_history_relay_failed=true;document.local_release_history_relay_lost();},
                }
            }
            if !apple_provisioning_relay_failed {
                match document.status_apple_provisioning() {
                    Ok(status) => if apple_provisioning_revision != Some(status.status_revision) {
                        apple_provisioning_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::apple_provisioning_protocol::EVENT, &status).is_err() {
                            apple_provisioning_relay_failed=true;document.apple_provisioning_relay_lost();
                        }
                    },
                    Err(_) => {apple_provisioning_relay_failed=true;document.apple_provisioning_relay_lost();},
                }
            }
            if !local_store_relay_failed {
                match document.local_store_preflight_status() {
                    Ok(status) => if local_store_revision != Some(status.status_revision) {
                        local_store_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::local_store_preflight_protocol::EVENT, &status).is_err() {
                            local_store_relay_failed=true;document.local_store_preflight_relay_lost();
                        }
                    },
                    Err(_) => {local_store_relay_failed=true;document.local_store_preflight_relay_lost();},
                }
            }
            if !local_store_prepare_relay_failed {
                match document.local_store_prepare_status() {
                    Ok(status) => if local_store_prepare_revision != Some(status.status_revision) {
                        local_store_prepare_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::local_store_prepare_protocol::EVENT, &status).is_err() {
                            local_store_prepare_relay_failed=true;document.local_store_prepare_relay_lost();
                        }
                    },
                    Err(_) => {local_store_prepare_relay_failed=true;document.local_store_prepare_relay_lost();},
                }
            }
            if !local_store_execute_relay_failed {
                match document.local_store_execute_status() {
                    Ok(status) => if local_store_execute_revision != Some(status.status_revision) {
                        local_store_execute_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::local_store_execute_protocol::EVENT, &status).is_err() {
                            local_store_execute_relay_failed=true;document.local_store_execute_relay_lost();
                        }
                    },
                    Err(_) => {local_store_execute_relay_failed=true;document.local_store_execute_relay_lost();},
                }
            }
            if !local_store_reconcile_relay_failed {
                match document.local_store_reconcile_status() {
                    Ok(status) => if local_store_reconcile_revision != Some(status.status_revision) {
                        local_store_reconcile_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::local_store_reconcile_protocol::EVENT, &status).is_err() {
                            local_store_reconcile_relay_failed=true;document.local_store_reconcile_relay_lost();
                        }
                    },
                    Err(_) => {local_store_reconcile_relay_failed=true;document.local_store_reconcile_relay_lost();},
                }
            }
            if !preflight_relay_failed {
                if let Ok(status) = document.offline_preflight_status() {
                    if preflight_revision != Some(status.status_revision) {
                        preflight_revision = Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW, crate::offline_preflight_protocol::EVENT, &status).is_err() {
                            preflight_relay_failed = true; document.offline_preflight_relay_lost();
                        }
                    }
                }
            }
            if !android_build_relay_failed {
                match document.android_build_status() {
                    Ok(status) => {
                        if android_build_revision != Some(status.status_revision) {
                            android_build_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::android_build_protocol::EVENT, &status).is_err() {
                                android_build_relay_failed = true; document.android_build_relay_lost();
                            }
                        }
                    },
                    Err(_) => { android_build_relay_failed = true; document.android_build_relay_lost(); },
                }
            }
            if !android_build_relay_failed {
                match document.android_toolchain_catalog_status() {
                    Ok(status) => {
                        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                        application_history.publish_android_tools_catalogue(&status); // Original status has dropped native locks.
                        if android_catalog_revision != Some(status.status_revision) {
                            android_catalog_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::android_toolchain_catalog::EVENT, &status).is_err() {
                                android_build_relay_failed = true; document.android_build_relay_lost();
                            }
                        }
                    },
                    Err(_) => { android_build_relay_failed = true; document.android_build_relay_lost(); },
                }
            }
            if !android_build_relay_failed {
                match document.android_tool_sources_status() {
                    Ok(status) => {
                        if android_sources_revision != Some(status.status_revision) {
                            android_sources_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::android_tool_sources::EVENT, &status).is_err() {
                                android_build_relay_failed = true; document.android_build_relay_lost();
                            }
                        }
                    },
                    Err(_) => { android_build_relay_failed = true; document.android_build_relay_lost(); },
                }
            }
            if !android_build_relay_failed {
                match document.android_tool_service_status(){
                    Ok(status)=>{if android_service_revision!=Some(status.status_revision){
                        android_service_revision=Some(status.status_revision);
                        if app.emit_to(MAIN_WINDOW,crate::android_registration_app_protocol::SERVICE_EVENT,&status).is_err(){
                            android_build_relay_failed=true;document.android_build_relay_lost();
                        }
                    }},
                    Err(_)=>{android_build_relay_failed=true;document.android_build_relay_lost();}
                }
            }
            if !android_build_relay_failed {
                match document.android_tool_registration_status() {
                    Ok(status) => {
                        if android_registration_revision != Some(status.status_revision) {
                            android_registration_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::android_registration_app_protocol::EVENT, &status).is_err() {
                                android_build_relay_failed = true; document.android_build_relay_lost();
                            }
                        }
                    },
                    Err(_) => { android_build_relay_failed = true; document.android_build_relay_lost(); },
                }
            }
            if !project_recovery_relay_failed {
                match document.project_recovery_status() {
                    Ok(status) => {
                        if project_recovery_revision != Some(status.status_revision) {
                            project_recovery_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::project_recovery_protocol::EVENT, &status).is_err() {
                                project_recovery_relay_failed = true; document.project_recovery_relay_lost();
                            }
                        }
                    },
                    Err(_) => { project_recovery_relay_failed = true; document.project_recovery_relay_lost(); },
                }
            }
            if !ios_archive_relay_failed {
                match document.ios_archive_status() {
                    Ok(status) => {
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
                        if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() {
                            q.ios_status(&status, &app.state::<ShellState>().bridge.ios_archive);
                        }
                        if ios_archive_revision != Some(status.status_revision) {
                            ios_archive_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::ios_archive_protocol::EVENT, &status).is_err() {
                                ios_archive_relay_failed = true; document.ios_archive_relay_lost();
                            }
                        }
                    },
                    Err(_) => { ios_archive_relay_failed = true; document.ios_archive_relay_lost(); },
                }
            }
            if !tool_acquisition_relay_failed {
                match document.tool_acquisition_status() {
                    Ok(status) => {
                        if tool_acquisition_revision != Some(status.status_revision) {
                            tool_acquisition_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::tool_acquisition_protocol::EVENT, &status).is_err() {
                                tool_acquisition_relay_failed = true; document.tool_acquisition_relay_lost();
                            }
                        }
                    },
                    Err(_) => { tool_acquisition_relay_failed = true; document.tool_acquisition_relay_lost(); },
                }
            }
            if !artifact_inspection_relay_failed {
                match document.artifact_inspection_status() {
                    Ok(status) => {
                        if artifact_inspection_revision != Some(status.status_revision) {
                            artifact_inspection_revision = Some(status.status_revision);
                            if app.emit_to(MAIN_WINDOW, crate::artifact_inspection_protocol::EVENT, &status).is_err() {
                                artifact_inspection_relay_failed = true; document.artifact_inspection_relay_lost();
                            }
                        }
                    },
                    Err(_) => { artifact_inspection_relay_failed = true; document.artifact_inspection_relay_lost(); },
                }
            }
            // One bounded native inbox in this SAME relay. The 16-byte value
            // is only an insecure hint: no path/clock/consent reaches Prepare.
            // Absent/non-installed/retired observers add no polling loop.
            let removal_hint=async {
                #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
                if removal_notice_open{if let Some(notice)=&removal_notice{
                    return std::future::poll_fn(|cx|notice.poll_hint(cx)).await;
                }}
                std::future::pending::<Option<[u8;16]>>().await
            };
            tokio::select! {
                biased;
                result = stop.changed() => { if result.is_err() { return; } if *stop.borrow() {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] {
                    document.play_cleanup_agent_relay_closed(); play_cleanup_guard.closed=true; document.github_action_agent_relay_closed();github_action_guard.closed=true; agent_store_guard.closed=true;agent_apple_guard.closed=true;
                    reserve.close(&document); reserve.join_finished(&document).await; reserve_guard.closed=true;
                    upload_key.close(&document); upload_key.join_finished(&document).await; upload_key_guard.closed=upload_key.returned().await;
                }
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] { identity_actions_guard.closed = true; git_index_guard.closed = true; repository_summary_guard.closed = true; } preflight_guard.closed = true; apple_provisioning_guard.closed = true; local_store_guard.closed = true; local_store_prepare_guard.closed = true; local_store_execute_guard.closed = true; local_store_reconcile_guard.closed = true; local_history_guard.closed = true; android_build_guard.closed = true; project_recovery_guard.closed = true; ios_archive_guard.closed = true; artifact_inspection_guard.closed = true; tool_acquisition_guard.closed = true; return; } },
                result = revisions.changed() => { if result.is_err() { return; } },
                result = assets.changed() => { if result.is_err() { return; } },
                result = diagnostics.changed() => { if result.is_err() { return; } },
                result = local_history.changed() => { if result.is_err() { return; } },
                result = apple_provisioning.changed() => { if result.is_err() { return; } },
                result = local_store.changed() => { if result.is_err() { return; } },
                result = local_store_prepare.changed() => { if result.is_err() { return; } },
                result = local_store_execute.changed() => { if result.is_err() { return; } },
                result = local_store_reconcile.changed() => { if result.is_err() { return; } },
                result = preflight.changed() => { if result.is_err() { return; } },
                result = android_build.changed() => { if result.is_err() { return; } },
                result = tool_acquisition.changed() => { if result.is_err() { return; } },
                result = project_recovery.changed() => { if result.is_err() { return; } },
                result = artifact_inspection.changed() => { if result.is_err() { return; } },
                result = ios_archive.changed() => { if result.is_err() { return; } },
                hint = removal_hint => {
                    #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
                    match hint{Some(id)=>{let _=begin_installed_macos_removal_hint(&app,id);},None=>removal_notice_open=false}
                    #[cfg(not(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image")))]
                    let _=hint;
                },
                // Observation only: status checks fixed original endpoints and
                // already-ended joins. It launches no operation or new clock.
                _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            }
        }
    });
    (handle, start)
}

async fn settle_relay(app: &tauri::AppHandle) -> bool {
    let state = app.state::<ShellState>(); state.relay_stop.send_replace(true);
    let mut book = state.relay.lock().await;
    if book.settled { return true; }
    // Await only a BORROW of the original retained handle. An observer's loss
    // cannot detach it. Even Err positively joins this data-only relay; it does
    // not change the independently established native/core result.
    let Some(handle) = book.handle.as_mut() else { return false; };
    let joined = handle.await;
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    if let Some(q) = &state.observation { q.relay_joined(joined.is_ok()); }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    if let Some(context) = &state.fixture { context.relay_joined(joined.is_ok()); }
    #[cfg(not(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
    let _ = joined;
    book.handle.take(); book.settled = true; true
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn start_exit_observer(app: tauri::AppHandle, document: DocumentBinding,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] reserve:Arc<crate::asset_session::ReserveRelay>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key:Arc<crate::asset_session::UploadKeyRelay>) -> (tauri::async_runtime::JoinHandle<()>, oneshot::Sender<()>) {
    let (start, enter) = oneshot::channel();
    let handle = tauri::async_runtime::spawn(async move {
        if enter.await.is_err() { return; }
        loop {
            // Borrow/join the SAME retained continuation before can_exit.
            // Neither continuation nor this join ever acquires RelayBook.
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            reserve.join_finished(&document).await;
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            upload_key.join_finished(&document).await;
            // One fixed app-level exit observer. can_exit only observes the
            // already-ended original quit coordinator; it starts no dialog or
            // business operation. Windows extends this SAME finality path with
            // retained original-STA controller/browser/UDF cleanup below.
            if document.can_exit() {
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                if let Some(q) = app.try_state::<Arc<installed_observation::Observation>>() {
                    if !q.github_exit(&app).await || !document.can_exit() { return; }
                }
                #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
                if !crate::asset_session::macos_removal::settle_notice_for_exit(&app,&document).await
                    ||!document.can_exit(){return;}
                if !settle_relay(&app).await || !document.can_exit() { return; }
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                {
                    // Every original edit is finished and the SAME relay was
                    // positively joined above. Drain captured terminal facts
                    // before closing the original service, including on quit.
                    // A history error remains in Host custody; cleanup MUST run.
                    document.drain_git_index_for_exit();
                    document.drain_identity_actions_for_exit();
                    document.drain_local_checks_for_exit();
                    document.drain_android_builds_for_exit();
                    document.drain_agent_store_for_exit();
                    document.drain_agent_tool_setup_for_exit();
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    document.drain_agent_apple_for_exit();
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    document.drain_ios_archives_for_exit();
                    app.state::<ShellState>().bridge.application_service.drain_identity_history_for_exit();
                    let report = app.state::<ShellState>().bridge.application_service.shutdown().await;
                    #[cfg(all(test,debug_assertions,feature="desktop-shell",feature="custom-protocol",feature="macos-installed-observation",not(feature="development-runtime"),not(feature="ubuntu-runtime-publisher"),not(feature="macos-installed-installer"),target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64")))]
                    if let Some(q)=app.try_state::<Arc<installed_observation::Observation>>(){
                        if !q.cli_host_shutdown(&report){return;}
                    }
                    if !report.settled() || !document.can_exit() {
                        diagnostic(b"MRK_CLI_HOST_EXIT=cleanup-unconfirmed\n");
                        return;
                    }
                }
                #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                if !owned_windows::settle_for_exit(&app, &document).await || !document.can_exit() { return; }
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                if let Some(context) = &app.state::<ShellState>().fixture {
                    if context.seal().await.is_err() { context.refuse(); return; }
                }
                app.state::<ShellState>().exit_ready.store(true, Ordering::SeqCst);
                app.exit(0); return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    (handle, start)
}

/// Existing native-owned callable seam. The UI delegates through the same
/// Document path, which independently refuses observer/non-image profiles.
/// Preparation status does not authorize Installer changes or claim qualification.
#[cfg(all(target_os="macos",target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"),feature="macos-installed-desktop-image"))]
pub(crate) fn begin_installed_macos_maintenance(app:&tauri::AppHandle,confirmation:&str)
    ->Result<crate::saved_command_owner::MacosMaintenanceStatus,BridgeError>{
    let state=app.try_state::<ShellState>().ok_or_else(||BridgeError::new(
        "macos_maintenance_unavailable","The original installed window is unavailable."))?;
    state.document.start_macos_maintenance(confirmation)
}

// Not an invoke/renderer API. Only the retained native observer's fixed inbox
// calls this; the caller cannot supply a path, raw deadline or authority.
#[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
fn begin_installed_macos_removal_hint(app:&tauri::AppHandle,id:[u8;16])->Result<(),BridgeError>{
    let state=app.try_state::<ShellState>().ok_or_else(||BridgeError::new(
        "macos_maintenance_unavailable","The original installed window is unavailable."))?;
    state.document.start_macos_removal_hint(id)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn request_shutdown(app: &tauri::AppHandle) { app.state::<ShellState>().document.request_quit(app.clone()); }

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn request_shutdown(app: &tauri::AppHandle) {
    let state = app.state::<ShellState>();
    // The native picker has no safe cancellation primitive. Keep its original
    // window/event-loop owner until the user selects or cancels it.
    if state.picker.load(Ordering::SeqCst) { return; }
    if state.closing.swap(true, Ordering::SeqCst) { return; }
    if state.picker.load(Ordering::SeqCst) {
        state.closing.store(false, Ordering::SeqCst);
        return;
    }
    if !state.document.compatibility_quit_begin() {
        state.closing.store(false, Ordering::SeqCst); return;
    }
    let bridge = state.bridge.clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        // Unconditional native confirmation protects all in-memory drafts.
        // Cancel stops nothing; an accepted Apply may already have committed.
        let choice = rfd::AsyncMessageDialog::new()
            .set_title("Quit and discard unsaved drafts?")
            .set_description("Unsaved in-memory changes will be lost. Choose Cancel to keep working, or OK to stop owned operations and wait for cleanup before quitting. A save already accepted may still complete; quitting does not undo committed files.")
            .set_buttons(rfd::MessageButtons::OkCancel)
            .set_level(rfd::MessageLevel::Warning)
            .show().await;
        if !matches!(choice, rfd::MessageDialogResult::Ok) {
            app.state::<ShellState>().document.compatibility_quit_result(false);
            app.state::<ShellState>().closing.store(false, Ordering::SeqCst);
            return;
        }
        app.state::<ShellState>().document.compatibility_quit_result(true);
        // No short circuit can skip another original owner's shutdown.
        let (passive, edit, diagnostics, preflight, android_build, project_recovery, ios_archive, artifact_inspection, tool_acquisition) = tokio::join!(bridge.supervisor.shutdown(), bridge.edits.shutdown(), bridge.diagnostics.shutdown(), bridge.preflight.shutdown(), bridge.android_build.shutdown(), bridge.project_recovery.shutdown(), bridge.ios_archive.shutdown(), bridge.artifact_inspection.shutdown(), bridge.tool_acquisition.shutdown());
        if passive.is_ok() && edit.is_ok() && diagnostics.is_ok() && preflight.is_ok() && android_build.is_ok() && project_recovery.is_ok() && ios_archive.is_ok() && artifact_inspection.is_ok() && tool_acquisition.is_ok()
            && bridge.supervisor.can_exit() && bridge.edits.can_exit() && bridge.diagnostics.can_exit() && bridge.preflight.can_exit() && bridge.android_build.can_exit() && bridge.project_recovery.can_exit() && bridge.ios_archive.can_exit() && (bridge.artifact_inspection.can_exit() && bridge.tool_acquisition.can_exit()) {
            if !settle_relay(&app).await { return; }
            if !(bridge.supervisor.can_exit() && bridge.edits.can_exit() && bridge.diagnostics.can_exit() && bridge.preflight.can_exit() && bridge.android_build.can_exit() && bridge.project_recovery.can_exit() && bridge.ios_archive.can_exit() && (bridge.artifact_inspection.can_exit() && bridge.tool_acquisition.can_exit())) { return; }
            app.state::<ShellState>().exit_ready.store(true, Ordering::SeqCst);
            app.exit(0);
        } else {
            let _ = rfd::AsyncMessageDialog::new().set_title("Operation cleanup is unconfirmed")
                .set_description("Original operation owners remain retained and new work is disabled. Keep this window open until cleanup settles. Closing again only rechecks existing owners; it does not repeat or undo an operation.")
                .set_level(rfd::MessageLevel::Error).show().await;
            app.state::<ShellState>().closing.store(false, Ordering::SeqCst);
        }
    });
}

#[derive(Clone, Copy)]
pub(crate) enum DialogChoice { File(crate::credential_format::FileKind), PublicImages, Project, ProjectPath(asset_commands::ProjectPathField), EvidenceFolder, Quit,
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    GitHubAuthExecutable,
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    AndroidToolSource(crate::android_tool_sources::Role),
    #[cfg(any(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    ArtifactInput { format: crate::artifact_inspection_protocol::Format, role: crate::artifact_inspection_protocol::Role },
}

#[cfg(target_os = "linux")]
fn requires_recent_files_suppression(choice: DialogChoice) -> bool {
    match choice {
        DialogChoice::File(_) | DialogChoice::PublicImages | DialogChoice::Project | DialogChoice::EvidenceFolder | DialogChoice::ProjectPath(_) => true,
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        DialogChoice::ArtifactInput { .. } => true,
        DialogChoice::Quit => false,
    }
}

// Public-image selection is separately qualified. The existing private-file
// or project chooser capability is never an image adapter receipt.
#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
pub(crate) async fn run_owned_images_dialog(_: &tauri::AppHandle, owner: &Arc<OriginalWork>) -> Result<Option<Vec<std::path::PathBuf>>, Reason> {
    owner.gui.not_created(Reason::UnsupportedPlatform); Err(Reason::UnsupportedPlatform)
}

#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
pub(crate) async fn run_owned_dialog(_: &tauri::AppHandle, owner: &Arc<OriginalWork>, _: DialogChoice, _: Option<std::path::PathBuf>) -> Result<Option<std::path::PathBuf>, Reason> {
    owner.gui.not_created(Reason::UnsupportedPlatform); Err(Reason::UnsupportedPlatform)
}

#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
#[path = "shell_macos_dialog.rs"]
mod owned_macos;
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) use owned_macos::{run_owned_dialog, run_owned_images_dialog, run_owned_backup_dialog, run_owned_acquired_tool_source};

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "shell_windows.rs"]
mod owned_windows;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
pub(crate) use owned_windows::{run_owned_dialog, run_owned_images_dialog};

#[cfg(target_os = "linux")]
pub(crate) use owned_gtk::{run_owned_dialog, run_owned_images_dialog};

#[cfg(target_os = "linux")]
mod owned_gtk {
    use super::*;
    use std::{cell::RefCell, path::PathBuf, sync::Weak};
    use gtk::prelude::*;
    use crate::{asset_session::GuiCall, credential_format::FileKind};

    // Exactly one actual native object book on the existing GTK main thread.
    // This is resource ownership, not another document/authority registry.
    thread_local! { static DIALOG: RefCell<Option<NativeDialog>> = const { RefCell::new(None) }; }
    enum Object { File(gtk::FileChooserDialog), Message(gtk::MessageDialog) }
    struct NativeDialog {
        id: u32, object: Object, filter: Option<gtk::FileFilter>,
        response: Option<gtk::glib::SignalHandlerId>, destroy: Option<gtk::glib::SignalHandlerId>,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        observation: Option<(Weak<installed_observation::Observation>, Weak<GuiCall>)>,
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        topology: Option<topology::DialogMetadata>,
    }
    impl Object {
        fn close(&self) { match self { Self::File(dialog) => dialog.close(), Self::Message(dialog) => dialog.close() } }
        fn show(&self) { match self { Self::File(dialog) => dialog.show(), Self::Message(dialog) => dialog.show() } }
    }

    fn destroyed(weak: &Weak<GuiCall>) {
        let Some(call) = weak.upgrade() else { return; };
        gtk_fixture!(call, DestroyEnter, 1);
        let unexpected = if let Some(mut facts) = call.facts() {
            let unexpected = !facts.response && call.owner().is_some_and(|owner| !owner.stopped());
            facts.destroyed = true; facts.showing = false; unexpected
        } else { true };
        if unexpected { call.failed(Reason::SourceRefused); }
        gtk_fixture!(call, DestroyLeave, 1);
        call.changed();
    }
    fn native_path(dialog: &gtk::FileChooserDialog, _call: &GuiCall) -> Result<PathBuf, Reason> {
        // Exactly one accepted-response filename() call. Before any additional
        // application path copy, enforce native byte/component bounds. Neither
        // this hint nor its basename is ever returned as an asset DTO.
        gtk_fixture!(_call, Filename, 1);
        let path = dialog.filename().ok_or(Reason::SourceRefused)?;
        crate::asset_source::path_hint(&path)?; Ok(path)
    }
    fn native_image_paths(dialog: &gtk::FileChooserDialog, call: &GuiCall) -> Result<Vec<PathBuf>, Reason> {
        // The documented GTK API returns transient GFile references, not paths
        // or file contents. Reject its count BEFORE asking for any local path.
        // GTK/provider storage and this reference list are not a total-dialog
        // RSS bound. Application-retained paths/bytes have separate hard caps.
        let files = dialog.files();
        if !(1..=crate::asset_source::PUBLIC_IMAGE_FILES).contains(&files.len()) { return Err(Reason::MaterialLimit); }
        let mut paths = Vec::new(); paths.try_reserve_exact(files.len()).map_err(|_| Reason::Capacity)?;
        for file in files {
            if call.owner().is_none_or(|owner| owner.interrupted()) { return Err(Reason::UserCancelled); }
            // Remote/provider-only objects have no native filesystem authority.
            if !file.is_native() { return Err(Reason::SourceRefused); }
            let path = file.path().ok_or(Reason::SourceRefused)?;
            crate::asset_source::path_hint(&path)?;
            if path.capacity() > crate::asset_source::PATH_LIMIT { return Err(Reason::MaterialLimit); }
            paths.push(path);
        }
        Ok(paths)
    }
    fn not_created(call: &Arc<GuiCall>, reason: Reason) { call.not_created(reason); call.failed(reason); }

    fn construct(app: tauri::AppHandle, call: Arc<GuiCall>, choice: DialogChoice, initial_folder: Option<PathBuf>) {
        if !gtk::is_initialized_main_thread() { not_created(&call, Reason::Unqualified); return; }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        let observation = app.try_state::<Arc<installed_observation::Observation>>().map(|q| Arc::downgrade(q.inner()));
        gtk_fixture!(call, ConstructEnter, match choice { DialogChoice::Project => 1,
            DialogChoice::File(FileKind::AndroidKeystore) => 2, DialogChoice::Quit => 3, _ => 4 });
        let Some(owner) = call.owner() else { not_created(&call, Reason::CleanupUnknown); return; };
        if owner.interrupted() { not_created(&call, Reason::UserCancelled); return; }
        if DIALOG.with(|book| book.borrow().is_some()) { not_created(&call, Reason::Busy); return; }
        let Some(window) = app.get_webview_window(MAIN_WINDOW) else { not_created(&call, Reason::DocumentLost); return; };
        let parent = match window.gtk_window() { Ok(parent) => parent, Err(_) => { not_created(&call, Reason::Unqualified); return; } };
        if let Some(mut facts) = call.facts() { facts.constructing = true; } else { call.failed(Reason::CleanupUnknown); return; }
        if requires_recent_files_suppression(choice) {
            let Some(settings) = gtk::Settings::default() else { not_created(&call, Reason::Unqualified); return; };
            settings.set_gtk_recent_files_enabled(false);
            if settings.is_gtk_recent_files_enabled() { not_created(&call, Reason::Unqualified); return; }
        }
        if owner.interrupted() { not_created(&call, Reason::UserCancelled); return; }
        let object = match choice {
            DialogChoice::File(kind) => {
                let title = match kind {
                    FileKind::AndroidKeystore => "Choose an Android JKS keystore",
                    FileKind::AndroidFirebase => "Choose Android Firebase JSON",
                    FileKind::IosFirebase => "Choose iOS Firebase XML plist",
                    FileKind::AscP8 => "Choose an original App Store Connect P8",
                    FileKind::GoogleServiceAccount => "Choose a Google Play service account JSON",
                    FileKind::AppleP12 => "Choose an Apple signing certificate (.p12 / .pfx)",
                    FileKind::AppleProfile => "Choose an Apple provisioning profile (.mobileprovision)",
                };
                Object::File(gtk::FileChooserDialog::with_buttons(Some(title), Some(&parent), gtk::FileChooserAction::Open,
                    &[("Cancel", gtk::ResponseType::Cancel), ("Select", gtk::ResponseType::Accept)]))
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            DialogChoice::ArtifactInput { format, role } => {
                use crate::artifact_inspection_protocol::{Format, Role};
                let (title, action) = match (format, role) {
                    (Format::Aab, Role::Artifact) => ("Choose an Android build artifact (.aab / .apk)", gtk::FileChooserAction::Open),
                    (Format::Ipa, Role::Artifact) => ("Choose an iOS app archive (.ipa)", gtk::FileChooserAction::Open),
                    (Format::Ipa, Role::Archive) => ("Choose an Xcode archive folder (.xcarchive)", gtk::FileChooserAction::SelectFolder),
                    (Format::Ipa, Role::Dsyms) => ("Choose a dSYMs folder", gtk::FileChooserAction::SelectFolder),
                    _ => { not_created(&call, Reason::UnsupportedPlatform); return; }
                };
                Object::File(gtk::FileChooserDialog::with_buttons(Some(title), Some(&parent), action,
                    &[("Cancel", gtk::ResponseType::Cancel), ("Select", gtk::ResponseType::Accept)]))
            }
            DialogChoice::Project => Object::File(gtk::FileChooserDialog::with_buttons(Some("Choose a mobile project folder"), Some(&parent), gtk::FileChooserAction::SelectFolder,
                &[("Cancel", gtk::ResponseType::Cancel), ("Select", gtk::ResponseType::Accept)])),
            DialogChoice::PublicImages => Object::File(gtk::FileChooserDialog::with_buttons(Some("Choose public listing images (up to 10)"), Some(&parent), gtk::FileChooserAction::Open,
                &[("Cancel", gtk::ResponseType::Cancel), ("Select images", gtk::ResponseType::Accept)])),
            DialogChoice::ProjectPath(field) => {
                let title = match field {
                    asset_commands::ProjectPathField::VersionSource => "Choose an existing version source inside the project",
                    asset_commands::ProjectPathField::IosProject => "Choose an existing Xcode project directory",
                    asset_commands::ProjectPathField::IosWorkspace => "Choose an existing Xcode workspace directory",
                    asset_commands::ProjectPathField::MetadataRoot => "Choose an existing metadata directory inside the project",
                };
                let action = if field.directory() { gtk::FileChooserAction::SelectFolder } else { gtk::FileChooserAction::Open };
                Object::File(gtk::FileChooserDialog::with_buttons(Some(title), Some(&parent), action,
                    &[("Cancel", gtk::ResponseType::Cancel), ("Select", gtk::ResponseType::Accept)]))
            }
            DialogChoice::EvidenceFolder => Object::File(gtk::FileChooserDialog::with_buttons(Some("Choose a release evidence folder"), Some(&parent), gtk::FileChooserAction::SelectFolder,
                &[("Cancel", gtk::ResponseType::Cancel), ("Select evidence folder", gtk::ResponseType::Accept)])),
            DialogChoice::Quit => Object::Message(gtk::MessageDialog::new(Some(&parent), gtk::DialogFlags::MODAL, gtk::MessageType::Question, gtk::ButtonsType::OkCancel,
                "Unsaved in-memory changes will be lost. Choose Cancel to keep working, or OK to stop owned operations and wait for cleanup before quitting. A save already accepted may still complete; quitting does not undo committed files.")),
        };
        // Adopt the late returned object BEFORE any STOP check/configuration.
        // A cancellation during its constructor cannot lose its destruction
        // obligation. No callback captures a strong dialog or application cycle.
        DIALOG.with(|book| *book.borrow_mut() = Some(NativeDialog { id: owner.id, object, filter: None, response: None, destroy: None,
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            observation: observation.as_ref().map(|q| (q.clone(), Arc::downgrade(&call))),
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            topology: None,
        }));
        if let Some(mut facts) = call.facts() { facts.created = true; facts.constructing = false; }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if let Some(q) = observation.as_ref().and_then(Weak::upgrade) {
            if matches!(choice, DialogChoice::Project) { q.project_created(owner.id); }
            else if matches!(choice, DialogChoice::EvidenceFolder) { q.evidence_created(owner.id); }
            else if let DialogChoice::ProjectPath(field) = choice { q.path_created(owner.id,field); }
            else if let DialogChoice::File(kind) = choice { q.session_file_created(owner.id,kind); }
            else { q.native_created(owner.id, matches!(choice, DialogChoice::Quit)); }
        }
        gtk_fixture!(call, Adopted, 1);
        DIALOG.with(|book| {
            let mut book = book.borrow_mut();
            let Some(entry) = book.as_mut().filter(|entry| entry.id == owner.id) else { call.failed(Reason::CleanupUnknown); return; };
            let response_call = Arc::downgrade(&call); let destroy_call = Arc::downgrade(&call);
            match &entry.object {
                Object::File(dialog) => {
                    dialog.set_local_only(true); dialog.set_select_multiple(matches!(choice, DialogChoice::PublicImages)); dialog.set_create_folders(false);
                    dialog.set_modal(true); dialog.set_destroy_with_parent(true);
                    // Private native hint from the captured registration, never
                    // a renderer path/current value or a fallback to recents.
                    // Failure still retains this already-adopted GUI original.
                    if let Some(folder) = initial_folder.as_deref() {
                        if !dialog.set_current_folder(folder) { call.failed(Reason::SourceRefused); }
                    }
                    if let DialogChoice::File(kind) = choice {
                        let filter = gtk::FileFilter::new();
                        match kind {
                            FileKind::AndroidKeystore => {
                                filter.set_name(Some("JKS keystore (.jks, .keystore)"));
                                for pattern in ["*.jks", "*.JKS", "*.keystore", "*.KEYSTORE"] { filter.add_pattern(pattern); }
                            }
                            FileKind::AndroidFirebase => {
                                filter.set_name(Some("Android Firebase JSON (.json)"));
                                for pattern in ["*.json", "*.JSON"] { filter.add_pattern(pattern); }
                            }
                            FileKind::IosFirebase => {
                                filter.set_name(Some("iOS Firebase XML plist (.plist)"));
                                for pattern in ["*.plist", "*.PLIST"] { filter.add_pattern(pattern); }
                            }
                            FileKind::AscP8 => {
                                filter.set_name(Some("App Store Connect private key (.p8)"));
                                for pattern in ["*.p8", "*.P8"] { filter.add_pattern(pattern); }
                            }
                            FileKind::GoogleServiceAccount => {
                                filter.set_name(Some("Google Play service account JSON (.json)"));
                                for pattern in ["*.json", "*.JSON"] { filter.add_pattern(pattern); }
                            }
                            FileKind::AppleP12 => {
                                filter.set_name(Some("Apple signing certificate (.p12, .pfx)"));
                                for pattern in ["*.p12", "*.P12", "*.pfx", "*.PFX"] { filter.add_pattern(pattern); }
                            }
                            FileKind::AppleProfile => {
                                filter.set_name(Some("Apple provisioning profile (.mobileprovision)"));
                                for pattern in ["*.mobileprovision", "*.MOBILEPROVISION"] { filter.add_pattern(pattern); }
                            }
                        }
                        dialog.add_filter(filter.clone()); dialog.set_filter(&filter); entry.filter = Some(filter);
                    }
                    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    if let DialogChoice::ArtifactInput { format, role } = choice {
                        use crate::artifact_inspection_protocol::{Format, Role};
                        if role == Role::Artifact {
                            let filter = gtk::FileFilter::new();
                            match format {
                                Format::Aab => {
                                    filter.set_name(Some("Android build artifact (.aab, .apk)"));
                                    for pattern in ["*.aab", "*.AAB", "*.apk", "*.APK"] { filter.add_pattern(pattern); }
                                }
                                Format::Ipa => {
                                    filter.set_name(Some("iOS app package (.ipa)"));
                                    for pattern in ["*.ipa", "*.IPA"] { filter.add_pattern(pattern); }
                                }
                            }
                            dialog.add_filter(filter.clone()); dialog.set_filter(&filter); entry.filter = Some(filter);
                        }
                    }
                    if matches!(choice, DialogChoice::PublicImages) {
                        let filter = gtk::FileFilter::new(); filter.set_name(Some("PNG and JPEG listing images"));
                        for pattern in ["*.png", "*.PNG", "*.jpg", "*.JPG", "*.jpeg", "*.JPEG"] { filter.add_pattern(pattern); }
                        dialog.add_filter(filter.clone()); dialog.set_filter(&filter); entry.filter = Some(filter);
                    }
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    let (response_observation, destroy_observation, observed_id) = (observation.clone(), observation.clone(), owner.id);
                    entry.response = Some(dialog.connect_response(move |dialog, response| {
                        let Some(call) = response_call.upgrade() else { return; };
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                        let (observed_accept, observed_cancel, observed_delete) = (response == gtk::ResponseType::Accept,
                            response == gtk::ResponseType::Cancel, response == gtk::ResponseType::DeleteEvent);
                        gtk_fixture!(call, ResponseEnter, match response { gtk::ResponseType::Accept => 1,
                            gtk::ResponseType::Cancel => 2, gtk::ResponseType::DeleteEvent => 3, _ => 4 });
                        // Latch the actual response/endpoint under the real
                        // admission lock BEFORE reading any native selection, without
                        // holding that lock over any GTK API.
                        let response = match response {
                            gtk::ResponseType::Accept => NativeResponse::Accept,
                            gtk::ResponseType::Cancel | gtk::ResponseType::DeleteEvent => NativeResponse::Decline,
                            _ => NativeResponse::Other,
                        };
                        let read_one_path = call.begin_response(response, false);
                        if read_one_path == Some(true) {
                            if matches!(choice, DialogChoice::PublicImages) {
                                call.selected_public_images(native_image_paths(dialog, &call));
                            } else {
                                let path = native_path(dialog, &call);
                            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                            if let Some(q) = response_observation.as_ref().and_then(Weak::upgrade) {
                                match choice {
                                    DialogChoice::Project => q.project_filename(observed_id, path.as_ref().ok().map(PathBuf::as_path)),
                                    DialogChoice::EvidenceFolder => q.evidence_filename(observed_id, path.as_ref().ok().map(PathBuf::as_path)),
                                    DialogChoice::ProjectPath(field) => q.path_filename(observed_id,field,path.as_ref().ok().map(PathBuf::as_path)),
                                    DialogChoice::File(_) => q.session_file_filename(observed_id,path.as_ref().ok().map(PathBuf::as_path)),
                                    _ => q.unexpected(),
                                }
                            }
                                call.selected_path(path);
                            }
                        }
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                        if let Some(q) = response_observation.as_ref().and_then(Weak::upgrade) {
                            let (accepted, cancelled, disposal) = call.facts().map_or((false, false, false), |facts| {
                                let path_choice = matches!(choice,DialogChoice::ProjectPath(_));
                                let response = facts.response && (if path_choice { facts.accepted != facts.declined } else { !facts.declined })
                                    && !facts.destroyed && !facts.released && facts.refusal.is_none();
                                (observed_accept && read_one_path == Some(true) && response && facts.accepted && facts.selected.is_some() && !facts.close_ack,
                                 observed_cancel && read_one_path == Some(false) && response && !facts.accepted && (!path_choice || facts.declined)
                                    && facts.selected.is_none() && !facts.close_ack,
                                 observed_delete && read_one_path.is_none() && response && facts.close_ack)
                            });
                            match choice {
                                DialogChoice::Project => q.project_response(observed_id, accepted, cancelled, disposal),
                                DialogChoice::EvidenceFolder if observed_id == 6 => {
                                    // The first real post-STOP DeleteEvent returns Some(false),
                                    // not the None used by a later post-response disposal.
                                    // Observe it separately; never synthesize a GTK Cancel.
                                    let stopped_response = observed_delete && read_one_path == Some(false)
                                        && call.owner().is_some_and(|owner| owner.stopped())
                                        && call.facts().is_some_and(|facts| facts.response && !facts.accepted && !facts.declined
                                            && facts.accepted_at.is_none() && facts.selected.is_none() && facts.refusal.is_none()
                                            && !facts.destroyed && !facts.released);
                                    q.lifecycle_evidence_stop_response(observed_id, stopped_response);
                                },
                                DialogChoice::EvidenceFolder => q.evidence_response(observed_id, accepted, cancelled, disposal),
                                DialogChoice::ProjectPath(_) => q.path_response(observed_id,accepted,cancelled,disposal),
                                DialogChoice::File(_) => q.session_file_response(observed_id,accepted,cancelled,disposal),
                                _ => q.unexpected(),
                            }
                        }
                        gtk_fixture!(call, ResponseLeave, 1);
                    }));
                    entry.destroy = Some(dialog.connect_destroy(move |_| {
                        destroyed(&destroy_call);
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                        if let Some(q) = destroy_observation.as_ref().and_then(Weak::upgrade) {
                            let seen = destroy_call.upgrade().is_some_and(|call| call.facts().is_some_and(|facts|
                                installed_observation::file_destroyed(&facts, matches!(choice, DialogChoice::ProjectPath(_)))));
                            q.native_destroyed(observed_id, seen);
                        }
                    }));
                }
                Object::Message(dialog) => {
                    dialog.set_title("Quit and discard unsaved drafts?"); dialog.set_destroy_with_parent(true);
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    let (response_observation, destroy_observation, observed_id) = (observation.clone(), observation.clone(), owner.id);
                    entry.response = Some(dialog.connect_response(move |_, response| {
                        if let Some(call) = response_call.upgrade() {
                            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                            let (observed_ok, observed_cancel, observed_delete) = (response == gtk::ResponseType::Ok,
                                response == gtk::ResponseType::Cancel, response == gtk::ResponseType::DeleteEvent);
                            gtk_fixture!(call, ResponseEnter, match response { gtk::ResponseType::Ok => 1,
                                gtk::ResponseType::Cancel => 2, gtk::ResponseType::DeleteEvent => 3, _ => 4 });
                            let response = match response {
                                gtk::ResponseType::Ok => NativeResponse::Accept,
                                gtk::ResponseType::Cancel | gtk::ResponseType::DeleteEvent => NativeResponse::Decline,
                                _ => NativeResponse::Other,
                            };
                            let _read_one_path = call.begin_response(response, true);
                            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                            if let Some(q) = response_observation.as_ref().and_then(Weak::upgrade) {
                                // begin_response returns filename-read permission,
                                // NOT consent. A first Quit decision returns false;
                                // acceptance is in the original call's facts.
                                let (accepted, declined, disposal) = call.facts().map_or((false, false, false), |facts| {
                                    let response = facts.response && facts.accepted != facts.declined && !facts.destroyed && !facts.released
                                        && facts.refusal.is_none() && facts.selected.is_none();
                                    (observed_ok && _read_one_path == Some(false) && response && facts.accepted && !facts.close_ack,
                                     observed_cancel && _read_one_path == Some(false) && response && facts.declined && !facts.close_ack,
                                     observed_delete && _read_one_path.is_none() && response && facts.close_ack)
                                });
                                q.native_response(observed_id, accepted, declined, disposal);
                            }
                            gtk_fixture!(call, ResponseLeave, 1);
                        }
                    }));
                    entry.destroy = Some(dialog.connect_destroy(move |_| {
                        destroyed(&destroy_call);
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                        if let Some(q) = destroy_observation.as_ref().and_then(Weak::upgrade) {
                            let seen = destroy_call.upgrade().is_some_and(|call| call.facts().is_some_and(|facts|
                                facts.destroyed && facts.response && facts.accepted != facts.declined && facts.refusal.is_none()));
                            q.native_destroyed(observed_id, seen);
                        }
                    }));
                }
            }
        });
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        topology::tag(parent.upcast_ref(), &call);
        if owner.interrupted() { call.changed(); return; }
        if let Some(mut facts) = call.facts() { facts.showing = true; }
        DIALOG.with(|book| { if let Some(entry) = book.borrow().as_ref().filter(|entry| entry.id == owner.id) { entry.object.show(); } });
        gtk_fixture!(call, Show, 1);
        call.presented(); call.changed();
    }

    fn close_after_response(call: Arc<GuiCall>, id: u32) {
        if !gtk::is_initialized_main_thread() { call.failed(Reason::CleanupUnknown); return; }
        gtk_fixture!(call, CloseEnter, 1);
        // Entry into this non-main-origin queued closure is the response-unwind
        // barrier. close() itself is only a request, NEVER destruction proof.
        let destroyed = call.facts().is_some_and(|facts| facts.destroyed);
        if !destroyed {
            DIALOG.with(|book| {
                if let Some(entry) = book.borrow().as_ref().filter(|entry| entry.id == id) { entry.object.close(); }
                else { call.failed(Reason::CleanupUnknown); }
            });
        }
        if let Some(mut facts) = call.facts() { facts.close_ack = true; }
        gtk_fixture!(call, CloseAck, 1);
        gtk_fixture!(call, CloseLeave, 1);
        call.changed();
    }
    fn release_after_destroy(call: Arc<GuiCall>, id: u32) {
        if !gtk::is_initialized_main_thread() { call.failed(Reason::CleanupUnknown); return; }
        gtk_fixture!(call, ReleaseEnter, 1);
        if !call.facts().is_some_and(|facts| facts.destroyed && facts.close_ack) { call.failed(Reason::CleanupUnknown); return; }
        let original = DIALOG.with(|book| {
            let mut book = book.borrow_mut();
            if book.as_ref().is_some_and(|entry| entry.id == id) { book.take() } else { None }
        });
        let Some(mut original) = original else { call.failed(Reason::CleanupUnknown); return; };
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        let observation = original.observation.as_ref().and_then(|(q, _)| q.upgrade());
        // This queued entry is the full genuine GTK destruction-unwind barrier.
        // gtk_widget_destroy runs GObject disposal, which disconnects all handlers.
        // Retire only the saved IDs; do not disconnect or query the inert widget.
        original.response = None;
        original.destroy = None;
        gtk_fixture!(call, HandlersDetached, 1);
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        let had_topology = original.topology.is_some();
        drop(original); // Original dialog/filter refs, on their thread.
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        topology::retire(&call, id, had_topology);
        if let Some(mut facts) = call.facts() { facts.released = true; }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if let Some(q) = observation {
            let seen = call.facts().is_some_and(|facts| facts.destroyed && facts.close_ack && facts.released)
                && DIALOG.with(|book| book.borrow().is_none());
            q.native_released(id, seen);
        }
        gtk_fixture!(call, Released, u32::from(DIALOG.with(|book| book.borrow().is_none())));
        gtk_fixture!(call, ReleaseLeave, 1);
        call.changed();
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    fn observed_folder_dialog(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, evidence: bool) -> Result<Option<(u32, gtk::FileChooserDialog)>, ()> {
        if !gtk::is_initialized_main_thread() { return Err(()); }
        let original = DIALOG.with(|book| {
            let book = book.try_borrow().map_err(|_| ())?;
            let Some(entry) = book.as_ref() else { return Ok(None); };
            let Object::File(dialog) = &entry.object else { return Err(()); };
            let (context, call) = entry.observation.as_ref().ok_or(())?;
            Ok(Some((entry.id, dialog.clone(), context.clone(), call.clone())))
        })?;
        let Some((id, dialog, context, call)) = original else { return Ok(None); };
        if !context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual, q)) { return Err(()); }
        let call = call.upgrade().ok_or(())?; let owner = call.owner().ok_or(())?;
        if owner.id != id || !Arc::ptr_eq(&owner.gui, &call) || owner.interrupted()
            || !call.facts().is_some_and(|facts| facts.created && facts.showing && !facts.constructing
                && !facts.not_created && !facts.response && !facts.destroyed && !facts.released && facts.refusal.is_none()) { return Err(()); }
        let main = app.get_webview_window(MAIN_WINDOW).ok_or(())?;
        let parent: gtk::Window = main.gtk_window().map_err(|_| ())?.upcast();
        let title = if evidence { "Choose a release evidence folder" } else { "Choose a mobile project folder" };
        if dialog.title().as_deref() != Some(title) || !dialog.is_visible() || !dialog.is_modal()
            || dialog.transient_for().as_ref() != Some(&parent)
            || dialog.property::<gtk::FileChooserAction>("action") != gtk::FileChooserAction::SelectFolder
            || !dialog.property::<bool>("local-only") || dialog.property::<bool>("select-multiple") || dialog.property::<bool>("create-folders")
            || gtk::Settings::default().is_none_or(|settings| settings.is_gtk_recent_files_enabled()) { return Err(()); }
        // Temporary refs to the actual retained original, released in this
        // main-thread callback. No test-side GTK/source owner is installed.
        Ok(Some((id, dialog)))
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn select_observed_folder(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, evidence: bool) -> Result<bool, ()> {
        let Some((id, dialog)) = observed_folder_dialog(app, q, evidence)? else { return Ok(false); };
        let path = (if evidence { q.evidence_path() } else { q.project_path() }).ok_or(())?;
        if evidence { q.evidence_selection(id)?; } else { q.project_selection(id)?; }
        // Navigate once into the exact accessible target. Selecting a row in
        // its protected, nonenumerable parent is not a selection receipt.
        // Never read filename here: the admitted response owns that sole read.
        if !dialog.set_current_folder(path) { return Err(()); }
        Ok(true)
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn activate_observed_folder(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, select: bool, evidence: bool) -> Result<bool, ()> {
        let Some((id, dialog)) = observed_folder_dialog(app, q, evidence)? else { return Ok(false); };
        if select {
            let path = (if evidence { q.evidence_path() } else { q.project_path() }).ok_or(())?;
            // A setter return or one relay tick is not asynchronous readiness.
            // Wait within the original clock, without another setter or click.
            if dialog.current_folder().as_deref() != Some(path) { return Ok(false); }
        }
        let response = if select { gtk::ResponseType::Accept } else { gtk::ResponseType::Cancel };
        let button = dialog.widget_for_response(response).ok_or(())?.downcast::<gtk::Button>().map_err(|_| ())?;
        if !button.is_visible() || dialog.response_for_widget(&button) != response
            || button.label().as_deref() != Some(if select { if evidence { "Select evidence folder" } else { "Select" } } else { "Cancel" }) { return Err(()); }
        if !button.is_sensitive() { return Ok(false); }
        if evidence { q.evidence_activation(id, select)?; } else { q.project_activation(id, select)?; }
        // GtkDialog's original clicked handler produces the response. Neither
        // response() nor the admission begin_response() is called by this seam.
        button.emit_clicked(); Ok(true)
    }


    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    fn observed_path_dialog(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8) -> Result<Option<(u32,gtk::FileChooserDialog,bool)>,()> {
        use installed_observation::PathRejection as R;
        if !gtk::is_initialized_main_thread() { q.path_failed(R::GtkThread); return Err(()); }
        let original = DIALOG.with(|book| {
            let book = book.try_borrow().map_err(|_| R::GtkDialogBook)?;
            let Some(entry) = book.as_ref() else { return Ok(None); };
            let Object::File(dialog) = &entry.object else { return Err(R::GtkDialogOriginal); };
            let (context,call) = entry.observation.as_ref().ok_or(R::GtkDialogOriginal)?;
            Ok(Some((entry.id,dialog.clone(),context.clone(),call.clone())))
        });
        // Only a closed reason crosses the DIALOG borrow; release it before
        // taking the observation's Record, as in the session-file observer.
        let original = match original {
            Ok(original) => original,
            Err(reason) => { q.path_failed(reason); return Err(()); },
        };
        let Some((id,dialog,context,call)) = original else { q.path_wait(installed_observation::PathWait::DialogAbsent); return Ok(None); };
        if !context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual,q)) { q.path_failed(R::GtkDialogOriginal); return Err(()); }
        let Some(call) = call.upgrade() else { q.path_failed(R::GtkDialogOriginal); return Err(()); };
        let Some(owner) = call.owner() else { q.path_failed(R::GtkOwnerBinding); return Err(()); };
        if owner.id != id || !Arc::ptr_eq(&owner.gui,&call) { q.path_failed(R::GtkOwnerBinding); return Err(()); }
        if owner.interrupted() { q.path_failed(R::GtkOwnerInterrupted); return Err(()); }
        let original_facts = call.facts().is_some_and(|f| f.created && f.showing && !f.constructing && !f.not_created
            && !f.response && !f.destroyed && !f.released && f.refusal.is_none());
        if !original_facts { q.path_failed(R::GtkOwnerFacts); return Err(()); }
        let (field,initial,parent_navigation_reserved) = q.path_dialog(id,index)?;
        let title = match field {
            asset_commands::ProjectPathField::VersionSource => "Choose an existing version source inside the project",
            asset_commands::ProjectPathField::IosProject => "Choose an existing Xcode project directory",
            asset_commands::ProjectPathField::IosWorkspace => "Choose an existing Xcode workspace directory",
            asset_commands::ProjectPathField::MetadataRoot => "Choose an existing metadata directory inside the project",
        };
        let Some(main) = app.get_webview_window(MAIN_WINDOW) else { q.path_failed(R::GtkDialogProperties); return Err(()); };
        let parent: gtk::Window = match main.gtk_window() {
            Ok(window) => window.upcast(),
            Err(_) => { q.path_failed(R::GtkDialogProperties); return Err(()); },
        };
        if dialog.title().as_deref() != Some(title) || !dialog.is_visible() || !dialog.is_modal()
            || dialog.transient_for().as_ref() != Some(&parent) || !dialog.property::<bool>("destroy-with-parent")
            || dialog.property::<gtk::FileChooserAction>("action") != (if field.directory() { gtk::FileChooserAction::SelectFolder } else { gtk::FileChooserAction::Open })
            || !dialog.property::<bool>("local-only") || dialog.property::<bool>("select-multiple") || dialog.property::<bool>("create-folders")
            || gtk::Settings::default().is_none_or(|settings| settings.is_gtk_recent_files_enabled()) { q.path_failed(R::GtkDialogProperties); return Err(()); }
        if initial {
            let Some(folder) = dialog.current_folder() else { q.path_wait(installed_observation::PathWait::InitialFolderAbsent); return Ok(None); };
            if Some(folder.as_path()) != q.project_path() { q.path_failed(R::GtkInitialFolder); return Err(()); }
        }
        Ok(Some((id,dialog,parent_navigation_reserved)))
    }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn select_observed_path(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8) -> Result<bool,()> {
        use installed_observation::{PathRejection as R, PathWait as W, SessionPickerReadiness as P,
            SessionPickerFolder as F, SessionPickerSelection as S};
        let Some((id,dialog,parent_navigation_reserved)) = observed_path_dialog(app,q,index)? else { return Ok(false); };
        let Some(path) = q.path_target(index) else { q.path_failed(R::GtkTarget); return Err(()); };
        match dialog.property::<gtk::FileChooserAction>("action") {
            gtk::FileChooserAction::SelectFolder => {
                q.path_selection(id,index)?;
                if !dialog.set_current_folder(path) { q.path_failed(R::GtkSelectionSetter); return Err(()); }
            },
            gtk::FileChooserAction::Open => {
                let Some(parent) = path.parent() else { q.path_failed(R::GtkTarget); return Err(()); };
                if !parent_navigation_reserved {
                    // One reserved navigation, outside every observer/GUI lock.
                    // Later Set callbacks only wait; they never replay this setter.
                    q.path_parent_navigation(id,index)?;
                    if !dialog.set_current_folder(parent) { q.path_failed(R::GtkSelectionSetter); return Err(()); }
                    return Ok(false);
                }
                let target_file = gtk::gio::File::for_path(&path);
                let parent_file = gtk::gio::File::for_path(parent);
                let mapped = dialog.is_mapped();
                let current_folder = dialog.current_folder_file();
                let parent_ready = current_folder.as_ref().is_some_and(|file| file.equal(&parent_file));
                let folder = if parent_ready { F::TargetParent } else if current_folder.is_none() { F::Absent } else { F::Other };
                let selected = match dialog.file() {
                    None => S::Absent,
                    Some(file) if file.equal(&target_file) => S::Target,
                    Some(file) if file.equal(&parent_file) => S::TargetParent,
                    Some(_) => S::Other,
                };
                let picker = P::Sampled { mapped, folder, selected };
                // These raw GTK predicates authorize selection, never its DATA token.
                if !mapped { q.path_file_wait(W::Unmapped,picker); return Ok(false); }
                if current_folder.is_none() { q.path_file_wait(W::TargetParentAbsent,picker); return Ok(false); }
                if !parent_ready { q.path_file_wait(W::TargetParentDifferent,picker); return Ok(false); }
                q.path_file_wait(W::NotSampled,picker);
                q.path_selection(id,index)?;
                if dialog.select_file(&target_file).is_err() { q.path_failed(R::GtkSelectionSetter); return Err(()); }
            },
            _ => { q.path_failed(R::GtkDialogProperties); return Err(()); },
        }
        // Neither setter success substitutes for activation's exact GFile check.
        Ok(true)
    }
    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn activate_observed_path(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8) -> Result<bool,()> {
        use installed_observation::{PathRejection as R, PathWait as W, SessionPickerReadiness as P,
            SessionPickerFolder as F, SessionPickerSelection as S};
        let Some((id,dialog,_)) = observed_path_dialog(app,q,index)? else { return Ok(false); };
        let target = q.path_target(index);
        let select = target.is_some();
        let mut picker = P::NotSampled;
        if let Some(path) = target {
            // Ordered passive getters, not a filename transfer or identity proof.
            // Keep the original selected-GFile predicate as activation authority.
            let mapped = dialog.is_mapped();
            let parent = path.parent().map(gtk::gio::File::for_path);
            let folder = match dialog.current_folder_file() {
                None => F::Absent,
                Some(file) if parent.as_ref().is_some_and(|target| file.equal(target)) => F::TargetParent,
                Some(_) => F::Other,
            };
            let Some(file) = dialog.file() else {
                picker = P::Sampled { mapped, folder, selected:S::Absent };
                q.path_file_wait(W::SelectionAbsent,picker); return Ok(false);
            };
            if !file.equal(&gtk::gio::File::for_path(&path)) {
                let selected = if parent.as_ref().is_some_and(|target| file.equal(target)) { S::TargetParent } else { S::Other };
                picker = P::Sampled { mapped, folder, selected };
                q.path_file_wait(W::SelectionDifferent,picker); return Ok(false);
            }
            picker = P::Sampled { mapped, folder, selected:S::Target };
            q.path_file_wait(W::NotSampled,picker);
        }
        let response = if select { gtk::ResponseType::Accept } else { gtk::ResponseType::Cancel };
        let button = match dialog.widget_for_response(response).and_then(|widget| widget.downcast::<gtk::Button>().ok()) {
            Some(button) => button,
            None => { q.path_failed(R::GtkResponseWidget); return Err(()); },
        };
        if !button.is_visible() || dialog.response_for_widget(&button) != response
            || button.label().as_deref() != Some(if select { "Select" } else { "Cancel" }) { q.path_failed(R::GtkActionWidget); return Err(()); }
        if !button.is_sensitive() { q.path_file_wait(W::ResponseInsensitive,picker); return Ok(false); }
        q.path_activation(id,index)?;
        button.emit_clicked(); Ok(true)
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    fn observed_session_file(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8, activating: bool) -> Result<Option<(u32, gtk::FileChooserDialog, bool, bool)>, ()> {
        use installed_observation::{SessionRejection as R, SessionWait as W};
        if !gtk::is_initialized_main_thread() { q.session_file_failed(R::GtkThread); return Err(()); }
        let original = DIALOG.with(|book| {
            let book = book.try_borrow().map_err(|_| R::GtkDialogBook)?;
            let Some(entry) = book.as_ref() else { return Ok(None); };
            let Object::File(dialog) = &entry.object else { return Err(R::GtkDialogOriginal); };
            let (context, call) = entry.observation.as_ref().ok_or(R::GtkDialogOriginal)?;
            Ok(Some((entry.id, dialog.clone(), context.clone(), call.clone())))
        });
        // Only closed DATA crosses the DIALOG borrow; record after it is gone.
        let original = match original {
            Ok(original) => original,
            Err(reason) => { q.session_file_failed(reason); return Err(()); },
        };
        let Some((id, dialog, context, call)) = original else {
            q.session_file_wait(index, activating, W::GtkDialogAbsent, installed_observation::SessionPickerReadiness::NotSampled); return Ok(None);
        };
        if !context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual, q)) { q.session_file_failed(R::GtkDialogOriginal); return Err(()); }
        let Some(call) = call.upgrade() else { q.session_file_failed(R::GtkDialogOriginal); return Err(()); };
        let Some(owner) = call.owner() else { q.session_file_failed(R::GtkOwnerBinding); return Err(()); };
        if owner.id != id || !Arc::ptr_eq(&owner.gui, &call) { q.session_file_failed(R::GtkOwnerBinding); return Err(()); }
        if owner.interrupted() { q.session_file_failed(R::GtkOwnerInterrupted); return Err(()); }
        let original_facts = call.facts().is_some_and(|facts| facts.created && facts.showing && !facts.constructing
            && !facts.not_created && !facts.response && !facts.destroyed && !facts.released && facts.refusal.is_none());
        if !original_facts { q.session_file_failed(R::GtkOwnerFacts); return Err(()); }
        let (kind, select, parent_navigation_reserved) = q.session_file_dialog(id, index)?;
        let title = match kind {
            "android-keystore" => "Choose an Android JKS keystore",
            "android-firebase" => "Choose Android Firebase JSON",
            "ios-firebase" => "Choose iOS Firebase XML plist",
            _ => { q.session_file_failed(R::GtkDialogProperties); return Err(()); },
        };
        let Some(main) = app.get_webview_window(MAIN_WINDOW) else { q.session_file_failed(R::GtkDialogProperties); return Err(()); };
        let parent: gtk::Window = match main.gtk_window() {
            Ok(window) => window.upcast(),
            Err(_) => { q.session_file_failed(R::GtkDialogProperties); return Err(()); },
        };
        if dialog.title().as_deref() != Some(title) || !dialog.is_visible() || !dialog.is_modal()
            || dialog.transient_for().as_ref() != Some(&parent) || !dialog.property::<bool>("destroy-with-parent")
            || dialog.property::<gtk::FileChooserAction>("action") != gtk::FileChooserAction::Open
            || !dialog.property::<bool>("local-only") || dialog.property::<bool>("select-multiple") || dialog.property::<bool>("create-folders")
            || gtk::Settings::default().is_none_or(|settings| settings.is_gtk_recent_files_enabled()) { q.session_file_failed(R::GtkDialogProperties); return Err(()); }
        Ok(Some((id, dialog, select, parent_navigation_reserved)))
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn select_observed_session_file(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8) -> Result<bool, ()> {
        use installed_observation::{SessionRejection as R, SessionWait as W, SessionPickerReadiness as P};
        let Some((id, dialog, select, parent_navigation_reserved)) = observed_session_file(app, q, index, false)? else { return Ok(false); };
        if !select { q.session_file_failed(R::GtkSelectionState); return Err(()); }
        let Some(path) = q.session_file_target(index) else { q.session_file_failed(R::GtkSelectionState); return Err(()); };
        let Some(parent) = path.parent() else { q.session_file_failed(R::GtkSelectionState); return Err(()); };
        // v7 picker samples remain activation-only; do not forge a Set sample.
        q.session_file_wait(index, false, W::NotSampled, P::NotSampled);
        if !parent_navigation_reserved {
            // Reserve before the single native navigation, outside every guard.
            // Later Set callbacks only wait; they never replay this setter.
            q.session_file_parent_navigation(id, index)?;
            if !dialog.set_current_folder(parent) { q.session_file_failed(R::GtkSelectionSetter); return Err(()); }
            return Ok(false);
        }
        let target_file = gtk::gio::File::for_path(&path);
        let parent_file = gtk::gio::File::for_path(parent);
        let mapped = dialog.is_mapped();
        let current_folder = dialog.current_folder_file();
        let parent_ready = current_folder.as_ref().is_some_and(|file| file.equal(&parent_file));
        if !mapped || !parent_ready { return Ok(false); }
        q.session_file_selection(id, index)?;
        if dialog.select_file(&target_file).is_err() { q.session_file_failed(R::GtkSelectionSetter); return Err(()); }
        // Setter success is not selection/transfer evidence. ActivateFile still
        // requires the exact selected GFile and the original response callback.
        Ok(true)
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn activate_observed_session_file(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>, index: u8) -> Result<bool, ()> {
        use installed_observation::{SessionRejection as R, SessionWait as W,
            SessionPickerReadiness as P, SessionPickerFolder as F, SessionPickerSelection as S};
        let Some((id, dialog, select, _)) = observed_session_file(app, q, index, true)? else { return Ok(false); };
        let mut picker = P::NotSampled;
        if select {
            let Some(path) = q.session_file_target(index) else { q.session_file_failed(R::GtkSelectionState); return Err(()); };
            // Closed diagnostic getters only; none becomes an activation predicate.
            // These ordered observations are not an atomic GTK snapshot.
            let mapped = dialog.is_mapped();
            let parent = path.parent().map(gtk::gio::File::for_path);
            let folder = match dialog.current_folder_file() {
                None => F::Absent,
                Some(actual) if parent.as_ref().is_some_and(|target| actual.equal(target)) => F::TargetParent,
                Some(_) => F::Other,
            };
            // Reuse the original GFile getter/equality readiness conditions.
            // The production callback still owns the sole native_path transfer.
            let Some(file) = dialog.file() else {
                picker = P::Sampled { mapped, folder, selected:S::Absent };
                q.session_file_wait(index, true, W::GtkSelectionAbsent, picker); return Ok(false);
            };
            if !file.equal(&gtk::gio::File::for_path(&path)) {
                let selected = if parent.as_ref().is_some_and(|target| file.equal(target)) { S::TargetParent }
                    else if q.session_file_firebase_peer().is_some_and(|peer| file.equal(&gtk::gio::File::for_path(peer))) { S::FirebasePeer }
                    else { S::Other };
                picker = P::Sampled { mapped, folder, selected };
                q.session_file_wait(index, true, W::GtkSelectionDifferent, picker); return Ok(false);
            }
            picker = P::Sampled { mapped, folder, selected:S::Target };
            q.session_file_wait(index, true, W::NotSampled, picker);
        }
        let response = if select { gtk::ResponseType::Accept } else { gtk::ResponseType::Cancel };
        let button = match dialog.widget_for_response(response).and_then(|widget| widget.downcast::<gtk::Button>().ok()) {
            Some(button) => button,
            None => { q.session_file_failed(R::GtkResponseWidget); return Err(()); },
        };
        if !button.is_visible() || dialog.response_for_widget(&button) != response
            || button.label().as_deref() != Some(if select { "Select" } else { "Cancel" }) { q.session_file_failed(R::GtkActionWidget); return Err(()); }
        if !button.is_sensitive() { q.session_file_wait(index, true, W::GtkActionInsensitive, picker); return Ok(false); }
        q.session_file_activation(id, index)?;
        // The existing GtkDialog handler emits the response. No direct
        // response/begin_response call or second filename read is permitted.
        button.emit_clicked(); Ok(true)
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) fn activate_observed_quit(app: &tauri::AppHandle, q: &Arc<installed_observation::Observation>) -> Result<bool, ()> {
        if !gtk::is_initialized_main_thread() { return Err(()); }
        let original = DIALOG.with(|book| {
            let book = book.try_borrow().map_err(|_| ())?;
            let Some(entry) = book.as_ref() else { return Ok(None); };
            let Object::Message(dialog) = &entry.object else { return Err(()); };
            let (context, call) = entry.observation.as_ref().ok_or(())?;
            // Local refs to the already-owned original only. No GTK getter,
            // action, callback or observation lock under the object-book borrow.
            Ok(Some((entry.id, dialog.clone(), context.clone(), call.clone())))
        })?;
        let Some((id, dialog, context, call)) = original else { return Ok(false); };
        if !context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual, q)) { return Err(()); }
        let call = call.upgrade().ok_or(())?;
        let owner = call.owner().ok_or(())?;
        if owner.id != id || !Arc::ptr_eq(&owner.gui, &call) || owner.interrupted()
            || !call.facts().is_some_and(|facts| facts.created && facts.showing && !facts.constructing
                && !facts.not_created && !facts.response && !facts.destroyed && !facts.released && facts.refusal.is_none()) { return Err(()); }
        let main = app.get_webview_window(MAIN_WINDOW).ok_or(())?;
        let parent: gtk::Window = main.gtk_window().map_err(|_| ())?.upcast();
        if dialog.title().as_deref() != Some("Quit and discard unsaved drafts?")
            || !dialog.is_visible() || !dialog.is_modal()
            || dialog.transient_for().as_ref() != Some(&parent) { return Err(()); }
        let response = if q.quit_selects_ok(id)? { gtk::ResponseType::Ok } else { gtk::ResponseType::Cancel };
        let button = dialog.widget_for_response(response).ok_or(())?.downcast::<gtk::Button>().map_err(|_| ())?;
        if !button.is_visible() || !button.is_sensitive() || dialog.response_for_widget(&button) != response { return Err(()); }
        q.native_activation(id)?;
        // Activate the actual selected action widget. GtkDialog's original clicked
        // handler emits the response; never call response/begin_response here.
        button.emit_clicked();
        // These temporary GTK refs leave before the queued native close/release
        // continuation can run on this thread. Nothing is stored in the test.
        Ok(true)
    }

    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    pub(super) mod topology {
        use super::*;
        use crate::shell::qualification::{Qualification, TopologyTags};
        type Check<T> = Result<T, &'static str>;
        fn need(ok: bool, reason: &'static str) -> Check<()> { if ok { Ok(()) } else { Err(reason) } }

        // Weak registrations only. Retired is a scalar tombstone, never a new
        // acquisition opportunity. No extra retained strong Gtk/Atk owner.
        struct MainMetadata {
            window: gtk::glib::WeakRef<gtk::Window>, accessible: gtk::glib::WeakRef<gtk::atk::Object>,
            context: Weak<Qualification>, id: String,
        }
        enum MainBook { Empty, Bound(MainMetadata), Retired }
        thread_local! { static MAIN: RefCell<MainBook> = const { RefCell::new(MainBook::Empty) }; }
        pub(super) struct DialogMetadata {
            accessible: gtk::glib::WeakRef<gtk::atk::Object>, call: Weak<GuiCall>,
            context: Weak<Qualification>, tags: TopologyTags,
        }

        // These data-only witnesses have no constructor outside this actual
        // original-object observer. Q cannot supply loose IDs/true in lieu of it.
        pub(in crate::shell) struct Tagged(TopologyTags);
        impl Tagged { pub(in crate::shell) fn into_tags(self) -> TopologyTags { self.0 } }
        pub(in crate::shell) struct Checked { tags: TopologyTags, at_ns: u64 }
        impl Checked { pub(in crate::shell) fn into_parts(self) -> (TopologyTags, u64) { (self.tags, self.at_ns) } }
        pub(in crate::shell) struct Retired { operation: u32, main_retired: bool }
        impl Retired { pub(in crate::shell) fn into_parts(self) -> (u32, bool) { (self.operation, self.main_retired) } }

        fn window(object: &Object) -> gtk::Window {
            match object { Object::File(d) => d.clone().upcast(), Object::Message(d) => d.clone().upcast() }
        }
        fn same_window(object: &Object, original: &gtk::Window) -> bool {
            match object { Object::File(d) => d.upcast_ref::<gtk::Window>() == original,
                Object::Message(d) => d.upcast_ref::<gtk::Window>() == original }
        }
        fn live(call: &Arc<GuiCall>, q: &Arc<Qualification>, n: u32, showing: bool) -> Check<()> {
            need(gtk::is_initialized_main_thread(), "sg1_topology_thread")?;
            let owner = call.owner().ok_or("sg1_topology_original_work")?;
            need(owner.id == n && Arc::ptr_eq(&owner.gui, call) && !owner.interrupted()
                && call.fixture_context().is_some_and(|actual| Arc::ptr_eq(&actual, q)), "sg1_topology_original_context")?;
            let facts = call.facts().ok_or("sg1_topology_facts")?;
            need(facts.created && !facts.constructing && facts.showing == showing && !facts.not_created
                && !facts.response && !facts.destroyed && !facts.released && !facts.close_queued
                && facts.refusal.is_none(), "sg1_topology_live_original")
        }
        fn id_is(accessible: &gtk::atk::Object, expected: Option<&str>) -> Check<()> {
            let property = accessible.find_property("accessible-id").ok_or("sg1_accessible_id_missing")?;
            let flags = property.flags();
            need(property.value_type() == gtk::glib::Type::STRING
                && flags.contains(gtk::glib::ParamFlags::READABLE | gtk::glib::ParamFlags::WRITABLE)
                && !flags.contains(gtk::glib::ParamFlags::CONSTRUCT_ONLY), "sg1_accessible_id_property")?;
            let value = accessible.property_value("accessible-id");
            let actual = value.get::<Option<&str>>().map_err(|_| "sg1_accessible_id_type")?;
            // Initial foreign IDs remain untouched; do not retain/copy their
            // arbitrary text. Exact readback bounds all subsequent scalar IDs.
            need(match expected { None => actual.is_none_or(str::is_empty),
                Some(id) => id.len() <= 80 && id.is_ascii() && actual == Some(id) }, "sg1_accessible_id_changed")
        }
        fn original_main(q: &Arc<Qualification>, tags: &TopologyTags, first: bool) -> Check<Option<(gtk::Window, gtk::atk::Object)>> {
            MAIN.with(|book| {
                let book = book.try_borrow().map_err(|_| "sg1_topology_main_borrow")?;
                match &*book {
                    MainBook::Empty if first => Ok(None),
                    MainBook::Bound(main) if !first => {
                        need(main.id == tags.main_id() && main.context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual, q)), "sg1_topology_main_context")?;
                        Ok(Some((main.window.upgrade().ok_or("sg1_topology_main_lost")?,
                            main.accessible.upgrade().ok_or("sg1_topology_main_accessible_lost")?)))
                    },
                    _ => Err("sg1_topology_main_reused"),
                }
            }) // Only local ref acquisition here; no GTK property/getter API under this borrow.
        }

        pub(super) fn tag(parent: &gtk::Window, call: &Arc<GuiCall>) {
            let Some(q) = call.fixture_context() else { return; }; // Ordinary run is untouched.
            let result: Check<Tagged> = (|| {
                let n = call.owner().ok_or("sg1_topology_original_work")?.id;
                live(call, &q, n, false)?;
                let tags = q.topology_begin(n)?;
                let observed = {
                    // Exactly one short local clone of the already-owned
                    // dialog lets ALL GTK property/getter calls run without
                    // DIALOG's RefCell borrow (notify callbacks can reenter).
                    let dialog = DIALOG.with(|book| {
                        let book = book.try_borrow().map_err(|_| "sg1_topology_dialog_borrow")?;
                        let entry = book.as_ref().filter(|e| e.id == n && e.topology.is_none()).ok_or("sg1_topology_dialog_original")?;
                        Ok::<_, &'static str>(window(&entry.object))
                    })?;
                    let prior = original_main(&q, &tags, n == 1)?;
                    let main_accessible = parent.accessible().ok_or("sg1_topology_main_accessible")?;
                    let dialog_accessible = dialog.accessible().ok_or("sg1_topology_dialog_accessible")?;
                    let transient = dialog.transient_for().ok_or("sg1_topology_no_transient")?;
                    need(transient == *parent && dialog != *parent && main_accessible != dialog_accessible, "sg1_topology_native_originals")?;
                    if let Some((original, accessible)) = &prior {
                        need(original == parent && accessible == &main_accessible, "sg1_topology_main_substituted")?;
                    }
                    id_is(&main_accessible, if n == 1 { None } else { Some(tags.main_id()) })?;
                    id_is(&dialog_accessible, None)?; // Check BOTH initial values before either write.
                    if n == 1 { main_accessible.set_property("accessible-id", tags.main_id()); }
                    dialog_accessible.set_property("accessible-id", tags.dialog_id());
                    id_is(&main_accessible, Some(tags.main_id()))?; id_is(&dialog_accessible, Some(tags.dialog_id()))?;
                    live(call, &q, n, false)?;
                    let metadata = DialogMetadata { accessible: dialog_accessible.downgrade(), call: Arc::downgrade(call),
                        context: Arc::downgrade(&q), tags: tags.clone() };
                    DIALOG.with(|book| {
                        let mut book = book.try_borrow_mut().map_err(|_| "sg1_topology_dialog_borrow")?;
                        let entry = book.as_mut().filter(|e| e.id == n && e.topology.is_none()).ok_or("sg1_topology_dialog_changed")?;
                        need(same_window(&entry.object, &dialog), "sg1_topology_dialog_substituted")?;
                        entry.topology = Some(metadata); Ok::<_, &'static str>(())
                    })?;
                    if n == 1 {
                        let metadata = MainMetadata { window: parent.downgrade(), accessible: main_accessible.downgrade(),
                            context: Arc::downgrade(&q), id: tags.main_id().to_owned() };
                        MAIN.with(|book| {
                            let mut book = book.try_borrow_mut().map_err(|_| "sg1_topology_main_borrow")?;
                            need(matches!(&*book, MainBook::Empty), "sg1_topology_main_reused")?;
                            *book = MainBook::Bound(metadata); Ok::<_, &'static str>(())
                        })?;
                    }
                    Tagged(tags)
                }; // Actually drop dialog clone, accessibles, transient and all upgraded refs BEFORE event.
                Ok(observed)
            })();
            if result.and_then(|observed| q.topology_tagged(observed)).is_err() { q.refuse(); }
            // A partial tag is NOT rolled back/retried. Real constructor,
            // response/STOP and disposal continue through their original paths.
        }

        pub(in crate::shell) fn inspect(weak: Weak<Qualification>, n: u32) {
            let Some(q) = weak.upgrade() else { return; };
            let result: Check<Checked> = (|| {
                q.topology_check_ready(n)?;
                let observed = {
                    let (dialog, original_accessible, call, context, tags) = DIALOG.with(|book| {
                        let book = book.try_borrow().map_err(|_| "sg1_topology_dialog_borrow")?;
                        let entry = book.as_ref().filter(|e| e.id == n).ok_or("sg1_topology_dialog_original")?;
                        let metadata = entry.topology.as_ref().ok_or("sg1_topology_untagged")?;
                        Ok::<_, &'static str>((window(&entry.object), metadata.accessible.upgrade().ok_or("sg1_topology_accessible_lost")?,
                            metadata.call.upgrade().ok_or("sg1_topology_call_lost")?, metadata.context.upgrade().ok_or("sg1_topology_context_lost")?,
                            metadata.tags.clone()))
                    })?;
                    need(tags.operation() == n && Arc::ptr_eq(&context, &q), "sg1_topology_check_context")?;
                    live(&call, &q, n, true)?;
                    let (main, original_main_accessible) = original_main(&q, &tags, false)?.ok_or("sg1_topology_main_missing")?;
                    let main_accessible = main.accessible().ok_or("sg1_topology_main_accessible")?;
                    let dialog_accessible = dialog.accessible().ok_or("sg1_topology_dialog_accessible")?;
                    let transient = dialog.transient_for().ok_or("sg1_topology_no_transient")?;
                    need(transient == main && dialog != main && main_accessible != dialog_accessible
                        && main_accessible == original_main_accessible && dialog_accessible == original_accessible, "sg1_topology_check_originals")?;
                    id_is(&main_accessible, Some(tags.main_id()))?; id_is(&dialog_accessible, Some(tags.dialog_id()))?;
                    live(&call, &q, n, true)?;
                    Checked { tags, at_ns: q.topology_clock()? }
                }; // No extra Gtk/Atk wrapper, Value or weak registration survives to completion publication.
                Ok(observed)
            })();
            if result.and_then(|observed| q.topology_checked(observed)).is_err() { q.refuse(); }
            // Successful completion publication is the final memory operation;
            // it is not a response-unwind/destroy/coordinator-join substitute.
        }

        pub(super) fn retire(call: &Arc<GuiCall>, n: u32, had_metadata: bool) {
            // Caller has ALREADY dropped the actual original NativeDialog,
            // including its weak accessible/call/context metadata, off-borrow.
            let Some(q) = call.fixture_context() else { return; };
            if !had_metadata || q.topology_retire_ready(n).is_err() { q.refuse(); }
            let result: Check<Retired> = (|| {
                need(gtk::is_initialized_main_thread(), "sg1_topology_retire_thread")?;
                let clear = n == 5 || q.topology_failed();
                let (removed, main_retired) = MAIN.with(|book| {
                    let mut book = book.try_borrow_mut().map_err(|_| "sg1_topology_main_borrow")?;
                    match &*book {
                        MainBook::Bound(main) => need(main.context.upgrade().is_some_and(|actual| Arc::ptr_eq(&actual, &q)), "sg1_topology_retire_context")?,
                        MainBook::Empty if q.topology_failed() => {},
                        _ => return Err("sg1_topology_retire_repeated"),
                    }
                    if clear {
                        let removed = match std::mem::replace(&mut *book, MainBook::Retired) { MainBook::Bound(main) => Some(main), _ => None };
                        Ok((removed, true))
                    } else { Ok((None, false)) }
                })?;
                drop(removed); // Really g_weak_ref_clear BOTH extracted main refs BEFORE Retired, not merely TLS=None.
                need(had_metadata, "sg1_topology_retire_untagged")?;
                Ok(Retired { operation: n, main_retired })
            })();
            if result.and_then(|observed| q.topology_retired(observed)).is_err() { q.refuse(); }
        }
    }

    enum DialogResult { Single(PathBuf), Images(Vec<PathBuf>) }

    pub(crate) async fn run_owned_dialog(app: &tauri::AppHandle, owner: &Arc<OriginalWork>, choice: DialogChoice, initial_folder: Option<PathBuf>) -> Result<Option<PathBuf>, Reason> {
        if matches!(choice, DialogChoice::PublicImages) { not_created(&owner.gui, Reason::InvalidRequest); return Err(Reason::InvalidRequest); }
        match run_owned_choice(app, owner, choice, initial_folder).await? {
            Some(DialogResult::Single(path)) => Ok(Some(path)), None => Ok(None),
            Some(DialogResult::Images(_)) => Err(Reason::CleanupUnknown),
        }
    }
    pub(crate) async fn run_owned_images_dialog(app: &tauri::AppHandle, owner: &Arc<OriginalWork>) -> Result<Option<Vec<PathBuf>>, Reason> {
        match run_owned_choice(app, owner, DialogChoice::PublicImages, None).await? {
            Some(DialogResult::Images(paths)) => Ok(Some(paths)), None => Ok(None),
            Some(DialogResult::Single(_)) => Err(Reason::CleanupUnknown),
        }
    }
    // One original native create/response/close/release loop for both result
    // shapes. A multi-selection never passes through the credential path cell.
    async fn run_owned_choice(app: &tauri::AppHandle, owner: &Arc<OriginalWork>, choice: DialogChoice, initial_folder: Option<PathBuf>) -> Result<Option<DialogResult>, Reason> {
        let call = owner.gui.clone();
        // Exactly this new purpose needs a native registration folder. Existing
        // File/Project/Evidence/Quit callers must continue to pass None.
        let folder_admitted = match (choice, initial_folder.as_deref()) {
            (DialogChoice::ProjectPath(_), Some(path)) => path.to_str().is_some() && crate::asset_source::path_hint(path).is_ok(),
            (DialogChoice::ProjectPath(_), None) | (_, Some(_)) => false,
            (_, None) => true,
        };
        if !folder_admitted { not_created(&call, Reason::SourceRefused); return Err(Reason::SourceRefused); }
        // Tauri run_on_main_thread is inline for a main-thread caller. Checking
        // here AND at both dispatch points is required for actual unwind proof.
        if gtk::is_initialized_main_thread() || !gtk::is_initialized() {
            not_created(&call, Reason::Unqualified); return Err(Reason::Unqualified);
        }
        let window = match app.get_webview_window(MAIN_WINDOW) {
            Some(window) => window, None => { not_created(&call, Reason::DocumentLost); return Err(Reason::DocumentLost); }
        };
        {
            let Some(mut facts) = call.facts() else { call.failed(Reason::CleanupUnknown); return Err(Reason::CleanupUnknown); };
            if facts.dispatched || facts.created { return Err(Reason::CleanupUnknown); }
            facts.dispatched = true;
        }
        gtk_fixture!(call, ConstructDispatch, 1);
        let construct_call = call.clone(); let construct_app = app.clone();
        if window.run_on_main_thread(move || construct(construct_app, construct_call, choice, initial_folder)).is_err() {
            // Scheduling failure is not positive not-created evidence. Keep the
            // original acquisition facts and coordinator, with no fallback.
            call.failed(Reason::CleanupUnknown);
        }
        loop {
            let (close, release, outcome) = {
                let Some(mut facts) = call.facts() else { call.failed(Reason::CleanupUnknown); return Err(Reason::CleanupUnknown); };
                let outcome = if facts.not_created { Some(Err(facts.refusal.unwrap_or(Reason::SourceRefused))) }
                    else if facts.destroyed && facts.released && facts.close_ack {
                        if matches!(choice, DialogChoice::Quit) { Some(Ok(None)) }
                        else if let Some(reason) = facts.refusal { Some(Err(reason)) }
                        else if matches!(choice, DialogChoice::ProjectPath(_) | DialogChoice::PublicImages) && facts.declined && !facts.accepted { Some(Ok(None)) }
                        else if !facts.accepted || owner.interrupted() { Some(Err(Reason::UserCancelled)) }
                        else if matches!(choice, DialogChoice::PublicImages) {
                            Some(call.take_public_images().and_then(|paths| paths.map(DialogResult::Images).map(Some).ok_or(Reason::SourceRefused)))
                        }
                        else { Some(facts.selected.take().map(DialogResult::Single).map(Some).ok_or(Reason::SourceRefused)) }
                    } else { None };
                let close = facts.created && (facts.response || facts.destroyed || owner.interrupted()) && !facts.close_queued;
                if close { facts.close_queued = true; }
                let release = facts.destroyed && facts.close_ack && !facts.release_queued;
                if release { facts.release_queued = true; }
                (close, release, outcome)
            };
            if let Some(outcome) = outcome {
                if matches!(choice, DialogChoice::PublicImages) {
                    // Known original native settlement precedes dropping any
                    // accepted paths on cancellation/refusal. Unknown GUI
                    // owners keep the original cell for later reconciliation.
                    drop(call.take_public_images()?);
                }
                return outcome;
            }
            if close {
                if gtk::is_initialized_main_thread() { call.failed(Reason::CleanupUnknown); }
                else {
                    let call = call.clone(); let failure = call.clone(); let id = owner.id;
                    gtk_fixture!(call, CloseDispatch, 1);
                    if window.run_on_main_thread(move || close_after_response(call, id)).is_err() { failure.failed(Reason::CleanupUnknown); }
                }
            }
            if release {
                if gtk::is_initialized_main_thread() { call.failed(Reason::CleanupUnknown); }
                else {
                    let call = call.clone(); let failure = call.clone(); let id = owner.id;
                    gtk_fixture!(call, ReleaseDispatch, 1);
                    if window.run_on_main_thread(move || release_after_destroy(call, id)).is_err() { failure.failed(Reason::CleanupUnknown); }
                }
            }
            tokio::select! {
                _ = call.wake.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(25)) => {},
            }
        }
    }
}

#[derive(Debug)]
pub struct InitializationFailed;

#[cfg(not(feature = "macos-installed-desktop-image"))]
pub fn run() -> Result<(), InitializationFailed> {
    // Installer is the only privileged entry. Do not even construct a native
    // window/document/project picker in a root or incompatible Mac process.
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    if mrk_macos_installed_native::real_user().is_err() { return Err(InitializationFailed); }
    // Only the exact ordinary installed role consumes the C/exec handoff. The
    // explicitly instrumented Aqua main keeps its original case/environment
    // route and makes no M2/shared-gate claim. No runtime environment bypass.
    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "desktop-shell", feature = "custom-protocol",
        not(test), not(feature = "development-runtime"), not(feature = "macos-installed-observation"),
        not(feature = "windows-installed-observation"), not(feature = "macos-installed-installer"),
        not(feature = "macos-installed-installer-fixture"), not(feature = "macos-android-registration-helper"),
        not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher")))]
    if mrk_macos_installed_native::installed_entry::admit_once().is_err() { return Err(InitializationFailed); }
    run_builder(builder()).map(|_| ())
}

/// The separate fixed image facade already consumed argv admission and owns its
/// actual pre-dlopen SH. Never rerun the duplicate linked gate static here.
/// No renderer/CLI/env selector reaches this compile-time role.
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-desktop-image"))]
pub fn run_installed_image() -> Result<(), InitializationFailed> {
    if mrk_macos_installed_native::real_user().is_err() { return Err(InitializationFailed); }
    run_builder(builder()).map(|_| ())
}

fn builder() -> tauri::Builder<tauri::Wry> {
    let builder = tauri::Builder::default();
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    let windows_startup = owned_windows::startup();
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    let builder = {
        // The same original is captured before any WebView exists; the protocol
        // cannot depend on a manager lookup during runtime construction.
        let original = windows_startup.clone();
        builder.register_asynchronous_uri_scheme_protocol(owned_windows::SCHEME, move |context, request, responder| {
            original.protocol(context.webview_label(), request, responder);
        })
    };
    #[cfg(target_os = "macos")]
    let builder = builder.on_web_content_process_terminate(|webview| {
        if webview.label() == MAIN_WINDOW {
            if let Some(state) = webview.try_state::<ShellState>() { state.document.lost(); }
        }
    });
    builder
        .menu(|app| {
            #[cfg(target_os = "macos")]
            {
                use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu, WINDOW_SUBMENU_ID};
                // Standard macOS Application menu as the first submenu, with a
                // custom Quit action (never the predefined Quit item) so the
                // existing main-window CloseRequested path alone owns
                // confirmation/cleanup.
                let about = PredefinedMenuItem::about(app, None, None)?;
                let app_sep_1 = PredefinedMenuItem::separator(app)?;
                let hide = PredefinedMenuItem::hide(app, None)?;
                let hide_others = PredefinedMenuItem::hide_others(app, None)?;
                let show_all = PredefinedMenuItem::show_all(app, None)?;
                let app_sep_2 = PredefinedMenuItem::separator(app)?;
                let quit = MenuItem::with_id(
                    app,
                    QUIT_MENU_ID,
                    "Quit Mobile Release Kit",
                    true,
                    Some("CmdOrCtrl+Q"),
                )?;
                let app_menu = Submenu::with_items(
                    app,
                    "Mobile Release Kit",
                    true,
                    &[&about, &app_sep_1, &hide, &hide_others, &show_all, &app_sep_2, &quit],
                )?;

                // Retain standard AppKit responder-chain editing for native
                // panels and web inputs; no renderer shortcut or clipboard access.
                let undo = PredefinedMenuItem::undo(app, None)?;
                let redo = PredefinedMenuItem::redo(app, None)?;
                let edit_sep = PredefinedMenuItem::separator(app)?;
                let cut = PredefinedMenuItem::cut(app, None)?;
                let copy = PredefinedMenuItem::copy(app, None)?;
                let paste = PredefinedMenuItem::paste(app, None)?;
                let select_all = PredefinedMenuItem::select_all(app, None)?;
                let edit_menu = Submenu::with_items(
                    app,
                    "Edit",
                    true,
                    &[&undo, &redo, &edit_sep, &cut, &copy, &paste, &select_all],
                )?;

                let minimize = PredefinedMenuItem::minimize(app, None)?;
                let maximize = PredefinedMenuItem::maximize(app, None)?;
                let fullscreen = PredefinedMenuItem::fullscreen(app, None)?;
                let window_sep = PredefinedMenuItem::separator(app)?;
                let close_window = PredefinedMenuItem::close_window(app, None)?;
                let window_menu = Submenu::with_id_and_items(
                    app,
                    WINDOW_SUBMENU_ID,
                    "Window",
                    true,
                    &[&minimize, &maximize, &fullscreen, &window_sep, &close_window],
                )?;
                window_menu.set_as_windows_menu_for_nsapp()?;

                Menu::with_items(app, &[&app_menu, &edit_menu, &window_menu])
            }
            #[cfg(not(target_os = "macos"))]
            {
                use tauri::menu::{Menu, MenuItem, Submenu};
                // A custom action, never the predefined Quit item: the existing
                // main-window CloseRequested path alone owns confirmation/cleanup.
                let quit = MenuItem::with_id(app, QUIT_MENU_ID, "Quit", true, Some("CmdOrCtrl+Q"))?;
                let file = Submenu::with_items(app, "File", true, &[&quit])?;
                Menu::with_items(app, &[&file])
            }
        })
        .on_menu_event(|app, event| {
            if event.id().as_ref() != QUIT_MENU_ID { return; }
            if let Some(main) = app.get_webview_window(MAIN_WINDOW) {
                if main.label() == MAIN_WINDOW { let _ = main.close(); }
            }
        })
        .setup(move |app| {
            diagnostic(b"MRKDBG_DESKTOP_BOOTSTRAP=setup-enter\n");
            let resources = app.path().resource_dir()?;
            #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let observation = app.try_state::<Arc<installed_observation::Observation>>().map(|q| q.inner().clone());
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            if let Some(q) = &observation { windows_startup.bind_observer_diagnostic(q.diagnostic()); }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            let bridge = Arc::new(match &observation { Some(q) => q.build_bridge(resources)?, None => DesktopBridge::new(resources) });
            #[cfg(not(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
            let bridge = Arc::new(DesktopBridge::new(resources));
            #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            if let Some(q) = &observation { q.attach(&bridge.supervisor)?; }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            let fixture = app.try_state::<Arc<qualification::Qualification>>().map(|q| q.inner().clone());
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            let document = if let Some(context) = &fixture {
                let state = app.state::<Mutex<Option<qualification::FixtureAdmission>>>();
                let permit = state.lock().map_err(|_| "SG1 permit lock poisoned")?.take().ok_or("SG1 permit missing")?;
                let document = DocumentBinding::for_fixture(bridge.clone(), permit)?;
                context.attach(bridge.clone())?; document
            } else { DocumentBinding::new(bridge.clone()) };
            #[cfg(not(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
            let document = DocumentBinding::new(bridge.clone());
            document.bind_preferences(app.path().app_local_data_dir()?).map_err(|_| "Capability settings could not be bound.")?;
            // One native-only nomination on this original Document. Resolver
            // or binding failure leaves only tool acquisition unavailable;
            // no alternate path, retry, directory creation or action is used.
            #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "macos-android-registration-helper")))]
            {
                #[cfg(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64")))]
                let observed_application=observation.as_ref().and_then(|q|q.tool_setup_application().or_else(||q.git_fetch_application()).or_else(||q.git_push_application()).or_else(||q.git_upstream_application()).or_else(||q.git_cli_application()));
                #[cfg(not(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64"))))]
                let observed_application:Option<&std::path::Path>=None;
                if let Some(path)=observed_application {document.bind_tool_acquisition(path)?;}
                else if let Ok(application_data)=app.path().app_local_data_dir(){let _=document.bind_tool_acquisition(&application_data);}
            }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            if let Some(q) = &observation { q.bind_diagnostic_document(document.clone()); }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(q) = &observation { q.attach_session(&document)?; q.attach_commands(&document)?; }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if let Some(q) = &observation { q.attach_ios(&document, &bridge.ios_archive)?; q.attach_project_fields(&document)?; q.attach_vault(&document)?; q.attach_tool_setup(&document)?; q.attach_git_fetch(&document)?; q.attach_git_push(&document)?; q.attach_git_upstream(&document)?; q.attach_git_cli(&document)?; q.attach_recovery(&document, &bridge.project_recovery)?; }
            let (relay_stop, stop_receiver) = watch::channel(false);
            app.manage(crate::asc_dashboard::NativeState::new(Arc::new(ShellAscDashboardOwner {
                bridge: bridge.clone(),
                document: document.clone(),
                app_local_data_dir: app.path().app_local_data_dir().ok(),
            })));
            app.manage(crate::direct_store_delivery::DirectDeliveryState::default());
            app.manage(ShellState {
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                fixture: fixture.clone(),
                #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                observation: observation.clone(),
                bridge: bridge.clone(), document: document.clone(),
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] picker: Arc::new(AtomicBool::new(false)),
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))] closing: AtomicBool::new(false),
                exit_ready: AtomicBool::new(false), relay_stop, relay: AsyncMutex::new(RelayBook { handle: None, settled: false,
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] version_reserve:Arc::new(crate::asset_session::ReserveRelay::new()),
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key:Arc::new(crate::asset_session::UploadKeyRelay::new()) }),
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] exit_observer: Mutex::new(None),
            });
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            let navigation_fixture = fixture.clone();
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            let page_fixture = fixture.clone();
            #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let page_observation = observation.clone();
            #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let navigation_observation = observation.clone();
            #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let navigation = document.clone();
            #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let page = document.clone();
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            let startup = windows_startup.clone();
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            {
                startup.bind(document.clone())?;
                if !app.manage(startup.clone()) {
                    startup.unknown();
                    return Err("The original Windows startup could not be registered.".into());
                }
            }
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            let navigation_windows = startup.clone();
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            let page_windows = startup.clone();
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            let initial_url = WebviewUrl::External(tauri::Url::parse(owned_windows::REQUEST_URI)?);
            #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
            let initial_url = WebviewUrl::App("index.html".into());
            let window = WebviewWindowBuilder::new(app, MAIN_WINDOW, initial_url)
                .title("Mobile Release Kit").inner_size(1280.0, 840.0).min_inner_size(920.0, 640.0)
                .on_navigation(move |url| {
                    let _trusted = trusted_document(url);
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let route = navigation_windows.navigation(url);
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let allowed = route != owned_windows::EventRoute::Rejected;
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let _observed = (route != owned_windows::EventRoute::Controlled,
                        _trusted && route != owned_windows::EventRoute::Rejected);
                    #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    let _observed = (true, _trusted);
                    #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    let allowed = navigation.navigation(_trusted);
                    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    if let Some(q) = &navigation_observation {
                        if _observed.0 { q.navigation(_observed.1, allowed); }
                    }
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    if let Some(q) = &navigation_fixture { q.lifecycle(qualification::EventKind::Navigation, u32::from(_trusted && allowed)); }
                    allowed
                })
                .on_page_load(move |_webview, payload| {
                    let trusted = trusted_document(payload.url());
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let route = page_windows.page(&payload);
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let trusted = trusted && route != owned_windows::EventRoute::Rejected;
                    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                    let _observe = route != owned_windows::EventRoute::Controlled;
                    #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    let _observe = true;
                    #[cfg(target_os = "macos")]
                    if matches!(payload.event(), tauri::webview::PageLoadEvent::Started) {
                        // Wry's actual WK didCommitNavigation callback proves
                        // the delegate (including the selected termination
                        // hook) exists. build() Ok alone does not prove that.
                        page.hook_installed();
                    }
                    #[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    page.observe(|lifetime| match payload.event() {
                        tauri::webview::PageLoadEvent::Started => lifetime.started(trusted),
                        tauri::webview::PageLoadEvent::Finished => lifetime.finished(trusted),
                    });
                    // Diagnostic-only, after the original transition and
                    // outside observe's document lock. Never disclose a URL.
                    diagnostic(match (payload.event(), trusted) {
                        (tauri::webview::PageLoadEvent::Started, true) => b"MRKDBG_DESKTOP_BOOTSTRAP=page-start-trusted\n",
                        (tauri::webview::PageLoadEvent::Started, false) => b"MRKDBG_DESKTOP_BOOTSTRAP=page-start-untrusted\n",
                        (tauri::webview::PageLoadEvent::Finished, true) => b"MRKDBG_DESKTOP_BOOTSTRAP=page-finish-trusted\n",
                        (tauri::webview::PageLoadEvent::Finished, false) => b"MRKDBG_DESKTOP_BOOTSTRAP=page-finish-untrusted\n",
                    });
                    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                    if let Some(q) = &page_observation {
                        if _observe {
                            q.page_load(trusted, matches!(payload.event(), tauri::webview::PageLoadEvent::Finished));
                        }
                    }
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    if let Some(q) = &page_fixture { q.lifecycle(match payload.event() {
                        tauri::webview::PageLoadEvent::Started => qualification::EventKind::LoadStarted,
                        tauri::webview::PageLoadEvent::Finished => qualification::EventKind::LoadFinished,
                    }, u32::from(trusted)); }
                })
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny);
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            let window = window.data_directory(startup.user_data()?.to_path_buf())
                // Fixed normal profile: no caller/config browser arguments or
                // extensions, and no Wry default SmartScreen-disable switch.
                .additional_browser_args("").browser_extensions_enabled(false);
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            owned_windows::before_webview(&startup)?;
            let window = window.build()?;
            // Clamp initial dimensions to the monitor's usable work area so compact
            // displays (e.g. 1024x768) never push bottom sidebar controls behind the taskbar.
            if let Some(monitor) = window.current_monitor().ok().flatten().or_else(|| window.primary_monitor().ok().flatten()) {
                let scale = monitor.scale_factor().max(1.0);
                let work = monitor.work_area();
                let max_w = (f64::from(work.size.width) / scale).max(640.0);
                let max_h = (f64::from(work.size.height) / scale).max(480.0);
                let target_w = 1280.0_f64.min((max_w - 16.0).max(640.0));
                let target_h = 840.0_f64.min((max_h - 40.0).max(480.0));
                if target_w < 1280.0 || target_h < 840.0 {
                    let _ = window.set_min_size(Some(tauri::LogicalSize::new(
                        920.0_f64.min(target_w),
                        640.0_f64.min(target_h),
                    )));
                    let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
                    let _ = window.center();
                }
            }
            // The local acceptance owner starts this nonshipping test through
            // a LaunchAgent. Request ordinary OS focus; the observer must still
            // obtain its original-window witness from the actual native event.
            #[cfg(all(test, debug_assertions, target_os = "macos", target_arch = "aarch64", feature = "macos-local-git-acceptance"))]
            window.set_focus()?;
            #[cfg(all(target_os="macos",target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"),not(feature="macos-android-registration-helper")))]
            if let Some(dispatcher)=crate::saved_command_owner::AndroidServiceDispatcher::original_main(window.clone()){
                let _=document.bind_android_service_dispatcher(dispatcher);
            }
            #[cfg(all(target_os="macos",target_pointer_width="64",any(target_arch="aarch64",target_arch="x86_64"),feature="macos-installed-desktop-image"))]
            {
                // Main owns the notice original before the relay starts. A
                // partial/Unknown registration stays retained and prevents
                // later exit finality; setup does not discard its native cell.
                let _=document.install_macos_removal_notice();
            }
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            owned_windows::install(&window, startup);
            #[cfg(target_os = "linux")]
            {
                use webkit2gtk::WebViewExt;
                let install = document.clone();
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                let install_fixture = fixture.clone();
                // This may run inline, so hold no lifetime/owner lock across
                // with_webview. Outer Ok only means the callback was scheduled.
                if window.with_webview(move |platform| {
                    let terminated = install.clone();
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    let terminated_fixture = install_fixture.clone();
                    let _signal_id = platform.inner().connect_web_process_terminated(move |_, reason| {
                        terminated.lost();
                        diagnostic(b"MRKDBG_DESKTOP_BOOTSTRAP=content-terminated\n");
                        diagnostic(match reason {
                            webkit2gtk::WebProcessTerminationReason::Crashed => b"MRKDBG_DESKTOP_BOOTSTRAP=content-reason-crashed\n",
                            webkit2gtk::WebProcessTerminationReason::ExceededMemoryLimit => b"MRKDBG_DESKTOP_BOOTSTRAP=content-reason-exceeded-memory-limit\n",
                            webkit2gtk::WebProcessTerminationReason::TerminatedByApi => b"MRKDBG_DESKTOP_BOOTSTRAP=content-reason-terminated-by-api\n",
                            _ => b"MRKDBG_DESKTOP_BOOTSTRAP=content-reason-unknown\n",
                        });
                        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                        if let Some(q) = &terminated_fixture { q.lifecycle(qualification::EventKind::DocumentLost, 0); }
                    });
                    // GLib retains the handler with the original webview. All
                    // termination reasons invalidate; the ID is not a lease.
                    install.hook_installed();
                    diagnostic(b"MRKDBG_DESKTOP_BOOTSTRAP=hook-installed\n");
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    if let Some(q) = &install_fixture { q.lifecycle(qualification::EventKind::HookInstalled, 1); }
                }).is_err() { document.lost(); }
            }
            #[cfg(not(any(target_os = "linux", all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
            { let _ = window; }
            let state = app.state::<ShellState>();
            // Setup is synchronous and these fresh slots cannot be contended.
            // Both observer bodies wait behind barriers until their ORIGINAL
            // handles have been stored in the application, not an invoke.
            let mut book = state.relay.try_lock().map_err(|_| "The original event relay could not be retained.")?;
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let reserve=book.version_reserve.clone(); // Rooted before either enter barrier.
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let upload_key=book.upload_key.clone();
            let (handle, start) = start_relay(app.handle().clone(), bridge.edits.clone(), document.clone(), stop_receiver,
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] reserve.clone(),
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key.clone());
            book.handle = Some(handle); drop(book);
            let _ = start.send(());
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            {
                let mut book = state.exit_observer.lock().map_err(|_| "The original exit observer could not be retained.")?;
                let (handle, start) = start_exit_observer(app.handle().clone(), document,
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] reserve,
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))] upload_key);
                *book = Some(handle); drop(book);
                let _ = start.send(());
            }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(context) = &fixture { context.start(app.handle().clone())?; }
            Ok(())
        })
        .invoke_handler(|invoke: tauri::ipc::Invoke<tauri::Wry>| {
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            {
                let webview = invoke.message.webview_ref();
                let allowed = webview.label() == MAIN_WINDOW
                    && webview.try_state::<Arc<owned_windows::Startup>>().is_some_and(|startup| startup.first_party_phase())
                    && webview.url().is_ok_and(|url| trusted_document(&url));
                if !allowed {
                    // Additional first-party refusal only: current URL is not
                    // historical request-origin proof, and this generated
                    // handler does not intercept supplier listen/unlisten IPC.
                    invoke.resolver.reject(BridgeError::new("startup_document_unavailable",
                        "The original packaged application document is not available."));
                    return true;
                }
            }
            for &cap in crate::capability_preferences::required(invoke.message.command()) {
                let enabled = preferences_root(invoke.message.webview_ref()).ok()
                    .and_then(|path| cap.enabled(&path).ok()).unwrap_or(false);
                if !enabled {
                    invoke.resolver.reject(BridgeError::new("capability_disabled", "This action is restricted in Settings."));
                    return true;
                }
            }
            let handler: fn(tauri::ipc::Invoke<tauri::Wry>) -> bool =
                tauri::generate_handler![
            github_account_action, github_account_connect, capability_settings, set_capability, set_window_theme,
            retained_data_preview, retained_data_remove, direct_store_delivery,
            app_info, application_read_status, allow_application_read, revoke_application_read,
            allow_agent_identity_action, agent_identity_action_status, revoke_agent_identity_action,
            agent_identity_status, allow_agent_identity, revoke_agent_identity, decline_agent_identity, review_agent_identity, prepare_agent_identity, apply_agent_identity,
            agent_local_check_access, allow_agent_local_check, revoke_agent_local_check,
            agent_version_edit_status, allow_agent_version_edit_apply, revoke_agent_version_edit,
            agent_configuration_status, allow_agent_configuration_apply, revoke_agent_configuration,
            agent_initialization_status, allow_agent_initialization, revoke_agent_initialization,
            agent_workflow_edit_status, allow_agent_workflow_edit, revoke_agent_workflow_edit,
            agent_metadata_images_prepare_status, agent_metadata_images_inspect, agent_metadata_images_prepare_cancel,
            agent_metadata_images_status, allow_agent_metadata_images_apply, revoke_agent_metadata_images,
            agent_metadata_text_status, allow_agent_metadata_text_apply, revoke_agent_metadata_text,
            agent_version_reserve_access, allow_agent_version_reserve, revoke_agent_version_reserve, agent_version_reserve_review_status, cancel_agent_version_reserve_review,
            agent_upload_key_access, allow_agent_upload_key, revoke_agent_upload_key,
            agent_git_index_access, allow_agent_git_index, revoke_agent_git_index,
            agent_git_commit_access, allow_agent_git_commit, revoke_agent_git_commit,
            agent_git_repository_access, allow_agent_git_repository, revoke_agent_git_repository,
            agent_git_remote_access, allow_agent_git_remote, revoke_agent_git_remote,
            agent_android_build_access, allow_agent_android_build, revoke_agent_android_build,
            agent_store_preparation_access, revoke_agent_store_preparation, allow_agent_store_prepare, allow_agent_store_preparation_start,
            agent_store_access, allow_agent_store, revoke_agent_store,
            agent_local_history_access, allow_agent_local_history, revoke_agent_local_history,
            agent_github_action_access, allow_agent_github_action, revoke_agent_github_action, agent_github_action_request_status,
            agent_apple_provisioning_access,allow_agent_apple_provisioning,revoke_agent_apple_provisioning,agent_apple_provisioning_request_status,
            agent_tool_setup_access, allow_agent_tool_setup, revoke_agent_tool_setup, agent_tool_setup_request_status,
            agent_ios_archive_access, allow_agent_ios_archive, revoke_agent_ios_archive,
            reveal_installation, installation_status, inspect_installation, cancel_installation,
            installation_preparation_status, prepare_installation_quit,
            choose_project, choose_project_path, project_snapshot, catalog, environment_requirements, release_version_observe,
            artifact_evidence_choose, artifact_evidence_status, artifact_evidence_observe, artifact_evidence_cancel,
            release_evidence_choose, release_evidence_status, release_evidence_observe, release_evidence_cancel,
            start_environment_diagnostics, environment_diagnostics_status, cancel_environment_diagnostics,
            prepare_local_release_history, start_local_release_history, local_release_history_status, cancel_local_release_history,
            prepare_apple_provisioning, start_apple_provisioning, apple_provisioning_status, cancel_apple_provisioning,
            prepare_local_store_preflight, start_local_store_preflight, local_store_preflight_status, cancel_local_store_preflight,
            prepare_local_store_prepare, start_local_store_prepare, local_store_prepare_status, cancel_local_store_prepare,
            prepare_local_store_execute, start_local_store_execute, local_store_execute_status, cancel_local_store_execute,
            prepare_local_store_reconcile, start_local_store_reconcile, local_store_reconcile_status, cancel_local_store_reconcile,
            prepare_offline_preflight, start_offline_preflight, offline_preflight_status, cancel_offline_preflight,
            prepare_tool_acquisition, start_tool_acquisition, tool_acquisition_status, cancel_tool_acquisition,
            prepare_android_build, start_android_build, android_build_status, cancel_android_build,
            android_toolchain_catalog_status, refresh_android_toolchain_catalog, recover_android_toolchain, select_android_toolchain, cancel_android_toolchain_catalog,
            android_tool_sources_status, choose_android_tool_source, cancel_android_tool_source,
            android_tool_registration_status, inspect_android_tool_sources, register_android_tool_sources, cancel_android_tool_registration,
            android_tool_service_status, check_android_tool_service, request_android_tool_service_registration, open_android_tool_service_approval_settings, cancel_android_tool_service,
            prepare_project_recovery, start_project_recovery, project_recovery_status, cancel_project_recovery,
            prepare_ios_archive, start_ios_archive, ios_archive_status, cancel_ios_archive,
            artifact_inspection_pick, artifact_inspection_prepare, artifact_inspection_start, artifact_inspection_cancel, artifact_inspection_status, artifact_inspection_discard,
            validate_config, suggest_config, preview_config,
            propose_github_setup,
            open_config_edit, prepare_config_edit, apply_config_edit, close_config_edit, config_edit_status,
            github_workflow_edit_open, github_workflow_edit_prepare, github_workflow_edit_apply,
            github_workflow_edit_close, github_workflow_edit_status,
            project_initialization_open, project_initialization_prepare, project_initialization_apply,
            project_initialization_discard, project_initialization_status,
            metadata_text_observe, metadata_text_validate, metadata_text_edit_open, metadata_text_edit_prepare,
            metadata_text_edit_apply, metadata_text_edit_close, metadata_text_edit_status,
            metadata_images_catalog, metadata_images_choose, metadata_images_selection_status, metadata_images_selection_cancel,
            metadata_images_edit_open, metadata_images_recovery_open, metadata_images_edit_prepare,
            metadata_images_edit_apply, metadata_images_edit_close, metadata_images_edit_status,
            release_version_edit_open, release_version_edit_prepare, release_version_edit_apply,
            release_version_edit_close, release_version_edit_status,
            project_identity_open, project_identity_prepare, project_identity_apply,
            project_identity_close, project_identity_status,
            github_connection_status, github_connection_connect_token, github_connection_refresh, github_connection_disconnect,
            github_auth_status, github_auth_connect, github_auth_cancel, github_auth_accounts,
            github_device_status, github_device_start, github_device_check, github_device_open, github_device_cancel,
            git_read_status, git_read_start, git_read_cancel,
            version_enrollment_status, version_enrollment_review, version_enrollment_confirm, version_enrollment_cancel,
            agent_version_enrollment_review, agent_version_enrollment_confirm,
            version_reserve_status, version_reserve_review, version_reserve_start, version_reserve_cancel, version_reserve_edit,
            git_local_status, git_local_prepare, git_local_apply, git_local_discard, git_local_cancel,
            github_preflight_status, github_preflight_prepare, github_preflight_dispatch, github_preflight_track,
            github_preflight_reconcile, github_preflight_pending, github_preflight_cancel,
            github_release_status, github_release_prepare, github_release_dispatch, github_release_track,
            github_release_reconcile, github_release_pending, github_release_cancel,
            github_remote_setup_status, github_remote_setup_prepare, github_remote_setup_apply, github_remote_setup_discard, github_remote_setup_cancel,
            github_repository_create_status, github_repository_create_prepare, github_repository_create_create, github_repository_create_pending, github_repository_create_reconcile, github_repository_create_discard, github_repository_create_cancel,
            github_pull_request_status, github_pull_request_prepare, github_pull_request_create, github_pull_request_pending, github_pull_request_reconcile, github_pull_request_discard, github_pull_request_cancel,
            github_actions_retry_status, github_actions_retry_prepare, github_actions_retry_start, github_actions_retry_pending, github_actions_retry_reconcile, github_actions_retry_discard, github_actions_retry_cancel,
            github_play_cleanup_status, github_play_cleanup_prepare, github_play_cleanup_start, github_play_cleanup_pending, github_play_cleanup_observe, github_play_cleanup_discard, github_play_cleanup_cancel, github_play_cleanup_allow_agent,
            play_dashboard,
            crate::asc_dashboard::asc_dashboard,
            github_activity_status, github_activity_read, github_activity_cancel, github_browser_open,
            github_setup_publication_status, github_setup_publication_prepare, github_setup_publication_publish, github_setup_publication_pending, github_setup_publication_reconcile, github_setup_publication_discard, github_setup_publication_cancel,
            github_history_status, github_history_start, github_history_download_primary, github_history_cancel,
            vault_status, vault_open, vault_prepare_initialize, vault_unlock, asset_context, asset_choose, credential_prepare,
            upload_key_status, upload_key_prepare, upload_key_create, upload_key_recover,
            vault_prepare_delete, vault_backup_export, vault_backup_import, vault_commit, vault_bind, vault_discard, vault_lock,
            ];
            handler(invoke)
        })
        .on_window_event(|window, event| {
            if window.label() != MAIN_WINDOW { return; }
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "macos-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if !matches!(event, tauri::WindowEvent::Destroyed | tauri::WindowEvent::CloseRequested { .. }) {
                // Tauri supplies its captured ORIGINAL Window here. The label
                // only routes; missing pre-setup observer state remains inert.
                if let Some(state) = window.try_state::<ShellState>() {
                    if let Some(q) = &state.observation { q.observe_original_window(window); }
                }
            }
            if let tauri::WindowEvent::Destroyed = event {
                #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
                if let Some(startup) = window.try_state::<Arc<owned_windows::Startup>>() { startup.destroyed(); }
                if let Some(state) = window.try_state::<ShellState>() {
                    state.document.lost();
                    #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                    if let Some(q) = &state.fixture { q.lifecycle(qualification::EventKind::DocumentLost, 0); }
                }
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<ShellState>();
                if state.exit_ready.load(Ordering::SeqCst) { return; }
                api.prevent_close();
                #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
                if let Some(q) = &state.observation { q.close_prevented(); }
                #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
                if let Some(q) = &state.fixture { if !q.close_prevented() { return; } }
                request_shutdown(window.app_handle());
            }
        })
}

#[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
type LoopReturn = i32;
#[cfg(not(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
type LoopReturn = ();

fn run_builder(builder: tauri::Builder<tauri::Wry>) -> Result<LoopReturn, InitializationFailed> {
    let context = tauri::generate_context!();
    #[cfg(target_os = "windows")]
    if !context.config().app.windows.is_empty()
        || !crate::runtime::RuntimeConfig::packaged(std::path::PathBuf::new()).project_selection_profile_available() {
        diagnostic(b"The Windows shell requires its packaged normal profile and explicit pre-WebView admission.\n");
        return Err(InitializationFailed);
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    owned_windows::prepare()?;
    let application = builder.build(context);
    let application = match application {
        Ok(application) => application,
        Err(_) => {
            #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
            owned_windows::build_failed();
            diagnostic(b"The native desktop application could not initialize.\n"); return Err(InitializationFailed);
        }
    };
    let callback = |app: &tauri::AppHandle, event: tauri::RunEvent| {
        #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
        if matches!(event, tauri::RunEvent::Exit) {
            let state = app.state::<ShellState>();
            if let Some(q) = &state.observation { q.actual_exit(state.exit_ready.load(Ordering::SeqCst), &state.document, &state.bridge.edits); }
        }
        #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        if matches!(event, tauri::RunEvent::Exit) {
            let state = app.state::<ShellState>();
            if let Some(q) = &state.fixture { q.actual_exit(state.exit_ready.load(Ordering::SeqCst)); }
        }
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            let state = app.state::<ShellState>();
            if state.exit_ready.load(Ordering::SeqCst) { return; }
            api.prevent_exit();
            #[cfg(all(test, debug_assertions, feature = "desktop-shell", feature = "development-runtime", target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
            if let Some(q) = &state.fixture { q.refuse(); return; }
            request_shutdown(app);
        }
    };
    // Same event callback and original shutdown owner in either case. App::run
    // exits the process itself; only this test needs control after the actual
    // loop cleanup to join/inspect its retained original and report evidence.
    #[cfg(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    { Ok(application.run_return(callback)) }
    #[cfg(not(any(all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64"), feature = "macos-installed-observation", not(feature = "macos-installed-installer")))), all(test, debug_assertions, feature = "desktop-shell", feature = "custom-protocol", feature = "windows-installed-observation", not(feature = "development-runtime"), not(feature = "ubuntu-runtime-publisher"), not(feature = "windows-runtime-publisher"), not(feature = "macos-installed-installer"), target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
    { application.run(callback); Ok(()) }
}
