//! Fixed cdylib install identity, never a renamed executable.
#[allow(dead_code)]
#[path = "../../src-tauri/src/macos_install_fixed_paths.rs"]
mod installed_paths;
fn main() {
    let target = std::env::var("TARGET").expect("Cargo target required");
    assert!(matches!(target.as_str(), "aarch64-apple-darwin" | "x86_64-apple-darwin"));
    assert_eq!(std::env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("macos"));
    assert_eq!(std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref(), Ok("64"));
    println!("cargo:rerun-if-changed=../../src-tauri/src/macos_install_fixed_paths.rs");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    if std::env::var_os("CARGO_FEATURE_E2_NATIVE_FIXTURE").is_some() {
        // Fixed nonshipping identity, not an arbitrary environment link path.
        println!("cargo:rustc-link-arg-cdylib=-Wl,-install_name,@rpath/libmrk_e2_native_resident.dylib");
    } else {
        println!("cargo:rustc-link-arg-cdylib=-Wl,-install_name,{}", installed_paths::RESIDENT_IMAGE);
    }
    let min = match std::env::var("MACOSX_DEPLOYMENT_TARGET") {
        Ok(value) => match value.as_str() {
            "15.0" | "26.0" => value,
            other => panic!(
                "Unsupported MACOSX_DEPLOYMENT_TARGET={other:?}; expected \"15.0\" or \"26.0\""
            ),
        },
        Err(std::env::VarError::NotPresent) => "26.0".to_string(),
        Err(err) => panic!("Failed to read MACOSX_DEPLOYMENT_TARGET: {err}"),
    };
    println!("cargo:rustc-link-arg-cdylib=-mmacosx-version-min={min}");
}
