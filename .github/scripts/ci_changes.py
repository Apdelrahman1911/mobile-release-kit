"""Select affected CI checks by paths, not source hashes or test receipts."""
from __future__ import annotations

import os
import re
import subprocess


def affects_core(path: bytes) -> bool:
    if path.startswith((b"src/", b"fastlane/", b"schemas/", b"templates/",
                        b".github/scripts/", b"examples/")):
        return True
    if path.startswith(b"tests/"):
        return not path.startswith((b"tests/desktop/", b"tests/native_desktop"))
    if path.startswith(b".github/workflows/reusable-"):
        return True
    return path in {b".github/workflows/ci.yml", b".github/verification-tools.json",
                    b"README.md", b"LICENSE", b"pyproject.toml", b"MANIFEST.in",
                    b"Gemfile", b"Gemfile.lock", b".python-version", b".ruby-version"}


_MACOS_SRC_PREFIXES = (
    b"src/mobile_release/ios", b"src/mobile_release/macho", b"src/mobile_release/local_signing",
    b"src/mobile_release/checked_files", b"src/mobile_release/_native_process",
    b"src/mobile_release/_profile_", b"src/mobile_release/_command_process",
    b"src/mobile_release/owned_process", b"src/mobile_release/cancellation",
    b"src/mobile_release/preflight", b"src/mobile_release/build_inputs",
    b"src/mobile_release/credentials", b"src/mobile_release/credential_",
    b"src/mobile_release/_store_lane", b"src/mobile_release/_lifetime_evidence",
    b"src/mobile_release/operation_recovery", b"src/mobile_release/app_private",
    b"src/mobile_release/native_", b"src/mobile_release/apple",
)
_MACOS_SRC_EXACT = frozenset({
    b"src/mobile_release/__init__.py", b"src/mobile_release/cli.py",
    b"src/mobile_release/inspection.py", b"src/mobile_release/tooling.py",
    b"src/mobile_release/toolchain_policy.py", b"src/mobile_release/discovery.py",
    b"src/mobile_release/init_transaction.py", b"src/mobile_release/_store_runtime.py",
    b"src/mobile_release/provenance.py", b"src/mobile_release/stores.py",
    b"src/mobile_release/android_build_tools_macos.py",
    b"src/mobile_release/android_current_tools_macos.py",
})
_MACOS_UNIT_PREFIXES = (
    b"test_ios_", b"test_macho_", b"test_local_signing", b"test_checked_files",
    b"test_native_process", b"test_owned_process", b"test_default_cancellation",
    b"test_operation_recovery", b"test_profile_process", b"test_build_inputs",
    b"test_cli_and_build", b"test_apple_", b"test_app_private", b"test_asc_transport",
    b"test_inspection_budget", b"test_credentials_metadata", b"test_source_observation",
    b"ios_", b"local_signing_",
)
_MACOS_WORKFLOW_TEST_TOKENS = (
    b"signing", b"native", b"profile", b"command_", b"ci_",
    b"store_lane", b"ruby_capture", b"upload_validation", b"apple", b"contract",
)


def affects_macos_native(path: bytes) -> bool:
    """True only when a core change can affect Darwin/Apple-oracle/signing checks."""
    if not affects_core(path):
        return False
    if path in _MACOS_SRC_EXACT or path.startswith(_MACOS_SRC_PREFIXES):
        return True
    if path.startswith(b"src/mobile_release/") and path.endswith(b"_macos.py"):
        return True
    if path.startswith((b"fastlane/native_", b"fastlane/store_lane")):
        return True
    if path in {b"fastlane/Fastfile", b"fastlane/run_lane.rb",
                b".github/workflows/ci.yml", b".github/verification-tools.json",
                b"pyproject.toml", b"MANIFEST.in", b"Gemfile", b"Gemfile.lock",
                b".python-version", b".ruby-version"}:
        return True
    if path.startswith(b".github/scripts/") and path != b".github/scripts/stage_ci_linux_ruby.sh":
        return True
    if path.startswith(b"tests/unit/"):
        name = path[len(b"tests/unit/"):]
        return name.startswith(_MACOS_UNIT_PREFIXES) or name.endswith(b"_macos.py")
    if path.startswith(b"tests/workflow/"):
        name = path[len(b"tests/workflow/"):]
        return any(token in name for token in _MACOS_WORKFLOW_TEST_TOKENS)
    return False


def affects_desktop_native(path: bytes) -> bool:
    """Skip compilation only for known non-product inputs; unknowns build."""
    # Shared JSON fixtures and tests/native_desktop* are compiled into Rust.
    # Only the standalone JS cases and ordinary Python suites can skip native.
    if path.startswith(b"desktop/tests/") and path.endswith(b".test.mjs"):
        return False
    if path.startswith((b"docs/", b"tests/desktop/", b"tests/unit/", b"tests/workflow/",
                        b"desktop/native/macos-normal-ui/", b"packaging/microsoft-store/")):
        return False
    if path in {b"README.md", b"CONTRIBUTING.md", b"SECURITY.md", b"AGENTS.md",
                b"CHANGELOG.md", b"ARCHITECTURE.md", b"DEVELOPMENT-RUNBOOK.md", b"SUPPORT.md",
                b".github/workflows/desktop-draft-release.yml",
                b".github/workflows/desktop-github-connection-tls.yml"}:
        return False
    return True


_DESKTOP_NON_MACOS_PREFIXES = (
    b"desktop/src/", b"desktop/public/", b"desktop/packaging/linux/", b"desktop/packaging/windows/",
    b"desktop/native/linux-", b"desktop/native/windows-",
    b"desktop/helpers/windows-", b"desktop/helpers/ubuntu-",
    b"desktop/src-tauri/src/vault_store/linux", b"desktop/src-tauri/src/vault_store/windows",
    b"tests/native_desktop_installed_windows", b"tests/native_desktop_installed_ubuntu",
)
_DESKTOP_NON_MACOS_EXACT = frozenset({
    b"desktop/index.html", b"desktop/package.json", b"desktop/package-lock.json",
    b"desktop/vite.config.ts", b"desktop/vite.config.js", b"desktop/tsconfig.json",
    b"desktop/src-tauri/src/bin/runtime_publish.rs",
    b"desktop/src-tauri/src/bin/windows_runtime_publish.rs",
    b"desktop/src-tauri/tests/session_gtk_qualification.rs",
})


def affects_desktop_macos_native(path: bytes) -> bool:
    """True only when a desktop-native change needs live macOS kernel/APFS tests.

    macOS arm64 & x86_64 compilation still runs on ubuntu-24.04 via darwinkit
    whenever affects_desktop_native(path) is True.
    """
    if not affects_desktop_native(path):
        return False
    if path in _DESKTOP_NON_MACOS_EXACT or path.startswith(_DESKTOP_NON_MACOS_PREFIXES):
        return False
    if path.startswith(b"src/"):
        return affects_macos_native(path)
    return True


def main() -> None:
    event, base, head = (os.environ[key] for key in ("CI_EVENT", "CI_BASE", "CI_HEAD"))
    scope = os.environ.get("CI_SCOPE", "core")
    if scope not in {"core", "desktop"}:
        raise ValueError("Unsupported CI scope")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("Invalid event commit")
    if event not in {"pull_request", "push", "workflow_dispatch"}:
        raise ValueError("Unsupported CI event")
    if event == "workflow_dispatch" or base in {"", "0" * 40}:
        changed = True
        macos_native = True
    else:
        if not re.fullmatch(r"[0-9a-f]{40}", base):
            raise ValueError("Invalid comparison commit")
        # Checkout depth two includes both parents of the ordinary PR merge.
        # A multi-commit push may need its exact previous commit fetched once.
        if subprocess.run(["git", "cat-file", "-e", base + "^{commit}"],
                          stderr=subprocess.DEVNULL, check=False).returncode:
            subprocess.run(["git", "fetch", "--no-tags", "--depth=1", "origin", base],
                           check=True, timeout=120)
        paths = subprocess.check_output([
            "git", "-c", "core.fsmonitor=false", "diff", "--no-ext-diff",
            "--no-textconv", "--no-renames", "--name-only", "-z", base, head,
        ], timeout=30).split(b"\0")
        selector = affects_desktop_native if scope == "desktop" else affects_core
        changed = any(selector(path) for path in paths if path)
        macos_selector = affects_desktop_macos_native if scope == "desktop" else affects_macos_native
        macos_native = changed and (event == "push" or any(macos_selector(path) for path in paths if path))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        if scope == "desktop":
            output.write(f"native={'true' if changed else 'false'}\n")
            output.write(f"macos_native={'true' if macos_native else 'false'}\n")
        else:
            output.write(f"core={'true' if changed else 'false'}\n")
            output.write(f"macos_native={'true' if macos_native else 'false'}\n")
    if scope == "desktop":
        if not changed:
            print("Only known test/documentation inputs changed; fast tests still run, native builds are not repeated.")
        elif macos_native:
            print("macOS-relevant desktop inputs changed; running Linux/Windows, darwinkit macOS cross-builds, and focused macOS-26 runtime tests.")
        else:
            print("Portable/frontend/non-macOS desktop inputs changed; running Linux/Windows and darwinkit macOS cross-builds (0 macOS runners).")
    else:
        if not changed:
            print("No core input changes; retaining the required status without rerunning core verification.")
        elif macos_native:
            print("Core and macOS-native inputs changed; running Linux and focused macOS verification.")
        else:
            print("Portable core inputs changed; running Linux + darwinkit verification (0 macOS runners).")


if __name__ == "__main__":
    main()
