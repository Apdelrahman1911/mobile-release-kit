"""Remove only this user's retained Mobile Release Kit data after uninstall."""
import argparse
from contextlib import closing, contextmanager, ExitStack
import ctypes
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys

APP = "dev.mobile-release-kit.desktop"
TOKEN = "DELETE-MY-MOBILE-RELEASE-KIT-DATA"
REPLAY_FILE = Path("mobile-release-kit") / "direct-delivery-replay.json"
REPLAY_LOCK_FILE = Path("mobile-release-kit") / "direct-delivery-replay.json.lock"
SUBPROCESS_TIMEOUT_SECONDS = 30
MAX_KEYCHAIN_DELETIONS = 128
MAC_GATE = Path(__file__).resolve().parents[1] / "macos-installed-inputs/uninstaller/removal-data-v1.sh"
SERVICES = (
    APP + "/vault/wrapping-key/v1",
    APP + "/local-release/key/v1",
    APP + "/local-release/checkpoint/v1",
    APP + ".github",
)
ATTRIBUTES = {"application": APP, "purpose": "vault-wrapping-key-v1"}
GITHUB_ATTRIBUTES = {"service": APP + ".github"}
WIN_CRED_PREFIXES = (
    APP + "/vault/",
    APP + "/local-release/",
    APP + ".github",
    "github.com." + APP + ".github",
)


def require(value, message):
    if not value:
        raise ValueError(message)


def locations(platform, home, env, local=None):
    if platform == "darwin":
        paths = []
        for domain in (APP, APP + ".entry", APP + ".launcher"):
            for directory in ("Application Support", "Caches", "WebKit", "HTTPStorages",
                              "Saved Application State", "Logs", "Preferences"):
                suffix = {"Preferences": ".plist", "Saved Application State": ".savedState"}.get(directory, "")
                paths.append(home / "Library" / directory / (domain + suffix))
                if directory == "HTTPStorages":
                    paths.append(home / "Library" / directory / (domain + ".binarycookies"))
        state_base = Path(env.get("XDG_STATE_HOME") or home / ".local/state")
        paths.extend((state_base / REPLAY_FILE, state_base / REPLAY_LOCK_FILE))
    elif platform == "linux":
        paths = [Path(env.get(var) or home / default) / APP for var, default in (
            ("XDG_DATA_HOME", ".local/share"), ("XDG_CACHE_HOME", ".cache"),
            ("XDG_CONFIG_HOME", ".config"))]
        state_base = Path(env.get("XDG_STATE_HOME") or home / ".local/state")
        paths.extend((state_base / REPLAY_FILE, state_base / REPLAY_LOCK_FILE))
    elif platform == "win32" and local:
        paths = [local / APP, local / REPLAY_FILE, local / REPLAY_LOCK_FILE]
    else:
        raise ValueError("Unsupported platform")
    roots = list(dict.fromkeys(paths))
    for path in roots:
        require(path.is_absolute() and path.is_relative_to(home) and path.parent != home
                and ".." not in path.parts and all(p not in path.parents for p in roots),
                "App data location outside supported private profile layout")
    return roots


def user_folders():
    if sys.platform == "win32":
        shell = ctypes.windll.shell32
        require(not shell.IsUserAnAdmin(), "Run as the ordinary signed-in user")

        def known(folder):
            buf = ctypes.create_unicode_buffer(260)
            require(shell.SHGetFolderPathW(None, folder, None, 0, buf) == 0, "Known folder unavailable")
            path = Path(buf.value)
            require(len(path.drive) == 2 and path.is_absolute(), "Local profile drive required")
            return path
        return known(0x28), known(0x1c)  # CSIDL_PROFILE, CSIDL_LOCAL_APPDATA
    import pwd
    require(os.geteuid() == os.getuid() != 0, "Run as the ordinary signed-in user")
    return Path(pwd.getpwuid(os.getuid()).pw_dir), None


def check_entry(st):
    require(not stat.S_ISLNK(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 0x400,
            "Symbolic link or reparse point refused")
    require(stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode), "Special filesystem entry refused")


def mount_id(fd):
    if sys.platform == "linux":
        for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
            if line.startswith("mnt_id:"):
                return line.split()[1]
        raise ValueError("Mount identity unavailable")
    return os.fstat(fd).st_dev


def unix_entry(parent, name, apply):
    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    check_entry(st)
    require(st.st_uid == os.getuid() and st.st_dev == os.fstat(parent).st_dev, "Foreign owner or volume")
    if stat.S_ISDIR(st.st_mode):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            require(os.path.samestat(st, os.fstat(fd)) and mount_id(fd) == mount_id(parent),
                    "Mounted or replaced directory")
            for child in os.listdir(fd):
                unix_entry(fd, child, apply)
        finally:
            os.close(fd)
    if apply:
        require(os.path.samestat(st, os.stat(name, dir_fd=parent, follow_symlinks=False)), "Entry changed")
        (os.rmdir if stat.S_ISDIR(st.st_mode) else os.unlink)(name, dir_fd=parent)


@contextmanager
def windows_directory(path, *, allow_concurrent_writers=False):
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    # Open the reparse point itself. Shared OS/profile ancestors (C:\, Users,
    # AppData\Local, Temp) already have concurrent writer/deleter handles open
    # from the OS and shell, so ancestor traversal shares read/write/delete
    # while private target directories still deny concurrent writes/renames.
    share_mode = 7 if allow_concurrent_writers else 1
    handle = create(str(path), 0x80, share_mode, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        st = path.lstat()
        check_entry(st)
        require(stat.S_ISDIR(st.st_mode), "Directory required")
        yield
    finally:
        kernel.CloseHandle(wintypes.HANDLE(handle))


_WINDOWS_RESERVED_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", re.IGNORECASE)


def _is_windows_reserved(child: Path) -> bool:
    isreserved = getattr(os.path, "isreserved", None)
    if callable(isreserved):
        return bool(isreserved(child.name))
    name = child.name.rstrip(" .")
    return not name or bool(_WINDOWS_RESERVED_RE.match(name)) or child.is_reserved()


def windows_entry(path, apply):
    st = path.lstat()
    check_entry(st)
    if stat.S_ISDIR(st.st_mode):
        with windows_directory(path):
            for child in path.iterdir():
                require(not _is_windows_reserved(child), "Reserved Windows name")
                windows_entry(child, apply)
        if apply:
            path.rmdir()
    elif apply:
        path.unlink()


def visit(path, apply, home, expected=None):
    def admit(st):
        check_entry(st)
        regular = path.suffix in (".plist", ".binarycookies") or path.name in (
            "direct-delivery-replay.json",
            "direct-delivery-replay.json.lock",
        )
        require(stat.S_ISREG(st.st_mode) if regular else stat.S_ISDIR(st.st_mode), "Unexpected target type")
        require(expected is None or os.path.samestat(st, expected), "Previewed target changed")
        return st

    with ExitStack() as stack:
        if os.name == "nt":
            for parent in reversed(path.parents):
                try:
                    stack.enter_context(windows_directory(parent, allow_concurrent_writers=True))
                except FileNotFoundError:
                    return None
            try:
                original = admit(path.lstat())
            except FileNotFoundError:
                return None
            windows_entry(path, apply)
        else:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            fd = os.open("/", flags)
            stack.callback(os.close, fd)
            ancestor = Path("/")
            for component in path.parts[1:-1]:
                previous = fd
                ancestor /= component
                try:
                    fd = os.open(component, flags, dir_fd=fd)
                except FileNotFoundError:
                    return None
                stack.callback(os.close, fd)
                if ancestor.is_relative_to(home):
                    require(os.fstat(fd).st_uid == os.getuid(), "Foreign profile directory")
                    if ancestor != home:
                        require(mount_id(fd) == mount_id(previous), "Mounted profile directory")
            try:
                original = admit(os.stat(path.name, dir_fd=fd, follow_symlinks=False))
            except FileNotFoundError:
                return None
            unix_entry(fd, path.name, apply)
    return original


def credentials(platform):
    if platform == "darwin":
        for service in SERVICES:
            for _ in range(MAX_KEYCHAIN_DELETIONS):
                result = subprocess.run(
                    ["/usr/bin/security", "delete-generic-password", "-s", service],
                    capture_output=True,
                    timeout=SUBPROCESS_TIMEOUT_SECONDS,
                )
                if result.returncode == 44:  # errSecItemNotFound
                    break
                require(result.returncode == 0, "Keychain refused cleanup")
            else:
                raise ValueError("Keychain cleanup exceeded maximum deletion limit")
    elif platform == "linux":
        # The app creates wrapping keys in the login collection. Do not fetch
        # secret bytes or enumerate unrelated items in the user's keyring.
        try:
            import secretstorage
        except ImportError:
            secret_tool = shutil.which("secret-tool")
            require(secret_tool is not None, "Linux Secret Service cleanup requires python-secretstorage or secret-tool")
            for attrs in (ATTRIBUTES, GITHUB_ATTRIBUTES):
                argv = [secret_tool, "clear"]
                for k, v in attrs.items():
                    argv.extend([k, v])
                res = subprocess.run(argv, capture_output=True, timeout=SUBPROCESS_TIMEOUT_SECONDS)
                require(res.returncode == 0, "secret-tool refused keyring cleanup")
            return
        with closing(secretstorage.dbus_init()) as bus:
            collection = secretstorage.Collection(bus, "/org/freedesktop/secrets/collection/login")
            for item in collection.search_items(ATTRIBUTES):
                attrs = item.get_attributes()
                require(all(attrs.get(k) == v for k, v in ATTRIBUTES.items())
                        and all(re.fullmatch("[0-9a-f]{32}", attrs.get(key, "")) and attrs[key] != "0"*32
                                for key in ("vault-id", "generation-id"))
                        and attrs["vault-id"] != attrs["generation-id"], "Unrecognized keyring item")
                item.delete()
            require(not list(collection.search_items(ATTRIBUTES)), "Keyring cleanup incomplete")
            for item in collection.search_items(GITHUB_ATTRIBUTES):
                attrs = item.get_attributes()
                require(attrs.get("service") == APP + ".github", "Unrecognized GitHub keyring item")
                item.delete()
            require(not list(collection.search_items(GITHUB_ATTRIBUTES)), "GitHub keyring cleanup incomplete")
    elif platform == "win32":
        _delete_windows_credentials()


def _delete_windows_credentials():
    """Delete only Mobile Release Kit generic credentials from Windows Credential Manager.

    Enumerates target names via CredEnumerateW (never reading CredentialBlob bytes)
    and deletes entries whose TargetName strictly matches WIN_CRED_PREFIXES.
    """
    from ctypes import POINTER, Structure, byref, c_void_p, wintypes

    CRED_TYPE_GENERIC = 1
    ERROR_NOT_FOUND = 1168

    class CREDENTIALW(Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", c_void_p),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.CredEnumerateW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, POINTER(wintypes.DWORD), POINTER(POINTER(POINTER(CREDENTIALW)))]
    advapi.CredEnumerateW.restype = wintypes.BOOL
    advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    advapi.CredDeleteW.restype = wintypes.BOOL
    advapi.CredFree.argtypes = [c_void_p]
    advapi.CredFree.restype = None

    count = wintypes.DWORD(0)
    creds = POINTER(POINTER(CREDENTIALW))()
    targets = []
    if advapi.CredEnumerateW("*" + APP + "*", 0, byref(count), byref(creds)):
        try:
            for index in range(count.value):
                entry = creds[index].contents
                if entry.Type == CRED_TYPE_GENERIC and entry.TargetName:
                    name = str(entry.TargetName)
                    if any(name == prefix or name.startswith(prefix) for prefix in WIN_CRED_PREFIXES):
                        targets.append(name)
        finally:
            advapi.CredFree(creds)
    else:
        err = ctypes.get_last_error()
        if err != ERROR_NOT_FOUND:
            raise ctypes.WinError(err)

    for target in targets:
        if not advapi.CredDeleteW(target, CRED_TYPE_GENERIC, 0):
            err = ctypes.get_last_error()
            if err != ERROR_NOT_FOUND:
                raise ctypes.WinError(err)


def cleanup(apply, report, platform=None):
    platform = platform or sys.platform
    home, local = user_folders()
    paths = locations(platform, home, os.environ, local)
    found = {}
    for path in paths:
        original = visit(path, False, home)
        if original is not None:
            found[path] = original
    report["present"] = [str(p.relative_to(home)) for p in found]
    report["credential_store"] = {"darwin": "Keychain", "linux": "Secret Service login collection",
                                  "win32": "Windows Credential Manager"}[platform]
    if apply:
        if platform == "darwin":
            subprocess.run(
                ["/bin/sh", str(MAC_GATE), "--check-removal"],
                check=True,
                env={"HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
                capture_output=True,
                timeout=SUBPROCESS_TIMEOUT_SECONDS,
            )
        credentials(platform)
        report["credentials_checked"] = True
        for path, original in found.items():
            require(visit(path, True, home, original) is not None, "Previewed target disappeared")
            report["removed"].append(str(path.relative_to(home)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview filesystem scope (default)")
    mode.add_argument("--confirm", choices=[TOKEN], help="Authorize permanent deletion")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = {"mode": "remove" if args.confirm else "dry-run", "removed": []}
    try:
        cleanup(bool(args.confirm), report)
        report["status"] = "complete"
    except Exception as exc:
        report.update(status="incomplete", error=str(exc))
    if args.json:
        print(json.dumps(report))
    else:
        for key, value in report.items():
            print(f"{key}: {value}")
    return int(report["status"] != "complete")


if __name__ == "__main__":
    sys.exit(main())
