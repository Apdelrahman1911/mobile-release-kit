"""Closed Windows x86_64 Android tool DATA/admission for AndroidValidationTools.

This module is not a runner, tool installer, process boundary or source of
qualification. Windows launches Gradle directly via java.exe + pinned
gradle-launcher*.jar + org.gradle.launcher.GradleMain, never via cmd.exe or
gradle.bat. Every ancestor, directory and file refuses Windows reparse points
(symlinks, junctions and mount points) and verifies exact manifest SHA-256
digests within bounded file/entry/descriptor limits.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import platform as host_platform
import re
import shlex
import stat
import sys

from . import android_build_tools as common
from ._desktop_android_build_protocol import (
    ProtocolError, WINDOWS_TOOLCHAIN_PROFILE, _WINDOWS_RESERVED_NAMES, _windows_path,
)

PROFILE = WINDOWS_TOOLCHAIN_PROFILE
TARGET = "windows-msvc-x86_64"
LAUNCH_CONTRACT = "gradle-windows-direct-jvm-v1"
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
TOOL_ROLES_FIXED = {
    "java": "jdk/bin/java.exe",
    "javac": "jdk/bin/javac.exe",
    "bundletool": "bundletool/bundletool.jar",
    "sdk": "sdk",
}
AAPT2_PATH = "gradle/native/aapt2/aapt2.exe"
JARSIGNER_PATH = "jdk/bin/jarsigner.exe"
KEYTOOL_PATH = "jdk/bin/keytool.exe"
LIVE_DESCRIPTORS = 64
DESCRIPTOR_RECORDS = common.MAX_ENTRIES + 256
MANIFEST_BUDGET = 2 * common.MAX_MANIFEST_BYTES
_GRADLE_LAUNCHER = re.compile(r"gradle/lib/gradle-launcher(?:-[0-9][A-Za-z0-9_.+-]{0,63})?\.jar\Z")
_COMPONENT = re.compile(r"[A-Za-z0-9_+@.,= -]{1,255}\Z")
_need, _keys, _text, _integer = common._need, common._keys, common._text, common._integer
_REAL_OS_LSTAT = os.lstat
_REAL_OS_FSTAT = os.fstat


def win_join(root: str, relative: str) -> str:
    return root.rstrip("\\") + "\\" + relative.replace("/", "\\")


def win_child(work: Path, child: str) -> str:
    if isinstance(work, PureWindowsPath):
        return str(work / child)
    return str(work).rstrip("\\/") + "\\" + child


def win_ancestors(root: str) -> tuple[str, ...]:
    prefix = root[:3]
    rest = root[3:]
    if not rest:
        return (prefix,)
    parts = rest.split("\\")
    result = [prefix]
    current = prefix.rstrip("\\")
    for part in parts:
        current = current + "\\" + part
        result.append(current)
    return tuple(result)


def is_reparse_point(observed: os.stat_result, path: str | Path | None = None) -> bool:
    if stat.S_ISLNK(observed.st_mode):
        return True
    if getattr(observed, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    if path is not None and os.path.islink(path):
        return True
    return False


def win_identity(observed: os.stat_result, *, directory: bool = False, stable_contents: bool = True,
                 path: str | Path | None = None) -> tuple[int, ...]:
    _need(not is_reparse_point(observed, path))
    _need(stat.S_ISDIR(observed.st_mode) if directory else stat.S_ISREG(observed.st_mode))
    _need(directory or observed.st_nlink == 1)
    if (os.name == "nt" and sys.platform == "win32" and path is not None
            and isinstance(observed, os.stat_result)):
        from . import _windows_ntfs_custody as win_ntfs
        try:
            return win_ntfs.stat_path_nofollow_identity(
                str(path), directory=directory, stable_contents=stable_contents
            )
        except OSError:
            raise common.AndroidToolError() from None
    base = (observed.st_dev, observed.st_ino, observed.st_mode, observed.st_uid, observed.st_gid)
    attrs = (getattr(observed, "st_file_attributes", 0),)
    return base + ((observed.st_nlink, observed.st_size, observed.st_mtime_ns, observed.st_ctime_ns)
                   if stable_contents else ()) + attrs


def same_open_file_identity(opened: tuple[int, ...], named: tuple[int, ...]) -> bool:
    """Compare an os.fstat() identity tuple against an os.lstat() identity tuple on Windows.

    On Windows CPython, os.lstat() synthesizes execute bits (0o111) for .exe/.bat/.cmd/.com
    filenames while os.fstat() on an open handle has no filename and returns 0o100666.
    On Python 3.12+, GetFileInformationByName (os.lstat) can also return a directory-entry
    cached st_ctime_ns ~1 ms older than the live handle value (cf. prepare_windows_msi.py).
    Mask only 0o111 and omit st_ctime_ns for cross-source comparisons; lstat-vs-lstat checks
    and SHA-256 verification remain exact.
    """
    return (
        len(opened) >= 9
        and len(named) >= 9
        and opened[0] == named[0]
        and opened[1] == named[1]
        and (opened[2] & ~0o111) == (named[2] & ~0o111)
        and opened[3:8] == named[3:8]
    )


def parts(value: object) -> tuple[str, ...]:
    _need(type(value) is str and 0 < len(value) <= common.MAX_PATH_BYTES and not value.startswith("/"))
    result = tuple(value.split("/"))
    _need(len(result) <= common.MAX_DEPTH)
    for part in result:
        _need(_text(part, _COMPONENT) and part not in {".", ".."} and not part.endswith((".", " ")))
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        _need(stem not in _WINDOWS_RESERVED_NAMES)
    return result


def binding(value: object) -> common._Binding:
    value = _keys(value, {"schemaVersion", "profile", "root", "rootIdentity", "inventorySha256"})
    _need(type(value["schemaVersion"]) is int and value["schemaVersion"] == 1
          and value["profile"] == PROFILE and _text(value["inventorySha256"], common._SHA))
    try:
        root = _windows_path(value["root"])
    except ProtocolError:
        raise common.AndroidToolError() from None
    _need(len(root) > 3)
    instance = root.rsplit("\\", 1)[-1]
    _need(_text(instance, common._INSTANCE))
    identity = _keys(value["rootIdentity"], {"device", "inode", "mode", "uid", "gid"})
    _need(all(_text(identity[key], common._DECIMAL) and int(identity[key]) <= 2**64 - 1 for key in ("device", "inode"))
          and identity["inode"] != "0" and all(_integer(identity[key], 2**32 - 1) for key in ("mode", "uid", "gid"))
          and stat.S_ISDIR(identity["mode"]))
    return common._Binding(
        root, instance,
        (int(identity["device"]), int(identity["inode"]), identity["mode"], identity["uid"], identity["gid"]),
        value["inventorySha256"], PROFILE,
    )


def _files(value: object) -> tuple[common._FileSpec, ...]:
    _need(type(value) is list and 1 <= len(value) <= common.MAX_TOOL_FILES, "input-limit")
    result = []
    for item in value:
        item = _keys(item, {"path", "size", "sha256", "mode"})
        components = parts(item["path"])
        _need(len(components) >= 2 and components[0] in {"jdk", "gradle", "sdk", "bundletool"}
              and _integer(item["size"], common.MAX_FILE_BYTES) and _text(item["sha256"], common._SHA)
              and _integer(item["mode"], 0o777))
        result.append(common._FileSpec(item["path"], item["size"], item["sha256"], item["mode"]))
    paths = [item.path for item in result]
    _need(paths == sorted(paths) and len({p.casefold() for p in paths}) == len(paths))
    return tuple(result)


def parse_manifest(raw: bytes, selected: common._Binding) -> common._Profile:
    """Pure bounded DATA admission for Windows x86_64 Android toolchains."""
    _need(type(raw) is bytes and 0 < len(raw) <= common.MAX_MANIFEST_BYTES, "input-limit")
    _need(not raw.startswith(b"\xef\xbb\xbf") and hashlib.sha256(raw).hexdigest() == selected.sha256)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=common._pairs, parse_int=common._number,
                           parse_float=lambda _: _need(False), parse_constant=lambda _: _need(False))
        common._shape(value)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise common.AndroidToolError() from None
    value = _keys(value, {"schemaVersion", "profile", "target", "instance", "launchContract", "versions",
                          "gradleDistribution", "bundletool", "roles", "files"})
    _need(type(value["schemaVersion"]) is int and value["schemaVersion"] == 1
          and value["profile"] == PROFILE and value["target"] == TARGET
          and value["instance"] == selected.instance and value["launchContract"] == LAUNCH_CONTRACT)
    roles = _keys(value["roles"], set(common.TOOL_ROLES))
    for key, expected in TOOL_ROLES_FIXED.items():
        _need(roles[key] == expected)
    # Never admit gradle.bat / cmd.exe; require a pinned Gradle launcher JAR.
    _need(_text(roles["gradle"], _GRADLE_LAUNCHER))
    versions = _keys(value["versions"], {"jdkVendor", "jdkVersion", "gradleVersion", "agpVersion",
                                         "sdkPlatform", "sdkPlatformRevision", "sdkBuildToolsVersion"})
    _need(_text(versions["jdkVendor"], common._LABEL)
          and all(_text(versions[key], common._VERSION) for key in versions if key not in {"jdkVendor", "sdkPlatform"})
          and type(versions["sdkPlatform"]) is str
          and re.fullmatch(r"android-[1-9][0-9]{0,2}", versions["sdkPlatform"]) is not None)
    distribution = _keys(value["gradleDistribution"], {"url", "sha256"})
    _need(type(distribution["url"]) is str and distribution["url"] in {
        f"https://{host}/distributions/gradle-{versions['gradleVersion']}-bin.zip"
        for host in ("services.gradle.org", "downloads.gradle.org")}
        and _text(distribution["sha256"], common._SHA))
    _need(_keys(value["bundletool"], {"version", "sha256"}) ==
          {"version": common.BUNDLETOOL_VERSION, "sha256": common.BUNDLETOOL_SHA256})
    files = _files(value["files"])
    by_name = {item.path: item for item in files}
    for role in ("java", "javac"):
        item = by_name.get(roles[role])
        _need(item is not None and item.size > 0 and bool(item.mode & 0o111))
    launcher = by_name.get(roles["gradle"])
    _need(launcher is not None and launcher.size > 0)
    aapt2 = by_name.get(AAPT2_PATH)
    _need(aapt2 is not None and aapt2.size > 0 and bool(aapt2.mode & 0o111))
    jar = by_name.get(roles["bundletool"])
    _need(jar is not None and jar.size > 0 and jar.size <= common.BUNDLETOOL_MAX_BYTES
          and jar.sha256 == common.BUNDLETOOL_SHA256 and any(item.path.startswith("sdk/") for item in files))
    _need(sum(item.size for item in files) <= common.MAX_TOTAL_BYTES, "input-limit")
    directories = common._directories(files)
    return common._Profile(
        selected, tuple(sorted(versions.items())), distribution["url"], distribution["sha256"],
        TARGET, selected.sha256, (), files, (), directories,
        java_home="jdk", roles=tuple(sorted(roles.items())),
    )


@dataclass(eq=False, slots=True)
class _WinFileRecord:
    path: str
    slot: common._FD
    identity: tuple[int, ...] | None = None
    spec: common._FileSpec | None = None


class WindowsAdmission:
    """Platform half of AndroidValidationTools for windows-msvc-x86_64."""

    record_limit = DESCRIPTOR_RECORDS
    live_limit = LIVE_DESCRIPTORS
    manifest_budget = MANIFEST_BUDGET

    def __init__(self, tools: common.AndroidValidationTools) -> None:
        self.tools = tools
        self.current_iterator: common._Entries | None = None
        self.ancestors: list[tuple[str, tuple[int, ...]]] = []
        self.directories: dict[str, tuple[int, ...]] = {}
        self.file_records: list[_WinFileRecord] = []
        self.disposed: set[_WinFileRecord] = set()
        self.live_slots: set[common._FD] = set()
        self.manifest_record: _WinFileRecord | None = None

    def owner(self) -> None:
        _need(type(self) is WindowsAdmission and type(self.tools) is common.AndroidValidationTools
              and self.tools._windows is self and self.tools.binding.profile == PROFILE,
              "toolchain-unavailable")
        self.tools._owner(active=not self.tools._cleanup_mode)

    def platform(self) -> None:
        self.owner()
        self.tools._point()
        _need(sys.platform == "win32"
              and host_platform.machine().lower() in {"amd64", "x86_64"}
              and sys.maxsize == 2**63 - 1, "toolchain-unavailable")

    def live_count(self) -> int:
        return len(self.live_slots) + int(self.current_iterator is not None)

    def _path_identity(self, full_path: str, *, directory: bool, stable_contents: bool = True,
                       check_dacl: bool = True) -> tuple[int, ...]:
        if os.name == "nt" and sys.platform == "win32" and os.lstat is _REAL_OS_LSTAT:
            from . import _windows_ntfs_custody as win_ntfs
            return win_ntfs.stat_path_nofollow_identity(
                full_path, directory=directory, stable_contents=stable_contents,
                require_immutable_dacl=check_dacl,
            )
        return win_identity(os.lstat(full_path), directory=directory,
                            stable_contents=stable_contents, path=full_path)

    def _fd_identity(self, number: int, *, directory: bool = False, stable_contents: bool = True,
                     check_dacl: bool = True) -> tuple[int, ...]:
        if os.name == "nt" and sys.platform == "win32" and os.fstat is _REAL_OS_FSTAT:
            from . import _windows_ntfs_custody as win_ntfs
            return win_ntfs.stat_identity_from_fd(
                number, directory=directory, stable_contents=stable_contents,
                require_immutable_dacl=check_dacl,
            )
        return win_identity(os.fstat(number), directory=directory, stable_contents=stable_contents)

    def _open_file(self, full_path: str, *, spec: common._FileSpec | None = None) -> _WinFileRecord:
        tool = self.tools
        tool._point()
        before = self._path_identity(full_path, directory=False)
        _need(tool._device is None or before[0] == tool._device)
        if spec is not None:
            _need(before[6] == spec.size)
        record = _WinFileRecord(full_path, tool._new_slot(), spec=spec)
        self.file_records.append(record)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        number = record.slot.open(full_path, flags)
        opened = self._fd_identity(number, directory=False)
        _need(same_open_file_identity(opened, before))
        again = self._path_identity(full_path, directory=False)
        _need(again == before)
        record.identity = before
        return record

    def _check_file(self, record: _WinFileRecord) -> None:
        tool = self.tools
        tool._point()
        _need(record.slot.number is not None and record.slot.open_state == "OPEN"
              and record.slot.close_state == "NOT_ATTEMPTED" and record.identity is not None)
        opened = self._fd_identity(record.slot.number, directory=False)
        named = self._path_identity(record.path, directory=False)
        _need(named == record.identity and same_open_file_identity(opened, record.identity))
        if record.spec is not None:
            _need(named[6] == record.spec.size)

    def _read_file(self, record: _WinFileRecord, size: int, *, keep: bool = False,
                   manifest: bool = False) -> tuple[str, bytes | None]:
        tool = self.tools
        self._check_file(record)
        _need(record.identity is not None and record.identity[6] == size and record.slot.number is not None)
        tool._point()
        _need(os.lseek(record.slot.number, 0, os.SEEK_SET) == 0)
        digest, blocks, remaining = hashlib.sha256(), [], size
        while remaining:
            amount = min(common.READ_CHUNK, remaining)
            tool._charge("tool-manifest-read-bytes" if manifest else "tool-file-read-bytes", amount,
                         MANIFEST_BUDGET if manifest else 2 * common.MAX_TOTAL_BYTES)
            block = os.read(record.slot.number, amount)
            _need(type(block) is bytes and 0 < len(block) <= amount)
            digest.update(block)
            if keep:
                blocks.append(block)
            remaining -= len(block)
        self._check_file(record)
        return digest.hexdigest(), b"".join(blocks) if keep else None

    def retire(self, record: _WinFileRecord) -> None:
        tool = self.tools
        self._check_file(record)
        with tool.guard.deferred(check_on_exit=False):
            try:
                record.slot.close()
                _need(record.slot.close_state == "CLOSED", "cleanup-unknown")
                self.disposed.add(record)
                self.live_slots.discard(record.slot)
            except BaseException as error:
                tool._remember(error)
                raise

    def _inventory_names(self, dir_path: str, expected: set[str]) -> None:
        tool = self.tools
        tool._charge("tool-directory-iterators", 1, DESCRIPTOR_RECORDS)
        _need(self.current_iterator is None and self.live_count() < LIVE_DESCRIPTORS, "input-limit")
        before = self._path_identity(dir_path, directory=True)
        iterator = common._Entries(tool)
        tool.iterators.append(iterator)
        self.current_iterator = iterator
        primary = None
        try:
            iterator.acquire(dir_path)
            names = set()
            while True:
                try:
                    entry = iterator.advance()
                except StopIteration:
                    break
                name = entry.name
                _need(type(name) is str and name in expected and name not in names)
                names.add(name)
            _need(names == expected)
            _need(self._path_identity(dir_path, directory=True) == before)
        except BaseException as error:
            primary = error
            tool._remember(error)
            raise
        finally:
            try:
                iterator.close()
                _need(self.current_iterator is iterator and iterator.close_state == "CLOSED", "cleanup-unknown")
                self.current_iterator = None
            except BaseException as error:
                tool._remember(error)
                if primary is None:
                    raise

    def _walk(self, relative: str, members: dict[str, common._FileSpec],
              children: dict[str, set[str]], launch: set[str]) -> None:
        tool = self.tools
        dir_path = tool.binding.root if not relative else win_join(tool.binding.root, relative)
        dir_ident = self._path_identity(dir_path, directory=True)
        _need(tool._device is not None and dir_ident[0] == tool._device)
        self.directories[dir_path] = dir_ident
        self._inventory_names(dir_path, children[relative])
        for name in sorted(children[relative]):
            tool._point()
            child = f"{relative}/{name}" if relative else name
            if not relative and name == common.MANIFEST_NAME:
                continue
            if child in children:
                self._walk(child, members, children, launch)
            else:
                spec = members[child]
                child_path = win_join(tool.binding.root, child)
                record = self._open_file(child_path, spec=spec)
                _need(self._read_file(record, spec.size)[0] == spec.sha256)
                if child not in launch:
                    self.retire(record)
        _need(self._path_identity(dir_path, directory=True) == dir_ident)

    def acquire(self) -> None:
        self.owner()
        tool = self.tools
        self.platform()
        for idx, ancestor in enumerate(win_ancestors(tool.binding.root)):
            tool._point()
            ident = self._path_identity(ancestor, directory=True, stable_contents=False, check_dacl=idx > 0)
            self.ancestors.append((ancestor, ident))
        root_ident = self.ancestors[-1][1]
        _need(root_ident[:5] == tool.binding.identity)
        tool._device = root_ident[0]
        manifest_path = win_join(tool.binding.root, common.MANIFEST_NAME)
        manifest = self._open_file(manifest_path)
        self.manifest_record = manifest
        _need(manifest.identity is not None and 0 < manifest.identity[6] <= common.MAX_MANIFEST_BYTES, "input-limit")
        tool._charge("tool-manifest-reservation", 2 * manifest.identity[6], MANIFEST_BUDGET)
        _, raw = self._read_file(manifest, manifest.identity[6], keep=True, manifest=True)
        _need(raw is not None)
        tool.profile = parse_manifest(raw, tool.binding)
        profile = tool.profile
        tool._charge("tool-roster-reservation", len(profile.files) + len(profile.directories) + 128, DESCRIPTOR_RECORDS)
        tool._charge("tool-hash-reservation", 2 * sum(f.size for f in profile.files), 2 * common.MAX_TOTAL_BYTES)
        roles = dict(profile.roles)
        launch = {roles["java"], roles["javac"], roles["gradle"], roles["bundletool"],
                  AAPT2_PATH, JARSIGNER_PATH, KEYTOOL_PATH}
        children = {relative: set() for relative in ("", *profile.directories)}
        children[""].add(common.MANIFEST_NAME)
        for relative in (*profile.directories, *(f.path for f in profile.files)):
            parent, _, name = relative.rpartition("/")
            children[parent].add(name)
        self._walk("", {f.path: f for f in profile.files}, children, launch)
        tool._acquired = True
        tool.check()

    def check_metadata(self) -> None:
        self.owner()
        tool = self.tools
        self.platform()
        _need(tool.profile is not None and self.manifest_record is not None and bool(self.ancestors))
        for idx, (ancestor, expected) in enumerate(self.ancestors):
            tool._point()
            _need(self._path_identity(ancestor, directory=True, stable_contents=False, check_dacl=idx > 0) == expected)
        _need(self.ancestors[-1][1][:5] == tool.binding.identity)
        for dir_path, expected in self.directories.items():
            tool._point()
            _need(self._path_identity(dir_path, directory=True) == expected)
        for record in self.file_records:
            if record in self.disposed:
                _need(record.slot.close_state == "CLOSED")
            else:
                self._check_file(record)

    def final_hash(self) -> None:
        self.owner()
        tool = self.tools
        _need(not tool._final_hash_claimed and self.manifest_record is not None)
        tool._final_hash_claimed = True
        _need(self._read_file(self.manifest_record, self.manifest_record.identity[6], manifest=True)[0]
              == tool.binding.sha256)
        for record in self.file_records:
            if record.spec is not None and record not in self.disposed:
                _need(self._read_file(record, record.spec.size)[0] == record.spec.sha256)

    def gradle_command(self, task: str, work: Path) -> tuple[str, ...]:
        self.owner()
        tool = self.tools
        _need(tool.profile is not None)
        roles = dict(tool.profile.roles)
        root = tool.binding.root
        java_exe = win_join(root, roles["java"])
        launcher_jar = win_join(root, roles["gradle"])
        jvm_opts = common._jvm_arguments(work)
        jvm = shlex.join(jvm_opts)
        controls = tuple(argument for key, value in common._fixed_properties(root, tool.profile.java_home, windows=True)
                         for argument in (f"-D{key}={value}", f"-P{key}={value}"))
        return (
            java_exe,
            *jvm_opts,
            "-classpath",
            launcher_jar,
            "org.gradle.launcher.GradleMain",
            "--no-daemon",
            "--no-watch-fs",
            "--no-parallel",
            "--console=plain",
            "--stacktrace",
            f"--max-workers={common.WORKERS}",
            "--project-cache-dir",
            win_child(work, "project-cache"),
            "--gradle-user-home",
            win_child(work, "gradle-home"),
            f"-Dorg.gradle.jvmargs={jvm}",
            f"-Duser.home={work}",
            f"-Djava.io.tmpdir={work}",
            *controls,
            task,
        )

    def command_environment(self, work: Path, bound_release) -> dict[str, str]:
        self.owner()
        tool = self.tools
        _need(tool.profile is not None)
        root = tool.binding.root
        java_home = win_join(root, tool.profile.java_home)
        sdk = win_join(root, "sdk")
        return {
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "SYSTEMROOT": r"C:\Windows",
            "WINDIR": r"C:\Windows",
            "PATH": f"{java_home}\\bin",
            "JAVA_HOME": java_home,
            "ANDROID_HOME": sdk,
            "ANDROID_SDK_ROOT": sdk,
            "HOME": str(work),
            "USERPROFILE": str(work),
            "TMPDIR": str(work),
            "TEMP": str(work),
            "TMP": str(work),
            "APPDATA": win_child(work, "appdata"),
            "LOCALAPPDATA": win_child(work, "localappdata"),
            "ANDROID_USER_HOME": win_child(work, "android-user"),
            "GRADLE_USER_HOME": win_child(work, "gradle-home"),
            "MOBILE_RELEASE_VERSION_NAME": bound_release.name,
            "MOBILE_RELEASE_BUILD_NUMBER": str(bound_release.build),
            "MOBILE_RELEASE_REQUIRE_SIGNING": "false",
        }
