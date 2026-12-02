"""Offline publisher preparation of a desktop core/runtime manifest.

This does not download, install, execute or qualify Python. Supply an independently
verified, platform-correct, redistributable Python payload in runtime-root/python.
All files must already be regular, unlinked files (flatten distributor aliases in
the separately reviewed acquisition step). The output is private build material,
not a signed installer or native verification receipt.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import marshal
import os
import re
import stat
import sys
import zipfile
from pathlib import Path

TARGETS = frozenset({
    "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc",
    "x86_64-apple-darwin", "aarch64-apple-darwin",
})
# Keep this intersection aligned with src-tauri/src/runtime.rs.  Each manifest
# file costs seven JSON nodes, so 2048 files also fit the protocol parser's
# independent 20,000-node limit without weakening that parser.
MAX_FILES = 2048
MAX_ENTRIES = 8192
MAC_MAX_FILES = 16384
MAC_MAX_ENTRIES = 32768
MAC_MANIFEST_BYTES = 12 * 1024 * 1024
MAX_PATH_PARTS = 16
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_CORE_BYTES = 32 * 1024 * 1024
MAX_BOOTSTRAP_BYTES = 64 * 1024
COMMAND_BYTECODE_FILES = frozenset({
    "mobile_release/__init__.py", "mobile_release/_command_process.py",
    "mobile_release/_lifetime_evidence.py", "mobile_release/_native_process.py",
    "mobile_release/_store_lane_contract.py", "mobile_release/cancellation.py",
    "mobile_release/errors.py", "mobile_release/owned_process.py",
})
# Every owned command starts three fresh `-I -S -B` C/A/W helper interpreters.
# The signed supplier stdlib is source-only and read-only, so without bytecode
# each helper recompiled this whole closure on every Git command (#17). This is
# the EXACT closed set of stdlib sources the signed runtime compiles for
# `from mobile_release._command_process import helper_main` plus the pure
# `_native_process._abi_types()` (its sole nested stdlib import, ctypes).
# bz2/lzma/compression.zstd are compiled by shutil's optional imports even
# though their absent extensions then refuse them. Frozen modules (os, io,
# abc, codecs, stat, posixpath, ...) never read a .pyc and are absent.
STDLIB_ROOT = "python/lib/python3.14/"
STDLIB_CACHE_TAG = "cpython-314"
COMMAND_STDLIB_BYTECODE_FILES = frozenset({
    "__future__.py", "_opcode_metadata.py", "_py_warnings.py", "_weakrefset.py", "annotationlib.py",
    "ast.py", "bisect.py", "bz2.py", "collections/__init__.py", "compression/__init__.py",
    "compression/_common/__init__.py", "compression/_common/_streams.py", "compression/zstd/__init__.py",
    "contextlib.py", "copy.py",
    "copyreg.py", "ctypes/__init__.py", "ctypes/_endian.py", "ctypes/_layout.py", "dataclasses.py",
    "dis.py", "encodings/__init__.py", "encodings/aliases.py", "encodings/utf_8.py", "enum.py",
    "fnmatch.py", "functools.py", "glob.py", "hashlib.py", "importlib/__init__.py", "inspect.py",
    "json/__init__.py", "json/decoder.py", "json/encoder.py", "json/scanner.py", "keyword.py",
    "linecache.py", "locale.py", "lzma.py", "opcode.py", "operator.py", "pathlib/__init__.py", "pathlib/_os.py",
    "random.py", "re/__init__.py", "re/_casefix.py", "re/_compiler.py", "re/_constants.py",
    "re/_parser.py", "reprlib.py", "selectors.py", "shutil.py", "signal.py", "struct.py",
    "subprocess.py", "sysconfig/__init__.py", "tempfile.py", "threading.py", "token.py", "tokenize.py",
    "types.py", "typing.py", "warnings.py", "weakref.py",
})
# Measured closure: ~1.5MiB source, ~1.7MiB derived. A fixed small ceiling;
# no existing runtime/inventory/manifest/entry bound is enlarged for it.
MAX_STDLIB_BYTECODE_BYTES = 4 * 1024 * 1024
BOOTSTRAPS = (
    "engine_bootstrap.py", "config_edit_bootstrap.py", "github_connection_bootstrap.py",
    "environment_bootstrap.py", "offline_preflight_bootstrap.py", "android_build_bootstrap.py",
)
# Keep the historical supplier preparation exact. Current product callers must
# select this complete roster explicitly; file presence never selects a domain.
PUSH_OBSERVATION_BOOTSTRAPS = ("github_push_connection_observation_bootstrap.py", "git_push_observation_bootstrap.py")

FETCH_OBSERVATION_BOOTSTRAPS = ("github_fetch_connection_observation_bootstrap.py", "git_fetch_observation_bootstrap.py")

GIT_OBSERVATION_BOOTSTRAPS = (*FETCH_OBSERVATION_BOOTSTRAPS, *PUSH_OBSERVATION_BOOTSTRAPS)

CURRENT_BOOTSTRAPS = (
    *BOOTSTRAPS, "project_recovery_bootstrap.py", "github_preflight_bootstrap.py",
    "ios_archive_bootstrap.py", "github_release_bootstrap.py", "artifact_inspection_bootstrap.py", "github_setup_bootstrap.py", "github_history_bootstrap.py", "local_release_history_bootstrap.py",
    "github_auth_bootstrap.py", "github_device_bootstrap.py", "tool_acquisition_bootstrap.py", "git_read_bootstrap.py", "git_local_bootstrap.py", "git_remote_bootstrap.py", "git_remote_helper_bootstrap.py", "git_push_bootstrap.py", "git_push_helper_bootstrap.py", "android_upload_key_bootstrap.py",
    "play_dashboard_bootstrap.py", "asc_dashboard_bootstrap.py",
)
APPLE_PROVISIONING_BOOTSTRAP = "apple_provisioning_bootstrap.py"
STORE_BOOTSTRAP = "local_store_preflight_bootstrap.py"
STORE_PREPARE_BOOTSTRAP = "local_store_prepare_bootstrap.py"
STORE_EXECUTE_BOOTSTRAP = "local_store_execute_bootstrap.py"
STORE_RECONCILE_BOOTSTRAP = "local_store_reconcile_bootstrap.py"
GITHUB_CA_NAME = "github-ca.pem"

# SHA-256 of the original DER trust anchors. These four Mozilla emSign
# removals/distrust decisions apply to new Mac runtimes and Store components.
MACOS_DISTRUSTED_ROOTS = frozenset({
    "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367",
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
    "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f",
    "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3",
})


def macos_store_dependency_input(name, body):
    """Select the reviewed macOS Ruby pin without altering locked gems."""
    if name == "Gemfile":
        original, refreshed = b'\nruby "3.3.12"\n', b'\nruby "3.3.14"\n'
    elif name == "Gemfile.lock":
        original = b"\nRUBY VERSION\n  ruby 3.3.12\n\nBUNDLED WITH\n  4.0.16\n"
        refreshed = original.replace(b"ruby 3.3.12", b"ruby 3.3.14")
        if not body.endswith(original):
            raise PreparationError("Unexpected macOS Store lock footer")
    else:
        raise PreparationError("Unexpected macOS Store dependency input")
    if body.count(original) != 1:
        raise PreparationError("Unexpected macOS Store Ruby pin")
    return body.replace(original, refreshed, 1)


def macos_trust_bundle(source):
    """Project the checked repository PEM by removing exact DER identities."""
    pattern = rb"(?m)(?:^#[^\n]*\n)*^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)^-----END CERTIFICATE-----\n?"
    matches = list(re.finditer(pattern, source))
    if not matches or len(matches) != source.count(b"-----BEGIN CERTIFICATE-----") or len(matches) != source.count(b"-----END CERTIFICATE-----"):
        raise ValueError("Malformed macOS trust bundle")
    seen = set()
    removed = set()
    output = bytearray()
    cursor = 0
    for match in matches:
        fingerprint = hashlib.sha256(base64.b64decode(match[1].replace(b"\n", b""), validate=True)).hexdigest()
        if fingerprint in seen:
            raise ValueError("Duplicate macOS trust anchor")
        seen.add(fingerprint)
        output.extend(source[cursor:match.start()])
        if fingerprint in MACOS_DISTRUSTED_ROOTS:
            removed.add(fingerprint)
        else:
            output.extend(match[0])
        cursor = match.end()
    output.extend(source[cursor:])
    if removed != MACOS_DISTRUSTED_ROOTS or len(seen) == len(removed):
        raise ValueError("macOS trust source differs from the nominated anchor roster")
    return bytes(output)
MAX_GITHUB_CA_BYTES = 512 * 1024
STORE_EXECUTABLES = frozenset({"bin/ruby", "bin/bundle"})
STORE_REQUIRED_FILES = frozenset({
    *STORE_EXECUTABLES, "bin/mrk_bundle_setup.rb", "ca.pem", "lib/ruby/gems/3.3.0/gems/bundler-4.0.16/exe/bundle",
    "bundle/ruby/3.3.0/gems/fastlane-2.235.0/fastlane/lib/fastlane.rb",
    "licenses/Ruby-COPYING", "licenses/Ruby-BSDL", "licenses/Ruby-LEGAL",
    "licenses/OpenSSL-LICENSE.txt", "licenses/LibYAML-License", "licenses/locked-gem-licenses.txt",
})
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


class PreparationError(ValueError):
    pass


def _safe_name(name: str, *, mac_store: bool = False) -> bool:
    pattern = r"[A-Za-z0-9._+% \-]+" if mac_store else r"[A-Za-z0-9._+\-]+"
    return (re.fullmatch(pattern, name, flags=re.ASCII) is not None
            and name not in {".", ".."} and not name.startswith(" ") and not name.endswith((".", " "))
            and name.split(".", 1)[0].lower() not in _RESERVED)


def _safe_runtime_path(name: str, *, store_prefix: str | None = None) -> bool:
    if type(name) is not str or not name or len(name) > 512 or store_prefix not in (None, "", "store"):
        return False
    parts = name.split("/")
    scoped = store_prefix == "" or store_prefix == "store" and name.startswith("store/")
    prefix_parts = 1 if store_prefix == "store" else 0
    return (len(parts) <= MAX_PATH_PARTS + (prefix_parts if scoped else 0)
            and all(_safe_name(part, mac_store=scoped and index >= prefix_parts)
                    for index, part in enumerate(parts)))


def _windows_identity(value: os.stat_result, mode: int) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, mode, value.st_nlink, value.st_size,
            value.st_mtime_ns, value.st_birthtime_ns, value.st_file_attributes,
            value.st_reparse_tag)


def _state(value: os.stat_result) -> tuple[int, ...]:
    if os.name == "nt":
        # Same-API snapshots retain raw mode and ctime (descriptor ChangeTime)
        # plus every comparable Windows field. Only cross-API checks differ.
        return _windows_identity(value, value.st_mode) + (value.st_ctime_ns,)
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _ordinary(path: Path, *, directory: bool = False) -> os.stat_result:
    value = path.lstat()
    is_reparse = bool(getattr(value, "st_file_attributes", 0) & 0x400)
    if is_reparse or (not stat.S_ISDIR(value.st_mode) if directory else
                      not stat.S_ISREG(value.st_mode) or value.st_nlink != 1):
        raise PreparationError("Only ordinary directories and single-link files may be packaged")
    return value


def _root(path: Path) -> Path:
    # Explicit publisher inputs only, never automatic HOME/PATH discovery.
    if not path.is_absolute() or ".." in path.parts:
        raise PreparationError("Input and output roots must be explicit absolute paths")
    for ancestor in reversed((path, *path.parents)):
        _ordinary(ancestor, directory=True)
    return path


def _files(root: Path, *, reserve_entries: int = 0, max_files: int | None = None,
           max_entries: int | None = None, store_prefix: str | None = None,
           supplier_directories: dict | None = None) -> list[Path]:
    max_files = MAX_FILES if max_files is None else max_files
    max_entries = MAX_ENTRIES if max_entries is None else max_entries
    result: list[Path] = []
    seen: set[str] = set()
    directories: set[Path] = set()
    pending = [(root, 0)]
    entries = 0
    while pending:
        parent, depth = pending.pop()
        depth_limit = MAX_PATH_PARTS + (1 if store_prefix == "store" else 0)
        if depth > depth_limit or depth == depth_limit and supplier_directories is None:
            raise PreparationError("Payload directory depth exceeded")
        if supplier_directories is not None:
            supplier_directories[parent] = _state(_ordinary(parent, directory=True))
        with os.scandir(parent) as children:
            for child in children:
                entries += 1
                path = parent / child.name
                relative = path.relative_to(root).as_posix()
                if entries + reserve_entries > max_entries or not _safe_runtime_path(relative, store_prefix=store_prefix):
                    raise PreparationError("Payload inventory limit or unsafe name")
                if relative.lower() in seen:
                    raise PreparationError("Payload path limit or case collision")
                seen.add(relative.lower())
                value = path.lstat()
                if stat.S_ISDIR(value.st_mode):
                    _ordinary(path, directory=True)
                    directories.add(path)
                    pending.append((path, depth + 1))
                else:
                    _ordinary(path)
                    result.append(path)
                    if len(result) > max_files:
                        raise PreparationError("Payload file count exceeded")
    # The runtime inventory authorizes only file ancestors, never extra empty
    # directories. Reject rather than silently removing publisher inputs.
    required_directories: set[Path] = set()
    for path in result:
        parent = path.parent
        while parent != root:
            required_directories.add(parent)
            parent = parent.parent
    if supplier_directories is None and directories != required_directories:
        raise PreparationError("Payload contains an empty or uninventoried directory")
    return sorted(result, key=lambda item: item.relative_to(root).as_posix())


def files(root: Path, *, reserve_entries: int = 0, max_files: int | None = None,
          max_entries: int | None = None, mac_store: bool = False) -> list[Path]:
    if type(mac_store) is not bool:
        raise PreparationError("Invalid runtime path profile")
    return _files(root, reserve_entries=reserve_entries, max_files=max_files, max_entries=max_entries,
                  store_prefix="store" if mac_store else None)


def store_component_files(root: Path, *, directories: dict) -> list[Path]:
    """Explicit signed Store supplier input, not a generic output-tree profile.

    Empty supplier directories are observed for POST, never manufactured in the
    final file inventory. Every filename and byte remains in the Store copy.
    """
    if type(directories) is not dict or directories:
        raise PreparationError("Store directory observation must start empty")
    return _files(_root(root), max_files=MAC_MAX_FILES, max_entries=MAC_MAX_ENTRIES,
                  store_prefix="", supplier_directories=directories)


def read_checked(path: Path, *, limit: int) -> bytes:
    before = _ordinary(path)
    if before.st_size > limit:
        raise PreparationError("Payload file byte limit exceeded")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if os.name == "nt":
            # CPython 3.14 Windows pathname stat decorates these suffixes with
            # 0111 and exposes birthtime as ctime; fstat keeps raw mode and
            # ChangeTime. Normalize only the named suffix decoration, compare
            # birthtime across APIs, and retain both raw same-API snapshots.
            named_mode = before.st_mode
            if path.name.lower().endswith((".exe", ".bat", ".cmd", ".com")):
                named_mode &= ~0o111
            matches = (_windows_identity(before, named_mode)
                       == _windows_identity(opened, opened.st_mode))
        else:
            matches = _state(opened) == _state(before)
        if not matches:
            raise PreparationError("Payload file changed before reading")
        # The ceiling is not the expected allocation. Reading a tiny file with
        # read(512 MiB) can reserve that much memory before seeing EOF. One byte
        # beyond the admitted size still detects growth without that overhead.
        content = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    descriptor_before = opened if os.name == "nt" else before
    if (len(content) > limit or len(content) != before.st_size
            or _state(after) != _state(descriptor_before)
            or _state(path.lstat()) != _state(before)):
        raise PreparationError("Payload file changed during reading")
    return content


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def prepare(source: Path, runtime: Path, target: str) -> dict[str, str]:
    """Historical fixed preparation; does not include newer product domains."""
    return _prepare(source, runtime, target, current=False)


def prepare_current(source: Path, runtime: Path, target: str, *, history_provider: bool = False,
                    store_component: Path | None = None, fetch_observation: bool = False, push_observation: bool = False,
                    git_observation: bool = False, macos_command_bytecode: bool = False) -> dict[str, str]:
    """Current complete fixed roster, still DATA only and never qualification."""
    return _prepare(source, runtime, target, current=True, history_provider=history_provider,
                    store_component=store_component, fetch_observation=fetch_observation, push_observation=push_observation,
                    git_observation=git_observation, macos_command_bytecode=macos_command_bytecode)


def _require_core_compiler() -> None:
    # This is publisher DATA compilation, never execution of a core module or
    # qualification of the separately signed runtime interpreter.
    if (sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 14, 7)
            or sys.flags.optimize != 0):
        raise PreparationError("Mac core bytecode requires the fixed CPython 3.14.7 DATA compiler")


def _checked_core_bytecode(core: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """Derive code only from captured .py bytes; never accept bytecode inputs.

    Retain all sources. Only the closed command startup imports get bytecode;
    modules with strict original source-filename contracts keep their .py origin.
    The independent Mac stager recompiles and compares every derived byte.
    """
    from importlib import _bootstrap_external
    if (not core or len(core) > MAX_FILES
            or any(type(name) is not str or type(content) is not bytes
                   or not name.startswith("mobile_release/") or not _safe_runtime_path(name)
                   or Path(name).suffix not in {".py", ".json", ".pem"}
                   for name, content in core)
            or len({name.lower() for name, _ in core}) != len(core)):
        raise PreparationError("Core bytecode requires the original source-only input roster")
    if not COMMAND_BYTECODE_FILES <= {name for name, _ in core}:
        raise PreparationError("Core bytecode lacks the fixed command startup source roster")
    size = sum(len(content) for _, content in core)
    if size > MAX_CORE_BYTES:
        raise PreparationError("Core source and derived bytecode exceed the original byte bound")
    result = list(core)
    for name, content in core:
        if name not in COMMAND_BYTECODE_FILES:
            continue
        try:
            code = compile(content, name, "exec", dont_inherit=True, optimize=0)
            # Keep a second original reference throughout serialization. The
            # marshal reference flag must not depend on borrowed local loads.
            code_owner = (code,)
            hashed = importlib.util.source_hash(content)
            body = bytes(_bootstrap_external._code_to_hash_pyc(code_owner[0], hashed, checked=True))
        except (SyntaxError, ValueError, TypeError) as error:
            raise PreparationError("Core source could not produce checked-hash bytecode") from error
        if (body[:4] != importlib.util.MAGIC_NUMBER or body[4:8] != (3).to_bytes(4, "little")
                or body[8:16] != hashed or body[16:] != marshal.dumps(code_owner[0])):
            raise PreparationError("Derived core bytecode differs from its original source")
        size += len(body)
        if size > MAX_CORE_BYTES:
            raise PreparationError("Core source and derived bytecode exceed the original byte bound")
        result.append((name[:-3] + ".pyc", body))
    return sorted(result)


def stdlib_bytecode_name(name: str) -> str:
    """Fixed PEP 3147 location beside one roster source, relative to the runtime."""
    if name not in COMMAND_STDLIB_BYTECODE_FILES:
        raise PreparationError("Stdlib bytecode is limited to the fixed command startup roster")
    parent, _, leaf = name.rpartition("/")
    return STDLIB_ROOT + (parent + "/" if parent else "") + "__pycache__/" + leaf[:-3] + "." + STDLIB_CACHE_TAG + ".pyc"


_TREE_REF = 0x80
_TREE_FIXED = {ord("N"): 0, ord("F"): 0, ord("T"): 0, ord("S"): 0, ord("."): 0, ord("i"): 4, ord("g"): 8, ord("y"): 16}
_TREE_SIZED = {ord("s"): ord("s"), ord("u"): ord("u"), ord("t"): ord("u"), ord("a"): ord("a"), ord("A"): ord("a")}
_TREE_SHORT = {ord("z"): ord("z"), ord("Z"): ord("z")}
_TREE_SEQUENCES = frozenset(map(ord, "(<>["))


def _tree_marshal(data: bytes) -> bytes:
    """Re-emit one marshal stream as a reference-free, uninterned tree.

    marshal.dumps output follows live process state: FLAG_REF bits follow
    reference counts, and a string constant equal to an already interned live
    string is merged with it (shared and interned) only in that process. The
    tree form keeps every value and type and drops only object identity and
    intern marks, so it depends on the code alone. Loading it yields an equal
    code object (code construction re-interns names). Every byte must parse.
    """
    if type(data) is not bytes or not 0 < len(data) <= MAX_STDLIB_BYTECODE_BYTES:
        raise PreparationError("Stdlib bytecode tree input is outside its bound")
    position, table, emitted = 0, [], 0

    def take(count: int) -> bytes:
        nonlocal position
        if position + count > len(data):
            raise PreparationError("Stdlib bytecode tree input is truncated")
        position += count
        return data[position - count:position]

    def value(depth: int) -> bytes:
        nonlocal emitted
        if depth > 100:
            raise PreparationError("Stdlib bytecode tree input is too deep")
        head = take(1)[0]
        kind = head & ~_TREE_REF
        if kind == ord("r"):
            index = int.from_bytes(take(4), "little")
            if head & _TREE_REF or index >= len(table) or table[index] is None:
                raise PreparationError("Stdlib bytecode tree reference is invalid")
            out = table[index]
        else:
            slot = None
            if head & _TREE_REF:
                slot = len(table)
                table.append(None)
            if kind in _TREE_FIXED:
                out = bytes((kind,)) + take(_TREE_FIXED[kind])
            elif kind == ord("l"):
                size = take(4)
                digits = abs(int.from_bytes(size, "little", signed=True))
                if not 0 < digits <= 1 << 16:
                    raise PreparationError("Stdlib bytecode tree integer is invalid")
                out = b"l" + size + take(2 * digits)
            elif kind in _TREE_SIZED:
                size = take(4)
                out = bytes((_TREE_SIZED[kind],)) + size + take(int.from_bytes(size, "little"))
            elif kind in _TREE_SHORT:
                size = take(1)
                out = bytes((_TREE_SHORT[kind],)) + size + take(size[0])
            elif kind == ord(")"):
                size = take(1)
                out = b")" + size + b"".join(value(depth + 1) for _ in range(size[0]))
            elif kind in _TREE_SEQUENCES:
                size = take(4)
                count = int.from_bytes(size, "little")
                if count > len(data):
                    raise PreparationError("Stdlib bytecode tree sequence is invalid")
                out = bytes((kind,)) + size + b"".join(value(depth + 1) for _ in range(count))
            elif kind == ord(":"):
                out = b":" + b"".join(value(depth + 1) for _ in range(3))
            elif kind == ord("c"):
                # argcount..flags, then code, consts, names, localsplusnames,
                # localspluskinds, filename, name, qualname, firstlineno,
                # linetable, exceptiontable: the fixed 3.14 code layout.
                header = take(20)
                fields = b"".join(value(depth + 1) for _ in range(8))
                line = take(4)
                out = b"c" + header + fields + line + value(depth + 1) + value(depth + 1)
            else:
                raise PreparationError("Stdlib bytecode tree type is not admitted")
            if slot is not None:
                table[slot] = out
        emitted += len(out)
        if emitted > 8 * MAX_STDLIB_BYTECODE_BYTES:
            raise PreparationError("Stdlib bytecode tree expansion exceeds its bound")
        return out

    result = value(0)
    if position != len(data):
        raise PreparationError("Stdlib bytecode tree input has trailing bytes")
    return result


def _checked_stdlib_bytecode(supplier: frozenset[str] | set[str],
                             sources: dict[str, bytes]) -> list[tuple[str, bytes]]:
    """Derive the command startup stdlib bytecode from captured supplier .py bytes.

    The supplier must be source-only: any incoming __pycache__/.pyc/.pyo is
    refused, never adopted. Sources stay unchanged; only new checked-hash files
    are produced, with the runtime-relative logical co_filename (the importer
    rebinds it to the actual path). The stager independently recompiles all.
    """
    _require_core_compiler()
    if sys.implementation.cache_tag != STDLIB_CACHE_TAG:
        raise PreparationError("Stdlib bytecode requires the fixed CPython 3.14 cache tag")
    if (type(supplier) not in (set, frozenset) or not supplier or len(supplier) > MAC_MAX_FILES
            or any(type(name) is not str or not name.startswith("python/") or not _safe_runtime_path(name)
                   for name in supplier)):
        raise PreparationError("Stdlib bytecode requires the original admitted supplier roster")
    if any("__pycache__" in name.split("/") or name.lower().endswith((".pyc", ".pyo")) for name in supplier):
        raise PreparationError("Supplier must be source-only; incoming bytecode is never adopted")
    expected = {STDLIB_ROOT + name for name in COMMAND_STDLIB_BYTECODE_FILES}
    if (type(sources) is not dict or set(sources) != expected or not expected <= supplier
            or any(type(content) is not bytes for content in sources.values())):
        raise PreparationError("Stdlib bytecode lacks the fixed command startup source roster")
    size = sum(len(content) for content in sources.values())
    if size > MAX_STDLIB_BYTECODE_BYTES:
        raise PreparationError("Stdlib startup sources exceed their fixed byte bound")
    result, size = [], 0
    for name in sorted(COMMAND_STDLIB_BYTECODE_FILES):
        logical, target = STDLIB_ROOT + name, stdlib_bytecode_name(name)
        if target in supplier:
            raise PreparationError("Stdlib bytecode target collides with a supplier entry")
        content = sources[logical]
        try:
            code = compile(content, logical, "exec", dont_inherit=True, optimize=0)
            hashed = importlib.util.source_hash(content)
            stream = _tree_marshal(marshal.dumps(code))
            body = importlib.util.MAGIC_NUMBER + (3).to_bytes(4, "little") + hashed + stream
            loaded = marshal.loads(stream)
        except (SyntaxError, ValueError, TypeError, EOFError) as error:
            raise PreparationError("Stdlib source could not produce checked-hash bytecode") from error
        if (_tree_marshal(stream) != stream or type(loaded) is not type(code) or loaded != code
                or loaded.co_filename != logical):
            raise PreparationError("Derived stdlib bytecode differs from its original source")
        size += len(body)
        if size > MAX_STDLIB_BYTECODE_BYTES:
            raise PreparationError("Derived stdlib bytecode exceeds its fixed byte bound")
        result.append((target, body))
    return result


def _write_stdlib_bytecode(runtime: Path, rows: list[tuple[str, bytes]]) -> None:
    """Create only new __pycache__ entries; the supplier tree keeps every original.

    A source-only supplier directory may be read-only. Its owner mode is opened
    for exactly this exclusive creation and restored; the new cache directory
    takes the parent's original mode. Inode/mode identity is rechecked after.
    """
    groups: dict[str, list[tuple[str, bytes]]] = {}
    for name, body in rows:
        directory, _, leaf = name.rpartition("/")
        if not directory.endswith("/__pycache__") or not leaf.endswith("." + STDLIB_CACHE_TAG + ".pyc"):
            raise PreparationError("Stdlib bytecode has an unexpected destination")
        groups.setdefault(directory, []).append((leaf, body))
    for directory, leaves in sorted(groups.items()):
        cache = runtime / directory
        parent = cache.parent
        before = _ordinary(parent, directory=True)
        try:
            cache.lstat()
        except FileNotFoundError:
            pass
        else:
            raise PreparationError("Stdlib bytecode directory already exists")
        mode = stat.S_IMODE(before.st_mode)
        os.chmod(parent, mode | stat.S_IRWXU)
        try:
            os.mkdir(cache, 0o700)
            for leaf, body in leaves:
                fd = os.open(cache / leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    view = memoryview(body)
                    while view:
                        count = os.write(fd, view)
                        if count <= 0:
                            raise PreparationError("Stdlib bytecode write made no progress")
                        view = view[count:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if read_checked(cache / leaf, limit=len(body)) != body:
                    raise PreparationError("Stdlib bytecode readback differs")
            os.chmod(cache, mode)
        finally:
            os.chmod(parent, mode)
        after = _ordinary(parent, directory=True)
        if (after.st_dev, after.st_ino, after.st_mode) != (before.st_dev, before.st_ino, before.st_mode):
            raise PreparationError("Supplier directory identity changed during stdlib bytecode creation")


def _store_tooling_names(body: bytes) -> tuple[str, ...]:
    """Pure roster for captured selected-core DATA; no imported core or IO."""
    if type(body) is not bytes or not body or len(body)>MAX_CORE_BYTES:
        raise PreparationError("Selected core tooling source is unbounded")
    try:
        assignments = [node.value for node in ast.parse(body).body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "REQUIRED_TOOLING_FILES"
                               for target in node.targets)]
        if len(assignments) != 1:
            raise ValueError("Missing or ambiguous tooling roster")
        names = ast.literal_eval(assignments[0])
    except (SyntaxError, ValueError, TypeError) as error:
        raise PreparationError("Selected core tooling roster must be literal DATA") from error
    if (type(names) is not tuple or not 0 < len(names) <= MAX_FILES
            or any(type(name) is not str or not name or len(name) > 512
                   or not all(_safe_name(part) for part in name.split("/")) for name in names)
            or len({name.lower() for name in names}) != len(names)):
        raise PreparationError("Selected core tooling roster has invalid or duplicate paths")
    return names


def _store_tooling_files(source: Path) -> tuple[tuple[str, ...], bytes]:
    body=read_checked(source / "src/mobile_release/tooling.py",limit=MAX_CORE_BYTES)
    return _store_tooling_names(body),body


def _store_inputs(component: Path, source: Path, runtime: Path):
    """Observe an already authenticated component; never acquire/execute it.

    Native architecture, linkage and signing belong to the component producer
    and final Mac stager. These original-byte checks prevent mixing inputs while
    composing the complete runtime manifest; they are not supplier authority.
    """
    component = _root(component)
    if component == runtime or component in runtime.parents or runtime in component.parents:
        raise PreparationError("Store component and runtime output must not overlap")
    original_directories = {}
    paths = store_component_files(component, directories=original_directories)
    tooling_files, tooling_source = _store_tooling_files(source)
    required = STORE_REQUIRED_FILES
    relative = {path.relative_to(component).as_posix() for path in paths}
    if not required <= relative or "tooling" in relative:
        raise PreparationError("Store component lacks runtime/notices or conflicts with tooling")
    if not {"Gemfile","Gemfile.lock","fastlane/Fastfile","fastlane/run_lane.rb",
            "fastlane/native_process_spawn.rb"} <= set(tooling_files):
        raise PreparationError("Selected core lacks required Store entry tooling")
    rows = []
    total = 0
    for path in paths:
        name = path.relative_to(component).as_posix()
        # The outer manifest adds store/; apply its path/depth bounds here too.
        if not _safe_runtime_path("store/" + name, store_prefix="store"):
            raise PreparationError("Store component cannot fit the runtime path bounds")
        state = _state(_ordinary(path))
        body = read_checked(path, limit=min(MAX_FILE_BYTES, 512 * 1024 * 1024 - total))
        total += len(body)
        if name in required and not body:
            raise PreparationError("A required Store component file is empty")
        if name in STORE_EXECUTABLES and not stat.S_IMODE(state[2]) & 0o111:
            raise PreparationError("Store entry must be an executable component input")
        if name == "bin/bundle" and not body.startswith(b"#!/bin/sh\n"):
            raise PreparationError("Store wrapper requires the fixed system shell, not ambient lookup")
        rows.append((name, state, digest(body), len(body)))
    _store_post(component, rows, original_directories)
    # Dependency artifacts may carry older tooling. Never merge that subtree:
    # the current selected core supplies the entire new tooling namespace.
    tooling_rows=[];tooling_directories={}
    component_digests={name:(sha,size) for name,_,sha,size in rows}
    output_total=sum(size for name,_,_,size in rows if not name.startswith("tooling/"))
    for name in sorted(tooling_files):
        path=source / name
        try:
            _root(path.parent)
            for parent in path.parents:
                if parent==source or source in parent.parents:
                    tooling_directories.setdefault(parent,_state(_ordinary(parent,directory=True)))
            state=_state(_ordinary(path))
            body=read_checked(path,limit=min(MAX_FILE_BYTES,512*1024*1024-output_total))
        except FileNotFoundError as error:
            raise PreparationError("A required selected Store tooling input is missing") from error
        if not body:raise PreparationError("Selected Store tooling is empty")
        sha=digest(body)
        # Installed gems came from these actual dependency inputs, not merely
        # the same Ruby version. Source-only tooling edits can reuse the gemset;
        # changed dependency inputs require reassembly from the native base.
        if (name in {"Gemfile","Gemfile.lock"}
                and component_digests.get("tooling/"+name)!=(sha,len(body))):
            raise PreparationError("Store dependency inputs changed; reassemble the locked gems")
        output_total+=len(body)
        tooling_rows.append(("tooling/"+name,state,sha,len(body)))
    # [0:5] preserve dependency observations; [5:8] are current source originals.
    observed=(component,tuple(rows),original_directories,output_total,tooling_source,
              source,tuple(tooling_rows),tooling_directories)
    _store_tooling_post(observed)
    return observed


def _store_post(component, rows, directories):
    current_directories = {}
    if ([path.relative_to(component).as_posix() for path in store_component_files(component, directories=current_directories)] != [row[0] for row in rows]
            or current_directories != directories
            or any(_state(_ordinary(component / name)) != state for name, state, _, _ in rows)):
        raise PreparationError("Store component original or roster changed")


def _store_copy_rows(observed):
    return tuple(sorted([row for row in observed[1] if not row[0].startswith("tooling/")]
                        +list(observed[6]),key=lambda row:row[0]))


def _store_output_rows(observed):
    """Immutable final (relative name, sha256, size) rows, before any copy."""
    return tuple((name,sha,size) for name,_,sha,size in _store_copy_rows(observed))


def _store_recheck(observed):
    _store_post(observed[0],observed[1],observed[2])
    _store_tooling_post(observed)


def _store_tooling_post(observed):
    source,rows,directories=observed[5:8]
    if any(_state(_ordinary(path,directory=True))!=state for path,state in directories.items()):
        raise PreparationError("Selected Store tooling ancestor changed")
    for name,state,expected,size in rows:
        path=source / name.removeprefix("tooling/")
        if _state(_ordinary(path))!=state or digest(read_checked(path,limit=size))!=expected:
            raise PreparationError("Selected Store tooling original changed")


def _copy_store(observed, runtime):
    component, rows, directories = observed[:3]
    _store_post(component, rows, directories)
    _store_tooling_post(observed)
    output = runtime / "store"
    copies = _store_copy_rows(observed)
    parents = {output}
    for name, _, _, _ in copies:
        parents.update(output / parent for parent in Path(name).parents if parent != Path("."))
    created = []
    for directory in sorted(parents, key=lambda path: (len(path.parts), str(path))):
        # Every directory is exclusive task output. Never normalize an input or
        # adopt an existing directory through mkdir(exist_ok=True).
        directory.mkdir(mode=0o700)
        original = _ordinary(directory, directory=True)
        created.append((directory, (original.st_dev, original.st_ino, original.st_uid, original.st_gid)))
    for name, state, expected, size in copies:
        path = (observed[5] / name.removeprefix("tooling/") if name.startswith("tooling/") else component / name)
        body = read_checked(path, limit=size)
        if _state(_ordinary(path)) != state or digest(body) != expected:
            raise PreparationError("Store component original changed during copying")
        target = output / name
        with target.open("xb") as stream:
            stream.write(body)
            os.fchmod(stream.fileno(), 0o555 if name in STORE_EXECUTABLES else 0o444)
    _store_post(component, rows, directories)
    _store_tooling_post(observed)
    # The containing runtime's root remains private/writable for core.zip and
    # its manifest; all prepared descendants have the stager's read-only mode.
    for directory, identity in reversed(created):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            for actual in (os.fstat(fd), _ordinary(directory, directory=True)):
                if (actual.st_dev, actual.st_ino, actual.st_uid, actual.st_gid) != identity or stat.S_IMODE(actual.st_mode) != 0o700:
                    raise PreparationError("Copied Store directory changed before sealing")
            os.fchmod(fd, 0o555)
        finally:
            os.close(fd)


def _prepare(source: Path, runtime: Path, target: str, *, current: bool,
             history_provider: bool = False, store_component: Path | None = None, fetch_observation: bool = False, push_observation: bool = False,
             git_observation: bool = False, macos_command_bytecode: bool = False) -> dict[str, str]:
    bootstrap_names = CURRENT_BOOTSTRAPS if current else BOOTSTRAPS
    current_mac = current and target in {"aarch64-apple-darwin", "x86_64-apple-darwin"}
    if type(macos_command_bytecode) is not bool or macos_command_bytecode and (
            not current or target != "aarch64-apple-darwin" or not history_provider or store_component is None):
        raise PreparationError("Core bytecode requires the explicit current ARM Mac Store/provider composition")
    stdlib_entries = 0
    if macos_command_bytecode:
        _require_core_compiler()
        # Generated files plus their new __pycache__ directories, reserved in
        # the SAME existing entry/file limits before any output is created.
        stdlib_entries = len(COMMAND_STDLIB_BYTECODE_FILES) + len(
            {stdlib_bytecode_name(name).rsplit("/", 1)[0] for name in COMMAND_STDLIB_BYTECODE_FILES})
    if type(fetch_observation) is not bool or fetch_observation and not current_mac:
        raise PreparationError("Fetch observation is a fixed current Mac input only")
    if fetch_observation:
        bootstrap_names = (*bootstrap_names, *FETCH_OBSERVATION_BOOTSTRAPS)
    if type(push_observation) is not bool or push_observation and (not current_mac or fetch_observation):
        raise PreparationError("Push observation is one fixed current Mac input only")
    if push_observation:
        bootstrap_names = (*bootstrap_names, *PUSH_OBSERVATION_BOOTSTRAPS)
    if type(git_observation) is not bool or git_observation and (
            not current or target != "aarch64-apple-darwin" or fetch_observation or push_observation):
        raise PreparationError("Combined Git observation is one fixed current ARM input only")
    if git_observation:
        bootstrap_names = (*bootstrap_names, *GIT_OBSERVATION_BOOTSTRAPS)
    file_limit = MAC_MAX_FILES if current_mac else MAX_FILES
    entry_limit = MAC_MAX_ENTRIES if current_mac else MAX_ENTRIES
    manifest_limit = MAC_MANIFEST_BYTES if current_mac else 1024 * 1024
    if target not in TARGETS:
        raise PreparationError("Unsupported desktop package target")
    if type(history_provider) is not bool or (history_provider and
            (not current or target not in {"aarch64-apple-darwin", "x86_64-apple-darwin"})):
        raise PreparationError("History provider is a fixed current Mac input only")
    if store_component is not None and (not current or target not in
            {"aarch64-apple-darwin", "x86_64-apple-darwin"} or not isinstance(store_component, Path)):
        raise PreparationError("Store component is an explicit current Mac input only")
    if store_component is not None:
        bootstrap_names = (*bootstrap_names, STORE_BOOTSTRAP, STORE_PREPARE_BOOTSTRAP, STORE_EXECUTE_BOOTSTRAP, STORE_RECONCILE_BOOTSTRAP, APPLE_PROVISIONING_BOOTSTRAP)
    source, runtime = _root(source), _root(runtime)
    provider = None
    provider_paths = None
    provider_state = None
    provider_directory_state = None
    provider_digest = None
    total_limit = MAX_TOTAL_BYTES
    # No merging, overwriting or adoption of another preparation's output.
    if history_provider:
        # The existing incremental inventory bounds every entry before the
        # closed root/one-provider roster is inspected; no new eager listdir.
        provider_paths = files(runtime, reserve_entries=len(bootstrap_names) + 3 + stdlib_entries, max_files=file_limit, max_entries=entry_limit)
        relative = [path.relative_to(runtime).as_posix() for path in provider_paths]
        if ({name.split("/", 1)[0] for name in relative} != {"python", "tools"}
                or [name for name in relative if not name.startswith("python/")] != ["tools/gh"]):
            raise PreparationError("Current provider input must be exactly tools/gh beside python")
        provider = runtime / "tools/gh"
        provider_directory_state = _state(_ordinary(provider.parent, directory=True))
        value = _ordinary(provider)
        if stat.S_IMODE(value.st_mode) != 0o555 or not 0 < value.st_size <= 128 * 1024 * 1024:
            raise PreparationError("Current provider input mode or byte bound")
        provider_state = _state(value)
        total_limit = min(MAX_TOTAL_BYTES, 512 * 1024 * 1024)
    elif set(os.listdir(runtime)) != {"python"}:
        raise PreparationError("Runtime output must contain only its pre-admitted python payload")
    python = runtime / "python"
    _ordinary(python, directory=True)
    executable = python / ("python.exe" if "windows" in target else "bin/python3")
    _ordinary(executable)
    _root(executable.parent)
    # Every fixed entry point, the core ZIP and the fixed CA are payload. Their
    # presence/digests do not qualify an owner, TLS, or native execution custody.
    generated_payloads = len(bootstrap_names) + 2 + len(COMMAND_STDLIB_BYTECODE_FILES if macos_command_bytecode else ())
    # Reserve every generated payload and the final manifest before any write.
    # This is only publisher preparation, not runtime-custody admission.
    preadmitted = provider_paths if provider_paths is not None else files(runtime, reserve_entries=generated_payloads + 1, max_files=file_limit, max_entries=entry_limit)
    stdlib: list[tuple[str, bytes]] = []
    stdlib_sources: list[tuple[Path, tuple[int, ...]]] = []
    if macos_command_bytecode:
        # Capture and derive before ANY output; incoming bytecode is refused.
        # The python/ payload is the supplier; the provider is tools/gh alone.
        supplier_names = frozenset(name for name in (path.relative_to(runtime).as_posix() for path in preadmitted)
                                   if name.startswith("python/"))
        captured: dict[str, bytes] = {}
        remaining = MAX_STDLIB_BYTECODE_BYTES
        for name in sorted(COMMAND_STDLIB_BYTECODE_FILES):
            relative = STDLIB_ROOT + name
            if relative not in supplier_names:
                raise PreparationError("Stdlib bytecode lacks the fixed command startup source roster")
            path = runtime / relative
            original = _state(_ordinary(path))
            content = read_checked(path, limit=remaining)
            remaining -= len(content)
            captured[relative] = content
            stdlib_sources.append((path, original))
        stdlib = _checked_stdlib_bytecode(supplier_names, captured)
    store = _store_inputs(store_component, source, runtime) if store_component is not None else None
    store_rows = _store_output_rows(store) if store else ()
    store_files = len(store_rows)
    if len(preadmitted) + store_files > file_limit - generated_payloads - (1 if history_provider else 0):
        raise PreparationError("Python payload leaves no room for core resources")
    if store:
        total_limit = min(total_limit, 512 * 1024 * 1024)
        # Count the combined file ancestors, not merely each tree separately.
        names = {path.relative_to(runtime).as_posix() for path in preadmitted}
        names.update("store/" + row[0] for row in store_rows)
        names.update((*bootstrap_names, "core.zip", GITHUB_CA_NAME, "manifest.json"))
        names.update(name for name, _ in stdlib)
        entries = set(names)
        for name in names:
            entries.update(parent.as_posix() for parent in Path(name).parents if parent != Path("."))
        if len(entries) > entry_limit:
            raise PreparationError("Combined Store runtime entry limit exceeded")
    package = _root(source / "src/mobile_release")
    candidates = files(package)
    if not candidates or any(path.suffix not in {".py", ".json", ".pem"} for path in candidates):
        raise PreparationError("Core inventory contains unexpected/generated files")
    core: list[tuple[str, bytes]] = []
    size = 0
    for path in candidates:
        content = read_checked(path, limit=MAX_CORE_BYTES - size)
        size += len(content)
        core.append(("mobile_release/" + path.relative_to(package).as_posix(), content))
    source_map = dict(core)
    if macos_command_bytecode:
        core = _checked_core_bytecode(core)
        # Include the complete derived backing in the SAME original prewrite
        # resource quote; neither its byte ceiling nor admission is enlarged.
        size = sum(len(content) for _, content in core)
    if store and source_map.get("mobile_release/tooling.py") != store[4]:
        raise PreparationError("Selected core tooling roster changed before composition")
    version = re.search(rb'^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"$', source_map["mobile_release/__init__.py"], re.M)
    if version is None:
        raise PreparationError("Core version must be an explicit package version")
    desktop = _root(source / "desktop")
    # Admit every selected fixed entry point and the CA before creating output;
    # an absent source must not leave a deceptively complete passive bundle.
    # CA bytes are opaque publisher input, not an acquired trust store or proof
    # of certificate correctness. Never synthesize a placeholder or use the OS.
    bootstraps = [(name, read_checked(desktop / name, limit=MAX_BOOTSTRAP_BYTES)) for name in bootstrap_names]
    github_ca = read_checked(desktop / GITHUB_CA_NAME, limit=MAX_GITHUB_CA_BYTES)
    if not github_ca:
        raise PreparationError("The fixed GitHub CA payload is empty")
    provider_expected = None
    if provider is not None or store is not None:
        # Quote actual input lengths and bounded generated resources before
        # reading the large provider or creating any generated payload. The
        # containing stager independently keeps the same512MiB total ceiling.
        quote = (sum(_ordinary(path).st_size for path in preadmitted) + size + MAX_FILES * 2048
                 + sum(len(content) for _, content in bootstraps) + len(github_ca) + manifest_limit
                 + sum(len(content) for _, content in stdlib) + (store[3] if store else 0))
        if quote > total_limit:
            raise PreparationError("Current provider leaves no room for complete runtime resources")
    if provider is not None:
        if (_state(_ordinary(provider)) != provider_state
                or _state(_ordinary(provider.parent, directory=True)) != provider_directory_state):
            raise PreparationError("Current provider original changed before preparation")
        provider_digest = digest(read_checked(provider, limit=128 * 1024 * 1024))
        provider_expected = {path.relative_to(runtime).as_posix() for path in preadmitted}
        provider_expected.update((*bootstrap_names, "core.zip", GITHUB_CA_NAME))
        provider_expected.update(name for name, _ in stdlib)
        if store:
            provider_expected.update("store/" + row[0] for row in store_rows)
    if store:
        _copy_store(store, runtime)
    for name, content in bootstraps:
        with (runtime / name).open("xb") as stream:
            stream.write(content)
    with (runtime / GITHUB_CA_NAME).open("xb") as stream:
        stream.write(github_ca)
    with zipfile.ZipFile(runtime / "core.zip", "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, content in core:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    if stdlib:
        _write_stdlib_bytecode(runtime, stdlib)
        for path, original in stdlib_sources:
            if _state(_ordinary(path)) != original:
                raise PreparationError("Stdlib startup source changed during bytecode derivation")
    inventory = []
    total = 0
    for path in files(runtime, reserve_entries=1, max_files=file_limit, max_entries=entry_limit,
                      mac_store=current_mac and store is not None):
        relative = path.relative_to(runtime).as_posix()
        if provider_expected is not None and relative not in provider_expected:
            raise PreparationError("Current provider runtime acquired an unexpected payload")
        limit = min(MAX_FILE_BYTES, total_limit - total)
        if path == provider:
            limit = min(limit, 128 * 1024 * 1024)
        content = read_checked(path, limit=limit)
        total += len(content)
        content_digest = digest(content)
        if path == provider and (_state(_ordinary(provider)) != provider_state or content_digest != provider_digest):
            raise PreparationError("Current provider original changed during preparation")
        inventory.append({"path": relative, "sha256": content_digest, "size": len(content)})
    if provider is not None:
        if ({row["path"] for row in inventory} != provider_expected
                or _state(_ordinary(provider)) != provider_state
                or _state(_ordinary(provider.parent, directory=True)) != provider_directory_state):
            raise PreparationError("Current provider runtime original or roster changed")
    if store:
        _store_post(store[0], store[1], store[2])
        _store_tooling_post(store)
        expected_store = {"store/" + name: (sha, size) for name, sha, size in store_rows}
        actual_store = {row["path"]: (row["sha256"], row["size"]) for row in inventory
                        if row["path"].startswith("store/")}
        if actual_store != expected_store:
            raise PreparationError("Copied Store runtime differs from the observed component")
    manifest = {
        "schemaVersion": 1, "protocol": 1, "coreVersion": version[1].decode("ascii"), "target": target,
        "coreSha256": next(item["sha256"] for item in inventory if item["path"] == "core.zip"),
        "protocolSha256": digest(source_map["mobile_release/_desktop_engine.py"]),
        "inventorySha256": digest(canonical(inventory)), "files": inventory,
    }
    encoded = canonical(manifest) + b"\n"
    if len(encoded) > manifest_limit:
        raise PreparationError("Manifest byte limit exceeded")
    if (history_provider or store) and total + len(encoded) > total_limit:
        raise PreparationError("Complete current provider runtime exceeds its byte limit")
    with (runtime / "manifest.json").open("xb") as stream:
        stream.write(encoded)
    return {"manifestSha256": digest(encoded), "protocolSha256": manifest["protocolSha256"],
            "qualification": "prepared-not-native-verified"}


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--target", required=True, choices=sorted(TARGETS))
    parser.add_argument("--profile", choices=("historical", "current"), default="historical",
                        help="Explicit current product bootstrap roster, or backward-compatible historical roster")
    parser.add_argument("--store-component", type=Path,
                        help="Already authenticated Mac Store component; current profile only, no native qualification")
    args = parser.parse_args(argv)
    try:
        if args.store_component is not None and args.profile != "current":
            raise PreparationError("Store component requires the current profile")
        result = (prepare_current(args.source, args.runtime_root, args.target, store_component=args.store_component)
                  if args.profile == "current" else prepare(args.source, args.runtime_root, args.target))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, UnicodeError):
        parser.exit(1, "Runtime preparation failed. Existing inputs/partial output were preserved; no native qualification was performed.\n")


if __name__ == "__main__":
    main()
