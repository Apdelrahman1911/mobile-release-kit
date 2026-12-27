"""Native-only rooted lease for one closed finite edit, not a controller.

Never imported from the passive API. A retained no-follow root has no flock
over review; each short scope opens a fresh description of '.' and lends it
to InitWorkspace. All handles are original accepted _FD slots.
"""
from __future__ import annotations

import hashlib
import os
import stat
import sys
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator

from .build_inputs import (BuildInputError, _Directory, _FD, _attempt_all,
                           _build_pending_names_locked, _directory,
                           _init_pending_names_locked)
from .cancellation import CleanupScope, DefaultCancellation
from .init_transaction import (InitApplyOutcome, InitConflict, InitOperationFailure,
                               InitWorkspace, ObservedFile, TypedEditProfile, METADATA_IGNORE_LINES,
                               ALL_STATE_NAMES, IMAGE_STATE_NAMES, STATE_NAMES, METADATA_STATE_NAMES, VERSION_STATE_NAMES)

if TYPE_CHECKING:
    from .metadata_text import PublicTextSelection
    from .version_text import VersionSelection
    from .metadata_images import SelectedImage
    from .metadata_images_custody import ImageTargets


def _failure(reason: str, primary: BaseException | None = None, *,
             outcome: InitApplyOutcome | None = None, unknown: bool = False) -> InitOperationFailure:
    current = outcome or InitApplyOutcome("not_started", "not_created", "settled", reason)
    return InitOperationFailure(InitApplyOutcome(
        current.effect, current.journal, "unknown" if unknown else current.resources,
        (current.reason if current.reason != "none" else reason)), primary)


class MetadataTargets:
    """Original config-derived targets and immutable read-only dependencies.

    The detached selection DATA is not this capability. Only the original
    metadata lease creates one descriptor in its first locked capture; neither
    a subsequent config observation nor a renderer baseline can retarget it.
    """

    __slots__ = ("_identity", "_lease", "_capture_workspace", "_selection", "_dependencies",
                 "_raw", "_parents", "_parent_facts")

    def __new__(cls, *args: Any, **kwargs: Any):
        raise TypeError("metadata targets are bound only by the original lease")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("metadata targets are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("metadata targets are immutable")

    def __copy__(self):
        raise TypeError("metadata targets cannot be copied")

    def __deepcopy__(self, memo: Any):
        raise TypeError("metadata targets cannot be copied")

    def __reduce_ex__(self, protocol: int):
        raise TypeError("metadata targets cannot be serialized")

    @property
    def selection(self) -> PublicTextSelection:
        return self._selection

    @property
    def paths(self) -> tuple[str, ...]:
        return self._selection.paths

    @property
    def directories(self) -> tuple[str, ...]:
        return self._selection.directories

    @property
    def observation_paths(self) -> tuple[str, ...]:
        from .metadata_text import DEPENDENCY_PATHS
        return (*DEPENDENCY_PATHS, *self.paths)

    @property
    def observation_limits(self) -> tuple[int, ...]:
        from .metadata_text import DEPENDENCY_LIMITS, MAX_TEXT_BYTES
        return (*DEPENDENCY_LIMITS, *((MAX_TEXT_BYTES,) * len(self.paths)))

    @property
    def dependency_only_parents(self) -> dict[str, dict[str, int] | None]:
        return {path: dict(value) if value is not None else None for path, value in self._parents
                if path not in self.directories}

    def journal_context(self) -> dict[str, Any]:
        """Closed restart context from this original target descriptor only."""
        from .metadata_text import DEPENDENCY_PATHS, content_digest
        selected = self._selection
        raw = {path: body for path, _, body in self._dependencies}
        return {"policy": "saved-text-recovery-v1",
                "config": content_digest(raw[DEPENDENCY_PATHS[0]]),
                "ignore": content_digest(raw[DEPENDENCY_PATHS[1]]),
                "selection": {"platform": selected.platform, "locale": selected.locale,
                              "metadataRoot": selected.metadata_root}}

    def _check_workspace(self, workspace: InitWorkspace) -> None:
        if (type(self) is not MetadataTargets or self._identity is not self
                or type(workspace) is not InitWorkspace
                or workspace._typed_profile is not TypedEditProfile.METADATA_TEXT
                or workspace._metadata_targets is not self or workspace._scope is None
                or type(workspace._scope) is not LockedInitScope
                or workspace._scope is not self._lease._active
                or workspace._scope.lease is not self._lease
                or workspace._scope.workspace is not workspace
                or self._lease._metadata_targets is not self):
            raise _failure("invalid_params")


class VersionTargets:
    """Original config-derived targets and immutable read-only dependencies.

    The detached selection DATA is not this capability. Only the original
    version lease creates one descriptor in its first locked capture; neither
    a subsequent config observation nor a renderer baseline can retarget it.
    """

    __slots__ = ("_identity", "_lease", "_capture_workspace", "_selection", "_dependencies",
                 "_raw", "_parents", "_parent_facts")

    def __new__(cls, *args: Any, **kwargs: Any):
        raise TypeError("version targets are bound only by the original lease")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("version targets are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("version targets are immutable")

    def __copy__(self):
        raise TypeError("version targets cannot be copied")

    def __deepcopy__(self, memo: Any):
        raise TypeError("version targets cannot be copied")

    def __reduce_ex__(self, protocol: int):
        raise TypeError("version targets cannot be serialized")

    @property
    def selection(self) -> VersionSelection:
        return self._selection

    @property
    def paths(self) -> tuple[str, ...]:
        return self._selection.paths

    @property
    def directories(self) -> tuple[str, ...]:
        return self._selection.directories

    @property
    def observation_paths(self) -> tuple[str, ...]:
        from .version_text import DEPENDENCY_PATHS
        return (*DEPENDENCY_PATHS, *self.paths)

    @property
    def observation_limits(self) -> tuple[int, ...]:
        from .version_text import DEPENDENCY_LIMITS, MAX_VERSION_BYTES
        return (*DEPENDENCY_LIMITS, *((MAX_VERSION_BYTES,) * len(self.paths)))

    @property
    def dependency_only_parents(self) -> dict[str, dict[str, int] | None]:
        return {path: dict(value) if value is not None else None for path, value in self._parents
                if path not in self.directories}

    def journal_context(self) -> dict[str, Any]:
        """Closed restart context from this original target descriptor only."""
        from .metadata_text import DEPENDENCY_PATHS, content_digest
        selected = self._selection
        raw = {path: body for path, _, body in self._dependencies}
        return {"policy": "saved-text-recovery-v1",
                "config": content_digest(raw[DEPENDENCY_PATHS[0]]),
                "ignore": content_digest(raw[DEPENDENCY_PATHS[1]]),
                "selection": {"source": selected.source, "nameKey": selected.name_key,
                              "buildKey": selected.build_key, "iosEnabled": selected.ios_enabled}}

    def _check_workspace(self, workspace: InitWorkspace) -> None:
        if (type(self) is not VersionTargets or self._identity is not self
                or type(workspace) is not InitWorkspace
                or workspace._typed_profile is not TypedEditProfile.RELEASE_VERSION
                or workspace._version_targets is not self or workspace._scope is None
                or type(workspace._scope) is not LockedInitScope
                or workspace._scope is not self._lease._active
                or workspace._scope.lease is not self._lease
                or workspace._scope.workspace is not workspace
                or self._lease._version_targets is not self):
            raise _failure("invalid_params")


class RootedRevision:
    """Exact private immutable capture; a token string cannot reconstruct it."""
    __slots__ = ("_lease", "_profile", "_token", "_parents", "_parent_facts", "_files", "_raw", "_absent",
                 "_metadata_targets", "_version_targets", "_image_targets", "_initialization_targets", "_identity_targets")

    def __new__(cls, *args: Any, **kwargs: Any):
        raise TypeError("rooted revisions are bound only by the original lease")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("rooted revision is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("rooted revision is immutable")

    def __copy__(self):
        raise TypeError("rooted revision cannot be copied")

    def __deepcopy__(self, memo: Any):
        raise TypeError("rooted revision cannot be copied")

    def __reduce_ex__(self, protocol: int):
        raise TypeError("rooted revision cannot be serialized")

    @property
    def token(self) -> str:
        return self._token

    @property
    def profile(self) -> TypedEditProfile:
        return self._profile

    @property
    def release_directory_absent(self) -> bool:
        if self._profile is not TypedEditProfile.CONFIGURATION:
            raise _failure("invalid_params")
        return self._absent

    @property
    def missing_workflow_directories(self) -> tuple[str, ...]:
        if self._profile is not TypedEditProfile.GITHUB_WORKFLOWS:
            raise _failure("invalid_params")
        parents = dict(self._parents)
        return tuple(path for path in self._profile.directories if parents[path] is None)

    @property
    def metadata_selection(self) -> PublicTextSelection:
        if self._profile is not TypedEditProfile.METADATA_TEXT or type(self._metadata_targets) is not MetadataTargets:
            raise _failure("invalid_params")
        return self._metadata_targets.selection

    @property
    def missing_metadata_directories(self) -> tuple[str, ...]:
        parents = dict(self._parents)
        return tuple(path for path in self.metadata_selection.directories if parents[path] is None)

    @property
    def version_selection(self) -> VersionSelection:
        if self._profile is not TypedEditProfile.RELEASE_VERSION or type(self._version_targets) is not VersionTargets:
            raise _failure("invalid_params")
        return self._version_targets.selection

    @property
    def missing_version_directories(self) -> tuple[str, ...]:
        parents = dict(self._parents)
        return tuple(path for path in self.version_selection.directories if parents[path] is None)


class LockedInitScope:
    def __init__(self, lease: InitRootLease) -> None:
        self.lease = lease
        self.lock = _FD(lease.guard)
        self.meta = _FD(lease.guard)
        self._win_lock_slot: _FD | None = None
        self.identity: dict[str, int] | None = None
        self.meta_identity: dict[str, int] | None = None
        self.workspace: InitWorkspace | None = None
        self.reserved_version = None
        self.locked = False
        self.claimed = False
        self.closed = False

    @property
    def fd(self) -> int:
        if self.lock.number is None or not self.locked or self.claimed:
            raise _failure("custody_unknown", unknown=True)
        return self.lock.number

    def _acquire_windows_project_lock(self, number: int) -> None:
        import msvcrt
        from . import _windows_ntfs_custody as win_ntfs
        from .build_inputs import (_default_scratch_parent, _dir_identity_at,
                                   _dir_identity_fd, _file_identity_fd, _win_child_path)
        guard = self.lease.guard
        vol, _, raw_id = win_ntfs.file_id_info(int(msvcrt.get_osfhandle(number)))
        lock_key = hashlib.sha256(vol.to_bytes(8, "little") + raw_id).hexdigest()
        lock_parent = _Directory(_default_scratch_parent(), guard)
        lock_dir_slot = _FD(guard)
        try:
            lock_parent.acquire()
            lock_dir_name = f"mrk-project-locks-{win_ntfs.current_user_sid_hash()}"
            lock_dir_path = _win_child_path(lock_parent.fd, lock_dir_name)
            try:
                win_ntfs.create_private_dir(lock_dir_path)
            except FileExistsError:
                pass
            lock_dir_fd = lock_dir_slot.open(
                lock_dir_name, os.O_RDONLY, dir_fd=lock_parent.fd, directory=True
            )
            if not win_ntfs.verify_owner_only_dacl_fd(lock_dir_fd):
                raise _failure("filesystem_error")
            lock_dir_id = _dir_identity_fd(lock_dir_fd)
            if _dir_identity_at(lock_parent.fd, lock_dir_name) != lock_dir_id:
                raise _failure("stale_revision")
            slot = _FD(guard)
            self._win_lock_slot = slot
            lock_fd = slot.open(
                f"{lock_key}.lock", os.O_RDWR, dir_fd=lock_dir_fd, directory=False,
                private_dacl=True, open_always=True,
            )
            if not win_ntfs.verify_owner_only_dacl_fd(lock_fd):
                raise _failure("filesystem_error")
            lock_file_id = _file_identity_fd(lock_fd)
            if lock_file_id["links"] != 1 or lock_file_id["device"] != lock_dir_id["device"]:
                raise _failure("filesystem_error")
            if (_dir_identity_fd(lock_dir_fd) != lock_dir_id
                    or _dir_identity_at(lock_parent.fd, lock_dir_name) != lock_dir_id
                    or not win_ntfs.verify_owner_only_dacl_fd(lock_dir_fd)):
                raise _failure("stale_revision")
            if not win_ntfs.lock_exclusive_nonblocking(int(msvcrt.get_osfhandle(lock_fd))):
                raise BlockingIOError("Windows project LockFileEx conflict")
        finally:
            _attempt_all(guard, [lock_dir_slot.close, lock_parent.close])

    def _close_windows_project_lock(self) -> None:
        slot = self._win_lock_slot
        if slot is None:
            return
        if slot.number is not None and sys.platform == "win32":
            import msvcrt
            from . import _windows_ntfs_custody as win_ntfs
            try:
                win_ntfs.unlock_file(int(msvcrt.get_osfhandle(slot.number)))
            except OSError:
                pass
        slot.close()

    def acquire(self) -> None:
        fcntl = None
        if sys.platform != "win32":
            import fcntl as _fcntl
            fcntl = _fcntl
        guard = self.lease.guard
        guard.check()
        self.lease.check()
        if sys.platform == "win32":
            from .build_inputs import _dir_identity_fd
            number = self.lock.open(self.lease.directory.path, os.O_RDONLY, directory=True)
            self.identity = _dir_identity_fd(number)
            if self.identity != _dir_identity_fd(self.lease.directory.fd):
                raise _failure("stale_revision")
        else:
            number = self.lock.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                    dir_fd=self.lease.directory.fd)
            self.identity = _directory(os.fstat(number))
            if self.identity != _directory(os.fstat(self.lease.directory.fd)):
                raise _failure("stale_revision")
        try:
            with guard.deferred(check_on_exit=False):
                from .reserved_version_edit import BorrowedReservedVersionInput
                reserved = guard._version_allocation_source
                if type(reserved) is BorrowedReservedVersionInput:
                    reserved.borrow_workspace(self)
                    self.reserved_version = reserved
                elif sys.platform == "win32":
                    self._acquire_windows_project_lock(number)
                else:
                    assert fcntl is not None
                    fcntl.flock(number, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.locked = True
        except BlockingIOError as error:
            raise _failure("busy", error) from None
        guard.check()
        self.check()
        try:
            if (self.lease._image_recovery_mode or self.lease._workflow_recovery_mode
                    or self.lease._saved_text_recovery_mode):
                # Explicit recovery still excludes every other edit and
                # build-input domain. Use the existing exact-name admission;
                # never a permissive suffix/prefix/path-based recovery search.
                from .build_inputs import _exact_reserved_names
                names = _exact_reserved_names(number, {".mobile-release", *ALL_STATE_NAMES})
                pending = names & set(ALL_STATE_NAMES)
                allowed = (STATE_NAMES if self.lease._workflow_recovery_mode else
                           METADATA_STATE_NAMES if self.lease._saved_text_recovery_mode and self.lease.profile is TypedEditProfile.METADATA_TEXT else
                           VERSION_STATE_NAMES if self.lease._saved_text_recovery_mode else IMAGE_STATE_NAMES)
                if len(pending) > 1 or not pending <= set(allowed):
                    raise _failure("pending_state")
            else:
                names = _init_pending_names_locked(number)
            if ".mobile-release" in names:
                if sys.platform == "win32":
                    from .build_inputs import _check_private_dir_fd, _dir_identity_fd
                    meta = self.meta.open(".mobile-release", os.O_RDONLY, dir_fd=number, directory=True)
                    self.meta_identity = _dir_identity_fd(meta)
                    _check_private_dir_fd(meta, self.meta_identity, device=self.identity["device"],
                                          message="private project directory is unsafe")
                else:
                    meta = self.meta.open(".mobile-release", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                          dir_fd=number)
                    self.meta_identity = _directory(os.fstat(meta))
                    if (self.meta_identity["uid"] != os.geteuid()
                            or self.meta_identity["mode"] != 0o700
                            or self.meta_identity["device"] != self.identity["device"]):
                        raise _failure("pending_state")
                self.check()
                _build_pending_names_locked(meta)
        except BuildInputError as error:
            raise _failure("pending_state", error) from None
        guard.check()

    def check(self) -> None:
        self.lease.check()
        if self.reserved_version is not None:
            self.reserved_version.check_workspace(self)
        number = self.fd
        if sys.platform == "win32":
            from .build_inputs import _dir_identity_at, _dir_identity_fd
            if _dir_identity_fd(number) != self.identity:
                raise _failure("stale_revision")
            if self.meta.number is not None:
                if (_dir_identity_fd(self.meta.number) != self.meta_identity
                        or _dir_identity_at(number, ".mobile-release") != self.meta_identity):
                    raise _failure("pending_state")
        else:
            if _directory(os.fstat(number)) != self.identity:
                raise _failure("stale_revision")
            if self.meta.number is not None:
                if (_directory(os.fstat(self.meta.number)) != self.meta_identity
                        or _directory(os.stat(".mobile-release", dir_fd=number,
                                              follow_symlinks=False)) != self.meta_identity):
                    raise _failure("pending_state")

    def claim_workspace(self, workspace: InitWorkspace) -> None:
        self.check()
        if type(workspace) is not InitWorkspace or self.workspace is not None:
            raise _failure("invalid_params")
        self.workspace = workspace

    def outcome(self, reason: str) -> InitApplyOutcome:
        if self.lease._saved_text_recovery_mode:
            from .saved_text_recovery import recovery_outcome
            return recovery_outcome(self.lease, self.workspace, reason)
        if self.lease._workflow_recovery_mode:
            from .github_workflow_recovery import recovery_outcome
            return recovery_outcome(self.lease, self.workspace, reason)
        if self.workspace is None:
            if self.lease._image_recovery_mode:
                # A failed later scope cannot erase the original inspected
                # journal/terminal facts merely because borrow never returned.
                earlier = []
                for scope in self.lease._scopes:
                    if scope is self:
                        break
                    earlier.append(scope)
                for scope in reversed(earlier):
                    if scope.workspace is not None:
                        return scope.workspace.current_outcome(reason)
                return InitApplyOutcome("not_started", "unknown", "settled",
                                        reason if reason != "none" else "filesystem_error")
            return InitApplyOutcome("not_started", "not_created", "settled", reason)
        return self.workspace.current_outcome(reason)

    def close(self) -> None:
        self.lease.guard._check_owner()
        if self.claimed:
            if not self.closed:
                raise _failure("custody_unknown", outcome=self.outcome("custody_unknown"), unknown=True)
            return
        self.claimed = True
        actions = ([self.workspace.settle_slots] if self.workspace is not None else [])
        actions += [self.meta.close, self._close_windows_project_lock, self.lock.close]
        _attempt_all(self.lease.guard, actions)
        self.closed = True


class InitRootLease:
    def __init__(self, root: Path, *, cancellation: DefaultCancellation,
                 profile: TypedEditProfile = TypedEditProfile.CONFIGURATION,
                 registered_identity: dict[str, int] | None = None,
                 image_recovery: bool = False, workflow_recovery: bool = False,
                 saved_text_recovery: bool = False, configuration_recovery: bool = False,
                 initialization_recovery: bool = False, identity_recovery: bool = False) -> None:
        if type(cancellation) is not DefaultCancellation or type(profile) is not TypedEditProfile:
            raise _failure("invalid_params")
        if type(image_recovery) is not bool or image_recovery and profile is not TypedEditProfile.METADATA_IMAGES:
            raise _failure("invalid_params")
        if (type(workflow_recovery) is not bool
                or workflow_recovery and (image_recovery or profile is not TypedEditProfile.GITHUB_WORKFLOWS)):
            raise _failure("invalid_params")
        if (type(saved_text_recovery) is not bool
                or saved_text_recovery and (image_recovery or workflow_recovery
                    or profile not in (TypedEditProfile.METADATA_TEXT, TypedEditProfile.RELEASE_VERSION))):
            raise _failure("invalid_params")
        if (type(configuration_recovery) is not bool or configuration_recovery and
                (image_recovery or workflow_recovery or saved_text_recovery
                 or profile is not TypedEditProfile.CONFIGURATION)):
            raise _failure("invalid_params")
        if (type(initialization_recovery) is not bool or initialization_recovery and
                (image_recovery or workflow_recovery or saved_text_recovery or configuration_recovery
                 or profile is not TypedEditProfile.PROJECT_INITIALIZATION)):
            raise _failure("invalid_params")
        if (type(identity_recovery) is not bool or identity_recovery and
                (image_recovery or workflow_recovery or saved_text_recovery or configuration_recovery
                 or initialization_recovery or profile is not TypedEditProfile.PROJECT_IDENTITY)):
            raise _failure("invalid_params")
        cancellation._check_owner()
        if threading.current_thread() is not threading.main_thread():
            raise _failure("invalid_params")
        if configuration_recovery or profile in (TypedEditProfile.PROJECT_IDENTITY, TypedEditProfile.PROJECT_INITIALIZATION, TypedEditProfile.GITHUB_WORKFLOWS, TypedEditProfile.METADATA_TEXT,
                       TypedEditProfile.RELEASE_VERSION, TypedEditProfile.METADATA_IMAGES):
            if (type(registered_identity) is not dict
                    or set(registered_identity) != {"device", "inode", "mode", "uid", "gid"}
                    or any(type(value) is not int for value in registered_identity.values())
                    or not 0 <= registered_identity["device"] < 2**64
                    or not 0 < registered_identity["inode"] < 2**64
                    or any(not 0 <= registered_identity[key] < 2**32 for key in ("mode", "uid", "gid"))
                    or not stat.S_ISDIR(registered_identity["mode"])):
                raise _failure("invalid_params")
            self._registered_identity = tuple(sorted(registered_identity.items()))
        else:
            if registered_identity is not None:
                raise _failure("invalid_params")
            self._registered_identity = None
        self._profile = profile
        self.root, self.guard = root, cancellation
        self.directory = _Directory(root, cancellation, edit_checkpoints=True)
        self._scopes: list[LockedInitScope] = []
        self._active: LockedInitScope | None = None
        self._revision: RootedRevision | None = None
        self._metadata_targets: MetadataTargets | None = None
        self._version_targets: VersionTargets | None = None
        self._image_targets: ImageTargets | None = None
        self._initialization_targets: Any = None
        self._initialization_recovery_mode = initialization_recovery
        self._identity_targets: Any = None
        self._identity_recovery_mode = identity_recovery
        self._image_recovery_mode = image_recovery
        self._image_recovery: Any = None
        self._configuration_recovery_mode = configuration_recovery
        self._workflow_recovery_mode = workflow_recovery or configuration_recovery or initialization_recovery or identity_recovery
        self._workflow_recovery: Any = None
        self._workflow_recovery_journal = "unknown"
        self._workflow_recovery_effect = "not_started"
        self._workflow_recovery_reason = "none"
        self._saved_text_recovery_mode = saved_text_recovery
        self._saved_text_recovery: Any = None
        self._saved_text_recovery_journal = "unknown"
        self._saved_text_recovery_effect = "not_started"
        self._saved_text_recovery_reason = "none"
        self._acquire_claimed = False
        self._acquired = False
        self._capture_claimed = False
        self._rechecks = 0
        self._failed = False
        self._close_claimed = False
        self.closed = False

    @property
    def profile(self) -> TypedEditProfile:
        return self._profile

    def acquire(self) -> None:
        self.guard._check_owner()
        if self._acquire_claimed or self._close_claimed:
            raise _failure("invalid_params")
        self._acquire_claimed = True
        if not self.guard._activated:
            raise _failure("invalid_params")
        try:
            self.guard._borrowable()
        except BaseException as error:
            raise _failure("custody_unknown", error, unknown=True) from None
        if not (sys.platform == "darwin" or sys.platform.startswith("linux")
                or (sys.platform == "win32" and os.name == "nt")):
            raise _failure("unsupported_platform")
        try:
            value = str(self.root)
            parts = self.root.parts
            valid = (type(self.root) is Path or isinstance(self.root, Path)) and self.root.is_absolute()
            if sys.platform == "win32":
                from . import _windows_ntfs_custody as win_ntfs
                try:
                    valid = (valid and len(value.encode("utf-8")) <= 4096 and len(parts) <= 128
                             and win_ntfs.validate_windows_local_path(value) == value)
                except OSError:
                    valid = False
            else:
                valid = (valid and not value.startswith("//") and len(value.encode("utf-8")) <= 4096
                         and len(parts) <= 128 and all(
                             part not in {"", ".", ".."} and len(part.encode("utf-8")) <= 255
                             and not part.endswith((" ", "."))
                             and not any(ord(c) < 32 or ord(c) == 127 or c in "\\:" for c in part)
                             for part in parts[1:]))
        except (AttributeError, UnicodeError):
            valid = False
        if not valid:
            raise _failure("invalid_params")
        self.guard.check()
        try:
            self.directory.acquire()
            self._acquired = True
            self.check()
            self.guard.check()
        except InitOperationFailure:
            raise
        except BaseException as error:
            self._failed = True
            raise _failure("cancelled" if isinstance(error, KeyboardInterrupt) else "filesystem_error",
                           error, unknown=self.guard.lifetime_ledger.fatal) from None

    def check(self) -> None:
        self.guard._check_owner()
        if not self._acquired or self._close_claimed or self._failed:
            raise _failure("custody_unknown", unknown=True)
        try:
            self.directory.check()
            if self._configuration_recovery_mode or self._profile in (TypedEditProfile.PROJECT_IDENTITY, TypedEditProfile.PROJECT_INITIALIZATION, TypedEditProfile.GITHUB_WORKFLOWS, TypedEditProfile.METADATA_TEXT,
                                TypedEditProfile.RELEASE_VERSION, TypedEditProfile.METADATA_IMAGES):
                # Rust registration carries full st_mode, not S_IMODE. Read the
                # original retained root descriptor before any target capture;
                # a new pathname observation is not registration authority.
                if sys.platform == "win32":
                    from . import _windows_ntfs_custody as win_ntfs
                    ident = win_ntfs.stat_identity_from_fd(self.directory.fd, directory=True, stable_contents=False)
                    facts = dict(device=ident[0], inode=ident[1], mode=ident[2], uid=0, gid=0)
                    if not stat.S_ISDIR(ident[2]) or tuple(sorted(facts.items())) != self._registered_identity:
                        raise _failure("stale_revision")
                else:
                    value = os.fstat(self.directory.fd)
                    facts = dict(device=value.st_dev, inode=value.st_ino, mode=value.st_mode,
                                 uid=value.st_uid, gid=value.st_gid)
                    if not stat.S_ISDIR(value.st_mode) or tuple(sorted(facts.items())) != self._registered_identity:
                        raise _failure("stale_revision")
        except KeyboardInterrupt:
            raise
        except InitOperationFailure:
            raise
        except BaseException as error:
            fatal = self.guard.lifetime_ledger.fatal
            raise _failure("custody_unknown" if fatal else "stale_revision", error, unknown=fatal) from None

    @property
    def last_outcome(self) -> InitApplyOutcome:
        if self._saved_text_recovery_mode:
            from .saved_text_recovery import recovery_outcome
            return recovery_outcome(self) if not self._scopes else self._scopes[-1].outcome("none")
        if self._workflow_recovery_mode:
            from .github_workflow_recovery import recovery_outcome
            return recovery_outcome(self) if not self._scopes else self._scopes[-1].outcome("none")
        if not self._scopes:
            return InitApplyOutcome("not_started", "not_created", "settled", "none")
        return self._scopes[-1].outcome("none")

    def bind_metadata_targets(self, workspace: InitWorkspace,
                              dependencies: tuple[ObservedFile, ...],
                              platform: object, locale: object) -> MetadataTargets:
        """Derive once from the original fixed config/ignore observations."""
        from .config_payloads import sufficient_ignore_rules
        from .metadata import check_metadata_text
        from .metadata_text import (DEPENDENCY_LIMITS, DEPENDENCY_PATHS,
                                    MetadataTextInputError, public_text_selection)
        self.check()
        scope = self._active
        if (self._profile is not TypedEditProfile.METADATA_TEXT or scope is None
                or scope.workspace is not workspace or type(workspace) is not InitWorkspace
                or workspace._typed_profile is not self._profile or self._revision is not None
                or self._metadata_targets is not None or workspace._metadata_targets is not None
                or type(dependencies) is not tuple or len(dependencies) != len(DEPENDENCY_PATHS)
                or any(type(item) is not ObservedFile or item.path != path
                       or workspace._captured.get(path) is not item
                       for item, path in zip(dependencies, DEPENDENCY_PATHS))
                or set(workspace._captured) != set(DEPENDENCY_PATHS)
                or set(workspace._raw_observations) != set(DEPENDENCY_PATHS)
                or set(workspace.parents) != {"release"}
                or set(workspace._parent_facts) != {"release"}):
            raise _failure("invalid_params")
        config, ignore = dependencies
        if config.before is None or type(config.data) is not bytes or not 0 < len(config.data) <= DEPENDENCY_LIMITS[0]:
            raise _failure("invalid_config")
        try:
            config_text = config.data.decode("utf-8")
            if any(code == "metadata.secret-pattern" for code, _ in check_metadata_text("mobile-release.json", config_text).issues):
                raise _failure("invalid_config")
            selection = public_text_selection(config_text, platform, locale)
        except UnicodeError:
            raise _failure("invalid_config") from None
        except MetadataTextInputError as error:
            raise _failure("invalid_params" if error.reason == "invalid_params" else "invalid_config") from None
        if (ignore.before is None or type(ignore.data) is not bytes
                or len(ignore.data) > DEPENDENCY_LIMITS[1]
                or not sufficient_ignore_rules(ignore.data, METADATA_IGNORE_LINES)):
            raise _failure("ignore_conflict")
        targets = object.__new__(MetadataTargets)
        for name, value in (
            ("_identity", targets), ("_lease", self), ("_capture_workspace", workspace), ("_selection", selection),
            ("_dependencies", tuple((item.path, tuple(sorted(item.before.items())), item.data) for item in dependencies)),
            ("_raw", tuple(sorted(workspace._raw_observations.items()))),
            ("_parents", tuple((path, tuple(sorted(value.items())) if value is not None else None)
                              for path, value in sorted(workspace.parents.items()))),
            ("_parent_facts", tuple(sorted(workspace._parent_facts.items()))),
        ):
            object.__setattr__(targets, name, value)
        self._metadata_targets = targets
        workspace._metadata_targets = targets
        return targets

    def bind_version_targets(self, workspace: InitWorkspace,
                             dependencies: tuple[ObservedFile, ...]) -> VersionTargets:
        """Derive once from the original fixed config/ignore observations."""
        from .config_payloads import sufficient_ignore_rules
        from .version_text import (DEPENDENCY_LIMITS, DEPENDENCY_PATHS,
                                    VersionTextInputError, public_version_selection)
        self.check()
        scope = self._active
        if (self._profile is not TypedEditProfile.RELEASE_VERSION or scope is None
                or scope.workspace is not workspace or type(workspace) is not InitWorkspace
                or workspace._typed_profile is not self._profile or self._revision is not None
                or self._version_targets is not None or workspace._version_targets is not None
                or type(dependencies) is not tuple or len(dependencies) != len(DEPENDENCY_PATHS)
                or any(type(item) is not ObservedFile or item.path != path
                       or workspace._captured.get(path) is not item
                       for item, path in zip(dependencies, DEPENDENCY_PATHS))
                or set(workspace._captured) != set(DEPENDENCY_PATHS)
                or set(workspace._raw_observations) != set(DEPENDENCY_PATHS)
                or set(workspace.parents) != {"release"}
                or set(workspace._parent_facts) != {"release"}):
            raise _failure("invalid_params")
        config, ignore = dependencies
        if config.before is None or type(config.data) is not bytes or not 0 < len(config.data) <= DEPENDENCY_LIMITS[0]:
            raise _failure("invalid_config")
        try:
            config_text = config.data.decode("utf-8")
            selection = public_version_selection(config_text)
        except UnicodeError:
            raise _failure("invalid_config") from None
        except VersionTextInputError as error:
            raise _failure("invalid_params" if error.reason == "invalid_params" else "invalid_config") from None
        if (ignore.before is None or type(ignore.data) is not bytes
                or len(ignore.data) > DEPENDENCY_LIMITS[1] or not sufficient_ignore_rules(ignore.data)):
            raise _failure("ignore_conflict")
        targets = object.__new__(VersionTargets)
        for name, value in (
            ("_identity", targets), ("_lease", self), ("_capture_workspace", workspace), ("_selection", selection),
            ("_dependencies", tuple((item.path, tuple(sorted(item.before.items())), item.data) for item in dependencies)),
            ("_raw", tuple(sorted(workspace._raw_observations.items()))),
            ("_parents", tuple((path, tuple(sorted(value.items())) if value is not None else None)
                              for path, value in sorted(workspace.parents.items()))),
            ("_parent_facts", tuple(sorted(workspace._parent_facts.items()))),
        ):
            object.__setattr__(targets, name, value)
        self._version_targets = targets
        workspace._version_targets = targets
        return targets

    def bind_image_targets(self, workspace: InitWorkspace,
                           dependencies: tuple[ObservedFile, ...], platform: object, locale: object,
                           asset_type: object, images: tuple[SelectedImage, ...],
                           protected_sources: tuple[str, ...],
                           protected_objects: tuple[tuple[int, int], ...]) -> ImageTargets:
        from .metadata_images_custody import bind_image_targets
        if self._image_recovery_mode:
            raise _failure("invalid_params")
        return bind_image_targets(self, workspace, dependencies, platform, locale,
                                  asset_type, images, protected_sources, protected_objects)

    def bind_initialization_targets(self, workspace: InitWorkspace, data: Any):
        from .initialization_targets import bind_targets
        return bind_targets(self, workspace, data)

    def bind_identity_targets(self, workspace: InitWorkspace, selection: Any, inventory: Any,
                              originals: tuple[ObservedFile, ...]):
        from .project_identity_targets import bind_targets
        return bind_targets(self, workspace, selection, inventory, originals)

    def _observation_roster(self, workspace: InitWorkspace) -> tuple[tuple[str, ...], tuple[int, ...], set[str]]:
        if self._profile is TypedEditProfile.PROJECT_IDENTITY:
            from .project_identity_targets import IdentityTargets
            targets = self._identity_targets
            if type(targets) is not IdentityTargets:
                raise _failure("invalid_params")
            targets._check_workspace(workspace)
            return targets.paths, targets.observation_limits, set(targets.directories)
        if self._profile is TypedEditProfile.PROJECT_INITIALIZATION:
            from .initialization_targets import InitializationTargets
            targets = self._initialization_targets
            if type(targets) is not InitializationTargets:
                raise _failure("invalid_params")
            targets._check_workspace(workspace)
            return targets.paths, targets.observation_limits, set(targets.directories)
        if self._profile is TypedEditProfile.METADATA_TEXT:
            targets = self._metadata_targets
            if type(targets) is not MetadataTargets:
                raise _failure("invalid_params")
            targets._check_workspace(workspace)
            return targets.observation_paths, targets.observation_limits, {"release", *targets.directories}
        if self._profile is TypedEditProfile.RELEASE_VERSION:
            targets = self._version_targets
            if type(targets) is not VersionTargets:
                raise _failure("invalid_params")
            targets._check_workspace(workspace)
            return targets.observation_paths, targets.observation_limits, {"release", *targets.directories}
        if self._profile is TypedEditProfile.METADATA_IMAGES:
            from .metadata_images_custody import ImageTargets
            targets = self._image_targets
            if type(targets) is not ImageTargets:
                raise _failure("invalid_params")
            targets._check_workspace(workspace)
            return targets.observation_paths, targets.observation_limits, {"release", *targets.directories}
        if self._profile in (TypedEditProfile.CONFIGURATION, TypedEditProfile.GITHUB_WORKFLOWS):
            return self._profile.paths, self._profile.observation_limits, set(self._profile.directories)
        raise _failure("invalid_params")

    def bind_revision(self, workspace: InitWorkspace,
                      observed: tuple[ObservedFile, ...]) -> RootedRevision:
        self.check()
        scope = self._active
        paths, _, directories = self._observation_roster(workspace)
        if (scope is None or scope.workspace is not workspace or self._revision is not None
                or workspace._typed_profile is not self._profile
                or type(observed) is not tuple or len(observed) != len(paths)
                or any(type(item) is not ObservedFile or item.path != path
                       or workspace._captured.get(path) is not item
                       for path, item in zip(paths, observed))
                or set(workspace._captured) != set(paths)
                or set(workspace.parents) != directories):
            raise _failure("invalid_params")
        revision = object.__new__(RootedRevision)
        parents = tuple((path, tuple(sorted(value.items())) if value is not None else None)
                        for path, value in sorted(workspace.parents.items()))
        files = tuple((item.path, tuple(sorted(item.before.items())) if item.before is not None else None,
                       item.data) for item in observed)
        for name, value in (
            ("_lease", self), ("_profile", self._profile), ("_token", uuid.uuid4().hex), ("_parents", parents),
            ("_parent_facts", tuple(sorted(workspace._parent_facts.items()))),
            ("_files", files), ("_raw", tuple(sorted(workspace._raw_observations.items()))),
            ("_absent", self._profile is TypedEditProfile.CONFIGURATION and workspace.parents["release"] is None),
            ("_metadata_targets", self._metadata_targets), ("_version_targets", self._version_targets),
            ("_image_targets", self._image_targets), ("_initialization_targets", self._initialization_targets),
            ("_identity_targets", self._identity_targets),
        ):
            object.__setattr__(revision, name, value)
        self._revision = revision
        return revision

    def _recheck(self, workspace: InitWorkspace, revision: RootedRevision) -> None:
        if revision._profile is not self._profile or workspace._typed_profile is not self._profile:
            raise _failure("invalid_params")
        if self._profile is TypedEditProfile.METADATA_TEXT and revision._metadata_targets is not self._metadata_targets:
            raise _failure("invalid_params")
        if self._profile is TypedEditProfile.RELEASE_VERSION and revision._version_targets is not self._version_targets:
            raise _failure("invalid_params")
        if self._profile is TypedEditProfile.METADATA_IMAGES and revision._image_targets is not self._image_targets:
            raise _failure("invalid_params")
        if self._profile is TypedEditProfile.PROJECT_INITIALIZATION and revision._initialization_targets is not self._initialization_targets:
            raise _failure("invalid_params")
        if self._profile is TypedEditProfile.PROJECT_IDENTITY and revision._identity_targets is not self._identity_targets:
            raise _failure("invalid_params")
        paths, limits, _ = self._observation_roster(workspace)
        workspace.parents = {path: dict(value) if value is not None else None
                             for path, value in revision._parents}
        try:
            if self._profile is TypedEditProfile.PROJECT_IDENTITY:
                self._identity_targets.check_inventory(workspace)
            if self._profile is TypedEditProfile.METADATA_IMAGES:
                self._image_targets.check_roster(workspace, initial=True)
            current = tuple(workspace.observe(path, limit=limit)
                            for path, limit in zip(paths, limits))
            if self._profile is TypedEditProfile.PROJECT_IDENTITY:
                self._identity_targets.check_inventory(workspace)
        except (KeyboardInterrupt, InitOperationFailure):
            raise
        except BaseException as error:
            reason = ("filesystem_error" if self._profile in (TypedEditProfile.METADATA_TEXT, TypedEditProfile.RELEASE_VERSION,
                                                             TypedEditProfile.METADATA_IMAGES)
                      and not isinstance(error, InitConflict) else "stale_revision")
            raise _failure(reason, error, unknown=self.guard.lifetime_ledger.fatal) from None
        files = tuple((item.path, tuple(sorted(item.before.items())) if item.before is not None else None,
                       item.data) for item in current)
        if (files != revision._files or tuple(sorted(workspace._raw_observations.items())) != revision._raw
                or tuple(sorted(workspace._parent_facts.items())) != revision._parent_facts):
            raise _failure("stale_revision")
        workspace._rooted_revision = revision

    @contextmanager
    def workspace_scope(self, revision: RootedRevision | None = None) -> Iterator[InitWorkspace]:
        self.check()
        if (self._active is not None or self._image_recovery_mode or self._workflow_recovery_mode
                or self._saved_text_recovery_mode):
            raise _failure("invalid_params")
        if revision is None:
            if self._capture_claimed:
                raise _failure("invalid_params")
            self._capture_claimed = True
        else:
            if (type(revision) is not RootedRevision or revision is not self._revision
                    or revision._lease is not self or revision._profile is not self._profile or self._rechecks >= 2):
                raise _failure("invalid_params")
            self._rechecks += 1
        owner = LockedInitScope(self)
        self._scopes.append(owner)
        self._active = owner
        cleanup = CleanupScope(self.guard, owner.close, owns_cancellation=False, first_primary=True)
        try:
            try:
                with cleanup:
                    owner.acquire()
                    workspace = InitWorkspace.borrowed(owner)
                    if revision is not None:
                        self._recheck(workspace, revision)
                    yield workspace
                    owner.check()
                    self.guard.check()
            finally:
                cleanup.__exit__(*sys.exc_info())
        except BaseException as error:
            self._failed = True
            if type(error) is InitOperationFailure:
                outcome = error.outcome
            else:
                reason = ("cancelled" if isinstance(error, KeyboardInterrupt) else
                          "stale_revision" if self._profile in (TypedEditProfile.METADATA_TEXT, TypedEditProfile.RELEASE_VERSION,
                                                               TypedEditProfile.METADATA_IMAGES)
                          and isinstance(error, InitConflict) else "filesystem_error")
                outcome = owner.outcome(reason)
            unknown = self.guard.lifetime_ledger.fatal or not owner.closed
            if unknown:
                outcome = InitApplyOutcome(outcome.effect, outcome.journal, "unknown",
                                           outcome.reason if outcome.reason != "none" else "custody_unknown")
            raise InitOperationFailure(outcome, error) from None
        finally:
            self._active = None

    @contextmanager
    def workflow_recovery_scope(self, revision: Any = None) -> Iterator[InitWorkspace]:
        """Same original custody, disjoint current-inspection recovery intent."""
        from .github_workflow_recovery import WorkflowRecoveryRevision
        self.check()
        selected = (TypedEditProfile.PROJECT_IDENTITY if self._identity_recovery_mode else
                    TypedEditProfile.PROJECT_INITIALIZATION if self._initialization_recovery_mode else
                    TypedEditProfile.CONFIGURATION if self._configuration_recovery_mode
                    else TypedEditProfile.GITHUB_WORKFLOWS)
        if (not self._workflow_recovery_mode or self._profile is not selected
                or self._image_recovery_mode or self._saved_text_recovery_mode
                or self._active is not None or self._revision is not None):
            raise _failure("invalid_params")
        if revision is None:
            if self._capture_claimed or self._workflow_recovery is not None:
                raise _failure("invalid_params")
            self._capture_claimed = True
        else:
            if (type(revision) is not WorkflowRecoveryRevision or revision is not self._workflow_recovery
                    or getattr(revision, "_identity", None) is not revision
                    or getattr(revision, "_lease", None) is not self
                    or getattr(revision, "_profile", None) is not selected or self._rechecks >= 2):
                raise _failure("invalid_params")
            self._rechecks += 1
        owner = LockedInitScope(self)
        self._scopes.append(owner)
        self._active = owner
        cleanup = CleanupScope(self.guard, owner.close, owns_cancellation=False, first_primary=True)
        try:
            try:
                with cleanup:
                    owner.acquire()
                    workspace = InitWorkspace.borrowed_workflow_recovery(owner)
                    if revision is not None:
                        revision.recheck(workspace)
                    yield workspace
                    owner.check()
                    self.guard.check()
            finally:
                cleanup.__exit__(*sys.exc_info())
        except BaseException as error:
            self._failed = True
            if type(error) is InitOperationFailure:
                outcome = error.outcome
            else:
                reason = ("cancelled" if isinstance(error, KeyboardInterrupt) else
                          "stale_revision" if isinstance(error, InitConflict) else "filesystem_error")
                outcome = owner.outcome(reason)
            if self.guard.lifetime_ledger.fatal or not owner.closed:
                outcome = InitApplyOutcome(outcome.effect, outcome.journal, "unknown",
                                           outcome.reason if outcome.reason != "none" else "custody_unknown")
            raise InitOperationFailure(outcome, error) from None
        finally:
            self._active = None

    @contextmanager
    def image_recovery_scope(self, revision: Any = None) -> Iterator[InitWorkspace]:
        """A new inspected restoration, never adoption of an import revision.

        This is the same original lock/descriptor/cancellation path, with two
        explicit one-use rechecks and a disjoint immutable capability type.
        """
        from .metadata_images_recovery import ImageRecoveryRevision
        self.check()
        if (not self._image_recovery_mode or self._profile is not TypedEditProfile.METADATA_IMAGES
                or self._active is not None or self._revision is not None):
            raise _failure("invalid_params")
        if revision is None:
            if self._capture_claimed or self._image_recovery is not None:
                raise _failure("invalid_params")
            self._capture_claimed = True
        else:
            if (type(revision) is not ImageRecoveryRevision or revision is not self._image_recovery
                    or getattr(revision, "_identity", None) is not revision
                    or getattr(revision, "_lease", None) is not self or self._rechecks >= 2):
                raise _failure("invalid_params")
            self._rechecks += 1
        owner = LockedInitScope(self)
        self._scopes.append(owner)
        self._active = owner
        cleanup = CleanupScope(self.guard, owner.close, owns_cancellation=False, first_primary=True)
        try:
            try:
                with cleanup:
                    owner.acquire()
                    workspace = InitWorkspace.borrowed(owner)
                    if revision is not None:
                        revision.recheck(workspace)
                    yield workspace
                    owner.check()
                    self.guard.check()
            finally:
                cleanup.__exit__(*sys.exc_info())
        except BaseException as error:
            self._failed = True
            if type(error) is InitOperationFailure:
                outcome = error.outcome
            else:
                reason = ("cancelled" if isinstance(error, KeyboardInterrupt) else
                          "stale_revision" if isinstance(error, InitConflict) else "filesystem_error")
                outcome = owner.outcome(reason)
            if self.guard.lifetime_ledger.fatal or not owner.closed:
                outcome = InitApplyOutcome(outcome.effect, outcome.journal, "unknown",
                                           outcome.reason if outcome.reason != "none" else "custody_unknown")
            raise InitOperationFailure(outcome, error) from None
        finally:
            self._active = None


    @contextmanager
    def saved_text_recovery_scope(self, revision: Any = None) -> Iterator[InitWorkspace]:
        """A closed text/version restoration, never a recreated writer revision.

        This is the same original lock/descriptor/cancellation path, with two
        explicit one-use rechecks and a disjoint immutable capability type.
        """
        from .saved_text_recovery import SavedTextRecoveryRevision
        self.check()
        if (not self._saved_text_recovery_mode or self._profile not in (TypedEditProfile.METADATA_TEXT, TypedEditProfile.RELEASE_VERSION)
                or self._active is not None or self._revision is not None):
            raise _failure("invalid_params")
        if revision is None:
            if self._capture_claimed or self._saved_text_recovery is not None:
                raise _failure("invalid_params")
            self._capture_claimed = True
        else:
            if (type(revision) is not SavedTextRecoveryRevision or revision is not self._saved_text_recovery
                    or getattr(revision, "_identity", None) is not revision
                    or getattr(revision, "_lease", None) is not self or self._rechecks >= 2):
                raise _failure("invalid_params")
            self._rechecks += 1
        owner = LockedInitScope(self)
        self._scopes.append(owner)
        self._active = owner
        cleanup = CleanupScope(self.guard, owner.close, owns_cancellation=False, first_primary=True)
        try:
            try:
                with cleanup:
                    owner.acquire()
                    workspace = InitWorkspace.borrowed(owner)
                    if revision is not None:
                        revision.recheck(workspace)
                    yield workspace
                    owner.check()
                    self.guard.check()
            finally:
                cleanup.__exit__(*sys.exc_info())
        except BaseException as error:
            self._failed = True
            if type(error) is InitOperationFailure:
                outcome = error.outcome
            else:
                reason = ("cancelled" if isinstance(error, KeyboardInterrupt) else
                          "stale_revision" if isinstance(error, InitConflict) else "filesystem_error")
                outcome = owner.outcome(reason)
            if self.guard.lifetime_ledger.fatal or not owner.closed:
                outcome = InitApplyOutcome(outcome.effect, outcome.journal, "unknown",
                                           outcome.reason if outcome.reason != "none" else "custody_unknown")
            raise InitOperationFailure(outcome, error) from None
        finally:
            self._active = None

    def close(self) -> None:
        self.guard._check_owner()
        if self._close_claimed:
            if not self.closed:
                raise _failure("custody_unknown", outcome=self.last_outcome, unknown=True)
            return
        self._close_claimed = True
        try:
            _attempt_all(self.guard, [scope.close for scope in reversed(self._scopes)] + [self.directory.close])
        except BaseException as error:
            raise _failure("custody_unknown", error, outcome=self.last_outcome, unknown=True) from None
        self.closed = True
