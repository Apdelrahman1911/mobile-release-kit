from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import unicodedata
import zipfile
import zlib
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from sys import exc_info
from typing import TYPE_CHECKING, Any

from .config import ReleaseConfig, ReleaseVersion
from .cancellation import CleanupScope, DefaultCancellation, OwnedTemporaryDirectory, cancellation_owner
from .build_inputs import _consumer_idle
from .credentials import artifact_validation_environment
from .discovery import discover_project, selected_ios_container, selected_ios_scheme
from .owned_process import ProcessCleanupError, ProcessError, fatal_lifetime_error, run_owned
from ._lifetime_evidence import ProfileCallEvidence
from ._profile_callers import consume_profile_evidence, fatal_cancellation_error, first_primary_context
from .errors import ValidationError
from .inspection import InspectionDeadline
from .reporting import FAILING_STATUSES, Finding, Status
from .toolchain_policy import xcode_host_guidance
from .tooling import private_build_directory

if TYPE_CHECKING:
    from .local_signing import SigningSession
    from .ios_archive_operation import IOSArchiveOperation

MAX_ENTRY_SIZE = 1024 * 1024 * 1024
MAX_TOTAL_SIZE = 4 * 1024 * 1024 * 1024
ALLOWED_ARTIFACT_NAMES = {"ios-ipa", "ios-archive", "ios-dsyms"}
NESTED_CODE_SUFFIXES = {
    ".appex",
    ".app",
    ".dylib",
    ".framework",
    ".xpc",
}
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}
MAX_NESTED_CODE_ITEMS = 512
PROFILE_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)
MAX_GENERATED_FILES = 100_000
MAX_GENERATED_BYTES = 8 * 1024 * 1024 * 1024
NATIVE_OUTPUT_LIMIT = 8 * 1024 * 1024
# Keep uncertain paths/owners observable; no GC or later call retries removal.
_RETAINED_NATIVE_SCRATCH: list[tuple[OwnedTemporaryDirectory, DefaultCancellation, dict[str, bool]]] = []


@dataclass(frozen=True)
class SigningValidityInterval:
    """Private result of current signing validation, never independent authority.

    This is the intersection of the actual leaf certificates and embedded
    provisioning profiles that were checked. It permits a cheap recheck after
    the last Store read, not choosing an old date for a new upload.
    """

    lower_bound: datetime
    upper_bound: datetime

    def __post_init__(self) -> None:
        for value in (self.lower_bound, self.upper_bound):
            if not isinstance(value, datetime) or value.tzinfo != timezone.utc:
                raise ValidationError("signing validity bounds must be UTC datetimes")
        if self.lower_bound >= self.upper_bound:
            raise ValidationError("signing validity interval is empty or reversed")

    def require_current(self) -> None:
        if not self.lower_bound <= _utc_now() < self.upper_bound:
            raise ValidationError(
                "IPA signing certificate or provisioning profile is not currently valid; "
                "do not re-sign or rebuild this candidate to retry its original intent"
            )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class ArtifactIPAObservation:
    """Actual IPA observations; never saved policy, provenance or release authority."""

    structure_ok: bool
    bundle_id: str
    version_name: str
    version_build: str
    signer_sha256: str | None
    team_id: str | None
    signature_ok: bool | None
    profile_ok: bool | None
    current_validity_ok: bool | None
    signature_reason: str
    profile_reason: str
    current_validity_reason: str


class _ArtifactIPARejection(ValidationError):
    """Only an explicit, settled signing/profile observation rejection."""

    def __init__(self, kind: str, message: str) -> None:
        if kind not in {"signature", "profile"}:
            raise ValueError("invalid IPA observation rejection kind")
        self.kind = kind
        super().__init__(message)


class _ArtifactIPASigning:
    """Borrowed actual operation plus scalar observations, not another owner."""

    def __init__(self, operation, cancellation) -> None:
        self.operation, self.cancellation = operation, cancellation
        self.check()
        self.root, self.application = operation._ipa_layout
        from .ios_artifacts import _Application
        if (type(self.application) is not _Application or not isinstance(self.root, Path)
                or type(self.application.all_inventory) is not dict):
            raise ValidationError("artifact IPA layout is not the original admitted application")
        self.inventory = self.application.all_inventory
        self.lower: datetime | None = None
        self.upper: datetime | None = None
        self.interval_count = 0
        self.validity_failed = False
        self.profile_failed = False
        self.profile_unavailable = False

    def check(self) -> None:
        if type(self) is not _ArtifactIPASigning:
            raise ValidationError("IPA observation is not the closed borrowed context")
        operation = self.operation
        if _artifact_operation(operation.inspection_deadline) is not operation:
            raise ValidationError("artifact IPA operation/deadline binding changed")
        operation.require(operation.inputs.config, self.cancellation)
        operation.inspection_checkpoint()
        if hasattr(self, "root") and (operation._ipa_layout[0] != self.root
                or operation._ipa_layout[1] is not self.application):
            raise ValidationError("artifact IPA layout changed during observation")

    def rejection(self, kind: str, message: str) -> _ArtifactIPARejection:
        self.check()
        error = _ArtifactIPARejection(kind, message)
        self.operation.data_refusal(error)
        return error

    def pure(self, kind: str, function, *args, **kwargs):
        # This wrapper is used ONLY around the named pure parsers/policy checks.
        # Native calls, file reads, and arbitrary provider exceptions never enter it.
        self.check()
        try:
            result = function(*args, **kwargs)
        except ValidationError as error:
            if type(error) is not ValidationError:
                raise
            self.operation.data_refusal(error)
            raise self.rejection(kind, "IPA signing/profile content was rejected") from error
        self.check()
        return result

    def interval(self, function, *args) -> SigningValidityInterval | None:
        self.check()
        self.interval_count += 1
        try:
            interval = function(*args)
        except ValidationError as error:
            if type(error) is not ValidationError:
                raise
            self.operation.data_refusal(error)
            self.validity_failed = True
            return None
        # Scalar intersection: no second retained per-object/slice table.
        self.lower = interval.lower_bound if self.lower is None else max(self.lower, interval.lower_bound)
        self.upper = interval.upper_bound if self.upper is None else min(self.upper, interval.upper_bound)
        if not interval.lower_bound <= _utc_now() < interval.upper_bound:
            self.validity_failed = True
        return interval

    def relative(self, path: Path) -> str:
        self.check()
        try:
            name = path.relative_to(self.root).as_posix()
        except ValueError as error:
            raise ValidationError("IPA native object is outside the admitted application") from error
        name = "" if name == "." else name
        if name and name not in self.inventory:
            raise ValidationError("IPA native object is not in the admitted inventory")
        return name

    def executable(self, path: Path) -> Path | None:
        name = self.relative(path)
        if name and self.inventory[name] is not None:
            return path
        info_name = (name + "/" if name else "") + "Info.plist"
        info = self.application.plists.get(info_name)
        required = path.suffix.lower() in {".app", ".appex", ".framework", ".xpc"}
        if info is None and not required:
            return None
        if type(info) is not tuple or len(info) != 2 or info[0] != "dict":
            raise ValidationError("admitted signed bundle has no typed Info.plist")
        executable = dict(info[1]).get("CFBundleExecutable")
        if executable is None and not required:
            return None
        if (type(executable) is not tuple or len(executable) != 2 or executable[0] != "str"
                or not executable[1] or executable[1] in {".", ".."}
                or any(c in executable[1] for c in "/\\:")):
            raise ValidationError("admitted signed executable binding is invalid")
        result = path / executable[1]
        if self.relative(result) not in self.application.binaries:
            raise ValidationError("admitted executable has no original Mach-O slices")
        return result

    def architectures(self, path: Path) -> tuple[str | None, ...]:
        executable = self.executable(path)
        if executable is None:
            return (None,)
        slices = self.application.binaries.get(self.relative(executable))
        if not slices:
            raise ValidationError("admitted code object has no original Mach-O slices")
        return tuple(f"{item.cpu},{item.subtype}" for item in slices)


def _ipa_observation_options(observation: _ArtifactIPASigning | None) -> dict:
    # Do not alter ordinary callers' kwargs/mocks/default behavior.
    return {} if observation is None else {"_observation": observation}


def _ipa_native_tools(deadline, *names: str) -> bool:
    current = _current_ipa(deadline)
    if current is not None:
        current.post()
        return all(name in current.tools for name in names)
    operation = _artifact_operation(deadline)
    if operation is not None:
        operation.inspection_checkpoint()
        return all(_artifact_tool(name, deadline) is not None for name in names)
    return sys.platform == "darwin" and all(shutil.which(name) for name in names)


def _ipa_rejection(kind: str, message: str, observation: _ArtifactIPASigning | None) -> ValidationError:
    return ValidationError(message) if observation is None else observation.rejection(kind, message)


def _profile_validity_bounds(profile: dict[str, Any]) -> SigningValidityInterval:
    creation = profile.get("CreationDate")
    expiration = profile.get("ExpirationDate")
    if not isinstance(creation, datetime) or not isinstance(expiration, datetime):
        raise ValidationError("profile lacks valid CreationDate/ExpirationDate bounds")
    return SigningValidityInterval(_utc_datetime(creation), _utc_datetime(expiration))


def _certificate_validity_bounds(before: list[str], after: list[str]) -> SigningValidityInterval:
    if len(before) != 1 or len(after) != 1:
        raise ValidationError("signing certificate output lacks unique validity bounds")
    return SigningValidityInterval(_openssl_certificate_date(before[0]), _openssl_certificate_date(after[0]))


def _ipa_profile_policy(profile: dict[str, Any], bundle_id: str, team_id: str) -> None:
    # Shared with the existing saved-release validator. The caller decides
    # whether bundle/team are configured expectations or observed internal facts.
    entitlements = profile.get("Entitlements", {})
    if not isinstance(entitlements, dict):
        raise ValidationError("profile entitlements have an invalid structure")
    app_identifier = entitlements.get("application-identifier")
    teams = profile.get("TeamIdentifier", [])
    if app_identifier != f"{team_id}.{bundle_id}":
        raise ValidationError("profile application-identifier does not match team and bundle")
    if type(teams) is not list or teams != [team_id]:
        raise ValidationError("profile TeamIdentifier does not match configuration")
    if entitlements.get("get-task-allow") is not False:
        raise ValidationError("profile permits debugger attachment")
    if entitlements.get("beta-reports-active") is not True:
        raise ValidationError("profile is not enabled for App Store/TestFlight distribution")
    if profile.get("ProvisionedDevices") or profile.get("ProvisionsAllDevices"):
        raise ValidationError("profile is not an App Store distribution profile")


def _ipa_signed_entitlements_match(entitlements: dict[str, Any], bundle_id: str, team_id: str) -> bool:
    return not (
        entitlements.get("application-identifier") != f"{team_id}.{bundle_id}"
        or entitlements.get("com.apple.developer.team-identifier") != team_id
        or ("get-task-allow" in entitlements and entitlements["get-task-allow"] is not False)
    )


def _codesign_team(code_path: Path, *, deadline, cancellation=None,
                   _observation: _ArtifactIPASigning | None = None) -> str:
    teams = []
    architectures = (_code_architectures(code_path, deadline=deadline) if _observation is None
                     else _observation.architectures(code_path))
    for architecture in architectures:
        details = _run_native(
            ["codesign", "-d", *_architecture_options(architecture), "--verbose=4", str(code_path)],
            deadline=deadline, cancellation=cancellation, text=True, timeout=30,
        )
        if details.returncode:
            raise _ipa_rejection("signature", "codesign could not inspect a nested code architecture", _observation)
        matches = re.findall(r"(?m)^TeamIdentifier=(.*)$", details.stderr + details.stdout)
        if len(matches) != 1 or not re.fullmatch(r"[A-Z0-9]{10}", matches[0]):
            raise _ipa_rejection("signature", "nested code architecture lacks a unique valid TeamIdentifier", _observation)
        teams.append(matches[0])
    if len(set(teams)) != 1:
        raise _ipa_rejection("signature", "nested code architectures do not share one TeamIdentifier", _observation)
    return teams[0]


def inspect_artifact_ipa(operation, *, cancellation) -> ArtifactIPAObservation:
    """Observe the actual private IPA layout, never substitute it for saved policy."""
    from .ios_entitlements import validate_profile_entitlements

    observation = _ArtifactIPASigning(operation, cancellation)
    deadline = operation.inspection_deadline
    app_path, application = operation._ipa_layout
    info = dict(application.plists["Info.plist"][1])
    # These strings were structurally admitted by the SAME layout parser.
    bundle = info["CFBundleIdentifier"][1]
    version = info["CFBundleShortVersionString"][1]
    build = info["CFBundleVersion"][1]
    signer = team = None
    signature_ok = profile_ok = current_ok = None
    signature_reason = profile_reason = current_reason = "prerequisite-not-run"
    signing_tools = _ipa_native_tools(deadline, "codesign", "openssl")
    profile_tools = _ipa_native_tools(deadline, "security", "openssl", "codesign")
    if not signing_tools:
        signature_reason = "tools-unavailable"
    if not profile_tools:
        profile_reason = "tools-unavailable"
    # Every child/scratch is the existing owner. An unsettled child or scratch
    # bypasses all DATA catches and prevents publication of this return value.
    if signing_tools:
        with _native_scratch(prefix="mobile-release-ipa-observation-", cancellation=cancellation) as (temporary, guard):
            if guard is not cancellation:
                raise ValidationError("IPA observation scratch changed its original cancellation owner")
            try:
                signer = _codesign_fingerprint(app_path, temporary, deadline=deadline,
                    cancellation=cancellation, _observation=observation)
                if signer is None:
                    raise ValidationError("admitted IPA signing tools unexpectedly became unavailable")
                team = _codesign_team(app_path, deadline=deadline, cancellation=cancellation,
                                      _observation=observation)
                nested = _nested_codesign_identities(app_path, temporary, deadline=deadline,
                    cancellation=cancellation, _observation=observation)
                if nested is None:
                    raise ValidationError("admitted nested signing tools unexpectedly became unavailable")
                for _, nested_team, nested_signer in nested:
                    if nested_team != team or nested_signer != signer:
                        raise observation.rejection("signature", "nested code signer/team differs from the application")
                signature_ok, signature_reason = True, "none"
            except _ArtifactIPARejection as error:
                if error.kind != "signature":
                    raise
                operation.data_refusal(error)
                signature_ok, signature_reason = False, "signature-invalid"
            if profile_tools and signature_ok is True:
                try:
                    if observation.inventory.get("embedded.mobileprovision") is None:
                        raise observation.rejection("profile", "application embedded profile is absent")
                    profile = _profile_details(app_path / "embedded.mobileprovision", deadline=deadline,
                                               cancellation=cancellation)
                    if profile is None:
                        raise ValidationError("admitted profile tools unexpectedly became unavailable")
                    observation.pure("profile", _ipa_profile_policy, profile, bundle, team)
                    observation.interval(_profile_validity_bounds, profile)
                    authorized = observation.pure("profile", _profile_certificate_fingerprints, profile)
                    entitlements = _codesign_entitlements(app_path, deadline=deadline,
                        cancellation=cancellation, _observation=observation)
                    if entitlements is None:
                        raise ValidationError("admitted entitlement tools unexpectedly became unavailable")
                    if signer not in authorized or not _ipa_signed_entitlements_match(entitlements, bundle, team):
                        raise observation.rejection("profile", "profile/entitlements do not authorize the actual application signer")
                    observation.pure("profile", validate_profile_entitlements, entitlements,
                                     profile.get("Entitlements", {}), deadline=deadline)
                    if observation.profile_failed:
                        raise observation.rejection("profile", "nested profile/entitlement observation failed")
                    if observation.profile_unavailable:
                        profile_ok, profile_reason = None, "tools-unavailable"
                    else:
                        profile_ok, profile_reason = True, "none"
                except _ArtifactIPARejection as error:
                    if error.kind != "profile":
                        raise
                    operation.data_refusal(error)
                    profile_ok, profile_reason = False, "profile-invalid"
    observation.check()
    if signature_ok is True and profile_ok is True:
        if observation.interval_count < 2:
            raise ValidationError("IPA observation lacks actual profile/certificate date evidence")
        current_ok = (not observation.validity_failed and observation.lower is not None
                      and observation.upper is not None
                      and observation.lower <= _utc_now() < observation.upper)
        current_reason = "none" if current_ok else "signing-time-invalid"
    elif not signing_tools or not profile_tools:
        current_reason = "tools-unavailable"
    # Service still owns snapshot originals, final control POST and terminal
    # joins. This local result alone is not a current saved-command result.
    operation.snapshot.assert_unchanged()
    observation.check()
    return ArtifactIPAObservation(True, bundle, version, build, signer, team,
        signature_ok, profile_ok, current_ok, signature_reason, profile_reason, current_reason)


def _profile_validity(profile: dict[str, Any], *,
                      _observation: _ArtifactIPASigning | None = None) -> SigningValidityInterval | None:
    if _observation is not None:
        return _observation.interval(_profile_validity_bounds, profile)
    interval = _profile_validity_bounds(profile)
    interval.require_current()
    return interval


def validate_preparation_signing_time(
    interval: SigningValidityInterval, server_observed_at: str
) -> None:
    """Bind freshly validated dates to the preparer's real ASC observation.

    The original attested preparer authenticates this observation. This helper
    does not turn an HTTP Date header or an arbitrary old time into permission
    to upload and is never a historical codesign verifier.
    """

    if not isinstance(server_observed_at, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", server_observed_at
    ):
        raise ValidationError("preparation observation must be second-precision UTC RFC3339")
    try:
        observed = datetime.fromisoformat(server_observed_at.removesuffix("Z") + "+00:00")
    except ValueError as error:
        raise ValidationError("preparation observation must be a real UTC timestamp") from error
    if not interval.lower_bound <= observed < interval.upper_bound:
        raise ValidationError("preparation observation is outside the validated signing interval")


def _artifact_operation(deadline):
    # Lazy import only; actual authority is the closed original/deadline check
    # in operation_for, never the class name or a supplied expiry value.
    if type(deadline).__name__ != "_ArtifactInspectionDeadline":
        return None
    from .desktop_artifact_inspection import operation_for
    return operation_for(deadline)


def _current_ipa(deadline):
    if type(deadline).__name__ != '_CurrentIPADeadline':
        return None
    from .ios_current_tools_macos import operation_for
    return operation_for(deadline)


def _artifact_tool(name: str, deadline) -> str | None:
    operation = _artifact_operation(deadline)
    if operation is None:
        return None
    operation.inspection_checkpoint()
    if operation.request.native["tools"]["ios"] is None:
        if operation.ios_tools is not None:
            raise ValidationError("unrequested artifact system-tool original")
        return None
    if operation.ios_tools is None:
        raise ValidationError("requested artifact system tools were not admitted")
    return operation.ios_tools.program(name)


def _validation_environment() -> dict[str, str]:
    return artifact_validation_environment(os.environ)


def _run_native(
    argv: list[str], *, timeout: int, text: bool = False,
    deadline: InspectionDeadline | None = None, cancellation: DefaultCancellation | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    # Never start another child after the shared inspection budget expires.
    # Already-running tools keep their explicit owned timeout, not a new
    # inspection clock. This is cooperative bounding, not syscall preemption.
    if deadline is not None:
        deadline.check()
    current = _current_ipa(deadline)
    if current is not None:
        return current.native_call(argv, timeout=timeout, text=text, cancellation=cancellation)
    operation = _artifact_operation(deadline)
    if operation is not None:
        return operation.ios_native_call(argv, timeout=timeout, text=text, cancellation=cancellation)
    result = run_owned(argv, environ=_validation_environment(), capture=True, text=text,
                       timeout=timeout, output_limit=NATIVE_OUTPUT_LIMIT, cancellation=cancellation)
    if deadline is not None:
        deadline.check()
    return result


@contextmanager
def _native_scratch(*, prefix: str, directory: Path | None = None,
                    cancellation: DefaultCancellation | None = None):
    """Private IPA inputs survive until their original consumers are settled."""
    guard, owns = cancellation_owner(
        cancellation, ProcessCleanupError, "IPA native workspace cleanup is unconfirmed",
    )
    source = guard._artifact_inspection_source
    operation = None if source is None else source.require_operation()
    current = getattr(guard, '_current_ipa_tools', None)
    if current is not None:
        from .ios_current_tools_macos import CurrentIPATools
        if type(current) is not CurrentIPATools or operation is not None:
            raise ValidationError('current IPA cannot borrow another scratch owner')
        current.origin(); operation = current
    if operation is not None:
        if owns:
            raise ValidationError("artifact scratch must borrow the original cancellation owner")
        directory = operation.scratch_parent(prefix, directory)
    temporary = OwnedTemporaryDirectory(prefix=prefix, dir=directory)
    temporary.finalizer.detach()  # Before acquisition, including failed handoff.
    state = {"attempted": False, "acquired": False, "removed": False}
    record = (temporary, guard, state)
    _RETAINED_NATIVE_SCRATCH.append(record)

    def cleanup() -> None:
        if not state["attempted"]:
            if operation is not None and operation.has_scratch(record):
                state["removed"] = True  # Known no acquisition, not a recursive-removal claim.
                operation.scratch_removed(record)
            _RETAINED_NATIVE_SCRATCH.remove(record)
            return
        earlier = fatal_lifetime_error(scope._first_error, "IPA native consumer is uncontained")
        idle = _consumer_idle(guard)
        facts = guard.lifetime_ledger.verdict()
        # A settled consumer does not discharge an inner workspace's uncertain
        # cleanup. Preserve the parent too, including when the exact original
        # interruption carries no exception link to that inner cleanup failure.
        if earlier is not None or guard.lifetime_ledger.fatal or not idle:
            raise ProcessCleanupError(
                "IPA native consumer or workspace cleanup is unconfirmed; preserving workspace",
                dispatched=(facts.profile_dispatched is not False or facts.command_dispatched is not False
                            or earlier is not None and earlier.dispatched),
                contained=idle and (earlier is None or earlier.contained),
            )
        # A missing name/root is not evidence that an originally acquired tree
        # was removed. Never let the generic owner's absent-path no-op discharge
        # ambiguous acquisition or a renamed input namespace.
        name = temporary.name
        os.lstat(name)
        identity = temporary.state["identity"]
        if operation is not None:
            operation.scratch_before_cleanup(record)
        temporary.cleanup()  # Original PID, UID/mode and root-inode checks.
        try:
            os.lstat(name)
        except FileNotFoundError:
            state["removed"] = True
        else:
            raise ProcessCleanupError("IPA native workspace remains after cleanup")
        if not state["acquired"] or identity is None:
            raise ProcessCleanupError("IPA native workspace acquisition was not confirmed")
        if operation is not None:
            operation.scratch_removed(record)
        _RETAINED_NATIVE_SCRATCH.remove(record)

    scope = CleanupScope(guard, cleanup, owns_cancellation=owns,
                         fork_cleanup=temporary.after_fork_child, first_primary=True)
    try:
        try:
            with scope:
                if operation is not None:
                    operation.register_scratch(record)
                if owns:
                    guard.install()
                    guard.activate()
                with guard.deferred():
                    state["attempted"] = True
                    temporary.acquire()
                    state["acquired"] = True
                    if operation is not None:
                        operation.scratch_acquired(record)
                yield Path(temporary.name), guard
        finally:
            scope.__exit__(*exc_info())
        guard.check()
    except BaseException as primary:
        fatal = fatal_cancellation_error(
            primary, guard, "IPA native workspace cleanup is unconfirmed; end this process before retrying",
        )
        if fatal is not None:
            raise fatal from None
        raise


def _validated_ipa_entries(path: Path, *, deadline: InspectionDeadline,
                           resources: ExitStack) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]:
    from .ios_artifacts import _zip_directory_bound

    deadline.check()
    if path.is_symlink() or not path.is_file():
        raise ValidationError(f"IPA must be a regular non-symlink file: {path}")
    try:
        current = _current_ipa(deadline)
        if current is not None:
            if current.policy_source is None or path != current.snapshot.paths['ios-ipa']:
                raise ValidationError('current IPA requires its held prequoted ZIP source')
            # The protected current-signing owner preflights this exact stream.
            source = current.policy_source
        else:
            def open_original(name, flags):
                return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

            source = resources.enter_context(open(path, "rb", opener=open_original))
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValidationError("IPA must be a regular file")
            _zip_directory_bound(path, deadline=deadline, held_source=source)
        archive = resources.enter_context(zipfile.ZipFile(source))
    except (zipfile.BadZipFile, UnicodeDecodeError) as error:
        raise ValidationError("IPA is not a valid ZIP archive") from error
    except OSError as error:
        raise ValidationError("IPA could not be read") from error
    entries = archive.infolist()
    if len(entries) > 100_000:
        raise ValidationError("IPA contains an unreasonable number of ZIP entries")
    seen: set[str] = set()
    portable_seen: set[str] = set()
    total = 0
    for entry in entries:
        deadline.check()
        raw_name = entry.filename
        portable_name = unicodedata.normalize("NFC", raw_name).casefold().rstrip("/")
        pure = PurePosixPath(raw_name)
        parts = raw_name.split("/")
        path_parts = parts[:-1] if raw_name.endswith("/") else parts
        mode = (entry.external_attr >> 16) & 0o170000
        if (
            not raw_name
            or entry.orig_filename != raw_name
            or raw_name.startswith("/")
            or "\\" in raw_name
            or pure.is_absolute()
            or any(part in {"", ".", ".."} for part in path_parts)
            or (mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)))
            or entry.flag_bits & 0x1
            or entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
            or any(ord(character) < 32 or ord(character) == 127 for character in raw_name)
        ):
            raise ValidationError(f"unsafe IPA entry path: {entry.filename}")
        if entry.filename in seen:
            raise ValidationError(f"duplicate IPA entry: {entry.filename}")
        seen.add(entry.filename)
        if portable_name in portable_seen:
            raise ValidationError(
                f"IPA has a case/Unicode-normalizing path collision: {entry.filename}"
            )
        portable_seen.add(portable_name)
        if entry.file_size > MAX_ENTRY_SIZE:
            raise ValidationError(f"oversized IPA entry: {entry.filename}")
        total += entry.file_size
        if total > MAX_TOTAL_SIZE:
            raise ValidationError("IPA uncompressed content exceeds safety limit")
    try:
        corrupt_member = archive.testzip()
    except (EOFError, zlib.error) as error:
        raise ValidationError("IPA contains a corrupt entry") from error
    if corrupt_member is not None:
        raise ValidationError("IPA contains a corrupt entry")
    deadline.check()
    return archive, entries


def validate_ipa_structure(path: Path, *, cancellation: DefaultCancellation | None = None) -> None:
    """Check archive layout and member integrity without revalidating signing policy."""
    with first_primary_context(ExitStack(), cancellation=cancellation) as resources:
        _validated_ipa_entries(path, deadline=InspectionDeadline(), resources=resources)


def _profile_details(path: Path, *, deadline: InspectionDeadline | None = None, cancellation=None) -> dict[str, Any] | None:
    if sys.platform != "darwin":
        return None
    from .ios_profiles import load_authenticated_profile

    operation = _artifact_operation(deadline)
    if operation is not None:
        operation.require(operation.inputs.config, cancellation)
        operation.profile_preflight()  # Before even the evidence constructor can bind an original.
    current = _current_ipa(deadline)
    if current is not None: current.post()
    evidence = ProfileCallEvidence(operation="load")
    primary = None
    try:
        profile = load_authenticated_profile(path, deadline=deadline, cancellation=cancellation, _evidence=evidence)
    except BaseException as error:
        primary = error
    consume_profile_evidence(evidence, primary=primary,
                             message="embedded profile lifetime is unconfirmed; end this invocation")
    if current is not None: current.post()
    if operation is not None:
        operation.ios_tools.check()
        operation.inspection_checkpoint()
    if primary is not None:
        if operation is not None and type(primary) is ValidationError:
            # Only an exact content/authentication rejection after the SAME
            # original profile evidence and every source POST/close settled.
            # ProcessError, capture uncertainty and original IO faults are not
            # signing observations and cannot be downgraded here.
            operation.data_refusal(primary)
            raise _ArtifactIPARejection("profile", "embedded profile authentication was rejected") from primary
        raise primary
    return profile


def _code_executable(code_path: Path, *, deadline: InspectionDeadline) -> Path | None:
    """Identify an exact bundle executable, never borrow a neighboring profile."""
    from .ios_entitlements import MAX_PLIST_BYTES, load_plist_dictionary

    deadline.check()
    if code_path.is_symlink():
        raise ValidationError("signed code must not be a symbolic link")
    if code_path.is_file():
        return code_path
    if not code_path.is_dir():
        raise ValidationError("signed code object is missing or is not a regular file/bundle")
    info_path = code_path / "Info.plist"
    executable_required = code_path.suffix.lower() in {".app", ".appex", ".framework", ".xpc"}
    if not info_path.exists() and not info_path.is_symlink() and not executable_required:
        return None  # Non-executable signed resources still get empty-claim checks.
    if info_path.is_symlink() or not info_path.is_file() or info_path.stat().st_size > MAX_PLIST_BYTES:
        raise ValidationError("signed bundle Info.plist must be a bounded regular file")
    info = load_plist_dictionary(info_path.read_bytes(), deadline=deadline)
    executable = info.get("CFBundleExecutable")
    if executable is None and not executable_required:
        return None
    if (type(executable) is not str or not executable or executable in {".", ".."}
            or any(char in executable for char in "/\\:")
            or any(ord(char) < 32 or ord(char) == 127 for char in executable)):
        raise ValidationError("signed bundle executable must be a safe local basename")
    path = code_path / executable
    if path.is_symlink() or not path.is_file():
        raise ValidationError("signed bundle's declared executable is missing or unsafe")
    return path


def _code_architectures(code_path: Path, *, deadline: InspectionDeadline) -> tuple[str | None, ...]:
    from .macho import inspect_macho

    executable = _code_executable(code_path, deadline=deadline)
    if executable is None:
        return (None,)
    return tuple(f"{item.cpu},{item.subtype}" for item in inspect_macho(executable, deadline=deadline))


def _architecture_options(architecture: str | None) -> list[str]:
    return ["--architecture", architecture] if architecture is not None else []


def _codesign_fingerprint(
    app_path: Path,
    temporary: Path,
    *,
    _validity_intervals: list[SigningValidityInterval] | None = None,
    deadline: InspectionDeadline | None = None,
    cancellation: DefaultCancellation | None = None,
    _observation: _ArtifactIPASigning | None = None,
) -> str | None:
    if not _ipa_native_tools(deadline, "codesign", "openssl"):
        return None
    verify = _run_native(
        ["codesign", "--verify", "--all-architectures", "--deep", "--strict", "--verbose=2", str(app_path)],
        deadline=deadline, cancellation=cancellation, timeout=60,
    )
    if verify.returncode:
        raise _ipa_rejection("signature", "codesign rejected the exported application or nested code", _observation)
    return _codesign_leaf_fingerprint(
        app_path, temporary / "signer", _validity_intervals=_validity_intervals, deadline=deadline,
        cancellation=cancellation, **_ipa_observation_options(_observation),
    )


def _openssl_certificate_date(value: str) -> datetime:
    # OpenSSL's default certificate-date format is English/GMT. Do not let
    # locale, offset guessing, omitted zones, or permissive date parsers choose
    # a different interpretation of a certificate's actual validity bounds.
    months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    match = re.fullmatch(
        r"([A-Za-z]{3}) {1,2}([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4}) GMT",
        value,
    )
    if match is None or match.group(1) not in months:
        raise ValidationError("signing certificate date is not an unambiguous GMT datetime")
    month, day, hour, minute, second, year = match.groups()
    try:
        return datetime(
            int(year), months.index(month) + 1, int(day), int(hour), int(minute), int(second),
            tzinfo=timezone.utc,
        )
    except ValueError as error:
        raise ValidationError("signing certificate date is not a real UTC datetime") from error


def _codesign_leaf_fingerprint(
    code_path: Path,
    prefix: Path,
    *,
    _validity_intervals: list[SigningValidityInterval] | None = None,
    deadline: InspectionDeadline | None = None,
    cancellation: DefaultCancellation | None = None,
    _observation: _ArtifactIPASigning | None = None,
) -> str:
    deadline = deadline if deadline is not None else InspectionDeadline()
    fingerprints = []
    # Fresh private names for every object AND slice: successful extraction
    # without a leaf cannot reuse a stale certificate from another invocation.
    with _native_scratch(prefix="mobile-release-leaf-", directory=prefix.parent,
                         cancellation=cancellation) as (directory, guard):
        architectures = (_code_architectures(code_path, deadline=deadline) if _observation is None
                         else _observation.architectures(code_path))
        for index, architecture in enumerate(architectures):
            fingerprints.append(_codesign_slice_fingerprint(
                code_path, Path(directory) / f"slice-{index}-", architecture=architecture,
                _validity_intervals=_validity_intervals, deadline=deadline, cancellation=guard,
                **_ipa_observation_options(_observation),
            ))
    if len(set(fingerprints)) != 1:
        raise _ipa_rejection("signature", "signed code architectures do not share the same leaf signer", _observation)
    return fingerprints[0]


def _codesign_slice_fingerprint(
    code_path: Path, prefix: Path, *, architecture: str | None,
    _validity_intervals: list[SigningValidityInterval] | None,
    deadline: InspectionDeadline,
    cancellation: DefaultCancellation | None = None,
    _observation: _ArtifactIPASigning | None = None,
) -> str:
    extract = _run_native(
        ["codesign", "-d", *_architecture_options(architecture), f"--extract-certificates={prefix}", str(code_path)],
        deadline=deadline, cancellation=cancellation, timeout=30,
    )
    certificate = prefix.parent / f"{prefix.name}0"
    if (extract.returncode or certificate.is_symlink() or not certificate.is_file()
            or not 0 < certificate.stat().st_size <= 1024 * 1024):
        raise _ipa_rejection("signature", "codesign could not extract the leaf signing certificate", _observation)
    fingerprint = _run_native(
        [
            "openssl",
            "x509",
            "-inform",
            "DER",
            "-in",
            str(certificate),
            "-noout",
            "-fingerprint",
            "-sha256",
            "-dates",
        ],
        deadline=deadline, cancellation=cancellation, text=True, timeout=30,
    )
    if fingerprint.returncode:
        raise _ipa_rejection("signature", "openssl could not inspect the leaf signing certificate", _observation)
    fingerprints = re.findall(
        r"(?m)^(?:sha256|SHA256) Fingerprint=((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{64})$",
        fingerprint.stdout,
    )
    if len(fingerprints) != 1:
        raise _ipa_rejection("signature", "signing certificate output lacks a SHA-256 fingerprint", _observation)
    before = re.findall(r"(?m)^notBefore=(.*)$", fingerprint.stdout)
    after = re.findall(r"(?m)^notAfter=(.*)$", fingerprint.stdout)
    if _observation is None:
        interval = _certificate_validity_bounds(before, after)
        # Ordinary validation still requires the real current UTC instant.
        interval.require_current()
    else:
        interval = _observation.interval(_certificate_validity_bounds, before, after)
    if _validity_intervals is not None and interval is not None:
        _validity_intervals.append(interval)
    return fingerprints[0].replace(":", "").lower()


def _nested_codesign_identities(
    app_path: Path,
    temporary: Path,
    *,
    _validity_intervals: list[SigningValidityInterval] | None = None,
    deadline: InspectionDeadline | None = None,
    cancellation=None,
    _observation: _ArtifactIPASigning | None = None,
) -> list[tuple[Path, str, str]] | None:
    if not _ipa_native_tools(deadline, "codesign", "openssl"):
        return None
    deadline = deadline if deadline is not None else InspectionDeadline()
    def is_macho(path: Path) -> bool:
        if path.is_symlink() or not path.is_file():
            return False
        try:
            with path.open("rb") as handle:
                return handle.read(4) in MACHO_MAGICS
        except OSError as error:
            raise _ipa_rejection("signature", f"nested code could not be inspected safely: {path.name}", _observation) from error

    nested_candidates: set[Path] = set()
    if _observation is not None:
        if app_path != _observation.root:
            raise ValidationError("nested observer is not bound to the admitted application")
        _observation.check()
        # Use the SAME complete tree and Mach-O metadata, not another rglob.
        for name, value in _observation.inventory.items():
            deadline.check()
            path = app_path / name
            if path.suffix.lower() in NESTED_CODE_SUFFIXES:
                nested_candidates.add(path)
            if value is not None and value.magic in MACHO_MAGICS:
                nested_candidates.add(path)
            if path.name == "CodeResources" and path.parent.name == "_CodeSignature":
                signed_container = path.parent.parent
                if signed_container != app_path:
                    nested_candidates.add(signed_container)
            if len(nested_candidates) > MAX_NESTED_CODE_ITEMS:
                raise _ipa_rejection("signature", "IPA contains too many nested signed-code components", _observation)
    else:
        for path in app_path.rglob("*"):
            if deadline is not None:
                deadline.check()
            if path.is_symlink():
                raise _ipa_rejection("signature", f"nested code must not be a symbolic link: {path.name}", _observation)
            if path.suffix.lower() in NESTED_CODE_SUFFIXES and (
                path.is_dir() or path.is_file()
            ):
                nested_candidates.add(path)
            if is_macho(path):
                nested_candidates.add(path)
            if path.name == "CodeResources" and path.parent.name == "_CodeSignature":
                signed_container = path.parent.parent
                if signed_container != app_path:
                    nested_candidates.add(signed_container)
    nested = sorted(nested_candidates, key=lambda item: item.as_posix())
    if len(nested) > MAX_NESTED_CODE_ITEMS:
        raise _ipa_rejection("signature", "IPA contains too many nested signed-code components", _observation)
    def directory(path: Path) -> bool:
        return path.is_dir() if _observation is None else _observation.inventory[_observation.relative(path)] is None
    profiled_bundles = [app_path] + [path for path in nested if directory(path) and path.suffix.lower() in {".app", ".appex"}]
    profiled_executables = {(_code_executable(path, deadline=deadline) if _observation is None
                             else _observation.executable(path)) for path in profiled_bundles}
    result: list[tuple[Path, str, str]] = []
    for index, code_path in enumerate(nested):
        # Without an explicit requirement, codesign checks the code's own designated requirement.
        requirement = _run_native(
            [
                "codesign",
                "--verify",
                "--all-architectures",
                "--strict",
                "--verbose=2",
                str(code_path),
            ],
            deadline=deadline, cancellation=cancellation, timeout=30,
        )
        if requirement.returncode:
            raise _ipa_rejection("signature", f"nested code does not satisfy its designated requirement: {code_path.name}", _observation)
        team = _codesign_team(code_path, deadline=deadline, cancellation=cancellation,
                              **_ipa_observation_options(_observation))
        fingerprint = _codesign_leaf_fingerprint(
            code_path, temporary / f"nested-signer-{index}-",
            _validity_intervals=_validity_intervals, deadline=deadline, cancellation=cancellation,
            **_ipa_observation_options(_observation),
        )
        try:
            if directory(code_path) and code_path.suffix.lower() in {".app", ".appex"}:
                entitlements = _codesign_entitlements(code_path, deadline=deadline, cancellation=cancellation,
                        **_ipa_observation_options(_observation))
                if entitlements is None:
                    raise _ipa_rejection("profile", f"nested application entitlements could not be inspected: {code_path.name}", _observation)
                _validate_nested_bundle_security(
                    code_path,
                    entitlements=entitlements,
                    team_id=team,
                    signer_fingerprint=fingerprint,
                    _validity_intervals=_validity_intervals,
                    deadline=deadline,
                    cancellation=cancellation, **_ipa_observation_options(_observation),
                )
            elif code_path not in profiled_executables:
                entitlements = _codesign_entitlements(code_path, deadline=deadline, cancellation=cancellation,
                        **_ipa_observation_options(_observation))
                if entitlements is None or entitlements:
                    raise _ipa_rejection("profile", "profileless nested code has signed entitlement claims; frameworks, libraries, "
                        "helpers and unsupported executable bundles cannot borrow an app's profile", _observation)
        except _ArtifactIPARejection as error:
            if _observation is None or error.kind != "profile":
                raise
            _observation.operation.data_refusal(error)
            _observation.profile_failed = True
        result.append((code_path, team, fingerprint))
    return result


def _codesign_entitlements(app_path: Path, *, deadline: InspectionDeadline | None = None,
                           cancellation: DefaultCancellation | None = None,
                           _observation: _ArtifactIPASigning | None = None) -> dict[str, Any] | None:
    if not _ipa_native_tools(deadline, "codesign"):
        return None
    from .ios_der import decode_der_dictionary
    from .ios_entitlements import load_plist_dictionary, typed_value

    deadline = deadline if deadline is not None else InspectionDeadline()
    payload = None
    architectures = (_code_architectures(app_path, deadline=deadline) if _observation is None
                     else _observation.architectures(app_path))
    for architecture in architectures:
        representations = []
        for encoding, decode in (("--der", decode_der_dictionary), ("--xml", load_plist_dictionary)):
            result = _run_native(
                ["codesign", "-d", *_architecture_options(architecture), "--entitlements", "-", encoding, str(app_path)],
                deadline=deadline, cancellation=cancellation, timeout=30,
            )
            if result.returncode:
                raise _ipa_rejection("profile", "codesign could not inspect a signed entitlement architecture", _observation)
            representations.append((decode(result.stdout, deadline=deadline) if _observation is None else
                _observation.pure("profile", decode, result.stdout, deadline=deadline)) if result.stdout else {})
        # --xml can render DER rather than the legacy XML signature slot. This
        # compares native decoder views; it is not independent legacy-slot proof.
        if typed_value(representations[0], deadline=deadline) != typed_value(representations[1], deadline=deadline):
            raise _ipa_rejection("profile", "signed entitlement DER/XML views disagree or modern DER is missing", _observation)
        if payload is not None and typed_value(payload, deadline=deadline) != typed_value(representations[0], deadline=deadline):
            raise _ipa_rejection("profile", "signed entitlements differ between code architectures", _observation)
        payload = representations[0]
    return payload


def _profile_certificate_fingerprints(profile: dict[str, Any]) -> set[str]:
    certificates = profile.get("DeveloperCertificates")
    if not isinstance(certificates, list) or not certificates or any(
        not isinstance(certificate, bytes) or not certificate for certificate in certificates
    ):
        raise ValidationError("provisioning profile lacks valid developer certificates")
    return {hashlib.sha256(certificate).hexdigest() for certificate in certificates}


def _utc_datetime(value: datetime) -> datetime:
    # plistlib uses naive datetimes for UTC by default. Explicit offset-aware
    # values are normalized, never interpreted in the runner's local timezone.
    try:
        if value.tzinfo is not None and value.utcoffset() is None:
            raise ValueError("timezone has no defined offset")
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    except (ValueError, OverflowError, TypeError) as error:
        raise ValidationError("profile date must represent a real UTC datetime") from error


def _validate_nested_bundle_security(
    code_path: Path,
    *,
    entitlements: dict[str, Any],
    team_id: str,
    signer_fingerprint: str,
    _validity_intervals: list[SigningValidityInterval] | None = None,
    deadline: InspectionDeadline | None = None,
    cancellation=None,
    _observation: _ArtifactIPASigning | None = None,
) -> None:
    """Bind a nested app/extension to its signer, profile, team, and release entitlements."""

    from .ios_entitlements import load_plist_dictionary, validate_profile_entitlements

    if _observation is None:
        info_path = code_path / "Info.plist"
        try:
            if (
                info_path.is_symlink()
                or not info_path.is_file()
                or info_path.stat().st_size > 2 * 1024 * 1024
            ):
                raise OSError("unsafe nested Info.plist")
            info = load_plist_dictionary(info_path.read_bytes(), deadline=deadline)
        except OSError as error:
            raise _ipa_rejection("profile", f"nested application Info.plist is missing or invalid: {code_path.name}", _observation) from error
    else:
        name = _observation.relative(code_path)
        typed = _observation.application.plists[(name + "/" if name else "") + "Info.plist"]
        values = dict(typed[1])
        info = {"CFBundleIdentifier": values["CFBundleIdentifier"][1]}
    bundle_id = info.get("CFBundleIdentifier") if isinstance(info, dict) else None
    application_identifier = entitlements.get("application-identifier")
    if (
        not isinstance(bundle_id, str)
        or not bundle_id
        or not isinstance(application_identifier, str)
        or application_identifier != f"{team_id}.{bundle_id}"
        or entitlements.get("com.apple.developer.team-identifier") != team_id
        or ("get-task-allow" in entitlements and entitlements["get-task-allow"] is not False)
    ):
        raise _ipa_rejection("profile", f"nested application entitlements do not match its signing team: {code_path.name}", _observation)
    profile_path = code_path / "embedded.mobileprovision"
    if ((profile_path.is_symlink() or not profile_path.is_file()) if _observation is None else
            _observation.inventory.get(_observation.relative(code_path) + "/embedded.mobileprovision") is None):
        raise _ipa_rejection("profile", f"nested application lacks a safe embedded provisioning profile: {code_path.name}", _observation)
    if _observation is not None and not _ipa_native_tools(deadline, "security", "openssl"):
        _observation.profile_unavailable = True
        return
    profile = _profile_details(profile_path, deadline=deadline, cancellation=cancellation)
    if profile is None:
        raise _ipa_rejection("profile", f"nested provisioning profile could not be inspected: {code_path.name}", _observation)
    profile_entitlements = profile.get("Entitlements")
    teams = profile.get("TeamIdentifier")
    interval = _profile_validity(profile, **_ipa_observation_options(_observation))
    if (
        not isinstance(profile_entitlements, dict)
        or profile_entitlements.get("application-identifier") != application_identifier
        or profile_entitlements.get("get-task-allow") is not False
        or profile_entitlements.get("beta-reports-active") is not True
        or not isinstance(teams, list)
        or team_id not in teams
        or profile.get("ProvisionedDevices")
        or profile.get("ProvisionsAllDevices")
        or signer_fingerprint not in (_profile_certificate_fingerprints(profile) if _observation is None else
            _observation.pure("profile", _profile_certificate_fingerprints, profile))
    ):
        raise _ipa_rejection("profile", f"nested provisioning profile does not authorize the final signer: {code_path.name}", _observation)
    if _observation is None:
        validate_profile_entitlements(entitlements, profile_entitlements, deadline=deadline)
    else:
        _observation.pure("profile", validate_profile_entitlements, entitlements, profile_entitlements, deadline=deadline)
    if _validity_intervals is not None and interval is not None:
        _validity_intervals.append(interval)


def _validate_generated_tree(
    root: Path,
    *,
    label: str,
    maximum_files: int = MAX_GENERATED_FILES,
    maximum_bytes: int = MAX_GENERATED_BYTES,
) -> None:
    if root.is_symlink() or not root.is_dir():
        raise ValidationError(f"{label} must be a real directory")
    count = 0
    total = 0
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in (*directories, *files):
            item = current_path / name
            if item.is_symlink():
                raise ValidationError(f"{label} must not contain symbolic links")
            count += 1
            if count > maximum_files:
                raise ValidationError(f"{label} contains too many generated entries")
            if item.is_file():
                total += item.stat().st_size
                if total > maximum_bytes:
                    raise ValidationError(f"{label} exceeds its generated-size safety bound")


def _extract_archive_bounded(
    archive: zipfile.ZipFile,
    destination: Path,
    *,
    deadline: InspectionDeadline,
    cancellation: DefaultCancellation | None = None,
) -> None:
    """Extract validated ZIP entries incrementally while honoring deadline & cancellation."""
    dest_root = destination.resolve()
    chunk_bytes = 1024 * 1024
    for info in archive.infolist():
        deadline.check()
        if cancellation is not None:
            cancellation.check()
        target = (destination / info.filename).resolve()
        try:
            target.relative_to(dest_root)
        except ValueError:
            raise ValidationError(f"archive member escapes destination: {info.filename}") from None
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(target), flags, 0o600)
        try:
            with archive.open(info, "r") as src, os.fdopen(fd, "wb") as dst:
                while True:
                    deadline.check()
                    if cancellation is not None:
                        cancellation.check()
                    block = src.read(chunk_bytes)
                    if not block:
                        break
                    dst.write(block)
        except BaseException:
            try:
                os.unlink(target)
            except OSError:
                pass
            raise
        mode = (info.external_attr >> 16) & 0o777
        if mode & 0o111:
            os.chmod(target, 0o700)


def _validate_ipa(
    path: Path,
    *,
    expected_bundle_id: str,
    expected_team_id: str,
    expected_fingerprint: str | None,
    release: ReleaseVersion,
    require_tools: bool = False,
    _validity_intervals: list[SigningValidityInterval] | None = None,
    deadline: InspectionDeadline | None = None,
    cancellation=None,
) -> list[Finding]:
    from .ios_entitlements import MAX_PLIST_BYTES, load_plist_dictionary, validate_profile_entitlements

    # Preserve the original guard before shared scratch/first-primary wrappers.
    # Only the exact private candidate operation may retain these facts.
    original_cancellation = cancellation
    candidate_operation = None
    source = getattr(cancellation, '_ios_archive_source', None)
    if source is not None:
        from .ios_archive_operation import IOSArchiveOperation
        operation = source.require_operation()
        if type(operation) is IOSArchiveOperation and operation._local_candidate is not None:
            candidate_operation = operation

    findings: list[Finding] = []
    deadline = deadline if deadline is not None else InspectionDeadline()
    with first_primary_context(ExitStack(), cancellation=cancellation, expose_owner=True) as (resources, cancellation):
        try:
            archive, entries = _validated_ipa_entries(path, deadline=deadline, resources=resources)
        except ValidationError as error:
            return [Finding("ios.ipa.structure", Status.FAIL, str(error), category="ios-artifact")]
        try:
            plist_entries = [
                entry
                for entry in entries
                if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", entry.filename)
            ]
            if len(plist_entries) != 1:
                raise ValidationError(f"IPA must contain exactly one application; found {len(plist_entries)}")
            app_prefix = plist_entries[0].filename.removesuffix("Info.plist")
            if plist_entries[0].file_size > MAX_PLIST_BYTES:
                raise ValidationError("IPA Info.plist exceeds its bound")
            info = load_plist_dictionary(archive.read(plist_entries[0]), deadline=deadline)
            expectations = {
                "CFBundleIdentifier": expected_bundle_id,
                "CFBundleShortVersionString": release.name,
                "CFBundleVersion": str(release.build),
            }
            for key, expected in expectations.items():
                if str(info.get(key)) != expected:
                    raise ValidationError(f"IPA {key} does not match the configured release value")
            executable = info.get("CFBundleExecutable")
            if not isinstance(executable, str) or not executable:
                raise ValidationError("IPA Info.plist lacks CFBundleExecutable")
            executable_entry = next(
                (entry for entry in entries if entry.filename == f"{app_prefix}{executable}"), None
            )
            if executable_entry is None or executable_entry.file_size == 0:
                raise ValidationError("IPA application executable is missing or empty")
            if not any(entry.filename == f"{app_prefix}_CodeSignature/CodeResources" for entry in entries):
                raise ValidationError("IPA application signature resources are missing")
            profile_entry = next(
                (entry for entry in entries if entry.filename == f"{app_prefix}embedded.mobileprovision"),
                None,
            )
            if profile_entry is None:
                raise ValidationError("IPA embedded provisioning profile is missing")
            findings.append(
                Finding(
                    "ios.ipa.structure",
                    Status.PASS,
                    "IPA identity, version, executable, signature resources, and profile are present.",
                    category="ios-artifact",
                )
            )

            current = _current_ipa(deadline)
            workspace = (_native_scratch(prefix="mobile-release-ipa-", cancellation=cancellation)
                         if current is None else current.validation_view(path))
            with workspace as (temporary, cancellation):
                if current is None:
                    _extract_archive_bounded(archive, temporary, deadline=deadline, cancellation=cancellation)
                deadline.check()
                app_path = temporary / app_prefix.rstrip("/")
                profile_path = app_path / "embedded.mobileprovision"
                profile = _profile_details(profile_path, deadline=deadline, cancellation=cancellation)
                profile_fingerprints: set[str] | None = None
                if profile is None:
                    findings.append(
                        Finding(
                            "ios.ipa.profile",
                            Status.FAIL if require_tools else Status.SKIP,
                            "Provisioning-profile inspection requires macOS security tooling.",
                            category="ios-artifact",
                        )
                    )
                else:
                    _ipa_profile_policy(profile, expected_bundle_id, expected_team_id)
                    interval = _profile_validity(profile)
                    if _validity_intervals is not None:
                        _validity_intervals.append(interval)
                    profile_fingerprints = _profile_certificate_fingerprints(profile)
                    findings.append(
                        Finding(
                            "ios.ipa.profile",
                            Status.PASS,
                            "Embedded App Store profile matches the approved app and team.",
                            category="ios-artifact",
                        )
                    )

                entitlements = _codesign_entitlements(app_path, deadline=deadline, cancellation=cancellation)
                if entitlements is None:
                    findings.append(
                        Finding(
                            "ios.ipa.entitlements",
                            Status.FAIL if require_tools else Status.SKIP,
                            "Signed-entitlement inspection requires macOS codesign.",
                            category="ios-artifact",
                        )
                    )
                elif not _ipa_signed_entitlements_match(entitlements, expected_bundle_id, expected_team_id):
                    raise ValidationError(
                        "application signed entitlements do not match the approved team/bundle release policy"
                    )
                else:
                    if profile is not None:
                        validate_profile_entitlements(
                            entitlements, profile.get("Entitlements", {}), deadline=deadline,
                        )
                    findings.append(
                        Finding(
                            "ios.ipa.entitlements",
                            Status.PASS if profile is not None else (Status.FAIL if require_tools else Status.SKIP),
                            "All signed application entitlements fit the authoritative profile-content allowlist."
                            if profile is not None else "Complete entitlement comparison requires the embedded profile.",
                            category="ios-artifact",
                        )
                    )

                fingerprint = _codesign_fingerprint(
                    app_path, temporary, _validity_intervals=_validity_intervals, deadline=deadline,
                    cancellation=cancellation,
                )
                if fingerprint is None:
                    findings.append(
                        Finding(
                            "ios.ipa.signer",
                            Status.FAIL if require_tools else Status.SKIP,
                            "Deep code-signing inspection requires macOS codesign and openssl.",
                            category="ios-artifact",
                        )
                    )
                elif expected_fingerprint is not None and (
                    not expected_fingerprint.strip()
                    or fingerprint != expected_fingerprint.replace(":", "").lower()
                ):
                    raise ValidationError("IPA signer does not match the approved distribution certificate")
                elif expected_fingerprint is None and require_tools:
                    raise ValidationError("Approved distribution certificate fingerprint is required to verify IPA signing")
                elif profile_fingerprints is not None and fingerprint not in profile_fingerprints:
                    raise ValidationError(
                        "IPA signer certificate is not authorized by the embedded provisioning profile"
                    )
                else:
                    nested_identities = _nested_codesign_identities(
                        app_path, temporary, _validity_intervals=_validity_intervals, deadline=deadline,
                        cancellation=cancellation,
                    )
                    if nested_identities is None:
                        raise ValidationError(
                            "nested code identity inspection requires macOS codesign and openssl"
                        )
                    for nested_path, team_id, nested_fingerprint in nested_identities:
                        if team_id != expected_team_id or nested_fingerprint != fingerprint:
                            raise ValidationError(
                                "nested code signer/team does not match the approved application: "
                                f"{nested_path.name}"
                            )
                    findings.append(
                        Finding(
                            "ios.ipa.signer",
                            Status.PASS if expected_fingerprint is not None else Status.SKIP,
                            "IPA and every bounded nested-code identity match the approved signer/team."
                            if expected_fingerprint is not None
                            else "IPA and nested code signatures were inspected, but no approved distribution certificate fingerprint is configured.",
                            category="ios-artifact",
                        )
                    )
                if (candidate_operation is not None or current is not None) and all(
                        item.status in {Status.PASS, Status.NOT_APPLICABLE} for item in findings):
                    uuid = profile.get('UUID') if profile is not None else None
                    if not isinstance(uuid, str) or not PROFILE_UUID_RE.fullmatch(uuid):
                        raise ValidationError('validated IPA profile UUID is unavailable')
                    facts = {
                        'platform': 'ios', 'kind': 'apple-distribution',
                        'certificateSha256': fingerprint, 'teamId': expected_team_id,
                        'profileUuid': uuid, 'profileExpiresAt': interval.upper_bound.replace(
                            microsecond=0).isoformat().replace('+00:00', 'Z')}
                    if candidate_operation is not None:
                        candidate_operation._candidate_validated_ipa(path, original_cancellation, deadline, facts)
                    else:
                        current.validated(path, original_cancellation, deadline, facts)
            deadline.check()
        except ValidationError as error:
            if isinstance(error, ProcessError) and error.fatal:
                raise  # Unconfirmed cleanup cannot become an ordinary diagnostic.
            findings.append(Finding("ios.ipa.validation", Status.FAIL, str(error), category="ios-artifact"))
    return findings


def validate_ipa(
    path: Path,
    *,
    expected_bundle_id: str,
    expected_team_id: str,
    expected_fingerprint: str | None,
    release: ReleaseVersion,
    require_tools: bool = False,
    deadline: InspectionDeadline | None = None,
    cancellation=None,
) -> list[Finding]:
    """Validate the final IPA against current-time signing/profile policy."""

    return _validate_ipa(
        path,
        expected_bundle_id=expected_bundle_id,
        expected_team_id=expected_team_id,
        expected_fingerprint=expected_fingerprint,
        release=release,
        require_tools=require_tools,
        deadline=deadline,
        cancellation=cancellation,
    )


def validate_ipa_current_signing(
    path: Path,
    *,
    expected_bundle_id: str,
    expected_team_id: str,
    expected_fingerprint: str | None,
    release: ReleaseVersion,
    require_tools: bool = True,
    deadline: InspectionDeadline | None = None,
    cancellation=None,
) -> tuple[list[Finding], SigningValidityInterval | None]:
    """Perform every IPA check and retain the intersection of validated dates.

    No caller-selected validation time is accepted. Historical recovery instead
    authenticates the original validation proof and exact immutable bytes.
    """

    intervals: list[SigningValidityInterval] = []
    findings = _validate_ipa(
        path,
        expected_bundle_id=expected_bundle_id,
        expected_team_id=expected_team_id,
        expected_fingerprint=expected_fingerprint,
        release=release,
        require_tools=require_tools,
        _validity_intervals=intervals,
        deadline=deadline,
        cancellation=cancellation,
    )
    if any(item.status in FAILING_STATUSES or item.status == Status.SKIP for item in findings):
        return findings, None
    try:
        if len(intervals) < 2:
            raise ValidationError("IPA lacks complete current profile/certificate validity evidence")
        interval = SigningValidityInterval(
            max(item.lower_bound for item in intervals), min(item.upper_bound for item in intervals)
        )
        interval.require_current()
    except ValidationError as error:
        findings.append(Finding("ios.ipa.validity", Status.FAIL, str(error), category="ios-artifact"))
        return findings, None
    return findings, interval


def ipa_signing_evidence(path: Path, *, deadline: InspectionDeadline | None = None, cancellation=None) -> dict[str, str]:
    """Extract public signing/profile identity from a previously validated IPA."""

    deadline = deadline if deadline is not None else InspectionDeadline()
    with first_primary_context(ExitStack(), cancellation=cancellation, expose_owner=True) as (resources, cancellation):
        archive, entries = _validated_ipa_entries(path, deadline=deadline, resources=resources)
        profile_entries = [
            item
            for item in entries
            if re.fullmatch(r"Payload/[^/]+\.app/embedded\.mobileprovision", item.filename)
        ]
        if len(profile_entries) != 1:
            raise ValidationError("IPA must contain exactly one embedded provisioning profile")
        plist_entries = [
            item
            for item in entries
            if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", item.filename)
        ]
        if len(plist_entries) != 1:
            raise ValidationError("IPA must contain exactly one application")
        app_prefix = plist_entries[0].filename.removesuffix("Info.plist")
        with _native_scratch(prefix="mobile-release-profile-", cancellation=cancellation) as (temporary, cancellation):
            _extract_archive_bounded(archive, temporary, deadline=deadline, cancellation=cancellation)
            deadline.check()
            app_path = temporary / app_prefix.rstrip("/")
            profile_path = app_path / "embedded.mobileprovision"
            profile_path.write_bytes(archive.read(profile_entries[0]))
            profile = _profile_details(profile_path, deadline=deadline, cancellation=cancellation)
            signer_fingerprint = _codesign_fingerprint(app_path, temporary, deadline=deadline, cancellation=cancellation)
        if profile is None:
            raise ValidationError("iOS signing evidence extraction requires macOS security tooling")
        if signer_fingerprint is None:
            raise ValidationError("iOS signing evidence extraction requires codesign and openssl")
        profile_fingerprints = _profile_certificate_fingerprints(profile)
        interval = _profile_validity(profile)
        if signer_fingerprint not in profile_fingerprints:
            raise ValidationError(
                "IPA signer certificate is not authorized by the embedded provisioning profile"
            )
        teams = profile.get("TeamIdentifier", [])
        uuid = profile.get("UUID")
        entitlements = profile.get("Entitlements", {})
        if (
            len(teams) != 1
            or not isinstance(uuid, str)
            or not PROFILE_UUID_RE.fullmatch(uuid)
            or not isinstance(entitlements, dict)
            or entitlements.get("get-task-allow") is not False
            or entitlements.get("beta-reports-active") is not True
            or profile.get("ProvisionedDevices")
            or profile.get("ProvisionsAllDevices")
        ):
            raise ValidationError("provisioning profile lacks stable public identity fields")
        deadline.check()
        return {
            "platform": "ios",
            "kind": "apple-distribution",
            "certificateSha256": signer_fingerprint,
            "teamId": teams[0],
            "profileUuid": uuid,
            "profileExpiresAt": interval.upper_bound
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }


def validate_xcarchive(
    archive: Path,
    *,
    expected_bundle_id: str,
    release: ReleaseVersion,
    symbols_policy: str,
    require_tools: bool = False,
    cancellation=None,
    operation: IOSArchiveOperation | None = None,
) -> list[Finding]:
    """Validate a private archive snapshot; a signed candidate also needs pairing.

    UUID parsing is now bounded, structural and independent of dwarfdump output.
    ``require_tools`` remains compatible with archive-only preflight callers;
    signature authenticity is checked on the final IPA, not inferred here.
    """
    from .ios_artifacts import _require_symbols_policy, inspect_archive_symbols, snapshot_ios_artifacts

    if operation is not None:
        from .ios_archive_operation import IOSArchiveOperation
        from ._desktop_ios_archive_protocol import require
        require(type(operation) is IOSArchiveOperation)
        operation.require(operation.inputs.config, cancellation)
        selected = operation.inputs.saved.configuration
        require(archive == operation.artifact().path and expected_bundle_id == selected.bundle_id
                and release is operation.inputs.saved.release and symbols_policy == selected.symbols_policy)

    try:
        _require_symbols_policy(symbols_policy)
        with snapshot_ios_artifacts({"ios-archive": archive}, cancellation=cancellation, desktop_operation=operation) as snapshot:
            symbols = inspect_archive_symbols(
                snapshot.unpack("ios-archive"), expected_bundle_id=expected_bundle_id,
                release=release, symbols_policy=symbols_policy,
                deadline=snapshot.deadline,
            )
            snapshot.assert_unchanged()
            if operation is not None:
                operation.inspection_observed(snapshot)
                operation.advance("disposing-snapshot")
    except (ValidationError, OSError) as error:
        fatal = fatal_lifetime_error(error, "archive resource cleanup is unconfirmed; end this invocation")
        if fatal is not None:
            raise fatal from None
        message = str(error) if isinstance(error, ValidationError) else "Archive required layout is missing or unreadable."
        return [Finding("ios.archive.structure", Status.FAIL, message, category="ios-artifact")]
    return [
        Finding("ios.archive.identity", Status.PASS,
                "Archived application identity and committed version match; IPA correspondence is a separate paired check.",
                category="ios-artifact"),
        Finding("ios.archive.dsym", Status.PASS if symbols else Status.NOT_APPLICABLE,
                ("Retained dSYM slices cover the complete archived native inventory."
                 if symbols_policy in {"retain", "required"} else
                 "Every present retained dSYM slice matches an archived native identity.")
                if symbols else "No dSYMs retained under disabled symbol policy.", category="ios-artifact"),
    ]


def _run_checked(
    argv: list[str],
    root: Path,
    timeout: int,
    *,
    environment_overrides: dict[str, str] | None = None,
    signing_session: SigningSession | None = None,
    execution_source=None,
    cancellation: DefaultCancellation | None = None,
) -> None:
    from .owned_process import run_owned

    environment = os.environ.copy()
    environment.update(environment_overrides or {})
    if signing_session is None:
        result = run_owned(argv, cwd=root, environ=environment, capture=False, timeout=timeout,
                           cancellation=cancellation,
                           execution_scope=None if execution_source is None else execution_source.new_scope())
    else:
        if cancellation is not None and signing_session.cancellation is not cancellation:
            raise ValidationError("iOS build cancellation differs from its signing owner")
        result = signing_session.run(argv, kind="build", cwd=root, environ=environment, capture=False, timeout=timeout)
    if result.returncode:
        raise ValidationError(f"command failed with exit {result.returncode}: {argv[0]}")


def _archive_command(container: tuple[str, str], container_path: Path, scheme: str,
                     configuration: str, archive: Path, release: ReleaseVersion, *,
                     program: str = "xcodebuild", derived_data: Path | None = None) -> list[str]:
    """One shared unsigned/signed archive command policy, not an execution API."""
    return [program, "-workspace" if container[0] == "workspace" else "-project", str(container_path),
            "-scheme", scheme, "-configuration", configuration, "-destination", "generic/platform=iOS",
            "-archivePath", str(archive), *(["-derivedDataPath", str(derived_data)] if derived_data is not None else []),
            "archive", f"MARKETING_VERSION={release.name}",
            f"CURRENT_PROJECT_VERSION={release.build}"]


def _signing_archive_settings(team: str, profile: str) -> list[str]:
    return ["MOBILE_RELEASE_IOS_CODE_SIGN_STYLE=Manual", f"MOBILE_RELEASE_IOS_DEVELOPMENT_TEAM={team}",
            f"MOBILE_RELEASE_IOS_PROVISIONING_PROFILE_SPECIFIER={profile}",
            "MOBILE_RELEASE_IOS_CODE_SIGN_IDENTITY=Apple Distribution"]


def _export_options(bundle: str, team: str, profile: str) -> dict:
    return {"method": "app-store-connect", "destination": "export", "signingStyle": "manual", "teamID": team,
            "signingCertificate": "Apple Distribution", "provisioningProfiles": {bundle: profile},
            "stripSwiftSymbols": False, "thinning": "<none>", "uploadSymbols": False}


def run_ios_build(config: ReleaseConfig, *, signed: bool, signing_session: SigningSession | None = None,
                  execution_source=None, cancellation: DefaultCancellation | None = None,
                  operation: IOSArchiveOperation | None = None) -> dict[str, Path]:
    if operation is not None:
        from .ios_archive_operation import IOSArchiveOperation
        from ._desktop_ios_archive_protocol import require
        require(type(operation) is IOSArchiveOperation and type(signed) is bool and execution_source is None)
        require((not signed and operation.signing is None and signing_session is None) or
                signed and operation.signing is not None and signing_session is operation.signing.session
                and operation.signing.lease.active is signing_session and operation.signing.phase == "building")
        operation.require(config, cancellation)
        if sys.platform != "darwin":
            raise ValidationError("iOS archive requires a macOS host")
        selected = operation.inputs.saved.configuration
        if not signed:
            operation.advance("checking-xcode")
            operation.check_xcode()
        if selected.prepare:
            operation.advance("preparing")
            operation.run_preparation()
        # Explicit saved selection only, checked after any configured prepare.
        # No repository rediscovery and no reset of a previous build directory.
        container_path = operation.files.configured_container()
        archive = operation.files.namespace.path / "archive.xcarchive"
        command = _archive_command(selected.container, container_path, selected.scheme, selected.configuration,
            archive, operation.inputs.saved.release,
            program=operation.request.native["toolchain"]["developerDir"] + "/usr/bin/xcodebuild",
            derived_data=operation.files.work_path("DerivedData"))
        command.extend(_signing_archive_settings(config.section("ios")["teamId"], operation.signing.profile_specifier)
                       if signed else ["CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO"])
        operation.advance("archiving")
        operation.run_archive(command)
        artifact = operation.capture_after()
        if signed:
            operation.advance("exporting")
            operation.run_export()
            return {"ios-archive": artifact.path, "ios-ipa": operation.ipa().path}
        # Diagnostic compatibility value only. Desktop consumes the original
        # operation.artifact(), and the validator owns its one finite snapshot.
        return {"ios-archive": artifact.path}
    guidance = xcode_host_guidance(sys.platform)
    if guidance:
        raise ValidationError(guidance)
    if signed and signing_session is None:
        raise ValidationError("signed iOS builds require an active account signing session")
    if signing_session is not None:
        signing_session.assert_owner()
        if cancellation is not None and signing_session.cancellation is not cancellation:
            raise ValidationError("iOS build cancellation differs from its signing owner")
        # The supported signing_session-only call must borrow its ORIGINAL
        # guard before any new private output or preparation command is used.
        cancellation = signing_session.cancellation
    discovered = discover_project(config.root, include_git=False)
    container = selected_ios_container(config, discovered)
    scheme = selected_ios_scheme(config, discovered)
    if not container:
        raise ValidationError("Xcode project/workspace is ambiguous; configure ios.project or ios.workspace")
    if not scheme:
        raise ValidationError("shared Xcode scheme is ambiguous; configure ios.scheme")
    ios = config.section("ios")
    release = config.release_version()
    if prepare := ios.get("prepareCommand"):
        _run_checked(
            list(prepare),
            config.root,
            10 * 60,
            environment_overrides={
                "MOBILE_RELEASE_VERSION_NAME": release.name,
                "MOBILE_RELEASE_BUILD_NUMBER": str(release.build),
                "MOBILE_RELEASE_DEFER_EXTERNAL_UPLOADS": "1",
            },
            signing_session=signing_session,
            execution_source=execution_source,
            cancellation=cancellation,
        )
        discovered = discover_project(config.root, include_git=False)
        container = selected_ios_container(config, discovered)
        if not container:
            raise ValidationError("iOS preparation command did not produce the configured Xcode container")
    container_path = config.project_path(container[1])
    if not container_path.is_dir() or container_path.is_symlink():
        raise ValidationError("Configured Xcode project/workspace is missing or unsafe after preparation")

    with private_build_directory(config, "ios", cancellation=cancellation) as build_directory:
        build_root = build_directory.path
        cancellation = build_directory.cancellation
        archive = build_root / "archive.xcarchive"
        command = _archive_command(container, container_path, scheme,
            ios.get("archiveConfiguration", "Release"), archive, release)
        if signed:
            profile = os.environ.get("MOBILE_RELEASE_IOS_PROFILE_SPECIFIER")
            if not profile:
                raise ValidationError("MOBILE_RELEASE_IOS_PROFILE_SPECIFIER is required for signed export")
            command.extend(_signing_archive_settings(ios.get("teamId", ""), profile))
        else:
            command.extend(["CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO"])
        build_environment = {
            "MOBILE_RELEASE_DEFER_EXTERNAL_UPLOADS": "1",
            "MOBILE_RELEASE_VERSION_NAME": release.name,
            "MOBILE_RELEASE_BUILD_NUMBER": str(release.build),
        }
        _run_checked(
            command,
            config.root,
            60 * 60,
            environment_overrides=build_environment,
            signing_session=signing_session,
            execution_source=execution_source,
            cancellation=cancellation,
        )
        build_directory.check()
        archive = config.project_path(str(archive))
        _validate_generated_tree(archive, label="generated xcarchive")
        result_paths: dict[str, Path] = {"ios-archive": archive}
        dsym_source = archive / "dSYMs"
        dsym_destination = build_root / "dsyms"
        if dsym_source.is_dir():
            dsym_source = config.project_path(str(dsym_source))
            _validate_generated_tree(
                dsym_source,
                label="generated dSYMs",
                maximum_files=20_000,
                maximum_bytes=4 * 1024 * 1024 * 1024,
            )
            build_directory.check()
            shutil.copytree(dsym_source, dsym_destination)
            build_directory.check()
            result_paths["ios-dsyms"] = dsym_destination
        if not signed:
            return result_paths

        import plistlib

        export_options = _export_options(ios.get("bundleId"), ios.get("teamId"), os.environ["MOBILE_RELEASE_IOS_PROFILE_SPECIFIER"])
        export_plist = build_root / "ExportOptions.plist"
        build_directory.check()
        with export_plist.open("wb") as handle:
            plistlib.dump(export_options, handle, sort_keys=True)
        export_dir = build_root / "export"
        _run_checked(
            [
                "xcodebuild",
                "-exportArchive",
                "-archivePath",
                str(archive),
                "-exportPath",
                str(export_dir),
                "-exportOptionsPlist",
                str(export_plist),
            ],
            config.root,
            30 * 60,
            environment_overrides=build_environment,
            signing_session=signing_session,
            execution_source=execution_source,
            cancellation=cancellation,
        )
        build_directory.check()
        export_dir = config.project_path(str(export_dir))
        _validate_generated_tree(export_dir, label="iOS export directory")
        ipas = list(export_dir.glob("*.ipa"))
        if len(ipas) != 1:
            raise ValidationError(f"expected one exported IPA, found {len(ipas)}")
        ipa_source = config.project_path(str(ipas[0]))
        if ipa_source.is_symlink() or not ipa_source.is_file():
            raise ValidationError("exported IPA must be a regular non-symlink file")
        ipa = build_root / "app.ipa"
        if ipa.is_symlink():
            raise ValidationError("normalized IPA destination must not be a symlink")
        build_directory.check()
        shutil.copy2(ipa_source, ipa)
        build_directory.check()
        result_paths["ios-ipa"] = ipa
        return result_paths
