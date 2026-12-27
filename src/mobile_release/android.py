from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from .config import ReleaseConfig, ReleaseVersion
from .cancellation import DefaultCancellation
from .build_inputs import BuildInputs, finite_scratch
from .checked_files import BUNDLETOOL_MAX_BYTES, copy_bundletool, read_external_bytes
from .credentials import artifact_validation_environment
from .discovery import discover_project, selected_android_module
from .owned_process import ProcessError, fatal_lifetime_error, run_owned
from .errors import ValidationError
from .reporting import Finding, Status
from .tooling import private_build_directory
from .toolchain_policy import BUNDLETOOL_SHA256, BUNDLETOOL_VERSION
from .android_zip import (AndroidZipError, MAX_ENTRY_SIZE, MAX_TOTAL_SIZE, MAX_ENTRY_COUNT,
                          MAX_TAIL_BYTES, require_aab_content_names, validate_zip_entry_policy, zip_end_index)

ALLOWED_ARTIFACT_NAMES = {"android-aab", "android-mapping", "android-native-symbols"}

if TYPE_CHECKING:
    from .android_build_operation import AndroidBuildOperation
    from .android_build_tools import AndroidValidationTools
    from ._desktop_android_build_files import OriginalAndroidArtifact
    from .android_manifest import AndroidManifest


class _OwnedAabStructureError(ValidationError):
    """Parsed artifact DATA failed policy, not an original-owner failure."""


class _OwnedAabManifestError(ValidationError):
    """The settled bundletool invocation rejected the captured AAB DATA."""


class _OwnedAabSignatureError(ValidationError):
    """Common signature policy rejected an actually returned jarsigner result."""


class _OwnedAabSignerError(ValidationError):
    """Common signer policy rejected an actually returned keytool result."""


def _owned_artifact(path: Path, artifact: OriginalAndroidArtifact) -> AndroidBuildOperation:
    from ._desktop_android_build_files import OriginalAndroidArtifact
    from .android_build_operation import AndroidBuildOperation
    from ._desktop_android_build_protocol import require
    if type(artifact) is OriginalAndroidArtifact:
        operation = artifact.files.operation
        require(type(operation) is AndroidBuildOperation and operation._artifact is artifact
                and operation.files is artifact.files and operation.inputs is not None)
    else:
        from ._desktop_artifact_inspection_selection import ArtifactInspectionArtifact, ArtifactInspectionFiles
        from .desktop_artifact_inspection import ArtifactInspectionOperation
        require(type(artifact) is ArtifactInspectionArtifact and type(artifact.files) is ArtifactInspectionFiles)
        operation = artifact.files.operation
        require(type(operation) is ArtifactInspectionOperation and operation._artifact is artifact
                and operation.files is artifact.files and operation.files.artifact is artifact and operation.inputs is not None)
    operation.require(operation.inputs.config, operation.guard)
    artifact.check()
    require(path == artifact.path)
    return operation


def _validation_environment() -> dict[str, str]:
    return artifact_validation_environment(os.environ)


def _validate_zip(path: Path) -> list[str]:
    if path.is_symlink() or not path.is_file():
        raise ValidationError(f"Android artifact must be a regular non-symlink file: {path}")
    if sys.platform == "win32":
        try:
            st = os.lstat(path)
        except OSError:
            raise ValidationError(f"Android artifact must be a regular non-symlink file: {path}") from None
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x0400) or not stat.S_ISREG(st.st_mode):
            raise ValidationError(f"Android artifact must be a regular non-symlink file: {path}")
    try:
        with path.open("rb") as stream:
            archive_bytes = stream.seek(0, os.SEEK_END)
            tail_bytes = min(archive_bytes, MAX_TAIL_BYTES)
            stream.seek(archive_bytes - tail_bytes)
            tail = stream.read(tail_bytes)
            if len(tail) != tail_bytes:
                raise ValidationError("AAB changed while reading its ZIP end record")
            zip_end_index(tail)
            with zipfile.ZipFile(stream) as archive:
                if len(archive.infolist()) > MAX_ENTRY_COUNT:
                    raise ValidationError("AAB contains an unreasonable number of ZIP entries")
                names: list[str] = []
                total = 0
                seen: set[str] = set()
                for entry in archive.infolist():
                    raw_name = entry.filename
                    # A ZipInfo can truncate a NUL-containing original filename.
                    # Never validate its sanitized display in place of the source.
                    if entry.orig_filename != raw_name:
                        raise ValidationError("AAB contains an ambiguous ZIP entry name")
                    try:
                        validate_zip_entry_policy(raw_name, flag_bits=entry.flag_bits,
                                                  external_attr=entry.external_attr, file_size=entry.file_size)
                    except AndroidZipError as error:
                        raise ValidationError(str(error)) from None
                    if entry.filename in seen:
                        raise ValidationError(f"duplicate AAB entry: {entry.filename}")
                    seen.add(entry.filename)
                    total += entry.file_size
                    if total > MAX_TOTAL_SIZE:
                        raise ValidationError("AAB uncompressed content exceeds safety limit")
                    names.append(entry.filename)
                if archive.testzip() is not None:
                    raise ValidationError("AAB has a corrupt ZIP entry")
                return names
    except AndroidZipError as error:
        raise ValidationError(str(error)) from None
    except zipfile.BadZipFile as error:
        raise ValidationError(f"AAB is not a valid ZIP bundle: {path}") from error


def _bundletool_manifest(path: Path, *, cancellation: DefaultCancellation | None = None,
                         tools: AndroidValidationTools | None = None) -> str | None:
    if tools is not None:
        from .android_build_tools import AndroidValidationTools
        from ._desktop_android_build_protocol import require
        require(type(tools) is AndroidValidationTools)
        operation = tools.operation
        require(operation.tools is tools and cancellation is operation.guard)
        # The tools/operation require the active original AAB native-input
        # borrow. A matching diagnostic path alone grants no read authority.
        argv = operation.bundletool_command(path, tools)
        from .android_build_tools import _inspection_operation
        inspection = _inspection_operation(operation)
        try:
            result = run_owned(argv, cwd=operation.root, environ=operation.command_environment(),
                               timeout=60, capture=True, output_limit=2 * 1024 * 1024,
                               cancellation=cancellation, **({"text": False} if inspection else {}))
            stdout, stderr = (operation.captured("bundletool", result.stdout, result.stderr) if inspection
                              else (result.stdout, result.stderr))
            operation.returned("bundletool", result.returncode)
        except BaseException as error:
            operation.command_error("bundletool", error)
            raise
        tools.check()
        if result.returncode:
            raise _OwnedAabManifestError("bundletool could not inspect the captured AAB manifest")
        return stdout
    jar_value = os.environ.get("MOBILE_RELEASE_BUNDLETOOL_JAR")
    if not jar_value:
        return None
    with finite_scratch(layout="bundletool", cancellation=cancellation) as scratch:
        snapshot = copy_bundletool(
            Path(jar_value), scratch=scratch, maximum_bytes=BUNDLETOOL_MAX_BYTES,
            expected_sha256=BUNDLETOOL_SHA256,
        )
        jar = scratch.require(snapshot)
        try:
            result = run_owned(
                ["java", "-jar", str(jar), "dump", "manifest", f"--bundle={path}", "--module=base"],
                environ=_validation_environment(), timeout=60, cancellation=scratch.cancellation,
            )
        except ProcessError as error:
            if error.fatal:
                raise
            return None
        scratch.require(snapshot)
    if result.returncode:
        raise ValidationError("bundletool could not inspect the final AAB manifest")
    return result.stdout


def _signer_fingerprint(path: Path, *, cancellation: DefaultCancellation | None = None,
                        tools: AndroidValidationTools | None = None) -> str | None:
    if tools is not None:
        from .android_build_tools import AndroidValidationTools
        from ._desktop_android_build_protocol import require
        require(type(tools) is AndroidValidationTools)
        operation = tools.operation
        require(operation.tools is tools and cancellation is operation.guard)
        argv = operation.keytool_command(path, tools)
        from .android_build_tools import _inspection_operation
        inspection = _inspection_operation(operation)
        try:
            result = run_owned(argv, cwd=operation.root, environ=operation.command_environment(),
                               timeout=30, capture=True, output_limit=2 * 1024 * 1024,
                               cancellation=cancellation, **({"text": False} if inspection else {}))
            stdout, stderr = (operation.captured("keytool", result.stdout, result.stderr) if inspection
                              else (result.stdout, result.stderr))
            operation.returned("keytool", result.returncode)
        except BaseException as error:
            operation.command_error("keytool", error)
            raise
        tools.check()
        try:
            return _keytool_fingerprint(result.returncode, stdout)
        except ValidationError as error:
            raise _OwnedAabSignerError(str(error)) from None
    environment = _validation_environment()
    try:
        result = run_owned(
            ["keytool", "-printcert", "-jarfile", str(path)],
            environ=environment,
            capture=True,
            timeout=30,
            cancellation=cancellation,
        )
    except ProcessError as error:
        if error.fatal:
            raise
        return None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    return _keytool_fingerprint(result.returncode, result.stdout)


def _keytool_fingerprint(returncode: int, stdout: str) -> str:
    """Unchanged common leaf-certificate parser/policy, independent of tool IO."""
    if returncode:
        raise ValidationError("keytool could not verify the final AAB signature")
    stdout = stdout.replace("\r\n", "\n")
    signer_blocks = re.findall(
        r"(?ms)^Signer #[0-9]+:\s*(.*?)(?=^Signer #[0-9]+:|\Z)", stdout
    )
    fingerprints: set[str] = set()
    if not signer_blocks:
        raise ValidationError("keytool output did not identify an unambiguous AAB signer")
    for block in signer_blocks:
        leaf = re.search(
            r"(?ms)^Certificate #1:\s*(.*?)(?=^Certificate #[0-9]+:|\Z)", block
        )
        match = re.search(
            r"(?m)^\s*SHA256:\s*([0-9A-Fa-f:]{64,95})\s*$",
            leaf.group(1) if leaf else "",
        )
        if not match:
            raise ValidationError("keytool output lacks a leaf SHA-256 signer fingerprint")
        fingerprints.add(match.group(1).replace(":", "").lower())
    if len(fingerprints) != 1:
        raise ValidationError("AAB has multiple distinct leaf signing certificates")
    return fingerprints.pop()


def _verify_jar_signature(path: Path, *, cancellation: DefaultCancellation | None = None,
                          tools: AndroidValidationTools | None = None) -> bool | None:
    """Verify every signed AAB entry; permit only the expected untrusted-root warning."""

    if tools is not None:
        from .android_build_tools import AndroidValidationTools
        from ._desktop_android_build_protocol import require
        require(type(tools) is AndroidValidationTools)
        operation = tools.operation
        require(operation.tools is tools and cancellation is operation.guard)
        argv = operation.jarsigner_command(path, tools)
        from .android_build_tools import _inspection_operation
        inspection = _inspection_operation(operation)
        try:
            result = run_owned(argv, cwd=operation.root, environ=operation.command_environment(),
                               timeout=120, capture=True, output_limit=2 * 1024 * 1024,
                               cancellation=cancellation, **({"text": False} if inspection else {}))
            stdout, stderr = (operation.captured("jarsigner", result.stdout, result.stderr) if inspection
                              else (result.stdout, result.stderr))
            operation.returned("jarsigner", result.returncode)
        except BaseException as error:
            operation.command_error("jarsigner", error)
            raise
        tools.check()
        try:
            verified = _jar_signature_policy(result.returncode, stdout, stderr)
        except ValidationError as error:
            raise _OwnedAabSignatureError(str(error)) from None
        operation.signature_accepted(path, tools)
        return verified
    environment = _validation_environment()
    try:
        result = run_owned(
            ["jarsigner", "-verify", "-strict", str(path)],
            environ=environment,
            capture=True,
            timeout=120,
            cancellation=cancellation,
        )
    except ProcessError as error:
        if error.fatal:
            raise
        raise ValidationError("jarsigner could not complete final AAB verification") from None
    except FileNotFoundError:
        return None
    except (subprocess.TimeoutExpired, OSError) as error:
        raise ValidationError("jarsigner could not complete final AAB verification") from error
    return _jar_signature_policy(result.returncode, result.stdout, result.stderr)


def _jar_signature_policy(returncode: int, stdout: str, stderr: str) -> bool:
    """Unchanged strict warning/exit policy for CLI and owned Desktop readers."""
    output = (stdout + stderr).replace("\r\n", "\n")
    forbidden_warning = re.search(
        r"(?i)(?:expired|not yet valid|disabled algorithm|algorithm (?:is )?disabled|"
        r"algorithm constraints|"
        r"treated as unsigned|unsigned entr|weak algorithm|certificate (?:is )?revoked|"
        r"invalid signature|digest error|keyusage|extendedkeyusage|netscapecerttype)",
        output,
    )
    self_signed = re.search(
        r"(?im)^This jar contains entries whose signer certificate is self-signed\.\s*$",
        output,
    )
    untrusted_self_signed_chain = re.search(
        r"(?im)^This jar contains entries whose certificate chain is invalid\. Reason: "
        r"PKIX path building failed: .*unable to find valid certification path to requested "
        r"target\s*$",
        output,
    )
    strict_diagnostics = re.findall(
        r"(?im)^(This jar contains entries whose .+|The signer certificate .+)$",
        output,
    )
    allowed_diagnostics = all(
        re.fullmatch(
            r"This jar contains entries whose signer certificate is self-signed\.",
            diagnostic,
            re.I,
        )
        or re.fullmatch(
            r"This jar contains entries whose certificate chain is invalid\. Reason: "
            r"PKIX path building failed: .*unable to find valid certification path to requested "
            r"target",
            diagnostic,
            re.I,
        )
        for diagnostic in strict_diagnostics
    )
    warning_sections = re.findall(
        r"(?ims)^Warning:\s*\n(.*?)(?=\n(?:Error|Warning):|\nRe-run|\Z)", output
    )
    allowed_warning = re.compile(
        r"This jar contains signatures that do not include a timestamp\."
        r"(?: Without a timestamp, users may not be able to validate this jar after any of the "
        r"signer certificates expire \(as early as [0-9]{4}-[0-9]{2}-[0-9]{2}\)\.)?"
        r"(?:\nPOSIX file permission and/or symlink attributes detected\. These attributes "
        r"are ignored when signing and are not protected by the signature\.)?",
        re.I,
    )
    warnings_allowed = all(
        allowed_warning.fullmatch(section.strip()) for section in warning_sections
    )
    # OpenJDK aggregates several unrelated failures into exit bit 4. Permit it
    # only when the sole exceptional condition is the expected self-signed
    # Android upload certificate. A preceding ZIP structure pass rejects actual
    # symlink/special entries; only the exact bounded POSIX-attribute notice may
    # accompany the no-timestamp warning. Every validity/algorithm/content
    # warning still fails.
    if (
        returncode not in {0, 4}
        or not re.search(r"\bjar verified(?:, with signer errors)?\.\s*", output, re.I)
        or forbidden_warning
        or ("Warning:" in output and (not warning_sections or not warnings_allowed))
        or (
            returncode == 4
            and (
                not self_signed
                or not untrusted_self_signed_chain
                or not allowed_diagnostics
                or len(strict_diagnostics) != 2
            )
        )
    ):
        raise ValidationError("jarsigner rejected the final AAB signature or signed content")
    return True


def _canonicalize_aab_signature(path: Path, *, project_root: Path, execution_source=None,
                                cancellation: DefaultCancellation | None = None,
                                build_inputs: BuildInputs | None = None,
                                operation: AndroidBuildOperation | None = None) -> None:
    """Re-sign the final copy so JAR stream and central-directory views agree."""
    if operation is not None:
        from .android_build_operation import AndroidBuildOperation
        from ._desktop_android_build_protocol import require
        require(type(operation) is AndroidBuildOperation and operation.signing is not None
                and operation.root == project_root and cancellation is operation.guard
                and execution_source is None and build_inputs is operation.signing.materialization)
        operation.require(operation.inputs.config, cancellation)
        candidate = operation.files.signing_candidate
        require(candidate is not None and candidate.path == path)
        with candidate.native_signing_input():
            argv = operation.aab_sign_command(candidate)
            try:
                result = run_owned(argv, cwd=project_root, environ=operation.signing.command_environment(),
                                   capture=True, timeout=120, output_limit=2 * 1024 * 1024,
                                   cancellation=cancellation)
                operation.returned("aab-sign", result.returncode)
            except BaseException as error:
                operation.command_error("aab-sign", error)
                raise
            if result.returncode:
                operation.fail("signing-command-failed")
            operation.signing.command_inputs()
        return

    required = (
        "MOBILE_RELEASE_ANDROID_KEYSTORE_PATH",
        "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD",
        "MOBILE_RELEASE_ANDROID_KEY_ALIAS",
        "MOBILE_RELEASE_ANDROID_KEY_PASSWORD",
    )
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise ValidationError(
            "Android final signing inputs are incomplete: " + ", ".join(missing)
        )
    signing_environment = _validation_environment()
    for name in (
        "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD",
        "MOBILE_RELEASE_ANDROID_KEY_PASSWORD",
    ):
        signing_environment[name] = os.environ[name]

    def sign(keystore: Path, guard: DefaultCancellation) -> None:
        try:
            result = run_owned(
                ["jarsigner", "-keystore", str(keystore), "-storepass:env",
                 "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD", "-keypass:env",
                 "MOBILE_RELEASE_ANDROID_KEY_PASSWORD", str(path),
                 os.environ["MOBILE_RELEASE_ANDROID_KEY_ALIAS"]],
                environ=signing_environment, capture=True, timeout=120, cancellation=guard,
                execution_scope=None if execution_source is None else execution_source.new_scope(),
            )
        except ProcessError as error:
            if error.fatal:
                raise
            raise ValidationError("jarsigner could not canonicalize the final AAB signature") from None
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as error:
            raise ValidationError("jarsigner could not canonicalize the final AAB signature") from error
        if result.returncode:
            raise ValidationError("jarsigner could not canonicalize the final AAB signature")

    if build_inputs is not None:
        if type(build_inputs) is not BuildInputs:
            raise ValidationError("Android signing requires its original build-input owner")
        invocation = build_inputs.invocation
        guard = invocation.cancellation if cancellation is None else cancellation
        invocation.require(root=project_root, cancellation=guard, signing_lease=invocation.signing_lease)
        if invocation.child is not build_inputs or build_inputs.claimed:
            raise ValidationError("Android signing requires its live materialization")
        scratch = build_inputs.scratch
        snapshot = scratch.require_input("android-keystore")
        keystore = scratch.require(snapshot)
        if str(keystore) != os.environ["MOBILE_RELEASE_ANDROID_KEYSTORE_PATH"]:
            raise ValidationError("Android signing input differs from the selected materialization")
        sign(keystore, guard)
        scratch.require(snapshot)
    else:
        # A standalone caller has no materializer capability: select checked
        # bytes once instead of treating an environment pathname as admission.
        with finite_scratch(layout="signing-validation", cancellation=cancellation) as scratch:
            content = read_external_bytes(Path(os.environ["MOBILE_RELEASE_ANDROID_KEYSTORE_PATH"]),
                                          kind="private-general", project_root=project_root,
                                          cancellation=scratch.cancellation)
            snapshot = scratch.put("android-keystore", content)
            sign(scratch.require(snapshot), scratch.cancellation)
            scratch.require(snapshot)


def validate_aab_structure(path: Path, *, artifact: OriginalAndroidArtifact | None = None) -> list[str]:
    """Validate the bounded bundle layout without imposing current upload policy.

    Historical reuse additionally requires authenticated original validation and
    exact intent-bound bytes; this structure check alone is never upload authority.
    """
    if artifact is None:
        names = _validate_zip(path)
    else:
        from .android_zip_integrity import inspect_zip_integrity
        operation = _owned_artifact(path, artifact)
        from .android_build_tools import _inspection_operation
        inspection = _inspection_operation(operation)
        rejected = None
        with artifact.reader() as reader:
            try:
                if inspection:
                    _artifact_aab_directory_prelude(reader, artifact)
                integrity = inspect_zip_integrity(reader, archive_bytes=artifact.size, checkpoint=artifact.check)
                if inspection:
                    from .artifact_inspection import aab_directory_data
                    plan = integrity.metadata.plan
                    aab_directory_data(plan.entry_count, plan.central_directory.length, artifact.size, integrity.expanded_bytes)
            except AndroidZipError as error:
                # Finish the original reader before reporting a data finding.
                # A failed close still propagates and vetoes the finding.
                rejected = str(error)
        if rejected is not None:
            raise _OwnedAabStructureError(rejected)
        operation.zip_metadata = integrity.metadata
        names = []
        for entry in integrity.metadata.entries:
            operation.charge("zip-name-references", 1, MAX_ENTRY_COUNT)
            names.append(entry.name)
    try:
        require_aab_content_names(names)
    except AndroidZipError as error:
        if artifact is not None:
            raise _OwnedAabStructureError(str(error)) from None
        raise ValidationError(str(error)) from None
    return names


def _artifact_aab_directory_prelude(reader, artifact) -> None:
    """Same original tail/plan; reject before the larger central allocation."""
    from .android_zip import zip_tail_range, plan_zip_directory
    from .android_zip_integrity import _read_range
    from .artifact_inspection import aab_directory_data
    artifact.check()
    requested = zip_tail_range(artifact.size)
    tail = _read_range(reader, requested, artifact.size, artifact.check)
    plan = plan_zip_directory(artifact.size, tail)
    # Zero is only the prospective expansion charge. The actual integrity pass
    # independently checks every expanded byte and its returned total below.
    aab_directory_data(plan.entry_count, plan.central_directory.length, artifact.size, 0)
    artifact.check()


@dataclass(frozen=True, slots=True)
class ArtifactAabObservation:
    """Observed DATA only: no expected-policy, current-result or Store authority."""
    structure_ok: bool
    manifest: AndroidManifest | None = None
    signature_ok: bool | None = None
    signer_sha256: str | None = None
    manifest_failed: bool = False
    manifest_unavailable: bool = False
    signature_failed: bool = False
    signer_failed: bool = False


def inspect_artifact_aab(path: Path, *, artifact, cancellation: DefaultCancellation,
                         tools: AndroidValidationTools | None) -> ArtifactAabObservation:
    from .desktop_artifact_inspection import ArtifactInspectionOperation
    from .android_build_tools import AndroidValidationTools
    from ._desktop_android_build_protocol import require
    operation = _owned_artifact(path, artifact)
    require(type(operation) is ArtifactInspectionOperation and cancellation is operation.guard
            and tools is operation.tools and (tools is None or type(tools) is AndroidValidationTools))
    try:
        validate_aab_structure(path, artifact=artifact)
    except _OwnedAabStructureError:
        return ArtifactAabObservation(False)
    if tools is None:
        # Known absent native provider never selects the ordinary CLI fallback.
        return ArtifactAabObservation(True)
    from .android_manifest import ManifestInspectionError, parse_android_manifest
    manifest = None
    signature = None
    signer = None
    manifest_failed = manifest_unavailable = signature_failed = signer_failed = False
    with artifact.native_input() as original_path:
        try:
            text = _bundletool_manifest(original_path, cancellation=cancellation, tools=tools)
        except _OwnedAabManifestError:
            manifest_failed = True
        else:
            try:
                manifest = parse_android_manifest(text, cancellation=cancellation)
            except ManifestInspectionError as error:
                manifest_unavailable = error.reason == "runtime"
                manifest_failed = not manifest_unavailable
        try:
            signature = _verify_jar_signature(original_path, cancellation=cancellation, tools=tools)
        except _OwnedAabSignatureError:
            signature, signature_failed = False, True
        if signature is True:
            try:
                signer = _signer_fingerprint(original_path, cancellation=cancellation, tools=tools)
            except _OwnedAabSignerError:
                signer_failed = True
    return ArtifactAabObservation(True, manifest, signature, signer, manifest_failed,
                                  manifest_unavailable, signature_failed, signer_failed)


def validate_aab(
    path: Path,
    *,
    expected_application_id: str,
    release: ReleaseVersion,
    expected_fingerprint: str | None,
    require_tools: bool = False,
    check_signer: bool = True,
    cancellation: DefaultCancellation | None = None,
    artifact: OriginalAndroidArtifact | None = None,
    tools: AndroidValidationTools | None = None,
) -> list[Finding]:
    if artifact is not None:
        from ._desktop_android_build_protocol import require
        operation = _owned_artifact(path, artifact)
        from .android_build_operation import AndroidBuildOperation
        require(type(operation) is AndroidBuildOperation)
        require(tools is operation.tools and tools is not None and cancellation is operation.guard
                and require_tools is True and check_signer is operation.inputs.check_signer
                and expected_fingerprint == (operation.inputs.saved.configuration.upload_certificate_sha256 if check_signer else None)
                and (not check_signer or expected_fingerprint is not None)
                and expected_application_id == operation.inputs.saved.configuration.application_id
                and release is operation.inputs.release)
    elif tools is not None:
        raise ValidationError("Android tools require their original captured artifact")
    findings: list[Finding] = []
    try:
        names = validate_aab_structure(path) if artifact is None else validate_aab_structure(path, artifact=artifact)
        findings.append(
            Finding(
                "android.aab.structure",
                Status.PASS,
                f"Validated {len(names)} final AAB entries.",
                category="android-artifact",
            )
        )
    except ValidationError as error:
        fatal = fatal_lifetime_error(error, "Android artifact structure custody did not settle")
        if fatal is not None:
            raise fatal from None
        if artifact is not None and not isinstance(error, _OwnedAabStructureError):
            raise
        return [Finding("android.aab.structure", Status.FAIL, str(error), category="android-artifact")]

    if artifact is None:
        return _inspect_aab_contents(path, findings, expected_application_id=expected_application_id,
                                     release=release, expected_fingerprint=expected_fingerprint,
                                     require_tools=require_tools, check_signer=check_signer, cancellation=cancellation)
    # Exactly one original borrow spans every native reader; returning findings
    # cannot bypass its byte recheck or original consumer-settlement predicate.
    with artifact.native_input() as original_path:
        return _inspect_aab_contents(original_path, findings, expected_application_id=expected_application_id,
                                     release=release, expected_fingerprint=expected_fingerprint,
                                     require_tools=require_tools, check_signer=check_signer,
                                     cancellation=cancellation, tools=tools)


def _inspect_aab_contents(path: Path, findings: list[Finding], *, expected_application_id: str,
                          release: ReleaseVersion, expected_fingerprint: str | None, require_tools: bool,
                          check_signer: bool, cancellation: DefaultCancellation | None,
                          tools: AndroidValidationTools | None = None, current_tools=None) -> list[Finding]:
    if current_tools is not None:
        from .android_current_tools_macos import RegisteredCurrentTools
        if (type(current_tools) is not RegisteredCurrentTools or tools is not None
                or cancellation is not current_tools.guard or not require_tools or not check_signer):
            raise ValidationError("registered current-AAB input mismatch")
        current_tools.point()
    try:
        manifest = (current_tools.manifest(path) if current_tools is not None else
                    _bundletool_manifest(path, cancellation=cancellation) if tools is None else
                    _bundletool_manifest(path, cancellation=cancellation, tools=tools))
    except ValidationError as error:
        fatal = fatal_lifetime_error(error, "Android manifest custody did not settle")
        if fatal is not None:
            raise fatal from None
        if tools is not None and not isinstance(error, _OwnedAabManifestError):
            raise
        findings.append(
            Finding("android.aab.manifest", Status.FAIL, str(error), category="android-artifact")
        )
        manifest = None
    if manifest is None:
        findings.append(
            Finding(
                "android.aab.manifest",
                Status.FAIL if require_tools else Status.SKIP,
                "bundletool manifest inspection is unavailable.",
                category="android-artifact",
                remediation="Set MOBILE_RELEASE_BUNDLETOOL_JAR to the pinned bundletool JAR.",
            )
        )
    else:
        # Same policy for CLI and owned-artifact inspection. Root identity
        # cannot be established by finding expected text in a comment/descendant.
        from .android_manifest import validate_android_manifest
        findings.extend(validate_android_manifest(
            manifest, expected_application_id=expected_application_id, release=release,
            cancellation=cancellation,
        ))

    if not check_signer:
        signer_message = "AAB signer inspection is not applicable to unsigned offline preflight."
        if tools is not None:
            from ._desktop_android_build_protocol import SIGNER_MESSAGE
            signer_message = SIGNER_MESSAGE
        findings.append(
            Finding(
                "android.aab.signer",
                Status.SKIP,
                signer_message,
                category="android-artifact",
            )
        )
    else:
        try:
            signature_verified = (current_tools.signature(path) if current_tools is not None else
                                  _verify_jar_signature(path, cancellation=cancellation) if tools is None else
                                  _verify_jar_signature(path, cancellation=cancellation, tools=tools))
        except ValidationError as error:
            fatal = fatal_lifetime_error(error, "Android signature custody did not settle")
            if fatal is not None:
                raise fatal from None
            if tools is not None and not isinstance(error, _OwnedAabSignatureError):
                raise
            findings.append(
                Finding("android.aab.signature", Status.FAIL, str(error), category="android-artifact")
            )
            signature_verified = False
        if signature_verified is None:
            findings.append(
                Finding(
                    "android.aab.signature",
                    Status.FAIL if require_tools else Status.SKIP,
                    "jarsigner is unavailable for final AAB signature verification.",
                    category="android-artifact",
                )
            )
        elif signature_verified:
            findings.append(
                Finding(
                    "android.aab.signature",
                    Status.PASS,
                    "jarsigner verified all final AAB signed content.",
                    category="android-artifact",
                )
            )
        if signature_verified is not True:
            return findings
        try:
            fingerprint = (current_tools.fingerprint(path) if current_tools is not None else
                           _signer_fingerprint(path, cancellation=cancellation) if tools is None else
                           _signer_fingerprint(path, cancellation=cancellation, tools=tools))
        except ValidationError as error:
            fatal = fatal_lifetime_error(error, "Android signer custody did not settle")
            if fatal is not None:
                raise fatal from None
            if tools is not None and not isinstance(error, _OwnedAabSignerError):
                raise
            findings.append(
                Finding("android.aab.signer", Status.FAIL, str(error), category="android-artifact")
            )
            fingerprint = None
        if fingerprint is None:
            findings.append(
                Finding(
                    "android.aab.signer",
                    Status.FAIL if require_tools else Status.SKIP,
                    "AAB signer fingerprint could not be inspected.",
                    category="android-artifact",
                )
            )
        elif expected_fingerprint is None:
            findings.append(
                Finding(
                    "android.aab.signer",
                    Status.FAIL if require_tools else Status.SKIP,
                    "Approved upload certificate fingerprint is required to verify final AAB signing."
                    if require_tools
                    else "AAB signer fingerprint was inspected, but no approved upload certificate fingerprint is configured.",
                    category="android-artifact",
                )
            )
        elif not expected_fingerprint.strip() or fingerprint != expected_fingerprint.replace(":", "").lower():
            findings.append(
                Finding(
                    "android.aab.signer",
                    Status.FAIL,
                    "Final AAB signer fingerprint does not match the approved upload certificate.",
                    category="android-artifact",
                )
            )
        else:
            findings.append(
                Finding(
                    "android.aab.signer",
                    Status.PASS,
                    "Final AAB signer fingerprint is approved.",
                    category="android-artifact",
                )
            )
    return findings


def _bundle_task(module: str, variant: str) -> str:
    """The same existing core task policy for CLI and saved Desktop selection."""
    task_variant = variant[:1].upper() + variant[1:]
    return f"{module}:bundle{task_variant}" if module != ":" else f":bundle{task_variant}"


def run_android_build(config: ReleaseConfig, *, signed: bool, execution_source=None,
                      cancellation: DefaultCancellation | None = None,
                      build_inputs: BuildInputs | None = None,
                      operation: AndroidBuildOperation | None = None) -> dict[str, Path]:
    if operation is not None:
        from .android_build_operation import AndroidBuildOperation
        from ._desktop_android_build_protocol import require
        require(type(operation) is AndroidBuildOperation and type(signed) is bool
                and signed is (operation.signing is not None) and execution_source is None
                and (build_inputs is operation.signing.materialization if signed else build_inputs is None))
        operation.require(config, cancellation)
        argv = operation.gradle_command()
        try:
            result = run_owned(argv, cwd=config.root, environ=operation.command_environment(),
                               capture=False, timeout=45 * 60, cancellation=cancellation)
            operation.returned("gradle", result.returncode)
        except BaseException as error:
            operation.command_error("gradle", error)
            raise
        if result.returncode:
            operation.fail("command-failed")
        operation.tools.check()
        operation.check_inputs()
        operation.advance("capturing")
        if signed:
            candidate = operation.capture_signing_after()
            candidate.validate_integrity()
            operation.advance("signing")
            _canonicalize_aab_signature(candidate.path, project_root=config.root, cancellation=cancellation,
                                        build_inputs=build_inputs, operation=operation)
            captured = operation.finalize_signing_capture()
        else:
            captured = operation.capture_after()
        # Compatibility/diagnostic map only; Desktop consumes the original
        # operation.artifact(), never reopens this returned path as authority.
        return {"android-aab": captured.path}
    if build_inputs is not None:
        if type(build_inputs) is not BuildInputs:
            raise ValidationError("Android build requires its original build-input owner")
        invocation = build_inputs.invocation
        cancellation = invocation.cancellation if cancellation is None else cancellation
        invocation.require(root=config.root, cancellation=cancellation, signing_lease=invocation.signing_lease)
        if invocation.child is not build_inputs or build_inputs.claimed:
            raise ValidationError("Android build requires its live materialization")
    discovered = discover_project(config.root, include_git=False)
    module = selected_android_module(config, discovered)
    if not module:
        raise ValidationError("Android application module is ambiguous; configure android.module")
    variant = config.section("android").get("variant", "release")
    task = _bundle_task(module, variant)
    wrapper = config.project_path("gradlew")
    if not wrapper.is_file():
        raise ValidationError("Gradle wrapper is missing")
    release = config.release_version()
    with private_build_directory(config, "android", cancellation=cancellation) as build_directory:
        output = build_directory.path
        cancellation = build_directory.cancellation
        env = os.environ.copy()
        env["MOBILE_RELEASE_REQUIRE_SIGNING"] = "true" if signed else "false"
        # The committed release source is authoritative. Never let ambient CI
        # counters silently replace the reviewed version while Gradle evaluates.
        env["MOBILE_RELEASE_VERSION_NAME"] = release.name
        env["MOBILE_RELEASE_BUILD_NUMBER"] = str(release.build)
        try:
            result = run_owned(
                [str(wrapper), "--no-daemon", "--stacktrace", task],
                cwd=config.root,
                environ=env,
                capture=False,
                timeout=45 * 60,
                cancellation=cancellation,
                execution_scope=None if execution_source is None else execution_source.new_scope(),
            )
        except subprocess.TimeoutExpired as error:
            raise ValidationError("Android release build exceeded 45 minutes") from error
        except OSError as error:
            raise ValidationError(
                f"Failed to execute Android release build: {error.strerror or type(error).__name__}"
            ) from error
        if result.returncode:
            raise ValidationError(f"Android release task failed: {task}")

        build_directory.check()
        module_relative = module.lstrip(":").replace(":", "/") or "."
        module_dir = config.project_path(module_relative)
        bundle_matches = sorted((module_dir / "build/outputs/bundle" / variant).glob("*.aab"))
        if len(bundle_matches) != 1:
            raise ValidationError(
                f"expected exactly one {variant} AAB, found {len(bundle_matches)} under {module_dir}"
            )
        bundle_source = config.project_path(str(bundle_matches[0]))
        if not bundle_source.is_file():
            raise ValidationError("release AAB output must be a regular file")
        aab = output / "app-release.aab"
        if aab.is_symlink():
            raise ValidationError("normalized AAB destination must not be a symlink")
        build_directory.check()
        shutil.copy2(bundle_source, aab)
        build_directory.check()
        if signed:
            _canonicalize_aab_signature(aab, project_root=config.root, execution_source=execution_source,
                                        cancellation=cancellation, build_inputs=build_inputs)
        result_paths = {"android-aab": aab}
        mapping = module_dir / "build/outputs/mapping" / variant / "mapping.txt"
        mapping = config.project_path(str(mapping))
        if mapping.is_file():
            destination = output / "mapping.txt"
            if mapping.is_symlink() or destination.is_symlink():
                raise ValidationError("R8 mapping source/destination must not be a symlink")
            build_directory.check()
            shutil.copy2(mapping, destination)
            build_directory.check()
            result_paths["android-mapping"] = destination
        native_candidates = sorted(
            path
            for path in (module_dir / "build/outputs").rglob("*.zip")
            if "native" in path.name.lower() and variant.lower() in str(path).lower()
        )
        if len(native_candidates) > 1:
            raise ValidationError("multiple native-symbol archives were produced")
        if native_candidates:
            native_source = config.project_path(str(native_candidates[0]))
            if not native_source.is_file():
                raise ValidationError("native-symbol output must be a regular file")
            destination = output / "native-symbols.zip"
            if native_source.is_symlink() or destination.is_symlink():
                raise ValidationError("native-symbol source/destination must not be a symlink")
            build_directory.check()
            shutil.copy2(native_source, destination)
            build_directory.check()
            result_paths["android-native-symbols"] = destination
        return result_paths
