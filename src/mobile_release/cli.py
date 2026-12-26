from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import stat
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import __version__
from .errors import MobileReleaseError, ValidationError

# CLI construction and --help/--version must not pay for Store, native, or
# filesystem-heavy modules. Names remain real module attributes on first use,
# so existing imports and patch points keep their original identities.
_LAZY_EXPORTS: dict[str, tuple[tuple[str, str], ...]] = {
    ".android": (
        ("validate_aab", "validate_aab"),
        ("validate_aab_structure", "validate_aab_structure"),
    ),
    ".build_inputs": (
        ("finite_scratch", "finite_scratch"),
        ("invocation_custody", "invocation_custody"),
    ),
    ".cancellation": (("CleanupScope", "CleanupScope"),),
    ".config": (
        ("ConfigurationError", "ConfigurationError"),
        ("default_config", "default_config"),
        ("load_config", "load_config"),
    ),
    ".config_payloads": (
        ("append_ignore_lines", "append_ignore_lines"),
        ("serialize_config_data", "serialize_config_data"),
    ),
    ".credentials": (("credential_findings", "credential_findings"),),
    ".discovery": (
        ("discover_project", "discover_project"),
        ("git_context", "git_context"),
    ),
    ".init_transaction": (
        ("IGNORE_LINES", "IGNORE_LINES"),
        ("InitInterrupted", "InitInterrupted"),
        ("InitWorkspace", "InitWorkspace"),
        ("validate_paths", "validate_paths"),
    ),
    ".initialization_payloads": (("_metadata_skeleton", "metadata_skeleton"),),
    ".ios": (
        ("SigningValidityInterval", "SigningValidityInterval"),
        ("ipa_signing_evidence", "ipa_signing_evidence"),
        ("validate_ipa_current_signing", "validate_ipa_current_signing"),
        ("validate_ipa_structure", "validate_ipa_structure"),
        ("validate_preparation_signing_time", "validate_preparation_signing_time"),
    ),
    ".ios_artifacts": (
        ("inspect_ios_artifact_set", "inspect_ios_artifact_set"),
        ("snapshot_ios_artifacts", "snapshot_ios_artifacts"),
    ),
    ".metadata": (
        ("build_metadata_archive", "build_metadata_archive"),
        ("metadata_findings", "metadata_findings"),
    ),
    ".preflight": (
        ("doctor", "doctor"),
        ("preflight", "preflight"),
    ),
    ".provenance": (
        ("artifact_records", "artifact_records"),
        ("build_candidate_manifest", "build_candidate_manifest"),
        ("build_operation_intent", "build_operation_intent"),
        ("build_receipt", "build_receipt"),
        ("copy_immutable_file", "copy_immutable_file"),
        ("load_candidate_manifest", "load_candidate_manifest"),
        ("load_evidence", "load_evidence"),
        ("load_operation_intent", "load_operation_intent"),
        ("load_release_receipt", "load_release_receipt"),
        ("load_store_receipt", "load_store_receipt"),
        ("sha256_file", "sha256_file"),
        ("validate_candidate_intent_binding", "validate_candidate_intent_binding"),
        ("validate_candidate_raw_binding", "validate_candidate_raw_binding"),
        ("validate_evidence_context", "validate_evidence_context"),
        ("validate_evidence_output_path", "validate_evidence_output_path"),
        ("validate_immutable_copy", "validate_immutable_copy"),
        ("validate_operation_intent_context", "validate_operation_intent_context"),
        ("validate_receipt_chain", "validate_receipt_chain"),
        ("validate_receipt_raw_binding", "validate_receipt_raw_binding"),
        ("validate_store_receipt", "validate_store_receipt"),
        ("verify_sealed", "verify_sealed"),
        ("workflow_authority", "workflow_authority"),
        ("write_evidence", "write_evidence"),
    ),
    ".reporting": (
        ("FAILING_STATUSES", "FAILING_STATUSES"),
        ("Finding", "Finding"),
        ("Report", "Report"),
        ("Status", "Status"),
    ),
    ".stores": (
        ("StoreLaneReadback", "StoreLaneReadback"),
        ("StoreRequest", "StoreRequest"),
        ("close_store_operation_resources", "close_store_operation_resources"),
        ("complete_store_operation", "complete_store_operation"),
        ("execute_store_operation", "execute_store_operation"),
        ("guard_ci_mutation", "guard_ci_mutation"),
        ("new_store_lane_evidence", "new_store_lane_evidence"),
        ("prepare_store_operation", "prepare_store_operation"),
    ),
    ".tooling": (("resolve_tooling_root", "resolve_tooling_root"),),
    ".workflow": (("authenticate_operation_intent", "authenticate_operation_intent"),),
    ".workflow_payloads": (
        ("MissingWorkflowPlaceholder", "MissingWorkflowPlaceholder"),
        ("TOOLING_REPOSITORY_RE", "TOOLING_REPOSITORY_RE"),
        ("normalize_tooling_reference", "normalize_tooling_reference"),
        ("pinned_schema_reference", "pinned_schema_reference"),
        ("render_workflow_caller", "render_workflow_caller"),
    ),
    "._profile_callers": (("first_primary_context", "first_primary_context"),),
}
_LAZY_IMPORTS = {
    alias: (module_name, attribute)
    for module_name, exports in _LAZY_EXPORTS.items()
    for alias, attribute in exports
}


def _load_module(module_name: str) -> None:
    """Import one command dependency and preserve any already-patched names."""
    module = importlib.import_module(module_name, __package__)
    for alias, attribute in _LAZY_EXPORTS[module_name]:
        if alias not in globals():
            globals()[alias] = getattr(module, attribute)


def __getattr__(name: str) -> Any:
    export = _LAZY_IMPORTS.get(name)
    if export is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    _load_module(export[0])
    return globals()[name]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_IMPORTS))


DEFAULT_CONFIG = "release/mobile-release.json"
_STORE_CONSOLE_HINT = "For the App Store Connect and Google Play dashboards, open Store Console in Desktop."


def _add_config_argument(parser: argparse.ArgumentParser, *, optional: bool = False) -> None:
    parser.add_argument("--config", default=None if optional else DEFAULT_CONFIG)


def _add_report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("human", "json"), default="human")
    parser.add_argument("--output", type=Path)


def _add_platform_argument(
    parser: argparse.ArgumentParser, *, allow_both: bool = True, default: str = "both"
) -> None:
    choices = ("android", "ios", "both") if allow_both else ("android", "ios")
    parser.add_argument("--platform", choices=choices, default=default)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mobile-release",
        description="Fail-early Android/iOS Store release validation and exact-build orchestration.",
        epilog=(
            f"{_STORE_CONSOLE_HINT} Browsing is read-only by default. "
            "A live Play snapshot requires consent for a "
            "temporary edit. Publishing a review reply requires explicit approval."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    init_parser = commands.add_parser("init", help="Discover a project and propose thin configuration.")
    init_parser.add_argument("--root", type=Path, default=Path.cwd())
    init_parser.add_argument(
        "--config", default=DEFAULT_CONFIG,
        help="Apply requires release/mobile-release.json because generated workflow callers use that fixed path.",
    )
    init_mode = init_parser.add_mutually_exclusive_group()
    init_mode.add_argument("--apply", action="store_true")
    init_mode.add_argument("--recover", action="store_true", help="Recover interrupted initialization without building or contacting Stores.")
    init_parser.add_argument("--force", action="store_true")
    init_parser.add_argument("--tooling-sha", help="Full shared-tool commit used in caller templates.")
    init_parser.add_argument(
        "--tooling-repository",
        help="GitHub OWNER/REPO containing the pinned reusable workflows.",
    )
    init_parser.add_argument("--template-dir", type=Path)

    doctor_parser = commands.add_parser("doctor", help="Run quick secretless configuration discovery.")
    _add_config_argument(doctor_parser)
    _add_platform_argument(doctor_parser)
    _add_report_arguments(doctor_parser)

    credential_parser = commands.add_parser(
        "credentials", help="List exactly which external credentials/assets are configured or missing."
    )
    _add_config_argument(credential_parser)
    _add_platform_argument(credential_parser)
    credential_parser.add_argument(
        "--stage", choices=("candidate", "external-testing", "production", "all"), default="all"
    )
    credential_parser.add_argument("--credentials-file", type=Path)
    credential_parser.add_argument("--credentials-from-env", action="store_true")
    credential_parser.add_argument("--github", action="store_true")
    _add_report_arguments(credential_parser)

    preflight_parser = commands.add_parser(
        "preflight", help="Run offline, signing, or read-only online release validation."
    )
    _add_config_argument(preflight_parser)
    _add_platform_argument(preflight_parser)
    mode = preflight_parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true")
    mode.add_argument("--signing", action="store_true")
    mode.add_argument("--online", action="store_true")
    build_group = preflight_parser.add_mutually_exclusive_group()
    build_group.add_argument("--run-builds", dest="run_builds", action="store_true")
    build_group.add_argument("--skip-builds", dest="run_builds", action="store_false")
    preflight_parser.set_defaults(run_builds=True)
    preflight_parser.add_argument("--credentials-file", type=Path)
    preflight_parser.add_argument("--credentials-from-env", action="store_true")
    preflight_parser.add_argument("--require-tools", action="store_true")
    preflight_parser.add_argument("--local-project-checks", action="store_true",
        help="Run Android local prerequisites and configured project checks without Store setup; requires --offline --skip-builds and no credential/artifact options. Project commands may have file/network effects.")
    preflight_parser.add_argument(
        "--artifact",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="Validate an already-built normalized artifact.",
    )
    _add_report_arguments(preflight_parser)

    local_parser = commands.add_parser("local-signing", help="Inspect or recover account-local signing ownership; never contact Stores.")
    local_commands = local_parser.add_subparsers(dest="local_signing_command", required=True)
    local_commands.add_parser("status", help="Show sanitized account lease/recovery status.")
    local_recover = local_commands.add_parser("recover", help="Reconcile original owned resources after all account signing work is idle.")
    local_recover.add_argument("--session", required=True)
    local_recover.add_argument("--confirm", required=True)
    local_recover.add_argument("--manual", action="store_true", help="Hold the lease during exceptional owner inspection; requires an interactive TTY.")

    deliver_parser = commands.add_parser(
        "deliver",
        help="Run cross-platform direct Google Play or App Store Connect delivery phases (#79).",
    )
    deliver_parser.add_argument("--provider", choices=("google-play", "app-store-connect"), required=True)
    deliver_parser.add_argument("--phase", choices=("preflight", "prepare", "execute", "reconcile"), required=True)
    deliver_parser.add_argument("--package-name", help="Google Play Android package name.")
    deliver_parser.add_argument("--track", default="internal", help="Google Play track (default: internal).")
    deliver_parser.add_argument("--release-status", default="draft", help="Google Play release status (production allows draft only).")
    deliver_parser.add_argument("--artifact", type=Path, help="Path to local .aab/.apk/.ipa artifact.")
    deliver_parser.add_argument("--artifact-kind", choices=("aab", "apk"), default="aab")
    deliver_parser.add_argument("--mapping", type=Path, help="Optional ProGuard/R8 mapping.txt file.")
    deliver_parser.add_argument("--app-id", help="App Store Connect numeric/opaque app ID.")
    deliver_parser.add_argument(
        "--operation",
        choices=("testflight-beta-notes", "testflight-group-assign", "app-store-version-manual-draft", "ipa-build-upload"),
        help="App Store Connect delivery operation.",
    )
    deliver_parser.add_argument("--version-string", help="App Store version string (e.g., 1.2.3).")
    deliver_parser.add_argument("--build-version", help="App Store CFBundleVersion string (defaults to Info.plist or --version-string).")
    deliver_parser.add_argument("--platform-name", default="IOS", help="App Store platform (IOS, MAC_OS, TV_OS, VISION_OS).")
    deliver_parser.add_argument("--beta-localization-id", help="TestFlight betaBuildLocalization ID.")
    deliver_parser.add_argument("--whats-new", help="TestFlight beta testing notes.")
    deliver_parser.add_argument("--beta-group-id", help="TestFlight betaGroup ID.")
    deliver_parser.add_argument("--build-id", help="App Store Connect build ID.")
    deliver_parser.add_argument("--build-upload-id", help="App Store Connect buildUpload ID (for reconcile).")
    deliver_parser.add_argument("--app-store-version-id", help="App Store Connect version ID (for reconcile).")
    deliver_parser.add_argument("--expected-version-code", type=int, help="Expected Google Play versionCode (for reconcile).")
    deliver_parser.add_argument("--allow-store-uploads", action="store_true", help="Explicit #82 storeUploads capability opt-in.")
    deliver_parser.add_argument("--confirm-digest", help="Exact SHA-256 confirmation digest returned by prepare.")
    deliver_parser.add_argument("--explicit-confirm", action="store_true", help="Confirm live Store execution.")
    deliver_parser.add_argument("--production-confirm", action="store_true", help="Separate confirmation for production draft targets.")
    deliver_parser.add_argument("--production-target-echo", help="Exact target echo required for production confirmation.")
    deliver_parser.add_argument("--allow-unverified-ipa-upload", action="store_true", help="Explicit opt-in for unverified_until_live_64 ASC IPA upload API.")
    deliver_parser.add_argument("--credentials-stdin", action="store_true", help="Read JSON {\"accessToken\": \"...\"} strictly from stdin.")
    deliver_parser.add_argument("--format", choices=("human", "json"), default="json")

    inputs_parser = commands.add_parser(
        "build-inputs", help="Inspect or recover owned project build inputs; never build or contact Stores.",
        allow_abbrev=False,
    )
    inputs_commands = inputs_parser.add_subparsers(dest="build_inputs_command", required=True)
    inputs_status = inputs_commands.add_parser(
        "status", help="Show bounded project input/recovery status.", allow_abbrev=False,
    )
    inputs_status.add_argument("--root", type=Path, required=True)
    inputs_recover = inputs_commands.add_parser(
        "recover", help="Restore only recorded owned inputs after original workers are idle.", allow_abbrev=False,
    )
    inputs_recover.add_argument("--root", type=Path, required=True)
    inputs_recover.add_argument("--session", required=True, help="Exact 32-lowercase-hex session from status.")
    inputs_recover.add_argument(
        "--confirm", required=True, help="Must be project-build-inputs-are-idle-and-restore-owned-state.",
    )
    inputs_recover.add_argument(
        "--manual", action="store_true",
        help="Require interactive confirmation of original-worker quiescence; never bypass filesystem ownership.",
    )

    status_parser = commands.add_parser(
        "status", help="Verify local immutable candidate/promotion evidence without Store mutation."
    )
    _add_config_argument(status_parser)
    status_parser.add_argument("--candidate-manifest", type=Path)
    status_parser.add_argument("--receipt", action="append", type=Path, default=[])
    _add_report_arguments(status_parser)

    explain_parser = commands.add_parser("explain", help="Explain a stable release contract topic.")
    _add_config_argument(explain_parser, optional=True)
    explain_parser.add_argument(
        "topic",
        nargs="?",
        choices=("lifecycle", "credentials", "configuration", "safety"),
        default="lifecycle",
    )

    ci_parser = commands.add_parser("ci", help="Guarded exact-build Store orchestration for CI only.")
    ci_commands = ci_parser.add_subparsers(dest="ci_command", required=True)
    for name in ("candidate", "external-testing", "production-submit"):
        ci = ci_commands.add_parser(name)
        _add_config_argument(ci)
        _add_platform_argument(ci, allow_both=False, default="android")
        ci.add_argument("--output-dir", type=Path, required=True)
        ci.add_argument("--confirm", required=True)
        operation_mode = ci.add_mutually_exclusive_group()
        operation_mode.add_argument("--prepare-operation", action="store_true")
        operation_mode.add_argument("--validate-operation-intent", action="store_true")
        operation_mode.add_argument("--execute-store", action="store_true")
        ci.add_argument("--operation-intent", type=Path)
        ci.add_argument("--recovery-run-id")
        ci.add_argument("--recovery-confirmation")
        ci.add_argument("--store-receipt", type=Path)
        ci.add_argument("--artifact", action="append", default=[], metavar="NAME=PATH")
        ci.add_argument("--candidate-manifest", type=Path)
        ci.add_argument("--candidate-receipt", type=Path)
        ci.add_argument("--external-receipt", type=Path)
        ci.add_argument("--candidate-operation-intent", type=Path)
        ci.add_argument("--external-operation-intent", type=Path)
    return parser


def _platforms(value: str, enabled: Iterable[str]) -> tuple[str, ...]:
    return tuple(enabled) if value == "both" else (value,)


def _parse_artifacts(values: Iterable[str], root: Path) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        if "=" not in value:
            raise ValidationError(f"artifact must use NAME=PATH syntax: {value}")
        name, path_value = value.split("=", 1)
        if not name or name in result or not path_value:
            raise ValidationError(f"artifact name/path is empty or duplicated: {name!r}")
        path = Path(path_value).expanduser()
        if not path.is_absolute():
            path = root / path
        result[name] = Path(os.path.abspath(path))
    return result


def _repository_path(
    config: Any,
    value: Path,
    *,
    label: str,
    must_exist: bool = False,
) -> Path:
    _load_module(".config")
    try:
        candidate = config.project_path(os.fspath(value))
    except ConfigurationError as error:
        raise ValidationError(
            f"{label} must remain inside the repository without symbolic links"
        ) from error
    if must_exist and not candidate.exists():
        raise ValidationError(f"{label} does not exist")
    return candidate


def _emit(report: Report, args: argparse.Namespace, config: Any) -> int:
    _load_module(".reporting")
    report.emit(output_format=args.format, output=args.output, root=config.root)
    return 0 if report.ok else 1


def _find_template_dir(root: Path, explicit: Path | None) -> Path | None:
    _load_module(".tooling")
    del root
    if explicit:
        candidate = explicit.expanduser().absolute()
        return candidate if candidate.is_dir() else None
    tooling_root = resolve_tooling_root()
    template_dir = tooling_root / "templates/workflows" if tooling_root else None
    return template_dir if template_dir and template_dir.is_dir() else None


def _lexical_project_path(root: Path, value: str | Path) -> Path:
    candidate = Path(os.path.abspath(os.fspath(root / value))).expanduser()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise ValidationError("init destinations must remain inside the project") from error
    return candidate


def _validate_init_destination(
    root: Path, destination: Path, *, force: bool, label: str
) -> None:
    relative = destination.relative_to(root)
    current = root
    for index, part in enumerate(relative.parts):
        current = current / part
        if current.is_symlink():
            raise ValidationError(f"refusing to write {label} through symbolic link: {current}")
        if index < len(relative.parts) - 1 and current.exists() and not current.is_dir():
            raise ValidationError(f"{label} parent is not a directory: {current}")
    if destination.exists() and not force:
        raise ValidationError(f"refusing to overwrite {label}: {destination}")
    if destination.exists() and not destination.is_file():
        raise ValidationError(f"{label} destination is not a regular file: {destination}")


def _init_proposal(root: Path, *, include_git: bool = True) -> tuple[dict[str, Any], dict[str, Any]]:
    _load_module(".config")
    _load_module(".discovery")
    discovered = discover_project(root, include_git=include_git)
    proposed = default_config(root, discovered)
    if not any(proposed[platform].get("enabled") for platform in ("android", "ios")):
        raise ValidationError("no supported Android application or iOS application project was discovered")
    return discovered, proposed


def _init(args: argparse.Namespace) -> int:
    _load_module(".init_transaction")
    root = args.root.expanduser().resolve()
    if args.apply and _lexical_project_path(root, args.config) != root / DEFAULT_CONFIG:
        raise ValidationError(
            "init --apply requires --config release/mobile-release.json; "
            "generated workflow callers use that fixed project path"
        )
    if not args.apply and not args.recover:
        discovered, proposed = _init_proposal(root)
        print(json.dumps({"discovery": discovered, "proposedConfiguration": proposed}, indent=2))
        return 0
    try:
        with InitWorkspace(root) as workspace:
            if args.recover:
                try:
                    outcome = workspace.recover()
                except KeyboardInterrupt as error:
                    raise InitInterrupted("init recovery interrupted; preserve private state and run init --recover again") from error
                result = {"recovery": outcome, "requiresReview": True}
            else:
                workspace.require_clean()
                _, proposed = _init_proposal(root, include_git=False)
                result = _init_apply(args, root, proposed, workspace)
        print(json.dumps(result, indent=2))
        return 0
    except OSError as error:
        raise ValidationError(
            "init filesystem operation failed; preserve any private transaction state and use init --recover"
        ) from error


def _init_apply(args: argparse.Namespace, root: Path, proposed: dict[str, Any], workspace: InitWorkspace) -> dict[str, Any]:
    _load_module(".config_payloads")
    _load_module(".init_transaction")
    _load_module(".initialization_payloads")
    _load_module(".workflow_payloads")
    config_path = _lexical_project_path(root, args.config)
    template_dir = _find_template_dir(root, args.template_dir)
    if template_dir is None:
        raise ValidationError("workflow caller templates are unavailable")
    repository, tooling_sha = normalize_tooling_reference(args.tooling_repository, args.tooling_sha)
    proposed["$schema"] = pinned_schema_reference(repository, tooling_sha)
    sources = sorted(template_dir.glob("*.yml"))
    if not 1 <= len(sources) <= 64:
        raise ValidationError("workflow caller template directory must contain 1–64 callers")
    prepared: list[tuple[Path, bytes, str]] = [
        (config_path, serialize_config_data(proposed), "configuration")
    ]
    for source in sources:
        if source.is_symlink() or not source.is_file():
            raise ValidationError(f"workflow caller template is not a regular file: {source}")
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValidationError("workflow caller template must be a regular file")
            data = handle.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValidationError("workflow caller template exceeds 1 MiB")
        try:
            rendered = render_workflow_caller(data, repository, tooling_sha)
        except MissingWorkflowPlaceholder as error:
            raise ValidationError(f"workflow caller template lacks required placeholder(s): {source}") from error
        destination = _lexical_project_path(root, root / ".github/workflows" / source.name)
        prepared.append((destination, rendered, "workflow caller"))
    metadata_paths = [_lexical_project_path(root, path) for path in _metadata_skeleton(proposed)]
    gitignore = root / ".gitignore"
    paths = [path for path, _, _ in prepared] + metadata_paths + [gitignore]
    validate_paths([path.relative_to(root).as_posix() for path in paths])
    for path, _, label in prepared:
        _validate_init_destination(root, path, force=args.force, label=label)
    for path in metadata_paths + [gitignore]:
        _validate_init_destination(root, path, force=True, label="metadata skeleton" if path != gitignore else "root .gitignore")
    observed = {path: workspace.observe(path.relative_to(root).as_posix(), limit=1024 * 1024 if path == gitignore else 8 * 1024**2)
                for path in paths}
    for path, _, label in prepared:
        if observed[path].before is not None and not args.force:
            raise ValidationError(f"refusing to overwrite {label} observed during planning; use --force only after review")
    before_ignore = observed[gitignore].data or b""
    ignore_text = append_ignore_lines(before_ignore, IGNORE_LINES)
    desired = [(path, payload) for path, payload, _ in prepared]
    desired += [(path, None if observed[path].before is not None else b"") for path in metadata_paths]
    desired.append((gitignore, ignore_text))
    changes, created, updated = [], [], []
    for path, payload in desired:
        item = observed[path]
        if payload == item.data and item.before is not None:
            payload = None  # Idempotent force never replaces an identical inode.
        changes.append((item, payload))
        if payload is not None:
            (created if item.before is None else updated).append(item.path)
    workspace.apply(changes)
    return {"created": created, "updated": updated, "requiresReview": True}


def _doctor(args: argparse.Namespace) -> int:
    _load_module(".config")
    _load_module(".preflight")
    config = load_config(args.config)
    return _emit(
        doctor(config, _platforms(args.platform, config.enabled_platforms)), args, config
    )


def _credentials(args: argparse.Namespace) -> int:
    _load_module(".config")
    _load_module(".credentials")
    _load_module(".reporting")
    config = load_config(args.config)
    report = Report("credentials", context={"stage": args.stage})
    report.extend(
        credential_findings(
            config,
            stage=args.stage,
            credentials_file=args.credentials_file,
            credentials_from_env=args.credentials_from_env,
            github=args.github,
            platforms=_platforms(args.platform, config.enabled_platforms),
        )
    )
    return _emit(report, args, config)


def _preflight(args: argparse.Namespace) -> int:
    _load_module(".config")
    _load_module(".preflight")
    mode = "signing" if args.signing else "online" if args.online else "offline"
    local_checks = bool(getattr(args, "local_project_checks", False))
    if local_checks and (mode != "offline" or not args.offline or args.run_builds or args.artifact
            or args.credentials_file is not None or args.credentials_from_env or args.require_tools):
        raise ValidationError("--local-project-checks requires --offline --skip-builds and no artifact or credential options")
    config = load_config(args.config)
    artifacts = _parse_artifacts(args.artifact, config.root)
    for name, path in tuple(artifacts.items()):
        artifacts[name] = _repository_path(
            config, path, label=f"preflight artifact {name}", must_exist=True
        )
    result = preflight(
        config,
        mode=mode,
        platforms=_platforms(args.platform, config.enabled_platforms),
        run_builds=args.run_builds and mode != "online",
        artifacts=None if local_checks and not args.artifact else artifacts,
        credentials_file=args.credentials_file,
        credentials_from_env=args.credentials_from_env,
        require_tools=args.require_tools,
        scope="local-project" if local_checks else "release",
    )
    return _emit(result, args, config)


def _status(args: argparse.Namespace) -> int:
    _load_module(".config")
    _load_module(".provenance")
    _load_module(".reporting")
    config = load_config(args.config)
    report = Report("status")
    candidate: dict[str, Any] | None = None
    candidate_payload: dict[str, Any] | None = None
    if args.candidate_manifest:
        try:
            candidate = load_candidate_manifest(args.candidate_manifest)
            candidate_intent = load_operation_intent(_evidence_intent_path(args.candidate_manifest, "candidate"))
            validate_candidate_intent_binding(candidate, operation_intent=candidate_intent)
            candidate_payload = verify_sealed(candidate)
            version = config.release_version()
            if candidate_payload.get("version") != {
                "marketing": version.name,
                "build": version.build,
            }:
                raise ValidationError("candidate version does not match committed configuration")
            report.add(
                "evidence.candidate", Status.PASS, "Candidate manifest integrity is valid.", category="evidence"
            )
        except MobileReleaseError as error:
            report.add("evidence.candidate", Status.FAIL, str(error), category="evidence")
            candidate = None
            candidate_payload = None
    receipts: dict[tuple[str, str], dict[str, Any]] = {}
    intents: dict[tuple[str, str], dict[str, Any]] = {}
    receipt_candidate_hashes: set[str] = set()
    for index, path in enumerate(args.receipt):
        try:
            receipt = load_release_receipt(path)
            payload = verify_sealed(receipt)
            key = (payload["platform"], payload["stage"])
            if key in receipts:
                raise ValidationError(
                    f"duplicate {payload['platform']} {payload['stage']} receipt"
                )
            if candidate and payload.get("candidateManifestSha256") != candidate["integrity"]["sha256"]:
                raise ValidationError("receipt is not bound to the supplied candidate manifest")
            intent = load_operation_intent(_evidence_intent_path(path, payload["stage"]))
            receipts[key] = receipt
            intents[key] = intent
            receipt_candidate_hashes.add(payload["candidateManifestSha256"])
            report.add(
                f"evidence.receipt.{index}", Status.PASS, f"Receipt integrity is valid: {path.name}", category="evidence"
            )
        except MobileReleaseError as error:
            report.add(f"evidence.receipt.{index}", Status.FAIL, str(error), category="evidence")
    if len(receipt_candidate_hashes) > 1:
        report.add(
            "evidence.chain.candidates",
            Status.FAIL,
            "Provided receipts refer to different candidate manifests.",
            category="evidence",
        )
    if receipts and candidate is None:
        report.add(
            "evidence.chain.candidate",
            Status.MISSING,
            "A candidate manifest is required to verify the receipt chain.",
            category="evidence",
        )
    elif receipts and candidate is not None and candidate_payload is not None:
        platforms = set(candidate_payload.get("platforms", {}))
        receipt_platforms = {platform for platform, _stage in receipts}
        if len(platforms) != 1 or receipt_platforms != platforms:
            report.add(
                "evidence.chain.platform",
                Status.FAIL,
                "Receipt platforms do not exactly match the candidate manifest.",
                category="evidence",
            )
        else:
            platform = next(iter(platforms))
            try:
                validate_receipt_chain(
                    candidate_manifest=candidate,
                    candidate_receipt=receipts.get((platform, "candidate")),
                    external_receipt=receipts.get((platform, "external-testing")),
                    production_receipt=receipts.get((platform, "production-submit")),
                    platform=platform,
                    config=config,
                    candidate_intent=candidate_intent,
                    external_intent=intents.get((platform, "external-testing")),
                    production_intent=intents.get((platform, "production-submit")),
                )
                report.add(
                    "evidence.chain",
                    Status.PASS,
                    "Candidate and receipt predecessor chain is valid.",
                    category="evidence",
                )
            except MobileReleaseError as error:
                report.add("evidence.chain", Status.FAIL, str(error), category="evidence")
    if not args.candidate_manifest and not args.receipt:
        report.add(
            "evidence.none",
            Status.MISSING,
            "Provide --candidate-manifest and/or --receipt.",
            category="evidence",
        )
    return _emit(report, args, config)


EXPLANATIONS = {
    "lifecycle": (
        "configure → doctor → offline preflight → signing preflight → online preflight → "
        "build once → validate → internal upload → exact-build external promotion → "
        "production draft/submission → human go-live"
    ),
    "configuration": (
        "The application owns release/mobile-release.json. Values discovered from Gradle/Xcode are "
        "not duplicated; security policy such as Store IDs, tracks, signer fingerprints, and review "
        "classification remains explicit and reviewed."
    ),
    "credentials": (
        "Credentials are stage- and capability-scoped. Run `mobile-release credentials` for names and "
        "status only; values are never printed or stored in release evidence."
    ),
    "safety": (
        "Only candidate builds. External and production consume exact immutable Store build IDs. "
        "Android production ends as draft and Apple submission disables automatic release."
    ),
}


def _explain(args: argparse.Namespace) -> int:
    _load_module(".config")
    if args.config:
        load_config(args.config)
    print(EXPLANATIONS[args.topic])
    return 0


def _require_ci_policy(config: Any, platform: str, stage: str) -> None:
    from .metadata import metadata_findings
    from .preflight import doctor
    from .reporting import FAILING_STATUSES

    del stage
    report = doctor(config, (platform,))
    report.extend(metadata_findings(config, platforms=(platform,)))
    failures = [item for item in report.findings if item.status in FAILING_STATUSES]
    if failures:
        summary = ", ".join(item.code for item in failures[:8])
        raise ValidationError(f"CI release policy/preflight is incomplete: {summary}")


def _set_artifact_environment(artifacts: Mapping[str, Path], *, resources: ExitStack, invocation) -> None:
    mapping = {
        "android-aab": "MOBILE_RELEASE_ANDROID_AAB_PATH",
        "android-mapping": "MOBILE_RELEASE_ANDROID_MAPPING_PATH",
        "ios-ipa": "MOBILE_RELEASE_IOS_IPA_PATH",
        "ios-archive": "MOBILE_RELEASE_IOS_ARCHIVE_PATH",
        "ios-dsyms": "MOBILE_RELEASE_IOS_DSYMS_PATH",
    }
    # Exact original frame: remove stale other-platform names and restore only
    # our unchanged keys at the encompassing invocation's checked cleanup.
    resources.enter_context(invocation.environment({
        variable: str(artifacts[name]) if name in artifacts else None
        for name, variable in mapping.items()
    }))


def _validate_ci_artifact_selection(
    *, stage: str, platform: str, artifacts: Mapping[str, Path]
) -> None:
    if stage != "candidate":
        if artifacts:
            raise ValidationError(
                "promotion/submission consumes immutable Store receipts and never accepts binaries"
            )
        return
    allowed = {
        "android": {
            "android-aab",
            "android-mapping",
            "android-native-symbols",
            "validation-report",
        },
        "ios": {"ios-ipa", "ios-archive", "ios-dsyms", "validation-report"},
    }[platform]
    unexpected = sorted(set(artifacts) - allowed)
    if unexpected:
        raise ValidationError(
            f"candidate contains unsupported {platform} artifact(s): {', '.join(unexpected)}"
        )
    required = {"android-aab" if platform == "android" else "ios-ipa", "validation-report"}
    if platform == "ios":
        required.add("ios-archive")
    missing = sorted(required - set(artifacts))
    if missing:
        raise ValidationError(
            f"candidate is missing required artifact(s): {', '.join(missing)}"
        )


def _candidate_context_matches(config: Any, candidate: Mapping[str, Any], platform: str) -> None:
    _load_module(".metadata")
    _load_module(".provenance")
    payload = verify_sealed(candidate)
    version = config.release_version()
    if payload.get("version") != {"marketing": version.name, "build": version.build}:
        raise ValidationError("candidate manifest release version no longer matches configuration")
    identity_key = "applicationId" if platform == "android" else "bundleId"
    expected_identity = config.section(platform)[identity_key]
    if payload.get("platforms", {}).get(platform, {}).get("applicationId") != expected_identity:
        raise ValidationError("candidate manifest application identity does not match configuration")
    if payload.get("configuration", {}).get("sha256") != sha256_file(config.path):
        raise ValidationError("candidate manifest configuration hash does not match checked-out source")
    with tempfile.TemporaryDirectory(prefix="mobile-release-metadata-proof-") as temporary:
        current_archive = Path(temporary) / "store-metadata.zip"
        build_metadata_archive(
            config.project_path(config.section("metadata").get("root", "release/store")),
            current_archive,
            platform=platform,
        )
        current_metadata_sha = sha256_file(current_archive)
    if payload.get("configuration", {}).get("metadataSha256") != current_metadata_sha:
        raise ValidationError(
            "current Store metadata does not match the immutable candidate metadata archive"
        )
    tooling_sha = os.environ.get("MOBILE_RELEASE_TOOLING_SHA")
    if tooling_sha and payload.get("tooling", {}).get("commit") != tooling_sha.lower():
        raise ValidationError("candidate manifest was created by a different shared-tool commit")


def _adjacent(path: Path, filename: str) -> Path:
    return path.absolute().parent / filename


def _evidence_intent_path(evidence: Path, stage: str) -> Path:
    """Accept local staging or the fixed final package, never choose a conflict."""

    filename = f"{stage}-operation-intent.json"
    adjacent = _adjacent(evidence, filename)
    packaged = _adjacent(evidence, "operation") / filename
    present = [path for path in (adjacent, packaged) if path.exists() or path.is_symlink()]
    if len(present) > 1:
        raise ValidationError("evidence has ambiguous adjacent and packaged operation intents")
    if not present:
        raise ValidationError(
            f"evidence requires {filename} beside the document or in its operation/ directory"
        )
    return present[0]


def _guard_partial_candidate_output(
    *, output_dir: Path, intent_path: Path, raw_path: Path,
    config: Any, release: Any, platform: str, recovery_run_id: str | None,
) -> None:
    """Reject incompatible partial evidence before writing anything beside it."""

    _load_module(".provenance")
    manifest_path = output_dir / "candidate-manifest.json"
    if not manifest_path.exists() or (output_dir / "candidate-receipt.json").exists():
        return
    try:
        manifest = load_candidate_manifest(manifest_path)
        intent = load_operation_intent(intent_path)
        validate_candidate_intent_binding(manifest, operation_intent=intent)
        if manifest["producedBy"] != workflow_authority("candidate"):
            raise ValidationError("partial manifest belongs to another producer")
        raw = validate_store_receipt(
            load_store_receipt(raw_path), config=config, release=release,
            stage="candidate", platform=platform, operation_intent=intent,
            recovery_run_id=recovery_run_id,
        )
        validate_candidate_raw_binding(manifest, store_receipt=raw)
    except ValidationError as error:
        raise ValidationError(
            "partial candidate evidence cannot be completed in this directory; "
            "preserve it and use a new empty --output-dir with the SAME "
            "--operation-intent and original artifacts to reconcile. "
            "Do not rebuild or change the version/build."
        ) from error


def _guard_complete_output(
    *, output_dir: Path, intent_path: Path, raw_path: Path,
    config: Any, stage: str, platform: str,
    candidate: Mapping[str, Any] | None = None,
    candidate_receipt: Mapping[str, Any] | None = None,
    external_receipt: Mapping[str, Any] | None = None,
    candidate_intent: Mapping[str, Any] | None = None,
    external_intent: Mapping[str, Any] | None = None,
) -> None:
    """Reject incompatible local finals before artifact checks or directory writes.

    This is an integrity/chain check, not GitHub authentication. The protected
    workflow resolver authenticates service artifacts; no local seal can replace
    that boundary. A surviving final must never fall back to Store execution.
    """

    _load_module(".provenance")
    receipt_path = output_dir / f"{stage}-receipt.json"
    if not receipt_path.exists() and not receipt_path.is_symlink():
        return
    try:
        receipt = load_release_receipt(receipt_path)
        intent = load_operation_intent(intent_path)
        if stage == "candidate":
            candidate = load_candidate_manifest(output_dir / "candidate-manifest.json")
            candidate_receipt = receipt
            candidate_intent = intent
        elif stage == "external-testing":
            external_receipt = receipt
            external_intent = intent
        if candidate is None:
            raise ValidationError("existing final evidence lacks its candidate manifest")
        validate_receipt_chain(
            candidate_manifest=candidate,
            candidate_receipt=candidate_receipt,
            external_receipt=external_receipt,
            production_receipt=receipt if stage == "production-submit" else None,
            candidate_intent=candidate_intent,
            external_intent=external_intent,
            production_intent=intent if stage == "production-submit" else None,
            platform=platform,
            config=config,
        )
        validate_receipt_raw_binding(
            receipt, store_receipt=load_store_receipt(raw_path),
            operation_intent=intent, candidate_manifest=candidate,
        )
    except ValidationError as error:
        raise ValidationError(
            "existing final evidence is incomplete or incompatible; preserve this "
            "directory and restore its exact original intent/raw receipt, or use "
            "a new empty --output-dir with the SAME authenticated operation intent "
            "and original artifacts. Do not rebuild or change the version/build."
        ) from error


def _ci_request(args: argparse.Namespace, config) -> StoreRequest:
    _load_module(".stores")
    output_dir = _repository_path(config, args.output_dir, label="output directory")
    operation_intent_path = _repository_path(config,
        args.operation_intent or output_dir / f"{args.ci_command}-operation-intent.json",
        label="Store operation intent")
    store_receipt_path = (_repository_path(config, args.store_receipt, label="Store receipt")
                          if args.store_receipt else output_dir / "raw-store-receipt.json")
    return StoreRequest(stage=args.ci_command, platform=args.platform, confirmation=args.confirm,
        execute=args.execute_store, prepare=args.prepare_operation, output_dir=output_dir,
        store_receipt=store_receipt_path, store_precondition=output_dir / "store-precondition.json",
        operation_intent=operation_intent_path, recovery_run_id=args.recovery_run_id,
        recovery_confirmation=args.recovery_confirmation)


def _ci_complete(payload: Mapping[str, object], *, resources: ExitStack, lane_evidence, cancellation) -> dict[str, object]:
    _load_module(".stores")
    close_store_operation_resources(resources, lane_evidence, cancellation=cancellation)
    cancellation.check()
    return dict(payload)


def _ci_store_completion(readback: StoreLaneReadback, *, resources: ExitStack,
                         lane_evidence, cancellation) -> dict[str, object]:
    _load_module(".stores")
    # First close the actual post-use metadata/snapshot/environment contexts;
    # then retire the still-original pending fence and allow final publication.
    close_store_operation_resources(resources, lane_evidence, cancellation=cancellation)
    return complete_store_operation(readback, lane_evidence=lane_evidence, cancellation=cancellation)


def _ci(args: argparse.Namespace) -> int:
    _load_module("._profile_callers")
    _load_module(".build_inputs")
    _load_module(".cancellation")
    _load_module(".config")
    _load_module(".stores")
    modes = [args.prepare_operation, args.validate_operation_intent, args.execute_store]
    if sum(bool(value) for value in modes) != 1:
        raise ValidationError(
            "ci requires exactly one of --prepare-operation, "
            "--validate-operation-intent, or --execute-store"
        )
    with first_primary_context(ExitStack(), expose_owner=True) as (resources, cancellation):
        config = load_config(args.config)
        request = _ci_request(args, config)
        # Original allocation precedes every metadata/snapshot/material effect.
        record = new_store_lane_evidence(config, request, cancellation)
        scope = CleanupScope(cancellation, lambda: close_store_operation_resources(
            resources, record, cancellation=cancellation, primary=scope._first_error),
            owns_cancellation=False, first_primary=True)
        try:
            with scope:
                invocation = resources.enter_context(invocation_custody(config.root,
                    mode="store", cancellation=cancellation, lane_evidence=record))
                result = _ci_operation(args, config=config, request=request, resources=resources,
                    cancellation=cancellation, lane_evidence=record, invocation=invocation)
        finally:
            scope.__exit__(*sys.exc_info())
    # The operation payload remains provisional until the outer owner settles.
    print(json.dumps(result))
    return 0


def _ci_operation(args: argparse.Namespace, *, config, request: StoreRequest, resources: ExitStack,
                  cancellation, lane_evidence, invocation) -> dict[str, object]:
    _load_module(".android")
    _load_module(".build_inputs")
    _load_module(".discovery")
    _load_module(".ios")
    _load_module(".ios_artifacts")
    _load_module(".provenance")
    _load_module(".reporting")
    _load_module(".stores")
    _load_module(".workflow")
    platform, stage = args.platform, args.ci_command
    _require_ci_policy(config, platform, stage)
    release = config.release_version()
    source = git_context(config.root, cancellation=cancellation)
    output_dir, operation_intent_path, store_receipt_path = (
        request.output_dir, request.operation_intent, request.store_receipt)
    if output_dir.exists() and not output_dir.is_dir():
        raise ValidationError("CI output path must be a directory")
    assert operation_intent_path is not None and store_receipt_path is not None
    guard_ci_mutation(request=request, config=config, release=release, git=source)
    if stage == "candidate":
        _guard_partial_candidate_output(
            output_dir=output_dir, intent_path=operation_intent_path,
            raw_path=store_receipt_path, config=config, release=release,
            platform=platform, recovery_run_id=args.recovery_run_id,
        )
        _guard_complete_output(
            output_dir=output_dir, intent_path=operation_intent_path,
            raw_path=store_receipt_path, config=config, stage=stage, platform=platform,
        )
    authenticated_intent: dict[str, Any] | None = None
    if stage == "candidate":
        if operation_intent_path.exists():
            # Original signing validation is reusable only through the actual
            # original artifact/certificate/job proof, never a local seal, a
            # caller-supplied date, or an environment flag. No Store authority
            # is passed to the GitHub attestation verifier.
            authenticated_intent = authenticate_operation_intent(
                operation_intent_path, stage=stage, platform=platform,
            )
        elif not args.prepare_operation:
            raise ValidationError("an authenticated --operation-intent is required")
    candidate: dict[str, Any] | None = None
    candidate_receipt: dict[str, Any] | None = None
    external_receipt: dict[str, Any] | None = None
    candidate_intent: dict[str, Any] | None = None
    external_intent: dict[str, Any] | None = None
    candidate_path: Path | None = None
    if stage != "candidate":
        if not args.candidate_manifest:
            raise ValidationError(f"ci {stage} requires --candidate-manifest")
        candidate_path = _repository_path(
            config, args.candidate_manifest, label="candidate manifest", must_exist=True
        )
        candidate = load_candidate_manifest(candidate_path)
        if stage == "external-testing" and (
            candidate["source"]["commit"] != source.commit
            or candidate["source"]["tree"] != source.tree
        ):
            raise ValidationError(
                "external testing must check out the exact candidate source commit/tree; "
                "recovery uses the original operation source, not the new dispatch head"
            )
        candidate_intent_path = _repository_path(config, args.candidate_operation_intent or _evidence_intent_path(candidate_path, "candidate"), label="candidate operation intent", must_exist=True)
        candidate_intent = load_operation_intent(candidate_intent_path)
        _candidate_context_matches(config, candidate, platform)
        candidate_receipt_path = _repository_path(
            config,
            args.candidate_receipt or _adjacent(candidate_path, "candidate-receipt.json"),
            label="candidate receipt",
            must_exist=True,
        )
        candidate_receipt = load_release_receipt(candidate_receipt_path)
        if stage == "production-submit":
            if not args.external_receipt:
                raise ValidationError("ci production-submit requires --external-receipt")
            external_path = _repository_path(
                config, args.external_receipt, label="external receipt", must_exist=True
            )
            external_receipt = load_release_receipt(external_path)
            external_intent_path = _repository_path(config, args.external_operation_intent or _evidence_intent_path(external_path, "external-testing"), label="external operation intent", must_exist=True)
            external_intent = load_operation_intent(external_intent_path)
        validate_receipt_chain(
            candidate_manifest=candidate,
            candidate_receipt=candidate_receipt,
            external_receipt=external_receipt,
            platform=platform,
            config=config,
            require_production_eligible_external=stage == "production-submit",
            candidate_intent=candidate_intent,
            external_intent=external_intent,
        )
        _guard_complete_output(
            output_dir=output_dir, intent_path=operation_intent_path,
            raw_path=store_receipt_path, config=config, stage=stage, platform=platform,
            candidate=candidate, candidate_receipt=candidate_receipt,
            external_receipt=external_receipt, candidate_intent=candidate_intent,
            external_intent=external_intent,
        )

    artifacts = _parse_artifacts(args.artifact, config.root)
    for name, path in tuple(artifacts.items()):
        artifacts[name] = _repository_path(
            config, path, label=f"artifact {name}", must_exist=True
        )
    _validate_ci_artifact_selection(stage=stage, platform=platform, artifacts=artifacts)
    _set_artifact_environment(artifacts, resources=resources, invocation=invocation)

    signing_evidence: Mapping[str, Any] | None = None
    signing_validity: SigningValidityInterval | None = None
    ios_snapshot = None
    records: list[dict[str, Any]] = []
    metadata = resources.enter_context(finite_scratch(layout="store-metadata",
        cancellation=cancellation, lane_evidence=lane_evidence))
    metadata_snapshot = metadata.metadata_archive(
        config.project_path(config.section("metadata").get("root", "release/store")), platform=platform)
    current_metadata = metadata.require(metadata_snapshot)
    metadata_hash = metadata_snapshot.sha256
    if stage == "candidate":
        primary = "android-aab" if platform == "android" else "ios-ipa"
        if authenticated_intent is not None:
            # Original authenticated native validation plus exact artifact and
            # configuration bindings supports recovery, not a new upload. The
            # Store executor gates every actual new send with current policy.
            if platform == "android":
                validate_aab_structure(artifacts[primary])
            else:
                validate_ipa_structure(artifacts[primary], cancellation=cancellation)
            findings = []
            signing_evidence = dict(authenticated_intent["signing"][0])
        elif platform == "android":
            findings = validate_aab(
                artifacts[primary],
                expected_application_id=config.section("android")["applicationId"],
                release=release,
                expected_fingerprint=config.section("android")["uploadCertificateSha256"],
                require_tools=True,
                check_signer=True,
            )
        else:
            # Inspect and sign-check the SAME private bytes, not mutable caller
            # paths bracketed by hashes (which would permit an A→B→A swap).
            ios_snapshot = resources.enter_context(snapshot_ios_artifacts(
                artifacts, cancellation=cancellation, lane_evidence=lane_evidence))
            inspect_ios_artifact_set(
                ios_snapshot, expected_bundle_id=config.section("ios")["bundleId"],
                release=release, symbols_policy=config.section("ios").get("symbols", {}).get("policy", "disabled"),
            )
            ios_snapshot.deadline.check()
            findings, signing_validity = validate_ipa_current_signing(
                ios_snapshot.paths[primary],
                expected_bundle_id=config.section("ios")["bundleId"],
                expected_team_id=config.section("ios")["teamId"],
                expected_fingerprint=config.section("ios")["distributionCertificateSha256"],
                release=release,
                require_tools=True,
                deadline=ios_snapshot.deadline,
                cancellation=cancellation,
            )
            ios_snapshot.deadline.check()
        failed = [item.code for item in findings if item.status in FAILING_STATUSES]
        if failed:
            raise ValidationError(
                f"final candidate artifact validation failed: {', '.join(failed)}"
            )
        if platform == "ios" and authenticated_intent is None:
            if signing_validity is None:
                raise ValidationError("candidate lacks complete current signing validity evidence")
            assert ios_snapshot is not None
            ios_snapshot.deadline.check()
            signing_evidence = ipa_signing_evidence(ios_snapshot.paths[primary], deadline=ios_snapshot.deadline, cancellation=cancellation)
            ios_snapshot.assert_unchanged()
        artifacts["store-metadata"] = current_metadata
        record_paths = {**artifacts, **(ios_snapshot.paths if ios_snapshot else {})}
        records = artifact_records(record_paths.items())
        if ios_snapshot:
            ios_snapshot.assert_unchanged()

    validate_evidence_context(source, stage=stage)

    if args.prepare_operation:
        if args.recovery_run_id:
            raise ValidationError("recovery runs cannot prepare a replacement operation intent")
        if operation_intent_path.exists():
            existing = authenticated_intent or load_operation_intent(operation_intent_path)
            validate_operation_intent_context(
                existing, config=config, release=release, git=source, stage=stage,
                platform=platform, confirmation=args.confirm, metadata_sha256=metadata_hash,
                artifacts=records, signing_evidence=signing_evidence,
                candidate_manifest=candidate, candidate_receipt=candidate_receipt,
                external_receipt=external_receipt,
            )
            return _ci_complete({"operationIntent": str(operation_intent_path),
                "sha256": existing["integrity"]["sha256"], "reused": True}, resources=resources,
                lane_evidence=lane_evidence, cancellation=cancellation)
        validate_evidence_output_path(operation_intent_path)
        if store_receipt_path.exists():
            raise ValidationError(
                "existing raw Store evidence requires its original operation intent; "
                "preparation cannot replace an interrupted operation's authorization"
            )
        if stage == "candidate":
            copy_immutable_file(current_metadata, output_dir / "store-metadata.zip", app_root=config.root, cancellation=cancellation)
        if ios_snapshot:
            ios_snapshot.deadline.check()
        readback = prepare_store_operation(config=config, release=release, request=request,
            lane_evidence=lane_evidence, cancellation=cancellation, invocation=invocation)
        if type(readback) is not StoreLaneReadback:
            raise ValidationError("Store preparation lacks its original provisional readback")
        precondition = readback.provisional()
        if platform == "ios" and stage == "candidate":
            assert signing_validity is not None
            validate_preparation_signing_time(
                signing_validity, precondition["snapshot"]["serverObservedAt"],
            )
        commitments = precondition.get("snapshot", {}).get("privateStateCommitments", {})
        if ios_snapshot:
            # Recheck even after Store read latency; no changed input may be
            # sealed into an original authorization for a different artifact set.
            ios_snapshot.assert_unchanged()
        intent = build_operation_intent(
            config=config,
            release=release,
            git=source,
            stage=stage,
            platform=platform,
            confirmation=args.confirm,
            metadata_sha256=metadata_hash,
            store_precondition=precondition,
            artifacts=records,
            signing_evidence=signing_evidence,
            candidate_manifest=candidate,
            candidate_receipt=candidate_receipt,
            external_receipt=external_receipt,
            private_state_commitments=commitments,
        )
        if ios_snapshot:
            ios_snapshot.deadline.check()
        _ci_store_completion(readback, resources=resources, lane_evidence=lane_evidence,
                             cancellation=cancellation)
        write_evidence(operation_intent_path, intent, app_root=config.root, cancellation=cancellation)
        return _ci_complete({"operationIntent": str(operation_intent_path),
            "sha256": intent["integrity"]["sha256"]}, resources=resources,
            lane_evidence=lane_evidence, cancellation=cancellation)

    if not operation_intent_path.is_file():
        raise ValidationError("an authenticated --operation-intent is required")
    intent_document = authenticated_intent or load_operation_intent(operation_intent_path)
    intent = validate_operation_intent_context(
        intent_document,
        config=config,
        release=release,
        git=source,
        stage=stage,
        platform=platform,
        confirmation=args.confirm,
        metadata_sha256=metadata_hash,
        artifacts=records,
        signing_evidence=signing_evidence,
        candidate_manifest=candidate,
        candidate_receipt=candidate_receipt,
        external_receipt=external_receipt,
        recovery_run_id=args.recovery_run_id,
    )
    if args.validate_operation_intent:
        return _ci_complete({"operationIntent": str(operation_intent_path), "valid": True},
            resources=resources, lane_evidence=lane_evidence, cancellation=cancellation)

    if not (output_dir / f"{stage}-receipt.json").exists() and store_receipt_path.exists():
        # A raw-only partial output is evidence too. Validate it before creating
        # even the metadata/intent copies; an invalid observation is never a
        # reason to replace the receipt or call the Store again.
        validate_store_receipt(
            load_store_receipt(store_receipt_path), config=config, release=release,
            stage=stage, platform=platform, operation_intent=intent_document,
            recovery_run_id=args.recovery_run_id,
        )

    if stage == "candidate":
        manifest_path = output_dir / "candidate-manifest.json"
        receipt_path = output_dir / "candidate-receipt.json"
        if receipt_path.exists() and not manifest_path.exists():
            raise ValidationError("candidate receipt exists without its candidate manifest")
        manifest: dict[str, Any] | None = None
        if manifest_path.exists():
            manifest = load_candidate_manifest(manifest_path)
            validate_candidate_intent_binding(manifest, operation_intent=intent_document)
            payload = verify_sealed(manifest)
            if payload.get("operationIntentSha256") != intent_document["integrity"]["sha256"]:
                raise ValidationError("existing candidate manifest belongs to another operation intent")
            if payload.get("artifacts") != records:
                raise ValidationError("existing candidate manifest artifact set conflicts with intent")
        if receipt_path.exists():
            receipt = load_release_receipt(receipt_path)
            validate_receipt_chain(
                candidate_manifest=manifest,
                candidate_receipt=receipt,
                platform=platform,
                config=config,
                candidate_intent=intent_document,
            )
            if verify_sealed(receipt).get("operationIntentSha256") != intent_document["integrity"]["sha256"]:
                raise ValidationError("existing candidate receipt belongs to another operation intent")
            validate_receipt_raw_binding(
                receipt, store_receipt=load_store_receipt(store_receipt_path),
                operation_intent=intent_document, candidate_manifest=manifest,
            )
            return _ci_complete({"candidateManifest": str(manifest_path), "receipt": str(receipt_path),
                "reused": True}, resources=resources, lane_evidence=lane_evidence, cancellation=cancellation)
        validate_evidence_output_path(receipt_path)
        if manifest is None:
            validate_evidence_output_path(manifest_path)
        # Publish only after validating all surviving output/context bindings.
        # Complete finals above are returned byte-for-byte without any copy.
        validate_immutable_copy(current_metadata, output_dir / "store-metadata.zip")
        validate_immutable_copy(operation_intent_path, output_dir / f"{stage}-operation-intent.json")
        copy_immutable_file(current_metadata, output_dir / "store-metadata.zip", app_root=config.root, cancellation=cancellation)
        copy_immutable_file(operation_intent_path, output_dir / f"{stage}-operation-intent.json", app_root=config.root, cancellation=cancellation)
        readback = execute_store_operation(config=config, release=release, request=request,
            operation_intent=intent_document, lane_evidence=lane_evidence,
            cancellation=cancellation, invocation=invocation)
        if type(readback) is not StoreLaneReadback:
            raise ValidationError("Store execution lacks its original provisional readback")
        store = readback.provisional()
        new_manifest = manifest is None
        if new_manifest:
            manifest = build_candidate_manifest(
                config=config,
                release=release,
                git=source,
                platform=platform,
                artifacts=records,
                store_receipt=store,
                metadata_sha256=metadata_hash,
                operation_intent=intent_document,
                signing_evidence=signing_evidence,
            )
        receipt = build_receipt(
            stage="candidate",
            platform=platform,
            candidate_manifest=manifest,
            store_receipt=store,
            operation_intent=intent_document,
        )
        _ci_store_completion(readback, resources=resources, lane_evidence=lane_evidence,
                             cancellation=cancellation)
        if new_manifest:
            write_evidence(manifest_path, manifest, app_root=config.root, cancellation=cancellation)
        write_evidence(receipt_path, receipt, app_root=config.root, cancellation=cancellation)
        return _ci_complete({"candidateManifest": str(manifest_path), "receipt": str(receipt_path)},
            resources=resources, lane_evidence=lane_evidence, cancellation=cancellation)

    assert candidate is not None and candidate_receipt is not None
    filename = (
        "external-testing-receipt.json"
        if stage == "external-testing"
        else "production-submit-receipt.json"
    )
    receipt_path = output_dir / filename
    if receipt_path.exists():
        existing = load_release_receipt(receipt_path)
        if verify_sealed(existing).get("operationIntentSha256") != intent_document["integrity"]["sha256"]:
            raise ValidationError("existing receipt belongs to another operation intent")
        validate_receipt_chain(
            candidate_manifest=candidate,
            candidate_receipt=candidate_receipt,
            external_receipt=existing if stage == "external-testing" else external_receipt,
            production_receipt=existing if stage == "production-submit" else None,
            platform=platform,
            config=config,
            candidate_intent=candidate_intent,
            external_intent=intent_document if stage == "external-testing" else external_intent,
            production_intent=intent_document if stage == "production-submit" else None,
        )
        validate_receipt_raw_binding(
            existing, store_receipt=load_store_receipt(store_receipt_path),
            operation_intent=intent_document, candidate_manifest=candidate,
        )
        return _ci_complete({"receipt": str(receipt_path), "reused": True}, resources=resources,
                            lane_evidence=lane_evidence, cancellation=cancellation)
    validate_evidence_output_path(receipt_path)
    # The exact attested authorization travels with every new final artifact.
    # Failure here still occurs before any Store mutation.
    copy_immutable_file(operation_intent_path, output_dir / f"{stage}-operation-intent.json", app_root=config.root, cancellation=cancellation)
    readback = execute_store_operation(config=config, release=release, request=request,
        operation_intent=intent_document, lane_evidence=lane_evidence,
        cancellation=cancellation, invocation=invocation)
    if type(readback) is not StoreLaneReadback:
        raise ValidationError("Store execution lacks its original provisional readback")
    store = readback.provisional()
    predecessor = candidate_receipt if stage == "external-testing" else external_receipt
    receipt = build_receipt(
        stage=stage,
        platform=platform,
        candidate_manifest=candidate,
        store_receipt=store,
        operation_intent=intent_document,
        previous_receipt=predecessor,
    )
    _ci_store_completion(readback, resources=resources, lane_evidence=lane_evidence,
                         cancellation=cancellation)
    write_evidence(receipt_path, receipt, app_root=config.root, cancellation=cancellation)
    return _ci_complete({"receipt": str(receipt_path)}, resources=resources,
                        lane_evidence=lane_evidence, cancellation=cancellation)


def _local_signing(args: argparse.Namespace) -> int:
    from .local_signing import recover_signing, signing_status

    result = (signing_status() if args.local_signing_command == "status" else
              recover_signing(args.session, args.confirm, manual=args.manual))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] in {"idle", "absent", "recovered"} else 1


def _build_inputs(args: argparse.Namespace) -> int:
    from .build_inputs import build_inputs_status, recover_build_inputs

    try:
        try:
            root = args.root.expanduser()
        except RuntimeError:
            raise ValidationError("build inputs: project root home expansion is unavailable") from None
        if ".." in root.parts:
            raise ValidationError("build inputs: project root must not contain '..'")
        if not root.is_absolute():
            root = Path.cwd() / root
        # Do not resolve links or normalize away traversal before the helper's
        # pinned no-follow root walk. No config/discovery/credential work here.
        if args.build_inputs_command == "status":
            result = build_inputs_status(root)
        elif args.build_inputs_command == "recover":
            result = recover_build_inputs(root, session=args.session, confirm=args.confirm, manual=args.manual)
        else:
            raise ValidationError("build inputs: unsupported recovery command")
    except OSError:
        raise ValidationError("build inputs: filesystem operation failed; preserve private state for inspection") from None
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] in {"idle", "absent", "recovered"} else 1


def _deliver(args: argparse.Namespace) -> int:
    from ._desktop_direct_store_delivery_engine import dispatch
    from .direct_store_delivery import CapabilityContext

    access_token: str | None = None
    if args.credentials_stdin:
        raw = sys.stdin.read(16 * 1024)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            raise ValidationError("deliver: --credentials-stdin must be a JSON object with accessToken") from None
        if not isinstance(parsed, dict) or not isinstance(parsed.get("accessToken"), str) or not parsed["accessToken"].strip():
            raise ValidationError("deliver: --credentials-stdin must supply non-empty string accessToken")
        access_token = parsed["accessToken"]

    def _abs_preserving_symlinks(path: Path | None) -> str | None:
        if path is None:
            return None
        return str(path if path.is_absolute() else Path.cwd() / path)

    envelope: dict[str, Any] = {
        "provider": args.provider,
        "phase": args.phase,
        "storeUploadsEnabled": bool(args.allow_store_uploads),
        "platformOs": sys.platform,
        "packageName": args.package_name or "",
        "track": args.track,
        "releaseStatus": args.release_status,
        "artifactPath": _abs_preserving_symlinks(args.artifact),
        "artifactKind": args.artifact_kind,
        "mappingPath": _abs_preserving_symlinks(args.mapping),
        "appId": args.app_id or "",
        "operation": args.operation or "",
        "versionString": args.version_string,
        "buildVersion": args.build_version,
        "platformName": args.platform_name,
        "betaLocalizationId": args.beta_localization_id,
        "whatsNew": args.whats_new,
        "betaGroupId": args.beta_group_id,
        "buildId": args.build_id,
        "buildUploadId": args.build_upload_id,
        "appStoreVersionId": args.app_store_version_id,
        "expectedVersionString": args.version_string,
        "expectedVersionCode": args.expected_version_code,
        "confirmationDigest": args.confirm_digest or "",
        "explicitConfirm": bool(args.explicit_confirm),
        "productionConfirm": bool(args.production_confirm),
        "productionTargetEcho": args.production_target_echo,
        "allowUnverifiedBuildUploadsApi": bool(args.allow_unverified_ipa_upload),
        "accessToken": access_token,
    }
    trusted_cap = CapabilityContext(
        store_uploads_enabled=bool(args.allow_store_uploads),
        platform_os=sys.platform,
    )
    result = dispatch(envelope, trusted_capability=trusted_cap)
    if args.format == "json":
        print(json.dumps(result, sort_keys=True))
    else:
        if result.get("ok"):
            print(f"deliver {args.provider} {args.phase}: OK")
            print(json.dumps(result.get("data", {}), indent=2, sort_keys=True))
        else:
            err = result.get("error", {})
            print(f"deliver {args.provider} {args.phase}: FAILED ({err.get('code')}): {err.get('message')}", file=sys.stderr)
    return 0 if result.get("ok") else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in ("asc", "play", "play-dashboard"):
        parser.error(_STORE_CONSOLE_HINT)
    args = parser.parse_args(argv)
    try:
        handlers = {
            "init": _init,
            "doctor": _doctor,
            "credentials": _credentials,
            "preflight": _preflight,
            "local-signing": _local_signing,
            "build-inputs": _build_inputs,
            "deliver": _deliver,
            "status": _status,
            "explain": _explain,
            "ci": _ci,
        }
        return handlers[args.command](args)
    except MobileReleaseError as error:
        print(f"mobile-release: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt as error:
        # InitInterrupted is a KeyboardInterrupt subtype in the intentionally
        # lazy init_transaction module. Preserve its detailed recovery message
        # without importing that module for every unrelated command.
        init_interrupted = globals().get("InitInterrupted")
        if init_interrupted is not None and isinstance(error, init_interrupted):
            print(f"mobile-release: {error}", file=sys.stderr)
        else:
            print("mobile-release: interrupted", file=sys.stderr)
        return 130


__all__ = sorted(
    name
    for name in {*globals(), *_LAZY_IMPORTS}
    if not name.startswith("_") and name != "importlib"
)
