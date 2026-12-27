"""Read-only desktop API v1. Never invoke CLI/report emitters or native processes.

Only the closed read-only methods below are implemented. Stateful/native operations need
a separately reviewed owner and cannot be added as a generic callable bridge.
Credential assessment processes only explicitly supplied scalars/assertions; it
neither acquires credential files nor enables a renderer secret-entry route.
"""
from __future__ import annotations

import os
import sys
from typing import Any

from .. import __version__
from .contracts import ApiError, CapabilitiesResult, ValidateResult, assurance, issue

__all__ = ["ApiError", "execute"]
METHODS = ("capabilities", "catalog", "project.snapshot", "config.validate", "config.suggest", "config.preview",
           "github.setup.propose", "credentials.assess", "metadata.text.observe", "metadata.text.validate",
           "environment.requirements", "release.version.observe", "artifacts.candidate.observe", "release.evidence.observe")
_FUTURE_ACTIONS = (
    "project.initialize", "config.save", "doctor", "preflight.offline",
    "preflight.signing", "preflight.online", "android.build", "ios.build",
    "assets.import", "credentials.vault", "metadata.edit", "github.authenticate",
    "github.setup", "release.candidate", "release.external-testing", "release.production",
    "artifacts.verify", "history.load", "recovery.inspect", "recovery.apply",
)


def _posix_snapshot_supported() -> bool:
    loaded = sys.modules.get("mobile_release.api._snapshot")
    if loaded is not None:
        return bool(loaded.posix_snapshot_available())
    return (
        (sys.platform.startswith("linux") or sys.platform == "darwin")
        and os.name == "posix"
        and all(hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))
        and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
        and os.scandir in os.supports_fd
    )


def snapshot_available() -> bool:
    loaded = sys.modules.get("mobile_release.api._snapshot")
    if loaded is not None:
        return bool(loaded.snapshot_available())
    return _posix_snapshot_supported() or (sys.platform == "win32" and os.name == "nt")


def metadata_text_observation_available() -> bool:
    loaded = sys.modules.get("mobile_release.api._metadata_text")
    if loaded is not None:
        return bool(loaded.metadata_text_observation_available())
    return _posix_snapshot_supported()


def release_version_observation_available() -> bool:
    loaded = sys.modules.get("mobile_release.api._release_version")
    if loaded is not None:
        return bool(loaded.release_version_observation_available())
    return _posix_snapshot_supported()


def candidate_evidence_observation_available() -> bool:
    loaded = sys.modules.get("mobile_release.api._candidate_evidence")
    if loaded is not None:
        return bool(loaded.candidate_evidence_observation_available())
    return ((sys.platform.startswith("linux") or sys.platform == "darwin") and _posix_snapshot_supported()) or (
        sys.platform == "win32" and os.name == "nt"
    )


def capabilities() -> CapabilitiesResult:
    host = ("linux" if sys.platform.startswith("linux") else "macos" if sys.platform == "darwin"
            else "windows" if sys.platform == "win32" else "other")
    snap_ok = snapshot_available()
    meta_ok = metadata_text_observation_available()
    ver_ok = release_version_observation_available()
    ev_ok = candidate_evidence_observation_available()
    return {
        "coreVersion": __version__, "apiVersion": 1,
        "hostPlatform": host, "mode": "read-only-foundation",
        "methods": [
            {"method": name, "available": (snap_ok if name == "project.snapshot" else
                                           meta_ok if name == "metadata.text.observe" else
                                           ver_ok if name == "release.version.observe" else
                                           ev_ok if name in {"artifacts.candidate.observe", "release.evidence.observe"} else True),
             "reason": ("Static snapshots are unavailable on this platform/profile."
                        if name == "project.snapshot" and not snap_ok
                         else "Selected public text observation is unavailable on this platform."
                         if name == "metadata.text.observe" and not meta_ok
                         else "Saved release-version observation is unavailable on this platform."
                         if name == "release.version.observe" and not ver_ok
                         else "Local candidate evidence inspection is unavailable on this platform."
                         if name == "artifacts.candidate.observe" and not ev_ok
                         else "Local release evidence inspection is unavailable on this platform."
                         if name == "release.evidence.observe" and not ev_ok
                         else "Local document consistency; provenance and artifact bytes unverified."
                         if name in {"artifacts.candidate.observe", "release.evidence.observe"}
                        else "Pure supplied-input assessment only; no selected files, native or service verification."
                        if name == "credentials.assess"
                        else "Implemented passive API; no native, signing or Store verification.")}
            for name in METHODS
        ],
        "actions": [{"id": action, "available": False,
                     "reason": "Not implemented in the read-only desktop foundation; no action was performed."}
                    for action in _FUTURE_ACTIONS],
        "limitations": [
            "Static hints and format-valid configuration do not establish release readiness.",
            "No configuration is saved and no project, Git or native tool is executed.",
            "Credential assessment processes supplied scalars and file assertions only; no credential files, Store services, release evidence or recovery journals are inspected.",
            "Credential assessment does not enable renderer secret entry, native acquisition, storage or assignment.",
            "Windows static snapshots require the actual admitted x64 native ABI and a local fixed-drive NTFS project; reads are independent observations, not an atomic snapshot.",
            "Windows project selection and in-memory drafts do not enable configuration writes, builds, credentials, evidence or Store operations.",
            "A native desktop bridge and packaged standalone runtime require their own verification.",
            "The candidate inspector reads three separately selected local documents only; artifact bytes, provenance and source-project association remain unverified.",
            "Release evidence reads only fixed documents from one selected final-artifact folder; its recorded stages and recovery guidance do not authenticate history or authorize a retry.",
        ],
    }


def validate_draft(draft: object) -> ValidateResult:
    from ..config import parse_config_text
    from ..errors import ConfigurationError
    from ._catalog import requirement_descriptors
    from ._json import bounded_json_text

    try:
        data = parse_config_text(bounded_json_text(draft))
    except ConfigurationError as error:
        return {"valid": False, "state": "invalid", "issues": [issue("config.invalid", str(error))],
                "requirements": [], "assurance": assurance("schema-policy")}
    return {"valid": True, "state": "format-valid", "issues": [],
            "requirements": requirement_descriptors(data), "assurance": assurance("schema-policy")}


def execute(method: str, params: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a closed read-only service after independent parameter admission."""
    if type(method) is not str or method not in METHODS:
        raise ApiError("unknown_method", "Unknown or unavailable desktop core method")
    if method == "credentials.assess":
        # This method owns a separate closed admission/error vocabulary. Do not
        # let the older generic parameter errors or validate_draft's reflective
        # configuration issues escape through its secret-bearing boundary.
        from ._credential_assessment import assess_credentials
        return assess_credentials(params)
    if method == "environment.requirements":
        from ._environment import environment_requirements
        return environment_requirements(params)
    if method == "metadata.text.observe":
        from ._metadata_text import observe_metadata_text
        return observe_metadata_text(params)
    if method == "metadata.text.validate":
        from ._metadata_text import validate_metadata_text
        return validate_metadata_text(params)
    if method == "release.version.observe":
        from ._release_version import observe_release_version
        return observe_release_version(params)
    if method == "artifacts.candidate.observe":
        from ._candidate_evidence import observe_candidate_evidence
        return observe_candidate_evidence(params)
    if method == "release.evidence.observe":
        from ._lifecycle_evidence import observe_lifecycle_evidence
        return observe_lifecycle_evidence(params)
    if type(params) is not dict or any(type(key) is not str for key in params):
        raise ApiError("invalid_params", "Method parameters must be a JSON object with string keys")
    allowed = {"project.snapshot": {"root", "configPath"}, "config.validate": {"draft"},
               "config.suggest": {"hints"}, "config.preview": {"base", "draft"},
               "github.setup.propose": {"draft", "toolingRepository", "toolingSha", "suppliedSnapshot"}}.get(method, set())
    required = {"root"} if method == "project.snapshot" else allowed
    if set(params) - allowed or required - set(params):
        raise ApiError("invalid_params", "Unknown or missing parameters for the selected method")
    if method == "capabilities":
        return capabilities()
    if method == "catalog":
        from ._catalog import catalog
        return catalog()
    if method == "config.validate":
        return validate_draft(params["draft"])
    if method == "config.suggest":
        from ._preview import suggest_config
        return suggest_config(params["hints"])
    if method == "config.preview":
        from ._preview import preview_config
        return preview_config(params["base"], params["draft"])
    if method == "github.setup.propose":
        from ._github_setup import propose_github_setup
        return propose_github_setup(params["draft"], params["toolingRepository"], params["toolingSha"], params["suppliedSnapshot"])
    from ._snapshot import project_snapshot
    return project_snapshot(params["root"], params.get("configPath", "release/mobile-release.json"))


_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "parse_config_text": ("..config", "parse_config_text"),
    "ConfigurationError": ("..errors", "ConfigurationError"),
    "observe_candidate_evidence": ("._candidate_evidence", "observe_candidate_evidence"),
    "observe_lifecycle_evidence": ("._lifecycle_evidence", "observe_lifecycle_evidence"),
    "catalog": ("._catalog", "catalog"),
    "requirement_descriptors": ("._catalog", "requirement_descriptors"),
    "assess_credentials": ("._credential_assessment", "assess_credentials"),
    "environment_requirements": ("._environment", "environment_requirements"),
    "bounded_json_text": ("._json", "bounded_json_text"),
    "preview_config": ("._preview", "preview_config"),
    "suggest_config": ("._preview", "suggest_config"),
    "propose_github_setup": ("._github_setup", "propose_github_setup"),
    "observe_metadata_text": ("._metadata_text", "observe_metadata_text"),
    "validate_metadata_text": ("._metadata_text", "validate_metadata_text"),
    "observe_release_version": ("._release_version", "observe_release_version"),
    "project_snapshot": ("._snapshot", "project_snapshot"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib import import_module
    module = import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value
