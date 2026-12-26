#!/usr/bin/env python3
"""Audit GitHub Actions workflows for signing-secret custody invariants (#52, #30).

Enforces fail-closed static checks across .github/workflows/*.yml:
1. No workflow may use the `pull_request_target` trigger.
2. No workflow referencing a protected signing or release environment
   (`macos-developer-id`, `release`, `microsoft-store-verification`,
   `windows-signing`, `mobile-production`) may declare a `pull_request` trigger.
3. Every workflow referencing a protected signing/release environment must
   declare explicit `permissions:` and set `persist-credentials: false` on
   every `actions/checkout` step.
"""

from __future__ import annotations

import posixpath
import re
import sys
from pathlib import Path

PROTECTED_ENVIRONMENTS = (
    "macos-developer-id",
    "release",
    "microsoft-store-verification",
    "windows-signing",
    "mobile-production",
)

_ENV_PATTERNS = tuple(
    re.compile(rf"\b{re.escape(env)}\b") for env in PROTECTED_ENVIRONMENTS
)
_PR_TARGET_RE = re.compile(r"(?m)^\s*['\"]?pull_request_target['\"]?\s*:")
_PR_TRIGGER_RE = re.compile(r"(?m)^\s*['\"]?pull_request['\"]?\s*:")
_PERMISSIONS_RE = re.compile(r"(?m)^permissions\s*:")
_CHECKOUT_RE = re.compile(r"(?m)^(\s*)-\s*(?:name:.*\n\1\s+)?uses:\s*actions/checkout@")


def _strip_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            lines.append("")
        else:
            lines.append(line)
    return "\n".join(lines)


def _uses_protected_environment(text: str) -> list[str]:
    found: list[str] = []
    for env, pattern in zip(PROTECTED_ENVIRONMENTS, _ENV_PATTERNS):
        if re.search(rf"(?m)^\s*environment\s*:.*\b{re.escape(env)}\b", text):
            found.append(env)
    return found


def _checkout_blocks_missing_persist_false(text: str) -> list[int]:
    lines = text.splitlines()
    missing_lines: list[int] = []
    for idx, line in enumerate(lines):
        if "uses:" in line and "actions/checkout@" in line:
            step_indent = len(line) - len(line.lstrip())
            # Walk up if `- name:` started this step at step_indent - 2
            # and walk down until the next step (`- `) at <= step_indent or dedent.
            block_lines = [line]
            for j in range(idx + 1, len(lines)):
                nxt = lines[j]
                if not nxt.strip():
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip())
                if nxt_indent < step_indent:
                    break
                if nxt_indent == step_indent and nxt.lstrip().startswith("-"):
                    break
                if nxt_indent <= step_indent - 2 and nxt.lstrip().startswith("-"):
                    break
                block_lines.append(nxt)
            block = "\n".join(block_lines)
            if not re.search(r"persist-credentials\s*:\s*false\b", block):
                missing_lines.append(idx + 1)
    return missing_lines


def _extract_step_if(step_rows: list[tuple[int, str]]) -> str | None:
    lines = [line for _, line in step_rows]
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*(?:-\s+)?)if\s*:\s*(.*)$", line)
        if not m:
            continue
        if_indent = len(m.group(1))
        val = m.group(2).strip()
        if val in {"|", "|-", "|+", ">", ">-", ">+"}:
            parts: list[str] = []
            j = i + 1
            while j < len(lines):
                sub = lines[j]
                if not sub.strip():
                    j += 1
                    continue
                if len(sub) - len(sub.lstrip()) <= if_indent:
                    break
                parts.append(sub.strip())
                j += 1
            return " ".join(parts)
        return val
    return None


def _extract_step_with_paths(step_rows: list[tuple[int, str]]) -> list[str]:
    lines = [line for _, line in step_rows]
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*(?:-\s+)?)with\s*:\s*$", line)
        if not m:
            continue
        with_indent = len(m.group(1))
        j = i + 1
        while j < len(lines):
            sub = lines[j]
            if not sub.strip():
                j += 1
                continue
            sub_indent = len(sub) - len(sub.lstrip())
            if sub_indent <= with_indent:
                break
            pm = re.match(r"^(\s*)path\s*:\s*(.*)$", sub)
            if pm:
                path_indent = len(pm.group(1))
                val = pm.group(2).strip()
                if val in {"|", "|-", "|+", ">", ">-", ">+"}:
                    paths: list[str] = []
                    k = j + 1
                    while k < len(lines):
                        pline = lines[k]
                        if not pline.strip():
                            k += 1
                            continue
                        if len(pline) - len(pline.lstrip()) <= path_indent:
                            break
                        item = pline.strip()
                        if item and not item.startswith("!"):
                            paths.append(item)
                        k += 1
                    return paths
                if val:
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
                        val = val[1:-1]
                    return [val] if val else []
                return []
            j += 1
    return []


def _normalize_workflow_path(raw: str) -> str:
    cleaned = re.sub(r"\$\{\{\s*(.*?)\s*\}\}", r"${{ \1 }}", raw.strip())
    cleaned = cleaned.replace("\\", "/")
    return posixpath.normpath(cleaned)


def _path_is_guarded(upload_path: str, guarded_paths: list[str]) -> bool:
    u = _normalize_workflow_path(upload_path)
    if u in {".", "..", "/"} or u.startswith("../") or "/../" in u:
        return False
    for gp in guarded_paths:
        g = _normalize_workflow_path(gp)
        if g in {".", "..", "/"} or g.startswith("../") or "/../" in g:
            continue
        if u == g or u.startswith(g.rstrip("/") + "/"):
            return True
    return False


def _bypass_condition_label(cond: str) -> str | None:
    if re.search(r"\balways\s*\(\s*\)", cond):
        return "always()"
    if re.search(r"!\s*cancelled\s*\(\s*\)", cond):
        return "!cancelled()"
    if re.search(r"\bfailure\s*\(\s*\)", cond):
        return "failure()"
    if re.search(r"\bcancelled\s*\(\s*\)", cond):
        return "cancelled()"
    return None


def _top_level_and_conjuncts(cond: str) -> list[str] | None:
    expr = cond.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch == "'":
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if not in_single:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif depth == 0 and expr[i:i + 2] == "||":
                return None
            elif depth == 0 and expr[i:i + 2] == "&&":
                parts.append("".join(buf).strip())
                buf = []
                i += 2
                continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def _macos_signing_upload_guard_errors(name: str, text: str) -> list[str]:
    """Ensure every upload-artifact inside a macos-developer-id job is gated on wipe+guard."""
    errors: list[str] = []
    lines = text.splitlines()
    in_jobs = False
    current_job: str | None = None
    job_lines: list[tuple[int, str]] = []

    def check_job(job_name: str, rows: list[tuple[int, str]]) -> None:
        block = "\n".join(line for _, line in rows)
        if not re.search(r"(?m)^\s*environment\s*:.*\bmacos-developer-id\b", block):
            return
        seen_wipe = False
        seen_guard = False
        wipe_id: str | None = None
        guard_id: str | None = None
        guarded_paths: list[str] = []
        i = 0
        while i < len(rows):
            line_no, line = rows[i]
            if re.match(r"^\s*-\s+", line):
                step_indent = len(line) - len(line.lstrip())
                step_rows = [(line_no, line)]
                j = i + 1
                while j < len(rows):
                    _, nxt = rows[j]
                    if nxt.strip():
                        nxt_indent = len(nxt) - len(nxt.lstrip())
                        if nxt_indent < step_indent or (
                            nxt_indent == step_indent and nxt.lstrip().startswith("-")
                        ):
                            break
                    step_rows.append(rows[j])
                    j += 1
                step_text = "\n".join(r for _, r in step_rows)
                id_match = re.search(r"(?m)^\s*(?:-\s*)?id\s*:\s*([A-Za-z0-9_-]+)", step_text)
                if "macos-linux-wipe-keys" in step_text:
                    seen_wipe = True
                    wipe_id = id_match.group(1) if id_match else None
                    wipe_if = _extract_step_if(step_rows)
                    if not wipe_if or not re.fullmatch(
                        r"(?:\$\{\{\s*)?always\(\s*\)(?:\s*\}\})?", wipe_if.strip()
                    ):
                        errors.append(
                            f"{name}:{line_no} (job {job_name}): macos-linux-wipe-keys in "
                            "macos-developer-id job must declare `if: always()`"
                        )
                if "macos-linux-artifact-guard" in step_text:
                    seen_guard = True
                    guard_id = id_match.group(1) if id_match else None
                    guard_paths = _extract_step_with_paths(step_rows)
                    if not guard_paths:
                        errors.append(
                            f"{name}:{line_no} (job {job_name}): macos-linux-artifact-guard "
                            "must declare a non-empty `with.path`"
                        )
                    else:
                        guarded_paths.extend(guard_paths)
                if "actions/upload-artifact@" in step_text:
                    if not seen_wipe or not seen_guard:
                        errors.append(
                            f"{name}:{line_no} (job {job_name}): actions/upload-artifact in "
                            "macos-developer-id job must follow macos-linux-wipe-keys and "
                            "macos-linux-artifact-guard"
                        )
                    upload_paths = _extract_step_with_paths(step_rows)
                    if not upload_paths:
                        errors.append(
                            f"{name}:{line_no} (job {job_name}): actions/upload-artifact in "
                            "macos-developer-id job must declare `with.path` matching a "
                            "preceding macos-linux-artifact-guard path"
                        )
                    elif guarded_paths:
                        uncovered = [p for p in upload_paths if not _path_is_guarded(p, guarded_paths)]
                        if uncovered:
                            errors.append(
                                f"{name}:{line_no} (job {job_name}): actions/upload-artifact "
                                f"with.path {uncovered!r} is not covered by preceding "
                                f"macos-linux-artifact-guard with.path {guarded_paths!r}"
                            )
                    step_if = _extract_step_if(step_rows)
                    if step_if:
                        bypass_label = _bypass_condition_label(step_if)
                        if bypass_label is not None:
                            need_wipe = (
                                f"steps.{wipe_id}.outcome == 'success'"
                                if wipe_id
                                else "steps.wipe_keys.outcome == 'success'"
                            )
                            need_guard = (
                                f"steps.{guard_id}.outcome == 'success'"
                                if guard_id
                                else "steps.artifact_guard.outcome == 'success'"
                            )
                            conjuncts = _top_level_and_conjuncts(step_if)
                            if (
                                not wipe_id
                                or not guard_id
                                or conjuncts is None
                                or need_wipe not in conjuncts
                                or need_guard not in conjuncts
                            ):
                                errors.append(
                                    f"{name}:{line_no} (job {job_name}): {bypass_label}-gated "
                                    f"upload-artifact must require both `{need_wipe}` and `{need_guard}`"
                                )
                i = j
            else:
                i += 1

    for idx, line in enumerate(lines, start=1):
        if re.match(r"^jobs\s*:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if line and not line[0].isspace():
            if current_job is not None:
                check_job(current_job, job_lines)
                current_job = None
                job_lines = []
            in_jobs = False
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+)\s*:\s*$", line)
        if m:
            if current_job is not None:
                check_job(current_job, job_lines)
            current_job = m.group(1)
            job_lines = []
        elif current_job is not None:
            job_lines.append((idx, line))
    if current_job is not None:
        check_job(current_job, job_lines)
    return errors


def audit_workflow_text(name: str, text: str) -> list[str]:
    errors: list[str] = []
    cleaned = _strip_comments(text)

    if _PR_TARGET_RE.search(cleaned):
        errors.append(f"{name}: forbidden `pull_request_target` trigger")

    protected_envs = _uses_protected_environment(cleaned)
    if protected_envs:
        env_list = ", ".join(protected_envs)
        if _PR_TRIGGER_RE.search(cleaned):
            errors.append(
                f"{name}: workflow referencing protected environment(s) [{env_list}] "
                "must not declare a `pull_request` trigger"
            )
        if not _PERMISSIONS_RE.search(cleaned):
            errors.append(
                f"{name}: workflow referencing protected environment(s) [{env_list}] "
                "must declare explicit top-level `permissions:`"
            )
        missing = _checkout_blocks_missing_persist_false(cleaned)
        if missing:
            lines_str = ", ".join(str(line_no) for line_no in missing)
            errors.append(
                f"{name}: actions/checkout missing `persist-credentials: false` "
                f"in protected-environment workflow at line(s) {lines_str}"
            )
        errors.extend(_macos_signing_upload_guard_errors(name, cleaned))

    return errors


def audit_workflows_dir(workflows_dir: Path) -> list[str]:
    errors: list[str] = []
    files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not files:
        return [f"{workflows_dir}: no workflow files found"]
    for wf in files:
        errors.extend(audit_workflow_text(wf.name, wf.read_text(encoding="utf-8")))
    return errors


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        workflows_dir = Path(args[0])
    else:
        workflows_dir = Path(__file__).resolve().parents[2] / ".github" / "workflows"
    errors = audit_workflows_dir(workflows_dir)
    if errors:
        for err in errors:
            print(f"CUSTODY_ERROR: {err}", file=sys.stderr)
        return 1
    count = len([p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}])
    print(f"workflow secret-custody check passed ({count} workflows verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
