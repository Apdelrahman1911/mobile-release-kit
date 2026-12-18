#!/usr/bin/env python3
"""Hosted macOS installed-app acceptance verifier for #17 (Git timing) and #62 (Android journey).

Designed to run directly under the installed Mobile Release Kit bundled Python
runtime with PYTHONPATH pointing to the installed core.zip, exercising the real
shipped binaries and core code without contacting any Store.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import inspect
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "desktop/tools/android_dependency_preparation_data"
GIT_BUDGET_SECONDS = 120.0
GIT_MAX_ALLOWED_SINGLE_SECONDS = 30.0

artifact_inspection = None
mrk_config = None
local_git = None
git_read = None
git_core = None


def load_installed_core(core_zip: Path) -> None:
    global artifact_inspection, mrk_config, local_git, git_read, git_core
    resolved = core_zip.resolve()
    need(resolved.is_file() and resolved.suffix == ".zip", f"missing-core-zip:{resolved}")
    sys.path.insert(0, str(resolved))
    from mobile_release import artifact_inspection as _ai
    from mobile_release import config as _cfg
    from mobile_release import git_repository_local as _lg
    from mobile_release import git_repository_read as _gr
    from mobile_release import git_service as _gc
    artifact_inspection = _ai
    mrk_config = _cfg
    local_git = _lg
    git_read = _gr
    git_core = _gc
    loaded_from = str(getattr(_gc, "__file__", ""))
    need(str(resolved) in loaded_from, f"core-not-loaded-from-installed-zip:{loaded_from}")


def need(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"acceptance-refused: {message}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
            timeout: int = 600, label: str = "cmd") -> subprocess.CompletedProcess[str]:
    done = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if done.returncode != 0:
        tail = ((done.stdout or "") + "\n" + (done.stderr or ""))[-4000:]
        raise SystemExit(f"acceptance-refused: {label} rc={done.returncode}\n{tail}")
    return done


class _AcceptanceOwner:
    def __init__(self, op_id: str, root: Path, action: str, expected_rev: str) -> None:
        self.operation_id = op_id
        self._root = root.resolve()
        self._action = action
        self._expected_rev = expected_rev
        self.intents: list[object] = []

    def check_current(self, root: Path, action: str, expected_revision: str) -> None:
        need(
            root.resolve() == self._root and action == self._action and expected_revision == self._expected_rev,
            f"owner-mismatch:{action}",
        )

    def record_intent(self, intent: object) -> None:
        self.intents.append(intent)


def make_png_rgba(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    """Create a valid solid-color RGBA PNG using only Python stdlib zlib/struct."""
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    row = b"\x00" + (bytes(rgba) * width)
    raw = row * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, level=6))
        + chunk(b"IEND", b"")
    )


def git_init_repo(repo_dir: Path) -> None:
    git_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(repo_dir.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "MRK Acceptance",
        "GIT_AUTHOR_EMAIL": "acceptance@mobile-release-kit.invalid",
        "GIT_COMMITTER_NAME": "MRK Acceptance",
        "GIT_COMMITTER_EMAIL": "acceptance@mobile-release-kit.invalid",
    }
    run_cmd(["/usr/bin/git", "init", "-b", "main", str(repo_dir)], env=git_env, label="git-init")
    run_cmd(["/usr/bin/git", "-C", str(repo_dir), "config", "user.name", "MRK Acceptance"], env=git_env, label="git-cfg-name")
    run_cmd(["/usr/bin/git", "-C", str(repo_dir), "config", "user.email", "acceptance@mobile-release-kit.invalid"], env=git_env, label="git-cfg-email")
    run_cmd(["/usr/bin/git", "-C", str(repo_dir), "config", "commit.gpgsign", "false"], env=git_env, label="git-cfg-gpg")


def run_git_timing(out_path: Path) -> dict:
    """Issue #17: Re-measure installed GitLocalRepository (GitCli Checked) on macOS."""
    has_scan_names = hasattr(git_read._ReadSession, "_scan_names")
    need(has_scan_names, "installed-core-missing-pr118-scan-names")

    tmp_root = Path(tempfile.mkdtemp(prefix="mrk-git-timing-")).resolve()
    try:
        repo_dir = tmp_root / "repo"
        repo_dir.mkdir(mode=0o700)
        git_init_repo(repo_dir)
        for i in range(40):
            sub = repo_dir / f"pkg_{i // 10}"
            sub.mkdir(exist_ok=True)
            (sub / f"file_{i:02d}.txt").write_text(f"initial-{i}\n", encoding="utf-8")
        git_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "MRK Acceptance",
            "GIT_AUTHOR_EMAIL": "acceptance@mobile-release-kit.invalid",
            "GIT_COMMITTER_NAME": "MRK Acceptance",
            "GIT_COMMITTER_EMAIL": "acceptance@mobile-release-kit.invalid",
        }
        run_cmd(["/usr/bin/git", "-C", str(repo_dir), "add", "."], env=git_env, label="git-add-initial")
        run_cmd(["/usr/bin/git", "-C", str(repo_dir), "commit", "-m", "initial 40 files"], env=git_env, label="git-commit-initial")

        identity = git_core.CommitIdentity("MRK Acceptance", "acceptance@mobile-release-kit.invalid")

        def new_repo() -> local_git.GitLocalRepository:
            return local_git.GitLocalRepository(
                repo_dir,
                git_executable=Path("/usr/bin/git"),
                work_end=time.monotonic() + GIT_BUDGET_SECONDS,
            )

        # 1. Clean observe
        t0 = time.monotonic()
        obs0 = new_repo().observe()
        observe_s = round(time.monotonic() - t0, 3)

        # 2. Single stage transaction
        (repo_dir / "pkg_0/file_00.txt").write_text("modified-for-stage\n", encoding="utf-8")
        t0 = time.monotonic()
        r = new_repo()
        obs = r.observe()
        rev = obs.revision
        review = r.prepare_local("stage", expected_revision=rev, paths=("pkg_0/file_00.txt",))
        owner = _AcceptanceOwner("op-stage-1", repo_dir, "stage", rev)
        res = r.apply_review(review, owner, expected_digest=review.digest)
        stage_s = round(time.monotonic() - t0, 3)
        need(res.state == "succeeded" and res.settlement == "settled", f"stage-failed:{res}")

        # 3. Single commit transaction
        t0 = time.monotonic()
        r = new_repo()
        obs = r.observe()
        rev = obs.revision
        review = r.prepare_local("commit", expected_revision=rev, message="acceptance stage+commit", identity=identity)
        owner = _AcceptanceOwner("op-commit-1", repo_dir, "commit", rev)
        res = r.apply_review(review, owner, expected_digest=review.digest)
        commit_s = round(time.monotonic() - t0, 3)
        need(res.state == "succeeded" and res.settlement == "settled", f"commit-failed:{res}")

        # 4. 7-transaction stress loop (stage -> unstage -> stage -> commit -> modify -> stage -> commit)
        stress_start = time.monotonic()
        steps = [
            ("write", "pkg_1/file_10.txt", "stress-a\n"),
            ("stage", "pkg_1/file_10.txt", None),
            ("unstage", "pkg_1/file_10.txt", None),
            ("stage", "pkg_1/file_10.txt", None),
            ("commit", "stress commit 1", None),
            ("write", "pkg_2/file_20.txt", "stress-b\n"),
            ("stage", "pkg_2/file_20.txt", None),
            ("commit", "stress commit 2", None),
            ("write", "pkg_3/file_30.txt", "stress-c\n"),
            ("stage", "pkg_3/file_30.txt", None),
        ]
        tx_times: list[dict] = []
        tx_idx = 0
        for kind, arg1, arg2 in steps:
            if kind == "write":
                (repo_dir / arg1).write_text(arg2, encoding="utf-8")
                continue
            tx_idx += 1
            t1 = time.monotonic()
            r = new_repo()
            obs = r.observe()
            rev = obs.revision
            if kind in ("stage", "unstage"):
                review = r.prepare_local(kind, expected_revision=rev, paths=(arg1,))
            else:
                review = r.prepare_local("commit", expected_revision=rev, message=arg1, identity=identity)
            owner = _AcceptanceOwner(f"op-stress-{tx_idx}", repo_dir, kind, rev)
            res = r.apply_review(review, owner, expected_digest=review.digest)
            dt = round(time.monotonic() - t1, 3)
            need(res.state == "succeeded" and res.settlement == "settled", f"stress-{kind}-failed:{res}")
            tx_times.append({"tx": tx_idx, "action": kind, "seconds": dt})
        stress_total_s = round(time.monotonic() - stress_start, 3)

        need(stage_s < GIT_MAX_ALLOWED_SINGLE_SECONDS, f"stage-too-slow:{stage_s}")
        need(commit_s < GIT_MAX_ALLOWED_SINGLE_SECONDS, f"commit-too-slow:{commit_s}")
        need(stress_total_s < GIT_BUDGET_SECONDS, f"stress-exceeded-budget:{stress_total_s}")

        result = {
            "issue": 17,
            "passed": True,
            "pythonExecutable": sys.executable,
            "coreModuleFile": inspect.getsourcefile(git_core) or str(git_core.__file__),
            "pr118ScanNamesPresent": has_scan_names,
            "macosVersion": platform.mac_ver()[0],
            "machine": platform.machine(),
            "budgetSeconds": GIT_BUDGET_SECONDS,
            "observeSeconds": observe_s,
            "stageSeconds": stage_s,
            "stageHeadroomX": round(GIT_BUDGET_SECONDS / max(stage_s, 0.001), 1),
            "commitSeconds": commit_s,
            "commitHeadroomX": round(GIT_BUDGET_SECONDS / max(commit_s, 0.001), 1),
            "stressTransactions": len(tx_times),
            "stressTotalSeconds": stress_total_s,
            "stressHeadroomX": round(GIT_BUDGET_SECONDS / max(stress_total_s, 0.001), 1),
            "transactions": tx_times,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2, sort_keys=True))
        return result
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def materialize_android_project(project_dir: Path) -> None:
    fixture = json.loads((FIXTURE_DIR / "project-v1.json").read_text(encoding="utf-8"))
    for rel, encoded in fixture["files"].items():
        need(rel.startswith("project/"), f"unexpected-fixture-path:{rel}")
        dst = project_dir / rel.removeprefix("project/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(base64.b64decode(encoded))
    (project_dir / "gradle/verification-metadata.xml").write_bytes(
        (FIXTURE_DIR / "verification-v1.xml").read_bytes()
    )
    (project_dir / "buildscript-gradle.lockfile").write_bytes(
        (FIXTURE_DIR / "phase-a/buildscript-gradle.lockfile").read_bytes()
    )
    (project_dir / "app/gradle.lockfile").write_bytes(
        (FIXTURE_DIR / "phase-a/app-gradle.lockfile").read_bytes()
    )


def run_android_journey(out_path: Path, gradle_bin: Path, java_home: Path, android_home: Path) -> dict:
    """Issue #62: End-to-end Android Gradle project journey on installed macOS 0.2.14 (no Store contact)."""
    tmp_root = Path(tempfile.mkdtemp(prefix="mrk-android-journey-")).resolve()
    steps_report: list[dict] = []
    try:
        project_dir = tmp_root / "android-project"
        project_dir.mkdir(mode=0o700)
        materialize_android_project(project_dir)
        git_init_repo(project_dir)
        git_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "MRK Acceptance",
            "GIT_AUTHOR_EMAIL": "acceptance@mobile-release-kit.invalid",
            "GIT_COMMITTER_NAME": "MRK Acceptance",
            "GIT_COMMITTER_EMAIL": "acceptance@mobile-release-kit.invalid",
        }
        run_cmd(["/usr/bin/git", "-C", str(project_dir), "add", "."], env=git_env, label="android-git-add-init")
        run_cmd(["/usr/bin/git", "-C", str(project_dir), "commit", "-m", "seed verified Android Gradle fixture"], env=git_env, label="android-git-commit-init")

        # Step 1: Open project and validate configuration using installed core.zip
        cfg_path = project_dir / "release/mobile-release.json"
        ver_path = project_dir / "release/version.properties"
        cfg = mrk_config.load_config(cfg_path)
        android_sec = cfg.section("android")
        ver_vals = mrk_config.parse_key_value_text(ver_path.read_text(encoding="utf-8"))
        need(cfg.platform_enabled("android") and android_sec.get("applicationId") == "org.example.saved", "step1-config")
        need(ver_vals.get("VERSION_NAME") == "1.2.3" and ver_vals.get("BUILD_NUMBER") == "7", "step1-version")
        steps_report.append({
            "step": "1. Open project & validate config",
            "status": "PASSED",
            "evidence": f"applicationId={android_sec['applicationId']}, module={android_sec['module']}, version=1.2.3 (7)",
        })

        # Step 2: Configuration save + file-effect check
        raw_cfg = mrk_config.parse_config_text(cfg_path.read_text(encoding="utf-8"))
        raw_cfg["metadata"]["androidLocales"] = ["en-US", "de-DE"]
        updated_cfg_text = json.dumps(raw_cfg, indent=2) + "\n"
        cfg_path.write_text(updated_cfg_text, encoding="utf-8")
        reloaded_cfg = mrk_config.load_config(cfg_path)
        reloaded_locales = list(reloaded_cfg.section("metadata").get("androidLocales", []))
        need(reloaded_locales == ["en-US", "de-DE"], "step2-config-reload")
        steps_report.append({
            "step": "2. Configuration save",
            "status": "PASSED",
            "evidence": f"androidLocales={reloaded_locales}, sha256={sha256_file(cfg_path)[:16]}",
        })

        # Step 3: Release version edit + file-effect check
        # Use atomic temp-file replacement and advance mtime so Git's 1-second
        # index stat cache never aliases the equal-length 1.2.3 (7) -> 1.2.4 (8) edit.
        new_version_name = "1.2.4"
        new_build_number = "8"
        tmp_ver = ver_path.with_name(ver_path.name + ".tmp")
        tmp_ver.write_text(
            f"VERSION_NAME={new_version_name}\nBUILD_NUMBER={new_build_number}\n",
            encoding="utf-8",
        )
        tmp_ver.replace(ver_path)
        bumped_mtime = ver_path.stat().st_mtime + 2.0
        os.utime(ver_path, (bumped_mtime, bumped_mtime))
        parsed_ver = mrk_config.parse_key_value_text(ver_path.read_text(encoding="utf-8"))
        need(parsed_ver == {"VERSION_NAME": "1.2.4", "BUILD_NUMBER": "8"}, "step3-version-reload")
        steps_report.append({
            "step": "3. Release version edit",
            "status": "PASSED",
            "evidence": f"VERSION_NAME=1.2.4, BUILD_NUMBER=8, sha256={sha256_file(ver_path)[:16]}",
        })

        # Step 4: Metadata text and images + file-effect check
        meta_dir = project_dir / "release/store/android/en-US"
        (meta_dir / "changelogs").mkdir(parents=True, exist_ok=True)
        (meta_dir / "images").mkdir(parents=True, exist_ok=True)
        (meta_dir / "title.txt").write_text("MRK Android Acceptance App\n", encoding="utf-8")
        (meta_dir / "short_description.txt").write_text("Verified Android release fixture for macOS acceptance.\n", encoding="utf-8")
        (meta_dir / "full_description.txt").write_text("End-to-end Android Gradle project journey tested without Store contact.\n", encoding="utf-8")
        (meta_dir / "changelogs/8.txt").write_text("Acceptance test build 1.2.4 (8).\n", encoding="utf-8")
        icon_bytes = make_png_rgba(512, 512, (24, 119, 242, 255))
        icon_path = meta_dir / "images/icon.png"
        icon_path.write_bytes(icon_bytes)
        need(icon_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n", "step4-png-header")
        w, h = struct.unpack(">II", icon_path.read_bytes()[16:24])
        need((w, h) == (512, 512), "step4-png-dimensions")
        steps_report.append({
            "step": "4. Metadata text & images",
            "status": "PASSED",
            "evidence": f"title/short/full/changelog + 512x512 icon.png ({len(icon_bytes)} B, sha256={sha256_bytes(icon_bytes)[:16]})",
        })

        # Step 5: Disposable test keystore creation & inspection (never print password)
        ks_dir = tmp_root / "keystore"
        ks_dir.mkdir(mode=0o700)
        ks_path = ks_dir / "disposable-upload.p12"
        ks_pass = secrets.token_hex(16)
        ks_alias = "mrk-test-upload"
        keytool = java_home / "bin/keytool"
        jarsigner = java_home / "bin/jarsigner"
        need(keytool.is_file() and jarsigner.is_file(), "step5-jdk-tools-missing")
        ks_env = {"PATH": f"{java_home}/bin:/usr/bin:/bin", "JAVA_HOME": str(java_home), "MRK_KS_PASS": ks_pass}
        run_cmd([
            str(keytool), "-genkeypair", "-v",
            "-storetype", "PKCS12",
            "-keystore", str(ks_path),
            "-storepass:env", "MRK_KS_PASS",
            "-keypass:env", "MRK_KS_PASS",
            "-alias", ks_alias,
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
            "-dname", "CN=MRK Test Upload, O=Acceptance, C=US",
        ], env=ks_env, label="keytool-genkeypair")
        list_out = run_cmd([
            str(keytool), "-list", "-v",
            "-storetype", "PKCS12",
            "-keystore", str(ks_path),
            "-storepass:env", "MRK_KS_PASS",
            "-alias", ks_alias,
        ], env=ks_env, label="keytool-inspect").stdout
        need("SHA256:" in list_out and ks_alias in list_out, "step5-keytool-inspect")
        cert_sha256 = next((line.strip() for line in list_out.splitlines() if "SHA256:" in line), "")
        steps_report.append({
            "step": "5. Disposable keystore creation & inspection",
            "status": "PASSED",
            "evidence": f"PKCS12 RSA-2048 alias={ks_alias}, {cert_sha256[:48]}",
        })

        # Step 6: Real Gradle :app:bundleRelease build + jarsigner sign + installed core.zip AAB inspection
        aapt2_bin = android_home / "build-tools/35.0.0/aapt2"
        need(aapt2_bin.is_file(), f"step6-aapt2-missing:{aapt2_bin}")
        gradle_user_home = tmp_root / "gradle-home"
        gradle_user_home.mkdir(mode=0o700)
        gradle_env = {
            "PATH": f"{java_home}/bin:/usr/bin:/bin",
            "HOME": str(tmp_root),
            "JAVA_HOME": str(java_home),
            "ANDROID_HOME": str(android_home),
            "ANDROID_SDK_ROOT": str(android_home),
            "GRADLE_USER_HOME": str(gradle_user_home),
            "MOBILE_RELEASE_VERSION_NAME": new_version_name,
            "MOBILE_RELEASE_BUILD_NUMBER": new_build_number,
            "MOBILE_RELEASE_REQUIRE_SIGNING": "false",
        }
        t_build = time.monotonic()
        run_cmd([
            str(gradle_bin), "--no-daemon", "--stacktrace",
            f"-Dorg.gradle.java.home={java_home}",
            f"-Porg.gradle.java.home={java_home}",
            f"-Dandroid.aapt2FromMavenOverride={aapt2_bin}",
            f"-Pandroid.aapt2FromMavenOverride={aapt2_bin}",
            "--dependency-verification", "strict",
            ":app:bundleRelease",
        ], cwd=project_dir, env=gradle_env, timeout=600, label="gradle-bundleRelease")
        gradle_seconds = round(time.monotonic() - t_build, 1)

        unsigned_aab = project_dir / "app/build/outputs/bundle/release/app-release.aab"
        need(unsigned_aab.is_file() and unsigned_aab.stat().st_size > 0, "step6-aab-missing")
        signed_aab = tmp_root / "app-release-signed.aab"
        shutil.copyfile(unsigned_aab, signed_aab)
        run_cmd([
            str(jarsigner),
            "-storetype", "PKCS12",
            "-keystore", str(ks_path),
            "-storepass:env", "MRK_KS_PASS",
            "-keypass:env", "MRK_KS_PASS",
            "-sigalg", "SHA256withRSA",
            "-digestalg", "SHA-256",
            str(signed_aab),
            ks_alias,
        ], env=ks_env, label="jarsigner-sign-aab")
        verify_out = run_cmd([
            str(jarsigner), "-verify", "-verbose", str(signed_aab),
        ], env=ks_env, label="jarsigner-verify-aab").stdout
        need("jar verified." in verify_out, "step6-jarsigner-verify")

        # Inspect signed AAB via installed core.zip artifact_inspection bounds + zip structure
        with zipfile.ZipFile(signed_aab, "r") as zf:
            infos = zf.infolist()
            names = {info.filename for info in infos}
            expanded = sum(info.file_size for info in infos)
            central_bytes = sum(len(info.filename.encode("utf-8")) + 46 for info in infos)
            artifact_inspection.aab_directory_data(
                len(infos), central_bytes, signed_aab.stat().st_size, expanded
            )
            need("base/manifest/AndroidManifest.xml" in names, "step6-aab-manifest")
            need(any(n.startswith("META-INF/") and n.endswith(".RSA") for n in names), "step6-aab-rsa-sig")
            need("META-INF/MANIFEST.MF" in names, "step6-aab-mf")
        signed_aab_sha = sha256_file(signed_aab)
        steps_report.append({
            "step": "6. Gradle :app:bundleRelease + sign + AAB inspection",
            "status": "PASSED",
            "evidence": (
                f"built in {gradle_seconds}s, jarsigner -verify -verbose passed, "
                f"{len(infos)} AAB entries, {signed_aab.stat().st_size} B, sha256={signed_aab_sha[:16]}"
            ),
        })

        # Step 7: History commit + dirty-edit recovery via installed GitLocalRepository
        identity = git_core.CommitIdentity("MRK Acceptance", "acceptance@mobile-release-kit.invalid")

        def new_repo() -> local_git.GitLocalRepository:
            return local_git.GitLocalRepository(
                project_dir,
                git_executable=Path("/usr/bin/git"),
                work_end=time.monotonic() + GIT_BUDGET_SECONDS,
            )

        changed_paths = (
            "release/mobile-release.json",
            "release/version.properties",
            "release/store/android/en-US/title.txt",
            "release/store/android/en-US/short_description.txt",
            "release/store/android/en-US/full_description.txt",
            "release/store/android/en-US/changelogs/8.txt",
            "release/store/android/en-US/images/icon.png",
        )
        r = new_repo()
        obs = r.observe()
        rev = obs.revision
        stage_rev = r.prepare_local("stage", expected_revision=rev, paths=changed_paths)
        stage_res = r.apply_review(stage_rev, _AcceptanceOwner("android-stage", project_dir, "stage", rev), expected_digest=stage_rev.digest)
        need(stage_res.state == "succeeded" and stage_res.settlement == "settled", f"step7-stage-failed:{stage_res}")

        r = new_repo()
        obs = r.observe()
        rev = obs.revision
        commit_rev = r.prepare_local("commit", expected_revision=rev, message="Android release 1.2.4 (8) metadata and config", identity=identity)
        commit_res = r.apply_review(commit_rev, _AcceptanceOwner("android-commit", project_dir, "commit", rev), expected_digest=commit_rev.digest)
        need(commit_res.state == "succeeded" and commit_res.settlement == "settled", f"step7-commit-failed:{commit_res}")

        committed_ver_bytes = ver_path.read_bytes()
        # Simulate an interrupted/dirty edit and verify detection + recovery
        tmp_dirty = ver_path.with_name(ver_path.name + ".dirty")
        tmp_dirty.write_text("VERSION_NAME=9.9.9-broken\nBUILD_NUMBER=999\n", encoding="utf-8")
        tmp_dirty.replace(ver_path)
        dirty_mtime = ver_path.stat().st_mtime + 2.0
        os.utime(ver_path, (dirty_mtime, dirty_mtime))
        dirty_obs = new_repo().observe()
        dirty_paths = {entry.path for entry in dirty_obs.changes}
        need("release/version.properties" in dirty_paths, f"step7-dirty-not-detected:{dirty_paths}")
        run_cmd(["/usr/bin/git", "-C", str(project_dir), "checkout", "--", "release/version.properties"], env=git_env, label="android-recover")
        clean_obs = new_repo().observe()
        need(ver_path.read_bytes() == committed_ver_bytes, "step7-recovered-bytes-mismatch")
        need(len(clean_obs.changes) == 0, f"step7-not-clean-after-recovery:{clean_obs.changes}")
        head_sha = run_cmd(["/usr/bin/git", "-C", str(project_dir), "rev-parse", "--short", "HEAD"], env=git_env, label="android-head").stdout.strip()
        steps_report.append({
            "step": "7. History commit & dirty-edit recovery",
            "status": "PASSED",
            "evidence": f"committed 7 files via GitLocalRepository ({head_sha}), detected dirty edit, restored exact committed bytes & clean tree",
        })

        result = {
            "issue": 62,
            "passed": True,
            "pythonExecutable": sys.executable,
            "macosVersion": platform.mac_ver()[0],
            "machine": platform.machine(),
            "gradleBuildSeconds": gradle_seconds,
            "signedAabBytes": signed_aab.stat().st_size,
            "signedAabSha256": signed_aab_sha,
            "steps": steps_report,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2, sort_keys=True))
        return result
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-zip", type=Path, required=True)
    sub = parser.add_subparsers(dest="mode", required=True)
    p_git = sub.add_parser("git-timing")
    p_git.add_argument("--out", type=Path, required=True)
    p_and = sub.add_parser("android-journey")
    p_and.add_argument("--out", type=Path, required=True)
    p_and.add_argument("--gradle", type=Path, required=True)
    p_and.add_argument("--java-home", type=Path, required=True)
    p_and.add_argument("--android-home", type=Path, required=True)
    args = parser.parse_args(argv)
    load_installed_core(args.core_zip)
    if args.mode == "git-timing":
        run_git_timing(args.out)
    else:
        run_android_journey(args.out, args.gradle, args.java_home, args.android_home)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
