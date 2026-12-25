import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop/tools"))
import assemble_draft_release as assembly

SHA = "a" * 40
TREE = "b" * 40
VERSION = "1.2.3"
TAG = "desktop-v" + VERSION


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def receipt(self, path, data):
        path = self.root / path
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(json.dumps(data))

    def package(self, platform):
        return assembly.packages(platform, self.root, VERSION, SHA, TREE, "123", "1")

    def test_debian_source_name_size_and_digest(self):
        name = "mobile-release-kit-desktop_1.2.3-1_amd64.deb"
        original = dict(artifact=name, sha256=hashlib.sha256(b"fixture").hexdigest(), size=7,
                        sourceCommit=SHA, sourceTree=TREE)
        path = "candidate/assembly/assembly.json"
        self.receipt(path, original)
        file = self.root / "candidate/assembly" / name
        file.write_bytes(b"fixture")
        self.assertEqual(self.package("linux"), [file])
        for key, value in dict(artifact="../other.deb", sha256="0"*64, size=8, sourceCommit=TREE,
                               sourceTree=SHA).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.receipt(path, dict(original, **{key: value}))
                self.package("linux")

    def test_windows_refuses_nonshipping_or_mismatched_msi(self):
        name = "MobileReleaseKit-1.2.3-windows-x64.msi"
        self.receipt("binding.json", dict(version=VERSION, sourceCommit=SHA, sourceTree=TREE,
                                          target="x86_64-pc-windows-msvc"))
        receipt = dict(artifacts={name: hashlib.sha256(b"ordinary").hexdigest()}, shippingGate=True)
        self.receipt("msi/native-build-result.json", receipt)
        file = self.root / "msi" / name
        file.write_bytes(b"ordinary")
        self.assertEqual(self.package("windows"), [file])
        self.receipt("msi/native-build-result.json", dict(receipt, shippingGate=False))
        with self.assertRaises(ValueError):
            self.package("windows")
        self.receipt("msi/native-build-result.json", receipt)
        file.write_bytes(b"transformed")
        with self.assertRaises(ValueError):
            self.package("windows")

    def test_windows_production_qualification_layout_and_msix(self):
        name = "MobileReleaseKit-1.2.3-windows-x64.msi"
        msix_name = "MobileReleaseKit-1.2.3-windows-x64.msix"
        self.receipt("mrk-msi-build/binding.json", dict(version=VERSION, sourceCommit=SHA, sourceTree=TREE,
                                                        target="x86_64-pc-windows-msvc"))
        receipt = dict(
            artifacts={name: hashlib.sha256(b"ordinary").hexdigest()},
            launchCondition0Removed=True,
            transformRequired=False,
        )
        self.receipt("mrk-msi-build/msi/native-build-result.json", receipt)
        msi_file = self.root / "mrk-msi-build/msi" / name
        msi_file.write_bytes(b"ordinary")
        msix_dir = self.root / "msix"
        msix_dir.mkdir()
        msix_file = msix_dir / msix_name
        msix_file.write_bytes(b"msix-bytes")
        # Clean MSIX (no knownGaps report) is included
        self.assertEqual(self.package("windows"), [msi_file, msix_file])
        # MSIX with non-empty knownGaps (e.g. desktop-shell-not-runnable-inside-msix) is excluded
        self.receipt("msix/msix-qualification-report.json", {"knownGaps": ["desktop-shell-not-runnable-inside-msix"]})
        self.assertEqual(self.package("windows"), [msi_file])

    def test_mac_frozen_carrier(self):
        names = assembly.mac.image_names(VERSION)
        for name in names:
            (self.root / name).write_bytes(name.encode())
        package = dict(bytes=1, **{k: "e"*64 for k in ("sha256", "descriptorSha256", "signatureSha256",
                                                        "developerIdApplicationLeafSha256")})
        manifest = dict(schemaVersion=1, version=VERSION, release="example", target=assembly.mac.TARGET,
                        sourceCommit=SHA, sourceTree=TREE, buildRun="99", buildAttempt="1", carrierRun="123",
                        carrierAttempt="1", images={n: assembly.mac.record(self.root / n) for n in names},
                        packages={"Install.pkg": package, "Remove.pkg": package})
        self.receipt(assembly.mac.MANIFEST, manifest)
        files = (*names, assembly.mac.MANIFEST)
        (self.root / "SHA256SUMS").write_bytes(assembly.mac.checksum_bytes(self.root, files))
        self.assertEqual(self.package("macos"), [self.root / n for n in files])
        (self.root / names[0]).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.package("macos")

    def test_run_requires_successful_same_repo_branch_workflow_commit_and_id(self):
        repo = {"full_name": assembly.REPO}
        run = dict(id=123, run_attempt=2, conclusion="success", status="completed", head_sha=SHA,
                   head_branch="main", event="workflow_dispatch", repository=repo, head_repository=repo,
                   path=".github/workflows/" + assembly.WORKFLOWS["macos"])
        with patch.object(assembly, "api", return_value=run):
            self.assertEqual(assembly.admit_run("macos", "123", SHA), "2")
        for key, value in dict(id=124, conclusion="failure", status="queued", head_sha=TREE,
                               head_branch="untrusted", event="pull_request", path="other.yml",
                               head_repository={"full_name": "other/repo"}).items():
            with self.subTest(key=key), patch.object(assembly, "api", return_value=dict(run, **{key: value})):
                with self.assertRaises(ValueError):
                    assembly.admit_run("macos", "123", SHA)
        with patch.object(assembly, "api") as api, self.assertRaises(ValueError):
            assembly.admit_run("linux", "1/artifacts", SHA)
        api.assert_not_called()

    def test_verification_requires_source_ref_digest_and_platform_workflow(self):
        with patch.object(assembly, "gh") as gh:
            assembly.attested(Path("FILE"), assembly.WORKFLOWS["macos"], SHA)
        gh.assert_called_once_with("attestation", "verify", "FILE", "-R", assembly.REPO, "--signer-workflow",
                                   f"{assembly.REPO}/.github/workflows/{assembly.WORKFLOWS['macos']}",
                                   "--source-ref", "refs/heads/main",
                                   "--source-digest", SHA, "--deny-self-hosted-runners")

    def test_collect_only_verified_assets(self):
        work = self.root / "work"
        names = []
        def download(*args):
            dest = Path(args[-1])
            if dest.name == "msix":
                return
            dest.mkdir()
            name = dest.name + ".example"
            names.append(name)
            (dest / name).write_text(name)
        def packages(platform, root, *args):
            return [root / (platform + ".example")]
        env = {p.upper() + "_RUN": str(i) for i, p in enumerate(assembly.WORKFLOWS, 1)}
        with patch.dict(os.environ, env), patch.object(assembly, "source", return_value=(SHA, VERSION)), \
                patch.object(assembly, "gh", side_effect=download), patch.object(assembly, "attested") as attest, \
                patch.object(assembly, "admit_run", return_value="1"), patch.object(assembly, "packages", packages), \
                patch.object(assembly.subprocess, "check_output", return_value=TREE):
            assembly.collect(work)
        self.assertEqual(attest.call_count, 3)
        self.assertEqual((work/"assets/SHA256SUMS").read_text().splitlines(), [
            f"{hashlib.sha256(n.encode()).hexdigest()}  {n}" for n in sorted(names)])
        self.assertNotIn("{{", (work/"notes.md").read_text())

    def test_draft_creation_resume_and_conflicts(self):
        out = self.root / "assets"
        out.mkdir()
        file = out / "SHA256SUMS"
        file.write_text("fixture")
        (self.root / "notes.md").write_text("Notes")
        release = dict(id=123, tag_name=TAG, target_commitish=SHA, body="Notes", draft=True,
                       published_at=None, prerelease=True, assets=[])
        state = []
        tags = []
        def api(path, *args):
            if path.startswith("git/"):
                return tags
            if path.startswith("releases?"):
                return [state]
            if path == "releases":
                self.assertIn("draft=true", args)
                state.append(release)
            return release
        def upload(rid, subject):
            self.assertEqual(rid, 123)
            release["assets"].append(dict(name=subject.name, state="uploaded",
                                          digest="sha256:" + assembly.mac.record(subject)["sha256"]))
        with patch.object(assembly, "source", return_value=(SHA, VERSION)), patch.object(assembly, "api", api), \
                patch.object(assembly, "upload", side_effect=upload) as uploader:
            assembly.draft(self.root)
            assembly.draft(self.root)
            uploader.assert_called_once()
            for key, bad in dict(id=assembly.PROTECTED_DRAFT, target_commitish=TREE, draft=False,
                                 body="unrelated", assets=[dict(name="unknown")]).items():
                with self.subTest(key=key), patch.dict(release, {key: bad}), self.assertRaises(ValueError):
                    assembly.draft(self.root)
            release["assets"][0]["digest"] = "sha256:" + "0"*64
            with self.assertRaises(ValueError):
                assembly.draft(self.root)
            tags.append({"ref": "refs/tags/"+TAG})
            with self.assertRaisesRegex(ValueError, "tag already exists"):
                assembly.draft(self.root)
            uploader.assert_called_once()

    def test_workflow_authority_and_order(self):
        workflow = (ROOT/".github/workflows/desktop-draft-release.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:", workflow)
        self.assertNotRegex(workflow, r"(?m)^  (push|pull_request|workflow_call|workflow_run|schedule):")
        for gate in ("github.ref_protected", "inputs.target_sha == github.sha", "environment: release",
                     "persist-credentials: false", "cancel-in-progress: false"):
            self.assertIn(gate, workflow)
        steps = ["collect \"$WORK\"", "uses: actions/attest@", 'gh attestation verify "$checksum_file"',
                 "sha256sum --strict -c", 'draft "$WORK"']
        self.assertEqual(sorted(steps, key=workflow.index), steps)
