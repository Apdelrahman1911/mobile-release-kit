"""Tests for GitHub Actions signing-secret custody verification (#52, #30)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = ROOT / "desktop" / "tools" / "check_workflow_secret_custody.py"
NOTARY_LOG_PATH = ROOT / "desktop" / "tools" / "macos_linux_notary_log.py"

spec = importlib.util.spec_from_file_location("check_workflow_secret_custody", TOOL_PATH)
assert spec is not None and spec.loader is not None
custody = importlib.util.module_from_spec(spec)
spec.loader.exec_module(custody)

notary_spec = importlib.util.spec_from_file_location("macos_linux_notary_log", NOTARY_LOG_PATH)
assert notary_spec is not None and notary_spec.loader is not None
notary_log = importlib.util.module_from_spec(notary_spec)
notary_spec.loader.exec_module(notary_log)


class WorkflowSecretCustodyTests(unittest.TestCase):
    def test_repository_workflows_pass_custody_checks(self):
        errors = custody.audit_workflows_dir(ROOT / ".github" / "workflows")
        self.assertEqual(errors, [])

    def test_rejects_pull_request_target_trigger(self):
        wf = """
name: Unsafe
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-24.04
    steps: []
"""
        errors = custody.audit_workflow_text("unsafe.yml", wf)
        self.assertTrue(any("pull_request_target" in e for e in errors), errors)

    def test_rejects_pull_request_on_signing_environment(self):
        wf = """
name: Unsafe Signing
on:
  pull_request:
permissions:
  contents: read
jobs:
  sign:
    environment: macos-developer-id
    runs-on: macos-26
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
"""
        errors = custody.audit_workflow_text("unsafe-signing.yml", wf)
        self.assertTrue(any("pull_request" in e and "macos-developer-id" in e for e in errors), errors)

    def test_rejects_missing_permissions_and_persist_credentials_on_release_env(self):
        wf = """
name: Unsafe Release
on:
  workflow_dispatch:
jobs:
  rel:
    environment: release
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
"""
        errors = custody.audit_workflow_text("unsafe-release.yml", wf)
        self.assertTrue(any("permissions:" in e for e in errors), errors)
        self.assertTrue(any("persist-credentials: false" in e for e in errors), errors)

    def test_accepts_hardened_signing_workflow(self):
        wf = """
name: Hardened Release
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  rel:
    environment: release
    runs-on: ubuntu-24.04
    steps:
      - name: Checkout exact commit
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
"""
        errors = custody.audit_workflow_text("hardened.yml", wf)
        self.assertEqual(errors, [])

    def test_rejects_always_upload_bypassing_wipe_and_guard_in_macos_signing_job(self):
        wf = """
name: Unsafe Always Upload
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  package:
    environment: macos-developer-id
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - id: wipe_keys
        if: always()
        uses: ./.github/actions/macos-linux-wipe-keys
      - id: artifact_guard
        if: always()
        uses: ./.github/actions/macos-linux-artifact-guard
        with:
          path: ${{ runner.temp }}/out
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        if: always() && steps.signed.outcome == 'success'
        with:
          path: ${{ runner.temp }}/out
"""
        errors = custody.audit_workflow_text("unsafe-always.yml", wf)
        self.assertTrue(any("always()-gated upload-artifact" in e for e in errors), errors)

    def test_rejects_wipe_keys_without_if_always_in_macos_signing_job(self):
        for wipe_step in (
            "      - uses: ./.github/actions/macos-linux-wipe-keys",
            "      - if: success()\n        uses: ./.github/actions/macos-linux-wipe-keys",
            "      - if: always() && steps.sign.outcome == 'success'\n        uses: ./.github/actions/macos-linux-wipe-keys",
        ):
            wf = f"""
name: Unsafe Wipe
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sign:
    environment: macos-developer-id
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
{wipe_step}
      - uses: ./.github/actions/macos-linux-artifact-guard
        with:
          path: ${{{{ runner.temp }}}}/out
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        with:
          path: ${{{{ runner.temp }}}}/out
"""
            with self.subTest(wipe_step=wipe_step):
                errors = custody.audit_workflow_text("unsafe-wipe.yml", wf)
                self.assertTrue(any("must declare `if: always()`" in e for e in errors), errors)

    def test_rejects_not_cancelled_and_failure_bypass_on_upload_artifact(self):
        cases = [
            ("!cancelled()", "!cancelled()"),
            ("${{ !cancelled() }}", "!cancelled()"),
            ("failure()", "failure()"),
            ("failure() && steps.wipe_keys.outcome == 'success'", "failure()"),
            (
                "always() || (steps.wipe_keys.outcome == 'success' && steps.artifact_guard.outcome == 'success')",
                "always()",
            ),
        ]
        for cond, expected in cases:
            wf = f"""
name: Unsafe Bypass
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  package:
    environment: macos-developer-id
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - id: wipe_keys
        if: always()
        uses: ./.github/actions/macos-linux-wipe-keys
      - id: artifact_guard
        if: always() && steps.wipe_keys.outcome == 'success'
        uses: ./.github/actions/macos-linux-artifact-guard
        with:
          path: ${{{{ runner.temp }}}}/out
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        if: {cond}
        with:
          path: ${{{{ runner.temp }}}}/out
"""
            with self.subTest(cond=cond):
                errors = custody.audit_workflow_text("unsafe-bypass.yml", wf)
                self.assertTrue(
                    any(f"{expected}-gated upload-artifact" in e for e in errors), errors
                )

    def test_accepts_explicitly_gated_bypass_and_matching_or_child_paths(self):
        for cond in (
            "always() && steps.wipe_keys.outcome == 'success' && steps.artifact_guard.outcome == 'success'",
            "!cancelled() && steps.wipe_keys.outcome == 'success' && steps.artifact_guard.outcome == 'success'",
            "failure() && steps.wipe_keys.outcome == 'success' && steps.artifact_guard.outcome == 'success'",
        ):
            for upload_path in (
                "${{ runner.temp }}/out",
                "${{ runner.temp }}/out/",
                "${{ runner.temp }}/out/sub/bundle.dmg",
                "|\n            ${{ runner.temp }}/out/a.pkg\n            ${{ runner.temp }}/out/sub/b.json",
            ):
                wf = f"""
name: Safe Signing Upload
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  package:
    environment: macos-developer-id
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - id: wipe_keys
        if: always()
        uses: ./.github/actions/macos-linux-wipe-keys
      - id: artifact_guard
        if: always() && steps.wipe_keys.outcome == 'success'
        uses: ./.github/actions/macos-linux-artifact-guard
        with:
          path: ${{{{ runner.temp }}}}/out
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        if: {cond}
        with:
          path: {upload_path}
"""
                with self.subTest(cond=cond, upload_path=upload_path):
                    errors = custody.audit_workflow_text("safe-upload.yml", wf)
                    self.assertEqual(errors, [])

    def test_rejects_upload_artifact_path_mismatch_against_artifact_guard(self):
        mismatches = [
            ("${{ runner.temp }}/guarded", "${{ runner.temp }}/other"),
            ("${{ runner.temp }}/guarded", "${{ runner.temp }}/guarded-extra"),
            ("${{ runner.temp }}/guarded", "${{ runner.temp }}/guarded/../keys"),
            ("${{ runner.temp }}/guarded/sub", "${{ runner.temp }}/guarded"),
            (
                "${{ runner.temp }}/guarded",
                "|\n            ${{ runner.temp }}/guarded/ok.dmg\n            ${{ runner.temp }}/leaked/key.json",
            ),
        ]
        for guard_path, upload_path in mismatches:
            wf = f"""
name: Mismatched Guard Path
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sign:
    environment: macos-developer-id
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - if: always()
        uses: ./.github/actions/macos-linux-wipe-keys
      - uses: ./.github/actions/macos-linux-artifact-guard
        with:
          path: {guard_path}
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        with:
          path: {upload_path}
"""
            with self.subTest(guard_path=guard_path, upload_path=upload_path):
                errors = custody.audit_workflow_text("mismatch.yml", wf)
                self.assertTrue(any("is not covered by preceding" in e for e in errors), errors)


class NotaryLogSecurityTests(unittest.TestCase):
    def test_validate_notary_url_accepts_approved_https_hosts(self):
        for url in (
            "https://appstoreconnect.apple.com/notary/v2/submissions?limit=100",
            "https://developer-submissions-prod.s3-us-west-2.amazonaws.com/log.json?X-Amz-Signature=abc",
            "https://notary.apple.com:443/logs/123",
        ):
            with self.subTest(url=url):
                self.assertEqual(notary_log.validate_notary_url(url), url)

    def test_validate_notary_url_rejects_untrusted_schemes_hosts_and_userinfo(self):
        bad_urls = [
            "",
            "file:///etc/passwd",
            "http://appstoreconnect.apple.com/notary/v2/submissions",
            "https://appstoreconnect.apple.com@evil.example/log.json",
            "https://user:pass@appstoreconnect.apple.com/log.json",
            "https://evil-apple.com/log.json",
            "https://apple.com.evil.example/log.json",
            "https://amazonaws.com.evil.example/log.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://appstoreconnect.apple.com:8443/log.json",
            "https://bad_host.apple.com/log.json",
            "https://appstoreconnect.apple.com./log.json",
            "https://appstoreconnect.apple.com/log\n.json",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(SystemExit) as ctx:
                    notary_log.validate_notary_url(url)
                self.assertIn("untrusted-url", str(ctx.exception))

    def test_opener_disables_proxies_and_refuses_redirects(self):
        with mock.patch.dict(
            os.environ,
            {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"},
        ):
            opener = notary_log._build_https_opener()
        https_handlers = opener.handle_open.get("https", [])
        self.assertEqual(len(https_handlers), 1)
        self.assertIsInstance(https_handlers[0], urllib.request.HTTPSHandler)
        self.assertNotIn("file", opener.handle_open)
        self.assertNotIn("http", opener.handle_open)
        self.assertFalse(any(isinstance(h, urllib.request.FileHandler) for h in opener.handlers))
        redirect_handler = notary_log._NoRedirectHandler()
        with self.assertRaises(SystemExit) as ctx:
            redirect_handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/")
        self.assertIn("redirect-302", str(ctx.exception))

    def test_get_rejects_oversized_response(self):
        oversized = io.BytesIO(b"a" * (notary_log.MAX_RESPONSE_BYTES + 16))

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, n=-1):
                return oversized.read(n)

        with mock.patch.object(notary_log._OPENER, "open", return_value=_FakeResp()):
            with self.assertRaises(SystemExit) as ctx:
                notary_log.get("https://appstoreconnect.apple.com/notary/v2/submissions")
        self.assertIn("response-too-large", str(ctx.exception))

    def test_token_passes_timeout_and_scrubs_pem_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            key_path = Path(td) / "notary.json"
            key_path.write_text(
                json.dumps(
                    {
                        "issuer_id": "00000000-0000-0000-0000-000000000000",
                        "key_id": "DUMMYKEYID",
                        "private_key": "A" * 128,
                    }
                ),
                encoding="utf-8",
            )
            observed_pem_path: list[str] = []
            observed_timeout: list[int | None] = []

            def fake_run(cmd, **kwargs):
                observed_pem_path.append(cmd[-1])
                observed_timeout.append(kwargs.get("timeout"))
                raise RuntimeError("boom during openssl")

            with mock.patch.object(notary_log.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(RuntimeError):
                    notary_log.token(str(key_path))
            self.assertEqual(observed_timeout, [30])
            self.assertEqual(len(observed_pem_path), 1)
            self.assertFalse(os.path.exists(observed_pem_path[0]))


if __name__ == "__main__":
    unittest.main()
