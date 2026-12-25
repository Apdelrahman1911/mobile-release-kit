"""Tests for GitHub Actions signing-secret custody verification (#52, #30)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = ROOT / "desktop" / "tools" / "check_workflow_secret_custody.py"

spec = importlib.util.spec_from_file_location("check_workflow_secret_custody", TOOL_PATH)
assert spec is not None and spec.loader is not None
custody = importlib.util.module_from_spec(spec)
spec.loader.exec_module(custody)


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
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        if: always() && steps.signed.outcome == 'success'
"""
        errors = custody.audit_workflow_text("unsafe-always.yml", wf)
        self.assertTrue(any("always()-gated upload-artifact" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
