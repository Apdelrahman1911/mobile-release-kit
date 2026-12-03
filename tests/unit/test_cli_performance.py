from __future__ import annotations

import contextlib
import io
import json
import os
import statistics
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mobile_release import __version__, android, config, stores
from mobile_release import cli
from mobile_release.cli import InitInterrupted


def _source_root() -> Path:
    return Path(cli.__file__).resolve().parents[1]


def _run_python(code: str) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    source = str(_source_root())
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = source if not existing else source + os.pathsep + existing
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(code)],
        cwd=str(_source_root().parent),
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )


class CliImportPerformanceTests(unittest.TestCase):
    def test_cold_import_does_not_load_command_dependencies(self) -> None:
        completed = _run_python(
            """
            import json
            import sys

            import mobile_release.cli

            heavy = {
                "mobile_release.android",
                "mobile_release.build_inputs",
                "mobile_release.cancellation",
                "mobile_release.config",
                "mobile_release.credentials",
                "mobile_release.discovery",
                "mobile_release.init_transaction",
                "mobile_release.ios",
                "mobile_release.ios_artifacts",
                "mobile_release.local_signing",
                "mobile_release.metadata",
                "mobile_release.preflight",
                "mobile_release.provenance",
                "mobile_release.stores",
                "mobile_release.workflow",
                "mobile_release._command_process",
                "mobile_release.owned_process",
            }
            print(json.dumps(sorted(set(sys.modules) & heavy)))
            """
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), [])

    def test_help_and_version_do_not_load_command_dependencies(self) -> None:
        for argument in ("--help", "--version"):
            with self.subTest(argument=argument):
                completed = _run_python(
                    f"""
                    import contextlib
                    import io
                    import json
                    import sys

                    import mobile_release.cli as cli

                    output = io.StringIO()
                    code = 0
                    try:
                        with contextlib.redirect_stdout(output):
                            code = cli.main([{argument!r}])
                    except SystemExit as error:
                        code = error.code
                    heavy = {{
                        "mobile_release.android",
                        "mobile_release.build_inputs",
                        "mobile_release.cancellation",
                        "mobile_release.config",
                        "mobile_release.credentials",
                        "mobile_release.discovery",
                        "mobile_release.init_transaction",
                        "mobile_release.ios",
                        "mobile_release.ios_artifacts",
                        "mobile_release.local_signing",
                        "mobile_release.metadata",
                        "mobile_release.preflight",
                        "mobile_release.provenance",
                        "mobile_release.stores",
                        "mobile_release.workflow",
                        "mobile_release._command_process",
                        "mobile_release.owned_process",
                    }}
                    print(json.dumps({{"code": code, "heavy": sorted(set(sys.modules) & heavy)}}))
                    """
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                result = json.loads(completed.stdout)
                self.assertEqual(result["code"], 0)
                self.assertEqual(result["heavy"], [])

    def test_explain_loads_only_its_configuration_dependency(self) -> None:
        completed = _run_python(
            """
            import contextlib
            import io
            import json
            import sys

            import mobile_release.cli as cli

            with contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["explain", "lifecycle"])
            forbidden = {
                "mobile_release.android",
                "mobile_release.discovery",
                "mobile_release.ios",
                "mobile_release.preflight",
                "mobile_release.provenance",
                "mobile_release.stores",
                "mobile_release.workflow",
            }
            print(json.dumps({
                "code": code,
                "config": "mobile_release.config" in sys.modules,
                "forbidden": sorted(set(sys.modules) & forbidden),
            }))
            """
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result, {"code": 0, "config": True, "forbidden": []})

    def test_cold_help_five_run_median_is_bounded(self) -> None:
        environment = dict(os.environ)
        source = str(_source_root())
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = source if not existing else source + os.pathsep + existing
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        samples = []
        for _ in range(5):
            started = time.perf_counter()
            completed = subprocess.run(
                [sys.executable, "-B", "-m", "mobile_release", "--help"],
                cwd=str(_source_root().parent),
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            samples.append(time.perf_counter() - started)
            self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertLess(statistics.median(samples), 2.0)


class CliLazyExportTests(unittest.TestCase):
    def test_lazy_exports_keep_original_module_identities(self) -> None:
        self.assertIs(cli.validate_aab, android.validate_aab)
        self.assertIs(cli.validate_aab_structure, android.validate_aab_structure)
        self.assertIs(cli.load_config, config.load_config)
        self.assertIs(cli.execute_store_operation, stores.execute_store_operation)

    def test_existing_patch_points_resolve_and_restore(self) -> None:
        sentinel = object()
        with patch.object(cli, "execute_store_operation", sentinel):
            self.assertIs(cli.execute_store_operation, sentinel)
            self.assertIs(cli._ci_store_completion.__globals__["execute_store_operation"], sentinel)
        self.assertIs(cli.execute_store_operation, stores.execute_store_operation)

    def test_loading_a_module_never_overwrites_a_patch(self) -> None:
        sentinel = object()
        with patch.object(cli, "load_config", sentinel):
            cli._load_module(".config")
            self.assertIs(cli.load_config, sentinel)
        self.assertIs(cli.load_config, config.load_config)

    def test_dir_exposes_lazy_names_without_loading_them(self) -> None:
        completed = _run_python(
            """
            import json
            import sys

            import mobile_release.cli as cli

            names = dir(cli)
            required = {
                "validate_aab",
                "validate_aab_structure",
                "load_config",
                "preflight",
                "Report",
                "StoreRequest",
                "InitInterrupted",
            }
            print(json.dumps({
                "missing": sorted(required - set(names)),
                "loaded": "mobile_release.android" in sys.modules
                          or "mobile_release.preflight" in sys.modules,
            }))
            """
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), {"missing": [], "loaded": False})

    def test_import_star_exposes_existing_public_names(self) -> None:
        namespace: dict[str, object] = {}
        exec("from mobile_release.cli import *", namespace)
        for name in (
            "validate_aab",
            "validate_aab_structure",
            "load_config",
            "preflight",
            "Report",
            "StoreRequest",
            "InitInterrupted",
            "DEFAULT_CONFIG",
            "main",
        ):
            self.assertIn(name, namespace)
        self.assertIs(namespace["validate_aab"], android.validate_aab)

    def test_init_interrupted_keeps_detail_and_exit_130(self) -> None:
        message = "init recovery interrupted; preserve private state and run init --recover again"
        stderr = io.StringIO()
        with patch.object(cli, "_explain", side_effect=InitInterrupted(message)):
            with contextlib.redirect_stderr(stderr):
                code = cli.main(["explain", "lifecycle"])
        self.assertEqual(code, 130)
        self.assertEqual(stderr.getvalue(), f"mobile-release: {message}\n")

    def test_plain_keyboard_interrupt_keeps_generic_message(self) -> None:
        stderr = io.StringIO()
        with patch.object(cli, "_explain", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stderr(stderr):
                code = cli.main(["explain", "lifecycle"])
        self.assertEqual(code, 130)
        self.assertEqual(stderr.getvalue(), "mobile-release: interrupted\n")

    def test_version_comes_from_the_package(self) -> None:
        self.assertEqual(cli.__version__, __version__)


if __name__ == "__main__":
    unittest.main()
