"""Pure coordinator regressions, not hosted isolation or native-test evidence.

Filesystem cases use only task-owned temporary data; root chown is always an
inert double and chmod is either forbidden or confined to enumerated fixtures.
Finalization uses an inert Session double, never the real owner or a process.
Ruby completion text is synthetic parser input, never a native test receipt.
"""
from __future__ import annotations

import base64
import copy
from contextlib import contextmanager, nullcontext, redirect_stdout
import csv
import dataclasses
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from .test_ci_verification import ROOT, controller_module, fixture_paths


def report_fixture(ok=True):
    result = {"schema": 1, "ok": ok, "cleanup_errors": [],
              "rows": [{"id": "source-integrity", "status": "PASS" if ok else "FAIL"}]}
    if not ok:
        result["error"] = "UPSTREAM_FIXTURE_FAILURE"
    return result


def session_fixture(events, *, close_action=None, finish_action=None):
    """Only the finalizer's tiny result contract; no Session construction/import."""
    session = SimpleNamespace(domain_finality=False, persisted_bytes=0, failure=None, cleanup_errors=[])

    def close(*, keep_timer):
        events.append(("close", keep_timer))
        session.domain_finality, session.persisted_bytes = True, 37
        if close_action is not None:
            close_action(session)

    def finish():
        events.append(("finish",))
        if finish_action is not None:
            finish_action(session)

    session.close, session.finish = close, finish
    return session


def native_capture_fixture(stdout=b"", stderr=b"", **changes):
    """Data only: never a CapturedRun constructor, child, FD or live receipt."""
    fields = dict(ok=True, returncode=0, waited=True, stdout_eof=True, stderr_eof=True,
                  domain_finality=True, timed_out=False, cancelled=False, primary_error=None, cleanup_errors=(),
                  stdout=stdout, stderr=stderr, persisted=(len(stdout), len(stderr)), duration=.01)
    fields.update(changes)
    return SimpleNamespace(**fields)


def python_runtime_fixture(paths, *, minor=12, phase="source"):
    executable, prefix = paths.compatibility_runtimes[minor - 12]
    package = (paths.work / "source-build/src/mobile_release" if phase == "source"
               else paths.work / "wheel-venv/lib/python3.11/site-packages/mobile_release")
    return {"schema": "mrk-native-python-runtime-v1", "phase": phase, "implementation": "cpython",
            "version": [3, minor, 1], "executable": str(executable), "base_prefix": str(prefix),
            "base_exec_prefix": str(prefix), "prefix": str(prefix), "exec_prefix": str(prefix), "isolated": True,
            "package_root": str(package), "origins": {
                "mobile_release": str(package / "__init__.py"),
                "mobile_release._native_process": str(package / "_native_process.py"),
            }}


def runtime_wire(controller, data):
    return (controller.NATIVE_PYTHON_RUNTIME_PREFIX + json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def minitest_fixture(identifiers):
    """Synthetic completion text, never an invocation or a passing receipt."""
    text = "".join(identifier + " = 0.00 s = .\n" for identifier in identifiers)
    return (text + f"\n{len(identifiers)} runs, {3 * len(identifiers)} assertions, 0 failures, 0 errors, 0 skips\n").encode("ascii")


_RUBY_PARTITION_FIXTURES = (
    ("ruby-native-owner", "test_native_upload_process.rb", 52, 44, 120, None),
    ("ruby-native-capture", "test_native_upload_validation.rb", 22, 18, 310, "NativeUploadValidationTest"),
    ("ruby-ios_upload_validation", "test_ios_upload_validation.rb", 35, 26, 300, "IosUploadValidationTest"),
    ("ruby-android_upload_validation", "test_android_upload_validation.rb", 37, 28, 300, "AndroidUploadValidationTest"),
)


class NativeProcessCIIntegrationTests(unittest.TestCase):
    def _ruby_partition_fixture(self, platform="linux", *, gate="ruby-native-owner"):
        """Synthetic inventories/original capture doubles; no Ruby DATA or execution."""
        controller = controller_module()
        paths = fixture_paths(controller)
        _gate, filename, total, healthy_count, seconds, owner = next(row for row in _RUBY_PARTITION_FIXTURES if row[0] == gate)
        healthy = tuple(f"{owner or 'HealthyFixture'}#test_{number:02d}" for number in range(healthy_count))
        poison = (controller.RUBY_OWNER_POISON_PARTITIONS if gate == "ruby-native-owner" else
                  controller.RUBY_NATIVE_CAPTURE_POISON_PARTITIONS if gate == "ruby-native-capture" else
                  tuple((mode, owner + "#" + method) for mode, method in controller.RUBY_PROBE_POISON_PARTITIONS))
        partitions = {"healthy": healthy, **{name: (identifier,)
                      for name, identifier in poison}}
        complete = tuple(sorted(identifier for ids in partitions.values() for identifier in ids))
        step = controller.Step(gate, argv=(*paths.bundle, "exec", str(paths.ruby),
            str(paths.source / "tests/workflow" / filename), "--verbose"),
            cwd=paths.work, env=controller.environment(paths, platform), seconds=seconds, parser="minitest", expected_tests=total)
        state = controller.NativeABIState(phases={"source": tuple(native_capture_fixture() for _ in range(3))})
        rig = SimpleNamespace(controller=controller, paths=paths, platform=platform, complete=complete,
            partitions=partitions, step=step, state=state, clock=10.0, events=[], captures=[], parsed=[], changes={},
            header_error=None, header_advance=0.0, run_error=None, run_advance=10.0, run_advances={},
            idle_error_after=None, after_clock_sample=None,
            gate=gate, seconds=seconds, total=total, healthy_count=healthy_count)

        def run(argv, **options):
            index = len(rig.captures)
            partition = tuple(partitions)[index]
            rig.events.append(("run", partition, tuple(argv), options))
            if rig.run_error is not None:
                raise rig.run_error
            capture = native_capture_fixture(**{"stdout": minitest_fixture(partitions[partition]),
                                                **rig.changes.get(partition, {})})
            rig.captures.append(capture)
            rig.clock += rig.run_advances.get(partition, rig.run_advance)
            return capture

        def idle(*, deadline):
            rig.events.append(("idle", deadline))
            if rig.idle_error_after is not None and len(rig.captures) >= rig.idle_error_after:
                raise controller.VerificationError("RUBY_PARTITION_NOT_IDLE")

        rig.session = SimpleNamespace(run=run, ensure_idle=idle)
        return rig

    def _perform_ruby_partition_fixture(self, rig, *, step=None, deadline=1000.0):
        controller = rig.controller
        original_parser = controller.parse_capture

        def header(paths, session, platform, state, *, deadline):
            self.assertEqual(paths, rig.paths)
            self.assertIs(session, rig.session)
            self.assertEqual(platform, rig.platform)
            self.assertIs(state, rig.state)
            rig.events.append(("header", deadline))
            rig.clock += rig.header_advance
            if rig.header_error is not None:
                raise rig.header_error

        def parse(part, capture, *args, **kwargs):
            rig.parsed.append(capture)
            return original_parser(part, capture, *args, **kwargs)

        def clock():
            sampled = rig.clock
            if rig.after_clock_sample is not None:
                rig.after_clock_sample()
            return sampled

        with patch.multiple(controller, time=SimpleNamespace(monotonic=clock), check_capacity=Mock(),
                require_retained_header=header, ruby_expected_ids=Mock(return_value=rig.complete),
                parse_capture=Mock(side_effect=parse)):
            return controller.perform_step(step or rig.step, rig.paths, rig.session, SimpleNamespace(), {}, rig.platform,
                                           deadline=deadline, native_abi=rig.state)

    def test_ruby_owner_capture_partitions_are_source_bound_exact_and_cannot_pool(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        literals = (
            ("custodian-preoffer-close", "NativeUploadRoleTest#test_native_custodian_preoffer_close_fault_cannot_claim_settled_failure"),
            ("custodian-postoffer-tail", "NativeUploadRoleTest#test_native_custodian_postoffer_tail_fault_downgrades_intended_two_to_unknown_one"),
            ("keeper-preoffer-close", "NativeUploadRoleTest#test_native_keeper_preoffer_close_fault_preserves_v_receipt_but_not_cleanup"),
            ("keeper-postoffer-tail", "NativeUploadRoleTest#test_native_keeper_postoffer_tail_fault_cannot_launder_confirmed_cleanup"),
            ("custodian-before-exit-arm", "NativeUploadRoleTest#test_native_custodian_before_exit_arm_callback_rejects_saved_settled_failure"),
            ("custodian-after-exit-arm", "NativeUploadRoleTest#test_native_custodian_after_exit_arm_signal_cannot_accept_saved_settled_failure"),
            ("keeper-before-exit-arm", "NativeUploadRoleTest#test_native_keeper_before_exit_arm_callback_invalidates_saved_release"),
            ("keeper-after-exit-arm", "NativeUploadRoleTest#test_native_keeper_after_exit_arm_signal_cannot_accept_saved_release"),
        )
        self.assertEqual(controller.RUBY_OWNER_POISON_PARTITIONS, literals)
        healthy = tuple(f"HealthyFixture#test_{number:02d}" for number in range(44))
        complete = tuple(sorted(healthy + tuple(identifier for _, identifier in literals)))
        with patch.object(controller, "ruby_expected_ids", return_value=complete) as source, \
                patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 10.0)):
            self.assertEqual(controller.ruby_capture_ids(ROOT, "ruby-native-owner", "all", deadline=130.0), complete)
            selected = []
            for partition, expected in (("healthy", healthy), *((name, (identifier,)) for name, identifier in literals)):
                self.assertEqual(controller.ruby_capture_ids(ROOT, "ruby-native-owner", partition, deadline=130.0), expected)
                argv = controller.ruby_capture_argv(paths, "ruby-native-owner", partition, deadline=130.0)
                self.assertEqual(argv, (*paths.bundle, "exec", str(paths.ruby),
                    str(paths.source / "tests/workflow/test_native_upload_process.rb"), "--verbose", "--name",
                    "/\\A(?:" + "|".join(expected) + ")\\z/"))
                selected.extend(expected)
            self.assertEqual(tuple(sorted(selected)), complete)
            self.assertEqual(len(set(selected)), 52)
            self.assertTrue(all(call.args == (ROOT, "ruby-native-owner") and not call.kwargs
                                for call in source.call_args_list))
            for partition in ("all", "pooled", "/.*/", literals[0][1], None, True, [], {}):
                with self.subTest(rejected=partition), self.assertRaises(controller.VerificationError):
                    controller.ruby_capture_argv(paths, "ruby-native-owner", partition, deadline=130.0)
        for mutated in (complete[:-1], tuple(sorted((*complete, complete[0]))), tuple(reversed(complete)), list(complete),
                        tuple(sorted(healthy + tuple(identifier for _, identifier in literals[1:]) + ("Other#test_replacement",))),
                        tuple(sorted(complete[1:] + ("Foreign#test_.*",)))):
            with patch.object(controller, "ruby_expected_ids", return_value=mutated), \
                    self.assertRaises(controller.VerificationError):
                controller.ruby_capture_ids(ROOT, "ruby-native-owner", "healthy")

    def test_ruby_owner_gate_retains_nine_originals_and_exact_filters_after_original_header(self):
        for platform, deadline, cutoff in (("linux", 1000.0, 130.0), ("macos", 110.0, 110.0)):
            with self.subTest(platform=platform):
                rig = self._ruby_partition_fixture(platform)
                result = self._perform_ruby_partition_fixture(rig, deadline=deadline)
                self.assertTrue(result.ok, result)
                rows = result.details["partitions"]
                self.assertEqual([row["partition"] for row in rows], list(rig.partitions))
                self.assertEqual([row["status"] for row in rows], ["PASS"] * 9)
                self.assertEqual([row["tests"] for row in rows], [44, 1, 1, 1, 1, 1, 1, 1, 1])
                self.assertEqual((result.details["tests"], result.details["completed"]), (52, list(rig.complete)))
                self.assertNotIn("returncode", result.details)
                self.assertNotIn("summary", result.details)
                calls = [event for event in rig.events if event[0] == "run"]
                self.assertEqual(len(calls), 9)
                self.assertEqual([event for event in rig.events if event[0] == "header"], [("header", cutoff)])
                self.assertLess(rig.events.index(("header", cutoff)), rig.events.index(calls[0]))
                for index, (_, partition, argv, options) in enumerate(calls):
                    self.assertEqual(argv, (*rig.step.argv, "--name", "/\\A(?:" + "|".join(rig.partitions[partition]) + ")\\z/"))
                    self.assertEqual(options, {"cwd": rig.paths.work, "env": dict(rig.step.env), "seconds": 120,
                        "output_limit": 8 * 1024**2, "cpu_seconds": 180, "profile": "ordinary", "absolute_deadline": cutoff,
                        "dispose_retained_domain": index > 0})
                    self.assertIs(options["dispose_retained_domain"], index > 0)
                    self.assertIs(rig.parsed[index], rig.captures[index])
                    self.assertEqual(rows[index]["capture"], rig.controller.capture_observations(rig.captures[index]))
                    position = rig.events.index(calls[index])
                    self.assertEqual(rig.events[position - 1], ("idle", cutoff))
                    self.assertEqual(rig.events[position + 1], ("idle", cutoff))

    def test_ruby_owner_gate_rejects_contract_header_and_partition_drift_before_capture(self):
        for fault in ("argv", "cwd", "environment", "kind", "parser", "seconds", "count", "partition",
                      "state", "phase", "source-finality", "header", "inventory", "pooled", "missing", "overlap"):
            with self.subTest(fault=fault):
                rig = self._ruby_partition_fixture()
                step = rig.step
                changes = {"argv": {"argv": (*step.argv, "--name", "/.*/")}, "cwd": {"cwd": rig.paths.source},
                    "environment": {"env": ()}, "kind": {"kind": "inspection"}, "parser": {"parser": "exit"},
                    "seconds": {"seconds": 121}, "count": {"expected_tests": 51}, "partition": {"native_partition": "healthy"}}
                if fault in changes:
                    step = dataclasses.replace(step, **changes[fault])
                elif fault == "state":
                    rig.state = None
                elif fault == "phase":
                    rig.state.phases = {}
                elif fault == "source-finality":
                    rig.state.phases["source"][1].waited = False
                elif fault == "header":
                    rig.header_error = rig.controller.VerificationError("ORIGINAL_HEADER_REQUIRED")
                elif fault == "inventory":
                    rig.complete = rig.complete[:-1]
                first, second = tuple(rig.partitions)[1:3]
                inventories = {"all": rig.complete, **rig.partitions}
                if fault == "pooled":
                    inventories[first] += inventories[second]
                elif fault == "missing":
                    inventories[second] = ()
                elif fault == "overlap":
                    inventories["healthy"] = (*inventories["healthy"][:-1], inventories[first][0])
                selected = (patch.object(rig.controller, "ruby_capture_ids", side_effect=
                    lambda _source, _gate, partition, **_kwargs: inventories[partition]) if fault in {"pooled", "missing", "overlap"}
                    else nullcontext())
                with selected:
                    result = self._perform_ruby_partition_fixture(rig, step=step)
                self.assertFalse(result.ok)
                self.assertEqual(rig.captures, [])
                self.assertEqual([row["status"] for row in result.details["partitions"]], ["UNEXECUTED"] * 9)

    def test_ruby_owner_gate_stops_after_each_failed_original_and_never_renews_its_cutoff(self):
        for platform in ("linux", "macos"):
            for failed in range(9):
                for fault in ("exit", "wait", "stdout", "stderr", "domain", "timeout", "cancel", "primary", "cleanup",
                              "skip", "count", "wrong-id", "idle", "deadline"):
                    with self.subTest(platform=platform, failed=failed, fault=fault):
                        rig = self._ruby_partition_fixture(platform)
                        partition = tuple(rig.partitions)[failed]
                        fields = {"exit": {"returncode": 1}, "wait": {"waited": False},
                            "stdout": {"stdout_eof": False}, "stderr": {"stderr_eof": False}, "domain": {"domain_finality": False},
                            "timeout": {"timed_out": True}, "cancel": {"cancelled": True}, "primary": {"primary_error": "ORIGINAL_ERROR"},
                            "cleanup": {"cleanup_errors": ("ORIGINAL_CLOSE",)}}
                        if fault in fields:
                            rig.changes[partition] = fields[fault]
                        elif fault in {"skip", "count", "wrong-id"}:
                            output = minitest_fixture(rig.partitions[partition])
                            if fault == "skip":
                                output = output.replace(b"0 skips", b"1 skips")
                            elif fault == "count":
                                output = output.replace(f"{len(rig.partitions[partition])} runs".encode(), b"49 runs")
                            else:
                                output = output.replace(rig.partitions[partition][0].encode(), b"Foreign#test_not_the_required_case")
                            rig.changes[partition] = {"stdout": output}
                        elif fault == "idle":
                            rig.idle_error_after = failed + 1
                        else:
                            rig.run_advance = 121.0 / (failed + 1)
                        result = self._perform_ruby_partition_fixture(rig)
                        self.assertFalse(result.ok)
                        self.assertEqual(len(rig.captures), failed + 1)
                        rows = result.details["partitions"]
                        self.assertEqual([row["status"] for row in rows], ["PASS"] * failed + ["FAIL"] + ["UNEXECUTED"] * (8 - failed))
                        for index, capture in enumerate(rig.captures):
                            for name, value in rig.controller.capture_observations(capture).items():
                                self.assertEqual(rows[index]["capture"][name], value)
                        self.assertTrue(all(event[3]["absolute_deadline"] == 130.0 for event in rig.events if event[0] == "run"))
                        if fault == "deadline":
                            self.assertEqual(result.error, "AGGREGATE_DEADLINE")
        for fault in ("header-expiry", "final-union", "launch"):
            with self.subTest(fault=fault):
                rig = self._ruby_partition_fixture()
                reconciliations = []
                if fault == "header-expiry":
                    rig.header_advance = 120.0
                elif fault == "launch":
                    rig.run_error = OSError("PRIVATE_ORIGINAL_LAUNCH_ERROR")

                def late_sorted(values, *args, **kwargs):
                    result = sorted(values, *args, **kwargs)
                    if type(values) is list and tuple(result) == rig.complete:
                        reconciliations.append(True)
                        if len(reconciliations) == 2:
                            rig.clock = 130.0
                    return result

                with patch.object(rig.controller, "sorted", create=True, side_effect=late_sorted) if fault == "final-union" else nullcontext():
                    result = self._perform_ruby_partition_fixture(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "RUBY_PARTITION_GATE_FAILURE" if fault == "launch" else "AGGREGATE_DEADLINE")
                self.assertEqual(len(rig.captures), 9 if fault == "final-union" else 0)
                self.assertNotIn("PRIVATE_ORIGINAL_LAUNCH_ERROR", json.dumps(result.details))
                self.assertEqual([row["status"] for row in result.details["partitions"]],
                    ["PASS"] * 9 if fault == "final-union" else ["FAIL", *(["UNEXECUTED"] * 8)] if fault == "launch" else ["UNEXECUTED"] * 9)

    def test_ruby_partition_contracts_and_non_owner_filters_are_closed_and_class_qualified(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        literals = (
            ("ownership-unknown-capture-spawn", "test_process_ownership_unknown_creation_through_real_capture"),
            ("ownership-unknown-capture-reap", "test_process_ownership_unknown_wait_through_real_capture"),
            ("ownership-unknown-capture-echild", "test_process_ownership_echild_after_original_wait_through_real_capture"),
            ("ownership-unknown-run-spawn", "test_process_ownership_unknown_creation_through_real_run"),
            ("ownership-unknown-run-reap", "test_process_ownership_unknown_wait_through_real_run"),
            ("ownership-unknown-run-echild", "test_process_ownership_echild_after_original_wait_through_real_run"),
            ("kill-startup", "test_driver_loss_during_startup_retains_unknown_native_custody"),
            ("kill-descendant", "test_driver_loss_with_inherited_pipes_retains_unknown_native_custody"),
            ("ownership-observation", "test_indeterminate_observations_never_prove_readiness_or_renew_native_death_budget"),
        )
        native_literals = (
            ("native-setup-no-cleanup", "NativeUploadValidationTest#test_missing_native_cleanup_requires_eof_and_cannot_pass_the_production_oracle"),
            ("kill-native-setup", "NativeUploadValidationTest#test_hard_driver_loss_stops_all_previously_bound_native_roles"),
            ("native-order-cleanup-before-caller-interrupt", "NativeUploadValidationTest#test_native_cleanup_error_precedes_later_caller_interrupt_and_retains_unknown"),
            ("native-order-cleanup-before-caller-system-exit", "NativeUploadValidationTest#test_native_cleanup_error_precedes_later_caller_system_exit_and_retains_unknown"),
        )
        self.assertEqual(controller.RUBY_PARTITION_CONTRACTS, _RUBY_PARTITION_FIXTURES)
        self.assertEqual(controller.PARTITIONED_RUBY_GATES, tuple(row[0] for row in _RUBY_PARTITION_FIXTURES))
        self.assertEqual(controller.RUBY_PROBE_POISON_PARTITIONS, literals)
        self.assertEqual(controller.RUBY_NATIVE_CAPTURE_POISON_PARTITIONS, native_literals)
        self.assertEqual(controller.RUBY_NATIVE_CAPTURE_BUDGETS, (("healthy", 180), *((name, 30) for name, _ in native_literals)))
        self.assertEqual(controller.RUBY_NATIVE_CAPTURE_SHARED_SECONDS, 10)
        self.assertEqual(10 + sum(seconds for _, seconds in controller.RUBY_NATIVE_CAPTURE_BUDGETS), 310)
        catalog_ids = {gate: tuple(f"CatalogFixture#test_{index:02d}" for index in range(total))
                       for gate, _filename, total, _healthy, _seconds, _owner in _RUBY_PARTITION_FIXTURES}
        # Budget agreement needs no real source-presence, Ruby inventory or
        # workflow-directory observation, including the packaged argv cases.
        with patch.object(controller, "ruby_expected_ids", side_effect=lambda source, gate:
                          catalog_ids.get(gate, ("CatalogFixture#test_other",))) as source, \
                patch.object(Path, "exists", side_effect=AssertionError("catalog must not probe runtime paths")) as exists, \
                patch.object(Path, "glob", return_value=()) as glob:
            for platform in ("linux", "macos"):
                steps = {step.id: step for step in controller.catalog(paths, platform, deadline=1000.0)}
                for gate, _filename, total, _healthy, seconds, _owner in _RUBY_PARTITION_FIXTURES:
                    self.assertEqual((steps[gate].seconds, steps[gate].expected_tests), (seconds, total))
                for gate in ("ruby-native-spawn", "ruby-native-signal-observation"):
                    self.assertEqual(steps[gate].seconds, 180)
            exists.assert_not_called()
            self.assertEqual(glob.call_count, 4)
            self.assertTrue({"ruby-packaged-capture-source", "ruby-packaged-capture-wheel"}
                            <= {call.args[1] for call in source.call_args_list})
        budgets = controller.RUBY_NATIVE_CAPTURE_BUDGETS
        for changed in (budgets[::-1], (("healthy", 181), *budgets[1:])):
            with self.subTest(budgets=changed), patch.object(controller, "RUBY_NATIVE_CAPTURE_BUDGETS", changed):
                rig = self._ruby_partition_fixture(gate="ruby-native-capture")
                result = self._perform_ruby_partition_fixture(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "RUBY_PARTITION_GATE_CONTRACT")
                self.assertEqual(rig.events, [])
        for gate, filename, total, healthy_count, _seconds, owner in _RUBY_PARTITION_FIXTURES[1:]:
            with self.subTest(gate=gate):
                healthy = tuple(f"{owner}#test_{number:02d}" for number in range(healthy_count))
                poison = (native_literals if gate == "ruby-native-capture" else
                          tuple((name, owner + "#" + method) for name, method in literals))
                complete = tuple(sorted(healthy + tuple(identifier for _name, identifier in poison)))
                with patch.object(controller, "ruby_expected_ids", return_value=complete) as source, \
                        patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 10.0)):
                    self.assertEqual(controller.ruby_capture_ids(ROOT, gate, deadline=310.0), complete)
                    selected = []
                    for partition, expected in (("healthy", healthy), *((name, (identifier,)) for name, identifier in poison)):
                        self.assertEqual(controller.ruby_capture_ids(ROOT, gate, partition, deadline=310.0), expected)
                        self.assertEqual(controller.ruby_capture_argv(paths, gate, partition, deadline=310.0),
                            (*paths.bundle, "exec", str(paths.ruby), str(paths.source / "tests/workflow" / filename),
                             "--verbose", "--name", "/\\A(?:" + "|".join(expected) + ")\\z/"))
                        selected.extend(expected)
                    self.assertEqual(tuple(sorted(selected)), complete)
                    self.assertEqual(len(set(selected)), total)
                    self.assertTrue(all(call.args == (ROOT, gate) and not call.kwargs for call in source.call_args_list))
                    for rejected in ("all", "ownership-unknown", "custodian-preoffer-close", "/.*/", poison[0][1],
                                     poison[0][1].partition("#")[2], None, True, [], {}):
                        with self.subTest(rejected=rejected), self.assertRaises(controller.VerificationError):
                            controller.ruby_capture_argv(paths, gate, rejected, deadline=310.0)
                replaced = tuple(sorted(healthy + tuple(identifier for _name, identifier in poison[1:])
                                        + ("ForeignSuite#" + poison[0][1].partition("#")[2],)))
                with patch.object(controller, "ruby_expected_ids", return_value=replaced), \
                        self.assertRaisesRegex(controller.VerificationError, "RUBY_PARTITION_STATIC_INVENTORY"):
                    controller.ruby_capture_ids(ROOT, gate, "healthy")
        with patch.object(controller, "ruby_expected_ids", side_effect=AssertionError("unadmitted source lookup")):
            for gate in ("ruby-native-spawn", "ruby-packaged-capture-source", "ruby-custom", "test_ios_upload_validation.rb",
                         "/private/test.rb", None, True, [], {}):
                with self.subTest(gate=gate), self.assertRaisesRegex(controller.VerificationError, "RUBY_PARTITION_GATE_CONTRACT"):
                    controller.ruby_capture_argv(paths, gate, "healthy", deadline=310.0)

    def test_ruby_non_owner_gates_retain_originals_filters_and_their_unchanged_cutoffs(self):
        for gate, _filename, total, healthy_count, seconds, _owner in _RUBY_PARTITION_FIXTURES[1:]:
            for platform, deadline, cutoff in (("linux", 1000.0, 10.0 + seconds), ("macos", 180.0, 180.0)):
                with self.subTest(gate=gate, platform=platform):
                    rig = self._ruby_partition_fixture(platform, gate=gate)
                    result = self._perform_ruby_partition_fixture(rig, deadline=deadline)
                    self.assertTrue(result.ok, result)
                    rows = result.details["partitions"]
                    self.assertEqual([row["partition"] for row in rows], list(rig.partitions))
                    self.assertEqual([row["status"] for row in rows], ["PASS"] * len(rig.partitions))
                    self.assertEqual([row["tests"] for row in rows], [healthy_count] + [1] * (len(rig.partitions) - 1))
                    self.assertEqual((result.details["tests"], result.details["completed"]), (total, list(rig.complete)))
                    self.assertNotIn("returncode", result.details)
                    self.assertNotIn("summary", result.details)
                    calls = [event for event in rig.events if event[0] == "run"]
                    self.assertEqual(len(calls), len(rig.partitions))
                    native_capture = gate == "ruby-native-capture"
                    header_cutoff = min(cutoff, 20.0) if native_capture else cutoff
                    self.assertEqual([event for event in rig.events if event[0] == "header"], [("header", header_cutoff)])
                    self.assertLess(rig.events.index(("header", header_cutoff)), rig.events.index(calls[0]))
                    for index, (_, partition, argv, options) in enumerate(calls):
                        part_seconds = (180 if index == 0 else 30) if native_capture else seconds
                        part_cutoff = min(cutoff, 10.0 + index * 10.0 + part_seconds) if native_capture else cutoff
                        self.assertEqual(argv, (*rig.step.argv, "--name", "/\\A(?:" + "|".join(rig.partitions[partition]) + ")\\z/"))
                        self.assertEqual(options, {"cwd": rig.paths.work, "env": dict(rig.step.env), "seconds": part_seconds,
                            "output_limit": 8 * 1024**2, "cpu_seconds": 180, "profile": "ordinary", "absolute_deadline": part_cutoff,
                            "dispose_retained_domain": index > 0})
                        self.assertIs(options["dispose_retained_domain"], index > 0)
                        self.assertIs(rig.parsed[index], rig.captures[index])
                        self.assertEqual(rows[index]["capture"], rig.controller.capture_observations(rig.captures[index]))
                        position = rig.events.index(calls[index])
                        self.assertEqual(rig.events[position - 1], ("idle", part_cutoff))
                        self.assertEqual(rig.events[position + 1], ("idle", part_cutoff))
        # Synthetic time, not a native receipt: all five originals can finish
        # beyond the old shared180, without granting any part another's slack.
        for platform in ("linux", "macos"):
            rig = self._ruby_partition_fixture(platform, gate="ruby-native-capture")
            rig.header_advance = 3.0
            rig.run_advances = {name: 179.0 if name == "healthy" else 29.0 for name in rig.partitions}
            result = self._perform_ruby_partition_fixture(rig)
            self.assertTrue(result.ok, result)
            self.assertEqual([row["status"] for row in result.details["partitions"]], ["PASS"] * 5)
            self.assertEqual(result.details["completed"], list(rig.complete))
            self.assertEqual(rig.clock, 308.0)
            calls = [event for event in rig.events if event[0] == "run"]
            self.assertEqual([event[3]["absolute_deadline"] for event in calls], [193.0, 222.0, 251.0, 280.0, 309.0])
            self.assertEqual([event[3]["seconds"] for event in calls], [180, 30, 30, 30, 30])

    def test_ruby_non_owner_failures_stop_later_originals_and_diagnostics_never_name_another_partition(self):
        for gate, _filename, _total, _healthy_count, seconds, _owner in _RUBY_PARTITION_FIXTURES[1:]:
            template = self._ruby_partition_fixture(gate=gate)
            native_capture = gate == "ruby-native-capture"
            finality_faults = {"wait": {"waited": False}, "stdout": {"stdout_eof": False}, "stderr": {"stderr_eof": False},
                "domain": {"domain_finality": False}, "timeout": {"timed_out": True}, "cancel": {"cancelled": True},
                "primary": {"primary_error": "ORIGINAL_ERROR"}, "cleanup": {"cleanup_errors": ("ORIGINAL_CLOSE",)}}
            for failed, partition in enumerate(template.partitions):
                for fault in ("original-failure", "foreign-class", "deadline", *(finality_faults if native_capture else ())):
                    with self.subTest(gate=gate, partition=partition, fault=fault):
                        rig = self._ruby_partition_fixture(gate=gate)
                        selected = rig.partitions[partition][0]
                        other = next(identifier for name, identifiers in rig.partitions.items() if name != partition
                                     for identifier in identifiers)
                        if fault == "original-failure":
                            output = minitest_fixture(rig.partitions[partition]).replace(b"s = .", b"s = F", 1)
                            output = output.replace(b"0 failures", b"1 failures")
                            output += (f"1) Failure:\n{selected}:\nPRIVATE_CASE_MESSAGE\n"
                                       f"2) Failure:\n{other}:\nPRIVATE_OTHER_CASE\n").encode("ascii")
                            rig.changes[partition] = {"returncode": 1, "stdout": output}
                        elif fault == "foreign-class":
                            output = minitest_fixture(rig.partitions[partition]).replace(selected.encode("ascii"),
                                ("ForeignSuite#" + selected.partition("#")[2]).encode("ascii"), 1)
                            rig.changes[partition] = {"stdout": output}
                        elif fault in finality_faults:
                            rig.changes[partition] = finality_faults[fault]
                        elif native_capture:
                            rig.run_advances[partition] = (180 if failed == 0 else 30) + 1.0
                        else:
                            rig.run_advance = (seconds + 1.0) / (failed + 1)
                        result = self._perform_ruby_partition_fixture(rig)
                        self.assertFalse(result.ok)
                        self.assertEqual(len(rig.captures), failed + 1)
                        rows = result.details["partitions"]
                        self.assertEqual([row["status"] for row in rows], ["PASS"] * failed + ["FAIL"]
                            + ["UNEXECUTED"] * (len(rig.partitions) - failed - 1))
                        calls = [event for event in rig.events if event[0] == "run"]
                        for index, event in enumerate(calls):
                            part_seconds = (180 if index == 0 else 30) if native_capture else seconds
                            cutoff = min(10.0 + seconds, 10.0 + index * 10.0 + part_seconds) if native_capture else 10.0 + seconds
                            self.assertEqual((event[3]["absolute_deadline"], event[3]["seconds"]), (cutoff, part_seconds))
                        details = rows[failed]["capture"]
                        for index, capture in enumerate(rig.captures):
                            for name, value in rig.controller.capture_observations(capture).items():
                                self.assertEqual(rows[index]["capture"][name], value)
                        if fault == "deadline":
                            self.assertEqual(result.error, "AGGREGATE_DEADLINE")
                        elif fault in {"original-failure", "foreign-class"}:
                            self.assertEqual(details["minitest_structure"]["expected_count"], len(rig.partitions[partition]))
                            self.assertEqual(details["minitest_structure"]["missing_ids"], [selected])
                            self.assertEqual(details["minitest_structure"]["unknown_count"], int(fault == "foreign-class"))
                            self.assertEqual(details["failed_tests"], [selected] if fault == "original-failure" else [])
                            for private in (other, "PRIVATE_CASE_MESSAGE", "PRIVATE_OTHER_CASE", "ForeignSuite"):
                                self.assertNotIn(private, json.dumps(details))
            for changes in ({"seconds": 120}, {"expected_tests": 1}, {"native_partition": "healthy"},
                            {"argv": (*template.step.argv[:-2], "test_native_upload_process.rb", "--verbose")},
                            *(({"seconds": 180},) if native_capture else ())):
                with self.subTest(gate=gate, changes=changes):
                    rig = self._ruby_partition_fixture(gate=gate)
                    result = self._perform_ruby_partition_fixture(rig, step=dataclasses.replace(rig.step, **changes))
                    self.assertFalse(result.ok)
                    self.assertEqual(result.error, "RUBY_PARTITION_GATE_CONTRACT")
                    self.assertEqual(rig.captures, [])

        rig = self._ruby_partition_fixture(gate="ruby-native-capture")
        rig.header_advance = 10.0
        result = self._perform_ruby_partition_fixture(rig)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "AGGREGATE_DEADLINE")
        self.assertEqual(rig.captures, [])
        self.assertEqual([row["status"] for row in result.details["partitions"]], ["UNEXECUTED"] * 5)
        self.assertIn(("header", 20.0), rig.events)

        # Six seconds of setup leaves FOUR, not a fresh ten, for final union.
        # Advance during the final result's own sorted-list bookkeeping.
        for union_seconds in (3.0, 4.0):
            with self.subTest(union_seconds=union_seconds):
                rig = self._ruby_partition_fixture(gate="ruby-native-capture")
                rig.header_advance = 6.0
                reconciliations = []

                def late_sorted(values, *args, **kwargs):
                    result = sorted(values, *args, **kwargs)
                    if type(values) is list and tuple(result) == rig.complete:
                        reconciliations.append(True)
                        if len(reconciliations) == 2:
                            rig.clock += union_seconds
                    return result

                with patch.object(rig.controller, "sorted", create=True, side_effect=late_sorted):
                    result = self._perform_ruby_partition_fixture(rig)
                self.assertEqual(result.ok, union_seconds == 3.0)
                self.assertEqual(len(reconciliations), 2)
                self.assertEqual(len(rig.captures), 5)
                self.assertEqual([row["status"] for row in result.details["partitions"]], ["PASS"] * 5)
                if not result.ok:
                    self.assertEqual(result.error, "AGGREGATE_DEADLINE")

        # An earlier original job endpoint still clips a fresh singleton; it
        # cannot turn the fixed310 gate into another310 after healthy returns.
        rig = self._ruby_partition_fixture(gate="ruby-native-capture")
        target = tuple(rig.partitions)[1]
        rig.header_advance = 3.0
        rig.run_advances = {"healthy": 179.0, target: 18.0}
        result = self._perform_ruby_partition_fixture(rig, deadline=210.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "AGGREGATE_DEADLINE")
        self.assertEqual([row["status"] for row in result.details["partitions"]], ["PASS", "FAIL", *(["UNEXECUTED"] * 3)])
        self.assertEqual([event[3]["absolute_deadline"] for event in rig.events if event[0] == "run"], [193.0, 210.0])

        for expiry in ("pre-idle", "post-idle", "argv", "parser", "bookkeeping", "diagnostic", "phase-gap"):
            with self.subTest(expiry=expiry):
                rig = self._ruby_partition_fixture(gate="ruby-native-capture")
                controller = rig.controller
                target = tuple(rig.partitions)[1]
                watched = "healthy" if expiry == "phase-gap" else target
                seen = []
                original_argv = controller.ruby_capture_argv
                original_parser = controller.parse_capture
                original_diagnostic = controller.failure_details
                original_idle = rig.session.ensure_idle

                def argv(paths, gate, partition, *, deadline):
                    value = original_argv(paths, gate, partition, deadline=deadline)
                    if partition == target:
                        seen.append(("argv", deadline))
                        if expiry == "argv":
                            rig.clock = deadline
                    return value

                def idle(*, deadline):
                    original_idle(deadline=deadline)
                    if deadline == 50.0 and len(rig.captures) == (1 if expiry == "pre-idle" else 2):
                        seen.append(("idle", deadline))
                        if expiry in {"pre-idle", "post-idle"}:
                            rig.clock = deadline

                def parse(part, capture, *args, **kwargs):
                    value = original_parser(part, capture, *args, **kwargs)
                    if part.native_partition != watched:
                        return value
                    cutoff = kwargs["deadline"]
                    seen.append(("parser", cutoff))
                    self.assertEqual(part.seconds, 180 if watched == "healthy" else 30)
                    if expiry == "parser":
                        rig.clock = cutoff
                    if expiry in {"bookkeeping", "phase-gap"}:
                        class LateDetails(dict):
                            def __getitem__(self, name):
                                result = super().__getitem__(name)
                                if name == "assertions":
                                    if expiry == "bookkeeping":
                                        rig.clock = cutoff
                                    else:
                                        def after_sample():
                                            rig.after_clock_sample = None
                                            rig.clock += 31.0
                                        rig.after_clock_sample = after_sample
                                return result
                        value = dataclasses.replace(value, details=LateDetails(value.details))
                    return value

                def diagnose(capture, part, *args, **kwargs):
                    value = original_diagnostic(capture, part, *args, **kwargs)
                    seen.append(("diagnostic", kwargs["deadline"]))
                    if expiry == "diagnostic":
                        rig.clock = kwargs["deadline"]
                        controller.check_clock(kwargs["deadline"])
                    return value

                if expiry == "diagnostic":
                    rig.changes[target] = {"returncode": 1}
                    rig.idle_error_after = 2
                rig.session.ensure_idle = idle
                with patch.object(controller, "ruby_capture_argv", side_effect=argv), \
                        patch.object(controller, "parse_capture", side_effect=parse), \
                        patch.object(controller, "failure_details", side_effect=diagnose):
                    result = self._perform_ruby_partition_fixture(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "COMMAND_EXIT_OR_FINALITY" if expiry == "diagnostic" else "AGGREGATE_DEADLINE")
                launched = expiry not in {"pre-idle", "argv", "phase-gap"}
                self.assertEqual(len(rig.captures), 2 if launched else 1)
                rows = result.details["partitions"]
                self.assertEqual([row["status"] for row in rows], ["PASS", "FAIL" if launched else "UNEXECUTED", *(["UNEXECUTED"] * 3)])
                for index, capture in enumerate(rig.captures):
                    for name, value in controller.capture_observations(capture).items():
                        self.assertEqual(rows[index]["capture"][name], value)
                if expiry == "phase-gap":
                    self.assertEqual(seen, [("parser", 190.0)])
                    self.assertEqual(rig.clock, 51.0)
                else:
                    self.assertTrue(seen)
                    self.assertTrue(all(cutoff == 50.0 for _stage, cutoff in seen))
                if expiry == "diagnostic":
                    self.assertEqual(rows[1]["idle_error"]["error"], "RUBY_PARTITION_NOT_IDLE")
                    self.assertEqual(rows[1]["diagnostic_error"]["error"], "AGGREGATE_DEADLINE")

    def test_compatibility_provider_bindings_are_closed_narrow_and_disjoint(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        self.assertIs(controller.compatibility_paths(paths), paths.compatibility_runtimes)
        pairs = paths.compatibility_runtimes
        invalid = ((), pairs[:2], pairs + pairs[:1], list(pairs), (pairs[0], pairs[0], pairs[2]),
                   ((pairs[0][0], Path("/fixture")), *pairs[1:]),
                   ((Path("relative/bin/python"), Path("relative")), *pairs[1:]),
                   ((Path("/fixture/alias/../python312/bin/python"), Path("/fixture/alias/../python312")), *pairs[1:]),
                   ((Path("/fixture/python/bin/python"), Path("/fixture/python")), *pairs[1:]),
                   ((Path("/fixture/python312/nested/bin/python"), Path("/fixture/python312/nested")), pairs[0], pairs[2]))
        for value in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(controller.VerificationError, "COMPATIBILITY_RUNTIME_BINDING"):
                controller.compatibility_paths(dataclasses.replace(paths, compatibility_runtimes=value))
        # Position alone is not runtime identity: swapped well-formed pairs
        # are rejected by actual version/executable metadata before controls.
        swapped = dataclasses.replace(paths, compatibility_runtimes=(pairs[1], pairs[0], pairs[2]))
        self.assertEqual(controller.compatibility_paths(swapped), swapped.compatibility_runtimes)

    def test_python_runtime_observation_rejects_foreign_lines_prefixes_and_product_origins(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        for phase in ("source", "wheel"):
            for minor in (12, 13, 14):
                data = python_runtime_fixture(paths, minor=minor, phase=phase)
                executable, prefix = paths.compatibility_runtimes[minor - 12]

                def check(value):
                    return controller.native_python_observation(runtime_wire(controller, value), paths,
                        minor=minor, phase=phase, executable=executable, prefix=prefix)

                self.assertEqual(check(data)["version"], f"3.{minor}.1")
                mutations = {"schema": 1, "phase": "wrong", "implementation": "pypy", "version": [3, minor + 1, 1],
                             "executable": str(paths.source_python), "base_prefix": "/fixture", "base_exec_prefix": "/fixture",
                             "prefix": str(paths.work / "wheel-venv"), "exec_prefix": "/foreign", "isolated": 1,
                             "package_root": str(paths.source / "src/mobile_release"), "origins": {}, "extra": True}
                for field, value in mutations.items():
                    with self.subTest(phase=phase, minor=minor, field=field), self.assertRaises(controller.VerificationError):
                        check({**data, field: value})
                for version in ([True, minor, 1], [3, float(minor), 1], [3, minor, True], [3, minor], "3.12.1"):
                    with self.assertRaises(controller.VerificationError):
                        check({**data, "version": version})
                for origins in ({"mobile_release": data["origins"]["mobile_release"]},
                                {**data["origins"], "mobile_release._native_process": "/private/substitute.py"},
                                {**data["origins"], "unrelated": "/private/unrelated.py"},
                                {**data["origins"], "mobile_release.nested.module": "/private/nested.py"}):
                    with self.assertRaises(controller.VerificationError):
                        check({**data, "origins": origins})

    def test_runtime_metadata_has_one_closed_ascii_record_and_no_duplicate_keys(self):
        controller = controller_module()
        raw = runtime_wire(controller, {"a": 1})
        self.assertEqual(controller.native_runtime_record(raw, controller.NATIVE_PYTHON_RUNTIME_PREFIX), {"a": 1})
        invalid = (raw[:-1], raw + b"\n", b"\n" + raw, b" " + raw, raw.replace(b"1", b"NaN"),
                   raw.replace(b'{"a":1}', b'{"a":1,"a":1}'), raw.replace(b'{"a":1}', b'[]'),
                   raw.replace(b"1", b"\xff"), raw.replace(b"1", b"\t1"), b"x" * 65537 + b"\n")
        for value in invalid:
            with self.subTest(value=value[:80]), self.assertRaises(controller.VerificationError):
                controller.native_runtime_record(value, controller.NATIVE_PYTHON_RUNTIME_PREFIX)

    def test_native_capture_keeps_original_facts_and_checks_idle_under_the_same_cutoff(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        facts = {"ok": False, "returncode": 1, "waited": False, "stdout_eof": False, "stderr_eof": False,
                 "domain_finality": False, "timed_out": True, "cancelled": True,
                 "primary_error": "PRIVATE_ERROR", "cleanup_errors": ("PRIVATE_CLEANUP",)}
        for field, value in facts.items():
            result = native_capture_fixture(b"PRIVATE_OUTPUT", **{field: value})
            session = SimpleNamespace(run=Mock(return_value=result), ensure_idle=Mock())
            rows = []
            with patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)), \
                    self.assertRaisesRegex(controller.VerificationError, "COMMAND_EXIT_OR_FINALITY"):
                controller.original_native_capture(session, ("/fixed/ordinary",), paths, rows, "fixture",
                    deadline=12.0, seconds=120, env={})
            self.assertEqual(session.ensure_idle.call_count, 2)
            self.assertTrue(all(call.kwargs == {"deadline": 12.0} for call in session.ensure_idle.call_args_list))
            self.assertEqual(session.run.call_args.kwargs["absolute_deadline"], 12.0)
            self.assertEqual(session.run.call_args.kwargs["profile"], "ordinary")
            self.assertIs(session.run.call_args.kwargs.get("dispose_retained_domain", False), False)
            self.assertEqual(rows[0]["status"], "FAIL")
            self.assertEqual(rows[0]["capture"]["stdout_bytes"], len(result.stdout))
            self.assertNotIn("PRIVATE", json.dumps(rows))
        first, second = native_capture_fixture(b"one"), native_capture_fixture(b"two")
        session = SimpleNamespace(run=Mock(side_effect=[first, second]), ensure_idle=Mock())
        rows = []
        with patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
            originals = [controller.original_native_capture(session, ("/fixed/ordinary",), paths, rows, name,
                         deadline=12.0, seconds=120, env={}) for name in ("one", "two")]
        self.assertIs(originals[0], first)
        self.assertIs(originals[1], second)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["status"] == "FINALIZED" for row in rows))
        self.assertTrue(all(call.kwargs.get("dispose_retained_domain", False) is False
                            for call in session.run.call_args_list))

    def test_compatibility_requires_matching_original_declaration_before_any_control(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        ids = tuple(sorted("unit.test_native_process.NativeProcessCompatibilityTests." + name for name in (
            "test_native_public_api_atomic_duplication", "test_native_helper_and_validator_fd_maps",
            "test_native_exact_terminal_wait_receipts")))
        text = "".join(f"{identifier.rsplit('.', 1)[1]} ({identifier}) ... ok\n" for identifier in ids)
        text += "\nRan 3 tests in 0.001s\n\nOK\n"
        for phase in ("source", "wheel"):
            for fault in (None, "header", "declaration-finality", "origin", "abi", "skip", "control-finality", "expired"):
                with self.subTest(phase=phase, fault=fault):
                    clock, events = [10.0], []
                    python, prefix = paths.compatibility_runtimes[0]
                    data = python_runtime_fixture(paths, phase=phase)
                    if fault == "origin":
                        data["base_prefix"] = "/unselected/provider"
                    declaration = native_capture_fixture(b"actual-python-declaration\n", runtime_wire(controller, data),
                                                         waited=fault != "declaration-finality")
                    controls = native_capture_fixture(runtime_wire(controller, python_runtime_fixture(paths, phase=phase)),
                        text.replace("OK", "OK (skipped=1)").encode() if fault == "skip" else text.encode(),
                        domain_finality=fault != "control-finality")
                    originals = [declaration, controls]

                    def run(argv, **kwargs):
                        events.append(("capture", tuple(argv), kwargs))
                        value = originals[len([item for item in events if item[0] == "capture"]) - 1]
                        if fault == "expired":
                            clock[0] = 131.0
                        return value

                    def compare(header, actual, ruby):
                        events.append(("compare", header, actual, ruby))
                        if fault == "abi":
                            raise ValueError("PRIVATE_ABI_MISMATCH")

                    checks = SimpleNamespace(compare_abi_records=Mock(side_effect=compare),
                        native_compatibility_ids=Mock(return_value=ids))
                    session = SimpleNamespace(run=run, ensure_idle=Mock())
                    state = controller.NativeABIState(header_capture=native_capture_fixture(b"header\n"), phases={phase: (
                        native_capture_fixture(b"original-python\n"), native_capture_fixture(b"bundle\n"),
                        native_capture_fixture(b"default\n"))})
                    env = controller.native_phase_environment(paths, "linux", phase)
                    step = controller.Step(f"python-compat-312-{phase}", kind="python-compatibility", seconds=120,
                        cwd=paths.work, env=tuple(sorted(env.items())), argv=(str(python), "-I", "-S", "-B",
                        str(paths.source / "tests/workflow/run_native_profile_checks.py"), f"--compat-312-{phase}"))
                    with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: clock[0]),
                            check_capacity=Mock(), read_regular=Mock(return_value=b"immutable executable"),
                            require_retained_header=Mock(side_effect=controller.VerificationError("MISSING_HEADER")
                                                         if fault == "header" else None)):
                        result = controller.perform_compatibility_gate(step, paths, session, checks, "linux", state, deadline=1000.0)
                    self.assertEqual(result.ok, fault is None)
                    captures = [item for item in events if item[0] == "capture"]
                    expected_captures = 0 if fault == "header" else 1 if fault in {
                        "declaration-finality", "origin", "abi", "expired"} else 2
                    self.assertEqual(len(captures), expected_captures)
                    if len(captures) == 2:
                        self.assertEqual([item[0] for item in events], ["capture", "compare", "compare", "capture"])
                        self.assertEqual(captures[0][1][-1], f"--abi-312-{phase}")
                        self.assertEqual(captures[1][1][-1], f"--compat-312-{phase}")
                    self.assertTrue(all(item[2]["absolute_deadline"] == 130.0 for item in captures))
                    self.assertTrue(all(item[2]["profile"] == "ordinary" for item in captures))
                    self.assertTrue(all(item[2].get("dispose_retained_domain", False) is False for item in captures))
                    self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_compiler_version_is_bound_to_actual_family_and_original_finality(self):
        controller = controller_module()
        gcc = native_capture_fixture(b"x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2) 13.3.0\nCopyright (C) 2023\n")
        clang = native_capture_fixture(b"Apple clang version 17.0.0 (clang-1700.6.3.2)\nTarget: arm64-apple-darwin\n")
        self.assertIn("13.3.0", controller.native_compiler_version(gcc, "linux"))
        self.assertIn("Apple clang", controller.native_compiler_version(clang, "macos"))
        for value, platform in ((gcc, "macos"), (clang, "linux"),
                                (native_capture_fixture(gcc.stdout.replace(b" 13.3.0\n", b" 14.3.0\n")), "linux"),
                                (native_capture_fixture(gcc.stdout, b"unexpected"), "linux"),
                                (native_capture_fixture(gcc.stdout, waited=False), "linux")):
            with self.assertRaises(controller.VerificationError):
                controller.native_compiler_version(value, platform)

    def test_abi_gate_compares_both_ruby_contexts_before_public_controls_and_retains_originals(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        public_ids = ("unit.test_native_process.NativeProcessCompatibilityTests.test_native_public_api_atomic_duplication",)
        ruby_ids = tuple(sorted((
            "NativeProcessSpawnTests#test_public_atomic_cloexec_duplication_uses_independent_creator_functions",
            "NativeProcessSpawnTests#test_public_spawn_containers_and_read_only_sigchld_admission",
        )))
        # Read actual fixed Ruby method definitions before mocking captures;
        # matching stale controller/test literals cannot authorize a renamed ID.
        for gate in ("ruby-native-public-source", "ruby-native-public-wheel"):
            self.assertEqual(controller.ruby_expected_ids(ROOT, gate), ruby_ids)
        for phase in ("source", "wheel"):
            for fault in (None, "phase-order", "header", "python-finality", "bundle-finality", "default-finality",
                          "bundle-abi", "default-abi", "python-control", "ruby-control", "expired"):
                with self.subTest(phase=phase, fault=fault):
                    if phase == "source" and fault == "phase-order":
                        continue
                    events, clock = [], [10.0]
                    python = paths.source_python if phase == "source" else paths.wheel_python
                    metadata = python_runtime_fixture(paths, phase=phase)
                    metadata.update(version=[3, 11, 1], executable=str(python),
                                    base_prefix=str(ROOT), base_exec_prefix=str(ROOT), prefix=str(ROOT), exec_prefix=str(ROOT))
                    declaration = native_capture_fixture(b"python ABI\n", runtime_wire(controller, metadata),
                                                         waited=fault != "python-finality")
                    bundle = native_capture_fixture(b"bundled Ruby ABI\n", b"bundle metadata\n",
                                                    waited=fault != "bundle-finality")
                    default = native_capture_fixture(b"default Ruby ABI\n", b"default metadata\n",
                                                     stderr_eof=fault != "default-finality")
                    public_text = (f"test_native_public_api_atomic_duplication ({public_ids[0]}) ... ok\n"
                                   "\nRan 1 test in 0.001s\n\nOK\n").encode()
                    public = native_capture_fixture(runtime_wire(controller, metadata), public_text,
                                                     domain_finality=fault != "python-control")
                    ruby_public = native_capture_fixture(minitest_fixture(ruby_ids),
                                                          waited=fault != "ruby-control")
                    originals = (declaration, bundle, default, public, ruby_public)
                    header = native_capture_fixture(b"original C header\n")
                    state = controller.NativeABIState(header_capture=header)
                    source_originals = tuple(native_capture_fixture(value) for value in (b"source Python", b"source bundle", b"source default"))
                    if phase == "wheel" and fault != "phase-order":
                        state.phases["source"] = source_originals

                    def run(argv, **kwargs):
                        events.append(("capture", tuple(argv), kwargs))
                        index = sum(item[0] == "capture" for item in events) - 1
                        if fault == "expired":
                            clock[0] = 311.0
                        return originals[index]

                    def compare(left, middle, right):
                        events.append(("compare", left, middle, right))
                        if (fault == "bundle-abi" and right == bundle.stdout
                                or fault == "default-abi" and right == default.stdout):
                            raise ValueError("PRIVATE_ABI_BODY")

                    session = SimpleNamespace(run=run, ensure_idle=Mock())
                    checks = SimpleNamespace(inspect_native_package=Mock(return_value={"bytes_bound": True}),
                        compare_abi_records=Mock(side_effect=compare), native_compatibility_ids=Mock(return_value=public_ids))
                    retain = Mock(return_value={"original": True})
                    with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: clock[0]),
                            sys=SimpleNamespace(base_prefix=str(ROOT)), check_capacity=Mock(),
                            read_regular=Mock(return_value=b"fixed immutable bytes"), retain_native_header=retain,
                            require_retained_header=Mock(side_effect=controller.VerificationError("HEADER_REQUIRED")
                                                         if fault == "header" else None),
                            native_ruby_observation=Mock(return_value={"actual_source_locations": True}),
                            ruby_expected_ids=Mock(return_value=ruby_ids)):
                        result = controller.perform_native_abi_gate(
                            controller.Step("native-process-abi-" + phase, kind="native-abi", seconds=300),
                            paths, session, checks, "linux", state, deadline=1000.0)
                    self.assertEqual(result.ok, fault is None)
                    captures = [item for item in events if item[0] == "capture"]
                    expected = {"phase-order": 0, "header": 0, "python-finality": 1, "bundle-finality": 2,
                                "default-finality": 3, "bundle-abi": 2, "default-abi": 3,
                                "python-control": 4, "ruby-control": 5, "expired": 1, None: 5}[fault]
                    self.assertEqual(len(captures), expected)
                    self.assertEqual(retain.call_count, int(phase == "source"))
                    self.assertTrue(all(item[2]["absolute_deadline"] == 310.0 and item[2]["profile"] == "ordinary"
                                        for item in captures))
                    self.assertTrue(all(item[2].get("dispose_retained_domain", False) is False for item in captures))
                    if len(captures) >= 4:
                        self.assertEqual([item[0] for item in events[:6]],
                                         ["capture", "capture", "compare", "capture", "compare", "capture"])
                        self.assertEqual(captures[3][1][-1], "--public-311-" + phase)
                        self.assertEqual(events[2][1:], (header.stdout, declaration.stdout, bundle.stdout))
                        self.assertEqual(events[4][1:], (header.stdout, declaration.stdout, default.stdout))
                    if fault is None:
                        self.assertIs(state.header_capture, header)
                        self.assertIs(state.phases[phase][0], declaration)
                        self.assertIs(state.phases[phase][1], bundle)
                        self.assertIs(state.phases[phase][2], default)
                    else:
                        self.assertNotIn(phase, state.phases)
                    if phase == "wheel" and fault != "phase-order":
                        self.assertIs(state.phases["source"], source_originals)
                    self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_native_header_build_reads_and_freezes_only_after_original_compiler_finality(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        compiler = Path("/usr/bin/x86_64-linux-gnu-gcc-13")
        binary = paths.work / "native-process-abi/header-record"
        for fault in (None, "build-wait", "build-eof", "build-idle", "build-expiry", "header-finality"):
            with self.subTest(fault=fault):
                events, clock, stage = [], [1.0], [None]
                version = native_capture_fixture(b"x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0) 13.3.0\n")
                build = native_capture_fixture(waited=fault != "build-wait", stderr_eof=fault != "build-eof")
                header = native_capture_fixture(b"C header\n", waited=fault != "header-finality")
                results = iter((version, build, header))

                def run(argv, **kwargs):
                    value = next(results)
                    stage[0] = "version" if value is version else "build" if value is build else "header"
                    events.append(("capture", stage[0], tuple(argv), kwargs))
                    if stage[0] == "build" and fault == "build-expiry":
                        clock[0] = 21.0
                    return value

                def idle(**kwargs):
                    events.append(("idle", stage[0], kwargs))
                    if stage[0] == "build" and fault == "build-idle":
                        raise controller.VerificationError("SYNTHETIC_NOT_IDLE")

                def read(path, **_kwargs):
                    events.append(("read", path))
                    if path == binary:
                        self.assertIn(("idle", "build", {"deadline": 20.0}), events)
                        self.assertNotIn(fault, {"build-wait", "build-eof", "build-idle", "build-expiry"})
                    return b"immutable bytes"

                session = SimpleNamespace(run=run, ensure_idle=idle)
                state, rows = controller.NativeABIState(), []
                checks = SimpleNamespace(parse_abi_record=Mock(return_value={"family": "linux-glibc", "architecture": "x86_64"}))
                with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: clock[0]),
                        native_compiler_binding=Mock(return_value=(compiler, {"evidence": {}}, "a" * 64)),
                        read_regular=Mock(side_effect=read), freeze_tree=Mock(side_effect=lambda *_args, **_kwargs: events.append(("freeze",))),
                        os=SimpleNamespace(uname=lambda: SimpleNamespace(machine="x86_64"))), \
                        patch.object(Path, "iterdir", side_effect=[iter(()), iter((binary,))]), \
                        patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o555)):
                    if fault is None:
                        controller.retain_native_header(paths, session, checks, "linux", state, rows, deadline=20.0)
                    else:
                        with self.assertRaises(controller.VerificationError):
                            controller.retain_native_header(paths, session, checks, "linux", state, rows, deadline=20.0)
                captures = [item for item in events if item[0] == "capture"]
                self.assertTrue(all(item[3]["absolute_deadline"] == 20.0 and item[3]["profile"] == "ordinary"
                                    for item in captures))
                self.assertEqual(captures[0][2], (str(compiler), "--version"))
                self.assertEqual(captures[1][2], tuple(map(str, (compiler, "-D_GNU_SOURCE", "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", paths.source / "tests/workflow/native_process_abi.c", "-o", binary))))
                self.assertEqual(captures[0][3]["env"], {"PATH": "/usr/bin:/bin"})
                self.assertEqual(captures[1][3]["env"], {"PATH": "/usr/bin:/bin"})
                if fault not in {None, "header-finality"}:
                    self.assertNotIn(("read", binary), events)
                    self.assertNotIn(("freeze",), events)
                    self.assertEqual(len(captures), 2)
                if fault is None:
                    self.assertIs(state.compiler_capture, version)
                    self.assertIs(state.build_capture, build)
                    self.assertIs(state.header_capture, header)
                else:
                    self.assertIsNone(state.header_capture)

    def test_packaged_ruby_cli_uses_exact_phase_roots_gemfile_and_class_selector(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        for phase in ("source", "wheel"):
            prefix = paths.source if phase == "source" else paths.work / "wheel-venv"
            tooling = paths.source / "fastlane" if phase == "source" else prefix / "share/mobile-release-kit/fastlane"
            selector = (r"/\APackagedRubyCaptureTest#/" if phase == "source" else
                        r"/\A(?:PackagedRubyCaptureTest|InstalledRubyCaptureMissingHelperTest)#/")
            expected = tuple(map(str, (*paths.bundle, "exec", paths.ruby,
                paths.source / "tests/workflow/test_installed_ruby_capture.rb", "--capture-phase", phase,
                "--capture-tooling-root", tooling, "--capture-prefix", prefix, "--capture-source-root", paths.source,
                "--capture-python", paths.source_python if phase == "source" else paths.wheel_python,
                *(("--capture-wheel", paths.wheel, "--negative-prefix", paths.work / "ruby-negative") if phase == "wheel" else ()),
                "--capture-deadline", "20.0", "--verbose", "--name", selector)))
            self.assertEqual(controller.packaged_ruby_argv(paths, phase, deadline=20.0), expected)
            env = controller.native_phase_environment(paths, "linux", phase, ruby=True)
            self.assertEqual(env["BUNDLE_GEMFILE"], str(tooling.parent / "Gemfile"))
            step = controller.Step("ruby-packaged-capture-" + phase, argv=expected, cwd=paths.work,
                                   env=tuple(sorted(env.items())), seconds=300, parser="minitest", expected_tests=1)
            changes = [("--negative-prefix", "/foreign"), ("--capture-prefix", "/foreign"),
                       ("--capture-deadline", "21.0"), ("--capture-tooling-root", str(tooling.parent)),
                       ("--name", "/.*/"), ("--capture-python", str(paths.python))]
            for flag, value in changes:
                argv = list(expected)
                if flag in argv:
                    argv[argv.index(flag) + 1] = value
                else:
                    argv.extend((flag, value))
                session = SimpleNamespace(run=Mock(), ensure_idle=Mock())
                with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: 1.0),
                        check_capacity=Mock(), ruby_expected_ids=Mock(return_value=("Fixture#test_one",))):
                    result = controller.perform_packaged_ruby_gate(dataclasses.replace(step, argv=tuple(argv)),
                        paths, session, SimpleNamespace(), "linux", deadline=20.0)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "PACKAGED_RUBY_GATE_CONTRACT")
                session.run.assert_not_called()
                session.ensure_idle.assert_not_called()

    def test_negative_installation_and_suite_have_separate_originals_and_one_unrenewed_cutoff(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        ids = ("Fixture#test_one",)
        identity = (1, 2, 1234, 1234, stat.S_IFDIR | 0o700)
        for phase in ("source", "wheel"):
            faults = ((None, "suite-wait", "suite-eof", "suite-idle", "suite-skip") if phase == "source" else
                      (None, "nonprivate", "pip-wait", "pip-eof", "pip-idle", "pip-expiry", "install-record",
                       "suite-wait", "suite-eof", "suite-idle", "suite-skip", "not-restored", "dispose"))
            for fault in faults:
                with self.subTest(phase=phase, fault=fault):
                    events, clock, stage = [], [10.0], [None]
                    pip = native_capture_fixture(b"private installer output", waited=fault != "pip-wait",
                                                  stdout_eof=fault != "pip-eof")
                    suite = native_capture_fixture(minitest_fixture(ids), waited=fault != "suite-wait",
                                                    stderr_eof=fault != "suite-eof")
                    if fault == "suite-skip":
                        suite.stdout = suite.stdout.replace(b"0 skips", b"1 skips")

                    def run(argv, **kwargs):
                        name = "pip" if "--prefix" in argv else "suite"
                        stage[0] = name
                        events.append(("capture", name, tuple(argv), kwargs))
                        if name == "pip" and fault == "pip-expiry":
                            clock[0] = 311.0
                        return pip if name == "pip" else suite

                    def idle(**kwargs):
                        events.append(("idle", stage[0], kwargs))
                        if fault == str(stage[0]) + "-idle":
                            raise controller.VerificationError("NOT_IDLE")

                    def custody(*_args, **_kwargs):
                        events.append(("custody", stage[0]))
                        if fault == "nonprivate":
                            raise controller.VerificationError("NEGATIVE_PREFIX_CUSTODY")
                        return identity

                    def inspect(*_args, **_kwargs):
                        events.append(("inspect", stage[0]))
                        self.assertIn(("idle", stage[0], {"deadline": 310.0}), events)
                        if stage[0] == "pip" and fault == "install-record":
                            raise controller.VerificationError("NEGATIVE_PREFIX_RECORD_BYTES")
                        return {"files": 1, "record_sha256": "changed" if stage[0] == "suite" and fault == "not-restored" else "a" * 64}

                    def dispose(*_args, **_kwargs):
                        events.append(("dispose",))
                        self.assertEqual(_kwargs, {"deadline": 310.0})
                        self.assertIn(("inspect", "suite"), events)
                        if fault == "dispose":
                            raise controller.VerificationError("NEGATIVE_PREFIX_NOT_REMOVED")

                    session = SimpleNamespace(run=run, ensure_idle=idle, uid=1234, gid=1234)
                    checks = SimpleNamespace(inspect_project_wheel=Mock(return_value={"sha256": "b" * 64}))
                    step = controller.Step("ruby-packaged-capture-" + phase,
                        argv=controller.packaged_ruby_argv(paths, phase, deadline=1000.0), cwd=paths.work,
                        env=tuple(sorted(controller.native_phase_environment(paths, "linux", phase, ruby=True).items())),
                        seconds=300, parser="minitest", expected_tests=1)
                    with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: clock[0]),
                            check_capacity=Mock(), ruby_expected_ids=Mock(return_value=ids),
                            negative_prefix_custody=custody, inspect_negative_ruby_prefix=inspect,
                            dispose_negative_ruby_prefix=dispose), \
                            patch.object(controller.os, "scandir", return_value=nullcontext(iter(()))):
                        result = controller.perform_packaged_ruby_gate(step, paths, session, checks, "linux", deadline=1000.0)
                    self.assertEqual(result.ok, fault is None)
                    captures = [item for item in events if item[0] == "capture"]
                    self.assertTrue(all(item[3]["absolute_deadline"] == 310.0 and item[3]["profile"] == "ordinary"
                                        for item in captures))
                    self.assertTrue(all(item[3].get("dispose_retained_domain", False) is False for item in captures))
                    self.assertTrue(all(item[2]["deadline"] == 310.0 for item in events if item[0] == "idle"))
                    if phase == "source":
                        self.assertEqual([item[1] for item in captures], ["suite"])
                        self.assertFalse(any(item[0] in {"custody", "inspect", "dispose"} for item in events))
                        checks.inspect_project_wheel.assert_not_called()
                    else:
                        names = [item[1] for item in captures]
                        expected = [] if fault == "nonprivate" else ["pip"] if fault in {
                            "pip-wait", "pip-eof", "pip-idle", "pip-expiry", "install-record"} else ["pip", "suite"]
                        self.assertEqual(names, expected)
                        if names:
                            self.assertEqual(captures[0][2], tuple(map(str, (paths.wheel_python, "-I", "-B", "-m", "pip",
                                "install", "--ignore-installed", "--no-index", "--no-deps", "--no-compile", "--no-cache-dir",
                                "--prefix", paths.work / "ruby-negative", paths.wheel))))
                        inspected = [item[1] for item in events if item[0] == "inspect"]
                        if fault in {"nonprivate", "pip-wait", "pip-eof", "pip-idle", "pip-expiry"}:
                            self.assertEqual(inspected, [])
                        elif fault in {"install-record", "suite-wait", "suite-eof", "suite-idle", "suite-skip"}:
                            self.assertEqual(inspected, ["pip"])
                        else:
                            self.assertEqual(inspected, ["pip", "suite"])
                        self.assertEqual(("dispose",) in events, fault in {None, "dispose"})
                        if result.ok:
                            self.assertTrue(result.details["negative_prefix"]["removed_after_outer_finality"])
                    if captures and captures[-1][1] == "suite":
                        argv = captures[-1][2]
                        self.assertEqual(argv[argv.index("--capture-deadline") + 1], "310.0")
                    self.assertNotIn("private installer output", json.dumps(result.details))

    def test_negative_prefix_custody_and_descriptor_disposal_fail_closed_without_real_removal(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        fields = dict(st_dev=1, st_ino=2, st_uid=1234, st_gid=1234, st_mode=stat.S_IFDIR | 0o700)
        identity = tuple(fields[name] for name in ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode"))
        session = SimpleNamespace(uid=1234, gid=1234, ensure_idle=Mock())
        with patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)), \
                patch.object(Path, "resolve", lambda self, **_kwargs: self):
            with patch.object(Path, "lstat", return_value=SimpleNamespace(**fields)):
                self.assertEqual(controller.negative_prefix_custody(paths, session, deadline=20.0), identity)
            for field, value in (("st_uid", 0), ("st_gid", 0), ("st_mode", stat.S_IFDIR | 0o755),
                                 ("st_mode", stat.S_IFREG | 0o700), ("st_mode", stat.S_IFLNK | 0o700)):
                with patch.object(Path, "lstat", return_value=SimpleNamespace(**{**fields, field: value})), \
                        self.assertRaisesRegex(controller.VerificationError, "NEGATIVE_PREFIX_CUSTODY"):
                    controller.negative_prefix_custody(paths, session, deadline=20.0)
        for fault in (None, "idle", "identity", "unsafe", "entry", "remove", "still-present", "close"):
            events = []
            remove = Mock(side_effect=OSError("PRIVATE_REMOVE") if fault == "remove" else lambda *args, **kwargs: events.append(("remove", args, kwargs)))
            remove.avoids_symlink_attacks = fault != "unsafe"
            entry = SimpleNamespace(**{**fields, **({"st_ino": 3} if fault == "entry" else {})})
            stats = [entry, entry if fault == "still-present" else FileNotFoundError()]
            fake_os = SimpleNamespace(O_RDONLY=os.O_RDONLY, O_DIRECTORY=os.O_DIRECTORY, O_NOFOLLOW=os.O_NOFOLLOW,
                open=Mock(return_value=77), stat=Mock(side_effect=stats),
                close=Mock(side_effect=OSError("PRIVATE_CLOSE") if fault == "close" else None))
            session.ensure_idle = Mock(side_effect=controller.VerificationError("NOT_IDLE") if fault == "idle" else None)
            with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: 1.0), os=fake_os,
                    shutil=SimpleNamespace(rmtree=remove), negative_prefix_custody=Mock(return_value=(9,) if fault == "identity" else identity)):
                if fault is None:
                    controller.dispose_negative_ruby_prefix(paths, session, identity, deadline=20.0)
                else:
                    with self.assertRaises((controller.VerificationError, OSError)):
                        controller.dispose_negative_ruby_prefix(paths, session, identity, deadline=20.0)
            session.ensure_idle.assert_called_once_with(deadline=20.0)
            if fault in {"idle", "identity", "unsafe"}:
                fake_os.open.assert_not_called()
                fake_os.close.assert_not_called()
                remove.assert_not_called()
            else:
                fake_os.open.assert_called_once_with(paths.work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                fake_os.close.assert_called_once_with(77)
                if fault == "entry":
                    remove.assert_not_called()
                else:
                    remove.assert_called_once_with("ruby-negative", dir_fd=77)
                self.assertTrue(all(call.args == ("ruby-negative",) and call.kwargs == {"dir_fd": 77, "follow_symlinks": False}
                                    for call in fake_os.stat.call_args_list))

    def test_negative_prefix_record_covers_exact_same_wheel_files_without_source_substitution(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        prefix, positive = paths.work / "ruby-negative", paths.work / "wheel-venv"
        site = "lib/python3.11/site-packages/"
        dist = site + "mobile_release_kit-0.3.0.dist-info/"
        package = {"__init__.py": b"inert package data", "_native_process.py": b"inert primitive data"}
        tooling = "fastlane/native_process_spawn.rb"
        wheel_hash = "a" * 64
        base = {site + "mobile_release/" + name: data for name, data in package.items()}
        base["share/mobile-release-kit/" + tooling] = b"inert Ruby data"
        base.update({dist + name: b"inert installed metadata" for name in (
            "METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "licenses/LICENSE", "INSTALLER", "REQUESTED")})
        base[dist + "direct_url.json"] = json.dumps({"url": paths.wheel.as_uri(),
            "archive_info": {"hashes": {"sha256": wheel_hash}}}).encode()
        base["bin/mobile-release"] = b"inert console data"
        base[dist + "RECORD"] = b""
        parents = {parent.as_posix() for name in base for parent in Path(name).parents if parent != Path(".")}
        table = []
        for name, data in sorted(base.items()):
            relative = os.path.relpath(prefix / name, prefix / site)
            digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            table.append([relative, "" if name == dist + "RECORD" else digest,
                          "" if name == dist + "RECORD" else str(len(data))])
        for fault in (None, "missing", "extra-directory", "source-bytes", "positive-bytes", "owner", "hardlink",
                      "wheel-origin", "record-missing", "record-duplicate", "record-outside", "record-digest",
                      "record-size", "record-self"):
            with self.subTest(fault=fault):
                files, directories, rows = dict(base), set(parents), copy.deepcopy(table)
                if fault == "missing":
                    del files["share/mobile-release-kit/" + tooling]
                elif fault == "extra-directory":
                    directories.add("unrecorded-empty-directory")
                elif fault == "source-bytes":
                    files[site + "mobile_release/_native_process.py"] = b"foreign substitute"
                elif fault == "wheel-origin":
                    files[dist + "direct_url.json"] = files[dist + "direct_url.json"].replace(wheel_hash.encode(), b"b" * 64)
                if fault == "record-missing":
                    rows.pop()
                elif fault == "record-duplicate":
                    rows[-1] = rows[0]
                elif fault == "record-outside":
                    rows[0][0] = "../../../../outside"
                elif fault == "record-digest":
                    rows[0][1] = "sha512=" + "a" * 64
                elif fault == "record-size":
                    rows[0][2] = "00001"
                elif fault == "record-self":
                    next(row for row in rows if row[0].endswith(".dist-info/RECORD"))[1] = "sha256=" + "a" * 43
                data = io.StringIO(newline="")
                csv.writer(data, lineterminator="\n").writerows(rows)
                files[dist + "RECORD"] = data.getvalue().encode()
                positive_files = dict(files)
                if fault == "positive-bytes":
                    positive_files["bin/mobile-release"] = b"different positive file"

                def read(path, **_kwargs):
                    if path == paths.source / tooling:
                        return base["share/mobile-release-kit/" + tooling]
                    root = prefix if path.is_relative_to(prefix) else positive
                    source = files if root == prefix else positive_files
                    return source[path.relative_to(root).as_posix()]

                checks = SimpleNamespace(_tree=Mock(return_value=(files, directories)),
                    _source_package=Mock(return_value=package), TOOLING_FILES=(tooling,))
                session = SimpleNamespace(uid=1234, gid=1234)
                info = SimpleNamespace(st_uid=0 if fault == "owner" else 1234, st_gid=1234,
                    st_mode=stat.S_IFREG | 0o600, st_nlink=2 if fault == "hardlink" else 1)
                with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: 1.0),
                        read_regular=Mock(side_effect=read), negative_prefix_custody=Mock(return_value=(1, 2, 1234, 1234, 0o40700))), \
                        patch.object(Path, "lstat", return_value=info), \
                        patch.object(Path, "resolve", lambda self, **_kwargs: Path(os.path.normpath(str(self)))):
                    if fault is None:
                        observed = controller.inspect_negative_ruby_prefix(paths, session, checks, wheel_hash, deadline=20.0)
                        self.assertEqual(observed, {"files": len(files), "wheel_sha256": wheel_hash,
                            "record_sha256": hashlib.sha256(files[dist + "RECORD"]).hexdigest(), "positive_prefix_untouched": True})
                    else:
                        with self.assertRaises(controller.VerificationError):
                            controller.inspect_negative_ruby_prefix(paths, session, checks, wheel_hash, deadline=20.0)
                checks._tree.assert_called_once_with(prefix, deadline=20.0)

    def test_gate_order_requires_both_abi_phases_and_all_six_ordinary_compatibility_gates(self):
        controller = controller_module()
        for platform in ("linux", "macos"):
            gates = controller.required_gate_ids(platform)
            self.assertEqual(len(gates), len(set(gates)))
            for phase in ("source", "wheel"):
                abi = gates.index("native-process-abi-" + phase)
                ordinary = "python-full" if phase == "source" else "python-wheel"
                terminal = gates.index(ordinary if platform == "linux" else "native-profile-" + phase)
                for line in ("312", "313", "314"):
                    control = gates.index(f"python-compat-{line}-{phase}")
                    self.assertLess(abi, control)
                    self.assertLess(control, terminal)
                self.assertLess(abi, gates.index("ruby-packaged-capture-" + phase))
            self.assertLess(gates.index("wheel-freeze"), gates.index("native-process-abi-wheel"))
            if platform == "linux":
                self.assertLess(gates.index("native-process-abi-wheel"), gates.index("wheel-smoke"))
        self.assertEqual(controller.AGGREGATE_SECONDS, 3300)


class CICoordinatorFilesystemTests(unittest.TestCase):
    def test_source_envelope_has_exact_finite_typed_bounds(self):
        controller = controller_module()
        self.assertEqual((controller.SOURCE_MAX_FILES, controller.SOURCE_MAX_FILE_BYTES,
                          controller.SOURCE_MAX_TOTAL_BYTES), (4608, 32 * 1024**2, 160 * 1024**2))
        self.assertEqual(controller.read_regular.__kwdefaults__["maximum"], 8 * 1024**2)
        self.assertEqual(controller.DISK_RESERVE, 4 * 1024**3 + 512 * 1024**2)
        empty_leaves = {str(i): {"bytes": 0} for i in range(controller.SOURCE_MAX_FILES)}
        self.assertEqual(controller.source_inventory_bytes(empty_leaves), 0)
        full = {str(i): {"bytes": 32 * 1024**2} for i in range(5)}
        self.assertEqual(controller.source_inventory_bytes(full), 160 * 1024**2)
        invalid = [(None, "INVENTORY"), ({}, "INVENTORY"),
            (dict(empty_leaves, extra={"bytes": 0}), "INVENTORY"),
            (dict(full, extra={"bytes": 1}), "TOTAL")]
        invalid.extend(({"leaf": {"bytes": size}}, "FILE") for size in (-1, True, "1", None, 32 * 1024**2 + 1))
        invalid.extend((value, "FILE") for value in ({"leaf": {}}, {"leaf": []}))
        for value, reason in invalid:
            with self.subTest(reason=reason), self.assertRaisesRegex(controller.VerificationError, "SOURCE_" + reason + "_BOUND"):
                controller.source_inventory_bytes(value)

    def test_source_snapshot_over_512_preserves_reservation_and_refuses_overflow_before_publication(self):
        controller = controller_module()
        with tempfile.TemporaryDirectory(prefix="mrk-ci-source-envelope-") as temporary:
            root = Path(temporary).resolve()
            checkout = root / "checkout"
            checkout.mkdir()
            body = b"inert source fixture\n"
            blob = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
            for i in range(513):
                (checkout / str(i)).write_bytes(body)
            rows = b"".join(f"100644 blob {blob}\t{i}\0".encode() for i in range(513))
            commit, tree = "a" * 40, "b" * 40
            def git(argv, **_kwargs):
                if argv[-2:] == ("rev-parse", "HEAD"): return commit.encode() + b"\n"
                if argv[-2:] == ("rev-parse", "HEAD^{tree}"): return tree.encode() + b"\n"
                if "status" in argv: return b""
                if "ls-tree" in argv: return rows
                raise AssertionError("unexpected synthetic Git request")
            destinations = []
            def capacity(parent, required):
                self.assertEqual(parent, root)
                self.assertEqual(required, controller.SOURCE_MAX_TOTAL_BYTES)
                self.assertFalse(destinations[-1].exists())
            facade = SimpleNamespace(**vars(os))
            facade.chown = Mock()  # Never a real privileged ownership change.
            with patch.object(controller, "trusted_command", side_effect=git), \
                    patch.object(controller, "check_capacity", side_effect=capacity) as reserve, \
                    patch.object(controller, "freeze_tree") as freeze, \
                    patch.object(controller, "os", facade), \
                    patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                destination = root / "snapshot"
                destinations.append(destination)
                inventory, binding = controller.snapshot_source(checkout, destination, commit, deadline=2.0)
                self.assertEqual(binding, {"commit": commit, "tree": tree, "files": 513})
                self.assertEqual(len(inventory), 513)
                freeze.assert_called_once_with(destination, deadline=2.0)
                controller.verify_source(destination, inventory, deadline=2.0)
                copied = root / "copy"
                destinations.append(copied)
                controller.copy_build(destination, copied, inventory, 123, 456, deadline=2.0)
                controller.verify_source(copied, inventory, deadline=2.0)
                self.assertEqual(reserve.call_count, 2)
                self.assertEqual(facade.chown.call_count, 514)
                # Same original routing, tiny aggregate fixture; second leaf never published.
                rows = b"".join(f"100644 blob {blob}\t{i}\0".encode() for i in range(2))
                overflow = root / "overflow"
                destinations.append(overflow)
                with patch.object(controller, "SOURCE_MAX_TOTAL_BYTES", len(body) * 2 - 1):
                    with self.assertRaisesRegex(controller.VerificationError, "SOURCE_TOTAL_BOUND"):
                        controller.snapshot_source(checkout, overflow, commit, deadline=2.0)
                self.assertEqual([path.name for path in overflow.iterdir()], ["0"])
                # Count is rejected before source reads, reservation or destination allocation.
                rows = b"".join(f"100644 blob {blob}\t{i}\0".encode()
                                for i in range(controller.SOURCE_MAX_FILES + 1))
                too_many = root / "too-many"
                calls = reserve.call_count
                with patch.object(controller, "read_regular", side_effect=AssertionError("must refuse before reading")):
                    with self.assertRaisesRegex(controller.VerificationError, "SOURCE_INVENTORY_BOUND"):
                        controller.snapshot_source(checkout, too_many, commit, deadline=2.0)
                self.assertFalse(too_many.exists())
                self.assertEqual(reserve.call_count, calls)

    def test_source_large_leaf_routes_explicit_bound_and_rejects_drift_before_copy(self):
        controller = controller_module()
        # One >8MiB inert byte string, never an executable or on-disk large fixture.
        body = b"x" * (8 * 1024**2 + 1)
        blob = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        expected = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "git_mode": "100644"}
        with tempfile.TemporaryDirectory(prefix="mrk-ci-source-large-") as temporary:
            root = Path(temporary).resolve()
            source = root / "source"
            source.mkdir()
            (source / "large").write_bytes(b"tiny stand-in; reader provides inert bytes")
            facade = SimpleNamespace(**vars(os)); facade.chown = Mock()
            def git(argv, **_kwargs):
                if argv[-2:] == ("rev-parse", "HEAD"): return b"a" * 40
                if argv[-2:] == ("rev-parse", "HEAD^{tree}"): return b"b" * 40
                if "status" in argv: return b""
                if "ls-tree" in argv: return f"100644 blob {blob}\tlarge\0".encode()
                raise AssertionError("unexpected synthetic Git request")
            with patch.object(controller, "trusted_command", side_effect=git), \
                    patch.object(controller, "read_regular", return_value=body) as reader, \
                    patch.object(controller, "create_file") as publish, \
                    patch.object(controller, "check_capacity") as capacity, \
                    patch.object(controller, "freeze_tree"), patch.object(controller, "os", facade), \
                    patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                inventory, _ = controller.snapshot_source(source, root / "snapshot", "a" * 40, deadline=2.0)
                self.assertEqual(inventory, {"large": expected})
                controller.verify_source(source, inventory, deadline=2.0)
                controller.copy_build(source, root / "copy", inventory, 123, 456, deadline=2.0)
                self.assertEqual(reader.call_count, 3)
                for call in reader.call_args_list:
                    self.assertEqual(call.kwargs, {"deadline": 2.0, "maximum": 32 * 1024**2})
                self.assertEqual(publish.call_count, 2)
                for i, changes in enumerate(({"bytes": len(body) - 1}, {"sha256": "0" * 64})):
                    bad = {"large": dict(expected, **changes)}
                    with self.assertRaisesRegex(controller.VerificationError, "SOURCE_CONTENT_DRIFT"):
                        controller.verify_source(source, bad, deadline=2.0)
                    with self.assertRaisesRegex(controller.VerificationError, "BUILD_COPY_SOURCE_CHANGED"):
                        controller.copy_build(source, root / f"drift-{i}", bad, 123, 456, deadline=2.0)
                self.assertEqual(publish.call_count, 2)
                capacity.side_effect = controller.VerificationError("DISK_CAPACITY")
                with self.assertRaisesRegex(controller.VerificationError, "DISK_CAPACITY"):
                    controller.copy_build(source, root / "no-space", inventory, 123, 456, deadline=2.0)
                self.assertFalse((root / "no-space").exists())
                self.assertEqual(publish.call_count, 2)

    def test_regular_reader_rejects_aliases_and_multiple_links_without_reading_the_target(self):
        controller = controller_module()
        with tempfile.TemporaryDirectory(prefix="mrk-ci-reader-") as temporary:
            root = Path(temporary).resolve()
            actual = root / "actual"
            actual.mkdir()
            target = actual / "data"
            target.write_bytes(b"owned fixture bytes")
            alias = root / "ancestor-alias"
            alias.symlink_to(actual, target_is_directory=True)
            leaf = actual / "leaf-alias"
            leaf.symlink_to(target)
            opened, read = Mock(wraps=os.open), Mock(wraps=os.read)
            facade = SimpleNamespace(open=opened, read=read, fstat=os.fstat, close=os.close,
                                     O_RDONLY=os.O_RDONLY, O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK)
            with patch.object(controller, "os", facade), \
                    patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                self.assertEqual(controller.read_regular(target, deadline=2.0), b"owned fixture bytes")
                for path in (Path("relative-fixture"), alias / "data"):
                    opened.reset_mock()
                    read.reset_mock()
                    with self.subTest(path=path), self.assertRaisesRegex(controller.VerificationError, "FILE_PARENT_ALIAS"):
                        controller.read_regular(path, deadline=2.0)
                    opened.assert_not_called()
                    read.assert_not_called()
                read.reset_mock()
                with self.assertRaises(OSError):
                    controller.read_regular(leaf, deadline=2.0)
                read.assert_not_called()
                linked = root / "another-name"
                os.link(target, linked)
                with self.assertRaisesRegex(controller.VerificationError, "FILE_TYPE_OR_BOUND"):
                    controller.read_regular(target, deadline=2.0)
                read.assert_not_called()
            self.assertEqual(target.read_bytes(), b"owned fixture bytes")
            self.assertEqual(linked.stat().st_ino, target.stat().st_ino)

    def test_freeze_rejects_alias_roots_unapproved_links_hardlinks_and_walk_errors_before_changes(self):
        controller = controller_module()
        cases = {"root-link": "FREEZE_ROOT_NOT_DIRECTORY", "ancestor-link": "FREEZE_ROOT_NOT_DIRECTORY",
                 "regular-root": "FREEZE_ROOT_NOT_DIRECTORY", "unapproved-link": "FREEZE_UNAPPROVED_LINK",
                 "hardlink": "FREEZE_HARDLINK", "walk-error": "FILESYSTEM_WALK_FAILED"}
        with tempfile.TemporaryDirectory(prefix="mrk-ci-freeze-reject-") as temporary:
            base = Path(temporary).resolve()
            for case, error in cases.items():
                with self.subTest(case=case):
                    parent = base / case
                    parent.mkdir()
                    actual = parent / "actual"
                    actual.mkdir()
                    root = actual
                    foreign = parent / "outside-the-selected-tree"
                    foreign.write_bytes(b"must remain unchanged")
                    foreign.chmod(0o600)
                    if case == "root-link":
                        root = parent / "alias"
                        root.symlink_to(actual, target_is_directory=True)
                    elif case == "ancestor-link":
                        (actual / "child").mkdir()
                        (parent / "alias").symlink_to(actual, target_is_directory=True)
                        root = parent / "alias/child"
                    elif case == "regular-root":
                        root = foreign
                    elif case == "unapproved-link":
                        (root / "entry").symlink_to(foreign)
                    elif case == "hardlink":
                        os.link(foreign, root / "entry")

                    def broken_walk(_root, *, followlinks, onerror):
                        self.assertIs(followlinks, False)
                        onerror(OSError("synthetic directory enumeration failure"))
                        raise AssertionError("walk failure was ignored")

                    walk = Mock(wraps=broken_walk if case == "walk-error" else os.walk)
                    chown = Mock()
                    chmod = Mock(side_effect=AssertionError("rejected fixture must not be chmodded"))
                    with patch.object(controller, "os", SimpleNamespace(walk=walk, chown=chown, chmod=chmod)), \
                            patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                        with self.assertRaisesRegex(controller.VerificationError, error):
                            controller.freeze_tree(root, deadline=2.0)
                    chown.assert_not_called()
                    chmod.assert_not_called()
                    if case in {"root-link", "ancestor-link", "regular-root"}:
                        walk.assert_not_called()
                    self.assertEqual(foreign.read_bytes(), b"must remain unchanged")
                    self.assertEqual(stat.S_IMODE(foreign.stat().st_mode), 0o600)

    def test_freeze_keeps_confined_venv_links_and_never_chmods_their_provider_targets(self):
        controller = controller_module()
        with tempfile.TemporaryDirectory(prefix="mrk-ci-freeze-venv-") as temporary:
            base = Path(temporary).resolve()
            root, provider = base / "venv", base / "provider"
            directories = [root, root / "bin", root / "lib", root / "lib/python3.11",
                           root / "lib/python3.11/site-packages"]
            for directory in directories:
                directory.mkdir()
            provider.mkdir()
            external = provider / "python"
            external.write_bytes(b"provider fixture, never executed")
            external.chmod(0o700)
            binary = root / "bin/python"
            binary.write_bytes(b"owned fixture, never executed")
            binary.chmod(0o700)
            package = root / "lib/python3.11/site-packages/fixture.py"
            package.write_bytes(b"# data-only fixture\n")
            package.chmod(0o600)
            links = (root / "lib64", root / "bin/python3", root / "bin/provider-python")
            links[0].symlink_to("lib", target_is_directory=True)
            links[1].symlink_to("python")
            links[2].symlink_to(external)
            permitted = {*directories, binary, package}
            changed = []

            def chmod(path, mode):
                path = Path(path)
                self.assertIn(path, permitted)
                self.assertFalse(path.is_symlink())
                changed.append(path)
                os.chmod(path, mode)

            chown = Mock()  # Never attempt an actual root-only ownership change.
            try:
                with patch.object(controller, "os", SimpleNamespace(walk=os.walk, chown=chown, chmod=chmod)), \
                        patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                    controller.freeze_tree(root, deadline=2.0, link_roots=(root, provider))
                self.assertEqual(set(changed), permitted)
                for directory in directories:
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o555)
                self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o555)
                self.assertEqual(stat.S_IMODE(package.stat().st_mode), 0o444)
                self.assertTrue(all(path.is_symlink() for path in links))
                self.assertEqual([path.resolve() for path in links], [root / "lib", binary, external])
                for link in links:
                    calls = [call for call in chown.call_args_list if Path(call.args[0]) == link]
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0].args[1:], (0, 0))
                    self.assertEqual(calls[0].kwargs, {"follow_symlinks": False})
                self.assertEqual(external.read_bytes(), b"provider fixture, never executed")
                self.assertEqual(stat.S_IMODE(external.stat().st_mode), 0o700)
            finally:
                # Restore only these pre-enumerated task-owned real directories,
                # so ordinary non-root TemporaryDirectory cleanup also works.
                for directory in directories:
                    directory.chmod(0o700)


class CICoordinatorResultTests(unittest.TestCase):
    def _provider_alias_fixture(self, layout="current-version", *, framework_name="Tk.framework"):
        """Finite metadata doubles, never a provider traversal or Session owner."""
        controller = controller_module()
        paths = dataclasses.replace(fixture_paths(controller), java_home=None)
        root = paths.compatibility_runtimes[1][1]
        framework = root / "Frameworks" / framework_name
        versions, alias = framework / "Versions", framework / "PrivateHeaders"
        version = "8.6+private-provider-version"
        current, selected = versions / "Current", versions / version
        directories = (root, root / "Frameworks", framework, versions, selected)
        raw = "Versions/" + ("Current" if layout == "current-version" else version) + "/PrivateHeaders"
        nodes = (*directories, alias, current)
        states = {path: SimpleNamespace(st_dev=7, st_ino=100 + index,
            st_mode=(stat.S_IFLNK | 0o777) if path in (alias, current) else stat.S_IFDIR | 0o755,
            st_uid=501, st_gid=20, st_size=len(raw if path == alias else version) if path in (alias, current) else 64,
            st_mtime_ns=111, st_ctime_ns=222, st_atime_ns=333)
            for index, path in enumerate(nodes)}
        rig = SimpleNamespace(controller=controller, paths=paths, root=root, alias=alias, current=current,
            selected=selected, leaf=selected / "PrivateHeaders", directories=directories, states=states,
            absent={selected / "PrivateHeaders"},
            links={alias: raw, current: version}, platform="macos", roles=(("python313", root),),
            failed=alias, original=FileNotFoundError(2, "private-provider-error", "/private/provider-error"),
            extra_aliases=[], extra_errors={},
            clock=10.0, padding=0, duplicate=False, probes=[], counts={}, changes={}, fail_at={}, expire_after=None,
            stat_count=0, continued=False, existing=None, tool_reads=[])
        ordinary = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755)
        forbidden = Mock(side_effect=AssertionError("no provider mutation, discovery, descriptor or native effect"))
        rig.forbidden = forbidden
        rig.session = SimpleNamespace(uid=60001, gid=60001, failure=None, tool_prefixes=(root,), run=Mock(return_value=
            native_capture_fixture(stdout=b"ruby 3.3.12 (2026-09-08 fixture) [arm64-darwin]\n")))

        def walk(prefix, **options):
            self.assertEqual(prefix, root)
            self.assertEqual(set(options), {"followlinks", "onerror"})
            self.assertIs(options["followlinks"], False)
            for _ in range(rig.padding):
                yield str(root), [], []
            yield str(root), [], []
            aliases = (rig.failed, *rig.extra_aliases)
            if rig.duplicate:
                aliases += (rig.failed if rig.duplicate is True else rig.duplicate,)
            for index, entry in enumerate(aliases):
                yield str(entry.parent), [], [entry.name] + (["continued-runtime"] if index == len(aliases) - 1 else [])

        def stat_node(path, *args, **options):
            self.assertEqual((args, options), ((), {}))
            rig.stat_count += 1
            if path == root:
                return ordinary  # Constant-size padding does not construct extra path inventories.
            aliases = (rig.failed, *rig.extra_aliases)
            self.assertIn(path, (*aliases, *(entry.parent for entry in aliases),
                                 *(entry.parent / "continued-runtime" for entry in aliases)))
            if path == rig.failed:
                if rig.existing is None:
                    raise rig.original
                return rig.existing
            if path in rig.extra_errors:
                raise rig.extra_errors[path]
            if path.name == "continued-runtime":
                rig.continued = True
            return ordinary

        def probe(kind, path):
            self.assertIn(path, (*rig.states, *rig.absent))
            rig.probes.append((kind, path))
            number = len(rig.probes)
            count = rig.counts[(kind, path)] = rig.counts.get((kind, path), 0) + 1
            if rig.expire_after == number:
                rig.clock = 20.0
            if number in rig.fail_at:
                raise rig.fail_at[number]
            key = (kind, path, count)
            if key in rig.changes:
                value = rig.changes[key]
            elif kind == "readlink":
                self.assertIn(path, rig.links)
                value = rig.links[path]
            elif path in rig.absent:
                value = FileNotFoundError(2, "private absent header leaf")
            else:
                value = rig.states[path]
            if isinstance(value, BaseException):
                raise value
            return value

        def tool_read(path, **options):
            self.assertIn(path, (paths.python, paths.ruby))
            rig.tool_reads.append(path)
            return b"synthetic provider executable bytes; never executed"

        @contextmanager
        def scope():
            fake_os = SimpleNamespace(walk=walk, readlink=lambda path: probe("readlink", path),
                uname=lambda: ("Darwin", "private-provider-host", "26.6.2", "fixture", "arm64"),
                **{name: forbidden for name in ("open", "close", "chmod", "chown", "fchmod", "fchown",
                    "mkdir", "unlink", "remove", "rename", "replace", "symlink", "fork", "execve")})
            with patch.object(controller, "os", fake_os), \
                    patch.object(controller, "time", SimpleNamespace(monotonic=lambda: rig.clock)), \
                    patch.object(controller, "read_regular", side_effect=tool_read), \
                    patch.object(Path, "stat", stat_node), \
                    patch.object(Path, "lstat", lambda path: probe("lstat", path)), \
                    patch.object(Path, "readlink", forbidden), patch.object(Path, "resolve", forbidden), \
                    patch.object(Path, "open", forbidden):
                try:
                    yield
                finally:
                    forbidden.assert_not_called()

        rig.scope = scope
        rig.run = lambda: controller.validate_tool_permissions((root,), rig.session, deadline=20.0,
                                                              roles=rig.roles, platform=rig.platform)
        return rig

    def _provider_alias_pair_fixture(self, layout="current-version"):
        rig = self._provider_alias_fixture(layout)
        other = self._provider_alias_fixture(layout, framework_name="Tcl.framework")
        # Merge only inert namespace data. Both aliases use the FIRST caller's
        # actual walk, counter, clock, metadata double and original Session double.
        rig.states.update(other.states)
        rig.links.update(other.links)
        rig.absent.update(other.absent)
        rig.extra_aliases.append(other.alias)
        rig.extra_errors[other.alias] = other.original
        return rig, other

    def test_optional_provider_header_alias_proof_records_both_layouts_and_continues_inventory(self):
        for framework_name, layout, inspections in ((framework, layout, count)
                for framework in ("Tk.framework", "Tcl.framework")
                for layout, count in (("direct-version", 16), ("current-version", 20))):
            with self.subTest(framework=framework_name, layout=layout):
                rig = self._provider_alias_fixture(layout, framework_name=framework_name)
                # Access time changes are not directory/link identity drift.
                rig.changes["lstat", rig.alias, 2] = SimpleNamespace(**{**vars(rig.states[rig.alias]), "st_atime_ns": 999})
                with rig.scope():
                    evidence = rig.controller.tool_evidence(rig.paths, rig.session, "macos", deadline=20.0)
                expected = [{"runtime_role": "python313", "relative_components": ["Frameworks", framework_name, "PrivateHeaders"],
                             "layout": layout, "state": "protected-absent-optional-header"}]
                self.assertEqual(evidence["protected_absent_optional_headers"], expected)
                one_pass = [("lstat", path) for path in rig.directories[:4]] + [("lstat", rig.alias), ("readlink", rig.alias)]
                if layout == "current-version":
                    one_pass += [("lstat", rig.current), ("readlink", rig.current)]
                one_pass += [("lstat", rig.selected), ("lstat", rig.leaf)]
                self.assertEqual(rig.probes, one_pass * 2)
                self.assertEqual(len(rig.probes), inspections)
                self.assertEqual(rig.stat_count, 4)
                self.assertTrue(rig.continued)
                self.assertEqual(rig.tool_reads, [rig.paths.python, rig.paths.ruby])
                rig.session.run.assert_called_once()
                for hidden in (str(rig.root), rig.selected.name, "private-provider-error", "private-provider-host"):
                    self.assertNotIn(hidden, json.dumps(evidence))

        rig, other = self._provider_alias_pair_fixture()
        with rig.scope():
            evidence = rig.controller.tool_evidence(rig.paths, rig.session, "macos", deadline=20.0)
        self.assertEqual(evidence["protected_absent_optional_headers"], [
            {"runtime_role": "python313", "relative_components": ["Frameworks", framework, "PrivateHeaders"],
             "layout": "current-version", "state": "protected-absent-optional-header"}
            for framework in ("Tk.framework", "Tcl.framework")])
        self.assertEqual(len(rig.probes), 40)
        for entry in (rig.alias, other.alias):
            self.assertEqual(rig.counts["readlink", entry], 2)
        self.assertEqual(rig.stat_count, 6)
        self.assertTrue(rig.continued)
        rig.session.run.assert_called_once()
        for hidden in (str(rig.root), rig.selected.name, "private-provider-error", "private-provider-host"):
            self.assertNotIn(hidden, json.dumps(evidence))

    def test_optional_provider_header_alias_entry_and_existing_targets_keep_original_rejections(self):
        cases = ("linux", "unknown-platform", "ruby", "jdk", "unbound", "ambiguous", "other-path", "other-errno", "missing-ordinary")
        for case in cases:
            with self.subTest(entry=case):
                rig = self._provider_alias_fixture()
                if case in {"linux", "unknown-platform"}:
                    rig.platform = "linux" if case == "linux" else ""
                elif case in {"ruby", "jdk", "unbound", "ambiguous"}:
                    rig.roles = () if case == "unbound" else ((case, rig.root),) if case != "ambiguous" else rig.roles * 2
                elif case == "other-path":
                    rig.failed = rig.root / "Frameworks/Other.framework/PrivateHeaders"
                elif case == "other-errno":
                    rig.original = PermissionError(13, "private provider stat denied")
                else:
                    rig.changes["lstat", rig.alias, 1] = FileNotFoundError(2, "private vanished ordinary entry")
                with rig.scope(), self.assertRaises(OSError) as caught:
                    rig.run()
                self.assertIs(caught.exception, rig.original)
                self.assertEqual(len(rig.probes), 5 if case == "missing-ordinary" else 0)
                self.assertFalse(rig.continued)
                self.assertEqual(rig.original._mrk_provider_stat[2], 3)

        for case in ("protected", "subject-owner", "world-write", "subject-group-write"):
            with self.subTest(existing_target=case):
                rig = self._provider_alias_fixture()
                rig.existing = SimpleNamespace(st_uid=rig.session.uid if case == "subject-owner" else 501,
                    st_gid=rig.session.gid if case == "subject-group-write" else 20,
                    st_mode=stat.S_IFREG | (0o666 if case == "world-write" else 0o660 if case == "subject-group-write" else 0o644))
                with rig.scope():
                    if case == "protected":
                        self.assertEqual(rig.run(), [])
                    else:
                        with self.assertRaises(rig.controller.VerificationError) as caught:
                            rig.run()
                        self.assertEqual(caught.exception.code, "PROVIDER_RUNTIME_SUBJECT_WRITABLE")
                self.assertEqual(rig.probes, [])
                self.assertEqual(rig.continued, case == "protected")

        for framework in ("Tk.framework", "Tcl.framework"):
            with self.subTest(duplicate_after_coexistence=framework):
                rig, other = self._provider_alias_pair_fixture()
                rig.duplicate = rig.alias if framework == "Tk.framework" else other.alias
                with rig.scope(), self.assertRaises(FileNotFoundError) as caught:
                    rig.run()
                self.assertIs(caught.exception, rig.original if framework == "Tk.framework" else other.original)
                self.assertEqual(len(rig.probes), 40)  # Exactly one proof for each (role, alias).
                self.assertEqual(rig.counts["readlink", rig.duplicate], 2)
                self.assertFalse(rig.continued)

        class NoPathDerivation:
            def __truediv__(self, _part):
                raise AssertionError("invalid framework choice must precede path derivation")

        class NonPlainString(str):
            pass

        rig = self._provider_alias_fixture()
        for choice in ("Other.framework", "../Tk.framework", "Tk.framework/..", None, 1,
                       b"Tk.framework", ["Tcl.framework"], NonPlainString("Tk.framework")):
            with self.subTest(invalid_helper_choice=repr(choice)), rig.scope():
                self.assertIsNone(rig.controller.protected_optional_header_alias(NoPathDerivation(), rig.session,
                                  framework_name=choice, inspect=rig.forbidden))
        self.assertEqual(rig.probes, [])

    def test_optional_provider_header_alias_requires_protected_directories_and_raw_internal_links(self):
        rig = self._provider_alias_fixture()
        mutations = [(path, {"st_mode": stat.S_IFDIR | 0o777}) for path in rig.directories]
        mutations += [(rig.alias, {"st_uid": rig.session.uid}), (rig.current, {"st_uid": rig.session.uid}),
            (rig.alias, {"st_mode": stat.S_IFREG | 0o644}), (rig.current, {"st_mode": stat.S_IFDIR | 0o755}),
            (rig.selected, {"st_mode": stat.S_IFLNK | 0o777}),
            (rig.selected, {"st_uid": rig.session.uid}),
            (rig.selected, {"st_gid": rig.session.gid, "st_mode": stat.S_IFDIR | 0o770}),
            (rig.alias, {"st_size": 129})]
        for path, changes in mutations:
            with self.subTest(node=path.relative_to(rig.root).as_posix(), changes=changes):
                current = self._provider_alias_fixture()
                current.states[path] = SimpleNamespace(**{**vars(current.states[path]), **changes})
                with current.scope(), self.assertRaises(FileNotFoundError) as caught:
                    current.run()
                self.assertIs(caught.exception, current.original)
                self.assertFalse(current.continued)

        targets = ("/Versions/Current/PrivateHeaders", "Versions/../PrivateHeaders", "Versions/./PrivateHeaders",
            "Versions//Current/PrivateHeaders", "Versions/Current/./PrivateHeaders", "Versions/Current/PrivateHeaders/",
            "Versions/Current/PrivateHeaders\n", "Versions/" + "v" * 65 + "/PrivateHeaders", b"Versions/v/PrivateHeaders")
        current_targets = ("../v", "/v", "./v", "v//tail", "v/alias", "Current", ".", "..", "v\n", "v" * 65)
        for which, values in (("alias", targets), ("current", current_targets)):
            for raw in values:
                with self.subTest(link=which, raw=raw):
                    current = self._provider_alias_fixture()
                    current.links[getattr(current, which)] = raw
                    with current.scope(), self.assertRaises(FileNotFoundError) as caught:
                        current.run()
                    self.assertIs(caught.exception, current.original)
                    self.assertFalse(current.continued)

    def test_optional_provider_header_alias_rechecks_identity_values_and_final_absence(self):
        rig = self._provider_alias_fixture()
        cases = [("lstat", path, 2, {"st_ino": rig.states[path].st_ino + 1})
                 for path in (*rig.directories, rig.alias, rig.current)]
        cases += [("lstat", rig.alias, 2, {field: getattr(rig.states[rig.alias], field) + delta})
                  for field, delta in (("st_dev", 1), ("st_uid", 1), ("st_gid", 1), ("st_mode", -1),
                                       ("st_size", 1), ("st_mtime_ns", 1), ("st_ctime_ns", 1))]
        # Both spellings are individually valid, but changed values cannot be adopted.
        cases += [("readlink", rig.alias, 2, "Versions/" + rig.selected.name + "/PrivateHeaders"),
                  ("readlink", rig.current, 2, "different-version")]
        for kind, path, occurrence, change in cases:
            with self.subTest(observation=(kind, path.relative_to(rig.root).as_posix()), change=change):
                current = self._provider_alias_fixture()
                if kind == "readlink" and path == current.current:
                    other = current.selected.parent / "different-version"
                    # Both target observations remain otherwise identical and
                    # protected; raw Current value drift alone must veto adoption.
                    current.states[other] = SimpleNamespace(**vars(current.states[current.selected]))
                    current.absent.add(other / "PrivateHeaders")
                current.changes[kind, path, occurrence] = (SimpleNamespace(**{**vars(current.states[path]), **change})
                                                          if type(change) is dict else change)
                with current.scope(), self.assertRaises(FileNotFoundError) as caught:
                    current.run()
                self.assertIs(caught.exception, current.original)
                self.assertEqual(current.original._mrk_provider_stat[2], 3)
                self.assertFalse(current.continued)

        for occurrence, kind in ((1, stat.S_IFLNK), (1, stat.S_IFREG), (2, stat.S_IFDIR)):
            with self.subTest(absence_pass=occurrence, kind=kind):
                current = self._provider_alias_fixture()
                current.changes["lstat", current.leaf, occurrence] = SimpleNamespace(st_mode=kind | 0o755)
                with current.scope(), self.assertRaises(FileNotFoundError) as caught:
                    current.run()
                self.assertIs(caught.exception, current.original)
                self.assertFalse(current.continued)
                self.assertEqual(len(current.probes), 10 * occurrence)

    def test_optional_provider_header_alias_budget_deadline_and_errors_never_authorize_continuation(self):
        # Exercise the actual global bound with constant-size inert state, not a
        # smaller replacement limit or a mocked inspector that authorizes itself.
        for padding, probes, completed in ((99980, 16, True), (99981, 16, False), (99982, 15, False)):
            with self.subTest(inventory_padding=padding):
                rig = self._provider_alias_fixture("direct-version")
                rig.padding = padding
                with rig.scope():
                    if completed:
                        self.assertEqual(len(rig.run()), 1)
                    else:
                        with self.assertRaises(rig.controller.VerificationError) as caught:
                            rig.run()
                        self.assertEqual(caught.exception.code, "PROVIDER_RUNTIME_INVENTORY_BOUND")
                self.assertEqual(len(rig.probes), probes)
                self.assertEqual(rig.continued, completed)
                self.assertEqual(rig.original._mrk_provider_stat[2], padding + 3)

        for failure, attempts in (("budget", 31), ("first-second-proof-expiry", 17), ("final-second-proof-expiry", 32)):
            with self.subTest(shared_second_proof_failure=failure):
                rig, other = self._provider_alias_pair_fixture("direct-version")
                if failure == "budget":
                    rig.padding = 99964  # The second proof's final attempt would be entry100001.
                else:
                    rig.expire_after = attempts
                with rig.scope(), self.assertRaises(rig.controller.VerificationError) as caught:
                    rig.run()
                self.assertEqual(caught.exception.code, "PROVIDER_RUNTIME_INVENTORY_BOUND" if failure == "budget"
                                 else "AGGREGATE_DEADLINE")
                self.assertEqual(len(rig.probes), attempts)
                self.assertEqual(rig.counts["readlink", rig.alias], 2)  # The first proof genuinely completed.
                self.assertEqual(rig.original._mrk_provider_stat[2], rig.padding + 3)
                self.assertEqual(other.original._mrk_provider_stat[2], rig.padding + 21)
                self.assertFalse(rig.continued)

        cases = ("initial-expiry", "first-expiry", "final-expiry", "first-io", "final-io", "io-and-expiry", "cancel", "unexpected")
        for case in cases:
            with self.subTest(failure=case):
                rig = self._provider_alias_fixture()
                error = (KeyboardInterrupt("synthetic cancellation") if case == "cancel" else
                         RuntimeError("synthetic unexpected failure") if case == "unexpected" else OSError(5, "private proof I/O"))
                if case == "initial-expiry":
                    rig.clock = 20.0
                if case in {"first-expiry", "final-expiry", "io-and-expiry"}:
                    rig.expire_after = 1 if case == "first-expiry" else 20
                if case in {"first-io", "final-io", "io-and-expiry", "cancel", "unexpected"}:
                    rig.fail_at[1 if case == "first-io" else 20] = error
                with rig.scope(), self.assertRaises(BaseException) as caught:
                    rig.run()
                if "expiry" in case:
                    self.assertIsInstance(caught.exception, rig.controller.VerificationError)
                    self.assertEqual(caught.exception.code, "AGGREGATE_DEADLINE")
                else:
                    self.assertIs(caught.exception, rig.original if case in {"first-io", "final-io"} else error)
                self.assertEqual(len(rig.probes), 0 if case == "initial-expiry" else 1 if case in {"first-expiry", "first-io"} else 20)
                self.assertFalse(rig.continued)

        class SessionAlarm(RuntimeError):
            """Inert shape of the owner's latched alarm, not its native module."""

        for kind in (KeyboardInterrupt, SystemExit, RuntimeError, "deadline", "budget", SessionAlarm):
            with self.subTest(diagnostic_assignment=kind):
                rig = self._provider_alias_fixture()
                error = (rig.controller.VerificationError("AGGREGATE_DEADLINE" if kind == "deadline"
                                                         else "PROVIDER_RUNTIME_INVENTORY_BOUND") if kind in {"deadline", "budget"}
                         else kind("synthetic diagnostic after-effect"))

                class InterruptedDiagnostic(FileNotFoundError):
                    def __setattr__(self, name, value):
                        super().__setattr__(name, value)
                        if name == "_mrk_provider_stat":
                            if kind is SessionAlarm:
                                rig.session.failure = "original aggregate deadline expired"
                            raise error

                rig.original = InterruptedDiagnostic(2, "private initiating stat")
                with rig.scope(), self.assertRaises(BaseException) as caught:
                    rig.run()
                self.assertIs(caught.exception, rig.original if kind is RuntimeError else error)
                self.assertEqual(rig.probes, [])
                self.assertFalse(rig.continued)

    def test_provider_stat_failure_keeps_exact_error_single_operation_and_scoped_diagnostics(self):
        controller = controller_module()
        private = "private-diagnostic-fixture-not-for-publication"
        for platform, wanted_role in (("macos", "python313"), ("linux", "jdk")):
            for diagnostic_fault in (False, True):
                with self.subTest(platform=platform, diagnostic_fault=diagnostic_fault):
                    paths = fixture_paths(controller)
                    if platform == "macos":
                        paths = dataclasses.replace(paths, java_home=None)
                    roles = [("python", paths.python.parent.parent), ("ruby", paths.ruby.parent.parent)]
                    if paths.java_home is not None:
                        roles.append(("jdk", paths.java_home))
                    roles += [(role, pair[1]) for role, pair in zip(
                        ("python312", "python313", "python314"), paths.compatibility_runtimes)]
                    prefixes = tuple(prefix for _, prefix in roles)
                    index = next(i for i, (role, _) in enumerate(roles) if role == wanted_role)
                    failed = prefixes[index] / "missing-target"
                    original = FileNotFoundError(2, private, "/private/" + private)
                    observed = []

                    def walk(root, **kwargs):
                        self.assertIs(kwargs["followlinks"], False)
                        return iter([(str(root), [], ["missing-target"] if root == prefixes[index] else [])])

                    def stat_node(path, *args, **kwargs):
                        observed.append(path)
                        if path == failed:
                            raise original
                        return SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755)

                    session = SimpleNamespace(uid=60001, gid=60001, tool_prefixes=prefixes,
                                              run=Mock(side_effect=AssertionError("no tool launch after failed inventory")))
                    fault = (patch.object(Path, "relative_to", side_effect=RuntimeError("synthetic diagnostic failure"))
                             if diagnostic_fault else nullcontext())
                    with patch.object(controller.os, "walk", side_effect=walk), \
                            patch.object(Path, "stat", stat_node), \
                            patch.object(Path, "lstat", side_effect=AssertionError("no metadata retry")), \
                            patch.object(Path, "readlink", side_effect=AssertionError("no link reread")), \
                            patch.object(controller, "read_regular", side_effect=AssertionError("no later tool read")), \
                            patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 10.0)), fault:
                        try:
                            controller.tool_evidence(paths, session, platform, deadline=20.0)
                        except FileNotFoundError as caught:
                            self.assertIs(caught, original)
                            details = controller.error_details(caught)
                        else:
                            self.fail("missing provider target must still reject")
                    self.assertEqual(observed, [*prefixes[:index + 1], failed])
                    session.run.assert_not_called()
                    self.assertEqual(details["errno"], 2)
                    self.assertEqual(details["exception"], "FileNotFoundError")
                    self.assertEqual(details["controller_location"][0], "verify_ci.py")
                    if diagnostic_fault:
                        self.assertNotIn("provider_stat", details)
                    else:
                        self.assertEqual(details["provider_stat"], {
                            "operation": "provider-stat", "runtime_role": wanted_role,
                            "prefix_index": index, "node_index": index + 2,
                            "relative_components": ["missing-target"],
                        })
                    for hidden in (private, "/private/", str(prefixes[index]), "synthetic diagnostic failure"):
                        self.assertNotIn(hidden, json.dumps(details))

    def test_provider_diagnostics_omit_unsafe_components_and_untrusted_traceback_paths(self):
        controller = controller_module()
        original = FileNotFoundError(2, "private-message", "/private/not-for-reporting")
        frames = [SimpleNamespace(filename=controller.__file__, lineno=120),
                  SimpleNamespace(filename="/private/foreign/verify_ci.py", lineno=900)]
        unsafe = (("unsafe\ncomponent",), ("x" * 129,), tuple("part" for _ in range(33)),
                  tuple("x" * 128 for _ in range(9)), ("..",), ("/absolute",))
        for components in unsafe:
            with self.subTest(components_shape=(len(components), len(components[0]))):
                original._mrk_provider_stat = ("python314", 4, 27, components)
                with patch.object(controller.traceback, "extract_tb", return_value=frames):
                    details = controller.error_details(original)
                self.assertEqual(details["provider_stat"], {
                    "operation": "provider-stat", "runtime_role": "python314", "prefix_index": 4,
                    "node_index": 27, "relative_components_omitted": True,
                })
                self.assertEqual(details["controller_location"], ["verify_ci.py", 120])
                self.assertEqual(details["location"], ["verify_ci.py", 900])
                self.assertNotIn("/private/", json.dumps(details))
                self.assertNotIn("private-message", json.dumps(details))
        original._mrk_provider_stat = ("private-invalid-role", True, 27, ("safe",))
        with patch.object(controller.traceback, "extract_tb", return_value=frames[1:]):
            details = controller.error_details(original)
        self.assertNotIn("controller_location", details)
        self.assertNotIn("provider_stat", details)

    def test_failed_ruby_diagnostics_keep_only_source_known_ids_and_locations(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        step = controller.Step("ruby-native-capture", parser="minitest")
        known, assertion = controller.ruby_expected_ids(ROOT, step.id)[:2]
        private = "private-fixture-value-must-not-be-published"
        text = (f"1) Error:\n{known}:\nRuntimeError: {private}\n"
                f" /private/{private}/source/tests/workflow/test_native_upload_validation.rb:42:in method\n"
                f"2) Failure:\n{assertion} [/private/{private}/source/tests/workflow/test_native_upload_validation.rb:45]:\n"
                "UnknownSuite#test_private_value:\n"
                f" /private/{private}/private_fixture.rb:17\n"
                "13 runs, 100 assertions, 1 failures, 1 errors, 0 skips\n"
                'MRK_CHECK_RESULT={"details":{},"details":{}}\n'
                'MRK_CHECK_RESULT={"details":null}\n'
                'MRK_CHECK_RESULT={"details":{"error":NaN}}\n')
        captured = native_capture_fixture(ok=False, returncode=7, stdout=text.encode(),
                                          stderr=b"", duration=0.2, primary_error="command exited 7")
        details = controller.failure_details(captured, step, paths)
        self.assertEqual(details["returncode"], 7)
        self.assertEqual(details["failed_tests"], sorted([known, assertion]))
        self.assertEqual(details["ruby_locations"], [("tests/workflow/test_native_upload_validation.rb", 42),
                                                    ("tests/workflow/test_native_upload_validation.rb", 45)])
        self.assertEqual(details["minitest_observations"], [[13, 100, 1, 1, 0]])
        for hidden in (private, "UnknownSuite", "test_private_value", "private_fixture.rb", "/private/"):
            self.assertNotIn(hidden, json.dumps(details))
        # Malformed diagnostic text or unavailable diagnostic source cannot
        # replace the actual failed command's status with a parser exception.
        with patch.object(controller, "ruby_expected_ids", side_effect=controller.VerificationError("RUBY_STATIC_INVENTORY")):
            unavailable = controller.failure_details(captured, step, paths)
        self.assertEqual(unavailable["returncode"], 7)
        self.assertTrue(unavailable["ruby_diagnostics_unavailable"])
        self.assertNotIn("failed_tests", unavailable)
        with patch.object(controller, "strict_json", side_effect=RecursionError):
            self.assertEqual(controller.failure_details(captured)["returncode"], 7)

    def test_every_ruby_suite_requires_its_exact_class_and_method_completion_inventory(self):
        controller = controller_module()
        paths = fixture_paths(controller)
        fixture = (ROOT / "tests/workflow/upload_process_fixture.rb").read_text()

        def literal_words(source, prefix, suffix, word_pattern):
            # These four fixed copy catalogs and one rewrite list are literal
            # source contracts, not a Ruby evaluator or general-purpose parser.
            self.assertEqual(source.count(prefix), 1, prefix)
            body, delimiter, _tail = source.split(prefix)[1].partition(suffix)
            self.assertEqual(delimiter, suffix)
            words = tuple(body.split())
            self.assertTrue(words)
            self.assertEqual(len(words), len(set(words)))
            for word in words:
                self.assertRegex(word, word_pattern)
            return words

        catalogs = []
        for filename, name in (("test_native_upload_validation.rb", "PROOF_FILES"),
                               ("test_native_signal_observation.rb", "SOURCE_FILES")):
            catalogs.append(literal_words((ROOT / "tests/workflow" / filename).read_text(),
                                          f"\n  {name} = %w[", "].freeze\n", r"^[a-z0-9_/]+\.rb\Z"))
        for name in ("NativeOrderProbe", "NativeSignalProbe"):
            prefix = f"\n  class {name}\n"
            self.assertEqual(fixture.count(prefix), 1)
            body, delimiter, _tail = fixture.split(prefix)[1].partition("\n  end\n")
            self.assertEqual(delimiter, "\n  end\n")
            catalogs.append(literal_words(body, "\n    SOURCES = %w[", "].freeze\n", r"^[a-z0-9_/]+\.rb\Z"))
        for catalog in catalogs:
            self.assertEqual(catalog, catalogs[0])
            self.assertEqual(catalog[0], "tests/workflow/upload_process_fixture.rb")
            for filename in catalog:
                self.assertTrue((ROOT / filename).is_file(), filename)

        pending, dependencies = ["fastlane/native_upload_validation.rb"], {}
        while pending:
            filename = pending.pop()
            if filename in dependencies:
                continue
            self.assertIn(filename, catalogs[0], "copied native fixture is missing a required library")
            names = []
            for line in (ROOT / filename).read_text().splitlines():
                if "require_relative" in line:
                    # A changed/dynamic require shape must be reviewed rather
                    # than silently omitted from the finite dependency walk.
                    self.assertRegex(line, r'^\s*require_relative "[a-z_][a-z0-9_]*"\s*\Z')
                    names.append(line.split('"')[1])
            self.assertEqual(len(names), len(set(names)))
            dependencies[filename] = tuple(names)
            pending.extend(f"fastlane/{name}.rb" for name in names)
        adapter_class = "\n  class AdapterDriver < NativeSetupDriver\n"
        self.assertEqual(fixture.count(adapter_class), 1)
        adapter_source, delimiter, _tail = fixture.split(adapter_class)[1].partition("\n  end\n")
        self.assertEqual(delimiter, "\n  end\n")
        self.assertEqual(adapter_source.count("\n    def prepare_native\n"), 1)
        adapter_body, delimiter, _tail = adapter_source.split("\n    def prepare_native\n")[1].partition("\n    end\n")
        self.assertEqual(delimiter, "\n    end\n")
        rewrites = literal_words(adapter_body, "\n        changes = %w[", "].map do |name|\n", r"^[a-z_][a-z0-9_]*\Z")
        self.assertEqual(rewrites, dependencies["fastlane/native_upload_validation.rb"])

        suites = {
            "ruby-support": ("test_fastlane_support.rb", {"FastlaneReleaseSupportTest"}, 12),
            "ruby-metadata-image-catalog": ("test_metadata_image_catalog.rb", {"MetadataImageCatalogTest"}, 1),
            "ruby-store_document": ("test_store_document.rb", {"StoreDocumentPublicationTest"}, 13),
            "ruby-store_lane_lifetime": ("test_store_lane_lifetime.rb", {"StoreLaneLifetimeTest"}, 21),
            "ruby-store_lane_nested_validation": ("test_store_lane_nested_validation.rb", {"StoreLaneNestedValidationTest"}, 13),
            "ruby-store_lane_resources": ("test_store_lane_resources.rb", {"StoreLaneResourcesTest"}, 13),
            "ruby-store_lane_runtime": ("test_store_lane_runtime.rb", {"StoreLaneRuntimeTest"}, 12),
            "ruby-native-spawn": ("test_native_process_spawn.rb", {"NativeProcessSpawnTests"}, 52),
            "ruby-native-owner": ("test_native_upload_process.rb",
                                  {"NativeUploadProtocolTest", "NativeUploadTaskSlotTest", "NativeUploadRoleTest"}, 52),
            "ruby-native-capture": ("test_native_upload_validation.rb", {"NativeUploadValidationTest"}, 22),
            "ruby-native-signal-observation": ("test_native_signal_observation.rb", {"NativeSignalObservationTest"}, 1),
            "ruby-play_store": ("test_play_store.rb", {"PreservingSupplyUploaderTests"}, 44),
            "ruby-play_lanes": ("test_play_lanes.rb", {"PlayReleaseLanesTest", "BoundedPlayImageTest"}, 60),
            "ruby-apple_store": ("test_apple_store.rb", {"AppleOperationTransportTest", "AppleStoreContractTest"}, 7),
            "ruby-apple_lanes": ("test_apple_lanes.rb", {"AppleReleaseLanesTest"}, 40),
            "ruby-apple_production": ("test_apple_production.rb", {"AppleProductionTest", "AppleCreateRetryContractTest"}, 49),
            "ruby-apple_production_lane": ("test_apple_production_lane.rb", {"AppleProductionLaneTest"}, 2),
            "ruby-apple_asset_upload": ("test_apple_asset_upload.rb", {"AppleAssetUploadTest"}, 8),
            "ruby-ios_upload_validation": ("test_ios_upload_validation.rb", {"IosUploadValidationTest", "IosUploadOriginTest"}, 35),
            "ruby-android_upload_validation": ("test_android_upload_validation.rb", {"AndroidUploadValidationTest", "AndroidLocalUploadInputTest", "AndroidUploadOriginTest"}, 37),
            "ruby-local-store-intent": ("test_local_store_intent.rb", {"LocalStoreIntentContractTest"}, 14),
            "ruby-local-store-execution-runtime": ("test_local_store_execution_runtime.rb",
                                                    {"LocalStoreExecutionRuntimeTest"}, 21),
            "ruby-workflow-yaml": ("test_workflow_yaml.rb", {"WorkflowYamlStructureTest"}, 2),
            "ruby-packaged-capture-source": ("test_installed_ruby_capture.rb", {"PackagedRubyCaptureTest"}, 6),
            "ruby-packaged-capture-wheel": ("test_installed_ruby_capture.rb",
                                              {"PackagedRubyCaptureTest", "InstalledRubyCaptureMissingHelperTest"}, 8),
        }
        shared_literal = {
            "test_deadline_terminates_validator_without_authorizing_upload",
            "test_deadline_terminates_inherited_pipe_children_after_validator_parent_exits",
            "test_descendant_boundary_survives_delayed_start_and_late_parent_record",
            "test_unready_fixture_fails_distinctly_and_stops_before_any_late_pid_record",
            "test_fixture_detects_leader_only_cleanup_and_missing_deadline",
            "test_fixture_rejects_an_immediate_timeout_even_when_the_leader_is_killed",
            "test_slow_cleanup_cannot_supply_a_positive_deadline_wait",
            "test_driver_loss_during_startup_retains_unknown_native_custody",
            "test_driver_loss_with_inherited_pipes_retains_unknown_native_custody",
            "test_process_observation_rejects_errors_malformed_output_and_foreign_groups",
            "test_setup_primary_survives_cleanup_failure_and_real_queued_cancellation",
            "test_indeterminate_observations_never_prove_readiness_or_renew_native_death_budget",
            "test_process_ownership_unknown_creation_through_real_capture",
            "test_process_ownership_unknown_wait_through_real_capture",
            "test_process_ownership_echild_after_original_wait_through_real_capture",
            "test_process_ownership_unknown_creation_through_real_run",
            "test_process_ownership_unknown_wait_through_real_run",
            "test_process_ownership_echild_after_original_wait_through_real_run",
        }
        shared = (ROOT / "tests/workflow/upload_process_fixture.rb").read_text().split("  module Contracts\n")
        self.assertEqual(len(shared), 2)
        self.assertEqual({line.removeprefix("    def ").strip() for line in shared[1].splitlines()
                          if line.startswith("    def test_")}, shared_literal)
        shared_ids = shared_literal | {
            "test_process_ownership_" + family + "_through_both_real_fixture_callers"
            for family in ("async", "signals", "policies")
        }
        gates = {step.id: step for step in controller.catalog(paths, "linux", deadline=20.0)
                 if step.parser == "minitest"}
        self.assertEqual(set(gates), set(suites))
        for gate, (filename, expected_classes, count) in suites.items():
            with self.subTest(gate=gate):
                # Independent line-by-line source inventory, not the production
                # collector's regex/class-body splitting or its returned IDs.
                owner, classes, ids = None, set(), []
                for line in (ROOT / "tests/workflow" / filename).read_text().splitlines():
                    if line.startswith("class "):
                        owner = line.split()[1] if line.rstrip().endswith(" < Minitest::Test") else None
                        if owner is not None:
                            classes.add(owner)
                    elif line == "end":
                        owner = None
                    elif owner is not None and line.startswith("  def test_"):
                        name = line.removeprefix("  def ").strip()
                        self.assertRegex(name, r"^test_[A-Za-z0-9_]+$")
                        ids.append(owner + "#" + name)
                    elif owner is not None and line == "  include UploadProcessFixture::Contracts":
                        ids.extend(owner + "#" + name for name in shared_ids)
                if gate == "ruby-packaged-capture-source":
                    # Both classes inhabit the fixed file, but the literal source
                    # CLI selects only the common class; missing-helper mutations
                    # belong exclusively to the separately installed wheel gate.
                    self.assertEqual(classes, {"PackagedRubyCaptureTest", "InstalledRubyCaptureMissingHelperTest"})
                    classes = {owner for owner in classes if owner == "PackagedRubyCaptureTest"}
                    ids = [identifier for identifier in ids if identifier.partition("#")[0] in classes]
                expected = tuple(sorted(ids))
                self.assertEqual(classes, expected_classes)
                self.assertEqual(len(expected), count)
                self.assertEqual(len(set(expected)), count)
                self.assertEqual(controller.ruby_expected_ids(ROOT, gate), expected)
                self.assertEqual(gates[gate].expected_tests, count)

                def capture(completed):
                    text = "".join(identifier + " = 0.00 s = .\n" for identifier in completed)
                    text += f"\n{count} runs, {count * 3} assertions, 0 failures, 0 errors, 0 skips\n"
                    return SimpleNamespace(ok=True, returncode=0, waited=True, stdout_eof=True, stderr_eof=True,
                                           domain_finality=True, primary_error=None, cleanup_errors=(),
                                           stdout=text.encode("ascii"), stderr=b"", duration=0.01)

                parsed = controller.parse_capture(gates[gate], capture(reversed(expected)), paths, "linux", None)
                self.assertTrue(parsed.ok)
                self.assertEqual(sorted(parsed.details["completed"]), list(expected))
                wrong_method = expected[0].split("#")[0] + "#test_unknown_fixture_contract"
                wrong_class = "WrongFixtureSuite#" + expected[0].split("#")[1]
                mutations = [(wrong_method, *expected[1:]), (wrong_class, *expected[1:])]
                if gate == "ruby-packaged-capture-source":
                    mutations.append(("InstalledRubyCaptureMissingHelperTest#test_missing_installed_spawn_helper_refuses_fallback",
                                      *expected[1:]))
                if count > 1:
                    mutations.append((expected[1], *expected[1:]))  # Same count, duplicate ID.
                for mutated in mutations:
                    with self.assertRaisesRegex(controller.VerificationError, "MINITEST_COMPLETION_INVENTORY"):
                        controller.parse_capture(gates[gate], capture(mutated), paths, "linux", None)
        # Matrix activation is an explicit finite catalog, not inheritance from
        # the historical platform-only verifier and not an arbitrary-step CLI.
        for platform in ("linux", "macos"):
            matrix = controller.catalog(paths, platform, deadline=20.0, scope="signing-matrix")
            self.assertEqual(tuple(step.id for step in matrix), controller.required_gate_ids(platform, "signing-matrix"))
            self.assertEqual(sum(step.kind == "matrix" for step in matrix), 1)
            self.assertFalse({"bundler", "bundle-install", "python-full", "python-wheel", "native-profile-source"}
                             & {step.id for step in matrix})
            for scope in (None, True, "unknown", "SIGNING-MATRIX", ""):
                with self.subTest(platform=platform, scope=scope), self.assertRaisesRegex(
                        controller.VerificationError, "UNSUPPORTED_VERIFICATION_SCOPE"):
                    controller.catalog(paths, platform, deadline=20.0, scope=scope)

    def test_final_report_preserves_upstream_status_and_publishes_finality_before_finishing(self):
        controller = controller_module()
        summary, runner_temp = Path("/fixture/step_summary_contract"), Path("/fixture")
        for initially_ok in (True, False):
            with self.subTest(initially_ok=initially_ok):
                events, published = [], []
                report = report_fixture(initially_ok)
                original_rows = copy.deepcopy(report["rows"])
                session = session_fixture(events)

                def publish(path, value, *, runner_temp: Path, deadline):
                    self.assertEqual((path, runner_temp, deadline), (summary, Path("/fixture"), 20.0))
                    events.append(("publish", deadline))
                    published.append(copy.deepcopy(value))

                with patch.object(controller, "publish_summary", publish), \
                        patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 12.0)), redirect_stdout(io.StringIO()):
                    status = controller.finalize_report(report, session, summary=summary, runner_temp=runner_temp,
                                                        start=10.0, deadline=20.0)
                self.assertEqual(status, 0 if initially_ok else 1)
                self.assertIs(report["ok"], initially_ok)
                self.assertEqual(events, [("close", True), ("publish", 20.0), ("finish",)])
                self.assertEqual(report["rows"], original_rows)
                self.assertEqual(report["cleanup_errors"], [])
                self.assertTrue(published[0]["finality"])
                self.assertEqual(published[0]["persisted_capture_bytes"], 37)
                self.assertEqual(published[0]["seconds"], 2.0)
                self.assertIs(published[0]["ok"], initially_ok)
                if not initially_ok:
                    self.assertEqual(report["error"], "UPSTREAM_FIXTURE_FAILURE")
        for missing in ("session", "summary", "runner-temp"):
            with self.subTest(missing=missing):
                events = []
                report = report_fixture()
                session = None if missing == "session" else session_fixture(events)
                with patch.object(controller, "publish_summary") as publisher, \
                        patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 12.0)), redirect_stdout(io.StringIO()):
                    status = controller.finalize_report(report, session, summary=None if missing == "summary" else summary,
                                                        runner_temp=None if missing == "runner-temp" else runner_temp,
                                                        start=10.0, deadline=20.0)
                self.assertEqual(status, 1)
                self.assertFalse(report["ok"])
                publisher.assert_not_called()
                self.assertEqual(events, [] if session is None else [("close", True), ("finish",)])
                self.assertEqual(report["error"], "SUCCESS_WITHOUT_ORIGINAL_SESSION" if session is None
                                 else "NO_SAFE_SUMMARY_DESTINATION")

    def test_cleanup_publication_and_cancellation_failures_never_return_success_and_always_finish(self):
        controller = controller_module()
        cases = [(stage, exception) for stage in ("close", "publish", "finish")
                 for exception in (OSError, KeyboardInterrupt, SystemExit)]
        cases += [(stage, None) for stage in ("no-finality", "latched-failure", "cleanup-errors", "all-three")]
        for stage, exception in cases:
            for upstream_failed in (False, True):
                with self.subTest(stage=stage, exception=exception, upstream_failed=upstream_failed):
                    events, published = [], []
                    report = report_fixture(not upstream_failed)

                    def close_action(session):
                        if stage in {"close", "all-three"}:
                            raise (exception or OSError)("synthetic late close failure")
                        if stage == "no-finality":
                            session.domain_finality = False
                        if stage == "latched-failure":
                            session.failure = "EARLIER_SESSION_FAILURE"
                        if stage == "cleanup-errors":
                            session.cleanup_errors.append("SYNTHETIC_CLEANUP_FAILURE")

                    def finish_action(_session):
                        if stage in {"finish", "all-three"}:
                            raise (exception or OSError)("synthetic timer restoration failure")

                    def publish(_path, value, **kwargs):
                        events.append(("publish", kwargs["deadline"]))
                        published.append(copy.deepcopy(value))
                        if stage in {"publish", "all-three"}:
                            raise (exception or OSError)("synthetic publication failure")

                    session = session_fixture(events, close_action=close_action, finish_action=finish_action)
                    with patch.object(controller, "publish_summary", publish), \
                            patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 12.0)), redirect_stdout(io.StringIO()):
                        status = controller.finalize_report(report, session, summary=Path("/fixture/step_summary_contract"),
                                                            runner_temp=Path("/fixture"), start=10.0, deadline=20.0)
                    self.assertEqual(status, 1)
                    self.assertFalse(report["ok"])
                    self.assertEqual(events, [("close", True), ("publish", 20.0), ("finish",)])
                    self.assertEqual(report["persisted_capture_bytes"], 37)
                    if stage in {"close", "no-finality", "latched-failure", "cleanup-errors", "all-three"}:
                        self.assertFalse(published[0]["ok"])
                    if stage in {"close", "finish"}:
                        self.assertEqual(report["cleanup_errors"][0]["exception"], exception.__name__)
                    if stage == "all-three":
                        self.assertEqual(len(report["cleanup_errors"]), 2)
                    if upstream_failed:
                        self.assertEqual(report["error"], "UPSTREAM_FIXTURE_FAILURE")

    def test_original_deadline_covers_close_publication_finish_and_final_return(self):
        controller = controller_module()
        for phase in ("already-expired", "close", "publish", "finish", "final-return"):
            with self.subTest(phase=phase):
                events = []
                clock = SimpleNamespace(value=20.0 if phase == "already-expired" else 12.0)
                report = report_fixture()

                def now():
                    return 20.0 if phase == "final-return" and events and events[-1] == ("finish",) else clock.value

                def close_action(_session):
                    if phase == "close":
                        clock.value = 20.0

                def finish_action(_session):
                    if phase == "finish":
                        clock.value = 20.0

                def publish(_path, _report, **kwargs):
                    self.assertEqual(kwargs["deadline"], 20.0)
                    events.append(("publish", kwargs["deadline"]))
                    if phase == "publish":
                        clock.value = 20.0
                    # Deliberately return success-shaped output even at expiry:
                    # finalizer's own original-cutoff gate must still reject it.

                session = session_fixture(events, close_action=close_action, finish_action=finish_action)
                with patch.object(controller, "publish_summary", publish), \
                        patch.object(controller, "time", SimpleNamespace(monotonic=now)), redirect_stdout(io.StringIO()):
                    status = controller.finalize_report(report, session, summary=Path("/fixture/step_summary_contract"),
                                                        runner_temp=Path("/fixture"), start=10.0, deadline=20.0)
                self.assertEqual(status, 1)
                self.assertFalse(report["ok"])
                self.assertEqual(report["error"], "AGGREGATE_DEADLINE")
                self.assertEqual(events, [("close", True), ("publish", 20.0), ("finish",)])

    def test_public_summary_projection_is_lossless_bounded_and_refuses_conflicting_evidence(self):
        controller = controller_module()
        gates = ("python-full", "python-wheel", "native-profile-source", "native-profile-wheel")

        def gate_fixture(gate, healthy_count=3251):
            python = gate in gates[:2]
            names = ((*controller.PYTHON_SINGLETON_PARTITIONS, "healthy") if python else
                     ("authority", "ordinary", *controller.PYTHON_SINGLETON_PARTITIONS))
            partitions = []
            for name in names:
                count = healthy_count if name == "healthy" else 5 if name == "authority" else 180 if name == "ordinary" else 1
                ids = [f"workflow.synthetic_{name.replace('-', '_')}.PublicationContract{number // 12:03d}."
                       f"test_preserves_original_completion_and_lifecycle_evidence_{number:04d}" for number in range(count)]
                if name == "healthy":
                    ids[-1] = "zzz_synthetic_undotted_id"
                part = {"partition": name, "status": "PASS", "tests": count, "completed": ids,
                        "capture": {"synthetic": True, "returncode": 0, "waited": True, "stdout_eof": True,
                                    "stderr_eof": True, "domain_finality": True, "persisted": [73, 47], "seconds": 0.01}}
                if name == "healthy":
                    results = [{"id": identifier, "outcome": "skip" if number % 100 == 0 else "ok"}
                               for number, identifier in reversed(list(enumerate(ids)))]
                    if count > 24:
                        results.insert(24, results.pop(1))
                    part["summary"] = {"check": gate, "ok": True,
                        "tests": results,
                        "details": {"failure_callbacks": [], "storage_profile": {"synthetic": True},
                                    "source_provenance": {"synthetic": True, "digest": "a" * 64}}}
                else:
                    part["runtime"] = {"synthetic": True, "phase": gate, "version": [3, 11, 1]}
                partitions.append(part)
            completed = sorted(identifier for part in partitions for identifier in part["completed"])
            delegated = ["workflow.synthetic.Delegated.test_requires_separate_matrix"]
            return {"id": gate, "status": "PASS", "details": {
                "stage": "complete", "tests": len(completed), "completed": completed, "partitions": partitions,
                "package": {"synthetic": True, "phase": gate, "digest": "b" * 64},
                "source_obligation_count": len(completed) + len(delegated),
                "pending_delegation": {"methods": delegated, "requirements": {delegated[0]: ["G/" + delegated[0] + "/fixture"]}},
                "coverage": "partial-until-layered-matrix"}}

        clock = SimpleNamespace(value=12.0)
        with tempfile.TemporaryDirectory(prefix="mrk-ci-public-summary-") as temporary, \
                patch.object(controller, "time", SimpleNamespace(monotonic=lambda: clock.value)):
            root = Path(temporary).resolve()

            def publish(value, name):
                path = root / ("step_summary_" + name)
                path.write_bytes(b"")
                output = io.StringIO()
                with redirect_stdout(output):
                    controller.publish_summary(path, value, runner_temp=root, deadline=20.0)
                self.assertTrue(output.getvalue().startswith("MRK_CI_RESULT="))
                self.assertEqual(output.getvalue().count("\n"), 1)
                encoded = output.getvalue().removeprefix("MRK_CI_RESULT=").removesuffix("\n").encode("ascii")
                self.assertEqual(path.read_bytes(), b"## Mobile Release Kit isolated verification\n\n```json\n" + encoded + b"\n```\n")
                public = json.loads(encoded)
                self.assertEqual(encoded, json.dumps(public, sort_keys=True, ensure_ascii=True,
                                                     allow_nan=False, separators=(",", ":")).encode("ascii"))
                self.assertLessEqual(len(encoded), 768 * 1024)
                return public

            def reject(value, name, code="PUBLIC_SUMMARY_PROJECTION"):
                original = copy.deepcopy(value)
                path = root / ("step_summary_" + name)
                path.write_bytes(b"")
                opened = Mock(side_effect=AssertionError("refused publication must not open output"))
                facade = SimpleNamespace(open=opened, O_WRONLY=os.O_WRONLY, O_APPEND=os.O_APPEND,
                                         O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK)
                output = io.StringIO()
                with patch.object(controller, "os", facade), redirect_stdout(output), \
                        self.assertRaisesRegex(controller.VerificationError, code):
                    controller.publish_summary(path, value, runner_temp=root, deadline=20.0)
                opened.assert_not_called()
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(path.read_bytes(), b"")
                self.assertEqual(value, original)

            report = report_fixture()
            report.update(finality=True, persisted_capture_bytes=480, seconds=0.25)
            report["rows"].extend(gate_fixture(gate, healthy_count=741 if gate == "python-wheel" else 3251)
                                  for gate in gates)
            original = copy.deepcopy(report)
            # Approximate the current full and wheel inventories without using
            # a copied report or claiming any executions.
            for row, minimum in zip(report["rows"][1:3], (400, 90)):
                self.assertGreater(len(json.dumps(row["details"]["partitions"][-1]["summary"])), minimum * 1024)
            for separators in ((", ", ": "), (",", ":")):
                self.assertGreater(len(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False,
                                                  separators=separators).encode("ascii")), 768 * 1024)
            public = publish(report, "large")
            self.assertEqual(public["schema"], 3)
            reconstructed = copy.deepcopy(public)
            reconstructed["schema"] = 1
            for row in reconstructed["rows"][1:]:
                details = row["details"]
                self.assertEqual(details.pop("completed_from"), "partitions")
                joined = []
                for part in details["partitions"]:
                    if part["partition"] == "healthy":
                        self.assertNotIn("completed", part)
                        self.assertEqual(part.pop("completed_from"), "summary.test_groups")
                        summary = part["summary"]
                        ids = [prefix + suffix for prefix, suffixes in summary.pop("test_groups")
                               for suffix in suffixes]
                        skipped = set(summary.pop("skipped"))
                        summary["tests"] = [{"id": identifier, "outcome": "skip" if index in skipped else "ok"}
                                            for index, identifier in enumerate(ids)]
                        part["completed"] = sorted(ids)
                    else:
                        self.assertNotIn("completed_from", part)
                    self.assertEqual(part["tests"], len(part["completed"]))
                    joined.extend(part["completed"])
                self.assertNotIn("completed", details)
                details["completed"] = sorted(joined)
                self.assertEqual(len(joined), len(set(joined)))
                self.assertEqual(details["tests"], len(joined))
                self.assertTrue(set(joined).isdisjoint(details["pending_delegation"]["methods"]))
            self.assertEqual(reconstructed, original)  # IDs, outcomes, captures and every other field.
            self.assertEqual(report, original)

            failed = report_fixture(False)
            failed.update(finality=False, cleanup_errors=[{"synthetic": True, "error": "FIXTURE_CLEANUP_FAILURE"}])
            failed["rows"] = [
                {"id": "python-full", "status": "FAIL", "error": "FIXTURE_FAILURE", "details": {
                    "stage": "healthy", "failure": {"error": "FIXTURE_FAILURE", "diagnostic": "retain me"},
                    "partitions": [{"partition": "completed-before-failure", "status": "PASS", "tests": 1,
                                    "completed": ["workflow.synthetic.test_finished"], "capture": {"synthetic": True}},
                                   {"partition": "healthy", "status": "FAIL", "python_progress": {"synthetic": True},
                                    "capture": {"stdout_bytes": 17, "stderr_bytes": 23}}]}},
                {"id": "native-profile-source", "status": "UNEXECUTED"},
                {"id": "python-wheel", "status": "RUNNING", "details": {"stage": "inventory"}},
                {"id": "fixture-unrelated", "status": "PASS", "details": {
                    "stage": "complete", "tests": 1, "completed": ["unrelated"], "capture": {"synthetic": True}}}]
            failed_original = copy.deepcopy(failed)
            self.assertEqual(publish(failed, "failed"), dict(failed_original, schema=3))
            self.assertEqual(failed, failed_original)

            small = report_fixture()
            small["rows"] = [gate_fixture("python-full", healthy_count=2)]
            detail_path = ("rows", 0, "details")
            healthy_path = (*detail_path, "partitions", -1)
            healthy = small["rows"][0]["details"]["partitions"][-1]
            completion = small["rows"][0]["details"]["completed"]
            mutations = (
                ("summary_duplicate", (*healthy_path, "summary", "tests", 1, "id"), healthy["summary"]["tests"][0]["id"]),
                ("summary_id_type", (*healthy_path, "summary", "tests", 0, "id"), 7),
                ("summary_outcome", (*healthy_path, "summary", "tests", 0, "outcome"), True),
                ("summary_list_type", (*healthy_path, "summary", "tests"), tuple(healthy["summary"]["tests"])),
                ("summary_pass_type", (*healthy_path, "summary", "ok"), 1),
                ("healthy_count", (*healthy_path, "tests"), 3),
                ("partition_count_type", (*detail_path, "partitions", 0, "tests"), True),
                ("healthy_ids", (*healthy_path, "completed"), ["synthetic.a", "synthetic.b"]),
                ("healthy_reference", (*healthy_path, "completed_from"), "summary.test_groups"),
                ("gate_reference", (*detail_path, "completed_from"), "partitions"),
                ("gate_duplicate", (*detail_path, "completed"), [completion[0], *completion[:-1]]),
                ("gate_union", (*detail_path, "completed"), [*completion[:-1], "zzz.synthetic.other"]),
                ("gate_count", (*detail_path, "tests"), len(completion) + 1),
                ("partition_state", (*detail_path, "partitions", 0, "status"), "UNEXECUTED"),
                ("partition_inventory", (*detail_path, "partitions", 0, "partition"), "unknown"),
                ("gate_state", (*detail_path, "stage"), "union"),
                ("already_projected", ("schema",), 2),
                ("already_compacted", ("schema",), 3),
                ("duplicate_gate", ("rows",), [small["rows"][0], small["rows"][0]]),
            )
            for name, keys, value in mutations:
                with self.subTest(inconsistent_evidence=name):
                    mutated = copy.deepcopy(small)
                    target = mutated
                    for key in keys[:-1]:
                        target = target[key]
                    target[keys[-1]] = value
                    reject(mutated, name)
            native_overlap = report_fixture()
            native_overlap["rows"] = [gate_fixture("native-profile-source")]
            details = native_overlap["rows"][0]["details"]
            details["partitions"][1]["completed"][0] = details["partitions"][0]["completed"][0]
            details["partitions"][1]["completed"].sort()
            # Even a self-consistent gate count/set must not hide two partitions
            # claiming the same original method as separately completed.
            details["completed"] = sorted({identifier for part in details["partitions"] for identifier in part["completed"]})
            details["tests"] = len(details["completed"])
            reject(native_overlap, "native_overlap")
            oversized = report_fixture(False)
            oversized["diagnostic"] = "x" * (768 * 1024)
            reject(oversized, "nonredundant_bound", "PUBLIC_SUMMARY_BOUND")

            def late_encoding(*args, **kwargs):
                encoded = json.dumps(*args, **kwargs)
                clock.value = 20.0
                return encoded

            with patch.object(controller, "json", SimpleNamespace(dumps=late_encoding)):
                reject(report_fixture(), "encoding_deadline", "AGGREGATE_DEADLINE")

    def test_summary_write_sync_close_and_print_aftereffects_are_bounded_by_original_deadline(self):
        controller = controller_module()
        with tempfile.TemporaryDirectory(prefix="mrk-ci-summary-") as temporary:
            root = Path(temporary).resolve()
            for phase in ("none", "write", "fsync", "descriptor-close", "print"):
                with self.subTest(late_aftereffect=phase):
                    summary = root / ("step_summary_" + phase)
                    summary.write_bytes(b"")
                    report, events, emitted, descriptors = report_fixture(), [], [], []
                    clock = SimpleNamespace(value=12.0)

                    def after_effect(name):
                        events.append((name,))
                        if phase == name:
                            clock.value = 20.0

                    def opened(path, flags):
                        self.assertEqual(path, summary)
                        self.assertEqual(flags, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
                        descriptor = os.open(path, flags)
                        descriptors.append(descriptor)
                        return descriptor

                    def write(descriptor, value):
                        self.assertEqual(descriptors, [descriptor])
                        count = os.write(descriptor, value)
                        after_effect("write")
                        return count

                    def sync(descriptor):
                        self.assertEqual(descriptors, [descriptor])
                        os.fsync(descriptor)
                        after_effect("fsync")

                    def close(descriptor):
                        self.assertEqual(descriptors, [descriptor])
                        os.close(descriptor)
                        after_effect("descriptor-close")

                    def printed(text, *, flush):
                        self.assertIs(flush, True)
                        emitted.append(text)
                        if text.startswith("MRK_CI_RESULT="):
                            after_effect("print")

                    facade = SimpleNamespace(open=opened, fstat=os.fstat, write=write, fsync=sync, close=close,
                                             O_WRONLY=os.O_WRONLY, O_APPEND=os.O_APPEND,
                                             O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK)
                    session = session_fixture(events)
                    with patch.object(controller, "os", facade), patch.object(controller, "print", printed, create=True), \
                            patch.object(controller, "time", SimpleNamespace(monotonic=lambda: clock.value)):
                        status = controller.finalize_report(report, session, summary=summary, runner_temp=root,
                                                            start=10.0, deadline=20.0)
                    self.assertEqual(status, 0 if phase == "none" else 1)
                    self.assertIs(report["ok"], phase == "none")
                    self.assertEqual(events[0], ("close", True))
                    self.assertEqual(events[-1], ("finish",))
                    self.assertEqual(events.count(("descriptor-close",)), 1)
                    self.assertEqual(len(descriptors), 1)
                    self.assertTrue(summary.read_bytes().startswith(b"## Mobile Release Kit isolated verification\n"))
                    self.assertEqual(any(line.startswith("MRK_CI_RESULT=") for line in emitted), phase in {"none", "print"})
                    if phase != "none":
                        self.assertEqual(report["error"], "AGGREGATE_DEADLINE")


class SigningMatrixControllerTests(unittest.TestCase):
    def test_admits_the_current_source_diagnostic_roster_and_refuses_overflow(self):
        import time
        controller = controller_module()
        contract = controller._module(ROOT / "tests/workflow", "local_signing_matrix_contract")
        deadline = time.monotonic() + 15.0
        package = contract.package_manifest(ROOT / "src/mobile_release", deadline=deadline)
        definitions = contract.definitions_manifest(ROOT, deadline=deadline)
        files = tuple(sorted({name for name in definitions if name.endswith(".py")}
                             | {"src/mobile_release/" + name for name in package if name.endswith(".py")}))
        scope = controller.SigningMatrixDiagnostic("source", "macos-26", 0, ("1" * 64,), (), files, ())
        self.assertTrue(controller._signing_matrix_diagnostic_scope(scope))
        oversized = tuple(f"tests/inert_{index}.py" for index in range(1025))
        self.assertFalse(controller._signing_matrix_diagnostic_scope(dataclasses.replace(scope, files=oversized)))

    """Original-capture doubles and tiny private DATA; no Session or native tool."""

    def rig(self):
        from . import local_signing_matrix_contract as contract
        controller = controller_module()
        paths = fixture_paths(controller)
        rig = SimpleNamespace(controller=controller, paths=paths, clock=10.0, events=[], captures=[],
                              changes={}, catalog_changes={}, capture_changes={}, publish_advance=0.0, inspect_advance=0.0,
                              idle_error=False, actual_error=False)
        rig.selection = controller.MatrixSelection("example/mobile-release-kit", "1" * 40, "1234", 1,
            "test-signing-matrix", "ubuntu-24.04", 0, Path("/fixture/signing-matrix-proof/proof.json"))
        rig.scope = contract.scope_from_metadata(rig.selection.metadata(), rig.selection.operating_system, producer=True)
        catalog = contract.layered_catalog()
        rig.definition = catalog.definition(rig.selection.operating_system)
        rig.catalog_sha = contract.digest(rig.definition)
        rig.expected = list(catalog.expected_ids(rig.selection.operating_system))
        rig.selected = list(catalog.shard_ids(rig.selection.operating_system, rig.selection.shard))
        rig.coverage = catalog.coverage(rig.selection.operating_system, rig.selected)
        rig.contract = SimpleNamespace(**vars(contract))
        rig.contract.package_manifest = lambda *_args, **_kwargs: {"package": "bound"}
        rig.contract.definitions_manifest = lambda *_args, **_kwargs: {"definitions": "bound"}
        rig.package_sha = contract.digest({"package": "bound"})
        rig.definitions_sha = contract.digest({"definitions": "bound"})
        rig.step = controller.Step("local-signing-matrix", kind="matrix", seconds=2500)

        def run(argv, **options):
            phase = argv[argv.index("--phase") + 1]
            rig.events.append(("run", phase, tuple(argv), options))
            package = paths.work / ("source-build/src/mobile_release" if phase == "source" else
                                     "wheel-venv/lib/python3.11/site-packages/mobile_release")
            value = {"schema": 2, "phase": phase, "shard": 0, "scope": rig.scope,
                     "status": "phase-finished", "productionRoot": str(package)}
            capture = native_capture_fixture(stdout=b"MRK_MATRIX_PHASE=" + contract.canonical(value) + b"\n",
                                             **rig.capture_changes.get(phase, {}))
            rig.captures.append(capture)
            rig.clock += 1.0
            return capture

        def idle(*, deadline):
            rig.events.append(("idle", deadline))
            if rig.idle_error and rig.captures:
                raise OSError("original domain idle unavailable")

        def inspect(source, package, *, deadline):
            rig.events.append(("inspect", package, deadline))
            rig.clock += rig.inspect_advance
            return {"immutable": True}

        def read(path, *, deadline, maximum):
            rig.events.append(("read", path.name, deadline))
            if path.name == "results.jsonl.gz":
                return b"inert compressed-input double"
            phase = path.parent.name
            if path.name == "catalog.json":
                return contract.canonical({**rig.definition, **rig.catalog_changes.get(phase, {})})
            value = {"schemaVersion": 2, "shard": 0, "scope": rig.scope,
                     "expectedCaseIds": rig.expected, "executedCaseIds": rig.selected,
                     "catalogSha256": rig.catalog_sha, "packageSha256": rig.package_sha,
                     "definitionsSha256": rig.definitions_sha, "coverage": rig.coverage, "elapsed": 1.0,
                     "productionRoot": str(paths.work / ("source-build/src/mobile_release" if phase == "source" else
                                                          "wheel-venv/lib/python3.11/site-packages/mobile_release")),
                     "allExactChildrenReapedAndGroupsAbsent": True, "allCasePathsRemoved": True}
            return contract.canonical({**value, **rig.changes.get(phase, {})})

        def actual(_data, expected, *, operating_system, deadline):
            rig.events.append(("actual", tuple(expected), deadline, operating_system))
            if rig.actual_error:
                raise ValueError("actual reached cut differs")
            return contract.digest("actual cut bytes")

        def finalized(path, session, *, deadline):
            rig.events.append(("finalized", path, deadline))
            return {"files": 3, "bytes": 17, "original_finality_before_read": True}

        def publish(selection, proof, selected_contract, session, *, deadline):
            rig.events.append(("publish", deadline, proof))
            rig.clock += rig.publish_advance
            return {"private_raw_outputs_published": False}

        rig.contract.validate_actual_results = actual
        rig.session = SimpleNamespace(run=run, ensure_idle=idle, persisted_bytes=0, uid=1234)
        rig.checks = SimpleNamespace(inspect_native_package=inspect)

        @contextmanager
        def scope():
            with patch.multiple(controller, time=SimpleNamespace(monotonic=lambda: rig.clock),
                                _module=Mock(return_value=rig.contract), check_capacity=Mock(), read_regular=read,
                                finalized_matrix_outputs=finalized, publish_matrix_proof=publish), \
                    patch.object(contract, "time", SimpleNamespace(monotonic=lambda: rig.clock)):
                yield
        rig.scope_context = scope
        return rig

    def execute(self, rig):
        with rig.scope_context():
            return rig.controller.perform_matrix_gate(rig.step, rig.paths, rig.session, rig.checks,
                                                       "linux", rig.selection, deadline=3000.0)

    def progress(self, rig, *, events=1, phase="source"):
        """Canonical public DATA, not an original capture or a result receipt."""
        return b"".join(b"MRK_SIGNING_MATRIX_PROGRESS=" + rig.contract.canonical({
            "schema": 1, "phase": phase, "caseId": rig.selected[index // 2], "ordinal": index // 2 + 1,
            "event": ("helper-start", "helper-returned")[index % 2], "elapsedMs": index}) + b"\n"
            for index in range(events))

    def test_optional_progress_preserves_all_original_proofs_and_rejects_unknown_success_stderr(self):
        for mode in ("prefix", "complete", "unknown-stderr", "failure-marker", "missing-cleanup", "missing-original-wait"):
            with self.subTest(mode=mode):
                rig = self.rig()
                rig.capture_changes["source"] = {"stderr": self.progress(
                    rig, events=2 * len(rig.selected) if mode == "complete" else 1)}
                if mode == "unknown-stderr":
                    rig.capture_changes["source"]["stderr"] += b"PRIVATE unrecognized stderr\n"
                if mode == "failure-marker":
                    rig.capture_changes["source"]["stderr"] += b"MRK_SIGNING_MATRIX_FAILURE={}\n"
                if mode == "missing-cleanup":
                    rig.changes["source"] = {"allCasePathsRemoved": False}
                if mode == "missing-original-wait":
                    rig.capture_changes["source"].update(waited=False, domain_finality=False)
                result = self.execute(rig)
                self.assertEqual(result.ok, mode in {"prefix", "complete"})
                self.assertEqual(len(rig.captures), 2 if result.ok else 1)
                if result.ok:
                    count = 2 * len(rig.selected) if mode == "complete" else 1
                    self.assertEqual(result.details["phases"][0]["matrix_progress"]["eventCount"], count)
                    self.assertEqual(len([event for event in rig.events if event[0] == "actual"]), 2)
                    self.assertTrue(any(event[0] == "publish" for event in rig.events))
                else:
                    self.assertFalse(any(event[0] == "publish" for event in rig.events))
                    if mode != "missing-cleanup":
                        self.assertFalse(any(event[0] in {"read", "finalized", "actual"} for event in rig.events))
                self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_only_failed_original_matrix_bytes_use_the_prebound_pair_after_phase_expiry(self):
        for mode in ("phase-expired", "pair-expired", "parser-error", "positive-expired"):
            with self.subTest(mode=mode):
                rig = self.rig()
                rig.capture_changes["source"] = {"stderr": self.progress(rig)}
                if mode != "positive-expired":
                    rig.capture_changes["source"].update(ok=False, returncode=None, waited=False, stdout_eof=False,
                        stderr_eof=False, domain_finality=False, timed_out=True, primary_error="command deadline expired")
                original_run, original_idle = rig.session.run, rig.session.ensure_idle

                def run(*args, **kwargs):
                    value = original_run(*args, **kwargs)
                    rig.clock = 2510.0 if mode == "pair-expired" else 1211.0
                    return value

                def idle(*, deadline):
                    original_idle(deadline=deadline)
                    rig.controller.check_clock(deadline)

                rig.session.run, rig.session.ensure_idle = run, idle
                parser = (patch.object(rig.controller, "signing_matrix_progress", side_effect=RuntimeError("PRIVATE parser"))
                          if mode == "parser-error" else nullcontext())
                with parser:
                    result = self.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "AGGREGATE_DEADLINE" if mode == "positive-expired" else "COMMAND_EXIT_OR_FINALITY")
                self.assertEqual(len(rig.captures), 1)
                row = result.details["phases"][0]
                self.assertEqual("matrix_progress" in row, mode == "phase-expired")
                self.assertEqual("matrix_progress_error" in row, mode in {"pair-expired", "parser-error"})
                if mode != "positive-expired":
                    self.assertIsNone(row["capture"]["returncode"])
                    for name in ("waited", "stdout_eof", "stderr_eof", "domain_finality"):
                        self.assertIs(row["capture"][name], False)
                    self.assertIn("idle_error", row)
                run_index = next(index for index, event in enumerate(rig.events) if event[0] == "run")
                options = rig.events[run_index][3]
                self.assertEqual((options["seconds"], options["absolute_deadline"]), (1200, 1210.0))
                self.assertEqual([event for event in rig.events[run_index + 1:] if event[0] == "idle"], [("idle", 1210.0)])
                self.assertFalse(any(event[0] in {"read", "inspect", "actual", "finalized", "publish"}
                                     for event in rig.events[run_index + 1:]))
                self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_matrix_pair_admission_is_finite_specific_and_diagnostics_preserve_the_identical_primary(self):
        rig = self.rig()
        controller = rig.controller
        diagnostic = controller.SigningMatrixDiagnostic("source", "ubuntu-24.04", 0, tuple(rig.selected), (), ())
        argv = controller.matrix_phase_argv(rig.paths, rig.selection, "source", deadline=20.0)
        with rig.scope_context():
            for pair in (None, True, float("nan"), float("inf"), 19.0, 2511.0):
                with self.subTest(pair=pair), self.assertRaisesRegex(controller.VerificationError,
                                                                    "SIGNING_MATRIX_DIAGNOSTIC_DEADLINE"):
                    controller.original_native_capture(rig.session, argv, rig.paths, [], "source",
                        deadline=20.0, seconds=1200, env={}, signing_matrix_diagnostic=diagnostic,
                        signing_matrix_pair_deadline=pair)
            with self.assertRaisesRegex(controller.VerificationError, "SIGNING_MATRIX_DIAGNOSTIC_SCOPE"):
                controller.original_native_capture(rig.session, argv, rig.paths, [], "source",
                    deadline=20.0, seconds=1200, env={}, signing_matrix_pair_deadline=30.0)
            self.assertEqual(rig.events, [])
            original = ValueError("PRIVATE original failure")
            rows = []
            with patch.object(controller, "require_original_finality", side_effect=original), \
                    patch.object(controller, "signing_matrix_failure", side_effect=RuntimeError("PRIVATE diagnostic")) as failure, \
                    patch.object(controller, "signing_matrix_progress", side_effect=RuntimeError("PRIVATE progress")) as progress, \
                    self.assertRaises(ValueError) as caught:
                controller.original_native_capture(rig.session, argv, rig.paths, rows, "source",
                    deadline=20.0, seconds=1200, env={}, signing_matrix_diagnostic=diagnostic,
                    signing_matrix_pair_deadline=30.0)
            self.assertIs(caught.exception, original)
            self.assertEqual(failure.call_args.kwargs, {"deadline": 30.0})
            self.assertEqual(progress.call_args.kwargs, {"deadline": 30.0, "failed_capture": True})
            self.assertEqual(rows[0]["status"], "FAIL")
            self.assertNotIn("PRIVATE", json.dumps(rows))

    def test_two_original_ordinary_captures_share_fixed_cutoffs_and_publish_after_finality(self):
        rig = self.rig()
        result = self.execute(rig)
        self.assertTrue(result.ok, result.details)
        self.assertEqual(len(rig.captures), 2)
        self.assertIsNot(rig.captures[0], rig.captures[1])
        runs = [event for event in rig.events if event[0] == "run"]
        self.assertEqual([event[1] for event in runs], ["source", "wheel"])
        self.assertEqual([event[3]["absolute_deadline"] for event in runs], [1210.0, 1211.0])
        for _, phase, argv, options in runs:
            self.assertEqual(options["profile"], "ordinary")
            self.assertIs(options["dispose_retained_domain"], False)
            self.assertEqual(options["seconds"], 1200)
            self.assertIn("-I", argv)
            self.assertIn("-S", argv)
            self.assertIn("-B", argv)
            self.assertEqual(argv[argv.index("--phase") + 1], phase)
            self.assertEqual(argv[argv.index("--repository") + 1], rig.selection.repository)
            self.assertFalse(any(key.startswith("GITHUB_") for key in options["env"]))
        publication = next(index for index, event in enumerate(rig.events) if event[0] == "publish")
        self.assertEqual(rig.events[publication - 1], ("idle", 2510.0))
        self.assertEqual(rig.events[publication][1], 2510.0)
        proof = rig.events[publication][2]
        self.assertEqual(proof["schemaVersion"], 2)
        self.assertEqual(proof["catalogSha256"], rig.catalog_sha)
        self.assertEqual(proof["expectedCaseIds"], rig.expected)
        self.assertTrue(all(event[1] == tuple(rig.selected) and event[3] == rig.selection.operating_system
                            for event in rig.events if event[0] == "actual"))
        first_read = next(index for index, event in enumerate(rig.events) if event[0] == "read")
        self.assertEqual(rig.events[first_read - 2], ("idle", 1210.0))
        self.assertTrue(result.details["proof"]["private_raw_outputs_published"] is False)

    def test_original_failure_or_unknown_cannot_read_outputs_or_dispatch_wheel(self):
        for change in ({"domain_finality": False}, {"waited": False}, {"stdout_eof": False}, {"timed_out": True},
                       {"cancelled": True}, {"cleanup_errors": ("inert close unknown",)}, {"returncode": 73}):
            with self.subTest(change=change):
                rig = self.rig()
                rig.capture_changes["source"] = change
                result = self.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(len(rig.captures), 1)
                self.assertFalse(any(event[0] in {"read", "finalized", "publish"} for event in rig.events))
        rig = self.rig()
        rig.idle_error = True
        self.assertFalse(self.execute(rig).ok)
        self.assertEqual(len(rig.captures), 1)
        self.assertFalse(any(event[0] in {"read", "publish"} for event in rig.events))

    def test_source_proof_contradiction_or_actual_cut_mismatch_stops_before_wheel(self):
        for changes in ({"packageSha256": "f" * 64}, {"definitionsSha256": "f" * 64},
                        {"allCasePathsRemoved": False}, {"allExactChildrenReapedAndGroupsAbsent": False},
                        {"executedCaseIds": []}, {"shard": True}, {"extra": True},
                        {"schemaVersion": 1}, {"schemaVersion": 2.0}, {"catalogSha256": "f" * 64},
                        {"coverage": {}}, {"expectedCaseIds": []}, {"elapsed": True}, {"elapsed": -1},
                        {"elapsed": 1201}, {"scope": "legacy-partial"}):
            with self.subTest(changes=changes):
                rig = self.rig()
                rig.changes["source"] = changes
                self.assertFalse(self.execute(rig).ok)
                self.assertEqual(len(rig.captures), 1)
                self.assertFalse(any(event[0] == "publish" for event in rig.events))
        rig = self.rig()
        rig.actual_error = True
        self.assertFalse(self.execute(rig).ok)
        self.assertEqual(len(rig.captures), 1)
        for phase in ("source", "wheel"):
            with self.subTest(catalog_phase=phase):
                rig = self.rig()
                rig.catalog_changes[phase] = {"assignment": list(reversed(rig.definition["assignment"]))}
                result = self.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "MATRIX_SOURCE_CATALOG_CHANGED")
                self.assertEqual(len(rig.captures), 1 if phase == "source" else 2)
                self.assertFalse(any(event[0] == "publish" for event in rig.events))
        for attempt in (True, 1.0):
            rig = self.rig()
            rig.changes["source"] = {"scope": {**rig.scope, "attempt": attempt}}
            self.assertEqual(self.execute(rig).error, "MATRIX_PHASE_RESULT_BINDING")

    def test_finalized_output_requires_exact_private_original_files_and_accounts_all_bytes(self):
        controller = controller_module()
        for change in (None, "extra", "missing", "file-mode", "directory-mode", "link", "hardlink", "owner"):
            with self.subTest(change=change), tempfile.TemporaryDirectory(prefix="mrk-matrix-output-inert-") as temporary:
                root = Path(temporary)
                root.chmod(0o700)
                for name in controller.MATRIX_PHASE_FILES:
                    (root / name).write_bytes(b"synthetic")
                    (root / name).chmod(0o600)
                selected = root / "catalog.json"
                if change == "extra": (root / "undeclared").write_bytes(b"not ignored")
                if change == "missing": selected.unlink()
                if change == "file-mode": selected.chmod(0o644)
                if change == "directory-mode": root.chmod(0o755)
                if change == "link":
                    selected.unlink()
                    selected.symlink_to(root / "matrix-result.json")
                if change == "hardlink":
                    selected.unlink()
                    os.link(root / "matrix-result.json", selected)
                session = SimpleNamespace(uid=os.getuid() + (1 if change == "owner" else 0), persisted_bytes=37)
                with patch.object(controller, "freeze_tree") as freeze, \
                        patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 10.0)):
                    if change is None:
                        actual = controller.finalized_matrix_outputs(root, session, deadline=20.0)
                        self.assertEqual(actual, {"files": 3, "bytes": 27, "original_finality_before_read": True})
                        self.assertEqual(session.persisted_bytes, 64)
                        freeze.assert_called_once_with(root, deadline=20.0)
                    else:
                        with self.assertRaises(controller.VerificationError):
                            controller.finalized_matrix_outputs(root, session, deadline=20.0)
                        self.assertEqual(session.persisted_bytes, 37)
                        freeze.assert_not_called()

    def test_preparation_and_final_proof_publication_consume_original_cutoffs(self):
        rig = self.rig()
        rig.inspect_advance = 1201.0
        result = self.execute(rig)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "AGGREGATE_DEADLINE")
        self.assertFalse(rig.captures)
        rig = self.rig()
        rig.publish_advance = 2499.0
        result = self.execute(rig)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "AGGREGATE_DEADLINE")
        self.assertEqual(len(rig.captures), 2)

    def test_small_public_proof_survives_private_work_disposal_and_umask(self):
        from . import local_signing_matrix_contract as contract
        controller = controller_module()
        real_lstat, real_fstat = Path.lstat, os.fstat
        def root_view(info):
            return SimpleNamespace(**{**{name: getattr(info, name) for name in
                ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size")}, "st_uid": 0})
        # Only ownership observations are inert. Actual chmod/fsync/close act on
        # these tiny private task-owned DATA files; no chown or privilege exists.
        native = SimpleNamespace(**vars(os))
        native.fstat = lambda fd: root_view(real_fstat(fd))
        with tempfile.TemporaryDirectory(prefix="mrk-public-matrix-proof-") as temporary:
            root = Path(temporary).resolve()
            proof = {"scope": {"os": "ubuntu-24.04", "attempt": 1}, "public": "compact synthetic DATA"}
            selection = controller.MatrixSelection("example/repository", "1" * 40, "1", 1,
                "test-signing-matrix", "ubuntu-24.04", 0, root / "signing-matrix-proof/proof.json")
            session = SimpleNamespace(persisted_bytes=37)
            original_umask = os.umask(0o077)
            try:
                with patch.object(controller, "os", native), patch.object(controller, "time", SimpleNamespace(monotonic=lambda: 10.0)), \
                        patch.object(Path, "lstat", lambda path, **kw: root_view(real_lstat(path, **kw))):
                    value = controller.publish_matrix_proof(selection, proof, contract, session, deadline=20.0)
                    with self.assertRaises(FileExistsError):
                        controller.publish_matrix_proof(selection, proof, contract, session, deadline=20.0)
                self.assertEqual(stat.S_IMODE(selection.destination.parent.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(selection.destination.stat().st_mode), 0o644)
                data = selection.destination.read_bytes()
                self.assertEqual(json.loads(data), proof)
                self.assertEqual(value["bytes"], len(data))
                self.assertEqual(session.persisted_bytes, 37 + len(data))
                self.assertFalse(value["private_raw_outputs_published"])
            finally:
                os.umask(original_umask)
        session = SimpleNamespace(persisted_bytes=controller.MATRIX_PERSISTED_LIMIT)
        with self.assertRaisesRegex(controller.VerificationError, "OUTPUT_BOUND"):
            controller.charge_matrix_bytes(session, 1)
        self.assertEqual(session.persisted_bytes, controller.MATRIX_PERSISTED_LIMIT + 1)


class SigningAdapterControllerTests(unittest.TestCase):
    """Inert original captures exercise only the fixed adapter controller path."""

    def diagnostic(self, rig, **changes):
        value = {"schema": 1, "phase": "source", "testId": rig.contract.ADAPTER_TEST_IDS[0], "layer": "unittest",
                 "outcome": "error", "category": "value-error",
                 "locations": [{"file": "tests/unit/test_local_signing_persistent.py", "line": 123}]}
        value.update(changes)
        return b"MRK_SIGNING_ADAPTER_FAILURE=" + rig.contract.canonical(value) + b"\n"

    def test_progress_parser_independently_rejects_private_fields_and_stale_service_generation(self):
        from . import local_signing_matrix_contract as emitter
        rig = self.rig()
        scope = rig.controller.SigningAdapterDiagnostic("source", rig.contract.ADAPTER_TEST_IDS,
                                                        rig.contract.ADAPTER_FAILURE_TEST_FILES)
        progress = {"case": "inventory", "owner": {"stage": "run-owned", "command": 4, "elapsedMs": 321,
                    "completed": 3, "totalMs": 222, "maxMs": 111},
                    "service": {"stage": "EOF", "command": 4, "elapsedMs": 320}}
        with patch.object(rig.controller, "time", SimpleNamespace(monotonic=lambda: 10.0)), \
                patch.object(emitter, "time", SimpleNamespace(monotonic=lambda: 10.0)):
            parse = lambda data: rig.controller.signing_adapter_failure(data, scope, deadline=20.0)
            self.assertEqual(parse(self.diagnostic(rig, progress=progress))["observations"][0]["progress"], progress)
            # Exercise the actual emitter and independent parser together. A
            # newly declared case must not silently lose its failure evidence.
            try:
                raise ValueError("PRIVATE diagnostic sentinel")
            except ValueError as failure:
                error = (type(failure), failure, failure.__traceback__)
            context = (scope.phase, scope.identifiers[0], (("/inert/adapter.py", scope.files[0]),))
            for name in emitter.ADAPTER_PROGRESS_CASES:
                with self.subTest(emitted_case=name):
                    output = io.StringIO()
                    actual_progress = {**progress, "case": name}
                    with patch.object(emitter, "sys", SimpleNamespace(stderr=output)):
                        emitted = emitter.emit_adapter_failure(context, "unittest", "error", error,
                            deadline=20.0, progress=actual_progress)
                    self.assertIsNotNone(emitted)
                    raw = output.getvalue().encode("ascii")
                    self.assertNotIn(b"PRIVATE", raw)
                    self.assertEqual(parse(raw)["observations"][0]["progress"], actual_progress)
            # Feed invalid DATA to the parser, not merely to the producer's
            # own validator: exact finite names remain independently checked.
            self.assertIsNone(parse(self.diagnostic(rig, progress={**progress, "case": "semantic-main-extra"})))
            unavailable = {"case": "inventory", "owner": None, "service": None}
            self.assertEqual(parse(self.diagnostic(rig, progress=unavailable))["observations"][0]["progress"], unavailable)
            for key, value in (("case", "/PRIVATE/path"), ("case", True), ("owner", None), ("service", [])):
                self.assertIsNone(parse(self.diagnostic(rig, progress={**progress, key: value})))
            for role, fields in (("owner", {"completed": True}), ("owner", {"elapsedMs": 1 << 31}),
                                 ("owner", {"command": 0}), ("owner", {"maxMs": 223}),
                                 ("owner", {"completed": 0}), ("owner", {"argv": "PRIVATE"}),
                                 ("service", {"command": True}), ("service", {"command": 3}),
                                 ("service", {"elapsedMs": 1.0}), ("service", {"stage": "PRIVATE"}),
                                 ("service", {"pid": 123})):
                with self.subTest(role=role, fields=fields):
                    bad = {**progress, role: {**progress[role], **fields}}
                    self.assertIsNone(parse(self.diagnostic(rig, progress=bad)))
            self.assertIsNone(parse(self.diagnostic(rig, progress={**progress, "message": "PRIVATE"})))
            self.assertIsNone(parse(self.diagnostic(rig, layer="worker", progress=progress)))
            self.assertIsNone(parse(self.diagnostic(rig, outcome="skip", category="none", locations=[], progress=progress)))
            raw = self.diagnostic(rig, progress=progress)
            self.assertIsNone(parse(raw.replace(b'"command":4', b'"command":4,"command":4', 1)))

    def test_failure_parser_is_closed_bounded_and_cannot_project_private_or_ambiguous_data(self):
        rig = self.rig()
        scope = rig.controller.SigningAdapterDiagnostic("source", rig.contract.ADAPTER_TEST_IDS,
                                                        rig.contract.ADAPTER_FAILURE_TEST_FILES)
        raw = self.diagnostic(rig)
        with patch.object(rig.controller, "time", SimpleNamespace(monotonic=lambda: 10.0)):
            parse = lambda value: rig.controller.signing_adapter_failure(value, scope, deadline=20.0)
            observed = parse(b"PRIVATE uncaught exception /PRIVATE/source.py\n" + raw)
            self.assertEqual(observed["observations"][0]["testId"], rig.contract.ADAPTER_TEST_IDS[0])
            self.assertNotIn("PRIVATE", json.dumps(observed))
            pair = self.diagnostic(rig, layer="worker") + raw
            self.assertEqual([value["layer"] for value in parse(pair)["observations"]], ["worker", "unittest"])
            related = {"via": ["context"], "category": "os-error", "locations": [{"file": scope.files[0], "line": 9}]}
            first = {**related, "via": ["command-first"]}
            case = {"expectedExit": 0, "workerExit": -9, "anchorExit": 0, "terminalParsed": True, "anchorExpired": True}
            target = {"returncode": 1, "stderrKind": "traceback-frames", "locations": related["locations"]}
            expanded = self.diagnostic(rig, layer="worker", related=[first, related], targetResult=target) + self.diagnostic(rig, case=case)
            observed = parse(expanded)["observations"]
            self.assertEqual(observed[0]["related"], [first, related])
            self.assertEqual(observed[0]["targetResult"], target)
            self.assertEqual(observed[1]["case"], case)
            unknown = {"expectedExit": 0, "workerExit": None, "anchorExit": None, "terminalParsed": False, "anchorExpired": None}
            self.assertEqual(parse(self.diagnostic(rig, case=unknown))["observations"][0]["case"], unknown)
            for changes in ({"schema": True}, {"phase": "wheel"}, {"testId": "PRIVATE.foreign"},
                            {"layer": "other"}, {"category": "PrivateException"}, {"outcome": "passed"},
                            {"message": "PRIVATE"}, {"locations": [{"file": "/PRIVATE/test_local_signing_persistent.py", "line": 1}]},
                            {"locations": [{"file": scope.files[0], "line": True}]},
                            {"locations": [{"file": scope.files[0], "line": 1.0}]},
                            {"locations": [{"file": scope.files[0], "line": 1}] * 5},
                            {"layer": "worker", "outcome": "skip", "category": "none", "locations": []}):
                with self.subTest(changes=changes):
                    self.assertIsNone(parse(self.diagnostic(rig, **changes)))
            for bad in ([], [related] * 2, [related] * 4, [{**related, "via": []}],
                        [{**related, "via": ["context"] * 8}], [{**related, "via": [True]}],
                        [{**related, "via": ["PRIVATE"]}], [{**related, "via": ["context", "command-first"]}],
                        [{**related, "message": "PRIVATE"}], [{**related, "category": "none"}],
                        [{**related, "locations": [{"file": "/PRIVATE/error.py", "line": 9}]}],
                        [{**related, "locations": [{"file": scope.files[0], "line": True}]}],
                        [{**related, "locations": related["locations"] * 3}], [related, first]):
                with self.subTest(related=bad):
                    self.assertIsNone(parse(self.diagnostic(rig, layer="worker", related=bad)))
            self.assertIsNone(parse(self.diagnostic(rig, related=[first])))
            self.assertIsNone(parse(self.diagnostic(rig, layer="worker", case=case)))
            for change in ({"expectedExit": True}, {"expectedExit": 0.0}, {"expectedExit": 1},
                           {"workerExit": True}, {"workerExit": -9.0}, {"workerExit": 256},
                           {"anchorExit": False}, {"anchorExit": -129}, {"terminalParsed": 1},
                           {"terminalParsed": False}, {"workerExit": None}, {"anchorExpired": None},
                           {"anchorExpired": 1}, {"extra": "PRIVATE"}):
                with self.subTest(case=change):
                    self.assertIsNone(parse(self.diagnostic(rig, case={**case, **change})))
            self.assertIsNone(parse(self.diagnostic(rig, case={**unknown, "anchorExpired": False})))
            for kind in ("empty", "unavailable"):
                value = {"returncode": 0, "stderrKind": kind, "locations": []}
                self.assertEqual(parse(self.diagnostic(rig, layer="worker", targetResult=value))["observations"][0]["targetResult"], value)
            self.assertIsNone(parse(self.diagnostic(rig, targetResult=target)))
            for change in ({"returncode": True}, {"returncode": 1.0}, {"returncode": -129}, {"returncode": 256},
                           {"stderrKind": "PRIVATE"}, {"stderrKind": "empty"}, {"stderrKind": "unavailable"},
                           {"locations": []}, {"locations": target["locations"] * 3},
                           {"locations": [{"file": "/PRIVATE/file.py", "line": 1}]},
                           {"locations": [{"file": scope.files[0], "line": True}]},
                           {"message": "PRIVATE"}):
                with self.subTest(target=change):
                    self.assertIsNone(parse(self.diagnostic(rig, layer="worker", targetResult={**target, **change})))
            for malformed in (raw + raw, pair + raw, raw[:-1], b"x" * 65537,
                              b"MRK_SIGNING_ADAPTER_FAILURE=" + b" " * 2048 + b"\n",
                              raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
                              self.diagnostic(rig, layer="worker", testId=rig.contract.ADAPTER_TEST_IDS[1]) + raw):
                with self.subTest(malformed=malformed[:32]):
                    self.assertIsNone(parse(malformed))

    def test_diagnostics_preserve_original_failure_unknown_and_cutoff_without_reads_or_wheel(self):
        for mode in ("failure", "unknown", "parser-error", "expired", "diagnostic-on-zero"):
            with self.subTest(mode=mode):
                rig = self.rig()
                related = [{"via": ["command-first"], "category": "os-error",
                            "locations": [{"file": "tests/unit/test_local_signing_persistent.py", "line": 31}]}]
                case = {"expectedExit": 0, "workerExit": None if mode == "unknown" else 91,
                        "anchorExit": None if mode == "unknown" else 0,
                        "terminalParsed": mode != "unknown", "anchorExpired": None if mode == "unknown" else False}
                target = {"returncode": 0, "stderrKind": "unavailable", "locations": []}
                rig.capture_changes["source"] = {"stderr": self.diagnostic(rig, layer="worker", related=related, targetResult=target)
                                                 + self.diagnostic(rig, case=case)}
                if mode != "diagnostic-on-zero":
                    rig.capture_changes["source"].update(ok=False, returncode=91)
                if mode == "unknown":
                    rig.capture_changes["source"].update(waited=False, domain_finality=False, stdout_eof=False)
                    rig.idle_error = True
                if mode == "expired":
                    original_idle = rig.session.ensure_idle
                    def idle(*, deadline):
                        original_idle(deadline=deadline)
                        if rig.captures:
                            rig.clock = deadline + 1.0
                    rig.session.ensure_idle = idle
                parsing = patch.object(rig.controller, "signing_adapter_failure", side_effect=RuntimeError("PRIVATE parser error")) \
                    if mode == "parser-error" else nullcontext()
                with parsing:
                    result = self.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "SIGNING_ADAPTER_UNEXPECTED_STDERR" if mode == "diagnostic-on-zero"
                                 else "COMMAND_EXIT_OR_FINALITY")
                self.assertEqual(len(rig.captures), 1)
                run_index = next(index for index, event in enumerate(rig.events) if event[0] == "run")
                self.assertFalse(any(event[0] in {"inspect", "read", "output", "finalized", "publish"}
                                     for event in rig.events[run_index + 1:]))
                row = result.details["phases"][0]
                self.assertEqual(row["status"], "FAIL")
                if mode in {"failure", "unknown"}:
                    self.assertEqual([item["layer"] for item in row["adapter_failure"]["observations"]], ["worker", "unittest"])
                    self.assertEqual(row["adapter_failure"]["observations"][0]["related"], related)
                    self.assertEqual(row["adapter_failure"]["observations"][0]["targetResult"], target)
                    self.assertEqual(row["adapter_failure"]["observations"][1]["case"], case)
                    if mode == "unknown":
                        self.assertFalse(row["capture"]["domain_finality"])
                        self.assertIn("idle_error", row)
                elif mode != "diagnostic-on-zero":
                    self.assertEqual(row["diagnostic_error"], {"error": "SIGNING_ADAPTER_DIAGNOSTIC_UNAVAILABLE"})
                    self.assertNotIn("adapter_failure", row)
                self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_account_marker_requires_failed_exact_prepared_callback_without_weakening_finality(self):
        marker = (b'\nMRK_C_FENCE_FIXTURE_FAILURE={"category":"AssertionError",'
                  b'"frames":[["command_account_lifecycle_fixture.py",192],["PRIVATE.py",7]]}\n')
        for mode in ("failure", "unknown", "unrelated", "worker-only", "no-callback", "on-success", "malformed", "parser-error"):
            with self.subTest(mode=mode):
                rig = self.rig()
                identifier = rig.contract.ADAPTER_TEST_IDS[-1]
                callback = self.diagnostic(rig, testId=rig.contract.ADAPTER_TEST_IDS[0] if mode == "unrelated" else identifier,
                                           layer="worker" if mode == "worker-only" else "unittest")
                raw = (marker[:-1] if mode == "malformed" else marker) + (b"" if mode == "no-callback" else callback)
                rig.capture_changes["source"] = {"stderr": raw}
                if mode != "on-success":
                    rig.capture_changes["source"].update(ok=False, returncode=91)
                if mode == "unknown":
                    rig.capture_changes["source"].update(waited=False, domain_finality=False, stdout_eof=False)
                    rig.idle_error = True
                parser = (patch.object(rig.controller, "command_account_failure", side_effect=RuntimeError("PRIVATE parser"))
                          if mode == "parser-error" else nullcontext())
                with parser:
                    result = self.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "SIGNING_ADAPTER_UNEXPECTED_STDERR" if mode == "on-success"
                                 else "COMMAND_EXIT_OR_FINALITY")
                self.assertEqual(len(rig.captures), 1)
                row = result.details["phases"][0]
                if mode in {"failure", "unknown"}:
                    self.assertEqual(row["command_account_failure"], {"category": "assertion-error", "locations": [
                        {"file": "tests/workflow/command_account_lifecycle_fixture.py", "line": 192}]})
                else:
                    self.assertNotIn("command_account_failure", row)
                if mode == "unknown":
                    self.assertFalse(row["capture"]["domain_finality"])
                run_index = next(index for index, event in enumerate(rig.events) if event[0] == "run")
                self.assertFalse(any(event[0] in {"inspect", "read", "output", "finalized", "publish"}
                                     for event in rig.events[run_index + 1:]))
                self.assertNotIn("PRIVATE", json.dumps(result.details))

    def test_child_phase_scope_rejects_bool_and_float_attempt_aliases_in_both_roles(self):
        matrix = SigningMatrixControllerTests().rig()
        adapter = self.rig()
        package = matrix.paths.work / "source-build/src/mobile_release"
        matrix_record = {"schema": 2, "phase": "source", "shard": 0, "scope": matrix.scope,
                         "status": "phase-finished", "productionRoot": str(package)}
        adapter_record = {"schema": "mrk-signing-adapter-phase-v2", "phase": "source", "scope": adapter.scope,
                          "status": "adapter-only", "productionRoot": str(package), "testsRun": 5,
                          "startedIds": list(adapter.contract.ADAPTER_TEST_IDS),
                          "successfulIds": list(adapter.contract.ADAPTER_TEST_IDS),
                          "origins": adapter.origins, "casePathsRemoved": True}
        def parse_matrix(value):
            capture = native_capture_fixture(stdout=b"MRK_MATRIX_PHASE=" + matrix.contract.canonical(value) + b"\n")
            diagnostic = matrix.controller.SigningMatrixDiagnostic("source", "ubuntu-24.04", 0,
                                                                    tuple(matrix.selected), (), ())
            with patch.object(matrix.controller, "time", SimpleNamespace(monotonic=lambda: 10.0)):
                matrix.controller.parse_matrix_phase(capture, "source", matrix.scope, package, 0,
                                                      diagnostic=diagnostic, deadline=20.0)
        parse_matrix(matrix_record)
        adapter.contract.validate_adapter_record(adapter_record, adapter.scope, "source", package)
        for attempt in (True, 1.0):
            with self.subTest(attempt=repr(attempt)):
                changed = {**matrix_record, "scope": {**matrix.scope, "attempt": attempt}}
                with self.assertRaisesRegex(matrix.controller.VerificationError, "MATRIX_PHASE_CAPTURE_BINDING"):
                    parse_matrix(changed)
                changed = {**adapter_record, "scope": {**adapter.scope, "attempt": attempt}}
                with self.assertRaisesRegex(ValueError, "adapter record binding"):
                    adapter.contract.validate_adapter_record(changed, adapter.scope, "source", package)

    def rig(self):
        rig = SigningMatrixControllerTests().rig()
        controller = rig.controller
        rig.step = controller.Step("local-signing-adapter", kind="signing-adapter", seconds=2500)
        rig.selection = controller.SigningAdapterSelection("example/mobile-release-kit", "1" * 40, "1234", 1,
                                                          "test-signing-adapter", "ubuntu-24.04")
        rig.scope = rig.contract.adapter_scope_from_metadata(rig.selection.metadata(), "ubuntu-24.04")
        rig.contract.adapter_test_ids = Mock(return_value=rig.contract.ADAPTER_TEST_IDS)
        parent = {name: "__init__.py" if name == "mobile_release" else name.split(".")[-1] + ".py"
                  for name in ("mobile_release", "mobile_release.local_signing", "mobile_release.owned_process",
                               "mobile_release._native_process")}
        rig.origins = {"parent": parent, "commandWorker": {**parent, "mobile_release._command_process": "_command_process.py"}}
        def run(argv, **options):
            phase = argv[argv.index("--adapter-phase") + 1]
            rig.events.append(("run", phase, tuple(argv), options))
            package = rig.paths.work / ("source-build/src/mobile_release" if phase == "source" else
                                        "wheel-venv/lib/python3.11/site-packages/mobile_release")
            record = {"schema": "mrk-signing-adapter-phase-v2", "phase": phase, "scope": rig.scope,
                      "status": "adapter-only", "productionRoot": str(package), "testsRun": 5,
                      "startedIds": list(rig.contract.ADAPTER_TEST_IDS), "successfulIds": list(rig.contract.ADAPTER_TEST_IDS),
                      "origins": rig.origins, "casePathsRemoved": True, **rig.changes.get(phase, {})}
            capture = native_capture_fixture(stdout=b"MRK_SIGNING_ADAPTER_PHASE=" + rig.contract.canonical(record) + b"\n",
                                             **rig.capture_changes.get(phase, {}))
            rig.captures.append(capture)
            rig.clock += 1.0
            return capture
        rig.session.run = run
        return rig

    def execute(self, rig):
        def output(path, session, *, deadline):
            rig.events.append(("output", path, deadline))
            if rig.actual_error:
                raise rig.controller.VerificationError("SIGNING_ADAPTER_RETAINED_OUTPUT")
            return {"files": 0, "bytes": 0, "original_finality_before_read": True}
        with rig.scope_context(), patch.object(rig.controller, "finalized_adapter_output", side_effect=output):
            return rig.controller.perform_signing_adapter_gate(rig.step, rig.paths, rig.session, rig.checks,
                                                               "linux", rig.selection, deadline=3000.0)

    def test_finite_catalog_original_capture_pair_and_no_full_proof(self):
        rig = self.rig()
        for platform in ("linux", "macos"):
            names = rig.controller.required_gate_ids(platform, "signing-adapter")
            self.assertEqual(names, tuple("local-signing-adapter" if name == "local-signing-matrix" else name
                                         for name in rig.controller.required_gate_ids(platform, "signing-matrix")))
            self.assertNotIn("python-full", names)
        result = self.execute(rig)
        self.assertTrue(result.ok, result.details)
        self.assertEqual(result.details["status"], "adapter-only")
        self.assertIs(result.details["matrix_proof"], False)
        self.assertEqual(len(rig.captures), 2)
        self.assertIsNot(rig.captures[0], rig.captures[1])
        for row in result.details["phases"]:
            self.assertEqual(row["origins"], rig.origins)
            self.assertNotIn("mobile_release._command_process", row["origins"]["parent"])
            self.assertIn("mobile_release._command_process", row["origins"]["commandWorker"])
        runs = [event for event in rig.events if event[0] == "run"]
        self.assertEqual([event[3]["absolute_deadline"] for event in runs], [1210.0, 1211.0])
        for _, phase, argv, options in runs:
            self.assertEqual(options["profile"], "ordinary")
            self.assertIs(options["dispose_retained_domain"], False)
            self.assertNotIn("--shard", argv)
            self.assertEqual(argv[argv.index("--job") + 1], "test-signing-adapter")
            output_index = next(index for index, event in enumerate(rig.events)
                                if event[0] == "output" and event[1].name == phase)
            self.assertEqual(rig.events[output_index - 1], ("idle", options["absolute_deadline"]))
        self.assertFalse(any(event[0] == "publish" for event in rig.events))
        truncated = self.rig()
        truncated.contract.adapter_test_ids = Mock(return_value=truncated.contract.ADAPTER_TEST_IDS[:4])
        rejected = self.execute(truncated)
        self.assertFalse(rejected.ok)
        self.assertEqual(rejected.error, "SIGNING_ADAPTER_DIAGNOSTIC_SCOPE")
        self.assertEqual(truncated.captures, [])

    def test_source_failure_missing_duplicate_skip_retained_output_or_late_preparation_stops_wheel(self):
        origins = self.rig().origins
        for changes in ({"successfulIds": []}, {"successfulIds": ["wrong"] * 5}, {"testsRun": True},
                        {"testsRun": 4}, {"startedIds": list(self.rig().contract.ADAPTER_TEST_IDS[:4]),
                                          "successfulIds": list(self.rig().contract.ADAPTER_TEST_IDS[:4]), "testsRun": 4},
                        {"casePathsRemoved": False}, {"status": "complete"}, {"origins": {}},
                        {"schema": "mrk-signing-adapter-phase-v1"}, {"origins": origins["parent"]},
                        {"origins": {"parent": origins["parent"]}},
                        {"origins": {**origins, "unknown": origins["commandWorker"]}},
                        {"origins": {**origins, "commandWorker": origins["parent"]}},
                        {"origins": {**origins, "parent": {**origins["parent"], "mobile_release": ".py"}}},
                        {"origins": {**origins, "commandWorker": {
                            **origins["commandWorker"], "mobile_release._command_process": "../_command_process.py"}}},
                        {"origins": {**origins, "parent": {**origins["parent"], "mobile_release.optional": "/foreign.py"}}},
                        {"productionRoot": "/wrong/phase/mobile_release"}, {"phase": "wheel"},
                        {"startedIds": list(self.rig().contract.ADAPTER_TEST_IDS) + ["duplicate"]}):
            with self.subTest(changes=changes):
                rig = self.rig()
                rig.changes["source"] = changes
                self.assertFalse(self.execute(rig).ok)
                self.assertEqual(len(rig.captures), 1)
        for changes in ({"waited": False}, {"domain_finality": False}, {"returncode": 73}, {"stdout_eof": False}):
            with self.subTest(capture=changes):
                rig = self.rig()
                rig.capture_changes["source"] = changes
                self.assertFalse(self.execute(rig).ok)
                self.assertFalse(any(event[0] == "output" for event in rig.events))
                self.assertEqual(len(rig.captures), 1)
        rig = self.rig()
        rig.actual_error = True
        self.assertFalse(self.execute(rig).ok)
        self.assertEqual(len(rig.captures), 1)
        rig = self.rig()
        rig.inspect_advance = 1201.0
        self.assertFalse(self.execute(rig).ok)
        self.assertFalse(rig.captures)


class SigningAdapterPhaseControllerTests(unittest.TestCase):
    """Independent phase DATA parsing; every capture/Session remains inert."""

    def packet(self, rig, **changes):
        value = {"schema": 1, "phase": "source", "stage": "postconditions", "category": "value-error",
                 "locations": [{"file": "tests/workflow/run_local_signing_matrix.py", "line": 246}]}
        value.update(changes)
        return b"MRK_SIGNING_ADAPTER_PHASE_FAILURE=" + rig.contract.canonical(value) + b"\n"

    def test_actual_phase_emitter_and_independent_parser_are_closed_bounded_and_private(self):
        from . import local_signing_matrix_contract as emitter
        rig = SigningAdapterControllerTests().rig()
        scope = rig.controller.SigningAdapterDiagnostic("source", rig.contract.ADAPTER_TEST_IDS,
                                                        rig.contract.ADAPTER_FAILURE_TEST_FILES)
        context = ("source", 20.0, (("/fixed/phase.py", "tests/workflow/run_local_signing_matrix.py"),
                                    ("/fixed/contract.py", "tests/workflow/local_signing_matrix_contract.py")))
        namespace = {}
        exec(compile("def fail():\n    raise ValueError('PRIVATE phase message')\n", context[2][0][0], "exec"), namespace)
        try:
            namespace["fail"]()
        except ValueError as exception:
            error = (type(exception), exception, exception.__traceback__)
        with patch.object(rig.controller, "time", SimpleNamespace(monotonic=lambda: 10.0)), \
                patch.object(emitter, "time", SimpleNamespace(monotonic=lambda: 10.0)):
            parse = lambda raw: rig.controller.signing_adapter_phase_failure(raw, scope, deadline=20.0)
            for stage in emitter.ADAPTER_PHASE_FAILURE_STAGES:
                output = io.StringIO()
                with patch.object(emitter, "sys", SimpleNamespace(stderr=output)):
                    emitted = emitter.emit_adapter_phase_failure(context, stage, error)
                self.assertIsNotNone(emitted)
                observed = parse(output.getvalue().encode("ascii"))
                self.assertEqual(observed, emitted)
                self.assertEqual(observed["locations"], [{"file": context[2][0][1], "line": 2}])
                self.assertNotIn("PRIVATE", output.getvalue())
            for changes in ({"schema": True}, {"schema": 2}, {"phase": "wheel"}, {"stage": "postconditions-extra"},
                            {"stage": True}, {"category": "none"}, {"category": "PrivateError"},
                            {"message": "PRIVATE"}, {"testId": scope.identifiers[0]}, {"locations": {}},
                            {"locations": [{"file": scope.files[0], "line": 1}]},
                            {"locations": [{"file": "/PRIVATE/run_local_signing_matrix.py", "line": 1}]},
                            {"locations": [{"file": context[2][0][1], "line": True}]},
                            {"locations": [{"file": context[2][0][1], "line": 0}]},
                            {"locations": [{"file": context[2][0][1], "line": 1_000_000}]},
                            {"locations": [{"file": context[2][0][1], "line": 1, "text": "PRIVATE"}]},
                            {"locations": [{"file": context[2][0][1], "line": 1}] * 5}):
                with self.subTest(changes=changes):
                    self.assertIsNone(parse(self.packet(rig, **changes)))
            raw = self.packet(rig)
            for invalid in (raw + raw, raw[:-1], raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
                            raw.replace(b'{', b'{ ', 1), b"MRK_SIGNING_ADAPTER_PHASE_FAILURE=" + b" " * 2048 + b"\n",
                            b"x" * 65537, bytearray(raw)):
                self.assertIsNone(parse(invalid))
            self.assertEqual(parse(b"PRIVATE unrelated stderr\n" + raw), json.loads(raw.split(b"=", 1)[1]))
            worker = SigningAdapterControllerTests().diagnostic(rig, layer="worker",
                locations=[{"file": context[2][0][1], "line": 2}])
            self.assertIsNone(rig.controller.signing_adapter_failure(worker, scope, deadline=20.0))
        with patch.object(rig.controller, "time", SimpleNamespace(monotonic=lambda: 20.0)):
            with self.assertRaisesRegex(rig.controller.VerificationError, "AGGREGATE_DEADLINE"):
                rig.controller.signing_adapter_phase_failure(self.packet(rig), scope, deadline=20.0)

    def test_phase_and_worker_projections_are_independent_and_never_change_original_failure(self):
        adapter = SigningAdapterControllerTests()
        for mode in ("both", "bad-phase", "bad-worker", "phase-parser-error", "worker-parser-error", "unknown", "zero"):
            with self.subTest(mode=mode):
                rig = adapter.rig()
                worker = adapter.diagnostic(rig, layer="worker")
                phase = self.packet(rig)
                if mode == "bad-phase":
                    phase = self.packet(rig, message="PRIVATE")
                elif mode == "bad-worker":
                    worker = adapter.diagnostic(rig, layer="worker", message="PRIVATE")
                rig.capture_changes["source"] = {"stderr": worker + phase}
                if mode != "zero":
                    rig.capture_changes["source"].update(ok=False, returncode=1)
                if mode == "unknown":
                    rig.capture_changes["source"].update(waited=False, stdout_eof=False, domain_finality=False)
                    rig.idle_error = True
                phase_parser = patch.object(rig.controller, "signing_adapter_phase_failure", side_effect=RuntimeError("PRIVATE")) \
                    if mode == "phase-parser-error" else nullcontext()
                worker_parser = patch.object(rig.controller, "signing_adapter_failure", side_effect=RuntimeError("PRIVATE")) \
                    if mode == "worker-parser-error" else nullcontext()
                with phase_parser, worker_parser:
                    result = adapter.execute(rig)
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "SIGNING_ADAPTER_UNEXPECTED_STDERR" if mode == "zero" else "COMMAND_EXIT_OR_FINALITY")
                self.assertEqual(len(rig.captures), 1)
                run = next(index for index, event in enumerate(rig.events) if event[0] == "run")
                self.assertFalse(any(event[0] in {"inspect", "read", "output", "finalized", "publish"}
                                     for event in rig.events[run + 1:]))
                row = result.details["phases"][0]
                self.assertEqual(row["status"], "FAIL")
                self.assertEqual("adapter_failure" in row, mode not in {"bad-worker", "worker-parser-error", "zero"})
                self.assertEqual("adapter_phase_failure" in row, mode not in {"bad-phase", "phase-parser-error", "zero"})
                if "adapter_phase_failure" in row:
                    self.assertEqual(row["adapter_phase_failure"]["stage"], "postconditions")
                if mode == "unknown":
                    self.assertFalse(row["capture"]["domain_finality"])
                    self.assertIn("idle_error", row)
                self.assertNotIn("PRIVATE", json.dumps(result.details))


if __name__ == "__main__":
    unittest.main()
