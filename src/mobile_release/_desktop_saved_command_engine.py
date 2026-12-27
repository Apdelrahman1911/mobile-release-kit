"""One original held-input/output engine for fixed saved-command domains.

Native admission still owns original T/W/H, document lifetime, held request
STOP and every original wait/IO/task join. A terminal is provisional core DATA.
No generic service factory, supplied callback or command descriptor is accepted.
"""
from __future__ import annotations

import os
import select
import stat
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ._desktop_saved_command_control import SavedCommandDomain, _protocol, source_domain
from .cancellation import CleanupScope, DefaultCancellation
from .owned_process import ProcessCleanupError

if TYPE_CHECKING:
    from ._desktop_android_build_protocol import AndroidBuildRequest
    from ._desktop_ios_archive_protocol import IOSArchiveRequest
    from ._desktop_preflight_protocol import PreflightRequest
    from ._desktop_project_recovery_protocol import ProjectRecoveryRequest
    from .desktop_android_build import AndroidBuildRun
    from .desktop_ios_archive import IOSArchiveRun
    from .desktop_preflight import OfflinePreflightRun
    from .desktop_project_recovery import ProjectRecoveryRun

_RETAINED: list[_SavedCommandEngine] = []


@dataclass
class _Output:
    number: int
    owned: bool = False
    identity: tuple[int, int, int] | None = None
    close_claimed: bool = False
    closed: bool = False


class _SavedCommandEngine:
    def __init__(self, started: float, *, domain: SavedCommandDomain) -> None:
        _protocol(domain)  # Reject undeclared domains before constructing owners.
        self._domain = domain
        self.started = started
        message = {SavedCommandDomain.ToolAcquisition: "Tool preparation custody did not settle",
                   SavedCommandDomain.OfflinePreflight: "Saved offline preflight custody did not settle",
                   SavedCommandDomain.AndroidBuild: "Saved Android build custody did not settle",
                   SavedCommandDomain.ProjectRecovery: "Project recovery custody did not settle",
                   SavedCommandDomain.IOSArchive: "Saved build custody did not settle",
                   SavedCommandDomain.ArtifactInspection: "Artifact inspection custody did not settle",
                   SavedCommandDomain.AppleProvisioning: "Bundle-ID provisioning custody did not settle",
                   SavedCommandDomain.LocalStorePreflight: "Store access-check custody did not settle",
                   SavedCommandDomain.LocalStorePrepare: "Local Store preparation custody did not settle",
                   SavedCommandDomain.LocalStoreExecute: "Local Store execution custody did not settle",
                   SavedCommandDomain.LocalStoreReconcile: "Local Store reconciliation custody did not settle",
                   SavedCommandDomain.LocalReleaseHistory: "Local history custody did not settle"}[domain]
        self.guard = DefaultCancellation(ProcessCleanupError, message)
        if domain is SavedCommandDomain.ToolAcquisition:
            from ._desktop_tool_acquisition_control import ToolAcquisitionInput
            self.input = ToolAcquisitionInput(started)
        elif domain is SavedCommandDomain.OfflinePreflight:
            from ._desktop_preflight_control import PreflightInput
            self.input = PreflightInput(started)
        elif domain is SavedCommandDomain.AndroidBuild:
            from ._desktop_android_build_control import AndroidBuildInput
            self.input = AndroidBuildInput(started)
        elif domain is SavedCommandDomain.ProjectRecovery:
            from ._desktop_project_recovery_control import ProjectRecoveryInput
            self.input = ProjectRecoveryInput(started)
        elif domain is SavedCommandDomain.IOSArchive:
            from ._desktop_ios_archive_control import IOSArchiveInput
            self.input = IOSArchiveInput(started)
        elif domain is SavedCommandDomain.ArtifactInspection:
            from ._desktop_artifact_inspection_control import ArtifactInspectionInput
            self.input = ArtifactInspectionInput(started)
        elif domain is SavedCommandDomain.AppleProvisioning:
            from ._desktop_apple_provisioning_control import AppleProvisioningInput
            self.input = AppleProvisioningInput(started)
        elif domain is SavedCommandDomain.LocalStorePreflight:
            from ._desktop_store_preflight_control import StorePreflightInput
            self.input = StorePreflightInput(started)
        elif domain is SavedCommandDomain.LocalStoreReconcile:
            from ._desktop_store_reconcile_control import StoreReconcileInput
            self.input=StoreReconcileInput(started)
        elif domain is SavedCommandDomain.LocalStoreExecute:
            from ._desktop_store_execute_control import StoreExecuteInput
            self.input=StoreExecuteInput(started)
        elif domain is SavedCommandDomain.LocalStorePrepare:
            from ._desktop_store_prepare_control import StorePrepareInput
            self.input=StorePrepareInput(started)
        elif domain is SavedCommandDomain.LocalReleaseHistory:
            from ._desktop_local_history_control import LocalHistoryInput
            self.input = LocalHistoryInput(started)
        else:
            raise ValueError("Invalid saved-command domain")
        self.output, self.error_output = _Output(1), _Output(2)
        self.request: PreflightRequest | AndroidBuildRequest | ProjectRecoveryRequest | IOSArchiveRequest | None = None
        self.service: OfflinePreflightRun | AndroidBuildRun | ProjectRecoveryRun | IOSArchiveRun | None = None
        self.primary: BaseException | None = None
        self.frames = self.output_bytes = 0
        self.terminal_claimed = False
        self._android_handoff_close_claimed = False
        self.candidate = None
        self._android_frames = None
        self._ios_frames = None
        if domain in {SavedCommandDomain.AndroidBuild, SavedCommandDomain.IOSArchive}:
            self.input._bind_engine(self)

    @property
    def domain(self) -> SavedCommandDomain:
        return self._domain

    def _require(self, condition: bool) -> None:
        _protocol(self.domain).require(condition)

    def _acquire_output(self, slot: _Output) -> None:
        self._require(not slot.owned and not slot.close_claimed)
        slot.owned = True  # Fixed inherited endpoint, registered before effects.
        value = os.fstat(slot.number)
        if sys.platform == "win32":
            from ._windows_ntfs_custody import is_windows_pipe, set_pipe_nowait
            self._require(stat.S_ISFIFO(value.st_mode) or is_windows_pipe(slot.number))
            slot.identity = (value.st_dev, value.st_ino, value.st_mode)
            set_pipe_nowait(slot.number)
        else:
            self._require(stat.S_ISFIFO(value.st_mode))
            slot.identity = (value.st_dev, value.st_ino, value.st_mode)
            os.set_blocking(slot.number, False)

    def remember(self, error: BaseException) -> None:
        self.input.failure_observed()
        if self.primary is None:
            self.primary = error
        if self.service is not None:
            self.service.remember(error)
        else:
            self.guard.lifetime_ledger._remember(error)

    def cleanup(self) -> None:
        first: BaseException | None = None
        # These are fixed original cleanup owners, not arbitrary hooks. A
        # service constructor can bind the Android operation before losing its
        # return; settle that same operation before retiring its input source.
        if self.service is not None:
            try:
                self.service.close()
            except BaseException as error:
                first = error
                self.guard._abort(error)
        elif (self.domain in {SavedCommandDomain.ToolAcquisition, SavedCommandDomain.AndroidBuild, SavedCommandDomain.IOSArchive, SavedCommandDomain.ArtifactInspection, SavedCommandDomain.AppleProvisioning, SavedCommandDomain.LocalStorePreflight, SavedCommandDomain.LocalReleaseHistory, SavedCommandDomain.LocalStorePrepare, SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile} and self.input.operation is not None
              and not self._android_handoff_close_claimed):
            self._android_handoff_close_claimed = True
            try:
                self.input.require_operation().close()
            except BaseException as error:
                first = error
                self.guard._abort(error)
        if self.candidate is not None:
            try:
                self.candidate.close()
            except BaseException as error:
                if first is None:first=error
                self.guard._abort(error)
        try:
            self.input.close()
        except BaseException as error:
            if first is None:
                first = error
            self.guard._abort(error)
        if first is not None:
            raise first

    def write(self, raw: bytes, *, terminal: bool = False) -> None:
        wire = _protocol(self.domain)
        self._require(type(raw) is bytes and not self.terminal_claimed
                      and self.output_bytes + len(raw) <= (wire.response_limit(self.request.context["mode"])
                          if self.domain is SavedCommandDomain.AppleProvisioning else wire.RESPONSE_LIMIT))
        if self.domain in (SavedCommandDomain.ToolAcquisition, SavedCommandDomain.OfflinePreflight, SavedCommandDomain.ProjectRecovery, SavedCommandDomain.ArtifactInspection, SavedCommandDomain.LocalStorePreflight):
            self._require(self.frames == (1 if terminal else 0))
        elif self.domain in (SavedCommandDomain.LocalStorePrepare,SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile):
            from ._desktop_store_prepare_protocol import request_phases
            phases=request_phases(self.request)
            self._require(1<=self.frames<len(phases)+2 if terminal else self.frames<len(phases)+1)
        elif self.domain is SavedCommandDomain.AppleProvisioning:
            self._require(1 <= self.frames <= wire.max_events(self.request.context["mode"]) + 1
                          if terminal else self.frames <= wire.max_events(self.request.context["mode"]))
        elif self.domain is SavedCommandDomain.LocalReleaseHistory:
            self._require(1 <= self.frames < 8 if terminal else self.frames < 7)
        elif self.domain in (SavedCommandDomain.AndroidBuild, SavedCommandDomain.IOSArchive):
            # Preserve a slot for the one terminal. Each original build DATA
            # encoder separately enforces accepted/stage/terminal sequencing.
            maximum = (len(wire.stages(self.request.context)) + (6 if wire.candidate_create(self.request.context) else 2)
                       if self.domain is SavedCommandDomain.IOSArchive and self.request is not None else
                       wire.maximum_frames(self.request.context) if self.domain is SavedCommandDomain.AndroidBuild and self.request is not None
                       else wire.MAX_FRAMES)
            self._require(1 <= self.frames < maximum if terminal else self.frames < maximum - 1)
        else:
            self._require(False)
        self.terminal_claimed = terminal
        self.frames += 1
        self.output_bytes += len(raw)
        remaining = memoryview(raw)
        while remaining:
            if self.domain is SavedCommandDomain.AppleProvisioning:
                self.input.output_checkpoint(terminal=terminal)
            elif not terminal:
                self.guard.check()
            endpoint = self.started + (wire.FINALITY_SECONDS if terminal else wire.WORK_SECONDS)
            if self.domain is SavedCommandDomain.AppleProvisioning:
                endpoint = self.input.hard_endpoint() if terminal else self.input.audit_endpoint()
            elif terminal and self.domain in (SavedCommandDomain.IOSArchive,SavedCommandDomain.LocalReleaseHistory,SavedCommandDomain.LocalStorePrepare, SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile):
                endpoint = self.input.hard_endpoint()
            elif terminal and self.candidate is not None:
                endpoint=self.input.hard_endpoint()
            elif terminal and self.input.first_failure is not None:
                endpoint = min(endpoint, self.input.first_failure + (2 if self.domain is SavedCommandDomain.LocalReleaseHistory else 10))
            self._require(time.monotonic() < endpoint)
            self._require(self.output.owned and not self.output.close_claimed)
            value = os.fstat(1)
            self._require((value.st_dev, value.st_ino, value.st_mode) == self.output.identity)
            try:
                if sys.platform == "win32":
                    from ._windows_ntfs_custody import write_pipe_nonblocking
                    count = write_pipe_nonblocking(1, bytes(remaining[:4096]))
                else:
                    count = os.write(1, remaining[:4096])
                self._require(type(count) is int and 0 < count <= min(4096, len(remaining)))
                remaining = remaining[count:]
            except BlockingIOError:
                if sys.platform == "win32":
                    time.sleep(0.01)
                else:
                    select.select([], [1], [], 0.05)

    def _response(self, kind: str, payload: dict) -> bytes:
        wire = _protocol(self.domain)
        if self.domain in (SavedCommandDomain.AppleProvisioning,SavedCommandDomain.LocalReleaseHistory,SavedCommandDomain.LocalStorePrepare, SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile):
            return wire.response(self.request, kind, payload, self.frames)
        if self.domain in (SavedCommandDomain.ToolAcquisition, SavedCommandDomain.OfflinePreflight, SavedCommandDomain.ProjectRecovery, SavedCommandDomain.ArtifactInspection, SavedCommandDomain.LocalStorePreflight):
            return wire.response(self.request, kind, payload)
        if self.domain is SavedCommandDomain.AndroidBuild:
            self._require(type(self._android_frames) is wire.AndroidBuildFrames)
            return self._android_frames.response(kind, payload)
        self._require(self.domain is SavedCommandDomain.IOSArchive and type(self._ios_frames) is wire.IOSArchiveFrames)
        return self._ios_frames.response(kind, payload)

    def _progress(self, source, stage: str) -> None:
        if self.domain is SavedCommandDomain.AndroidBuild:
            from .desktop_android_build import AndroidBuildRun as ExpectedRun
        elif self.domain is SavedCommandDomain.IOSArchive:
            from .desktop_ios_archive import IOSArchiveRun as ExpectedRun
        else:
            self._require(False)
        self._require(source_domain(source) is self.domain and self.input is source
                      and source._engine is self and self.guard._saved_command_input() is source
                      and self.request is not None and type(self.service) is ExpectedRun
                      and self.service.request is self.request and self.service.source is source
                      and self.service.guard is self.guard and self.service.operation is source.require_operation())
        self.write(self._response("progress", {"schemaVersion": 1, "stage": stage}))

    def run(self) -> None:
        self._require(source_domain(self.input) is self.domain)
        self.guard.install()
        self.input.acquire()
        if self.domain is SavedCommandDomain.ToolAcquisition:
            self.guard._install_tool_acquisition_source(self.input)
        elif self.domain is SavedCommandDomain.OfflinePreflight:
            self.guard._install_preflight_source(self.input)
        elif self.domain is SavedCommandDomain.AndroidBuild:
            self.guard._install_android_build_source(self.input)
        elif self.domain is SavedCommandDomain.ProjectRecovery:
            self.guard._install_project_recovery_source(self.input)
        elif self.domain is SavedCommandDomain.IOSArchive:
            self.guard._install_ios_archive_source(self.input)
        elif self.domain is SavedCommandDomain.ArtifactInspection:
            self.guard._install_artifact_inspection_source(self.input)
        elif self.domain is SavedCommandDomain.LocalStorePreflight:
            self.guard._install_store_preflight_source(self.input)
        elif self.domain in (SavedCommandDomain.AppleProvisioning,SavedCommandDomain.LocalReleaseHistory,SavedCommandDomain.LocalStorePrepare, SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile):
            self.guard._install_saved_command_source(self.input)
        else:
            self._require(False)
        self._acquire_output(self.output)
        self._acquire_output(self.error_output)
        self.guard.activate()
        self.request = self.input.request()
        if self.domain is SavedCommandDomain.ToolAcquisition:
            from .desktop_tool_acquisition import ToolAcquisitionRun
            self.service = ToolAcquisitionRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.OfflinePreflight:
            from .desktop_preflight import OfflinePreflightRun
            self.service = OfflinePreflightRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.AndroidBuild:
            from ._desktop_android_build_protocol import AndroidBuildFrames
            from .desktop_android_build import AndroidBuildRun
            self._require(self._android_frames is None)
            self._android_frames = AndroidBuildFrames(self.request)
            self.service = AndroidBuildRun(self.request, self.guard, self.input)
            from ._desktop_android_build_protocol import candidate_create
            if candidate_create(self.request.context):
                from .local_candidate_create import CandidateCreateRun
                CandidateCreateRun(self)
        elif self.domain is SavedCommandDomain.ProjectRecovery:
            from .desktop_project_recovery import ProjectRecoveryRun
            self.service = ProjectRecoveryRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.IOSArchive:
            from ._desktop_ios_archive_protocol import IOSArchiveFrames
            from .desktop_ios_archive import IOSArchiveRun
            self._require(self._ios_frames is None)
            self._ios_frames = IOSArchiveFrames(self.request)
            self.service = IOSArchiveRun(self.request, self.guard, self.input)
            from ._desktop_ios_archive_protocol import candidate_create
            if candidate_create(self.request.context):
                from .local_ios_candidate_create import IOSCandidateCreateRun
                IOSCandidateCreateRun(self)
        elif self.domain is SavedCommandDomain.ArtifactInspection:
            from .desktop_artifact_inspection import ArtifactInspectionRun
            self.service = ArtifactInspectionRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.AppleProvisioning:
            from .desktop_apple_provisioning import AppleProvisioningRun
            self.service = AppleProvisioningRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.LocalStorePreflight:
            from .desktop_store_preflight import StorePreflightRun
            self.service = StorePreflightRun(self.request, self.guard, self.input)
        elif self.domain is SavedCommandDomain.LocalStoreReconcile:
            from .local_store_reconcile import LocalStoreReconcileRun
            self.service=LocalStoreReconcileRun(self.request,self.guard,self.input)
        elif self.domain is SavedCommandDomain.LocalStoreExecute:
            from .local_store_execute import LocalStoreExecuteRun
            self.service=LocalStoreExecuteRun(self.request,self.guard,self.input)
        elif self.domain is SavedCommandDomain.LocalStorePrepare:
            from .local_store_prepare import LocalStorePrepareRun
            self.service=LocalStorePrepareRun(self.request,self.guard,self.input)
        elif self.domain is SavedCommandDomain.LocalReleaseHistory:
            pass  # Construct the exact fixed local service immediately below.
        else:
            self._require(False)
        if self.domain is SavedCommandDomain.LocalReleaseHistory:
            from .local_release_history import LocalHistoryRun
            self.service = LocalHistoryRun(self.request, self.guard, self.input)
        self.write(self._response("accepted", {"schemaVersion": 1, "context": dict(self.request.context)}))
        self.service.run()
        if self.candidate is not None:self.candidate.finish_build()

    def terminal(self) -> None:
        self._require(self.request is not None and self.service is not None)
        self.write(self._response("terminal", self.service.terminal()), terminal=True)

    def close_output(self) -> None:
        first: BaseException | None = None
        for slot in (self.error_output, self.output):
            if not slot.owned or slot.close_claimed:
                continue
            slot.close_claimed = True
            try:
                value = os.fstat(slot.number)
                self._require(slot.identity is not None
                              and (value.st_dev, value.st_ino, value.st_mode) == slot.identity)
                os.close(slot.number)  # One original attempt, never numeric retry.
                slot.closed = True
            except BaseException as error:
                self.input.failure_observed()  # Input may already be removed; F still belongs to this engine.
                self.guard._abort(error)
                if first is None:
                    first = error
        if first is not None:
            raise first

    def _service_resources_closed(self) -> bool:
        if self.domain is SavedCommandDomain.OfflinePreflight:
            return self.service is None or self.service.budget.closed
        if self.domain is SavedCommandDomain.ProjectRecovery:
            return self.input.resources_closed()
        self._require(self.domain in (SavedCommandDomain.ToolAcquisition, SavedCommandDomain.AndroidBuild, SavedCommandDomain.IOSArchive, SavedCommandDomain.ArtifactInspection, SavedCommandDomain.AppleProvisioning, SavedCommandDomain.LocalStorePreflight, SavedCommandDomain.LocalReleaseHistory, SavedCommandDomain.LocalStorePrepare, SavedCommandDomain.LocalStoreExecute, SavedCommandDomain.LocalStoreReconcile))
        if self.service is None and self.input.operation is None:
            # A constructor's lost handoff must not discard an already-bound
            # original operation, even though no terminal can then be emitted.
            return True
        operation = self.input.require_operation()
        self._require(self.service is None or self.service.operation is operation)
        closed = operation.closed()
        if self.candidate is not None:
            closed=closed and self.candidate.originals_closed() and self.candidate.input.closed
        self._require(type(closed) is bool)
        return closed

    def retain_unknown(self) -> None:
        try:
            incomplete = (self.guard.lifetime_ledger.fatal or not self.input.closed
                          or not self._service_resources_closed()
                          or any(slot.owned and not slot.closed for slot in (self.output, self.error_output)))
        except BaseException as error:
            self.guard._abort(error)
            incomplete = True
        if incomplete and self not in _RETAINED:
            _RETAINED.append(self)


def run_engine(engine: _SavedCommandEngine) -> int:
    if engine.domain is SavedCommandDomain.ToolAcquisition:
        from ._desktop_tool_acquisition_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.OfflinePreflight:
        from ._desktop_preflight_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.AndroidBuild:
        from ._desktop_android_build_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.ProjectRecovery:
        from ._desktop_project_recovery_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.IOSArchive:
        from ._desktop_ios_archive_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.ArtifactInspection:
        from ._desktop_artifact_inspection_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.AppleProvisioning:
        from ._desktop_apple_provisioning_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.LocalStorePreflight:
        from ._desktop_store_preflight_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.LocalStoreReconcile:
        from ._desktop_store_reconcile_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.LocalStoreExecute:
        from ._desktop_store_execute_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.LocalStorePrepare:
        from ._desktop_store_prepare_engine import _Engine as ExpectedEngine
    elif engine.domain is SavedCommandDomain.LocalReleaseHistory:
        from ._desktop_local_history_engine import _Engine as ExpectedEngine
    else:
        raise ValueError("Invalid original saved-command engine")
    if type(engine) is not ExpectedEngine:
        raise ValueError("Invalid original saved-command engine")
    scope = CleanupScope(engine.guard, engine.cleanup, owns_cancellation=True, first_primary=True)
    try:
        try:
            try:
                with scope:
                    try:
                        engine.run()
                    except BaseException as error:
                        try:
                            # Even a failure before source installation has an
                            # original F; service primary precedes its cleanup.
                            engine.remember(error)
                        except BaseException as diagnostic:
                            engine.guard._abort(diagnostic)
                        raise
            finally:
                scope.__exit__(*sys.exc_info())  # Required even if with-exit dispatch loses its return.
        except BaseException as error:
            engine.remember(error)
        engine.terminal()
        engine.close_output()
        engine.retain_unknown()
        return 0  # Typed negative/unknown is not a successful whole native run.
    except BaseException as error:
        try:
            engine.remember(error)  # F precedes even output-only cleanup.
        except BaseException as diagnostic:
            engine.guard._abort(diagnostic)
        try:
            engine.close_output()
        except BaseException:
            pass  # No replay of an already claimed descriptor close.
        engine.retain_unknown()
        return 78
