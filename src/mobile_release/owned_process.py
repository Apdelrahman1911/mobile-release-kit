"""Bounded synchronous commands with owned descendants and parent-death cleanup.

This is private trusted-child IPC, not artifact authenticity. Shared OS services
and hostile same-UID process-group escapes are not a containment guarantee.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from pathlib import Path

from typing import TYPE_CHECKING

from .cancellation import DefaultCancellation

if TYPE_CHECKING:
    from ._command_process import AccountExecutionScope, CommandCallEvidence, JournalledCommandBinding
from .errors import CredentialError, ValidationError

REQUEST_LIMIT = 2 * 1024 * 1024
OUTPUT_LIMIT = 16 * 1024 * 1024
PRIVATE_OUTPUT_LIMIT = 2 * 1024 * 1024


class ProcessError(ValidationError, CredentialError):
    """No complete command result; dispatch/containment must not be guessed."""

    def __init__(self, message: str, *, dispatched: bool = False, contained: bool = True,
                 cleanup_complete: bool = True, owner_failure_mask: int | None = None):
        super().__init__(message)
        self.dispatched, self.contained = dispatched, contained
        self.cleanup_complete = cleanup_complete
        # Optional closed predicate DATA from this original owner's final
        # incomplete-result exception, never output or a lifetime capability.
        self.owner_failure_mask = owner_failure_mask
        self.owner_finality_diagnostic = None  # Optional DATA, never lifetime authority.

    @property
    def fatal(self) -> bool:
        """Group absence alone does not discharge handles or cancellation ownership."""
        return not self.contained or not self.cleanup_complete


class ProcessCleanupError(ProcessError):
    """Abort further work, even when the command group itself is already absent."""

    def __init__(self, message: str, *, dispatched: bool = False, contained: bool = True):
        super().__init__(message, dispatched=dispatched, contained=contained, cleanup_complete=False)


class ProcessOutcomeUnknown(ProcessError):
    """Settled producers do not prove which side of exec a signal reached."""


class ProcessInterrupted(KeyboardInterrupt):
    def __init__(self, *, dispatched: bool, contained: bool):
        super().__init__()
        self.dispatched, self.contained = dispatched, contained


def preserve_lifetime_error(
    error: ProcessError, *, previous: BaseException | None = None,
    dispatched: bool = False, contained: bool = True,
) -> ProcessError:
    """Later cleanup/handler errors cannot erase an earlier typed lifetime result.

    Combine only explicit observations, never error text. Python retains the
    active exception as context even when a finally/handler raises a new one.
    This also preserves cancellation dispatch across a failing cleanup.
    """
    pending, seen = [error, previous], set()
    cleanup_complete = True
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, (ProcessError, ProcessInterrupted)):
            dispatched = dispatched or current.dispatched
            contained = contained and current.contained
            if isinstance(current, ProcessError):
                cleanup_complete = cleanup_complete and current.cleanup_complete
        pending.extend((current.__context__, current.__cause__))
    error.dispatched, error.contained = dispatched, contained
    error.cleanup_complete = cleanup_complete
    return error


def fatal_lifetime_error(error: BaseException | None, message: str) -> ProcessError | None:
    """Recover typed fatal facts hidden by a later ordinary cleanup exception.

    A generic exception alone proves no process/handle uncertainty. Callers that
    catch and continue independent cleanup must also retain prior nonfatal facts
    explicitly: ExitStack.close() can detach callback exception contexts.
    """
    if error is None:
        return None
    observed = error if isinstance(error, ProcessError) else ProcessError(message)
    preserve_lifetime_error(observed, previous=error)
    return observed if observed.fatal else None


def _json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _pairs(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate command control")
        result[key] = value
    return result


def _parse(content: bytes) -> dict:
    result = json.loads(content, object_pairs_hook=_pairs,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if type(result) is not dict:
        raise ValueError("invalid command control")
    return result


def _valid_request(value: dict) -> None:
    if set(value) != {"argv", "cwd", "capture", "limit"}:
        raise ValueError("invalid command request")
    args = value["argv"]
    if (type(args) is not list or not 0 < len(args) <= 4096
            or any(type(arg) is not str or "\x00" in arg or len(arg) > REQUEST_LIMIT for arg in args)
            or not args[0] or type(value["cwd"]) is not str
            or not os.path.isabs(value["cwd"]) or "\x00" in value["cwd"]
            or type(value["capture"]) is not bool or type(value["limit"]) is not int
            or not 0 < value["limit"] <= OUTPUT_LIMIT):
        raise ValueError("invalid command request")



class _WindowsJobObject:
    """Win32 Job Object with KILL_ON_JOB_CLOSE for full descendant tree containment."""

    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._kernel32 = kernel32
        self._handle: int | None = None

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        self._handle = int(job)
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            wintypes.HANDLE(self._handle),
            self.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise OSError(err, "SetInformationJobObject failed")

    def assign(self, process_handle: int) -> bool:
        if self._handle is None:
            return False
        return bool(self._kernel32.AssignProcessToJobObject(
            self._wintypes.HANDLE(self._handle),
            self._wintypes.HANDLE(process_handle),
        ))

    def terminate(self, exit_code: int = 1) -> bool:
        if self._handle is None:
            return False
        return bool(self._kernel32.TerminateJobObject(
            self._wintypes.HANDLE(self._handle), exit_code,
        ))

    def close(self) -> None:
        if self._handle is not None:
            handle = self._handle
            self._handle = None
            self._kernel32.CloseHandle(self._wintypes.HANDLE(handle))


def _run_owned_windows(
    argv: Sequence[str], *, environ: Mapping[str, str] | None, cwd: Path | None,
    timeout: int, capture: bool, text: bool, output_limit: int,
    cancellation: DefaultCancellation | None, on_start: Callable[[int], None] | None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """Bounded Windows subprocess runner with Win32 Job Object tree containment; zero shell=True/cmd.exe."""
    args = list(argv)
    if type(timeout) is not int or not 1 <= timeout <= 86400 or type(text) is not bool:
        raise ProcessError("invalid command timeout or text mode")
    if on_start is not None and not callable(on_start):
        raise ProcessError("invalid command start callback")
    resolved_cwd = str(Path.cwd() if cwd is None else cwd.absolute())
    try:
        _valid_request({"argv": args, "cwd": resolved_cwd, "capture": capture, "limit": output_limit})
    except ValueError as error:
        raise ProcessError(str(error)) from None
    env = None if environ is None else dict(environ)
    if env is not None and not all(type(k) is str and type(v) is str and "\x00" not in k and "\x00" not in v for k, v in env.items()):
        raise ProcessError("invalid command environment")
    if cancellation is not None:
        cancellation.check()

    def _drain(stream, sink: list[bytes], budget: list[int], lock: threading.Lock, exceeded: list[bool]) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                with lock:
                    if budget[0] + len(chunk) > output_limit:
                        exceeded[0] = True
                        break
                    budget[0] += len(chunk)
                    sink.append(chunk)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    proc: subprocess.Popen[bytes] | None = None
    job: _WindowsJobObject | None = None
    job_assigned = False
    dispatched = False
    already_terminated = False
    threads_joined = False
    uncontained = False
    threads: list[threading.Thread] = []
    pipe_threads: dict[int, threading.Thread] = {}

    def _defer():
        return cancellation.deferred(check_on_exit=False) if cancellation is not None else nullcontext()

    def _mark_uncontained() -> None:
        nonlocal uncontained
        uncontained = True
        if cancellation is not None:
            cancellation.lifetime_ledger._command_contained = False
            cancellation.lifetime_ledger._abort()

    def _terminate_tree() -> bool:
        nonlocal proc, job, job_assigned
        if proc is None:
            return True
        if proc.poll() is not None and not job_assigned:
            return True
        contained_ok = True
        try:
            if job is not None and job_assigned:
                if not job.terminate(1):
                    contained_ok = False
            else:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            contained_ok = False
        return contained_ok

    try:
        job = _WindowsJobObject()
        proc = subprocess.Popen(
            args,
            shell=False,
            cwd=resolved_cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        dispatched = True
        if cancellation is not None:
            cancellation.lifetime_ledger._commands += 1
            cancellation.lifetime_ledger._command_dispatched = True
        raw_handle = getattr(proc, "_handle", None)
        if raw_handle is not None and job.assign(int(raw_handle)):
            job_assigned = True
        elif proc.poll() is None:
            # Fail closed if a live child could not be bound to the Job Object.
            with _defer():
                contained = _terminate_tree()
                already_terminated = True
                if not contained:
                    _mark_uncontained()
            raise ProcessError(
                "owned command could not be contained in a Windows job object",
                dispatched=True, contained=contained, cleanup_complete=contained,
            )
        if on_start is not None:
            on_start(proc.pid)
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        budget = [0]
        exceeded = [False]
        lock = threading.Lock()
        if capture and proc.stdout is not None:
            t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks, budget, lock, exceeded), daemon=True)
            threads.append(t_out)
            pipe_threads[id(proc.stdout)] = t_out
        if capture and proc.stderr is not None:
            t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks, budget, lock, exceeded), daemon=True)
            threads.append(t_err)
            pipe_threads[id(proc.stderr)] = t_err
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        stopped_reason: str | None = None
        while proc.poll() is None:
            if cancellation is not None:
                try:
                    cancellation.check()
                except KeyboardInterrupt:
                    stopped_reason = "cancelled"
                    break
                if cancellation.cancelled:
                    stopped_reason = "cancelled"
                    break
            if exceeded[0]:
                stopped_reason = "output-limit"
                break
            if time.monotonic() >= deadline:
                stopped_reason = "timeout"
                break
            time.sleep(0.02)
        if stopped_reason is not None or proc.poll() is None:
            if stopped_reason is None:
                if cancellation is not None and cancellation.cancelled:
                    stopped_reason = "cancelled"
                elif exceeded[0]:
                    stopped_reason = "output-limit"
                else:
                    stopped_reason = "timeout"
            with _defer():
                contained = _terminate_tree()
                already_terminated = True
                if not contained:
                    _mark_uncontained()
                for thread in threads:
                    thread.join(timeout=2)
                    if thread.is_alive():
                        contained = False
                        _mark_uncontained()
                threads_joined = True
            if stopped_reason == "cancelled":
                raise ProcessInterrupted(dispatched=True, contained=contained)
            message = ("owned command exceeded output limit" if stopped_reason == "output-limit"
                       else "owned command exceeded its original deadline")
            raise ProcessError(message, dispatched=True, contained=contained, cleanup_complete=contained)
        # Ensure any lingering descendants in the Job Object are terminated once the root exits.
        with _defer():
            job_contained = True
            if job_assigned and not job.terminate(0):
                job_contained = False
                _mark_uncontained()
            already_terminated = True
            threads_contained = True
            for thread in threads:
                thread.join(timeout=5)
                if thread.is_alive():
                    threads_contained = False
                    _mark_uncontained()
            threads_joined = True
        if not job_contained or not threads_contained:
            raise ProcessError(
                "owned command descendants or output drain did not settle",
                dispatched=True, contained=False, cleanup_complete=False,
            )
        if exceeded[0]:
            raise ProcessError("owned command exceeded output limit", dispatched=True, contained=True)
        raw_out = b"".join(out_chunks) if capture else None
        raw_err = b"".join(err_chunks) if capture else None
        if capture and text:
            stdout_val: str | bytes | None = raw_out.decode("utf-8", errors="replace") if raw_out is not None else ""
            stderr_val: str | bytes | None = raw_err.decode("utf-8", errors="replace") if raw_err is not None else ""
        else:
            stdout_val, stderr_val = raw_out, raw_err
        return subprocess.CompletedProcess(args, proc.returncode, stdout_val, stderr_val)
    except BaseException as error:
        contained = not uncontained
        try:
            with _defer():
                if proc is not None and not already_terminated and (job_assigned or proc.poll() is None):
                    if not _terminate_tree():
                        contained = False
                        _mark_uncontained()
                    already_terminated = True
                if not threads_joined:
                    for thread in threads:
                        if thread.is_alive():
                            thread.join(timeout=2)
                            if thread.is_alive():
                                contained = False
                                _mark_uncontained()
                    threads_joined = True
        except BaseException:
            _mark_uncontained()
            raise
        if not contained:
            _mark_uncontained()
        if isinstance(error, ProcessError):
            if dispatched:
                error.dispatched = True
            if not contained:
                error.contained = False
                error.cleanup_complete = False
            raise
        if isinstance(error, ProcessInterrupted):
            if dispatched:
                error.dispatched = True
            if not contained:
                error.contained = False
            raise
        if isinstance(error, OSError):
            raise ProcessError(
                f"owned command failed to execute: {error.strerror or type(error).__name__}",
                dispatched=dispatched, contained=contained, cleanup_complete=contained,
            ) from None
        raise
    finally:
        # Close the Job Object FIRST so JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE fires
        # unconditionally even if an output drain thread is stuck on an inherited pipe.
        if job is not None:
            job.close()
        if proc is not None:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    drainer = pipe_threads.get(id(pipe))
                    if drainer is None or not drainer.is_alive():
                        try:
                            pipe.close()
                        except OSError:
                            pass


def run_owned(
    argv: Sequence[str], *, environ: Mapping[str, str] | None = None, cwd: Path | None = None,
    timeout: int = 30, capture: bool = True, text: bool = True,
    output_limit: int = PRIVATE_OUTPUT_LIMIT,
    cancellation: DefaultCancellation | None = None, on_start: Callable[[int], None] | None = None,
    cleanup: bool = False, execution_scope: AccountExecutionScope | None = None,
    journal_binding: JournalledCommandBinding | None = None,
    _evidence: CommandCallEvidence | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """Run through the original C/A/W owner, including unconditional cleanup.

    ``on_start`` is informational; only an original journal binding's durable
    owner callback can authorize a journalled command. Ordinary results are not
    ownership capabilities. A negative result retains exec-boundary ambiguity.
    ``text=False`` preserves bounded stdout/stderr bytes without UTF-8 decoding;
    this parent-local result choice changes no native protocol or authority.
    """
    from ._command_process import CommandCallEvidence, run_command

    source = None if cancellation is None else getattr(cancellation, "_saved_command_source", None)
    reserved = None if cancellation is None else getattr(cancellation, "_version_allocation_source", None)
    if reserved is not None:
        from .reserved_version_edit import BorrowedReservedVersionInput
        if type(reserved) is BorrowedReservedVersionInput:
            if source is not None or type(cancellation) is not DefaultCancellation:
                raise ValueError("Reserved edit requires its original input")
            reserved.admit_selected(reserved.owner.data.reservation.request)
            reserved.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope, journal_binding=journal_binding, evidence=_evidence)
            timeout, output_limit = reserved.command_limits(timeout, capture, output_limit)
    if source is not None:
        from ._desktop_saved_command_control import SavedCommandDomain, source_domain
        domain = source_domain(source)
        if (type(cancellation) is not DefaultCancellation or cancellation._saved_command_input() is not source
                or source.guard is not cancellation):
            message = ("Offline preflight command has no original input binding"
                       if domain is SavedCommandDomain.OfflinePreflight
                       else "Saved build command has no original input binding")
            raise ValueError(message)
        if domain is SavedCommandDomain.IOSArchive and source.account_lifecycle:
            operation = source.require_operation()
            from ._desktop_ios_signed_operation import SignedIOSOperation
            if type(operation.signing) is not SignedIOSOperation or _evidence is not None or on_start is not None:
                raise ValueError("Signed iOS command lacks its original operation")
            candidate = getattr(operation, "_local_candidate", None)
            if candidate is not None and candidate._source_pending is not None:
                from .local_ios_candidate_source import IOSCandidateComposition
                if type(candidate) is not IOSCandidateComposition or candidate.run.operation is not operation:
                    raise ValueError("Local iOS source lacks its original composition")
                timeout, selected_limit = candidate.source_command(argv, environ=environ, cwd=cwd,
                    timeout=timeout, capture=capture, text=text, cleanup=cleanup, scope=execution_scope,
                    binding=journal_binding, evidence=_evidence, on_start=on_start)
                if output_limit != selected_limit:
                    raise ValueError("Local iOS source capture differs")
                return run_command(argv, environ=environ, cwd=cwd, timeout=timeout, capture=capture, text=text,
                    output_limit=selected_limit, cancellation=cancellation, on_start=None,
                    cleanup=False, execution_scope=None, journal_binding=None)
            with operation.signing.command(argv, environ=environ, cwd=cwd, timeout=timeout, capture=capture,
                    text=text, output_limit=output_limit, cleanup=cleanup, scope=execution_scope,
                    binding=journal_binding) as (selected, environment, timeout, output_limit):
                return run_command(selected, environ=environment, cwd=cwd, timeout=timeout, capture=capture, text=text,
                    output_limit=output_limit, cancellation=cancellation, on_start=None,
                    cleanup=cleanup and not source.recovery,
                    execution_scope=execution_scope, journal_binding=journal_binding)
        if cleanup:
            raise ValueError("Saved command cleanup has no original signed account owner")
        if domain is SavedCommandDomain.GenerateUploadKey:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.GitRemote:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.GitLocal:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.GitRead:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.GitHubAuth:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.VersionAllocationSource:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope,
                journal_binding=journal_binding, evidence=_evidence)
        if domain is SavedCommandDomain.AppleProvisioning:
            source.require_operation().command_arguments(argv, environ=environ, cwd=cwd,
                capture=capture, text=text, output_limit=output_limit, on_start=on_start,
                cleanup=cleanup, execution_scope=execution_scope, journal_binding=journal_binding, evidence=_evidence)
        if domain in (SavedCommandDomain.LocalStorePreflight,SavedCommandDomain.LocalStorePrepare,SavedCommandDomain.LocalStoreExecute,SavedCommandDomain.LocalStoreReconcile):
            source.require_operation().command_arguments(argv, capture=capture, evidence=_evidence)
        timeout, output_limit = source.command_limits(timeout, capture, output_limit)
        if domain in (SavedCommandDomain.LocalStorePrepare,SavedCommandDomain.LocalStoreExecute,SavedCommandDomain.LocalStoreReconcile) and _evidence is not None:
            if type(_evidence) is not CommandCallEvidence:raise ValueError("Store prepare requires its original lane")
            _evidence._cap_local_store(source,timeout=timeout)
        if domain is SavedCommandDomain.LocalStorePreflight and _evidence is not None:
            if type(_evidence) is not CommandCallEvidence:
                raise ValueError("Store access requires its original readback record")
            _evidence._cap_store_preflight(source, timeout=timeout)
        # Complete nonzero results remain ordinary policy DATA. This seam
        # changes neither the C/A/W owner nor its original cleanup allowance.
    if sys.platform == "win32":
        if cleanup or execution_scope is not None or journal_binding is not None or _evidence is not None:
            raise ProcessError(
                "unsupported Windows owned-command cleanup or scope argument",
                dispatched=False, contained=True,
            )
        return _run_owned_windows(argv, environ=environ, cwd=cwd, timeout=timeout, capture=capture,
                                  text=text, output_limit=output_limit, cancellation=cancellation,
                                  on_start=on_start)
    return run_command(argv, environ=environ, cwd=cwd, timeout=timeout, capture=capture, text=text,
                       output_limit=output_limit, cancellation=cancellation, on_start=on_start,
                       cleanup=cleanup, execution_scope=execution_scope, journal_binding=journal_binding,
                       _evidence=_evidence)
