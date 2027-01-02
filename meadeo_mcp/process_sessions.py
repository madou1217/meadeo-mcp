"""One manager per authenticated agent epoch. No operation accepts an OS PID."""
from contextlib import ExitStack
from datetime import datetime, timezone
import os
try:
    import pwd
except ImportError:
    pwd = None
import select
import signal
import selectors
import subprocess
import sys
import threading
import time
import uuid

from .file_tools import FileError, descend, parts, verify_directory
from .process_reservations import ReservationBook
from . import execution_lease, m9_protocol, os_sandbox, process_observer
from .process_output import Output
from .agent_protocol import audit
from .server.state import checked_file


# No preexec_fn in a threaded agent. fchdir and consume the descriptor in a
# clean interpreter. The command is exactly one argv element, never formatting.
ENTER = '''import sys
if sys.flags.optimize: raise SystemExit(126)
import os,time
cwd, status = map(int, sys.argv[1:3]); os.set_inheritable(status, False)
try:
 os.fchdir(cwd); os.close(cwd)
 if time.time() >= int(sys.argv[4]):
  os.write(status,b'L'); os._exit(126)
 os.execv('/bin/sh',['sh','-c',sys.argv[3]])
except BaseException:
 os.write(status,b'!'); os._exit(126)
'''

_CHILD_EXIT_CODES = tuple(getattr(os, name) for name in ("CLD_EXITED", "CLD_KILLED", "CLD_DUMPED")
                          if hasattr(os, name))


def _child_exited(status, pid):
    return bool(status and status.si_pid == pid
                and getattr(status, "si_code", None) in _CHILD_EXIT_CODES)


class Session:
    def __init__(self, task, cid, private, m16=None):
        self.p = None
        self.lease = task['leaseExpiresAt']
        self.private, self.marker = private, 'process-obligation-' + cid
        self.m16 = m16
        self.ready = threading.Event()
        self.adopted = False
        self.delivery = 'pending'
        self.start_error = None
        namespace = m16['namespace'] if m16 is not None else None
        self.key = (task['workspaceId'], task['workspaceRevision'], task['subject'], namespace)
        self.sid, self.cid = str(uuid.uuid4()), cid
        self.uid = os.geteuid()
        binding = task.get("startBinding") if isinstance(task, dict) else None
        self.start_binding = binding if isinstance(binding, dict) else None
        self.execution_id = binding.get("executionId") if self.start_binding else None
        self.lineage_id = binding.get("lineageId") if self.start_binding else None
        self.revision = binding.get("revision") if self.start_binding else None
        self.root_call_id = binding.get("rootCallId") if self.start_binding else cid
        self.supervisor_id = binding.get("supervisorId") if self.start_binding else None
        self.device_epoch = binding.get("deviceEpoch") if self.start_binding else None
        self.leader_start = None
        self.identity_verified = False
        self.control_lock = threading.RLock()
        self.signal_lock = threading.Lock()
        self.control_state = "running"
        self.barrier = None
        self.cancel_owned = False
        self.cancel_signals = []
        self.delivery_signals = []
        self.control_capability = (m9_protocol.CAPABILITY
                                   if self.start_binding is not None and process_observer.available()
                                   else "unsupported")
        self.started = datetime.now(timezone.utc).isoformat()
        self.deadline = time.monotonic() + task['arguments'].get('run_timeout_ms',300000)/1000
        self.done, self.stop = threading.Event(), threading.Event()
        self.lock = threading.RLock()
        self.reason = self.rc = self.finished = None
        self.gone = False
        self.outputs = {name:Output() for name in ('stdout','stderr')}
        self.abort_drain = threading.Event()
        self.reader_ready = threading.Event()
        self.reader = threading.Thread(target=self.drain,daemon=True)
        self.writer = threading.Lock()
        self.final_stamp = None
        self.notified = self.published = False
        self.next_notice = 0.0
        self.notice_interval = 1.0

    @property
    def visible(self):
        return self.delivery == 'delivered'

    def own(self, cwd, names, command, admission, release):
        # This thread is started before Popen. It owns the duplicated cwd,
        # child and marker even if the caller stops waiting for the handshake.
        marked = False
        try:
            with ExitStack() as stack:
                stack.callback(os.close, cwd)
                r, w = os.pipe()
                stack.callback(os.close, r)
                with ExitStack() as launch:
                    launch.callback(os.close, w)
                    os.close(checked_file(self.private, self.marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, strict=True))
                    marked = True
                    os.fsync(self.private)
                    with admission() as approved:
                        try:
                            verify_directory(approved, names, cwd)
                        except (FileError, OSError):
                            raise FileError('invalid_cwd') from None
                        if self.stop.is_set() or time.monotonic() >= self.deadline:
                            raise FileError('process_start_failed')
                        execution_lease.check(self.lease)
                        python_args = ['-IS', '-c', ENTER, str(cwd), str(w), command, str(self.lease)]
                        if self.m16 is not None:
                            argv = os_sandbox.command(self.m16['profile'], python_args)
                            env = os_sandbox.minimal_env(self.m16['base'])
                        else:
                            argv = [sys.executable, *python_args]
                            home = os.environ.get('HOME') or pwd.getpwuid(os.geteuid()).pw_dir
                            path = ':'.join(dict.fromkeys(filter(None, [
                                os.environ.get('PATH'), '/opt/homebrew/bin', '/opt/homebrew/sbin',
                                '/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin',
                                home + '/.local/bin', home + '/go/bin'])))
                            env = {'PATH': path, 'HOME': home, 'USER': pwd.getpwuid(os.geteuid()).pw_name,
                                   'LANG': 'en_US.UTF-8', 'LC_ALL': 'en_US.UTF-8'}
                        self.p = subprocess.Popen(argv,
                            env=env,
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,
                            pass_fds=(cwd,w),start_new_session=True,umask=0o077)
                if self.start_binding is not None:
                    for _ in range(20):
                        identity = process_observer.group_identity(self.p.pid, self.uid)
                        if identity and identity.get("leaderStart") and identity.get("pgid") == self.p.pid:
                            self.leader_start = identity["leaderStart"]
                            break
                        if self.stop.wait(.01):
                            break
                os.set_blocking(self.p.stdin.fileno(), False)
                self.reader.start()
                if (not self.reader_ready.wait(1) or not select.select([r], [], [], 1)[0]
                        or self.stop.is_set()):
                    raise FileError('process_start_failed')
                status = os.read(r, 1)
                if status:
                    raise FileError('execution_lease_expired' if status == b'L' else 'process_start_failed')
                audit('process.started',session_id=self.sid,start_call_id=self.cid,
                      worker=self.p.pid,pgid=self.p.pid,uid=os.geteuid())
                if self.leader_start is not None:
                    settled, _ = process_observer.owned_group_settled(
                        self.p.pid, self.uid, self.leader_start)
                    self.identity_verified = settled in ("running", "stopped")
                if self.start_binding is not None and not self.identity_verified:
                    audit('process.identity_unverified', session_id=self.sid,
                          start_call_id=self.cid, worker=self.p.pid)
                self.adopted = True
        except Exception as exc:
            if isinstance(exc, FileError) and str(exc) in ('workspace_reregistration_required', 'invalid_cwd', 'workspace_registration_changed', 'execution_lease_expired'):
                self.start_error = str(exc)
            self.stop.set()
            audit('process.handoff_failed',session_id=self.sid,start_call_id=self.cid,
                  worker=self.p.pid if self.p else None,error=type(exc).__name__)
        finally:
            if self.adopted:
                self.ready.set()
            try:
                if self.p is not None:
                    self.collect()
                elif marked:
                    os.unlink(self.marker, dir_fd=self.private)
                    os.fsync(self.private)
                    self.gone = True
                else:
                    # O_EXCL/ACL failure may leave a marker we do not own.
                    try:
                        os.stat(self.marker, dir_fd=self.private, follow_symlinks=False)
                    except FileNotFoundError:
                        self.gone = True
            except Exception as exc:
                audit('process.cleanup_unconfirmed', start_call_id=self.cid,
                      operation='owner_cleanup', error=type(exc).__name__)
            finally:
                with self.lock:
                    if self.finished is None:
                        self.finished = time.monotonic()
                        self.final_stamp = datetime.now(timezone.utc).isoformat()
                    self.done.set()
                self.ready.set()
                release(self)

    def write(self,args,check_lease):
        import select
        data = args['input'].encode(); wrote=0; code=None
        until=time.monotonic()+min(.35,args.get('timeout_ms',1000)/1000)
        with self.lock:
            blocked = self.barrier
        if blocked is not None:
            return 0, ('process_cancelled' if blocked == 'cancel' else 'stdin_paused')
        if not self.writer.acquire(blocking=False):
            return 0,'stdin_busy'
        try:
            with self.lock:
                blocked = self.barrier
            if blocked is not None:
                code = 'process_cancelled' if blocked == 'cancel' else 'stdin_paused'
            elif self.p.stdin.closed or self.done.is_set():
                code='stdin_closed'
            else:
                fd=self.p.stdin.fileno()
                while wrote<len(data):
                    if not select.select([],[fd],[],max(0,until-time.monotonic()))[1]:
                        code='stdin_partial'; break
                    try:
                        check_lease()
                        wrote+=os.write(fd,data[wrote:])
                    except BlockingIOError:
                        if time.monotonic()>=until:
                            code='stdin_partial'; break
                if args.get('close_stdin') and not code:
                    check_lease()
                    self.p.stdin.close()
        except FileError as exc:
            code = str(exc)
        except OSError:
            code='stdin_partial' if wrote else 'stdin_closed'
        finally:
            self.writer.release()
        return wrote,code

    def drain(self):
        try:
            with ExitStack() as pipes:
                for name in self.outputs:
                    pipes.enter_context(getattr(self.p, name))
                selector = pipes.enter_context(selectors.DefaultSelector())
                for name in self.outputs:
                    stream = getattr(self.p, name)
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, name)
                self.reader_ready.set()
                while selector.get_map() and not self.abort_drain.is_set():
                    for key, _ in selector.select(.05):
                        data = os.read(key.fd, 32768)
                        with self.lock:
                            if data:
                                self.outputs[key.data].append(data)
                            else:
                                self.outputs[key.data].closed = True
                                selector.unregister(key.fileobj)
        except Exception as exc:
            self.stop.set()
            audit('process.stream_failed', start_call_id=self.cid, error=type(exc).__name__)

    def page(self,args):
        stream=args.get('stream','both')
        with self.lock:
            return {**self.summary(), **{k:o.page(args) for k,o in self.outputs.items() if stream in (k,'both')}}

    def _control_caps(self):
        if self.start_binding is None or not process_observer.available():
            return None
        return m9_protocol.parse_capabilities(m9_protocol.capability_header())

    def _capability_label(self):
        return m9_protocol.capability_label(self._control_caps())

    def _group_control_state(self):
        if self.p is None:
            return ("gone" if self.gone else "unknown"), None
        if self.done.is_set():
            return ("gone" if self.gone else "unknown"), None
        if not self.identity_verified or self.leader_start is None:
            return "unknown", None
        return process_observer.owned_group_settled(self.p.pid, self.uid, self.leader_start)

    def _control_error(self, handle, code, reason=None, *, group_state="unknown",
                       group_gone=False, unrecoverable_reason=None):
        capability = self._capability_label()
        if code == "control_unsupported":
            capability = "unsupported"
        return m9_protocol.error_result(
            handle, code=code, reason=reason, unrecoverable_reason=unrecoverable_reason,
            capability=capability, group_state=group_state, group_gone=group_gone)

    def _control_unknown(self, handle, code, reason):
        return m9_protocol.unknown_result(
            handle, code=code, reason=reason, capability=self._capability_label())

    def _output_boundary_snapshot(self):
        # The reader thread may still be draining bytes that were already in the
        # pipes when the group stopped. Wait for a short stable window first.
        last = None
        stable = 0
        until = time.monotonic() + .3
        while True:
            with self.lock:
                total = (self.outputs["stdout"].total, self.outputs["stderr"].total)
            if total == last:
                stable += 1
            else:
                stable, last = 0, total
            if stable >= 2 or time.monotonic() >= until:
                break
            time.sleep(.02)
        with self.lock:
            snapshots = {name: output.snapshot() for name, output in self.outputs.items()}
        return m9_protocol.output_boundary(snapshots["stdout"], snapshots["stderr"]), snapshots

    def _pause_locked(self, handle):
        with self.lock:
            if self.barrier == "cancel":
                return self._control_error(handle, "control_cancelled", "cancel_in_progress"), []
            self.barrier = "pause"
        acquired = self.writer.acquire(timeout=.75)
        if acquired:
            self.writer.release()
        state, _ = self._group_control_state()
        if state == "gone":
            return self._control_error(handle, "process_terminal" if self.done.is_set() else "process_gone",
                                       "group_gone", group_state="gone", group_gone=True), []
        if self.done.is_set():
            return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
        if state == "identity_changed":
            with self.lock:
                if self.barrier == "pause":
                    self.barrier = None
            return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                       unrecoverable_reason="group_identity_changed"), []
        if state == "unknown":
            with self.lock:
                if self.barrier == "pause":
                    self.barrier = None
            return self._control_unknown(handle, "unable_to_confirm", "group_identity_unavailable"), []
        if state == "stopped" and self.control_state == "paused":
            return self._control_error(handle, "already_paused", "group_already_paused",
                                       group_state="stopped"), []
        with self.signal_lock:
            state, _ = self._group_control_state()
            if state == "gone":
                return self._control_error(handle, "process_terminal" if self.done.is_set() else "process_gone",
                                           "group_gone", group_state="gone", group_gone=True), []
            if state == "identity_changed":
                return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                           unrecoverable_reason="group_identity_changed"), []
            if state not in ("running", "stopped"):
                return self._control_unknown(handle, "unable_to_confirm", "group_state_unconfirmed"), []
            try:
                os.killpg(self.p.pid, signal.SIGSTOP)
            except ProcessLookupError:
                return self._control_error(handle, "process_gone", "group_gone",
                                           group_state="gone", group_gone=True), []
            except PermissionError:
                return self._control_unknown(handle, "signal_failed", "sigstop_permission_denied"), []
        until = time.monotonic() + 1.5
        while True:
            state, _ = self._group_control_state()
            if state == "stopped" or state in ("gone", "identity_changed", "unknown") or self.done.is_set():
                break
            if time.monotonic() >= until:
                break
            time.sleep(.02)
        if state != "stopped":
            if state == "gone":
                return self._control_error(handle, "process_terminal" if self.done.is_set() else "process_gone",
                                           "group_gone", group_state="gone", group_gone=True), []
            if self.done.is_set():
                return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
            if state == "identity_changed":
                return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                           unrecoverable_reason="group_identity_changed"), []
            return self._control_unknown(handle, "unable_to_confirm", "group_stop_unconfirmed"), []
        boundary, snapshots = self._output_boundary_snapshot()
        with self.lock:
            self.control_state = "paused"
        result = m9_protocol.confirmed_result(
            handle, capability=self._capability_label(), group_state="stopped",
            group_gone=False, signals=("SIGSTOP",), output_boundary_value=boundary)
        return result, snapshots

    def _resume_locked(self, handle):
        state, _ = self._group_control_state()
        if state == "gone":
            return self._control_error(handle, "process_terminal" if self.done.is_set() else "process_gone",
                                       "group_gone", group_state="gone", group_gone=True), []
        if self.done.is_set():
            return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
        if state == "identity_changed":
            return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                       unrecoverable_reason="group_identity_changed"), []
        if state == "unknown":
            return self._control_unknown(handle, "unable_to_confirm", "group_identity_unavailable"), []
        if state == "running":
            with self.lock:
                if self.barrier == "pause":
                    self.barrier = None
                if self.control_state == "paused":
                    self.control_state = "running"
            return self._control_error(handle, "not_paused", "group_running",
                                       group_state="running"), []
        with self.signal_lock:
            state, _ = self._group_control_state()
            if state == "gone":
                return self._control_error(handle, "process_terminal", "group_gone",
                                           group_state="gone", group_gone=True), []
            if self.done.is_set():
                return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
            if state == "identity_changed":
                return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                           unrecoverable_reason="group_identity_changed"), []
            if state != "stopped":
                return self._control_unknown(handle, "unable_to_confirm", "group_state_unconfirmed"), []
            try:
                os.killpg(self.p.pid, signal.SIGCONT)
            except ProcessLookupError:
                return self._control_error(handle, "process_gone", "group_gone",
                                           group_state="gone", group_gone=True), []
            except PermissionError:
                return self._control_unknown(handle, "signal_failed", "sigcont_permission_denied"), []
        until = time.monotonic() + 1.5
        while True:
            state, _ = self._group_control_state()
            if state in ("running", "gone", "identity_changed", "unknown") or self.done.is_set():
                break
            if time.monotonic() >= until:
                break
            time.sleep(.02)
        if state == "running":
            with self.lock:
                self.barrier = None
                self.control_state = "running"
            result = m9_protocol.confirmed_result(
                handle, capability=self._capability_label(), group_state="running",
                group_gone=False, signals=("SIGCONT",))
            return result, []
        if state == "gone":
            return self._control_error(handle, "process_terminal", "group_gone",
                                       group_state="gone", group_gone=True), []
        if self.done.is_set():
            return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
        if state == "identity_changed":
            return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                       unrecoverable_reason="group_identity_changed"), []
        return self._control_unknown(handle, "unable_to_confirm", "group_resume_unconfirmed"), []

    def _cancel_locked(self, handle):
        with self.lock:
            self.barrier = "cancel"
            self.control_state = "cancelling"
        acquired = self.writer.acquire(timeout=.75)
        if acquired:
            self.writer.release()
        state, _ = self._group_control_state()
        if state == "gone":
            return self._control_error(handle, "process_terminal" if self.done.is_set() else "process_gone",
                                       "group_gone", group_state="gone", group_gone=True), []
        if self.done.is_set():
            return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
        if state == "identity_changed":
            return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                       unrecoverable_reason="group_identity_changed"), []
        if state == "unknown":
            return self._control_unknown(handle, "unable_to_confirm", "group_identity_unavailable"), []
        signals_sent = []
        with self.signal_lock:
            state, _ = self._group_control_state()
            if state == "gone":
                return self._control_error(handle, "process_terminal", "group_gone",
                                           group_state="gone", group_gone=True), []
            if self.done.is_set():
                return self._control_unknown(handle, "process_cleanup_unconfirmed", "group_gone_unconfirmed"), []
            if state == "identity_changed":
                return self._control_error(handle, "unrecoverable", "group_identity_changed",
                                           unrecoverable_reason="group_identity_changed"), []
            if state not in ("stopped", "running"):
                return self._control_unknown(handle, "unable_to_confirm", "group_state_unconfirmed"), []
            self.cancel_owned = True
            try:
                if state == "stopped":
                    # A stopped group must not be given an execution opportunity
                    # just to handle SIGTERM. Kill it directly and confirm loss.
                    os.killpg(self.p.pid, signal.SIGKILL)
                    signals_sent.append("SIGKILL")
                    self.cancel_signals = list(signals_sent)
                else:
                    os.killpg(self.p.pid, signal.SIGTERM)
                    signals_sent.append("SIGTERM")
                self.cancel_signals = list(signals_sent)
            except ProcessLookupError:
                self.cancel_owned = False
                return self._control_error(handle, "process_gone", "group_gone",
                                           group_state="gone", group_gone=True), []
            except PermissionError:
                self.cancel_owned = False
                self.cancel_signals = []
                return self._control_unknown(handle, "signal_failed",
                                             "sigkill_permission_denied" if state == "stopped"
                                             else "sigterm_permission_denied"), []
            until = time.monotonic() + .5
            while time.monotonic() < until:
                state, _ = self._group_control_state()
                if state == "gone" or self.done.is_set() or "SIGKILL" in signals_sent:
                    break
                time.sleep(.02)
            state, _ = self._group_control_state()
            if state != "gone" and not self.done.is_set() and "SIGKILL" not in signals_sent:
                try:
                    os.killpg(self.p.pid, signal.SIGKILL)
                    signals_sent.append("SIGKILL")
                    self.cancel_signals = list(signals_sent)
                except PermissionError:
                    return self._control_unknown(handle, "signal_failed", "sigkill_permission_denied"), []
            self.cancel_signals = list(signals_sent)
            self.stop.set()
        finished = self.done.wait(3.0)
        state, _ = self._group_control_state()
        if not finished or state != "gone":
            return self._control_unknown(handle, "group_still_present", "group_gone_unconfirmed"), []
        summary = self.summary()
        result = m9_protocol.confirmed_result(
            handle, capability=self._capability_label(), group_state="gone", group_gone=True,
            signals=signals_sent, exit_code=summary.get("exit_code"), signal_number=summary.get("signal"))
        return result, []

    def apply_control(self, handle):
        """Execute one validated control against this exact owned session."""
        if (self.start_binding is None or handle.get("sessionId") != self.sid
                or handle.get("executionId") != self.execution_id
                or handle.get("lineageId") != self.lineage_id
                or handle.get("revision") != self.revision):
            return self._control_error(handle, "control_binding_mismatch", "session_binding_mismatch"), []
        caps = self._control_caps()
        action = handle.get("action")
        if not m9_protocol.supports(caps, action):
            return self._control_error(handle, "control_unsupported", "executor_capability_unsupported"), []
        with self.control_lock:
            if action == "pause":
                return self._pause_locked(handle)
            if action == "resume":
                return self._resume_locked(handle)
            if action == "cancel":
                return self._cancel_locked(handle)
        return self._control_error(handle, "control_unsupported", "unsupported_action"), []

    def bind_revision(self, frame):
        """Bind a corrected revision to the same live execution after validation."""
        if (self.start_binding is None or frame.get("executionId") != self.execution_id
                or frame.get("sessionId") != self.sid or frame.get("lineageId") != self.lineage_id):
            return m9_protocol.revision_result(
                frame, outcome="denied", code="control_binding_mismatch", reason="session_binding_mismatch",
                capability=self._capability_label(), group_state="unknown", group_gone=False)
        caps = self._control_caps()
        capability = m9_protocol.capability_label(caps)
        with self.control_lock:
            if self.control_state == "cancelling":
                return m9_protocol.revision_result(
                    frame, outcome="denied", code="process_terminal", reason="cancel_in_progress",
                    capability=capability, group_state="unknown", group_gone=False)
            if frame.get("currentRevision") != self.revision or frame.get("newRevision") <= self.revision:
                return m9_protocol.revision_result(
                    frame, outcome="denied", code="control_revision_stale", reason="revision_mismatch",
                    capability=capability, group_state="unknown", group_gone=False)
            state, _ = self._group_control_state()
            if state == "gone" or self.done.is_set():
                return m9_protocol.revision_result(
                    frame, outcome="denied", code="process_terminal", reason="group_gone",
                    capability=capability, group_state="gone", group_gone=True)
            if state == "identity_changed":
                return m9_protocol.revision_result(
                    frame, outcome="denied", code="unrecoverable", reason="group_identity_changed",
                    capability=capability, group_state="unknown", group_gone=False)
            if state not in ("stopped", "running"):
                return m9_protocol.revision_result(
                    frame, outcome="denied", code="unable_to_confirm", reason="group_state_unconfirmed",
                    capability=capability, group_state="unknown", group_gone=False)
            self.revision = frame["newRevision"]
            return m9_protocol.revision_result(
                frame, outcome="confirmed", capability=capability,
                group_state=state, group_gone=False)

    def summary(self):
        with self.lock:
            state, code = 'running', None
            if self.done.is_set():
                if not self.gone:
                    state,code = 'cleanup_unconfirmed','process_cleanup_unconfirmed'
                elif self.reason:
                    state,code = self.reason,'process_'+self.reason
                elif self.rc != 0:
                    state,code = 'failed',('process_signalled' if self.rc < 0 else 'process_nonzero_exit')
                else:
                    state = 'exited'
            return dict(session_id=self.sid,start_call_id=self.cid,pid=self.p.pid,pgid=self.p.pid,uid=os.geteuid(),
                        started_at=self.started,process_state=state,group_gone=self.gone,
                        exit_code=self.rc if self.rc is not None and self.rc>=0 else None,
                        signal=-self.rc if self.rc is not None and self.rc<0 else None,**({'code':code} if code else {}))

    def collect(self):
        # Sole owner of wait/reap. The session leader remains an unreaped child
        # through the final group signal: its group ID cannot have been reused.
        p = self.p
        # Private to this collector until all three pipes and the obligation
        # marker have been settled. summary()/page() must not see half a final.
        rc = reason = None
        gone = False
        try:
            operation = 'observe_child'
            while True:
                try:
                    ended = os.waitid(os.P_PID,p.pid,os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except (InterruptedError,BlockingIOError):
                    ended = None
                if _child_exited(ended, p.pid):
                    break
                if self.stop.is_set() or time.monotonic() >= self.deadline:
                    reason = 'cancelled' if self.stop.is_set() else 'timed_out'
                    break
                self.stop.wait(.01)
            # A managed M9 cancel owns the signal sequence. Normal leader exit,
            # timeout and legacy cancellation are cleaned here under the same
            # signal lock so no second signal sequence races the first.
            with self.signal_lock:
                if not self.cancel_owned:
                    for sig in (signal.SIGTERM,signal.SIGKILL):
                        operation = sig.name
                        try:
                            os.killpg(p.pid,sig)
                            audit('process.group_signal',session_id=self.sid,start_call_id=self.cid,
                                  worker=p.pid,pgid=p.pid,signal=sig.name)
                        except ProcessLookupError:
                            break
                        except PermissionError:
                            # Darwin may return EPERM for a group containing only a
                            # zombie. This is NOT proof of cleanup; reap then verify.
                            ended = os.waitid(os.P_PID,p.pid,os.WEXITED | os.WNOHANG | os.WNOWAIT)
                            if not _child_exited(ended, p.pid):
                                raise
                            break
                        if sig==signal.SIGTERM:
                            time.sleep(.5)
            operation = 'reap_child'
            rc = p.wait(timeout=1)
            operation = 'observe_group'
            until = time.monotonic()+.65
            while True:
                try:
                    os.killpg(p.pid,0)  # read-only, never signal after reap
                except ProcessLookupError:
                    gone = True
                    break
                except PermissionError:
                    # Darwin may temporarily report EPERM while launchd is
                    # reaping the last zombie. Neither EPERM nor the leader's
                    # exit proves disappearance: keep probing without signals.
                    pass
                if time.monotonic() >= until:
                    break
                time.sleep(.02)
        except (OSError,subprocess.TimeoutExpired) as exc:
            audit('process.cleanup_unconfirmed',session_id=self.sid,worker=p.pid,
                  operation=operation,error=type(exc).__name__,errno=getattr(exc,'errno',None))
        finally:
            if self.reader.ident is not None:
                self.reader.join(.25)
                if self.reader.is_alive():
                    self.abort_drain.set(); self.reader.join(.2)
            else:
                # No reader took the pipes: no stream was promised to a client.
                p.stdout.close(); p.stderr.close()
            try:
                with self.writer:
                    self.p.stdin.close()
            except OSError:
                gone = False
            if (self.reader.is_alive() or not all(f.closed for f in (p.stdin, p.stdout, p.stderr))
                    or (self.adopted and not all(out.closed for out in self.outputs.values()))):
                gone = False
            if gone:
                try:
                    os.unlink(self.marker,dir_fd=self.private)
                    os.fsync(self.private)
                except OSError:
                    gone = False
            with self.lock:
                self.rc, self.reason, self.gone = rc, reason, gone
                self.final_stamp = datetime.now(timezone.utc).isoformat()
                self.finished=time.monotonic()
                self.done.set()
                audit('process.final',worker=self.p.pid,**{k:v for k,v in self.summary().items() if k!='pid'})


class Processes(ReservationBook):
    def __init__(self, private):
        super().__init__()
        self.private = private

    def start(self,root,task,cid,permit,admission,m16=None):
        args=task['arguments']
        if args.get('pty'):
            raise FileError('pty_unsupported')
        if m16 is not None and (m16.get('mode') != 'private' or not m16.get('profile')
                                or not m16.get('base') or not m16.get('namespace')):
            raise FileError('m16_private_unavailable')
        names=parts(args.get('cwd','.'))
        with ExitStack() as stack:
            try:
                cwd=stack.enter_context(descend(root,names,os.fstat(root).st_dev))
                verify_directory(root,names,cwd)
            except (FileError,OSError):
                raise FileError('invalid_cwd') from None
            s=Session(task,cid,self.private,m16=m16)
            with permit(root):
                pinned = os.dup(cwd)
                try:
                    self.reserve(s)
                except BaseException:
                    os.close(pinned)
                    raise
            try:
                owner = threading.Thread(target=s.own, args=(pinned, names, args['command'],
                                         admission, self.release_abandoned), daemon=True)
                owner.start()
            except Exception:
                os.close(pinned)
                s.gone = True  # No owner thread, marker or child.
                s.done.set()
                self.decide(s, 0, False)
                raise FileError('process_start_failed') from None
        deadline = time.monotonic() + 4
        ready = False
        try:
            ready = s.ready.wait(max(0, deadline - time.monotonic()))
        finally:
            delivered = self.decide(s, deadline, ready)
        if delivered:
            return s
        clean = s.done.wait(2.6) and s.gone
        if s.start_error == 'workspace_reregistration_required':
            raise FileError(s.start_error, startCleanup='confirmed' if clean else 'unconfirmed')
        raise FileError((s.start_error or 'process_start_failed') if clean else 'process_cleanup_unconfirmed')

    def lookup(self,task,namespace=None):
        with self.lock:
            session=self.sessions.get(task['arguments']['session_id'])
            if (session is None or not session.visible or session.key != (task['workspaceId'],task['workspaceRevision'],task['subject'],namespace)
                    or (session.finished and session.gone and time.monotonic()-session.finished>120)):
                raise FileError('process_session_not_found')
            return session

    def session_for_control(self, session_id):
        with self.lock:
            return self.sessions.get(session_id)

    def finished(self, now):
        with self.lock:
            return [s for s in self.sessions.values() if s.done.is_set() and s.published and not s.notified
                    and now < s.finished + 120 and now >= s.next_notice]

    def listing(self,task,namespace=None):
        key=(task['workspaceId'],task['workspaceRevision'],task['subject'],namespace)
        active = task['tool']=='list_processes'
        with self.lock:
            visible=[s for s in self.sessions.values() if s.visible and s.key==key and not (
                     s.finished and s.gone and time.monotonic()-s.finished>120)]
        rows=[s.summary() for s in visible]
        return {'processes' if active else 'sessions':[r for r in rows if not active or r['process_state']=='running']}

    def stop_generation(self, wid, revision, subject, namespace=None):
        with self.lock:
            for session in self.sessions.values():
                if session.key == (wid, revision, subject, namespace):
                    session.stop.set()

    def forget(self,wid=None):
        with self.lock:
            targets=[s for s in self.sessions.values() if wid is None or s.key[0]==wid]
            for s in targets:
                s.stop.set()
        deadline=time.monotonic()+2.5
        for s in targets:
            if not s.done.wait(max(0,deadline-time.monotonic())) or not s.gone:
                return False
            with self.lock:
                self.sessions.pop(s.sid,None)
        return True
