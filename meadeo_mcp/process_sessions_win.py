"""Windows process sessions: bounded, pipe-only child processes per agent epoch."""
from contextlib import ExitStack
from datetime import datetime, timezone
import os
import subprocess
import sys
import threading
import time
import uuid

from .agent_protocol import audit
from .file_tools import FileError, parts
from .process_output import Output
from .process_reservations import ReservationBook
from . import execution_lease
from . import file_tools_win as _wintools
from . import win_platform as _win

CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000


def _terminate_tree(pid):
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=2, check=False, creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass


class Session:
    def __init__(self, task, cid, private, m16=None):
        self.p = None
        self.lease = task.get("leaseExpiresAt")
        self.private, self.marker = private, "process-obligation-" + cid
        self.m16 = m16
        self.ready = threading.Event()
        self.adopted = False
        self.delivery = "pending"
        self.start_error = None
        namespace = m16["namespace"] if m16 is not None else None
        self.key = (task["workspaceId"], task["workspaceRevision"], task["subject"], namespace)
        self.sid, self.cid = str(uuid.uuid4()), cid
        self.uid = 0
        self.started = datetime.now(timezone.utc).isoformat()
        self.deadline = time.monotonic() + task["arguments"].get("run_timeout_ms", 300000) / 1000
        self.done, self.stop = threading.Event(), threading.Event()
        self.lock = threading.RLock()
        self.reason = self.rc = self.finished = None
        self.gone = False
        self.outputs = {name: Output() for name in ("stdout", "stderr")}
        self.reader = threading.Thread(target=self.drain, daemon=True)
        self.reader_ready = threading.Event()
        self.writer = threading.Lock()
        self.writer_threads = []
        self.final_stamp = None
        self.notified = self.published = False
        self.next_notice = 0.0
        self.notice_interval = 1.0
        self.reader_threads = []
        self.abort_drain = threading.Event()

    @property
    def visible(self):
        return self.delivery == "delivered"

    def _env(self):
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        path_parts = []
        for item in (os.environ.get("PATH", ""),):
            path_parts.extend(p for p in item.split(";") if p)
        for p in (os.path.join(sysroot, "System32"), sysroot,
                  os.path.join(sysroot, "System32", "WindowsPowerShell", "v1.0"),
                  os.path.join(home, ".local", "bin"),
                  os.path.join(os.environ.get("LOCALAPPDATA", home), "Programs", "Python", "Python312"),
                  os.path.join(os.environ.get("LOCALAPPDATA", home), "Programs", "Python", "Python312", "Scripts")):
            if p and p not in path_parts:
                path_parts.append(p)
        env = {k: os.environ[k] for k in (
            "SystemRoot", "SystemDrive", "ComSpec", "PATHEXT", "WINDIR", "TEMP", "TMP",
            "LOCALAPPDATA", "APPDATA", "USERPROFILE", "USERNAME", "USERDOMAIN",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "PROGRAMDATA", "PROGRAMFILES") if k in os.environ}
        env["HOME"] = home
        env["USER"] = os.environ.get("USERNAME", "user")
        env["PATH"] = ";".join(dict.fromkeys(path_parts))
        return env

    def own(self, names, command, admission, release):
        marked = False
        try:
            with ExitStack() as stack:
                marker_fd = _win.open_flags(
                    os.path.join(_win.fd_path(self.private), self.marker),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(marker_fd)
                marked = True
                with admission() as approved:
                    try:
                        with _wintools.descend(approved, names, os.fstat(approved).st_dev) as cwd_fd:
                            cwd_path = _win.fd_path(cwd_fd)
                            _wintools.verify_directory(approved, names, cwd_fd)
                    except (FileError, OSError):
                        raise FileError("invalid_cwd") from None
                    if self.stop.is_set() or time.monotonic() >= self.deadline:
                        raise FileError("process_start_failed")
                    if self.lease is not None:
                        execution_lease.check(self.lease)
                    shell = os.environ.get("ComSpec") or os.path.join(
                        os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
                    argv = [shell, "/d", "/s", "/c", command]
                    self.p = subprocess.Popen(
                        argv, env=self._env(), cwd=cwd_path,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        bufsize=0, creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
                self.reader.start()
                if not self.reader_ready.wait(2) or self.stop.is_set():
                    raise FileError("process_start_failed")
                audit("process.started", session_id=self.sid, start_call_id=self.cid,
                      worker=self.p.pid, pgid=self.p.pid, uid=self.uid)
                self.adopted = True
        except Exception as exc:
            if isinstance(exc, FileError) and str(exc) in (
                    "workspace_reregistration_required", "invalid_cwd",
                    "workspace_registration_changed", "execution_lease_expired"):
                self.start_error = str(exc)
            self.stop.set()
            audit("process.handoff_failed", session_id=self.sid, start_call_id=self.cid,
                  worker=self.p.pid if self.p else None, error=type(exc).__name__)
        finally:
            if self.adopted:
                self.ready.set()
            try:
                if self.p is not None:
                    self.collect()
                elif marked:
                    os.unlink(os.path.join(_win.fd_path(self.private), self.marker))
                    self.gone = True
                else:
                    try:
                        os.stat(os.path.join(_win.fd_path(self.private), self.marker),
                                follow_symlinks=False)
                    except FileNotFoundError:
                        self.gone = True
            except Exception as exc:
                audit("process.cleanup_unconfirmed", start_call_id=self.cid,
                      operation="owner_cleanup", error=type(exc).__name__)
            finally:
                with self.lock:
                    if self.finished is None:
                        self.finished = time.monotonic()
                        self.final_stamp = datetime.now(timezone.utc).isoformat()
                    self.done.set()
                self.ready.set()
                release(self)

    def write(self, args, check_lease):
        data = args["input"].encode()
        wrote = 0
        code = None
        with self.lock:
            blocked = None
        if not self.writer.acquire(blocking=False):
            return 0, "stdin_busy"
        try:
            if self.p is None or self.p.stdin is None or self.p.stdin.closed or self.done.is_set():
                code = "stdin_closed"
            else:
                check_lease()
                stream = self.p.stdin
                try:
                    while wrote < len(data):
                        if self.done.is_set():
                            code = "stdin_closed"
                            break
                        chunk = data[wrote:wrote + 4096]
                        os.write(stream.fileno(), chunk)
                        wrote += len(chunk)
                    if args.get("close_stdin") and not code:
                        check_lease()
                        stream.close()
                except BrokenPipeError:
                    code = "stdin_closed"
                except OSError:
                    code = "stdin_partial" if wrote else "stdin_closed"
        except FileError as exc:
            code = str(exc)
        finally:
            self.writer.release()
        return wrote, code

    def _drain_stream(self, name, stream):
        try:
            while True:
                chunk = stream.read(32768)
                if not chunk:
                    break
                with self.lock:
                    self.outputs[name].append(chunk)
        except (OSError, ValueError):
            pass
        finally:
            with self.lock:
                try:
                    self.outputs[name].closed = True
                except Exception:
                    pass

    def drain(self):
        try:
            threads = []
            for name in ("stdout", "stderr"):
                stream = getattr(self.p, name)
                t = threading.Thread(target=self._drain_stream, args=(name, stream), daemon=True)
                t.start()
                threads.append(t)
            self.reader_threads = threads
            self.reader_ready.set()
            for t in threads:
                t.join()
        except Exception as exc:
            self.stop.set()
            audit("process.stream_failed", start_call_id=self.cid, error=type(exc).__name__)

    def page(self, args):
        stream = args.get("stream", "both")
        with self.lock:
            return {**self.summary(), **{k: o.page(args) for k, o in self.outputs.items()
                                        if stream in (k, "both")}}

    def summary(self):
        with self.lock:
            state, code = "running", None
            if self.done.is_set():
                if not self.gone:
                    state, code = "cleanup_unconfirmed", "process_cleanup_unconfirmed"
                elif self.reason:
                    state, code = self.reason, "process_" + self.reason
                elif self.rc not in (None, 0):
                    state, code = "failed", ("process_signalled" if self.rc < 0 else "process_nonzero_exit")
                else:
                    state = "exited"
            rc = self.rc
            pid = self.p.pid if self.p is not None else 2
            return dict(session_id=self.sid, start_call_id=self.cid, pid=pid, pgid=pid, uid=self.uid,
                        started_at=self.started, process_state=state, group_gone=self.gone,
                        exit_code=rc if rc is not None and rc >= 0 else None,
                        signal=-rc if rc is not None and rc < 0 else None,
                        **({"code": code} if code else {}))

    def collect(self):
        p = self.p
        rc = reason = None
        gone = False
        try:
            while p.poll() is None:
                if self.stop.is_set() or time.monotonic() >= self.deadline:
                    reason = "cancelled" if self.stop.is_set() else "timed_out"
                    _terminate_tree(p.pid)
                    break
                time.sleep(0.02)
            if reason is not None:
                if p.poll() is None:
                    try:
                        p.kill()
                    except OSError:
                        pass
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                rc = 1
            else:
                rc = p.returncode
                if rc is None:
                    try:
                        rc = p.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        _terminate_tree(p.pid)
                        try:
                            rc = p.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            rc = 1
            if rc is None:
                rc = 1
            if rc < 0:
                rc = max(-127, rc)
            elif rc > 255:
                rc = 1
            for t in self.reader_threads:
                t.join(1.0)
            for stream in (p.stdin, p.stdout, p.stderr):
                try:
                    if stream is not None and not stream.closed:
                        stream.close()
                except OSError:
                    pass
            gone = all(not t.is_alive() for t in self.reader_threads) and all(
                out.closed for out in self.outputs.values())
            if gone:
                try:
                    os.unlink(os.path.join(_win.fd_path(self.private), self.marker))
                except OSError:
                    gone = False
        except Exception as exc:
            audit("process.cleanup_unconfirmed", session_id=self.sid, worker=p.pid,
                  operation="collect", error=type(exc).__name__)
        finally:
            with self.lock:
                self.rc, self.reason, self.gone = rc, reason, gone
                self.final_stamp = datetime.now(timezone.utc).isoformat()
                self.finished = time.monotonic()
                self.done.set()
                audit("process.final", worker=p.pid,
                      **{k: v for k, v in self.summary().items() if k != "pid"})


class Processes(ReservationBook):
    def __init__(self, private):
        super().__init__()
        self.private = private

    def start(self, root, task, cid, permit, admission, m16=None):
        args = task["arguments"]
        if args.get("pty"):
            raise FileError("pty_unsupported")
        if m16 is not None:
            raise FileError("m16_private_unavailable")
        names = parts(args.get("cwd", "."))
        with ExitStack() as stack:
            try:
                cwd_fd = stack.enter_context(_wintools.descend(root, names, os.fstat(root).st_dev))
                _wintools.verify_directory(root, names, cwd_fd)
            except (FileError, OSError):
                raise FileError("invalid_cwd") from None
            s = Session(task, cid, self.private, m16=m16)
            with permit(root):
                self.reserve(s)
            try:
                owner = threading.Thread(
                    target=s.own, args=(names, args["command"], admission, self.release_abandoned),
                    daemon=True)
                owner.start()
            except Exception:
                s.gone = True
                s.done.set()
                self.decide(s, 0, False)
                raise FileError("process_start_failed") from None
        deadline = time.monotonic() + 4
        ready = False
        try:
            ready = s.ready.wait(max(0, deadline - time.monotonic()))
        finally:
            delivered = self.decide(s, deadline, ready)
        if delivered:
            return s
        clean = s.done.wait(2.6) and s.gone
        if s.start_error == "workspace_reregistration_required":
            raise FileError(s.start_error, startCleanup="confirmed" if clean else "unconfirmed")
        raise FileError((s.start_error or "process_start_failed") if clean else "process_cleanup_unconfirmed")

    def lookup(self, task, namespace=None):
        with self.lock:
            session = self.sessions.get(task["arguments"]["session_id"])
            if (session is None or not session.visible
                    or session.key != (task["workspaceId"], task["workspaceRevision"], task["subject"], namespace)
                    or (session.finished and session.gone and time.monotonic() - session.finished > 120)):
                raise FileError("process_session_not_found")
            return session

    def session_for_control(self, session_id):
        with self.lock:
            return self.sessions.get(session_id)

    def finished(self, now):
        with self.lock:
            return [s for s in self.sessions.values() if s.done.is_set() and s.published
                    and not s.notified and now < s.finished + 120 and now >= s.next_notice]

    def listing(self, task, namespace=None):
        key = (task["workspaceId"], task["workspaceRevision"], task["subject"], namespace)
        active = task["tool"] == "list_processes"
        with self.lock:
            visible = [s for s in self.sessions.values() if s.visible and s.key == key and not (
                s.finished and s.gone and time.monotonic() - s.finished > 120)]
        rows = [s.summary() for s in visible]
        return {"processes" if active else "sessions": [r for r in rows if not active or r["process_state"] == "running"]}

    def stop_generation(self, wid, revision, subject, namespace=None):
        with self.lock:
            for session in self.sessions.values():
                if session.key == (wid, revision, subject, namespace):
                    session.stop.set()

    def forget(self, wid=None):
        with self.lock:
            targets = [s for s in self.sessions.values() if wid is None or s.key[0] == wid]
            for s in targets:
                s.stop.set()
        deadline = time.monotonic() + 2.5
        for s in targets:
            if not s.done.wait(max(0, deadline - time.monotonic())) or not s.gone:
                return False
            with self.lock:
                self.sessions.pop(s.sid, None)
        return True
