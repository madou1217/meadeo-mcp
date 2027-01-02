"""A connection owns its search workers, cached pages and cursor signing key."""
from contextlib import ExitStack, suppress
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .agent_protocol import audit
from .agent_drain import search_fence
from . import os_sandbox, redaction, search_protocol as limits
from .file_tools import FileError

LIMIT_REASONS = {"max_results", "entry_limit", "depth_limit", "result_bytes_limit", "read_limit"}


def terminal_reason(received_final, worker_reason, returncode, stop_reason, group_gone):
    if not group_gone:
        return "search_cleanup_unconfirmed"
    if stop_reason and (not received_final or worker_reason == "cancelled"):
        return stop_reason
    # A deadline signal can arrive during interpreter shutdown, after the
    # worker published its final observation and reaped rg.
    signalled = returncode in (-signal.SIGTERM, -signal.SIGKILL)
    if received_final and (returncode == 0 or (stop_reason and signalled)):
        return worker_reason
    return "search_unavailable"


def ripgrep():
    if os.name != 'posix':
        return None
    # Prefer the installed device dependency. A development CLI's private
    # vendor directory does not constitute an installed agent dependency.
    if not all(hasattr(os, name) for name in ("waitid","P_PID","WEXITED","WNOWAIT","WNOHANG")):
        return None
    path = shutil.which("rg", path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    if not path:
        return None
    try:
        run = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=1, check=True)
        version = run.stdout.splitlines()[0]
        return (path,version) if version.startswith("ripgrep ") else None
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


class Session:
    def __init__(self, binding, task, cid, deadline, m16=None):
        self.sid = str(uuid.uuid4())
        self.binding = binding
        self.m16 = m16
        namespace = m16["namespace"] if m16 is not None else None
        self.owner = (task["subject"],task["workspaceId"],task["workspaceRevision"],namespace)
        self.cid = cid
        self.deadline = deadline
        self.lease = time.monotonic()+10.0
        self.exclusive = self.started = self.spawned = False
        self.start_error = None
        self.process = None
        self.rows = []
        self.retained = 0
        self.max_results = task["arguments"].get("maxResults",limits.MAX_RESULTS)
        self.stats = dict(entries=0,readBytes=0,skipped={})
        self.state = "running"
        self.reason = self.finished = self.stopping_at = None
        self.truncated = False
        self.purge = False
        self.last_signal = None

    def summary(self):
        return dict(search_id=self.sid, searchState=self.state, completed=self.finished is not None,
                    truncated=self.truncated, reason=self.reason, resultCount=len(self.rows), **self.stats)

    def log(self, event, **fields):
        audit("search."+event, search_id=self.sid, call_id=self.cid, workspaceId=self.owner[1],
              workspaceRevision=self.owner[2], **self.binding, **fields)


class SearchManager:
    def __init__(self, binding, rg, private=None):
        self.private = private
        self.binding, self.rg = binding, rg
        self.key = secrets.token_bytes(32)
        self.sessions = {}
        self.cv = threading.Condition()
        self.closed = False
        self.idle = []
        self.slots = {}
        if rg:
            # A slot is advertised by its running owner, never by Thread.start.
            try:
                threading.Thread(target=self.watch, name="search-watchdog", daemon=True).start()
                for slot in range(2):
                    threading.Thread(target=self.serve_slot, args=(slot,),
                                     name=f"search-owner-{slot}", daemon=True).start()
            except (OSError, RuntimeError):
                # Partial startup only reduces search capacity. Already-running
                # owners remain responsible until this epoch is drained.
                pass

    def start(self, task, reply, cid, admission=None, lost_root=None, m16=None):
        args = task["arguments"]
        if m16 is not None and (m16.get("mode") != "private" or not m16.get("profile")
                                or not m16.get("base") or not m16.get("namespace")):
            raise FileError("m16_private_unavailable")
        end = min(time.monotonic()+args.get("timeout_ms",30000)/1000,
                  time.monotonic()+task["leaseExpiresAt"]-time.time())
        if end <= time.monotonic():
            raise FileError("workspace_registration_changed")
        with self.cv:
            if self.closed:
                raise FileError("search_session_lost")
            if not self.rg:
                raise FileError("search_unavailable")
            namespace = m16["namespace"] if m16 is not None else None
            owner = (task["subject"], task["workspaceId"], task["workspaceRevision"], namespace)
            in_namespace = sum(1 for old in self.sessions.values() if old.owner == owner)
            if (in_namespace >= 8 or len(self.sessions) >= 32
                    or sum(s.finished is None for s in self.sessions.values()) >= 2):
                raise FileError("search_busy")
            if not self.idle or admission is None:
                raise FileError("search_unavailable")
            s = Session(self.binding, task, cid, end, m16=m16)
            root = m16["root"] if m16 is not None else reply["canonicalRoot"]
            root_identity = m16["rootIdentity"] if m16 is not None else reply["rootIdentity"]
            job = dict(root=root, rootIdentity=root_identity, rg=self.rg[0],
                       arguments=args, deadline=end, parent=os.getpid())
            s.lost_root = lost_root
            slot = self.idle[-1]
            self.sessions[s.sid] = s
            try:
                self.slots[slot] = (s, job, task["leaseExpiresAt"], admission)
                self.idle.pop()
            except BaseException:
                self.slots.pop(slot, None)
                self.sessions.pop(s.sid, None)
                raise
            self.cv.notify_all()
            return s

    def serve_slot(self, slot):
        while True:
            with self.cv:
                if not self.closed:
                    self.idle.append(slot)
                self.cv.wait_for(lambda: self.closed or slot in self.slots)
                assignment = self.slots.pop(slot, None)
                if assignment is None:
                    return
            self.run_owned(*assignment)

    def check_start(self, s, expiry):
        if self.closed or s.purge or s.stopping_at is not None:
            raise FileError("workspace_registration_changed")
        if time.monotonic() >= min(s.lease, s.deadline) or time.time() >= expiry:
            raise FileError("permission_denied")

    def run_owned(self, s, job, expiry, admission):
        # This stack frame owns the child from the Popen return through reap.
        # Whole-epoch and per-job fences stay open through group disappearance.
        p = None
        final, reason = False, "search_unavailable"
        error = None
        cleaned = False
        try:
            with ExitStack() as ownership:
                try:
                    global_fds = ownership.enter_context(search_fence(self.private))
                    # Independent open file descriptions are needed for flock.
                    with tempfile.NamedTemporaryFile() as marker, open(marker.name,"rb") as shared:
                        s.verifier = os.dup(marker.fileno())
                        ownership.callback(os.close, s.verifier)
                        fcntl.flock(shared, fcntl.LOCK_SH)
                        fds = (*global_fds, shared.fileno())
                        job["fence"] = list(fds)
                        launch_fds = list(fds)
                        with admission() as approved_root:
                            with self.cv:
                                self.check_start(s, expiry)
                            if s.m16 is not None:
                                root_fd = os.dup(approved_root)
                                ownership.callback(os.close, root_fd)
                                parent_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                                    dir_fd=root_fd)
                                ownership.callback(os.close, parent_fd)
                                root_name = os.path.basename(job["root"].rstrip("/"))
                                if not root_name or root_name in (".", ".."):
                                    raise FileError("search_unavailable")
                                job["rootFd"] = root_fd
                                job["rootParentFd"] = parent_fd
                                job["rootName"] = root_name
                                launch_fds.extend((root_fd, parent_fd))
                            body = json.dumps(job, ensure_ascii=False).encode()
                        # Admission linearizes before revoke. A racing child has
                        # no job until the second, registration-pinned commit.
                        python_args = ["-m", "meadeo_mcp.search_worker"]
                        if s.m16 is not None:
                            command = os_sandbox.command(s.m16["profile"], python_args)
                            env = os_sandbox.minimal_env(s.m16["base"])
                        else:
                            command = [sys.executable, *python_args]
                            env = None
                        p = subprocess.Popen(command, env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            cwd=Path(__file__).resolve().parent.parent, start_new_session=True,
                            pass_fds=tuple(launch_fds))
                        with self.cv:
                            s.process = p
                            s.spawned = True
                            running = sum(x.finished is None for x in self.sessions.values())
                        s.log("start",worker=p.pid,pgid=p.pid,rg=self.rg[0],rgVersion=self.rg[1],
                              deadlineMonotonic=s.deadline,leaseExpiresAt=expiry,running=running)
                    # The worker requires the final newline, including at EOF.
                    # Stage the body outside locks; only one nonblocking byte is
                    # written under the second permission & cancellation check.
                    p.stdin.write(body)
                    p.stdin.flush()
                    os.set_blocking(p.stdin.fileno(), False)
                    with admission(), self.cv:
                        self.check_start(s, expiry)
                        if os.write(p.stdin.fileno(), b"\n") != 1:
                            raise OSError("Incomplete search job")
                        s.started = True
                        self.cv.notify_all()
                    p.stdin.close()
                    final, reason = self.collect(s)
                    if not final:
                        with self.cv:
                            self.interrupt(s, "search_unavailable")
                except Exception as exc:
                    error = str(exc) if isinstance(exc, FileError) and str(exc) in limits.ERRORS else "search_unavailable"
                    with self.cv:
                        self.interrupt(s, error)
                    with suppress(OSError, ValueError):
                        s.log("operation_failed", error=type(exc).__name__, errno=getattr(exc,"errno",None),
                              worker=p.pid if p else None)
                finally:
                    if p is not None:
                        for stream in (p.stdin, p.stdout):
                            with suppress(OSError, ValueError):
                                stream.close()
                        self.reap(s, final, reason)
            cleaned = True
        except (OSError, ValueError):
            # Fence close was not confirmed. Keep the reservation and refuse
            # cleanup acknowledgement, including after retention expires.
            error = "search_cleanup_unconfirmed"
        finally:
            with self.cv:
                # Only publish completion after closing the verifier/global
                # fence, never merely on receiving a final worker frame.
                if cleaned and (p is None or s.process is None):
                    s.start_error = None if s.started else error or "search_unavailable"
                    if p is None:
                        s.reason, s.state, s.truncated = s.start_error, "failed", True
                    else:
                        self.publish_reaped(s, p, final, reason)
                    s.finished = time.monotonic()
                    if not s.started:
                        self.sessions.pop(s.sid, None)
                else:
                    self.interrupt(s, "search_cleanup_unconfirmed")
                self.cv.notify_all()

    def await_start(self, s):
        with self.cv:
            if not self.cv.wait_for(lambda: s.started or s.finished is not None, 1.5):
                self.interrupt(s, "search_unavailable")
                if not self.cv.wait_for(lambda: s.finished is not None, .85):
                    raise FileError("search_cleanup_unconfirmed")
            if not s.started:
                raise FileError(s.start_error or "search_unavailable",
                                searchCleanup='reaped' if s.spawned else 'not_spawned')

    def collect(self,s):
        p = s.process
        reason = "search_unavailable"
        received_final = False
        with p.stdout:
            for line in iter(lambda:p.stdout.readline(16384), b""):
                if not line.endswith(b"\n"):
                    raise ValueError("Worker frame limit")
                msg = json.loads(line)
                with self.cv:
                    stats = {k:msg[k] for k in ("entries","readBytes","skipped")}
                    if not limits.valid_summary({**s.summary(), **stats}):
                        raise ValueError("Invalid worker statistics")
                    s.stats = stats
                    if s.stopping_at is None and time.monotonic() >= min(s.deadline,s.lease):
                        reason = "timed_out" if s.deadline <= s.lease else "permission_denied"
                        self.interrupt(s,reason)
                    if msg.get("finished") is True:
                        if msg["reason"] not in limits.REASONS:
                            raise ValueError("Invalid worker reason")
                        if set(msg) != {'finished','reason','entries','readBytes','skipped'}:
                            raise ValueError('Invalid worker terminal frame')
                        if msg['reason'] == 'workspace_reregistration_required':
                            s.purge = True
                            s.rows.clear()
                            s.retained = 0
                        received_final = True
                        reason = s.reason if s.stopping_at is not None else msg["reason"]
                        break
                    if not s.purge and s.stopping_at is None:
                        row = msg["row"]
                        if not limits.valid_row(row):
                            raise ValueError("Invalid worker row")
                        row = {**row, "snippet": redaction.redact_text(row["snippet"])}
                        cost = len(json.dumps(row).encode())
                        if len(s.rows)>=s.max_results or s.retained+cost>limits.MAX_RETAINED:
                            raise ValueError("Worker exceeded result budget")
                        s.rows.append(row)
                        s.retained += cost
                    self.cv.notify_all()
        if received_final and msg['reason'] == 'workspace_reregistration_required' and s.lost_root:
            s.lost_root()
        return received_final, reason

    def reap(self, s, received_final, worker_reason):
        with self.cv:
            while not self.reap_ready(s, received_final, worker_reason):
                self.cv.wait(.025)

    def reap_ready(self, s, received_final, worker_reason):
        # Caller holds cv. Never wait for this group while servicing another.
        p = s.process
        try:
            if p.returncode is None:
                exited = os.waitid(os.P_PID,p.pid,os.WEXITED | os.WNOWAIT | os.WNOHANG)
                if not exited or exited.si_pid != p.pid:
                    return False
                fcntl.flock(s.verifier,fcntl.LOCK_EX | fcntl.LOCK_NB)
                s.exclusive = True
                p.wait()
            if not s.exclusive:
                return False
            try:
                os.killpg(p.pid,0)
                return False
            except ProcessLookupError:
                pass
        except OSError:
            return False
        s.process = None
        return True

    def publish_reaped(self, s, p, received_final, worker_reason):
        reason = terminal_reason(received_final, worker_reason,p.returncode,s.reason,True)
        s.reason = reason
        if reason in ("cancelled","timed_out"):
            s.state = reason
        elif reason in LIMIT_REASONS:
            s.state = "truncated"
        elif reason in (None,"no_match"):
            s.state = "completed"
        else:
            s.state = "failed"
        s.truncated = s.state != "completed"
        with suppress(OSError, ValueError):
            s.log("reaped",worker=p.pid,pgid=p.pid,returncode=p.returncode, groupGone=True,
              receivedFinal=received_final,
              handlesClosed=p.stdin.closed and p.stdout.closed, fenceReleased=s.exclusive,
              lastSignal=s.last_signal,running=sum(x is not s and x.finished is None for x in self.sessions.values()),
              searchState=s.state,reason=s.reason,resultCount=len(s.rows),**s.stats)

    def interrupt(self,s,reason):
        if reason == "permission_denied":
            s.purge = True
            s.rows.clear()
            s.retained = 0
        if s.finished is not None:
            return
        if s.stopping_at is None:
            s.stopping_at = time.monotonic()
            s.reason = reason
            s.state = "stopping"
            with suppress(OSError, ValueError):
                s.log("stopping",reason=reason,worker=s.process.pid if s.process else None)
        sig = signal.SIGKILL if time.monotonic()-s.stopping_at > 0.5 else signal.SIGTERM
        # The collector is the sole waiter. synchronize its reap with group signals.
        if s.process is not None and s.process.returncode is None and sig != s.last_signal:
            try:
                pid = s.process.pid
                ended = os.waitid(os.P_PID,pid,os.WEXITED | os.WNOWAIT | os.WNOHANG)
                # Darwin getpgid can fail for a zombie. WNOWAIT still proves
                # ownership of the unreaped session leader created by setsid.
                if (ended and ended.si_pid == pid) or os.getpgid(pid) == pid:
                    os.killpg(s.process.pid,sig)
                    s.last_signal = sig
            except OSError:
                pass
        self.cv.notify_all()

    def release(self,s):
        if s.finished is not None and self.sessions.pop(s.sid,None) is s:
            with suppress(OSError, ValueError):
                s.log("released",cachedResults=len(s.rows),retainedSessions=len(self.sessions))
            s.rows.clear()

    def watch(self):
        with self.cv:
            while not self.closed or any(s.finished is None for s in self.sessions.values()):
                now = time.monotonic()
                for s in list(self.sessions.values()):
                    if s.finished is None and not s.stopping_at and s.lease < min(now,s.deadline):
                        s.purge = True
                        self.interrupt(s,"permission_denied")
                    elif s.finished is None and (s.stopping_at or now >= s.deadline):
                        self.interrupt(s,s.reason or "timed_out")
                    elif s.finished is not None and (s.purge or now-s.finished >= limits.RETENTION):
                        self.release(s)
                if self.closed and not any(s.finished is None for s in self.sessions.values()):
                    return
                wake = []
                for s in self.sessions.values():
                    if s.finished is not None:
                        wake.append(s.finished + limits.RETENTION)
                    elif s.stopping_at is not None:
                        wake.append(now + 0.05)
                    else:
                        wake.append(min(s.deadline, s.lease))
                self.cv.wait(max(0, min(wake) - now) if wake else None)

    def cursor(self,s,pos):
        mac = hmac.new(self.key,f"{s.sid}/{pos}".encode(),hashlib.sha256).hexdigest()
        return f"{pos:x}.{mac}"

    def page(self,s,pos,length,start=False):
        with self.cv:
            self.cv.wait_for(lambda:s.finished is not None or len(s.rows)-pos>=length or s.purge
                             or (not start and s.stopping_at is not None), timeout=0.28 if start else 0.14)
            if s.purge:
                raise FileError("workspace_registration_changed")
            rows = []
            if start or s.finished is not None or s.stopping_at is not None or len(s.rows)-pos>=length:
                cost = 0
                for row in s.rows[pos:pos+length]:
                    cost += len(json.dumps(row).encode())+2
                    if cost>limits.MAX_PAGE_BYTES:
                        break
                    rows.append(row)
            end = pos+len(rows)
            return {**s.summary(),"results":rows,"nextCursor":self.cursor(s,end),
                    "hasMore":s.finished is None or end<len(s.rows)}

    def execute(self,task,namespace=None):
        args,tool = task["arguments"],task["tool"]
        with self.cv:
            owner = (task["subject"],task["workspaceId"],task["workspaceRevision"],namespace)
            if tool == "list_searches":
                return {"searches":[s.summary() for s in self.sessions.values() if s.owner==owner and not s.purge]}
            s = self.sessions.get(args["search_id"])
            if not s or s.purge or s.owner!=owner:
                raise FileError("search_expired")
            if tool == "stop_search":
                self.interrupt(s,"cancelled")
                if not self.cv.wait_for(lambda:s.finished is not None,.8):
                    raise FileError("search_cleanup_unconfirmed")
                if s.reason == "search_cleanup_unconfirmed":
                    raise FileError(s.reason)
                return self.page(s,0,0)
            token = args["cursor"]
            try:
                pos = int(token.partition(".")[0],16)
            except ValueError:
                raise FileError("invalid_cursor") from None
            if not 0<=pos<=len(s.rows) or not hmac.compare_digest(token.encode(),self.cursor(s,pos).encode()):
                raise FileError("invalid_cursor")
            return self.page(s,pos,args.get("length",8))

    def renew(self,sid,allowed):
        with self.cv:
            s = self.sessions.get(sid)
            if not s:
                return False
            if not allowed:
                s.purge = True
                self.interrupt(s,"permission_denied")
            elif s.finished is None and not s.stopping_at and time.monotonic() < s.lease:
                s.lease = time.monotonic()+10.0
            return s.finished is None

    def stop_generation(self, wid, revision, subject, namespace=None):
        with self.cv:
            for s in self.sessions.values():
                if s.owner == (subject, wid, revision, namespace):
                    self.interrupt(s, 'permission_denied')
            self.cv.notify_all()

    def forget(self,wid=None):
        with self.cv:
            targets = [s for s in self.sessions.values() if wid is None or s.owner[1]==wid]
            if wid is None:
                self.closed = True
            for s in targets:
                s.purge = True
                s.rows.clear()
                s.retained = 0
                self.interrupt(s,"cancelled")
            self.cv.notify_all()
            ok = self.cv.wait_for(lambda:all(s.finished is not None for s in targets),1.7)
            for s in targets:
                if s.finished is not None:
                    self.release(s)
            return ok and all(s.reason != "search_cleanup_unconfirmed" for s in targets)


if os.name == "nt":
    from .search_sessions_win import SearchManager, ripgrep
