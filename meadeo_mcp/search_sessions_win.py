"""Native Windows workspace search: bounded in-process scanning per connection."""
from contextlib import suppress
from functools import lru_cache
import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import stat
import threading
import time
import uuid

from .agent_protocol import audit
from . import path_policy, redaction, search_protocol as limits
from .file_tools import FileError, approved_root, descend, parts, verify_directory
from .file_tools_win import identity, _lstat, _load_at
from . import win_platform as wp

LIMIT_REASONS = {"max_results", "entry_limit", "depth_limit", "result_bytes_limit", "read_limit"}
BATCH_ROWS = 16


def ripgrep():
    # Native Windows uses the in-process scanner; the tuple mirrors the
    # POSIX capability shape consumed by the agent.
    return ("native-windows", "in-process") if os.name == "nt" else None


def matches_glob(path, pattern):
    names, pieces = path.split("/"), pattern.split("/")

    @lru_cache(maxsize=None)
    def match(i, j):
        if j == len(pieces):
            return i == len(names)
        if pieces[j] == "**":
            return match(i, j + 1) or (i < len(names) and match(i + 1, j))
        return i < len(names) and fnmatch_case(names[i], pieces[j]) and match(i + 1, j + 1)

    return match(0, 0)


def fnmatch_case(name, pattern):
    import fnmatch
    return fnmatch.fnmatchcase(name, pattern)


class Session:
    def __init__(self, binding, task, cid, deadline, m16=None):
        self.sid = str(uuid.uuid4())
        self.binding = binding
        self.m16 = m16
        namespace = m16["namespace"] if m16 is not None else None
        self.owner = (task["subject"], task["workspaceId"], task["workspaceRevision"], namespace)
        self.cid = cid
        self.deadline = deadline
        self.lease = time.monotonic() + 10.0
        self.started = False
        self.start_error = None
        self.rows = []
        self.retained = 0
        self.max_results = task["arguments"].get("maxResults", limits.MAX_RESULTS)
        self.stats = dict(entries=0, readBytes=0, skipped={})
        self.state = "running"
        self.reason = self.finished = self.stopping_at = None
        self.truncated = False
        self.purge = False
        self.lost_root = None

    def summary(self):
        return dict(search_id=self.sid, searchState=self.state, completed=self.finished is not None,
                    truncated=self.truncated, reason=self.reason, resultCount=len(self.rows), **self.stats)

    def log(self, event, **fields):
        audit("search." + event, search_id=self.sid, call_id=self.cid, workspaceId=self.owner[1],
              workspaceRevision=self.owner[2], **self.binding, **fields)


class Scan:
    def __init__(self, manager, session, job, root_fd):
        self.manager = manager
        self.session = session
        self.job = job
        self.args = job["arguments"]
        self.root = root_fd
        self.root_path = job["root"]
        self.deadline = job["deadline"]
        self.limit = self.args.get("maxResults", limits.MAX_RESULTS)
        self.size = self.args.get("maxFileSize", 1048576)
        self.skips = {}
        self.entries = self.read = self.results = self.retained = 0
        self.target_opened = False
        self.matches_fn = None

    def stats(self):
        return dict(entries=self.entries, readBytes=self.read, skipped=dict(self.skips))

    def skip(self, reason):
        self.skips[reason] = self.skips.get(reason, 0) + 1

    def check(self):
        s = self.session
        if self.manager.closed:
            raise FileError("search_session_lost")
        if s.purge or s.stopping_at is not None:
            raise FileError(s.reason or "cancelled")
        now = time.monotonic()
        if now >= s.deadline:
            raise FileError("timed_out")
        if now >= s.lease:
            raise FileError("permission_denied")

    def safe_root(self, path):
        try:
            path_policy.search_root(path)
        except path_policy.InvalidPath:
            raise FileError("workspace_boundary") from None
        components = tuple(path.replace("\\", "/").casefold().split("/"))
        if limits.excluded(components):
            raise FileError("workspace_boundary")

    def verify(self, names, fd):
        self.check()
        try:
            if wp.is_reparse_point(self.root_path):
                raise FileError("workspace_reregistration_required")
            root_st = os.stat(self.root_path, follow_symlinks=False)
        except OSError:
            raise FileError("workspace_reregistration_required") from None
        if [root_st.st_dev, root_st.st_ino] != self.job["rootIdentity"]:
            raise FileError("workspace_reregistration_required")
        try:
            path = wp.fd_path(fd)
            if wp.is_reparse_point(path):
                raise FileError("directory_changed")
            st = os.stat(path, follow_symlinks=False)
            if not os.path.samestat(st, os.fstat(fd)):
                raise FileError("directory_changed")
        except FileError:
            raise
        except OSError:
            raise FileError("directory_changed") from None

    def compile_pattern(self):
        raw = self.args["pattern"].encode("utf-8")
        if not self.args.get("regex"):
            return lambda value: raw in value
        try:
            rx = re.compile(raw)
        except re.error:
            raise FileError("invalid_regex") from None
        return lambda value: rx.search(value) is not None

    def publish(self, parent, names, name, st, rows):
        self.verify(names, parent)
        path = os.path.join(wp.fd_path(parent), name)
        try:
            current = _lstat(path)
        except OSError:
            raise FileError("directory_changed") from None
        if identity(current) != identity(st):
            raise FileError("directory_changed")
        with self.manager.cv:
            s = self.session
            if s.purge:
                raise FileError(s.reason or "workspace_registration_changed")
            if s.stopping_at is not None:
                raise FileError(s.reason or "cancelled")
            for row in rows:
                self.check()
                red = {**row, "snippet": redaction.redact_text(row["snippet"])}
                cost = len(json.dumps(red).encode())
                if len(s.rows) >= s.max_results or s.retained + cost > limits.MAX_RETAINED:
                    raise FileError("result_bytes_limit")
                s.rows.append(red)
                s.retained += cost
                self.results += 1
            s.stats = self.stats()
            self.manager.cv.notify_all()

    def matches(self, rel, filename, name, chunks, publish):
        rows = []
        if filename:
            lines = [(None, name.encode("utf-8"))]
        else:
            data = b"".join(chunks)
            lines = data.split(b"\n")
            if lines and lines[-1] == b"":
                lines.pop()
            lines = [(index + 1, line[:-1] if line.endswith(b"\r") else line)
                     for index, line in enumerate(lines)]
        for index, (number, data) in enumerate(lines):
            if index % 1024 == 0:
                self.check()
            if not self.matches_fn(data):
                continue
            self.check()
            snippet = redaction.redact_bytes(data)[:512].decode("utf-8", "ignore")
            row = dict(path=rel, snippet=snippet, truncated=len(data) > 512)
            if number is not None:
                row["lineNumber"] = number
            cost = len(json.dumps(row).encode())
            if self.retained + cost > limits.MAX_RETAINED:
                publish(rows)
                raise FileError("result_bytes_limit")
            rows.append(row)
            self.retained += cost
            if len(rows) == BATCH_ROWS:
                publish(rows)
                rows.clear()
            if len(rows) + self.results >= self.limit:
                break
        publish(rows)
        if self.results >= self.limit:
            raise FileError("max_results")

    def _sparse(self, st):
        return bool(getattr(st, "st_file_attributes", 0) & 0x200)

    def file(self, parent, names, name, st):
        rel = "/".join([*names, name])
        if self.args.get("include") and not any(matches_glob(rel, g) for g in self.args["include"]):
            self.skip("filtered")
            return
        if st.st_size > self.size:
            self.skip("oversize")
            return
        if self._sparse(st):
            self.skip("sparse")
            return
        self.verify(names, parent)
        filename = self.args["searchType"] == "filename"
        chunks = []
        if not filename:
            if st.st_size > limits.MAX_READ - self.read:
                raise FileError("read_limit")
            try:
                loaded_st, data = _load_at(parent, name, st.st_dev)
            except FileNotFoundError:
                raise FileError("directory_changed") from None
            self.read += len(data)
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                self.skip("binary")
                return
            if b"\0" in data:
                self.skip("binary")
                return
            chunks = [data]
            st = loaded_st

        def publish(batch):
            self.publish(parent, names, name, st, batch)

        self.matches(rel, filename, name, chunks, publish)

    def walk(self, names, depth, fd):
        self.verify(names, fd)
        before = os.fstat(fd)
        dir_path = wp.fd_path(fd)
        with os.scandir(dir_path) as scan:
            items = sorted(e.name for e in itertools.islice(scan, limits.MAX_ENTRIES - self.entries + 1))
        if self.entries + len(items) > limits.MAX_ENTRIES:
            raise FileError("entry_limit")
        self.entries += len(items)
        for name in items:
            self.check()
            child = [*names, name]
            rel = "/".join(child)
            if limits.excluded(child) or any(matches_glob(rel, g) for g in self.args.get("exclude", [])):
                self.skip("excluded")
                continue
            try:
                parts(rel)
            except (FileError, UnicodeError):
                self.skip("unsafe")
                continue
            child_path = os.path.join(dir_path, name)
            try:
                st = os.stat(child_path, follow_symlinks=False)
            except OSError:
                raise FileError("directory_changed") from None
            if wp.is_reparse_point(child_path) or st.st_dev != before.st_dev:
                self.skip("unsafe")
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth >= limits.MAX_DEPTH:
                    self.skip("excluded")
                    continue
                with descend(fd, [name], before.st_dev) as sub:
                    if not os.path.samestat(st, os.fstat(sub)):
                        raise FileError("directory_changed")
                    self.walk(child, depth + 1, sub)
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                self.file(fd, names, name, st)
            else:
                self.skip("unsafe")
        self.verify(names, fd)
        if os.fstat(fd).st_mtime_ns != before.st_mtime_ns:
            raise FileError("directory_changed")

    def run(self):
        self.check()
        names = parts(self.args["path"])
        if len(names) > limits.MAX_DEPTH:
            raise FileError("depth_limit")
        self.safe_root(self.root_path)
        if names:
            self.safe_root(os.path.join(self.root_path, *names))
        else:
            self.safe_root(self.root_path)
        self.matches_fn = self.compile_pattern()
        for i in range(1, len(names) + 1):
            prefix = "/".join(names[:i])
            if any(matches_glob(prefix, g) for g in self.args.get("exclude", [])):
                self.skip("excluded")
                return
        with descend(self.root, names, os.fstat(self.root).st_dev) as fd:
            self.target_opened = True
            self.walk(names, len(names), fd)


class SearchManager:
    def __init__(self, binding, rg, private=None):
        self.private = private
        self.binding, self.rg = binding, rg
        self.key = secrets.token_bytes(32)
        self.sessions = {}
        self.cv = threading.Condition()
        self.closed = False
        if rg:
            try:
                threading.Thread(target=self.watch, name="search-watchdog", daemon=True).start()
            except (OSError, RuntimeError):
                pass

    def start(self, task, reply, cid, admission=None, lost_root=None, m16=None):
        args = task["arguments"]
        if m16 is not None:
            raise FileError("m16_private_unavailable")
        end = min(time.monotonic() + args.get("timeout_ms", 30000) / 1000,
                  time.monotonic() + task["leaseExpiresAt"] - time.time())
        if end <= time.monotonic():
            raise FileError("workspace_registration_changed")
        with self.cv:
            if self.closed:
                raise FileError("search_session_lost")
            if not self.rg:
                raise FileError("search_unavailable")
            namespace = None
            owner = (task["subject"], task["workspaceId"], task["workspaceRevision"], namespace)
            in_namespace = sum(1 for old in self.sessions.values() if old.owner == owner)
            if (in_namespace >= 8 or len(self.sessions) >= 32
                    or sum(s.finished is None for s in self.sessions.values()) >= 2):
                raise FileError("search_busy")
            if admission is None:
                raise FileError("search_unavailable")
            s = Session(self.binding, task, cid, end, m16=m16)
            root = reply["canonicalRoot"]
            root_identity = reply["rootIdentity"]
            job = dict(root=root, rootIdentity=root_identity, arguments=args, deadline=end)
            s.lost_root = lost_root
            self.sessions[s.sid] = s
        try:
            threading.Thread(target=self.run_session, args=(s, job, task["leaseExpiresAt"], admission),
                             name="search-session-" + s.sid[:8], daemon=True).start()
        except Exception:
            with self.cv:
                self.sessions.pop(s.sid, None)
            raise FileError("search_unavailable") from None
        return s

    def check_start(self, s, expiry):
        if self.closed or s.purge or s.stopping_at is not None:
            raise FileError("workspace_registration_changed")
        if time.monotonic() >= min(s.lease, s.deadline) or time.time() >= expiry:
            raise FileError("permission_denied")

    def run_session(self, s, job, expiry, admission):
        final = False
        reason = "search_unavailable"
        error = None
        started = False
        call_lost = False
        scan_root = None
        try:
            try:
                with admission() as approved:
                    with self.cv:
                        self.check_start(s, expiry)
                    st = os.fstat(approved)
                    if [st.st_dev, st.st_ino] != job["rootIdentity"]:
                        raise FileError("workspace_reregistration_required")
                    scan_root = wp.open_dir_fd(wp.fd_path(approved))
                    opened = os.fstat(scan_root)
                    if [opened.st_dev, opened.st_ino] != job["rootIdentity"]:
                        raise FileError("workspace_reregistration_required")
                with self.cv:
                    self.check_start(s, expiry)
                    s.started = True
                    started = True
                    s.log("start", rg="native-windows", deadlineMonotonic=s.deadline, leaseExpiresAt=expiry)
                    self.cv.notify_all()
                scan = Scan(self, s, job, scan_root)
                try:
                    scan.run()
                    reason = None if scan.results else "no_match"
                except FileError as exc:
                    reason = str(exc)
                    if reason in ("volume_boundary", "invalid_path"):
                        reason = "workspace_boundary"
                    elif reason == "file_changed":
                        reason = "directory_changed"
                except PermissionError:
                    reason = "permission_denied"
                except (FileNotFoundError, NotADirectoryError):
                    reason = "directory_changed" if scan.target_opened else "not_found"
                except OSError:
                    reason = "directory_changed" if scan.target_opened else "search_unavailable"
                except ValueError:
                    reason = "search_unavailable"
                with self.cv:
                    s.stats = scan.stats()
                    final = True
            except Exception as exc:
                error = str(exc) if isinstance(exc, FileError) and str(exc) in limits.ERRORS else "search_unavailable"
                if not started:
                    with self.cv:
                        s.start_error = error
                else:
                    with self.cv:
                        self.interrupt(s, error)
        finally:
            if scan_root is not None:
                with suppress(OSError):
                    os.close(scan_root)
            with self.cv:
                if s.finished is None:
                    if not started:
                        s.start_error = s.start_error or error or "search_unavailable"
                        s.reason, s.state, s.truncated = s.start_error, "failed", True
                        s.finished = time.monotonic()
                        if self.sessions.get(s.sid) is s:
                            self.sessions.pop(s.sid, None)
                    else:
                        if s.stopping_at is not None:
                            reason = s.reason
                        if reason == "workspace_reregistration_required":
                            s.purge = True
                            s.rows.clear()
                            s.retained = 0
                            call_lost = True
                        if reason in ("cancelled", "timed_out"):
                            s.state = reason
                        elif reason in LIMIT_REASONS:
                            s.state = "truncated"
                        elif reason in (None, "no_match"):
                            s.state = "completed"
                        else:
                            s.state = "failed"
                        s.reason = reason
                        s.truncated = s.state != "completed"
                        s.finished = time.monotonic()
                        with suppress(OSError, ValueError):
                            s.log("finished", searchState=s.state, reason=s.reason,
                                  resultCount=len(s.rows), **s.stats)
                self.cv.notify_all()
            if call_lost and s.lost_root is not None:
                with suppress(Exception):
                    s.lost_root()

    def await_start(self, s):
        with self.cv:
            if not self.cv.wait_for(lambda: s.started or s.finished is not None, 1.5):
                self.interrupt(s, "search_unavailable")
                if not self.cv.wait_for(lambda: s.finished is not None, .85):
                    raise FileError("search_cleanup_unconfirmed")
            if not s.started:
                raise FileError(s.start_error or "search_unavailable", searchCleanup="not_spawned")

    def interrupt(self, s, reason):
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
                s.log("stopping", reason=reason)
        self.cv.notify_all()

    def release(self, s):
        if s.finished is not None and self.sessions.pop(s.sid, None) is s:
            with suppress(OSError, ValueError):
                s.log("released", cachedResults=len(s.rows), retainedSessions=len(self.sessions))
            s.rows.clear()

    def watch(self):
        with self.cv:
            while not self.closed or any(s.finished is None for s in self.sessions.values()):
                now = time.monotonic()
                for s in list(self.sessions.values()):
                    if s.finished is None and not s.stopping_at and s.lease < min(now, s.deadline):
                        s.purge = True
                        self.interrupt(s, "permission_denied")
                    elif s.finished is None and (s.stopping_at or now >= s.deadline):
                        self.interrupt(s, s.reason or "timed_out")
                    elif s.finished is not None and (s.purge or now - s.finished >= limits.RETENTION):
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

    def cursor(self, s, pos):
        mac = hmac.new(self.key, f"{s.sid}/{pos}".encode(), hashlib.sha256).hexdigest()
        return f"{pos:x}.{mac}"

    def page(self, s, pos, length, start=False):
        with self.cv:
            self.cv.wait_for(lambda: s.finished is not None or len(s.rows) - pos >= length or s.purge
                             or (not start and s.stopping_at is not None), timeout=0.28 if start else 0.14)
            if s.purge:
                raise FileError("workspace_registration_changed")
            rows = []
            if start or s.finished is not None or s.stopping_at is not None or len(s.rows) - pos >= length:
                cost = 0
                for row in s.rows[pos:pos + length]:
                    cost += len(json.dumps(row).encode()) + 2
                    if cost > limits.MAX_PAGE_BYTES:
                        break
                    rows.append(row)
            end = pos + len(rows)
            return {**s.summary(), "results": rows, "nextCursor": self.cursor(s, end),
                    "hasMore": s.finished is None or end < len(s.rows)}

    def execute(self, task, namespace=None):
        args, tool = task["arguments"], task["tool"]
        with self.cv:
            owner = (task["subject"], task["workspaceId"], task["workspaceRevision"], namespace)
            if tool == "list_searches":
                return {"searches": [s.summary() for s in self.sessions.values() if s.owner == owner and not s.purge]}
            s = self.sessions.get(args["search_id"])
            if not s or s.purge or s.owner != owner:
                raise FileError("search_expired")
            if tool == "stop_search":
                self.interrupt(s, "cancelled")
                if not self.cv.wait_for(lambda: s.finished is not None, .8):
                    raise FileError("search_cleanup_unconfirmed")
                if s.reason == "search_cleanup_unconfirmed":
                    raise FileError(s.reason)
                return self.page(s, 0, 0)
            token = args["cursor"]
            try:
                pos = int(token.partition(".")[0], 16)
            except ValueError:
                raise FileError("invalid_cursor") from None
            if not 0 <= pos <= len(s.rows) or not hmac.compare_digest(token.encode(), self.cursor(s, pos).encode()):
                raise FileError("invalid_cursor")
            return self.page(s, pos, args.get("length", 8))

    def renew(self, sid, allowed):
        with self.cv:
            s = self.sessions.get(sid)
            if not s:
                return False
            if not allowed:
                s.purge = True
                self.interrupt(s, "permission_denied")
            elif s.finished is None and not s.stopping_at and time.monotonic() < s.lease:
                s.lease = time.monotonic() + 10.0
            return s.finished is None

    def stop_generation(self, wid, revision, subject, namespace=None):
        with self.cv:
            for s in self.sessions.values():
                if s.owner == (subject, wid, revision, namespace):
                    self.interrupt(s, "permission_denied")
            self.cv.notify_all()

    def forget(self, wid=None):
        with self.cv:
            targets = [s for s in self.sessions.values() if wid is None or s.owner[1] == wid]
            if wid is None:
                self.closed = True
            for s in targets:
                s.purge = True
                s.rows.clear()
                s.retained = 0
                self.interrupt(s, "cancelled")
            self.cv.notify_all()
            ok = self.cv.wait_for(lambda: all(s.finished is not None for s in targets), 1.7)
            for s in targets:
                if s.finished is not None:
                    self.release(s)
            return ok and all(s.reason != "search_cleanup_unconfirmed" for s in targets)
