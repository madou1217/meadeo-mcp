"""Isolated bounded reader. Only the parent agent starts this module."""
import codecs
from contextlib import contextmanager
import errno
import fnmatch
from functools import lru_cache
import itertools
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time

from .agent_protocol import FILE_FRAME_LIMIT
from .file_tools import FileError, DIR_FLAGS, READ_FLAGS, descend, identity, parts, approved_root, verify_directory
from . import search_protocol as limits

CHUNK = 8192
BATCH_ROWS = 16
cancelled = False


def emit(**fields):
    print(json.dumps(fields, ensure_ascii=True, separators=(",", ":")), flush=True)


def interrupted(signum, frame):
    global cancelled
    cancelled = True


def safe_root(path):
    target = Path(path.casefold())
    home = Path(str(Path.home().resolve()).casefold())
    if (target == Path("/") or target == home or target in home.parents or target.is_relative_to(home / "library")
            or (len(target.parts) == 3 and target.parts[1] in ("users","home"))
            or (len(target.parts) >= 4 and target.parts[1] in ("users","home") and target.parts[3] == "library")
            or target.is_relative_to("/system") or target.is_relative_to("/private/var") or os.path.ismount(path)
            or (target.is_relative_to("/volumes") and len(target.parts) <= 3)
            or limits.excluded(target.parts)):
        raise FileError("workspace_boundary")


def matches_glob(path, pattern):
    """Match a workspace-relative glob. Only a whole ** segment crosses /."""
    names, pieces = path.split("/"), pattern.split("/")

    @lru_cache(maxsize=None)
    def match(i, j):
        if j == len(pieces):
            return i == len(names)
        if pieces[j] == "**":
            return match(i,j+1) or (i < len(names) and match(i+1,j))
        return i < len(names) and fnmatch.fnmatchcase(names[i],pieces[j]) and match(i+1,j+1)

    return match(0,0)


class Scan:
    def __init__(self, job):
        self.job = job
        self.args = job["arguments"]
        self.deadline = job["deadline"]
        self.limit = self.args.get("maxResults", limits.MAX_RESULTS)
        self.size = self.args.get("maxFileSize", 1048576)
        self.skips = {}
        self.entries = self.read = self.results = self.retained = 0
        self.root_path = job["root"]
        self.root = None
        self.root_parent_fd = job.get("rootParentFd")
        self.root_name = job.get("rootName")
        self.target_opened = False
        self.rg = [job["rg"], "--no-config", "--no-mmap", "--threads=1", "--engine=default",
                   "--regex-size-limit=1M", "--dfa-size-limit=1M", "--color=never", "--no-heading",
                   "--no-filename", "--line-number", "--line-buffered"]
        if not self.args.get("regex"):
            self.rg.append("--fixed-strings")
        self.rg += ["-e", self.args["pattern"]]

    def check(self):
        if cancelled or os.getppid() != self.job["parent"]:
            raise FileError("cancelled")
        if time.monotonic() >= self.deadline:
            raise FileError("timed_out")

    def stats(self):
        return dict(entries=self.entries, readBytes=self.read, skipped=self.skips)

    def skip(self, reason):
        self.skips[reason] = self.skips.get(reason, 0) + 1

    def verify(self, names, fd):
        self.check()
        if self.root_parent_fd is not None:
            try:
                current = os.open(self.root_name, DIR_FLAGS, dir_fd=self.root_parent_fd)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    raise FileError("workspace_reregistration_required") from None
                raise FileError("search_unavailable") from None
            try:
                if not os.path.samestat(os.fstat(current), os.fstat(self.root)):
                    raise FileError("workspace_reregistration_required")
            finally:
                os.close(current)
        else:
            with approved_root(self.root_path, "search_unavailable") as current:
                if not os.path.samestat(os.fstat(current), os.fstat(self.root)):
                    raise FileError("workspace_reregistration_required")
        try:
            verify_directory(self.root, names, fd)
        except (FileNotFoundError, NotADirectoryError, FileError):
            raise FileError("directory_changed") from None

    @contextmanager
    def matcher(self, stream, count):
        self.check()
        p = subprocess.Popen([*self.rg, "--max-count", str(count), "-"], stdin=stream, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, pass_fds=self.job["fence"], env={"LC_ALL":"C","PATH":os.defpath})
        try:
            yield p
        finally:
            p.stdout.close()
            if p.poll() is None:
                p.kill()
            p.wait()

    def matches(self, stream, rel, filename, publish):
        rows = []
        cap = self.limit - self.results
        with self.matcher(stream, cap) as p:
            while True:
                self.check()
                line = p.stdout.readline(CHUNK)
                if not line:
                    break
                number, data = line.split(b":", 1)
                long = not line.endswith(b"\n") and len(line) == CHUNK
                if long:
                    while line and not line.endswith(b"\n"):
                        self.check()
                        line = p.stdout.readline(CHUNK)
                data = data.rstrip(b"\r\n") if not long else data
                snippet = data[:512].decode("utf8", "ignore")
                row = dict(path=rel, snippet=snippet, truncated=long or len(data)>512)
                if not filename:
                    row["lineNumber"] = int(number)
                cost = len(json.dumps(row).encode())
                if self.retained + cost > limits.MAX_RETAINED:
                    publish(rows)
                    raise FileError("result_bytes_limit")
                rows.append(row)
                self.retained += cost
                if len(rows) == BATCH_ROWS:
                    publish(rows)
                    rows.clear()
            rc = p.wait()
            self.check()
            if rc not in (0, 1):
                raise FileError("search_unavailable")
        publish(rows)
        if self.results == self.limit:
            raise FileError("max_results")

    def file(self, parent, names, name, st):
        rel = "/".join([*names,name])
        if self.args.get("include") and not any(matches_glob(rel,g) for g in self.args["include"]):
            self.skip("filtered")
            return
        if st.st_size > self.size:
            self.skip("oversize")
            return
        if st.st_blocks * 512 < st.st_size:
            self.skip("sparse")
            return
        self.verify(names,parent)
        filename = self.args["searchType"] == "filename"
        with tempfile.TemporaryFile() as source:
            if filename:
                source.write(name.encode() + b"\n")
            else:
                if st.st_size > limits.MAX_READ-self.read:
                    raise FileError("read_limit")
                with os.fdopen(os.open(name, READ_FLAGS, dir_fd=parent), "rb", buffering=0) as fd:
                    if identity(os.fstat(fd.fileno())) != identity(st):
                        raise FileError("directory_changed")
                    left = st.st_size
                    decode = codecs.getincrementaldecoder("utf8")()
                    while left:
                        self.check()
                        chunk = fd.read(min(CHUNK,left))
                        self.read += len(chunk)
                        left -= len(chunk)
                        if not chunk:
                            raise FileError("directory_changed")
                        try:
                            decode.decode(chunk, final=not left)
                        except UnicodeDecodeError:
                            self.skip("binary")
                            return
                        if b"\0" in chunk:
                            self.skip("binary")
                            return
                        source.write(chunk)
                    if identity(os.fstat(fd.fileno())) != identity(st):
                        raise FileError("directory_changed")
            source.seek(0)
            def publish(batch):
                self.publish(parent, names, name, st, batch)

            self.matches(source, rel, filename, publish)

    def publish(self, parent, names, name, st, rows):
        # Re-open the registered path for each bounded batch, including EOF.
        self.verify(names,parent)
        if identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity(st):
            raise FileError("directory_changed")
        for row in rows:
            self.check()
            self.results += 1
            emit(row=row, **self.stats())

    def walk(self, names, depth, fd):
        self.verify(names,fd)
        before = os.fstat(fd)
        with os.scandir(fd) as scan:
            items = sorted(e.name for e in itertools.islice(scan, limits.MAX_ENTRIES-self.entries+1))
        if self.entries + len(items) > limits.MAX_ENTRIES:
            raise FileError("entry_limit")
        self.entries += len(items)
        for name in items:
            self.check()
            child = [*names,name]
            rel = "/".join(child)
            if limits.excluded(child) or any(matches_glob(rel,g) for g in self.args.get("exclude", [])):
                self.skip("excluded")
                continue
            try:
                parts(rel)
            except (FileError, UnicodeError):
                self.skip("unsafe")
                continue
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if st.st_dev != before.st_dev:
                self.skip("unsafe")
            elif stat.S_ISDIR(st.st_mode):
                if depth >= limits.MAX_DEPTH:
                    raise FileError("depth_limit")
                with descend(fd,[name],before.st_dev) as sub:
                    if not os.path.samestat(st,os.fstat(sub)):
                        raise FileError("directory_changed")
                    self.walk(child,depth+1,sub)
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                self.file(fd,names,name,st)
            else:
                self.skip("unsafe")
        self.verify(names,fd)
        if os.fstat(fd).st_mtime_ns != before.st_mtime_ns:
            raise FileError("directory_changed")

    def run(self):
        self.check()
        names = parts(self.args["path"])
        if len(names) > limits.MAX_DEPTH:
            raise FileError("depth_limit")
        safe_root(self.root_path)
        safe_root(os.path.join(self.root_path,*names))
        inherited = self.job.get("rootFd")
        with self.opened_root(inherited) as root:
            self.root = root
            current = os.fstat(root)
            if [current.st_dev,current.st_ino] != self.job["rootIdentity"]:
                raise FileError("workspace_reregistration_required")
            if inherited is not None:
                if self.root_parent_fd is None or not self.root_name:
                    raise FileError("search_unavailable")
                self.verify([], root)
            # Compile even when every candidate is excluded.
            with open(os.devnull, "rb") as empty, self.matcher(empty,1) as p:
                rc = p.wait()
                self.check()
                if rc not in (0,1):
                    raise FileError("invalid_regex" if self.args.get("regex") else "search_unavailable")
            # Apply client excludes to explicit subdirectory roots as well.
            for i in range(1,len(names)+1):
                prefix = "/".join(names[:i])
                if any(matches_glob(prefix,g)
                       for g in self.args.get("exclude", [])):
                    self.skip("excluded")
                    return
            with descend(root,names,current.st_dev) as fd:
                self.target_opened = True
                self.walk(names,len(names),fd)

    @contextmanager
    def opened_root(self, inherited):
        if inherited is None:
            with approved_root(self.root_path, "search_unavailable") as root:
                yield root
            return
        try:
            root = os.dup(inherited)
        except OSError:
            raise FileError("search_unavailable") from None
        try:
            st = os.fstat(root)
            if not stat.S_ISDIR(st.st_mode) or [st.st_dev, st.st_ino] != self.job["rootIdentity"]:
                raise FileError("workspace_reregistration_required")
            yield root
        finally:
            os.close(root)


def main():
    signal.signal(signal.SIGTERM, interrupted)
    frame = sys.stdin.buffer.readline(FILE_FRAME_LIMIT)
    if not frame.endswith(b"\n"):
        return 1  # Incomplete/uncommitted job; never open the workspace.
    scan = Scan(json.loads(frame))
    try:
        scan.run()
        reason = None if scan.results else "no_match"
    except FileError as exc:
        reason = str(exc)
        if reason in ("volume_boundary","invalid_path"):
            reason = "workspace_boundary"
    except PermissionError:
        reason = "permission_denied"
    except (FileNotFoundError,NotADirectoryError):
        reason = "directory_changed" if scan.target_opened else "not_found"
    except OSError as exc:
        reason = "directory_changed" if scan.target_opened and exc.errno == errno.ELOOP else "search_unavailable"
    except ValueError:
        reason = "search_unavailable"
    emit(finished=True, reason=reason, **scan.stats())


if __name__ == "__main__":
    sys.exit(main())
