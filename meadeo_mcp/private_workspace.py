"""Bounded per-conversation workspace snapshots under the agent private directory."""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import json
import os
import re
import stat
import sys
import uuid

from .file_tools import FileError, root_handle

MAX_ENTRIES = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_DEPTH = 16
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
NAMESPACE = re.compile(r"[0-9a-f]{32}")


class CopyLimited(FileError):
    pass


def valid_namespace(value):
    return isinstance(value, str) and NAMESPACE.fullmatch(value) is not None


def fd_path(fd):
    if sys.platform == "darwin":
        raw = fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)
        path = raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
    else:
        path = os.readlink(f"/dev/fd/{fd}")
    real = os.path.realpath(path)
    if not real.startswith("/") or real == "/":
        raise FileError("m16_private_unavailable")
    return real


def _subdir(parent, name, create=False):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise FileError("m16_private_unavailable")
    except BaseException:
        os.close(fd)
        raise
    return fd


def ensure(private_fd, namespace, canonical_root, canonical_identity):
    """Return the persistent private snapshot root for one conversation namespace."""
    if not valid_namespace(namespace):
        raise FileError("m16_context_invalid")
    if not isinstance(canonical_root, str) or not canonical_root.startswith("/") \
            or os.path.realpath(canonical_root) != canonical_root:
        raise FileError("m16_private_unavailable")
    if (not isinstance(canonical_identity, (list, tuple)) or len(canonical_identity) != 2
            or any(type(item) is not int for item in canonical_identity)):
        raise FileError("m16_private_unavailable")
    try:
        top = _subdir(private_fd, "m16", create=True)
    except OSError:
        raise FileError("m16_private_unavailable") from None
    try:
        ns = _subdir(top, namespace, create=True)
        try:
            for name in ("home", "tmp", "cache"):
                fd = _subdir(ns, name, create=True)
                os.close(fd)
            base = fd_path(ns)
            root_path = os.path.join(base, "root")
            marker_path = os.path.join(base, "ready.json")
            lock_fd = os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=ns)
            try:
                st = os.fstat(lock_fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                        or stat.S_IMODE(st.st_mode) != 0o600):
                    raise FileError("m16_private_unavailable")
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                if os.path.exists(marker_path):
                    return _existing(base, root_path, marker_path, canonical_root)
                # No published marker means no task ever received this
                # namespace. Clean only an interrupted creation owned by this
                # agent while holding the namespace lock.
                _cleanup_unpublished(ns)
                return _create(ns, base, canonical_root, canonical_identity)
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
        finally:
            os.close(ns)
    finally:
        os.close(top)


def _cleanup_unpublished(ns):
    names = []
    with os.scandir(ns) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        if name == "root" or re.fullmatch(r"root\.tmp-[0-9a-f]{32}", name):
            _remove_tree(ns, name)
        elif re.fullmatch(r"ready\.tmp-[0-9a-f]{32}", name):
            try:
                os.unlink(name, dir_fd=ns)
            except FileNotFoundError:
                pass


def _existing(base, root_path, marker_path, canonical_root):
    try:
        with open(marker_path, "rb") as handle:
            marker = json.loads(handle.read(4096).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        raise FileError("m16_private_unavailable") from None
    if (not isinstance(marker, dict) or marker.get("canonicalRoot") != canonical_root
            or not isinstance(marker.get("rootIdentity"), list)
            or any(type(item) is not int for item in marker["rootIdentity"])):
        raise FileError("m16_private_unavailable")
    try:
        with root_handle(root_path) as fd:
            st = os.fstat(fd)
    except (OSError, FileError):
        raise FileError("m16_private_unavailable") from None
    identity = [st.st_dev, st.st_ino]
    if identity != marker["rootIdentity"]:
        raise FileError("m16_private_unavailable")
    return {"base": base, "root": root_path, "rootIdentity": identity,
            "entries": marker.get("entries"), "bytes": marker.get("bytes")}


def _create(ns, base, canonical_root, canonical_identity):
    temp_name = "root.tmp-" + uuid.uuid4().hex
    os.mkdir(temp_name, 0o700, dir_fd=ns)
    renamed_root = False
    published = False
    try:
        dst = os.open(temp_name, DIR_FLAGS, dir_fd=ns)
        try:
            with root_handle(canonical_root) as src:
                source_stat = os.fstat(src)
                if [source_stat.st_dev, source_stat.st_ino] != list(canonical_identity):
                    raise FileError("m16_private_unavailable")
                budget = {"entries": 0, "bytes": 0}
                _copy_tree(src, dst, budget, MAX_DEPTH)
                os.fsync(dst)
                root_identity = [source_stat.st_dev, source_stat.st_ino]
                final_identity = [os.fstat(dst).st_dev, os.fstat(dst).st_ino]
        finally:
            os.close(dst)
        os.rename(temp_name, "root", src_dir_fd=ns, dst_dir_fd=ns)
        renamed_root = True
        os.fsync(ns)
        with root_handle(os.path.join(base, "root")) as check:
            st = os.fstat(check)
        if [st.st_dev, st.st_ino] != final_identity:
            raise FileError("m16_private_unavailable")
        marker = {"canonicalRoot": canonical_root, "rootIdentity": final_identity,
                  "sourceIdentity": root_identity, "entries": budget["entries"], "bytes": budget["bytes"],
                  "createdAt": datetime.now(timezone.utc).isoformat()}
        _publish_marker(ns, marker)
        published = True
        return {"base": base, "root": os.path.join(base, "root"), "rootIdentity": final_identity,
                "entries": budget["entries"], "bytes": budget["bytes"]}
    except BaseException as exc:
        try:
            _remove_tree(ns, temp_name)
        except OSError:
            pass
        if renamed_root and not published:
            try:
                _remove_tree(ns, "root")
                os.fsync(ns)
            except OSError:
                pass
        if isinstance(exc, CopyLimited):
            raise
        if isinstance(exc, FileError):
            raise
        if isinstance(exc, OSError):
            raise FileError("m16_private_unavailable") from None
        raise


def _publish_marker(ns, marker):
    name = "ready.tmp-" + uuid.uuid4().hex
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=ns)
    try:
        os.write(fd, json.dumps(marker, separators=(",", ":"), sort_keys=True).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(name, "ready.json", src_dir_fd=ns, dst_dir_fd=ns)
    os.fsync(ns)


def _remove_tree(parent, name):
    try:
        fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        return
    try:
        with os.scandir(fd) as entries:
            names = [entry.name for entry in entries]
        for child in names:
            st = os.stat(child, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                _remove_tree(fd, child)
            else:
                os.unlink(child, dir_fd=fd)
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent)


def _copy_tree(src_fd, dst_fd, budget, depth):
    try:
        with os.scandir(src_fd) as iterator:
            entries = sorted(iterator, key=lambda entry: entry.name)
    except OSError:
        raise FileError("m16_private_unavailable") from None
    for entry in entries:
        name = entry.name
        if (not isinstance(name, str) or not name or name in (".", "..") or "/" in name
                or "\0" in name or not name.isprintable()):
            raise CopyLimited("m16_private_copy_limited")
        budget["entries"] += 1
        if budget["entries"] > MAX_ENTRIES:
            raise CopyLimited("m16_private_copy_limited")
        try:
            st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
        except OSError:
            raise FileError("m16_private_unavailable") from None
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            if depth <= 0:
                raise CopyLimited("m16_private_copy_limited")
            try:
                os.mkdir(name, 0o700, dir_fd=dst_fd)
                child_dst = os.open(name, DIR_FLAGS, dir_fd=dst_fd)
            except OSError:
                raise FileError("m16_private_unavailable") from None
            try:
                try:
                    child_src = os.open(name, DIR_FLAGS, dir_fd=src_fd)
                except OSError:
                    raise FileError("m16_private_unavailable") from None
                try:
                    opened = os.fstat(child_src)
                    if opened.st_ino != st.st_ino or opened.st_dev != st.st_dev:
                        raise CopyLimited("m16_private_copy_limited")
                    _copy_tree(child_src, child_dst, budget, depth - 1)
                finally:
                    os.close(child_src)
                try:
                    os.fchmod(child_dst, mode & 0o777)
                except OSError:
                    raise FileError("m16_private_unavailable") from None
            finally:
                os.close(child_dst)
        elif stat.S_ISREG(st.st_mode):
            if st.st_nlink != 1 or st.st_size > MAX_FILE:
                raise CopyLimited("m16_private_copy_limited")
            budget["bytes"] += st.st_size
            if budget["bytes"] > MAX_BYTES:
                raise CopyLimited("m16_private_copy_limited")
            try:
                src = os.open(name, FILE_FLAGS, dir_fd=src_fd)
            except OSError:
                raise FileError("m16_private_unavailable") from None
            try:
                opened = os.fstat(src)
                if (not stat.S_ISREG(opened.st_mode) or opened.st_ino != st.st_ino
                        or opened.st_dev != st.st_dev or opened.st_nlink != 1):
                    raise CopyLimited("m16_private_copy_limited")
                try:
                    dst = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                  0o600, dir_fd=dst_fd)
                except OSError:
                    raise FileError("m16_private_unavailable") from None
                try:
                    remaining = st.st_size
                    while remaining > 0:
                        chunk = os.read(src, min(65536, remaining))
                        if not chunk:
                            raise CopyLimited("m16_private_copy_limited")
                        view = memoryview(chunk)
                        while view:
                            written = os.write(dst, view)
                            view = view[written:]
                        remaining -= len(chunk)
                    if os.read(src, 1):
                        raise CopyLimited("m16_private_copy_limited")
                    os.fchmod(dst, mode & 0o777)
                finally:
                    os.close(dst)
            finally:
                os.close(src)
        else:
            raise CopyLimited("m16_private_copy_limited")
