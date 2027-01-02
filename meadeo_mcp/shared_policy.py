"""Bounded identity and content pins for explicitly shared workspace targets."""
from __future__ import annotations

from contextlib import contextmanager
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import itertools
import json
import os
import stat
import sys
import uuid

from . import path_policy
from .file_tools import FileError, root_handle

MAX_ENTRIES = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_DEPTH = 16
MAX_STATE = 16 * 1024 * 1024
STATE_DIR = "m15-shared"
if os.name == 'posix':
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
else:
    DIR_FLAGS = FILE_FLAGS = 0
MUTATING = frozenset(("write_file", "edit_block", "create_directory", "move_file"))


def _limited():
    raise FileError("m16_private_copy_limited")


def _changed():
    raise FileError("file_changed")


def _binding_changed():
    raise FileError("shared_binding_changed")


def _exact_entry(parent, name):
    """Return True only when ``name`` exactly matches a real directory entry.

    macOS volumes are normally case- and normalization-insensitive.  A path
    that resolves only through an alias must never satisfy a confirmed shared
    binding, so an alias-only match fails closed with shared_binding_changed.
    """
    key = path_policy.alias_key(name)
    alias = False
    try:
        with os.scandir(parent) as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_ENTRIES:
                    _limited()
                if entry.name == name:
                    return True
                if not alias and path_policy.alias_key(entry.name) == key:
                    alias = True
    except FileError:
        raise
    except OSError:
        _changed()
    if alias:
        _binding_changed()
    return False


def _key(canonical_root, shared_target):
    material = canonical_root + "\0" + shared_target
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _state_dir(private_fd):
    try:
        os.mkdir(STATE_DIR, 0o700, dir_fd=private_fd)
    except FileExistsError:
        pass
    except OSError:
        raise FileError("m16_private_unavailable") from None
    try:
        fd = os.open(STATE_DIR, DIR_FLAGS, dir_fd=private_fd)
    except OSError:
        raise FileError("m16_private_unavailable") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise FileError("m16_private_unavailable")
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def _locked(private_fd, key):
    directory = _state_dir(private_fd)
    try:
        lock = os.open(key + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            st = os.fstat(lock)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600):
                raise FileError("m16_private_unavailable")
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield directory
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def _load_state(directory, key):
    try:
        fd = os.open(key + ".json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise FileError("m16_private_unavailable") from None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > MAX_STATE):
            raise FileError("m16_private_unavailable")
        raw = os.read(fd, MAX_STATE + 1)
        if len(raw) > MAX_STATE:
            raise FileError("m16_private_unavailable")
        state = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        raise FileError("m16_private_unavailable") from None
    finally:
        os.close(fd)
    if not isinstance(state, dict) or state.get("version") != 1:
        raise FileError("m16_private_unavailable")
    return state


def _save_state(directory, key, state):
    temp = key + ".tmp-" + uuid.uuid4().hex
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_STATE:
        raise FileError("m16_private_copy_limited")
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if not written:
                    raise FileError("m16_private_unavailable")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, key + ".json", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    except FileError:
        raise
    except OSError:
        raise FileError("m16_private_unavailable") from None
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _open_chain(root_fd, names, source_device, *, identities=None):
    current = os.dup(root_fd)
    try:
        for name in names:
            path_policy.component(name)
            if not _exact_entry(current, name):
                _changed()
            try:
                before = os.stat(name, dir_fd=current, follow_symlinks=False)
            except OSError:
                _changed()
            if (not stat.S_ISDIR(before.st_mode) or before.st_dev != source_device
                    or before.st_nlink == 0):
                _changed()
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=current)
            except OSError:
                _changed()
            opened = os.fstat(child)
            if not os.path.samestat(before, opened) or not stat.S_ISDIR(opened.st_mode):
                os.close(child)
                _changed()
            try:
                if not _exact_entry(current, name):
                    _changed()
            except BaseException:
                os.close(child)
                raise
            if identities is not None:
                identities.append((opened.st_dev, opened.st_ino))
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise


def _recheck_chain(root_fd, names, source_device, identities):
    observed = []
    current = _open_chain(root_fd, names, source_device, identities=observed)
    os.close(current)
    if observed != list(identities):
        _binding_changed()


def _file_meta(st):
    return {"type": "file", "dev": st.st_dev, "ino": st.st_ino,
            "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
            "nlink": st.st_nlink, "size": st.st_size,
            "mtimeNs": st.st_mtime_ns, "ctimeNs": st.st_ctime_ns}


def _dir_meta(st):
    return {"type": "dir", "dev": st.st_dev, "ino": st.st_ino, "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid, "gid": st.st_gid}


def _check_name(name):
    if (not isinstance(name, str) or not name or name in (".", "..")
            or "/" in name or "\\" in name or "\0" in name or not name.isprintable()):
        raise FileError("unsafe_file")


def _scan_file(parent, name, source_device):
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        _changed()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise FileError("unsafe_file")
    if before.st_dev != source_device or before.st_nlink != 1 or before.st_size > MAX_FILE:
        if before.st_size > MAX_FILE:
            _limited()
        _changed()
    try:
        fd = os.open(name, FILE_FLAGS, dir_fd=parent)
    except OSError:
        _changed()
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened)
                or _file_meta(opened) != _file_meta(before)):
            _changed()
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                _changed()
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            _changed()
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (_file_meta(after) != _file_meta(before) or not os.path.samestat(after, current)
                or _file_meta(current) != _file_meta(before)):
            _changed()
        entry = _file_meta(before)
        entry["sha256"] = digest.hexdigest()
        return entry
    finally:
        os.close(fd)


def _scan_dir(fd, prefix, depth, source_device, entries, budget, omit, seen_omit):
    initial = os.fstat(fd)
    if not stat.S_ISDIR(initial.st_mode) or initial.st_dev != source_device:
        _changed()
    mark = (initial.st_dev, initial.st_ino, initial.st_mode, initial.st_mtime_ns, initial.st_ctime_ns)
    remaining = MAX_ENTRIES - budget["entries"]
    if remaining < 0:
        _limited()
    try:
        with os.scandir(fd) as scan:
            names = sorted(entry.name for entry in itertools.islice(scan, remaining + len(omit) + 1))
    except OSError:
        _changed()
    for name in names:
        _check_name(name)
        path = name if not prefix else prefix + "/" + name
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except OSError:
            _changed()
        held = omit.get(path)
        if (held is not None and stat.S_ISREG(st.st_mode)
                and (st.st_dev, st.st_ino) == held):
            seen_omit.add(path)
            continue
        if stat.S_ISLNK(st.st_mode):
            raise FileError("unsafe_file")
        if st.st_dev != source_device:
            _changed()
        if stat.S_ISDIR(st.st_mode):
            if depth >= MAX_DEPTH:
                _limited()
            budget["entries"] += 1
            if budget["entries"] > MAX_ENTRIES:
                _limited()
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            except OSError:
                _changed()
            try:
                opened = os.fstat(child)
                if not os.path.samestat(st, opened) or not stat.S_ISDIR(opened.st_mode):
                    _changed()
                entries[path] = _dir_meta(st)
                _scan_dir(child, path, depth + 1, source_device, entries, budget, omit, seen_omit)
            finally:
                os.close(child)
        elif stat.S_ISREG(st.st_mode):
            budget["entries"] += 1
            if budget["entries"] > MAX_ENTRIES:
                _limited()
            if st.st_nlink != 1 or st.st_size > MAX_FILE:
                if st.st_size > MAX_FILE:
                    _limited()
                _changed()
            budget["bytes"] += st.st_size
            if budget["bytes"] > MAX_BYTES:
                _limited()
            entry = _scan_file(fd, name, source_device)
            if entry is None:
                _changed()
            entries[path] = entry
        else:
            raise FileError("unsafe_file")
    end = os.fstat(fd)
    if mark != (end.st_dev, end.st_ino, end.st_mode, end.st_mtime_ns, end.st_ctime_ns):
        _changed()


def _omit_for_scan(shared_target, omit):
    if omit is None:
        return {}
    if not isinstance(omit, dict) or len(omit) > 8:
        raise FileError("m16_context_invalid")
    result = {}
    for path, identity in omit.items():
        if not isinstance(path, str) or not path_policy.within(path, shared_target):
            continue
        if path == shared_target:
            _changed()
        rel = path[len(shared_target) + 1:]
        try:
            path_policy.relative_parts(rel)
        except path_policy.InvalidPath:
            _changed()
        if (not isinstance(identity, (list, tuple)) or len(identity) != 2
                or any(type(item) is not int for item in identity)):
            _changed()
        result[rel] = (identity[0], identity[1])
    return result


def scan(canonical_root, canonical_identity, shared_target, omit=None):
    """Return a bounded identity, metadata and content-digest snapshot."""
    try:
        path_policy.relative_parts(shared_target)
    except path_policy.InvalidPath:
        raise FileError("m16_context_invalid") from None
    omit = _omit_for_scan(shared_target, omit)
    if (not isinstance(canonical_root, str) or not canonical_root.startswith("/")
            or os.path.realpath(canonical_root) != canonical_root
            or not isinstance(canonical_identity, (list, tuple)) or len(canonical_identity) != 2
            or any(type(item) is not int for item in canonical_identity)):
        raise FileError("m16_private_unavailable")
    try:
        with root_handle(canonical_root) as root:
            root_stat = os.fstat(root)
            if [root_stat.st_dev, root_stat.st_ino] != list(canonical_identity):
                _changed()
            names = path_policy.relative_parts(shared_target)
            chain = []
            parent = _open_chain(root, names[:-1], root_stat.st_dev, identities=chain)
            try:
                leaf = names[-1]

                def confirm_binding():
                    if not os.path.samestat(root_stat, os.fstat(root)):
                        _changed()
                    if not _exact_entry(parent, leaf):
                        _changed()
                    _recheck_chain(root, names[:-1], root_stat.st_dev, chain)

                if not _exact_entry(parent, leaf):
                    _recheck_chain(root, names[:-1], root_stat.st_dev, chain)
                    if _exact_entry(parent, leaf):
                        _changed()
                    if omit:
                        _changed()
                    return {"kind": "missing"}
                try:
                    st = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                except OSError:
                    _changed()
                if stat.S_ISLNK(st.st_mode):
                    raise FileError("unsafe_file")
                if stat.S_ISDIR(st.st_mode):
                    try:
                        child = os.open(leaf, DIR_FLAGS, dir_fd=parent)
                    except OSError:
                        _changed()
                    try:
                        opened = os.fstat(child)
                        if not os.path.samestat(st, opened) or st.st_dev != root_stat.st_dev:
                            _changed()
                        entries = {}
                        budget = {"entries": 0, "bytes": 0}
                        seen_omit = set()
                        _scan_dir(child, "", 0, root_stat.st_dev, entries, budget, omit, seen_omit)
                        if set(omit) - seen_omit:
                            _changed()
                        after = os.fstat(child)
                        if (after.st_dev, after.st_ino, after.st_mode) != (st.st_dev, st.st_ino, st.st_mode):
                            _changed()
                        result = {"kind": "dir", **_dir_meta(st), "entries": entries,
                                  "count": budget["entries"], "bytes": budget["bytes"]}
                    finally:
                        os.close(child)
                    confirm_binding()
                    return result
                if stat.S_ISREG(st.st_mode):
                    if omit:
                        _changed()
                    entry = _scan_file(parent, leaf, root_stat.st_dev)
                    if entry is None:
                        _changed()
                    confirm_binding()
                    return {"kind": "file", **entry}
                raise FileError("unsafe_file")
            finally:
                os.close(parent)
    except FileError:
        raise
    except OSError:
        raise FileError("m16_private_unavailable") from None
    except Exception:
        raise FileError("m16_private_unavailable") from None


def _fd_path(fd):
    if sys.platform == "darwin":
        raw = fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)
        path = raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
    else:
        path = os.readlink(f"/dev/fd/{fd}")
    real = os.path.realpath(path)
    if not real.startswith("/") or real == "/":
        raise FileError("m16_private_unavailable")
    return real


def _content_view(value):
    if value["kind"] == "missing":
        return {"kind": "missing"}
    if value["kind"] == "file":
        return {"kind": "file", "size": value["size"], "sha256": value["sha256"]}
    entries = {}
    for path, entry in value["entries"].items():
        entries[path] = ("dir",) if entry["type"] == "dir" else (
            "file", entry["size"], entry["sha256"])
    return {"kind": "dir", "entries": entries, "count": value["count"], "bytes": value["bytes"]}


def _meta_for(entry, kind):
    result = {"type": kind}
    fields = ("dev", "ino", "mode", "uid", "gid") if kind == "dir" else (
        "dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtimeNs", "ctimeNs")
    result.update({key: entry[key] for key in fields})
    return result


def _dir_key(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_mtime_ns, st.st_ctime_ns)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if not written:
            raise FileError("m16_private_unavailable")
        view = view[written:]


def _ensure_dirs(root_fd, names):
    current = os.dup(root_fd)
    try:
        device = os.fstat(root_fd).st_dev
        for name in names:
            path_policy.component(name)
            try:
                os.mkdir(name, 0o700, dir_fd=current)
            except FileExistsError:
                pass
            except OSError:
                raise FileError("m16_private_unavailable") from None
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=current)
            except OSError:
                raise FileError("m16_private_unavailable") from None
            try:
                st = os.fstat(child)
                if not stat.S_ISDIR(st.st_mode) or st.st_dev != device:
                    _changed()
                os.close(current)
                current = child
            except BaseException:
                os.close(child)
                raise
        return current
    except BaseException:
        os.close(current)
        raise


def _copy_snapshot_file(src_parent, name, entry, dst_parent, dst_name):
    try:
        before = os.stat(name, dir_fd=src_parent, follow_symlinks=False)
    except OSError:
        _changed()
    if (_file_meta(before) != _meta_for(entry, "file") or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1):
        _changed()
    try:
        src = os.open(name, FILE_FLAGS, dir_fd=src_parent)
    except OSError:
        _changed()
    try:
        opened = os.fstat(src)
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened)
                or _file_meta(opened) != _file_meta(before)):
            _changed()
        try:
            dst = os.open(dst_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600, dir_fd=dst_parent)
        except OSError:
            raise FileError("m16_private_unavailable") from None
        expected = hashlib.sha256()
        try:
            remaining = entry["size"]
            while remaining:
                chunk = os.read(src, min(65536, remaining))
                if not chunk:
                    _changed()
                expected.update(chunk)
                _write_all(dst, chunk)
                remaining -= len(chunk)
            if os.read(src, 1):
                _changed()
            os.fsync(dst)
            os.lseek(dst, 0, os.SEEK_SET)
            actual = hashlib.sha256()
            remaining = entry["size"]
            while remaining:
                chunk = os.read(dst, min(65536, remaining))
                if not chunk:
                    _changed()
                actual.update(chunk)
                remaining -= len(chunk)
            if os.read(dst, 1):
                _changed()
        finally:
            os.close(dst)
        after = os.fstat(src)
        try:
            current = os.stat(name, dir_fd=src_parent, follow_symlinks=False)
        except OSError:
            _changed()
        digest = expected.hexdigest()
        if (_file_meta(after) != _file_meta(before) or not os.path.samestat(after, current)
                or _file_meta(current) != _file_meta(before) or actual.hexdigest() != digest
                or digest != entry["sha256"]):
            _changed()
        return digest
    finally:
        os.close(src)


def _copy_snapshot_tree(src_fd, dst_fd, children, prefix, copied):
    before = os.fstat(src_fd)
    before_key = _dir_key(before)
    for name, entry in children.get(prefix, ()):
        path = name if not prefix else prefix + "/" + name
        if entry["type"] == "dir":
            try:
                st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
            except OSError:
                _changed()
            if (_dir_meta(st) != _meta_for(entry, "dir") or not stat.S_ISDIR(st.st_mode)):
                _changed()
            try:
                child_src = os.open(name, DIR_FLAGS, dir_fd=src_fd)
            except OSError:
                _changed()
            try:
                opened = os.fstat(child_src)
                if not os.path.samestat(st, opened) or _dir_key(opened) != _dir_key(st):
                    _changed()
                try:
                    os.mkdir(name, 0o700, dir_fd=dst_fd)
                except OSError:
                    raise FileError("m16_private_unavailable") from None
                try:
                    child_dst = os.open(name, DIR_FLAGS, dir_fd=dst_fd)
                except OSError:
                    raise FileError("m16_private_unavailable") from None
                try:
                    _copy_snapshot_tree(child_src, child_dst, children, path, copied)
                finally:
                    os.close(child_dst)
                if _dir_key(os.fstat(child_src)) != _dir_key(opened):
                    _changed()
                current = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
                if not os.path.samestat(opened, current) or _dir_key(current) != _dir_key(opened):
                    _changed()
                copied.append((path, entry["mode"] & 0o777))
            finally:
                os.close(child_src)
        else:
            _copy_snapshot_file(src_fd, name, entry, dst_fd, name)
            copied.append((path, entry["mode"] & 0o777))
    if _dir_key(os.fstat(src_fd)) != before_key:
        _changed()


def _apply_snapshot_modes(snap_root, shared_target, target_kind, manifest, pinned):
    names = path_policy.relative_parts(shared_target)
    with root_handle(snap_root) as root:
        root_stat = os.fstat(root)
        parent = _open_chain(root, names[:-1], root_stat.st_dev)
        try:
            if target_kind == "file":
                if not _exact_entry(parent, names[-1]):
                    _changed()
                fd = os.open(names[-1], FILE_FLAGS, dir_fd=parent)
                try:
                    os.fchmod(fd, pinned["mode"] & 0o777)
                    if stat.S_IMODE(os.fstat(fd).st_mode) != pinned["mode"] & 0o777:
                        _changed()
                finally:
                    os.close(fd)
                return
            if target_kind != "dir":
                return
            if not _exact_entry(parent, names[-1]):
                _changed()
            fd = os.open(names[-1], DIR_FLAGS, dir_fd=parent)
            try:
                children = {}
                for rel, entry in manifest.items():
                    parent_rel, _, leaf = rel.rpartition("/")
                    children.setdefault(parent_rel, []).append((leaf, entry, rel))
                def walk(directory, prefix):
                    for leaf, entry, rel in children.get(prefix, ()):
                        if entry["type"] == "dir":
                            child = os.open(leaf, DIR_FLAGS, dir_fd=directory)
                            try:
                                walk(child, rel)
                                os.fchmod(child, entry["mode"] & 0o777)
                                if stat.S_IMODE(os.fstat(child).st_mode) != entry["mode"] & 0o777:
                                    _changed()
                            finally:
                                os.close(child)
                        else:
                            child = os.open(leaf, FILE_FLAGS, dir_fd=directory)
                            try:
                                os.fchmod(child, entry["mode"] & 0o777)
                                if stat.S_IMODE(os.fstat(child).st_mode) != entry["mode"] & 0o777:
                                    _changed()
                            finally:
                                os.close(child)
                walk(fd, "")
                os.fchmod(fd, pinned["mode"] & 0o777)
                if stat.S_IMODE(os.fstat(fd).st_mode) != pinned["mode"] & 0o777:
                    _changed()
            finally:
                os.close(fd)
        finally:
            os.close(parent)


def _populate_snapshot(snap_fd, snap_root, canonical_root, canonical_identity, shared_target, pinned):
    names = path_policy.relative_parts(shared_target)
    with root_handle(canonical_root) as root:
        root_stat = os.fstat(root)
        if [root_stat.st_dev, root_stat.st_ino] != list(canonical_identity):
            _changed()
        chain = []
        parent = _open_chain(root, names[:-1], root_stat.st_dev, identities=chain)
        try:
            leaf = names[-1]
            present = _exact_entry(parent, leaf)
            if present:
                try:
                    st = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                except OSError:
                    _changed()
            else:
                st = None
            if pinned["kind"] == "missing":
                if st is not None:
                    _changed()
                current = _ensure_dirs(snap_fd, names[:-1])
                os.close(current)
            elif pinned["kind"] == "file":
                if (st is None or not stat.S_ISREG(st.st_mode)
                        or _file_meta(st) != _meta_for(pinned, "file")):
                    _changed()
                current = _ensure_dirs(snap_fd, names[:-1])
                try:
                    _copy_snapshot_file(parent, leaf, pinned, current, leaf)
                finally:
                    os.close(current)
            elif pinned["kind"] == "dir":
                if (st is None or not stat.S_ISDIR(st.st_mode)
                        or _dir_meta(st) != _meta_for(pinned, "dir")):
                    _changed()
                try:
                    src_dir = os.open(leaf, DIR_FLAGS, dir_fd=parent)
                except OSError:
                    _changed()
                try:
                    opened = os.fstat(src_dir)
                    if not os.path.samestat(st, opened) or _dir_key(opened) != _dir_key(st):
                        _changed()
                    current = _ensure_dirs(snap_fd, names[:-1])
                    try:
                        os.mkdir(leaf, 0o700, dir_fd=current)
                        dst_dir = os.open(leaf, DIR_FLAGS, dir_fd=current)
                        try:
                            children = {}
                            for rel, entry in pinned["entries"].items():
                                parent_rel, _, child_name = rel.rpartition("/")
                                children.setdefault(parent_rel, []).append((child_name, entry))
                            for items in children.values():
                                items.sort(key=lambda item: item[0])
                            copied = []
                            _copy_snapshot_tree(src_dir, dst_dir, children, "", copied)
                        finally:
                            os.close(dst_dir)
                    finally:
                        os.close(current)
                    if _dir_key(os.fstat(src_dir)) != _dir_key(opened):
                        _changed()
                    current_st = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                    if not os.path.samestat(opened, current_st) or _dir_key(current_st) != _dir_key(opened):
                        _changed()
                finally:
                    os.close(src_dir)
            else:
                _changed()
            if pinned["kind"] == "missing":
                if _exact_entry(parent, leaf):
                    _changed()
            elif not _exact_entry(parent, leaf):
                _changed()
            _recheck_chain(root, names[:-1], root_stat.st_dev, chain)
        finally:
            os.close(parent)
    # Verify the complete copied tree before publishing any result, then
    # confirm the pinned canonical source did not change during the copy.
    snap_stat = os.fstat(snap_fd)
    snap_view = scan(snap_root, [snap_stat.st_dev, snap_stat.st_ino], shared_target)
    if _content_view(snap_view) != _content_view(pinned):
        _changed()
    current = scan(canonical_root, canonical_identity, shared_target)
    if current != pinned:
        _changed()
    _apply_snapshot_modes(snap_root, shared_target, pinned["kind"], pinned.get("entries") or {}, pinned)


def _remove_tree_fd(fd):
    with os.scandir(fd) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            os.chmod(name, 0o700, dir_fd=fd, follow_symlinks=False)
            child = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                _remove_tree_fd(child)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=fd)
        else:
            os.unlink(name, dir_fd=fd)
    os.fchmod(fd, 0o700)


@contextmanager
def snapshot(private_fd, canonical_root, canonical_identity, shared_target):
    """Copy the pinned shared target into a private, bounded snapshot for reads."""
    pin = verify(private_fd, canonical_root, canonical_identity, shared_target)
    pinned = pin["snapshot"]
    state_fd = _state_dir(private_fd)
    name = "snap-" + uuid.uuid4().hex
    snap_fd = None
    try:
        try:
            os.mkdir(name, 0o700, dir_fd=state_fd)
            snap_fd = os.open(name, DIR_FLAGS, dir_fd=state_fd)
        except OSError:
            raise FileError("m16_private_unavailable") from None
        root_path = os.path.join(_fd_path(state_fd), name)
        _populate_snapshot(snap_fd, root_path, canonical_root, canonical_identity,
                           shared_target, pinned)
        st = os.fstat(snap_fd)
        yield {"root": root_path, "identity": [st.st_dev, st.st_ino]}
    finally:
        if snap_fd is not None:
            try:
                _remove_tree_fd(snap_fd)
            finally:
                os.close(snap_fd)
            try:
                os.rmdir(name, dir_fd=state_fd)
            except OSError:
                pass
        os.close(state_fd)


def _rel(target, path):
    if path == target:
        return ""
    if not path_policy.within(path, target):
        raise FileError("shared_boundary_conflict")
    return path[len(target) + 1:]


def _validate_state(state, canonical_root, canonical_identity, shared_target):
    if (state.get("canonicalRoot") != canonical_root
            or state.get("canonicalIdentity") != list(canonical_identity)
            or state.get("sharedTarget") != shared_target
            or not isinstance(state.get("snapshot"), dict)):
        _changed()
    return state["snapshot"]


def verify(private_fd, canonical_root, canonical_identity, shared_target):
    """Pin a target on first use and reject any later unowned change."""
    current = scan(canonical_root, canonical_identity, shared_target)
    key = _key(canonical_root, shared_target)
    with _locked(private_fd, key) as directory:
        state = _load_state(directory, key)
        if state is None:
            state = {"version": 1, "canonicalRoot": canonical_root,
                     "canonicalIdentity": list(canonical_identity),
                     "sharedTarget": shared_target, "snapshot": current}
            _save_state(directory, key, state)
            return {"kind": current["kind"], "snapshot": current}
        pinned = _validate_state(state, canonical_root, canonical_identity, shared_target)
        if pinned != current:
            _changed()
        return {"kind": current["kind"], "snapshot": current}


FILE_PIN_KEYS = ("type", "dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtimeNs", "sha256")


def _same_file(left, right, *, ctime=False):
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    if left.get("type") != "file" or right.get("type") != "file":
        return False
    keys = FILE_PIN_KEYS + (("ctimeNs",) if ctime else ())
    return all(left.get(key) == right.get(key) for key in keys)


def _entry_for(snapshot, shared_target, path):
    rel = _rel(shared_target, path)
    kind = snapshot.get("kind")
    if kind == "dir":
        if rel == "":
            return {"type": "dir", **{key: snapshot[key] for key in ("dev", "ino", "mode", "uid", "gid")}}
        entry = (snapshot.get("entries") or {}).get(rel)
        return {"type": "missing"} if entry is None else dict(entry)
    if rel != "" or kind not in ("file", "missing"):
        raise FileError("shared_boundary_conflict")
    if kind == "missing":
        return {"type": "missing"}
    return {"type": "file", **{key: snapshot[key] for key in
            ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtimeNs", "ctimeNs", "sha256")}}


def _affected_paths(tool, args, shared_target, pinned):
    if not isinstance(args, dict):
        raise FileError("m16_context_invalid")
    if tool == "move_file":
        paths = [args.get("source"), args.get("destination")]
    elif tool == "edit_block":
        paths = [args.get("file_path")]
    else:
        paths = [args.get("path")]
    if not all(isinstance(path, str) for path in paths):
        raise FileError("m16_context_invalid")
    for path in paths:
        try:
            path_policy.relative_parts(path)
        except path_policy.InvalidPath:
            raise FileError("shared_boundary_conflict") from None
        _rel(shared_target, path)
    if len(set(paths)) != len(paths):
        raise FileError("shared_boundary_conflict")
    if pinned.get("kind") != "dir" and any(path != shared_target for path in paths):
        raise FileError("shared_boundary_conflict")
    return paths


def _validate_proof(pinned, shared_target, tool, paths, proof, result):
    targets = proof.get("targets") if isinstance(proof, dict) else None
    if not isinstance(targets, dict) or set(targets) != set(paths):
        _changed()
    mechanisms = {"create_directory": {"mkdir"}, "move_file": {"exclusive_rename"}}.get(
        tool, {"exchange", "exclusive_rename"})
    for path in paths:
        item = targets.get(path)
        if (not isinstance(item, dict) or set(item) != {"before", "after", "mechanism"}
                or item.get("mechanism") not in mechanisms):
            _changed()
        expected = _entry_for(pinned, shared_target, path)
        before = item.get("before")
        if expected.get("type") == "file":
            if not _same_file(expected, before, ctime=False):
                _changed()
        elif before != expected:
            _changed()
    if tool in ("write_file", "edit_block", "move_file"):
        after_path = paths[-1] if tool == "move_file" else paths[0]
        after = targets[after_path].get("after")
        if (not isinstance(after, dict) or after.get("sha256") != result.get("afterSha256")
                or after.get("size") != result.get("afterBytes")):
            _changed()


def _accept_locked(directory, key, state, pinned, canonical_root, canonical_identity,
                   shared_target, tool, paths, proof, result, omit=None):
    _validate_proof(pinned, shared_target, tool, paths, proof, result)
    current = scan(canonical_root, canonical_identity, shared_target, omit=omit)
    targets = proof["targets"]
    if pinned.get("kind") == "missing":
        if paths != [shared_target] or current.get("kind") not in ("file", "dir"):
            _changed()
        actual = _entry_for(current, shared_target, shared_target)
        if targets[shared_target]["after"] != actual:
            _changed()
    elif pinned.get("kind") == "file":
        if paths != [shared_target] or current.get("kind") != "file":
            _changed()
        actual = _entry_for(current, shared_target, shared_target)
        if targets[shared_target]["after"] != actual:
            _changed()
    elif pinned.get("kind") == "dir":
        if current.get("kind") != "dir":
            _changed()
        if any(current.get(key) != pinned.get(key) for key in ("dev", "ino", "mode", "uid", "gid")):
            _changed()
        rels = [_rel(shared_target, path) for path in paths]
        if any(rel == "" for rel in rels) or len(set(rels)) != len(rels):
            _changed()
        old_entries = pinned.get("entries") or {}
        new_entries = current.get("entries") or {}
        for rel in set(old_entries) | set(new_entries):
            if rel not in rels and old_entries.get(rel) != new_entries.get(rel):
                _changed()
        for path, rel in zip(paths, rels):
            actual = new_entries.get(rel, {"type": "missing"})
            if targets[path]["after"] != actual:
                _changed()
    else:
        _changed()
    state["snapshot"] = current
    _save_state(directory, key, state)


@contextmanager
def mutation(private_fd, canonical_root, canonical_identity, shared_target, task):
    """Hold the target pin across one shared mutation and accept only its proof."""
    tool = task.get("tool")
    args = task.get("arguments")
    if tool not in MUTATING or not isinstance(args, dict):
        raise FileError("m16_context_invalid")
    key = _key(canonical_root, shared_target)
    with _locked(private_fd, key) as directory:
        current = scan(canonical_root, canonical_identity, shared_target)
        state = _load_state(directory, key)
        if state is None:
            state = {"version": 1, "canonicalRoot": canonical_root,
                     "canonicalIdentity": list(canonical_identity),
                     "sharedTarget": shared_target, "snapshot": current}
            _save_state(directory, key, state)
            pinned = current
        else:
            pinned = _validate_state(state, canonical_root, canonical_identity, shared_target)
            if pinned != current:
                _changed()
        paths = _affected_paths(tool, args, shared_target, pinned)
        expected = {path: _entry_for(pinned, shared_target, path) for path in paths}
        proof = {}
        box = {"expected": expected, "proof": proof, "result": None, "accepted": False}

        def accept(result, omit=None):
            if box["accepted"]:
                _changed()
            _accept_locked(directory, key, state, pinned, canonical_root, canonical_identity,
                           shared_target, tool, paths, proof, result, omit=omit)
            box["accepted"] = True

        box["accept"] = accept
        yield box
        result = box.get("result")
        if box["accepted"] or not isinstance(result, dict) or "code" in result:
            return
        accept(result)
