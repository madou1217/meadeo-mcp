"""Bounded per-conversation workspace snapshots under the agent private directory."""
from __future__ import annotations

from datetime import datetime, timezone
import errno
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import itertools
import json
import os
import re
import stat
import sys
import uuid

from . import path_policy
from .file_tools import FileError, root_handle

MAX_ENTRIES = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_DEPTH = 16
if os.name == 'posix':
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
else:
    DIR_FLAGS = FILE_FLAGS = 0
NAMESPACE = re.compile(r"[0-9a-f]{32}")


class CopyLimited(FileError):
    pass


def valid_namespace(value):
    return isinstance(value, str) and NAMESPACE.fullmatch(value) is not None


def valid_shared_paths(value):
    if not isinstance(value, (list, tuple)) or len(value) > 128:
        return False
    try:
        if not all(isinstance(item, str) and path_policy.shared_path(item) == item for item in value):
            return False
        ordered = sorted(value)
        for index, left in enumerate(ordered):
            for right in ordered[index + 1:]:
                if path_policy.within(right, left) or path_policy.alias_overlap(left, right):
                    return False
        return True
    except (path_policy.InvalidPath, TypeError):
        return False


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


def ensure(private_fd, namespace, canonical_root, canonical_identity, shared_paths=()):
    """Return the persistent private snapshot root for one conversation namespace."""
    if not valid_namespace(namespace):
        raise FileError("m16_context_invalid")
    if shared_paths is None:
        raw_paths = ()
    elif isinstance(shared_paths, (list, tuple)):
        raw_paths = tuple(shared_paths)
    else:
        raise FileError("m16_context_invalid")
    if not valid_shared_paths(raw_paths):
        raise FileError("m16_context_invalid")
    shared_paths = tuple(sorted(set(raw_paths)))
    if not isinstance(canonical_root, str) or not canonical_root.startswith("/") \
            or os.path.realpath(canonical_root) != canonical_root:
        raise FileError("m16_private_unavailable")
    if (not isinstance(canonical_identity, (list, tuple)) or len(canonical_identity) != 2
            or any(type(item) is not int for item in canonical_identity)):
        raise FileError("m16_private_unavailable")
    try:
        with root_handle(canonical_root) as source:
            source_stat = os.fstat(source)
            if [source_stat.st_dev, source_stat.st_ino] != list(canonical_identity):
                raise FileError("m16_private_unavailable")
            top_names = tuple(_list_dir(source, MAX_ENTRIES))
            seed_mode, seed_roots, shared_digest = _shared_plan(shared_paths, top_names)
    except CopyLimited:
        raise
    except (OSError, FileError):
        raise FileError("m16_private_unavailable") from None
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
                try:
                    os.stat("ready.json", dir_fd=ns, follow_symlinks=False)
                except FileNotFoundError:
                    published = False
                else:
                    published = True
                if published:
                    return _existing(ns, base, root_path, canonical_root, canonical_identity,
                                     seed_mode, shared_digest)
                # No published marker means no task ever received this
                # namespace. Clean only an interrupted creation owned by this
                # agent while holding the namespace lock.
                _cleanup_unpublished(ns)
                return _create(ns, base, canonical_root, canonical_identity, seed_mode,
                               shared_paths, seed_roots, shared_digest)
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


def _existing(ns, base, root_path, canonical_root, canonical_identity,
              seed_mode="full", shared_digest=None):
    try:
        fd = os.open("ready.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=ns)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 4096):
                raise FileError("m16_private_unavailable")
            raw = os.read(fd, 4097)
            if len(raw) != st.st_size:
                raise FileError("m16_private_unavailable")
        finally:
            os.close(fd)
        marker = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        raise FileError("m16_private_unavailable") from None
    if (not isinstance(marker, dict) or marker.get("canonicalRoot") != canonical_root
            or not isinstance(marker.get("rootIdentity"), list)
            or any(type(item) is not int for item in marker["rootIdentity"])
            or marker.get("sourceIdentity") != list(canonical_identity)):
        raise FileError("m16_private_unavailable")
    # A single-file share must never reuse a snapshot that was seeded with the
    # whole canonical workspace. Legacy snapshots without seedMode fail closed.
    if marker.get("seedMode", "full") != seed_mode:
        raise FileError("m16_private_unavailable")
    if seed_mode != "full" and marker.get("sharedDigest") != shared_digest:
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
            "entries": marker.get("entries"), "bytes": marker.get("bytes"), "seedMode": seed_mode}


def _st_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def _entry_identity(entry):
    return (entry["dev"], entry["ino"], entry["mode"], entry["nlink"], entry["size"])


def _limited():
    raise CopyLimited("m16_private_copy_limited")


def _open_chain(root_fd, names, source_device):
    """Open a directory chain with O_NOFOLLOW and verify every component."""
    current = os.dup(root_fd)
    try:
        for name in names:
            path_policy.component(name)
            try:
                before = os.stat(name, dir_fd=current, follow_symlinks=False)
            except OSError:
                _limited()
            if not stat.S_ISDIR(before.st_mode) or before.st_dev != source_device:
                _limited()
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=current)
            except OSError:
                _limited()
            opened = os.fstat(child)
            if (not stat.S_ISDIR(opened.st_mode) or opened.st_dev != source_device
                    or not os.path.samestat(before, opened)):
                os.close(child)
                _limited()
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise


def _root_descriptor(path, st):
    if st.st_dev == 0:
        _limited()
    if stat.S_ISDIR(st.st_mode):
        return {"path": path, "type": "dir", "dev": st.st_dev, "ino": st.st_ino,
                "mode": stat.S_IMODE(st.st_mode)}
    if stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1 or st.st_size > MAX_FILE:
            _limited()
        return {"path": path, "type": "file", "dev": st.st_dev, "ino": st.st_ino,
                "mode": stat.S_IMODE(st.st_mode), "size": st.st_size,
                "mtimeNs": st.st_mtime_ns, "ctimeNs": st.st_ctime_ns}
    _limited()


def _manifest_entry(path, st, kind):
    return {"path": path, "type": kind, "dev": st.st_dev, "ino": st.st_ino,
            "mode": stat.S_IMODE(st.st_mode), "nlink": st.st_nlink,
            "size": st.st_size if kind == "file" else 0,
            "mtimeNs": st.st_mtime_ns, "ctimeNs": st.st_ctime_ns}


def _shared_plan(shared_paths, top_names=()):
    """Describe what a private snapshot must exclude for explicit shares.

    Empty grants retain the legacy M16 full-workspace snapshot. A non-empty
    grant excludes every shared top-level path from the private baseline so a
    single-file share cannot expose its parent directory or siblings through
    private listing, search, reads or cached descriptors. Shared paths execute
    only through shared_policy against the canonical root.
    """
    if not shared_paths:
        return "full", (), hashlib.sha256(b"full").hexdigest()
    ordered = sorted(shared_paths)
    if not valid_shared_paths(ordered):
        raise FileError("m16_context_invalid")
    requested_top = {path_policy.relative_parts(path)[0] for path in ordered}
    if top_names:
        excluded = tuple(sorted({
            name for name in top_names
            if any(name == top or path_policy.alias_key(name) == path_policy.alias_key(top)
                   for top in requested_top)
        }))
    else:
        excluded = tuple(sorted(requested_top))
    material = json.dumps({"excludedTop": excluded, "sharedPaths": ordered},
                          sort_keys=True, separators=(",", ":")).encode()
    return "private_baseline", excluded, hashlib.sha256(material).hexdigest()


def _list_dir(fd, remaining):
    with os.scandir(fd) as scan:
        names = sorted(entry.name for entry in itertools.islice(scan, remaining + 1))
    if len(names) > remaining:
        _limited()
    for name in names:
        if (not isinstance(name, str) or not name or name in (".", "..") or "/" in name
                or "\\" in name or "\0" in name or not name.isprintable()):
            _limited()
    return names


def _scan_seed_manifest(src_fd, roots, source_device, *, whole=False, exclude_top=()):
    """Build and bound the complete manifest before copying any byte."""
    manifest = []
    children = {}
    total_bytes = 0

    def add(entry):
        nonlocal total_bytes
        if len(manifest) >= MAX_ENTRIES:
            _limited()
        manifest.append(entry)
        if entry["type"] == "file":
            total_bytes += entry["size"]
            if total_bytes > MAX_BYTES or entry["size"] > MAX_FILE:
                _limited()

    def walk_dir(fd, prefix, depth, expected_identity):
        if _st_identity(os.fstat(fd)) != expected_identity:
            _limited()
        names = _list_dir(fd, MAX_ENTRIES if not prefix else MAX_ENTRIES - len(manifest))
        if not prefix and exclude_top:
            excluded = set(exclude_top)
            excluded_aliases = {path_policy.alias_key(name) for name in excluded}
            names = [name for name in names
                     if name not in excluded and path_policy.alias_key(name) not in excluded_aliases]
        children[prefix] = names
        for name in names:
            path = name if not prefix else prefix + "/" + name
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError:
                _limited()
            if st.st_dev != source_device:
                _limited()
            if stat.S_ISDIR(st.st_mode):
                if depth <= 0:
                    _limited()
                try:
                    child = os.open(name, DIR_FLAGS, dir_fd=fd)
                except OSError:
                    _limited()
                try:
                    opened = os.fstat(child)
                    if not os.path.samestat(st, opened) or _st_identity(opened) != _st_identity(st):
                        _limited()
                    add(_manifest_entry(path, st, "dir"))
                    walk_dir(child, path, depth - 1, _st_identity(st))
                    if _st_identity(os.fstat(child)) != _st_identity(st):
                        _limited()
                finally:
                    os.close(child)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    _limited()
                add(_manifest_entry(path, st, "file"))
            else:
                _limited()
        if _st_identity(os.fstat(fd)) != expected_identity:
            _limited()

    if whole:
        root_stat = os.fstat(src_fd)
        if root_stat.st_dev != source_device:
            _limited()
        walk_dir(src_fd, "", MAX_DEPTH, _st_identity(root_stat))
        return manifest, children

    for root in roots:
        names = path_policy.relative_parts(root["path"])
        parent = _open_chain(src_fd, names[:-1], source_device)
        try:
            try:
                st = os.stat(names[-1], dir_fd=parent, follow_symlinks=False)
            except OSError:
                _limited()
            if _root_descriptor(root["path"], st) != root:
                _limited()
            if root["type"] == "dir":
                try:
                    child = os.open(names[-1], DIR_FLAGS, dir_fd=parent)
                except OSError:
                    _limited()
                try:
                    opened = os.fstat(child)
                    if not os.path.samestat(st, opened) or _st_identity(opened) != _st_identity(st):
                        _limited()
                    add(_manifest_entry(root["path"], st, "dir"))
                    walk_dir(child, root["path"], MAX_DEPTH - len(names) + 1, _st_identity(st))
                    if _st_identity(os.fstat(child)) != _st_identity(st):
                        _limited()
                finally:
                    os.close(child)
            else:
                add(_manifest_entry(root["path"], st, "file"))
        finally:
            os.close(parent)
    if len(manifest) > MAX_ENTRIES or total_bytes > MAX_BYTES:
        _limited()
    return manifest, children


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if not written:
            _limited()
        view = view[written:]


def _read_file_hash(parent, name, expected, *, compare_mode=True):
    """Open a regular leaf, verify identity before/after, and hash exact bytes."""
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        _limited()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_dev != expected["dev"]:
        _limited()
    fd = os.open(name, FILE_FLAGS, dir_fd=parent)
    try:
        opened = os.fstat(fd)
        if not os.path.samestat(before, opened) or _st_identity(opened) != _st_identity(before):
            _limited()
        if (_root_descriptor_from_stat(opened, expected["path"]) !=
                {k: expected[k] for k in ("path", "type", "dev", "ino", "mode", "size", "mtimeNs", "ctimeNs")}):
            _limited()
        digest = hashlib.sha256()
        remaining = expected["size"]
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                _limited()
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            _limited()
        after = os.fstat(fd)
        if _st_identity(after) != _st_identity(opened):
            _limited()
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(after, current) or _st_identity(current) != _st_identity(before):
            _limited()
        if compare_mode and stat.S_IMODE(opened.st_mode) != expected["mode"]:
            _limited()
        return digest.hexdigest()
    finally:
        os.close(fd)


def _root_descriptor_from_stat(st, path):
    if stat.S_ISDIR(st.st_mode):
        return {"path": path, "type": "dir", "dev": st.st_dev, "ino": st.st_ino,
                "mode": stat.S_IMODE(st.st_mode)}
    if stat.S_ISREG(st.st_mode):
        return {"path": path, "type": "file", "dev": st.st_dev, "ino": st.st_ino,
                "mode": stat.S_IMODE(st.st_mode), "size": st.st_size,
                "mtimeNs": st.st_mtime_ns, "ctimeNs": st.st_ctime_ns}
    _limited()


def _ensure_dst_dirs(dst_fd, names):
    current = os.dup(dst_fd)
    try:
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
            closed = False
            try:
                st = os.fstat(child)
                if not stat.S_ISDIR(st.st_mode) or st.st_dev != os.fstat(dst_fd).st_dev:
                    _limited()
                os.close(current)
                closed = True
                current = child
            finally:
                if not closed:
                    os.close(child)
        return current
    except BaseException:
        os.close(current)
        raise


def _verify_dst_file(dst_parent, name, entry, digest):
    try:
        fd = os.open(name, FILE_FLAGS, dir_fd=dst_parent)
    except OSError:
        _limited()
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != entry["mode"] & 0o777
                or st.st_size != entry["size"]):
            _limited()
        actual = hashlib.sha256()
        remaining = entry["size"]
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                _limited()
            actual.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            _limited()
        if actual.hexdigest() != digest:
            _limited()
        current = os.stat(name, dir_fd=dst_parent, follow_symlinks=False)
        if not os.path.samestat(st, current):
            _limited()
    finally:
        os.close(fd)


def _copy_manifest_file(src_parent, name, dst_parent, entry):
    before = os.stat(name, dir_fd=src_parent, follow_symlinks=False)
    if (_manifest_entry(entry["path"], before, "file") != entry
            or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
        _limited()
    src = os.open(name, FILE_FLAGS, dir_fd=src_parent)
    try:
        opened = os.fstat(src)
        if not os.path.samestat(before, opened) or _st_identity(opened) != _st_identity(before):
            _limited()
        dst = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=dst_parent)
        try:
            digest = hashlib.sha256()
            remaining = entry["size"]
            while remaining:
                chunk = os.read(src, min(65536, remaining))
                if not chunk:
                    _limited()
                digest.update(chunk)
                _write_all(dst, chunk)
                remaining -= len(chunk)
            if os.read(src, 1):
                _limited()
            os.fsync(dst)
            os.fchmod(dst, entry["mode"] & 0o777)
        finally:
            os.close(dst)
        if _st_identity(os.fstat(src)) != _st_identity(opened):
            _limited()
        after = os.stat(name, dir_fd=src_parent, follow_symlinks=False)
        if not os.path.samestat(opened, after) or _st_identity(after) != _st_identity(before):
            _limited()
        value = digest.hexdigest()
        _verify_dst_file(dst_parent, name, entry, value)
        return value
    finally:
        os.close(src)


def _copy_manifest(src_fd, dst_fd, manifest, children, roots, source_device, *, whole=False, exclude_top=()):
    dst_device = os.fstat(dst_fd).st_dev
    files = {}
    directories = []
    for entry in manifest:
        names = path_policy.relative_parts(entry["path"])
        src_parent = _open_chain(src_fd, names[:-1], source_device)
        try:
            dst_parent = _ensure_dst_dirs(dst_fd, names[:-1])
            try:
                leaf = names[-1]
                if entry["type"] == "dir":
                    try:
                        os.mkdir(leaf, 0o700, dir_fd=dst_parent)
                    except OSError:
                        raise FileError("m16_private_unavailable") from None
                    try:
                        st = os.stat(leaf, dir_fd=src_parent, follow_symlinks=False)
                    except OSError:
                        _limited()
                    if (_manifest_entry(entry["path"], st, "dir") != entry
                            or not stat.S_ISDIR(st.st_mode) or st.st_dev != source_device):
                        _limited()
                    directories.append((names, entry["mode"] & 0o777))
                else:
                    files[entry["path"]] = _copy_manifest_file(src_parent, leaf, dst_parent, entry)
            finally:
                os.close(dst_parent)
        finally:
            os.close(src_parent)
    # Apply directory modes deepest-first only after children have been created.
    for names, mode in reversed(directories):
        parent = _open_chain(dst_fd, names[:-1], dst_device)
        try:
            fd = os.open(names[-1], DIR_FLAGS, dir_fd=parent)
            try:
                os.fchmod(fd, mode)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
    # Verify the published snapshot tree and every destination file digest.
    for entry in manifest:
        names = path_policy.relative_parts(entry["path"])
        parent = _open_chain(dst_fd, names[:-1], dst_device)
        try:
            if entry["type"] == "dir":
                fd = os.open(names[-1], DIR_FLAGS, dir_fd=parent)
                try:
                    st = os.fstat(fd)
                    if stat.S_IMODE(st.st_mode) != entry["mode"] & 0o777:
                        _limited()
                finally:
                    os.close(fd)
            else:
                _verify_dst_file(parent, names[-1], entry, files[entry["path"]])
        finally:
            os.close(parent)
    # Re-scan the fixed source tree and re-hash every file after copying.
    after_manifest, after_children = _scan_seed_manifest(src_fd, roots, source_device, whole=whole,
                                                         exclude_top=exclude_top)
    if after_manifest != manifest or after_children != children:
        _limited()
    for entry in manifest:
        names = path_policy.relative_parts(entry["path"])
        parent = _open_chain(src_fd, names[:-1], source_device)
        try:
            if entry["type"] == "file":
                digest = _read_file_hash(parent, names[-1], entry)
                if digest != files.get(entry["path"]):
                    _limited()
        finally:
            os.close(parent)
    return files


def _create(ns, base, canonical_root, canonical_identity, seed_mode="full", shared_paths=(),
            seed_roots=(), shared_digest=None):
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
                if seed_mode == "full":
                    manifest, children = _scan_seed_manifest(src, (), source_stat.st_dev, whole=True)
                    budget["entries"] = len(manifest)
                    budget["bytes"] = sum(item["size"] for item in manifest if item["type"] == "file")
                    _copy_manifest(src, dst, manifest, children, (), source_stat.st_dev, whole=True)
                else:
                    top_names = tuple(_list_dir(src, MAX_ENTRIES))
                    current_mode, current_excluded, current_digest = _shared_plan(shared_paths, top_names)
                    if (current_mode != seed_mode or current_excluded != seed_roots
                            or current_digest != shared_digest):
                        _limited()
                    manifest, children = _scan_seed_manifest(src, (), source_stat.st_dev, whole=True,
                                                              exclude_top=current_excluded)
                    budget["entries"] = len(manifest)
                    budget["bytes"] = sum(item["size"] for item in manifest if item["type"] == "file")
                    _copy_manifest(src, dst, manifest, children, (), source_stat.st_dev, whole=True,
                                   exclude_top=current_excluded)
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
                  "seedMode": seed_mode, "sharedDigest": shared_digest,
                  "createdAt": datetime.now(timezone.utc).isoformat()}
        _publish_marker(ns, marker)
        published = True
        return {"base": base, "root": os.path.join(base, "root"), "rootIdentity": final_identity,
                "entries": budget["entries"], "bytes": budget["bytes"], "seedMode": seed_mode}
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
        os.fchmod(fd, 0o700)
        with os.scandir(fd) as entries:
            names = [entry.name for entry in entries]
        for child in names:
            st = os.stat(child, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                os.chmod(child, 0o700, dir_fd=fd, follow_symlinks=False)
                _remove_tree(fd, child)
            else:
                os.unlink(child, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent)
