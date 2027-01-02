"""Windows backend for bounded workspace file operations."""
from contextlib import ExitStack, contextmanager, nullcontext
import base64
import errno
import json
import os
import stat
import uuid

from . import path_policy, redaction
from . import win_platform as wp
from . import file_tools as _base


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns)

FileError = _base.FileError
MAX_FILE = _base.MAX_FILE
MAX_CONTENT = _base.MAX_CONTENT
MAX_SCAN = _base.MAX_SCAN
MAX_BINDING_ENTRIES = _base.MAX_BINDING_ENTRIES


def parts(path):
    return _base.parts(path)


def _entry_path(parent_fd, name):
    if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name or "\0" in name:
        raise FileError("invalid_path")
    return os.path.join(wp.fd_path(parent_fd), name)


def _check_reparse(path):
    if wp.is_reparse_point(path):
        raise FileError("workspace_boundary")


def _reject_reparse_chain(path):
    drive, rest = os.path.splitdrive(path)
    if not drive:
        raise FileError("workspace_boundary")
    current = drive + os.sep
    for piece in [p for p in rest.split(os.sep) if p]:
        current = os.path.join(current, piece)
        if wp.is_reparse_point(current):
            raise FileError("workspace_boundary")
        st = os.stat(current, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) and current != path:
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", current)


def _exact_entry(dir_path, name, *, required=False):
    key = path_policy.alias_key(name)
    alias = False
    try:
        with os.scandir(dir_path) as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_BINDING_ENTRIES:
                    raise FileError("directory_scan_limit")
                if entry.name == name:
                    return True
                if not alias and path_policy.alias_key(entry.name) == key:
                    alias = True
    except FileError:
        raise
    except OSError:
        raise FileError("file_changed") from None
    if alias or required:
        raise FileError("shared_binding_changed")
    return False


@contextmanager
def descend(fd, names, device=None, *, exact=None):
    exact = _base._EXACT_BINDING.get() if exact is None else exact
    base_path = wp.fd_path(fd)
    current = wp.open_dir_fd(base_path)
    current_path = base_path
    try:
        if device is None:
            device = os.fstat(current).st_dev
        for name in names:
            try:
                path_policy.component(name)
            except path_policy.InvalidPath:
                raise FileError("invalid_path") from None
            if exact:
                _exact_entry(current_path, name, required=True)
            try:
                before = os.stat(os.path.join(current_path, name), follow_symlinks=False)
            except FileNotFoundError:
                before = None
            child_path = os.path.join(current_path, name)
            if wp.is_reparse_point(child_path):
                raise FileError("workspace_boundary")
            child = wp.open_dir_fd(child_path)
            try:
                if exact:
                    _exact_entry(current_path, name, required=True)
                child_stat = os.fstat(child)
                if child_stat.st_dev != device:
                    raise FileError("volume_boundary")
                if before is None or not stat.S_ISDIR(before.st_mode) or not os.path.samestat(before, child_stat):
                    raise FileError("file_changed")
                os.close(current)
                current = child
                current_path = child_path
            except BaseException:
                os.close(child)
                raise
        yield current
    finally:
        os.close(current)


@contextmanager
def root_handle(root):
    try:
        path_policy.canonical_root(root)
    except (path_policy.InvalidPath, TypeError):
        raise FileError("workspace_boundary") from None
    root_text = str(root)
    if not os.path.isabs(root_text):
        raise FileError("workspace_boundary")
    try:
        real = os.path.realpath(root_text)
    except OSError:
        raise FileError("workspace_boundary") from None
    if os.path.normcase(real.rstrip("\\/")) != os.path.normcase(root_text.rstrip("\\/")):
        raise FileError("workspace_boundary")
    _reject_reparse_chain(root_text)
    fd = wp.open_dir_fd(root_text)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def approved_root(path, unavailable):
    with ExitStack() as stack:
        try:
            fd = stack.enter_context(root_handle(path))
        except (OSError, FileError) as exc:
            changed = (str(exc) in ("workspace_boundary", "file_changed") or
                       getattr(exc, "errno", None) in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP))
            raise FileError("workspace_reregistration_required" if changed else unavailable) from None
        yield fd


@contextmanager
def target(root, path):
    names = parts(path)
    if not names:
        raise FileError("invalid_path")
    with descend(root, names[:-1], os.fstat(root).st_dev) as parent:
        yield parent, names[-1]


def verify_parent(root_path, root, path, parent):
    with root_handle(root_path) as check, target(check, path) as (other, _):
        if (not os.path.samestat(os.fstat(root), os.fstat(check))
                or not os.path.samestat(os.fstat(parent), os.fstat(other))):
            raise FileError("workspace_boundary")


def verify_directory(root, names, fd):
    with descend(root, names, os.fstat(root).st_dev) as current:
        if not os.path.samestat(os.fstat(current), os.fstat(fd)):
            raise FileError("workspace_boundary")


def rename_exclusive(src_fd, src, dst_fd, dst):
    src_path = _entry_path(src_fd, src)
    dst_path = _entry_path(dst_fd, dst)
    if wp.is_reparse_point(src_path) or wp.is_reparse_point(dst_path):
        raise FileError("workspace_boundary")
    wp.rename_exclusive(src_path, dst_path)


def _lstat(path):
    st = os.stat(path, follow_symlinks=False)
    if wp.is_reparse_point(path):
        raise FileError("unsafe_file")
    return st


def _load_at(parent, name, device, *, mutation=False):
    path = _entry_path(parent, name)
    st = _lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_dev != device:
        raise FileError("unsafe_file")
    if st.st_size > MAX_FILE:
        raise FileError("file_too_large")
    fd = wp.open_existing_read(path)
    try:
        opened = os.fstat(fd)
        if identity(opened) != identity(st):
            raise FileError("file_changed")
        chunks = []
        left = st.st_size
        while left:
            chunk = os.read(fd, min(65536, left))
            if not chunk:
                raise FileError("file_changed")
            chunks.append(chunk)
            left -= len(chunk)
        if os.read(fd, 1):
            raise FileError("file_changed")
        after = os.fstat(fd)
        if identity(after) != identity(st):
            raise FileError("file_changed")
    finally:
        os.close(fd)
    current = _lstat(path)
    if identity(current) != identity(st):
        raise FileError("file_changed")
    data = b"".join(chunks)
    if len(data) != st.st_size:
        raise FileError("file_changed")
    return st, data


def _digest_file(path, *, device=None):
    st = _lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise FileError("unsafe_file")
    if device is not None and st.st_dev != device:
        raise FileError("volume_boundary")
    if st.st_size > MAX_FILE:
        raise FileError("file_too_large")
    fd = wp.open_existing_read(path)
    try:
        opened = os.fstat(fd)
        if identity(opened) != identity(st):
            raise FileError("file_changed")
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        return st, data
    finally:
        os.close(fd)


def file_result(root, path, offset=0, length=MAX_CONTENT, info=False, *, shared_budget=False):
    names = parts(path)
    device = os.fstat(root).st_dev
    root_path = wp.fd_path(root)
    if not names:
        if info:
            return {"path": path, "type": "directory", "mode": 0o700, "size": 0}
        raise FileError("unsafe_file")
    with descend(root, names[:-1], device) as parent:
        name = names[-1]
        if info and _base._EXACT_BINDING.get():
            _exact_entry(wp.fd_path(parent), name)
        target_path = _entry_path(parent, name)
        if info and wp.is_reparse_point(target_path):
            raise FileError("unsafe_file")
        # Reserve metadata-only directory results before trying to read bytes.
        try:
            raw_st = os.stat(target_path, follow_symlinks=False)
        except FileNotFoundError:
            raise
        if info and stat.S_ISDIR(raw_st.st_mode) and raw_st.st_dev == device:
            _check_reparse(target_path)
            return {"path": path, "type": "directory", "mode": 0o700, "size": raw_st.st_size}
        st, data = _load_at(parent, name, device)
        verify_directory(root, names[:-1], parent)
    kind = _base.content_type(data)
    shown = redaction.redact_bytes(data)
    result = {"path": path, "type": "file", "contentType": kind, "mode": 0o600,
              "size": len(data), "sha256": _base.digest(data)}
    if info:
        return result
    if offset > len(data):
        raise FileError("offset_out_of_range")
    end = min(offset + length, len(data))
    if kind == "text":
        if offset < len(data) and data[offset] & 0xc0 == 0x80:
            raise FileError("invalid_character_offset")
        while end < len(data) and data[end] & 0xc0 == 0x80:
            end -= 1
        if end == offset and end < len(data) and not shared_budget:
            raise FileError("length_below_character_size")
        value = shown[offset:end].decode("utf8")
    else:
        value = base64.b64encode(shown[offset:end]).decode("ascii")
    return {**result, "content": value, "encoding": "utf-8" if kind == "text" else "base64",
            "offset": offset, "nextOffset": end, "returnedBytes": end - offset, "hasMore": end < len(data)}


def directory(root, path, depth=1, offset=0, length=128):
    entries = []
    device = os.fstat(root).st_dev
    scanned = 0

    def walk(fd, prefix, levels):
        nonlocal scanned
        dir_path = wp.fd_path(fd)
        with os.scandir(dir_path) as scan:
            names = sorted(e.name for e in scan)
        if scanned + len(names) > MAX_SCAN:
            raise FileError("directory_scan_limit")
        scanned += len(names)
        for name in names:
            rel = prefix + name
            try:
                parts(rel)
            except (FileError, UnicodeError):
                continue
            child_path = os.path.join(dir_path, name)
            try:
                st = os.stat(child_path, follow_symlinks=False)
                reparse = wp.is_reparse_point(child_path)
            except OSError:
                entries.append({"path": rel, "type": "unavailable"})
                continue
            kind = "unavailable"
            if not reparse and st.st_dev == device and stat.S_ISDIR(st.st_mode):
                kind = "directory"
            elif not reparse and st.st_dev == device and stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                kind = "file"
            entries.append({"path": rel, "type": kind})
            if kind == "directory" and levels > 1:
                with descend(fd, [name], device) as child:
                    walk(child, rel + "/", levels - 1)
                    verify_directory(root, parts(rel), child)

    with descend(root, parts(path), device) as fd:
        walk(fd, "" if path == "." else path + "/", depth)
        verify_directory(root, parts(path), fd)
    if offset > len(entries):
        raise FileError("offset_out_of_range")
    page = []
    size = 0
    for item in entries[offset:offset + length]:
        size += len(json.dumps(item, ensure_ascii=False).encode())
        if size > MAX_CONTENT:
            break
        page.append(item)
    end = offset + len(page)
    return {"path": path, "entries": page, "offset": offset, "nextOffset": end, "hasMore": end < len(entries)}


def read_many(root, paths):
    files = []
    remaining = MAX_CONTENT
    for path in paths:
        try:
            entry = file_result(root, path, length=remaining, shared_budget=True)
            remaining -= entry["returnedBytes"]
        except (FileError, OSError, UnicodeError) as exc:
            entry = {"path": path, **_base.failure(exc)}
        files.append(entry)
    return {"files": files, "offset": 0, "nextOffset": len(files), "hasMore": False}


def _verify_current(path, st, digest):
    current = _lstat(path)
    if identity(current) != identity(st):
        raise FileError("file_changed")
    if digest is not None:
        _, data = _digest_file(path, device=st.st_dev)
        if _base.digest(data) != digest:
            raise FileError("file_changed")


@contextmanager
def writable_target(root_path, root, path):
    with target(root, path) as (parent, name):
        if _base._EXACT_BINDING.get():
            _exact_entry(wp.fd_path(parent), name)
        verify_parent(root_path, root, path, parent)
        yield parent, name


def publish(root_path, root, parent, name, path, st, data, staging=None, *, receipt=None,
            check_lease=lambda: None, expected=None, proof=None, accept=None, audit_event=None,
            before_digest=None):
    if len(data) > MAX_FILE:
        raise FileError("file_too_large")
    temp = ".meadeo-" + uuid.uuid4().hex
    guard = staging(root_path, root, path, parent, temp) if staging else nullcontext()
    final_path = _entry_path(parent, name)
    temp_path = _entry_path(parent, temp)
    applied = False
    try:
        with guard:
            device = os.fstat(root).st_dev

            def emit(event, **fields):
                if audit_event is not None:
                    audit_event(event, path=path, **fields)

            if st is None:
                if expected is not None and expected.get("type") != "missing":
                    raise FileError("file_changed")
                if os.path.lexists(final_path) or wp.is_reparse_point(final_path):
                    raise FileError("file_changed")
            else:
                if not isinstance(expected, dict) and expected is not None and expected.get("type") != "file":
                    raise FileError("file_changed")
                _verify_current(final_path, st, before_digest)
                if expected is not None and expected.get("sha256") not in (None, before_digest):
                    raise FileError("file_changed")
            fd = wp.create_new(temp_path)
            try:
                with os.fdopen(fd, "wb", buffering=0) as stream:
                    pending = memoryview(data)
                    while pending:
                        check_lease()
                        count = stream.write(pending)
                        if not count:
                            raise FileError("file_unavailable")
                        pending = pending[count:]
                    os.fsync(stream.fileno())
            except BaseException:
                try:
                    if os.path.exists(temp_path):
                        os.unlink(temp_path)
                except OSError:
                    raise FileError("staging_cleanup_unconfirmed") from None
                raise
            verify_parent(root_path, root, path, parent)
            if st is None:
                if os.path.lexists(final_path) or wp.is_reparse_point(final_path):
                    raise FileError("file_changed")
                check_lease()
                wp.rename_exclusive(temp_path, final_path)
                applied = True
                emit("agent.publication_exchange", mechanism="exclusive_rename", beforeType="missing")
            else:
                _verify_current(final_path, st, before_digest)
                check_lease()
                wp.rename_replace(temp_path, final_path)
                applied = True
                emit("agent.publication_exchange", mechanism="replace", beforeType="file")
            try:
                final_st, final_data = _digest_file(final_path, device=device)
                if _base.digest(final_data) != _base.digest(data) or len(final_data) != len(data):
                    raise FileError("file_changed")
            except (FileError, OSError):
                raise FileError("publication_unconfirmed", **(receipt or {}))
            if proof is not None:
                proof.setdefault("targets", {})[path] = {
                    "before": {"type": "missing"} if st is None else {"type": "file"},
                    "after": {"type": "file", "sha256": _base.digest(final_data), "size": len(final_data)},
                    "mechanism": "exclusive_rename" if st is None else "replace"}
            if accept is not None:
                accept(receipt, omit=set())
            emit("agent.publication_commit", result="committed", mechanism="replace")
    except (OSError, FileError) as exc:
        if applied:
            raise FileError("publication_unconfirmed", **(receipt or {})) from exc
        raise
    finally:
        if not applied:
            try:
                if os.path.exists(temp_path):
                    os.unlink(temp_path)
            except OSError:
                raise FileError("staging_cleanup_unconfirmed") from None
    return receipt


def mutate(root_path, root, tool, args, staging, handles, check_lease, *, require_precondition=False,
           expected=None, proof=None, accept=None, audit_event=None):
    path = args[{"move_file": "source", "edit_block": "file_path"}.get(tool, "path")]
    if expected is not None and path not in expected:
        raise FileError("file_changed")
    parent, name = handles.enter_context(writable_target(root_path, root, path))
    if tool == "move_file":
        dest = args["destination"]
        if expected is not None and dest not in expected:
            raise FileError("file_changed")
        other, new_name = handles.enter_context(writable_target(root_path, root, dest))
    if tool == "create_directory":
        receipt = {"path": path, "type": "directory", "operation": tool}
        check_lease()
        final_path = _entry_path(parent, name)
        if wp.is_reparse_point(final_path):
            raise FileError("workspace_boundary")
        os.mkdir(final_path)
        try:
            directory_fd = wp.open_dir_fd(final_path)
            try:
                opened = os.fstat(directory_fd)
                if not stat.S_ISDIR(opened.st_mode) or opened.st_dev != os.fstat(root).st_dev:
                    raise FileError("file_changed")
                verify_parent(root_path, root, path, parent)
                current = os.stat(final_path, follow_symlinks=False)
                if not os.path.samestat(opened, current):
                    raise FileError("file_changed")
                meta = {"type": "dir", "dev": current.st_dev, "ino": current.st_ino,
                        "mode": 0o700, "uid": 0, "gid": 0}
                receipt["mode"] = 0o700
            finally:
                os.close(directory_fd)
        except (OSError, FileError) as exc:
            raise FileError("publication_unconfirmed", **receipt) from exc
        if proof is not None:
            proof.setdefault("targets", {})[path] = {
                "before": {"type": "missing"}, "after": meta, "mechanism": "mkdir"}
        return receipt
    try:
        st, before = _load_at(parent, name, os.fstat(root).st_dev, mutation=tool)
    except FileNotFoundError:
        if tool != "write_file":
            raise
        st, before = None, None
    _base.precondition(before, args.get("expected_sha256"),
                       required=st is not None and (require_precondition or tool == "write_file"))
    if tool == "move_file":
        verify_parent(root_path, root, dest, other)
        verify_parent(root_path, root, path, parent)
        src_path = _entry_path(parent, name)
        dst_path = _entry_path(other, new_name)
        _verify_current(src_path, st, _base.digest(before))
        receipt = {**_base.change(dest, before, before, tool), "source": path}
        check_lease()
        wp.rename_exclusive(src_path, dst_path)
        try:
            placed = os.stat(dst_path, follow_symlinks=False)
            if (not stat.S_ISREG(placed.st_mode) or placed.st_dev != st.st_dev
                    or placed.st_ino != st.st_ino or placed.st_nlink != 1):
                raise FileError("file_changed")
            placed_st, placed_data = _digest_file(dst_path, device=st.st_dev)
            if _base.digest(placed_data) != _base.digest(before):
                raise FileError("file_changed")
            verify_parent(root_path, root, dest, other)
            verify_parent(root_path, root, path, parent)
        except (OSError, FileError) as exc:
            raise FileError("publication_unconfirmed", **receipt) from exc
        if proof is not None:
            targets = proof.setdefault("targets", {})
            targets[path] = {"before": {"type": "file", "sha256": _base.digest(before)},
                             "after": {"type": "missing"}, "mechanism": "exclusive_rename"}
            targets[dest] = {"before": {"type": "missing"},
                             "after": {"type": "file", "sha256": _base.digest(placed_data)},
                             "mechanism": "exclusive_rename"}
        return receipt
    target_expected = None if expected is None else expected.get(path)
    if tool == "edit_block":
        after, details = _base.edit(path, before, args["old_string"], args["new_string"],
                                    args["expected_replacements"])
        receipt = {**_base.change(path, before, after, tool), **details}
        return publish(root_path, root, parent, name, path, st, after, staging, check_lease=check_lease,
                       receipt=receipt, expected=target_expected, proof=proof,
                       accept=accept, audit_event=audit_event,
                       before_digest=_base.digest(before) if before is not None else None)
    payload = args["content"].encode("utf8")
    if len(payload) > MAX_CONTENT:
        raise FileError("content_too_large")
    mode = args["mode"]
    after = (before or b"") + payload if mode == "append" else payload
    return publish(root_path, root, parent, name, path, st, after, staging, check_lease=check_lease,
                   receipt=_base.change(path, before, after, mode), expected=target_expected, proof=proof,
                   accept=accept, audit_event=audit_event,
                   before_digest=_base.digest(before) if before is not None else None)


def execute(root_path, tool, args, permit=nullcontext, *, staging=None, check_lease=lambda: None,
            require_precondition=False, expected=None, proof=None, accept=None, audit_event=None):
    receipt = None
    try:
        if not _base.valid_args(tool, args):
            raise FileError("invalid_arguments")
        with root_handle(root_path) as root:
            if tool not in _base.READ_TOOLS and tool in _base.SCHEMAS:
                with _base.MUTATION_LOCK, permit(root), ExitStack() as handles:
                    receipt = mutate(root_path, root, tool, args, staging, handles, check_lease,
                                     require_precondition=require_precondition, expected=expected,
                                     proof=proof, accept=accept, audit_event=audit_event)
                    return receipt
            with permit(root):
                pass
            if tool == "list_directory":
                result = directory(root, **args)
            elif tool == "get_file_info":
                result = file_result(root, args["path"], info=True)
            elif tool == "read_file":
                result = file_result(root, **args)
            elif tool == "read_multiple_files":
                result = read_many(root, args["paths"])
            else:
                raise FileError("unknown_file_tool")
            with root_handle(root_path) as current:
                if not os.path.samestat(os.fstat(current), os.fstat(root)):
                    raise FileError("workspace_boundary")
            with permit(root):
                return result
    except (FileError, OSError, UnicodeError, KeyError, TypeError, ValueError) as exc:
        if receipt is not None:
            return {"code": "publication_unconfirmed", **receipt}
        return _base.failure(exc)
