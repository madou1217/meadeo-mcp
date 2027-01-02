"""Bounded file operations for the authenticated device channel (POSIX)."""
import base64
from contextlib import ExitStack, contextmanager, nullcontext
import contextvars
import ctypes
import errno
import hashlib
import itertools
import json
import os
import stat
import sys
import threading
import uuid

from . import path_policy, redaction

MAX_PATH = path_policy.MAX_PATH
MAX_FILE = 1024 * 1024
MAX_CONTENT = 8192
MAX_SCAN = 4096
MAX_BINDING_ENTRIES = 8192
if os.name == "posix":
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
else:
    DIR_FLAGS = READ_FLAGS = 0


class FileError(Exception):
    def __init__(self, code, **details):
        super().__init__(code)
        self.details = details


PATH = {"type": "string", "minLength": 1, "maxLength": MAX_PATH}
WINDOW = {"offset": {"type": "integer", "minimum": 0, "maximum": MAX_FILE},
          "length": {"type": "integer", "minimum": 1, "maximum": MAX_CONTENT}}


def schema(required, **properties):
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


SCHEMAS = {
    "list_directory": schema(["path"], path=PATH, depth={"type": "integer", "minimum": 1, "maximum": 8},
                             offset={"type": "integer", "minimum": 0, "maximum": MAX_SCAN},
                             length={"type": "integer", "minimum": 1, "maximum": 128}),
    "get_file_info": schema(["path"], path=PATH),
    "read_file": schema(["path"], path=PATH, **WINDOW),
    "read_multiple_files": schema(["paths"], paths={"type": "array", "minItems": 1, "maxItems": 8, "items": PATH}),
}
READ_TOOLS = frozenset(SCHEMAS)


SHA = {"type": "string", "pattern": "^[a-f0-9]{64}$", "maxLength": 64}
CONTENT = {"type": "string", "maxLength": MAX_CONTENT}
SCHEMAS.update({
    "create_directory": schema(["path"], path=PATH),
    "write_file": schema(["path", "content", "mode"], path=PATH, content=CONTENT,
                         mode={"enum": ["rewrite", "append"]}, expected_sha256=SHA),
    "move_file": schema(["source", "destination"], source=PATH, destination=PATH, expected_sha256=SHA),
})
SCHEMAS["edit_block"] = schema(["file_path", "old_string", "new_string", "expected_replacements"],
                               file_path=PATH, old_string={**CONTENT, "minLength": 1}, new_string=CONTENT,
                               expected_replacements={"type": "integer", "const": 1}, expected_sha256=SHA)
MUTATION_LOCK = threading.Lock()
_EXACT_BINDING = contextvars.ContextVar("meadeo_exact_shared_binding", default=False)


def parts(path):
    try:
        return list(path_policy.relative_parts(path, dot_root=True))
    except path_policy.InvalidPath:
        raise FileError("invalid_path") from None


def _exact_entry(parent, name, *, required=False):
    """Verify one real directory entry without relying on FS alias resolution."""
    key = path_policy.alias_key(name)
    alias = False
    try:
        with os.scandir(parent) as entries:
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
def exact_binding():
    """Require real directory-entry spelling for paths under a shared root."""
    token = _EXACT_BINDING.set(True)
    try:
        yield
    finally:
        _EXACT_BINDING.reset(token)


@contextmanager
def descend(fd, names, device=None, *, exact=None):
    exact = _EXACT_BINDING.get() if exact is None else exact
    current = os.dup(fd)
    try:
        for name in names:
            try:
                path_policy.component(name)
            except path_policy.InvalidPath:
                raise FileError("invalid_path") from None
            if exact:
                _exact_entry(current, name, required=True)
            try:
                before = os.stat(name, dir_fd=current, follow_symlinks=False)
            except FileNotFoundError:
                before = None
            child = os.open(name, DIR_FLAGS, dir_fd=current)
            if exact:
                try:
                    _exact_entry(current, name, required=True)
                except BaseException:
                    os.close(child)
                    raise
            os.close(current)
            current = child
            child_stat = os.fstat(current)
            if device is not None and child_stat.st_dev != device:
                raise FileError("volume_boundary")
            if before is None or not stat.S_ISDIR(before.st_mode) or not os.path.samestat(before, child_stat):
                raise FileError("file_changed")
        yield current
    finally:
        os.close(current)


@contextmanager
def root_handle(root):
    try:
        path_policy.canonical_root(root)
    except path_policy.InvalidPath:
        raise FileError("workspace_boundary") from None
    if os.path.realpath(root) != root:
        raise FileError("workspace_boundary")
    parent = os.open("/", DIR_FLAGS)
    try:
        with descend(parent, root[1:].split("/"), exact=False) as fd:
            yield fd
    finally:
        os.close(parent)


@contextmanager
def approved_root(path, unavailable):
    """Classify failures opening the approved directory, not failures in its user."""
    with ExitStack() as stack:
        try:
            fd = stack.enter_context(root_handle(path))
        except (OSError, FileError) as exc:
            changed = (str(exc) in ("workspace_boundary", "file_changed") or
                       getattr(exc, "errno", None) in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP))
            raise FileError("workspace_reregistration_required" if changed else unavailable) from None
        yield fd


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def load_at(parent, name, device, *, mutation=None):
    if _EXACT_BINDING.get():
        _exact_entry(parent, name)
    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_dev != device:
        raise FileError("unsafe_file")
    flags = (os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW) if mutation else READ_FLAGS
    fd = os.open(name, flags, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if identity(os.fstat(fd)) != identity(st):
            raise FileError("file_changed")
        if mutation in ("write_file", "edit_block"):
            access_metadata(fd)
        if st.st_size > MAX_FILE:
            raise FileError("file_too_large")
        data = stream.read(MAX_FILE + 1)
        if len(data) != st.st_size or identity(os.fstat(fd)) != identity(st):
            raise FileError("file_changed")
    if identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity(st):
        raise FileError("file_changed")
    return st, data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def content_type(data):
    try:
        data.decode("utf8")
    except UnicodeDecodeError:
        return "binary"
    return "binary" if b"\0" in data else "text"


def verify_directory(root, names, fd):
    with descend(root, names, os.fstat(root).st_dev) as current:
        if not os.path.samestat(os.fstat(current), os.fstat(fd)):
            raise FileError("workspace_boundary")


def file_result(root, path, offset=0, length=MAX_CONTENT, info=False, *, shared_budget=False):
    names = parts(path)
    device = os.fstat(root).st_dev
    with descend(root, names[:-1], device) as parent:
        name = names[-1] if names else "."
        if info and _EXACT_BINDING.get():
            _exact_entry(parent, name)
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if info and stat.S_ISDIR(st.st_mode) and st.st_dev == device:
            try:
                directory_fd = os.open(name, DIR_FLAGS, dir_fd=parent)
            except OSError:
                raise FileError("file_changed") from None
            try:
                opened = os.fstat(directory_fd)
                if (not stat.S_ISDIR(opened.st_mode) or opened.st_dev != device
                        or not os.path.samestat(st, opened)):
                    raise FileError("file_changed")
                verify_directory(root, names[:-1], parent)
                return {"path": path, "type": "directory", "mode": stat.S_IMODE(opened.st_mode),
                        "size": opened.st_size}
            finally:
                os.close(directory_fd)
        st, data = load_at(parent, name, device)
        verify_directory(root, names[:-1], parent)
    kind = content_type(data)
    # Redact over the complete bounded file before paging so a secret crossing
    # an offset/length boundary is still masked in every returned page.
    shown = redaction.redact_bytes(data)
    result = {"path": path, "type": "file", "contentType": kind, "mode": stat.S_IMODE(st.st_mode),
              "size": len(data), "sha256": digest(data)}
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
            "offset": offset, "nextOffset": end, "returnedBytes": end-offset, "hasMore": end < len(data)}


def directory(root, path, depth=1, offset=0, length=128):
    entries = []
    device = os.fstat(root).st_dev
    scanned = 0

    def walk(fd, prefix, levels):
        nonlocal scanned
        with os.scandir(fd) as scan:
            names = sorted(e.name for e in itertools.islice(scan, MAX_SCAN + 1 - scanned))
        if scanned + len(names) > MAX_SCAN:
            raise FileError("directory_scan_limit")
        scanned += len(names)
        for name in names:
            rel = prefix + name
            try:
                parts(rel)
            except (FileError, UnicodeError):
                continue
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            kind = "unavailable"
            if st.st_dev == device and stat.S_ISDIR(st.st_mode):
                kind = "directory"
            elif st.st_dev == device and stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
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


def failure(exc):
    if isinstance(exc, FileError):
        return {"code": str(exc), **exc.details}
    if isinstance(exc, UnicodeError):
        return {"code": "invalid_utf8"}
    number = getattr(exc, "errno", None)
    return {"code": {errno.ENOENT: "not_found", errno.EACCES: "permission_denied", errno.EPERM: "permission_denied",
                     errno.ELOOP: "unsafe_file", errno.ENOTDIR: "unsafe_parent", errno.EEXIST: "already_exists",
                     errno.EXDEV: "volume_boundary"}.get(number, "file_unavailable")}


def read_many(root, paths):
    files = []
    remaining = MAX_CONTENT
    for path in paths:
        try:
            entry = file_result(root, path, length=remaining, shared_budget=True)
            remaining -= entry["returnedBytes"]
        except (FileError, OSError, UnicodeError) as exc:
            entry = {"path": path, **failure(exc)}
        files.append(entry)
    return {"files": files, "offset": 0, "nextOffset": len(files), "hasMore": False}


def _rename_flag(src_fd, src, dst_fd, dst, flag, unsupported):
    libc = ctypes.CDLL(None, use_errno=True)
    name = "renameatx_np" if sys.platform == "darwin" else "renameat2"
    syscall = getattr(libc, name, None)
    if syscall is None:
        raise FileError(unsupported)
    syscall.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if syscall(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), flag):
        number = ctypes.get_errno()
        if number in (errno.EINVAL, errno.ENOSYS, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)):
            raise FileError(unsupported) from None
        raise OSError(number, os.strerror(number))


def rename_exclusive(src_fd, src, dst_fd, dst):
    """Darwin and Linux each provide a single no-replace rename syscall."""
    _rename_flag(src_fd, src, dst_fd, dst, 4 if sys.platform == "darwin" else 1,
                 "exclusive_rename_unsupported")


def exchange_names(src_fd, src, dst_fd, dst):
    """Atomically exchange two names without replacing an unknown inode."""
    _rename_flag(src_fd, src, dst_fd, dst, 2, "exchange_rename_unsupported")


def file_entry(st, sha256):
    return {"type": "file", "dev": st.st_dev, "ino": st.st_ino,
            "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
            "nlink": st.st_nlink,
            "size": st.st_size, "mtimeNs": st.st_mtime_ns,
            "ctimeNs": st.st_ctime_ns, "sha256": sha256}


def _same_entry(left, right, *, ctime=True):
    if not isinstance(left, dict) or not isinstance(right, dict) or left.get("type") != "file":
        return False
    keys = ["type", "dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtimeNs", "sha256"]
    if ctime:
        keys.append("ctimeNs")
    return all(left.get(key) == right.get(key) for key in keys)


def _same_stat(st, expected, *, ctime=True):
    if st is None or not stat.S_ISREG(st.st_mode):
        return False
    actual = file_entry(st, expected.get("sha256") if isinstance(expected, dict) else None)
    return _same_entry(actual, expected, ctime=ctime)


def _read_file_entry(parent, name, device):
    """Read and fingerprint one regular file without following or exceeding bounds."""
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        raise FileError("file_changed") from None
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_dev != device or before.st_size > MAX_FILE):
        raise FileError("file_changed")
    try:
        fd = os.open(name, READ_FLAGS, dir_fd=parent)
    except OSError:
        raise FileError("file_changed") from None
    try:
        opened = os.fstat(fd)
        if not os.path.samestat(before, opened) or identity(opened) != identity(before):
            raise FileError("file_changed")
        checksum = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                raise FileError("file_changed")
            checksum.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise FileError("file_changed")
        after = os.fstat(fd)
        try:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except OSError:
            raise FileError("file_changed") from None
        if (identity(after) != identity(before) or not os.path.samestat(after, current)
                or identity(current) != identity(before)):
            raise FileError("file_changed")
        return file_entry(before, checksum.hexdigest())
    finally:
        os.close(fd)


def _entry_at(parent, name, expected, *, ctime=True):
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return False
    return _same_stat(st, expected, ctime=ctime)


@contextmanager
def target(root, path):
    names = parts(path)
    if not names:
        raise FileError("invalid_path")
    with descend(root, names[:-1], os.fstat(root).st_dev) as fd:
        yield fd, names[-1]


def verify_parent(root_path, root, path, parent):
    with root_handle(root_path) as check, target(check, path) as (other, _):
        if not os.path.samestat(os.fstat(root), os.fstat(check)) or not os.path.samestat(os.fstat(parent), os.fstat(other)):
            raise FileError("workspace_boundary")


def change(path, before, after, mode):
    return {"path": path, "operation": mode, "beforeSha256": digest(before) if before is not None else None,
            "afterSha256": digest(after), "beforeBytes": len(before) if before is not None else None,
            "afterBytes": len(after)}


def precondition(data, expected, required=False):
    if expected is None and not required:
        return
    actual = digest(data) if data is not None else None
    if expected is None or actual != expected:
        raise FileError("digest_required" if expected is None else "digest_mismatch", beforeSha256=actual,
                        beforeBytes=len(data) if data is not None else None)


def access_metadata(fd):
    """Accept only metadata whose effect can be verified on the replacement inode."""
    st = os.fstat(fd)
    mode = stat.S_IMODE(st.st_mode)
    if mode & ~0o777 or getattr(st, "st_flags", 0):
        raise FileError("permission_preservation_failed")
    provenance = None
    if sys.platform == "darwin":
        from .server.mac_acl import acl
        lib = acl().lib
        acl_ptr = lib.acl_get_fd_np(fd, 0x100)
        if acl_ptr:
            try:
                entry = ctypes.c_void_p()
                if lib.acl_get_entry(acl_ptr, 0, ctypes.byref(entry)) == 0 or ctypes.get_errno() != errno.EINVAL:
                    raise FileError("permission_preservation_failed")
            finally:
                lib.acl_free(acl_ptr)
        elif ctypes.get_errno() != errno.ENOENT:
            raise FileError("permission_preservation_failed")
        names = ctypes.create_string_buffer(4096)
        size = lib.flistxattr(fd, names, len(names), 0)
        if size < 0:
            raise FileError("permission_preservation_failed")
        attrs = set(names.raw[:size].split(b"\0")) - {b""}
        if attrs - {b"com.apple.provenance"}:
            raise FileError("permission_preservation_failed")
        if attrs:
            buf = ctypes.create_string_buffer(256)
            size = lib.fgetxattr(fd, b"com.apple.provenance", buf, len(buf), 0, 0)
            if size < 0:
                raise FileError("permission_preservation_failed")
            provenance = buf.raw[:size]
    elif not hasattr(os, "listxattr") or os.listxattr(fd):
        raise FileError("permission_preservation_failed")
    return st.st_uid, st.st_gid, mode, provenance


def prepare_permissions(parent, name, st, fd):
    # Opening for write without truncation checks effective local access.
    # Never broaden an inherited ACL even temporarily while copying data.
    access_metadata(fd)
    if st is None:
        os.fchmod(fd, 0o600)
        return access_metadata(fd)
    source = os.open(name, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if identity(os.fstat(source)) != identity(st):
            raise FileError("file_changed")
        expected = access_metadata(source)
        try:
            if (os.fstat(fd).st_uid, os.fstat(fd).st_gid) != expected[:2]:
                os.fchown(fd, *expected[:2])
            os.fchmod(fd, expected[2])
        except OSError as exc:
            raise FileError("permission_preservation_failed") from exc
        if access_metadata(fd) != expected:
            raise FileError("permission_preservation_failed")
        return expected
    finally:
        os.close(source)


def publish(root_path, root, parent, name, path, st, data, staging=None, *, receipt=None,
            check_lease=lambda: None, expected=None, proof=None, accept=None, audit_event=None):
    if len(data) > MAX_FILE:
        raise FileError("file_too_large")
    temp = ".meadeo-" + uuid.uuid4().hex
    guard = staging(root_path, root, path, parent, temp) if staging else nullcontext()
    state = {"applied": False}

    def renamed():
        state["applied"] = True

    renamed.state = state

    try:
        with guard:
            extra = {}
            if expected is not None:
                extra["expected"] = expected
            if proof is not None:
                extra["proof"] = proof
            publish_at(root_path, root, parent, name, path, st, data, temp, check_lease, renamed,
                       receipt=receipt, accept=accept, audit_event=audit_event, **extra)
    except (OSError, FileError) as exc:
        if state["applied"]:
            raise FileError("publication_unconfirmed", **(receipt or {})) from exc
        raise
    return receipt


def publish_at(root_path, root, parent, name, path, st, data, temp, check_lease=lambda: None,
               renamed=lambda: None, *, expected=None, proof=None, state=None,
               receipt=None, accept=None, audit_event=None):
    if state is None:
        state = getattr(renamed, "state", None) or {"applied": False}
    device = os.fstat(root).st_dev
    if st is None:
        if expected is not None and expected.get("type") != "missing":
            raise FileError("file_changed")
        expected = None
    else:
        if expected is None:
            expected = _read_file_entry(parent, name, device)
        if not isinstance(expected, dict) or expected.get("type") != "file":
            raise FileError("file_changed")
        if not _same_stat(st, expected, ctime=True) or not _entry_at(parent, name, expected, ctime=True):
            raise FileError("file_changed")
    check_lease()
    fd = os.open(temp, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
    opened = os.fstat(fd)
    stage_identity = (opened.st_dev, opened.st_ino)
    exchanged = False
    parent_rel = path.rpartition("/")[0]
    temp_rel = (parent_rel + "/" if parent_rel else "") + temp

    def emit(event, **fields):
        if audit_event is not None:
            audit_event(event, path=path, **fields)

    def accept_result(result, omit):
        if accept is None:
            return
        try:
            accept(result, omit=omit)
        except (FileError, OSError) as exc:
            emit("agent.publication_accept", result="rejected", code=str(exc))
            raise
        emit("agent.publication_accept", result="accepted")

    try:
        with os.fdopen(fd, "wb", buffering=0) as stream:
            security = prepare_permissions(parent, name, st, fd)
            pending = memoryview(data)
            while pending:
                check_lease()
                count = stream.write(pending)
                if not count:
                    raise FileError('file_unavailable')
                pending = pending[count:]
            os.fsync(fd)
            verify_parent(root_path, root, path, parent)
            # Ensure the name we publish still points to our synced temporary file.
            if not os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=parent, follow_symlinks=False)):
                raise FileError("file_changed")
            if access_metadata(fd) != security:
                raise FileError("permission_preservation_failed")

            def verified_target():
                placed = os.stat(name, dir_fd=parent, follow_symlinks=False)
                opened_now = os.fstat(fd)
                if (not stat.S_ISREG(placed.st_mode) or not os.path.samestat(placed, opened_now)
                        or placed.st_dev != device):
                    raise FileError("file_changed")
                if ((opened_now.st_uid, opened_now.st_gid, stat.S_IMODE(opened_now.st_mode))
                        != security[:3] or access_metadata(fd) != security):
                    raise FileError("permission_preservation_failed")
                entry = _read_file_entry(parent, name, device)
                if entry["sha256"] != digest(data) or entry["size"] != len(data):
                    raise FileError("file_changed")
                return entry

            def restore_exchanged(observed_new, observed_old):
                # Only reverse when both names still match the objects exchanged above.
                if verified_target() != observed_new:
                    raise FileError("publication_unconfirmed")
                if _read_file_entry(parent, temp, device) != observed_old:
                    raise FileError("publication_unconfirmed")
                check_lease()
                exchange_names(parent, name, parent, temp)
                restored = _read_file_entry(parent, name, device)
                staged = _read_file_entry(parent, temp, device)
                if (not _same_entry(restored, observed_old, ctime=False)
                        or not os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=parent, follow_symlinks=False))
                        or not _same_entry(staged, observed_new, ctime=False)
                        or staged["sha256"] != digest(data) or staged["size"] != len(data)):
                    raise FileError("publication_unconfirmed")
                verify_parent(root_path, root, path, parent)
                os.fsync(parent)
                if (not _same_entry(_read_file_entry(parent, name, device), observed_old, ctime=False)
                        or not os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=parent, follow_symlinks=False))):
                    raise FileError("publication_unconfirmed")
                os.unlink(temp, dir_fd=parent)
                os.fsync(parent)
                if not _same_entry(_read_file_entry(parent, name, device), observed_old, ctime=False):
                    raise FileError("publication_unconfirmed")

            def rollback_missing(observed_new):
                # Put the uncommitted inode back at its private staging name,
                # restoring the original absence without overwriting another name.
                placed = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISREG(placed.st_mode) or not os.path.samestat(placed, os.fstat(fd)):
                    raise FileError("publication_unconfirmed")
                if observed_new is not None and _read_file_entry(parent, name, device) != observed_new:
                    raise FileError("publication_unconfirmed")
                try:
                    rename_exclusive(parent, name, parent, temp)
                except (FileError, OSError):
                    raise FileError("publication_unconfirmed") from None
                moved = _read_file_entry(parent, temp, device)
                if (not os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=parent, follow_symlinks=False))
                        or (observed_new is not None
                            and not _same_entry(moved, observed_new, ctime=False))
                        or moved["sha256"] != digest(data) or moved["size"] != len(data)):
                    raise FileError("publication_unconfirmed")
                verify_parent(root_path, root, path, parent)
                os.fsync(parent)
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise FileError("publication_unconfirmed")
                os.unlink(temp, dir_fd=parent)
                os.fsync(parent)
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    return
                raise FileError("publication_unconfirmed")

            def compensate(observed_new, observed_old, *, missing=False, cause=None):
                emit("agent.publication_compensation", result="started", cause=str(cause or "conflict"))
                try:
                    if missing:
                        rollback_missing(observed_new)
                    else:
                        restore_exchanged(observed_new, observed_old)
                except (FileError, OSError) as exc:
                    emit("agent.publication_compensation", result="unconfirmed", code=str(exc))
                    raise FileError("publication_unconfirmed") from exc
                emit("agent.publication_compensation", result="restored", code="file_changed")
                state["applied"] = False
                raise FileError("file_changed")

            if st is None:
                check_lease()
                rename_exclusive(parent, temp, parent, name)
                renamed()
                exchanged = True
                placed = None
                try:
                    placed = verified_target()
                    verify_parent(root_path, root, path, parent)
                    os.fsync(parent)
                    final = verified_target()
                    if not _same_entry(final, placed, ctime=True):
                        raise FileError("file_changed")
                except (FileError, OSError) as exc:
                    compensate(placed, None, missing=True, cause=exc)
                emit("agent.publication_exchange", mechanism="exclusive_rename",
                     beforeType="missing", afterDev=final["dev"], afterIno=final["ino"])
                if proof is not None:
                    proof.setdefault("targets", {})[path] = {
                        "before": {"type": "missing"}, "after": final,
                        "mechanism": "exclusive_rename"}
                try:
                    accept_result(receipt, {})
                except (FileError, OSError) as exc:
                    compensate(final, None, missing=True, cause=exc)
                try:
                    committed = verified_target()
                    verify_parent(root_path, root, path, parent)
                    if not _same_entry(committed, final, ctime=True):
                        raise FileError("file_changed")
                except (FileError, OSError) as exc:
                    emit("agent.publication_commit", result="unconfirmed", code=str(exc))
                    raise FileError("publication_unconfirmed") from exc
                emit("agent.publication_commit", result="committed", mechanism="exclusive_rename")
                return

            if not _entry_at(parent, name, expected, ctime=True):
                raise FileError("file_changed")
            check_lease()
            exchange_names(parent, temp, parent, name)
            renamed()
            exchanged = True
            new = verified_target()
            old = _read_file_entry(parent, temp, device)
            emit("agent.publication_exchange", mechanism="exchange",
                 beforeDev=old["dev"], beforeIno=old["ino"],
                 afterDev=new["dev"], afterIno=new["ino"])
            if not _same_entry(old, expected, ctime=False):
                emit("agent.publication_old_recheck", verified=False,
                     beforeDev=old["dev"], beforeIno=old["ino"])
                compensate(new, old, cause="old_entry_mismatch")
            emit("agent.publication_old_recheck", verified=True,
                 beforeDev=old["dev"], beforeIno=old["ino"])
            verify_parent(root_path, root, path, parent)
            os.fsync(parent)
            new_after_sync = verified_target()
            old_after_sync = _read_file_entry(parent, temp, device)
            if (not _same_entry(new_after_sync, new, ctime=True)
                    or not _same_entry(old_after_sync, old, ctime=False)):
                compensate(new, old, cause="post_exchange_change")
            verify_parent(root_path, root, path, parent)
            if (not _entry_at(parent, name, new_after_sync, ctime=True)
                    or not _same_entry(_read_file_entry(parent, temp, device), old_after_sync, ctime=False)):
                raise FileError("publication_unconfirmed")
            if proof is not None:
                proof.setdefault("targets", {})[path] = {
                    "before": old_after_sync, "after": new_after_sync, "mechanism": "exchange"}
            # Keep the exchange and old inode intact until shared_policy accepts
            # the post-publication snapshot. The exact held old inode, never a
            # temporary-name pattern, is excluded from the shared directory scan.
            omit = {temp_rel: (old_after_sync["dev"], old_after_sync["ino"])}
            try:
                accept_result(receipt, omit)
            except (FileError, OSError) as exc:
                compensate(new_after_sync, old_after_sync, cause=exc)
            try:
                if (not _entry_at(parent, name, new_after_sync, ctime=True)
                        or not _same_entry(_read_file_entry(parent, temp, device), old_after_sync, ctime=False)):
                    raise FileError("file_changed")
                os.unlink(temp, dir_fd=parent)
                os.fsync(parent)
                verify_parent(root_path, root, path, parent)
                final = verified_target()
                if not _same_entry(final, new_after_sync, ctime=True):
                    raise FileError("file_changed")
            except (FileError, OSError) as exc:
                emit("agent.publication_commit", result="unconfirmed", code=str(exc))
                raise FileError("publication_unconfirmed") from exc
            emit("agent.publication_commit", result="committed", mechanism="exchange",
                 afterDev=final["dev"], afterIno=final["ino"])
    finally:
        if stage_identity is not None and not exchanged and temp is not None:
            try:
                now = os.stat(temp, dir_fd=parent, follow_symlinks=False)
                if (now.st_dev, now.st_ino) != stage_identity:
                    raise FileError("staging_cleanup_unconfirmed")
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise FileError("staging_cleanup_unconfirmed") from exc


def matching_offsets(text, pattern):
    # Count overlapping candidate locations as ambiguous too. KMP bounds the work
    # even for repeated prefixes in the largest allowed file.
    prefix = [0] * len(pattern)
    length = 0
    for i in range(1, len(pattern)):
        while length and pattern[i] != pattern[length]:
            length = prefix[length - 1]
        length += pattern[i] == pattern[length]
        prefix[i] = length
    length = 0
    for i, char in enumerate(text):
        while length and char != pattern[length]:
            length = prefix[length - 1]
        length += char == pattern[length]
        if length == len(pattern):
            yield i + 1 - length
            length = prefix[length - 1]


def edit(path, before, old_string, new_string, expected_replacements):
    if content_type(before) != "text":
        raise FileError("not_text")
    if not old_string or expected_replacements != 1:
        raise FileError("invalid_edit")
    if max(len(old_string.encode()), len(new_string.encode())) > MAX_CONTENT:
        raise FileError("content_too_large")
    text = before.decode()
    count, start = 0, None
    for position in matching_offsets(text, old_string):
        start = position
        count += 1
    if count != 1:
        raise FileError("match_count_mismatch", matchCount=count, beforeSha256=digest(before), beforeBytes=len(before))
    stop = start + len(old_string)
    after = (text[:start] + new_string + text[stop:]).encode()
    diff = ""
    if before != after:
        left = text.rfind("\n", 0, start) + 1
        end = text.find("\n", stop)
        right = len(text) if end < 0 else end + 1
        number = text.count("\n", 0, left) + 1
        origin, replacement = text[left:right], text[left:start] + new_string + text[stop:right]
        if len(origin) + len(replacement) > MAX_CONTENT:
            raise FileError("diff_too_large")
        def lines(part):
            items = part.split("\n")
            return [x + "\n" for x in items[:-1]] + ([items[-1]] if items[-1] else [])
        minus, plus = lines(origin), lines(replacement)
        diff = (f"--- a/{path}\n+++ b/{path}\n"
                f"@@ -{number if minus else number-1},{len(minus)} +{number if plus else number-1},{len(plus)} @@\n")
        for mark, group in (("-", minus), ("+", plus)):
            for line in group:
                diff += mark + line
                if not line.endswith("\n"):
                    diff += "\n\\ No newline at end of file\n"
        if len(diff.encode()) > MAX_CONTENT:
            raise FileError("diff_too_large")
        diff = redaction.redact_text(diff)
    return after, {"diff": diff, "matchCount": count}


@contextmanager
def writable_target(root_path, root, path):
    with target(root, path) as (parent, name):
        if _EXACT_BINDING.get():
            _exact_entry(parent, name)
        verify_parent(root_path, root, path, parent)
        if not os.access(".", os.W_OK | os.X_OK, dir_fd=parent, effective_ids=True):
            raise FileError("permission_denied")
        yield parent, name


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
        os.mkdir(name, 0o700, dir_fd=parent)
        try:
            directory_fd = os.open(name, DIR_FLAGS, dir_fd=parent)
            try:
                opened = os.fstat(directory_fd)
                if not stat.S_ISDIR(opened.st_mode) or opened.st_dev != os.fstat(root).st_dev:
                    raise FileError("file_changed")
                verify_parent(root_path, root, path, parent)
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not os.path.samestat(opened, current):
                    raise FileError("file_changed")
                os.fsync(parent)
                verify_parent(root_path, root, path, parent)
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not os.path.samestat(opened, current):
                    raise FileError("file_changed")
                meta = {"type": "dir", "dev": current.st_dev, "ino": current.st_ino,
                        "mode": stat.S_IMODE(current.st_mode), "uid": current.st_uid,
                        "gid": current.st_gid}
                receipt["mode"] = meta["mode"]
            finally:
                os.close(directory_fd)
        except (OSError, FileError) as exc:
            raise FileError("publication_unconfirmed", **receipt) from exc
        if proof is not None:
            proof.setdefault("targets", {})[path] = {
                "before": {"type": "missing"}, "after": meta, "mechanism": "mkdir"}
        return receipt
    try:
        st, before = load_at(parent, name, os.fstat(root).st_dev, mutation=tool)
    except FileNotFoundError:
        if tool != "write_file":
            raise
        st, before = None, None
    precondition(before, args.get("expected_sha256"),
                 required=st is not None and (require_precondition or tool == "write_file"))
    if tool == "move_file":
        before_entry = file_entry(st, digest(before))
        if expected is not None:
            expected_before = expected.get(path)
            if (not isinstance(expected_before, dict) or expected_before.get("type") != "file"
                    or not _same_entry(expected_before, before_entry, ctime=True)):
                raise FileError("file_changed")
            before_entry = expected_before
        verify_parent(root_path, root, dest, other)
        verify_parent(root_path, root, path, parent)
        if identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity(st):
            raise FileError("file_changed")
        receipt = {**change(dest, before, before, tool), "source": path}
        check_lease()
        rename_exclusive(parent, name, other, new_name)
        try:
            placed = os.stat(new_name, dir_fd=other, follow_symlinks=False)
            if (not stat.S_ISREG(placed.st_mode) or placed.st_dev != st.st_dev
                    or placed.st_ino != st.st_ino or placed.st_nlink != 1):
                raise FileError("file_changed")
            placed_entry = _read_file_entry(other, new_name, st.st_dev)
            if not _same_entry(placed_entry, before_entry, ctime=False):
                raise FileError("file_changed")
            verify_parent(root_path, root, dest, other)
            verify_parent(root_path, root, path, parent)
            os.fsync(other)
            if not os.path.samestat(os.fstat(other), os.fstat(parent)):
                os.fsync(parent)
            verify_parent(root_path, root, dest, other)
            verify_parent(root_path, root, path, parent)
            final_entry = _read_file_entry(other, new_name, st.st_dev)
            if not _same_entry(final_entry, before_entry, ctime=False):
                raise FileError("file_changed")
        except (OSError, FileError) as exc:
            raise FileError("publication_unconfirmed", **receipt) from exc
        if proof is not None:
            targets = proof.setdefault("targets", {})
            targets[path] = {"before": before_entry, "after": {"type": "missing"},
                             "mechanism": "exclusive_rename"}
            targets[dest] = {"before": {"type": "missing"}, "after": final_entry,
                             "mechanism": "exclusive_rename"}
        return receipt
    target_expected = None if expected is None else expected.get(path)
    if tool == "edit_block":
        after, details = edit(path, before, args["old_string"], args["new_string"], args["expected_replacements"])
        receipt = {**change(path, before, after, tool), **details}
        return publish(root_path, root, parent, name, path, st, after, staging, check_lease=check_lease,
                       receipt=receipt, expected=target_expected, proof=proof,
                       accept=accept, audit_event=audit_event)
    payload = args["content"].encode("utf8")
    if len(payload) > MAX_CONTENT:
        raise FileError("content_too_large")
    mode = args["mode"]
    after = (before or b"") + payload if mode == "append" else payload
    return publish(root_path, root, parent, name, path, st, after, staging, check_lease=check_lease,
                   receipt=change(path, before, after, mode), expected=target_expected, proof=proof,
                   accept=accept, audit_event=audit_event)


def execute(root_path, tool, args, permit=nullcontext, *, staging=None, check_lease=lambda: None,
            require_precondition=False, expected=None, proof=None, accept=None, audit_event=None):
    """Called after schema and frame checks, never using a client-supplied workspace root."""
    receipt = None
    try:
        if not valid_args(tool, args):
            raise FileError("invalid_arguments")
        with root_handle(root_path) as root:
            if tool not in READ_TOOLS and tool in SCHEMAS:
                # Queue before acquiring the connection grant. Revocation waits for
                # this entire mutation, including failure cleanup of the staging inode.
                with MUTATION_LOCK, permit(root), ExitStack() as handles:
                    receipt = mutate(root_path, root, tool, args, staging, handles, check_lease,
                                     require_precondition=require_precondition, expected=expected, proof=proof,
                                     accept=accept, audit_event=audit_event)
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
        return failure(exc)


def valid_args(tool, args, schemas=SCHEMAS):
    import re
    spec = schemas.get(tool)
    if not spec or not isinstance(args, dict) or set(args) - spec["properties"].keys() or not set(spec["required"]) <= args.keys():
        return False
    def valid(value, rule):
        if "enum" in rule:
            return value in rule["enum"]
        if rule["type"] == "boolean":
            return type(value) is bool
        if rule["type"] == "integer":
            return type(value) is int and rule.get("minimum", value) <= value <= rule.get("maximum", value) and rule.get("const", value) == value
        if rule["type"] == "array":
            return isinstance(value, list) and rule["minItems"] <= len(value) <= rule["maxItems"] and all(valid(v, rule["items"]) for v in value)
        if not isinstance(value, str):
            return False
        return (rule.get("minLength", 0) <= len(value.encode()) <= rule["maxLength"]
                and ("pattern" not in rule or re.fullmatch(rule["pattern"], value) is not None))
    try:
        if not all(valid(v, spec["properties"][k]) for k, v in args.items()):
            return False
        if tool in ("list_directory", "get_file_info"):
            path_policy.relative_parts(args["path"], dot_root=True)
        elif tool in ("read_file", "write_file", "create_directory"):
            path_policy.relative_parts(args["path"])
        elif tool == "edit_block":
            path_policy.relative_parts(args["file_path"])
        elif tool == "move_file":
            path_policy.relative_parts(args["source"])
            path_policy.relative_parts(args["destination"])
        elif tool == "read_multiple_files":
            for value in args["paths"]:
                path_policy.relative_parts(value)
        return True
    except (UnicodeError, path_policy.InvalidPath, KeyError, TypeError):
        return False


ERRORS = frozenset("""execution_lease_expired invalid_path volume_boundary unsafe_file file_too_large file_changed workspace_boundary
staging_cleanup_unconfirmed permission_preservation_failed workspace_registration_changed workspace_reregistration_required
offset_out_of_range invalid_character_offset length_below_character_size directory_scan_limit invalid_utf8
not_found permission_denied unsafe_parent already_exists file_unavailable exclusive_rename_unsupported
digest_required digest_mismatch not_text invalid_edit content_too_large match_count_mismatch diff_too_large result_frame_limit
os_isolation_unavailable m16_private_unavailable m16_private_copy_limited m16_context_invalid m16_capability_required
invalid_arguments shared_boundary_conflict shared_binding_changed exchange_rename_unsupported""".split())


def valid_result(tool, args, result):
    import re
    def sha(value):
        return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None
    def number(v, limit=MAX_FILE):
        return type(v) is int and 0 <= v <= limit
    def error(item):
        if not isinstance(item, dict) or item.get("code") not in ERRORS:
            return False
        code = item["code"]
        keys = {"code"}
        if code in ("digest_required", "digest_mismatch", "match_count_mismatch"):
            keys.update(("beforeBytes", "beforeSha256"))
            if not ((item.get("beforeSha256") is None and item.get("beforeBytes") is None)
                    or (sha(item.get("beforeSha256")) and number(item.get("beforeBytes")))):
                return False
        if code == "match_count_mismatch":
            keys.add("matchCount")
            if not number(item.get("matchCount")) or item["matchCount"] == 1:
                return False
        return set(item) == keys
    def meta(item):
        keys = {"type", "mode", "size", "path"}
        if not number(item.get("mode"), 0o7777) or not number(item.get("size"), 2**63-1):
            return False
        if item.get("type") == "directory":
            return set(item) == keys
        return (set(item) == keys | {"contentType", "sha256"} and item.get("type") == "file"
                and item.get("contentType") in ("text", "binary") and sha(item.get("sha256")))
    def window(item):
        fields = {"content", "encoding", "offset", "nextOffset", "returnedBytes", "hasMore"}
        if not fields <= item.keys() or not meta({k: v for k, v in item.items() if k not in fields}):
            return False
        if (item["type"] != "file" or not all(number(item[k]) for k in ("offset", "nextOffset"))
                or not number(item["returnedBytes"], MAX_CONTENT) or not isinstance(item["content"], str)):
            return False
        binary = item["contentType"] == "binary"
        payload = base64.b64decode(item["content"], validate=True) if binary else item["content"].encode()
        return (item["encoding"] == ("base64" if binary else "utf-8") and item["nextOffset"] <= item["size"]
                and len(payload) == item["returnedBytes"] == item["nextOffset"] - item["offset"]
                and item["hasMore"] is (item["nextOffset"] < item["size"]))
    def check():
        if not isinstance(result, dict):
            return False
        if result.get("code") == "publication_unconfirmed":
            if tool == "create_directory" and "mode" not in result:
                return result == {"code": "publication_unconfirmed", "operation": tool,
                                  "type": "directory", "path": args["path"]}
            return tool in SCHEMAS and tool not in READ_TOOLS and valid_result(
                tool, args, {k: v for k, v in result.items() if k != "code"})
        if "code" in result:
            return error(result)
        if tool == "read_multiple_files":
            files = result["files"]
            if (set(result) != {"files", "offset", "nextOffset", "hasMore"} or result["offset"] != 0
                    or result["hasMore"] is not False or result["nextOffset"] != len(args["paths"])
                    or not isinstance(files, list) or [i["path"] for i in files] != args["paths"]):
                return False
            return (all(error({k:v for k,v in i.items() if k != "path"}) if "code" in i else
                        (window(i) and i["offset"] == 0) for i in files)
                    and sum(i.get("returnedBytes", 0) for i in files) <= MAX_CONTENT)
        path = args.get("file_path", args.get("destination", args.get("path")))
        if result.get("path") != path:
            return False
        if tool == "get_file_info":
            return meta(result)
        if tool == "read_file":
            return window(result) and result["offset"] == args.get("offset", 0) and result["returnedBytes"] <= args.get("length", MAX_CONTENT)
        if tool == "list_directory":
            prefix = "" if path == "." else path + "/"
            entries = result["entries"]
            return (set(result) == {"path", "entries", "offset", "nextOffset", "hasMore"}
                    and isinstance(entries, list) and len(entries) <= args.get("length", 128)
                    and result["offset"] == args.get("offset", 0) and type(result["hasMore"]) is bool
                    and result["nextOffset"] == result["offset"] + len(entries)
                    and all(set(e) == {"path", "type"} and e["type"] in ("directory", "file", "unavailable")
                            and e["path"].startswith(prefix) and parts(e["path"]) for e in entries))
        if tool == "create_directory":
            return (set(result) == {"path", "type", "operation", "mode"} and result["operation"] == tool
                    and result["type"] == "directory" and number(result["mode"], 0o700))
        fields = {"path", "operation", "beforeSha256", "beforeBytes", "afterSha256", "afterBytes"}
        if tool == "edit_block":
            fields.update(("diff", "matchCount"))
            if result["matchCount"] != 1 or not isinstance(result["diff"], str) or len(result["diff"].encode()) > MAX_CONTENT:
                return False
        if tool == "move_file":
            fields.add("source")
            if (result["source"] != args["source"] or result["beforeSha256"] != result["afterSha256"]
                    or result["beforeBytes"] != result["afterBytes"]):
                return False
        return (set(result) == fields and result["operation"] == args.get("mode", tool)
                and sha(result["afterSha256"]) and number(result["afterBytes"])
                and ((sha(result["beforeSha256"]) and number(result["beforeBytes"])) or
                     (tool == "write_file" and result["beforeSha256"] is None and result["beforeBytes"] is None)))
    try:
        return check()
    except (TypeError, ValueError, KeyError, AttributeError, FileError):
        return False


if os.name == "nt":
    from . import file_tools_win as _win_tools

    root_handle = _win_tools.root_handle
    approved_root = _win_tools.approved_root
    descend = _win_tools.descend
    target = _win_tools.target
    verify_parent = _win_tools.verify_parent
    verify_directory = _win_tools.verify_directory
    rename_exclusive = _win_tools.rename_exclusive
    execute = _win_tools.execute
