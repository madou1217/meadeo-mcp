"""Local issuer preflight. fd 3 is the issuer's open directory description, shared with Node."""
import sys
if sys.flags.optimize:
    raise SystemExit('Optimized interpretation is not supported')
import ctypes
import errno
import fcntl
import json
import os
import stat
import sys
from contextlib import ExitStack
from pathlib import Path


DB = "issuer.sqlite3"
SIDECARS = ("-journal", "-wal", "-shm")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
REGULAR = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def require(condition):
    if not condition:
        raise ValueError("Unsafe issuer storage")


class MacACL:
    """Darwin sys/acl.h. Refuse extended grants, including inheritable grants."""
    def __init__(self):
        require(sys.platform == "darwin")
        self.lib = ctypes.CDLL(None, use_errno=True)
        ptr = ctypes.c_void_p
        self.lib.acl_get_fd_np.argtypes = (ctypes.c_int, ctypes.c_int)
        self.lib.acl_get_fd_np.restype = ptr
        self.lib.acl_get_entry.argtypes = (ptr, ctypes.c_int, ctypes.POINTER(ptr))
        self.lib.acl_get_tag_type.argtypes = (ptr, ctypes.POINTER(ctypes.c_int))
        self.lib.acl_free.argtypes = (ptr,)

    def check(self, fd):
        acl = self.lib.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
        if not acl:
            require(ctypes.get_errno() == errno.ENOENT)
            return
        try:
            entry = ctypes.c_void_p()
            which = 0  # ACL_FIRST_ENTRY
            while self.lib.acl_get_entry(acl, which, ctypes.byref(entry)) == 0:
                tag = ctypes.c_int()
                require(self.lib.acl_get_tag_type(entry, ctypes.byref(tag)) == 0 and tag.value == 2)  # DENY
                which = -1  # ACL_NEXT_ENTRY
            require(ctypes.get_errno() == errno.EINVAL)  # Darwin's end-of-list result
        finally:
            self.lib.acl_free(acl)


class LinuxACL:
    """Check the mount *of the descriptor*, not a path prefix or just its mode."""
    def check(self, fd):
        # Read fresh kernel records: do not reuse mount IDs across unmounts.
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            ids = [line.split()[1] for line in info if line.startswith("mnt_id:")]
        require(len(ids) == 1 and ids[0].isdecimal())
        with open("/proc/self/mountinfo", "rb") as mounts:
            entries = [line.split(b" - ", 1) for line in mounts
                       if line.partition(b" ")[0] == ids[0].encode("ascii")]
        require(len(entries) == 1 and len(entries[0]) == 2)
        fields = entries[0][1].split()
        require(len(fields) == 3 and fields[0] in (b"tmpfs", b"ext4", b"xfs", b"overlay")
                and b"noacl" not in fields[2].split(b","))
        for name in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(fd, name)
            except OSError as exc:
                if exc.errno == errno.ENODATA:
                    continue
                raise ValueError("Cannot establish issuer ACL") from None
            raise ValueError("Extended issuer ACL refused")


def storage_acl():
    if sys.platform == "linux":
        return LinuxACL()
    return MacACL()  # rejects unknown platforms


def private_stat(st):
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_nlink == 1 and st.st_uid == os.geteuid())


def file_identity(parent, name, acl, *, optional=False):
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if optional:
            return None
        raise
    private_stat(before)
    fd = os.open(name, REGULAR, dir_fd=parent)
    try:
        actual = os.fstat(fd)
        private_stat(actual)
        require(os.path.samestat(actual, before))
        acl.check(fd)
        return actual
    finally:
        os.close(fd)


def check_chain(path, acl, *, held_fd=None, allow_missing=False):
    """Before creation check the whole existing prefix; under lock check the leaf too."""
    require(path.is_absolute() and path.anchor == "/" and ".." not in path.parts)
    with ExitStack() as stack:
        parent = os.open("/", DIRECTORY)
        stack.callback(os.close, parent)
        for idx, component in enumerate(path.parts):
            if idx:
                try:
                    parent = os.open(component, DIRECTORY, dir_fd=parent)
                except FileNotFoundError:
                    if allow_missing and held_fd is None:
                        return
                    raise
                stack.callback(os.close, parent)
            st = os.fstat(parent)
            require(st.st_uid in (0, os.geteuid()) and not (st.st_mode & 0o022))
            acl.check(parent)
        if held_fd is not None:
            require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700)
            require(os.path.samestat(st, os.fstat(held_fd)))
            acl.check(held_fd)


def check_directory(path, held_fd, acl):
    check_chain(path, acl, held_fd=held_fd)


def existing_database(parent, acl):
    db = file_identity(parent, DB, acl, optional=True)
    companions = [file_identity(parent, DB + suffix, acl, optional=True) for suffix in SIDECARS]
    if any(companions):
        require(db is not None and db.st_size > 0)
    return db


def preflight(filename, parent, expected=None):
    require(not filename.name.casefold().startswith(DB))
    acl = storage_acl()
    check_directory(filename.parent, parent, acl)
    # flock is attached to the shared open description. Node holds it through SQLite close.
    fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
    check_directory(filename.parent, parent, acl)
    cfg = file_identity(parent, filename.name, acl)
    db = existing_database(parent, acl)
    require(0 < cfg.st_size <= 16384)
    def identity(st):
        return [str(st.st_dev), str(st.st_ino)] if st else None
    if expected is not None:
        require(expected == [identity(cfg), identity(db)])
    if db is None and expected is not None:
        fd = os.open(DB, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            db = os.fstat(fd)
            private_stat(db)
            acl.check(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
    require(db is None or not os.path.samestat(cfg, db))
    return [identity(cfg), identity(db)]


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--tls-fds":
            acl = storage_acl()
            check_directory(Path(sys.argv[2]), 3, acl)
            for fd, name in enumerate(("tls-cert.pem", "tls-key.pem"), 4):
                st = os.fstat(fd)
                private_stat(st)
                require(0 < st.st_size <= 131072 and os.path.samestat(st, file_identity(3, name, acl)))
                acl.check(fd)
            if len(sys.argv) == 4:
                # The immutable certificate bytes from the Node TLS options, not a reopened path.
                from meadeo_mcp.server.direct_tls import checked_leaf
                checked_leaf(sys.stdin.buffer.read(131073), sys.argv[3])
            sys.exit(0)
        expected = json.loads(sys.argv[3]) if sys.argv[2:3] == ["--open-db"] else None
        identities = preflight(Path(sys.argv[1]), 3, expected)
    except (OSError, ValueError, AttributeError, IndexError):
        sys.exit(1)
    print(json.dumps(identities))
