"""Descriptor-relative access to owner-only POSIX role state."""
from contextlib import contextmanager
from dataclasses import dataclass
try:
    import fcntl
except ImportError:
    fcntl = None
import json
import math
import os
from pathlib import Path
import secrets
import stat

from ..security import SafetyError
from .. import win_platform as _win

if os.name == "posix":
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK
else:
    DIR_FLAGS = os.O_RDONLY
    FILE_FLAGS = 0
CREDENTIAL = "bootstrap-admin.json"
PROFILE = "admin-v1.json"
REF = "private/" + CREDENTIAL
DATABASE = "server.sqlite3"
SERVER_MARKERS = ("server.json", DATABASE)
CLIENT_PROFILE = "client-v1.json"
AGENT_PROFILE = "agent-v1.json"
OTHER_MARKERS = ("device.json", "client.json")
ISSUER_MARKERS = ("issuer-v1.json", "issuer.sqlite3")
ROLE_MARKERS = (*SERVER_MARKERS, PROFILE, CLIENT_PROFILE, AGENT_PROFILE, *OTHER_MARKERS, *ISSUER_MARKERS)


def _path_at(parent, name):
    return os.path.join(_win.fd_path(parent), name)


def exists(parent, name):
    if _win.IS_WINDOWS:
        try:
            os.stat(_path_at(parent, name), follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def validate(st, directory=False, *, links=1):
    allowed = (links,) if isinstance(links, int) else tuple(links)
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink in allowed
    if _win.IS_WINDOWS:
        if not kind:
            raise SafetyError("Role state requires a safe directory or regular file")
        return
    mode = 0o700 if directory else 0o600
    if not kind or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != mode:
        raise SafetyError(f"Role state requires owner-only {'directory' if directory else 'regular file'} mode {mode:04o}")


def checked_file(parent, name, flags=os.O_RDONLY, *, strict=False, links=1):
    if _win.IS_WINDOWS:
        fd = _win.open_flags(_path_at(parent, name), flags)
        try:
            validate(os.fstat(fd), links=links)
            return fd
        except BaseException:
            os.close(fd)
            raise
    fd = os.open(name, flags | FILE_FLAGS, 0o600, dir_fd=parent)
    try:
        validate(os.fstat(fd), links=links)
        if strict:
            from .mac_acl import acl
            acl().check(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def object_pairs(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise SafetyError("Duplicate JSON field")
    return obj


def configuration_json(raw):
    """Bound the shared Python/Node configuration data model, even unused fields."""
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs)

    def check(value, depth):
        if isinstance(value, (dict, list)):
            if depth >= 64:
                raise ValueError
            if isinstance(value, dict):
                for key, child in value.items():
                    key.encode("utf-8", "strict")
                    check(child, depth + 1)
            else:
                for child in value:
                    check(child, depth + 1)
        elif isinstance(value, str):
            value.encode("utf-8", "strict")  # reject unpaired escaped surrogates
        elif type(value) in (float, int):
            if not math.isfinite(value) or abs(value) > 2**53 - 1:
                raise ValueError

    check(data, 0)
    return data


def read_json(parent, name, *, strict=False, limit=16384):
    with os.fdopen(checked_file(parent, name, strict=strict), "rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise SafetyError("Private JSON exceeds size limit")
    try:
        if name in ("issuer-v1.json", "server.json", "introspection.json"):
            return configuration_json(raw)
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs)
    except (ValueError, RecursionError, OverflowError):
        raise SafetyError("Invalid private JSON") from None


def _undo_publication(parent, name, identity):
    if _win.IS_WINDOWS:
        try:
            current = os.stat(_path_at(parent, name), follow_symlinks=False)
        except FileNotFoundError:
            return
        if not os.path.samestat(current, identity):
            raise SafetyError("Published file changed during rollback")
        os.unlink(_path_at(parent, name))
        return
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not os.path.samestat(current, identity):
        raise SafetyError("Published file changed during rollback")
    os.unlink(name, dir_fd=parent)
    os.fsync(parent)


def publish(parent, name, data, *, replace=False, strict=False, rollback=None):
    if _win.IS_WINDOWS:
        temp = ".publish-" + secrets.token_hex(12)
        fd = checked_file(parent, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, strict=strict)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            temp_path = _path_at(parent, temp)
            final_path = _path_at(parent, name)
            identity = os.stat(temp_path, follow_symlinks=False) if rollback is not None else None
            if replace:
                _win.rename_replace(temp_path, final_path)
            else:
                _win.rename_exclusive(temp_path, final_path)
            temp = None
            if rollback is not None:
                rollback.callback(_undo_publication, parent, name, identity)
        finally:
            if temp is not None:
                try:
                    os.unlink(_path_at(parent, temp))
                except FileNotFoundError:
                    pass
        return
    # link() atomically publishes a fully written inode and fails on any
    # pre-existing target. The role lock serializes writers.
    temp = ".publish-" + secrets.token_hex(12)
    fd = checked_file(parent, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, strict=strict)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
            temp = None
        else:
            identity = os.stat(temp, dir_fd=parent, follow_symlinks=False) if rollback is not None else None
            os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            if rollback is not None:
                rollback.callback(_undo_publication, parent, name, identity)
    finally:
        if temp is not None:
            os.unlink(temp, dir_fd=parent)
    os.fsync(parent)


@dataclass
class Home:
    path: Path
    fd: int
    role: str

    def check_role(self):
        own = {"server": SERVER_MARKERS, "admin": (PROFILE,), "client": (CLIENT_PROFILE,),
               "issuer": ISSUER_MARKERS, "agent": (AGENT_PROFILE,), "handoff": ()}[self.role]
        if any(exists(self.fd, name) for name in ROLE_MARKERS if name not in own):
            raise SafetyError("Conflicting role state in home")

    def check(self):
        st = os.stat(self.path, follow_symlinks=False)
        validate(st, directory=True)
        if _win.IS_WINDOWS and _win.is_reparse_point(str(self.path)):
            raise SafetyError("Role directory changed")
        if not os.path.samestat(st, os.fstat(self.fd)):
            raise SafetyError("Role directory changed")

    @contextmanager
    def private(self, create=False):
        self.check()
        if _win.IS_WINDOWS:
            private_path = os.path.join(str(self.path), "private")
            if create and not exists(self.fd, "private"):
                os.mkdir(private_path)
            try:
                fd = _win.open_dir_fd(private_path)
            except OSError as exc:
                raise SafetyError("Unsafe private role directory") from exc
            try:
                validate(os.fstat(fd), directory=True)
                yield fd
            finally:
                os.close(fd)
            return
        if create and not exists(self.fd, "private"):
            os.mkdir("private", 0o700, dir_fd=self.fd)
            os.fsync(self.fd)
        fd = os.open("private", DIR_FLAGS, dir_fd=self.fd)
        try:
            validate(os.fstat(fd), directory=True)
            if self.role == "agent":
                from .mac_acl import trusted_directory
                trusted_directory(fd)
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def lock(self):
        if _win.IS_WINDOWS:
            lock_path = os.path.join(str(self.path), ".role-lock")
            try:
                fd = _win.open_flags(lock_path, os.O_RDWR | os.O_CREAT)
            except OSError as exc:
                raise SafetyError("Role home lock unavailable") from exc
            try:
                if not _win.lock_exclusive(fd, blocking=False):
                    raise SafetyError("Role home is locked by another operation or running server")
                try:
                    self.check()
                    self.check_role()
                    yield
                finally:
                    try:
                        _win.unlock_fd(fd)
                    except OSError:
                        pass
            finally:
                os.close(fd)
            return
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SafetyError("Role home is locked by another operation or running server") from None
        try:
            self.check()
            self.check_role()
            yield
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)


def home_path(path):
    path = path.expanduser().absolute()
    if ".." in path.parts or path == Path(path.anchor):
        raise SafetyError("Invalid role home path")
    return path


@contextmanager
def open_home(path, role, create=False):
    path = home_path(path)
    if _win.IS_WINDOWS:
        raw = str(path)
        drive, rest = os.path.splitdrive(raw)
        current = drive + os.sep
        parts = [part for part in rest.split(os.sep) if part]
        if not drive or len(rest) < 2 or rest[0] not in "\\/":
            raise SafetyError("Invalid role home path")
        for part in parts:
            if any(os.path.lexists(os.path.join(current, marker)) for marker in ROLE_MARKERS):
                raise SafetyError("Role home nested inside an existing role")
            candidate = os.path.join(current, part)
            try:
                st = os.stat(candidate, follow_symlinks=False)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(candidate)
                except FileExistsError:
                    pass
                st = os.stat(candidate, follow_symlinks=False)
            if _win.is_reparse_point(candidate) or not stat.S_ISDIR(st.st_mode):
                raise SafetyError("Unsafe role home path")
            current = candidate
        try:
            fd = _win.open_dir_fd(raw)
        except OSError as exc:
            raise SafetyError("Unsafe role home path") from exc
        try:
            validate(os.fstat(fd), directory=True)
            home = Home(path, fd, role)
            home.check_role()
            yield home
        finally:
            os.close(fd)
        return
    fd = os.open(path.anchor, DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            if role in ("agent", "handoff"):
                from .mac_acl import trusted_directory
                trusted_directory(fd)
            if any(exists(fd, marker) for marker in ROLE_MARKERS):
                raise SafetyError("Role home nested inside an existing role")
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        validate(os.fstat(fd), directory=True)
        if role in ("agent", "handoff"):
            trusted_directory(fd)
        home = Home(path, fd, role)
        home.check_role()
        yield home
    finally:
        os.close(fd)
