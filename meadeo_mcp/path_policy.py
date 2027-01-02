"""One logical-path policy shared by device tools and server admission."""
from __future__ import annotations

import os
import unicodedata

MAX_PATH = 1024
MAX_COMPONENT = 255


class InvalidPath(ValueError):
    pass


def _utf8(value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeError:
        raise InvalidPath("invalid_path") from None


def component(value: str) -> str:
    if not isinstance(value, str) or value in ("", ".", "..") or not value.isprintable():
        raise InvalidPath("invalid_path")
    if "\\" in value:
        raise InvalidPath("invalid_path")
    if len(_utf8(value)) > MAX_COMPONENT:
        raise InvalidPath("invalid_path")
    return value


def relative_parts(path: str, *, dot_root: bool = False) -> tuple[str, ...]:
    if (not isinstance(path, str) or not path or not path.isprintable()
            or path != path.strip()):
        raise InvalidPath("invalid_path")
    if len(_utf8(path)) > MAX_PATH:
        raise InvalidPath("invalid_path")
    if path == ".":
        if dot_root:
            return ()
        raise InvalidPath("invalid_path")
    if path.startswith("/") or path.endswith("/"):
        raise InvalidPath("invalid_path")
    pieces = path.split("/")
    return tuple(component(piece) for piece in pieces)


WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
                    *(f"lpt{i}" for i in range(1, 10))}


def _windows_component(value: str) -> str:
    if not value or value in (".", "..") or not value.isprintable():
        raise InvalidPath("invalid_path")
    if any(ch in '<>:"/\\|?*' or ord(ch) < 32 for ch in value):
        raise InvalidPath("invalid_path")
    if value[-1] in (" ", "."):
        raise InvalidPath("invalid_path")
    if len(_utf8(value)) > MAX_COMPONENT:
        raise InvalidPath("invalid_path")
    if value.split(".", 1)[0].casefold() in WINDOWS_RESERVED:
        raise InvalidPath("invalid_path")
    return value


def _windows_root(path: str) -> str:
    if len(path) < 4 or path[0] not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" or path[1:3] != ":\\":
        raise InvalidPath("invalid_path")
    rest = path[3:]
    if not rest or rest.startswith("\\") or rest.endswith("\\") or "/" in path:
        raise InvalidPath("invalid_path")
    for piece in rest.split("\\"):
        _windows_component(piece)
    return path


def canonical_root(path: str) -> str:
    if (not isinstance(path, str) or path == "" or not path.isprintable()
            or path != path.strip()):
        raise InvalidPath("invalid_path")
    if len(_utf8(path)) > MAX_PATH:
        raise InvalidPath("invalid_path")
    if path.startswith("/"):
        if path == "/" or path.endswith("/") or "//" in path or os.path.normpath(path) != path:
            raise InvalidPath("invalid_path")
        relative_parts(path[1:])
        return path
    if len(path) >= 3 and path[1:3] == ":\\":
        return _windows_root(path)
    raise InvalidPath("invalid_path")


def shared_path(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise InvalidPath("invalid_path")
    return "/".join(relative_parts(value))


def within(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def alias_key(value: str) -> str:
    """Return a collision key used only to refuse case/Unicode aliases.

    This key is never used to authorize or rewrite a path. It exists so a
    caller can notice that two distinct spellings may name one filesystem
    entry and fail closed instead of treating them as independent targets.
    """
    folded = unicodedata.normalize("NFD", value).casefold()
    return unicodedata.normalize("NFC", folded)


def alias_equal(left: str, right: str) -> bool:
    return left != right and alias_key(left) == alias_key(right)


def alias_within(path: str, root: str) -> bool:
    """True when path might resolve inside root only through an alias."""
    try:
        path_parts = relative_parts(path)
        root_parts = relative_parts(root)
    except (InvalidPath, TypeError):
        return False
    if len(path_parts) < len(root_parts):
        return False
    path_prefix = path_parts[:len(root_parts)]
    if path_prefix == root_parts:
        return False
    return tuple(alias_key(part) for part in path_prefix) == tuple(
        alias_key(part) for part in root_parts)


def alias_overlap(left: str, right: str) -> bool:
    return alias_within(left, right) or alias_within(right, left)


PROTECTED_PREFIXES = (
    "/system", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/library", "/applications",
    "/private/var/db", "/private/var/root", "/private/var/log", "/private/var/audit",
    "/private/var/backups", "/private/var/vm", "/private/var/spool", "/private/var/protected",
    "/private/var/empty", "/private/var/run", "/private/var/tmp", "/private/var/select",
    "/private/var/netboot", "/private/var/install", "/private/var/msgs", "/private/var/at",
    "/private/var/cron", "/private/var/account", "/dev", "/proc", "/sys",
)


def _real_home() -> str:
    try:
        import pwd
        return os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir)
    except (KeyError, ImportError, OSError):
        return os.path.realpath(os.path.expanduser("~"))


def search_root(path: str) -> str:
    """Refuse sensitive absolute roots; confirmed temporary subtrees stay usable."""
    canonical_root(path)
    target = path.casefold()
    home = _real_home().casefold().rstrip("/\\")
    if len(path) >= 3 and path[1:3] == ":\\":
        drive = target[:2]
        if target == drive + "\\" or target == home or home.startswith(target + "\\"):
            raise InvalidPath("workspace_boundary")
        blocked = {drive + "\\windows", drive + "\\program files", drive + "\\program files (x86)",
                   drive + "\\programdata", drive + "\\system volume information",
                   drive + "\\$recycle.bin", drive + "\\recovery", drive + "\\users"}
        if target in blocked or any(target.startswith(x + "\\") for x in blocked - {drive + "\\users"}):
            raise InvalidPath("workspace_boundary")
        if target.startswith(drive + "\\users\\") and not target.startswith(home + "\\"):
            raise InvalidPath("workspace_boundary")
        return path
    if target == "/" or target == home or home.startswith(target + "/"):
        raise InvalidPath("workspace_boundary")
    for blocked in ("/users", "/home", "/volumes", "/private/var", "/private/var/folders"):
        if target == blocked:
            raise InvalidPath("workspace_boundary")
    for protected in PROTECTED_PREFIXES:
        if target == protected or target.startswith(protected + "/"):
            raise InvalidPath("workspace_boundary")
    if target.startswith("/users/") or target.startswith("/home/"):
        if not target.startswith(home + "/"):
            raise InvalidPath("workspace_boundary")
    if target.startswith(home + "/library"):
        raise InvalidPath("workspace_boundary")
    if target.startswith("/volumes/") and len(target.split("/")) <= 3:
        raise InvalidPath("workspace_boundary")
    if target.startswith("/private/var/folders/"):
        pieces = target.split("/")
        if len(pieces) < 8 or pieces[6] != "t":
            raise InvalidPath("workspace_boundary")
    return path
