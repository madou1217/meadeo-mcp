"""Small Windows filesystem primitives for the native device agent."""
from __future__ import annotations

import ctypes
import errno
import os
import stat
try:
    import msvcrt
except ImportError:
    msvcrt = None
from ctypes import wintypes

IS_WINDOWS = os.name == "nt"

_kernel32 = None
if IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                      ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
    _kernel32.CreateFileW.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.GetFileAttributesW.argtypes = (wintypes.LPCWSTR,)
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD
    _kernel32.MoveFileExW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
    _kernel32.MoveFileExW.restype = wintypes.BOOL
    _kernel32.GetFinalPathNameByHandleW.argtypes = (wintypes.HANDLE, wintypes.LPWSTR,
                                                     wintypes.DWORD, wintypes.DWORD)
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _kernel32.LockFileEx.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
    _kernel32.LockFileEx.restype = wintypes.BOOL
    _kernel32.UnlockFileEx.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                       wintypes.DWORD, ctypes.c_void_p)
    _kernel32.UnlockFileEx.restype = wintypes.BOOL

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_ALL = 0x1 | 0x2 | 0x4
OPEN_EXISTING = 3
OPEN_ALWAYS = 4
CREATE_NEW = 1
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_DIRECTORY = 0x0010
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
MOVEFILE_REPLACE_EXISTING = 0x1
MOVEFILE_WRITE_THROUGH = 0x8
LOCKFILE_FAIL_IMMEDIATELY = 0x1
LOCKFILE_EXCLUSIVE_LOCK = 0x2
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
O_BINARY = getattr(os, "O_BINARY", 0)

_WINERRNO = {
    2: errno.ENOENT, 3: errno.ENOENT,
    5: errno.EACCES, 32: errno.EACCES, 33: errno.EACCES,
    17: errno.EXDEV, 18: errno.ENOENT, 80: errno.EEXIST, 183: errno.EEXIST,
    145: errno.ENOTEMPTY, 161: errno.ENOENT, 267: errno.ENOTDIR,
    123: errno.EINVAL, 206: errno.ENAMETOOLONG,
}


def oserror(code, path=None):
    err = _WINERRNO.get(int(code), errno.EIO)
    error = OSError(err, ctypes.FormatError(int(code)).strip(), path)
    error.winerror = int(code)
    return error


def _raise_oserror(code, path=None):
    raise oserror(code, path)


def _handle_value(handle):
    if isinstance(handle, ctypes.c_void_p):
        return handle.value or 0
    return int(handle or 0)


def attributes(path):
    value = _kernel32.GetFileAttributesW(str(path))
    if value == INVALID_FILE_ATTRIBUTES:
        _raise_oserror(ctypes.get_last_error(), path)
    return int(value)


def is_reparse_point(path):
    try:
        return bool(attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT)
    except FileNotFoundError:
        return False


def _create_file(path, access, disposition, flags=0):
    handle = _kernel32.CreateFileW(str(path), access, FILE_SHARE_ALL, None,
                                   disposition, flags | FILE_FLAG_OPEN_REPARSE_POINT, None)
    value = _handle_value(handle)
    if value in (0, INVALID_HANDLE_VALUE):
        _raise_oserror(ctypes.get_last_error(), path)
    return value


def _fd_from_handle(handle, crt_flags):
    try:
        fd = msvcrt.open_osfhandle(handle, crt_flags)
    except BaseException:
        _kernel32.CloseHandle(handle)
        raise
    os.set_inheritable(fd, False)
    return fd


def open_dir_fd(path):
    """Open a directory handle as a Python CRT fd accepted by os.fstat."""
    path = os.path.abspath(str(path))
    value = attributes(path)
    if value & FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(errno.ELOOP, "Reparse point refused", path)
    if not value & FILE_ATTRIBUTE_DIRECTORY:
        raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
    handle = _create_file(path, GENERIC_READ, OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    if attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT:
        _kernel32.CloseHandle(handle)
        raise OSError(errno.ELOOP, "Reparse point refused", path)
    return _fd_from_handle(handle, os.O_RDONLY | O_BINARY)


def fd_path(fd):
    handle = msvcrt.get_osfhandle(fd)
    size = 32768
    buf = ctypes.create_unicode_buffer(size)
    length = _kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, size, 0)
    if not length:
        _raise_oserror(ctypes.get_last_error())
    if length >= size:
        buf = ctypes.create_unicode_buffer(length + 2)
        length = _kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, length + 2, 0)
        if not length:
            _raise_oserror(ctypes.get_last_error())
    value = buf.value
    if value.startswith("\\\\?\\UNC\\"):
        value = "\\\\" + value[8:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]
    return value


def open_existing_read(path):
    path = os.path.abspath(str(path))
    value = attributes(path)
    if value & FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(errno.ELOOP, "Reparse point refused", path)
    if value & FILE_ATTRIBUTE_DIRECTORY:
        raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
    handle = _create_file(path, GENERIC_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)
    return _fd_from_handle(handle, os.O_RDONLY | O_BINARY)


def open_existing_rw(path):
    path = os.path.abspath(str(path))
    value = attributes(path)
    if value & FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(errno.ELOOP, "Reparse point refused", path)
    if value & FILE_ATTRIBUTE_DIRECTORY:
        raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
    handle = _create_file(path, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT)
    return _fd_from_handle(handle, os.O_RDWR | O_BINARY)


def create_new(path):
    path = os.path.abspath(str(path))
    handle = _create_file(path, GENERIC_READ | GENERIC_WRITE, CREATE_NEW,
                          FILE_FLAG_OPEN_REPARSE_POINT)
    return _fd_from_handle(handle, os.O_RDWR | O_BINARY)


def open_flags(path, flags):
    """Translate Python/POSIX style flags to a checked Win32 open."""
    path = os.path.abspath(str(path))
    flags = int(flags)
    if flags & os.O_WRONLY or flags & os.O_RDWR:
        access = GENERIC_READ | GENERIC_WRITE
        crt = os.O_RDWR | O_BINARY
    else:
        access = GENERIC_READ
        crt = os.O_RDONLY | O_BINARY
    try:
        value = attributes(path)
    except FileNotFoundError:
        value = None
    if value is not None:
        if value & FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError(errno.ELOOP, "Reparse point refused", path)
        if (value & FILE_ATTRIBUTE_DIRECTORY) and not (flags & getattr(os, "O_DIRECTORY", 0)):
            raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
    if flags & os.O_CREAT:
        creation = CREATE_NEW if flags & os.O_EXCL else OPEN_ALWAYS
    else:
        creation = OPEN_EXISTING
    handle = _create_file(path, access, creation, FILE_FLAG_OPEN_REPARSE_POINT)
    fd = _fd_from_handle(handle, crt)
    try:
        if flags & getattr(os, "O_TRUNC", 0):
            os.ftruncate(fd, 0)
        elif flags & getattr(os, "O_APPEND", 0):
            os.lseek(fd, 0, os.SEEK_END)
        return fd
    except BaseException:
        os.close(fd)
        raise


def rename_exclusive(src_path, dst_path):
    ok = _kernel32.MoveFileExW(str(src_path), str(dst_path), MOVEFILE_WRITE_THROUGH)
    if not ok:
        _raise_oserror(ctypes.get_last_error(), dst_path)


def rename_replace(src_path, dst_path):
    ok = _kernel32.MoveFileExW(str(src_path), str(dst_path),
                               MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    if not ok:
        _raise_oserror(ctypes.get_last_error(), dst_path)


def sync_dir(fd):
    # NTFS journals directory metadata; there is no directory fsync API.
    return None


def lock_exclusive(fd, blocking=False):
    handle = msvcrt.get_osfhandle(fd)
    overlapped = ctypes.create_string_buffer(32)
    flags = LOCKFILE_EXCLUSIVE_LOCK | (0 if blocking else LOCKFILE_FAIL_IMMEDIATELY)
    ok = _kernel32.LockFileEx(wintypes.HANDLE(handle), flags, 0, 1, 0, ctypes.byref(overlapped))
    if ok:
        return True
    code = ctypes.get_last_error()
    if code in (33, 170, 158):
        return False
    _raise_oserror(code)
    return False


def unlock_fd(fd):
    handle = msvcrt.get_osfhandle(fd)
    overlapped = ctypes.create_string_buffer(32)
    ok = _kernel32.UnlockFileEx(wintypes.HANDLE(handle), 0, 1, 0, ctypes.byref(overlapped))
    if not ok:
        _raise_oserror(ctypes.get_last_error())
