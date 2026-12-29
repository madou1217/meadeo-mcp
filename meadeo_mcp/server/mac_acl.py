"""Descriptor-based ACL admission for private Mac agent and handoff state."""
import ctypes
import errno
import os
import sys
from functools import lru_cache

from ..security import SafetyError


def require(condition):
    if not condition:
        raise SafetyError("Unsafe role storage or ACL")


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
        self.lib.flistxattr.argtypes = (ctypes.c_int, ptr, ctypes.c_size_t, ctypes.c_int)
        self.lib.flistxattr.restype = ctypes.c_ssize_t
        self.lib.fgetxattr.argtypes = (ctypes.c_int, ctypes.c_char_p, ptr, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int)
        self.lib.fgetxattr.restype = ctypes.c_ssize_t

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
    """Admit local POSIX ACL filesystems only; reject access and inherited ACLs.

    A mode check alone would miss a default ACL on an ancestor. In particular,
    do not treat EACCES or an unsupported ACL query as an empty ACL.
    """
    def check(self, fd):
        for name in ("system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl"):
            try:
                os.getxattr(fd, name)
            except OSError as exc:
                if exc.errno == errno.ENODATA:
                    continue
                if name == "system.nfs4_acl" and exc.errno == errno.ENOTSUP:
                    continue
                raise SafetyError("Cannot establish private Linux ACL") from None
            raise SafetyError("Extended Linux role ACL refused")


@lru_cache(maxsize=1)
def acl():
    if sys.platform == "linux":
        return LinuxACL()
    return MacACL()


def trusted_directory(fd):
    st = os.fstat(fd)
    require(st.st_uid in (0, os.geteuid()) and not (st.st_mode & 0o022))
    acl().check(fd)
