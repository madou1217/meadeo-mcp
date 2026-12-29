"""Read-only macOS libproc observation of one owned process group.

This module never accepts a PID from a request. Callers pass the pgid fixed by
the unreaped session leader and the agent's own effective uid. It only queries
group membership and run state; signals are issued by process_sessions.py.
"""
from __future__ import annotations

import ctypes
import os
import sys


PROC_PIDTBSDINFO = 3
PROC_STATUS_STOPPED = 4
PROC_STATUS_ZOMBIE = 5


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def _load():
    if sys.platform != "darwin" or ctypes.sizeof(_ProcBsdInfo) != 136:
        return None, None
    try:
        lib = ctypes.CDLL("/usr/lib/libproc.dylib")
        lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.proc_listallpids.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                     ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        return lib, _ProcBsdInfo
    except (OSError, AttributeError):
        return None, None


_LIB, _INFO = _load()


def available():
    return _LIB is not None and _INFO is not None


def _pids():
    capacity = 1024
    for _ in range(4):
        array = (ctypes.c_int * capacity)()
        count = _LIB.proc_listallpids(array, ctypes.sizeof(array))
        if count <= 0:
            return []
        if count < capacity:
            return [int(array[index]) for index in range(count)]
        capacity = count + 256
    return []


def group_members(pgid, uid=None):
    if not available() or type(pgid) is not int or pgid <= 1:
        return None
    uid = os.geteuid() if uid is None else uid
    members = []
    for pid in _pids():
        info = _INFO()
        size = _LIB.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
        if size != ctypes.sizeof(info) or info.pbi_pgid != pgid or info.pbi_uid != uid:
            continue
        members.append({"pid": int(info.pbi_pid), "status": int(info.pbi_status),
                        "uid": int(info.pbi_uid), "pgid": int(info.pbi_pgid)})
    return members


def group_identity(pgid, uid=None):
    """Return the observed members and immutable leader start identity.

    Returns None when libproc is unavailable or a member's session cannot be
    read.  Callers must compare the leader start stamp with the stamp captured
    when the owned Session was created before issuing any signal.
    """
    if not available() or type(pgid) is not int or pgid <= 1:
        return None
    uid = os.geteuid() if uid is None else uid
    members = []
    leader_start = None
    for pid in _pids():
        info = _INFO()
        size = _LIB.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
        if size != ctypes.sizeof(info) or info.pbi_pgid != pgid:
            continue
        try:
            sid = os.getsid(pid)
        except OSError:
            return None
        row = {"pid": int(info.pbi_pid), "ppid": int(info.pbi_ppid),
               "status": int(info.pbi_status), "uid": int(info.pbi_uid),
               "gid": int(info.pbi_gid), "pgid": int(info.pbi_pgid),
               "sid": int(sid), "start": [int(info.pbi_start_tvsec), int(info.pbi_start_tvusec)]}
        if row["pid"] == pgid:
            leader_start = row["start"]
        members.append(row)
    return {"members": members, "leaderStart": leader_start, "uid": uid, "pgid": pgid}


def owned_group_settled(pgid, uid, leader_start):
    """Verify every visible group member belongs to the one owned session."""
    if not available() or not isinstance(leader_start, list) or len(leader_start) != 2:
        return "unknown", None
    identity = group_identity(pgid, uid)
    if identity is None:
        return "unknown", None
    members = identity["members"]
    if not members:
        return "gone", identity
    if identity["leaderStart"] != leader_start:
        return "identity_changed", identity
    if any(m["uid"] != uid or m["pgid"] != pgid or m["sid"] != pgid for m in members):
        return "identity_changed", identity
    active = [m for m in members if m["status"] != PROC_STATUS_ZOMBIE]
    if not active:
        return "gone", identity
    if all(m["status"] == PROC_STATUS_STOPPED for m in active):
        return "stopped", identity
    return "running", identity


def group_state(pgid, uid=None):
    members = group_members(pgid, uid)
    if members is None:
        return "unknown"
    if not members:
        return "gone"
    active = [member for member in members if member["status"] != PROC_STATUS_ZOMBIE]
    if not active:
        return "gone"
    if all(member["status"] == PROC_STATUS_STOPPED for member in active):
        return "stopped"
    return "running"


def stopped_settled(pgid, uid=None):
    state = group_state(pgid, uid)
    return state == "stopped", state


def running_settled(pgid, uid=None):
    state = group_state(pgid, uid)
    return state in ("running", "stopped") and state == "running", state
