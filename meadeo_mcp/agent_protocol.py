"""The v1 device channel carries heartbeats, device information and workspace confirmations."""
import json
from importlib.metadata import PackageNotFoundError, version
import os
import posixpath
import re
import sys
import time
import uuid

from .security import SafetyError
from .server.config import version_one
from .server.state import object_pairs
from . import path_policy
from .redaction import diagnostic_record

CHANNEL = "/agent/v1/connect"
WORKSPACE_CONFIRM_HEADER = "X-Meadeo-Workspace-Confirm"
EVENT_TIME_HEADER = "X-Meadeo-Event-Time"
HEARTBEAT = 2
STALE = 6
DRAIN_HEADER = "X-Meadeo-Session-Drain"
DRAIN_PATH = "/api/v1/devices/session-drained"
RECEIPT_HEADER = "X-Meadeo-File-Receipt"
RECEIPT_VERSION = "2"
RECEIPT_PATH = "/api/v1/devices/file-receipt"
FILE_HEADER = "X-Meadeo-File-Tools"
FILE_FRAME_LIMIT = 65536
FRAME_LIMIT = 8192
M16_HEADER = "X-Meadeo-M16"
M16_VERSION = "2"
BINDING = {"schemaVersion", "deviceId", "epoch"}
CORRELATION = {"requestId", "call_id", "messageId", "revision"}
INFO_FIELDS = {"hostname", "os", "architecture", "agentVersion", "capabilities"}
OPTIONAL_INFO_FIELDS = {"osVersion", "osId", "osEnvironment"}


def require_channel_runtime():
    try:
        if version("websockets") == "17.4":
            return
    except PackageNotFoundError:
        pass
    raise SafetyError("Install the device channel dependency from locks/m4/websockets.txt")


def identifier(value):
    try:
        parsed = uuid.UUID(value)
        return parsed.version == 4 and str(parsed) == value
    except (TypeError, AttributeError, ValueError):
        return False


_agent_sink = None


class AgentAudit:
    """One bounded best-effort sink. A blocked fd never owns a group or a socket lock."""
    def __init__(self):
        import queue
        import threading
        self.queue = queue.Queue(256)
        self.dropped = self.errors = 0
        self.last_errno = None
        self.thread = threading.Thread(target=self.run, name='agent-diagnostics', daemon=True)
        self.thread.start()

    def emit(self, event, fields):
        import queue
        try:
            self.queue.put_nowait((event, time.time(), fields))
        except queue.Full:
            self.dropped += 1

    def run(self):
        while True:
            item = self.queue.get()
            if item is None:
                return
            event, at, fields = item
            try:
                print(json.dumps(diagnostic_record(event, {"pid":os.getpid(), **fields}, at=at)), file=sys.stderr, flush=True)
            except (OSError, ValueError) as exc:
                self.errors += 1
                self.last_errno = getattr(exc, 'errno', None)

    def finish(self):
        # The foreground producer and recovery worker have both stopped. Never
        # block channel or process ownership on a stalled diagnostic consumer.
        import queue
        try:
            self.queue.put(None, timeout=1)
        except queue.Full:
            raise SafetyError('Agent diagnostic drain unconfirmed') from None
        self.thread.join(2)
        if self.thread.is_alive() or self.errors or self.dropped:
            raise SafetyError('Agent diagnostic drain unconfirmed')


def enable_agent_audit():
    global _agent_sink
    _agent_sink = AgentAudit()
    return _agent_sink


def audit_health():
    sink = _agent_sink
    if sink and (sink.errors or sink.dropped):
        return {'writeErrors': sink.errors, 'dropped': sink.dropped, 'lastErrno': sink.last_errno}
    return None


def audit(event, **fields):
    if _agent_sink is not None:
        _agent_sink.emit(event, fields)
        return
    print(json.dumps(diagnostic_record(event, {"pid":os.getpid(), **fields})),
          file=sys.stderr, flush=True)


def parse_frame(raw, files=False):
    if not isinstance(raw, str) or len(raw.encode("utf8")) > (FILE_FRAME_LIMIT if files else FRAME_LIMIT):
        raise SafetyError("Invalid device frame")
    try:
        data = json.loads(raw, object_pairs_hook=object_pairs)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid device frame") from None
    large_types = {
        "file_call", "file_result", "process_control", "process_control_result",
        "process_control_ack", "process_output_snapshot", "process_revision_bind",
        "process_revision_bind_result",
    }
    if (len(raw.encode("utf8")) > FRAME_LIMIT and (not isinstance(data, dict)
            or data.get("type") not in large_types)):
        raise SafetyError("Oversize device frame")
    if (not version_one(data) or not identifier(data.get("deviceId"))
            or type(data.get("epoch")) is not int or data["epoch"] < 1):
        raise SafetyError("Invalid device binding")
    return data


def matches(data, binding, kind, extra=()):
    return (set(data) == BINDING | {"type"} | set(extra) and data.get("type") == kind
            and all(data.get(k) == v for k, v in binding.items()))


def correlation(data):
    if (type(data.get("revision")) is not int or data["revision"] < 1
            or not all(isinstance(data.get(k), str) and re.fullmatch("[0-9a-f]{32}", data[k])
                       for k in ("requestId", "call_id", "messageId"))):
        raise SafetyError("Invalid call correlation")
    return {k: data[k] for k in CORRELATION}


def valid_info(data):
    if not isinstance(data, dict):
        return False
    keys = set(data)
    if not INFO_FIELDS <= keys <= INFO_FIELDS | OPTIONAL_INFO_FIELDS:
        return False
    caps = data.get("capabilities")
    return (isinstance(caps, list) and 1 <= len(caps) <= 32
            and all(isinstance(x, str) and 0 < len(x) <= 64 and x.isprintable() for x in caps)
            and "get_device_info" in caps
            and all(isinstance(data[k], str) and 0 < len(data[k]) <= 255 and data[k].isprintable()
                    for k in keys - {"capabilities"}))


def bound(obj, kind, origin):
    return (version_one(obj) and obj.get("kind") == kind and obj.get("origin") == origin
            and identifier(obj.get("instanceId")))


def secret(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + r"[A-Za-z0-9_-]{43}", value) is not None


def check_pairing(grant, origin):
    if (not bound(grant, "pairing", origin) or set(grant) !=
            {"schemaVersion", "kind", "instanceId", "origin", "grantId", "token", "expiresAt"}
            or not identifier(grant.get("grantId")) or not secret(grant.get("token"), "mp_")
            or type(grant.get("expiresAt")) is not int):
        raise SafetyError("Invalid pairing file or target origin")


PERMISSIONS = ("read", "write", "exec")
REGISTRATION_FIELDS = {"workspaceId", "owner", "subject", "requestedPath", "permissions"}


def valid_path(path):
    try:
        path_policy.canonical_root(path)
    except (path_policy.InvalidPath, TypeError):
        return False
    return True


def valid_registration(value):
    if not isinstance(value, dict) or set(value) != REGISTRATION_FIELDS:
        return False
    perms = value["permissions"]
    return (identifier(value["workspaceId"]) and valid_path(value["requestedPath"])
            and isinstance(value["owner"], str) and 0 < len(value["owner"]) <= 255
            and value["owner"].isprintable() and value["subject"] == value["owner"]
            and isinstance(perms, list) and bool(perms) and perms == [p for p in PERMISSIONS if p in perms])


def valid_root_identity(value):
    return (isinstance(value, list) and len(value) == 2
            and all(type(i) is int and 0 <= i < 2**64 for i in value) and value[1] > 0)


def valid_confirmation(reply, registration, files=False):
    if not isinstance(reply, dict) or reply.get("registration") != registration:
        return False
    if set(reply) == {"registration", "reason"}:
        return reply["reason"] in ("root_missing", "not_directory", "root_unavailable")
    root = reply.get("canonicalRoot")
    fields = {"registration", "canonicalRoot"}
    if files:
        identity = reply.get("rootIdentity")
        if not valid_root_identity(identity):
            return False
        fields.add("rootIdentity")
    if set(reply) != fields or not valid_path(root):
        return False
    return True
