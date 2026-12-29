"""Wire contract for M9 process controls (pause, resume, cancel, revision)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import re
import uuid


HEADER = "X-Meadeo-Controls"
VERSION = "1"
SUPERVISOR_HEADER = "X-Meadeo-Supervisor"
CONTROL_TYPE = "process_control"
RESULT_TYPE = "process_control_result"
ACK_TYPE = "process_control_ack"
SNAPSHOT_TYPE = "process_output_snapshot"
REVISION_TYPE = "process_revision_bind"
REVISION_RESULT_TYPE = "process_revision_bind_result"
ACTIONS = ("pause", "resume", "cancel")
OUTCOMES = ("confirmed", "denied", "unknown")
GROUP_STATES = ("stopped", "running", "gone", "unknown")
SIGNALS = ("SIGSTOP", "SIGCONT", "SIGTERM", "SIGKILL")
SCOPE = "owned_pgid"
CAPABILITY = "pause_resume_cancel"
CAPABILITY_LABELS = ("pause_resume_cancel", "pause_resume", "cancel_only", "unsupported")

CODES = frozenset({
    "control_unsupported", "unrecoverable", "control_binding_mismatch",
    "control_revision_stale", "control_not_current", "not_paused",
    "already_paused", "process_terminal", "process_gone", "unable_to_confirm",
    "signal_failed", "dispatch_blocked", "agent_execution_lost",
    "supervisor_mismatch", "control_cancelled", "already_cancelled",
    "group_still_present", "output_drain_unconfirmed", "process_cleanup_unconfirmed",
})

NOTICE = (
    "Pause confirmation covers only subsequent local instructions in this agent's owned "
    "process group. Already-issued external requests, network or remote tasks, descendants "
    "that left the group, and side effects already accepted by the kernel or a remote system "
    "are not guaranteed to freeze or roll back immediately. Read-only output reads remain available."
)

HANDLE_FIELDS = frozenset({
    "controlId", "messageId", "bindingId", "action", "lineageId", "callId", "revision",
    "executionId", "sessionId", "supervisorId", "contextId", "targetVersion",
    "conversation", "businessIssuer", "businessSubject", "businessTenant",
    "deviceEpoch", "workspaceId", "workspaceRevision",
})
RESULT_FIELDS = frozenset({
    "controlId", "messageId", "lineageId", "callId", "revision", "executionId", "sessionId",
    "action", "outcome", "code", "reason", "supervisorId", "agentTime",
    "groupState", "groupGone", "signals", "exitCode", "signal", "capability",
    "outputBoundary", "unrecoverableReason",
})
BINDING = frozenset({"schemaVersion", "deviceId", "epoch", "type"})
ACK_FIELDS = frozenset({
    "controlId", "messageId", "lineageId", "callId", "revision", "executionId", "sessionId",
    "action", "supervisorId", "agentTime",
})
SNAPSHOT_FIELDS = frozenset({
    "snapshotId", "controlId", "messageId", "lineageId", "callId", "revision", "executionId",
    "sessionId", "supervisorId", "stream", "chunkIndex", "chunkCount", "data",
    "retainedBytes", "totalBytes", "droppedBytes", "sha256",
})
REVISION_FIELDS = frozenset({
    "controlId", "messageId", "lineageId", "callId", "executionId", "sessionId", "supervisorId",
    "currentRevision", "newRevision", "newCallId", "contextId", "targetVersion",
    "conversation", "businessIssuer", "businessSubject", "businessTenant",
    "deviceEpoch", "workspaceId", "workspaceRevision",
})
REVISION_RESULT_FIELDS = frozenset({
    "controlId", "messageId", "lineageId", "callId", "executionId", "sessionId", "supervisorId",
    "currentRevision", "newRevision", "newCallId", "outcome", "code", "reason",
    "agentTime", "capability", "groupState", "groupGone",
})
OUTPUT_BOUNDARY_FIELDS = frozenset({
    "stdoutTotalBytes", "stderrTotalBytes", "stdoutRetainedBytes",
    "stderrRetainedBytes", "stdoutRetainedSha256", "stderrRetainedSha256",
})
START_FIELDS = frozenset({
    "schemaVersion", "bindingId", "callId", "rootCallId", "executionId", "lineageId", "revision",
    "supervisorId", "contextId", "targetVersion", "conversation",
    "businessIssuer", "businessSubject", "businessTenant", "deviceEpoch",
    "workspaceId", "workspaceRevision",
})


def hex32(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def hex64(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def session_id(value):
    try:
        parsed = uuid.UUID(value)
    except (TypeError, AttributeError, ValueError):
        return False
    return parsed.version == 4 and str(parsed) == value


def label(value, limit=512):
    return (isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()
            and "\0" not in value)


def integer(value, low=1, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def utc_stamp(value):
    if not isinstance(value, str) or len(value) > 64 or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() == timedelta(0)
    except (ValueError, OverflowError):
        return False


def capability_header(*, pause=True, resume=True, cancel=True, scope=SCOPE):
    if scope != SCOPE:
        raise ValueError("Unsupported control scope")
    values = "".join(f";{name}={int(bool(flag))}" for name, flag in
                     (("pause", pause), ("resume", resume), ("cancel", cancel)))
    raw = f"{VERSION}{values};scope={scope}"
    if parse_capabilities(raw) is None:
        raise ValueError("Invalid control capability set")
    return raw


def parse_capabilities(value):
    if not isinstance(value, str) or len(value) > 128:
        return None
    parts = value.split(";")
    if len(parts) != 5 or parts[0] != VERSION:
        return None
    fields = {}
    for part in parts[1:]:
        if "=" not in part:
            return None
        key, raw = part.split("=", 1)
        if key in fields:
            return None
        fields[key] = raw
    if set(fields) != {"pause", "resume", "cancel", "scope"}:
        return None
    if fields["scope"] != SCOPE or any(fields[name] not in ("0", "1") for name in ACTIONS):
        return None
    caps = {name: fields[name] == "1" for name in ACTIONS}
    caps["scope"] = SCOPE
    caps["version"] = int(VERSION)
    return caps


def capability_label(caps):
    if not isinstance(caps, dict):
        return "unsupported"
    supported = {name for name in ACTIONS if caps.get(name) is True}
    if supported == set(ACTIONS):
        return CAPABILITY
    if supported == {"pause", "resume"}:
        return "pause_resume"
    if supported == {"cancel"}:
        return "cancel_only"
    return "unsupported"


def supports(caps, action):
    return action in ACTIONS and isinstance(caps, dict) and caps.get(action) is True


def execution_id(instance, call_id, session, pid, pgid, uid, started_at, device_epoch):
    """Stable opaque execution generation for one owned M6 process session."""
    parts = ("m9-execution-v1", str(instance), str(call_id), str(session),
             str(pid), str(pgid), str(uid), str(started_at), str(device_epoch))
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def valid_output_boundary(value):
    if not isinstance(value, dict) or set(value) != OUTPUT_BOUNDARY_FIELDS:
        return False
    for key in ("stdoutTotalBytes", "stderrTotalBytes", "stdoutRetainedBytes", "stderrRetainedBytes"):
        if type(value.get(key)) is not int or value[key] < 0:
            return False
    if value["stdoutRetainedBytes"] > value["stdoutTotalBytes"] or value["stderrRetainedBytes"] > value["stderrTotalBytes"]:
        return False
    return hex64(value.get("stdoutRetainedSha256")) and hex64(value.get("stderrRetainedSha256"))


def valid_start_binding(value):
    if not isinstance(value, dict) or set(value) != START_FIELDS:
        return False
    return (value.get("schemaVersion") == 1
            and hex32(value.get("bindingId")) and hex64(value.get("executionId"))
            and hex32(value.get("callId")) and hex32(value.get("rootCallId"))
            and hex32(value.get("lineageId")) and integer(value.get("revision"))
            and hex32(value.get("supervisorId")) and hex32(value.get("contextId"))
            and integer(value.get("targetVersion"))
            and hex32(value.get("conversation"))
            and all(label(value.get(k)) for k in ("businessIssuer", "businessSubject", "businessTenant"))
            and value.get("businessTenant")
            and integer(value.get("deviceEpoch"))
            and session_id(value.get("workspaceId"))
            and integer(value.get("workspaceRevision")))


def output_boundary(stdout_snapshot, stderr_snapshot):
    """Build the immutable boundary from two Output.snapshot() dictionaries."""
    value = {
        "stdoutTotalBytes": stdout_snapshot["totalBytes"],
        "stderrTotalBytes": stderr_snapshot["totalBytes"],
        "stdoutRetainedBytes": stdout_snapshot["retainedBytes"],
        "stderrRetainedBytes": stderr_snapshot["retainedBytes"],
        "stdoutRetainedSha256": stdout_snapshot["sha256"],
        "stderrRetainedSha256": stderr_snapshot["sha256"],
    }
    if not valid_output_boundary(value):
        raise ValueError("Invalid output boundary")
    return value


def confirmed_result(handle, *, capability, group_state, group_gone=False, signals=(),
                     output_boundary_value=None, exit_code=None, signal_number=None,
                     agent_time=None):
    """Build the actor-confirmed result only after the agent proved the state."""
    if not valid_handle(handle):
        raise ValueError("Invalid control handle")
    result = {
        **{key: handle[key] for key in BINDING if key != "type"},
        "type": RESULT_TYPE,
        "controlId": handle["controlId"], "messageId": handle["messageId"],
        "lineageId": handle["lineageId"],
        "callId": handle["callId"], "revision": handle["revision"],
        "executionId": handle["executionId"], "sessionId": handle["sessionId"],
        "action": handle["action"], "outcome": "confirmed", "code": None,
        "reason": None, "supervisorId": handle["supervisorId"],
        "agentTime": agent_time or datetime.now(timezone.utc).isoformat(),
        "groupState": group_state, "groupGone": group_gone,
        "signals": list(signals), "exitCode": exit_code, "signal": signal_number,
        "capability": capability, "outputBoundary": output_boundary_value,
        "unrecoverableReason": None,
    }
    if not valid_result(result):
        raise ValueError("Control confirmation would be invalid")
    return result


def snapshot_frames(handle, *, snapshot_id, stream, retained, total_bytes, dropped_bytes,
                    sha256_value, chunk_size=32768):
    """Split retained bytes into validated, bounded process_output_snapshot frames."""
    import base64
    if not valid_handle(handle) or stream not in ("stdout", "stderr"):
        raise ValueError("Invalid snapshot target")
    if not isinstance(retained, (bytes, bytearray)):
        raise ValueError("Invalid retained snapshot bytes")
    raw = bytes(retained)
    if len(raw) > 32768 * 8 or chunk_size <= 0 or chunk_size > 32768:
        raise ValueError("Invalid snapshot size")
    count = max(1, (len(raw) + chunk_size - 1) // chunk_size)
    frames = []
    for index in range(count):
        chunk = raw[index * chunk_size:(index + 1) * chunk_size]
        frame = {
            **{key: handle[key] for key in BINDING if key != "type"},
            "type": SNAPSHOT_TYPE,
            "snapshotId": snapshot_id, "controlId": handle["controlId"],
            "messageId": handle["messageId"],
            "lineageId": handle["lineageId"], "callId": handle["callId"],
            "revision": handle["revision"], "executionId": handle["executionId"],
            "sessionId": handle["sessionId"], "supervisorId": handle["supervisorId"],
            "stream": stream, "chunkIndex": index, "chunkCount": count,
            "data": base64.b64encode(chunk).decode("ascii"),
            "retainedBytes": len(raw), "totalBytes": total_bytes,
            "droppedBytes": dropped_bytes, "sha256": sha256_value,
        }
        if not valid_snapshot(frame):
            raise ValueError("Invalid snapshot frame")
        frames.append(frame)
    return frames


def valid_handle(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | HANDLE_FIELDS:
        return False
    if (frame.get("type") != CONTROL_TYPE or frame.get("schemaVersion") != 1
            or not session_id(frame.get("deviceId")) or not integer(frame.get("epoch"))):
        return False
    if (not hex32(frame.get("controlId")) or not hex32(frame.get("messageId"))
            or not hex32(frame.get("bindingId"))
            or frame.get("action") not in ACTIONS or not hex32(frame.get("lineageId"))
            or not hex32(frame.get("callId")) or not integer(frame.get("revision"))
            or not hex64(frame.get("executionId")) or not session_id(frame.get("sessionId"))
            or not hex32(frame.get("supervisorId")) or not hex32(frame.get("contextId"))
            or not integer(frame.get("targetVersion")) or not hex32(frame.get("conversation"))
            or not all(label(frame.get(k)) for k in ("businessIssuer", "businessSubject", "businessTenant"))
            or not frame.get("businessTenant") or not integer(frame.get("deviceEpoch"))
            or not session_id(frame.get("workspaceId"))
            or not integer(frame.get("workspaceRevision"))):
        return False
    return True


def _valid_signals(signals):
    return (isinstance(signals, list) and len(signals) <= 4 and len(set(signals)) == len(signals)
            and all(signal in SIGNALS for signal in signals))


def _supports_label(label_value, action):
    if action == "pause":
        return label_value in ("pause_resume_cancel", "pause_resume")
    if action == "resume":
        return label_value in ("pause_resume_cancel", "pause_resume")
    if action == "cancel":
        return label_value in ("pause_resume_cancel", "cancel_only")
    return False


def valid_result(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | RESULT_FIELDS:
        return False
    if (frame.get("type") != RESULT_TYPE or frame.get("schemaVersion") != 1
            or not session_id(frame.get("deviceId")) or not integer(frame.get("epoch"))):
        return False
    action, outcome, code = frame.get("action"), frame.get("outcome"), frame.get("code")
    if (not hex32(frame.get("controlId")) or not hex32(frame.get("messageId"))
            or not hex32(frame.get("callId"))
            or not integer(frame.get("revision")) or not hex32(frame.get("lineageId"))
            or not hex64(frame.get("executionId")) or not session_id(frame.get("sessionId"))
            or action not in ACTIONS or outcome not in OUTCOMES
            or not (code is None or label(code, 64))
            or not (frame.get("reason") is None or label(frame.get("reason"), 256))
            or not hex32(frame.get("supervisorId")) or not utc_stamp(frame.get("agentTime"))
            or frame.get("groupState") not in GROUP_STATES or type(frame.get("groupGone")) is not bool
            or not _valid_signals(frame.get("signals"))
            or not (frame.get("exitCode") is None or integer(frame.get("exitCode"), 0, 255))
            or not (frame.get("signal") is None or integer(frame.get("signal"), 1, 127))
            or frame.get("capability") not in CAPABILITY_LABELS
            or not (frame.get("outputBoundary") is None or valid_output_boundary(frame.get("outputBoundary")))
            or not (frame.get("unrecoverableReason") is None or label(frame.get("unrecoverableReason"), 128))):
        return False
    state, gone, signals = frame["groupState"], frame["groupGone"], frame["signals"]
    capability = frame["capability"]
    if state == "gone" and gone is not True:
        return False
    if state in ("stopped", "running") and gone is not False:
        return False
    if outcome == "confirmed":
        if code is not None or not _supports_label(capability, action):
            return False
        if action == "pause":
            return (state == "stopped" and not gone and "SIGSTOP" in signals
                    and frame["outputBoundary"] is not None)
        if action == "resume":
            return state == "running" and not gone and "SIGCONT" in signals
        return (state == "gone" and gone is True and bool(signals)
                and all(signal in ("SIGTERM", "SIGKILL") for signal in signals))
    if outcome == "denied":
        if not code or code not in CODES:
            return False
        if code == "control_unsupported":
            return capability == "unsupported" and state == "unknown" and not gone and not signals
        if not _supports_label(capability, action):
            return False
        if code == "unrecoverable":
            return (bool(frame.get("unrecoverableReason")) and state == "unknown"
                    and not gone and not signals)
        if action == "pause":
            return state != "stopped" or code == "already_paused"
        return True
    return bool(code) and code in CODES and state == "unknown" and gone is False


def error_result(handle, *, code, reason=None, unrecoverable_reason=None, capability="unsupported",
                 agent_time=None, group_state="unknown", group_gone=False, signals=()):
    """Build a strictly shaped denial/unrecoverable receipt for a validated handle."""
    if not valid_handle(handle):
        raise ValueError("Invalid control handle")
    if not label(code, 64) or code not in CODES:
        raise ValueError("Invalid control code")
    stamp = agent_time or datetime.now(timezone.utc).isoformat()
    result = {
        **{key: handle[key] for key in BINDING if key != "type"},
        "type": RESULT_TYPE,
        "controlId": handle["controlId"], "messageId": handle["messageId"],
        "lineageId": handle["lineageId"],
        "callId": handle["callId"], "revision": handle["revision"],
        "executionId": handle["executionId"], "sessionId": handle["sessionId"],
        "action": handle["action"], "outcome": "denied", "code": code,
        "reason": reason, "supervisorId": handle["supervisorId"], "agentTime": stamp,
        "groupState": group_state, "groupGone": bool(group_gone), "signals": list(signals),
        "exitCode": None, "signal": None, "capability": capability,
        "outputBoundary": None, "unrecoverableReason": unrecoverable_reason,
    }
    if not valid_result(result):
        raise ValueError("Control denial would be invalid")
    return result


def unknown_result(handle, *, code, reason=None, capability="unsupported", agent_time=None):
    """Build an honest unknown receipt when the executor cannot confirm a state."""
    if not valid_handle(handle):
        raise ValueError("Invalid control handle")
    if not label(code, 64) or code not in CODES:
        raise ValueError("Invalid control code")
    result = {
        **{key: handle[key] for key in BINDING if key != "type"},
        "type": RESULT_TYPE,
        "controlId": handle["controlId"], "messageId": handle["messageId"],
        "lineageId": handle["lineageId"],
        "callId": handle["callId"], "revision": handle["revision"],
        "executionId": handle["executionId"], "sessionId": handle["sessionId"],
        "action": handle["action"], "outcome": "unknown", "code": code,
        "reason": reason, "supervisorId": handle["supervisorId"],
        "agentTime": agent_time or datetime.now(timezone.utc).isoformat(),
        "groupState": "unknown", "groupGone": False, "signals": [],
        "exitCode": None, "signal": None, "capability": capability,
        "outputBoundary": None, "unrecoverableReason": None,
    }
    if not valid_result(result):
        raise ValueError("Control unknown result would be invalid")
    return result


def ack_frame(handle, *, agent_time=None):
    if not valid_handle(handle):
        raise ValueError("Invalid control handle")
    return {
        **{key: handle[key] for key in BINDING},
        "type": ACK_TYPE,
        "controlId": handle["controlId"], "messageId": handle["messageId"],
        "lineageId": handle["lineageId"], "callId": handle["callId"],
        "revision": handle["revision"], "executionId": handle["executionId"],
        "sessionId": handle["sessionId"], "action": handle["action"],
        "supervisorId": handle["supervisorId"],
        "agentTime": agent_time or datetime.now(timezone.utc).isoformat(),
    }


def valid_ack(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | ACK_FIELDS:
        return False
    return (frame.get("type") == ACK_TYPE and frame.get("schemaVersion") == 1
            and session_id(frame.get("deviceId")) and integer(frame.get("epoch"))
            and hex32(frame.get("controlId")) and hex32(frame.get("messageId"))
            and hex32(frame.get("lineageId"))
            and hex32(frame.get("callId")) and integer(frame.get("revision"))
            and hex64(frame.get("executionId")) and session_id(frame.get("sessionId"))
            and frame.get("action") in ACTIONS and hex32(frame.get("supervisorId"))
            and utc_stamp(frame.get("agentTime")))


def valid_snapshot(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | SNAPSHOT_FIELDS:
        return False
    if (frame.get("type") != SNAPSHOT_TYPE or frame.get("schemaVersion") != 1
            or not session_id(frame.get("deviceId")) or not integer(frame.get("epoch"))
            or not hex32(frame.get("snapshotId")) or not hex32(frame.get("controlId"))
            or not hex32(frame.get("messageId"))
            or not hex32(frame.get("lineageId")) or not hex32(frame.get("callId"))
            or not integer(frame.get("revision")) or not hex64(frame.get("executionId"))
            or not session_id(frame.get("sessionId")) or not hex32(frame.get("supervisorId"))
            or frame.get("stream") not in ("stdout", "stderr")
            or not integer(frame.get("chunkIndex"), 0, 7)
            or not integer(frame.get("chunkCount"), 1, 8)
            or frame["chunkIndex"] >= frame["chunkCount"]
            or not integer(frame.get("retainedBytes"), 0)
            or not integer(frame.get("totalBytes"), 0)
            or not integer(frame.get("droppedBytes"), 0)
            or frame["retainedBytes"] + frame["droppedBytes"] != frame["totalBytes"]
            or not hex64(frame.get("sha256")) or not isinstance(frame.get("data"), str)):
        return False
    import base64
    try:
        raw = base64.b64decode(frame["data"], validate=True)
    except (ValueError, TypeError):
        return False
    return len(raw) <= 32768


def valid_revision_bind(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | REVISION_FIELDS:
        return False
    return (frame.get("type") == REVISION_TYPE and frame.get("schemaVersion") == 1
            and session_id(frame.get("deviceId")) and integer(frame.get("epoch"))
            and hex32(frame.get("controlId")) and hex32(frame.get("messageId"))
            and hex32(frame.get("lineageId"))
            and hex32(frame.get("callId")) and hex64(frame.get("executionId"))
            and session_id(frame.get("sessionId")) and hex32(frame.get("supervisorId"))
            and integer(frame.get("currentRevision")) and integer(frame.get("newRevision"))
            and frame["newRevision"] > frame["currentRevision"]
            and hex32(frame.get("newCallId")) and hex32(frame.get("contextId"))
            and integer(frame.get("targetVersion")) and hex32(frame.get("conversation"))
            and all(label(frame.get(k)) for k in ("businessIssuer", "businessSubject", "businessTenant"))
            and frame.get("businessTenant") and integer(frame.get("deviceEpoch"))
            and session_id(frame.get("workspaceId")) and integer(frame.get("workspaceRevision")))


def valid_revision_result(frame):
    if not isinstance(frame, dict) or set(frame) != BINDING | REVISION_RESULT_FIELDS:
        return False
    if (frame.get("type") != REVISION_RESULT_TYPE or frame.get("schemaVersion") != 1
            or not session_id(frame.get("deviceId")) or not integer(frame.get("epoch"))
            or not hex32(frame.get("controlId")) or not hex32(frame.get("messageId"))
            or not hex32(frame.get("lineageId"))
            or not hex32(frame.get("callId")) or not hex64(frame.get("executionId"))
            or not session_id(frame.get("sessionId")) or not hex32(frame.get("supervisorId"))
            or not integer(frame.get("currentRevision")) or not integer(frame.get("newRevision"))
            or frame["newRevision"] <= frame["currentRevision"]
            or not hex32(frame.get("newCallId"))
            or frame.get("outcome") not in OUTCOMES
            or not (frame.get("code") is None or (label(frame.get("code"), 64) and frame["code"] in CODES))
            or not (frame.get("reason") is None or label(frame.get("reason"), 256))
            or not utc_stamp(frame.get("agentTime"))
            or frame.get("capability") not in CAPABILITY_LABELS
            or frame.get("groupState") not in GROUP_STATES
            or type(frame.get("groupGone")) is not bool):
        return False
    if frame["outcome"] == "confirmed":
        return (frame.get("code") is None and frame["groupState"] in ("stopped", "running")
                and frame["groupGone"] is False)
    return bool(frame.get("code"))


def revision_result(bind, *, outcome, code=None, reason=None, capability="unsupported",
                    group_state="unknown", group_gone=False, agent_time=None):
    if not valid_revision_bind(bind) or outcome not in OUTCOMES:
        raise ValueError("Invalid revision binding or outcome")
    return {
        **{key: bind[key] for key in ("schemaVersion", "deviceId", "epoch")},
        "type": REVISION_RESULT_TYPE,
        "controlId": bind["controlId"], "messageId": bind["messageId"],
        "lineageId": bind["lineageId"], "callId": bind["callId"],
        "executionId": bind["executionId"], "sessionId": bind["sessionId"],
        "supervisorId": bind["supervisorId"], "currentRevision": bind["currentRevision"],
        "newRevision": bind["newRevision"], "newCallId": bind["newCallId"],
        "outcome": outcome, "code": code, "reason": reason,
        "agentTime": agent_time or datetime.now(timezone.utc).isoformat(),
        "capability": capability, "groupState": group_state, "groupGone": group_gone,
    }
