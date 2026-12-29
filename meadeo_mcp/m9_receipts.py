"""Agent-private deduplication receipts for M9 process controls."""
from __future__ import annotations

import json
import os
import re

from . import m9_protocol
from .security import SafetyError
from .server.state import checked_file, exists, publish


PREFIX = "m9-receipt-"
RESERVE_PREFIX = "m9-reserve-"
MAX_RECORDS = 96
MAX_BYTES = 1536 * 1024

IDENTITY_KEYS = frozenset({
    "deviceId", "epoch", "supervisorId", "sessionId", "executionId",
    "lineageId", "callId", "revision",
})


class ReceiptConflict(SafetyError):
    """A control id occupies a slot for a different message or execution."""


def filename(control_id):
    if not m9_protocol.hex32(control_id):
        raise SafetyError("Invalid control identifier")
    return PREFIX + control_id + ".json"


def reserve_filename(control_id):
    if not m9_protocol.hex32(control_id):
        raise SafetyError("Invalid control identifier")
    return RESERVE_PREFIX + control_id + ".json"


def _load(fd, name):
    with os.fdopen(checked_file(fd, name, strict=True), "rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SafetyError("Control receipt exceeds size limit")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SafetyError("Invalid control receipt") from None


def _valid_identity(identity):
    return (isinstance(identity, dict) and set(identity) == IDENTITY_KEYS
            and m9_protocol.session_id(identity["deviceId"])
            and m9_protocol.integer(identity["epoch"])
            and m9_protocol.hex32(identity["supervisorId"])
            and m9_protocol.session_id(identity["sessionId"])
            and m9_protocol.hex64(identity["executionId"])
            and m9_protocol.hex32(identity["lineageId"])
            and m9_protocol.hex32(identity["callId"])
            and m9_protocol.integer(identity["revision"]))


def _validate_wire(wire, record, identity, kind):
    if not isinstance(wire, dict):
        raise SafetyError("Invalid control receipt wire")
    wire_kind = wire.get("type")
    allowed = ((m9_protocol.ACK_TYPE, m9_protocol.SNAPSHOT_TYPE, m9_protocol.RESULT_TYPE)
               if kind == "control" else (m9_protocol.REVISION_RESULT_TYPE,))
    if wire_kind not in allowed:
        raise SafetyError("Invalid control receipt frame")
    valid = ((wire_kind == m9_protocol.ACK_TYPE and m9_protocol.valid_ack(wire))
             or (wire_kind == m9_protocol.SNAPSHOT_TYPE and m9_protocol.valid_snapshot(wire))
             or (wire_kind == m9_protocol.RESULT_TYPE and m9_protocol.valid_result(wire))
             or (wire_kind == m9_protocol.REVISION_RESULT_TYPE and m9_protocol.valid_revision_result(wire)))
    if not valid:
        raise SafetyError("Invalid control receipt frame")
    if (wire.get("controlId") != record["controlId"]
            or wire.get("messageId") != record["messageId"]
            or wire.get("deviceId") != identity["deviceId"]
            or wire.get("epoch") != identity["epoch"]
            or wire.get("lineageId") != identity["lineageId"]
            or wire.get("callId") != identity["callId"]
            or wire.get("executionId") != identity["executionId"]
            or wire.get("sessionId") != identity["sessionId"]
            or wire.get("supervisorId") != identity["supervisorId"]):
        raise SafetyError("Control receipt frame binding mismatch")
    if kind == "control":
        if wire.get("revision") != identity["revision"]:
            raise SafetyError("Control receipt revision mismatch")
    else:
        if (wire.get("currentRevision") != identity["revision"]
                or wire.get("newRevision") != identity["revision"] + 1):
            raise SafetyError("Control receipt revision mismatch")


def validate(record):
    if not isinstance(record, dict):
        raise SafetyError("Invalid control receipt")
    if set(record) != {"schemaVersion", "controlId", "messageId", "kind", "identity", "wires"}:
        raise SafetyError("Invalid control receipt fields")
    if (record["schemaVersion"] != 1
            or not m9_protocol.hex32(record["controlId"])
            or not m9_protocol.hex32(record["messageId"])
            or record["kind"] not in ("control", "revision")
            or not isinstance(record["wires"], list)
            or not 1 <= len(record["wires"]) <= 24):
        raise SafetyError("Invalid control receipt content")
    identity = record["identity"]
    if not _valid_identity(identity):
        raise SafetyError("Invalid control receipt identity")
    terminal_type = (m9_protocol.RESULT_TYPE if record["kind"] == "control"
                     else m9_protocol.REVISION_RESULT_TYPE)
    if not any(isinstance(w, dict) and w.get("type") == terminal_type for w in record["wires"]):
        raise SafetyError("Control receipt is missing its final result")
    for wire in record["wires"]:
        _validate_wire(wire, record, identity, record["kind"])
    return record


def lookup(fd, control_id, *, message_id, identity):
    name = filename(control_id)
    if not exists(fd, name):
        name = reserve_filename(control_id)
        if not exists(fd, name):
            return None
    record = validate(_load(fd, name))
    if record["messageId"] != message_id or record["identity"] != identity:
        raise ReceiptConflict("Control receipt binding conflict")
    return record


def _used_slots(fd):
    ids = set()
    for name in os.listdir(fd):
        if name.startswith(PREFIX) and name.endswith(".json"):
            ids.add(name[len(PREFIX):-5])
        elif name.startswith(RESERVE_PREFIX) and name.endswith(".json"):
            ids.add(name[len(RESERVE_PREFIX):-5])
    return len(ids)


def reserve(fd, control_id, *, message_id, kind, identity, fallback_wires):
    """Atomically reserve a durable fallback receipt before issuing any OS signal.

    Replays of a reserved but unfinished control return the pre-committed safe
    unknown receipt instead of signalling the group again.
    """
    record = {"schemaVersion": 1, "controlId": control_id, "messageId": message_id,
              "kind": kind, "identity": identity, "wires": list(fallback_wires)}
    validate(record)
    if exists(fd, filename(control_id)):
        return False
    name = reserve_filename(control_id)
    if exists(fd, name):
        prior = validate(_load(fd, name))
        if (prior["messageId"] != message_id or prior["identity"] != identity
                or prior["kind"] != kind):
            raise ReceiptConflict("Control reservation binding conflict")
        return False
    if _used_slots(fd) >= MAX_RECORDS:
        raise SafetyError("Control receipt capacity reached")
    publish(fd, name, record, replace=False, strict=True)
    return True


def store(fd, record):
    validate(record)
    if not exists(fd, filename(record["controlId"])) and _used_slots(fd) >= MAX_RECORDS:
        raise SafetyError("Control receipt capacity reached")
    publish(fd, filename(record["controlId"]), record, replace=False, strict=True)
    return record
