"""M9 durable task control, revision lineage and immutable receipts.

The database is the sole source of truth for control ownership, task revision,
executor generations and confirmation. Agent traffic only supplies bounded
receipts that are matched against rows committed here before a send.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import secrets
import time
import uuid

from .. import m9_protocol
from .. import process_protocol
from ..security import SafetyError

SCHEMA_VERSION = 20

TABLES = (
    """CREATE TABLE m9_lineages (
        lineage_id TEXT PRIMARY KEY NOT NULL CHECK(length(lineage_id)=32),
        root_call_id TEXT NOT NULL UNIQUE REFERENCES calls(call_id),
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL CHECK(target_version>=1),
        adapter_id TEXT NOT NULL,
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL CHECK(length(business_tenant)>0),
        grant_id TEXT NOT NULL CHECK(length(grant_id)>0),
        device_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        workspace_revision INTEGER NOT NULL CHECK(workspace_revision>=1),
        current_revision INTEGER NOT NULL DEFAULT 1 CHECK(current_revision>=1),
        current_call_id TEXT NOT NULL REFERENCES calls(call_id),
        current_execution_id TEXT,
        state TEXT NOT NULL,
        control_sequence INTEGER NOT NULL DEFAULT 0 CHECK(control_sequence>=0),
        blocker TEXT,
        blocker_reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL)""",
    """CREATE TABLE m9_revisions (
        lineage_id TEXT NOT NULL REFERENCES m9_lineages(lineage_id),
        revision INTEGER NOT NULL CHECK(revision>=1),
        call_id TEXT NOT NULL UNIQUE REFERENCES calls(call_id),
        parent_call_id TEXT,
        state TEXT NOT NULL CHECK(state IN ('pending_start','pending_bind','active','failed')),
        request_digest TEXT NOT NULL,
        preserved_call_ids TEXT NOT NULL DEFAULT '[]',
        replaced_call_ids TEXT NOT NULL DEFAULT '[]',
        redo_scope TEXT NOT NULL DEFAULT '{}',
        created_by_subject TEXT NOT NULL,
        created_at TEXT NOT NULL,
        activated_at TEXT,
        error TEXT,
        PRIMARY KEY(lineage_id,revision))""",
    """CREATE TABLE m9_call_links (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        lineage_id TEXT NOT NULL REFERENCES m9_lineages(lineage_id),
        execution_id TEXT,
        revision INTEGER NOT NULL CHECK(revision>=1),
        relation TEXT NOT NULL CHECK(relation IN ('start','follow_up','correction_follow_up','correction_start')),
        state TEXT NOT NULL CHECK(state IN ('queued','pending_bind','active','superseded','preserved','failed')),
        superseded_by_control_id TEXT,
        created_at TEXT NOT NULL)""",
    """CREATE TABLE m9_executions (
        execution_id TEXT PRIMARY KEY NOT NULL CHECK(length(execution_id)=64),
        lineage_id TEXT NOT NULL REFERENCES m9_lineages(lineage_id),
        root_call_id TEXT NOT NULL REFERENCES calls(call_id),
        revision INTEGER NOT NULL CHECK(revision>=1),
        binding_id TEXT NOT NULL UNIQUE CHECK(length(binding_id)=32),
        session_id TEXT UNIQUE,
        supervisor_id TEXT NOT NULL CHECK(length(supervisor_id)=32),
        peer_epoch INTEGER NOT NULL CHECK(peer_epoch>=0),
        capability TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
        workspace_id TEXT NOT NULL,
        workspace_revision INTEGER NOT NULL CHECK(workspace_revision>=1),
        pid INTEGER,
        pgid INTEGER,
        uid INTEGER,
        started_at TEXT,
        state TEXT NOT NULL,
        blocker TEXT,
        blocker_reason TEXT,
        terminal_reason TEXT,
        group_gone INTEGER,
        exit_code INTEGER,
        signal INTEGER,
        last_control_sequence INTEGER NOT NULL DEFAULT 0 CHECK(last_control_sequence>=0),
        output_boundary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL)""",
    """CREATE TABLE m9_controls (
        control_id TEXT PRIMARY KEY NOT NULL CHECK(length(control_id)=32),
        lineage_id TEXT NOT NULL REFERENCES m9_lineages(lineage_id),
        execution_id TEXT NOT NULL REFERENCES m9_executions(execution_id),
        root_call_id TEXT NOT NULL REFERENCES calls(call_id),
        revision INTEGER NOT NULL CHECK(revision>=1),
        action TEXT NOT NULL CHECK(action IN ('pause','resume','cancel','correct')),
        expected_revision INTEGER NOT NULL CHECK(expected_revision>=1),
        control_sequence INTEGER NOT NULL CHECK(control_sequence>=1),
        previous_execution_state TEXT NOT NULL,
        previous_lineage_state TEXT NOT NULL,
        new_revision INTEGER,
        new_call_id TEXT,
        replace_call_ids TEXT NOT NULL DEFAULT '[]',
        preserved_call_ids TEXT NOT NULL DEFAULT '[]',
        redo_scope TEXT NOT NULL DEFAULT '{}',
        context_id TEXT NOT NULL,
        target_version INTEGER NOT NULL,
        adapter_id TEXT NOT NULL,
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL CHECK(length(business_tenant)>0),
        initiator_issuer TEXT NOT NULL,
        initiator_subject TEXT NOT NULL,
        initiator_tenant TEXT NOT NULL CHECK(length(initiator_tenant)>0),
        grant_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
        workspace_id TEXT NOT NULL,
        workspace_revision INTEGER NOT NULL CHECK(workspace_revision>=1),
        idempotency_key TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('requested','acked','confirmed','denied','unknown','unrecoverable')),
        capability TEXT,
        outcome TEXT,
        code TEXT,
        reason TEXT,
        unrecoverable_reason TEXT,
        group_state TEXT,
        group_gone INTEGER,
        signals TEXT NOT NULL DEFAULT '[]',
        exit_code INTEGER,
        signal INTEGER,
        output_boundary TEXT,
        snapshot_summary TEXT,
        peer_epoch INTEGER,
        message_id TEXT,
        requested_at TEXT NOT NULL,
        acked_at TEXT,
        agent_time TEXT,
        confirmed_at TEXT,
        updated_at TEXT NOT NULL)""",
    """CREATE TABLE m9_control_results (
        control_id TEXT PRIMARY KEY NOT NULL REFERENCES m9_controls(control_id),
        lineage_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        action TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK(outcome IN ('confirmed','denied','unknown')),
        code TEXT,
        reason TEXT,
        capability TEXT NOT NULL,
        group_state TEXT NOT NULL CHECK(group_state IN ('stopped','running','gone','unknown')),
        group_gone INTEGER NOT NULL CHECK(group_gone IN (0,1)),
        signals TEXT NOT NULL,
        exit_code INTEGER,
        signal INTEGER,
        output_boundary TEXT,
        unrecoverable_reason TEXT,
        agent_time TEXT NOT NULL,
        result_digest TEXT NOT NULL,
        recorded_at TEXT NOT NULL)""",
    """CREATE TABLE m9_output_snapshots (
        control_id TEXT NOT NULL REFERENCES m9_controls(control_id),
        stream TEXT NOT NULL CHECK(stream IN ('stdout','stderr')),
        snapshot_id TEXT NOT NULL,
        lineage_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        bytes BLOB NOT NULL,
        retained_bytes INTEGER NOT NULL CHECK(retained_bytes>=0),
        total_bytes INTEGER NOT NULL CHECK(total_bytes>=0),
        dropped_bytes INTEGER NOT NULL CHECK(dropped_bytes>=0),
        sha256 TEXT NOT NULL CHECK(length(sha256)=64),
        created_at TEXT NOT NULL,
        PRIMARY KEY(control_id,stream),
        CHECK(retained_bytes + dropped_bytes = total_bytes))""",
)

INDEXES = (
    "CREATE INDEX m9_lineages_context ON m9_lineages(context_id,current_revision)",
    "CREATE INDEX m9_lineages_state ON m9_lineages(state,updated_at)",
    "CREATE INDEX m9_revisions_call ON m9_revisions(call_id)",
    "CREATE INDEX m9_call_links_lineage ON m9_call_links(lineage_id,revision)",
    "CREATE INDEX m9_call_links_execution ON m9_call_links(execution_id,state)",
    "CREATE INDEX m9_executions_lineage ON m9_executions(lineage_id,created_at)",
    "CREATE INDEX m9_controls_lineage ON m9_controls(lineage_id,control_sequence)",
    "CREATE INDEX m9_controls_execution ON m9_controls(execution_id,state)",
    "CREATE UNIQUE INDEX m9_controls_idem ON m9_controls(lineage_id,initiator_issuer,initiator_subject,initiator_tenant,idempotency_key)",
    "CREATE INDEX m9_control_results_execution ON m9_control_results(execution_id,revision)",
)


def migrate_v20(db):
    for ddl in TABLES:
        db.execute(ddl)
    for ddl in INDEXES:
        db.execute(ddl)
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


def verify_schema(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        raise SafetyError("Incomplete or inconsistent M9 schema version")
    actual = {row[0]: row[1] for row in db.execute("SELECT name,sql FROM sqlite_schema WHERE type='table'")}
    for ddl in TABLES:
        name = ddl.split("(", 1)[0].split()[-1]
        if actual.get(name) != ddl:
            raise SafetyError("Incomplete or inconsistent M9 schema")
    indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL")}
    required = {ddl.split(" ON ")[0].split()[-1] for ddl in INDEXES}
    if not required <= indexes:
        raise SafetyError("Incomplete or inconsistent M9 indexes")


def utc():
    return datetime.now(timezone.utc).isoformat()


def new32():
    return secrets.token_hex(16)


def new64():
    return secrets.token_hex(32)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def digest(value):
    return hashlib.sha256(encode(value).encode("utf-8")).hexdigest()


def loads(value, default=None):
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _refusal(status, code, **details):
    from .oauth import Refusal
    return Refusal(status, code, code=code, details=details)


def _grant(actor):
    from . import m16
    return m16._grant_identity(actor)


def _tenant(actor):
    from .resources import canonical_tenant
    return canonical_tenant(actor)


def _event(db, cid, revision, kind, detail):
    from . import calls
    calls.event(db, cid, revision, kind, detail)


def _control_detail(control, *, event_kind=None, extra=None):
    detail = {
        "controlId": control["control_id"],
        "action": control["action"],
        "expectedRevision": control["expected_revision"],
        "taskRevision": control["revision"],
        "previousState": control["previous_execution_state"],
        "previousLineageState": control["previous_lineage_state"],
        "controlSequence": control["control_sequence"],
        "lineageId": control["lineage_id"],
        "executionId": control["execution_id"],
        "callId": control["root_call_id"],
        "newRevision": control["new_revision"],
        "newCallId": control["new_call_id"],
        "initiator": {
            "issuer": control["initiator_issuer"],
            "subject": control["initiator_subject"],
            "tenant": control["initiator_tenant"],
        },
        "businessPrincipal": {
            "issuer": control["business_issuer"],
            "subject": control["business_subject"],
            "tenant": control["business_tenant"],
        },
        "conversation": control["conversation"],
        "targetVersion": control["target_version"],
        "state": control["state"],
        "capability": control["capability"],
        "outcome": control["outcome"],
        "code": control["code"],
        "reason": control["reason"],
        "requestedAt": control["requested_at"],
        "ackedAt": control["acked_at"],
        "agentTime": control["agent_time"],
        "confirmedAt": control["confirmed_at"],
        "messageId": control["message_id"],
        "peerEpoch": control["peer_epoch"],
        "replacedCallIds": loads(control["replace_call_ids"], []),
        "preservedCallIds": loads(control["preserved_call_ids"], []),
        "redoScope": loads(control["redo_scope"], {}),
    }
    if extra:
        detail.update(extra)
    return detail


def event_detail(control, *, extra=None):
    """Public bounded detail included in durable call events."""
    detail = _control_detail(control, extra=extra)
    if control["signals"]:
        detail["signals"] = loads(control["signals"], [])
    for key in ("group_state", "group_gone", "exit_code", "signal", "unrecoverable_reason"):
        value = control[key]
        if value is not None:
            detail[key if key != "group_state" else "groupState"] = value
    if control["output_boundary"]:
        detail["outputBoundary"] = loads(control["output_boundary"], {})
    if control["snapshot_summary"]:
        detail["outputSnapshots"] = loads(control["snapshot_summary"], {})
    return detail


def input_digest(action, call_id, expected_revision, request):
    return digest({"v": 1, "action": action, "callId": call_id,
                   "expectedRevision": expected_revision, "request": request})


def _require_int(value, low, high, code):
    if type(value) is not int or not low <= value <= high:
        raise _refusal(400, code)
    return value


# ---------------------------------------------------------------------------
# Lineage creation and dispatch gating


def _lineage_row(db, lineage_id):
    return db.execute("SELECT * FROM m9_lineages WHERE lineage_id=?", (lineage_id,)).fetchone()


def link_for_call(db, call_id):
    return db.execute("SELECT * FROM m9_call_links WHERE call_id=?", (call_id,)).fetchone()


def execution_for_id(db, execution_id):
    return db.execute("SELECT * FROM m9_executions WHERE execution_id=?", (execution_id,)).fetchone()


def on_call_accepted(db, cid, tool, args, ctx, target, actor):
    """Attach process calls to an M9 lineage inside the call admission transaction."""
    workspace_id = target["workspace_id"] if not isinstance(target, dict) else target.get("workspace_id")
    if not workspace_id or not isinstance(ctx, dict) or not ctx.get("context_id"):
        return None
    now = utc()
    if tool == "start_process":
        if link_for_call(db, cid) is not None:
            return link_for_call(db, cid)
        from . import m16
        lineage_id = new32()
        target_row = target if isinstance(target, dict) else dict(target)
        grant_id = _grant(actor)
        if not grant_id:
            return None
        db.execute("""INSERT INTO m9_lineages(lineage_id,root_call_id,context_id,target_version,adapter_id,
            host_user,host_space,conversation,business_issuer,business_subject,business_tenant,grant_id,
            device_id,workspace_id,workspace_revision,current_revision,current_call_id,current_execution_id,
            state,control_sequence,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,NULL,'starting',0,?,?)""",
            (lineage_id, cid, ctx["context_id"], target_row["version"], ctx["adapter_id"], ctx["host_user"],
             ctx["host_space"], ctx["conversation"], actor.issuer, actor.subject, _tenant(actor), grant_id,
             target_row["device_id"], target_row["workspace_id"], target_row["workspace_revision"],
             cid, now, now))
        db.execute("""INSERT INTO m9_revisions(lineage_id,revision,call_id,parent_call_id,state,
            request_digest,preserved_call_ids,replaced_call_ids,redo_scope,created_by_subject,created_at,activated_at)
            VALUES(?,1,?,NULL,'active',?,'[]','[]','{}',?,?,?)""",
            (lineage_id, cid, m16.request_digest(tool, args), actor.subject, now, now))
        db.execute("""INSERT INTO m9_call_links(call_id,lineage_id,execution_id,revision,relation,state,created_at)
            VALUES(?,?,NULL,1,'start','queued',?)""", (cid, lineage_id, now))
        return link_for_call(db, cid)
    if tool in ("interact_with_process", "kill_process"):
        session_id = args.get("session_id") if isinstance(args, dict) else None
        if not isinstance(session_id, str):
            return None
        from . import m16
        execution = db.execute("""SELECT e.* FROM m9_executions e JOIN m9_lineages l USING(lineage_id)
            WHERE e.session_id=? AND l.context_id=? AND l.device_id=? AND l.workspace_id=?
              AND l.conversation=? AND l.target_version=? AND l.business_issuer=?
              AND l.business_subject=? AND l.business_tenant=? AND l.grant_id=?""",
            (session_id, ctx["context_id"], target["device_id"], target["workspace_id"],
             ctx["conversation"], target["version"], actor.issuer, actor.subject, _tenant(actor),
             _grant(actor))).fetchone()
        if execution is None:
            return None
        lineage = _lineage_row(db, execution["lineage_id"])
        if lineage is None:
            return None
        revision = lineage["current_revision"]
        db.execute("""INSERT OR IGNORE INTO m9_call_links(call_id,lineage_id,execution_id,revision,relation,state,created_at)
            VALUES(?,?,?,?,'follow_up','queued',?)""",
            (cid, execution["lineage_id"], execution["execution_id"], revision, now))
        return link_for_call(db, cid)
    return None


def claim_blocker(db, cid):
    """Return a stable blocker code for a queued M9-linked call, or None."""
    link = link_for_call(db, cid)
    if link is None:
        return None
    if link["state"] in ("superseded", "preserved"):
        return "call_superseded"
    if link["state"] == "failed":
        return "call_unavailable"
    if link["state"] == "pending_bind":
        return "call_revision_not_bound"
    lineage = _lineage_row(db, link["lineage_id"])
    if lineage is None:
        return "lineage_unavailable"
    if link["execution_id"]:
        execution = execution_for_id(db, link["execution_id"])
        if execution is None:
            return "execution_unavailable"
        if lineage["current_execution_id"] != execution["execution_id"]:
            return "execution_not_current"
        if link["revision"] != lineage["current_revision"]:
            return "call_revision_stale"
        if execution["state"] in ("pause-requested", "paused", "resume-requested", "cancel-requested"):
            return "execution_" + execution["state"].replace("-", "_")
        if execution["state"] in ("terminal", "unrecoverable", "unknown"):
            return "execution_" + execution["state"]
        if execution["state"] == "starting" and link["relation"] not in ("start", "correction_start"):
            return "execution_not_ready"
        return None
    if link["revision"] != lineage["current_revision"]:
        return "call_revision_stale"
    if lineage["state"] in ("pause-requested", "paused", "resume-requested", "cancel-requested"):
        return "execution_" + lineage["state"].replace("-", "_")
    if lineage["state"] in ("terminal", "unrecoverable", "unknown"):
        return "execution_" + lineage["state"]
    if link["relation"] == "correction_start" and lineage["state"] not in ("queued", "starting"):
        return "call_revision_not_bound"
    return None


def check_send_permit(db, cid, message_id, device_epoch):
    """Durable M9 gate called immediately before call_send_permits insertion."""
    from . import m16
    link = link_for_call(db, cid)
    if link is None:
        return
    if link["state"] == "pending_bind":
        raise m16.ContextError("call_revision_not_bound", 409)
    if link["state"] in ("superseded", "failed", "preserved"):
        raise m16.ContextError("call_superseded", 409)
    lineage = _lineage_row(db, link["lineage_id"])
    if lineage is None:
        raise m16.ContextError("lineage_unavailable", 409)
    if link["execution_id"]:
        execution = execution_for_id(db, link["execution_id"])
        if execution is None:
            raise m16.ContextError("execution_unavailable", 409)
        if lineage["current_execution_id"] != execution["execution_id"]:
            raise m16.ContextError("execution_not_current", 409)
        if link["revision"] != lineage["current_revision"]:
            raise m16.ContextError("call_revision_stale", 409)
        if execution["device_epoch"] != device_epoch:
            raise m16.ContextError("execution_epoch_stale", 409)
        if execution["state"] in ("pause-requested", "paused", "resume-requested", "cancel-requested"):
            raise m16.ContextError("execution_" + execution["state"].replace("-", "_"), 409)
        if execution["state"] == "terminal":
            raise m16.ContextError("execution_terminal", 409)
        if execution["state"] == "unrecoverable":
            raise m16.ContextError("execution_unrecoverable", 409)
        if execution["state"] == "unknown":
            raise m16.ContextError("execution_unknown", 409)
        if execution["state"] == "starting" and link["relation"] not in ("start", "correction_start"):
            raise m16.ContextError("execution_not_ready", 409)
    else:
        if link["revision"] != lineage["current_revision"]:
            raise m16.ContextError("call_revision_stale", 409)
        if lineage["state"] in ("pause-requested", "paused", "resume-requested", "cancel-requested"):
            raise m16.ContextError("execution_control_pending", 409)
        if lineage["state"] in ("terminal", "unrecoverable", "unknown"):
            raise m16.ContextError("execution_" + lineage["state"], 409)
        if link["relation"] not in ("start", "correction_start"):
            raise m16.ContextError("call_unavailable", 409)
        if lineage["state"] not in ("queued", "starting"):
            raise m16.ContextError("execution_not_ready", 409)
    db.execute("UPDATE m9_call_links SET state='active' WHERE call_id=? AND state='queued'", (cid,))


def abort_execution_if_unsent(db, cid):
    """Close an M9 execution generation when dispatch provably never got a permit."""
    link = link_for_call(db, cid)
    if link is None or link["relation"] not in ("start", "correction_start"):
        return
    if db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (cid,)).fetchone():
        return
    execution = db.execute("""SELECT * FROM m9_executions WHERE root_call_id=? AND state='starting'
        ORDER BY created_at DESC LIMIT 1""", (cid,)).fetchone()
    if execution is None:
        return
    now = utc()
    db.execute("""UPDATE m9_executions SET state='terminal',terminal_reason='dispatch_not_sent',
        blocker=NULL,blocker_reason=NULL,updated_at=? WHERE execution_id=?""", (now, execution["execution_id"]))
    db.execute("""UPDATE m9_lineages SET state='terminal',blocker=NULL,blocker_reason=NULL,updated_at=?
        WHERE lineage_id=? AND current_execution_id=?""", (now, link["lineage_id"], execution["execution_id"]))


def prepare_start_execution(db, cid, peer):
    """Create one M9 execution generation and return the agent start binding."""
    link = link_for_call(db, cid)
    if link is None or link["relation"] not in ("start", "correction_start"):
        return None
    lineage = _lineage_row(db, link["lineage_id"])
    if lineage is None:
        return None
    binding = peer.binding if hasattr(peer, "binding") else {}
    epoch = binding.get("epoch", peer.get("epoch") if hasattr(peer, "get") else None)
    if type(epoch) is not int or epoch < 1:
        return None
    supervisor = getattr(peer, "supervisor", None)
    if supervisor is None and hasattr(peer, "get"):
        supervisor = peer.get("supervisorId")
    if not m9_protocol.hex32(supervisor):
        supervisor = "0" * 32
    controls = getattr(peer, "controls", None) if hasattr(peer, "controls") else peer.get("controls")
    capability = m9_protocol.capability_label(controls) if controls else "unsupported"
    existing = db.execute("SELECT * FROM m9_executions WHERE root_call_id=? ORDER BY created_at DESC LIMIT 1",
                          (cid,)).fetchone()
    if existing is not None:
        if existing["state"] != "starting" or existing["lineage_id"] != lineage["lineage_id"]:
            return None
        if db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (cid,)).fetchone():
            return None
        if (existing["peer_epoch"] != epoch or existing["supervisor_id"] != supervisor
                or existing["capability"] != capability
                or existing["revision"] != lineage["current_revision"]):
            db.execute("""UPDATE m9_executions SET peer_epoch=?,device_epoch=?,supervisor_id=?,
                capability=?,revision=?,updated_at=? WHERE execution_id=?""",
                (epoch, epoch, supervisor, capability, lineage["current_revision"], utc(),
                 existing["execution_id"]))
        execution = execution_for_id(db, existing["execution_id"])
    else:
        execution_id, binding_id, now = new64(), new32(), utc()
        db.execute("""INSERT INTO m9_executions(execution_id,lineage_id,root_call_id,revision,binding_id,
            session_id,supervisor_id,peer_epoch,capability,device_id,device_epoch,workspace_id,workspace_revision,
            state,blocker,blocker_reason,last_control_sequence,created_at,updated_at)
            VALUES(?,?,?,?,?,NULL,?,?,?,?,?,?,?,'starting',NULL,NULL,0,?,?)""",
            (execution_id, lineage["lineage_id"], cid, lineage["current_revision"], binding_id,
             supervisor, epoch, capability, lineage["device_id"], epoch,
             lineage["workspace_id"], lineage["workspace_revision"], now, now))
        db.execute("""UPDATE m9_lineages SET current_execution_id=?,state='starting',blocker=NULL,
            blocker_reason=NULL,updated_at=? WHERE lineage_id=?""", (execution_id, now, lineage["lineage_id"]))
        execution = execution_for_id(db, execution_id)
    db.execute("UPDATE m9_call_links SET execution_id=? WHERE call_id=?", (execution["execution_id"], cid))
    if execution["capability"] == "unsupported":
        return None
    return {
        "schemaVersion": 1,
        "bindingId": execution["binding_id"],
        "callId": cid,
        "rootCallId": lineage["root_call_id"],
        "executionId": execution["execution_id"],
        "lineageId": lineage["lineage_id"],
        "revision": lineage["current_revision"],
        "supervisorId": execution["supervisor_id"],
        "contextId": lineage["context_id"],
        "targetVersion": lineage["target_version"],
        "conversation": lineage["conversation"],
        "businessIssuer": lineage["business_issuer"],
        "businessSubject": lineage["business_subject"],
        "businessTenant": lineage["business_tenant"],
        "deviceEpoch": execution["device_epoch"],
        "workspaceId": lineage["workspace_id"],
        "workspaceRevision": lineage["workspace_revision"],
    }


def close_unsent_terminal_controls(db, execution, reason=None):
    """Server closure only: an unsent cancel cannot act on a terminal generation."""
    now = utc()
    rows = db.execute("""SELECT * FROM m9_controls WHERE execution_id=?
        AND action='cancel' AND state='requested' AND message_id IS NULL""",
        (execution["execution_id"],)).fetchall()
    for row in rows:
        db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',
            code='execution_terminal',reason=?,confirmed_at=?,updated_at=?
            WHERE control_id=? AND state='requested' AND message_id IS NULL""",
            (reason or execution["terminal_reason"] or "execution_terminal", now, now, row["control_id"]))
        _event(db, row["root_call_id"], row["revision"], "control.cancel_denied",
               event_detail(control_by_id(db, row["control_id"]), extra={
                   "state": "denied", "applied": False, "receiptCode": "execution_terminal",
                   "confirmationSource": "server", "agentConfirmed": False, "notSent": True}))
    return len(rows)


def _mark_terminal(db, execution, *, reason, group_gone=True, exit_code=None, signal=None, state="terminal"):
    now = utc()
    close_unsent_terminal_controls(db, execution, reason)
    # A terminal generation can no longer confirm pause/resume or revision binds.
    # A dispatched cancel may still prove termination on its own result. An
    # unsent cancel (ordinary or waiting for a bind) has been closed above.
    pending = db.execute("""SELECT * FROM m9_controls WHERE execution_id=?
        AND state IN ('requested','acked','confirmed') ORDER BY control_sequence ASC""",
        (execution["execution_id"],)).fetchall()
    for control in pending:
        if control["state"] == "confirmed":
            if control["action"] != "correct" or control["new_revision"] is None:
                continue
            revision = revision_row(db, control["lineage_id"], control["new_revision"])
            if revision is None or revision["state"] != "pending_bind":
                continue
            db.execute("UPDATE m9_revisions SET state='failed',error=? WHERE lineage_id=? AND revision=?",
                       ("execution_terminal", control["lineage_id"], control["new_revision"]))
            db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (revision["call_id"],))
            _close_bind_waiters(db, control, revision, "execution_terminal",
                                reason or "execution_terminal", now)
            db.execute("""UPDATE m9_controls SET state='unknown',outcome='unknown',
                code='agent_execution_lost',reason=?,updated_at=? WHERE control_id=?""",
                (reason or "execution_terminal", now, control["control_id"]))
            row = control_by_id(db, control["control_id"])
            _event(db, control["root_call_id"], revision["revision"], "control.correct_unknown",
                   event_detail(row, extra={"state": "unknown", "receiptCode": "agent_execution_lost"}))
            continue
        if control["action"] == "cancel":
            continue
        if state == "unrecoverable":
            db.execute("""UPDATE m9_controls SET state='unrecoverable',outcome='denied',code='unrecoverable',
                reason=?,unrecoverable_reason=?,updated_at=? WHERE control_id=?""",
                (reason, reason or "execution_unrecoverable", now, control["control_id"]))
            event_name = "control." + control["action"] + "_unrecoverable"
            extra = {"state": "unrecoverable", "receiptCode": "unrecoverable"}
        else:
            db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',code='process_terminal',
                reason=?,updated_at=? WHERE control_id=?""", (reason, now, control["control_id"]))
            event_name = "control." + control["action"] + "_denied"
            extra = {"state": "denied", "receiptCode": "process_terminal"}
        row = control_by_id(db, control["control_id"])
        _event(db, control["root_call_id"], control["revision"], event_name,
               event_detail(row, extra=extra))
    db.execute("""UPDATE m9_executions SET state=?,terminal_reason=?,group_gone=?,exit_code=?,signal=?,
        blocker=?,blocker_reason=?,updated_at=? WHERE execution_id=?""",
        (state, reason, int(bool(group_gone)), exit_code, signal,
         None if state == "terminal" else reason, None if state == "terminal" else reason,
         now, execution["execution_id"]))
    lineage = _lineage_row(db, execution["lineage_id"])
    if lineage and lineage["current_execution_id"] == execution["execution_id"]:
        db.execute("""UPDATE m9_lineages SET state=?,blocker=?,blocker_reason=?,updated_at=? WHERE lineage_id=?""",
                   (state if state in ("terminal", "unrecoverable", "unknown") else "terminal",
                    None if state == "terminal" else reason, None if state == "terminal" else reason,
                    now, execution["lineage_id"]))
    db.execute("""UPDATE m9_call_links SET state='failed' WHERE execution_id=?
        AND state IN ('queued','pending_bind')""", (execution["execution_id"],))
    db.execute("""UPDATE m9_call_links SET state='preserved' WHERE execution_id=? AND call_id=?
        AND state='active'""", (execution["execution_id"], execution["root_call_id"]))


def observe_process_result(db, cid, tool, state, result, error=None):
    """Project a correlated start/kill result onto the M9 execution generation."""
    if not isinstance(result, dict):
        return
    now = utc()
    if tool == "start_process":
        link = link_for_call(db, cid)
        execution = (execution_for_id(db, link["execution_id"])
                     if link is not None and link["execution_id"] else
                     db.execute("""SELECT * FROM m9_executions WHERE root_call_id=?
                        ORDER BY created_at DESC LIMIT 1""", (cid,)).fetchone())
        if execution is None:
            return
        if "session_id" in result:
            db.execute("""UPDATE m9_executions SET session_id=?,pid=?,pgid=?,uid=?,started_at=?,updated_at=?
                WHERE execution_id=?""",
                (result.get("session_id"), result.get("pid"), result.get("pgid"), result.get("uid"),
                 result.get("started_at"), now, execution["execution_id"]))
        execution = execution_for_id(db, execution["execution_id"])
        if state == "failed" or error or result.get("code") in ("process_start_failed", "process_cleanup_unconfirmed") \
                or not result.get("session_id"):
            reason = error or result.get("code") or "process_start_failed"
            bad = reason in ("process_cleanup_unconfirmed", "process_start_failed")
            if link is not None:
                db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (cid,))
            _mark_terminal(db, execution, reason=reason, group_gone=bool(result.get("group_gone")),
                           exit_code=result.get("exit_code"), signal=result.get("signal"),
                           state="unrecoverable" if bad else "terminal")
            _deny_pending_start_resume(db, cid, reason, now)
            return
        pstate = result.get("process_state", "running")
        if pstate in ("exited", "failed", "timed_out", "cancelled") or result.get("group_gone"):
            if link is not None:
                db.execute("UPDATE m9_call_links SET state='preserved' WHERE call_id=?", (cid,))
            _mark_terminal(db, execution, reason=result.get("code") or pstate,
                           group_gone=bool(result.get("group_gone", False)),
                           exit_code=result.get("exit_code"), signal=result.get("signal"))
            _deny_pending_start_resume(db, cid, result.get("code") or pstate, now)
            return
        if link is not None and link["state"] == "queued":
            db.execute("UPDATE m9_call_links SET state='active' WHERE call_id=?", (cid,))
        if execution["state"] == "starting":
            db.execute("""UPDATE m9_executions SET state='running',blocker=NULL,blocker_reason=NULL,
                updated_at=? WHERE execution_id=? AND state='starting'""", (now, execution["execution_id"]))
            lineage = _lineage_row(db, execution["lineage_id"])
            if lineage and lineage["current_execution_id"] == execution["execution_id"] and lineage["state"] == "starting":
                db.execute("""UPDATE m9_lineages SET state='running',blocker=NULL,blocker_reason=NULL,
                    updated_at=? WHERE lineage_id=?""", (now, lineage["lineage_id"]))
        _confirm_pending_start_resume(db, execution_for_id(db, execution["execution_id"]), cid, result, now)
        return
    if tool in ("kill_process", "interact_with_process"):
        session_id = result.get("session_id")
        if not session_id:
            return
        execution = db.execute("""SELECT * FROM m9_executions WHERE session_id=?
            ORDER BY created_at DESC LIMIT 1""", (session_id,)).fetchone()
        if execution is None:
            return
        pstate = result.get("process_state")
        if result.get("code") == "process_cleanup_unconfirmed":
            _mark_terminal(db, execution, reason="process_cleanup_unconfirmed", group_gone=False,
                           state="unrecoverable")
            return
        if result.get("group_gone") is True and pstate in ("exited", "failed", "timed_out", "cancelled"):
            _mark_terminal(db, execution, reason=result.get("code") or pstate, group_gone=True,
                           exit_code=result.get("exit_code"), signal=result.get("signal"))
        elif tool == "interact_with_process":
            link = link_for_call(db, cid)
            if link is not None and state in ("succeeded", "failed"):
                db.execute("UPDATE m9_call_links SET state='preserved' WHERE call_id=?", (cid,))


def _confirm_pending_start_resume(db, execution, cid, result, now):
    control = db.execute("""SELECT * FROM m9_controls WHERE new_call_id=? AND action='resume'
        AND state IN ('requested','acked') ORDER BY control_sequence DESC LIMIT 1""", (cid,)).fetchone()
    if control is None or execution is None:
        return
    db.execute("""UPDATE m9_controls SET state='confirmed',outcome='confirmed',code=NULL,reason=NULL,
        capability=?,group_state='running',group_gone=0,confirmed_at=?,agent_time=?,updated_at=?
        WHERE control_id=? AND state IN ('requested','acked')""",
        (execution["capability"], now, result.get("agentTime") or now, now, control["control_id"]))
    if control["new_revision"] is not None:
        revision = revision_row(db, control["lineage_id"], control["new_revision"])
        if revision is not None and revision["state"] == "pending_bind":
            db.execute("""UPDATE m9_revisions SET state='active',activated_at=?
                WHERE lineage_id=? AND revision=?""",
                (now, control["lineage_id"], control["new_revision"]))
            lineage = _lineage_row(db, control["lineage_id"])
            if lineage is not None and lineage["blocker"] in (
                    "awaiting_resume", "revision_pending_start", "revision_pending_bind"):
                db.execute("""UPDATE m9_lineages SET blocker=NULL,blocker_reason=NULL,updated_at=?
                    WHERE lineage_id=?""", (now, lineage["lineage_id"]))
    row = control_by_id(db, control["control_id"])
    _event(db, control["root_call_id"], control["revision"], "control.resume_confirmed",
           event_detail(row, extra={"state": "running", "effect": "new_execution_started",
                                    "newExecutionId": execution["execution_id"],
                                    "newSessionId": execution["session_id"],
                                    "oldExecutionResumed": False}))


def _deny_pending_start_resume(db, cid, reason, now):
    control = db.execute("""SELECT * FROM m9_controls WHERE new_call_id=? AND action='resume'
        AND state IN ('requested','acked') ORDER BY control_sequence DESC LIMIT 1""", (cid,)).fetchone()
    if control is None:
        return
    code = reason if reason in m9_protocol.CODES else "agent_execution_lost"
    db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',code=?,reason=?,updated_at=?
        WHERE control_id=? AND state IN ('requested','acked')""",
        (code, reason, now, control["control_id"]))
    if control["new_revision"] is not None:
        db.execute("""UPDATE m9_revisions SET state='failed',error=?
            WHERE lineage_id=? AND revision=? AND state='pending_bind'""",
            (code, control["lineage_id"], control["new_revision"]))
        db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=? AND state='queued'",
                   (control["new_call_id"],))
        db.execute("""UPDATE m9_lineages SET blocker='revision_start_failed',blocker_reason=?,updated_at=?
            WHERE lineage_id=?""", (reason or code, now, control["lineage_id"]))
    row = control_by_id(db, control["control_id"])
    _event(db, control["root_call_id"], control["revision"], "control.resume_denied",
           event_detail(row, extra={"state": "denied", "receiptCode": code}))


def on_dispatch_uncertain(db, cid, code):
    """A start dispatch whose outcome is unconfirmed cannot be silently replayed."""
    link = link_for_call(db, cid)
    if link is None or link["relation"] not in ("start", "correction_start"):
        return
    execution = execution_for_id(db, link["execution_id"]) if link["execution_id"] else None
    if execution is None or execution["root_call_id"] != cid:
        return
    if execution["state"] != "starting":
        return
    now = utc()
    lineage = _lineage_row(db, execution["lineage_id"])
    _set_execution_unknown(db, execution, lineage, "unable_to_confirm", code or "dispatch_uncertain", now)


def observe_process_final(db, row, result, stamp):
    if not isinstance(result, dict) or not result.get("session_id"):
        return
    execution = db.execute("SELECT * FROM m9_executions WHERE session_id=?",
                           (result["session_id"],)).fetchone()
    if execution is None:
        return
    if execution["state"] in ("terminal", "unrecoverable"):
        if execution["state"] == "terminal":
            db.execute("""UPDATE m9_executions SET group_gone=?,exit_code=coalesce(?,exit_code),
                signal=coalesce(?,signal),updated_at=? WHERE execution_id=?""",
                (int(bool(result.get("group_gone"))), result.get("exit_code"), result.get("signal"),
                 utc(), execution["execution_id"]))
        return
    failed_cleanup = result.get("process_state") == "cleanup_unconfirmed"
    _mark_terminal(db, execution, reason=result.get("code") or result.get("process_state") or "process_final",
                   group_gone=bool(result.get("group_gone", False)),
                   exit_code=result.get("exit_code"), signal=result.get("signal"),
                   state="unrecoverable" if failed_cleanup else "terminal")
    link = link_for_call(db, row["call_id"])
    if link is not None and not failed_cleanup:
        db.execute("UPDATE m9_call_links SET state='preserved' WHERE call_id=?", (row["call_id"],))


# ---------------------------------------------------------------------------
# Read projection for AI Home


def _capabilities(label):
    supported = {
        "pause_resume_cancel": {"pause": True, "resume": True, "cancel": True},
        "pause_resume": {"pause": True, "resume": True, "cancel": False},
        "cancel_only": {"pause": False, "resume": False, "cancel": True},
    }.get(label)
    if supported is None:
        return {"label": "unsupported", "pause": False, "resume": False, "cancel": False, "scope": None}
    return {"label": label, **supported, "scope": m9_protocol.SCOPE}


def _control_view(row):
    return {
        "controlId": row["control_id"],
        "contextId": row["context_id"],
        "lineageId": row["lineage_id"],
        "executionId": row["execution_id"],
        "callId": row["root_call_id"],
        "action": row["action"],
        "expectedRevision": row["expected_revision"],
        "taskRevision": row["revision"],
        "controlSequence": row["control_sequence"],
        "state": row["state"],
        "outcome": row["outcome"],
        "code": row["code"],
        "reason": row["reason"],
        "capability": row["capability"],
        "groupState": row["group_state"],
        "groupGone": None if row["group_gone"] is None else bool(row["group_gone"]),
        "signals": loads(row["signals"], []),
        "exitCode": row["exit_code"],
        "signal": row["signal"],
        "unrecoverableReason": row["unrecoverable_reason"],
        "requestedAt": row["requested_at"],
        "ackedAt": row["acked_at"],
        "agentTime": row["agent_time"],
        "confirmedAt": row["confirmed_at"],
        "newRevision": row["new_revision"],
        "newCallId": row["new_call_id"],
        "replaceCallIds": loads(row["replace_call_ids"], []),
        "preservedCallIds": loads(row["preserved_call_ids"], []),
        "redoScope": loads(row["redo_scope"], {}),
        "outputBoundary": loads(row["output_boundary"]),
        "outputSnapshots": loads(row["snapshot_summary"]),
        "initiator": {
            "issuer": row["initiator_issuer"],
            "subject": row["initiator_subject"],
            "tenant": row["initiator_tenant"],
        },
        "businessPrincipal": {
            "issuer": row["business_issuer"],
            "subject": row["business_subject"],
            "tenant": row["business_tenant"],
        },
        "previousState": row["previous_execution_state"],
        "previousLineageState": row["previous_lineage_state"],
        "messageId": row["message_id"],
        "peerEpoch": row["peer_epoch"],
        "conversation": row["conversation"],
        "targetVersion": row["target_version"],
    }


def project_call(db, row, item):
    """Expose retained/redo boundaries, capabilities, blockers and notices."""
    link = link_for_call(db, row["call_id"])
    if link is None:
        return item
    lineage = _lineage_row(db, link["lineage_id"])
    if lineage is None:
        return item
    execution = execution_for_id(db, link["execution_id"]) if link["execution_id"] else None
    if execution is None and lineage["current_execution_id"]:
        execution = execution_for_id(db, lineage["current_execution_id"])
    if execution is None:
        execution = db.execute("""SELECT * FROM m9_executions WHERE lineage_id=?
            ORDER BY created_at DESC LIMIT 1""", (lineage["lineage_id"],)).fetchone()
    revisions = db.execute("""SELECT * FROM m9_revisions WHERE lineage_id=?
        ORDER BY revision ASC""", (lineage["lineage_id"],)).fetchall()
    latest = revisions[-1] if revisions else None
    controls = db.execute("""SELECT * FROM m9_controls WHERE lineage_id=?
        ORDER BY control_sequence DESC LIMIT 32""", (lineage["lineage_id"],)).fetchall()
    capability = execution["capability"] if execution else "unsupported"
    unrecoverable_reason = None
    for control in controls:
        if control["state"] == "unrecoverable":
            unrecoverable_reason = (control["unrecoverable_reason"] or control["code"]
                                    or "control_unrecoverable")
            break
    if unrecoverable_reason is None and execution is not None and execution["state"] == "unrecoverable":
        unrecoverable_reason = (execution["blocker_reason"] or execution["terminal_reason"]
                                or "execution_unrecoverable")
    if unrecoverable_reason is None and capability == "unsupported":
        unrecoverable_reason = "executor_capability_unsupported"
    group_state = None
    if execution:
        if execution["state"] == "terminal" and execution["group_gone"]:
            group_state = "gone"
        elif execution["state"] == "paused":
            group_state = "stopped"
        elif execution["state"] == "running":
            group_state = "running"
        else:
            group_state = "unknown"
    m9 = {
        "lineageId": lineage["lineage_id"],
        "rootCallId": lineage["root_call_id"],
        "currentCallId": lineage["current_call_id"],
        "currentRevision": lineage["current_revision"],
        "pendingRevision": next((rev["revision"] for rev in revisions
                                 if rev["state"] in ("pending_bind", "pending_start")), None),
        "callRevision": link["revision"],
        "relation": link["relation"],
        "linkState": link["state"],
        "supersededBy": link["superseded_by_control_id"],
        "state": execution["state"] if execution else lineage["state"],
        "lineageState": lineage["state"],
        "capability": capability,
        "capabilities": _capabilities(capability),
        "confirmationPoint": m9_protocol.NOTICE,
        "notice": m9_protocol.NOTICE,
        "blocker": (execution["blocker"] if execution and execution["blocker"] else lineage["blocker"]),
        "blockerReason": (execution["blocker_reason"] if execution and execution["blocker_reason"]
                          else lineage["blocker_reason"]),
        "unrecoverableReason": unrecoverable_reason,
        "preservedCallIds": loads(latest["preserved_call_ids"], []) if latest else [],
        "replacedCallIds": loads(latest["replaced_call_ids"], []) if latest else [],
        "redoScope": loads(latest["redo_scope"], {}) if latest else {},
        "revisions": [
            {"revision": rev["revision"], "callId": rev["call_id"], "state": rev["state"],
             "parentCallId": rev["parent_call_id"],
             "preservedCallIds": loads(rev["preserved_call_ids"], []),
             "replacedCallIds": loads(rev["replaced_call_ids"], []),
             "redoScope": loads(rev["redo_scope"], {}),
             "createdAt": rev["created_at"], "activatedAt": rev["activated_at"], "error": rev["error"]}
            for rev in revisions
        ],
        "controls": [_control_view(control) for control in controls],
    }
    if execution:
        m9["execution"] = {
            "executionId": execution["execution_id"],
            "lineageId": execution["lineage_id"],
            "rootCallId": execution["root_call_id"],
            "revision": execution["revision"],
            "sessionId": execution["session_id"],
            "supervisorId": execution["supervisor_id"],
            "capability": execution["capability"],
            "state": execution["state"],
            "groupState": group_state,
            "groupGone": None if execution["group_gone"] is None else bool(execution["group_gone"]),
            "exitCode": execution["exit_code"],
            "signal": execution["signal"],
            "terminalReason": execution["terminal_reason"],
            "deviceEpoch": execution["device_epoch"],
            "outputBoundary": loads(execution["output_boundary"]),
        }
    item["m9"] = m9
    return item


# ---------------------------------------------------------------------------
# Task control admission (pause, resume, cancel) and revision correction


EXEC_BLOCKING = ("pause-requested", "paused", "resume-requested", "cancel-requested")
EXEC_TERMINAL = ("terminal", "unrecoverable", "unknown")


def revision_row(db, lineage_id, revision):
    return db.execute("SELECT * FROM m9_revisions WHERE lineage_id=? AND revision=?",
                      (lineage_id, revision)).fetchone()


def pending_revision(db, lineage):
    return db.execute("""SELECT * FROM m9_revisions WHERE lineage_id=?
        AND state IN ('pending_start','pending_bind') ORDER BY revision ASC LIMIT 1""",
        (lineage["lineage_id"],)).fetchone()


def current_execution(db, lineage):
    if lineage["current_execution_id"]:
        return execution_for_id(db, lineage["current_execution_id"])
    return None


def control_request_digest(action, call_id, expected_revision, request):
    return digest({"v": 1, "action": action, "callId": call_id,
                   "expectedRevision": expected_revision, "request": request})


def _bound_principal(db, lineage):
    """Load the server-stored original business principal for one lineage."""
    from . import m16
    principal = m16.load_principal(db, lineage["root_call_id"])
    if principal is None:
        return None
    if (principal.issuer != lineage["business_issuer"]
            or principal.subject != lineage["business_subject"]
            or _tenant(principal) != lineage["business_tenant"]
            or _grant(principal) != lineage["grant_id"]):
        return None
    return principal


def _ctx_matches_lineage(ctx, lineage):
    if not isinstance(ctx, dict):
        return False
    for key in ("context_id", "adapter_id", "host_user", "host_space", "conversation"):
        if ctx.get(key) != lineage[key]:
            return False
    return ctx.get("target_version") == lineage["target_version"]


def _target_matches_lineage(ctx, lineage, target):
    if target is None:
        return False
    fields = (("version", "target_version"), ("device_id", "device_id"),
              ("workspace_id", "workspace_id"), ("workspace_revision", "workspace_revision"),
              ("business_issuer", "business_issuer"), ("business_subject", "business_subject"),
              ("business_tenant", "business_tenant"), ("grant_id", "grant_id"))
    for target_key, lineage_key in fields:
        if target[target_key] != lineage[lineage_key]:
            return False
    return target["version"] == ctx.get("target_version")


def _verify_bound_context(db, ctx):
    from . import m16
    row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                     (ctx.get("context_id"),)).fetchone()
    if row is None:
        raise _refusal(404, "call_not_found")
    try:
        m16.verify_bound_context(db, row)
    except m16.ContextError:
        raise _refusal(404, "call_not_found") from None
    if (row["adapter_id"] != ctx.get("adapter_id") or row["host_user"] != ctx.get("host_user")
            or row["host_space"] != ctx.get("host_space")
            or row["conversation_id"] != ctx.get("conversation")):
        raise _refusal(404, "call_not_found")
    return row


def _verify_target_access(db, service, principal, target, tool="start_process"):
    from . import m16
    if service is None:
        raise SafetyError("Control authorization requires the live service")
    try:
        m16.verify_tool_access(db, service, principal, target, tool)
    except (m16.ContextError, m16.DeviceError):
        raise _refusal(404, "call_not_found") from None


def preflight_control_binding(db, ctx, call_id):
    """Resolve the stored original principal before target lookup or OAuth status."""
    link = link_for_call(db, call_id)
    if link is None:
        raise _refusal(404, "call_not_found")
    lineage = _lineage_row(db, link["lineage_id"])
    if lineage is None or not _ctx_matches_lineage(ctx, lineage):
        raise _refusal(404, "call_not_found")
    _verify_bound_context(db, ctx)
    principal = _bound_principal(db, lineage)
    if principal is None:
        raise _refusal(404, "call_not_found")
    return {"link": link, "lineage": lineage, "principal": principal,
            "grant_id": lineage["grant_id"]}


def grant_verdict(service, grant_id):
    """Return True/False when the issuer answers; None when authority is unavailable."""
    if service is None or getattr(service, "oauth", None) is None:
        return True
    try:
        return service.oauth.grant_status(grant_id) is True
    except Exception:
        return None


def resolve_control_lineage(db, actor, ctx, target, call_id, service=None, *, tool="start_process"):
    """Bind a control or correction to the stored business principal and target.

    The management bearer authenticates the admin transport, but the authority
    is the server-stored original business principal. Workspace owner/manager
    roles, model-supplied identities and unrelated conversations never grant
    access. Binding mismatches are indistinguishable from an absent call.
    """
    pre = preflight_control_binding(db, ctx, call_id)
    lineage = pre["lineage"]
    if not _target_matches_lineage(ctx, lineage, target):
        raise _refusal(404, "call_not_found")
    _verify_target_access(db, service, pre["principal"], target, tool)
    return pre["link"], lineage, "business"


def authorize_control_send(db, service, control, execution, lineage, grant_verdict):
    """Recheck current authority inside the transaction immediately before send."""
    from . import m16
    if service is not None and getattr(service, "oauth", None) is not None and grant_verdict is not True:
        return "authorization_revoked", "oauth_grant_not_active"
    if execution is None or lineage is None:
        return "agent_execution_lost", "execution_missing"
    principal = _bound_principal(db, lineage)
    if principal is None:
        return "authorization_changed", "business_principal_changed"
    ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                         (lineage["context_id"],)).fetchone()
    if ctx_row is None:
        return "authorization_changed", "trusted_context_missing"
    try:
        m16.verify_bound_context(db, ctx_row)
    except m16.ContextError as exc:
        return "authorization_changed", exc.code or "trusted_context_changed"
    if (ctx_row["adapter_id"] != lineage["adapter_id"] or ctx_row["host_user"] != lineage["host_user"]
            or ctx_row["host_space"] != lineage["host_space"]
            or ctx_row["conversation_id"] != lineage["conversation"]):
        return "authorization_changed", "trusted_context_mismatch"
    target = m16.target_row(db, lineage["context_id"])
    lineage_ctx = {"context_id": lineage["context_id"], "adapter_id": lineage["adapter_id"],
                   "host_user": lineage["host_user"], "host_space": lineage["host_space"],
                   "conversation": lineage["conversation"], "target_version": lineage["target_version"]}
    if not _target_matches_lineage(lineage_ctx, lineage, target):
        return "authorization_changed", "control_binding_changed"
    if (control["device_id"] != lineage["device_id"]
            or control["workspace_id"] != lineage["workspace_id"]
            or control["workspace_revision"] != lineage["workspace_revision"]
            or control["device_epoch"] != execution["device_epoch"]):
        return "authorization_changed", "control_binding_changed"
    try:
        m16.verify_tool_access(db, service, principal, target, "start_process")
    except (m16.ContextError, m16.DeviceError) as exc:
        code = getattr(exc, "code", None) or str(exc) or "target_authorization_changed"
        return "authorization_changed", code
    return None


def deny_unsent_control(db, control_id, code, reason, *, claimed_message_id=None):
    """Close a frame known not sent; a claim alone is not transport admission.

    Only the owning sender, before its Peer.send admit callback, may supply its
    claimed message ID. Recovery must never infer non-delivery from that ID.
    """
    control = control_by_id(db, control_id)
    if control is None:
        return False
    if control["message_id"] != claimed_message_id or control["acked_at"] is not None:
        return False
    now = utc()
    if control["action"] in ("pause", "resume", "cancel"):
        updated = db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',code=?,reason=?,
            confirmed_at=?,updated_at=? WHERE control_id=? AND state='requested'
            AND message_id IS ? AND acked_at IS NULL""",
            (code, reason, now, now, control_id, claimed_message_id))
        if updated.rowcount != 1:
            return False
        execution = execution_for_id(db, control["execution_id"])
        lineage = _lineage_row(db, control["lineage_id"])
        previous = control["previous_execution_state"]
        if (execution is not None and lineage is not None and previous not in (
                "terminal", "unrecoverable", "unknown")
                and execution["state"] == control["action"] + "-requested"
                and lineage["current_execution_id"] == execution["execution_id"]
                and execution["last_control_sequence"] == control["control_sequence"]):
            db.execute("""UPDATE m9_executions SET state=?,blocker='authorization_changed',
                blocker_reason=?,updated_at=? WHERE execution_id=?""",
                (previous, reason, now, execution["execution_id"]))
            db.execute("""UPDATE m9_lineages SET state=?,blocker='authorization_changed',
                blocker_reason=?,updated_at=? WHERE lineage_id=?""",
                (previous, reason, now, lineage["lineage_id"]))
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"],
               "control." + control["action"] + "_denied",
               event_detail(row, extra={"state": "denied", "receiptCode": code,
                   "confirmationSource": "server", "agentConfirmed": False, "notSent": True}))
        return True
    if (control["action"] == "correct" and control["state"] == "confirmed"
            and control["new_revision"] is not None):
        revision = revision_row(db, control["lineage_id"], control["new_revision"])
        lineage = _lineage_row(db, control["lineage_id"])
        execution = execution_for_id(db, control["execution_id"])
        if revision is None or lineage is None or execution is None or revision["state"] != "pending_bind":
            return False
        updated = db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',code=?,reason=?,
            confirmed_at=?,updated_at=? WHERE control_id=? AND state='confirmed'
            AND message_id IS ? AND acked_at IS NULL""",
            (code, reason, now, now, control_id, claimed_message_id))
        if updated.rowcount != 1:
            return False
        _revert_unbound_revision(db, control, revision, lineage, execution, code, reason, now)
        db.execute("""UPDATE m9_lineages SET blocker='authorization_changed',blocker_reason=?,
            updated_at=? WHERE lineage_id=?""", (reason, now, lineage["lineage_id"]))
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"], "control.correct_denied",
               event_detail(row, extra={"state": "denied", "receiptCode": code,
                   "confirmationSource": "server", "agentConfirmed": False, "notSent": True}))
        return True
    return False


def _control_response(db, row):
    view = _control_view(row)
    execution = execution_for_id(db, row["execution_id"])
    lineage = _lineage_row(db, row["lineage_id"])
    view["executionState"] = execution["state"] if execution else None
    view["lineageState"] = lineage["state"] if lineage else None
    pending = pending_revision(db, lineage) if lineage else None
    view["currentRevision"] = lineage["current_revision"] if lineage else None
    view["pendingRevision"] = pending["revision"] if pending else None
    view["waitingForRevisionBind"] = (row["action"] == "cancel" and row["state"] == "requested"
                                      and row["reason"] == "awaiting_revision_bind")
    revision = (revision_row(db, row["lineage_id"], row["new_revision"])
                if row["new_revision"] is not None else None)
    view["revisionState"] = revision["state"] if revision is not None else None
    view["blocker"] = (execution["blocker"] if execution else None) or (lineage["blocker"] if lineage else None)
    view["blockerReason"] = ((execution["blocker_reason"] if execution else None)
                             or (lineage["blocker_reason"] if lineage else None))
    return view


def _insert_control(db, *, lineage, execution, action, expected_revision, request_digest, capability,
                    ctx, target, actor, idempotency_key, previous_execution_state, previous_lineage_state,
                    state="requested", new_revision=None, new_call_id=None, replace_call_ids=None,
                    preserved_call_ids=None, redo_scope=None, unrecoverable_reason=None, code=None,
                    control_id=None, revision=None):
    now = utc()
    control_id = control_id or new32()
    sequence = lineage["control_sequence"] + 1
    outcome = "denied" if state in ("denied", "unrecoverable") else None
    db.execute("""INSERT INTO m9_controls(control_id,lineage_id,execution_id,root_call_id,revision,action,
        expected_revision,control_sequence,previous_execution_state,previous_lineage_state,new_revision,
        new_call_id,replace_call_ids,preserved_call_ids,redo_scope,context_id,target_version,adapter_id,
        host_user,host_space,conversation,business_issuer,business_subject,business_tenant,
        initiator_issuer,initiator_subject,initiator_tenant,grant_id,
        device_id,device_epoch,workspace_id,workspace_revision,idempotency_key,request_digest,state,
        capability,outcome,code,unrecoverable_reason,requested_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (control_id, lineage["lineage_id"], execution["execution_id"], lineage["root_call_id"],
         lineage["current_revision"] if revision is None else revision,
         action, expected_revision, sequence, previous_execution_state,
         previous_lineage_state, new_revision, new_call_id, encode(replace_call_ids or []),
         encode(preserved_call_ids or []), encode(redo_scope or {}), ctx["context_id"], target["version"],
         ctx["adapter_id"], ctx["host_user"], ctx["host_space"], ctx["conversation"],
         lineage["business_issuer"], lineage["business_subject"], lineage["business_tenant"],
         actor.issuer, actor.subject, _tenant(actor), lineage["grant_id"],
         lineage["device_id"], execution["device_epoch"],
         lineage["workspace_id"], lineage["workspace_revision"], idempotency_key, request_digest, state,
         capability, outcome, code, unrecoverable_reason, now, now))
    db.execute("UPDATE m9_lineages SET control_sequence=?,updated_at=? WHERE lineage_id=?",
               (sequence, now, lineage["lineage_id"]))
    db.execute("UPDATE m9_executions SET last_control_sequence=?,updated_at=? WHERE execution_id=?",
               (sequence, now, execution["execution_id"]))
    if action in ("pause", "resume", "cancel"):
        stale = db.execute("""SELECT * FROM m9_controls WHERE execution_id=? AND control_id<>?
            AND state IN ('requested','acked') ORDER BY control_sequence ASC""",
            (execution["execution_id"], control_id)).fetchall()
        for old in stale:
            db.execute("""UPDATE m9_controls SET state='denied',outcome='denied',
                code='control_not_current',reason='superseded_by_control',updated_at=?
                WHERE control_id=? AND state IN ('requested','acked')""", (now, old["control_id"]))
            current = control_by_id(db, old["control_id"])
            _event(db, old["root_call_id"], old["revision"],
                   "control." + old["action"] + "_superseded",
                   event_detail(current, extra={"state": "denied", "supersededBy": control_id}))
    return db.execute("SELECT * FROM m9_controls WHERE control_id=?", (control_id,)).fetchone()


def _existing_control(db, lineage, actor, key):
    return db.execute("""SELECT * FROM m9_controls WHERE lineage_id=? AND business_issuer=?
        AND business_subject=? AND business_tenant=? AND idempotency_key=?""",
        (lineage["lineage_id"], lineage["business_issuer"], lineage["business_subject"],
         lineage["business_tenant"], key)).fetchone()


def _active_control(db, lineage, action, expected_revision):
    return db.execute("""SELECT * FROM m9_controls WHERE lineage_id=? AND action=? AND expected_revision=?
        AND state IN ('requested','acked') ORDER BY control_sequence DESC LIMIT 1""",
        (lineage["lineage_id"], action, expected_revision)).fetchone()


def _state_room(execution, lineage):
    state = execution["state"] if execution is not None else lineage["state"]
    if state == "terminal":
        return 409, "process_terminal"
    if state == "unrecoverable":
        return 409, "unrecoverable"
    if state == "unknown":
        return 409, "unable_to_confirm"
    return None, None


def _unsupported_control(db, *, lineage, execution, action, expected_revision, digest_value, ctx, target,
                         actor, key, capability):
    row = _insert_control(db, lineage=lineage, execution=execution, action=action,
                          expected_revision=expected_revision, request_digest=digest_value,
                          capability=capability, ctx=ctx, target=target, actor=actor, idempotency_key=key,
                          previous_execution_state=execution["state"],
                          previous_lineage_state=lineage["state"], state="unrecoverable",
                          unrecoverable_reason="executor_capability_unsupported",
                          code="control_unsupported")
    _event(db, lineage["root_call_id"], lineage["current_revision"], "control.unrecoverable",
           event_detail(row, extra={"state": "unrecoverable", "paused": False,
                                    "unrecoverableReason": "executor_capability_unsupported"}))
    return {"view": _control_response(db, row),
            "refusal": (409, "control_unsupported",
                        {"controlId": row["control_id"], "capability": capability, "state": "unrecoverable"})}


def _activate_pending_revision(db, lineage, revision, actor, ctx, target, expected_revision,
                               digest_value, key, previous):
    """Queue the corrected revision; only a real new executor start confirms resume."""
    now = utc()
    link = link_for_call(db, revision["call_id"])
    if link is None or revision["state"] != "pending_start" or link["relation"] != "correction_start":
        return {"refusal": (409, "not_paused", {"state": revision["state"]})}
    if revision["revision"] != expected_revision:
        return {"refusal": (409, "control_revision_stale",
                            {"currentRevision": lineage["current_revision"]})}
    if previous is None:
        return {"refusal": (409, "execution_unavailable", {})}
    previous_execution_state = previous["state"]
    previous_lineage_state = lineage["state"]
    db.execute("UPDATE m9_revisions SET state='pending_bind' WHERE lineage_id=? AND revision=?",
               (lineage["lineage_id"], revision["revision"]))
    db.execute("UPDATE m9_call_links SET state='queued' WHERE call_id=? AND state='pending_bind'",
               (revision["call_id"],))
    db.execute("""UPDATE m9_lineages SET state='queued',blocker=NULL,blocker_reason=NULL,updated_at=?
        WHERE lineage_id=?""", (now, lineage["lineage_id"]))
    current = _lineage_row(db, lineage["lineage_id"])
    row = _insert_control(db, lineage=current, execution=previous, action="resume",
                          expected_revision=expected_revision, request_digest=digest_value,
                          capability=previous["capability"], ctx=ctx, target=target, actor=actor,
                          idempotency_key=key, previous_execution_state=previous_execution_state,
                          previous_lineage_state=previous_lineage_state, state="requested",
                          new_revision=revision["revision"], new_call_id=revision["call_id"],
                          redo_scope={"mode": "new_execution", "newRevision": revision["revision"],
                                      "newCallId": revision["call_id"]})
    _event(db, lineage["root_call_id"], revision["revision"], "control.resume_requested",
           event_detail(row, extra={"state": "requested", "effect": "new_execution_required",
                                    "oldExecutionResumed": False}))
    return {"view": _control_response(db, row), "scheduled": True}


def request_control(db, actor, ctx, target, call_id, action, expected_revision, idempotency_key, request,
                    *, service=None, grant_verdict=None):
    """Admit a pause/resume/cancel control. Call inside a write transaction."""
    if action not in ("pause", "resume", "cancel"):
        raise _refusal(400, "invalid_control_action")
    expected_revision = _require_int(expected_revision, 1, 2**31 - 1, "invalid_expected_revision")
    if idempotency_key is not None and (not isinstance(idempotency_key, str)
                                        or not 1 <= len(idempotency_key) <= 128):
        raise _refusal(400, "invalid_idempotency_key")
    link, lineage, authority = resolve_control_lineage(db, actor, ctx, target, call_id, service)
    from . import maintenance
    if action == 'resume':
        maintenance.call_admit(db, lineage['root_call_id'])
    if service is not None and getattr(service, "oauth", None) is not None and grant_verdict is not True:
        raise _refusal(403, "authorization_revoked")
    request = request if isinstance(request, dict) else {}
    digest_value = control_request_digest(action, call_id, expected_revision, request)
    key = idempotency_key or ("auto." + secrets.token_hex(16))
    existing = _existing_control(db, lineage, actor, key)
    if existing is not None:
        if existing["request_digest"] != digest_value:
            return {"refusal": (409, "idempotency_conflict", {"controlId": existing["control_id"]})}
        return {"view": _control_response(db, existing), "replayed": True}
    duplicate = _active_control(db, lineage, action, expected_revision)
    if duplicate is not None:
        return {"refusal": (409, "control_duplicate",
                            {"controlId": duplicate["control_id"], "state": duplicate["state"]})}
    pending = pending_revision(db, lineage)
    if pending is not None and pending["state"] == "pending_bind":
        if action != "cancel" or expected_revision != pending["revision"]:
            return {"refusal": (409, "revision_pending_bind",
                                {"currentRevision": lineage["current_revision"],
                                 "pendingRevision": pending["revision"]})}
        execution = current_execution(db, lineage)
        if (execution is None or execution["revision"] != lineage["current_revision"]
                or execution["state"] not in ("running", "paused")):
            return {"refusal": (409, "dispatch_blocked", {})}
        if not _capabilities(execution["capability"]).get("cancel"):
            return {"refusal": (409, "control_unsupported", {})}
        row = _insert_control(db, lineage=lineage, execution=execution, action=action,
                              expected_revision=expected_revision, request_digest=digest_value,
                              capability=execution["capability"], ctx=ctx, target=target, actor=actor,
                              idempotency_key=key, revision=pending["revision"],
                              previous_execution_state=execution["state"],
                              previous_lineage_state=lineage["state"])
        db.execute("UPDATE m9_controls SET reason='awaiting_revision_bind' WHERE control_id=?",
                   (row["control_id"],))
        row = control_by_id(db, row["control_id"])
        _event(db, lineage["root_call_id"], expected_revision, "control.cancel_queued",
               event_detail(row, extra={"state": "requested", "applied": False,
                                       "currentRevision": lineage["current_revision"],
                                       "pendingRevision": pending["revision"]}))
        return {"view": _control_response(db, row)}
    if expected_revision != lineage["current_revision"]:
        return {"refusal": (409, "control_revision_stale",
                            {"currentRevision": lineage["current_revision"]})}
    execution = current_execution(db, lineage)
    if action != "cancel" and _active_control(db, lineage, "cancel", expected_revision) is not None:
        return {"refusal": (409, "control_cancelled", {})}
    if action == "resume" and execution is None:
        pending = db.execute("""SELECT * FROM m9_revisions WHERE lineage_id=? AND revision=?""",
                             (lineage["lineage_id"], expected_revision)).fetchone()
        if pending is not None and pending["state"] == "pending_start":
            previous = db.execute("""SELECT * FROM m9_executions WHERE lineage_id=?
                ORDER BY created_at DESC, rowid DESC LIMIT 1""", (lineage["lineage_id"],)).fetchone()
            if previous is None:
                return {"refusal": (409, "execution_unavailable", {})}
            return _activate_pending_revision(db, lineage, pending, actor, ctx, target,
                                              expected_revision, digest_value, key, previous)
    if execution is None:
        return {"refusal": (409, "execution_unavailable", {})}
    status, code = _state_room(execution, lineage)
    if status is not None:
        return {"refusal": (status, code, {"state": execution["state"]})}
    capability = execution["capability"]
    caps = _capabilities(capability)
    now = utc()
    state = execution["state"]
    if state == "cancel-requested" and action != "cancel":
        return {"refusal": (409, "control_cancelled", {"state": state})}
    if action == "pause":
        if execution["revision"] != expected_revision:
            return {"refusal": (409, "control_revision_stale",
                                {"currentRevision": lineage["current_revision"]})}
        if state == "paused":
            return {"refusal": (409, "already_paused", {"state": state})}
        if state in ("pause-requested", "resume-requested"):
            return {"refusal": (409, "control_pending", {"state": state})}
        if state != "running":
            return {"refusal": (409, "dispatch_blocked", {"state": state})}
        if not caps.get("pause"):
            return _unsupported_control(db, lineage=lineage, execution=execution, action=action,
                                        expected_revision=expected_revision, digest_value=digest_value,
                                        ctx=ctx, target=target, actor=actor, key=key, capability=capability)
        row = _insert_control(db, lineage=lineage, execution=execution, action=action,
                              expected_revision=expected_revision, request_digest=digest_value,
                              capability=capability, ctx=ctx, target=target, actor=actor, idempotency_key=key,
                              previous_execution_state=execution["state"],
                              previous_lineage_state=lineage["state"])
        db.execute("""UPDATE m9_executions SET state='pause-requested',blocker='pause_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE execution_id=?""",
            (now, execution["execution_id"]))
        db.execute("""UPDATE m9_lineages SET state='pause-requested',blocker='pause_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE lineage_id=?""",
            (now, lineage["lineage_id"]))
        _event(db, lineage["root_call_id"], lineage["current_revision"], "control.pause_requested",
               event_detail(row, extra={"state": "pause-requested"}))
        return {"view": _control_response(db, row)}
    if action == "resume":
        pending = pending_revision(db, lineage)
        if pending is not None:
            code = ("revision_pending_bind" if pending["state"] == "pending_bind"
                    else "revision_pending_start")
            return {"refusal": (409, code, {"pendingRevision": pending["revision"]})}
        if state != "paused":
            return {"refusal": (409, "not_paused", {"state": state})}
        if execution["revision"] != expected_revision:
            pending_bind = revision_row(db, lineage["lineage_id"], expected_revision)
            if pending_bind is not None and pending_bind["state"] == "pending_bind":
                return {"refusal": (409, "revision_pending_bind",
                                    {"currentRevision": lineage["current_revision"]})}
            return {"refusal": (409, "control_revision_stale",
                                {"currentRevision": lineage["current_revision"]})}
        if not caps.get("resume"):
            return _unsupported_control(db, lineage=lineage, execution=execution, action=action,
                                        expected_revision=expected_revision, digest_value=digest_value,
                                        ctx=ctx, target=target, actor=actor, key=key, capability=capability)
        row = _insert_control(db, lineage=lineage, execution=execution, action=action,
                              expected_revision=expected_revision, request_digest=digest_value,
                              capability=capability, ctx=ctx, target=target, actor=actor, idempotency_key=key,
                              previous_execution_state=execution["state"],
                              previous_lineage_state=lineage["state"])
        db.execute("""UPDATE m9_executions SET state='resume-requested',blocker='resume_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE execution_id=?""",
            (now, execution["execution_id"]))
        db.execute("""UPDATE m9_lineages SET state='resume-requested',blocker='resume_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE lineage_id=?""",
            (now, lineage["lineage_id"]))
        _event(db, lineage["root_call_id"], lineage["current_revision"], "control.resume_requested",
               event_detail(row, extra={"state": "resume-requested"}))
        return {"view": _control_response(db, row)}
    if state == "cancel-requested":
        return {"refusal": (409, "control_duplicate", {"state": state})}
    if state not in ("running", "paused", "pause-requested", "resume-requested"):
        return {"refusal": (409, "dispatch_blocked", {"state": state})}
    if not caps.get("cancel"):
        return _unsupported_control(db, lineage=lineage, execution=execution, action=action,
                                    expected_revision=expected_revision, digest_value=digest_value,
                                    ctx=ctx, target=target, actor=actor, key=key, capability=capability)
    row = _insert_control(db, lineage=lineage, execution=execution, action=action,
                          expected_revision=expected_revision, request_digest=digest_value,
                          capability=capability, ctx=ctx, target=target, actor=actor, idempotency_key=key,
                          previous_execution_state=execution["state"],
                          previous_lineage_state=lineage["state"])
    db.execute("""UPDATE m9_executions SET state='cancel-requested',blocker='cancel_requested',
        blocker_reason='awaiting_agent_ack',updated_at=? WHERE execution_id=?""",
        (now, execution["execution_id"]))
    db.execute("""UPDATE m9_lineages SET state='cancel-requested',blocker='cancel_requested',
        blocker_reason='awaiting_agent_ack',updated_at=? WHERE lineage_id=?""",
        (now, lineage["lineage_id"]))
    _event(db, lineage["root_call_id"], lineage["current_revision"], "control.cancel_requested",
           event_detail(row, extra={"state": "cancel-requested"}))
    return {"view": _control_response(db, row)}


def _accept_correction_call(db, service, actor, ctx, target, tool, args, new_call_id, *,
                            lineage_id, revision, relation, link_state, execution_id):
    from . import calls, m16
    from .resources import ResourceRef, Scope
    rid = uuid.uuid4().hex
    rpc_id = {"method": "tools/call", "name": tool}
    ref = ResourceRef(service.instance, actor.issuer, actor.subject, Scope.WORKSPACE,
                      target["device_id"], target["workspace_id"], "exec", target["workspace_revision"],
                      context_id=ctx["context_id"], target_version=target["version"])
    calls.accept(db, service, ref, actor, rid, rpc_id, args, tool, call_id=new_call_id)
    db.execute("""INSERT INTO m9_call_links(call_id,lineage_id,execution_id,revision,relation,state,created_at)
        VALUES(?,?,?,?,?,?,?)""",
        (new_call_id, lineage_id, execution_id, revision, relation, link_state, utc()))
    shared = json.loads(target["shared_paths"] or "[]")
    mode, shared_target = m16.execution_mode(tool, args, shared)
    permission_class = m16.classify(tool)
    request_digest = m16.request_digest(tool, args)
    m16.record_call(db, new_call_id, ctx, target, actor, tool, request_digest, permission_class,
                    idempotency_key=None, shared_target=shared_target, arguments=args, track_m9=False)
    m16.record_principal(db, new_call_id, actor)
    m16.remember_arguments(db, new_call_id, args)
    m16.enqueue(db, new_call_id, ctx, target, permission_class, actor=actor)
    m16.side_effect_intent(db, new_call_id, tool, args, target_version=target["version"],
                           target_path=shared_target)


def _validate_correction_request(request, target):
    if (not isinstance(request, dict) or set(request) != {"tool", "arguments"}
            or request.get("tool") not in ("start_process", "interact_with_process")
            or not isinstance(request.get("arguments"), dict)):
        raise _refusal(400, "invalid_correction_request")
    tool = request["tool"]
    raw = request["arguments"]
    args = {k: v for k, v in raw.items() if k != "async"}
    if "deviceId" in args and args["deviceId"] != target["device_id"]:
        raise _refusal(400, "invalid_correction_request")
    if "workspaceId" in args and args["workspaceId"] != target["workspace_id"]:
        raise _refusal(400, "invalid_correction_request")
    args["deviceId"] = target["device_id"]
    args["workspaceId"] = target["workspace_id"]
    payload = {k: v for k, v in args.items() if k not in ("deviceId", "workspaceId")}
    if not process_protocol.valid_args(tool, payload):
        raise _refusal(400, "invalid_correction_request")
    return tool, args


def correct_call(db, service, actor, ctx, target, call_id, expected_revision, idempotency_key, request,
                 *, grant_verdict=None):
    """Create a new revision by replacing unsent follow-ups or after proven termination."""
    from . import m16
    expected_revision = _require_int(expected_revision, 1, 2**31 - 1, "invalid_expected_revision")
    if idempotency_key is not None and (not isinstance(idempotency_key, str)
                                        or not 1 <= len(idempotency_key) <= 128):
        raise _refusal(400, "invalid_idempotency_key")
    link, lineage, authority = resolve_control_lineage(db, actor, ctx, target, call_id, service)
    from . import maintenance
    maintenance.call_admit(db, lineage['root_call_id'])
    if service is not None and getattr(service, "oauth", None) is not None and grant_verdict is not True:
        raise _refusal(403, "authorization_revoked")
    digest_value = control_request_digest("correct", call_id, expected_revision, request)
    key = idempotency_key or ("auto." + secrets.token_hex(16))
    existing = _existing_control(db, lineage, actor, key)
    if existing is not None:
        if existing["request_digest"] != digest_value:
            return {"refusal": (409, "idempotency_conflict", {"controlId": existing["control_id"]})}
        return {"view": _control_response(db, existing), "replayed": True}
    if expected_revision != lineage["current_revision"]:
        return {"refusal": (409, "control_revision_stale",
                            {"currentRevision": lineage["current_revision"]})}
    pending = pending_revision(db, lineage)
    if pending is not None:
        return {"refusal": (409, "revision_pending_start",
                            {"pendingRevision": pending["revision"]})}
    execution = current_execution(db, lineage)
    if execution is None:
        return {"refusal": (409, "execution_unavailable", {"state": lineage["state"]})}
    state = execution["state"]
    if state in ("unknown", "unrecoverable"):
        return {"refusal": (409, "execution_" + state, {"state": state})}
    if state in ("cancel-requested", "pause-requested", "resume-requested"):
        return {"refusal": (409, "control_in_flight", {"state": state})}
    if state == "starting":
        return {"refusal": (409, "execution_not_ready", {"state": state})}
    tool, args = _validate_correction_request(request, target)
    in_flight = db.execute("""SELECT l.call_id,d.state FROM m9_call_links l
        JOIN call_details d USING(call_id)
        WHERE l.lineage_id=? AND d.state IN ('dispatching','dispatched','acknowledged','reconciling')
        ORDER BY l.created_at ASC LIMIT 1""", (lineage["lineage_id"],)).fetchone()
    if in_flight is not None:
        return {"refusal": (409, "unconfirmed_write",
                            {"callId": in_flight["call_id"], "state": in_flight["state"]})}
    if state == "terminal" and not execution["group_gone"]:
        return {"refusal": (409, "process_cleanup_unconfirmed",
                            {"state": state, "groupGone": bool(execution["group_gone"])})}
    terminal_gone = state == "terminal" and bool(execution["group_gone"])
    unsent = db.execute("""SELECT l.call_id FROM m9_call_links l
        JOIN call_queue q USING(call_id)
        WHERE l.lineage_id=? AND l.revision=? AND l.relation IN ('follow_up','correction_follow_up')
          AND l.state='queued' AND q.state='queued'
          AND NOT EXISTS (SELECT 1 FROM call_send_permits p WHERE p.call_id=l.call_id)
        ORDER BY l.created_at ASC""", (lineage["lineage_id"], lineage["current_revision"])).fetchall()
    unsent_ids = [row["call_id"] for row in unsent]
    if terminal_gone:
        if tool != "start_process":
            return {"refusal": (409, "correction_requires_new_start", {"state": state})}
        mode = "new_execution"
    else:
        if state not in ("running", "paused"):
            return {"refusal": (409, "correction_blocked", {"state": state})}
        if tool != "interact_with_process":
            return {"refusal": (409, "correction_requires_termination", {"state": state})}
        if execution["session_id"] != args.get("session_id"):
            return {"refusal": (409, "correction_session_mismatch", {})}
        if not unsent_ids:
            return {"refusal": (409, "correction_requires_unsent_tail",
                                {"state": state, "currentRevision": lineage["current_revision"]})}
        mode = "replace_unsent_tail"
    business_actor = _bound_principal(db, lineage)
    if business_actor is None:
        raise _refusal(404, "call_not_found")
    _verify_target_access(db, service, business_actor, target, tool)
    control_id = new32()
    # Failed revisions remain immutable history; the active pointer may lag
    # behind them. Allocate inside the caller's write transaction, never reuse
    # a historical number after a failed bind.
    new_revision = db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM m9_revisions WHERE lineage_id=?",
                              (lineage["lineage_id"],)).fetchone()[0]
    if new_revision > 2**31 - 1:
        return {"refusal": (409, "revision_exhausted", {})}
    new_call_id = uuid.uuid4().hex
    now = utc()
    replaced = []
    for old_call in unsent_ids:
        if not m16.fail_unsent(db, old_call, "call_superseded", queue_state="cancelled"):
            raise SafetyError("Unsent correction target changed inside transaction")
        replaced.append(old_call)
        db.execute("""UPDATE m9_call_links SET state='superseded',superseded_by_control_id=?
            WHERE call_id=?""", (control_id, old_call))
    previous_revision = revision_row(db, lineage["lineage_id"], lineage["current_revision"])
    preserved = loads(previous_revision["preserved_call_ids"], []) if previous_revision else []
    completed = [r[0] for r in db.execute("""SELECT l.call_id FROM m9_call_links l
        JOIN call_details d USING(call_id) WHERE l.lineage_id=? AND d.state='succeeded'
        ORDER BY l.created_at ASC""", (lineage["lineage_id"],)).fetchall()]
    for cid_value in [lineage["root_call_id"], *completed]:
        if cid_value not in preserved:
            preserved.append(cid_value)
    for cid_value in replaced:
        if cid_value in preserved:
            preserved.remove(cid_value)
    if lineage["root_call_id"] not in preserved:
        preserved.insert(0, lineage["root_call_id"])
    pending_start = mode == "new_execution"
    revision_state = "pending_start" if pending_start else "pending_bind"
    link_state = "pending_bind"
    relation = "correction_follow_up" if tool == "interact_with_process" else "correction_start"
    execution_id = None if pending_start else execution["execution_id"]
    redo_scope = {
        "mode": mode,
        "preservedRevision": lineage["current_revision"],
        "preservedCallId": lineage["current_call_id"],
        "newRevision": new_revision,
        "newCallId": new_call_id,
        "preservedCallIds": preserved,
        "replacedCallIds": replaced,
        "replacesUnsentCalls": replaced,
        "requiresResume": pending_start,
        "previousExecutionId": execution["execution_id"],
        "oldProcessResumed": False,
        "requestDigest": digest(request),
    }
    _accept_correction_call(db, service, business_actor, ctx, target, tool, args, new_call_id,
                            lineage_id=lineage["lineage_id"], revision=new_revision, relation=relation,
                            link_state=link_state, execution_id=execution_id)
    db.execute("""INSERT INTO m9_revisions(lineage_id,revision,call_id,parent_call_id,state,request_digest,
        preserved_call_ids,replaced_call_ids,redo_scope,created_by_subject,created_at,activated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (lineage["lineage_id"], new_revision, new_call_id, lineage["current_call_id"], revision_state,
         digest(request), encode(preserved), encode(replaced), encode(redo_scope),
         business_actor.subject, now, None))
    control = _insert_control(db, lineage=lineage, execution=execution, action="correct",
                              expected_revision=expected_revision, request_digest=digest_value,
                              capability=execution["capability"], ctx=ctx, target=target, actor=actor,
                              idempotency_key=key, previous_execution_state=state,
                              previous_lineage_state=lineage["state"], state="confirmed",
                              new_revision=new_revision, new_call_id=new_call_id,
                              replace_call_ids=replaced, preserved_call_ids=preserved, redo_scope=redo_scope,
                              control_id=control_id)
    db.execute("""UPDATE m9_controls SET outcome='confirmed',confirmed_at=?,updated_at=?
        WHERE control_id=?""", (now, now, control_id))
    if pending_start:
        db.execute("""UPDATE m9_lineages SET current_revision=?,current_call_id=?,current_execution_id=NULL,
            state='revision_pending_start',blocker='awaiting_resume',
            blocker_reason='new_revision_pending_start',updated_at=? WHERE lineage_id=?""",
            (new_revision, new_call_id, now, lineage["lineage_id"]))
    else:
        db.execute("""UPDATE m9_lineages SET
            blocker='revision_pending_bind',blocker_reason='awaiting_agent_bind',updated_at=?
            WHERE lineage_id=?""",
            (now, lineage["lineage_id"]))
    control = control_by_id(db, control_id)
    _event(db, lineage["root_call_id"], new_revision, "control.corrected",
           event_detail(control, extra={"state": revision_state}))
    return {"view": _control_response(db, control)}


def control_by_id(db, control_id):
    return db.execute("SELECT * FROM m9_controls WHERE control_id=?", (control_id,)).fetchone()


def frame_matches_control(control, execution, frame):
    return (control["message_id"] is not None
            and frame.get("messageId") == control["message_id"]
            and frame.get("controlId") == control["control_id"]
            and frame.get("lineageId") == control["lineage_id"]
            and frame.get("callId") == control["root_call_id"]
            and (frame.get("action") in (None, control["action"]))
            and frame.get("executionId") == execution["execution_id"]
            and frame.get("sessionId") == execution["session_id"]
            and frame.get("supervisorId") == execution["supervisor_id"]
            and frame.get("revision") == control["revision"]
            and frame.get("deviceId") == execution["device_id"]
            and frame.get("epoch") == execution["device_epoch"])


def snapshot_matches_control(service, frame):
    """Bind each snapshot chunk to the durable control and original execution."""
    with service.session() as (db, _):
        control = control_by_id(db, frame["controlId"])
        if control is None or control["message_id"] is None:
            return False
        if control["state"] not in ("requested", "acked"):
            return False
        execution = execution_for_id(db, control["execution_id"])
        if execution is None:
            return False
        return (frame.get("messageId") == control["message_id"]
                and frame.get("lineageId") == control["lineage_id"]
                and frame.get("callId") == control["root_call_id"]
                and frame.get("revision") == control["revision"]
                and frame.get("executionId") == execution["execution_id"]
                and frame.get("sessionId") == execution["session_id"]
                and frame.get("supervisorId") == execution["supervisor_id"]
                and frame.get("deviceId") == execution["device_id"]
                and frame.get("epoch") == execution["device_epoch"])


def fold_snapshot(bundle_map, frame):
    import base64
    stream = frame["stream"]
    raw = base64.b64decode(frame["data"], validate=True)
    bundle = bundle_map.get(stream)
    if bundle is None:
        bundle = bundle_map[stream] = {
            "snapshotId": frame["snapshotId"], "chunks": {},
            "chunkCount": frame["chunkCount"], "retainedBytes": frame["retainedBytes"],
            "totalBytes": frame["totalBytes"], "droppedBytes": frame["droppedBytes"],
            "sha256": frame["sha256"]}
    if (bundle["snapshotId"] != frame["snapshotId"] or bundle["chunkCount"] != frame["chunkCount"]
            or bundle["retainedBytes"] != frame["retainedBytes"]
            or bundle["totalBytes"] != frame["totalBytes"]
            or bundle["droppedBytes"] != frame["droppedBytes"]
            or bundle["sha256"] != frame["sha256"]):
        return False
    if frame["chunkIndex"] >= bundle["chunkCount"]:
        return False
    bundle["chunks"][frame["chunkIndex"]] = raw
    return True


def _store_snapshots(db, control, frame, snapshots):
    boundary = frame.get("outputBoundary")
    result = {"complete": False}
    if not snapshots or boundary is None:
        return result
    complete = True
    for stream in ("stdout", "stderr"):
        bundle = snapshots.get(stream)
        if not bundle or set(bundle["chunks"]) != set(range(bundle["chunkCount"])):
            complete = False
            result[stream] = {"stored": False}
            continue
        raw = b"".join(bundle["chunks"][index] for index in range(bundle["chunkCount"]))
        retained = boundary[f"{stream}RetainedBytes"]
        total = boundary[f"{stream}TotalBytes"]
        digest_hex = boundary[f"{stream}RetainedSha256"]
        if (len(raw) != retained or hashlib.sha256(raw).hexdigest() != digest_hex
                or bundle["retainedBytes"] != retained or bundle["totalBytes"] != total):
            complete = False
            result[stream] = {"stored": False}
            continue
        db.execute("""INSERT INTO m9_output_snapshots(control_id,stream,snapshot_id,lineage_id,execution_id,
            revision,bytes,retained_bytes,total_bytes,dropped_bytes,sha256,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(control_id,stream) DO NOTHING""",
            (control["control_id"], stream, bundle["snapshotId"], control["lineage_id"],
             control["execution_id"], control["revision"], raw, retained, total, total - retained,
             digest_hex, utc()))
        result[stream] = {"stored": True, "retainedBytes": retained, "totalBytes": total,
                          "droppedBytes": total - retained, "sha256": digest_hex}
    result["complete"] = complete
    return result


def apply_ack(service, control_id, frame):
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or frame.get("type") != m9_protocol.ACK_TYPE:
            return False
        execution = execution_for_id(db, control["execution_id"])
        if execution is None or not frame_matches_control(control, execution, frame):
            return False
        if control["message_id"] is None:
            return False
        lineage = _lineage_row(db, control["lineage_id"])
        current = (lineage is not None and lineage["current_execution_id"] == execution["execution_id"]
                   and lineage["control_sequence"] == control["control_sequence"]
                   and execution["last_control_sequence"] == control["control_sequence"]
                   and execution["revision"] == control["revision"])
        closed = control["state"] in ("confirmed", "denied", "unrecoverable")
        late = closed or (not current) or execution["state"] in ("terminal", "unrecoverable", "unknown")
        if late or control["state"] == "unknown":
            _event(db, control["root_call_id"], control["revision"],
                   "control." + control["action"] + "_late_ack",
                   event_detail(control, extra={"state": control["state"], "receiptType": "ack",
                                                "receiptAgentTime": frame.get("agentTime"),
                                                "receiptCurrent": bool(current and not closed)}))
            return True
        if control["acked_at"] is not None:
            return True
        now = utc()
        db.execute("""UPDATE m9_controls SET acked_at=?,agent_time=coalesce(agent_time,?),updated_at=?
            WHERE control_id=?""", (now, frame.get("agentTime"), now, control_id))
        if control["state"] == "requested":
            db.execute("UPDATE m9_controls SET state='acked' WHERE control_id=? AND state='requested'",
                       (control_id,))
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"],
               "control." + control["action"] + "_acked",
               event_detail(row, extra={"state": row["state"]}))
        return True


def _set_execution_unknown(db, execution, lineage, code, reason, now, state="unknown"):
    db.execute("""UPDATE m9_executions SET state=?,blocker=?,blocker_reason=?,updated_at=?
        WHERE execution_id=?""", (state, code, reason, now, execution["execution_id"]))
    if lineage is not None and lineage["current_execution_id"] == execution["execution_id"]:
        db.execute("""UPDATE m9_lineages SET state=?,blocker=?,blocker_reason=?,updated_at=?
            WHERE lineage_id=?""", (state, code, reason, now, lineage["lineage_id"]))


def apply_result(service, control_id, frame, snapshots=None):
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or frame.get("type") != m9_protocol.RESULT_TYPE:
            return False
        execution = execution_for_id(db, control["execution_id"])
        if execution is None or not frame_matches_control(control, execution, frame):
            return False
        digest_value = digest(frame)
        prior = db.execute("SELECT * FROM m9_control_results WHERE control_id=?", (control_id,)).fetchone()
        if prior is not None:
            if prior["result_digest"] == digest_value:
                return True
            from ..agent_protocol import audit
            audit("control.result_conflict", controlId=control_id,
                  executionId=control["execution_id"])
            _event(db, control["root_call_id"], control["revision"],
                   "control." + control["action"] + "_late_receipt",
                   event_detail(control, extra={"state": control["state"],
                                                "receiptOutcome": frame.get("outcome"),
                                                "receiptCode": frame.get("code"),
                                                "applied": False,
                                                "conflictingReceipt": True}))
            return False
        now = utc()
        lineage = _lineage_row(db, control["lineage_id"])
        current = (lineage is not None
                   and lineage["current_execution_id"] == execution["execution_id"]
                   and lineage["control_sequence"] == control["control_sequence"]
                   and execution["last_control_sequence"] == control["control_sequence"]
                   and execution["revision"] == control["revision"])
        closed = (control["state"] in ("confirmed", "denied", "unrecoverable", "unknown")
                  or not current
                  or (execution["state"] == "unknown" and control["action"] != "cancel")
                  or (execution["state"] in ("terminal", "unrecoverable")
                      and control["action"] != "cancel")
                  or (execution["state"] == "cancel-requested" and control["action"] != "cancel"))
        db.execute("""INSERT INTO m9_control_results(control_id,lineage_id,execution_id,revision,action,
            outcome,code,reason,capability,group_state,group_gone,signals,exit_code,signal,output_boundary,
            unrecoverable_reason,agent_time,result_digest,recorded_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (control_id, control["lineage_id"], control["execution_id"], control["revision"],
             control["action"], frame["outcome"], frame.get("code"), frame.get("reason"),
             frame["capability"], frame["groupState"], int(frame["groupGone"]), encode(frame["signals"]),
             frame.get("exitCode"), frame.get("signal"),
             encode(frame["outputBoundary"]) if frame.get("outputBoundary") is not None else None,
             frame.get("unrecoverableReason"), frame["agentTime"], digest_value, now))
        summary = _store_snapshots(db, control, frame, snapshots)
        output_boundary_text = (encode(frame["outputBoundary"])
                                if frame.get("outputBoundary") is not None else None)
        summary_text = encode(summary)
        if closed:
            if control["state"] in ("requested", "acked"):
                if execution["state"] == "terminal" and control["action"] != "cancel":
                    closed_state, closed_outcome, closed_code = "denied", "denied", "process_terminal"
                else:
                    closed_state, closed_outcome = "unknown", "unknown"
                    closed_code = frame.get("code") if frame.get("code") else "unable_to_confirm"
                db.execute("""UPDATE m9_controls SET state=?,outcome=?,code=?,reason=?,agent_time=?,
                    updated_at=? WHERE control_id=?""",
                    (closed_state, closed_outcome, closed_code, "receipt_after_close",
                     frame["agentTime"], now, control_id))
            db.execute("""UPDATE m9_controls SET snapshot_summary=coalesce(?,snapshot_summary),
                agent_time=coalesce(agent_time,?),updated_at=? WHERE control_id=?""",
                (summary_text if summary.get("complete") else None, frame["agentTime"], now, control_id))
            row = control_by_id(db, control_id)
            _event(db, control["root_call_id"], control["revision"],
                   "control." + control["action"] + "_late_receipt",
                   event_detail(row, extra={"state": row["state"], "receiptOutcome": frame["outcome"],
                                            "receiptCode": frame.get("code"), "applied": False}))
            return True
        if (frame["outcome"] == "confirmed" and control["action"] == "pause"
                and not summary.get("complete")):
            db.execute("""UPDATE m9_controls SET state='unknown',outcome='unknown',
                code='output_drain_unconfirmed',reason='snapshot_incomplete',capability=?,
                group_state=?,group_gone=?,signals=?,output_boundary=?,snapshot_summary=?,
                agent_time=?,updated_at=? WHERE control_id=?""",
                (frame["capability"], frame["groupState"], int(frame["groupGone"]),
                 encode(frame["signals"]), output_boundary_text, summary_text,
                 frame["agentTime"], now, control_id))
            _set_execution_unknown(db, execution, lineage, "unable_to_confirm",
                                   "output_drain_unconfirmed", now)
            row = control_by_id(db, control_id)
            _event(db, control["root_call_id"], control["revision"], "control.pause_unknown",
                   event_detail(row, extra={"state": "unknown", "receiptOutcome": frame["outcome"],
                                            "receiptCode": "output_drain_unconfirmed"}))
            return True
        state = {"confirmed": "confirmed", "denied": "denied", "unknown": "unknown"}[frame["outcome"]]
        if frame["outcome"] == "denied" and frame.get("code") == "unrecoverable":
            state = "unrecoverable"
        db.execute("""UPDATE m9_controls SET state=?,outcome=?,code=?,reason=?,capability=?,group_state=?,
            group_gone=?,signals=?,exit_code=?,signal=?,output_boundary=?,snapshot_summary=?,
            unrecoverable_reason=?,agent_time=?,confirmed_at=?,updated_at=? WHERE control_id=?""",
            (state, frame["outcome"], frame.get("code"), frame.get("reason"), frame["capability"],
             frame["groupState"], int(frame["groupGone"]), encode(frame["signals"]), frame.get("exitCode"),
             frame.get("signal"), output_boundary_text, summary_text,
             frame.get("unrecoverableReason"), frame["agentTime"],
             now if frame["outcome"] == "confirmed" else None, now, control_id))
        if current:
            _apply_execution_result(db, control, execution, lineage, frame, now)
        row = control_by_id(db, control_id)
        suffix = ("confirmed" if frame["outcome"] == "confirmed"
                  else ("unrecoverable" if state == "unrecoverable" else frame["outcome"]))
        _event(db, control["root_call_id"], control["revision"],
               "control." + control["action"] + "_" + suffix,
               event_detail(row, extra={"state": row["state"], "receiptOutcome": frame["outcome"],
                                        "receiptCode": frame.get("code")}))
        return True


def _apply_execution_result(db, control, execution, lineage, frame, now):
    from . import m16
    action, outcome = control["action"], frame["outcome"]
    code = frame.get("code")
    requested = action + "-requested"
    current_state = execution["state"]
    if current_state == "cancel-requested" and action != "cancel":
        return
    uncertain = {
        "unable_to_confirm", "group_still_present", "output_drain_unconfirmed",
        "signal_failed", "supervisor_mismatch", "control_binding_mismatch",
        "control_not_current", "control_revision_stale", "agent_execution_lost",
    }

    def fail_descendants():
        queued = db.execute("""SELECT l.call_id FROM m9_call_links l JOIN call_queue q USING(call_id)
            WHERE l.lineage_id=? AND q.state IN ('queued','active')""",
            (lineage["lineage_id"],)).fetchall()
        for item in queued:
            if m16.fail_unsent(db, item["call_id"], "execution_terminal", queue_state="failed"):
                db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (item["call_id"],))

    if outcome == "confirmed":
        if action == "pause":
            if current_state in ("terminal", "unrecoverable", "unknown") or current_state != requested:
                return
            db.execute("""UPDATE m9_executions SET state='paused',blocker=NULL,blocker_reason=NULL,
                output_boundary=?,updated_at=? WHERE execution_id=?""",
                (encode(frame["outputBoundary"]), now, execution["execution_id"]))
            db.execute("""UPDATE m9_lineages SET state='paused',blocker=NULL,blocker_reason=NULL,
                updated_at=? WHERE lineage_id=?""", (now, lineage["lineage_id"]))
        elif action == "resume":
            if current_state in ("terminal", "unrecoverable", "unknown") or current_state != requested:
                return
            db.execute("""UPDATE m9_executions SET state='running',blocker=NULL,blocker_reason=NULL,
                updated_at=? WHERE execution_id=?""", (now, execution["execution_id"]))
            db.execute("""UPDATE m9_lineages SET state='running',blocker=NULL,blocker_reason=NULL,
                updated_at=? WHERE lineage_id=?""", (now, lineage["lineage_id"]))
        else:
            if current_state != "terminal":
                _mark_terminal(db, execution, reason="cancelled", group_gone=True,
                               exit_code=frame.get("exitCode"), signal=frame.get("signal"))
            db.execute("""UPDATE m9_lineages SET state='terminal',blocker=NULL,blocker_reason=NULL,
                updated_at=? WHERE lineage_id=?""", (now, lineage["lineage_id"]))
            fail_descendants()
    elif outcome == "denied":
        if code == "unrecoverable":
            if current_state not in ("terminal", "unrecoverable"):
                reason = frame.get("unrecoverableReason") or "unrecoverable"
                _set_execution_unknown(db, execution, lineage, "unrecoverable", reason, now,
                                       state="unrecoverable")
        elif code == "already_paused" and action == "pause" and frame["groupState"] == "stopped":
            if current_state not in ("terminal", "unrecoverable", "unknown"):
                db.execute("""UPDATE m9_executions SET state='paused',blocker=?,blocker_reason=?,updated_at=?
                    WHERE execution_id=?""", (code, frame.get("reason"), now, execution["execution_id"]))
                db.execute("""UPDATE m9_lineages SET state='paused',blocker=?,blocker_reason=?,updated_at=?
                    WHERE lineage_id=?""", (code, frame.get("reason"), now, lineage["lineage_id"]))
        elif code == "not_paused" and action == "resume" and frame["groupState"] == "running":
            if current_state not in ("terminal", "unrecoverable", "unknown"):
                db.execute("""UPDATE m9_executions SET state='running',blocker=?,blocker_reason=?,updated_at=?
                    WHERE execution_id=?""", (code, frame.get("reason"), now, execution["execution_id"]))
                db.execute("""UPDATE m9_lineages SET state='running',blocker=?,blocker_reason=?,updated_at=?
                    WHERE lineage_id=?""", (code, frame.get("reason"), now, lineage["lineage_id"]))
        elif frame["groupState"] == "gone" and frame["groupGone"]:
            if current_state != "terminal":
                _mark_terminal(db, execution, reason=code or "process_terminal", group_gone=True,
                               exit_code=frame.get("exitCode"), signal=frame.get("signal"))
            db.execute("UPDATE m9_lineages SET state='terminal',blocker=?,blocker_reason=?,updated_at=? WHERE lineage_id=?",
                       (code, frame.get("reason"), now, lineage["lineage_id"]))
            fail_descendants()
        elif code in uncertain:
            if current_state not in ("terminal", "unrecoverable"):
                _set_execution_unknown(db, execution, lineage, code or "unable_to_confirm",
                                       frame.get("reason") or code or "unable_to_confirm", now)
        else:
            if current_state != requested:
                return
            db.execute("""UPDATE m9_executions SET state=?,blocker=?,blocker_reason=?,updated_at=?
                WHERE execution_id=?""", (control["previous_execution_state"], code,
                                          frame.get("reason"), now, execution["execution_id"]))
            db.execute("""UPDATE m9_lineages SET state=?,blocker=?,blocker_reason=?,updated_at=?
                WHERE lineage_id=?""", (control["previous_lineage_state"], code,
                                        frame.get("reason"), now, lineage["lineage_id"]))
    else:
        if current_state not in ("terminal", "unrecoverable"):
            reason = frame.get("reason") or code or "unknown"
            _set_execution_unknown(db, execution, lineage, code or "unable_to_confirm", reason, now)


def fail_control(service, control_id, code, reason=None, *, state="unknown"):
    """Close a control that could not be confirmed; keep unknown, never roll back."""
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or control["state"] not in ("requested", "acked"):
            return False
        now = utc()
        outcome = "unrecoverable" if state == "unrecoverable" else "unknown"
        db.execute("""UPDATE m9_controls SET state=?,outcome=?,code=?,reason=?,updated_at=?
            WHERE control_id=?""", (state, outcome, code, reason, now, control_id))
        lineage = _lineage_row(db, control["lineage_id"])
        execution = execution_for_id(db, control["execution_id"])
        if (execution is not None and lineage is not None
                and lineage["current_execution_id"] == control["execution_id"]
                and execution["state"] not in ("terminal", "unrecoverable")):
            _set_execution_unknown(db, execution, lineage, "unable_to_confirm", reason or code, now,
                                   state=state)
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"],
               "control." + control["action"] + "_" + ("unrecoverable" if state == "unrecoverable" else "unknown"),
               event_detail(row, extra={"state": state, "receiptCode": code}))
        return True


def pending_control_ids(db):
    rows = db.execute("""SELECT c.control_id FROM m9_controls c
        JOIN m9_executions e ON e.execution_id=c.execution_id
        JOIN m9_lineages l ON l.lineage_id=c.lineage_id
        WHERE c.action IN ('pause','resume','cancel') AND c.state='requested'
          AND c.message_id IS NULL AND c.new_revision IS NULL
          AND c.revision=e.revision AND c.revision=l.current_revision
        ORDER BY c.control_sequence ASC LIMIT 32""").fetchall()
    return [row["control_id"] for row in rows]


def pending_revision_bind_ids(db):
    rows = db.execute("""SELECT c.control_id FROM m9_controls c
        JOIN m9_revisions r ON r.lineage_id=c.lineage_id AND r.revision=c.new_revision
        JOIN m9_lineages l ON l.lineage_id=c.lineage_id
        WHERE c.action='correct' AND c.state='confirmed' AND c.message_id IS NULL
          AND r.state='pending_bind' AND l.current_execution_id=c.execution_id
        ORDER BY c.control_sequence ASC LIMIT 32""").fetchall()
    return [row["control_id"] for row in rows]


def claimed_pending_control_ids(db):
    rows = db.execute("""SELECT control_id FROM m9_controls
        WHERE action IN ('pause','resume','cancel') AND state IN ('requested','acked')
          AND message_id IS NOT NULL ORDER BY control_sequence ASC LIMIT 64""").fetchall()
    return [row["control_id"] for row in rows]


def claimed_pending_revision_ids(db):
    rows = db.execute("""SELECT c.control_id FROM m9_controls c
        JOIN m9_revisions r ON r.lineage_id=c.lineage_id AND r.revision=c.new_revision
        JOIN m9_lineages l ON l.lineage_id=c.lineage_id
        WHERE c.action='correct' AND c.state='confirmed' AND c.message_id IS NOT NULL
          AND r.state='pending_bind' AND l.current_execution_id=c.execution_id
        ORDER BY c.control_sequence ASC LIMIT 64""").fetchall()
    return [row["control_id"] for row in rows]


def claim_control_send(db, control_id, message_id):
    """Durably claim one control send bound to the original execution generation."""
    control = control_by_id(db, control_id)
    if control is None or control["state"] != "requested" or control["message_id"] is not None:
        return None
    execution = execution_for_id(db, control["execution_id"])
    lineage = _lineage_row(db, control["lineage_id"]) if execution is not None else None
    if execution is None or lineage is None:
        return None
    if execution["state"] in EXEC_TERMINAL:
        close_unsent_terminal_controls(db, execution)
        return None
    if lineage["current_execution_id"] != execution["execution_id"]:
        return None
    if execution["session_id"] is None or execution["pgid"] is None:
        return None
    if (control["revision"] != execution["revision"]
            or control["revision"] != lineage["current_revision"]):
        return None
    if control["action"] == "cancel" and control["reason"] == "awaiting_revision_bind":
        if (pending_revision(db, lineage) is not None
                or execution["state"] not in ("paused", "running")
                or lineage["control_sequence"] != control["control_sequence"]):
            return None
        # authorize_control_send ran in this same transaction. Only now, after
        # the original executor's bind receipt, may cancellation request a signal.
        now = utc()
        db.execute("""UPDATE m9_executions SET state='cancel-requested',blocker='cancel_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE execution_id=?""",
            (now, execution["execution_id"]))
        db.execute("""UPDATE m9_lineages SET state='cancel-requested',blocker='cancel_requested',
            blocker_reason='awaiting_agent_ack',updated_at=? WHERE lineage_id=?""",
            (now, lineage["lineage_id"]))
        db.execute("UPDATE m9_controls SET reason=NULL WHERE control_id=?", (control_id,))
        execution = execution_for_id(db, control["execution_id"])
        _event(db, control["root_call_id"], control["revision"], "control.cancel_requested",
               event_detail(control_by_id(db, control_id), extra={"state": "cancel-requested"}))
    if execution["state"] != control["action"] + "-requested":
        return None
    if control["action"] == "resume" and pending_revision(db, lineage) is not None:
        return None
    if control["revision"] != lineage["current_revision"] or control["new_revision"] is not None:
        return None
    if lineage["control_sequence"] != control["control_sequence"]:
        return None
    updated = db.execute("""UPDATE m9_controls SET message_id=?,peer_epoch=?,updated_at=?
        WHERE control_id=? AND state='requested' AND message_id IS NULL""",
        (message_id, execution["peer_epoch"], utc(), control_id))
    if updated.rowcount != 1:
        return None
    handle = {
        "schemaVersion": 1, "deviceId": execution["device_id"], "epoch": execution["device_epoch"],
        "type": m9_protocol.CONTROL_TYPE, "controlId": control["control_id"], "messageId": message_id,
        "bindingId": execution["binding_id"], "action": control["action"],
        "lineageId": control["lineage_id"], "callId": control["root_call_id"],
        "revision": control["revision"], "executionId": execution["execution_id"],
        "sessionId": execution["session_id"], "supervisorId": execution["supervisor_id"],
        "contextId": control["context_id"], "targetVersion": control["target_version"],
        "conversation": control["conversation"], "businessIssuer": control["business_issuer"],
        "businessSubject": control["business_subject"], "businessTenant": control["business_tenant"],
        "deviceEpoch": execution["device_epoch"], "workspaceId": control["workspace_id"],
        "workspaceRevision": control["workspace_revision"],
    }
    if not m9_protocol.valid_handle(handle):
        raise SafetyError("Invalid control handle")
    return handle


def claim_revision_bind_send(db, control_id, message_id):
    """Durably claim the revision binding for one paused execution."""
    control = control_by_id(db, control_id)
    if control is None or control["action"] != "correct" or control["state"] != "confirmed":
        return None
    if control["message_id"] is not None or control["new_revision"] is None or control["new_call_id"] is None:
        return None
    execution = execution_for_id(db, control["execution_id"])
    lineage = _lineage_row(db, control["lineage_id"]) if execution is not None else None
    revision = revision_row(db, control["lineage_id"], control["new_revision"]) if lineage is not None else None
    if execution is None or lineage is None or revision is None:
        return None
    if revision["state"] != "pending_bind" or revision["call_id"] != control["new_call_id"]:
        return None
    if lineage["current_execution_id"] != execution["execution_id"]:
        return None
    if execution["state"] not in ("paused", "running") or execution["session_id"] is None:
        return None
    if lineage["current_revision"] != control["expected_revision"]:
        return None
    if execution["revision"] != control["expected_revision"]:
        return None
    updated = db.execute("""UPDATE m9_controls SET message_id=?,peer_epoch=?,updated_at=?
        WHERE control_id=? AND message_id IS NULL""",
        (message_id, execution["peer_epoch"], utc(), control_id))
    if updated.rowcount != 1:
        return None
    frame = {
        "schemaVersion": 1, "deviceId": execution["device_id"], "epoch": execution["device_epoch"],
        "type": m9_protocol.REVISION_TYPE, "controlId": control["control_id"], "messageId": message_id,
        "lineageId": lineage["lineage_id"], "callId": lineage["root_call_id"],
        "executionId": execution["execution_id"], "sessionId": execution["session_id"],
        "supervisorId": execution["supervisor_id"], "currentRevision": control["expected_revision"],
        "newRevision": revision["revision"], "newCallId": revision["call_id"],
        "contextId": lineage["context_id"], "targetVersion": lineage["target_version"],
        "conversation": lineage["conversation"], "businessIssuer": lineage["business_issuer"],
        "businessSubject": lineage["business_subject"], "businessTenant": lineage["business_tenant"],
        "deviceEpoch": execution["device_epoch"], "workspaceId": lineage["workspace_id"],
        "workspaceRevision": lineage["workspace_revision"],
    }
    if not m9_protocol.valid_revision_bind(frame):
        raise SafetyError("Invalid revision binding")
    return frame


def mark_control_unconfirmed(service, control_id, code, reason):
    """A claimed control whose executor vanished becomes unknown; never rebind."""
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or control["state"] not in ("requested", "acked"):
            return False
        now = utc()
        db.execute("""UPDATE m9_controls SET state='unknown',outcome='unknown',code=?,reason=?,
            updated_at=? WHERE control_id=?""", (code, reason, now, control_id))
        execution = execution_for_id(db, control["execution_id"])
        lineage = _lineage_row(db, control["lineage_id"])
        if execution is not None and execution["state"] not in ("terminal", "unrecoverable"):
            db.execute("""UPDATE m9_executions SET state='unknown',blocker='unable_to_confirm',
                blocker_reason=?,updated_at=? WHERE execution_id=?""", (reason, now, execution["execution_id"]))
            if lineage is not None and lineage["current_execution_id"] == execution["execution_id"]:
                db.execute("""UPDATE m9_lineages SET state='unknown',blocker='unable_to_confirm',
                    blocker_reason=?,updated_at=? WHERE lineage_id=?""", (reason, now, lineage["lineage_id"]))
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"],
               "control." + control["action"] + "_unknown",
               event_detail(row, extra={"state": "unknown", "receiptCode": code}))
        return True


def mark_revision_bind_unconfirmed(service, control_id, code, reason):
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or control["action"] != "correct" or control["state"] != "confirmed":
            return False
        revision = revision_row(db, control["lineage_id"], control["new_revision"])
        if revision is None or revision["state"] != "pending_bind":
            return False
        now = utc()
        db.execute("UPDATE m9_revisions SET state='failed',error=? WHERE lineage_id=? AND revision=?",
                   (code, control["lineage_id"], revision["revision"]))
        db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (revision["call_id"],))
        db.execute("""UPDATE m9_controls SET state='unknown',outcome='unknown',code=?,reason=?,
            updated_at=? WHERE control_id=?""", (code, reason, now, control_id))
        lineage = _lineage_row(db, control["lineage_id"])
        execution = execution_for_id(db, control["execution_id"])
        _close_bind_waiters(db, control, revision, code, reason, now, uncertain=True)
        if (lineage is not None and execution is not None
                and lineage["current_execution_id"] == execution["execution_id"]):
            _set_execution_unknown(db, execution, lineage, "unable_to_confirm", reason or code, now)
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], revision["revision"], "control.correct_unknown",
               event_detail(row, extra={"state": "unknown", "receiptCode": code}))
        return True


def activate_revision(db, control, revision, lineage, execution):
    now = utc()
    db.execute("UPDATE m9_revisions SET state='active',activated_at=? WHERE lineage_id=? AND revision=?",
               (now, lineage["lineage_id"], revision["revision"]))
    blocker = None if lineage["blocker"] in ("revision_pending_bind",) else lineage["blocker"]
    reason = None if blocker is None else lineage["blocker_reason"]
    db.execute("""UPDATE m9_lineages SET current_revision=?,current_call_id=?,
        blocker=?,blocker_reason=?,updated_at=? WHERE lineage_id=?""",
               (revision["revision"], revision["call_id"], blocker, reason, now, lineage["lineage_id"]))
    db.execute("""UPDATE m9_executions SET revision=?,blocker=NULL,blocker_reason=NULL,updated_at=?
        WHERE execution_id=?""", (revision["revision"], now, execution["execution_id"]))
    db.execute("UPDATE m9_call_links SET state='queued' WHERE call_id=? AND state='pending_bind'",
               (revision["call_id"],))


def _close_bind_waiters(db, control, revision, code, reason, now, *, uncertain=False):
    rows = db.execute("""SELECT * FROM m9_controls WHERE execution_id=? AND lineage_id=?
        AND root_call_id=? AND revision=?
        AND action='cancel' AND state='requested' AND message_id IS NULL
        AND reason='awaiting_revision_bind'""",
        (control["execution_id"], control["lineage_id"], control["root_call_id"],
         revision["revision"])).fetchall()
    state = "unknown" if uncertain else "denied"
    for row in rows:
        db.execute("""UPDATE m9_controls SET state=?,outcome=?,code=?,reason=?,confirmed_at=?,updated_at=?
            WHERE control_id=?""", (state, state, code, reason, now, now, row["control_id"]))
        _event(db, row["root_call_id"], row["revision"], "control.cancel_" + state,
               event_detail(control_by_id(db, row["control_id"]),
                            extra={"state": state, "applied": False, "receiptCode": code,
                                   "confirmationSource": "server", "agentConfirmed": False}))


def _revert_unbound_revision(db, control, revision, lineage, execution, code, reason, now):
    _close_bind_waiters(db, control, revision, code, reason, now)
    previous_revision = revision_row(db, lineage["lineage_id"], execution["revision"])
    previous_call_id = (previous_revision["call_id"] if previous_revision is not None
                        else lineage["current_call_id"])
    db.execute("UPDATE m9_revisions SET state='failed',error=? WHERE lineage_id=? AND revision=?",
               (code, lineage["lineage_id"], revision["revision"]))
    db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (revision["call_id"],))
    db.execute("""UPDATE m9_lineages SET current_revision=?,current_call_id=?,
        state=?,blocker='revision_bind_failed',blocker_reason=?,updated_at=? WHERE lineage_id=?""",
        (execution["revision"], previous_call_id, execution["state"], reason or code, now,
         lineage["lineage_id"]))


def apply_revision_result(service, control_id, frame):
    with service.session(write=True) as (db, _):
        control = control_by_id(db, control_id)
        if control is None or frame.get("type") != m9_protocol.REVISION_RESULT_TYPE:
            return False
        execution = execution_for_id(db, control["execution_id"])
        lineage = _lineage_row(db, control["lineage_id"])
        revision = revision_row(db, control["lineage_id"], control["new_revision"])
        if execution is None or lineage is None or revision is None:
            return False
        if (control["message_id"] is None
                or frame.get("controlId") != control["control_id"]
                or frame.get("messageId") != control["message_id"]
                or frame.get("lineageId") != control["lineage_id"]
                or frame.get("callId") != control["root_call_id"]
                or frame.get("executionId") != execution["execution_id"]
                or frame.get("sessionId") != execution["session_id"]
                or frame.get("supervisorId") != execution["supervisor_id"]
                or frame.get("currentRevision") != control["expected_revision"]
                or frame.get("newRevision") != revision["revision"]
                or frame.get("newCallId") != revision["call_id"]
                or frame.get("deviceId") != execution["device_id"]
                or frame.get("epoch") != execution["device_epoch"]):
            return False
        if revision["state"] == "active":
            return True
        if revision["state"] != "pending_bind":
            return False
        now = utc()
        if (lineage["current_execution_id"] != execution["execution_id"]
                or lineage["current_revision"] != control["expected_revision"]
                or execution["revision"] != control["expected_revision"]
                or execution["state"] not in ("paused", "running")):
            return False
        if frame["outcome"] == "confirmed":
            activate_revision(db, control, revision, lineage, execution)
            _event(db, control["root_call_id"], revision["revision"], "revision.bound",
                   _control_detail(control, extra={"state": "bound", "newRevision": revision["revision"],
                                                    "newCallId": revision["call_id"],
                                                    "agentTime": frame.get("agentTime")}))
            return True
        code = frame.get("code") or "unable_to_confirm"
        if frame["outcome"] == "unknown":
            db.execute("UPDATE m9_revisions SET state='failed',error=? WHERE lineage_id=? AND revision=?",
                       (code, lineage["lineage_id"], revision["revision"]))
            db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=?", (revision["call_id"],))
            db.execute("""UPDATE m9_controls SET state='unknown',outcome='unknown',code=?,reason=?,
                agent_time=?,updated_at=? WHERE control_id=?""",
                (code, frame.get("reason"), frame.get("agentTime"), now, control_id))
            _close_bind_waiters(db, control, revision, code, frame.get("reason"), now, uncertain=True)
            _set_execution_unknown(db, execution, lineage, "unable_to_confirm", code, now)
            _event(db, control["root_call_id"], revision["revision"], "control.correct_unknown",
                   event_detail(control_by_id(db, control_id), extra={"state": "unknown"}))
            return True
        state = "unrecoverable" if code == "unrecoverable" else "denied"
        _revert_unbound_revision(db, control, revision, lineage, execution, code,
                                 frame.get("reason") or code, now)
        db.execute("""UPDATE m9_controls SET state=?,outcome='denied',code=?,reason=?,capability=?,
            group_state=?,group_gone=?,agent_time=?,updated_at=? WHERE control_id=?""",
            (state, code, frame.get("reason"), frame.get("capability") or execution["capability"],
             frame.get("groupState") or "unknown", int(bool(frame.get("groupGone"))),
             frame.get("agentTime"), now, control_id))
        row = control_by_id(db, control_id)
        _event(db, control["root_call_id"], control["revision"],
               "control.resume_" + ("unrecoverable" if state == "unrecoverable" else "denied"),
               event_detail(row, extra={"state": state, "receiptCode": code}))
        return True
