"""Durable cleanup obligations for previously dispatched workspace side effects."""
import hmac
import secrets

from ..agent_protocol import identifier
from .identity import digest
from .oauth import Refusal

TABLES = (
    """CREATE TABLE session_drains (
        device_id TEXT NOT NULL REFERENCES device_channels, epoch INTEGER NOT NULL CHECK(epoch>0),
        ticket_digest BLOB NOT NULL CHECK(length(ticket_digest)=32), drained INTEGER NOT NULL DEFAULT 0
        CHECK(drained IN (0,1)), PRIMARY KEY(device_id,epoch))""",
    """CREATE TABLE workspace_drains (
        workspace_id TEXT NOT NULL REFERENCES workspaces, generation INTEGER NOT NULL CHECK(generation>0),
        device_id TEXT NOT NULL REFERENCES device_channels, epoch INTEGER NOT NULL CHECK(epoch>0),
        message_id TEXT NOT NULL UNIQUE, proof TEXT CHECK(proof IN ('workspace','session')),
        PRIMARY KEY(workspace_id,generation,device_id,epoch))""",
    """CREATE TABLE workspace_updates (
        workspace_id TEXT PRIMARY KEY NOT NULL REFERENCES workspaces, request_id TEXT NOT NULL)""",
)

# dispatching is committed under the route check before any socket send.
# reconciling/unknown do not assert whether the writer ran.
INSERT_WAITS = """INSERT INTO workspace_drains(workspace_id,generation,device_id,epoch,message_id,proof)
    SELECT d.workspace_id,d.workspace_revision,w.device_id,d.epoch,lower(hex(randomblob(16))),
           CASE WHEN s.drained=1 THEN 'session' END
    FROM call_details d JOIN workspaces w USING(workspace_id)
    LEFT JOIN session_drains s ON s.device_id=w.device_id AND s.epoch=d.epoch
    WHERE d.epoch IS NOT NULL AND NOT (d.state='failed' AND coalesce(d.error,'')='dispatch_not_sent' AND EXISTS (
        SELECT 1 FROM events e JOIN call_event_details x USING(call_id,seq) WHERE e.call_id=d.call_id
        AND e.revision=d.wire_revision AND e.type='failed' AND json_extract(x.detail,'$.delivery')='not_sent'
        AND json_extract(x.detail,'$.epoch')=d.epoch AND json_extract(x.detail,'$.messageId')=d.message_id
        AND json_extract(x.detail,'$.requestId')=d.request_id)) AND ((d.permission='exec' AND d.tool='start_process')
    OR (d.permission='read' AND d.tool='start_search' AND NOT (
         d.state='failed' AND (coalesce(d.error='search_busy' AND d.result=json_object('code',d.error),0)
             OR coalesce(d.error!='search_cleanup_unconfirmed' AND json_extract(d.result,'$.code')=d.error
                AND json_extract(d.result,'$.searchCleanup') IN ('not_spawned','reaped'),0)) AND EXISTS (
             SELECT 1 FROM events e JOIN call_event_details x USING(call_id,seq)
             WHERE e.call_id=d.call_id AND e.type='failed' AND e.revision=d.wire_revision
             AND json_extract(x.detail,'$.messageId')=d.message_id
             AND json_extract(x.detail,'$.epoch')=d.epoch
             AND json_extract(x.detail,'$.error')=d.error)))
    OR (d.permission='write' AND (d.state IN ('dispatching','dispatched','acknowledged','reconciling','unknown')
         OR d.error='staging_cleanup_unconfirmed'))) AND """
END_INSERT = """ GROUP BY d.workspace_id,d.workspace_revision,w.device_id,d.epoch
    ON CONFLICT(workspace_id,generation,device_id,epoch) DO NOTHING"""


def migrate(db):
    for ddl in TABLES:
        db.execute(ddl)
    # V7 may have committed the new ACL without receiving the invalidation.
    db.execute(INSERT_WAITS + """(w.status!='active' OR EXISTS (
        SELECT 1 FROM workspace_events e WHERE e.workspace_id=w.workspace_id
        AND e.reason='management_approved' AND e.revision>d.workspace_revision))""" + END_INSERT)
    db.execute("PRAGMA user_version=8")


def migrate_exec(db):
    # Pre-V11 did not require a workspace ACK for an exec-only grant. A
    # cache-forget or earlier generation's ACK cannot stand in for it.
    retired = """(w.status!='active' OR EXISTS (SELECT 1 FROM workspace_events e
        WHERE e.workspace_id=w.workspace_id AND e.reason='management_approved'
        AND e.revision>d.workspace_revision))"""
    db.execute(INSERT_WAITS + retired + END_INSERT)
    db.execute("PRAGMA user_version=11")


PROOF_TABLE = """CREATE TABLE observation_guards (
    workspace_id TEXT NOT NULL REFERENCES workspaces, generation INTEGER NOT NULL CHECK(generation>0),
    message_id TEXT NOT NULL, request_id TEXT NOT NULL, device_id TEXT NOT NULL, epoch INTEGER NOT NULL,
    PRIMARY KEY(workspace_id,generation,message_id))"""


def migrate_guards(db):
    db.execute(PROOF_TABLE)
    # V11 had only volatile observation barriers. Never infer a fresh proof
    # for an already used grant from a restart or a historical success.
    db.execute("""INSERT INTO observation_guards SELECT DISTINCT w.workspace_id,a.revision,'migration','',w.device_id,0
        FROM workspaces w JOIN workspace_events a USING(workspace_id)
        WHERE w.status='active' AND a.reason='agent_confirmed' AND a.status='active'
        AND a.revision=(SELECT max(e.revision) FROM workspace_events e WHERE
            e.workspace_id=w.workspace_id AND e.reason='agent_confirmed' AND e.status='active')""")
    db.execute(INSERT_WAITS + """(w.status!='active' OR EXISTS (SELECT 1 FROM workspace_events e
        WHERE e.workspace_id=w.workspace_id AND e.reason='management_approved'
        AND e.revision>d.workspace_revision) OR EXISTS (SELECT 1 FROM workspace_roots r
        WHERE r.workspace_id=w.workspace_id AND r.state='invalid'))""" + END_INSERT)
    db.execute("PRAGMA user_version=12")


def retire_grant(db, wid):
    db.execute(INSERT_WAITS + "w.workspace_id=?" + END_INSERT, (wid,))


def waiting(db, device, wid=None):
    query = "SELECT * FROM workspace_drains WHERE device_id=? AND proof IS NULL"
    if wid is not None:
        return db.execute(query + " AND workspace_id=?", (device, wid)).fetchall()
    return db.execute(query, (device,)).fetchall()


def issue(db, binding):
    ticket = "mc_" + secrets.token_urlsafe(32)
    db.execute("INSERT INTO session_drains(device_id,epoch,ticket_digest) VALUES(?,?,?)",
               (binding["deviceId"], binding["epoch"], digest(ticket)))
    return ticket


def confirm_session(service, token, body):
    if (set(body) != {"instanceId", "deviceId", "epoch"} or body["instanceId"] != service.instance
            or not identifier(body["deviceId"]) or type(body["epoch"]) is not int
            or not 0 < body["epoch"] < 2**63):
        raise Refusal(400, "invalid_cleanup_binding")
    target = body["deviceId"], body["epoch"]
    with service.session(write=True) as (db, _):
        row = db.execute("SELECT ticket_digest FROM session_drains WHERE device_id=? AND epoch=?", target).fetchone()
        if not row or not hmac.compare_digest(row[0], digest(token)):
            raise Refusal(401, "invalid_cleanup_receipt")
        db.execute("UPDATE session_drains SET drained=1 WHERE device_id=? AND epoch=?", target)
        db.execute("UPDATE workspace_drains SET proof='session' WHERE device_id=? AND epoch=? AND proof IS NULL", target)
    return {**body, "drained": True}


def unconfirmed():
    exc = Refusal(503, 'workspace_invalidation_unconfirmed')
    exc.details = {'previousGrantRevoked': True, 'cleanupConfirmed': False}
    return exc
