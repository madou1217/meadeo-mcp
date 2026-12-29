"""Persistent directory identities, anchored to a management-approved confirmation."""
import json

from ..agent_protocol import valid_confirmation, valid_registration, valid_root_identity

TABLE = """CREATE TABLE workspace_roots (
    workspace_id TEXT PRIMARY KEY NOT NULL REFERENCES workspaces, device_id TEXT NOT NULL,
    owner TEXT NOT NULL, subject TEXT NOT NULL, canonical_root TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('confirmed','needs_confirmation','invalid')),
    root_identity TEXT, source_event INTEGER REFERENCES workspace_events(seq),
    CHECK(state!='confirmed' OR (root_identity IS NOT NULL AND source_event IS NOT NULL)))"""

# A missing row or inconsistent evidence must never become a first-use enrollment.
BOUND = """FROM workspaces w JOIN workspace_roots r ON r.workspace_id=w.workspace_id
    AND r.device_id=w.device_id AND r.owner=w.owner AND r.subject=w.subject
    AND r.canonical_root=w.canonical_root JOIN workspace_events s ON s.seq=r.source_event
    AND s.workspace_id=w.workspace_id AND s.canonical_root=r.canonical_root AND s.status='active'
    AND ((s.reason='agent_confirmed' AND s.revision=1) OR s.reason='root_confirmed') AND s.request_id IS NOT NULL
    AND json_extract(s.confirmation,'$.requestId')=s.request_id
    AND json_extract(s.confirmation,'$.revision')=s.revision
    AND json_extract(s.confirmation,'$.deviceId')=r.device_id
    AND json_extract(s.confirmation,'$.confirmation.canonicalRoot')=r.canonical_root
    AND json_extract(s.confirmation,'$.confirmation.registration.workspaceId')=w.workspace_id
    AND json_extract(s.confirmation,'$.confirmation.registration.owner')=r.owner
    AND json_extract(s.confirmation,'$.confirmation.registration.subject')=r.subject
    AND json_extract(s.confirmation,'$.confirmation.registration.requestedPath')=w.requested_path
    AND (r.state!='needs_confirmation' OR (s.reason='agent_confirmed' AND s.revision=1
         AND r.root_identity IS NULL AND json_type(s.confirmation,'$.confirmation.rootIdentity') IS NULL))
    AND (r.state!='confirmed' OR (json_extract(s.confirmation,'$.confirmation.rootIdentity')=r.root_identity
         AND json_type(r.root_identity)='array' AND json_array_length(r.root_identity)=2
         AND json_type(r.root_identity,'$[0]')='integer' AND json_extract(r.root_identity,'$[0]')>=0
         AND json_type(r.root_identity,'$[1]')='integer' AND json_extract(r.root_identity,'$[1]')>0))"""


def binding(db, wid):
    row = db.execute("SELECT r.state,r.root_identity " + BOUND + " WHERE w.workspace_id=?", (wid,)).fetchone()
    if row is None:
        return "invalid", None
    identity = json.loads(row[1]) if row[1] else None
    if row[0] == "confirmed" and not valid_root_identity(identity):
        return "invalid", None
    return row[0], identity


def encode(identity):
    return json.dumps(identity, separators=(",", ":")) if identity is not None else None


def invalidate(db, wid):
    from . import drains
    changed = db.execute("UPDATE workspace_roots SET state='invalid' WHERE workspace_id=? AND state='confirmed'", (wid,))
    if changed.rowcount:
        # Same commit as the fail-closed root. Includes dispatching requests that
        # have not returned a SID yet. No start route or read right is created.
        drains.retire_grant(db, wid)
    return bool(changed.rowcount)


def dispatched_observation(db, service, binding, ids, task, grant, *, worker=False):
    from . import calls
    from ..workspace_tools import permission
    row = calls.record(db, ids['call_id'])
    match = dict(request_id=ids['requestId'], message_id=ids['messageId'], wire_revision=ids['revision'],
                 instance_id=service.instance, issuer=service.settings.issuer, actor=task['subject'],
                 device_id=binding['deviceId'], epoch=binding['epoch'], workspace_id=task['workspaceId'],
                 workspace_revision=task['workspaceRevision'], permission=permission(task['tool']), tool=task['tool'])
    return (row is not None and (row['state'] in ('dispatching', 'dispatched', 'acknowledged', 'reconciling') or
            worker and row['error'] != 'dispatch_not_sent' and row['state'] in ('succeeded','failed','unknown'))
            and all(row[k] == v for k,v in match.items()) and match['permission'] in grant['permissions'].split(','))


def invalidate_observation(db, service, binding, ids, task, expected=None, source=None, *, worker_root=None):
    """Record a negative observation, never grant access. The socket and frame
    correlation are checked by the receiver; recheck the durable dispatch and
    the still-current proof inside the very transaction retiring the grant.
    """
    from .resources import ACTIVE_GRANTS, DEVICES, service_key
    wid, generation = task['workspaceId'], task['workspaceRevision']
    subject, device = task['subject'], binding['deviceId']
    target = db.execute(DEVICES + ' AND d.device_id=? AND c.epoch=? AND d.owner=?',
                        (*service_key(service), device, binding['epoch'], subject)).fetchone()
    if not target:
        return False
    grant = db.execute(f"""SELECT * FROM ({ACTIVE_GRANTS}) WHERE workspace_id=? AND generation=?
        AND device_id=? AND instance_id=? AND issuer=? AND owner=? AND subject=? AND manager=?""",
        (wid, generation, device, service.instance, service.settings.issuer, subject, subject,
         target['issued_by'])).fetchone()
    if not grant:
        return False
    if expected is not None:  # correlated rebind, not a file operation
        if source is not None and not db.execute(
                'SELECT 1 FROM workspace_roots WHERE workspace_id=? AND source_event=?', (wid, source)).fetchone():
            return False
        if (grant['canonical_root'] != expected['canonicalRoot'] or
                json.loads(grant['root_identity']) != expected['rootIdentity']):
            return False
    else:
        if worker_root is not None and (task['tool'] not in ('start_search','start_process') or json.loads(grant['root_identity']) != worker_root):
            return False
        if not dispatched_observation(db, service, binding, ids, task, grant, worker=worker_root is not None):
            return False
    return invalidate(db, wid)


def insert(db, row, state, identity, source):
    db.execute("INSERT INTO workspace_roots VALUES(?,?,?,?,?,?,?,?)",
               (row["workspace_id"], row["device_id"], row["owner"], row["subject"],
                row["canonical_root"], state, encode(identity), source))


def migrated_binding(row, events):
    """Only the original approval can supply the first identity. Inspect later confirmations for drift."""
    if len(events) < 2 or events[0]["revision"] != 1 or events[0]["canonical_root"] is not None:
        raise ValueError("missing initial approval")
    first = last_known = None
    revision = 0
    permissions = None
    for i, event in enumerate(events):
        if event["reason"] in ("management_approved", "label_updated"):
            revision += 1
        if event["revision"] != revision:
            raise ValueError("incomplete revision history")
        if event["reason"] == "label_updated":
            if (not i or event["status"] != "active" or event["permissions"] != permissions
                    or event["canonical_root"] != row["canonical_root"]):
                raise ValueError("invalid label history")
            continue
        if event["reason"] == "management_approved" and event["status"] == "pending":
            if i+1 >= len(events) or events[i+1]["reason"] != "agent_confirmed":
                raise ValueError("incomplete approval")
            continue
        previous = events[i-1] if i else {}
        if (not i or event["reason"] != "agent_confirmed" or event["status"] != "active"
                or previous["reason"] != "management_approved" or previous["status"] != "pending"
                or previous["revision"] != event["revision"] or previous["permissions"] != event["permissions"]
                or not event["request_id"] or event["request_id"] != previous["request_id"]):
            raise ValueError("unmatched confirmation")
        reply = json.loads(event["confirmation"])
        receipt = reply["confirmation"]
        reg = {"workspaceId": row["workspace_id"], "owner": row["owner"], "subject": row["subject"],
               "requestedPath": row["requested_path"], "permissions": event["permissions"].split(",")}
        if (not valid_registration(reg) or not valid_confirmation(receipt, reg, "rootIdentity" in receipt)
                or reply["deviceId"] != row["device_id"] or reply["requestId"] != event["request_id"]
                or reply["revision"] != event["revision"] or receipt["canonicalRoot"] != row["canonical_root"]
                or event["canonical_root"] != row["canonical_root"]):
            raise ValueError("inconsistent confirmation")
        observed = receipt.get("rootIdentity")
        permissions = event["permissions"]
        if observed is not None and last_known is not None and last_known != observed:
            raise ValueError("conflicting identity history")
        if observed is not None:
            last_known = observed
        if i == 1:
            first = observed
        elif first is not None and first != observed:
            raise ValueError("directory identity changed")
    if events[1]["reason"] != "agent_confirmed" or revision != row["revision"] or permissions != row["permissions"]:
        raise ValueError("missing initial confirmation")
    return ("confirmed" if first is not None else "needs_confirmation", first, events[1]["seq"])


def migrate(db):
    db.execute(TABLE)
    for row in db.execute("SELECT * FROM workspaces WHERE status='active'"):
        events = db.execute("SELECT * FROM workspace_events WHERE workspace_id=? ORDER BY seq",
                            (row["workspace_id"],)).fetchall()
        try:
            state, identity, source = migrated_binding(row, events)
        except (TypeError, ValueError, KeyError, IndexError):
            state, identity, source = "invalid", None, None
        insert(db, row, state, identity, source)
    db.execute("PRAGMA user_version=7")
