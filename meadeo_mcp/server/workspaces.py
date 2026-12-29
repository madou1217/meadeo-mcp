"""Workspace registration and immutable device/subject bindings."""
import asyncio
from datetime import datetime, timezone
import json
import sqlite3
import uuid

from ..security import SafetyError
from .resources import DeviceError, canonical_tenant, manage_device
from .oauth import Refusal
from . import drains, m16, workspace_roots


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def workspace(db, wid):
    return db.execute("SELECT * FROM workspaces WHERE workspace_id=?", (wid,)).fetchone()


def record(db, row, reason, rid=None, confirmation=None):
    cursor = db.execute("""INSERT INTO workspace_events(workspace_id,revision,status,at,reason,request_id,label,
        permissions,canonical_root,confirmation) VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (row["workspace_id"], row["revision"], row["status"], row["updated_at"], reason, rid,
         row["label"], row["permissions"], row["canonical_root"],
         json.dumps(confirmation) if confirmation is not None else None))
    return cursor.lastrowid


def register(db, service, actor, device, path, label, permissions, rid):
    target = manage_device(db, service, actor, device)
    wid, at = str(uuid.uuid4()), now()
    db.execute("""INSERT INTO workspaces(workspace_id,instance_id,issuer,device_id,owner,subject,manager,
        requested_path,label,permissions,status,revision,registered_at,updated_at,tenant)
        VALUES(?,?,?,?,?,?,?,?,?,?,'pending',1,?,?,?)""", (wid, service.instance, actor.issuer, device,
        target["owner"], target["owner"], actor.subject, path, label, ",".join(permissions), at, at,
        canonical_tenant(actor)))
    row = workspace(db, wid)
    record(db, row, "management_approved", rid)
    return row


def registration(row):
    return {"workspaceId": row["workspace_id"], "owner": row["owner"], "subject": row["subject"],
            "requestedPath": row["requested_path"], "permissions": row["permissions"].split(",")}


def view(db, row):
    root_status = workspace_roots.binding(db, row["workspace_id"])[0] if row["status"] == "active" else row["status"]
    return {"rootStatus": root_status, **registration(row), "deviceId": row["device_id"], "instanceId": row["instance_id"],
            "issuer": row["issuer"], "approvedBy": row["manager"], "label": row["label"],
            "canonicalRoot": row["canonical_root"], "status": row["status"], "revision": row["revision"],
            "registeredAt": row["registered_at"], "updatedAt": row["updated_at"]}


def managed(db, service, actor, wid):
    row = workspace(db, wid)
    if (row is None or row["instance_id"] != service.instance or row["issuer"] != actor.issuer
            or row["manager"] != actor.subject or row["tenant"] != canonical_tenant(actor)):
        raise Refusal(404, "workspace_not_found")
    return row


def transition(db, row, status, reason, rid=None, confirmation=None, root=None):
    at = now()
    db.execute("""UPDATE workspaces SET status=?, updated_at=?, canonical_root=COALESCE(?,canonical_root)
                  WHERE workspace_id=?""", (status, at, root, row["workspace_id"]))
    result = workspace(db, row["workspace_id"])
    record(db, result, reason, rid, confirmation)
    return result


def reject_unfinished(db):
    for row in db.execute("""SELECT * FROM workspaces WHERE status='pending' AND workspace_id NOT IN
                          (SELECT workspace_id FROM workspace_updates)""").fetchall():
        transition(db, row, "rejected", "server_restarted")


def revoke_device(db, device):
    for row in db.execute("SELECT * FROM workspaces WHERE device_id=? AND status IN ('active','pending')",
                          (device,)).fetchall():
        retire(db, row, "device_revoked")


def retire(db, row, reason, rid=None):
    drains.retire_grant(db, row["workspace_id"])
    db.execute("DELETE FROM workspace_updates WHERE workspace_id=?", (row["workspace_id"],))
    m16.revoke_workspace_calls(db, row["workspace_id"], reason)
    return transition(db, row, "revoked", reason, rid)


def fields(body, create):
    from ..agent_protocol import PERMISSIONS, identifier, valid_path

    required = {"deviceId", "path", "label", "permissions"} if create else {"label", "permissions"}
    if (not body or body.keys() - required or (create and
            (body.keys() != required or not identifier(body["deviceId"]) or not valid_path(body["path"])))):
        raise Refusal(400, "invalid_workspace_fields")
    label = body.get("label")
    if "label" in body and (not isinstance(label, str) or not label.strip() or not label.isprintable() or len(label) > 100):
        raise Refusal(400, "invalid_label")
    perms = body.get("permissions")
    if "permissions" in body:
        if not isinstance(perms, list) or not perms or any(p not in PERMISSIONS for p in perms) or len(set(perms)) != len(perms):
            raise Refusal(400, "invalid_permissions")
        perms = [p for p in PERMISSIONS if p in perms]
    return label, perms


class RegistrationRefused(Refusal):
    def __init__(self, row, reason):
        super().__init__(409, reason)
        self.details = {"workspaceId": row["workspace_id"], "status": row["status"], "revision": row["revision"]}


def apply_update(db, row, label, permissions, reconfirm, rid):
    db.execute("""UPDATE workspaces SET label=?,permissions=?,status=?,revision=revision+1,updated_at=?
                  WHERE workspace_id=?""", (label, permissions, "pending" if reconfirm else "active",
                                             now(), row["workspace_id"]))
    current = workspace(db, row["workspace_id"])
    record(db, current, "management_approved" if reconfirm else "label_updated", rid)
    return current


async def confirm(service, grant, row, rid, *, explicit=False):
    failure = None
    try:
        options = {"explicit": True} if explicit else {}
        reply = await service.channels.confirm(grant, row, rid, **options)
        reason = reply["confirmation"].get("reason")
    except DeviceError as exc:
        reply, reason = None, str(exc)
    except (Refusal, SafetyError, OSError, sqlite3.Error, asyncio.CancelledError) as exc:
        failure, reply = exc, None
        reason = ("authorization_refused" if isinstance(exc, Refusal) and exc.status < 500
                  else "confirmation_unavailable")
    if explicit:
        # Security observations use their own bounded correlation. Even a
        # timeout/error response must not disclose registration data to an
        # expired management caller.
        await grant.recheck()
    service.channels.admissions.changed(row["workspace_id"])
    with service.session(write=True) as (db, _):
        current = managed(db, service, grant.actor, row["workspace_id"])
        if current["revision"] != row["revision"] or current["status"] != ("active" if explicit else "pending"):
            raise RegistrationRefused(current, "registration_superseded")
        if not reason:
            try:
                target = manage_device(db, service, grant.actor, row["device_id"])
                grant.actor.require_live()
                if (target["epoch"] != reply["epoch"] or target["owner"] != current["subject"]
                        or registration(current) != registration(row) or current["device_id"] != row["device_id"]):
                    reason = "registration_superseded"
            except Refusal as exc:
                failure, reason = exc, "authorization_refused"
        if not reason and current["canonical_root"] and current["canonical_root"] != reply["confirmation"]["canonicalRoot"]:
            reason = "canonical_root_changed"
        first = current["revision"] == 1 and current["canonical_root"] is None and not explicit
        state, expected = workspace_roots.binding(db, current["workspace_id"])
        observed = reply["confirmation"].get("rootIdentity") if reply else None
        if not reason and not first:
            if observed is None and (explicit or state == "confirmed"):
                reason = "root_identity_unsupported"
            elif state == "invalid" or (state == "confirmed" and expected != observed):
                reason = "workspace_reregistration_required"
        if state == "confirmed" and reason in ("root_missing", "not_directory",
                                               "canonical_root_changed", "workspace_reregistration_required"):
            workspace_roots.invalidate(db, current["workspace_id"])
            reason = "workspace_reregistration_required"
        updating = db.execute("SELECT 1 FROM workspace_updates WHERE workspace_id=?",
                              (current["workspace_id"],)).fetchone()
        if updating and reason and reason not in ("workspace_reregistration_required", "canonical_root_changed"):
            if failure is not None:
                raise failure
            raise Refusal(503, "workspace_confirmation_pending")
        if updating:
            db.execute("DELETE FROM workspace_updates WHERE workspace_id=?", (current["workspace_id"],))
        if explicit:
            if not reason and state == "needs_confirmation":
                seq = record(db, current, "root_confirmed", rid, reply)
                db.execute("""UPDATE workspace_roots SET state='confirmed',root_identity=?,source_event=?
                              WHERE workspace_id=? AND state='needs_confirmation'""",
                           (workspace_roots.encode(observed), seq, current["workspace_id"]))
        else:
            current = transition(db, current, "rejected" if reason else "active", reason or "agent_confirmed",
                                 rid, reply, reply["confirmation"]["canonicalRoot"] if not reason else None)
            if first and not reason:
                seq = db.execute("SELECT last_insert_rowid()").fetchone()[0]
                workspace_roots.insert(db, current, "confirmed" if observed is not None else "needs_confirmation",
                                       observed, seq)
        result = view(db, current)
    if reason == 'workspace_reregistration_required':
        service.channels.cleanup_invalid_root(service.channels.peers.get(row['device_id']), row['workspace_id'])
    if failure is not None:
        raise failure
    if reason:
        raise RegistrationRefused(current, reason)
    return result


async def management(service, grant, method, wid, device, body, rid, after=None):
    actor = grant.actor
    explicit = method == "CONFIRM_ROOT"
    notify = False
    with service.session(write=method != "GET") as (db, _):
        actor.require_live()
        if method == "POST":
            label, perms = fields(body, True)
            row = register(db, service, actor, body["deviceId"], body["path"], label, perms, rid)
        elif method == "GET" and wid is None:
            manage_device(db, service, actor, device)
            rows = db.execute("""SELECT * FROM workspaces WHERE device_id=? AND instance_id=? AND issuer=?
                                 AND manager=? AND tenant=? AND workspace_id>? ORDER BY workspace_id LIMIT 33""",
                              (device, service.instance, actor.issuer, actor.subject, canonical_tenant(actor),
                               after or "")).fetchall()
            page = {"workspaces": [view(db, row) for row in rows[:32]]}
            if len(rows) > 32:
                page["nextCursor"] = rows[31]["workspace_id"]
            return page
        else:
            row = managed(db, service, actor, wid)
            if method == "GET":
                return view(db, row)
            if method == "DELETE":
                if row["status"] != "revoked":
                    service.channels.admissions.changed(wid)
                    row = retire(db, row, "management_revoked", rid)
                    notify = True
            else:
                update = db.execute("SELECT request_id FROM workspace_updates WHERE workspace_id=?", (wid,)).fetchone()
                if row["status"] != "active" and not (method == "PATCH" and update and row["status"] == "pending"):
                    raise RegistrationRefused(row, "workspace_not_active")
                manage_device(db, service, actor, row["device_id"])
                if explicit:
                    if body:
                        raise Refusal(400, "invalid_confirm_root_fields")
                    if workspace_roots.binding(db, wid)[0] == "invalid":
                        raise RegistrationRefused(row, "workspace_reregistration_required")
                else:
                    label, perms = fields(body, False)
                    label = label or row["label"]
                    permissions = ",".join(perms) if perms else row["permissions"]
                    changed = permissions != row["permissions"]
                    if update:
                        if changed or label != row["label"] or perms is None:
                            raise RegistrationRefused(row, "workspace_update_pending")
                        rid = update["request_id"]  # Keep the approved proposal and its confirmation correlated.
                    elif changed:
                        service.channels.admissions.changed(wid)
                        trusted = workspace_roots.binding(db, wid)[0] == "confirmed"
                        if trusted:
                            service.channels.require_root_capability(row)
                            db.execute("INSERT INTO workspace_updates VALUES(?,?)", (wid, rid))
                        notify = True
                        drains.retire_grant(db, wid)
                        row = apply_update(db, row, label, permissions, True, rid)
                    else:
                        if label != row["label"]:
                            service.channels.admissions.changed(wid)
                            row = apply_update(db, row, label, permissions, False, rid)
                        if not drains.waiting(db, row["device_id"], wid):
                            return view(db, row)
    if explicit:
        return await confirm(service, grant, row, rid, explicit=True)
    if method != "POST":
        await service.channels.forget_workspace(row["device_id"], wid, notify=notify)
        if method == "DELETE" or row["status"] == "active":
            with service.session() as (db, _):
                current = managed(db, service, actor, wid)
                actor.require_live()
                if (current["revision"], current["status"]) != (row["revision"], row["status"]):
                    raise RegistrationRefused(current, "registration_superseded")
                result = view(db, current)
                if method == "DELETE":
                    result.update(previousGrantRevoked=True, cleanupConfirmed=True)
                return result
    return await confirm(service, grant, row, rid)
