"""Principal, device and workspace ACL checks shared by management and MCP."""
from dataclasses import dataclass
from enum import Enum

from ..agent_protocol import identifier
from ..oauth import ADMIN_SCOPE, MCP_SCOPE
from .oauth import Refusal
from . import workspace_roots

PAIRED_DEVICES = """SELECT d.device_id, d.owner, c.epoch, c.credential_digest, p.name, p.issued_by
    FROM devices d JOIN device_channels c USING(device_id) JOIN pairings p USING(grant_id)
    WHERE p.status='consumed' AND p.instance_id=? AND p.origin=? AND p.issuer=? AND p.owner=d.owner"""
DEVICES = PAIRED_DEVICES + " AND c.revoked=0"

# A confirmation starts an authorization generation. Only a complete sequence
# of label-only events with identical access data extends that generation.
def _grants(root_clause, *, accounting=False):
    drain = "" if accounting else " AND NOT EXISTS (SELECT 1 FROM workspace_drains g WHERE g.workspace_id=w.workspace_id AND g.proof IS NULL)"
    return """SELECT w.*, a.revision AS generation, a.confirmation AS proof, r.root_identity
    """ + workspace_roots.BOUND + """ JOIN workspace_events a ON a.workspace_id=w.workspace_id
    WHERE """ + root_clause + """ AND w.status='active' AND a.status='active' AND a.reason='agent_confirmed'
    """ + drain + """ AND a.confirmation IS NOT NULL AND a.revision<=w.revision
    AND w.permissions=a.permissions AND w.canonical_root=a.canonical_root
    AND json_extract(a.confirmation,'$.deviceId')=w.device_id
    AND (json_type(a.confirmation,'$.confirmation.rootIdentity') IS NULL
         OR json_extract(a.confirmation,'$.confirmation.rootIdentity')=r.root_identity)
    AND json_extract(a.confirmation,'$.revision')=a.revision
    AND json_extract(a.confirmation,'$.confirmation.canonicalRoot')=w.canonical_root
    AND json_extract(a.confirmation,'$.confirmation.registration.workspaceId')=w.workspace_id
    AND json_extract(a.confirmation,'$.confirmation.registration.owner')=w.owner
    AND json_extract(a.confirmation,'$.confirmation.registration.subject')=w.subject
    AND json_extract(a.confirmation,'$.confirmation.registration.requestedPath')=w.requested_path
    AND (SELECT group_concat(value, ',') FROM json_each(a.confirmation,
        '$.confirmation.registration.permissions'))=w.permissions
    AND NOT EXISTS (SELECT 1 FROM workspace_events e WHERE e.workspace_id=w.workspace_id AND e.seq>a.seq AND e.reason!='root_confirmed'
        AND (e.reason!='label_updated' OR e.status!='active' OR e.permissions!=a.permissions
             OR e.canonical_root IS NOT a.canonical_root OR e.revision<=a.revision OR e.revision>w.revision))
    AND w.revision-a.revision=(SELECT count(DISTINCT e.revision) FROM workspace_events e
        WHERE e.workspace_id=w.workspace_id AND e.seq>a.seq AND e.reason!='root_confirmed')"""


ACTIVE_GRANTS = _grants("r.state='confirmed'")
# Invalidated by pathname observation, not a new authority. Require intact
# prior approval evidence, including the original stored directory identity.
CLEANUP_GRANTS = _grants("""r.state IN ('confirmed','invalid') AND r.root_identity IS NOT NULL
    AND json_extract(s.confirmation,'$.confirmation.rootIdentity')=r.root_identity""")

# Internal ACK / negative observation only. Never use for dispatch, routing, or reads.
INVALID_START_OBSERVATIONS = _grants("""r.state='invalid' AND r.root_identity IS NOT NULL
    AND json_extract(s.confirmation,'$.confirmation.rootIdentity')=r.root_identity""", accounting=True)


class DeviceError(Exception):
    pass


class Scope(Enum):
    NONE = "none"
    PROFILE = "profile"
    OWNED_DEVICES = "owned_devices"
    CALLS = "calls"
    DEVICE = "device"
    WORKSPACE = "workspace"


SINGLE_TENANT = "__single__"


def canonical_tenant(actor):
    """Canonical business tenant, or an issuer-declared explicit single-tenant scope."""
    tenant = getattr(actor, "tenant", "") or ""
    if tenant == "" and getattr(actor, "single_tenant", False) is True:
        return SINGLE_TENANT
    if (not isinstance(tenant, str) or not tenant or len(tenant) > 128 or not tenant.isprintable()
            or tenant != tenant.strip() or "\0" in tenant):
        raise DeviceError("resource_forbidden")
    return tenant


def service_key(service):
    return service.instance, service.settings.origin, service.settings.issuer


def principal(service, actor, scope, admin=False):
    settings = service.settings
    if (not actor or actor.issuer != settings.issuer or not actor.subject or scope not in actor.scopes
            or actor.audience != (settings.admin_audience if admin else settings.resource)):
        raise DeviceError("resource_forbidden")
    actor.require_live()


def visible_devices(db, service, actor, *, admin=False, device=None, scope=MCP_SCOPE, include_revoked=False):
    principal(service, actor, ADMIN_SCOPE if admin else scope, admin)
    column = "p.issued_by" if admin else "d.owner"
    paired = PAIRED_DEVICES if admin and include_revoked else DEVICES
    query = paired + f" AND p.tenant=? AND {column}=?"
    args = (*service_key(service), canonical_tenant(actor), actor.subject)
    if device is not None:
        query += " AND d.device_id=?"
        args += (device,)
    return db.execute(query + " ORDER BY d.device_id", args).fetchall()


def manage_device(db, service, actor, device, *, include_revoked=False):
    if not identifier(device):
        raise Refusal(400, "invalid_device_id")
    rows = visible_devices(db, service, actor, admin=True, device=device, include_revoked=include_revoked)
    if not rows:
        raise Refusal(404, "device_not_found")
    return rows[0]


@dataclass(frozen=True)
class ResourceRef:
    """Persist these bindings with a future call. A result reader supplies only their principal."""
    instance: str
    issuer: str
    subject: str
    scope: Scope
    device: str
    workspace: str | None = None
    permission: str | None = None
    workspace_revision: int | None = None

    search_epoch: int | None = None
    process_epoch: int | None = None

    cleanup_only: bool = False
    context_id: str | None = None
    target_version: int | None = None

    @property
    def grants(self):
        return CLEANUP_GRANTS if self.cleanup_only and self.process_epoch is not None else ACTIVE_GRANTS

    @classmethod
    def process(cls, db, service, actor, args, *, cleanup=False, context=None):
        principal(service, actor, 'process:exec')
        sql = '''SELECT d.workspace_revision,d.epoch FROM process_routes r
            JOIN calls c ON r.start_call=c.call_id JOIN call_details d USING(call_id)
            WHERE r.session_id=? AND c.actor=? AND c.device_id=? AND d.workspace_id=?
            AND d.instance_id=? AND d.issuer=? AND d.tool='start_process' AND d.permission='exec'
            AND c.tenant=? AND d.tenant=? '''
        tenant = canonical_tenant(actor)
        params = [args['session_id'], actor.subject, args['deviceId'], args['workspaceId'],
                  service.instance, actor.issuer, tenant, tenant]
        context_id = target_version = None
        if context is not None:
            context_id, target_version = context
            sql += " AND EXISTS (SELECT 1 FROM m16_calls mc WHERE mc.call_id=c.call_id AND mc.context_id=? AND mc.target_version=?)"
            params += [context_id, target_version]
        row = db.execute(sql, params).fetchone()
        if row is None:
            raise DeviceError('process_session_not_found')
        return cls(service.instance,actor.issuer,actor.subject,Scope.WORKSPACE,args['deviceId'],args['workspaceId'],
                   'exec',row['workspace_revision'],process_epoch=row['epoch'],cleanup_only=cleanup,
                   context_id=context_id,target_version=target_version)

    @classmethod
    def search(cls, db, service, actor, sid, *, context=None):
        principal(service, actor, "files:read")
        sql = """SELECT c.device_id,d.workspace_id,d.workspace_revision,d.epoch
            FROM search_routes s JOIN calls c ON c.call_id=s.start_call JOIN call_details d USING(call_id)
            WHERE s.search_id=? AND c.actor=? AND d.instance_id=? AND d.issuer=? AND d.tool='start_search'
            AND d.permission='read' AND d.state='succeeded' AND c.tenant=? AND d.tenant=?"""
        tenant = canonical_tenant(actor)
        params = [sid, actor.subject, service.instance, actor.issuer, tenant, tenant]
        context_id = target_version = None
        if context is not None:
            context_id, target_version = context
            sql += " AND EXISTS (SELECT 1 FROM m16_calls mc WHERE mc.call_id=c.call_id AND mc.context_id=? AND mc.target_version=?)"
            params += [context_id, target_version]
        row = db.execute(sql, params).fetchone()
        if row is None:
            raise DeviceError("search_not_found")
        ref = cls(service.instance,actor.issuer,actor.subject,Scope.WORKSPACE,row["device_id"],
                  row["workspace_id"],"read",row["workspace_revision"],row["epoch"],
                  context_id=context_id,target_version=target_version)
        ref.authorize(db,service,actor)
        return ref

    @classmethod
    def bind(cls, service, actor, scope, arguments, permission=None):
        return cls(service.instance, actor.issuer, actor.subject, scope, arguments.get("deviceId"),
                   arguments.get("workspaceId"), permission)

    def authorize(self, db, service, actor):
        if (not actor or self.instance != service.instance or self.issuer != actor.issuer
                or self.subject != actor.subject or not identifier(self.device)):
            raise DeviceError("device_not_found")
        required = MCP_SCOPE
        if self.scope == Scope.WORKSPACE:
            required = {"read": "files:read", "write": "files:write", "exec": "process:exec"}.get(self.permission)
            if not required or not identifier(self.workspace):
                raise DeviceError("workspace_forbidden")
        elif self.scope != Scope.DEVICE or self.workspace is not None or self.permission is not None:
            raise DeviceError("resource_forbidden")
        rows = visible_devices(db, service, actor, device=self.device, scope=required)
        if not rows:
            raise DeviceError("device_not_found")
        if self.scope == Scope.WORKSPACE:
            if not self.cleanup_only and self.workspace_revision is not None and (self.workspace, self.workspace_revision) in service.channels.root_holds:
                raise DeviceError("workspace_reregistration_required")
            row = db.execute("""SELECT status,permissions,canonical_root,revision FROM workspaces WHERE workspace_id=?
                AND device_id=? AND instance_id=? AND issuer=? AND owner=? AND subject=? AND manager=? AND tenant=?""",
                (self.workspace, self.device, self.instance, self.issuer, rows[0]["owner"], self.subject,
                 rows[0]["issued_by"], canonical_tenant(actor))).fetchone()
            if row is None:
                raise DeviceError("workspace_not_found")
            if row["status"] != "active" or not row["canonical_root"] or self.permission not in row["permissions"].split(","):
                raise DeviceError("workspace_forbidden")
            if self.workspace_revision is not None and not db.execute(
                    f"SELECT 1 FROM ({self.grants}) WHERE workspace_id=? AND ? BETWEEN generation AND revision",
                    (self.workspace, self.workspace_revision)).fetchone():
                if workspace_roots.binding(db, self.workspace)[0] == "invalid":
                    raise DeviceError("workspace_reregistration_required")
                raise DeviceError("workspace_revision_changed")
        if self.search_epoch is not None and self.search_epoch != rows[0]["epoch"]:
            raise DeviceError("search_session_lost")
        if self.process_epoch is not None and self.process_epoch != rows[0]['epoch']:
            raise DeviceError('process_session_lost')
        return rows[0]
