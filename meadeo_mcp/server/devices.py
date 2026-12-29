"""Management grants, transactional redemption and device authorization."""
import hmac
import os
import secrets
import time
import uuid

from ..agent_protocol import audit, check_pairing, identifier, secret
from ..security import SafetyError
from . import leases, m16
from .config import version_one
from .identity import digest
from .oauth import Refusal

from .resources import DEVICES, canonical_tenant, manage_device, service_key


def bearer(headers, prefix):
    values = headers.getlist("authorization")
    if len(values) == 1:
        scheme, _, value = values[0].partition(" ")
        if scheme.lower() == "bearer" and secret(value, prefix):
            return value
    raise Refusal(401, "Invalid credential")


def create(db, service, actor, body):
    name, owner, ttl = body.get("name"), body.get("owner"), body.get("ttlSeconds", 300)
    if (set(body) - {"name", "owner", "ttlSeconds"} or type(ttl) is not int or not 1 <= ttl <= 300
            or any(not isinstance(s, str) or not s.strip() or not s.isprintable() or len(s) > limit
                   for s, limit in ((name, 100), (owner, 255)))):
        raise Refusal(400, "Invalid name, target owner or grant lifetime")
    grant_id = str(uuid.uuid4())
    token = "mp_" + secrets.token_urlsafe(32)
    expires = int(time.time()) + ttl
    db.execute("""INSERT INTO pairings(grant_id,digest,issuer,issued_by,owner,name,instance_id,origin,expires_at,status,tenant)
        VALUES (?,?,?,?,?,?,?,?,?, 'active',?)""",
               (grant_id, digest(token), actor.issuer, actor.subject, owner, name,
                service.instance, service.settings.origin, expires, canonical_tenant(actor)))
    return {"schemaVersion": 1, "kind": "pairing", "grantId": grant_id, "origin": service.settings.origin,
            "instanceId": service.instance, "expiresAt": expires, "token": token}


def redeem(service, headers, body):
    token = bearer(headers, "mp_")
    if (not version_one(body) or set(body) != {"schemaVersion", "instanceId", "origin", "grantId"}
            or not identifier(body["grantId"]) or body["instanceId"] != service.instance
            or body["origin"] != service.settings.origin):
        raise Refusal(401, "Invalid pairing binding")
    with service.session(write=True) as (db, _):
        consumed = db.execute("""UPDATE pairings SET status='consumed' WHERE grant_id=? AND digest=?
            AND instance_id=? AND origin=? AND issuer=? AND expires_at>? AND status='active'
            AND tenant<>'' RETURNING owner""",
            (body["grantId"], digest(token), *service_key(service), time.time())).fetchone()
        if consumed is None:
            raise Refusal(401, "Pairing grant unavailable")
        device_id = str(uuid.uuid4())
        credential = "md_" + secrets.token_urlsafe(32)
        db.execute("INSERT INTO devices VALUES (?,?)", (device_id, consumed["owner"]))
        db.execute("INSERT INTO device_channels(device_id,grant_id,credential_digest) VALUES (?,?,?)",
                   (device_id, body["grantId"], digest(credential)))
    audit("device.paired", grantId=body["grantId"], deviceId=device_id)
    return {"schemaVersion": 1, "origin": service.settings.origin, "instanceId": service.instance,
            "kind": "device", "deviceId": device_id, "token": credential}


def authorize_channel(service, headers):
    token = bearer(headers, "md_")
    ids = headers.getlist("x-meadeo-device")
    if (len(ids) != 1 or not identifier(ids[0]) or headers.getlist("x-meadeo-instance") != [service.instance]):
        raise Refusal(401, "Invalid device binding")
    with service.session(write=True) as (db, _):
        row = db.execute(DEVICES + " AND p.tenant<>'' AND d.device_id=?", (*service_key(service), ids[0])).fetchone()
        if not row or not hmac.compare_digest(row["credential_digest"], digest(token)):
            raise Refusal(401, "Invalid device credential")
        epoch = row["epoch"] + 1
        leases.acquire(db, ids[0], epoch)
        db.execute("UPDATE device_channels SET epoch=? WHERE device_id=?", (epoch, ids[0]))
    return {"schemaVersion": 1, "deviceId": ids[0], "epoch": epoch}


def manage(service, actor, path, body):
    with service.session(write=True) as (db, _):
        if path == b"/api/v1/devices/show":
            if set(body) != {"deviceId", "includeLeases"} or type(body["includeLeases"]) is not bool:
                raise Refusal(400, "Invalid device query")
            row = manage_device(db, service, actor, body["deviceId"], include_revoked=True)
            peer = service.channels.peers.get(row["device_id"])
            online = service.channels.available(peer, row["epoch"])
            result = {"deviceId": row["device_id"], "name": row["name"], "epoch": row["epoch"],
                      "status": "online" if online else "offline"}
            if body["includeLeases"]:
                result["leases"] = leases.history(db, row["device_id"])
        elif path == b"/api/v1/devices/pairings":
            result = create(db, service, actor, body)
        elif path == b"/api/v1/devices/revoke-pairing":
            if set(body) != {"grantId"} or not identifier(body["grantId"]):
                raise Refusal(400, "Invalid grant identifier")
            updated = db.execute("""UPDATE pairings SET status='revoked' WHERE grant_id=? AND status='active'
                AND instance_id=? AND origin=? AND issuer=? AND issued_by=? AND tenant=?""",
                (body["grantId"], *service_key(service), actor.subject, canonical_tenant(actor)))
            if updated.rowcount != 1:
                raise Refusal(404, "Active grant unavailable")
            result = {**body, "revoked": True}
        elif path == b"/api/v1/devices/revoke":
            if set(body) != {"deviceId"} or not identifier(body["deviceId"]):
                raise Refusal(400, "Invalid device identifier")
            from .workspaces import revoke_device
            manage_device(db, service, actor, body["deviceId"], include_revoked=True)
            service.channels.admissions.changed(body["deviceId"])
            db.execute("UPDATE device_channels SET revoked=1 WHERE device_id=?", (body["deviceId"],))
            leases.retire(db, "revoked", body["deviceId"])
            from . import offline
            offline.expire(db, body["deviceId"])
            revoke_device(db, body["deviceId"])
            m16.on_device_revoked(db, body["deviceId"])
            result = {**body, "revoked": True}
        else:
            raise Refusal(404, "Unknown device endpoint")
    if "token" in result:
        audit("pairing.created", grantId=result["grantId"])
    return result


def admin_cli(home, args):
    from .admin import admin_request
    from .state import PROFILE, ROLE_MARKERS, exists, open_home, publish, read_json

    if read_json(home.fd, PROFILE).get("authMode") != "oauth":
        raise SafetyError("Device management requires formal OAuth")
    if args.operation == "show":
        return admin_request(home, args.url, "POST", "/api/v1/devices/show",
                             {"deviceId": args.id, "includeLeases": args.include_leases}, response_limit=32768)
    if args.operation != "create-pairing":
        grant = args.operation == "revoke-pairing"
        path = "/api/v1/devices/" + ("revoke-pairing" if grant else "revoke")
        return admin_request(home, args.url, "POST", path, {"grantId" if grant else "deviceId": args.id})
    owner = args.owner_subject or os.environ.get("MEADEO_PAIRING_OWNER_SUBJECT")
    if not owner:
        raise SafetyError("An explicit owner subject is required")
    with open_home(args.output.parent, "handoff") as dest, dest.lock():
        if args.output.name.casefold() in ROLE_MARKERS or exists(dest.fd, args.output.name):
            raise SafetyError("Pairing output must be a new handoff file")
        result = admin_request(home, args.url, "POST", "/api/v1/devices/pairings",
                               {"name": args.name, "owner": owner, "ttlSeconds": args.ttl_seconds})
        check_pairing(result, args.url)
        try:
            publish(dest.fd, args.output.name, result, strict=True)
        except (OSError, SafetyError):
            raise SafetyError("Unable to publish pairing file. Revoke grant " + result["grantId"]) from None
    return {k: result[k] for k in ("grantId", "expiresAt", "origin", "instanceId")}
