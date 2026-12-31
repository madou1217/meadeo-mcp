"""Private local handoff and direct HTTP client for bootstrap administrators."""
import http.client
import json
import os
from urllib.parse import urlencode, urlsplit

from ..security import SafetyError
from .config import LEVELS, version_one
from .identity import credential
from .state import (CREDENTIAL, PROFILE, REF, exists, home_path, open_home, publish,
                    read_json)


def profile(origin):
    return {"schemaVersion": 1, "authMode": "bootstrap", "origin": origin, "credentialRef": REF}


def import_profile(path, source, origin):
    path, source = home_path(path), home_path(source)
    if path == source or path in source.parents or source in path.parents:
        raise SafetyError("Server and admin homes must be disjoint")
    with open_home(source, "server") as server:
        if not exists(server.fd, "server.json") or not exists(server.fd, "server.sqlite3"):
            raise SafetyError("Source is not an initialized server home")
        from .config import Settings
        if Settings.parse(read_json(server.fd, "server.json")).issuer:
            raise SafetyError("Bootstrap import disabled for OAuth")
        handoff = credential(server, origin)
    with open_home(path, "admin", create=True) as admin, admin.lock(), admin.private(create=True) as private:
        if exists(admin.fd, PROFILE) or exists(private, CREDENTIAL):
            raise SafetyError("Admin profile or credential already exists")
        publish(private, CREDENTIAL, handoff)
        try:
            publish(admin.fd, PROFILE, profile(origin))
        except BaseException:
            # If the profile was published before a directory sync error, keep
            # its corresponding credential. An incomplete import fails closed.
            if not exists(admin.fd, PROFILE):
                os.unlink(CREDENTIAL, dir_fd=private)
                os.fsync(private)
            raise


def admin_request(home, origin, method, path, payload=None, *, workspace=False, response_limit=4096, host_home=None):
    saved = read_json(home.fd, PROFILE)
    from ..oauth import connection
    if saved.get("authMode") == "oauth":
        from ..oauth_client import access_token
        token = access_token(home, origin)
    else:
        if not version_one(saved) or saved != profile(origin):
            raise SafetyError("Invalid admin profile, origin or credential reference")
        token = credential(home, origin)["token"]
    # HTTPConnection opens only this socket. No proxy discovery or redirect
    # handler participates in a credential-bearing request.
    url = urlsplit(origin)
    limit = 1024 * 1024 if workspace else response_limit
    conn = connection(url, 18 if workspace else 8 if path == "/api/v1/devices/revoke" else 5)
    try:
        headers = {"Host": url.netloc, "Authorization": "Bearer " + token}
        body = None
        if host_home is not None:
            from ..host_adapter import sign_headers
            with open_home(host_home,"client") as host:
                headers.update(sign_headers(host,method,path.split('?')[0],b'',origin=origin))
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        if response.status == 409 and workspace:
            from ..agent_protocol import identifier
            try:
                refusal = json.loads(response.read(1024))
            except ValueError:
                refusal = {}
            if isinstance(refusal, dict) and identifier(refusal.get("workspaceId")):
                raise SafetyError(f"Management request refused (HTTP 409) " + json.dumps(refusal))
        if response.status == 503:
            try:
                reason = json.loads(response.read(1024)).get("error")
            except (ValueError, AttributeError):
                reason = None
            if reason == "workspace_invalidation_unconfirmed":
                raise SafetyError("Management request unconfirmed (HTTP 503): workspace_invalidation_unconfirmed; "
                                  "previous grant revoked; cleanup unconfirmed; retry the same request")
            if reason == "workspace_confirmation_pending":
                raise SafetyError(f"Management request unconfirmed (HTTP 503): {reason}; retry the same request")
        if response.status != 200:
            raise SafetyError(f"Management request refused (HTTP {response.status})")
        raw = response.read(limit + 1)
    except http.client.HTTPException:
        raise SafetyError("Invalid management HTTP response") from None
    finally:
        conn.close()
    try:
        if len(raw) > limit:
            raise ValueError()
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid management response") from None


def signed_admin_request(home, origin, method, path, payload, *, idempotency_key="",
                         target_version=None, timeout=15, response_limit=65536, host_home=None):
    """Send one host-context-signed management request and return (status, object).

    The exact serialized bytes are signed, so this helper never delegates body
    serialization to a second call site. Non-2xx JSON bodies are returned for
    stable control errors; transport and framing failures still fail closed.
    """
    saved = read_json(home.fd, PROFILE)
    if saved.get("authMode") != "oauth":
        raise SafetyError("Signed control requests require a formal OAuth admin profile")
    from ..host_adapter import sign_headers
    from ..oauth import connection
    from ..oauth_client import access_token

    token = access_token(home, origin)
    url = urlsplit(origin)
    if timeout is None or not 1 <= timeout <= 120:
        raise SafetyError("Invalid management timeout")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signed = sign_headers(host_home or home, method, path, body, target_version=target_version,
                          idempotency_key=idempotency_key, origin=origin)
    headers = {"Host": url.netloc, "Authorization": "Bearer " + token,
               "Content-Type": "application/json", **signed}
    conn = connection(url, timeout)
    try:
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        raw = response.read(response_limit + 1)
        status = response.status
    except http.client.HTTPException:
        raise SafetyError("Invalid management HTTP response") from None
    finally:
        conn.close()
    if len(raw) > response_limit:
        raise SafetyError("Management response too large")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        if 200 <= status < 300:
            raise SafetyError("Invalid management response") from None
        data = {"error": "http_" + str(status)}
    if not isinstance(data, dict):
        if 200 <= status < 300:
            raise SafetyError("Invalid management response")
        data = {"error": "http_" + str(status)}
    return status, data


def configure(home, args):
    if args.key != "logLevel":
        raise SafetyError("Unknown dynamic config key")
    put = args.operation == "set"
    if put and args.value not in LEVELS:
        raise SafetyError("Invalid logLevel")
    obj = admin_request(home, args.url, "PUT" if put else "GET", "/api/v1/config/logLevel",
                        {"value": args.value} if put else None)
    try:
        if (set(obj) != {"key", "value"} or obj["key"] != args.key
                or obj["value"] not in LEVELS or (put and obj["value"] != args.value)):
            raise ValueError()
    except (ValueError, TypeError, RecursionError):
        raise SafetyError("Invalid configuration response") from None
    return obj["value"]


def workspace_cli(home, args):
    from ..agent_protocol import identifier

    if read_json(home.fd, PROFILE).get("authMode") != "oauth":
        raise SafetyError("Workspace management requires formal OAuth")
    base = "/api/v1/workspaces"
    if args.operation == "list":
        filters = {"deviceId": args.device}
        records = []
        while True:
            page = admin_request(home, args.url, "GET", base + "?" + urlencode(filters), workspace=True)
            if not isinstance(page, dict) or not isinstance(page.get("workspaces"), list):
                raise SafetyError("Invalid workspace page")
            records.extend(page["workspaces"])
            if "nextCursor" not in page:
                return {"workspaces": records}
            cursor = page["nextCursor"]
            if not identifier(cursor) or cursor <= filters.get("after", ""):
                raise SafetyError("Invalid workspace cursor")
            filters["after"] = cursor
    if args.operation == "add":
        return admin_request(home, args.url, "POST", base,
                             {"deviceId": args.device, "path": args.path, "label": args.label,
                              "permissions": args.permissions.split(",")}, workspace=True)
    if not identifier(args.id):
        raise SafetyError("Invalid workspace identifier")
    path = base + "/" + args.id
    if args.operation == "locks":
        return admin_request(home, args.url, "GET", path + "/locks", workspace=True)
    if args.operation == "confirm-root":
        return admin_request(home, args.url, "POST", path + "/confirm-root", {}, workspace=True)
    if args.operation == "update":
        body = {}
        if args.label is not None:
            body["label"] = args.label
        if args.permissions is not None:
            body["permissions"] = args.permissions.split(",")
        return admin_request(home, args.url, "PATCH", path, body, workspace=True)
    return admin_request(home, args.url, "DELETE" if args.operation == "revoke" else "GET", path, workspace=True)


def host_cli(home, args):
    if args.operation == "register-adapter":
        return admin_request(home, args.url, "POST", "/api/v1/host/adapters",
                             {"adapterId": args.id, "publicKey": args.public_key,
                              "hostUser": args.host_user, "hostSpace": args.host_space,
                              "allowedUsers": args.allowed_user or None,
                              "allowedSpaces": args.allowed_space or None})
    if args.operation == "list-adapters":
        return admin_request(home, args.url, "GET", "/api/v1/host/adapters")
    raise SafetyError("Unknown host administration operation")
