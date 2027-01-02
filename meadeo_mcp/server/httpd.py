"""Standalone local HTTP control plane. Each request owns its DB transaction."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import signal
import socket
import sqlite3
import sys
import time
import uuid
from urllib.parse import urlsplit

import anyio
import uvicorn
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse

from ..security import SafetyError
from ..oauth import FILE_SCOPES, ADMIN_SCOPE, CALL_SCOPE, MCP_SCOPE, META
from .oauth import Refusal, RequestGrant, Validator
from ..agent_protocol import DRAIN_PATH, RECEIPT_PATH, audit
from . import call_api, calls, devices, dispositions, drains, me_audit, m16, telemetry, workspaces, observability
from .channels import Channels
from ..workspace_tools import SCHEMAS as FILE_TOOLS
from ..agent_protocol import FILE_FRAME_LIMIT, identifier, require_channel_runtime
from .config import LEVELS, Settings, build_info
from .grants import GrantIssuer
from .protocol import ModernEndpoint
from .identity import digest, match_handoff
from .state import DATABASE, object_pairs, read_json
from .store import (SCHEMA, busy, database, identity, log_level, transaction)


class Service:
    def __init__(self, home, host, port):
        self.home = home
        self.overrides = host, port
        self.settings = self.read_settings()
        self.authority = urlsplit(self.settings.origin).netloc
        self.tls_context = resource_cert = None
        if self.settings.transport:
            from .direct_tls import material
            self.tls_context, resource_cert, _ = material(home, self.settings.origin)
            if Settings.parse(read_json(home.fd, "server.json", strict=True), *self.overrides) != self.settings:
                raise SafetyError("TLS configuration changed during startup")
        # Prepare the local trust binding and discover the issuer before SQLite
        # can perform journal recovery or we enter the writable call recovery.
        self.oauth = Validator(home, self.settings, None, resource_cert) if self.settings.issuer else None
        self.file_id = os.stat(DATABASE, dir_fd=home.fd, follow_symlinks=False)
        with database(home) as db, transaction(db, write=True):
            row = identity(db, self.settings.origin)
            self.instance = row["instance_id"]
            if self.oauth:
                self.oauth.bootstrap_digest = row["digest"]
            self.check_ready(db, row)
            workspaces.reject_unfinished(db)
            redo = dispositions.recover(self, db)
            m16.reconcile_leases(db, restart=True)
            calls.recover_unconfirmed(db)
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise SafetyError("Database integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise SafetyError("Database foreign key check failed")
        dispositions.retired(self, redo)
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.issuer = None if self.oauth else GrantIssuer(self.settings.origin, self.instance)
        self.version = {**build_info(), "schemaVersion": SCHEMA, "instanceId": self.instance}
        self.channels = Channels(self)
        # Keep WAL attached between request-owned connections. Otherwise two
        # simultaneous openers can race the last-connection WAL recovery even
        # before either reaches the process-local transaction writer gate.
        self._wal_context = database(home, anchor=True)
        self._wal_anchor = self._wal_context.__enter__()
        try:
            self._wal_anchor.execute('PRAGMA user_version').fetchone()
            self.observability = observability.Observer(self)
            self.observability.flush()
            self.telemetry = telemetry.Telemetry(self)
        except BaseException:
            self._wal_context.__exit__(*sys.exc_info())
            raise

    def read_settings(self):
        return Settings.parse(read_json(self.home.fd, "server.json"), *self.overrides)

    @contextmanager
    def session(self, write=False, *, no_wait=False):
        if self.read_settings() != self.settings:
            raise SafetyError("Static settings changed; restart required")
        current = os.stat(DATABASE, dir_fd=self.home.fd, follow_symlinks=False)
        if not os.path.samestat(current, self.file_id):
            raise SafetyError("Database file changed while serving")
        with database(self.home) as db:
            if no_wait:
                db.execute('PRAGMA busy_timeout=0')
            with transaction(db, write):
                row = identity(db, self.settings.origin)
                if row["instance_id"] != self.instance:
                    raise SafetyError("Database instance changed")
                yield db, row
        if write and hasattr(self, "observability"):
            self.observability.signal()

    def check_ready(self, db, row):
        if self.settings.issuer and row["status"] != "revoked":
            raise SafetyError("Run server migrate to disable bootstrap before serving OAuth")
        if row["status"] == "pending":
            raise SafetyError("Finish pending bootstrap issuance using server migrate")
        if row["status"] == "active":
            match_handoff(self.home, row)
        elif row["status"] != "revoked":
            raise SafetyError("Invalid issuance state")
        log_level(db)
        # Exercise write access in the ready transaction without changing rows.
        db.execute("UPDATE config SET value=value WHERE 0")

    def authorize_bootstrap(self, headers, row):
        values = headers.getlist("authorization")
        if row["status"] == "active" and len(values) == 1:
            scheme, _, token = values[0].partition(" ")
            if scheme.lower() == "bearer" and len(token) == 43 and token.isascii():
                try:
                    match_handoff(self.home, row)
                except (OSError, SafetyError):
                    pass
                else:
                    if hmac.compare_digest(digest(token), row["digest"]):
                        return
        raise Refusal(401, "Valid local admin credential required")

    def boundary(self, request):
        headers = request.headers
        if self.settings.transport:
            scheme = 'wss' if request.scope['type'] == 'websocket' else 'https'
            if (not self.tls_context or request.scope.get('scheme') != scheme
                    or tuple(request.scope.get('server') or ()) != (self.settings.host, self.settings.port)):
                raise Refusal(403, "Direct TLS listener required")
        if not request.client or not ipaddress.ip_address(request.client.host).is_loopback:
            raise Refusal(403, "Loopback connection required")
        if headers.getlist("host") != [self.authority]:
            raise Refusal(403, "Invalid Host")
        if headers.getlist("origin") not in ([], [self.settings.origin]):
            raise Refusal(403, "Invalid Origin")
        if any(k in ("forwarded", "via", "x-real-ip") or k.startswith("x-forwarded-") for k in headers):
            raise Refusal(403, "Forwarded connections are disabled")

    def ready(self):
        with self.session(write=True) as (db, row):
            self.check_ready(db, row)
            if db.execute("SELECT 1 FROM config WHERE key='diagnostic_capacity' AND value='exhausted'").fetchone():
                raise SafetyError('Diagnostic capacity exhausted')
        if getattr(getattr(self,"observability",None),"errors",0):
            raise SafetyError("Diagnostic persistence unavailable")
        return {**self.version, "live": True, "ready": True}

    @contextmanager
    def admin_session(self, headers, write=False):
        # Do not hold a SQLite write lock while waiting for the authorization server.
        actor = self.oauth.check(headers, admin=True) if self.oauth else None
        with self.session(write=write) as (db, row):
            if not self.oauth:
                self.authorize_bootstrap(headers, row)
            yield db, actor

    def check_admin(self, headers):
        with self.admin_session(headers) as (_, actor):
            return actor

    def config(self, headers, value=None):
        with self.admin_session(headers, write=value is not None) as (db, _):
            current = log_level(db)
            if value is not None:
                db.execute("UPDATE config SET value=? WHERE key='logLevel'", (value,))
        if value == "info" or (current if value is None else value) == "debug":
            print("Config read" if value is None else "Config write committed", file=sys.stderr, flush=True)
        return {"key": "logLevel", "value": current if value is None else value}

    def check_grant(self, headers):
        if self.oauth:
            method, name = headers.get("mcp-method"), headers.get("mcp-name")
            allowed = (MCP_SCOPE, CALL_SCOPE)
            if method in ("tools/list", "server/discover") or (method == "tools/call" and name in FILE_TOOLS):
                allowed += (*FILE_SCOPES, "process:exec")
            actor = self.oauth.check(headers, required=allowed)
            with self.session():
                return actor
        values = headers.getlist("authorization")
        if len(values) == 1:
            scheme, _, token = values[0].partition(" ")
            if scheme.lower() == "bearer" and self.issuer.accepts(token):
                with self.session() as (_, row):
                    if row["status"] == "active":
                        match_handoff(self.home, row)
                        return
        raise Refusal(401, "Valid local MCP grant required")


async def management_body(request, limit=1024):
    _, obj = await raw_management_body(request, limit)
    return obj


async def raw_management_body(request, limit=1024):
    lengths = request.headers.getlist("content-length")
    if ("transfer-encoding" in request.headers or len(lengths) != 1
            or not lengths[0].isascii() or not lengths[0].isdecimal()):
        raise Refusal(400, "Expected a single Content-Length")
    if len(lengths[0]) > len(str(limit)) or int(lengths[0]) > limit:
        raise Refusal(413, "Management request too large")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise Refusal(415, "Expected JSON")
    try:
        with anyio.fail_after(3):
            raw = await request.body()
        if len(raw) > limit:
            raise Refusal(413, "Management request too large")
        obj = json.loads(raw.decode(), object_pairs_hook=object_pairs)
        if not isinstance(obj, dict):
            raise ValueError
        return raw, obj
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refusal(400, "Invalid management body") from None


class Application:
    def __init__(self, service):
        self.service = service
        self.mcp = ModernEndpoint(service)
        self.drain_confirmed = False

    async def management(self, request, path):
        service = self.service
        headers = request.headers
        if request.method == "GET":
            if path == b"/healthz":
                return {**service.version, "live": True}
            if path == b"/readyz":
                return await anyio.to_thread.run_sync(service.ready)
        settings = service.settings
        if settings.issuer:
            for resource, scope in ((settings.resource, MCP_SCOPE), (settings.admin_audience, ADMIN_SCOPE)):
                if request.method == "GET" and (path == (META + urlsplit(resource).path).encode()
                                               or (resource == settings.resource and path == META.encode())):
                    return {"resource": resource, "authorization_servers": [settings.issuer],
                            "scopes_supported": [scope, CALL_SCOPE] + ([*FILE_SCOPES, "process:exec"] if scope == MCP_SCOPE else []), "bearer_methods_supported": ["header"]}
            if path == b"/api/v1/bootstrap/grants":
                raise Refusal(404, "Bootstrap grant issuance disabled")
        if not path.startswith(b"/api/v1/"):
            raise Refusal(404, "Unknown endpoint")
        if path == b"/api/v1/host/adapters" or path.startswith(b"/api/v1/host/adapters/"):
            return await self.host_adapters(request, path, headers)
        if path in (b"/api/v1/host/conversations", b"/api/v1/host/contexts/enroll",
                    b"/api/v1/host/connections"):
            return await self.host_binding(request, path, headers)
        if path in (b"/api/v1/host/webauthn/challenge", b"/api/v1/host/webauthn/register"):
            return await self.host_webauthn(request, path, headers)
        if path in (b"/api/v1/host/targets/challenge", b"/api/v1/host/targets/confirm",
                    b"/api/v1/host/targets/current"):
            return await self.host_targets(request, path, headers)
        locks_prefix = b"/api/v1/workspaces/"
        if path.startswith(locks_prefix) and path.endswith(b"/locks"):
            if not service.oauth or request.method != "GET":
                raise Refusal(404, "Unknown endpoint")
            wid = path[len(locks_prefix):-len(b"/locks")].decode("ascii", "replace")
            if not identifier(wid):
                raise Refusal(404, "Unknown endpoint")
            def inspect():
                with service.admin_session(headers) as (db, actor):
                    workspaces.managed(db, service, actor, wid)
                    return m16.lease_view(db, wid)
            return await anyio.to_thread.run_sync(inspect)
        base = b"/api/v1/workspaces"
        if path == base or path.startswith(base + b"/"):
            if not service.oauth:
                raise Refusal(404, "Unknown endpoint")
            wid = None if path == base else path[len(base)+1:].decode("ascii", "replace")
            methods = ("GET", "POST") if wid is None else ("GET", "PATCH", "DELETE")
            explicit = wid is not None and wid.endswith("/confirm-root")
            if explicit:
                wid = wid.removesuffix("/confirm-root")
                methods = ("POST",)
            if request.method not in methods or (wid is not None and not identifier(wid)):
                raise Refusal(404, "Unknown endpoint")
            actor = await anyio.to_thread.run_sync(service.check_admin, headers)
            body = {}
            if request.method in ("POST", "PATCH"):
                body = await management_body(request, limit=8192)
                actor = await anyio.to_thread.run_sync(service.check_admin, headers)
            device = request.query_params.get("deviceId")
            after = request.query_params.get("after")
            if request.method == "GET" and wid is None:
                params = request.query_params
                if (set(params) - {"deviceId", "after"} or len(params.multi_items()) != len(params)
                        or not identifier(device) or (after is not None and not identifier(after))):
                    raise Refusal(400, "invalid_workspace_list_filter")
            grant = RequestGrant(actor, service.oauth, headers, admin=True)
            if request.method == "PATCH":
                lock = service.channels.management_locks.setdefault(wid, asyncio.Lock())
                async with lock:
                    await grant.recheck()
                    return await workspaces.management(service, grant, "PATCH", wid, device, body,
                                                       request.scope["meadeo.request_id"], after)
            return await workspaces.management(service, grant, "CONFIRM_ROOT" if explicit else request.method, wid, device, body,
                                               request.scope["meadeo.request_id"], after)
        if path.startswith(b"/api/v1/devices/"):
            if not service.oauth or request.method != "POST":
                raise Refusal(404, "Unknown endpoint")
            if path == RECEIPT_PATH.encode():
                from . import calls
                token = devices.bearer(headers, "mc_")
                body = await management_body(request, limit=FILE_FRAME_LIMIT)
                if isinstance(body.get('result'),dict) and body['result'].get('code') == 'workspace_reregistration_required':
                    # Readers can still run under BEGIN IMMEDIATE. Fence only an
                    # authenticated, still-current observation before contending
                    # for the write transaction. Its dispatch guard covers crash.
                    def inspect():
                        with service.session(no_wait=True) as (db, _):
                            row, _, _ = calls.checked_file_receipt(db, service.instance, token, body)
                            if row['state'] not in ('failed','succeeded') and row['error'] != 'publication_unconfirmed' and calls.receipt_generation(db,service,row):
                                return row['workspace_id'], row['workspace_revision']
                    key = await anyio.to_thread.run_sync(inspect)
                    if key:
                        service.channels.admissions.changed(key[0])
                        service.channels.root_holds |= {key}
                def persist():
                    deadline = time.monotonic() + 3.0
                    while True:
                        try:
                            with service.session(write=True) as (db, _):
                                return calls.accept_file_receipt(db, service, token, body)
                        except sqlite3.OperationalError as exc:
                            if not busy(exc) or time.monotonic() + 0.05 >= deadline:
                                raise
                            time.sleep(0.05)
                added = await anyio.to_thread.run_sync(persist)
                peer = service.channels.peers.get(body["deviceId"])
                if peer and peer.binding["epoch"] == body["epoch"]:
                    if added and body['result'].get('code') == 'workspace_reregistration_required':
                        service.channels.cleanup_invalid_root(peer, body['workspaceId'])
                    pending = peer.pending.get(body["messageId"])
                    if pending and pending.ids["call_id"] == body["call_id"] and not pending.future.done():
                        pending.future.set_result(body["result"])
                audit("call.result" if added else "call.receipt_duplicate",
                      **{k: body[k] for k in ("call_id", "requestId", "messageId", "deviceId", "epoch", "revision", "tool")})
                return {"call_id": body["call_id"], "receiptSha256": calls.digest(body["result"])}
            if path == DRAIN_PATH.encode():
                token = devices.bearer(headers, "mc_")
                receipt = await anyio.to_thread.run_sync(drains.confirm_session, service, token, await management_body(request))
                service.channels.drain_changed(receipt["deviceId"])
                return receipt
            if path == b"/api/v1/devices/pair":
                return await anyio.to_thread.run_sync(devices.redeem, service, headers, await management_body(request))
            await anyio.to_thread.run_sync(service.check_admin, headers)
            body = await management_body(request)
            actor = await anyio.to_thread.run_sync(service.check_admin, headers)
            result = devices.manage(service, actor, path, body)
            if path == b"/api/v1/devices/revoke":
                await service.channels.revoke(result["deviceId"])
                result.update(previousGrantRevoked=True, cleanupConfirmed=True)
            return result
        request.scope["meadeo.principal"] = await anyio.to_thread.run_sync(service.check_admin, headers)
        if request.method == "GET" and path == b"/api/v1/version":
            return service.version
        if request.method == "POST" and path == b"/api/v1/bootstrap/grants":
            if await management_body(request) != {"resource": "mcp"}:
                raise Refusal(400, "Expected MCP resource")
            await anyio.to_thread.run_sync(service.check_admin, headers)
            return service.issuer.issue()
        if path == b"/api/v1/config/logLevel":
            if request.method == "GET":
                return await anyio.to_thread.run_sync(service.config, headers)
            if request.method == "PUT":
                obj = await management_body(request)
                if set(obj) != {"value"} or obj["value"] not in LEVELS:
                    raise Refusal(400, "Invalid logLevel body")
                return await anyio.to_thread.run_sync(service.config, headers, obj["value"])
        raise Refusal(404, "Unknown endpoint or configuration key")

    async def host_adapters(self, request, path, headers):
        service = self.service
        if not service.oauth:
            raise Refusal(404, "Unknown endpoint")
        prefix = b"/api/v1/host/adapters/"
        if path.startswith(prefix):
            if request.method != "DELETE":
                raise Refusal(404, "Unknown endpoint")
            adapter_id = path[len(prefix):].decode("ascii", "replace")
            if not adapter_id or not m16.safe_label(adapter_id, 64):
                raise Refusal(404, "Unknown endpoint")
            def revoke():
                with service.admin_session(headers, write=True) as (db, _):
                    return m16.revoke_adapter(db, adapter_id)
            try:
                return await anyio.to_thread.run_sync(revoke)
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
        if path != b"/api/v1/host/adapters":
            raise Refusal(404, "Unknown endpoint")
        if path == b"/api/v1/host/adapters":
            if request.method == "GET":
                def read():
                    with service.admin_session(headers) as (db, _):
                        return {"adapters": m16.adapter_view(db)}
                return await anyio.to_thread.run_sync(read)
            if request.method != "POST":
                raise Refusal(404, "Unknown endpoint")
            body = await management_body(request, limit=8192)
            if set(body) != {"adapterId", "publicKey", "hostUser", "hostSpace", "allowedUsers", "allowedSpaces"}:
                raise Refusal(400, "invalid_host_adapter")
            def register():
                with service.admin_session(headers, write=True) as (db, _):
                    return m16.register_adapter(db, body["adapterId"], body["publicKey"],
                                                body["hostUser"], body["hostSpace"],
                                                body["allowedUsers"], body["allowedSpaces"])
            try:
                return await anyio.to_thread.run_sync(register)
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None

    async def host_binding(self, request, path, headers):
        service = self.service
        if not service.oauth:
            raise Refusal(404, "Unknown endpoint")
        if path == b"/api/v1/host/conversations":
            if request.method == "GET":
                adapter = request.query_params.get("adapterId")
                if set(request.query_params) - {"adapterId"} or (adapter is not None and not m16.safe_label(adapter, 64)):
                    raise Refusal(400, "invalid_host_conversation")
                def listing():
                    with service.admin_session(headers) as (db, _):
                        return {"conversations": m16.host_conversations_view(db, adapter)}
                return await anyio.to_thread.run_sync(listing)
            if request.method != "POST":
                raise Refusal(404, "Unknown endpoint")
            body = await management_body(request, limit=4096)
            if set(body) != {"adapterId", "ttl"} or not m16.safe_label(body["adapterId"], 64) \
                    or type(body["ttl"]) is not int or not 60 <= body["ttl"] <= 3600:
                raise Refusal(400, "invalid_host_conversation")
            def create():
                with service.admin_session(headers, write=True) as (db, actor):
                    return m16.create_host_conversation(db, actor, body["adapterId"], ttl=body["ttl"])
            try:
                return await anyio.to_thread.run_sync(create)
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
        if request.method != "POST":
            raise Refusal(404, "Unknown endpoint")
        raw, body = await raw_management_body(request, 8192)
        scopes = (MCP_SCOPE, *FILE_SCOPES, "process:exec")
        def authenticate():
            return service.oauth.check(headers, required=scopes)
        await anyio.to_thread.run_sync(authenticate)
        route = path.decode("ascii")
        def act():
            with service.session(write=True) as (db, _):
                if path == b"/api/v1/host/contexts/enroll":
                    return m16.enroll_context(db, headers, "POST", route, raw, body)
                return m16.issue_host_connection(db, headers, "POST", route, raw, body)
        try:
            return await anyio.to_thread.run_sync(act)
        except m16.ContextError as exc:
            raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None

    async def host_webauthn(self, request, path, headers):
        service = self.service
        if not service.oauth or request.method != "POST":
            raise Refusal(404, "Unknown endpoint")
        scopes = (MCP_SCOPE, *FILE_SCOPES, "process:exec")
        def authenticate():
            return service.oauth.check(headers, required=scopes)
        await anyio.to_thread.run_sync(authenticate)
        route = path.decode("ascii")
        raw, body = await raw_management_body(request, 32768)
        def act():
            with service.session(write=True) as (db, _):
                ctx = m16.verify_context(db, headers, "POST", route, raw)
                if path == b"/api/v1/host/webauthn/challenge":
                    if body != {}:
                        raise m16.ContextError("invalid_webauthn_challenge", 400)
                    return m16.create_webauthn_registration_challenge(db, service, ctx)
                return m16.register_webauthn_credential(db, service, ctx, body)
        try:
            return await anyio.to_thread.run_sync(act)
        except m16.ContextError as exc:
            raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None

    async def host_targets(self, request, path, headers):
        service = self.service
        if not service.oauth:
            raise Refusal(404, "Unknown endpoint")
        scopes = (MCP_SCOPE, *FILE_SCOPES, "process:exec")
        def authenticate():
            return service.oauth.check(headers, required=scopes)
        if path == b"/api/v1/host/targets/current":
            if request.method != "GET":
                raise Refusal(404, "Unknown endpoint")
            actor = await anyio.to_thread.run_sync(authenticate)
            def current():
                with service.session(write=True) as (db, _):
                    ctx = m16.verify_context(db, headers, "GET", "/api/v1/host/targets/current", b"")
                    target = m16.context_target(db, ctx, actor)
                    m16.verify_target_access(db, service, actor, target)
                    return m16.target_view(target)
            try:
                return await anyio.to_thread.run_sync(current)
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
        if request.method != "POST" or path not in (b"/api/v1/host/targets/challenge",
                                                    b"/api/v1/host/targets/confirm"):
            raise Refusal(404, "Unknown endpoint")
        raw, body = await raw_management_body(request, 32768)
        actor = await anyio.to_thread.run_sync(authenticate)
        route = path.decode("ascii")
        def write():
            with service.session(write=True) as (db, _):
                ctx = m16.verify_context(db, headers, "POST", route, raw)
                if route.endswith("/challenge"):
                    return m16.create_challenge(db, service, actor, ctx, body)
                return m16.confirm_target(db, service, actor, ctx, body)
        try:
            return await anyio.to_thread.run_sync(write)
        except m16.ContextError as exc:
            raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            async def lifecycle():
                event = await receive()
                if event['type'] == 'lifespan.startup':
                    self.service.channels.start_m16_worker()
                    self.service.channels.start_m9_worker()
                    self.service.channels.start_expire_queue()
                if event['type'] == 'lifespan.shutdown':
                    await self.service.channels.drain_observers()
                    try:
                        await anyio.to_thread.run_sync(self.service.observability.close)
                        await anyio.to_thread.run_sync(self.service.telemetry.close)
                    finally:
                        self.service._wal_context.__exit__(None,None,None)
                    self.drain_confirmed = True
                return event
            return await self.mcp.app(scope, lifecycle, send)
        if scope["type"] == "websocket":
            return await self.service.channels.handle(scope, receive, send)
        request = Request(scope, receive)
        path = scope["raw_path"]
        is_mcp = path == b"/mcp"
        response_headers = {"Cache-Control": "no-store"}
        if is_mcp or path.startswith(b"/api/v1/"):
            request_id = uuid.uuid4().hex
            scope["meadeo.request_id"] = request_id
            response_headers["X-Request-Id"] = request_id
        try:
            self.service.boundary(request)
            if request.method == "GET" and path in (b"/api/v1/admin/accounts", b"/api/v1/admin/traffic", b"/api/v1/admin/logs"):
                data = await telemetry.handle_admin(self.service, request)
                return await JSONResponse(data, headers=response_headers)(scope, receive, send)
            if request.method == "GET" and (path == b"/api/v1/me/calls" or path.startswith(b"/api/v1/me/calls/")):
                response = await me_audit.handle(self.service, request, response_headers)
                return await response(scope, receive, send)
            if request.method == "GET" and (path in (b"/api/v1/status", b"/api/v1/metrics") or path.startswith(b"/api/v1/audit/calls/")):
                if scope["query_string"]:
                    import re
                    params=request.query_params
                    if (path!=b'/api/v1/status' or set(params)-{'activeAfter','unknownAfter','lockWaitingAfter'}
                        or len(params.multi_items())!=len(params)
                        or any(not re.fullmatch('[0-9a-f]{32}',v) for v in params.values())):
                        raise Refusal(400,'invalid_diagnostic_query')
                data = await observability.handle(self.service, request)
                return await JSONResponse(data,headers=response_headers)(scope,receive,send)
            if path == b"/api/v1/calls" or path.startswith(b"/api/v1/calls/"):
                response = await call_api.handle(self.service, request, response_headers, send)
                return await response(scope, receive, send)
            if scope["query_string"] and not (path == b"/api/v1/workspaces" and request.method == "GET"):
                raise Refusal(404, "Unknown endpoint")
            if is_mcp:
                scope["meadeo.principal"] = await anyio.to_thread.run_sync(self.service.check_grant, request.headers)
                return await self.mcp.handle(request, receive, send, response_headers)
            data = await self.management(request, path)
            status = 200
        except Refusal as exc:
            status, data = exc.status, {"error": exc.message, **getattr(exc, "details", {})}
            if status == 401 or (status == 403 and exc.message == "Insufficient scope"):
                realm = "meadeo-mcp" if is_mcp else "meadeo-admin"
                challenge = f'Bearer realm="{realm}"'
                if self.service.settings.issuer:
                    settings = self.service.settings
                    path = "/mcp" if is_mcp else urlsplit(settings.admin_audience).path
                    challenge += f', resource_metadata="{settings.origin}{META}{path}"'
                    if status == 403:
                        required = getattr(exc, "required_scope", MCP_SCOPE if is_mcp else ADMIN_SCOPE)
                        challenge += f', error="insufficient_scope", scope="{required}"'
                response_headers["WWW-Authenticate"] = challenge
        except ClientDisconnect:
            return
        except TimeoutError:
            status, data = 408, {"error": "Request timed out"}
        except (OSError, sqlite3.Error, SafetyError):
            status, data = 503, {"live": True, "ready": False, "error": "Service state unavailable"}
        if status >= 400 and "meadeo.request_id" in scope:
            rid=scope["meadeo.request_id"]
            code="authorization_rejected" if status in (401,403) else "request_rejected"
            data.update(requestId=rid,nextAction=observability.advice(code))
            def record_rejection():
                with self.service.session(write=True) as (db,_):
                    observability.access(db,None,"request.refused",code,request_id=rid)
            try:await anyio.to_thread.run_sync(record_rejection)
            except (OSError,sqlite3.Error,SafetyError):pass
            audit("request.refused",requestId=rid,errorCode=code,errorCategory=observability.category(code),nextAction=observability.advice(code))
        await JSONResponse(data, status, headers=response_headers)(scope, receive, send)


class LocalServer(uvicorn.Server):
    @contextmanager
    def capture_signals(self):
        # A drained SIGTERM is a successful stop under the M1 CLI contract.
        previous = {sig: signal.signal(sig, self.handle_exit) for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            yield
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    async def startup(self, sockets=None):
        # Blocking OAuth/DB work runs in worker threads; keep the default pools
        # bounded but large enough for the 40-lane acceptance concurrency.
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=64, thread_name_prefix="meadeo-io"))
        anyio.to_thread.current_default_thread_limiter().total_tokens = 64
        await super().startup(sockets)
        service = self.config.app.service
        print(json.dumps({"event": "listening", "origin": service.settings.origin,
                          "pid": os.getpid(), **service.version}), flush=True)


def serve(home, host, port):
    service = Service(home, host, port)
    settings = service.settings
    if service.oauth:
        require_channel_runtime()
    # SDK and HTTP diagnostics may contain untrusted request fields. Only emit
    # this service's explicit, field-limited events during this CLI invocation.
    logging.disable(logging.CRITICAL)
    application = telemetry.TelemetryMiddleware(Application(service), service)
    config = uvicorn.Config(application, host=settings.host, port=settings.port,
                            interface="asgi3", http="h11", ws="websockets" if service.oauth else "none",
                            ws_max_size=FILE_FRAME_LIMIT, ws_max_queue=8, ws_per_message_deflate=False,
                            ws_ping_interval=None, proxy_headers=False,
                            ssl_context_factory=(lambda *_: service.tls_context) if settings.transport else None,
                            lifespan="on", access_log=False, log_config=None,
                            server_header=False, timeout_graceful_shutdown=5)
    family = socket.AF_INET6 if ":" in settings.host else socket.AF_INET
    with socket.socket(family) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((settings.host, settings.port))
        server = LocalServer(config)
        server.run(sockets=[listener])
    if not application.drain_confirmed or server.lifespan.shutdown_failed:
        raise SafetyError("Service shutdown unconfirmed")
    print(json.dumps({"event": "stopped", "pid": os.getpid()}), flush=True)
