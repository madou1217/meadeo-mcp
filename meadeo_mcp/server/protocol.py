"""Local modern-only ingress to the locked SDK's Streamable HTTP transport."""
import json
import os
import sqlite3
import sys
import time

import anyio
from jsonschema import Draft202012Validator
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import classify_inbound_request
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from mcp.types.version import HANDSHAKE_PROTOCOL_VERSIONS
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from . import calls, m16
from .channels import _error_detail, busy
from .resources import DeviceError, ResourceRef, Scope
from .oauth import Refusal, RequestGrant
from ..agent_protocol import audit
from .. import search_protocol
from ..workspace_tools import SCHEMAS, permission as needed, valid_args
from ..oauth import MCP_SCOPE
from ..security import SafetyError

BODY_LIMIT = 1024 * 1024


SERVER_INFO = types.Tool(name="server_info", description="Running Meadeo server build, start time and capabilities.",
                         input_schema={"type": "object", "properties": {}, "additionalProperties": False})
LIST_DEVICES = types.Tool(name="list_devices", description="List devices owned by the authenticated subject.",
                          input_schema=SERVER_INFO.input_schema)
DEVICE_INFO = types.Tool(name="get_device_info", description="Read platform information from a connected device.",
                         input_schema={"type": "object", "properties": {"deviceId": {"type": "string", "maxLength": 128},
                                                             "async": {"type": "boolean", "description":
                                                                 "Requires agentEventTime on the connected device."}},
                                       "required": ["deviceId"], "additionalProperties": False})

CALL_ID = {"type": "string", "pattern": "^[0-9a-f]{32}$", "maxLength": 32}
GET_RESULT = types.Tool(name="get_tool_result", description="Read a durable call and its confirmed result.",
                        input_schema={"type": "object", "properties": {"call_id": CALL_ID},
                                      "required": ["call_id"], "additionalProperties": False})
LIST_CALLS = types.Tool(name="list_remote_tool_calls", description="List visible durable calls.",
                        input_schema={"type": "object", "properties": {"after": CALL_ID,
                            "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, "additionalProperties": False})


async def reject_handshake(scope, receive, send):
    """Return a modern error without creating a legacy session or running initialize."""
    request = Request(scope, receive)
    try:
        raw = await request.json()
        rpc_id = types.JSONRPCRequest.model_validate(raw).id
        if len(request.headers.getlist("mcp-protocol-version")) > 1:
            error = {"code": types.HEADER_MISMATCH, "message": "Duplicate protocol version header"}
        else:
            refusal = classify_inbound_request(raw, headers=dict(request.headers))
            error = {"code": refusal.code, "message": refusal.message}
            if refusal.data is not None:
                error["data"] = refusal.data
    except (ValueError, RecursionError):
        rpc_id = None
        error = {"code": types.INVALID_REQUEST, "message": "Invalid modern request"}
    await JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": error}, 400)(scope, receive, send)


class ModernEndpoint:
    def __init__(self, service):
        self.service = service
        tools = [(SERVER_INFO, Scope.NONE)]
        if getattr(service.settings, "issuer", None):
            tools.extend([(LIST_DEVICES, Scope.OWNED_DEVICES), (DEVICE_INFO, Scope.DEVICE),
                          (GET_RESULT, Scope.CALLS), (LIST_CALLS, Scope.CALLS)])
            for name, spec in SCHEMAS.items():
                inputs = {**spec, "properties": {**spec["properties"], "deviceId": {"type": "string", "maxLength": 128},
                          "workspaceId": {"type": "string", "maxLength": 128}, "async": {"type": "boolean"}},
                          "required": [*spec["required"], "deviceId", "workspaceId"]}
                if name in search_protocol.HANDLES:
                    inputs = spec
                tools.append((types.Tool(name=name, description=f"{name} on the authorized device workspace.", input_schema=inputs), Scope.WORKSPACE))
        self.tools = {tool.name: tool for tool, _ in tools}
        self.scopes = {tool.name: scope for tool, scope in tools}
        self.validators = {name: Draft202012Validator(tool.input_schema) for name, tool in self.tools.items()}
        self.server = Server(service.version["service"], version=service.version["version"], on_ping=None,
                             on_list_tools=self.list_tools, on_call_tool=self.call_tool,
                             get_tool_input_schema=lambda name: self.tools[name].input_schema if name in self.tools else None)
        self.server.middleware = [self.check_scope]
        self.app = self.server.streamable_http_app(
            json_response=False, stateless_http=True, max_request_body_size=BODY_LIMIT,
            transport_security=TransportSecuritySettings(allowed_hosts=[service.authority],
                                                        allowed_origins=[service.settings.origin]))

    async def verify_m16_context(self, request, actor, body):
        headers = request.headers
        names = (m16.CONTEXT_HEADER, m16.USER_HEADER, m16.SPACE_HEADER, m16.CONVERSATION_HEADER,
                 m16.CONNECTION_HEADER, m16.CONNECTION_TOKEN_HEADER,
                 m16.SEQ_HEADER, m16.EXPIRES_HEADER, m16.SIGNATURE_HEADER, m16.TARGET_VERSION_HEADER,
                 m16.IDEMPOTENCY_HEADER)
        present = any(name in headers for name in names)
        if not present:
            # Private M16 operations never fall back to the legacy shared path,
            # even when no host adapter has been registered yet. Only public
            # read-only discovery/list/server_info requests are exempt.
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                payload = None
            items = payload if isinstance(payload, list) else [payload]
            def public_only(item):
                if not isinstance(item, dict) or not isinstance(item.get("method"), str):
                    return False
                method = item["method"]
                if method in ("initialize", "notifications/initialized", "tools/list",
                              "server/discover", "ping"):
                    return True
                return (method == "tools/call" and isinstance(item.get("params"), dict)
                        and item["params"].get("name") == "server_info")
            if items and all(public_only(item) for item in items):
                return None
            raise m16.ContextError("trusted_context_required", 401)
        method, path = request.method, request.url.path
        def verify():
            with self.service.session(write=True) as (db, _):
                return m16.verify_context(db, headers, method, path, body)
        return await anyio.to_thread.run_sync(verify)

    async def verified_target(self, ctx, actor, target):
        def check():
            with self.service.session() as (db, _):
                current = m16.context_target(db, ctx, actor)
                if target is not None and current["version"] != target["version"]:
                    raise m16.ContextError("target_version_conflict", 409, currentVersion=current["version"])
                m16.verify_target_access(db, self.service, actor, current)
                return dict(current)
        return await anyio.to_thread.run_sync(check)

    async def check_scope(self, ctx, call_next):
        # This grant can never acquire additional methods as SDK defaults evolve.
        if ctx.method not in ("server/discover", "tools/list", "tools/call"):
            raise MCPError(code=types.METHOD_NOT_FOUND, message="Method not found")
        actor = ctx.request.scope.get("meadeo.principal")
        reader = ctx.method == "tools/call" and self.scopes.get(ctx.params.get("name")) == Scope.CALLS
        file_access = bool(actor and actor.scopes.intersection({"files:read", "files:write", "process:exec"}))
        file_method = ctx.method in ("server/discover", "tools/list") or self.scopes.get(ctx.params.get("name")) == Scope.WORKSPACE
        if actor and MCP_SCOPE not in actor.scopes and not reader and not (file_access and file_method):
            raise MCPError(code=-32003, message="Insufficient scope: " + MCP_SCOPE)
        meta = ctx.params["_meta"]
        try:
            types.ClientCapabilities.model_validate(meta[types.CLIENT_CAPABILITIES_META_KEY])
            if types.CLIENT_INFO_META_KEY in meta:
                types.Implementation.model_validate(meta[types.CLIENT_INFO_META_KEY])
        except ValidationError:
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid client metadata") from None
        return await call_next(ctx)

    async def list_tools(self, ctx, params):
        if params.cursor is not None:
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid tools cursor")
        actor = ctx.request.scope.get("meadeo.principal")
        return types.ListToolsResult(tools=[t for name, t in self.tools.items() if name not in SCHEMAS or
            (actor and {"exec":"process:exec","read":"files:read","write":"files:write"}[needed(name)] in actor.scopes)])

    def server_info(self, protocol):
        caps = self.server.get_capabilities(protocol_version=protocol)
        return {**self.service.version, "startedAt": self.service.started_at, "pid": os.getpid(),
                "protocolVersion": protocol, "capabilities": caps.model_dump(by_alias=True, exclude_none=True)}

    async def call_tool(self, ctx, params):
        if params.name not in self.tools:
            raise MCPError(code=types.INVALID_PARAMS, message="Unknown tool")
        args = ctx.params.get("arguments", {})
        if not self.validators[params.name].is_valid(args):
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid tool arguments")
        resource_scope = self.scopes[params.name]
        if resource_scope != Scope.NONE:
            scope = ctx.request.scope
            rid = scope["meadeo.request_id"]
            actor = scope["meadeo.principal"]
            m16_ctx = scope.get("meadeo.m16")
            target = None
            def authenticate():
                return self.service.check_grant(ctx.request.headers)
            try:
                if m16_ctx is None:
                    raise m16.ContextError("trusted_context_required", 401)
                target = await self.verified_target(m16_ctx, actor, None)
                if resource_scope == Scope.OWNED_DEVICES:
                    result = {**(await self.service.channels.list_devices(actor, authenticate)), "requestId": rid}
                    result["devices"] = [d for d in result.get("devices", [])
                                         if d.get("deviceId") == target["device_id"]]
                elif resource_scope == Scope.CALLS:
                    context = (m16_ctx, target)
                    def lookup(actor, *, blocked, depend):
                        with self.service.session() as (db, _):
                            return calls.read(db, self.service, actor, args.get("call_id"), blocked=blocked, depend=depend,
                                              after=args.get("after", ""), limit=int(args.get("limit", 100)),
                                              context=context)
                    result = await self.service.channels.project(actor, lookup, authenticate=authenticate)
                    if result.get('permission')=='exec':
                        final=result.get('processFinal') or {}
                        if final.get('code') or result.get('error'):
                            result['code']=final.get('code') or result['error']
                        elif ((result.get('result') or {}).get('process_state')=='running' and not final
                              and not self.service.channels.available(self.service.channels.peers.get(result['deviceId']),
                                                                      result['epoch'])):
                            result.update(code='process_session_lost',observation='unknown')
                        elif result.get('terminalObservation') == 'unconfirmed':
                            result.update(code='process_final_unconfirmed', observation='unknown')
                else:
                    permission = None
                    if resource_scope == Scope.WORKSPACE:
                        permission = needed(params.name)
                        payload = {k: v for k, v in args.items() if k not in ("deviceId", "workspaceId", "async")}
                        if not valid_args(params.name, payload):
                            raise MCPError(code=types.INVALID_PARAMS, message="Invalid file arguments or byte budget")
                    if m16_ctx is not None:
                        if target is None:
                            raise m16.ContextError("target_not_confirmed", 403)
                        # Workspace and process operations must match the confirmed target.
                        if resource_scope == Scope.WORKSPACE and params.name not in search_protocol.HANDLES:
                            if "deviceId" in args and args["deviceId"] != target["device_id"]:
                                raise m16.ContextError("target_mismatch", 403)
                            if "workspaceId" in args and args["workspaceId"] != target["workspace_id"]:
                                raise m16.ContextError("target_mismatch", 403)
                        if resource_scope == Scope.DEVICE and args.get("deviceId") != target["device_id"]:
                            raise m16.ContextError("target_mismatch", 403)
                        if params.name in search_protocol.HANDLES or (permission == 'exec' and 'session_id' in args):
                            if target["workspace_id"] is None:
                                raise m16.ContextError("target_not_confirmed", 403)
                    context_arg = (m16_ctx["context_id"], target["version"])
                    if params.name in search_protocol.HANDLES:
                        def search_ref():
                            with self.service.session() as (db, _):
                                return ResourceRef.search(db, self.service, actor, args['search_id'], context=context_arg)
                        ref = await anyio.to_thread.run_sync(search_ref)
                    elif permission == 'exec' and 'session_id' in args:
                        cleanup = params.name == 'kill_process'
                        def process_ref():
                            with self.service.session() as (db, _):
                                return ResourceRef.process(db, self.service, actor, args, cleanup=cleanup,
                                                           context=context_arg)
                        ref = await anyio.to_thread.run_sync(process_ref)
                    else:
                        ref = ResourceRef.bind(self.service, actor, resource_scope, args, permission)
                    if m16_ctx is not None:
                        if resource_scope == Scope.WORKSPACE:
                            if (target["workspace_id"] is None or ref.device != target["device_id"]
                                    or ref.workspace != target["workspace_id"]):
                                raise m16.ContextError("target_mismatch", 403)
                        elif resource_scope == Scope.DEVICE:
                            if params.name != "get_device_info" or ref.device != target["device_id"]:
                                raise m16.ContextError("target_mismatch", 403)
                        else:
                            raise m16.ContextError("target_mismatch", 403)
                        from dataclasses import replace
                        ref = replace(ref, workspace_revision=target["workspace_revision"],
                                      context_id=m16_ctx["context_id"], target_version=target["version"])
                    grant = RequestGrant(actor, self.service.oauth, ctx.request.headers)
                    if len(json.dumps(ctx.request_id)) > 512:
                        raise MCPError(code=types.INVALID_PARAMS, message="Device call request id is too long")
                    async def accepted(cid):
                        await ctx.session.report_progress(0, None, "Accepted call " + cid)
                    progress = accepted if ctx.params.get("_meta", {}).get("progressToken") is not None else None
                    result = await self.service.channels.submit(
                        grant, ref, rid, ctx.request_id, args, progress, tool=params.name,
                        context=m16_ctx, target=target,
                        idempotency_key=(m16_ctx.get("idempotency_key", "") if m16_ctx else ""))
            except m16.ContextError as exc:
                audit("tool.refused", tool=params.name, requestId=rid, code=exc.code, status=exc.status)
                payload = {"code": exc.code, "requestId": rid, **exc.details}
                return types.CallToolResult(is_error=True, structured_content=payload,
                                            content=[types.TextContent(type="text", text=json.dumps(payload))])
            except m16.CapacityError as exc:
                payload = {"code": exc.code, "requestId": rid, "retryAfter": exc.retry_after, **exc.details}
                return types.CallToolResult(is_error=True, structured_content=payload,
                                            content=[types.TextContent(type="text", text=json.dumps(payload))])
            except Refusal as exc:
                code = exc.tool_code
                audit("tool.refused", tool=params.name, requestId=rid, code=code, status=exc.status)
                payload = {"code": code, "requestId": rid, **getattr(exc, "details", {})}
                return types.CallToolResult(is_error=True, structured_content=payload,
                                            content=[types.TextContent(type="text", text=json.dumps(payload))])
            except (DeviceError, SafetyError, OSError, sqlite3.Error) as exc:
                code = str(exc) if isinstance(exc, DeviceError) else "device_busy" if busy(exc) else "device_unavailable"
                audit("tool.refused", tool=params.name, requestId=rid, code=code, detail=_error_detail(exc))
                return types.CallToolResult(is_error=True, structured_content={"code": code, "requestId": rid},
                                            content=[types.TextContent(type="text", text=code)])
            if "code" in result:
                audit("tool.refused", tool=params.name, requestId=rid, code=result["code"])
            else:
                audit("tool.execute", tool=params.name, requestId=rid)
            return types.CallToolResult(is_error="code" in result, structured_content=result,
                                        content=[types.TextContent(type="text", text=json.dumps(result))])
        print(json.dumps({"event": "tool.execute", "tool": SERVER_INFO.name,
                          "requestId": ctx.request.scope["meadeo.request_id"]}), file=sys.stderr, flush=True)
        try:
            result = self.server_info(ctx.protocol_version)
        except Exception:
            return types.CallToolResult(is_error=True, structured_content={"code": "server_info_failed"},
                                        content=[types.TextContent(type="text", text="Server information unavailable")])
        await ctx.session.report_progress(1, 1, "Server information ready")
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(result))],
                                    structured_content=result)

    async def handle(self, request, receive, send, headers):
        if request.method != "POST":
            return await Response(status_code=405, headers={**headers, "Allow": "POST"})(request.scope, receive, send)
        media = request.headers.getlist("content-type")
        if len(media) != 1 or media[0].partition(";")[0].strip().lower() != "application/json":
            return await Response(status_code=415, headers=headers)(request.scope, receive, send)
        versions = request.headers.getlist("mcp-protocol-version")
        chunks, total = [], 0
        while True:
            part = await receive()
            if part["type"] == "http.disconnect":
                return
            if part["type"] != "http.request":
                continue
            chunk = part.get("body", b"")
            total += len(chunk)
            if total > BODY_LIMIT:
                return await JSONResponse({"jsonrpc": "2.0", "id": None,
                                           "error": {"code": -32600, "message": "Request body too large"}},
                                          status_code=413, headers=headers)(request.scope, receive, send)
            chunks.append(chunk)
            if not part.get("more_body", False):
                break
        body = b"".join(chunks)
        try:
            principal = await anyio.to_thread.run_sync(self.service.check_grant, request.headers)
            request.scope["meadeo.principal"] = principal
            ctx = await self.verify_m16_context(request, principal, body)
            if ctx is not None:
                request.scope["meadeo.m16"] = ctx
        except Refusal as exc:
            payload = {"jsonrpc": "2.0", "id": None, "error": {"code": -32003, "message": exc.message}}
            extra = {"WWW-Authenticate": f'Bearer realm="meadeo-mcp"'} if exc.status == 401 else {}
            return await JSONResponse(payload, status_code=exc.status, headers={**headers, **extra})(
                request.scope, receive, send)
        except m16.ContextError as exc:
            payload = {"jsonrpc": "2.0", "id": None, "error": {"code": -32003, "message": exc.code, **exc.details}}
            return await JSONResponse(payload, status_code=exc.status, headers=headers)(request.scope, receive, send)
        state = {"sent": False}
        async def replay_receive():
            if not state["sent"]:
                state["sent"] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()
        async def reply(message):
            if message["type"] == "http.response.start":
                fields = dict(message["headers"])
                fields.update({k.lower().encode(): v.encode() for k, v in headers.items()})
                message["headers"] = list(fields.items())
            await send(message)
        if len(versions) != 1 or versions[0] in HANDSHAKE_PROTOCOL_VERSIONS:
            adapter = RequestBodyLimitMiddleware(reject_handshake, BODY_LIMIT)
        else:
            adapter = self.server.session_manager.handle_request
        await adapter(request.scope, replay_receive, reply)
