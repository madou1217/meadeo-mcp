"""Authenticated local ingress to the locked SDK's Streamable HTTP transport."""
import hashlib
import json
import os
import sqlite3
import sys
import time
from urllib.parse import urlsplit

import anyio
from jsonschema import Draft202012Validator
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import (InboundLadderRejection, classify_inbound_request,
                                find_duplicated_routing_header)
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from mcp.types.methods import validate_client_notification, validate_client_request
from mcp.types.version import HANDSHAKE_PROTOCOL_VERSIONS
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from .config import loopback_origin
from .state import object_pairs
from . import calls, m16
from .channels import _error_detail, busy
from .resources import DeviceError, ResourceRef, Scope
from .oauth import Refusal, RequestGrant
from .observability import advice as diagnostic_advice
from ..agent_protocol import audit
from .. import path_policy, redaction, search_protocol
from ..file_tools import SCHEMAS as FILE_TOOLS
from ..workspace_tools import SCHEMAS, READ_TOOLS, permission as needed, valid_args
from ..oauth import CALL_SCOPE, FILE_SCOPES, MCP_SCOPE
from ..security import SafetyError

LOCAL_HANDSHAKES = ("2025-03-26", "2025-11-25")
HANDSHAKE_METHODS = ("initialize", "notifications/initialized", "tools/list", "tools/call")
BODY_LIMIT = 1024 * 1024
RESULT_LIMIT = 768 * 1024


SERVER_INFO = types.Tool(name="server_info", description="Running Meadeo server build, start time and capabilities.",
                         input_schema={"type": "object", "properties": {}, "additionalProperties": False})
PROFILE_SECURITY = [{"type": "oauth2", "scopes": [MCP_SCOPE]}]
GET_PROFILE = types.Tool(
    name="get_profile", description="Identify the authenticated member on this connection.",
    input_schema=SERVER_INFO.input_schema,
    output_schema={"type": "object", "properties": {"id": {"type": "string", "minLength": 1, "pattern": r"\S"}},
                   "required": ["id"], "additionalProperties": False},
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False),
    meta={"openai/profile": True, "securitySchemes": PROFILE_SECURITY},
)


LIST_DEVICES = types.Tool(name="list_devices", description="List devices owned by the authenticated subject.",
                          input_schema=SERVER_INFO.input_schema)
LIST_WORKSPACES = types.Tool(
    name="list_workspaces",
    description="List authorized workspaces (workspaceId, path, label, permissions, root status) for the confirmed device.",
    input_schema=SERVER_INFO.input_schema)
DEVICE_INFO = types.Tool(name="get_device_info", description="Read platform information from a connected device.",
                         input_schema={"type": "object", "properties": {"deviceId": {"type": "string", "maxLength": 128},
                                                             "resume_call_id": {"type":"string","pattern":"^[0-9a-f]{32}$","maxLength":32},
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


def invalid_argument_code(tool, args):
    """Keep semantic path rejection explicit without dispatching to a device."""
    values = []
    if tool == "start_process":
        values.append(args.get("cwd", "."))
    elif tool in ("list_directory", "get_file_info", "start_search"):
        values.append(args.get("path"))
    elif tool in ("read_file", "write_file", "create_directory"):
        values.append(args.get("path"))
    elif tool == "edit_block":
        values.append(args.get("file_path"))
    elif tool == "move_file":
        values.extend((args.get("source"), args.get("destination")))
    elif tool == "read_multiple_files":
        values.extend(args.get("paths", []))
    if tool == "start_search":
        values.extend(args.get("include", []))
        values.extend(args.get("exclude", []))
    for value in values:
        try:
            path_policy.relative_parts(value, dot_root=tool in
                                       ("list_directory", "get_file_info", "start_search", "start_process"))
        except (path_policy.InvalidPath, TypeError):
            return "invalid_path"
    return "invalid_arguments"


def client_result(tool, result, rid):
    """Redact every outbound payload and enforce the encoded response bound."""
    if isinstance(result, dict):
        result = redaction.redact_result(tool, result)
        if result.get('code'):
            from .observability import advice
            result={**result,'requestId':result.get('requestId',rid),'nextAction':result.get('nextAction',advice(result['code'],result.get('state')))}
    try:
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
    except (TypeError, ValueError):
        encoded = b""
    if not encoded or len(encoded) > RESULT_LIMIT:
        audit("tool.refused", tool=tool, requestId=rid, code="result_frame_limit")
        return {"code": "result_frame_limit", "requestId": rid,
                "nextAction": diagnostic_advice("result_frame_limit"),
                "truncated": True, "originalBytes": len(encoded) if encoded else None,
                "retainedBytes": 0, "droppedBytes": len(encoded) if encoded else None}
    return result


def result_error_code(result):
    """Return the public error code for direct results and projected search/read results."""
    if not isinstance(result, dict):
        return None
    code = result.get("code")
    if isinstance(code, str) and code:
        return code
    if result.get("searchState") == "failed":
        reason = result.get("reason")
        if reason in search_protocol.ERRORS:
            return reason
    nested = result.get("result")
    if isinstance(nested, dict):
        return result_error_code(nested)
    return None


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
            tools.extend([(GET_PROFILE, Scope.PROFILE), (LIST_DEVICES, Scope.OWNED_DEVICES),
                          (LIST_WORKSPACES, Scope.OWNED_DEVICES), (DEVICE_INFO, Scope.DEVICE),
                          (GET_RESULT, Scope.CALLS), (LIST_CALLS, Scope.CALLS)])
            hints = {
                'list_directory': 'List entries in a workspace directory. Path is relative to the workspace root; use "." for the workspace root.',
                'get_file_info': 'Get metadata for a file or directory at a workspace-relative path.',
                'read_file': 'Read a UTF-8 text file at a workspace-relative path.',
                'read_multiple_files': 'Read multiple workspace-relative files in one call.',
                'create_directory': 'Create a directory at a workspace-relative path.',
                'write_file': 'Write or append a file at a workspace-relative path with mode rewrite or append.',
                'move_file': 'Move or rename a workspace-relative file or directory.',
                'edit_block': 'Replace one exact text block in a workspace-relative file.',
                'start_search': 'Start a filename or content search inside a workspace-relative path; poll with get_more_search_results.',
                'list_searches': 'List search sessions for this workspace.',
                'get_more_search_results': 'Fetch the next page of a search using search_id and cursor.',
                'stop_search': 'Stop a running search session.',
                'start_process': 'Run a shell command (bash) in a workspace-relative cwd, e.g. git/go/npm/tests or rm to delete files. Returns session_id/process_state; pass async=true for long-running commands.',
                'read_process_output': 'Read stdout/stderr pages by session_id; repeat with offset/line_offset until eof, then inspect process_state/exit_code.',
                'interact_with_process': 'Send stdin text to a running process session or set close_stdin=true.',
                'list_sessions': 'List live process sessions for this workspace.',
                'list_processes': 'List processes owned by the live process sessions.',
                'kill_process': 'Terminate a process session by session_id.',
            }
            for name, spec in SCHEMAS.items():
                inputs = {**spec, "properties": {**spec["properties"], "deviceId": {"type": "string", "maxLength": 128},
                          "workspaceId": {"type": "string", "maxLength": 128}, "async": {"type": "boolean"}},
                          "required": [*spec["required"], "deviceId", "workspaceId"]}
                if name in search_protocol.HANDLES:
                    inputs = spec
                hint = hints.get(name, f"{name} on the authorized device workspace.")
                description = ("Use list_devices and list_workspaces first to get deviceId and workspaceId. "
                               + hint) if name != 'list_searches' else hint
                tools.append((types.Tool(name=name, description=description, input_schema=inputs), Scope.WORKSPACE))
        self.tools = {tool.name: tool for tool, _ in tools}
        self.scopes = {tool.name: scope for tool, scope in tools}
        self.validators = {name: Draft202012Validator(tool.input_schema) for name, tool in self.tools.items()}
        self.server = Server(
            service.version["service"], version=service.version["version"],
            title="Meadeo MCP",
            description="Meadeo MCP server: device, workspace file, search and process tools.",
            website_url="https://mcp.meadeo.com",
            icons=[types.Icon(src="https://mcp.meadeo.com/logo.svg", mime_type="image/svg+xml", sizes=["any"])],
            instructions=(
                "Meadeo MCP provides complete developer tooling for the confirmed device workspace. "
                "First call list_devices and list_workspaces; pass the returned deviceId and workspaceId to every workspace tool. "
                "All file paths are relative to the workspace root ('.' for root). "
                "Inspect: list_directory, get_file_info, read_file, read_multiple_files. "
                "Modify: create_directory, write_file(mode rewrite|append; if the file exists pass expected_sha256 from a prior read), edit_block(exact old_string match once), move_file. "
                "Search: start_search(path, pattern, searchType=filename|content), then poll get_more_search_results(search_id, cursor) until completed, stop_search to cancel. "
                "Run shell/git/tests/builds: start_process(command, cwd) returns a process session; poll read_process_output(session_id) for stdout/stderr and exit status, use interact_with_process for stdin and kill_process to stop. "
                "Shell commands can delete files/directories (rm/rm -rf), run git, go test, npm, cargo, make, etc. "
                "Use get_tool_result(call_id) for durable results and list_remote_tool_calls for call history."
            ),
            on_ping=None, on_list_tools=self.list_tools, on_call_tool=self.call_tool,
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
                        and item["params"].get("name") in ("server_info", "get_profile"))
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
        handshake = ctx.request.scope.get("meadeo.handshake")
        if handshake and ctx.method in ("initialize", "notifications/initialized"):
            return await call_next(ctx)
        if ctx.method not in ("server/discover", "tools/list", "tools/call"):
            raise MCPError(code=types.METHOD_NOT_FOUND, message="Method not found")
        actor = ctx.request.scope.get("meadeo.principal")
        reader = ctx.method == "tools/call" and self.scopes.get(ctx.params.get("name")) == Scope.CALLS
        profile_call = ctx.method == "tools/call" and self.scopes.get(ctx.params.get("name")) == Scope.PROFILE
        file_access = bool(actor and actor.scopes.intersection({"files:read", "files:write", "process:exec"}))
        file_method = ctx.method in ("server/discover", "tools/list") or self.scopes.get(ctx.params.get("name")) == Scope.WORKSPACE
        if actor and MCP_SCOPE not in actor.scopes and not reader and not (file_access and file_method) and not (profile_call and self.tool_allowed(ctx.request, actor, ctx.params.get("name"))):
            raise MCPError(code=-32003, message="Insufficient scope: " + MCP_SCOPE)
        meta = ctx.params.get("_meta") or {}
        try:
            if types.CLIENT_CAPABILITIES_META_KEY in meta:
                types.ClientCapabilities.model_validate(meta[types.CLIENT_CAPABILITIES_META_KEY])
            if types.CLIENT_INFO_META_KEY in meta:
                types.Implementation.model_validate(meta[types.CLIENT_INFO_META_KEY])
        except ValidationError:
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid client metadata") from None
        result = await call_next(ctx)
        if ctx.method == "tools/list":
            for tool in result["tools"]:
                if tool["name"] == GET_PROFILE.name:
                    tool["securitySchemes"] = PROFILE_SECURITY
        return result

    def local_oauth(self, request):
        settings = self.service.settings
        if not getattr(settings, "issuer", None) or not request.scope.get("meadeo.principal"):
            return False
        # The socket address comes from ASGI, never from proxy/Host headers.
        bound = request.scope.get("server")
        issuer = urlsplit(settings.issuer)
        if settings.transport == 'tls':
            return (bound and tuple(bound) == (settings.host, settings.port)
                    and request.scope.get('scheme') == 'https'
                    and settings.host == '127.0.0.1' and settings.issuer_port != settings.port)
        return (issuer.port is not None and bound and tuple(bound) == (settings.host, settings.port)
                and settings.origin == loopback_origin(*bound)
                and settings.issuer == loopback_origin("127.0.0.1", issuer.port))

    def tool_allowed(self, request, actor, name):
        resource = self.scopes.get(name)
        if resource == Scope.PROFILE:
            settings = self.service.settings
            return (actor is not None and settings.host == "127.0.0.1" and self.local_oauth(request)
                    and settings.origin != settings.issuer and actor.issuer == settings.issuer
                    and actor.audience == settings.resource and MCP_SCOPE in actor.scopes
                    and actor.expires_at > time.time())
        if actor is None:  # bootstrap exposes only server_info
            return resource == Scope.NONE
        if resource == Scope.CALLS:
            return CALL_SCOPE in actor.scopes
        if resource == Scope.WORKSPACE:
            permission = "files:read" if name in READ_TOOLS else "files:write"
            return permission in actor.scopes and (name in FILE_TOOLS or MCP_SCOPE in actor.scopes)
        return resource in (Scope.NONE, Scope.OWNED_DEVICES, Scope.DEVICE) and MCP_SCOPE in actor.scopes

    async def list_tools(self, ctx, params):
        if params.cursor is not None:
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid tools cursor")
        actor = ctx.request.scope.get("meadeo.principal")
        return types.ListToolsResult(tools=[t for name, t in self.tools.items() if (name not in SCHEMAS and self.tool_allowed(ctx.request, actor, name)) or (name in SCHEMAS and actor and {"exec":"process:exec","read":"files:read","write":"files:write"}[needed(name)] in actor.scopes)])

    def server_info(self, protocol):
        caps = self.server.get_capabilities(protocol_version=protocol)
        return {**self.service.version, "startedAt": self.service.started_at, "pid": os.getpid(),
                "protocolVersion": protocol, "capabilities": caps.model_dump(by_alias=True, exclude_none=True)}

    async def call_tool(self, ctx, params):
        if params.name not in self.tools:
            raise MCPError(code=types.INVALID_PARAMS, message="Unknown tool")
        args = ctx.params.get("arguments", {})
        if not self.validators[params.name].is_valid(args):
            rid = (ctx.request.scope or {}).get("meadeo.request_id") if hasattr(ctx, "request") else None
            audit("tool.refused", tool=params.name, requestId=rid, code="invalid_tool_arguments")
            raise MCPError(code=types.INVALID_PARAMS, message="Invalid tool arguments")
        resource_scope = self.scopes[params.name]
        if resource_scope == Scope.PROFILE:
            actor = ctx.request.scope.get("meadeo.principal")
            if not self.tool_allowed(ctx.request, actor, params.name):
                raise MCPError(code=-32003, message="Profile unavailable")
            # Domain-separated, unambiguous tuple of verified, immutable identity fields.
            binding = json.dumps(["meadeo-profile-v1", actor.issuer, actor.subject], separators=(",", ":")).encode()
            result = {"id": hashlib.sha256(binding).hexdigest()}
            return types.CallToolResult(structured_content=result,
                                        content=[types.TextContent(type="text", text=json.dumps(result))])
        if resource_scope != Scope.NONE:
            scope = ctx.request.scope
            rid = scope["meadeo.request_id"]
            actor = scope["meadeo.principal"]
            m16_ctx = scope.get("meadeo.m16")
            target = None
            def authenticate():
                return self.service.check_grant(ctx.request.headers)
            async def diagnostic_refusal(code):
                from .observability import mcp_refusal
                def persist():
                    with self.service.session(write=True) as (db,_):
                        mcp_refusal(db,self.service,actor,m16_ctx,target,code,rid,params.name)
                await anyio.to_thread.run_sync(persist)
            try:
                if m16_ctx is None:
                    raise m16.ContextError("trusted_context_required", 401)
                target = await self.verified_target(m16_ctx, actor, None)
                if resource_scope == Scope.OWNED_DEVICES:
                    if params.name == LIST_WORKSPACES.name:
                        def list_workspaces():
                            from . import workspaces as workspace_module
                            from .resources import visible_devices
                            with self.service.session(no_wait=True) as (db, _):
                                device_ids = {row["device_id"] for row in visible_devices(db, self.service, actor)}
                                rows = db.execute(
                                    'SELECT * FROM workspaces WHERE owner=? AND issuer=? AND tenant=? AND status=? ORDER BY requested_path',
                                    (actor.subject, actor.issuer, m16.canonical_tenant(actor), "active")).fetchall()
                                best = {}
                                for row in rows:
                                    if row["device_id"] not in device_ids:
                                        continue
                                    view = workspace_module.view(db, row)
                                    if view.get("rootStatus") != "confirmed":
                                        continue
                                    key = (view.get("deviceId"), view.get("canonicalRoot") or view.get("requestedPath"))
                                    previous = best.get(key)
                                    if previous is None or (view.get("updatedAt") or "") > (previous.get("updatedAt") or ""):
                                        best[key] = view
                                return sorted(best.values(), key=lambda item: (
                                    item.get("deviceId") or "", item.get("requestedPath") or ""))
                        rows = await anyio.to_thread.run_sync(list_workspaces)
                        result = {"deviceId": target["device_id"], "workspaces": rows, "requestId": rid}
                    else:
                        result = {**(await self.service.channels.list_devices(actor, authenticate)), "requestId": rid}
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
                            code = invalid_argument_code(params.name, payload)
                            audit("tool.refused", tool=params.name, requestId=rid, code=code)
                            raise Refusal(400, code, code=code)
                    if m16_ctx is not None and target is None:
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
                    selected_target = target
                    if m16_ctx is not None:
                        from dataclasses import replace
                        if resource_scope == Scope.WORKSPACE:
                            if ref.device is None or ref.workspace is None:
                                raise m16.ContextError("target_mismatch", 403)
                            def resolve_target():
                                with self.service.session() as (db, _):
                                    return m16.call_target(db, self.service, actor, target, ref.device, ref.workspace)
                            selected_target = await anyio.to_thread.run_sync(resolve_target)
                            ref = replace(ref, workspace_revision=selected_target["workspace_revision"],
                                          context_id=m16_ctx["context_id"], target_version=selected_target["version"])
                        elif resource_scope == Scope.DEVICE:
                            if params.name != "get_device_info" or ref.device is None:
                                raise m16.ContextError("target_mismatch", 403)
                            def resolve_target():
                                with self.service.session() as (db, _):
                                    return m16.call_target(db, self.service, actor, target, ref.device, None)
                            selected_target = await anyio.to_thread.run_sync(resolve_target)
                            ref = replace(ref, workspace_revision=selected_target["workspace_revision"],
                                          context_id=m16_ctx["context_id"], target_version=selected_target["version"])
                        else:
                            raise m16.ContextError("target_mismatch", 403)
                    grant = RequestGrant(actor, self.service.oauth, ctx.request.headers)
                    if len(json.dumps(ctx.request_id)) > 512:
                        raise MCPError(code=types.INVALID_PARAMS, message="Device call request id is too long")
                    async def accepted(cid):
                        await ctx.session.report_progress(0, None, "Accepted call " + cid)
                    progress = accepted if ctx.params.get("_meta", {}).get("progressToken") is not None else None
                    result = await self.service.channels.submit(
                        grant, ref, rid, ctx.request_id, args, progress, tool=params.name,
                        context=m16_ctx, target=selected_target,
                        idempotency_key=(m16_ctx.get("idempotency_key", "") if m16_ctx else ""))
            except m16.ContextError as exc:
                await diagnostic_refusal(exc.code)
                audit("tool.refused", tool=params.name, requestId=rid, code=exc.code, status=exc.status)
                payload = {"code": exc.code, "requestId": rid, "nextAction":diagnostic_advice(exc.code), **exc.details}
                result = payload
            except m16.CapacityError as exc:
                await diagnostic_refusal(exc.code)
                audit("tool.refused",tool=params.name,requestId=rid,code=exc.code)
                payload = {"code": exc.code, "requestId": rid, "retryAfter": exc.retry_after, "nextAction":diagnostic_advice(exc.code), **exc.details}
                result = payload
            except Refusal as exc:
                code = exc.tool_code
                await diagnostic_refusal(code)
                audit("tool.refused", tool=params.name, requestId=rid, code=code, status=exc.status)
                payload = {"code": code, "requestId": rid, **getattr(exc, "details", {})}
                result = payload
            except (DeviceError, SafetyError, OSError, sqlite3.Error) as exc:
                code = str(exc) if isinstance(exc, DeviceError) else "device_busy" if busy(exc) else "device_unavailable"
                await diagnostic_refusal(code)
                audit("tool.refused", tool=params.name, requestId=rid, code=code, detail=_error_detail(exc))
                result = {"code": code, "requestId": rid}
            result = client_result(params.name, result, rid)
            error_code = result_error_code(result)
            if error_code is not None:
                audit("tool.refused", tool=params.name, requestId=rid, code=error_code)
            else:
                audit("tool.execute", tool=params.name, requestId=rid)
            return types.CallToolResult(is_error=error_code is not None, structured_content=result,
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
        started = False
        async def reply(message):
            nonlocal started
            if message["type"] == "http.response.start":
                if started:
                    raise RuntimeError("MCP response already committed")
                started = True
                fields = dict(message["headers"])
                fields.update({k.lower().encode(): v.encode() for k, v in headers.items()})
                message["headers"] = list(fields.items())
            await send(message)
        if len(versions) != 1 or versions[0] in HANDSHAKE_PROTOCOL_VERSIONS:
            # Keep the accepted M20 loopback-only handshake on the same SDK
            # execution chain. Authentication and M16 checks above apply first.
            adapter = RequestBodyLimitMiddleware(reject_handshake, BODY_LIMIT)
            try:
                raw = json.loads(body.decode('utf-8'), object_pairs_hook=object_pairs)
                json.dumps(raw, ensure_ascii=False, allow_nan=False).encode('utf-8')
                version = versions[0] if versions else None
                if (self.local_oauth(request) and len(versions) <= 1
                        and version in (None, *LOCAL_HANDSHAKES)
                        and (version is not None or raw.get('method') == 'initialize')):
                    self.check_handshake(raw, request.headers, version)
                    request.scope['meadeo.handshake'] = True
                    adapter = self.server.session_manager.handle_request
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                pass
        else:
            adapter = self.server.session_manager.handle_request
        await adapter(request.scope, replay_receive, reply)

    @staticmethod
    def check_handshake(raw, headers, version):
        if raw["method"] not in HANDSHAKE_METHODS:
            raise ValueError
        if any(k in ("mcp-method", "mcp-name", "mcp-session-id", "last-event-id") or
               k.startswith("mcp-param-") for k in headers):
            raise ValueError
        method, params = raw["method"], raw.get("params", {})
        meta = params.get("_meta", {})
        if not isinstance(meta, dict) or any(k.startswith("io.modelcontextprotocol/") for k in meta):
            raise ValueError
        if method == "initialize":
            proposal = params.get("protocolVersion")
            if proposal not in LOCAL_HANDSHAKES or version not in (None, proposal):
                raise ValueError
            # Both handshake versions share the SDK model; icons arrived in November.
            if (proposal == "2025-03-26" and isinstance(info := params.get("clientInfo"), dict)
                    and "icons" in info):
                raise ValueError
            validate_client_request(method, proposal, params)
            caps = params["capabilities"]
            if "extensions" in caps or (proposal == "2025-03-26" and (
                    caps.keys() & {"tasks", "elicitation"} or isinstance(sampling := caps.get("sampling"), dict)
                    and sampling.keys() & {"tools", "context"})):
                raise ValueError
        elif "protocolVersion" in params or "clientInfo" in params or "capabilities" in params:
            raise ValueError
        if method == "notifications/initialized":
            if "id" in raw or params.keys() - {"_meta"}:
                raise ValueError
            validate_client_notification(method, version, params)
        elif type(raw.get("id")) not in (int, str):
            raise ValueError
        elif method != "initialize":
            validate_client_request(method, version, params)
