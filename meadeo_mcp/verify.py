"""Native, explicit-target diagnostics. Device operations use authenticated MCP only."""
from __future__ import annotations
import base64
import datetime
import hashlib
import json
from pathlib import Path
import shlex
import time
import uuid

from .security import SafetyError
from . import rpc


class Diagnostic(SafetyError):
    def __init__(self, category, code, suggestion, *, status="failed", http=None):
        self.category, self.code, self.suggestion = category, str(code), suggestion
        self.status, self.http = status, http
        super().__init__(f"{category}: {code}. {suggestion}")


def diagnosis(exc):
    if isinstance(exc, Diagnostic):
        return {"status": exc.status, "category": exc.category, "code": exc.code,
                "httpStatus": exc.http, "suggestion": exc.suggestion}
    http = getattr(exc, "http_status", None)
    code = getattr(exc, "rpc_code", None)
    text = str(exc)
    if http == 401 or "HTTP 401" in text or "expired" in text.lower():
        category, suggestion = "authentication_failed", "Sign in again to the explicitly trusted issuer; do not reuse a management token."
    elif http == 403 or "HTTP 403" in text or "scope" in text.lower():
        category, suggestion = "permission_denied", "Ask the owner to approve the required scope and confirmed target."
    elif code == -32022:
        category, suggestion = "old_protocol", "Use MCP 2026-07-28 with the native client."
    elif code == -32602 and "Unknown tool" in text:
        category, suggestion = "capability_unimplemented", "Use an implemented native capability from tools/list."
    elif code == -32602:
        category, suggestion = "contract_mismatch", "Use deviceId/workspaceId and byte offset/length; node_id and line ranges are legacy."
    elif code == -32601:
        category, suggestion = "capability_unimplemented", "Upgrade the native service; missing capabilities do not pass verification."
    elif "deadline" in text.lower() or isinstance(exc, TimeoutError):
        category, suggestion = "observation_timeout", "Resume observation by the recorded call_id; never resubmit a write after a lost response."
    elif "build" in text.lower() or "schema" in text.lower():
        category, suggestion = "old_snapshot", "Install the same reviewed native build as the server."
    else:
        category, suggestion = "connection_or_configuration", "Run doctor with explicit --url and --issuer, then check the native role configuration."
    return {"status": "failed", "category": category, "code": code or type(exc).__name__,
            "httpStatus": http, "suggestion": suggestion}


def tool_diagnostic(code):
    code = str(code)
    if code in {"device_offline", "device_disconnected", "device_not_found", "target_device_mismatch", "target_mismatch"}:
        return Diagnostic("target_unavailable", code, "Select the paired online device and confirm its workspace.", status="blocked")
    if code in {"resource_forbidden", "permission_denied", "target_required", "invalid_path", "workspace_boundary",
                "workspace_not_found", "target_workspace_mismatch", "shared_path_alias"}:
        return Diagnostic("permission_denied", code, "Use a relative path inside the explicitly confirmed workspace.", status="blocked")
    if "unsupported" in code or "capability" in code or "unavailable" in code:
        return Diagnostic("capability_unimplemented", code, "Install an agent that implements the discovered capability.", status="blocked")
    if code in {"invalid_arguments", "invalid_cursor"}:
        return Diagnostic("contract_mismatch", code, "Use the discovered inputSchema and its native cursors.")
    if "unconfirmed" in code or code in {"unknown", "reconciling"}:
        return Diagnostic("result_unconfirmed", code, "Query only the original call_id; do not replay side effects.", status="blocked")
    return Diagnostic("execution_failed", code, "Inspect the original call events and actual process exit status.")


class NativeClient:
    """One modern request per action, with durable handles and no write retry."""
    def __init__(self, home, origin, *, timeout=30, token=None):
        self.home, self.origin, self.timeout = home, origin, timeout
        self.token_override = token
        self.records = []
        self.schemas = {}

    def exchange(self, method, params, *, key="", timeout=None):
        from .host_adapter import sign_headers
        from .oauth_client import access_token
        message, headers = rpc.envelope(method, params)
        body = rpc.encode_request(message)
        if method not in ("server/discover", "tools/list"):
            headers.update(sign_headers(self.home, "POST", "/mcp", body, origin=self.origin, idempotency_key=key))
        token = self.token_override if self.token_override is not None else access_token(self.home, self.origin)
        record = {"requestId": message["id"], "method": method, "tool": params.get("name"),
                  "arguments": params.get("arguments"), "startedAt": time.time()}
        self.records.append(record)
        try:
            reply = rpc.exchange(self.origin, token, message, headers, timeout or self.timeout)
            result = reply["result"]
            record["result"] = result
            return result
        except (SafetyError, OSError, ValueError) as exc:
            record["diagnostic"] = diagnosis(exc)
            raise
        finally:
            record["endedAt"] = time.time()

    def discover(self):
        from jsonschema import Draft202012Validator
        info = self.exchange("server/discover", {})
        if rpc.VERSION not in info.get("supportedVersions", []):
            raise Diagnostic("old_protocol", "native_identity_mismatch", "Connect to the reviewed native Meadeo server.")
        all_tools, seen = [], set()
        params = {}
        for _ in range(64):
            page = self.exchange("tools/list", params)
            tools = page.get("tools")
            if not isinstance(tools, list):
                raise Diagnostic("contract_mismatch", "invalid_tools_list", "Upgrade the native service.")
            for tool in tools:
                name, schema = tool.get("name"), tool.get("inputSchema")
                if not isinstance(name, str) or name in self.schemas or not isinstance(schema, dict):
                    raise Diagnostic("contract_mismatch", "invalid_tool_schema", "Inspect tools/list on the native service.")
                Draft202012Validator.check_schema(schema)
                self.schemas[name] = schema
                all_tools.append(tool)
            cursor = page.get("nextCursor")
            if not cursor:
                return {"server": info, "tools": all_tools, "mapping": contract_mapping(self.schemas)}
            if cursor in seen:
                break
            seen.add(cursor); params = {"cursor": cursor}
        raise Diagnostic("contract_mismatch", "tools_pagination_limit", "Inspect tools/list cursor progression.")

    def call(self, name, arguments, *, key="", validate=True, allow_error=False):
        if validate:
            from jsonschema import Draft202012Validator
            if name not in self.schemas:
                raise Diagnostic("capability_unimplemented", name, "Grant the required capability or upgrade the native service.", status="blocked")
            if not Draft202012Validator(self.schemas[name]).is_valid(arguments):
                raise Diagnostic("contract_mismatch", name, "Use the native inputSchema; legacy node_id and line parameters are not accepted.")
        result = self.exchange("tools/call", {"name": name, "arguments": arguments}, key=key)
        data = result.get("structuredContent")
        if not isinstance(data, dict):
            raise Diagnostic("contract_mismatch", "missing_structured_output", "Inspect the native tool output contract.")
        if result.get("isError") and not allow_error:
            raise tool_diagnostic(data.get("code", "tool_error"))
        return data

    def settle(self, data, *, timeout=45, process=False):
        cid = data.get("call_id")
        if not cid:
            return data
        deadline = time.monotonic() + timeout
        while True:
            state = data.get("state")
            if state in ("failed", "unknown", "reconciling"):
                error = data.get("error")
                raise tool_diagnostic(data.get("code") or (error.get("code", state) if isinstance(error, dict) else error or state))
            if state == "succeeded" and (not process or data.get("processFinal")):
                final = data.get("processFinal") if process else None
                if process and data.get("code"):
                    raise tool_diagnostic(data["code"])
                nested = data.get("result")
                return {**data, **(nested if isinstance(nested, dict) else {}),
                        **(final if isinstance(final, dict) else {}), "call_id": cid}
            if data.get("code") and data["code"] != "process_final_unconfirmed":
                raise tool_diagnostic(data["code"])
            # Immediate workspace responses contain the actual result; process sessions may still run.
            if not process and state is None:
                return data
            if time.monotonic() >= deadline:
                raise Diagnostic("observation_timeout", cid, "Query get_tool_result for this call_id; do not resubmit.")
            time.sleep(0.10)
            data = self.call("get_tool_result", {"call_id": cid}, allow_error=True)


# Historical mappings describe migration, never an alternate service or execution path.
MIGRATIONS = [
    ("agentdock_context", ["list_devices"], "nodes/node_id -> devices/deviceId; workspace must be explicitly confirmed"),
    ("recall_search", ["start_search", "get_more_search_results"], "search_id + opaque cursor; running first page must reach completed terminal"),
    ("list_dir", ["list_directory"], "relative path, deviceId/workspaceId; bounded entry offset/length"),
    ("read_file", ["read_file"], "legacy node_id/start_line/end_line -> deviceId/workspaceId and byte offset/length; no implicit line conversion"),
    ("exec_command", ["start_process", "read_process_output", "get_tool_result"], "cmd/workdir -> command/relative cwd; real session_id, stdout/stderr and exit_code"),
    ("file_edit", ["write_file", "edit_block"], "action add/replace -> rewrite or exact block; expected_sha256 and expected_replacements=1; delete/dry_run unsupported"),
]
REQUIRED_FIELDS = {
    "list_devices": set(), "get_tool_result": {"call_id"},
    "list_directory": {"deviceId", "workspaceId", "path", "offset", "length"},
    "read_file": {"deviceId", "workspaceId", "path", "offset", "length"},
    "write_file": {"deviceId", "workspaceId", "path", "content", "mode", "expected_sha256"},
    "edit_block": {"deviceId", "workspaceId", "file_path", "old_string", "new_string", "expected_replacements", "expected_sha256"},
    "start_search": {"deviceId", "workspaceId", "path", "pattern", "searchType", "pageSize"},
    "get_more_search_results": {"search_id", "cursor", "length"},
    "start_process": {"deviceId", "workspaceId", "command", "cwd", "timeout_ms", "run_timeout_ms"},
    "read_process_output": {"deviceId", "workspaceId", "session_id", "stream", "mode", "offset", "length"},
}


def contract_mapping(schemas):
    rows = []
    for legacy, native, difference in MIGRATIONS:
        status = "native_schema_supported"
        for name in native:
            schema = schemas.get(name, {})
            if not schema:
                status = "unavailable_or_not_authorized"
                break
            if not REQUIRED_FIELDS[name] <= schema.get("properties", {}).keys() or schema.get("additionalProperties") is not False:
                status = "unsupported_schema"
                break
        rows.append({"legacyTool": legacy, "nativeTools": native, "compatibility": status,
                     "legacyEndpointFallback": False, "difference": difference})
    return rows


def read_bytes(client, target, path, *, length=17):
    offset, chunks, digest = 0, [], None
    for _ in range(1024):
        page = client.settle(client.call("read_file", {**target, "path": path, "offset": offset, "length": length}))
        if page.get("encoding") == "base64":
            data = base64.b64decode(page["content"], validate=True)
        elif page.get("encoding") == "utf-8":
            data = page["content"].encode()
        else:
            raise Diagnostic("contract_mismatch", "read_encoding", "Inspect the byte-read output contract.")
        if page.get("offset") != offset or page.get("nextOffset") != offset+len(data) or page.get("sha256") not in (digest, None) and digest is not None:
            raise Diagnostic("result_unconfirmed", "file_changed_during_read", "Read a stable file snapshot.")
        digest = page["sha256"]; chunks.append(data); offset = page["nextOffset"]
        if not page["hasMore"]:
            value = b"".join(chunks)
            if hashlib.sha256(value).hexdigest() != digest:
                raise Diagnostic("result_unconfirmed", "read_digest_mismatch", "Inspect the original call; do not edit.")
            return value, digest, len(chunks)
    raise Diagnostic("result_unconfirmed", "read_page_limit", "Use a bounded fixture.")


def exercise(client, device, workspace, workdir):
    from .host_adapter import current
    target = {"deviceId": device, "workspaceId": workspace}
    devices = client.call("list_devices", {})["devices"]
    selected = next((d for d in devices if d.get("deviceId") == device), None)
    if not selected:
        raise tool_diagnostic("device_not_found")
    if selected.get("status") not in (None, "online") or selected.get("online") is False:
        raise tool_diagnostic("device_offline")
    confirmed = current(client.home, client.origin)
    if confirmed.get("deviceId") != device or confirmed.get("workspaceId") != workspace:
        raise Diagnostic("permission_denied", "confirmed_target_mismatch", "Confirm this exact device and workspace using the owner control flow.", status="blocked")
    # --workdir remains a display-only label; it never selects or expands authority.
    prefix = "meadeo-verify-" + uuid.uuid4().hex
    client.settle(client.call("create_directory", {**target, "path": prefix}, key=uuid.uuid4().hex))
    marker = "MEADEO_" + uuid.uuid4().hex
    content = "# "+marker+"\nvalue = '字节验证'\n"
    path = prefix + "/sample.py"
    client.settle(client.call("write_file", {**target, "path": path, "mode": "rewrite", "content": content}, key=uuid.uuid4().hex))
    client.settle(client.call("write_file", {**target, "path": prefix+"/second.txt", "mode": "rewrite", "content": marker+"\n"}, key=uuid.uuid4().hex))
    listing, offset = [], 0
    for _ in range(128):
        page = client.settle(client.call("list_directory", {**target, "path": prefix, "offset": offset, "length": 1}))
        listing.append(page); offset = page["nextOffset"]
        if not page["hasMore"]: break
    else: raise Diagnostic("result_unconfirmed", "directory_page_limit", "Use a smaller fixture.")
    search = client.settle(client.call("start_search", {**target, "path": prefix, "pattern": marker, "searchType": "content", "pageSize": 1}, key=uuid.uuid4().hex))
    search_pages, matches = [], []
    deadline = time.monotonic() + 40
    while True:
        search_pages.append(search); matches.extend(search["results"])
        if search.get("completed") is True and not search["hasMore"]:
            if search.get("searchState") != "completed":
                raise tool_diagnostic(search.get("searchState", "search_failed"))
            break
        if time.monotonic() > deadline: raise Diagnostic("observation_timeout", search["search_id"], "Resume this search cursor; do not start a replacement search.")
        time.sleep(.1)
        search = client.settle(client.call("get_more_search_results", {"search_id": search["search_id"], "cursor": search["nextCursor"], "length": 1}))
    if len(matches) != 2:
        raise Diagnostic("execution_failed", "search_result_mismatch", "Inspect all search pages through the terminal state.")
    before, digest, reads = read_bytes(client, target, path)
    if before != content.encode(): raise Diagnostic("execution_failed", "read_mismatch", "Inspect byte windows.")
    edited = content.replace("字节验证", "字节已验证")
    edit = client.settle(client.call("edit_block", {**target, "file_path": path, "old_string": "字节验证", "new_string": "字节已验证", "expected_replacements": 1, "expected_sha256": digest}, key=uuid.uuid4().hex))
    after, digest_after, after_reads = read_bytes(client, target, path)
    if after != edited.encode(): raise Diagnostic("execution_failed", "edit_readback_mismatch", "Inspect the original edit call; never repeat it blindly.")
    command = "python3 -c "+shlex.quote("import ast,pathlib,sys; ast.parse(pathlib.Path('sample.py').read_text()); print('AST_OK'); print('STDERR_OK',file=sys.stderr)")
    started = client.call("start_process", {**target, "command": command, "cwd": prefix, "timeout_ms": 100, "run_timeout_ms": 15000}, key=uuid.uuid4().hex)
    final = client.settle(started, process=True)
    if final.get("exit_code") != 0 or final.get("process_state") != "exited": raise tool_diagnostic(final.get("code", "process_failed"))
    streams = {}
    for stream in ("stdout", "stderr"):
        data, offset = "", 0
        for _ in range(128):
            page = client.settle(client.call("read_process_output", {**target, "session_id": final["session_id"], "stream": stream, "mode": "bytes", "offset": offset, "length": 8}))
            window = page.get(stream)
            if not isinstance(window, dict): raise Diagnostic("result_unconfirmed", "output_page_pending", "Read the same session and byte cursor again.")
            data += window["data"]; offset = window["nextOffset"]
            if window["eof"]: break
        else: raise Diagnostic("result_unconfirmed", "output_page_limit", "Inspect the bounded process output.")
        streams[stream] = data
    if "AST_OK" not in streams["stdout"] or "STDERR_OK" not in streams["stderr"]:
        raise Diagnostic("execution_failed", "process_output_mismatch", "Inspect the actual stdout and stderr pages.")
    return {"target": target, "confirmedTarget": confirmed, "workdirLabel": workdir,
            "fixturePath": prefix, "directoryPages": listing, "searchPages": search_pages,
            "readPages": reads, "readbackPages": after_reads, "beforeSha256": digest,
            "afterSha256": digest_after, "edit": edit, "process": {"command": command, "final": final, **streams},
            "cleanup": "Unique verification artifacts retained in the explicitly selected workspace; owner may remove them."}


def run(home_path, base, issuer, *, device=None, node=None, workspace=None, workdir=None, timeout=30, discovery_only=False):
    report = {"generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(), "passed": False,
              "status": "failed", "protocolVersion": rpc.VERSION, "legacyFallback": False,
              "formalPublication": False, "realHardwareWebAuthnVerified": False,
              "scope": "discovery-only" if discovery_only else "server-to-agent", "deviceIOVerified": False}
    client = None
    try:
        if node and device and node != device:
            raise Diagnostic("contract_mismatch", "node_device_conflict", "--node is an alias of --device; provide the same ID.")
        from .doctor import diagnose
        try:
            report["identity"] = diagnose(base, issuer)
        except (SafetyError, OSError, ValueError) as exc:
            if "build" in str(exc).lower() or "schema differs" in str(exc).lower():
                raise Diagnostic("old_snapshot", "native_build_or_schema_mismatch", "Install the same reviewed native build as the server before authorization.", status="blocked") from exc
            raise Diagnostic("service_identity_mismatch", "anonymous_preflight_failed", "Verify the explicit native origin, build and trusted issuer before signing in.", status="blocked") from exc
        # No role files, access tokens, refresh or signed device action before anonymous preflight.
        from .server.state import open_home, read_json, CLIENT_PROFILE
        with open_home(Path(home_path), "client") as home:
            if read_json(home.fd, CLIENT_PROFILE).get("authMode") != "oauth":
                raise Diagnostic("authentication_failed", "native_oauth_required", "Run auth login, host init/enroll/connect and confirm the target; legacy client.json is never read.")
            from .oauth_client import saved
            _, credential = saved(home, base)
            report["grantedScopes"] = credential["scope"].split()
            client = NativeClient(home, base, timeout=timeout)
            report["contract"] = client.discover()
            if any(m["compatibility"] != "native_schema_supported" for m in report["contract"]["mapping"]):
                if not {"devices:read", "calls:read", "files:read", "files:write", "process:exec"} <= set(report["grantedScopes"]):
                    raise Diagnostic("permission_denied", "required_scope_missing", "Sign in with explicit consent for the required file/process/call scopes.", status="blocked")
                raise Diagnostic("capability_unimplemented", "required_native_contract_missing", "Request the required scopes or upgrade the native agent/service.", status="blocked")
            if not discovery_only:
                if not (device or node) or not workspace or not workdir:
                    raise Diagnostic("target_unavailable", "explicit_target_required", "Provide --device (or --node), --workspace and --workdir; no target is guessed.", status="blocked")
                report["workflow"] = exercise(client, device or node, workspace, workdir)
                report["deviceIOVerified"] = True
        report.update(passed=True, status="passed")
    except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
        report["diagnostic"] = diagnosis(exc); report["status"] = report["diagnostic"]["status"]
    finally:
        report["requests"] = client.records if client else []
    return report
