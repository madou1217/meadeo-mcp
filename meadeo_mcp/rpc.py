"""One bounded modern MCP POST over a direct, origin-bound loopback socket."""
import base64
from contextlib import closing, nullcontext
import http.client
import json
import math
import os
import select
import socket
import stat
import threading
import time
from urllib.parse import urlsplit
import uuid

from . import __version__
from .security import SafetyError
from .oauth import safe_url, connection
from .server.config import check_origin
from .server.grants import client_token
from .server.state import object_pairs

VERSION = "2026-07-28"
LIMIT = 4 * 1024 * 1024
PARAMS_LIMIT = 1024 * 1024
NAMESPACE = "io.modelcontextprotocol/"
RPC_ERROR_DETAILS = frozenset((
    "Method not found", "Invalid client metadata", "Invalid tools cursor", "Unknown tool",
    "Invalid tool arguments", "Invalid file arguments or byte budget", "Device call request id is too long",
))


class RPCFailure(SafetyError):
    def __init__(self, message, http_status, rpc_code=None):
        self.http_status, self.rpc_code = http_status, rpc_code
        super().__init__(message)


def parse_json(raw):
    def invalid(_):
        raise ValueError

    try:
        return json.loads(raw, object_pairs_hook=object_pairs, parse_constant=invalid)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid RPC JSON") from None


def header_value(value):
    if value.isascii() and value.isprintable() and value == value.strip() and not value.startswith("=?base64?"):
        return value
    return "=?base64?" + base64.b64encode(value.encode()).decode() + "?="


def envelope(method, params):
    if (not method or not method.isascii() or not method.isprintable() or method != method.strip()
            or not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict)):
        raise SafetyError("RPC requires a method and a JSON params object")
    meta = {**params.get("_meta", {}), NAMESPACE + "protocolVersion": VERSION,
            NAMESPACE + "clientInfo": {"name": "meadeo-rpc", "version": __version__},
            NAMESPACE + "clientCapabilities": {}}
    message = {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": method, "params": {**params, "_meta": meta}}
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "Mcp-Protocol-Version": VERSION, "Mcp-Method": method}
    field = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}.get(method)
    if field and isinstance(params.get(field), str):
        headers["Mcp-Name"] = header_value(params[field])
    return message, headers


def sse_result(response, progress_token):
    size = 0
    lines = []
    event = ""
    while size <= LIMIT:
        raw = response.readline(LIMIT - size + 1)
        size += len(raw)
        if size > LIMIT:
            break
        if not raw:
            raise SafetyError("MCP stream closed before its final reply")
        line = raw.decode("utf-8").rstrip("\r\n")
        if line:
            key, _, value = line.partition(":")
            if key == "data":
                lines.append(value.removeprefix(" "))
            elif key == "event":
                event = value.removeprefix(" ")
            continue
        if lines and event in ("", "message"):
            frame = parse_json("\n".join(lines))
            if not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0":
                raise SafetyError("Invalid MCP stream message")
            if "id" in frame or "method" not in frame:
                return frame
            if frame["method"] == "notifications/progress":
                params = frame.get("params")
                if (not isinstance(params, dict) or progress_token is None
                        or params.get("progressToken") != progress_token):
                    raise SafetyError("Mismatched MCP progress token")
        lines.clear()
        event = ""
    raise SafetyError("MCP response exceeds size limit")


def read_response(response, message):
    media = response.headers.get_content_type()
    if media == "text/event-stream" and response.status == 200:
        reply = sse_result(response, message["params"]["_meta"].get("progressToken"))
    elif media == "application/json":
        raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise SafetyError("MCP response exceeds size limit")
        reply = parse_json(raw)
    else:
        raise SafetyError(f"Unexpected MCP response (HTTP {response.status})")
    if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != message["id"]
            or ("result" in reply) == ("error" in reply)):
        raise RPCFailure(f"Invalid MCP reply or request refused (HTTP {response.status})", response.status)
    if "error" in reply:
        error = reply["error"]
        code = error.get("code") if isinstance(error, dict) else None
        message = error.get("message") if isinstance(error, dict) else None
        safe = (message in RPC_ERROR_DETAILS or (isinstance(message, str)
                and message.startswith("Insufficient scope: ")))
        detail = message if safe else ""
        raise RPCFailure(f"RPC error {code if type(code) is int else 'unknown'}"
                          + (f": {detail}" if detail else "") + f" (HTTP {response.status})", response.status, code)
    if response.status != 200 or not isinstance(reply["result"], dict):
        raise SafetyError(f"Invalid MCP result (HTTP {response.status})")
    return reply


def request_deadline(timeout):
    if not math.isfinite(timeout) or not 0 < timeout <= 120:
        raise SafetyError("RPC timeout must be positive and at most 120 seconds")
    return time.monotonic() + timeout


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise SafetyError("MCP request deadline exceeded")
    return left


def pipe_params(deadline):
    # EOF frames the complete document. A complete-looking prefix is not a request.
    fd = 0
    if not stat.S_ISFIFO(os.fstat(fd).st_mode):
        raise SafetyError("--params-stdin requires a pipe")
    data = bytearray()
    blocking = os.get_blocking(fd)
    try:
        os.set_blocking(fd, False)
        while True:
            ready, _, _ = select.select([fd], [], [], remaining(deadline))
            if not ready:
                raise SafetyError("MCP request deadline exceeded")
            try:
                chunk = os.read(fd, min(65536, PARAMS_LIMIT + 1 - len(data)))
            except BlockingIOError:
                continue
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > PARAMS_LIMIT:
                raise SafetyError("RPC params exceed size limit")
    finally:
        os.set_blocking(fd, blocking)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise SafetyError("Invalid RPC JSON encoding") from None


def encode_request(message):
    try:
        return json.dumps(message, allow_nan=False).encode()
    except (ValueError, RecursionError):
        raise SafetyError("Invalid RPC JSON") from None


def exchange(origin, token, message, headers, timeout, *, link=None):
    deadline = request_deadline(timeout)
    return _post(origin, token, message, headers, encode_request(message), deadline, link)


def _post(origin, token, message, headers, body, deadline, link):
    url = urlsplit(safe_url(origin, origin_only=True))
    with closing(connection(url, min(5, remaining(deadline)))) as conn:
        conn.connect()
        sock = conn.sock
        expired = threading.Event()

        def abort():
            expired.set()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # Socket read timeouts reset on every chunk. Closing this exact socket
        # also bounds a trickling response, including headers and progress.
        timer = threading.Timer(max(0, deadline - time.monotonic()), abort)
        timer.daemon = True
        timer.start()
        try:
            sock.settimeout(remaining(deadline))
            conn.request("POST", "/mcp", body, {**headers, "Authorization": "Bearer " + token})
            with conn.getresponse() as response:
                reply = read_response(response, message)
                if link is not None:
                    from .request_link import publish
                    publish(link, response.headers)
                return reply
        except http.client.HTTPException:
            raise SafetyError("Invalid MCP HTTP response") from None
        finally:
            timer.cancel()
            timer.join()
            if expired.is_set() or time.monotonic() >= deadline:
                raise SafetyError("MCP request deadline exceeded") from None


def run(home, args):
    from .server.state import CLIENT_PROFILE, read_json
    deadline = request_deadline(args.timeout)
    piped = args.params_stdin
    if piped:
        raw = pipe_params(deadline)
    elif getattr(args, "params_file", None):
        with open(args.params_file, "rb") as stream:
            data = stream.read(PARAMS_LIMIT + 1)
        if len(data) > PARAMS_LIMIT:
            raise SafetyError("MCP params file exceeds size limit")
        try:
            raw = data.decode("utf-8")
        except UnicodeDecodeError:
            raise SafetyError("Invalid RPC JSON") from None
    else:
        raw = args.params_json if args.params_json is not None else "{}"
    params = parse_json(raw)
    message, headers = envelope(args.method, params)
    body = encode_request(message)
    if piped and len(body) > PARAMS_LIMIT:
        raise SafetyError("MCP request exceeds size limit")
    remaining(deadline)
    oauth = read_json(home.fd, CLIENT_PROFILE).get("authMode") == "oauth"
    origin = safe_url(args.url, origin_only=True) if oauth else check_origin(args.url)
    idempotency_key = getattr(args, "idempotency_key", None) or ""
    if oauth:
        from . import host_adapter
        try:
            signed = host_adapter.sign_headers(home, "POST", "/mcp", body,
                                               idempotency_key=idempotency_key)
        except FileNotFoundError:
            raise SafetyError("Trusted host adapter profile required; complete host init and target confirmation") from None
        headers = {**headers, **signed}
    elif idempotency_key:
        headers = {**headers, "Idempotency-Key": idempotency_key}
    fd = getattr(args, "correlation_fd", None)
    socket_context = nullcontext(None)
    if fd is not None:
        from .request_link import channel, require
        import re
        require(home.role == "client" and oauth and args.method == "tools/call" and
                params.keys() == {"name", "arguments"} and params["name"] == "get_tool_result" and
                type(params["arguments"]) is dict and params["arguments"].keys() == {"call_id"} and
                type(params["arguments"]["call_id"]) is str and re.fullmatch("[0-9a-f]{32}", params["arguments"]["call_id"]))
        socket_context = channel(fd, origin)
    with socket_context as link:
        remaining(deadline)
        if oauth:
            from .oauth_client import access_token
            token = access_token(home, origin)
        else:
            token = client_token(home, origin)
        result = _post(origin, token, message, headers, body, deadline, link)
    print(json.dumps(result, ensure_ascii=False))
    if not isinstance(result, dict) or "error" in result:
        return 1
    reply = result.get("result")
    return 1 if isinstance(reply, dict) and reply.get("isError") is True else 0
