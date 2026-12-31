"""Bounded MCP HTTP/stdio clients; authenticated requests never follow redirects."""
from __future__ import annotations
import json
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
from .security import origin

MAX_BODY = 8 * 1024 * 1024
class ProtocolError(RuntimeError):
    pass

class InvalidParams(ProtocolError):
    """Caller parameters rejected before credentials or signing are accessed."""

class _HTTPExchange:
    """Own the socket even after HTTPConnection hands it to HTTPResponse."""
    def __init__(self, connection):
        self.connection = connection
        self.socket = self.response = None
        self.lock = threading.Lock()
        self.stopped = False

    def attach_socket(self):
        with self.lock:
            self.socket = self.connection.sock
            stopped = self.stopped
        if stopped:
            self.abort()
            raise ProtocolError("Request cancelled")

    def attach_response(self, response):
        with self.lock:
            self.response = response
            stopped = self.stopped
        if stopped:
            self.abort()
            raise ProtocolError("Request cancelled")

    def abort(self):
        import socket
        with self.lock:
            self.stopped = True
            sock = self.socket or self.connection.sock
        # Only interrupt here. HTTPResponse.read() also mutates response.fp;
        # closing it concurrently races its own EOF cleanup. The exchange
        # worker owns close() in finally, after shutdown wakes its reader.
        if sock is not None:
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass

    def close(self):
        self.abort()
        try:
            if self.response is not None: self.response.close()
        finally:
            self.connection.close()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def decode_sse(lines, wanted_id, limit=MAX_BODY):
    data, total = [], 0
    deadline = time.monotonic() + 35
    for raw in lines:
        total += len(raw)
        if total > limit or time.monotonic() > deadline:
            raise ProtocolError("SSE response exceeds size/time budget")
        line = raw.decode("utf-8").rstrip("\r\n") if isinstance(raw, bytes) else raw.rstrip("\r\n")
        if line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
        elif line == "" and data:
            item = json.loads("\n".join(data)); data = []
            if item.get("id") == wanted_id:
                return item
    if data:
        item = json.loads("\n".join(data))
        if item.get("id") == wanted_id:
            return item
    raise ProtocolError("No matching JSON-RPC response in SSE")

class HttpMCP:
    """One bounded, cancellable socket per exchange, signed after wire encoding.

    A home supplies the existing OAuth/M16 client identity. Bare bearer clients
    remain useful for public discovery. Credentials never follow redirects.
    """
    def __init__(self, base: str, token: str | None = None, opener=None, *, home=None,
                 timeout=35, protocol="2026-07-28", on_message=None, on_response=None):
        import math
        if not math.isfinite(timeout) or not 0 < timeout <= 120:
            raise ProtocolError("HTTP timeout must be positive and at most 120 seconds")
        if opener is not None:
            raise ProtocolError("Custom redirect-capable HTTP openers are unsupported")
        self.base = origin(base)
        self.token, self.home, self.timeout = token, home, timeout
        self.session, self.protocol, self.sequence = None, protocol, 0
        self.on_message, self.on_response = on_message, on_response
        self._lock, self._active = threading.Lock(), {}

    def cancel(self, request_id):
        key = json.dumps(request_id)
        with self._lock:
            active = list(self._active.get(key, ()))
        for exchange in active: exchange.abort()

    def prepare(self, message):
        from . import rpc, host_adapter
        from .oauth_client import access_token
        headers = {"Accept":"application/json, text/event-stream", "Content-Type":"application/json"}
        method = message["method"]
        if method == 'tools/call':
            params = message.get('params', {})
            if (not isinstance(params, dict) or not isinstance(params.get('name'), str)
                    or not isinstance(params.get('arguments', {}), dict)):
                raise InvalidParams("tools/call requires a string name and object arguments")
        version = self.protocol
        if method == "initialize": version = message.get("params", {}).get("protocolVersion", version)
        if version and method != "initialize": headers["Mcp-Protocol-Version"] = version
        wire = dict(message)
        if version == rpc.VERSION and "id" in message and method != "initialize":
            params = dict(message.get("params", {}))
            _, native_headers = rpc.envelope(method, params)
            meta = {rpc.NAMESPACE+'protocolVersion':version,
                    rpc.NAMESPACE+'clientInfo':{"name":"meadeo-bridge","version":"1"},
                    rpc.NAMESPACE+'clientCapabilities':{}, **params.get('_meta', {})}
            wire['params'] = {**params, '_meta':meta}
            headers.update(native_headers)
        body = json.dumps(wire, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        if len(body) > 1024*1024: raise ProtocolError("Request exceeds size limit")
        token = self.token
        if self.home is not None:
            token = access_token(self.home, self.base)
            if host_adapter.exists(self.home):
                from .server.m16 import requires_idempotency
                import uuid
                tool = message.get('params', {}).get('name') if method == 'tools/call' else None
                # The bridge never retries an execution. Each accepted caller
                # request gets a fresh key, bound into the existing signature.
                key = uuid.uuid4().hex if tool and requires_idempotency(tool) else ''
                headers.update(host_adapter.sign_headers(self.home, 'POST', '/mcp', body, origin=self.base,
                                                        idempotency_key=key))
        if token: headers['Authorization'] = 'Bearer ' + token
        return body, headers

    def exchange(self, message: dict, *, cancelled=None):
        import http.client
        import socket
        from urllib.parse import urlsplit
        cancel = cancelled or threading.Event()
        if cancel.is_set(): raise ProtocolError("Request cancelled")
        body, headers = self.prepare(message)
        url = urlsplit(self.base)
        cls = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
        conn = cls(url.hostname, url.port, timeout=self.timeout)
        # After explicit connect(), cancellation must never cause request() to
        # transparently open a second connection.
        conn.auto_open = 0
        active = _HTTPExchange(conn)
        key = json.dumps(message.get('id'))
        expired = threading.Event()
        def deadline():
            expired.set(); active.abort()
        timer = threading.Timer(self.timeout, deadline); timer.daemon = True
        with self._lock: self._active.setdefault(key, []).append(active)
        try:
            timer.start(); conn.connect()
            active.attach_socket()
            if cancel.is_set(): raise ProtocolError("Request cancelled")
            if expired.is_set(): raise ProtocolError("Upstream request timed out")
            conn.request('POST', '/mcp', body, headers)
            response = conn.getresponse()
            active.attach_response(response)
            if self.on_response:
                self.on_response(message, response.status, response.getheader('X-Request-Id'))
            if response.status in (301,302,303,307,308): raise ProtocolError("Upstream redirect refused")
            if 'id' not in message:
                if response.status not in (200,202,204): raise ProtocolError("MCP HTTP " + str(response.status))
                return None
            if 'text/event-stream' in response.getheader('Content-Type', ''):
                result = self._sse(response, message['id'])
            else:
                raw = response.read(MAX_BODY+1)
                if len(raw) > MAX_BODY: raise ProtocolError("Response exceeds size limit")
                try: result = json.loads(raw)
                except (ValueError, UnicodeError): raise ProtocolError("Invalid upstream JSON") from None
            if (not isinstance(result, dict) or result.get('jsonrpc') != '2.0'
                    or type(result.get('id')) is not type(message['id']) or result.get('id') != message['id']
                    or ('result' in result) == ('error' in result)):
                raise ProtocolError("Invalid upstream JSON-RPC response (HTTP " + str(response.status) + ")")
            if 'error' in result and (not isinstance(result['error'], dict)
                    or type(result['error'].get('code')) is not int
                    or not isinstance(result['error'].get('message'), str)):
                raise ProtocolError("Invalid upstream JSON-RPC error")
            if 'result' in result and not isinstance(result['result'], dict):
                raise ProtocolError("Invalid upstream MCP result")
            if not 200 <= response.status < 300 and 'error' not in result:
                raise ProtocolError("MCP HTTP " + str(response.status))
            if message.get('method') == 'initialize' and 'result' in result:
                self.protocol = result['result'].get('protocolVersion')
            return result
        except (OSError, http.client.HTTPException, ProtocolError, ValueError) as exc:
            if cancel.is_set(): raise ProtocolError("Request cancelled") from None
            if expired.is_set() or isinstance(exc, TimeoutError): raise ProtocolError("Upstream request timed out") from None
            if isinstance(exc, ProtocolError): raise
            if isinstance(exc, ValueError): raise ProtocolError("Invalid upstream response") from None
            raise ProtocolError("Upstream connection failed") from None
        finally:
            timer.cancel()
            try: active.close()
            finally:
                with self._lock:
                    items = self._active.get(key, [])
                    if active in items: items.remove(active)
                    if not items: self._active.pop(key, None)

    def _sse(self, response, request_id):
        total, data = 0, []
        while True:
            raw = response.readline(MAX_BODY-total+1); total += len(raw)
            if total > MAX_BODY: raise ProtocolError("Response exceeds size limit")
            if not raw: raise ProtocolError("Upstream stream closed before final response")
            try: line = raw.decode('utf-8').rstrip('\r\n')
            except UnicodeError: raise ProtocolError("Invalid upstream UTF-8") from None
            if line.startswith('data:'): data.append(line[5:].lstrip(' '))
            elif not line and data:
                try: item = json.loads('\n'.join(data))
                except ValueError: raise ProtocolError("Invalid upstream SSE JSON") from None
                data = []
                if not isinstance(item, dict) or item.get('jsonrpc') != '2.0':
                    raise ProtocolError("Invalid upstream SSE message")
                if 'id' in item:
                    if type(item['id']) is type(request_id) and item['id'] == request_id: return item
                    raise ProtocolError("Upstream response ID mismatch")
                if not isinstance(item.get('method'), str) or not isinstance(item.get('params', {}), dict):
                    raise ProtocolError("Invalid upstream notification")
                if self.on_message: self.on_message(item)

    def rpc(self, method: str, params: dict | None = None):
        with self._lock:
            self.sequence += 1; request_id = self.sequence
        reply = self.exchange({"jsonrpc":"2.0", "id":request_id, "method":method, "params":params or {}})
        if "error" in reply: raise ProtocolError("JSON-RPC error code " + str(reply["error"].get("code")))
        return reply["result"]

    def initialize(self, protocol="2025-03-26"):
        result = self.rpc("initialize", {"protocolVersion":protocol, "capabilities":{},
                                       "clientInfo":{"name":"meadeo-mcp", "version":"0.2.0"}})
        self.exchange({"jsonrpc":"2.0", "method":"notifications/initialized"})
        return result

    def tools(self):
        tools, params, seen = [], {}, set()
        for _ in range(100):
            result = self.rpc("tools/list", params); tools.extend(result.get("tools", []))
            cursor = result.get("nextCursor")
            if not cursor: return tools
            if cursor in seen: raise ProtocolError("Repeated tools cursor")
            seen.add(cursor); params = {"cursor":cursor}
        raise ProtocolError("Too many tool pages")

    def call(self, name, arguments):
        result = self.rpc("tools/call", {"name":name, "arguments":arguments})
        if result.get("isError"): raise ProtocolError("Tool failed: " + name)
        return result

    def close(self):
        with self._lock: active = [c for rows in self._active.values() for c in rows]
        for exchange in active: exchange.abort()

class StdioMCP:
    def __init__(self, argv, env=None):
        self.p = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        self.q = queue.Queue(); self.sequence = 0
        def read():
            for line in self.p.stdout:
                if len(line) > MAX_BODY:
                    self.q.put(ProtocolError("Response too large")); return
                try: self.q.put(json.loads(line))
                except ValueError: continue
            self.q.put(ProtocolError("stdio server exited"))
        threading.Thread(target=read, daemon=True).start()

    def rpc(self, method, params=None):
        self.sequence += 1
        self.p.stdin.write(json.dumps({"jsonrpc":"2.0","id":self.sequence,"method":method,"params":params or {}})+"\n")
        self.p.stdin.flush()
        deadline = time.monotonic()+40
        while time.monotonic() < deadline:
            try: result = self.q.get(timeout=max(0.1, deadline-time.monotonic()))
            except queue.Empty: raise ProtocolError("stdio timed out") from None
            if isinstance(result, Exception): raise result
            if result.get("id") == self.sequence:
                if "error" in result: raise ProtocolError("stdio JSON-RPC error")
                return result["result"]
        raise ProtocolError("stdio timed out")

    def initialize(self):
        result = self.rpc("initialize", {"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"meadeo-test","version":"0.1.0"}})
        self.p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); self.p.stdin.flush()
        return result

    def tools(self): return self.rpc("tools/list")["tools"]
    def call(self, name, arguments):
        result = self.rpc("tools/call", {"name":name,"arguments":arguments})
        if result.get("isError"): raise ProtocolError("Tool failed: " + name)
        return result
    def close(self):
        self.p.terminate()
        try: self.p.wait(timeout=8)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()
        for pipe in (self.p.stdin,self.p.stdout):
            if pipe: pipe.close()

def structured(result: dict) -> dict:
    if isinstance(result.get("structuredContent"), dict): return result["structuredContent"]
    for content in result.get("content", []):
        if content.get("type") == "text":
            try: return json.loads(content["text"])
            except (ValueError, KeyError): pass
    raise ProtocolError("Missing structured tool output")
