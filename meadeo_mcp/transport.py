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
    def __init__(self, base: str, token: str | None = None, opener=None):
        self.base = origin(base)
        self.token, self.session, self.protocol, self.sequence = token, None, None, 0
        self.opener = opener or urllib.request.build_opener(NoRedirect())
        self.opener.addheaders = [("User-Agent", "MeadeoMCP/0.1.0 (MCP client)")]

    def exchange(self, message: dict):
        headers = {"Accept":"application/json, text/event-stream", "Content-Type":"application/json"}
        if self.token: headers["Authorization"] = "Bearer " + self.token
        if self.session: headers["Mcp-Session-Id"] = self.session
        if self.protocol: headers["MCP-Protocol-Version"] = self.protocol
        request = urllib.request.Request(self.base+"/mcp", data=json.dumps(message).encode(), headers=headers)
        try:
            response = self.opener.open(request, timeout=35)
        except urllib.error.HTTPError as e:
            raise ProtocolError("MCP HTTP " + str(e.code)) from None
        with response:
            if response.headers.get("Mcp-Session-Id"):
                self.session = response.headers["Mcp-Session-Id"]
            if "id" not in message:
                return None
            if "text/event-stream" in response.headers.get("Content-Type", ""):
                result = decode_sse(response, message["id"])
            else:
                raw = response.read(MAX_BODY+1)
                if len(raw) > MAX_BODY: raise ProtocolError("Response too large")
                result = json.loads(raw)
            if result.get("id") != message["id"]:
                raise ProtocolError("JSON-RPC response ID mismatch")
            if message.get("method") == "initialize" and "result" in result:
                self.protocol = result["result"].get("protocolVersion")
            return result

    def rpc(self, method: str, params: dict | None = None):
        self.sequence += 1
        reply = self.exchange({"jsonrpc":"2.0", "id":self.sequence, "method":method, "params":params or {}})
        if "error" in reply:
            raise ProtocolError("JSON-RPC error code " + str(reply["error"].get("code")))
        return reply["result"]

    def initialize(self):
        result = self.rpc("initialize", {"protocolVersion":"2025-03-26", "capabilities":{},
                                       "clientInfo":{"name":"meadeo-mcp", "version":"0.1.0"}})
        self.exchange({"jsonrpc":"2.0", "method":"notifications/initialized"})
        return result

    def tools(self):
        tools, params, seen = [], {}, set()
        for _ in range(100):
            result = self.rpc("tools/list", params)
            tools.extend(result.get("tools", []))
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
        if not self.session: return
        h = {"Mcp-Session-Id":self.session}
        if self.token: h["Authorization"] = "Bearer " + self.token
        if self.protocol: h["MCP-Protocol-Version"] = self.protocol
        try:
            self.opener.open(urllib.request.Request(self.base+"/mcp", headers=h, method="DELETE"), timeout=5).close()
        except (urllib.error.URLError, OSError): pass
        self.session = None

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
