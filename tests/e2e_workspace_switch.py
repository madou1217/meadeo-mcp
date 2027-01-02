#!/usr/bin/env python3
"""End-to-end browser test for Meadeo Remote multi-workspace switching.

The test is deliberately dependency-free (Python standard library only) and
uses a real Chrome/Edge browser through the Chrome DevTools Protocol:

1. Starts a local fixture server serving the real client/public assets and a
   mock /api/session + /api/mcp backend with two workspaces.
2. Creates two real workspace directories on the host filesystem and serves
   list_directory/read_file directly from those directories, so running this
   test on Windows exercises a genuine Windows workspace path and files.
3. Drives a real browser (headless by default) to verify workspace browsing,
   workspace switching, workspace-scoped tool arguments, root breadcrumb jumps,
   large-file preview loading and selection persistence across reloads.

Usage:
    python3 tests/e2e_workspace_switch.py
    python3 tests/e2e_workspace_switch.py --browser "C:/Program Files/Google/Chrome/Application/chrome.exe"
    python3 tests/e2e_workspace_switch.py --headed --keep
"""
import argparse
import base64
import http.server
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLIENT_PUBLIC = ROOT / "client" / "public"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}

STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/app.js": "app.js",
    "/styles.css": "styles.css",
    "/logo.svg": "logo.svg",
    "/preview-core.mjs": "preview-core.mjs",
    "/workspace-core.mjs": "workspace-core.mjs",
    "/os-icons.mjs": "os-icons.mjs",
    "/i18n.mjs": "i18n.mjs",
    "/tool-i18n.mjs": "tool-i18n.mjs",
    "/locales/zh-CN.mjs": "locales/zh-CN.mjs",
    "/locales/en-US.mjs": "locales/en-US.mjs",
    "/locales/ru-RU.mjs": "locales/ru-RU.mjs",
    "/locales/kk-KZ.mjs": "locales/kk-KZ.mjs",
    "/fonts/inter-latin-wght-normal.woff2": "fonts/inter-latin-wght-normal.woff2",
    "/fonts/inter-latin-ext-wght-normal.woff2": "fonts/inter-latin-ext-wght-normal.woff2",
    "/fonts/jetbrains-mono-latin-wght-normal.woff2": "fonts/jetbrains-mono-latin-wght-normal.woff2",
    "/fonts/jetbrains-mono-latin-ext-wght-normal.woff2": "fonts/jetbrains-mono-latin-ext-wght-normal.woff2",
}


class ToolError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Fixture:
    def __init__(self, workspaces, roots, devices, device_infos=None):
        self.workspaces = workspaces
        self.roots = roots
        self.devices = devices
        self.device_infos = device_infos or {}
        self.calls = []
        self.lock = threading.Lock()

    def record(self, name, arguments):
        with self.lock:
            self.calls.append({"name": name, "arguments": arguments or {}})

    def snapshot(self):
        with self.lock:
            return list(self.calls)

    def _require_workspace(self, workspace_id, device_id):
        ws = next((w for w in self.workspaces if w["workspaceId"] == workspace_id), None)
        if ws is None or ws["deviceId"] != device_id:
            raise ToolError("invalid_arguments")
        return ws

    def _resolve(self, workspace_id, rel):
        root = self.roots.get(workspace_id)
        if root is None:
            raise ToolError("workspace_boundary")
        root_path = root.resolve()
        rel = str(rel if rel is not None else ".").replace("\\", "/")
        if rel in ("", "."):
            target = root_path
        else:
            parts = [p for p in rel.split("/") if p]
            if any(p in (".", "..") for p in parts):
                raise ToolError("invalid_path")
            target = root_path.joinpath(*parts).resolve()
            try:
                same = os.path.commonpath([os.path.normcase(str(root_path)), os.path.normcase(str(target))])
            except ValueError:
                raise ToolError("workspace_boundary")
            if same != os.path.normcase(str(root_path)):
                raise ToolError("workspace_boundary")
        return target

    def list_directory(self, workspace_id, rel):
        target = self._resolve(workspace_id, rel)
        if not target.is_dir():
            raise ToolError("not_found")
        entries = []
        children = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        for child in children:
            name = child.name
            rel_path = name if rel in ("", ".") else str(rel).rstrip("/") + "/" + name
            entries.append({"path": rel_path, "type": "directory" if child.is_dir() else "file"})
        return {"path": rel or ".", "entries": entries, "offset": 0, "nextOffset": len(entries), "hasMore": False}

    def read_file(self, workspace_id, rel, offset=0, length=8192):
        target = self._resolve(workspace_id, rel)
        if not target.is_file():
            raise ToolError("not_found")
        data = target.read_bytes()
        offset = int(offset or 0)
        length = min(int(length or 8192), 8192)
        if offset > len(data):
            raise ToolError("offset_out_of_range")
        chunk = data[offset:offset + length]
        while chunk:
            try:
                text = chunk.decode("utf-8")
                break
            except UnicodeDecodeError:
                chunk = chunk[:-1]
        else:
            text = ""
        end = offset + len(chunk)
        return {
            "path": rel,
            "type": "file",
            "contentType": "text",
            "mode": 0o644,
            "size": len(data),
            "content": text,
            "encoding": "utf-8",
            "offset": offset,
            "nextOffset": end,
            "returnedBytes": len(chunk),
            "hasMore": end < len(data),
        }

    def tool_call(self, name, args):
        self.record(name, args)
        if name == "list_devices":
            return {"devices": self.devices, "requestId": "e2e"}
        if name == "list_workspaces":
            return {"deviceId": self.devices[0]["deviceId"], "workspaces": self.workspaces, "requestId": "e2e"}
        if name == "get_device_info":
            info = self.device_infos.get(args.get("deviceId"))
            if info is None:
                raise ToolError("device_not_found")
            return dict(info)
        if name == "list_directory":
            ws = self._require_workspace(args.get("workspaceId"), args.get("deviceId"))
            return self.list_directory(ws["workspaceId"], args.get("path", "."))
        if name == "read_file":
            ws = self._require_workspace(args.get("workspaceId"), args.get("deviceId"))
            return self.read_file(ws["workspaceId"], args.get("path"), args.get("offset", 0), args.get("length", 8192))
        raise ToolError("unknown_tool")


def start_fixture_server(fixture, public_dir):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "MeadeoE2EFixture/1"
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, body, content_type):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, value):
            self._send(status, json.dumps(value, ensure_ascii=False), "application/json; charset=utf-8")

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            port = self.server.server_address[1]
            if path == "/api/session":
                now = int(time.time())
                self._json(200, {
                    "authenticated": True,
                    "account": {"sub": "e2e-user", "username": "e2e", "displayName": "E2E Tester"},
                    "clientId": "e2e-client",
                    "issuer": "http://127.0.0.1:%d" % port,
                    "mcpUrl": "http://127.0.0.1:%d/mcp" % port,
                    "resource": "http://127.0.0.1:%d/mcp" % port,
                    "scope": "openid offline_access devices:read calls:read files:read files:write process:exec",
                    "expiresAt": now + 3600,
                    "createdAt": now,
                    "updatedAt": now,
                })
                return
            if path == "/favicon.ico":
                self._send(204, b"", "text/plain")
                return
            name = STATIC_FILES.get(path)
            if name:
                target = public_dir / name
                if not target.is_file():
                    self._send(404, "Not found", "text/plain; charset=utf-8")
                    return
                content_type = CONTENT_TYPES.get(target.suffix, "application/octet-stream")
                self._send(200, target.read_bytes(), content_type)
                return
            self._send(404, "Not found", "text/plain; charset=utf-8")

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if path == "/api/mcp":
                try:
                    body = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._json(400, {"ok": False, "error": "invalid_json"})
                    return
                method = body.get("method")
                params = body.get("params") if isinstance(body.get("params"), dict) else {}
                if method == "tools/list":
                    tools = [
                        {"name": "list_devices", "description": "List devices"},
                        {"name": "list_workspaces", "description": "List workspaces"},
                        {"name": "list_directory", "description": "List a directory"},
                        {"name": "read_file", "description": "Read a file"},
                    ]
                    self._json(200, {"ok": True, "result": {"tools": tools}})
                    return
                if method == "tools/call":
                    try:
                        payload = fixture.tool_call(params.get("name"), params.get("arguments") or {})
                    except ToolError as exc:
                        payload = {"code": exc.code}
                    result = {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]}
                    self._json(200, {"ok": True, "result": result})
                    return
                self._json(400, {"ok": False, "error": "unsupported_method"})
                return
            self._json(404, {"ok": False, "error": "not_found"})

    class FixtureServer(http.server.ThreadingHTTPServer):
        request_queue_size = 128

        def handle_error(self, request, client_address):
            import sys as _sys
            if isinstance(_sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
                return
            super().handle_error(request, client_address)

    server = FixtureServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class CDPError(RuntimeError):
    pass


class WebSocket:
    def __init__(self, url, timeout=15):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "ws":
            raise CDPError("unsupported websocket scheme: " + parsed.scheme)
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path + (("?" + parsed.query) if parsed.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ) % (path, host, port, key)
        self.sock.sendall(request.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("websocket handshake closed")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        status = head.split(b"\r\n", 1)[0].decode("latin1")
        if " 101 " not in status:
            raise CDPError("websocket handshake failed: " + status)
        self.buf = rest

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise CDPError("websocket closed")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def _frame(self, opcode, payload):
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        mask = os.urandom(4)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text):
        self._frame(0x1, text.encode("utf-8"))

    def recv_text(self):
        fragments = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = b1 & 0x80
            opcode = b1 & 0x0F
            masked = b2 & 0x80
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(n)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:
                self._frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                raise CDPError("websocket closed by browser")
            if opcode in (0x1, 0x2):
                fragments = [payload]
            elif opcode == 0x0:
                fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class CDP:
    def __init__(self, ws_url):
        self.ws = WebSocket(ws_url)
        self.next_id = 0
        self.events = []

    def call(self, method, params=None):
        self.next_id += 1
        mid = self.next_id
        self.ws.send_text(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            message = json.loads(self.ws.recv_text())
            if message.get("id") == mid:
                if "error" in message:
                    raise CDPError(method + ": " + json.dumps(message["error"]))
                return message.get("result", {})
            self.events.append(message)

    def eval(self, expression, await_promise=True):
        result = self.call("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
        })
        if "exceptionDetails" in result:
            raise CDPError("JS exception: " + json.dumps(result["exceptionDetails"], ensure_ascii=False)[:600])
        return result.get("result", {}).get("value")


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def find_browser(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("MEADEO_E2E_BROWSER") or os.environ.get("CHROME_PATH")
    if env:
        candidates.append(env)
    if os.name == "nt":
        for base in [os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"), os.environ.get("LOCALAPPDATA")]:
            if base:
                candidates.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
                candidates.append(os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
    elif sys.platform == "darwin":
        candidates += [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    raise RuntimeError("No Chrome/Edge browser found; pass --browser or set MEADEO_E2E_BROWSER")


def http_get_json(url):
    with urllib.request.urlopen(url, timeout=1.5) as response:
        return json.loads(response.read().decode("utf-8"))


def launch_browser(exe, url, headed=False):
    port = free_port()
    profile = tempfile.mkdtemp(prefix="meadeo-e2e-profile-")
    args = [
        exe,
        "--remote-debugging-port=%d" % port,
        "--user-data-dir=" + profile,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-extensions",
        "--disable-sync",
        "--disable-gpu",
        "--disable-features=Translate,MediaRouter",
        "--no-proxy-server",
        "--window-size=1440,1000",
        "--lang=zh-CN",
        "--accept-lang=zh-CN",
    ]
    if not headed:
        args.append("--headless=new")
    if sys.platform == "darwin":
        args.append("--use-mock-keychain")
    args.append(url)
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            http_get_json("http://127.0.0.1:%d/json/version" % port)
            break
        except Exception:
            if proc.poll() is not None:
                raise RuntimeError("browser exited early with code %s" % proc.returncode)
            time.sleep(0.15)
    else:
        raise RuntimeError("browser debugging port did not become ready")
    targets = []
    deadline = time.time() + 8
    while time.time() < deadline:
        try:
            targets = [t for t in http_get_json("http://127.0.0.1:%d/json/list" % port) if t.get("type") == "page"]
            if targets:
                break
        except Exception:
            pass
        time.sleep(0.15)
    if not targets:
        raise RuntimeError("browser did not expose a page target")
    ws_url = targets[0]["webSocketDebuggerUrl"]
    return proc, profile, port, ws_url


def close_browser(proc, profile, cdp):
    try:
        if cdp is not None:
            cdp.call("Browser.close")
    except Exception:
        pass
    try:
        if cdp is not None:
            cdp.ws.close()
    except Exception:
        pass
    try:
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    for _ in range(30):
        try:
            shutil.rmtree(profile)
            break
        except FileNotFoundError:
            break
        except OSError:
            time.sleep(0.2)


def wait_until(description, predicate, timeout=15, interval=0.12):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            value = predicate()
            if value:
                return value
            last = value
        except Exception as exc:
            last = exc
        time.sleep(interval)
    raise AssertionError("timeout waiting for %s (last=%r)" % (description, last))


def wait_js(cdp, description, expression, timeout=15):
    return wait_until(description, lambda: cdp.eval(expression), timeout=timeout)


def write_workspaces():
    base = Path(tempfile.mkdtemp(prefix="meadeo-e2e-ws-"))
    alpha = base / "alpha-workspace"
    beta = base / "beta-workspace"
    for d in (alpha, beta, alpha / "nested", beta / "docs"):
        d.mkdir(parents=True, exist_ok=True)
    def write_lf(path, text):
        path.write_bytes(text.encode("utf-8"))
    write_lf(alpha / "alpha.txt", "Alpha workspace file\nline 2\n")
    write_lf(alpha / "nested" / "inner.txt", "alpha inner\n")
    beta_line = "Beta workspace file on " + platform.system() + "\nsecond line\n"
    write_lf(beta / "beta.txt", beta_line)
    write_lf(beta / "docs" / "guide.txt", "Beta docs guide\n")
    big_lines = ["big-line-%04d %s" % (i, "x" * 30) for i in range(1, 1201)]
    write_lf(beta / "big.txt", "\n".join(big_lines) + "\n")
    return base, alpha, beta, beta_line, big_lines


def build_fixture(alpha, beta):
    now = "2027-01-01T00:00:00Z"
    workspaces = [
        {
            "workspaceId": "ws-alpha",
            "deviceId": "e2e-device-alpha",
            "requestedPath": str(alpha),
            "canonicalRoot": str(alpha),
            "label": "Alpha workspace",
            "permissions": ["read", "write"],
            "rootStatus": "confirmed",
            "status": "active",
            "updatedAt": now,
            "registeredAt": now,
            "owner": "e2e-user",
        },
        {
            "workspaceId": "ws-beta",
            "deviceId": "e2e-device-beta",
            "requestedPath": str(beta),
            "canonicalRoot": str(beta),
            "label": "Beta workspace",
            "permissions": ["read", "write", "exec"],
            "rootStatus": "confirmed",
            "status": "active",
            "updatedAt": now,
            "registeredAt": now,
            "owner": "e2e-user",
        },
    ]
    devices = [
        {"deviceId": "e2e-device-alpha", "name": "Alpha device", "status": "online", "epoch": 3, "agentEventTime": True},
        {"deviceId": "e2e-device-beta", "name": "Beta device", "status": "online", "epoch": 7, "agentEventTime": True},
    ]
    capabilities = ["get_device_info", "list_devices", "list_workspaces", "list_directory", "read_file"]
    device_infos = {
        "e2e-device-alpha": {
            "hostname": "alpha-e2e", "os": "Linux", "osVersion": "Ubuntu 26.04.1 LTS", "osId": "ubuntu",
            "architecture": "x86_64", "agentVersion": "e2e", "capabilities": capabilities,
        },
        "e2e-device-beta": {
            "hostname": "beta-e2e", "os": "Linux", "osVersion": "Debian GNU/Linux 12 (bookworm)", "osId": "debian",
            "architecture": "x86_64", "agentVersion": "e2e", "capabilities": capabilities,
        },
    }
    return Fixture(workspaces, {"ws-alpha": alpha, "ws-beta": beta}, devices, device_infos)


def run(args):
    if not CLIENT_PUBLIC.is_dir():
        raise RuntimeError("client/public not found next to tests: %s" % CLIENT_PUBLIC)
    base = alpha = beta = None
    server = None
    proc = None
    profile = None
    cdp = None
    results = []
    try:
        base, alpha, beta, beta_line, big_lines = write_workspaces()
        fixture = build_fixture(alpha, beta)
        server = start_fixture_server(fixture, CLIENT_PUBLIC)
        port = server.server_address[1]
        url = "http://127.0.0.1:%d/" % port
        browser = find_browser(args.browser)
        print("E2E platform=%s browser=%s url=%s" % (platform.system(), browser, url), flush=True)
        print("E2E alpha=%s" % alpha, flush=True)
        print("E2E beta=%s" % beta, flush=True)
        proc, profile, debug_port, ws_url = launch_browser(browser, url, headed=args.headed)
        cdp = CDP(ws_url)
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        cdp.call("Page.navigate", {"url": url})

        def check(name, condition, detail=""):
            if not condition:
                raise AssertionError("%s%s" % (name, (": " + str(detail)) if detail else ""))
            results.append(name)
            print("PASS " + name, flush=True)

        wait_js(cdp, "shell loaded", "document.querySelectorAll('.nav-item').length >= 6 && !!document.querySelector('.top-title')")
        check("shell-uses-mocked-session", "Meadeo Remote" in (cdp.eval("document.title") or ""))

        wait_js(cdp, "overview os icons", "document.querySelectorAll('.device-card').length === 2 && !!document.querySelector('.device-card .device-icon.distro-ubuntu') && !!document.querySelector('.device-card .device-icon.distro-debian') && document.querySelectorAll('.device-card .device-icon svg').length === 2", timeout=15)
        device_icons = cdp.eval("""(function(){return [...document.querySelectorAll('.device-card')].map(function(c){
            var icon=c.querySelector('.device-icon');
            return {name:(c.querySelector('.device-name')||{}).textContent||'',
                    cls:icon?icon.className:'', title:icon?icon.getAttribute('title'):'',
                    shapes:icon&&icon.querySelector('svg')?icon.querySelector('svg').querySelectorAll('path,circle,ellipse').length:0};
        });})()""")
        device_by_name = {d["name"]: d for d in device_icons}
        check("device-cards-show-distro-icons",
              device_by_name.get("Alpha device", {}).get("cls") == "device-icon os-linux distro-ubuntu"
              and device_by_name.get("Beta device", {}).get("cls") == "device-icon os-linux distro-debian"
              and device_by_name.get("Alpha device", {}).get("shapes", 0) >= 3
              and device_by_name.get("Beta device", {}).get("shapes", 0) >= 2, device_icons)
        check("device-cards-show-os-version-tooltips",
              device_by_name.get("Alpha device", {}).get("title") == "Ubuntu 26.04.1 LTS"
              and device_by_name.get("Beta device", {}).get("title") == "Debian GNU/Linux 12 (bookworm)", device_icons)

        cdp.eval("(function(){var b=document.querySelector('.nav-item[data-view=\"workspaces\"]'); if(b) b.click(); return !!b;})()")
        wait_js(cdp, "workspace cards", "document.querySelectorAll('.workspace-card').length === 2")
        cards = cdp.eval("""(function(){return [...document.querySelectorAll('.workspace-card')].map(function(c){
            return {label:(c.querySelector('.ws-label span')||{}).textContent||'',
                    path:(c.querySelector('.ws-path')||{}).textContent||'',
                    buttons:c.querySelectorAll('.ws-open-btn').length,
                    disabled:!!(c.querySelector('.ws-open-btn')||{}).disabled};
        });})()""")
        by_label = {c["label"]: c for c in cards}
        check("two-workspace-cards-rendered", set(by_label.keys()) == {"Alpha workspace", "Beta workspace"}, cards)
        check("workspace-cards-show-real-roots", by_label["Alpha workspace"]["path"] == str(alpha) and by_label["Beta workspace"]["path"] == str(beta), cards)
        check("workspace-cards-expose-browse-action", all(not c["disabled"] and c["buttons"] == 1 for c in cards), cards)

        wait_js(cdp, "workspace os icons", "document.querySelectorAll('.workspace-card .os-icon').length === 2 && !!document.querySelector('.workspace-card .os-icon.distro-ubuntu') && !!document.querySelector('.workspace-card .os-icon.distro-debian') && document.querySelectorAll('.workspace-card .os-icon svg').length === 2", timeout=15)
        ws_icons = cdp.eval("""(function(){return [...document.querySelectorAll('.workspace-card')].map(function(c){
            var icon=c.querySelector('.os-icon');
            return {label:(c.querySelector('.ws-label span')||{}).textContent||'',
                    cls:icon?icon.className:'', title:icon?icon.getAttribute('title'):'',
                    shapes:icon&&icon.querySelector('svg')?icon.querySelector('svg').querySelectorAll('path,circle,ellipse').length:0};
        });})()""")
        ws_by_label = {w["label"]: w for w in ws_icons}
        check("workspace-cards-show-distro-icons",
              ws_by_label.get("Alpha workspace", {}).get("cls") == "os-icon os-linux distro-ubuntu"
              and ws_by_label.get("Beta workspace", {}).get("cls") == "os-icon os-linux distro-debian"
              and ws_by_label.get("Alpha workspace", {}).get("shapes", 0) >= 3
              and ws_by_label.get("Beta workspace", {}).get("shapes", 0) >= 2, ws_icons)
        check("workspace-cards-show-os-version-tooltips",
              ws_by_label.get("Alpha workspace", {}).get("title") == "Ubuntu 26.04.1 LTS"
              and ws_by_label.get("Beta workspace", {}).get("title") == "Debian GNU/Linux 12 (bookworm)", ws_icons)

        call_mark = len(fixture.snapshot())
        clicked = cdp.eval("""(function(){var card=[...document.querySelectorAll('.workspace-card')].find(function(c){
            return (c.querySelector('.ws-label span')||{}).textContent === 'Beta workspace';
        }); if(!card) return false; card.querySelector('.ws-open-btn').click(); return true;})()""")
        check("beta-browse-button-clicked", clicked is True)
        wait_js(cdp, "beta workspace files loaded", "document.title.indexOf('\u6587\u4ef6') === 0 && document.querySelectorAll('.file-row').length === 3 && !!document.querySelector('.files-context')")

        state = cdp.eval("""(function(){
            var ctx=document.querySelector('.files-context');
            var sel=document.getElementById('files-workspace-select');
            var rootCrumb=document.querySelector('.crumb.crumb-root');
            var list=document.querySelector('.file-list');
            return {
                ctx: ctx ? ctx.innerText : '',
                selected: sel ? sel.value : null,
                options: sel ? [...sel.options].map(function(o){return {value:o.value,text:o.textContent,selected:o.selected};}) : [],
                crumbs: [...document.querySelectorAll('.crumb')].map(function(c){return c.innerText.trim();}),
                rootTitle: rootCrumb ? rootCrumb.getAttribute('title') : null,
                rows: [...document.querySelectorAll('.file-name')].map(function(e){return e.innerText;}),
                bodyText: document.body.innerText,
                listOverflow: list ? list.scrollWidth - list.clientWidth : null,
                docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
            };
        })()""")
        check("beta-context-shows-workspace-and-path", "Beta workspace" in state["ctx"] and "\u5df2\u6388\u6743\u5de5\u4f5c\u533a" in state["ctx"] and str(beta) in state["ctx"], state["ctx"])
        check("workspace-selector-lists-both-workspaces", state["selected"] == "ws-beta" and len(state["options"]) == 2 and {o["value"] for o in state["options"]} == {"ws-alpha", "ws-beta"}, state["options"])
        check("workspace-options-include-device-hints", any("Alpha workspace" in o["text"] and "e2e" in o["text"] for o in state["options"]) and any("Beta workspace" in o["text"] and "e2e" in o["text"] for o in state["options"]), state["options"])
        check("beta-root-breadcrumb-named-by-workspace", state["crumbs"] == ["Beta workspace"] and state["rootTitle"] and str(beta) in state["rootTitle"], state["crumbs"])
        check("no-ambiguous-root-wording", "\u5de5\u4f5c\u533a\u6839\u76ee\u5f55" not in state["bodyText"] and "\u6839\u76ee\u5f55" not in state["bodyText"])
        check("beta-root-rows-match-real-directory", state["rows"] == ["docs", "beta.txt", "big.txt"], state["rows"])
        check("no-horizontal-overflow", state["listOverflow"] <= 0 and state["docOverflow"] <= 0, state)
        beta_calls = fixture.snapshot()[call_mark:]
        dir_calls = [c for c in beta_calls if c["name"] == "list_directory"]
        check("beta-list-directory-scoped-to-beta-device", len(dir_calls) == 1 and dir_calls[0]["arguments"].get("workspaceId") == "ws-beta" and dir_calls[0]["arguments"].get("deviceId") == "e2e-device-beta" and dir_calls[0]["arguments"].get("path") == ".", dir_calls)

        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-file')==='beta.txt';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "beta.txt preview loaded", "(!document.querySelector('.preview-title') || document.querySelector('.preview-title').innerText === 'beta.txt') && document.querySelectorAll('.code-line').length >= 2")
        preview = cdp.eval("""(function(){var lines=[...document.querySelectorAll('.code-line .lc')].map(function(e){return e.textContent;}); return {title:(document.querySelector('.preview-title')||{}).innerText, text:lines.join('\\n'), meta:(document.querySelector('.preview-meta')||{}).innerText};})()""")
        check("beta-file-preview-matches-real-file", preview["title"] == "beta.txt" and preview["text"].split("\n")[0] == beta_line.split("\n")[0] and "Beta docs" not in preview["text"], preview)
        read_calls = [c for c in fixture.snapshot() if c["name"] == "read_file" and c["arguments"].get("path") == "beta.txt"]
        check("beta-read-file-scoped-to-beta-device", len(read_calls) >= 1 and read_calls[-1]["arguments"].get("workspaceId") == "ws-beta" and read_calls[-1]["arguments"].get("deviceId") == "e2e-device-beta", read_calls)

        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-dir')==='docs';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "beta docs directory", "document.querySelectorAll('.file-row').length === 1 && document.querySelectorAll('.crumb').length === 2")
        docs_state = cdp.eval("""(function(){return {crumbs:[...document.querySelectorAll('.crumb')].map(function(c){return c.innerText.trim();}),rows:[...document.querySelectorAll('.file-name')].map(function(e){return e.innerText;}),previewEmpty:!!document.querySelector('.preview-empty')};})()""")
        check("navigate-into-workspace-subdirectory", docs_state["crumbs"] == ["Beta workspace", "docs"] and docs_state["rows"] == ["guide.txt"] and docs_state["previewEmpty"], docs_state)
        cdp.eval("(function(){var c=document.querySelector('.crumb.crumb-root'); if(c) c.click(); return !!c;})()")
        wait_js(cdp, "back to beta root", "document.querySelectorAll('.crumb').length === 1 && document.querySelectorAll('.file-row').length === 3")
        check("root-breadcrumb-jumps-to-workspace-root", cdp.eval("document.querySelector('.crumb.crumb-root').innerText.trim()") == "Beta workspace")

        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-file')==='big.txt';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "large big.txt preview", "document.querySelector('.preview-title') && document.querySelector('.preview-title').innerText === 'big.txt' && !!document.getElementById('preview-more')")
        big_before = cdp.eval("document.querySelectorAll('.code-line').length")
        big_mark = len(fixture.snapshot())
        cdp.eval("document.getElementById('preview-more').click(); 'clicked'")
        wait_js(cdp, "large preview loaded more", "document.querySelectorAll('.code-line').length > %d" % big_before)
        big_state = cdp.eval("""(function(){var lines=[...document.querySelectorAll('.code-line .lc')].map(function(e){return e.textContent;}); return {lines:lines.length, first:lines[0], foot:!!document.getElementById('preview-more')};})()""")
        check("large-preview-load-more-works-on-real-workspace-file", big_state["lines"] > big_before and big_state["first"] == big_lines[0], big_state)
        big_calls = [c for c in fixture.snapshot()[big_mark:] if c["name"] == "read_file"]
        check("large-preview-next-page-scoped-to-beta", len(big_calls) >= 1 and all(c["arguments"].get("workspaceId") == "ws-beta" and c["arguments"].get("deviceId") == "e2e-device-beta" and int(c["arguments"].get("offset", 0)) > 0 for c in big_calls), big_calls)
        check("large-preview-content-consistent", big_state["lines"] >= 700, big_state)

        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-file')==='beta.txt';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "beta preview open before switch", "document.querySelector('.preview-title') && document.querySelector('.preview-title').innerText === 'beta.txt'")
        switch_mark = len(fixture.snapshot())
        cdp.eval("""(function(){var s=document.getElementById('files-workspace-select'); if(!s) return false; s.value='ws-alpha'; s.dispatchEvent(new Event('change',{bubbles:true})); return true;})()""")
        wait_js(cdp, "alpha workspace loaded after select", "document.querySelector('.files-context') && document.querySelector('.files-context').innerText.indexOf('Alpha workspace') >= 0 && document.querySelectorAll('.file-row').length === 2")
        alpha_state = cdp.eval("""(function(){var sel=document.getElementById('files-workspace-select'); var ctx=document.querySelector('.files-context'); return {ctx:ctx.innerText, selected:sel.value, crumbs:[...document.querySelectorAll('.crumb')].map(function(c){return c.innerText.trim();}), rows:[...document.querySelectorAll('.file-name')].map(function(e){return e.innerText;}), previewTitle:(document.querySelector('.preview-title')||{}).innerText||null, previewEmpty:!!document.querySelector('.preview-empty'), stored:localStorage.getItem('meadeo_selected_workspace')};})()""")
        check("select-switch-updates-context-and-rows", "Alpha workspace" in alpha_state["ctx"] and str(alpha) in alpha_state["ctx"] and alpha_state["selected"] == "ws-alpha" and alpha_state["rows"] == ["nested", "alpha.txt"], alpha_state)
        check("select-switch-clears-previous-preview", alpha_state["previewTitle"] is None and alpha_state["previewEmpty"] is True, alpha_state)
        check("select-switch-persists-selection", alpha_state["stored"] == "ws-alpha", alpha_state)
        switch_calls = fixture.snapshot()[switch_mark:]
        switch_dirs = [c for c in switch_calls if c["name"] == "list_directory"]
        check("select-switch-uses-alpha-device-and-workspace", len(switch_dirs) == 1 and switch_dirs[0]["arguments"].get("workspaceId") == "ws-alpha" and switch_dirs[0]["arguments"].get("deviceId") == "e2e-device-alpha" and all(c["arguments"].get("workspaceId") != "ws-beta" for c in switch_calls if c["name"] in ("list_directory", "read_file")), switch_dirs)

        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-dir')==='nested';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "alpha nested directory", "document.querySelectorAll('.file-row').length === 1")
        cdp.eval("""(function(){var r=[...document.querySelectorAll('.file-row')].find(function(e){return e.getAttribute('data-file')==='nested/inner.txt';}); if(r) r.click(); return !!r;})()""")
        wait_js(cdp, "alpha inner.txt preview", "document.querySelector('.preview-title') && document.querySelector('.preview-title').innerText === 'inner.txt' && document.querySelectorAll('.code-line').length >= 1")
        check("alpha-nested-file-preview", cdp.eval("document.querySelector('.code-line .lc').textContent") == "alpha inner")

        reload_mark = len(fixture.snapshot())
        cdp.call("Page.reload", {"ignoreCache": True})
        wait_until("shell after reload", lambda: cdp.eval("document.querySelectorAll('.nav-item').length >= 6 && !!document.querySelector('.top-title')"), timeout=15)
        cdp.eval("(function(){var b=document.querySelector('.nav-item[data-view=\"files\"]'); if(b) b.click(); return !!b;})()")
        wait_js(cdp, "files after reload", "!!document.querySelector('.files-context') && document.querySelectorAll('.file-row').length === 2")
        reload_state = cdp.eval("""(function(){var sel=document.getElementById('files-workspace-select'); return {ctx:document.querySelector('.files-context').innerText, selected:sel?sel.value:null, rows:[...document.querySelectorAll('.file-name')].map(function(e){return e.innerText;}), stored:localStorage.getItem('meadeo_selected_workspace')};})()""")
        check("selected-workspace-survives-reload", "Alpha workspace" in reload_state["ctx"] and reload_state["selected"] == "ws-alpha" and reload_state["rows"] == ["nested", "alpha.txt"], reload_state)
        reload_calls = [c for c in fixture.snapshot()[reload_mark:] if c["name"] in ("list_directory", "read_file")]
        check("post-reload-calls-use-alpha-device", len(reload_calls) >= 1 and all(c["arguments"].get("workspaceId") == "ws-alpha" and c["arguments"].get("deviceId") == "e2e-device-alpha" for c in reload_calls), reload_calls)

        if os.name == "nt":
            check("windows-workspace-uses-real-windows-path", bool(re.match(r"^[A-Za-z]:[\\/]", str(beta))) and bool(re.match(r"^[A-Za-z]:[\\/]", str(alpha))), (str(alpha), str(beta)))

        print("RESULT PASS %d checks platform=%s" % (len(results), platform.system()), flush=True)
        return 0
    finally:
        if cdp is not None and proc is not None:
            close_browser(proc, profile, cdp)
        elif proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        if base is not None and not args.keep:
            for _ in range(10):
                try:
                    shutil.rmtree(base)
                    break
                except OSError:
                    time.sleep(0.15)


def main():
    parser = argparse.ArgumentParser(description="Meadeo Remote multi-workspace E2E browser test")
    parser.add_argument("--browser", default="", help="path to Chrome/Edge executable")
    parser.add_argument("--headed", action="store_true", help="run browser with a visible window")
    parser.add_argument("--keep", action="store_true", help="keep temporary workspace directories")
    args = parser.parse_args()
    try:
        return run(args)
    except Exception as exc:
        print("RESULT FAIL: %s: %s" % (type(exc).__name__, exc), flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
