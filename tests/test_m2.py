"""Focused transport, grant and error-boundary regressions using the M0 lock."""
import asyncio
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
import unittest
from types import SimpleNamespace
from unittest.mock import patch


@unittest.skipUnless(os.name == "posix", "Local grant files require POSIX")
class GrantTests(unittest.TestCase):
    def test_expiry_integrity_and_process_scope(self):
        from meadeo_mcp.server.grants import GrantIssuer

        issuer = GrantIssuer("http://127.0.0.1:18977", "test-instance")
        with patch("meadeo_mcp.server.grants.time.time", return_value=1800000000):
            grant = issuer.issue()
            self.assertEqual(grant["expiresAt"], 1800000300)
            self.assertTrue(issuer.accepts(grant["token"]))
            self.assertFalse(GrantIssuer(issuer.origin, issuer.instance).accepts(grant["token"]))
            self.assertFalse(issuer.accepts(grant["token"].replace("1800000300", "1800000400")))
        with patch("meadeo_mcp.server.grants.time.time", return_value=grant["expiresAt"]):
            self.assertFalse(issuer.accepts(grant["token"]))


    def test_private_client_publication_and_renewal(self):
        from meadeo_mcp.security import SafetyError
        from meadeo_mcp.server.grants import GrantIssuer, client_token, issue_file
        from meadeo_mcp.server.state import open_home

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            client, admin = root / "client", root / "admin"
            origin = "http://127.0.0.1:18977"
            issuer = GrantIssuer(origin, "test-instance")
            with (open_home(admin, "admin", create=True) as owner,
                  patch.dict(os.environ, CLIENT_HOME=str(client)),
                  patch("meadeo_mcp.server.grants.admin_request", side_effect=lambda *args: issuer.issue())):
                out = client / "arbitrary"
                issue_file(owner, origin, out)
                with open_home(client, "client") as home:
                    original = client_token(home, origin)
                    issue_file(owner, origin, out)
                    self.assertNotEqual(original, client_token(home, origin))
                    with self.assertRaises(SafetyError):
                        client_token(home, "http://127.0.0.1:18978")
                    out.chmod(0o640)
                    with self.assertRaises(SafetyError):
                        client_token(home, origin)
                    with self.assertRaises(SafetyError):
                        issue_file(owner, origin, out)
                    out.chmod(0o600)
                    copy = root / "copy"
                    os.link(out, copy)
                    with self.assertRaises(SafetyError):
                        client_token(home, origin)
                    out.unlink()
                    out.symlink_to(copy)
                    with self.assertRaises(OSError):
                        client_token(home, origin)
                with self.assertRaises(SafetyError):
                    issue_file(owner, origin, root / "outside")


@unittest.skipUnless(os.name == "posix", "Local RPC client uses POSIX role state")
class ClientTests(unittest.TestCase):
    def test_progress_does_not_extend_total_deadline(self):
        from meadeo_mcp.rpc import envelope, exchange
        from meadeo_mcp.security import SafetyError

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                frame = b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t"}}\n\n'
                try:
                    for _ in range(100):
                        self.wfile.write(frame)
                        self.server.frames += 1
                        time.sleep(0.02)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.frames = 0
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            try:
                message, headers = envelope("tools/list", {"_meta": {"progressToken": "t"}})
                started = time.monotonic()
                with self.assertRaisesRegex(SafetyError, "deadline"):
                    exchange(f"http://127.0.0.1:{server.server_port}", "fixture", message, headers, 0.25)
                self.assertLess(time.monotonic() - started, 1.5)
            finally:
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertGreater(server.frames, 1)


@unittest.skipUnless(os.name == "posix", "Local service requires POSIX")
class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_disconnect_cancels_only_pending_request(self):
        from starlette.requests import Request
        from meadeo_mcp.server.protocol import ModernEndpoint

        origin = "http://127.0.0.1:18977"
        service = SimpleNamespace(version={"service": "test", "version": "1"}, authority=origin[7:],
                                  settings=SimpleNamespace(origin=origin), check_grant=lambda headers: None)
        endpoint = ModernEndpoint(service)
        entered, released = asyncio.Event(), asyncio.Event()

        async def wait_for_disconnect(ctx, call_next):
            await ctx.session.report_progress(0, 1)
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                released.set()

        endpoint.server.middleware.append(wait_for_disconnect)
        queue = asyncio.Queue()
        v = "2026-07-28"
        method = "tools/call"
        headers = {"host": origin[7:], "mcp-protocol-version": v, "mcp-method": method, "mcp-name": "server_info",
                   "content-type": "application/json", "accept": "application/json, text/event-stream"}
        meta = {"io.modelcontextprotocol/protocolVersion": v, "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}, "progressToken": "cancel"}
        msg = {"jsonrpc": "2.0", "method": method, "id": 7,
               "params": {"_meta": meta, "name": "server_info", "arguments": {}}}
        scope = {"type": "http", "method": "POST", "path": "/mcp", "scheme": "http",
                 "query_string": b"", "headers": [(k.encode(), x.encode()) for k, x in headers.items()]}
        queue.put_nowait({"type": "http.request", "body": json.dumps(msg).encode()})
        seen = []

        async def send(event):
            seen.append(event)
            if b"notifications/progress" in event.get("body", b""):
                queue.put_nowait({"type": "http.disconnect"})

        async with endpoint.server.session_manager.run():
            await asyncio.wait_for(endpoint.handle(Request(scope), queue.get, send, {}), timeout=2)
        self.assertTrue(entered.is_set() and released.is_set())
        self.assertEqual(seen[0]["status"], 200)
        self.assertFalse(any(b'"id":7' in e.get("body", b"") for e in seen))

    async def test_tool_runtime_error_is_a_structured_tool_result(self):
        from httpx2 import ASGITransport, AsyncClient
        from meadeo_mcp.rpc import envelope
        from meadeo_mcp.server.httpd import Application

        service = SimpleNamespace(version={"service": "test", "version": "1"}, authority="127.0.0.1:18977",
                                  settings=SimpleNamespace(origin="http://127.0.0.1:18977"),
                                  boundary=lambda request: None, check_grant=lambda headers: None)
        app = Application(service)
        msg, headers = envelope("tools/call", {"name": "server_info", "arguments": {}})
        async with (app.mcp.server.session_manager.run(),
                    AsyncClient(transport=ASGITransport(app=app), base_url=service.settings.origin) as client):
            with patch.object(app.mcp, "server_info", side_effect=RuntimeError("internal fixture detail")):
                reply = await client.post("/mcp", json=msg, headers=headers)
        self.assertEqual(reply.status_code, 200)
        result = reply.json()["result"]
        self.assertIs(result["isError"], True)
        self.assertEqual(result["structuredContent"], {"code": "server_info_failed"})
        self.assertNotIn("internal fixture detail", reply.text)
