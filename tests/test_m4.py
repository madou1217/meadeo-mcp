"""Regressions for migration atomicity, Mac private storage and origin pinning."""
import asyncio
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

from meadeo_mcp.security import SafetyError
from meadeo_mcp.server.config import DEFAULT_ORIGIN


@unittest.skipUnless(os.name == "posix", "Formal resource server uses POSIX role state")
class BearerIsolationTests(unittest.TestCase):
    def test_local_secrets_never_reach_introspection(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from starlette.datastructures import Headers
        from meadeo_mcp.server.oauth import Refusal, Validator

        settings = SimpleNamespace(issuer=DEFAULT_ORIGIN, resource=DEFAULT_ORIGIN + "/mcp",
                                   admin_audience=DEFAULT_ORIGIN + "/api/v1")
        with (patch.object(Validator, "authorization_header", return_value="Basic fixture") as authorization,
              patch("meadeo_mcp.server.oauth.discovery", return_value={
                  "issuer": DEFAULT_ORIGIN, "introspection_endpoint": DEFAULT_ORIGIN + "/introspect"}),
              patch("meadeo_mcp.server.oauth.document") as exchange):
            from meadeo_mcp.server.identity import digest
            validator = Validator(None, settings, digest("local-handoff-fixture"))
            authorization.reset_mock()
            for admin in (False, True):
                for values in ([], ["Basic abc"], ["Bearer one", "Bearer two"], ["Bearer bad value"],
                               ["bEaReR md_" + "A" * 43], ["Bearer mp_" + "-" * 43],
                               ["Bearer mc_" + "C" * 43], ["Bearer m2.fixture"], ["Bearer local-handoff-fixture"]):
                    with self.subTest(admin=admin, count=len(values)), self.assertRaises(Refusal) as failure:
                        validator.check(Headers(raw=[(b"authorization", v.encode()) for v in values]), admin)
                    self.assertEqual(failure.exception.status, 401)
                authorization.assert_not_called()
                exchange.assert_not_called()
            for admin, audience, scope in ((False, settings.resource, "devices:read"),
                                          (True, settings.admin_audience, "admin:manage")):
                exchange.return_value = {"active": True, "iss": settings.issuer, "sub": "member", "aud": audience,
                                         "scope": scope, "exp": int(time.time()) + 60, "token_type": "Bearer"}
                actor = validator.check(Headers({"Authorization": "Bearer oauth-token"}), admin)
                self.assertEqual((actor.audience, actor.scopes), (audience, {scope}))
                exchange.assert_called_once_with(DEFAULT_ORIGIN + "/introspect",
                    form={"token": "oauth-token", "token_type_hint": "access_token"},
                    headers={"Authorization": "Basic fixture"})
                exchange.reset_mock()


@unittest.skipUnless(os.name == "posix", "Server migration uses POSIX role state")
class MigrationTests(unittest.TestCase):
    def v1(self, root):
        from meadeo_mcp.server.store import V1

        instance = str(uuid.uuid4())
        path = root / "server.sqlite3"
        path.touch(mode=0o600)
        (root / "server.json").touch(mode=0o600)
        (root / "server.json").write_text('{"schemaVersion":1}')
        with closing(sqlite3.connect(path)) as db, db:
            for ddl in V1:
                db.execute(ddl)
            db.execute("INSERT INTO instance VALUES(1,?,?,?,'revoked')", (instance, DEFAULT_ORIGIN, bytes(32)))
            db.execute("INSERT INTO config VALUES('logLevel','debug')")
            db.execute("INSERT INTO devices VALUES('existing','owner')")
            db.execute("PRAGMA user_version=1")
        return path, instance

    def test_existing_v1_identity_config_and_rows(self):
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.server.store import migrate

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            path, previous = self.v1(root)
            with open_home(root, "server") as home, home.lock():
                self.assertEqual(migrate(home)["migration"], "upgraded")
                self.assertEqual(migrate(home)["migration"], "verified")
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT instance_id,status FROM instance").fetchall(), [(previous, "revoked")])
                self.assertEqual(db.execute("SELECT value FROM config").fetchall(), [("debug",)])
                self.assertEqual(db.execute("SELECT * FROM devices").fetchall(), [("existing","owner")])
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (9,))
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
                self.assertTrue({"workspace_drains", "workspace_updates", "session_drains", "search_routes"} <= tables)
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_conflicting_second_migration_rolls_back_first_table(self):
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.server.store import migrate

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            path, _ = self.v1(root)
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE device_channels (old INTEGER)")
            with open_home(root, "server") as home, home.lock(), self.assertRaises(sqlite3.Error):
                migrate(home)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT name FROM sqlite_schema WHERE name='pairings'").fetchall(), [])
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))


@unittest.skipUnless(sys.platform == "darwin", "Mac ACL storage")
class MacStorageTests(unittest.TestCase):
    def test_handoff_rejects_links_acl_and_untrusted_ancestor(self):
        from meadeo_mcp.server.state import open_home, read_json

        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as folder:
            root = Path(folder)
            dest = root / "handoff"
            dest.mkdir(mode=0o700)
            original = dest / "pair"
            original.touch(mode=0o600)
            original.write_text('{"private":true}')
            with open_home(dest, "handoff") as home:
                os.link(original, dest / "hard")
                with self.assertRaises(SafetyError):
                    read_json(home.fd, "hard", strict=True)
                (dest / "hard").unlink()
                (dest / "link").symlink_to(original)
                with self.assertRaises(OSError):
                    read_json(home.fd, "link", strict=True)
                subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(original)], check=True)
                with self.assertRaises(SafetyError):
                    read_json(home.fd, "pair", strict=True)
                self.assertIn("everyone allow read", subprocess.check_output(["/bin/ls", "-le", str(original)], text=True))
            root.chmod(0o770)
            with self.assertRaises(SafetyError), open_home(root/"new"/"agent", "agent", create=True):
                self.fail("Unsafe ancestor accepted")
            self.assertFalse((root/"new").exists())

    def test_unpaired_status_after_failed_redemption(self):
        from meadeo_mcp.agent import run
        from contextlib import redirect_stdout
        from io import StringIO
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as folder:
            root = Path(folder)
            (root/"private").mkdir(mode=0o700)
            output = StringIO()
            with redirect_stdout(output):
                run(root, SimpleNamespace(action="status"))
            self.assertEqual(json.loads(output.getvalue()), {"paired":False})


@contextmanager
def redirect_server(destination=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits += 1
            self.send_response(302 if destination else 403)
            if destination:
                self.send_header("Location", destination)
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.hits = 0
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":0.05})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@unittest.skipUnless(os.name == "posix", "Device channel uses the POSIX server and agent runtime")
class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_channel_available_only_after_welcome(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from meadeo_mcp.agent_protocol import CHANNEL
        from meadeo_mcp.server.channels import Channels

        binding = {"deviceId": str(uuid.uuid4()), "epoch": 2, "schemaVersion": 1}
        service = SimpleNamespace(boundary=lambda ws: None, oauth=True, instance=str(uuid.uuid4()))
        channels = Channels(service)
        scope = {"type": "websocket", "raw_path": CHANNEL.encode(), "query_string": b"", "headers": []}
        received = iter(["websocket.connect", "websocket.disconnect"])
        observations = []

        def available():
            return channels.available(channels.peers.get(binding["deviceId"]), binding["epoch"])

        async def receive():
            event = next(received)
            if event == "websocket.disconnect":
                observations.append(("waiting for device", available()))
            return {"type": event, "code": 1000}

        async def send(event):
            if event["type"] == "websocket.accept":
                observations.append(("accept", available()))
            if event["type"] == "websocket.send":
                observations.append((json.loads(event["text"])["type"], available()))

        with patch("meadeo_mcp.server.channels.authorize_channel", return_value=binding):
            await channels.handle(scope, receive, send)
        self.assertEqual(observations, [("accept", False), ("connected", False), ("waiting for device", True)])
        self.assertFalse(available())

    async def test_device_handshake_never_follows_redirect(self):
        from meadeo_mcp.agent import reconnect

        with redirect_server() as target:
            url = f"ws://127.0.0.1:{target.server_port}/redirect"
            with redirect_server(url) as source:
                fixture = {"origin": f"http://127.0.0.1:{source.server_port}", "token":"transport-fixture",
                           "deviceId":str(uuid.uuid4()), "instanceId":str(uuid.uuid4())}
                task = asyncio.create_task(reconnect(fixture))
                try:
                    async with asyncio.timeout(4):
                        while source.hits < 2:
                            await asyncio.sleep(0.03)
                finally:
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                self.assertEqual(target.hits, 0)
