"""Local process tests for the dual-home bootstrap and database contract."""
from contextlib import closing, contextmanager
import errno
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest


@contextmanager
def responder(status, location=None, port=0):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits += 1
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        server.hits = 0
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@unittest.skipUnless(os.name == "posix", "M1 bootstrap requires POSIX private state")
class ServiceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enter_temp()).resolve()
        self.server = root / "server"
        self.admin = root / "admin"
        self.server.mkdir(mode=0o700)
        self.admin.mkdir(mode=0o700)
        self.db = self.server / "server.sqlite3"
        self.handoff = Path("private/bootstrap-admin.json")
        self.profile = self.admin / "admin-v1.json"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.static = self.server / "server.json"
        self.static.write_text(json.dumps({"schemaVersion": 1, "port": self.port}))
        self.static.chmod(0o600)
        self.pid = None
        self.addCleanup(self.stop)
        self.cli(self.server, "server", "migrate")

    def enter_temp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return temp.name

    def cli(self, home, *args, ok=True, env=None):
        location = [] if home is None else ["--home", str(home)]
        cmd = [sys.executable, "-m", "meadeo_mcp", *location, *map(str, args)]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=8, env=env)
        if ok:
            self.assertEqual(run.returncode, 0, run.stderr)
        else:
            self.assertNotEqual(run.returncode, 0)
            self.assertNotIn("Traceback", run.stderr)
        return run

    def start(self, *, default_home=False, env=None, cwd=None):
        location = [] if default_home else ["--home", str(self.server)]
        self.pid = subprocess.Popen([sys.executable, "-m", "meadeo_mcp", *location,
                                     "server", "serve"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env, cwd=cwd)
        for _ in range(100):
            if self.pid.poll() is not None:
                self.fail("Server failed to start: " + self.pid.stderr.read())
            try:
                if self.request("/readyz", auth=False)[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.03)
        self.fail("Server failed to become ready")

    def stop(self, send_signal=True):
        if self.pid:
            if send_signal:
                self.pid.terminate()
            try:
                out, err = self.pid.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                self.pid.kill()
                self.pid.communicate()
                self.fail("Server did not drain on SIGTERM")
            self.assertEqual(self.pid.returncode, 0, err)
            self.assertEqual(json.loads(out.splitlines()[-1])["event"], "stopped")
            self.pid = None

    def request(self, path="/api/v1/config/logLevel", auth=True, headers=None, source=None, put=None):
        hdr = {}
        if auth:
            obj = json.loads((self.admin / self.handoff).read_bytes())
            hdr["Authorization"] = "Bearer " + obj["token"]
        hdr.update(headers or {})
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=4,
                                                source_address=source)) as conn:
            body = None
            if put is not None:
                hdr["Content-Type"] = "application/json"
                body = json.dumps({"value": put})
            conn.request("GET" if put is None else "PUT", path, body=body, headers=hdr)
            response = conn.getresponse()
            return response.status, json.loads(response.read())

    def do_import(self, ok=True, path=None, source=None, origin=None):
        return self.cli(path or self.admin, "ctl", "--url", origin or self.origin, "bootstrap", "import",
                        "--from-server-home", source or self.server, ok=ok)

    def get(self, ok=True, **kwargs):
        return self.cli(self.admin, "ctl", "--url", self.origin, "config", "get", "logLevel", ok=ok, **kwargs)

    def test_default_homes_coexist_with_legacy_state(self):
        user_dir = self.server.parent / "user"
        share = user_dir / ".local/share"
        legacy = share / "meadeo-mcp"
        legacy.mkdir(mode=0o700, parents=True)
        original = {"client.json": b'{"url":"https://legacy.invalid"}\n',
                    "device.json": b'{"port":9527}\n'}
        for name, data in original.items():
            (legacy / name).write_bytes(data)
        env = {**os.environ, "HOME": str(user_dir)}
        server = share / "meadeo-control/server"
        admin = share / "meadeo-control/admin"
        # Use a per-test loopback port while exercising both role defaults.
        server.mkdir(mode=0o700, parents=True)
        (server / "server.json").write_bytes(self.static.read_bytes())
        (server / "server.json").chmod(0o600)
        first = self.cli(None, "server", "migrate", env=env)
        self.assertTrue((server / "server.sqlite3").is_file())
        self.start(default_home=True, env=env)
        ctl = ("ctl", "--url", self.origin)
        self.cli(None, *ctl, "bootstrap", "import", "--from-server-home", server, env=env)
        self.assertTrue((admin / "admin-v1.json").is_file())
        read = (*ctl, "config", "get", "logLevel")
        self.assertEqual(self.cli(None, *read, env=env).stdout, "warning\n")
        self.cli(None, *ctl, "config", "set", "logLevel", "info", env=env)
        self.stop()
        second = self.cli(None, "server", "migrate", env=env)
        self.assertEqual(json.loads(first.stdout)["instanceId"], json.loads(second.stdout)["instanceId"])
        self.start(default_home=True, env=env)
        self.assertEqual(self.cli(None, *read, env=env).stdout, "info\n")
        self.stop()
        for role, args in (("server", ("server", "migrate")),
                           ("admin", (*ctl, "bootstrap", "import", "--from-server-home", server))):
            refused = self.cli(legacy / role, *args, env=env, ok=False)
            self.assertIn("nested inside an existing role", refused.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in legacy.iterdir()}, original)

    def test_real_management_and_trust_boundaries(self):
        self.start()
        self.get(ok=False)
        self.assertEqual(self.request(auth=False)[0], 401)
        self.assertEqual(self.request(auth=False, headers={"Authorization": "Bearer invalid"})[0], 401)
        self.do_import()
        self.assertEqual(self.get().stdout, "warning\n")
        for headers in ({"Host": "other.invalid"}, {"Origin": "null"}, {"Origin": "*"},
                        {"Origin": "http://other.invalid"}, {"Forwarded": "for=127.0.0.1"},
                        {"X-Forwarded-Host": "localhost"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.request(headers=headers, put="error")[0], 403)
        self.assertEqual(self.request(headers={"Origin": self.origin}),
                         (200, {"key": "logLevel", "value": "warning"}))
        self.assertEqual(self.request("/api/v1/config/host", put="127.0.0.1")[0], 404)
        self.assertEqual(self.request(put="invalid")[0], 400)
        self.assertEqual(self.request(put="info"), (200, {"key": "logLevel", "value": "info"}))
        version = self.request("/api/v1/version")[1]
        self.assertEqual(set(version), {"service", "version", "buildSha", "buildShaType", "schemaVersion", "instanceId"})
        self.assertEqual(len(version["buildSha"]), 64)
        self.assertEqual(self.request("/api/v1/version", auth=False)[0], 401)
        self.stop()
        self.cli(self.server, "server", "bootstrap", "revoke")
        self.cli(self.server, "server", "migrate")
        self.start()
        self.assertEqual(self.request()[0], 401)
        self.assertIn("401", self.get(ok=False).stderr)

    def test_non_loopback_listen_and_peer(self):
        self.cli(self.server, "server", "serve", "--host", "0.0.0.0", ok=False)
        self.do_import(origin="http://localhost:" + str(self.port), ok=False)
        self.do_import()
        self.start()
        # A local interface address as source gives the server a real non-loopback
        # TCP peer without exposing a listener on that interface.
        if sys.platform != "darwin":
            self.skipTest("Mac interface/source-address check")
        interfaces = subprocess.check_output(["ifconfig", "-a"], text=True)
        for line in interfaces.splitlines():
            fields = line.split()
            if len(fields) > 1 and fields[0] == "inet" and not fields[1].startswith("127."):
                try:
                    reply = self.request(source=(fields[1], 0))
                except OSError:
                    continue
                self.assertEqual(reply[0], 403)
                return
        self.skipTest("No routable local non-loopback source address")

    def test_ctl_ignores_proxy_and_refuses_redirects(self):
        self.do_import()
        self.start()
        with responder(502) as canary:
            proxy = f"http://127.0.0.1:{canary.server_port}"
            env = {**os.environ, **dict.fromkeys(("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"), proxy),
                   "no_proxy": "", "NO_PROXY": ""}
            self.assertEqual(self.get(env=env).stdout, "warning\n")
            self.assertEqual(canary.hits, 0)
            self.stop()
            with responder(307, proxy + "/redirect-target", self.port) as redirect:
                self.assertIn("307", self.get(env=env, ok=False).stderr)
                self.assertEqual(redirect.hits, 1)
            self.assertEqual(canary.hits, 0)

    def test_private_profile_and_import_boundaries(self):
        self.start()
        self.do_import(path=self.server, ok=False)
        self.do_import(path=self.server / "nested", ok=False)
        self.do_import(path=self.server.parent, ok=False)
        self.do_import(origin="http://127.0.0.1:1", ok=False)
        alias = self.server.parent / "server-alias"
        alias.symlink_to(self.server, target_is_directory=True)
        self.do_import(source=alias, ok=False)
        (self.server / self.handoff).chmod(0o640)
        self.do_import(ok=False)
        (self.server / self.handoff).chmod(0o600)
        self.assertEqual(list(self.admin.iterdir()), [])
        self.do_import()
        raw = self.profile.read_bytes()
        self.assertEqual(json.loads(raw), {"schemaVersion": 1, "origin": self.origin,
                         "authMode": "bootstrap", "credentialRef": "private/bootstrap-admin.json"})
        for d in (self.admin, self.server, self.admin / "private", self.server / "private"):
            self.assertEqual((d.stat().st_uid, d.stat().st_mode & 0o777), (os.getuid(), 0o700))
        for f in (self.admin / self.handoff, self.server / self.handoff, self.profile):
            self.assertEqual((f.stat().st_uid, f.stat().st_mode & 0o777), (os.getuid(), 0o600))
        inode = self.profile.stat().st_ino
        self.do_import(ok=False)
        self.assertEqual(self.profile.read_bytes(), raw)
        self.assertEqual(self.profile.stat().st_ino, inode)
        self.assertEqual(self.get().stdout, "warning\n")
        for f in (self.admin, self.admin / "private", self.admin / self.handoff, self.profile):
            mode = f.stat().st_mode & 0o777
            f.chmod(mode | 0o040)
            self.get(ok=False)
            f.chmod(mode)
        self.profile.write_text("{")
        self.get(ok=False)
        self.profile.write_text(json.dumps({**json.loads(raw), "credentialRef": "../server/private/bootstrap-admin.json"}))
        self.get(ok=False)
        self.profile.write_bytes(raw)
        server_file = self.server / self.handoff
        server_file.chmod(0o640)
        self.assertEqual(self.request()[0], 401)
        self.assertEqual(self.request("/readyz", auth=False)[0], 503)
        server_file.chmod(0o600)
        link = self.admin.parent / "hardlink"
        os.link(server_file, link)
        self.assertEqual(self.request()[0], 401)
        link.unlink()
        server_file.rename(link)
        server_file.symlink_to(link)
        self.assertEqual(self.request()[0], 401)
        server_file.unlink()
        link.rename(server_file)
        self.assertEqual(self.get().stdout, "warning\n")

    def test_offline_lock_config_and_schema_failures(self):
        self.start()
        for args in (("serve",), ("migrate",), ("bootstrap", "revoke")):
            self.assertIn("locked", self.cli(self.server, "server", *args, ok=False).stderr)
        second = self.server.parent / "second-server"
        second.mkdir(mode=0o700)
        (second / "server.json").write_bytes(self.static.read_bytes())
        (second / "server.json").chmod(0o600)
        self.cli(second, "server", "migrate")
        self.cli(second, "server", "serve", ok=False)
        self.stop()
        self.cli(self.server, "server", "serve", "--port", str(self.port % 65535 + 1), ok=False)
        saved = self.static.read_bytes()
        for data in (b"{", b'{"schemaVersion":2}', b'{"schemaVersion":1,"logLevel":"info"}'):
            self.static.write_bytes(data)
            self.cli(self.server, "server", "serve", ok=False)
            self.cli(self.server, "server", "migrate", ok=False)
        self.static.write_bytes(saved)
        self.server.chmod(0o500)
        try:
            self.cli(self.server, "server", "migrate", ok=False)
        finally:
            self.server.chmod(0o700)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("PRAGMA user_version=99")
        original = self.db.read_bytes()
        self.cli(self.server, "server", "migrate", ok=False)
        self.cli(self.server, "server", "serve", ok=False)
        self.assertTrue(self.db.read_bytes() == original)
        self.db.write_bytes(b"invalid database")
        self.cli(self.server, "server", "serve", ok=False)

    def test_live_dependency_failures(self):
        self.do_import()
        self.start()
        live = self.request("/healthz", auth=False)
        self.assertEqual(live[0], 200)
        self.assertIs(live[1]["live"], True)
        self.assertNotIn("ready", live[1])
        self.assertEqual(len(live[1]["buildSha"]), 64)
        moved = self.db.with_suffix(".offline")
        self.db.rename(moved)
        self.assertEqual(self.request("/healthz", auth=False), live)
        for path in ("/readyz", "/api/v1/config/logLevel"):
            code, data = self.request(path)
            self.assertEqual(code, 503)
            self.assertIs(data["ready"], False)
        self.assertFalse(self.db.exists())
        moved.rename(self.db)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("BEGIN EXCLUSIVE")
            self.assertEqual(self.request("/healthz", auth=False), live)
            for path in ("/healthz", "/readyz"):
                for headers in ({"Host": "other.invalid"}, {"Origin": "null"}, {"Forwarded": "for=127.0.0.1"}):
                    self.assertEqual(self.request(path, auth=False, headers=headers)[0], 403)
            start = time.monotonic()
            self.assertEqual(self.request("/readyz", auth=False)[0], 503)
            self.assertLess(time.monotonic() - start, 4)
            start = time.monotonic()
            self.assertEqual(self.request(put="error")[0], 503)
            self.assertGreaterEqual(time.monotonic() - start, 0.45)
            db.rollback()
            self.assertEqual(self.request("/healthz", auth=False), live)
            self.assertEqual(self.request("/readyz", auth=False)[0], 200)
            self.assertEqual(self.get().stdout, "warning\n")
            # Deliberately damage only the disposable fixture.
            db.execute("DELETE FROM config WHERE key='logLevel'")
            db.commit()
        self.assertEqual(self.request("/readyz")[0], 503)
        self.assertEqual(self.request(put="info")[0], 503)
        self.stop()
        with socket.socket() as sock:
            sock.settimeout(2)
            self.assertEqual(sock.connect_ex(("127.0.0.1", self.port)), errno.ECONNREFUSED)
        self.cli(self.server, "server", "serve", ok=False)
        self.cli(self.server, "server", "migrate", ok=False)

    def test_build_identity_stays_with_running_process(self):
        checkout = self.server.parent / "checkout"
        source = Path(__file__).resolve().parents[1] / "meadeo_mcp"
        package = checkout / "meadeo_mcp"
        shutil.copytree(source, package, ignore=shutil.ignore_patterns("__pycache__"))
        self.start(cwd=checkout)
        status, original = self.request("/healthz", auth=False)
        self.assertEqual(status, 200)
        changed_version = original["version"] + "+fixture"
        (package / "__init__.py").write_text(f"__version__ = {changed_version!r}\n")
        self.assertEqual(self.request("/healthz", auth=False), (200, original))
        self.stop()
        self.start(cwd=checkout)
        status, restarted = self.request("/healthz", auth=False)
        self.assertEqual(status, 200)
        self.assertEqual(restarted["version"], changed_version)
        self.assertNotEqual(restarted["buildSha"], original["buildSha"])
        self.assertEqual(restarted["instanceId"], original["instanceId"])

    def test_sigterm_drains_an_accepted_write(self):
        self.do_import()
        self.start()
        body = b'{"value":"info"}'
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)) as conn:
            conn.putrequest("PUT", "/api/v1/config/logLevel")
            token = json.loads((self.admin / self.handoff).read_bytes())["token"]
            conn.putheader("Authorization", "Bearer " + token)
            conn.putheader("Expect", "100-continue")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders()
            with conn.sock.makefile("rb") as reader:
                self.assertIn(b"100 Continue", reader.readline())
                self.assertEqual(reader.readline(), b"\r\n")
            conn.send(body[:1])
            self.pid.terminate()
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                        pass
                except ConnectionRefusedError:
                    break
                time.sleep(0.02)
            else:
                self.fail("Listener still accepting after SIGTERM")
            conn.send(body[1:])
            reply = conn.getresponse()
            self.assertEqual(reply.status, 200)
            self.assertEqual(json.loads(reply.read()), {"key": "logLevel", "value": "info"})
        self.stop(send_signal=False)
        self.start()
        self.assertEqual(self.get().stdout, "info\n")

    def test_bounded_shutdown_with_unfinished_request(self):
        self.start()
        with socket.create_connection(("127.0.0.1", self.port), timeout=1) as sock:
            sock.sendall(b"GET /readyz HTTP/1.1\r\nHost: ")
            time.sleep(0.15)
            self.pid.terminate()
            deadline = time.monotonic() + 7
            while self.pid.poll() is None and time.monotonic() < deadline:
                try:
                    sock.sendall(b"1")
                except OSError:
                    break
                time.sleep(0.2)
            self.pid.wait(timeout=1)
        self.stop()

    def test_issuance_recovery_and_no_silent_replacement(self):
        from unittest.mock import patch
        from meadeo_mcp.server import store
        from meadeo_mcp.server.state import CREDENTIAL, open_home, publish
        for published in (False, True):
            target = self.server.parent / f"pending-{published}"
            def interrupt(parent, name, data):
                if name != CREDENTIAL or published:
                    publish(parent, name, data)
                if name == CREDENTIAL:
                    raise InterruptedError()
            with open_home(target, "server", create=True) as home, home.lock():
                with patch.object(store, "publish", interrupt), self.assertRaises(InterruptedError):
                    store.migrate(home)
            with closing(sqlite3.connect(target / "server.sqlite3")) as db:
                row = db.execute("SELECT instance_id,status FROM instance").fetchone()
                self.assertEqual(row[1], "pending")
            self.assertEqual((target / self.handoff).exists(), published)
            if published:
                inode = (target / self.handoff).stat().st_ino
            result = self.cli(target, "server", "migrate")
            self.assertEqual(json.loads(result.stdout)["instanceId"], row[0])
            if published:
                self.assertEqual((target / self.handoff).stat().st_ino, inode)
            (target / self.handoff).unlink()
            self.cli(target, "server", "migrate", ok=False)
            self.assertFalse((target / self.handoff).exists())
        f = self.server / self.handoff
        obj = json.loads(f.read_bytes())
        import secrets
        obj["token"] = secrets.token_urlsafe(32)
        f.write_text(json.dumps(obj))
        before = f.read_bytes()
        self.cli(self.server, "server", "migrate", ok=False)
        self.assertTrue(f.read_bytes() == before)
        self.cli(self.server, "server", "serve", ok=False)

    def test_racing_and_incomplete_imports(self):
        argv = [sys.executable, "-m", "meadeo_mcp", "--home", str(self.admin), "ctl", "--url",
                self.origin, "bootstrap", "import", "--from-server-home", str(self.server)]
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            second = subprocess.run(argv, capture_output=True, timeout=8)
            first.communicate(timeout=8)
        self.assertEqual(sorted([first.returncode, second.returncode]), [0, 1])
        self.start()
        self.assertEqual(self.get().stdout, "warning\n")
        self.profile.unlink()
        self.get(ok=False)
        self.do_import(ok=False)
        self.assertFalse(self.profile.exists())
        self.cli(self.admin, "server", "migrate", ok=False)
        self.assertFalse((self.admin / "server.json").exists())
