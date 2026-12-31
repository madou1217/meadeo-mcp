"""Exercise a private local oidc-provider and the real Meadeo CLIs. Only allowlisted facts enter reports."""
import argparse
import base64
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
from email.parser import Parser
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from meadeo_mcp.oauth import ADMIN_SCOPE, MCP_SCOPE, META, discovery, document, endpoint, fetch
from meadeo_mcp.oauth_client import browser_code
from meadeo_mcp.rpc import envelope
from meadeo_mcp.security import SafetyError
from meadeo_mcp.server.config import build_info
from m3_storage_checks import check_rejections, check_recovery, file_state, key_hashes

R1_REPORT = ROOT / "reports/m3-acceptance.json"
R1_SHA = "e84b8b97334ea44a34299d9ebbb01aa6d84838b3575dc8cd21c4cc20aa2d12f5"


def utc():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")
    path.chmod(0o600)


def free_origin():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "http://127.0.0.1:" + str(sock.getsockname()[1])


def require(result, label):
    if not result:
        raise RuntimeError(label)


@contextmanager
def running(command, cwd, log):
    with log.open("ab") as stream:
        process = subprocess.Popen(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("Service shutdown exceeded deadline")


def ready(proc, url):
    for _ in range(120):
        if proc.poll() is not None:
            raise RuntimeError("Service exited during startup, rc=" + str(proc.returncode))
        try:
            return document(url)
        except ValueError:
            time.sleep(0.05)
    raise RuntimeError("Service startup deadline")


class Run:
    def __init__(self):
        os.umask(0o077)
        self.root = Path(tempfile.mkdtemp(prefix="m3-", dir=ROOT / "runtime"))
        self.deps = ROOT / "runtime/m3-deps"
        self.formal = self.root / "issuer/issuer-v1.json"
        self.base, self.issuer = free_origin(), free_origin()
        self.server, self.op = self.root / "server", self.root / "issuer"
        self.op.mkdir()
        self.server.mkdir()
        self.log = self.root / "server.log"
        self.results = {"startedAt": utc(), "issuer": self.issuer, "resource": self.base + "/mcp",
                        "adminAudience": self.base + "/api/v1", "build": build_info(), "checks": [], "commands": []}
        self.accounts = {role: {"username": name, "password": secrets.token_urlsafe(32)}
                         for role, name in (("client", "member"), ("admin", "admin"))}
        save(self.server / "server.json", {"schemaVersion": 1, "port": urlsplit(self.base).port})

    def cli(self, role, *args, ok=True, env=None):
        command = [sys.executable, "-m", "meadeo_mcp", "--home", str(self.root / role), *args]
        result = subprocess.run(command, cwd=ROOT, env={**os.environ, **(env or {})}, capture_output=True,
                                text=True, timeout=35)
        self.results["commands"].append({"at": utc(), "home": role, "args": list(args), "exit": result.returncode})
        require((result.returncode == 0) == ok, "CLI failure " + role + " " + str(args[:2]) + " rc=" +
                str(result.returncode) + " " + result.stderr[:180])
        return result.stdout.strip() if ok else result.stderr.strip()

    def serve(self):
        return running([sys.executable, "-m", "meadeo_mcp", "--home", str(self.server), "server", "serve"], ROOT, self.log)

    def auth_request(self, token, method="tools/call"):
        msg, headers = envelope(method, {"name": "server_info", "arguments": {}} if method == "tools/call" else {})
        return json.dumps(msg).encode(), {**headers, "Origin": self.base, "Authorization": "Bearer " + token}

    def rpc_http(self, label, body, headers, expected, executions=0):
        status, response, raw = fetch(self.base + "/mcp", headers=headers, body=body, timeout=9)
        rid = response.get("X-Request-Id")
        require(rid and status == expected, f"{label} HTTP {status}, expected {expected}")
        seen = sum(rid in line and '"event": "tool.execute"' in line for line in self.log.read_text().splitlines())
        require(seen == executions, f"{label} executed {seen} times")
        self.results["checks"].append({"check": label, "at": utc(), "http": status, "requestId": rid, "toolExecutions": seen,
                                       "bodySha256": hashlib.sha256(body).hexdigest(),
                                       "publicHeaders": {k: v for k, v in headers.items() if k != "Authorization"}})
        if status >= 400:
            refusals = [line for line in self.log.read_text().splitlines() if rid in line and '"event": "request.refused"' in line]
            require(len(refusals) == 1, label + " missing refusal log")
            self.results["checks"][-1]["serverEvent"] = json.loads(refusals[0])
        return response, raw

    def bootstrap(self):
        self.cli("server", "server", "migrate")
        self.cli("old-admin", "ctl", "--url", self.base, "bootstrap", "import", "--from-server-home", str(self.server))
        old = self.root / "old-client"
        with self.serve() as server:
            ready(server, self.base + "/readyz")
            self.cli("old-admin", "ctl", "--url", self.base, "bootstrap", "issue", "--resource", "mcp",
                     "--output", str(old / "grant"), env={"CLIENT_HOME": str(old)})
            self.old_admin = json.loads((self.root / "old-admin/private/bootstrap-admin.json").read_text())["token"]
            self.old_mcp = json.loads((old / "grant").read_text())["token"]
            self.old_request = self.auth_request(self.old_mcp)
            self.rpc_http("M2 grant before switch", *self.old_request, 200, 1)
            self.cli("old-admin", "ctl", "--url", self.base, "config", "get", "logLevel")
        require(server.returncode == 0, "Bootstrap shutdown")
        save(self.server / "server.json", {"schemaVersion": 1, "port": urlsplit(self.base).port,
             "externalOrigin": self.base, "issuer": self.issuer, "adminAudience": self.base + "/api/v1"})
        command = [sys.executable, str(ROOT / "deploy/m3-issuer/provision.py"),
                   "--server-home", str(self.server), "--issuer-home", str(self.op)]
        # getpass uses the private stdin pipe in this new terminal-less session.
        passwords = "".join(self.accounts[role]["password"] + "\n" for role in ("client", "admin"))
        done = subprocess.run(command, input=passwords, capture_output=True, text=True, start_new_session=True, timeout=10)
        require(done.returncode == 0, "Issuer provisioning failed")
        cfg_path = self.op / "issuer-v1.json"
        cfg = json.loads(cfg_path.read_text())
        self.basic = cfg["validator"]
        self.results["checks"].append({"check": "issuer provisioning CLI", "exit": done.returncode})
        self.cli("server", "server", "migrate")

    def fixture_policy(self):
        # Keep the provisioned member, administrator and their clients byte-for-byte intact.
        cfg = json.loads(self.formal.read_text())
        original = {key: list(cfg[key]) for key in ("accounts", "clients")}
        sys.path.insert(0, str(ROOT / "deploy/m3-issuer"))
        from provision import account
        creds = {"username": "scope-test", "password": secrets.token_urlsafe(32)}
        self.accounts["fixture"] = creds
        cfg["accounts"].append(account(creds["username"], creds["password"], ["meadeo-fixture", "meadeo-short"]))
        resource = {"uri": self.base + "/mcp", "scopes": [MCP_SCOPE, "files:read"]}
        cfg["clients"].append({"id": "meadeo-fixture", "resources": [resource, {"uri": self.base + "/other", "scopes": [MCP_SCOPE]}]})
        cfg["clients"].append({"id": "meadeo-short", "resources": [{**resource, "ttl": 5}]})
        require(all(cfg[k][:len(entries)] == entries for k, entries in original.items()), "Formal grants changed")
        path = self.op / "test-policy.json"
        save(path, cfg)
        return path

    def metadata(self):
        for suffix, scope in (("/mcp", MCP_SCOPE), ("/api/v1", ADMIN_SCOPE)):
            data = document(self.base + META + suffix)
            require(data["resource"] == self.base + suffix and data["authorization_servers"] == [self.issuer]
                    and data["scopes_supported"] == [scope, "calls:read"] + (["files:read", "files:write"] if scope == "devices:read" else []), "Protected resource metadata")
            self.results["checks"].append({"check": "protected resource metadata", **data})
        self.rpc_http("M2 grant after switch", *self.old_request, 401)
        self.cli("old-admin", "ctl", "--url", self.base, "config", "get", "logLevel", ok=False)
        self.cli("refused-import", "ctl", "--url", self.base, "bootstrap", "import", "--from-server-home",
                 str(self.server), ok=False)

    def login_env(self, role, name):
        deps = ROOT / "runtime/m3-deps"
        record = self.root / (name + "-browser-result.json")
        settings = self.root / (name + "-browser-private.json")
        save(settings, {**self.accounts[role], "issuer": self.issuer, "record": str(record),
                        "chrome": os.environ.get("M3_CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")})
        # The CLI passes the URL and its bound listener over a private anonymous pipe.
        return {"MEADEO_BROWSER_ADAPTER": str(deps / "m3-browser.mjs"), "M3_BROWSER_INPUT": str(settings),
                "TMPDIR": str(self.root)}

    def login(self, role, name=None, extra=()):
        name = name or role
        env = self.login_env(role, name)
        opts = ("--admin",) if role == "admin" else ()
        login = json.loads(self.cli(name, "auth", "login", "--url", self.base, *opts, *extra, env=env))
        record = self.root / (name + "-browser-result.json")
        for _ in range(100):
            if record.exists():
                break
            time.sleep(0.05)
        observed = json.loads(record.read_text())
        require(observed["pkce"] == "S256" and observed["responseType"] == "code"
                and observed["resource"] == login["resource"], "Browser authorization request")
        fn = ("admin" if role == "admin" else "client") + "-v1.json"
        modes = {str(p.relative_to(self.root / name)): oct(p.stat().st_mode & 0o777) for p in
                 (self.root / name, self.root / name / fn, self.root / name / "private",
                  self.root / name / "private/oauth.json")}
        require(list(modes.values()) == ["0o700", "0o600", "0o700", "0o600"], "OAuth state permissions")
        status = json.loads(self.cli(name, "auth", "status", "--url", self.base, *opts))
        require(login == status and not status["expired"], "OAuth status after login")
        self.results["checks"].append({"check": "browser login and CLI status", "home": name, "browser": observed,
                                       "status": status, "modes": modes})
        return status

    def credentials(self, name):
        return json.loads((self.root / name / "private/oauth.json").read_text())

    def exercise_login(self):
        user = self.login("client")
        admin = self.login("admin")
        require(user["subjectHash"] != admin["subjectHash"], "Subjects must be distinct")
        before = self.credentials("client")
        updated = json.loads(self.cli("client", "auth", "refresh", "--url", self.base))
        after = self.credentials("client")
        require(before["accessToken"] != after["accessToken"] and before["binding"] == after["binding"]
                and updated["subjectHash"] == user["subjectHash"], "Refresh identity or token mismatch")
        self.rpc_http("refreshed user access token", *self.auth_request(after["accessToken"]), 200, 1)
        self.results["checks"].append({"check": "explicit client refresh", "changedAccessToken": True, "status": updated})
        self.login("client", "revocation-client")
        same = self.auth_request(self.credentials("revocation-client")["accessToken"])
        self.rpc_http("explicit revocation control", *same, 200, 1)
        result = json.loads(self.cli("revocation-client", "auth", "revoke", "--url", self.base))
        require(result["revokedLocally"], "Revocation status")
        self.rpc_http("explicit revocation original bearer", *same, 401)

        self.revoked = same
        self.grant_control = self.auth_request(after["accessToken"])
        self.rpc_http("before issuer restart", *self.grant_control, 200, 1)

    def formal_eligibility(self):
        cfg = json.loads(self.formal.read_text())
        grants = {a["username"]: a["clients"] for a in cfg["accounts"]}
        resources = {c["id"]: [r["uri"] for r in c["resources"]] for c in cfg["clients"]}
        require(grants == {"member": ["meadeo-rpc"], "admin": ["meadeo-ctl"]}
                and resources == {"meadeo-rpc": [self.base+"/mcp"], "meadeo-ctl": [self.base+"/api/v1"]},
                "Test must use the exact production provisioning map")
        db = self.op / "issuer.sqlite3"
        def issued_objects():
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
                return dict(conn.execute("SELECT model,count(*) FROM objects WHERE model IN "
                                         "('AuthorizationCode','AccessToken','Grant') GROUP BY model"))
        before = issued_objects()
        env = self.login_env("client", "denied-admin")
        self.cli("denied-admin", "auth", "login", "--admin", "--url", self.base, ok=False, env=env)
        observation = json.loads((self.root / "denied-admin-browser-result.json").read_text())
        require(["interaction", 403] in observation["responses"] and issued_objects() == before
                and not (self.root/"denied-admin/private/oauth.json").exists(), "Member login to management client")
        self.results["checks"].append({"check": "formal member sign-in on management client", "browserHttp": 403,
                                      "objectsBefore": before, "objectsAfter": issued_objects(), "credentialWritten": False,
                                      "nativeClientGrants": resources, "configSha256": file_state(self.formal)["sha256"]})
        meta = discovery(self.issuer)
        with patch.dict(os.environ, self.login_env("client", "denied-resource")):
            try:
                browser_code(meta, self.base+"/api/v1", "meadeo-rpc", "openid offline_access " + MCP_SCOPE)
            except SafetyError:
                pass
            else:
                raise RuntimeError("Member client obtained an authorization code for management")
        record = self.root / "denied-resource-browser-result.json"
        for _ in range(200):
            if record.exists():
                break
            time.sleep(0.05)
        callback = json.loads(record.read_text())
        require(callback.get("callbackError") == "invalid_target" and callback.get("callbackHadCode") is False
                and issued_objects() == before, "Expected issuer invalid_target callback without a code")
        self.results["checks"].append({"check": "formal member native client authorization for management resource",
                                      "callbackError": callback["callbackError"], "codeIssued": False,
                                      "sameClientAndRequestedScopeAsMemberLogin": True})
        # The same authenticated member grant and native client request just one different resource.
        original = self.credentials("client")
        form = {"client_id": original["binding"]["clientId"], "grant_type": "refresh_token",
                "refresh_token": original["refreshToken"], "resource": self.base+"/api/v1"}
        code, _, raw = fetch(self.results["discovery"]["token_endpoint"], form=form)
        error = json.loads(raw)
        require(code == 400 and error.get("error") == "invalid_target" and "access_token" not in error,
                "Member grant cannot obtain management resource")
        self.cli("client", "auth", "refresh", "--url", self.base)
        ctrl = self.credentials("client")
        require(ctrl["binding"] == original["binding"] and self.introspect(ctrl["accessToken"])["aud"] == self.base+"/mcp",
                "Original member grant must still refresh for its permitted resource")
        self.results["checks"].append({"check": "formal member refresh targeting management then MCP resource",
                                      "managementHttp": code, "managementError": "invalid_target", "mcpHttp": 200,
                                      "sameInputGrantAndClient": True, "managementTokenIssued": False})

    def introspect(self, token):
        basic = self.basic
        encoded = base64.b64encode((basic["id"] + ":" + basic["secret"]).encode()).decode()
        return document(self.results["discovery"]["introspection_endpoint"], form={"token": token},
                        headers={"Authorization": "Basic " + encoded})

    def admin_http(self, label, token, expected):
        code, headers, _ = fetch(self.base + "/api/v1/version", headers={"Authorization": "Bearer " + token})
        rid = headers.get("X-Request-Id")
        require(code == expected and rid, label)
        self.results["checks"].append({"check": label, "http": code, "requestId": rid})
        if code >= 400:
            rows = [json.loads(s) for s in self.log.read_text().splitlines() if rid in s]
            require([r["event"] for r in rows] == ["request.refused"], label + " refused before dispatch")
            self.results["checks"][-1]["serverEvent"] = rows[0]

    def isolation(self, member, admin):
        for role, token, suffix, scope in (("client", member, "/mcp", MCP_SCOPE), ("admin", admin, "/api/v1", ADMIN_SCOPE)):
            data = self.introspect(token)
            require(data["active"] is True and data["iss"] == self.issuer and data["aud"] == self.base + suffix
                    and data["scope"] == scope and data["sub"] == self.credentials(role)["binding"]["subject"]
                    and data["exp"] > time.time(), role + " issuer claims")
            self.results["checks"].append({"check": role + " authenticated introspection", **{k: data[k] for k in
                ("active", "iss", "aud", "scope", "exp", "token_type")}})
        code, _, _ = fetch(self.results["discovery"]["introspection_endpoint"], form={"token": member})
        require(code in (400, 401), "Unauthenticated introspection")
        self.results["checks"].append({"check": "introspection without client authentication", "http": code})
        same, headers = self.auth_request(member)
        self.rpc_http("MCP identity on MCP", same, headers, 200, 1)
        self.rpc_http("admin identity on MCP", same, {**headers, "Authorization": "Bearer " + admin}, 401)
        self.admin_http("admin identity on management", admin, 200)
        self.admin_http("MCP identity on management", member, 401)
        legacy = secrets.token_urlsafe(32)
        cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(self.root / "legacy"), "token", "--url", self.base]
        result = subprocess.run(cmd, input=legacy + "\n", text=True, capture_output=True, start_new_session=True, timeout=8)
        require(result.returncode == 0 and json.loads((self.root / "legacy/client.json").read_text())["token"] == legacy,
                "Legacy-format CLI profile")
        self.results["commands"].append({"at": utc(), "home": "legacy", "args": cmd[5:], "exit": result.returncode})
        self.cli("legacy", "rpc", "--url", self.base, "--method", "tools/list", ok=False)
        for label, token in (("unpaired device fixture", secrets.token_urlsafe(32)),
                             ("unissued provider key fixture", secrets.token_urlsafe(32)),
                             ("legacy profile fixture", legacy), ("issuer refresh token", self.credentials("client")["refreshToken"]),
                             ("introspection client secret", self.basic["secret"])):
            self.rpc_http(label + " on MCP", same, {**headers, "Authorization": "Bearer " + token}, 401)
            self.admin_http(label + " on management", token, 401)
        self.admin_http("old bootstrap admin on management", self.old_admin, 401)
        code, _, _ = fetch(self.base + "/api/v1/bootstrap/grants", headers={"Content-Type": "application/json",
                          "Authorization": "Bearer " + admin}, body=b'{"resource":"mcp"}')
        require(code == 404, "Formal administrator cannot issue M2 grants")
        self.results["checks"].append({"check": "M2 issuance with valid OAuth admin", "http": code})
        self.cli("admin", "ctl", "--url", self.base, "config", "set", "logLevel", "info")
        require(self.cli("admin", "ctl", "--url", self.base, "config", "get", "logLevel") == "info", "Admin config roundtrip")
        self.cli("client", "ctl", "--url", self.base, "config", "get", "logLevel", ok=False)
        self.cli("admin", "rpc", "--url", self.base, "--method", "tools/list", ok=False)

    def separate_grant(self, name, suffix, scope, cid="meadeo-fixture"):
        # A fresh browser consent lets the isolated test issuer vary exactly one grant condition.
        metadata = discovery(self.issuer)
        with patch.dict(os.environ, self.login_env("fixture", name)):
            form, _ = browser_code(metadata, self.base + suffix, cid, "openid offline_access " + scope)
        token = document(endpoint(metadata, "token_endpoint"), form=form)["access_token"]
        claims = self.introspect(token)
        require(claims["active"] is True and claims["aud"] == self.base + suffix and claims["scope"] == scope
                and claims["sub"] == self.credentials("fixture-control")["binding"]["subject"]
                and claims["client_id"] == cid, name + " token properties")
        self.results["checks"].append({"check": name + " introspection", **{k: claims[k] for k in
            ("active", "iss", "aud", "scope", "exp", "client_id")}, "sameClientSubject": True})
        return token, form, claims["exp"]

    def faults(self, member, op):
        body, hdr = self.auth_request(member)
        self.rpc_http("Origin control", body, hdr, 200, 1)
        self.rpc_http("Origin changed", body, {**hdr, "Origin": "https://invalid.example"}, 403)
        for label, suffix, scope, expected in (("wrong audience", "/other", MCP_SCOPE, 401),
                                                ("insufficient scope", "/mcp", "files:read", 403)):
            token, _, _ = self.separate_grant(label.replace(" ", "-"), suffix, scope)
            self.rpc_http(label + " control", body, hdr, 200, 1)
            self.rpc_http(label, body, {**hdr, "Authorization": "Bearer " + token}, expected)

        token, form, _ = self.separate_grant("authorization-code", "/mcp", MCP_SCOPE)
        self.rpc_http("first code redemption issued usable token", body, {**hdr, "Authorization": "Bearer " + token}, 200, 1)
        events = self.log.read_text().count('"event": "tool.execute"')
        code, _, raw = fetch(self.results["discovery"]["token_endpoint"], form=form)
        require(code == 400 and json.loads(raw).get("error") == "invalid_grant", "Authorization code reuse")
        require(self.log.read_text().count('"event": "tool.execute"') == events, "Replay executed a tool")
        self.results["checks"].append({"check": "identical code redemption repeated", "controlHttp": 200, "http": code,
                                     "oauthError": "invalid_grant", "sameCodeVerifierRedirectAndResource": True,
                                     "newToolExecutions": 0})
        short, _, exp = self.separate_grant("natural-expiry", "/mcp", MCP_SCOPE, "meadeo-short")
        short_hdr = {**hdr, "Authorization": "Bearer " + short}
        self.rpc_http("expiry control", body, short_hdr, 200, 1)
        delay = exp - time.time()
        require(0 < delay <= 8, "Isolated short grant TTL")
        time.sleep(delay + 0.1)
        self.rpc_http("same token after natural expiry", body, short_hdr, 401)
        require(self.introspect(short) == {"active": False}, "Issuer expiration")

        self.rpc_http("issuer availability control", body, hdr, 200, 1)
        op.send_signal(signal.SIGSTOP)
        try:
            start = time.monotonic()
            self.rpc_http("issuer introspection timed out", body, hdr, 503)
            elapsed = time.monotonic() - start
            require(2 < elapsed < 8, "Introspection time budget")
            self.results["checks"][-1]["elapsedSeconds"] = round(elapsed, 3)
        finally:
            op.send_signal(signal.SIGCONT)
        self.rpc_http("issuer resumed", body, hdr, 200, 1)
        path = self.server / "private/introspection.json"
        cfg = json.loads(path.read_text())
        try:
            save(path, {**cfg, "clientSecret": secrets.token_urlsafe(32)})
            self.rpc_http("invalid introspection client authentication", body, hdr, 503)
        finally:
            save(path, cfg)
        self.rpc_http("introspection authentication restored", body, hdr, 200, 1)

    def curl_challenge(self, token):
        body, hdr = self.auth_request(token, method="tools/list")
        payload = self.root / "tools-list-body"
        payload.write_bytes(body)
        public = {k: v for k, v in hdr.items() if k != "Authorization"}
        records = []
        for prefix, headers, expected in (("authorized", hdr, 200), ("unauthorized", public, 401)):
            header_file = self.root / (prefix + "-input-headers")
            header_file.write_text("".join(f"{k}: {v}\n" for k, v in headers.items()))
            output, dump = self.root / (prefix + "-body"), self.root / (prefix + "-headers")
            cmd = ["curl", "-q", "--silent", "--show-error", "--noproxy", "*", "--header", "@" + str(header_file),
                   "--data-binary", "@" + str(payload), "--dump-header", str(dump), "--output", str(output),
                   "--write-out", "%{http_code}\n", self.base + "/mcp"]
            try:
                run = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            finally:
                if prefix == "authorized":
                    header_file.unlink()
            require(run.returncode == 0 and run.stdout.strip() == str(expected), prefix + " curl")
            response = Parser().parsestr(dump.read_text().split("\n", 1)[1])
            rid = response.get("X-Request-Id")
            require(rid is not None, prefix + " curl request id")
            entries = [json.loads(line) for line in self.log.read_text().splitlines() if rid in line]
            require(not any(e["event"] == "tool.execute" for e in entries), prefix + " list tool execution")
            if expected == 200:
                require(b'"server_info"' in output.read_bytes(), "Valid modern curl tools/list")
            else:
                challenge = response.get("WWW-Authenticate")
                require(challenge == f'Bearer realm="meadeo-mcp", resource_metadata="{self.base}{META}/mcp"',
                        "Bearer metadata challenge")
                require(entries == [{"event": "request.refused", "status": 401, "requestId": rid}], "Missing curl refusal")
            records.append({"http": expected, "requestId": rid, "exit": run.returncode, "toolExecutions": 0})
        meta = document(self.base + META + "/mcp")
        require(meta["resource"] == self.base + "/mcp", "Challenge resolved to another resource")
        self.results["checks"].append({"check": "curl tools/list remove only Authorization", "requests": records,
                                      "publicHeaders": public, "bodySha256": hashlib.sha256(body).hexdigest(),
                                      "challenge": challenge, "metadataResource": meta["resource"], "cookieSent": False})

    def final_acceptance(self, token):
        args = ("rpc", "--url", self.base)
        tools = json.loads(self.cli("client", *args, "--method", "tools/list"))["result"]["tools"]
        require("server_info" in [tool["name"] for tool in tools], "CLI tools/list")
        invoke = (*args, "--method", "tools/call", "--params-json", '{"name":"server_info","arguments":{}}')
        start = self.log.stat().st_size
        reply = json.loads(self.cli("client", *invoke))["result"]["structuredContent"]
        require(reply["pid"] == self.results["serverPid"] and reply["buildSha"] == self.results["build"]["buildSha"],
                "CLI server_info runtime identity")
        with self.log.open("rb") as stream:
            stream.seek(start)
            execution, = [json.loads(line) for line in stream if b'"tool.execute"' in line]
        self.results["checks"].append({"check": "authorized CLI list and server_info", "tools": [tool["name"] for tool in tools],
                                       "serverInfo": reply, "event": execution, "rpcImplicitRefresh": False})
        self.curl_challenge(token)
        same = self.auth_request(token)
        self.rpc_http("original bearer final control", *same, 200, 1)
        snapshot = self.credentials("client")
        require(snapshot["accessToken"] == token, "Control must use same credential as CLI")
        # Revoke at the issuer, leaving the client and its clock untouched.
        for key, hint in (("refreshToken", "refresh_token"), ("accessToken", "access_token")):
            code, _, _ = fetch(self.results["discovery"]["revocation_endpoint"], form={"token": snapshot[key],
                              "client_id": snapshot["binding"]["clientId"], "token_type_hint": hint})
            require(code == 200, "Issuer revocation HTTP failure")
        require(self.introspect(token) == {"active": False}, "Revocation has not propagated")
        start = self.log.stat().st_size
        failure = self.cli("client", *invoke, ok=False)
        with self.log.open("rb") as stream:
            stream.seek(start)
            observed = [json.loads(line) for line in stream if b'"event"' in line]
        require("HTTP 401" in failure and [r["event"] for r in observed] == ["request.refused"]
                and observed[0]["status"] == 401 and self.credentials("client") == snapshot
                and time.time() < snapshot["expiresAt"], "Original CLI credential revocation evidence")
        self.results["checks"].append({"check": "CLI original authorization after issuer revocation", "http": 401,
                                       "requestId": observed[0]["requestId"], "toolExecutions": 0, "issuerActive": False,
                                       "sameCredentialFile": True, "beforeNaturalExpiry": True})
        self.rpc_http("original bearer after issuer revocation", *same, 401)
        code, _, raw = fetch(self.results["discovery"]["token_endpoint"], form={
            "grant_type": "refresh_token", "refresh_token": snapshot["refreshToken"],
            "client_id": snapshot["binding"]["clientId"], "resource": snapshot["binding"]["resource"]})
        require(code == 400 and json.loads(raw).get("error") == "invalid_grant", "Revoked refresh token")
        self.results["checks"].append({"check": "separate refresh after issuer revocation", "http": code,
                                       "oauthError": "invalid_grant"})
        require(self.cli("admin", "ctl", "--url", self.base, "config", "get", "logLevel") == "info",
                "Independent administrator after MCP revocation")

    @contextmanager
    def stack(self, label, policy):
        start = utc()
        with running(["node", "issuer.mjs", str(policy)], self.deps, self.op/"issuer.log") as op:
            disc = ready(op, self.issuer + "/.well-known/openid-configuration")
            self.results["discovery"] = {k: disc[k] for k in ("issuer", "authorization_endpoint", "token_endpoint",
                                         "introspection_endpoint", "revocation_endpoint", "code_challenge_methods_supported")}
            jwks = document(disc["jwks_uri"], media=("application/json", "application/jwk-set+json"))
            public_keys = hashlib.sha256(json.dumps(jwks, sort_keys=True).encode()).hexdigest()
            with self.serve() as server:
                info = ready(server, self.base + "/readyz")
                require(info["buildSha"] == self.results["build"]["buildSha"], "Live build mismatch")
                self.results.update(serverPid=server.pid, issuerPid=op.pid)
                yield op
            require(server.returncode == 0, "OAuth server shutdown")
        require(op.returncode == 0, "Issuer shutdown")
        self.results.update(serverExit=server.returncode, issuerExit=op.returncode)
        self.results["processes"].append({"phase": label, "startedAt": start, "finishedAt": utc(),
             "configSha256": file_state(policy)["sha256"], "issuerPid": op.pid, "serverPid": server.pid,
             "issuerExit": op.returncode, "serverExit": server.returncode, "discoveryHttp": 200,
             "jwksSha256": public_keys, "database": file_state(self.op / "issuer.sqlite3"),
             "storedKeyHashes": key_hashes(self.op / "issuer.sqlite3")})

    def check_redaction(self):
        known = {self.basic["secret"], self.old_admin, self.old_mcp,
                 self.revoked[1]["Authorization"].removeprefix("Bearer ")}
        known.update(account["password"] for account in self.accounts.values())
        for role in ("client", "admin", "fixture-control", "revocation-client"):
            credential = self.credentials(role)
            known.add(credential["binding"]["subject"])
            known.update(credential[k] for k in ("accessToken", "refreshToken") if k in credential)
        for account in json.loads(self.formal.read_text())["accounts"]:
            known.update((account["hash"], account["salt"]))
        with closing(sqlite3.connect((self.op/"issuer.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            for name, value in db.execute("SELECT name,value FROM secrets"):
                data = json.loads(value)
                known.update(data if name == "cookies" else [data[k] for k in ("d", "p", "q", "dp", "dq", "qi")])
            known.update(row[0] for row in db.execute("SELECT id FROM objects WHERE model IN "
                                                       "('AccessToken','RefreshToken','AuthorizationCode','Session','Grant')"))
        public = json.dumps(self.results)
        require(all(value not in public for value in known), "Sensitive material in acceptance evidence")
        self.results["redaction"] = {"comparedPrivateValues": len(known), "matches": 0}

    def run(self, stage, report=None):
        if stage == 4:
            account_ref = os.environ.get("AIH_PROVIDER_ACCOUNT_REF")
            require(sys.platform == "darwin" and account_ref == "acct_a02b6010ad8185f9b2d8", "Execution account or OS")
            self.results.update(accountRef=account_ref, requirement="req_034bb9a8e65bde80", revision=2,
                                baseline="389a158d58d1253e4449954dfbafac2e703c37bd",
                                node=subprocess.check_output(["node", "--version"], text=True).strip(),
                                python=sys.version.split()[0])
        require(file_state(R1_REPORT)["sha256"] == R1_SHA, "Revision 1 archive changed")
        self.results.update(processes=[], rejectedCandidate="e567f8357283b203319e93e7db48f506ac0cbb80",
                            previousReportSha256=R1_SHA)
        self.results["sourceSha256"] = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in
            ("deploy/m3-issuer/issuer.mjs", "deploy/m3-issuer/direct-tls.mjs", "deploy/m3-issuer/registration.mjs",
             "deploy/m3-issuer/accounts.mjs", "deploy/m3-issuer/federation.mjs", "deploy/m3-issuer/package-lock.json",
             "deploy/m3-issuer/provision.py", "deploy/m3-issuer/storage.py", "scripts/m3_storage_checks.py", "scripts/accept_m3.py",
             "scripts/m3-browser.mjs", "locks/m0/sdk.txt")}
        self.bootstrap()
        for name in ("issuer.mjs", "direct-tls.mjs", "registration.mjs", "accounts.mjs", "federation.mjs", "storage.py"):
            shutil.copyfile(ROOT / "deploy/m3-issuer" / name, self.deps / name)
        shutil.copyfile(ROOT / "scripts/m3-browser.mjs", self.deps / "m3-browser.mjs")
        installed = json.loads((self.deps/"node_modules/oidc-provider/package.json").read_text())
        require(installed["version"] == "9.16.0", "Installed issuer version differs from lock")
        self.results["issuerPackage"] = installed["name"] + "@" + installed["version"]
        deployed = {"issuer.mjs": "deploy/m3-issuer/issuer.mjs", "direct-tls.mjs": "deploy/m3-issuer/direct-tls.mjs", "registration.mjs": "deploy/m3-issuer/registration.mjs",
                    "accounts.mjs": "deploy/m3-issuer/accounts.mjs", "federation.mjs": "deploy/m3-issuer/federation.mjs", "storage.py": "deploy/m3-issuer/storage.py",
                    "package-lock.json": "deploy/m3-issuer/package-lock.json", "m3-browser.mjs": "scripts/m3-browser.mjs"}
        self.results["deployedSha256"] = {name: file_state(self.deps/name)["sha256"] for name in deployed}
        require(all(self.results["deployedSha256"][n] == self.results["sourceSha256"][p] for n, p in deployed.items()),
                "Deployment differs from candidate source")
        self.results["storage"] = {
            "refusals": check_rejections(self.root / "refusals", self.deps, free_origin),
            "recovery": check_recovery(self.root, self.deps, free_origin, running, ready),
            "boundary": "macOS local filesystem, current effective UID, trusted root/owner ancestry, exclusive issuer-directory lock",
            "limits": ["Same UID and privileged processes are trusted", "Different-owner fixture not created without privilege",
                       "Other platforms fail preflight", "Paired device credential checks belong to M4"]}
        require(not (self.op / "issuer.sqlite3").exists(), "Expected a new issuer database")
        with self.stack("fresh formal provisioning", self.formal):
            # A second opener must stop at storage admission, before binding its socket.
            second = subprocess.run(["node", "issuer.mjs", str(self.formal)], cwd=self.deps,
                                    capture_output=True, timeout=8)
            require(second.returncode > 0 and b"Issuer storage preflight refused" in second.stderr,
                    "Issuer directory lock was not held for the lifetime of the process")
            self.results["storage"]["concurrentOpenExit"] = second.returncode
            self.metadata()
            if stage >= 1:
                self.exercise_login()
        with self.stack("reopen formal provisioning", self.formal):
            if stage >= 1:
                self.rpc_http("same original grant after issuer restart", *self.grant_control, 200, 1)
                self.rpc_http("original revoked grant after issuer restart", *self.revoked, 401)
            if stage >= 2:
                self.formal_eligibility()
                self.isolation(self.credentials("client")["accessToken"], self.credentials("admin")["accessToken"])
        if stage >= 3:
            with self.stack("separate test clients and test account", self.fixture_policy()) as op:
                self.login("fixture", "fixture-control", extra=("--client-id", "meadeo-fixture"))
                fixture = self.credentials("fixture-control")
                require(fixture["binding"]["subject"] != self.credentials("client")["binding"]["subject"],
                        "Controlled scope fixtures must be a separate subject")
                self.faults(fixture["accessToken"], op)
        if stage == 4:
            with self.stack("final formal provisioning", self.formal):
                self.final_acceptance(self.credentials("client")["accessToken"])
        original = self.results["processes"][0]
        for current in self.results["processes"]:
            require(original["storedKeyHashes"] == current["storedKeyHashes"]
                    and original["jwksSha256"] == current["jwksSha256"]
                    and original["database"]["inode"] == current["database"]["inode"]
                    and current["database"]["mode"] == "0600" and current["database"]["links"] == 1,
                    "Issuer keys, database identity or permissions changed after reopen")
        if stage == 4:
            suite = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                                   cwd=ROOT, env={**os.environ, "TMPDIR": str(self.root)}, capture_output=True, timeout=150, text=True)
            (self.root / "suite.log").write_text(suite.stderr)
            require(suite.returncode == 0 and "OK" in suite.stderr.splitlines()[-1], "Regression suite")
            self.results["suite"] = {"command": "python3 -m unittest discover -s tests -v", "exit": suite.returncode,
                                     "cases": [line.split(" ... ")[0] for line in suite.stderr.splitlines() if line.startswith("test_")],
                                     "summary": next(line for line in suite.stderr.splitlines() if line.startswith("Ran "))}
        require(file_state(R1_REPORT)["sha256"] == R1_SHA, "Revision 1 archive changed during run")
        self.results["finishedAt"] = utc()
        if stage == 4:
            self.check_redaction()
        save(self.root / "checks.json", self.results)
        if report:
            save(report, self.results)
        print(self.root.relative_to(ROOT), len(self.results["checks"]), "checks", len(self.results["commands"]), "CLI calls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", type=int, choices=range(5), default=4)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.report and args.stage != 4:
        parser.error("Only the full run can publish a report")
    if args.report and args.report.resolve() == R1_REPORT:
        parser.error("Revision 1 report is archived. Use reports/m3-acceptance-r2.json")
    Run().run(args.stage, args.report)
