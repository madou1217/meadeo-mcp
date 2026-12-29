"""Isolated real-service harness for M16 revision-19 verification.

All device operations in probes using this harness go through the real MCP
server and real Mac agent. The harness only performs permitted management,
service lifecycle, OAuth fixture, and read-only observation actions.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import http.client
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
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[2]
PY = str(ROOT / "runtime/m4-r3.HSCUEJiH/venv/bin/python")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def cbor_encode(value) -> bytes:
    def head(major: int, length: int) -> bytes:
        prefix = major << 5
        if length < 24:
            return bytes([prefix | length])
        if length < 256:
            return bytes([prefix | 24, length])
        if length < 65536:
            return bytes([prefix | 25]) + length.to_bytes(2, "big")
        if length < 2 ** 32:
            return bytes([prefix | 26]) + length.to_bytes(4, "big")
        return bytes([prefix | 27]) + length.to_bytes(8, "big")
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return head(4, len(value)) + b"".join(cbor_encode(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor_encode(k) + cbor_encode(v) for k, v in value.items())
    raise TypeError(f"unsupported CBOR value: {type(value)!r}")


class WebAuthnFixture:
    """Software P-256 authenticator used only to exercise target plumbing.

    It produces unattested WebAuthn assertions (`fmt=none`). It is NOT a real
    platform authenticator and is never used to claim independent user
    confirmation passed.
    """

    def __init__(self, rp_id: str, origin: str, user_handle: bytes):
        self.rp_id, self.origin, self.user_handle = rp_id, origin, user_handle
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = secrets.token_bytes(32)
        self.sign_count = 0

    def registration(self, challenge_b64: str) -> dict:
        numbers = self.key.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        auth_data = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x45]) + b"\0\0\0\0" +
                     b"\0" * 16 + len(self.credential_id).to_bytes(2, "big") + self.credential_id +
                     cbor_encode(cose))
        client_data = json.dumps({"type": "webauthn.create", "challenge": challenge_b64,
                                  "origin": self.origin, "crossOrigin": False},
                                 separators=(",", ":")).encode()
        attestation_object = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64url(self.credential_id), "rawId": b64url(self.credential_id), "type": "public-key",
                "response": {"clientDataJSON": b64url(client_data),
                             "attestationObject": b64url(attestation_object)}}

    def assertion(self, challenge_b64: str) -> dict:
        self.sign_count += 1
        auth_data = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x05]) +
                     self.sign_count.to_bytes(4, "big"))
        client_data = json.dumps({"type": "webauthn.get", "challenge": challenge_b64,
                                  "origin": self.origin, "crossOrigin": False},
                                 separators=(",", ":")).encode()
        signed = auth_data + hashlib.sha256(client_data).digest()
        der = self.key.sign(signed, ec.ECDSA(hashes.SHA256()))
        return {"id": b64url(self.credential_id), "rawId": b64url(self.credential_id), "type": "public-key",
                "response": {"clientDataJSON": b64url(client_data), "authenticatorData": b64url(auth_data),
                             "signature": b64url(der), "userHandle": b64url(self.user_handle)}}


def free_origin() -> str:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "http://127.0.0.1:" + str(sock.getsockname()[1])


def save_json(path: Path, payload, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
        os.fsync(stream.fileno())
    os.chmod(path, mode)


def wait_http(url: str, proc: subprocess.Popen | None, timeout: float = 20) -> tuple[int, str]:
    import urllib.request
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited {proc.returncode} while waiting for {url}")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return response.status, response.read().decode()
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(0.1)
    raise RuntimeError(f"timeout waiting for {url}: {last}")


class LiveHarness:
    def __init__(self, label: str):
        os.umask(0o077)
        self.tag = secrets.token_hex(4)
        self.label = label
        self.live = ROOT / "runtime/m16-r19" / f"{label}-{self.tag}"
        self.evidence = ROOT / "evidence/m16" / f"{label}-{self.tag}"
        self.live.mkdir(mode=0o700, parents=True)
        self.evidence.mkdir(mode=0o700, parents=True)
        for name in ("server", "issuer", "admin", "client", "deps", "handoff"):
            path = self.live / name
            path.mkdir(mode=0o700, parents=True)
        self.agent_home = self.live / "agent"
        self.ws = self.live / "ws"
        (self.ws / "shared").mkdir(mode=0o700, parents=True)
        (self.ws / "seed.txt").write_text("seed-token\n")
        (self.ws / "shared").mkdir(mode=0o700, exist_ok=True)
        (self.ws / "shared" / "anchor.txt").write_text("shared-anchor\n")
        self.base, self.issuer = free_origin(), free_origin()
        while self.issuer == self.base:
            self.issuer = free_origin()
        self.procs: list[tuple[str, subprocess.Popen, object]] = []
        self.authenticators: dict[str, WebAuthnFixture] = {}
        self.accounts = {
            "member": {"username": "member", "password": secrets.token_urlsafe(24)},
            "admin": {"username": "admin", "password": secrets.token_urlsafe(24)},
        }
        self.extra_policy = {"clients": [], "accounts": [], "attachments": []}
        self.summary: dict = {"label": label, "tag": self.tag, "base": self.base, "issuer": self.issuer,
                              "steps": [], "observations": {}, "driver": "tools/m16/harness.py"}
        for name in ("issuer.mjs", "storage.py"):
            shutil.copyfile(ROOT / "deploy/m3-issuer" / name, self.live / "deps" / name)
        shutil.copyfile(ROOT / "scripts/m3-browser.mjs", self.live / "deps" / "m3-browser.mjs")
        (self.live / "deps" / "node_modules").symlink_to(ROOT / "runtime/m3-deps/node_modules")
        save_json(self.live / "server" / "server.json",
                  {"schemaVersion": 1, "port": int(self.base.rsplit(":", 1)[1]), "issuer": self.issuer})

    def redact_argv(self, argv: list[str]) -> list[str]:
        out, hide = [], False
        for arg in argv:
            if hide:
                out.append("<redacted>")
                hide = False
                continue
            out.append(arg)
            if arg in ("--enrollment-token", "--control-token", "--assertion-file"):
                hide = arg in ("--enrollment-token", "--control-token")
        return [str(a) for a in out]

    def run(self, label: str, argv: list, *, env: dict | None = None, cwd: Path = ROOT,
            timeout: float = 60, ok: bool = True, inp: str | None = None, record: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run([str(a) for a in argv], cwd=str(cwd), env={**os.environ, **(env or {})},
                              capture_output=True, text=True, timeout=timeout, input=inp,
                              start_new_session=inp is not None)
        if record:
            stdout_bytes = proc.stdout.encode("utf-8", "replace")
            stderr_bytes = proc.stderr.encode("utf-8", "replace")
            self.summary["steps"].append({
                "step": label, "exit": proc.returncode,
                "stdoutBytes": len(stdout_bytes),
                "stdoutSha256": hashlib.sha256(stdout_bytes).hexdigest(),
                "stderrBytes": len(stderr_bytes),
                "stderrSha256": hashlib.sha256(stderr_bytes).hexdigest(),
            })
        if ok and proc.returncode != 0:
            raise RuntimeError(f"{label} exit {proc.returncode}: {proc.stderr[:900]}\nSTDOUT {proc.stdout[:900]}")
        return proc

    def start(self, label: str, argv: list, log: Path, *, env: dict | None = None, cwd: Path = ROOT) -> subprocess.Popen:
        stream = open(log, "ab")
        proc = subprocess.Popen([str(a) for a in argv], cwd=str(cwd), env={**os.environ, **(env or {})},
                                stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs.append((label, proc, stream))
        return proc

    def stop(self, proc: subprocess.Popen, timeout: float = 8) -> int:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        return proc.returncode

    def close(self) -> None:
        for label, proc, stream in reversed(self.procs):
            try:
                self.stop(proc)
            finally:
                stream.close()

    def cli(self, label: str, home: Path, *args, **kwargs) -> subprocess.CompletedProcess:
        return self.run(label, [PY, "-m", "meadeo_mcp", "--home", home, *args], **kwargs)

    def provision(self) -> None:
        self.run("provision", [PY, ROOT / "deploy/m3-issuer/provision.py", "--issuer-home", self.live / "issuer",
                               "--server-home", self.live / "server"],
                 inp=self.accounts["member"]["password"] + "\n" + self.accounts["admin"]["password"] + "\n")
        for option in ("--upgrade-process-exec", "--upgrade-files", "--upgrade-calls-read"):
            self.run(f"provision-{option}", [PY, ROOT / "deploy/m3-issuer/provision.py",
                                             "--issuer-home", self.live / "issuer",
                                             "--server-home", self.live / "server", option])
        self.cli("server-migrate", self.live / "server", "server", "migrate")

    def login(self, name: str, role: str, extra: tuple[str, ...] = (), *, account_key: str | None = None) -> None:
        home = self.live / name
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        record = self.live / f"{name}-browser-result.json"
        settings = self.live / f"{name}-browser-private.json"
        account = self.accounts[account_key or ("admin" if role == "admin" else "member")]
        save_json(settings, {**account, "issuer": self.issuer, "record": str(record),
                             "chrome": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"})
        env = {"MEADEO_BROWSER_ADAPTER": str(self.live / "deps" / "m3-browser.mjs"),
               "M3_BROWSER_INPUT": str(settings), "TMPDIR": str(self.live)}
        args = ["auth", "login", "--url", self.base, *(("--admin",) if role == "admin" else ()), *extra]
        self.cli(f"login-{name}", home, *args, env=env, timeout=45)

    def start_issuer(self) -> None:
        self.issuer_proc = self.start("issuer", ["node", "issuer.mjs", self.live / "issuer" / "issuer-v1.json"],
                                      self.live / "issuer.log", cwd=self.live / "deps")
        wait_http(self.issuer + "/.well-known/openid-configuration", self.issuer_proc)

    def start_server(self) -> None:
        self.server_proc = self.start("server", [PY, "-m", "meadeo_mcp", "--home", self.live / "server",
                                                 "server", "serve"], self.live / "server.log")
        wait_http(self.base + "/readyz", self.server_proc)

    def admin_request(self, method: str, path: str, payload=None, *, workspace: bool = False):
        return self.admin_request_for(self.live / "admin", method, path, payload, workspace=workspace)

    def admin_request_for(self, admin_home: Path, method: str, path: str, payload=None, *,
                          workspace: bool = False):
        from meadeo_mcp.server.admin import admin_request
        from meadeo_mcp.server.state import open_home
        with open_home(admin_home, "admin") as admin:
            return admin_request(admin, self.base, method, path, payload, workspace=workspace)

    def http_request(self, method: str, path: str, payload=None, headers: dict | None = None,
                     token: str | None = None, timeout: float = 10) -> tuple[int, dict | str]:
        url = urlsplit(self.base)
        body = None if payload is None else (payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        req_headers = {"Host": url.netloc, "Content-Type": "application/json", **(headers or {})}
        if token:
            req_headers["Authorization"] = "Bearer " + token
        with closing(http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)) as conn:
            conn.request(method, path, body, req_headers)
            response = conn.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
        try:
            decoded = json.loads(raw)
        except ValueError:
            decoded = raw.decode("utf-8", "replace")[:1000]
        return response.status, decoded

    def client_token(self, home: Path, role: str = "client") -> str:
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.oauth_client import access_token
        with open_home(home, role) as opened:
            return access_token(opened, self.base)

    def prepare_mcp(self, home: Path, name: str, args: dict, *, signed: bool = True,
                    key: str = "", target_version: int | None = None,
                    role: str = "client") -> tuple[bytes, dict]:
        """Build one modern MCP body and headers for direct transport probes."""
        from meadeo_mcp import host_adapter, rpc
        from meadeo_mcp.server.state import open_home
        message, headers = rpc.envelope("tools/call", {"name": name, "arguments": args})
        body = rpc.encode_request(message)
        if signed:
            if hasattr(home, "private"):
                signed_headers = host_adapter.sign_headers(
                    home, "POST", "/mcp", body, target_version=target_version,
                    idempotency_key=key or "", origin=self.base)
            else:
                with open_home(home, role) as opened:
                    signed_headers = host_adapter.sign_headers(
                        opened, "POST", "/mcp", body, target_version=target_version,
                        idempotency_key=key or "", origin=self.base)
            headers = {**headers, **signed_headers}
        return body, headers

    def post_mcp(self, home: Path | None, body: bytes, headers: dict, *, token: str | None = None,
                 authenticated: bool = True, timeout: float = 30,
                 role: str = "client") -> tuple[int, dict | str]:
        if authenticated and token is None and home is not None:
            token = self.client_token(home, role)
        return self.http_request("POST", "/mcp", body, headers=headers, token=token, timeout=timeout)

    def rpc(self, home: Path, name: str, args: dict, key: str | None = None, *,
            timeout: float = 40, method: str = "tools/call", record: bool = True):
        params = {"name": name, "arguments": args} if method == "tools/call" else {}
        cmd = [PY, "-m", "meadeo_mcp", "--home", home, "rpc", "--url", self.base, "--method", method,
               "--params-json", json.dumps(params, separators=(",", ":")), "--timeout", str(timeout)]
        if key:
            cmd += ["--idempotency-key", key]
        proc = self.run(f"rpc-{name}", cmd, ok=False, record=record, timeout=timeout + 10)
        try:
            reply = json.loads(proc.stdout)
        except ValueError:
            reply = {"raw": proc.stdout[:500], "stderr": proc.stderr[:500]}
        return proc.returncode, reply

    def payload(self, reply: dict) -> dict:
        try:
            return reply["result"].get("structuredContent") or {}
        except (KeyError, TypeError, AttributeError):
            return {}

    def db_query(self, sql: str, params=()) -> list[dict]:
        path = self.live / "server" / "server.sqlite3"
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(sql, params).fetchall()]

    def add_account(self, key: str, *, username: str, client_id: str, resource: str,
                    scopes: list[str], tenant: str = "local") -> None:
        """Add an isolated issuer client/account before begin()."""
        password = secrets.token_urlsafe(24)
        self.accounts[key] = {"username": username, "password": password}
        self.extra_policy["clients"].append({"id": client_id, "resources": [{"uri": resource, "scopes": scopes}]})
        self.extra_policy["accounts"].append({"key": key, "username": username, "password": password,
                                               "client_id": client_id, "tenant": tenant})

    def attach_client(self, username: str, client_id: str) -> None:
        self.extra_policy["attachments"].append({"username": username, "client_id": client_id})

    def apply_extra_policy(self) -> None:
        if not self.extra_policy["clients"] and not self.extra_policy["accounts"]:
            return
        path = self.live / "issuer" / "issuer-v1.json"
        cfg = json.loads(path.read_text())
        known_clients = {c["id"] for c in cfg["clients"]}
        for client in self.extra_policy["clients"]:
            if client["id"] not in known_clients:
                cfg["clients"].append(client)
                known_clients.add(client["id"])
        for attachment in self.extra_policy["attachments"]:
            for account in cfg["accounts"]:
                if account["username"] == attachment["username"] and attachment["client_id"] not in account["clients"]:
                    account["clients"].append(attachment["client_id"])
        known_users = {a["username"] for a in cfg["accounts"]}
        for item in self.extra_policy["accounts"]:
            if item["username"] in known_users:
                continue
            salt = secrets.token_bytes(16)
            hashed = hashlib.scrypt(item["password"].encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
            cfg["accounts"].append({"subject": str(__import__("uuid").uuid4()), "clients": [item["client_id"]],
                                    "username": item["username"], "salt": salt.hex(),
                                    "hash": hashed.hex(), "tenant": item["tenant"]})
            known_users.add(item["username"])
        if len(json.dumps(cfg).encode()) + 1 > 16384:
            raise RuntimeError("Issuer fixture policy exceeds configured size")
        save_json(path, cfg)

    def begin(self) -> None:
        self.provision()
        self.apply_extra_policy()
        self.start_issuer()
        self.start_server()
        self.login("client", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"))
        self.login("admin", "admin", ("--calls-read",))
        self.setup_device()

    def setup_device(self) -> None:
        result = self.setup_device_for(self.live / "client", self.agent_home, self.ws, label="m16-r19")
        self.device, self.workspace, self.agent_proc = result["deviceId"], result["workspaceId"], result["agent_proc"]
        self.summary["deviceId"] = self.device
        self.summary["workspaceId"] = self.workspace

    def setup_device_for(self, client_home: Path, agent_home: Path, ws: Path, *, label: str,
                         permissions: str = "read,write,exec", admin_home: Path | None = None) -> dict:
        ws.mkdir(mode=0o700, parents=True, exist_ok=True)
        (ws / "shared").mkdir(mode=0o700, parents=True, exist_ok=True)
        (ws / "seed.txt").write_text("seed-token\n")
        (ws / "shared" / "anchor.txt").write_text("shared-anchor\n")
        oauth = json.loads((client_home / "private" / "oauth.json").read_text())
        subject = oauth.get("binding", {}).get("subject")
        if not subject:
            status = self.cli(f"auth-status-{label}", client_home, "auth", "status", "--url", self.base,
                              record=False).stdout
            data = json.loads(status)
            subject = data.get("subject")
        if not subject:
            raise RuntimeError("Unable to determine client subject from non-secret auth status")
        pairing = self.live / "handoff" / f"pairing-{label}.json"
        out = self.cli(f"create-pairing-{label}", admin_home or self.live / "admin", "ctl", "--url", self.base,
                       "devices", "create-pairing", "--name", label, "--owner-subject", subject,
                       "--output", pairing)
        self.summary.setdefault("pairings", {})[label] = {"created": True, "exit": out.returncode}
        pair = self.cli(f"agent-pair-{label}", agent_home, "agent", "pair", "--url", self.base,
                        "--pairing-file", pairing)
        device = json.loads(pair.stdout)["deviceId"]
        agent_proc = self.start(f"agent-{label}", [PY, "-m", "meadeo_mcp", "--home", agent_home, "agent", "run"],
                                self.live / f"agent-{label}.log")
        deadline = time.time() + 20
        while time.time() < deadline:
            rows = self.db_query("SELECT epoch,revoked FROM device_channels WHERE device_id=?", (device,))
            if rows and rows[0]["epoch"] >= 1 and not rows[0]["revoked"]:
                break
            if agent_proc.poll() is not None:
                raise RuntimeError(f"agent {label} exited: " + (self.live / f"agent-{label}.log").read_text()[-1500:])
            time.sleep(0.1)
        else:
            raise RuntimeError(f"agent {label} did not connect")
        added = self.cli(f"workspace-add-{label}", admin_home or self.live / "admin", "ctl", "--url", self.base,
                         "workspaces", "add", "--device", device, "--path", ws, "--label", label,
                         "--permissions", permissions)
        workspace = json.loads(added.stdout)["workspaceId"]
        self.cli(f"workspace-confirm-root-{label}", admin_home or self.live / "admin", "ctl", "--url", self.base,
                 "workspaces", "confirm-root", "--id", workspace)
        return {"deviceId": device, "workspaceId": workspace, "agent_proc": agent_proc,
                "agentHome": agent_home, "workspacePath": ws}

    def clone_client(self, name: str) -> Path:
        home = self.live / chome(name)
        home.mkdir(mode=0o700, parents=True)
        (home / "private").mkdir(mode=0o700)
        for src, dst, mode in ((self.live / "client" / "client-v1.json", home / "client-v1.json", 0o600),
                               (self.live / "client" / "private" / "oauth.json", home / "private" / "oauth.json", 0o600)):
            shutil.copyfile(src, dst)
            os.chmod(dst, mode)
        return home

    def setup_context(self, home: Path, *, adapter_id: str, host_user: str, host_space: str,
                      target_device: str | None = None, target_workspace: str | None = None,
                      shared_paths: tuple[str, ...] = ("shared",), adapter_key: dict | None = None,
                      confirm: bool = True, admin_home: Path | None = None) -> dict:
        """Enroll one server-issued conversation and confirm a fixture target.

        The WebAuthn credential is generated by WebAuthnFixture (`fmt=none`),
        explicitly a software fixture rather than a real user confirmation.
        """
        from meadeo_mcp import host_adapter
        init = json.loads(self.cli(f"host-init-{adapter_id}", home, "host", "init", "--adapter-id", adapter_id,
                                   "--host-user", host_user, "--host-space", host_space).stdout)
        if adapter_key is not None:
            from meadeo_mcp.server.state import open_home, publish, read_json
            with open_home(home, "client") as client_home, client_home.private() as private:
                data = read_json(private, host_adapter.HOST_PROFILE)
                data["privateKey"] = adapter_key["privateKey"]
                data["publicKey"] = adapter_key["publicKey"]
                publish(private, host_adapter.HOST_PROFILE, data, replace=True)
            init["publicKey"] = adapter_key["publicKey"]
        # Registering the same adapter identity/key repeatedly is idempotent.
        admin = admin_home or self.live / "admin"
        self.cli(f"host-register-{adapter_id}", admin, "ctl", "--url", self.base, "host",
                 "register-adapter", "--id", adapter_id, "--public-key", init["publicKey"],
                 "--host-user", host_user, "--host-space", host_space,
                 "--allowed-user", host_user, "--allowed-space", host_space, record=False)
        conv = self.admin_request_for(admin, "POST", "/api/v1/host/conversations",
                                      {"adapterId": adapter_id, "ttl": 900})
        self.cli(f"host-enroll-{adapter_id}", home, "host", "enroll", "--url", self.base,
                 "--conversation-id", conv["conversationId"], "--enrollment-token", conv["enrollmentToken"],
                 record=False)
        connected = json.loads(self.cli(f"host-connect-{adapter_id}", home, "host", "connect",
                                        "--url", self.base, record=False).stdout)
        wch = json.loads(self.cli(f"host-webauthn-{adapter_id}", home, "host", "register-challenge",
                                  "--url", self.base, record=False).stdout)
        rp_id = wch["webauthn"]["rp"]["id"]
        user_handle = base64.urlsafe_b64decode(wch["webauthn"]["user"]["id"] + "===")
        origin = self.base
        authenticator = WebAuthnFixture(rp_id, origin, user_handle)
        attestation = authenticator.registration(wch["webauthn"]["challenge"])
        att_file = home / "private" / "webauthn-attestation.json"
        save_json(att_file, attestation)
        reg = json.loads(self.cli(f"host-register-cred-{adapter_id}", home, "host", "register", "--url", self.base,
                                  "--webauthn-challenge-id", wch["webauthnChallengeId"],
                                  f"--control-token={wch['controlToken']}",
                                  "--attestation-file", att_file, record=False).stdout)
        att_file.unlink(missing_ok=True)
        result = {"contextId": reg.get("adapterId") and connected["contextId"],
                  "adapterId": adapter_id, "conversationId": conv["conversationId"],
                  "hostUser": host_user, "hostSpace": host_space,
                  "confirmationFixture": "software-webauthn-fmt-none-unverified", "target": None}
        self.authenticators[result["contextId"]] = authenticator
        if not confirm:
            return result
        device = target_device or self.device
        workspace = target_workspace or self.workspace
        chal = self.cli(f"host-challenge-{adapter_id}", home, "host", "challenge", "--url", self.base,
                        "--device", device, "--workspace", workspace,
                        *[part for p in shared_paths for part in ("--shared-path", p)],
                        "--expected-version", "0", record=False)
        challenge = json.loads(chal.stdout)
        assertion = authenticator.assertion(challenge["webauthn"]["challenge"])
        wrapper = {"webauthnAssertion": assertion, "webauthnChallengeId": challenge["webauthnChallengeId"],
                   "controlToken": challenge["controlToken"]}
        assertion_file = home / "private" / "webauthn-assertion.json"
        save_json(assertion_file, wrapper)
        conf = self.cli(f"host-confirm-{adapter_id}", home, "host", "confirm", "--url", self.base,
                        "--challenge-id", challenge["challengeId"], "--expected-version", "0",
                        "--assertion-file", assertion_file, record=False)
        assertion_file.unlink(missing_ok=True)
        confirmed = json.loads(conf.stdout)
        result["target"] = {k: confirmed.get(k) for k in
                            ("version", "deviceId", "workspaceId", "sharedPaths", "permissions", "confirmedByHostUser")}
        return result

    def write_summary(self, filename: str = "summary.json") -> Path:
        path = self.evidence / filename
        save_json(path, self.summary)
        return path


def chome(name: str) -> str:
    return "ctx-" + "".join(c if c.isalnum() or c in "-_" else "-" for c in name)


def process_result(proc: subprocess.CompletedProcess) -> dict:
    return {"exit": proc.returncode, "stdout": proc.stdout.strip()[:2000], "stderr": proc.stderr.strip()[:1000]}
