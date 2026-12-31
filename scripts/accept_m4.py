"""Exercise the Mac M4 contract using disposable local issuer, server and agent processes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit

from accept_m3 import ROOT, Run, free_origin, require, running, save, utc
from meadeo_mcp.agent_protocol import CHANNEL, identifier
from meadeo_mcp.oauth import fetch
from meadeo_mcp.rpc import envelope
from meadeo_mcp.server.config import build_info


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def events(path, **fields):
    rows = (json.loads(line) for line in path.read_text().splitlines() if line.startswith("{"))
    return [row for row in rows if all(row.get(k) == v for k, v in fields.items())]


class Acceptance(Run):
    def __init__(self, root):
        self.root = root
        self.source = ROOT
        self.base, self.issuer = free_origin(), free_origin()
        while self.issuer == self.base:
            self.issuer = free_origin()
        self.server, self.op = root / "server", root / "issuer"
        self.deps, self.handoff = root / "deps", root / "handoff"
        self.log, self.formal = root / "server.log", self.op / "issuer-v1.json"
        for path in (self.server, self.op, self.deps, self.handoff):
            path.mkdir(mode=0o700)
        for name in ("issuer.mjs", "direct-tls.mjs", "registration.mjs", "accounts.mjs", "federation.mjs", "storage.py"):
            shutil.copyfile(ROOT / "deploy/m3-issuer" / name, self.deps / name)
        shutil.copyfile(ROOT / "scripts/m3-browser.mjs", self.deps / "m3-browser.mjs")
        self.deps.joinpath("node_modules").symlink_to(ROOT / "runtime/m3-deps/node_modules")
        self.accounts = {k: {"username": u, "password": secrets.token_urlsafe(32)}
                         for k, u in (("client", "member"), ("admin", "admin"))}
        self.sensitive = []
        self.results = {"requirement": "req_b807705719a45c11", "revision": 3, "startedAt": utc(),
                        "accountRef": os.environ.get("AIH_PROVIDER_ACCOUNT_REF"), "modelReceipt": "待验证",
                        "reasoningReceipt": "待验证", "serviceTierReceipt": "待验证", "build": build_info(),
                        "processes": [], "commands": [], "checks": []}
        files = [*sorted((ROOT/"meadeo_mcp").glob("*.py")), *sorted((ROOT/"meadeo_mcp/server").glob("*.py")),
                 ROOT/"scripts/accept_m4.py", ROOT/"scripts/accept_m4_isolation.py", ROOT/"tests/test_m4.py",
                 ROOT/"locks/m0/sdk.txt", ROOT/"locks/m4/websockets.txt", ROOT/"deploy/m3-issuer/package-lock.json"]
        self.results["sourceSha256"] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        self.results["runtime"] = {"python": sys.version.split()[0], "node": subprocess.check_output(
            ["node", "--version"], text=True).strip(), **{p: version(p) for p in ("mcp", "uvicorn", "websockets")}}

    def check(self, label, **fields):
        self.results["checks"].append({"check": label, "at": utc(), **fields})

    def login_env(self, role, name):
        env = super().login_env(role, name)
        env["MEADEO_BROWSER_ADAPTER"] = str(self.deps / "m3-browser.mjs")
        return env

    def command(self, role, *args, env=None):
        argv = ["python3", "-m", "meadeo_mcp", "--home", str(self.root / role), *map(str, args)]
        with subprocess.Popen(argv, cwd=self.source, env={**os.environ, **(env or {})}, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as proc:
            try:
                out, err = proc.communicate(timeout=40)
            except BaseException as exc:
                proc.kill()
                proc.communicate()
                self.results["commands"].append({"at": utc(), "argv": argv, "cwd": str(self.source),
                    "pid": proc.pid, "exit": proc.returncode, "interruption": type(exc).__name__})
                raise
        result = subprocess.CompletedProcess(argv, proc.returncode, out, err)
        record = {"at": utc(), "argv": argv, "cwd": str(self.source), "pid": proc.pid, "exit": proc.returncode}
        self.results["commands"].append(record)
        if args[0] == "rpc" and out:
            reply = json.loads(out)
            record["rpcId"] = reply["id"]
            rid = reply["result"].get("structuredContent", {}).get("requestId")
            if rid:
                record["requestId"] = rid
        return result

    def cli(self, role, *args, ok=True, env=None):
        res = self.command(role, *args, env=env)
        require(res.returncode == (0 if ok else 1), f"CLI {role} {args[:2]} exit {res.returncode}")
        return (res.stdout if ok else res.stderr).strip()

    def provision(self):
        save(self.server / "server.json", {"schemaVersion": 1, "port": urlsplit(self.base).port,
                                           "issuer": self.issuer})
        args = ["python3", str(ROOT / "deploy/m3-issuer/provision.py"), "--issuer-home", str(self.op),
                "--server-home", str(self.server)]
        proc = subprocess.run(args, input="".join(self.accounts[k]["password"]+"\n" for k in ("client", "admin")),
                              text=True, capture_output=True, start_new_session=True, timeout=15)
        require(proc.returncode == 0, "Provisioning failed")
        self.check("provision", argv=args, exit=proc.returncode)
        self.basic = json.loads(self.formal.read_bytes())["validator"]
        self.cli("server", "server", "migrate")

    def rows(self, sql, args=()):
        path = (self.server / "server.sqlite3").as_uri()
        with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as db:
            return db.execute(sql, args).fetchall()

    def count(self):
        return self.rows("SELECT count(*) FROM devices")[0][0]

    def fixture_policy(self):
        sys.path.insert(0, str(ROOT / "deploy/m3-issuer"))
        from provision import account
        cfg = json.loads(self.formal.read_bytes())
        self.accounts["fixture"] = {"username": "scope-test", "password": secrets.token_urlsafe(32)}
        cfg["accounts"].append(account(**self.accounts["fixture"], clients=["meadeo-fixture"]))
        cfg["clients"].append({"id": "meadeo-fixture", "resources": [
            {"uri": self.base + "/mcp", "scopes": ["devices:read", "files:read"]}]})
        path = self.op / "test-policy.json"
        save(path, cfg)
        return path

    def grant(self, name, role="client", *opts):
        owner = self.credentials(role)["binding"]["subject"]
        path = self.handoff / (name + ".json")
        result = json.loads(self.cli("admin", "ctl", "--url", self.base, "devices", "create-pairing", "--name", name,
                            "--output", str(path), *opts, env={"MEADEO_PAIRING_OWNER_SUBJECT": owner}))
        private = json.loads(path.read_bytes())
        self.sensitive.append(private["token"])
        require(private["grantId"] == result["grantId"] and private["origin"] == self.base and
                stat.S_IMODE(path.stat().st_mode) == 0o600, "Grant handoff binding or mode")
        return path, private

    def pair_args(self, file):
        return ("agent", "pair", "--url", self.base, "--pairing-file", str(file))

    def pairing(self):
        self.login("admin")
        self.login("client")
        self.login("fixture", "fixture-control", ("--client-id", "meadeo-fixture"))
        path, grant = self.grant("mac-acceptance")
        ident = json.loads(self.cli("agent", *self.pair_args(path)))["deviceId"]
        self.device_id, self.grant_token = ident, grant["token"]
        status = json.loads(self.cli("agent", "agent", "status"))
        row = self.rows("SELECT d.owner,p.issuer,p.status,d.device_id FROM devices d JOIN device_channels c USING(device_id)"
                        " JOIN pairings p USING(grant_id) WHERE p.grant_id=?", (grant["grantId"],))
        require(identifier(ident) and status["deviceId"] == ident and row == [(self.credentials("client")["binding"]["subject"],
                self.issuer, "consumed", ident)], "Server assignment, owner or local identity")
        credential = self.device_credential("agent")
        stored = self.rows("SELECT credential_digest FROM device_channels WHERE device_id=?", (ident,))
        require(stored == [(hashlib.sha256(credential["token"].encode()).digest(),)], "Persisted credential digest")
        home = self.root / "agent"
        modes = {str(p.relative_to(home)): oct(stat.S_IMODE(p.stat().st_mode)) for p in
                 (home, home/"private", home/"agent-v1.json", home/"private/device-credential.json")}
        require(list(modes.values()) == ["0o700","0o700","0o600","0o600"], "Agent file modes")
        self.check("server pairing and persisted identity", deviceId=ident, grantId=grant["grantId"],
                   instanceId=status["instanceId"], modes=modes, origin=grant["origin"], expiresAt=grant["expiresAt"],
                   credentialDigestMatched=True)
        count = self.count()
        for label in ("replay", "expired", "revoked-grant"):
            if label != "replay":
                path, grant = self.grant(label, "client", "--ttl-seconds", "2" if label == "expired" else "300")
            if label == "expired":
                time.sleep(max(0, grant["expiresAt"] - time.time()) + 0.03)
            if label == "revoked-grant":
                self.cli("admin", "ctl", "--url", self.base, "devices", "revoke-pairing", "--id", grant["grantId"])
            refusal = self.cli(label, *self.pair_args(path), ok=False)
            require("HTTP 401" in refusal and self.count() == count, label)
            self.check(label, refusal=refusal, grantId=grant["grantId"], before=count, after=self.count())
        path, grant = self.grant("race", "fixture-control")
        body = {k: grant[k] for k in ("origin", "instanceId", "schemaVersion", "grantId")}
        for key, wrong in (("origin", self.issuer), ("instanceId", str(uuid.uuid4()))):
            http, hdr, _ = fetch(self.base+"/api/v1/devices/pair", body=json.dumps({**body, key:wrong}).encode(),
                          headers={"Content-Type":"application/json","Authorization":"Bearer "+grant["token"]})
            require(http == 401 and self.count() == count, "Wrong "+key)
            self.check("wrong pairing "+key, http=http, requestId=hdr["X-Request-Id"], before=count, after=self.count())
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda role: self.command(role, *self.pair_args(path)), ("race-a", "race-b")))
        require(sorted(r.returncode for r in results) == [0,1] and self.count() == count+1 and
                "HTTP 401" in next(r.stderr for r in results if r.returncode), "Concurrent redemption")
        winner = next(i for i,r in enumerate(results) if not r.returncode)
        self.fixture_role = ("race-a","race-b")[winner]
        self.fixture_id = json.loads(results[winner].stdout)["deviceId"]
        self.check("concurrent redemption", exits=[r.returncode for r in results], before=count, after=self.count(),
                   fixtureDeviceId=self.fixture_id, owner="fixture-control")
        self.check("server pairing audit", events=events(self.log,event="device.paired"))

    def rpc_args(self, tool, device=None):
        params = {"name": tool, "arguments": {} if device is None else {"deviceId": device}}
        return ("rpc", "--url", self.base, "--method", "tools/call", "--params-json",
                json.dumps(params, separators=(",", ":")))

    def rpc(self, role, tool, device=None, error=None):
        res = self.command(role, *self.rpc_args(tool, device))
        require(res.returncode == int(error is not None), f"{role} {tool} exit {res.returncode}")
        result = json.loads(res.stdout)["result"]
        data = result["structuredContent"]
        require(bool(result.get("isError")) == bool(error) and (not error or data.get("code") == error),
                f"{tool} unexpected tool status")
        return data

    def listed(self, role="client"):
        return self.rpc(role, "list_devices")["devices"]

    def wait_state(self, status, old_epoch=None):
        for _ in range(30):
            devices = self.listed()
            require(len(devices) == 1 and devices[0]["deviceId"] == self.device_id, "Owner listing")
            device = devices[0]
            if device["status"] == status and (old_epoch is None or device["epoch"] > old_epoch):
                self.check("MCP list "+status, **device)
                return device
            time.sleep(0.1)
        raise RuntimeError("State transition deadline")

    def device_credential(self, role):
        return json.loads((self.root/role/"private/device-credential.json").read_bytes())

    def socket(self, cred, token=None, path=CHANNEL, extras=(), origin=None, device=None):
        from websockets.sync.client import connect
        hdr = [("Authorization", "Bearer " + (token or cred["token"])),
               ("X-Meadeo-Device", device or cred["deviceId"]), ("X-Meadeo-Instance", cred["instanceId"]), *extras]
        return connect("ws"+self.base[4:]+path, additional_headers=hdr, origin=origin or self.base,
                       proxy=None, open_timeout=3, close_timeout=1, compression=None, ping_interval=None)

    def rejected_socket(self, label, cred, status, **kwargs):
        from websockets.exceptions import InvalidStatus
        target = kwargs.get("device", cred["deviceId"])
        def epochs():
            return dict(self.rows("SELECT device_id,epoch FROM device_channels WHERE device_id IN (?,?)",
                                  (cred["deviceId"], target)))

        previous = epochs()
        opened = len(events(self.log, event="device.connected"))
        before = len(events(self.log, event="call.dispatch"))
        try:
            with self.socket(cred, **kwargs):
                raise RuntimeError("Unexpected authorized channel")
        except InvalidStatus as exc:
            http = exc.response.status_code
            rid = exc.response.headers["X-Request-Id"]
        delta = len(events(self.log, event="call.dispatch")) - before
        after = epochs()
        accepted = len(events(self.log, event="device.connected")) - opened
        require(status == http and previous == after and accepted == 0 and delta == 0 and
                len(events(self.log, event="channel.refused", requestId=rid)) == 1, label)
        identity = {} if "token" in kwargs else {"credentialDeviceId": cred["deviceId"]}
        self.check(label, http=http, requestId=rid, claimedDeviceId=target, epochsBefore=previous,
                   epochsAfter=after, acceptedChannels=accepted, dispatches=delta, **identity)
        return rid

    def cross_device(self, cred):
        device = self.fixture_id
        with self.socket(self.device_credential(self.fixture_role)) as ws:
            welcome = json.loads(ws.recv(timeout=3))
            require(welcome["type"] == "connected" and welcome["deviceId"] == device, "Fixture B welcome")
            binding = {k: welcome[k] for k in ("schemaVersion", "deviceId", "epoch")}

            def observe():
                ws.send(json.dumps({**binding, "type": "heartbeat"}))
                require(json.loads(ws.recv(timeout=3)) == {**binding, "type": "heartbeat_ack"}, "Fixture B heartbeat")
                states = {}
                for role, expected in (("client", cred["deviceId"]), ("fixture-control", device)):
                    listing = self.rpc(role, "list_devices")
                    row, = listing["devices"]
                    require(row["deviceId"] == expected and row["status"] == "online", "Owner channel visibility")
                    states[expected] = {"status": row["status"], "epoch": row["epoch"], "requestId": listing["requestId"]}
                require(states[device]["epoch"] == binding["epoch"], "Observed fixture B epoch")
                return states

            before = observe()
            rid = self.rejected_socket("device identity mismatch", cred, 401, device=device)
            # Require a fresh real-agent heartbeat after the rejected handshake.
            a = {"event": "device.heartbeat", "deviceId": cred["deviceId"], "epoch": before[cred["deviceId"]]["epoch"]}
            prior = len(events(self.log, **a))
            deadline = time.monotonic() + 4
            while len(events(self.log, **a)) <= prior:
                require(time.monotonic() < deadline, "Real device A heartbeat deadline")
                time.sleep(0.05)
            after = observe()
            require(all(before[k]["epoch"] == after[k]["epoch"] for k in before), "Owner epoch continuity")
            self.check("cross-device live channels", requestId=rid, credentialDeviceId=cred["deviceId"],
                       claimedDeviceId=device, credentialPeer="real agent", claimedPeer="negative protocol fixture",
                       before=before, after=after, heartbeats=[events(self.log, **a)[-1],
                           events(self.log, event="device.heartbeat", deviceId=device, epoch=binding["epoch"])[-1]])

    def denied_rpc(self, label, token, tool, status, device=None):
        msg, hdr = envelope("tools/call", {"name":tool, "arguments": {"deviceId":device} if device else {}})
        code, headers, raw = fetch(self.base+"/mcp", headers={**hdr, "Authorization":"Bearer "+token},
                                   body=json.dumps(msg).encode())
        rid = headers["X-Request-Id"]
        count = len(events(self.log, event="call.dispatch", requestId=rid))
        require(code == status and count == 0 and len(events(self.log, event="request.refused", requestId=rid)) == 1,
                label)
        self.check(label, tool=tool, requestId=rid, http=code, protocolError=json.loads(raw)["error"], dispatches=count)

    def boundaries(self):
        cred = self.device_credential("agent")
        member = self.credentials("client")["accessToken"]
        for label, tok in (("MCP on channel", member), ("admin on channel", self.credentials("admin")["accessToken"]),
                           ("pairing grant on channel", self.grant_token)):
            self.rejected_socket(label, cred, 401, token=tok)
        self.cross_device(cred)
        self.rejected_socket("channel Origin", cred, 403, origin=self.issuer)
        self.rejected_socket("channel forwarded header", cred, 403, extras=[("X-Forwarded-For","127.0.0.1")])
        self.rejected_socket("channel route", cred, 404, path=CHANNEL+"/")
        self.denied_rpc("device credential on MCP", cred["token"], "get_device_info", 401, self.device_id)
        before = self.rows("SELECT count(*) FROM pairings")[0][0]
        for label, token in (("device",cred["token"]), ("MCP",member)):
            code, hdr, raw = fetch(self.base+"/api/v1/devices/pairings", headers={"Content-Type":"application/json",
                 "Authorization":"Bearer "+token}, body=b'{"name":"denied","owner":"unused"}')
            after = self.rows("SELECT count(*) FROM pairings")[0][0]
            rid = hdr["X-Request-Id"]
            count = len(events(self.log, event="call.dispatch", requestId=rid))
            require(code == 401 and before == after and count == 0, "management audience")
            self.check(label+" on create-pairing", http=code, protocolError=json.loads(raw)["error"],
                       requestId=rid, grantsBefore=before, grantsAfter=after, dispatches=count)

    def observe(self, agent):
        import tomllib
        observations = {}
        for role, pid in (("agent",agent.pid), ("server",self.results["serverPid"]), ("issuer",self.results["issuerPid"])):
            cmd = subprocess.check_output(["ps","-p",str(pid),"-o","command="],text=True).strip()
            require(("agent run" if role=="agent" else "server serve" if role=="server" else "issuer.mjs") in cmd, role+" PID")
            sockets = subprocess.check_output(["lsof","-w","-nP","-a","-p",str(pid),"-iTCP","-FnT"],text=True).splitlines()
            names = [s[1:] for s in sockets if s.startswith("n")]
            listen = sockets.count("TST=LISTEN")
            if role == "agent":
                require(listen == 0 and any("->"+urlsplit(self.base).netloc == n[n.find("->"):] for n in names),
                        "agent outbound socket")
            else:
                require(listen == 1 and urlsplit(self.base if role=="server" else self.issuer).netloc in names,
                        role+" listener")
            observations[role] = {"pid":pid, "argv":cmd, "tcp":names, "listeners":listen}
        self.check("independent process and TCP observation", observations=observations)
        return {"os":subprocess.check_output(["uname","-s"],text=True).strip(),
                "architecture":subprocess.check_output(["uname","-m"],text=True).strip(),
                "hostname":subprocess.check_output(["hostname"],text=True).strip(),
                "agentVersion":tomllib.loads((ROOT/"pyproject.toml").read_text())["project"]["version"]}

    def online_info(self, agent, device, log):
        observed = self.observe(agent)
        data = self.rpc("client","get_device_info",device["deviceId"])
        require(all(data[k] == v for k,v in observed.items()) and data["deviceId"]==device["deviceId"]
                and data["epoch"]==device["epoch"] and data["capabilities"]==["get_device_info"], "Remote device data")
        ids = {k:data[k] for k in ("deviceId","epoch","requestId","call_id","messageId","revision")}
        both = {}
        for source, file, expected, pid in (("server",self.log,["call.dispatch","call.result"],self.results["serverPid"]),
                                             ("agent",log,["agent.receive","agent.result"],agent.pid)):
            both[source] = [e for e in events(file,**ids) if e["event"] in expected]
            require([e["event"] for e in both[source]]==expected and all(e["pid"]==pid for e in both[source]), "Route correlation")
        data["hostnameSha256"] = sha(data.pop("hostname"))
        observed["hostnameSha256"] = sha(observed.pop("hostname"))
        self.check("real agent information", returned=data, independent=observed, events=both)

    def ownership(self):
        listing = self.rpc("fixture-control","list_devices")
        scoped = listing["devices"]
        require([d["deviceId"] for d in scoped]==[self.fixture_id], "Unauthorized device listed")
        denied = self.rpc("fixture-control","get_device_info",self.device_id,"device_not_found")
        missing = self.rpc("fixture-control","get_device_info",str(uuid.uuid4()),"device_not_found")
        for result in (denied, missing):
            require(not events(self.log, event="call.dispatch", requestId=result["requestId"]), "Unauthorized dispatch")
        self.check("scope without owner", visible=scoped, listRequestId=listing["requestId"],
                   hidden=denied, nonexistent=missing, dispatches=0)
        token, _, _ = self.separate_grant("owner-without-scope","/mcp","files:read")
        self.sensitive.append(token)
        claims = self.introspect(token)
        owner, = self.rows("SELECT owner FROM devices WHERE device_id=?", (self.fixture_id,))[0]
        require(claims["sub"]==owner and claims["iss"]==self.issuer and "devices:read" not in claims["scope"].split(),
                "Negative fixture must own the target")
        self.check("owner without scope binding", deviceId=self.fixture_id, scope=claims["scope"],
                   subjectHash=sha(claims["iss"]+"\0"+owner)[:16])
        self.denied_rpc("owner without scope", token, "list_devices", 403)
        self.denied_rpc("owner without scope", token, "get_device_info", 403, self.fixture_id)

    @contextmanager
    def agent_process(self, log):
        args = ["python3", "-m", "meadeo_mcp", "--home", str(self.root/"agent"), "agent", "run"]
        record = {"at": utc(), "argv": args}
        self.results["commands"].append(record)
        with running(args, ROOT, log) as proc:
            record["pid"] = proc.pid
            yield proc
        record["exit"] = proc.returncode

    def live(self, through):
        log = self.root/"agent-first.log"
        count = self.count()
        with self.agent_process(log) as agent:
            registry = json.loads(self.cli("client","rpc","--url",self.base,"--method","tools/list"))["result"]["tools"]
            names = [tool["name"] for tool in registry]
            require(names == ["server_info", "list_devices", "get_device_info", "get_tool_result", "list_remote_tool_calls"], "Formal tool registry")
            self.check("formal tools/list", names=names)
            first = self.wait_state("online")
            deadline = time.monotonic()+5
            while len(events(self.log, event="device.heartbeat", deviceId=self.device_id)) < 2:
                require(time.monotonic()<deadline, "Heartbeat deadline")
                time.sleep(0.1)
            self.check("authenticated outbound and heartbeats", producer="real agent", agentPid=agent.pid,
                       server=events(self.log,deviceId=self.device_id), agent=events(log,event="agent.connected"))
            refused = self.cli("agent","agent","run", ok=False)
            require("locked" in refused, "Duplicate real agent")
            self.check("duplicate real agent", refusal=refused)
            self.boundaries()
            if through >= 3:
                self.online_info(agent,first,log)
                self.ownership()
        require(agent.returncode == 0, "Agent shutdown")
        self.check("real agent stopped", pid=agent.pid, exit=agent.returncode)
        if through == 4:
            self.wait_state("offline")
            disconnected = events(self.log,event="device.disconnected",deviceId=self.device_id,epoch=first["epoch"])
            require(len(disconnected) == 1, "Server disconnect audit")
            failure = self.rpc("client","get_device_info",self.device_id,"device_offline")
            require(not events(self.log,event="call.dispatch",requestId=failure["requestId"]), "Offline dispatch")
            self.check("offline real-time read", error=failure, dispatches=0, rpcExit=1, serverEvent=disconnected[0])
            log = self.root/"agent-restarted.log"
            with self.agent_process(log) as again:
                device = self.wait_state("online", first["epoch"])
                require(again.pid != agent.pid and self.count() == count, "Reconnect identity")
                self.online_info(again, device, log)
                self.check("identity preserved", deviceId=self.device_id, firstPid=agent.pid, secondPid=again.pid,
                           firstEpoch=first["epoch"], secondEpoch=device["epoch"], devicesBefore=count, devicesAfter=self.count(),
                           serverConnected=events(self.log,event="device.connected",deviceId=self.device_id,epoch=device["epoch"]),
                           agentConnected=events(log,event="agent.connected"))
                self.protocol_faults()
            require(again.returncode == 0, "Restarted agent exit")
            self.check("restarted agent stopped", pid=again.pid, exit=again.returncode)

    def protocol_faults(self):
        """Control only the secondary device's protocol peer. Positive calls used the real agent."""
        from websockets.exceptions import ConnectionClosed
        cred = self.device_credential(self.fixture_role)
        device = self.fixture_id
        self.check("negative protocol fixture", deviceId=device, fixturePid=os.getpid(),
                   serverPid=self.results["serverPid"], peer="coordinator WebSocket client")

        def welcome(ws):
            frame = json.loads(ws.recv(timeout=3))
            require(frame["deviceId"]==device and frame["type"]=="connected", "Fixture handshake")
            return frame["epoch"]

        def request(ws):
            frame = json.loads(ws.recv(timeout=3))
            require(frame["type"]=="get_device_info" and frame["deviceId"]==device, "Fixture dispatch")
            return frame

        def result_frame(frame):
            return {**frame, "type":"result", "info":{"hostname":"negative-fixture","os":"fixture",
                       "architecture":"fixture","agentVersion":"fixture","capabilities":["get_device_info"]}}

        def finish(label, frame, proc, code):
            rid = frame["requestId"]
            reply = json.loads(proc.stdout)["result"]
            response = reply["structuredContent"]
            require(response["requestId"] == rid and response.get("result") is None, label+" RPC binding")
            if proc.returncode == 0:
                require(not reply["isError"] and response["call_id"] == frame["call_id"]
                        and response["state"] in ("dispatching", "dispatched", "acknowledged")
                        and response["revision"] == frame["revision"], label+" bounded handle")
            else:
                denied = "device_not_found" if label == "revocation after dispatch" else code
                require(proc.returncode == 1 and reply["isError"] and response["code"] == denied,
                        label+" RPC error")
            stored = self.rows("SELECT state,error,result FROM call_details WHERE call_id=?", (frame["call_id"],))
            require(stored == [("reconciling", code, None)], label+" unconfirmed durable record")
            seen = events(self.log, requestId=rid)
            dispatched = [e for e in seen if e["event"]=="call.dispatch"]
            success = [e for e in seen if e["event"]=="call.result"]
            released = [e for e in seen if e["event"]=="call.released"]
            require(len(dispatched)==1 and not success and len(released)==1 and released[0]["pending"]==0,
                    label+" counts")
            self.check(label, producer="negative protocol fixture", response=response, rpcExit=proc.returncode,
                       durableState=stored[0][0], durableError=stored[0][1],
                       dispatches=len(dispatched), acceptedResults=len(success), serverEvents=seen)

        def pending(pool):
            return pool.submit(self.command, "fixture-control", *self.rpc_args("get_device_info", device))

        with ThreadPoolExecutor(1) as pool:
            with self.socket(cred) as ws:
                welcome(ws)
                later = pending(pool)
                frame = request(ws)
                failure = later.result(timeout=7)
                deadline = time.monotonic() + 6
                while not events(self.log, event="call.released", requestId=frame["requestId"]):
                    require(time.monotonic() < deadline, "Device deadline did not release exchange")
                    time.sleep(0.03)
                ws.send(json.dumps(result_frame(frame)))
                ws.send(json.dumps({k:v for k,v in {**frame,"type":"heartbeat"}.items()
                                    if k in ("deviceId","epoch","schemaVersion","type")}))
                require(json.loads(ws.recv(timeout=2))["type"]=="heartbeat_ack", "Fixture heartbeat barrier")
                finish("call timeout and late result", frame, failure, "device_timeout")
                require(len(events(self.log,event="call.discarded",requestId=frame["requestId"]))==1, "Late reply accepted")
                later = pending(pool)
                frame = request(ws)
                ws.close()
                finish("in-flight disconnect", frame, later.result(timeout=5), "device_disconnected")

            with self.socket(cred) as old:
                first = welcome(old)
                later = pending(pool)
                frame = request(old)
                with self.socket(cred) as new:
                    epoch = welcome(new)
                    require(epoch>first, "Replacement must allocate epoch")
                    finish("in-flight replacement", frame, later.result(timeout=5), "device_disconnected")
                    require(self.listed("fixture-control")[0]["epoch"]==epoch, "Old close affected replacement")
                    new.send(json.dumps({**frame, "type":"ack"}))
                    try:
                        new.recv(timeout=3)
                    except ConnectionClosed as exc:
                        require(exc.rcvd is not None and exc.rcvd.code==1008, "Old epoch close code")
                        self.check("previous epoch sent on replacement", oldEpoch=first, newEpoch=epoch,
                                   deviceId=device, closeCode=exc.rcvd.code)
                    else:
                        raise RuntimeError("Old epoch accepted")

            with self.socket(cred) as ws:
                epoch = welcome(ws)
                started = time.monotonic()
                try:
                    ws.recv(timeout=9)
                except ConnectionClosed as exc:
                    reason = events(self.log,event="device.disconnected",deviceId=device,epoch=epoch)
                    require(reason and reason[-1]["reason"]=="timeout", "Heartbeat expiry")
                    self.check("heartbeat expiry", duration=time.monotonic()-started, event=reason[-1],
                               closeCode=exc.rcvd.code)
                else:
                    raise RuntimeError("Missing heartbeat accepted")
                require(self.listed("fixture-control")[0]["status"]=="offline", "Heartbeat expiry visibility")

            with self.socket(cred) as ws:
                epoch = welcome(ws)
                # Abort this RPC client while the fixture holds its dispatched request.
                argv = ["python3","-m","meadeo_mcp","--home",str(self.root/"fixture-control"),
                        *self.rpc_args("get_device_info",device)]
                with running(argv, ROOT, self.root/"cancelled-client.log") as client:
                    frame = request(ws)
                    client.terminate()
                    client.wait(timeout=3)
                rid = frame["requestId"]
                deadline = time.monotonic()+6
                while not events(self.log,event="call.released", requestId=rid):
                    require(time.monotonic()<deadline, "Device exchange exceeded its own deadline")
                    time.sleep(0.03)
                released = events(self.log,event="call.released",requestId=rid)
                durable = self.rows("SELECT state,error FROM call_details WHERE call_id=?", (frame["call_id"],))
                require(released[0]["pending"]==0 and durable == [("reconciling", "device_timeout")],
                        "Device deadline after MCP disconnect")
                self.check("MCP transport cancellation", requestId=rid, epoch=epoch, deviceId=device, argv=argv,
                           rpcPid=client.pid, exit=client.returncode, serverEvents=events(self.log,requestId=rid))
                later = pending(pool)
                frame = request(ws)
                ws.send(json.dumps({**frame,"type":"ack"}))
                revoked = json.loads(self.cli("admin","ctl","--url",self.base,"devices","revoke-device","--id",device))
                require(revoked=={"deviceId":device,"revoked":True}, "Device revocation")
                try:
                    ws.send(json.dumps(result_frame(frame)))
                    ws.recv(timeout=3)
                except ConnectionClosed as exc:
                    require(exc.rcvd is not None and exc.rcvd.code==1008, "Revoked channel still open")
                    self.check("post-revocation result refused on existing channel", deviceId=device, epoch=epoch,
                               requestId=frame["requestId"], call_id=frame["call_id"], messageId=frame["messageId"],
                               closeCode=exc.rcvd.code, observedException=type(exc).__name__)
                else:
                    raise RuntimeError("Revoked socket returned a message")
                finish("revocation after dispatch", frame, later.result(timeout=5), "device_disconnected")
                require(events(self.log,event="call.invalidated",reason="revoked",requestId=frame["requestId"]),
                        "Missing revoked pending decision")
        self.rejected_socket("revoked device credential reconnect", cred, 401)
        failure = self.rpc("fixture-control","get_device_info",device,"device_not_found")
        count = len(events(self.log,event="call.dispatch",requestId=failure["requestId"]))
        require(count==0 and self.listed("fixture-control")==[], "Revoked device remained accessible")
        self.check("post-revocation direct access", error=failure, dispatches=count)

    def execute(self, through):
        self.provision()
        policy = self.fixture_policy()
        with self.stack("formal M4 with isolated negative-test subject", policy):
            self.pairing()
            if through >= 2:
                self.live(through)
        self.results["finishedAt"] = utc()

    def scan(self, oauth_roles=("client", "admin", "fixture-control"), device_roles=None, policy=None):
        for role in oauth_roles:
            data = self.credentials(role)
            self.sensitive.extend([data["accessToken"], data["refreshToken"], data["binding"]["subject"]])
        for role in device_roles if device_roles is not None else ("agent", self.fixture_role):
            self.sensitive.append(self.device_credential(role)["token"])
        self.sensitive.extend([x["password"] for x in self.accounts.values()])
        self.sensitive.append(self.basic["secret"])
        for user in json.loads((policy or self.op/"test-policy.json").read_bytes())["accounts"]:
            self.sensitive.extend([user["salt"], user["hash"]])
        with closing(sqlite3.connect((self.op/"issuer.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            for name, raw in db.execute("SELECT name,value FROM secrets"):
                obj = json.loads(raw)
                self.sensitive.extend(obj if name == "cookies" else [obj[k] for k in ("d","p","q","dp","dq","qi")])
            self.sensitive.extend(r[0] for r in db.execute("SELECT id FROM objects WHERE model IN "
                "('AccessToken','RefreshToken','AuthorizationCode','Session','Grant')"))
        logs = [*self.root.glob("*.log"), self.op/"issuer.log"]
        public = json.dumps(self.results) + "\n" + "\n".join(p.read_text() for p in logs)
        require(all(s not in public for s in self.sensitive), "Secret in evidence or process log")
        self.results["redaction"] = {"valuesChecked": len(set(self.sensitive)), "logsChecked": len(logs), "matches": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=int, choices=(1,2,3,4), default=4)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8",
            "Local execution account binding")
    os.umask(0o077)
    destination = Path(tempfile.mkdtemp(prefix="m4-evidence-", dir=ROOT/"runtime"))
    print(destination, flush=True)
    with tempfile.TemporaryDirectory(prefix="private-", dir=destination) as folder:
        run = Acceptance(Path(folder))
        run.execute(args.through)
        run.scan()
        output = destination / "checks.json"
        save(output, run.results)
        if args.report:
            with args.report.open("xb") as target:
                target.write(output.read_bytes())
        print("checks", len(run.results["checks"]), "commands", len(run.results["commands"]),
              "sha256", hashlib.sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
