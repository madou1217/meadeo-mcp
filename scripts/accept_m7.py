"""Verify M7 with isolated OAuth identities and two real foreground Mac agents."""
import argparse
import io
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from accept_m4 import Acceptance, ROOT, events, identifier, require, running, save, sha, utc


class WorkspaceRun(Acceptance):
    def __init__(self, root):
        super().__init__(root)
        self.results.update(requirement="req_bf640542916aebea", revision=3)
        for name in ("scripts/accept_m7.py", "scripts/m7_authorization_checks.py", "tests/test_m7.py"):
            self.results["sourceSha256"][name] = hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
        self.legacy_refusal = None
        self.devices = {}
        self.subjects = {}
        self.fixture = root / "dedicated-root"
        self.fixture.mkdir()
        self.alias = root / "registered-root"
        self.alias.symlink_to(self.fixture, target_is_directory=True)
        self.check("fixture preparation", directory=str(self.fixture), registrationPath=str(self.alias))

    def policy(self):
        sys.path.insert(0, str(ROOT / "deploy/m3-issuer"))
        from provision import account
        cfg = json.loads(self.formal.read_bytes())
        for role, client in (("admin", "meadeo-ctl"), ("client", "meadeo-rpc")):
            self.accounts[role+"-b"] = creds = {"username": role+"-b", "password": secrets.token_urlsafe(32)}
            cfg["accounts"].append(account(**creds, clients=[client]))
        path = self.op / "m7-policy.json"
        save(path, cfg)
        return path

    def login_env(self, role, name):
        return super().login_env(name, name)

    def pair_devices(self):
        for suffix in ("", "-b"):
            for role in ("admin", "client"):
                name = role + suffix
                status = self.login(role, name)
                creds = self.credentials(name)
                self.subjects[name] = creds["binding"]["subject"]
                claims = self.introspect(creds["accessToken"])
                require(claims["active"] and claims["sub"] == self.subjects[name]
                        and claims["iss"] == self.issuer and claims["aud"] == status["resource"],
                        "Formal identity binding")
                self.check("credential eligibility", role=name, issuer=self.issuer, resource=claims["aud"],
                           scope=claims["scope"], subjectHash=status["subjectHash"])
            handoff = self.handoff / ("grant"+suffix)
            issued = json.loads(self.cli("admin"+suffix, "ctl", "--url", self.base, "devices", "create-pairing",
                                "--name", "paired-mac", "--output", str(handoff),
                                env={"MEADEO_PAIRING_OWNER_SUBJECT": self.subjects["client"+suffix]}))
            self.sensitive.append(json.loads(handoff.read_bytes())["token"])
            paired = json.loads(self.cli("agent"+suffix, *self.pair_args(handoff)))
            device = paired["deviceId"]
            status = json.loads(self.cli("agent"+suffix, "agent", "status"))
            associated = events(self.log, event="device.paired", grantId=issued["grantId"], deviceId=device)
            require(identifier(device) and status["deviceId"] == device and len(associated) == 1, "M4 pairing")
            self.devices[suffix] = device
            self.check("real pairing", grantId=issued["grantId"], agentStatus=status, serverEvent=associated[0])
        require(len(set(self.subjects.values())) == 4 and len(set(self.devices.values())) == 2, "Distinct identities")

    @contextmanager
    def agent(self, suffix, source=ROOT):
        argv = ["python3", "-m", "meadeo_mcp", "--home", str(self.root/("agent"+suffix)), "agent", "run"]
        with running(argv, source, self.root/("agent"+suffix+".log")) as proc:
            yield proc
        self.check("agent lifecycle", argv=argv, cwd=str(source), pid=proc.pid, exit=proc.returncode)
        require(proc.returncode == 0, "Agent shutdown")

    def state(self, suffix, status, after=0):
        import time
        for _ in range(25):
            rows = self.listed("client"+suffix)
            require(len(rows) == 1 and rows[0]["deviceId"] == self.devices[suffix], "Device visibility")
            if rows[0]["status"] == status and rows[0]["epoch"] >= after:
                self.check("observed device list", role="client"+suffix, response=rows)
                return rows[0]
            time.sleep(0.1)
        raise RuntimeError("Device state transition deadline")

    def ctl(self, suffix, *args, failure=None):
        proc = self.command("admin"+suffix, "ctl", "--url", self.base, "workspaces", *args)
        if failure:
            require(proc.returncode == 1 and failure in proc.stderr, "Expected management refusal: "+str(args[:1]))
            self.check("management refusal", error=proc.stderr.strip(), role="admin"+suffix)
            if "HTTP 409" in proc.stderr:
                return json.loads(proc.stderr[proc.stderr.index("{"):])
            return None
        require(proc.returncode == 0, "Management failure "+proc.stderr[:170])
        result = json.loads(proc.stdout)
        self.check("management response", operation=args[0], role="admin"+suffix, response=result)
        return result

    def add(self, suffix="", path=None, failure=None):
        return self.ctl(suffix, "add", "--device", self.devices[suffix], "--path", str(path or self.alias),
                        "--label", "acceptance", "--permissions", "read,write,exec", failure=failure)

    def history(self, wid):
        rows = self.rows("SELECT seq,revision,status,at,reason,request_id,label,permissions,canonical_root,confirmation "
                         "FROM workspace_events WHERE workspace_id=? ORDER BY seq", (wid,))
        return [dict(seq=seq, revision=rev, status=status, at=at, reason=reason, requestId=rid, label=label,
                     permissions=perms, canonicalRoot=root, reply=json.loads(reply) if reply else None)
                for seq, rev, status, at, reason, rid, label, perms, root, reply in rows]

    def confirmed(self, suffix, row, perms):
        wid = row["workspaceId"]
        require(identifier(wid) and row["status"] == "active" and row["canonicalRoot"] == str(self.fixture.resolve())
                and row["deviceId"] == self.devices[suffix] and row["issuer"] == self.issuer
                and row["owner"] == row["subject"] == self.subjects["client"+suffix]
                and row["approvedBy"] == self.subjects["admin"+suffix] and row["permissions"] == perms,
                "Active workspace binding")
        history = self.history(wid)
        pending, active = history[-2:]
        require([pending["status"], active["status"]] == ["pending", "active"] and pending["at"] <= active["at"]
                and pending["requestId"] == active["requestId"], "Workspace approval order")
        reply = active["reply"]
        ids = {k: reply[k] for k in ("deviceId", "epoch", "call_id", "messageId", "revision", "requestId")}
        observed = events(self.root/("agent"+suffix+".log"), event="agent.workspace", **ids)
        accepted = events(self.log, event="workspace.result", **ids)
        confirm = reply["confirmation"]
        require(confirm["registration"] == {k: row[k] for k in ("workspaceId","owner","subject","requestedPath","permissions")}
                and confirm["canonicalRoot"] == row["canonicalRoot"] and ids["deviceId"] == row["deviceId"]
                and ids["revision"] == row["revision"] and ids["requestId"] == active["requestId"]
                and len(observed) == len(accepted) == 1 and observed[0]["canonicalRoot"] == row["canonicalRoot"]
                and accepted[0]["workspaceId"] == observed[0]["workspaceId"] == wid, "Agent/server correlation")
        self.check("registered on paired agent", workspace=row, history=history, server=accepted, agent=observed)

    def management_checks(self):
        a = self.add()
        b = self.add("-b")
        self.confirmed("", a, ["read","write","exec"])
        self.confirmed("-b", b, ["read","write","exec"])
        self.old = a["workspaceId"]
        require(self.old != b["workspaceId"], "Duplicate labels require separate IDs")
        for suffix, row in (("", a), ("-b", b)):
            listing = self.ctl(suffix, "list", "--device", self.devices[suffix])
            expected = [row]
            if not suffix and self.legacy_refusal:
                expected.append(self.legacy_refusal)
            require(listing["workspaces"] == sorted(expected, key=lambda r: r["workspaceId"]), "Per-device listing")
            require(self.ctl(suffix, "get", "--id", row["workspaceId"]) == row, "Read by ID")
        before = len(self.rows("SELECT workspace_id FROM workspaces"))
        self.ctl("-b", "list", "--device", self.devices[""], failure="HTTP 404")
        self.ctl("-b", "get", "--id", self.old, failure="HTTP 404")
        self.ctl("-b", "add", "--device", self.devices[""], "--label", "acceptance", "--path", str(self.alias),
                 "--permissions", "read", failure="HTTP 404")
        require(before == len(self.rows("SELECT workspace_id FROM workspaces")), "Denied registration inserted a record")
        unknown = str(uuid.uuid4())
        require(not self.rows("SELECT 1 FROM devices WHERE device_id=?", (unknown,)), "Unknown device fixture")
        for target, status in ((unknown, 404), (a["label"], 400)):
            deliveries = self.delivery_counts()
            self.ctl("", "add", "--device", target, "--label", a["label"], "--path", str(self.alias),
                     "--permissions", "read", failure=f"HTTP {status}")
            after = self.delivery_counts()
            require(before == len(self.rows("SELECT workspace_id FROM workspaces")) and deliveries == after,
                    "Unknown target or label routed a registration")
            self.check("explicit management device required", target=target, http=status, before=deliveries, after=after)
        refused = self.cli("admin-b", "ctl", "--url", self.base, "devices", "revoke-device",
                           "--id", self.devices[""], ok=False)
        require("HTTP 404" in refused and self.ctl("", "get", "--id", self.old) == a, "Other manager device revoke")
        renamed = self.ctl("", "update", "--id", self.old, "--label", "renamed")
        require(renamed["label"] == "renamed" and renamed["revision"] == a["revision"]+1, "Label update")
        updated = self.ctl("", "update", "--id", self.old, "--permissions", "read")
        self.confirmed("", updated, ["read"])
        not_directory = self.root/"fixture-file"
        not_directory.touch()
        refused_file = self.add(path=not_directory, failure="not_directory")
        self.rejected(refused_file, "not_directory", True)
        missing = self.add(path=self.root/"missing", failure="root_missing")
        self.rejected(missing, "root_missing", True)

    def rejected(self, refusal, reason, dispatched):
        wid = refusal["workspaceId"]
        row = self.ctl("", "get", "--id", wid)
        history = self.history(wid)
        denied = history[-1]
        require(row["status"] == "rejected" and row["canonicalRoot"] is None and
                [r["status"] for r in history] == ["pending","rejected"] and denied["reason"] == reason,
                "Rejected registration state")
        sent = events(self.log, event="call.dispatch", requestId=denied["requestId"])
        received = events(self.root/"agent.log", event="agent.workspace", requestId=denied["requestId"])
        require(len(sent) == len(received) == int(dispatched) and
                (not received or (received[0]["reason"] == reason and received[0]["workspaceId"] == wid)),
                "Rejected registration delivery")
        self.check("rejected registration", history=history, server=sent, agent=received, workspaceId=wid)
        return row

    def legacy_check(self):
        source = self.root/"accepted-m4"
        with self.agent("", source) as proc:
            device = self.devices[""]
            state = self.state("", "online")
            log = self.root/"agent.log"
            binding = {"deviceId": device, "epoch": state["epoch"]}
            def read_info():
                reply = self.rpc("client", "get_device_info", device)
                ids = {k: reply[k] for k in ("requestId", "call_id", "messageId", "deviceId", "epoch", "revision")}
                sent = events(self.log, event="call.dispatch", **ids)
                received = events(log, event="agent.receive", pid=proc.pid, **ids)
                require(all(reply[k] == v for k, v in binding.items()) and reply["os"] == "Darwin"
                        and len(sent) == len(received) == 1, "Legacy MCP reply binding")
                return {"ids": ids, "os": reply["os"], "returnedVersion": reply["agentVersion"],
                        "server": sent, "agent": received}
            first = read_info()
            def counts():
                return [len(events(self.log, event="call.dispatch", deviceId=device)),
                        len(events(log, event="agent.receive", pid=proc.pid))]
            before = counts()
            reason = "workspace_confirmation_unsupported"
            self.legacy_refusal = self.rejected(self.add(failure=reason), reason, False)
            after = counts()
            until = time.monotonic() + 4
            rejected_at = time.time()
            while not any(r["at"] >= rejected_at for r in events(self.log, event="device.heartbeat", **binding)):
                require(time.monotonic() < until, "Legacy heartbeat after refusal")
                time.sleep(.05)
            second = read_info()
            connected = events(self.log, event="device.connected", deviceId=device)
            heartbeats = events(self.log, event="device.heartbeat", **binding)
            require(before == after and self.state("", "online") == state and proc.poll() is None
                    and len(connected) == 1 and connected[0]["confirmsWorkspaces"] is False
                    and len(events(log, event="agent.connected", pid=proc.pid)) == 1
                    and not events(self.log, event="device.disconnected", **binding), "Legacy peer continuity")
            self.check("fixed M4 agent capability refusal on live connection", before=before, after=after,
                       first=first, second=second, connected=connected, heartbeat=heartbeats,
                       rejectedWorkspace=self.legacy_refusal, pid=proc.pid, source=str(source),
                       sourceSha256=hashlib.sha256((source/"meadeo_mcp/agent.py").read_bytes()).hexdigest())

    def delivery_counts(self):
        return {"server": len(events(self.log, event="call.dispatch")),
                **{"agent"+s: len(events(self.root/("agent"+s+".log"), event="agent.receive")) for s in ("","-b")}}

    def routing_checks(self):
        for suffix, other in (("", "-b"), ("-b", "")):
            device = self.devices[suffix]
            data = self.rpc("client"+suffix, "get_device_info", device)
            ids = {k: data[k] for k in ("deviceId","epoch","revision","messageId","requestId","call_id")}
            sent = events(self.log, event="call.dispatch", **ids)
            accepted = events(self.log, event="call.result", **ids)
            received = events(self.root/("agent"+suffix+".log"), event="agent.receive", **ids)
            result = events(self.root/("agent"+suffix+".log"), event="agent.result", **ids)
            require(data["deviceId"] == device and data["os"] == "Darwin" and data["capabilities"] == ["get_device_info"]
                    and all(len(seq) == 1 for seq in (sent, accepted, received, result))
                    and not events(self.root/("agent"+other+".log"), requestId=data["requestId"]),
                    "Device-level result and peer correlation")
            data["hostnameSha256"] = sha(data.pop("hostname"))
            self.check("device-level MCP success", role="client"+suffix, returned=data,
                       server=sent+accepted, agent=received+result)
            for description, target in (("known, owned by other subject", self.devices[other]),
                                        ("unknown UUID", str(uuid.uuid4()))):
                before = self.delivery_counts()
                if description == "unknown UUID":
                    require(not self.rows("SELECT 1 FROM devices WHERE device_id=?", (target,)), "Unknown target exists")
                denied = self.rpc("client"+suffix, "get_device_info", target, "device_not_found")
                after = self.delivery_counts()
                refusal = events(self.log, event="tool.refused", requestId=denied["requestId"])
                require(before == after and len(refusal) == 1, "Unauthorized or unknown device dispatched")
                self.check(description, role="client"+suffix, target=target, response=denied, server=refusal,
                           before=before, after=after)
        for arguments in ({}, {"deviceId": 42}, {"deviceId": self.devices[""], "workspaceId": self.old}):
            before = self.delivery_counts()
            proc = self.command("client", "rpc", "--url", self.base, "--method", "tools/call", "--params-json",
                                json.dumps({"name":"get_device_info","arguments":arguments}))
            after = self.delivery_counts()
            require(proc.returncode == 1 and "RPC error -32602" in proc.stderr and before == after, "Schema refusal")
            self.check("device tool schema error", arguments=arguments, error=proc.stderr.strip(),
                       before=before, after=after)

    def revocation_checks(self):
        before = self.ctl("", "get", "--id", self.old)
        require(before["status"] == "active" and before["permissions"] == ["read"], "Pre-revocation grant")
        self.ctl("-b", "revoke", "--id", self.old, failure="HTTP 404")
        require(self.ctl("", "get", "--id", self.old) == before, "Other manager changed grant")
        revoked = self.ctl("", "revoke", "--id", self.old)
        retained = ("workspaceId", "deviceId", "canonicalRoot", "owner", "subject", "approvedBy", "permissions")
        require(revoked["status"] == "revoked" and all(before[k] == revoked[k] for k in retained)
                and revoked["updatedAt"] >= before["updatedAt"], "Revoked workspace binding")
        denied = self.ctl("", "update", "--id", self.old, "--permissions", "read,write", failure="workspace_not_active")
        require(denied["workspaceId"] == self.old and denied["status"] == "revoked", "Old ID mutation")
        regranted = self.add()
        self.confirmed("", regranted, ["read","write","exec"])
        self.new = regranted["workspaceId"]
        require(self.new != self.old and all(regranted[k] == revoked[k] for k in retained[1:-1])
                and self.ctl("", "get", "--id", self.old) == revoked, "Fresh identity on regrant")
        self.saved = {self.old: revoked, self.new: regranted}
        history = self.history(self.old)
        require(history[-1]["reason"] == "management_revoked" and history[-1]["at"] == revoked["updatedAt"],
                "Retained revocation history")
        self.check("revocation and regrant of dedicated root", before=before, revoked=revoked,
                   new=regranted, history=history)

    def verify_reopened(self):
        for wid, original in self.saved.items():
            current = self.ctl("", "get", "--id", wid)
            require(current == original, "Workspace changed on restart")
        rows = self.ctl("", "list", "--device", self.devices[""])["workspaces"]
        states = {row["workspaceId"]: row["status"] for row in rows}
        require(states[self.old] == "revoked" and states[self.new] == "active", "Reopened authorization state")
        self.check("reopened resource state", serverPid=self.results["serverPid"], states=states,
                   oldId=self.old, newId=self.new)

    def serve(self):
        return running([sys.executable, "-m", "meadeo_mcp", "--home", str(self.server), "server", "serve"],
                       self.source, self.log)

    def migration_state(self):
        hashes = {}
        for table in ("instance", "config", "devices", "device_channels", "pairings"):
            rows = self.rows("SELECT * FROM "+table+" ORDER BY rowid")
            hashes[table] = sha(repr(rows))
        return {"schema": self.rows("PRAGMA user_version")[0][0],
                "instanceId": self.rows("SELECT instance_id FROM instance")[0][0],
                "pairedDevices": [r[0] for r in self.rows("SELECT device_id FROM device_channels ORDER BY device_id")],
                "tableContentHashes": hashes, "integrity": self.rows("PRAGMA integrity_check")[0][0]}

    def migrate_paired_devices(self):
        base = "d565044c666eec9ad170755fba4cfd5ef65c3ac9"
        old = self.root/"accepted-m4"
        old.mkdir()
        archive = subprocess.check_output(["git", "archive", base, "meadeo_mcp", "pyproject.toml"], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(old, filter="data")
        candidate = self.results["build"]
        self.source = old
        self.results["build"] = json.loads(subprocess.check_output([sys.executable, "-c",
            "import json; from meadeo_mcp.server.config import build_info; print(json.dumps(build_info()))"], cwd=old))
        self.provision()
        policy = self.policy()
        with self.stack("accepted M4 device pairing", policy):
            self.pair_devices()
            for suffix in ("", "-b"):
                require(self.listed("client"+suffix)[0]["deviceId"] == self.devices[suffix], "Original M4 device list")
        previous = self.results["build"]
        before = self.migration_state()
        self.source, self.results["build"] = ROOT, candidate
        responses = [json.loads(self.cli("server", "server", "migrate")) for _ in range(2)]
        after = self.migration_state()
        require(before["schema"] == 2 and before["integrity"] == "ok" and len(before["pairedDevices"]) == 2
                and after == {**before, "schema":9} and not self.rows("SELECT 1 FROM search_routes") and not self.rows("SELECT 1 FROM workspaces")
                and not self.rows("SELECT 1 FROM workspace_drains") and not self.rows("SELECT 1 FROM workspace_updates")
                and [r["migration"] for r in responses] == ["upgraded", "verified"], "Paired M4 upgrade")
        self.check("accepted M4 to candidate with real paired devices", baseline=base, priorBuild=previous,
                   before=before, after=after, migrations=responses)
        return policy

    def execute_m7(self, through, upgrade=False):
        if upgrade:
            policy = self.migrate_paired_devices()
        else:
            self.provision()
            policy = self.policy()
        with self.stack("M7 real resource management", policy):
            if not upgrade:
                self.pair_devices()
            with self.agent("-b"):
                if upgrade:
                    self.legacy_check()
                with self.agent(""):
                    epoch = self.state("", "online")["epoch"]
                    self.state("-b", "online")
                    self.management_checks()
                    if through >= 3:
                        self.routing_checks()
                self.state("", "offline")
                self.rejected(self.add(failure="device_offline"), "device_offline", False)
                with self.agent(""):
                    self.state("", "online", epoch+1)
                    if through >= 4:
                        self.revocation_checks()
        if through >= 4:
            with self.stack("reopen with original identities", policy):
                self.verify_reopened()
            from m7_authorization_checks import boundary_cases
            boundary_cases(self, policy)
        # Publish issuer-qualified digests in lieu of private OAuth subjects.
        raw = json.dumps(self.results)
        for value in self.subjects.values():
            raw = raw.replace(value, "sha256:"+sha(self.issuer+"\0"+value))
        self.results = json.loads(raw)
        self.scan(tuple(self.subjects), ("agent","agent-b"), policy)
        self.results["finishedAt"] = utc()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=int, choices=(2,3,4), default=4)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--upgrade-paired", action="store_true", help="First pair using the accepted M4 revision")
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8",
            "Local execution account binding")
    os.umask(0o077)
    dest = Path(tempfile.mkdtemp(prefix="m7-evidence-", dir=ROOT/"runtime"))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory(dir=dest) as private:
        run = WorkspaceRun(Path(private))
        try:
            run.execute_m7(args.through, args.upgrade_paired)
            for name, digest in run.results["sourceSha256"].items():
                require(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest, "Source changed: " + name)
        except BaseException as exc:
            # Only export known public fields from partial logs. The private homes
            # (including incomplete OAuth logins) still go away on every exit.
            fields = {"at", "pid", "event", "requestId", "call_id", "deviceId", "epoch", "messageId",
                      "revision", "workspaceId", "operation", "status", "reason", "pending"}
            logs = {}
            for path in [run.log, run.root/"agent.log", run.root/"agent-b.log", run.op/"issuer.log"]:
                if path.exists():
                    records = []
                    for line in path.read_text(errors="replace").splitlines():
                        try:
                            row = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(row, dict) and "event" in row:
                            records.append({k: v for k, v in row.items() if k in fields})
                    logs[str(path.relative_to(run.root))] = {
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "events": records}
            import traceback
            trace = traceback.extract_tb(exc.__traceback__)
            save(dest/"failure.json", {"revision": 3, "through": args.through, "upgrade": args.upgrade_paired,
                 "at": utc(), "exception": type(exc).__name__, "frames": [
                     {"file": Path(f.filename).name, "line": f.lineno, "function": f.name} for f in trace],
                 "checksReached": [r["check"] for r in run.results["checks"]],
                 "commands": run.results["commands"], "logs": logs})
            raise
        output = dest/"checks.json"
        save(output, run.results)
        if args.report:
            with args.report.open("xb") as target:
                target.write(output.read_bytes())
        print("checks", len(run.results["checks"]), "commands", len(run.results["commands"]),
              "sha256", hashlib.sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
