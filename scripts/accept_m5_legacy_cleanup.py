"""Upgrade live V7 call records in disposable paired Mac workspaces."""
import argparse
from contextlib import closing, ExitStack
import gzip
import io
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

from accept_m3 import ROOT, ready, require, running, save
from accept_m4 import events
from accept_m5 import FileRun, sha
from accept_m5_cleanup import call_management, snapshot
from meadeo_mcp.rpc import envelope, exchange

V7 = "139f199a439375fc3c8fd421fa700e53aeb61a1a"


def recover(run, admin, ok, reason=None, *, with_log=True, scan_control=None):
    args = [sys.executable, "-m", "meadeo_mcp", "--home", str(run.server), "server", "recover-legacy-cleanup",
            "--workspace-id", run.binding["workspaceId"], "--admin-home", str(run.root/admin),
            "--original-agent-home", str(run.root/"agent")]
    if with_log:
        args += ["--original-agent-log", str(run.agent_log)]
    if scan_control:
        args[1:3] = [str(Path(__file__).resolve()), "--scan-control", scan_control, run.base]
    cmd = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=20)
    item = {"command": args, "exit": cmd.returncode}
    if cmd.stdout:
        item["result"] = json.loads(cmd.stdout)
    lines = cmd.stderr.splitlines()
    item["progress"] = [json.loads(line) for line in lines if line.startswith("{")]
    if cmd.returncode and lines:
        item["error"] = lines[-1][:256]
    run.results.setdefault("recovery", []).append(item)
    require(cmd.returncode == (0 if ok else 1) and (not reason or reason in item.get("error", "")),
            "Recovery CLI: " + str(item.get("error", cmd.returncode)))
    return item.get("result")


def controlled_scan(control, base, argv):
    """Pause a real, completed inspection before final authorization. Never substitute its result."""
    from unittest.mock import patch
    from meadeo_mcp import agent_drain
    from meadeo_mcp.cli import main
    admin = argv[argv.index("--admin-home") + 1]
    command = [sys.executable, "-m", "meadeo_mcp", "--home", admin, "auth"]
    inspect = agent_drain.verify_legacy_staging

    def scan(*args):
        result = inspect(*args)
        status = json.loads(subprocess.check_output([*command, "status", "--admin", "--url", base]))
        if control == "revoke":
            subprocess.run([*command, "revoke", "--admin", "--url", base], stdout=subprocess.DEVNULL, check=True)
        else:
            time.sleep(max(0, status["expiresAt"] - time.time() + 0.2))
        print(json.dumps({"control": control, "scan": result, "oldExpiresAt": status["expiresAt"],
                          "subjectHash": status["subjectHash"], "at": time.time()}), file=sys.stderr, flush=True)
        return result

    with patch.object(agent_drain, "verify_legacy_staging", scan):
        return main(argv)


def populate(run, count):
    """Create each ordinary file through its own authenticated MCP call to the V7 agent."""
    token = run.credentials("client")["accessToken"]
    case = run.results["population"] = {"requested": count, "confirmed": 0}
    for n in range(count):
        name = f"ordinary-{n:04}"
        args = {**run.binding, "path": name, "content": "", "mode": "rewrite"}
        message, headers = envelope("tools/call", {"name": "write_file", "arguments": args})
        reply = exchange(run.base, token, message, headers, 10)
        obj = reply["result"]["structuredContent"]
        run.raw.write(json.dumps({"request": message, "reply": reply}) + "\n")
        require(reply["id"] == message["id"] and obj["state"] == "succeeded" and obj["path"] == name and
                obj["afterBytes"] == 0 and obj["afterSha256"] == sha(b"") and obj["beforeBytes"] is None and
                obj["deviceId"] == run.device and obj["workspaceId"] == run.binding["workspaceId"] and
                obj["requestId"] and obj["call_id"], "V7 ordinary file receipt")
        case["confirmed"] += 1
        if n % 512 == 511:
            print(f"MCP files confirmed: {n + 1}", flush=True)
    case["observedFiles"] = sum(1 for p in run.fixture.glob("ordinary-*") if p.is_file())
    require(case["observedFiles"] == count, "Independent population check")


def execute(run, kind, entries=0, renewal=False):
    case = run.results
    case.update(case=kind, management=[], sourceV7=V7)
    source = run.root/"v7"
    source.mkdir()
    archive = subprocess.check_output(["git", "archive", V7, "meadeo_mcp"])
    case["v7ArchiveSha256"] = sha(archive)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(source, filter="data")
    run.provision(source=source)
    require(case["migration"]["schemaVersion"] == 7, "V7 schema")
    provision = [sys.executable, "deploy/m3-issuer/provision.py", "--server-home", str(run.server),
                 "--issuer-home", str(run.op), "--upgrade-files"]
    p = subprocess.run(provision, cwd=ROOT, capture_output=True, text=True, check=True)
    case["policyUpgrades"].append({"command": provision, "exit": p.returncode, "changes": json.loads(p.stdout)["policyChanges"]})
    service_cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(run.server), "server", "serve"]
    agent_cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(run.root/"agent"), "agent", "run"]
    if renewal:
        cfg = json.loads(run.formal.read_bytes())
        client = next(c for c in cfg["clients"] if c["id"] == "meadeo-ctl")
        short = "meadeo-ctl-fixture"
        cfg["clients"].append({"id": short, "resources": [{**r, "ttl": 4} for r in client["resources"]]})
        next(a for a in cfg["accounts"] if a["username"] == "admin")["clients"].append(short)
        save(run.formal, cfg)
    with ExitStack() as stack:
        issuer = stack.enter_context(running(["node", "issuer.mjs", str(run.formal)], run.deps, run.op/"issuer.log"))
        ready(issuer, run.issuer+"/.well-known/openid-configuration")
        old_server = stack.enter_context(running(service_cmd, source, run.log))
        case["oldVersion"] = ready(old_server, run.base+"/readyz")
        run.authorize("admin")
        run.authorize("other-admin")
        run.admin_token = run.credentials("admin")["accessToken"]
        run.command("client", "auth", "login", "--url", run.base, "--files-read", "--files-write", "--calls-read",
                    env=run.login_env("client", "client"))
        run.device = run.pair(source)
        agent = stack.enter_context(running(agent_cmd, source, run.agent_log))
        run.online(run.device)
        ws = run.workspaces("add", "--device", run.device, "--path", str(run.fixture), "--label", kind,
                            "--permissions", "read,write")
        wid = ws["workspaceId"]
        run.binding = {"deviceId": run.device, "workspaceId": wid}
        if entries:
            populate(run, entries)
            # Renew ordinary product grants after the population, before the
            # stopped-service proof checks. They remain bound to the same actors.
            for role in ("admin", "other-admin"):
                run.authorize(role)
            run.admin_token = run.credentials("admin")["accessToken"]
        method, path, body = "DELETE", "/api/v1/workspaces/"+wid, None
        if kind == "downgrade":
            method, body = "PATCH", {"permissions": ["read"]}
        if kind == "device":
            method, path, body = "POST", "/api/v1/devices/revoke", {"deviceId": run.device}
        original = run.call("write_file", path="receipt.txt", content="before", mode="rewrite")
        before = run.observe("receipt.txt")
        case["before"] = before
        if kind == "device":
            second = run.workspaces("add", "--device", run.device, "--path", str(run.fixture), "--label", "cascade-2",
                                    "--permissions", "read,write")["workspaceId"]
            secondary = run.call("write_file", workspaceId=second, path="second.txt", mode="rewrite", content="second")
            case["secondBefore"] = run.observe("second.txt")
        marker = ".meadeo-" + "a"*32
        if kind=="staging":
            run.call("write_file", path=marker, content="ordinary fixture", mode="rewrite")
        os.kill(agent.pid, signal.SIGSTOP)
        try:
            accepted = run.call("write_file", path="receipt.txt", mode="append", content="queued",
                                expected_sha256=original["afterSha256"], **{"async": True})
            limit = time.monotonic()+4
            while not (sent := events(run.log, event="call.dispatch", call_id=accepted["call_id"])):
                require(time.monotonic()<limit, "Expected V7 dispatch")
                time.sleep(.01)
            case["v7Dispatch"] = sent[0]
            if kind == "device":
                another = run.call("write_file", workspaceId=second, path="second.txt", mode="append", content="queued",
                                   expected_sha256=secondary["afterSha256"], **{"async": True})
                limit = time.monotonic()+4
                while not (sent := events(run.log, event="call.dispatch", call_id=another["call_id"])):
                    require(time.monotonic()<limit, "Expected second V7 dispatch")
                    time.sleep(.01)
                case["secondDispatch"] = sent[0]
            old_server.kill()
            old_server.wait(5)
            case["oldServiceExit"] = old_server.returncode
            with running(service_cmd, source, run.log) as reopened:
                ready(reopened, run.base+"/readyz")
                if kind == "downgrade":
                    agent.kill()
                    agent.wait(5)
                    with running(agent_cmd, source, run.agent_log) as next_agent:
                        run.online(run.device)
                        status, _ = call_management(run, case, method, path, body)
                        case["v7ReconnectedPid"] = next_agent.pid
                else:
                    status, _ = call_management(run, case, method, path, body)
                require(status == (503 if kind in ("direct","staging") else 200), "Legacy management outcome")
            upgrades = [run.command("server", "server", "migrate") for _ in range(2)]
            require([r["migration"] for r in upgrades] == ["upgraded","verified"] and
                    all(r["instanceId"] == ws["instanceId"] and r["schemaVersion"] == 9 for r in upgrades), "V7 upgrade")
            case["upgrades"] = upgrades
            db = stack.enter_context(closing(sqlite3.connect((run.server/"server.sqlite3").as_uri()+"?mode=ro", uri=True)))
            db.row_factory = sqlite3.Row
            pending = snapshot(db, run.device)
            require({p["workspace_id"] for p in pending} == ({wid, second} if kind=="device" else {wid}) and
                    all(p["proof"] is None and p["epoch"]==original["epoch"] and p["generation"]==1 for p in pending),
                    "Migrated legacy obligations")
            case["migrated"] = pending
            with run.service_process():
                for _ in range(2):
                    status, res = call_management(run, case, method, path, body)
                    require((status,res.get("error")) == (503,"workspace_invalidation_unconfirmed"), "Retry without proof")
                require(snapshot(db, run.device)==pending, "Unconfirmed retry changed obligation")
            if agent.poll() is None:
                recover(run, "admin", False, "locked")
                require(snapshot(db, run.device)==pending, "Live original agent must block cleanup")
                agent.kill()
                agent.wait(5)
            case["originalAgent"] = {"pid":agent.pid,"exit":agent.returncode}
        finally:
            if agent.poll() is None:
                os.kill(agent.pid, signal.SIGCONT)
        recover(run, "other-admin", False, "404")
        require(snapshot(db, run.device)==pending, "Unrelated administrator changed obligation")
        recover(run, "admin", False, "exit unconfirmed", with_log=False)
        require(snapshot(db, run.device)==pending, "Missing process evidence changed obligation")
        if kind == "staging":
            recover(run, "admin", False, "Unreconciled staging name")
            require(snapshot(db, run.device)==pending and run.observe(marker)["sha256"]==sha(b"ordinary fixture"),
                    "Ambiguous staging was removed or certified")
            return
        if renewal:
            for control in ("revoke", "expire"):
                role = "short-admin-" + control
                with run.service_process():
                    auth = run.command(role, "auth", "login", "--admin", "--url", run.base, "--client-id", short,
                                       env=run.login_env("admin", role))
                require(auth["subjectHash"] == run.results["principals"]["admin"]["subjectHash"], "Subject changed")
                result = recover(run, role, control == "expire", scan_control=control)
                if control == "revoke":
                    require(snapshot(db, run.device) == pending, "Revoked scan retired a wait")
                else:
                    status = run.command(role, "auth", "status", "--admin", "--url", run.base)
                    require(status["expiresAt"] > auth["expiresAt"] and status["subjectHash"] == auth["subjectHash"],
                            "Expected renewed original administrator")
                    case["renewal"] = {"original": auth, "renewed": status}
        else:
            result = recover(run, "admin", True)
        if entries:
            require(result["inspection"]["entriesChecked"] >= entries and
                    any(p.get("entriesChecked", 0) >= 4096 for p in run.results["recovery"][-1]["progress"]), "Large inspection progress")
        first, = (p for p in pending if p["workspace_id"]==wid)
        bound = [{"epoch": first["epoch"], "generation": first["generation"], "messageId": first["message_id"]}]
        require(result["confirmedLegacyWrites"]==bound and recover(run, "admin", True)["confirmedLegacyWrites"]==[],
                "Expected idempotent, exact legacy confirmation")
        if kind == "device":
            partial = snapshot(db, run.device)
            require(partial == [{**p, "proof":"workspace" if p["workspace_id"]==wid else None} for p in pending],
                    "First confirmation crossed a workspace")
            with run.service_process():
                status, res = call_management(run, case, method, path, body)
                require((status,res.get("error"))==(503,"workspace_invalidation_unconfirmed"), "Partial device cascade")
            run.binding["workspaceId"] = second
            result2 = recover(run, "admin", True)
            require([k["messageId"] for k in result2["confirmedLegacyWrites"]]==
                    [p["message_id"] for p in pending if p["workspace_id"]==second], "Second bound obligation")
            run.binding["workspaceId"] = wid
            case["secondAfter"] = run.observe("second.txt")
            require(case["secondAfter"]==case["secondBefore"], "Second workspace changed")
        case["confirmed"] = snapshot(db, run.device)
        require(case["confirmed"] == [{**p,"proof":"workspace"} for p in pending], "Only original wait should change")
        with run.service_process():
            for _ in range(2):
                status, res = call_management(run, case, method, path, body)
                require(status == 200 and (res.get("revoked") is True if kind=="device" else
                        res["status"]==("active" if kind=="downgrade" else "revoked")), "Final management retry")
            with ExitStack() as final:
                if kind!="device":
                    new = final.enter_context(running(agent_cmd, ROOT, run.agent_log))
                    run.online(run.device)
                    case["upgradedAgentPid"] = new.pid
                run.refused("write_file", "device_not_found" if kind=="device" else "workspace_forbidden",
                            path="receipt.txt", mode="append", content="new")
                if kind=="downgrade":
                    read = run.call("read_file", path="receipt.txt")
                    require(read["sha256"] == before["sha256"] and read["epoch"]>original["epoch"], "Read on current grant")
            case["after"] = run.observe("receipt.txt")
            case["staging"] = sorted(p.name for p in run.fixture.glob(".meadeo-*"))
            require(case["after"]==before and not case["staging"], "Post-confirmation file state")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--scan-control"]:
        raise SystemExit(controlled_scan(sys.argv[2], sys.argv[3], sys.argv[4:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("direct","device","downgrade","staging"))
    parser.add_argument("--renewal", action="store_true")
    parser.add_argument("--entries", type=int, choices=(0, 4097), default=0)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    require(sys.platform=="darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF")=="acct_a02b6010ad8185f9b2d8", "Platform/account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT/"runtime", prefix="m5-v7-") as root, gzip.open(
            args.report.with_suffix(".rpc.jsonl.gz"), "xt") as raw:
        run = FileRun(Path(root), raw)
        try:
            execute(run, args.case, args.entries, args.renewal)
        finally:
            run.results["agentAudit"] = events(run.agent_log) if run.agent_log.exists() else []
            with args.report.open("x") as out:
                json.dump(run.results, out, indent=2)
