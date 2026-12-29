"""Real management retries with a paused paired Mac agent and a disposable server."""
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

from accept_m3 import ROOT, ready, require, running, utc
from accept_m4 import events
from accept_m5 import FileRun
from meadeo_mcp.oauth import fetch


def call_management(run, case, method, path, body=None):
    headers = {"Authorization": "Bearer " + run.admin_token, "Content-Type": "application/json"}
    start = time.monotonic()
    status, response, raw = fetch(run.base + path, method=method, headers=headers,
                                  body=json.dumps(body).encode() if body is not None else None, timeout=25)
    reply = json.loads(raw)
    case["management"].append({"method": method, "path": path, "body": body, "requestId": response["X-Request-Id"],
                               "status": status, "reply": reply, "seconds": round(time.monotonic()-start, 3)})
    return status, reply


def snapshot(db, device):
    return [dict(row) for row in db.execute("""SELECT workspace_id,generation,epoch,message_id,proof
        FROM workspace_drains WHERE device_id=? ORDER BY workspace_id,generation,epoch""", (device,))]


def observe(run, names):
    return {"files": [run.observe(name) for name in names],
            "staging": sorted(p.name for p in run.fixture.glob(".meadeo-*"))}


def start_agent(run, stack):
    return stack.enter_context(running([sys.executable, "-m", "meadeo_mcp", "--home", str(run.root/"agent"),
                                        "agent", "run"], ROOT, run.agent_log))


def check_change(run, stack, agent, db, kind, service):
    case = {"management": [], "workspaces": [], "calls": [], "dispatches": []}
    run.results.setdefault("cleanupCases", {})[kind] = case
    names = [kind + "-first", kind + "-second"] if kind == "device" else [kind]
    for name in names:
        row = run.workspaces("add", "--device", run.device, "--path", str(run.fixture),
                             "--label", name, "--permissions", "read,write")
        wid = row["workspaceId"]
        run.binding = {"deviceId": run.device, "workspaceId": wid}
        receipt = run.call("write_file", path=name, mode="rewrite", content="before")
        case["workspaces"].append({"id": wid, "oldEpoch": receipt["epoch"], "sha256": receipt["afterSha256"]})
    first_wid = case["workspaces"][0]["id"]
    path = "/api/v1/workspaces/" + first_wid
    method, body = ("PATCH", {"permissions": ["read"]}) if kind == "downgrade" else ("DELETE", None)
    if kind == "device":
        method, path, body = "POST", "/api/v1/devices/revoke", {"deviceId": run.device}
    os.kill(agent.pid, signal.SIGSTOP)
    try:
        for name, ws in zip(names, case["workspaces"]):
            accepted = run.call("write_file", workspaceId=ws["id"], path=name, mode="rewrite",
                                expected_sha256=ws["sha256"], content="old grant", **{"async": True})
            case["calls"].append(accepted)
            deadline = time.monotonic()+4
            while not (dispatch := events(run.log, event="call.dispatch", call_id=accepted["call_id"])):
                require(time.monotonic()<deadline, "Missing ordinary file dispatch")
                time.sleep(.01)
            case["dispatches"].append(dispatch[0])
        for i in range(2):
            status, reply = call_management(run, case, method, path, body)
            require((status, reply.get("error")) == (503, "workspace_invalidation_unconfirmed"),
                    "Old writers have not drained")
            waits = [r for r in snapshot(db, run.device) if r["proof"] is None]
            if i == 0:
                case["pending"] = waits
            require(waits == case["pending"] and {r["workspace_id"] for r in waits} ==
                    {w["id"] for w in case["workspaces"]}, "Incorrect or duplicate pending operation")
        if kind == "downgrade":
            row = run.workspaces("get", "--id", first_wid)
            require(row["status"] == "pending" and row["permissions"] == ["read"], "Downgrade intent")
            case["committedIntent"] = row
            status, _ = call_management(run, case, "PATCH", path, {"permissions": ["read", "write"]})
            require(status == 409, "Conflicting concurrent proposal")
            service.kill()
            service.wait(5)
            run.results["servers"][-1]["controlledCrash"] = True
            service = stack.enter_context(run.service_process())
            status, reply = call_management(run, case, method, path, body)
            require(status == 503 and reply["error"] == "workspace_invalidation_unconfirmed", "Offline restart barrier")
            require([r for r in snapshot(db, run.device) if r["proof"] is None] == case["pending"], "Lost pending epoch")
        denial = "device_not_found" if kind == "device" else "workspace_forbidden"
        run.refused("write_file", denial, workspaceId=first_wid, path=names[0], mode="append", content="new")
        if kind == "downgrade":
            agent.kill()
            agent.wait(5)
            case["interruptedAgent"] = {"pid": agent.pid, "exit": agent.returncode}
            status, _ = call_management(run, case, method, path, body)
            require(status == 503, "Stopping a process is not a cleanup receipt")
    finally:
        if agent.poll() is None:
            os.kill(agent.pid, signal.SIGCONT)
    if kind == "downgrade":
        agent = start_agent(run, stack)
        run.online(run.device)
        proof = events(run.agent_log, pid=agent.pid, event="agent.drain_delivered")
        require(any(r["epoch"] == case["workspaces"][0]["oldEpoch"] and r["managedRecovery"] for r in proof),
                "Original locked home did not confirm the interrupted execution")
        case["managedRecovery"] = proof

    until = time.monotonic()+25
    while True:
        status, reply = call_management(run, case, method, path, body)
        if status == 200:
            break
        require(status == 503 and time.monotonic()<until, "Cleanup retry failed")
        time.sleep(.15)
    require((reply.get("revoked") is True if kind == "device" else
             reply["status"] == ("active" if kind == "downgrade" else "revoked")), "Final management status")
    case["atConfirmation"] = observe(run, names)
    records = [r for r in snapshot(db, run.device) if r["message_id"] in {w["message_id"] for w in case["pending"]}]
    require(len(records) == len(names) and all(r["proof"] in ("workspace", "session") for r in records), "Missing bound proof")
    case["confirmed"] = records
    status, repeated = call_management(run, case, method, path, body)
    require(status == 200 and repeated == reply, "Management retry changed the result")
    for name, ws in zip(names,case["workspaces"]):
        run.refused("write_file", denial, workspaceId=ws["id"], path=name, mode="append", content="after")
    case["after"] = observe(run, names)
    require(case["after"] == case["atConfirmation"] and not case["after"]["staging"], "Changes after cleanup confirmation")
    if kind == "downgrade":
        read = run.call("read_file", workspaceId=first_wid, path=names[0])
        require(read["epoch"] > case["workspaces"][0]["oldEpoch"] and read["sha256"] == case["after"]["files"][0]["sha256"],
                "Recovery read on fresh connection")
        case["reconnectedRead"] = read
    return service, agent


def execute(run):
    run.provision()
    p = subprocess.run([sys.executable, "deploy/m3-issuer/provision.py", "--server-home", str(run.server),
                        "--issuer-home", str(run.op), "--upgrade-files"], capture_output=True, text=True, check=True)
    run.results["policyUpgrades"].append({"exit": p.returncode, "changes": json.loads(p.stdout)["policyChanges"]})
    with ExitStack() as stack:
        issuer = stack.enter_context(running(["node", "issuer.mjs", str(run.formal)], run.deps, run.op/"issuer.log"))
        ready(issuer, run.issuer+"/.well-known/openid-configuration")
        service = stack.enter_context(run.service_process())
        run.authorize("admin")
        run.admin_token = run.credentials("admin")["accessToken"]
        run.command("client", "auth", "login", "--url", run.base, "--calls-read", "--files-read", "--files-write",
                    env=run.login_env("client", "client"))
        run.device = run.pair()
        old = run.root/"r6-source"
        old.mkdir()
        baseline = "139f199a439375fc3c8fd421fa700e53aeb61a1a"
        archive = subprocess.check_output(["git", "archive", baseline, "meadeo_mcp"])
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            files.extractall(old, filter="data")
        with running([sys.executable, "-m", "meadeo_mcp", "--home", str(run.root/"agent"), "agent", "run"],
                     old, run.agent_log) as legacy:
            run.online(run.device)
            reg = run.workspaces("add", "--device", run.device, "--path", str(run.fixture),
                                 "--label", "legacy capability", "--permissions", "read,write")
            run.binding = {"deviceId": run.device, "workspaceId": reg["workspaceId"]}
            listing = run.call("list_directory", path=".")
            run.refused("write_file", "file_write_cleanup_unsupported", path="legacy", mode="rewrite", content="test")
        run.results["legacyCapability"] = {"commit": baseline, "pid": legacy.pid, "exit": legacy.returncode,
                                           "listCall": listing["call_id"], "workspaceId": reg["workspaceId"]}
        agent = start_agent(run, stack)
        run.online(run.device)
        with closing(sqlite3.connect((run.server/"server.sqlite3").as_uri()+"?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            for kind in ("direct", "downgrade", "device"):
                service, agent = check_change(run, stack, agent, db, kind, service)
    run.results.update(agent={"pid":agent.pid, "exit":agent.returncode}, issuer={"pid":issuer.pid,"exit":issuer.returncode},
                       finished=utc())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.getenv("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8", "Platform/account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT/"runtime", prefix="m5-cleanup-") as root, gzip.open(
            args.report.with_suffix(".rpc.jsonl.gz"), "xt") as raw:
        run = FileRun(Path(root), raw)
        try:
            execute(run)
        finally:
            for key, path in (("agentAudit",run.agent_log),("serverAudit",run.log)):
                if path.exists():
                    run.results[key] = [e for e in events(path) if e.get("event") in
                        ("agent.session_drained","agent.drain_delivered","agent.workspace_forgotten","agent.result",
                         "device.connected","device.disconnected","call.dispatch","call.discarded","call.result")]
            with args.report.open("x") as out:
                json.dump(run.results,out,indent=2)
