"""Real legacy provisioning, fresh consent and a controlled crash before the first dispatch."""
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import time
from unittest.mock import patch
from urllib.parse import urlsplit

from accept_m3 import ROOT, ready, require, running, save
from accept_m4 import events
from meadeo_mcp.oauth import discovery, document, endpoint
from meadeo_mcp.oauth_client import browser_code, signed_subject


def owner_subject(run):
    meta = discovery(run.issuer)
    with patch.dict(os.environ, run.login_env("client", "pairing-owner")):
        form, nonce = browser_code(meta, run.base + "/mcp", "meadeo-rpc", "openid offline_access devices:read")
    response = document(endpoint(meta, "token_endpoint"), form=form)
    return signed_subject(meta, response["id_token"], "meadeo-rpc", nonce)


def online(run, paired):
    for _ in range(30):
        devices = run.rpc_call("client", "list_devices", {})["devices"]
        if len(devices) == 1 and devices[0]["deviceId"] == paired and devices[0]["status"] == "online":
            return devices[0]
        time.sleep(0.1)
    raise RuntimeError("Paired device failed to reconnect")


def agent(run, source):
    return running([sys.executable, "-m", "meadeo_mcp", "--home", str(run.root / "agent"), "agent", "run"],
                   source, run.agent_log)


def policy_command(run, source, upgrade=False, locked=False):
    args = [sys.executable, str(source / "deploy/m3-issuer/provision.py"), "--server-home", str(run.server),
            "--issuer-home", str(run.op)]
    passwords = None
    if upgrade:
        args.append("--upgrade-calls-read")
    else:
        passwords = "".join(run.accounts[r]["password"] + "\n" for r in ("client", "admin"))
    result = subprocess.run(args, input=passwords, text=True, start_new_session=True, capture_output=True, timeout=10)
    rec = {"operation": "upgrade-calls-read" if upgrade else "legacy provision", "exit": result.returncode}
    run.results["commands"].append(rec)
    require(result.returncode == int(locked), "Provisioning exit status")
    if locked:
        require("locked by another operation" in result.stderr, "Expected offline lock")
        rec["reason"] = "role_locked"
    elif upgrade:
        rec.update(json.loads(result.stdout))
    return rec


def disk_identity(path):
    st = path.stat()
    return [st.st_ino, st.st_size, st.st_mtime_ns]


def legacy_upgrade(run, label, commit):
    source = run.root / label
    source.mkdir()
    archive = subprocess.check_output(["git", "archive", commit, "meadeo_mcp", "deploy/m3-issuer"], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(source, filter="data")
    legacy_issuer = source / "deploy/m3-issuer"
    (legacy_issuer / "node_modules").symlink_to(run.deps / "node_modules", target_is_directory=True)
    summary = run.results["upgrade"] = {"legacyCommit": commit, "archiveSha256": hashlib.sha256(archive).hexdigest()}
    save(run.server / "server.json", {"schemaVersion": 1, "port": urlsplit(run.base).port, "issuer": run.issuer})
    run.accounts["client"]["username"] = "member"
    policy_command(run, source)
    summary["oldMigration"] = run.command("server", "server", "migrate", cwd=source)
    with running(["node", "issuer.mjs", str(run.formal)], legacy_issuer, run.op / "issuer.log") as issuer:
        ready(issuer, run.issuer + "/.well-known/openid-configuration")
        with running([sys.executable, "-m", "meadeo_mcp", "--home", str(run.server), "server", "serve"],
                     source, run.log) as old:
            summary["oldService"] = ready(old, run.base + "/readyz")
            for role in ("client", "admin"):
                run.authorize(role, calls=False)
            run.owner = owner_subject(run)
            old_subjects = {r: run.results["principals"][r]["subjectHash"] for r in ("client", "admin")}
            paired = run.pair(source)
            with agent(run, source):
                summary["oldDevice"] = online(run, paired)
                summary["oldSync"] = run.rpc_call("client", "get_device_info", {"deviceId": paired})
                require(summary["oldSync"]["os"] == "Darwin", "Legacy sync")
        summary["oldServerExit"] = old.returncode
        summary["migration"] = run.command("server", "server", "migrate")
        require(summary["migration"]["instanceId"] == summary["oldService"]["instanceId"], "Instance changed")
        with run.service_process(), agent(run, ROOT):
            run.device = paired
            summary["migratedDevice"] = online(run, paired)
            args = {"deviceId": paired, "async": True}
            accepted = run.rpc_call("client", "get_device_info", args)
            run.cid = accepted["call_id"]
            summary["acceptedBeforePolicyUpgrade"] = accepted
            require(accepted["state"] == "queued", "Expected durable acceptance")
            result = run.rpc_call("client", "get_tool_result", {"call_id": run.cid}, failure=True)
            require(result["code"] == "authorization_changed", "Missing old read scope")
            summary["deniedBefore"] = result
            run.command("client", "auth", "login", "--url", run.base, "--calls-read",
                        env=run.login_env("client", "before-upgrade"), ok=False)
            deadline = time.monotonic() + 8
            while not events(run.log, event="call.result", call_id=run.cid):
                require(time.monotonic() < deadline, "Migrated device result deadline")
                time.sleep(0.05)
        policy_command(run, ROOT, upgrade=True, locked=True)
    db = run.op / "issuer.sqlite3"
    pre = disk_identity(db)
    first = policy_command(run, ROOT, upgrade=True)
    require(len(first["policyChanges"]) == 2, "Both legacy bindings require upgrade")
    ident = disk_identity(run.formal)
    repeat = policy_command(run, ROOT, upgrade=True)
    require(repeat["policyChanges"] == [] and disk_identity(run.formal) == ident and pre == disk_identity(db),
            "Offline upgrade changed issuer DB or repeated publication")
    summary.update(issuerDatabaseBefore=pre, issuerDatabaseAfter=disk_identity(db), configAfter=ident,
                   configAfterRepeat=disk_identity(run.formal))
    with running(["node", "issuer.mjs", str(run.formal)], run.deps, run.op / "issuer.log") as issuer:
        ready(issuer, run.issuer + "/.well-known/openid-configuration")
        with run.service_process(), agent(run, ROOT):
            summary["upgradedDevice"] = online(run, paired)
            summary["oldGrantAfter"] = run.rpc_call("client", "get_tool_result", {"call_id": run.cid}, failure=True)
            require(summary["oldGrantAfter"]["code"] == "authorization_changed", "Old grant expanded")
            for role in ("client", "admin"):
                run.authorize(role, only=True)
                require(run.results["principals"][role]["subjectHash"] == old_subjects[role], "Subject changed")
            row = run.rpc_call("client", "get_tool_result", {"call_id": run.cid})
            require(row["state"] == "succeeded" and row["deviceId"] == paired and row["result"]["os"] == "Darwin"
                    and run.rpc_call("client", "list_remote_tool_calls", {})["calls"] == [row]
                    and run.show(run.cid) == row, "Reconsent reader agreement")
            run.correlations(row)
            summary["confirmed"] = row
            token = run.wire_grant("admin", only=True)
            path = "/api/v1/calls/" + run.cid
            require(run.get(token, path) == row and run.get(token, "/api/v1/calls")["calls"] == [row], "REST after upgrade")
            history = run.get(token, path + "/events")["events"]
            conn, stream = run.stream(token, path + "/events?limit=5")
            with closing(conn), stream:
                observed = [json.loads(run.next_frame(stream)["data"]) for _ in history]
            require(len(history) == 5 and observed == history, "SSE after upgrade")
            summary.update(events=observed, subjectHashes=old_subjects)
            run.get(run.wire_grant("client", only=True), path, 401)


def crash_before_dispatch(run):
    # Only this disposable subprocess suspends the worker. Acceptance, networking and recovery use real code.
    worker = """import asyncio
from meadeo_mcp.server.channels import Channels
from meadeo_mcp.cli import main
async def suspended(self, grant, ref, rid, cid, revision, require_time, file_task=None):
    assert file_task is None
    await asyncio.Event().wait()
Channels.run_call = suspended
raise SystemExit(main())
"""
    run.provision()
    with running(["node", "issuer.mjs", str(run.formal)], run.deps, run.op / "issuer.log") as issuer:
        ready(issuer, run.issuer + "/.well-known/openid-configuration")
        from contextlib import ExitStack
        with ExitStack() as lifecycle:
            with running([sys.executable, "-c", worker, "--home", str(run.server), "server", "serve"], ROOT, run.log) as p:
                version = ready(p, run.base + "/readyz")
                run.authorize("client")
                run.authorize("admin")
                paired = run.pair()
                a = lifecycle.enter_context(agent(run, ROOT))
                device = run.registered_device(paired)
                accepted = run.rpc_call("client", "get_device_info", {"deviceId": paired, "async": True})
                cid = accepted["call_id"]
                path = "/api/v1/calls/" + cid + "/events"
                token = run.wire_grant("admin", only=True)
                before = run.get(token, path)["events"]
                require(run.show(cid) == accepted and accepted["state"] == "queued" and len(before) == 1,
                        "Not in committed pre-dispatch window")
                p.kill()
                p.wait(5)
            summary = run.results["controlledPreDispatch"] = {"accepted": accepted, "eventsBefore": before,
                "originalServer": {"pid": p.pid, "exit": p.returncode, "instance": version["instanceId"]},
                "agentPid": a.pid, "originalEpoch": device["epoch"], "restarts": []}
            with closing(sqlite3.connect((run.server / "server.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
                stopped = db.execute("SELECT state,message_id,epoch,wire_revision FROM call_details WHERE call_id=?", (cid,)).fetchone()
                require(stopped == ("queued", None, None, None), "Stopped durable binding")
                summary["stoppedStore"] = list(stopped)
            for _ in range(2):
                with run.service_process():
                    device = online(run, paired)
                    row = run.show(cid)
                    history = run.get(token, path)["events"]
                    require([(e["seq"], e["revision"], e["type"]) for e in history] == [(1, 1, "queued"), (2, 1, "failed")]
                            and row["state"] == "failed" and row["error"] == "restart_before_first_dispatch"
                            and row["result"] is None and row["messageId"] is None and row["epoch"] is None
                            and history[-1]["detail"] == {"error": row["error"]}
                            and run.rpc_call("client", "get_tool_result", {"call_id": cid}) == row, "Recovery record")
                    counts = {kind: len(events(log, event=kind, call_id=cid)) for kind, log in (
                        ("call.dispatch", run.log), ("agent.receive", run.agent_log), ("agent.result", run.agent_log))}
                    require(not any(counts.values()) and a.poll() is None, "Recovery contacted agent")
                    summary["restarts"].append({"row": row, "events": history, "epoch": device["epoch"], "counts": counts})
            first, second = summary["restarts"]
            require(first["row"] == second["row"] and first["events"] == second["events"], "Replayed recovery")
