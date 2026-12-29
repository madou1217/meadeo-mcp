"""Exercise publication failures inside a paired agent, with ordinary MCP calls and M8 lookups."""
import argparse
from contextlib import contextmanager, ExitStack, closing
import errno
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import sqlite3
from unittest.mock import patch

from accept_m3 import ROOT, ready, require, running
from accept_m4 import events
from accept_m5 import FileRun, sha
from meadeo_mcp import agent_drain
from meadeo_mcp.agent_protocol import audit


def instrumented_agent(home, fault):
    from meadeo_mcp.cli import main
    original = agent_drain.SessionJournal.staging
    triggered = False

    @contextmanager
    def staging(journal, root_path, root, path, parent, temp, *, call_id):
        nonlocal triggered

        def interrupt():
            nonlocal triggered
            triggered = True
            audit("fixture.io_fault", point=fault, call_id=call_id, path=path)
            raise OSError(errno.EIO, "controlled I/O failure")

        replace, fsync, save = os.replace, os.fsync, journal.save

        def replace_once(src, dst, **kwargs):
            if not triggered and src == temp and dst == path:
                interrupt()
            return replace(src, dst, **kwargs)

        def sync_once(fd):
            if not triggered and os.path.samestat(os.fstat(fd), os.fstat(parent)):
                interrupt()
            return fsync(fd)

        def save_once():
            if not triggered and journal.record["stage"] is None:
                interrupt()
            return save()

        if path != fault:
            guard = original(journal, root_path, root, path, parent, temp, call_id=call_id)
        else:
            injection = {"before-rename": patch.object(os, "replace", replace_once),
                         "directory-sync": patch.object(os, "fsync", sync_once),
                         "journal-save": patch.object(journal, "save", save_once)}[fault]
            with injection, original(journal, root_path, root, path, parent, temp, call_id=call_id):
                yield
            return
        with guard:
            yield

    with patch.object(agent_drain.SessionJournal, "staging", staging):
        return main(["--home", str(home), "agent", "run"])


def receipt_fixture_agent(home):
    from meadeo_mcp import file_tools
    from meadeo_mcp.cli import main
    from meadeo_mcp.server.state import read_json
    from meadeo_mcp.agent_protocol import FILE_FRAME_LIMIT, RECEIPT_PATH
    deliver, stat, sync, rename, post = agent_drain.deliver_result, os.stat, os.fsync, file_tools.rename_exclusive, agent_drain.document
    marked = set()
    moved_parent = None

    def metadata(name, *args, **kwargs):
        result = stat(name, *args, **kwargs)
        if name in ("mkdir-fault", "late-mkdir") and kwargs.get("dir_fd") is not None and name not in marked:
            marked.add(name)
            audit("fixture.metadata_fault", path=name)
            raise OSError(errno.EIO, "controlled post-mkdir metadata error")
        return result

    def move(src, name, dst, new):
        nonlocal moved_parent
        rename(src, name, dst, new)
        if new == "moved-fault":
            moved_parent = dst

    def fsync(fd):
        nonlocal moved_parent
        if fd == moved_parent:
            moved_parent = None
            audit("fixture.move_sync_fault", path="moved-fault")
            raise OSError(errno.EIO, "controlled post-move sync error")
        sync(fd)

    def hold(private, cred, name):
        body = read_json(private, name, strict=True, limit=6 * FILE_FRAME_LIMIT)["body"]
        path = body["result"].get("path", "")
        if path.startswith("late-"):
            audit("fixture.receipt_wait", call_id=body["call_id"], path=path)
            deadline = time.monotonic() + 40
            while not (home.parent / ("release-" + path)).is_file():
                require(time.monotonic() < deadline, "Receipt fixture timed out")
                time.sleep(.02)
        deliver(private, cred, name)

    def duplicate(url, **kwargs):
        first = post(url, **kwargs)
        if url.endswith(RECEIPT_PATH) and json.loads(kwargs["body"])["result"].get("path") == "late-once":
            require(post(url, **kwargs) == first, "Repeated saved receipt changed response")
        return first

    with patch.object(os, "stat", metadata), patch.object(file_tools, "rename_exclusive", move), patch.object(
            os, "fsync", fsync), patch.object(agent_drain, "deliver_result", hold), patch.object(agent_drain, "document", duplicate):
        return main(["--home", str(home), "agent", "run"])


def wait_for(fn):
    deadline = time.monotonic() + 10
    while not (value := fn()):
        require(time.monotonic() < deadline, "Timed out awaiting " + fn.__name__)
        time.sleep(.04)
    return value


def interrupted_agent(home, point):
    from meadeo_mcp.cli import main
    from meadeo_mcp.server.state import publish
    save, rename, send, link = agent_drain.save_result, agent_drain.rename_exclusive, agent_drain.send_result, os.link

    def save_once(private, name, entry):
        def stop():
            audit("fixture.receipt_exit", call_id=entry["body"]["call_id"], point=point)
            os._exit(73)

        def publish_name(*args):
            if point == "prepared":
                stop()
            rename(*args)
            stop()

        def old_link(*args, **kwargs):
            link(*args, **kwargs)
            stop()

        if point == "legacy-link":
            with patch.object(os, "link", old_link):
                publish(private, name, entry, strict=True)
        elif point in ("prepared", "published"):
            with patch.object(agent_drain, "rename_exclusive", publish_name):
                save(private, name, entry)
        else:
            save(private, name, entry)

    def acknowledged(origin, ticket, body):
        send(origin, ticket, body)
        if point == "accepted":
            audit("fixture.receipt_exit", call_id=body["call_id"], point=point)
            os._exit(73)

    with patch.object(agent_drain, "save_result", save_once), patch.object(agent_drain, "send_result", acknowledged):
        return main(["--home", str(home), "agent", "run"])


def recovery_cases(run, cmd):
    cases = run.results["interruptedReceipts"] = []
    private = run.root/"agent"/"private"
    with run.service_process():
        baseline = "03ca863bd047a226bc4acbc1c9245467e0b4693a"
        archive = subprocess.check_output(["git", "archive", baseline, "meadeo_mcp"], cwd=ROOT)
        old = run.root/"r9"
        old.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(old, filter="data")
        with running(cmd, old, run.agent_log) as legacy:
            run.online(run.device)
            read = run.call("read_file", path="before-rename")
            before = run.observe("before-rename")
            for tool, args in (("write_file", dict(path="before-rename", content="!", mode="append")),
                               ("edit_block", dict(file_path="before-rename", old_string="old", new_string="new", expected_replacements=1)),
                               ("move_file", dict(source="before-rename", destination="never-moved")),
                               ("create_directory", dict(path="never-created"))):
                run.refused(tool, "file_write_receipt_unsupported", **args)
            require(before == run.observe("before-rename") and not (run.fixture/"never-moved").exists()
                    and not (run.fixture/"never-created").exists(), "R9 refusal changed workspace")
        run.results["r9Capability"] = dict(commit=baseline, archiveSha256=sha(archive), pid=legacy.pid,
                                            exit=legacy.returncode, read=read["call_id"], epoch=read["epoch"])
        for point in ("prepared", "published", "legacy-link", "accepted"):
            path = "interrupted-" + point
            agent_cmd = [sys.executable, str(Path(__file__).resolve()), "--agent", str(run.root/"agent"), "--fault", point]
            with running(agent_cmd, ROOT, run.agent_log) as agent:
                run.online(run.device)
                accepted = run.call("write_file", path=path, mode="rewrite", content="ordinary", **{"async":True})
                cid = accepted["call_id"]
                require(agent.wait(10) == 73, "Agent did not exit at controlled point")
            exit_event, = events(run.agent_log, event="fixture.receipt_exit", call_id=cid)
            name = "file-result-" + cid + ".json"
            saved = private/((".preparing-" if point == "prepared" else "") + name)
            st = saved.stat()
            require(st.st_nlink == (2 if point == "legacy-link" else 1), "Publication link count")
            before = run.rpc("get_tool_result", {"call_id":cid})
            with running(cmd, ROOT, run.agent_log) as recovered:
                run.online(run.device)
                row = run.rpc("get_tool_result", {"call_id":cid})
                ledger = run.get(run.admin_token, "/api/v1/calls/" + cid + "/events")["events"]
                read = run.call("read_file", path=path)
                observed = run.observe(path)
                sent, = events(run.log, event="call.dispatch", call_id=cid)
                received, = events(run.agent_log, event="agent.receive", call_id=cid)
                require(row["state"] == "succeeded" and before["requestId"] == row["requestId"] == accepted["requestId"]
                        and all(sent[k] == received[k] == row[k] for k in ("messageId","epoch","requestId","revision","deviceId"))
                        and row["result"]["beforeBytes"] is None and row["result"]["afterBytes"] == observed["bytes"]
                        and row["result"]["afterSha256"] == read["sha256"] == observed["sha256"]
                        and read["content"] == "ordinary" and read["epoch"] > row["epoch"] and not saved.exists()
                        and not (private/name).exists() and sum(e["state"] == "succeeded" for e in ledger) == 1,
                        "Lost outcome, duplicate execution or stale connection")
                if point == "accepted":
                    require(before == row and len(events(run.log,event="call.receipt_duplicate",call_id=cid)) == 1,
                            "Receipt was not replayed idempotently")
                cases.append(dict(point=point, command=agent_cmd, exitEvent=exit_event, agentExit=agent.returncode,
                                  recoveredPid=recovered.pid, epoch=read["epoch"], links=st.st_nlink, before=before,
                                  after=row, events=ledger, dispatch=sent, receive=received, readCall=read["call_id"]))


def r10_recovery(run, cmd):
    baseline = "4e09ead1843110df293608480f033c8e3daf9d5f"
    archive = subprocess.check_output(["git", "archive", baseline, "meadeo_mcp"], cwd=ROOT)
    old = run.root / "r10"
    old.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(old, filter="data")
    build = json.loads(subprocess.check_output([sys.executable, "-c",
        "import json; from meadeo_mcp.server.config import build_info; print(json.dumps(build_info()))"], cwd=old))
    run.results["r10Source"] = {"commit":baseline, "archiveSha256":sha(archive), "build":build}
    private = run.root / "agent" / "private"
    server_cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(run.server), "server", "serve"]
    cases = run.results["r10Recovery"] = []
    for point in ("r10-temp", "r10-linked", "r10-final", "r10-accepted"):
        args = [sys.executable, "-m", "scripts.fixture_m5_r10", str(run.root / "agent"), point]
        with running(server_cmd, old, run.log) as service:
            ver = ready(service, run.base + "/readyz")
            require(ver["buildSha"] == build["buildSha"], "Frozen R10 service")
            with running(args, old, run.agent_log) as legacy:
                run.online(run.device)
                accepted = run.call("write_file", path=point, mode="rewrite", content="ordinary", **{"async":True})
                cid = accepted["call_id"]
                require(legacy.wait(10) == 73, "Frozen R10 agent did not stop")
            event, = events(run.agent_log, event="fixture.receipt_exit", call_id=cid)
            require(event["buildSha"] == ver["buildSha"], "Frozen R10 agent")
            final = private / ("file-result-" + cid + ".json")
            names = [final] if point != "r10-temp" else []
            if "temp" in event:
                temp = private / event["temp"]
                names.append(temp)
                require(event["synced"] and event["inode"] == temp.lstat().st_ino
                        and final.exists() == (point == "r10-linked"), "R10 publication window")
            stats = [{"name":p.name, "inode":p.lstat().st_ino, "links":p.lstat().st_nlink,
                      "bytes":p.lstat().st_size} for p in names]
            require(len({s["inode"] for s in stats}) == 1 and all(s["links"] == len(names) for s in stats),
                    "Unexpected R10 private names")
            before = run.rpc("get_tool_result", {"call_id":cid})
        require(service.returncode == 0, "R10 shutdown")
        with run.service_process(), running(cmd, ROOT, run.agent_log) as recovered:
            run.online(run.device)
            row = run.rpc("get_tool_result", {"call_id":cid})
            ledger = run.get(run.admin_token, "/api/v1/calls/" + cid + "/events")["events"]
            read = run.call("read_file", path=point)
            observed = run.observe(point)
            sent, = events(run.log, event="call.dispatch", call_id=cid)
            received, = events(run.agent_log, event="agent.receive", call_id=cid)
            require(all(sent[k] == received[k] == row[k] for k in ("requestId","call_id","deviceId","messageId","epoch","revision"))
                    and accepted["requestId"] == before["requestId"] == row["requestId"]
                    and row["state"] == "succeeded" and sum(e["state"] == "succeeded" for e in ledger) == 1
                    and row["result"]["beforeBytes"] is None and row["result"]["afterBytes"] == observed["bytes"]
                    and row["result"]["afterSha256"] == read["sha256"] == observed["sha256"]
                    and read["content"] == "ordinary" and read["epoch"] > row["epoch"]
                    and not any(p.exists() for p in names) and not final.exists(), "R10 reconciliation")
            if point == "r10-accepted":
                require(before == row and len(events(run.log, event="call.receipt_duplicate", call_id=cid)) == 1,
                        "R10 acknowledged duplicate")
            else:
                require(before["result"] is None, "Unexpected result before recovery")
            cases.append(dict(point=point, oldAgentCommand=args, oldServerCommand=server_cmd, oldCwd=str(old),
                              serverPid=service.pid, serverExit=service.returncode, agentPid=legacy.pid,
                              agentExit=legacy.returncode, recoveredPid=recovered.pid, newEpoch=read["epoch"],
                              exitEvent=event, privateNames=stats, before=before, after=row, dispatch=sent,
                              receive=received, events=ledger, readCall=read["call_id"], independent=observed))


def late_cases(run):
    script = str(Path(__file__).resolve())
    cmd = [sys.executable, script, "--agent", str(run.root/"agent"), "--fault", "receipts"]
    case = run.results["lateCases"] = {}
    with ExitStack() as stack, closing(sqlite3.connect(
            (run.server/"server.sqlite3").as_uri()+"?mode=ro", uri=True)) as db:
        service = stack.enter_context(run.service_process())
        agent = stack.enter_context(running(cmd, ROOT, run.agent_log))
        run.online(run.device)
        mkdir = run.call("create_directory", path="mkdir-fault", error="publication_unconfirmed")
        meta = run.call("get_file_info", path="mkdir-fault")
        require("mode" not in mkdir and meta["type"] == "directory" and (run.fixture/"mkdir-fault").is_dir(), "mkdir observation")
        src = run.call("write_file", path="move-source", mode="rewrite", content="ordinary")
        moved = run.call("move_file", source="move-source", destination="moved-fault", error="publication_unconfirmed")
        require(src["afterSha256"] == moved["afterSha256"] == run.observe("moved-fault")["sha256"] ==
                run.call("read_file", path="moved-fault")["sha256"] and not (run.fixture/"move-source").exists(), "move observation")
        case["immediate"] = {"mkdir": mkdir, "move": moved}
        service.terminate()
        service.wait(8)
        service = stack.enter_context(run.service_process())
        run.online(run.device)
        checked = run.call("get_file_info", path="mkdir-fault")
        pending = run.rpc("get_tool_result", {"call_id":mkdir["call_id"]})
        drains = events(run.agent_log, event="agent.drain_delivered", epoch=mkdir["epoch"], pid=agent.pid)
        require(agent.poll() is None and checked["epoch"] > mkdir["epoch"] and checked["type"] == "directory"
                and pending["error"] == "publication_unconfirmed" and "mode" not in pending["result"]
                and pending["state"] == "reconciling" and len(drains) == 1 and not drains[0]["managedRecovery"]
                and not list(run.fixture.glob(".meadeo-*")), "Published mkdir blocked same-process reconnect")
        case["samePidReconnect"] = dict(pid=agent.pid, oldEpoch=mkdir["epoch"], newEpoch=checked["epoch"],
                                        pending=pending, readCall=checked["call_id"], drain=drains[0])
        for path in ("late-once", "late-mkdir", "late-restart", "late-acl"):
            reg = run.workspaces("add", "--device", run.device, "--path", str(run.fixture), "--label", path,
                                 "--permissions", "read,write")
            wid = reg["workspaceId"]
            tool = "create_directory" if path == "late-mkdir" else "write_file"
            args = {"path": path}
            if tool == "write_file":
                args.update(content="ordinary", mode="rewrite")
            immediate = run.call(tool, workspaceId=wid, **args)
            cid = immediate["call_id"]
            def state():
                row = db.execute("SELECT state,error FROM call_details WHERE call_id=?", (cid,)).fetchone()
                return row
            require(immediate["state"] in ("dispatched", "acknowledged") and immediate["result"] is None, "Unexpected immediate observation")
            wait_for(lambda: events(run.agent_log, event="fixture.receipt_wait", call_id=cid))
            wait_for(lambda: state() == ("reconciling", "device_timeout"))
            before = run.rpc("get_tool_result", {"call_id":cid})
            require(before["result"] is None and before["requestId"] == immediate["requestId"], "Timeout binding")
            if path == "late-acl":
                run.workspaces("update", "--id", wid, "--permissions", "read")
            if path == "late-restart":
                agent.kill()
                agent.wait(5)
                service.kill()
                service.wait(5)
                run.results["servers"][-1]["controlledCrash"] = True
                service = stack.enter_context(run.service_process())
                unchanged = run.rpc("get_tool_result", {"call_id":cid})
                require(unchanged == before, "Restart manufactured a result")
            (run.root/("release-"+path)).touch()  # test controller, outside the registered workspace
            if path == "late-restart":
                case["restarted"] = {"oldAgentPid":agent.pid, "oldAgentExit":agent.returncode, "newServerPid":service.pid}
                agent = stack.enter_context(running(cmd, ROOT, run.agent_log))
                run.online(run.device)
                case["restarted"]["newAgentPid"] = agent.pid
            expected = ("reconciling", "publication_unconfirmed") if tool == "create_directory" else ("succeeded", None)
            wait_for(lambda: state() == expected)
            info = run.call("get_file_info", path=path)
            dispatch = events(run.log, event="call.dispatch", call_id=cid)
            receive = events(run.agent_log, event="agent.receive", call_id=cid)
            require(len(dispatch) == len(receive) == 1 and dispatch[0]["messageId"] == before["messageId"]
                    and receive[0]["epoch"] == before["epoch"], "Call replay or correlation lost")
            evidence = {"immediate":immediate, "timeout":before, "dispatch":dispatch, "receive":receive, "readCall":info["call_id"]}
            if path == "late-acl":
                run.rpc("get_tool_result", {"call_id":cid}, error="call_not_found")
                run.get(run.admin_token, "/api/v1/calls/"+cid+"/events", expected=404)
                evidence["internalObservation"] = db.execute(
                    "SELECT state,json_extract(result,'$.afterSha256') FROM call_details WHERE call_id=?", (cid,)).fetchone()
                require(evidence["internalObservation"][1] == info["sha256"], "Revoked result missing internally")
            else:
                row = run.rpc("get_tool_result", {"call_id":cid})
                ledger = run.get(run.admin_token, "/api/v1/calls/"+cid+"/events")["events"]
                require([e["state"] for e in ledger][-2:] == ["reconciling", expected[0]]
                        and ledger[-2]["detail"]["error"] == "device_timeout" and row["requestId"] == before["requestId"]
                        and row["messageId"] == before["messageId"] and row["epoch"] == before["epoch"], "Late event history")
                evidence.update(durable=row, events=ledger)
            if tool == "write_file":
                read = run.call("read_file", path=path)
                require(read["content"] == "ordinary" and read["sha256"] == info["sha256"] == run.observe(path)["sha256"], "Late readback")
                if path != "late-acl":
                    require(row["result"]["beforeBytes"] is None and row["result"]["afterSha256"] == read["sha256"], "Late digest")
            else:
                require(info["type"] == "directory" and "mode" not in row["result"] and (run.fixture/path).is_dir(), "Late mkdir result")
                require(run.rpc("get_tool_result", {"call_id":cid}, role="writer")["result"] ==
                        {"code":"publication_unconfirmed"}, "Late result projection")
            if path == "late-once":
                evidence["duplicate"], = wait_for(lambda: events(run.log, event="call.receipt_duplicate", call_id=cid))
            case[path] = evidence


def exercise(run):
    run.provision()
    cmd = [sys.executable, "deploy/m3-issuer/provision.py", "--server-home", str(run.server),
           "--issuer-home", str(run.op), "--upgrade-files"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    run.results["policyUpgrades"].append({"command":cmd, "exit":result.returncode, "changes":json.loads(result.stdout)["policyChanges"]})
    cases = run.results["faults"] = []
    with running(["node", "issuer.mjs", str(run.formal)], run.deps, run.op/"issuer.log") as issuer:
        ready(issuer, run.issuer+"/.well-known/openid-configuration")
        with run.service_process():
            run.authorize("admin")
            run.admin_token = run.credentials("admin")["accessToken"]
            for role, scope in (("client", ["--files-read","--files-write"]), ("writer", ["--files-write"])):
                run.command(role, "auth", "login", "--url", run.base, "--calls-read", *scope,
                            env=run.login_env("client", role))
            run.device = run.pair()
            agent_cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(run.root/"agent"), "agent", "run"]
            with running(agent_cmd, ROOT, run.agent_log):
                run.online(run.device)
                reg = run.workspaces("add", "--device", run.device, "--path", str(run.fixture),
                                     "--label", "publication", "--permissions", "read,write")
                run.binding = {"deviceId":run.device, "workspaceId":reg["workspaceId"]}
                points = ("before-rename", "directory-sync", "journal-save")
                for path in points:
                    run.call("write_file", path=path, mode="rewrite", content="old")
            for path in points:
                cmd = [sys.executable, str(Path(__file__).resolve()), "--agent", str(run.root/"agent"), "--fault", path]
                with running(cmd, ROOT, run.agent_log) as proc:
                    run.online(run.device)
                    before = run.observe(path)
                    code = "file_unavailable" if path == "before-rename" else "publication_unconfirmed"
                    args = {"path":path, "mode":"append", "content":"!"}
                    tool = "write_file"
                    if path == "journal-save":
                        tool = "edit_block"
                        args = {"file_path":path, "old_string":"old", "new_string":"new", "expected_replacements":1}
                    args["expected_sha256"] = before["sha256"]
                    role = "writer" if path == "journal-save" else "client"
                    res = run.call(tool, error=code, role=role, **args)
                    cid = res["call_id"]
                    injected, = events(run.agent_log, event="fixture.io_fault", call_id=cid)
                    origin = run.rpc("get_tool_result", {"call_id":cid})
                    restricted = run.rpc("get_tool_result", {"call_id":cid}, role="writer")
                    after = run.observe(path)
                    read = run.call("read_file", path=path)
                    expected = {"before-rename":"old", "directory-sync":"old!", "journal-save":"new"}[path]
                    require(read["content"] == expected and after["sha256"] == read["sha256"] == sha(expected.encode()),
                            "Independent and MCP readback differ")
                    if path == "before-rename":
                        require(res["state"] == "failed" and before == after, "Pre-publication failure")
                    else:
                        require(origin["state"] == res["state"] == restricted["state"] == "reconciling" and
                                origin["requestId"] == res["requestId"] and
                                origin["result"]["beforeSha256"] == before["sha256"] and
                                origin["result"]["afterSha256"] == after["sha256"] and before["inode"] != after["inode"] and
                                restricted["result"] == {"code":code}, "Post-publication receipt")
                        if tool == "edit_block":
                            require("diff" not in res and "-old" in origin["result"]["diff"], "Pending edit projection")
                        retry = run.call(tool, error="digest_mismatch", **args)
                        require(retry["call_id"] != cid and run.observe(path) == after, "Conditional retry")
                    require(not list(run.fixture.glob(".meadeo-*")), "Unowned staging data")
                    cases.append({"point":path, "command":cmd, "pid":proc.pid, "injection":injected, "call_id":cid,
                                  "before":before, "after":after, "readCall":read["call_id"], "durable":origin})
                cases[-1]["agentExit"] = proc.returncode
        with run.service_process(), running(agent_cmd, ROOT, run.agent_log):
            run.online(run.device)
            for case in cases:
                cid = case["call_id"]
                persisted = run.rpc("get_tool_result", {"call_id":cid})
                ledger = run.get(run.admin_token, "/api/v1/calls/"+cid+"/events")["events"]
                require(persisted == case["durable"] and ledger == run.results["ledger"][cid]["events"] and
                        len(events(run.agent_log, event="agent.receive", call_id=cid)) == 1, "Restart replay or lost receipt")
                read = run.call("read_file", path=case["point"])
                require(read["sha256"] == case["after"]["sha256"], "Restart readback")
                case["restartRead"] = read["call_id"]
            final = run.call("write_file", path="journal-save", expected_sha256=cases[-1]["after"]["sha256"],
                             mode="append", content="!")
            read = run.call("read_file", path="journal-save")
            require(final["state"] == "succeeded" and read["sha256"] == run.observe("journal-save")["sha256"]
                    and read["content"] == "new!", "New confirmed operation")
            run.results["confirmedAfterRecovery"] = final["call_id"]

        late_cases(run)
        recovery_cases(run, agent_cmd)
        r10_recovery(run, agent_cmd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--agent", type=Path)
    action.add_argument("--report", type=Path)
    interruptions = ("prepared", "published", "legacy-link", "accepted")
    parser.add_argument("--fault", choices=("before-rename","directory-sync","journal-save","receipts", *interruptions))
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8", "Platform/account")
    if args.agent:
        if args.fault in interruptions:
            raise SystemExit(interrupted_agent(args.agent, args.fault))
        raise SystemExit(receipt_fixture_agent(args.agent) if args.fault == "receipts" else instrumented_agent(args.agent, args.fault))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT/"runtime", prefix="m5-publication-") as private, gzip.open(
            args.report.with_suffix(".rpc.jsonl.gz"), "xt") as raw:
        run = FileRun(Path(private), raw)
        try:
            exercise(run)
        finally:
            run.results["agentAudit"] = events(run.agent_log) if run.agent_log.exists() else []
            with args.report.open("x") as out:
                json.dump(run.results, out, indent=2)
