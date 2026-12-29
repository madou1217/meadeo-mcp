"""M5 acceptance on a paired Mac. All file operations under test use the product MCP CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from accept_m3 import ROOT, ready, require, running, utc
from accept_m4 import events
from accept_m8 import Acceptance, public
from meadeo_mcp.oauth import fetch
from meadeo_mcp.file_tools import SCHEMAS
from meadeo_mcp.rpc import envelope, read_response

BASE = "5e34dceb83f4a92d4db47526d22989a02e500cec"
M7 = "b2bce694005e40043eb09b066ba6dc3af48e1edd"
R1 = "4c617de736e3b55a713ec8c7e20b3178dcea15d8"
R3 = "d6898d9ad7e15db9d7bcab415e0c028fe7dbed9c"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    if isinstance(value, str) and len(value) > 1024:
        data = value.encode()
        return {"utf8Bytes": len(data), "sha256": sha(data)}
    if isinstance(value, list):
        return [compact(item) for item in value]
    if isinstance(value, dict):
        return {k: compact(v) for k, v in value.items()}
    return value


class FileRun(Acceptance):
    def __init__(self, root, raw):
        super().__init__(root)
        self.raw = raw
        self.fixture = root / "workspace"
        self.fixture.mkdir()
        self.results.update(requirement="req_e4e643392799dd49", revision=12, fixture=str(self.fixture),
                            rpc=[], ledger={}, independent=[], authorization=[], policyUpgrades=[])

    def rpc(self, name, args, *, role="client", error=None):
        before = self.log.stat().st_size
        params = {"name": name, "arguments": args}
        cmd = [sys.executable, "-m", "meadeo_mcp", "--home", str(self.root / role), "rpc", "--url", self.base,
               "--method", "tools/call", "--params-json", json.dumps(params, ensure_ascii=False)]
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
        reply = json.loads(p.stdout) if p.stdout else {}
        archived = public(reply)
        # The MCP text duplicates structuredContent. Redact the host in both copies.
        if archived != reply and reply.get("result", {}).get("structuredContent"):
            archived["result"]["content"] = [{"type":"text", "text":json.dumps(archived["result"]["structuredContent"])}]
        self.raw.write(json.dumps({"command":cmd, "exit":p.returncode, "reply":archived}, ensure_ascii=False) + "\n")
        obj = reply.get("result", {}).get("structuredContent", {})
        with self.log.open("rb") as stream:
            stream.seek(before)
            audit = [json.loads(line) for line in stream if line.startswith(b"{")]
        rids = [r["requestId"] for r in audit if r.get("tool") == name and r.get("event") in ("tool.execute", "tool.refused")]
        rec = {"tool":name, "rpcId":reply.get("id"), "requestIds":rids, "role":role, "exit":p.returncode,
               "isError":reply.get("result", {}).get("isError", False), "arguments":compact(args), "response":compact(public(obj))}
        self.results["rpc"].append(rec)
        require(len(rids) == 1 and rec["rpcId"] and p.returncode == int(error is not None)
                and rec["isError"] == bool(error) and obj.get("code") == error,
                f"{name}: exit={p.returncode} result={obj.get('code')} stderr={p.stderr[:160]}")
        if name in SCHEMAS and obj.get("call_id"):
            require(obj["requestId"] == rids[0], "File call request correlation")
            if obj.get("state") in ("failed", "succeeded") or obj.get("code") == "publication_unconfirmed":
                self.check_receipt(obj, name, role)
        if obj and not error:
            require(json.loads(reply["result"]["content"][0]["text"]) == obj, "MCP text and structured output differ")
        return obj

    def check_receipt(self, obj, name, role="client"):
        cid = obj["call_id"]
        row = self.rpc("get_tool_result", {"call_id":cid}, role=role)
        require(row["tool"] == name and row["state"] == obj["state"] and row["workspaceId"] == obj["workspaceId"]
                and all(obj[k] == v for k, v in row["result"].items()), "Synchronous and durable result disagree")
        self.correlations(row)
        full = self.get(self.admin_token, "/api/v1/calls/" + cid + "/events")["events"]
        admin = self.get(self.admin_token, "/api/v1/calls/" + cid)
        require([e["state"] for e in full] == ["queued", "dispatching", "dispatched", "acknowledged", row["state"]]
                and (full[-1]["detail"].get("receiptSha256") or full[-1]["detail"]["resultSha256"]) ==
                admin.get("receiptSha256", admin["resultSha256"]), "File event sequence")
        self.results["ledger"][cid] = {"resultSha256": row["resultSha256"], "events": full}

    def call(self, name, *, error=None, role="client", **args):
        return self.rpc(name, {**self.binding, **args}, error=error, role=role)

    def observe(self, path):
        target = self.fixture / path
        with target.open("rb") as f:
            data = f.read(1024 * 1024 + 1)
            s = os.fstat(f.fileno())
        row = {"path":path, "inode":s.st_ino, "device":s.st_dev, "uid":s.st_uid, "gid":s.st_gid,
               "mode":stat.S_IMODE(s.st_mode), "bytes":s.st_size, "sha256":sha(data)}
        self.results["independent"].append(row)
        return row

    def counts(self):
        return [len(events(self.log, event="call.accepted")), len(events(self.log, event="call.dispatch")),
                len(events(self.agent_log, event="agent.receive"))]

    def refused(self, name, error, *, role="client", **args):
        before = self.counts()
        denied = self.call(name, error=error, role=role, **args)
        after = self.counts()
        self.results["authorization"].append({"reason":error, "requestId":denied["requestId"], "before":before, "after":after})
        require(before == after and "call_id" not in denied, "Pre-dispatch refusal delivered work")

    def online(self, did):
        for _ in range(40):
            devs = self.rpc("list_devices", {})["devices"]
            if any(d["deviceId"] == did and d["status"] == "online" for d in devs):
                return
            time.sleep(0.1)
        raise RuntimeError("Paired device did not come online")

    def workspaces(self, *args):
        return self.command("admin", "ctl", "--url", self.base, "workspaces", *args)

    def files(self):
        a = "acceptance.txt"
        created = self.call("write_file", path=a, content="alpha\nbeta\n", mode="rewrite")
        first = self.observe(a)
        require(created["afterSha256"] == first["sha256"] and created["beforeSha256"] is None
                and first["bytes"] == 11 and first["mode"] == 0o600, "Atomic creation")
        require(self.call("read_file", path=a)["content"] == "alpha\nbeta\n", "Initial content")
        edit = dict(file_path=a, old_string="beta", new_string="gamma", expected_replacements=1)
        edited = self.call("edit_block", **edit)
        second = self.observe(a)
        require(edited["beforeSha256"] == first["sha256"] and edited["afterSha256"] == second["sha256"]
                and first["inode"] != second["inode"] and first["mode"] == second["mode"]
                and (edited["beforeBytes"], edited["afterBytes"], edited["matchCount"]) == (11,12,1)
                and "-beta\n+gamma\n" in edited["diff"], "Atomic edit evidence")
        denied = self.call("edit_block", error="match_count_mismatch", **edit)
        require(denied["matchCount"] == 0 and second == self.observe(a), "Repeat edit changed file")
        part = self.call("read_file", path=a, offset=0, length=10)
        tail = self.call("read_file", path=a, offset=10, length=2)
        require(part["hasMore"] and part["nextOffset"] == 10 and not tail["hasMore"] and tail["nextOffset"] == 12
                and part["content"] + tail["content"] == "alpha\ngamma\n", "Byte window readback")
        cmd = [sys.executable, "-c", 'import os,pathlib; p=pathlib.Path(os.environ["FIXTURE_ROOT"])/"acceptance.txt"; assert p.read_text()=="alpha\\ngamma\\n"; print(p.stat().st_size)']
        p = subprocess.run(cmd, env={**os.environ,"FIXTURE_ROOT":str(self.fixture)}, capture_output=True,text=True)
        self.results["independent"].append({"command":cmd, "exit":p.returncode, "stdout":p.stdout.strip()})
        require(p.returncode == 0 and p.stdout.strip() == "12", "Independent contract assertion")
        self.call("create_directory", path="sub")
        moved = self.call("move_file", source=a, destination="sub/final")
        require(moved["afterSha256"] == second["sha256"], "Move digest")
        self.call("read_file", path=a, error="not_found")
        last = self.call("read_file", path="sub/final")
        dest = self.observe("sub/final")
        require(last["sha256"] == dest["sha256"] == second["sha256"] and last["content"] == "alpha\ngamma\n"
                and dest["inode"] == second["inode"] and dest["mode"] == second["mode"], "Moved file readback")
        tree = self.call("list_directory", path=".", depth=2, length=1)
        remainder = self.call("list_directory", path=".", depth=2, offset=tree["nextOffset"])
        require(tree["hasMore"] and [e["path"] for e in tree["entries"]+remainder["entries"]] == ["sub","sub/final"],
                "Directory pagination")
        require(self.call("get_file_info",path="sub/final")["sha256"] == dest["sha256"], "Metadata")
        self.results["contractCalls"] = {k:v["call_id"] for k,v in (("write",created),("edit",edited),("repeat",denied),
                ("read10",part),("read2",tail),("move",moved),("movedRead",last))}
        conflict = self.call("write_file", path="conflict", mode="rewrite", content="beta beta")
        state = self.observe("conflict")
        self.call("write_file", path="conflict", mode="rewrite", content="other", error="digest_required")
        self.call("edit_block", **{**edit,"file_path":"conflict","expected_sha256":"0"*64}, error="digest_mismatch")
        multi = self.call("edit_block", **{**edit,"file_path":"conflict"}, error="match_count_mismatch")
        self.call("move_file", source="conflict", destination="sub/final", error="already_exists")
        require(multi["matchCount"] == 2 and self.observe("conflict") == state and self.observe("sub/final") == dest,
                "Conflicts preserved both files")
        appended = self.call("write_file", path="conflict", mode="append", content="!", expected_sha256=conflict["afterSha256"])
        self.call("write_file", path="conflict", mode="append", content="?", expected_sha256=conflict["afterSha256"], error="digest_mismatch")
        now = self.observe("conflict")
        require(now["inode"] != state["inode"] and now["sha256"] == appended["afterSha256"]
                and self.call("read_file", path="conflict")["content"] == "beta beta!", "Atomic append")
        rewritten = self.call("write_file", path="conflict", mode="rewrite", content="new", expected_sha256=now["sha256"])
        require(rewritten["afterSha256"] == self.observe("conflict")["sha256"] == sha(b"new"), "Conditional rewrite")

    def acl_fixture(self):
        path = "permission-fixture"
        original = self.call("write_file", path=path, mode="rewrite", content="entry")
        target = self.fixture/path
        record = self.results["permissionFixture"] = {"path":path, "setup":[], "observations":[]}

        def configure(*args):
            cmd = ["/bin/chmod", *args, str(target)]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            record["setup"].append({"command":cmd, "exit":proc.returncode})
            require(proc.returncode == 0, "Local permissions fixture setup")

        configure("0640")
        previous = self.observe(path)
        for name, args in (("write_file", dict(path=path, mode="rewrite", content="item")),
                           ("write_file", dict(path=path, mode="append", content=" A")),
                           ("edit_block", dict(file_path=path, old_string="item", new_string="value", expected_replacements=1))):
            obj = self.call(name, **args, expected_sha256=previous["sha256"])
            current = self.observe(path)
            require(current["mode"] == 0o640 and current["inode"] != previous["inode"]
                    and all(current[k] == previous[k] for k in ("uid","gid","device"))
                    and obj["beforeSha256"] == previous["sha256"] and obj["afterSha256"] == current["sha256"],
                    "Protected file replacement")
            record["observations"].append({"call_id":obj["call_id"], "before":previous, "after":current})
            previous = current
        configure("+a", "everyone deny execute")
        before_acl = subprocess.check_output(["/bin/ls","-lde",str(target)], text=True)
        require("everyone deny execute" in before_acl, "Extended ACL not observed")
        before = self.observe(path)
        denied = self.call("write_file", path=path, mode="rewrite", content="different", expected_sha256=before["sha256"],
                           error="permission_preservation_failed")
        after_acl = subprocess.check_output(["/bin/ls","-lde",str(target)], text=True)
        require(self.observe(path) == before and before_acl == after_acl, "ACL or content changed after refusal")
        require(not list(self.fixture.glob(".meadeo-*")), "Publication left a temporary name")
        record.update(created=original["call_id"], refused=denied["call_id"], aclBefore=before_acl, aclAfter=after_acl)
        configure("-a", "everyone deny execute")
        edit = dict(file_path=path, old_string="missing", new_string="new", expected_replacements=1)
        for restriction in ("0400", "acl"):
            if restriction == "acl":
                configure("0600")
                configure("+a", "everyone deny write")
            else:
                configure(restriction)
            before = self.observe(path)
            for role, extra in (("client", {}), ("writer", {"expected_sha256": "0"*64})):
                refused = self.call("edit_block", role=role, error="permission_denied", **edit, **extra)
                cid = refused["call_id"]
                durable = self.rpc("get_tool_result", {"call_id":cid}, role=role)
                require(durable["result"] == {"code":"permission_denied"} and durable["error"] == "permission_denied"
                        and not ({"matchCount","diff","beforeSha256","beforeBytes","afterSha256","afterBytes"} & refused.keys()),
                        "Local write refusal exposed derived fields")
                record.setdefault("effectiveDenials", []).append({"restriction":restriction, "role":role, "call_id":cid})
            require(self.observe(path) == before and not list(self.fixture.glob(".meadeo-*")), "Denied mutation changed file")

    def access_roles(self, legacy):
        wid = self.binding["workspaceId"]
        saved = self.rpc("get_tool_result", {"call_id":legacy})
        require("-context before" in saved["result"]["diff"], "R1 result unavailable to owner")
        cropped = self.rpc("get_tool_result", {"call_id":legacy}, role="writer")
        require(cropped["result"].get("contentRedacted") and "diff" not in cropped["result"]
                and cropped["receiptSha256"] == saved["resultSha256"], "Legacy writer projection")
        self.rpc("get_tool_result", {"call_id":legacy}, role="reader", error="call_not_found")
        self.rpc("get_tool_result", {"call_id":legacy}, role="other-writer", error="call_not_found")
        path = "/api/v1/calls/" + legacy
        self.get(self.credentials("admin-basic")["accessToken"], path, expected=403)
        self.get(self.credentials("other-admin")["accessToken"], path, expected=404)
        product = self.get(self.admin_token, path)
        require(product["result"] == cropped["result"] and product["resultSha256"] == cropped["resultSha256"],
                "Management historical projection")
        for listing in (self.get(self.admin_token, "/api/v1/calls"),
                        self.rpc("list_remote_tool_calls", {}, role="writer")):
            require(next(r for r in listing["calls"] if r["call_id"] == legacy)["result"] == cropped["result"],
                    "List returned a different visibility")
        self.refused("read_file", "resource_forbidden", role="writer", path="sub/final")
        edit = dict(file_path="roles", old_string="before", new_string="after", expected_replacements=1)
        self.refused("edit_block", "resource_forbidden", role="reader", **edit)
        self.call("write_file", role="writer", path="roles", mode="rewrite", content="context before")
        masked = self.call("edit_block", role="writer", **edit)
        require(masked["contentRedacted"] and "diff" not in masked and masked["matchCount"] == 1, "Writer saw diff")
        require(self.call("read_file", role="reader", path="roles")["content"] == "context after", "Reader result")
        require(self.observe("roles")["sha256"] == masked["afterSha256"], "Writer did not edit fixture")
        denied = self.call("edit_block", role="writer", error="file_change_refused", **edit)
        history = self.rpc("get_tool_result", {"call_id":denied["call_id"]}, role="writer")
        require(history["result"] == {"code":"file_change_refused"} and "receiptSha256" not in history
                and history["error"] == denied["code"], "Write-only conflict disclosed private details")
        admin_events = self.get(self.admin_token, "/api/v1/calls/"+denied["call_id"]+"/events")["events"]
        require(not ({"matchCount","beforeBytes","beforeSha256","receiptSha256"} & admin_events[-1]["detail"].keys())
                and admin_events[-1]["detail"]["error"] == denied["code"], "Event failure disclosed private details")
        permitted = self.rpc("get_tool_result", {"call_id":masked["call_id"]})
        require("context before" in permitted["result"]["diff"], "Missing authorized history")
        restricted = self.workspaces("add","--device",self.device,"--path",str(self.fixture),"--permissions","write",
                                     "--label","access lifecycle")
        rid = restricted["workspaceId"]
        self.refused("read_file", "workspace_forbidden", workspaceId=rid, path="roles")
        rewritten = self.call("edit_block", workspaceId=rid, **{**edit,"old_string":"after","new_string":"before"})
        require(rewritten["contentRedacted"] and "diff" not in rewritten, "Workspace read permission ignored")
        updated = self.workspaces("update","--id",rid,"--permissions","read")
        require(updated["permissions"] == ["read"] and updated["revision"] > restricted["revision"], "Access revision")
        self.refused("edit_block", "workspace_forbidden", workspaceId=rid, **edit)
        self.rpc("get_tool_result", {"call_id":rewritten["call_id"]}, error="call_not_found")
        require(self.call("read_file", workspaceId=rid, path="roles")["content"] == "context before","New read grant")
        self.workspaces("revoke","--id",rid)
        self.refused("read_file", "workspace_forbidden", workspaceId=rid, path="roles")
        history = self.rpc("get_tool_result", {"call_id":masked["call_id"]})
        before_events = self.get(self.admin_token, "/api/v1/calls/"+masked["call_id"]+"/events")
        renamed = self.workspaces("update","--id",wid,"--label","display name changed")
        require(renamed["revision"] > history["workspaceRevision"] and
                self.rpc("get_tool_result", {"call_id":masked["call_id"]}) == history, "Label hid prior call")
        require(history in self.rpc("list_remote_tool_calls", {})["calls"], "Label hid listed call")
        require(self.get(self.admin_token, "/api/v1/calls/"+masked["call_id"]+"/events") == before_events,
                "Label invalidated event cursor")
        require(self.call("read_file", path="roles")["workspaceRevision"] == history["workspaceRevision"],
                "Label changed authorization generation")
        self.results["accessLifecycle"] = {"legacyCall":legacy, "writerCall":masked["call_id"],
                                          "restrictedCall":rewritten["call_id"], "updated":updated, "renamed":renamed,
                                          "eventsAfterLabel":before_events}

    def batch(self):
        samples = {"first":"a"*8191, "cjk":"汉字结尾", "one":"x", "empty":"", "binary":"\0A"}
        for path, content in samples.items():
            self.call("write_file", path=path, mode="rewrite", content=content)
            state = self.observe(path)
            require(stat.S_ISREG((self.fixture / path).stat().st_mode), "Expected ordinary file")
            require(state["bytes"] == len(content.encode()) and state["sha256"] == sha(content.encode()), "Independent fixture read")
        paths = ["first","cjk","one","cjk","empty","sub","missing","binary"]
        batch = self.call("read_multiple_files", paths=paths)
        items = batch["files"]
        require([i["path"] for i in items] == paths and sum(i.get("returnedBytes",0) for i in items) == 8192, "Shared budget")
        require(items[0]["content"] == samples["first"] and not items[0]["hasMore"] and items[2]["content"] == "x", "Budget origin")
        for i in (1,3,4,7):
            item = items[i]
            require((item["offset"], item["returnedBytes"], item["nextOffset"], item["content"]) == (0,0,0,"")
                    and item["type"] == "file" and item["size"] == len(samples[item["path"]].encode())
                    and item["contentType"] == ("binary" if i == 7 else "text") and item["hasMore"] == (i != 4),
                    "Zero-byte window for " + item["path"])
        require(items[5]["code"] == "unsafe_file" and items[6]["code"] == "not_found", "Zero-budget item errors")
        continuation = self.call("read_file", path="cjk", offset=items[1]["nextOffset"], length=8192)
        require(continuation["content"] == samples["cjk"] and continuation["sha256"] == items[1]["sha256"], "UTF-8 continuation")
        self.call("read_file", path="cjk", offset=0, length=1, error="length_below_character_size")
        binary = self.call("read_multiple_files", paths=["binary","empty","sub","missing"])["files"]
        require(binary[0]["encoding"] == "base64" and binary[0]["content"] == "AEE=" and not binary[1]["hasMore"]
                and binary[2]["code"] == "unsafe_file" and binary[3]["code"] == "not_found", "Types with budget")
        self.results["batchCall"] = batch["call_id"]

    def boundaries(self):
        self.refused("read_file", "resource_forbidden", path="sub/final", role="old")
        self.refused("read_file", "device_not_found", path="sub/final", deviceId=str(uuid.uuid4()))
        self.refused("read_file", "workspace_not_found", path="sub/final", workspaceId=str(uuid.uuid4()))
        self.refused("write_file", "resource_forbidden", path="denied", content="x", mode="rewrite", role="reader")
        target = self.observe("sub/final")
        # Negative fixture setup only. Both ordinary target and all tested accesses originate through MCP.
        linkroot = self.root/"link-fixture"
        linkroot.mkdir()
        (linkroot/"alias").symlink_to(self.fixture/"sub")
        guard = self.workspaces("add","--device", self.device,"--path",str(linkroot),"--permissions","read,write","--label","link fixture")
        (linkroot/"file-alias").symlink_to(self.fixture/"sub/final")
        self.results["boundaryFixture"] = {"setup":"file and directory symlinks pointing at MCP-created fixture targets",
                                           "workspaceId":guard["workspaceId"]}
        for name, args in (("read_file",{"path":"alias/final"}), ("write_file",{"path":"alias/new","mode":"rewrite","content":"x"})):
            self.call(name, workspaceId=guard["workspaceId"], error="unsafe_parent", **args)
        self.call("get_file_info",workspaceId=guard["workspaceId"],path="file-alias",error="unsafe_file")
        self.call("edit_block",workspaceId=guard["workspaceId"],file_path="file-alias",old_string="gamma",
                  new_string="x",expected_replacements=1,error="unsafe_file")
        self.call("read_file",path="../workspace/sub/final",error="invalid_path")
        self.call("write_file",path="../outside",mode="rewrite",content="x",error="invalid_path")
        require(self.observe("sub/final") == target and not (self.fixture/"sub/new").exists()
                and not (self.root/"outside").exists(), "Boundary negative side effects")
        ro = self.workspaces("add","--device",self.device,"--path",str(self.fixture),"--permissions","read","--label","read only")
        self.refused("write_file","workspace_forbidden",workspaceId=ro["workspaceId"],path="denied",mode="rewrite",content="x")
        require(not (self.fixture/"denied").exists(), "Unauthorized write appeared")

    def async_result(self):
        accepted = self.call("write_file", **{"async":True}, path="async.txt",mode="rewrite",content="confirmed")
        cid = accepted["call_id"]
        require(accepted["state"] == "queued" and accepted["result"] is None, "Async acceptance")
        for _ in range(30):
            record = self.rpc("get_tool_result",{"call_id":cid})
            if record["state"] == "succeeded":
                break
            time.sleep(0.05)
        require(record["state"] == "succeeded" and record["result"]["afterSha256"] == self.observe("async.txt")["sha256"],
                "Async real write")
        self.check_receipt({**record["result"], **record}, "write_file")
        path = "/api/v1/calls/" + cid + "/events"
        first = self.get(self.admin_token,path+"?limit=2")
        conn, response = self.stream(self.admin_token,path+"?after="+str(first["nextAfter"])+"&limit=3")
        with response, closing(conn):
            rest = [json.loads(self.next_frame(response)["data"]) for _ in range(3)]
        full = self.results["ledger"][cid]["events"]
        require(first["hasMore"] and first["events"]+rest == full, "Resume product event stream")
        self.results["async"] = {"call_id":cid,"firstSeq":[e["seq"] for e in first["events"]],
                                 "resumedSeq":[e["seq"] for e in rest]}
        return record

    def interrupted(self, service, agent):
        # Suspend only this disposable, managed agent. The product server remains free to dispatch.
        os.kill(agent.pid, signal.SIGSTOP)
        try:
            accepted = self.call("write_file", **{"async":True}, path="interrupted.txt", mode="rewrite", content="once")
            cid = accepted["call_id"]
            deadline = time.monotonic() + 3
            while not events(self.log, event="call.dispatch", call_id=cid):
                require(time.monotonic() < deadline, "No dispatch before interruption")
                time.sleep(0.005)
            service.kill()
            service.wait(5)
            self.results["servers"][-1]["controlledCrash"] = True
            with closing(sqlite3.connect((self.server/"server.sqlite3").as_uri()+"?mode=ro",uri=True)) as db:
                state = db.execute("select state,message_id,epoch from call_details where call_id=?", (cid,)).fetchone()
            require(state[0] == "dispatched", "Interruption window")
            # This case exercises the absence of any device observation. The
            # separate receipt fixture restarts after a real mutation was saved.
            agent.kill()
            agent.wait(5)
            require(not events(self.agent_log, event="agent.receive", call_id=cid)
                    and not (self.fixture/"interrupted.txt").exists(), "Unexpected execution before stopped-agent exit")
            self.results["interrupted"] = {"call_id":cid,"agentPid":agent.pid,"serverPid":service.pid,
                "serverExit":service.returncode,"stoppedState":state[0],"messageId":state[1],"epoch":state[2]}
            return cid
        finally:
            if agent.poll() is None:
                os.kill(agent.pid, signal.SIGCONT)

    def revoke_inflight(self, agent):
        wid = self.workspaces("add", "--device", self.device, "--path", str(self.fixture),
                              "--label", "inflight", "--permissions", "read,write")["workspaceId"]
        self.call("read_file", workspaceId=wid, path="sub/final")
        name = "queued-write"
        with ThreadPoolExecutor(2) as pool, closing(sqlite3.connect(
                (self.server / "server.sqlite3").as_uri()+"?mode=ro", uri=True)) as db:
            os.kill(agent.pid, signal.SIGSTOP)
            try:
                pending = pool.submit(self.call, "write_file", workspaceId=wid, path=name, mode="rewrite",
                                      content="queued", error="workspace_forbidden")
                deadline = time.monotonic()+3
                while True:
                    row = db.execute("""SELECT call_id,request_id FROM call_details
                        WHERE workspace_id=? AND tool='write_file' AND state='dispatched'""", (wid,)).fetchone()
                    if row:
                        break
                    require(time.monotonic()<deadline, "No ordinary queued write dispatch")
                    time.sleep(.005)
                revoke = pool.submit(self.workspaces, "revoke", "--id", wid)
                withheld = pending.result(3)
                cid, rid = row
                require(withheld == {"code":"workspace_forbidden","call_id":cid,"requestId":rid}
                        and not revoke.done(), "Unbound response or premature invalidation")
            finally:
                os.kill(agent.pid, signal.SIGCONT)
            require(revoke.result(4)["status"] == "revoked", "Missing invalidation confirmation")
            def observed():
                return {"file":self.observe(name) if (self.fixture/name).exists() else None,
                        "staged":sorted(p.name for p in self.fixture.glob(".meadeo-*"))}
            at_ack = observed()
            self.refused("write_file", "workspace_forbidden", workspaceId=wid, path=name, mode="rewrite", content="later")
            for role in ("client", "other-writer"):
                self.rpc("get_tool_result", {"call_id":cid}, role=role, error="call_not_found")
            self.get(self.admin_token, "/api/v1/calls/"+cid, expected=404)
            after = observed()
            state = db.execute("SELECT state,result FROM call_details WHERE call_id=?", (cid,)).fetchone()
            invalidated = events(self.agent_log, event="agent.workspace_forgotten", workspaceId=wid)
            # A revoked caller cannot see this result. The original device can
            # still attest which side of the mutation lock won, exactly once.
            durable = json.loads(state[1]) if state[1] is not None else None
            if after["file"] is None:
                require(state[0] == "failed" and durable == {"code":"workspace_registration_changed"},
                        "Retired registration should have refused the queued mutation")
            else:
                require(state[0] == "succeeded" and durable is not None and durable["beforeBytes"] is None
                        and durable["afterSha256"] == after["file"]["sha256"] == sha(b"queued")
                        and durable["afterBytes"] == after["file"]["bytes"], "Incorrect pre-revocation mutation receipt")
            delivered, = events(self.agent_log, event="agent.result", call_id=cid)
            sent, = events(self.log, event="call.dispatch", call_id=cid)
            require(at_ack == after and not after["staged"] and invalidated
                    and delivered["epoch"] == sent["epoch"] and delivered["requestId"] == sent["requestId"] == rid
                    and delivered["messageId"] == sent["messageId"], "Unconfirmed write barrier")
            self.results["inflightRevocation"] = {"response":withheld,"workspaceId":wid, "agentPid":agent.pid,
                "invalidationMessage":invalidated[-1]["messageId"], "atAck":at_ack,"after":after,"store":state}

    def unsupported_root(self, wid):
        initial = self.workspaces("get", "--id", wid)
        root = self.root_record(wid)
        counts = self.counts()
        denials = []
        for method, suffix, body in (("PATCH", "", {"permissions":["read"]}), ("POST", "/confirm-root", {})):
            status, headers, raw = fetch(self.base+"/api/v1/workspaces/"+wid+suffix, method=method,
                body=json.dumps(body).encode(), headers={"Content-Type":"application/json",
                                                         "Authorization":"Bearer "+self.admin_token})
            result = json.loads(raw)
            require(status == 409 and result["error"] == "root_identity_unsupported", "Legacy capability preflight")
            denials.append({"method":method, "status":status, "requestId":headers["X-Request-Id"], "response":result})
        require(initial == self.workspaces("get", "--id", wid) and root == self.root_record(wid)
                and counts == self.counts(), "Unsupported update changed approved registration or dispatched")
        return {"workspace":initial, "rootRecord":root, "denials":denials,"countsBeforeAfter":counts}

    def registry(self):
        req, headers = envelope("tools/list", {})
        with closing(self.connect()) as conn:
            conn.request("POST", "/mcp", json.dumps(req), {**headers, "Authorization":"Bearer "+self.credentials("client")["accessToken"]})
            with conn.getresponse() as response:
                rid = response.getheader("X-Request-Id")
                reply = read_response(response,req)
        self.raw.write(json.dumps({"method":"tools/list","rpcId":req["id"],"requestId":rid,"reply":reply})+"\n")
        names = [t["name"] for t in reply["result"]["tools"]]
        require(rid and set(SCHEMAS) <= set(names), "MCP tool registry")
        self.results["registry"] = {"rpcId":req["id"],"requestId":rid,"names":names}

    def root_record(self, wid):
        # Independent, read-only observation of the durable authority and audit event.
        uri = (self.server / "server.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM workspace_roots WHERE workspace_id=?", (wid,)).fetchone()
            return {"root": dict(row), "confirmEvents": db.execute(
                "SELECT count(*) FROM workspace_events WHERE workspace_id=? AND reason='root_confirmed'", (wid,)).fetchone()[0]}

    def upgrade_workspace(self, legacy, root):
        wid = legacy["workspaceId"]
        self.binding = {"workspaceId": wid, "deviceId": self.device}
        before = self.workspaces("get", "--id", wid)
        require(all(before[k] == v for k, v in legacy.items()) and before["rootStatus"] == "needs_confirmation",
                "Migration changed the legacy workspace or trusted its path")
        prior = self.root_record(wid)
        self.refused("write_file", "workspace_root_confirmation_required", path="unconfirmed", mode="rewrite", content="test")
        require(not (root / "unconfirmed").exists(), "Unconfirmed file appeared")
        self.workspaces("update", "--id", wid, "--label", "upgraded label")
        self.workspaces("update", "--id", wid, "--permissions", "read")
        self.workspaces("update", "--id", wid, "--permissions", "read,write")
        self.refused("read_file", "workspace_root_confirmation_required", path="unconfirmed")
        require(self.root_record(wid) == prior, "Update enrolled legacy root")
        self.results["confirmRefusals"] = []
        for role, code in (("reader", 401), ("other-admin", 404)):
            status, headers, body = fetch(self.base + "/api/v1/workspaces/" + wid + "/confirm-root",
                body=b"{}", headers={"Content-Type": "application/json",
                                     "Authorization": "Bearer " + self.credentials(role)["accessToken"]})
            self.results["confirmRefusals"].append({"role":role, "status":status, "requestId":headers["X-Request-Id"],
                                                   "error":json.loads(body)["error"]})
            require(status == code and self.root_record(wid) == prior, "Unauthorized root confirmation")
        row = self.workspaces("confirm-root", "--id", wid)
        durable = self.root_record(wid)
        observed = root.stat()
        require(row["rootStatus"] == "confirmed" and durable["confirmEvents"] == 1
                and json.loads(durable["root"]["root_identity"]) == [observed.st_dev, observed.st_ino],
                "Directory identity not confirmed")
        require(self.workspaces("confirm-root", "--id", wid) == row and self.root_record(wid) == durable,
                "Repeated root confirmation changed durable data")
        written = self.call("write_file", path="confirmed", mode="rewrite", content="upgraded")
        read = self.call("read_file", path="confirmed")
        require(read["content"] == "upgraded" and sha((root/"confirmed").read_bytes()) == written["afterSha256"],
                "Legacy file readback")
        self.results["legacyRoot"] = {"before":before, "pendingRecord":prior, "after":row,
                                     "confirmedRecord":durable, "write":written["call_id"], "read":read["call_id"]}

    def prior_confirmed_workspace(self, agent_cmd, server_cmd):
        source = self.root / "r3"
        source.mkdir()
        packed = subprocess.check_output(["git", "archive", R3, "meadeo_mcp"], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            tar.extractall(source, filter="data")
        root = self.root / "r3-workspace"
        root.mkdir()
        with running(server_cmd, source, self.log) as server:
            version = ready(server, self.base + "/readyz")
            with running(agent_cmd, source, self.agent_log) as agent:
                self.online(self.device)
                row = self.workspaces("add", "--device", self.device, "--path", str(root), "--permissions",
                                      "read,write", "--label", "previously confirmed")
                self.binding = {"deviceId": self.device, "workspaceId": row["workspaceId"]}
                written = self.call("write_file", path="trusted", mode="rewrite", content="original directory")
                self.workspaces("update", "--id", row["workspaceId"], "--permissions", "read")
                self.workspaces("update", "--id", row["workspaceId"], "--label", "display label")
        require(server.returncode == agent.returncode == 0, "Prior confirmed registration lifecycle")
        self.results["priorIdentified"] = {"commit":R3, "archiveSha256":sha(packed), "version":version,
            "workspaceId":row["workspaceId"], "write":written["call_id"], "afterSha256":written["afterSha256"],
            "serverExit":server.returncode, "agentExit":agent.returncode}
        return row["workspaceId"], root

    def execute_files(self):
        legacy = self.root/"m8"
        legacy.mkdir()
        archive = subprocess.check_output(["git","archive",BASE,"meadeo_mcp"],cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(legacy,filter="data")
        self.results["legacyAgent"] = {"commit":BASE,"archiveSha256":sha(archive)}
        self.provision(source=legacy)
        self.results["origin"] = self.base
        require(self.results["migration"]["schemaVersion"] == 5, "Accepted M8 schema")
        issuer_cmd = ["node", "issuer.mjs", str(self.formal)]
        old_cmd = [sys.executable,"-m","meadeo_mcp","--home",str(self.server),"server","serve"]
        agent_cmd = [sys.executable,"-m","meadeo_mcp","--home",str(self.root/"agent"),"agent","run"]
        old_root = self.root / "m8-workspace"
        old_root.mkdir()
        with running(issuer_cmd, self.deps, self.op/"issuer.log") as issuer:
            ready(issuer,self.issuer+"/.well-known/openid-configuration")
            with running(old_cmd, legacy, self.log) as old_server:
                old_version = ready(old_server, self.base+"/readyz")
                self.authorize("client", role="old")
                self.authorize("admin")
                paired = self.pair(source=legacy)
                with running(agent_cmd, legacy, self.agent_log) as old_agent:
                    # The old authorization lacks file scopes and remains valid for device discovery.
                    for _ in range(40):
                        if any(d["status"] == "online" and d["deviceId"] == paired for d in
                               self.rpc("list_devices", {}, role="old")["devices"]):
                            break
                        time.sleep(0.1)
                    legacy_row = self.workspaces("add", "--device", paired, "--path", str(old_root),
                                                 "--permissions", "read,write", "--label", "M8 registration")
        require(old_server.returncode == old_agent.returncode == 0 and legacy_row["status"] == "active", "M8 registration")
        self.results["priorM8"] = {"server":old_version, "registration":legacy_row, "serverExit":old_server.returncode,
                                   "agentExit":old_agent.returncode}
        for _ in range(2):
            cmd = [sys.executable, str(ROOT/"deploy/m3-issuer/provision.py"), "--issuer-home", str(self.op),
                   "--server-home", str(self.server), "--upgrade-files"]
            proc = subprocess.run(cmd, capture_output=True,text=True)
            require(proc.returncode == 0, "File scope policy upgrade")
            self.results["policyUpgrades"].append({"command":cmd,"exit":proc.returncode,"changes":json.loads(proc.stdout)["policyChanges"]})
        require([len(r["changes"]) for r in self.results["policyUpgrades"]] == [1,0], "Idempotent file policy")
        with running(issuer_cmd, self.deps, self.op/"issuer.log") as issuer:
            ready(issuer,self.issuer+"/.well-known/openid-configuration")
            r1 = self.root/"m5-r1"
            r1.mkdir()
            source = subprocess.check_output(["git","archive",R1,"meadeo_mcp"],cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(source)) as tar:
                tar.extractall(r1, filter="data")
            self.results["r1Migration"] = self.command("server", "server", "migrate", cwd=r1)
            with running(old_cmd, r1, self.log) as prior:
                old_build = ready(prior,self.base+"/readyz")["buildSha"]
                self.admin_token = self.credentials("admin")["accessToken"]
                self.authorize("admin", role="admin-basic", calls=False)
                self.authorize("other-admin")
                for role, options in (("client",["--files-read","--files-write"]), ("reader",["--files-read"]),
                                      ("writer",["--files-write"]), ("other-writer",["--files-write"])):
                    account = "other" if role == "other-writer" else "client"
                    status = self.command(role,"auth","login","--url",self.base,"--calls-read",*options,
                                          env=self.login_env(account,role))
                    self.results["principals"][role] = {k:status[k] for k in ("resource","scope","subjectHash")}
                    scopes = set(status["scope"].split())
                    require(("files:read" in scopes) == ("--files-read" in options)
                            and ("files:write" in scopes) == ("--files-write" in options)
                            and "calls:read" in scopes, "Granted file scopes")
                self.device = paired
                prior_fixture = self.root/"legacy-workspace"
                prior_fixture.mkdir()
                with running(agent_cmd, r1, self.agent_log) as prior_agent:
                    self.online(paired)
                    reg = self.workspaces("add","--device",paired,"--path",str(prior_fixture),
                                          "--permissions","read,write","--label","legacy result fixture")
                    self.binding = {"deviceId":paired,"workspaceId":reg["workspaceId"]}
                    self.call("write_file",path="example",content="context before",mode="rewrite")
                    old_edit = self.call("edit_block",file_path="example",old_string="before",new_string="after",
                                         expected_replacements=1)
                    require((prior_fixture/"example").read_bytes() == b"context after", "R1 independent readback")
            require(prior.returncode == prior_agent.returncode == 0, "R1 fixture services")
            self.results["oldResultFixture"] = {"commit":R1, "buildSha":old_build, "archiveSha256":sha(source),
                "serverExit":prior.returncode, "agentExit":prior_agent.returncode, "call_id":old_edit["call_id"]}
            prior_wid, prior_path = self.prior_confirmed_workspace(agent_cmd, old_cmd)
            upgrades = [self.command("server", "server", "migrate") for _ in range(2)]
            require([m["migration"] for m in upgrades] == ["upgraded", "verified"]
                    and all(m["schemaVersion"] == 9 and m["instanceId"] == old_version["instanceId"] for m in upgrades),
                    "V9 migration and verification")
            self.results["rootMigrations"] = upgrades
            with self.service_process() as service:
                self.registry()
                with running(agent_cmd, ROOT, self.agent_log) as agent:
                    self.online(paired)
                    self.device = paired
                    self.binding = {"deviceId":paired, "workspaceId":prior_wid}
                    migrated = self.workspaces("get", "--id", prior_wid)
                    durable = self.root_record(prior_wid)
                    st = prior_path.stat()
                    require(migrated["rootStatus"] == "confirmed" and durable["confirmEvents"] == 0 and
                            json.loads(durable["root"]["root_identity"]) == [st.st_dev, st.st_ino],
                            "Initial trusted identity not preserved on upgrade")
                    prior_read = self.call("read_file", path="trusted")
                    require(prior_read["sha256"] == self.results["priorIdentified"]["afterSha256"]
                            == sha((prior_path/"trusted").read_bytes()), "Migrated trusted read")
                    self.results["priorIdentified"].update(durable=durable, read=prior_read["call_id"])
                    self.upgrade_workspace(legacy_row, old_root)
                    self.rpc("get_tool_result", {"call_id":old_edit["call_id"]}, error="call_not_found")
                    self.workspaces("confirm-root", "--id", reg["workspaceId"])
                    row = self.workspaces("add","--device",paired,"--path",str(self.fixture),"--permissions","read,write",
                                          "--label","M5 acceptance")
                    require(row["status"] == "active" and row["canonicalRoot"] == str(self.fixture)
                            and row["permissions"] == ["read","write"], "Workspace registration")
                    require(row["rootStatus"] == "confirmed", "New workspace identity")
                    self.results["workspace"] = row
                    self.binding = {"deviceId":paired,"workspaceId":row["workspaceId"]}
                    self.files()
                    self.batch()
                    self.boundaries()
                    self.acl_fixture()
                    self.access_roles(old_edit["call_id"])
                    self.revoke_inflight(agent)
                    confirmed = self.async_result()
                self.results["agent"] = {"pid":agent.pid,"exit":agent.returncode}
                self.results["legacyProtocols"] = []
                m7 = self.root/"m7"
                m7.mkdir()
                with tarfile.open(fileobj=io.BytesIO(subprocess.check_output(["git","archive",M7,"meadeo_mcp"]))) as tar:
                    tar.extractall(m7, filter="data")
                for source, commit in ((m7, M7), (legacy, BASE), (r1, R1)):
                    with running(agent_cmd, source, self.agent_log) as old:
                        self.online(paired)
                        self.refused("read_file","file_tools_unsupported",path="sub/final")
                        guard = self.unsupported_root(legacy_row["workspaceId"])
                        info = self.rpc("get_device_info",{"deviceId":paired})
                        require(info["os"] == "Darwin" and len(events(self.agent_log,pid=old.pid,event="agent.receive",
                                call_id=info["call_id"])) == 1, "Legacy device remains usable")
                    require(old.returncode == 0, "Legacy device shutdown")
                    self.results["legacyProtocols"].append({"commit":commit,"pid":old.pid,"exit":old.returncode,
                                                            "guard":guard, "deviceInfoCall":info["call_id"]})
                with running(agent_cmd, ROOT, self.agent_log) as second:
                    self.online(paired)
                    self.workspaces("confirm-root", "--id", row["workspaceId"])
                    # Use a separate permission generation to keep the original
                    # async receipt available for the subsequent restart check.
                    restored_wid = legacy_row["workspaceId"]
                    proof = self.root_record(restored_wid)
                    changed = self.workspaces("update","--id",restored_wid,"--permissions","read")
                    require(changed["rootStatus"] == "confirmed" and self.root_record(restored_wid) == proof
                            and self.call("read_file",workspaceId=restored_wid,path="confirmed")["content"] == "upgraded",
                            "Authorized update after capable reconnect")
                    reconnected = self.call("read_file", path="sub/final")
                    require(reconnected["epoch"] > confirmed["epoch"] and reconnected["content"] == "alpha\ngamma\n",
                            "New epoch did not reconfirm the workspace")
                    cid = self.interrupted(service, second)
            with self.service_process():
                with running(agent_cmd, ROOT, self.agent_log):
                    self.online(paired)
                    legacy_after = self.call("read_file", workspaceId=legacy_row["workspaceId"], path="confirmed")
                    require(legacy_after["content"] == "upgraded"
                            and self.root_record(legacy_row["workspaceId"]) == self.results["legacyRoot"]["confirmedRecord"],
                            "Restart lost approved legacy identity")
                    self.results["legacyRoot"]["restartedRead"] = legacy_after["call_id"]
                    same = self.rpc("get_tool_result",{"call_id":confirmed["call_id"]})
                    require(same == confirmed and self.get(self.admin_token,"/api/v1/calls/"+same["call_id"]+"/events")["events"]
                            == self.results["ledger"][same["call_id"]]["events"], "Confirmed call across restart")
                    r = self.rpc("get_tool_result",{"call_id":cid})
                    history = self.get(self.admin_token,"/api/v1/calls/"+cid+"/events")["events"]
                    dispatch = events(self.log,event="call.dispatch",call_id=cid)
                    require(r["state"] == "reconciling" and r["result"] is None and len(dispatch) == 1
                            and history[-1]["state"] == "reconciling", "Unknown write was replayed or fabricated")
                    self.results["interrupted"].update(events=history, dispatch=dispatch,
                        receives=events(self.agent_log,event="agent.receive",call_id=cid),
                        replies=events(self.agent_log,event="agent.result",call_id=cid))
                    listing = self.rpc("list_remote_tool_calls",{"limit":1})
                    require(listing["hasMore"] and len(listing["calls"]) == 1 and listing["nextCursor"],"Call pagination")
                    self.workspaces("revoke","--id",self.binding["workspaceId"])
                    self.command("admin","ctl","--url",self.base,"workspaces","confirm-root",
                                 "--id",self.binding["workspaceId"],ok=False)
                    require(self.workspaces("get","--id",self.binding["workspaceId"])["status"] == "revoked",
                            "Confirmation restored revoked registration")
                    self.refused("read_file","workspace_forbidden",path="sub/final")
                    self.rpc("get_tool_result",{"call_id":confirmed["call_id"]},error="call_not_found")
                    self.get(self.admin_token,"/api/v1/calls/"+confirmed["call_id"],expected=404)
                    visible = self.rpc("list_remote_tool_calls",{})["calls"]
                    require(all(r.get("workspaceId") != self.binding["workspaceId"] for r in visible),"Revoked results listed")
        self.results["localRegistrations"] = events(self.agent_log, event="agent.workspace_binding")
        self.results["localInvalidations"] = events(self.agent_log, event="agent.workspace_forgotten")
        main = self.binding["workspaceId"]
        require(len({e["epoch"] for e in self.results["localRegistrations"] if e["workspaceId"] == main
                     and e["rootIdentity"] and not e["reason"]}) >= 2
                and any(e["workspaceId"] == main for e in self.results["localInvalidations"]),
                "Missing local binding lifecycle observations")
        self.results["issuer"] = {"pid":issuer.pid,"exit":issuer.returncode}
        self.results["finished"] = utc()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    opts = parser.parse_args()
    require(sys.platform == "darwin" and os.getenv("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8", "Platform/account")
    os.umask(0o077)
    evidence = opts.report.with_suffix(".rpc.jsonl.gz")
    with tempfile.TemporaryDirectory(prefix="m5-private-", dir=ROOT/"runtime") as private, gzip.open(evidence,"xt") as raw:
        run = FileRun(Path(private),raw)
        try:
            run.execute_files()
        finally:
            audit = {}
            keys = set("event pid at requestId call_id messageId revision deviceId workspaceId epoch tool operation "
                       "agentTime pending state code reason status acceptanceMs rootIdentity schemaVersion".split())
            for name, path in (("agent",run.agent_log),("server",run.log)):
                if path.is_file():
                    audit[name] = [{k:v for k,v in row.items() if k in keys} for row in events(path) if "event" in row]
            with gzip.open(opts.report.with_suffix(".audit.json.gz"),"xt") as out:
                json.dump(audit,out,separators=(",",":"))
            with opts.report.open("x") as stream:
                json.dump(run.results,stream,ensure_ascii=False,indent=2)
                stream.write("\n")
