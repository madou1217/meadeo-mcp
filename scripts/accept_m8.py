"""Exercise durable device calls against a disposable real Mac agent, server and OAuth issuer."""
import argparse
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
from unittest.mock import patch

from accept_m3 import ROOT, Run, free_origin, ready, require, running, save, utc
from accept_m4 import events
from meadeo_mcp.oauth import discovery, document, endpoint
from meadeo_mcp.oauth_client import browser_code
from meadeo_mcp.rpc import envelope, read_response, sse_result
from meadeo_mcp.server.config import build_info

LEGACY_AGENTS = {"M4": "d565044c666eec9ad170755fba4cfd5ef65c3ac9",
                 "M7": "b2bce694005e40043eb09b066ba6dc3af48e1edd"}


def public(value):
    if isinstance(value, list):
        return [public(item) for item in value]
    if isinstance(value, dict):
        clean = {k: public(v) for k, v in value.items() if k != "hostname"}
        if "hostname" in value:
            clean["hostnameSha256"] = hashlib.sha256(value["hostname"].encode()).hexdigest()
        return clean
    return value


class Acceptance(Run):
    def __init__(self, root):
        self.root = root
        self.deps = ROOT / "runtime/m3-deps"
        self.base, self.issuer = free_origin(), free_origin()
        while self.issuer == self.base:
            self.issuer = free_origin()
        self.server, self.op = root / "server", root / "issuer"
        self.server.mkdir()
        self.op.mkdir()
        self.log, self.agent_log = root / "service.log", root / "agent.log"
        self.formal = self.op / "issuer-v1.json"
        self.accounts = {role: {"username": role, "password": secrets.token_urlsafe(32)}
                         for role in ("client", "admin", "other", "other-admin")}
        self.results = {"requirement": "req_54113806f4fc66dc", "revision": 5, "started": utc(),
                        "build": build_info(), "commands": [], "observations": [], "servers": []}

    def command(self, role, *args, ok=True, env=None, cwd=ROOT):
        start = time.monotonic_ns()
        proc = subprocess.run([sys.executable, "-m", "meadeo_mcp", "--home", str(self.root / role), *args],
                              cwd=cwd, capture_output=True, text=True, timeout=30, env={**os.environ, **(env or {})})
        label = args[args.index("--method")+1] if "--method" in args else " ".join(args[:2])
        if args[0] == "ctl":
            label = " ".join(("ctl", *args[3:5]))
        rec = {"role": role, "operation": label, "exit": proc.returncode, "ms": (time.monotonic_ns()-start)/1e6}
        if "--id" in args:
            rec["targetId"] = args[args.index("--id")+1]
        self.results["commands"].append(rec)
        require(proc.returncode == (0 if ok else 1), f"{role} {label} rc={proc.returncode}")
        return json.loads(proc.stdout) if proc.stdout else None

    def provision(self, source=ROOT):
        # Create an isolated issuer policy once. All four sign-ins use the real browser flow.
        sys.path.insert(0, str(ROOT / "deploy/m3-issuer"))
        from provision import account
        users, clients = [], []
        for role, values in self.accounts.items():
            cid = "meadeo-ctl" if "admin" in role else "meadeo-rpc"
            user = account(**values, clients=[cid])
            if role == "client":
                self.owner = user["subject"]
            users.append(user)
        for cid, suffix, scope in (("meadeo-ctl", "/api/v1", "admin:manage"), ("meadeo-rpc", "/mcp", "devices:read")):
            clients.append({"id": cid, "resources": [{"uri": self.base + suffix, "scopes": [scope, "calls:read"]}]})
        save(self.formal, {"issuer": self.issuer, "clients": clients, "accounts": users,
                           "validator": {"id": "meadeo-validator", "secret": secrets.token_urlsafe(48)}})
        save(self.server / "server.json", {"schemaVersion": 1, "port": urlsplit(self.base).port, "issuer": self.issuer})
        proc = subprocess.run([sys.executable, str(ROOT / "deploy/m3-issuer/provision.py"), "--issuer-home",
                               str(self.op), "--server-home", str(self.server)], capture_output=True, timeout=15)
        self.results["commands"].append({"operation": "provision", "exit": proc.returncode})
        require(proc.returncode == 0, "Provision failed")
        self.results["migration"] = self.command("server", "server", "migrate", cwd=source)

    @contextmanager
    def service_process(self):
        with self.serve() as process:
            version = ready(process, self.base + "/readyz")
            require(version["buildSha"] == self.results["build"]["buildSha"], "Build mismatch")
            observed = {"pid": process.pid, "buildSha": version["buildSha"], "instanceId": version["instanceId"]}
            self.results["servers"].append(observed)
            yield process
        observed["exit"] = process.returncode
        expected = -signal.SIGKILL if observed.get("controlledCrash") else 0
        require(process.returncode == expected, "Server shutdown")

    def authorize(self, account, role=None, calls=True, only=False):
        role = role or account
        args = ["--admin"] if "admin" in account else []
        if calls:
            args.append("--calls-read-only" if only else "--calls-read")
        status = self.command(role, "auth", "login", "--url", self.base, *args, env=self.login_env(account, role))
        require(("calls:read" in status["scope"].split()) == calls, "Granted scope")
        if only:
            require(set(status["scope"].split()) - {"openid", "offline_access"} == {"calls:read"}, "Read-only grant")
        self.results.setdefault("principals", {})[role] = {k: status[k] for k in ("resource", "scope", "subjectHash")}

    def pair(self, source=ROOT):
        grant = self.root / "handoff" / "grant.json"
        grant.parent.mkdir()
        created = self.command("admin", "ctl", "--url", self.base, "devices", "create-pairing", "--name", "M8 Mac",
                               "--output", str(grant), env={"MEADEO_PAIRING_OWNER_SUBJECT": self.owner})
        paired = self.command("agent", "agent", "pair", "--url", self.base, "--pairing-file", str(grant), cwd=source)
        self.results["pairing"] = {**created, "deviceId": paired["deviceId"]}
        return paired["deviceId"]

    def rpc_call(self, role, name, arguments, failure=False):
        before = self.log.stat().st_size
        reply = self.command(role, "rpc", "--url", self.base, "--method", "tools/call", "--params-json",
                             json.dumps({"name": name, "arguments": arguments}), ok=not failure)
        rec = self.results["commands"][-1]
        rec.update(tool=name, arguments=arguments, rpcId=reply["id"])
        result = reply["result"]
        require(bool(result.get("isError")) == failure, "Tool result status")
        data = result["structuredContent"]
        with self.log.open("rb") as stream:
            stream.seek(before)
            audit = [json.loads(line) for line in stream if line.startswith(b"{")]
        requests = [row["requestId"] for row in audit if row.get("tool") == name
                    and row.get("event") in ("tool.execute", "tool.refused")]
        require(len(requests) == 1, "MCP request correlation")
        rec["requestId"] = requests[0]
        if data.get("call_id"):
            rec["originRequestId"] = data["requestId"]
        if "call_id" in data:
            rec["call_id"] = data["call_id"]
        return data

    def show(self, cid):
        return self.command("admin", "ctl", "--url", self.base, "calls", "show", "--id", cid)

    def registered_device(self, paired):
        registry = self.command("client", "rpc", "--url", self.base, "--method", "tools/list")["result"]["tools"]
        self.results["registry"] = [tool["name"] for tool in registry]
        schema = next(tool["inputSchema"] for tool in registry if tool["name"] == "get_device_info")
        self.results["registeredDeviceInput"] = schema
        require(schema["properties"]["async"]["type"] == "boolean" and "workspaceId" not in schema["properties"]
                and not schema["additionalProperties"], "Registered device tool schema")
        for _ in range(30):
            devices = self.rpc_call("client", "list_devices", {})["devices"]
            if len(devices) == 1 and devices[0]["status"] == "online":
                break
            time.sleep(0.1)
        device, = devices
        require(device["status"] == "online" and device["deviceId"] == paired, "Authorized paired device")
        self.device = device["deviceId"]
        self.results["device"] = device
        return device

    def calls(self, paired):
        device = self.registered_device(paired)
        require(device["agentEventTime"] is True, "Agent time capability")
        accepted = self.rpc_call("client", "get_device_info", {"deviceId": self.device, "async": True})
        invocation = self.results["commands"][-1]
        require(accepted["requestId"] == invocation["requestId"] and accepted["rpcId"] == invocation["rpcId"],
                "Durable call bound to its MCP invocation")
        self.cid = accepted["call_id"]
        require(accepted["state"] == "queued" and accepted["revision"] == 1, "Durable acceptance")
        for _ in range(15):
            result = self.rpc_call("client", "get_tool_result", {"call_id": self.cid})
            if result["state"] == "succeeded":
                break
            time.sleep(0.1)
        require(result["result"]["os"] == "Darwin" and result["epoch"] == device["epoch"]
                and result["revision"] == accepted["revision"] == 1, "Matched device result")
        repeat = self.rpc_call("client", "get_tool_result", {"call_id": self.cid})
        listed = self.rpc_call("client", "list_remote_tool_calls", {})["calls"]
        require(result == repeat == self.show(self.cid) and listed == [result], "Result reader agreement")
        self.confirmed = result
        sync = self.rpc_call("client", "get_device_info", {"deviceId": self.device})
        require(sync["state"] == "succeeded" and sync["revision"] == 1
                and sync["call_id"] != self.cid and sync["os"] == result["result"]["os"],
                "Bounded synchronous read")
        self.results.update(accepted=accepted, confirmed=public(result), synchronous=public(sync))
        self.correlations(result)
        self.correlations(self.show(sync["call_id"]))
        self.admin_wire = self.wire_grant("admin", only=True)
        base = "/api/v1/calls/" + self.cid
        require(self.get(self.admin_wire, base) == result and result in self.get(self.admin_wire, "/api/v1/calls")["calls"],
                "Same call in authorized REST reads")
        history = self.get(self.admin_wire, base + "/events")["events"]
        clocks = []
        for state, kind in (("acknowledged", "agent.ack"), ("succeeded", "agent.result")):
            event, = [row for row in history if row["state"] == state]
            ids = {k: result[k] for k in ("deviceId", "epoch", "call_id", "messageId", "requestId", "revision")}
            sent, = events(self.agent_log, event=kind, **ids)
            require(event["source"] == "agent" and event["detail"]["agentTime"] == sent["agentTime"]
                    and event["detail"]["epoch"] == ids["epoch"], "Device time differs from authenticated frame")
            clocks.append({"state": state, "seq": event["seq"], "source": event["source"], "agentEvent": kind,
                           "agentTime": sent["agentTime"], "serverTime": event["serverTime"], "epoch": ids["epoch"]})
        self.results["deviceClocks"] = clocks

    def legacy_calls(self, paired):
        device = self.registered_device(paired)
        require(device["agentEventTime"] is False, "Legacy channel capability")
        self.authorize("other")
        sync = self.rpc_call("client", "get_device_info", {"deviceId": paired})
        cid = sync["call_id"]
        row = self.rpc_call("client", "get_tool_result", {"call_id": cid})
        require(sync["os"] == row["result"]["os"] == "Darwin" and row["state"] == "succeeded"
                and row == self.show(cid) and row["epoch"] == device["epoch"], "Legacy sync result")
        self.correlations(row)
        token = self.wire_grant("admin")
        history = self.get(token, "/api/v1/calls/" + cid + "/events")["events"]
        require([e["state"] for e in history] == ["queued", "dispatching", "dispatched", "acknowledged", "succeeded"]
                and all(e["source"] == "server_observed_receipt" and e["serverTime"]
                        and "agentTime" not in e["detail"] and e["detail"]["epoch"] == row["epoch"]
                        for e in history[-2:]), "Server-observed legacy receipts")

        def counts():
            return [len(events(self.log, event="call.accepted")), len(events(self.log, event="call.dispatch")),
                    len(events(self.agent_log, event="agent.receive"))]

        before = counts()
        args = {"deviceId": paired, "async": True}
        denied = self.rpc_call("other", "get_device_info", args, failure=True)
        unsupported = self.rpc_call("client", "get_device_info", args, failure=True)
        after = counts()
        require(denied["code"] == "device_not_found" and unsupported["code"] == "agent_event_time_unsupported"
                and before == after and "call_id" not in unsupported, "Legacy pre-dispatch refusal")
        repeat = self.rpc_call("client", "get_device_info", {"deviceId": paired})
        require(repeat["state"] == "succeeded" and repeat["epoch"] == row["epoch"] and repeat["call_id"] != cid,
                "Legacy sync after refusal")
        self.results["legacy"] = {"confirmed": public(row), "events": history, "otherSubject": denied,
                                  "async": unsupported, "countsBefore": before, "countsAfter": after,
                                  "secondSync": public(repeat)}

    def correlations(self, row):
        ids = {k: row[k] for k in ("requestId", "call_id", "epoch", "deviceId", "messageId")}
        ids["revision"] = row["revision"]
        scoped = {}
        for source, path, kinds in (("server", self.log, ("call.dispatch", "call.result")),
                                    ("agent", self.agent_log, ("agent.receive", "agent.result"))):
            received = [e for e in events(path, **ids) if e["event"] in kinds]
            require([e["event"] for e in received] == list(kinds), source + " correlation")
            scoped[source] = [{k: e[k] for k in ("event", "at", "pid")} for e in received]
        self.results["observations"].append({"source": "read-only process event correlation", **ids, **scoped})
        accepted, = events(self.log, event="call.accepted", requestId=row["requestId"], call_id=row["call_id"])
        self.results["observations"][-1]["acceptanceMs"] = accepted["acceptanceMs"]

    def wire_grant(self, account, read=True, only=False):
        # Obtain a separate, freshly consented wire grant without opening a saved CLI credential.
        admin = "admin" in account
        role_scope = "admin:manage" if admin else "devices:read"
        scope = "calls:read" if only else role_scope + (" calls:read" if read else "")
        resource = self.base + ("/api/v1" if admin else "/mcp")
        meta = discovery(self.issuer)
        name = "wire-" + account + ("-read" if read else "-basic")
        with patch.dict(os.environ, self.login_env(account, name)):
            form, _ = browser_code(meta, resource, "meadeo-ctl" if admin else "meadeo-rpc",
                                   "openid offline_access " + scope)
        granted = document(endpoint(meta, "token_endpoint"), form=form)
        require(set(scope.split()) == set(granted["scope"].split()) - {"openid", "offline_access"}, "Wire grant scope")
        return granted["access_token"]

    def connect(self):
        address = urlsplit(self.base)
        return http.client.HTTPConnection(address.hostname, address.port, timeout=5)

    def get(self, token, path, expected=200, *, accept="application/json"):
        start = time.monotonic_ns()
        conn = self.connect()
        try:
            conn.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": accept})
            response = conn.getresponse()
            data = json.load(response)
            self.results["commands"].append({"operation": "GET", "path": path, "accept": accept, "http": response.status,
                "requestId": response.getheader("X-Request-Id"), "ms": (time.monotonic_ns()-start)/1e6})
            require(response.status == expected, f"GET {path} returned {response.status}")
            return data
        finally:
            conn.close()

    def stream(self, token, path):
        start = time.monotonic_ns()
        conn = self.connect()
        conn.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": "text/event-stream"})
        reply = conn.getresponse()
        require(reply.status == 200 and reply.getheader("Content-Type").startswith("text/event-stream"), "SSE open")
        self.results["commands"].append({"operation": "GET product SSE", "path": path, "http": reply.status,
            "requestId": reply.getheader("X-Request-Id"), "openMs": (time.monotonic_ns()-start)/1e6})
        return conn, reply

    @staticmethod
    def next_frame(reply):
        lines = {}
        while True:
            raw = reply.readline(65536)
            require(bool(raw), "Unexpected stream EOF")
            line = raw.decode().rstrip("\r\n")
            if not line:
                if lines:
                    return lines
            elif ":" in line:
                key, _, val = line.partition(":")
                if key:
                    lines[key] = val.lstrip()

    def cursor_checks(self):
        base = "/api/v1/calls/" + self.cid
        path = base + "/events"
        self.client_wire = self.wire_grant("client")
        # curl consumes only the owner-private header file produced by this new consent.
        header = self.root / "curl-header"
        with header.open("x") as out:
            out.write("Authorization: Bearer " + self.admin_wire + "\n")
        start = time.monotonic_ns()
        try:
            proc = subprocess.run(["curl", "-q", "--fail", "--silent", "--show-error", "--noproxy", "*", "--header",
                                   "@" + str(header), self.base + path + "?after=0&limit=1"], capture_output=True, timeout=5)
        finally:
            header.unlink()
        self.results["commands"].append({"operation": "curl call events", "after": 0, "limit": 1,
                                         "exit": proc.returncode, "ms": (time.monotonic_ns()-start)/1e6})
        require(proc.returncode == 0, "curl event page")
        first = json.loads(proc.stdout)
        k = first["nextAfter"]
        require(first["hasMore"] and first["truncated"] and len(first["events"]) == 1, "Non-final first page")
        conn, reply = self.stream(self.admin_wire, path + "?after=0")
        rid = reply.getheader("X-Request-Id")
        with reply, closing(conn):
            frame = self.next_frame(reply)
            require(frame["event"] == "call" and int(frame["id"]) == k
                    and json.loads(frame["data"]) == first["events"][0], "First subscription event")
        closed = time.time_ns()
        full = self.get(self.admin_wire, path)["events"]
        query = f"?after={k}&limit=2"
        with_connection, reply = self.stream(self.admin_wire, path + query)
        with reply, closing(with_connection):
            batch = [json.loads(self.next_frame(reply)["data"]) for _ in range(2)]
            end = self.next_frame(reply)
            require(end["event"] == "page" and json.loads(end["data"])["reason"] == "limit", "SSE page boundary")
        second = self.get(self.admin_wire, path + query)
        repeated = self.get(self.admin_wire, path + query)
        remaining = self.get(self.admin_wire, path + "?after=" + str(second["nextAfter"]))
        require(second == repeated and second["events"] == batch and batch[0]["seq"] == k+1, "Exclusive replay")
        merged = first["events"] + batch + remaining["events"]
        require(merged == full and [r["seq"] for r in full] == list(range(1, len(full)+1))
                and all(r["call_id"] == self.cid and r["revision"] == 1 and r["type"] == r["state"] for r in full),
                "Gapless single-execution sequence")
        states = [r["state"] for r in full]
        require(states == ["queued", "dispatching", "dispatched", "acknowledged", "succeeded"]
                and all(e["detail"].get("agentTime") for e in full[-2:])
                and full[-1]["detail"]["resultSha256"] == self.confirmed["resultSha256"], "Authenticated receipt history")
        self.full = full
        self.results["cursor"] = {"observerRequestId": rid, "closedAtNs": closed, "after": k,
             "resumed": [r["seq"] for r in batch], "samePage": [r["seq"] for r in repeated["events"]],
             "remaining": [r["seq"] for r in remaining["events"]], "firstPageTruncated": first["truncated"],
             "events": full, "endFrame": json.loads(end["data"])}
        require(self.get(self.admin_wire, base) == self.confirmed and self.confirmed in
                self.get(self.admin_wire, "/api/v1/calls")["calls"], "Authorized REST result and list")
        for query in ("after=-1", "after=9223372036854775808", "limit=0", "after=1&after=2"):
            require(self.get(self.admin_wire, path + "?" + query, 400)["error"] == "invalid_call_page",
                    "Invalid event cursor or limit")

    def acl_checks(self):
        base = "/api/v1/calls/" + self.cid
        before = len(events(self.log, event="call.dispatch"))
        for account, role, scope in (("other", "other", True), ("client", "basic", False)):
            self.authorize(account, role, calls=scope, only=scope)
            result = self.rpc_call(role, "get_tool_result", {"call_id": self.cid}, failure=True)
            require("result" not in result and not result.get("call_id"), "Denied detail payload")
            listing = self.rpc_call(role, "list_remote_tool_calls", {}, failure=not scope)
            if scope:
                require(result["code"] == "call_not_found" and listing["calls"] == [], "Other subject filtered")
            self.results.setdefault("refusals", []).append({"role": role, "detail": result, "list": listing})
        for account, read, code in (("other-admin", True, 404), ("admin", False, 403), ("client", True, 401)):
            token = self.client_wire if account == "client" else self.wire_grant(account, read, only=read)
            for suffix in ("", "/events?after=0"):
                denied = self.get(token, base + suffix, code)
                require("events" not in denied and "result" not in denied, "Denied REST content")
            denied = self.get(token, base + "/events?after=0", code, accept="text/event-stream")
            require("events" not in denied and "result" not in denied, "Denied event subscription")
            listing = self.get(token, "/api/v1/calls", 200 if code == 404 else code)
            if code == 404:
                require(listing["calls"] == [], "Other manager filtered")
        for name, args in (("get_tool_result", {"call_id": self.cid}), ("list_remote_tool_calls", {})):
            msg, headers = envelope("tools/call", {"name": name, "arguments": args})
            start = time.monotonic_ns()
            with closing(self.connect()) as conn:
                conn.request("POST", "/mcp", json.dumps(msg), {**headers, "Authorization": "Bearer " + self.admin_wire})
                with conn.getresponse() as reply:
                    body = json.load(reply)
                    require(reply.status == 401 and "result" not in body, "Management audience at MCP")
                    self.results["commands"].append({"operation": "management audience at MCP", "tool": name,
                        "http": reply.status, "requestId": reply.getheader("X-Request-Id"), "rpcId": msg["id"],
                        "ms": (time.monotonic_ns() - start) / 1e6})
        after = len(events(self.log, event="call.dispatch"))
        require(after == before, "Reader caused dispatch")
        self.results["aclDispatchCounts"] = [before, after]

    def reader_checks(self):
        before = len(events(self.log, event="call.dispatch"))
        self.authorize("client", "reader", only=True)
        refreshed = self.command("reader", "auth", "refresh", "--url", self.base)
        require(set(refreshed["scope"].split()) - {"openid", "offline_access"} == {"calls:read"}, "Refresh scope")
        detail = self.rpc_call("reader", "get_tool_result", {"call_id": self.cid})
        listing = self.rpc_call("reader", "list_remote_tool_calls", {})
        require(detail == self.confirmed and detail in listing["calls"], "Owner with calls:read only")
        reader = self.wire_grant("client", only=True)
        for method, params in (("server/discover", {}), ("tools/list", {}),
                               ("tools/call", {"name": "server_info", "arguments": {}}),
                               ("tools/call", {"name": "list_devices", "arguments": {}}),
                               ("tools/call", {"name": "get_device_info", "arguments": {"deviceId": self.device}})):
            msg, headers = envelope(method, params)
            with closing(self.connect()) as conn:
                conn.request("POST", "/mcp", json.dumps(msg), {**headers, "Authorization": "Bearer " + reader})
                with conn.getresponse() as reply:
                    body = sse_result(reply, None) if reply.headers.get_content_type() == "text/event-stream" else json.load(reply)
                    require(body.get("error", {}).get("code") == -32003 and "result" not in body, "Non-reader operation")
                    self.results["commands"].append({"operation": method, "tool": params.get("name"), "http": reply.status,
                        "error": body["error"]["code"], "requestId": reply.getheader("X-Request-Id"), "rpcId": msg["id"]})
        self.authorize("admin", "read-admin", only=True)
        require(self.command("read-admin", "ctl", "--url", self.base, "calls", "show", "--id", self.cid) == detail,
                "Management CLI with calls:read only")
        self.get(self.admin_wire, "/api/v1/config/logLevel", 403)
        require(len(events(self.log, event="call.dispatch")) == before, "Read-only grants caused dispatch")

    def revoke_observer(self):
        path = "/api/v1/calls/" + self.cid + "/events"
        seq = self.full[-1]["seq"]
        conn, reply = self.stream(self.admin_wire, path + "?after=" + str(seq-1))
        with reply, closing(conn):
            require(json.loads(self.next_frame(reply)["data"]) == self.full[-1], "Authorized before revocation")
            revoked = self.command("admin", "ctl", "--url", self.base, "devices", "revoke-device", "--id", self.device)
            require(revoked["revoked"], "Device revocation")
            end = self.next_frame(reply)
            reason = json.loads(end["data"])
            require(end["event"] == "end" and reason["status"] == 404 and reason["nextAfter"] == seq,
                    "Open observer rechecked its ACL")
        require(self.get(self.admin_wire, path, 404)["error"] == "call_not_found", "Revoked REST ACL")
        self.results["subscriptionRevocation"] = {"deviceId": self.device, "after": seq, "end": reason}

    def close_request_stream(self):
        attempts = self.results.setdefault("requestStreamClosures", [])
        for _ in range(3):
            msg, headers = envelope("tools/call", {"name": "get_device_info", "arguments": {"deviceId": self.device},
                                                    "_meta": {"progressToken": "observe-acceptance"}})
            with closing(self.connect()) as conn:
                conn.request("POST", "/mcp", json.dumps(msg), {**headers, "Authorization": "Bearer " + self.client_wire})
                with conn.getresponse() as reply:
                    require(reply.status == 200 and reply.headers.get_content_type() == "text/event-stream",
                            "MCP request response stream")
                    rid = reply.getheader("X-Request-Id")
                    notification = {}
                    for _ in range(4):
                        frame = self.next_frame(reply)
                        if frame.get("data"):
                            notification = json.loads(frame["data"])
                            break
                    require(notification.get("method") == "notifications/progress", "MCP acceptance notification")
                    params = notification["params"]
                    match = re.fullmatch("Accepted call ([0-9a-f]{32})", params["message"])
                    require(match and params["progressToken"] == "observe-acceptance", "Committed handle in progress")
                    cid = match[1]
                    conn.sock.shutdown(socket.SHUT_RDWR)
            closed = time.time_ns()
            deadline = time.monotonic() + 8
            while True:
                result = self.rpc_call("client", "get_tool_result", {"call_id": cid})
                if result["state"] == "succeeded":
                    break
                require(time.monotonic() < deadline, "Detached call did not confirm")
            full = self.get(self.admin_wire, "/api/v1/calls/" + cid + "/events")["events"]
            require(result["requestId"] == rid and result["rpcId"] == msg["id"]
                    and full[-1]["state"] == "succeeded" and result["revision"] == 1, "Detached call binding")
            self.correlations(result)
            confirmed = datetime.fromisoformat(full[-1]["serverTime"]).timestamp()
            attempts.append({"call_id": cid, "rpcId": msg["id"], "requestId": rid, "transport": "POST /mcp",
                "clientClosedNs": closed, "confirmedAt": full[-1]["serverTime"], "resultSha256": result["resultSha256"],
                "confirmedAfterClose": confirmed > closed / 1e9})
            if attempts[-1]["confirmedAfterClose"]:
                return
        raise RuntimeError("No request-stream close before confirmation observed")

    def interrupt_after_dispatch(self, process):
        arguments = {"deviceId": self.device, "async": True}
        msg, headers = envelope("tools/call", {"name": "get_device_info", "arguments": arguments})
        start = time.monotonic()
        with closing(self.connect()) as conn:
            conn.request("POST", "/mcp", json.dumps(msg), {**headers, "Authorization": "Bearer " + self.client_wire})
            with conn.getresponse() as response:
                rid = response.getheader("X-Request-Id")
                accepted = read_response(response, msg)["result"]["structuredContent"]
        elapsed = 1000 * (time.monotonic() - start)
        cid = accepted["call_id"]
        require(accepted["state"] == "queued" and accepted["requestId"] == rid, "Crash probe acceptance")
        deadline = time.monotonic() + 5
        while not events(self.log, event="call.dispatch", call_id=cid, requestId=rid):
            require(time.monotonic() < deadline, "Crash probe dispatch deadline")
            time.sleep(0.001)
        process.kill()
        process.wait(5)
        self.results["servers"][-1]["controlledCrash"] = True
        # Independent read-only observation with the disposable service stopped.
        uri = (self.server / "server.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            state, message, epoch = db.execute("SELECT state,message_id,epoch FROM call_details WHERE call_id=?",
                                               (cid,)).fetchone()
            seq = db.execute("SELECT seq,revision,type FROM events WHERE call_id=? ORDER BY seq", (cid,)).fetchall()
        self.results["interruption"] = {"call_id": cid, "requestId": rid, "rpcId": msg["id"], "deviceId": self.device,
             "messageId": message, "epoch": epoch, "revision": accepted["revision"], "acceptResponseMs": elapsed,
             "stoppedStoreState": state, "stoppedStoreEvents": seq, "serverExit": process.returncode}

    def restart_checks(self):
        primary = self.show(self.cid)
        path = "/api/v1/calls/" + self.cid + "/events"
        full = self.get(self.admin_wire, path)["events"]
        require(primary == self.confirmed == self.rpc_call("client", "get_tool_result", {"call_id": self.cid})
                and full == self.full, "Confirmed record or events changed across restart")
        old_server, new_server = self.results["servers"]
        require(old_server["pid"] != new_server["pid"] and old_server["instanceId"] == new_server["instanceId"],
                "Distinct processes on one durable instance")
        deadline = time.monotonic() + 10
        while True:
            device, = self.rpc_call("client", "list_devices", {})["devices"]
            if device["deviceId"] == self.device and device["status"] == "online" and device["epoch"] > primary["epoch"]:
                break
            require(time.monotonic() < deadline, "Agent reconnect deadline")
            time.sleep(0.1)
        probe = self.results["interruption"]
        cid = probe["call_id"]
        readback = self.show(cid)
        history = self.get(self.admin_wire, "/api/v1/calls/" + cid + "/events")["events"]
        known = probe["stoppedStoreState"] == "succeeded"
        if known:
            require(readback["state"] == "succeeded" and readback["result"] is not None, "Confirmed crash probe")
        else:
            require(probe["stoppedStoreState"] in ("dispatched", "acknowledged")
                    and readback["state"] == "reconciling" and readback["result"] is None
                    and history[-1]["state"] == "reconciling", "Unconfirmed crash probe")
        ids = {k: probe[k] for k in ("requestId", "messageId", "call_id", "epoch", "deviceId", "revision")}
        dispatches = events(self.log, event="call.dispatch", call_id=cid)
        received = events(self.agent_log, event="agent.receive", **ids)
        replies = events(self.agent_log, event="agent.result", **ids)
        require(len(dispatches) == 1 and dispatches[0]["pid"] == old_server["pid"]
                and len(events(self.agent_log, event="agent.receive", call_id=cid)) == len(received) <= 1,
                "Restart caused redispatch")
        probe.update(recovered=public(readback), events=history, agentReceives=len(received), agentReplies=len(replies),
                     dispatchPids=[d["pid"] for d in dispatches], unconfirmedWindowObserved=not known)
        self.results["restart"] = {"call_id": self.cid, "epochAfterReconnect": device["epoch"],
            "confirmed": public(primary), "events": full}

    def execute(self, through, legacy):
        source = ROOT
        if legacy:
            commit = LEGACY_AGENTS[legacy]
            source = self.root / legacy
            source.mkdir()
            archive = subprocess.check_output(["git", "archive", commit, "meadeo_mcp"], cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                tar.extractall(source, filter="data")
            self.results["agentSource"] = {"commit": commit, "archiveSha256": hashlib.sha256(archive).hexdigest(),
                "build": json.loads(subprocess.check_output([sys.executable, "-c",
                    "import json; from meadeo_mcp.server.config import build_info; print(json.dumps(build_info()))"],
                    cwd=source))}
        self.provision()
        with running(["node", "issuer.mjs", str(self.formal)], self.deps, self.op / "issuer.log") as issuer:
            ready(issuer, self.issuer + "/.well-known/openid-configuration")
            with ExitStack() as services:
                with self.service_process() as process:
                    self.authorize("client")
                    self.authorize("admin")
                    paired = self.pair(source)
                    agent = services.enter_context(running([sys.executable, "-m", "meadeo_mcp", "--home",
                        str(self.root / "agent"), "agent", "run"], source, self.agent_log))
                    if legacy:
                        self.legacy_calls(paired)
                    else:
                        self.calls(paired)
                    if through >= 3:
                        self.cursor_checks()
                    if through in (3, 5):
                        self.reader_checks()
                        self.acl_checks()
                    if through in (3, 5):
                        self.close_request_stream()
                    if through == 3:
                        self.revoke_observer()
                    if through >= 4:
                        self.interrupt_after_dispatch(process)
                if through >= 4:
                    with self.service_process():
                        self.restart_checks()
                        if through == 5:
                            self.revoke_observer()
            self.results["agent"] = {"pid": agent.pid, "exit": agent.returncode}
        self.results["issuer"] = {"pid": issuer.pid, "exit": issuer.returncode}
        self.results["finished"] = utc()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--through", type=int, choices=(2, 3, 4, 5), default=5)
    mode.add_argument("--legacy-agent", choices=LEGACY_AGENTS)
    mode.add_argument("--upgrade-policy", choices=LEGACY_AGENTS)
    mode.add_argument("--pre-dispatch-crash", action="store_true")
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8",
            "Execution account or platform mismatch")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT / "runtime", prefix="m8-private-") as folder:
        run = Acceptance(Path(folder))
        try:
            if args.upgrade_policy or args.pre_dispatch_crash:
                from m8_upgrade_checks import crash_before_dispatch, legacy_upgrade
                if args.upgrade_policy:
                    legacy_upgrade(run, args.upgrade_policy, LEGACY_AGENTS[args.upgrade_policy])
                else:
                    crash_before_dispatch(run)
                run.results["finished"] = utc()
            else:
                run.execute(2 if args.legacy_agent else args.through, args.legacy_agent)
        finally:
            with args.report.open("x") as output:
                json.dump(public(run.results), output, indent=2)
                output.write("\n")


if __name__ == "__main__":
    main()
