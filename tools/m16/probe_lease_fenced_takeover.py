#!/usr/bin/env python3
"""R20 real-service takeover probe for the old-epoch lease_fenced race.

Only the harness performs lifecycle, OAuth fixture, target confirmation and
read-only observation. Every device read/write/search action goes through the
real MCP endpoint and the real Mac agent. No frames are injected or rewritten.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY, ROOT, WebAuthnFixture, free_origin, save_json
from tools.m16.probe_concurrency20 import McpClient, Metrics, call_retry, merge_terminal, payload_of


TARGET_PAD = "x" * 6000
LANE_COUNT = 8
TERMINAL_STATES = {"succeeded", "failed", "reconciling", "unknown"}
RETRYABLE = {"capacity_exhausted", "device_busy", "projection_busy", "projection_changed"}


def utc_iso(ts: float | None = None) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc).isoformat()


def parse_iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


class R20Harness(LiveHarness):
    """LiveHarness variant with an isolated backend behind a transparent relay.

    The public server origin is the relay while the listener stays on a
    separate loopback backend port. The relay forwards bytes verbatim and can
    hold one real agent's TCP connection without changing Host, Origin or frames.
    """

    def __init__(self, label: str):
        os.umask(0o077)
        self.tag = secrets.token_hex(4)
        self.label = label
        self.live = ROOT / "runtime/m16-r20" / f"{label}-{self.tag}"
        self.evidence = self.live / "evidence"
        self.live.mkdir(mode=0o700, parents=True)
        self.evidence.mkdir(mode=0o700, parents=True)
        for name in ("server", "issuer", "admin", "client", "deps", "handoff"):
            path = self.live / name
            path.mkdir(mode=0o700, parents=True)
        self.agent_home = self.live / "agent"
        self.ws = self.live / "ws"
        (self.ws / "shared").mkdir(mode=0o700, parents=True)
        (self.ws / "seed.txt").write_text("seed-token\n")
        (self.ws / "shared" / "anchor.txt").write_text("shared-anchor\n")
        self.backend, self.issuer = free_origin(), free_origin()
        while self.issuer == self.backend:
            self.issuer = free_origin()
        self.relay = TcpGateRelay(self.backend.rsplit("//", 1)[1])
        self.base = self.relay.origin
        while self.issuer == self.base:
            self.issuer = free_origin()
        self.procs: list[tuple[str, subprocess.Popen, object]] = []
        self.authenticators: dict[str, WebAuthnFixture] = {}
        self.accounts = {
            "member": {"username": "member", "password": secrets.token_urlsafe(24)},
            "admin": {"username": "admin", "password": secrets.token_urlsafe(24)},
        }
        self.extra_policy = {"clients": [], "accounts": [], "attachments": []}
        self.summary = {"label": label, "tag": self.tag, "base": self.base, "issuer": self.issuer,
                        "steps": [], "observations": {},
                        "driver": "tools/m16/probe_lease_fenced_takeover.py"}
        for name in ("issuer.mjs", "storage.py"):
            shutil.copyfile(ROOT / "deploy/m3-issuer" / name, self.live / "deps" / name)
        shutil.copyfile(ROOT / "scripts/m3-browser.mjs", self.live / "deps" / "m3-browser.mjs")
        (self.live / "deps" / "node_modules").symlink_to(ROOT / "runtime/m3-deps/node_modules")
        save_json(self.live / "server" / "server.json",
                  {"schemaVersion": 1, "host": "127.0.0.1",
                   "port": int(self.backend.rsplit(":", 1)[1]),
                   "externalOrigin": self.base, "issuer": self.issuer})

    def setup_device(self) -> None:
        result = self.setup_device_for(self.live / "client", self.agent_home, self.ws, label="a")
        self.device, self.workspace, self.agent_proc = result["deviceId"], result["workspaceId"], result["agent_proc"]
        self.summary["deviceId"] = self.device
        self.summary["workspaceId"] = self.workspace

    def http_request(self, method: str, path: str, payload=None, headers: dict | None = None,
                     token: str | None = None, timeout: float = 10) -> tuple[int, dict | str]:
        """Send MCP directly to the isolated backend while preserving its public Host.

        The transparent relay is reserved for the two real agent WebSocket
        connections, so holding relay connections cannot also hold MCP clients.
        Admin, OAuth and readiness probes continue through the relay origin.
        """
        if path == "/mcp":
            url = urlsplit(self.backend)
            host_header = urlsplit(self.base).netloc
        else:
            url = urlsplit(self.base)
            host_header = url.netloc
        body = None if payload is None else (payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        req_headers = {"Host": host_header, "Content-Type": "application/json"}
        req_headers.update(headers or {})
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


class TcpGateRelay:
    """Transparent TCP relay; it never parses or rewrites bytes.

    Connections pass through immediately by default. hold_next(n) makes the next
    n accepted connections wait before opening their upstream socket; hold_all()
    holds every connection accepted before release(). release() wakes them. All
    bytes are forwarded verbatim after the gate opens.
    """

    def __init__(self, target: str):
        host, _, port = target.rsplit(":", 2)[0], None, target.rsplit(":", 1)[1]
        self.target_host = host
        self.target_port = int(port)
        self.records: list[dict] = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._closing = threading.Event()
        self._hold_remaining = 0
        self._hold_all = False
        self._loop = asyncio.new_event_loop()
        self._gate: asyncio.Event | None = None
        self._server: asyncio.AbstractServer | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._handlers: set[asyncio.Task] = set()
        self.port = 0
        self._thread = threading.Thread(target=self._run, name="m16-r20-relay", daemon=True)
        self._thread.start()
        if not self._ready.wait(5):
            raise RuntimeError("relay did not start")

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._gate = asyncio.Event()
        self._loop.run_until_complete(self._start())
        self._ready.set()
        self._loop.run_forever()

    async def _start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        rec = {"acceptedAt": time.time(), "upstreamOpenedAt": None, "releasedAt": None,
               "gated": False, "c2sBytes": 0, "s2cBytes": 0, "closedAt": None}
        with self._lock:
            self.records.append(rec)
        try:
            held = False
            with self._lock:
                if self._hold_all:
                    held = True
                elif self._hold_remaining > 0:
                    self._hold_remaining -= 1
                    held = True
            if held:
                rec["gated"] = True
                await self._gate.wait()
                rec["releasedAt"] = time.time()
            if self._closing.is_set():
                return
            up_reader, up_writer = await asyncio.open_connection(self.target_host, self.target_port)
            rec["upstreamOpenedAt"] = time.time()
            self._writers.update({writer, up_writer})

            async def pump(src, dst, key):
                total = 0
                try:
                    while True:
                        chunk = await src.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        rec[key] = total
                        dst.write(chunk)
                        await dst.drain()
                except (ConnectionError, asyncio.CancelledError, OSError):
                    pass
                finally:
                    rec[key] = total
                    try:
                        dst.close()
                    except OSError:
                        pass

            await asyncio.gather(pump(reader, up_writer, "c2sBytes"),
                                 pump(up_reader, writer, "s2cBytes"), return_exceptions=True)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            rec["closedAt"] = time.time()
            try:
                writer.close()
            except OSError:
                pass
            if task is not None:
                self._handlers.discard(task)

    def release(self) -> None:
        def fire() -> None:
            with self._lock:
                self._hold_all = False
                self._hold_remaining = 0
            if self._gate is not None:
                self._gate.set()

        self._loop.call_soon_threadsafe(fire)

    def hold_next(self, count: int = 1) -> None:
        done = threading.Event()

        def arm() -> None:
            with self._lock:
                self._hold_remaining += int(count)
            if self._gate is not None:
                self._gate.clear()
            done.set()

        self._loop.call_soon_threadsafe(arm)
        if not done.wait(2):
            raise RuntimeError("relay hold_next was not armed")

    def hold_all(self) -> None:
        done = threading.Event()

        def arm() -> None:
            with self._lock:
                self._hold_all = True
                self._hold_remaining = 0
            if self._gate is not None:
                self._gate.clear()
            done.set()

        self._loop.call_soon_threadsafe(arm)
        if not done.wait(2):
            raise RuntimeError("relay hold_all was not armed")

    def gated_count(self) -> int:
        with self._lock:
            return sum(1 for record in self.records if record.get("gated"))

    def accepted_count(self) -> int:
        with self._lock:
            return len(self.records)

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.records]

    def close(self) -> None:
        self._closing.set()
        self.release()

        async def shutdown() -> None:
            for writer in list(self._writers):
                try:
                    writer.close()
                except OSError:
                    pass
            for task in list(self._handlers):
                task.cancel()
            if self._server is not None:
                self._server.close()
                try:
                    await asyncio.wait_for(self._server.wait_closed(), 2)
                except (TimeoutError, OSError):
                    pass

        try:
            asyncio.run_coroutine_threadsafe(shutdown(), self._loop).result(4)
        except Exception:
            pass
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(3)
        try:
            self._loop.close()
        except RuntimeError:
            pass


def parse_audit(path: Path) -> list[dict]:
    events: list[dict] = []
    if not path.exists():
        return events
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and isinstance(row.get("event"), str):
                events.append(row)
    return events


EVENT_KEYS = (
    "event", "at", "pid", "call_id", "requestId", "messageId", "deviceId", "epoch", "revision",
    "reason", "detail", "error", "operation", "tool", "workspaceId", "workspaceRevision",
    "leaseExpiresAt", "originalEpoch", "status", "action", "state", "kind",
)


def sanitized_event(row: dict) -> dict:
    out = {}
    for key in EVENT_KEYS:
        if key in row and isinstance(row[key], (str, int, float, bool)) or row.get(key) is None:
            if key in row:
                out[key] = row[key]
    if "at" in out:
        out["atIso"] = utc_iso(float(out["at"]))
    return out


def filter_events(events: list[dict], *, call_ids: set[str] | None = None,
                  epoch: int | None = None, device: str | None = None) -> list[dict]:
    out = []
    for row in events:
        if row.get("event") in ("call.dispatch", "call.accepted", "call.dispatch_error",
                                "call.exchange_error", "call.invalidated", "call.released",
                                "call.result_validation", "call.discarded", "call.result",
                                "call.receipt_duplicate", "device.connected", "device.disconnected",
                                "device.heartbeat", "agent.connected", "agent.receive", "agent.ack",
                                "agent.result_saved", "agent.result", "agent.result_unconfirmed",
                                "agent.disconnected", "agent.auth_refused", "agent.receipt_lookup"):
            if call_ids is not None and row.get("call_id") not in call_ids and row.get("event") not in (
                    "device.connected", "device.disconnected", "device.heartbeat", "agent.connected",
                    "agent.disconnected", "agent.auth_refused"):
                continue
            if epoch is not None and row.get("epoch") != epoch and row.get("event") not in (
                    "device.connected", "device.disconnected", "agent.connected",
                    "agent.disconnected", "agent.auth_refused"):
                continue
            if device is not None and row.get("deviceId") not in (None, device):
                continue
            out.append(sanitized_event(row))
    out.sort(key=lambda item: item.get("at", 0) if isinstance(item.get("at"), (int, float)) else 0)
    return out


def safe_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        return {"rawType": type(payload).__name__}
    out = {}
    for key in ("call_id", "callId", "state", "code", "error", "requestId", "messageId", "epoch",
                "revision", "deviceId", "workspaceId", "path", "size", "sha256", "afterSha256",
                "beforeSha256", "search_id", "searchState", "reason", "retryAfter", "resource",
                "quota", "queue", "nextAction", "manualReview"):
        if key in payload and isinstance(payload[key], (str, int, float, bool)) or payload.get(key) is None:
            if key in payload:
                out[key] = payload[key]
    if isinstance(payload.get("result"), dict):
        out["result"] = safe_payload(payload["result"])
    if isinstance(payload.get("calls"), list):
        out["calls"] = len(payload["calls"])
    return out


def find_call_id(payload: dict) -> str | None:
    if not isinstance(payload, dict):
        return None
    for key in ("call_id", "callId"):
        value = payload.get(key)
        if isinstance(value, str) and len(value) == 32:
            return value
    for value in payload.values():
        if isinstance(value, dict):
            found = find_call_id(value)
            if found:
                return found
    return None


def db_query_retry(h: R20Harness, sql: str, params=(), attempts: int = 20) -> list[dict]:
    for attempt in range(attempts):
        try:
            return h.db_query(sql, params)
        except Exception:
            if attempt + 1 == attempts:
                raise
            time.sleep(0.02)
    return []


def call_row(h: R20Harness, cid: str) -> dict:
    rows = db_query_retry(h, """
        SELECT d.call_id,d.state,d.error,d.message_id,d.epoch,d.tool,d.workspace_id,d.workspace_revision,
               d.request_id,d.permission,d.wire_revision AS revision,d.rpc_id,d.result,
               q.state AS queue_state,q.started_at,q.finished_at,q.blocked_on,
               m.context_id,m.target_version,m.permission_class,m.idempotency_key,m.request_digest,
               m.shared_target,m.private_namespace
        FROM call_details d LEFT JOIN call_queue q USING(call_id)
        LEFT JOIN m16_calls m USING(call_id) WHERE d.call_id=?""", (cid,))
    return rows[0] if rows else {}


def call_events(h: R20Harness, cid: str) -> list[dict]:
    rows = db_query_retry(h, """
        SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq)
        WHERE e.call_id=? ORDER BY e.seq""", (cid,))
    out = []
    for row in rows:
        detail = {}
        if row.get("detail"):
            try:
                detail = json.loads(row["detail"])
            except ValueError:
                detail = {}
        out.append({"seq": row["seq"], "type": row["type"],
                    "delivery": detail.get("delivery"), "error": detail.get("error"),
                    "resultSha256": detail.get("resultSha256"),
                    "hasResult": bool(detail.get("result")) or bool(detail.get("hasResult")),
                    "detailKeys": sorted(detail.keys())[:12]})
    return out


def call_channels(h: R20Harness, cid: str) -> dict:
    def count(table: str) -> int:
        return db_query_retry(h, f"SELECT count(*) AS n FROM {table} WHERE call_id=?", (cid,))[0]["n"]
    return {
        "permits": count("call_send_permits"),
        "attempts": db_query_retry(h, "SELECT state,error,device_epoch,message_id FROM dispatch_attempts "
                                      "WHERE call_id=? ORDER BY intent_at", (cid,)),
        "queue": db_query_retry(h, "SELECT state,started_at,finished_at,blocked_on,error,fairness_seq "
                                   "FROM call_queue WHERE call_id=?", (cid,)),
        "sideEffects": db_query_retry(h, "SELECT receipt_state,target_before,target_after "
                                         "FROM call_side_effects WHERE call_id=?", (cid,)),
        "lease": db_query_retry(h, """SELECT lease_id,lock_key,shared_target,call_id,context_id,device_id,
            device_epoch,lease_epoch,state,acquired_at,heartbeat_at,expires_at,released_at,release_reason
            FROM workspace_write_leases WHERE call_id=?""", (cid,)),
        "events": call_events(h, cid),
    }


def device_state(h: R20Harness) -> dict:
    channels = db_query_retry(h, "SELECT device_id,epoch,revoked FROM device_channels WHERE device_id=?",
                              (h.device,))
    leases = db_query_retry(h, """SELECT device_id,epoch,connected_at,last_heartbeat,ended_at,reason
        FROM device_leases WHERE device_id=? ORDER BY epoch""", (h.device,))
    return {"channels": channels, "leases": leases}


def workspace_leases(h: R20Harness, workspace_id: str) -> list[dict]:
    return db_query_retry(h, """SELECT lease_id,lock_key,shared_target,call_id,context_id,device_id,
        device_epoch,lease_epoch,state,acquired_at,heartbeat_at,expires_at,released_at,release_reason
        FROM workspace_write_leases WHERE workspace_id=? ORDER BY acquired_at""", (workspace_id,))


def wait_until(predicate, timeout: float, interval: float = 0.02):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def wait_epoch(h: R20Harness, expected_epoch: int, timeout: float = 10.0) -> dict | None:
    def check():
        rows = db_query_retry(h, """SELECT l.epoch,l.connected_at,l.last_heartbeat,c.epoch AS channel_epoch
            FROM device_leases l JOIN device_channels c USING(device_id)
            WHERE l.device_id=? AND l.ended_at IS NULL""", (h.device,))
        if rows and rows[0]["epoch"] >= expected_epoch:
            return rows[0]
        return None
    return wait_until(check, timeout, 0.02)


def mcp_submit(client: McpClient, tool: str, args: dict, key: str, *, timeout: float = 10.0) -> dict:
    started = time.time()
    status, payload, is_error = client.call(tool, args, key)
    finished = time.time()
    payload = merge_terminal(payload)
    return {"tool": tool, "key": key, "startedAt": started, "finishedAt": finished,
            "httpStatus": status, "isError": is_error, "call_id": find_call_id(payload),
            "payload": safe_payload(payload)}


def poll_call(client: McpClient, cid: str, timeout: float = 12.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    interval = 0.02
    while time.time() < deadline:
        status, payload, is_error = client.call("get_tool_result", {"call_id": cid})
        payload = merge_terminal(payload)
        last = {"httpStatus": status, "isError": is_error, "payload": safe_payload(payload),
                "state": payload.get("state"), "code": payload.get("code")}
        if payload.get("state") in TERMINAL_STATES:
            return last
        if payload.get("code") and not payload.get("call_id") and payload.get("code") not in RETRYABLE:
            return last
        time.sleep(interval)
        interval = min(0.2, interval * 1.35)
    return last


def make_home_copy(src: Path, dst: Path, *, relay_origin: str | None = None,
                   profile_name: str = "agent-v1.json",
                   secret_name: str = "private/device-credential.json") -> Path:
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    (dst / "private").mkdir(mode=0o700, parents=True, exist_ok=True)
    for rel, mode in ((profile_name, 0o600), (secret_name, 0o600)):
        source = src / rel
        target = dst / rel
        if relay_origin is not None:
            data = json.loads(source.read_text())
            data["origin"] = relay_origin
            save_json(target, data, mode)
        else:
            shutil.copyfile(source, target)
            os.chmod(target, mode)
    return dst


def start_agent(h: R20Harness, home: Path, label: str) -> subprocess.Popen:
    return h.start(label, [PY, "-m", "meadeo_mcp", "--home", home, "agent", "run"], h.live / f"{label}.log")


def add_workspace(h: R20Harness, admin: Path, path: Path, label: str) -> str:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    (path / "shared").mkdir(mode=0o700, parents=True, exist_ok=True)
    (path / "seed.txt").write_text("seed-token\n")
    (path / "shared" / "fixture.txt").write_text(f"fixture-{label}-{h.tag}\n")
    added = h.cli(f"workspace-add-{label}", admin, "ctl", "--url", h.base, "workspaces", "add",
                  "--device", h.device, "--path", path, "--label", label, "--permissions", "read,write,exec",
                  record=False)
    workspace = json.loads(added.stdout)["workspaceId"]
    h.cli(f"workspace-confirm-{label}", admin, "ctl", "--url", h.base, "workspaces", "confirm-root",
          "--id", workspace, record=False)
    return workspace


def setup_contexts(h: R20Harness, target_home: Path) -> dict:
    admin = h.live / "admin"
    target_ctx = h.setup_context(target_home, adapter_id=f"host-r20-target-{h.tag}",
                                 host_user="r20-target-user", host_space="r20-target-space",
                                 shared_paths=("shared",), admin_home=admin)
    other_home = h.clone_client("r20-other")
    other_ctx = h.setup_context(other_home, adapter_id=f"host-r20-other-{h.tag}",
                                host_user="r20-other-user", host_space="r20-other-space",
                                shared_paths=("shared",), admin_home=admin)
    lanes = []
    specs = []
    for index in range(LANE_COUNT):
        ws_dir = h.live / f"ws-lane-{index}"
        ws_id = add_workspace(h, admin, ws_dir, f"r20-lane-{index}")
        (ws_dir / "shared" / f"needle-{index}.txt").write_text(f"needle-{index}-{h.tag}\n")
        home = h.clone_client(f"r20-lane-{index}")
        specs.append({"index": index, "home": home, "workspace": ws_id, "workspacePath": str(ws_dir),
                      "host_user": f"r20-lane-user-{index}", "host_space": f"r20-lane-space-{index}"})

    def one(spec: dict):
        ctx = h.setup_context(spec["home"], adapter_id=f"host-r20-lane-{spec['index']}-{h.tag}",
                              host_user=spec["host_user"], host_space=spec["host_space"],
                              target_workspace=spec["workspace"], shared_paths=("shared",),
                              admin_home=admin)
        return spec, ctx

    with ThreadPoolExecutor(max_workers=6) as pool:
        for spec, ctx in pool.map(one, specs):
            spec["context"] = {k: ctx.get(k) for k in ("contextId", "adapterId", "conversationId")}
            lanes.append(spec)
    return {"target": target_ctx, "otherHome": other_home, "other": other_ctx, "lanes": lanes}


def lane_args(spec: dict, op: str, h: R20Harness) -> tuple[str, dict]:
    ws, dev = spec["workspace"], h.device
    index = spec["index"]
    if op == "write":
        return "write_file", {"deviceId": dev, "workspaceId": ws,
                              "path": f"shared/lane-{index}.txt",
                              "content": f"lane-{index}-{h.tag}-{time.time_ns()}\n", "mode": "rewrite"}
    if op == "read":
        return "read_file", {"deviceId": dev, "workspaceId": ws, "path": "shared/fixture.txt"}
    return "start_search", {"deviceId": dev, "workspaceId": ws, "path": ".",
                            "pattern": f"needle-{index}-{h.tag}", "searchType": "content",
                            "timeout_ms": 5000}


def run_lanes(h: R20Harness, lanes: list[dict], stop: threading.Event,
              entered_events: list[threading.Event]) -> tuple[list[dict], list[threading.Thread]]:
    results: list[dict] = []
    lock = threading.Lock()
    op_cycle = ("write", "read", "search")

    def worker(spec: dict, pos: int):
        client = McpClient(h, spec["home"], h.client_token(spec["home"]), Metrics())
        local = []
        entered = entered_events[pos]
        for wave in range(2):
            if stop.is_set():
                break
            op = op_cycle[(pos + wave) % len(op_cycle)]
            tool, args = lane_args(spec, op, h)
            key = f"r20-lane-{h.tag}-{spec['index']}-{wave}-{op}"
            started = time.time()
            if wave == 0:
                entered.set()
            status, payload, is_error, rejections = call_retry(
                client, tool, args, key, max_attempts=40, deadline=10.0, settle=True)
            ended = time.time()
            local.append({"lane": f"lane-{spec['index']}", "op": op, "tool": tool,
                          "wave": wave,
                          "startedAt": started, "finishedAt": ended,
                          "httpStatus": status, "isError": is_error,
                          "call_id": find_call_id(payload), "state": payload.get("state"),
                          "error": payload.get("error") or payload.get("code"),
                          "rejections": rejections[:8], "payload": safe_payload(payload)})
        with lock:
            results.extend(local)

    threads = [threading.Thread(target=worker, args=(spec, spec["index"]), daemon=True)
               for spec in lanes]
    for thread in threads:
        thread.start()
    return results, threads


def run_lane_recovery(h: R20Harness, lanes: list[dict], lane_results: list[dict]) -> list[dict]:
    """Retry each takeover-interrupted lane operation once on the new epoch.

    The original failure is retained. Read-only failures are rechecked with a
    new read. A failed write is retried only when the server explicitly reports
    dispatch_not_sent, and even then it targets a new file with a fresh key.
    Any write whose outcome is not known to be unsent is never replayed.
    """
    by_lane = {f"lane-{spec['index']}": spec for spec in lanes}
    recoveries: list[dict] = []
    for item in lane_results:
        if item.get("state") == "succeeded" and not item.get("isError"):
            continue
        lane_name = item.get("lane")
        spec = by_lane.get(lane_name)
        if spec is None:
            continue
        op = item.get("op") or "read"
        wave = item.get("wave", 0)
        explicit_not_sent_write = bool(
            op == "write" and item.get("state") == "failed" and item.get("error") == "dispatch_not_sent")
        if explicit_not_sent_write:
            recovery_path = f"shared/recovered-lane-{spec['index']}-{wave}-{h.tag}.txt"
            recovery_content = f"lane-recovery-{spec['index']}-{h.tag}-{time.time_ns()}\n"
            tool = "write_file"
            args = {"deviceId": h.device, "workspaceId": spec["workspace"],
                    "path": recovery_path, "content": recovery_content, "mode": "rewrite"}
            recovery_kind = "fresh_write_after_dispatch_not_sent"
            unknown_write_preserved = False
        else:
            tool = "read_file"
            args = {"deviceId": h.device, "workspaceId": spec["workspace"],
                    "path": "shared/fixture.txt"}
            recovery_kind = "read_only_probe"
            unknown_write_preserved = bool(op == "write")
        key = f"r20-lane-recovery-{h.tag}-{spec['index']}-{wave}-{recovery_kind}"
        client = McpClient(h, spec["home"], h.client_token(spec["home"]), Metrics())
        started = time.time()
        status, payload, is_error, rejections = call_retry(
            client, tool, args, key, max_attempts=40, deadline=20.0, settle=True)
        ended = time.time()
        recoveries.append({
            "lane": lane_name, "op": op, "tool": tool, "wave": wave,
            "recoveryKind": recovery_kind, "writeReplay": False,
            "unknownWritePreserved": unknown_write_preserved,
            "originalCallId": item.get("call_id"), "originalState": item.get("state"),
            "originalError": item.get("error"),
            "startedAt": started, "finishedAt": ended,
            "httpStatus": status, "isError": bool(is_error),
            "call_id": find_call_id(payload), "state": payload.get("state"),
            "error": payload.get("error") or payload.get("code"),
            "rejections": rejections[:8], "payload": safe_payload(payload),
            "recovered": bool(not is_error and payload.get("state") == "succeeded"),
        })
    return recoveries


def summarize_lanes(lane_results: list[dict], recoveries: list[dict], lane_count: int) -> dict:
    def duration(item: dict) -> float:
        return max(0.0, float(item.get("finishedAt", 0)) - float(item.get("startedAt", 0)))

    initial_failed = [item for item in lane_results
                      if item.get("state") != "succeeded" or item.get("isError")]
    unknown_writes = []
    for item in initial_failed:
        if item.get("op") != "write":
            continue
        explicit_not_sent = bool(item.get("state") == "failed" and item.get("error") == "dispatch_not_sent")
        if not explicit_not_sent:
            unknown_writes.append({
                "lane": item.get("lane"), "wave": item.get("wave"),
                "call_id": item.get("call_id"), "state": item.get("state"),
                "error": item.get("error"), "replayed": False,
                "resolution": "retained_unknown_no_write_replay",
            })
    successful_lanes = {item.get("lane") for item in lane_results
                        if item.get("state") == "succeeded" and not item.get("isError")}
    successful_lanes.update(item.get("lane") for item in recoveries if item.get("recovered"))
    initial_durations = [duration(item) for item in lane_results]
    recovery_durations = [duration(item) for item in recoveries]
    op_counts = {op: sum(1 for item in lane_results if item.get("op") == op)
                 for op in ("read", "write", "search")}
    return {
        "laneCount": lane_count,
        "initialCalls": len(lane_results),
        "initialOps": op_counts,
        "allLaneOpsCovered": all(op_counts[op] > 0 for op in ("read", "write", "search")),
        "initialSucceeded": len(lane_results) - len(initial_failed),
        "initialFailed": len(initial_failed),
        "initialFailures": [{"lane": item.get("lane"), "op": item.get("op"),
                             "call_id": item.get("call_id"), "state": item.get("state"),
                             "error": item.get("error")} for item in initial_failed],
        "recoveryCalls": len(recoveries),
        "recoverySucceeded": sum(1 for item in recoveries if item.get("recovered")),
        "allRecoverySucceeded": all(item.get("recovered") for item in recoveries),
        "recoveryKinds": [item.get("recoveryKind") for item in recoveries],
        "unknownWrites": unknown_writes,
        "unknownWritesNotReplayed": (all(item.get("replayed") is False for item in unknown_writes)
                                     and not any(item.get("writeReplay") for item in recoveries)),
        "replayedUnknownWriteCount": sum(1 for item in recoveries if item.get("writeReplay")),
        "lanesWithSuccessfulOperation": sorted(successful_lanes),
        "lanesCompleted": len(successful_lanes),
        "allLanesCompleted": len(successful_lanes) == lane_count,
        "initialDurationSeconds": {"min": min(initial_durations) if initial_durations else None,
                                   "max": max(initial_durations) if initial_durations else None},
        "recoveryDurationSeconds": {"min": min(recovery_durations) if recovery_durations else None,
                                    "max": max(recovery_durations) if recovery_durations else None},
    }


def wait_all_entered(entered_events: list[threading.Event], timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(event.wait(0.01) for event in entered_events):
            return True
    return False


class ValidationWatcher(threading.Thread):
    """Release the held TCP gate after a real server validation audit line."""

    def __init__(self, path: Path, offset: int, call_id: str, delay: float, release):
        super().__init__(name="m16-r20-validation-watch", daemon=True)
        self.path, self.offset, self.call_id = path, offset, call_id
        self.delay, self.release = delay, release
        self.detected = threading.Event()
        self.released = threading.Event()
        self.detected_at = None
        self.event_at = None
        self.release_at = None
        self.row = None
        self.error = None

    def run(self) -> None:
        try:
            with self.path.open("rb") as stream:
                stream.seek(self.offset)
                buffered = b""
                while not self.detected.is_set():
                    size = self.path.stat().st_size
                    if size > stream.tell():
                        chunk = stream.read(size - stream.tell())
                        buffered += chunk
                        while b"\n" in buffered:
                            raw, buffered = buffered.split(b"\n", 1)
                            if not raw.startswith(b"{"):
                                continue
                            try:
                                row = json.loads(raw.decode("utf-8", "replace"))
                            except ValueError:
                                continue
                            if (row.get("event") == "call.result_validation"
                                    and row.get("call_id") == self.call_id):
                                self.row = row
                                self.event_at = float(row.get("at") or time.time())
                                self.detected_at = time.time()
                                target_at = self.event_at + self.delay
                                if target_at > time.time():
                                    time.sleep(target_at - time.time())
                                self.release()
                                self.release_at = time.time()
                                self.detected.set()
                                self.released.set()
                                return
                    time.sleep(0.0005)
        except Exception as exc:  # noqa: BLE001 - recorded in the attempt result
            self.error = f"{type(exc).__name__}: {exc}"
            self.detected.set()


def lane_peak_overlap(lane_results: list[dict], target: dict, candidate: dict,
                      epoch_commit: float | None, validation_at: float | None = None) -> dict:
    lane_intervals = []
    for item in lane_results:
        lane_intervals.append((float(item["startedAt"]), float(item["finishedAt"]),
                               item["lane"], item.get("op")))
    all_intervals = list(lane_intervals)
    for name, item in (("target", target), ("candidate", candidate)):
        if item:
            all_intervals.append((float(item["startedAt"]), float(item["finishedAt"]), name, item.get("tool")))

    def peak_of(intervals):
        points = sorted({edge for start, end, _, _ in intervals for edge in (start, end)})
        peak = 0
        peak_at = None
        for point in points:
            active = sum(1 for start, end, _, _ in intervals if start <= point < end)
            if active > peak:
                peak, peak_at = active, point
        return peak, peak_at

    def active_at(intervals, point):
        if point is None:
            return []
        return [(name, op) for start, end, name, op in intervals if start <= point < end]

    peak, peak_at = peak_of(all_intervals)
    lane_peak, lane_peak_at = peak_of(lane_intervals)
    at_validation = active_at(lane_intervals, validation_at)
    at_epoch = active_at(lane_intervals, epoch_commit)
    return {
        "peakInFlight": peak, "peakAt": peak_at,
        "lanePeakInFlight": lane_peak, "lanePeakAt": lane_peak_at,
        "intervals": len(all_intervals), "laneIntervals": len(lane_intervals),
        "atValidation": [name for name, _ in at_validation],
        "atValidationCount": len(at_validation),
        "atEpochCommit": [name for name, _ in at_epoch],
        "atEpochCommitCount": len(at_epoch),
        "atEpochCommitOps": sorted({op for _, op in at_epoch if op}),
    }


def ordered_server_events(path: Path) -> list[dict]:
    out = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                row["_line"] = len(out)
                out.append(row)
    return out


def strict_lease_fenced_hit(server_raw: list[dict], candidate_cid: str, candidate_row: dict,
                            device_rows: dict) -> dict:
    """Require validation(E) -> epoch E+1 commit -> explicit lease_fenced, without success."""
    validation = [row for row in server_raw
                  if row.get("event") == "call.result_validation"
                  and row.get("call_id") == candidate_cid]
    discarded = [row for row in server_raw
                 if row.get("event") == "call.discarded"
                 and row.get("call_id") == candidate_cid
                 and row.get("reason") == "lease_fenced"]
    results = [row for row in server_raw
               if row.get("event") in ("call.result", "call.receipt_duplicate")
               and row.get("call_id") == candidate_cid]
    connected = [row for row in server_raw
                 if row.get("event") == "device.connected"
                 and row.get("deviceId") == device_rows.get("deviceId")
                 and row.get("epoch", 0) >= 2]
    lease2 = next((row for row in device_rows.get("leases", []) if row.get("epoch", 0) >= 2), None)
    commit_at = parse_iso(lease2.get("connected_at")) if lease2 else None
    val = validation[0] if validation else None
    disc = discarded[0] if discarded else None
    messages_match = bool(val and disc and candidate_row.get("message_id")
                          and val.get("messageId") == disc.get("messageId") == candidate_row.get("message_id")
                          and val.get("requestId") == disc.get("requestId") == candidate_row.get("request_id"))
    detail_match = bool(disc and disc.get("detail") == "lease_fenced"
                        and disc.get("reason") == "lease_fenced")
    ordered = bool(val and disc and commit_at is not None
                   and float(val.get("at", 0)) <= commit_at <= float(disc.get("at", 0))
                   and val.get("_line", -1) < disc.get("_line", -1))
    no_success = not results and candidate_row.get("state") != "succeeded" and candidate_row.get("result") is None
    hit = bool(val and disc and results == [] and messages_match and detail_match and ordered and no_success
               and connected and candidate_row.get("message_id") and candidate_row.get("epoch") == 1)
    return {"hit": hit, "validationAt": val.get("at") if val else None,
            "validationEpoch": val.get("epoch") if val else None,
            "validationLine": val.get("_line") if val else None,
            "epoch2ConnectedAt": lease2.get("connected_at") if lease2 else None,
            "epoch2CommitWall": commit_at, "epoch2AuditAt": connected[0].get("at") if connected else None,
            "epoch2AuditLine": connected[0].get("_line") if connected else None,
            "discardedAt": disc.get("at") if disc else None,
            "discardedDetail": disc.get("detail") if disc else None,
            "discardedLine": disc.get("_line") if disc else None,
            "successfulResultEvents": len(results), "validationBeforeCommit": bool(val and commit_at and float(val["at"]) <= commit_at),
            "commitBeforeDiscard": bool(disc and commit_at and commit_at <= float(disc["at"])),
            "messageRequestMatch": messages_match, "detailIsLeaseFenced": detail_match,
            "noSuccessOrDisclosure": no_success,
            "candidateState": candidate_row.get("state"), "candidateError": candidate_row.get("error"),
            "candidateResultPresent": candidate_row.get("result") is not None}


def preload_counters(h: R20Harness) -> dict:
    return {
        "queue": db_query_retry(h, "SELECT state,count(*) AS n FROM call_queue GROUP BY state"),
        "leases": db_query_retry(h, "SELECT state,count(*) AS n FROM workspace_write_leases GROUP BY state"),
    }


def cleanup_live(h: R20Harness | None, relay: TcpGateRelay | None) -> dict:
    result: dict = {}
    active_relay = relay or (h.relay if h is not None else None)
    if active_relay is not None:
        active_relay.close()
        result["relayRecords"] = active_relay.snapshot()
        result["relayClosed"] = True
    if h is not None:
        exits = []
        for label, proc, stream in reversed(h.procs):
            exits.append({"label": label, "exit": h.stop(proc)})
            try:
                stream.close()
            except OSError:
                pass
        result["processExits"] = exits
    return result


def call_state_summary(h: R20Harness, cid: str | None) -> dict:
    if not cid:
        return {}
    row = call_row(h, cid)
    if not row:
        return {}
    row = dict(row)
    try:
        row["result"] = json.loads(row["result"]) if row.get("result") else None
    except (TypeError, ValueError):
        row["result"] = {"unparsed": True}
    return row


def queue_terminal_summary(h: R20Harness) -> dict:
    return {
        "byState": db_query_retry(h, "SELECT state,count(*) AS n FROM call_queue GROUP BY state ORDER BY state"),
        "notTerminal": db_query_retry(h, "SELECT call_id,state,blocked_on FROM call_queue "
                                         "WHERE state IN ('queued','active') ORDER BY call_id"),
        "leasesByState": db_query_retry(h, "SELECT state,count(*) AS n FROM workspace_write_leases "
                                          "GROUP BY state ORDER BY state"),
        "nonTerminalLeases": db_query_retry(h, "SELECT call_id,state,device_epoch,expires_at,heartbeat_at "
                                               "FROM workspace_write_leases WHERE state IN ('active','quarantine','unknown')"),
    }


def safe_event_detail(raw: str | None) -> dict | None:
    if raw is None:
        return None
    try:
        detail = json.loads(raw)
    except (TypeError, ValueError):
        return {"unparsedSha256": hashlib.sha256(str(raw).encode()).hexdigest()}
    if not isinstance(detail, dict):
        return {"valueType": type(detail).__name__}
    out: dict = {}
    for key in ("delivery", "error", "resultSha256", "hasResult", "state", "code", "reason",
                "epoch", "workspaceId", "tool", "messageId", "requestId", "afterSha256",
                "beforeSha256", "path", "size"):
        if key in detail and (isinstance(detail[key], (str, int, float, bool)) or detail[key] is None):
            out[key] = detail[key]
    if "result" in detail:
        result = detail["result"]
        out["resultPresent"] = result is not None
        if isinstance(result, dict):
            out["resultKeys"] = sorted(result.keys())
            out["resultSha256"] = hashlib.sha256(
                json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        else:
            out["resultSha256"] = hashlib.sha256(
                json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    out["detailKeys"] = sorted(detail.keys())
    return out


def sanitize_db_rows(rows: list[dict]) -> list[dict]:
    out: list[dict] = []
    for row in rows:
        item = dict(row)
        if "owner" in item:
            owner = item.pop("owner")
            item["ownerSha256"] = hashlib.sha256(str(owner).encode()).hexdigest() if owner is not None else None
        if "intent" in item:
            intent = item.pop("intent")
            item["intentSha256"] = hashlib.sha256(str(intent).encode()).hexdigest() if intent is not None else None
        if "detail" in item:
            item["detail"] = safe_event_detail(item["detail"])
        if isinstance(item.get("result"), str) and item["result"]:
            raw = item["result"]
            try:
                item["result"] = safe_payload(json.loads(raw))
            except ValueError:
                item["result"] = {"unparsedSha256": hashlib.sha256(raw.encode()).hexdigest()}
        out.append(item)
    return out


def db_snapshot(h: R20Harness, target_cid: str, candidate_cid: str,
                workspace_id: str, target_key: str) -> dict:
    """Read-only, redacted database view for the takeover evidence."""
    cids = (target_cid, candidate_cid)

    def query(sql: str, params=()) -> list[dict]:
        return sanitize_db_rows(db_query_retry(h, sql, params))

    return {
        "readOnly": True,
        "source": "isolated server.sqlite3 via mode=ro; no database file copied",
        "userVersion": query("PRAGMA user_version"),
        "deviceChannels": query(
            "SELECT device_id,epoch,revoked FROM device_channels WHERE device_id=?", (h.device,)),
        "deviceLeases": query(
            "SELECT device_id,epoch,connected_at,last_heartbeat,ended_at,reason "
            "FROM device_leases WHERE device_id=? ORDER BY epoch", (h.device,)),
        "m16Calls": query(
            "SELECT call_id,context_id,target_version,device_id,workspace_id,workspace_revision,"
            "permission_class,tool,request_digest,idempotency_key,shared_target,created_at "
            "FROM m16_calls WHERE call_id IN (?,?) ORDER BY created_at", cids),
        "idempotencyKeys": query(
            "SELECT context_id,target_version,grant_generation,key,request_digest,call_id,created_at "
            "FROM idempotency_keys WHERE call_id IN (?,?) OR key=? ORDER BY created_at",
            (*cids, target_key)),
        "callDetails": query(
            "SELECT call_id,tool,workspace_id,state,request_id,rpc_id,request_digest,message_id,epoch,"
            "wire_revision AS revision,permission,workspace_revision,result,error "
            "FROM call_details WHERE call_id IN (?,?) ORDER BY call_id", cids),
        "callQueue": query(
            "SELECT call_id,context_id,target_version,device_id,workspace_id,permission_class,"
            "fairness_seq,state,enqueued_at,started_at,finished_at,blocked_on,error,retry_after "
            "FROM call_queue WHERE call_id IN (?,?) ORDER BY fairness_seq", cids),
        "dispatchAttempts": query(
            "SELECT attempt_id,call_id,context_id,target_version,device_id,device_epoch,workspace_id,"
            "permission_class,tool,request_digest,message_id,state,intent_at,sent_at,receipt_at,"
            "result_digest,error FROM dispatch_attempts WHERE call_id IN (?,?) ORDER BY intent_at", cids),
        "callSendPermits": query(
            "SELECT call_id,message_id,context_id,target_version,device_id,device_epoch,workspace_id,"
            "request_digest,granted_at,revoked_at FROM call_send_permits "
            "WHERE call_id IN (?,?) ORDER BY granted_at", cids),
        "callSideEffects": query(
            "SELECT call_id,intent,intent_digest,target_before,target_after,receipt_state,updated_at "
            "FROM call_side_effects WHERE call_id IN (?,?) ORDER BY call_id", cids),
        "workspaceWriteLeases": query(
            "SELECT lease_id,lock_key,shared_target,device_id,workspace_id,context_id,call_id,owner,"
            "device_epoch,lease_epoch,state,acquired_at,heartbeat_at,expires_at,released_at,"
            "release_reason FROM workspace_write_leases WHERE workspace_id=? ORDER BY acquired_at",
            (workspace_id,)),
        "events": query(
            "SELECT e.call_id,e.seq,e.type,x.detail FROM events e "
            "LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id IN (?,?) ORDER BY e.call_id,e.seq", cids),
        "queueCounts": query("SELECT state,count(*) AS n FROM call_queue GROUP BY state ORDER BY state"),
        "leaseCounts": query(
            "SELECT state,count(*) AS n FROM workspace_write_leases GROUP BY state ORDER BY state"),
    }


def agent_events_for(path: Path, cid: str) -> list[dict]:
    return [sanitized_event(row) for row in parse_audit(path) if row.get("call_id") == cid]


def other_lookup(client: McpClient, cid: str) -> dict:
    status, payload, is_error = client.call("get_tool_result", {"call_id": cid})
    return {"httpStatus": status, "isError": is_error, "code": payload.get("code"),
            "state": payload.get("state"), "payload": safe_payload(payload)}


def run_attempt(index: int, delay_ms: int, label: str) -> dict:
    h = R20Harness(f"{label}-a{index}")
    report: dict = {"mode": "takeover", "attempt": index, "delayMs": delay_ms,
                    "label": label, "tag": h.tag, "base": h.base, "backend": h.backend,
                    "ok": False, "hit": False}
    try:
        h.begin()
        admin = h.live / "admin"
        target_home = h.clone_client(f"r20-target-a{index}")
        setup = setup_contexts(h, target_home)
        report["deviceId"], report["workspaceId"] = h.device, h.workspace
        report["contexts"] = {
            "target": setup["target"].get("contextId"),
            "other": setup["other"].get("contextId"),
            "lanes": [lane.get("context", {}).get("contextId") for lane in setup["lanes"]],
        }

        target_client = McpClient(h, target_home, h.client_token(target_home), Metrics())
        other_client = McpClient(h, setup["otherHome"], h.client_token(setup["otherHome"]), Metrics())
        stop = threading.Event()
        entered_events = [threading.Event() for _ in setup["lanes"]]
        lane_results, lane_threads = run_lanes(h, setup["lanes"], stop, entered_events)
        lanes_entered = wait_all_entered(entered_events, 5.0)
        report["lanesEntered"] = lanes_entered
        report["laneCount"] = len(setup["lanes"])

        target_path = f"shared/target-{h.tag}.txt"
        marker = f"r20-target-{h.tag}-{secrets.token_hex(8)}\n"
        target_content = marker + TARGET_PAD
        target_key = f"r20-target-key-{h.tag}"
        target_args = {"deviceId": h.device, "workspaceId": h.workspace, "path": target_path,
                       "content": target_content, "mode": "rewrite", "async": True}
        target_sub = mcp_submit(target_client, "write_file", target_args, target_key)
        target_cid = target_sub.get("call_id")
        report["targetSubmit"] = target_sub
        report["targetCallId"] = target_cid
        report["targetMarker"] = marker
        report["targetContentSha256"] = hashlib.sha256(target_content.encode()).hexdigest()
        if not target_cid:
            raise RuntimeError(f"target write was not accepted: {target_sub}")
        target_lease_observed = wait_until(
            lambda: [row for row in workspace_leases(h, h.workspace) if row["call_id"] == target_cid],
            5.0, 0.005)
        report["targetLeaseObserved"] = target_lease_observed or []

        def file_published():
            try:
                raw = (h.ws / target_path).read_bytes()
            except OSError:
                return None
            return raw if raw == target_content.encode() else None

        published = wait_until(file_published, 12.0, 0.001)
        t_pub = time.time()
        report["publishedAt"] = t_pub
        report["publishedObserved"] = published is not None
        report["publishedSha256"] = hashlib.sha256(published).hexdigest() if published else None
        report["targetLeaseAtPublish"] = workspace_leases(h, h.workspace)
        report["targetLeaseActiveAtPublish"] = any(
            row.get("call_id") == target_cid and row.get("state") == "active"
            for row in report["targetLeaseAtPublish"])

        # Start the successor real Mac agent only after the old agent has
        # published the target write. The relay is reserved for real agent
        # connections and holds every new TCP connection without parsing or
        # altering bytes; MCP clients go directly to the isolated backend.
        before_gated = h.relay.gated_count()
        h.relay.hold_all()
        b_home = make_home_copy(h.agent_home, h.live / "agent-b")
        b_proc = start_agent(h, b_home, "agent-b")
        report["bAgentStartedAfterPublish"] = True
        gate_ready = wait_until(lambda: h.relay.gated_count() > before_gated, 8.0, 0.005)
        report["bAgentStarted"] = b_proc.poll() is None
        report["bGateAccepted"] = bool(gate_ready)
        report["bGateAcceptedAt"] = time.time() if gate_ready else None
        report["bGatedConnections"] = [rec for rec in h.relay.snapshot() if rec.get("gated")]
        if not gate_ready:
            raise RuntimeError("successor agent did not reach the TCP gate")

        candidate_key = f"r20-read-key-{h.tag}"
        candidate_args = {"deviceId": h.device, "workspaceId": h.workspace,
                          "path": target_path, "async": True}
        log_path = h.live / "server.log"
        pre_submit_offset = log_path.stat().st_size
        candidate_sub = mcp_submit(target_client, "read_file", candidate_args, candidate_key)
        candidate_cid = candidate_sub.get("call_id")
        report["candidateSubmit"] = candidate_sub
        report["candidateCallId"] = candidate_cid
        if not candidate_cid:
            raise RuntimeError(f"candidate read was not accepted: {candidate_sub}")
        watcher = ValidationWatcher(log_path, pre_submit_offset, candidate_cid, delay_ms / 1000.0,
                                    h.relay.release)
        watcher.start()
        detected = watcher.detected.wait(15.0)
        if not detected:
            h.relay.release()
            report["releaseFallback"] = True
        watcher.join(1.0)
        report["watcher"] = {"detectedAt": watcher.detected_at, "eventAt": watcher.event_at,
                             "releaseAt": watcher.release_at, "releaseDelayMs": delay_ms,
                             "error": watcher.error, "event": sanitized_event(watcher.row or {})}
        epoch2 = wait_epoch(h, 2, timeout=5.0) if detected else None
        report["epoch2"] = epoch2

        # Stop the superseded real agent as soon as epoch 2 commits so it cannot
        # reconnect on top of the successor while verification is in progress.
        a_exit = None
        if h.agent_proc is not None and h.agent_proc.poll() is None:
            a_exit = h.stop(h.agent_proc)
        report["supersededAgentExit"] = a_exit

        candidate_final = poll_call(target_client, candidate_cid, timeout=15.0)
        target_final = poll_call(target_client, target_cid, timeout=15.0)
        report["candidateFinal"] = candidate_final
        report["targetFinal"] = target_final
        epoch2_heartbeat = wait_until(
            lambda: [row for row in device_state(h)["leases"]
                     if row["epoch"] >= 2 and row.get("last_heartbeat")],
            10.0, 0.02)
        report["epoch2Heartbeat"] = epoch2_heartbeat or []
        if epoch2_heartbeat:
            report["epoch2"] = dict(epoch2_heartbeat[0])

        stop.set()
        for thread in lane_threads:
            thread.join(20.0)
        if any(thread.is_alive() for thread in lane_threads):
            report["laneJoinTimeout"] = True
        report["lanes"] = lane_results

        # Each lane operation interrupted by the takeover is retried once with
        # a fresh key on epoch 2; the original failure stays in the evidence.
        lane_recovery = run_lane_recovery(h, setup["lanes"], lane_results)
        report["laneRecovery"] = lane_recovery
        lane_summary = summarize_lanes(lane_results, lane_recovery, len(setup["lanes"]))
        report["laneSummary"] = lane_summary

        # Post-takeover authorized operation on the new real agent.
        post_key = f"r20-post-read-{h.tag}"
        post_sub = mcp_submit(target_client, "read_file", candidate_args, post_key)
        post_cid = post_sub.get("call_id")
        post_final = poll_call(target_client, post_cid, timeout=15.0) if post_cid else {}
        report["postTakeoverRead"] = {"submit": post_sub, "final": post_final}

        list_args = {"deviceId": h.device, "workspaceId": h.workspace,
                     "path": "shared", "async": True}
        list_sub = mcp_submit(target_client, "list_directory", list_args, f"r20-post-list-{h.tag}")
        list_cid = list_sub.get("call_id")
        list_final = poll_call(target_client, list_cid, timeout=15.0) if list_cid else {}
        report["postTakeoverListDirectory"] = {"submit": list_sub, "final": list_final}

        # A different valid conversation holding the same handles must not read them.
        report["crossConversationLookup"] = {
            "target": other_lookup(other_client, target_cid),
            "candidate": other_lookup(other_client, candidate_cid),
        }

        # Same idempotency key/request reuses the original call; different content conflicts.
        before_counts = queue_terminal_summary(h)
        replay_sub = mcp_submit(target_client, "write_file", target_args, target_key)
        replay_cid = replay_sub.get("call_id")
        replay_final = (poll_call(target_client, replay_cid, timeout=15.0)
                        if replay_cid and replay_cid != target_cid else
                        {"state": replay_sub.get("payload", {}).get("state"),
                         "payload": replay_sub.get("payload")})
        conflict_args = {**target_args, "content": target_content + "different\n"}
        conflict_sub = mcp_submit(target_client, "write_file", conflict_args, target_key)
        after_counts = queue_terminal_summary(h)
        report["idempotency"] = {
            "sameKeyReplay": {"submit": replay_sub, "final": replay_final,
                              "sameCall": replay_cid == target_cid},
            "differentContentSameKey": conflict_sub,
            "countsBefore": before_counts, "countsAfter": after_counts,
        }

        server_raw = ordered_server_events(log_path)
        server_events = filter_events(server_raw, call_ids=None, device=h.device)
        report["serverEvents"] = server_events
        report["agentAEvents"] = [
            sanitized_event(row) for row in parse_audit(h.live / "agent-a.log")
            if row.get("event") in ("device.connected", "device.disconnected", "agent.receive",
                                    "agent.ack", "agent.result_saved", "agent.result",
                                    "agent.result_unconfirmed", "agent.disconnected", "agent.auth_refused")
            or row.get("call_id") in {target_cid, candidate_cid}]
        report["agentBEvents"] = [
            sanitized_event(row) for row in parse_audit(h.live / "agent-b.log")
            if row.get("event") in ("device.connected", "device.disconnected", "agent.receive",
                                    "agent.ack", "agent.result_saved", "agent.result",
                                    "agent.result_unconfirmed", "agent.disconnected", "agent.auth_refused")
            or row.get("call_id") in {target_cid, candidate_cid}]

        report["deviceState"] = {**device_state(h), "deviceId": h.device}
        report["targetChannels"] = call_channels(h, target_cid)
        report["candidateChannels"] = call_channels(h, candidate_cid)
        report["targetCall"] = call_state_summary(h, target_cid)
        report["candidateCall"] = call_state_summary(h, candidate_cid)
        report["queueAfter"] = queue_terminal_summary(h)
        report["workspaceLeases"] = workspace_leases(h, h.workspace)
        report["dbSnapshot"] = db_snapshot(h, target_cid, candidate_cid, h.workspace, target_key)

        # The final file is observed read-only and compared with the unique marker.
        try:
            final_raw = (h.ws / target_path).read_bytes()
            report["finalFile"] = {"bytes": len(final_raw),
                                   "sha256": hashlib.sha256(final_raw).hexdigest(),
                                   "matchesMarker": final_raw == target_content.encode()}
        except OSError as exc:
            report["finalFile"] = {"error": type(exc).__name__}

        hit_detail = strict_lease_fenced_hit(server_raw, candidate_cid,
                                             report["candidateCall"], report["deviceState"])
        report["leaseFenced"] = hit_detail
        target_events = [row for row in server_raw if row.get("call_id") == target_cid]
        candidate_events = [row for row in server_raw if row.get("call_id") == candidate_cid]
        report["targetDispatchCount"] = sum(1 for row in target_events if row.get("event") == "call.dispatch")
        report["candidateDispatchCount"] = sum(1 for row in candidate_events if row.get("event") == "call.dispatch")
        report["targetAReceiveCount"] = sum(1 for row in parse_audit(h.live / "agent-a.log")
                                            if row.get("event") == "agent.receive" and row.get("call_id") == target_cid)
        report["targetBReceiveCount"] = sum(1 for row in parse_audit(h.live / "agent-b.log")
                                            if row.get("event") == "agent.receive" and row.get("call_id") == target_cid)
        report["candidateAReceiveCount"] = sum(1 for row in parse_audit(h.live / "agent-a.log")
                                               if row.get("event") == "agent.receive" and row.get("call_id") == candidate_cid)
        report["candidateBReceiveCount"] = sum(1 for row in parse_audit(h.live / "agent-b.log")
                                               if row.get("event") == "agent.receive" and row.get("call_id") == candidate_cid)
        epoch_commit = hit_detail.get("epoch2CommitWall")
        report["overlap"] = lane_peak_overlap(lane_results, target_sub, candidate_sub, epoch_commit,
                                              hit_detail.get("validationAt"))
        target_leases = [row for row in report["workspaceLeases"] if row.get("call_id") == target_cid]
        target_lease_held = bool(report.get("targetLeaseActiveAtPublish") or any(
            row.get("state") == "active" for row in report.get("targetLeaseObserved") or []))
        target_lease_released = bool(
            len(target_leases) == 1 and target_leases[0].get("state") == "released"
            and target_leases[0].get("release_reason") == "call_succeeded"
            and target_leases[0].get("released_at") and target_leases[0].get("device_epoch") == 1)
        report["targetLeaseChecks"] = {
            "heldAtPublish": target_lease_held,
            "releasedOnEpoch1": target_lease_released,
            "targetLease": target_leases,
        }

        post_read_ok = bool(report["postTakeoverRead"].get("final", {}).get("state") == "succeeded"
                            and report["postTakeoverRead"]["final"].get("payload", {}).get("sha256")
                            == report["targetContentSha256"])
        cross_denied = all(item.get("isError") or item.get("code") in ("call_not_found", "resource_forbidden")
                           for item in report["crossConversationLookup"].values())
        report["checks"] = {
            "published": report["publishedObserved"],
            "targetLeaseHeldAtPublish": target_lease_held,
            "targetLeaseReleasedOnEpoch1": target_lease_released,
            "epoch2Committed": bool(report.get("epoch2") and report["epoch2"].get("epoch", 0) >= 2),
            "epoch2HeartbeatObserved": bool(report.get("epoch2Heartbeat")),
            "strictLeaseFencedHit": bool(hit_detail.get("hit")),
            "targetSingleDispatch": report["targetDispatchCount"] == 1,
            "targetSingleAgentExecution": report["targetAReceiveCount"] == 1 and report["targetBReceiveCount"] == 0,
            "candidateSingleDispatch": report["candidateDispatchCount"] == 1
                                       and report["candidateAReceiveCount"] == 1
                                       and report["candidateBReceiveCount"] == 0,
            "finalFileMatches": report["finalFile"].get("matchesMarker") is True,
            "postTakeoverReadSucceeded": post_read_ok,
            "crossConversationDenied": cross_denied,
            "sameKeyMappedToOriginalCall": replay_cid == target_cid,
            "sameKeyDidNotAddSideEffect": (before_counts["byState"] == after_counts["byState"]),
            "lanesPeakAtLeastEight": report["overlap"].get("lanePeakInFlight", 0) >= LANE_COUNT,
            "lanesOverlapAtTakeover": report["overlap"].get("atEpochCommitCount", 0) > 0,
            "allLaneOpsCovered": bool(lane_summary.get("allLaneOpsCovered")),
            "allLanesCompleted": bool(lane_summary.get("allLanesCompleted")),
            "allLaneRecoveriesSucceeded": bool(lane_summary.get("allRecoverySucceeded")),
            "unknownWritesNotReplayed": bool(lane_summary.get("unknownWritesNotReplayed")),
            "noNonTerminalQueue": not report["queueAfter"]["notTerminal"],
            "noNonTerminalLeases": not report["queueAfter"]["nonTerminalLeases"],
        }
        report["ok"] = all(report["checks"].values())
        report["hit"] = bool(hit_detail.get("hit"))
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()[-6000:]
    finally:
        report["cleanup"] = cleanup_live(h, h.relay)
        save_json(h.live / "attempt.json", report)
        print(json.dumps({key: report.get(key) for key in
                          ("attempt", "tag", "delayMs", "ok", "hit", "error", "leaseFenced", "checks")},
                         ensure_ascii=False))
    return report


def run_suite(label: str, attempts: int = 12) -> int:
    # Calibration on this Mac: validation -> result was ~10 ms and release ->
    # epoch commit ~2.6 ms, so the fixed release offsets stay inside that window.
    delay_levels = (0, 2, 4)
    results = []
    first_hit = None
    accepted = None
    for index in range(1, attempts + 1):
        delay_ms = delay_levels[((index - 1) // 4) % len(delay_levels)]
        result = run_attempt(index, delay_ms, label)
        results.append(result)
        if result.get("hit") and first_hit is None:
            first_hit = result
        if result.get("hit") and result.get("ok"):
            accepted = result
            break
    summary = {"mode": "run", "label": label, "attemptsRun": len(results),
               "delayLevelsMs": list(delay_levels), "perLevelAttempts": 4,
               "maxAttempts": attempts, "naturalLeaseFencedHit": bool(first_hit),
               "hitAttempt": first_hit.get("attempt") if first_hit else None,
               "acceptedHit": bool(accepted),
               "acceptedHitAttempt": accepted.get("attempt") if accepted else None,
               "attempts": [{key: item.get(key) for key in
                             ("attempt", "tag", "delayMs", "ok", "hit", "error", "leaseFenced", "checks")}
                            for item in results]}
    out_dir = ROOT / "runtime/m16-r20"
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    save_json(out_dir / f"{label}-summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if accepted else 2


def compact_result(payload: dict) -> dict:
    return safe_payload(payload)


def run_calibration(label: str = "r20-cal") -> int:
    h = R20Harness(label)
    report: dict = {"mode": "calibration", "label": label, "tag": h.tag, "ok": False}
    try:
        h.begin()
        admin = h.live / "admin"
        target_home = h.clone_client("r20-target")
        setup = setup_contexts(h, target_home)
        report["deviceId"], report["workspaceId"] = h.device, h.workspace
        report["contexts"] = {
            "target": setup["target"].get("contextId"),
            "other": setup["other"].get("contextId"),
            "lanes": len(setup["lanes"]),
        }
        # A second real agent on the same paired device is held at the TCP gate.
        h.relay.hold_next(1)
        b_home = make_home_copy(h.agent_home, h.live / "agent-b")
        b_proc = start_agent(h, b_home, "agent-b")
        report["bAgentStarted"] = True
        gate_ready = wait_until(lambda: h.relay.gated_count() >= 1, 5.0, 0.02)
        report["bGateAccepted"] = bool(gate_ready)

        target_client = McpClient(h, target_home, h.client_token(target_home), Metrics())
        stop = threading.Event()
        entered_events = [threading.Event() for _ in setup["lanes"]]
        lane_results, lane_threads = run_lanes(h, setup["lanes"], stop, entered_events)
        lanes_started = wait_all_entered(entered_events, 5.0)
        report["lanesEnteredBeforeTarget"] = lanes_started
        target_path = f"shared/target-{h.tag}.txt"
        marker = f"r20-target-{h.tag}-{secrets.token_hex(8)}\n"
        target_content = marker + TARGET_PAD
        target_key = f"r20-target-key-{h.tag}"
        target_args = {"deviceId": h.device, "workspaceId": h.workspace, "path": target_path,
                       "content": target_content, "mode": "rewrite", "async": True}
        target_sub = mcp_submit(target_client, "write_file", target_args, target_key)
        target_cid = target_sub.get("call_id")
        report["targetSubmit"] = target_sub
        report["targetMarkerSha256"] = hashlib.sha256(target_content.encode()).hexdigest()
        if not target_cid:
            raise RuntimeError(f"target write was not accepted: {target_sub}")
        report["targetCallId"] = target_cid

        def file_published():
            try:
                raw = (h.ws / target_path).read_bytes()
            except OSError:
                return None
            if raw.startswith(marker.encode()) and len(raw) == len(target_content.encode()):
                return raw
            return None

        published = wait_until(file_published, 8.0, 0.001)
        t_pub = time.time()
        report["publishedAt"] = t_pub
        report["publishedObserved"] = published is not None
        report["publishedSha256"] = hashlib.sha256(published).hexdigest() if published else None
        target_lease = wait_until(lambda: [r for r in workspace_leases(h, h.workspace)
                                           if r["call_id"] == target_cid and r["state"] == "active"], 3.0, 0.01)
        report["targetLeaseAtPublish"] = target_lease
        candidate_key = f"r20-read-key-{h.tag}"
        candidate_args = {"deviceId": h.device, "workspaceId": h.workspace, "path": target_path,
                          "async": True}
        candidate_sub = mcp_submit(target_client, "read_file", candidate_args, candidate_key)
        candidate_cid = candidate_sub.get("call_id")
        report["candidateSubmit"] = candidate_sub
        report["candidateCallId"] = candidate_cid
        if not candidate_cid:
            raise RuntimeError(f"candidate read was not accepted: {candidate_sub}")

        candidate_final = poll_call(target_client, candidate_cid, timeout=10.0)
        target_final = poll_call(target_client, target_cid, timeout=10.0)
        report["candidateFinal"] = candidate_final
        report["targetFinal"] = target_final
        stop.set()
        for thread in lane_threads:
            thread.join(12.0)
        report["lanes"] = lane_results

        # Release the held real agent only after the calibration calls settle.
        release_wall = time.time()
        h.relay.release()
        report["gateReleasedAt"] = release_wall
        epoch2 = wait_epoch(h, 2, timeout=10.0)
        report["epoch2"] = epoch2
        if epoch2 and epoch2.get("connected_at"):
            report["gateReleaseToEpochCommitSeconds"] = parse_iso(epoch2["connected_at"]) - release_wall

        server_events = parse_audit(h.live / "server.log")
        agent_a_events = parse_audit(h.live / "agent-a.log")
        agent_b_events = parse_audit(h.live / "agent-b.log")
        ids = {x for x in (target_cid, candidate_cid) if x}
        report["serverEvents"] = filter_events(server_events, call_ids=ids, device=h.device)
        report["agentAEvents"] = filter_events(agent_a_events, call_ids=ids, device=h.device)
        report["agentBEvents"] = filter_events(agent_b_events, call_ids=ids, device=h.device)
        report["deviceState"] = device_state(h)
        report["targetChannels"] = call_channels(h, target_cid)
        report["candidateChannels"] = call_channels(h, candidate_cid)
        report["workspaceLeases"] = workspace_leases(h, h.workspace)
        report["queueAfter"] = db_query_retry(h, "SELECT state,count(*) AS n FROM call_queue GROUP BY state")
        # Derive real interval measurements from the audited events.
        def at_of(cid, event):
            for row in server_events:
                if row.get("call_id") == cid and row.get("event") == event:
                    return row.get("at")
            return None
        t_dispatch = at_of(candidate_cid, "call.dispatch")
        t_val = at_of(candidate_cid, "call.result_validation")
        t_result = at_of(candidate_cid, "call.result")
        t_target_result = at_of(target_cid, "call.result")
        report["calibration"] = {
            "publishedToCandidateDispatch": (t_dispatch - t_pub) if t_dispatch else None,
            "publishedToCandidateValidation": (t_val - t_pub) if t_val else None,
            "publishedToCandidateResult": (t_result - t_pub) if t_result else None,
            "publishedToTargetResult": (t_target_result - t_pub) if t_target_result else None,
            "candidateDispatchToValidation": (t_val - t_dispatch) if t_dispatch and t_val else None,
        }
        report["ok"] = bool(published and candidate_cid and epoch2
                            and target_final.get("state") == "succeeded")
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()[-4000:]
    finally:
        report["cleanup"] = cleanup_live(h, h.relay)
        save_json(h.live / "calibration.json", report)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok") else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("calibrate", "run"), default="calibrate")
    parser.add_argument("--label", default="r20-cal")
    parser.add_argument("--attempts", type=int, default=12)
    args = parser.parse_args()
    if args.mode == "calibrate":
        return run_calibration(args.label)
    return run_suite(args.label, attempts=max(1, min(12, args.attempts)))


if __name__ == "__main__":
    raise SystemExit(main())
