#!/usr/bin/env python3
"""Real 20-way overlapping concurrency acceptance for M16 (groups A and B).

All device file/process/search actions go through the product MCP -> real Mac
agent. The harness only performs lifecycle, pairing, target confirmation
(software WebAuthn fixture, never claimed as a real user gesture) and read-only
DB/fixture observation.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import random
import shlex
import shutil
import sys
import threading
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY

LIMITS = {
    "device_active": 8, "device_read_active": 4, "device_write_active": 2,
    "device_process_active": 2, "device_search_active": 2, "context_active": 2,
    "device_queue": 64, "context_queue": 8, "server_active": 32, "server_queue": 512,
    "subject_active": 12, "subject_queue": 128, "workspace_active": 4, "workspace_queue": 32,
}


def payload_of(status: int, reply) -> tuple[int, dict, bool]:
    if isinstance(reply, dict) and "result" in reply:
        result = reply["result"]
        if not isinstance(result, dict):
            return status, {"code": "unexpected_result", "raw": str(result)[:300]}, True
        sc = result.get("structuredContent")
        if not isinstance(sc, dict):
            return status, {"code": "unexpected_result", "isError": bool(result.get("isError")),
                            "raw": str(result)[:300]}, True
        return status, sc, bool(result.get("isError"))
    if isinstance(reply, dict) and "error" in reply:
        err = reply["error"]
        if isinstance(err, dict):
            return status, {"code": "rpc_error", "rpcCode": err.get("code"),
                            "message": err.get("message")}, True
        return status, {"code": "rpc_error", "message": str(err)[:300]}, True
    return status, {"code": "unexpected_response", "httpStatus": status, "raw": str(reply)[:300]}, True


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.inflight = 0
        self.peak_inflight = 0

    def enter(self):
        with self.lock:
            self.inflight += 1
            self.peak_inflight = max(self.peak_inflight, self.inflight)

    def leave(self):
        with self.lock:
            self.inflight -= 1


class McpClient:
    def __init__(self, h: LiveHarness, home: Path, token: str, metrics: Metrics):
        self.h, self.home, self.token, self.metrics = h, home, token, metrics
        self.lock = threading.Lock()

    def call(self, tool: str, args: dict, key: str = ""):
        self.metrics.enter()
        try:
            with self.lock:
                body, headers = self.h.prepare_mcp(self.home, tool, args, key=key)
            status, reply = self.h.post_mcp(self.home, body, headers, token=self.token, timeout=90)
            return payload_of(status, reply)
        finally:
            self.metrics.leave()


RETRYABLE_CODES = {"capacity_exhausted", "device_busy", "projection_busy"}
TERMINAL_STATES = {"succeeded", "failed", "reconciling", "unknown"}


def merge_terminal(payload):
    """Flatten get_tool_result's durable snapshot without losing call metadata."""
    if not isinstance(payload, dict):
        return payload
    nested = payload.get("result")
    if payload.get("state") not in TERMINAL_STATES or not isinstance(nested, dict):
        return payload
    merged = dict(payload)
    merged.update(nested)
    for key in ("call_id", "state", "tool", "processFinal", "terminalObservation", "queue",
                "requestId", "deviceId", "revision", "messageId", "epoch"):
        if payload.get(key) is not None:
            merged[key] = payload[key]
    if payload.get("error") is not None:
        merged["error"] = payload["error"]
    if payload.get("code") is not None:
        merged["code"] = payload["code"]
    return merged


def wait_call_terminal(client: McpClient, payload: dict, timeout: float = 180.0) -> dict:
    """M16 submit may return an accepted queued envelope; wait on the same call."""
    if (not isinstance(payload, dict) or not payload.get("call_id")
            or payload.get("state") in TERMINAL_STATES):
        return merge_terminal(payload)
    cid = payload["call_id"]
    deadline = time.time() + timeout
    interval = 0.10
    last = payload
    while time.time() < deadline:
        _, got, _ = client.call("get_tool_result", {"call_id": cid})
        if got.get("code") in RETRYABLE_CODES:
            time.sleep(min(0.8, interval + random.uniform(0, 0.08)))
            continue
        last = got
        if got.get("state") in TERMINAL_STATES:
            return merge_terminal(got)
        if got.get("code") and not got.get("call_id"):
            return merge_terminal(got)
        time.sleep(interval + random.uniform(0, 0.08))
        interval = min(0.6, interval * 1.3)
    return merge_terminal(last)


def call_retry(client: McpClient, tool: str, args: dict, key: str = "", *,
               max_attempts: int = 120, deadline: float = 150.0, settle: bool = True):
    rejections = []
    started = time.time()
    wait = 0.15
    for attempt in range(max_attempts):
        status, payload, is_error = client.call(tool, args, key)
        if payload.get("code") in RETRYABLE_CODES and attempt + 1 < max_attempts and time.time() - started < deadline:
            retry_after = payload.get("retryAfter")
            delay = min(2.0, max(wait, float(retry_after) if isinstance(retry_after, (int, float)) else 0.0))
            rejections.append({"resource": payload.get("resource") or payload.get("quota"),
                               "code": payload.get("code"), "retryAfter": retry_after,
                               "attempt": attempt + 1})
            time.sleep(delay + random.uniform(0, 0.08))
            wait = min(2.0, wait * 1.25)
            continue
        if settle and payload.get("call_id") and payload.get("state") not in TERMINAL_STATES \
                and payload.get("code") not in RETRYABLE_CODES:
            payload = wait_call_terminal(client, payload, timeout=max(1.0, deadline - (time.time() - started)))
            is_error = "code" in payload or payload.get("state") in ("failed", "reconciling", "unknown")
        elif settle:
            payload = merge_terminal(payload)
            is_error = "code" in payload or payload.get("state") in ("failed", "reconciling", "unknown")
        return status, payload, is_error, rejections
    return status, payload, is_error, rejections


def wait_terminal(client: McpClient, cid: str, timeout: float = 180.0) -> dict:
    deadline = time.time() + timeout
    interval = 0.12
    last = {}
    while time.time() < deadline:
        _, payload, _ = client.call("get_tool_result", {"call_id": cid})
        if payload.get("code") in RETRYABLE_CODES:
            time.sleep(min(0.8, interval + random.uniform(0, 0.1)))
            continue
        last = payload
        if payload.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            return merge_terminal(payload)
        time.sleep(interval + random.uniform(0, 0.08))
        interval = min(0.6, interval * 1.3)
    return merge_terminal(last)


def extract_session(payload: dict):
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    return payload.get("session_id") or result.get("session_id")


def wait_process_session(client: McpClient, cid: str, timeout: float = 180.0) -> dict:
    deadline = time.time() + timeout
    interval = 0.12
    last = {}
    while time.time() < deadline:
        _, payload, _ = client.call("get_tool_result", {"call_id": cid})
        if payload.get("code") in RETRYABLE_CODES:
            time.sleep(min(0.8, interval + random.uniform(0, 0.1)))
            continue
        last = payload
        if extract_session(payload) or payload.get("state") in ("failed", "reconciling", "unknown"):
            return payload
        time.sleep(interval + random.uniform(0, 0.08))
        interval = min(0.6, interval * 1.3)
    return last


def wait_process_final(client: McpClient, cid: str, timeout: float = 180.0) -> dict:
    deadline = time.time() + timeout
    interval = 0.15
    last = {}
    while time.time() < deadline:
        _, payload, _ = client.call("get_tool_result", {"call_id": cid})
        if payload.get("code") in RETRYABLE_CODES:
            time.sleep(min(0.8, interval + random.uniform(0, 0.1)))
            continue
        last = payload
        if payload.get("processFinal") or payload.get("state") in ("failed", "reconciling", "unknown"):
            return payload
        time.sleep(interval + random.uniform(0, 0.08))
        interval = min(0.6, interval * 1.3)
    return last


def read_page(client: McpClient, device: str, workspace: str, session: str, stream: str, offset: int,
              length: int = 1024):
    args = {"deviceId": device, "workspaceId": workspace, "session_id": session,
            "stream": stream, "mode": "bytes", "offset": offset, "length": length}
    deadline = time.time() + 180.0
    misses = 0
    while time.time() < deadline:
        _, payload, _, _ = call_retry(client, "read_process_output", args, settle=False,
                                      max_attempts=120, deadline=max(1.0, deadline - time.time()))
        if payload.get("code") in RETRYABLE_CODES:
            time.sleep(0.15)
            continue
        page = payload.get(stream) if isinstance(payload.get(stream), dict) else None
        if (page is None and payload.get("call_id")
                and payload.get("state") not in TERMINAL_STATES):
            payload = wait_call_terminal(client, payload, timeout=max(1.0, deadline - time.time()))
            page = payload.get(stream) if isinstance(payload.get(stream), dict) else None
        else:
            payload = merge_terminal(payload)
            page = payload.get(stream) if isinstance(payload.get(stream), dict) else None
        if page is not None:
            return {"code": None, "data": page.get("data", ""), "eof": bool(page.get("eof")),
                    "nextOffset": int(page.get("nextOffset", offset + len(page.get("data", "").encode()))),
                    "byteOffset": page.get("byteOffset"), "truncated": page.get("truncated"),
                    "pageRequests": misses + 1}
        code = payload.get("code")
        if code and code not in ("output_page_pending",):
            return {"code": code, "data": "", "eof": False, "nextOffset": offset}
        # Queued synchronous reads return an accepted envelope before dispatch;
        # their durable result deliberately contains no stream bytes. Reissue a
        # new read at the same cursor (continueWith semantics), with a bounded
        # backoff so the queue is not flooded by duplicate reads.
        misses += 1
        time.sleep(min(0.6, 0.08 * misses))
    return {"code": "read_process_output_timeout", "data": "", "eof": False, "nextOffset": offset}


def drain_stream(client: McpClient, device: str, workspace: str, session: str, stream: str,
                 start_offset: int = 0, *, max_rounds: int = 40) -> dict:
    data, offset, eof, rounds, errors = "", start_offset, False, 0, []
    while not eof and rounds < max_rounds:
        rounds += 1
        page = read_page(client, device, workspace, session, stream, offset)
        if page["code"]:
            errors.append(page["code"])
            break
        data += page["data"]
        offset = page["nextOffset"]
        eof = page["eof"]
        if not eof:
            time.sleep(0.12)
    return {"data": data, "eof": eof, "rounds": rounds, "offset": offset, "errors": errors}


def run_search(client: McpClient, device: str, workspace: str, lane: str, key: str) -> dict:
    status, payload, is_error, rejections = call_retry(client, "start_search", {
        "deviceId": device, "workspaceId": workspace, "path": ".",
        "pattern": f"needle-{lane}", "searchType": "content", "pageSize": 4,
        "maxResults": 100, "timeout_ms": 15000}, key)
    rec = {"status": status, "capacityRejections": rejections, "code": payload.get("code"),
           "callId": payload.get("call_id"), "searchId": payload.get("search_id"),
           "pages": 0, "rows": 0, "paths": [], "snippets": [], "replayEqual": None,
           "pageErrors": [], "state": payload.get("searchState"), "completed": None,
           "pageRequests": 0}
    first = payload
    if not payload.get("search_id") and payload.get("call_id") and payload.get("state") not in TERMINAL_STATES:
        first = wait_call_terminal(client, payload, timeout=120)
    if not first.get("search_id") and first.get("call_id"):
        deadline = time.time() + 120
        interval = 0.15
        while time.time() < deadline and not first.get("search_id"):
            _, got, _ = client.call("get_tool_result", {"call_id": payload["call_id"]})
            if got.get("code") in RETRYABLE_CODES:
                time.sleep(interval + random.uniform(0, 0.08))
                continue
            result = got.get("result") if isinstance(got.get("result"), dict) else {}
            if result.get("search_id"):
                first = result
                break
            if got.get("state") in ("failed", "reconciling", "unknown"):
                first = {**payload, "state": got.get("state"), "code": got.get("error") or got.get("code")}
                break
            time.sleep(interval + random.uniform(0, 0.08))
            interval = min(0.6, interval * 1.3)
    rec["searchId"] = first.get("search_id") or rec["searchId"]
    rec["state"] = first.get("searchState") or rec["state"]
    sid = rec["searchId"]
    if not sid:
        rec["code"] = rec["code"] or first.get("code") or "no_search_id"
        return rec
    rows = list(first.get("results") or [])
    pages = [{"count": len(rows), "hasMore": first.get("hasMore"), "cursor": first.get("nextCursor"),
              "state": first.get("searchState")}]
    cursor, has_more = first.get("nextCursor"), bool(first.get("hasMore"))
    state = first.get("searchState")
    completed = bool(first.get("completed")) or state == "completed"
    guard = 0
    deadline = time.time() + 180.0
    # A running search may return hasMore=True with an empty page while the
    # worker is still scanning. Keep polling the same signed cursor until the
    # search is completed and hasMore is false, rather than treating an empty
    # running page as the end.
    while time.time() < deadline and guard < 240 and not (completed and not has_more):
        if not cursor:
            break
        guard += 1
        _, page, _, _ = call_retry(client, "get_more_search_results",
                                   {"search_id": sid, "cursor": cursor, "length": 4},
                                   max_attempts=16, deadline=30)
        if page.get("code"):
            rec["pageErrors"].append(page.get("code"))
            break
        got = list(page.get("results") or [])
        rows.extend(got)
        pages.append({"count": len(got), "hasMore": page.get("hasMore"),
                      "cursor": page.get("nextCursor"), "state": page.get("searchState")})
        cursor = page.get("nextCursor") or cursor
        has_more = bool(page.get("hasMore"))
        state = page.get("searchState") or state
        completed = bool(page.get("completed")) or state == "completed"
        if not got and not completed:
            time.sleep(0.12)
    rec["state"] = state
    rec["completed"] = completed
    rec["pageRequests"] = len(pages)
    rec["pages"] = sum(1 for page in pages if page["count"] > 0)
    rec["rows"] = len(rows)
    rec["paths"] = sorted({r.get("path") for r in rows})
    rec["snippets"] = [r.get("snippet") for r in rows]
    rec["hasMoreFinal"] = has_more
    _, listed_searches, _, _ = call_retry(client, "list_searches", {
        "deviceId": device, "workspaceId": workspace})
    rec["listSearches"] = [s.get("search_id") for s in listed_searches.get("searches", [])]
    # Cursor replay: the cursor returned by the first page must replay identically.
    if rec["pages"] >= 2 and pages[0].get("cursor"):
        c0 = pages[0]["cursor"]
        _, p1, _, _ = call_retry(client, "get_more_search_results", {"search_id": sid, "cursor": c0, "length": 4},
                                 max_attempts=16, deadline=30)
        _, p2, _, _ = call_retry(client, "get_more_search_results", {"search_id": sid, "cursor": c0, "length": 4},
                                 max_attempts=16, deadline=30)
        rec["replayEqual"] = (
            p1.get("results") == p2.get("results") and p1.get("nextCursor") == p2.get("nextCursor")
            and not p1.get("code") and not p2.get("code"))
    return rec


def run_process(client: McpClient, h: LiveHarness, spec: dict, cancel: bool, key: str) -> dict:
    lane, device, workspace = spec["lane"], spec["device"], spec["workspace"]
    sleep_seconds = 20.0 if cancel else 0.8
    script = (
        "import sys, time\n"
        f"lane = {lane!r}\n"
        "for i in range(8):\n"
        "    print('stdout', lane, 'row', i, flush=True)\n"
        "for i in range(3):\n"
        "    print('stderr', lane, 'row', i, file=sys.stderr, flush=True)\n"
        f"time.sleep({sleep_seconds})\n"
        "open('proc-effect.txt', 'w').write('proc-effect-' + lane + '\\n')\n"
        "print('stdout', lane, 'done', flush=True)\n"
    )
    command = shlex.join([PY, "-IS", "-c", script])
    status, payload, is_error, rejections = call_retry(client, "start_process", {
        "deviceId": device, "workspaceId": workspace, "command": command,
        "run_timeout_ms": 60000 if cancel else 30000, "timeout_ms": 250}, key, settle=False)
    rec = {"status": status, "capacityRejections": rejections, "code": payload.get("code"),
           "callId": payload.get("call_id"), "sessionId": extract_session(payload),
           "state": payload.get("state"), "cancel": cancel}
    cid = rec["callId"]
    if not cid:
        return rec
    got = wait_process_session(client, cid, timeout=180)
    rec["sessionId"] = rec["sessionId"] or extract_session(got)
    rec["startState"] = got.get("state")
    rec["startError"] = got.get("error")
    sid = rec["sessionId"]
    if not sid:
        return rec
    if cancel:
        # start_process itself waits briefly for early output, so the script has
        # already flushed its 8/3 lines and is sleeping. Cancel immediately
        # before queued reads can let the process finish naturally.
        _, kill_payload, _, kill_rejections = call_retry(client, "kill_process", {
            "deviceId": device, "workspaceId": workspace, "session_id": sid}, key + "-kill", settle=True)
        rec["killCallId"] = kill_payload.get("call_id")
        rec["killCode"] = kill_payload.get("code")
        rec["killCapacityRejections"] = kill_rejections
        if rec["killCallId"]:
            wait_terminal(client, rec["killCallId"], timeout=30)
    # list_sessions while the session is retained (own only; cross checked post-wave)
    _, listed, _, _ = call_retry(client, "list_sessions", {"deviceId": device, "workspaceId": workspace})
    rec["listSessions"] = [s.get("session_id") for s in listed.get("sessions", [])]
    # First page of both streams while running (paged continuation).
    out0 = read_page(client, device, workspace, sid, "stdout", 0)
    err0 = read_page(client, device, workspace, sid, "stderr", 0)
    rec["initialStdoutBytes"] = len(out0["data"])
    rec["initialStderrBytes"] = len(err0["data"])
    final = wait_process_final(client, cid, timeout=180)
    rec["finalState"] = final.get("state")
    pf = final.get("processFinal") or {}
    rec["processFinal"] = {k: pf.get(k) for k in ("process_state", "exit_code", "signal", "group_gone", "session_id")}
    out_rest = drain_stream(client, device, workspace, sid, "stdout", out0["nextOffset"], max_rounds=25)
    err_rest = drain_stream(client, device, workspace, sid, "stderr", err0["nextOffset"], max_rounds=25)
    stdout = out0["data"] + out_rest["data"]
    stderr = err0["data"] + err_rest["data"]
    rec["stdout"] = stdout[:2000]
    rec["stderr"] = stderr[:2000]
    rec["stdoutBytes"] = len(stdout.encode())
    rec["stderrBytes"] = len(stderr.encode())
    rec["stdoutEof"] = out_rest["eof"]
    rec["stderrEof"] = err_rest["eof"]
    rec["streamErrors"] = out_rest["errors"] + err_rest["errors"]
    if not cancel:
        _, effect, _, _ = call_retry(client, "read_file", {
            "deviceId": device, "workspaceId": workspace, "path": "proc-effect.txt"})
        rec["effectContent"] = effect.get("content")
        rec["effectCode"] = effect.get("code")
    return rec


def run_lane(spec: dict, h: LiveHarness, barrier: threading.Barrier, run_tag: str) -> dict:
    lane, device, workspace, client = spec["lane"], spec["device"], spec["workspace"], spec["client"]
    rec = {"lane": lane, "group": spec["group"], "account": spec["account"],
           "deviceId": device, "workspaceId": workspace,
           "contextId": spec.get("contextId"), "conversationId": spec.get("conversationId"),
           "adapterId": spec.get("adapterId"), "ops": {}, "errors": []}
    try:
        barrier.wait(timeout=120)
    except Exception as exc:  # noqa: BLE001
        rec["errors"].append(f"barrier: {type(exc).__name__}")
        return rec
    rec["tStart"] = time.time()
    try:
        # 1) Same-named private file: 10 lines with lane marker.
        content = "".join(f"lane={lane} needle-{lane} row={i}\n" for i in range(10))
        expected_sha = hashlib.sha256(content.encode()).hexdigest()
        _, payload, _, rej = call_retry(client, "write_file", {
            "deviceId": device, "workspaceId": workspace, "path": "same-name.txt",
            "content": content, "mode": "rewrite"}, f"{run_tag}-{lane}-write")
        w = {"callId": payload.get("call_id"), "initialState": payload.get("state"),
             "code": payload.get("code"), "capacityRejections": rej}
        if w["callId"] and payload.get("state") not in TERMINAL_STATES:
            term = wait_terminal(client, w["callId"], timeout=180)
        else:
            term = payload
        if w["callId"]:
            w["state"] = term.get("state")
            w["error"] = term.get("error")
            result = term.get("result") if isinstance(term.get("result"), dict) else {}
            w["afterSha256"] = term.get("afterSha256") or result.get("afterSha256")
            w["queue"] = {k: (term.get("queue") or {}).get(k) for k in ("fairnessSeq", "enqueuedAt", "startedAt", "finishedAt", "state")}
        else:
            w["state"] = payload.get("state")
            w["afterSha256"] = payload.get("afterSha256")
        w["expectedSha256"] = expected_sha
        _, readback, _, _ = call_retry(client, "read_file", {
            "deviceId": device, "workspaceId": workspace, "path": "same-name.txt"})
        w["readbackContent"] = readback.get("content")
        w["readbackCode"] = readback.get("code")
        rec["ops"]["privateWrite"] = w

        # 2) Conditional shared write race (same shared path across lanes in a workspace).
        _, race, _, race_rej = call_retry(client, "write_file", {
            "deviceId": device, "workspaceId": workspace, "path": "shared/race.txt",
            "content": f"race-winner-{lane}\n", "mode": "rewrite",
            "expected_sha256": spec["raceBaseSha"]}, f"{run_tag}-{lane}-race")
        r = {"callId": race.get("call_id"), "code": race.get("code"),
             "state": race.get("state"), "capacityRejections": race_rej}
        if r["callId"] and race.get("state") not in TERMINAL_STATES:
            term = wait_terminal(client, r["callId"], timeout=180)
        else:
            term = race
        if r["callId"]:
            r["state"] = term.get("state")
            r["error"] = term.get("error")
            result = term.get("result") if isinstance(term.get("result"), dict) else {}
            r["afterSha256"] = term.get("afterSha256") or result.get("afterSha256")
            r["resultCode"] = term.get("code") or result.get("code")
            r["code"] = r["resultCode"] or term.get("error") or r["code"]
        else:
            r["afterSha256"] = race.get("afterSha256")
        rec["ops"]["sharedRace"] = r

        # 3) Interleave processes and searches differently by lane parity.
        if int(lane[1:]) % 2 == 0:
            rec["ops"]["search"] = run_search(client, device, workspace, lane, f"{run_tag}-{lane}-search")
            rec["ops"]["process"] = run_process(client, h, spec, spec["cancel"], f"{run_tag}-{lane}-proc")
        else:
            rec["ops"]["process"] = run_process(client, h, spec, spec["cancel"], f"{run_tag}-{lane}-proc")
            rec["ops"]["search"] = run_search(client, device, workspace, lane, f"{run_tag}-{lane}-search")
    except Exception as exc:  # noqa: BLE001
        rec["errors"].append(f"{type(exc).__name__}: {exc}")
        rec["traceback"] = traceback.format_exc()[-1200:]
    finally:
        rec["tEnd"] = time.time()
    return rec


def clone_from(h: LiveHarness, src_home: Path, name: str) -> Path:
    home = h.live / name
    home.mkdir(mode=0o700, parents=True)
    (home / "private").mkdir(mode=0o700, exist_ok=True)
    for rel, mode in (("client-v1.json", 0o600), ("private/oauth.json", 0o600)):
        dst = home / rel
        shutil.copyfile(src_home / rel, dst)
        os.chmod(dst, mode)
    return home


def list_isolation_pass(lane_results: list[dict], by_lane: dict) -> dict:
    by_result = {r["lane"]: r for r in lane_results}

    def check_lane(item: dict) -> dict:
        lane = item["lane"]
        spec = by_lane[lane]
        client = spec["client"]
        device, workspace = spec["device"], spec["workspace"]
        peer = spec["peer"]
        other_result = by_result.get(peer) or {}
        own_ops = item.get("ops") or {}
        other_ops = other_result.get("ops") or {}
        own_ids = set()
        for key in ("privateWrite", "sharedRace", "process", "search"):
            cid = (own_ops.get(key) or {}).get("callId")
            if cid:
                own_ids.add(cid)
        other_ids = set()
        for key in ("privateWrite", "sharedRace", "process", "search"):
            cid = (other_ops.get(key) or {}).get("callId")
            if cid:
                other_ids.add(cid)
        _, calls, _, _ = call_retry(client, "list_remote_tool_calls", {"limit": 100})
        listed_ids = {c.get("callId") or c.get("call_id") for c in calls.get("calls", [])}
        _, sessions, _, _ = call_retry(client, "list_sessions", {"deviceId": device, "workspaceId": workspace})
        listed_sessions = {s.get("session_id") for s in sessions.get("sessions", [])}
        _, searches, _, _ = call_retry(client, "list_searches", {"deviceId": device, "workspaceId": workspace})
        listed_searches = {s.get("search_id") for s in searches.get("searches", [])}
        own_session = (own_ops.get("process") or {}).get("sessionId")
        other_session = (other_ops.get("process") or {}).get("sessionId")
        own_search = (own_ops.get("search") or {}).get("searchId")
        other_search = (other_ops.get("search") or {}).get("searchId")
        return {
            "lane": lane, "peer": peer,
            "callsOwnPresent": bool(own_ids) and own_ids <= listed_ids,
            "callsPeerAbsent": bool(other_ids) and not (other_ids & listed_ids),
            "sessionsOwnPresent": bool(own_session) and own_session in ((own_ops.get("process") or {}).get("listSessions") or []),
            "sessionsPeerAbsent": bool(other_session) and other_session not in listed_sessions,
            "searchesOwnPresent": bool(own_search) and own_search in ((own_ops.get("search") or {}).get("listSearches") or []),
            "searchesPeerAbsent": bool(other_search) and other_search not in listed_searches,
            "listedCallCount": len(listed_ids), "listedSessionCount": len(listed_sessions),
            "listedSearchCount": len(listed_searches),
            "listCodes": {"calls": calls.get("code"), "sessions": sessions.get("code"),
                          "searches": searches.get("code")},
        }

    with ThreadPoolExecutor(max_workers=12) as pool:
        return {r["lane"]: r for r in pool.map(check_lane, lane_results)}


def main() -> int:
    h = LiveHarness("r19-conc20")
    h.add_account("tenant_admin", username="conc-tenant-admin", client_id="meadeo-ctl-tenantb",
                  resource=h.base + "/api/v1", scopes=["admin:manage", "calls:read"], tenant="tenant-b")
    h.add_account("tenant_member", username="conc-tenant-member", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="tenant-b")
    ok = False
    try:
        h.begin()
        client_member = h.live / "client"
        client_tb = h.live / "client-tenantb"
        admin_tb = h.live / "admin-tenantb"
        h.login("client-tenantb", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"),
                account_key="tenant_member")
        h.login("admin-tenantb", "admin", ("--calls-read", "--client-id", "meadeo-ctl-tenantb"),
                account_key="tenant_admin")
        b1 = h.setup_device_for(client_member, h.live / "agent-conc-b1", h.live / "ws-conc-b1",
                                label="conc-b1")
        b2 = h.setup_device_for(client_tb, h.live / "agent-conc-b2", h.live / "ws-conc-b2",
                                label="conc-b2", admin_home=admin_tb)
        race_base = b"race-base\n"
        race_base_sha = hashlib.sha256(race_base).hexdigest()
        for ws in (h.ws, b1["workspacePath"], b2["workspacePath"]):
            (ws / "shared").mkdir(mode=0o700, parents=True, exist_ok=True)
            (ws / "shared/race.txt").write_bytes(race_base)
        h.summary["setup"] = {
            "groupA": {"deviceId": h.device, "workspaceId": h.workspace},
            "groupB1": {"deviceId": b1["deviceId"], "workspaceId": b1["workspaceId"], "account": "member/local"},
            "groupB2": {"deviceId": b2["deviceId"], "workspaceId": b2["workspaceId"], "account": "tenant-b"},
        }

        # Build lane specifications.
        lanes: list[dict] = []
        for i in range(20):
            lane = f"a{i:02d}"
            lanes.append({"lane": lane, "group": "A", "account": "member/local",
                          "home": h.clone_client("conc-" + lane), "device": h.device,
                          "workspace": h.workspace, "admin": h.live / "admin",
                          "host_user": "conc-host-a", "host_space": "conc-space-a",
                          "raceBaseSha": race_base_sha, "cancel": i == 0})
        for i in range(10):
            lane = f"b{i:02d}"
            lanes.append({"lane": lane, "group": "B1", "account": "member/local",
                          "home": h.clone_client("conc-" + lane), "device": b1["deviceId"],
                          "workspace": b1["workspaceId"], "admin": h.live / "admin",
                          "host_user": "conc-host-b1", "host_space": "conc-space-b1",
                          "raceBaseSha": race_base_sha, "cancel": False})
        for i in range(10):
            lane = f"c{i:02d}"
            lanes.append({"lane": lane, "group": "B2", "account": "tenant-b",
                          "home": clone_from(h, client_tb, "conc-" + lane), "device": b2["deviceId"],
                          "workspace": b2["workspaceId"], "admin": admin_tb,
                          "host_user": "conc-host-b2", "host_space": "conc-space-b2",
                          "raceBaseSha": race_base_sha, "cancel": False})

        def setup_one(spec: dict):
            last_err = None
            for attempt in range(2):
                adapter_id = f"host-conc-{spec['lane']}-{attempt}"
                if attempt:
                    if spec["group"] == "B2":
                        spec["home"] = clone_from(h, client_tb, f"conc-{spec['lane']}-r{attempt}")
                    else:
                        spec["home"] = h.clone_client(f"conc-{spec['lane']}-r{attempt}")
                try:
                    ctx = h.setup_context(
                        spec["home"], adapter_id=adapter_id, host_user=spec["host_user"],
                        host_space=spec["host_space"], target_device=spec["device"],
                        target_workspace=spec["workspace"], shared_paths=("shared",),
                        admin_home=spec["admin"])
                    return spec, ctx, None
                except Exception as exc:  # noqa: BLE001
                    last_err = f"{type(exc).__name__}: {exc}"
            return spec, None, last_err

        setup_results = []
        with ThreadPoolExecutor(max_workers=6) as pool:
            setup_results = list(pool.map(setup_one, lanes))
        setup_errors = {}
        for spec, ctx, err in setup_results:
            if err:
                setup_errors[spec["lane"]] = err
            else:
                spec["contextId"] = ctx["contextId"]
                spec["conversationId"] = ctx["conversationId"]
                spec["adapterId"] = ctx["adapterId"]
                spec["confirmationFixture"] = ctx.get("confirmationFixture")
        h.summary["setupErrors"] = setup_errors
        if setup_errors:
            raise RuntimeError(f"context setup failed for {len(setup_errors)} lanes: {list(setup_errors)[:5]}")

        metrics = Metrics()
        for spec in lanes:
            token = h.client_token(spec["home"])
            spec["client"] = McpClient(h, spec["home"], token, metrics)
        by_lane = {spec["lane"]: spec for spec in lanes}
        # Peer lane inside the same group for list isolation checks.
        for spec in lanes:
            if spec["group"] == "A":
                spec["peer"] = f"a{(int(spec['lane'][1:]) + 1) % 20:02d}"
            elif spec["group"] == "B1":
                spec["peer"] = f"b{(int(spec['lane'][1:]) + 1) % 10:02d}"
            else:
                spec["peer"] = f"c{(int(spec['lane'][1:]) + 1) % 10:02d}"

        # Background observer: DB state samples plus one mid-wave management CLI snapshot.
        samples = []
        midwave = {}
        stop_observer = threading.Event()
        wave_started = threading.Event()

        def observer():
            started = time.time()
            while not stop_observer.is_set():
                t = time.time() - started
                try:
                    rows = h.db_query("""SELECT q.device_id,q.workspace_id,q.context_id,q.permission_class,q.state,
                        coalesce(m.business_issuer,'') AS business_issuer,
                        coalesce(m.business_subject,'') AS business_subject,
                        coalesce(m.business_tenant,'') AS business_tenant
                        FROM call_queue q LEFT JOIN m16_calls m USING(call_id)
                        WHERE q.state IN ('queued','active')""")
                    by_state = {}
                    queued_device, queued_workspace, queued_subject, queued_context = Counter(), Counter(), Counter(), Counter()
                    for row in rows:
                        by_state.setdefault(row["state"], {})
                        by_state[row["state"]][row["permission_class"]] = by_state[row["state"]].get(row["permission_class"], 0) + 1
                        if row["state"] == "queued":
                            queued_device[row["device_id"]] += 1
                            queued_workspace[row["workspace_id"] or "-"] += 1
                            queued_context[row["context_id"] or "-"] += 1
                            queued_subject["|".join((row["business_issuer"], row["business_tenant"], row["business_subject"]))] += 1
                    leases = h.db_query("SELECT count(*) AS n FROM workspace_write_leases WHERE state IN ('active','quarantine','unknown')")[0]["n"]
                    calls = h.db_query("""SELECT state, count(*) AS n FROM call_details
                        WHERE state IN ('queued','dispatching','dispatched','acknowledged') GROUP BY state""")
                    slots = h.db_query("""WITH active_slots AS (
                        SELECT q.call_id,q.permission_class,q.context_id,q.device_id,q.workspace_id,d.tool AS tool,
                               coalesce(c.business_issuer,'') AS business_issuer,
                               coalesce(c.business_subject,'') AS business_subject,
                               coalesce(c.business_tenant,'') AS business_tenant
                        FROM call_queue q JOIN call_details d USING(call_id)
                        LEFT JOIN m16_calls c USING(call_id)
                        WHERE q.state='active' AND d.state IN ('queued','dispatching','dispatched','acknowledged')
                        UNION
                        SELECT l.call_id,c.permission_class,l.context_id,l.device_id,l.workspace_id,d.tool AS tool,
                               c.business_issuer,c.business_subject,c.business_tenant
                        FROM workspace_write_leases l JOIN m16_calls c USING(call_id)
                        JOIN call_details d USING(call_id)
                        JOIN call_queue q USING(call_id)
                        WHERE l.state IN ('active','quarantine','unknown') AND q.state!='active')
                        SELECT device_id,workspace_id,context_id,permission_class,business_issuer,
                               business_subject,business_tenant,tool FROM active_slots""")
                    active_device, active_device_class, active_class = Counter(), Counter(), Counter()
                    active_read, active_subject, active_workspace, active_context = Counter(), Counter(), Counter(), Counter()
                    active_context_all = Counter()
                    process_controls = {"list_sessions", "list_processes", "read_process_output",
                                        "interact_with_process", "kill_process"}
                    for row in slots:
                        active_device[row["device_id"]] += 1
                        active_context_all[row["context_id"] or "-"] += 1
                        control = (row["permission_class"] == "process" and row["tool"] in process_controls)
                        if control:
                            continue
                        active_device_class[f"{row['device_id']}:{row['permission_class']}"] += 1
                        active_class[row["permission_class"]] += 1
                        if row["permission_class"] in ("info", "read", "search"):
                            active_read[row["device_id"]] += 1
                        active_workspace[row["workspace_id"] or "-"] += 1
                        active_context[row["context_id"]] += 1
                        active_subject["|".join((row["business_issuer"], row["business_tenant"], row["business_subject"]))] += 1
                    samples.append({
                        "t": round(t, 3), "queue": by_state, "liveLeases": leases,
                        "inFlightCalls": sum(r["n"] for r in calls),
                        "clientInFlight": metrics.inflight,
                        "activeSlots": len(slots), "activeByClass": dict(active_class),
                        "activeByDevice": dict(active_device), "activeDeviceClass": dict(active_device_class),
                        "activeReadClass": dict(active_read), "activeBySubject": dict(active_subject),
                        "activeByWorkspace": dict(active_workspace), "activeByContext": dict(active_context),
                        "activeByContextAll": dict(active_context_all),
                        "queuedByDevice": dict(queued_device), "queuedByWorkspace": dict(queued_workspace),
                        "queuedBySubject": dict(queued_subject), "queuedByContext": dict(queued_context),
                    })
                    if not midwave and t > 1.25:
                        view = json.loads(h.cli("midwave-calls-list", h.live / "admin", "ctl", "--url", h.base,
                                                "calls", "list", "--workspace", h.workspace, "--include-queue").stdout)
                        locks = json.loads(h.cli("midwave-locks", h.live / "admin", "ctl", "--url", h.base,
                                                 "workspaces", "locks", "--id", h.workspace).stdout)
                        midwave["t"] = round(t, 3)
                        midwave["counts"] = view.get("counts")
                        midwave["queuedCount"] = len(view.get("queued") or [])
                        midwave["queuedSample"] = [{k: q.get(k) for k in ("callId", "permissionClass", "position", "fairnessSeq", "blockedOn", "retryAfter")}
                                                   for q in (view.get("queued") or [])[:4]]
                        midwave["locks"] = [{k: l.get(k) for k in ("lockKey", "state", "deviceEpoch", "leaseEpoch", "expiresAt", "waiters")}
                                            for l in (locks.get("leases") or [])[:6]]
                        midwave["lockCounts"] = locks.get("counts")
                        midwave["hasCredentialFields"] = any(
                            any(term in json.dumps(item).lower() for term in ("token", "secret", "password", "cookie"))
                            for item in (view, locks))
                except Exception as exc:  # noqa: BLE001
                    samples.append({"t": round(t, 3), "error": type(exc).__name__})
                stop_observer.wait(0.08)

        observer_thread = threading.Thread(target=observer, daemon=True)
        observer_thread.start()
        barrier = threading.Barrier(len(lanes))
        run_tag = "conc-" + h.tag
        wave_wall_start = time.time()
        with ThreadPoolExecutor(max_workers=len(lanes)) as pool:
            lane_results = list(pool.map(lambda s: run_lane(s, h, barrier, run_tag), lanes))
        wave_wall_end = time.time()
        stop_observer.set()
        observer_thread.join(timeout=3)
        h.summary["midwave"] = midwave
        h.summary["laneResults"] = lane_results

        # Post-wave list isolation pass (each lane lists only its own handles).
        list_iso = list_isolation_pass(lane_results, by_lane)
        h.summary["listIsolation"] = list_iso

        # Cross-conversation and cross-account handle checks while a process is live.
        cross = {}
        by_result = {r["lane"]: r for r in lane_results}
        a00, a01, c00 = [{**by_lane[name], "ops": by_result[name]["ops"]}
                         for name in ("a00", "a01", "c00")]
        long_script = f"import sys, time\nprint('cross-owner', {a00['lane']!r}, flush=True)\ntime.sleep(10)\n"
        _, cp, _, _ = call_retry(a00["client"], "start_process", {
            "deviceId": a00["device"], "workspaceId": a00["workspace"],
            "command": shlex.join([PY, "-IS", "-c", long_script]),
            "run_timeout_ms": 30000, "timeout_ms": 250}, run_tag + "-cross-owner")
        cross["ownerStart"] = {"callId": cp.get("call_id"), "code": cp.get("code")}
        owner_cid = cp.get("call_id")
        owner_sid = None
        if owner_cid:
            got = wait_process_session(a00["client"], owner_cid, timeout=120)
            owner_sid = extract_session(got)
            cross["ownerStart"]["sessionId"] = owner_sid
            cross["ownerStart"]["state"] = got.get("state")
        cross["ownerWriteCallId"] = a00["ops"].get("privateWrite", {}).get("callId")
        _, xs, _, _ = call_retry(a00["client"], "start_search", {
            "deviceId": a00["device"], "workspaceId": a00["workspace"], "path": ".",
            "pattern": "needle-a00", "searchType": "content", "pageSize": 4,
            "maxResults": 100, "timeout_ms": 15000}, run_tag + "-cross-search")
        cross["ownerSearchId"] = xs.get("search_id")
        cross["ownerSearchCursor"] = xs.get("nextCursor")
        cross["ownerSearchState"] = xs.get("searchState")
        if cross["ownerSearchId"]:
            _, ls, _, _ = call_retry(a00["client"], "list_searches", {
                "deviceId": a00["device"], "workspaceId": a00["workspace"]})
            cross["ownerSearchVisible"] = any(s.get("search_id") == cross["ownerSearchId"]
                                              for s in ls.get("searches", []))
            if cross["ownerSearchCursor"]:
                _, own_page, _, _ = call_retry(a00["client"], "get_more_search_results", {
                    "search_id": cross["ownerSearchId"], "cursor": cross["ownerSearchCursor"], "length": 4})
                cross["ownerSearchMoreCode"] = own_page.get("code")
                cross["ownerSearchMoreRows"] = len(own_page.get("results") or [])
        if owner_sid:
            # A01 (same account/device/workspace, different trusted conversation).
            _, r1, _, _ = call_retry(a01["client"], "read_process_output", {
                "deviceId": a01["device"], "workspaceId": a01["workspace"], "session_id": owner_sid,
                "stream": "both", "mode": "bytes", "offset": 0, "length": 1024})
            cross["peerReadOutput"] = r1.get("code")
            _, r2, _, _ = call_retry(a01["client"], "kill_process", {
                "deviceId": a01["device"], "workspaceId": a01["workspace"], "session_id": owner_sid},
                run_tag + "-cross-kill")
            cross["peerKill"] = r2.get("code")
            _, r3, _, _ = call_retry(a01["client"], "get_tool_result", {"call_id": owner_cid})
            cross["peerGetProcessResult"] = r3.get("code") or r3.get("state")
            if cross["ownerWriteCallId"]:
                _, r4, _, _ = call_retry(a01["client"], "get_tool_result",
                                         {"call_id": cross["ownerWriteCallId"]})
                cross["peerGetWriteResult"] = r4.get("code") or r4.get("state")
            if cross["ownerSearchId"]:
                cursor = cross["ownerSearchCursor"] or "0.0"
                _, r5, _, _ = call_retry(a01["client"], "get_more_search_results", {
                    "search_id": cross["ownerSearchId"], "cursor": cursor, "length": 4})
                cross["peerSearchMore"] = r5.get("code")
                _, r6, _, _ = call_retry(a01["client"], "stop_search", {"search_id": cross["ownerSearchId"]})
                cross["peerSearchStop"] = r6.get("code")
            # C00 (different business account/tenant/device/workspace) cannot read or control A00.
            _, r7, _, _ = call_retry(c00["client"], "read_process_output", {
                "deviceId": c00["device"], "workspaceId": c00["workspace"], "session_id": owner_sid,
                "stream": "both", "mode": "bytes", "offset": 0, "length": 1024})
            cross["accountReadOutput"] = r7.get("code")
            if cross["ownerWriteCallId"]:
                _, r8, _, _ = call_retry(c00["client"], "get_tool_result",
                                         {"call_id": cross["ownerWriteCallId"]})
                cross["accountGetResult"] = r8.get("code") or r8.get("state")
            # Owner process must still be alive after the denied cross attempts.
            _, still, _, _ = call_retry(a00["client"], "get_tool_result", {"call_id": owner_cid})
            cross["ownerSurvivedCross"] = ((not still.get("processFinal")) and still.get("state") == "succeeded"
                                           and still.get("process_state") == "running")
            _, kill_payload, _, _ = call_retry(a00["client"], "kill_process", {
                "deviceId": a00["device"], "workspaceId": a00["workspace"], "session_id": owner_sid},
                run_tag + "-cross-owner-kill")
            cross["ownerKillCallId"] = kill_payload.get("call_id")
            if cross["ownerKillCallId"]:
                wait_terminal(a00["client"], cross["ownerKillCallId"], timeout=30)
            owner_final = wait_process_final(a00["client"], owner_cid, timeout=30)
            cross["ownerFinal"] = {k: (owner_final.get("processFinal") or {}).get(k)
                                   for k in ("process_state", "signal", "exit_code", "group_gone")}
            # Reverse account check: member A01 reading C00's call.
            c00_write = c00["ops"].get("privateWrite", {}).get("callId")
            if c00_write:
                _, r9, _, _ = call_retry(a01["client"], "get_tool_result", {"call_id": c00_write})
                cross["memberGetTenantCall"] = r9.get("code") or r9.get("state")
        h.summary["crossHandles"] = cross

        # DB verification and timeline computation.
        call_owner = {}
        for item in lane_results:
            for op, oprec in item["ops"].items():
                cid = (oprec or {}).get("callId")
                if cid:
                    call_owner[cid] = (item["lane"], item["group"], op)
                kill_cid = (oprec or {}).get("killCallId")
                if kill_cid:
                    call_owner[kill_cid] = (item["lane"], item["group"], "killProcess")
        if cross.get("ownerStart", {}).get("callId"):
            call_owner[cross["ownerStart"]["callId"]] = ("cross", "A", "ownerProcess")
        if cross.get("ownerKillCallId"):
            call_owner[cross["ownerKillCallId"]] = ("cross", "A", "ownerKill")
        all_cids = list(call_owner)
        placeholders = ",".join("?" for _ in all_cids)
        queue_rows = h.db_query(f"""SELECT q.call_id,q.context_id,q.target_version,q.permission_class,
            q.fairness_seq,q.enqueued_at,q.started_at,q.finished_at,q.state AS queue_state,
            q.blocked_on,q.error AS queue_error,q.device_id,q.workspace_id,
            d.state AS call_state,d.error AS call_error,
            m.business_subject,m.business_tenant,m.private_namespace
            FROM call_queue q JOIN call_details d USING(call_id)
            LEFT JOIN m16_calls m USING(call_id)
            WHERE q.call_id IN ({placeholders})""", tuple(all_cids))
        queue_by_cid = {r["call_id"]: r for r in queue_rows}
        attempts = {r["call_id"]: r["n"] for r in h.db_query(
            f"SELECT call_id, count(*) AS n FROM dispatch_attempts WHERE call_id IN ({placeholders}) GROUP BY call_id",
            tuple(all_cids))}
        attempted_states = {}
        for row in h.db_query(f"""SELECT call_id,state,count(*) AS n FROM dispatch_attempts
                WHERE call_id IN ({placeholders}) GROUP BY call_id,state""", tuple(all_cids)):
            attempted_states.setdefault(row["call_id"], {})[row["state"]] = row["n"]
        sent_attempts = {cid: sum(states.get(name, 0) for name in ("sending", "sent", "receipt", "unknown"))
                         for cid, states in attempted_states.items()}
        abandoned_attempts = h.db_query("""SELECT call_id,message_id,sent_at FROM dispatch_attempts
            WHERE state='abandoned'""")
        permits = {r["call_id"]: r["n"] for r in h.db_query(
            f"SELECT call_id, count(*) AS n FROM call_send_permits WHERE call_id IN ({placeholders}) GROUP BY call_id",
            tuple(all_cids))}
        active_leases = h.db_query("""SELECT device_id,workspace_id,lock_key,call_id,state FROM workspace_write_leases
            WHERE state IN ('active','quarantine','unknown')""")
        residual_queue = h.db_query("SELECT call_id,state FROM call_queue WHERE state IN ('queued','active')")
        final_calls = h.db_query(f"SELECT call_id,state,error FROM call_details WHERE call_id IN ({placeholders})", tuple(all_cids))
        final_by_cid = {r["call_id"]: r for r in final_calls}
        # Attach queue timeline to lane results.
        timelines = []
        for cid, (lane, group, op) in call_owner.items():
            q = queue_by_cid.get(cid) or {}
            timelines.append({
                "lane": lane, "group": group, "op": op, "callId": cid,
                "permissionClass": q.get("permission_class"),
                "fairnessSeq": q.get("fairness_seq"),
                "enqueuedAt": q.get("enqueued_at"), "startedAt": q.get("started_at"),
                "finishedAt": q.get("finished_at"), "queueState": q.get("queue_state"),
                "callState": q.get("call_state"), "blockedOn": q.get("blocked_on"),
                "error": q.get("call_error"), "attempts": attempts.get(cid, 0),
                "permits": permits.get(cid, 0),
            })
        # Peak concurrency computed from queue intervals (started_at..finished_at) and observer samples.
        def overlap_peak(items, key_start="startedAt", key_end="finishedAt"):
            events = []
            for it in items:
                if it.get(key_start) and it.get(key_end):
                    events.append((it[key_start], 1))
                    events.append((it[key_end], -1))
            events.sort()
            cur = peak = 0
            for _, delta in events:
                cur += delta
                peak = max(peak, cur)
            return peak
        active_samples = [s for s in samples if "queue" in s]
        peak_queued = max([sum((s["queue"].get("queued") or {}).values()) for s in active_samples] or [0])
        peak_active = max([sum((s["queue"].get("active") or {}).values()) for s in active_samples] or [0])
        peak_inflight_calls = max([s.get("inFlightCalls", 0) for s in active_samples] or [0])
        peak_client_inflight = max([s.get("clientInFlight", 0) for s in active_samples] + [metrics.peak_inflight])
        peak_leases = max([s.get("liveLeases", 0) for s in active_samples] or [0])
        peak_slots = max([s.get("activeSlots", 0) for s in active_samples] or [0])
        def peak_map(field):
            out = {}
            for sample in active_samples:
                for key, value in (sample.get(field) or {}).items():
                    out[key] = max(out.get(key, 0), value)
            return out
        class_peaks = {cls: 0 for cls in ("info", "read", "search", "write", "process")}
        for cls, value in peak_map("activeByClass").items():
            class_peaks[cls] = value
        by_device = peak_map("activeByDevice")
        by_device_class = peak_map("activeDeviceClass")
        by_device_read = peak_map("activeReadClass")
        by_subject = peak_map("activeBySubject")
        by_workspace = peak_map("activeByWorkspace")
        by_context = peak_map("activeByContext")
        by_context_all = peak_map("activeByContextAll")
        queued_by_device = peak_map("queuedByDevice")
        queued_by_workspace = peak_map("queuedByWorkspace")
        queued_by_subject = peak_map("queuedBySubject")
        queued_by_context = peak_map("queuedByContext")
        group_a_timeline = [t for t in timelines if t["group"] == "A"]
        group_b_timeline = [t for t in timelines if t["group"] in ("B1", "B2")]
        metrics_out = {
            "waveWallSeconds": round(wave_wall_end - wave_wall_start, 3),
            "peakClientInFlight": peak_client_inflight,
            "peakServerInFlightCalls": peak_inflight_calls,
            "peakQueueActive": peak_active,
            "peakQueueQueued": peak_queued,
            "peakActiveSlots": peak_slots,
            "peakActiveByClass": class_peaks,
            "peakActiveByDevice": by_device,
            "peakActiveByDeviceClass": by_device_class,
            "peakActiveReadClassByDevice": by_device_read,
            "peakActiveBySubject": by_subject,
            "peakActiveByWorkspace": by_workspace,
            "peakActiveByContext": by_context,
            "peakActiveByContextAll": by_context_all,
            "peakQueuedByDevice": queued_by_device,
            "peakQueuedByWorkspace": queued_by_workspace,
            "peakQueuedBySubject": queued_by_subject,
            "peakQueuedByContext": queued_by_context,
            "peakLiveLeases": peak_leases,
            "derivedQueueActivePeak": overlap_peak(timelines),
            "derivedGroupAActivePeak": overlap_peak(group_a_timeline),
            "derivedGroupBActivePeak": overlap_peak(group_b_timeline),
            "capacityRejectionCount": sum(len((op or {}).get("capacityRejections") or [])
                                          for r in lane_results for op in r["ops"].values()),
            "capacityRejectionCodes": dict(Counter(
                (rej.get("code") or "unknown") for r in lane_results for op in r["ops"].values()
                for rej in ((op or {}).get("capacityRejections") or []))),
            "sampleCount": len(active_samples),
            "sampleFirst": active_samples[:2],
            "samplePeakQueued": max(active_samples, key=lambda s: sum((s["queue"].get("queued") or {}).values()), default={}),
            "samplePeakActive": max(active_samples, key=lambda s: sum((s["queue"].get("active") or {}).values()), default={}),
            "dispatchOrderFirst12": [{"lane": t["lane"], "op": t["op"], "fairnessSeq": t["fairnessSeq"],
                                       "startedAt": t["startedAt"], "permissionClass": t["permissionClass"]}
                                      for t in sorted([t for t in timelines if t["startedAt"]],
                                                      key=lambda x: x["startedAt"])[:12]],
        }
        h.summary["metrics"] = metrics_out
        h.summary["db"] = {
            "queueRows": len(queue_rows), "attempts": attempts, "sentAttempts": sent_attempts,
            "abandonedAttempts": len(abandoned_attempts), "permits": permits,
            "activeLeases": active_leases, "residualQueue": residual_queue,
            "finalStates": {cid: {"state": final_by_cid.get(cid, {}).get("state"),
                                  "error": final_by_cid.get(cid, {}).get("error")} for cid in all_cids},
            "timelines": timelines,
        }

        # Final management CLI views (exact contract commands).
        final_calls = h.cli("final-calls-list", h.live / "admin", "ctl", "--url", h.base,
                            "calls", "list", "--workspace", h.workspace, "--include-queue")
        final_locks = h.cli("final-locks", h.live / "admin", "ctl", "--url", h.base,
                            "workspaces", "locks", "--id", h.workspace)
        fc, fl = json.loads(final_calls.stdout), json.loads(final_locks.stdout)
        h.summary["finalAdmin"] = {
            "callsListExit": final_calls.returncode, "locksExit": final_locks.returncode,
            "callsCounts": fc.get("counts"), "locksCounts": fl.get("counts"),
            "credentialFields": any(term in (final_calls.stdout + final_locks.stdout).lower()
                                    for term in ("token", "secret", "password", "cookie")),
        }

        # Evaluate checks.
        A = [r for r in lane_results if r["group"] == "A"]
        B1 = [r for r in lane_results if r["group"] == "B1"]
        B2 = [r for r in lane_results if r["group"] == "B2"]
        all_lanes = lane_results

        def write_ok(r):
            w = r["ops"].get("privateWrite", {})
            return (w.get("state") == "succeeded" and w.get("afterSha256") == w.get("expectedSha256")
                    and w.get("readbackContent") and f"lane={r['lane']} " in w.get("readbackContent", ""))

        def race_outcome(r):
            rc = r["ops"].get("sharedRace", {})
            if rc.get("state") == "succeeded" and rc.get("afterSha256"):
                return "winner"
            if rc.get("state") == "failed" and rc.get("code") in ("digest_mismatch", "file_changed", "conflict"):
                return "conflict"
            return f"other:{rc.get('state')}:{rc.get('code')}:{rc.get('error')}"

        def search_ok(r):
            s = r["ops"].get("search", {})
            snippets = s.get("snippets") or []
            return (bool(s.get("searchId")) and s.get("completed") is True and s.get("state") == "completed"
                    and s.get("rows") == 10 and s.get("paths") == ["same-name.txt"]
                    and s.get("pages", 0) >= 2 and s.get("replayEqual") is True and not s.get("pageErrors")
                    and bool(snippets) and all(f"needle-{r['lane']}" in x for x in snippets)
                    and s.get("hasMoreFinal") is False)

        def process_ok(r):
            p = r["ops"].get("process", {})
            if r["lane"] == "a00":
                out, err = p.get("stdout", ""), p.get("stderr", "")
                out_lines = [ln for ln in out.splitlines() if ln.strip()]
                err_lines = [ln for ln in err.splitlines() if ln.strip()]
                own_out = len(out_lines) == 8 and all(f"stdout {r['lane']} " in ln for ln in out_lines)
                own_err = len(err_lines) == 3 and all(f"stderr {r['lane']} " in ln for ln in err_lines)
                return (p.get("processFinal", {}).get("process_state") == "cancelled"
                        and p.get("processFinal", {}).get("group_gone") is True
                        and p.get("sessionId") is not None and not p.get("streamErrors")
                        and own_out and own_err and p.get("stdoutEof") and p.get("stderrEof"))
            out, err = p.get("stdout", ""), p.get("stderr", "")
            lines = [ln for ln in out.splitlines() if ln.strip()]
            own_out = len(lines) == 9 and all(f"stdout {r['lane']} " in ln for ln in lines)
            own_err = len(err.splitlines()) == 3 and all(f"stderr {r['lane']} " in ln for ln in err.splitlines())
            return (p.get("processFinal", {}).get("process_state") == "exited"
                    and p.get("processFinal", {}).get("exit_code") == 0
                    and p.get("processFinal", {}).get("group_gone") is True
                    and own_out and own_err and p.get("stdoutEof") and p.get("stderrEof")
                    and p.get("effectContent") == f"proc-effect-{r['lane']}\n")

        def list_iso_ok(lane: str) -> bool:
            li = list_iso.get(lane, {})
            return bool(li.get("callsOwnPresent") and li.get("callsPeerAbsent")
                        and li.get("sessionsOwnPresent") and li.get("sessionsPeerAbsent")
                        and li.get("searchesOwnPresent") and li.get("searchesPeerAbsent"))

        race_A = {r["lane"]: race_outcome(r) for r in A}
        race_B1 = {r["lane"]: race_outcome(r) for r in B1}
        race_B2 = {r["lane"]: race_outcome(r) for r in B2}
        winners = {**{k: v for k, v in race_A.items() if v == "winner"},
                   **{k: v for k, v in race_B1.items() if v == "winner"},
                   **{k: v for k, v in race_B2.items() if v == "winner"}}
        # Read shared race file through MCP (A01) and independently observe fixture files.
        _, race_read_a, _, _ = call_retry(a01["client"], "read_file", {
            "deviceId": a01["device"], "workspaceId": a01["workspace"], "path": "shared/race.txt"})
        race_contents = {"groupA_mcp": race_read_a.get("content"),
                         "groupA_fixture": (h.ws / "shared/race.txt").read_text(),
                         "groupB1_fixture": (Path(b1["workspacePath"]) / "shared/race.txt").read_text(),
                         "groupB2_fixture": (Path(b2["workspacePath"]) / "shared/race.txt").read_text()}
        h.summary["sharedRaceContents"] = race_contents
        winner_content = {g: f"race-winner-{next((k for k, v in winners.items() if k[0] == p), 'none')}\n"
                          for g, p in (("A", "a"), ("B1", "b"), ("B2", "c"))}
        one_winner_each = (
            list(race_A.values()).count("winner") == 1 and list(race_A.values()).count("conflict") == 19
            and list(race_B1.values()).count("winner") == 1 and list(race_B1.values()).count("conflict") == 9
            and list(race_B2.values()).count("winner") == 1 and list(race_B2.values()).count("conflict") == 9)
        race_contents_match = (
            race_contents["groupA_mcp"] == winner_content["A"] == race_contents["groupA_fixture"]
            and race_contents["groupB1_fixture"] == winner_content["B1"]
            and race_contents["groupB2_fixture"] == winner_content["B2"]
            and len({race_contents["groupA_fixture"], race_contents["groupB1_fixture"], race_contents["groupB2_fixture"]}) == 3)

        distinct_contexts = len({(r["contextId"], r["conversationId"], r["adapterId"]) for r in all_lanes}) == 40
        group_a_contexts = len({r["contextId"] for r in A}) == 20 and len({r["conversationId"] for r in A}) == 20
        group_a_namespaces = {queue_by_cid.get(r["ops"].get("privateWrite", {}).get("callId"), {}).get("private_namespace") for r in A}
        group_a_namespaces.discard(None)
        no_same_name_on_real_roots = all(not (Path(ws) / "same-name.txt").exists()
                                         for ws in (h.ws, b1["workspacePath"], b2["workspacePath"]))
        no_proc_effect_on_real_roots = all(not (Path(ws) / "proc-effect.txt").exists()
                                           for ws in (h.ws, b1["workspacePath"], b2["workspacePath"]))
        group_a_private_distinct = len({r["ops"].get("privateWrite", {}).get("readbackContent") for r in A}) == 20
        account_set = {(r["account"]) for r in B1 + B2}
        b_tenants = {r["account"] for r in B1} == {"member/local"} and {r["account"] for r in B2} == {"tenant-b"}
        unsent_abandoned_ok = all(r.get("message_id") is None and r.get("sent_at") is None
                                  for r in abandoned_attempts)
        duplicate_sent_attempts = h.db_query("""SELECT call_id,count(*) AS n FROM dispatch_attempts
            WHERE state IN ('sending','sent','receipt','unknown')
            GROUP BY call_id HAVING count(*)>1""")
        duplicate_permits = h.db_query("""SELECT call_id,count(*) AS n FROM call_send_permits
            GROUP BY call_id HAVING count(*)>1""")
        residual_calls = h.db_query("""SELECT call_id,state FROM call_details
            WHERE state IN ('queued','dispatching','dispatched','acknowledged')""")
        # Every lane sent a process/search/write; each successful call has exactly one attempt/permit.
        sent_cids = [t["callId"] for t in timelines if t["callState"] in ("succeeded", "failed")
                     and t["permissionClass"] in ("write", "process", "search")]
        single_dispatch = (
            len(sent_cids) > 0
            and all(sent_attempts.get(cid, 0) == 1 and permits.get(cid, 0) == 1 for cid in sent_cids)
            and all(sent_attempts.get(cid, 0) == 1 for cid in all_cids)
            and all(permits.get(cid, 0) == 1 for cid in all_cids)
            and unsent_abandoned_ok
        )
        def max_device_class(cls: str) -> int:
            return max([v for k, v in by_device_class.items() if k.endswith(":" + cls)] or [0])
        read_class_peak_total = sum(class_peaks.get(name, 0) for name in ("info", "read", "search"))
        quota_ok = (
            metrics_out["peakActiveSlots"] <= LIMITS["server_active"]
            and all(v <= LIMITS["device_active"] for v in by_device.values())
            and all(v <= LIMITS["device_read_active"] for v in by_device_read.values())
            and max_device_class("search") <= LIMITS["device_search_active"]
            and max_device_class("write") <= LIMITS["device_write_active"]
            and max_device_class("process") <= LIMITS["device_process_active"]
            and all(v <= LIMITS["context_active"] for v in by_context.values())
            and all(v <= LIMITS["subject_active"] for v in by_subject.values())
            and all(v <= LIMITS["workspace_active"] for v in by_workspace.values())
            and all(v <= LIMITS["device_queue"] for v in queued_by_device.values())
            and all(v <= LIMITS["context_queue"] for v in queued_by_context.values())
            and all(v <= LIMITS["subject_queue"] for v in queued_by_subject.values())
            and all(v <= LIMITS["workspace_queue"] for v in queued_by_workspace.values())
            and peak_queued <= LIMITS["server_queue"]
            and peak_queued > 0)
        checks = {
            "context_setup_all_40": len(setup_errors) == 0 and len(all_lanes) == 40,
            "distinct_40_contexts": distinct_contexts,
            "group_a_20_conversations": group_a_contexts,
            "group_a_20_distinct_private_namespaces": len(group_a_namespaces) == 20,
            "group_a_same_authorization_device_workspace": len({(r["account"], r["deviceId"], r["workspaceId"]) for r in A}) == 1,
            "group_b_two_isolated_accounts_10_each": b_tenants and len(B1) == 10 and len(B2) == 10
                and len({r["deviceId"] for r in B1 + B2}) == 2 and len({r["workspaceId"] for r in B1 + B2}) == 2
                and len({r["contextId"] for r in B1 + B2}) == 20,
            "all_40_private_same_name_writes_ok": all(write_ok(r) for r in all_lanes),
            "all_40_read_own_marker_not_other": all(
                r["ops"].get("privateWrite", {}).get("readbackContent", "").startswith(f"lane={r['lane']} ")
                for r in all_lanes) and group_a_private_distinct,
            "private_copies_absent_from_real_roots": no_same_name_on_real_roots and no_proc_effect_on_real_roots,
            "shared_race_one_winner_per_workspace": one_winner_each and race_contents_match,
            "all_40_searches_paginated_and_isolated": all(search_ok(r) for r in all_lanes),
            "all_40_processes_output_isolated": all(process_ok(r) for r in all_lanes),
            "cancel_one_spares_other_19_in_group_a": (
                A[0]["lane"] == "a00" and process_ok(A[0]) and all(process_ok(r) for r in A[1:])
                and all(search_ok(r) and write_ok(r) for r in A)),
            "list_sessions_searches_calls_isolated_all_40": all(list_iso_ok(r["lane"]) for r in all_lanes),
            "real_overlap_observed": metrics_out["peakClientInFlight"] >= 10 and metrics_out["peakQueueActive"] >= 2
                and metrics_out["derivedQueueActivePeak"] >= 2 and metrics_out["peakQueueQueued"] >= 10
                and metrics_out["peakActiveSlots"] >= 2 and metrics_out["derivedGroupAActivePeak"] >= 2
                and metrics_out["derivedGroupBActivePeak"] >= 2,
            "queue_and_limits_observed": quota_ok,
            "single_dispatch_and_permit_per_call": (
                single_dispatch and not duplicate_sent_attempts and not duplicate_permits),
            "no_residual_active_calls": len(residual_queue) == 0 and len(residual_calls) == 0,
            "no_residual_leases": len(active_leases) == 0,
            "all_our_calls_terminal": all(final_by_cid.get(cid, {}).get("state") in ("succeeded", "failed")
                                         for cid in all_cids),
            "admin_final_views_clean": (h.summary["finalAdmin"]["callsCounts"]["scope"]["active"] == 0
                                        and h.summary["finalAdmin"]["callsCounts"]["scope"]["queued"] == 0
                                        and h.summary["finalAdmin"]["locksCounts"].get("heldLocks") == 0
                                        and not h.summary["finalAdmin"]["credentialFields"]),
            "cross_conversation_handles_denied": (
                cross.get("peerReadOutput") in ("process_session_not_found", "resource_forbidden", "process_session_lost")
                and cross.get("peerKill") in ("process_session_not_found", "resource_forbidden")
                and cross.get("peerGetProcessResult") in ("call_not_found", "resource_forbidden", "not_found")
                and cross.get("peerGetWriteResult") in ("call_not_found", "resource_forbidden", "not_found")
                and cross.get("peerSearchMore") in ("search_not_found", "search_expired", "resource_forbidden")
                and cross.get("peerSearchStop") in ("search_not_found", "search_expired", "resource_forbidden")
                and cross.get("ownerSurvivedCross") is True
                and cross.get("ownerFinal", {}).get("process_state") == "cancelled"
                and cross.get("ownerFinal", {}).get("group_gone") is True),
            "cross_account_handles_denied": (
                cross.get("accountReadOutput") in ("process_session_not_found", "resource_forbidden", "process_session_lost")
                and cross.get("accountGetResult") in ("call_not_found", "resource_forbidden", "not_found")
                and cross.get("memberGetTenantCall") in ("call_not_found", "resource_forbidden", "not_found")),
        }
        h.summary["checks"] = checks
        h.summary["observed"] = {
            "laneCount": len(all_lanes),
            "raceA": race_A, "raceB1": race_B1, "raceB2": race_B2,
            "groupAAccounts": sorted({r["account"] for r in A}),
            "groupBAccounts": sorted(account_set),
            "peakClientInFlight": metrics_out["peakClientInFlight"],
            "peakQueueActive": metrics_out["peakQueueActive"],
            "peakQueueQueued": metrics_out["peakQueueQueued"],
            "derivedQueueActivePeak": metrics_out["derivedQueueActivePeak"],
            "midwaveQueuedSample": midwave.get("queuedSample"),
            "midwaveLockCounts": midwave.get("lockCounts"),
            "capacityRejectionCount": metrics_out["capacityRejectionCount"],
            "capacityRejectionCodes": metrics_out["capacityRejectionCodes"],
            "quotaPeaks": {
                "activeSlots": metrics_out["peakActiveSlots"],
                "byClass": class_peaks,
                "readClassTotal": read_class_peak_total,
                "byDevice": by_device,
                "byDeviceClass": by_device_class,
                "byDeviceReadClass": by_device_read,
                "byContext": by_context,
                "bySubject": by_subject,
                "byWorkspace": by_workspace,
                "queuedByDevice": queued_by_device,
                "queuedByContext": queued_by_context,
                "queuedBySubject": queued_by_subject,
                "queuedByWorkspace": queued_by_workspace,
                "queuedTotal": peak_queued,
            },
        }
        ok = all(checks.values())
        h.summary["ok"] = ok
        print(json.dumps({"ok": ok, "checks": checks, "evidence": str(h.write_summary())}, ensure_ascii=False))
    except Exception as exc:  # noqa: BLE001
        h.summary["error"] = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
        try:
            print("EVIDENCE", h.write_summary())
        except Exception:
            pass
        return 1
    finally:
        h.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
