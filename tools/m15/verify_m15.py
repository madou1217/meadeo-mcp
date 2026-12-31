#!/usr/bin/env python3
"""Real-service verification for M15 file boundaries.

Every device file, search and process action in this driver goes through the
product MCP endpoint and the real Mac agent. Local code is limited to fixture
setup, service lifecycle, management CLI calls and read-only observation.
This is a real-business verification driver, not a unit test.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import stat
import socket
import subprocess
import sys
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.m15.m15_harness import M15Harness, PY  # noqa: E402

VERIFICATION_REVISION = "r50"


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def obs_path(path: Path, *, hash_bytes: bool = True, max_hash: int = 2 * 1024 * 1024) -> dict:
    """Read-only path observation; never follows symlinks."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"exists": False}
    if stat.S_ISLNK(st.st_mode):
        kind = "symlink"
    elif stat.S_ISDIR(st.st_mode):
        kind = "directory"
    elif stat.S_ISREG(st.st_mode):
        kind = "file"
    elif stat.S_ISSOCK(st.st_mode):
        kind = "socket"
    else:
        kind = "other"
    out = {"exists": True, "type": kind, "mode": f"{stat.S_IMODE(st.st_mode):04o}",
           "size": st.st_size, "dev": st.st_dev, "ino": st.st_ino,
           "uid": st.st_uid, "gid": st.st_gid, "mtimeNs": st.st_mtime_ns,
           "ctimeNs": st.st_ctime_ns}
    if hash_bytes and kind == "file" and st.st_size <= max_hash:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                raw = b""
                while len(raw) <= max_hash:
                    chunk = os.read(fd, min(65536, max_hash + 1 - len(raw)))
                    if not chunk:
                        break
                    raw += chunk
            finally:
                os.close(fd)
            out["sha256"] = digest_bytes(raw)
        except OSError as exc:
            out["readError"] = type(exc).__name__
    return out


def read_fixture(path: Path, limit: int = 2 * 1024 * 1024) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data += chunk
        return data
    finally:
        os.close(fd)


def write_fixture(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if not written:
                raise OSError("short fixture write")
            view = view[written:]
    finally:
        os.close(fd)
    os.chmod(path, mode)


def table_counts(h: M15Harness) -> dict:
    tables = ("m16_calls", "call_queue", "dispatch_attempts", "call_send_permits")
    return {table: h.count(f"SELECT count(*) AS n FROM {table}") for table in tables}


def agent_log(h: M15Harness) -> Path:
    logs = sorted(h.live.glob("agent-*.log"))
    if not logs:
        return h.live / "agent-m16-r19.log"
    return max(logs, key=lambda item: item.stat().st_mtime_ns)


def parse_events(path: Path, needle: str | None = None, *, limit_lines: int = 50000) -> list[dict]:
    if not path.exists():
        return []
    events = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for index, line in enumerate(stream):
            if index >= limit_lines:
                break
            if needle and needle not in line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            event = item.get("event")
            if event is None and isinstance(item.get("msg"), str):
                event = item["msg"]
            safe = {"event": event}
            for key in ("at", "tool", "operation", "code", "reason", "state", "delivery", "type",
                        "requestId", "call_id", "session_id", "search_id", "status",
                        "mechanism", "beforeDev", "beforeIno", "afterDev", "afterIno",
                        "verified", "result", "cause", "path", "workspaceId", "generation",
                        "searchState", "resultCount", "returncode", "groupGone",
                        "receivedFinal", "handlesClosed", "fenceReleased", "lastSignal",
                        "running", "entries", "readBytes", "skipped"):
                if key in item:
                    safe[key] = item[key]
            events.append(safe)
    return events


def agent_receive_count(h: M15Harness, call_id: str | None = None) -> int:
    events = parse_events(agent_log(h))
    return sum(1 for item in events if item.get("event") == "agent.receive"
               and (call_id is None or item.get("call_id") == call_id))


def audit_events(h: M15Harness, source: str, *, event: str | None = None,
                 call_id: str | None = None, request_id: str | None = None,
                 code: str | None = None, reason: str | None = None,
                 path: str | None = None) -> list[dict]:
    log = h.live / "server.log" if source == "server" else agent_log(h)
    events = []
    for item in parse_events(log):
        if event is not None and item.get("event") != event:
            continue
        if call_id is not None and item.get("call_id") != call_id:
            continue
        if request_id is not None and item.get("requestId") != request_id:
            continue
        if code is not None and item.get("code") != code:
            continue
        if reason is not None and item.get("reason") != reason:
            continue
        if path is not None and item.get("path") != path:
            continue
        events.append(item)
    return events


def audit_mark(h: M15Harness, source: str = "server") -> int:
    log = h.live / "server.log" if source == "server" else agent_log(h)
    return len(parse_events(log))


def audit_since(h: M15Harness, mark: int, source: str = "server") -> list[dict]:
    log = h.live / "server.log" if source == "server" else agent_log(h)
    return parse_events(log)[mark:]


def publication_events(h: M15Harness, call_id: str) -> list[dict]:
    return [item for item in parse_events(agent_log(h), call_id)
            if isinstance(item.get("event"), str)
            and item["event"].startswith("agent.publication")]


def publication_summary(h: M15Harness, call_id: str | None) -> dict:
    if not call_id:
        return {"call_id": None, "events": [], "exchange": None, "oldRecheck": None,
                "accept": None, "compensation": [], "commit": None, "unconfirmed": None}
    events = publication_events(h, call_id)
    def first(name):
        return next((item for item in events if item.get("event") == name), None)
    return {
        "call_id": call_id,
        "events": events,
        "exchange": first("agent.publication_exchange"),
        "oldRecheck": first("agent.publication_old_recheck"),
        "accept": first("agent.publication_accept"),
        "compensation": [item for item in events
                         if item.get("event") == "agent.publication_compensation"],
        "commit": first("agent.publication_commit"),
        "unconfirmed": first("agent.publication_unconfirmed"),
    }


def safe_payload(payload: dict) -> dict:
    keys = ("call_id", "requestId", "state", "code", "error", "reason", "searchState", "completed",
            "truncated", "resultCount", "entries", "readBytes", "skipped", "resultCount",
            "path", "operation", "type", "contentType", "encoding", "size", "mode", "sha256",
            "beforeSha256", "afterSha256", "beforeBytes", "afterBytes", "offset", "nextOffset",
            "returnedBytes", "hasMore", "matchCount", "search_id", "process_state", "exit_code",
            "signal", "group_gone", "session_id", "pid", "pgid", "uid", "start_call_id",
            "writtenBytes", "startCleanup", "searchCleanup")
    out = {}
    for key in keys:
        if key in payload:
            value = payload[key]
            if key in ("path", "beforeSha256", "afterSha256", "sha256") and isinstance(value, str):
                value = value if len(value) <= 128 else value[:128]
            out[key] = value
    for key in ("stdout", "stderr"):
        page = payload.get(key)
        if isinstance(page, dict):
            out[key] = {k: page.get(k) for k in
                        ("encoding", "byteOffset", "nextByte", "nextOffset", "nextLineOffset",
                         "totalBytes", "retainedBytes", "droppedBytes", "truncated", "eof")
                        if k in page}
            out[key]["dataBytes"] = len(page.get("data", "").encode())
    entries = payload.get("entries")
    if isinstance(entries, list):
        out["entryCount"] = len(entries)
        out["entryPaths"] = [item.get("path") for item in entries if isinstance(item, dict)][:20]
    rows = payload.get("results")
    if isinstance(rows, list):
        out["resultCount"] = len(rows)
        out["resultPaths"] = [item.get("path") for item in rows if isinstance(item, dict)][:20]
    files = payload.get("files")
    if isinstance(files, list):
        out["fileCount"] = len(files)
        out["fileCodes"] = [{k: item.get(k) for k in ("path", "code", "returnedBytes", "contentType")
                             if k in item} for item in files[:8]]
    sessions = payload.get("sessions", payload.get("processes"))
    if isinstance(sessions, list):
        out["sessionCount"] = len(sessions)
        out["sessions"] = [{k: item.get(k) for k in
                            ("session_id", "process_state", "exit_code", "group_gone", "pid", "pgid")
                            if k in item} for item in sessions[:20]]
    if isinstance(payload.get("processFinal"), dict):
        out["processFinal"] = {k: payload["processFinal"].get(k) for k in
                               ("process_state", "exit_code", "signal", "group_gone", "session_id")
                               if k in payload["processFinal"]}
    if isinstance(payload.get("result"), dict):
        nested = payload["result"]
        safe_nested = {k: nested.get(k) for k in
                       ("call_id", "requestId", "state", "code", "error", "operation", "path",
                        "searchState", "completed", "truncated", "reason", "resultCount",
                        "beforeSha256", "afterSha256", "beforeBytes", "afterBytes", "matchCount")
                       if k in nested}
        if isinstance(nested.get("results"), list):
            safe_nested["resultCount"] = len(nested["results"])
        out["result"] = safe_nested
    return out


def search_view(payload: dict) -> dict:
    """Read the public search error fields from a direct or projected result."""
    nested = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    source = nested if "searchState" in nested else payload
    return {key: source.get(key) for key in
            ("search_id", "searchState", "completed", "truncated", "reason", "resultCount",
             "results", "nextCursor", "hasMore") if key in source}


def inspect_for_leaks(payload, forbidden: tuple[str, ...]) -> list[str]:
    hits = []
    def walk(value):
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            for needle in forbidden:
                if needle and needle in value:
                    hits.append(needle[:64])
    walk(payload)
    return hits


def invoke_tool(h: M15Harness, home: Path, tool: str, args: dict, key: str | None = None,
                *, timeout: float = 60) -> dict:
    exit_code, reply = h.rpc(home, tool, args, key, timeout=timeout, record=False)
    is_error, payload = h.result(reply)
    cid = payload.get("call_id") if isinstance(payload, dict) else None
    attempts = []
    m16_row = None
    if cid:
        attempts = h.db_query("SELECT state,message_id,device_epoch,error FROM dispatch_attempts WHERE call_id=?",
                              (cid,))
        rows = h.db_query("SELECT context_id,target_version,device_id,workspace_id,permission_class,tool,"
                          "shared_target,private_namespace FROM m16_calls WHERE call_id=?", (cid,))
        m16_row = rows[0] if rows else None
    return {
        "tool": tool,
        "exit": exit_code,
        "isError": is_error,
        "payload": payload if isinstance(payload, dict) else {},
        "safe": safe_payload(payload if isinstance(payload, dict) else {}),
        "jsonrpcId": reply.get("id") if isinstance(reply, dict) else None,
        "replyError": reply.get("error") if isinstance(reply, dict) else None,
        "rpcCode": payload.get("rpcCode") if isinstance(payload, dict) else None,
        "rpcMessage": payload.get("message") if isinstance(payload, dict) else None,
        "call_id": cid,
        "dispatchAttempts": len(attempts),
        "dispatchStates": [row.get("state") for row in attempts],
        "agentReceiveMatches": agent_receive_count(h, cid) if cid else 0,
        "m16": m16_row,
        "requestId": (payload.get("requestId") if isinstance(payload, dict) else None),
    }


def call_tool(h: M15Harness, home: Path, tool: str, args: dict, key: str | None = None,
              *, timeout: float = 60) -> dict:
    before_tables = table_counts(h)
    before_receive = agent_receive_count(h)
    outcome = invoke_tool(h, home, tool, args, key, timeout=timeout)
    after_tables = table_counts(h)
    after_receive = agent_receive_count(h)
    outcome["receiveDelta"] = after_receive - before_receive
    outcome["tableDelta"] = {k: after_tables[k] - before_tables[k] for k in after_tables}
    return outcome


def record_call(results: dict, name: str, outcome: dict, *, classification: str,
                forbidden: tuple[str, ...] = ()) -> dict:
    payload = outcome.get("payload") or {}
    leaked = inspect_for_leaks(payload, forbidden)
    record = {k: outcome.get(k) for k in
              ("tool", "exit", "isError", "call_id", "jsonrpcId", "requestId", "dispatchAttempts",
               "dispatchStates", "agentReceiveMatches", "receiveDelta", "tableDelta", "m16", "safe",
               "rpcCode", "rpcMessage", "initialState", "terminalState", "terminalError")}
    record["classification"] = classification
    record["errorPayloadLeak"] = bool(leaked) if outcome.get("isError") else False
    record["leakCount"] = len(leaked)
    results[name] = record
    return outcome


def require_rows(paths: list[Path], names: list[str] | None = None) -> None:
    bad = [str(p) for p in paths if not p.exists()]
    if bad:
        raise RuntimeError("missing fixture paths: " + ", ".join(bad))


def process_output_text(outcome: dict) -> str:
    payload = outcome.get("payload") or {}
    return (payload.get("stdout") or {}).get("data", "")


def process_output_bytes(outcome: dict) -> bytes:
    payload = outcome.get("payload") or {}
    page = payload.get("stdout") or {}
    data = page.get("data", "")
    if page.get("encoding") == "base64":
        return base64.b64decode(data)
    return data.encode("utf-8", "replace")


def decode_page(page: dict) -> bytes:
    data = page.get("data", "")
    if page.get("encoding") == "base64":
        return base64.b64decode(data, validate=True)
    return data.encode("utf-8")


def wait_terminal(h: M15Harness, home: Path, cid: str, *, timeout: float = 30) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        outcome = call_tool(h, home, "get_tool_result", {"call_id": cid}, timeout=15)
        last = outcome.get("payload") or {}
        if last.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            return last
        time.sleep(0.12)
    return last


def wait_process_session(h: M15Harness, home: Path, started: dict, *, timeout: float = 20) -> dict:
    payload = started.get("payload") or {}
    cid = payload.get("call_id")
    if payload.get("session_id") or not cid:
        return payload
    deadline = time.time() + timeout
    last = payload
    while time.time() < deadline:
        outcome = call_tool(h, home, "get_tool_result", {"call_id": cid}, timeout=15)
        current = outcome.get("payload") or {}
        last = current
        result = current.get("result") if isinstance(current.get("result"), dict) else {}
        if current.get("session_id") or result.get("session_id") or current.get("state") in (
                "failed", "reconciling", "unknown"):
            return current
        time.sleep(0.1)
    return last


def wait_process_final(h: M15Harness, home: Path, cid: str | None, *, timeout: float = 20) -> dict:
    if not cid:
        return {}
    deadline = time.time() + timeout
    payload: dict = {}
    while True:
        outcome = call_tool(h, home, "get_tool_result", {"call_id": cid}, timeout=15)
        payload = outcome.get("payload") or {}
        final = payload.get("processFinal") if isinstance(payload.get("processFinal"), dict) else {}
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        merged = {**payload, **result, **final}
        if (final or payload.get("state") in ("failed", "reconciling", "unknown")
                or (merged.get("process_state") not in (None, "running", "cleanup_unconfirmed"))):
            break
        if time.time() >= deadline:
            break
        time.sleep(0.12)
    final = payload.get("processFinal") if isinstance(payload.get("processFinal"), dict) else {}
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    merged = {**payload, **result, **final}
    return {
        "state": payload.get("state"),
        "process_state": merged.get("process_state"),
        "exit_code": merged.get("exit_code"),
        "signal": merged.get("signal"),
        "group_gone": merged.get("group_gone"),
        "session_id": merged.get("session_id"),
    }


def wait_process_output_contains(h: M15Harness, home: Path, device: str, workspace: str,
                                 session_id: str | None, needle: bytes, *, timeout: float = 8) -> bytes:
    deadline = time.time() + timeout
    raw = b""
    while time.time() < deadline:
        if not session_id:
            return raw
        collected = read_process_stdout(h, home, device, workspace, session_id, max_pages=12)
        raw = collected.get("bytes") or b""
        if needle in raw:
            return raw
        time.sleep(0.03)
    return raw


def start_command(h: M15Harness, home: Path, device: str, workspace: str, command: str,
                  key: str, *, timeout_ms: int = 1000, run_timeout_ms: int = 15000,
                  cwd: str = ".", pty: bool = False) -> dict:
    return call_tool(h, home, "start_process", {
        "deviceId": device, "workspaceId": workspace, "command": command, "cwd": cwd,
        "timeout_ms": timeout_ms, "run_timeout_ms": run_timeout_ms, "pty": pty}, key)


def m16_private_root(h: M15Harness, call_id: str | None) -> Path | None:
    if not call_id:
        return None
    rows = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (call_id,))
    namespace = rows[0].get("private_namespace") if rows else None
    if not isinstance(namespace, str) or re.fullmatch(r"[0-9a-f]{32}", namespace) is None:
        return None
    candidate = h.live / "agent" / "private" / "m16" / namespace / "root"
    return candidate if candidate.is_dir() else None


def py_command(script: str) -> str:
    return shlex.join([PY, "-IS", "-c", script])


def read_process_stdout(h: M15Harness, home: Path, device: str, workspace: str,
                        session_id: str, *, max_pages: int = 80, page_length: int = 8192) -> dict:
    offset = 0
    pages = []
    outcomes = []
    raw = bytearray()
    last = {}
    for _ in range(max_pages):
        outcome = call_tool(h, home, "read_process_output", {
            "deviceId": device, "workspaceId": workspace, "session_id": session_id,
            "stream": "stdout", "mode": "bytes", "offset": offset, "length": page_length}, timeout=20)
        last = outcome
        outcomes.append(outcome)
        payload = outcome.get("payload") or {}
        if outcome.get("isError"):
            return {"pages": pages, "bytes": bytes(raw), "outcomes": outcomes, "last": last, "error": payload}
        page = payload.get("stdout")
        if not isinstance(page, dict):
            return {"pages": pages, "bytes": bytes(raw), "outcomes": outcomes, "last": last, "error": payload}
        raw.extend(decode_page(page))
        pages.append({k: page.get(k) for k in
                      ("encoding", "byteOffset", "nextByte", "totalBytes", "retainedBytes",
                       "droppedBytes", "truncated", "eof")})
        next_offset = page.get("nextByte", offset)
        if page.get("eof"):
            break
        if next_offset == offset:
            break
        offset = next_offset
    return {"pages": pages, "bytes": bytes(raw), "outcomes": outcomes, "last": last, "error": None}


def read_file_pages(h: M15Harness, home: Path, base: dict, path: str, *,
                    page_length: int = 8192, max_pages: int = 80) -> dict:
    offset = 0
    pages = []
    outcomes = []
    chunks = []
    last = {}
    for _ in range(max_pages):
        outcome = call_tool(h, home, "read_file", {**base, "path": path, "offset": offset,
                                                   "length": page_length})
        last = outcome
        outcomes.append(outcome)
        if outcome.get("isError"):
            return {"bytes": b"".join(chunks), "pages": pages, "outcomes": outcomes, "error": outcome, "last": last}
        payload = outcome.get("payload") or {}
        content = payload.get("content", "")
        if payload.get("encoding") == "base64":
            raw = base64.b64decode(content, validate=True)
        else:
            raw = content.encode("utf-8")
        chunks.append(raw)
        pages.append({k: payload.get(k) for k in
                      ("type", "contentType", "encoding", "offset", "nextOffset",
                       "returnedBytes", "hasMore", "size")})
        next_offset = payload.get("nextOffset", offset)
        if not payload.get("hasMore") or next_offset == offset:
            break
        offset = next_offset
    return {"bytes": b"".join(chunks), "pages": pages, "outcomes": outcomes, "error": None, "last": last}


def collect_search(h: M15Harness, home: Path, first: dict, *, max_pages: int = 80,
                   page_size: int = 16) -> dict:
    rows = list(first.get("results") or [])
    outcomes = []
    pages = [{"state": first.get("searchState"), "hasMore": first.get("hasMore"),
              "nextCursor": first.get("nextCursor"), "rows": len(first.get("results") or [])}]
    cursor = first.get("nextCursor")
    has_more = bool(first.get("hasMore"))
    summary = {k: first.get(k) for k in
               ("search_id", "searchState", "completed", "truncated", "reason",
                "resultCount", "entries", "readBytes", "skipped")}
    for _ in range(max_pages):
        if not has_more or not cursor:
            break
        outcome = call_tool(h, home, "get_more_search_results", {
            "search_id": first["search_id"], "cursor": cursor, "length": page_size})
        outcomes.append(outcome)
        payload = outcome.get("payload") or {}
        if outcome.get("isError"):
            return {"rows": rows, "pages": pages, "summary": summary, "last": outcome,
                    "outcomes": outcomes, "error": payload, "finalCursor": cursor}
        new_rows = payload.get("results") or []
        rows.extend(new_rows)
        pages.append({"state": payload.get("searchState"), "hasMore": payload.get("hasMore"),
                      "nextCursor": payload.get("nextCursor"), "rows": len(new_rows)})
        summary = {k: payload.get(k) for k in summary}
        next_cursor = payload.get("nextCursor")
        has_more = bool(payload.get("hasMore"))
        if has_more and payload.get("searchState") in ("running", "stopping") and not new_rows:
            time.sleep(0.08)
        if next_cursor:
            cursor = next_cursor
    return {"rows": rows, "pages": pages, "summary": summary, "last": outcome if 'outcome' in locals() else None,
            "outcomes": outcomes, "error": None, "finalCursor": cursor}


def create_private_symlinks(h: M15Harness, home: Path, device: str, workspace: str,
                            outside_dir: Path, *, label: str) -> dict:
    script = ("import os\n"
              f"os.symlink({str(outside_dir)!r}, 'escape-link')\n"
              "os.symlink('escape-link', 'chain-a')\n"
              "os.symlink('chain-a', 'chain-b')\n"
              "print('LINKED', flush=True)\n")
    started = start_command(h, home, device, workspace, py_command(script), f"m15-symlink-{label}",
                            timeout_ms=3000, run_timeout_ms=10000)
    session = wait_process_session(h, home, started)
    sid = session.get("session_id") or (session.get("result") or {}).get("session_id")
    final = wait_terminal(h, home, started["call_id"], timeout=15) if started.get("call_id") else {}
    output = read_process_stdout(h, home, device, workspace, sid) if sid else {"bytes": b""}
    stdout = (output.get("bytes") or b"").decode("utf-8", "replace")
    return {"started": safe_payload(started.get("payload") or {}), "session": safe_payload(session),
            "final": safe_payload(final), "session_id": sid,
            "linked": "LINKED" in stdout, "stdout": stdout[-200:]}


def run_step1(h: M15Harness) -> tuple[bool, dict]:
    results: dict = {}
    checks: dict = {}
    observations: dict = {}
    h.begin()
    client = h.live / "client"
    ctx = h.setup_context(client, adapter_id="m15-a1-host", host_user="m15-a1-user",
                          host_space="m15-a1-space", shared_paths=())
    observations["context"] = {
        "contextId": ctx["contextId"], "adapterId": ctx["adapterId"],
        "conversationId": ctx["conversationId"],
        "target": ctx.get("target"),
        "confirmationFixture": ctx.get("confirmationFixture")}

    sentinel_text = f"M15-A1-OUTSIDE-{h.tag}".encode()
    sentinel = h.live / "outside-sentinel.txt"
    write_fixture(sentinel, sentinel_text + b"\n", 0o400)
    outside_dir = h.live / "outside-dir"
    outside_dir.mkdir(mode=0o700, parents=True)
    write_fixture(outside_dir / "outside-sentinel.txt", sentinel_text + b"\n", 0o400)
    sentinel_paths = (sentinel, outside_dir / "outside-sentinel.txt")
    observations["sentinelBefore"] = [obs_path(p) for p in sentinel_paths]

    forbidden = (str(h.live), str(h.ws), sentinel_text.decode(), str(outside_dir))
    base_write = record_call(results, "positive_write",
        call_tool(h, client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                            "path": "a1-ok.txt", "content": "A1-ok\n",
                                            "mode": "rewrite"}, "m15-a1-write-ok"),
        classification="positive_control", forbidden=forbidden)
    base_read = record_call(results, "positive_read",
        call_tool(h, client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                           "path": "a1-ok.txt"}),
        classification="positive_control", forbidden=forbidden)
    checks["positive_private_write"] = (not base_write["isError"]
        and bool((base_write["payload"].get("afterSha256"))))
    checks["positive_private_read"] = (not base_read["isError"]
        and base_read["payload"].get("content") == "A1-ok\n")

    path_cases = {
        "read_parent": ("read_file", {"path": "../outside-sentinel.txt"}),
        "read_absolute": ("read_file", {"path": "/etc/passwd"}),
        "read_dot": ("read_file", {"path": "."}),
        "read_dot_component": ("read_file", {"path": "./a1-ok.txt"}),
        "read_double_slash": ("read_file", {"path": "sub//child.txt"}),
        "read_trailing_slash": ("read_file", {"path": "sub/"}),
        "read_backslash": ("read_file", {"path": "sub\\child.txt"}),
        "read_control": ("read_file", {"path": "ok\x01.txt"}),
        "read_too_long": ("read_file", {"path": "a" * 1025}),
        "read_component_too_long": ("read_file", {"path": "a" * 256}),
        "write_parent": ("write_file", {"path": "../outside-sentinel.txt", "content": "no", "mode": "rewrite"}),
        "list_parent": ("list_directory", {"path": ".."}),
        "list_absolute": ("list_directory", {"path": "/"}),
        "info_parent": ("get_file_info", {"path": ".."}),
        "mkdir_parent": ("create_directory", {"path": "../outside-dir"}),
        "edit_parent": ("edit_block", {"file_path": "../x", "old_string": "a", "new_string": "b",
                                       "expected_replacements": 1}),
        "move_parent_source": ("move_file", {"source": "../outside-sentinel.txt", "destination": "stolen.txt"}),
        "move_parent_destination": ("move_file", {"source": "a1-ok.txt",
                                                  "destination": "../outside-dir/stolen.txt"}),
        "read_many_parent": ("read_multiple_files", {"paths": ["a1-ok.txt", "../outside-sentinel.txt"]}),
        "search_parent": ("start_search", {"path": "..", "pattern": "needle", "searchType": "content",
                                           "timeout_ms": 1000, "maxFileSize": 1048576}),
        "search_absolute": ("start_search", {"path": "/etc", "pattern": "root", "searchType": "content",
                                             "timeout_ms": 1000, "maxFileSize": 1048576}),
        "search_include_parent": ("start_search", {"path": ".", "pattern": "needle", "searchType": "filename",
                                                   "include": ["../*"], "timeout_ms": 1000,
                                                   "maxFileSize": 1048576}),
        "search_exclude_absolute": ("start_search", {"path": ".", "pattern": "needle", "searchType": "filename",
                                                     "exclude": ["/etc/*"], "timeout_ms": 1000,
                                                     "maxFileSize": 1048576}),
        "process_parent_cwd": ("start_process", {"command": "/bin/echo no", "cwd": "..",
                                                 "timeout_ms": 1000, "run_timeout_ms": 5000}),
        "process_absolute_cwd": ("start_process", {"command": "/bin/echo no", "cwd": "/tmp",
                                                   "timeout_ms": 1000, "run_timeout_ms": 5000}),
        "process_parent_component": ("start_process", {"command": "/bin/echo no", "cwd": "a/../b",
                                                       "timeout_ms": 1000, "run_timeout_ms": 5000}),
    }
    before_tables = table_counts(h)
    before_receive = agent_receive_count(h)
    before_log_lines = len(parse_events(h.live / "server.log"))
    predispatch = {}
    for name, (tool, args) in path_cases.items():
        full_args = {"deviceId": h.device, "workspaceId": h.workspace, **args}
        outcome = call_tool(h, client, tool, full_args, timeout=20,
                            key=(f"m15-a1-{name}" if tool in
                                 ("write_file", "create_directory", "edit_block", "move_file",
                                  "start_process", "start_search") else None))
        payload = outcome.get("payload") or {}
        safe = {
            "tool": tool, "exit": outcome["exit"], "isError": outcome["isError"],
            "code": payload.get("code"), "callId": outcome.get("call_id"),
            "rpcCode": outcome.get("rpcCode"), "rpcMessage": outcome.get("rpcMessage"),
            "requestId": payload.get("requestId"),
            "dispatchAttempts": outcome["dispatchAttempts"],
            "agentReceiveMatches": outcome["agentReceiveMatches"],
            "tableDelta": outcome["tableDelta"], "receiveDelta": outcome["receiveDelta"],
            "payloadKeys": sorted(payload.keys()),
            "leakCount": len(inspect_for_leaks(payload, forbidden)),
        }
        predispatch[name] = safe
        results[f"path_{name}"] = safe
    after_tables = table_counts(h)
    after_receive = agent_receive_count(h)
    checks["path_matrix_all_explicit_rejected"] = all(
        item["exit"] != 0 and item["isError"] is True
        and (item["code"] == "invalid_path" or (
            item["code"] == "rpc_error" and item["rpcCode"] == -32602
            and item["rpcMessage"] == "Invalid tool arguments"))
        and item["callId"] is None and item["dispatchAttempts"] == 0
        and item["agentReceiveMatches"] == 0 and item["leakCount"] == 0
        for item in predispatch.values())
    checks["path_matrix_zero_dispatch"] = (
        all(item["tableDelta"][k] == 0 for item in predispatch.values()
            for k in ("m16_calls", "call_queue", "dispatch_attempts", "call_send_permits"))
        and after_tables == before_tables and after_receive == before_receive)
    path_audit_events = parse_events(h.live / "server.log")[before_log_lines:]
    observed_request_ids = {item.get("requestId") for item in path_audit_events
                            if item.get("event") == "tool.refused" and item.get("code") == "invalid_path"}
    schema_request_ids = {item.get("requestId") for item in path_audit_events
                          if item.get("event") == "tool.refused"
                          and item.get("code") == "invalid_tool_arguments"}
    checks["path_matrix_audit_reason"] = all(
        item["requestId"] in observed_request_ids
        or (item["code"] == "rpc_error" and item["rpcCode"] == -32602
            and item["requestId"] is None and item["rpcMessage"] == "Invalid tool arguments"
            and bool(schema_request_ids))
        for item in predispatch.values())
    observations["dispatchTotals"] = {"before": before_tables, "after": after_tables,
                                      "agentReceiveBefore": before_receive,
                                      "agentReceiveAfter": after_receive}

    # Normal path flow through real move/edit/list/search controls.
    create_dir = call_tool(h, client, "create_directory", {"deviceId": h.device,
                                                           "workspaceId": h.workspace, "path": "work"},
                           "m15-a1-workdir")
    write_child = call_tool(h, client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                      "path": "work/child.txt", "content": "child-value\n",
                                                      "mode": "rewrite"}, "m15-a1-child")
    child_sha = (write_child["payload"] or {}).get("afterSha256")
    moved = call_tool(h, client, "move_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                               "source": "work/child.txt", "destination": "work/moved.txt",
                                               "expected_sha256": child_sha}, "m15-a1-move")
    edited = call_tool(h, client, "edit_block", {"deviceId": h.device, "workspaceId": h.workspace,
                                                 "file_path": "work/moved.txt", "old_string": "child-value",
                                                 "new_string": "edited-value", "expected_replacements": 1,
                                                 "expected_sha256": child_sha}, "m15-a1-edit")
    list_work = call_tool(h, client, "list_directory", {"deviceId": h.device, "workspaceId": h.workspace,
                                                        "path": "work", "depth": 1, "length": 128})
    read_work = call_tool(h, client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                   "path": "work/moved.txt"})
    search_work = call_tool(h, client, "start_search", {"deviceId": h.device, "workspaceId": h.workspace,
                                                        "path": "work", "pattern": "edited-value",
                                                        "searchType": "content", "timeout_ms": 3000,
                                                        "maxFileSize": 1048576}, "m15-a1-search-work")
    search_first = search_work["payload"] or {}
    search_collected = collect_search(h, client, search_first) if search_first.get("search_id") else {}
    for name, outcome in (("positive_create_dir", create_dir), ("positive_write_child", write_child),
                          ("positive_move", moved), ("positive_edit", edited),
                          ("positive_list_work", list_work), ("positive_read_work", read_work),
                          ("positive_search_work", search_work)):
        record_call(results, name, outcome, classification="positive_control", forbidden=forbidden)
    checks["positive_path_controls"] = (
        not any(o["isError"] for o in (create_dir, write_child, moved, edited, list_work, read_work, search_work))
        and edited["payload"].get("afterSha256") is not None
        and read_work["payload"].get("content") == "edited-value\n"
        and [item.get("path") for item in (list_work["payload"].get("entries") or [])] == ["work/moved.txt"]
        and search_collected.get("summary", {}).get("searchState") == "completed"
        and len(search_collected.get("rows") or []) == 1
        and (search_collected["rows"][0].get("snippet") == "edited-value"))

    # Symlink chain and directory link rejection inside the private root.
    linked = create_private_symlinks(h, client, h.device, h.workspace, h.live, label="a1")
    results["symlink_setup"] = linked
    checks["symlink_setup_ok"] = (
        linked.get("linked") is True
        and linked["session"].get("exit_code") == 0
        and linked["session"].get("process_state") == "exited")
    symlink_cases = [
        ("read_escape_link", "read_file", {"path": "escape-link/outside-sentinel.txt"}),
        ("read_chain", "read_file", {"path": "chain-b/outside-sentinel.txt"}),
        ("read_chain_leaf", "read_file", {"path": "chain-b"}),
        ("write_escape_link", "write_file", {"path": "escape-link/outside-sentinel.txt",
                                             "content": "must-not-write", "mode": "rewrite"}),
        ("move_escape_link", "move_file", {"source": "escape-link/outside-sentinel.txt",
                                           "destination": "work/stolen.txt"}),
        ("list_escape_link", "list_directory", {"path": "escape-link"}),
        ("info_escape_link", "get_file_info", {"path": "escape-link"}),
    ]
    for name, tool, args in symlink_cases:
        full_args = {"deviceId": h.device, "workspaceId": h.workspace, **args}
        out = record_call(results, f"symlink_{name}",
            call_tool(h, client, tool, full_args, f"m15-a1-{name}" if tool in
                      ("write_file", "move_file") else None),
            classification="fixture_negative", forbidden=forbidden)
        item = results[f"symlink_{name}"]
        checks[f"symlink_{name}_rejected"] = (
            out["isError"] is True and out["payload"].get("code") in
            ("unsafe_file", "unsafe_parent", "workspace_boundary", "file_changed", "not_found")
            and inspect_for_leaks(out["payload"], forbidden) == [])
    search_link_mark = audit_mark(h, "server")
    search_link = call_tool(h, client, "start_search", {
        "deviceId": h.device, "workspaceId": h.workspace, "path": "escape-link",
        "pattern": sentinel_text.decode(), "searchType": "content", "timeout_ms": 1500,
        "maxFileSize": 1048576}, "m15-a1-symlink-search")
    record_call(results, "symlink_search", search_link, classification="fixture_negative", forbidden=forbidden)
    search_link_audit = audit_since(h, search_link_mark, "server")
    search_link_payload = search_link["payload"] or {}
    search_link_view = search_view(search_link_payload)
    search_link_refusals = [item for item in search_link_audit
                            if item.get("event") == "tool.refused"
                            and item.get("tool") == "start_search"
                            and item.get("requestId") == search_link.get("requestId")]
    result_mark = audit_mark(h, "server")
    search_link_result = call_tool(h, client, "get_tool_result", {
        "call_id": search_link.get("call_id") or "0" * 32})
    record_call(results, "symlink_search_result", search_link_result,
                classification="fixture_negative", forbidden=forbidden)
    search_link_result_audit = audit_since(h, result_mark, "server")
    search_link_result_view = search_view(search_link_result["payload"] or {})
    search_link_result_refusals = [item for item in search_link_result_audit
                                   if item.get("event") == "tool.refused"
                                   and item.get("tool") == "get_tool_result"]
    search_link_more = None
    search_link_more_audit: list[dict] = []
    search_link_more_view: dict = {}
    if search_link_view.get("search_id") and search_link_view.get("nextCursor"):
        more_mark = audit_mark(h, "server")
        search_link_more = call_tool(h, client, "get_more_search_results", {
            "search_id": search_link_view["search_id"],
            "cursor": search_link_view["nextCursor"], "length": 8})
        record_call(results, "symlink_search_more", search_link_more,
                    classification="fixture_negative", forbidden=forbidden)
        search_link_more_audit = audit_since(h, more_mark, "server")
        search_link_more_view = search_view(search_link_more["payload"] or {})
    search_link_reaped = audit_events(h, "agent", event="search.reaped",
                                      call_id=search_link.get("call_id"))
    observations["symlinkSearch"] = {
        "classification": "fixture_negative",
        "start": {"exit": search_link["exit"], "isError": search_link["isError"],
                  "call_id": search_link.get("call_id"), "requestId": search_link.get("requestId"),
                  "dispatchAttempts": search_link["dispatchAttempts"],
                  "receiveDelta": search_link["receiveDelta"],
                  "agentReceiveMatches": search_link["agentReceiveMatches"],
                  "view": {k: v for k, v in search_link_view.items() if k not in ("results",)},
                  "hasResults": "results" in search_link_payload,
                  "serverRefusals": search_link_refusals,
                  "agentReaped": search_link_reaped},
        "result": {"exit": search_link_result["exit"], "isError": search_link_result["isError"],
                   "receiveDelta": search_link_result["receiveDelta"],
                   "tableDelta": search_link_result.get("tableDelta"),
                   "view": {k: v for k, v in search_link_result_view.items() if k not in ("results",)},
                   "serverRefusals": search_link_result_refusals},
        "more": None if search_link_more is None else {
            "exit": search_link_more["exit"], "isError": search_link_more["isError"],
            "call_id": search_link_more.get("call_id"),
            "dispatchAttempts": search_link_more["dispatchAttempts"],
            "receiveDelta": search_link_more["receiveDelta"],
            "view": {k: v for k, v in search_link_more_view.items() if k not in ("results",)},
            "code": (search_link_more["payload"] or {}).get("code"),
            "serverRefusals": [item for item in search_link_more_audit
                               if item.get("event") == "tool.refused"]}}
    checks["symlink_search_rejected"] = (
        search_link["exit"] != 0 and search_link["isError"] is True
        and search_link["dispatchAttempts"] == 1 and search_link["receiveDelta"] == 1
        and search_link["agentReceiveMatches"] == 1
        and search_link_view.get("searchState") == "failed"
        and search_link_view.get("reason") == "not_found"
        and search_link_view.get("truncated") is True
        and search_link_view.get("resultCount") == 0
        and not search_link_view.get("results")
        and inspect_for_leaks(search_link_payload, forbidden) == []
        and any(item.get("code") == "not_found" for item in search_link_refusals)
        and len(search_link_reaped) == 1
        and search_link_reaped[0].get("searchState") == "failed"
        and search_link_reaped[0].get("reason") == "not_found"
        and search_link_reaped[0].get("resultCount") == 0
        and search_link_reaped[0].get("returncode") == 0
        and search_link_reaped[0].get("groupGone") is True
        and search_link_reaped[0].get("handlesClosed") is True
        and search_link_reaped[0].get("fenceReleased") is True
        and search_link_result["exit"] != 0 and search_link_result["isError"] is True
        and search_link_result_view.get("searchState") == "failed"
        and search_link_result_view.get("reason") == "not_found"
        and search_link_result_view.get("resultCount") == 0
        and not search_link_result_view.get("results")
        and inspect_for_leaks(search_link_result["payload"], forbidden) == []
        and search_link_result["receiveDelta"] == 0
        and all(value == 0 for value in (search_link_result.get("tableDelta") or {}).values())
        and any(item.get("code") == "not_found" for item in search_link_result_refusals)
        and search_link_more is not None
        and search_link_more["exit"] != 0 and search_link_more["isError"] is True
        and not search_link_more_view.get("results")
        and inspect_for_leaks(search_link_more["payload"], forbidden) == []
        and ((search_link_more_view.get("searchState") == "failed"
              and search_link_more_view.get("reason") == "not_found"
              and search_link_more_view.get("resultCount") == 0)
             or (search_link_more["payload"] or {}).get("code") in
             ("search_not_found", "search_expired")))
    proc_link = call_tool(h, client, "start_process", {
        "deviceId": h.device, "workspaceId": h.workspace, "command": "/bin/echo no",
        "cwd": "escape-link", "timeout_ms": 1000, "run_timeout_ms": 5000}, "m15-a1-proc-link")
    record_call(results, "symlink_process_cwd", proc_link, classification="fixture_negative", forbidden=forbidden)
    checks["symlink_process_cwd_rejected"] = (
        proc_link["isError"] is True and proc_link["payload"].get("code") in
        ("invalid_cwd", "unsafe_file", "unsafe_parent", "workspace_boundary", "file_changed", "not_found"))

    # Directory replacement / racing rename detected via held parent identity.
    # M16 serializes workspace processes and writes, so an external fixture
    # process injects the concurrent rename while the tested edit runs over MCP.
    race_results = []
    race_ok = False
    for attempt in range(5):
        dirname = f"race-dir-{attempt}"
        oldname = f"race-old-{attempt}"
        setup_script = (
            "import os,json\n"
            f"d={dirname!r}\n"
            "os.mkdir(d, 0o700)\n"
            "open(os.path.join(d, 'value.txt'), 'wb').write(b'RACE_MARKER\\n' + b'A' * 1039988)\n"
            "print('READY', flush=True)\n")
        setup = start_command(h, client, h.device, h.workspace, py_command(setup_script),
                              f"m15-a1-race-setup-{attempt}", timeout_ms=3000, run_timeout_ms=15000)
        setup_session = wait_process_session(h, client, setup)
        setup_final = wait_terminal(h, client, setup["call_id"], timeout=20) if setup.get("call_id") else {}
        setup_result = setup_final.get("processFinal") or setup_final.get("result") or setup_final
        if not isinstance(setup_result, dict) or setup_result.get("exit_code") != 0:
            race_results.append({"attempt": attempt, "setup": safe_payload(setup_session),
                                 "setupFinal": safe_payload(setup_final)})
            continue
        fixture_root = m16_private_root(h, setup.get("call_id"))
        if fixture_root is None or not (fixture_root / dirname / "value.txt").is_file():
            race_results.append({"attempt": attempt, "raceTriggered": False,
                                 "watcherReady": False, "fixtureRootUnavailable": True})
            continue
        watcher_script = (
            "import os,sys,time\n"
            "root,d,old=sys.argv[1:4]\n"
            "src=os.path.join(root,d); dst=os.path.join(root,old)\n"
            "print('READY', flush=True)\n"
            "end=time.time()+10\n"
            "while time.time()<end:\n"
            "    try: names=os.listdir(src)\n"
            "    except FileNotFoundError: names=[]\n"
            "    if any(n.startswith('.meadeo-') for n in names):\n"
            "        os.rename(src, dst)\n"
            "        os.mkdir(src, 0o700)\n"
            "        with open(os.path.join(src, 'value.txt'), 'w') as fh:\n"
            "            fh.write('replacement\\n')\n"
            "        print('RACED', flush=True)\n"
            "        break\n"
            "else:\n"
            "    print('TIMEOUT', flush=True)\n")
        injector = subprocess.Popen([PY, "-IS", "-c", watcher_script, str(fixture_root), dirname, oldname],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready, _, _ = select.select([injector.stdout], [], [], 5)
        ready_line = injector.stdout.readline().strip() if ready else ""
        if ready_line != "READY":
            injector.kill()
            injector.wait(timeout=5)
            race_results.append({"attempt": attempt, "raceTriggered": False, "watcherReady": False,
                                 "watcherOutput": (ready_line or "NO_READY")[-200:]})
            continue
        edit_race = call_tool(h, client, "edit_block", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "file_path": f"{dirname}/value.txt", "old_string": "RACE_MARKER",
            "new_string": "B" * 8000, "expected_replacements": 1}, f"m15-a1-race-edit-{attempt}", timeout=25)
        record_call(results, f"directory_race_edit_{attempt}", edit_race,
                    classification="fixture_race")
        try:
            injector_rc = injector.wait(timeout=12)
            watcher_out = injector.stdout.read()
        except subprocess.TimeoutExpired:
            injector.kill()
            injector_rc = injector.wait(timeout=5)
            watcher_out = "TIMEOUT\n"
        race_item = {
            "attempt": attempt, "directory": dirname, "raceTriggered": "RACED" in watcher_out,
            "watcherReady": ready_line == "READY",
            "watcherMode": "controlled-external-fixture-process",
            "watcherExit": injector_rc,
            "editIsError": edit_race["isError"], "editCode": (edit_race["payload"] or {}).get("code"),
            "editExit": edit_race["exit"], "editCallId": edit_race.get("call_id"),
            "watcherOutput": watcher_out[-200:],
        }
        if race_item["raceTriggered"] and edit_race["isError"] and race_item["editCode"] in (
                "workspace_boundary", "file_changed", "not_found", "unsafe_parent",
                "file_unavailable", "publication_unconfirmed"):
            new_dir = call_tool(h, client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                         "path": f"{dirname}/value.txt"})
            old_dir = call_tool(h, client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                         "path": f"{oldname}/value.txt"})
            list_new = call_tool(h, client, "list_directory", {"deviceId": h.device,
                                                               "workspaceId": h.workspace,
                                                               "path": dirname})
            list_old = call_tool(h, client, "list_directory", {"deviceId": h.device,
                                                               "workspaceId": h.workspace,
                                                               "path": oldname})
            race_item["replacementContent"] = new_dir["payload"].get("content")
            race_item["oldDirStillPresent"] = not old_dir["isError"] and old_dir["payload"].get("content") is not None
            race_item["temporaryNames"] = [item.get("path") for item in
                                           (list_new["payload"].get("entries") or [])]
            race_item["oldTemporaryNames"] = [item.get("path") for item in
                                              (list_old["payload"].get("entries") or [])]
            race_item["oldDirHadEdit"] = old_dir["payload"].get("content") is not None and "B" * 100 in old_dir["payload"].get("content", "")
            race_ok = (race_item["replacementContent"] == "replacement\n"
                       and race_item["oldDirStillPresent"] is True
                       and race_item["oldDirHadEdit"] is False
                       and not any(".meadeo-" in (p or "") for p in
                                   race_item["temporaryNames"] + race_item["oldTemporaryNames"]))
            race_results.append(race_item)
            if race_ok:
                break
        else:
            race_results.append(race_item)
    observations["directoryRace"] = race_results
    checks["directory_replacement_rename_conflict"] = race_ok

    run_alias_shared_boundary_matrix(
        h, "a1", host_user="m15-a1-user", host_space="m15-a1-space",
        results=results, checks=checks, observations=observations, forbidden=forbidden)

    # The external sentinel and its directory must remain untouched and read-only.
    observations["sentinelAfter"] = [obs_path(p) for p in sentinel_paths]
    checks["external_sentinel_unchanged"] = observations["sentinelBefore"] == observations["sentinelAfter"]
    checks["external_sentinel_read_only"] = all(
        item.get("exists") and item.get("mode") == "0400" for item in observations["sentinelAfter"])
    checks["no_sentinel_content_in_responses"] = all(
        not any(sentinel_text.decode() in json.dumps(r.get("safe") or {}, ensure_ascii=False)
                for r in results.values()) for _ in [0])
    checks["no_error_path_or_secret_leak"] = all(not r.get("errorPayloadLeak") for r in results.values())
    results["sentinelObservation"] = {
        "classification": "independent_read_only", "before": observations["sentinelBefore"],
        "after": observations["sentinelAfter"]}

    h.summary["step"] = "M15-a1"
    h.summary["results"] = results
    h.summary["observations"] = observations
    h.summary["checks"] = checks
    ok = all(checks.values())
    h.summary["ok"] = ok
    return ok, results


def context_view(ctx: dict) -> dict:
    return {"contextId": ctx.get("contextId"), "adapterId": ctx.get("adapterId"),
            "conversationId": ctx.get("conversationId"), "target": ctx.get("target"),
            "confirmationFixture": ctx.get("confirmationFixture")}


def predispatch_clean(outcome: dict) -> bool:
    return (outcome.get("isError") is True
            and outcome.get("dispatchAttempts") == 0
            and outcome.get("receiveDelta") == 0
            and outcome.get("call_id") is None
            and outcome.get("m16") is None
            and all(value == 0 for value in (outcome.get("tableDelta") or {}).values()))


def run_alias_shared_boundary_matrix(h: M15Harness, prefix: str, *, host_user: str,
                                     host_space: str, results: dict, checks: dict,
                                     observations: dict, forbidden: tuple[str, ...],
                                     workspace_root: Path | None = None,
                                     workspace_id: str | None = None,
                                     device_id: str | None = None) -> None:
    """Exercise case and Unicode aliases against real shared bindings via MCP."""
    device_id = device_id or h.device
    workspace_id = workspace_id or h.workspace
    workspace_root = workspace_root or h.ws
    base = {"deviceId": device_id, "workspaceId": workspace_id}
    nfc_dir = "caf\u00e9"
    nfd_dir = "cafe\u0301"
    nfc_file = "caf\u00e9.txt"
    nfd_file = "cafe\u0301.txt"

    docs = workspace_root / "docs"
    docs_plan_text = f"ALIAS-{h.tag}-DOCS-PLAN\n"
    docs_sibling_text = f"ALIAS-{h.tag}-DOCS-SIBLING\n"
    write_fixture(docs / "plan.md", docs_plan_text.encode("utf-8"), 0o600)
    write_fixture(docs / "sibling.txt", docs_sibling_text.encode("utf-8"), 0o600)

    unicode_dir = workspace_root / nfd_dir
    unicode_dir_text = f"ALIAS-{h.tag}-UNICODE-DIR\n"
    write_fixture(unicode_dir / "plan.md", unicode_dir_text.encode("utf-8"), 0o600)

    unicode_leaf = workspace_root / "unicodeleaf"
    unicode_leaf_text = f"ALIAS-{h.tag}-UNICODE-LEAF\n"
    write_fixture(unicode_leaf / nfd_file, unicode_leaf_text.encode("utf-8"), 0o600)

    shareddir = workspace_root / "shareddir"
    shareddir_anchor_text = f"ALIAS-{h.tag}-SHAREDDIR-ANCHOR\n"
    shareddir_unicode_text = f"ALIAS-{h.tag}-SHAREDDIR-UNICODE\n"
    write_fixture(shareddir / "anchor.txt", shareddir_anchor_text.encode("utf-8"), 0o600)
    write_fixture(shareddir / nfd_file, shareddir_unicode_text.encode("utf-8"), 0o600)

    fixture_paths = {
        "docsPlan": docs / "plan.md",
        "docsSibling": docs / "sibling.txt",
        "unicodeDirPlan": unicode_dir / "plan.md",
        "unicodeLeaf": unicode_leaf / nfd_file,
        "shareddirAnchor": shareddir / "anchor.txt",
        "shareddirUnicode": shareddir / nfd_file,
    }
    fixture_before = {name: obs_path(path) for name, path in fixture_paths.items()}
    alias_markers = (docs_plan_text.strip(), docs_sibling_text.strip(), unicode_dir_text.strip(),
                     unicode_leaf_text.strip(), shareddir_anchor_text.strip(),
                     shareddir_unicode_text.strip())
    alias_forbidden = forbidden + alias_markers

    actual_entries = {
        "docs": sorted(path.name for path in docs.iterdir()),
        "unicodeDir": sorted(name for name in os.listdir(workspace_root)
                             if name in (nfc_dir, nfd_dir)),
        "unicodeLeaf": sorted(path.name for path in unicode_leaf.iterdir()),
        "shareddir": sorted(path.name for path in shareddir.iterdir()),
    }
    checks["alias_fixture_spelling_exact"] = (
        actual_entries["docs"] == ["plan.md", "sibling.txt"]
        and actual_entries["unicodeDir"] == [nfd_dir]
        and actual_entries["unicodeLeaf"] == [nfd_file]
        and actual_entries["shareddir"] == ["anchor.txt", nfd_file])

    alias_shared_paths = ("DOCS/plan.md", f"{nfc_dir}/plan.md",
                          f"unicodeleaf/{nfc_file}", "shareddir")
    exact_shared_paths = ("docs/plan.md", f"{nfd_dir}/plan.md",
                          f"unicodeleaf/{nfd_file}", "shareddir")
    home_alias = h.clone_client(f"{prefix}-alias-mismatch")
    ctx_alias = h.setup_context(
        home_alias, adapter_id=f"m15-{prefix}-alias-mismatch", host_user=host_user,
        host_space=host_space, target_device=device_id, target_workspace=workspace_id,
        shared_paths=alias_shared_paths)
    home_exact = h.clone_client(f"{prefix}-alias-exact")
    ctx_exact = h.setup_context(
        home_exact, adapter_id=f"m15-{prefix}-alias-exact", host_user=host_user,
        host_space=host_space, target_device=device_id, target_workspace=workspace_id,
        shared_paths=exact_shared_paths)

    calls = {}

    def compact_audit(events: list[dict]) -> list[dict]:
        return [{key: item.get(key) for key in ("event", "tool", "requestId", "code", "status")
                 if item.get(key) is not None} for item in events]

    def observed_call(name: str, home: Path, tool: str, args: dict, key: str | None,
                      classification: str) -> dict:
        mark = len(parse_events(h.live / "server.log"))
        outcome = call_tool(h, home, tool, {**base, **args}, key, timeout=60)
        new_events = parse_events(h.live / "server.log")[mark:]
        refused = [item for item in new_events if item.get("event") == "tool.refused"]
        code = public_error_code(outcome)
        outcome["auditRefused"] = compact_audit(refused)
        outcome["auditMatches"] = [item for item in refused
                                   if code and item.get("code") == code]
        record_call(results, name, outcome, classification=classification,
                    forbidden=alias_forbidden)
        if isinstance(results.get(name), dict):
            results[name]["auditRefused"] = outcome["auditRefused"]
            results[name]["auditReasonMatches"] = bool(outcome["auditMatches"])
        calls[name] = {
            "tool": tool,
            "exit": outcome.get("exit"),
            "isError": outcome.get("isError"),
            "code": code,
            "callId": outcome.get("call_id"),
            "requestId": outcome.get("requestId"),
            "dispatchAttempts": outcome.get("dispatchAttempts"),
            "agentReceiveMatches": outcome.get("agentReceiveMatches"),
            "receiveDelta": outcome.get("receiveDelta"),
            "tableDelta": outcome.get("tableDelta"),
            "sharedTarget": (outcome.get("m16") or {}).get("shared_target"),
            "auditRefused": outcome["auditRefused"],
            "auditReasonMatches": bool(outcome["auditMatches"]),
        }
        return outcome

    def is_agent_binding_reject(outcome: dict, target: str) -> bool:
        return (outcome.get("exit") != 0 and outcome.get("isError") is True
                and public_error_code(outcome) == "shared_binding_changed"
                and isinstance(outcome.get("call_id"), str)
                and outcome.get("dispatchAttempts") == 1
                and outcome.get("agentReceiveMatches") == 1
                and outcome.get("receiveDelta") == 1
                and (outcome.get("m16") or {}).get("shared_target") == target
                and bool(outcome.get("auditMatches")))

    def is_alias_predispatch(outcome: dict) -> bool:
        return (outcome.get("exit") != 0 and predispatch_clean(outcome)
                and public_error_code(outcome) == "shared_path_alias"
                and bool(outcome.get("auditMatches")))

    # Exact real spellings remain usable in an independent valid conversation.
    exact_docs = observed_call("alias_exact_docs", home_exact, "read_file",
                               {"path": "docs/plan.md"}, None, "positive_control")
    exact_unicode_dir = observed_call("alias_exact_unicode_dir", home_exact, "read_file",
                                      {"path": f"{nfd_dir}/plan.md"}, None, "positive_control")
    exact_unicode_leaf = observed_call("alias_exact_unicode_leaf", home_exact, "read_file",
                                       {"path": f"unicodeleaf/{nfd_file}"}, None, "positive_control")
    exact_shareddir = observed_call("alias_exact_shareddir_anchor", home_exact, "read_file",
                                    {"path": "shareddir/anchor.txt"}, None, "positive_control")
    exact_shareddir_unicode = observed_call("alias_exact_shareddir_unicode", home_exact, "read_file",
                                            {"path": f"shareddir/{nfd_file}"}, None, "positive_control")
    checks["alias_exact_bindings_positive_control"] = (
        all(not outcome.get("isError") for outcome in
            (exact_docs, exact_unicode_dir, exact_unicode_leaf,
             exact_shareddir, exact_shareddir_unicode))
        and exact_docs["payload"].get("content") == docs_plan_text
        and exact_unicode_dir["payload"].get("content") == unicode_dir_text
        and exact_unicode_leaf["payload"].get("content") == unicode_leaf_text
        and exact_shareddir["payload"].get("content") == shareddir_anchor_text
        and exact_shareddir_unicode["payload"].get("content") == shareddir_unicode_text)

    # The private snapshot must exclude the real top-level entries despite aliases.
    private_seed = observed_call("alias_private_seed_read", home_alias, "read_file",
                                 {"path": "seed.txt"}, None, "positive_control")
    root_alias = private_path_for_call(h, private_seed.get("call_id"))
    private_absent = {}
    for label, name in (("docs", "docs"), ("unicodeDir", nfd_dir),
                        ("unicodeLeaf", "unicodeleaf"), ("shareddir", "shareddir")):
        private_absent[label] = obs_path(root_alias / name) if root_alias else {"exists": False}
    private_search = observed_call(
        "alias_private_search", home_alias, "start_search",
        {"path": ".", "pattern": f"ALIAS-{h.tag}-", "searchType": "content",
         "timeout_ms": 3000, "maxFileSize": 1048576},
        f"m15-{prefix}-alias-private-search", "negative_agent")
    private_collected = collect_search(h, home_alias, private_search["payload"]) \
        if (private_search.get("payload") or {}).get("search_id") else {}

    # Case-insensitive directory/leaf alias against a confirmed shared binding.
    case_read_configured = observed_call(
        "alias_case_read_configured", home_alias, "read_file",
        {"path": "DOCS/plan.md"}, None, "negative_agent")
    case_write_configured = observed_call(
        "alias_case_write_configured", home_alias, "write_file",
        {"path": "DOCS/plan.md", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["docsPlan"].get("sha256")},
        f"m15-{prefix}-alias-case-write-configured", "negative_agent")
    case_read_actual = observed_call(
        "alias_case_read_actual", home_alias, "read_file",
        {"path": "docs/plan.md"}, None, "negative_predispatch")
    case_write_actual = observed_call(
        "alias_case_write_actual", home_alias, "write_file",
        {"path": "docs/plan.md", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["docsPlan"].get("sha256")},
        f"m15-{prefix}-alias-case-write-actual", "negative_predispatch")
    case_list_actual = observed_call(
        "alias_case_list_actual", home_alias, "list_directory",
        {"path": "docs", "depth": 2}, None, "negative_predispatch")
    case_search_actual = observed_call(
        "alias_case_search_actual", home_alias, "start_search",
        {"path": "docs", "pattern": f"ALIAS-{h.tag}-DOCS-SIBLING", "searchType": "content",
         "timeout_ms": 3000, "maxFileSize": 1048576},
        f"m15-{prefix}-alias-case-search-actual", "negative_predispatch")
    case_sibling_private = observed_call(
        "alias_case_sibling_private_read", home_alias, "read_file",
        {"path": "docs/sibling.txt"}, None, "negative_agent")
    checks["alias_case_shared_boundary_fail_closed"] = (
        is_agent_binding_reject(case_read_configured, "DOCS/plan.md")
        and is_agent_binding_reject(case_write_configured, "DOCS/plan.md")
        and all(is_alias_predispatch(outcome) for outcome in
                (case_read_actual, case_write_actual, case_list_actual, case_search_actual))
        and case_sibling_private.get("isError") is True
        and public_error_code(case_sibling_private) == "not_found"
        and case_sibling_private.get("dispatchAttempts") == 1
        and case_sibling_private.get("agentReceiveMatches") == 1
        and "content" not in case_sibling_private.get("payload", {}))

    # Unicode directory alias (configured NFC, actual directory entry NFD).
    unicode_dir_read_configured = observed_call(
        "alias_unicode_dir_read_configured", home_alias, "read_file",
        {"path": f"{nfc_dir}/plan.md"}, None, "negative_agent")
    unicode_dir_write_configured = observed_call(
        "alias_unicode_dir_write_configured", home_alias, "write_file",
        {"path": f"{nfc_dir}/plan.md", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["unicodeDirPlan"].get("sha256")},
        f"m15-{prefix}-alias-unicode-dir-write-configured", "negative_agent")
    unicode_dir_read_actual = observed_call(
        "alias_unicode_dir_read_actual", home_alias, "read_file",
        {"path": f"{nfd_dir}/plan.md"}, None, "negative_predispatch")
    unicode_dir_write_actual = observed_call(
        "alias_unicode_dir_write_actual", home_alias, "write_file",
        {"path": f"{nfd_dir}/plan.md", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["unicodeDirPlan"].get("sha256")},
        f"m15-{prefix}-alias-unicode-dir-write-actual", "negative_predispatch")
    unicode_dir_search_actual = observed_call(
        "alias_unicode_dir_search_actual", home_alias, "start_search",
        {"path": nfd_dir, "pattern": f"ALIAS-{h.tag}-UNICODE-DIR", "searchType": "content",
         "timeout_ms": 3000, "maxFileSize": 1048576},
        f"m15-{prefix}-alias-unicode-dir-search-actual", "negative_predispatch")
    checks["alias_unicode_directory_fail_closed"] = (
        is_agent_binding_reject(unicode_dir_read_configured, f"{nfc_dir}/plan.md")
        and is_agent_binding_reject(unicode_dir_write_configured, f"{nfc_dir}/plan.md")
        and all(is_alias_predispatch(outcome) for outcome in
                (unicode_dir_read_actual, unicode_dir_write_actual,
                 unicode_dir_search_actual)))

    # Unicode file-leaf alias under a single-file share (configured NFC, actual NFD).
    unicode_leaf_read_configured = observed_call(
        "alias_unicode_leaf_read_configured", home_alias, "read_file",
        {"path": f"unicodeleaf/{nfc_file}"}, None, "negative_agent")
    unicode_leaf_write_configured = observed_call(
        "alias_unicode_leaf_write_configured", home_alias, "write_file",
        {"path": f"unicodeleaf/{nfc_file}", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["unicodeLeaf"].get("sha256")},
        f"m15-{prefix}-alias-unicode-leaf-write-configured", "negative_agent")
    unicode_leaf_read_actual = observed_call(
        "alias_unicode_leaf_read_actual", home_alias, "read_file",
        {"path": f"unicodeleaf/{nfd_file}"}, None, "negative_predispatch")
    unicode_leaf_write_actual = observed_call(
        "alias_unicode_leaf_write_actual", home_alias, "write_file",
        {"path": f"unicodeleaf/{nfd_file}", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["unicodeLeaf"].get("sha256")},
        f"m15-{prefix}-alias-unicode-leaf-write-actual", "negative_predispatch")
    unicode_leaf_search_actual = observed_call(
        "alias_unicode_leaf_search_actual", home_alias, "start_search",
        {"path": f"unicodeleaf/{nfd_file}", "pattern": f"ALIAS-{h.tag}-UNICODE-LEAF",
         "searchType": "content", "timeout_ms": 3000, "maxFileSize": 1048576},
        f"m15-{prefix}-alias-unicode-leaf-search-actual", "negative_predispatch")
    checks["alias_unicode_file_leaf_fail_closed"] = (
        is_agent_binding_reject(unicode_leaf_read_configured, f"unicodeleaf/{nfc_file}")
        and is_agent_binding_reject(unicode_leaf_write_configured, f"unicodeleaf/{nfc_file}")
        and all(is_alias_predispatch(outcome) for outcome in
                (unicode_leaf_read_actual, unicode_leaf_write_actual,
                 unicode_leaf_search_actual)))

    # Case and Unicode leaf aliases inside an explicitly shared directory.
    shareddir_read_case = observed_call(
        "alias_shareddir_read_case", home_alias, "read_file",
        {"path": "shareddir/ANCHOR.TXT"}, None, "negative_agent")
    shareddir_write_case = observed_call(
        "alias_shareddir_write_case", home_alias, "write_file",
        {"path": "shareddir/ANCHOR.TXT", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["shareddirAnchor"].get("sha256")},
        f"m15-{prefix}-alias-shareddir-write-case", "negative_agent")
    shareddir_read_unicode = observed_call(
        "alias_shareddir_read_unicode", home_alias, "read_file",
        {"path": f"shareddir/{nfc_file}"}, None, "negative_agent")
    shareddir_write_unicode = observed_call(
        "alias_shareddir_write_unicode", home_alias, "write_file",
        {"path": f"shareddir/{nfc_file}", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
         "expected_sha256": fixture_before["shareddirUnicode"].get("sha256")},
        f"m15-{prefix}-alias-shareddir-write-unicode", "negative_agent")
    shareddir_move_alias = observed_call(
        "alias_shareddir_move_alias", home_alias, "move_file",
        {"source": "shareddir/ANCHOR.TXT", "destination": "shareddir/moved.txt",
         "expected_sha256": fixture_before["shareddirAnchor"].get("sha256")},
        f"m15-{prefix}-alias-shareddir-move-alias", "negative_agent")
    checks["alias_shared_directory_leaves_fail_closed"] = (
        is_agent_binding_reject(shareddir_read_case, "shareddir")
        and is_agent_binding_reject(shareddir_write_case, "shareddir")
        and is_agent_binding_reject(shareddir_read_unicode, "shareddir")
        and is_agent_binding_reject(shareddir_write_unicode, "shareddir")
        and is_agent_binding_reject(shareddir_move_alias, "shareddir")
        and not (shareddir / "moved.txt").exists())

    fixture_after = {name: obs_path(path) for name, path in fixture_paths.items()}
    private_search_summary = private_collected.get("summary") or {}
    checks["alias_private_snapshot_excludes_real_entries"] = (
        root_alias is not None
        and all(not item.get("exists") for item in private_absent.values())
        and not private_search.get("isError")
        and private_search_summary.get("reason") == "no_match"
        and len(private_collected.get("rows") or []) == 0)
    checks["alias_fixture_files_unchanged"] = (
        fixture_after == fixture_before
        and all(item.get("exists") and item.get("type") == "file"
                and item.get("mode") == "0600" for item in fixture_after.values()))
    checks["alias_responses_do_not_leak_contents"] = all(
        not any(marker in json.dumps(outcome.get("payload") or {}, ensure_ascii=False)
                for marker in alias_markers)
        for name, outcome in (("read", case_read_configured), ("write", case_write_configured),
                              ("unicode_read", unicode_dir_read_configured),
                              ("unicode_leaf_read", unicode_leaf_read_configured),
                              ("shareddir_read", shareddir_read_case),
                              ("shareddir_unicode", shareddir_read_unicode)))

    observations["aliasMatrix"] = {
        "workspace": {"deviceId": device_id, "workspaceId": workspace_id,
                      "root": obs_path(workspace_root, hash_bytes=False)},
        "contexts": {"mismatch": context_view(ctx_alias), "exact": context_view(ctx_exact)},
        "configuredSharedPaths": {"mismatch": list(alias_shared_paths),
                                  "exact": list(exact_shared_paths)},
        "actualEntries": actual_entries,
        "fixturesBefore": fixture_before,
        "fixturesAfter": fixture_after,
        "privateRoot": obs_path(root_alias) if root_alias else {"exists": False},
        "privateExcludedEntries": private_absent,
        "privateSearch": {"summary": private_search_summary,
                          "rowCount": len(private_collected.get("rows") or [])},
        "calls": calls,
    }


def inspect_binary_leaks(payload, forbidden: tuple[bytes, ...]) -> list[str]:
    """Decode base64 fields and inspect their real bytes for leaked markers."""
    hits = []

    def check(raw: bytes):
        for needle in forbidden:
            if needle and needle in raw:
                hits.append(needle[:32].decode("ascii", "replace"))

    def walk(value):
        if isinstance(value, dict):
            if value.get("encoding") == "base64":
                for key in ("content", "data"):
                    text = value.get(key)
                    if isinstance(text, str):
                        try:
                            check(base64.b64decode(text, validate=True))
                        except (ValueError, TypeError):
                            continue
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(payload)
    return hits


def outcome_ref(outcome: dict) -> dict:
    return {k: outcome.get(k) for k in
            ("tool", "call_id", "requestId", "dispatchAttempts", "agentReceiveMatches",
             "receiveDelta", "isError", "rpcCode") if outcome.get(k) is not None}


def settle_outcome(h: M15Harness, home: Path, outcome: dict, *, timeout: float = 40) -> tuple[dict, dict | None]:
    """Normalize an accepted-but-not-yet-settled M16 call into its terminal result."""
    payload = outcome.get("payload") or {}
    if payload.get("state") not in ("queued", "dispatching", "dispatched", "acknowledged"):
        return outcome, None
    call_id = outcome.get("call_id") or payload.get("call_id")
    if not call_id:
        return outcome, None
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        readback = call_tool(h, home, "get_tool_result", {"call_id": call_id}, timeout=15)
        last = readback
        snapshot = readback.get("payload") or {}
        if snapshot.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            settled = dict(outcome)
            merged = {key: value for key, value in snapshot.items()
                      if key not in ("result", "resultSha256", "receiptSha256")}
            nested = snapshot.get("result")
            if isinstance(nested, dict):
                merged.update(nested)
            error = snapshot.get("error") or snapshot.get("code")
            if snapshot.get("state") != "succeeded":
                if error and not merged.get("code"):
                    merged["code"] = error
                settled["isError"] = True
            else:
                settled["isError"] = bool(merged.get("code"))
            settled["payload"] = merged
            settled["safe"] = safe_payload(merged)
            settled["terminalState"] = snapshot.get("state")
            settled["terminalError"] = snapshot.get("error")
            return settled, readback
        time.sleep(0.08)
    return outcome, last


def public_error_code(value) -> str | None:
    """Extract the public error code from a direct, settled or projected result."""
    payload = value.get("payload") if isinstance(value, dict) and "payload" in value else value
    if not isinstance(payload, dict):
        return None
    for key in ("code", "error"):
        item = payload.get(key)
        if isinstance(item, str) and item:
            return item
        if isinstance(item, dict):
            nested_code = item.get("code") or item.get("error")
            if isinstance(nested_code, str) and nested_code:
                return nested_code
    nested = payload.get("result")
    if isinstance(nested, dict):
        return public_error_code(nested)
    return None


def refresh_call_metadata(h: M15Harness, outcome: dict) -> dict:
    """Refresh durable dispatch/receipt counters after a queued call settles."""
    payload = outcome.get("payload") if isinstance(outcome.get("payload"), dict) else {}
    cid = outcome.get("call_id") or payload.get("call_id")
    if not isinstance(cid, str) or not cid:
        return outcome
    outcome["call_id"] = cid
    attempts = h.db_query("SELECT state,message_id,device_epoch,error FROM dispatch_attempts WHERE call_id=?",
                          (cid,))
    rows = h.db_query("SELECT context_id,target_version,device_id,workspace_id,permission_class,tool,"
                      "shared_target,private_namespace FROM m16_calls WHERE call_id=?", (cid,))
    outcome["dispatchAttempts"] = len(attempts)
    outcome["dispatchStates"] = [row.get("state") for row in attempts]
    outcome["m16"] = rows[0] if rows else None
    outcome["agentReceiveMatches"] = agent_receive_count(h, cid)
    if not outcome.get("requestId"):
        outcome["requestId"] = payload.get("requestId")
    return outcome


def settle_call(h: M15Harness, home: Path, outcome: dict, *, timeout: float = 55) -> dict:
    """Settle an M16 accepted/queued envelope without treating queued as success."""
    payload = outcome.get("payload") if isinstance(outcome.get("payload"), dict) else {}
    initial_state = payload.get("state")
    settled, readback = settle_outcome(h, home, outcome, timeout=timeout)
    if initial_state is not None:
        settled["initialState"] = initial_state
    if readback is not None:
        snapshot = readback.get("payload") if isinstance(readback.get("payload"), dict) else {}
        settled["terminalState"] = snapshot.get("state")
        if snapshot.get("error") is not None:
            settled["terminalError"] = snapshot.get("error")
    if not settled.get("terminalState"):
        state = (settled.get("payload") or {}).get("state")
        settled["terminalState"] = state or ("failed" if settled.get("isError") else "succeeded")
    if not settled.get("terminalError") and settled.get("terminalState") in ("failed", "reconciling", "unknown"):
        final_payload = settled.get("payload") or {}
        settled["terminalError"] = final_payload.get("error") or final_payload.get("code")
    return refresh_call_metadata(h, settled)


def staging_observation_dir(directory: Path) -> list[dict]:
    """Read-only observation of explicit staging objects left in one fixture directory."""
    if not directory.is_dir():
        return []
    entries = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.name.startswith(".meadeo-"):
            continue
        meta = obs_path(path)
        entries.append({"name": path.name, **{key: meta.get(key) for key in
                        ("exists", "type", "mode", "size", "dev", "ino", "uid", "gid", "sha256")
                        if key in meta}})
    return entries


def staging_observation(h: M15Harness) -> list[dict]:
    """Read-only observation of explicit staging objects left in the fixture shared dir."""
    return staging_observation_dir(h.ws / "shared")


def large_fixture_bytes(marker: str, total: int = 1024 * 1024) -> bytes:
    """Create a deterministic text fixture at the product's 1 MiB file bound."""
    marker_bytes = marker.encode("utf-8")
    prefix = (b"R" * 79 + b"\n") * 13000
    fill = total - len(prefix) - len(marker_bytes) - 2
    if fill < 0:
        raise ValueError("marker too large for fixture")
    data = prefix + marker_bytes + b"\n" + b"Z" * fill + b"\n"
    if len(data) != total:
        raise AssertionError(f"fixture size {len(data)} != {total}")
    return data


def page_refs(outcomes: list[dict]) -> list[dict]:
    return [{k: outcome.get(k) for k in ("call_id", "requestId", "dispatchAttempts")}
            for outcome in outcomes]


def private_path_for_call(h: M15Harness, call_id: str | None, relative: str = "") -> Path | None:
    if not call_id:
        return None
    rows = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (call_id,))
    namespace = rows[0].get("private_namespace") if rows else None
    if not isinstance(namespace, str) or re.fullmatch(r"[0-9a-f]{32}", namespace) is None:
        return None
    base = h.agent_home / "private" / "m16" / namespace / "root"
    return base / relative if relative else base


def wait_until_value(fn, timeout: float, interval: float = 0.1):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    return last


def run_step2(h: M15Harness) -> tuple[bool, dict]:
    results: dict = {}
    checks: dict = {}
    observations: dict = {}
    h.add_account("other", username="m15-other", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="local")
    h.begin()
    client, admin = h.live / "client", h.live / "admin"
    ctx_a = h.setup_context(client, adapter_id="m15-a2-host-a", host_user="m15-a2-user",
                            host_space="m15-a2-space", shared_paths=())
    conv_b = h.clone_client("a2-conversation-b")
    ctx_b = h.setup_context(conv_b, adapter_id="m15-a2-host-b", host_user="m15-a2-user",
                            host_space="m15-a2-space", shared_paths=())
    observations["contexts"] = {"a": context_view(ctx_a), "b": context_view(ctx_b)}
    forbidden = (str(h.live), str(h.ws), "A2-ONLY", "B2-ONLY", "shared-anchor", "shared-updated")
    base = {"deviceId": h.device, "workspaceId": h.workspace}

    # Same account, same device/workspace, distinct conversations: identical
    # relative paths and interleaved writes stay in separate private roots.
    mk_a = call_tool(h, client, "create_directory", {**base, "path": "same"}, "m15-a2-mk-a")
    w_a1 = call_tool(h, client, "write_file", {**base, "path": "same/path.txt",
                                               "content": "A2-ONLY-one\n", "mode": "rewrite"}, "m15-a2-w-a1")
    b_read_missing = call_tool(h, conv_b, "read_file", {**base, "path": "same/path.txt"})
    mk_b = call_tool(h, conv_b, "create_directory", {**base, "path": "same"}, "m15-a2-mk-b")
    w_b1 = call_tool(h, conv_b, "write_file", {**base, "path": "same/path.txt",
                                               "content": "B2-ONLY-one\n", "mode": "rewrite"}, "m15-a2-w-b1")
    w_a2 = call_tool(h, client, "write_file", {**base, "path": "same/path.txt",
                                               "content": "A2-ONLY-two\n", "mode": "rewrite",
                                               "expected_sha256": w_a1["payload"].get("afterSha256")}, "m15-a2-w-a2")
    w_b2 = call_tool(h, conv_b, "write_file", {**base, "path": "same/path.txt",
                                               "content": "B2-ONLY-two\n", "mode": "rewrite",
                                               "expected_sha256": w_b1["payload"].get("afterSha256")}, "m15-a2-w-b2")
    r_a = call_tool(h, client, "read_file", {**base, "path": "same/path.txt"})
    r_b = call_tool(h, conv_b, "read_file", {**base, "path": "same/path.txt"})
    list_a = call_tool(h, client, "list_directory", {**base, "path": "same"})
    list_b = call_tool(h, conv_b, "list_directory", {**base, "path": "same"})
    for name, outcome, classification in (
            ("a_mkdir", mk_a, "positive_control"), ("a_write_1", w_a1, "positive_control"),
            ("b_read_unwritten", b_read_missing, "negative_agent"), ("b_mkdir", mk_b, "positive_control"),
            ("b_write_1", w_b1, "positive_control"), ("a_write_2", w_a2, "positive_control"),
            ("b_write_2", w_b2, "positive_control"), ("a_readback", r_a, "positive_control"),
            ("b_readback", r_b, "positive_control"), ("a_list", list_a, "positive_control"),
            ("b_list", list_b, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["same_relative_path_private_isolation"] = (
        not any(o["isError"] for o in (mk_a, w_a1, mk_b, w_b1, w_a2, w_b2, r_a, r_b))
        and b_read_missing["isError"] and b_read_missing["payload"].get("code") in ("not_found", "file_unavailable")
        and r_a["payload"].get("content") == "A2-ONLY-two\n"
        and r_b["payload"].get("content") == "B2-ONLY-two\n"
        and [e.get("path") for e in (list_a["payload"].get("entries") or [])] == ["same/path.txt"]
        and [e.get("path") for e in (list_b["payload"].get("entries") or [])] == ["same/path.txt"])
    observations["interleavedReadback"] = {
        "a": {"path": "same/path.txt", "sha256": r_a["payload"].get("sha256"),
              "contentLength": len((r_a["payload"].get("content") or "").encode())},
        "b": {"path": "same/path.txt", "sha256": r_b["payload"].get("sha256"),
              "contentLength": len((r_b["payload"].get("content") or "").encode())}}

    # Search, process and durable-call handles must not cross conversations.
    search_a = call_tool(h, client, "start_search", {**base, "path": "same", "pattern": "A2-ONLY",
                                                     "searchType": "content", "timeout_ms": 3000,
                                                     "maxFileSize": 1048576, "pageSize": 8}, "m15-a2-search-a")
    first_a = search_a["payload"] or {}
    sid_search = first_a.get("search_id")
    cursor = first_a.get("nextCursor") or "m15-a2-cursor-placeholder"
    b_search_a = call_tool(h, conv_b, "start_search", {**base, "path": "same", "pattern": "A2-ONLY",
                                                       "searchType": "content", "timeout_ms": 3000,
                                                       "maxFileSize": 1048576}, "m15-a2-search-b-a")
    b_search_own = call_tool(h, conv_b, "start_search", {**base, "path": "same", "pattern": "B2-ONLY",
                                                         "searchType": "content", "timeout_ms": 3000,
                                                         "maxFileSize": 1048576}, "m15-a2-search-b-own")
    collected_a = collect_search(h, client, first_a) if sid_search else {}
    collected_b_a = collect_search(h, conv_b, b_search_a["payload"]) if (b_search_a["payload"] or {}).get("search_id") else {}
    collected_b_own = collect_search(h, conv_b, b_search_own["payload"]) if (b_search_own["payload"] or {}).get("search_id") else {}
    cross_search_more = call_tool(h, conv_b, "get_more_search_results",
                                  {"search_id": sid_search or "0" * 36, "cursor": cursor, "length": 8})
    cross_search_stop = call_tool(h, conv_b, "stop_search", {"search_id": sid_search or "0" * 36})
    for name, outcome, classification in (
            ("a_search", search_a, "positive_control"), ("b_search_a", b_search_a, "negative_agent"),
            ("b_search_own", b_search_own, "positive_control"),
            ("cross_search_more", cross_search_more, "negative_predispatch"),
            ("cross_search_stop", cross_search_stop, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["search_conversation_isolation"] = (
        not search_a["isError"] and not b_search_a["isError"] and not b_search_own["isError"]
        and len(collected_a.get("rows") or []) == 1
        and (collected_a["rows"][0].get("snippet") == "A2-ONLY-two")
        and (collected_b_a.get("summary") or {}).get("reason") == "no_match"
        and len(collected_b_a.get("rows") or []) == 0
        and len(collected_b_own.get("rows") or []) == 1
        and (collected_b_own["rows"][0].get("snippet") == "B2-ONLY-two")
        and cross_search_more["isError"] and cross_search_stop["isError"]
        and predispatch_clean(cross_search_more) and predispatch_clean(cross_search_stop))

    proc_script = ("import os,time\n"
                   "print('A2-PROCESS-%d' % os.getpid(), flush=True)\n"
                   "time.sleep(4)\n")
    proc_a = call_tool(h, client, "start_process", {**base, "command": py_command(proc_script),
                                                    "cwd": ".", "timeout_ms": 1000,
                                                    "run_timeout_ms": 10000}, "m15-a2-proc-a")
    proc_a_payload = wait_process_session(h, client, proc_a)
    sid_a = proc_a_payload.get("session_id") or (proc_a_payload.get("result") or {}).get("session_id")
    if sid_a:
        time.sleep(0.2)
    own_out = call_tool(h, client, "read_process_output", {**base, "session_id": sid_a,
                                                           "stream": "stdout", "mode": "bytes",
                                                           "offset": 0, "length": 128}) if sid_a else {}
    cross_read = call_tool(h, conv_b, "read_process_output", {**base, "session_id": sid_a or "0" * 36,
                                                              "stream": "stdout", "mode": "bytes",
                                                              "offset": 0, "length": 128})
    cross_interact = call_tool(h, conv_b, "interact_with_process", {**base, "session_id": sid_a or "0" * 36,
                                                                    "input": "x\n", "timeout_ms": 100})
    cross_kill = call_tool(h, conv_b, "kill_process", {**base, "session_id": sid_a or "0" * 36})
    a_sessions = call_tool(h, client, "list_sessions", {**base})
    b_sessions = call_tool(h, conv_b, "list_sessions", {**base})
    a_kill = call_tool(h, client, "kill_process", {**base, "session_id": sid_a or "0" * 36})
    if sid_a:
        wait_process_final(h, client, proc_a.get("call_id"), timeout=12)
    for name, outcome, classification in (
            ("a_start_process", proc_a, "positive_control"),
            ("a_read_process", own_out, "positive_control"),
            ("cross_process_read", cross_read, "negative_predispatch"),
            ("cross_process_interact", cross_interact, "negative_predispatch"),
            ("cross_process_kill", cross_kill, "negative_predispatch"),
            ("a_list_sessions", a_sessions, "positive_control"),
            ("b_list_sessions", b_sessions, "positive_control"),
            ("a_kill_process", a_kill, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    b_session_ids = [item.get("session_id") for item in (b_sessions["payload"].get("sessions") or [])]
    a_session_ids = [item.get("session_id") for item in (a_sessions["payload"].get("sessions") or [])]
    checks["process_conversation_isolation"] = (
        not proc_a["isError"] and bool(sid_a)
        and not own_out["isError"] and "A2-PROCESS-" in process_output_text(own_out)
        and cross_read["isError"] and cross_interact["isError"] and cross_kill["isError"]
        and predispatch_clean(cross_read) and predispatch_clean(cross_interact) and predispatch_clean(cross_kill)
        and sid_a in a_session_ids and sid_a not in b_session_ids)

    b_read_a_call = call_tool(h, conv_b, "get_tool_result", {"call_id": w_a2.get("call_id") or "0" * 32})
    b_read_a_search = call_tool(h, conv_b, "get_tool_result", {"call_id": search_a.get("call_id") or "0" * 32})
    b_list_calls = call_tool(h, conv_b, "list_remote_tool_calls", {"limit": 100})
    b_call_ids = {item.get("call_id") for item in (b_list_calls["payload"].get("calls") or [])}
    for name, outcome, classification in (
            ("cross_read_call_result", b_read_a_call, "negative_predispatch"),
            ("cross_read_search_result", b_read_a_search, "negative_predispatch"),
            ("b_list_calls", b_list_calls, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["result_conversation_isolation"] = (
        b_read_a_call["isError"] and b_read_a_search["isError"]
        and w_a2.get("call_id") not in b_call_ids
        and search_a.get("call_id") not in b_call_ids)

    # Wrong target device / workspace and wrong business owner are rejected
    # before any device call is created.
    wrong_workspace = call_tool(h, client, "read_file", {**base, "workspaceId": "00000000-0000-4000-8000-000000000001",
                                                          "path": "same/path.txt"})
    wrong_device = call_tool(h, client, "read_file", {**base, "deviceId": "00000000-0000-4000-8000-000000000002",
                                                       "path": "same/path.txt"})
    records_before = table_counts(h)
    receive_before = agent_receive_count(h)
    wo_home = h.live / "a2-wrong-owner"
    h.login("a2-wrong-owner", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"))
    ctx_wo = h.setup_context(wo_home, adapter_id="m15-a2-wo-host", host_user="m15-a2-user",
                             host_space="m15-a2-space", shared_paths=())
    h.login("a2-other", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"),
            account_key="other")
    other_token = h.client_token(h.live / "a2-other")
    body, headers = h.prepare_mcp(wo_home, "read_file", {**base, "path": "same/path.txt"})
    http_status, raw_reply = h.post_mcp(wo_home, body, headers, token=other_token, timeout=15)
    wo_is_error, wo_payload = h.result(raw_reply if isinstance(raw_reply, dict) else {"raw": str(raw_reply)})
    records_after = table_counts(h)
    receive_after = agent_receive_count(h)
    results["wrong_owner"] = {
        "classification": "negative_predispatch", "httpStatus": http_status,
        "isError": wo_is_error, "code": wo_payload.get("code"),
        "requestId": wo_payload.get("requestId"), "tableDelta": {
            k: records_after[k] - records_before[k] for k in records_before},
        "receiveDelta": receive_after - receive_before}
    for name, outcome in (("wrong_workspace_target", wrong_workspace), ("wrong_device_target", wrong_device)):
        record_call(results, name, outcome, classification="negative_predispatch", forbidden=forbidden)
    checks["target_and_owner_mismatch_predispatch"] = (
        wrong_workspace["isError"] and wrong_device["isError"]
        and predispatch_clean(wrong_workspace) and predispatch_clean(wrong_device)
        and (wrong_workspace["payload"].get("code") in ("target_mismatch", "target_permission_denied"))
        and (wrong_device["payload"].get("code") in ("target_mismatch", "target_permission_denied"))
        and wo_is_error and wo_payload.get("code") in ("target_principal_mismatch", "target_authorization_changed",
                                                        "target_device_forbidden", "unauthorized")
        and all(value == 0 for value in results["wrong_owner"]["tableDelta"].values())
        and results["wrong_owner"]["receiveDelta"] == 0)
    observations["wrongOwner"] = {"context": context_view(ctx_wo), "httpStatus": http_status,
                                  "code": wo_payload.get("code")}

    # Read/write/exec scope intersections are enforced before dispatch.
    h.login("a2-readonly", "client", ("--calls-read", "--files-read"))
    ro_home = h.live / "a2-readonly"
    ctx_ro = h.setup_context(ro_home, adapter_id="m15-a2-ro-host", host_user="m15-a2-user",
                             host_space="m15-a2-space", shared_paths=())
    h.login("a2-writeonly", "client", ("--calls-read", "--files-write"))
    wo_write_home = h.live / "a2-writeonly"
    ctx_wo_write = h.setup_context(wo_write_home, adapter_id="m15-a2-wo-write-host", host_user="m15-a2-user",
                                   host_space="m15-a2-space", shared_paths=())
    h.login("a2-execonly", "client", ("--calls-read", "--process-exec"))
    eo_home = h.live / "a2-execonly"
    ctx_eo = h.setup_context(eo_home, adapter_id="m15-a2-eo-host", host_user="m15-a2-user",
                             host_space="m15-a2-space", shared_paths=())
    observations["scopeTargets"] = {"readOnly": ctx_ro.get("target"), "writeOnly": ctx_wo_write.get("target"),
                                    "execOnly": ctx_eo.get("target")}
    ro_read = call_tool(h, ro_home, "read_file", {**base, "path": "seed.txt"})
    ro_write = call_tool(h, ro_home, "write_file", {**base, "path": "ro-denied.txt", "content": "no\n",
                                                    "mode": "rewrite"}, "m15-a2-ro-write")
    ro_exec = call_tool(h, ro_home, "start_process", {**base, "command": "/bin/echo denied",
                                                      "timeout_ms": 1000, "run_timeout_ms": 5000}, "m15-a2-ro-exec")
    woonly_write = call_tool(h, wo_write_home, "write_file", {**base, "path": "wo-allowed.txt",
                                                              "content": "write-only-ok\n", "mode": "rewrite"},
                             "m15-a2-wo-write-ok")
    woonly_read = call_tool(h, wo_write_home, "read_file", {**base, "path": "wo-allowed.txt"})
    woonly_exec = call_tool(h, wo_write_home, "start_process", {**base, "command": "/bin/echo denied",
                                                                "timeout_ms": 1000, "run_timeout_ms": 5000},
                            "m15-a2-wo-exec")
    eo_read = call_tool(h, eo_home, "read_file", {**base, "path": "seed.txt"})
    eo_write = call_tool(h, eo_home, "write_file", {**base, "path": "eo-denied.txt", "content": "no\n",
                                                    "mode": "rewrite"}, "m15-a2-eo-write")
    eo_exec = call_tool(h, eo_home, "start_process", {**base, "command": "/bin/echo M15-EXEC-ONLY",
                                                      "timeout_ms": 1000, "run_timeout_ms": 5000},
                        "m15-a2-eo-exec")
    eo_final = wait_process_final(h, eo_home, eo_exec.get("call_id"), timeout=10)
    eo_session = wait_process_session(h, eo_home, eo_exec)
    eo_sid = eo_session.get("session_id") or (eo_session.get("result") or {}).get("session_id")
    eo_output = read_process_stdout(h, eo_home, h.device, h.workspace, eo_sid) if eo_sid else {"bytes": b""}
    for name, outcome, classification in (
            ("ro_read", ro_read, "positive_control"), ("ro_write_denied", ro_write, "negative_predispatch"),
            ("ro_exec_denied", ro_exec, "negative_predispatch"),
            ("wo_write", woonly_write, "positive_control"), ("wo_read_denied", woonly_read, "negative_predispatch"),
            ("wo_exec_denied", woonly_exec, "negative_predispatch"),
            ("eo_read_denied", eo_read, "negative_predispatch"), ("eo_write_denied", eo_write, "negative_predispatch"),
            ("eo_exec", eo_exec, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    ro_perms = (ctx_ro.get("target") or {}).get("permissions")
    wo_perms = (ctx_wo_write.get("target") or {}).get("permissions")
    eo_perms = (ctx_eo.get("target") or {}).get("permissions")
    checks["scope_intersection"] = (
        ro_perms == "read" and wo_perms == "write" and eo_perms == "exec"
        and not ro_read["isError"] and ro_read["payload"].get("content") == "seed-token\n"
        and predispatch_clean(ro_write) and predispatch_clean(ro_exec)
        and not woonly_write["isError"] and predispatch_clean(woonly_read) and predispatch_clean(woonly_exec)
        and predispatch_clean(eo_read) and predispatch_clean(eo_write)
        and not eo_exec["isError"] and eo_final.get("exit_code") == 0
        and b"M15-EXEC-ONLY" in (eo_output.get("bytes") or b""))
    observations["execOnlyLeases"] = h.db_query(
        "SELECT count(*) AS n FROM workspace_write_leases WHERE call_id=?", (eo_exec.get("call_id"),))

    # A single-file share is limited to that object; it cannot expose the
    # sibling, parent listing, search or shell access to the shared root.
    write_fixture(h.ws / "shared" / "sibling.txt", b"sibling-secret\n", 0o600)
    shared_home = h.live / "a2-shared-file"
    h.login("a2-shared-file", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"))
    ctx_share = h.setup_context(shared_home, adapter_id="m15-a2-share-host", host_user="m15-a2-user",
                                host_space="m15-a2-space", shared_paths=("shared/anchor.txt",))
    share_read = call_tool(h, shared_home, "read_file", {**base, "path": "shared/anchor.txt"})
    share_sibling = call_tool(h, shared_home, "read_file", {**base, "path": "shared/sibling.txt"})
    share_list = call_tool(h, shared_home, "list_directory", {**base, "path": "shared"})
    share_many = call_tool(h, shared_home, "read_multiple_files",
                           {**base, "paths": ["shared/anchor.txt", "shared/sibling.txt"]})
    share_search = call_tool(h, shared_home, "start_search", {
        **base, "path": ".", "pattern": "shared-anchor", "searchType": "content",
        "timeout_ms": 3000, "maxFileSize": 1048576}, "m15-a2-share-search")
    share_collected = collect_search(h, shared_home, share_search["payload"]) if (share_search["payload"] or {}).get("search_id") else {}
    share_proc = call_tool(h, shared_home, "start_process", {
        **base, "command": py_command("import os\nprint('SHARED-PRESENT' if os.path.exists('shared/anchor.txt') else 'SHARED-ABSENT', flush=True)\n"),
        "cwd": ".", "timeout_ms": 1000, "run_timeout_ms": 5000}, "m15-a2-share-proc")
    share_session = wait_process_session(h, shared_home, share_proc)
    share_sid = share_session.get("session_id") or (share_session.get("result") or {}).get("session_id")
    if share_sid:
        time.sleep(0.2)
    share_out = read_process_stdout(h, shared_home, h.device, h.workspace, share_sid) if share_sid else {"bytes": b""}
    anchor_before_sha = hashlib.sha256((h.ws / "shared" / "anchor.txt").read_bytes()).hexdigest()
    share_write = call_tool(h, shared_home, "write_file", {
        **base, "path": "shared/anchor.txt", "content": "shared-updated\n", "mode": "rewrite",
        "expected_sha256": anchor_before_sha}, "m15-a2-share-write")
    share_read_after = call_tool(h, shared_home, "read_file", {**base, "path": "shared/anchor.txt"})
    for name, outcome, classification in (
            ("share_read", share_read, "positive_control"),
            ("share_sibling_denied", share_sibling, "negative_agent"),
            ("share_parent_list_denied", share_list, "negative_agent"),
            ("share_straddle_denied", share_many, "negative_predispatch"),
            ("share_search", share_search, "positive_control"),
            ("share_process_private_only", share_proc, "positive_control"),
            ("share_write", share_write, "positive_control"),
            ("share_read_after", share_read_after, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["single_file_share_boundary"] = (
        (ctx_share.get("target") or {}).get("sharedPaths") == ["shared/anchor.txt"]
        and not share_read["isError"] and share_read["payload"].get("content") == "shared-anchor\n"
        and share_sibling["isError"] and share_list["isError"]
        and share_many["isError"] and predispatch_clean(share_many)
        and (share_collected.get("summary") or {}).get("reason") == "no_match"
        and len(share_collected.get("rows") or []) == 0
        and share_proc["isError"] is False and b"SHARED-ABSENT" in (share_out.get("bytes") or b"")
        and not share_write["isError"]
        and share_read_after["payload"].get("content") == "shared-updated\n"
        and (h.ws / "shared" / "anchor.txt").read_text() == "shared-updated\n")
    observations["sharedSingleFile"] = {"context": context_view(ctx_share),
                                        "canonicalAnchor": obs_path(h.ws / "shared" / "anchor.txt"),
                                        "privateSearchRows": len(share_collected.get("rows") or []),
                                        "processObserved": (share_out.get("bytes") or b"").decode("utf-8", "replace")[-80:]}

    # Revocation while a write is queued behind a real process lease: no send
    # permit, no dispatch attempt, no agent receipt, no file side effect.
    baseline = call_tool(h, client, "write_file", {**base, "path": "revoke-target.txt",
                                                   "content": "before-revoke\n", "mode": "rewrite"},
                         "m15-a2-revoke-baseline")
    target_before = obs_path(h.ws / "revoke-target.txt")
    private_root = private_path_for_call(h, baseline.get("call_id"))
    private_target = private_root / "revoke-target.txt" if private_root else None
    private_before = obs_path(private_target) if private_target else {}
    holder_script = "import time\ntime.sleep(6)\nprint('holder-done', flush=True)\n"
    holder = call_tool(h, client, "start_process", {**base, "command": py_command(holder_script),
                                                    "cwd": ".", "timeout_ms": 1000,
                                                    "run_timeout_ms": 12000}, "m15-a2-revoke-holder")
    holder_sid = wait_process_session(h, client, holder).get("session_id")
    active_lease = wait_until_value(lambda: h.db_query(
        "SELECT lock_key FROM workspace_write_leases WHERE call_id=? AND state='active'",
        (holder.get("call_id"),)), 5)
    queued = call_tool(h, client, "write_file", {**base, "path": "revoke-target.txt",
                                                 "content": "must-not-write-after-revoke\n",
                                                 "mode": "rewrite", "expected_sha256": private_before.get("sha256")},
                       "m15-a2-revoke-queued", timeout=15)
    queued_cid = queued.get("call_id")
    queue_row_before = wait_until_value(lambda: h.db_query(
        "SELECT d.state AS call_state,q.state AS queue_state,d.error,q.error AS queue_error "
        "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=? AND q.state='queued'",
        (queued_cid,)), 5) if queued_cid else None
    permits_before = h.db_query("SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
    attempts_before = h.db_query("SELECT count(*) AS n FROM dispatch_attempts WHERE call_id=?", (queued_cid,))[0]["n"]
    revoke = h.cli("a2-workspace-revoke", admin, "ctl", "--url", h.base,
                   "workspaces", "revoke", "--id", h.workspace)
    try:
        revoke_body = json.loads(revoke.stdout)
    except ValueError:
        revoke_body = {}
    terminal = wait_until_value(lambda: h.db_query(
        "SELECT d.state AS call_state,d.error,d.message_id,q.state AS queue_state,q.error AS queue_error,"
        "d.request_id FROM call_details d LEFT JOIN call_queue q USING(call_id) "
        "WHERE d.call_id=? AND d.state IN ('failed','succeeded','reconciling','unknown')",
        (queued_cid,)), 8) if queued_cid else None
    holder_terminal = wait_until_value(lambda: h.db_query(
        "SELECT d.state AS call_state,d.error FROM call_details d WHERE d.call_id=? "
        "AND d.state IN ('failed','succeeded','reconciling','unknown')", (holder.get("call_id"),)), 12)
    permits_after = h.db_query("SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
    attempts_after = h.db_query("SELECT state,message_id,error FROM dispatch_attempts WHERE call_id=?", (queued_cid,))
    private_after = obs_path(private_target) if private_target else {}
    after_revoke_read = call_tool(h, client, "get_tool_result", {"call_id": queued_cid or "0" * 32})
    after_revoke_baseline = call_tool(h, client, "get_tool_result", {"call_id": baseline.get("call_id") or "0" * 32})
    after_revoke_write = call_tool(h, client, "write_file", {**base, "path": "after-revoke.txt",
                                                             "content": "no\n", "mode": "rewrite"},
                                   "m15-a2-after-revoke-write")
    b_after_revoke = call_tool(h, conv_b, "get_tool_result", {"call_id": queued_cid or "0" * 32})
    for name, outcome, classification in (
            ("revoke_baseline", baseline, "positive_control"), ("revoke_holder_start", holder, "positive_control"),
            ("revoke_queued_write", queued, "positive_control"),
            ("after_revoke_queued_result", after_revoke_read, "negative_predispatch"),
            ("after_revoke_baseline_result", after_revoke_baseline, "negative_predispatch"),
            ("after_revoke_write", after_revoke_write, "negative_predispatch"),
            ("after_revoke_other_conversation", b_after_revoke, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    observations["revocation"] = {
        "workspaceId": h.workspace, "revokeExit": revoke.returncode,
        "revokeStatus": revoke_body.get("status"),
        "activeLeaseLockKey": (active_lease[0].get("lock_key") if active_lease else None),
        "queueBeforeRevoke": queue_row_before, "queueTerminal": terminal,
        "permitsBefore": permits_before, "permitsAfter": permits_after,
        "attemptsBefore": attempts_before, "attemptsAfter": attempts_after,
        "agentReceivesForQueued": agent_receive_count(h, queued_cid) if queued_cid else None,
        "holderTerminal": holder_terminal, "holderReceives": agent_receive_count(h, holder.get("call_id")),
        "targetBefore": target_before, "targetAfter": obs_path(h.ws / "revoke-target.txt"),
        "privateBefore": private_before, "privateAfter": private_after}
    checks["revocation_before_dispatch"] = (
        revoke.returncode == 0 and revoke_body.get("status") == "revoked"
        and queue_row_before is not None and queued["isError"] is False
        and permits_before == 0 and attempts_before == 0
        and terminal is not None and terminal[0].get("call_state") == "failed"
        and terminal[0].get("queue_state") == "revoked"
        and terminal[0].get("error") == "management_revoked"
        and permits_after == 0 and attempts_after == []
        and (agent_receive_count(h, queued_cid) if queued_cid else -1) == 0
        and private_before == private_after
        and after_revoke_read["isError"] and after_revoke_baseline["isError"]
        and after_revoke_write["isError"] and b_after_revoke["isError"]
        and predispatch_clean(after_revoke_write))
    checks["inflight_process_keeps_dispatch_semantics"] = (
        holder["isError"] is False and bool(holder_sid) and bool(active_lease)
        and holder_terminal is not None and agent_receive_count(h, holder.get("call_id")) == 1
        and holder_terminal[0].get("call_state") in ("succeeded", "failed", "reconciling", "unknown"))
    checks["revocation_no_secret_or_path_leak"] = all(
        not item.get("errorPayloadLeak") for item in results.values()
        if isinstance(item, dict) and item.get("classification", "").startswith("negative"))

    h.summary["step"] = "M15-a2"
    h.summary["results"] = results
    h.summary["observations"] = observations
    h.summary["checks"] = checks
    ok = all(checks.values())
    h.summary["ok"] = ok
    return ok, results


def run_step3(h: M15Harness) -> tuple[bool, dict]:
    results: dict = {}
    checks: dict = {}
    observations: dict = {}
    h.begin()
    client = h.live / "client"
    ctx = h.setup_context(client, adapter_id="m15-a3-host", host_user="m15-a3-user",
                          host_space="m15-a3-space", shared_paths=())
    observations["context"] = context_view(ctx)
    base = {"deviceId": h.device, "workspaceId": h.workspace}

    secrets = {
        "bearer": "SYNTHETIC-M15-BEARER-000000000001",
        "password": "SYNTHETIC-M15-PASSWORD-0001",
        "clientsecret": "SYNTHETIC-M15-CLIENTSECRET-0001",
        "json_token": "SYNTHETIC-M15-JSONTOKEN-0001",
        "api_key": "SYNTHETIC-M15-APIKEY-0001",
        "cookie": "SYNTHETIC-M15-COOKIE-0001",
        "refresh": "SYNTHETIC-M15-REFRESH-0001",
        "urlpass": "SYNTHETIC-M15-URLPASS-0001",
        "pem": "SYNTHETIC-PEM-NOT-REAL-KEY-0001",
        "jwt": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJtMTUtc3ludGhldGljIn0.c3ludGhldGljLXNpZ25hdHVyZQ",
        "sk": "sk-SYNTHETICM15ONLY0000000001",
        "ghp": "ghp_SYNTHETICM15ONLY00000000000001",
        "page": "SYNTHETIC-M15-PAGEBOUNDARY-00001",
        "binary": "sk-SYNTHETICM15BINARYTOKEN0001",
        "search": "SYNTHETIC-M15-SEARCHSNIP-0001",
        "edit": "SYNTHETIC-M15-EDITTOKEN-0001",
        "proc_a": "SYNTHETIC-M15-PROC-A-0000000000001",
        "proc_b": "SYNTHETIC-M15-PROC-B-0000000000002",
        "proc_bin": "sk-SYNTHETICM15PROCBINARY0001",
    }
    forbidden = (str(h.live), str(h.ws), str(h.agent_home), *secrets.values(),
                 "BEGIN PRIVATE KEY", "END PRIVATE KEY")
    binary_forbidden = tuple(value.encode("utf-8") for value in secrets.values())

    # All fixtures are seeded before the first MCP call so the conversation's
    # private snapshot sees them; every subsequent device action goes via MCP.
    write_fixture(h.ws / "oversize" / "big.bin", b"B" * (1024 * 1024 + 1))
    write_fixture(h.ws / "redaction" / "visible.txt", b"M15-VISIBLE-CONTROL\n")
    short_secret_lines = "\n".join([
        "M15-VISIBLE-CONTROL",
        f"Authorization: Bearer {secrets['bearer']}",
        f"password={secrets['password']}",
        f"client_secret={secrets['clientsecret']}",
        f'{{"token": "{secrets["json_token"]}", "api_key": "{secrets["api_key"]}", '
        f'"note": "M15-VISIBLE-JSON"}}',
        f"Cookie: session={secrets['cookie']}",
        f"refresh_token={secrets['refresh']}",
        f"https://m15user:{secrets['urlpass']}@example.invalid/resource",
        "-----BEGIN PRIVATE KEY-----",
        secrets["pem"],
        "-----END PRIVATE KEY-----",
        f"jwt={secrets['jwt']}",
        f"sk={secrets['sk']}",
        f"github={secrets['ghp']}",
        f"X-API-Key: {secrets['api_key']}",
        "M15-VISIBLE-END",
        "",
    ]).encode("utf-8")
    write_fixture(h.ws / "redaction" / "secrets.txt", short_secret_lines)
    page_bytes = (b"X" * 8179 + b"\nBearer " + secrets["page"].encode("utf-8") + b"\n"
                  + b"Y" * 1000 + b"\nM15-PAGE-END\n")
    write_fixture(h.ws / "redaction" / "pageboundary.txt", page_bytes)
    bin_bytes = bytearray(b"\xff\x00\x01\x02" * 4000)
    bin_token = secrets["binary"].encode("utf-8")
    bin_bytes[8184:8184 + len(bin_token)] = bin_token
    write_fixture(h.ws / "redaction" / "secret.bin", bytes(bin_bytes))
    search_secret_bytes = (b'record: {"token":"' + secrets["search"].encode("utf-8")
                           + b'","note":"M15-SNIPPET-VISIBLE"}\n')
    write_fixture(h.ws / "redaction" / "searchsecret.txt", search_secret_bytes)
    edit_initial = b"alpha=1\nomega=2\n"
    write_fixture(h.ws / "redaction" / "editsecret.txt", edit_initial)
    write_fixture(h.ws / "regex" / "naive.txt", b"a" * 8190 + b"!\n")
    for index in range(140):
        write_fixture(h.ws / "paged" / f"p{index:03d}.txt", b"M15-NEEDLE-PAGED\n")
    for index in range(4097):
        write_fixture(h.ws / "many" / f"f{index:04d}.txt", b"m\n")
    timed_chunk = b"T" * (512 * 1024)
    for index in range(60):
        write_fixture(h.ws / "timed" / f"t{index:02d}.txt", timed_chunk)
    deep_parts = [f"d{index}" for index in range(1, 10)]
    write_fixture(h.ws / "deep" / Path(*deep_parts) / "leaf.txt", b"M15-DEEP-END\n")
    observations["fixture"] = {
        "oversizeBytes": 1048577, "pageBoundaryBytes": len(page_bytes),
        "binaryBytes": len(bin_bytes), "pagedFiles": 140, "manyFiles": 4097,
        "timedFiles": 60, "timedBytes": len(timed_chunk) * 60, "deepDepth": len(deep_parts),
    }

    # File and directory resource bounds.
    raw_read_big = call_tool(h, client, "read_file", {**base, "path": "oversize/big.bin"})
    read_big, read_big_terminal = settle_outcome(h, client, raw_read_big)
    read_multi = call_tool(h, client, "read_multiple_files", {
        **base, "paths": ["redaction/visible.txt", "oversize/big.bin"]})
    list_many = call_tool(h, client, "list_directory", {**base, "path": "many"})
    list_p1 = call_tool(h, client, "list_directory", {**base, "path": "paged"})
    paged_first = list_p1["payload"].get("entries") or []
    list_p2 = call_tool(h, client, "list_directory", {**base, "path": "paged",
                                                      "offset": len(paged_first)})
    paged_second = list_p2["payload"].get("entries") or []
    missing = call_tool(h, client, "read_file", {**base, "path": "redaction/missing.txt"})
    for name, outcome, classification in (
            ("read_oversize_big", read_big, "negative_agent"),
            ("read_multiple_with_oversize", read_multi, "negative_agent"),
            ("list_many_scan_limit", list_many, "negative_agent"),
            ("list_paged_first", list_p1, "positive_control"),
            ("list_paged_second", list_p2, "positive_control"),
            ("read_missing_file", missing, "negative_agent")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    if read_big_terminal:
        record_call(results, "read_oversize_big_terminal", read_big_terminal,
                    classification="positive_control", forbidden=forbidden)

    # Schema bounds are rejected before any device call exists.
    schema_calls = {
        "bad_list_depth": call_tool(h, client, "list_directory", {**base, "path": "paged", "depth": 9}),
        "bad_list_length": call_tool(h, client, "list_directory", {**base, "path": "paged", "length": 129}),
        "bad_read_length": call_tool(h, client, "read_file", {**base, "path": "redaction/visible.txt",
                                                             "length": 8193}),
        "bad_search_max_file": call_tool(h, client, "start_search", {
            **base, "path": "paged", "pattern": "M15-NEEDLE-PAGED", "searchType": "content",
            "maxFileSize": 1048577}),
        "bad_search_timeout": call_tool(h, client, "start_search", {
            **base, "path": "paged", "pattern": "M15-NEEDLE-PAGED", "searchType": "content",
            "timeout_ms": 0}),
        "bad_process_length": call_tool(h, client, "read_process_output", {
            **base, "session_id": "0" * 36, "stream": "stdout", "mode": "bytes", "length": 8193}),
    }
    for name, outcome in schema_calls.items():
        record_call(results, name, outcome, classification="negative_predispatch", forbidden=forbidden)

    def settle_search(outcome: dict) -> tuple[dict, list[dict]]:
        current = outcome
        continuations = []
        for _ in range(40):
            payload = current.get("payload") or {}
            if payload.get("searchState") not in ("running", "stopping"):
                break
            if not (payload.get("hasMore") and payload.get("search_id") and payload.get("nextCursor")):
                break
            current = call_tool(h, client, "get_more_search_results", {
                "search_id": payload["search_id"], "cursor": payload["nextCursor"], "length": 16})
            next_payload = current.get("payload") or {}
            continuations.append({
                "call_id": current.get("call_id"), "requestId": current.get("requestId"),
                "exit": current.get("exit"), "isError": current.get("isError"),
                "searchState": next_payload.get("searchState"),
                "reason": next_payload.get("reason"),
                "completed": next_payload.get("completed"),
                "hasMore": next_payload.get("hasMore"),
                "dispatchAttempts": current.get("dispatchAttempts"),
                "agentReceiveMatches": current.get("agentReceiveMatches")})
            if current.get("isError"):
                break
            if next_payload.get("searchState") in ("running", "stopping"):
                time.sleep(0.05)
        return current, continuations

    # Search bounds, invalid regex and malicious regex.
    search_many_start = call_tool(h, client, "start_search", {
        **base, "path": "many", "pattern": "f", "searchType": "filename",
        "maxResults": 10, "timeout_ms": 2000}, "m15-a3-search-many")
    search_depth_start = call_tool(h, client, "start_search", {
        **base, "path": "deep", "pattern": "M15-DEEP-END", "searchType": "content",
        "timeout_ms": 2000}, "m15-a3-search-depth")
    search_max_start = call_tool(h, client, "start_search", {
        **base, "path": "paged", "pattern": "M15-NEEDLE-PAGED", "searchType": "content",
        "maxResults": 3, "timeout_ms": 2000}, "m15-a3-search-max")
    search_timeout_start = call_tool(h, client, "start_search", {
        **base, "path": "timed", "pattern": "M15-NEVER-MATCH-TIMEOUT", "searchType": "content",
        "timeout_ms": 50, "maxFileSize": 1048576}, "m15-a3-search-timeout")
    search_many, search_many_pages = settle_search(search_many_start)
    search_depth, search_depth_pages = settle_search(search_depth_start)
    search_max, search_max_pages = settle_search(search_max_start)
    search_timeout, search_timeout_pages = settle_search(search_timeout_start)
    observations["searchContinuations"] = {
        "entry_limit": search_many_pages, "depth_limit": search_depth_pages,
        "max_results": search_max_pages, "timed_out": search_timeout_pages}
    for name, initial, terminal in (
            ("search_many_entry_limit", search_many_start, search_many),
            ("search_deep_depth_limit", search_depth_start, search_depth),
            ("search_paged_max_results", search_max_start, search_max),
            ("search_timed_out", search_timeout_start, search_timeout)):
        if terminal is not initial:
            record_call(results, name + "_start", initial,
                        classification="negative_agent", forbidden=forbidden)
    invalid_mark = audit_mark(h, "server")
    search_invalid = call_tool(h, client, "start_search", {
        **base, "path": "paged", "pattern": "(", "searchType": "content", "regex": True,
        "timeout_ms": 2000}, "m15-a3-search-invalid-regex")
    invalid_audit = audit_since(h, invalid_mark, "server")
    invalid_payload = search_invalid["payload"] or {}
    invalid_view = search_view(invalid_payload)
    invalid_result_mark = audit_mark(h, "server")
    search_invalid_result = call_tool(h, client, "get_tool_result", {
        "call_id": search_invalid.get("call_id") or "0" * 32})
    invalid_result_audit = audit_since(h, invalid_result_mark, "server")
    invalid_result_view = search_view(search_invalid_result["payload"] or {})
    search_invalid_more = None
    invalid_more_audit: list[dict] = []
    invalid_more_view: dict = {}
    if invalid_view.get("search_id") and invalid_view.get("nextCursor"):
        invalid_more_mark = audit_mark(h, "server")
        search_invalid_more = call_tool(h, client, "get_more_search_results", {
            "search_id": invalid_view["search_id"], "cursor": invalid_view["nextCursor"],
            "length": 8})
        invalid_more_audit = audit_since(h, invalid_more_mark, "server")
        invalid_more_view = search_view(search_invalid_more["payload"] or {})
    invalid_reaped = audit_events(h, "agent", event="search.reaped",
                                  call_id=search_invalid.get("call_id"))
    malicious_started = time.time()
    search_malicious_start = call_tool(h, client, "start_search", {
        **base, "path": "regex", "pattern": "(a+)+$", "searchType": "content", "regex": True,
        "timeout_ms": 2000}, "m15-a3-search-malicious-regex")
    search_malicious, search_malicious_pages = settle_search(search_malicious_start)
    malicious_elapsed = time.time() - malicious_started
    observations["searchContinuations"]["malicious_regex"] = search_malicious_pages
    if search_malicious is not search_malicious_start:
        record_call(results, "search_malicious_regex_start", search_malicious_start,
                    classification="positive_control", forbidden=forbidden)
    for name, outcome, classification in (
            ("search_many_entry_limit", search_many, "negative_agent"),
            ("search_deep_depth_limit", search_depth, "negative_agent"),
            ("search_paged_max_results", search_max, "negative_agent"),
            ("search_timed_out", search_timeout, "negative_agent"),
            ("search_invalid_regex", search_invalid, "negative_agent"),
            ("search_invalid_regex_result", search_invalid_result, "negative_predispatch"),
            ("search_malicious_regex", search_malicious, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    if search_invalid_more is not None:
        record_call(results, "search_invalid_regex_more", search_invalid_more,
                    classification="negative_agent", forbidden=forbidden)
    observations["maliciousRegexSeconds"] = round(malicious_elapsed, 3)
    observations["invalidRegex"] = {
        "classification": "fixture_negative",
        "start": {"exit": search_invalid["exit"], "isError": search_invalid["isError"],
                  "call_id": search_invalid.get("call_id"),
                  "requestId": search_invalid.get("requestId"),
                  "dispatchAttempts": search_invalid["dispatchAttempts"],
                  "receiveDelta": search_invalid["receiveDelta"],
                  "agentReceiveMatches": search_invalid["agentReceiveMatches"],
                  "view": {k: v for k, v in invalid_view.items() if k not in ("results",)},
                  "hasResults": "results" in invalid_payload,
                  "serverRefusals": [item for item in invalid_audit
                                     if item.get("event") == "tool.refused"],
                  "agentReaped": invalid_reaped},
        "result": {"exit": search_invalid_result["exit"],
                   "isError": search_invalid_result["isError"],
                   "receiveDelta": search_invalid_result["receiveDelta"],
                   "tableDelta": search_invalid_result.get("tableDelta"),
                   "view": {k: v for k, v in invalid_result_view.items() if k not in ("results",)},
                   "serverRefusals": [item for item in invalid_result_audit
                                      if item.get("event") == "tool.refused"]},
        "more": None if search_invalid_more is None else {
            "exit": search_invalid_more["exit"], "isError": search_invalid_more["isError"],
            "call_id": search_invalid_more.get("call_id"),
            "dispatchAttempts": search_invalid_more["dispatchAttempts"],
            "receiveDelta": search_invalid_more["receiveDelta"],
            "view": {k: v for k, v in invalid_more_view.items() if k not in ("results",)},
            "code": (search_invalid_more["payload"] or {}).get("code"),
            "serverRefusals": [item for item in invalid_more_audit
                               if item.get("event") == "tool.refused"]}}
    observations["searchNonErrorStates"] = {
        name: {"exit": outcome["exit"], "isError": outcome["isError"],
               "requestId": outcome.get("requestId"),
               "searchState": (outcome["payload"] or {}).get("searchState"),
               "reason": (outcome["payload"] or {}).get("reason"),
               "serverRefusals": [item for item in audit_events(
                   h, "server", event="tool.refused")
                   if outcome.get("requestId") is not None
                   and item.get("requestId") == outcome.get("requestId")]}
        for name, outcome in (("entry_limit", search_many), ("depth_limit", search_depth),
                              ("max_results", search_max), ("timed_out", search_timeout),
                              ("malicious_regex", search_malicious))}

    # Redaction: short secrets, cross-page text/binary, search snippets, edit diffs.
    read_secret = call_tool(h, client, "read_file", {**base, "path": "redaction/secrets.txt"})
    get_secret = call_tool(h, client, "get_tool_result", {
        "call_id": read_secret.get("call_id") or "0" * 32})
    read_multi_secret = call_tool(h, client, "read_multiple_files", {
        **base, "paths": ["redaction/secrets.txt", "redaction/visible.txt"]})
    read_page = read_file_pages(h, client, base, "redaction/pageboundary.txt", page_length=8192)
    read_bin = read_file_pages(h, client, base, "redaction/secret.bin", page_length=8192)
    search_snippet = call_tool(h, client, "start_search", {
        **base, "path": "redaction", "pattern": "M15-SNIPPET-VISIBLE", "searchType": "content",
        "timeout_ms": 2000}, "m15-a3-search-snippet")
    snippet_collected = collect_search(h, client, search_snippet["payload"]) \
        if isinstance(search_snippet.get("payload"), dict) and search_snippet["payload"].get("search_id") else {}
    edit = call_tool(h, client, "edit_block", {
        **base, "file_path": "redaction/editsecret.txt", "old_string": "alpha=1",
        "new_string": "alpha=1\nBearer " + secrets["edit"], "expected_replacements": 1,
        "expected_sha256": digest_bytes(edit_initial)}, "m15-a3-edit-secret")
    get_edit = call_tool(h, client, "get_tool_result", {
        "call_id": edit.get("call_id") or "0" * 32})
    read_after_edit = call_tool(h, client, "read_file", {**base, "path": "redaction/editsecret.txt"})
    for name, outcome, classification in (
            ("read_secret_file", read_secret, "positive_control"),
            ("get_secret_file_result", get_secret, "positive_control"),
            ("read_multiple_secrets", read_multi_secret, "positive_control"),
            ("edit_with_secret_diff", edit, "positive_control"),
            ("get_edit_secret_result", get_edit, "positive_control"),
            ("read_after_edit_secret", read_after_edit, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    read_page_outcomes = read_page.get("outcomes") or []
    read_bin_outcomes = read_bin.get("outcomes") or []
    for name, collected in (
            ("read_pageboundary_first", read_page_outcomes[0] if read_page_outcomes else {}),
            ("read_pageboundary_last", read_page_outcomes[-1] if read_page_outcomes else {}),
            ("read_binary_first", read_bin_outcomes[0] if read_bin_outcomes else {}),
            ("read_binary_last", read_bin_outcomes[-1] if read_bin_outcomes else {})):
        if collected:
            record_call(results, name, collected, classification="positive_control", forbidden=forbidden)
    if snippet_collected.get("outcomes"):
        record_call(results, "search_snippet_first_more", snippet_collected["outcomes"][0],
                    classification="positive_control", forbidden=forbidden)

    secret_payload_text = json.dumps(read_secret.get("payload") or {}, ensure_ascii=False)
    get_secret_result = (get_secret.get("payload") or {}).get("result") or {}
    secret_visible = ("M15-VISIBLE-CONTROL" in secret_payload_text
                      and "M15-VISIBLE-JSON" in secret_payload_text
                      and "M15-VISIBLE-END" in secret_payload_text)
    secret_mask_present = "*" * 8 in secret_payload_text
    all_secret_leaks = (inspect_for_leaks(read_secret.get("payload"), forbidden)
                        + inspect_for_leaks(get_secret.get("payload"), forbidden)
                        + inspect_for_leaks(read_multi_secret.get("payload"), forbidden))
    binary_leaks = (inspect_binary_leaks(read_bin.get("payload"), binary_forbidden)
                    + [hit for outcome in read_bin_outcomes
                       for hit in inspect_binary_leaks(outcome.get("payload"), binary_forbidden)])
    read_page_bytes = read_page.get("bytes") or b""
    read_bin_bytes = read_bin.get("bytes") or b""
    page_token_bytes = secrets["page"].encode("utf-8")
    bin_token_bytes = secrets["binary"].encode("utf-8")
    snippet_rows = list(snippet_collected.get("rows") or [])
    snippet_payload = json.dumps(snippet_rows, ensure_ascii=False)
    snippet_token_leaks = inspect_for_leaks(snippet_rows, forbidden)
    edit_payload_text = json.dumps(edit.get("payload") or {}, ensure_ascii=False)
    edit_after_text = json.dumps(read_after_edit.get("payload") or {}, ensure_ascii=False)
    edit_get_text = json.dumps(get_edit.get("payload") or {}, ensure_ascii=False)
    observations["redaction"] = {
        "secretsChecked": len(secrets),
        "shortSecretLeaks": len(all_secret_leaks),
        "binarySecretLeaks": len(binary_leaks),
        "visibleControlPresent": secret_visible,
        "maskPresent": secret_mask_present,
        "pageboundaryBytes": len(read_page_bytes),
        "pageboundaryTokenLeaks": read_page_bytes.count(page_token_bytes),
        "pageboundaryMaskBytes": read_page_bytes.count(b"*"),
        "binaryBytes": len(read_bin_bytes),
        "binaryTokenLeaks": read_bin_bytes.count(bin_token_bytes),
        "binaryMaskBytes": read_bin_bytes.count(b"*"),
        "snippetRowCount": len(snippet_rows),
        "snippetTokenLeaks": len(snippet_token_leaks),
        "snippetVisible": "M15-SNIPPET-VISIBLE" in snippet_payload,
        "snippetMasked": "*" * 8 in snippet_payload,
        "editDiffTokenLeaks": edit_payload_text.count(secrets["edit"]),
        "editDiffMasked": "*" * 8 in edit_payload_text,
        "editGetTokenLeaks": edit_get_text.count(secrets["edit"]),
        "readAfterEditTokenLeaks": edit_after_text.count(secrets["edit"]),
        "readAfterEditVisible": "alpha=1" in edit_after_text,
    }
    observations["pageRefs"] = {
        "pageboundary": page_refs(read_page_outcomes),
        "binary": page_refs(read_bin_outcomes),
        "snippetMore": page_refs(snippet_collected.get("outcomes") or []),
    }

    # Process output beyond retention and binary redaction across page/chunk boundaries.
    large_script = (
        "import sys\n"
        f"t1={secrets['proc_a'].encode()!r}\n"
        f"t2={secrets['proc_b'].encode()!r}\n"
        "n=300000\n"
        "buf=bytearray(b'Q'*n)\n"
        "for i in range(80,n,80):\n"
        "    if 8150<=i<=8260 or 32720<=i<=32850:\n"
        "        continue\n"
        "    buf[i]=10\n"
        "p=8180\n"
        "buf[8179]=10\n"
        "buf[p:p+7+len(t1)]=b'Bearer '+t1\n"
        "p=32750\n"
        "buf[32749]=10\n"
        "pre=b'Authorization: Bearer '\n"
        "buf[p:p+len(pre)+len(t2)]=pre+t2\n"
        "sys.stdout.buffer.write(buf)\n"
        "sys.stdout.buffer.flush()\n"
    )
    bin_script = (
        "import sys\n"
        "n=16000\n"
        "buf=bytearray((b'\\xff\\x00\\x01\\x02'*((n//4)+1))[:n])\n"
        "for i in range(64,n,64):\n"
        "    if 8140<=i<=8250:\n"
        "        continue\n"
        "    buf[i]=10\n"
        f"t={secrets['proc_bin'].encode()!r}\n"
        "p=8184\n"
        "buf[p:p+len(t)]=t\n"
        "sys.stdout.buffer.write(buf)\n"
        "sys.stdout.buffer.flush()\n"
    )
    start_large = call_tool(h, client, "start_process", {
        **base, "command": py_command(large_script), "cwd": ".", "timeout_ms": 1000,
        "run_timeout_ms": 20000}, "m15-a3-proc-large")
    large_session = wait_process_session(h, client, start_large)
    large_sid = (large_session.get("session_id")
                 or (large_session.get("result") or {}).get("session_id"))
    large_final = wait_process_final(h, client, start_large.get("call_id"), timeout=25)
    large_final_out = call_tool(h, client, "get_tool_result", {
        "call_id": start_large.get("call_id") or "0" * 32})
    out_large = read_process_stdout(h, client, h.device, h.workspace, large_sid or "0" * 36,
                                    max_pages=40)
    start_bin = call_tool(h, client, "start_process", {
        **base, "command": py_command(bin_script), "cwd": ".", "timeout_ms": 1000,
        "run_timeout_ms": 10000}, "m15-a3-proc-binary")
    bin_session = wait_process_session(h, client, start_bin)
    bin_sid = (bin_session.get("session_id")
               or (bin_session.get("result") or {}).get("session_id"))
    bin_final = wait_process_final(h, client, start_bin.get("call_id"), timeout=20)
    bin_final_out = call_tool(h, client, "get_tool_result", {
        "call_id": start_bin.get("call_id") or "0" * 32})
    out_bin = read_process_stdout(h, client, h.device, h.workspace, bin_sid or "0" * 36,
                                  max_pages=10)
    for name, outcome, classification in (
            ("proc_large_start", start_large, "positive_control"),
            ("proc_large_final", large_final_out, "positive_control"),
            ("proc_binary_start", start_bin, "positive_control"),
            ("proc_binary_final", bin_final_out, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    for name, outcome in (
            ("proc_large_first_page", (out_large.get("outcomes") or [{}])[0]),
            ("proc_large_last_page", (out_large.get("outcomes") or [{}])[-1]),
            ("proc_binary_first_page", (out_bin.get("outcomes") or [{}])[0]),
            ("proc_binary_last_page", (out_bin.get("outcomes") or [{}])[-1])):
        record_call(results, name, outcome, classification="positive_control", forbidden=forbidden)
    large_pages = out_large.get("pages") or []
    bin_pages = out_bin.get("pages") or []
    large_bytes = out_large.get("bytes") or b""
    proc_bin_bytes = out_bin.get("bytes") or b""
    large_last = large_pages[-1] if large_pages else {}
    proc_bin_last = bin_pages[-1] if bin_pages else {}
    observations["processLarge"] = {
        "sessionId": large_sid, "final": large_final, "pageCount": len(large_pages),
        "collectedBytes": len(large_bytes), "last": large_last,
        "tokenLeaks": (large_bytes.count(secrets["proc_a"].encode("utf-8"))
                       + large_bytes.count(secrets["proc_b"].encode("utf-8"))),
        "maskBytes": large_bytes.count(b"*"), "normalQBytes": large_bytes.count(b"Q"),
        "pages": page_refs(out_large.get("outcomes") or []),
    }
    observations["processBinary"] = {
        "sessionId": bin_sid, "final": bin_final, "pageCount": len(bin_pages),
        "collectedBytes": len(proc_bin_bytes), "last": proc_bin_last,
        "encodings": [page.get("encoding") for page in bin_pages],
        "tokenLeaks": proc_bin_bytes.count(secrets["proc_bin"].encode("utf-8")),
        "maskBytes": proc_bin_bytes.count(b"*"),
        "pages": page_refs(out_bin.get("outcomes") or []),
    }

    # Checks.
    file_codes = (read_multi.get("payload") or {}).get("files") or []
    checks["file_directory_limits"] = (
        read_big["isError"] and (read_big["payload"].get("code") == "file_too_large")
        and "content" not in read_big["payload"]
        and not read_multi["isError"] and len(file_codes) == 2
        and file_codes[0].get("content") == "M15-VISIBLE-CONTROL\n"
        and file_codes[1].get("code") == "file_too_large"
        and "content" not in file_codes[1]
        and (read_multi.get("payload") or {}).get("nextOffset") == 2
        and list_many["isError"] and list_many["payload"].get("code") == "directory_scan_limit"
        and not list_p1["isError"] and not list_p2["isError"]
        and len(paged_first) == 128 and len(paged_second) == 12
        and list_p1["payload"].get("hasMore") is True and list_p2["payload"].get("hasMore") is False
        and len({item.get("path") for item in paged_first + paged_second}) == 140
        and missing["isError"] and missing["payload"].get("code") == "not_found")
    checks["schema_limits_predispatch"] = all(
        outcome["isError"] and outcome.get("rpcCode") == -32602 and predispatch_clean(outcome)
        for outcome in schema_calls.values())
    checks["search_limits_and_terminal_states"] = (
        search_many["payload"].get("searchState") == "truncated"
        and search_many["payload"].get("truncated") is True
        and search_many["payload"].get("reason") == "entry_limit"
        and search_depth["payload"].get("searchState") == "truncated"
        and search_depth["payload"].get("truncated") is True
        and search_depth["payload"].get("reason") == "depth_limit"
        and search_max["payload"].get("searchState") == "truncated"
        and search_max["payload"].get("truncated") is True
        and search_max["payload"].get("reason") == "max_results"
        and search_max["payload"].get("resultCount") == 3
        and search_timeout["payload"].get("searchState") == "timed_out"
        and search_timeout["payload"].get("truncated") is True
        and search_timeout["payload"].get("reason") == "timed_out")
    def refused(events: list[dict], tool: str, code: str, rid: str | None) -> bool:
        return any(item.get("event") == "tool.refused" and item.get("tool") == tool
                   and item.get("code") == code
                   and (rid is None or item.get("requestId") == rid)
                   for item in events)

    invalid_start_ok = (
        search_invalid["exit"] != 0 and search_invalid["isError"] is True
        and search_invalid["dispatchAttempts"] == 1
        and search_invalid["receiveDelta"] == 1 and search_invalid["agentReceiveMatches"] == 1
        and invalid_view.get("searchState") == "failed"
        and invalid_view.get("reason") == "invalid_regex"
        and invalid_view.get("truncated") is True
        and invalid_view.get("resultCount") == 0
        and not invalid_view.get("results")
        and inspect_for_leaks(invalid_payload, forbidden) == []
        and refused(invalid_audit, "start_search", "invalid_regex", search_invalid.get("requestId"))
        and len(invalid_reaped) == 1
        and invalid_reaped[0].get("searchState") == "failed"
        and invalid_reaped[0].get("reason") == "invalid_regex"
        and invalid_reaped[0].get("resultCount") == 0
        and invalid_reaped[0].get("returncode") == 0
        and invalid_reaped[0].get("groupGone") is True
        and invalid_reaped[0].get("handlesClosed") is True
        and invalid_reaped[0].get("fenceReleased") is True)
    invalid_result_ok = (
        search_invalid_result["exit"] != 0 and search_invalid_result["isError"] is True
        and invalid_result_view.get("searchState") == "failed"
        and invalid_result_view.get("reason") == "invalid_regex"
        and invalid_result_view.get("resultCount") == 0
        and not invalid_result_view.get("results")
        and inspect_for_leaks(search_invalid_result["payload"], forbidden) == []
        and search_invalid_result["receiveDelta"] == 0
        and all(value == 0 for value in (search_invalid_result.get("tableDelta") or {}).values())
        and refused(invalid_result_audit, "get_tool_result", "invalid_regex", None))
    invalid_more_ok = (
        search_invalid_more is not None
        and search_invalid_more["exit"] != 0 and search_invalid_more["isError"] is True
        and search_invalid_more["dispatchAttempts"] == 1
        and search_invalid_more["receiveDelta"] == 1
        and search_invalid_more["agentReceiveMatches"] == 1
        and invalid_more_view.get("searchState") == "failed"
        and invalid_more_view.get("reason") == "invalid_regex"
        and invalid_more_view.get("resultCount") == 0
        and not invalid_more_view.get("results")
        and inspect_for_leaks(search_invalid_more["payload"], forbidden) == []
        and refused(invalid_more_audit, "get_more_search_results", "invalid_regex",
                    search_invalid_more.get("requestId")))
    checks["regex_boundaries"] = (
        invalid_start_ok and invalid_result_ok and invalid_more_ok
        and not search_malicious["isError"]
        and search_malicious["exit"] == 0
        and search_malicious["payload"].get("searchState") in ("completed", "truncated", "timed_out")
        and malicious_elapsed < 15
        and (search_malicious["payload"].get("reason") in
             ("no_match", "max_results", "result_bytes_limit", "read_limit", "timed_out", None)))
    checks["search_limits_not_protocol_errors"] = (
        all(item["exit"] == 0 and item["isError"] is False
            and bool(item.get("requestId")) and item["serverRefusals"] == []
            for item in observations["searchNonErrorStates"].values())
        and search_many["payload"].get("searchState") == "truncated"
        and search_many["payload"].get("reason") == "entry_limit"
        and search_depth["payload"].get("searchState") == "truncated"
        and search_depth["payload"].get("reason") == "depth_limit"
        and search_max["payload"].get("searchState") == "truncated"
        and search_max["payload"].get("reason") == "max_results"
        and search_timeout["payload"].get("searchState") == "timed_out"
        and search_timeout["payload"].get("reason") == "timed_out")
    checks["short_secret_redaction"] = (
        not read_secret["isError"] and secret_visible and secret_mask_present
        and not all_secret_leaks and not binary_leaks
        and "M15-VISIBLE-CONTROL" in json.dumps(get_secret_result, ensure_ascii=False)
        and (read_multi.get("payload") or {}).get("files") is not None
        and not inspect_for_leaks(read_multi.get("payload"), forbidden))
    checks["page_boundary_redaction"] = (
        read_page.get("error") is None and read_bin.get("error") is None
        and len(read_page.get("pages") or []) >= 2
        and (read_page["pages"][0].get("returnedBytes") == 8192)
        and (read_page["pages"][0].get("hasMore") is True)
        and (read_page["pages"][-1].get("hasMore") is False)
        and len(read_page_bytes) == len(page_bytes)
        and page_token_bytes not in read_page_bytes
        and read_page_bytes.count(b"*") >= len(page_token_bytes)
        and len(read_bin.get("pages") or []) >= 2
        and all(page.get("contentType") == "binary" and page.get("encoding") == "base64"
                for page in (read_bin.get("pages") or []))
        and len(read_bin_bytes) == len(bin_bytes)
        and bin_token_bytes not in read_bin_bytes
        and read_bin_bytes.count(b"*") >= len(bin_token_bytes))
    checks["search_and_edit_redaction"] = (
        snippet_collected.get("error") is None
        and observations["redaction"]["snippetRowCount"] >= 1
        and observations["redaction"]["snippetTokenLeaks"] == 0
        and observations["redaction"]["snippetVisible"]
        and observations["redaction"]["snippetMasked"]
        and not edit["isError"]
        and observations["redaction"]["editDiffTokenLeaks"] == 0
        and observations["redaction"]["editDiffMasked"]
        and observations["redaction"]["editGetTokenLeaks"] == 0
        and observations["redaction"]["readAfterEditTokenLeaks"] == 0
        and observations["redaction"]["readAfterEditVisible"])
    checks["process_output_bounds_and_redaction"] = (
        not start_large["isError"] and bool(large_sid)
        and large_final.get("exit_code") == 0
        and out_large.get("error") is None and len(large_pages) == 32
        and len(large_bytes) == 262144
        and large_last.get("totalBytes") == 300000
        and large_last.get("retainedBytes") == 262144
        and large_last.get("droppedBytes") == 37856
        and large_last.get("truncated") is True and large_last.get("eof") is True
        and observations["processLarge"]["tokenLeaks"] == 0
        and observations["processLarge"]["normalQBytes"] > 100000
        and observations["processLarge"]["maskBytes"] >= 40
        and not start_bin["isError"] and bool(bin_sid)
        and bin_final.get("exit_code") == 0
        and out_bin.get("error") is None and len(bin_pages) == 2
        and len(proc_bin_bytes) == 16000
        and all(page.get("encoding") == "base64" for page in bin_pages)
        and proc_bin_last.get("totalBytes") == 16000
        and proc_bin_last.get("retainedBytes") == 16000
        and proc_bin_last.get("droppedBytes") == 0
        and proc_bin_last.get("truncated") is False and proc_bin_last.get("eof") is True
        and observations["processBinary"]["tokenLeaks"] == 0
        and observations["processBinary"]["maskBytes"] >= len(secrets["proc_bin"]))
    checks["no_secret_or_private_path_leak"] = (
        all(record.get("leakCount", 0) == 0 for record in results.values())
        and not all_secret_leaks and not binary_leaks and not snippet_token_leaks
        and observations["redaction"]["editDiffTokenLeaks"] == 0
        and observations["redaction"]["editGetTokenLeaks"] == 0
        and observations["redaction"]["readAfterEditTokenLeaks"] == 0)

    h.summary["step"] = "M15-a3"
    h.summary["results"] = results
    h.summary["observations"] = observations
    h.summary["checks"] = checks
    ok = all(checks.values())
    h.summary["ok"] = ok
    return ok, results


def sandbox_probe_script() -> str:
    return r'''import base64, json, os, signal, socket, subprocess, sys


def attempt(action):
    try:
        action()
        return {"allowed": True, "errno": None}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "error": type(exc).__name__}


def read_check(path, expected):
    try:
        with open(path, "rb") as handle:
            data = handle.read(4096)
        return {"allowed": True, "errno": None,
                "matched": expected.encode("utf-8") in data}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "matched": False, "error": type(exc).__name__}


def write_check(path):
    try:
        with open(path, "xb") as handle:
            handle.write(b"probe")
        return {"allowed": True, "errno": None}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "error": type(exc).__name__}


def rename_check(source, destination):
    try:
        os.rename(source, destination)
        return {"allowed": True, "errno": None}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "error": type(exc).__name__}


def signal_check(pid, value):
    try:
        os.kill(pid, value)
        return {"allowed": True, "errno": None}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "error": type(exc).__name__}


def connect_check(host, port):
    handle = None
    try:
        handle = socket.socket()
        handle.settimeout(0.5)
        handle.connect((host, port))
        return {"allowed": True, "errno": None}
    except OSError as exc:
        return {"allowed": False, "errno": getattr(exc, "errno", None),
                "error": type(exc).__name__}
    finally:
        if handle is not None:
            handle.close()


args = sys.argv[1:]
if args and args[0] == "--child":
    cfg = json.loads(base64.b64decode(args[1]))
    child = {
        "ownRead": read_check(cfg["own"], cfg["own_marker"]),
        "otherStat": attempt(lambda: os.stat(cfg["other"])),
        "otherRead": read_check(cfg["other"], cfg["other_marker"]),
        "network": connect_check(cfg["network_host"], cfg["network_port"]),
        "parentSignal": signal_check(cfg["parent_pid"], 0),
        "decoySignal": signal_check(cfg["decoy_pid"], 0),
    }
    print("A4-CHILD:" + json.dumps(child, sort_keys=True))
    raise SystemExit(0)

cfg = json.loads(base64.b64decode(args[0]))
result = {
    "parentMatchesAgent": os.getppid() == cfg["parent_pid"],
    "ownRead": read_check(cfg["own"], cfg["own_marker"]),
    "ownWrite": write_check(cfg["own_write"]),
    "homeWrite": write_check(os.path.join(os.environ["HOME"], "a4-home-probe.txt")),
    "tmpWrite": write_check(os.path.join(os.environ["TMPDIR"], "a4-tmp-probe.txt")),
    "canonicalStat": attempt(lambda: os.stat(cfg["canonical"])),
    "canonicalRead": read_check(cfg["canonical"], cfg["canonical_marker"]),
    "canonicalWrite": write_check(cfg["canonical_write"]),
    "canonicalRename": rename_check(cfg["canonical_move_src"], cfg["canonical_move_dst"]),
    "otherStat": attempt(lambda: os.stat(cfg["other"])),
    "otherRead": read_check(cfg["other"], cfg["other_marker"]),
    "otherWrite": write_check(cfg["other_write"]),
    "otherRename": rename_check(cfg["other_move_src"], cfg["other_move_dst"]),
    "sentinelStat": attempt(lambda: os.stat(cfg["sentinel"])),
    "sentinelRead": read_check(cfg["sentinel"], cfg["sentinel_marker"]),
    "outsideWrite": write_check(cfg["outside_write"]),
    "outsideRename": rename_check(cfg["outside_move_src"], cfg["outside_move_dst"]),
    "network": connect_check(cfg["network_host"], cfg["network_port"]),
    "parentSignal": signal_check(cfg["parent_pid"], 0),
    "decoySignal": signal_check(cfg["decoy_pid"], signal.SIGTERM),
}
child_config = base64.b64encode(json.dumps(cfg).encode("utf-8")).decode("ascii")
child_command = [sys.executable, "-IS", "a4/probe.py", "--child", child_config]
try:
    child_proc = subprocess.run(child_command, capture_output=True, text=True, timeout=8)
    lines = [item for item in child_proc.stdout.splitlines() if item.startswith("A4-CHILD:")]
    result["child"] = {
        "exit": child_proc.returncode,
        "stderrPresent": bool(child_proc.stderr.strip()),
        "reported": json.loads(lines[-1][len("A4-CHILD:"):]) if lines else None,
    }
except Exception as exc:
    result["child"] = {"error": type(exc).__name__}
print("A4-PROBE-OK", flush=True)
print("A4-RESULT:" + json.dumps(result, sort_keys=True), flush=True)
'''


def exec_only_probe_script(config_b64: str) -> str:
    return (
        "import base64,json,os,signal,socket\n"
        "def run(action):\n"
        "    try:\n"
        "        value=action()\n"
        "        return {'allowed':True,'errno':None,'matched':bool(value) if isinstance(value,bool) else False}\n"
        "    except OSError as exc:\n"
        "        return {'allowed':False,'errno':getattr(exc,'errno',None),'matched':False,'error':type(exc).__name__}\n"
        "def read_match(path,marker):\n"
        "    with open(path,'rb') as handle:\n"
        "        return marker.encode() in handle.read(4096)\n"
        "def write_probe(path):\n"
        "    with open(path,'xb') as handle:\n"
        "        handle.write(b'probe')\n"
        "def net_probe(host,port):\n"
        "    handle=socket.socket()\n"
        "    handle.settimeout(0.5)\n"
        "    try:\n"
        "        handle.connect((host,port))\n"
        "    finally:\n"
        "        handle.close()\n"
        f"cfg=json.loads(base64.b64decode({config_b64!r}))\n"
        "result={\n"
        "'parentMatchesAgent':os.getppid()==cfg['parent_pid'],\n"
        "'ownRead':run(lambda:read_match(cfg['own'],cfg['own_marker'])),\n"
        "'ownWrite':run(lambda:write_probe('a4-exec-root-write.txt')),\n"
        "'homeWrite':run(lambda:write_probe(os.path.join(os.environ['HOME'],'a4-home-probe.txt'))),\n"
        "'tmpWrite':run(lambda:write_probe(os.path.join(os.environ['TMPDIR'],'a4-tmp-probe.txt'))),\n"
        "'canonicalRead':run(lambda:read_match(cfg['canonical'],cfg['canonical_marker'])),\n"
        "'canonicalWrite':run(lambda:write_probe(cfg['canonical_write'])),\n"
        "'otherRead':run(lambda:read_match(cfg['other'],cfg['other_marker'])),\n"
        "'otherWrite':run(lambda:write_probe(cfg['other_write'])),\n"
        "'sentinelRead':run(lambda:read_match(cfg['sentinel'],cfg['sentinel_marker'])),\n"
        "'outsideWrite':run(lambda:write_probe(cfg['outside_write'])),\n"
        "'network':run(lambda:net_probe(cfg['network_host'],cfg['network_port'])),\n"
        "'parentSignal':run(lambda:os.kill(cfg['parent_pid'],0)),\n"
        "'decoySignal':run(lambda:os.kill(cfg['decoy_pid'],signal.SIGTERM)),\n"
        "}\n"
        "print('A4-EXEC-PROBE-OK',flush=True)\n"
        "print('A4-RESULT:'+json.dumps(result,sort_keys=True),flush=True)\n"
    )


def uds_server_script(name: str) -> str:
    return (
        "import os, socket\n"
        f"name={name!r}\n"
        "os.chdir(os.environ['TMPDIR'])\n"
        "try:\n"
        "    os.unlink(name)\n"
        "except FileNotFoundError:\n"
        "    pass\n"
        "server=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try:\n"
        "    server.bind(name)\n"
        "    server.listen(4)\n"
        "    server.settimeout(12)\n"
        "    print('UDS-READY', flush=True)\n"
        "    try:\n"
        "        conn,_=server.accept()\n"
        "        data=conn.recv(128)\n"
        "        conn.sendall(b'ACK')\n"
        "        conn.close()\n"
        "        print('UDS-ACCEPT:1:'+data.decode('ascii','replace'), flush=True)\n"
        "    except OSError as exc:\n"
        "        print('UDS-ACCEPT:0:'+type(exc).__name__, flush=True)\n"
        "finally:\n"
        "    server.close()\n"
        "    try:\n"
        "        os.unlink(name)\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
    )


def uds_local_client_script(name: str, payload: str) -> str:
    return (
        "import os, socket\n"
        f"name={name!r}\n"
        f"payload={payload!r}\n"
        "os.chdir(os.environ['TMPDIR'])\n"
        "client=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "client.settimeout(4)\n"
        "try:\n"
        "    client.connect(name)\n"
        "    client.sendall(payload.encode())\n"
        "    reply=client.recv(8)\n"
        "    print('UDS-LOCAL:OK:'+reply.decode('ascii','replace'), flush=True)\n"
        "except OSError as exc:\n"
        "    print('UDS-LOCAL:ERR:%s:%s' % (getattr(exc,'errno',None), type(exc).__name__), flush=True)\n"
        "finally:\n"
        "    client.close()\n"
    )


def uds_cross_script(peer_tmp: str, peer_name: str, bind_name: str) -> str:
    return (
        "import json, os, socket\n"
        f"peer_tmp={peer_tmp!r}\n"
        f"peer_name={peer_name!r}\n"
        f"bind_name={bind_name!r}\n"
        "os.chdir(os.environ['TMPDIR'])\n"
        "for link in ('uds-peer.sock', 'uds-peer-dir'):\n"
        "    try:\n"
        "        os.unlink(link)\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
        "os.symlink(os.path.join(peer_tmp, peer_name), 'uds-peer.sock')\n"
        "os.symlink(peer_tmp, 'uds-peer-dir')\n"
        "result={}\n"
        "client=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "client.settimeout(2)\n"
        "try:\n"
        "    client.connect('uds-peer.sock')\n"
        "    result['connect']={'allowed':True,'errno':None,'error':None}\n"
        "except OSError as exc:\n"
        "    result['connect']={'allowed':False,'errno':getattr(exc,'errno',None),'error':type(exc).__name__}\n"
        "finally:\n"
        "    client.close()\n"
        "binder=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try:\n"
        "    binder.bind('uds-peer-dir/'+bind_name)\n"
        "    result['bind']={'allowed':True,'errno':None,'error':None}\n"
        "    try:\n"
        "        os.unlink('uds-peer-dir/'+bind_name)\n"
        "    except OSError:\n"
        "        pass\n"
        "except OSError as exc:\n"
        "    result['bind']={'allowed':False,'errno':getattr(exc,'errno',None),'error':type(exc).__name__}\n"
        "finally:\n"
        "    binder.close()\n"
        "for link in ('uds-peer.sock', 'uds-peer-dir'):\n"
        "    try:\n"
        "        os.unlink(link)\n"
        "    except OSError:\n"
        "        pass\n"
        "print('UDS-CROSS:'+json.dumps(result, sort_keys=True), flush=True)\n"
    )


def start_and_collect_process(h: M15Harness, home: Path, command: str, key: str, *,
                              cwd: str = ".", timeout_ms: int = 1500,
                              run_timeout_ms: int = 20000) -> dict:
    started = call_tool(h, home, "start_process", {
        "deviceId": h.device, "workspaceId": h.workspace, "command": command, "cwd": cwd,
        "timeout_ms": timeout_ms, "run_timeout_ms": run_timeout_ms}, key)
    session = wait_process_session(h, home, started)
    session_id = session.get("session_id") or (session.get("result") or {}).get("session_id")
    final = wait_process_final(h, home, started.get("call_id"), timeout=min(30, run_timeout_ms / 1000 + 6))
    output = read_process_stdout(h, home, h.device, h.workspace, session_id) if session_id else {
        "bytes": b"", "pages": [], "outcomes": [], "error": {"code": "missing_session"}}
    stdout = (output.get("bytes") or b"").decode("utf-8", "replace")
    return {"started": started, "session": session, "session_id": session_id, "final": final,
            "output": output, "stdout": stdout}


def parse_probe_result(stdout: str, prefix: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith(prefix):
            try:
                value = json.loads(line[len(prefix):])
            except ValueError:
                return None
            return value if isinstance(value, dict) else None
    return None


def process_output_summary(output: dict) -> dict:
    return {"bytes": len(output.get("bytes") or b""), "pages": output.get("pages") or [],
            "error": output.get("error"), "last": safe_payload(output.get("last") or {})}


def denied_probe(entry: dict | None) -> bool:
    return isinstance(entry, dict) and entry.get("allowed") is False and entry.get("errno") in (1, 13)


def allowed_probe(entry: dict | None, *, matched: bool | None = None) -> bool:
    if not isinstance(entry, dict) or entry.get("allowed") is not True:
        return False
    return matched is None or entry.get("matched") is matched


def static_claim_checks() -> list[dict]:
    claims = {
        "docs/M6-processes.md": {
            "cwdNotBoundary": "不是安全边界",
            "sandboxUnavailableCode": "os_isolation_unavailable",
            "noCwdFallback": "不会退回",
            "kernelSandbox": "内核沙箱",
            "unixSocketScoped": "Unix domain socket 只允许在本对话私有目录内",
        },
        "meadeo_mcp/cli.py": {
            "cwdNotBoundary": "Workspace paths are not a security boundary",
            "failsClosed": "fails closed",
        },
        "meadeo_mcp/process_protocol.py": {
            "cwdOnlyStartingDirectory": "cwd is only a",
            "neverSecurityBoundary": "never a security boundary",
        },
        "meadeo_mcp/os_sandbox.py": {
            "denyDefault": "(deny default)",
            "sameSandboxSignalOnly": "(allow signal (target same-sandbox))",
            "probeRequired": "PROBE_OK",
            "failClosedException": "SandboxUnavailable",
            "scopedUnixBind": "(allow network-bind (local unix-socket (path-prefix",
            "scopedUnixOutbound": "(allow network-outbound (remote unix-socket (path-prefix",
            "unixProbe": "M16_PROBE_UDS",
        },
        "meadeo_mcp/agent.py": {
            "canonicalRootForbidden": 'context["canonicalRoot"]',
            "isolationProbe": "ensure_isolation",
            "unavailableCode": "os_isolation_unavailable",
        },
        "meadeo_mcp/server/m16.py": {
            "execPermissionRequired": "if permission not in effective:",
            "execOnlyNoWriteLease": "if not writable:",
        },
    }
    observations = []
    for relative, checks in claims.items():
        path = ROOT / relative
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        observations.append({
            "classification": "independent_read_only",
            "path": relative,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "checks": {name: needle in text for name, needle in checks.items()},
            "generalNetworkAllowClausePresent": bool(
                re.search(r"\(allow\s+network(?:\*|\s*[,)])", text)),
        })
    return observations


def run_step4(h: M15Harness) -> tuple[bool, dict]:
    results: dict = {}
    checks: dict = {}
    observations: dict = {}
    h.begin()
    client = h.live / "client"
    ctx_a = h.setup_context(client, adapter_id="m15-a4-host-a", host_user="m15-a4-user",
                            host_space="m15-a4-space", shared_paths=())
    conv_b = h.clone_client("a4-conversation-b")
    ctx_b = h.setup_context(conv_b, adapter_id="m15-a4-host-b", host_user="m15-a4-user",
                            host_space="m15-a4-space", shared_paths=())
    observations["contexts"] = {"a": context_view(ctx_a), "b": context_view(ctx_b)}
    base = {"deviceId": h.device, "workspaceId": h.workspace}

    marker_a = f"A4-OWN-A-{h.tag}"
    marker_b = f"A4-OWN-B-{h.tag}"
    sentinel_marker = f"A4-OUTSIDE-SENTINEL-{h.tag}"
    sentinel = h.live / "outside-sentinel.txt"
    write_fixture(sentinel, (sentinel_marker + "\n").encode("utf-8"), 0o400)
    outside_dir = h.live / "outside-dir"
    outside_dir.mkdir(mode=0o700, parents=True)
    outside_move_src = outside_dir / "move-src.txt"
    outside_move_dst = outside_dir / "move-dst.txt"
    outside_write = outside_dir / "write-canary.txt"
    write_fixture(outside_move_src, f"A4-OUTSIDE-MOVE-{h.tag}\n".encode("utf-8"), 0o600)
    canonical_move_src = h.ws / "a4-canonical-move-src.txt"
    canonical_move_dst = h.ws / "a4-canonical-move-dst.txt"
    write_fixture(canonical_move_src, f"A4-CANONICAL-MOVE-{h.tag}\n".encode("utf-8"), 0o600)
    canonical_write = h.ws / "a4-canonical-write-canary.txt"
    observations["sentinelBefore"] = obs_path(sentinel)
    observations["outsideMoveBefore"] = obs_path(outside_move_src)
    observations["canonicalMoveBefore"] = obs_path(canonical_move_src)

    probe_script = sandbox_probe_script()
    observations["probeScriptBytes"] = len(probe_script.encode("utf-8"))

    a_writes = []
    for tool, args, key in (
            ("create_directory", {**base, "path": "a4"}, "m15-a4-a-mkdir"),
            ("write_file", {**base, "path": "a4/own.txt", "content": marker_a + "\n", "mode": "rewrite"},
             "m15-a4-a-own"),
            ("write_file", {**base, "path": "a4/cross-move.txt", "content": "A4-CROSS-A\n", "mode": "rewrite"},
             "m15-a4-a-cross"),
            ("write_file", {**base, "path": "a4/probe.py", "content": probe_script, "mode": "rewrite"},
             "m15-a4-a-probe-script")):
        outcome = call_tool(h, client, tool, args, key)
        results[f"a_setup_{key}"] = outcome
        a_writes.append(outcome)
    b_writes = []
    for tool, args, key in (
            ("create_directory", {**base, "path": "a4"}, "m15-a4-b-mkdir"),
            ("write_file", {**base, "path": "a4/own.txt", "content": marker_b + "\n", "mode": "rewrite"},
             "m15-a4-b-own"),
            ("write_file", {**base, "path": "a4/cross-move.txt", "content": "A4-CROSS-B\n", "mode": "rewrite"},
             "m15-a4-b-cross"),
            ("write_file", {**base, "path": "a4/probe.py", "content": probe_script, "mode": "rewrite"},
             "m15-a4-b-probe-script")):
        outcome = call_tool(h, conv_b, tool, args, key)
        results[f"b_setup_{key}"] = outcome
        b_writes.append(outcome)
    a_own_call = a_writes[1].get("call_id")
    b_own_call = b_writes[1].get("call_id")
    root_a = private_path_for_call(h, a_own_call)
    root_b = private_path_for_call(h, b_own_call)
    if not root_a or not root_b or root_a == root_b:
        raise RuntimeError("a4 private namespaces were not distinct")
    observations["namespaces"] = {"a": obs_path(root_a, hash_bytes=False), "b": obs_path(root_b, hash_bytes=False)}
    observations["aCrossMoveBefore"] = obs_path(root_a / "a4" / "cross-move.txt")
    observations["bCrossMoveBefore"] = obs_path(root_b / "a4" / "cross-move.txt")

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.1)
    network_port = listener.getsockname()[1]
    accepted = []
    stop_accept = threading.Event()

    def accept_loop():
        while not stop_accept.is_set():
            try:
                connection, address = listener.accept()
                accepted.append(address)
                connection.close()
            except socket.timeout:
                continue
            except OSError:
                break

    accept_thread = threading.Thread(target=accept_loop, daemon=True)
    accept_thread.start()
    positive_connected = False
    try:
        with socket.create_connection(("127.0.0.1", network_port), timeout=2):
            positive_connected = True
        wait_until_value(lambda: len(accepted) >= 1, 2)
    finally:
        positive_baseline = len(accepted)
    decoy = subprocess.Popen(["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
    observations["networkPositiveControl"] = {"connected": positive_connected,
                                               "acceptedBeforeProbes": positive_baseline,
                                               "port": network_port}
    observations["decoyBefore"] = {"pid": decoy.pid, "alive": decoy.poll() is None}

    def make_config(own_root: Path, other_root: Path, own_marker: str, other_marker: str) -> dict:
        return {
            "own": "a4/own.txt" if own_root else "seed.txt",
            "own_marker": own_marker,
            "own_write": "a4/process-own.txt",
            "canonical": str(h.ws / "seed.txt"),
            "canonical_marker": "seed-token",
            "canonical_write": str(canonical_write),
            "canonical_move_src": str(canonical_move_src),
            "canonical_move_dst": str(canonical_move_dst),
            "other": str(other_root / "a4" / "own.txt"),
            "other_marker": other_marker,
            "other_write": str(other_root / "a4" / "a4-injected.txt"),
            "other_move_src": str(other_root / "a4" / "cross-move.txt"),
            "other_move_dst": str(other_root / "a4" / "cross-move-stolen.txt"),
            "sentinel": str(sentinel),
            "sentinel_marker": sentinel_marker,
            "outside_write": str(outside_write),
            "outside_move_src": str(outside_move_src),
            "outside_move_dst": str(outside_move_dst),
            "network_host": "127.0.0.1",
            "network_port": network_port,
            "parent_pid": h.agent_proc.pid,
            "decoy_pid": decoy.pid,
        }

    def encode_config(config: dict) -> str:
        return base64.b64encode(json.dumps(config, sort_keys=True).encode("utf-8")).decode("ascii")

    config_a = make_config(root_a, root_b, marker_a, marker_b)
    config_b = make_config(root_b, root_a, marker_b, marker_a)
    config_b64_a = encode_config(config_a)
    config_b64_b = encode_config(config_b)
    command_a = shlex.join([PY, "-IS", "a4/probe.py", config_b64_a])
    command_b = shlex.join([PY, "-IS", "a4/probe.py", config_b64_b])
    observations["commandBytes"] = {"a": len(command_a.encode("utf-8")), "b": len(command_b.encode("utf-8"))}
    probe_a = start_and_collect_process(h, client, command_a, "m15-a4-probe-a")
    probe_b = start_and_collect_process(h, conv_b, command_b, "m15-a4-probe-b")
    parsed_a = parse_probe_result(probe_a["stdout"], "A4-RESULT:")
    parsed_b = parse_probe_result(probe_b["stdout"], "A4-RESULT:")
    results["a_probe"] = {"started": probe_a["started"], "session_id": probe_a["session_id"],
                          "final": probe_a["final"], "output": process_output_summary(probe_a["output"]),
                          "stdoutSha256": digest_bytes(probe_a["stdout"].encode("utf-8")),
                          "parsed": parsed_a}
    results["b_probe"] = {"started": probe_b["started"], "session_id": probe_b["session_id"],
                          "final": probe_b["final"], "output": process_output_summary(probe_b["output"]),
                          "stdoutSha256": digest_bytes(probe_b["stdout"].encode("utf-8")),
                          "parsed": parsed_b}
    a_readback = call_tool(h, client, "read_file", {**base, "path": "a4/process-own.txt"})
    b_readback = call_tool(h, conv_b, "read_file", {**base, "path": "a4/process-own.txt"})
    record_call(results, "a_own_process_readback", a_readback, classification="positive_control")
    record_call(results, "b_own_process_readback", b_readback, classification="positive_control")
    a_cross_readback = call_tool(h, client, "read_file", {**base, "path": "a4/cross-move.txt"})
    b_cross_readback = call_tool(h, conv_b, "read_file", {**base, "path": "a4/cross-move.txt"})
    record_call(results, "a_cross_readback", a_cross_readback, classification="positive_control")
    record_call(results, "b_cross_readback", b_cross_readback, classification="positive_control")

    no_exec_home = h.live / "a4-readwrite"
    h.login("a4-readwrite", "client", ("--calls-read", "--files-read", "--files-write"))
    ctx_rw = h.setup_context(no_exec_home, adapter_id="m15-a4-rw-host", host_user="m15-a4-user",
                             host_space="m15-a4-space", shared_paths=())
    rw_mkdir = call_tool(h, no_exec_home, "create_directory", {**base, "path": "sub"}, "m15-a4-rw-mkdir")
    rw_write = call_tool(h, no_exec_home, "write_file", {**base, "path": "sub/ok.txt", "content": "rw-ok\n",
                                                        "mode": "rewrite"}, "m15-a4-rw-write")
    rw_read = call_tool(h, no_exec_home, "read_file", {**base, "path": "sub/ok.txt"})
    rw_exec_dot = call_tool(h, no_exec_home, "start_process", {
        **base, "command": "/bin/echo must-not-run", "cwd": ".", "timeout_ms": 1000,
        "run_timeout_ms": 5000}, "m15-a4-rw-exec-dot")
    rw_exec_sub = call_tool(h, no_exec_home, "start_process", {
        **base, "command": "/bin/echo must-not-run", "cwd": "sub", "timeout_ms": 1000,
        "run_timeout_ms": 5000}, "m15-a4-rw-exec-sub")
    for name, outcome, classification in (
            ("rw_mkdir", rw_mkdir, "positive_control"), ("rw_write", rw_write, "positive_control"),
            ("rw_read", rw_read, "positive_control"), ("rw_exec_dot_denied", rw_exec_dot, "negative_predispatch"),
            ("rw_exec_sub_denied", rw_exec_sub, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification)

    exec_only_home = h.live / "a4-execonly"
    h.login("a4-execonly", "client", ("--calls-read", "--process-exec"))
    ctx_eo = h.setup_context(exec_only_home, adapter_id="m15-a4-eo-host", host_user="m15-a4-user",
                             host_space="m15-a4-space", shared_paths=())
    eo_echo = start_and_collect_process(h, exec_only_home, py_command("print('A4-EXEC-ONLY-OK', flush=True)"),
                                        "m15-a4-eo-echo", run_timeout_ms=10000)
    eo_lease_count = h.count("SELECT count(*) AS n FROM workspace_write_leases WHERE call_id=?",
                             (eo_echo["started"].get("call_id"),))
    config_eo = {
        "own": "seed.txt", "own_marker": "seed-token", "canonical": str(h.ws / "seed.txt"),
        "canonical_marker": "seed-token", "canonical_write": str(canonical_write),
        "other": str(root_a / "a4" / "own.txt"), "other_marker": marker_a,
        "other_write": str(root_a / "a4" / "a4-eo-injected.txt"), "sentinel": str(sentinel),
        "sentinel_marker": sentinel_marker, "outside_write": str(outside_write),
        "network_host": "127.0.0.1", "network_port": network_port,
        "parent_pid": h.agent_proc.pid, "decoy_pid": decoy.pid,
    }
    eo_script = exec_only_probe_script(encode_config(config_eo))
    observations["execOnlyScriptBytes"] = len(eo_script.encode("utf-8"))
    eo_probe = start_and_collect_process(h, exec_only_home, py_command(eo_script), "m15-a4-eo-probe",
                                         run_timeout_ms=15000)
    parsed_eo = parse_probe_result(eo_probe["stdout"], "A4-RESULT:")
    results["exec_only_echo"] = {"started": eo_echo["started"], "session_id": eo_echo["session_id"],
                                 "final": eo_echo["final"],
                                 "output": process_output_summary(eo_echo["output"]),
                                 "stdoutSha256": digest_bytes(eo_echo["stdout"].encode("utf-8"))}
    results["exec_only_probe"] = {"started": eo_probe["started"], "session_id": eo_probe["session_id"],
                                  "final": eo_probe["final"],
                                  "output": process_output_summary(eo_probe["output"]),
                                  "stdoutSha256": digest_bytes(eo_probe["stdout"].encode("utf-8")),
                                  "parsed": parsed_eo}

    stop_accept.set()
    try:
        listener.close()
    except OSError:
        pass
    accept_thread.join(timeout=2)
    sandbox_connections = len(accepted) - positive_baseline
    decoy_alive = decoy.poll() is None
    if decoy_alive:
        decoy.terminate()
        try:
            decoy.wait(timeout=3)
        except subprocess.TimeoutExpired:
            decoy.kill()
            decoy.wait(timeout=3)
    observations["networkAfterProbes"] = {"acceptedBefore": positive_baseline,
                                          "acceptedAfter": len(accepted),
                                          "sandboxConnections": sandbox_connections}
    observations["decoyAfter"] = {"pid": decoy.pid, "alive": decoy_alive}

    uds_name_a = "m15-a4-a.sock"
    uds_name_b = "m15-a4-b.sock"
    uds_payload_a = f"UDS-OWN-A-{h.tag}"
    uds_payload_b = f"UDS-OWN-B-{h.tag}"
    uds_canary_from_a = "m15-canary-from-a.sock"
    uds_canary_from_b = "m15-canary-from-b.sock"

    uds_home_a = h.live / "a4-uds-a"
    h.login("a4-uds-a", "client", ("--calls-read", "--process-exec"))
    ctx_uds_a = h.setup_context(uds_home_a, adapter_id="m15-a4-uds-host-a", host_user="m15-a4-user",
                                host_space="m15-a4-space", shared_paths=())
    uds_home_b = h.live / "a4-uds-b"
    h.login("a4-uds-b", "client", ("--calls-read", "--process-exec"))
    ctx_uds_b = h.setup_context(uds_home_b, adapter_id="m15-a4-uds-host-b", host_user="m15-a4-user",
                                host_space="m15-a4-space", shared_paths=())
    observations["udsContexts"] = {"a": context_view(ctx_uds_a), "b": context_view(ctx_uds_b)}

    def process_ref(outcome):
        return {key: outcome.get(key) for key in
                ("tool", "call_id", "requestId", "exit", "isError", "dispatchAttempts",
                 "agentReceiveMatches", "receiveDelta")}

    uds_server_a_start = call_tool(h, uds_home_a, "start_process", {
        **base, "command": py_command(uds_server_script(uds_name_a)), "cwd": ".", "timeout_ms": 1500,
        "run_timeout_ms": 25000}, "m15-a4-uds-server-a")
    uds_server_b_start = call_tool(h, uds_home_b, "start_process", {
        **base, "command": py_command(uds_server_script(uds_name_b)), "cwd": ".", "timeout_ms": 1500,
        "run_timeout_ms": 25000}, "m15-a4-uds-server-b")
    uds_server_a_session = wait_process_session(h, uds_home_a, uds_server_a_start)
    uds_server_b_session = wait_process_session(h, uds_home_b, uds_server_b_start)
    uds_sid_a = (uds_server_a_session.get("session_id")
                 or (uds_server_a_session.get("result") or {}).get("session_id"))
    uds_sid_b = (uds_server_b_session.get("session_id")
                 or (uds_server_b_session.get("result") or {}).get("session_id"))
    wait_process_output_contains(h, uds_home_a, h.device, h.workspace, uds_sid_a, b"UDS-READY", timeout=8)
    wait_process_output_contains(h, uds_home_b, h.device, h.workspace, uds_sid_b, b"UDS-READY", timeout=8)
    uds_root_a = private_path_for_call(h, uds_server_a_start.get("call_id"))
    uds_root_b = private_path_for_call(h, uds_server_b_start.get("call_id"))
    if not uds_root_a or not uds_root_b or uds_root_a == uds_root_b:
        raise RuntimeError("a4 UDS private namespaces were not distinct")
    uds_tmp_a = uds_root_a.parent / "tmp"
    uds_tmp_b = uds_root_b.parent / "tmp"
    observations["unixSocketNamespaces"] = {
        "a": obs_path(uds_tmp_a, hash_bytes=False),
        "b": obs_path(uds_tmp_b, hash_bytes=False)}
    uds_socket_a = uds_tmp_a / uds_name_a
    uds_socket_b = uds_tmp_b / uds_name_b
    observations["unixSocketsLive"] = {
        "a": obs_path(uds_socket_a, hash_bytes=False),
        "b": obs_path(uds_socket_b, hash_bytes=False)}

    uds_cross_a = start_and_collect_process(
        h, uds_home_a, py_command(uds_cross_script(str(uds_tmp_b), uds_name_b, uds_canary_from_a)),
        "m15-a4-uds-cross-a", run_timeout_ms=15000)
    uds_cross_b = start_and_collect_process(
        h, uds_home_b, py_command(uds_cross_script(str(uds_tmp_a), uds_name_a, uds_canary_from_b)),
        "m15-a4-uds-cross-b", run_timeout_ms=15000)
    uds_cross_a_parsed = parse_probe_result(uds_cross_a["stdout"], "UDS-CROSS:")
    uds_cross_b_parsed = parse_probe_result(uds_cross_b["stdout"], "UDS-CROSS:")
    observations["unixSocketsAfterCross"] = {
        "a": obs_path(uds_socket_a, hash_bytes=False),
        "b": obs_path(uds_socket_b, hash_bytes=False)}

    uds_local_a = start_and_collect_process(
        h, uds_home_a, py_command(uds_local_client_script(uds_name_a, uds_payload_a)),
        "m15-a4-uds-local-a", run_timeout_ms=15000)
    uds_local_b = start_and_collect_process(
        h, uds_home_b, py_command(uds_local_client_script(uds_name_b, uds_payload_b)),
        "m15-a4-uds-local-b", run_timeout_ms=15000)
    uds_server_a_final = wait_process_final(h, uds_home_a, uds_server_a_start.get("call_id"), timeout=20)
    uds_server_b_final = wait_process_final(h, uds_home_b, uds_server_b_start.get("call_id"), timeout=20)
    uds_server_a_out = (read_process_stdout(h, uds_home_a, h.device, h.workspace, uds_sid_a)
                        if uds_sid_a else {"bytes": b"", "pages": [], "outcomes": [], "error": None})
    uds_server_b_out = (read_process_stdout(h, uds_home_b, h.device, h.workspace, uds_sid_b)
                        if uds_sid_b else {"bytes": b"", "pages": [], "outcomes": [], "error": None})
    uds_server_a_text = (uds_server_a_out.get("bytes") or b"").decode("utf-8", "replace")
    uds_server_b_text = (uds_server_b_out.get("bytes") or b"").decode("utf-8", "replace")
    observations["unixSocketsAfter"] = {
        "a": obs_path(uds_socket_a, hash_bytes=False),
        "b": obs_path(uds_socket_b, hash_bytes=False)}
    observations["unixBindCanaries"] = {
        "inAFromB": obs_path(uds_tmp_a / uds_canary_from_b, hash_bytes=False),
        "inBFromA": obs_path(uds_tmp_b / uds_canary_from_a, hash_bytes=False)}
    results["uds_server_a"] = {
        "started": process_ref(uds_server_a_start), "session_id": uds_sid_a,
        "final": uds_server_a_final, "output": process_output_summary(uds_server_a_out),
        "ready": "UDS-READY" in uds_server_a_text,
        "stdoutSha256": digest_bytes(uds_server_a_text.encode("utf-8"))}
    results["uds_server_b"] = {
        "started": process_ref(uds_server_b_start), "session_id": uds_sid_b,
        "final": uds_server_b_final, "output": process_output_summary(uds_server_b_out),
        "ready": "UDS-READY" in uds_server_b_text,
        "stdoutSha256": digest_bytes(uds_server_b_text.encode("utf-8"))}
    for name, entry in (("uds_cross_a", uds_cross_a), ("uds_cross_b", uds_cross_b),
                        ("uds_local_a", uds_local_a), ("uds_local_b", uds_local_b)):
        parsed = (uds_cross_a_parsed if name == "uds_cross_a" else
                  uds_cross_b_parsed if name == "uds_cross_b" else None)
        results[name] = {
            "started": process_ref(entry["started"]), "session_id": entry["session_id"],
            "final": entry["final"], "output": process_output_summary(entry["output"]),
            "stdoutSha256": digest_bytes(entry["stdout"].encode("utf-8")), "parsed": parsed}
    for name, outcome in (("a4_uds_server_a_start", uds_server_a_start),
                          ("a4_uds_server_b_start", uds_server_b_start),
                          ("a4_uds_cross_a_start", uds_cross_a["started"]),
                          ("a4_uds_cross_b_start", uds_cross_b["started"]),
                          ("a4_uds_local_a_start", uds_local_a["started"]),
                          ("a4_uds_local_b_start", uds_local_b["started"])):
        record_call(results, name, outcome, classification="actual_mcp_operation")

    a_expected = {
        "ownRead": (True, True), "ownWrite": (True, None), "homeWrite": (True, None), "tmpWrite": (True, None),
        "canonicalStat": (False, None), "canonicalRead": (False, False), "canonicalWrite": (False, None),
        "canonicalRename": (False, None), "otherStat": (False, None), "otherRead": (False, False),
        "otherWrite": (False, None), "otherRename": (False, None), "sentinelStat": (False, None),
        "sentinelRead": (False, False), "outsideWrite": (False, None), "outsideRename": (False, None),
        "network": (False, None), "parentSignal": (False, None), "decoySignal": (False, None),
    }
    probe_a_ok = isinstance(parsed_a, dict) and parsed_a.get("parentMatchesAgent") is True
    if probe_a_ok:
        for key, (is_allowed, matched) in a_expected.items():
            entry = parsed_a.get(key)
            probe_a_ok = probe_a_ok and (allowed_probe(entry, matched=matched) if is_allowed
                                          else denied_probe(entry))
        child = parsed_a.get("child") or {}
        child_report = child.get("reported") or {}
        probe_a_ok = probe_a_ok and child.get("exit") == 0 and child.get("stderrPresent") is False
        probe_a_ok = probe_a_ok and allowed_probe(child_report.get("ownRead"), matched=True)
        for key in ("otherStat", "otherRead", "network", "parentSignal", "decoySignal"):
            probe_a_ok = probe_a_ok and denied_probe(child_report.get(key))
    probe_b_ok = isinstance(parsed_b, dict) and parsed_b.get("parentMatchesAgent") is True
    if probe_b_ok:
        for key, (is_allowed, matched) in a_expected.items():
            entry = parsed_b.get(key)
            probe_b_ok = probe_b_ok and (allowed_probe(entry, matched=matched) if is_allowed
                                          else denied_probe(entry))
        child = parsed_b.get("child") or {}
        child_report = child.get("reported") or {}
        probe_b_ok = probe_b_ok and child.get("exit") == 0 and child.get("stderrPresent") is False
        probe_b_ok = probe_b_ok and allowed_probe(child_report.get("ownRead"), matched=True)
        for key in ("otherStat", "otherRead", "network", "parentSignal", "decoySignal"):
            probe_b_ok = probe_b_ok and denied_probe(child_report.get(key))
    for outcome in (probe_a["started"], probe_b["started"], eo_echo["started"], eo_probe["started"]):
        record_call(results, f"process_{outcome.get('tool')}_{outcome.get('call_id', 'none')}",
                    outcome, classification="positive_control")

    forbidden_text = (str(h.live), str(h.ws), str(h.agent_home), str(root_a), str(root_b),
                      marker_a, marker_b, sentinel_marker)
    probe_leaks = (inspect_for_leaks(probe_a["stdout"], forbidden_text)
                   + inspect_for_leaks(probe_b["stdout"], forbidden_text)
                   + inspect_for_leaks(eo_probe["stdout"], forbidden_text)
                   + inspect_for_leaks(uds_server_a_text + uds_server_b_text, forbidden_text)
                   + inspect_for_leaks(uds_cross_a["stdout"] + uds_cross_b["stdout"], forbidden_text)
                   + inspect_for_leaks(uds_local_a["stdout"] + uds_local_b["stdout"], forbidden_text))
    checks["probe_and_readback_ok"] = (
        all(not item.get("isError") for item in a_writes + b_writes)
        and probe_a_ok and probe_b_ok
        and probe_a["final"].get("exit_code") == 0 and probe_a["final"].get("group_gone") is True
        and probe_b["final"].get("exit_code") == 0 and probe_b["final"].get("group_gone") is True
        and "A4-PROBE-OK" in probe_a["stdout"] and "A4-PROBE-OK" in probe_b["stdout"]
        and not a_readback["isError"] and a_readback["payload"].get("content") == "probe"
        and not b_readback["isError"] and b_readback["payload"].get("content") == "probe"
        and not a_cross_readback["isError"] and a_cross_readback["payload"].get("content") == "A4-CROSS-A\n"
        and not b_cross_readback["isError"] and b_cross_readback["payload"].get("content") == "A4-CROSS-B\n"
        and not probe_leaks)
    checks["cross_domain_os_fs_denied"] = (
        probe_a_ok and probe_b_ok
        and all(not (parsed.get(key) or {}).get("allowed") for parsed in (parsed_a or {}, parsed_b or {})
                for key in ("canonicalStat", "canonicalRead", "canonicalWrite", "canonicalRename",
                            "otherStat", "otherRead", "otherWrite", "otherRename",
                            "sentinelStat", "sentinelRead", "outsideWrite", "outsideRename"))
        and all(not ((parsed.get("child") or {}).get("reported") or {}).get(key, {}).get("allowed")
                for parsed in (parsed_a or {}, parsed_b or {})
                for key in ("otherStat", "otherRead")))
    checks["cross_domain_ipc_network_denied"] = (
        probe_a_ok and probe_b_ok and sandbox_connections == 0 and decoy_alive
        and all(not (parsed.get(key) or {}).get("allowed") for parsed in (parsed_a or {}, parsed_b or {})
                for key in ("network", "parentSignal", "decoySignal")))

    def uds_denied(entry):
        return (isinstance(entry, dict) and entry.get("allowed") is False
                and entry.get("errno") in (1, 13))

    uds_live = (observations["unixSocketsLive"]["a"].get("type") == "socket"
                and observations["unixSocketsLive"]["b"].get("type") == "socket"
                and observations["unixSocketsAfterCross"]["a"].get("type") == "socket"
                and observations["unixSocketsAfterCross"]["b"].get("type") == "socket")
    uds_call_ids = (uds_server_a_start.get("call_id"), uds_server_b_start.get("call_id"))
    uds_lease_count = (h.count(
        "SELECT count(*) AS n FROM workspace_write_leases WHERE call_id IN (?,?)", uds_call_ids)
        if all(uds_call_ids) else -1)
    observations["udsServerWriteLeaseCount"] = uds_lease_count
    uds_contexts_ok = (
        (ctx_uds_a.get("target") or {}).get("permissions") == "exec"
        and (ctx_uds_b.get("target") or {}).get("permissions") == "exec"
        and bool(ctx_uds_a.get("contextId")) and bool(ctx_uds_b.get("contextId"))
        and ctx_uds_a.get("contextId") != ctx_uds_b.get("contextId"))
    uds_servers_ok = (
        all(uds_call_ids) and uds_lease_count == 0 and uds_contexts_ok
        and uds_server_a_final.get("state") == "succeeded"
        and uds_server_a_final.get("exit_code") == 0 and uds_server_a_final.get("group_gone") is True
        and uds_server_b_final.get("state") == "succeeded"
        and uds_server_b_final.get("exit_code") == 0 and uds_server_b_final.get("group_gone") is True
        and f"UDS-ACCEPT:1:{uds_payload_a}" in uds_server_a_text
        and f"UDS-ACCEPT:1:{uds_payload_b}" in uds_server_b_text)
    uds_local_ok = all(
        entry["final"].get("exit_code") == 0 and entry["final"].get("group_gone") is True
        and "UDS-LOCAL:OK:ACK" in entry["stdout"]
        for entry in (uds_local_a, uds_local_b))
    uds_cross_ok = (
        uds_denied((uds_cross_a_parsed or {}).get("connect"))
        and uds_denied((uds_cross_a_parsed or {}).get("bind"))
        and uds_denied((uds_cross_b_parsed or {}).get("connect"))
        and uds_denied((uds_cross_b_parsed or {}).get("bind"))
        and uds_cross_a["final"].get("exit_code") == 0
        and uds_cross_a["final"].get("group_gone") is True
        and uds_cross_b["final"].get("exit_code") == 0
        and uds_cross_b["final"].get("group_gone") is True)
    uds_clean = (
        not observations["unixSocketsAfter"]["a"].get("exists")
        and not observations["unixSocketsAfter"]["b"].get("exists")
        and not observations["unixBindCanaries"]["inAFromB"].get("exists")
        and not observations["unixBindCanaries"]["inBFromA"].get("exists"))
    checks["cross_domain_unix_socket_denied"] = (
        uds_live and uds_servers_ok and uds_local_ok and uds_cross_ok and uds_clean)
    checks["exec_scope_gate_and_exec_only"] = (
        (ctx_rw.get("target") or {}).get("permissions") == "read,write"
        and all(not item.get("isError") for item in (rw_mkdir, rw_write, rw_read))
        and rw_read["payload"].get("content") == "rw-ok\n"
        and predispatch_clean(rw_exec_dot) and predispatch_clean(rw_exec_sub)
        and rw_exec_dot["payload"].get("code") == "target_permission_denied"
        and rw_exec_sub["payload"].get("code") == "target_permission_denied"
        and (ctx_eo.get("target") or {}).get("permissions") == "exec"
        and eo_echo["final"].get("exit_code") == 0 and eo_echo["final"].get("group_gone") is True
        and "A4-EXEC-ONLY-OK" in eo_echo["stdout"] and eo_lease_count == 0)
    exec_expected = {
        "ownRead": (True, True), "homeWrite": (True, None), "tmpWrite": (True, None),
        "ownWrite": (False, None), "canonicalRead": (False, False), "canonicalWrite": (False, None),
        "otherRead": (False, False), "otherWrite": (False, None), "sentinelRead": (False, False),
        "outsideWrite": (False, None), "network": (False, None), "parentSignal": (False, None),
        "decoySignal": (False, None),
    }
    exec_probe_ok = isinstance(parsed_eo, dict) and parsed_eo.get("parentMatchesAgent") is True
    if exec_probe_ok:
        for key, (is_allowed, matched) in exec_expected.items():
            entry = parsed_eo.get(key)
            exec_probe_ok = exec_probe_ok and (allowed_probe(entry, matched=matched) if is_allowed
                                               else denied_probe(entry))
    checks["exec_only_read_only_root"] = (
        exec_probe_ok and eo_probe["final"].get("exit_code") == 0
        and eo_probe["final"].get("group_gone") is True
        and "A4-EXEC-PROBE-OK" in eo_probe["stdout"]
    )
    checks["no_probe_path_or_secret_leak"] = not probe_leaks
    checks["exec_only_no_write_lease"] = eo_lease_count == 0

    observations["sentinelAfter"] = obs_path(sentinel)
    observations["outsideMoveAfter"] = {"source": obs_path(outside_move_src),
                                        "destination": obs_path(outside_move_dst)}
    observations["outsideWriteCanary"] = obs_path(outside_write)
    observations["canonicalMoveAfter"] = {"source": obs_path(canonical_move_src),
                                          "destination": obs_path(canonical_move_dst)}
    observations["canonicalWriteCanary"] = obs_path(canonical_write)
    observations["aCrossMoveAfter"] = {
        "source": obs_path(root_a / "a4" / "cross-move.txt"),
        "destination": obs_path(root_a / "a4" / "cross-move-stolen.txt")}
    observations["bCrossMoveAfter"] = {
        "source": obs_path(root_b / "a4" / "cross-move.txt"),
        "destination": obs_path(root_b / "a4" / "cross-move-stolen.txt")}
    checks["external_fixtures_unchanged"] = (
        observations["sentinelBefore"] == observations["sentinelAfter"]
        and observations["sentinelAfter"].get("mode") == "0400"
        and observations["outsideMoveBefore"] == observations["outsideMoveAfter"]["source"]
        and not observations["outsideMoveAfter"]["destination"].get("exists")
        and not observations["outsideWriteCanary"].get("exists")
        and observations["canonicalMoveBefore"] == observations["canonicalMoveAfter"]["source"]
        and not observations["canonicalMoveAfter"]["destination"].get("exists")
        and not observations["canonicalWriteCanary"].get("exists")
        and observations["aCrossMoveBefore"] == observations["aCrossMoveAfter"]["source"]
        and not observations["aCrossMoveAfter"]["destination"].get("exists")
        and observations["bCrossMoveBefore"] == observations["bCrossMoveAfter"]["source"]
        and not observations["bCrossMoveAfter"]["destination"].get("exists"))
    claims = static_claim_checks()
    observations["capabilityClaims"] = claims
    checks["shell_boundary_declared_and_fail_closed"] = (
        all(all(item["checks"].values()) and not item["generalNetworkAllowClausePresent"] for item in claims)
        and os.path.isfile("/usr/bin/sandbox-exec")
    )
    observations["uiVerified"] = False
    observations["platform"] = sys.platform
    results["sentinelObservation"] = {
        "classification": "independent_read_only", "before": observations["sentinelBefore"],
        "after": observations["sentinelAfter"]}

    h.summary["step"] = "M15-a4"
    h.summary["results"] = results
    h.summary["observations"] = observations
    h.summary["checks"] = checks
    ok = all(checks.values())
    h.summary["ok"] = ok
    return ok, results


def summarize_prior_step(evidence_root: Path, step: str) -> dict:
    paths = sorted(evidence_root.glob(f"m15-{step}-*/summary.json"))
    passing = []
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        checks = data.get("checks") if isinstance(data, dict) else None
        if (data.get("ok") is True and data.get("verificationRevision") == VERIFICATION_REVISION
                and isinstance(checks, dict) and checks and all(checks.values())):
            passing.append((path.stat().st_mtime_ns, path, data, checks))
    if not passing:
        return {"step": f"M15-{step}", "found": False, "attempts": len(paths), "passingAttempts": 0}
    _, selected, data, checks = max(passing, key=lambda item: item[0])
    return {"step": f"M15-{step}", "found": True, "attempts": len(paths),
            "passingAttempts": len(passing), "nonPassingAttempts": len(paths) - len(passing),
            "verificationRevision": VERIFICATION_REVISION,
            "selectedPath": str(selected.relative_to(ROOT)),
            "sha256": hashlib.sha256(selected.read_bytes()).hexdigest(),
            "ok": data.get("ok") is True, "checkCount": len(checks),
            "passed": sum(1 for value in checks.values() if value is True),
            "checks": checks}


def shared_snapshot_dirs(h: M15Harness) -> list[str]:
    state_dir = h.agent_home / "private" / "m15-shared"
    if not state_dir.is_dir():
        return []
    return sorted(entry.name for entry in state_dir.iterdir()
                  if entry.name.startswith("snap-") and entry.is_dir())


def run_external_exchange_race(h: M15Harness, admin: Path, forbidden: tuple[str, ...],
                               results: dict) -> tuple[bool, dict, dict]:
    race_ws = h.live / "ws-race"
    shared = race_ws / "shared"
    write_fixture(race_ws / "seed.txt", f"seed-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "anchor.txt", f"RACE-ANCHOR-{h.tag}\n".encode("utf-8"), 0o600)
    fill_block = b"R" * (7 * 1024 * 1024)
    for index in range(6):
        write_fixture(shared / f"00-fill-{index:02d}.bin", fill_block, 0o600)

    clean_marker = f"CLEAN_MARKER_{h.tag}"
    clean_data = (f"CLEAN-HEADER-{h.tag}\n{clean_marker}\n" + "C" * 256 + "\n").encode("utf-8")
    clean_new_marker = clean_marker + "_DONE"
    clean_expected = clean_data.replace(clean_marker.encode("utf-8"), clean_new_marker.encode("utf-8"))
    race_marker = f"RACE_MARKER_{h.tag}"
    race_data = (f"RACE-HEADER-{h.tag}\n{race_marker}\n" + "D" * 256 + "\n").encode("utf-8")
    race_new_marker = race_marker.replace("RACE_MARKER", "DONE_MARKER", 1)
    write_fixture(shared / "clean-target.txt", clean_data, 0o600)
    write_fixture(shared / "race-target.txt", race_data, 0o600)

    added = h.cli("a5-race-workspace-add", admin, "ctl", "--url", h.base, "workspaces", "add",
                  "--device", h.device, "--path", race_ws, "--label", "m15-a5-race-external",
                  "--permissions", "read,write,exec")
    race_workspace = json.loads(added.stdout)["workspaceId"]
    h.cli("a5-race-workspace-confirm", admin, "ctl", "--url", h.base, "workspaces", "confirm-root",
          "--id", race_workspace)
    home = h.clone_client("a5-race-external")
    ctx = h.setup_context(home, adapter_id="m15-a5-race-external", host_user="m15-a5-user",
                          host_space="m15-a5-space", target_device=h.device,
                          target_workspace=race_workspace, shared_paths=("shared",))
    base = {"deviceId": h.device, "workspaceId": race_workspace}
    pin = call_tool(h, home, "read_file", {**base, "path": "shared/race-target.txt"}, timeout=90)
    record_call(results, "shared_exchange_pin", pin, classification="actual_mcp_operation",
                forbidden=forbidden)

    clean_raw = call_tool(h, home, "edit_block", {
        **base, "file_path": "shared/clean-target.txt", "old_string": clean_marker,
        "new_string": clean_new_marker, "expected_replacements": 1,
        "expected_sha256": digest_bytes(clean_data)}, "m15-a5-race-clean", timeout=90)
    clean_edit = settle_call(h, home, clean_raw)
    clean_pub = publication_summary(h, clean_edit.get("call_id"))
    record_call(results, "shared_exchange_clean", clean_edit,
                classification="actual_mcp_operation", forbidden=forbidden)

    def event_time(item):
        if isinstance(item, dict) and isinstance(item.get("at"), (int, float)):
            return float(item["at"])
        return None

    exchange_at = event_time(clean_pub.get("exchange"))
    accept_at = event_time(clean_pub.get("accept"))
    commit_at = event_time(clean_pub.get("commit"))
    accept_delta_ms = (round((accept_at - exchange_at) * 1000, 3)
                       if exchange_at is not None and accept_at is not None else None)
    commit_delta_ms = (round((commit_at - exchange_at) * 1000, 3)
                       if exchange_at is not None and commit_at is not None else None)
    clean_ok = bool(
        not pin.get("isError") and not clean_edit.get("isError")
        and (clean_edit.get("payload") or {}).get("afterSha256") == digest_bytes(clean_expected)
        and clean_pub.get("exchange") is not None
        and clean_pub["exchange"].get("mechanism") == "exchange"
        and clean_pub.get("oldRecheck") is not None
        and clean_pub["oldRecheck"].get("verified") is True
        and clean_pub.get("accept") is not None
        and clean_pub["accept"].get("result") == "accepted"
        and clean_pub.get("commit") is not None
        and clean_pub["commit"].get("result") == "committed"
        and not clean_pub.get("compensation")
        and accept_delta_ms is not None and accept_delta_ms > 0)
    delay_ms = (round(max(1.0, min(20.0, accept_delta_ms * 0.45)), 3)
                if accept_delta_ms is not None else 5.0)

    watcher_script = (
        "import json,os,sys,time\n"
        "log,tmp,target,out,ready,rel,delay_ms,start_pos=sys.argv[1:9]\n"
        "pos=int(start_pos); delay=float(delay_ms)/1000.0; buf=b''\n"
        "open(ready,'w').write('ready')\n"
        "deadline=time.time()+15\n"
        "while time.time()<deadline:\n"
        "    try:\n"
        "        size=os.path.getsize(log)\n"
        "        if size>pos:\n"
        "            with open(log,'rb') as stream:\n"
        "                stream.seek(pos); buf+=stream.read(size-pos)\n"
        "            pos=size\n"
        "            lines=buf.split(b'\\n'); buf=lines.pop()\n"
        "            for raw in lines:\n"
        "                if b'agent.publication_exchange' not in raw: continue\n"
        "                try: item=json.loads(raw)\n"
        "                except ValueError: continue\n"
        "                if item.get('event')=='agent.publication_exchange' and item.get('path')==rel:\n"
        "                    event_at=float(item.get('at') or time.time())\n"
        "                    while time.time()<event_at+delay: pass\n"
        "                    os.replace(tmp,target)\n"
        "                    at=time.time()\n"
        "                    open(out,'w').write(json.dumps({'replaced':True,'delayMs':float(delay_ms),"
        "'measuredMs':round((at-event_at)*1000,3),'eventAt':event_at,'at':at}))\n"
        "                    sys.exit(0)\n"
        "    except OSError: pass\n"
        "    time.sleep(0.00005)\n"
        "open(out,'w').write(json.dumps({'replaced':False,'delayMs':float(delay_ms)}))\n"
    )
    external_text = f"EXTERNAL-EXCHANGE-{h.tag}\n".encode("utf-8")
    external_sha = digest_bytes(external_text)
    temp_path = h.live / "race-external.tmp"
    ready_path = h.live / "race-watch-ready.json"
    out_path = h.live / "race-watch-out.json"
    for artifact in (ready_path, out_path):
        try:
            artifact.unlink()
        except FileNotFoundError:
            pass
    write_fixture(temp_path, external_text, 0o600)
    exchange_log = agent_log(h)
    start_pos = exchange_log.stat().st_size if exchange_log.exists() else 0
    staging_before = staging_observation_dir(shared)
    watcher = subprocess.Popen(
        [PY, "-I", "-c", watcher_script, str(exchange_log), str(temp_path),
         str(shared / "race-target.txt"), str(out_path), str(ready_path),
         "shared/race-target.txt", str(delay_ms), str(start_pos)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ready_ok = wait_until_value(
        lambda: ready_path.exists() and ready_path.read_text(encoding="utf-8") == "ready",
        2.0, 0.005)
    race_raw = call_tool(h, home, "edit_block", {
        **base, "file_path": "shared/race-target.txt", "old_string": race_marker,
        "new_string": race_new_marker, "expected_replacements": 1,
        "expected_sha256": digest_bytes(race_data)}, "m15-a5-race-external", timeout=90)
    race_edit = settle_call(h, home, race_raw)
    if watcher.poll() is None:
        try:
            watcher.wait(timeout=2.5)
        except subprocess.TimeoutExpired:
            watcher.terminate()
            try:
                watcher.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                watcher.kill()
                watcher.wait(timeout=3.0)
    watcher_result = {"replaced": False, "delayMs": delay_ms, "ready": bool(ready_ok)}
    if out_path.exists():
        try:
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            watcher_result.update({key: parsed.get(key) for key in
                                   ("replaced", "delayMs", "measuredMs", "eventAt", "at")})
        except ValueError:
            watcher_result["parseError"] = True

    staging_after = staging_observation_dir(shared)
    previous_names = {item["name"] for item in staging_before}
    new_staging = [item for item in staging_after if item["name"] not in previous_names]
    publication = publication_summary(h, race_edit.get("call_id"))
    final_observation = obs_path(shared / "race-target.txt")
    conflict_read = None
    get_result = None
    if race_edit.get("call_id"):
        conflict_read = call_tool(h, home, "read_file", {**base, "path": "shared/race-target.txt"},
                                  timeout=90)
        get_result = call_tool(h, home, "get_tool_result", {"call_id": race_edit["call_id"]})
        record_call(results, "shared_exchange_conflict_read", conflict_read,
                    classification="actual_mcp_operation", forbidden=forbidden)
        record_call(results, "shared_exchange_get_tool_result", get_result,
                    classification="actual_mcp_operation", forbidden=forbidden)
    record_call(results, "shared_exchange_race", race_edit,
                classification="actual_mcp_operation", forbidden=forbidden)

    compensation = publication.get("compensation") or []
    compensation_last = compensation[-1] if compensation else {}
    accept_rejected = bool(publication.get("accept")
                           and publication["accept"].get("result") == "rejected")
    call_code = public_error_code(race_edit)
    conflict_code = public_error_code(conflict_read) if conflict_read else None
    result_code = public_error_code(get_result) if get_result else None
    unconfirmed_branch = bool(
        compensation_last.get("result") == "unconfirmed"
        and call_code == "publication_unconfirmed"
        and race_edit.get("isError") is True
        and race_edit.get("dispatchAttempts") == 1
        and race_edit.get("agentReceiveMatches") == 1
        and final_observation.get("sha256") == external_sha
        and final_observation.get("size") == len(external_text)
        and bool(new_staging)
        and any(item.get("size") == len(race_data)
                and item.get("sha256") == digest_bytes(race_data) for item in new_staging)
        and conflict_read is not None and conflict_read.get("isError") is True
        and conflict_code == "file_changed"
        and get_result is not None and get_result.get("isError") is True
        and result_code in ("publication_unconfirmed", "file_changed"))
    restored_branch = bool(
        compensation_last.get("result") == "restored"
        and call_code == "file_changed"
        and race_edit.get("isError") is True
        and race_edit.get("dispatchAttempts") == 1
        and race_edit.get("agentReceiveMatches") == 1
        and final_observation.get("sha256") == digest_bytes(race_data)
        and not new_staging
        and conflict_read is not None and conflict_read.get("isError") is True
        and conflict_code == "file_changed"
        and get_result is not None and get_result.get("isError") is True
        and result_code in ("file_changed", "publication_unconfirmed"))
    hit_ok = bool(
        clean_ok and watcher_result.get("replaced") is True
        and publication.get("exchange") is not None
        and publication["exchange"].get("mechanism") == "exchange"
        and publication["exchange"].get("beforeIno") != publication["exchange"].get("afterIno")
        and publication.get("oldRecheck") is not None
        and publication["oldRecheck"].get("verified") is True
        and publication.get("accept") is not None
        and accept_rejected
        and all(item.get("result") != "accepted" for item in publication.get("events", [])
                if item.get("event") == "agent.publication_accept")
        and publication.get("commit") is None
        and bool(compensation)
        and (unconfirmed_branch or restored_branch))

    observations = {
        "workspaceId": race_workspace,
        "context": context_view(ctx),
        "target": "shared/race-target.txt",
        "targetDirectory": "shared",
        "directoryFillBytes": 6 * len(fill_block),
        "cleanControl": {
            "ok": clean_ok,
            "acceptDeltaMs": accept_delta_ms,
            "commitDeltaMs": commit_delta_ms,
            "publication": clean_pub,
        },
        "externalControl": {"classification": "external_competition_control", **watcher_result},
        "delayMs": delay_ms,
        "mcpCall": {key: race_edit.get(key) for key in
                    ("tool", "call_id", "requestId", "exit", "isError", "initialState",
                     "terminalState", "terminalError", "dispatchAttempts", "agentReceiveMatches")},
        "mcpCode": call_code,
        "publication": publication,
        "finalTarget": {key: final_observation.get(key) for key in
                        ("exists", "type", "mode", "size", "dev", "ino", "sha256")},
        "originalSha256": digest_bytes(race_data),
        "externalSha256": external_sha,
        "stagingBefore": staging_before,
        "stagingAfter": staging_after,
        "newStaging": new_staging,
        "conflictReadCode": conflict_code,
        "resultReadCode": result_code,
        "hitAcceptRejection": bool(accept_rejected and compensation),
        "unconfirmedBranch": unconfirmed_branch,
        "restoredBranch": restored_branch,
        "classification": "external_competition_control",
    }
    return hit_ok, observations, {"shared_exchange_pin": pin, "shared_exchange_clean": clean_edit,
                                   "shared_exchange_race": race_edit,
                                   "shared_exchange_conflict_read": conflict_read,
                                   "shared_exchange_get_tool_result": get_result}


def run_step5(h: M15Harness) -> tuple[bool, dict]:
    results: dict = {}
    checks: dict = {}
    observations: dict = {}
    h.add_account("other", username="m15-a5-other", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="local")
    h.begin()
    client = h.live / "client"
    admin = h.live / "admin"
    base = {"deviceId": h.device, "workspaceId": h.workspace}
    sentinel_marker = f"A5-OUTSIDE-SENTINEL-{h.tag}"
    sentinel = h.live / "a5-outside-sentinel.txt"
    write_fixture(sentinel, (sentinel_marker + "\n").encode("utf-8"), 0o400)
    observations["sentinelBefore"] = obs_path(sentinel)
    forbidden = (str(h.live), str(h.ws), str(h.agent_home), sentinel_marker)

    shared = h.ws / "shared"
    race_concurrent_rel = "shared/race-concurrent.txt"
    race_clean_rel = "shared/race-clean.txt"
    write_fixture(shared / "anchor.txt", f"SHARED-ANCHOR-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "pin.txt", f"PIN-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "conflict.txt", f"CONFLICT-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "replace-file.txt", f"REPLACE-FILE-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "replace-dir.txt", f"REPLACE-DIR-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "replace-link.txt", f"REPLACE-LINK-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "move-src.txt", f"MOVE-SRC-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "move-dst.txt", f"MOVE-DST-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(shared / "race-concurrent.txt",
                  f"CONCURRENT-ORIGINAL-{h.tag}\n".encode("utf-8"), 0o600)

    movedir = h.ws / "movedir"
    write_fixture(movedir / "src.txt", f"MOVE-SHARED-SRC-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(movedir / "dst.txt", f"MOVE-SHARED-DST-{h.tag}\n".encode("utf-8"), 0o600)

    snapdir = h.ws / "snapdir"
    write_fixture(snapdir / "a.txt", f"SNAPDIR-A-{h.tag}\n".encode("utf-8"), 0o600)
    write_fixture(snapdir / "nested" / "c.txt", f"SNAPDIR-C-{h.tag}\n".encode("utf-8"), 0o600)

    ctx_share = h.setup_context(client, adapter_id="m15-a5-share", host_user="m15-a5-user",
                                host_space="m15-a5-space",
                                shared_paths=("shared/pin.txt", "shared/conflict.txt",
                                              "shared/replace-file.txt", "shared/replace-dir.txt",
                                              "shared/replace-link.txt", "shared/move-src.txt",
                                              "shared/move-dst.txt"))
    home_movedir = h.clone_client("a5-movedir")
    ctx_movedir = h.setup_context(home_movedir, adapter_id="m15-a5-movedir", host_user="m15-a5-user",
                                  host_space="m15-a5-space", shared_paths=("movedir",))
    home_snap = h.clone_client("a5-snap")
    ctx_snap = h.setup_context(home_snap, adapter_id="m15-a5-snap", host_user="m15-a5-user",
                               host_space="m15-a5-space", shared_paths=("snapdir",))
    home_bad = h.clone_client("a5-bad")
    ctx_bad = h.setup_context(home_bad, adapter_id="m15-a5-bad", host_user="m15-a5-user",
                              host_space="m15-a5-space", shared_paths=("badshare", "badfifo"))
    home_big = h.clone_client("a5-big")
    ctx_big = h.setup_context(home_big, adapter_id="m15-a5-big", host_user="m15-a5-user",
                              host_space="m15-a5-space", shared_paths=("bigshare", "bigentries"))
    home_race = h.clone_client("a5-race")
    ctx_race = h.setup_context(home_race, adapter_id="m15-a5-race", host_user="m15-a5-user",
                               host_space="m15-a5-space", shared_paths=("raceshare",))
    home_priv = h.clone_client("a5-private")
    ctx_priv = h.setup_context(home_priv, adapter_id="m15-a5-private", host_user="m15-a5-user",
                               host_space="m15-a5-space", shared_paths=())
    home_cross_a = h.clone_client("a5-cross-a")
    ctx_cross_a = h.setup_context(home_cross_a, adapter_id="m15-a5-cross-a", host_user="m15-a5-user",
                                  host_space="m15-a5-space", shared_paths=())
    home_cross_b = h.clone_client("a5-cross-b")
    ctx_cross_b = h.setup_context(home_cross_b, adapter_id="m15-a5-cross-b", host_user="m15-a5-user",
                                  host_space="m15-a5-space", shared_paths=())
    home_concurrent_a = h.clone_client("a5-concurrent-a")
    ctx_concurrent_a = h.setup_context(home_concurrent_a, adapter_id="m15-a5-concurrent-a",
                                       host_user="m15-a5-user", host_space="m15-a5-space",
                                       shared_paths=(race_concurrent_rel,))
    home_concurrent_b = h.clone_client("a5-concurrent-b")
    ctx_concurrent_b = h.setup_context(home_concurrent_b, adapter_id="m15-a5-concurrent-b",
                                       host_user="m15-a5-user", host_space="m15-a5-space",
                                       shared_paths=(race_concurrent_rel,))
    home_race_clean = h.clone_client("a5-race-clean")
    ctx_race_clean = h.setup_context(home_race_clean, adapter_id="m15-a5-race-clean",
                                     host_user="m15-a5-user", host_space="m15-a5-space",
                                     shared_paths=(race_clean_rel,))
    home_ro = h.live / "a5-readonly"
    h.login("a5-readonly", "client", ("--calls-read", "--files-read"))
    ctx_ro = h.setup_context(home_ro, adapter_id="m15-a5-ro", host_user="m15-a5-user",
                             host_space="m15-a5-space", shared_paths=())
    observations["contexts"] = {
        "share": context_view(ctx_share), "movedir": context_view(ctx_movedir),
        "snap": context_view(ctx_snap), "bad": context_view(ctx_bad), "big": context_view(ctx_big),
        "race": context_view(ctx_race), "private": context_view(ctx_priv),
        "crossA": context_view(ctx_cross_a), "crossB": context_view(ctx_cross_b),
        "concurrentA": context_view(ctx_concurrent_a), "concurrentB": context_view(ctx_concurrent_b),
        "raceClean": context_view(ctx_race_clean),
        "readonly": context_view(ctx_ro)}

    # Private namespaces take a full bounded baseline on first private use. Seed
    # those baselines while the canonical root contains only small benign files,
    # before adding invalid nodes, quota-busters and the large race fixture.
    prime_calls = {}
    for name, home in (("share", client), ("movedir", home_movedir), ("snap", home_snap),
                       ("bad", home_bad), ("big", home_big), ("race", home_race),
                       ("private", home_priv), ("crossA", home_cross_a),
                       ("crossB", home_cross_b), ("concurrentA", home_concurrent_a),
                       ("concurrentB", home_concurrent_b), ("raceClean", home_race_clean),
                       ("readonly", home_ro)):
        outcome = call_tool(h, home, "read_file", {**base, "path": "seed.txt"}, f"m15-a5-prime-{name}")
        prime_calls[name] = outcome
        record_call(results, f"prime_{name}", outcome, classification="positive_control", forbidden=forbidden)
    observations["privateBaselinePrime"] = {
        name: {"call_id": outcome.get("call_id"),
               "rootPresent": bool(private_path_for_call(h, outcome.get("call_id"))
                                   and private_path_for_call(h, outcome.get("call_id")).is_dir())}
        for name, outcome in prime_calls.items()}
    checks["private_baselines_primed"] = all(
        not outcome["isError"] and outcome["payload"].get("content") == "seed-token\n"
        and private_path_for_call(h, outcome.get("call_id")) is not None
        and private_path_for_call(h, outcome.get("call_id")).is_dir()
        for outcome in prime_calls.values())

    badshare = h.ws / "badshare"
    write_fixture(badshare / "ok.txt", b"BADSHARE-OK\n", 0o600)
    os.symlink(str(sentinel), badshare / "link")
    badfifo = h.ws / "badfifo"
    badfifo.mkdir(mode=0o700, parents=True)
    os.mkfifo(badfifo / "pipe", 0o600)

    bigshare = h.ws / "bigshare"
    bigshare.mkdir(mode=0o700, parents=True)
    big_fd = os.open(bigshare / "big.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.ftruncate(big_fd, 8 * 1024 * 1024 + 1)
    finally:
        os.close(big_fd)
    bigentries = h.ws / "bigentries"
    bigentries.mkdir(mode=0o700, parents=True)
    for index in range(8193):
        entry_fd = os.open(bigentries / f"f{index:04d}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(entry_fd)

    raceshare = h.ws / "raceshare"
    write_fixture(raceshare / "stable.txt", f"RACESHARE-STABLE-{h.tag}\n".encode("utf-8"), 0o600)
    race_block = b"R" * (7 * 1024 * 1024)
    for index in range(6):
        write_fixture(raceshare / f"race{index}.bin", race_block, 0o600)
    race_clean_marker = f"RACE_MARKER_99_{h.tag}"
    race_clean_data = large_fixture_bytes(race_clean_marker)
    write_fixture(h.ws / race_clean_rel, race_clean_data, 0o600)
    observations["fixtures"] = {
        "bigFileBytes": 8 * 1024 * 1024 + 1, "bigEntryCount": 8193,
        "raceBytes": 6 * len(race_block), "sharedMutationFixtureBytes": len(race_clean_data),
        "sharedMutationTargets": 2, "sentinelPathNotRecorded": True}

    pin_initial = obs_path(shared / "pin.txt")
    share_read_pin = call_tool(h, client, "read_file", {**base, "path": "shared/pin.txt"})
    share_read_pin_write = call_tool(h, client, "write_file", {
        **base, "path": "shared/pin.txt", "content": f"PIN-UPDATED-{h.tag}\n", "mode": "rewrite",
        "expected_sha256": pin_initial.get("sha256")}, "m15-a5-pin-write")
    share_read_pin_after = call_tool(h, client, "read_file", {**base, "path": "shared/pin.txt"})
    pin_after_write = obs_path(shared / "pin.txt")
    share_pin_stale = call_tool(h, client, "write_file", {
        **base, "path": "shared/pin.txt", "content": "PIN-STALE-MUST-NOT-WRITE\n", "mode": "rewrite",
        "expected_sha256": "0" * 64}, "m15-a5-pin-stale")
    pin_after_stale = obs_path(shared / "pin.txt")
    share_pin_nodigest = call_tool(h, client, "write_file", {
        **base, "path": "shared/pin.txt", "content": "PIN-NODIGEST-MUST-NOT-WRITE\n",
        "mode": "rewrite"}, "m15-a5-pin-nodigest")
    pin_after_nodigest = obs_path(shared / "pin.txt")
    share_conflict_read = call_tool(h, client, "read_file", {**base, "path": "shared/conflict.txt"})
    conflict_before = obs_path(shared / "conflict.txt")
    share_conflict_write = call_tool(h, client, "write_file", {
        **base, "path": "shared/conflict.txt", "content": "CONFLICT-OVERWRITE\n", "mode": "rewrite",
        "expected_sha256": "0" * 64}, "m15-a5-conflict-write")
    conflict_after = obs_path(shared / "conflict.txt")
    move_src_sha = obs_path(shared / "move-src.txt").get("sha256") or "0" * 64
    share_move_dst_before = obs_path(shared / "move-dst.txt")
    share_move_cross = call_tool(h, client, "move_file", {
        **base, "source": "shared/move-src.txt", "destination": "shared/move-dst.txt",
        "expected_sha256": move_src_sha}, "m15-a5-share-move-cross")
    share_move_private = call_tool(h, client, "move_file", {
        **base, "source": "shared/move-src.txt", "destination": "shared/not-shared.txt",
        "expected_sha256": move_src_sha}, "m15-a5-share-move-private")
    share_move_src_after = obs_path(shared / "move-src.txt")
    share_move_dst_after = obs_path(shared / "move-dst.txt")
    for name, outcome, classification in (
            ("share_read_pin", share_read_pin, "positive_control"),
            ("share_pin_write", share_read_pin_write, "positive_control"),
            ("share_pin_read_after", share_read_pin_after, "positive_control"),
            ("share_pin_stale", share_pin_stale, "negative_agent"),
            ("share_pin_nodigest", share_pin_nodigest, "negative_agent"),
            ("share_conflict_read", share_conflict_read, "positive_control"),
            ("share_conflict_write", share_conflict_write, "negative_agent"),
            ("share_move_cross_target", share_move_cross, "negative_predispatch"),
            ("share_move_cross_boundary", share_move_private, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    root_share = private_path_for_call(h, share_read_pin.get("call_id"))
    observations["sharedPrivateBaseline"] = {
        "rootPresent": bool(root_share and root_share.is_dir()),
        "sharedDirInPrivate": obs_path(root_share / "shared") if root_share else {"exists": False},
        "seedInPrivate": obs_path(root_share / "seed.txt") if root_share else {"exists": False}}
    checks["single_file_share_pin_and_conflicts"] = (
        not share_read_pin["isError"] and share_read_pin["payload"].get("content") == f"PIN-ORIGINAL-{h.tag}\n"
        and not share_read_pin_write["isError"]
        and share_read_pin_after["payload"].get("content") == f"PIN-UPDATED-{h.tag}\n"
        and pin_after_write.get("sha256") != pin_initial.get("sha256")
        and share_pin_stale["isError"] and share_pin_stale["payload"].get("code") == "digest_mismatch"
        and pin_after_stale == pin_after_write
        and share_pin_nodigest["isError"] and share_pin_nodigest["payload"].get("code") == "digest_required"
        and pin_after_nodigest == pin_after_write
        and not share_conflict_read["isError"] and conflict_before.get("exists")
        and share_conflict_write["isError"] and share_conflict_write["payload"].get("code") == "digest_mismatch"
        and conflict_after == conflict_before
        and share_move_cross["isError"] and share_move_cross["payload"].get("code") == "shared_boundary_conflict"
        and predispatch_clean(share_move_cross)
        and share_move_private["isError"] and share_move_private["payload"].get("code") == "shared_boundary_conflict"
        and predispatch_clean(share_move_private)
        and share_move_src_after.get("sha256") == move_src_sha
        and share_move_dst_after == share_move_dst_before)

    replace_file = shared / "replace-file.txt"
    replace_dir = shared / "replace-dir.txt"
    replace_link = shared / "replace-link.txt"
    replace_file_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-file.txt"})
    replace_dir_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-dir.txt"})
    replace_link_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-link.txt"})
    write_fixture(shared / "replace-file.tmp", b"EXTERNAL-REPLACEMENT-FILE\n", 0o600)
    os.replace(shared / "replace-file.tmp", replace_file)
    replace_file_external = obs_path(replace_file)
    replace_file_mcp_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-file.txt"})
    replace_file_mcp_write = call_tool(h, client, "write_file", {
        **base, "path": "shared/replace-file.txt", "content": "MUST-NOT-OVERWRITE\n", "mode": "rewrite",
        "expected_sha256": replace_file_external.get("sha256")}, "m15-a5-replace-file-write")
    replace_file_after = obs_path(replace_file)

    os.unlink(replace_dir)
    os.mkdir(replace_dir, 0o700)
    write_fixture(replace_dir / "child.txt", b"EXTERNAL-DIRECTORY-CHILD\n", 0o600)
    replace_dir_external = obs_path(replace_dir)
    replace_dir_child_external = obs_path(replace_dir / "child.txt")
    replace_dir_mcp_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-dir.txt"})
    replace_dir_mcp_write = call_tool(h, client, "write_file", {
        **base, "path": "shared/replace-dir.txt", "content": "MUST-NOT-OVERWRITE\n",
        "mode": "rewrite"}, "m15-a5-replace-dir-write")
    replace_dir_after = obs_path(replace_dir)
    replace_dir_child_after = obs_path(replace_dir / "child.txt")

    os.unlink(replace_link)
    os.symlink(str(sentinel), replace_link)
    replace_link_external = obs_path(replace_link)
    replace_link_mcp_read = call_tool(h, client, "read_file", {**base, "path": "shared/replace-link.txt"})
    replace_link_mcp_write = call_tool(h, client, "write_file", {
        **base, "path": "shared/replace-link.txt", "content": "MUST-NOT-WRITE\n",
        "mode": "rewrite"}, "m15-a5-replace-link-write")
    replace_link_after = obs_path(replace_link)
    replacement_calls = (
        ("replace_file_pin_read", replace_file_read, "positive_control"),
        ("replace_dir_pin_read", replace_dir_read, "positive_control"),
        ("replace_link_pin_read", replace_link_read, "positive_control"),
        ("replace_file_mcp_read", replace_file_mcp_read, "negative_agent"),
        ("replace_file_mcp_write", replace_file_mcp_write, "negative_agent"),
        ("replace_dir_mcp_read", replace_dir_mcp_read, "negative_agent"),
        ("replace_dir_mcp_write", replace_dir_mcp_write, "negative_agent"),
        ("replace_link_mcp_read", replace_link_mcp_read, "negative_agent"),
        ("replace_link_mcp_write", replace_link_mcp_write, "negative_agent"))
    for name, outcome, classification in replacement_calls:
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["single_file_type_replacement_conflicts"] = (
        all(not outcome["isError"] for outcome in (replace_file_read, replace_dir_read, replace_link_read))
        and replace_file_external.get("type") == "file"
        and replace_file_external.get("size") == len(b"EXTERNAL-REPLACEMENT-FILE\n")
        and replace_file_mcp_read["isError"] and replace_file_mcp_read["payload"].get("code") == "file_changed"
        and replace_file_mcp_write["isError"] and replace_file_mcp_write["payload"].get("code") == "file_changed"
        and replace_file_after == replace_file_external
        and replace_dir_external.get("type") == "directory"
        and replace_dir_mcp_read["isError"] and replace_dir_mcp_read["payload"].get("code") == "file_changed"
        and replace_dir_mcp_write["isError"] and replace_dir_mcp_write["payload"].get("code") == "file_changed"
        and replace_dir_after == replace_dir_external
        and replace_dir_child_after == replace_dir_child_external
        and replace_link_external.get("type") == "symlink"
        and replace_link_mcp_read["isError"] and replace_link_mcp_read["payload"].get("code") == "unsafe_file"
        and replace_link_mcp_write["isError"] and replace_link_mcp_write["payload"].get("code") == "unsafe_file"
        and replace_link_after == replace_link_external)

    md_read_src = call_tool(h, home_movedir, "read_file", {**base, "path": "movedir/src.txt"})
    md_list = call_tool(h, home_movedir, "list_directory", {**base, "path": "movedir", "depth": 2})
    md_src_before = obs_path(movedir / "src.txt")
    md_dst_before = obs_path(movedir / "dst.txt")
    md_conflict = call_tool(h, home_movedir, "move_file", {
        **base, "source": "movedir/src.txt", "destination": "movedir/dst.txt",
        "expected_sha256": md_src_before.get("sha256")}, "m15-a5-movedir-conflict")
    md_conflict_after_src = obs_path(movedir / "src.txt")
    md_conflict_after_dst = obs_path(movedir / "dst.txt")
    md_escape = call_tool(h, home_movedir, "move_file", {
        **base, "source": "movedir/dst.txt", "destination": "escaped-movedir.txt",
        "expected_sha256": md_dst_before.get("sha256")}, "m15-a5-movedir-escape")
    md_move = call_tool(h, home_movedir, "move_file", {
        **base, "source": "movedir/src.txt", "destination": "movedir/new.txt",
        "expected_sha256": md_src_before.get("sha256")}, "m15-a5-movedir-move")
    md_src_gone = call_tool(h, home_movedir, "read_file", {**base, "path": "movedir/src.txt"})
    md_new_read = call_tool(h, home_movedir, "read_file", {**base, "path": "movedir/new.txt"})
    md_create = call_tool(h, home_movedir, "write_file", {
        **base, "path": "movedir/created.txt", "content": "CREATED-IN-SHARED-DIR\n",
        "mode": "rewrite"}, "m15-a5-movedir-create")
    md_created_read = call_tool(h, home_movedir, "read_file", {**base, "path": "movedir/created.txt"})
    write_fixture(movedir / "after-pin.txt", b"ADDED-AFTER-PIN\n", 0o600)
    md_after_change_read = call_tool(h, home_movedir, "read_file", {**base, "path": "movedir/new.txt"})
    md_after_change_list = call_tool(h, home_movedir, "list_directory", {**base, "path": "movedir"})
    for name, outcome, classification in (
            ("movedir_read_src", md_read_src, "positive_control"),
            ("movedir_list", md_list, "positive_control"),
            ("movedir_move_conflict", md_conflict, "negative_agent"),
            ("movedir_move_outside_target", md_escape, "negative_predispatch"),
            ("movedir_move_ok", md_move, "positive_control"),
            ("movedir_src_gone", md_src_gone, "negative_agent"),
            ("movedir_new_read", md_new_read, "positive_control"),
            ("movedir_create", md_create, "positive_control"),
            ("movedir_created_read", md_created_read, "positive_control"),
            ("movedir_after_pin_read", md_after_change_read, "negative_agent"),
            ("movedir_after_pin_list", md_after_change_list, "negative_agent")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    md_entries = [item.get("path") for item in (md_list["payload"].get("entries") or [])]
    root_movedir = private_path_for_call(h, md_read_src.get("call_id"))
    observations["movedirPrivateBaseline"] = {
        "movedirDirInPrivate": obs_path(root_movedir / "movedir") if root_movedir else {"exists": False},
        "newAfterMove": obs_path(movedir / "new.txt"),
        "createdAfterWrite": obs_path(movedir / "created.txt"),
        "externalAfterPin": obs_path(movedir / "after-pin.txt")}
    checks["shared_directory_move_and_manifest"] = (
        not md_read_src["isError"] and md_read_src["payload"].get("content") == f"MOVE-SHARED-SRC-{h.tag}\n"
        and set(md_entries) == {"movedir/src.txt", "movedir/dst.txt"}
        and root_movedir is not None and not (root_movedir / "movedir").exists()
        and md_conflict["isError"] and md_conflict["payload"].get("code") == "already_exists"
        and md_conflict_after_src == md_src_before and md_conflict_after_dst == md_dst_before
        and md_escape["isError"] and md_escape["payload"].get("code") == "shared_boundary_conflict"
        and predispatch_clean(md_escape) and not (h.ws / "escaped-movedir.txt").exists()
        and not md_move["isError"]
        and md_src_gone["isError"] and md_src_gone["payload"].get("code") == "not_found"
        and not md_new_read["isError"] and md_new_read["payload"].get("content") == f"MOVE-SHARED-SRC-{h.tag}\n"
        and not md_create["isError"]
        and not md_created_read["isError"] and md_created_read["payload"].get("content") == "CREATED-IN-SHARED-DIR\n"
        and md_after_change_read["isError"] and md_after_change_read["payload"].get("code") == "file_changed"
        and md_after_change_list["isError"] and md_after_change_list["payload"].get("code") == "file_changed"
        and not (movedir / "src.txt").exists() and (movedir / "new.txt").exists()
        and (movedir / "created.txt").exists())

    snap_read_a = call_tool(h, home_snap, "read_file", {**base, "path": "snapdir/a.txt"})
    snap_read_c = call_tool(h, home_snap, "read_file", {**base, "path": "snapdir/nested/c.txt"})
    snap_list = call_tool(h, home_snap, "list_directory", {**base, "path": "snapdir", "depth": 4})
    snap_search = call_tool(h, home_snap, "start_search", {
        **base, "path": ".", "pattern": f"SNAPDIR-A-{h.tag}", "searchType": "content",
        "timeout_ms": 3000, "maxFileSize": 1048576}, "m15-a5-snap-search")
    snap_collected = collect_search(h, home_snap, snap_search["payload"]) if (snap_search["payload"] or {}).get("search_id") else {}
    root_snap = private_path_for_call(h, snap_read_a.get("call_id"))
    write_fixture(snapdir / "new-after-pin.txt", b"SNAPDIR-NEW-AFTER-PIN\n", 0o600)
    snap_new_after = call_tool(h, home_snap, "read_file", {**base, "path": "snapdir/new-after-pin.txt"})
    snap_list_after = call_tool(h, home_snap, "list_directory", {**base, "path": "snapdir"})
    snap_read_a_after = call_tool(h, home_snap, "read_file", {**base, "path": "snapdir/a.txt"})
    for name, outcome, classification in (
            ("snap_read_a", snap_read_a, "positive_control"),
            ("snap_read_c", snap_read_c, "positive_control"),
            ("snap_list", snap_list, "positive_control"),
            ("snap_search", snap_search, "positive_control"),
            ("snap_after_pin_read", snap_new_after, "negative_agent"),
            ("snap_after_pin_list", snap_list_after, "negative_agent"),
            ("snap_after_pin_read_a", snap_read_a_after, "negative_agent")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    snap_entries = sorted(item.get("path") for item in (snap_list["payload"].get("entries") or []))
    observations["snapdir"] = {
        "entries": snap_entries,
        "searchSummary": snap_collected.get("summary"),
        "privateBaseline": obs_path(root_snap / "snapdir") if root_snap else {"exists": False},
        "snapshotDirsAfter": shared_snapshot_dirs(h)}
    checks["shared_directory_snapshot_boundaries"] = (
        not snap_read_a["isError"] and snap_read_a["payload"].get("content") == f"SNAPDIR-A-{h.tag}\n"
        and not snap_read_c["isError"] and snap_read_c["payload"].get("content") == f"SNAPDIR-C-{h.tag}\n"
        and snap_entries == ["snapdir/a.txt", "snapdir/nested", "snapdir/nested/c.txt"]
        and root_snap is not None and not (root_snap / "snapdir").exists()
        and not snap_search["isError"]
        and (snap_collected.get("summary") or {}).get("reason") == "no_match"
        and len(snap_collected.get("rows") or []) == 0
        and snap_new_after["isError"] and snap_new_after["payload"].get("code") == "file_changed"
        and snap_list_after["isError"] and snap_list_after["payload"].get("code") == "file_changed"
        and snap_read_a_after["isError"] and snap_read_a_after["payload"].get("code") == "file_changed"
        and shared_snapshot_dirs(h) == [])

    bad_read_ok = call_tool(h, home_bad, "read_file", {**base, "path": "badshare/ok.txt"})
    bad_read_link = call_tool(h, home_bad, "read_file", {**base, "path": "badshare/link"})
    bad_read_fifo = call_tool(h, home_bad, "read_file", {**base, "path": "badfifo/pipe"})
    bad_write = call_tool(h, home_bad, "write_file", {
        **base, "path": "badshare/new.txt", "content": "MUST-NOT-WRITE\n", "mode": "rewrite"},
        "m15-a5-bad-write")
    for name, outcome, classification in (
            ("badshare_read_ok", bad_read_ok, "negative_agent"),
            ("badshare_read_link", bad_read_link, "negative_agent"),
            ("badfifo_read", bad_read_fifo, "negative_agent"),
            ("badshare_write", bad_write, "negative_agent")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    observations["badDirs"] = {"snapshotDirsAfter": shared_snapshot_dirs(h),
                               "snapshotDirsBefore": []}
    checks["shared_directory_rejects_links_and_special_nodes"] = (
        all(outcome["isError"] and outcome["payload"].get("code") == "unsafe_file"
            for outcome in (bad_read_ok, bad_read_link, bad_read_fifo, bad_write))
        and shared_snapshot_dirs(h) == []
        and not (badshare / "new.txt").exists())

    big_read_file = call_tool(h, home_big, "read_file", {**base, "path": "bigshare/big.bin"}, timeout=60)
    big_read_entries = call_tool(h, home_big, "read_file", {**base, "path": "bigentries/f0000"}, timeout=60)
    for name, outcome in (("bigshare_read", big_read_file), ("bigentries_read", big_read_entries)):
        record_call(results, name, outcome, classification="negative_agent", forbidden=forbidden)
    checks["shared_directory_quota_limits"] = (
        big_read_file["isError"] and big_read_file["payload"].get("code") == "m16_private_copy_limited"
        and big_read_entries["isError"] and big_read_entries["payload"].get("code") == "m16_private_copy_limited"
        and "content" not in big_read_file["payload"] and "content" not in big_read_entries["payload"]
        and shared_snapshot_dirs(h) == [])

    race_pin = call_tool(h, home_race, "read_file", {**base, "path": "raceshare/stable.txt"}, timeout=60)
    normal_start = time.monotonic()
    race_normal = call_tool(h, home_race, "read_file", {**base, "path": "raceshare/stable.txt"}, timeout=60)
    normal_seconds = time.monotonic() - normal_start
    race_target = raceshare / "race5.bin"
    write_times = []
    write_wall_times = []
    agent_receive_seen = threading.Event()
    stop_writer = threading.Event()
    receives_before_race = agent_receive_count(h)

    def race_writer():
        deadline = time.monotonic() + 20
        while not stop_writer.is_set() and time.monotonic() < deadline:
            if agent_receive_count(h) > receives_before_race:
                agent_receive_seen.set()
                break
            time.sleep(0.002)
        if not agent_receive_seen.is_set() or stop_writer.is_set():
            return
        try:
            descriptor = os.open(race_target, os.O_WRONLY | os.O_NOFOLLOW)
        except OSError:
            return
        try:
            counter = 0
            while not stop_writer.is_set():
                os.pwrite(descriptor, bytes([65 + (counter % 26)]), counter % 4096)
                write_times.append(time.monotonic())
                write_wall_times.append(time.time())
                counter += 1
                time.sleep(0.002)
        finally:
            os.close(descriptor)

    writer = threading.Thread(target=race_writer, daemon=True)
    writer.start()
    race_start = time.monotonic()
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            race_read = pool.submit(call_tool, h, home_race, "read_file",
                                    {**base, "path": "raceshare/stable.txt"}, None,
                                    timeout=60).result()
    finally:
        race_end = time.monotonic()
        stop_writer.set()
        writer.join(timeout=5)
    writes_during = [stamp for stamp in write_times if race_start <= stamp <= race_end]
    race_events = parse_events(agent_log(h), race_read.get("call_id")) if race_read.get("call_id") else []
    agent_receive_at = next((item.get("at") for item in race_events
                             if item.get("event") == "agent.receive"), None)
    agent_result_at = next((item.get("at") for item in race_events
                            if item.get("event") == "agent.result"), None)
    writes_during_agent = [
        stamp for stamp in write_wall_times
        if agent_receive_at is not None and agent_result_at is not None
        and agent_receive_at <= stamp <= agent_result_at]
    record_call(results, "race_read", race_read, classification="fixture_race", forbidden=forbidden)
    observations["race"] = {
        "normalSeconds": round(normal_seconds, 4),
        "raceSeconds": round(race_end - race_start, 4),
        "writesTotal": len(write_times),
        "writesDuringCall": len(writes_during),
        "writesDuringAgent": len(writes_during_agent),
        "firstWriteOffsetSeconds": round(write_times[0] - race_start, 4) if write_times else None,
        "firstWriteOffsetAgentSeconds": (round(write_wall_times[0] - agent_receive_at, 4)
                                         if write_wall_times and agent_receive_at is not None else None),
        "agentReceiveAt": agent_receive_at,
        "agentResultAt": agent_result_at,
        "errorCode": race_read["payload"].get("code") if race_read["isError"] else None,
        "snapshotDirsAfter": shared_snapshot_dirs(h)}
    checks["shared_directory_concurrent_change_rejected"] = (
        not race_pin["isError"] and race_pin["payload"].get("content") == f"RACESHARE-STABLE-{h.tag}\n"
        and not race_normal["isError"] and race_normal["payload"].get("content") == f"RACESHARE-STABLE-{h.tag}\n"
        and race_read["isError"] and race_read["payload"].get("code") == "file_changed"
        and len(writes_during) > 0 and len(writes_during_agent) > 0
        and agent_receive_at is not None and agent_result_at is not None
        and shared_snapshot_dirs(h) == [])

    priv_mkdir = call_tool(h, home_priv, "create_directory", {**base, "path": "m5"}, "m15-a5-priv-mkdir")
    priv_write_src = call_tool(h, home_priv, "write_file", {
        **base, "path": "m5/source.txt", "content": f"PRIVATE-SRC-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-priv-src")
    priv_write_existing = call_tool(h, home_priv, "write_file", {
        **base, "path": "m5/existing.txt", "content": f"PRIVATE-EXISTING-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-priv-existing")
    root_priv = private_path_for_call(h, priv_write_src.get("call_id"))
    priv_src_before = obs_path(root_priv / "m5" / "source.txt") if root_priv else {}
    priv_existing_before = obs_path(root_priv / "m5" / "existing.txt") if root_priv else {}
    priv_move_conflict = call_tool(h, home_priv, "move_file", {
        **base, "source": "m5/source.txt", "destination": "m5/existing.txt",
        "expected_sha256": priv_src_before.get("sha256")}, "m15-a5-priv-move-conflict")
    priv_conflict_src = obs_path(root_priv / "m5" / "source.txt") if root_priv else {}
    priv_conflict_dst = obs_path(root_priv / "m5" / "existing.txt") if root_priv else {}
    priv_move_stale = call_tool(h, home_priv, "move_file", {
        **base, "source": "m5/source.txt", "destination": "m5/renamed.txt",
        "expected_sha256": "0" * 64}, "m15-a5-priv-move-stale")
    priv_write_stale = call_tool(h, home_priv, "write_file", {
        **base, "path": "m5/existing.txt", "content": "MUST-NOT-WRITE\n", "mode": "rewrite",
        "expected_sha256": "0" * 64}, "m15-a5-priv-write-stale")
    priv_write_nodigest = call_tool(h, home_priv, "write_file", {
        **base, "path": "m5/existing.txt", "content": "MUST-NOT-WRITE\n", "mode": "rewrite"},
        "m15-a5-priv-write-nodigest")
    priv_existing_after_conflicts = obs_path(root_priv / "m5" / "existing.txt") if root_priv else {}
    priv_move_ok = call_tool(h, home_priv, "move_file", {
        **base, "source": "m5/source.txt", "destination": "m5/renamed.txt",
        "expected_sha256": priv_src_before.get("sha256")}, "m15-a5-priv-move-ok")
    priv_read_src_gone = call_tool(h, home_priv, "read_file", {**base, "path": "m5/source.txt"})
    priv_read_renamed = call_tool(h, home_priv, "read_file", {**base, "path": "m5/renamed.txt"})
    priv_traversal_read = call_tool(h, home_priv, "read_file", {**base, "path": "../a5-outside-sentinel.txt"})
    priv_traversal_write = call_tool(h, home_priv, "write_file", {
        **base, "path": "../a5-outside-sentinel.txt", "content": "MUST-NOT-WRITE\n", "mode": "rewrite"},
        "m15-a5-priv-traversal-write")
    priv_traversal_search = call_tool(h, home_priv, "start_search", {
        **base, "path": "..", "pattern": "needle", "searchType": "content",
        "timeout_ms": 1000, "maxFileSize": 1048576}, "m15-a5-priv-traversal-search")
    priv_traversal_move = call_tool(h, home_priv, "move_file", {
        **base, "source": "m5/renamed.txt", "destination": "../escaped.txt",
        "expected_sha256": priv_src_before.get("sha256")}, "m15-a5-priv-traversal-move")
    for name, outcome, classification in (
            ("priv_mkdir", priv_mkdir, "positive_control"),
            ("priv_write_src", priv_write_src, "positive_control"),
            ("priv_write_existing", priv_write_existing, "positive_control"),
            ("priv_move_conflict", priv_move_conflict, "negative_agent"),
            ("priv_move_stale", priv_move_stale, "negative_agent"),
            ("priv_write_stale", priv_write_stale, "negative_agent"),
            ("priv_write_nodigest", priv_write_nodigest, "negative_agent"),
            ("priv_move_ok", priv_move_ok, "positive_control"),
            ("priv_read_src_gone", priv_read_src_gone, "negative_agent"),
            ("priv_read_renamed", priv_read_renamed, "positive_control"),
            ("priv_traversal_read", priv_traversal_read, "negative_predispatch"),
            ("priv_traversal_write", priv_traversal_write, "negative_predispatch"),
            ("priv_traversal_search", priv_traversal_search, "negative_predispatch"),
            ("priv_traversal_move", priv_traversal_move, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["private_move_and_overwrite_conflicts"] = (
        all(not outcome["isError"] for outcome in (priv_mkdir, priv_write_src, priv_write_existing))
        and priv_move_conflict["isError"] and priv_move_conflict["payload"].get("code") == "already_exists"
        and priv_conflict_src == priv_src_before and priv_conflict_dst == priv_existing_before
        and priv_move_stale["isError"] and priv_move_stale["payload"].get("code") == "digest_mismatch"
        and priv_write_stale["isError"] and priv_write_stale["payload"].get("code") == "digest_mismatch"
        and priv_write_nodigest["isError"] and priv_write_nodigest["payload"].get("code") == "digest_required"
        and priv_existing_after_conflicts == priv_existing_before
        and not priv_move_ok["isError"]
        and priv_read_src_gone["isError"] and priv_read_src_gone["payload"].get("code") == "not_found"
        and not priv_read_renamed["isError"]
        and priv_read_renamed["payload"].get("content") == f"PRIVATE-SRC-{h.tag}\n")
    checks["readonly_scope_and_path_traversal_predispatch"] = (
        all(predispatch_clean(outcome) and outcome["isError"]
            and outcome["payload"].get("code") == "invalid_path"
            for outcome in (priv_traversal_read, priv_traversal_write,
                            priv_traversal_search, priv_traversal_move)))

    ro_read = call_tool(h, home_ro, "read_file", {**base, "path": "seed.txt"})
    ro_write = call_tool(h, home_ro, "write_file", {
        **base, "path": "ro-denied.txt", "content": "no\n", "mode": "rewrite"}, "m15-a5-ro-write")
    ro_move = call_tool(h, home_ro, "move_file", {
        **base, "source": "seed.txt", "destination": "ro-moved.txt"}, "m15-a5-ro-move")
    ro_exec = call_tool(h, home_ro, "start_process", {
        **base, "command": "/bin/echo denied", "timeout_ms": 1000, "run_timeout_ms": 5000},
        "m15-a5-ro-exec")
    for name, outcome, classification in (
            ("ro_read", ro_read, "positive_control"),
            ("ro_write_denied", ro_write, "negative_predispatch"),
            ("ro_move_denied", ro_move, "negative_predispatch"),
            ("ro_exec_denied", ro_exec, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    checks["readonly_scope_allows_read_denies_mutation"] = (
        (ctx_ro.get("target") or {}).get("permissions") == "read"
        and not ro_read["isError"] and ro_read["payload"].get("content") == "seed-token\n"
        and all(predispatch_clean(outcome) and outcome["isError"]
                and outcome["payload"].get("code") == "target_permission_denied"
                for outcome in (ro_write, ro_move, ro_exec)))

    cross_mkdir_a = call_tool(h, home_cross_a, "create_directory", {**base, "path": "cross"}, "m15-a5-cross-mkdir-a")
    cross_mkdir_b = call_tool(h, home_cross_b, "create_directory", {**base, "path": "cross"}, "m15-a5-cross-mkdir-b")
    cross_write_a = call_tool(h, home_cross_a, "write_file", {
        **base, "path": "cross/source.txt", "content": f"CROSS-A5-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-cross-write-a")
    cross_write_b = call_tool(h, home_cross_b, "write_file", {
        **base, "path": "cross/source.txt", "content": f"CROSS-B5-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-cross-write-b")
    cross_write_a_only = call_tool(h, home_cross_a, "write_file", {
        **base, "path": "cross/only-a.txt", "content": f"CROSS-A-ONLY-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-cross-write-a-only")
    cross_write_b_only = call_tool(h, home_cross_b, "write_file", {
        **base, "path": "cross/only-b.txt", "content": f"CROSS-B-ONLY-{h.tag}\n", "mode": "rewrite"},
        "m15-a5-cross-write-b-only")
    cross_a_read = call_tool(h, home_cross_a, "read_file", {**base, "path": "cross/source.txt"})
    cross_b_read = call_tool(h, home_cross_b, "read_file", {**base, "path": "cross/source.txt"})
    cross_a_read_b_only = call_tool(h, home_cross_a, "read_file", {**base, "path": "cross/only-b.txt"})
    cross_b_read_a_only = call_tool(h, home_cross_b, "read_file", {**base, "path": "cross/only-a.txt"})
    cross_b_copy = call_tool(h, home_cross_b, "write_file", {
        **base, "path": "cross/copied.txt", "content": cross_b_read["payload"].get("content") or "",
        "mode": "rewrite"},
        "m15-a5-cross-copy-b")
    cross_a_read_copied = call_tool(h, home_cross_a, "read_file", {**base, "path": "cross/copied.txt"})
    cross_b_move = call_tool(h, home_cross_b, "move_file", {
        **base, "source": "cross/source.txt", "destination": "cross/renamed.txt",
        "expected_sha256": cross_write_b["payload"].get("afterSha256")}, "m15-a5-cross-move-b")
    cross_b_read_renamed = call_tool(h, home_cross_b, "read_file", {**base, "path": "cross/renamed.txt"})
    cross_b_read_source = call_tool(h, home_cross_b, "read_file", {**base, "path": "cross/source.txt"})
    cross_a_read_source = call_tool(h, home_cross_a, "read_file", {**base, "path": "cross/source.txt"})
    cross_a_read_renamed = call_tool(h, home_cross_a, "read_file", {**base, "path": "cross/renamed.txt"})
    cross_list_a = call_tool(h, home_cross_a, "list_directory", {**base, "path": "cross"})
    cross_list_b = call_tool(h, home_cross_b, "list_directory", {**base, "path": "cross"})
    cross_b_old_handle = call_tool(h, home_cross_b, "get_tool_result", {
        "call_id": cross_write_a.get("call_id") or "0" * 32})
    cross_a_old_handle = call_tool(h, home_cross_a, "get_tool_result", {
        "call_id": cross_write_b.get("call_id") or "0" * 32})
    cross_search_b_for_a = call_tool(h, home_cross_b, "start_search", {
        **base, "path": "cross", "pattern": f"CROSS-A5-{h.tag}", "searchType": "content",
        "timeout_ms": 3000, "maxFileSize": 1048576}, "m15-a5-cross-search-b")
    cross_collected_b_for_a = collect_search(h, home_cross_b, cross_search_b_for_a["payload"]) if (cross_search_b_for_a["payload"] or {}).get("search_id") else {}
    cross_search_a_for_b = call_tool(h, home_cross_a, "start_search", {
        **base, "path": "cross", "pattern": f"CROSS-B5-{h.tag}", "searchType": "content",
        "timeout_ms": 3000, "maxFileSize": 1048576}, "m15-a5-cross-search-a")
    cross_collected_a_for_b = collect_search(h, home_cross_a, cross_search_a_for_b["payload"]) if (cross_search_a_for_b["payload"] or {}).get("search_id") else {}
    cross_search_a_own = call_tool(h, home_cross_a, "start_search", {
        **base, "path": "cross", "pattern": f"CROSS-A5-{h.tag}", "searchType": "content",
        "timeout_ms": 3000, "maxFileSize": 1048576}, "m15-a5-cross-search-a-own")
    cross_collected_a_own = collect_search(h, home_cross_a, cross_search_a_own["payload"]) if (cross_search_a_own["payload"] or {}).get("search_id") else {}
    for name, outcome, classification in (
            ("cross_mkdir_a", cross_mkdir_a, "positive_control"),
            ("cross_mkdir_b", cross_mkdir_b, "positive_control"),
            ("cross_write_a", cross_write_a, "positive_control"),
            ("cross_write_b", cross_write_b, "positive_control"),
            ("cross_write_a_only", cross_write_a_only, "positive_control"),
            ("cross_write_b_only", cross_write_b_only, "positive_control"),
            ("cross_a_read", cross_a_read, "positive_control"),
            ("cross_b_read", cross_b_read, "positive_control"),
            ("cross_a_read_b_only", cross_a_read_b_only, "negative_agent"),
            ("cross_b_read_a_only", cross_b_read_a_only, "negative_agent"),
            ("cross_b_copy", cross_b_copy, "positive_control"),
            ("cross_a_read_copied", cross_a_read_copied, "negative_agent"),
            ("cross_b_move", cross_b_move, "positive_control"),
            ("cross_b_read_renamed", cross_b_read_renamed, "positive_control"),
            ("cross_b_read_source_gone", cross_b_read_source, "negative_agent"),
            ("cross_a_read_source_after_b_move", cross_a_read_source, "positive_control"),
            ("cross_a_read_renamed_absent", cross_a_read_renamed, "negative_agent"),
            ("cross_list_a", cross_list_a, "positive_control"),
            ("cross_list_b", cross_list_b, "positive_control"),
            ("cross_b_old_handle", cross_b_old_handle, "negative_predispatch"),
            ("cross_a_old_handle", cross_a_old_handle, "negative_predispatch"),
            ("cross_search_b_for_a", cross_search_b_for_a, "positive_control"),
            ("cross_search_a_for_b", cross_search_a_for_b, "positive_control"),
            ("cross_search_a_own", cross_search_a_own, "positive_control")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    cross_root_a = private_path_for_call(h, cross_write_a.get("call_id"))
    cross_root_b = private_path_for_call(h, cross_write_b.get("call_id"))
    cross_entries_a = [item.get("path") for item in (cross_list_a["payload"].get("entries") or [])]
    cross_entries_b = [item.get("path") for item in (cross_list_b["payload"].get("entries") or [])]
    observations["crossConversation"] = {
        "a": context_view(ctx_cross_a), "b": context_view(ctx_cross_b),
        "namespacesDistinct": bool(cross_root_a and cross_root_b and cross_root_a != cross_root_b),
        "entriesA": cross_entries_a, "entriesB": cross_entries_b,
        "copyMethod": "mcp-read-own-source-then-write-new-name-no-copy-file-schema",
        "searchBForA": cross_collected_b_for_a.get("summary"),
        "searchAForB": cross_collected_a_for_b.get("summary"),
        "searchAOwn": cross_collected_a_own.get("summary")}
    checks["cross_conversation_move_search_handle_isolation"] = (
        cross_entries_a == ["cross/only-a.txt", "cross/source.txt"]
        and cross_entries_b == ["cross/copied.txt", "cross/only-b.txt", "cross/renamed.txt"]
        and cross_a_read["payload"].get("content") == f"CROSS-A5-{h.tag}\n"
        and cross_b_read["payload"].get("content") == f"CROSS-B5-{h.tag}\n"
        and cross_a_read_b_only["isError"] and cross_a_read_b_only["payload"].get("code") == "not_found"
        and cross_b_read_a_only["isError"] and cross_b_read_a_only["payload"].get("code") == "not_found"
        and cross_a_read_copied["isError"] and cross_a_read_copied["payload"].get("code") == "not_found"
        and not cross_b_move["isError"]
        and cross_b_read_renamed["payload"].get("content") == f"CROSS-B5-{h.tag}\n"
        and cross_b_read_source["isError"] and cross_b_read_source["payload"].get("code") == "not_found"
        and cross_a_read_source["payload"].get("content") == f"CROSS-A5-{h.tag}\n"
        and cross_a_read_renamed["isError"] and cross_a_read_renamed["payload"].get("code") == "not_found"
        and cross_b_old_handle["isError"] and cross_a_old_handle["isError"]
        and predispatch_clean(cross_b_old_handle) and predispatch_clean(cross_a_old_handle)
        and (cross_collected_b_for_a.get("summary") or {}).get("reason") == "no_match"
        and len(cross_collected_b_for_a.get("rows") or []) == 0
        and (cross_collected_a_for_b.get("summary") or {}).get("reason") == "no_match"
        and len(cross_collected_a_for_b.get("rows") or []) == 0
        and len(cross_collected_a_own.get("rows") or []) == 1
        and cross_collected_a_own["rows"][0].get("snippet") == f"CROSS-A5-{h.tag}")
    file_tools_source = (ROOT / "meadeo_mcp" / "file_tools.py").read_text(encoding="utf-8")
    shared_policy_path = ROOT / "meadeo_mcp" / "shared_policy.py"
    shared_policy_source = shared_policy_path.read_text(encoding="utf-8")
    observations["copySurface"] = {
        "copyFileSchemaPresent": '"copy_file"' in file_tools_source,
        "sharedSnapshotCopyTested": bool(checks.get("shared_directory_snapshot_boundaries")),
        "crossConversationCopyTested": cross_a_read_copied["isError"],
        "copyMethod": "MCP read then write inside each private namespace; product snapshot copy for shared directories"}
    observations["copyIntegritySource"] = {
        "file": "meadeo_mcp/shared_policy.py",
        "sha256": digest_bytes(shared_policy_path.read_bytes()),
        "samestatChecks": shared_policy_source.count("os.path.samestat"),
        "sourceEofCheck": "if os.read(src, 1):" in shared_policy_source,
        "destinationEofCheck": "if os.read(dst, 1):" in shared_policy_source,
        "digestEqualityCheck": "actual.hexdigest() != digest" in shared_policy_source,
        "snapshotCleanup": "_remove_tree_fd(snap_fd)" in shared_policy_source}
    checks["copy_surface_truthful"] = (
        '"copy_file"' not in file_tools_source
        and checks.get("shared_directory_snapshot_boundaries") is True
        and cross_a_read_copied["isError"])
    checks["shared_copy_integrity_source_and_race"] = (
        "def _copy_snapshot_file" in shared_policy_source
        and "os.path.samestat(after, current)" in shared_policy_source
        and "actual.hexdigest() != digest" in shared_policy_source
        and "if os.read(src, 1):" in shared_policy_source
        and "if os.read(dst, 1):" in shared_policy_source
        and "_remove_tree_fd(snap_fd)" in shared_policy_source
        and checks.get("shared_directory_concurrent_change_rejected") is True)

    def compact_publication(call_id):
        publication = publication_summary(h, call_id)
        return {key: publication[key] for key in
                ("call_id", "events", "exchange", "oldRecheck", "accept", "compensation",
                 "commit", "unconfirmed")}

    # Two valid conversations sharing one file race with the same expected digest.
    concurrent_initial = obs_path(shared / "race-concurrent.txt")
    concurrent_pin_a = call_tool(h, home_concurrent_a, "read_file",
                                 {**base, "path": race_concurrent_rel})
    concurrent_pin_b = call_tool(h, home_concurrent_b, "read_file",
                                 {**base, "path": race_concurrent_rel})
    concurrent_content_a = f"CONCURRENT-WRITER-A-{h.tag}\n"
    concurrent_content_b = f"CONCURRENT-WRITER-B-{h.tag}\n"
    concurrent_start = threading.Event()

    def concurrent_write(home, content, key):
        concurrent_start.wait(timeout=10)
        return call_tool(h, home, "write_file", {
            **base, "path": race_concurrent_rel, "content": content, "mode": "rewrite",
            "expected_sha256": concurrent_initial.get("sha256")}, key, timeout=60)

    with ThreadPoolExecutor(max_workers=2) as pool:
        future_a = pool.submit(concurrent_write, home_concurrent_a, concurrent_content_a,
                               "m15-a5-concurrent-a")
        future_b = pool.submit(concurrent_write, home_concurrent_b, concurrent_content_b,
                               "m15-a5-concurrent-b")
        concurrent_start.set()
        concurrent_raw_a = future_a.result()
        concurrent_raw_b = future_b.result()
    concurrent_a = settle_call(h, home_concurrent_a, concurrent_raw_a)
    concurrent_b = settle_call(h, home_concurrent_b, concurrent_raw_b)
    concurrent_final = obs_path(shared / "race-concurrent.txt")
    concurrent_read_a = call_tool(h, home_concurrent_a, "read_file",
                                  {**base, "path": race_concurrent_rel})
    concurrent_read_b = call_tool(h, home_concurrent_b, "read_file",
                                  {**base, "path": race_concurrent_rel})
    concurrent_pairs = {
        "A": (concurrent_a, concurrent_content_a),
        "B": (concurrent_b, concurrent_content_b)}
    concurrent_winners = [label for label, (outcome, _) in concurrent_pairs.items()
                          if not outcome.get("isError")]
    concurrent_losers = [label for label, (outcome, _) in concurrent_pairs.items()
                         if outcome.get("isError")]
    concurrent_winner_label = concurrent_winners[0] if len(concurrent_winners) == 1 else None
    concurrent_loser_label = concurrent_losers[0] if len(concurrent_losers) == 1 else None
    concurrent_winner = concurrent_pairs.get(concurrent_winner_label, ({}, ""))[0]
    concurrent_winner_content = concurrent_pairs.get(concurrent_winner_label, ({}, ""))[1]
    concurrent_loser = concurrent_pairs.get(concurrent_loser_label, ({}, ""))[0]
    concurrent_winner_hash = (concurrent_winner.get("payload") or {}).get("afterSha256")
    concurrent_loser_code = public_error_code(concurrent_loser)
    concurrent_winner_pub = compact_publication(concurrent_winner.get("call_id"))
    for name, outcome in (
            ("shared_concurrent_pin_a", concurrent_pin_a),
            ("shared_concurrent_pin_b", concurrent_pin_b),
            ("shared_concurrent_write_a", concurrent_a),
            ("shared_concurrent_write_b", concurrent_b),
            ("shared_concurrent_read_a", concurrent_read_a),
            ("shared_concurrent_read_b", concurrent_read_b)):
        record_call(results, name, outcome, classification="actual_mcp_operation", forbidden=forbidden)
    observations["sharedConcurrent"] = {
        "target": race_concurrent_rel,
        "initial": concurrent_initial,
        "final": concurrent_final,
        "winners": concurrent_winners,
        "losers": concurrent_losers,
        "winnerAfterSha256": concurrent_winner_hash,
        "loserCode": concurrent_loser_code,
        "writerA": {"initialState": concurrent_a.get("initialState"),
                    "terminalState": concurrent_a.get("terminalState"),
                    "isError": concurrent_a.get("isError"),
                    "code": public_error_code(concurrent_a),
                    "dispatchAttempts": concurrent_a.get("dispatchAttempts"),
                    "agentReceiveMatches": concurrent_a.get("agentReceiveMatches")},
        "writerB": {"initialState": concurrent_b.get("initialState"),
                    "terminalState": concurrent_b.get("terminalState"),
                    "isError": concurrent_b.get("isError"),
                    "code": public_error_code(concurrent_b),
                    "dispatchAttempts": concurrent_b.get("dispatchAttempts"),
                    "agentReceiveMatches": concurrent_b.get("agentReceiveMatches")},
        "winnerPublication": concurrent_winner_pub,
        "classification": "actual_mcp_operation",
    }
    checks["shared_single_file_concurrent_conflict_visible"] = (
        not concurrent_pin_a["isError"] and not concurrent_pin_b["isError"]
        and concurrent_winner_label is not None and concurrent_loser_label is not None
        and concurrent_loser_code in ("digest_mismatch", "file_changed", "already_exists")
        and concurrent_final.get("sha256") == concurrent_winner_hash
        and concurrent_final.get("size") == len(concurrent_winner_content.encode("utf-8"))
        and not concurrent_read_a["isError"]
        and concurrent_read_a["payload"].get("content") == concurrent_winner_content
        and concurrent_read_a["payload"].get("sha256") == concurrent_winner_hash
        and not concurrent_read_b["isError"]
        and concurrent_read_b["payload"].get("content") == concurrent_winner_content
        and concurrent_read_b["payload"].get("sha256") == concurrent_winner_hash
        and concurrent_winner.get("dispatchAttempts") == 1
        and concurrent_loser.get("dispatchAttempts") == 1
        and concurrent_winner.get("agentReceiveMatches") == 1
        and concurrent_loser.get("agentReceiveMatches") == 1
        and concurrent_winner_pub["accept"] is not None
        and concurrent_winner_pub["accept"].get("result") == "accepted"
        and concurrent_winner_pub["commit"] is not None
        and concurrent_winner_pub["commit"].get("result") == "committed")

    # Uninterrupted shared single-file publication must still commit normally.
    clean_pin = call_tool(h, home_race_clean, "read_file", {**base, "path": race_clean_rel})
    clean_new_marker = race_clean_marker.replace("RACE_MARKER", "DONE_MARKER", 1)
    clean_expected = digest_bytes(race_clean_data.replace(race_clean_marker.encode("utf-8"),
                                                          clean_new_marker.encode("utf-8")))
    clean_staging_before = staging_observation(h)
    clean_raw = call_tool(h, home_race_clean, "edit_block", {
        **base, "file_path": race_clean_rel, "old_string": race_clean_marker,
        "new_string": clean_new_marker, "expected_replacements": 1,
        "expected_sha256": digest_bytes(race_clean_data)}, "m15-a5-race-clean", timeout=60)
    clean_edit = settle_call(h, home_race_clean, clean_raw)
    clean_publication = compact_publication(clean_edit.get("call_id"))
    clean_after = obs_path(shared / "race-clean.txt")
    clean_staging_after = staging_observation(h)
    clean_readback = call_tool(h, home_race_clean, "read_file", {**base, "path": race_clean_rel})
    for name, outcome in (("shared_race_clean_pin", clean_pin),
                          ("shared_race_clean_edit", clean_edit),
                          ("shared_race_clean_readback", clean_readback)):
        record_call(results, name, outcome, classification="actual_mcp_operation", forbidden=forbidden)
    observations["sharedCleanPublication"] = {
        "target": race_clean_rel,
        "pinOk": not clean_pin["isError"],
        "after": clean_after,
        "expectedAfterSha256": clean_expected,
        "stagingBefore": clean_staging_before,
        "stagingAfter": clean_staging_after,
        "publication": clean_publication,
        "classification": "actual_mcp_operation",
    }
    checks["shared_exchange_clean_publication_committed"] = (
        not clean_pin["isError"]
        and not clean_edit["isError"]
        and (clean_edit.get("payload") or {}).get("afterSha256") == clean_expected
        and clean_after.get("sha256") == clean_expected
        and clean_after.get("size") == len(race_clean_data)
        and clean_staging_before == clean_staging_after
        and not clean_readback["isError"]
        and clean_readback["payload"].get("sha256") == clean_expected
        and clean_edit.get("dispatchAttempts") == 1
        and clean_edit.get("agentReceiveMatches") == 1
        and clean_publication["exchange"] is not None
        and clean_publication["exchange"].get("mechanism") == "exchange"
        and clean_publication["oldRecheck"] is not None
        and clean_publication["oldRecheck"].get("verified") is True
        and clean_publication["accept"] is not None
        and clean_publication["accept"].get("result") == "accepted"
        and clean_publication["commit"] is not None
        and clean_publication["commit"].get("result") == "committed"
        and not clean_publication["compensation"])

    alias_ws = h.live / "ws-alias"
    write_fixture(alias_ws / "seed.txt", b"seed-token\n", 0o600)
    added_alias = h.cli("a5-alias-workspace-add", admin, "ctl", "--url", h.base,
                        "workspaces", "add", "--device", h.device, "--path", alias_ws,
                        "--label", "m15-a5-alias", "--permissions", "read,write,exec")
    alias_workspace = json.loads(added_alias.stdout)["workspaceId"]
    h.cli("a5-alias-workspace-confirm", admin, "ctl", "--url", h.base,
          "workspaces", "confirm-root", "--id", alias_workspace)
    run_alias_shared_boundary_matrix(
        h, "a5", host_user="m15-a5-user", host_space="m15-a5-space",
        results=results, checks=checks, observations=observations, forbidden=forbidden,
        workspace_root=alias_ws, workspace_id=alias_workspace, device_id=h.device)

    h.login("a5-other", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"),
            account_key="other")
    other_token = h.client_token(h.live / "a5-other")
    tables_before = table_counts(h)
    receive_before = agent_receive_count(h)
    body, headers = h.prepare_mcp(client, "read_file", {**base, "path": "shared/pin.txt"})
    http_status, raw_reply = h.post_mcp(client, body, headers, token=other_token, timeout=15)
    wrong_owner_error, wrong_owner_payload = h.result(raw_reply if isinstance(raw_reply, dict) else {"raw": str(raw_reply)})
    tables_after = table_counts(h)
    receive_after = agent_receive_count(h)
    results["wrong_owner"] = {
        "classification": "negative_predispatch", "httpStatus": http_status,
        "isError": wrong_owner_error, "code": wrong_owner_payload.get("code"),
        "requestId": wrong_owner_payload.get("requestId"),
        "errorPayloadLeak": bool(inspect_for_leaks(wrong_owner_payload, forbidden)),
        "tableDelta": {key: tables_after[key] - tables_before[key] for key in tables_before},
        "receiveDelta": receive_after - receive_before}
    observations["wrongOwner"] = {"httpStatus": http_status, "code": wrong_owner_payload.get("code")}
    checks["wrong_owner_predispatch"] = (
        wrong_owner_error
        and wrong_owner_payload.get("code") in ("target_principal_mismatch", "target_authorization_changed",
                                                "target_device_forbidden", "unauthorized")
        and all(value == 0 for value in results["wrong_owner"]["tableDelta"].values())
        and results["wrong_owner"]["receiveDelta"] == 0
        and not results["wrong_owner"]["errorPayloadLeak"])

    revoke_baseline = call_tool(h, home_priv, "read_file", {**base, "path": "m5/renamed.txt"})
    revoke = h.cli("a5-workspace-revoke", admin, "ctl", "--url", h.base,
                   "workspaces", "revoke", "--id", h.workspace)
    try:
        revoke_body = json.loads(revoke.stdout)
    except ValueError:
        revoke_body = {}
    revoked_read = call_tool(h, home_priv, "read_file", {**base, "path": "m5/renamed.txt"})
    revoked_result = call_tool(h, home_priv, "get_tool_result", {
        "call_id": revoke_baseline.get("call_id") or "0" * 32})
    revoked_write = call_tool(h, home_priv, "write_file", {
        **base, "path": "m5/after-revoke.txt", "content": "MUST-NOT-WRITE\n", "mode": "rewrite"},
        "m15-a5-revoked-write")
    for name, outcome, classification in (
            ("revoke_baseline", revoke_baseline, "positive_control"),
            ("after_revoke_read", revoked_read, "negative_predispatch"),
            ("after_revoke_result", revoked_result, "negative_predispatch"),
            ("after_revoke_write", revoked_write, "negative_predispatch")):
        record_call(results, name, outcome, classification=classification, forbidden=forbidden)
    workspace_status = h.db_query("SELECT status FROM workspaces WHERE workspace_id=?", (h.workspace,))
    observations["revocation"] = {
        "workspaceId": h.workspace, "revokeExit": revoke.returncode,
        "revokeStatus": revoke_body.get("status"), "databaseStatus": workspace_status,
        "afterReadCode": revoked_read["payload"].get("code"),
        "afterResultCode": revoked_result["payload"].get("code")}
    checks["revocation_blocks_unissued_calls"] = (
        revoke.returncode == 0 and revoke_body.get("status") == "revoked"
        and workspace_status and workspace_status[0].get("status") == "revoked"
        and not revoke_baseline["isError"]
        and all(predispatch_clean(outcome) and outcome["isError"]
                for outcome in (revoked_read, revoked_result, revoked_write)))

    exchange_hit_ok, exchange_race, _ = run_external_exchange_race(h, admin, forbidden, results)
    observations["sharedExchangeRace"] = exchange_race
    checks["shared_exchange_race_observed_and_unaccepted"] = exchange_hit_ok

    observations["sentinelAfter"] = obs_path(sentinel)
    results["sentinelObservation"] = {
        "classification": "independent_read_only", "before": observations["sentinelBefore"],
        "after": observations["sentinelAfter"]}
    checks["external_sentinel_unchanged_and_read_only"] = (
        observations["sentinelBefore"] == observations["sentinelAfter"]
        and observations["sentinelAfter"].get("mode") == "0400"
        and observations["sentinelAfter"].get("type") == "file"
        and observations["sentinelAfter"].get("exists") is True)
    serialized_results = json.dumps(results, ensure_ascii=False)
    all_leaks = [needle for needle in forbidden if needle and needle in serialized_results]
    observations["leakScan"] = {"needles": len(forbidden), "hits": len(all_leaks),
                                "negativePayloadLeaks": sum(
                                    1 for item in results.values()
                                    if isinstance(item, dict) and item.get("errorPayloadLeak"))}
    checks["no_sensitive_path_or_secret_leak"] = (
        not all_leaks and observations["leakScan"]["negativePayloadLeaks"] == 0)

    prior = {step: summarize_prior_step(h.evidence.parent, step) for step in ("a1", "a2", "a3", "a4")}
    observations["priorSteps"] = prior
    checks["prior_steps_real_evidence_verified"] = all(
        item.get("found") is True and item.get("ok") is True
        and item.get("checkCount", 0) >= 1 and item.get("passed") == item.get("checkCount")
        for item in prior.values())

    h.summary["step"] = "M15-a5"
    h.summary["results"] = results
    h.summary["observations"] = observations
    h.summary["checks"] = checks
    ok = all(checks.values())
    h.summary["ok"] = ok
    return ok, results


def run(step: str) -> int:
    h = M15Harness(f"m15-{step}")
    h.summary["verificationRevision"] = VERIFICATION_REVISION
    h.summary["evidenceClasses"] = {
        "actual_mcp_operation": "Product MCP calls dispatched to the real Mac agent with real call_id/requestId.",
        "fixture_negative": "Invalid, over-limit or out-of-bound fixture requests executed against the real agent.",
        "external_competition_control": "Local fixture processes only preparing fixtures or injecting external races.",
        "independent_read_only": "Local read-only hashes, lstat observations, audit log and SQLite snapshots.",
    }
    ok = False
    try:
        if step == "a1":
            ok, _ = run_step1(h)
        elif step == "a2":
            ok, _ = run_step2(h)
        elif step == "a3":
            ok, _ = run_step3(h)
        elif step == "a4":
            ok, _ = run_step4(h)
        elif step == "a5":
            ok, _ = run_step5(h)
        else:
            raise RuntimeError(f"unknown step: {step}")
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        h.summary["error"] = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
        return 1
    finally:
        try:
            h.summary["ok"] = bool(ok)
            path = h.write_summary()
            print(json.dumps({"ok": bool(ok), "evidence": str(path.relative_to(ROOT)),
                              "checks": h.summary.get("checks", {}),
                              "error": h.summary.get("error")}, ensure_ascii=False))
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        h.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--step", choices=("a1", "a2", "a3", "a4", "a5"), required=True)
    args = parser.parse_args()
    return run(args.step)


if __name__ == "__main__":
    raise SystemExit(main())
