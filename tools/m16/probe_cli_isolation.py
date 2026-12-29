#!/usr/bin/env python3
"""Real-service probe: exact CLI contract, lock/queue views, output/session isolation and audit scope."""
from __future__ import annotations

import base64
import hashlib
import json
import shlex
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY, ROOT, save_json


def decode_rpc_stdout(stdout: str) -> dict:
    try:
        obj = json.loads(stdout)
    except ValueError:
        return {"kind": "unparsed", "error": stdout[:300]}
    if isinstance(obj, dict) and "error" in obj:
        err = obj.get("error") or {}
        return {"kind": "jsonrpc_error", "code": err.get("message") if isinstance(err, dict) else str(err),
                "data": err.get("data") if isinstance(err, dict) else None}
    if isinstance(obj, dict) and "result" in obj:
        result = obj.get("result") or {}
        return {"kind": "result", "isError": bool(result.get("isError")),
                "payload": result.get("structuredContent") or {}}
    return {"kind": "json", "keys": sorted(obj) if isinstance(obj, dict) else []}


def payload_of(h: LiveHarness, reply: dict) -> dict:
    payload = h.payload(reply)
    if not payload and isinstance(reply, dict):
        err = reply.get("error")
        if isinstance(err, dict):
            data = err.get("data") or {}
            payload = {"code": data.get("code") if isinstance(data, dict) else None}
    return payload


def trim_payload(payload: dict) -> dict:
    keys = ("call_id", "state", "code", "error", "path", "afterSha256", "beforeSha256",
            "session_id", "process_state", "exit_code", "signal", "group_gone", "queue",
            "idempotencyReused", "messageId", "epoch")
    return {k: payload[k] for k in keys if k in payload}


def wait_until(predicate, timeout: float, interval: float = 0.1):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def call_counts(h: LiveHarness, cid: str) -> dict:
    def n(table: str) -> int:
        return h.db_query(f"SELECT count(*) AS n FROM {table} WHERE call_id=?", (cid,))[0]["n"]
    return {"permits": n("call_send_permits"), "attempts": h.db_query(
        "SELECT state,error FROM dispatch_attempts WHERE call_id=? ORDER BY intent_at", (cid,)),
        "sidEffects": h.db_query("SELECT receipt_state,target_after FROM call_side_effects WHERE call_id=?", (cid,)),
        "m16Calls": n("m16_calls")}


def secret_key_names(value, prefix="") -> list[str]:
    hits = []
    banned = ("token", "secret", "password", "cookie", "authorization", "credential",
              "assertion", "privatekey", "private_key")
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(word in lowered for word in banned):
                hits.append(prefix + str(key))
            hits.extend(secret_key_names(item, prefix + str(key) + "."))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(secret_key_names(item, prefix + f"{index}."))
    return hits


def wait_process_final(h: LiveHarness, home: Path, cid: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid}, record=False)
        last = payload_of(h, reply)
        final = last.get("processFinal")
        inner = last.get("result") if isinstance(last.get("result"), dict) else {}
        state = inner.get("process_state") or last.get("process_state")
        if final or (last.get("state") == "succeeded" and state not in (None, "running")) or \
                last.get("state") in ("failed", "reconciling", "unknown"):
            return {"payload": trim_payload(last), "processFinal": final,
                    "processState": (final or {}).get("process_state") or state,
                    "exitCode": (final or {}).get("exit_code"), "groupGone": (final or {}).get("group_gone")}
        time.sleep(0.15)
    return {"payload": trim_payload(last), "timeout": True}


def decode_stream_page(page: dict) -> str:
    data = page.get("data", "") if isinstance(page, dict) else ""
    if page.get("encoding") == "base64":
        return base64.b64decode(data).decode("utf-8", "replace")
    return data


def wait_process_session(h: LiveHarness, home: Path, cid: str, timeout: float = 10) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid}, record=False)
        last = payload_of(h, reply)
        inner = last.get("result") if isinstance(last.get("result"), dict) else {}
        sid = last.get("session_id") or inner.get("session_id")
        if sid:
            return {"session_id": sid, "process_state": last.get("process_state") or inner.get("process_state"),
                    "call_id": cid}
        time.sleep(0.15)
    return {"session_id": None, "last": trim_payload(last)}


def read_output_all(h: LiveHarness, home: Path, workspace: str, session_id: str, timeout: float = 10) -> dict:
    offset = 0
    out = {"stdout": "", "stderr": "", "pages": 0, "eof": {"stdout": False, "stderr": False}}
    deadline = time.time() + timeout
    while time.time() < deadline:
        _, reply = h.rpc(home, "read_process_output", {
            "deviceId": h.device, "workspaceId": workspace, "session_id": session_id,
            "stream": "both", "mode": "bytes", "offset": offset, "length": 8192}, record=False)
        payload = payload_of(h, reply)
        has_pages = isinstance(payload.get("stdout"), dict) or isinstance(payload.get("stderr"), dict)
        if payload.get("code") and not has_pages:
            return {**out, "error": payload.get("code")}
        out["pages"] += 1
        if payload.get("code"):
            out["terminal_code"] = payload.get("code")
        next_offset = offset
        for name in ("stdout", "stderr"):
            page = payload.get(name) or {}
            if isinstance(page, dict):
                out[name] += decode_stream_page(page)
                out["eof"][name] = bool(page.get("eof"))
                if isinstance(page.get("nextByte"), int) and page["nextByte"] > next_offset:
                    next_offset = page["nextByte"]
        if all(out["eof"].values()):
            break
        if next_offset == offset:
            time.sleep(0.1)
        else:
            offset = next_offset
    return out


def main() -> int:
    h = LiveHarness("r19-cli-iso")
    h.add_account("reader", username="iso-reader", client_id="meadeo-ctl-ro",
                  resource=h.base + "/api/v1", scopes=["calls:read"], tenant="local")
    h.add_account("other_tenant_admin", username="iso-other-tenant", client_id="meadeo-ctl-ro",
                  resource=h.base + "/api/v1", scopes=["calls:read"], tenant="tenant-b")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        ctx_a = h.setup_context(client, adapter_id="host-cli-a", host_user="cli-host-a",
                                host_space="cli-space-a", shared_paths=(), confirm=True)
        conv_b = h.clone_client("cli-conv-b")
        ctx_b = h.setup_context(conv_b, adapter_id="host-cli-b", host_user="cli-host-a",
                                host_space="cli-space-a", shared_paths=(), confirm=True)
        h.summary["contexts"] = {"a": ctx_a["contextId"], "b": ctx_b["contextId"]}
        results = {}
        params_file = h.live / "cli-write-request.json"
        params_doc = {"name": "write_file", "arguments": {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "cli-idem.txt",
            "content": "cli-idem\n", "mode": "rewrite"}}
        save_json(params_file, params_doc)
        key = "cli-idem-key-" + h.tag
        results["writeParamsFile"] = {"path": str(params_file), "mode": "0600",
                                      "sha256": hashlib.sha256(params_file.read_bytes()).hexdigest()}

        # 1) Exact concurrent CLI contract: two real processes, same params file and key.
        argv = [PY, "-m", "meadeo_mcp", "--home", str(client), "rpc", "--url", h.base,
                "--method", "tools/call", "--params-file", str(params_file),
                "--idempotency-key", key]
        barrier = threading.Barrier(2)

        def fire_cli(index: int) -> dict:
            barrier.wait(timeout=10)
            started = time.time()
            proc = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True, timeout=45)
            finished = time.time()
            decoded = decode_rpc_stdout(proc.stdout)
            payload = decoded.get("payload") or {}
            return {"index": index, "exit": proc.returncode, "startedAt": started, "finishedAt": finished,
                    "elapsedMs": round((finished - started) * 1000, 1),
                    "decodedKind": decoded.get("kind"), "isError": decoded.get("isError", False),
                    "code": decoded.get("code"), "payload": trim_payload(payload)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = [pool.submit(fire_cli, i) for i in range(2)]
            cli_results = [f.result(timeout=55) for f in futs]
        cli_results.sort(key=lambda x: x["index"])
        call_ids = {r["payload"].get("call_id") for r in cli_results if r["payload"].get("call_id")}
        cid_cli = next(iter(call_ids)) if len(call_ids) == 1 else None
        read_cli = payload_of(h, h.rpc(client, "read_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "cli-idem.txt"}, record=False)[1])
        results["exactConcurrentCliWrite"] = {
            "argvTemplate": ["python3", "-m", "meadeo_mcp", "--home", "<CLIENT_HOME>", "rpc",
                             "--url", "<MCP_BASE>", "--method", "tools/call",
                             "--params-file", "<WRITE_REQUEST_FILE>", "--idempotency-key", "<WRITE_KEY>"],
            "results": cli_results,
            "distinctCallIds": len(call_ids),
            "wallOverlap": min(r["finishedAt"] for r in cli_results) > max(r["startedAt"] for r in cli_results),
            "db": call_counts(h, cid_cli) if cid_cli else {},
            "readBack": {"content": read_cli.get("content"), "path": read_cli.get("path"),
                         "afterSha256": read_cli.get("afterSha256")},
            "idempotencyTable": [{
                k: (hashlib.sha256(v.encode()).hexdigest() if k == "key" else v)
                for k, v in row.items()}
                for row in h.db_query(
                    "SELECT context_id,target_version,business_issuer,business_subject,business_tenant,"
                    "grant_generation,key,request_digest,call_id FROM idempotency_keys WHERE call_id=?",
                    (cid_cli,))] if cid_cli else [],
        }

        # 2) Lock holding process + queued waiter, then exact admin locks and calls list commands.
        lock_script = "import time; time.sleep(4); print('lock-process-done', flush=True)"
        rc_p, reply_p = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", lock_script]),
            "run_timeout_ms": 15000, "timeout_ms": 300}, "cli-lock-proc")
        proc_payload = payload_of(h, reply_p)
        proc_cid = proc_payload.get("call_id")
        lease = wait_until(lambda: h.db_query(
            "SELECT lease_id,lock_key,state,device_epoch,lease_epoch,expires_at FROM workspace_write_leases "
            "WHERE call_id=? AND state='active'", (proc_cid,)), 5)
        rc_q, reply_q = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "cli-waiter.txt",
            "content": "cli-waiter\n", "mode": "rewrite"}, "cli-waiter-write")
        queued_payload = payload_of(h, reply_q)
        queued_cid = queued_payload.get("call_id")
        queued_row = wait_until(lambda: [r for r in h.db_query(
            "SELECT state,blocked_on,fairness_seq FROM call_queue WHERE call_id=?", (queued_cid,))
            if r["state"] == "queued" and r["blocked_on"]], 5)

        locks_cmd = h.cli("exact-locks-during", admin, "ctl", "--url", h.base,
                          "workspaces", "locks", "--id", h.workspace, record=False)
        locks_json = json.loads(locks_cmd.stdout)
        locks_view = {
            "exit": locks_cmd.returncode,
            "counts": locks_json.get("counts"),
            "leases": [{k: l.get(k) for k in ("callId", "lockKey", "sharedTarget", "ownerLabel",
                                               "deviceEpoch", "leaseEpoch", "state", "acquiredAt",
                                               "heartbeatAt", "expiresAt", "expired", "waiters")}
                       for l in locks_json.get("leases", [])],
            "limitKeys": sorted((locks_json.get("limits") or {}).keys()),
        }
        calls_cmd = h.cli("exact-calls-list-during", admin, "ctl", "--url", h.base,
                          "calls", "list", "--workspace", h.workspace, "--include-queue", record=False)
        calls_json = json.loads(calls_cmd.stdout)
        calls_view = {
            "exit": calls_cmd.returncode,
            "counts": calls_json.get("counts"),
            "limits": calls_json.get("limits"),
            "queueEntries": [q for q in calls_json.get("queued", []) if q.get("callId") == queued_cid],
            "queuedCall": next((c for c in calls_json.get("calls", []) if c.get("callId") == queued_cid), None),
            "processCall": next((c for c in calls_json.get("calls", []) if c.get("callId") == proc_cid), None),
            "locks": calls_json.get("locks"),
            "credentialLikeKeys": secret_key_names(calls_json),
        }
        results["exactAdminLocksAndCalls"] = {"locks": locks_view, "callsList": calls_view}

        # Let the lock-holding process end and the queued write complete.
        proc_final = wait_process_final(h, client, proc_cid, 15)
        queued_final = None
        deadline = time.time() + 20
        while time.time() < deadline:
            _, reply_w = h.rpc(client, "get_tool_result", {"call_id": queued_cid}, record=False)
            queued_final = payload_of(h, reply_w)
            if queued_final.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
                break
            time.sleep(0.2)
        read_wait = payload_of(h, h.rpc(client, "read_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "cli-waiter.txt"}, record=False)[1])
        locks_after_cmd = h.cli("exact-locks-after", admin, "ctl", "--url", h.base,
                                "workspaces", "locks", "--id", h.workspace, record=False)
        locks_after_json = json.loads(locks_after_cmd.stdout)
        results["lockProcessAndWaitResult"] = {
            "processStart": trim_payload(proc_payload), "processFinal": proc_final,
            "queuedSubmit": trim_payload(queued_payload), "queuedRowDuring": queued_row,
            "queuedFinal": trim_payload(queued_final or {}), "queuedCounts": call_counts(h, queued_cid) if queued_cid else {},
            "readBack": {"content": read_wait.get("content"), "path": read_wait.get("path")},
            "locksAfter": {"exit": locks_after_cmd.returncode, "counts": locks_after_json.get("counts"),
                           "leases": locks_after_json.get("leases")},
        }

        # 3) Two concurrent real process sessions: output isolation, exact list_sessions, cross-handle denial, cancel one.
        script_a = ("import sys,time\nprint('A-OUT', flush=True)\nprint('A-ERR', file=sys.stderr, flush=True)\n"
                    "time.sleep(6)\nprint('A-END', flush=True)\n")
        script_b = ("import sys,time\nprint('B-OUT', flush=True)\nprint('B-ERR', file=sys.stderr, flush=True)\n"
                    "time.sleep(6)\nprint('B-END', flush=True)\n")
        _, ra = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", script_a]),
            "run_timeout_ms": 20000, "timeout_ms": 300}, "iso-proc-a")
        _, rb = h.rpc(conv_b, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", script_b]),
            "run_timeout_ms": 20000, "timeout_ms": 300}, "iso-proc-b")
        pa, pb = payload_of(h, ra), payload_of(h, rb)
        ca, cb = pa.get("call_id"), pb.get("call_id")
        sa_info = wait_process_session(h, client, ca, 10)
        sb_info = wait_process_session(h, conv_b, cb, 10)
        sa, sb = sa_info.get("session_id"), sb_info.get("session_id")
        time.sleep(0.6)
        list_params = json.dumps({"name": "list_sessions", "arguments": {
            "deviceId": h.device, "workspaceId": h.workspace}}, separators=(",", ":"))
        list_a_cmd = h.cli("exact-list-sessions-a", client, "rpc", "--url", h.base, "--method", "tools/call",
                           "--params-json", list_params, record=False)
        list_b_cmd = h.cli("exact-list-sessions-b", conv_b, "rpc", "--url", h.base, "--method", "tools/call",
                           "--params-json", list_params, record=False)
        list_a = decode_rpc_stdout(list_a_cmd.stdout)
        list_b = decode_rpc_stdout(list_b_cmd.stdout)
        sessions_a = [s.get("session_id") for s in (list_a.get("payload") or {}).get("sessions", [])]
        sessions_b = [s.get("session_id") for s in (list_b.get("payload") or {}).get("sessions", [])]
        results["exactListSessions"] = {
            "argvTemplate": ["python3", "-m", "meadeo_mcp", "--home", "<CLIENT_HOME>", "rpc",
                             "--url", "<MCP_BASE>", "--method", "tools/call", "--params-json",
                             '{"name":"list_sessions","arguments":{"deviceId":"<DEVICE_ID>","workspaceId":"<WORKSPACE_ID>"}}'],
            "a": {"exit": list_a_cmd.returncode, "sessions": sessions_a, "kind": list_a.get("kind")},
            "b": {"exit": list_b_cmd.returncode, "sessions": sessions_b, "kind": list_b.get("kind")},
        }
        cross_read = payload_of(h, h.rpc(conv_b, "read_process_output", {
            "deviceId": h.device, "workspaceId": h.workspace, "session_id": sa,
            "stream": "both", "mode": "bytes", "offset": 0, "length": 4096}, record=False)[1])
        cross_kill = payload_of(h, h.rpc(conv_b, "kill_process", {
            "deviceId": h.device, "workspaceId": h.workspace, "session_id": sa}, record=False)[1])
        cross_result = payload_of(h, h.rpc(conv_b, "get_tool_result", {"call_id": ca}, record=False)[1])
        # Verify A survived B's cross-session kill attempt, then owner cancels A.
        list_mid = decode_rpc_stdout(h.cli("list-sessions-after-cross", client, "rpc", "--url", h.base,
                                           "--method", "tools/call", "--params-json", list_params, record=False).stdout)
        mid_sessions = [s.get("session_id") for s in (list_mid.get("payload") or {}).get("sessions", [])]
        kill_a = payload_of(h, h.rpc(client, "kill_process", {
            "deviceId": h.device, "workspaceId": h.workspace, "session_id": sa}, record=False)[1])
        final_a = wait_process_final(h, client, ca, 12)
        final_b = wait_process_final(h, conv_b, cb, 18)
        out_a = read_output_all(h, client, h.workspace, sa, 8)
        out_b = read_output_all(h, conv_b, h.workspace, sb, 8)
        results["processIsolationAndCancel"] = {
            "processA": trim_payload(pa), "processB": trim_payload(pb),
            "crossRead": {"code": cross_read.get("code")},
            "crossKill": {"code": cross_kill.get("code")},
            "crossGetResult": {"code": cross_result.get("code")},
            "aRunningAfterCrossKill": sa in mid_sessions,
            "ownerKill": {"code": kill_a.get("code"), "process_state": kill_a.get("process_state")},
            "finalA": final_a, "finalB": final_b,
            "outputA": {"stdout": out_a.get("stdout"), "stderr": out_a.get("stderr"),
                        "eof": out_a.get("eof"), "pages": out_a.get("pages")},
            "outputB": {"stdout": out_b.get("stdout"), "stderr": out_b.get("stderr"),
                        "eof": out_b.get("eof"), "pages": out_b.get("pages")},
        }

        # 4) Audit scope boundaries: missing identity, calls:read without workspace, other tenant, global admin redaction.
        admin_token = h.client_token(admin, role="admin")
        status_noauth, _ = h.http_request("GET", f"/api/v1/calls/{cid_cli}")
        h.login("reader", "admin", ("--calls-read-only", "--client-id", "meadeo-ctl-ro"),
                account_key="reader")
        reader_home = h.live / "reader"
        reader_token = h.client_token(reader_home, role="admin")
        status_reader_global, body_reader_global = h.http_request(
            "GET", "/api/v1/calls?includeQueue=1", token=reader_token)
        status_reader_ws, body_reader_ws = h.http_request(
            "GET", f"/api/v1/calls?includeQueue=1&workspace={h.workspace}", token=reader_token)
        status_reader_call, body_reader_call = h.http_request(
            "GET", f"/api/v1/calls/{cid_cli}", token=reader_token)
        h.login("other-tenant", "admin", ("--calls-read-only", "--client-id", "meadeo-ctl-ro"),
                account_key="other_tenant_admin")
        other_tenant_home = h.live / "other-tenant"
        other_tenant_token = h.client_token(other_tenant_home, role="admin")
        status_ot_ws, body_ot_ws = h.http_request(
            "GET", f"/api/v1/calls?includeQueue=1&workspace={h.workspace}", token=other_tenant_token)
        status_ot_call, body_ot_call = h.http_request(
            "GET", f"/api/v1/calls/{cid_cli}", token=other_tenant_token)
        status_admin_global, body_admin_global = h.http_request(
            "GET", "/api/v1/calls?includeQueue=1", token=admin_token)
        admin_entry = next((c for c in body_admin_global.get("calls", [])
                            if c.get("callId") == cid_cli), None) if isinstance(body_admin_global, dict) else None
        results["auditScope"] = {
            "missingIdentity": {"status": status_noauth},
            "readerGlobal": {"status": status_reader_global,
                             "error": body_reader_global.get("error") if isinstance(body_reader_global, dict) else None},
            "readerWorkspace": {"status": status_reader_ws,
                                "error": body_reader_ws.get("error") if isinstance(body_reader_ws, dict) else None},
            "readerCall": {"status": status_reader_call,
                           "error": body_reader_call.get("error") if isinstance(body_reader_call, dict) else None},
            "otherTenantWorkspace": {"status": status_ot_ws,
                                     "error": body_ot_ws.get("error") if isinstance(body_ot_ws, dict) else None},
            "otherTenantCall": {"status": status_ot_call,
                                "error": body_ot_call.get("error") if isinstance(body_ot_call, dict) else None},
            "adminGlobal": {"status": status_admin_global,
                            "callCount": len(body_admin_global.get("calls", [])) if isinstance(body_admin_global, dict) else None,
                            "entryKeys": sorted(admin_entry.keys()) if admin_entry else None,
                            "entry": admin_entry},
            "adminGlobalCredentialKeys": secret_key_names(body_admin_global),
        }

        h.summary["results"] = results
        overlap = results["exactConcurrentCliWrite"]
        la = results["exactAdminLocksAndCalls"]["locks"]
        ca_view = results["exactAdminLocksAndCalls"]["callsList"]
        iso = results["processIsolationAndCancel"]
        audit = results["auditScope"]
        checks = {
            "cli_concurrent_overlap": overlap["wallOverlap"],
            "cli_same_call": overlap["distinctCallIds"] == 1 and all(
                r["exit"] == 0 and r["payload"].get("call_id") == cid_cli for r in overlap["results"]),
            "cli_single_side_effect": overlap["db"].get("permits") == 1
                and len(overlap["db"].get("attempts", [])) == 1,
            "cli_file_exact_once": overlap["readBack"].get("content") == "cli-idem\n",
            "cli_idempotency_mapping": len(overlap["idempotencyTable"]) == 1,
            "locks_during_has_owner_epoch_expiry_waiters": any(
                l.get("callId") == proc_cid and l.get("state") == "active" and l.get("ownerLabel")
                and l.get("deviceEpoch") is not None and l.get("leaseEpoch") is not None
                and l.get("expiresAt") is not None
                and any(w.get("callId") == queued_cid for w in l.get("waiters", []))
                for l in la.get("leases", [])),
            "locks_no_credential_keys": secret_key_names(la) == [],
            "calls_list_visible_queue_and_conflict": bool(ca_view.get("queueEntries"))
                and ca_view["queueEntries"][0].get("blockedOn")
                and (ca_view.get("queuedCall") or {}).get("dispatchAttempts") == 0
                and bool((ca_view.get("counts") or {}).get("workspace")),
            "calls_list_no_credential_keys": ca_view.get("credentialLikeKeys") == [],
            "queued_write_completed_after_lock": (results["lockProcessAndWaitResult"]["queuedFinal"].get("state") == "succeeded"
                                                  and results["lockProcessAndWaitResult"]["readBack"].get("content") == "cli-waiter\n"),
            "locks_released_after": (results["lockProcessAndWaitResult"]["locksAfter"].get("counts") or {}).get("heldLocks") == 0,
            "list_sessions_a_isolated": bool(sa) and sa in results["exactListSessions"]["a"]["sessions"]
                and sb not in results["exactListSessions"]["a"]["sessions"],
            "list_sessions_b_isolated": bool(sb) and sb in results["exactListSessions"]["b"]["sessions"]
                and sa not in results["exactListSessions"]["b"]["sessions"],
            "cross_handle_denied": iso["crossRead"].get("code") in ("process_session_not_found", "resource_forbidden")
                and iso["crossKill"].get("code") in ("process_session_not_found", "resource_forbidden")
                and iso["crossGetResult"].get("code") in ("call_not_found", "resource_forbidden"),
            "a_survived_cross_kill": iso["aRunningAfterCrossKill"] is True,
            "owner_cancel_a_only": iso["finalA"].get("processState") == "cancelled" and iso["finalA"].get("groupGone") is True,
            "b_completed_after_a_cancel": iso["finalB"].get("processState") == "exited"
                and iso["finalB"].get("exitCode") == 0 and iso["finalB"].get("groupGone") is True,
            "output_a_own_only": bool(sa) and "A-OUT" in iso["outputA"].get("stdout", "")
                and "A-ERR" in iso["outputA"].get("stderr", "")
                and "B-OUT" not in iso["outputA"].get("stdout", "")
                and "B-ERR" not in iso["outputA"].get("stderr", "")
                and all(iso["outputA"].get("eof", {}).values()),
            "output_b_own_only": bool(sb) and "B-OUT" in iso["outputB"].get("stdout", "")
                and "B-ERR" in iso["outputB"].get("stderr", "")
                and "B-END" in iso["outputB"].get("stdout", "")
                and "A-OUT" not in iso["outputB"].get("stdout", "")
                and "A-ERR" not in iso["outputB"].get("stderr", "")
                and all(iso["outputB"].get("eof", {}).values()),
            "audit_missing_identity_401": audit["missingIdentity"]["status"] == 401,
            "audit_calls_read_no_workspace_403": audit["readerGlobal"]["status"] == 403
                and audit["readerGlobal"].get("error") == "workspace_scope_required",
            "audit_reader_workspace_denied": audit["readerWorkspace"]["status"] in (403, 404)
                and audit["readerCall"]["status"] in (403, 404),
            "audit_other_tenant_denied": audit["otherTenantWorkspace"]["status"] in (403, 404)
                and audit["otherTenantCall"]["status"] in (403, 404),
            "audit_admin_global_redacted": audit["adminGlobal"]["status"] == 200
                and audit["adminGlobalCredentialKeys"] == []
                and "idempotencyKey" not in (audit["adminGlobal"].get("entryKeys") or [])
                and "idempotencyKeySha256" in (audit["adminGlobal"].get("entryKeys") or [])
                and "requestDigestSha256" in (audit["adminGlobal"].get("entryKeys") or []),
        }
        h.summary["checks"] = checks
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
