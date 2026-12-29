#!/usr/bin/env python3
"""Queued-but-unsent fixture revoked through the M7 management CLI."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY


def status_of(h: LiveHarness, reply: dict) -> dict:
    payload = h.payload(reply) or {}
    if not payload and isinstance(reply, dict):
        err = reply.get("error")
        if isinstance(err, dict):
            data = err.get("data") or {}
            payload = {"code": data.get("code") if isinstance(data, dict) else None}
    return payload


def safe_call(payload: dict) -> dict:
    keys = ("call_id", "state", "code", "error", "idempotencyReused", "path", "afterSha256",
            "process_state", "session_id", "pid", "pgid")
    return {key: payload[key] for key in keys if key in payload}


def wait_until(predicate, timeout: float, interval: float = 0.1):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def wait_call_terminal(h: LiveHarness, home: Path, cid: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid}, record=False)
        last = status_of(h, reply)
        if last.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            return last
        time.sleep(0.15)
    return last


def parse_log_matches(path: Path, call_id: str, request_id: str | None) -> dict:
    events = []
    call_matches = 0
    request_matches = 0
    if not path.exists():
        return {"exists": False, "events": [], "callIdMatches": 0, "requestIdMatches": 0}
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if call_id in line:
                call_matches += 1
                try:
                    item = json.loads(line)
                    events.append({"event": item.get("event"), "tool": item.get("tool"),
                                   "operation": item.get("operation"), "state": item.get("state")})
                except ValueError:
                    events.append({"event": "unparsed"})
            elif request_id and request_id in line:
                request_matches += 1
    return {"exists": True, "events": events, "callIdMatches": call_matches,
            "requestIdMatches": request_matches}


def file_observation(path: Path) -> dict:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return {"exists": False}
    raw = path.read_bytes()
    return {"exists": True, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "inode": stat.st_ino, "mtimeNs": stat.st_mtime_ns}


def main() -> int:
    h = LiveHarness("r19-queue-revoke")
    h.add_account("member_other", username="queue-other", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="local")
    h.add_account("admin_other", username="queue-admin-other", client_id="meadeo-ctl-ro",
                  resource=h.base + "/api/v1", scopes=["calls:read"], tenant="local")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        ctx = h.setup_context(client, adapter_id="host-queue-a", host_user="queue-host-a",
                              host_space="queue-space-a", shared_paths=())
        h.summary["context"] = {k: ctx.get(k) for k in ("contextId", "adapterId", "conversationId")}
        results = {}

        # Establish an existing target file in the conversation-private copy.
        before_content = "queued-before\n"
        before_sha = hashlib.sha256(before_content.encode()).hexdigest()
        rc, reply = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "queue-target.txt",
            "content": before_content, "mode": "rewrite"}, "queue-baseline-" + h.tag)
        baseline = status_of(h, reply)
        results["baselineWrite"] = {"exit": rc, **safe_call(baseline)}
        baseline_cid = baseline.get("call_id")
        results["baselineTerminal"] = safe_call(wait_call_terminal(h, client, baseline_cid) if baseline_cid else {})
        namespace_row = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (baseline_cid,))
        namespace = namespace_row[0]["private_namespace"] if namespace_row else None
        private_target = h.agent_home / "private" / "m16" / (namespace or "") / "root" / "queue-target.txt"
        results["privateTargetPathSuffix"] = f"private/m16/{namespace}/root/queue-target.txt"
        results["fileBeforeQueue"] = file_observation(private_target)

        # A real write+exec process takes the conversation-private workspace
        # lease; a concurrent write then waits without a send permit.
        holder_script = "import time; time.sleep(5); print('queue-holder-done')"
        rc, reply = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", holder_script]),
            "run_timeout_ms": 12000, "timeout_ms": 300}, "queue-holder-" + h.tag)
        holder = status_of(h, reply)
        holder_cid = holder.get("call_id")
        results["holderStart"] = {"exit": rc, **safe_call(holder)}
        active_lease = wait_until(lambda: h.db_query(
            "SELECT lock_key,state,device_epoch,lease_epoch,expires_at,call_id FROM workspace_write_leases "
            "WHERE call_id=? AND state='active'", (holder_cid,)), 5)
        results["holderActiveLease"] = active_lease

        queue_key = "queue-revoke-" + h.tag
        rc, reply = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "queue-target.txt",
            "content": "queued-after-revoke\n", "mode": "rewrite",
            "expected_sha256": before_sha}, queue_key, timeout=15)
        queued_payload = status_of(h, reply)
        queued_cid = queued_payload.get("call_id")
        results["queuedSubmission"] = {"exit": rc, **safe_call(queued_payload),
                                       "queue": queued_payload.get("queue")}
        results["queueSnapshotBeforeRevoke"] = h.db_query(
            "SELECT d.call_id,d.state AS call_state,d.error,d.message_id,d.epoch,d.wire_revision,"
            "q.state AS queue_state,q.fairness_seq,q.started_at,q.finished_at,q.blocked_on,q.error AS queue_error "
            "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=?", (queued_cid,))
        results["permitCountBeforeRevoke"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["attemptCountBeforeRevoke"] = h.db_query(
            "SELECT count(*) AS n FROM dispatch_attempts WHERE call_id=?", (queued_cid,))[0]["n"]

        # Management CLI revokes the workspace authorization while the call is
        # still queued and before any send permit exists.
        revoke = h.cli("workspace-revoke", admin, "ctl", "--url", h.base,
                       "workspaces", "revoke", "--id", h.workspace)
        try:
            revoke_body = json.loads(revoke.stdout)
        except ValueError:
            revoke_body = {"rawLength": len(revoke.stdout)}
        results["revoke"] = {"exit": revoke.returncode,
                             "workspaceId": revoke_body.get("workspaceId"),
                             "status": revoke_body.get("status")}

        def terminal_row():
            rows = h.db_query(
                "SELECT d.call_id,d.state AS call_state,d.error,d.message_id,d.epoch,d.wire_revision,"
                "q.state AS queue_state,q.fairness_seq,q.started_at,q.finished_at,q.blocked_on,q.error AS queue_error "
                "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=?", (queued_cid,))
            return rows[0] if rows and rows[0]["call_state"] in ("failed", "succeeded", "reconciling", "unknown") else None

        results["terminalQueueAfterRevoke"] = wait_until(terminal_row, 6) or {}
        results["callEvents"] = h.db_query(
            "SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id=? ORDER BY e.seq", (queued_cid,))
        parsed_events = []
        for event in results["callEvents"]:
            detail = {}
            if event.get("detail"):
                try:
                    detail = json.loads(event["detail"])
                except ValueError:
                    detail = {}
            parsed_events.append({"seq": event["seq"], "type": event["type"],
                                  "detailKeys": sorted(detail.keys()),
                                  "error": detail.get("error"), "delivery": detail.get("delivery")})
        results["parsedEvents"] = parsed_events
        results["permitCountAfterRevoke"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["dispatchAttemptsAfterRevoke"] = h.db_query(
            "SELECT state,message_id,error FROM dispatch_attempts WHERE call_id=?", (queued_cid,))
        results["sideEffectAfterRevoke"] = h.db_query(
            "SELECT receipt_state,target_before,target_after FROM call_side_effects WHERE call_id=?", (queued_cid,))
        results["fileAfterRevoke"] = file_observation(private_target)
        request_row = h.db_query("SELECT request_id FROM call_details WHERE call_id=?", (queued_cid,))
        request_id = request_row[0]["request_id"] if request_row else None
        results["serverLog"] = parse_log_matches(h.live / "server.log", queued_cid, request_id)
        results["agentLog"] = parse_log_matches(h.live / "agent-m16-r19.log", queued_cid, request_id)

        # Management read shows queue/conflict terminal state without credentials.
        calls_cmd = h.cli("calls-list-after-revoke", admin, "ctl", "--url", h.base,
                          "calls", "list", "--workspace", h.workspace, "--include-queue")
        calls_json = json.loads(calls_cmd.stdout)
        target_entry = next((c for c in calls_json.get("calls", []) if c.get("callId") == queued_cid), None)
        results["callsListAfterRevoke"] = {
            "exit": calls_cmd.returncode,
            "callCount": len(calls_json.get("calls", [])),
            "entry": target_entry,
            "counts": calls_json.get("counts"),
        }
        locks_cmd = h.cli("locks-after-revoke", admin, "ctl", "--url", h.base,
                          "workspaces", "locks", "--id", h.workspace)
        locks_json = json.loads(locks_cmd.stdout)
        results["locksAfterRevoke"] = {
            "exit": locks_cmd.returncode,
            "counts": locks_json.get("counts"),
            "queuedCallHeld": any(l.get("callId") == queued_cid for l in locks_json.get("leases", [])),
        }

        # Eligibility without resource permission: a different valid calls:read
        # admin and a different valid MCP business account can call, but must
        # not read the revoked call/result. Missing identity remains 401.
        h.login("admin-other", "admin", ("--calls-read-only", "--client-id", "meadeo-ctl-ro"),
                account_key="admin_other")
        admin_other = h.live / "admin-other"
        admin_other_token = h.client_token(admin_other, role="admin")
        admin_token = h.client_token(admin, role="admin")
        status_no_auth, _ = h.http_request("GET", f"/api/v1/calls/{queued_cid}")
        status_other_call, other_call_body = h.http_request("GET", f"/api/v1/calls/{queued_cid}",
                                                            token=admin_other_token)
        status_other_list, other_list_body = h.http_request("GET", f"/api/v1/calls?includeQueue=0&workspace={h.workspace}",
                                                            token=admin_other_token)
        status_other_global, other_global_body = h.http_request("GET", "/api/v1/calls?includeQueue=1",
                                                                token=admin_other_token)
        status_manager_call, manager_call_body = h.http_request("GET", f"/api/v1/calls/{queued_cid}",
                                                                token=admin_token)
        results["authChecks"] = {
            "missingIdentityCalls": {"status": status_no_auth},
            "otherEligibleSubjectCall": {"status": status_other_call,
                                         "error": other_call_body.get("error") if isinstance(other_call_body, dict) else None},
            "otherEligibleSubjectWorkspaceList": {"status": status_other_list,
                                                  "error": other_list_body.get("error") if isinstance(other_list_body, dict) else None},
            "otherEligibleSubjectGlobalList": {"status": status_other_global,
                                               "error": other_global_body.get("error") if isinstance(other_global_body, dict) else None},
            "managerCallAfterRevoke": {"status": status_manager_call,
                                       "error": manager_call_body.get("error") if isinstance(manager_call_body, dict) else None},
        }
        h.login("client-other", "client", ("--files-read", "--files-write", "--process-exec", "--calls-read"),
                account_key="member_other")
        client_other = h.live / "client-other"
        other_device = h.setup_device_for(client_other, h.live / "agent-other", h.live / "ws-other", label="queue-other")
        h.setup_context(client_other, adapter_id="host-queue-other", host_user="queue-host-other",
                        host_space="queue-space-other", target_device=other_device["deviceId"],
                        target_workspace=other_device["workspaceId"], shared_paths=())
        _, other_mcp_reply = h.rpc(client_other, "get_tool_result", {"call_id": queued_cid}, record=False)
        other_mcp_payload = status_of(h, other_mcp_reply)
        _, owner_mcp_reply = h.rpc(client, "get_tool_result", {"call_id": queued_cid}, record=False)
        owner_mcp_payload = status_of(h, owner_mcp_reply)
        results["mcpAuthChecks"] = {
            "otherEligibleSubjectGetResult": {"code": other_mcp_payload.get("code"),
                                               "state": other_mcp_payload.get("state")},
            "ownerAfterRevokeGetResult": {"code": owner_mcp_payload.get("code"),
                                          "state": owner_mcp_payload.get("state")},
        }

        # Let the pre-existing holder finish and record lease terminal state.
        wait_until(lambda: not h.db_query(
            "SELECT 1 FROM workspace_write_leases WHERE call_id=? AND state IN ('active','quarantine','unknown')",
            (holder_cid,)), 12, interval=0.25)
        results["holderLeaseFinal"] = h.db_query(
            "SELECT state,release_reason,released_at FROM workspace_write_leases WHERE call_id=?", (holder_cid,))
        results["holderCallFinal"] = h.db_query(
            "SELECT state,error FROM call_details WHERE call_id=?", (holder_cid,))
        results["workspaceState"] = h.db_query(
            "SELECT status,revision FROM workspaces WHERE workspace_id=?", (h.workspace,))
        results["workspaceDrains"] = h.db_query(
            "SELECT workspace_id,generation,device_id,epoch,proof FROM workspace_drains WHERE workspace_id=?",
            (h.workspace,))

        h.summary["results"] = results
        queued_state = results["terminalQueueAfterRevoke"]
        before_obs = results["fileBeforeQueue"]
        after_obs = results["fileAfterRevoke"]
        auth = results["authChecks"]
        mcp_auth = results["mcpAuthChecks"]
        checks = {
            "holder_lease_acquired": bool(active_lease),
            "queued_created": bool(queued_cid) and results["queuedSubmission"].get("state") in ("queued", "running", "succeeded"),
            "queued_state_before_revoke": bool(results["queueSnapshotBeforeRevoke"])
                and results["queueSnapshotBeforeRevoke"][0].get("queue_state") == "queued"
                and results["queueSnapshotBeforeRevoke"][0].get("started_at") is None
                and results["queueSnapshotBeforeRevoke"][0].get("blocked_on") is not None,
            "no_permit_before_revoke": results["permitCountBeforeRevoke"] == 0,
            "no_attempt_before_revoke": results["attemptCountBeforeRevoke"] == 0,
            "revoke_exit_zero": results["revoke"].get("exit") == 0 and results["revoke"].get("status") == "revoked",
            "queued_terminal_failed_not_sent": queued_state.get("call_state") == "failed"
                and queued_state.get("queue_state") == "revoked"
                and queued_state.get("error") == "management_revoked",
            "event_failed_not_sent": any(e["type"] == "failed" and e["delivery"] == "not_sent"
                                         for e in results["parsedEvents"])
                and not any(e["type"] in ("dispatching", "dispatched", "acknowledged", "succeeded")
                            for e in results["parsedEvents"]),
            "no_permit_after_revoke": results["permitCountAfterRevoke"] == 0,
            "no_dispatch_attempt_after_revoke": results["dispatchAttemptsAfterRevoke"] == [],
            "side_effect_not_confirmed": len(results["sideEffectAfterRevoke"]) == 1
                and results["sideEffectAfterRevoke"][0].get("receipt_state") == "intent"
                and results["sideEffectAfterRevoke"][0].get("target_after") is None,
            "target_file_unchanged": before_obs.get("exists") and after_obs.get("exists")
                and before_obs.get("sha256") == after_obs.get("sha256") == before_sha
                and before_obs.get("inode") == after_obs.get("inode")
                and before_obs.get("mtimeNs") == after_obs.get("mtimeNs"),
            "server_log_no_dispatch": not any(e.get("event") == "call.dispatch"
                                              for e in results["serverLog"].get("events", [])),
            "agent_log_never_received": results["agentLog"].get("callIdMatches", 0) == 0
                and results["agentLog"].get("requestIdMatches", 0) == 0,
            "management_list_visible_no_attempt": bool(target_entry)
                and target_entry.get("state") == "failed"
                and target_entry.get("error") == "management_revoked"
                and (target_entry.get("queue") or {}).get("state") == "revoked"
                and target_entry.get("dispatchAttempts") == 0
                and target_entry.get("attemptStates") == [],
            "no_held_lock_for_queued_call": results["locksAfterRevoke"].get("exit") == 0
                and results["locksAfterRevoke"].get("queuedCallHeld") is False,
            "missing_identity_401": auth["missingIdentityCalls"].get("status") == 401,
            "other_calls_read_subject_denied": auth["otherEligibleSubjectCall"].get("status") in (403, 404)
                and auth["otherEligibleSubjectCall"].get("error") in ("call_not_found", "resource_forbidden"),
            "other_subject_workspace_denied": auth["otherEligibleSubjectWorkspaceList"].get("status") in (403, 404)
                and auth["otherEligibleSubjectWorkspaceList"].get("error") in ("workspace_not_found", "resource_forbidden"),
            "other_subject_global_denied": auth["otherEligibleSubjectGlobalList"].get("status") == 403,
            "manager_result_denied_after_revoke": auth["managerCallAfterRevoke"].get("status") in (403, 404),
            "other_mcp_subject_cannot_read": mcp_auth["otherEligibleSubjectGetResult"].get("code") in
                ("call_not_found", "target_forbidden", "resource_forbidden", "workspace_forbidden"),
            "owner_cannot_read_after_revoke": mcp_auth["ownerAfterRevokeGetResult"].get("code") in
                ("call_not_found", "workspace_forbidden", "target_forbidden", "resource_forbidden",
                 "target_authorization_changed"),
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
