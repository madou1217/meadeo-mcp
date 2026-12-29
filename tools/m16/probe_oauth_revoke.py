#!/usr/bin/env python3
"""OAuth grant revocation with a queued write and an in-flight process lease."""
from __future__ import annotations

import hashlib
import json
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
    keys = ("call_id", "state", "code", "error", "path", "afterSha256", "process_state",
            "session_id", "pid", "pgid")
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


def file_observation(path: Path) -> dict:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return {"exists": False}
    raw = path.read_bytes()
    return {"exists": True, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "inode": stat.st_ino, "mtimeNs": stat.st_mtime_ns}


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
                                   "state": item.get("state")})
                except ValueError:
                    events.append({"event": "unparsed"})
            elif request_id and request_id in line:
                request_matches += 1
    return {"exists": True, "events": events, "callIdMatches": call_matches,
            "requestIdMatches": request_matches}


def count_events_after(path: Path, event: str, after: float) -> int:
    count = 0
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if item.get("event") == event and isinstance(item.get("at"), (int, float)) and item["at"] >= after:
                count += 1
    return count


def main() -> int:
    h = LiveHarness("r19-oauth-revoke")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        h.login("client-peer", "client", ("--calls-read", "--files-read", "--files-write", "--process-exec"))
        peer = h.live / "client-peer"
        owner_ctx = h.setup_context(client, adapter_id="host-oauth-owner", host_user="oauth-owner-user",
                                    host_space="oauth-owner-space", shared_paths=())
        peer_ctx = h.setup_context(peer, adapter_id="host-oauth-peer", host_user="oauth-peer-user",
                                   host_space="oauth-peer-space", target_device=h.device,
                                   target_workspace=h.workspace, shared_paths=())
        h.summary["contexts"] = {
            "owner": {k: owner_ctx.get(k) for k in ("contextId", "adapterId", "conversationId")},
            "peer": {k: peer_ctx.get(k) for k in ("contextId", "adapterId", "conversationId")},
        }
        results: dict = {}

        before_content = "oauth-before\n"
        before_sha = hashlib.sha256(before_content.encode()).hexdigest()
        rc, reply = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "oauth-target.txt",
            "content": before_content, "mode": "rewrite"}, "oauth-baseline-" + h.tag)
        baseline = status_of(h, reply)
        results["baselineWrite"] = {"exit": rc, **safe_call(baseline)}
        baseline_cid = baseline.get("call_id")
        ns_row = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (baseline_cid,))
        namespace = ns_row[0]["private_namespace"] if ns_row else None
        private_root = h.agent_home / "private" / "m16" / (namespace or "") / "root"
        target_path = private_root / "oauth-target.txt"
        effect_path = private_root / "oauth-holder-effect.txt"
        results["privateTargetSuffix"] = "private/m16/<namespace>/root/oauth-target.txt"
        results["fileBefore"] = file_observation(target_path)

        holder_script = (
            "import time\n"
            "time.sleep(16)\n"
            "open('oauth-holder-effect.txt','x').write('oauth-holder-once\\n')\n"
            "print('oauth-holder-done', flush=True)\n"
        )
        rc, reply = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", holder_script]),
            "run_timeout_ms": 30000, "timeout_ms": 500}, "oauth-holder-" + h.tag)
        holder = status_of(h, reply)
        holder_cid = holder.get("call_id")
        results["holderStart"] = {"exit": rc, **safe_call(holder)}
        lease_select = ("SELECT lock_key,state,device_epoch,lease_epoch,heartbeat_at,expires_at,call_id "
                        "FROM workspace_write_leases WHERE call_id=? AND state='active'")
        lease_before = wait_until(lambda: h.db_query(lease_select, (holder_cid,)), 6)
        results["leaseBeforeRevoke"] = lease_before

        queued_key = "oauth-queued-" + h.tag
        rc, reply = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "oauth-target.txt",
            "content": "must-not-write-after-oauth-revoke\n", "mode": "rewrite",
            "expected_sha256": before_sha}, queued_key, timeout=15)
        queued_payload = status_of(h, reply)
        queued_cid = queued_payload.get("call_id")
        results["queuedSubmission"] = {"exit": rc, **safe_call(queued_payload),
                                       "queue": queued_payload.get("queue")}
        results["queuedBeforeRevoke"] = h.db_query(
            "SELECT d.call_id,d.state AS call_state,d.error,d.message_id,d.epoch,"
            "q.state AS queue_state,q.blocked_on,q.started_at,q.finished_at "
            "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=?",
            (queued_cid,))
        results["queuedPermitsBefore"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["queuedAttemptsBefore"] = h.db_query(
            "SELECT count(*) AS n FROM dispatch_attempts WHERE call_id=?", (queued_cid,))[0]["n"]

        revoked_token = h.client_token(client)
        revoke = h.cli("oauth-revoke", client, "auth", "revoke", "--url", h.base)
        try:
            revoke_body = json.loads(revoke.stdout)
        except ValueError:
            revoke_body = {}
        results["oauthRevoke"] = {
            "exit": revoke.returncode,
            "revokedLocally": revoke_body.get("revokedLocally"),
            "role": revoke_body.get("role"),
            "scope": revoke_body.get("scope"),
        }
        revoked_at = time.time()

        def queued_terminal():
            rows = h.db_query(
                "SELECT d.call_id,d.state AS call_state,d.error,d.message_id,d.epoch,"
                "q.state AS queue_state,q.blocked_on,q.started_at,q.finished_at,q.error AS queue_error "
                "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=?",
                (queued_cid,))
            return rows[0] if rows and rows[0]["call_state"] in ("failed", "succeeded", "reconciling", "unknown") else None

        results["queuedTerminal"] = wait_until(queued_terminal, 8) or {}
        results["queuedEvents"] = h.db_query(
            "SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id=? ORDER BY e.seq", (queued_cid,))
        parsed_events = []
        for event in results["queuedEvents"]:
            detail = {}
            if event.get("detail"):
                try:
                    detail = json.loads(event["detail"])
                except ValueError:
                    detail = {}
            parsed_events.append({"seq": event["seq"], "type": event["type"],
                                  "detailKeys": sorted(detail.keys()), "error": detail.get("error"),
                                  "delivery": detail.get("delivery")})
        results["parsedQueuedEvents"] = parsed_events
        results["queuedPermitsAfter"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["queuedAttemptsAfter"] = h.db_query(
            "SELECT state,message_id,sent_at,error FROM dispatch_attempts WHERE call_id=?", (queued_cid,))
        results["queuedSideEffects"] = h.db_query(
            "SELECT receipt_state,target_before,target_after FROM call_side_effects WHERE call_id=?",
            (queued_cid,))
        results["fileAfterQueuedRevoke"] = file_observation(target_path)
        request_row = h.db_query("SELECT request_id FROM call_details WHERE call_id=?", (queued_cid,))
        request_id = request_row[0]["request_id"] if request_row else None
        results["serverLog"] = parse_log_matches(h.live / "server.log", queued_cid, request_id)
        results["agentLog"] = parse_log_matches(h.live / "agent-m16-r19.log", queued_cid, request_id)

        # Let any heartbeat already in flight at revocation settle, then verify
        # the active lease does not advance across multiple heartbeat periods.
        time.sleep(0.8)
        results["leaseAfterRevokeSettled"] = h.db_query(lease_select, (holder_cid,))
        time.sleep(3.2)
        results["leaseDuringRevoked"] = h.db_query(lease_select, (holder_cid,))
        results["holderDuringRevoked"] = h.db_query(
            "SELECT state,error,message_id FROM call_details WHERE call_id=?", (holder_cid,))
        results["holderEffectDuring"] = file_observation(effect_path)
        results["holderFinalEventsDuring"] = h.db_query(
            "SELECT e.seq,e.type FROM events e WHERE e.call_id=? AND e.type='process_final'", (holder_cid,))

        # Revoked bearer token must be rejected at the service (not just locally).
        body, headers = h.prepare_mcp(client, "get_tool_result", {"call_id": holder_cid})
        raw_status, raw_reply = h.post_mcp(client, body, headers, token=revoked_token, timeout=10)
        results["revokedBearer"] = {
            "status": raw_status,
            "error": raw_reply.get("error") if isinstance(raw_reply, dict) else None,
            "code": raw_reply.get("code") if isinstance(raw_reply, dict) else None,
        }

        # A different trusted conversation (same business account, valid grant)
        # and a missing identity must not receive the revoked owner's results.
        _, peer_queued_reply = h.rpc(peer, "get_tool_result", {"call_id": queued_cid}, record=False)
        peer_queued = status_of(h, peer_queued_reply)
        _, peer_holder_reply = h.rpc(peer, "get_tool_result", {"call_id": holder_cid}, record=False)
        peer_holder = status_of(h, peer_holder_reply)
        no_auth_status, no_auth_body = h.http_request("GET", f"/api/v1/calls/{queued_cid}")
        results["afterRevokeAccess"] = {
            "peerQueued": {"code": peer_queued.get("code"), "state": peer_queued.get("state")},
            "peerHolder": {"code": peer_holder.get("code"), "state": peer_holder.get("state")},
            "missingIdentity": {"status": no_auth_status,
                                "error": no_auth_body.get("error") if isinstance(no_auth_body, dict) else None},
        }

        # The already-dispatched process keeps running under its original
        # ownership and finishes once; its lease must then be released.
        results["holderLeaseFinal"] = wait_until(
            lambda: [row for row in h.db_query(
                "SELECT state,release_reason,released_at FROM workspace_write_leases WHERE call_id=?",
                (holder_cid,)) if row.get("state") in ("released", "expired", "revoked", "unknown", "quarantine")], 18)
        results["holderTerminal"] = h.db_query(
            "SELECT state,error,message_id FROM call_details WHERE call_id=?", (holder_cid,))
        results["holderProcessEvents"] = h.db_query(
            "SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id=? AND e.type='process_final' ORDER BY e.seq", (holder_cid,))
        parsed_process_final = []
        for event in results["holderProcessEvents"]:
            try:
                detail = json.loads(event.get("detail") or "{}")
            except ValueError:
                detail = {}
            parsed_process_final.append({k: detail.get(k) for k in
                                         ("process_state", "exit_code", "signal", "group_gone", "code")})
        results["parsedHolderProcessFinal"] = parsed_process_final
        results["holderEffect"] = file_observation(effect_path)
        results["holderEffectAfter"] = file_observation(effect_path)
        results["holderPermits"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (holder_cid,))[0]["n"]
        results["holderAttempts"] = h.db_query(
            "SELECT state,error,sent_at,receipt_at FROM dispatch_attempts WHERE call_id=?", (holder_cid,))
        holder_request = h.db_query("SELECT request_id FROM call_details WHERE call_id=?", (holder_cid,))
        holder_request_id = holder_request[0]["request_id"] if holder_request else None
        results["holderServerLog"] = parse_log_matches(h.live / "server.log", holder_cid, holder_request_id)
        results["holderAgentLog"] = parse_log_matches(h.live / "agent-m16-r19.log", holder_cid, holder_request_id)
        results["heartbeatsAfterRevoke"] = count_events_after(h.live / "server.log", "device.heartbeat", revoked_at)
        results["disconnectsAfterRevoke"] = count_events_after(h.live / "server.log", "device.disconnected", revoked_at)
        results["activeLeasesFinal"] = h.db_query(
            "SELECT lock_key,state,call_id FROM workspace_write_leases "
            "WHERE workspace_id=? AND state IN ('active','quarantine','unknown')", (h.workspace,))

        calls_cmd = h.cli("calls-list-oauth-revoke", admin, "ctl", "--url", h.base,
                          "calls", "list", "--workspace", h.workspace, "--include-queue")
        calls_json = json.loads(calls_cmd.stdout)
        entry = next((c for c in calls_json.get("calls", []) if c.get("callId") == queued_cid), None)
        locks_cmd = h.cli("locks-oauth-revoke", admin, "ctl", "--url", h.base,
                          "workspaces", "locks", "--id", h.workspace)
        locks_json = json.loads(locks_cmd.stdout)
        results["adminView"] = {
            "callsExit": calls_cmd.returncode,
            "locksExit": locks_cmd.returncode,
            "queuedEntry": entry,
            "locksCounts": locks_json.get("counts"),
            "credentialFields": any(term in (calls_cmd.stdout + locks_cmd.stdout).lower()
                                    for term in ("token", "secret", "password", "cookie")),
        }
        h.summary["results"] = results

        lease_before_row = (results.get("leaseBeforeRevoke") or [{}])[0]
        lease_settled_row = (results.get("leaseAfterRevokeSettled") or [{}])[0]
        lease_during_row = (results.get("leaseDuringRevoked") or [{}])[0]
        lease_final_row = (results.get("holderLeaseFinal") or [{}])[0]
        queued_term = results.get("queuedTerminal") or {}
        holder_term = (results.get("holderTerminal") or [{}])[0]
        before_obs = results.get("fileBefore") or {}
        after_obs = results.get("fileAfterQueuedRevoke") or {}
        queued_side_effects = results.get("queuedSideEffects") or []
        holder_attempts = results.get("holderAttempts") or []
        holder_process_final = results.get("parsedHolderProcessFinal") or []
        checks = {
            "holder_lease_acquired": bool(lease_before_row) and lease_before_row.get("state") == "active",
            "queued_before_revoke_no_permit_no_attempt": (
                bool(results.get("queuedBeforeRevoke"))
                and results["queuedBeforeRevoke"][0].get("queue_state") == "queued"
                and results["queuedBeforeRevoke"][0].get("started_at") is None
                and results["queuedPermitsBefore"] == 0 and results["queuedAttemptsBefore"] == 0),
            "oauth_revoke_exit_zero": results["oauthRevoke"].get("exit") == 0
                and results["oauthRevoke"].get("revokedLocally") is True,
            "queued_terminal_authorization_revoked": (
                queued_term.get("call_state") == "failed"
                and queued_term.get("error") == "authorization_revoked"
                and queued_term.get("queue_state") in ("failed", "cancelled", "revoked")
                and queued_term.get("message_id") is None and queued_term.get("epoch") is None),
            "queued_never_dispatched_zero_side_effect": (
                not any(e["type"] in ("dispatching", "dispatched", "acknowledged", "succeeded")
                        for e in parsed_events)
                and results["queuedPermitsAfter"] == 0
                and results["queuedAttemptsAfter"] == []
                and len(queued_side_effects) <= 1
                and all(row.get("receipt_state") == "intent"
                        and row.get("target_before") is None and row.get("target_after") is None
                        for row in queued_side_effects)),
            "target_file_unchanged": (
                before_obs.get("exists") and after_obs.get("exists")
                and before_obs.get("sha256") == after_obs.get("sha256") == before_sha
                and before_obs.get("inode") == after_obs.get("inode")
                and before_obs.get("mtimeNs") == after_obs.get("mtimeNs")),
            "server_log_no_dispatch": not any(e.get("event") == "call.dispatch"
                                              for e in results["serverLog"].get("events", [])),
            "agent_log_never_received_queued": results["agentLog"].get("callIdMatches", 0) == 0
                and results["agentLog"].get("requestIdMatches", 0) == 0,
            "active_lease_not_renewed_after_revoke": (
                bool(lease_during_row) and lease_during_row.get("state") == "active"
                and bool(lease_settled_row) and lease_settled_row.get("state") == "active"
                and lease_during_row.get("expires_at") == lease_settled_row.get("expires_at")
                and lease_during_row.get("heartbeat_at") == lease_settled_row.get("heartbeat_at")
                and results["holderDuringRevoked"]
                and results["holderDuringRevoked"][0].get("state") == "succeeded"
                and results["holderEffectDuring"].get("exists") is False
                and results["holderFinalEventsDuring"] == []
                and results["heartbeatsAfterRevoke"] >= 2
                and results["disconnectsAfterRevoke"] == 0),
            "revoked_bearer_rejected_401": results["revokedBearer"].get("status") == 401,
            "peer_conversation_cannot_read_queued_or_holder": (
                results["afterRevokeAccess"]["peerQueued"].get("code") in
                ("call_not_found", "resource_forbidden", "target_forbidden", "not_found")
                and results["afterRevokeAccess"]["peerHolder"].get("code") in
                ("call_not_found", "resource_forbidden", "target_forbidden", "not_found")),
            "missing_identity_401": results["afterRevokeAccess"]["missingIdentity"].get("status") == 401,
            "holder_dispatched_once_and_finished": (
                results["holderPermits"] == 1
                and len(holder_attempts) == 1
                and holder_attempts[0].get("state") in ("sending", "sent", "receipt")
                and not holder_attempts[0].get("error")
                and sum(1 for e in results["holderServerLog"].get("events", [])
                        if e.get("event") == "call.dispatch") == 1
                and sum(1 for e in results["holderAgentLog"].get("events", [])
                        if e.get("event") == "agent.receive") == 1
                and holder_term.get("state") == "succeeded"
                and len(holder_process_final) == 1
                and holder_process_final[0].get("process_state") == "exited"
                and holder_process_final[0].get("exit_code") == 0
                and holder_process_final[0].get("signal") is None
                and holder_process_final[0].get("group_gone") is True),
            "holder_single_effect_observed": (
                results["holderEffect"].get("exists") is True
                and results["holderEffect"].get("size") == len("oauth-holder-once\n")
                and results["holderEffect"].get("sha256")
                    == hashlib.sha256(b"oauth-holder-once\n").hexdigest()
                and results["holderEffectAfter"] == results["holderEffect"]),
            "no_permanent_lease_after_holder": (
                not results["activeLeasesFinal"]
                and lease_final_row.get("state") == "released"
                and lease_final_row.get("release_reason") in ("process_final", "call_succeeded")),
            "admin_view_clean_no_credentials": (
                results["adminView"].get("callsExit") == 0
                and results["adminView"].get("locksExit") == 0
                and not results["adminView"].get("credentialFields")
                and bool(results["adminView"].get("queuedEntry"))
                and results["adminView"]["queuedEntry"].get("error") == "authorization_revoked"
                and results["adminView"]["locksCounts"].get("heldLocks") == 0),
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
