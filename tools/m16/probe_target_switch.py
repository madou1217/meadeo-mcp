#!/usr/bin/env python3
"""Real-service probe for target confirmation CAS, switching and cross-account refusal.

The WebAuthn authenticator used here is the explicit ``fmt=none`` software
fixture from harness.py. It exercises protocol plumbing only and is not
evidence of a real platform user confirmation.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys
import threading
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY, save_json


ERROR_CODES = (
    "target_confirmation_principal_mismatch", "target_principal_mismatch",
    "target_version_conflict", "target_challenge_used", "target_challenge_expired",
    "target_mismatch", "target_forbidden", "target_changed", "target_permission_denied",
    "resource_forbidden", "call_not_found", "workspace_not_found",
)


def error_code(text: str) -> str:
    for code in sorted(ERROR_CODES, key=len, reverse=True):
        if code in text:
            return code
    match = re.search(r"HTTP (\d{3})", text)
    if match:
        return "http_" + match.group(1)
    return "refused"


def decode_mcp(status: int, decoded) -> dict:
    if isinstance(decoded, dict):
        if "error" in decoded:
            err = decoded.get("error") or {}
            if isinstance(err, dict):
                data = err.get("data") if isinstance(err.get("data"), dict) else {}
                return {"status": status, "isError": True,
                        "code": data.get("code") or err.get("message")}
            return {"status": status, "isError": True, "code": str(err)}
        if "result" in decoded:
            result = decoded.get("result") or {}
            payload = result.get("structuredContent") or {}
            return {"status": status, "isError": bool(result.get("isError")),
                    "code": payload.get("code"), "payload": payload}
    return {"status": status, "isError": True, "code": "unparsed_response"}


def safe_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        return {}
    keys = ("call_id", "state", "code", "error", "path", "afterSha256", "beforeSha256",
            "idempotencyReused", "deviceId", "workspaceId", "content", "version",
            "permissions", "sharedPaths", "confirmedByHostUser")
    return {key: payload[key] for key in keys if key in payload}


def call_outcome(h: LiveHarness, home: Path, name: str, args: dict, key: str | None = None,
                 timeout: float = 30) -> dict:
    rc, reply = h.rpc(home, name, args, key, timeout=timeout, record=False)
    decoded = decode_mcp(200 if isinstance(reply, dict) and "result" in reply else 0, reply)
    return {"exit": rc, "code": decoded.get("code"), "isError": decoded.get("isError", False),
            "payload": safe_payload(decoded.get("payload") or {})}


def wait_terminal(h: LiveHarness, home: Path, call_id: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        outcome = call_outcome(h, home, "get_tool_result", {"call_id": call_id}, timeout=8)
        last = outcome.get("payload") or {"code": outcome.get("code")}
        if last.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            return last
        time.sleep(0.15)
    return last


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
        raw = path.read_bytes()
    except FileNotFoundError:
        return {"exists": False}
    return {"exists": True, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "inode": stat.st_ino, "mtimeNs": stat.st_mtime_ns}


def log_call_matches(path: Path, call_id: str) -> int:
    if not path.exists() or not call_id:
        return 0
    count = 0
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if call_id in line:
                count += 1
    return count


def safe_target(body: dict) -> dict:
    return {key: body.get(key) for key in
            ("version", "deviceId", "workspaceId", "permissions", "sharedPaths", "confirmedByHostUser")
            if key in body}


def challenge_cli(h: LiveHarness, label: str, home: Path, device: str, workspace: str,
                  expected_version: int) -> tuple[dict, dict]:
    proc = h.cli(label, home, "host", "challenge", "--url", h.base, "--device", device,
                 "--workspace", workspace, "--expected-version", str(expected_version), record=False)
    body = json.loads(proc.stdout)
    safe = {key: body.get(key) for key in
            ("challengeId", "webauthnChallengeId", "currentVersion", "deviceId", "workspaceId",
             "permissions", "snapshotDigest") if key in body}
    safe["exit"] = proc.returncode
    return body, safe


def assertion_wrapper(authenticator, challenge: dict) -> dict:
    return {"webauthnAssertion": authenticator.assertion(challenge["webauthn"]["challenge"]),
            "webauthnChallengeId": challenge["webauthnChallengeId"],
            "controlToken": challenge["controlToken"]}


def confirm_cli(h: LiveHarness, label: str, home: Path, challenge: dict,
                expected_version: int, wrapper: dict) -> dict:
    path = home / "private" / ("target-assertion-" + label + ".json")
    save_json(path, wrapper)
    try:
        proc = h.cli(label, home, "host", "confirm", "--url", h.base,
                     "--challenge-id", challenge["challengeId"],
                     "--expected-version", str(expected_version),
                     "--assertion-file", path, ok=False, record=False)
    finally:
        path.unlink(missing_ok=True)
    if proc.returncode == 0:
        try:
            body = json.loads(proc.stdout)
        except ValueError:
            body = {}
        return {"exit": 0, "ok": True, "target": safe_target(body)}
    return {"exit": proc.returncode, "ok": False,
            "code": error_code(proc.stderr + "\n" + proc.stdout),
            "stderrBytes": len(proc.stderr.encode("utf-8", "replace"))}


def raw_confirm_with_token(h: LiveHarness, home: Path, challenge: dict, expected_version: int,
                           wrapper: dict, token: str) -> dict:
    from meadeo_mcp import host_adapter
    from meadeo_mcp.server.state import open_home
    raw = json.dumps({"challengeId": challenge["challengeId"],
                      "expectedVersion": expected_version,
                      "webauthnChallengeId": wrapper["webauthnChallengeId"],
                      "controlToken": wrapper["controlToken"],
                      "webauthnAssertion": wrapper["webauthnAssertion"]},
                     separators=(",", ":"), sort_keys=True).encode()
    with open_home(home, "client") as opened:
        headers = host_adapter.sign_headers(opened, "POST", "/api/v1/host/targets/confirm", raw,
                                            target_version=expected_version, origin=h.base)
    status, decoded = h.http_request("POST", "/api/v1/host/targets/confirm", raw,
                                     headers=headers, token=token)
    code = None
    if isinstance(decoded, dict):
        code = decoded.get("error") or decoded.get("code")
    return {"status": status, "code": code, "isError": status != 200}


def raw_mcp_with_token(h: LiveHarness, signer_home: Path, token: str, name: str,
                       args: dict, key: str | None = None) -> dict:
    body, headers = h.prepare_mcp(signer_home, name, args, key=key or "")
    status, decoded = h.post_mcp(None, body, headers, token=token)
    result = decode_mcp(status, decoded)
    return {"status": status, "code": result.get("code"), "isError": result.get("isError"),
            "payload": safe_payload(result.get("payload") or {})}


def main() -> int:
    h = LiveHarness("r19-target-switch")
    ok = False
    h.add_account("member_other", username="target-other", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="local")
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        results = {}

        # A second, fully valid business account with its own device/workspace.
        h.login("client-other", "client",
                ("--calls-read", "--files-read", "--files-write", "--process-exec"),
                account_key="member_other")
        client_other = h.live / "client-other"
        other_device = h.setup_device_for(client_other, h.live / "agent-other",
                                          h.live / "ws-other", label="target-other")
        other_ctx = h.setup_context(client_other, adapter_id="host-target-other",
                                    host_user="target-host-other", host_space="target-space-other",
                                    target_device=other_device["deviceId"],
                                    target_workspace=other_device["workspaceId"], shared_paths=())
        _, reply_other = h.rpc(client_other, "write_file", {
            "deviceId": other_device["deviceId"], "workspaceId": other_device["workspaceId"],
            "path": "other-owned.txt", "content": "other-owned\n", "mode": "rewrite"},
            "target-other-baseline", record=False)
        other_payload = h.payload(reply_other) or {}
        results["otherBaseline"] = safe_payload(other_payload)
        results["otherBaselineTerminal"] = wait_terminal(h, client_other,
                                                         other_payload.get("call_id")) if other_payload.get("call_id") else {}

        # A second workspace on the primary device, owned by the primary account.
        workspace_b_path = h.live / "ws-target-b"
        (workspace_b_path / "shared").mkdir(mode=0o700, parents=True)
        (workspace_b_path / "seed.txt").write_text("seed-target-b\n")
        (workspace_b_path / "shared" / "anchor.txt").write_text("shared-anchor-b\n")
        added_b = h.cli("workspace-add-target-b", admin, "ctl", "--url", h.base,
                        "workspaces", "add", "--device", h.device, "--path", workspace_b_path,
                        "--label", "target-switch-b", "--permissions", "read,write,exec")
        workspace_b = json.loads(added_b.stdout)["workspaceId"]
        h.cli("workspace-confirm-root-target-b", admin, "ctl", "--url", h.base,
              "workspaces", "confirm-root", "--id", workspace_b)
        results["workspaceB"] = workspace_b

        ctx_owner = h.setup_context(client, adapter_id="host-target-owner",
                                    host_user="target-host-owner", host_space="target-space-owner",
                                    shared_paths=())
        observer_home = h.clone_client("target-observer")
        ctx_observer = h.setup_context(observer_home, adapter_id="host-target-observer",
                                       host_user="target-host-owner", host_space="target-space-owner",
                                       shared_paths=())
        h.summary["contexts"] = {
            "owner": {k: ctx_owner.get(k) for k in ("contextId", "adapterId", "conversationId")},
            "observer": {k: ctx_observer.get(k) for k in ("contextId", "adapterId", "conversationId")},
            "otherAccount": {k: other_ctx.get(k) for k in ("contextId", "adapterId", "conversationId")},
        }
        results["targetBefore"] = {
            "owner": h.db_query("SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
                                (ctx_owner["contextId"],)),
            "observer": h.db_query("SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
                                   (ctx_observer["contextId"],)),
        }

        # Baseline private file in owner context.
        before_content = "owner-before\n"
        before_sha = hashlib.sha256(before_content.encode()).hexdigest()
        _, reply_base = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "target-switch.txt",
            "content": before_content, "mode": "rewrite"}, "target-owner-baseline", record=False)
        base_payload = h.payload(reply_base) or {}
        base_cid = base_payload.get("call_id")
        results["ownerBaselineWrite"] = safe_payload(base_payload)
        results["ownerBaselineTerminal"] = wait_terminal(h, client, base_cid) if base_cid else {}
        ns_rows = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (base_cid,))
        owner_namespace = ns_rows[0]["private_namespace"] if ns_rows else ""
        owner_private_file = h.agent_home / "private" / "m16" / owner_namespace / "root" / "target-switch.txt"
        results["ownerFileBeforeSwitch"] = file_observation(owner_private_file)

        # Account B with valid OAuth/device/context cannot act in A's conversation.
        token_other = h.client_token(client_other)
        results["otherTokenInOwnerContext"] = raw_mcp_with_token(
            h, client, token_other, "read_file",
            {"deviceId": other_device["deviceId"], "workspaceId": other_device["workspaceId"],
             "path": "other-owned.txt"})
        results["otherTokenWriteInOwnerContext"] = raw_mcp_with_token(
            h, client, token_other, "write_file",
            {"deviceId": other_device["deviceId"], "workspaceId": other_device["workspaceId"],
             "path": "should-not-write.txt", "content": "denied\n", "mode": "rewrite"},
            key="target-cross-account-write-" + h.tag)
        results["ownerWriteCallCountAfterCrossDenied"] = h.db_query(
            "SELECT count(*) AS n FROM m16_calls WHERE context_id=? AND tool='write_file'",
            (ctx_owner["contextId"],))[0]["n"]
        results["otherContextReadsOwnerTarget"] = call_outcome(
            h, client_other, "read_file",
            {"deviceId": h.device, "workspaceId": h.workspace, "path": "target-switch.txt"})

        # Same account, wrong project: explicitly rejected, no silent second context.
        results["sameAccountWrongProject"] = raw_mcp_with_token(
            h, client, h.client_token(client), "write_file",
            {"deviceId": h.device, "workspaceId": workspace_b,
             "path": "wrong-project.txt", "content": "denied\n", "mode": "rewrite"},
            key="target-wrong-project-" + h.tag)
        results["targetsAfterWrongProject"] = h.db_query(
            "SELECT context_id,version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_owner["contextId"],))
        results["wrongProjectCallRows"] = h.db_query(
            "SELECT count(*) AS n FROM m16_calls WHERE context_id=? AND workspace_id=?",
            (ctx_owner["contextId"], workspace_b))

        # Cross-account confirmation attempt with A's signed context and B's valid OAuth token.
        cross_challenge, cross_safe = challenge_cli(
            h, "cross-challenge", client, h.device, workspace_b, 1)
        results["crossAccountChallenge"] = cross_safe
        owner_auth = h.authenticators[ctx_owner["contextId"]]
        cross_wrapper = assertion_wrapper(owner_auth, cross_challenge)
        results["crossAccountConfirm"] = raw_confirm_with_token(
            h, client, cross_challenge, 1, cross_wrapper, token_other)
        results["crossAccountChallengeState"] = h.db_query(
            "SELECT used_at FROM host_webauthn_challenges WHERE challenge_id=?",
            (cross_challenge["webauthnChallengeId"],))
        results["ownerTargetAfterCrossAttempt"] = h.db_query(
            "SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_owner["contextId"],))

        # Stop the primary agent, submit a real queued write, then switch target.
        epoch_before = h.db_query("SELECT epoch FROM device_channels WHERE device_id=?", (h.device,))
        epoch_before = epoch_before[0]["epoch"] if epoch_before else 0
        h.stop(h.agent_proc)
        time.sleep(0.6)
        queued_key = "target-switch-queued-" + h.tag
        queued_outcome = call_outcome(h, client, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "target-switch.txt",
            "content": "should-not-commit-after-switch\n", "mode": "rewrite",
            "expected_sha256": before_sha}, queued_key, timeout=12)
        results["queuedSubmission"] = queued_outcome
        queued_cid = queued_outcome.get("payload", {}).get("call_id")
        if queued_cid:
            wait_until(lambda: (h.db_query(
                "SELECT q.state,d.message_id,d.state AS call_state FROM call_queue q "
                "JOIN call_details d USING(call_id) WHERE q.call_id=?", (queued_cid,)) or [{}])[0].get("state") == "queued",
                3)
        results["queuedSnapshot"] = h.db_query(
            "SELECT d.call_id,d.state AS call_state,d.message_id,d.epoch,d.wire_revision,"
            "q.state AS queue_state,q.started_at,q.finished_at,q.blocked_on,q.error AS queue_error "
            "FROM call_details d JOIN call_queue q USING(call_id) WHERE d.call_id=?", (queued_cid,))
        results["queuedPermitCount"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["queuedAttemptCount"] = h.db_query(
            "SELECT count(*) AS n FROM dispatch_attempts WHERE call_id=?", (queued_cid,))[0]["n"]
        results["ownerFileBeforeSwitch"] = file_observation(owner_private_file)
        queued_request = h.db_query("SELECT request_id FROM call_details WHERE call_id=?", (queued_cid,))
        queued_request_id = queued_request[0]["request_id"] if queued_request else ""

        stale_challenge, stale_safe = challenge_cli(
            h, "stale-challenge", client, h.device, h.workspace, 1)
        results["staleChallenge"] = stale_safe
        switch_challenge, switch_safe = challenge_cli(
            h, "switch-challenge", client, h.device, workspace_b, 1)
        results["switchChallenge"] = switch_safe

        # Make both assertions before the switch so the stale challenge remains cryptographically valid.
        stale_wrapper = assertion_wrapper(owner_auth, stale_challenge)
        switch_wrapper = assertion_wrapper(owner_auth, switch_challenge)
        switch_result = confirm_cli(h, "switch-confirm", client, switch_challenge, 1, switch_wrapper)
        results["switchConfirm"] = switch_result
        results["staleConfirmAfterSwitch"] = confirm_cli(
            h, "stale-confirm-after-switch", client, stale_challenge, 1, stale_wrapper)
        reused_wrapper = assertion_wrapper(owner_auth, switch_challenge)
        results["reusedConfirmAfterSwitch"] = confirm_cli(
            h, "reused-confirm-after-switch", client, switch_challenge, 2, reused_wrapper)

        results["ownerTargetAfterSwitch"] = h.db_query(
            "SELECT version,workspace_id,device_id FROM conversation_targets WHERE context_id=?",
            (ctx_owner["contextId"],))
        results["ownerTargetHistory"] = h.db_query(
            "SELECT version,workspace_id FROM target_history WHERE context_id=? ORDER BY version",
            (ctx_owner["contextId"],))
        results["observerTargetAfterSwitch"] = h.db_query(
            "SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_observer["contextId"],))

        def terminal_queued_row():
            rows = h.db_query(
                "SELECT d.state AS call_state,d.error,d.message_id,q.state AS queue_state,q.error AS queue_error "
                "FROM call_details d JOIN call_queue q USING(call_id) WHERE d.call_id=?", (queued_cid,))
            return rows[0] if rows and rows[0].get("call_state") in ("failed", "succeeded", "reconciling", "unknown") else None

        results["queuedAfterSwitch"] = wait_until(terminal_queued_row, 5) or {}
        results["queuedPermitCountAfterSwitch"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["queuedAttemptsAfterSwitch"] = h.db_query(
            "SELECT state,message_id,error FROM dispatch_attempts WHERE call_id=?", (queued_cid,))
        results["queuedSideEffectAfterSwitch"] = h.db_query(
            "SELECT receipt_state,target_after FROM call_side_effects WHERE call_id=?", (queued_cid,))
        results["queuedEventsAfterSwitch"] = h.db_query(
            "SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id=? ORDER BY e.seq", (queued_cid,))
        results["ownerFileAfterSwitch"] = file_observation(owner_private_file)

        # Restart the agent so the terminated queue is observed after reconnect.
        restarted_log = h.live / "agent-restarted.log"
        restarted = h.start("agent-restarted", [PY, "-m", "meadeo_mcp", "--home", h.agent_home,
                                                 "agent", "run"], restarted_log)
        results["agentRestartedOnline"] = bool(wait_until(
            lambda: (h.db_query("SELECT epoch FROM device_channels WHERE device_id=?", (h.device,)) or [{}])[0].get("epoch", 0) > epoch_before,
            20))
        time.sleep(1.2)
        results["queuedAfterReconnect"] = h.db_query(
            "SELECT d.state AS call_state,d.error,q.state AS queue_state,q.error AS queue_error "
            "FROM call_details d JOIN call_queue q USING(call_id) WHERE d.call_id=?", (queued_cid,))
        results["queuedPermitCountAfterReconnect"] = h.db_query(
            "SELECT count(*) AS n FROM call_send_permits WHERE call_id=?", (queued_cid,))[0]["n"]
        results["queuedAttemptsAfterReconnect"] = h.db_query(
            "SELECT state,message_id,error FROM dispatch_attempts WHERE call_id=?", (queued_cid,))
        results["queuedLogMatchesAfterReconnect"] = {
            "oldAgent": log_call_matches(h.live / "agent-m16-r19.log", queued_cid),
            "restartedAgent": log_call_matches(restarted_log, queued_cid),
            "queuedRequestOldAgent": log_call_matches(h.live / "agent-m16-r19.log", queued_request_id),
            "queuedRequestRestartedAgent": log_call_matches(restarted_log, queued_request_id),
        }
        results["ownerFileAfterReconnect"] = file_observation(owner_private_file)

        # After reconnect a new write in the new target succeeds, while the observer remains on A.
        switched_write = call_outcome(h, client, "write_file", {
            "deviceId": h.device, "workspaceId": workspace_b, "path": "switched.txt",
            "content": "after-switch\n", "mode": "rewrite"}, "target-switched-write-" + h.tag)
        results["switchedWrite"] = switched_write
        switched_cid = switched_write.get("payload", {}).get("call_id")
        results["switchedWriteTerminal"] = wait_terminal(h, client, switched_cid) if switched_cid else {}
        switched_ns = h.db_query("SELECT private_namespace FROM m16_calls WHERE call_id=?", (switched_cid,))
        switched_namespace = switched_ns[0]["private_namespace"] if switched_ns else ""
        switched_file = h.agent_home / "private" / "m16" / switched_namespace / "root" / "switched.txt"
        results["switchedFile"] = file_observation(switched_file)
        results["switchedRealRootHasFile"] = (workspace_b_path / "switched.txt").exists()
        _, switched_read = h.rpc(client, "read_file", {
            "deviceId": h.device, "workspaceId": workspace_b, "path": "switched.txt"}, record=False)
        results["switchedRead"] = safe_payload(h.payload(switched_read) or {})

        observer_write = call_outcome(h, observer_home, "write_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "observer-still-a.txt",
            "content": "observer-a\n", "mode": "rewrite"}, "target-observer-write-" + h.tag)
        results["observerWrite"] = observer_write
        observer_cid = observer_write.get("payload", {}).get("call_id")
        results["observerWriteTerminal"] = wait_terminal(h, observer_home, observer_cid) if observer_cid else {}
        _, observer_read = h.rpc(observer_home, "read_file", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "observer-still-a.txt"}, record=False)
        results["observerRead"] = safe_payload(h.payload(observer_read) or {})

        # Concurrent first binding: two valid challenges at version 0, one winner, CAS loser.
        first_home = h.clone_client("target-first")
        ctx_first = h.setup_context(first_home, adapter_id="host-target-first",
                                    host_user="target-host-first", host_space="target-space-first",
                                    confirm=False)
        h.summary["contexts"]["firstBind"] = {k: ctx_first.get(k) for k in
                                              ("contextId", "adapterId", "conversationId")}
        first_auth = h.authenticators[ctx_first["contextId"]]
        first_a, first_a_safe = challenge_cli(
            h, "first-bind-a-challenge", first_home, h.device, h.workspace, 0)
        first_b, first_b_safe = challenge_cli(
            h, "first-bind-b-challenge", first_home, h.device, workspace_b, 0)
        first_a_wrapper = assertion_wrapper(first_auth, first_a)
        first_b_wrapper = assertion_wrapper(first_auth, first_b)
        results["concurrentFirstChallenges"] = {"a": first_a_safe, "b": first_b_safe}
        barrier = threading.Barrier(2)

        def run_concurrent_confirm(label: str, challenge: dict, wrapper: dict) -> dict:
            barrier.wait(timeout=10)
            started = time.time()
            outcome = confirm_cli(h, label, first_home, challenge, 0, wrapper)
            return {"label": label, "startedAt": started, "finishedAt": time.time(), **outcome}

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(run_concurrent_confirm, "first-bind-confirm-a", first_a, first_a_wrapper),
                       pool.submit(run_concurrent_confirm, "first-bind-confirm-b", first_b, first_b_wrapper)]
            concurrent_first = [future.result(timeout=20) for future in futures]
        results["concurrentFirstBinding"] = concurrent_first
        results["firstBindTargetRows"] = h.db_query(
            "SELECT context_id,version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_first["contextId"],))
        results["firstBindTargetHistory"] = h.db_query(
            "SELECT version,workspace_id FROM target_history WHERE context_id=? ORDER BY version",
            (ctx_first["contextId"],))
        winner = next((item for item in concurrent_first if item.get("ok")), None)
        loser = next((item for item in concurrent_first if not item.get("ok")), None)
        winner_challenge = first_a if winner and winner["label"].endswith("-a") else first_b
        loser_challenge = first_b if winner and winner["label"].endswith("-a") else first_a
        results["firstBindStaleRetry"] = confirm_cli(
            h, "first-bind-stale-retry", first_home, loser_challenge, 0,
            first_b_wrapper if loser_challenge is first_b else first_a_wrapper)
        results["firstBindUsedReplay"] = confirm_cli(
            h, "first-bind-used-replay", first_home, winner_challenge, 0,
            first_a_wrapper if winner_challenge is first_a else first_b_wrapper)

        # Deterministic second confirmation: either to B if A won, or to A if B won.
        current_version = 1
        desired_workspace = workspace_b if winner and winner["target"].get("workspaceId") == h.workspace else h.workspace
        final_challenge, final_safe = challenge_cli(
            h, "first-bind-final-challenge", first_home, h.device, desired_workspace, current_version)
        results["firstBindFinalChallenge"] = final_safe
        final_wrapper = assertion_wrapper(first_auth, final_challenge)
        results["firstBindFinalConfirm"] = confirm_cli(
            h, "first-bind-final-confirm", first_home, final_challenge, current_version, final_wrapper)
        results["firstBindFinalTarget"] = h.db_query(
            "SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_first["contextId"],))
        results["firstBindFinalHistory"] = h.db_query(
            "SELECT version,workspace_id FROM target_history WHERE context_id=? ORDER BY version",
            (ctx_first["contextId"],))
        results["observerTargetAfterFirstBind"] = h.db_query(
            "SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_observer["contextId"],))
        results["ownerTargetAfterFirstBind"] = h.db_query(
            "SELECT version,workspace_id FROM conversation_targets WHERE context_id=?",
            (ctx_owner["contextId"],))

        h.summary["results"] = results
        owner_after = results["ownerTargetAfterSwitch"][0] if results["ownerTargetAfterSwitch"] else {}
        queued_now = (results["queuedAfterSwitch"] or {})
        queued_events = []
        for event in results["queuedEventsAfterSwitch"]:
            detail = {}
            if event.get("detail"):
                try:
                    detail = json.loads(event["detail"])
                except ValueError:
                    detail = {}
            queued_events.append({"seq": event.get("seq"), "type": event.get("type"),
                                  "delivery": detail.get("delivery"), "error": detail.get("error")})
        owner_file_before = results["ownerFileBeforeSwitch"]
        owner_file_after = results["ownerFileAfterSwitch"]
        observer_before = results["targetBefore"]["observer"][0] if results["targetBefore"].get("observer") else {}
        first_rows = results["firstBindTargetRows"]
        concurrent_ok = [item for item in concurrent_first if item.get("ok")]
        concurrent_bad = [item for item in concurrent_first if not item.get("ok")]
        checks = {
            "other_account_own_write_succeeded": results["otherBaselineTerminal"].get("state") == "succeeded",
            "other_token_in_owner_context_denied": results["otherTokenInOwnerContext"].get("isError") is True
                and results["otherTokenInOwnerContext"].get("status") == 200
                and results["otherTokenInOwnerContext"].get("code") in
                ("target_principal_mismatch", "target_mismatch", "target_forbidden"),
            "other_token_write_in_owner_context_denied": results["otherTokenWriteInOwnerContext"].get("isError") is True
                and results["otherTokenWriteInOwnerContext"].get("status") == 200
                and results["otherTokenWriteInOwnerContext"].get("code") in
                ("target_principal_mismatch", "target_mismatch", "target_forbidden"),
            "cross_account_write_has_no_side_effect": results["ownerWriteCallCountAfterCrossDenied"] == 1,
            "other_context_cannot_read_owner_target": results["otherContextReadsOwnerTarget"].get("code") in
                ("target_mismatch", "target_principal_mismatch", "target_forbidden", "resource_forbidden"),
            "same_account_wrong_project_denied": results["sameAccountWrongProject"].get("isError") is True
                and results["sameAccountWrongProject"].get("status") == 200
                and results["sameAccountWrongProject"].get("code") == "target_mismatch",
            "wrong_project_no_second_target": len(results["targetsAfterWrongProject"]) == 1
                and results["targetsAfterWrongProject"][0].get("workspace_id") == h.workspace
                and results["targetsAfterWrongProject"][0].get("version") == 1,
            "wrong_project_no_call_created": results["wrongProjectCallRows"][0].get("n") == 0,
            "cross_account_confirm_denied": results["crossAccountConfirm"].get("status") == 403
                and results["crossAccountConfirm"].get("code") in
                ("target_confirmation_principal_mismatch", "target_principal_mismatch", "target_forbidden"),
            "cross_account_challenge_unconsumed": bool(results["crossAccountChallengeState"])
                and results["crossAccountChallengeState"][0].get("used_at") is None,
            "cross_account_target_unchanged": bool(results["ownerTargetAfterCrossAttempt"])
                and results["ownerTargetAfterCrossAttempt"][0].get("version") == 1
                and results["ownerTargetAfterCrossAttempt"][0].get("workspace_id") == h.workspace,
            "queued_call_created_without_permit": bool(results["queuedSnapshot"])
                and results["queuedSnapshot"][0].get("call_state") == "queued"
                and results["queuedSnapshot"][0].get("message_id") is None
                and results["queuedPermitCount"] == 0 and results["queuedAttemptCount"] == 0,
            "target_switched_version_2": results["switchConfirm"].get("ok") is True
                and results["switchConfirm"].get("target", {}).get("version") == 2
                and results["switchConfirm"].get("target", {}).get("workspaceId") == workspace_b,
            "stale_confirm_conflict": results["staleConfirmAfterSwitch"].get("code") == "target_version_conflict",
            "reused_confirm_conflict": results["reusedConfirmAfterSwitch"].get("code") == "target_challenge_used",
            "owner_target_after_switch": owner_after.get("version") == 2
                and owner_after.get("workspace_id") == workspace_b,
            "owner_target_history_two_versions": [row.get("version") for row in results["ownerTargetHistory"]] == [1, 2],
            "queued_call_failed_not_sent": queued_now.get("call_state") == "failed"
                and queued_now.get("error") == "target_changed"
                and queued_now.get("queue_state") == "cancelled"
                and queued_now.get("queue_error") == "target_changed"
                and any(e.get("type") == "failed" and e.get("delivery") == "not_sent" for e in queued_events)
                and not any(e.get("type") in ("dispatching", "dispatched", "acknowledged", "succeeded")
                            for e in queued_events),
            "queued_call_zero_side_effects": results["queuedPermitCountAfterSwitch"] == 0
                and results["queuedAttemptsAfterSwitch"] == []
                and (not results["queuedSideEffectAfterSwitch"]
                     or results["queuedSideEffectAfterSwitch"][0].get("target_after") is None),
            "queued_target_file_unchanged": owner_file_before.get("exists") is True
                and owner_file_after.get("exists") is True
                and owner_file_before.get("sha256") == owner_file_after.get("sha256") == before_sha
                and owner_file_before.get("inode") == owner_file_after.get("inode")
                and owner_file_before.get("mtimeNs") == owner_file_after.get("mtimeNs"),
            "observer_target_unchanged": bool(observer_before)
                and results["observerTargetAfterSwitch"][0].get("version") == observer_before.get("version")
                and results["observerTargetAfterSwitch"][0].get("workspace_id") == h.workspace,
            "agent_restarted_online": results["agentRestartedOnline"] is True,
            "queued_call_stays_unsent_after_reconnect": results["queuedAfterReconnect"][0].get("call_state") == "failed"
                and results["queuedAfterReconnect"][0].get("error") == "target_changed"
                and results["queuedPermitCountAfterReconnect"] == 0
                and results["queuedAttemptsAfterReconnect"] == []
                and all(count == 0 for count in results["queuedLogMatchesAfterReconnect"].values()),
            "queued_file_unchanged_after_reconnect": file_observation(owner_private_file) == owner_file_before,
            "post_switch_write_to_b_succeeded": results["switchedWriteTerminal"].get("state") == "succeeded",
            "post_switch_read_matches": results["switchedRead"].get("content") == "after-switch\n",
            "post_switch_target_b_is_private": results["switchedFile"].get("exists") is True
                and results["switchedRealRootHasFile"] is False,
            "observer_still_operates_on_a": results["observerWriteTerminal"].get("state") == "succeeded"
                and results["observerRead"].get("content") == "observer-a\n",
            "concurrent_first_bind_one_winner": len(concurrent_ok) == 1 and len(concurrent_bad) == 1
                and len(first_rows) == 1 and first_rows[0].get("version") == 1
                and first_rows[0].get("workspace_id") == concurrent_ok[0].get("target", {}).get("workspaceId"),
            "concurrent_first_bind_loser_conflict": len(concurrent_bad) == 1
                and concurrent_bad[0].get("code") == "target_version_conflict",
            "first_bind_stale_retry_conflict": results["firstBindStaleRetry"].get("code") == "target_version_conflict",
            "first_bind_used_replay_conflict": results["firstBindUsedReplay"].get("code") == "target_challenge_used",
            "first_bind_final_confirm_version_2": results["firstBindFinalConfirm"].get("ok") is True
                and results["firstBindFinalTarget"][0].get("version") == 2
                and results["firstBindFinalTarget"][0].get("workspace_id") == desired_workspace
                and [row.get("version") for row in results["firstBindFinalHistory"]] == [1, 2],
            "first_bind_does_not_affect_observer": results["observerTargetAfterFirstBind"][0].get("version") == 1
                and results["observerTargetAfterFirstBind"][0].get("workspace_id") == h.workspace,
            "first_bind_does_not_affect_owner": results["ownerTargetAfterFirstBind"][0].get("version") == 2
                and results["ownerTargetAfterFirstBind"][0].get("workspace_id") == workspace_b,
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
