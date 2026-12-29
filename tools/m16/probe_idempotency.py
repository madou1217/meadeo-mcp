#!/usr/bin/env python3
"""Real-service probe for M16 idempotent submission, conflicts and account isolation."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, save_json


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def decode_mcp(status: int, decoded) -> dict:
    if isinstance(decoded, dict):
        if "error" in decoded:
            err = decoded.get("error") or {}
            if isinstance(err, dict):
                return {"status": status, "kind": "jsonrpc_error", "isError": True,
                        "code": err.get("message"), "data": err.get("data")}
            return {"status": status, "kind": "http_error", "isError": True, "code": str(err)}
        if "result" in decoded:
            result = decoded.get("result") or {}
            payload = result.get("structuredContent") or {}
            return {"status": status, "kind": "result", "isError": bool(result.get("isError")),
                    "code": payload.get("code"), "payload": payload}
        if "error" in decoded or "code" in decoded:
            return {"status": status, "kind": "http_error", "isError": True,
                    "code": decoded.get("error") or decoded.get("code")}
    return {"status": status, "kind": "text", "isError": True, "code": "unparsed_response"}


def safe_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        return {}
    keys = ("call_id", "state", "code", "error", "path", "afterSha256", "beforeSha256",
            "idempotencyReused", "deviceId", "workspaceId", "session_id", "process_state")
    return {key: payload[key] for key in keys if key in payload}


def rpc_outcome(h: LiveHarness, home: Path, name: str, args: dict, key: str | None = None,
                timeout: float = 40) -> dict:
    started = time.time()
    rc, reply = h.rpc(home, name, args, key, timeout=timeout, record=False)
    finished = time.time()
    status = 200 if isinstance(reply, dict) and "result" in reply else 0
    decoded = decode_mcp(status, reply)
    return {"exit": rc, "elapsedMs": round((finished - started) * 1000, 1),
            "code": decoded.get("code"), "isError": decoded.get("isError", False),
            "payload": safe_payload(decoded.get("payload") or {}),
            "startedAt": started, "finishedAt": finished}


def concurrent_mcp(h: LiveHarness, home: Path, name: str, args: dict, key: str) -> list[dict]:
    token = h.client_token(home)
    prepared = [h.prepare_mcp(home, name, args, key=key) for _ in range(2)]
    barrier = threading.Barrier(2)
    started_wall = time.time()

    def fire(index: int) -> dict:
        body, headers = prepared[index]
        barrier.wait(timeout=10)
        started = time.time()
        status, decoded = h.post_mcp(home, body, headers, token=token)
        finished = time.time()
        result = decode_mcp(status, decoded)
        return {"index": index, "startedAt": started, "finishedAt": finished,
                "elapsedMs": round((finished - started) * 1000, 1),
                "httpStatus": status, "kind": result.get("kind"),
                "isError": result.get("isError", False), "code": result.get("code"),
                "payload": safe_payload(result.get("payload") or {})}

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(fire, index) for index in range(2)]
        outcomes = [future.result(timeout=50) for future in futures]
    outcomes.sort(key=lambda item: item["index"])
    return [{"wallStartedAt": started_wall, **item} for item in outcomes]


def wait_terminal(h: LiveHarness, home: Path, cid: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid}, record=False)
        decoded = decode_mcp(200, reply)
        last = decoded.get("payload") or {}
        if last.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            return {"exit": 0, "code": decoded.get("code"), "payload": safe_payload(last)}
        time.sleep(0.15)
    return {"exit": 1, "code": "timeout", "payload": safe_payload(last)}


def call_rows(h: LiveHarness, cid: str) -> dict:
    def count(table: str) -> int:
        return h.db_query(f"SELECT count(*) AS n FROM {table} WHERE call_id=?", (cid,))[0]["n"]
    return {
        "m16Calls": count("m16_calls"),
        "callDetails": count("call_details"),
        "callQueue": count("call_queue"),
        "sendPermits": count("call_send_permits"),
        "dispatchAttempts": count("dispatch_attempts"),
        "sideEffects": h.db_query("SELECT receipt_state,target_before,target_after FROM call_side_effects WHERE call_id=?", (cid,)),
        "eventTypes": [row["type"] for row in h.db_query(
            "SELECT type FROM events WHERE call_id=? ORDER BY seq", (cid,))],
        "queue": h.db_query("SELECT state,blocked_on,error,fairness_seq FROM call_queue WHERE call_id=?", (cid,)),
        "principal": h.db_query("SELECT issuer,subject,tenant,grant_id FROM call_principals WHERE call_id=?", (cid,)),
    }


def idempotency_rows(h: LiveHarness, key: str) -> list[dict]:
    rows = h.db_query("""SELECT context_id,target_version,business_issuer,business_subject,business_tenant,
        grant_generation,key,request_digest,call_id,created_at FROM idempotency_keys WHERE key=?""", (key,))
    out = []
    for row in rows:
        item = {k: v for k, v in row.items() if k != "key"}
        item["idempotencyKeySha256"] = sha256_text(row["key"])
        out.append(item)
    return out


def duplicate_insert_blocked(h: LiveHarness, key: str) -> dict:
    source_path = h.live / "server" / "server.sqlite3"
    with tempfile.TemporaryDirectory(dir=h.live, prefix="idem-copy-") as tmp:
        copy_path = Path(tmp) / "copy.sqlite3"
        with sqlite3.connect(f"file:{source_path}?mode=ro", uri=True, timeout=2) as source:
            with sqlite3.connect(copy_path) as copy:
                source.backup(copy)
                try:
                    copy.execute("""INSERT INTO idempotency_keys(context_id,target_version,business_issuer,
                        business_subject,business_tenant,grant_generation,key,request_digest,call_id,created_at)
                        SELECT context_id,target_version,business_issuer,business_subject,business_tenant,
                        grant_generation,key,request_digest,call_id,created_at FROM idempotency_keys WHERE key=?""",
                        (key,))
                    copy.commit()
                    return {"blocked": False, "error": None}
                except sqlite3.IntegrityError as exc:
                    return {"blocked": True, "errorType": type(exc).__name__}


def schema_uniqueness(h: LiveHarness) -> dict:
    indexes = []
    for row in h.db_query("PRAGMA index_list(idempotency_keys)"):
        if row.get("unique"):
            cols = [item["name"] for item in h.db_query(f"PRAGMA index_info('{row['name']}')")]
            indexes.append({"name": row["name"], "unique": bool(row["unique"]), "columns": cols})
    return {"uniqueIndexes": indexes}


def main() -> int:
    h = LiveHarness("r19-idem")
    h.add_account("member_b", username="member-b", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="local")
    h.add_account("tenant_admin", username="tenant-admin", client_id="meadeo-ctl-tenantb",
                  resource=h.base + "/api/v1", scopes=["admin:manage", "calls:read"], tenant="tenant-b")
    h.add_account("tenant_member", username="tenant-member", client_id="meadeo-rpc",
                  resource=h.base + "/mcp",
                  scopes=["devices:read", "calls:read", "files:read", "files:write", "process:exec"],
                  tenant="tenant-b")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        ctx_a = h.setup_context(client, adapter_id="host-idem-a", host_user="idem-host-a",
                                host_space="idem-space-a", shared_paths=("shared",))
        h.summary["primaryContext"] = {k: ctx_a.get(k) for k in
                                       ("contextId", "adapterId", "conversationId", "hostUser", "hostSpace")}
        results = {}
        key = "idem-same-" + h.tag
        base_content = b"idem-base\n"
        first_content = "idem-single-write\n"
        (h.ws / "shared" / "idem-same.txt").write_bytes(base_content)
        base_sha = hashlib.sha256(base_content).hexdigest()
        first_args = {"deviceId": h.device, "workspaceId": h.workspace,
                      "path": "shared/idem-same.txt", "content": first_content,
                      "mode": "rewrite", "expected_sha256": base_sha}

        # Two independently signed MCP requests in the same conversation reach
        # the server simultaneously with the same key and same effect.
        concurrent = concurrent_mcp(h, client, "write_file", first_args, key)
        results["concurrentSameKey"] = concurrent
        call_ids = [item.get("payload", {}).get("call_id") for item in concurrent]
        call_id = next((cid for cid in call_ids if cid), None)
        results["sameKeyCallIds"] = call_ids
        results["sameKeyTerminal"] = [wait_terminal(h, client, cid) for cid in set(filter(None, call_ids))]

        # A CLI submission with the same key/effect must reuse the durable row.
        results["cliReplay"] = rpc_outcome(h, client, "write_file", first_args, key)
        if not call_id:
            call_id = results["cliReplay"].get("payload", {}).get("call_id")
        results["callId"] = call_id
        results["idempotencyRows"] = idempotency_rows(h, key)
        results["idempotencySchema"] = schema_uniqueness(h)
        results["duplicateInsert"] = duplicate_insert_blocked(h, key)
        results["callRowsAfterConcurrent"] = call_rows(h, call_id) if call_id else {}
        results["physicalContent"] = (h.ws / "shared" / "idem-same.txt").read_text()
        results["contentSha256"] = hashlib.sha256(first_content.encode()).hexdigest()
        _, read_reply = h.rpc(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                    "path": "shared/idem-same.txt"}, record=False)
        results["mcpReadContent"] = (h.payload(read_reply) or {}).get("content")

        # Same key + same conversation + different content is an explicit 409 conflict.
        conflict_args = dict(first_args, content="idem-different\n", expected_sha256=None)
        conflict_args.pop("expected_sha256", None)
        results["conflict"] = rpc_outcome(h, client, "write_file", conflict_args, key)
        results["callRowsAfterConflict"] = call_rows(h, call_id) if call_id else {}
        results["contentAfterConflict"] = (h.ws / "shared" / "idem-same.txt").read_text()
        results["idempotencyRowsAfterConflict"] = idempotency_rows(h, key)

        # Same subject, same business grant, separate trusted conversation:
        # the same key must not reuse A's call or result.
        conv_b = h.clone_client("idem-conv-b")
        ctx_b = h.setup_context(conv_b, adapter_id="host-idem-conv-b", host_user="idem-host-a",
                                host_space="idem-space-a", shared_paths=("shared",))
        h.summary["conversationB"] = {k: ctx_b.get(k) for k in
                                      ("contextId", "adapterId", "conversationId")}
        conv_b_args = {"deviceId": h.device, "workspaceId": h.workspace,
                       "path": "conversation-b.txt", "content": "conv-b-same-key\n",
                       "mode": "rewrite"}
        results["differentConversation"] = rpc_outcome(h, conv_b, "write_file", conv_b_args, key)
        cid_b = results["differentConversation"].get("payload", {}).get("call_id")
        results["differentConversationTerminal"] = wait_terminal(h, conv_b, cid_b) if cid_b else {}
        results["crossConversationRead"] = rpc_outcome(h, conv_b, "get_tool_result", {"call_id": call_id}) if call_id else {}
        results["crossConversationReadReverse"] = rpc_outcome(h, client, "get_tool_result", {"call_id": cid_b}) if cid_b else {}
        results["idempotencyRowsAfterConversation"] = idempotency_rows(h, key)

        # Second business account in a distinct tenant with its own device,
        # workspace and conversation, using the same key and relative path.
        h.login("client-tenantb", "client", ("--files-read", "--files-write", "--process-exec", "--calls-read"),
                account_key="tenant_member")
        h.login("admin-tenantb", "admin", ("--calls-read", "--client-id", "meadeo-ctl-tenantb"),
                account_key="tenant_admin")
        client_tb = h.live / "client-tenantb"
        admin_tb = h.live / "admin-tenantb"
        agent_tb_home = h.live / "agent-tenantb"
        ws_tb = h.live / "ws-tenantb"
        device_tb = h.setup_device_for(client_tb, agent_tb_home, ws_tb, label="idem-tb", admin_home=admin_tb)
        ctx_tb = h.setup_context(client_tb, adapter_id="host-idem-tb", host_user="idem-host-tb",
                                 host_space="idem-space-tb", target_device=device_tb["deviceId"],
                                 target_workspace=device_tb["workspaceId"], shared_paths=(),
                                 admin_home=admin_tb)
        h.summary["tenantB"] = {"deviceId": device_tb["deviceId"], "workspaceId": device_tb["workspaceId"],
                                "contextId": ctx_tb["contextId"], "hostUser": ctx_tb["hostUser"],
                                "hostSpace": ctx_tb["hostSpace"]}
        tenant_b_args = {"deviceId": device_tb["deviceId"], "workspaceId": device_tb["workspaceId"],
                         "path": "same-key.txt", "content": "tenant-b-same-key\n",
                         "mode": "rewrite"}
        results["differentTenantSubject"] = rpc_outcome(h, client_tb, "write_file", tenant_b_args, key)
        cid_tb = results["differentTenantSubject"].get("payload", {}).get("call_id")
        results["differentTenantSubjectTerminal"] = wait_terminal(h, client_tb, cid_tb) if cid_tb else {}
        results["tenantBCrossReadPrimary"] = rpc_outcome(h, client_tb, "get_tool_result", {"call_id": call_id}) if call_id else {}
        results["primaryCrossReadTenantB"] = rpc_outcome(h, client, "get_tool_result", {"call_id": cid_tb}) if cid_tb else {}
        results["idempotencyRowsAfterTenant"] = idempotency_rows(h, key)
        results["callRowsTenantB"] = call_rows(h, cid_tb) if cid_tb else {}

        keys = [row.get("key") for row in results["idempotencyRowsAfterTenant"]]
        by_call = {row["call_id"]: row for row in results["idempotencyRowsAfterTenant"]}
        same_key_rows = [row for row in results["idempotencyRowsAfterTenant"] if row["call_id"] == call_id]
        content_after = (h.ws / "shared" / "idem-same.txt").read_text()
        checks = {
            "concurrent_both_success": all(item["httpStatus"] == 200 and not item["isError"]
                                           and item["payload"].get("call_id") for item in concurrent),
            "concurrent_same_call": len(call_ids) == 2 and call_ids[0] == call_ids[1] and bool(call_ids[0]),
            "concurrent_cli_reuses_call": results["cliReplay"].get("payload", {}).get("call_id") == call_id
                                          and not results["cliReplay"].get("isError"),
            "one_m16_call": results["callRowsAfterConcurrent"].get("m16Calls") == 1,
            "one_send_permit": results["callRowsAfterConcurrent"].get("sendPermits") == 1,
            "one_dispatch_attempt": results["callRowsAfterConcurrent"].get("dispatchAttempts") == 1,
            "one_side_effect_confirmed": len(results["callRowsAfterConcurrent"].get("sideEffects", [])) == 1
                and results["callRowsAfterConcurrent"]["sideEffects"][0].get("receipt_state") == "confirmed"
                and results["callRowsAfterConcurrent"]["sideEffects"][0].get("target_after") == results["contentSha256"],
            "one_idempotency_row_same_call": len(same_key_rows) == 1
                and results["idempotencyRows"][0].get("request_digest")
                and results["idempotencyRows"][0].get("target_version") is not None
                and results["idempotencyRows"][0].get("grant_generation") is not None,
            "idempotency_schema_unique": any("idempotency_keys" in idx["columns"] or "key" in idx["columns"]
                                             for idx in results["idempotencySchema"].get("uniqueIndexes", []))
                and bool(results["idempotencySchema"].get("uniqueIndexes")),
            "duplicate_insert_blocked": results["duplicateInsert"].get("blocked") is True,
            "single_file_content": results["physicalContent"] == first_content
                and results["mcpReadContent"] == first_content,
            "conflict_409": results["conflict"].get("isError") is True
                and results["conflict"].get("code") == "idempotency_conflict",
            "conflict_no_new_call": results["callRowsAfterConflict"].get("m16Calls") == 1
                and results["callRowsAfterConflict"].get("sendPermits") == 1,
            "conflict_no_file_change": results["contentAfterConflict"] == first_content
                and content_after == first_content,
            "conflict_no_extra_idem_row": len(results["idempotencyRowsAfterConflict"]) == 1,
            "conversation_distinct_call": bool(cid_b) and cid_b != call_id
                and results["differentConversation"].get("payload", {}).get("state") in ("succeeded", "queued", "dispatched", "dispatching", "acknowledged")
                and results["differentConversationTerminal"].get("payload", {}).get("state") == "succeeded",
            "conversation_cross_reads_denied": results["crossConversationRead"].get("code") in ("call_not_found", "target_forbidden", "resource_forbidden")
                and results["crossConversationReadReverse"].get("code") in ("call_not_found", "target_forbidden", "resource_forbidden"),
            "conversation_two_idem_rows": len([r for r in results["idempotencyRowsAfterConversation"] if r["call_id"] in (call_id, cid_b)]) == 2
                and by_call.get(cid_b, {}).get("context_id") != by_call.get(call_id, {}).get("context_id"),
            "tenant_distinct_call": bool(cid_tb) and cid_tb not in (call_id, cid_b)
                and results["differentTenantSubject"].get("payload", {}).get("state") in ("succeeded", "queued", "dispatched", "dispatching", "acknowledged")
                and results["differentTenantSubjectTerminal"].get("payload", {}).get("state") == "succeeded",
            "tenant_row_binding": by_call.get(cid_tb, {}).get("business_tenant") == "tenant-b"
                and by_call.get(cid_tb, {}).get("business_subject") != by_call.get(call_id, {}).get("business_subject")
                and by_call.get(cid_tb, {}).get("context_id") != by_call.get(call_id, {}).get("context_id"),
            "tenant_cross_reads_denied": results["tenantBCrossReadPrimary"].get("code") in ("call_not_found", "target_forbidden", "resource_forbidden")
                and results["primaryCrossReadTenantB"].get("code") in ("call_not_found", "target_forbidden", "resource_forbidden"),
            "tenant_single_side_effect": results["callRowsTenantB"].get("sendPermits") == 1
                and results["callRowsTenantB"].get("dispatchAttempts") == 1
                and len(results["callRowsTenantB"].get("sideEffects", [])) == 1,
        }
        h.summary["results"] = results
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
