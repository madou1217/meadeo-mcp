#!/usr/bin/env python3
"""Real-service probe for M16 bounded per-conversation queue and retryable overload."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness


def tool_result(h: LiveHarness, reply: dict) -> dict:
    payload = h.payload(reply) or {}
    if not payload and isinstance(reply, dict):
        err = reply.get("error")
        if isinstance(err, dict):
            data = err.get("data") if isinstance(err.get("data"), dict) else {}
            payload = {"code": data.get("code") or err.get("message")}
    safe = {key: payload.get(key) for key in
            ("call_id", "state", "code", "error", "retryAfter", "resource", "limit", "current",
             "requestId", "deviceId", "workspaceId", "idempotencyReused", "path") if key in payload}
    if isinstance(reply.get("result"), dict):
        safe["isError"] = bool(reply["result"].get("isError"))
    return safe


def main() -> int:
    h = LiveHarness("r19-capacity")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        ctx = h.setup_context(client, adapter_id="host-capacity-a", host_user="capacity-host",
                              host_space="capacity-space", shared_paths=())
        h.summary["context"] = {k: ctx.get(k) for k in ("contextId", "adapterId", "conversationId")}
        results = {}

        # Offline device keeps admitted calls queued without consuming active slots.
        h.stop(h.agent_proc)
        time.sleep(0.6)
        args = []
        outcomes = []
        for index in range(8):
            item = {"deviceId": h.device, "workspaceId": h.workspace,
                    "path": f"capacity-{index}.txt", "content": f"queued-{index}\n",
                    "mode": "rewrite", "async": True}
            args.append(item)
            started = time.time()
            _, reply = h.rpc(client, "write_file", item, f"capacity-key-{index}-{h.tag}", record=False)
            outcomes.append({"index": index, "startedAt": started, "finishedAt": time.time(),
                             "result": tool_result(h, reply)})
        results["admitted"] = outcomes
        queued_ids = [o["result"].get("call_id") for o in outcomes]

        full_args = {"deviceId": h.device, "workspaceId": h.workspace,
                     "path": "capacity-overflow.txt", "content": "overflow\n",
                     "mode": "rewrite", "async": True}
        _, full_reply = h.rpc(client, "write_file", full_args, f"capacity-overflow-{h.tag}", record=False)
        results["overflow"] = tool_result(h, full_reply)

        # Same key and exact same content must reuse the existing queued call even at capacity.
        replay_key = f"capacity-key-0-{h.tag}"
        _, replay_reply = h.rpc(client, "write_file", args[0], replay_key, record=False)
        results["sameIdempotentReplay"] = tool_result(h, replay_reply)

        # Different content with an existing queued key must conflict, not enqueue.
        conflict_args = dict(args[0], content="different-at-capacity\n")
        _, conflict_reply = h.rpc(client, "write_file", conflict_args, replay_key, record=False)
        results["sameKeyDifferentContent"] = tool_result(h, conflict_reply)

        results["queueSnapshot"] = h.db_query(
            "SELECT q.call_id,q.state AS queue_state,q.blocked_on,d.state AS call_state,d.message_id "
            "FROM call_queue q JOIN call_details d USING(call_id) WHERE q.context_id=? ORDER BY q.fairness_seq",
            (ctx["contextId"],))
        results["counts"] = {
            "m16Calls": h.db_query("SELECT count(*) AS n FROM m16_calls WHERE context_id=?",
                                   (ctx["contextId"],))[0]["n"],
            "queueRows": h.db_query("SELECT count(*) AS n FROM call_queue WHERE context_id=?",
                                    (ctx["contextId"],))[0]["n"],
            "permits": h.db_query("SELECT count(*) AS n FROM call_send_permits WHERE call_id IN "
                                  "(SELECT call_id FROM call_queue WHERE context_id=?)",
                                  (ctx["contextId"],))[0]["n"],
            "attempts": h.db_query("SELECT count(*) AS n FROM dispatch_attempts WHERE call_id IN "
                                   "(SELECT call_id FROM call_queue WHERE context_id=?)",
                                   (ctx["contextId"],))[0]["n"],
        }
        calls_cmd = h.cli("calls-list-at-capacity", admin, "ctl", "--url", h.base,
                          "calls", "list", "--workspace", h.workspace, "--include-queue", record=False)
        calls_json = json.loads(calls_cmd.stdout)
        results["managementView"] = {
            "exit": calls_cmd.returncode,
            "counts": calls_json.get("counts"),
            "limits": calls_json.get("limits"),
            "queuedCount": len(calls_json.get("queued", [])),
            "overflowPresent": any(c.get("callId") not in queued_ids
                                   for c in calls_json.get("queued", [])),
        }
        h.summary["results"] = results

        overflow = results["overflow"]
        admitted_ok = len(outcomes) == 8 and all(
            o["result"].get("call_id") and o["result"].get("state") == "queued" for o in outcomes)
        replay_id = results["sameIdempotentReplay"].get("call_id")
        checks = {
            "eight_calls_admitted_as_queued": admitted_ok,
            "overflow_returns_retryable_capacity_error": overflow.get("code") == "capacity_exhausted"
                and overflow.get("resource") == "conversation_queue"
                and overflow.get("limit") == 8 and overflow.get("current") >= 8
                and isinstance(overflow.get("retryAfter"), (int, float))
                and overflow.get("retryAfter") > 0,
            "overflow_does_not_queue": results["counts"]["queueRows"] == 8
                and results["counts"]["m16Calls"] == 8,
            "same_idempotent_replay_reuses_queued_call": replay_id == queued_ids[0]
                and results["sameIdempotentReplay"].get("state") == "queued"
                and results["sameIdempotentReplay"].get("code") != "capacity_exhausted",
            "same_key_different_content_conflicts": results["sameKeyDifferentContent"].get("code") == "idempotency_conflict",
            "no_dispatch_while_offline": results["counts"]["permits"] == 0
                and results["counts"]["attempts"] == 0,
            "management_view_has_no_overflow_call": results["managementView"].get("exit") == 0
                and results["managementView"].get("overflowPresent") is False,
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
