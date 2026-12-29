#!/usr/bin/env python3
"""Real-service probe: restarts, write leases, queue recovery and revocation."""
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


def payload_of(h: LiveHarness, reply: dict) -> dict:
    payload = h.payload(reply)
    if not payload and isinstance(reply, dict):
        err = reply.get("error")
        if isinstance(err, dict):
            data = err.get("data") or {}
            payload = {"code": data.get("code") if isinstance(data, dict) else None}
    return payload


def safe(payload: dict) -> dict:
    keys = ("call_id", "state", "code", "error", "path", "afterSha256", "beforeSha256",
            "session_id", "process_state", "pid", "pgid", "queue", "messageId", "epoch")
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


def call_row(h: LiveHarness, cid: str) -> dict:
    rows = h.db_query(
        "SELECT d.call_id,d.state,d.error,d.message_id,d.epoch,d.tool,d.workspace_id,"
        "q.state AS queue_state,q.started_at,q.finished_at,q.blocked_on,q.fairness_seq "
        "FROM call_details d LEFT JOIN call_queue q USING(call_id) WHERE d.call_id=?", (cid,))
    return rows[0] if rows else {}


def call_events(h: LiveHarness, cid: str) -> list[dict]:
    out = []
    for row in h.db_query(
            "SELECT e.seq,e.type,x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq) "
            "WHERE e.call_id=? ORDER BY e.seq", (cid,)):
        detail = {}
        if row.get("detail"):
            try:
                detail = json.loads(row["detail"])
            except ValueError:
                detail = {}
        out.append({"seq": row["seq"], "type": row["type"],
                    "delivery": detail.get("delivery"), "error": detail.get("error")})
    return out


def call_counts(h: LiveHarness, cid: str) -> dict:
    def n(table: str) -> int:
        return h.db_query(f"SELECT count(*) AS n FROM {table} WHERE call_id=?", (cid,))[0]["n"]
    return {
        "permits": n("call_send_permits"),
        "attempts": h.db_query("SELECT state,error FROM dispatch_attempts WHERE call_id=? ORDER BY intent_at", (cid,)),
        "offlineCalls": n("offline_calls"),
        "sideEffects": h.db_query(
            "SELECT receipt_state,target_before,target_after FROM call_side_effects WHERE call_id=?", (cid,)),
        "queue": h.db_query(
            "SELECT state,started_at,finished_at,blocked_on,error,fairness_seq FROM call_queue WHERE call_id=?",
            (cid,)),
    }


def lease_rows(h: LiveHarness, workspace_id: str) -> list[dict]:
    return h.db_query(
        "SELECT lease_id,lock_key,shared_target,call_id,context_id,device_id,device_epoch,lease_epoch,"
        "state,acquired_at,heartbeat_at,expires_at,released_at,release_reason "
        "FROM workspace_write_leases WHERE workspace_id=? ORDER BY acquired_at", (workspace_id,))


def active_epoch(h: LiveHarness) -> dict | None:
    rows = h.db_query(
        "SELECT l.epoch,l.connected_at,l.last_heartbeat,c.epoch AS channel_epoch "
        "FROM device_leases l JOIN device_channels c USING(device_id) "
        "WHERE l.device_id=? AND l.ended_at IS NULL", (h.device,))
    return rows[0] if rows else None


def wait_call_terminal(h: LiveHarness, home: Path, cid: str, timeout: float = 25) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid}, record=False)
        last = payload_of(h, reply)
        if last.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
            if last.get("state") != "succeeded" or last.get("processFinal") or last.get("process_state") != "running":
                return last
        time.sleep(0.15)
    return last


def start_long_process(h: LiveHarness, home: Path, workspace: str, label: str, sleep_s: int = 7) -> dict:
    script = f"import time; time.sleep({sleep_s}); open('{label}-done.txt','w').write('done'); print('{label}-done')"
    rc, reply = h.rpc(home, "start_process", {
        "deviceId": h.device, "workspaceId": workspace,
        "command": shlex.join([PY, "-IS", "-c", script]),
        "run_timeout_ms": 20000, "timeout_ms": 300}, "restart-" + label)
    payload = payload_of(h, reply)
    return {"exit": rc, "payload": safe(payload),
            "leaseObserved": wait_until(lambda: [r for r in lease_rows(h, workspace)
                                                  if r["call_id"] == payload.get("call_id") and r["state"] == "active"], 5)}


def main() -> int:
    h = LiveHarness("r19-restart")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        admin = h.live / "admin"
        marker_thread = None
        ctx_a = h.setup_context(client, adapter_id="host-restart-a", host_user="restart-user-a",
                                host_space="restart-space-a", shared_paths=(), confirm=True)
        results = {"contexts": {"a": ctx_a}}
        ws1 = h.workspace

        # Separate workspace on the same real device, for unrelated-work continuity.
        ws2_dir = h.live / "ws-restart-other"
        ws2_dir.mkdir(mode=0o700, parents=True)
        (ws2_dir / "seed.txt").write_text("other-seed\n")
        added = h.cli("workspace-add-other", admin, "ctl", "--url", h.base, "workspaces", "add",
                      "--device", h.device, "--path", ws2_dir, "--label", "restart-other",
                      "--permissions", "read,write,exec")
        ws2 = json.loads(added.stdout)["workspaceId"]
        h.cli("workspace-confirm-other", admin, "ctl", "--url", h.base, "workspaces", "confirm-root", "--id", ws2)
        conv_other = h.clone_client("restart-other")
        ctx_other = h.setup_context(conv_other, adapter_id="host-restart-other", host_user="restart-user-a",
                                    host_space="restart-space-a", target_device=h.device,
                                    target_workspace=ws2, shared_paths=(), confirm=True)
        results["contexts"]["other"] = ctx_other

        # --- Scenario 1: agent restart with active lease and queued write ---
        epoch_before = h.db_query("SELECT epoch FROM device_channels WHERE device_id=?", (h.device,))[0]["epoch"]
        proc_a = start_long_process(h, client, ws1, "proc-a", 7)
        while not proc_a["leaseObserved"]:
            time.sleep(0.2)
            proc_a["leaseObserved"] = [r for r in lease_rows(h, ws1) if r["call_id"] == proc_a["payload"].get("call_id")
                                       and r["state"] == "active"]
        lease_a = proc_a["leaseObserved"][0]
        results["s1"] = {"epochBefore": epoch_before, "processA": proc_a,
                         "leaseDuring": {k: lease_a[k] for k in lease_a if k != "lease_id"}}

        # Unrelated workspace call must not block on ws1's lease.
        rc_other, reply_other = h.rpc(conv_other, "write_file", {
            "deviceId": h.device, "workspaceId": ws2, "path": "other.txt", "content": "other-ok\n",
            "mode": "rewrite"}, "restart-other-write")
        other_payload = payload_of(h, reply_other)
        results["s1"]["unrelatedWorkspaceWrite"] = {"exit": rc_other, **safe(other_payload)}
        results["s1"]["unrelatedWorkspaceContent"] = (ws2_dir / "other.txt").read_text() if (ws2_dir / "other.txt").exists() else None

        # Competing write in the locked workspace must queue, without a permit.
        rc_q, reply_q = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": ws1, "path": "after-restart.txt",
            "content": "after-restart\n", "mode": "rewrite"}, "restart-queued-write")
        q_payload = payload_of(h, reply_q)
        queued_cid = q_payload.get("call_id")
        queued_start = {"exit": rc_q, "payload": safe(q_payload)}
        results["s1"]["queuedWriteBeforeStop"] = queued_start
        results["s1"]["queuedRowBeforeStop"] = call_row(h, queued_cid) if queued_cid else {}
        results["s1"]["queuedCountsBeforeStop"] = call_counts(h, queued_cid) if queued_cid else {}

        # Gracefully stop the real agent while it owns the active lease.
        agent_rc = h.stop(h.agent_proc, timeout=12)
        results["s1"]["agentStopExit"] = agent_rc
        results["s1"]["epochAfterStop"] = h.db_query(
            "SELECT epoch,revoked FROM device_channels WHERE device_id=?", (h.device,))[0]
        results["s1"]["leaseAfterStop"] = wait_until(
            lambda: [r for r in lease_rows(h, ws1) if r["call_id"] == proc_a["payload"].get("call_id")
                     and r["state"] in ("quarantine", "unknown", "released")], 6)
        results["s1"]["queuedRowWhileOffline"] = call_row(h, queued_cid) if queued_cid else {}
        results["s1"]["queuedCountsWhileOffline"] = call_counts(h, queued_cid) if queued_cid else {}

        # Management view while offline: lock must still be visible (quarantined, not free).
        locks_off = h.cli("locks-offline", admin, "ctl", "--url", h.base, "workspaces", "locks", "--id", ws1)
        locks_off_json = json.loads(locks_off.stdout)
        results["s1"]["locksWhileOffline"] = {
            "exit": locks_off.returncode,
            "counts": locks_off_json.get("counts"),
            "leases": [{k: l.get(k) for k in ("callId", "lockKey", "state", "ownerLabel",
                                               "deviceEpoch", "leaseEpoch", "expiresAt", "expired", "waiters")}
                       for l in locks_off_json.get("leases", [])],
        }

        # Restart the real agent process on the same isolated home.
        h.agent_proc = h.start("agent-restart", [PY, "-m", "meadeo_mcp", "--home", h.agent_home,
                                                 "agent", "run"], h.live / "agent-restart.log")
        new_epoch = wait_until(lambda: (active_epoch(h) or {}).get("epoch") if
                               (active_epoch(h) or {}).get("epoch", 0) > epoch_before else None, 20)
        results["s1"]["epochAfterRestart"] = new_epoch
        lease_after_restart = wait_until(
            lambda: [r for r in lease_rows(h, ws1) if r["call_id"] == proc_a["payload"].get("call_id")
                     and r["state"] == "released"], 25)
        results["s1"]["leaseAfterRestart"] = [{k: r[k] for k in r if k != "lease_id"}
                                              for r in lease_after_restart] if lease_after_restart else []
        final_q = wait_call_terminal(h, client, queued_cid, 30) if queued_cid else {}
        results["s1"]["queuedTerminal"] = safe(final_q)
        results["s1"]["queuedRowTerminal"] = call_row(h, queued_cid) if queued_cid else {}
        results["s1"]["queuedCountsTerminal"] = call_counts(h, queued_cid) if queued_cid else {}
        results["s1"]["readBackQueued"] = payload_of(h, h.rpc(client, "read_file", {
            "deviceId": h.device, "workspaceId": ws1, "path": "after-restart.txt"})[1])
        results["s1"]["unrelatedAfterRestart"] = payload_of(h, h.rpc(conv_other, "read_file", {
            "deviceId": h.device, "workspaceId": ws2, "path": "other.txt"})[1])

        # --- Scenario 2: service restart while a lease is held and a write is queued ---
        epoch_before_srv = h.db_query("SELECT epoch FROM device_channels WHERE device_id=?", (h.device,))[0]["epoch"]
        proc_b = start_long_process(h, client, ws1, "proc-b", 9)
        while not proc_b["leaseObserved"]:
            time.sleep(0.2)
            proc_b["leaseObserved"] = [r for r in lease_rows(h, ws1) if r["call_id"] == proc_b["payload"].get("call_id")
                                       and r["state"] == "active"]
        rc_c, reply_c = h.rpc(client, "write_file", {
            "deviceId": h.device, "workspaceId": ws1, "path": "after-service-restart.txt",
            "content": "after-service-restart\n", "mode": "rewrite"}, "service-restart-queued")
        c_payload = payload_of(h, reply_c)
        c_cid = c_payload.get("call_id")
        results["s2"] = {
            "epochBefore": epoch_before_srv,
            "processB": {"payload": safe(proc_b["payload"]),
                         "lease": {k: v for k, v in proc_b["leaseObserved"][0].items() if k != "lease_id"}},
            "queuedWrite": {"exit": rc_c, "payload": safe(c_payload)},
            "queuedRowBefore": call_row(h, c_cid) if c_cid else {},
        }
        # Graceful service stop and restart on the same isolated home.
        server_rc = h.stop(h.server_proc, timeout=12)
        results["s2"]["serverStopExit"] = server_rc
        time.sleep(0.4)
        h.start_server()
        results["s2"]["serverRestarted"] = True
        epoch_after_srv = wait_until(lambda: (active_epoch(h) or {}).get("epoch")
                                     if (active_epoch(h) or {}).get("epoch", 0) > epoch_before_srv else None, 25)
        results["s2"]["epochAfter"] = epoch_after_srv
        lease_after_srv = wait_until(
            lambda: [r for r in lease_rows(h, ws1) if r["call_id"] == proc_b["payload"].get("call_id")
                     and r["state"] == "released"], 30)
        results["s2"]["leaseAfter"] = [{k: r[k] for k in r if k != "lease_id"}
                                       for r in lease_after_srv] if lease_after_srv else []
        final_c = wait_call_terminal(h, client, c_cid, 35) if c_cid else {}
        results["s2"]["queuedTerminal"] = safe(final_c)
        results["s2"]["queuedRowTerminal"] = call_row(h, c_cid) if c_cid else {}
        results["s2"]["queuedCountsTerminal"] = call_counts(h, c_cid) if c_cid else {}
        results["s2"]["processBCounts"] = call_counts(h, proc_b["payload"].get("call_id")) if proc_b["payload"].get("call_id") else {}
        results["s2"]["readBackQueued"] = payload_of(h, h.rpc(client, "read_file", {
            "deviceId": h.device, "workspaceId": ws1, "path": "after-service-restart.txt"})[1])
        locks_after_srv = h.cli("locks-after-service", admin, "ctl", "--url", h.base,
                                "workspaces", "locks", "--id", ws1)
        locks_after_srv_json = json.loads(locks_after_srv.stdout)
        results["s2"]["locksAfter"] = {"exit": locks_after_srv.returncode,
                                       "counts": locks_after_srv_json.get("counts"),
                                       "leases": locks_after_srv_json.get("leases")}
        results["s2"]["dbIntegrity"] = {
            "quickCheck": h.db_query("PRAGMA quick_check")[0]["quick_check"]
            if "quick_check" in (h.db_query("PRAGMA quick_check")[0] if h.db_query("PRAGMA quick_check") else {})
            else h.db_query("PRAGMA quick_check"),
            "foreignKeyCheck": h.db_query("PRAGMA foreign_key_check"),
        }

        # --- Scenario 3: revoke a workspace while a process lease is active ---
        ws3_dir = h.live / "ws-restart-revoke"
        ws3_dir.mkdir(mode=0o700, parents=True)
        (ws3_dir / "seed.txt").write_text("revoke-seed\n")
        added3 = h.cli("workspace-add-revoke", admin, "ctl", "--url", h.base, "workspaces", "add",
                       "--device", h.device, "--path", ws3_dir, "--label", "restart-revoke",
                       "--permissions", "read,write,exec")
        ws3 = json.loads(added3.stdout)["workspaceId"]
        h.cli("workspace-confirm-revoke", admin, "ctl", "--url", h.base, "workspaces", "confirm-root", "--id", ws3)
        conv_rev = h.clone_client("restart-revoke")
        ctx_rev = h.setup_context(conv_rev, adapter_id="host-restart-revoke", host_user="restart-user-rev",
                                  host_space="restart-space-rev", target_device=h.device,
                                  target_workspace=ws3, shared_paths=(), confirm=True)
        results["contexts"]["revoke"] = ctx_rev
        proc_d = start_long_process(h, conv_rev, ws3, "proc-d", 8)
        while not proc_d["leaseObserved"]:
            time.sleep(0.2)
            proc_d["leaseObserved"] = [r for r in lease_rows(h, ws3) if r["call_id"] == proc_d["payload"].get("call_id")
                                       and r["state"] == "active"]
        rc_e, reply_e = h.rpc(conv_rev, "write_file", {
            "deviceId": h.device, "workspaceId": ws3, "path": "revoked-queued.txt",
            "content": "must-not-write\n", "mode": "rewrite"}, "revoke-queued-write")
        e_payload = payload_of(h, reply_e)
        e_cid = e_payload.get("call_id")
        results["s3"] = {
            "processD": {"payload": safe(proc_d["payload"]),
                         "lease": {k: v for k, v in proc_d["leaseObserved"][0].items() if k != "lease_id"}},
            "queuedWrite": {"exit": rc_e, "payload": safe(e_payload)},
        }
        # Revoke via the delivered management CLI while the holder is still live.
        rev = h.cli("workspace-revoke-active", admin, "ctl", "--url", h.base,
                    "workspaces", "revoke", "--id", ws3)
        results["s3"]["revokeExit"] = rev.returncode
        rev_json = json.loads(rev.stdout) if rev.stdout.strip() else {}
        results["s3"]["revokeStatus"] = rev_json.get("status") or rev_json.get("workspace", {}).get("status")
        terminal_e = wait_call_terminal(h, conv_rev, e_cid, 25) if e_cid else {}
        results["s3"]["queuedTerminal"] = safe(terminal_e)
        results["s3"]["queuedRowTerminal"] = call_row(h, e_cid) if e_cid else {}
        results["s3"]["queuedCountsTerminal"] = call_counts(h, e_cid) if e_cid else {}
        results["s3"]["queuedEvents"] = call_events(h, e_cid) if e_cid else []
        results["s3"]["leaseAfterRevoke"] = wait_until(
            lambda: [r for r in lease_rows(h, ws3) if r["call_id"] == proc_d["payload"].get("call_id")
                     and r["state"] in ("released", "unknown")], 20)
        results["s3"]["leaseAfterRevoke"] = [{k: r[k] for k in r if k != "lease_id"}
                                             for r in results["s3"]["leaseAfterRevoke"]]
        # Wait briefly to show no continued renewal and no queued dispatch.
        time.sleep(2.5)
        results["s3"]["leaseLater"] = [{k: r[k] for k in r if k != "lease_id"} for r in lease_rows(h, ws3)]
        results["s3"]["ownerResultAfterRevoke"] = safe(payload_of(h, h.rpc(
            conv_rev, "get_tool_result", {"call_id": proc_d["payload"].get("call_id")})[1]))
        results["s3"]["otherContextReadAfterRevoke"] = safe(payload_of(h, h.rpc(
            conv_other, "get_tool_result", {"call_id": proc_d["payload"].get("call_id")})[1]))
        results["s3"]["unrelatedStillWorks"] = safe(payload_of(h, h.rpc(conv_other, "write_file", {
            "deviceId": h.device, "workspaceId": ws2, "path": "after-revoke.txt",
            "content": "still-ok\n", "mode": "rewrite"}, "restart-other-after-revoke")[1]))
        results["s3"]["revokedFileExists"] = (h.agent_home / "private").exists()
        results["s3"]["revokedCallCounts"] = call_counts(h, proc_d["payload"].get("call_id")) if proc_d["payload"].get("call_id") else {}

        # Read-only observation of any real lease_fenced audit events (no synthetic injection).
        audit_hits = 0
        server_log = h.live / "server.log"
        if server_log.exists():
            with server_log.open("r", encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    if "lease_fenced" in line:
                        audit_hits += 1
        results["leaseFencedObserved"] = {"count": audit_hits,
                                          "diagnostic": "not_naturally_observed" if audit_hits == 0 else "observed"}

        h.summary["results"] = results
        # Summary check flags: all true means the probe's assertions passed.
        checks = {
            "s1_lease_active_before_stop": bool(lease_a.get("state") == "active"),
            "s1_unrelated_write_ok": results["s1"]["unrelatedWorkspaceWrite"].get("state") == "succeeded"
                and results["s1"]["unrelatedAfterRestart"].get("content") == "other-ok\n",
            "s1_queued_before_stop": results["s1"]["queuedRowBeforeStop"].get("queue_state") == "queued"
                and results["s1"]["queuedCountsBeforeStop"].get("permits") == 0,
            "s1_lease_quarantined_after_stop": any(r.get("state") == "quarantine"
                                                   for r in (results["s1"]["leaseAfterStop"] or [])),
            "s1_offline_no_permit": (results["s1"]["queuedCountsWhileOffline"].get("permits") == 0
                                     and results["s1"]["queuedCountsWhileOffline"].get("offlineCalls") == 0),
            "s1_epoch_incremented": isinstance(results["s1"].get("epochAfterRestart"), int)
                and results["s1"]["epochAfterRestart"] > epoch_before,
            "s1_lease_released_after_drain": bool(results["s1"]["leaseAfterRestart"])
                and all(r.get("state") == "released" for r in results["s1"]["leaseAfterRestart"]),
            "s1_queued_succeeded_once": results["s1"]["queuedTerminal"].get("state") == "succeeded"
                and results["s1"]["queuedCountsTerminal"].get("permits") == 1
                and len(results["s1"]["queuedCountsTerminal"].get("attempts", [])) == 1
                and results["s1"]["readBackQueued"].get("content") == "after-restart\n"
                and (results["s1"]["queuedCountsTerminal"].get("sideEffects") or [{}])[0].get("target_after")
                    == hashlib.sha256(b"after-restart\n").hexdigest(),
            "s1_queue_terminal": results["s1"]["queuedRowTerminal"].get("queue_state") == "finished",
            "s2_lease_released_after_service_restart": bool(results["s2"]["leaseAfter"])
                and all(r.get("state") == "released" for r in results["s2"]["leaseAfter"]),
            "s2_queued_succeeded_once": results["s2"]["queuedTerminal"].get("state") == "succeeded"
                and results["s2"]["queuedCountsTerminal"].get("permits") == 1
                and len(results["s2"]["queuedCountsTerminal"].get("attempts", [])) == 1
                and results["s2"]["readBackQueued"].get("content") == "after-service-restart\n"
                and (results["s2"]["queuedCountsTerminal"].get("sideEffects") or [{}])[0].get("target_after")
                    == hashlib.sha256(b"after-service-restart\n").hexdigest(),
            "s2_process_not_replayed": len(results["s2"]["processBCounts"].get("attempts", [])) == 1,
            "s2_no_held_fake_lock": (results["s2"]["locksAfter"].get("counts") or {}).get("heldLocks") == 0,
            "s2_db_integrity": (results["s2"]["dbIntegrity"].get("quickCheck") == [{"quick_check": "ok"}]
                                or results["s2"]["dbIntegrity"].get("quickCheck") == "ok")
                and results["s2"]["dbIntegrity"].get("foreignKeyCheck") == [],
            "s3_queued_failed_after_revoke": results["s3"]["queuedRowTerminal"].get("state") == "failed"
                and results["s3"]["queuedRowTerminal"].get("queue_state") == "revoked"
                and results["s3"]["queuedRowTerminal"].get("error") == "management_revoked"
                and results["s3"]["queuedCountsTerminal"].get("permits") == 0
                and len(results["s3"]["queuedCountsTerminal"].get("attempts", [])) == 0
                and any(e.get("type") == "failed" and e.get("delivery") == "not_sent"
                        for e in results["s3"]["queuedEvents"]),
            "s3_lease_released_or_unknown": bool(results["s3"]["leaseAfterRevoke"])
                and all(r.get("state") in ("released", "unknown") for r in results["s3"]["leaseAfterRevoke"]),
            "s3_owner_cannot_read_after_revoke": results["s3"]["ownerResultAfterRevoke"].get("code") in
                ("target_authorization_changed", "authorization_changed", "workspace_forbidden",
                 "trusted_context_revoked", "call_not_found"),
            "s3_other_context_denied": results["s3"]["otherContextReadAfterRevoke"].get("code") in
                ("call_not_found", "resource_forbidden", "target_authorization_changed"),
            "s3_unrelated_still_works": results["s3"]["unrelatedStillWorks"].get("state") == "succeeded",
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
