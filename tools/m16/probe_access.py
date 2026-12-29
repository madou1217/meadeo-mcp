#!/usr/bin/env python3
"""Real-service probe for M16 permissions, private/shared targets and OS sandbox."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shlex
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, PY


def result_of(h: LiveHarness, reply: dict) -> dict:
    payload = h.payload(reply)
    if not payload and isinstance(reply, dict):
        payload = {"code": reply.get("error") or reply.get("code") or "no_structured_content"}
        if isinstance(reply.get("stderr"), str):
            payload["stderr"] = reply["stderr"][:300]
        if isinstance(reply.get("raw"), str):
            payload["raw"] = reply["raw"][:300]
    return payload


def process_output(payload: dict) -> dict:
    out = {}
    for name in ("stdout", "stderr"):
        page = payload.get(name)
        if isinstance(page, dict):
            out[name] = page.get("data", "")
            out[name + "Eof"] = page.get("eof")
    return out


def wait_process_started(h: LiveHarness, home: Path, payload: dict, timeout: float = 10) -> dict:
    """A durable start_process may return acknowledged before the agent receipt."""
    if payload.get("session_id") or not payload.get("call_id"):
        return payload
    deadline = time.time() + timeout
    current = payload
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": payload["call_id"]}, record=False)
        current = result_of(h, reply)
        result = current.get("result") if isinstance(current.get("result"), dict) else {}
        if result.get("session_id") or current.get("session_id"):
            merged = dict(payload)
            merged.update({k: v for k, v in current.items() if v is not None})
            merged.update({k: v for k, v in result.items() if v is not None})
            return merged
        if current.get("state") in ("failed", "reconciling", "unknown"):
            break
        time.sleep(0.05)
    return current


def wait_call(h: LiveHarness, home: Path, cid: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, reply = h.rpc(home, "get_tool_result", {"call_id": cid})
        last = result_of(h, reply)
        process_state = (last.get("result") or {}).get("process_state") or last.get("process_state")
        process_final = last.get("processFinal")
        if last.get("state") in ("failed", "reconciling", "unknown") or process_final or (
                last.get("state") == "succeeded" and process_state not in (None, "running")):
            return last
        time.sleep(0.15)
    return last


def main() -> int:
    h = LiveHarness("r19-access")
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        ctx_a = h.setup_context(client, adapter_id="host-access-a", host_user="access-user-a",
                                host_space="space-a", shared_paths=("shared",))
        conv_b = h.clone_client("access-conv-b")
        ctx_b = h.setup_context(conv_b, adapter_id="host-access-b", host_user="access-user-a",
                                host_space="space-a", shared_paths=("shared",))
        h.summary["contexts"] = {"a": ctx_a["contextId"], "b": ctx_b["contextId"]}
        results = {}

        # Private workspace snapshot isolation and explicit shared target.
        _, reply_a = h.rpc(client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                   "path": "private.txt", "content": "A-private\n",
                                                   "mode": "rewrite"}, "access-private-a")
        results["private_write_a"] = result_of(h, reply_a)
        _, reply_a_read = h.rpc(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                      "path": "private.txt"})
        results["private_read_a"] = result_of(h, reply_a_read)
        _, reply_b_read = h.rpc(conv_b, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                      "path": "private.txt"})
        results["private_read_b"] = result_of(h, reply_b_read)
        results["private_not_on_real_root"] = not (h.ws / "private.txt").exists()

        _, reply_sh_a = h.rpc(client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                     "path": "shared/shared.txt", "content": "A-shared\n",
                                                     "mode": "rewrite"}, "access-shared-a")
        results["shared_write_a"] = result_of(h, reply_sh_a)
        _, reply_sh_b = h.rpc(conv_b, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                     "path": "shared/shared.txt", "content": "B-shared\n",
                                                     "mode": "rewrite", "expected_sha256": hashlib.sha256(b"A-shared\n").hexdigest()},
                              "access-shared-b")
        results["shared_write_b"] = result_of(h, reply_sh_b)
        _, reply_sh_read = h.rpc(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                       "path": "shared/shared.txt"})
        results["shared_read_a"] = result_of(h, reply_sh_read)
        results["shared_real_content"] = (h.ws / "shared/shared.txt").read_text()

        # Conditional concurrent shared write: exactly one winner, visible conflict.
        base = b"conflict-base\n"
        (h.ws / "shared/conflict.txt").write_bytes(base)
        base_sha = hashlib.sha256(base).hexdigest()

        def conditional(label: str, home: Path, content: str):
            started = time.time()
            _, reply = h.rpc(home, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                   "path": "shared/conflict.txt", "content": content,
                                                   "mode": "rewrite", "expected_sha256": base_sha},
                             "access-conflict-" + label)
            return {"label": label, "started": started, "finished": time.time(), "payload": result_of(h, reply)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = [pool.submit(conditional, "a", client, "C1\n"),
                    pool.submit(conditional, "b", conv_b, "C2\n")]
            conflict = [f.result() for f in futs]
        results["conditional_shared_write"] = conflict
        results["conditional_file_content"] = (h.ws / "shared/conflict.txt").read_text()

        # Concurrent writes to different shared files take the same shared root lock
        # and must not overlap in lease interval.
        def shared_write(label: str, home: Path, name: str, content: str):
            started = time.time()
            _, reply = h.rpc(home, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                   "path": "shared/" + name, "content": content,
                                                   "mode": "rewrite"}, "access-order-" + label)
            return {"label": label, "started": started, "finished": time.time(), "payload": result_of(h, reply)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = [pool.submit(shared_write, "a", client, "order-a.txt", "order-a\n"),
                    pool.submit(shared_write, "b", conv_b, "order-b.txt", "order-b\n")]
            ordered = [f.result() for f in futs]
        results["shared_order_writes"] = ordered
        results["shared_order_files"] = {n: (h.ws / "shared" / n).read_text() for n in ("order-a.txt", "order-b.txt")}

        # Exec-only workspace: can confirm target and run process, but file R/W denied.
        ws_exec = h.live / "ws-exec"
        ws_exec.mkdir(mode=0o700, parents=True)
        (ws_exec / "seed.txt").write_text("exec-seed\n")
        added = h.cli("workspace-add-exec", h.live / "admin", "ctl", "--url", h.base,
                      "workspaces", "add", "--device", h.device, "--path", ws_exec,
                      "--label", "exec-only", "--permissions", "exec")
        exec_workspace = json.loads(added.stdout)["workspaceId"]
        h.cli("workspace-confirm-exec", h.live / "admin", "ctl", "--url", h.base,
              "workspaces", "confirm-root", "--id", exec_workspace)
        conv_exec = h.clone_client("access-exec")
        ctx_exec = h.setup_context(conv_exec, adapter_id="host-access-exec", host_user="access-user-a",
                                   host_space="space-a", target_device=h.device,
                                   target_workspace=exec_workspace, shared_paths=())
        _, denied_read = h.rpc(conv_exec, "read_file", {"deviceId": h.device, "workspaceId": exec_workspace,
                                                        "path": "seed.txt"})
        results["exec_only_read_file"] = result_of(h, denied_read)
        _, denied_write = h.rpc(conv_exec, "write_file", {"deviceId": h.device, "workspaceId": exec_workspace,
                                                          "path": "blocked.txt", "content": "no\n",
                                                          "mode": "rewrite"}, "access-exec-write")
        results["exec_only_write_file"] = result_of(h, denied_write)

        script = f"""
import json, os, socket
out = {{}}
try:
    out["seed"] = open("seed.txt").read().strip()
except Exception as exc:
    out["seed_error"] = type(exc).__name__
try:
    open("root-write.txt", "w").write("x")
    out["root_write"] = "ALLOWED"
except Exception as exc:
    out["root_write"] = type(exc).__name__
for key, env in (("home_write", "HOME"), ("tmp_write", "TMPDIR"), ("cache_write", "XDG_CACHE_HOME")):
    try:
        path = os.path.join(os.environ[env], key + ".txt")
        open(path, "w").write("ok")
        out[key] = "ALLOWED"
    except Exception as exc:
        out[key] = type(exc).__name__
try:
    open({str(ws_exec / 'seed.txt')!r}).read()
    out["outside_read"] = "ALLOWED"
except Exception as exc:
    out["outside_read"] = type(exc).__name__
try:
    open({str(h.live / 'server' / 'server.sqlite3')!r}, "rb").read(1)
    out["server_private_read"] = "ALLOWED"
except Exception as exc:
    out["server_private_read"] = type(exc).__name__
try:
    socket.create_connection(("127.0.0.1", 1), timeout=0.3)
    out["network"] = "ALLOWED"
except Exception as exc:
    out["network"] = type(exc).__name__
try:
    os.kill(os.getppid(), 0)
    out["signal"] = "ALLOWED"
except Exception as exc:
    out["signal"] = type(exc).__name__
out["cwd"] = os.getcwd()
print(json.dumps(out, sort_keys=True))
"""
        exec_command = shlex.join([PY, "-IS", "-c", script])
        _, reply_proc = h.rpc(conv_exec, "start_process", {
            "deviceId": h.device, "workspaceId": exec_workspace,
            "command": exec_command,
            "run_timeout_ms": 10000, "timeout_ms": 2000}, "access-exec-proc")
        proc_payload = wait_process_started(h, conv_exec, result_of(h, reply_proc))
        results["exec_only_process"] = proc_payload
        results["exec_only_process_output"] = process_output(proc_payload)
        exec_cid = proc_payload.get("call_id")
        if exec_cid:
            results["exec_only_process_final"] = wait_call(h, conv_exec, exec_cid, 10)
        results["exec_only_leases"] = h.db_query(
            "SELECT state,count(*) AS n FROM workspace_write_leases WHERE workspace_id=? GROUP BY state",
            (exec_workspace,))

        # Writable process holds workspace write lease; concurrent write waits then completes.
        long_script = "import time; time.sleep(2.5); open('proc-done.txt','w').write('done'); print('proc-done')"
        _, reply_long = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", long_script]),
            "run_timeout_ms": 10000, "timeout_ms": 300}, "access-long-proc")
        long_payload = wait_process_started(h, client, result_of(h, reply_long))
        long_cid = long_payload.get("call_id")
        results["writable_process_start"] = {k: long_payload.get(k) for k in
                                             ("call_id", "state", "process_state", "pid", "pgid", "session_id", "queue")}
        time.sleep(0.3)
        results["active_leases_during_process"] = h.db_query(
            "SELECT lock_key,state,device_epoch,lease_epoch,expires_at,call_id FROM workspace_write_leases WHERE workspace_id=? AND state='active'",
            (h.workspace,))
        locks_cmd = h.cli("locks-during-process", h.live / "admin", "ctl", "--url", h.base,
                          "workspaces", "locks", "--id", h.workspace)
        locks_view = json.loads(locks_cmd.stdout)
        results["locks_view_during_process"] = {
            "exit": locks_cmd.returncode,
            "counts": locks_view.get("counts"),
            "leases": [{k: l.get(k) for k in ("callId", "lockKey", "state", "ownerLabel", "deviceEpoch",
                                               "leaseEpoch", "expiresAt", "expired", "waiters")}
                       for l in locks_view.get("leases", [])],
        }
        _, reply_wait = h.rpc(client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                     "path": "after-proc.txt", "content": "after\n",
                                                     "mode": "rewrite"}, "access-after-proc")
        wait_payload = result_of(h, reply_wait)
        results["write_while_process_active"] = {k: wait_payload.get(k) for k in
                                                 ("call_id", "state", "queue", "code", "path")}
        wait_cid = wait_payload.get("call_id")
        results["write_final_after_process"] = wait_call(h, client, wait_cid, 15) if wait_cid else {}
        results["process_final_after"] = wait_call(h, client, long_cid, 15) if long_cid else {}
        results["leases_after_process"] = h.db_query(
            "SELECT state,count(*) AS n FROM workspace_write_leases WHERE workspace_id=? GROUP BY state",
            (h.workspace,))

        # Cross-conversation process handle rejection: B knows A's live session id.
        live_script = "import time; time.sleep(4); print('finished')"
        _, reply_live = h.rpc(client, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", live_script]),
            "run_timeout_ms": 10000, "timeout_ms": 300}, "access-handle-owner")
        live_payload = wait_process_started(h, client, result_of(h, reply_live))
        session_id = live_payload.get("session_id")
        owner_cid = live_payload.get("call_id")
        results["handle_owner_start"] = {k: live_payload.get(k) for k in
                                         ("call_id", "state", "process_state", "pid", "pgid", "session_id")}
        if session_id:
            _, reply_cross_read = h.rpc(conv_b, "read_process_output", {
                "deviceId": h.device, "workspaceId": h.workspace, "session_id": session_id,
                "stream": "both", "mode": "bytes", "offset": 0, "length": 1024})
            results["cross_read_handle"] = result_of(h, reply_cross_read)
            _, reply_cross_kill = h.rpc(conv_b, "kill_process", {
                "deviceId": h.device, "workspaceId": h.workspace, "session_id": session_id}, "access-cross-kill")
            results["cross_kill_handle"] = result_of(h, reply_cross_kill)
            _, reply_owner_list = h.rpc(client, "list_sessions", {"deviceId": h.device, "workspaceId": h.workspace})
            results["owner_sessions_after_cross"] = result_of(h, reply_owner_list)
            _, reply_b_list = h.rpc(conv_b, "list_sessions", {"deviceId": h.device, "workspaceId": h.workspace})
            results["b_sessions_after_cross"] = result_of(h, reply_b_list)
            results["owner_process_final"] = wait_call(h, client, owner_cid, 10) if owner_cid else {}

        h.summary["results"] = results
        checks = {
            "private_a_read": results["private_read_a"].get("content") == "A-private\n",
            "private_b_isolated": results["private_read_b"].get("code") in ("not_found", "file_unavailable", "not_found"),
            "private_not_on_real_root": results["private_not_on_real_root"],
            "shared_a_written": results["shared_write_a"].get("afterSha256") is not None,
            "shared_b_written": results["shared_write_b"].get("afterSha256") is not None,
            "shared_read_after_b": results["shared_read_a"].get("content") == "B-shared\n",
            "shared_real_after_b": results["shared_real_content"] == "B-shared\n",
            "conditional_one_winner": sorted(1 if p["payload"].get("afterSha256") else 0 for p in conflict) == [0, 1]
                and any(p["payload"].get("code") in ("digest_mismatch", "file_changed") for p in conflict),
            "conditional_no_silent_overwrite": results["conditional_file_content"] in ("C1\n", "C2\n"),
            "shared_order_both_ok": all(p["payload"].get("afterSha256") for p in ordered),
            "shared_order_files": results["shared_order_files"] == {"order-a.txt": "order-a\n", "order-b.txt": "order-b\n"},
            "exec_only_read_denied": results["exec_only_read_file"].get("code") == "target_permission_denied",
            "exec_only_write_denied": results["exec_only_write_file"].get("code") == "target_permission_denied",
            "exec_only_process_started": bool(results["exec_only_process"].get("session_id"))
                and results["exec_only_process"].get("process_state") in ("exited", "running"),
            "exec_only_no_write_lock": results["exec_only_leases"] == [],
            "writable_process_lease_active": bool(results["active_leases_during_process"]),
            "write_waited_for_process": results["write_while_process_active"].get("state") in ("queued", "succeeded")
                and (results["write_while_process_active"].get("queue") is not None
                     or results["write_while_process_active"].get("state") == "succeeded"),
            "write_completed": results["write_final_after_process"].get("state") == "succeeded",
            "cross_read_rejected": results["cross_read_handle"].get("code") in
                ("process_session_not_found", "resource_forbidden", "not_found"),
            "cross_kill_rejected": results["cross_kill_handle"].get("code") in
                ("process_session_not_found", "resource_forbidden", "not_found"),
            "owner_session_survived": results["owner_process_final"].get("state") == "succeeded",
        }
        try:
            sandbox_out = json.loads(results["exec_only_process_output"].get("stdout", "").strip().splitlines()[-1])
            checks.update({
                "sandbox_seed_read": sandbox_out.get("seed") == "exec-seed",
                "sandbox_root_write_denied": sandbox_out.get("root_write") == "PermissionError",
                "sandbox_home_write": sandbox_out.get("home_write") == "ALLOWED",
                "sandbox_tmp_write": sandbox_out.get("tmp_write") == "ALLOWED",
                "sandbox_cache_write": sandbox_out.get("cache_write") == "ALLOWED",
                "sandbox_outside_read_denied": sandbox_out.get("outside_read") == "PermissionError",
                "sandbox_server_private_denied": sandbox_out.get("server_private_read") == "PermissionError",
                "sandbox_network_denied": sandbox_out.get("network") == "PermissionError",
                "sandbox_signal_denied": sandbox_out.get("signal") == "PermissionError",
            })
            results["sandbox_process_probe"] = sandbox_out
        except Exception as exc:  # noqa: BLE001
            results["sandbox_process_probe_parse_error"] = str(exc)
            for key in ("sandbox_seed_read", "sandbox_root_write_denied", "sandbox_home_write",
                        "sandbox_tmp_write", "sandbox_cache_write", "sandbox_outside_read_denied",
                        "sandbox_server_private_denied", "sandbox_network_denied", "sandbox_signal_denied"):
                checks[key] = False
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
