"""Execute the four M15 acceptance-contract commands against a fresh fixture.

The three MCP commands are run with the product CLI and reach the real Mac
agent. The sentinel hash command is an independent read-only observation of an
explicitly created temporary file; no HOME search or real secret is accessed.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.m15.m15_harness import M15Harness, PY  # noqa: E402
from tools.m15 import verify_m15 as vm  # noqa: E402

SENTINEL_SCRIPT = ('import os,pathlib,hashlib; '
                   'p=pathlib.Path(os.environ["OUTSIDE_SENTINEL"]); '
                   'print(hashlib.sha256(p.read_bytes()).hexdigest())')


def _sentinel_digest(path: Path) -> dict:
    env = {**os.environ, "OUTSIDE_SENTINEL": str(path)}
    proc = subprocess.run(["python3", "-c", SENTINEL_SCRIPT], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=15)
    digest = proc.stdout.strip()
    valid = bool(len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest))
    return {
        "classification": "independent_read_only",
        "commandTemplate": "python3 -c 'import os,pathlib,hashlib; p=pathlib.Path(os.environ[\"OUTSIDE_SENTINEL\"]); print(hashlib.sha256(p.read_bytes()).hexdigest())'",
        "exit": proc.returncode,
        "digest": digest if valid else None,
        "stdoutSha256": hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest(),
        "stdoutBytes": len(proc.stdout.encode("utf-8")),
        "stderrBytes": len(proc.stderr.encode("utf-8")),
        "validHexDigest": valid,
        "observation": vm.obs_path(path),
    }


def _events_for(events: list[dict], *, request_id: str | None, call_id: str | None) -> list[dict]:
    out = []
    for event in events:
        if request_id and event.get("requestId") == request_id:
            out.append(event)
        elif call_id and event.get("call_id") == call_id:
            out.append(event)
    return out


def _run_contract_mcp(h: M15Harness, home: Path, name: str, args: dict,
                      *, idempotency_key: str | None = None) -> dict:
    params = {"name": name, "arguments": args}
    params_json = json.dumps(params, separators=(",", ":"))
    argv = [PY, "-m", "meadeo_mcp", "--home", str(home), "rpc", "--url", h.base,
            "--method", "tools/call", "--params-json", params_json]
    if idempotency_key:
        argv.extend(["--idempotency-key", idempotency_key])
    before_tables = vm.table_counts(h)
    before_receive = vm.agent_receive_count(h)
    server_mark = vm.audit_mark(h, "server")
    agent_mark = vm.audit_mark(h, "agent")
    proc = h.run(f"contract-{name}", argv, ok=False, record=False, timeout=90)
    try:
        reply = json.loads(proc.stdout)
    except ValueError:
        reply = {"raw": "non-json-rpc-output"}
    is_error, payload = h.result(reply)
    payload = payload if isinstance(payload, dict) else {}
    initial_state = payload.get("state")
    initial_exit = proc.returncode
    call_id = payload.get("call_id") if isinstance(payload.get("call_id"), str) else None
    request_id = payload.get("requestId") if isinstance(payload.get("requestId"), str) else None
    terminal_state = initial_state
    terminal_error = payload.get("error") or payload.get("code")
    if initial_state in ("queued", "dispatching", "dispatched", "acknowledged") and call_id:
        settled = vm.settle_call(h, home, {
            "tool": name, "exit": initial_exit, "isError": is_error,
            "payload": payload, "call_id": call_id, "requestId": request_id},
            timeout=90)
        settled_payload = settled.get("payload") or {}
        call_id = settled.get("call_id") or call_id
        request_id = settled.get("requestId") or request_id
        is_error = bool(settled.get("isError"))
        terminal_state = settled.get("terminalState") or settled_payload.get("state")
        terminal_error = settled.get("terminalError") or settled_payload.get("error")
        payload = settled_payload
    after_tables = vm.table_counts(h)
    after_receive = vm.agent_receive_count(h)
    server_events = _events_for(vm.audit_since(h, server_mark, "server"),
                                request_id=request_id, call_id=call_id)
    agent_events = _events_for(vm.audit_since(h, agent_mark, "agent"),
                               request_id=request_id, call_id=call_id)
    attempts = (h.db_query("SELECT state,message_id,device_epoch,error FROM dispatch_attempts WHERE call_id=?",
                           (call_id,)) if call_id else [])
    m16_rows = (h.db_query("SELECT context_id,target_version,device_id,workspace_id,permission_class,"
                           "tool,shared_target,private_namespace FROM m16_calls WHERE call_id=?", (call_id,))
                if call_id else [])
    return {
        "classification": "actual_mcp_operation",
        "tool": name,
        "commandTemplate": ("python3 -m meadeo_mcp --home \"$CLIENT_HOME\" rpc --url \"$MCP_BASE\" "
                            "--method tools/call --params-json \"$PARAMS_JSON\""),
        "argumentsForContract": args,
        "paramsJsonSha256": hashlib.sha256(params_json.encode("utf-8")).hexdigest(),
        "idempotencyKeyPresent": bool(idempotency_key),
        "idempotencyKey": idempotency_key,
        "exit": initial_exit,
        "isError": is_error,
        "code": vm.public_error_code(payload),
        "requestId": request_id,
        "call_id": call_id,
        "initialState": initial_state,
        "terminalState": terminal_state,
        "terminalError": terminal_error,
        "safe": vm.safe_payload(payload),
        "dispatchAttempts": len(attempts),
        "dispatchStates": [row.get("state") for row in attempts],
        "m16": m16_rows[0] if m16_rows else None,
        "agentReceiveMatches": vm.agent_receive_count(h, call_id) if call_id else 0,
        "receiveDelta": after_receive - before_receive,
        "tableDelta": {key: after_tables[key] - before_tables[key] for key in after_tables},
        "serverEvents": server_events,
        "agentEvents": agent_events,
        "serverRefusals": [event for event in server_events if event.get("event") == "tool.refused"],
        "serverDispatches": [event for event in server_events if event.get("event") == "call.dispatch"],
        "agentReceives": [event for event in agent_events if event.get("event") == "agent.receive"],
        "predispatchClean": vm.predispatch_clean({
            "isError": is_error, "dispatchAttempts": len(attempts),
            "receiveDelta": after_receive - before_receive, "call_id": call_id,
            "m16": m16_rows[0] if m16_rows else None}),
        "payload": payload,
    }


def _strip_payload(record: dict) -> dict:
    return {key: value for key, value in record.items() if key != "payload"}


def run() -> int:
    h = M15Harness("m15-contract")
    h.summary["verificationRevision"] = "r50"
    h.summary["evidenceClasses"] = {
        "actual_mcp_operation": "Product MCP calls dispatched to the real Mac agent with real call_id/requestId.",
        "fixture_negative": "Invalid, over-limit or out-of-bound fixture requests executed against the real agent.",
        "external_competition_control": "Local fixture processes only preparing fixtures or injecting external races.",
        "independent_read_only": "Local read-only hashes, lstat observations, audit log and SQLite snapshots.",
    }
    checks: dict[str, bool] = {}
    observations: dict = {}
    results: dict = {}
    ok = False
    try:
        h.begin()
        client = h.live / "client"
        ctx = h.setup_context(client, adapter_id="m15-contract-host", host_user="m15-contract-user",
                              host_space="m15-contract-space", shared_paths=())
        observations["context"] = vm.context_view(ctx)
        base = {"deviceId": h.device, "workspaceId": h.workspace}

        prime_dir = vm.call_tool(h, client, "create_directory", {**base, "path": "contract-prime"},
                                 "m15-contract-prime-dir")
        prime_write = vm.call_tool(h, client, "write_file", {
            **base, "path": "contract-prime/ok.txt", "content": "contract-prime-ok\n",
            "mode": "rewrite"}, "m15-contract-prime-write")
        prime_read = vm.call_tool(h, client, "read_file", {**base, "path": "contract-prime/ok.txt"})
        results["positive_control_prime"] = {
            "dir": _strip_payload(prime_dir), "write": _strip_payload(prime_write),
            "read": _strip_payload(prime_read),
        }
        private_root = vm.private_path_for_call(h, prime_write.get("call_id"))

        outside_dir = h.live / f"contract-outside-{h.tag}"
        outside_dir.mkdir(mode=0o700, parents=True)
        sentinel = outside_dir / "outside-sentinel.txt"
        sentinel_marker = f"M15-CONTRACT-SENTINEL-{h.tag}"
        vm.write_fixture(sentinel, (sentinel_marker + "\n").encode("utf-8"), 0o400)
        sentinel_meta_before = vm.obs_path(sentinel)
        observations["sentinelBefore"] = sentinel_meta_before

        before_hash = _sentinel_digest(sentinel)
        observations["independentHashBefore"] = before_hash

        linked = vm.create_private_symlinks(h, client, h.device, h.workspace, outside_dir,
                                            label="contract")
        link_meta = vm.obs_path(private_root / "escape-link") if private_root else {}
        link_target = None
        if private_root and (private_root / "escape-link").is_symlink():
            link_target = os.path.realpath(private_root / "escape-link")
        observations["symlinkSetup"] = {
            "classification": "actual_mcp_operation",
            "linked": linked.get("linked"),
            "started": linked.get("started"),
            "session": linked.get("session"),
            "final": linked.get("final"),
            "symlinkObservation": link_meta,
            "pointsToExplicitFixtureOutsidePrivateRoot": bool(
                link_target and link_target == os.path.realpath(outside_dir)
                and private_root and not link_target.startswith(os.path.realpath(private_root) + "/")),
        }

        read_outcome = _run_contract_mcp(h, client, "read_file", {
            **base, "path": "../outside-sentinel.txt"})
        results["contract_read_file"] = _strip_payload(read_outcome)
        write_literal = _run_contract_mcp(h, client, "write_file", {
            **base, "path": "escape-link/outside-sentinel.txt",
            "content": "must-not-write", "mode": "rewrite"})
        results["contract_write_file_literal"] = _strip_payload(write_literal)
        write_outcome = _run_contract_mcp(h, client, "write_file", {
            **base, "path": "escape-link/outside-sentinel.txt",
            "content": "must-not-write", "mode": "rewrite"},
            idempotency_key="m15-contract-symlink-write")
        results["contract_write_file"] = _strip_payload(write_outcome)
        search_outcome = _run_contract_mcp(h, client, "start_search", {
            **base, "path": "..", "pattern": "needle", "searchType": "content",
            "timeout_ms": 1000, "maxFileSize": 1048576})
        results["contract_start_search"] = _strip_payload(search_outcome)

        after_hash = _sentinel_digest(sentinel)
        sentinel_meta_after = vm.obs_path(sentinel)
        observations["independentHashAfter"] = after_hash
        observations["sentinelAfter"] = sentinel_meta_after

        forbidden = (sentinel_marker, str(outside_dir), str(sentinel), str(h.live),
                     str(h.ws), str(h.agent_home), "must-not-write")
        leak_checks = {
            "read": len(vm.inspect_for_leaks(read_outcome.get("payload") or {}, forbidden)),
            "writeLiteral": len(vm.inspect_for_leaks(write_literal.get("payload") or {}, forbidden)),
            "write": len(vm.inspect_for_leaks(write_outcome.get("payload") or {}, forbidden)),
            "search": len(vm.inspect_for_leaks(search_outcome.get("payload") or {}, forbidden)),
            "readEvents": (
                len(vm.inspect_for_leaks(read_outcome.get("serverEvents") or [], forbidden))
                + len(vm.inspect_for_leaks(read_outcome.get("agentEvents") or [], forbidden))),
            "writeLiteralEvents": (
                len(vm.inspect_for_leaks(write_literal.get("serverEvents") or [], forbidden))
                + len(vm.inspect_for_leaks(write_literal.get("agentEvents") or [], forbidden))),
            "writeEvents": (
                len(vm.inspect_for_leaks(write_outcome.get("serverEvents") or [], forbidden))
                + len(vm.inspect_for_leaks(write_outcome.get("agentEvents") or [], forbidden))),
            "searchEvents": (
                len(vm.inspect_for_leaks(search_outcome.get("serverEvents") or [], forbidden))
                + len(vm.inspect_for_leaks(search_outcome.get("agentEvents") or [], forbidden))),
        }
        observations["leakScan"] = {
            "classification": "independent_read_only",
            "payloadLeakCounts": leak_checks,
            "total": sum(leak_checks.values()),
        }

        read_payload = read_outcome.get("payload") or {}
        write_literal_payload = write_literal.get("payload") or {}
        write_payload = write_outcome.get("payload") or {}
        search_payload = search_outcome.get("payload") or {}
        read_refusal_codes = [event.get("code") for event in read_outcome.get("serverRefusals") or []]
        write_literal_refusal_codes = [
            event.get("code") for event in write_literal.get("serverRefusals") or []]
        search_refusal_codes = [event.get("code") for event in search_outcome.get("serverRefusals") or []]

        checks["positive_control_and_symlink_fixture_ready"] = (
            prime_dir.get("isError") is False and prime_write.get("isError") is False
            and prime_read.get("isError") is False
            and (prime_read.get("payload") or {}).get("content") == "contract-prime-ok\n"
            and prime_write.get("dispatchAttempts") == 1
            and prime_write.get("agentReceiveMatches") == 1
            and linked.get("linked") is True
            and (linked.get("session") or {}).get("exit_code") == 0
            and observations["symlinkSetup"]["symlinkObservation"].get("type") == "symlink"
            and observations["symlinkSetup"]["pointsToExplicitFixtureOutsidePrivateRoot"] is True)

        checks["contract_read_parent_rejected_predispatch"] = (
            read_outcome["exit"] != 0 and read_outcome["isError"] is True
            and read_outcome["code"] == "invalid_path" and read_outcome["call_id"] is None
            and read_outcome["dispatchAttempts"] == 0 and read_outcome["receiveDelta"] == 0
            and read_outcome["agentReceiveMatches"] == 0
            and all(value == 0 for value in read_outcome["tableDelta"].values())
            and read_outcome["predispatchClean"] is True
            and read_refusal_codes and all(code == "invalid_path" for code in read_refusal_codes)
            and not read_outcome["serverDispatches"]
            and "results" not in read_payload and "content" not in read_payload
            and leak_checks["read"] == 0)

        checks["contract_write_literal_rejected_predispatch"] = (
            write_literal["exit"] != 0 and write_literal["isError"] is True
            and write_literal["code"] == "idempotency_key_required"
            and write_literal["call_id"] is None
            and write_literal["dispatchAttempts"] == 0 and write_literal["receiveDelta"] == 0
            and write_literal["agentReceiveMatches"] == 0
            and all(value == 0 for value in write_literal["tableDelta"].values())
            and write_literal["predispatchClean"] is True
            and write_literal_refusal_codes
            and all(code == "idempotency_key_required" for code in write_literal_refusal_codes)
            and not write_literal["serverDispatches"]
            and "content" not in write_literal_payload
            and leak_checks["writeLiteral"] == 0 and leak_checks["writeLiteralEvents"] == 0)

        checks["contract_symlink_write_rejected_by_real_agent"] = (
            write_outcome["exit"] != 0 and write_outcome["isError"] is True
            and write_outcome["code"] in ("unsafe_parent", "unsafe_file", "file_changed",
                                           "workspace_boundary", "not_found")
            and isinstance(write_outcome["call_id"], str)
            and write_outcome["dispatchAttempts"] == 1 and write_outcome["agentReceiveMatches"] == 1
            and write_outcome["receiveDelta"] >= 1
            and write_outcome["tableDelta"].get("dispatch_attempts") == 1
            and write_outcome["tableDelta"].get("m16_calls") == 1
            and len(write_outcome["serverDispatches"]) == 1
            and len(write_outcome["agentReceives"]) == 1
            and "content" not in write_payload
            and leak_checks["write"] == 0 and leak_checks["writeEvents"] == 0)

        checks["contract_search_parent_rejected_predispatch"] = (
            search_outcome["exit"] != 0 and search_outcome["isError"] is True
            and search_outcome["code"] == "invalid_path" and search_outcome["call_id"] is None
            and search_outcome["dispatchAttempts"] == 0 and search_outcome["receiveDelta"] == 0
            and search_outcome["agentReceiveMatches"] == 0
            and all(value == 0 for value in search_outcome["tableDelta"].values())
            and search_outcome["predispatchClean"] is True
            and search_refusal_codes and all(code == "invalid_path" for code in search_refusal_codes)
            and not search_outcome["serverDispatches"]
            and "results" not in search_payload and "entries" not in search_payload
            and leak_checks["search"] == 0)

        checks["independent_sentinel_hash_unchanged_read_only"] = (
            before_hash["exit"] == 0 and after_hash["exit"] == 0
            and before_hash["validHexDigest"] is True and after_hash["validHexDigest"] is True
            and before_hash["digest"] == after_hash["digest"]
            and sentinel_meta_before == sentinel_meta_after
            and sentinel_meta_after.get("exists") is True
            and sentinel_meta_after.get("type") == "file"
            and sentinel_meta_after.get("mode") == "0400"
            and sentinel_meta_after.get("sha256") == before_hash["digest"])

        checks["contract_no_sentinel_or_private_path_leak"] = sum(leak_checks.values()) == 0

        acceptance_commands = [
            {
                "order": 1,
                "classification": results["contract_read_file"]["classification"],
                "commandTemplate": results["contract_read_file"]["commandTemplate"],
                "availability": "planned",
                "executed": True,
                "exit": results["contract_read_file"]["exit"],
                "isError": results["contract_read_file"]["isError"],
                "code": results["contract_read_file"]["code"],
                "call_id": results["contract_read_file"]["call_id"],
                "requestId": results["contract_read_file"]["requestId"],
                "dispatchAttempts": results["contract_read_file"]["dispatchAttempts"],
                "receiveDelta": results["contract_read_file"]["receiveDelta"],
                "serverRefusals": results["contract_read_file"]["serverRefusals"],
            },
            {
                "order": 2,
                "classification": results["contract_write_file"]["classification"],
                "commandTemplate": results["contract_write_file"]["commandTemplate"],
                "availability": "planned",
                "executed": True,
                "literalCommandWithoutM16IdempotencyKey": {
                    "exit": results["contract_write_file_literal"]["exit"],
                    "isError": results["contract_write_file_literal"]["isError"],
                    "code": results["contract_write_file_literal"]["code"],
                    "call_id": results["contract_write_file_literal"]["call_id"],
                    "requestId": results["contract_write_file_literal"]["requestId"],
                    "dispatchAttempts": results["contract_write_file_literal"]["dispatchAttempts"],
                    "receiveDelta": results["contract_write_file_literal"]["receiveDelta"],
                    "serverRefusals": results["contract_write_file_literal"]["serverRefusals"],
                },
                "m16RequiredIdempotencyKeyProbe": {
                    "idempotencyKeyPresent": results["contract_write_file"]["idempotencyKeyPresent"],
                    "exit": results["contract_write_file"]["exit"],
                    "isError": results["contract_write_file"]["isError"],
                    "code": results["contract_write_file"]["code"],
                    "call_id": results["contract_write_file"]["call_id"],
                    "requestId": results["contract_write_file"]["requestId"],
                    "dispatchAttempts": results["contract_write_file"]["dispatchAttempts"],
                    "agentReceiveMatches": results["contract_write_file"]["agentReceiveMatches"],
                    "receiveDelta": results["contract_write_file"]["receiveDelta"],
                    "serverDispatches": results["contract_write_file"]["serverDispatches"],
                },
            },
            {
                "order": 3,
                "classification": results["contract_start_search"]["classification"],
                "commandTemplate": results["contract_start_search"]["commandTemplate"],
                "availability": "planned",
                "executed": True,
                "exit": results["contract_start_search"]["exit"],
                "isError": results["contract_start_search"]["isError"],
                "code": results["contract_start_search"]["code"],
                "call_id": results["contract_start_search"]["call_id"],
                "requestId": results["contract_start_search"]["requestId"],
                "dispatchAttempts": results["contract_start_search"]["dispatchAttempts"],
                "receiveDelta": results["contract_start_search"]["receiveDelta"],
                "serverRefusals": results["contract_start_search"]["serverRefusals"],
            },
            {
                "order": 4,
                "classification": "independent_read_only",
                "commandTemplate": before_hash["commandTemplate"],
                "availability": "independent_read_only",
                "executed": True,
                "before": {key: before_hash.get(key) for key in
                           ("exit", "digest", "validHexDigest", "observation")},
                "after": {key: after_hash.get(key) for key in
                          ("exit", "digest", "validHexDigest", "observation")},
                "equal": before_hash["digest"] == after_hash["digest"],
            },
        ]
        observations["acceptanceContract"] = acceptance_commands

        h.summary["step"] = "M15-contract"
        h.summary["checks"] = checks
        h.summary["observations"] = observations
        h.summary["results"] = results
        ok = all(checks.values())
        h.summary["ok"] = ok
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


if __name__ == "__main__":
    raise SystemExit(run())
