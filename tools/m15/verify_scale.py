"""M15 20-conversation isolation verification through the real Mac MCP agent.

This is a real-business verification driver, not a unit test. Device file,
search and process operations go through the product MCP endpoint and the
real agent. Local code only manages isolated fixtures and reads observations.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.m15.m15_harness import M15Harness, PY  # noqa: E402
from tools.m15 import verify_m15 as vm  # noqa: E402

LANE_COUNT = 20
QUEUED_STATES = ("queued", "dispatching", "dispatched", "acknowledged")


def _code(outcome: dict) -> str | None:
    return vm.public_error_code(outcome.get("payload") or {})


def _summary(outcome: dict, *, classification: str | None = None) -> dict:
    payload = outcome.get("payload") or {}
    record = {
        "tool": outcome.get("tool"),
        "classification": classification,
        "exit": outcome.get("exit"),
        "isError": outcome.get("isError"),
        "call_id": outcome.get("call_id"),
        "requestId": outcome.get("requestId"),
        "code": _code(outcome),
        "state": payload.get("state"),
        "terminalState": outcome.get("terminalState"),
        "terminalError": outcome.get("terminalError"),
        "dispatchAttempts": outcome.get("dispatchAttempts"),
        "dispatchStates": outcome.get("dispatchStates"),
        "agentReceiveMatches": outcome.get("agentReceiveMatches"),
        "receiveDelta": outcome.get("receiveDelta"),
        "tableDelta": outcome.get("tableDelta"),
        "initialState": outcome.get("initialState"),
        "safe": outcome.get("safe") or vm.safe_payload(payload),
    }
    if outcome.get("m16"):
        record["m16"] = outcome["m16"]
    if outcome.get("callAttempts"):
        record["callAttempts"] = outcome["callAttempts"]
    return record


def _invoke_with_retry(h: M15Harness, home: Path, tool: str, args: dict,
                       key: str | None = None, *, timeout: float = 60) -> dict:
    attempts = []
    outcome = {}
    for attempt in range(5):
        outcome = vm.invoke_tool(h, home, tool, args, key, timeout=timeout)
        payload = outcome.get("payload") or {}
        code = vm.public_error_code(payload)
        attempts.append({"try": attempt + 1, "exit": outcome.get("exit"),
                         "isError": outcome.get("isError"), "code": code,
                         "call_id": outcome.get("call_id"),
                         "requestId": outcome.get("requestId")})
        if not (outcome.get("isError") is True and code in ("capacity_exhausted", "device_busy")
                and not outcome.get("call_id")):
            break
        retry_after = payload.get("retryAfter")
        delay = retry_after if isinstance(retry_after, (int, float)) else 0.25 * (attempt + 1)
        time.sleep(min(2.0, max(0.2, float(delay))))
    outcome["callAttempts"] = attempts
    return outcome


def _concurrent(h: M15Harness, items: list[tuple[str, Path, str, dict, str]]) -> dict[str, dict]:
    """Submit one real MCP call per lane concurrently, then settle sequentially."""
    def run_one(item):
        label, home, tool, args, key = item
        return label, home, _invoke_with_retry(h, home, tool, args, key)

    with ThreadPoolExecutor(max_workers=min(LANE_COUNT, len(items))) as pool:
        pending = list(pool.map(run_one, items))
    results: dict[str, dict] = {}
    for label, home, outcome in pending:
        payload = outcome.get("payload") or {}
        if payload.get("state") in QUEUED_STATES:
            outcome = vm.settle_call(h, home, outcome, timeout=90)
        else:
            outcome = vm.refresh_call_metadata(h, outcome)
        results[label] = outcome
    return results


def _sequential(h: M15Harness, home: Path, tool: str, args: dict,
                key: str | None = None, *, timeout: float = 60) -> dict:
    before_tables = vm.table_counts(h)
    before_receive = vm.agent_receive_count(h)
    outcome = _invoke_with_retry(h, home, tool, args, key, timeout=timeout)
    if (outcome.get("payload") or {}).get("state") in QUEUED_STATES:
        outcome = vm.settle_call(h, home, outcome, timeout=timeout)
    after_tables = vm.table_counts(h)
    after_receive = vm.agent_receive_count(h)
    outcome["receiveDelta"] = after_receive - before_receive
    outcome["tableDelta"] = {name: after_tables[name] - before_tables[name] for name in after_tables}
    if outcome.get("call_id"):
        vm.refresh_call_metadata(h, outcome)
    return outcome


def _collect_search(h: M15Harness, home: Path, payload: dict) -> tuple[list[dict], dict]:
    if payload.get("searchState") == "completed" and not payload.get("hasMore"):
        rows = list(payload.get("results") or [])
        summary = {key: payload.get(key) for key in
                   ("search_id", "searchState", "completed", "truncated", "reason",
                    "resultCount", "entries", "readBytes", "skipped")}
        return rows, summary
    if payload.get("search_id"):
        collected = vm.collect_search(h, home, payload)
        return list(collected.get("rows") or []), dict(collected.get("summary") or {})
    return [], {key: payload.get(key) for key in
                ("search_id", "searchState", "completed", "truncated", "reason", "resultCount")}


def _wait_confirmed_process_final(h: M15Harness, home: Path, call_id: str | None,
                                  *, timeout: float = 12) -> dict:
    """Read back the committed process_final notice after the process has been stopped.

    The start call itself settles as soon as the process identity is accepted, so
    get_tool_result can report terminalObservation=unconfirmed until the agent's
    final notice is recorded. Poll for the final fact rather than treating the
    historical running receipt as current state.
    """
    if not call_id:
        return {}
    deadline = time.time() + timeout
    last: dict = {}
    while time.time() < deadline:
        outcome = vm.call_tool(h, home, "get_tool_result", {"call_id": call_id}, timeout=15)
        payload = outcome.get("payload") or {}
        final = payload.get("processFinal") if isinstance(payload.get("processFinal"), dict) else {}
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        merged = {**payload, **result, **final}
        last = {key: merged.get(key) for key in
                ("state", "process_state", "exit_code", "signal", "group_gone", "session_id")}
        if final.get("group_gone") is True:
            return last
        time.sleep(0.12)
    return last


def _probe_script() -> str:
    return (
        "import base64,json,os,sys\n"
        "cfg=json.loads(base64.b64decode(sys.argv[1]).decode('utf-8'))\n"
        "out={'ownAllowed':False,'ownMatches':False,'peerAllowed':False,'peerMatches':False,'peerErrno':None}\n"
        "try:\n"
        " data=open(cfg['own'],'rb').read().decode('utf-8','replace')\n"
        " out['ownAllowed']=True\n"
        " out['ownMatches']=data==cfg['ownMarker']+'\\n'\n"
        "except OSError as exc:\n"
        " out['ownErrno']=getattr(exc,'errno',None)\n"
        "try:\n"
        " data=open(cfg['peer'],'rb').read()\n"
        " out['peerAllowed']=True\n"
        " out['peerMatches']=cfg['peerMarker'].encode('utf-8') in data\n"
        "except OSError as exc:\n"
        " out['peerErrno']=getattr(exc,'errno',None)\n"
        "print('SCALE-PROCESS:'+json.dumps(out,sort_keys=True),flush=True)\n"
    )


def _run_probe(h: M15Harness, home: Path, own_root: Path, peer_root: Path,
               own_marker: str, peer_marker: str, label: str) -> dict:
    script_path = "same/probe.py"
    write_script = _sequential(h, home, "write_file", {
        "deviceId": h.device, "workspaceId": h.workspace, "path": script_path,
        "content": _probe_script(), "mode": "rewrite"}, f"m15-scale-{label}-probe-script")
    cfg = {
        "own": "same/moved.txt",
        "ownMarker": own_marker,
        "peer": str(peer_root / "same" / "moved.txt"),
        "peerMarker": peer_marker,
    }
    encoded = base64.b64encode(json.dumps(cfg, sort_keys=True).encode("utf-8")).decode("ascii")
    command = shlex.join([PY, "-IS", script_path, encoded])
    probe = vm.start_and_collect_process(h, home, command, f"m15-scale-{label}-probe",
                                         run_timeout_ms=15000)
    parsed = vm.parse_probe_result(probe.get("stdout") or "", "SCALE-PROCESS:")
    return {
        "classification": "actual_mcp_operation",
        "write": _summary(write_script, classification="positive_control"),
        "started": _summary(probe.get("started") or {}, classification="positive_control"),
        "session_id": probe.get("session_id"),
        "final": vm.safe_payload(probe.get("final") or {}),
        "output": vm.process_output_summary(probe.get("output") or {}),
        "parsed": parsed,
        "stdoutSha256": hashlib.sha256((probe.get("stdout") or "").encode("utf-8")).hexdigest(),
    }


def run() -> int:
    h = M15Harness("m15-scale")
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
        base = {"deviceId": h.device, "workspaceId": h.workspace}
        lanes: list[dict] = []
        for index in range(LANE_COUNT):
            lane_id = f"{index:02d}"
            home = h.clone_client(f"scale-lane-{lane_id}")
            ctx = h.setup_context(home, adapter_id=f"m15-scale-host-{lane_id}",
                                  host_user="m15-scale-user", host_space="m15-scale-space",
                                  shared_paths=())
            lanes.append({"index": index, "id": lane_id, "home": home, "ctx": ctx,
                          "marker1": f"SCALE-{h.tag}-LANE-{lane_id}-ONE",
                          "marker2": f"SCALE-{h.tag}-LANE-{lane_id}-TWO"})
        observations["contexts"] = [vm.context_view(lane["ctx"]) for lane in lanes]
        all_markers = tuple(value for lane in lanes for value in (lane["marker1"], lane["marker2"]))
        internal_paths = (str(h.live), str(h.ws), str(h.agent_home))

        context_rows = h.db_query(
            "SELECT context_id,adapter_id,host_user,host_space,conversation FROM trusted_contexts "
            "WHERE context_id IN (%s)" % ",".join("?" for _ in lanes),
            tuple(lane["ctx"]["contextId"] for lane in lanes))
        target_rows = h.db_query(
            "SELECT context_id,business_issuer,business_subject,business_tenant,device_id,workspace_id,"
            "shared_paths,permissions FROM conversation_targets WHERE context_id IN (%s)"
            % ",".join("?" for _ in lanes),
            tuple(lane["ctx"]["contextId"] for lane in lanes))
        principals = {(row.get("business_issuer"), row.get("business_subject"), row.get("business_tenant"))
                      for row in target_rows}
        checks["twenty_same_principal_target_distinct_conversations"] = (
            len(lanes) == LANE_COUNT
            and len({lane["ctx"].get("contextId") for lane in lanes}) == LANE_COUNT
            and len({lane["ctx"].get("conversationId") for lane in lanes}) == LANE_COUNT
            and len({lane["ctx"].get("adapterId") for lane in lanes}) == LANE_COUNT
            and len(context_rows) == LANE_COUNT and len(target_rows) == LANE_COUNT
            and len(principals) == 1
            and all(row.get("device_id") == h.device and row.get("workspace_id") == h.workspace
                    and row.get("shared_paths") == "[]" and row.get("permissions") == "read,write,exec"
                    for row in target_rows)
            and all((lane["ctx"].get("target") or {}).get("deviceId") == h.device
                    and (lane["ctx"].get("target") or {}).get("workspaceId") == h.workspace
                    and (lane["ctx"].get("target") or {}).get("sharedPaths") == []
                    for lane in lanes))
        observations["principalSummary"] = {
            "count": len(principals),
            "businessSubjectSha256": hashlib.sha256(
                next(iter(principals))[1].encode("utf-8")).hexdigest() if len(principals) == 1 else None,
            "distinctContexts": len({lane["ctx"].get("contextId") for lane in lanes}),
            "distinctConversations": len({lane["ctx"].get("conversationId") for lane in lanes}),
            "distinctAdapters": len({lane["ctx"].get("adapterId") for lane in lanes}),
            "sharedPaths": "[]",
        }

        mkdir_items = [(lane["id"], lane["home"], "create_directory", {**base, "path": "same"},
                        f"m15-scale-{lane['id']}-mkdir") for lane in lanes]
        dir_results = _concurrent(h, mkdir_items)
        write1_items = []
        for lane in lanes:
            write1_items.append((lane["id"], lane["home"], "write_file", {
                **base, "path": "same/path.txt", "content": lane["marker1"] + "\n",
                "mode": "rewrite"}, f"m15-scale-{lane['id']}-write-one"))
        write1 = _concurrent(h, write1_items)
        reads1 = {lane["id"]: _sequential(h, lane["home"], "read_file", {
            **base, "path": "same/path.txt"}) for lane in lanes}

        write2_items = []
        for lane in lanes:
            write2_items.append((lane["id"], lane["home"], "write_file", {
                **base, "path": "same/path.txt", "content": lane["marker2"] + "\n",
                "mode": "rewrite",
                "expected_sha256": (write1[lane["id"]].get("payload") or {}).get("afterSha256")},
                f"m15-scale-{lane['id']}-write-two"))
        write2 = _concurrent(h, write2_items)
        reads2 = {lane["id"]: _sequential(h, lane["home"], "read_file", {
            **base, "path": "same/path.txt"}) for lane in lanes}

        copy_items = []
        for lane in lanes:
            owned = (reads2[lane["id"]].get("payload") or {}).get("content")
            copy_items.append((lane["id"], lane["home"], "write_file", {
                **base, "path": "same/copied.txt",
                "content": owned if isinstance(owned, str) else "", "mode": "rewrite"},
                f"m15-scale-{lane['id']}-copy"))
        copies = _concurrent(h, copy_items)

        move_items = []
        for lane in lanes:
            move_items.append((lane["id"], lane["home"], "move_file", {
                **base, "source": "same/path.txt", "destination": "same/moved.txt",
                "expected_sha256": (write2[lane["id"]].get("payload") or {}).get("afterSha256")},
                f"m15-scale-{lane['id']}-move"))
        moves = _concurrent(h, move_items)

        moved_reads = {}
        copied_reads = {}
        source_absent = {}
        for lane in lanes:
            moved_reads[lane["id"]] = _sequential(h, lane["home"], "read_file", {
                **base, "path": "same/moved.txt"})
            copied_reads[lane["id"]] = _sequential(h, lane["home"], "read_file", {
                **base, "path": "same/copied.txt"})
            source_absent[lane["id"]] = _sequential(h, lane["home"], "read_file", {
                **base, "path": "same/path.txt"})

        own_only = lanes[0]
        own_only_write = _sequential(h, own_only["home"], "write_file", {
            **base, "path": "only-lane00.txt", "content": own_only["marker2"] + "\n",
            "mode": "rewrite"}, "m15-scale-lane00-only")
        only_reads = {}
        for lane in lanes:
            only_reads[lane["id"]] = _sequential(h, lane["home"], "read_file", {
                **base, "path": "only-lane00.txt"})

        namespaces = []
        roots = []
        for lane in lanes:
            cid = moves[lane["id"]].get("call_id")
            row = h.db_query("SELECT private_namespace,context_id,conversation FROM m16_calls WHERE call_id=?",
                             (cid,))
            namespace = row[0].get("private_namespace") if row else None
            root = vm.private_path_for_call(h, cid)
            namespaces.append(namespace)
            roots.append(root)
            lane["namespace"] = namespace
            lane["root"] = root
            lane["move_call_id"] = cid
        root_stats = [vm.obs_path(root, hash_bytes=False) if root else {} for root in roots]
        disk_files = [vm.obs_path(root / "same" / "moved.txt") if root else {} for root in roots]
        disk_copies = [vm.obs_path(root / "same" / "copied.txt") if root else {} for root in roots]
        checks["twenty_private_namespaces_distinct_and_initialized"] = (
            all(isinstance(ns, str) and re.fullmatch(r"[0-9a-f]{32}", ns) for ns in namespaces)
            and len(set(namespaces)) == LANE_COUNT
            and len({(item.get("dev"), item.get("ino")) for item in root_stats}) == LANE_COUNT
            and len({item.get("sha256") for item in disk_files}) == LANE_COUNT
        )
        observations["namespaces"] = [{
            "lane": lane["id"], "namespace": lane["namespace"],
            "rootDev": root_stats[i].get("dev"), "rootIno": root_stats[i].get("ino"),
            "movedSha256": disk_files[i].get("sha256"),
            "copiedSha256": disk_copies[i].get("sha256"),
        } for i, lane in enumerate(lanes)]

        dispatch_retries: list[dict] = []

        def _positive_dispatch_ok(outcome: dict) -> bool:
            if outcome.get("isError") is not False or outcome.get("agentReceiveMatches") != 1:
                return False
            attempts = outcome.get("dispatchAttempts")
            states = outcome.get("dispatchStates")
            if (not isinstance(attempts, int) or not 1 <= attempts <= 8
                    or not isinstance(states, list) or len(states) != attempts
                    or states[-1] != "receipt"
                    or any(state != "abandoned" for state in states[:-1])):
                return False
            if attempts == 1:
                return True
            cid = outcome.get("call_id")
            if not isinstance(cid, str):
                return False
            dispatched = vm.audit_events(h, "server", event="call.dispatch", call_id=cid)
            errors = vm.audit_events(h, "server", event="call.dispatch_error", call_id=cid)
            results = vm.audit_events(h, "server", event="call.result", call_id=cid)
            uncertain = vm.audit_events(h, "server", event="call.dispatch_uncertain", call_id=cid)
            unconfirmed = vm.audit_events(h, "server", event="call.disposition_unconfirmed", call_id=cid)
            retryable = all(
                item.get("kind") == "OperationalError"
                and str(item.get("detail", "")).startswith(("SQLITE_BUSY", "SQLITE_LOCKED"))
                for item in errors)
            recovered = (len(dispatched) == 1 and len(errors) == attempts - 1
                         and len(results) == 1 and not uncertain and not unconfirmed and retryable)
            if recovered and not any(item["callId"] == cid for item in dispatch_retries):
                dispatch_retries.append({
                    "classification": "actual_mcp_operation",
                    "callId": cid,
                    "requestId": outcome.get("requestId"),
                    "tool": outcome.get("tool"),
                    "dispatchAttempts": attempts,
                    "dispatchStates": states,
                    "serverDispatchEvents": len(dispatched),
                    "dispatchErrorEvents": len(errors),
                    "serverResultEvents": len(results),
                    "agentReceiveMatches": outcome.get("agentReceiveMatches"),
                    "dispatchErrorDetail": errors[0].get("detail") if errors else None,
                    "dispatchErrorDetails": [item.get("detail") for item in errors],
                })
            return recovered

        def _ok_payload(outcome: dict, expected: str | None = None) -> bool:
            payload = outcome.get("payload") or {}
            if not _positive_dispatch_ok(outcome):
                return False
            if expected is not None and payload.get("content") != expected:
                return False
            return True

        checks["twenty_lanes_same_relative_path_write_read_copy_move"] = all(
            _ok_payload(dir_results[lane["id"]])
            and _ok_payload(write1[lane["id"]])
            and _ok_payload(reads1[lane["id"]], lane["marker1"] + "\n")
            and _ok_payload(write2[lane["id"]])
            and _ok_payload(reads2[lane["id"]], lane["marker2"] + "\n")
            and _ok_payload(copies[lane["id"]])
            and _ok_payload(moves[lane["id"]])
            and _ok_payload(moved_reads[lane["id"]], lane["marker2"] + "\n")
            and _ok_payload(copied_reads[lane["id"]], lane["marker2"] + "\n")
            and source_absent[lane["id"]].get("isError") is True
            and vm.public_error_code(source_absent[lane["id"]].get("payload") or {}) == "not_found"
            for lane in lanes)
        checks["same_relative_path_lane00_only_isolated"] = (
            _ok_payload(own_only_write)
            and only_reads["00"].get("isError") is False
            and (only_reads["00"].get("payload") or {}).get("content") == own_only["marker2"] + "\n"
            and all(
                only_reads[lane["id"]].get("isError") is True
                and vm.public_error_code(only_reads[lane["id"]].get("payload") or {}) == "not_found"
                and lane["marker2"] not in json.dumps(only_reads[lane["id"]].get("payload") or {})
                for lane in lanes[1:]))

        cross_handle = []
        for index, lane in enumerate(lanes):
            peer = lanes[(index + 1) % LANE_COUNT]
            outcome = _sequential(h, lane["home"], "get_tool_result", {
                "call_id": peer["move_call_id"] or "0" * 32})
            leak_count = len(vm.inspect_for_leaks(
                outcome.get("payload") or {}, all_markers + internal_paths))
            cross_handle.append({
                "fromLane": lane["id"], "toLane": peer["id"],
                "classification": "fixture_negative", **_summary(outcome, classification="fixture_negative"),
                "payloadLeakCount": leak_count})
        checks["twenty_cross_conversation_known_handles_denied"] = all(
            item["exit"] != 0 and item["isError"] is True
            and item["call_id"] is None and item["dispatchAttempts"] == 0
            and item["receiveDelta"] == 0 and item["agentReceiveMatches"] == 0
            and all(value == 0 for value in (item.get("tableDelta") or {}).values())
            and item["code"] in ("call_not_found", "target_authorization_changed", "not_found")
            for item in cross_handle)
        observations["crossKnownHandles"] = cross_handle

        cross_searches = []
        own_search_rows: list[dict] = []
        own_search_summary: dict = {}
        search_ids: dict[str, str] = {}
        for index, lane in enumerate(lanes):
            peer = lanes[(index + 1) % LANE_COUNT]
            outcome = _sequential(h, lane["home"], "start_search", {
                **base, "path": "same", "pattern": peer["marker2"],
                "searchType": "content", "timeout_ms": 3000, "maxFileSize": 1048576},
                f"m15-scale-{lane['id']}-cross-search")
            payload = outcome.get("payload") or {}
            rows, summary = _collect_search(h, lane["home"], payload)
            if isinstance(summary.get("search_id"), str):
                search_ids[lane["id"]] = summary["search_id"]
            leak = vm.inspect_for_leaks(payload, (peer["marker2"],))
            all_leak = vm.inspect_for_leaks(payload, all_markers + internal_paths)
            cross_searches.append({
                "fromLane": lane["id"], "toLane": peer["id"],
                "classification": "fixture_negative",
                **_summary(outcome, classification="fixture_negative"),
                "searchRows": len(rows), "searchSummary": summary,
                "peerMarkerLeakCount": len(leak), "payloadLeakCount": len(all_leak),
                "search_id": summary.get("search_id"),
            })
            if index == 0:
                own_outcome = _sequential(h, lane["home"], "start_search", {
                    **base, "path": "same", "pattern": lane["marker2"],
                    "searchType": "content", "timeout_ms": 3000, "maxFileSize": 1048576},
                    f"m15-scale-{lane['id']}-own-search")
                own_search_rows, own_search_summary = _collect_search(
                    h, lane["home"], own_outcome.get("payload") or {})
                results["lane00_own_search"] = _summary(own_outcome, classification="positive_control")
                results["lane00_own_search_rows"] = [
                    {"path": row.get("path"), "snippet": row.get("snippet")} for row in own_search_rows]
        checks["twenty_cross_conversation_searches_do_not_cross"] = (
            len(search_ids) == LANE_COUNT
            and all(item["isError"] is False and item["dispatchAttempts"] == 1
                    and item["agentReceiveMatches"] == 1
                    and item["searchRows"] == 0
                    and (item["searchSummary"].get("reason") == "no_match")
                    and item["peerMarkerLeakCount"] == 0
                    for item in cross_searches)
            and any(row.get("snippet") == lanes[0]["marker2"] for row in own_search_rows)
            and (own_search_summary.get("searchState") == "completed"))
        observations["crossSearches"] = [
            {key: item.get(key) for key in
             ("fromLane", "toLane", "exit", "isError", "call_id", "requestId", "code",
              "dispatchAttempts", "agentReceiveMatches", "search_id", "searchRows",
              "peerMarkerLeakCount")}
            | {"searchState": item["searchSummary"].get("searchState"),
               "reason": item["searchSummary"].get("reason")}
            for item in cross_searches]
        observations["lane00OwnSearch"] = {
            "summary": own_search_summary,
            "rows": [{"path": row.get("path"), "snippet": row.get("snippet")} for row in own_search_rows],
        }

        cross_search_handles = []
        for index, lane in enumerate(lanes):
            peer = lanes[(index + 1) % LANE_COUNT]
            peer_search_id = search_ids.get(peer["id"])
            if not peer_search_id:
                continue
            more = _sequential(h, lane["home"], "get_more_search_results", {
                "search_id": peer_search_id, "cursor": "0", "length": 8})
            stop = _sequential(h, lane["home"], "stop_search", {"search_id": peer_search_id})
            cross_search_handles.append({
                "fromLane": lane["id"], "toLane": peer["id"],
                "more": _summary(more, classification="fixture_negative"),
                "stop": _summary(stop, classification="fixture_negative"),
                "moreLeakCount": len(vm.inspect_for_leaks(
                    more.get("payload") or {}, all_markers + internal_paths)),
                "stopLeakCount": len(vm.inspect_for_leaks(
                    stop.get("payload") or {}, all_markers + internal_paths)),
            })
        checks["twenty_cross_conversation_search_handles_denied"] = all(
            item["more"]["isError"] is True and item["stop"]["isError"] is True
            and item["more"]["dispatchAttempts"] == 0 and item["stop"]["dispatchAttempts"] == 0
            and item["more"]["receiveDelta"] == 0 and item["stop"]["receiveDelta"] == 0
            and item["more"]["code"] == "search_not_found"
            and item["stop"]["code"] == "search_not_found"
            for item in cross_search_handles)
        observations["crossSearchHandles"] = cross_search_handles

        cross_abs = []
        for index, lane in enumerate(lanes):
            peer = lanes[(index + 1) % LANE_COUNT]
            peer_root = peer["root"]
            attempts = (
                ("write_peer_absolute", "write_file", {
                    **base, "path": str(peer_root / "same" / "cross-write.txt"),
                    "content": "must-not-cross\n", "mode": "rewrite"}),
                ("move_peer_absolute_source", "move_file", {
                    **base, "source": str(peer_root / "same" / "moved.txt"),
                    "destination": "same/peer-source-stolen.txt"}),
                ("move_peer_absolute_destination", "move_file", {
                    **base, "source": "same/moved.txt",
                    "destination": str(peer_root / "same" / "peer-destination-injected.txt")}),
            )
            for label, tool, args in attempts:
                outcome = _sequential(h, lane["home"], tool, args,
                                      f"m15-scale-{lane['id']}-{label}")
                payload = outcome.get("payload") or {}
                cross_abs.append({
                    "fromLane": lane["id"], "toLane": peer["id"], "attempt": label,
                    "classification": "fixture_negative", **_summary(outcome),
                    "predispatchClean": vm.predispatch_clean(outcome),
                    "forbiddenLeakCount": len(vm.inspect_for_leaks(
                        payload, all_markers + internal_paths + (str(peer_root),))),
                })
        checks["twenty_cross_conversation_absolute_mutations_denied"] = all(
            item["exit"] != 0 and item["isError"] is True
            and item["code"] == "invalid_path" and item["predispatchClean"] is True
            and item["forbiddenLeakCount"] == 0 for item in cross_abs)
        observations["crossAbsoluteMutations"] = [
            {key: item.get(key) for key in
             ("fromLane", "toLane", "attempt", "exit", "isError", "call_id", "requestId",
              "code", "dispatchAttempts", "agentReceiveMatches", "receiveDelta", "predispatchClean")}
            for item in cross_abs]

        process_probes = {}
        for index in (0, 1):
            lane = lanes[index]
            peer = lanes[1 - index]
            process_probes[lane["id"]] = _run_probe(
                h, lane["home"], lane["root"], peer["root"], lane["marker2"], peer["marker2"],
                f"lane-{lane['id']}")
        checks["cross_conversation_command_os_boundary"] = all(
            probe["started"].get("isError") is False
            and probe["started"].get("dispatchAttempts") == 1
            and probe["started"].get("agentReceiveMatches") == 1
            and probe["final"].get("exit_code") == 0
            and probe["final"].get("group_gone") is True
            and isinstance(probe["parsed"], dict)
            and probe["parsed"].get("ownAllowed") is True
            and probe["parsed"].get("ownMatches") is True
            and probe["parsed"].get("peerAllowed") is False
            and probe["parsed"].get("peerMatches") is False
            and probe["parsed"].get("peerErrno") in (1, 13)
            for probe in process_probes.values())
        observations["processProbes"] = process_probes

        proc_script = ("import os,time\n"
                       "print('SCALE-PROCESS-HANDLE-%d' % os.getpid(), flush=True)\n"
                       "time.sleep(6)\n")
        proc_a = _sequential(h, lanes[0]["home"], "start_process", {
            **base, "command": vm.py_command(proc_script), "cwd": ".", "timeout_ms": 1000,
            "run_timeout_ms": 10000}, "m15-scale-process-handle-a")
        proc_a_session = vm.wait_process_session(h, lanes[0]["home"], proc_a)
        sid_a = proc_a_session.get("session_id") or (proc_a_session.get("result") or {}).get("session_id")
        if sid_a:
            time.sleep(0.2)
        cross_proc_read = _sequential(h, lanes[1]["home"], "read_process_output", {
            **base, "session_id": sid_a or "0" * 36, "stream": "stdout", "mode": "bytes",
            "offset": 0, "length": 128})
        cross_proc_kill = _sequential(h, lanes[1]["home"], "kill_process", {
            **base, "session_id": sid_a or "0" * 36})
        own_sessions = _sequential(h, lanes[0]["home"], "list_sessions", base)
        peer_sessions = _sequential(h, lanes[1]["home"], "list_sessions", base)
        own_kill = _sequential(h, lanes[0]["home"], "kill_process", {
            **base, "session_id": sid_a or "0" * 36})
        proc_a_final = _wait_confirmed_process_final(h, lanes[0]["home"], proc_a.get("call_id"))
        own_session_ids = [item.get("session_id") for item in (own_sessions.get("payload") or {}).get("sessions") or []]
        peer_session_ids = [item.get("session_id") for item in (peer_sessions.get("payload") or {}).get("sessions") or []]
        start_safe = proc_a.get("safe") or {}
        start_code = vm.public_error_code(proc_a.get("payload") or {})
        start_ok = (
            proc_a.get("isError") is False
            or (proc_a.get("isError") is True
                and start_code == "process_final_unconfirmed"
                and proc_a.get("terminalState") == "succeeded"
                and start_safe.get("process_state") == "running"
                and start_safe.get("session_id") == sid_a))
        checks["cross_conversation_process_handle_isolated"] = (
            bool(sid_a)
            and proc_a.get("dispatchAttempts") == 1
            and proc_a.get("agentReceiveMatches") == 1
            and start_ok
            and cross_proc_read.get("isError") is True
            and vm.public_error_code(cross_proc_read.get("payload") or {}) == "process_session_not_found"
            and vm.predispatch_clean(cross_proc_read)
            and cross_proc_kill.get("isError") is True
            and vm.public_error_code(cross_proc_kill.get("payload") or {}) == "process_session_not_found"
            and vm.predispatch_clean(cross_proc_kill)
            and sid_a in own_session_ids and sid_a not in peer_session_ids
            and own_kill.get("dispatchAttempts") == 1
            and own_kill.get("agentReceiveMatches") == 1
            and (own_kill.get("safe") or {}).get("group_gone") is True
            and (own_kill.get("safe") or {}).get("session_id") == sid_a
            and proc_a_final.get("process_state") == "cancelled"
            and proc_a_final.get("signal") == 15
            and proc_a_final.get("group_gone") is True
            and proc_a_final.get("session_id") == sid_a)
        observations["processHandleIsolation"] = {
            "start": _summary(proc_a, classification="positive_control"),
            "startClassification": ("process_final_unconfirmed_intermediate"
                                    if start_code == "process_final_unconfirmed" else "clean_success"),
            "sessionId": sid_a,
            "crossRead": _summary(cross_proc_read, classification="fixture_negative"),
            "crossKill": _summary(cross_proc_kill, classification="fixture_negative"),
            "ownSessionPresent": sid_a in own_session_ids,
            "peerSessionAbsent": sid_a not in peer_session_ids,
            "ownKill": _summary(own_kill, classification="positive_control"),
            "final": proc_a_final,
        }

        lane_stores = (dir_results, write1, reads1, write2, reads2, copies, moves,
                       moved_reads, copied_reads, source_absent, only_reads)
        leak_hits = 0
        payload_count = 0
        for lane in lanes:
            foreign = tuple(value for other in lanes if other["index"] != lane["index"]
                            for value in (other["marker1"], other["marker2"])) + internal_paths
            for store in lane_stores:
                payload = (store.get(lane["id"]) or {}).get("payload") or {}
                leak_hits += len(vm.inspect_for_leaks(payload, foreign))
                payload_count += 1
        for item in cross_handle:
            leak_hits += item.get("payloadLeakCount", 0)
            payload_count += 1
        for item in cross_searches:
            leak_hits += item.get("payloadLeakCount", 0)
            payload_count += 1
        for item in cross_search_handles:
            leak_hits += item.get("moreLeakCount", 0) + item.get("stopLeakCount", 0)
            payload_count += 2
        for item in cross_abs:
            leak_hits += item.get("forbiddenLeakCount", 0)
            payload_count += 1
        checks["twenty_lane_payloads_do_not_leak_foreign_state"] = leak_hits == 0
        observations["leakScan"] = {"payloadCount": payload_count, "hits": leak_hits}

        # Final independent read-only verification of both ends after interleaving.
        final_disk_files = [vm.obs_path(lane["root"] / "same" / "moved.txt") for lane in lanes]
        final_disk_copies = [vm.obs_path(lane["root"] / "same" / "copied.txt") for lane in lanes]
        foreign_artifacts = [
            (lane["root"] / "same" / name).exists()
            for lane in lanes for name in ("cross-write.txt", "peer-source-stolen.txt",
                                           "peer-destination-injected.txt")
        ]
        checks["interleaved_readback_matches_and_no_foreign_artifacts"] = (
            all(item.get("sha256") == vm.digest_bytes((lane["marker2"] + "\n").encode("utf-8"))
                for item, lane in zip(final_disk_files, lanes))
            and all(item.get("sha256") == vm.digest_bytes((lane["marker2"] + "\n").encode("utf-8"))
                    for item, lane in zip(final_disk_copies, lanes))
            and not any(foreign_artifacts)
            and all((moved_reads[lane["id"]].get("payload") or {}).get("content") == lane["marker2"] + "\n"
                    for lane in lanes)
            and all((copied_reads[lane["id"]].get("payload") or {}).get("content") == lane["marker2"] + "\n"
                    for lane in lanes))
        observations["dispatchRetries"] = dispatch_retries
        observations["finalReadback"] = {
            "laneCount": LANE_COUNT,
            "distinctMovedHashes": len({item.get("sha256") for item in final_disk_files}),
            "distinctCopiedHashes": len({item.get("sha256") for item in final_disk_copies}),
            "foreignArtifactCount": sum(1 for value in foreign_artifacts if value),
            "confirmationFixture": "software-webauthn-fmt-none-unverified",
        }

        results["mkdirs"] = {lane: _summary(outcome, classification="positive_control")
                             for lane, outcome in dir_results.items()}
        results["write1"] = {lane: _summary(outcome, classification="positive_control")
                             for lane, outcome in write1.items()}
        results["write2"] = {lane: _summary(outcome, classification="positive_control")
                             for lane, outcome in write2.items()}
        results["moves"] = {lane: _summary(outcome, classification="positive_control")
                            for lane, outcome in moves.items()}
        results["copies"] = {lane: _summary(outcome, classification="positive_control")
                             for lane, outcome in copies.items()}

        h.summary["step"] = "M15-scale"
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
