#!/usr/bin/env python3
"""Real-service probe for M16 private search isolation, pagination and stop.

Device file/search/process actions all go through the product MCP -> real Mac
agent. Only harness lifecycle and read-only DB/fixture observation are local.
"""
from __future__ import annotations

import json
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


def raw_mcp(h: LiveHarness, home: Path, name: str, args: dict) -> dict:
    body, headers = h.prepare_mcp(home, name, args)
    status, payload = h.post_mcp(home, body, headers)
    return {"status": status, "body": payload}


def collect(h: LiveHarness, home: Path, first: dict, *, max_pages: int = 20) -> dict:
    """Read every page via real MCP get_more_search_results using returned cursors."""
    rows = list(first.get("results") or [])
    pages = [{"results": first.get("results") or [], "nextCursor": first.get("nextCursor"),
              "hasMore": first.get("hasMore"), "searchState": first.get("searchState")}]
    summary = {k: first.get(k) for k in
               ("search_id", "searchState", "completed", "truncated", "reason",
                "resultCount", "skipped", "entries", "readBytes")}
    cursor = first.get("nextCursor")
    has_more = bool(first.get("hasMore"))
    guard = 0
    while has_more and cursor and guard < max_pages:
        guard += 1
        _, reply = h.rpc(home, "get_more_search_results",
                         {"search_id": first["search_id"], "cursor": cursor, "length": 4}, record=False)
        page = result_of(h, reply)
        if "code" in page:
            pages.append({"code": page["code"]})
            break
        rows.extend(page.get("results") or [])
        pages.append({"results": page.get("results") or [], "nextCursor": page.get("nextCursor"),
                      "hasMore": page.get("hasMore"), "searchState": page.get("searchState")})
        summary = {k: page.get(k) for k in summary}
        cursor = page.get("nextCursor")
        has_more = bool(page.get("hasMore"))
        if has_more and page.get("searchState") in ("running", "stopping"):
            time.sleep(0.05)
    return {"rows": rows, "pages": pages, "summary": summary, "finalCursor": cursor}


def main() -> int:
    h = LiveHarness("r19-search")
    ok = False
    try:
        h.begin()
        client_a = h.live / "client"
        conv_b = h.clone_client("search-conv-b")
        ctx_a = h.setup_context(client_a, adapter_id="host-search-a", host_user="search-user-a",
                                host_space="search-space", shared_paths=("shared",))
        ctx_b = h.setup_context(conv_b, adapter_id="host-search-b", host_user="search-user-b",
                                host_space="search-space", shared_paths=("shared",))
        h.summary["contexts"] = {"a": ctx_a["contextId"], "b": ctx_b["contextId"]}
        results = {}

        # Create docs dir in each private copy via MCP before writes.
        for home, key in ((client_a, "search-mkdir-a"), (conv_b, "search-mkdir-b")):
            _, reply_mk = h.rpc(home, "create_directory", {"deviceId": h.device, "workspaceId": h.workspace,
                                                           "path": "docs"}, key)
            results.setdefault("mkdir", []).append(result_of(h, reply_mk).get("code"))
        # Seed each conversation's private copy through real MCP writes.
        lines_a = "\n".join(f"alpha-needle-{i:03d} common-token" for i in range(12)) + "\n"
        lines_b = "\n".join(f"beta-needle-{i:03d} common-token" for i in range(12)) + "\n"
        writes = [
            (client_a, "docs/report.txt", lines_a, "search-write-a-report"),
            (client_a, "alpha-needle-name.txt", "filename-alpha\n", "search-write-a-name"),
            (client_a, "unique-in-a.txt", "unique-needle-a secret-marker-a\n", "search-write-a-unique"),
            (conv_b, "docs/report.txt", lines_b, "search-write-b-report"),
            (conv_b, "beta-needle-name.txt", "filename-beta\n", "search-write-b-name"),
            (conv_b, "unique-in-b.txt", "unique-needle-b secret-marker-b\n", "search-write-b-unique"),
        ]
        results["writes"] = []
        for home, path, content, key in writes:
            _, reply = h.rpc(home, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                  "path": path, "content": content, "mode": "rewrite"}, key)
            payload = result_of(h, reply)
            results["writes"].append({"path": path, "afterSha256": payload.get("afterSha256"),
                                      "code": payload.get("code")})

        # 1) A content search sees only A's private copy; cursor pagination/replay.
        _, reply_a = h.rpc(client_a, "start_search", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": ".",
            "pattern": "needle", "searchType": "content", "pageSize": 4, "maxResults": 100,
            "timeout_ms": 10000}, "search-start-a")
        first_a = result_of(h, reply_a)
        results["start_search_a"] = {k: first_a.get(k) for k in
                                     ("search_id", "searchState", "completed", "resultCount", "hasMore",
                                      "results", "code")}
        search_a = first_a.get("search_id")
        collected_a = collect(h, client_a, first_a)
        results["collected_a"] = {
            "summary": collected_a["summary"],
            "rowPaths": sorted({r.get("path") for r in collected_a["rows"]}),
            "snippets": [r.get("snippet") for r in collected_a["rows"]][:20],
            "pages": [{"count": len(p.get("results") or []), "hasMore": p.get("hasMore"),
                       "code": p.get("code")} for p in collected_a["pages"]],
        }
        # Replay a cursor that was previously consumed: identical page, no advance.
        replay = {}
        if len(collected_a["pages"]) >= 2 and collected_a["pages"][0].get("nextCursor"):
            cursor0 = collected_a["pages"][0]["nextCursor"]
            _, r1 = h.rpc(client_a, "get_more_search_results", {
                "search_id": search_a, "cursor": cursor0, "length": 4}, record=False)
            _, r2 = h.rpc(client_a, "get_more_search_results", {
                "search_id": search_a, "cursor": cursor0, "length": 4}, record=False)
            p1, p2 = result_of(h, r1), result_of(h, r2)
            replay = {"first": [r.get("path") + ":" + str(r.get("lineNumber")) for r in p1.get("results") or []],
                      "second": [r.get("path") + ":" + str(r.get("lineNumber")) for r in p2.get("results") or []],
                      "equal": p1.get("results") == p2.get("results") and p1.get("nextCursor") == p2.get("nextCursor"),
                      "code": p1.get("code")}
        results["cursor_replay"] = replay

        # 2) Filename search sees only A's file.
        _, reply_fn = h.rpc(client_a, "start_search", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": ".",
            "pattern": "needle-name", "searchType": "filename", "pageSize": 8, "timeout_ms": 10000},
            "search-filename-a")
        fn = result_of(h, reply_fn)
        results["filename_search_a"] = {k: fn.get(k) for k in
                                        ("search_id", "searchState", "resultCount", "results", "code")}
        fn_collected = collect(h, client_a, fn)
        results["filename_paths"] = sorted({r.get("path") for r in fn_collected["rows"]})

        # 3) Cross-conversation known handles/cursors are denied with no side effect.
        cross_more = cross_stop = {}
        if search_a:
            cross_more = raw_mcp(h, conv_b, "get_more_search_results", {
                "search_id": search_a, "cursor": collected_a["finalCursor"] or "0.0", "length": 4})
            cross_stop = raw_mcp(h, conv_b, "stop_search", {"search_id": search_a})
        _, r_b_list = h.rpc(conv_b, "list_searches", {"deviceId": h.device, "workspaceId": h.workspace})
        b_list = result_of(h, r_b_list)
        _, r_a_list = h.rpc(client_a, "list_searches", {"deviceId": h.device, "workspaceId": h.workspace})
        a_list = result_of(h, r_a_list)
        results["cross"] = {
            "get_more": cross_more,
            "stop": cross_stop,
            "b_search_ids": [s.get("search_id") for s in b_list.get("searches", [])],
            "a_has_search": any(s.get("search_id") == search_a for s in a_list.get("searches", [])),
            "a_still_readable": collect(h, client_a, first_a)["summary"].get("search_id") == search_a,
        }

        # 4) Real stop of a running search: create a larger corpus via MCP start_process
        # inside this conversation's private workspace, then start/stop a search.
        corpus = ("import os\n"
                  "os.makedirs('many', exist_ok=True)\n"
                  "for i in range(400):\n"
                  "    open('many/f%04d.txt' % i, 'w').write(('stop-needle-%d ' % i) * 120 + '\\n')\n")
        _, reply_corpus = h.rpc(client_a, "start_process", {
            "deviceId": h.device, "workspaceId": h.workspace,
            "command": shlex.join([PY, "-IS", "-c", corpus]),
            "run_timeout_ms": 30000, "timeout_ms": 3000}, "search-corpus-a")
        corpus_payload = result_of(h, reply_corpus)
        results["corpus_process"] = {k: corpus_payload.get(k) for k in
                                     ("call_id", "state", "process_state", "pid", "session_id", "code")}
        # Wait for corpus process to finish before searching.
        if corpus_payload.get("call_id"):
            deadline = time.time() + 20
            while time.time() < deadline:
                _, rr = h.rpc(client_a, "get_tool_result", {"call_id": corpus_payload["call_id"]}, record=False)
                pp = result_of(h, rr)
                if pp.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
                    results["corpus_final"] = {"state": pp.get("state"),
                                               "process_state": (pp.get("result") or {}).get("process_state")
                                               or pp.get("process_state")}
                    break
                time.sleep(0.1)
        _, reply_big = h.rpc(client_a, "start_search", {
            "deviceId": h.device, "workspaceId": h.workspace, "path": "many",
            "pattern": "stop-needle", "searchType": "content", "pageSize": 2, "maxResults": 1000,
            "timeout_ms": 30000}, "search-big-a")
        big = result_of(h, reply_big)
        results["big_start"] = {k: big.get(k) for k in
                                ("search_id", "searchState", "completed", "resultCount", "hasMore", "code")}
        stop_payload = {}
        if big.get("search_id"):
            _, r_stop = h.rpc(client_a, "stop_search", {"search_id": big["search_id"]})
            stop_payload = result_of(h, r_stop)
        results["stop_search"] = {k: stop_payload.get(k) for k in
                                  ("search_id", "searchState", "completed", "reason", "code")}

        h.summary["results"] = results
        # Evaluate checks.
        a_rows = collected_a["rows"]
        a_paths = sorted({r.get("path") for r in a_rows})
        row_snippets = [r.get("snippet", "") for r in a_rows]
        snippets = "\n".join(row_snippets)
        all_writes_ok = all(w.get("afterSha256") or w.get("code") is None for w in results["writes"])
        checks = {
            "private_writes_applied": all_writes_ok,
            "content_search_started": bool(search_a) and "code" not in first_a,
            "content_search_has_both_a_files": "docs/report.txt" in a_paths and "unique-in-a.txt" in a_paths,
            "content_search_read_all_rows": bool(a_rows) and results["collected_a"]["summary"].get("searchState")
                in ("completed", "running") and not results["collected_a"]["pages"][-1].get("hasMore"),
            "content_search_no_b_rows": "beta-needle" not in snippets and "unique-needle-b" not in snippets
                and "unique-in-b.txt" not in a_paths and "alpha-needle-name.txt" not in a_paths,
            "content_search_snippets_a_only": bool(row_snippets) and all(
                ("alpha-needle" in s or "unique-needle-a" in s) for s in row_snippets),
            "content_search_paginated": len(collected_a["pages"]) >= 3 and len(a_rows) == 13,
            "cursor_replay_equal": bool(replay.get("equal")),
            "filename_search_only_a": results["filename_paths"] == ["alpha-needle-name.txt"],
            "cross_get_more_denied": any(c in json.dumps(cross_more) for c in
                ("search_expired", "search_not_found", "resource_forbidden", "target_forbidden", "invalid_cursor"))
                and cross_more.get("status") in (200, 400, 403, 404),
            "cross_stop_denied": any(c in json.dumps(cross_stop) for c in
                ("search_expired", "search_not_found", "resource_forbidden", "target_forbidden"))
                and cross_stop.get("status") in (200, 400, 403, 404),
            "b_list_excludes_a_search": search_a not in results["cross"]["b_search_ids"],
            "a_list_contains_search": results["cross"]["a_has_search"],
            "a_search_readable_after_cross_attempt": results["cross"]["a_still_readable"],
            "corpus_process_ran": results["corpus_process"].get("session_id") is not None
                or results["corpus_process"].get("process_state") in ("exited", "running"),
            "big_search_started": bool(big.get("search_id")),
            "stop_search_cancelled": results["stop_search"].get("searchState") in
                ("cancelled", "completed") and results["stop_search"].get("completed") is True,
            "stop_reason_cancelled_when_running": (
                results["stop_search"].get("reason") == "cancelled"
                if results["big_start"].get("completed") is False
                else results["stop_search"].get("searchState") == "completed"),
        }
        h.summary["checks"] = checks
        h.summary["observed"] = {
            "search_a_state": collected_a["summary"].get("searchState"),
            "search_a_result_count": len(a_rows),
            "search_a_pages": len(collected_a["pages"]),
            "big_start_state": results["big_start"].get("searchState"),
            "stop_state": results["stop_search"].get("searchState"),
            "stop_reason": results["stop_search"].get("reason"),
        }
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
