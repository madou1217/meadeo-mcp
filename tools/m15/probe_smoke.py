#!/usr/bin/env python3
"""Smoke real MCP -> real Mac agent on the modified M15 workspace."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m15.m15_harness import M15Harness


def main() -> int:
    h = M15Harness("smoke")
    try:
        h.begin()
        client = h.live / "client"
        ctx = h.setup_context(client, adapter_id="host-m15-smoke", host_user="m15-smoke-user",
                              host_space="m15-smoke-space", shared_paths=("shared/anchor.txt",))
        base_args = {"deviceId": h.device, "workspaceId": h.workspace}
        mk = h.call(client, "create_directory", {**base_args, "path": "docs"},
                    "smoke-mkdir-" + h.tag)
        w = h.call(client, "write_file", {**base_args, "path": "docs/report.txt",
                                           "content": "needle-smoke\n", "mode": "rewrite"},
                   "smoke-write-" + h.tag)
        r = h.call(client, "read_file", {**base_args, "path": "docs/report.txt"})
        s = h.call(client, "start_search", {**base_args, "path": ".", "pattern": "needle-smoke",
                                            "searchType": "content", "timeout_ms": 5000},
                   "smoke-search-" + h.tag)
        p = h.call(client, "start_process", {**base_args, "command": "echo m15-smoke-ok",
                                             "run_timeout_ms": 5000, "timeout_ms": 1500},
                   "smoke-proc-" + h.tag)
        final = {}
        if h.call_id(p):
            final = h.wait_call(client, h.call_id(p))
        data = {"context": {k: ctx.get(k) for k in ("contextId", "conversationId", "target")},
                "mkdir": mk, "write": w, "read": r, "search": s, "process": p, "processFinal": final}
        h.summary["smoke"] = data
        h.summary["ok"] = (not mk["isError"] and not w["isError"] and not r["isError"] and r["payload"].get("content") == "needle-smoke\n"
                           and not s["isError"] and s["payload"].get("search_id") is not None
                           and not p["isError"])
        h.write_summary()
        print(json.dumps({"ok": h.summary["ok"], "evidence": str(h.evidence / "summary.json"),
                          "mkdir": mk["payload"].get("code"), "write": w["payload"].get("code"), "read": r["payload"].get("code"),
                          "search": s["payload"].get("code") or s["payload"].get("searchState"),
                          "process": p["payload"].get("code") or p["payload"].get("process_state")},
                         ensure_ascii=False))
        return 0 if h.summary["ok"] else 1
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        try:
            h.summary["error"] = f"{type(exc).__name__}: {exc}"
            h.write_summary()
        except Exception:
            pass
        return 1
    finally:
        try:
            h.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
