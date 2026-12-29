#!/usr/bin/env python3
"""Bootstrap smoke of real issuer, server, Mac agent and MCP M16 binding."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, save_json


def main() -> int:
    h = LiveHarness("r19-smoke")
    ok = False
    try:
        h.begin()
        context = h.setup_context(h.live / "client", adapter_id="host-" + h.tag,
                                  host_user="user-a", host_space="space-a")
        h.summary["context"] = context
        for label, name, args, key in (
            ("device_info", "get_device_info", {"deviceId": h.device}, None),
            ("read_seed", "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                        "path": "seed.txt"}, None),
            ("write_private", "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                             "path": "note.txt", "content": "private-note\n",
                                             "mode": "rewrite"}, "smoke-private-1"),
            ("read_private", "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                           "path": "note.txt"}, None),
        ):
            rc, reply = h.rpc(h.live / "client", name, args, key)
            h.summary[label] = {"exit": rc, "payload": h.payload(reply)}
            print(label, rc, json.dumps(h.summary[label]["payload"], ensure_ascii=False)[:500])
        ok = all("code" not in h.summary[label]["payload"] and h.summary[label]["exit"] == 0
                 for label in ("device_info", "read_seed", "write_private", "read_private"))
        h.summary["ok"] = ok
        print("EVIDENCE", h.write_summary())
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
