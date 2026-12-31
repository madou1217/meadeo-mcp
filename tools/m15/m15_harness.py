"""M15 real-service harness: isolated loopback server, issuer and Mac agent.

Only management, lifecycle and read-only observation are local. Every device
file, search and process action goes through the product MCP endpoint and the
real Mac agent. This is a real-business verification driver, not a unit test.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
PY = str(ROOT / "runtime/m15-do/venv/bin/python")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools.m16.harness as base  # noqa: E402

base.PY = PY
LiveHarness = base.LiveHarness


class M15Harness(LiveHarness):
    def __init__(self, label: str):
        super().__init__(label)
        new_live = ROOT / "runtime/m15-do" / f"{label}-{self.tag}"
        new_evidence = ROOT / "evidence/m15" / f"{label}-{self.tag}"
        new_evidence.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.live.rename(new_live)
        self.evidence.rename(new_evidence)
        self.live, self.evidence = new_live, new_evidence
        self.agent_home = new_live / "agent"
        self.ws = new_live / "ws"
        self.summary["driver"] = "tools/m15/m15_harness.py"

    def cli(self, label: str, home: Path, *args, **kwargs):
        # Server-issued opaque tokens may begin with '-', which argparse would
        # otherwise misread when passed as a separate option value.
        rewritten = []
        index = 0
        while index < len(args):
            if args[index] == "--enrollment-token" and index + 1 < len(args):
                rewritten.append("--enrollment-token=" + str(args[index + 1]))
                index += 2
            else:
                rewritten.append(args[index])
                index += 1
        return super().cli(label, home, *rewritten, **kwargs)

    def result(self, reply: dict) -> tuple[bool, dict]:
        """Return (isError, structuredContent) for one MCP tools/call reply."""
        if isinstance(reply, dict) and "error" in reply:
            error = reply.get("error") or {}
            safe = {"code": "rpc_error", "rpcCode": error.get("code")}
            if isinstance(error.get("message"), str):
                safe["message"] = error["message"][:200]
            return True, safe
        if isinstance(reply, dict) and "raw" in reply:
            stderr = reply.get("stderr") or ""
            match = re.search(r"RPC error (-?\d+)(?::\s*([^(]+))?\s*\(HTTP \d+\)", stderr)
            safe = {"code": "rpc_error", "rpcCode": int(match.group(1)) if match else None}
            if match and match.group(2):
                safe["message"] = match.group(2).strip()[:200]
            return True, safe
        try:
            result = reply["result"]
        except (KeyError, TypeError):
            return True, {"code": "no_result"}
        payload = result.get("structuredContent")
        if not isinstance(payload, dict):
            payload = {}
        is_error = result.get("isError") is True
        if is_error and "code" not in payload:
            try:
                text = result["content"][0]["text"]
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    payload = {**parsed, **payload}
            except (KeyError, IndexError, TypeError, ValueError):
                payload = {**payload, "code": "tool_error"}
        return is_error, payload

    def call(self, home: Path, tool: str, args: dict, key: str | None = None, *,
             timeout: float = 40, record: bool = False) -> dict:
        frozen = {k: v for k, v in args.items()}
        exit_code, reply = self.rpc(home, tool, frozen, key, timeout=timeout, record=record)
        is_error, payload = self.result(reply)
        return {"exit": exit_code, "isError": is_error, "payload": payload, "tool": tool}

    def call_id(self, result: dict) -> str | None:
        payload = result.get("payload") or {}
        value = payload.get("call_id")
        return value if isinstance(value, str) else None

    def wait_call(self, home: Path, cid: str, timeout: float = 25) -> dict:
        deadline = time.time() + timeout
        last = {}
        while time.time() < deadline:
            outcome = self.call(home, "get_tool_result", {"call_id": cid})
            payload = outcome["payload"]
            last = payload
            if payload.get("state") in ("succeeded", "failed", "reconciling", "unknown"):
                return payload
            time.sleep(0.12)
        return last

    def count(self, sql: str, params=()) -> int:
        rows = self.db_query(sql, params)
        return int(rows[0]["n"]) if rows else 0

    def audit_count(self, log: Path, call_id: str) -> int:
        if not log.exists():
            return 0
        hits = 0
        with log.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if call_id in line:
                    hits += 1
        return hits


def safe_payload(payload: dict, keys: tuple[str, ...]) -> dict:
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
