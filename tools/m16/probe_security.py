#!/usr/bin/env python3
"""Real-service probes for M16 fail-closed trust, context, audit and isolation boundaries."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import time
import traceback

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.m16.harness import LiveHarness, save_json


def decode_mcp(decoded):
    if isinstance(decoded, dict):
        if "error" in decoded:
            err = decoded.get("error") or {}
            if not isinstance(err, dict):
                return {"kind": "http_error", "code": str(err)}
            return {"kind": "jsonrpc_error", "code": err.get("message"),
                    "data": err.get("data")}
        if "result" in decoded:
            result = decoded.get("result") or {}
            sc = result.get("structuredContent") or {}
            return {"kind": "result", "code": sc.get("code"), "structured": sc}
        if "code" in decoded or "error" in decoded:
            return {"kind": "http_error", "code": decoded.get("error") or decoded.get("code")}
        return {"kind": "json", "keys": sorted(decoded)}
    if isinstance(decoded, str):
        for line in decoded.splitlines():
            if line.startswith("data:"):
                try:
                    item = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if isinstance(item, dict) and ("result" in item or "error" in item):
                    return decode_mcp(item)
    return {"kind": "text", "length": len(decoded) if isinstance(decoded, str) else 0}


def redact_payload(payload):
    if not isinstance(payload, dict):
        return {}
    out = {}
    for key in ("call_id", "state", "code", "error", "permission", "workspaceId", "deviceId",
                "idempotencyReused", "sha256", "content", "version", "path"):
        if key in payload:
            out[key] = payload[key]
    if isinstance(payload.get("calls"), list):
        out["callIds"] = [c.get("call_id") for c in payload["calls"] if isinstance(c, dict)]
    if isinstance(payload.get("queue"), dict):
        out["queue"] = {k: payload["queue"].get(k) for k in
                        ("state", "position", "enqueuedAt", "startedAt", "finishedAt", "blockedOn", "error")}
    return out


def main() -> int:
    h = LiveHarness("r19-security")
    ok = False
    h.add_account("reader", username="reader", client_id="meadeo-ctl-ro",
                  resource=h.base + "/api/v1", scopes=["calls:read"], tenant="local")
    h.attach_client("admin", "meadeo-ctl-ro")
    try:
        h.begin()
        client = h.live / "client"
        results = {}

        # Fail closed before any host adapter exists (host_adapters table is empty).
        body, headers = h.prepare_mcp(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                             "path": "seed.txt"}, signed=False)
        status, decoded = h.post_mcp(client, body, headers)
        results["no_adapter_private_denied"] = {"status": status, **decode_mcp(decoded)}

        pub_body, pub_headers = h.prepare_mcp(client, "server_info", {}, signed=False)
        status, decoded = h.post_mcp(client, pub_body, pub_headers)
        results["public_server_info_allowed"] = {"status": status,
                                                  "code": decode_mcp(decoded).get("code")}

        ctx_a = h.setup_context(client, adapter_id="host-sec-a", host_user="host-a", host_space="space-a")
        conv_b = h.clone_client("sec-conv-b")
        ctx_b = h.setup_context(conv_b, adapter_id="host-sec-b1", host_user="host-a", host_space="space-a")
        conv_c = h.clone_client("sec-host-b")
        ctx_c = h.setup_context(conv_c, adapter_id="host-sec-c", host_user="host-b", host_space="space-b")
        from meadeo_mcp import host_adapter
        from meadeo_mcp.server.state import open_home
        results["contexts"] = {"a": ctx_a, "b": ctx_b, "c": ctx_c}

        # Private write/read in conversation A, then verify B and C cannot read it or its call.
        rc, reply = h.rpc(client, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                 "path": "same-name.txt", "content": "from-A\n",
                                                 "mode": "rewrite"}, "sec-a-write")
        win = h.payload(reply)
        call_a = win.get("call_id")
        results["a_write"] = {"exit": rc, **redact_payload(win)}
        rc, reply = h.rpc(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                "path": "same-name.txt"})
        results["a_read"] = {"exit": rc, **redact_payload(h.payload(reply))}
        for label, home in (("b", conv_b), ("c", conv_c)):
            rc, reply = h.rpc(home, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                  "path": "same-name.txt"})
            payload = h.payload(reply)
            results[f"{label}_cross_private_read"] = {"exit": rc, **redact_payload(payload)}
            rc, reply = h.rpc(home, "get_tool_result", {"call_id": call_a})
            results[f"{label}_cross_result"] = {"exit": rc, **redact_payload(h.payload(reply))}
            rc, reply = h.rpc(home, "list_remote_tool_calls", {})
            calls = h.payload(reply).get("calls") or []
            results[f"{label}_list_contains_a_call"] = any(c.get("call_id") == call_a for c in calls)
        rc, reply = h.rpc(conv_b, "write_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                 "path": "same-name.txt", "content": "from-B\n",
                                                 "mode": "rewrite"}, "sec-b-write")
        results["b_write_same_name"] = {"exit": rc, **redact_payload(h.payload(reply))}
        rc, reply = h.rpc(client, "read_file", {"deviceId": h.device, "workspaceId": h.workspace,
                                                "path": "same-name.txt"})
        results["a_read_after_b"] = {"exit": rc, **redact_payload(h.payload(reply))}

        # Transport-context negative cases.
        args = {"deviceId": h.device, "workspaceId": h.workspace, "path": "same-name.txt"}
        body, headers = h.prepare_mcp(client, "read_file", args, signed=False)
        status, decoded = h.post_mcp(None, body, headers, authenticated=False)
        results["missing_identity"] = {"status": status, **decode_mcp(decoded)}
        status, decoded = h.post_mcp(client, body, headers)
        results["missing_context"] = {"status": status, **decode_mcp(decoded)}
        forged = {**headers, "x-meadeo-host-user": "host-a", "x-meadeo-host-space": "space-a",
                  "x-meadeo-conversation": ctx_b["conversationId"]}
        status, decoded = h.post_mcp(client, body, forged)
        results["self_asserted_labels"] = {"status": status, **decode_mcp(decoded)}

        signed_body, signed_headers = h.prepare_mcp(client, "read_file", args, signed=True)
        tampered = {**signed_headers, "x-meadeo-context-signature": base64.b64encode(b"\0" * 64).decode()}
        status, decoded = h.post_mcp(client, signed_body, tampered)
        results["tampered_signature"] = {"status": status, **decode_mcp(decoded)}

        with open_home(client, "client") as opened:
            profile = host_adapter.load(opened)
            connection = host_adapter._connection(opened, profile)
            with opened.private() as private:
                seq = host_adapter._next_seq(private)
        body, headers = h.prepare_mcp(client, "read_file", args, signed=False)
        expires = int(time.time()) - 5
        message = host_adapter.m16.signed_message("POST", "/mcp", host_adapter.m16.sha256_hex(body),
                                                   profile["contextId"], connection["connectionId"],
                                                   seq, expires, profile["targetVersion"], "")
        sig = Ed25519PrivateKey.from_private_bytes(host_adapter._decode_key(profile["contextPrivateKey"])) \
            .sign(message.encode())
        expired_headers = {**headers, host_adapter.m16.CONTEXT_HEADER: profile["contextId"],
                           host_adapter.m16.CONNECTION_HEADER: connection["connectionId"],
                           host_adapter.m16.CONNECTION_TOKEN_HEADER: connection["connectionToken"],
                           host_adapter.m16.SEQ_HEADER: str(seq),
                           host_adapter.m16.EXPIRES_HEADER: str(expires),
                           host_adapter.m16.SIGNATURE_HEADER: base64.b64encode(sig).decode(),
                           host_adapter.m16.TARGET_VERSION_HEADER: str(profile["targetVersion"])}
        status, decoded = h.post_mcp(client, body, expired_headers)
        results["expired_context"] = {"status": status, **decode_mcp(decoded)}

        # Exact signed request replay.
        signed_body, signed_headers = h.prepare_mcp(client, "read_file", args, signed=True)
        status1, decoded1 = h.post_mcp(client, signed_body, signed_headers)
        status2, decoded2 = h.post_mcp(client, signed_body, signed_headers)
        results["replay"] = {"firstStatus": status1, "secondStatus": status2, **decode_mcp(decoded2)}

        # Cross-connection token mismatch.
        signed_body, signed_headers = h.prepare_mcp(client, "read_file", args, signed=True)
        token = signed_headers[host_adapter.m16.CONNECTION_TOKEN_HEADER]
        bad_token = ("A" if token[0] != "A" else "B") + token[1:]
        bad_headers = {**signed_headers, host_adapter.m16.CONNECTION_TOKEN_HEADER: bad_token}
        status, decoded = h.post_mcp(client, signed_body, bad_headers)
        results["connection_token_mismatch"] = {"status": status, **decode_mcp(decoded)}

        # Wrong target version header.
        sv_body, sv_headers = h.prepare_mcp(client, "read_file", args, signed=True, target_version=999)
        status, decoded = h.post_mcp(client, sv_body, sv_headers)
        results["stale_target_version"] = {"status": status, **decode_mcp(decoded)}

        # Direct MCP OAuth token cannot complete host target confirmation.
        conf_body = json.dumps({"challengeId": "0" * 32, "expectedVersion": 1,
                                "webauthnChallengeId": "0" * 32, "controlToken": "x",
                                "webauthnAssertion": {}}).encode()
        status, decoded = h.http_request("POST", "/api/v1/host/targets/confirm", conf_body,
                                         token=h.client_token(client))
        results["mcp_token_host_confirm_denied"] = {"status": status,
                                                     "error": decoded.get("error") if isinstance(decoded, dict) else None}

        # Management audit scope boundaries.
        token = h.client_token(client)
        status, decoded = h.http_request("GET", "/api/v1/calls?includeQueue=1", token=token)
        results["client_audience_global_list"] = {"status": status,
                                                   "error": decoded.get("error") if isinstance(decoded, dict) else None}
        h.login("reader-admin", "admin", ("--calls-read-only", "--client-id", "meadeo-ctl-ro"), account_key="admin")
        reader = h.live / "reader"
        reader = h.live / "reader-admin"
        reader_token = h.client_token(reader, role="admin")
        status, decoded = h.http_request("GET", "/api/v1/calls?includeQueue=1", token=reader_token)
        results["calls_read_no_workspace"] = {"status": status,
                                               "error": decoded.get("error") if isinstance(decoded, dict) else None}
        status, decoded = h.http_request("GET", f"/api/v1/calls?includeQueue=1&workspace={h.workspace}",
                                         token=reader_token)
        results["calls_read_scoped"] = {"status": status,
                                         "callCount": len(decoded.get("calls", [])) if isinstance(decoded, dict) else None,
                                         "hasQueue": "queued" in decoded if isinstance(decoded, dict) else False,
                                         "error": decoded.get("error") if isinstance(decoded, dict) else str(decoded)[:200]}
        admin_token = h.client_token(h.live / "admin", role="admin")
        status, decoded = h.http_request("GET", "/api/v1/calls?includeQueue=1", token=admin_token)
        sample = {}
        if isinstance(decoded, dict) and decoded.get("calls"):
            sample = {k: decoded["calls"][0].get(k) for k in
                      ("call_id", "idempotencyKeySha256", "requestDigestSha256", "state")}
        results["admin_global_scoped"] = {"status": status, "callCount": len(decoded.get("calls", []))
                                          if isinstance(decoded, dict) else None, "sample": sample,
                                          "hasQueue": "queued" in decoded if isinstance(decoded, dict) else False}

        # Revoking the adapter denies future use of its issued conversations.
        rev = h.admin_request("DELETE", "/api/v1/host/adapters/host-sec-c")
        rev_body, rev_headers = h.prepare_mcp(conv_c, "read_file", args, signed=True)
        status, decoded = h.post_mcp(conv_c, rev_body, rev_headers)
        results["revoked_adapter_denied"] = {"revoke": rev, "status": status, **decode_mcp(decoded)}

        h.summary["results"] = results
        checks = {
            "no_adapter_private_denied": results["no_adapter_private_denied"]["status"] == 401,
            "public_server_info_allowed": results["public_server_info_allowed"]["status"] == 200,
            "a_read": results["a_read"].get("content") == "from-A\n",
            "b_cannot_read_a": results["b_cross_private_read"].get("code") not in (None, ""),
            "b_cannot_get_a": results["b_cross_result"].get("code") in ("call_not_found", "target_forbidden", "resource_forbidden"),
            "b_list_isolated": results["b_list_contains_a_call"] is False,
            "a_content_preserved": results["a_read_after_b"].get("content") == "from-A\n",
            "missing_identity_401": results["missing_identity"]["status"] == 401,
            "missing_context_401": results["missing_context"]["status"] == 401,
            "self_asserted_403": results["self_asserted_labels"]["status"] == 403,
            "tampered_401": results["tampered_signature"]["status"] == 401,
            "expired_401": results["expired_context"]["status"] == 401,
            "replay_401": results["replay"]["secondStatus"] == 401,
            "connection_mismatch_401": results["connection_token_mismatch"]["status"] == 401,
            "mcp_confirm_denied": results["mcp_token_host_confirm_denied"]["status"] in (401, 403),
            "calls_read_no_workspace_403": results["calls_read_no_workspace"]["status"] == 403,
            "admin_global_ok": results["admin_global_scoped"]["status"] == 200,
            "revoked_adapter_denied": results["revoked_adapter_denied"]["status"] in (401, 403)
                and results["revoked_adapter_denied"].get("code") in ("trusted_context_revoked", "trusted_adapter_unavailable"),
        }
        h.summary["checks"] = checks
        h.summary["stale_target_version"] = results["stale_target_version"]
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
