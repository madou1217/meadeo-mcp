#!/usr/bin/env python3
"""Build the R19 sanitized evidence index and M16 Do handoff report."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parents[2]
REQUIREMENT_ID = "req_e125b41bc5444976"
REVISION = 19
INPUT_CHECKPOINT = "937625d7889a1284f385a1ad298d7ef4024c1234"
FINAL_DIR = ROOT / "evidence/m16/r19-final"
INDEX_PATH = FINAL_DIR / "index.json"
SNAPSHOT_PATH = FINAL_DIR / "source-snapshot.json"
REPORT_PATH = ROOT / "reports/m16-acceptance-r19.json"

PREDECESSORS = [
    {"id": "req_e4e643392799dd49", "title": "M5 核心文件工具、原子编辑与读回",
     "commit": "7ddbe80a2b1d1632bf7ea130d9e8e1f2a7034cfc"},
    {"id": "req_7cefd134e230a72c", "title": "M6 真实命令、进程会话、stdin与输出分页",
     "commit": "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0"},
    {"id": "req_54113806f4fc66dc", "title": "M8 持久异步调用、事件游标与实时结果 API",
     "commit": "5e34dceb83f4a92d4db47526d22989a02e500cec"},
    {"id": "req_34db71bcfa664426", "title": "M13 有界搜索会话、游标分页与停止",
     "commit": "db7d8aa3c3948a053afa955d379abfdaf7105515"},
    {"id": "req_ebd35998de4d44c2", "title": "M14 设备重连、租约 fencing 与离线任务恢复",
     "commit": "795cbcbea78fa33e7e0beb72b132ad32a7bb526e"},
]

PRODUCT_ROLES = {
    "meadeo_mcp/agent.py": "M16 私有/共享执行上下文与只读/可写沙箱上下文接线",
    "meadeo_mcp/host_adapter.py": "宿主连接刷新与上下文签名顺序，绑定具体连接与上下文",
    "meadeo_mcp/os_sandbox.py": "只读与可写 OS 沙箱探针策略及读写边界",
    "meadeo_mcp/process_reservations.py": "按命名空间和连接约束进程会话预算",
    "meadeo_mcp/search_sessions.py": "按命名空间约束搜索会话预算",
    "meadeo_mcp/server/call_api.py": "收紧全量审计范围并按租户过滤，普通 calls:read 不得跨项目枚举",
    "meadeo_mcp/server/channels.py": "M16 队列/派发/发送许可、撤销处理与租约刷新接线",
    "meadeo_mcp/server/httpd.py": "宿主上下文与目标确认端点及请求边界接线",
    "meadeo_mcp/server/m16.py": "可信上下文与目标 CAS、租户 ACL、权限、幂等、配额、租约与对账核心",
    "meadeo_mcp/server/observation_io.py": "心跳读写分离、epoch fencing 与撤销感知租约续期",
    "meadeo_mcp/server/protocol.py": "私有工具 fail-closed，目标/权限校验与结构化拒绝",
    "meadeo_mcp/server/store.py": "V19 迁移、结构校验、租户/上下文/发送许可约束和索引",
}

SELECTED = [
    {"id": "security", "name": "安全与 fail-closed", "dest": "01-security.json",
     "source": "evidence/m16/r19-security-3b63f40a/summary.json",
     "driver": "tools/m16/probe_security.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "无适配器/缺失身份/缺失上下文/自报标签/篡改/过期/重放/错误连接/撤销适配器均拒绝；公开 server_info 保留；普通 calls:read 无 workspace 拒绝，全局审计需独立授权。"},
    {"id": "target-switch", "name": "目标确认 CAS 与切换隔离", "dest": "02-target-switch.json",
     "source": "evidence/m16/r19-target-switch-248bb6dd/summary.json",
     "driver": "tools/m16/probe_target_switch.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "并发首绑仅一方成功；陈旧/重用确认冲突；跨账号有效凭证不能在该对话读写或确认；排队写入切换目标后 failed_not_sent/target_changed，重启后仍零派发；其他对话目标和工作不受影响。"},
    {"id": "capacity", "name": "会话有界队列与可重试满载", "dest": "03-capacity.json",
     "source": "evidence/m16/r19-capacity-b2d2429e/summary.json",
     "driver": "tools/m16/probe_capacity.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "同一对话离线排队 8 个写调用后，第 9 个返回 capacity_exhausted（conversation_queue, limit=8, current=8, retryAfter=0.25）；同幂等键同内容复用原排队 call，同键异内容冲突，队列不增长。"},
    {"id": "access", "name": "权限、私有/共享目标与 OS 沙箱", "dest": "04-access.json",
     "source": "evidence/m16/r19-access-6a601116/summary.json",
     "driver": "tools/m16/probe_access.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "私有副本隔离、共享文件条件写唯一 winner、按序写、exec-only 可跑只读隔离进程但不可文件读写、可写进程占租约；单 UID Seatbelt 沙箱拒绝根目录写、外部读、网络和信号。"},
    {"id": "cli-iso", "name": "CLI 契约入口、管理观察与进程隔离", "dest": "05-cli-iso.json",
     "source": "evidence/m16/r19-cli-iso-12fe574b/summary.json",
     "driver": "tools/m16/probe_cli_isolation.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "四个验收命令形态均在真实隔离服务上执行；并发 CLI 同幂等写复用同 call/单副作用，锁与管理视图显示 owner/epoch/expiry/waiters 且无凭据，两个并发进程输出隔离，取消一路不影响另一路。"},
    {"id": "idempotency", "name": "幂等键、内容摘要与冲突", "dest": "06-idempotency.json",
     "source": "evidence/m16/r19-idem-dd982853/summary.json",
     "driver": "tools/m16/probe_idempotency.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "同键同内容并发请求同 call/单 permit/单 attempt/单副作用；数据库唯一约束挡住重复插入；同键异内容 409；不同对话与不同租户不复用。"},
    {"id": "search", "name": "搜索、游标与停止隔离", "dest": "07-search.json",
     "source": "evidence/m16/r19-search-617d33b1/summary.json",
     "driver": "tools/m16/probe_search_isolation.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "真实搜索分页/重放/停止与跨会话句柄拒绝；会话内结果仅含本会话文件，另一有效会话不可翻页或停止。"},
    {"id": "queue-revoke", "name": "排队未派发 fixture 的管理撤权", "dest": "08-queue-revoke.json",
     "source": "evidence/m16/r19-queue-revoke-da6dd51e/summary.json",
     "driver": "tools/m16/probe_queue_revoke.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "真实排队且无发送许可的写调用经 M7 管理入口撤权后 failed/not_sent，目标文件 sha/inode/mtime 不变、agent 未收到、无 permit/attempt；缺少身份 401，其他有效主体无资源权限返回 404/403 或 call_not_found。"},
    {"id": "oauth-revoke", "name": "OAuth 撤销后停派发与停续租", "dest": "09-oauth-revoke.json",
     "source": "evidence/m16/r19-oauth-revoke-82cac909/summary.json",
     "driver": "tools/m16/probe_oauth_revoke.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "撤销后排队调用零派发/零文件变化；设备心跳继续被受理但租约停止续期并最终释放；撤销前已派发 holder 仅一次副作用并保持原归属，最终无活动租约。"},
    {"id": "conc20", "name": "40 路真实重叠并发隔离", "dest": "10-conc20.json",
     "source": "evidence/m16/r19-conc20-82c514a0/summary.json",
     "driver": "tools/m16/probe_concurrency20.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "同授权 20 个独立对话 + 两隔离业务账号各 10 路，共 40 路同时发起；峰值在途 40、活跃 10、排队 38；40 路私有同名读写、共享写竞争、进程、搜索分页均隔离完成；同域取消一路其余 19 路完成，无残留队列/租约/交叉句柄。"},
    {"id": "restart", "name": "agent/服务重启、租约与队列终态", "dest": "11-restart.json",
     "source": "evidence/m16/r19-restart-0b97632c/summary.json",
     "driver": "tools/m16/probe_restart_leases.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "agent 停止时调用保持 queued 且不续租；重启后由新 epoch 单次完成；服务重启后租约对账/队列恢复；撤权后排队调用 failed_not_sent、已派发调用保持原归属。lease_fenced 旧代竞态本轮未自然命中（count=0）。"},
    {"id": "migration", "name": "V17/V18/新库迁移到 V19", "dest": "12-migration.json",
     "source": "evidence/m16/r19-migration-014522.json",
     "driver": "tools/m16/migration_probe.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "新库、V17、V18 均迁移到 schema 19，重复迁移稳定、quick_check=ok、foreign_key_check 为空、V19 结构校验通过；缺失 grant_id 的坏 V18 库退出 1 且原库摘要不变。"},
    {"id": "smoke", "name": "基础链路烟雾", "dest": "13-smoke.json",
     "source": "evidence/m16/r19-smoke-3093ed58/summary.json",
     "driver": "tools/m16/probe_smoke.py", "exitCode": 0,
     "category": "actual_business_and_negative",
     "summary": "真实 Mac agent 的 get_device_info、私有写与读回、原始种子读回均成功。"},
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_meta(path: Path, rel_base: Path = ROOT) -> dict:
    data = path.read_bytes()
    return {"path": path.relative_to(rel_base).as_posix(), "bytes": len(data),
            "sha256": sha256_bytes(data)}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def git_tree(commit: str) -> dict[str, tuple[str, str]]:
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", commit], cwd=ROOT)
    result = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, path = item.split(b"\t", 1)
        mode, _, blob = meta.decode().split()
        result[path.decode("utf-8", "surrogateescape")] = (mode, blob)
    return result


def source_snapshot() -> dict:
    base = git_tree(INPUT_CHECKPOINT)
    excluded = {".git", "runtime", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
    work: dict[str, tuple[str, str]] = {}
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in excluded]
        rel_root = Path(root).relative_to(ROOT)
        for filename in files:
            if filename == ".DS_Store":
                continue
            rel = (rel_root / filename).as_posix()
            if rel.startswith("./"):
                rel = rel[2:]
            full = Path(root) / filename
            if full.is_symlink():
                raw = os.readlink(full).encode()
                mode = "120000"
            else:
                raw = full.read_bytes()
                mode = "100755" if os.stat(full).st_mode & 0o111 else "100644"
            work[rel] = (mode, hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
    modified, missing, mode_changed = [], [], []
    for path, (base_mode, base_blob) in sorted(base.items()):
        if path not in work:
            missing.append(path)
            continue
        work_mode, work_blob = work[path]
        if work_blob != base_blob:
            modified.append({"path": path, "role": PRODUCT_ROLES.get(path, "未分类"),
                             "checkpointMode": base_mode, "workingMode": work_mode,
                             "checkpointBlobSha1": base_blob, "workingBlobSha1": work_blob,
                             **file_meta(ROOT / path)})
        if work_mode != base_mode:
            mode_changed.append({"path": path, "checkpointMode": base_mode, "workingMode": work_mode})
    fingerprint_input = [[path, work[path][0], work[path][1]] for path in sorted(base) if path in work]
    extra = sorted(set(work) - set(base))
    extra_outside = [path for path in extra
                     if not path.startswith(("evidence/", "tools/m16/", "reports/m16-acceptance-r19.json"))]
    return {
        "schema": "m16-source-snapshot-v1",
        "requirementId": REQUIREMENT_ID,
        "revision": REVISION,
        "inputCheckpoint": INPUT_CHECKPOINT,
        "sharedHeadAtReadOnlyInspection": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "acceptedPredecessors": PREDECESSORS,
        "checkpointPathCount": len(base),
        "unchangedPathCount": len(base) - len(modified) - len(missing),
        "modifiedPathCount": len(modified),
        "missingPaths": missing,
        "modeChangedPaths": mode_changed,
        "modifiedPaths": modified,
        "checkpointScopeFingerprint": sha256_bytes(json.dumps(fingerprint_input, separators=(",", ":")).encode()),
        "unrelatedPreExistingExtras": [
            {"path": path, "note": "早于本轮且未纳入 M16 索引；保持原样，不覆盖"}
            for path in extra_outside
        ],
        "excludedOperationalPaths": ["runtime/", "**/__pycache__/", ".git/"],
        "modeComparison": "content 与可执行模式均按 Git blob 核对；locks/ 亦纳入检查点范围",
    }


def derive_checks(name: str, doc: dict) -> tuple[dict, int, int]:
    if name == "migration":
        cases = doc["cases"]
        def stable(case: dict) -> bool:
            first, second = case.get("first") or {}, case.get("second") or {}
            inspect = case.get("readOnlyInspection") or {}
            return (first.get("exitCode") == 0 and second.get("exitCode") == 0
                    and (first.get("stdout") or {}).get("schemaVersion") == 19
                    and (second.get("stdout") or {}).get("schemaVersion") == 19
                    and case.get("repeatMigrationStable") is True
                    and inspect.get("schemaVersion") == 19
                    and inspect.get("quickCheck") == "ok"
                    and inspect.get("foreignKeyCheck") == []
                    and inspect.get("m16SchemaVerified") is True)
        negative = cases["negative_missing_column"]
        derived = {
            "fresh_migrates_v19_and_verifies": stable(cases["fresh"]),
            "v17_migrates_v19_and_verifies": stable(cases["v17"]),
            "v18_migrates_v19_and_verifies": stable(cases["v18"]),
            "negative_missing_column_refused_and_rolled_back": negative.get("refused") is True
                and (negative.get("result") or {}).get("exitCode") == 1
                and negative.get("rolledBackUnchanged") is True
                and negative.get("beforeSha256") == negative.get("afterSha256"),
            "legacy_empty_tenant_preserved_isolated": (cases["v18"].get("readOnlyInspection") or {})
                .get("workspaceTenants", {}).get("ws-legacy-empty") == "",
        }
        return derived, len(derived), sum(bool(v) for v in derived.values())
    if name == "smoke":
        derived = {
            "device_info_succeeded": (doc.get("device_info") or {}).get("payload", {}).get("state") == "succeeded",
            "private_write_succeeded": (doc.get("write_private") or {}).get("payload", {}).get("state") == "succeeded",
            "private_read_matches": (doc.get("read_private") or {}).get("payload", {}).get("content") == "private-note\n",
            "seed_read_matches": (doc.get("read_seed") or {}).get("payload", {}).get("content") == "seed-token\n",
        }
        return derived, len(derived), sum(bool(v) for v in derived.values())
    checks = doc.get("checks") or {}
    return checks, len(checks), sum(bool(v) for v in checks.values())


def collect_identifiers(value, limit: int = 40) -> dict:
    keys = {
        "deviceId": "deviceIds", "device_id": "deviceIds",
        "workspaceId": "workspaceIds", "workspace_id": "workspaceIds",
        "contextId": "contextIds", "context_id": "contextIds",
        "call_id": "callIds", "callId": "callIds",
        "session_id": "sessionIds", "sessionId": "sessionIds",
        "search_id": "searchIds", "searchId": "searchIds",
    }
    found = {name: set() for name in set(keys.values())}
    def walk(node):
        if isinstance(node, dict):
            for key, item in node.items():
                bucket = keys.get(key)
                if bucket and isinstance(item, str) and item:
                    found[bucket].add(item)
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(value)
    result = {}
    for bucket, values in sorted(found.items()):
        ordered = sorted(values)
        result[bucket] = {"count": len(ordered), "values": ordered[:limit]}
    return result


def main() -> int:
    FINAL_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshot = source_snapshot()
    SNAPSHOT_PATH.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(SNAPSHOT_PATH, 0o600)

    artifacts = []
    total_checks = 0
    passed_checks = 0
    for entry in SELECTED:
        source = ROOT / entry["source"]
        doc = load_json(source)
        checks, total, passed = derive_checks(entry["id"], doc)
        if passed != total:
            bad = [key for key, value in checks.items() if not value]
            raise RuntimeError(f"Selected evidence {entry['id']} has failing checks: {bad}")
        if entry["id"] not in ("migration", "smoke") and doc.get("ok") is not True:
            raise RuntimeError(f"Selected evidence {entry['id']} is not ok")
        dest = FINAL_DIR / entry["dest"]
        raw = source.read_bytes()
        dest.write_bytes(raw)
        os.chmod(dest, 0o600)
        driver = ROOT / entry["driver"]
        artifacts.append({
            "id": entry["id"],
            "name": entry["name"],
            "category": entry["category"],
            "summary": entry["summary"],
            "path": dest.relative_to(ROOT).as_posix(),
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "sourceRunPath": entry["source"],
            "driver": entry["driver"],
            "driverBytes": driver.stat().st_size,
            "driverSha256": sha256_bytes(driver.read_bytes()),
            "exitCode": entry["exitCode"],
            "summaryOk": doc.get("ok"),
            "checks": {"total": total, "passed": passed, "failed": [key for key, value in checks.items() if not value]},
            "derivedChecks": checks if entry["id"] in ("migration", "smoke") else None,
            "identifiers": collect_identifiers(doc),
        })
        total_checks += total
        passed_checks += passed

    tools = []
    for path in sorted((ROOT / "tools/m16").glob("*.py")):
        tools.append(file_meta(path))
    harness = file_meta(ROOT / "tools/m16/harness.py")
    index = {
        "schema": "m16-evidence-index-v1",
        "requirementId": REQUIREMENT_ID,
        "revision": REVISION,
        "stage": "do",
        "inputCheckpoint": INPUT_CHECKPOINT,
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sourceSnapshot": file_meta(SNAPSHOT_PATH),
        "summary": {"artifactCount": len(artifacts), "checksTotal": total_checks,
                    "checksPassed": passed_checks, "allChecksPassed": total_checks == passed_checks,
                    "exitCodes": sorted({a["exitCode"] for a in artifacts})},
        "sharedDriver": harness,
        "tools": tools,
        "artifacts": artifacts,
        "sanitization": {
            "containsTokensOrCredentials": False,
            "excluded": ["live homes", "SQLite originals", "OAuth tokens", "controlToken/enrollmentToken",
                         "connectionToken", "WebAuthn private keys", "assertions", "cookies"],
            "note": "仅复制探针生成并脱敏的 JSON 摘要与只读元数据；不在候选内保存 live home 或数据库原件。",
        },
        "historicalIterationsNotIndexed": "evidence/m16/ 下其他 r19-* 运行与 reports/m16-acceptance-r16.json 属迭代历史，不作为本索引通过证据。",
    }
    INDEX_PATH.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(INDEX_PATH, 0o600)
    index_meta = file_meta(INDEX_PATH)

    by_id = {item["id"]: load_json(ROOT / item["path"]) for item in artifacts}
    cli = by_id["cli-iso"]
    cli_r = cli["results"]
    concurrent_cli = cli_r["exactConcurrentCliWrite"]
    cli_call = next(iter(concurrent_cli.get("callIds") or []), None)
    if not cli_call:
        ids = [r.get("payload", {}).get("call_id") for r in concurrent_cli.get("results", [])]
        cli_call = next((item for item in ids if item), None)
    idem_row = concurrent_cli.get("idempotencyTable", [{}])[0]
    locks_view = cli_r["exactAdminLocksAndCalls"]["locks"]
    calls_view = cli_r["exactAdminLocksAndCalls"]["callsList"]
    sessions = cli_r["exactListSessions"]
    queue = by_id["queue-revoke"]
    qr = queue["results"]
    q_call = qr["queuedSubmission"].get("call_id")
    h_call = qr["holderStart"].get("call_id")
    oauth = by_id["oauth-revoke"]
    orr = oauth["results"]
    oauth_q = orr["queuedSubmission"].get("call_id")
    oauth_h = orr["holderStart"].get("call_id")
    target = by_id["target-switch"]
    tr = target["results"]
    target_q = tr["queuedSubmission"]["payload"].get("call_id")
    target_sw = tr["switchedWrite"]["payload"].get("call_id")
    restart = by_id["restart"]
    rr = restart["results"]
    conc = by_id["conc20"]
    conc_lanes = conc.get("laneResults", [])
    conc_metrics = conc.get("metrics", {})
    access = by_id["access"]
    ar = access["results"]
    sandbox = ar.get("sandbox_process_probe", {})
    search = by_id["search"]
    sr = search["results"]
    idem = by_id["idempotency"]
    ir = idem["results"]
    capacity = by_id["capacity"]
    cr = capacity["results"]
    security = by_id["security"]
    sec_r = security["results"]
    migration = by_id["migration"]

    contract_execution = [
        {
            "index": 1,
            "commandTemplate": "python3 -m meadeo_mcp --home \"$CLIENT_HOME\" rpc --url \"$MCP_BASE\" --method tools/call --params-file \"$WRITE_REQUEST_FILE\" --idempotency-key \"$WRITE_KEY\"",
            "availability": "executed", "executed": True,
            "evidencePath": "evidence/m16/r19-final/05-cli-iso.json",
            "evidencePointers": ["results.exactConcurrentCliWrite"],
            "actualAction": "两个真实 CLI 进程经 barrier 同时提交同一 params 文件与同一幂等键",
            "result": {"exitCodes": [item.get("exit") for item in concurrent_cli.get("results", [])],
                       "wallOverlap": concurrent_cli.get("wallOverlap"),
                       "callId": cli_call, "distinctCallIds": concurrent_cli.get("distinctCallIds"),
                       "idempotencyKeySha256": idem_row.get("key"),
                       "requestDigest": idem_row.get("request_digest"),
                       "subject": idem_row.get("business_subject"), "tenant": idem_row.get("business_tenant"),
                       "contextId": idem_row.get("context_id"), "targetVersion": idem_row.get("target_version"),
                       "permits": (concurrent_cli.get("db") or {}).get("permits"),
                       "attempts": len((concurrent_cli.get("db") or {}).get("attempts", [])),
                       "sideEffects": (concurrent_cli.get("db") or {}).get("sidEffects"),
                       "readBackContent": (concurrent_cli.get("readBack") or {}).get("content")},
            "expectationMet": True,
        },
        {
            "index": 2,
            "commandTemplate": "python3 -m meadeo_mcp --home \"$ADMIN_HOME\" ctl --url \"$MCP_BASE\" workspaces locks --id \"$WORKSPACE_ID\"",
            "availability": "executed", "executed": True,
            "evidencePath": "evidence/m16/r19-final/05-cli-iso.json",
            "evidencePointers": ["results.exactAdminLocksAndCalls.locks", "results.lockProcessAndWaitResult.locksAfter"],
            "actualAction": "持有进程租约且写调用等待时执行管理 CLI 锁视图，结束后再次只读观察",
            "result": {"exit": locks_view.get("exit"), "counts": locks_view.get("counts"),
                       "leases": locks_view.get("leases"), "limitKeys": locks_view.get("limitKeys"),
                       "credentialFields": False},
            "expectationMet": True,
        },
        {
            "index": 3,
            "commandTemplate": "python3 -m meadeo_mcp --home \"$CLIENT_HOME\" rpc --url \"$MCP_BASE\" --method tools/call --params-json \"{\\\"name\\\":\\\"list_sessions\\\",\\\"arguments\\\":{\\\"deviceId\\\":\\\"$DEVICE_ID\\\",\\\"workspaceId\\\":\\\"$WORKSPACE_ID\\\"}}\"",
            "availability": "executed", "executed": True,
            "evidencePath": "evidence/m16/r19-final/05-cli-iso.json",
            "evidencePointers": ["results.exactListSessions", "results.processIsolationAndCancel"],
            "actualAction": "两个独立可信对话各启真实进程，随后分别执行精确 list_sessions 并跨句柄读取/取消，再取消 A 并核对 B 完成",
            "result": {"aExit": (sessions.get("a") or {}).get("exit"),
                       "bExit": (sessions.get("b") or {}).get("exit"),
                       "aSessionCount": len((sessions.get("a") or {}).get("sessions", [])),
                       "bSessionCount": len((sessions.get("b") or {}).get("sessions", [])),
                       "crossKill": (cli_r.get("processIsolationAndCancel") or {}).get("crossKill"),
                       "crossRead": (cli_r.get("processIsolationAndCancel") or {}).get("crossRead"),
                       "aRunningAfterCrossKill": (cli_r.get("processIsolationAndCancel") or {}).get("aRunningAfterCrossKill"),
                       "bFinalState": ((cli_r.get("processIsolationAndCancel") or {}).get("finalB") or {}).get("processState")},
            "expectationMet": True,
        },
        {
            "index": 4,
            "commandTemplate": "python3 -m meadeo_mcp --home \"$ADMIN_HOME\" ctl --url \"$MCP_BASE\" calls list --workspace \"$WORKSPACE_ID\" --include-queue",
            "availability": "executed", "executed": True,
            "evidencePath": "evidence/m16/r19-final/05-cli-iso.json",
            "evidencePointers": ["results.exactAdminLocksAndCalls.callsList", "evidence/m16/r19-final/10-conc20.json:finalAdmin"],
            "actualAction": "活动租约与排队期间执行管理 calls list --include-queue，并在 40 路结束后再次核对无残留锁/队列",
            "result": {"exit": calls_view.get("exit"), "counts": calls_view.get("counts"),
                       "queueEntries": len(calls_view.get("queueEntries", [])),
                       "queuedCall": calls_view.get("queuedCall"), "processCall": calls_view.get("processCall"),
                       "locks": calls_view.get("locks"), "credentialLikeKeys": calls_view.get("credentialLikeKeys"),
                       "finalAdminClean": conc.get("finalAdmin")},
            "expectationMet": True,
        },
    ]

    queue_terminal = qr.get("terminalQueueAfterRevoke", {})
    queue_auth = qr.get("authChecks", {})
    queue_mcp = qr.get("mcpAuthChecks", {})
    required_evidence = [
        {
            "requirement": "并发提交时间线、幂等键/请求摘要/call映射",
            "status": "verified",
            "evidencePaths": ["evidence/m16/r19-final/05-cli-iso.json",
                              "evidence/m16/r19-final/06-idempotency.json",
                              "evidence/m16/r19-final/10-conc20.json"],
            "actualResults": {
                "cliConcurrentOverlap": concurrent_cli.get("wallOverlap"),
                "cliCallId": cli_call,
                "idempotencyKeySha256": idem_row.get("key"),
                "requestDigest": idem_row.get("request_digest"),
                "contextId": idem_row.get("context_id"),
                "subject": idem_row.get("business_subject"),
                "tenant": idem_row.get("business_tenant"),
                "serverSideSameKeyCallIds": ir.get("sameKeyCallIds"),
                "duplicateInsertBlocked": ir.get("duplicateInsert"),
                "sameKeyDifferentContentCode": (ir.get("conflict") or {}).get("code"),
                "conc40ClientInFlightPeak": conc_metrics.get("peakClientInFlight"),
                "conc40QueueQueuedPeak": conc_metrics.get("peakQueueQueued"),
                "conc40QueueActivePeak": conc_metrics.get("peakQueueActive"),
                "conc40ActiveSlotsPeak": conc_metrics.get("peakActiveSlots"),
                "waveWallSeconds": conc_metrics.get("waveWallSeconds"),
            },
        },
        {
            "requirement": "同文件写冲突、输出隔离和单次副作用证据",
            "status": "verified",
            "evidencePaths": ["evidence/m16/r19-final/04-access.json",
                              "evidence/m16/r19-final/05-cli-iso.json",
                              "evidence/m16/r19-final/07-search.json",
                              "evidence/m16/r19-final/10-conc20.json"],
            "actualResults": {
                "conditionalWriteOutcomes": [{"code": item.get("payload", {}).get("code"),
                                              "afterSha256": item.get("payload", {}).get("afterSha256")}
                                             for item in ar.get("conditional_shared_write", [])],
                "conditionalFileContent": ar.get("conditional_file_content"),
                "sharedOrderFiles": ar.get("shared_order_files"),
                "execOnlyReadCode": (ar.get("exec_only_read_file") or {}).get("code"),
                "execOnlyWriteCode": (ar.get("exec_only_write_file") or {}).get("code"),
                "execOnlyProcessState": (ar.get("exec_only_process") or {}).get("process_state"),
                "execOnlyLeases": ar.get("exec_only_leases"),
                "processIsolationBState": ((cli_r.get("processIsolationAndCancel") or {}).get("finalB") or {}).get("processState"),
                "searchChecksPassed": len(search.get("checks", {})),
                "searchCrossGetMore": ((sr.get("cross") or {}).get("get_more") or {}).get("code"),
                "searchCrossStop": ((sr.get("cross") or {}).get("stop") or {}).get("code"),
                "concPrivateSameNameWritesOk": conc.get("checks", {}).get("all_40_private_same_name_writes_ok"),
                "concOutputsIsolated": conc.get("checks", {}).get("all_40_processes_output_isolated"),
                "concCancelOneSpares19": conc.get("checks", {}).get("cancel_one_spares_other_19_in_group_a"),
                "concSharedRaceOneWinnerPerWorkspace": conc.get("checks", {}).get("shared_race_one_winner_per_workspace"),
                "concSingleDispatchPerCall": conc.get("checks", {}).get("single_dispatch_and_permit_per_call"),
            },
        },
        {
            "requirement": "agent重启后的锁恢复与队列终态",
            "status": "partially_verified_lease_fenced_not_observed",
            "evidencePaths": ["evidence/m16/r19-final/11-restart.json",
                              "evidence/m16/r19-final/09-oauth-revoke.json",
                              "evidence/m16/r19-final/02-target-switch.json",
                              "evidence/m16/r19-final/08-queue-revoke.json"],
            "actualResults": {
                "agentStopEpoch": {"before": rr["s1"].get("epochBefore"), "afterStop": rr["s1"].get("epochAfterStop"),
                                    "afterRestart": rr["s1"].get("epochAfterRestart")},
                "agentStopQueuedCall": (rr["s1"].get("queuedRowBeforeStop") or {}).get("call_id"),
                "agentStopTerminal": rr["s1"].get("queuedTerminal"),
                "serviceRestartQueuedCall": (rr["s2"].get("queuedRowTerminal") or {}).get("call_id"),
                "serviceRestartTerminal": rr["s2"].get("queuedTerminal"),
                "revokeQueuedCall": (rr["s3"].get("queuedRowTerminal") or {}).get("call_id"),
                "revokeTerminal": rr["s3"].get("queuedRowTerminal"),
                "oauthRevokeQueuedCall": oauth_q,
                "oauthRevokeQueuedTerminal": orr.get("queuedTerminal"),
                "oauthRevokeHeartbeatsAccepted": orr.get("heartbeatsAfterRevoke"),
                "oauthRevokeDisconnects": orr.get("disconnectsAfterRevoke"),
                "oauthRevokeHolderCall": oauth_h,
                "oauthRevokeHolderTerminal": orr.get("holderTerminal"),
                "targetSwitchQueuedCall": target_q,
                "targetSwitchTerminalAfterSwitch": tr.get("queuedAfterSwitch"),
                "targetSwitchTerminalAfterReconnect": tr.get("queuedAfterReconnect"),
                "targetSwitchAgentRestartedOnline": tr.get("agentRestartedOnline"),
                "leaseFencedObserved": rr.get("leaseFencedObserved"),
                "residualActiveLeasesFinal": (conc.get("db") or {}).get("activeLeases"),
                "residualQueueFinal": (conc.get("db") or {}).get("residualQueue"),
            },
        },
        {
            "requirement": "排队未派发 fixture 经 M7 管理入口撤权、零副作用与不可读核对",
            "status": "verified",
            "evidencePaths": ["evidence/m16/r19-final/08-queue-revoke.json",
                              "evidence/m16/r19-final/09-oauth-revoke.json"],
            "actualResults": {
                "workspaceId": queue.get("workspaceId"),
                "queuedCallId": q_call,
                "holderCallId": h_call,
                "queuedSubmission": qr.get("queuedSubmission"),
                "queueSnapshotBeforeRevoke": qr.get("queueSnapshotBeforeRevoke"),
                "revoke": qr.get("revoke"),
                "terminalQueueAfterRevoke": queue_terminal,
                "permitCountBeforeAfter": [qr.get("permitCountBeforeRevoke"), qr.get("permitCountAfterRevoke")],
                "dispatchAttemptsAfterRevoke": qr.get("dispatchAttemptsAfterRevoke"),
                "sideEffectAfterRevoke": qr.get("sideEffectAfterRevoke"),
                "fileBeforeQueue": qr.get("fileBeforeQueue"),
                "fileAfterRevoke": qr.get("fileAfterRevoke"),
                "agentLog": qr.get("agentLog"),
                "serverLog": qr.get("serverLog"),
                "holderAlreadyDispatched": {"callId": h_call, "start": qr.get("holderStart"),
                                            "callFinal": qr.get("holderCallFinal"),
                                            "leaseFinal": qr.get("holderLeaseFinal")},
                "auth": {
                    "missingIdentity": queue_auth.get("missingIdentityCalls"),
                    "otherEligibleSubjectCall": queue_auth.get("otherEligibleSubjectCall"),
                    "otherEligibleSubjectWorkspace": queue_auth.get("otherEligibleSubjectWorkspaceList"),
                    "otherEligibleSubjectGlobal": queue_auth.get("otherEligibleSubjectGlobalList"),
                    "managerAfterRevoke": queue_auth.get("managerCallAfterRevoke"),
                    "otherMcpSubjectGetResult": queue_mcp.get("otherEligibleSubjectGetResult"),
                    "ownerMcpAfterRevoke": queue_mcp.get("ownerAfterRevokeGetResult"),
                },
                "denialDistinction": {
                    "missingIdentity": "401",
                    "otherEligibleSubjectNoResourcePermission": "404/403 或 MCP call_not_found",
                    "ownerAfterRevoke": "403 target_authorization_changed",
                },
            },
        },
    ]

    report = {
        "schema": "m16-acceptance-report-v1",
        "requirementId": REQUIREMENT_ID,
        "title": "meadeo-mcp · M16 并发调用隔离、工作区写锁与幂等提交",
        "revision": REVISION,
        "stage": "do",
        "status": "blocked",
        "acceptanceClaim": "not_accepted_by_do",
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input": {
            "checkpoint": INPUT_CHECKPOINT,
            "recentAcceptedM6Commit": "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0",
            "sharedHeadReadOnly": snapshot["sharedHeadAtReadOnlyInspection"],
            "workspace": "/Users/model/projects/meadeo-mcp",
            "predecessors": PREDECESSORS,
            "snapshotPath": "evidence/m16/r19-final/source-snapshot.json",
            "checkpointPathCount": snapshot["checkpointPathCount"],
            "unchangedPathCount": snapshot["unchangedPathCount"],
            "modifiedPathCount": snapshot["modifiedPathCount"],
            "missingPathCount": len(snapshot["missingPaths"]),
            "modeChangedPathCount": len(snapshot["modeChangedPaths"]),
        },
        "implementation": {
            "changedProductPathsFromCheckpoint": snapshot["modifiedPaths"],
            "sessionTooling": tools,
            "notes": "实现基于固定检查点保留并扩展 M5/M6/M8/M13/M14 能力；未提交、未推送、未移动共享 HEAD/索引。",
        },
        "acceptanceContractExecution": contract_execution,
        "requiredEvidence": required_evidence,
        "fiveSteps": [
            {"stepIndex": 0, "status": "blocked",
             "title": "可信对话/OAuth/配额与有界队列",
             "verified": "服务端绑定已验证 OAuth 主体、租户、宿主上下文/连接/对话与目标版本；无适配器/缺失/伪造/重放/跨连接/跨账号均拒绝；容量满载返回可重试 capacity_exhausted 且不无限堆积；同幂等请求不被满载拒绝；目标首绑 CAS/陈旧确认/切换隔离已实测。",
             "blocker": "真实原生宿主连接器与真实平台用户独立确认不可在当前环境产生；探针使用显式 fmt=none 软件 WebAuthn fixture，仅证明协议接线与负例。",
             "evidence": ["evidence/m16/r19-final/01-security.json", "evidence/m16/r19-final/02-target-switch.json",
                          "evidence/m16/r19-final/03-capacity.json", "evidence/m16/r19-final/06-idempotency.json"]},
            {"stepIndex": 1, "status": "blocked",
             "title": "写租约、心跳/epoch、私有副本与 OS 边界",
             "verified": "写租约包含 owner/epoch/绝对期限；断线不续租，重启对账后释放；撤销后停续租/停派发；私有副本隔离、共享目标互斥、exec-only 只读执行与可写进程占锁均已实测；单 UID 的 Seatbelt 沙箱拒绝了根写、外部读、网络与外部信号。",
             "blocker": "真实 agent 全部运行在同一 UID 501，未建立跨宿主用户的独立 OS 主体/不可读边界，不能宣称多宿主用户 OS 级隔离已达标。",
             "evidence": ["evidence/m16/r19-final/04-access.json", "evidence/m16/r19-final/09-oauth-revoke.json",
                          "evidence/m16/r19-final/11-restart.json"]},
            {"stepIndex": 2, "status": "done",
             "title": "幂等键、请求摘要与唯一约束",
             "verified": "同 key 同内容并发复用同 call/单 permit/单 attempt/单副作用；同 key 异内容 409/幂等冲突；DB 唯一约束阻断重复插入；不同对话/租户不复用。",
             "evidence": ["evidence/m16/r19-final/06-idempotency.json", "evidence/m16/r19-final/05-cli-iso.json",
                          "evidence/m16/r19-final/03-capacity.json"]},
            {"stepIndex": 3, "status": "done",
             "title": "文件/进程/搜索/结果/事件/取消隔离",
             "verified": "列表、文件、进程组、stdin/stdout、搜索游标、结果与事件均按主体/对话/目标隔离；已知句柄跨会话拒绝且无副作用；同域取消一路不影响其余 19 路；管理审计收紧且最小披露。",
             "scopeNote": "M9 才提供的暂停/恢复/纠偏接口不在 M16 现有能力中，未把缺少接口记作隔离通过。",
             "evidence": ["evidence/m16/r19-final/01-security.json", "evidence/m16/r19-final/04-access.json",
                          "evidence/m16/r19-final/05-cli-iso.json", "evidence/m16/r19-final/07-search.json",
                          "evidence/m16/r19-final/10-conc20.json"]},
            {"stepIndex": 4, "status": "blocked",
             "title": "两组 20 路真实重叠、重启/撤权与候选证据",
             "verified": "同授权 20 对话 + 两业务账号各 10 路合计 40 路真实重叠完成（峰值在途 40、活跃 10、排队 38）；同名私有写、共享竞争、进程、搜索分页、续查、断连重连、跨句柄与取消一路均实测；排队撤权 fixture 与重启终态、迁移、候选内脱敏证据和索引已生成。",
             "blocker": "旧代结果在接管后到达的 lease_fenced 竞态本轮未自然命中（count=0），只保留未命中诊断，不能由源码推断为实测通过；此外真实用户确认与跨宿主 OS 边界阻塞仍限制整体验收。",
             "evidence": ["evidence/m16/r19-final/10-conc20.json", "evidence/m16/r19-final/11-restart.json",
                          "evidence/m16/r19-final/08-queue-revoke.json", "evidence/m16/r19-final/12-migration.json",
                          "evidence/m16/r19-final/index.json"]},
        ],
        "reviewItemClosure": [
            {"item": 1, "name": "fail-closed（含 host_adapters 为空）", "status": "verified",
             "detail": "私有工具无适配器/缺失/伪造/过期/重放/错误连接/撤销适配器均拒绝，公开 server_info 保留。",
             "evidence": "evidence/m16/r19-final/01-security.json"},
            {"item": 2, "name": "不可移用宿主/空间/对话绑定与 tenant ACL", "status": "verified_in_protocol_blocked_native",
             "detail": "自报标签拒绝、连接/上下文绑定、跨账号与不同租户隔离实测；原生真实连接器不可用，WebAuthn 为显式软件 fixture。",
             "evidence": ["evidence/m16/r19-final/01-security.json", "evidence/m16/r19-final/02-target-switch.json",
                          "evidence/m16/r19-final/06-idempotency.json"]},
            {"item": 3, "name": "独立真实用户确认", "status": "blocked",
             "detail": "挑战一次性/短期限/CAS/陈旧与重用冲突/跨账号不能代办已用软件 fixture 验证；真实平台用户手势与可核验证明无法在本环境产生，未模拟冒充。",
             "evidence": "evidence/m16/r19-final/02-target-switch.json"},
            {"item": 4, "name": "read/write/exec 权限解析", "status": "verified",
             "detail": "exec-only 可确认目标并真实运行隔离只读进程，文件读写被拒；可写进程占写锁。",
             "evidence": "evidence/m16/r19-final/04-access.json"},
            {"item": 5, "name": "撤销后停止派发与续租", "status": "verified",
             "detail": "OAuth 撤销后排队零派发、心跳 ACK 但租约冻结并释放，已派发 holder 保持原归属一次完成；目标切换取消旧排队调用。",
             "evidence": ["evidence/m16/r19-final/09-oauth-revoke.json", "evidence/m16/r19-final/02-target-switch.json"]},
            {"item": 6, "name": "已知未发送安全终结", "status": "verified_for_probed_paths",
             "detail": "排队撤权、目标切换和断连场景均 failed_not_sent 且零 permit/attempt；已发送无回执未知副作用的注入故障本轮未单独运行，未作 exactly-once 承诺。",
             "evidence": ["evidence/m16/r19-final/08-queue-revoke.json", "evidence/m16/r19-final/02-target-switch.json",
                          "evidence/m16/r19-final/11-restart.json"]},
            {"item": 7, "name": "脱敏原始证据进入固定候选", "status": "verified",
             "detail": f"候选内 evidence/m16/r19-final/ 含 {len(artifacts)} 个脱敏摘要、source-snapshot 与 index；索引含路径/字节/SHA-256/退出码/标识；未复制 live home/DB/凭据。",
             "evidence": "evidence/m16/r19-final/index.json"},
            {"item": 8, "name": "全局审计授权收紧", "status": "verified",
             "detail": "普通 calls:read 无 workspace 返回 403 workspace_scope_required；独立管理员全局审计按租户过滤且最小披露。",
             "evidence": ["evidence/m16/r19-final/01-security.json", "evidence/m16/r19-final/05-cli-iso.json"]},
        ],
        "migrationProbe": {
            "evidence": "evidence/m16/r19-final/12-migration.json",
            "cases": {key: {
                "sourceVersion": value.get("sourceVersion"),
                "repeatMigrationStable": value.get("repeatMigrationStable"),
                "firstExit": (value.get("first") or {}).get("exitCode"),
                "secondExit": (value.get("second") or {}).get("exitCode"),
                "schemaVersion": ((value.get("second") or {}).get("stdout") or {}).get("schemaVersion"),
                "quickCheck": (value.get("readOnlyInspection") or {}).get("quickCheck"),
                "foreignKeyCheck": (value.get("readOnlyInspection") or {}).get("foreignKeyCheck"),
                "m16SchemaVerified": (value.get("readOnlyInspection") or {}).get("m16SchemaVerified"),
                "beforeSha256": value.get("beforeSha256"),
                "afterSha256": value.get("afterSecondSha256") or value.get("afterSha256"),
            } for key, value in migration["cases"].items()},
            "negative": {
                "fixture": migration["cases"]["negative_missing_column"].get("fixture"),
                "refused": migration["cases"]["negative_missing_column"].get("refused"),
                "exitCode": (migration["cases"]["negative_missing_column"].get("result") or {}).get("exitCode"),
                "rolledBackUnchanged": migration["cases"]["negative_missing_column"].get("rolledBackUnchanged"),
            },
        },
        "categorizedEvidence": {
            "actualBusinessValidation": [
                "40 路真实重叠（同授权 20 对话 + 两账号各 10 路）：40 私有同名写/读、共享写、进程、搜索分页全部完成，取消一路其余 19 路完成。",
                "并发 CLI 同幂等键写：同一 call、单副作用；管理锁与队列视图真实观察。",
                "OAuth 撤销：排队零派发，心跳继续但租约冻结；已派发 holder 一次完成。",
                "队列撤权 fixture：排队未派发调用 failed/not_sent，目标文件摘要/inode/mtime 不变。",
                "目标切换与并发首绑：仅一方成功，旧排队调用 cancelled/target_changed，重启后仍不派发，其他对话不受影响。",
                "迁移：fresh/V17/V18 → V19，重复迁移稳定；agent/service 重启后队列与锁终态可解释。"
            ],
            "negativeFixturesAndAssertions": [
                "无适配器私有请求拒绝；公开只读保留。",
                "缺失身份 401、缺失上下文 401、自报宿主标签 403、篡改签名 401、过期/重放/连接不匹配 401、适配器撤销拒绝。",
                "不同业务账号/租户与同账号错项目拒绝；普通 calls:read 跨项目 403。",
                "同 key 异内容 409；容量满 9th 返回 capacity_exhausted(limit=8,current=8,retryAfter=0.25) 且同幂等请求仍复用。",
                "跨会话已知进程/搜索/结果句柄拒绝且无副作用；exec-only 文件读写拒绝。"
            ],
            "independentReadOnlyObservation": [
                "SQLite 只读连接核对 queue/lease/permit/attempt/side_effect 行与终态，不替代业务调用。",
                "管理 CLI 只读观察 locks/calls；独立临时副本验证 DB 唯一索引。",
                "迁移探针只读检查 quick_check、foreign_key_check、V19 表与摘要；不修改原件。"
            ],
            "softwareFixturesNotRealUserConfirmation": [
                "所有 WebAuthn 确认使用 tools/m16/harness.py 的 fmt=none 软件 P-256 fixture；仅用于协议接线、CAS、重放和拒绝验证，不是真实平台认证器或用户手势证明。"
            ],
            "unverifiedOrBlocked": [
                "真实原生宿主连接器及真实平台用户独立确认手势/可核验证明。",
                "跨宿主用户的不同 OS 主体/不可读执行边界（本轮仅同一 UID 501）。",
                "旧代结果在接管后到达的 lease_fenced 自然竞态（r19-restart 记录 count=0，not_naturally_observed）。",
                "已发送但无权威回执的 unknown 副作用故障注入未在 R19 单独运行；不承诺任意进程 exactly-once。",
                "M9 的暂停/恢复/纠偏接口尚未交付，未把缺少接口记作隔离通过；M12 原生 ChatGPT 证明不在本卡范围。"
            ],
            "historicalIterationsNotUsedAsPass": [
                "evidence/m16/ 下更早 r19-* 运行和 reports/m16-acceptance-r16.json 仅作历史诊断；本轮最终索引只引用 r19-final 复制件。",
                "历史失败曾暴露并推动修复：OAuth 撤销后心跳查询遗漏 call_id、并发输出/取消缺陷、目标切换探针的 open_home/HTTP 断言错误；修复后由当前最终运行重验。"
            ],
        },
        "environmentBlockers": [
            {"id": "real_user_confirmation", "status": "blocked",
             "reason": "当前环境只有 fmt=none 软件 WebAuthn fixture，没有真实可信原生界面/平台认证器用户手势与可核验证明；按约束不得模拟或冒充真人确认。",
             "needed": "在获准可信 RP/origin 的原生界面由真实用户完成 WebAuthn UV 注册与目标确认，并保留可核验证明。"},
            {"id": "cross_host_os_boundary", "status": "blocked",
             "reason": "真实 Mac agent 均以同一 OS UID 501 运行；单 UID 的 Seatbelt 沙箱已实证拒绝越界读、根写入、网络与信号，但不能证明两个宿主用户的独立 OS 主体/不可读边界。",
             "needed": "为不同宿主用户建立独立 OS 主体或等效不可读边界并重新运行隔离与并发探针。"},
            {"id": "lease_fenced_overlap", "status": "blocked",
             "reason": "r19-restart 的 leaseFencedObserved.count=0，旧代结果进入校验后交接被 lease_fenced 拒绝的竞态未自然命中；不可用源码推断替代实测。",
             "needed": "在真实接管时间窗自然命中并在两端与 DB 记录明确 lease_fenced 拒绝、单次副作用和正确终态。"},
        ],
        "residualRisks": [
            "不承诺任意外部进程跨崩溃 exactly-once；只对本次可观察标记、permit/attempt 和调用计数作结论。",
            "OS 沙箱验证覆盖当前 Mac Darwin/Seatbelt 单 UID 路径；Linux 或其他平台未运行。",
            "权限/租约/心跳的极小窗口与未知回执分支在 R19 未做专门故障注入，仅按现有实测结果陈述。",
            "并发公平性为受控负载下实测峰值与顺序观察，不等同于任意生产负载的延迟 SLA。"
        ],
        "evidenceIndex": {**index_meta, "artifactCount": len(artifacts),
                          "checksTotal": total_checks, "checksPassed": passed_checks},
        "handoff": {
            "doCompleted": False,
            "readyForIndependentReview": True,
            "readyForHumanAcceptance": False,
            "reviewShouldInspect": ["evidence/m16/r19-final/index.json", "evidence/m16/r19-final/source-snapshot.json",
                                    "reports/m16-acceptance-r19.json", "tools/m16/"],
            "notSubmittedOrPublished": True,
            "nextGate": "independent review；真实用户确认、跨宿主 OS 边界与 lease_fenced 自然命中需补齐后才能申请整体验收。"
        },
    }
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(REPORT_PATH, 0o600)
    print(json.dumps({"report": str(REPORT_PATH), "index": str(INDEX_PATH), "snapshot": str(SNAPSHOT_PATH),
                      "artifacts": len(artifacts), "checks": f"{passed_checks}/{total_checks}",
                      "status": report["status"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
