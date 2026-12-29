#!/usr/bin/env python3
"""Build M16 revision 24 evidence archive from frozen inputs and raw cross-host artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQ_ID = "req_e125b41bc5444976"
REVISION = 24
CHECKPOINT = "b643298e0d9c9869400247e01113a329bdb5a5e8"
CHECKPOINT_TREE = "5603f5a8b8f84f1ae7bbada117acfe45d9430c3e"
PRIOR_CHECKPOINT = "7d7abf044cb3646d0045a9db32a714f170cb15f4"
PRIOR_CHECKPOINT_TREE = "567cbd9faf3339e2db81b3637250e77af1eee44f"
SHARED_HEAD = "75d60feaa047e3c5bd90d552a229f6a042340d00"
M6_COMMIT = "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0"
BUILD_SHA = "54f2cacec673e0598821926cb2352b588888452330e46d09684dbab63589d85a"
PYTHON_SOURCE_COUNT = 63

WAIVER_SHA = "057bf5acb327b9131e6edb66b61828f5eeb029f5604264091150d509b1df22b5"
WAIVER_BYTES = 1433
CROSS_RESULT_SHA = "831f7831cbcdbf715ddf2fa8d4a12b1f554f2f10461f88c66094030e6f1fa3f5"
CROSS_RESULT_BYTES = 3845
CROSS_SUMMARY_SHA = "8908cd8b5baddd5d82d35daabf66efc766dc9814f68e33e60911f5ea1d1a6c5a"
CROSS_SUMMARY_BYTES = 87719
CROSS_ROOT_SHA = "6111b0420d16328509d903a7e063beda8d0752165accd4ffcd7413018281a917"
CROSS_ROOT_BYTES = 14778
CROSS_REQUEST_SHA = "6a110aaba95a487f5b92c1d56d83829c5796b2934ffa6d361603c08be3d9ad8f"
CROSS_REQUEST_BYTES = 1046
R19_REPORT_SHA = "d823159eb2e269970b8d693fee42d62864de5d2e6fd8499858c4cdaafa57a81c"
R19_INDEX_SHA = "da1f0bc4fbd4dd4f885796ff7e28f934b538aa870ba9c88ce7085a2a42b67377"
R19_SNAPSHOT_SHA = "6188ea1359e20b0ed8f79125f846931d693cbe023a93c4cd45bf51ea948b4662"
R20_REPORT_SHA = "9807e94c0f4d89a9f20c881eee2f0583c9c011d0a2663ad4b0e19dbfbe8eba17"
R20_INDEX_SHA = "b666c858a8d2d4358db5bb2208d90a882869ebd0c72dadd14a12be73ac25315c"
R20_SNAPSHOT_SHA = "041a5841d5d6a940a8f26da8ff3addb924f1c747864eb809844bc59ca0696541"
R20_PROBE_SHA = "2b8a4db2cd6b2a5bea6d0fee57937783840e0d26f8a430ea8eb49bbf8aaa209a"

R24_DIR = "evidence/m16/r24-final"
INDEX_PATH = f"{R24_DIR}/index.json"
REPORT_PATH = "reports/m16-acceptance-r24.json"
BUILD_TOOL_PATH = "tools/m16/build_r24_evidence.py"
VERIFY_TOOL_PATH = "tools/m16/verify_r24_evidence.py"
R19_INDEX_PATH = "evidence/m16/r19-final/index.json"
R20_INDEX_PATH = "evidence/m16/r20-final/index.json"
LOCAL_FINAL_PUBLIC = "reports/local-final-public.json"

PLANNED_R24_FILES = [
    f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
    f"{R24_DIR}/contract-delta.json",
    f"{R24_DIR}/checkpoint-verification.json",
    f"{R24_DIR}/source-snapshot.json",
    f"{R24_DIR}/cross-host-result.json",
    f"{R24_DIR}/cross-host-checks.json",
    f"{R24_DIR}/cross-host-provenance.json",
    f"{R24_DIR}/r20-lease-fenced-mapping.json",
    INDEX_PATH,
    REPORT_PATH,
    BUILD_TOOL_PATH,
    VERIFY_TOOL_PATH,
]

PRESERVED_EXPECTED = {
    "reports/m16-acceptance-r19.json": (46677, R19_REPORT_SHA),
    "evidence/m16/r19-final/index.json": (38279, R19_INDEX_SHA),
    "evidence/m16/r19-final/source-snapshot.json": (7229, R19_SNAPSHOT_SHA),
    "reports/m16-acceptance-r20.json": (36911, R20_REPORT_SHA),
    "evidence/m16/r20-final/index.json": (11916, R20_INDEX_SHA),
    "evidence/m16/r20-final/source-snapshot.json": (3118, R20_SNAPSHOT_SHA),
    "tools/m16/probe_lease_fenced_takeover.py": (78064, R20_PROBE_SHA),
}

PREDECESSORS = [
    {
        "id": "req_e4e643392799dd49",
        "title": "M5 核心文件工具、原子编辑与读回",
        "commit": "7ddbe80a2b1d1632bf7ea130d9e8e1f2a7034cfc",
        "sourceRef": "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_e4e643392799dd49-r12-7ddbe80a2b1d",
        "receiptRef": "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/a7e7e5c12ecf50e2a3f899a618d8a77f98c798e2278c374c6759d077e1b0c67c",
    },
    {
        "id": "req_7cefd134e230a72c",
        "title": "M6 真实命令、进程会话、stdin与输出分页",
        "commit": "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0",
        "sourceRef": "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_7cefd134e230a72c-r48-84e3793cf2a1",
        "receiptRef": "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/e6bf493c079243f24e908db2acc0aec18ed9eaf3468039c09a7ee8e4dada6851",
    },
    {
        "id": "req_54113806f4fc66dc",
        "title": "M8 持久异步调用、事件游标与实时结果 API",
        "commit": "5e34dceb83f4a92d4db47526d22989a02e500cec",
        "sourceRef": "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_54113806f4fc66dc-r5-5e34dceb83f4",
        "receiptRef": "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/b24954f25086cccf25e24c41cb3bbe7d7d27c00c8179289e28cb197c05511da4",
    },
    {
        "id": "req_34db71bcfa664426",
        "title": "M13 有界搜索会话、游标分页与停止",
        "commit": "db7d8aa3c3948a053afa955d379abfdaf7105515",
        "sourceRef": "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_34db71bcfa664426-r2-db7d8aa3c394",
        "receiptRef": "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/f7d2ce935f773647759ecf6bfc5d33a5d71772522b47de5c7fd42b7eea4be5ff",
    },
    {
        "id": "req_ebd35998de4d44c2",
        "title": "M14 设备重连、租约 fencing 与离线任务恢复",
        "commit": "795cbcbea78fa33e7e0beb72b132ad32a7bb526e",
        "sourceRef": "refs/heads/aih/requirements/b1e09696266d03eb6c90a2e072606a2bf7731ded35354fb2d9279b3e8a448475/req_ebd35998de4d44c2-r11-795cbcbea78f",
        "receiptRef": "refs/aih/publications/b1e09696266d03eb6c90a2e072606a2bf7731ded35354fb2d9279b3e8a448475/f8b72a10c76528b62567579cac979d1d0755f868a3c331bdc17d482afa7fb894",
    },
]

ORIGINAL_CONTRACT = {
    "state": "not_run",
    "commands": [
        {
            "command": 'python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-file "$WRITE_REQUEST_FILE" --idempotency-key "$WRITE_KEY"',
            "expect": "同一真实请求并发提交两次返回同一call/结果，文件只发生一次预期修改。",
            "availability": "planned",
            "executed": False,
        },
        {
            "command": 'python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" workspaces locks --id "$WORKSPACE_ID"',
            "expect": "显示实际owner/epoch/expiry与等待任务，无凭据。",
            "availability": "planned",
            "executed": False,
        },
        {
            "command": 'python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json "{\\"name\\":\\"list_sessions\\",\\"arguments\\":{\\"deviceId\\":\\"$DEVICE_ID\\",\\"workspaceId\\":\\"$WORKSPACE_ID\\"}}"',
            "expect": "并发session输出和状态不混合；取消一个不影响另一个。",
            "availability": "planned",
            "executed": False,
        },
        {
            "command": 'python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" calls list --workspace "$WORKSPACE_ID" --include-queue',
            "expect": "可见配额/排队/冲突/锁等待；重启后没有永久假锁。",
            "availability": "planned",
            "executed": False,
        },
    ],
    "requiredEvidence": [
        "并发提交时间线、幂等键/请求摘要/call映射",
        "同文件写冲突、输出隔离和单次副作用证据",
        "agent重启后的锁恢复与队列终态",
        "在本卡已有的真实重叠请求与有界队列中，保留一个确已排队且尚未派发的授权 fixture 调用。通过 M7 已交付的管理入口撤销它的工作区授权，关联 call_id、排队/撤权/后续状态和两端实际记录，证明该调用未派发且未产生目标副作用。用具有调用资格但无该资源权限的主体核对结果仍不可读取；区分缺少身份与资源授权拒绝。",
    ],
    "reviewChecks": [
        "串行sleep演示不算并发验收，要有实际重叠请求",
        "不要承诺任意进程副作用exactly-once；无法确认时保留unknown",
    ],
    "evidence": [],
}

EXPECTED_CROSS_HOST_CHECKS = {
    "a_business_process",
    "a_business_seed",
    "a_business_write_read",
    "a_no_side_effects",
    "agent_a_uid_501",
    "agent_b_isolated_paths_owned_503",
    "agent_b_uid_503",
    "b_business_process",
    "b_business_seed",
    "b_business_write_read",
    "b_listener_never_reached_by_agent_a",
    "b_no_side_effects",
    "cleanup_complete",
    "cross_conversation_private_isolated",
    "cross_process_handle_refused",
    "cross_target_exec_refused",
    "cross_target_read_refused",
    "cross_target_write_refused",
    "different_workspace_cwds",
    "direct_os_501_to_b_denied",
    "direct_os_503_to_a_denied",
    "final_business_after_probes",
    "isolated_server_not_9527",
    "mcp_a_own_seed_ok",
    "mcp_a_to_b_all_denied",
    "mcp_b_own_seed_ok",
    "mcp_b_to_a_all_denied",
    "no_active_workspace_leases",
    "os_network_loopback_not_uid_scoped_recorded",
    "path_traversal_refused",
    "sandbox_blocks_agent_network",
}

RAW_SOURCE_FILES = {
    "operator-waiver": ("m16-operator-waiver-real-webauthn.md", WAIVER_BYTES, WAIVER_SHA),
    "cross-host-result": ("os-boundary-attempt/cross-host-result.json", CROSS_RESULT_BYTES, CROSS_RESULT_SHA),
    "cross-host-summary": ("os-boundary-attempt/cross-host-3f94581e/summary.json", CROSS_SUMMARY_BYTES, CROSS_SUMMARY_SHA),
    "cross-host-root-result": ("os-boundary-attempt/cross-host-3f94581e/root-result.json", CROSS_ROOT_BYTES, CROSS_ROOT_SHA),
    "cross-host-request": ("os-boundary-attempt/cross-host-3f94581e/request.json", CROSS_REQUEST_BYTES, CROSS_REQUEST_SHA),
    "osascript-stdout": ("os-boundary-attempt/cross-host-3f94581e/osascript.stdout.txt", 1164, "0fed083b549086ecf7bd78ef01134a2545f05deae54bcd80e25c216bf0cb2e7e"),
    "osascript-stderr": ("os-boundary-attempt/cross-host-3f94581e/osascript.stderr.txt", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    "cross-host-probe-script": ("os-boundary-attempt/cross_host_probe.py", 55348, "bf92f31450a2b9b05e03b8e4a02d1e06f930f7dee27edc9b5f81ba1bcc7cc2b7"),
    "cross-host-root-script": ("os-boundary-attempt/root_prepare_uid503.py", 25313, "e51b2107fbb0c6e203e99c50b5b970d83ae8284fdbff32262276fe48b77d6a2f"),
}

FORBIDDEN_RAW_KEYS = (
    "agentCredential",
    "pairingB",
    "grantId",
    "accessToken",
    "refreshToken",
    "clientSecret",
    "access_token",
    "refresh_token",
    "client_secret",
    "authorization_code",
    "password",
    "stdout",
    "stderr",
    "rawStdout",
    "rawStderr",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def git_blob_oid(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def run_git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(["git", *args], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace')[:240]}")
    return proc


def git_text(root: Path, *args: str, check: bool = True) -> str:
    return run_git(root, *args, check=check).stdout.decode().strip()


def is_ignored(root: Path, rel: str) -> bool:
    return run_git(root, "check-ignore", "--no-index", "-q", rel, check=False).returncode == 0


def file_meta(root: Path, rel: str) -> tuple[int, str]:
    data = (root / rel).read_bytes()
    return len(data), sha256_bytes(data)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_bytes_atomic(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_json(root: Path, rel: str, obj: Any, mode: int = 0o600) -> tuple[int, str]:
    data = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_bytes_atomic(root / rel, data, mode)
    return len(data), sha256_bytes(data)


def checkpoint_entries(root: Path) -> dict[str, tuple[str, str]]:
    raw = run_git(root, "ls-tree", "-r", "-z", CHECKPOINT).stdout
    entries: dict[str, tuple[str, str]] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, _kind, oid = meta.decode().split()
        entries[path.decode()] = (mode, oid)
    return entries


def worktree_entries(root: Path) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = [
            name
            for name in dirnames
            if name not in (".git", "__pycache__") and not (rel_dir == Path(".") and name == "runtime")
        ]
        for filename in filenames:
            if filename == ".DS_Store":
                continue
            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()
            if rel.startswith("runtime/"):
                continue
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                mode, data = "120000", os.readlink(path).encode()
            elif stat.S_ISREG(st.st_mode):
                mode = "100755" if st.st_mode & 0o111 else "100644"
                data = path.read_bytes()
            else:
                continue
            entries[rel] = (mode, git_blob_oid(data))
    return entries


def product_build(root: Path) -> dict[str, Any]:
    package = root / "meadeo_mcp"
    sources = sorted([*package.glob("*.py"), *package.glob("server/*.py")])
    digest = hashlib.sha256()
    files: list[dict[str, Any]] = []
    for source in sources:
        data = source.read_bytes()
        rel = source.relative_to(root).as_posix()
        digest.update(source.relative_to(package).as_posix().encode() + b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
        files.append({"path": rel, "bytes": len(data), "sha256": sha256_bytes(data)})
    return {
        "sha256": digest.hexdigest(),
        "count": len(sources),
        "files": files,
        "glob": ["meadeo_mcp/*.py", "meadeo_mcp/server/*.py"],
        "digestType": "python-source-sha256",
    }


def inspect_checkpoint(root: Path, build: dict[str, Any], generated_at: str) -> dict[str, Any]:
    commit = git_text(root, "rev-parse", f"{CHECKPOINT}^{{commit}}")
    tree = git_text(root, "rev-parse", f"{CHECKPOINT}^{{tree}}")
    if commit != CHECKPOINT or tree != CHECKPOINT_TREE:
        raise RuntimeError("input checkpoint commit/tree mismatch")
    checkpoint = checkpoint_entries(root)
    work = worktree_entries(root)
    missing = sorted(set(checkpoint) - set(work))
    extra = sorted(set(work) - set(checkpoint))
    modified = sorted(path for path in set(checkpoint) & set(work) if checkpoint[path] != work[path])
    mode_changed = sorted(path for path in modified if checkpoint[path][0] != work[path][0])
    content_changed = sorted(path for path in modified if checkpoint[path][1] != work[path][1])
    if len(checkpoint) != 345 or missing or modified or mode_changed or content_changed:
        raise RuntimeError(f"checkpoint mismatch: paths={len(checkpoint)} missing={missing[:5]} modified={modified[:5]}")

    allowed_extra = set(PLANNED_R24_FILES) | {LOCAL_FINAL_PUBLIC}
    unexpected = sorted(set(extra) - allowed_extra)
    if unexpected:
        raise RuntimeError(f"unexpected extra worktree paths: {unexpected[:10]}")
    if not (root / LOCAL_FINAL_PUBLIC).is_file() or not is_ignored(root, LOCAL_FINAL_PUBLIC):
        raise RuntimeError("reports/local-final-public.json must exist and stay git-ignored")

    prior_available = run_git(root, "cat-file", "-e", f"{PRIOR_CHECKPOINT}^{{commit}}", check=False).returncode == 0
    prior_changed: list[str] = []
    if prior_available:
        prior_changed = sorted(git_text(root, "diff", "--name-only", PRIOR_CHECKPOINT, CHECKPOINT).splitlines())
        if prior_changed != ["tools/m16/verify_r23_evidence.py"]:
            raise RuntimeError(f"unexpected prior checkpoint delta: {prior_changed}")

    if build["sha256"] != BUILD_SHA or build["count"] != PYTHON_SOURCE_COUNT:
        raise RuntimeError(f"product build mismatch: {build['sha256']} count={build['count']}")

    r20_snapshot = load_json(root / "evidence/m16/r20-final/source-snapshot.json")
    if r20_snapshot.get("workingBuildSha") != BUILD_SHA or r20_snapshot.get("buildShaMatches") is not True:
        raise RuntimeError("r20 source snapshot does not match current build digest")

    preserved: list[dict[str, Any]] = []
    for rel, (size, digest) in PRESERVED_EXPECTED.items():
        actual = file_meta(root, rel)
        if actual != (size, digest):
            raise RuntimeError(f"preserved artifact changed: {rel} {actual}")
        preserved.append({"path": rel, "bytes": size, "sha256": digest, "matches": True})

    for idx_rel in (R19_INDEX_PATH, R20_INDEX_PATH):
        idx = load_json(root / idx_rel)
        for group in ("artifacts", "tools"):
            for item in idx.get(group, []):
                if file_meta(root, item["path"]) != (item["bytes"], item["sha256"]):
                    raise RuntimeError(f"{idx_rel} entry mismatch: {item['path']}")

    predecessors: list[dict[str, Any]] = []
    for spec in PREDECESSORS:
        commit_obj = git_text(root, "rev-parse", f"{spec['commit']}^{{commit}}")
        tree_obj = git_text(root, "rev-parse", f"{spec['commit']}^{{tree}}")
        source_obj = git_text(root, "rev-parse", spec["sourceRef"])
        receipt_tag = git_text(root, "rev-parse", spec["receiptRef"])
        receipt_target = git_text(root, "rev-parse", f"{spec['receiptRef']}^{{commit}}")
        receipt_type = git_text(root, "cat-file", "-t", receipt_tag)
        if commit_obj != spec["commit"] or source_obj != spec["commit"] or receipt_target != spec["commit"] or receipt_type != "tag":
            raise RuntimeError(f"predecessor receipt mismatch: {spec['id']}")
        predecessors.append(
            {
                "id": spec["id"],
                "title": spec["title"],
                "commit": commit_obj,
                "commitTree": tree_obj,
                "sourceRef": spec["sourceRef"],
                "sourceRefMatchesCommit": True,
                "receiptRef": spec["receiptRef"],
                "receiptObject": receipt_tag,
                "receiptType": receipt_type,
                "receiptTargetsCommit": True,
                "commitObjectPresent": True,
                "receiptObjectPresent": True,
            }
        )

    if git_text(root, "rev-parse", f"{M6_COMMIT}^{{commit}}") != M6_COMMIT:
        raise RuntimeError("recent accepted M6 commit missing")

    checkpoint_doc = {
        "schema": "m16-r24-checkpoint-verification-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "verifiedAt": generated_at,
        "inputCheckpoint": CHECKPOINT,
        "inputCheckpointTree": CHECKPOINT_TREE,
        "sharedHead": SHARED_HEAD,
        "workspaceRootLabel": "meadeo-mcp",
        "checkpointPathCount": len(checkpoint),
        "unchangedPathCount": len(checkpoint) - len(missing) - len(modified),
        "modifiedPathCount": len(modified),
        "missingPathCount": len(missing),
        "modeChangedPathCount": len(mode_changed),
        "contentChangedPathCount": len(content_changed),
        "missingPaths": missing,
        "modifiedPaths": modified,
        "modeChangedPaths": mode_changed,
        "preExistingExtraPaths": [
            {"path": LOCAL_FINAL_PUBLIC, "ignoredByGit": True, "includedInEvidence": False, "preserved": True}
        ],
        "priorCheckpoint": {
            "commit": PRIOR_CHECKPOINT,
            "tree": PRIOR_CHECKPOINT_TREE,
            "changedPaths": prior_changed,
            "note": "r23 Do 残留的只读校验脚本原样保留为输入检查点内容；r24 不修改它，另增 r24 校验器。",
        },
        "productSource": {
            "glob": build["glob"],
            "fileCount": build["count"],
            "buildSha": build["sha256"],
            "r20SnapshotBuildSha": r20_snapshot["workingBuildSha"],
            "r20SnapshotPath": "evidence/m16/r20-final/source-snapshot.json",
            "r19R20R24ProductSourceUnchanged": True,
            "matches": True,
        },
        "recentAcceptedM6Commit": M6_COMMIT,
        "predecessors": predecessors,
        "preservedArtifacts": preserved,
        "readOnlyGitInspection": True,
        "mutatedGitHeadOrIndex": False,
        "submittedOrPushedByDo": False,
    }

    snapshot_doc = {
        "schema": "m16-source-snapshot-v3",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "generatedAt": generated_at,
        "inputCheckpoint": CHECKPOINT,
        "inputCheckpointTree": CHECKPOINT_TREE,
        "sharedHeadAtReadOnlyInspection": SHARED_HEAD,
        "checkpointPathCount": len(checkpoint),
        "unchangedPathCount": len(checkpoint) - len(missing) - len(modified),
        "modifiedPathCount": 0,
        "missingPaths": missing,
        "modeChangedPaths": mode_changed,
        "modifiedPaths": modified,
        "modeComparison": "检查点全部 345 路径按 Git blob 内容与可执行模式核对一致；无缺失、内容或模式差异。",
        "checkpointBuildSha": build["sha256"],
        "workingBuildSha": build["sha256"],
        "buildShaMatches": True,
        "buildShaType": build["digestType"],
        "pythonSourceCount": build["count"],
        "pythonSources": build["files"],
        "r20SourceBuildSha": r20_snapshot["workingBuildSha"],
        "r20SourceSnapshotPath": "evidence/m16/r20-final/source-snapshot.json",
        "r19EvidencePreserved": True,
        "preExistingExtras": [
            {
                "path": LOCAL_FINAL_PUBLIC,
                "ignoredByGit": True,
                "includedInEvidence": False,
                "note": "早于本轮且被 reports/local-* 忽略；保留原样，不纳入 r24 证据。",
            }
        ],
        "r24OutputsGeneratedAfterSnapshot": sorted(set(PLANNED_R24_FILES) - {f"{R24_DIR}/source-snapshot.json"}),
        "excludedOperationalPaths": ["runtime/（Git 忽略，运行产物不进入候选）", ".git/", "__pycache__/"],
    }
    return {"checkpoint": checkpoint_doc, "snapshot": snapshot_doc, "build": build, "predecessors": predecessors, "preserved": preserved}


def extract_result_probe(raw: dict[str, Any]) -> dict[str, Any]:
    mapped: dict[str, Any] = {}
    for key, value in raw.items():
        if key in ("uid", "euid", "gid"):
            continue
        if isinstance(value, dict) and value.get("result") in ("ALLOWED", "DENIED"):
            item: dict[str, Any] = {"result": value["result"]}
            if "errno" in value:
                item["errno"] = value["errno"]
            if "exc" in value:
                item["exception"] = value["exc"]
            mapped[key] = item
    return mapped


def peer_status(results: dict[str, Any]) -> str:
    peer = [v for k, v in results.items() if k.startswith(("list_", "read_", "write_", "signal_"))]
    return "DENIED" if peer and all(v["result"] == "DENIED" for v in peer) else "MIXED"


def all_denied(results: dict[str, Any]) -> bool:
    return bool(results) and all(v["result"] == "DENIED" for v in results.values())


def parse_lsof_endpoint(text: str) -> str | None:
    match = re.search(r"TCP\s+(127\.0\.0\.1:9527)\s+\(LISTEN\)", text)
    return match.group(1) if match else None


def build_cross_host(root: Path, closure_dir: Path, build: dict[str, Any], generated_at: str) -> dict[str, Any]:
    raw_bytes: dict[str, bytes] = {}
    raw_meta: dict[str, dict[str, Any]] = {}
    for key, (rel, expected_bytes, expected_sha) in RAW_SOURCE_FILES.items():
        path = closure_dir / rel
        if not path.is_file():
            raise RuntimeError(f"missing raw source: {rel}")
        data = path.read_bytes()
        if len(data) != expected_bytes or sha256_bytes(data) != expected_sha:
            raise RuntimeError(f"raw source digest mismatch: {rel}")
        raw_bytes[key] = data
        raw_meta[key] = {"name": rel, "bytes": expected_bytes, "sha256": expected_sha}

    result_raw = json.loads(raw_bytes["cross-host-result"].decode("utf-8"))
    summary = json.loads(raw_bytes["cross-host-summary"].decode("utf-8"))
    root_result = json.loads(raw_bytes["cross-host-root-result"].decode("utf-8"))
    checks = summary.get("checks", {})
    if not (result_raw.get("ok") is True and summary.get("ok") is True):
        raise RuntimeError("cross-host raw run not ok")
    if set(checks) != EXPECTED_CROSS_HOST_CHECKS or len(checks) != 31 or not all(v is True for v in checks.values()):
        raise RuntimeError("cross-host checks do not match 31 expected true entries")
    if result_raw.get("checksTotal") != 31 or result_raw.get("checksPassed") != 31 or result_raw.get("failedChecks") != []:
        raise RuntimeError("cross-host result counts mismatch")
    if result_raw.get("popup", {}).get("rc") != 0:
        raise RuntimeError("cross-host popup rc not zero")

    results = summary["results"]
    os_a = extract_result_probe(results["directOsProbeAtoB"])
    os_b = extract_result_probe(root_result["directOsProbeBToA"]["parsed"])
    sandbox_a_raw = results["osBoundaryAtoB"]["parsed"]
    sandbox_b_raw = results["osBoundaryBtoA"]["parsed"]
    sandbox_a = extract_result_probe(sandbox_a_raw)
    sandbox_b = extract_result_probe(sandbox_b_raw)

    if results["directOsProbeAtoB"].get("uid") != 501:
        raise RuntimeError("direct OS A uid mismatch")
    if root_result["directOsProbeBToA"]["parsed"].get("euid") != 503:
        raise RuntimeError("direct OS B euid mismatch")
    if sandbox_a_raw.get("euid") != 501 or sandbox_b_raw.get("euid") != 503:
        raise RuntimeError("sandbox euid mismatch")
    if peer_status(os_a) != "DENIED" or peer_status(os_b) != "DENIED":
        raise RuntimeError("direct OS peer filesystem/signal check not all denied")
    if not all_denied(sandbox_a) or not all_denied(sandbox_b):
        raise RuntimeError("sandbox peer/network check not all denied")
    if not sandbox_a_raw.get("own_seed") or not sandbox_b_raw.get("own_seed"):
        raise RuntimeError("sandbox own seed check missing")
    if not (checks["mcp_a_own_seed_ok"] and checks["mcp_b_own_seed_ok"]):
        raise RuntimeError("own seed checks not true")

    product_boundaries = {
        name: {"code": value.get("payload", {}).get("code"), "exit": value.get("exit")}
        for name, value in results["productBoundaries"].items()
    }
    process_raw = results["processHandleBoundaries"]
    process_boundaries = {
        "bKillCrossTarget": {"code": process_raw["bKillCrossTarget"]["payload"].get("code"), "exit": process_raw["bKillCrossTarget"].get("exit")},
        "bReadCrossTarget": {"code": process_raw["bReadCrossTarget"]["payload"].get("code"), "exit": process_raw["bReadCrossTarget"].get("exit")},
        "bReadWrongDevice": {"code": process_raw["bReadWrongDevice"]["payload"].get("code"), "exit": process_raw["bReadWrongDevice"].get("exit")},
        "ownerKill": {
            "code": process_raw["ownerKill"]["payload"].get("code"),
            "callId": process_raw["ownerKill"]["payload"].get("call_id"),
            "state": process_raw["ownerKill"]["payload"].get("state"),
            "processState": process_raw["ownerKill"]["payload"].get("process_state"),
            "groupGone": process_raw["ownerKill"]["payload"].get("group_gone"),
            "signal": process_raw["ownerKill"]["payload"].get("signal"),
        },
        "ownerLongStart": {
            "callId": process_raw["ownerLongStart"].get("call_id"),
            "state": process_raw["ownerLongStart"].get("state"),
            "processState": process_raw["ownerLongStart"].get("process_state"),
            "sessionId": process_raw["ownerLongStart"].get("session_id"),
            "pid": process_raw["ownerLongStart"].get("pid"),
        },
    }

    cleanup_b = results["cleanupB"]
    if cleanup_b.get("baseRemoved") is not True or cleanup_b.get("leftoverProcesses") != []:
        raise RuntimeError("cross-host cleanupB residual mismatch")
    show_after = json.loads(cleanup_b["deviceShowAfterStop"]["stdout"])
    device_status_after = show_after.get("status")
    lease_end_reason = (show_after.get("leases") or [{}])[0].get("endedAt") is not None
    lease_reason = (show_after.get("leases") or [{}])[0].get("reason")
    prod_before = summary.get("production9527Before", "")
    prod_after = summary.get("production9527After", "")
    endpoint_before = parse_lsof_endpoint(prod_before)
    endpoint_after = parse_lsof_endpoint(prod_after)
    if prod_before != prod_after or not endpoint_before or endpoint_before != endpoint_after:
        raise RuntimeError("production 9527 listener changed")
    r20_actual_sha = sha256_file(root / "reports/m16-acceptance-r20.json")
    if result_raw.get("cleanup", {}).get("r20ReportSha256Unchanged") != r20_actual_sha or r20_actual_sha != R20_REPORT_SHA:
        raise RuntimeError("r20 report digest mismatch in cross-host cleanup")

    context_a = summary["contexts"]["a"]
    context_b = summary["contexts"]["b"]
    fixture_a = context_a.get("confirmationFixture")
    fixture_b = context_b.get("confirmationFixture")
    if fixture_a != "software-webauthn-fmt-none-unverified" or fixture_b != fixture_a:
        raise RuntimeError("unexpected confirmation fixture marker")
    target_a = context_a.get("target", {})
    target_b = context_b.get("target", {})
    device_a = target_a.get("deviceId")
    workspace_a = target_a.get("workspaceId")
    device_b = target_b.get("deviceId")
    workspace_b = target_b.get("workspaceId")
    if not all((device_a, workspace_a, device_b, workspace_b)):
        raise RuntimeError("cross-host target device/workspace missing")

    identities = {
        "server": {"origin": result_raw["identities"]["server"]["origin"], "uid": result_raw["identities"]["server"]["uid"]},
        "agentA": {
            "uid": 501,
            "gid": sandbox_a_raw.get("gid"),
            "deviceId": device_a,
            "workspaceId": workspace_a,
            "hostSpace": context_a.get("hostSpace"),
            "permissions": target_a.get("permissions"),
            "sharedPaths": target_a.get("sharedPaths"),
            "contextId": context_a.get("contextId"),
            "confirmationFixture": fixture_a,
        },
        "agentB": {
            "uid": 503,
            "gid": sandbox_b_raw.get("gid"),
            "deviceId": device_b,
            "workspaceId": workspace_b,
            "hostSpace": context_b.get("hostSpace"),
            "permissions": target_b.get("permissions"),
            "sharedPaths": target_b.get("sharedPaths"),
            "contextId": context_b.get("contextId"),
            "confirmationFixture": fixture_b,
        },
        "distinctUids": True,
        "distinctDevices": device_a != device_b,
        "distinctWorkspaces": workspace_a != workspace_b,
    }
    if not (identities["distinctDevices"] and identities["distinctWorkspaces"]):
        raise RuntimeError("agent devices/workspaces not distinct")

    os_boundary = {
        "directOsAtoB": {
            "probeUid": 501,
            "peerFilesystemAndSignals": peer_status(os_a),
            "loopbackNetwork": {k: v["result"] for k, v in os_a.items() if "loopback" in k or "listener" in k},
            "results": os_a,
        },
        "directOsBtoA": {
            "probeUid": 503,
            "peerFilesystemAndSignals": peer_status(os_b),
            "loopbackNetwork": {k: v["result"] for k, v in os_b.items() if "loopback" in k or "listener" in k},
            "results": os_b,
        },
        "agentSandboxAtoB": {
            "euid": sandbox_a_raw.get("euid"),
            "allPeerAndNetworkChecks": "DENIED" if all_denied(sandbox_a) else "MIXED",
            "ownSeedOk": bool(sandbox_a_raw.get("own_seed")) and checks["mcp_a_own_seed_ok"] is True,
            "results": sandbox_a,
        },
        "agentSandboxBtoA": {
            "euid": sandbox_b_raw.get("euid"),
            "allPeerAndNetworkChecks": "DENIED" if all_denied(sandbox_b) else "MIXED",
            "ownSeedOk": bool(sandbox_b_raw.get("own_seed")) and checks["mcp_b_own_seed_ok"] is True,
            "results": sandbox_b,
        },
    }

    cleanup = {
        "cleanupComplete": checks["cleanup_complete"],
        "uid503BaseRemoved": cleanup_b["baseRemoved"],
        "leftoverProcesses": cleanup_b["leftoverProcesses"],
        "leftoverProcessesCount": len(cleanup_b["leftoverProcesses"]),
        "deviceBStatusAfterStop": device_status_after,
        "deviceBLeaseEnded": lease_end_reason,
        "deviceBLeaseEndReason": lease_reason,
        "listenerStopped": results["listenerBStop"].get("status", {}).get("stopping") is True,
        "production9527Unchanged": endpoint_before == endpoint_after and prod_before == prod_after,
        "production9527Endpoint": endpoint_after,
        "r20ReportSha256Unchanged": result_raw["cleanup"]["r20ReportSha256Unchanged"],
    }

    build_provenance = {
        "workspaceBuildShaAtRevision24": build["sha256"],
        "r20SourceBuildSha": load_json(root / "evidence/m16/r20-final/source-snapshot.json")["workingBuildSha"],
        "matches": build["sha256"] == BUILD_SHA,
        "rawSummaryRecordsBuildSha": False,
        "basis": "当前 63 份产品 Python 源码重算摘要与 r20 固定构建一致；跨宿主原始 summary 未记录构建摘要，故不伪称运行时采集到该字段。",
    }

    waiver_text = raw_bytes["operator-waiver"].decode("utf-8")
    if "授权豁免 M16 真实 WebAuthn 认证器要求" not in waiver_text:
        raise RuntimeError("operator waiver authorization statement missing")

    cross_result = {
        "schema": "m16-r24-cross-host-result-projection-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "projectionOf": raw_meta["cross-host-result"],
        "generatedAt": result_raw.get("generatedAt"),
        "probe": result_raw.get("probe"),
        "ok": result_raw.get("ok"),
        "checksTotal": result_raw.get("checksTotal"),
        "checksPassed": result_raw.get("checksPassed"),
        "failedChecks": result_raw.get("failedChecks"),
        "recordedExitCode": 0,
        "exitCodeBasis": "操作者交接记录 exit 0；原始 rootPopup.rc=0 且 result.ok=true、31/31 checks 通过。",
        "summarySha256": result_raw.get("summarySha256"),
        "rootResultSha256": result_raw.get("rootResultSha256"),
        "scripts": {
            "probe": {"name": "cross_host_probe.py", "sha256": result_raw["scripts"]["probe"]["sha256"]},
            "rootPrep": {"name": "root_prepare_uid503.py", "sha256": result_raw["scripts"]["rootPrep"]["sha256"]},
        },
        "identities": identities,
        "popup": {
            "rc": result_raw["popup"]["rc"],
            "durationSeconds": result_raw["popup"]["durationSeconds"],
            "timeoutSeconds": result_raw["popup"]["timeoutSeconds"],
        },
        "attemptHistory": result_raw.get("attemptHistory", []),
        "cleanup": cleanup,
        "historicalRunStatusAtTime": result_raw.get("m16Status"),
        "historicalRemainingManualAtTime": result_raw.get("remainingManual"),
        "r24Disposition": {
            "crossHostOsBoundary": "verified",
            "crossHostWaived": False,
            "realUserConfirmation": "operator_waived",
            "realHardwareWebAuthnVerified": False,
            "waiverPath": f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
        },
        "notes": [
            "被测设备动作经真实隔离 MCP server 到达真实 Mac agent（LiveHarness）；直接 OS 探针作为补充证据单独标识。",
            "Agent A 运行于 UID 501；Agent B 运行于 UID 503，使用隔离代码、site、home 与 workspace 副本。",
            "目标确认使用软件 WebAuthnFixture(fmt=none)，仅用于协议接线/负例，不是真实用户确认，未经真实硬件认证器验证。",
            "原始运行记录中的总体阻塞状态是历史事实；修订24按操作者豁免记录将真实硬件认证器项标为 operator_waived、passed=false，并将 cross-host OS 边界标为 verified（不豁免）。",
        ],
        "redacted": True,
    }

    cross_checks = {
        "schema": "m16-r24-cross-host-checks-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "sourceArtifacts": {
            "result": raw_meta["cross-host-result"],
            "summary": raw_meta["cross-host-summary"],
            "rootResult": raw_meta["cross-host-root-result"],
        },
        "ok": True,
        "recordedExitCode": 0,
        "exitCodeBasis": "操作者交接记录 exit 0；原始 rootPopup.rc=0 且 result.ok=true、31/31 checks 通过。",
        "checksTotal": 31,
        "checksPassed": 31,
        "failedChecks": [],
        "checks": {name: checks[name] for name in sorted(checks)},
        "identities": identities,
        "osBoundary": os_boundary,
        "mcpBoundaries": {
            "productBoundaries": product_boundaries,
            "processHandleBoundaries": process_boundaries,
        },
        "cleanup": cleanup,
        "targetConfirmationFixture": fixture_a,
        "fixtureScopeNote": "软件 WebAuthnFixture(fmt=none)，仅协议接线与负例证据；不是真实用户确认，未经真实硬件认证器验证。",
        "sourceBuildProvenance": build_provenance,
        "redaction": {
            "containsTokensOrCredentials": False,
            "containsLiveDatabase": False,
            "containsAbsoluteUserPaths": False,
            "containsOsUsernames": False,
            "containsRawStdoutStderr": False,
            "onlyWhitelistedFields": True,
        },
    }

    def scan_projection(obj: Any) -> None:
        text = json.dumps(obj, ensure_ascii=False)
        for banned in ("/" + "Users" + "/", "/" + "private" + "/var/folders", "hostUser"):
            if banned in text:
                raise RuntimeError(f"projection leaked forbidden marker: {banned}")
        for key in FORBIDDEN_RAW_KEYS:
            if f'"{key}"' in text:
                raise RuntimeError(f"projection leaked forbidden key: {key}")

    scan_projection(cross_result)
    scan_projection(cross_checks)

    write_bytes_atomic(root / f"{R24_DIR}/operator-waiver-real-webauthn.md.txt", raw_bytes["operator-waiver"], 0o600)
    write_json(root, f"{R24_DIR}/cross-host-result.json", cross_result)
    write_json(root, f"{R24_DIR}/cross-host-checks.json", cross_checks)
    result_dst = file_meta(root, f"{R24_DIR}/cross-host-result.json")
    checks_dst = file_meta(root, f"{R24_DIR}/cross-host-checks.json")

    provenance = {
        "schema": "m16-r24-cross-host-provenance-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "sourceRootLabel": "closure-1220/os-boundary-attempt",
        "waiverOriginLabel": "closure-1220/m16-operator-waiver-real-webauthn.md",
        "generatedAt": generated_at,
        "verificationMethod": "原件路径与用户名不写入候选；build_r24_evidence.py 按白名单字段派生投影，verify_r24_evidence.py 独立核对原件/投影/索引摘要与隐私边界。",
        "items": [
            {
                "id": "operator-waiver",
                "sourceArtifacts": [raw_meta["operator-waiver"]],
                "copyMode": "verbatim",
                "redacted": False,
                "destinationPath": f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
                "destinationBytes": WAIVER_BYTES,
                "destinationSha256": WAIVER_SHA,
                "transformations": ["原样字节复制；未改动文本。"],
            },
            {
                "id": "cross-host-result",
                "sourceArtifacts": [raw_meta["cross-host-result"]],
                "copyMode": "sanitized_projection",
                "redacted": True,
                "destinationPath": f"{R24_DIR}/cross-host-result.json",
                "destinationBytes": result_dst[0],
                "destinationSha256": result_dst[1],
                "transformations": [
                    "删除 evidenceDir、脚本绝对路径、home/workspace/sentinel 绝对路径与 isolatedLive。",
                    "删除用户名与主机私有路径，只保留 UID/GID、设备/工作区/上下文 ID 与端口。",
                    "保留 31/31 项检查、popup rc、清理事实、摘要哈希及 attempt 历史；追加 r24 豁免处置且不改变历史运行事实。",
                ],
            },
            {
                "id": "cross-host-checks",
                "sourceArtifacts": [raw_meta["cross-host-summary"], raw_meta["cross-host-root-result"]],
                "copyMode": "sanitized_field_projection",
                "redacted": True,
                "destinationPath": f"{R24_DIR}/cross-host-checks.json",
                "destinationBytes": checks_dst[0],
                "destinationSha256": checks_dst[1],
                "transformations": [
                    "从 summary 提取 31 项布尔检查、UID/设备/工作区身份、OS 探针结果码、MCP/进程句柄拒绝码、清理与生产 9527 未变更事实。",
                    "从 root-result 提取 UID503 直接 OS 探针结论与自身 sentinel 可控结论；不复制原始 stdout/stderr、绝对路径或凭据。",
                    "对探针结果仅保留 ALLOWED/DENIED 与 errno/异常类型；不写入路径、seed 原值或 sentinel/token 摘要。",
                ],
            },
            {
                "id": "cross-host-root-result",
                "sourceArtifacts": [raw_meta["cross-host-root-result"]],
                "copyMode": "not_copied_derived_facts_only",
                "redacted": True,
                "destinationPath": None,
                "exclusionReason": "原件包含绝对私有路径、原始 stdout/stderr 与进程命令行；仅派生必要布尔/结果码进入 cross-host-checks.json，原件不进入候选。",
            },
            {
                "id": "cross-host-request",
                "sourceArtifacts": [raw_meta["cross-host-request"]],
                "copyMode": "not_copied",
                "redacted": True,
                "destinationPath": None,
                "exclusionReason": "包含授权/配对材料与绝对路径；不进入候选。",
            },
            {
                "id": "cross-host-scripts",
                "sourceArtifacts": [raw_meta["cross-host-probe-script"], raw_meta["cross-host-root-script"]],
                "copyMode": "not_copied_hashes_only",
                "redacted": True,
                "destinationPath": None,
                "exclusionReason": "原始探针与 root 准备脚本不复制；仅在原件清单记录文件名、字节数与 SHA-256，执行边界由结果摘要承载。",
            },
            {
                "id": "cross-host-raw-script-output",
                "sourceArtifacts": [raw_meta["osascript-stdout"], raw_meta["osascript-stderr"]],
                "copyMode": "not_copied_raw_stdout_stderr",
                "redacted": True,
                "destinationPath": None,
                "exclusionReason": "原始 stdout/stderr 与内嵌命令输出不复制；仅保留执行状态、结果码与摘要。",
            },
        ],
        "projectionPrivacy": {
            "sourceFilesReadOnly": True,
            "rawCredentialsCopied": False,
            "rawRootResultCopied": False,
            "rawProcessOutputCopied": False,
            "liveDatabaseCopied": False,
            "absolutePrivatePathsInProjections": False,
            "osUsernamesInProjections": False,
        },
    }
    scan_projection(provenance)
    write_json(root, f"{R24_DIR}/cross-host-provenance.json", provenance)

    return {
        "identities": identities,
        "cleanup": cleanup,
        "osBoundary": os_boundary,
        "mcpBoundaries": {"productBoundaries": product_boundaries, "processHandleBoundaries": process_boundaries},
        "checks": checks,
        "fixture": fixture_a,
    }


def build_r20_mapping(root: Path) -> dict[str, Any]:
    base = "evidence/m16/r20-final"
    r20_index = load_json(root / R20_INDEX_PATH)
    for group in ("artifacts", "tools"):
        for item in r20_index.get(group, []):
            if file_meta(root, item["path"]) != (item["bytes"], item["sha256"]):
                raise RuntimeError(f"r20 index entry mismatch: {item['path']}")
    files = [
        "00-command.json",
        "01-run-summary.json",
        "02-lease-fenced-timeline.json",
        "03-target-write-and-idempotency.json",
        "04-lanes-overlap.json",
        "05-db-readonly.json",
        "06-cleanup-and-scope.json",
    ]
    meta: list[dict[str, Any]] = []
    loaded: dict[str, Any] = {}
    for name in files:
        rel = f"{base}/{name}"
        size, digest = file_meta(root, rel)
        meta.append({"path": rel, "bytes": size, "sha256": digest})
        loaded[name] = load_json(root / rel)

    d00 = loaded["00-command.json"]
    d01 = loaded["01-run-summary.json"]
    d02 = loaded["02-lease-fenced-timeline.json"]
    d03 = loaded["03-target-write-and-idempotency.json"]
    d04 = loaded["04-lanes-overlap.json"]
    d05 = loaded["05-db-readonly.json"]
    d06 = loaded["06-cleanup-and-scope.json"]
    attempt = d01["attempts"][0]
    lf = d02["leaseFenced"]
    target = d03["target"]
    candidate = d03["candidate"]
    target_call = target["call"]
    target_final = target["final"]["payload"]
    lease = target["lease"]
    derived = d05["derived"]
    idem = d03["idempotency"]
    cross = d03["crossConversationLookup"]

    server_events = []
    for entry in d02.get("serverTimeline", []):
        ev = entry.get("event", {})
        server_events.append(
            {
                "name": entry.get("name"),
                "sourceFile": entry.get("sourceFile"),
                "sourceLine": entry.get("sourceLine"),
                "event": ev.get("event"),
                "at": ev.get("at"),
                "epoch": ev.get("epoch"),
                "callId": ev.get("call_id"),
                "messageId": ev.get("messageId"),
                "requestId": ev.get("requestId"),
                "reason": ev.get("reason"),
                "detail": ev.get("detail"),
            }
        )

    agent_a = d02["agentExecution"]["agentA"]
    agent_b = d02["agentExecution"]["agentB"]
    agent_a_events = [
        {
            "sourceFile": ev.get("sourceFile"),
            "sourceLine": ev.get("sourceLine"),
            "event": ev.get("event"),
            "at": ev.get("at"),
            "epoch": ev.get("epoch"),
            "callId": ev.get("call_id"),
            "messageId": ev.get("messageId"),
            "requestId": ev.get("requestId"),
            "tool": ev.get("tool"),
            "operation": ev.get("operation"),
        }
        for ev in agent_a.get("candidateEvents", [])
    ]
    mapping = {
        "schema": "m16-r24-r20-lease-fenced-mapping-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "sourceRun": {
            "revision": 20,
            "label": d01.get("label"),
            "mode": d01.get("mode"),
            "attempt": d01.get("acceptedHitAttempt"),
            "delayMs": attempt.get("delayMs"),
            "naturalLeaseFencedHit": d01.get("naturalLeaseFencedHit"),
            "acceptedHit": d01.get("acceptedHit"),
            "exitCode": d00.get("exitCode"),
            "sourceBuildSha": d00.get("sourceBuildSha"),
            "checksPassed": d00.get("formalRunOutcome", {}).get("checksPassed"),
            "checksTotal": d00.get("formalRunOutcome", {}).get("checksTotal"),
        },
        "inheritedFiles": meta,
        "epochOrder": {
            "validationEpoch": lf.get("validationEpoch"),
            "validationAt": lf.get("validationAt"),
            "epoch2CommitWall": d02["order"].get("epoch2CommitWall"),
            "epoch2ConnectedAt": lf.get("epoch2ConnectedAt"),
            "discardedAt": lf.get("discardedAt"),
            "validationBeforeCommit": d02["order"].get("validationBeforeCommit"),
            "commitBeforeDiscard": d02["order"].get("commitBeforeDiscard"),
            "validationToCommitMs": d02["order"].get("validationToCommitMs"),
            "commitToDiscardMs": d02["order"].get("commitToDiscardMs"),
            "validationToDiscardMs": d02["order"].get("validationToDiscardMs"),
            "dbEpoch1EndedAt": d02["dbEpochOrder"]["epoch1"].get("ended_at"),
            "dbEpoch2ConnectedAt": d02["dbEpochOrder"]["epoch2"].get("connected_at"),
        },
        "targetWrite": {
            "callId": target_call.get("call_id"),
            "messageId": target_call.get("message_id"),
            "requestId": target_call.get("request_id"),
            "deviceId": target_final.get("deviceId"),
            "workspaceId": target_call.get("workspace_id"),
            "relativePath": target_final.get("path"),
            "state": target_final.get("state"),
            "epoch": target_final.get("epoch"),
            "dispatchCount": target["dispatch"].get("dispatchCount"),
            "agentAReceiveCount": target["dispatch"].get("agentAReceiveCount"),
            "agentBReceiveCount": target["dispatch"].get("agentBReceiveCount"),
            "sideEffectCount": derived.get("targetSideEffectCount"),
            "beforeSha256": target_final.get("beforeSha256"),
            "afterSha256": target_final.get("afterSha256"),
            "requestDigest": target_call.get("request_digest"),
            "idempotencyKeySha256": sha256_bytes(str(target_call.get("idempotency_key")).encode()),
            "lease": {
                "heldAtPublish": lease.get("heldAtPublish"),
                "releasedOnEpoch1": lease.get("releasedOnEpoch1"),
                "releasedAtIso": lease.get("releasedAtIso"),
                "releasedBeforeEpoch2Commit": lease.get("releasedBeforeEpoch2Commit"),
                "releaseReason": lease.get("releaseReason"),
            },
        },
        "fencedCandidate": {
            "callId": d02.get("sameCall", {}).get("callId") or candidate.get("call", {}).get("call_id"),
            "messageId": d02.get("sameCall", {}).get("messageId") or candidate.get("call", {}).get("message_id"),
            "requestId": d02.get("sameCall", {}).get("requestId") or candidate.get("call", {}).get("request_id"),
            "deviceId": target_final.get("deviceId"),
            "workspaceId": target_call.get("workspace_id"),
            "validationEpoch": lf.get("validationEpoch"),
            "validationAt": lf.get("validationAt"),
            "epoch2CommitWall": lf.get("epoch2CommitWall"),
            "discardedAt": lf.get("discardedAt"),
            "discardedReason": lf.get("discardedDetail"),
            "discardedDetail": lf.get("discardedDetail"),
            "validationBeforeCommit": lf.get("validationBeforeCommit"),
            "commitBeforeDiscard": lf.get("commitBeforeDiscard"),
            "candidateState": lf.get("candidateState"),
            "candidateError": lf.get("candidateError"),
            "candidateResultPresent": lf.get("candidateResultPresent"),
            "successfulResultEvents": lf.get("successfulResultEvents"),
            "candidateDispatchAttemptCount": derived.get("candidateDispatchAttemptCount"),
            "candidateSideEffectCount": derived.get("candidateSideEffectCount"),
            "candidateAgentAReceiveCount": agent_a.get("candidateReceiveCount"),
            "candidateAgentAckCount": agent_a.get("candidateAckCount"),
            "candidateAgentAResultCount": agent_a.get("candidateResultCount"),
            "candidateAgentBReceiveCount": agent_b.get("candidateReceiveCount"),
            "serverTimeline": server_events,
            "agentAEvents": agent_a_events,
            "agentBConnectedEvent": {
                "sourceFile": agent_b.get("connectedEvent", {}).get("sourceFile"),
                "sourceLine": agent_b.get("connectedEvent", {}).get("sourceLine"),
                "event": agent_b.get("connectedEvent", {}).get("event"),
                "at": agent_b.get("connectedEvent", {}).get("at"),
                "epoch": agent_b.get("connectedEvent", {}).get("epoch"),
            },
        },
        "dbReadOnlyObservation": {
            "readOnly": d05.get("readOnly"),
            "databaseFileCopied": d05.get("databaseFileCopied"),
            "userVersion": d05.get("userVersion"),
            "targetPermitCount": derived.get("targetPermitCount"),
            "candidatePermitCount": derived.get("candidatePermitCount"),
            "targetDispatchAttemptCount": derived.get("targetDispatchAttemptCount"),
            "candidateDispatchAttemptCount": derived.get("candidateDispatchAttemptCount"),
            "targetSideEffectCount": derived.get("targetSideEffectCount"),
            "candidateSideEffectCount": derived.get("candidateSideEffectCount"),
            "epoch1EndedBeforeEpoch2Commit": derived.get("epoch1EndedBeforeEpoch2Commit"),
            "targetLeaseReleasedBeforeEpoch2Commit": derived.get("targetLeaseReleasedBeforeEpoch2Commit"),
            "nonTerminalLeases": derived.get("nonTerminalLeases"),
            "nonTerminalQueue": derived.get("nonTerminalQueue"),
        },
        "idempotency": {
            "sameKeyCallId": idem.get("sameKeyReplay", {}).get("final", {}).get("payload", {}).get("call_id"),
            "sameKeyReusedSameCall": idem.get("sameKeyReplay", {}).get("sameCall"),
            "differentContentSameKeyCode": idem.get("differentContentSameKey", {}).get("payload", {}).get("code"),
            "crossConversationDenied": cross.get("crossConversationDenied"),
            "crossConversationCodes": {
                "target": cross.get("target", {}).get("code"),
                "candidate": cross.get("candidate", {}).get("code"),
            },
            "countsBefore": idem.get("countsBefore"),
            "countsAfter": idem.get("countsAfter"),
        },
        "lanes": {
            "laneCount": d04.get("laneCount"),
            "lanePeakInFlight": d04.get("overlap", {}).get("lanePeakInFlight"),
            "atEpochCommitCount": d04.get("overlap", {}).get("atEpochCommitCount"),
            "peakInFlight": d04.get("overlap", {}).get("peakInFlight"),
            "recoveryCount": d04.get("recovery", {}).get("count"),
            "recoveryAllSucceeded": d04.get("recovery", {}).get("allSucceeded"),
            "unknownWrites": d04.get("recovery", {}).get("unknownWrites"),
            "unknownWritesNotReplayed": d04.get("recovery", {}).get("unknownWritesNotReplayed"),
            "writeReplay": d04.get("recovery", {}).get("writeReplay"),
            "initialFailuresCount": len(d04.get("initialFailures", [])),
            "checks": d04.get("checks"),
        },
        "cleanup": {
            "processExits": d06.get("processExits"),
            "postRunVerifiedEmpty": d06.get("postRunChecks", {}).get("verifiedEmpty"),
            "residual": d06.get("residual"),
            "scopeBoundary": d06.get("scopeBoundary"),
        },
        "limits": [
            "一次受控时序下的自然命中不等同于任意网络/负载下必然复现的统计保证。",
            "不承诺任意外部进程副作用 exactly-once；无法确认时保留 unknown，未知写不自动重放。",
            "本映射只转引 r20 已发生的真实证据；r24 未重跑、未覆盖、未改写 r20 原始工件。",
        ],
    }
    return mapping


def write_contract_delta(root: Path, build_info: dict[str, Any]) -> dict[str, Any]:
    waiver_path = f"{R24_DIR}/operator-waiver-real-webauthn.md.txt"
    waiver_text = (root / waiver_path).read_text(encoding="utf-8")
    doc = {
        "schema": "m16-r24-contract-delta-v1",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "preservedOriginalContract": ORIGINAL_CONTRACT,
        "contractDelta": {
            "real_user_confirmation": {
                "status": "operator_waived",
                "passed": False,
                "realHardwareWebAuthnVerified": False,
                "realUserConfirmationPassed": False,
                "waivedByOperator": True,
                "waivedAt": "2026-12-22",
                "waivedBy": "需求所有者/操作者（本机控制台用户）",
                "reason": "本机为 Mac mini，无内置 Touch ID 硬件；操作者不准备使用外部 FIDO2 安全密钥或移动设备 hybrid 认证器。",
                "authorizationStatement": "授权豁免 M16 真实 WebAuthn 认证器要求",
                "waiverRecordPath": waiver_path,
                "waiverBytes": WAIVER_BYTES,
                "waiverSha256": WAIVER_SHA,
                "waiverOriginalText": waiver_text,
                "softwareFixture": {
                    "value": "WebAuthnFixture(fmt=none)",
                    "role": "protocol-wiring-and-negative-evidence-only",
                    "notRealUserConfirmation": True,
                    "realHardwareWebAuthnVerified": False,
                    "scopeNote": "软件 fixture / 未经真实硬件认证器验证；仅用于协议接线、CAS、重放与拒绝负例，不得写成真实用户确认通过。",
                    "evidencePaths": [
                        "evidence/m16/r19-final/01-security.json",
                        "evidence/m16/r19-final/02-target-switch.json",
                        "evidence/m16/r19-final/13-smoke.json",
                        f"{R24_DIR}/cross-host-checks.json",
                    ],
                },
                "effectOnAcceptance": "不再要求真实硬件/平台认证器；报告中始终记录操作者豁免与授权原文，且不把软件 fixture 写成真实用户确认。",
            },
            "cross_host_os_boundary": {
                "status": "verified",
                "waived": False,
                "checksTotal": 31,
                "checksPassed": 31,
                "failedChecks": [],
                "exitCode": 0,
                "uids": [501, 503],
                "evidencePaths": [
                    f"{R24_DIR}/cross-host-result.json",
                    f"{R24_DIR}/cross-host-checks.json",
                    f"{R24_DIR}/cross-host-provenance.json",
                ],
                "scopeNote": "真实 Mac 本地 UID 501/UID 503 agent 与直接 OS 探针隔离 31/31；不在豁免范围。",
            },
        },
        "executionNote": "原验收契约四项命令保持 availability=planned、executed=false；真实 CLI/MCP 业务证据由 r19/r20 工件承载并在 r24 索引继承，不改写原占位状态。",
        "sourceBuildSha": build_info["sha256"],
    }
    return doc


def build_index(root: Path, generated_at: str) -> dict[str, Any]:
    r19 = load_json(root / R19_INDEX_PATH)
    r20 = load_json(root / R20_INDEX_PATH)
    artifacts: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}

    def add_item(item: dict[str, Any], origin: str, kind: str) -> None:
        path = item["path"]
        actual = file_meta(root, path)
        if actual != (item["bytes"], item["sha256"]):
            raise RuntimeError(f"index build source mismatch: {path}")
        if path in seen:
            existing = seen[path]
            if (existing["bytes"], existing["sha256"]) != (item["bytes"], item["sha256"]):
                raise RuntimeError(f"duplicate path with different digest: {path}")
            existing.setdefault("origins", [origin])
            if origin not in existing["origins"]:
                existing["origins"].append(origin)
            return
        entry = dict(item)
        entry["origin"] = origin
        entry["origins"] = [origin]
        entry["kind"] = kind
        seen[path] = entry
        artifacts.append(entry)

    for item in r19.get("artifacts", []):
        add_item(item, "r19-final", "inherited_evidence")
    for item in r19.get("tools", []):
        add_item(item, "r19-final", "inherited_tool")
    for item in r20.get("artifacts", []):
        add_item(item, "r20-final", "inherited_evidence")
    for item in r20.get("tools", []):
        add_item(item, "r20-final", "inherited_tool")

    r24_roles = {
        f"{R24_DIR}/operator-waiver-real-webauthn.md.txt": ("operator-waiver", "操作者正式豁免原文（原样收录；原文为 .md，因全局 *.md 忽略规则以 .md.txt 原字节保存）"),
        f"{R24_DIR}/contract-delta.json": ("contract-delta", "原验收契约保留与豁免/跨宿主附加 delta"),
        f"{R24_DIR}/checkpoint-verification.json": ("checkpoint-verification", "输入检查点 345 路径、源码构建与五项前置回执只读核对"),
        f"{R24_DIR}/source-snapshot.json": ("source-snapshot", "63 份产品 Python 源码快照与构建摘要"),
        f"{R24_DIR}/cross-host-result.json": ("cross-host-result", "跨 UID501/503 运行结果脱敏投影"),
        f"{R24_DIR}/cross-host-checks.json": ("cross-host-checks", "31/31 检查、OS 边界、MCP 句柄拒绝与清理事实脱敏投影"),
        f"{R24_DIR}/cross-host-provenance.json": ("cross-host-provenance", "原件与投影字节/SHA-256、转换关系及排除项"),
        f"{R24_DIR}/r20-lease-fenced-mapping.json": ("r20-lease-fenced-mapping", "r20 自然命中 lease_fenced 时序/单次副作用/清理逐项映射"),
    }
    for rel, (item_id, role) in r24_roles.items():
        size, digest = file_meta(root, rel)
        if is_ignored(root, rel):
            raise RuntimeError(f"r24 artifact is git-ignored: {rel}")
        entry = {
            "id": item_id,
            "path": rel,
            "bytes": size,
            "sha256": digest,
            "origin": "r24",
            "origins": ["r24"],
            "kind": "r24_evidence",
            "role": role,
        }
        if rel in seen:
            raise RuntimeError(f"unexpected duplicate r24 path: {rel}")
        seen[rel] = entry
        artifacts.append(entry)

    for rel, role in (
        (BUILD_TOOL_PATH, "r24 证据白名单归档构建器（非产品源码、非单元测试）"),
        (VERIFY_TOOL_PATH, "r24 只读归档一致性校验器（非产品源码、非单元测试）"),
    ):
        size, digest = file_meta(root, rel)
        if is_ignored(root, rel):
            raise RuntimeError(f"r24 tool is git-ignored: {rel}")
        entry = {
            "id": Path(rel).stem,
            "path": rel,
            "bytes": size,
            "sha256": digest,
            "origin": "r24",
            "origins": ["r24"],
            "kind": "r24_evidence_tool",
            "role": role,
        }
        seen[rel] = entry
        artifacts.append(entry)

    r24_files = {
        p.relative_to(root).as_posix()
        for p in (root / R24_DIR).rglob("*")
        if p.is_file() and p.name != "index.json"
    }
    missing_from_index = sorted(r24_files - set(seen))
    if missing_from_index:
        raise RuntimeError(f"unindexed r24 evidence files: {missing_from_index}")

    inherited_paths = set()
    for src in (r19, r20):
        inherited_paths |= {i["path"] for i in src.get("artifacts", [])}
        inherited_paths |= {i["path"] for i in src.get("tools", [])}
    if not inherited_paths.issubset(set(seen)):
        raise RuntimeError("r19/r20 artifacts missing from r24 index")

    index = {
        "schema": "m16-evidence-index-v4",
        "requirementId": REQ_ID,
        "revision": REVISION,
        "stage": "do",
        "inputCheckpoint": CHECKPOINT,
        "inputCheckpointTree": CHECKPOINT_TREE,
        "generatedAt": generated_at,
        "sourceSnapshot": f"{R24_DIR}/source-snapshot.json",
        "checkpointVerification": f"{R24_DIR}/checkpoint-verification.json",
        "inheritedIndexes": [R19_INDEX_PATH, R20_INDEX_PATH],
        "preservedR19R20Files": [{"path": rel, "bytes": size, "sha256": digest} for rel, (size, digest) in PRESERVED_EXPECTED.items()],
        "summary": {
            "artifactCount": len(artifacts),
            "inheritedR19Artifacts": len(r19.get("artifacts", [])),
            "inheritedR19Tools": len(r19.get("tools", [])),
            "inheritedR20Artifacts": len(r20.get("artifacts", [])),
            "inheritedR20Tools": len(r20.get("tools", [])),
            "r24EvidenceFiles": len(r24_files),
            "r24Tools": 2,
            "r19R20AllEntriesIncluded": True,
            "allReferencedPathsUnignored": True,
        },
        "sanitization": {
            "rawCredentialsCopied": False,
            "liveDatabaseCopied": False,
            "rawProcessOutputCopied": False,
            "absolutePrivatePathsInCrossHostProjections": False,
            "osUsernamesInCrossHostProjections": False,
            "note": "r24 新工件为脱敏投影；r19/r20 既有工件按原字节保留并单独校验哈希；索引不包含自身与报告摘要。",
        },
        "historicalIterationsNotIndexedAsPass": "r19/r20 之前历史运行与跨宿主前两次尝试仅作诊断，不作为 r24 验收通过计数。",
        "tools": [
            {"path": rel, "bytes": file_meta(root, rel)[0], "sha256": file_meta(root, rel)[1], "role": role}
            for rel, role in (
                (BUILD_TOOL_PATH, "r24 evidence archive builder"),
                (VERIFY_TOOL_PATH, "r24 read-only evidence verifier"),
            )
        ],
        "artifacts": artifacts,
        "relatedReports": [
            {
                "path": REPORT_PATH,
                "revision": REVISION,
                "role": "acceptance-report",
                "digest": None,
                "digestOmittedReason": "报告引用本索引的字节数与 SHA-256；为避免循环引用，索引不记录报告摘要，报告摘要由独立 Review/交接清单计算。",
            }
        ],
    }
    return index


def build_report(
    root: Path,
    generated_at: str,
    check_info: dict[str, Any],
    build: dict[str, Any],
    cross: dict[str, Any],
    r20_map: dict[str, Any],
    index_meta: tuple[int, str],
    index_artifact_count: int,
) -> dict[str, Any]:
    r19_report = load_json(root / "reports/m16-acceptance-r19.json")
    r20_report = load_json(root / "reports/m16-acceptance-r20.json")
    waiver_text = (root / f"{R24_DIR}/operator-waiver-real-webauthn.md.txt").read_text(encoding="utf-8")
    r20_required = r20_report["requiredEvidence"]

    required_evidence = [dict(item) for item in r20_required]
    for index, requirement in enumerate(ORIGINAL_CONTRACT["requiredEvidence"]):
        required_evidence[index]["requirement"] = requirement
    required_evidence[1]["evidencePaths"] = list(required_evidence[1]["evidencePaths"]) + [
        f"{R24_DIR}/cross-host-checks.json",
        f"{R24_DIR}/r20-lease-fenced-mapping.json",
    ]
    required_evidence[1]["actualResults"]["crossHostOsBoundary"] = {
        "status": "verified",
        "checksTotal": 31,
        "checksPassed": 31,
        "uids": [501, 503],
        "distinctUids": True,
        "distinctDevices": True,
        "distinctWorkspaces": True,
        "notWaived": True,
    }
    required_evidence[2]["evidencePaths"] = list(required_evidence[2]["evidencePaths"]) + [
        f"{R24_DIR}/r20-lease-fenced-mapping.json",
    ]
    required_evidence[2]["actualResults"]["r20Mapping"] = {
        "path": f"{R24_DIR}/r20-lease-fenced-mapping.json",
        "preservedFromRevision": 20,
        "rerunInRevision24": False,
        "targetWriteCallId": r20_map["targetWrite"]["callId"],
        "fencedCandidateCallId": r20_map["fencedCandidate"]["callId"],
    }

    five_steps = [
        {
            "stepIndex": 0,
            "status": "done",
            "title": "可信对话/OAuth/配额与有界队列",
            "verified": "服务端绑定已验证 OAuth 主体/租户、可信宿主/空间/连接/对话与目标版本；无适配器/缺失/伪造/重放/跨连接/跨账号拒绝；有界队列/配额满载返回可重试 capacity_exhausted；同幂等请求不被满载拒绝；目标首绑 CAS 与切换隔离已实测。",
            "operatorWaiver": "真实硬件/平台认证器 WebAuthn 按 2026-12-22 操作者豁免记录为 operator_waived、passed=false、realHardwareWebAuthnVerified=false；WebAuthnFixture(fmt=none) 仅作协议接线与负例证据。",
            "evidence": [
                "evidence/m16/r19-final/01-security.json",
                "evidence/m16/r19-final/02-target-switch.json",
                "evidence/m16/r19-final/03-capacity.json",
                "evidence/m16/r19-final/06-idempotency.json",
                f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
                f"{R24_DIR}/contract-delta.json",
            ],
        },
        {
            "stepIndex": 1,
            "status": "done",
            "title": "写租约、心跳/epoch、私有副本与 OS 边界",
            "verified": "写租约包含 owner/epoch/绝对期限；断线不续租，重启对账后释放；撤销后停续租/停派发；私有副本隔离、共享目标互斥、exec-only 只读执行与可写进程占锁均已实测。真实 Mac UID501/UID503 跨宿主实验 31/31 通过：直接 OS 探针与 agent 沙箱双向拒绝对方文件系统/信号/网络，MCP 文件/进程/句柄越界拒绝，清理无残留且生产 9527 未变更。修订20 同构建补充：epoch 1 写租约发布时持有、成功前释放且早于 epoch 2 提交。",
            "evidence": [
                "evidence/m16/r19-final/04-access.json",
                "evidence/m16/r19-final/09-oauth-revoke.json",
                "evidence/m16/r19-final/11-restart.json",
                "evidence/m16/r20-final/03-target-write-and-idempotency.json",
                "evidence/m16/r20-final/05-db-readonly.json",
                f"{R24_DIR}/cross-host-result.json",
                f"{R24_DIR}/cross-host-checks.json",
                f"{R24_DIR}/cross-host-provenance.json",
            ],
        },
        {
            "stepIndex": 2,
            "status": "done",
            "title": "幂等键、请求摘要与唯一约束",
            "verified": "同 key 同内容并发复用同 call/单 permit/单 attempt/单副作用；同 key 异内容 409/idempotency_conflict；DB 唯一约束阻断重复插入；不同对话/租户不复用。",
            "evidence": [
                "evidence/m16/r19-final/06-idempotency.json",
                "evidence/m16/r19-final/05-cli-iso.json",
                "evidence/m16/r19-final/03-capacity.json",
                "evidence/m16/r20-final/03-target-write-and-idempotency.json",
                f"{R24_DIR}/r20-lease-fenced-mapping.json",
            ],
        },
        {
            "stepIndex": 3,
            "status": "done",
            "title": "文件/进程/搜索/结果/事件/取消隔离",
            "verified": "列表、文件、进程组、stdin/stdout、搜索游标、结果、事件与取消按主体/对话/目标隔离；已知句柄跨会话拒绝且无副作用；同域取消一路不影响其余 19 路；管理审计收紧且最小披露；跨 UID 句柄/目标越界拒绝已实测。",
            "scopeNote": "M9 才提供的暂停/恢复/纠偏接口不在 M16 现有能力中，未把缺少接口记作隔离通过。",
            "evidence": [
                "evidence/m16/r19-final/01-security.json",
                "evidence/m16/r19-final/04-access.json",
                "evidence/m16/r19-final/05-cli-iso.json",
                "evidence/m16/r19-final/07-search.json",
                "evidence/m16/r19-final/10-conc20.json",
                f"{R24_DIR}/cross-host-checks.json",
            ],
        },
        {
            "stepIndex": 4,
            "status": "done",
            "title": "两组 20 路真实重叠、重启/撤权与候选证据",
            "verified": "同授权 20 对话 + 两业务账号各 10 路合计 40 路真实重叠完成（客户端峰值在途 40、活跃 10、排队 38）；同名私有写、共享竞争、进程、搜索分页、续查、断连重连、跨句柄与取消一路均实测；排队撤权 fixture 与重启终态、迁移、候选内脱敏证据和索引已生成。跨 UID501/503 31/31 检查通过且不在豁免范围。修订20 在同一固定构建自然命中旧代结果 validation → epoch 2 提交 → 显式 lease_fenced 拒收：目标写单次副作用、后继 0 执行、8 路峰值并发、幂等复用/冲突、跨对话拒绝、无残留锁/队列与完整清理；r24 逐项映射且未重跑/覆盖。",
            "limits": "受控时序下 1 次自然命中不等同任意负载统计保证；不承诺任意外部进程 exactly-once，未知副作用保留 unknown 且不自动重放。",
            "evidence": [
                "evidence/m16/r19-final/10-conc20.json",
                "evidence/m16/r19-final/11-restart.json",
                "evidence/m16/r19-final/08-queue-revoke.json",
                "evidence/m16/r19-final/12-migration.json",
                "evidence/m16/r19-final/index.json",
                "evidence/m16/r20-final/02-lease-fenced-timeline.json",
                "evidence/m16/r20-final/03-target-write-and-idempotency.json",
                "evidence/m16/r20-final/04-lanes-overlap.json",
                "evidence/m16/r20-final/05-db-readonly.json",
                "evidence/m16/r20-final/06-cleanup-and-scope.json",
                "evidence/m16/r20-final/index.json",
                f"{R24_DIR}/cross-host-result.json",
                f"{R24_DIR}/cross-host-checks.json",
                f"{R24_DIR}/r20-lease-fenced-mapping.json",
                INDEX_PATH,
            ],
        },
    ]

    contract_exec = []
    for entry in r20_report["acceptanceContractExecution"]:
        update = dict(entry)
        update["availability"] = "executed_in_r19_not_rerun_in_r24"
        update["executedInRevision24"] = False
        update["originalContractCommandUnchanged"] = True
        update["contractDeltaPath"] = f"{R24_DIR}/contract-delta.json"
        contract_exec.append(update)

    review_closure = [
        {
            "item": 1,
            "name": "fail-closed（含 host_adapters 为空）",
            "status": "verified",
            "detail": "私有工具无适配器/缺失/伪造/过期/重放/错误连接/撤销适配器均拒绝，公开 server_info 保留。",
            "evidence": "evidence/m16/r19-final/01-security.json",
        },
        {
            "item": 2,
            "name": "不可移用宿主/空间/对话绑定与 tenant ACL",
            "status": "verified",
            "detail": "自有服务协议/适配器实测自报标签拒绝、连接/上下文绑定、跨账号与不同租户隔离；跨宿主 UID501/503 隔离 31/31 通过；原生 ChatGPT 证明属 M12，不在本卡范围。",
            "evidence": [
                "evidence/m16/r19-final/01-security.json",
                "evidence/m16/r19-final/02-target-switch.json",
                "evidence/m16/r19-final/06-idempotency.json",
                f"{R24_DIR}/cross-host-checks.json",
            ],
        },
        {
            "item": 3,
            "name": "独立真实用户确认",
            "status": "operator_waived_not_verified",
            "detail": "挑战一次性/短期限/CAS/陈旧与重用冲突/跨账号不能代办已用软件 WebAuthnFixture(fmt=none) 验证；真实硬件/平台认证器要求按 2026-12-22 操作者豁免记录处理，passed=false、realHardwareWebAuthnVerified=false，禁止写成真实用户确认通过。",
            "evidence": [
                "evidence/m16/r19-final/02-target-switch.json",
                f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
                f"{R24_DIR}/contract-delta.json",
            ],
        },
        {
            "item": 4,
            "name": "read/write/exec 权限解析",
            "status": "verified",
            "detail": "exec-only 可确认目标并真实运行隔离只读进程，文件读写被拒；可写进程占写锁。",
            "evidence": "evidence/m16/r19-final/04-access.json",
        },
        {
            "item": 5,
            "name": "撤销后停止派发与续租",
            "status": "verified",
            "detail": "OAuth 撤销后排队零派发、心跳 ACK 但租约冻结并释放，已派发 holder 保持原归属一次完成；目标切换取消旧排队调用。",
            "evidence": [
                "evidence/m16/r19-final/09-oauth-revoke.json",
                "evidence/m16/r19-final/02-target-switch.json",
            ],
        },
        {
            "item": 6,
            "name": "已知未发送安全终结",
            "status": "verified_for_probed_paths",
            "detail": "排队撤权、目标切换和断连场景均 failed_not_sent 且零 permit/attempt；已发送无回执未知副作用保留 unknown，不自动重放，不作 exactly-once 承诺。",
            "evidence": [
                "evidence/m16/r19-final/08-queue-revoke.json",
                "evidence/m16/r19-final/02-target-switch.json",
                "evidence/m16/r19-final/11-restart.json",
            ],
        },
        {
            "item": 7,
            "name": "脱敏原始证据进入固定候选",
            "status": "verified",
            "detail": "候选内 evidence/m16/r24-final/ 含豁免原文、契约 delta、检查点/构建快照、跨宿主 31/31 脱敏投影与来源映射、r20 接管映射及完整索引；不复制 live home/DB/凭据/原始 stdout/stderr。",
            "evidence": INDEX_PATH,
        },
        {
            "item": 8,
            "name": "全局审计授权收紧",
            "status": "verified",
            "detail": "普通 calls:read 无 workspace 返回 403 workspace_scope_required；独立管理员全局审计按租户过滤且最小披露。",
            "evidence": [
                "evidence/m16/r19-final/01-security.json",
                "evidence/m16/r19-final/05-cli-iso.json",
            ],
        },
    ]

    report = {
        "schema": "m16-acceptance-report-v1",
        "requirementId": REQ_ID,
        "title": "meadeo-mcp · M16 并发调用隔离、工作区写锁与幂等提交",
        "revision": REVISION,
        "stage": "do",
        "status": "ready_for_independent_review",
        "acceptanceClaim": "not_accepted_by_do",
        "generatedAt": generated_at,
        "scopeNote": "修订24按操作者正式豁免与既有真实跨 UID 证据完成证据归档与契约补充；不改产品实现、不新增单元测试、不重跑已完成的 r19/r20 业务验证，保留全部真实证据与风险边界。",
        "input": {
            "checkpoint": CHECKPOINT,
            "checkpointTree": CHECKPOINT_TREE,
            "checkpointPathCount": 345,
            "unchangedPathCount": 345,
            "modifiedPathCount": 0,
            "missingPathCount": 0,
            "modeChangedPathCount": 0,
            "sharedHeadReadOnly": SHARED_HEAD,
            "recentAcceptedM6Commit": M6_COMMIT,
            "priorCheckpoint": PRIOR_CHECKPOINT,
            "priorCheckpointTree": PRIOR_CHECKPOINT_TREE,
            "priorToCurrentChangedPaths": ["tools/m16/verify_r23_evidence.py"],
            "priorToCurrentChangedPathCount": 1,
            "priorToCurrentProductSourceChanged": False,
            "snapshotPath": f"{R24_DIR}/source-snapshot.json",
            "checkpointVerificationPath": f"{R24_DIR}/checkpoint-verification.json",
            "sourceBuildSha": build["sha256"],
            "r20SourceBuildSha": r20_map["sourceRun"].get("sourceBuildSha", BUILD_SHA),
            "pythonSourceCount": build["count"],
            "predecessors": [
                {
                    "id": item["id"],
                    "title": item["title"],
                    "commit": item["commit"],
                    "sourceRef": item["sourceRef"],
                    "receiptRef": item["receiptRef"],
                    "verified": True,
                }
                for item in check_info["predecessors"]
            ],
        },
        "implementation": {
            "changedProductPathsFromCheckpoint": [],
            "verificationTooling": [
                {"path": BUILD_TOOL_PATH, "bytes": file_meta(root, BUILD_TOOL_PATH)[0], "sha256": file_meta(root, BUILD_TOOL_PATH)[1], "role": "r24 证据白名单归档构建器（非产品源码、非单元测试）"},
                {"path": VERIFY_TOOL_PATH, "bytes": file_meta(root, VERIFY_TOOL_PATH)[0], "sha256": file_meta(root, VERIFY_TOOL_PATH)[1], "role": "r24 只读归档一致性校验器（非产品源码、非单元测试）"},
            ],
            "notes": [
                "产品源码、服务、agent、协议、数据库与权限实现均未改动；345 个固定输入路径的内容与 Git 模式全部一致。",
                "未编写或新增单元测试；只做证据归档与只读一致性校验，未重放 r19/r20 已完成的真实业务验证。",
                "未提交、未推送、未切换分支或改写共享索引；r19/r20 报告、索引、证据原样保留，r23 残留校验器亦原样保留。",
                "r24 新增文件仅位于 evidence/m16/r24-final、reports/m16-acceptance-r24.json 与两个归档辅助脚本。",
            ],
            "inheritedFromRevisions": {
                "r19": {"report": "reports/m16-acceptance-r19.json", "bytes": 46677, "sha256": R19_REPORT_SHA},
                "r20": {"report": "reports/m16-acceptance-r20.json", "bytes": 36911, "sha256": R20_REPORT_SHA},
                "r23VerifierRetainedUnchanged": "tools/m16/verify_r23_evidence.py",
            },
        },
        "acceptanceContractExecution": contract_exec,
        "requiredEvidence": required_evidence,
        "fiveSteps": five_steps,
        "reviewItemClosure": review_closure,
        "migrationProbe": {
            **r19_report["migrationProbe"],
            "carriedForwardFrom": "reports/m16-acceptance-r19.json#/migrationProbe",
            "rerunInRevision24": False,
        },
        "categorizedEvidence": {
            "actualBusinessValidation": [
                "r19：40 路真实重叠（同授权 20 对话 + 两账号各 10 路）完成私有/共享写、进程、搜索分页与取消一路，其余 19 路继续且结果归属正确。",
                "r20：同一固定构建自然命中 epoch 1 旧代结果在 epoch 2 提交后以 lease_fenced 拒收，目标写单次副作用、后继 0 接收、8 路重叠、无残留锁/队列。",
                "r24 继承：真实 Mac UID501/UID503 跨宿主 OS 边界 31/31 检查通过，含 agent 双向隔离、直接 OS 探针、MCP 句柄/目标拒绝、清理与生产 9527 未变更。",
                "r19：并发 CLI 同幂等键写复用同 call/单副作用；管理锁/队列可见 owner/epoch/expiry/waiters；排队未派发 fixture 经管理入口撤权后零派发、零目标副作用；OAuth 撤销后停续租与停派发；迁移 fresh/V17/V18→V19 稳定。",
            ],
            "negativeFixturesAndAssertions": [
                "无适配器私有请求拒绝；公开只读 server_info 保留；缺失身份 401、缺失上下文 401、自报标签/篡改/过期/重放/连接不匹配/适配器撤销均拒绝。",
                "同账号错项目、另一有效业务账号、跨宿主导入均拒绝；普通 calls:read 跨项目无 workspace 返回 403；跨会话已知句柄/结果/搜索/进程拒绝且无副作用。",
                "同 key 异内容 idempotency_conflict；容量满载返回 capacity_exhausted 且不无限堆积；exec-only 文件读写拒绝、进程可运行且可写进程占锁。",
            ],
            "independentReadOnlyObservation": [
                "r20：SQLite mode=ro 原始库不复制观察，核对 permit/attempt/sideEffect、epoch 提交顺序与无残留终态。",
                "r19：管理 CLI/API 只读观察 locks/calls 与迁移 quick_check/foreign_key_check；r24：只读 Git 检查点/源码构建/前置回执核对。",
            ],
            "softwareFixturesNotRealUserConfirmation": [
                "WebAuthnFixture(fmt=none) 仅用于协议接线、CAS、重放和拒绝负例；不是真实硬件/平台认证器确认，报告不将该软件 fixture 记作真实用户确认通过。",
            ],
            "operatorWaivedNotHardwareVerified": [
                "real_user_confirmation 按操作者正式豁免记录处理：status=operator_waived、passed=false、realHardwareWebAuthnVerified=false；授权原文原样归档于 operator-waiver-real-webauthn.md.txt。",
            ],
            "notVerifiedOrOutOfScope": [
                "真实硬件 WebAuthn 认证器手势未经实测（操作者豁免且 passed=false）；软件 fmt=none fixture 仅作协议/负例。",
                "Linux 或其他 OS 未运行；OS 边界结论仅覆盖本次 Mac Darwin UID501/UID503 路径。",
                "M9 暂停/恢复/纠偏接口与 M12 原生 ChatGPT 证明不在本卡已交付范围；未把缺少接口记作隔离通过。",
                "不承诺任意外部进程跨崩溃 exactly-once；未知副作用保留 unknown，不自动重放。",
            ],
            "historicalIterationsNotUsedAsPass": [
                "r19/r20 之前历史迭代、跨宿主前两次尝试及 r20 calibration/test1-5 仅作诊断，不作为 r24 验收通过计数。",
            ],
        },
        "operatorWaiver": {
            "status": "operator_waived",
            "passed": False,
            "realHardwareWebAuthnVerified": False,
            "realUserConfirmationPassed": False,
            "waivedByOperator": True,
            "waivedAt": "2026-12-22",
            "waivedBy": "需求所有者/操作者（本机控制台用户）",
            "authorizationStatement": "授权豁免 M16 真实 WebAuthn 认证器要求",
            "reason": "本机为 Mac mini，无内置 Touch ID 硬件；操作者不准备使用外部 FIDO2 安全密钥或移动设备 hybrid 认证器。",
            "recordPath": f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
            "bytes": WAIVER_BYTES,
            "sha256": WAIVER_SHA,
            "originalText": waiver_text,
            "softwareFixture": {
                "value": "WebAuthnFixture(fmt=none)",
                "notRealUserConfirmation": True,
                "realHardwareWebAuthnVerified": False,
                "scopeNote": "软件 fixture / 未经真实硬件认证器验证，仅作为协议接线与负例证据，不得写成真实用户确认通过。",
            },
        },
        "crossHostOsBoundary": {
            "status": "verified",
            "waived": False,
            "executedInRevision24": False,
            "sourceRunDate": "2026-12-22",
            "checksTotal": 31,
            "checksPassed": 31,
            "failedChecks": [],
            "exitCode": 0,
            "exitCodeBasis": "操作者交接记录 exit 0；原始 rootPopup.rc=0 且 result.ok=true、31/31 checks 通过。",
            "identities": {
                "agentAUid": 501,
                "agentBUid": 503,
                "agentBGid": 20,
                "distinctUids": True,
                "distinctDevices": True,
                "distinctWorkspaces": True,
            },
            "osBoundary": {
                "directOsAtoB": {"probeUid": 501, "peerFilesystemAndSignals": "DENIED"},
                "directOsBtoA": {"probeUid": 503, "peerFilesystemAndSignals": "DENIED"},
                "agentSandboxAtoB": {"euid": 501, "allPeerAndNetworkChecks": "DENIED", "ownSeedOk": True},
                "agentSandboxBtoA": {"euid": 503, "allPeerAndNetworkChecks": "DENIED", "ownSeedOk": True},
            },
            "cleanup": cross["cleanup"],
            "fixtureNote": "跨宿主探针中的目标确认仍使用软件 WebAuthnFixture(fmt=none)；它不构成真实用户确认，真实硬件认证器项仍为 operator_waived/passed=false。",
            "evidencePaths": [
                f"{R24_DIR}/cross-host-result.json",
                f"{R24_DIR}/cross-host-checks.json",
                f"{R24_DIR}/cross-host-provenance.json",
            ],
        },
        "revision20Verification": {
            "status": "verified",
            "checksPassed": 22,
            "checksTotal": 22,
            "naturalLeaseFencedHit": True,
            "attempt": 1,
            "delayMs": 0,
            "exitCode": 0,
            "rerunInRevision24": False,
            "mappingPath": f"{R24_DIR}/r20-lease-fenced-mapping.json",
            "actualResults": {
                "targetWriteCallId": r20_map["targetWrite"]["callId"],
                "fencedCandidateCallId": r20_map["fencedCandidate"]["callId"],
                "fencedCandidateMessageId": r20_map["fencedCandidate"]["messageId"],
                "validationEpoch": r20_map["fencedCandidate"]["validationEpoch"],
                "validationAt": r20_map["fencedCandidate"]["validationAt"],
                "epoch2CommitWall": r20_map["fencedCandidate"]["epoch2CommitWall"],
                "discardedAt": r20_map["fencedCandidate"]["discardedAt"],
                "discardedReason": r20_map["fencedCandidate"]["discardedReason"],
                "candidateState": r20_map["fencedCandidate"]["candidateState"],
                "candidateError": r20_map["fencedCandidate"]["candidateError"],
                "candidateResultPresent": r20_map["fencedCandidate"]["candidateResultPresent"],
                "successfulResultEvents": r20_map["fencedCandidate"]["successfulResultEvents"],
                "targetDispatchCount": r20_map["targetWrite"]["dispatchCount"],
                "targetSideEffectCount": r20_map["targetWrite"]["sideEffectCount"],
                "candidateSideEffectCount": r20_map["fencedCandidate"]["candidateSideEffectCount"],
                "lanesPeakInFlight": r20_map["lanes"]["lanePeakInFlight"],
                "lanesAtEpochCommit": r20_map["lanes"]["atEpochCommitCount"],
                "unknownWritesNotReplayed": r20_map["lanes"]["unknownWritesNotReplayed"],
                "nonTerminalLeases": r20_map["dbReadOnlyObservation"]["nonTerminalLeases"],
                "nonTerminalQueue": r20_map["dbReadOnlyObservation"]["nonTerminalQueue"],
            },
        },
        "environmentBlockers": [],
        "environmentBlockersDisposition": [
            {
                "id": "real_user_confirmation",
                "previousStatus": "blocked",
                "status": "operator_waived",
                "passed": False,
                "realHardwareWebAuthnVerified": False,
                "basis": "需求所有者 2026-12-22 正式豁免真实 WebAuthn 硬件认证器要求；软件 fixture 仍标注未验证。",
                "evidence": f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
            },
            {
                "id": "cross_host_os_boundary",
                "previousStatus": "blocked",
                "status": "verified",
                "waived": False,
                "basis": "真实 Mac UID501/UID503 agent 与直接 OS 探针 31/31 检查通过，清理无残留，生产 9527 未变更。",
                "evidence": f"{R24_DIR}/cross-host-checks.json",
            },
        ],
        "residualRisks": [
            "不承诺任意外部进程跨崩溃 exactly-once；只对本次可观察标记、permit/attempt、单次副作用和调用计数作结论；无法确认时保留 unknown，不自动重放。",
            "OS 沙箱与跨宿主边界证据覆盖本次 Mac Darwin UID501/UID503 路径；Linux 或其他平台未运行。",
            "lease_fenced 自然命中为受控时序下的 1 次实证（8 路重叠），不等同于任意网络/负载下必然复现的统计证明。",
            "真实硬件/平台认证器 WebAuthn 手势未经实测；按操作者豁免记录以 operator_waived、passed=false、realHardwareWebAuthnVerified=false 保留，软件 fmt=none fixture 不能写成真实用户确认。",
            "并发公平性为受控负载下的峰值/顺序观察，不等同于任意生产负载的延迟 SLA。",
            "M9 暂停/恢复/纠偏接口与 M12 原生 ChatGPT 证明仍不在本卡已交付范围。",
            "r24 仅做证据归档与只读一致性核对，未重跑 r19/r20 业务；复用依据是 345 个输入路径与 63 份产品源码构建摘要 54f2cacec673e0598821926cb2352b588888452330e46d09684dbab63589d85a 未变。",
        ],
        "evidenceIndex": {
            "path": INDEX_PATH,
            "bytes": index_meta[0],
            "sha256": index_meta[1],
            "artifactCount": index_artifact_count,
        },
        "revision24Verification": {
            "name": "修订24归档一致性与隐私边界只读校验",
            "tool": VERIFY_TOOL_PATH,
            "status": "pending_verification",
            "verificationRun": {
                "command": "python3 tools/m16/verify_r24_evidence.py --closure-dir <local-raw-evidence>",
                "exitCode": None,
                "checksTotal": None,
                "checksPassed": None,
                "readOnly": True,
            },
        },
        "handoff": {
            "doCompleted": True,
            "readyForIndependentReview": True,
            "humanAcceptanceCompleted": False,
            "readyForHumanAcceptance": False,
            "notSubmittedOrPublished": True,
            "acceptanceClaim": "not_accepted_by_do",
            "reviewShouldInspect": [
                INDEX_PATH,
                f"{R24_DIR}/source-snapshot.json",
                f"{R24_DIR}/checkpoint-verification.json",
                f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
                f"{R24_DIR}/contract-delta.json",
                f"{R24_DIR}/cross-host-result.json",
                f"{R24_DIR}/cross-host-checks.json",
                f"{R24_DIR}/cross-host-provenance.json",
                f"{R24_DIR}/r20-lease-fenced-mapping.json",
                REPORT_PATH,
                VERIFY_TOOL_PATH,
            ],
            "nextGate": "独立 Review 核对固定候选、证据索引与豁免/跨宿主边界；人工验收、源码提交与发布分别执行门禁。",
        },
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Build M16 revision 24 evidence archive")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--closure-dir", required=True, help="directory containing the raw closure-1220 cross-host evidence")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    closure_dir = Path(args.closure_dir).resolve()
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    build = product_build(root)
    check_info = inspect_checkpoint(root, build, generated_at)

    write_json(root, f"{R24_DIR}/checkpoint-verification.json", check_info["checkpoint"])
    write_json(root, f"{R24_DIR}/source-snapshot.json", check_info["snapshot"])

    r20_map = build_r20_mapping(root)
    write_json(root, f"{R24_DIR}/r20-lease-fenced-mapping.json", r20_map)

    cross = build_cross_host(root, closure_dir, build, generated_at)
    contract_delta = write_contract_delta(root, build)
    write_json(root, f"{R24_DIR}/contract-delta.json", contract_delta)

    index = build_index(root, generated_at)
    index_meta = write_json(root, INDEX_PATH, index)

    report = build_report(
        root,
        generated_at,
        check_info,
        build,
        cross,
        r20_map,
        index_meta,
        len(index["artifacts"]),
    )
    report_meta = write_json(root, REPORT_PATH, report)

    print(
        json.dumps(
            {
                "ok": True,
                "revision": REVISION,
                "generatedAt": generated_at,
                "checkpoint": CHECKPOINT,
                "checkpointPaths": check_info["checkpoint"]["checkpointPathCount"],
                "buildSha": build["sha256"],
                "index": {"path": INDEX_PATH, "bytes": index_meta[0], "sha256": index_meta[1], "artifactCount": len(index["artifacts"])},
                "report": {"path": REPORT_PATH, "bytes": report_meta[0], "sha256": report_meta[1]},
                "r20MappingPath": f"{R24_DIR}/r20-lease-fenced-mapping.json",
                "crossHostChecksPassed": 31,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
