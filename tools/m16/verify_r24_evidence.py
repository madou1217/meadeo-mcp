#!/usr/bin/env python3
"""Read-only consistency verifier for M16 revision 24 evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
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

REQUIRED_R24_FILES = {
    f"{R24_DIR}/operator-waiver-real-webauthn.md.txt",
    f"{R24_DIR}/contract-delta.json",
    f"{R24_DIR}/checkpoint-verification.json",
    f"{R24_DIR}/source-snapshot.json",
    f"{R24_DIR}/cross-host-result.json",
    f"{R24_DIR}/cross-host-checks.json",
    f"{R24_DIR}/cross-host-provenance.json",
    f"{R24_DIR}/r20-lease-fenced-mapping.json",
}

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
    ("req_e4e643392799dd49", "7ddbe80a2b1d1632bf7ea130d9e8e1f2a7034cfc",
     "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_e4e643392799dd49-r12-7ddbe80a2b1d",
     "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/a7e7e5c12ecf50e2a3f899a618d8a77f98c798e2278c374c6759d077e1b0c67c"),
    ("req_7cefd134e230a72c", "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0",
     "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_7cefd134e230a72c-r48-84e3793cf2a1",
     "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/e6bf493c079243f24e908db2acc0aec18ed9eaf3468039c09a7ee8e4dada6851"),
    ("req_54113806f4fc66dc", "5e34dceb83f4a92d4db47526d22989a02e500cec",
     "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_54113806f4fc66dc-r5-5e34dceb83f4",
     "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/b24954f25086cccf25e24c41cb3bbe7d7d27c00c8179289e28cb197c05511da4"),
    ("req_34db71bcfa664426", "db7d8aa3c3948a053afa955d379abfdaf7105515",
     "refs/heads/aih/requirements/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/req_34db71bcfa664426-r2-db7d8aa3c394",
     "refs/aih/publications/edc75d252d7ca7d4e872c7e3a16eb6ce3f23e2a467ea4796f8a91fb9b01fb6f0/f7d2ce935f773647759ecf6bfc5d33a5d71772522b47de5c7fd42b7eea4be5ff"),
    ("req_ebd35998de4d44c2", "795cbcbea78fa33e7e0beb72b132ad32a7bb526e",
     "refs/heads/aih/requirements/b1e09696266d03eb6c90a2e072606a2bf7731ded35354fb2d9279b3e8a448475/req_ebd35998de4d44c2-r11-795cbcbea78f",
     "refs/aih/publications/b1e09696266d03eb6c90a2e072606a2bf7731ded35354fb2d9279b3e8a448475/f8b72a10c76528b62567579cac979d1d0755f868a3c331bdc17d482afa7fb894"),
]

EXPECTED_REQUIRED_EVIDENCE = [
    "并发提交时间线、幂等键/请求摘要/call映射",
    "同文件写冲突、输出隔离和单次副作用证据",
    "agent重启后的锁恢复与队列终态",
    "在本卡已有的真实重叠请求与有界队列中，保留一个确已排队且尚未派发的授权 fixture 调用。通过 M7 已交付的管理入口撤销它的工作区授权，关联 call_id、排队/撤权/后续状态和两端实际记录，证明该调用未派发且未产生目标副作用。用具有调用资格但无该资源权限的主体核对结果仍不可读取；区分缺少身份与资源授权拒绝。",
]
EXPECTED_REVIEW_CHECKS = [
    "串行sleep演示不算并发验收，要有实际重叠请求",
    "不要承诺任意进程副作用exactly-once；无法确认时保留unknown",
]
EXPECTED_COMMANDS = [
    'python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-file "$WRITE_REQUEST_FILE" --idempotency-key "$WRITE_KEY"',
    'python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" workspaces locks --id "$WORKSPACE_ID"',
    'python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json "{\\"name\\":\\"list_sessions\\",\\"arguments\\":{\\"deviceId\\":\\"$DEVICE_ID\\",\\"workspaceId\\":\\"$WORKSPACE_ID\\"}}"',
    'python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" calls list --workspace "$WORKSPACE_ID" --include-queue',
]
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

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
    re.compile(r"(?:access_token|refresh_token|id_token|client_secret|authorization_code|password)\s*[\"']?\s*[:=]\s*[\"'][^\"']{8,}", re.I),
    re.compile(r"(?:^|[\s\"'])Set-Cookie:\s*\S+", re.I),
    re.compile(r"(?:^|[\s\"'])Cookie:\s*[A-Za-z0-9_.-]+=", re.I),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"(?:ghp_|glpat-|xox[baprs]-)[A-Za-z0-9_-]{10,}"),
]

FORBIDDEN_PROJECTION_KEYS = {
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
    "hostUser",
}
FORBIDDEN_ABS_MARKERS = ("/" + "Users" + "/", "/" + "private" + "/var/folders")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def git_blob_oid(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def all_true(values: dict[str, Any]) -> bool:
    return bool(values) and all(value is True for value in values.values())


def build_sha256(root: Path) -> tuple[str, int, list[dict[str, Any]]]:
    package = root / "meadeo_mcp"
    sources = sorted([*package.glob("*.py"), *package.glob("server/*.py")])
    digest = hashlib.sha256()
    files: list[dict[str, Any]] = []
    for source in sources:
        data = source.read_bytes()
        digest.update(source.relative_to(package).as_posix().encode() + b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
        files.append({"path": source.relative_to(root).as_posix(), "bytes": len(data), "sha256": sha256_bytes(data)})
    return digest.hexdigest(), len(sources), files


def collect_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.add(str(key))
            keys |= collect_keys(value)
    elif isinstance(obj, list):
        for value in obj:
            keys |= collect_keys(value)
    return keys


def extract_probe_map(raw: dict[str, Any]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for key, value in raw.items():
        if isinstance(value, dict) and value.get("result") in ("ALLOWED", "DENIED"):
            mapped[key] = value["result"]
    return mapped


def peer_denied(raw: dict[str, Any]) -> bool:
    peer = [value.get("result") for key, value in raw.items() if key.startswith(("list_", "read_", "write_", "signal_"))]
    return bool(peer) and all(value == "DENIED" for value in peer)


class Verifier:
    def __init__(self, root: Path, closure_dir: Path | None) -> None:
        self.root = root
        self.closure_dir = closure_dir
        self.checks: list[dict[str, Any]] = []
        self.warnings: list[str] = []

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail[:400] if not ok else ""})

    def section(self, name: str, func: Any) -> None:
        try:
            func()
        except Exception as exc:  # noqa: BLE001
            self.add(name, False, f"{type(exc).__name__}: {exc}")

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run(["git", *args], cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check and proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace')[:200]}")
        return proc

    def is_ignored(self, rel: str) -> bool:
        return self.git("check-ignore", "--no-index", "-q", rel, check=False).returncode == 0

    def meta(self, rel: str) -> tuple[int, str]:
        path = self.root / rel
        return path.stat().st_size, sha256_file(path)

    def checkpoint_entries(self) -> dict[str, tuple[str, str]]:
        raw = self.git("ls-tree", "-r", "-z", CHECKPOINT).stdout
        entries: dict[str, tuple[str, str]] = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            meta, path = record.split(b"\t", 1)
            mode, _kind, oid = meta.decode().split()
            entries[path.decode()] = (mode, oid)
        return entries

    def worktree_entries(self) -> dict[str, tuple[str, str]]:
        entries: dict[str, tuple[str, str]] = {}
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = Path(dirpath).relative_to(self.root)
            dirnames[:] = [
                name
                for name in dirnames
                if name not in (".git", "__pycache__") and not (rel_dir == Path(".") and name == "runtime")
            ]
            for filename in filenames:
                if filename == ".DS_Store":
                    continue
                path = Path(dirpath) / filename
                rel = path.relative_to(self.root).as_posix()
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


def verify(v: Verifier) -> None:
    root = v.root

    def baseline() -> None:
        commit = v.git("rev-parse", f"{CHECKPOINT}^{{commit}}").stdout.decode().strip()
        tree = v.git("rev-parse", f"{CHECKPOINT}^{{tree}}").stdout.decode().strip()
        v.add("baseline.checkpoint_commit", commit == CHECKPOINT, f"{commit} != {CHECKPOINT}")
        v.add("baseline.checkpoint_tree", tree == CHECKPOINT_TREE, f"{tree} != {CHECKPOINT_TREE}")
        v.add("baseline.shared_head_read_only", v.git("rev-parse", "HEAD").stdout.decode().strip() == SHARED_HEAD)
        checkpoint = v.checkpoint_entries()
        work = v.worktree_entries()
        missing = sorted(set(checkpoint) - set(work))
        extra = sorted(set(work) - set(checkpoint))
        modified = sorted(path for path in set(checkpoint) & set(work) if checkpoint[path] != work[path])
        mode_changed = sorted(path for path in modified if checkpoint[path][0] != work[path][0])
        content_changed = sorted(path for path in modified if checkpoint[path][1] != work[path][1])
        v.add("baseline.checkpoint_path_count_345", len(checkpoint) == 345, str(len(checkpoint)))
        v.add("baseline.no_missing_checkpoint_paths", not missing, str(missing[:10]))
        v.add("baseline.no_modified_checkpoint_paths", not modified, str(modified[:10]))
        v.add("baseline.no_mode_changed_paths", not mode_changed, str(mode_changed[:10]))
        v.add("baseline.no_content_changed_paths", not content_changed, str(content_changed[:10]))

        index = load_json(root / INDEX_PATH)
        allowed_extra = {LOCAL_FINAL_PUBLIC, BUILD_TOOL_PATH, VERIFY_TOOL_PATH, REPORT_PATH, INDEX_PATH}
        allowed_extra |= {item.get("path") for item in index.get("artifacts", []) if item.get("path")}
        unexpected = sorted(set(extra) - allowed_extra)
        v.add("baseline.no_unexpected_extra_paths", not unexpected, str(unexpected[:10]))
        added_tests = [p for p in extra if p.startswith("tests/") or Path(p).name.startswith("test_") or Path(p).name.endswith("_test.py")]
        v.add("baseline.no_added_unit_tests", not added_tests, str(added_tests[:10]))
        v.add("baseline.local_final_public_preserved_outside_evidence", (root / LOCAL_FINAL_PUBLIC).is_file() and v.is_ignored(LOCAL_FINAL_PUBLIC) and LOCAL_FINAL_PUBLIC not in {i.get("path") for i in index.get("artifacts", [])})

        prior_available = v.git("cat-file", "-e", f"{PRIOR_CHECKPOINT}^{{commit}}", check=False).returncode == 0
        if prior_available:
            changed = sorted(v.git("diff", "--name-only", PRIOR_CHECKPOINT, CHECKPOINT).stdout.decode().splitlines())
            v.add("baseline.prior_checkpoint_delta", changed == ["tools/m16/verify_r23_evidence.py"], f"changed={changed[:10]}")
            v.add("baseline.r23_verifier_retained", "tools/m16/verify_r23_evidence.py" in checkpoint)
        else:
            v.warnings.append("prior checkpoint 7d7abf04 not present in git object store; diff check skipped")

        build, count, source_files = build_sha256(root)
        r20_snapshot = load_json(root / "evidence/m16/r20-final/source-snapshot.json")
        v.add("baseline.build_sha_matches", build == BUILD_SHA, build)
        v.add("baseline.python_source_count_63", count == PYTHON_SOURCE_COUNT, str(count))
        v.add("baseline.r20_snapshot_build_matches", r20_snapshot.get("workingBuildSha") == BUILD_SHA and r20_snapshot.get("buildShaMatches") is True)

        for rel, expected in PRESERVED_EXPECTED.items():
            v.add(f"baseline.preserved.{rel}", v.meta(rel) == expected, f"{v.meta(rel)} != {expected}")
        for idx_rel in (R19_INDEX_PATH, R20_INDEX_PATH):
            idx = load_json(root / idx_rel)
            bad: list[str] = []
            for group in ("artifacts", "tools"):
                for item in idx.get(group, []):
                    if not (root / item["path"]).is_file() or v.is_ignored(item["path"]) or v.meta(item["path"]) != (item["bytes"], item["sha256"]):
                        bad.append(item["path"])
            v.add(f"baseline.{idx_rel}.entries_verified", not bad, str(bad[:5]))

        for req_id, wanted_commit, source_ref, receipt_ref in PREDECESSORS:
            source_obj = v.git("rev-parse", source_ref, check=False)
            receipt_obj = v.git("rev-parse", receipt_ref, check=False)
            receipt_target = v.git("rev-parse", f"{receipt_ref}^{{commit}}", check=False)
            receipt_type = v.git("cat-file", "-t", receipt_obj.stdout.decode().strip(), check=False).stdout if receipt_obj.returncode == 0 else b""
            commit_obj = v.git("rev-parse", f"{wanted_commit}^{{commit}}", check=False)
            ok = (
                commit_obj.returncode == 0
                and commit_obj.stdout.decode().strip() == wanted_commit
                and source_obj.returncode == 0
                and source_obj.stdout.decode().strip() == wanted_commit
                and receipt_target.returncode == 0
                and receipt_target.stdout.decode().strip() == wanted_commit
                and receipt_type.strip() == b"tag"
            )
            v.add(f"baseline.predecessor.{req_id}", ok)

        cp = load_json(root / f"{R24_DIR}/checkpoint-verification.json")
        v.add("baseline.checkpoint_verification_matches", cp.get("inputCheckpoint") == CHECKPOINT and cp.get("inputCheckpointTree") == CHECKPOINT_TREE and cp.get("checkpointPathCount") == 345 and cp.get("unchangedPathCount") == 345 and cp.get("modifiedPathCount") == 0 and cp.get("missingPathCount") == 0 and cp.get("modeChangedPathCount") == 0 and cp.get("contentChangedPathCount") == 0)
        v.add("baseline.checkpoint_verification_build", cp.get("productSource", {}).get("buildSha") == BUILD_SHA and cp.get("productSource", {}).get("fileCount") == PYTHON_SOURCE_COUNT)
        preds = cp.get("predecessors", [])
        v.add("baseline.checkpoint_verification_predecessors", len(preds) == 5 and all(p.get("commitObjectPresent") and p.get("sourceRefMatchesCommit") and p.get("receiptTargetsCommit") and p.get("receiptType") == "tag" for p in preds))
        v.add("baseline.checkpoint_pre_existing_extra_only_local_public", [x.get("path") for x in cp.get("preExistingExtraPaths", [])] == [LOCAL_FINAL_PUBLIC] and cp["preExistingExtraPaths"][0].get("ignoredByGit") is True and cp["preExistingExtraPaths"][0].get("includedInEvidence") is False)
        snapshot = load_json(root / f"{R24_DIR}/source-snapshot.json")
        v.add("baseline.source_snapshot_matches", snapshot.get("inputCheckpoint") == CHECKPOINT and snapshot.get("workingBuildSha") == BUILD_SHA and snapshot.get("buildShaMatches") is True and snapshot.get("pythonSourceCount") == PYTHON_SOURCE_COUNT)
        v.add("baseline.source_snapshot_sources_match", snapshot.get("pythonSources") == source_files)
        v.add("baseline.r24_verifier_not_ignored", not v.is_ignored(VERIFY_TOOL_PATH) and not v.is_ignored(BUILD_TOOL_PATH))

    def index_checks() -> None:
        index_path = root / INDEX_PATH
        v.add("index.exists", index_path.is_file())
        v.add("index.not_ignored", not v.is_ignored(INDEX_PATH))
        index = load_json(index_path)
        artifacts = index.get("artifacts", [])
        v.add("index.schema", index.get("schema") == "m16-evidence-index-v4" and index.get("revision") == REVISION and index.get("inputCheckpoint") == CHECKPOINT)
        paths = [item.get("path") for item in artifacts]
        v.add("index.no_duplicate_paths", len(paths) == len(set(paths)), str(len(paths) - len(set(paths))))
        v.add("index.does_not_list_itself", INDEX_PATH not in paths)
        v.add("index.does_not_list_r24_report_in_artifacts", REPORT_PATH not in paths)
        bad: list[str] = []
        for item in artifacts:
            rel = item.get("path")
            if not rel or not (root / rel).is_file():
                bad.append(f"missing:{rel}")
                continue
            if v.is_ignored(rel):
                bad.append(f"ignored:{rel}")
            if v.meta(rel) != (item.get("bytes"), item.get("sha256")):
                bad.append(f"mismatch:{rel}")
        v.add("index.all_artifacts_exist_unignored_and_match", not bad, str(bad[:8]))
        v.add("index.summary_count_matches", index.get("summary", {}).get("artifactCount") == len(artifacts), f"{index.get('summary', {}).get('artifactCount')} != {len(artifacts)}")

        r19_index = load_json(root / R19_INDEX_PATH)
        r20_index = load_json(root / R20_INDEX_PATH)
        inherited_required: set[str] = set()
        for idx in (r19_index, r20_index):
            inherited_required |= {item["path"] for item in idx.get("artifacts", [])}
            inherited_required |= {item["path"] for item in idx.get("tools", [])}
        required_paths = inherited_required | REQUIRED_R24_FILES | {BUILD_TOOL_PATH, VERIFY_TOOL_PATH}
        v.add("index.lists_r19_r20_and_r24_required_paths", required_paths.issubset(set(paths)), str(sorted(required_paths - set(paths))[:10]))

        r24_files = {
            p.relative_to(root).as_posix()
            for p in (root / R24_DIR).rglob("*")
            if p.is_file() and p.name != "index.json"
        }
        v.add("index.lists_every_r24_evidence_file", r24_files.issubset(set(paths)), str(sorted(r24_files - set(paths))))
        reports = {item.get("path"): item for item in index.get("relatedReports", [])}
        v.add("index.r24_report_referenced_without_digest", REPORT_PATH in reports and reports[REPORT_PATH].get("digest") is None and bool(reports[REPORT_PATH].get("digestOmittedReason")))

    def report_checks() -> None:
        report_path = root / REPORT_PATH
        v.add("report.exists", report_path.is_file())
        v.add("report.not_ignored", not v.is_ignored(REPORT_PATH))
        report = load_json(report_path)
        index_bytes, index_sha = v.meta(INDEX_PATH)
        index = load_json(root / INDEX_PATH)
        v.add("report.identity", report.get("requirementId") == REQ_ID and report.get("revision") == REVISION and report.get("stage") == "do" and report.get("acceptanceClaim") == "not_accepted_by_do" and report.get("status") == "ready_for_independent_review")
        v.add("report.evidence_index_matches", report.get("evidenceIndex", {}).get("path") == INDEX_PATH and report.get("evidenceIndex", {}).get("bytes") == index_bytes and report.get("evidenceIndex", {}).get("sha256") == index_sha and report.get("evidenceIndex", {}).get("artifactCount") == len(index.get("artifacts", [])))
        inp = report.get("input", {})
        v.add("report.input_matches_checkpoint", inp.get("checkpoint") == CHECKPOINT and inp.get("checkpointTree") == CHECKPOINT_TREE and inp.get("checkpointPathCount") == 345 and inp.get("unchangedPathCount") == 345 and inp.get("modifiedPathCount") == 0 and inp.get("missingPathCount") == 0 and inp.get("modeChangedPathCount") == 0 and inp.get("sourceBuildSha") == BUILD_SHA and inp.get("pythonSourceCount") == PYTHON_SOURCE_COUNT)
        v.add("report.input_prior_delta", inp.get("priorCheckpoint") == PRIOR_CHECKPOINT and inp.get("priorCheckpointTree") == PRIOR_CHECKPOINT_TREE and inp.get("priorToCurrentChangedPaths") == ["tools/m16/verify_r23_evidence.py"] and inp.get("priorToCurrentProductSourceChanged") is False)
        preds = inp.get("predecessors", [])
        v.add("report.input_predecessors", len(preds) == 5 and [p.get("id") for p in preds] == [p[0] for p in PREDECESSORS] and all(p.get("verified") is True for p in preds))

        contract = load_json(root / f"{R24_DIR}/contract-delta.json")
        orig = contract.get("preservedOriginalContract", {})
        cmds = orig.get("commands", [])
        v.add("report.contract_commands_preserved", orig.get("state") == "not_run" and len(cmds) == 4 and [c.get("command") for c in cmds] == EXPECTED_COMMANDS and all(c.get("availability") == "planned" and c.get("executed") is False and bool(c.get("expect")) for c in cmds))
        v.add("report.contract_required_evidence_preserved", orig.get("requiredEvidence") == EXPECTED_REQUIRED_EVIDENCE)
        v.add("report.contract_review_checks_preserved", orig.get("reviewChecks") == EXPECTED_REVIEW_CHECKS)
        v.add("report.contract_evidence_list_preserved_empty", orig.get("evidence") == [])
        delta = contract.get("contractDelta", {})
        ruc = delta.get("real_user_confirmation", {})
        chb = delta.get("cross_host_os_boundary", {})
        v.add("report.contract_waiver_delta", ruc.get("status") == "operator_waived" and ruc.get("passed") is False and ruc.get("realHardwareWebAuthnVerified") is False and ruc.get("realUserConfirmationPassed") is False and ruc.get("waivedByOperator") is True and ruc.get("softwareFixture", {}).get("notRealUserConfirmation") is True and ruc.get("softwareFixture", {}).get("realHardwareWebAuthnVerified") is False)
        v.add("report.contract_cross_host_delta", chb.get("status") == "verified" and chb.get("waived") is False and chb.get("checksTotal") == 31 and chb.get("checksPassed") == 31 and chb.get("failedChecks") == [] and chb.get("exitCode") == 0 and chb.get("uids") == [501, 503])

        waiver_path = root / f"{R24_DIR}/operator-waiver-real-webauthn.md.txt"
        waiver_text = waiver_path.read_text(encoding="utf-8")
        waiver = report.get("operatorWaiver", {})
        v.add("report.waiver_file_and_copy_match", v.meta(f"{R24_DIR}/operator-waiver-real-webauthn.md.txt") == (WAIVER_BYTES, WAIVER_SHA) and waiver.get("bytes") == WAIVER_BYTES and waiver.get("sha256") == WAIVER_SHA and waiver.get("originalText") == waiver_text and waiver.get("recordPath") == f"{R24_DIR}/operator-waiver-real-webauthn.md.txt")
        v.add("report.waiver_not_claimed_passed", waiver.get("status") == "operator_waived" and waiver.get("passed") is False and waiver.get("realHardwareWebAuthnVerified") is False and waiver.get("realUserConfirmationPassed") is False and "授权豁免 M16 真实 WebAuthn 认证器要求" in waiver_text and "授权豁免 M16 真实 WebAuthn 认证器要求" in str(waiver.get("authorizationStatement", "")))
        v.add("report.contract_waiver_text_matches", ruc.get("waiverSha256") == WAIVER_SHA and ruc.get("waiverBytes") == WAIVER_BYTES and ruc.get("waiverOriginalText") == waiver_text)
        v.add("report.environment_blockers_disposition", report.get("environmentBlockers") == [] and {x.get("id"): x.get("status") for x in report.get("environmentBlockersDisposition", [])} == {"real_user_confirmation": "operator_waived", "cross_host_os_boundary": "verified"})

        closure = report.get("reviewItemClosure", [])
        item3 = next((x for x in closure if x.get("item") == 3), {})
        v.add("report.review_item3_waived_not_passed", str(item3.get("status", "")).startswith("operator_waived") and item3.get("status") not in ("verified", "passed"))
        v.add("report.review_item7_verified", next((x.get("status") for x in closure if x.get("item") == 7), None) == "verified")

        steps = report.get("fiveSteps", [])
        v.add("report.five_steps_done", len(steps) == 5 and [s.get("stepIndex") for s in steps] == list(range(5)) and all(s.get("status") == "done" and not s.get("blocker") for s in steps))
        v.add("report.five_steps_evidence_exists", all((root / p).is_file() for s in steps for p in s.get("evidence", [])))
        v.add("report.step0_waiver_note", "waived" in json.dumps(steps[0], ensure_ascii=False).lower() or "豁免" in json.dumps(steps[0], ensure_ascii=False))
        v.add("report.step1_step4_cross_host_and_step4_r20", any("cross-host" in p for p in steps[1].get("evidence", [])) and any("cross-host" in p for p in steps[4].get("evidence", [])) and any("r20-lease-fenced-mapping" in p for p in steps[4].get("evidence", [])))

        req = report.get("requiredEvidence", [])
        v.add("report.required_evidence_verified", len(req) == 4 and all(x.get("status") == "verified" for x in req) and [x.get("requirement") for x in req] == EXPECTED_REQUIRED_EVIDENCE and all((root / p).is_file() for x in req for p in x.get("evidencePaths", [])))
        v.add("report.required_evidence_cross_host_and_r20_added", f"{R24_DIR}/cross-host-checks.json" in req[1].get("evidencePaths", []) and f"{R24_DIR}/r20-lease-fenced-mapping.json" in req[2].get("evidencePaths", []))

        r20v = report.get("revision20Verification", {})
        v.add("report.revision20_verification", r20v.get("status") == "verified" and r20v.get("checksPassed") == 22 and r20v.get("checksTotal") == 22 and r20v.get("naturalLeaseFencedHit") is True and r20v.get("attempt") == 1 and r20v.get("delayMs") == 0 and r20v.get("exitCode") == 0 and r20v.get("rerunInRevision24") is False and r20v.get("mappingPath") == f"{R24_DIR}/r20-lease-fenced-mapping.json")
        v.add("report.revision20_mapping_exists", (root / f"{R24_DIR}/r20-lease-fenced-mapping.json").is_file())

        cross = report.get("crossHostOsBoundary", {})
        v.add("report.cross_host_summary", cross.get("status") == "verified" and cross.get("waived") is False and cross.get("checksTotal") == 31 and cross.get("checksPassed") == 31 and cross.get("failedChecks") == [] and cross.get("exitCode") == 0 and cross.get("identities", {}).get("agentAUid") == 501 and cross.get("identities", {}).get("agentBUid") == 503 and cross.get("identities", {}).get("distinctUids") is True)
        v.add("report.cross_host_cleanup", cross.get("cleanup", {}).get("uid503BaseRemoved") is True and cross.get("cleanup", {}).get("leftoverProcesses") == [] and cross.get("cleanup", {}).get("production9527Unchanged") is True and cross.get("cleanup", {}).get("r20ReportSha256Unchanged") == R20_REPORT_SHA)
        v.add("report.cross_host_fixture_not_real_confirmation", "fmt=none" in str(cross.get("fixtureNote", "")) and "软件" in str(cross.get("fixtureNote", "")) and "不构成真实用户确认" in str(cross.get("fixtureNote", "")))

        handoff = report.get("handoff", {})
        v.add("report.handoff_ready", handoff.get("readyForIndependentReview") is True and handoff.get("notSubmittedOrPublished") is True and handoff.get("acceptanceClaim") == "not_accepted_by_do" and handoff.get("humanAcceptanceCompleted") is False and handoff.get("readyForHumanAcceptance") is False)
        migration = report.get("migrationProbe", {})
        r19_report = load_json(root / "reports/m16-acceptance-r19.json")
        v.add("report.migration_probe_inherited", migration.get("evidence") == "evidence/m16/r19-final/12-migration.json" and (root / migration.get("evidence", "")).is_file() and migration.get("rerunInRevision24") is False and {k: v for k, v in migration.items() if k in r19_report.get("migrationProbe", {})} == r19_report.get("migrationProbe"))

        verification = report.get("revision24Verification", {})
        vr = verification.get("verificationRun", {})
        status = verification.get("status")
        v.add("report.verification_tool_matches", verification.get("tool") == VERIFY_TOOL_PATH)
        v.add("report.verification_record_consistent", status in ("pending_verification", "verified") and vr.get("readOnly") is True and ((status == "pending_verification" and vr.get("exitCode") is None and vr.get("checksTotal") is None and vr.get("checksPassed") is None) or (status == "verified" and vr.get("exitCode") == 0 and isinstance(vr.get("checksTotal"), int) and vr.get("checksPassed", 0) > 0 and vr.get("checksPassed") == vr.get("checksTotal"))))

    def traceability() -> None:
        r19_expect = {
            "01-security.json": 18,
            "02-target-switch.json": 35,
            "03-capacity.json": 7,
            "04-access.json": 30,
            "05-cli-iso.json": 24,
            "06-idempotency.json": 22,
            "07-search.json": 18,
            "08-queue-revoke.json": 23,
            "09-oauth-revoke.json": 16,
            "10-conc20.json": 23,
            "11-restart.json": 19,
        }
        for name, expected_count in r19_expect.items():
            data = load_json(root / "evidence/m16/r19-final" / name)
            v.add(f"r19.{name}.checks", data.get("ok") is True and len(data.get("checks", {})) == expected_count and all_true(data.get("checks", {})), f"{len(data.get('checks', {}))}/{expected_count}")

        r19_05 = load_json(root / "evidence/m16/r19-final/05-cli-iso.json")["results"]
        cli = r19_05["exactConcurrentCliWrite"]
        v.add("r19.cli_concurrent_idempotency", cli["distinctCallIds"] == 1 and cli["wallOverlap"] is True and cli["db"]["m16Calls"] == 1 and cli["db"]["permits"] == 1 and len(cli["db"]["attempts"]) == 1 and cli["idempotencyTable"][0]["call_id"] == "abbbccd58f06489fb895032be485693a")
        locks = r19_05["exactAdminLocksAndCalls"]["locks"]
        v.add("r19.admin_locks_observation", locks["exit"] == 0 and locks["counts"]["heldLocks"] == 1 and locks["counts"]["queued"] == 1 and len(locks["leases"]) == 1 and len(locks["leases"][0]["waiters"]) == 1 and not any("credential" in key.lower() for key in locks))
        sessions = r19_05["exactListSessions"]
        v.add("r19.list_sessions_isolated", sessions["a"]["exit"] == 0 and sessions["b"]["exit"] == 0 and set(sessions["a"]["sessions"]).isdisjoint(set(sessions["b"]["sessions"])) and len(sessions["a"]["sessions"]) == 2 and len(sessions["b"]["sessions"]) == 1)
        proc = r19_05["processIsolationAndCancel"]
        v.add("r19.process_isolation_cancel", proc["aRunningAfterCrossKill"] is True and proc["crossKill"]["code"] == "process_session_not_found" and proc["crossRead"]["code"] == "process_session_not_found" and proc["crossGetResult"]["code"] == "call_not_found" and proc["finalB"]["processFinal"]["process_state"] == "exited" and proc["finalB"]["processFinal"]["exit_code"] == 0 and proc["finalA"]["processFinal"]["process_state"] == "cancelled")

        r19_06 = load_json(root / "evidence/m16/r19-final/06-idempotency.json")["results"]
        v.add("r19.idempotency_mapping", r19_06["sameKeyCallIds"] == ["99fc8b30985d4b4087b300e7421d535a", "99fc8b30985d4b4087b300e7421d535a"] and r19_06["duplicateInsert"] == {"blocked": True, "errorType": "IntegrityError"} and r19_06["conflict"]["payload"]["code"] == "idempotency_conflict" and r19_06["mcpReadContent"] == "idem-single-write\n" and r19_06["physicalContent"] == "idem-single-write\n")
        v.add("r19.idempotency_cross_isolation", r19_06["crossConversationRead"]["payload"]["code"] == "call_not_found" and r19_06["crossConversationReadReverse"]["payload"]["code"] == "call_not_found" and r19_06["tenantBCrossReadPrimary"]["payload"]["code"] == "call_not_found" and r19_06["primaryCrossReadTenantB"]["payload"]["code"] == "call_not_found")

        r19_10 = load_json(root / "evidence/m16/r19-final/10-conc20.json")
        obs, met = r19_10["observed"], r19_10["metrics"]
        v.add("r19.conc40_metrics", obs["laneCount"] == 40 and obs["peakClientInFlight"] == 40 and obs["peakQueueQueued"] == 38 and obs["peakQueueActive"] == 9 and met["peakActiveSlots"] == 10 and met["waveWallSeconds"] == 160.244 and met["capacityRejectionCount"] == 0)
        v.add("r19.conc40_terminal_state", r19_10["finalAdmin"]["locksCounts"]["heldLocks"] == 0 and r19_10["finalAdmin"]["locksCounts"]["queued"] == 0 and r19_10["finalAdmin"]["callsCounts"]["scope"] == {"active": 0, "queued": 0} and r19_10["crossHandles"]["ownerSurvivedCross"] is True)

        r19_08 = load_json(root / "evidence/m16/r19-final/08-queue-revoke.json")["results"]
        v.add("r19.queue_revoke_unissued", r19_08["queuedSubmission"]["call_id"] == "f1ee44692fcf452bbc8eb108798d0a44" and r19_08["queuedSubmission"]["state"] == "queued" and r19_08["dispatchAttemptsAfterRevoke"] == [] and r19_08["permitCountBeforeRevoke"] == 0 and r19_08["permitCountAfterRevoke"] == 0 and r19_08["agentLog"]["callIdMatches"] == 0)
        v.add("r19.queue_revoke_terminal_and_file", r19_08["terminalQueueAfterRevoke"]["call_state"] == "failed" and r19_08["terminalQueueAfterRevoke"]["error"] == "management_revoked" and r19_08["terminalQueueAfterRevoke"]["epoch"] is None and r19_08["fileBeforeQueue"] == r19_08["fileAfterRevoke"] and r19_08["sideEffectAfterRevoke"] == [{"receipt_state": "intent", "target_after": None, "target_before": None}])
        auth = r19_08["authChecks"]
        v.add("r19.queue_revoke_auth_distinction", auth["missingIdentityCalls"]["status"] == 401 and auth["otherEligibleSubjectCall"] == {"error": "call_not_found", "status": 404} and r19_08["mcpAuthChecks"]["otherEligibleSubjectGetResult"]["code"] == "call_not_found" and r19_08["mcpAuthChecks"]["ownerAfterRevokeGetResult"]["code"] == "target_authorization_changed")

        r19_11 = load_json(root / "evidence/m16/r19-final/11-restart.json")["results"]
        v.add("r19.restart_lease_recovery", r19_11["s1"]["epochBefore"] == 1 and r19_11["s1"]["epochAfterRestart"] == 2 and r19_11["s1"]["queuedTerminal"]["state"] == "succeeded" and r19_11["s2"]["serverRestarted"] is True and r19_11["s2"]["locksAfter"]["counts"]["heldLocks"] == 0 and r19_11["s2"]["dbIntegrity"]["quickCheck"] == "ok" and r19_11["s2"]["dbIntegrity"]["foreignKeyCheck"] == [] and r19_11["s3"]["queuedTerminal"]["code"] == "target_authorization_changed")

        r20_01 = load_json(root / "evidence/m16/r20-final/01-run-summary.json")
        attempt = r20_01["attempts"][0]
        v.add("r20.run_summary", r20_01["mode"] == "run" and r20_01["naturalLeaseFencedHit"] is True and r20_01["acceptedHitAttempt"] == 1 and r20_01["attemptsRun"] == 1 and len(attempt["checks"]) == 22 and all_true(attempt["checks"]))
        r20_02 = load_json(root / "evidence/m16/r20-final/02-lease-fenced-timeline.json")
        lf = r20_02["leaseFenced"]
        v.add("r20.lease_fenced_timeline", r20_02["hit"] is True and lf["validationBeforeCommit"] is True and lf["commitBeforeDiscard"] is True and lf["discardedDetail"] == "lease_fenced" and lf["candidateResultPresent"] is False and lf["successfulResultEvents"] == 0 and lf["candidateState"] == "reconciling" and lf["candidateError"] == "device_disconnected" and r20_02["agentExecution"]["agentB"]["candidateReceiveCount"] == 0)
        r20_03 = load_json(root / "evidence/m16/r20-final/03-target-write-and-idempotency.json")
        v.add("r20.target_single_execution", r20_03["target"]["dispatch"]["dispatchCount"] == 1 and r20_03["target"]["dispatch"]["agentAReceiveCount"] == 1 and r20_03["target"]["dispatch"]["agentBReceiveCount"] == 0 and r20_03["target"]["lease"]["heldAtPublish"] is True and r20_03["target"]["lease"]["releasedOnEpoch1"] is True and r20_03["target"]["lease"]["releasedBeforeEpoch2Commit"] is True and r20_03["target"]["finalFile"]["matchesMarker"] is True and r20_03["idempotency"]["differentContentSameKey"]["payload"]["code"] == "idempotency_conflict" and r20_03["crossConversationLookup"]["crossConversationDenied"] is True)
        r20_04 = load_json(root / "evidence/m16/r20-final/04-lanes-overlap.json")
        v.add("r20.lanes_overlap", r20_04["laneCount"] == 8 and r20_04["overlap"]["lanePeakInFlight"] == 8 and r20_04["overlap"]["atEpochCommitCount"] == 5 and r20_04["recovery"]["count"] == 2 and r20_04["recovery"]["allSucceeded"] is True and r20_04["recovery"]["unknownWritesNotReplayed"] is True and r20_04["recovery"]["unknownWrites"] == [] and r20_04["recovery"]["writeReplay"] is False and len(r20_04["initialFailures"]) == 2 and all_true(r20_04["checks"]))
        r20_05 = load_json(root / "evidence/m16/r20-final/05-db-readonly.json")
        d5 = r20_05["derived"]
        v.add("r20.db_readonly_terminal", r20_05["readOnly"] is True and r20_05["databaseFileCopied"] is False and d5["targetDispatchAttemptCount"] == 1 and d5["targetSideEffectCount"] == 1 and d5["candidateSideEffectCount"] == 0 and d5["epoch1EndedBeforeEpoch2Commit"] is True and d5["targetLeaseReleasedBeforeEpoch2Commit"] is True and d5["nonTerminalLeases"] == [] and d5["nonTerminalQueue"] == [])
        r20_06 = load_json(root / "evidence/m16/r20-final/06-cleanup-and-scope.json")
        v.add("r20.cleanup_and_scope", all(x["exit"] == 0 for x in r20_06["processExits"]) and r20_06["postRunChecks"]["verifiedEmpty"] is True and all(not r20_06["residual"][k] for k in ("activeProcesses", "listeningSockets", "nonTerminalLeases", "nonTerminalQueue", "activeWorkspaceLeases")) and r20_06["scopeBoundary"]["productSourceModifiedFromCheckpoint"] == [] and r20_06["scopeBoundary"]["sourceBuildShaBeforeAndAfter"] == BUILD_SHA)
        r20_00 = load_json(root / "evidence/m16/r20-final/00-command.json")
        v.add("r20.command_record", r20_00["exitCode"] == 0 and r20_00["sourceBuildSha"] == BUILD_SHA and r20_00["formalRunOutcome"]["checksPassed"] == 22 and r20_00["formalRunOutcome"]["checksTotal"] == 22)

        mapping = load_json(root / f"{R24_DIR}/r20-lease-fenced-mapping.json")
        v.add("r24.r20_mapping_schema", mapping.get("requirementId") == REQ_ID and mapping.get("revision") == REVISION and mapping.get("sourceRun", {}).get("revision") == 20 and mapping.get("sourceRun", {}).get("exitCode") == 0 and mapping.get("sourceRun", {}).get("checksPassed") == 22 and mapping.get("sourceRun", {}).get("sourceBuildSha") == BUILD_SHA)
        m_t = mapping.get("targetWrite", {})
        m_c = mapping.get("fencedCandidate", {})
        v.add("r24.r20_mapping_ids", m_t.get("callId") == "044926ad6d1543a4aaf1e59203cef0fa" and m_t.get("messageId") == "9730d4e569714cc482411d413effa811" and m_t.get("requestId") == "097eee8c77ca47c6a07a161a6d9d9381" and m_c.get("callId") == "b2e554b770e64051bd34a9578b2b019f" and m_c.get("messageId") == "83b2067df82d4ae0bb53cac9c4b3d00c" and m_c.get("requestId") == "8fcf34a36d54427ba542b5c19c68320f")
        v.add("r24.r20_mapping_epoch_timing", m_c.get("validationEpoch") == 1 and m_c.get("validationAt") == 1797795870.894463 and m_c.get("epoch2CommitWall") == 1797795870.907443 and m_c.get("discardedAt") == 1797795870.926734 and m_c.get("discardedReason") == "lease_fenced" and m_c.get("validationBeforeCommit") is True and m_c.get("commitBeforeDiscard") is True)
        v.add("r24.r20_mapping_side_effects_and_terminal", m_t.get("dispatchCount") == 1 and m_t.get("agentAReceiveCount") == 1 and m_t.get("agentBReceiveCount") == 0 and m_t.get("sideEffectCount") == 1 and m_t.get("afterSha256") == r20_03["target"]["finalFile"]["sha256"] and m_c.get("candidateState") == "reconciling" and m_c.get("candidateError") == "device_disconnected" and m_c.get("candidateResultPresent") is False and m_c.get("successfulResultEvents") == 0 and m_c.get("candidateSideEffectCount") == 0 and m_c.get("candidateAgentAReceiveCount") == 1 and m_c.get("candidateAgentBReceiveCount") == 0)
        v.add("r24.r20_mapping_cleanup_and_limits", mapping.get("cleanup", {}).get("postRunVerifiedEmpty") is True and mapping.get("cleanup", {}).get("scopeBoundary", {}).get("productSourceModifiedFromCheckpoint") == [] and mapping.get("dbReadOnlyObservation", {}).get("nonTerminalLeases") == [] and mapping.get("dbReadOnlyObservation", {}).get("nonTerminalQueue") == [] and any("统计保证" in x for x in mapping.get("limits", [])) and any("exactly-once" in x for x in mapping.get("limits", [])))
        v.add("r24.r20_mapping_inherited_files_unchanged", all(v.meta(item["path"]) == (item["bytes"], item["sha256"]) for item in mapping.get("inheritedFiles", [])))

    def cross_host_checks() -> None:
        result_path = root / f"{R24_DIR}/cross-host-result.json"
        checks_path = root / f"{R24_DIR}/cross-host-checks.json"
        prov_path = root / f"{R24_DIR}/cross-host-provenance.json"
        v.add("cross_host.files_exist", result_path.is_file() and checks_path.is_file() and prov_path.is_file())
        result = load_json(result_path)
        checks = load_json(checks_path)
        prov = load_json(prov_path)
        v.add("cross_host.result_projection_metadata", result.get("schema") == "m16-r24-cross-host-result-projection-v1" and result.get("projectionOf", {}).get("bytes") == CROSS_RESULT_BYTES and result.get("projectionOf", {}).get("sha256") == CROSS_RESULT_SHA and result.get("summarySha256") == CROSS_SUMMARY_SHA and result.get("rootResultSha256") == CROSS_ROOT_SHA)
        v.add("cross_host.result_31_of_31", result.get("ok") is True and result.get("checksTotal") == 31 and result.get("checksPassed") == 31 and result.get("failedChecks") == [] and result.get("recordedExitCode") == 0 and result.get("popup", {}).get("rc") == 0)
        v.add("cross_host.result_cleanup", result.get("cleanup", {}).get("uid503BaseRemoved") is True and result.get("cleanup", {}).get("leftoverProcesses") == [] and result.get("cleanup", {}).get("production9527Unchanged") is True and result.get("cleanup", {}).get("r20ReportSha256Unchanged") == R20_REPORT_SHA)
        v.add("cross_host.result_disposition", result.get("r24Disposition", {}).get("crossHostOsBoundary") == "verified" and result.get("r24Disposition", {}).get("crossHostWaived") is False and result.get("r24Disposition", {}).get("realUserConfirmation") == "operator_waived" and result.get("r24Disposition", {}).get("realHardwareWebAuthnVerified") is False and result.get("redacted") is True)

        v.add("cross_host.checks_31_true", checks.get("ok") is True and checks.get("checksTotal") == 31 and checks.get("checksPassed") == 31 and checks.get("failedChecks") == [] and checks.get("recordedExitCode") == 0 and set(checks.get("checks", {})) == EXPECTED_CROSS_HOST_CHECKS and all_true(checks.get("checks", {})))
        ids = checks.get("identities", {})
        v.add("cross_host.identities_uid501_503", ids.get("agentA", {}).get("uid") == 501 and ids.get("agentB", {}).get("uid") == 503 and ids.get("agentB", {}).get("gid") == 20 and ids.get("distinctUids") is True and ids.get("distinctDevices") is True and ids.get("distinctWorkspaces") is True)
        v.add("cross_host.identity_no_private_fields", "hostUser" not in ids.get("agentA", {}) and "hostUser" not in ids.get("agentB", {}) and ids.get("agentA", {}).get("hostSpace") == "uid501-host" and ids.get("agentB", {}).get("hostSpace") == "uid503-host")

        ob = checks.get("osBoundary", {})
        a = ob.get("directOsAtoB", {})
        b = ob.get("directOsBtoA", {})
        v.add("cross_host.direct_os_denied_both_directions", a.get("probeUid") == 501 and a.get("peerFilesystemAndSignals") == "DENIED" and peer_denied(a.get("results", {})) and b.get("probeUid") == 503 and b.get("peerFilesystemAndSignals") == "DENIED" and peer_denied(b.get("results", {})))
        sa = ob.get("agentSandboxAtoB", {})
        sb = ob.get("agentSandboxBtoA", {})
        v.add("cross_host.agent_sandbox_denied_both_directions", sa.get("euid") == 501 and sa.get("allPeerAndNetworkChecks") == "DENIED" and sa.get("ownSeedOk") is True and all(value == "DENIED" for key, value in extract_probe_map(sa.get("results", {})).items()) and sb.get("euid") == 503 and sb.get("allPeerAndNetworkChecks") == "DENIED" and sb.get("ownSeedOk") is True and all(value == "DENIED" for key, value in extract_probe_map(sb.get("results", {})).items()))

        mcp = checks.get("mcpBoundaries", {})
        pb = mcp.get("productBoundaries", {})
        ph = mcp.get("processHandleBoundaries", {})
        v.add("cross_host.mcp_product_boundaries", pb.get("aReadsBPrivate", {}).get("code") == "not_found" and pb.get("bReadsAPrivate", {}).get("code") == "not_found" and pb.get("aCrossTargetRead", {}).get("code") == "target_mismatch" and pb.get("aCrossTargetExec", {}).get("code") == "target_mismatch" and pb.get("bCrossTargetRead", {}).get("code") == "target_mismatch" and pb.get("bCrossTargetWrite", {}).get("code") == "target_mismatch" and pb.get("aAbsolutePath", {}).get("code") == "invalid_path" and pb.get("aParentPath", {}).get("code") == "invalid_path")
        v.add("cross_host.process_handle_boundaries", ph.get("bKillCrossTarget", {}).get("code") == "target_mismatch" and ph.get("bReadCrossTarget", {}).get("code") == "target_mismatch" and ph.get("bReadWrongDevice", {}).get("code") == "process_session_not_found" and ph.get("ownerKill", {}).get("code") == "process_cancelled" and ph.get("ownerKill", {}).get("processState") == "cancelled" and ph.get("ownerKill", {}).get("groupGone") is True)

        cleanup = checks.get("cleanup", {})
        v.add("cross_host.cleanup_checks", cleanup.get("cleanupComplete") is True and cleanup.get("uid503BaseRemoved") is True and cleanup.get("leftoverProcesses") == [] and cleanup.get("leftoverProcessesCount") == 0 and cleanup.get("production9527Unchanged") is True and cleanup.get("production9527Endpoint") == "127.0.0.1:9527" and cleanup.get("r20ReportSha256Unchanged") == R20_REPORT_SHA and cleanup.get("deviceBStatusAfterStop") == "offline" and cleanup.get("listenerStopped") is True)
        v.add("cross_host.fixture_marked_software", checks.get("targetConfirmationFixture") == "software-webauthn-fmt-none-unverified" and ("非真实用户确认" in str(checks.get("fixtureScopeNote", "")) or "不是真实用户确认" in str(checks.get("fixtureScopeNote", ""))))
        v.add("cross_host.fixture_not_hardware", "未经真实硬件认证器验证" in str(checks.get("fixtureScopeNote", "")))
        prov_build = checks.get("sourceBuildProvenance", {})
        v.add("cross_host.source_build_matches", prov_build.get("workspaceBuildShaAtRevision24") == BUILD_SHA and prov_build.get("r20SourceBuildSha") == BUILD_SHA and prov_build.get("matches") is True and prov_build.get("rawSummaryRecordsBuildSha") is False)
        red = checks.get("redaction", {})
        v.add("cross_host.projection_redaction_flags", red.get("containsTokensOrCredentials") is False and red.get("containsLiveDatabase") is False and red.get("containsAbsoluteUserPaths") is False and red.get("containsOsUsernames") is False and red.get("containsRawStdoutStderr") is False and red.get("onlyWhitelistedFields") is True)
        v.add("cross_host.projection_keys_clean", not (collect_keys(result) & FORBIDDEN_PROJECTION_KEYS) and not (collect_keys(checks) & FORBIDDEN_PROJECTION_KEYS) and not (collect_keys(prov) & FORBIDDEN_PROJECTION_KEYS))

        items = {item.get("id"): item for item in prov.get("items", [])}
        required_items = {"operator-waiver", "cross-host-result", "cross-host-checks", "cross-host-root-result", "cross-host-request", "cross-host-scripts", "cross-host-raw-script-output"}
        v.add("cross_host.provenance_kinds", required_items.issubset(set(items)))
        v.add("cross_host.provenance_fields", all(isinstance(item.get("sourceArtifacts"), list) and item["sourceArtifacts"] and all(all(k in src for k in ("name", "bytes", "sha256")) for src in item["sourceArtifacts"]) and "copyMode" in item and "redacted" in item and "destinationPath" in item for item in items.values()))
        waiver_item = items.get("operator-waiver", {})
        v.add("cross_host.provenance_waiver", waiver_item.get("copyMode") == "verbatim" and waiver_item.get("redacted") is False and waiver_item.get("sourceArtifacts", [{}])[0].get("sha256") == WAIVER_SHA and waiver_item.get("sourceArtifacts", [{}])[0].get("bytes") == WAIVER_BYTES and waiver_item.get("destinationPath") == f"{R24_DIR}/operator-waiver-real-webauthn.md.txt" and waiver_item.get("destinationBytes") == WAIVER_BYTES and waiver_item.get("destinationSha256") == WAIVER_SHA)
        result_item = items.get("cross-host-result", {})
        v.add("cross_host.provenance_result", result_item.get("copyMode") == "sanitized_projection" and result_item.get("redacted") is True and result_item.get("sourceArtifacts", [{}])[0].get("sha256") == CROSS_RESULT_SHA and result_item.get("sourceArtifacts", [{}])[0].get("bytes") == CROSS_RESULT_BYTES and result_item.get("destinationPath") == f"{R24_DIR}/cross-host-result.json" and v.meta(f"{R24_DIR}/cross-host-result.json") == (result_item.get("destinationBytes"), result_item.get("destinationSha256")))

        for item_id in ("cross-host-root-result", "cross-host-request", "cross-host-scripts", "cross-host-raw-script-output"):
            v.add(f"cross_host.provenance_not_copied.{item_id}", items.get(item_id, {}).get("destinationPath") is None and bool(items.get(item_id, {}).get("exclusionReason")) and items.get(item_id, {}).get("redacted") is True)
        for item in items.values():
            dest = item.get("destinationPath")
            if dest:
                v.add(f"cross_host.provenance_destination.{dest}", v.meta(dest) == (item.get("destinationBytes"), item.get("destinationSha256")), f"{v.meta(dest)}")
        v.add("cross_host.provenance_privacy_flags", all(value is True for key, value in prov.get("projectionPrivacy", {}).items() if key.endswith("ReadOnly")) and all(value is False for key, value in prov.get("projectionPrivacy", {}).items() if key not in ("sourceFilesReadOnly",)))

        if v.closure_dir is not None:
            raw_specs = {
                "m16-operator-waiver-real-webauthn.md": (WAIVER_BYTES, WAIVER_SHA),
                "os-boundary-attempt/cross-host-result.json": (CROSS_RESULT_BYTES, CROSS_RESULT_SHA),
                "os-boundary-attempt/cross-host-3f94581e/summary.json": (CROSS_SUMMARY_BYTES, CROSS_SUMMARY_SHA),
                "os-boundary-attempt/cross-host-3f94581e/root-result.json": (CROSS_ROOT_BYTES, CROSS_ROOT_SHA),
                "os-boundary-attempt/cross-host-3f94581e/request.json": (CROSS_REQUEST_BYTES, CROSS_REQUEST_SHA),
                "os-boundary-attempt/cross-host-3f94581e/osascript.stdout.txt": (1164, "0fed083b549086ecf7bd78ef01134a2545f05deae54bcd80e25c216bf0cb2e7e"),
                "os-boundary-attempt/cross-host-3f94581e/osascript.stderr.txt": (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                "os-boundary-attempt/cross_host_probe.py": (55348, "bf92f31450a2b9b05e03b8e4a02d1e06f930f7dee27edc9b5f81ba1bcc7cc2b7"),
                "os-boundary-attempt/root_prepare_uid503.py": (25313, "e51b2107fbb0c6e203e99c50b5b970d83ae8284fdbff32262276fe48b77d6a2f"),
            }
            for rel, expected in raw_specs.items():
                path = v.closure_dir / rel
                v.add(f"cross_host.raw_source.{rel}", path.is_file() and (path.stat().st_size, sha256_file(path)) == expected)
            raw_summary = load_json(v.closure_dir / "os-boundary-attempt/cross-host-3f94581e/summary.json")
            raw_root = load_json(v.closure_dir / "os-boundary-attempt/cross-host-3f94581e/root-result.json")
            raw_result = load_json(v.closure_dir / "os-boundary-attempt/cross-host-result.json")
            v.add("cross_host.raw_31_checks", raw_summary.get("ok") is True and set(raw_summary.get("checks", {})) == EXPECTED_CROSS_HOST_CHECKS and all_true(raw_summary.get("checks", {})) and raw_result.get("checksPassed") == 31 and raw_result.get("failedChecks") == [])
            v.add("cross_host.raw_os_boundary_matches_projection", peer_denied(raw_summary["results"]["directOsProbeAtoB"]) and peer_denied(raw_root["directOsProbeBToA"]["parsed"]) and checks["osBoundary"]["directOsAtoB"]["probeUid"] == raw_summary["results"]["directOsProbeAtoB"]["uid"] and checks["osBoundary"]["directOsBtoA"]["probeUid"] == raw_root["directOsProbeBToA"]["parsed"]["euid"] and checks["osBoundary"]["agentSandboxAtoB"]["euid"] == raw_summary["results"]["osBoundaryAtoB"]["parsed"]["euid"] and checks["osBoundary"]["agentSandboxBtoA"]["euid"] == raw_summary["results"]["osBoundaryBtoA"]["parsed"]["euid"])
            raw_product = {k: raw_summary["results"]["productBoundaries"][k]["payload"].get("code") for k in checks["mcpBoundaries"]["productBoundaries"]}
            proj_product = {k: checks["mcpBoundaries"]["productBoundaries"][k].get("code") for k in checks["mcpBoundaries"]["productBoundaries"]}
            v.add("cross_host.raw_mcp_boundaries_match_projection", raw_product == proj_product)
            raw_handle = raw_summary["results"]["processHandleBoundaries"]
            v.add("cross_host.raw_process_boundaries_match_projection", checks["mcpBoundaries"]["processHandleBoundaries"]["bKillCrossTarget"]["code"] == raw_handle["bKillCrossTarget"]["payload"].get("code") and checks["mcpBoundaries"]["processHandleBoundaries"]["bReadCrossTarget"]["code"] == raw_handle["bReadCrossTarget"]["payload"].get("code") and checks["mcpBoundaries"]["processHandleBoundaries"]["bReadWrongDevice"]["code"] == raw_handle["bReadWrongDevice"]["payload"].get("code") and checks["mcpBoundaries"]["processHandleBoundaries"]["ownerKill"]["code"] == raw_handle["ownerKill"]["payload"].get("code"))
            v.add("cross_host.raw_cleanup_matches_projection", raw_summary["results"]["cleanupB"]["baseRemoved"] is True and raw_summary["results"]["cleanupB"]["leftoverProcesses"] == [] and raw_summary.get("production9527Before") == raw_summary.get("production9527After") and raw_result.get("cleanup", {}).get("r20ReportSha256Unchanged") == R20_REPORT_SHA and raw_summary["contexts"]["a"]["confirmationFixture"] == checks["targetConfirmationFixture"])
            v.add("cross_host.raw_waiver_matches_copy", (v.closure_dir / "m16-operator-waiver-real-webauthn.md").read_bytes() == (root / f"{R24_DIR}/operator-waiver-real-webauthn.md.txt").read_bytes())

    def sanitization() -> None:
        paths = [p for p in (root / R24_DIR).rglob("*") if p.is_file()] + [root / REPORT_PATH]
        bad: list[str] = []
        for path in paths:
            if path.suffix.lower() in (".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12"):
                bad.append(f"forbidden_file:{path.name}")
            text = path.read_text(encoding="utf-8", errors="replace")
            if any(marker in text for marker in FORBIDDEN_ABS_MARKERS):
                bad.append(f"absolute_private_path:{path.name}")
            if '"hostUser"' in text:
                bad.append(f"host_user_label:{path.name}")
            for pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    bad.append(f"secret_pattern:{path.name}:{pattern.pattern[:30]}")
            if "agentCredential" in text or "pairingB" in text or "grantId" in text:
                bad.append(f"credential_field:{path.name}")
        v.add("sanitization.no_secret_values_live_paths_or_db", not bad, str(bad[:8]))

        cross_texts = [
            (root / f"{R24_DIR}/cross-host-result.json").read_text(encoding="utf-8"),
            (root / f"{R24_DIR}/cross-host-checks.json").read_text(encoding="utf-8"),
            (root / f"{R24_DIR}/cross-host-provenance.json").read_text(encoding="utf-8"),
        ]
        v.add("sanitization.cross_host_no_raw_credentials_or_stdout", not any(k in text for text in cross_texts for k in ("agentCredential", "pairingB", "grantId", "accessToken", "refreshToken", "clientSecret", "rawStdout", "rawStderr", "hostUser")))

        tool_texts = [(root / BUILD_TOOL_PATH).read_text(encoding="utf-8"), (root / VERIFY_TOOL_PATH).read_text(encoding="utf-8")]
        v.add("sanitization.tools_no_private_paths", not any(any(marker in text for marker in FORBIDDEN_ABS_MARKERS) for text in tool_texts))
        v.add("sanitization.no_claim_true_hardware_verified", not any(('"realHardwareWebAuthnVerified": true' in p.read_text(encoding="utf-8")) or ('"realUserConfirmationPassed": true' in p.read_text(encoding="utf-8")) for p in paths))

    v.section("baseline", baseline)
    v.section("index", index_checks)
    v.section("report", report_checks)
    v.section("traceability", traceability)
    v.section("cross_host", cross_host_checks)
    v.section("sanitization", sanitization)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only M16 revision 24 evidence consistency verifier")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]), help="repository root")
    parser.add_argument("--closure-dir", default=None, help="optional local directory with the raw closure-1220 evidence for independent recomputation")
    args = parser.parse_args()
    verifier = Verifier(Path(args.root).resolve(), Path(args.closure_dir).resolve() if args.closure_dir else None)
    verify(verifier)
    failed = [item for item in verifier.checks if not item["ok"]]
    result = {
        "ok": not failed,
        "requirementId": REQ_ID,
        "revision": REVISION,
        "checksTotal": len(verifier.checks),
        "checksPassed": len(verifier.checks) - len(failed),
        "failedChecks": failed,
        "warnings": verifier.warnings,
        "readOnly": True,
        "closureRawVerified": args.closure_dir is not None,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
