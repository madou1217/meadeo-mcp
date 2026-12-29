#!/usr/bin/env python3
"""Read-only consistency verifier for M16 revision 23 evidence."""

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
REVISION = 23
CHECKPOINT = "7d7abf044cb3646d0045a9db32a714f170cb15f4"
CHECKPOINT_TREE = "567cbd9faf3339e2db81b3637250e77af1eee44f"
PRIOR_CHECKPOINT = "9149e39dd51d3ffaa25abb4452cb1a3f67b55ab6"
SHARED_HEAD = "75d60feaa047e3c5bd90d552a229f6a042340d00"
M6_COMMIT = "84e3793cf2a1e6a2fcf6eaaf9c091e665a188cf0"
BUILD_SHA = "54f2cacec673e0598821926cb2352b588888452330e46d09684dbab63589d85a"

WAIVER_SHA = "057bf5acb327b9131e6edb66b61828f5eeb029f5604264091150d509b1df22b5"
WAIVER_BYTES = 1433
CROSS_RESULT_SHA = "831f7831cbcdbf715ddf2fa8d4a12b1f554f2f10461f88c66094030e6f1fa3f5"
CROSS_SUMMARY_SHA = "8908cd8b5baddd5d82d35daabf66efc766dc9814f68e33e60911f5ea1d1a6c5a"
CROSS_ROOT_SHA = "6111b0420d16328509d903a7e063beda8d0752165accd4ffcd7413018281a917"
R19_REPORT_SHA = "d823159eb2e269970b8d693fee42d62864de5d2e6fd8499858c4cdaafa57a81c"
R19_INDEX_SHA = "da1f0bc4fbd4dd4f885796ff7e28f934b538aa870ba9c88ce7085a2a42b67377"
R20_REPORT_SHA = "9807e94c0f4d89a9f20c881eee2f0583c9c011d0a2663ad4b0e19dbfbe8eba17"
R20_INDEX_SHA = "b666c858a8d2d4358db5bb2208d90a882869ebd0c72dadd14a12be73ac25315c"
R19_SNAPSHOT_SHA = "6188ea1359e20b0ed8f79125f846931d693cbe023a93c4cd45bf51ea948b4662"
R20_SNAPSHOT_SHA = "041a5841d5d6a940a8f26da8ff3addb924f1c747864eb809844bc59ca0696541"
R20_PROBE_SHA = "2b8a4db2cd6b2a5bea6d0fee57937783840e0d26f8a430ea8eb49bbf8aaa209a"

R23_DIR = "evidence/m16/r23-final"
INDEX_PATH = f"{R23_DIR}/index.json"
REPORT_PATH = "reports/m16-acceptance-r23.json"
TOOL_PATH = "tools/m16/verify_r23_evidence.py"
R19_INDEX_PATH = "evidence/m16/r19-final/index.json"
R20_INDEX_PATH = "evidence/m16/r20-final/index.json"

EXPECTED_PRIOR_CHANGED_PATHS = sorted(
    [
        "evidence/m16/r20-final/00-command.json",
        "evidence/m16/r20-final/01-run-summary.json",
        "evidence/m16/r20-final/02-lease-fenced-timeline.json",
        "evidence/m16/r20-final/03-target-write-and-idempotency.json",
        "evidence/m16/r20-final/04-lanes-overlap.json",
        "evidence/m16/r20-final/05-db-readonly.json",
        "evidence/m16/r20-final/06-cleanup-and-scope.json",
        "evidence/m16/r20-final/07-server-events.ndjson",
        "evidence/m16/r20-final/08-agent-a-events.ndjson",
        "evidence/m16/r20-final/09-agent-b-events.ndjson",
        "evidence/m16/r20-final/10-diagnostics-not-acceptance.json",
        "evidence/m16/r20-final/index.json",
        "evidence/m16/r20-final/source-snapshot.json",
        "reports/m16-acceptance-r20.json",
        "tools/m16/probe_lease_fenced_takeover.py",
    ]
)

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

EXPECTED_PRESERVED = {
    "reports/m16-acceptance-r19.json": (46677, R19_REPORT_SHA),
    "evidence/m16/r19-final/index.json": (38279, R19_INDEX_SHA),
    "evidence/m16/r19-final/source-snapshot.json": (7229, R19_SNAPSHOT_SHA),
    "reports/m16-acceptance-r20.json": (36911, R20_REPORT_SHA),
    "evidence/m16/r20-final/index.json": (11916, R20_INDEX_SHA),
    "evidence/m16/r20-final/source-snapshot.json": (3118, R20_SNAPSHOT_SHA),
    "tools/m16/probe_lease_fenced_takeover.py": (78064, R20_PROBE_SHA),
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


def build_sha256(root: Path) -> tuple[str, int]:
    package = root / "meadeo_mcp"
    sources = sorted([*package.glob("*.py"), *package.glob("server/*.py")])
    digest = hashlib.sha256()
    for source in sources:
        data = source.read_bytes()
        digest.update(source.relative_to(package).as_posix().encode() + b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest(), len(sources)


class Verifier:
    def __init__(self, root: Path) -> None:
        self.root = root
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
        proc = self.git("check-ignore", "--no-index", "-q", rel, check=False)
        return proc.returncode == 0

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
        checkpoint = v.checkpoint_entries()
        work = v.worktree_entries()
        missing = sorted(set(checkpoint) - set(work))
        extra = sorted(set(work) - set(checkpoint))
        modified = sorted(path for path in set(checkpoint) & set(work) if checkpoint[path] != work[path])
        v.add("baseline.checkpoint_path_count", len(checkpoint) == 344, str(len(checkpoint)))
        v.add("baseline.no_missing_checkpoint_paths", not missing, str(missing[:10]))
        v.add("baseline.no_modified_checkpoint_paths", not modified, str(modified[:10]))

        index = load_json(root / INDEX_PATH)
        allowed_extra = {"reports/local-final-public.json", INDEX_PATH, REPORT_PATH}
        for item in index.get("artifacts", []):
            if item.get("origin") == "r23" or item.get("path") == TOOL_PATH:
                allowed_extra.add(item.get("path"))
        allowed_extra.add(TOOL_PATH)
        unexpected = sorted(set(extra) - allowed_extra)
        v.add("baseline.no_unexpected_extra_paths", not unexpected, str(unexpected[:10]))
        v.add("baseline.no_added_unit_tests", not any(p.startswith("tests/") or "/test_" in f"/{p}" for p in extra), str(extra[:10]))

        prior_available = v.git("cat-file", "-e", f"{PRIOR_CHECKPOINT}^{{commit}}", check=False).returncode == 0
        if prior_available:
            changed = sorted(v.git("diff", "--name-only", PRIOR_CHECKPOINT, CHECKPOINT).stdout.decode().splitlines())
            v.add("baseline.prior_9149_to_7d7_scope", changed == EXPECTED_PRIOR_CHANGED_PATHS, f"changed={changed[:20]}")
            v.add("baseline.prior_delta_product_source_unchanged", not any(p.startswith("meadeo_mcp/") or p == "meadeo.py" for p in changed))
        else:
            v.warnings.append("prior checkpoint 9149 not present in this git object store; diff check skipped")

        build, count = build_sha256(root)
        r20_snapshot = load_json(root / "evidence/m16/r20-final/source-snapshot.json")
        v.add("baseline.build_sha_matches", build == BUILD_SHA, build)
        v.add("baseline.python_source_count", count == 63, str(count))
        v.add("baseline.r20_snapshot_matches", r20_snapshot.get("workingBuildSha") == BUILD_SHA, str(r20_snapshot.get("workingBuildSha")))

        for rel, (size, digest) in EXPECTED_PRESERVED.items():
            actual = v.meta(rel)
            v.add(f"baseline.preserved.{rel}", actual == (size, digest), f"{actual} != {(size, digest)}")
        for idx_rel in (R19_INDEX_PATH, R20_INDEX_PATH):
            idx = load_json(root / idx_rel)
            good = True
            bad: list[str] = []
            for group in ("artifacts", "tools"):
                for item in idx.get(group, []):
                    try:
                        actual = v.meta(item["path"])
                        if actual != (item["bytes"], item["sha256"]):
                            good = False
                            bad.append(item["path"])
                    except FileNotFoundError:
                        good = False
                        bad.append(item["path"])
            v.add(f"baseline.{idx_rel}.entries_verified", good, str(bad[:5]))

        cp = load_json(root / f"{R23_DIR}/checkpoint-verification.json")
        v.add("baseline.checkpoint_verification_matches", cp.get("inputCheckpoint") == CHECKPOINT and cp.get("inputCheckpointTree") == CHECKPOINT_TREE and cp.get("checkpointPathCount") == 344 and cp.get("unchangedPathCount") == 344 and cp.get("modifiedPathCount") == 0 and cp.get("missingPathCount") == 0 and cp.get("modeChangedPathCount") == 0)
        v.add("baseline.checkpoint_verification_build", cp.get("productSource", {}).get("buildSha") == BUILD_SHA)
        snapshot = load_json(root / f"{R23_DIR}/source-snapshot.json")
        v.add("baseline.source_snapshot_matches", snapshot.get("inputCheckpoint") == CHECKPOINT and snapshot.get("workingBuildSha") == BUILD_SHA and snapshot.get("buildShaMatches") is True and snapshot.get("pythonSourceCount") == 63)

    def index_checks() -> None:
        index_path = root / INDEX_PATH
        v.add("index.exists", index_path.is_file())
        v.add("index.not_ignored", not v.is_ignored(INDEX_PATH))
        index = load_json(index_path)
        artifacts = index.get("artifacts", [])
        v.add("index.schema", index.get("schema") == "m16-evidence-index-v3" and index.get("revision") == REVISION and index.get("inputCheckpoint") == CHECKPOINT)
        paths = [item.get("path") for item in artifacts]
        v.add("index.no_duplicate_paths", len(paths) == len(set(paths)), str(len(paths) - len(set(paths))))
        v.add("index.does_not_list_itself", INDEX_PATH not in paths)
        v.add("index.does_not_list_r23_report_digest", REPORT_PATH not in paths)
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

        required_paths = {
            "reports/m16-acceptance-r19.json",
            "reports/m16-acceptance-r20.json",
            R19_INDEX_PATH,
            R20_INDEX_PATH,
            f"{R23_DIR}/operator-waiver-real-webauthn.md",
            f"{R23_DIR}/contract-delta.json",
            f"{R23_DIR}/cross-host-result.json",
            f"{R23_DIR}/cross-host-checks.json",
            f"{R23_DIR}/cross-host-provenance.json",
            f"{R23_DIR}/checkpoint-verification.json",
            f"{R23_DIR}/source-snapshot.json",
            TOOL_PATH,
        }
        v.add("index.required_paths_present", required_paths.issubset(set(paths)), str(sorted(required_paths - set(paths))))

        r19_index = load_json(root / R19_INDEX_PATH)
        r20_index = load_json(root / R20_INDEX_PATH)
        required_paths |= {a["path"] for a in r19_index["artifacts"]}
        required_paths |= {a["path"] for a in r19_index["tools"]}
        required_paths |= {a["path"] for a in r20_index["artifacts"]}
        required_paths |= {a["path"] for a in r20_index["tools"]}
        v.add("index.lists_r19_r20_existing_artifacts", required_paths.issubset(set(paths)), str(sorted(required_paths - set(paths))[:8]))

        r23_files = {
            p.relative_to(root).as_posix()
            for p in (root / R23_DIR).rglob("*")
            if p.is_file() and p.name != "index.json"
        }
        v.add("index.lists_every_r23_evidence_file", r23_files.issubset(set(paths)), str(sorted(r23_files - set(paths))))
        v.add("index.summary_count_matches", index.get("summary", {}).get("artifactCount") == len(artifacts), f"{index.get('summary', {}).get('artifactCount')} != {len(artifacts)}")
        reports = {item.get("path"): item for item in index.get("relatedReports", [])}
        v.add("index.r23_report_referenced_without_digest", REPORT_PATH in reports and reports[REPORT_PATH].get("digest") is None and bool(reports[REPORT_PATH].get("digestOmittedReason")))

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
        v.add("report.input_matches_checkpoint", inp.get("checkpoint") == CHECKPOINT and inp.get("checkpointTree") == CHECKPOINT_TREE and inp.get("checkpointPathCount") == 344 and inp.get("unchangedPathCount") == 344 and inp.get("modifiedPathCount") == 0 and inp.get("missingPathCount") == 0 and inp.get("modeChangedPathCount") == 0 and inp.get("sourceBuildSha") == BUILD_SHA and inp.get("r20SourceBuildSha") == BUILD_SHA and inp.get("priorToCurrentChangedPaths") == 15 and inp.get("priorToCurrentProductSourceChanged") is False)

        contract = load_json(root / f"{R23_DIR}/contract-delta.json")
        orig = contract.get("preservedOriginalContract", {})
        cmds = orig.get("commands", [])
        v.add("report.contract_commands_preserved", len(cmds) == 4 and [c.get("command") for c in cmds] == EXPECTED_COMMANDS and all(c.get("availability") == "planned" and c.get("executed") is False and bool(c.get("expect")) for c in cmds))
        v.add("report.contract_required_evidence_preserved", orig.get("requiredEvidence") == EXPECTED_REQUIRED_EVIDENCE)
        v.add("report.contract_review_checks_preserved", orig.get("reviewChecks") == EXPECTED_REVIEW_CHECKS)
        delta = contract.get("contractDelta", {})
        ruc = delta.get("real_user_confirmation", {})
        chb = delta.get("cross_host_os_boundary", {})
        v.add("report.contract_waiver_delta", ruc.get("status") == "operator_waived" and ruc.get("passed") is False and ruc.get("realHardwareWebAuthnVerified") is False and ruc.get("waivedByOperator") is True and ruc.get("softwareFixture", {}).get("notRealUserConfirmation") is True)
        v.add("report.contract_cross_host_delta", chb.get("status") == "verified" and chb.get("waived") is False and chb.get("checksTotal") == 31 and chb.get("checksPassed") == 31 and chb.get("failedChecks") == [] and chb.get("exitCode") == 0)

        waiver_path = root / f"{R23_DIR}/operator-waiver-real-webauthn.md"
        waiver_text = waiver_path.read_text(encoding="utf-8")
        waiver = report.get("operatorWaiver", {})
        v.add("report.waiver_file_and_copy_match", v.meta(f"{R23_DIR}/operator-waiver-real-webauthn.md") == (WAIVER_BYTES, WAIVER_SHA) and waiver.get("bytes") == WAIVER_BYTES and waiver.get("sha256") == WAIVER_SHA and waiver.get("originalText") == waiver_text and waiver.get("recordPath") == f"{R23_DIR}/operator-waiver-real-webauthn.md")
        v.add("report.waiver_not_claimed_passed", waiver.get("status") == "operator_waived" and waiver.get("passed") is False and waiver.get("realHardwareWebAuthnVerified") is False and waiver.get("realUserConfirmationPassed") is False and "授权豁免 M16 真实 WebAuthn 认证器要求" in waiver_text and "授权豁免 M16 真实 WebAuthn 认证器要求" in str(waiver.get("authorizationStatement", "")))
        v.add("report.environment_blockers_disposition", report.get("environmentBlockers") == [] and {x.get("id"): x.get("status") for x in report.get("environmentBlockersDisposition", [])} == {"real_user_confirmation": "operator_waived", "cross_host_os_boundary": "verified"})

        closure = report.get("reviewItemClosure", [])
        item3 = next((x for x in closure if x.get("item") == 3), {})
        v.add("report.review_item3_waived_not_passed", str(item3.get("status", "")).startswith("operator_waived") and item3.get("status") not in ("verified", "passed"))

        steps = report.get("fiveSteps", [])
        v.add("report.five_steps_done", len(steps) == 5 and [s.get("stepIndex") for s in steps] == list(range(5)) and all(s.get("status") == "done" and not s.get("blocker") for s in steps))
        v.add("report.five_steps_evidence_exists", all((root / p).is_file() for s in steps for p in s.get("evidence", [])))
        v.add("report.step0_waiver_note", "waived" in json.dumps(steps[0], ensure_ascii=False).lower() or "豁免" in json.dumps(steps[0], ensure_ascii=False))
        v.add("report.step1_cross_host_evidence", any("cross-host" in p for p in steps[1].get("evidence", [])) and any("cross-host" in p for p in steps[4].get("evidence", [])))

        req = report.get("requiredEvidence", [])
        v.add("report.required_evidence_verified", len(req) == 4 and all(x.get("status") == "verified" for x in req) and [x.get("requirement") for x in req] == EXPECTED_REQUIRED_EVIDENCE and all((root / p).is_file() for x in req for p in x.get("evidencePaths", [])))

        r20v = report.get("revision20Verification", {})
        v.add("report.revision20_verification", r20v.get("status") == "verified" and r20v.get("checksPassed") == 22 and r20v.get("checksTotal") == 22 and r20v.get("naturalLeaseFencedHit") is True and r20v.get("attempt") == 1 and r20v.get("delayMs") == 0 and r20v.get("exitCode") == 0)
        handoff = report.get("handoff", {})
        v.add("report.handoff_ready", handoff.get("readyForIndependentReview") is True and handoff.get("notSubmittedOrPublished") is True and handoff.get("acceptanceClaim") == "not_accepted_by_do")
        cross = report.get("crossHostOsBoundary", {})
        v.add("report.cross_host_summary", cross.get("status") == "verified" and cross.get("waived") is False and cross.get("checksTotal") == 31 and cross.get("checksPassed") == 31 and cross.get("failedChecks") == [] and cross.get("exitCode") == 0 and cross.get("identities", {}).get("agentAUid") == 501 and cross.get("identities", {}).get("agentBUid") == 503 and cross.get("identities", {}).get("distinctUids") is True)
        vr = report.get("revision23Verification", {})
        if "verificationRun" in vr:
            run = vr["verificationRun"]
            v.add("report.verification_run_recorded", run.get("exitCode") == 0 and run.get("checksPassed", 0) > 0 and run.get("checksPassed") == run.get("checksTotal"))

    def r19_r20_traceability() -> None:
        # r19 final checks and key measurements
        r19_expect = {
            "01-security.json": 18,
            "02-target-switch.json": 25,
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

        # r20 final checks and measurements
        r20_01 = load_json(root / "evidence/m16/r20-final/01-run-summary.json")
        attempt = r20_01["attempts"][0]
        v.add("r20.run_summary", r20_01["mode"] == "run" and r20_01["naturalLeaseFencedHit"] is True and r20_01["acceptedHitAttempt"] == 1 and r20_01["attemptsRun"] == 1 and len(attempt["checks"]) == 22 and all_true(attempt["checks"]))
        r20_02 = load_json(root / "evidence/m16/r20-final/02-lease-fenced-timeline.json")
        lf = r20_02["leaseFenced"]
        v.add("r20.lease_fenced_timeline", r20_02["hit"] is True and lf["validationBeforeCommit"] is True and lf["commitBeforeDiscard"] is True and lf["discardedDetail"] == "lease_fenced" and lf["candidateResultPresent"] is False and lf["successfulResultEvents"] == 0 and lf["candidateState"] == "reconciling" and lf["candidateError"] == "device_disconnected" and r20_02["agentExecution"]["agentB"]["candidateReceiveCount"] == 0)
        r20_03 = load_json(root / "evidence/m16/r20-final/03-target-write-and-idempotency.json")
        v.add("r20.target_single_execution", r20_03["target"]["dispatch"]["dispatchCount"] == 1 and r20_03["target"]["dispatch"]["agentAReceiveCount"] == 1 and r20_03["target"]["dispatch"]["agentBReceiveCount"] == 0 and r20_03["target"]["lease"]["heldAtPublish"] is True and r20_03["target"]["lease"]["releasedOnEpoch1"] is True and r20_03["target"]["lease"]["releasedBeforeEpoch2Commit"] is True and r20_03["target"]["finalFile"]["matchesMarker"] is True and r20_03["idempotency"]["differentContentSameKey"]["payload"]["code"] == "idempotency_conflict" and r20_03["crossConversationLookup"]["crossConversationDenied"] is True)
        r20_04 = load_json(root / "evidence/m16/r20-final/04-lanes-overlap.json")
        v.add("r20.lanes_overlap", r20_04["laneCount"] == 8 and r20_04["overlap"]["lanePeakInFlight"] == 8 and r20_04["overlap"]["atEpochCommitCount"] == 5 and r20_04["recovery"]["count"] == 2 and r20_04["recovery"]["allSucceeded"] is True and r20_04["recovery"]["unknownWritesNotReplayed"] is True and r20_04["recovery"]["unknownWrites"] == [] and len(r20_04["initialFailures"]) == 2 and all_true(r20_04["checks"]))
        r20_05 = load_json(root / "evidence/m16/r20-final/05-db-readonly.json")
        d5 = r20_05["derived"]
        v.add("r20.db_readonly_terminal", r20_05["readOnly"] is True and r20_05["databaseFileCopied"] is False and d5["targetDispatchAttemptCount"] == 1 and d5["targetSideEffectCount"] == 1 and d5["candidateSideEffectCount"] == 0 and d5["epoch1EndedBeforeEpoch2Commit"] is True and d5["targetLeaseReleasedBeforeEpoch2Commit"] is True and d5["nonTerminalLeases"] == [] and d5["nonTerminalQueue"] == [])
        r20_06 = load_json(root / "evidence/m16/r20-final/06-cleanup-and-scope.json")
        v.add("r20.cleanup_and_scope", all(x["exit"] == 0 for x in r20_06["processExits"]) and r20_06["postRunChecks"]["verifiedEmpty"] is True and all(not r20_06["residual"][k] for k in ("activeProcesses", "listeningSockets", "nonTerminalLeases", "nonTerminalQueue", "activeWorkspaceLeases")) and r20_06["scopeBoundary"]["productSourceModifiedFromCheckpoint"] == [] and r20_06["scopeBoundary"]["sourceBuildShaBeforeAndAfter"] == BUILD_SHA)
        r20_00 = load_json(root / "evidence/m16/r20-final/00-command.json")
        v.add("r20.command_record", r20_00["exitCode"] == 0 and r20_00["sourceBuildSha"] == BUILD_SHA and r20_00["formalRunOutcome"]["checksPassed"] == 22 and r20_00["formalRunOutcome"]["checksTotal"] == 22)

    def cross_host_checks() -> None:
        result_path = root / f"{R23_DIR}/cross-host-result.json"
        checks_path = root / f"{R23_DIR}/cross-host-checks.json"
        prov_path = root / f"{R23_DIR}/cross-host-provenance.json"
        v.add("cross_host.files_exist", result_path.is_file() and checks_path.is_file() and prov_path.is_file())
        v.add("cross_host.result_verbatim", v.meta(f"{R23_DIR}/cross-host-result.json") == (3845, CROSS_RESULT_SHA))
        result = load_json(result_path)
        checks = load_json(checks_path)
        prov = load_json(prov_path)
        v.add("cross_host.result_31_of_31", result.get("ok") is True and result.get("checksTotal") == 31 and result.get("checksPassed") == 31 and result.get("failedChecks") == [])
        v.add("cross_host.result_cleanup", result.get("cleanup", {}).get("uid503BaseRemoved") is True and result.get("cleanup", {}).get("leftoverProcesses") == 0 and result.get("cleanup", {}).get("production9527Unchanged") is True and result.get("cleanup", {}).get("r20ReportSha256Unchanged") == R20_REPORT_SHA)
        v.add("cross_host.result_source_hashes", result.get("summarySha256") == CROSS_SUMMARY_SHA and result.get("rootResultSha256") == CROSS_ROOT_SHA)
        v.add("cross_host.checks_31_true", checks.get("ok") is True and checks.get("checksTotal") == 31 and checks.get("checksPassed") == 31 and checks.get("failedChecks") == [] and set(checks.get("checks", {})) == EXPECTED_CROSS_HOST_CHECKS and all_true(checks.get("checks", {})))
        ids = checks.get("identities", {})
        v.add("cross_host.identities_uid501_503", ids.get("agentA", {}).get("uid") == 501 and ids.get("agentB", {}).get("uid") == 503 and ids.get("distinctUids") is True and ids.get("distinctDevices") is True and ids.get("distinctWorkspaces") is True)
        ob = checks.get("osBoundary", {})
        v.add("cross_host.direct_os_denied_both_directions", ob.get("directOsAtoB", {}).get("probeUid") == 501 and ob.get("directOsAtoB", {}).get("peerFilesystemAndSignals") == "DENIED" and ob.get("directOsBtoA", {}).get("probeUid") == 503 and ob.get("directOsBtoA", {}).get("peerFilesystemAndSignals") == "DENIED")
        v.add("cross_host.agent_sandbox_denied_both_directions", ob.get("agentSandboxAtoB", {}).get("euid") == 501 and ob.get("agentSandboxAtoB", {}).get("allPeerAndNetworkChecks") == "DENIED" and ob.get("agentSandboxBtoA", {}).get("euid") == 503 and ob.get("agentSandboxBtoA", {}).get("allPeerAndNetworkChecks") == "DENIED" and ob.get("agentSandboxAtoB", {}).get("ownSeedOk") is True and ob.get("agentSandboxBtoA", {}).get("ownSeedOk") is True)
        mcp = checks.get("mcpBoundaries", {})
        v.add("cross_host.mcp_and_handle_boundaries", mcp.get("productBoundaries", {}).get("aReadsBPrivate") == "not_found" and mcp.get("productBoundaries", {}).get("bReadsAPrivate") == "not_found" and mcp.get("processHandleBoundaries", {}).get("bKillCrossTarget") == "target_mismatch" and mcp.get("processHandleBoundaries", {}).get("bReadCrossTarget") == "target_mismatch" and mcp.get("processHandleBoundaries", {}).get("bReadWrongDevice") == "process_session_not_found")
        cleanup = checks.get("cleanup", {})
        v.add("cross_host.cleanup_checks", cleanup.get("cleanupComplete") is True and cleanup.get("uid503BaseRemoved") is True and cleanup.get("leftoverProcesses") == [] and cleanup.get("production9527Unchanged") is True and cleanup.get("r20ReportSha256Unchanged") == R20_REPORT_SHA)
        prov_build = checks.get("sourceBuildProvenance", {})
        v.add("cross_host.source_build_matches", prov_build.get("workspaceBuildShaAtRevision23") == BUILD_SHA and prov_build.get("r20SourceBuildSha") == BUILD_SHA and prov_build.get("matches") is True)
        v.add("cross_host.fixture_marked_software", checks.get("targetConfirmationFixture") == "software-webauthn-fmt-none-unverified" and checks.get("redaction", {}).get("containsTokensOrCredentials") is False and checks.get("redaction", {}).get("containsLiveDatabase") is False)

        items = {item.get("id"): item for item in prov.get("items", [])}
        v.add("cross_host.provenance_kinds", {"operator-waiver", "cross-host-result", "cross-host-summary", "cross-host-root-result", "cross-host-request", "cross-host-scripts", "cross-host-raw-script-output"}.issubset(set(items)))
        required_fields = ("sourcePath", "sourceBytes", "sourceSha256", "copyMode", "redacted")
        v.add("cross_host.provenance_fields", all(all(k in item for k in required_fields) for item in items.values()) and all(item.get("destinationPath") is None or ("destinationBytes" in item and "destinationSha256" in item) for item in items.values()))
        waiver_item = items.get("operator-waiver", {})
        v.add("cross_host.provenance_waiver", waiver_item.get("sourceSha256") == WAIVER_SHA and waiver_item.get("destinationPath") == f"{R23_DIR}/operator-waiver-real-webauthn.md" and waiver_item.get("destinationSha256") == WAIVER_SHA and waiver_item.get("redacted") is False)
        result_item = items.get("cross-host-result", {})
        v.add("cross_host.provenance_result", result_item.get("sourceSha256") == CROSS_RESULT_SHA and result_item.get("destinationPath") == f"{R23_DIR}/cross-host-result.json" and result_item.get("destinationSha256") == CROSS_RESULT_SHA and result_item.get("redacted") is False)
        summary_item = items.get("cross-host-summary", {})
        v.add("cross_host.provenance_summary", summary_item.get("sourceSha256") == CROSS_SUMMARY_SHA and summary_item.get("destinationPath") == f"{R23_DIR}/cross-host-checks.json" and summary_item.get("destinationSha256") == v.meta(f"{R23_DIR}/cross-host-checks.json")[1] and summary_item.get("redacted") is True)
        root_item = items.get("cross-host-root-result", {})
        v.add("cross_host.provenance_root_not_copied", root_item.get("sourceSha256") == CROSS_ROOT_SHA and root_item.get("destinationPath") is None and root_item.get("redacted") is True)
        raw_item = items.get("cross-host-raw-script-output", {})
        v.add("cross_host.raw_output_excluded", raw_item.get("destinationPath") is None and raw_item.get("redacted") is True)
        for item in items.values():
            dest = item.get("destinationPath")
            if dest:
                actual = v.meta(dest)
                v.add(f"cross_host.provenance_destination.{dest}", actual == (item.get("destinationBytes"), item.get("destinationSha256")), f"{actual}")

    def sanitization() -> None:
        paths = [p for p in (root / R23_DIR).rglob("*") if p.is_file()]
        paths.append(root / REPORT_PATH)
        bad: list[str] = []
        for path in paths:
            if path.suffix.lower() in (".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12"):
                bad.append(f"forbidden_file:{path.name}")
            text = path.read_text(encoding="utf-8", errors="replace")
            if "/Users/model/.codex" in text or "/Users/model/.ai_home/run/auth-projections" in text:
                bad.append(f"live_home_reference:{path.name}")
            for pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    bad.append(f"secret_pattern:{path.name}:{pattern.pattern[:30]}")
        v.add("sanitization.no_secret_values_or_live_db", not bad, str(bad[:8]))
        checks_text = (root / f"{R23_DIR}/cross-host-checks.json").read_text(encoding="utf-8")
        forbidden_keys = ("agentCredential", "pairingB", "grantId", "accessToken", "refreshToken", "clientSecret", "rawStdout", "rawStderr")
        v.add("sanitization.cross_host_projection_redacted", not any(k in checks_text for k in forbidden_keys))
        cross_result = load_json(root / f"{R23_DIR}/cross-host-result.json")
        v.add("sanitization.cross_host_result_no_credentials", "agentCredential" not in json.dumps(cross_result) and "grantId" not in json.dumps(cross_result) and "access_token" not in json.dumps(cross_result) and "refresh_token" not in json.dumps(cross_result))

    v.section("baseline", baseline)
    v.section("index", index_checks)
    v.section("report", report_checks)
    v.section("traceability", r19_r20_traceability)
    v.section("cross_host", cross_host_checks)
    v.section("sanitization", sanitization)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only M16 revision 23 evidence consistency verifier")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]), help="repository root")
    args = parser.parse_args()
    verifier = Verifier(Path(args.root).resolve())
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
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
