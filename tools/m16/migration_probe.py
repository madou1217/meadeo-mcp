#!/usr/bin/env python3
"""Real CLI migration verification against isolated V17/V18 SQLite fixtures.

This driver creates disposable databases from the repository schema maps,
runs the product CLI `server migrate`, and records read-only integrity and
preservation results. It never opens a live home and never stores credentials.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from meadeo_mcp.server import m16, store  # noqa: E402


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_private(path: Path, payload: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def make_home(base: Path, port: int, issuer_port: int) -> Path:
    home = base / "home"
    home.mkdir(mode=0o700, parents=True)
    os.chmod(home, 0o700)
    (home / "private").mkdir(mode=0o700)
    os.chmod(home / "private", 0o700)
    write_private(home / "server.json", json.dumps({
        "schemaVersion": 1, "port": port,
        "issuer": f"http://127.0.0.1:{issuer_port}",
    }, separators=(",", ":")).encode())
    return home


def schema_indexes() -> list[tuple[str, str, str]]:
    scratch = ROOT / "runtime"
    scratch.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m16-index-source-", dir=scratch) as tmp:
        tmp_home = make_home(Path(tmp), 19401, 19402)
        result = subprocess.run(
            [sys.executable, "-m", "meadeo_mcp", "--home", str(tmp_home), "server", "migrate"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            raise RuntimeError(f"index source migrate failed: {result.stderr[-500:]}")
        with sqlite3.connect(tmp_home / "server.sqlite3") as db:
            return [tuple(row) for row in db.execute(
                "SELECT name,tbl_name,sql FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL")]


def create_fixture(home: Path, version: int, port: int,
                   indexes: list[tuple[str, str, str]]) -> None:
    maps = store._schema_maps()
    expected = maps[f"v{version}"]
    later = set()
    for ddl in (*(m16.V18_INDEXES if version < 18 else ()),
                *(m16.V19_INDEXES if version < 19 else ())):
        later.add(ddl.split(" ON ")[0].split()[-1])
    path = home / "server.sqlite3"
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.chmod(path, 0o600)
    with sqlite3.connect(path) as db:
        for table in expected.values():
            db.execute(table)
        for name, table, sql in indexes:
            if table in expected and name not in later:
                db.execute(sql)
        db.execute("INSERT INTO instance VALUES(1,?,?,?,?)",
                   ("11111111-2222-4333-8444-555555555555", f"http://127.0.0.1:{port}",
                    hashlib.sha256(b"fixture-only").digest(), "revoked"))
        db.execute("INSERT INTO config VALUES('logLevel','warning')")
        db.execute("""INSERT INTO pairings(grant_id,digest,issuer,issued_by,owner,name,instance_id,origin,
            expires_at,status,tenant) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                   ("pair-fixture", hashlib.sha256(b"pair-fixture").digest(), "http://127.0.0.1:19402",
                    "fixture", "fixture-owner", "fixture", "11111111-2222-4333-8444-555555555555",
                    f"http://127.0.0.1:{port}", 4102444800, "consumed", "tenant-a"))
        db.execute("INSERT INTO devices VALUES(?,?)", ("dev-fixture", "fixture-owner"))
        db.execute("""INSERT INTO device_channels(device_id,grant_id,credential_digest,revoked,epoch)
            VALUES(?,?,?,?,?)""", ("dev-fixture", "pair-fixture",
                                   hashlib.sha256(b"dev-fixture").digest(), 0, 3))
        db.execute("""INSERT INTO workspaces(workspace_id,instance_id,issuer,device_id,owner,subject,manager,
            requested_path,canonical_root,label,permissions,status,revision,registered_at,updated_at,tenant)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   ("ws-tenant", "11111111-2222-4333-8444-555555555555", "http://127.0.0.1:19402",
                    "dev-fixture", "fixture-owner", "fixture-subject", "fixture-manager",
                    "/tmp/fixture", "/tmp/fixture", "fixture", "read,write,exec", "active", 3,
                    "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z", "tenant-a"))
        db.execute("""INSERT INTO workspaces(workspace_id,instance_id,issuer,device_id,owner,subject,manager,
            requested_path,canonical_root,label,permissions,status,revision,registered_at,updated_at,tenant)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   ("ws-legacy-empty", "11111111-2222-4333-8444-555555555555", "http://127.0.0.1:19402",
                    "dev-fixture", "fixture-owner", "fixture-subject", "fixture-manager",
                    "/tmp/fixture2", "/tmp/fixture2", "legacy", "read", "active", 1,
                    "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z", ""))
        db.execute("INSERT INTO calls(call_id,actor,device_id,revision,tenant) VALUES(?,?,?,?,?)",
                   ("call-fixture", "fixture-subject", "dev-fixture", 1, "tenant-a"))
        db.execute("""INSERT INTO call_details(call_id,instance_id,issuer,tool,workspace_id,state,
            request_id,rpc_id,request_digest,message_id,epoch,wire_revision,result,error,permission,
            workspace_revision,tenant) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   ("call-fixture", "11111111-2222-4333-8444-555555555555", "http://127.0.0.1:19402",
                    "get_device_info", None, "succeeded", "req-fixture", "rpc-fixture",
                    "digest-fixture", "msg-fixture", 3, 1, "{}", None, None, None, "tenant-a"))
        db.execute(f"PRAGMA user_version={version}")
        db.commit()


def inspect(path: Path) -> dict:
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        version = db.execute("PRAGMA user_version").fetchone()[0]
        quick = db.execute("PRAGMA quick_check").fetchone()[0]
        foreign = [tuple(row) for row in db.execute("PRAGMA foreign_key_check")]
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                  for name in ("pairings", "devices", "device_channels", "workspaces", "calls", "call_details")}
        tenants = {row[0]: row[1] for row in db.execute(
            "SELECT workspace_id,tenant FROM workspaces ORDER BY workspace_id")}
        permits = (db.execute("SELECT count(*) FROM call_send_permits").fetchone()[0]
                   if "call_send_permits" in tables else None)
        connections = (db.execute("SELECT count(*) FROM host_connections").fetchone()[0]
                       if "host_connections" in tables else None)
        m16_ok = False
        if version == 19:
            m16.verify_schema(db)
            m16_ok = True
        return {"schemaVersion": version, "quickCheck": quick,
                "foreignKeyCheck": foreign, "tableCount": len(tables),
                "requiredV19Tables": sorted(set(("call_send_permits", "host_connections",
                                                 "host_connection_requests")) & set(tables)),
                "rowCounts": counts, "workspaceTenants": tenants,
                "sendPermits": permits, "hostConnections": connections,
                "m16SchemaVerified": m16_ok}


def run_migrate(home: Path) -> dict:
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, "-m", "meadeo_mcp", "--home", str(home), "server", "migrate"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    parsed = None
    try:
        parsed = json.loads(result.stdout)
    except ValueError:
        pass
    return {"exitCode": result.returncode, "elapsedMs": round((time.monotonic() - started) * 1000, 1),
            "stdout": parsed if parsed is not None else result.stdout[-2000:],
            "stderrTail": result.stderr[-1200:]}


def case_workflow(base: Path, source_version: int | None, indexes: list[tuple[str, str, str]],
                  port: int) -> dict:
    home = make_home(base, port, port + 1)
    if source_version is not None:
        create_fixture(home, source_version, port, indexes)
    db_path = home / "server.sqlite3"
    before = digest(db_path) if db_path.exists() else None
    first = run_migrate(home)
    after_first = digest(db_path)
    with sqlite3.connect(db_path) as db:
        db.execute("SELECT 1")
    # Read-only inspection uses a separate read-only connection.
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        version = db.execute("PRAGMA user_version").fetchone()[0]
        quick = db.execute("PRAGMA quick_check").fetchone()[0]
        foreign = [tuple(row) for row in db.execute("PRAGMA foreign_key_check")]
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                  for name in ("pairings", "devices", "device_channels", "workspaces", "calls", "call_details")}
        tenants = {row[0]: row[1] for row in db.execute(
            "SELECT workspace_id,tenant FROM workspaces ORDER BY workspace_id")}
        permits = (db.execute("SELECT count(*) FROM call_send_permits").fetchone()[0]
                   if "call_send_permits" in tables else None)
        connections = (db.execute("SELECT count(*) FROM host_connections").fetchone()[0]
                       if "host_connections" in tables else None)
        m16_ok = False
        if version == 19:
            m16.verify_schema(db)
            m16_ok = True
    second = run_migrate(home)
    after_second = digest(db_path)
    return {"sourceVersion": source_version or 0, "beforeSha256": before,
            "first": first, "afterFirstSha256": after_first,
            "second": second, "afterSecondSha256": after_second,
            "readOnlyInspection": {
                "schemaVersion": version, "quickCheck": quick, "foreignKeyCheck": foreign,
                "tableCount": len(tables),
                "requiredV19Tables": sorted(set(("call_send_permits", "host_connections",
                                                 "host_connection_requests")) & set(tables)),
                "rowCounts": counts, "workspaceTenants": tenants,
                "sendPermits": permits, "hostConnections": connections,
                "m16SchemaVerified": m16_ok},
            "repeatMigrationStable": after_first == after_second}


def case_negative(base: Path, indexes: list[tuple[str, str, str]], port: int) -> dict:
    home = make_home(base, port, port + 1)
    create_fixture(home, 18, port, indexes)
    path = home / "server.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE call_principals DROP COLUMN grant_id")
        db.commit()
    before = digest(path)
    result = run_migrate(home)
    after = digest(path)
    return {"fixture": "v18-missing-grant_id", "beforeSha256": before,
            "result": result, "afterSha256": after, "rolledBackUnchanged": before == after,
            "refused": result["exitCode"] != 0}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    indexes = schema_indexes()
    report = {"schema": "m16-migration-probe-v1", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "python": sys.version.split()[0], "cases": {}}
    scratch = ROOT / "runtime"
    scratch.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m16-migration-probe-", dir=scratch) as tmp:
        base = Path(tmp)
        for label, version, port in (("fresh", None, 19411), ("v17", 17, 19421), ("v18", 18, 19431)):
            case_dir = base / label
            case_dir.mkdir(mode=0o700, parents=True)
            report["cases"][label] = case_workflow(case_dir, version, indexes, port)
        case_dir = base / "negative"
        case_dir.mkdir(mode=0o700, parents=True)
        report["cases"]["negative_missing_column"] = case_negative(case_dir, indexes, 19441)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.chmod(args.output, 0o600)
    ok = (all(c["first"]["exitCode"] == 0 and c["second"]["exitCode"] == 0
              and c["readOnlyInspection"]["schemaVersion"] == 19
              and c["readOnlyInspection"]["quickCheck"] == "ok"
              and not c["readOnlyInspection"]["foreignKeyCheck"]
              and c["readOnlyInspection"]["m16SchemaVerified"] and c["repeatMigrationStable"]
              for key, c in report["cases"].items() if key != "negative_missing_column")
          and report["cases"]["negative_missing_column"]["refused"]
          and report["cases"]["negative_missing_column"]["rolledBackUnchanged"])
    print(json.dumps({"ok": ok, "output": str(args.output),
                      "exitCodes": {k: (v.get("first", v.get("result")) or {}).get("exitCode")
                                    for k, v in report["cases"].items()}}))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
