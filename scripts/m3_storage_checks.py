"""Black-box storage admission and SQLite recovery checks on disposable issuer homes."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import secrets
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing

from meadeo_mcp.oauth import fetch

DB = "issuer.sqlite3"
CONFIG = "issuer-v1.json"
DISCOVERY = "/.well-known/openid-configuration"


def require(value, label):
    if not value:
        raise RuntimeError(label)


def file_state(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    data = {"kind": stat.filemode(st.st_mode)[0], "mode": format(stat.S_IMODE(st.st_mode), "04o"),
            "inode": str(st.st_ino), "device": str(st.st_dev), "links": st.st_nlink, "ownerUid": st.st_uid}
    if stat.S_ISREG(st.st_mode):
        data["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    if stat.S_ISLNK(st.st_mode):
        data["linkSha256"] = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
    return data


def key_hashes(db):
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("SELECT name,value FROM secrets").fetchall()
    result = {name: hashlib.sha256(value.encode()).hexdigest() for name, value in rows}
    require(result.keys() == {"signing", "cookies"}, "Issuer key inventory")
    return result


def refused(config, origin, deps, log):
    start = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat()
    attempts = 0
    responses = []
    with log.open("wb") as stream:
        proc = subprocess.Popen(["node", "issuer.mjs", str(config)], cwd=deps, stdout=stream, stderr=stream)
        try:
            while True:
                attempts += 1
                try:
                    status, _, _ = fetch(origin + DISCOVERY, timeout=0.3)
                except ValueError:
                    pass
                else:
                    responses.append(status)
                if proc.poll() is not None:
                    break
                require(time.monotonic() - start < 8, "Issuer refusal deadline")
                time.sleep(0.02)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
    require(proc.returncode > 0 and not responses, "Unsafe fixture passed issuer admission")
    require(b"Issuer storage preflight refused" in log.read_bytes(), "Failure was outside the storage guard")
    return {"pid": proc.pid, "exit": proc.returncode, "startedAt": started_at, "discoveryAttempts": attempts,
            "discoveryResponses": 0, "elapsedSeconds": round(time.monotonic() - start, 3)}


def fixture_config(origin):
    return {"issuer": origin, "clients": [], "accounts": [],
            "validator": {"id": "isolated-validator", "secret": secrets.token_urlsafe(48)}}


def check_rejections(root, deps, fresh_origin):
    root.mkdir()
    seed = root / "seed.sqlite3"
    with closing(sqlite3.connect(seed)) as conn:
        conn.execute("CREATE TABLE marker(id INTEGER PRIMARY KEY)")
        conn.commit()
    cases = [(name, fault) for name in (DB, DB+"-journal", DB+"-wal", DB+"-shm", CONFIG)
             for fault in ("0644", "symlink", "hardlink")]
    cases += [(DB, "fifo"), (DB+"-wal", "orphan"), ("issuer", "0755"),
              ("ancestor", "symlink"), ("ancestor", "0770"), (DB, "allow-acl")]
    results = []
    for idx, (name, fault) in enumerate(cases):
        case = root / str(idx)
        parent = case / "parent"
        home = parent / "issuer"
        home.mkdir(parents=True, mode=0o700)
        config = home / CONFIG
        origin = fresh_origin()
        config.write_text(json.dumps(fixture_config(origin)))
        target = case / "isolated-target"
        path = home / name
        if fault == "orphan":
            path.write_bytes(b"isolated orphan sidecar")
        elif name != DB or fault != "fifo":
            shutil.copyfile(seed, home / DB)
        if name == "ancestor":
            if fault == "symlink":
                link = case / "alias"
                link.symlink_to(parent, target_is_directory=True)
                config = link / "issuer" / CONFIG
            else:
                parent.chmod(0o770)
        elif name == "issuer":
            home.chmod(0o755)
        elif fault == "fifo":
            os.mkfifo(path, 0o600)
        elif fault != "orphan":
            if not path.exists():
                path.write_bytes(b"isolated sidecar")
            if fault == "0644":
                path.chmod(0o644)
            elif fault == "allow-acl":
                subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(path)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            else:
                path.rename(target)
                if fault == "symlink":
                    path.symlink_to(target)
                else:
                    os.link(target, path)
        observed = {n: home / n for n in (CONFIG, DB, DB+"-journal", DB+"-wal", DB+"-shm")}
        observed.update(target=target, home=home, ancestor=parent, alias=case/"alias")
        before = {n: file_state(p) for n, p in observed.items()}
        if fault == "allow-acl":
            acl_before = subprocess.check_output(["/bin/ls", "-lde", str(path)])
        result = refused(config, origin, deps, case / "private.log")
        if fault == "allow-acl":
            acl_after = subprocess.check_output(["/bin/ls", "-lde", str(path)])
            require(acl_before == acl_after, "ACL changed during refusal")
            result["aclListingSha256"] = hashlib.sha256(acl_after).hexdigest()
        after = {n: file_state(p) for n, p in observed.items()}
        require(before == after, "Issuer altered rejected fixture")
        results.append({"entry": name, "condition": fault, **result, "before": before, "after": after})
    return results


# A genuine interrupted SQLite transaction creates the same auxiliary files SQLite must
# consume on the next legal open. Only the local marker table participates in these writes.
CRASH_WRITER = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
mode = sys.argv[2]
assert db.execute('PRAGMA journal_mode=' + mode).fetchone()[0].upper() == mode
db.execute('PRAGMA synchronous=FULL')
db.execute('PRAGMA cache_size=8')
db.execute('CREATE TABLE recovery_marker(value INTEGER, padding BLOB)')
db.executemany('INSERT INTO recovery_marker VALUES(1, zeroblob(4096))', [()] * 80)
db.commit()
db.execute('UPDATE recovery_marker SET value=2')
if mode == 'WAL':
    db.commit()
os._exit(0)
"""


def check_recovery(root, deps, fresh_origin, running, ready):
    results = []
    for mode in ("WAL", "DELETE"):
        home = root / ("recovery-" + mode)
        home.mkdir(mode=0o700)
        config = home / CONFIG
        origin = fresh_origin()
        config.write_text(json.dumps(fixture_config(origin)))
        path = home / DB
        subprocess.run([sys.executable, "-c", CRASH_WRITER, path, mode], check=True, timeout=8)
        companions = ["-wal", "-shm"] if mode == "WAL" else ["-journal"]
        before = {s: file_state(home / (DB+s)) for s in companions}
        require(all(v and v["mode"] == "0600" and v["links"] == 1 for v in before.values()), "Missing crash sidecar")
        if mode == "DELETE":
            with (home / (DB+"-journal")).open("rb") as f:
                require(f.read(8) == bytes.fromhex("d9 d5 05 f9 20 a1 63 d7"), "Expected hot rollback journal")
        with running(["node", "issuer.mjs", str(config)], deps, home / "private.log") as op:
            require(ready(op, origin + DISCOVERY)["issuer"] == origin, "Recovery discovery")
            live = {s: file_state(home / (DB+s)) for s in companions}
        require(op.returncode == 0, "Recovery issuer exit")
        stopped = {s: file_state(home / (DB+s)) for s in companions}
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT value, count(*) FROM recovery_marker GROUP BY value").fetchall()
            require(rows == [(2 if mode == "WAL" else 1, 80)], "Recovery lost committed state")
        results.append({"mode": mode, "pid": op.pid, "exit": op.returncode, "discoveryHttp": 200,
                        "before": before, "whileServing": live, "afterStop": stopped, "verifiedMarkerRows": rows,
                        "database": file_state(path)})
    return results
