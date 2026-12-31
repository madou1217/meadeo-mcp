"""Versioned SQLite control-plane state. Only migrate may initialize a store."""
from contextlib import contextmanager, closing
from functools import lru_cache
import os
import secrets
import sqlite3
import threading
import uuid

from ..security import SafetyError
from .config import DEFAULT_STATIC, LEVELS, Settings, loopback_origin
from .identity import digest, match_handoff
from .state import (CREDENTIAL, DATABASE, checked_file, exists, publish, read_json,
                    validate)

from . import drains, leases, m16, m9, offline, workspace_roots, observability, maintenance

SCHEMA = 22
BUSY_MS = 500


class _FairWriteLock:
    """FIFO writer gate for one database connection target in this process."""
    def __init__(self):
        self._condition = threading.Condition()
        self._owner = None
        self._depth = 0
        self._next_ticket = 0
        self._serving = 0

    def acquire(self):
        me = threading.get_ident()
        with self._condition:
            if self._owner == me:
                self._depth += 1
                return
            ticket = self._next_ticket
            self._next_ticket += 1
            while self._serving != ticket or self._owner is not None:
                self._condition.wait()
            self._owner = me
            self._depth = 1

    def release(self):
        me = threading.get_ident()
        with self._condition:
            if self._owner != me:
                raise RuntimeError("Write lock released by non-owner")
            self._depth -= 1
            if self._depth == 0:
                self._owner = None
                self._serving += 1
                self._condition.notify_all()


_WRITE_LOCKS = {}
_WRITE_LOCKS_GUARD = threading.Lock()


def _write_lock(db):
    path = None
    for row in db.execute("PRAGMA database_list"):
        if row[1] == "main":
            path = row[2]
            break
    key = ("file", os.path.realpath(path)) if path else ("memory", id(db))
    with _WRITE_LOCKS_GUARD:
        lock = _WRITE_LOCKS.get(key)
        if lock is None:
            lock = _FairWriteLock()
            _WRITE_LOCKS[key] = lock
        return lock

def busy(exc):
    return (getattr(exc, 'sqlite_errorcode', 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


# Subsequent device, call and event migrations extend these identities. M1
# allocates no runtime objects in those tables.
V1 = (
    """CREATE TABLE instance (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
       instance_id TEXT NOT NULL UNIQUE, origin TEXT NOT NULL,
       digest BLOB NOT NULL CHECK(length(digest)=32),
       status TEXT NOT NULL CHECK(status IN ('pending','active','revoked')))""",
    """CREATE TABLE config (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)""",
    """CREATE TABLE devices (device_id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL)""",
    """CREATE TABLE calls (call_id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL,
       device_id TEXT REFERENCES devices, revision INTEGER NOT NULL CHECK(revision>=1))""",
    """CREATE TABLE events (call_id TEXT NOT NULL REFERENCES calls, seq INTEGER NOT NULL,
       revision INTEGER NOT NULL, type TEXT NOT NULL, server_time TEXT NOT NULL,
       PRIMARY KEY(call_id, seq))""",
)
V2 = (
    """CREATE TABLE pairings (grant_id TEXT PRIMARY KEY NOT NULL, digest BLOB NOT NULL UNIQUE,
       issuer TEXT NOT NULL, issued_by TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
       instance_id TEXT NOT NULL REFERENCES instance(instance_id), origin TEXT NOT NULL,
       expires_at INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','consumed','revoked')))""",
    """CREATE TABLE device_channels (device_id TEXT PRIMARY KEY NOT NULL REFERENCES devices(device_id),
       grant_id TEXT NOT NULL UNIQUE REFERENCES pairings(grant_id), credential_digest BLOB NOT NULL UNIQUE,
       revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)), epoch INTEGER NOT NULL DEFAULT 0)""",
)
V3 = (
    """CREATE TABLE workspaces (
       workspace_id TEXT PRIMARY KEY NOT NULL, instance_id TEXT NOT NULL REFERENCES instance(instance_id),
       issuer TEXT NOT NULL, device_id TEXT NOT NULL REFERENCES device_channels(device_id),
       owner TEXT NOT NULL, subject TEXT NOT NULL, manager TEXT NOT NULL,
       requested_path TEXT NOT NULL, canonical_root TEXT, label TEXT NOT NULL,
       permissions TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','active','rejected','revoked')),
       revision INTEGER NOT NULL CHECK(revision>0), registered_at TEXT NOT NULL, updated_at TEXT NOT NULL,
       CHECK(status!='active' OR canonical_root IS NOT NULL))""",
    """CREATE TABLE workspace_events (seq INTEGER PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES workspaces,
       revision INTEGER NOT NULL, status TEXT NOT NULL, at TEXT NOT NULL, reason TEXT NOT NULL,
       request_id TEXT, label TEXT NOT NULL, permissions TEXT NOT NULL, canonical_root TEXT,
       confirmation TEXT)""",
)

V4 = (
    """CREATE TABLE call_details (
       call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls, instance_id TEXT NOT NULL REFERENCES instance(instance_id),
       issuer TEXT NOT NULL, tool TEXT NOT NULL CHECK(tool='get_device_info'),
       workspace_id TEXT REFERENCES workspaces CHECK(workspace_id IS NULL),
       state TEXT NOT NULL CHECK(state IN ('queued','dispatching','dispatched','acknowledged','succeeded',
           'failed','reconciling','unknown')), request_id TEXT NOT NULL UNIQUE, rpc_id TEXT NOT NULL,
       request_digest TEXT NOT NULL, message_id TEXT UNIQUE, epoch INTEGER, wire_revision INTEGER,
       result TEXT, error TEXT, CHECK((state='succeeded')=(result IS NOT NULL)))""",
    """CREATE TABLE call_event_details (
       call_id TEXT NOT NULL, seq INTEGER NOT NULL, detail TEXT NOT NULL,
       PRIMARY KEY(call_id, seq), FOREIGN KEY(call_id, seq) REFERENCES events(call_id, seq))""",
)

# One immutable provenance row for each event corrected from the short-lived V4 ledger.
V5 = (
    """CREATE TABLE call_v4_revisions (
       call_id TEXT NOT NULL, seq INTEGER NOT NULL, source_version INTEGER NOT NULL CHECK(source_version=4),
       call_revision INTEGER NOT NULL, event_revision INTEGER NOT NULL, PRIMARY KEY(call_id, seq),
       FOREIGN KEY(call_id, seq) REFERENCES events(call_id, seq))""",
)


V6_DETAILS = """CREATE TABLE call_details (
       call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls, instance_id TEXT NOT NULL REFERENCES instance(instance_id),
       issuer TEXT NOT NULL, tool TEXT NOT NULL, workspace_id TEXT REFERENCES workspaces,
       state TEXT NOT NULL CHECK(state IN ('queued','dispatching','dispatched','acknowledged','succeeded',
           'failed','reconciling','unknown')), request_id TEXT NOT NULL UNIQUE, rpc_id TEXT NOT NULL,
       request_digest TEXT NOT NULL, message_id TEXT UNIQUE, epoch INTEGER, wire_revision INTEGER,
       result TEXT, error TEXT, permission TEXT, workspace_revision INTEGER,
       CHECK ((tool='get_device_info' AND workspace_id IS NULL AND permission IS NULL AND workspace_revision IS NULL)
           OR (workspace_id IS NOT NULL AND workspace_revision IS NOT NULL AND workspace_revision>0
               AND permission IS NOT NULL AND ((permission='read' AND tool IN
                   ('list_directory','get_file_info','read_file','read_multiple_files')) OR
                   (permission='write' AND tool IN ('create_directory','write_file','move_file','edit_block'))))),
       CHECK ((state='succeeded' AND result IS NOT NULL AND error IS NULL)
           OR (state!='succeeded' AND (result IS NULL OR (workspace_id IS NOT NULL AND state='failed' AND error IS NOT NULL)))))"""


V9_DETAILS = V6_DETAILS.replace("'read_multiple_files')", "'read_multiple_files','start_search',"
                                "'get_more_search_results','list_searches','stop_search')")
SEARCH_ROUTES = """CREATE TABLE search_routes (
    search_id TEXT PRIMARY KEY NOT NULL, start_call TEXT NOT NULL UNIQUE REFERENCES calls(call_id))"""


V10_DETAILS = V9_DETAILS.replace("(permission='write' AND tool IN", "(permission='exec' AND tool IN "
    "('start_process','read_process_output','interact_with_process','list_sessions','list_processes','kill_process')) OR "
    "(permission='write' AND tool IN")
PROCESS_ROUTES = """CREATE TABLE process_routes (
    session_id TEXT PRIMARY KEY NOT NULL, start_call TEXT NOT NULL UNIQUE REFERENCES calls(call_id),
    pid INTEGER NOT NULL, pgid INTEGER NOT NULL, uid INTEGER NOT NULL, started_at TEXT NOT NULL)"""


def _table_name(sql):
    return sql.split("(", 1)[0].split()[-1]


def _split_sql_body(ddl):
    if not ddl.endswith(")"):
        raise SafetyError("Invalid table definition for schema alteration")
    start = ddl.find("(")
    if start < 0:
        raise SafetyError("Invalid table definition for schema alteration")
    body = ddl[start + 1:-1]
    parts, depth, current, quote = [], 0, [], None
    for char in body:
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return ddl[:start + 1], parts, ")"


def _apply_alters(tables, alters):
    """Mirror SQLite's ADD COLUMN text: columns stay ahead of table constraints."""
    result = dict(tables)
    for statement in alters:
        if not statement.startswith("ALTER TABLE ") or " ADD COLUMN " not in statement:
            raise SafetyError("Unsupported schema alteration")
        name, column = statement[len("ALTER TABLE "):].split(" ADD COLUMN ", 1)
        head, parts, tail = _split_sql_body(result[name])
        index = len(parts)
        while index > 0:
            lead = parts[index - 1].lstrip().upper()
            if lead.startswith(("CONSTRAINT ", "PRIMARY KEY", "UNIQUE", "CHECK", "FOREIGN KEY")):
                index -= 1
            else:
                break
        if index == len(parts):
            parts[index - 1] = parts[index - 1].rstrip() + ", " + column.strip()
        else:
            parts.insert(index, " " + column.strip())
        result[name] = head + ",".join(parts) + tail
    return result


@lru_cache(maxsize=1)
def _schema_maps():
    base = {_table_name(sql): sql for sql in (*V1, *V2, *V3, V4[1], *V5, V9_DETAILS, SEARCH_ROUTES,
                                                  workspace_roots.TABLE, *drains.TABLES)}
    m6v10 = {**base, _table_name(V10_DETAILS): V10_DETAILS, _table_name(PROCESS_ROUTES): PROCESS_ROUTES}
    m6v12 = {**m6v10, _table_name(drains.PROOF_TABLE): drains.PROOF_TABLE}
    m14v11 = {**base, _table_name(V9_DETAILS): V9_DETAILS,
              _table_name(leases.TABLE): leases.TABLE, _table_name(offline.TABLE): offline.TABLE}
    v13 = {**m6v12, _table_name(leases.TABLE): leases.TABLE, _table_name(offline.TABLE): offline.TABLE}
    v14 = {**v13, **{_table_name(sql): sql for sql in m16.TABLES}}
    v15 = {**v14, **{_table_name(sql): sql for sql in m16.V15_TABLES}}
    v16 = {**v15, "idempotency_keys": m16.V16_IDEMPOTENCY}
    v17 = _apply_alters({**v16, **{_table_name(sql): sql for sql in m16.V17_TABLES}}, m16.V17_ALTERS)
    v18 = _apply_alters({**v17, **{_table_name(sql): sql for sql in m16.V18_TABLES}}, m16.V18_ALTERS)
    v19 = _apply_alters({**v18, **{_table_name(sql): sql for sql in m16.V19_TABLES}}, m16.V19_ALTERS)
    v20 = {**v19, **{_table_name(sql): sql for sql in m9.TABLES}}
    v21 = {**v20, **{_table_name(sql):sql for sql in observability.TABLES}}
    v22 = {**v21, _table_name(maintenance.TABLE): maintenance.TABLE}
    return {"v9": base, "m6v10": m6v10, "m6v12": m6v12, "m14v11": m14v11,
            "v13": v13, "v14": v14, "v15": v15, "v16": v16, "v16": v16, "v17": v17, "v18": v18,
            "v19": v19, "v20": v20, "v21": v21, "v22": v22}


def _actual_tables(db):
    return {row[0]: row[1] for row in db.execute("SELECT name,sql FROM sqlite_schema WHERE type='table'")}


def _index_names(db):
    return {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL")}


def _verify_exact(db, expected, label):
    actual = _actual_tables(db)
    if set(actual) != set(expected) or any(actual[name] != sql for name, sql in expected.items()):
        raise SafetyError(f"Unknown or conflicting {label} schema")


def _verify_integrity(db, label="migration"):
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError(f"Foreign key mismatch during {label}")
    result = db.execute("PRAGMA quick_check").fetchone()
    if not result or result[0] != "ok":
        raise SafetyError(f"Database integrity check failed after {label}")


def _rebuild_m14_call_details(db):
    before = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
              for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    temp = V10_DETAILS.replace("CREATE TABLE call_details", "CREATE TABLE call_details_next", 1)
    db.execute(temp)
    db.execute("INSERT INTO call_details_next SELECT * FROM call_details")
    db.execute("DROP TABLE call_details")
    db.execute(V10_DETAILS)
    db.execute("INSERT INTO call_details SELECT * FROM call_details_next")
    db.execute("DROP TABLE call_details_next")
    db.execute(PROCESS_ROUTES)
    after = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
             for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'") if row[0] in before}
    if after != before:
        raise SafetyError("Row counts changed during M14 call migration")


def _migrate_m14_lineage(db):
    maps = _schema_maps()
    actual = _actual_tables(db)
    if actual == maps["m14v11"]:
        pass
    elif set(actual) == set(maps["m14v11"]) - {_table_name(offline.TABLE)}:
        db.execute(offline.TABLE)
        db.execute(offline.INDEX)
    else:
        raise SafetyError("Unknown M14 lineage schema")
    _rebuild_m14_call_details(db)
    drains.migrate_exec(db)
    drains.migrate_guards(db)
    expected = {**maps["m6v12"], _table_name(leases.TABLE): leases.TABLE, _table_name(offline.TABLE): offline.TABLE}
    _verify_exact(db, expected, "M14+M6 combined")
    db.execute("PRAGMA user_version=13")


def _migrate_v13(db):
    maps = _schema_maps()
    db.execute(leases.TABLE)
    db.execute(leases.INDEX)
    db.execute(offline.TABLE)
    db.execute(offline.INDEX)
    db.execute("PRAGMA user_version=13")
    _verify_exact(db, maps["v13"], "V13")


def _migrate_v14(db):
    m16.migrate(db)
    _verify_exact(db, _schema_maps()["v14"], "V14")


def _migrate_v15(db):
    before = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
              for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    m16.migrate_v15(db)
    after = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
             for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")
             if row[0] in before}
    if after != before:
        raise SafetyError("Row counts changed during V15 migration")
    _verify_exact(db, _schema_maps()["v15"], "V15")


def _migrate_v16(db):
    _verify_exact(db, _schema_maps()["v15"], "V15")
    m16.migrate_v16(db)
    _verify_exact(db, _schema_maps()["v16"], "V16")


def _migrate_v17(db):
    _verify_exact(db, _schema_maps()["v16"], "V16")
    m16.migrate_v17(db)
    _verify_exact(db, _schema_maps()["v17"], "V17")


def _migrate_v18(db):
    _verify_exact(db, _schema_maps()["v17"], "V17")
    m16.migrate_v18(db)
    _verify_exact(db, _schema_maps()["v18"], "V18")


def _migrate_v19(db):
    _verify_exact(db, _schema_maps()["v18"], "V18")
    before = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
              for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    m16.migrate_v19(db)
    _verify_exact(db, _schema_maps()["v19"], "V19")
    after = {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
             for name in before}
    if after != before or db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError("Row counts or references changed during V19 migration")
    m16.verify_schema(db)


def _migrate_v20(db):
    _verify_exact(db, _schema_maps()["v19"], "V19")
    before = {row[0]: db.execute(f"SELECT count(*) FROM {row[0]}").fetchone()[0]
              for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    m9.migrate_v20(db)
    _verify_exact(db, _schema_maps()["v20"], "V20")
    m9.verify_schema(db)
    after = {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0] for name in before}
    if after != before or db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError("Row counts or references changed during V20 migration")


def upgrade_process_calls(db):
    expected = (*V1,*V2,*V3,V4[1],*V5,V9_DETAILS,SEARCH_ROUTES,workspace_roots.TABLE,*drains.TABLES)
    if not set(expected) <= {r[0] for r in db.execute("SELECT sql FROM sqlite_schema WHERE type='table'")}:
        raise SafetyError("Incomplete V9 database schema")
    db.execute("ALTER TABLE call_details RENAME TO previous_call_details")
    db.execute(V10_DETAILS)
    db.execute("INSERT INTO call_details SELECT * FROM previous_call_details")
    db.execute("DROP TABLE previous_call_details")
    db.execute(PROCESS_ROUTES)
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError("Inconsistent references during process migration")
    db.execute("PRAGMA user_version=10")


def upgrade_search_calls(db):
    expected = (*V1, *V2, *V3, V4[1], *V5, V6_DETAILS, workspace_roots.TABLE, *drains.TABLES)
    existing = {row[0] for row in db.execute("SELECT sql FROM sqlite_schema WHERE type='table'")}
    if not set(expected) <= existing:
        raise SafetyError("Incomplete V8 database schema")
    db.execute("ALTER TABLE call_details RENAME TO previous_call_details")
    db.execute(V9_DETAILS)
    db.execute("INSERT INTO call_details SELECT * FROM previous_call_details")
    db.execute("DROP TABLE previous_call_details")
    db.execute(SEARCH_ROUTES)
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError("Inconsistent references during search migration")
    db.execute("PRAGMA user_version=9")


def upgrade_file_calls(db):
    tables = {row[0] for row in db.execute("SELECT sql FROM sqlite_schema WHERE type='table'")}
    if not set((*V1, *V2, *V3, *V4, *V5)) <= tables:
        raise SafetyError("Incomplete V5 database schema")
    db.execute("ALTER TABLE call_details RENAME TO previous_call_details")
    db.execute(V6_DETAILS)
    db.execute("INSERT INTO call_details SELECT p.*,NULL,NULL FROM previous_call_details p")
    db.execute("DROP TABLE previous_call_details")
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise SafetyError("Inconsistent references during file call migration")
    db.execute("PRAGMA user_version=6")


def _validate_sidecars(home):
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            sidecar = os.stat(DATABASE + suffix, dir_fd=home.fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        validate(sidecar, links=(0, 1))


@contextmanager
def database(home, create=False, *, anchor=False):
    home.check()
    if create and not exists(home.fd, DATABASE):
        os.close(checked_file(home.fd, DATABASE, os.O_RDWR | os.O_CREAT | os.O_EXCL))
    file_id = os.stat(DATABASE, dir_fd=home.fd, follow_symlinks=False)
    validate(file_id)
    _validate_sidecars(home)
    with closing(sqlite3.connect((home.path / DATABASE).as_uri() + "?mode=rw", uri=True,
                                 timeout=BUSY_MS / 1000, isolation_level=None,
                                 check_same_thread=not anchor)) as db:
        home.check()
        if not os.path.samestat(file_id, os.stat(DATABASE, dir_fd=home.fd, follow_symlinks=False)):
            raise SafetyError("Database changed during open")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        yield db


@contextmanager
def transaction(db, write=False):
    lock = _write_lock(db) if write else None
    if lock is not None:
        lock.acquire()
    try:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield
            db.commit()
        except BaseException:
            db.rollback()
            raise
    finally:
        if lock is not None:
            lock.release()


def log_level(db):
    row = db.execute("SELECT value FROM config WHERE key='logLevel'").fetchone()
    if row is None or row[0] not in LEVELS:
        raise SafetyError("Missing or invalid persisted logLevel")
    return row[0]


def identity(db, origin):
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA:
        raise SafetyError("Unsupported or unmigrated database schema")
    expected = _schema_maps()["v22"]
    actual = _actual_tables(db)
    if set(actual) != set(expected) or any(actual[name] != sql for name, sql in expected.items()):
        raise SafetyError("Incomplete database schema")
    indexes = _index_names(db)
    m16_indexes = {ddl.split(" ON ")[0].split()[-1] for ddl in
                   (*m16.INDEXES, *m16.V15_INDEXES, *m16.V17_INDEXES, *m16.V18_INDEXES, *m16.V19_INDEXES)}
    m9_indexes = {ddl.split(" ON ")[0].split()[-1] for ddl in m9.INDEXES}
    required = {"active_device_lease", "offline_expiration"} | m16_indexes | m9_indexes | {ddl.split(" ON ")[0].split()[-1] for ddl in observability.INDEXES}
    if not required <= indexes:
        raise SafetyError("Incomplete database indexes")
    row = db.execute("SELECT instance_id, origin, digest, status FROM instance WHERE singleton=1").fetchone()
    if row is None or row["origin"] != origin:
        raise SafetyError("Missing instance or listen origin differs from issuance")
    try:
        instance = uuid.UUID(row["instance_id"])
    except (ValueError, AttributeError, TypeError):
        raise SafetyError("Invalid database instance identifier") from None
    if (instance.version != 4 or str(instance) != row["instance_id"]
            or not isinstance(row["digest"], bytes) or len(row["digest"]) != 32
            or row["status"] not in ("pending", "active", "revoked")):
        raise SafetyError("Invalid database issuance record")
    return row


def migrate(home):
    if not exists(home.fd, "server.json"):
        if exists(home.fd, DATABASE):
            raise SafetyError("Existing database is missing server.json")
        if exists(home.fd, "private"):
            with home.private() as private:
                if exists(private, CREDENTIAL):
                    raise SafetyError("Existing handoff has no server configuration")
        publish(home.fd, "server.json", DEFAULT_STATIC)
    settings = Settings.parse(read_json(home.fd, "server.json"))
    if settings.issuer:
        from .oauth import read_introspection
        resource_cert = None
        if settings.transport:
            from .direct_tls import material
            if Settings.parse(read_json(home.fd, "server.json", strict=True)) != settings:
                raise SafetyError("TLS configuration changed during migration")
            _, resource_cert, _ = material(home, settings.origin)
        with home.private() as private:
            read_introspection(private, settings, resource_cert)
    with home.private(create=not settings.issuer) as private:
        if exists(private, CREDENTIAL) and not exists(home.fd, DATABASE):
            raise SafetyError("Existing handoff is missing its database")
        return migrate_store(home, private, settings)


@contextmanager
def migration_database(home):
    home.check()
    if not exists(home.fd, DATABASE):
        os.close(checked_file(home.fd, DATABASE, os.O_RDWR | os.O_CREAT | os.O_EXCL))
    file_id = os.stat(DATABASE, dir_fd=home.fd, follow_symlinks=False)
    validate(file_id)
    _validate_sidecars(home)
    with closing(sqlite3.connect((home.path / DATABASE).as_uri() + "?mode=rw", uri=True,
                                 timeout=BUSY_MS / 1000, isolation_level=None)) as db:
        home.check()
        if not os.path.samestat(file_id, os.stat(DATABASE, dir_fd=home.fd, follow_symlinks=False)):
            raise SafetyError("Database changed during open")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute("PRAGMA trusted_schema=OFF")
        yield db
        db.execute("PRAGMA foreign_keys=ON")


def migrate_store(home, private, settings):
    with migration_database(home) as db:
        token = None
        with transaction(db, write=True):
            version = db.execute("PRAGMA user_version").fetchone()[0]
            maps = _schema_maps()
            original = _actual_tables(db) if version else {}
            if version > SCHEMA:
                raise SafetyError("Unsupported future database schema")
            if version and db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise SafetyError("Database integrity check failed before migration")
            if version == 0:
                if exists(private, CREDENTIAL) or db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                    raise SafetyError("Conflicting state in unversioned store")
                for sql in V1:
                    db.execute(sql)
                token = None if settings.issuer else secrets.token_urlsafe(32)
                db.execute("INSERT INTO instance VALUES(1,?,?,?,?)",
                           (str(uuid.uuid4()), settings.origin, digest(token) if token else bytes(32),
                            "pending" if token else "revoked"))
                db.execute("INSERT INTO config VALUES('logLevel','warning')")
                db.execute("PRAGMA user_version=1")
            if 0 <= version <= 1:
                for sql in V2:
                    db.execute(sql)
                db.execute("PRAGMA user_version=2")
            if 0 <= version <= 2:
                for sql in V3:
                    db.execute(sql)
                db.execute("PRAGMA user_version=3")
            if 0 <= version <= 3:
                for sql in V4:
                    db.execute(sql)
                db.execute("PRAGMA user_version=4")
            if 0 <= version <= 4:
                for sql in V5:
                    db.execute(sql)
                if version == 4:
                    from .calls import migrate_v4_revisions
                    migrate_v4_revisions(db)
                if db.execute("PRAGMA foreign_key_check").fetchone():
                    raise SafetyError("Inconsistent references during migration")
                db.execute("PRAGMA user_version=5")
            if 0 <= version <= 5:
                upgrade_file_calls(db)
            if 0 <= version <= 6:
                workspace_roots.migrate(db)
            if 0 <= version <= 7:
                drains.migrate(db)
            if 0 <= version <= 8:
                upgrade_search_calls(db)
            current = db.execute("PRAGMA user_version").fetchone()[0]
            actual = _actual_tables(db)
            if version <= 9:
                if actual != maps["v9"]:
                    raise SafetyError("Unknown or mixed V9 schema")
                upgrade_process_calls(db)
                drains.migrate_exec(db)
                drains.migrate_guards(db)
                _verify_exact(db, maps["m6v12"], "combined M6")
                _migrate_v13(db)
                _migrate_v14(db)
                _migrate_v15(db)
                _migrate_v16(db)
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version in (10, 11, 12):
                if set(actual) == set(maps["m6v10"]):
                    if actual != maps["m6v10"]:
                        raise SafetyError("Unknown M6 lineage schema")
                    if current == 10:
                        drains.migrate_exec(db)
                        drains.migrate_guards(db)
                    elif current == 11:
                        drains.migrate_guards(db)
                    elif current == 12:
                        raise SafetyError("Incomplete M6 V12 schema")
                    _verify_exact(db, maps["m6v12"], "combined M6")
                    _migrate_v13(db)
                elif set(actual) == set(maps["m6v12"]):
                    if actual != maps["m6v12"] or current != 12:
                        raise SafetyError("Unknown M6 V12 schema")
                    _migrate_v13(db)
                elif set(actual) in (set(maps["m14v11"]), set(maps["m14v11"]) - {_table_name(offline.TABLE)}):
                    if original != actual or current not in (10, 11):
                        raise SafetyError("Schema changed during migration decision")
                    _migrate_m14_lineage(db)
                else:
                    raise SafetyError("Unknown or conflicting database lineage")
                _migrate_v14(db)
                _migrate_v15(db)
                _migrate_v16(db)
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 13:
                _verify_exact(db, maps["v13"], "V13")
                _migrate_v14(db)
                _migrate_v15(db)
                _migrate_v16(db)
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 14:
                _verify_exact(db, maps["v14"], "V14")
                _migrate_v15(db)
                _migrate_v16(db)
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 15:
                _verify_exact(db, maps["v15"], "V15")
                _migrate_v16(db)
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 16:
                _verify_exact(db, maps["v16"], "V16")
                _migrate_v17(db)
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 17:
                _verify_exact(db, maps["v17"], "V17")
                _migrate_v18(db)
                _migrate_v19(db)
            elif version == 18:
                _verify_exact(db, maps["v18"], "V18")
                _migrate_v19(db)
            elif version == 19:
                _verify_exact(db, maps["v19"], "V19")
                m16.verify_schema(db)
            elif version == 20:
                _verify_exact(db, maps["v20"], "V20")
                m9.verify_schema(db)
            elif version == 21:
                _verify_exact(db, maps["v21"], "V21")
            elif version == 22:
                _verify_exact(db, maps["v22"], "V22")
            else:
                raise SafetyError("Unknown database schema version")
            if db.execute("PRAGMA user_version").fetchone()[0] == 19:
                _migrate_v20(db)
            if db.execute("PRAGMA user_version").fetchone()[0] == 20:
                observability.migrate(db)
                _verify_exact(db, maps["v21"], "V21")
            if db.execute("PRAGMA user_version").fetchone()[0] == 21:
                maintenance.migrate(db)
                _verify_exact(db, maps["v22"], "V22")
            _verify_integrity(db)
            if settings.issuer:
                # An M1/M2 database names its old listen origin. Change that binding
                # in the same transaction that permanently revokes bootstrap.
                db.execute("UPDATE instance SET origin=?, status='revoked' WHERE singleton=1 AND origin=?",
                           (settings.origin, loopback_origin(settings.host, settings.port)))
            row = identity(db, settings.origin)
            log_level(db)
            if settings.issuer:
                db.execute("UPDATE instance SET status='revoked' WHERE singleton=1")
            elif row["status"] == "pending" and not exists(private, CREDENTIAL) and token is None:
                token = secrets.token_urlsafe(32)
                db.execute("UPDATE instance SET digest=? WHERE singleton=1", (digest(token),))
        if token is not None:
            publish(private, CREDENTIAL, {"schemaVersion": 1, "kind": "bootstrap-admin",
                    "instanceId": row["instance_id"], "origin": settings.origin, "token": token})
        with transaction(db, write=True):
            _verify_integrity(db)
            row = identity(db, settings.origin)
            if row["status"] != "revoked":
                match_handoff(home, row)
                if row["status"] == "pending":
                    db.execute("UPDATE instance SET status='active' WHERE singleton=1")
        # WAL lets concurrent request readers run while the single durable
        # writer commits. The schema and ownership checks above still apply to
        # every sidecar before it is opened.
        mode = db.execute("PRAGMA journal_mode=WAL").fetchone()
        if mode is None or mode[0] != "wal":
            raise SafetyError("Unable to enable WAL journal mode")
        return {"schemaVersion": SCHEMA, "instanceId": row["instance_id"], "origin": settings.origin,
                "migration": "created" if version == 0 else "verified" if version == SCHEMA else "upgraded"}


def revoke(home):
    settings = Settings.parse(read_json(home.fd, "server.json"))
    with database(home) as db, transaction(db, write=True):
        row = identity(db, settings.origin)
        db.execute("UPDATE instance SET status='revoked' WHERE singleton=1")
        return {"instanceId": row["instance_id"], "bootstrap": "revoked"}
