"""Schema 22 admission latch. Results and receipts remain readable while draining."""
from datetime import datetime, timezone

TABLE = """CREATE TABLE lifecycle_control (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    draining INTEGER NOT NULL CHECK(draining IN (0,1)),
    operation_id TEXT NOT NULL, changed_at TEXT NOT NULL)"""


def migrate(db):
    db.execute(TABLE)
    db.execute("INSERT INTO lifecycle_control VALUES(1,0,'migration',?)",
               (datetime.now(timezone.utc).isoformat(),))
    db.execute('PRAGMA user_version=22')


def admit(db):
    from .oauth import Refusal
    if db.execute('SELECT draining FROM lifecycle_control WHERE singleton=1').fetchone()[0]:
        raise Refusal(503, 'lifecycle_draining', code='lifecycle_draining')


def call_admit(db, call_id):
    """A restore tombstone survives admission release and ordinary resume."""
    from .oauth import Refusal
    if db.execute("SELECT 1 FROM events WHERE call_id=? AND type='restore_quarantine' LIMIT 1", (call_id,)).fetchone():
        raise Refusal(409, 'restore_quarantine', code='restore_quarantine')
    admit(db)
