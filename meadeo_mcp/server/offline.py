"""Offline admissions contain no authority: a live grant is required at dispatch."""
import time

from . import calls
from .resources import DeviceError


TABLE = '''CREATE TABLE offline_calls(call_id TEXT PRIMARY KEY REFERENCES call_details(call_id),
               device_id TEXT NOT NULL REFERENCES devices, expires REAL NOT NULL)'''
INDEX = 'CREATE INDEX offline_expiration ON offline_calls(expires)'


def migrate(db, version=11):
    db.execute(TABLE)
    db.execute(INDEX)
    db.execute(f'PRAGMA user_version={int(version)}')


def expire(db, device=None):
    condition, args = ('expires<=?', (time.time(),)) if device is None else ('device_id=?', (device,))
    for (cid,) in db.execute('SELECT call_id FROM offline_calls WHERE '+condition, args).fetchall():
        calls.transition(db, cid, 'failed', error='offline_expired' if device is None else 'device_revoked')


def admit(db, cid, device, grant):
    expire(db)
    total, same = db.execute('SELECT count(*),count(*) FILTER(WHERE device_id=?) FROM offline_calls', (device,)).fetchone()
    if total >= 256 or same >= 16:
        raise DeviceError('offline_queue_full')
    until = min(time.time()+60, grant.actor.expires_at)
    db.execute('INSERT INTO offline_calls VALUES(?,?,?)', (cid, device, until))
    return until


def entry(db, cid):
    return db.execute('SELECT expires FROM offline_calls WHERE call_id=?', (cid,)).fetchone()


def require_unsent(db, cid, revision, device, until):
    """An admission is consumed only by calls.transition in this transaction."""
    from . import maintenance
    maintenance.call_admit(db, cid)
    row = calls.record(db, cid)
    entry = db.execute('SELECT device_id,expires FROM offline_calls WHERE call_id=?', (cid,)).fetchone()
    history = db.execute('SELECT seq,revision,type FROM events WHERE call_id=? LIMIT 2', (cid,)).fetchall()
    if (not row or row['state'] != 'queued' or row['revision'] != revision or row['device_id'] != device
            or any(row[k] is not None for k in ('epoch','message_id','wire_revision','result','error'))
            or not entry or tuple(entry) != (device, until) or len(history) != 1
            or tuple(history[0]) != (1, revision, 'queued')):
        raise DeviceError('offline_admission_changed')
    if until <= time.time():
        raise DeviceError('offline_expired')
