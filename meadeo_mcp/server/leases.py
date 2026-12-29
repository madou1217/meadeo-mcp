"""Durable connection history. A lease is identified by (device_id, epoch)."""
from datetime import datetime, timezone

from .resources import DeviceError


def utc():
    return datetime.now(timezone.utc).isoformat()


TABLE = '''CREATE TABLE device_leases (
        device_id TEXT NOT NULL REFERENCES device_channels(device_id), epoch INTEGER NOT NULL CHECK(epoch>0),
        connected_at TEXT NOT NULL, last_heartbeat TEXT, ended_at TEXT, reason TEXT,
        PRIMARY KEY(device_id,epoch), CHECK((ended_at IS NULL)=(reason IS NULL)))'''
INDEX = 'CREATE UNIQUE INDEX active_device_lease ON device_leases(device_id) WHERE ended_at IS NULL'


def migrate(db, version=10):
    db.execute(TABLE)
    db.execute(INDEX)
    db.execute(f'PRAGMA user_version={int(version)}')


def retire(db, reason, device=None, epoch=None):
    where, args = ['ended_at IS NULL'], [utc(), reason]
    for key, value in [('device_id', device), ('epoch', epoch)]:
        if value is not None:
            where.append(key+'=?')
            args.append(value)
    db.execute('UPDATE device_leases SET ended_at=?,reason=? WHERE '+' AND '.join(where), args)


def acquire(db, device, epoch):
    retire(db, 'replaced', device)
    db.execute('INSERT INTO device_leases(device_id,epoch,connected_at) VALUES(?,?,?)', (device,epoch,utc()))


def require(db, binding, *, heartbeat=False):
    row = db.execute('''SELECT l.last_heartbeat FROM device_leases l JOIN device_channels c
        ON c.device_id=l.device_id AND c.epoch=l.epoch WHERE l.device_id=? AND l.epoch=? AND
        c.revoked=0 AND l.ended_at IS NULL''', (binding['deviceId'], binding['epoch'])).fetchone()
    if not row or (not heartbeat and row['last_heartbeat'] is None):
        raise DeviceError('lease_fenced')
    if heartbeat:
        db.execute('UPDATE device_leases SET last_heartbeat=? WHERE device_id=? AND epoch=?',
                   (utc(), binding['deviceId'], binding['epoch']))


def history(db, device):
    return [dict(r) for r in db.execute('''SELECT epoch,connected_at AS connectedAt,last_heartbeat AS lastHeartbeat,
        ended_at AS endedAt,reason FROM device_leases WHERE device_id=? ORDER BY epoch DESC LIMIT 32''', (device,))]
