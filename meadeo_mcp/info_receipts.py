"""Device-side journal for negotiated, read-only information calls.

The agent home lock serializes writers. Never overwrite an ambiguous execution.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import secrets

from .agent_protocol import CORRELATION, correlation, identifier, valid_info
from .file_tools import FileError, rename_exclusive
from .security import SafetyError
from .server.state import checked_file, exists, publish, read_json
from . import win_platform as _win

HEADER = 'X-Meadeo-Info-Receipt'


def digest(data):
    return hashlib.sha256(json.dumps(data, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def dispatch(instance, binding, ids):
    return {'instanceId': instance, 'deviceId': binding['deviceId'], 'epoch': binding['epoch'], **ids,
            'taskSha256': digest({'tool': 'get_device_info', 'deviceId': binding['deviceId']})}


def filename(key):
    return f"info-receipt-{key['call_id']}-{key['revision']}.json"


# Only local journal operations are caught by the channel. Protocol validation
# and transport failures retain their original scopes.
STORAGE_ERRORS = (SafetyError, FileError, OSError)


def utc_stamp(value):
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).utcoffset() == timedelta(0)
    except (ValueError, OverflowError):
        return False


class BindingConflict(SafetyError):
    """A complete private record occupying the requested slot names another dispatch."""


def validate_record(row):
    if not isinstance(row, dict) or not isinstance(row.get('dispatch'), dict):
        raise SafetyError('Invalid device receipt')
    saved = row['dispatch']
    correlation(saved)
    if (set(saved) != CORRELATION | {'instanceId', 'deviceId', 'epoch', 'taskSha256'}
            or not identifier(saved['instanceId']) or not identifier(saved['deviceId'])
            or type(saved['epoch']) is not int or saved['epoch'] < 1
            or not isinstance(saved['taskSha256'], str) or not re.fullmatch('[a-f0-9]{64}', saved['taskSha256'])):
        raise SafetyError('Invalid receipt dispatch')
    state = row.get('state')
    fields = {'dispatch', 'state', 'receivedAt'}
    if state in ('executed', 'confirmed'):
        fields |= {'result', 'executedAt'}
        if not utc_stamp(row.get('executedAt')) or not valid_info(row.get('result')):
            raise SafetyError('Invalid device receipt result')
    elif state not in ('received', 'executing'):
        raise SafetyError('Invalid device receipt state')
    if set(row) != fields or not utc_stamp(row['receivedAt']):
        raise SafetyError('Invalid device receipt fields')


def lookup(fd, key):
    name = filename(key)
    if not exists(fd, name):
        return None
    row = read_json(fd, name, strict=True)
    validate_record(row)
    if row['dispatch'] != key:
        raise BindingConflict('Device receipt binding conflict')
    return row


def receive(fd, key):
    row = lookup(fd, key)
    if row is not None:
        if row['state'] not in ('executed', 'confirmed'):
            raise SafetyError('Device execution requires reconciliation')
        return row
    row = {'dispatch': key, 'state': 'received', 'receivedAt': datetime.now(timezone.utc).isoformat()}
    # A crash leaves either a private, unreferenced temp or one complete
    # single-link receipt. No execution starts until the directory is synced.
    temp = '.info-preparing-' + secrets.token_hex(16)
    out = checked_file(fd, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, strict=True)
    with os.fdopen(out, 'w') as stream:
        json.dump(row, stream)
        stream.flush()
        os.fsync(stream.fileno())
    rename_exclusive(fd, temp, fd, filename(key))
    if _win.IS_WINDOWS:
        _win.sync_dir(fd)
    else:
        os.fsync(fd)
    return row


def update(fd, row, state, **fields):
    key = row['dispatch']
    if lookup(fd, key) != row:
        raise SafetyError('Device receipt changed')
    changed = dict(row, state=state, **fields)
    publish(fd, filename(key), changed, strict=True, replace=True)
    row.update(changed)


def confirm(fd, key, result_hash):
    row = lookup(fd, key)
    if not row or row['state'] not in ('executed', 'confirmed') or digest(row['result']) != result_hash:
        raise SafetyError('Device result confirmation mismatch')
    if row['state'] != 'confirmed':
        update(fd, row, 'confirmed')


# Separately negotiated; never extend the legacy confirmation frame in place.
CONFIRM_HEADER = 'X-Meadeo-Info-Confirmation'
CONFIRM_FIELDS = {'confirmationId', 'originalEpoch', 'receivedAt', 'executedAt', 'resultSha256'}
OUTCOMES = ('confirmed', 'conflict', 'unavailable')


def confirm_evidence(fd, key, expected):
    """Only fully parsed private evidence may contradict a confirmation."""
    from .server.info_history import agent_utc, ordered

    def compare(row):
        if row is None or agent_utc(row['receivedAt']) is None:
            return 'unavailable'
        if row['receivedAt'] != expected['receivedAt']:
            return 'conflict'
        if row['state'] not in ('executed', 'confirmed') or agent_utc(row['executedAt']) is None:
            return 'unavailable'
        if (not ordered(row['receivedAt'], row['executedAt']) or row['executedAt'] != expected['executedAt']
                or digest(row['result']) != expected['resultSha256']):
            return 'conflict'
        return 'confirmed'

    try:
        row = lookup(fd, key)
        outcome = compare(row)
        if outcome != 'confirmed' or row['state'] == 'confirmed':
            return outcome
        # Re-open and revalidate the slot immediately before atomic replacement.
        fresh = lookup(fd, key)
        outcome = compare(fresh)
        if outcome == 'confirmed' and fresh['state'] != 'confirmed':
            publish(fd, filename(key), dict(fresh, state='confirmed'), strict=True, replace=True)
        return outcome
    except BindingConflict:
        return 'conflict'
    except STORAGE_ERRORS:
        return 'unavailable'
