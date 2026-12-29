"""Receive-only checks. Historical dispatch is evidence, never authority to execute/read."""
import json
import sqlite3
import errno

from ..agent_protocol import correlation
from ..security import SafetyError
from . import calls
from .resources import PAIRED_DEVICES, service_key
from .store import busy


class Conflict(SafetyError):
    """An authenticated payload contradicts a *verified* original fact."""


def transient(exc):
    return ((isinstance(exc, sqlite3.Error) and busy(exc)) or
            (isinstance(exc, OSError) and exc.errno in (errno.EINTR, errno.EAGAIN, errno.EBUSY)))


def original(service, db, bind, ids, task, digest):
    row = calls.record(db, ids['call_id'])
    expected = dict(instance_id=service.instance, issuer=service.settings.issuer, actor=task['subject'],
                    permission='exec', tool=task['tool'], workspace_id=task['workspaceId'],
                    workspace_revision=task['workspaceRevision'], device_id=bind['deviceId'], epoch=bind['epoch'],
                    request_id=ids['requestId'], message_id=ids['messageId'], wire_revision=ids['revision'],
                    revision=ids['revision'], request_digest=digest)
    if (correlation(ids) != ids or set(bind) != {'deviceId','epoch','schemaVersion'} or bind['schemaVersion'] != 1
            or not row or any(row[k] != v for k,v in expected.items()) or row['error'] == 'dispatch_not_sent'):
        raise SafetyError('Original process dispatch unverified')
    proof = db.execute('''SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq)
        WHERE e.call_id=? AND e.revision=? AND e.type='dispatching' ''', (row['call_id'],row['revision'])).fetchall()
    if len(proof) != 1 or json.loads(proof[0][0]) != {'messageId':row['message_id'],'epoch':row['epoch']}:
        raise SafetyError('Missing original process delivery proof')
    device = db.execute(PAIRED_DEVICES+' AND d.device_id=? AND c.epoch>=? AND d.owner=?',
                        (*service_key(service),row['device_id'],row['epoch'],row['actor'])).fetchone()
    # Check the immutable approval event, not the latest live access grant.
    if not device or not db.execute('''SELECT 1 FROM workspace_events a JOIN workspaces w USING(workspace_id)
        WHERE w.workspace_id=? AND w.owner=? AND w.subject=? AND w.manager=? AND w.device_id=?
        AND w.instance_id=? AND w.issuer=? AND a.revision=? AND a.reason='agent_confirmed' AND a.status='active'
        AND instr(','||a.permissions||',',',exec,')>0 AND a.request_id=json_extract(a.confirmation,'$.requestId')
        AND json_extract(a.confirmation,'$.revision')=a.revision AND json_extract(a.confirmation,'$.deviceId')=w.device_id
        AND json_extract(a.confirmation,'$.confirmation.registration.workspaceId')=w.workspace_id
        AND json_extract(a.confirmation,'$.confirmation.registration.subject')=w.subject
        AND json_extract(a.confirmation,'$.confirmation.registration.owner')=w.owner
        AND EXISTS (SELECT 1 FROM json_each(a.confirmation,'$.confirmation.registration.permissions') WHERE value='exec')''',
        (row['workspace_id'],row['actor'],row['actor'],device['issued_by'],row['device_id'],service.instance,
         service.settings.issuer,row['workspace_revision'])).fetchone():
        raise SafetyError('Original process approval unverified')
    return row


def quarantine(db, row):
    """Idempotent per dispatch. Store no identity, bytes or reason supplied by the device."""
    cid, rev = row['call_id'], row['revision']
    if not db.execute("SELECT 1 FROM events WHERE call_id=? AND revision=? AND type='receipt_conflict'", (cid,rev)).fetchone():
        calls.event(db,cid,rev,'receipt_conflict',{'messageId':row['message_id'],'epoch':row['epoch']})
    if row['state'] in ('dispatching','dispatched','acknowledged'):
        calls.transition(db,cid,'reconciling',error='receipt_unconfirmed')


def quarantine_fact(service, db, fact):
    row = original(service,db,fact['binding'],fact['ids'],fact['task'],
                   fact['target']['digest'] if 'target' in fact else fact['digest'])
    quarantine(db,row)
