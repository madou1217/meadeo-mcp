"""Send intent is durable, send permission is ephemeral. Workers never own a socket."""
import asyncio
from dataclasses import dataclass
from weakref import WeakValueDictionary

from ..security import SafetyError
from . import calls
from .resources import DeviceError


class Version:
    value = 0


class Admissions:
    """Loop-owned; versions live only while a route is sampled or waiting to send."""
    def __init__(self):
        self.entries = WeakValueDictionary()

    def sample(self, *keys):
        return tuple((v, v.value) for key in keys if key is not None
                     for v in [self.entries.setdefault(key, Version())])

    def changed(self, key):
        version = self.entries.get(key)
        if version is not None:
            version.value += 1

    @staticmethod
    def validate(sample):
        if any(current.value != original for current, original in sample):
            raise DeviceError('workspace_registration_changed')


async def owned_io(fn, *args, **kwargs):
    # Cancelling a Future doesn't cancel sqlite/fsync. Keep this slot until its
    # worker actually finishes; never let a detached worker publish to a socket.
    job = asyncio.create_task(asyncio.to_thread(fn, *args, **kwargs))
    cancelled = False
    while not job.done():
        try:
            await asyncio.shield(job)
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        if not job.cancelled():
            job.exception()
        raise asyncio.CancelledError
    return job.result()


@dataclass(frozen=True)
class Intent:
    binding: dict
    ids: dict
    key: tuple | None
    tool: str | None
    durable: bool
    subject: str


def prepare(service, intent, route, observe, receipt):
    ids, bind = intent.ids, intent.binding
    if not intent.durable and not observe:
        return
    with service.session(write=True, no_wait=True) as (db, _):
        if route(db) != bind["epoch"]:
            raise DeviceError('device_disconnected')
        if observe or receipt or intent.tool == 'start_process':
            key = intent.key
            if receipt:
                if db.execute("SELECT count(*) FROM observation_guards WHERE device_id=? AND epoch=? AND message_id LIKE 'write:%'",
                              (bind['deviceId'],bind['epoch'])).fetchone()[0] >= 16:
                    raise DeviceError('device_busy')
            else:
                # Non-durable root observations have their own write-ahead
                # namespace. Never infer their type from a missing call row.
                proof = not intent.durable and observe
                n = db.execute("""SELECT count(*) FROM observation_guards WHERE workspace_id=? AND generation=?
                    AND epoch=? AND message_id NOT LIKE 'search-watch%' AND message_id NOT LIKE 'write:%'
                    AND (message_id LIKE 'proof:%')=?""", (*key,bind['epoch'],bool(proof))).fetchone()[0]
                if n >= (4 if proof else 32):
                    raise DeviceError('device_busy')
            mid = ('write:' if receipt else 'proof:' if not intent.durable else '') + ids['messageId']
            db.execute('INSERT INTO observation_guards VALUES(?,?,?,?,?,?)',
                       (*key, mid, ids['requestId'], bind['deviceId'], bind['epoch']))
        if intent.tool == 'start_search':
            db.execute("INSERT INTO observation_guards VALUES(?,?,?,?,?,?)", (*key,'search:'+ids['messageId'],
                       ids['requestId'],bind['deviceId'],bind['epoch']))
        if intent.durable:
            calls.transition(db, ids['call_id'], 'dispatching', binding=bind, ids=ids, receipt_binding=receipt)


def bound(db, instance, intent):
    row = calls.record(db, intent.ids['call_id'])
    expected = dict(instance_id=instance, actor=intent.subject, tool=intent.tool or 'get_device_info',
                    device_id=intent.binding['deviceId'], request_id=intent.ids['requestId'], revision=intent.ids['revision'],
                    workspace_id=intent.key[0] if intent.key else None, workspace_revision=intent.key[1] if intent.key else None)
    if not row or any(row[k] != v for k,v in expected.items()):
        raise SafetyError('Delivery correlation mismatch')
    return row


def wire(row, intent):
    return (row['epoch'],row['wire_revision'],row['message_id']) == (
        intent.binding['epoch'],intent.ids['revision'],intent.ids['messageId'])


def promote_search(db, instance, intent):
    row = bound(db, instance, intent)
    if not wire(row, intent) or row['tool'] != 'start_search' or row['error'] == 'dispatch_not_sent':
        raise SafetyError('Search dispatch mismatch')
    ids, bind = intent.ids, intent.binding
    tail = ids['requestId'], bind['deviceId'], bind['epoch']
    removed = db.execute('DELETE FROM observation_guards WHERE workspace_id=? AND generation=? AND '
                         'message_id=? AND request_id=? AND device_id=? AND epoch=?',
                         (*intent.key,'search:'+ids['messageId'],*tail)).rowcount
    if removed:
        # Merge only into a watch on the same generation and epoch. Never
        # overwrite another request or resurrect a compacted watch on replay.
        db.execute('INSERT INTO observation_guards VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id,generation,message_id) DO NOTHING',
                   (*intent.key,'search-watch:'+str(bind['epoch']),*tail))


def mark_dispatched(service, intent):
    with service.session(write=True, no_wait=True) as (db, _):
        if intent.tool == 'start_search':
            promote_search(db, service.instance, intent)
        if calls.record(db, intent.ids['call_id'])['state'] == 'dispatching':
            calls.transition(db, intent.ids['call_id'], 'dispatched', binding=intent.binding, ids=intent.ids)


def settle_unsent(db, instance, intent):
    ids, bind = intent.ids, intent.binding
    if intent.durable:
        row = bound(db, instance, intent)
        from . import m16
        m16_call = db.execute("SELECT 1 FROM m16_calls WHERE call_id=?",
                              (ids['call_id'],)).fetchone() is not None
        if m16_call:
            permit = db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?",
                                (ids['call_id'],)).fetchone()
            if permit is None:
                if row['message_id'] != ids['messageId'] and row['message_id'] is not None:
                    # A newer attempt owns the durable wire binding.
                    pass
                elif row['state'] == 'queued' and row['message_id'] is None:
                    calls.transition(db, ids['call_id'], 'failed', error='dispatch_not_sent', delivery='not_sent')
                    m16.finish_latest_attempt(db, ids['call_id'], 'abandoned', error='dispatch_not_sent')
                elif wire(row, intent) and row['state'] == 'dispatching':
                    calls.transition(db, ids['call_id'], 'failed', binding=bind, ids=ids,
                                     error='dispatch_not_sent', delivery='not_sent')
                    m16.finish_latest_attempt(db, ids['call_id'], 'abandoned', error='dispatch_not_sent')
                elif wire(row, intent) and row['state'] == 'failed' and row['error'] == 'dispatch_not_sent':
                    pass
                elif wire(row, intent) and row['state'] == 'reconciling':
                    # A prerequisite permit was granted before this transport
                    # write failed; retain unknown rather than asserting unsent.
                    pass
                else:
                    raise SafetyError('Unsent dispatch correlation mismatch')
            elif wire(row, intent) and row['state'] == 'dispatching':
                # The durable permit is the send linearization point. Never
                # translate an admitted-but-not-witnessed send into not_sent.
                calls.transition(db, ids['call_id'], 'reconciling', error='dispatch_permit_unconfirmed')
                m16.finish_latest_attempt(db, ids['call_id'], 'unknown', error='dispatch_permit_unconfirmed')
        elif row['message_id'] is None and row['state'] in ('queued','failed'):
            if row['state'] == 'queued':
                calls.transition(db, ids['call_id'], 'failed', error='dispatch_not_sent')
        elif wire(row, intent) and row['state'] in ('dispatching','reconciling'):
            db.execute("UPDATE call_details SET state='failed',error='dispatch_not_sent' WHERE call_id=?", (ids['call_id'],))
            calls.event(db, ids['call_id'], ids['revision'], 'failed', dict(messageId=ids['messageId'],epoch=bind['epoch'],
                        requestId=ids['requestId'],error='dispatch_not_sent',delivery='not_sent'))
        elif row['message_id'] is not None and row['message_id'] != ids['messageId']:
            # This attempt never committed its wire binding (prepare had not
            # run), while a later attempt now owns the durable call. Its
            # unsent handoff must only retire its own guards, never rewrite
            # the current attempt's state.
            pass
        elif not (wire(row, intent) and row['state']=='failed' and row['error']=='dispatch_not_sent'):
            raise SafetyError('Unsent dispatch correlation mismatch')
    if intent.key is not None:
        db.execute('DELETE FROM observation_guards WHERE workspace_id=? AND generation=? AND request_id=? AND '
                   'device_id=? AND epoch=? AND message_id IN (?,?,?,?)', (*intent.key,ids['requestId'],bind['deviceId'],
                   bind['epoch'],ids['messageId'],'proof:'+ids['messageId'],'write:'+ids['messageId'],'search:'+ids['messageId']))
