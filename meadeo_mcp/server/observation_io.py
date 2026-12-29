"""Bounded receipt accounting. DB workers get values, never a Peer, Grant or socket."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import sqlite3

from starlette.websockets import WebSocketDisconnect, WebSocketDisconnected

from ..agent_protocol import audit
from ..security import SafetyError
from . import calls, workspace_roots
from .resources import DEVICES, DeviceError, service_key
from .store import busy
from .receipt_facts import transient


@dataclass(frozen=True)
class Guard:
    workspace: str
    generation: int
    message: str
    request: str
    device: str
    epoch: int

    @property
    def args(self):
        return self.workspace, self.generation, self.message, self.request, self.device, self.epoch


MATCH = 'workspace_id=? AND generation=? AND message_id=? AND request_id=? AND device_id=? AND epoch=?'


def settle(service, guard):
    with service.session(write=True, no_wait=True) as (db, _):
        db.execute('DELETE FROM observation_guards WHERE ' + MATCH, guard.args)


def expire(service, guard):
    # Only the original read/confirmation observation timer may compact its
    # recovery obligation. This never changes the underlying call/start/drain.
    with service.session(write=True, no_wait=True) as (db, _):
        removed = db.execute('DELETE FROM observation_guards WHERE ' + MATCH, guard.args).rowcount
        if removed:
            db.execute('INSERT OR REPLACE INTO observation_guards VALUES(?,?,?,?,?,?)',
                       (*guard.args[:2], f'expired:{guard.epoch}', guard.message, guard.device, guard.epoch))


def settled_markers(db, workspace, generation, device, epoch):
    # Taken BEFORE sending a reproof. A newer expiry replaces the time-out
    # marker's request field; exact deletion then leaves that newer marker.
    return tuple(Guard(*row) for row in db.execute('''SELECT g.* FROM observation_guards g
        WHERE g.workspace_id=? AND g.generation=? AND g.device_id=? AND g.epoch<=? AND (
          (g.message_id='expired:'||g.epoch) OR (g.message_id='migration' AND g.epoch=0)
          OR (g.epoch<? AND g.message_id IN ('search-watch','search-watch:'||g.epoch) AND EXISTS (SELECT 1 FROM session_drains s
              WHERE s.device_id=g.device_id AND s.epoch=g.epoch AND s.drained=1))
          OR (g.epoch<? AND g.message_id LIKE 'proof:%')
          OR (length(g.message_id)=32 AND EXISTS (SELECT 1 FROM call_details d JOIN calls c USING(call_id)
              WHERE c.device_id=g.device_id AND d.workspace_id=g.workspace_id AND d.workspace_revision=g.generation
                AND d.epoch=g.epoch AND d.request_id=g.request_id AND d.message_id=g.message_id
                AND d.result IS NOT NULL AND d.state IN ('succeeded','failed')
                AND ((d.permission!='exec' AND d.tool NOT IN ('start_process','start_search') AND d.permission!='write')
                     OR (g.epoch<? AND d.tool='interact_with_process' AND d.permission='exec'
                         AND json_type(d.result,'$.writtenBytes')='integer' AND json_extract(d.result,'$.process_state')!='cleanup_unconfirmed' AND EXISTS
                         (SELECT 1 FROM events e JOIN call_event_details x USING(call_id,seq)
                          WHERE e.call_id=d.call_id AND e.revision=c.revision AND d.wire_revision=c.revision AND e.type=d.state
                          AND json_extract(x.detail,'$.messageId')=d.message_id AND json_extract(x.detail,'$.epoch')=g.epoch
                          AND json_type(x.detail,'$.stdinAckTime')='text')))
                AND coalesce(d.error,'')!='workspace_reregistration_required')))
        LIMIT 32''', (workspace, generation, device, epoch, epoch, epoch, epoch)))


@dataclass(frozen=True)
class Negative:
    guard: Guard
    call: str
    revision: int
    subject: str | None
    tool: str | None
    expected_path: str | None
    expected_identity: tuple | None
    source_event: int | None
    worker_root: tuple | None = None

    def record(self, service):
        g = self.guard
        with service.session(write=True, no_wait=True) as (db, _):
            ids = dict(call_id=self.call, revision=self.revision, requestId=g.request, messageId=g.message)
            bind = dict(deviceId=g.device, epoch=g.epoch)
            if self.worker_root is not None:
                row = calls.record(db, self.call)
                if row is None:
                    return False
                subject = row['actor']
            else:
                subject = self.subject
                # The immutable correlation must still have its write-ahead row.
                args = (g.workspace, g.generation, 'proof:'+g.message, g.request, g.device, g.epoch) if self.expected_identity is not None else g.args
                if not db.execute('SELECT 1 FROM observation_guards WHERE ' + MATCH, args).fetchone():
                    return False
            task = dict(workspaceId=g.workspace, workspaceRevision=g.generation, subject=subject, tool=self.tool)
            expected = (dict(canonicalRoot=self.expected_path, rootIdentity=list(self.expected_identity))
                        if self.expected_identity is not None else None)
            return workspace_roots.invalidate_observation(db, service, bind, ids, task, expected, self.source_event,
                worker_root=list(self.worker_root) if self.worker_root is not None else None)


def heartbeat(service, device, epoch):
    from . import leases, m16
    with service.session() as (db, _):
        row = db.execute(DEVICES + ' AND d.device_id=? AND c.epoch=?',
                         (*service_key(service), device, epoch)).fetchone()
        if row is None:
            return False
        # The first heartbeat is allowed before last_heartbeat exists, but a
        # read transaction must never attempt an UPDATE lock upgrade. Verify
        # the lease here and persist the heartbeat only in the write session.
        present = db.execute('''SELECT 1 FROM device_leases l JOIN device_channels c
            ON c.device_id=l.device_id AND c.epoch=l.epoch WHERE l.device_id=? AND l.epoch=?
            AND c.revoked=0 AND l.ended_at IS NULL''', (device, epoch)).fetchone()
        if present is None:
            raise DeviceError('lease_fenced')
        grant_ids = m16.active_grant_ids_for_device(db, device, epoch)
    verdicts = m16.check_grant_verdicts(service, grant_ids)
    with service.session(write=True) as (db, _):
        row = db.execute(DEVICES + ' AND d.device_id=? AND c.epoch=?',
                         (*service_key(service), device, epoch)).fetchone()
        if row is None:
            return False
        leases.require(db, {"deviceId": device, "epoch": epoch}, heartbeat=True)
        m16.renew_device_leases(db, service, device, epoch, grant_verdicts=verdicts)
        return True


class Lane:
    """One loop owns admission and callbacks. No queue of waiting producers."""
    def __init__(self, workers, capacity):
        self.pool = ThreadPoolExecutor(workers, thread_name_prefix='meadeo-observation')
        self.capacity = capacity
        self.jobs = {}
        self.closed = False

    def offer(self, key, operation, complete, failed, *, finish_local=False, classify=False):
        if self.closed or key in self.jobs or len(self.jobs) >= self.capacity:
            return False

        async def run():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 8
            try:
                while True:
                    try:
                        result = await loop.run_in_executor(self.pool, operation)
                        break
                    except sqlite3.OperationalError as exc:
                        if not busy(exc) or loop.time() >= deadline or self.closed:
                            raise
                        await asyncio.sleep(.075)
                if finish_local or not self.closed:
                    await complete(result)
            except (DeviceError, SafetyError, OSError, sqlite3.Error, RuntimeError, TimeoutError, WebSocketDisconnect, WebSocketDisconnected) as exc:
                failed(('transient_io' if transient(exc) else 'storage_unverified') if classify else type(exc).__name__)
            finally:
                self.jobs.pop(key, None)

        self.jobs[key] = asyncio.create_task(run())
        return True

    async def close(self, *, preserve_queue=False, timeout=2):
        self.closed = True
        if self.jobs:
            _, pending = await asyncio.wait(tuple(self.jobs.values()), timeout=timeout)
            if pending:
                audit('workspace.invalidation_unconfirmed', reason='shutdown', count=len(pending))
        self.pool.shutdown(wait=False, cancel_futures=not preserve_queue)


class Settlements:
    """An observation owns its slot until exact retirement, even on transient I/O failure."""
    def __init__(self, capacity, workers, *, strict=False):
        self.capacity = capacity
        self.strict = strict
        self.handoffs = {}
        self.reserved = set()
        self.lane = Lane(workers, capacity)
        self.pending = {}
        self.retry = {}  # one timer per occupied slot, no queue of producers
        self.closed = False

    def reserve(self, key):
        if self.closed or len(self.reserved) >= self.capacity or key in self.reserved:
            raise DeviceError('device_busy')
        self.reserved.add(key)

    def retain_handoff(self, key, durable):
        if key not in self.reserved or key in self.handoffs:
            raise SafetyError('Invalid receipt owner')
        self.handoffs[key] = durable

    def discard(self, key):
        self.handoffs.pop(key, None)
        self.reserved.discard(key)

    async def disposition(self, key, operation, fields, *, retired=None):
        # The exchange remains an owner through the actual publish thread,
        # even when cancelled. Failed handoff retains a bounded retry slot.
        from .dispatch import owned_io
        self.retain_handoff(key, operation.durable)
        try:
            await owned_io(operation.handoff)
        finally:
            self.redo(key, operation, fields, retired=retired)

    def submit(self, key, service, guard, expired):
        operation = expire if expired else settle
        self.redo(key,lambda: operation(service, guard), dict(deviceId=guard.device,epoch=guard.epoch,messageId=guard.message,requestId=guard.request))

    def redo(self, key, operation, fields, *, retired=None, received=None):
        if key not in self.reserved:
            raise SafetyError('Missing observation reservation')

        async def complete(outcome):
            self.pending.pop(key,None)
            self.handoffs.pop(key,None)
            # A conflict may already have a second authenticated witness. Keep
            # the same reserved slot through its callback, even during drain.
            if received is None:
                self.discard(key)
            if received is not None:
                # The completion can admit a subsequent *different* witness
                # for the same original dispatch. redo defers the new offer.
                received(outcome)
            elif retired is not None:
                retired()

        def failed(reason):
            audit('workspace.observation_unconfirmed', reason=reason, **fields)
            if reason=='storage_unverified' and received is not None:
                # Fail closed: never retry integrity failures as contention.
                self.handoffs.pop(key,None)
                return
            if not self.closed:
                self.retry[key] = asyncio.get_running_loop().call_later(1, offer)

        def offer():
            self.retry.pop(key, None)
            if not self.lane.offer(key, operation, complete, failed, finish_local=True,classify=received is not None):
                failed('capacity')
        self.pending[key] = offer
        if key in self.lane.jobs:
            asyncio.get_running_loop().call_soon(offer)
        else:
            offer()

    async def close(self):
        self.closed = True
        for key,timer in tuple(self.retry.items()):
            timer.cancel()
            self.pending[key]()  # final bounded attempt before the executor closes
        self.retry.clear()
        remaining=2
        if self.strict:
            # Admitted callbacks may offer the next already-received item. Do
            # not close their executor under them; share the original deadline.
            loop=asyncio.get_running_loop(); deadline=loop.time()+remaining
            while self.pending and loop.time()<deadline:
                await asyncio.sleep(min(.025,deadline-loop.time()))
            remaining=max(0,deadline-loop.time())
        await self.lane.close(preserve_queue=self.strict,timeout=remaining)  # strict owners are never silently cancelled
        if self.reserved:
            audit('workspace.observation_unconfirmed', reason='shutdown', count=len(self.reserved))
        if self.strict and any(key not in self.handoffs or not self.handoffs[key].is_set()
                               for key in self.reserved):
            raise SafetyError('Receipt shutdown without confirmed settlement or durable handoff')
