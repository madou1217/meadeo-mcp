"""Loop-owned, per-device inbox. Neither disconnect nor cancelling the waiter cancels disk work."""
import asyncio
import sqlite3

from ..agent_protocol import audit
from ..security import SafetyError
from .. import process_protocol as protocol
from . import dispositions, receipt_facts
from .dispatch import owned_io
from .resources import DeviceError
from .start_receipts import guard_settled, matches_final, late_source


class StartOwners:
    def __init__(self,channels):
        self.channels=channels
        self.devices={}
        self.finals={}  # replaces the previous per-device process_final notice slots

    def reserve(self,peer,ids,task,digest,future):
        slots=self.devices.setdefault(peer.binding['deviceId'],{})
        if len(slots)>=16:raise DeviceError('device_busy')
        owner=Inbox(self,peer,ids,task,digest,future)
        slots[ids['messageId']]=owner
        return owner

    def lookup(self,peer,mid):
        slot=self.devices.get(peer.binding['deviceId'],{}).get(mid)
        return slot if slot and slot.peer is peer and slot.open else None

    def for_call(self,peer,cid):
        return next((s for s in self.devices.get(peer.binding['deviceId'],{}).values()
                     if s.peer is peer and (s.open or s.worker and (s.result or any(k=='start' for k,_ in s.todo))) and s.ids['call_id']==cid),None)

    def late_final(self, peer, value, stamp):
        device = peer.binding['deviceId']
        slots = self.finals.setdefault(device, {})
        key = (peer.binding['epoch'], value['start_call_id'])
        owner = slots.get(key)
        if owner is None:
            if len(slots) >= 16:
                audit('receipt.unconfirmed', kind='process_final', reason='capacity', **peer.binding)
                return
            owner = slots[key] = LateFinal(self, peer, key)
        if owner.peer is peer:
            owner.offer(value, stamp)
        else:
            audit('receipt.unconfirmed',kind='process_final',reason='binding_mismatch',**peer.binding)

    def retire(self,peer):
        for slot in tuple(self.devices.get(peer.binding['deviceId'],{}).values()):
            if slot.peer is peer:slot.finish()

    async def close(self):
        slots=[s for device in tuple(self.devices.values()) for s in tuple(device.values())]
        for slot in slots:slot.finish()
        workers=[s.worker for s in slots if s.worker is not None]
        workers.extend(s.worker for slots in self.finals.values() for s in slots.values() if s.worker)
        if workers:await asyncio.wait(workers,timeout=2)
        if self.devices or self.finals:raise SafetyError('Received start facts not durably drained')


class Inbox:
    def __init__(self, registry, peer, ids, task, digest, future):
        self.registry,self.peer,self.ids,self.future=registry,peer,dict(ids),future
        self.task={k:task[k] for k in ('subject','tool','workspaceId','workspaceRevision')}
        self.base=dict(binding=dict(peer.binding),ids=self.ids,task=self.task,digest=digest)
        self.open = self.stuck = self.settled = self.marked = False
        self.deadline = self.timer = self.ack = self.result = self.worker = None
        self.todo = []
        self.finals = []

    def admit(self, deadline):
        self.open = True
        self.deadline = deadline
        self.timer = asyncio.get_running_loop().call_at(deadline, self.finish)

    def wake(self):
        if self.worker is None and not self.stuck:
            self.worker = asyncio.create_task(self.drain())

    def finish(self):
        self.open = False
        if self.timer:
            self.timer.cancel()
        if self.finals and self.worker is None and not self.stuck:
            self.wake()
        self.release()

    def release(self):
        if self.open or self.worker or self.stuck:
            return
        device = self.peer.binding['deviceId']
        slots = self.registry.devices.get(device)
        if slots and slots.get(self.ids['messageId']) is self:
            del slots[self.ids['messageId']]
            if not slots:
                del self.registry.devices[device]

    def unconfirmed(self, reason):
        audit('receipt.unconfirmed', kind='start', reason=reason, correlation=self.ids['call_id'], **self.peer.binding)
        if not self.marked:
            self.marked = True
            self.todo.append(('marker', {'unconfirmed': True}))
            self.wake()

    @property
    def file_task(self):return self.task
    expected_root=proof_source=None

    def receipt(self, ids, ack, frame, stamp):
        if self.stuck or ids != self.ids or not self.open or asyncio.get_running_loop().time() >= self.deadline:
            audit('receipt.unconfirmed',kind='start',reason='binding_or_deadline',**self.peer.binding)
            return
        if not protocol.utc_stamp(stamp):
            self.unconfirmed('invalid_time')
            return
        if ack:
            if self.ack is None:
                self.ack = stamp
                self.todo.append(('ack', dict(result=None, ack=stamp, stamp=None)))
                self.wake()
            elif self.ack != stamp:
                self.unconfirmed('conflict')
            return
        if not self.ack or any(frame[k] != self.task[k] for k in ('tool','workspaceId','workspaceRevision')):
            self.unconfirmed('binding_or_shape')
            return
        value = frame['result']
        if not protocol.valid_result('start_process', {}, value) or value.get('start_call_id', ids['call_id']) != ids['call_id']:
            self.unconfirmed('invalid_start_frame')
            return
        kept = {k:v for k,v in value.items() if k not in ('stdout','stderr')}
        item = ('start', dict(result=kept, ack=self.ack, stamp=stamp))
        if item in self.todo or (self.result is not None and item[1] == self.result):
            return
        if sum(kind == 'start' for kind,_ in self.todo) >= WITNESSES:
            self.unconfirmed('capacity')
            return
        if self.result is None and not any(k=='start' for k,_ in self.todo) and kept.get('code') == 'workspace_reregistration_required' and self.peer.registrations.get(
                self.task['workspaceId']) in (None, self.task['workspaceRevision']):
            self.registry.channels.observe_invalid(self.peer, self)
        self.todo.append(item)
        self.wake()
        return kept

    def final(self, result, stamp):
        if self.stuck:
            audit('receipt.unconfirmed',kind='process_final',reason='storage_unverified',**self.peer.binding)
            return
        witness = (result, stamp)
        if witness in self.finals:
            return
        if len(self.finals) >= WITNESSES:
            # No identity may be inferred from an unpaired final. If a start is
            # known, prefer a matching final over an unrelated pending one.
            starts = [d['result'] for k,d in self.todo if k == 'start']
            if self.result:
                starts.append(self.result['result'])
            matches = lambda val: any(matches_final(start, val) for start in starts)
            self.unconfirmed('capacity')
            victim = next((i for i,(v,_) in enumerate(self.finals) if not matches(v)), None)
            if victim is None or not matches(result):
                return
            self.finals.pop(victim)
        self.finals.append(witness)
        if self.result:
            self.wake()

    async def drain(self):
        try:
            while True:
                if self.todo:
                    kind, data = self.todo[0]
                    ok = await persist(self.registry.channels, self.base, kind, data,
                                       lambda: not self.open and len(self.todo)==1 and not self.finals)
                    self.todo.pop(0)
                    if ok is False:
                        self.unconfirmed('conflict')
                    elif ok and kind == 'start' and self.result is None:
                        self.result = data
                        self.settled = guard_settled(data['result'])
                        if data['result'].get('code')=='workspace_reregistration_required':
                            self.registry.channels.cleanup_invalid_root(self.peer,self.task['workspaceId'],self.task['workspaceRevision'])
                        audit('call.result', tool='start_process', **self.peer.binding, **self.ids)
                    continue
                if self.result and self.finals:
                    value, stamp = self.finals.pop(0)
                    if not matches_final(self.result['result'], value):
                        self.unconfirmed('conflict')
                        continue
                    data = dict(final=value, stamp=stamp)
                    ok = await persist(self.registry.channels,self.base,'final',data,
                                       lambda: not self.open and not self.todo and not self.finals)
                    if ok is False:
                        self.unconfirmed('conflict')
                    elif ok and self.peer.final_ack and not self.peer.closed:
                        self.registry.channels.enqueue_notice(self.peer,'committed_final',self.ids['call_id'],value,stamp)
                    continue
                if not self.open and self.finals:
                    self.finals.clear()
                    self.unconfirmed('no_confirmed_start')
                    continue
                break
            if self.result:
                if not self.future.done():
                    self.future.set_result(self.result['result'])
                self.finish()
        except (Exception, asyncio.CancelledError):
            self.stuck = True
            if not self.future.done():self.future.set_exception(DeviceError('receipt_unconfirmed'))
            audit('receipt.unconfirmed',kind='start',reason='storage_unverified',correlation=self.ids['call_id'],**self.peer.binding)
        finally:
            self.worker = None
            self.release()


# Per-dispatch compact alternatives; no additional device or effect slots.
WITNESSES = 4


async def persist(channels, base, kind, data, can_handoff):
    mid=base['ids']['messageId']
    prefix=kind
    op=dispositions.Disposition.effect(channels.service, prefix+'-'+mid, {**base,**data}, kind='start')
    noted=False
    while True:
        try:
            return await owned_io(op)
        except (OSError, sqlite3.Error) as exc:
            if not receipt_facts.transient(exc):raise
            if not noted and kind in ('ack','start'):
                audit('call.start_accounting_busy',kind='ack' if kind=='ack' else 'result',**base['binding'],**base['ids'])
            if not noted and kind in ('final','late-final'):
                audit('receipt.busy',kind='process_final',correlation=base['ids']['call_id'],**base['binding'])
            noted=True
            if channels.closing and op.durable.is_set() and can_handoff():return None
            await asyncio.sleep(.075)


class LateFinal:
    """A terminal notice after the start inbox closed: resolve only a committed original start."""
    def __init__(self, owners, peer, key):
        self.owners,self.peer,self.key=owners,peer,key
        self.pending=[]
        self.worker=None
        self.overflow=self.stuck=False

    def offer(self, result, stamp):
        if self.stuck:
            audit('receipt.unconfirmed',kind='process_final',reason='storage_unverified',correlation=self.key[1],**self.peer.binding)
            return
        if (result,stamp) in self.pending:return
        if len(self.pending)>=WITNESSES:
            self.overflow=True
            audit('receipt.unconfirmed',kind='process_final',reason='capacity',correlation=self.key[1],**self.peer.binding)
            return
        self.pending.append((result,stamp))
        if self.worker is None:self.worker=asyncio.create_task(self.drain())

    async def drain(self):
        channels=self.owners.channels
        device=self.peer.binding['deviceId']
        try:
            while True:
                try:
                    base=await owned_io(late_source,channels.service,dict(self.peer.binding),self.key[1]);break
                except (OSError, sqlite3.Error) as exc:
                    if not receipt_facts.transient(exc):raise
                    await asyncio.sleep(.075)
            if base is not None:
                while self.pending or self.overflow:
                    if self.pending:
                        value,stamp=self.pending[0]
                        ok=await persist(channels,base,'late-final',dict(final=value,stamp=stamp),lambda:len(self.pending)==1 and not self.overflow)
                        self.pending.pop(0)
                        if ok and self.peer.final_ack and not self.peer.closed:
                            channels.enqueue_notice(self.peer,'committed_final',self.key[1],value,stamp)
                        elif ok is False:
                            audit('receipt.unconfirmed',kind='process_final',reason='conflict',correlation=self.key[1],**self.peer.binding)
                    else:
                        self.overflow=False
                        await persist(channels,base,'late-marker',{'unconfirmed':True},lambda:not self.pending and not self.overflow)
            else:
                audit('receipt.unconfirmed',kind='process_final',reason='no_confirmed_start',correlation=self.key[1],**self.peer.binding)
        except (Exception,asyncio.CancelledError):
            audit('receipt.unconfirmed',kind='process_final',reason='storage_unverified',correlation=self.key[1],**self.peer.binding)
            self.stuck=True
            return  # keep quota and make drain fail; never silently forget an unverified fact
        slots=self.owners.finals[device];del slots[self.key]
        if not slots:del self.owners.finals[device]
