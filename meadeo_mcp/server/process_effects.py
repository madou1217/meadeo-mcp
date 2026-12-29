"""Receive-only accounting for one authenticated stdin ACK/result pair."""
import asyncio
from dataclasses import asdict, dataclass
import json

from ..agent_protocol import audit
from .. import process_protocol
from ..security import SafetyError
from . import calls
from .receipt_facts import Conflict, original
from .resources import DeviceError


@dataclass(frozen=True)
class Target:
    sid: str
    size: int
    digest: str


def apply(service, db, bind, ids, task, target, kept, ack_stamp, stamp, *, validate_only=False):
    row = original(service, db, bind, ids, task, target.digest)
    # Derive the expected start from the *requested* SID; a received start ID
    # is never used to choose another user's durable record.
    route = db.execute('SELECT * FROM process_routes WHERE session_id=?',(target.sid,)).fetchone()
    start = calls.record(db,route['start_call']) if route else None
    if (not start or start['tool']!='start_process' or any(start[k]!=row[k] for k in
            ('actor','instance_id','issuer','device_id','epoch','workspace_id','workspace_revision','permission'))):
        raise SafetyError('Original stdin route unverified')
    original_result=json.loads(start['result']) if start['result'] else {}
    if (not process_protocol.valid_summary(original_result) or original_result.get('start_call_id')!=route['start_call'] or any(route[k]!=original_result.get(k) for k in
            ('session_id','pid','pgid','uid','started_at'))):
        raise SafetyError('Stored start and route disagree')
    if (task['tool']!='interact_with_process' or set(task)!={'tool','subject','workspaceId','workspaceRevision'}):
        raise SafetyError('Original stdin pair unverified')
    if not all(process_protocol.utc_stamp(v) for v in (ack_stamp, stamp)):
        raise Conflict('Invalid stdin receipt time')
    if (kept.keys() - (process_protocol.IDENTITY | process_protocol.STATUS | {'code','writtenBytes'})
            or 'writtenBytes' not in kept or not process_protocol.valid_result(task['tool'],{'session_id':target.sid},
                kept,input_bytes=target.size) or kept['start_call_id']!=route['start_call']
            or any(route[k]!=kept[k] for k in ('session_id','pid','pgid','uid','started_at'))):
        raise Conflict('Stdin result differs from original target')
    code, count = kept.get('code'), kept['writtenBytes']
    if ((code in ('stdin_busy','stdin_closed') and count != 0)
            or (code == 'stdin_partial' and target.size == 0)
            or (code not in ('stdin_busy','stdin_closed','stdin_partial','execution_lease_expired') and count != target.size)):
        raise Conflict('Inconsistent stdin byte count')
    state = 'failed' if 'code' in kept else 'succeeded'
    from .start_receipts import event_detail
    prior=event_detail(db,row,'acknowledged')
    if row['state']=='acknowledged' and not prior:
        raise SafetyError('Stored stdin ACK lacks its event')
    if prior and (prior.get('messageId'),prior.get('epoch'),prior.get('agentTime'))!=(ids['messageId'],bind['epoch'],ack_stamp):
        raise Conflict('Stdin ACK differs from original')
    if row['state'] == state and row['result'] == calls.encode(kept):
        event=event_detail(db,row,state)
        if not event or event.get('resultSha256')!=calls.digest(kept):
            raise SafetyError('Stored stdin result lacks its event')
        if (event.get('stdinAckTime'),event.get('agentTime'))!=(ack_stamp,stamp):
            raise Conflict('Conflicting stdin receipt times')
        return
    if row['state'] not in ('dispatching','dispatched','acknowledged','reconciling') or row['result'] is not None:
        raise Conflict('Conflicting stdin receipt')
    if validate_only:
        return
    if row['state'] == 'dispatching':
        row = calls.transition(db,ids['call_id'],'dispatched',binding=bind,ids=ids)
    if row['state'] == 'dispatched':
        calls.transition(db,ids['call_id'],'acknowledged',binding=bind,ids=ids,agent_time=ack_stamp)
    calls.transition(db,ids['call_id'],state,binding=bind,ids=ids,result=kept,error=kept.get('code'),
                     agent_time=stamp,stdin_ack=ack_stamp)


def minimum(result):
    return {k:v for k,v in result.items() if k in process_protocol.IDENTITY | process_protocol.STATUS | {'code','writtenBytes'}}


def receipt_for(obs, result, stamp):
    """Return only the future for this exact minimal effect and wire timestamp."""
    witness = minimum(result),stamp
    for item in obs.effects:
        if item[:2] == witness:return item[2]
    if obs.winner and obs.winner[:2] == witness:return obs.winner[2]
    return None


def enqueue(channels, peer, obs, result, stamp):
    if obs.ack_stamp is None or receipt_for(obs,result,stamp) is not None:return
    mid=obs.ids['messageId']; lane=channels.effect_io
    if sum(item[0] is not None for item in obs.effects)>=4:
        audit('receipt.unconfirmed',kind='stdin',reason='capacity',correlation=mid,**peer.binding)
        if obs.overflow:return
        obs.overflow=True
        item=(None,None,None)  # fixed marker; never retain the rejected frame
    else:
        item=(minimum(result),stamp,asyncio.get_running_loop().create_future())
    obs.effect_seen=True
    obs.effects.append(item)
    if len(obs.effects)==1:
        offer(channels,peer,obs)
    else:
        # The first fsync alone does not transfer the whole queue.
        lane.handoffs.pop(mid,None)


def offer(channels,peer,obs):
    from .dispositions import Disposition
    lane=channels.effect_io; mid=obs.ids['messageId']
    kept,stamp,receipt=obs.effects[0]
    fact=dict(binding=dict(peer.binding),ids=dict(obs.ids),task=dict(obs.file_task),target=asdict(obs.target))
    if receipt is None:fact['unconfirmed']=True
    else:fact.update(result=kept,ack=obs.ack_stamp,stamp=stamp)
    op=Disposition.effect(channels.service,mid,fact)
    if len(obs.effects)==1:lane.retain_handoff(mid,op.durable)

    def committed(ok):
        item=obs.effects.pop(0)
        if receipt is not None:
            receipt.set_result(ok)
            if ok:obs.winner=item
            else:
                obs.conflicted=True
                audit('receipt.unconfirmed',kind='stdin',reason='conflict',correlation=mid,**peer.binding)
        if obs.effects:
            offer(channels,peer,obs)
        elif obs.winner and not (obs.overflow or obs.conflicted) and obs.winner[0]['process_state']!='cleanup_unconfirmed':
            lane.discard(mid)
            if not obs.expired:
                channels.stdin_witnesses.remember(peer,obs)
                channels.release_observation(peer,mid,settle=True)
            else:channels.settle_observation(peer,obs,expired=True)
        elif obs.expired:
            lane.discard(mid)
            channels.settle_observation(peer,obs,expired=True)
        # With only conflicting witnesses, retain original window and guard.
    lane.redo(mid,op,dict(**peer.binding,**obs.ids),received=committed)


@dataclass
class CommittedPair:
    owner: object  # opaque lifetime of the authenticated connection, not its socket
    binding: dict
    ids: dict
    task: dict
    target: Target
    entered: bool = False
    ack: str | None = None
    winner: dict | None = None  # unset until the original effect commits
    stamp: str | None = None
    deadline: float = 0
    timer: object = None
    pending: bool = False
    recorded: bool = False


class CommittedWindow:
    """A second, receive-only index. Neither holds a guard nor grants disclosure."""
    def __init__(self, service):
        from .observation_io import Settlements
        self.service = service
        self.entries = {}
        self.io = Settlements(16, 2, strict=True)

    def reserve(self, peer, ids, task, target):
        # Before publication to the shared exchange table or dispatch prepare.
        # Reserve the very object that will receive the committed pair: no
        # second allocation of capacity, and no command/input in the index.
        if not isinstance(target,Target):raise SafetyError('Missing original stdin target')
        mid=ids['messageId']
        if self.io.closed or mid in self.entries or len(self.entries)>=self.io.capacity:
            raise DeviceError('device_busy')
        scope={k:task[k] for k in ('tool','workspaceId','workspaceRevision','subject')}
        pair=CommittedPair(peer.receipt_owner,dict(peer.binding),dict(ids),scope,target)
        self.entries[mid]=pair
        return pair

    def require_reserved(self, peer, obs):
        pair=obs.witness
        if (pair is None or self.entries.get(obs.ids['messageId']) is not pair or pair.winner is not None
                or pair.owner is not peer.receipt_owner or pair.binding!=peer.binding or pair.ids!=obs.ids
                or pair.task!=obs.file_task or pair.target!=obs.target):
            raise SafetyError('Stdin witness does not own this dispatch')
        return pair

    def release_unused(self,pair):
        if pair is not None and pair.winner is None and self.entries.get(pair.ids['messageId']) is pair:
            del self.entries[pair.ids['messageId']]

    def remember(self, peer, obs):
        pair=self.require_reserved(peer,obs)
        if not pair.entered:raise SafetyError('Unsent stdin cannot become a committed witness')
        loop=asyncio.get_running_loop()
        if peer.closed or loop.time()>=obs.deadline:return  # release with the original observation
        winner,stamp,_=obs.winner
        pair.timer=loop.call_at(obs.deadline,self.stop,pair.ids['messageId'],pair)
        pair.ack,pair.stamp,pair.deadline,pair.winner=obs.ack_stamp,stamp,obs.deadline,winner

    def stop(self,mid,pair):
        if self.entries.get(mid) is not pair:return
        if pair.timer is not None:pair.timer.cancel();pair.timer=None
        if not pair.pending:del self.entries[mid]

    def disconnect(self,peer):
        for mid,pair in tuple(self.entries.items()):
            if pair.winner is not None and pair.owner is peer.receipt_owner:self.stop(mid,pair)

    def accept(self,peer,ids,frame,stamp):
        mid=ids['messageId'];pair=self.entries.get(mid)
        if (pair is None or pair.winner is None or pair.owner is not peer.receipt_owner or pair.binding!=peer.binding
                or pair.ids!=ids or not all(frame[k]==pair.task[k] for k in ('tool','workspaceId','workspaceRevision'))):
            return False
        if asyncio.get_running_loop().time()>=pair.deadline or pair.timer is None or pair.recorded:return True
        result=frame['result']
        if not isinstance(result,dict) or 'writtenBytes' not in result or not process_protocol.utc_stamp(stamp):return True
        # Reject pages/malformed fields as candidates for persistence. An invalid
        # claimed effect is a disagreement, never a new trusted process identity.
        valid=process_protocol.valid_result(pair.task['tool'],{'session_id':pair.target.sid},result,input_bytes=pair.target.size)
        if valid and minimum(result)==pair.winner and stamp==pair.stamp:return True
        # Every disagreement with this immutable winner has the SAME idempotent
        # consequence. No frame queue, no SQL on the event loop, no caller future.
        if not pair.pending:
            self.io.reserve(mid);pair.pending=True
            def record():
                with self.service.session(write=True,no_wait=True) as (db,_):
                    row=calls.record(db,pair.ids['call_id'])
                    state='failed' if 'code' in pair.winner else 'succeeded'
                    if not row or row['state']!=state or row['result']!=calls.encode(pair.winner):
                        raise SafetyError('Committed stdin effect unverified')
                    apply(self.service,db,pair.binding,pair.ids,pair.task,pair.target,pair.winner,pair.ack,pair.stamp,validate_only=True)
                    from .receipt_facts import quarantine
                    quarantine(db,row)
                return True
            def recorded(ok):
                self.io.discard(mid);pair.pending=False;pair.recorded=True
                if pair.timer is None:self.stop(mid,pair)
            self.io.redo(mid,record,dict(**pair.binding,**pair.ids),received=recorded)
        return True

    async def close(self):
        for mid,pair in tuple(self.entries.items()):
            if pair.winner is not None:self.stop(mid,pair)
        # No single redo file claims an uncommitted conflict. Pending/unknown
        # storage explicitly fails strict shutdown instead of reporting success.
        await self.io.close()
        if self.entries:
            raise SafetyError('Stdin witness shutdown without ownership settlement')
