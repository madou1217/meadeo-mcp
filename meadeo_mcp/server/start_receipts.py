"""Process-start facts: validate the original dispatch, not the lifetime of its waiter."""
from datetime import datetime
import json

from .. import process_protocol as protocol
from ..security import SafetyError
from . import calls, receipt_facts, workspace_roots
from .receipt_facts import Conflict
from .observation_io import MATCH
from .resources import ACTIVE_GRANTS, DEVICES, service_key


def guard_settled(result):
    if not result:
        return False
    if 'session_id' not in result:
        return (result.get('code') in {'invalid_cwd','pty_unsupported','execution_lease_expired','process_busy'}
                or result.get('startCleanup') == 'confirmed')
    return result.get('code') != 'process_cleanup_unconfirmed' and result['process_state'] != 'cleanup_unconfirmed'


def event_detail(db, row, kind):
    rows = db.execute('SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq) '
                      'WHERE e.call_id=? AND e.revision=? AND e.type=? LIMIT 2',
                      (row['call_id'], row['revision'], kind)).fetchall()
    if len(rows) > 1:
        raise SafetyError('Ambiguous start history')
    return json.loads(rows[0][0]) if rows else None


def check_time(value):
    if not protocol.utc_stamp(value):
        raise Conflict('Invalid receipt time')


def apply(service, db, fact, *, validate_only=False):
    bind, ids, task = fact['binding'],fact['ids'],fact['task']
    row = receipt_facts.original(service,db,bind,ids,task,fact['digest'])
    cid, rev = row['call_id'],row['revision']
    if task['tool']!='start_process' or set(task)!={'tool','workspaceId','workspaceRevision','subject'}:
        raise SafetyError('Invalid start source')
    if fact.get('unconfirmed') is True:
        if set(fact)!={'binding','ids','task','digest','unconfirmed'}:raise SafetyError('Invalid start marker')
        if not validate_only:
            receipt_facts.quarantine(db, row)
        return
    if 'final' in fact:
        return final_fact(db,row,fact['final'],fact['stamp'],validate_only=validate_only)
    result, ack, stamp = fact['result'],fact['ack'],fact['stamp']
    check_time(ack)
    if result is not None:
        check_time(stamp)
        if (not protocol.valid_result('start_process',{},result) or result.keys()-
                (protocol.IDENTITY | protocol.STATUS | {'code','startCleanup'}) or result.get('start_call_id',cid)!=cid):
            raise Conflict('Start result mismatch')
    prior = event_detail(db,row,'acknowledged') or event_detail(db,row,'start_ack_received')
    if prior and (prior.get('messageId'),prior.get('epoch'),prior.get('agentTime'))!=(ids['messageId'],bind['epoch'],ack):
        raise Conflict('Conflicting start ACK')
    terminal = row['state'] in ('succeeded','failed')
    if terminal:
        if not prior or row['result'] is None:
            raise SafetyError('Start history not confirmed')
        event=event_detail(db,row,row['state'])
        if not event or event.get('resultSha256')!=calls.digest(json.loads(row['result'])):
            raise SafetyError('Stored start result lacks its event')
        if result is not None and (calls.encode(result)!=row['result'] or event.get('agentTime')!=stamp):
            raise Conflict('Conflicting start result')
    elif row['state'] not in ('dispatching','dispatched','acknowledged','reconciling'):
        raise SafetyError('Unverifiable start state')
    if not terminal and result and 'session_id' in result and db.execute(
            'SELECT 1 FROM process_routes WHERE session_id=? OR start_call=?',(result['session_id'],cid)).fetchone():
        raise Conflict('Start identity already assigned')
    early=fact.get('early')
    if early:
        if not result or not matches_final(result,early[0]):raise Conflict('Unbound early final')
        check_time(early[1])
    if validate_only:
        return
    if not prior:
        if row['state']=='reconciling':
            calls.event(db,cid,rev,'start_ack_received',dict(messageId=ids['messageId'],epoch=bind['epoch'],agentTime=ack))
        else:
            if row['state']=='dispatching':
                calls.transition(db,cid,'dispatched',binding=bind,ids=ids,agent_time=ack)
            calls.transition(db,cid,'acknowledged',binding=bind,ids=ids,agent_time=ack)
    if result is None:
        return
    if not terminal:
        # Record the historical identity even after revocation. A route is only
        # usable with the original active generation *and* channel epoch. Never
        # install a controllable route on a retired registration/epoch.
        current=db.execute(f'''SELECT 1 FROM ({ACTIVE_GRANTS}) g JOIN ({DEVICES}) d USING(device_id)
            WHERE g.workspace_id=? AND g.generation=? AND g.device_id=? AND d.epoch=? AND g.manager=d.issued_by
            AND g.instance_id=? AND g.issuer=? AND g.owner=d.owner AND g.subject=? AND d.owner=g.subject
            AND instr(','||g.permissions||',',',exec,')>0''',(*service_key(service),task['workspaceId'],
            task['workspaceRevision'],bind['deviceId'],bind['epoch'],service.instance,service.settings.issuer,task['subject'])).fetchone()
        error=result.get('code')
        if error=='workspace_reregistration_required' and current:
            workspace_roots.invalidate_observation(db,service,bind,ids,task,None)
        calls.transition(db,cid,'failed' if error else 'succeeded',binding=bind,ids=ids,result=result,error=error,
                         agent_time=stamp,start_ack=ack,create_route=bool(current))
    if early:
        final_fact(db,calls.record(db,cid),*early,validate_only=False)
    if guard_settled(result):
        db.execute('DELETE FROM observation_guards WHERE '+MATCH,(task['workspaceId'],task['workspaceRevision'],
                   ids['messageId'],ids['requestId'],bind['deviceId'],bind['epoch']))
    return True


def matches_final(initial,result):
    return ('session_id' in initial and protocol.valid_result('start_process',{},result)
            and not result.keys()-(protocol.IDENTITY|protocol.STATUS|{'code'}) and result.get('process_state')!='running'
            and all(initial.get(k)==result.get(k) for k in protocol.IDENTITY)
            and (initial['process_state']=='running' or all(initial.get(k)==result.get(k) for k in protocol.STATUS|{'code'})))


def final_fact(db, row, result, stamp, *, validate_only):
    """No enrollment from a final notice; compare to the committed start itself."""
    check_time(stamp)
    initial=json.loads(row['result']) if row['result'] else {}
    event=event_detail(db,row,row['state'])
    if (row['state'] not in ('failed','succeeded') or not event or event.get('resultSha256')!=calls.digest(initial)
            or (event.get('epoch'),event.get('messageId'))!=(row['epoch'],row['message_id'])
            or not protocol.utc_stamp(event.get('agentTime')) or initial.get('start_call_id',row['call_id'])!=row['call_id']):
        raise SafetyError('Missing committed start evidence')
    if (not matches_final(initial,result) or not protocol.utc_stamp(initial['started_at'])
            or datetime.fromisoformat(stamp)<datetime.fromisoformat(initial['started_at'])):
        raise Conflict('Final does not match verified start')
    prior=event_detail(db,row,'process_final')
    detail={**result,'epoch':row['epoch'],'agentTime':stamp}
    if prior is not None and prior!=detail:
        raise Conflict('Conflicting final notice')
    if prior is None and not validate_only:
        calls.event(db,row['call_id'],row['revision'],'process_final',detail)
        if result.get('group_gone'):
            from . import m16
            m16.release_leases_for_call(db, row['call_id'], 'process_final')
        # The durable start-owner path also receives natural exit/timeout
        # notices. Project the verified final in the same transaction so M9
        # bind waiters cannot outlive a confirmed terminal execution.
        from . import m9
        m9.observe_process_final(db, row, result, stamp)


def late_source(service, bind, cid):
    with service.session(no_wait=True) as (db, _):
        row = calls.record(db, cid)
        if (not row or row['device_id'] != bind['deviceId'] or row['epoch'] != bind['epoch']
                or row['tool'] != 'start_process' or row['permission'] != 'exec'
                or row['state'] not in ('failed','succeeded') or row['result'] is None):
            return None
        ids=dict(call_id=cid,requestId=row['request_id'],messageId=row['message_id'],revision=row['revision'])
        task=dict(tool=row['tool'],subject=row['actor'],workspaceId=row['workspace_id'],workspaceRevision=row['workspace_revision'])
        receipt_facts.original(service,db,bind,ids,task,row['request_digest'])
        return dict(binding=bind,ids=ids,task=task,digest=row['request_digest'])
