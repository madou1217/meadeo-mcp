"""Evidence for one read-only device-info operation, in the caller's transaction."""
from datetime import datetime
import json
import re

from .. import info_receipts
from ..agent_protocol import correlation, identifier, valid_info
from ..security import SafetyError

CONFLICT = 'receipt_history_conflict'
INCOMPLETE = 'receipt_history_incomplete'
PENDING = 'info_confirmation_pending'
ABSENT = object()
# One dispatch only. A legal chain has at most eight observations, including recovery.
NEXT = {None: {'queued'}, 'queued': {'dispatching'}, 'dispatching': {'dispatched', 'reconciling'},
        'dispatched': {'acknowledged', 'reconciling'}, 'acknowledged': {'succeeded', 'reconciling'},
        'reconciling': {'unknown', 'succeeded'}, 'unknown': {'succeeded'}}


def agent_utc(value):
    if not isinstance(value, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)', value):
        return None
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None


def ordered(ack, execution):
    a, b = agent_utc(ack), agent_utc(execution)
    return a is not None and b is not None and a <= b


def check(db, row, *, binding=None, ids=None, executed=ABSENT, received=ABSENT, lookup=False, confirmation=None):
    """None = verified. Never substitute a server timestamp for either agent observation."""
    if not db.in_transaction:
        raise SafetyError('Receipt validation requires a transaction')
    key_ids = {k:row[col] for k,col in (('call_id','call_id'), ('messageId','message_id'),
                                        ('requestId','request_id'), ('revision','wire_revision'))}
    target = {'deviceId':row['device_id'], 'epoch':row['epoch']}
    if (row['error'] == CONFLICT or row['tool'] != 'get_device_info' or row['revision'] != key_ids['revision']
            or type(target['epoch']) is not int or target['epoch'] < 1 or not identifier(target['deviceId'])
            or (binding is not None and any(binding.get(k) != v for k,v in target.items()))
            or (ids is not None and ids != key_ids)):
        return CONFLICT
    try:
        correlation(key_ids)
    except SafetyError:
        return CONFLICT
    if not db.execute('SELECT 1 FROM instance WHERE singleton=1 AND instance_id=?',(row['instance_id'],)).fetchone():
        return CONFLICT
    args = {'deviceId':target['deviceId']}
    if row['request_digest'] not in {info_receipts.digest(v) for v in (args, dict(args, **{'async':True}),
                                                                             dict(args, **{'async':False}))}:
        return CONFLICT
    previous, ack, have_ack = None, ABSENT, False
    required = confirmed = False
    expectation = None
    history = db.execute('''SELECT e.seq,e.revision,e.type,x.detail FROM events e
        LEFT JOIN call_event_details x USING(call_id,seq) WHERE e.call_id=? ORDER BY e.seq LIMIT 11''', (row['call_id'],))
    for seq,(number, revision, action, raw) in enumerate(history,1):
        if number != seq or raw is None:
            return INCOMPLETE
        if revision != row['revision'] or seq > 10:
            return CONFLICT
        try:
            detail = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            return CONFLICT
        if not isinstance(detail,dict) or detail.get('error') == CONFLICT:
            return CONFLICT
        if action == 'info_confirmation':
            if (previous != 'succeeded' or not expectation or not identifier(detail.get('confirmationId'))
                    or type(detail.get('leaseEpoch')) is not int or detail['leaseEpoch'] < target['epoch']
                    or detail.get('originalEpoch') != target['epoch'] or detail.get('resultSha256') != expectation['resultSha256']
                    or detail.get('outcome') != 'confirmed' or confirmed):
                return CONFLICT
            confirmed = True
            continue
        if action not in NEXT.get(previous, ()):
            return CONFLICT
        if action in ('dispatching', 'succeeded') and 'infoConfirmationRequired' in detail:
            if detail['infoConfirmationRequired'] is not True:
                return CONFLICT
            required = True
        if action == 'queued' and detail != {'requestId':row['request_id']}:
            return CONFLICT
        if action in ('dispatching','dispatched','acknowledged','succeeded') and (
                type(detail.get('epoch')) is not int or detail['epoch'] != target['epoch'] or
                detail.get('messageId') != key_ids['messageId'] or type(detail.get('wireRevision',revision)) is not int
                or detail.get('wireRevision', revision) != revision):
            return CONFLICT
        if action == 'acknowledged':
            have_ack, ack = True, detail.get('agentTime',ABSENT)
            if ack is not ABSENT and agent_utc(ack) is None:
                return CONFLICT
        if action == 'succeeded':
            try:
                result = json.loads(row['result'])
            except (ValueError, TypeError, RecursionError):
                return CONFLICT
            if not valid_info(result) or info_receipts.digest(result) != detail.get('resultSha256') or row['error']:
                return CONFLICT
            stamp = detail.get('agentTime',ABSENT)
            start = ack
            if 'reconciliation' in detail:
                proof = detail['reconciliation']
                if (previous not in ('reconciling','unknown') or not isinstance(proof,dict)
                        or type(proof.get('lookupEpoch')) is not int or proof['lookupEpoch'] < target['epoch']):
                    return CONFLICT
                start = proof.get('receivedAt')
                if (have_ack and ack != start) or not ordered(start,stamp):
                    return CONFLICT
                body = dict(dispatch=info_receipts.dispatch(row['instance_id'],target,key_ids),
                            receivedAt=start, executedAt=stamp, result=result)
                if proof.get('receiptSha256') not in tuple(info_receipts.digest(dict(body,state=s))
                                                          for s in ('executed','confirmed')):
                    return CONFLICT
            elif (previous != 'acknowledged' or not ((ack is stamp is ABSENT and
                    row['request_digest'] != info_receipts.digest(dict(args, **{'async':True}))) or ordered(ack,stamp))):
                return CONFLICT
            if ordered(start, stamp):
                expectation = dict(receivedAt=start, executedAt=stamp, resultSha256=detail['resultSha256'])
        previous = action
    if previous != row['state']:
        return INCOMPLETE if previous is None or row['state'] in NEXT.get(previous,()) else CONFLICT
    if previous == 'succeeded':
        if confirmation is not None:
            if expectation:
                confirmation.update(expectation)
            confirmation.update(required=required, confirmed=confirmed)
        elif required and not confirmed:
            return PENDING
    if lookup:
        if previous not in ('unknown','reconciling'):
            return INCOMPLETE
        if received is not ABSENT and have_ack:
            if ack is ABSENT:
                return INCOMPLETE
            if received != ack:
                return CONFLICT
        if executed is ABSENT:
            return None  # Only the original dispatch and available ACK evidence were checked.
    if executed is ABSENT:
        return None if previous == 'succeeded' else INCOMPLETE
    if received is ABSENT:
        return None if previous == 'acknowledged' and ordered(ack,executed) else CONFLICT
    if previous not in ('unknown','reconciling') or (have_ack and received != ack) or not ordered(received,executed):
        return CONFLICT
    return None
