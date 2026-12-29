"""Bounded challenge/response for an already observed, never replayed info call."""
import asyncio
import uuid

from starlette.websockets import WebSocketDisconnect, WebSocketDisconnected

from .. import info_receipts
from ..agent_protocol import audit, correlation, identifier
from . import calls, info_history, leases
from .resources import DeviceError


class Confirmations:
    def __init__(self):
        self.waiters = {}

    def retire(self):
        for _, waiter in self.waiters.values():
            if not waiter.done():
                waiter.set_result('unavailable')

    def deliver(self, frame):
        ids = correlation(frame)
        key = frame['confirmationId']
        if identifier(key) and frame['outcome'] in info_receipts.OUTCOMES:
            item = self.waiters.get(key)
            if item and ids == item[0] and not item[1].done():
                item[1].set_result(frame['outcome'])

    async def exchange(self, channels, peer, cid, kind, recheck, authorize):
        # The independently generated ID binds the full challenge, not just the digest.
        if peer.closed or cid in channels.confirming or len(self.waiters) >= 16:
            return 'unavailable'
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 3
        token = str(uuid.uuid4())
        future = loop.create_future()
        fields = None

        def current(db):
            if (loop.time() >= deadline or channels.peers.get(peer.binding['deviceId']) is not peer
                    or not channels.available(peer, peer.binding['epoch'])):
                raise DeviceError('lease_fenced')
            leases.require(db, peer.binding)
            authorize(db)
            row = calls.record(db,cid)
            if (not row or row['state'] != 'succeeded' or row['tool'] != 'get_device_info'
                    or row['instance_id'] != channels.service.instance or row['device_id'] != peer.binding['deviceId']
                    or row['epoch'] > peer.binding['epoch'] or (kind == 'info_confirmed' and row['epoch'] != peer.binding['epoch'])):
                raise DeviceError('receipt_not_confirmable')
            history = {}
            if info_history.check(db,row,confirmation=history) or 'receivedAt' not in history:
                raise DeviceError('receipt_not_confirmable')
            confirmed = history.pop('confirmed')
            history.pop('required')
            challenge = dict(call_id=cid, revision=row['wire_revision'], messageId=row['message_id'],
                             requestId=row['request_id'], originalEpoch=row['epoch'], confirmationId=token, **history)
            if fields is not None and fields != challenge:
                raise DeviceError('receipt_not_confirmable')
            return challenge, confirmed

        # Reserve through the final authorization/commit, including both queueing windows.
        # A reservation without correlation cannot accept an early reply.
        self.waiters[token] = (None, future)
        channels.confirming.add(cid)
        try:
            async with asyncio.timeout_at(deadline):
                await recheck()
                with channels.service.session() as (db, _):
                    fields, _ = current(db)
                async def fence():
                    # No network authorization under the send lock.
                    with channels.service.session() as (db, _):
                        current(db)
                    self.waiters[token] = (correlation(fields), future)
                await peer.send(kind, check_route=fence, **fields)
                outcome = await future
                if outcome not in ('confirmed','conflict'):
                    return 'unavailable'
                await recheck()
                with channels.service.session(write=True) as (db, _):
                    _, confirmed = current(db)
                    if outcome == 'conflict' or not confirmed:
                        detail = dict(outcome=outcome, confirmationId=token, leaseEpoch=peer.binding['epoch'],
                                      originalEpoch=fields['originalEpoch'], resultSha256=fields['resultSha256'])
                        if outcome == 'conflict':
                            detail['error'] = calls.INFO_CONFLICT
                        calls.event(db,cid,fields['revision'],'info_confirmation',detail)
                audit('call.info_confirmation', operation=kind, confirmationId=token, outcome=outcome,
                      originalEpoch=fields['originalEpoch'], **peer.binding, **correlation(fields))
                return outcome
        except (TimeoutError, DeviceError, OSError, WebSocketDisconnect, WebSocketDisconnected):
            return 'unavailable'
        finally:
            self.waiters.pop(token,None)
            future.cancel()
            channels.confirming.discard(cid)
