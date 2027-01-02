"""One authenticated live channel per device. All registry changes run on the ASGI loop."""
import asyncio
from contextlib import suppress
from collections.abc import Callable
from functools import partial
from weakref import WeakValueDictionary
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
import json
import secrets
import sqlite3
import time
import uuid

from starlette.responses import JSONResponse
from starlette.websockets import WebSocketState, WebSocket, WebSocketDisconnect, WebSocketDisconnected

from ..agent_protocol import (CHANNEL, CORRELATION, RECEIPT_HEADER, RECEIPT_VERSION, DRAIN_HEADER, EVENT_TIME_HEADER, FILE_HEADER, FILE_FRAME_LIMIT, M16_HEADER, M16_VERSION, STALE, WORKSPACE_CONFIRM_HEADER, audit, correlation, matches,
                              parse_frame, valid_info, valid_confirmation, valid_root_identity, identifier)
from .. import execution_lease, info_receipts, redaction, search_protocol, process_protocol, m9_protocol
from ..workspace_tools import observation_validator, valid_result, WRITE_TOOLS, permission as needed
from ..security import SafetyError
from . import calls, dispositions, drains, info_history, leases, m16, m9, offline, workspace_roots, process_effects, dispatch as delivery
from . import observation_io as obsio
from .info_confirmations import Confirmations
from .registration_proofs import RegistrationProofs
from .start_owners import StartOwners
from .devices import authorize_channel
from .resources import ACTIVE_GRANTS, DEVICES, DeviceError, ResourceRef, Scope, service_key, visible_devices
from .oauth import Refusal

from .store import busy


def _error_detail(exc):
    if isinstance(exc, (DeviceError, Refusal, SafetyError)):
        return str(exc)[:120]
    if isinstance(exc, sqlite3.Error):
        return (getattr(exc, 'sqlite_errorname', None) or type(exc).__name__ + ':' + str(exc)[:80])[:120]
    if isinstance(exc, OSError):
        return f"oserror:{exc.errno}"
    return type(exc).__name__


@dataclass
class Pending:
    ids: dict
    future: asyncio.Future
    check_route: Callable
    recheck: Callable
    registration: dict | None = None
    sent: asyncio.Event | None = None
    file_task: dict | None = None
    start_owner: object = None
    start_page: tuple | None = None
    expected_root: dict | None = None
    proof_generation: int | None = None
    proof_source: int | None = None
    dispatched_start: bool = False
    frames: asyncio.Queue | None = None
    accounting: asyncio.Task | None = None
    result_seen: bool = False
    entered: bool = False
    ack: bool = False
    authorize_write: Callable | None = None
    intent: delivery.Intent | None = None
    observation: object = None
    target: process_effects.Target | str | None = None
    queue_until: float | None = None


@dataclass
class RootObservation:
    # Bounded transient matcher; never retain a command, stdin, grant or page.
    ids: dict
    file_task: dict | None
    registration: dict | None
    expected_root: dict | None
    proof_generation: int | None
    proof_source: int | None
    deadline: float
    timer: asyncio.TimerHandle | None
    validates: Callable | None
    target: process_effects.Target | None = None
    witness: process_effects.CommittedPair | None = None
    ack_stamp: str | None = None
    effect_seen: bool = False
    effects: list = field(default_factory=list)
    winner: tuple | None = None
    overflow: bool = False
    conflicted: bool = False
    expired: bool = False
    ack: bool = False


class Peer:
    def __init__(self, ws, binding, channels):
        self.channels = channels
        self.ws, self.binding = ws, binding
        self.confirms_workspaces = ws.headers.getlist(WORKSPACE_CONFIRM_HEADER) == ["1"]
        self.event_time = ws.headers.getlist(EVENT_TIME_HEADER) == ["1"]
        self.info_receipts = self.event_time and ws.headers.getlist(info_receipts.HEADER) == ["1"]
        self.confirmations = (Confirmations() if self.info_receipts and
                              ws.headers.getlist(info_receipts.CONFIRM_HEADER) == ["1"] else None)
        self.files = self.confirms_workspaces and self.event_time and ws.headers.getlist(FILE_HEADER) == ["2"]
        self.drain_capable = self.files and ws.headers.getlist(DRAIN_HEADER) == ["1"]
        self.search_unavailable = ws.headers.getlist(search_protocol.HEADER) == ["unavailable"]
        self.m16 = (self.files and self.drain_capable
                    and ws.headers.getlist(M16_HEADER) == [M16_VERSION])
        self.processes = self.drain_capable and ws.headers.getlist(process_protocol.HEADER) == ["1"]
        self.process_root_notice = self.processes and ws.headers.getlist(process_protocol.ROOT_NOTICE_HEADER) == ["1"]
        self.final_ack = self.processes and ws.headers.getlist(process_protocol.FINAL_ACK_HEADER) == ["1"]
        self.searches = self.drain_capable and ws.headers.getlist(search_protocol.HEADER) == ["2"]
        self.receipts = self.drain_capable and ws.headers.getlist(RECEIPT_HEADER) == [RECEIPT_VERSION]
        self.execution_lease = self.files and ws.headers.getlist(execution_lease.HEADER) == [str(execution_lease.VERSION)]
        self.controls = None
        self.supervisor = None
        self.m9_sent = {}
        control_header = ws.headers.getlist(m9_protocol.HEADER)
        supervisor_header = ws.headers.getlist(m9_protocol.SUPERVISOR_HEADER)
        if self.processes and len(control_header) == 1 and len(supervisor_header) == 1:
            parsed = m9_protocol.parse_capabilities(control_header[0])
            if parsed is not None and m9_protocol.hex32(supervisor_header[0]):
                self.controls = parsed
                self.supervisor = supervisor_header[0]
        self.send_sequence = 0
        self.registrations = {}
        self.proofs = RegistrationProofs()
        self.active_searches = set()
        # A search can observe a changed root after the initial response. A
        # channel drain proves cleanup, not directory identity. One watch per
        # generation, not per worker or page.
        self.search_watches = set()
        self.invalidations = {}
        self.last = None  # First persisted heartbeat enables dispatch.
        self.opened = time.monotonic()
        self.received_at = self.opened  # Any authenticated frame proves socket liveness.
        self.write = asyncio.Lock()
        self.pending = {}
        self.queries = {}
        # Independently bounded from ordinary exchanges so a delayed start
        # cannot starve reads, stdin, cancellation or invalidation.
        self.starts = {}
        self.observations = {}
        self.receipt_owner = object()
        self.notices = {}  # (kind, original correlation) -> (immutable observation, worker)
        self.root_drains = {}
        self.closed = False

    def require_files(self, permission, tool=None):
        if tool in execution_lease.TOOLS and not self.execution_lease:
            raise DeviceError("execution_lease_unsupported")
        if permission == "exec" and not self.processes:
            raise DeviceError("process_unsupported")
        if tool in search_protocol.SCHEMAS and not self.searches:
            raise DeviceError("search_unavailable" if self.search_unavailable else "search_unsupported")
        if not self.files:
            raise DeviceError("file_tools_unsupported")
        if permission == "write" and not self.drain_capable:
            raise DeviceError("file_write_cleanup_unsupported")
        if permission == "write" and not self.receipts:
            raise DeviceError("file_write_receipt_unsupported")

    async def send(self, kind, *, revalidate=None, check_route=None, precheck=None, permit=None, admit=None, **fields):
        raw = json.dumps({**self.binding, **fields, 'type': kind}, ensure_ascii=False, separators=(',', ':'))
        while True:
            if revalidate:
                await revalidate()  # issuer I/O never owns the device writer
            queued = self.write.locked()
            sequence = self.send_sequence
            async with self.write:
                if self.closed or self.channels.peers.get(self.binding['deviceId']) is not self:
                    raise DeviceError('device_disconnected')
                if revalidate and (queued or self.send_sequence != sequence):
                    continue  # do not use authority acquired before waiting
                if check_route is not None:
                    route_result = check_route()
                    if hasattr(route_result, "__await__"):
                        await route_result
                if precheck:
                    checked = precheck()
                    if hasattr(checked, "__await__"):
                        await checked
                if permit:
                    allowed = permit()
                    if hasattr(allowed, "__await__"):
                        allowed = await allowed
                    if allowed is False:
                        raise DeviceError("send_permit_denied")
                if admit:
                    admit()  # memory-only; the original intent is already committed
                self.send_sequence += 1
                await self.ws.send_text(raw)
                return

    def retire(self, reason):
        if self.closed:
            return
        self.channels.admissions.changed(self.binding['deviceId'])
        self.closed = True
        for control_id, (kind, _) in tuple(self.m9_sent.items()):
            try:
                if kind == "revision":
                    m9.mark_revision_bind_unconfirmed(self.channels.service, control_id,
                                                      "agent_execution_lost", "device_disconnected")
                else:
                    m9.mark_control_unconfirmed(self.channels.service, control_id,
                                                "agent_execution_lost", "device_disconnected")
            except (sqlite3.Error, OSError, SafetyError) as exc:
                audit("control.cleanup_unconfirmed", controlId=control_id, **self.binding,
                      detail=_error_detail(exc))
        self.m9_sent.clear()
        # A bundle belongs to the exact receiving Peer and immutable execution
        # correlation. Retiring one channel must not consume another channel's
        # pause confirmation, including another device's in-flight snapshot.
        removed = 0
        for key in tuple(self.channels.m9_snapshots):
            if key[0] is self.receipt_owner:
                self.channels.m9_snapshots.pop(key, None)
                removed += 1
        audit("control.snapshots_retired", **self.binding, removedBundles=removed,
              remainingBundles=len(self.channels.m9_snapshots))
        for key in self.search_watches:
            self.channels.proof_fences[key] = object()
        self.search_watches.clear()
        for obs in self.observations.values():
            key = self.channels.observation_key(obs)
            if obs.timer is not None and self.registrations.get(key[0]) == key[1]:
                self.channels.proof_fences[key] = object()
        self.channels.stdin_witnesses.disconnect(self)
        self.channels.start_owners.retire(self)
        self.registrations.clear()
        if self.confirmations:
            self.confirmations.retire()
        for _, waiter in self.queries.values():
            if not waiter.done():
                waiter.set_result(None)
        for mid in tuple(self.observations):
            self.channels.release_observation(self, mid, expired=True)
        for _, worker in tuple(self.notices.values()):
            worker.cancel()
        for waiter in self.invalidations.values():
            if not waiter.done():
                waiter.set_result(False)
        for call in (*self.pending.values(), *self.starts.values()):
            if not call.future.done():
                audit("call.invalidated", reason=reason, **self.binding, **call.ids)
                call.future.set_result(None)

    async def close(self):
        with suppress(WebSocketDisconnect, WebSocketDisconnected, OSError, TimeoutError):
            async with asyncio.timeout(2), self.write:
                if self.ws.application_state != WebSocketState.DISCONNECTED:
                    await self.ws.close(code=1008)


class Channels:
    @staticmethod
    def m9_snapshot_key(peer, frame):
        return (peer.receipt_owner, *(frame.get(name) for name in (
            "deviceId", "epoch", "lineageId", "callId", "executionId",
            "sessionId", "supervisorId", "revision", "controlId", "messageId")))

    def __init__(self, service):
        self.service = service
        self.peers = {}
        self.admissions = delivery.Admissions()
        self.jobs = set()
        self.queued_workers = set()
        self.active_lookups = set()
        self.confirming = set()
        self.queue_worker = None
        self.m16_worker = None
        self.m9_worker = None
        self.m9_recovered = False
        self.m16_wake = asyncio.Event()
        self.m16_live = {}
        self.m9_snapshots = {}
        self.exchanges = set()
        self.closing = False
        self.accepting = 0
        self.projections = 0
        self.routing = 0
        # Frozen snapshots also support read-only projections on the API worker threads.
        self.root_holds = frozenset()
        # Startup runs before any listener accepts a read. Dispatch installed
        # these write-ahead guards, even if a crash preceded the timer callback.
        with service.session(no_wait=True) as (db, _):
            self.proof_fences = {tuple(row): object() for row in db.execute('''
                SELECT workspace_id,generation FROM observation_guards UNION
                SELECT workspace_id,workspace_revision FROM call_details
                    WHERE (tool='start_process' OR permission='write') AND message_id IS NOT NULL
                    AND state IN ('dispatching','dispatched','acknowledged','reconciling','unknown') UNION
                SELECT d.workspace_id,d.workspace_revision FROM call_details d JOIN calls c USING(call_id)
                JOIN device_channels ch ON ch.device_id=c.device_id JOIN workspaces w ON w.workspace_id=d.workspace_id
                WHERE d.tool='start_search' AND NOT (d.state='failed' AND coalesce(d.error,'')='dispatch_not_sent') AND d.epoch=ch.epoch AND w.status='active'
                AND NOT EXISTS (SELECT 1 FROM session_drains s WHERE s.device_id=c.device_id
                     AND s.epoch=d.epoch AND s.drained=1)''')}
        self.failure_writes = set()  # at most 16 unresolved dispositions per service
        self.guard_io = obsio.Settlements(16, 4)
        self.proof_io = obsio.Settlements(4, 2)
        self.start_owners = StartOwners(self)
        self.stdin_witnesses = process_effects.CommittedWindow(service)
        self.effect_io = obsio.Settlements(16, 4, strict=True)
        self.undo_io = obsio.Settlements(32, 4, strict=True)
        self.proof_undo_io = obsio.Settlements(4, 2, strict=True)
        self.negative_io = obsio.Lane(2, 16)
        self.heartbeat_io = obsio.Lane(4, 16)
        self.checking_roots = {}  # loop-owned temporary gates, bounded by the notice lane
        self.management_locks = WeakValueDictionary()
        self.drain_notifications = WeakValueDictionary()

    def disclosure_blocked(self, wid, generation):
        key = (wid, generation)
        return key in self.root_holds or key in self.proof_fences or key in self.checking_roots

    async def project(self, actor, project, *args, authenticate):
        """Project under this principal. Resample only ACLs used by disclosed rows."""
        if self.projections >= 64:
            raise Refusal(503, 'projection_unavailable', code='projection_busy')
        self.projections += 1
        try:
            # Discover the ACLs in a read transaction, then read under those
            # stamps. Only dependencies of *this* result can force a retry.
            # Never enumerate other principals or other workspaces' changes.
            samples = {}
            for _ in range(3):
                denied = self.root_holds.union(self.proof_fences, self.checking_roots)
                dependencies = set()
                def read():
                    try:
                        return project(actor, *args, blocked=lambda w,g: (w,g) in denied,
                                       depend=dependencies.add), None
                    except Refusal as exc:
                        return None, exc
                result, refusal = await delivery.owned_io(read)
                if not dependencies <= samples.keys():
                    samples = {k: self.admissions.sample(k, None) for k in dependencies}
                    continue
                if await delivery.owned_io(authenticate) != actor:
                    raise Refusal(403, 'authorization_changed')
                try:
                    for k in dependencies:
                        self.admissions.validate(samples[k])
                except DeviceError:
                    raise Refusal(503, 'projection_changed', code='projection_busy') from None
                actor.require_live()
                if refusal:
                    raise refusal
                return result
            raise Refusal(503, 'projection_changed', code='projection_busy')
        except DeviceError as exc:
            if str(exc) in {'resource_forbidden','workspace_forbidden'}:
                raise Refusal(403, 'authorization_changed') from None
            if str(exc) in {'device_not_found','workspace_not_found','process_session_not_found','search_not_found'}:
                raise Refusal(404, 'resource_not_found') from None
            raise Refusal(503, 'projection_unavailable', code='projection_busy') from None
        finally:
            self.projections -= 1

    def available(self, peer, epoch):
        return (peer is not None and not peer.closed and peer.last is not None and peer.binding["epoch"] == epoch
                and time.monotonic() - peer.last < STALE)

    async def list_devices(self, actor, authenticate):
        def read(actor, *, blocked, depend):
            with self.service.session(no_wait=True) as (db, _):
                rows = visible_devices(db, self.service, actor)
                for row in rows:
                    depend(row["device_id"])
                return rows
        rows = await self.project(actor, read, authenticate=authenticate)
        devices = []
        for row in rows:
            peer = self.peers.get(row["device_id"])
            online = self.available(peer, row["epoch"])
            devices.append({"deviceId": row["device_id"], "name": row["name"], "epoch": row["epoch"],
                            "status": "online" if online else "offline",
                            "agentEventTime": peer.event_time if online else None})
        return {"devices": devices}

    async def submit(self, grant, ref, rid, rpc_id, args, progress=None, tool="get_device_info", *,
                     context=None, target=None, idempotency_key=""):
        if context is not None:
            return await self.submit_m16(grant, ref, rid, rpc_id, args, progress, tool,
                                         context=context, target=target, idempotency_key=idempotency_key)
        raise Refusal(401, "trusted_context_required", code="trusted_context_required")
        # Legacy shared-context dispatch is intentionally unreachable.
        start = time.monotonic()
        require_time = args.get("async", False)
        resume = args.get("resume_call_id")
        actor = grant.actor
        peer = self.peers.get(ref.device)
        available_epoch = peer.binding['epoch'] if peer and self.available(peer, peer.binding['epoch']) else None
        if available_epoch is not None:
            if ref.scope == Scope.WORKSPACE:
                peer.require_files(ref.permission, tool)
            if require_time and not peer.event_time:
                raise DeviceError('agent_event_time_unsupported')
        def accept(ref):
            with self.service.session(write=True, no_wait=True) as (db, _):
                file_task = None
                queue_until = None
                effective_rid = rid
                if ref.scope == Scope.WORKSPACE:
                    ref.authorize(db, self.service, actor)
                    state, _ = workspace_roots.binding(db, ref.workspace)
                    if ref.cleanup_only and tool != "kill_process":
                        raise DeviceError("workspace_forbidden")
                    if state != "confirmed" and not ref.cleanup_only:
                        raise DeviceError("workspace_root_confirmation_required" if state == "needs_confirmation"
                                          else "workspace_reregistration_required")
                    row = db.execute(f"SELECT generation FROM ({ref.grants}) WHERE workspace_id=?", (ref.workspace,)).fetchone()
                    if row is None:
                        raise DeviceError("workspace_registration_changed")
                    if ref.search_epoch is not None and (available_epoch != ref.search_epoch
                            or ref.workspace_revision != row["generation"]):
                        raise DeviceError("search_session_lost")
                    if ref.process_epoch is not None and (available_epoch != ref.process_epoch
                            or ref.workspace_revision != row['generation']):
                        raise DeviceError('process_session_lost')
                    ref = replace(ref, workspace_revision=row["generation"])
                    file_task = {"tool": tool, "arguments": {k: v for k,v in args.items() if k not in ("deviceId", "workspaceId", "async")},
                                 "workspaceId": ref.workspace, "workspaceRevision": ref.workspace_revision, "subject": ref.subject}
                    if tool in execution_lease.TOOLS:
                        if not execution_lease.valid(actor.expires_at):
                            raise DeviceError("execution_lease_unavailable")
                        file_task["leaseExpiresAt"] = actor.expires_at
                    if len(json.dumps(file_task, ensure_ascii=False).encode()) + 768 > FILE_FRAME_LIMIT:
                        raise DeviceError("file_frame_limit")
                if resume:
                    if tool != "get_device_info" or not require_time:
                        raise DeviceError("invalid_offline_resume")
                    ref.authorize(db, self.service, actor)
                    row = calls.record(db, resume)
                    if (not row or row["device_id"] != ref.device or row["actor"] != ref.subject or
                            row["instance_id"] != ref.instance or row["issuer"] != ref.issuer or row["tool"] != tool):
                        raise DeviceError("call_not_found")
                    entry = offline.entry(db, resume)
                    if not entry or entry[0] <= time.time():
                        raise DeviceError("offline_resume_unavailable")
                    queue_until, effective_rid = entry[0], row["request_id"]
                    accepted = calls.snapshot(row)
                else:
                    accepted = calls.snapshot(calls.accept(db, self.service, ref, actor, rid, rpc_id, args, tool))
                peer = self.peers.get(ref.device)
                if file_task and peer and self.available(peer, peer.binding["epoch"]):
                    peer.require_files(ref.permission, file_task["tool"])
                if require_time and peer and self.available(peer, peer.binding["epoch"]) and not peer.event_time:
                    raise DeviceError("agent_event_time_unsupported")
                if (not resume and require_time and not file_task
                        and not self.available(peer, peer.binding["epoch"] if peer else 0)):
                    queue_until = offline.admit(db, accepted["call_id"], ref.device, grant)
            return ref, file_task, accepted, queue_until, effective_rid

        if self.accepting >= 16:
            return {'code':'device_busy', 'requestId':rid, 'accepted':False}
        self.accepting += 1
        enqueue = asyncio.create_task(asyncio.to_thread(accept, ref))
        try:
            ref, file_task, accepted, queue_until, effective_rid = await asyncio.shield(enqueue)
        except asyncio.CancelledError:
            try:
                _, _, abandoned, _, _ = await enqueue
            except (sqlite3.Error, DeviceError, SafetyError, OSError, Refusal):
                pass  # The acceptance transaction rolled back.
            else:
                await self.record_failure(abandoned['call_id'], 'dispatch_not_sent')
            raise
        except sqlite3.OperationalError as exc:
            if not busy(exc):
                raise
            # No accepted transaction, worker, or device side effect. Never invent a handle.
            return {"code": "device_busy", "requestId": rid, "accepted": False}
        finally:
            self.accepting -= 1
        cid = accepted["call_id"]
        if queue_until is not None:
            if cid not in self.queued_workers:
                self.queued_workers.add(cid)
                worker = asyncio.create_task(self.wait_online(grant, ref, rid, cid, accepted["revision"], queue_until))
                self.jobs.add(worker)
                worker.add_done_callback(self.jobs.discard)
            return {**accepted, "offlineExpiresAt": queue_until}
        dispatch_rid = effective_rid
        audit("call.accepted", call_id=cid, requestId=rid, deviceId=ref.device, revision=accepted["revision"],
              acceptanceMs=(time.monotonic() - start) * 1000)
        target = (calls.digest(args) if tool=='start_process' else process_effects.Target(args['session_id'],len(args['input'].encode()),calls.digest(args))
                  if tool == 'interact_with_process' else None)
        task = asyncio.create_task(self.run_call(grant, ref, dispatch_rid, cid, accepted["revision"], require_time, file_task, target))
        self.jobs.add(task)
        task.add_done_callback(self.jobs.discard)
        if args.get("async"):
            return accepted
        if progress is not None:
            await progress(cid)
        wait = min(1,args.get('timeout_ms',1000)/1000) if ref.permission=='exec' else 1
        await asyncio.wait({task}, timeout=wait)
        # Recheck the original invocation's authority before returning a device result.
        try:
            await grant.recheck()
            sample = self.admissions.sample(ref.device, ref.workspace, (ref.workspace, ref.workspace_revision))
            actor = grant.actor
            def project():
                with self.service.session(no_wait=True) as (db, _):
                    ref.authorize(db, self.service, actor)
                    return calls.visible_snapshot(db, actor, calls.record(db, cid))
            current = await delivery.owned_io(project)
            self.admissions.validate(sample)
            if self.disclosure_blocked(ref.workspace, ref.workspace_revision):
                raise DeviceError('workspace_registration_changed')
            actor.require_live()
        except (DeviceError, Refusal, SafetyError, OSError, sqlite3.Error) as exc:
            if not file_task:
                raise
            code = (exc.tool_code if isinstance(exc, Refusal) else
                    str(exc) if isinstance(exc, DeviceError) else "device_unavailable")
            # These IDs belong to this submission. No lookup or device result
            # is exposed after the result authorization has failed.
            return {"call_id": cid, "requestId": rid, "code": code}
        # The task may have finished while OAuth was revalidated. A durable
        # result deliberately contains no page; it can never stand in for one.
        receipt = task.result() if task.done() and not task.cancelled() else None
        if tool == 'read_process_output' and (not current['error'] or (current['result'] or {}).get('session_id')):
            original = current['result'] or {}
            if (not receipt or receipt.get('messageId') != current['messageId'] or receipt.get('epoch') != current['epoch']
                    or receipt.get('call_id') != cid or receipt.get('requestId') != rid
                    or receipt.get('session_id') != args['session_id']
                    or any(receipt.get(k) != v for k,v in original.items())
                    or not process_protocol.complete_page(file_task['arguments'], receipt)
                    or (current.get('processFinal') and original.get('process_state') == 'running')):
                return {'call_id':cid,'requestId':rid,'session_id':args['session_id'],'state':current['state'],
                        'pageStatus':'not_delivered','code':current['error'] or 'output_page_pending',
                        'continueWith':{'tool':'read_process_output','arguments':dict(args)},
                        'statusTool':'get_tool_result'}
        if current["result"] is not None:
            route = {k: current[k] for k in ("workspaceId", "workspaceRevision", "permission") if k in current}
            final = current.get('processFinal')
            if final and current['result'].get('process_state') == 'running':
                # The original live bytes describe an earlier observation. Do not
                # present them as the final page; callers page the same SID again.
                current['result'] = {k: final[k] for k in
                    process_protocol.IDENTITY | process_protocol.STATUS | {'code'} if k in final}
            elif ref.permission=='exec' and receipt is not None:
                # Only the invoking client gets live bytes, after re-authorization.
                current['result']={**current['result'],**{k:receipt[k] for k in ('stdout','stderr') if k in receipt}}
            return {**current["result"], **route, "call_id": cid, "requestId": rid, "deviceId": ref.device,
                    "messageId": current["messageId"], "epoch": current["epoch"], "schemaVersion": 1,
                    "revision": current["revision"], "state": current["state"]}
        if current["error"]:
            current["code"] = current["error"]
        return current

    def start_m16_worker(self):
        if self.closing or (self.m16_worker is not None and not self.m16_worker.done()):
            return
        self.m16_worker = asyncio.create_task(self.m16_queue_loop())
        self.jobs.add(self.m16_worker)
        self.m16_worker.add_done_callback(self.jobs.discard)

    def start_m9_worker(self):
        if self.closing or (self.m9_worker is not None and not self.m9_worker.done()):
            return
        self.m9_worker = asyncio.create_task(self.m9_loop())
        self.jobs.add(self.m9_worker)
        self.m9_worker.add_done_callback(self.jobs.discard)

    def _m9_pending(self):
        with self.service.session() as (db, _):
            items = [("control", cid) for cid in m9.pending_control_ids(db)]
            items += [("revision", cid) for cid in m9.pending_revision_bind_ids(db)]
            return items

    async def m9_loop(self):
        if not self.m9_recovered:
            try:
                await asyncio.to_thread(self._m9_recover)
            except (sqlite3.Error, OSError, SafetyError) as exc:
                audit("control.recovery_error", detail=_error_detail(exc))
                await asyncio.sleep(0.2)
        while not self.closing:
            try:
                items = await asyncio.to_thread(self._m9_pending)
                if not items:
                    await asyncio.sleep(0.05)
                    continue
                for kind, ident in items:
                    await self._m9_send(kind, ident)
                    await asyncio.sleep(0)
            except asyncio.CancelledError:
                raise
            except (sqlite3.Error, OSError, SafetyError, DeviceError) as exc:
                audit("control.worker_error", detail=_error_detail(exc))
                await asyncio.sleep(0.1)

    def _m9_recover(self):
        if self.m9_recovered:
            return
        with self.service.session(write=True) as (db, _):
            # Repair legacy unsent cancellations without replaying any frame.
            terminal = db.execute("""SELECT DISTINCT e.* FROM m9_executions e
                JOIN m9_controls c ON c.execution_id=e.execution_id
                WHERE e.state IN ('terminal','unrecoverable','unknown')
                AND c.action='cancel' AND c.state='requested' AND c.message_id IS NULL""").fetchall()
            for execution in terminal:
                m9.close_unsent_terminal_controls(db, execution)
            controls = m9.claimed_pending_control_ids(db)
            revisions = m9.claimed_pending_revision_ids(db)
        for control_id in controls:
            m9.mark_control_unconfirmed(self.service, control_id,
                                        "agent_execution_lost", "server_restart_unconfirmed")
        for control_id in revisions:
            m9.mark_revision_bind_unconfirmed(self.service, control_id,
                                              "agent_execution_lost", "server_restart_unconfirmed")
        self.m9_recovered = True

    async def _m9_send(self, kind, control_id):
        def preflight():
            with self.service.session() as (db, _):
                control = m9.control_by_id(db, control_id)
                if control is None:
                    return None
                if kind == "control":
                    if control["state"] != "requested" or control["message_id"] is not None:
                        return None
                else:
                    if (control["action"] != "correct" or control["state"] != "confirmed"
                            or control["message_id"] is not None or control["new_revision"] is None):
                        return None
                lineage = m9._lineage_row(db, control["lineage_id"])
                if lineage is None:
                    return None
                return lineage["grant_id"]

        grant_id = await asyncio.to_thread(preflight)
        if grant_id is None:
            return
        if self.service.oauth is not None:
            verdicts = await asyncio.to_thread(m16.check_grant_verdicts, self.service, [grant_id])
            grant_verdict = verdicts.get(grant_id)
            if grant_verdict is None:
                return
        else:
            grant_verdict = True

        def claim():
            with self.service.session(write=True) as (db, _):
                control = m9.control_by_id(db, control_id)
                if control is None:
                    return None, None, False
                execution = m9.execution_for_id(db, control["execution_id"])
                if execution is None:
                    if kind == "control" and control["state"] in ("requested", "acked"):
                        return None, ("agent_execution_lost", "execution_missing"), False
                    return None, None, False
                lineage = m9._lineage_row(db, control["lineage_id"])
                authority = m9.authorize_control_send(
                    db, self.service, control, execution, lineage, grant_verdict)
                if authority is not None:
                    m9.deny_unsent_control(db, control_id, authority[0], authority[1])
                    return None, None, True
                peer = self.peers.get(execution["device_id"])
                if (peer is None or peer.closed or peer.controls is None
                        or peer.binding["epoch"] != execution["device_epoch"]
                        or peer.supervisor != execution["supervisor_id"]):
                    if kind == "control" and control["state"] == "requested":
                        return None, ("agent_execution_lost", "execution_not_on_device"), False
                    if (kind == "revision" and control["state"] == "confirmed"
                            and control["message_id"] is None):
                        return None, ("agent_execution_lost", "execution_not_on_device"), False
                    return None, None, False
                if kind == "control":
                    frame = m9.claim_control_send(db, control_id, uuid.uuid4().hex)
                else:
                    frame = m9.claim_revision_bind_send(db, control_id, uuid.uuid4().hex)
                if frame is None:
                    return None, None, False
                return frame, None, False
        frame, lost, denied = await asyncio.to_thread(claim)
        if denied:
            audit("control.authorization_denied", controlId=control_id, kind=kind)
            return
        if lost is not None:
            await asyncio.to_thread(self._m9_lost, kind, control_id, lost[0], lost[1])
            return
        if frame is None:
            return
        peer = self.peers.get(frame["deviceId"])
        if peer is None:
            await asyncio.to_thread(self._m9_lost, kind, control_id,
                                    "agent_execution_lost", "peer_disappeared")
            return
        kind_frame = frame["type"]
        fields = {key: value for key, value in frame.items()
                  if key not in ("schemaVersion", "deviceId", "epoch", "type")}
        entered = False

        async def revalidate():
            nonlocal grant_verdict
            # Peer.send repeats this outside the writer after lock contention.
            # Never carry a pre-queue issuer verdict into transport admission.
            if self.service.oauth is not None:
                verdicts = await asyncio.to_thread(m16.check_grant_verdicts, self.service, [grant_id])
                grant_verdict = verdicts.get(grant_id)

        def deny_before_send(code, reason):
            with self.service.session(write=True) as (db, _):
                return m9.deny_unsent_control(db, control_id, code, reason,
                                             claimed_message_id=frame["messageId"])

        def permit():
            # Synchronous under the Peer writer: the transaction serializes
            # current local authority with revocation/target changes. Its event
            # is the send-admission point, not an agent ACK or task completion.
            with self.service.session(write=True, no_wait=True) as (db, _):
                control = m9.control_by_id(db, control_id)
                if control is None or control["message_id"] != frame["messageId"]:
                    return False
                execution = m9.execution_for_id(db, control["execution_id"])
                lineage = m9._lineage_row(db, control["lineage_id"])
                authority = m9.authorize_control_send(
                    db, self.service, control, execution, lineage, grant_verdict)
                if authority is None:
                    if (execution["execution_id"] != frame["executionId"]
                            or execution["session_id"] != frame["sessionId"]
                            or execution["supervisor_id"] != frame["supervisorId"]
                            or execution["device_epoch"] != frame["epoch"]
                            or execution["peer_epoch"] != peer.binding["epoch"]
                            or lineage["current_execution_id"] != execution["execution_id"]):
                        authority = ("authorization_changed", "execution_binding_changed")
                    elif kind == "control" and (
                            control["state"] != "requested"
                            or control["revision"] != execution["revision"]
                            or control["revision"] != lineage["current_revision"]
                            or control["revision"] != frame["revision"]
                            or execution["state"] != control["action"] + "-requested"
                            or lineage["control_sequence"] != control["control_sequence"]):
                        authority = ("process_terminal", "control_no_longer_sendable")
                    elif kind == "revision":
                        revision = m9.revision_row(db, control["lineage_id"], control["new_revision"])
                        if (control["state"] != "confirmed" or revision is None
                                or revision["state"] != "pending_bind"
                                or execution["state"] not in ("paused", "running")
                                or execution["revision"] != frame["currentRevision"]
                                or lineage["current_revision"] != frame["currentRevision"]):
                            authority = ("process_terminal", "revision_no_longer_sendable")
                if authority is not None:
                    m9.deny_unsent_control(db, control_id, *authority,
                                          claimed_message_id=frame["messageId"])
                    return False
                m9._event(db, control["root_call_id"], control["revision"], "control.send_permitted",
                          m9.event_detail(control, extra={"confirmationSource": "server",
                              "agentConfirmed": False, "messageId": frame["messageId"]}))
                return True

        def admit():
            nonlocal entered
            entered = True

        try:
            await peer.send(kind_frame, revalidate=revalidate, permit=permit, admit=admit, **fields)
        except (DeviceError, OSError, TimeoutError, sqlite3.Error, Refusal, SafetyError) as exc:
            audit("control.send_failed", controlId=control_id, detail=_error_detail(exc))
            if not entered:
                await asyncio.to_thread(deny_before_send, "control_not_sent", "send_boundary_refused")
            else:
                await asyncio.to_thread(self._m9_lost, kind, control_id,
                                        "agent_execution_lost", "send_failed")
            return
        peer.m9_sent[control_id] = (kind, frame["messageId"])

    def _m9_lost(self, kind, control_id, code, reason):
        if kind == "revision":
            m9.mark_revision_bind_unconfirmed(self.service, control_id, code, reason)
        else:
            m9.mark_control_unconfirmed(self.service, control_id, code, reason)

    async def m16_queue_loop(self):
        last_renew = last_reconcile = last_grant_check = 0.0
        grant_verdicts = {}
        while not self.closing:
            try:
                online = {device: peer.binding["epoch"] for device, peer in self.peers.items()
                          if self.available(peer, peer.binding["epoch"])}
                capable = {device for device, peer in self.peers.items()
                           if self.available(peer, peer.binding["epoch"]) and peer.m16}
                def needs_work():
                    with self.service.session() as (db, _):
                        queued = db.execute("SELECT 1 FROM call_queue WHERE state='queued' LIMIT 1").fetchone() is not None
                        leased = db.execute("""SELECT 1 FROM workspace_write_leases
                            WHERE state IN ('active','quarantine','unknown') LIMIT 1""").fetchone() is not None
                        renew_due = False
                        if online and leased:
                            placeholders = ",".join("?" for _ in online)
                            renew_due = db.execute(f"""SELECT 1 FROM workspace_write_leases
                                WHERE state='active' AND device_id IN ({placeholders}) AND expires_at<? LIMIT 1""",
                                (*online, time.time() + 20.0)).fetchone() is not None
                        queued_grants = []
                        if queued:
                            queued_grants = [row[0] for row in db.execute("""SELECT DISTINCT c.grant_id
                                FROM call_queue q JOIN m16_calls c USING(call_id)
                                WHERE q.state='queued'""").fetchall()]
                        return queued, leased, renew_due, queued_grants

                queued, leased, renew_due, queued_grants = await asyncio.to_thread(needs_work)
                monotonic = time.monotonic()
                if queued and (monotonic - last_grant_check >= 0.25
                               or any(grant_id not in grant_verdicts for grant_id in queued_grants)):
                    grant_verdicts = await asyncio.to_thread(
                        m16.check_grant_verdicts, self.service, queued_grants)
                    last_grant_check = monotonic
                if renew_due and monotonic - last_renew >= 2.0:
                    def renew():
                        with self.service.session() as (db, _):
                            grant_ids = m16.active_grant_ids_for_online(db, online)
                        verdicts = m16.check_grant_verdicts(self.service, grant_ids)
                        with self.service.session(write=True) as (db, _):
                            m16.renew_leases_for_online(db, self.service, online, grant_verdicts=verdicts)
                    await asyncio.to_thread(renew)
                    last_renew = monotonic
                if not queued:
                    if leased and monotonic - last_reconcile >= 0.5:
                        def reconcile():
                            with self.service.session(write=True) as (db, _):
                                m16.reconcile_leases(db, restart=False)
                        await asyncio.to_thread(reconcile)
                        last_reconcile = time.monotonic()
                    await asyncio.sleep(0.05)
                    continue
                claimed = await asyncio.to_thread(self._m16_claim, online, capable, grant_verdicts)
                if claimed is not None:
                    task = asyncio.create_task(self._m16_dispatch(claimed))
                    self.jobs.add(task)
                    task.add_done_callback(self.jobs.discard)
                    continue
                if leased and monotonic - last_reconcile >= 0.5:
                    def reconcile():
                        with self.service.session(write=True) as (db, _):
                            m16.reconcile_leases(db, restart=False)
                    await asyncio.to_thread(reconcile)
                    last_reconcile = time.monotonic()
                await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                raise
            except (sqlite3.Error, OSError, SafetyError, DeviceError, m16.ContextError):
                await asyncio.sleep(0.1)

    def _m16_fail_call(self, db, cid, code):
        row = calls.record(db, cid)
        if row is not None and row["state"] == "queued":
            db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,error=?
                WHERE call_id=? AND state IN ('queued','active')""", (time.time(), code, cid))
            calls.transition(db, cid, "failed", error=code)
        else:
            db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,error=?
                WHERE call_id=? AND state IN ('queued','active')""", (time.time(), code, cid))
        m9.abort_execution_if_unsent(db, cid)

    def _m16_claim(self, online, capable, grant_verdicts=None):
        with self.service.session(write=True) as (db, _):
            if db.execute('SELECT draining FROM lifecycle_control WHERE singleton=1').fetchone()[0]:
                return None
            for q in m16.fairness_order(db):
                cid = q["call_id"]
                meta = db.execute("""SELECT d.*,c.context_id AS m_context_id,c.target_version AS m_target_version,
                    c.permission_class,c.tool AS m_tool,c.request_digest,c.private_namespace,c.shared_target,
                    c.business_issuer,c.business_subject,c.business_tenant
                    FROM call_details d JOIN m16_calls c USING(call_id) WHERE d.call_id=?""", (cid,)).fetchone()
                if meta is None or meta["state"] != "queued" or meta["message_id"] is not None:
                    continue
                from . import m9
                blocker = m9.claim_blocker(db, cid)
                if blocker is not None:
                    if blocker in ("call_superseded", "call_revision_stale", "call_unavailable",
                                   "execution_terminal", "execution_unrecoverable", "execution_unknown",
                                   "execution_not_current", "lineage_unavailable", "execution_unavailable"):
                        m16.fail_unsent(db, cid, blocker,
                                        queue_state="cancelled" if blocker == "call_superseded" else "failed")
                        if blocker != "call_superseded":
                            db.execute("UPDATE m9_call_links SET state='failed' WHERE call_id=? AND state IN ('queued','pending_bind')",
                                       (cid,))
                    else:
                        m16.mark_blocked(db, cid, blocker, 0.2)
                    continue
                ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?", (q["context_id"],)).fetchone()
                base_target = db.execute("SELECT * FROM conversation_targets WHERE context_id=?", (q["context_id"],)).fetchone()
                actor = m16.load_principal(db, cid)
                if ctx_row is None or ctx_row["revoked_at"] is not None:
                    self._m16_fail_call(db, cid, "trusted_context_revoked")
                    continue
                if base_target is None or base_target["version"] != q["target_version"]:
                    self._m16_fail_call(db, cid, "target_changed")
                    continue
                if actor is None:
                    self._m16_fail_call(db, cid, "authorization_changed")
                    continue
                try:
                    actor.require_live()
                except Refusal as exc:
                    self._m16_fail_call(db, cid, exc.tool_code)
                    continue
                grant_id = m16._grant_identity(actor)
                if self.service.oauth is not None:
                    verdict = (grant_verdicts or {}).get(grant_id)
                    if verdict is False:
                        self._m16_fail_call(db, cid, "authorization_revoked")
                        continue
                    if verdict is not True:
                        m16.mark_blocked(db, cid, "authorization_unavailable", 0.5)
                        continue
                ctx = {"context_id": ctx_row["context_id"], "adapter_id": ctx_row["adapter_id"],
                       "host_user": ctx_row["host_user"], "host_space": ctx_row["host_space"],
                       "conversation": ctx_row["conversation"], "target_version": base_target["version"]}
                try:
                    m16.verify_bound_context(db, ctx_row)
                    target = m16.call_target(db, self.service, actor, base_target,
                                             q["device_id"], q["workspace_id"] or None)
                    m16.verify_tool_access(db, self.service, actor, target, meta["m_tool"])
                    effective = (m16.effective_target_permissions(db, self.service, actor, target)
                                 if target["workspace_id"] else [])
                except (m16.ContextError, DeviceError) as exc:
                    code = getattr(exc, "code", None) or str(exc)
                    self._m16_fail_call(db, cid, code)
                    continue
                epoch = online.get(q["device_id"])
                if epoch is None:
                    m16.mark_blocked(db, cid, "device_offline", 0.5)
                    continue
                if q["workspace_id"] and q["device_id"] not in capable:
                    self._m16_fail_call(db, cid, "m16_capability_required")
                    continue
                counts = m16.active_counts(db, target, ctx, actor)
                allowed, reason = m16.capacity_allows(counts, q["permission_class"], meta["m_tool"])
                if not allowed:
                    m16.mark_blocked(db, cid, reason, 0.2)
                    continue
                args = m16.load_arguments(db, cid) or {}
                shared = json.loads(target["shared_paths"]) if target["shared_paths"] else []
                workspace = (db.execute("SELECT canonical_root,status FROM workspaces WHERE workspace_id=?",
                                        (target["workspace_id"],)).fetchone()
                             if target["workspace_id"] else None)
                if target["workspace_id"] and (workspace is None or workspace["status"] != "active"):
                    self._m16_fail_call(db, cid, "workspace_forbidden")
                    continue
                try:
                    mode, shared_target = m16.execution_mode(meta["m_tool"], args, shared)
                    descriptors = m16.lock_descriptors(
                        ctx, target, actor, meta["m_tool"], args, shared,
                        canonical_root=workspace["canonical_root"] if workspace is not None else None,
                        process_writable=("write" in effective and "exec" in effective))
                except m16.ContextError as exc:
                    self._m16_fail_call(db, cid, exc.code)
                    continue
                if descriptors and not target["workspace_id"]:
                    self._m16_fail_call(db, cid, "workspace_forbidden")
                    continue
                if descriptors:
                    lease = m16.acquire_leases_for_call(db, cid, ctx, target, descriptors, epoch)
                    if lease["conflict"] is not None:
                        m16.mark_blocked(db, cid, lease["conflict"]["lock_key"], 0.25)
                        continue
                now = time.time()
                updated = db.execute("""UPDATE call_queue SET state='active',started_at=?,blocked_on=NULL,
                    retry_after=NULL WHERE call_id=? AND state='queued'""", (now, cid))
                if updated.rowcount != 1:
                    continue
                return {"call_id": cid, "tool": meta["m_tool"], "arguments": args,
                        "request_id": meta["request_id"], "rpc_id": meta["rpc_id"],
                        "wire_revision": meta["wire_revision"] or 1,
                        "workspace_id": meta["workspace_id"], "workspace_revision": meta["workspace_revision"],
                        "permission": meta["permission"], "permission_class": q["permission_class"],
                        "device_id": q["device_id"], "context": ctx, "target": dict(target),
                        "target_version": target["version"], "private_namespace": meta["private_namespace"],
                        "shared_target": meta["shared_target"], "execution_mode": mode,
                        "effective_permissions": effective, "device_epoch": epoch,
                        "request_digest": meta["request_digest"]}
        return None

    async def _m16_renew(self, cid):
        try:
            while not self.closing:
                await asyncio.sleep(5)
                grant = await asyncio.to_thread(m16.DbGrant, self.service, cid)
                if grant.actor is None:
                    return
                try:
                    await grant.recheck()
                except Refusal:
                    return
                def verdicts():
                    with self.service.session() as (db, _):
                        grant_ids = m16.active_grant_ids_for_call(db, cid)
                    return m16.check_grant_verdicts(self.service, grant_ids)
                fresh = await asyncio.to_thread(verdicts)
                def renew():
                    with self.service.session(write=True) as (db, _):
                        row = calls.record(db, cid)
                        active_lease = db.execute("""SELECT 1 FROM workspace_write_leases
                            WHERE call_id=? AND state='active' LIMIT 1""", (cid,)).fetchone() is not None
                        if not row or (row["state"] not in ("queued", "dispatching", "dispatched", "acknowledged")
                                       and not active_lease):
                            return False
                        meta = db.execute("SELECT context_id,target_version,device_id,workspace_id FROM m16_calls WHERE call_id=?",
                                          (cid,)).fetchone()
                        base_target = db.execute("SELECT * FROM conversation_targets WHERE context_id=?",
                                                 (meta["context_id"],)).fetchone() if meta else None
                        actor = m16.load_principal(db, cid)
                        if base_target is None or base_target["version"] != meta["target_version"] or actor is None:
                            return False
                        try:
                            actor.require_live()
                            target = m16.call_target(db, self.service, actor, base_target,
                                                     meta["device_id"], meta["workspace_id"] or None)
                            m16.verify_target_access(db, self.service, actor, target)
                        except (Refusal, m16.ContextError, DeviceError):
                            return False
                        m16.renew_leases_for_call(db, self.service, cid, grant_verdicts=fresh, ttl=30)
                        return True
                if not await asyncio.to_thread(renew):
                    return
        except asyncio.CancelledError:
            raise
        except (sqlite3.Error, OSError, SafetyError):
            return

    async def _m16_dispatch_error(self, cid, code):
        def persist():
            with self.service.session(write=True) as (db, _):
                row = calls.record(db, cid)
                if row is None:
                    return
                permit = db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?",
                                    (cid,)).fetchone()
                if row["state"] == "queued" and row["message_id"] is None:
                    if code in ("device_offline", "device_disconnected", "device_timeout", "device_busy",
                                "lease_fenced", "workspace_registration_changed", "workspace_reregistration_required",
                                "workspace_root_confirmation_required", "authorization_unavailable",
                                "execution_paused", "execution_pause_requested",
                                "execution_resume_requested", "execution_cancel_requested",
                                "execution_control_pending", "call_revision_not_bound",
                                "execution_not_ready"):
                        db.execute("""UPDATE call_queue SET state='queued',started_at=NULL,blocked_on=?,retry_after=?
                            WHERE call_id=? AND state='active'""", (code, 0.2, cid))
                        m16.release_leases_for_call(db, cid, "never_dispatched")
                        m16.finish_latest_attempt(db, cid, "abandoned", error=code)
                    else:
                        self._m16_fail_call(db, cid, code)
                        m16.finish_latest_attempt(db, cid, "failed", error=code)
                        if permit is None:
                            m16.release_leases_for_call(db, cid, "never_dispatched")
                elif row["state"] in ("dispatching", "dispatched", "acknowledged"):
                    if permit is None and row["state"] == "dispatching":
                        if row["message_id"] is not None and row["epoch"] is not None:
                            calls.transition(db, cid, "failed",
                                             binding={"deviceId": row["device_id"], "epoch": row["epoch"]},
                                             ids={"call_id": cid, "requestId": row["request_id"],
                                                  "revision": row["wire_revision"] or 1,
                                                  "messageId": row["message_id"]},
                                             error="dispatch_not_sent", delivery="not_sent")
                        else:
                            calls.transition(db, cid, "failed", error="dispatch_not_sent", delivery="not_sent")
                        m16.finish_latest_attempt(db, cid, "abandoned", error="dispatch_not_sent")
                        m16.release_leases_for_call(db, cid, "never_dispatched")
                        db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,
                            error='dispatch_not_sent' WHERE call_id=? AND state IN ('queued','active')""",
                            (time.time(), cid))
                    else:
                        calls.transition(db, cid, "reconciling", error=code)
                        m9.on_dispatch_uncertain(db, cid, code)
                        m16.finish_latest_attempt(db, cid, "unknown", error=code)
        try:
            async with asyncio.timeout(8):
                while True:
                    try:
                        await delivery.owned_io(persist)
                        return
                    except sqlite3.OperationalError as exc:
                        if not busy(exc):
                            raise
                        await asyncio.sleep(0.05)
        except (TimeoutError, sqlite3.Error, OSError, SafetyError) as exc:
            audit("call.disposition_unconfirmed", call_id=cid, reason="m16_dispatch_error",
                  detail=_error_detail(exc))

    async def _m16_dispatch(self, item):
        cid = item["call_id"]
        lease_task = None
        attempt_id = uuid.uuid4().hex
        try:
            grant = await asyncio.to_thread(m16.DbGrant, self.service, cid)
            if grant.actor is None:
                raise DeviceError("authorization_changed")
            await grant.recheck()
            full_args = item["arguments"]
            if item["workspace_id"]:
                ref = ResourceRef(self.service.instance, grant.actor.issuer, grant.actor.subject, Scope.WORKSPACE,
                                  item["device_id"], item["workspace_id"], item["permission"],
                                  item["workspace_revision"], context_id=item["context"]["context_id"],
                                  target_version=item["target_version"])
                args = {k: v for k, v in full_args.items() if k not in ("deviceId", "workspaceId", "async")}
                writable = (item["tool"] in WRITE_TOOLS
                            or (item["tool"] == "start_process"
                                and {"write", "exec"} <= set(item.get("effective_permissions", ()))))
                file_task = {"tool": item["tool"], "arguments": args, "workspaceId": item["workspace_id"],
                             "workspaceRevision": item["workspace_revision"], "subject": grant.actor.subject,
                             "m16": {"namespace": item["private_namespace"], "mode": item["execution_mode"],
                                     "sharedTarget": item["shared_target"], "writable": writable,
                                     "sharedPaths": json.loads(item["target"]["shared_paths"] or "[]")}}
                if item["tool"] in execution_lease.TOOLS:
                    if not execution_lease.valid(grant.actor.expires_at):
                        raise DeviceError("execution_lease_unavailable")
                    file_task["leaseExpiresAt"] = grant.actor.expires_at
                if len(json.dumps(file_task, ensure_ascii=False).encode()) + 768 > FILE_FRAME_LIMIT:
                    raise DeviceError("file_frame_limit")
            else:
                ref = ResourceRef(self.service.instance, grant.actor.issuer, grant.actor.subject, Scope.DEVICE,
                                  item["device_id"], None, None, None,
                                  context_id=item["context"]["context_id"], target_version=item["target_version"])
                file_task = None

            if item["workspace_id"]:
                peer = self.peers.get(item["device_id"])
                if peer is None or peer.binding["epoch"] != item["device_epoch"]:
                    raise DeviceError("device_disconnected")
                if not peer.m16:
                    raise m16.ContextError("m16_capability_required", 409)
                if file_task is not None and item["tool"] == "start_process":
                    def prepare():
                        with self.service.session(write=True) as (db, _):
                            return m9.prepare_start_execution(db, cid, peer)
                    binding = await asyncio.to_thread(prepare)
                    if binding is not None:
                        file_task["startBinding"] = binding
                    if len(json.dumps(file_task, ensure_ascii=False).encode()) + 768 > FILE_FRAME_LIMIT:
                        raise DeviceError("file_frame_limit")

            def begin_attempt():
                with self.service.session(write=True) as (db, _):
                    base_target = db.execute("SELECT * FROM conversation_targets WHERE context_id=? AND version=?",
                                             (item["context"]["context_id"], item["target_version"])).fetchone()
                    if base_target is None:
                        raise m16.ContextError("target_changed", 409)
                    ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                                         (item["context"]["context_id"],)).fetchone()
                    if ctx_row is None:
                        raise m16.ContextError("trusted_context_revoked", 403)
                    m16.verify_bound_context(db, ctx_row)
                    target_row = m16.call_target(db, self.service, grant.actor, base_target,
                                                 item["device_id"], item["workspace_id"] or None)
                    m16.verify_tool_access(db, self.service, grant.actor, target_row, item["tool"])
                    m16.record_attempt(db, attempt_id, cid, item["context"], target_row, item["permission_class"],
                                       item["tool"], item["request_digest"], device_epoch=item["device_epoch"])

            await asyncio.to_thread(begin_attempt)
            lease_task = asyncio.create_task(self._m16_renew(cid))
            if item["tool"] == "start_process":
                effect_target = calls.digest(full_args)
            elif item["tool"] == "interact_with_process":
                effect_target = process_effects.Target(full_args["session_id"], len(full_args["input"].encode()),
                                                       calls.digest(full_args))
            else:
                effect_target = None
            receipt = await self.device_call(grant, ref, item["request_id"], cid, item["wire_revision"],
                                             bool(full_args.get("async")), file_task, effect_target,
                                             send_permit=True)
            waiter = self.m16_live.get(cid)
            if waiter is not None:
                waiter["receipt"] = receipt
                waiter["event"].set()
            if file_task and file_task["tool"] == "start_search" and isinstance(receipt, dict) and receipt.get("searchState") == "running":
                lease = asyncio.create_task(self.renew_search(grant, ref, receipt, file_task["arguments"]))
                self.jobs.add(lease)
                lease.add_done_callback(self.jobs.discard)

            def finish_attempt():
                with self.service.session(write=True) as (db, _):
                    row = calls.record(db, cid)
                    if row is None:
                        return
                    state = "receipt" if row["state"] in ("succeeded", "failed") else "unknown"
                    result_digest = calls.digest(json.loads(row["result"])) if row["result"] else None
                    m16.mark_attempt(db, attempt_id, state, message_id=row["message_id"],
                                     device_epoch=item["device_epoch"], result_digest=result_digest,
                                     error=row["error"])
            await asyncio.to_thread(finish_attempt)
        except asyncio.CancelledError:
            raise
        except m16.ContextError as exc:
            audit('call.dispatch_error', call_id=cid, kind='context', detail=str(exc)[:120])
            await self._m16_dispatch_error(cid, exc.code)
        except Refusal as exc:
            audit('call.dispatch_error', call_id=cid, kind='refusal', detail=_error_detail(exc))
            await self._m16_dispatch_error(cid, exc.tool_code)
        except DeviceError as exc:
            audit('call.dispatch_error', call_id=cid, kind='device', detail=_error_detail(exc))
            await self._m16_dispatch_error(cid, str(exc))
        except (OSError, SafetyError, sqlite3.Error, TimeoutError) as exc:
            code = "device_busy" if isinstance(exc, sqlite3.Error) and busy(exc) else "device_unavailable"
            audit('call.dispatch_error', call_id=cid, kind=type(exc).__name__, detail=_error_detail(exc))
            await self._m16_dispatch_error(cid, code)
        finally:
            waiter = self.m16_live.get(cid)
            if waiter is not None:
                waiter["event"].set()
            if lease_task is not None:
                lease_task.cancel()

    async def _m16_project(self, grant, context, cid, snapshot, *, reused=False, queue=None, receipt=None):
        actor = grant.actor
        def read():
            with self.service.session() as (db, _):
                target = m16.context_target(db, context, actor)
                m16.verify_target_access(db, self.service, actor, target)
                state, detail = m16.call_scope(db, self.service, context, target, actor, cid)
                if state == "missing":
                    raise Refusal(404, "call_not_found")
                if state == "resource_forbidden":
                    raise Refusal(403, detail or "target_authorization_changed")
                row = calls.record(db, cid)
                meta = m16.call_metadata(db, cid) or {}
                current = snapshot
                if current is None:
                    if row["state"] in ("succeeded", "failed", "reconciling", "unknown"):
                        current = calls.visible_snapshot(db, actor, row)
                    else:
                        current = calls.snapshot(row, with_result=False)
                full_args = m16.load_arguments(db, cid) or {}
                payload = {k: v for k, v in full_args.items() if k not in ("deviceId", "workspaceId", "async")}
                if current["result"] is not None and row["state"] in ("succeeded", "failed", "reconciling", "unknown"):
                    original = current["result"] or {}
                    if row["tool"] == "read_process_output" and (not current["error"] or original.get("session_id")):
                        matches_receipt = (receipt is not None and receipt.get("messageId") == current["messageId"]
                                           and receipt.get("epoch") == current["epoch"] and receipt.get("call_id") == cid
                                           and receipt.get("requestId") == row["request_id"]
                                           and receipt.get("session_id") == payload.get("session_id")
                                           and all(receipt.get(k) == v for k, v in original.items())
                                           and process_protocol.complete_page(payload, receipt))
                        final = current.get("processFinal")
                        if not matches_receipt or (final and original.get("process_state") == "running"):
                            out = {**current, "call_id": cid, "requestId": row["request_id"], "deviceId": row["device_id"],
                                   "session_id": payload.get("session_id"), "state": current["state"],
                                   "pageStatus": "not_delivered", "code": current["error"] or "output_page_pending",
                                   "continueWith": {"tool": "read_process_output", "arguments": dict(payload)},
                                   "statusTool": "get_tool_result", "idempotencyReused": bool(reused)}
                            out.pop("result", None)
                            out.pop("resultSha256", None)
                            if meta.get("queue") is not None:
                                out["queue"] = meta["queue"]
                            return out
                    elif (final := current.get("processFinal")) and original.get("process_state") == "running":
                        current["result"] = {k: final[k] for k in
                            process_protocol.IDENTITY | process_protocol.STATUS | {"code"} if k in final}
                    if row["permission"] == "exec" and receipt is not None:
                        if (receipt.get("call_id") == cid and receipt.get("messageId") == current["messageId"]
                                and receipt.get("epoch") == current["epoch"]):
                            current["result"] = {**current["result"],
                                                 **{k: receipt[k] for k in ("stdout", "stderr") if k in receipt}}
                info = {"requestId": row["request_id"], "call_id": cid, "deviceId": row["device_id"],
                        "idempotencyReused": bool(reused), "schemaVersion": 1}
                if meta.get("queue") is not None:
                    info["queue"] = meta["queue"]
                elif queue is not None:
                    info["queue"] = queue
                if "processFinal" in current:
                    info["processFinal"] = current["processFinal"]
                if "terminalObservation" in current:
                    info["terminalObservation"] = current["terminalObservation"]
                if current["result"] is not None:
                    route = {k: current[k] for k in ("workspaceId", "workspaceRevision", "permission") if k in current}
                    result = {**current["result"], **route,
                              "call_id": cid, "requestId": row["request_id"], "deviceId": row["device_id"],
                              "messageId": current["messageId"], "epoch": current["epoch"],
                              "schemaVersion": 1, "revision": current["revision"], "state": current["state"],
                              "idempotencyReused": bool(reused)}
                    if "queue" in info:
                        result["queue"] = info["queue"]
                    if "processFinal" in info:
                        result["processFinal"] = info["processFinal"]
                    if "terminalObservation" in info:
                        result["terminalObservation"] = info["terminalObservation"]
                    if current.get("error") and "code" not in result:
                        result["code"] = current["error"]
                    return result
                out = {**current, **info}
                if current.get("error"):
                    out["code"] = current["error"]
                return out
        for attempt in range(8):
            try:
                await grant.recheck()
                return await asyncio.to_thread(read)
            except sqlite3.OperationalError as exc:
                if not busy(exc) or attempt == 7:
                    raise
                await asyncio.sleep(0.05 * (attempt + 1))

    async def submit_m16(self, grant, ref, rid, rpc_id, args, progress, tool, *, context, target, idempotency_key=""):
        actor = grant.actor
        if not isinstance(context, dict) or not context.get("context_id"):
            raise Refusal(401, "trusted_context_required", code="trusted_context_required")
        if target is None:
            raise Refusal(403, "target_not_confirmed", code="target_not_confirmed")
        if self.service.oauth is not None:
            grant_id = m16._grant_identity(actor)
            if not grant_id:
                raise Refusal(403, "authorization_grant_required", code="authorization_grant_required")
            try:
                active = await asyncio.to_thread(self.service.oauth.grant_status, grant_id)
            except Refusal as exc:
                raise Refusal(exc.status, exc.message) from None
            if active is not True:
                raise Refusal(403, "authorization_revoked", code="authorization_revoked")
        if m16.requires_idempotency(tool) and not idempotency_key:
            raise Refusal(400, "idempotency_key_required", code="idempotency_key_required")
        if idempotency_key:
            try:
                m16.validate_idempotency_key(idempotency_key)
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
        if target["version"] != context.get("target_version"):
            raise Refusal(409, "target_version_conflict", code="target_version_conflict",
                          details={"currentVersion": target["version"]})
        if ref.device != target["device_id"]:
            raise Refusal(403, "target_mismatch", code="target_mismatch")
        required = needed(tool) if ref.scope == Scope.WORKSPACE else None
        if ref.scope == Scope.WORKSPACE:
            if target["workspace_id"] != ref.workspace or ref.permission != required:
                raise Refusal(403, "target_mismatch", code="target_mismatch")
        elif ref.scope == Scope.DEVICE:
            if tool != "get_device_info":
                raise Refusal(403, "resource_forbidden", code="resource_forbidden")
        else:
            raise Refusal(403, "resource_forbidden", code="resource_forbidden")
        permission_class = m16.classify(tool)
        request_digest = m16.request_digest(tool, args)

        def accept():
            with self.service.session(write=True) as (db, _):
                base_target = m16.context_target(db, context, actor)
                current = m16.call_target(db, self.service, actor, base_target,
                                          ref.device, ref.workspace if ref.scope == Scope.WORKSPACE else None)
                try:
                    m16.verify_target_access(db, self.service, actor, current, required=required)
                except DeviceError as exc:
                    raise m16.ContextError(str(exc), 403) from None
                if ref.scope == Scope.WORKSPACE:
                    ref2 = replace(ref, workspace_revision=current["workspace_revision"])
                    try:
                        ref2.authorize(db, self.service, actor)
                        state, _ = workspace_roots.binding(db, ref.workspace)
                    except DeviceError as exc:
                        raise m16.ContextError(str(exc), 403) from None
                    if state != "confirmed":
                        code = ("workspace_root_confirmation_required" if state == "needs_confirmation"
                                else "workspace_reregistration_required")
                        raise m16.ContextError(code, 409)
                else:
                    ref2 = ref
                    try:
                        ref2.authorize(db, self.service, actor)
                    except DeviceError as exc:
                        raise m16.ContextError(str(exc), 403) from None
                if idempotency_key:
                    existing = m16.find_idempotent(db, context, current, actor, idempotency_key, request_digest)
                    if existing:
                        row = calls.record(db, existing)
                        snap = None
                        if row and row["state"] in ("succeeded", "failed"):
                            snap = calls.visible_snapshot(db, actor, row)
                        return "existing", existing, snap
                m16.queue_limits(db, context, current, actor)
                accepted = calls.accept(db, self.service, ref2, actor, rid, rpc_id, args, tool)
                cid = accepted["call_id"]
                mode, shared_target = m16.execution_mode(tool, args, json.loads(current["shared_paths"] or "[]"))
                m16.record_call(db, cid, context, current, actor, tool, request_digest, permission_class,
                                idempotency_key=idempotency_key or None, shared_target=shared_target,
                                arguments=args)
                m16.record_principal(db, cid, actor)
                if idempotency_key:
                    m16.store_idempotent(db, context, current, actor, idempotency_key, request_digest, cid)
                m16.remember_arguments(db, cid, args)
                m16.enqueue(db, cid, context, current, permission_class, actor=actor)
                m16.side_effect_intent(db, cid, tool, args, target_version=current["version"],
                                       target_path=shared_target)
                return "created", cid, None

        outcome = None
        for attempt in range(4):
            try:
                outcome = await asyncio.to_thread(accept)
                break
            except m16.ContextError as exc:
                raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
            except m16.CapacityError as exc:
                details = {"retryAfter": exc.retry_after, **exc.details}
                raise Refusal(429, "capacity_exhausted", code="capacity_exhausted", details=details) from None
            except sqlite3.OperationalError as exc:
                if not busy(exc) or attempt == 3:
                    raise Refusal(503, "device_busy", code="device_busy",
                                  details={"retryAfter": 0.2}) from None
                await asyncio.sleep(0.05 * (attempt + 1))
            except sqlite3.IntegrityError:
                def winner():
                    with self.service.session() as (db, _):
                        base_target = m16.context_target(db, context, actor)
                        current = m16.call_target(db, self.service, actor, base_target,
                                                  ref.device, ref.workspace if ref.scope == Scope.WORKSPACE else None)
                        row = m16.idempotent_row(db, context, current, actor, idempotency_key) if idempotency_key else None
                        if row is None:
                            return None
                        if row["request_digest"] != request_digest:
                            raise m16.ContextError("idempotency_conflict", 409, callId=row["call_id"])
                        return row["call_id"]
                try:
                    existing = await asyncio.to_thread(winner)
                except m16.ContextError as exc:
                    raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
                if existing:
                    outcome = ("existing", existing, None)
                    break
                if attempt == 3:
                    raise Refusal(503, "device_busy", code="device_busy", details={"retryAfter": 0.2}) from None
                await asyncio.sleep(0.05)
        if outcome is None:
            raise Refusal(503, "device_busy", code="device_busy", details={"retryAfter": 0.2})
        kind, cid, terminal = outcome
        reused = kind == "existing"
        waiter = None
        if not reused and ref.permission == "exec":
            waiter = {"event": asyncio.Event(), "receipt": None}
            self.m16_live[cid] = waiter
        self.start_m16_worker()
        try:
            if terminal is not None:
                return await self._m16_project(grant, context, cid, terminal, reused=True)
            if progress is not None:
                try:
                    await progress(cid)
                except Exception:
                    pass
            if args.get("async"):
                return await self._m16_project(grant, context, cid, None, reused=reused)
            # Process output pages are transient: the durable ledger holds no
            # stdout/stderr bytes, so a queued read must not abandon its live
            # waiter after one second and turn a valid page into not_delivered.
            # Queue wait is independently bounded by the M16 limits and the
            # client deadline; once dispatched, the live receipt is returned.
            if tool == "read_process_output":
                wait = 30.0
            elif ref.permission == "exec":
                wait = 5.0
            else:
                wait = 5.0
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                await asyncio.sleep(0.025)
                def done():
                    with self.service.session() as (db, _):
                        row = calls.record(db, cid)
                        return row is not None and row["state"] in ("succeeded", "failed", "reconciling", "unknown")
                try:
                    if await asyncio.to_thread(done):
                        break
                except (sqlite3.OperationalError, OSError):
                    continue
            live = None
            if waiter is not None:
                try:
                    await asyncio.wait_for(waiter["event"].wait(), timeout=0.2)
                except TimeoutError:
                    pass
                live = waiter["receipt"]
            return await self._m16_project(grant, context, cid, None, reused=reused, receipt=live)
        finally:
            if waiter is not None and self.m16_live.get(cid) is waiter:
                self.m16_live.pop(cid, None)

    async def run_call(self, grant, ref, rid, cid, revision, require_time, file_task=None, target=None):
        try:
            receipt = await self.device_call(grant, ref, rid, cid, revision, require_time, file_task, target)
            if file_task and file_task["tool"] == "start_search" and receipt.get("searchState") == "running":
                lease = asyncio.create_task(self.renew_search(grant,ref,receipt,file_task["arguments"]))
                self.jobs.add(lease)
                lease.add_done_callback(self.jobs.discard)
            return receipt
        except (DeviceError, Refusal, OSError, SafetyError, sqlite3.Error, TimeoutError) as exc:
            reason = "device_unavailable"
            if isinstance(exc, DeviceError):
                reason = str(exc)
            elif isinstance(exc, Refusal):
                reason = exc.tool_code
            audit('call.run_error', call_id=cid, kind=type(exc).__name__, detail=_error_detail(exc))
            await self.record_failure(cid, reason)

    async def record_failure(self, cid, reason):
        # Never turn an uncertain dispatch into a successful result, nor block
        # the event loop waiting for the same writer that delayed the receipt.
        if len(self.failure_writes) >= 16:
            audit('call.disposition_unconfirmed', call_id=cid, reason='capacity')
            return
        self.failure_writes.add(cid)
        try:
            async with asyncio.timeout(8):
                while True:
                    try:
                        def persist():
                            with self.service.session(write=True, no_wait=True) as (db, _):
                                row = calls.record(db, cid)
                                if row['state'] == 'queued':
                                    calls.transition(db, cid, 'failed', error=reason)
                                elif row['state'] in ('dispatching', 'dispatched', 'acknowledged'):
                                    calls.transition(db, cid, 'reconciling', error=reason)
                        await delivery.owned_io(persist)
                        return
                    except sqlite3.OperationalError as exc:
                        if not busy(exc):
                            raise
                        await asyncio.sleep(.1)
        except (TimeoutError, OSError, SafetyError, sqlite3.Error) as exc:
            audit('call.disposition_unconfirmed', call_id=cid, reason=type(exc).__name__)
        finally:
            self.failure_writes.discard(cid)

    async def reconcile(self, grant, cid):
        await grant.recheck()
        with self.service.session() as (db, _):
            snapshot = calls.read(db, self.service, grant.actor, cid, admin=True)
            row = calls.record(db, cid)
        if cid in self.active_lookups:
            raise Refusal(503, "receipt_channel_busy")
        self.active_lookups.add(cid)
        try:
            return await self._reconcile(grant, cid, row, snapshot)
        finally:
            self.active_lookups.discard(cid)

    async def _reconcile(self, grant, cid, row, snapshot):
        def inspect(db):
            snapshot = calls.read(db, self.service, grant.actor, cid, admin=True)
            row = calls.record(db, cid)
            return snapshot, row

        def manual(snapshot, reason):
            return {**snapshot, "reconciliation": reason, "nextAction": "manual_review_no_replay"}

        if snapshot["error"] in (calls.INFO_CONFLICT, info_history.INCOMPLETE):
            return manual(snapshot, snapshot["error"])
        if row["state"] not in ("reconciling", "unknown"):
            return await self.confirm_cached(grant, row, snapshot, "no_pending_receipt")
        if row["tool"] != "get_device_info" or not row["message_id"]:
            return manual(snapshot, "original_operation_not_replayed")
        peer = self.peers.get(row["device_id"])
        if not peer or not self.available(peer, peer.binding["epoch"]) or not peer.info_receipts:
            return manual(snapshot, "receipt_channel_unavailable")
        ids = {"call_id": cid, "messageId": row["message_id"], "requestId": row["request_id"],
               "revision": row["wire_revision"]}
        query = str(uuid.uuid4())
        waiter = asyncio.get_running_loop().create_future()
        if len(peer.queries) >= 16:
            raise Refusal(503, "receipt_channel_busy")
        deadline = time.monotonic() + 3

        async def before_lookup():
            await grant.recheck()
            with self.service.session() as (db, _):
                fresh, _ = inspect(db)
                if (fresh["state"] != row["state"] or fresh["error"] == calls.INFO_CONFLICT
                        or self.peers.get(row["device_id"]) is not peer
                        or not self.available(peer, peer.binding["epoch"])):
                    raise DeviceError("lookup_unavailable")
                leases.require(db, peer.binding)

        peer.queries[query] = (ids, waiter)
        try:
            async with asyncio.timeout(3):
                await peer.send("lookup_receipt", revalidate=before_lookup, **ids,
                                originalEpoch=row["epoch"], queryId=query)
                receipt = await waiter
        except (TimeoutError, DeviceError, OSError, WebSocketDisconnect, WebSocketDisconnected):
            receipt = None
        finally:
            peer.queries.pop(query, None)
        await grant.recheck()
        with self.service.session(write=True) as (db, _):
            snapshot, current = inspect(db)
            if snapshot["error"] in (calls.INFO_CONFLICT, info_history.INCOMPLETE):
                return manual(snapshot, snapshot["error"])
            if current["state"] != row["state"]:
                return {**snapshot, "reconciliation": "no_pending_receipt"}
            if self.peers.get(row["device_id"]) is not peer or not self.available(peer, peer.binding["epoch"]):
                return manual(snapshot, "lookup_lease_fenced")
            leases.require(db, peer.binding)
            if time.monotonic() >= deadline:
                return manual(snapshot, "receipt_lookup_expired")
            immutable = ("call_id", "instance_id", "issuer", "actor", "device_id", "tool", "epoch",
                         "revision", "wire_revision", "request_id", "message_id", "request_digest")
            if (any(current[k] != row[k] for k in immutable) or current["revision"] != ids["revision"]
                    or current["instance_id"] != self.service.instance):
                return manual(snapshot, "original_dispatch_changed")
            original = {"deviceId": current["device_id"], "epoch": current["epoch"]}
            key = info_receipts.dispatch(current["instance_id"], original, ids)
            marker = (isinstance(receipt, dict) and type(receipt.get("originalEpoch")) is int
                      and receipt == {"conflict": "dispatch_binding", "originalEpoch": current["epoch"]})
            observations = {}
            if not marker:
                try:
                    info_receipts.validate_record(receipt)
                except SafetyError:
                    return manual(snapshot, "receipt_missing_or_inconclusive")
                if receipt["dispatch"] != key:
                    return manual(snapshot, "receipt_not_bound")
                observations["received"] = receipt["receivedAt"]
                if "executedAt" in receipt:
                    observations["executed"] = receipt["executedAt"]
            reason = info_history.check(db, current, binding=original, ids=ids, lookup=True, **observations)
            if marker and reason is None:
                reason = calls.INFO_CONFLICT
            if reason:
                if reason == calls.INFO_CONFLICT:
                    calls.note_info_conflict(db, current, None if marker else calls.digest(receipt),
                                             peer.binding["epoch"])
                return manual(inspect(db)[0], reason)
            if "executed" not in observations:
                return manual(snapshot, "receipt_not_terminal")
            calls.transition(db, cid, "succeeded", binding=original, ids=ids, result=receipt["result"],
                             confirmation_required=peer.confirmations is not None,
                             agent_time=receipt["executedAt"],
                             info_receipt={"receiptSha256": calls.digest(receipt),
                                           "receivedAt": receipt["receivedAt"],
                                           "lookupEpoch": peer.binding["epoch"]})
            result = {**inspect(db)[0], "reconciliation": "matched_original_receipt"}
        return await self.confirm_cached(grant, current, result, "matched_original_receipt")

    async def confirm_cached(self, grant, row, snapshot, reason):
        peer = self.peers.get(row["device_id"])
        cid = row["call_id"]

        def read(db):
            return calls.read(db, self.service, grant.actor, cid, admin=True)

        evidence = {}
        if row["tool"] == "get_device_info" and snapshot["state"] == "succeeded":
            with self.service.session() as (db, _):
                info_history.check(db, calls.record(db, cid), confirmation=evidence)
        eligible = snapshot["state"] == "succeeded" or snapshot["error"] == info_history.PENDING
        outcome = None
        if eligible and row["tool"] == "get_device_info" and peer and self.available(peer, peer.binding["epoch"]):
            if peer.confirmations:
                if evidence.get("executedAt") or snapshot["error"] == info_history.PENDING:
                    outcome = await peer.confirmations.exchange(self, peer, cid, "receipt_committed", grant.recheck, read)
                else:
                    reason = "historical_result_without_confirmation_times"
            elif evidence.get("required"):
                outcome = "unavailable"
            elif peer.info_receipts and snapshot["state"] == "succeeded":
                await self.notify_legacy(peer, grant, row, snapshot)
        await grant.recheck()
        with self.service.session() as (db, _):
            fresh = read(db)
        if fresh["error"] in (calls.INFO_CONFLICT, info_history.INCOMPLETE, info_history.PENDING):
            return {**fresh, "reconciliation": fresh["error"], "nextAction": "manual_review_no_replay"}
        if outcome == "unavailable":
            return {**fresh, "state": "reconciling", "result": None, "resultSha256": None,
                    "reconciliation": "confirmation_unavailable", "nextAction": "manual_review_no_replay"}
        return {**fresh, "reconciliation": reason}

    async def notify_legacy(self, peer, grant, row, snapshot):
        async def before_confirmation():
            await grant.recheck()
            with self.service.session() as (db, _):
                if self.peers.get(row["device_id"]) is not peer or not self.available(peer, peer.binding["epoch"]):
                    raise DeviceError("lease_fenced")
                leases.require(db, peer.binding)
                fresh = calls.read(db, self.service, grant.actor, row["call_id"], admin=True)
                if (fresh["state"] != "succeeded" or fresh["resultSha256"] != snapshot["resultSha256"]
                        or any(fresh[field] != row[col] for field, col in (
                            ("deviceId", "device_id"), ("messageId", "message_id"), ("epoch", "epoch"),
                            ("requestId", "request_id"), ("revision", "wire_revision")))):
                    raise DeviceError("receipt_not_confirmable")

        with suppress(TimeoutError, DeviceError, OSError, WebSocketDisconnect, WebSocketDisconnected):
            await asyncio.wait_for(peer.send("receipt_committed", revalidate=before_confirmation,
                                             originalEpoch=row["epoch"], call_id=row["call_id"],
                                             messageId=row["message_id"], requestId=row["request_id"],
                                             revision=row["wire_revision"],
                                             resultSha256=snapshot["resultSha256"]), 1)

    def start_expire_queue(self):
        if self.closing or (self.queue_worker is not None and not self.queue_worker.done()):
            return
        self.queue_worker = asyncio.create_task(self.expire_queue())
        self.jobs.add(self.queue_worker)
        self.queue_worker.add_done_callback(self.jobs.discard)

    async def expire_queue(self):
        while not self.closing:
            await asyncio.sleep(0.5)
            if self.closing:
                return
            try:
                with self.service.session(write=True) as (db, _):
                    offline.expire(db)
                    m16.reconcile_leases(db, restart=False)
            except asyncio.CancelledError:
                raise
            except (sqlite3.Error, OSError, SafetyError):
                continue

    async def wait_online(self, grant, ref, rid, cid, revision, until):
        def lost_unsent_lease(db, candidate):
            offline.require_unsent(db, cid, revision, ref.device, until)
            target = ref.authorize(db, self.service, grant.actor)
            if self.peers.get(ref.device) is not candidate or not self.available(candidate, target["epoch"]):
                return True
            try:
                leases.require(db, candidate.binding)
            except DeviceError as exc:
                if str(exc) != "lease_fenced":
                    raise
                return True
            return False

        attempted = None
        try:
            while True:
                with self.service.session() as (db, _):
                    if not offline.entry(db, cid):
                        return
                    offline.require_unsent(db, cid, revision, ref.device, until)
                    target = ref.authorize(db, self.service, grant.actor)
                    peer = self.peers.get(ref.device)
                    ready = peer is not attempted and self.available(peer, target["epoch"])
                if ready:
                    attempted = peer
                    audit("queue.recheck", call_id=cid, revision=revision, requestId=rid, **peer.binding)
                    await grant.recheck()
                    try:
                        await self.device_call(grant, ref, rid, cid, revision, True, None,
                                               candidate=peer, queue_until=until)
                        return
                    except DeviceError as exc:
                        if str(exc) not in ("device_offline", "device_disconnected", "lease_fenced", "device_timeout"):
                            raise
                        with self.service.session(write=True) as (db, _):
                            if not offline.entry(db, cid) or not lost_unsent_lease(db, peer):
                                raise
                        async with asyncio.timeout(min(4, max(0, until - time.time()))):
                            await grant.recheck()
                        with self.service.session(write=True) as (db, _):
                            if not offline.entry(db, cid) or not lost_unsent_lease(db, peer):
                                raise
                        audit("queue.wait_next_lease", reason=str(exc), call_id=cid, revision=revision,
                              requestId=rid, **peer.binding)
                if time.time() >= until:
                    with self.service.session(write=True) as (db, _):
                        row = calls.record(db, cid)
                        if row and row["state"] == "queued":
                            calls.transition(db, cid, "failed", error="offline_expired")
                    return
                await asyncio.sleep(min(.2, max(0, until - time.time())))
        except (DeviceError, Refusal, OSError, SafetyError, sqlite3.Error, TimeoutError) as exc:
            code = exc.tool_code if isinstance(exc, Refusal) else (
                str(exc) if isinstance(exc, DeviceError) else "offline_authorization_changed")
            with self.service.session(write=True) as (db, _):
                row = calls.record(db, cid)
                if row["state"] == "queued" and offline.entry(db, cid):
                    calls.transition(db, cid, "failed", error=code)
                elif row["state"] in ("dispatching", "dispatched", "acknowledged"):
                    calls.transition(db, cid, "reconciling", error=code)
        finally:
            self.queued_workers.discard(cid)

    async def renew_search(self,grant,ref,receipt,arguments):
        # Every extension needs the original token and the original ACL/epoch.
        # A failed or missing extension also expires locally at the device.
        peer = self.peers.get(ref.device)
        if not self.available(peer,receipt["epoch"]):
            return
        sid = receipt["search_id"]
        until = time.monotonic() + arguments.get("timeout_ms",30000)/1000
        peer.active_searches.add(sid)
        try:
            while not peer.closed and sid in peer.active_searches and time.monotonic()<until:
                await asyncio.sleep(0.6)
                if sid not in peer.active_searches or peer.closed:
                    break
                try:
                    sample = self.admissions.sample(ref.device, ref.workspace, (ref.workspace, ref.workspace_revision))
                    def verify():
                        with self.service.session() as (db,_):
                            target = ref.authorize(db,self.service,grant.actor)
                            if target['epoch'] != receipt['epoch']:
                                raise DeviceError('workspace_registration_changed')
                    def admit():
                        self.admissions.validate(sample)
                        grant.actor.require_live()
                        if (not self.available(peer,receipt['epoch']) or sid not in peer.active_searches or time.monotonic()>=until
                                or self.disclosure_blocked(ref.workspace,ref.workspace_revision)):
                            raise DeviceError('search_session_lost')
                    async with asyncio.timeout(1):
                        await delivery.owned_io(verify)
                        await peer.send('search_lease', revalidate=grant.recheck, admit=admit, search_id=sid, renew=True)
                except (TimeoutError, sqlite3.OperationalError) as exc:
                    if isinstance(exc, sqlite3.OperationalError) and not busy(exc):
                        audit('search.lease_denied', search_id=sid, reason='sqlite_error',
                              **peer.binding)
                        async with asyncio.timeout(1):
                            await peer.send('search_lease',search_id=sid,renew=False)
                        break
                    # A transient DB/validation delay must not purge a still-valid
                    # search session; the device lease still expires if renewals
                    # cannot resume before its deadline.
                    continue
                except (DeviceError,Refusal,SafetyError,OSError,sqlite3.Error) as exc:
                    audit('search.lease_denied', search_id=sid,
                          reason=type(exc).__name__, **peer.binding)
                    async with asyncio.timeout(1):
                        await peer.send('search_lease',search_id=sid,renew=False)
                    break
        except (DeviceError,WebSocketDisconnect,WebSocketDisconnected,OSError):
            pass
        finally:
            peer.active_searches.discard(sid)

    def stage(self, intent, task, route, state, *, no_wait=False, **fields):
        if intent.durable:
            with self.service.session(write=True, no_wait=no_wait) as (db, _):
                peers = self.peers.get(intent.binding["deviceId"])
                try:
                    leases.require(db, intent.binding)
                except DeviceError:
                    raise DeviceError("lease_fenced") from None
                if state != "dispatched" and route(db) != intent.binding["epoch"]:
                    raise DeviceError("device_disconnected")
                if task and fields.get('result') and task['tool'] in process_protocol.SCHEMAS:
                    def known(s):
                        return db.execute('''SELECT 1 FROM process_routes r JOIN calls c ON c.call_id=r.start_call
                            JOIN call_details d USING(call_id) WHERE d.tool='start_process' AND d.permission='exec'
                            AND d.instance_id=? AND d.issuer=? AND r.session_id=? AND r.start_call=? AND r.pid=?
                            AND r.pgid=? AND r.uid=? AND r.started_at=? AND c.device_id=? AND c.actor=?
                            AND d.workspace_id=? AND d.workspace_revision=? AND d.epoch=?
                            AND (SELECT context_id FROM m16_calls WHERE call_id=r.start_call) IS
                                (SELECT context_id FROM m16_calls WHERE call_id=?)''',
                            (self.service.instance,self.service.settings.issuer,s['session_id'],s['start_call_id'],s['pid'],s['pgid'],s['uid'],s['started_at'],
                             intent.binding['deviceId'],task['subject'],task['workspaceId'],task['workspaceRevision'],
                             intent.binding['epoch'],intent.ids['call_id'])).fetchone() is not None
                    result=fields['result']=dict(fields['result'])
                    verified = ('session_id' in result and result.get('code') != 'process_cleanup_unconfirmed'
                                and result.get('process_state') != 'cleanup_unconfirmed')
                    record = delivery.bound(db, self.service.instance, intent)
                    if not delivery.wire(record, intent):
                        raise SafetyError('Unbound process accounting')
                    for key in ('sessions','processes'):
                        if key in result:
                            visible=[s for s in result[key] if known(s)]
                            verified = len(visible)==len(result[key])
                            result[key]=visible
                            fields['result']=result
                    if task['tool']!='start_process' and 'session_id' in result and not known(result):
                        raise SafetyError('Process observation differs from start identity')
                if state == "succeeded" and task and task["tool"] == "list_searches":
                    result = fields["result"]
                    result["searches"] = [s for s in result["searches"] if db.execute("""
                        SELECT 1 FROM search_routes r JOIN calls c ON c.call_id=r.start_call
                        JOIN call_details d USING(call_id) WHERE r.search_id=? AND d.state='succeeded'
                        AND c.actor=? AND c.device_id=? AND d.workspace_id=? AND d.workspace_revision=?
                        AND d.epoch=?
                        AND (SELECT context_id FROM m16_calls WHERE call_id=r.start_call) IS
                            (SELECT context_id FROM m16_calls WHERE call_id=?)""",
                        (s["search_id"],task["subject"],intent.binding["deviceId"],
                         task["workspaceId"],task["workspaceRevision"],intent.binding["epoch"],
                         intent.ids["call_id"])).fetchone()]
                if state == 'acknowledged' and calls.record(db, intent.ids['call_id'])['state'] == 'dispatching':
                    calls.transition(db, intent.ids['call_id'], 'dispatched', binding=intent.binding, ids=intent.ids)
                if (peers is not None and peers.event_time and task is None
                        and calls.record(db, intent.ids["call_id"])["tool"] == "get_device_info"
                        and state in ("acknowledged", "succeeded")):
                    row = calls.record(db, intent.ids["call_id"])
                    stamp = fields.get("agent_time")
                    valid = (info_history.agent_utc(stamp) is not None if state == "acknowledged" else
                             info_history.check(db, row, binding=intent.binding, ids=intent.ids, executed=stamp) is None)
                    if not valid or row["instance_id"] != self.service.instance:
                        calls.transition(db, intent.ids["call_id"], "reconciling", error=calls.INFO_CONFLICT)
                        raise DeviceError(calls.INFO_CONFLICT)
                    # Direct-info results are committed without an extra device
                    # confirmation round-trip so web MCP clients do not surface a
                    # misleading "waiting for device confirmation" state.
                    if state == "succeeded":
                        fields["confirmation_required"] = False
                calls.transition(db, intent.ids["call_id"], state, binding=intent.binding, ids=intent.ids, **fields)
                if task and task['tool'] in process_protocol.SCHEMAS and fields.get('result'):
                    # A terminal error reply without any process identity is a
                    # complete reply to the routed call, not a page or handle.
                    # Only its committed call may settle the observation; an
                    # unmatched or late frame cannot.
                    if (state == "failed" and set(result) == {"code"}
                            and result["code"] in process_protocol.ERRORS
                            and result["code"] != "process_cleanup_unconfirmed"):
                        verified = True
                    return verified, result

    async def device_info(self, grant, ref, request_id, cid=None, revision=1, require_time=False):
        return await self.device_call(grant, ref, request_id, cid, revision, require_time, None)

    async def device_call(self, grant, ref, request_id, cid, revision, require_time, file_task, target=None,
                          *, candidate=None, queue_until=None, send_permit=False):
        if ref.scope != (Scope.WORKSPACE if file_task else Scope.DEVICE):
            raise DeviceError("resource_forbidden")

        actor = grant.actor
        epoch = None

        def route(db):
            authorized = ref.authorize(db, self.service, actor)
            current = authorized['epoch']
            if candidate is not None:
                peer = self.peers.get(ref.device)
                if peer is not candidate or peer.binding["epoch"] != current:
                    raise DeviceError("lease_fenced")
            if queue_until is not None:
                offline.require_unsent(db, cid, revision, ref.device, queue_until)
            leases.require(db, {"deviceId": ref.device, "epoch": current})
            if epoch is not None and epoch != current:
                raise DeviceError('device_disconnected')
            return current

        def read_epoch():
            with self.service.session(no_wait=True) as (db, _):
                return route(db)

        epoch = await delivery.owned_io(read_epoch)
        peer = self.online(ref.device, epoch)
        if file_task:
            peer.require_files(ref.permission, file_task['tool'])
        witness = None
        if file_task and file_task['tool'] == 'interact_with_process':
            ids = dict(call_id=cid, requestId=request_id, revision=revision, messageId=uuid.uuid4().hex)
            witness = self.stdin_witnesses.reserve(peer, ids, file_task, target)
        try:
            if file_task:
                await peer.proofs.ensure(self, peer, route, grant, ref, request_id)

            def live():
                if self.online(ref.device, epoch) is not peer:
                    raise DeviceError('device_disconnected')
                if require_time and not peer.event_time:
                    raise DeviceError('agent_event_time_unsupported')
                if file_task:
                    peer.require_files(ref.permission, file_task['tool'])
                    if ((not ref.cleanup_only and self.disclosure_blocked(ref.workspace, ref.workspace_revision))
                            or peer.registrations.get(ref.workspace) != ref.workspace_revision):
                        raise DeviceError('workspace_registration_changed')

            return await self.exchange(grant, route, request_id, cid=cid, revision=revision, file_task=file_task,
                                       device=ref.device, live=live, target=target, witness=witness,
                                       queue_until=queue_until, candidate=candidate, send_permit=send_permit)
        finally:
            # Includes failed proof, route or partial reservation. Once enter
            # admits the write, only its observation/settlement owns this slot.
            if witness is not None and not witness.entered:
                self.stdin_witnesses.release_unused(witness)

    def online(self, device, epoch):
        peer = self.peers.get(device)
        if not self.available(peer, epoch):
            raise DeviceError("device_offline")
        return peer

    def require_root_capability(self, row):
        from .workspaces import RegistrationRefused
        peer = self.peers.get(row["device_id"])
        if peer is not None and not peer.closed and not peer.files:
            raise RegistrationRefused(row, "root_identity_unsupported")

    async def confirm(self, grant, row, request_id, *, explicit=False):
        from .resources import manage_device
        from .workspaces import managed, registration

        # Explicit confirmation observes the root but must not install a wire
        # revision as an agent authorization generation (label edits differ).
        actor = grant.actor
        def previous():
            expected = generation = source = None
            with self.service.session(no_wait=True) as (db, _):
                current = managed(db, self.service, actor, row['workspace_id'])
                state, identity = workspace_roots.binding(db, current['workspace_id'])
                if state == 'confirmed':
                    proof = db.execute(f"""SELECT g.generation,r.source_event FROM ({ACTIVE_GRANTS}) g
                        JOIN workspace_roots r USING(workspace_id) WHERE g.workspace_id=? AND g.revision=?""",
                        (row['workspace_id'], row['revision'])).fetchone()
                    if not proof:
                        raise DeviceError('registration_superseded')
                    generation, source = proof
                    expected = {'canonicalRoot': current['canonical_root'], 'rootIdentity': identity}

            return expected, generation, source

        expected, generation, source = await delivery.owned_io(previous) if explicit else (None, None, None)

        def check(db):
            current = managed(db, self.service, actor, row["workspace_id"])
            if (current["status"] != ("active" if explicit else "pending")
                    or current["revision"] != row["revision"] or current["device_id"] != row["device_id"]
                    or registration(current) != registration(row)):
                raise DeviceError("registration_superseded")
            needs_identity = db.execute("SELECT 1 FROM workspace_updates WHERE workspace_id=?",
                                        (row["workspace_id"],)).fetchone()
            target = manage_device(db, self.service, actor, row["device_id"])
            if target["owner"] != current["owner"] or target["owner"] != current["subject"]:
                raise DeviceError("registration_superseded")
            return target['epoch'], bool(needs_identity)

        def initial():
            with self.service.session(no_wait=True) as (db, _):
                return check(db)

        epoch, needs_identity = await delivery.owned_io(initial)
        def route(db):
            if check(db) != (epoch, needs_identity):
                raise DeviceError('registration_superseded')
            return epoch

        def live():
            peer = self.online(row['device_id'], epoch)
            if (explicit or needs_identity) and not peer.files:
                raise DeviceError('root_identity_unsupported')
            if not peer.confirms_workspaces:
                raise DeviceError('workspace_confirmation_unsupported')

        return await self.exchange(grant, route, request_id, registration(row), row["revision"],
                                   expected_root=expected, proof_generation=generation, proof_source=source, device=row["device_id"], live=live)

    @staticmethod
    def observation_key(obs):
        if obs.file_task:
            return obs.file_task['workspaceId'], obs.file_task['workspaceRevision']
        return obs.registration['workspaceId'], obs.proof_generation or obs.ids['revision']

    def expire_authority(self, peer, key):
        # A peer object is one authenticated epoch. Sample this generation
        # separately: expiry of a retired generation is not a workspace edit.
        wid, gen = key
        current = peer.registrations.get(wid)
        if (peer.closed or self.peers.get(peer.binding['deviceId']) is not peer
                or current not in (None, gen)
                or (current is None and key not in self.proof_fences and not peer.proofs.proving(key))):
            return
        self.admissions.changed(key)
        self.proof_fences[key] = object()
        peer.registrations.pop(wid, None)

    def settle_observation(self, peer, obs, *, expired=False):
        mid = obs.ids['messageId']
        guard = obsio.Guard(*self.observation_key(obs), ('proof:' if obs.registration else '') + mid, obs.ids['requestId'],
                            peer.binding['deviceId'], peer.binding['epoch'])

        lane = self.proof_io if obs.registration else self.guard_io
        lane.submit(mid, self.service, guard, expired)
        if expired and not obs.effects:self.stdin_witnesses.release_unused(obs.witness)

    def release_observation(self, peer, mid, *, expired=False, settle=False):
        obs = peer.observations.get(mid)
        if obs is None or (not expired and obs.effects):
            return
        if obs.timer is not None:
            obs.timer.cancel()
        elif expired:
            # No send admission yet. The dispatch owner retains its redo slot.
            return
        del peer.observations[mid]
        if not expired:self.stdin_witnesses.release_unused(obs.witness)
        if obs.target and not obs.effects:
            self.effect_io.discard(mid)
        if expired:
            # No evidence of a changed directory. Do not mark it invalid or
            # claim cleanup. Require fresh proof before further live use; an
            # outstanding start is not itself fresh proof of the current root.
            wid = (obs.file_task or obs.registration)['workspaceId']
            gen = obs.file_task['workspaceRevision'] if obs.file_task else obs.proof_generation or obs.ids['revision']
            # Only fence live authority; a delayed old observation cannot
            # poison a new generation. Renew the barrier even if already held.
            self.expire_authority(peer, (wid, gen))
            obs.expired = True
            if not obs.effects:
                self.settle_observation(peer, obs, expired=True)
            audit('workspace.observation_unconfirmed', reason='deadline', workspaceId=wid,
                  generation=gen, **peer.binding, **obs.ids)

        elif settle:
            self.settle_observation(peer, obs)
        else:
            (self.proof_io if obs.registration else self.guard_io).discard(mid)

    def reserve_observation(self, peer, call, witness):
        loop = asyncio.get_running_loop()
        mid = call.ids['messageId']
        validator = observation_validator(call.file_task['tool'], call.file_task['arguments']) if call.file_task else None
        task = ({key: call.file_task[key] for key in ('tool','workspaceId','workspaceRevision','subject')}
                if call.file_task else None)
        obs = RootObservation(call.ids, task, call.registration, call.expected_root,
                              call.proof_generation, call.proof_source, 0, None, validator, witness=witness)
        (self.proof_io if call.registration else self.guard_io).reserve(mid)
        peer.observations[mid] = call.observation = obs
        if task and task['tool'] == 'interact_with_process':
            if call.target is None:
                raise SafetyError('Missing original stdin target')
            self.effect_io.reserve(mid)
            obs.target = call.target

    def receive_observation(self, peer, ids, frame, ack, file_reply, registration_reply, agent_time):
        mid = ids['messageId']
        obs = peer.observations.get(mid)
        if not obs or obs.ids != ids or obs.timer is None:
            return
        if asyncio.get_running_loop().time() >= obs.deadline:
            self.release_observation(peer, mid, expired=True)
            return
        task = obs.file_task
        if peer.event_time and (agent_time is not None) != (task is not None):
            return
        if ack:
            if not obs.ack:
                obs.ack_stamp = agent_time
            obs.ack = True
            return
        if not obs.ack:
            return
        if task and file_reply and all(frame[k] == task[k] for k in ('tool','workspaceId','workspaceRevision')):
            value = frame['result']
            if not obs.validates(value):
                # A malformed claimed stdin effect is not a minimal receipt.
                # Classify by original keys only; do not retain its fields.
                if obs.target and isinstance(value,dict) and 'writtenBytes' in value:
                    process_effects.enqueue(self,peer,obs,{},agent_time)
                return  # keep both the write-ahead guard and original observation timer
            if obs.target and 'writtenBytes' in value:
                process_effects.enqueue(self, peer, obs, value, agent_time)
                return
            if obs.target and obs.effect_seen:
                return
            if obs.effects:
                return  # a duplicate frame cannot retire an unsettled effect
            invalid = value.get('code') == 'workspace_reregistration_required'
        elif registration_reply and obs.expected_root and valid_confirmation(frame['confirmation'], obs.registration, True):
            value = frame['confirmation']
            invalid = (value.get('reason') in ('root_missing','not_directory') or
                       ('canonicalRoot' in value and any(value[k] != v for k,v in obs.expected_root.items())))
        else:
            return
        if invalid:
            self.observe_invalid(peer, obs)
        elif task and task['tool'] in process_protocol.SCHEMAS:
            return  # only the matching committed process accounting may release
        self.release_observation(peer, mid, settle=not invalid)

    async def exchange(self, grant, route, request_id, registration=None, revision=1, cid=None,
                       file_task=None, expected_root=None, proof_generation=None, proof_source=None, *, device, live,
                       target=None, witness=None, queue_until=None, candidate=None, send_permit=False):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 4
        if self.closing or self.routing >= 16:
            raise DeviceError('device_busy')
        def read_route():
            with self.service.session(no_wait=True) as (db, _):
                return route(db)

        async def read_live_route():
            while True:
                try:
                    return await delivery.owned_io(read_route)
                except sqlite3.OperationalError as exc:
                    if not busy(exc) or loop.time() + 0.05 >= deadline:
                        raise
                    await asyncio.sleep(0.05)

        self.routing += 1
        try:
            async with asyncio.timeout_at(deadline):
                epoch = await read_live_route()
                peer = self.online(device, epoch)
                live()
        finally:
            self.routing -= 1

        def check_route():
            if self.online(device, epoch) is not peer:
                raise DeviceError('device_disconnected')
            if candidate is not None and candidate is not peer:
                raise DeviceError('lease_fenced')
            grant.actor.require_live()
            if loop.time() >= deadline:
                raise DeviceError('device_timeout')
            live()

        async def recheck():
            async with asyncio.timeout_at(deadline):
                await grant.recheck()
                if await read_live_route() != epoch:
                    raise DeviceError('device_disconnected')
                check_route()

        start = file_task is not None and file_task['tool'] == 'start_process'
        pending = peer.starts if start else peer.pending
        if len(pending) >= 16:
            raise DeviceError("device_busy")
        stdin = file_task is not None and file_task['tool'] == 'interact_with_process'
        if stdin != (witness is not None):raise SafetyError('Missing or unexpected stdin admission')
        ids = {"call_id": cid or uuid.uuid4().hex, "requestId": request_id, "revision": revision,
               "messageId": witness.ids['messageId'] if stdin else uuid.uuid4().hex}
        if ids['messageId'] in pending:raise DeviceError('device_busy')
        call = Pending(ids, loop.create_future(), check_route, recheck, registration,
                       sent=asyncio.Event() if cid else None, authorize_write=route, file_task=file_task, expected_root=expected_root,
                       proof_generation=proof_generation, proof_source=proof_source, target=target,
                       queue_until=queue_until)
        call.intent = delivery.Intent(dict(peer.binding), dict(ids), self.observation_key(call) if file_task or registration else None,
                                      file_task and file_task['tool'], cid is not None, grant.actor.subject)
        call.frames = asyncio.Queue(maxsize=2)  # one ACK, one result
        if self.closing:
            raise DeviceError("device_disconnected")
        if start:
            call.start_owner=self.start_owners.reserve(peer,ids,file_task,target,call.future)
        owner = asyncio.current_task()
        self.exchanges.add(owner)
        pending[ids["messageId"]] = call
        receipt_deadline = None
        try:
            async def dispatch():
                kind = "confirm_workspace" if registration else "get_device_info"
                fields = {"registration": registration} if registration else {}
                if expected_root and proof_source is None:
                    kind, fields = "bind_workspace", {**fields, "expected": expected_root}
                if file_task:
                    kind, fields = "file_call", {"task": file_task}
                receipt_binding = None
                if file_task and peer.receipts and file_task["tool"] in WRITE_TOOLS:
                    from .identity import digest
                    ticket = "mc_" + secrets.token_urlsafe(32)
                    fields["receiptTicket"] = ticket
                    receipt_binding = {"ticketSha256": digest(ticket).hex(), "taskSha256": calls.digest(file_task),
                                       "arguments": {k: v for k, v in file_task["arguments"].items()
                                                     if k in ("path", "source", "destination", "mode", "file_path")}}

                wid = (file_task or registration or {}).get('workspaceId')
                sample = self.admissions.sample(peer.binding['deviceId'], wid, call.intent.key)
                await recheck()
                observe = not start and (expected_root or (file_task and file_task['tool'] not in WRITE_TOOLS))
                mid = ids['messageId']
                undo = self.proof_undo_io if registration else self.undo_io
                undo.reserve(mid)
                send_complete = False
                try:
                    if observe:
                        self.reserve_observation(peer, call, witness)
                    retry_until = deadline - 0.10
                    while True:
                        try:
                            await delivery.owned_io(delivery.prepare, self.service, call.intent, route,
                                                    observe, receipt_binding)
                            break
                        except sqlite3.OperationalError as exc:
                            if not busy(exc) or loop.time() + 0.05 >= retry_until:
                                raise
                            await asyncio.sleep(0.05)

                    def precheck():
                        self.admissions.validate(sample)
                        if (loop.time() >= deadline or not self.available(peer, peer.binding['epoch'])
                                or pending.get(ids['messageId']) is not call or call.future.done()):
                            raise DeviceError('device_timeout')
                        if observe and (call.observation is None or peer.observations.get(mid) is not call.observation):
                            raise DeviceError('workspace_registration_changed')
                        if witness is not None:
                            self.stdin_witnesses.require_reserved(peer,call.observation)

                    async def permit():
                        if not send_permit or cid is None:
                            return True
                        # Peer.send already revalidated the issuer grant outside
                        # the socket writer (and again if it had to wait). This
                        # local transaction is the durable send linearization
                        # point and must not perform network I/O under the lock.
                        def attempt():
                            with self.service.session(write=True) as (db, _):
                                return m16.grant_send_permit(db, self.service, cid, mid,
                                                             peer.binding['epoch'], revision=ids['revision'])
                        for attempt_no in range(2):
                            try:
                                allowed = await asyncio.to_thread(attempt)
                                if not allowed:
                                    raise DeviceError('dispatch_not_sendable')
                                return True
                            except sqlite3.OperationalError as exc:
                                if not busy(exc) or attempt_no == 1:
                                    raise DeviceError('device_busy') from None
                                await asyncio.sleep(0.05)

                    def enter():
                        nonlocal receipt_deadline
                        if observe:
                            observation = peer.observations[mid]
                            observation.deadline = loop.time() + 12
                            observation.timer = loop.call_at(observation.deadline, lambda: self.release_observation(peer, mid, expired=True))
                        if start:
                            call.dispatched_start = True
                            receipt_deadline = loop.time() + 130
                            call.start_owner.admit(receipt_deadline)
                        if file_task and file_task['tool'] == 'start_search':
                            peer.search_watches.add(self.observation_key(call))
                        call.entered = True
                        if witness is not None:
                            witness.entered = True

                    await peer.send(kind, revalidate=grant.recheck, check_route=check_route,
                                    precheck=precheck, permit=permit, admit=enter, **ids, **fields)
                    send_complete = True
                finally:
                    if not call.entered:
                        held = call.observation
                        if held is not None and peer.observations.get(mid) is held:
                            del peer.observations[mid]
                        if held and held.target:
                            self.effect_io.discard(mid)
                        lane = self.proof_io if registration else self.guard_io
                        await undo.disposition(mid,dispositions.Disposition(self.service,'unsent',call.intent),dict(**peer.binding,**ids),
                                  retired=partial(lane.discard,mid) if held is not None else None)
                    elif not (send_complete and file_task and file_task['tool']=='start_search'):
                        undo.discard(mid)  # unknown transport disposition never becomes 'unsent'
                try:
                    if call.sent is not None:
                        retry_until = deadline - 0.10
                        while True:
                            try:
                                await delivery.owned_io(delivery.mark_dispatched, self.service, call.intent)
                                break
                            except sqlite3.OperationalError as exc:
                                if not busy(exc) or loop.time() + 0.075 >= retry_until:
                                    raise
                                await asyncio.sleep(0.075)
                        if call.intent.tool=='start_search':
                            undo.discard(mid)
                except BaseException as exc:
                    if call.intent.tool=='start_search':
                        await undo.disposition(mid,dispositions.Disposition(self.service,'sent_search',call.intent),dict(**peer.binding,**ids))
                    if not isinstance(exc, sqlite3.OperationalError) or not busy(exc):
                        raise
                    audit('call.dispatch_uncertain', error=type(exc).__name__, **peer.binding, **ids)
                else:
                    audit("call.dispatch", operation=kind, **peer.binding, **ids)
                if call.sent is not None:
                    call.sent.set()
            try:
                async with asyncio.timeout_at(deadline):
                    await dispatch()
            except (OSError, TimeoutError, sqlite3.Error, SafetyError, DeviceError,
                    WebSocketDisconnect, WebSocketDisconnected) as exc:
                audit('call.exchange_error', error=type(exc).__name__, detail=_error_detail(exc),
                      **peer.binding, **ids)
                if receipt_deadline is None:
                    raise
                # The dispatching commit is a durable *possibility* of delivery.
                # Do not retry, claim success, or discard an authenticated ACK.
                audit('call.dispatch_uncertain', error=type(exc).__name__, **peer.binding, **ids)
            finally:
                if receipt_deadline is not None:
                    call.sent.set()
            async with asyncio.timeout_at(receipt_deadline or deadline):
                info = await call.future
                if info is None:
                    raise DeviceError("device_disconnected")
                if call.sent is None:
                    await recheck()
                if call.start_page and info is call.start_page[0] and not self.disclosure_blocked(*call.intent.key):
                    info={**info,**call.start_page[1]}
                if peer.confirmations and cid and not file_task and not registration:
                    def still_authorized(db):
                        if route(db) != peer.binding["epoch"]:
                            raise DeviceError("lease_fenced")
                        meta = m16.call_metadata(db, cid)
                        if meta is not None:
                            target = db.execute("SELECT * FROM conversation_targets WHERE context_id=? AND version=?",
                                                (meta["contextId"], meta["targetVersion"])).fetchone()
                            if target is None:
                                raise DeviceError("lease_fenced")
                            try:
                                m16.verify_target_access(db, self.service, grant.actor, target)
                            except (m16.ContextError, DeviceError):
                                raise DeviceError("lease_fenced") from None
                    outcome = await peer.confirmations.exchange(self, peer, cid, "info_confirmed", grant.recheck,
                                                                still_authorized)
                    if outcome != "confirmed":
                        raise DeviceError(calls.INFO_CONFLICT if outcome == "conflict" else info_history.PENDING)
                return {**info, **peer.binding, **ids}
        except TimeoutError:
            raise DeviceError("device_timeout") from None
        except (OSError, WebSocketDisconnect, WebSocketDisconnected):
            raise DeviceError("device_disconnected") from None
        finally:
            if call.sent is not None:
                call.sent.set()
            if start and not call.dispatched_start:
                call.start_owner.finish()
            if call.dispatched_start and not call.start_owner.settled:
                key = self.observation_key(call)
                self.expire_authority(peer, key)
            del pending[ids["messageId"]]
            self.exchanges.discard(owner)
            call.future.cancel()
            if call.accounting is not None:
                call.accounting.cancel()
            audit("call.released", **peer.binding, **ids, pending=len(peer.pending) + len(peer.starts))

    def drain_changed(self, device):
        waiter = self.drain_notifications.get(device)
        if waiter is not None:
            waiter.set()

    async def revoke(self, device):
        # Every grant has already been retired in the device transaction.
        # Closing stops transport. Only persisted, epoch-bound receipts can
        # satisfy the predicate, including on a retry after a server restart.
        waiter = self.drain_notifications.setdefault(device, asyncio.Event())
        peer = self.peers.pop(device, None)
        try:
            async with asyncio.timeout(5):
                if peer:
                    peer.retire("revoked")
                    await peer.close()
                while True:
                    waiter.clear()
                    def remaining():
                        with self.service.session(no_wait=True) as (db, _):
                            return bool(drains.waiting(db, device))
                    if not await delivery.owned_io(remaining):
                        return
                    await waiter.wait()
        except TimeoutError:
            raise drains.unconfirmed() from None

    def cleanup_invalid_root(self, peer, wid, generation=None):
        if peer is None or peer.closed or wid in peer.root_drains:
            return
        # The durable fence survives disconnection, saturation and cancellation.
        # Never send an unscoped cache flush on a subsequent peer/generation.
        if len(peer.root_drains) >= 16:
            audit('workspace.cleanup_unconfirmed', workspaceId=wid, reason='capacity', **peer.binding)
            return

        async def clean():
            try:
                bind = dict(peer.binding)
                def waiting():
                    with self.service.session(no_wait=True) as (db, _):
                        if workspace_roots.binding(db, wid)[0] != 'invalid':
                            return []
                        return [r['message_id'] for r in drains.waiting(db, bind['deviceId'], wid)
                                if r['epoch'] == bind['epoch'] and (generation is None or r['generation'] == generation)]
                sample = self.admissions.sample(bind['deviceId'], wid)
                rows = await delivery.owned_io(waiting)
                if not rows:
                    return
                for mid in rows:
                    self.admissions.validate(sample)
                    if self.peers.get(bind['deviceId']) is not peer or peer.closed:
                        raise drains.unconfirmed()
                    await self.forget_on_peer(peer, wid, mid, required=True, sample=sample)
                if await delivery.owned_io(waiting):
                    raise drains.unconfirmed()
                self.admissions.validate(sample)
                audit('workspace.cleanup_confirmed', workspaceId=wid, **peer.binding)
            except (Refusal, DeviceError, OSError, sqlite3.Error, SafetyError) as exc:
                audit('workspace.cleanup_unconfirmed', workspaceId=wid, reason=type(exc).__name__, **peer.binding)
            finally:
                peer.root_drains.pop(wid, None)

        peer.root_drains[wid] = asyncio.create_task(clean())

    async def forget_workspace(self, device, wid, *, notify=False):
        try:
            async with asyncio.timeout(5):
                await self._forget_workspace(device, wid, notify)
        except TimeoutError:
            raise drains.unconfirmed() from None

    async def _forget_workspace(self, device, wid, notify):
        def snapshot():
            with self.service.session(no_wait=True) as (db, _):
                rows = drains.waiting(db, device, wid)
                current = db.execute(f"SELECT generation FROM ({ACTIVE_GRANTS}) WHERE workspace_id=?", (wid,)).fetchone()
                return rows, current
        sample = self.admissions.sample(device, wid)
        rows, current = await delivery.owned_io(snapshot)
        self.admissions.validate(sample)
        self.admissions.changed(wid)
        self.root_holds = frozenset(k for k in self.root_holds if k[0] != wid or (current and k[1] == current[0]))
        for key in tuple(self.proof_fences):
            if key[0] == wid and not (current and key[1] == current[0]):
                del self.proof_fences[key]
        peer = self.peers.get(device)
        if peer and peer.files and not peer.closed:
            sample = self.admissions.sample(device, wid)
            registered = peer.registrations.pop(wid, None)
            peer.search_watches.difference_update([k for k in peer.search_watches if k[0]==wid and not (current and k[1]==current[0])])
            current = [r["message_id"] for r in rows if r["epoch"] == peer.binding["epoch"]]
            if not rows and (notify or registered is not None):
                # No outstanding mutation. Order cache invalidation before
                # subsequent binds on this channel without requiring a receipt.
                current = [uuid.uuid4().hex]
            for mid in current:
                await self.forget_on_peer(peer, wid, mid, required=bool(rows), sample=sample)
        if (await delivery.owned_io(snapshot))[0]:
            raise drains.unconfirmed()

    async def forget_on_peer(self, peer, wid, mid, required, sample=()):
        existing = peer.invalidations.get(mid)
        waiter = existing or asyncio.get_running_loop().create_future()
        peer.invalidations[mid] = waiter
        try:
            async with asyncio.timeout(5):
                if existing is None:
                    await peer.send("forget_workspace", admit=lambda: self.admissions.validate(sample), workspaceId=wid, messageId=mid)
                if required:
                    await asyncio.shield(waiter)
        except (DeviceError, TimeoutError, OSError, WebSocketDisconnect, WebSocketDisconnected):
            pass
        finally:
            if existing is None:
                peer.invalidations.pop(mid, None)

    def observe_invalid(self, peer, call):
        key = self.observation_key(call)
        task = call.file_task or call.registration
        self.admissions.changed(key[0])
        self.root_holds |= {key}  # before the first suspension, independent of bearer TTL
        self.queue_negative(peer, call.ids, key, tool=task.get('tool'), subject=task['subject'],
                            expected=call.expected_root, source=call.proof_source)

    def queue_negative(self, peer, ids, key, *, tool, subject=None, expected=None, source=None, worker=None):
        wid, gen = key
        bind = peer.binding
        guard = obsio.Guard(wid, gen, ids['messageId'], ids['requestId'], bind['deviceId'], bind['epoch'])
        fact = obsio.Negative(guard, ids['call_id'], ids['revision'], subject, tool,
                              expected and expected['canonicalRoot'], expected and tuple(expected['rootIdentity']),
                              source, tuple(worker) if worker is not None else None)
        if fact in self.negative_io.jobs:
            return
        if worker is not None:
            # No unverified notice can invalidate a registration or ACK cleanup.
            # A pending check denies disclosure only for the named live generation.
            if peer.registrations.get(wid) != gen and key not in peer.search_watches and key not in self.proof_fences:
                return
            if len(self.negative_io.jobs) >= self.negative_io.capacity:
                self.admissions.changed(wid)
                self.proof_fences[key] = object()
                audit('workspace.invalidation_unconfirmed', workspaceId=wid, generation=gen, reason='capacity', **bind)
                return
            self.admissions.changed(wid)
            self.checking_roots.setdefault(key, set()).add(fact)

        def remove_check():
            pending = self.checking_roots.get(key)
            if pending is not None:
                self.admissions.changed(wid)
                pending.discard(fact)
                if not pending:
                    del self.checking_roots[key]

        def failed(reason):
            remove_check()
            if self.peers.get(bind['deviceId']) is peer and peer.registrations.get(wid) == gen:
                self.admissions.changed(wid)
                self.proof_fences[key] = object()
            audit('workspace.invalidation_unconfirmed', workspaceId=wid, generation=gen, reason=reason, **bind)

        async def complete(changed):
            remove_check()
            if not changed or self.peers.get(bind['deviceId']) is not peer or peer.closed:
                return
            self.admissions.changed(wid)
            self.root_holds |= {key}
            self.proof_fences.pop(key, None)
            if peer.registrations.get(wid) == gen:
                peer.registrations.pop(wid, None)
            audit('workspace.worker_root_invalid' if worker is not None else 'workspace.root_invalid',
                  workspaceId=wid, generation=gen, **bind, **ids)
            self.cleanup_invalid_root(peer, wid, gen)
            if worker is not None:
                async with asyncio.timeout(2):
                    await peer.send('process_root_recorded' if tool == 'start_process' else 'search_root_recorded',
                                    workspaceId=wid, messageId=guard.message)

        if not self.negative_io.offer(fact, partial(fact.record, self.service), complete, failed):
            failed('capacity')

    def queue_heartbeat(self, peer):
        device, epoch = peer.binding['deviceId'], peer.binding['epoch']
        key = device, epoch
        if key in self.heartbeat_io.jobs:
            return  # a validated ACK covers the outstanding heartbeat, never extends a retired peer

        async def complete(active):
            now = time.monotonic()
            if (not active or peer.closed or self.peers.get(device) is not peer
                    or peer.binding['epoch'] != epoch or now - peer.received_at >= STALE):
                return
            # A successful durable heartbeat cannot be stranded by write-lock
            # contention while the authenticated channel is still receiving.
            peer.last = now
            async with asyncio.timeout(2):
                await peer.send('heartbeat_ack')
            audit('device.heartbeat', **peer.binding)

        self.heartbeat_io.offer(key, partial(obsio.heartbeat, self.service, device, epoch), complete,
                                lambda reason: audit('receipt.unconfirmed', kind='heartbeat', reason=reason, **peer.binding))

    async def drain_observers(self):
        # Let each exchange's own finally publish a proved non-send *before*
        # closing the redo executors. Cancellation does not classify an entered
        # transport write as unsent. An undrained owner is an explicit failure.
        self.closing = True
        owners = tuple(self.exchanges | self.jobs)
        for task in owners:
            task.cancel()
        if owners:
            _, pending = await asyncio.wait(owners, timeout=4)
            if pending:
                audit('call.disposition_unconfirmed', reason='shutdown', count=len(pending))
                raise SafetyError('Dispatch shutdown unconfirmed')
        # A committed effect can schedule exact guard retirement; close that
        # producer first. Join all close outcomes, not just the first refusal.
        outcomes = await asyncio.gather(self.effect_io.close(),self.start_owners.close(),return_exceptions=True)
        outcomes += await asyncio.gather(self.stdin_witnesses.close(),return_exceptions=True)
        outcomes += await asyncio.gather(*(lane.close() for lane in (self.guard_io, self.proof_io,
            self.undo_io, self.proof_undo_io, self.negative_io, self.heartbeat_io)), return_exceptions=True)
        if any(isinstance(result, BaseException) for result in outcomes):
            raise SafetyError('Service receipt drain unconfirmed')

    async def confirm_final(self, peer, result, stamp):
        # Only after commit. Repeated metadata can safely elicit the same ACK.
        async with asyncio.timeout(2):
            await peer.send('process_final_recorded', session_id=result['session_id'],
                            start_call_id=result['start_call_id'], agentTime=stamp)

    def enqueue_notice(self, peer, kind, key, result, stamp):
        slot = (kind, key)
        existing = peer.notices.get(slot)
        if existing:
            if existing[0] != (result,stamp):
                audit('receipt.unconfirmed', kind=kind, correlation=key, reason='conflict', **peer.binding)
            return
        if sum(k[0] == kind for k in peer.notices) >= 16:
            audit('receipt.unconfirmed', kind=kind, correlation=key, reason='capacity', **peer.binding)
            return

        bind, can_drain = dict(peer.binding), peer.drain_capable
        async def account():
            noted = False
            try:
                if kind == 'committed_final':
                    if self.available(peer, bind['epoch']) and self.peers.get(bind['deviceId']) is peer:
                        await self.confirm_final(peer, result, stamp)
                    return
                async with asyncio.timeout(8):
                    while self.available(peer, peer.binding['epoch']) and self.peers.get(peer.binding['deviceId']) is peer:
                        try:
                            def persist():
                                with self.service.session(write=True, no_wait=True) as (db, _):
                                    if can_drain:
                                        db.execute("""UPDATE workspace_drains SET proof='workspace' WHERE message_id=?
                                            AND device_id=? AND epoch=? AND proof IS NULL""", (key, bind['deviceId'], bind['epoch']))
                                        if not db.execute("SELECT 1 FROM workspace_drains WHERE message_id=? AND device_id=? AND epoch=? AND proof IS NOT NULL",
                                                          (key, bind['deviceId'], bind['epoch'])).fetchone():
                                            raise DeviceError('cleanup_unconfirmed')
                            await delivery.owned_io(persist)
                            break
                        except sqlite3.OperationalError as exc:
                            if not busy(exc):
                                raise
                            if not noted:
                                audit('receipt.busy', kind=kind, correlation=key, **peer.binding)
                                noted = True
                            await asyncio.sleep(.075)
                    else:
                        raise DeviceError('device_disconnected')
                    if not self.available(peer, bind['epoch']) or self.peers.get(bind['deviceId']) is not peer:
                        raise DeviceError('device_disconnected')
                    if kind == 'workspace_forgotten':
                        self.drain_changed(peer.binding['deviceId'])
                        waiter = peer.invalidations.get(key)
                        if waiter is not None and not waiter.done():
                            waiter.set_result(True)
            except (DeviceError, SafetyError, sqlite3.Error, OSError, TimeoutError, asyncio.CancelledError) as exc:
                audit('receipt.unconfirmed', kind=kind, correlation=key, reason=type(exc).__name__, **peer.binding)
            finally:
                peer.notices.pop(slot, None)

        peer.notices[slot] = ((result,stamp), asyncio.create_task(account()))

    def account_ack(self, intent, task, route, stamp):
        if task is None or task['tool'] in WRITE_TOOLS:
            if not intent.durable:
                # Registration acknowledgements have no call row. Their proof is
                # accounted by the registration exchange, never by a fabricated
                # call identity.
                return
            ids, bind = intent.ids, intent.binding
            with self.service.session(write=True) as (db, _):
                row = delivery.bound(db, self.service.instance, intent)
                if not delivery.wire(row, intent):
                    raise SafetyError('Acknowledgement binding mismatch')
                if row['state'] in ('acknowledged', 'succeeded', 'failed', 'reconciling'):
                    return  # A ticket receipt may commit before late ACK accounting.
                try:
                    leases.require(db, bind)
                except DeviceError:
                    raise DeviceError('lease_fenced') from None
                if route(db) != bind['epoch']:
                    raise DeviceError('device_disconnected')
                if row['state'] == 'dispatching':
                    calls.transition(db, ids['call_id'], 'dispatched', binding=bind, ids=ids)
                calls.transition(db, ids['call_id'], 'acknowledged', binding=bind, ids=ids, agent_time=stamp)
            return
        ids, bind = intent.ids, intent.binding
        with self.service.session(write=True, no_wait=True) as (db, _):
            row = calls.record(db, ids['call_id'])
            if (not row or row['tool'] != task['tool'] or row['actor'] != task['subject'] or
                    row['workspace_id'] != task['workspaceId'] or row['workspace_revision'] != task['workspaceRevision']):
                raise DeviceError('workspace_registration_changed')
            if (task['tool'] == 'interact_with_process' and delivery.wire(row, intent)
                    and row['state'] in ('acknowledged','failed','succeeded') and row['result'] is not None):
                return  # receive-only worker already committed this ACK/result pair
            if task['tool'] == 'start_search':
                delivery.promote_search(db, self.service.instance, intent)
            if row['state'] == 'dispatching':
                calls.transition(db, ids['call_id'], 'dispatched', binding=bind, ids=ids)
            calls.transition(db, ids['call_id'], 'acknowledged', binding=bind, ids=ids, agent_time=stamp)

    async def account_reply(self, peer, call):
        """One worker per bounded exchange, cancelled at its original deadline. Never resend."""
        def peer_fenced():
            return peer.closed or self.peers.get(peer.binding["deviceId"]) is not peer

        def discarded(exc, *, fenced_override=None):
            detail = type(exc).__name__
            if isinstance(exc, Refusal):
                detail = exc.tool_code
            elif isinstance(exc, DeviceError):
                detail = str(exc)[:80]
            elif isinstance(exc, sqlite3.Error):
                detail = getattr(exc, 'sqlite_errorname', None) or 'sqlite_error'
            elif isinstance(exc, SafetyError):
                detail = str(exc)[:120]
            elif isinstance(exc, m16.ContextError):
                detail = str(exc)[:120]
            device_lost = isinstance(exc, DeviceError) and str(exc) in (
                'lease_fenced', 'device_disconnected', 'device_offline')
            fenced = (peer_fenced() or device_lost) if fenced_override is None else fenced_override
            reason = 'lease_fenced' if fenced and isinstance(exc, (DeviceError, TimeoutError, OSError)) \
                else 'receipt_not_authorized_or_unconfirmed'
            audit('call.discarded', reason=reason, detail=detail, **peer.binding, **call.ids)

        def ended():
            if peer_fenced():
                audit('call.discarded', reason='lease_fenced', detail='peer_replaced',
                      **peer.binding, **call.ids)
            else:
                audit('call.discarded', reason='call_ended', **peer.binding, **call.ids)

        try:
            if call.sent is not None:
                await call.sent.wait()
            while not call.future.done():
                kind, result, stamp = await call.frames.get()
                if call.future.done():
                    ended()
                    return
                if kind != 'ack':
                    audit('call.result_validation', **peer.binding, **call.ids)
                noted = False
                while not call.future.done():
                    try:
                        if kind == 'ack':
                            if call.expected_root is None and (not call.file_task or call.file_task['tool'] in WRITE_TOOLS):
                                call.check_route()
                            elif call.file_task and peer.registrations.get(call.file_task['workspaceId']) != call.file_task['workspaceRevision']:
                                raise DeviceError('workspace_registration_changed')
                            await delivery.owned_io(self.account_ack, call.intent, call.file_task, call.authorize_write, stamp)
                        else:
                            effect = (call.entered and call.file_task and call.file_task['tool'] == 'interact_with_process'
                                      and 'writtenBytes' in result)
                            if effect:
                                receipt = process_effects.receipt_for(call.observation,result,stamp)
                                if receipt is None:
                                    raise SafetyError('Missing authenticated stdin pair')
                                if not await asyncio.shield(receipt):
                                    raise DeviceError('receipt_unconfirmed')
                            # Internal accounting does not authorize returning even a byte count.
                            await call.recheck()
                            if call.future.done():
                                ended()
                                return
                            if kind == 'registration':
                                call.future.set_result({'confirmation': result})
                                audit('workspace.result', workspaceId=call.registration['workspaceId'], **peer.binding, **call.ids)
                                return
                            error = result.get('code')
                            state = 'reconciling' if error == 'publication_unconfirmed' else 'failed' if error else 'succeeded'
                            if not effect:
                                committed = await delivery.owned_io(self.stage, call.intent, call.file_task, call.authorize_write, state, no_wait=True, result=result, error=error, agent_time=stamp)
                                if committed is not None:
                                    verified, result = committed
                                    if verified:
                                        self.release_observation(peer, call.ids['messageId'], settle=True)
                            if call.future.done():
                                ended()
                                return
                            if (kind == 'info' and call.file_task is None and call.registration is None
                                    and peer.info_receipts and not peer.confirmations):
                                with suppress(TimeoutError, DeviceError, OSError, WebSocketDisconnect, WebSocketDisconnected):
                                    await asyncio.wait_for(peer.send("info_confirmed", **call.ids,
                                                                     resultSha256=calls.digest(result)), 2)
                            call.check_route()
                            call.future.set_result(result)
                            audit('call.result', **({'tool': call.file_task['tool']} if call.file_task else {}), **peer.binding, **call.ids)
                            return
                        break
                    except sqlite3.OperationalError as exc:
                        if not busy(exc):
                            raise
                        if not noted:
                            audit('receipt.busy', kind=kind, correlation=call.ids['messageId'], **peer.binding)
                            noted = True
                        await asyncio.sleep(.075)
                if call.future.done():
                    ended()
                    return
        except (DeviceError, Refusal, TimeoutError, OSError, sqlite3.Error, SafetyError, m16.ContextError) as exc:
            if not call.future.done():
                call.future.set_exception(exc)
            discarded(exc)

    async def receive(self, peer):
        bind = peer.binding
        while not peer.closed:
            async with asyncio.timeout(max(0, STALE - (time.monotonic() - peer.received_at))):
                message = await peer.ws.receive()
            if message["type"] == "websocket.disconnect":
                return "disconnect"
            frame = parse_frame(message.get("text"), peer.files)
            if any(frame.get(key) != value for key, value in bind.items()):
                raise SafetyError("Invalid device binding")
            peer.received_at = time.monotonic()
            # A cleanup receipt can only close a recorded fence for its
            # original channel. It grants no access, including after revocation.
            if peer.files and matches(frame, bind, "workspace_forgotten", {"messageId"}):
                mid = frame["messageId"]
                if not isinstance(mid, str):
                    raise SafetyError("Invalid cleanup receipt")
                if len(mid) != 32 or any(c not in '0123456789abcdef' for c in mid):
                    raise SafetyError('Invalid cleanup correlation')
                self.enqueue_notice(peer, 'workspace_forgotten', mid, None, None)
                continue
            if peer.closed or self.peers.get(bind['deviceId']) is not peer:
                return 'binding_expired'
            if peer.confirmations and matches(frame, bind, 'info_confirmation_reply',
                                              CORRELATION | {'confirmationId', 'outcome'}):
                peer.confirmations.deliver(frame)
                continue
            if peer.info_receipts and matches(frame, bind, 'receipt_reply', CORRELATION | {'queryId', 'receipt'}):
                ids = correlation(frame)
                if not isinstance(frame['queryId'], str):
                    raise SafetyError('Invalid receipt reply')
                pending = peer.queries.get(frame['queryId'])
                if pending and pending[0] == ids and not pending[1].done():
                    pending[1].set_result(frame['receipt'])
                continue
            if peer.processes and frame.get('type') == 'process_final':
                if not matches(frame,bind,'process_final',{'result','agentTime'}):
                    audit('receipt.unconfirmed', kind='process_final', reason='binding_or_shape', **bind)
                    continue
                result=frame['result']
                if (not process_protocol.valid_result('start_process',{},result) or
                        'session_id' not in result or result.get('process_state') in (None, 'running') or
                        result.keys()-(process_protocol.IDENTITY|process_protocol.STATUS|{'code'})):
                    audit('receipt.unconfirmed', kind='process_final', reason='invalid_terminal', **bind)
                    continue
                if not process_protocol.utc_stamp(frame['agentTime']):
                    audit('receipt.unconfirmed', kind='process_final', reason='invalid_time', **bind)
                    continue
                start=self.start_owners.for_call(peer,result['start_call_id'])
                if start is not None:
                    start.final(result,frame['agentTime'])
                else:
                    self.start_owners.late_final(peer, result, frame['agentTime'])
                continue
            if peer.processes and matches(frame,bind,'audit_degraded',{'writeErrors','dropped','lastErrno'}):
                if (all(type(frame[k]) is int and 0 <= frame[k] < 2**63 for k in ('writeErrors','dropped'))
                        and (frame['lastErrno'] is None or type(frame['lastErrno']) is int)):
                    audit('device.audit_degraded', **{k:frame[k] for k in ('writeErrors','dropped','lastErrno')}, **bind)
                continue
            fields = CORRELATION | {'workspaceId','workspaceRevision','rootIdentity'}
            process_notice = peer.process_root_notice and matches(frame,bind,'process_root_invalid',fields)
            if process_notice or (peer.searches and matches(frame,bind,'search_root_invalid',fields)):
                ids = correlation(frame)
                wid, gen = frame['workspaceId'], frame['workspaceRevision']
                if not identifier(wid) or type(gen) != int or gen < 1 or not valid_root_identity(frame['rootIdentity']):
                    raise SafetyError('Invalid worker root observation')
                if self.available(peer, bind['epoch']):
                    self.queue_negative(peer, ids, (wid, gen), worker=frame['rootIdentity'],
                                        tool='start_process' if process_notice else 'start_search')
                continue
            if peer.searches and matches(frame,bind,"search_finished",{"search_id"}):
                if not isinstance(frame["search_id"],str):
                    raise SafetyError("Invalid search notice")
                peer.active_searches.discard(frame["search_id"])
                continue
            if matches(frame, bind, "heartbeat"):
                self.queue_heartbeat(peer)
                continue
            if peer.processes and frame.get("type") in (
                    m9_protocol.ACK_TYPE, m9_protocol.RESULT_TYPE,
                    m9_protocol.SNAPSHOT_TYPE, m9_protocol.REVISION_RESULT_TYPE):
                if peer.controls is None:
                    audit("receipt.unconfirmed", kind=str(frame.get("type")),
                          reason="control_not_negotiated", **bind)
                    continue
                kind = frame.get("type")
                if kind == m9_protocol.ACK_TYPE:
                    if not m9_protocol.valid_ack(frame):
                        raise SafetyError("Invalid control ack")
                    applied = await asyncio.to_thread(m9.apply_ack, self.service, frame["controlId"], frame)
                    if not applied:
                        audit("control.receipt_dropped", controlId=frame["controlId"],
                              kind=kind, reason="binding", **bind)
                    continue
                if kind == m9_protocol.SNAPSHOT_TYPE:
                    if not m9_protocol.valid_snapshot(frame):
                        raise SafetyError("Invalid control snapshot")
                    if not await asyncio.to_thread(m9.snapshot_matches_control, self.service, frame):
                        audit("control.snapshot_dropped", controlId=frame["controlId"],
                              reason="binding", **bind)
                        continue
                    if peer.closed or self.peers.get(bind['deviceId']) is not peer:
                        return 'binding_expired'
                    control_id = frame["controlId"]
                    key = self.m9_snapshot_key(peer, frame)
                    if len(self.m9_snapshots) >= 32 and key not in self.m9_snapshots:
                        audit("control.snapshot_dropped", controlId=control_id,
                              reason="capacity", **bind)
                        continue
                    bundle = self.m9_snapshots.setdefault(key, {})
                    if not m9.fold_snapshot(bundle, frame):
                        audit("control.snapshot_dropped", controlId=control_id,
                              reason="inconsistent", **bind)
                        self.m9_snapshots.pop(key, None)
                    else:
                        audit("control.snapshot_buffered", **bind, controlId=control_id,
                              executionId=frame["executionId"], messageId=frame["messageId"],
                              revision=frame["revision"], stream=frame["stream"],
                              chunkIndex=frame["chunkIndex"], chunkCount=frame["chunkCount"])
                    continue
                if kind == m9_protocol.RESULT_TYPE:
                    if not m9_protocol.valid_result(frame):
                        raise SafetyError("Invalid control result")
                    snapshots = self.m9_snapshots.pop(self.m9_snapshot_key(peer, frame), None)
                    applied = await asyncio.to_thread(m9.apply_result, self.service,
                                                      frame["controlId"], frame, snapshots)
                    if not applied:
                        audit("control.receipt_dropped", controlId=frame["controlId"],
                              kind=kind, reason="binding_or_conflict", **bind)
                    continue
                if not m9_protocol.valid_revision_result(frame):
                    raise SafetyError("Invalid revision result")
                applied = await asyncio.to_thread(m9.apply_revision_result, self.service,
                                                  frame["controlId"], frame)
                if not applied:
                    audit("control.receipt_dropped", controlId=frame["controlId"],
                          kind=kind, reason="binding_or_stale", **bind)
                continue
            agent_time = frame.pop("agentTime", None) if peer.event_time else None
            if agent_time is not None and info_history.agent_utc(agent_time) is None:
                audit('receipt.unconfirmed', kind='reply', reason='invalid_time', **bind)
                continue
            ack = matches(frame, bind, "ack", CORRELATION)
            registration_reply = matches(frame, bind, "workspace_result", CORRELATION | {"confirmation"})
            file_reply = peer.files and matches(frame, bind, "file_result", CORRELATION | {"tool", "workspaceId", "workspaceRevision", "result"})
            if file_reply and isinstance(frame.get("tool"), str) and isinstance(frame.get("result"), dict):
                frame["result"] = redaction.redact_result(frame["tool"], frame["result"])
            if not ack and not file_reply and not registration_reply and not matches(frame, bind, "result", CORRELATION | {"info"}):
                raise SafetyError("Invalid device reply")
            ids = correlation(frame)
            call = peer.pending.get(ids["messageId"]) or peer.starts.get(ids["messageId"])
            if (call is None or call.entered) and self.available(peer, bind['epoch']):
                if file_reply and self.stdin_witnesses.accept(peer,ids,frame,agent_time):
                    continue  # never present a post-commit witness to a waiting client
                self.receive_observation(peer, ids, frame, ack, file_reply, registration_reply, agent_time)
            start=self.start_owners.lookup(peer,ids['messageId'])
            if start is not None and self.available(peer,bind['epoch']) and (ack or file_reply):
                kept=start.receipt(ids,ack,frame,agent_time)
                if kept is not None and call is not None and not call.future.done() and not self.disclosure_blocked(*call.intent.key):
                    # Only the live exchange may keep pages. submit reauthorizes
                    # before disclosure, and never merges a stale page with final.
                    call.start_page=kept,{k:v for k,v in frame['result'].items() if k in ('stdout','stderr')}
                continue
            if call is None or not call.entered or call.future.done():
                audit("call.discarded", **bind, **ids)
                continue
            if call.ids != ids:
                audit('call.discarded', reason='binding_mismatch', **bind, **ids)
                continue
            if peer.event_time and (agent_time is not None) != (call.registration is None):
                audit('call.discarded', reason='unexpected_timestamp', **bind, **ids)
                continue
            task=call.file_task
            if call.start_owner is not None:
                audit('receipt.unconfirmed',kind='start',reason='window_closed',**bind,**ids)
                continue  # expired receive window, never fall back to ordinary accounting
            if ack == call.ack or call.result_seen:
                audit('call.discarded', reason='duplicate_or_out_of_order', **bind, **ids)
                continue
            if ack:
                call.ack = True
                item = ('ack', None)
            elif registration_reply and call.registration and valid_confirmation(frame['confirmation'], call.registration, peer.files):
                item = ('registration', frame['confirmation'])
            elif (file_reply and task and all(frame[k] == task[k] for k in ('tool','workspaceId','workspaceRevision'))
                    and valid_result(task['tool'], task['arguments'], frame['result'])):
                item = ('file', frame['result'])
            elif not (registration_reply or file_reply or task or call.registration) and valid_info(frame['info']):
                item = ('info', frame['info'])
            else:
                audit('call.discarded', reason='invalid_correlated_reply', **bind, **ids)
                continue
            call.frames.put_nowait((*item, agent_time))
            if ack:
                call.accounting = asyncio.create_task(self.account_reply(peer, call))
            else:
                call.result_seen = True
        return "retired"

    async def handle(self, scope, receive, send):
        ws = WebSocket(scope, receive, send)
        rid = uuid.uuid4().hex
        try:
            self.service.boundary(ws)
            if not self.service.oauth or scope["raw_path"] != CHANNEL.encode() or scope["query_string"]:
                raise Refusal(404, "Unknown endpoint")
            binding = await delivery.owned_io(authorize_channel, self.service, ws.headers)
        except (Refusal, sqlite3.Error, SafetyError, OSError) as exc:
            code = exc.status if isinstance(exc, Refusal) else 503
            audit("channel.refused", requestId=rid, status=code)
            await ws.send_denial_response(JSONResponse({"error": "Device channel refused"}, code,
                                                       headers={"X-Request-Id": rid, "Cache-Control": "no-store"}))
            return
        device = binding["deviceId"]
        old = self.peers.get(device)
        peer = Peer(ws, binding, self)
        self.peers[device] = peer
        if old and old.binding['epoch'] >= binding['epoch']:
            self.peers[device] = old
            await ws.send_denial_response(JSONResponse({'error': 'Superseded channel'}, status_code=409))
            return
        self.admissions.changed(device)
        if old:
            old.retire("replaced")
        reason = "disconnect"
        try:
            await ws.accept()
            if old:
                await old.close()
            options = {"eventTime": True} if peer.event_time else {}
            if peer.info_receipts:
                options["infoReceipts"] = True
            if peer.confirmations:
                options["infoConfirmations"] = True
            if peer.execution_lease:
                options["executionLease"] = execution_lease.VERSION
            if peer.files:
                options["fileTools"] = 2
            if peer.processes:
                options["processTools"] = 1
                if peer.process_root_notice:
                    options['processRootNotice'] = True
                if peer.final_ack:
                    options["processFinalAck"] = True
            if peer.searches:
                options["searchTools"] = 2
            if peer.controls is not None:
                options["controls"] = True
            if peer.drain_capable:
                def issue():
                    with self.service.session(write=True) as (db, _):
                        return drains.issue(db, binding)
                deadline = asyncio.get_running_loop().time() + 5
                while True:
                    try:
                        options['drainTicket'] = await delivery.owned_io(issue)
                        break
                    except sqlite3.OperationalError as exc:
                        if not busy(exc) or asyncio.get_running_loop().time() >= deadline:
                            raise
                        await asyncio.sleep(0.05)
            await asyncio.wait_for(peer.send("connected", instanceId=self.service.instance, **options), 2)
            audit("device.connected", requestId=rid, confirmsWorkspaces=peer.confirms_workspaces,
                  agentEventTime=peer.event_time, executionLease=int(peer.execution_lease), **binding)
            reason = await self.receive(peer)
        except TimeoutError:
            reason = "timeout"
        except (WebSocketDisconnect, WebSocketDisconnected, OSError, DeviceError):
            reason = "disconnect"
        except sqlite3.Error as exc:
            reason = "storage_busy" if busy(exc) else "invalid_frame_or_state"
        except (Refusal, SafetyError):
            reason = "invalid_frame_or_state"
        finally:
            if self.peers.get(device) is peer:
                del self.peers[device]
            peer.retire(reason)
            try:
                with self.service.session(write=True) as (db, _):
                    leases.retire(db, reason, device, binding["epoch"])
                    m16.quarantine_device_leases(db, device, binding["epoch"], reason)
            except (sqlite3.Error, OSError, SafetyError):
                audit("device.cleanup_unconfirmed", **binding)
            audit("device.disconnected", reason=reason, **binding)
            await peer.close()
