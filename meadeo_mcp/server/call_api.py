"""Management-audience reads and bounded live subscriptions for one durable call."""
import asyncio
import json
import re
import sqlite3
import time

from uvicorn.protocols.http.h11_impl import RequestResponseCycle
from starlette.responses import JSONResponse, StreamingResponse

from ..security import SafetyError
from ..oauth import ADMIN_SCOPE, CALL_SCOPE
from ..agent_protocol import identifier
from . import calls, m16, m9, workspaces
from .oauth import Refusal
from .resources import DeviceError


PATH = re.compile(rb"/api/v1/calls(?:/([a-f0-9]{32})(/events)?)?")
CONTROL_PATH = re.compile(rb"/api/v1/calls/([a-f0-9]{32})/(pause|cancel|resume|correct)")
MAX_CURSOR = 2**63 - 1


def number(value, low, high):
    if not re.fullmatch(r"0|[1-9][0-9]{0,18}", value) or not low <= int(value) <= high:
        raise Refusal(400, "invalid_call_page")
    return int(value)


def frame(kind, data, seq=None):
    prefix = "" if seq is None else f"id: {seq}\n"
    return prefix + f"event: {kind}\ndata: " + json.dumps(data, separators=(",", ":")) + "\n\n"


def _bounded_int(value, name):
    if type(value) is not int or not 1 <= value <= 2**31 - 1:
        raise Refusal(400, "invalid_" + name, code="invalid_" + name)
    return value


async def _control(service, request, headers, match):
    """Admit one M9 control against a verified host conversation and target."""
    from .httpd import raw_management_body

    cid, action = match[1].decode(), match[2].decode()
    raw, body = await raw_management_body(request, limit=16384)
    if action == "correct":
        if set(body) != {"expectedRevision", "request"}:
            raise Refusal(400, "invalid_correction_request", code="invalid_correction_request")
        expected = _bounded_int(body["expectedRevision"], "expected_revision")
    else:
        if set(body) != {"expectedRevision"}:
            raise Refusal(400, "invalid_control_request", code="invalid_control_request")
        expected = _bounded_int(body["expectedRevision"], "expected_revision")

    def authenticate():
        return service.oauth.check(request.headers, admin=True, required=CALL_SCOPE)

    actor = await asyncio.to_thread(authenticate)
    route = request.url.path

    def verify():
        with service.session(write=True) as (db, _):
            return m16.verify_context(db, request.headers, "POST", route, raw)

    try:
        ctx = await asyncio.to_thread(verify)
    except m16.ContextError as exc:
        raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None

    def preflight():
        with service.session() as (db, _):
            return m9.preflight_control_binding(db, ctx, cid)

    try:
        pre = await asyncio.to_thread(preflight)
    except Refusal:
        raise

    grant_verdict = True
    if service.oauth is not None:
        grant_verdict = await asyncio.to_thread(m9.grant_verdict, service, pre["grant_id"])
        if grant_verdict is None:
            raise Refusal(503, "Authorization unavailable", code="authorization_unavailable")
        if grant_verdict is not True:
            raise Refusal(403, "Authorization revoked", code="authorization_revoked")

    def operate():
        with service.session(write=True) as (db, _):
            try:
                target = dict(m16.context_target(db, ctx, None))
            except m16.ContextError as exc:
                raise Refusal(404, "call_not_found", code="call_not_found", details={}) from None
            key = ctx["idempotency_key"] or None
            if action == "correct":
                return m9.correct_call(db, service, actor, ctx, target, cid, expected, key, body["request"],
                                       grant_verdict=grant_verdict)
            return m9.request_control(db, actor, ctx, target, cid, action, expected, key, {},
                                      service=service, grant_verdict=grant_verdict)

    try:
        result = await asyncio.to_thread(operate)
    except Refusal:
        raise
    except m16.ContextError as exc:
        raise Refusal(exc.status, exc.code, code=exc.code, details=exc.details) from None
    if "refusal" in result:
        status, code, details = result["refusal"]
        raise Refusal(status, code, code=code, details=details)
    if result["view"].get("state") != "confirmed" and not result.get("replayed"):
        status = 202
    elif result.get("scheduled"):
        status = 202
    else:
        status = 200
    data = {"control": result["view"]}
    if result.get("replayed"):
        data["replayed"] = True
    if result.get("scheduled"):
        data["scheduled"] = True
    return JSONResponse(data, status_code=status, headers=headers)


async def handle(service, request, headers, send=None):
    reconcile = re.fullmatch(rb"/api/v1/calls/([a-f0-9]{32})/reconcile", request.scope["raw_path"])
    if reconcile and service.oauth and request.method == "POST" and not request.scope["query_string"]:
        from .httpd import management_body
        from .oauth import RequestGrant
        if await management_body(request) != {}:
            raise Refusal(400, "invalid_reconcile")
        actor = await asyncio.to_thread(service.check_admin, request.headers)
        grant = RequestGrant(actor, service.oauth, request.headers, admin=True)
        try:
            data = await service.channels.reconcile(grant, reconcile[1].decode())
        except DeviceError:
            raise Refusal(403, "reconcile_forbidden") from None
        return JSONResponse(data, headers=headers)
    control = CONTROL_PATH.fullmatch(request.scope["raw_path"])
    if control and service.oauth and request.method == "POST" and not request.scope["query_string"]:
        return await _control(service, request, headers, control)
    match = PATH.fullmatch(request.scope["raw_path"])
    if not service.oauth or not match or request.method != "GET":
        raise Refusal(404, "Unknown endpoint")
    cid = match[1].decode() if match[1] else None
    product_events = bool(match[2])
    params = request.query_params
    original = await asyncio.to_thread(service.oauth.check, request.headers, admin=True, required=(CALL_SCOPE,ADMIN_SCOPE))
    request.scope['meadeo.principal'] = original
    privileged = ADMIN_SCOPE in original.scopes
    read_context = None
    if not privileged:
        def verify_read():
            with service.session(write=True) as (db,_):
                ctx=m16.verify_context(db,request.headers,'GET',request.url.path,b'')
                target=m16.context_target(db,ctx,original)
                return ctx,target
        try:read_context=await asyncio.to_thread(verify_read)
        except m16.ContextError as exc:raise Refusal(403,'conversation_context_required') from None
    else:
        def log_access():
            from .observability import access
            with service.session(write=True) as (db,_):access(db,original,'audit.calls','allowed',request_id=request.scope.get('meadeo.request_id'))
        await asyncio.to_thread(log_access)
    if cid is None and not product_events and 'includeQueue' in params:
        if (set(params)-{'includeQueue','workspace','after','limit'}
                or len(params.multi_items()) != len(params)
                or params.get('includeQueue') not in ('0','1')):
            raise Refusal(400,'invalid_call_page')
        workspace=params.get('workspace')
        limit=number(params.get('limit','100'),1,100)
        after=params.get('after','')
        if 'after' in params and not re.fullmatch('[a-f0-9]{32}',after):
            raise Refusal(400,'invalid_call_page')
        def scoped_list():
            with service.session() as (db,_):
                page=calls.read(db,service,original,admin=privileged,context=read_context,
                                after=after,limit=limit,management=True,workspace=workspace)
                visible=page['calls']
                ids=[r['call_id'] for r in visible]
                queued=[dict(r) for cid in ids for r in db.execute("SELECT call_id AS callId,state,blocked_on AS blockedOn FROM call_queue WHERE call_id=? AND state='queued'",(cid,))] if params.get('includeQueue')=='1' else []
                return {**page,'calls':visible,'queued':queued,'counts':{'scope':{'visiblePage':len(visible)}},'countScope':'authorized_page','limits':m16.LIMITS}
        return JSONResponse(await asyncio.to_thread(scoped_list),headers=headers)
    allowed = {"after", "limit"} if product_events or cid is None else set()
    if set(params) - allowed or len(params.multi_items()) != len(params):
        raise Refusal(400, "invalid_call_page")
    limit = number(params.get("limit", "100"), 1, 100)
    after = params.get("after", "0" if product_events else "")
    if product_events:
        after = number(after, 0, MAX_CURSOR)
    elif "after" in params and not re.fullmatch("[a-f0-9]{32}", after):
        raise Refusal(400, "invalid_call_page")

    def authenticate():
        return service.oauth.check(request.headers, admin=True, required=(CALL_SCOPE,ADMIN_SCOPE))

    def project(actor, cursor, size, *, blocked, depend):
        with service.session() as (db, _):
            if product_events:
                return calls.event_page(db, service, actor, cid, cursor, size, blocked=blocked, depend=depend,context=read_context,admin=privileged)
            return calls.read(db, service, actor, cid, admin=privileged, after=cursor, limit=size, blocked=blocked, depend=depend,context=read_context,management=True)

    streaming = product_events and request.headers.get('accept', '').strip().lower() == 'text/event-stream'
    if not streaming:
        return JSONResponse(await service.channels.project(original, project, after, limit, authenticate=authenticate), headers=headers)

    # Production is pinned to uvicorn h11. Its send does not suspend between
    # observing an unpaused writer and writing the body bytes. Fail closed on
    # another transport: generic ASGI does not expose this readiness guarantee.
    cycle = getattr(send, '__self__', None)
    if type(cycle) is not RequestResponseCycle or getattr(send, '__func__', None) is not RequestResponseCycle.send:
        raise Refusal(503, 'stream_transport_unavailable')
    await service.channels.project(original, project, after, 1, authenticate=authenticate)  # status for handshake; never send this projection

    async def subscribe():
        cursor, remaining = after, limit
        deadline = time.monotonic() + 15
        try:
            while not cycle.disconnected:
                if cycle.flow.write_paused:
                    async with asyncio.timeout(max(0, deadline - time.monotonic())):
                        await cycle.flow.drain()
                actor = await asyncio.to_thread(authenticate)
                if actor != original:
                    raise Refusal(403, 'authorization_changed')
                if cycle.disconnected:
                    return
                if cycle.flow.write_paused:
                    continue
                # No await from validated projection handoff through yielding
                # to StreamingResponse's immediate h11 send on this same loop.
                batch = await service.channels.project(actor, project, cursor, 1, authenticate=authenticate)
                if cycle.disconnected or cycle.flow.write_paused:
                    continue
                actor.require_live()
                if not remaining or time.monotonic() >= deadline:
                    more = bool(batch['events']) or batch['hasMore']
                    yield frame('page', {'nextAfter': cursor, 'hasMore': more, 'truncated': more,
                                         'reason': 'limit' if not remaining else 'deadline'})
                    return
                if batch['events']:
                    event, = batch['events']
                    yield frame('call', event, event['seq'])
                    cursor = event['seq']
                    remaining -= 1
                else:
                    yield ': observing\n\n'
                    await asyncio.sleep(min(.5, max(0, deadline - time.monotonic())))
        except (Refusal, TimeoutError, SafetyError, OSError, sqlite3.Error) as exc:
            if not cycle.disconnected and not cycle.flow.write_paused:
                yield frame('end', {'reason': ('authorization_changed' if isinstance(exc, Refusal) and exc.status in (401,403)
                                               else 'subscription_unavailable'),
                                    'status': exc.status if isinstance(exc, Refusal) else 503,
                                    'nextAfter': cursor})
        finally:
            if cycle.flow.write_paused and not cycle.disconnected:
                # Do not leave a blocked final ASGI body holding a subscription.
                cycle.transport.close()

    return StreamingResponse(subscribe(), media_type='text/event-stream', headers=headers)
