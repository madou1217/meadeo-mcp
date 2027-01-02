"""Subject-scoped MCP execution log API: each member reads only their own calls."""
from __future__ import annotations

import anyio
import datetime
import json
import re

from starlette.responses import JSONResponse

from . import calls, telemetry
from .oauth import Refusal
from ..oauth import CALL_SCOPE

SAFE_EVENT_KEYS = ('requestId', 'error', 'resultSha256', 'epoch', 'messageId', 'operation',
                   'beforeBytes', 'afterBytes', 'matchCount', 'outcome', 'code', 'process_state',
                   'exit_code', 'session_id')

EVENTS_QUERY = ('SELECT e.seq,e.revision,e.type,e.server_time,x.detail FROM events e '
                'LEFT JOIN call_event_details x USING(call_id,seq) '
                'WHERE e.call_id=? ORDER BY e.seq LIMIT 100')


def _arguments(db, cid, tool):
    try:
        row = db.execute('SELECT arguments FROM call_arguments WHERE call_id=?', (cid,)).fetchone()
    except Exception:
        return ''
    if not row:
        return ''
    try:
        parsed = json.loads(row[0])
    except (TypeError, ValueError):
        return ''
    return telemetry.preview_arguments(tool, parsed, limit=1200)


def _timing(db, cid):
    row = db.execute('SELECT min(server_time) AS first,max(server_time) AS last FROM events WHERE call_id=?',
                     (cid,)).fetchone()
    if not row or row['first'] is None:
        return None, None, None
    first, last = row['first'], row['last']

    def stamp(value):
        try:
            return datetime.datetime.fromisoformat(value).timestamp()
        except (TypeError, ValueError):
            return None

    t0, t1 = stamp(first), stamp(last)
    duration = round((t1 - t0) * 1000.0, 2) if t0 is not None and t1 is not None else None
    return first, last, duration


def _events(db, cid):
    rows = db.execute(EVENTS_QUERY, (cid,)).fetchall()
    out = []
    for r in rows:
        try:
            raw = json.loads(r['detail']) if r['detail'] else {}
        except (TypeError, ValueError):
            raw = {}
        detail = {k: raw[k] for k in SAFE_EVENT_KEYS if k in raw} if isinstance(raw, dict) else {}
        out.append({'seq': r['seq'], 'revision': r['revision'], 'type': r['type'],
                    'state': r['type'], 'serverTime': r['server_time'], 'detail': detail})
    return out


async def handle(service, request, headers):
    if service.oauth is None:
        raise Refusal(403, 'oauth_required')
    actor = await anyio.to_thread.run_sync(
        lambda: service.oauth.check(request.headers, required=CALL_SCOPE))
    request.scope['meadeo.principal'] = actor
    path = request.url.path
    match = re.fullmatch(r'/api/v1/me/calls/([0-9a-f]{32})', path)

    def project():
        with service.session() as (db, _):
            if match:
                cid = match.group(1)
                item = dict(calls.read(db, service, actor, cid, admin=False, context=None))
                item['argumentsPreview'] = _arguments(db, cid, item.get('tool'))
                item['createdAt'], item['updatedAt'], item['durationMs'] = _timing(db, cid)
                item['events'] = _events(db, cid)
                return {'call': item}
            raw_limit = request.query_params.get('limit', '50')
            if not raw_limit.isdigit() or not 1 <= int(raw_limit) <= 100:
                raise Refusal(400, 'invalid_limit')
            after = request.query_params.get('after', '')
            if after and not re.fullmatch(r'[0-9a-f]{32}', after):
                raise Refusal(400, 'invalid_cursor')
            page = calls.read(db, service, actor, cid=None, admin=False, after=after,
                              limit=int(raw_limit), context=None)
            enriched = []
            for item in page.get('calls', []):
                row = dict(item)
                cid = row.get('call_id')
                row['argumentsPreview'] = _arguments(db, cid, row.get('tool'))
                row['createdAt'], row['updatedAt'], row['durationMs'] = _timing(db, cid)
                enriched.append(row)
            return {'calls': enriched, 'nextCursor': page.get('nextCursor'),
                    'hasMore': bool(page.get('hasMore'))}

    data = await anyio.to_thread.run_sync(project)
    return JSONResponse(data, headers=headers)
