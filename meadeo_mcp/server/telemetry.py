"""Bounded per-account traffic accounting and tool execution audit projection.

Stored in a separate telemetry.sqlite3 inside the private server home so the
authoritative execution database schema is untouched. Writes are asynchronous
and best-effort; telemetry failure never blocks or fails a request.
"""
from __future__ import annotations

import datetime
import json
import os
import queue
import sqlite3
import stat
import threading
import time

TELEMETRY_DB = 'telemetry.sqlite3'
MAX_REQUEST_ROWS = 20000
RETENTION_SECONDS = 30 * 86400
SENSITIVE_CONTENT_KEYS = ('content', 'new_string', 'old_string', 'input')

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at REAL NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        issuer TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL,
        method TEXT NOT NULL,
        action TEXT NOT NULL,
        tool TEXT NOT NULL DEFAULT '',
        status INTEGER NOT NULL DEFAULT 0,
        ok INTEGER NOT NULL DEFAULT 1,
        error_code TEXT NOT NULL DEFAULT '',
        duration_ms REAL NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        request_id TEXT NOT NULL DEFAULT '',
        call_id TEXT NOT NULL DEFAULT '',
        args_preview TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS requests_subject_at ON requests(subject, at)",
    "CREATE INDEX IF NOT EXISTS requests_tool_at ON requests(tool, at)",
    """CREATE TABLE IF NOT EXISTS daily_usage (
        day TEXT NOT NULL,
        subject TEXT NOT NULL,
        issuer TEXT NOT NULL DEFAULT '',
        requests INTEGER NOT NULL DEFAULT 0,
        mcp_requests INTEGER NOT NULL DEFAULT 0,
        tool_calls INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        first_at REAL NOT NULL,
        last_at REAL NOT NULL,
        PRIMARY KEY(day, subject)
    )""",
    """CREATE TABLE IF NOT EXISTS accounts (
        subject TEXT PRIMARY KEY,
        issuer TEXT NOT NULL DEFAULT '',
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        requests INTEGER NOT NULL DEFAULT 0,
        tool_calls INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0
    )""",
)


def utc_day(at):
    return datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime('%Y-%m-%d')


def preview_arguments(tool, args, limit=600):
    """Redacted, bounded argument preview suitable for audit logs."""
    from .. import redaction
    if not isinstance(args, dict):
        return ''
    safe = {}
    for key, value in list(args.items())[:16]:
        if not isinstance(key, str):
            continue
        if key in SENSITIVE_CONTENT_KEYS and isinstance(value, str):
            safe[key] = '<' + str(len(value)) + ' chars>'
        elif isinstance(value, str):
            safe[key] = value[:120]
        elif isinstance(value, (int, float, bool)) or value is None:
            safe[key] = value
        elif isinstance(value, list):
            if len(value) > 8 or any(not isinstance(x, (str, int, float, bool, type(None))) for x in value):
                safe[key] = '<' + str(len(value)) + ' items>'
            else:
                safe[key] = [x[:40] if isinstance(x, str) else x for x in value]
        elif isinstance(value, dict):
            safe[key] = '<object ' + str(len(value)) + ' keys>'
        else:
            safe[key] = str(value)[:60]
    try:
        text = json.dumps(safe, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        text = '{}'
    try:
        text = redaction.redact_text(text)
    except Exception:
        pass
    return text[:limit]


class Telemetry:
    """Async batched telemetry writer with bounded read projections."""

    def __init__(self, service):
        self.service = service
        self.path = service.home.path / TELEMETRY_DB
        self._queue = queue.Queue(maxsize=4096)
        self._closed = False
        self._dropped = 0
        self._worker = None
        try:
            self._init_db()
            self._worker = threading.Thread(target=self._run, name='server-telemetry', daemon=True)
            self._worker.start()
        except Exception:
            self._worker = None

    def _init_db(self):
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(TELEMETRY_DB, flags, 0o600, dir_fd=self.service.home.fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError('unsafe telemetry database')
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        finally:
            os.close(fd)
        db = self._connect()
        try:
            for ddl in SCHEMA:
                db.execute(ddl)
            self._prune(db, time.time())
        finally:
            db.close()

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=2.0,
                             isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA busy_timeout=2000')
        return db

    def record(self, entry):
        if self._worker is None or self._closed:
            return
        try:
            self._queue.put_nowait(entry)
        except queue.Full:
            self._dropped += 1

    def close(self):
        self._closed = True
        worker = self._worker
        if worker is not None:
            worker.join(timeout=2.0)

    def _run(self):
        last_prune = time.time()
        while True:
            try:
                first = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._closed:
                    return
                continue
            batch = [first]
            while len(batch) < 200:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                now = time.time()
                self._flush(batch, prune=(now - last_prune) > 60)
                last_prune = now
            except Exception:
                pass
            if self._closed and self._queue.empty():
                return

    def _flush(self, batch, prune=False):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            for e in batch:
                at = float(e.get('at') or time.time())
                subject = str(e.get('subject') or '')[:128]
                issuer = str(e.get('issuer') or '')[:512]
                ok = 1 if e.get('ok', True) else 0
                tool = str(e.get('tool') or '')[:128]
                db.execute(
                    'INSERT INTO requests(at,subject,issuer,kind,method,action,tool,status,ok,error_code,'
                    'duration_ms,bytes_in,bytes_out,request_id,call_id,args_preview) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (at, subject, issuer, str(e.get('kind') or 'api'), str(e.get('method') or '')[:16],
                     str(e.get('action') or '')[:256], tool, int(e.get('status') or 0), ok,
                     str(e.get('error_code') or '')[:128], float(e.get('duration_ms') or 0.0),
                     int(e.get('bytes_in') or 0), int(e.get('bytes_out') or 0),
                     str(e.get('request_id') or '')[:64], str(e.get('call_id') or '')[:64],
                     str(e.get('args_preview') or '')[:640]))
                if subject:
                    day = utc_day(at)
                    mcp = 1 if e.get('kind') == 'mcp' else 0
                    tool_call = 1 if tool else 0
                    errors = 0 if ok else 1
                    db.execute(
                        'INSERT INTO daily_usage(day,subject,issuer,requests,mcp_requests,tool_calls,errors,'
                        'bytes_in,bytes_out,first_at,last_at) VALUES(?,?,?,1,?,?,?,?,?,?,?) '
                        'ON CONFLICT(day,subject) DO UPDATE SET '
                        'requests=requests+1, mcp_requests=mcp_requests+excluded.mcp_requests, '
                        'tool_calls=tool_calls+excluded.tool_calls, errors=errors+excluded.errors, '
                        'bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out, '
                        'last_at=max(last_at, excluded.last_at)',
                        (day, subject, issuer, mcp, tool_call, errors,
                         int(e.get('bytes_in') or 0), int(e.get('bytes_out') or 0), at, at))
                    db.execute(
                        'INSERT INTO accounts(subject,issuer,first_seen,last_seen,requests,tool_calls,errors,'
                        'bytes_in,bytes_out) VALUES(?,?,?,?,1,?,?,?,?) '
                        'ON CONFLICT(subject) DO UPDATE SET issuer=excluded.issuer, '
                        'last_seen=max(last_seen, excluded.last_seen), requests=requests+1, '
                        'tool_calls=tool_calls+excluded.tool_calls, errors=errors+excluded.errors, '
                        'bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out',
                        (subject, issuer, at, at, tool_call, errors,
                         int(e.get('bytes_in') or 0), int(e.get('bytes_out') or 0)))
            db.execute('COMMIT')
            if prune:
                self._prune(db, time.time())
        except Exception:
            try:
                db.execute('ROLLBACK')
            except Exception:
                pass
            raise
        finally:
            db.close()

    def _prune(self, db, now):
        cutoff = now - RETENTION_SECONDS
        db.execute('DELETE FROM requests WHERE at < ?', (cutoff,))
        db.execute("DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY id DESC LIMIT -1 OFFSET ?)",
                   (MAX_REQUEST_ROWS,))
        day = utc_day(cutoff)
        db.execute('DELETE FROM daily_usage WHERE day < ?', (day,))

    def accounts(self, limit=500):
        out = []
        try:
            db = self._connect()
            try:
                rows = db.execute('SELECT subject,issuer,first_seen,last_seen,requests,tool_calls,errors,bytes_in,bytes_out '
                                  'FROM accounts ORDER BY last_seen DESC LIMIT ?', (limit,)).fetchall()
                for r in rows:
                    out.append({'subject': r['subject'], 'issuer': r['issuer'],
                                'firstSeen': r['first_seen'], 'lastSeen': r['last_seen'],
                                'requests': r['requests'], 'toolCalls': r['tool_calls'], 'errors': r['errors'],
                                'bytesIn': r['bytes_in'], 'bytesOut': r['bytes_out']})
            finally:
                db.close()
        except sqlite3.Error:
            pass
        return {'schemaVersion': 1, 'observedAt': time.time(), 'accounts': out}

    def traffic(self, days=14):
        days = max(1, min(90, int(days)))
        now = time.time()
        since_day = utc_day(now - (days - 1) * 86400)
        out = {'schemaVersion': 1, 'observedAt': now, 'days': days,
               'from': since_day, 'to': utc_day(now),
               'totals': {'requests': 0, 'mcpRequests': 0, 'toolCalls': 0, 'errors': 0, 'bytesIn': 0, 'bytesOut': 0},
               'daily': [], 'accounts': []}
        try:
            db = self._connect()
            try:
                rows = db.execute(
                    'SELECT day, sum(requests) AS requests, sum(mcp_requests) AS mcp_requests, '
                    'sum(tool_calls) AS tool_calls, sum(errors) AS errors, sum(bytes_in) AS bytes_in, '
                    'sum(bytes_out) AS bytes_out FROM daily_usage WHERE day >= ? GROUP BY day ORDER BY day',
                    (since_day,)).fetchall()
                for r in rows:
                    item = {'day': r['day'], 'requests': r['requests'], 'mcpRequests': r['mcp_requests'],
                            'toolCalls': r['tool_calls'], 'errors': r['errors'],
                            'bytesIn': r['bytes_in'], 'bytesOut': r['bytes_out']}
                    out['daily'].append(item)
                    for key in ('requests', 'mcpRequests', 'toolCalls', 'errors', 'bytesIn', 'bytesOut'):
                        out['totals'][key] += item[key]
                rows = db.execute(
                    'SELECT subject, issuer, sum(requests) AS requests, sum(mcp_requests) AS mcp_requests, '
                    'sum(tool_calls) AS tool_calls, sum(errors) AS errors, sum(bytes_in) AS bytes_in, '
                    'sum(bytes_out) AS bytes_out FROM daily_usage WHERE day >= ? GROUP BY subject '
                    'ORDER BY bytes_out DESC, requests DESC LIMIT 200', (since_day,)).fetchall()
                for r in rows:
                    out['accounts'].append({'subject': r['subject'], 'issuer': r['issuer'],
                                            'requests': r['requests'], 'mcpRequests': r['mcp_requests'],
                                            'toolCalls': r['tool_calls'], 'errors': r['errors'],
                                            'bytesIn': r['bytes_in'], 'bytesOut': r['bytes_out']})
            finally:
                db.close()
        except sqlite3.Error:
            pass
        return out

    def logs(self, limit=100, subject=None, tool=None, before=None):
        limit = max(1, min(500, int(limit)))
        rows = []
        clause = []
        params = []
        if subject:
            clause.append('subject=?')
            params.append(subject)
        if tool:
            clause.append('tool=?')
            params.append(tool)
        if before is not None:
            clause.append('id < ?')
            params.append(int(before))
        where = (' WHERE ' + ' AND '.join(clause)) if clause else ''
        has_more = False
        try:
            db = self._connect()
            try:
                fetched = db.execute(
                    'SELECT id,at,subject,issuer,kind,method,action,tool,status,ok,error_code,duration_ms,'
                    'bytes_in,bytes_out,request_id,call_id,args_preview FROM requests' + where +
                    ' ORDER BY id DESC LIMIT ?', (*params, limit + 1)).fetchall()
            finally:
                db.close()
            has_more = len(fetched) > limit
            for r in fetched[:limit]:
                rows.append({'id': r['id'], 'at': r['at'], 'subject': r['subject'], 'issuer': r['issuer'],
                             'kind': r['kind'], 'method': r['method'], 'action': r['action'], 'tool': r['tool'],
                             'status': r['status'], 'ok': bool(r['ok']), 'errorCode': r['error_code'],
                             'durationMs': r['duration_ms'], 'bytesIn': r['bytes_in'], 'bytesOut': r['bytes_out'],
                             'requestId': r['request_id'], 'callId': r['call_id'], 'argsPreview': r['args_preview']})
        except sqlite3.Error:
            pass
        return {'schemaVersion': 1, 'observedAt': time.time(), 'logs': rows,
                'hasMore': has_more, 'nextBefore': rows[-1]['id'] if has_more and rows else None}


class TelemetryMiddleware:
    """ASGI wrapper measuring request/response bytes, status and duration."""

    def __init__(self, app, service):
        self.app = app
        self.service = service

    def __getattr__(self, name):
        return getattr(self.app, name)

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http':
            return await self.app(scope, receive, send)
        started = time.monotonic()
        counters = {'bytes_in': 0, 'bytes_out': 0, 'status': 0}

        async def counting_receive():
            message = await receive()
            if message.get('type') == 'http.request':
                counters['bytes_in'] += len(message.get('body', b''))
            return message

        async def counting_send(message):
            if message.get('type') == 'http.response.start':
                counters['status'] = int(message.get('status') or 0)
            elif message.get('type') == 'http.response.body':
                counters['bytes_out'] += len(message.get('body', b''))
            await send(message)

        try:
            return await self.app(scope, counting_receive, counting_send)
        finally:
            self._record(scope, counters, time.monotonic() - started)

    def _record(self, scope, counters, elapsed):
        telemetry = getattr(self.service, 'telemetry', None)
        if telemetry is None:
            return
        path = scope.get('path') or ''
        if path in ('/healthz', '/readyz'):
            return
        meta = scope.get('meadeo.telemetry') or {}
        principal = scope.get('meadeo.principal')
        subject = str(getattr(principal, 'subject', '') or '')
        issuer = str(getattr(principal, 'issuer', '') or '')
        status = counters['status']
        is_mcp = path == '/mcp' or path.startswith('/mcp/')
        mcp_method = str(meta.get('mcp_method') or '')
        tool = str(meta.get('tool') or '')
        error_code = str(meta.get('error_code') or '')
        ok = bool(meta.get('ok', True)) and status < 400 and not error_code
        if not ok and not error_code:
            error_code = 'http_' + str(status)
        kind = 'mcp' if is_mcp else ('admin' if path.startswith('/api/v1/admin/') else 'api')
        action = (mcp_method or (scope.get('method') or 'GET').lower()) if is_mcp else path
        telemetry.record({
            'at': time.time(), 'subject': subject, 'issuer': issuer, 'kind': kind,
            'method': ('MCP' if is_mcp else (scope.get('method') or 'GET')),
            'action': action, 'tool': tool, 'status': status, 'ok': ok, 'error_code': error_code,
            'duration_ms': round(elapsed * 1000.0, 2), 'bytes_in': counters['bytes_in'],
            'bytes_out': counters['bytes_out'], 'request_id': str(scope.get('meadeo.request_id') or ''),
            'call_id': str(meta.get('call_id') or ''), 'args_preview': str(meta.get('args_preview') or ''),
        })


async def handle_admin(service, request):
    import anyio
    from .oauth import Refusal
    actor = await anyio.to_thread.run_sync(service.check_admin, request.headers)
    request.scope['meadeo.principal'] = actor
    telemetry = getattr(service, 'telemetry', None)
    if telemetry is None:
        raise Refusal(503, 'telemetry_unavailable')
    path = request.url.path

    def read():
        if path == '/api/v1/admin/accounts':
            return telemetry.accounts()
        if path == '/api/v1/admin/traffic':
            raw = request.query_params.get('days', '14')
            if not raw.isdigit() or not 1 <= int(raw) <= 90:
                raise Refusal(400, 'invalid_days')
            return telemetry.traffic(int(raw))
        if path == '/api/v1/admin/logs':
            raw = request.query_params.get('limit', '100')
            if not raw.isdigit() or not 1 <= int(raw) <= 500:
                raise Refusal(400, 'invalid_limit')
            before = request.query_params.get('before')
            if before is not None and (not before.isdigit() or int(before) <= 0):
                raise Refusal(400, 'invalid_cursor')
            subject = request.query_params.get('subject') or None
            tool = request.query_params.get('tool') or None
            if subject is not None and len(subject) > 128:
                raise Refusal(400, 'invalid_subject')
            if tool is not None and len(tool) > 128:
                raise Refusal(400, 'invalid_tool')
            return telemetry.logs(int(raw), subject=subject, tool=tool,
                                  before=int(before) if before is not None else None)
        raise Refusal(404, 'Unknown endpoint')
    return await anyio.to_thread.run_sync(read)
