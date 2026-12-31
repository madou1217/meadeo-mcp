"""Stateless MCP for the two public files on a paired Meadeo release device."""
from collections import deque
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import stat
import sys
import time
from types import SimpleNamespace
import uuid

import anyio
from mcp import types
from mcp.server.transport_security import RequestBodyLimitMiddleware
from mcp.shared.exceptions import MCPError
from mcp.types.version import HANDSHAKE_PROTOCOL_VERSIONS, LATEST_MODERN_VERSION
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import Response
import uvicorn

from meadeo_mcp.server.protocol import ModernEndpoint

sys.path.insert(0, str(Path(__file__).resolve().parent))
from access import Access, AS, META, SCOPE
from release import FILES, Release, require


def tool(name, description, properties=None):
    props = properties or {}
    schemes = [{'type': 'oauth2', 'scopes': [SCOPE]}] if name == 'verify_release' else [{'type': 'noauth'}]
    return types.Tool(name=name, description=description, input_schema={
        'type': 'object', 'properties': props, 'required': list(props), 'additionalProperties': False},
        annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False,
                                          idempotent_hint=True, open_world_hint=False),
        meta={'securitySchemes': schemes})


def result(data, error=False, meta=None):
    return types.CallToolResult(is_error=error, structured_content=data, meta=meta,
        content=[types.TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])


class Link(ModernEndpoint):
    def __init__(self, root):
        cfg = json.loads((root/'conf/link.json').read_bytes())
        host = cfg['host']
        require(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', host))
        self.origin = 'https://' + host
        self.release = Release(cfg, root/'roles/client')
        self.access = Access(self.origin, json.loads((root/'conf/chatgpt.json').read_bytes()), root/'run/grants.db')
        self.entry = hashlib.sha256(b'\0'.join(Path(__file__).with_name(f).read_bytes()
            for f in ('endpoint.py', 'access.py', 'release.py'))).hexdigest()
        super().__init__(SimpleNamespace(authority=host, settings=SimpleNamespace(issuer=None, origin=self.origin),
                                        version=self.release.build, started_at=time.time()))
        inventory = [tool('server_info', 'Read the Meadeo MCP Link software identity and public access limits.'),
            tool('list_directory', 'List the paired Mac public release directory only, not personal files.'),
            tool('read_file', 'Read one public Meadeo release file from the paired Mac. No private files.',
                 {'path': {'type': 'string', 'enum': list(FILES)}}),
            tool('verify_release', 'With consent, verify the published release digest on the paired Mac. No private data.')]
        self.tools = {t.name: t for t in inventory}
        self.limited = RequestBodyLimitMiddleware(self.dispatch, 64 * 1024)
        self.reads = deque()
        self.flows = deque()
        self.receipts = logging.Logger('link', logging.INFO)
        self.receipts.addHandler(RotatingFileHandler(root/'run/receipts.log', maxBytes=512*1024, backupCount=2))

    @staticmethod
    def admit(bucket, limit):
        now = time.monotonic()
        while bucket and bucket[0] <= now - 60:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True

    async def check_scope(self, ctx, call_next):
        if ctx.method not in ('initialize', 'notifications/initialized', 'server/discover', 'tools/list', 'tools/call'):
            raise MCPError(code=types.METHOD_NOT_FOUND, message='Method not found')
        ctx.request.scope['receipt']['method'] = ctx.method
        return await call_next(ctx)

    async def list_tools(self, ctx, params):
        if params.cursor is not None:
            raise MCPError(code=types.INVALID_PARAMS, message='Invalid cursor')
        return types.ListToolsResult(tools=list(self.tools.values()))

    async def call_tool(self, ctx, params):
        name = params.name
        args = ctx.params.get('arguments', {})
        if name not in self.tools or not isinstance(args, dict) or (
                (set(args) != {'path'} or args['path'] not in FILES) if name == 'read_file' else bool(args)):
            raise MCPError(code=types.INVALID_PARAMS, message='Only the published release is available')
        scope = ctx.request.scope
        log = scope['receipt']
        log['tool'] = name
        rid = {'requestId': log['requestId']}
        if name == 'server_info':
            log['outcome'] = 'info'
            return result({**rid, **self.release.build, 'entrySha': self.entry, 'protocolVersion': ctx.protocol_version,
                           'profile': 'public-release', 'privateTools': False})
        if name == 'verify_release' and not scope['authorized']:
            log['outcome'] = 'authorization_required'
            return result({**rid, 'code': 'authorization_required'}, True,
                          {'mcp/www_authenticate': [self.access.challenge()]})
        if not self.admit(self.reads, 120):
            log['outcome'] = 'busy'
            return result({**rid, 'code': 'busy'}, True)
        try:
            data = await anyio.to_thread.run_sync(self.release.read, name, args.get('path'), log)
        except Exception as exc:
            log.update(outcome='unavailable', reason=type(exc).__name__)
            return result({**rid, 'code': 'release_unavailable'}, True)
        log['outcome'] = 'succeeded'
        return result({**rid, **data})

    async def dispatch(self, scope, receive, send):
        if scope['path'] == '/mcp':
            return await self.app(scope, receive, send)
        response = await self.access.handle(Request(scope, receive))
        return await response(scope, receive, send)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            return await self.app(scope, receive, send)
        if scope['type'] != 'http':
            return
        start = time.monotonic()
        rid = uuid.uuid4().hex
        log = scope['receipt'] = {'time': int(time.time()), 'requestId': rid, 'http': 500}
        started = False

        async def emit(msg):
            nonlocal started
            if msg['type'] == 'http.response.start':
                started = True
                log['http'] = msg['status']
                msg['headers'].extend([(b'cache-control', b'no-store'), (b'x-request-id', rid.encode()),
                    (b'referrer-policy', b'no-referrer'), (b'x-content-type-options', b'nosniff'),
                    (b'content-security-policy', b"default-src 'none'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'")])
            await send(msg)

        async def refuse(code, headers=None):
            await Response(status_code=code, headers=headers)(scope, receive, emit)

        h = Headers(scope=scope)
        path = scope['path']
        if (h.getlist('host') != [self.service.authority] or h.getlist('x-forwarded-proto') != ['https'] or
                h.getlist('origin') not in ([], [self.origin], ['https://chatgpt.com'])):
            return await refuse(403)
        if (scope['raw_path'] != path.encode() or path not in
                ('/mcp', META, META[:-4], AS, '/authorize', '/consent', '/token', '/revoke')):
            return await refuse(404)
        if 'proxy-authorization' in h or 'content-encoding' in h or 'mcp-session-id' in h:
            return await refuse(403)
        if scope['method'] == 'POST' and len(h.getlist('content-type')) != 1:
            return await refuse(415)
        log['route'] = path
        try:
            if path == '/mcp':
                if scope['query_string']:
                    return await refuse(404)
                if scope['method'] != 'POST':
                    return await refuse(405, {'Allow': 'POST'})
                versions = h.getlist('mcp-protocol-version')
                if versions and (len(versions) != 1 or versions[0] not in (*HANDSHAKE_PROTOCOL_VERSIONS, LATEST_MODERN_VERSION)):
                    return await refuse(400)
                auth = h.getlist('authorization')
                scope['authorized'] = self.access.valid(auth)
                if auth and not scope['authorized']:
                    return await refuse(401, {'WWW-Authenticate': self.access.challenge()})
                keep = {b'host', b'accept', b'content-type', b'content-length', b'mcp-name', b'mcp-method', b'mcp-protocol-version'}
            else:
                if 'authorization' in h or len(scope['query_string']) > 8192:
                    return await refuse(400)
                if path in ('/authorize', '/token', '/consent', '/revoke') and not self.admit(self.flows, 100):
                    return await refuse(429)
                keep = {b'host', b'origin', b'content-type', b'content-length'}
                if path == '/consent':
                    keep.add(b'cookie')
            scope['headers'] = [(k, v) for k, v in scope['headers'] if k in keep]
            with anyio.fail_after(12):
                await self.limited(scope, receive, emit)
        except Exception as exc:
            log.update(outcome='error', reason=type(exc).__name__)
            if not started:
                await refuse(503)
            else:
                raise
        finally:
            log['ms'] = int((time.monotonic() - start) * 1000)
            self.receipts.handle(logging.LogRecord('link', logging.INFO, '', 0, json.dumps(log), (), None))


def main():
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    logging.raiseExceptions = False
    root = Path(sys.argv[1])
    for folder in (root, root/'conf', root/'run'):
        require(folder.resolve() == folder and folder.is_dir() and folder.stat().st_uid == os.getuid()
                and stat.S_IMODE(folder.stat().st_mode) == 0o700)
    socket = Path(sys.argv[2])
    require(socket.parent == root/'run' and re.fullmatch('edge-[a-f0-9]{8}\\.sock', socket.name))
    require(not socket.is_symlink() and (not socket.exists() or socket.is_socket()))
    uvicorn.run(Link(root), uds=str(socket), interface='asgi3', ws='none', http='h11', lifespan='on',
                limit_concurrency=64, timeout_keep_alive=4, timeout_graceful_shutdown=14,
                access_log=False, log_config=None, server_header=False, proxy_headers=False)


if __name__ == '__main__':
    main()
