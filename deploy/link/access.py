"""OAuth for release verification only. No link to a local account or workspace identity."""
from contextlib import closing, contextmanager
import hashlib
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode

from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.provider import AuthorizationCode, OAuthToken, RefreshToken, TokenError
from mcp.shared.auth import OAuthClientInformationFull
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

SCOPE = 'release:verify'
META = '/.well-known/oauth-protected-resource/mcp'
AS = '/.well-known/oauth-authorization-server'
COOKIE = '__Host-meadeo-'
SECRET = re.compile(r'[A-Za-z0-9_-]{43}')


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def invalid(error='invalid_request'):
    return JSONResponse({'error': error}, 400)


class Access:
    def __init__(self, origin, registration, database):
        self.origin = origin
        self.resource = origin + '/mcp'
        self.path = database
        self.callback = registration['callback']
        cid = registration['client']
        if not (re.fullmatch(r'https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{8,80}', self.callback)
                and re.fullmatch(r'link_[a-f0-9]{32}', cid)):
            raise ValueError('Expected a per-connector ChatGPT registration')
        self.client = OAuthClientInformationFull(client_id=cid, redirect_uris=[self.callback],
            token_endpoint_auth_method='none', scope=SCOPE, grant_types=['authorization_code', 'refresh_token'])
        self.key = digest('\0'.join((cid, self.callback, self.resource, SCOPE)))
        self.token_handler = TokenHandler(self, ClientAuthenticator(self))
        self.authorize_handler = AuthorizationHandler(self)
        with self.store() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS grants(
                hash TEXT PRIMARY KEY, registration TEXT NOT NULL, kind TEXT NOT NULL,
                family TEXT NOT NULL, expires INTEGER NOT NULL, challenge TEXT, state TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS expiry ON grants(expires)')
            db.execute('CREATE INDEX IF NOT EXISTS family ON grants(family)')

    @contextmanager
    def store(self, write=False):
        with closing(sqlite3.connect(self.path, timeout=0.3)) as db, db:
            if write:
                db.execute('BEGIN IMMEDIATE')
                db.execute('DELETE FROM grants WHERE expires <= unixepoch()')
            yield db

    def lookup(self, db, kind, secret):
        if not secret or not SECRET.fullmatch(secret):
            return None
        return db.execute('''SELECT family,expires,challenge,state FROM grants
            WHERE hash=? AND registration=? AND kind=? AND expires>unixepoch()''',
            (digest(secret), self.key, kind)).fetchone()

    def issue(self, db, kind, family, expires, challenge=None, state=None):
        value = secrets.token_urlsafe(32)
        db.execute('INSERT INTO grants VALUES(?,?,?,?,?,?,?)',
                   (digest(value), self.key, kind, family, expires, challenge, state))
        return value

    def valid(self, auth):
        if len(auth) != 1 or not re.fullmatch(r'Bearer [A-Za-z0-9_-]{43}', auth[0], re.I):
            return False
        with self.store() as db:
            return bool(self.lookup(db, 'access', auth[0][7:]))

    def challenge(self):
        return f'Bearer resource_metadata="{self.origin}{META}", scope="{SCOPE}"'

    async def get_client(self, client_id):
        return self.client if client_id == self.client.client_id else None

    async def authorize(self, client, params):
        with self.store(True) as db:
            flow = self.issue(db, 'pending', secrets.token_hex(16), int(time.time()) + 300,
                              params.code_challenge, params.state)
        return self.origin + '/consent?flow=' + flow

    async def load_authorization_code(self, client, code):
        with self.store() as db:
            row = self.lookup(db, 'code', code)
        if row:
            return AuthorizationCode(code=code, scopes=[SCOPE], expires_at=row[1], client_id=client.client_id,
                code_challenge=row[2], redirect_uri=self.callback, redirect_uri_provided_explicitly=True,
                resource=self.resource)

    def lookup_refresh(self, db, value):
        row = self.lookup(db, 'refresh', value)
        if not row:
            replay = self.lookup(db, 'spent_refresh', value) or self.lookup(db, 'spent', value)
            if replay:
                db.execute('DELETE FROM grants WHERE registration=? AND family=?', (self.key, replay[0]))
        return row

    async def load_refresh_token(self, client, refresh_token):
        with self.store(True) as db:
            row = self.lookup_refresh(db, refresh_token)
        if row:
            return RefreshToken(token=refresh_token, scopes=[SCOPE], expires_at=row[1],
                                client_id=client.client_id, resource=self.resource)

    def exchange(self, kind, value):
        # SDK validation and redemption can race another refresh. Recheck under
        # the write lock and commit any replay revocation BEFORE raising.
        with self.store(True) as db:
            row = self.lookup_refresh(db, value) if kind == 'refresh' else self.lookup(db, kind, value)
            now = int(time.time())
            if row and row[1] > now:
                family = row[0]
                expires = now + 7 * 86400 if kind == 'code' else row[1]
                db.execute('UPDATE grants SET kind=?,challenge=NULL,state=NULL WHERE hash=?',
                           ('spent_' + kind, digest(value)))
                db.execute("DELETE FROM grants WHERE family=? AND kind='access'", (family,))
                ttl = min(900, expires - now)
                access = self.issue(db, 'access', family, now + ttl)
                refresh = self.issue(db, 'refresh', family, expires)
                return OAuthToken(access_token=access, expires_in=ttl, scope=SCOPE, refresh_token=refresh)
        raise TokenError('invalid_grant')

    async def exchange_authorization_code(self, client, authorization_code):
        return self.exchange('code', authorization_code.code)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if scopes != [SCOPE]:
            raise TokenError('invalid_scope')
        return self.exchange('refresh', refresh_token.token)

    def consent(self, flow, request, decision=None):
        if not SECRET.fullmatch(flow):
            return invalid()
        cookie = COOKIE + digest(flow)[:16]
        with self.store(True) as db:
            row = self.lookup(db, 'pending', flow)
            if not row:
                return invalid()
            family, expires, challenge, state = row
            if decision is None:
                # Only the browser that started the flow can render and approve it.
                if request.cookies.get(cookie) != digest(flow + family):
                    return invalid()
                return HTMLResponse(f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>Meadeo MCP Link</title><h1>连接 Meadeo MCP Link？</h1>
<p>允许 ChatGPT 在 7 天内请求校验 Mac 上已公开的发行信息。只读，不会授予任何个人文件、记忆或终端权限。</p>
<form method="post" action="/consent"><input type="hidden" name="flow" value="{flow}">
<button name="decision" value="deny">取消</button> <button name="decision" value="allow">允许校验公开发行信息</button></form></html>''')
            if decision not in ('allow', 'deny') or request.cookies.get(cookie) != digest(flow + family):
                return invalid()
            db.execute('DELETE FROM grants WHERE hash=?', (digest(flow),))
            result = {'state': state}
            if decision == 'allow':
                result['code'] = self.issue(db, 'code', family, int(time.time()) + 90, challenge)
            else:
                result['error'] = 'access_denied'
        response = RedirectResponse(self.callback + '?' + urlencode(result), 303)
        response.delete_cookie(cookie, secure=True, httponly=True, samesite='lax')
        return response

    async def handle(self, request):
        path = request.url.path
        if request.method == 'GET':
            if path in (META, META[:-4]) and not request.url.query:
                return JSONResponse({'resource': self.resource, 'authorization_servers': [self.origin],
                                     'scopes_supported': [SCOPE], 'bearer_methods_supported': ['header']})
            if path == AS and not request.url.query:
                return JSONResponse({'issuer': self.origin, 'authorization_endpoint': self.origin+'/authorize',
                    'token_endpoint': self.origin+'/token', 'revocation_endpoint': self.origin+'/revoke',
                    'token_endpoint_auth_methods_supported': ['none'], 'scopes_supported': [SCOPE],
                    'response_types_supported': ['code'], 'code_challenge_methods_supported': ['S256'],
                    'grant_types_supported': ['authorization_code', 'refresh_token']})
            q = request.query_params
            if len(q) != len(q.multi_items()):
                return invalid()
            if path == '/consent':
                return self.consent(q.get('flow', ''), request)
            if path != '/authorize':
                return Response(status_code=404)
            if q.get('client_id') != self.client.client_id or q.get('redirect_uri') != self.callback:
                return invalid('invalid_client')
            if (q.get('response_type') != 'code' or q.get('resource') != self.resource or
                    q.get('code_challenge_method') != 'S256' or not SECRET.fullmatch(q.get('code_challenge', '')) or
                    q.get('scope', SCOPE) != SCOPE or not 1 <= len(q.get('state', '')) <= 512):
                return invalid()
            response = await self.authorize_handler.handle(request)
            if response.status_code == 302 and response.headers['location'].startswith(self.origin+'/consent?flow='):
                flow = response.headers['location'].split('=')[-1]
                with self.store() as db:
                    row = self.lookup(db, 'pending', flow)
                response.set_cookie(COOKIE + digest(flow)[:16], digest(flow + row[0]), max_age=300,
                                    secure=True, httponly=True, samesite='lax')
                return response
            return invalid()
        if request.method != 'POST' or path not in ('/consent', '/token', '/revoke') or request.url.query:
            return Response(status_code=404)
        if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/x-www-form-urlencoded':
            return invalid()
        form = await request.form()
        if len(form) != len(form.multi_items()):
            return invalid()
        if path == '/consent':
            if request.headers.getlist('origin') != [self.origin] or not form.get('decision'):
                return invalid()
            return self.consent(form.get('flow', ''), request, form['decision'])
        if form.get('client_id') != self.client.client_id or 'client_secret' in form:
            return invalid('invalid_client')
        if path == '/revoke':
            with self.store(True) as db:
                for kind in ('refresh', 'access'):
                    row = self.lookup(db, kind, form.get('token'))
                    if row:
                        db.execute('DELETE FROM grants WHERE family=?', (row[0],))
            return Response(status_code=200)
        if form.get('resource') != self.resource:
            return invalid('invalid_target')
        if form.get('grant_type') == 'authorization_code' and (
                form.get('redirect_uri') != self.callback or
                not re.fullmatch(r'[A-Za-z0-9._~-]{43,128}', form.get('code_verifier', ''))):
            return invalid('invalid_grant')
        return await self.token_handler.handle(request)
