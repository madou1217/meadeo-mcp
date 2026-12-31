"""Fixed-target, read-only Meadeo release adapter. No public argument becomes a native path."""
from hashlib import sha256
from types import SimpleNamespace
import re
import threading
import time

from meadeo_mcp import oauth_client, rpc
from meadeo_mcp.agent_protocol import identifier
from meadeo_mcp.oauth import document
from meadeo_mcp.server.config import build_info, check_origin
from meadeo_mcp.server.state import open_home


class Unavailable(Exception):
    pass


def require(condition):
    if not condition:
        raise Unavailable()


LICENSE = '8dfd2dec5454ea0e4bfe30f791aa379790095d8292998ab26bb6f699fd3603b4'
FILES = ('LICENSE', 'release.json')


class Release:
    def __init__(self, config, home):
        self.origin = check_origin(config['origin'])
        self.issuer = check_origin(config['issuer'])
        self.build = build_info()
        self.instance = config['instance']
        self.binding = config['binding']
        self.hashes = config['files']
        self.home = home
        self.refresh = threading.Lock()
        require(self.build['service'] == 'meadeo-server' and self.build['buildSha'] == config['build'])
        require(self.origin != self.issuer and identifier(self.instance))
        require(set(self.binding) == {'deviceId', 'workspaceId'} and all(map(identifier, self.binding.values())))
        require(set(self.hashes) == set(FILES) and self.hashes['LICENSE'] == LICENSE and
                re.fullmatch('[a-f0-9]{64}', self.hashes['release.json']))

    def token(self):
        with self.refresh, open_home(self.home, 'client') as home, home.lock():
            binding, data = oauth_client.saved(home, self.origin)
            require(binding['clientId'] == 'meadeo-rpc' and binding['issuer'] == self.issuer and
                    binding['resource'] == self.origin + '/mcp' and not data.get('revoked'))
            if data['expiresAt'] < time.time() + 30:
                oauth_client.run(home, SimpleNamespace(url=self.origin, action='refresh'))
                _, data = oauth_client.saved(home, self.origin)
            require(set(data['scope'].split()) == {'devices:read', 'files:read'})
            return oauth_client.access_token(home, self.origin)

    def read(self, tool, filename, log):
        require(tool in ('list_directory', 'read_file', 'verify_release'))
        name = 'list_directory' if tool == 'list_directory' else 'read_file'
        if name == 'list_directory':
            path = '.'
        else:
            path = 'release.json' if tool == 'verify_release' else next(f for f in FILES if f == filename)
        ready = document(self.origin + '/readyz')
        require(ready['ready'] is True and ready['instanceId'] == self.instance and
                ready['service'] == self.build['service'] and ready['buildSha'] == self.build['buildSha'])
        message, headers = rpc.envelope('tools/call', {'name': name, 'arguments': {**self.binding, 'path': path}})
        reply = rpc.exchange(self.origin, self.token(), message, headers, 7)['result']
        item = reply['structuredContent']
        require(not reply.get('isError') and item['state'] == 'succeeded' and item['permission'] == 'read')
        require(all(item[k] == v for k, v in self.binding.items()) and item['workspaceRevision'] == 1 and
                item['hasMore'] is False and item['path'] == path and item['offset'] == 0)
        require(all(re.fullmatch('[a-f0-9]{32}', item[k]) for k in ('call_id', 'requestId')))
        log.update(nativeRequestId=item['requestId'], callId=item['call_id'])
        if name == 'list_directory':
            expected = [{'path': f, 'type': 'file'} for f in FILES]
            require(item['entries'] == expected)
            return {'path': '.', 'entries': expected}
        raw = item['content'].encode('utf-8')
        require(item['encoding'] == 'utf-8' and len(raw) == item['size'] == item['returnedBytes'] <= 4096 and
                self.hashes[path] == item['sha256'] == sha256(raw).hexdigest())
        if tool == 'verify_release':
            return {'verified': True, 'releaseSha256': self.hashes[path], 'buildSha': self.build['buildSha'],
                    'verifiedAt': int(time.time())}
        return {'path': path, 'sha256': self.hashes[path], 'content': item['content']}
