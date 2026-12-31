"""Build an OAuth-only plugin from a reviewed, independently identified deployment."""
import argparse
import base64
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
import zipfile

from meadeo_mcp.oauth import MCP_SCOPE, META, document, endpoint, fetch, safe_url
from meadeo_mcp.rpc import envelope, parse_json
from meadeo_mcp.security import SafetyError
from meadeo_mcp.server.config import build_info, check_local_origin
from meadeo_mcp.server.store import SCHEMA


ROOT = Path(__file__).resolve().parent
SKILL = 'skills/meadeo-devices/SKILL.md'
# Freeze reviewed bytes, not just filenames or front matter. Update these alongside an intentional revision.
INPUTS = {
    'plugin.json': '3d4034c4699f6a28dd6d706a23c80c5a9a9dbf35ce308d58adc2f1ed475d2e8c',
    SKILL: 'c0314c5467ce27b9902508212a90f94b806a5f48eacd8db06525dbb0cce19967',
    'assets/meadeo.png': 'd30c275162a57cba59f859b9dad1ed3f05659ff17f070d9608602fdc316f9a66',
}
MCP_SCHEMA = 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json'


def require(condition, message):
    if not condition:
        raise SafetyError(message)


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error includes unknown arguments and invalid values.
        self.exit(2, 'Plugin refused: invalid arguments.\n')


def anonymous_pipe(fd):
    if not stat.S_ISFIFO(os.fstat(fd).st_mode):
        return False
    if sys.platform == 'darwin':
        # fstat alone also accepts named FIFOs. PROC_PIDFDPIPEINFO is specific
        # to a kernel pipe; a filesystem FIFO is a vnode on Darwin.
        proc = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidfdinfo
        proc.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        buf = ctypes.create_string_buffer(1024)
        return proc(os.getpid(), fd, 6, buf, len(buf)) > 0
    if sys.platform.startswith('linux'):
        return re.fullmatch(r'pipe:\[\d+\]', os.readlink(f'/proc/self/fd/{fd}')) is not None
    return False


def read_registration(local):
    require(sys.stdin is not None and not sys.stdin.closed, 'Private registration input required')
    fd = sys.stdin.fileno()
    require(anonymous_pipe(fd), 'Private registration input required')
    end = time.monotonic() + 5
    data = bytearray()
    while True:
        remaining = end - time.monotonic()
        require(remaining > 0 and select.select([fd], [], [], remaining)[0], 'Incomplete input')
        part = os.read(fd, 4097 - len(data))
        require(time.monotonic() <= end, 'Incomplete input')
        if not part:
            break
        data.extend(part)
        require(len(data) <= 4096, 'Invalid input')
    fields = parse_json(data.decode('utf-8', errors='strict'))
    require(isinstance(fields, dict) and fields.keys() == {'instanceId', 'clientId', 'redirectUri'}
            and all(isinstance(v, str) and v for v in fields.values()), 'Invalid input')
    instance = fields['instanceId']
    identity = UUID(instance)
    require(identity.version == 4 and str(identity) == instance, 'Invalid deployment instance ID')
    callback = fields['redirectUri']
    return instance, registered_client(fields['clientId'], callback, local), callback


def check_address(value, local):
    safe_url(value, origin_only=True)
    if local:
        check_local_origin(value)
        require(urlsplit(value).hostname == '127.0.0.1', 'Preview requires explicit IPv4 loopback ports')
        return
    host = urlsplit(value).hostname
    require(value == 'https://' + host and len(host) <= 253 and '.' in host and
            re.fullmatch(r'[a-z]{2,63}', host.split('.')[-1]) and
            not host.endswith(('.localhost', '.local', '.invalid', '.test', '.example', '.internal')) and
            all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')),
            'Candidate requires a trusted HTTPS DNS origin, without a port or path')


def check_service(origin, instance, build):
    expected = build_info()
    require(MCP_SCOPE == 'devices:read', 'Unexpected permission for the device plugin')
    require(re.fullmatch('[0-9a-f]{64}', build) and expected['buildSha'] == build and
            expected['service'] == 'meadeo-server' and expected['buildShaType'] == 'python-source-sha256',
            'Expected build does not match the installed Meadeo distribution')
    ready = document(origin + '/readyz')
    require(all(ready.get(k) == v for k, v in expected.items()) and ready.get('instanceId') == instance and
            ready.get('ready') is True and ready.get('live') is True and
            type(ready.get('schemaVersion')) is int and ready['schemaVersion'] == SCHEMA,
            'Wrong service, instance, build or storage schema; no package created')


def check_resource(origin, issuer):
    resource = origin + '/mcp'
    metadata = origin + META + '/mcp'
    message, headers = envelope('tools/list', {})
    status, response, _ = fetch(resource, body=json.dumps(message).encode(), headers=headers)
    require(status == 401 and response.get_all('WWW-Authenticate') == [
        f'Bearer realm="meadeo-mcp", resource_metadata="{metadata}"'], 'Unexpected OAuth challenge')
    doc = document(metadata)
    scopes = doc.get('scopes_supported')
    require(doc.get('resource') == resource and doc.get('authorization_servers') == [issuer] and
            doc.get('bearer_methods_supported') == ['header'] and isinstance(scopes, list) and MCP_SCOPE in scopes,
            'Protected resource, issuer or device scope mismatch')
    return resource


def registered_client(client_id, callback, local):
    # Only the public ID returned by this issuer's controlled registration.
    require(client_id and callback, 'Supply both the pre-registered client ID and its exact callback')
    identity = UUID(client_id)
    require(identity.version == 4 and str(identity) == client_id, 'Expected a registered public client ID')
    safe_url(callback)
    url = urlsplit(callback)
    # Never resolve or connect to the callback. The provider must also recognize it verbatim.
    host = url.hostname
    trusted = host.endswith('.invalid') if local else host == 'chatgpt.com'
    require(trusted and callback == 'https://' + host + url.path and len(callback) <= 1024
            and re.fullmatch(r'/[a-zA-Z0-9_./~-]+', url.path)
            and all(part not in ('', '.', '..') for part in url.path[1:].split('/')),
            'Expected the exact approved callback, not an authorization URL')
    return identity


def verify_registration(auth, callback):
    # No cookies, credentials or redirects. An unknown client or mismatched redirect
    # cannot be confirmed by discovery. A valid pair must reach the login boundary.
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
    status, headers, _ = fetch(auth['authorizationUrl'], query={
        'client_id': auth['client']['clientId'], 'redirect_uri': callback,
        'response_type': 'code', 'response_mode': 'query', 'prompt': 'none',
        'scope': MCP_SCOPE, 'resource': auth['resource'], 'state': state,
        'code_challenge': challenge, 'code_challenge_method': 'S256',
    })
    locations = headers.get_all('Location', [])
    msg = 'Cannot verify registered client, exact callback and issuer; no package created'
    require(status == 303 and len(locations) == 1 and len(locations[0]) <= 4096, msg)
    base, sep, query = locations[0].partition('?')
    require(sep and base == callback and '#' not in query, msg)
    values = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=4, errors='strict')
    require(values.keys() <= {'error', 'error_description', 'iss', 'state'}
            and all(len(items) == 1 for items in values.values())
            and values.get('error') == ['login_required'] and values.get('state') == [state]
            and values.get('iss') == [auth['authorizationServerBase']], msg)


def oauth(issuer, resource, client):
    # The bundled issuer publishes OIDC discovery. Never follow a URL supplied by the resource.
    meta = document(issuer + '/.well-known/openid-configuration')
    require(meta.get('issuer') == issuer, 'Issuer identity mismatch')
    for field, value in [('code_challenge_methods_supported', 'S256'), ('response_types_supported', 'code'),
                         ('grant_types_supported', 'authorization_code')]:
        options = meta.get(field)
        require(isinstance(options, list) and value in options, 'Authorization code with PKCE S256 required')
    auth = {'type': 'oauth', 'authorizationServerBase': issuer, 'resource': resource,
            'baseScopes': [MCP_SCOPE], 'defaultScopes': []}
    names = {'authorizationUrl': 'authorization_endpoint', 'tokenUrl': 'token_endpoint'}
    methods = meta.get('token_endpoint_auth_methods_supported')
    require(isinstance(methods, list) and 'none' in methods, 'Issuer must support a public PKCE client')
    require(meta.get('authorization_response_iss_parameter_supported') is True,
            'Registered client requires issuer identification in authorization responses')
    auth['client'] = {'mode': 'provided', 'clientId': str(client),
                      'tokenEndpointAuthMethod': 'none'}
    for field, key in names.items():
        address = endpoint(meta, key)
        require(address.startswith(issuer + '/') and re.fullmatch(r'(?:/[a-zA-Z0-9_-]+)+', urlsplit(address).path), 'Invalid issuer endpoint path')
        auth[field] = address
    require(len({auth[key] for key in names}) == len(names), 'Ambiguous issuer endpoints')
    return auth


def reviewed_inputs():
    files = {}
    for name, digest in INPUTS.items():
        src = ROOT / name
        require(src.resolve(strict=True) == src and src.is_file() and src.stat().st_size <= 32768,
                'Unexpected plugin input')
        with src.open('rb') as stream:
            data = stream.read(32769)
        require(len(data) <= 32768 and hashlib.sha256(data).hexdigest() == digest,
                'Plugin input changed; re-review the source before packaging')
        files[name] = data
    plugin = parse_json(files['plugin.json'])
    require(isinstance(plugin, dict) and plugin.get('name') == 'meadeo-mcp' and files[SKILL].startswith(
        b'---\nname: meadeo-devices\n'), 'Unexpected plugin identity')
    return files


def bundle(auth, inputs):
    server = {'type': 'streamable-http', 'url': auth['resource'], 'extensions': {'com.openai': {'auth': auth}}}
    mcp = {'$schema': MCP_SCHEMA, 'mcpServers': {'meadeo': server}}
    files = {**inputs, 'mcp.json': (json.dumps(mcp, indent=2) + '\n').encode()}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        for name, data in files.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    with zipfile.ZipFile(buf) as archive:
        require(archive.namelist() == list(files) and all(archive.read(k) == v for k, v in files.items()),
                'Plugin archive readback mismatch')
    return buf.getvalue(), list(files)


def save_candidate(output, content):
    # Never expose a partial ZIP or overwrite an earlier deployment artifact.
    with tempfile.NamedTemporaryFile(dir='.', prefix='.meadeo-') as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, output)


def main():
    cli = PrivateParser(description=__doc__, allow_abbrev=False)
    cli.add_argument('mode', choices=['preview-local', 'candidate-https'])
    cli.add_argument('--origin', required=True, help='Independently approved server origin, without /mcp')
    cli.add_argument('--issuer', required=True, help='Independently approved issuer origin')
    cli.add_argument('--build', required=True, help='Deployment manifest Python source SHA-256')
    args = cli.parse_args()
    local = args.mode == 'preview-local'
    instance, client, callback = read_registration(local)
    for addr in (args.origin, args.issuer):
        check_address(addr, local)
    require(args.origin != args.issuer and urlsplit(args.origin).scheme == urlsplit(args.issuer).scheme, 'Use a separate issuer origin')
    check_service(args.origin, instance, args.build)
    resource = check_resource(args.origin, args.issuer)
    auth = oauth(args.issuer, resource, client)
    verify_registration(auth, callback)
    content, names = bundle(auth, reviewed_inputs())
    digest = hashlib.sha256(content).hexdigest()
    output = None
    if not local:
        output = 'meadeo-mcp-candidate-' + digest + '.zip'
        save_candidate(output, content)
    print(json.dumps({'mode': args.mode, 'service': 'meadeo-server', 'build': args.build,
                      'callbackVerified': True, 'clientMode': auth['client']['mode'], 'scopes': auth['baseScopes'],
                      'files': names, 'sha256': digest, 'archive': output, 'published': False}))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except FileExistsError:
        sys.exit('Plugin already exists. Check the original archive; it was not overwritten.')
    except (SafetyError, OSError, ValueError, RecursionError, zipfile.BadZipFile):
        sys.exit('Plugin refused: check deployment, registration and packaging inputs.')
