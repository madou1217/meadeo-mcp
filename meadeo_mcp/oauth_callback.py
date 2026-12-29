"""Loopback response parsing and private IPC for the opt-in acceptance browser."""
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import parse_qs


def response(target, hosts, authority, state, issuer, require_issuer):
    if (hosts != [authority] or not target.startswith('/callback?') or len(target) > 8192
            or not target.isascii() or '#' in target or re.search(r'%(?![0-9a-fA-F]{2})', target)):
        return None
    try:
        fields = parse_qs(target.partition('?')[2], keep_blank_values=True, strict_parsing=True,
                          errors='strict', max_num_fields=12)
    except ValueError:
        return None
    if any(len(v) != 1 or not v[0] or not v[0].isascii() or not v[0].isprintable() for v in fields.values()):
        return None
    if (not hmac.compare_digest(fields.get('state', [''])[0], state)
            or (require_issuer or 'iss' in fields) and fields.get('iss') != [issuer]):
        return None
    if set(fields) <= {'state', 'code', 'iss', 'session_state'} and 'code' in fields:
        return {'code': fields['code'][0]}
    if set(fields) <= {'state', 'error', 'error_description', 'error_uri', 'iss'} and 'error' in fields:
        return {'error': True}
    return None


def adapter(url, listener):
    # Do not use the browser command template: the request URL must never be in argv.
    path = Path(os.environ['MEADEO_BROWSER_ADAPTER'])
    if not path.is_absolute() or path.name != 'm3-browser.mjs':
        return False
    host, port = listener.socket.getsockname()
    packet = {'authorization': url, 'listener': {'host': host, 'port': port, 'path': '/callback'}}
    return subprocess.run(['node', str(path)], input=json.dumps(packet).encode('ascii'),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=55).returncode == 0
