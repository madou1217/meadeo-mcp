"""Private stdin/stdout helper for the Node SDK's direct HTTP fetch.

Only this helper creates headers; the official SDK still sends HTTP directly.
Its output contains credentials and must remain on the parent process pipe.
"""
import json
from pathlib import Path
import sys
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from meadeo_mcp import host_adapter
from meadeo_mcp.oauth_client import access_token
from meadeo_mcp.server.state import open_home
from meadeo_mcp.server.m16 import requires_idempotency

v=json.load(sys.stdin)
with open_home(Path(v['home']),'client') as home:
    headers={'Authorization':'Bearer '+access_token(home,v['base'])}
    body=v.get('body','').encode()
    if v.get('method','POST')=='POST' and body:
        m=json.loads(body);tool=m.get('params',{}).get('name') if m.get('method')=='tools/call' else None
        key=uuid.uuid4().hex if tool and requires_idempotency(tool) else ''
        headers.update(host_adapter.sign_headers(home,'POST','/mcp',body,origin=v['base'],idempotency_key=key))
    json.dump(headers,sys.stdout)
