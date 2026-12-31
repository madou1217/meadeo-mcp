"""Test-only logical HTTPS routing. TLS, Host, SNI and product code stay native."""
import json
import os
from pathlib import Path
import socket
import sys

def install(mapping):
    original = socket.getaddrinfo
    def resolve(host, port, *args, **kw):
        if host in mapping:
            if int(port) != 443: raise ValueError('Logical fixture only permits canonical HTTPS port')
            return original('127.0.0.1', mapping[host], *args, **kw)
        return original(host, port, *args, **kw)
    socket.getaddrinfo = resolve
    return original

if __name__ == '__main__':
    install(json.loads(Path(os.environ['M12_TRANSPORT_MAP']).read_text()))
    if os.environ.get('M12_SITE'): sys.path.insert(0, os.environ['M12_SITE'])
    elif not os.environ.get('M12_INSTALLED'): sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from meadeo_mcp.cli import main
    raise SystemExit(main())
