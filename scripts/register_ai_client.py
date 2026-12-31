#!/usr/bin/env python3
"""Register a public OAuth client for an AI/MCP client callback.

The production issuer supports Dynamic Client Registration for exact HTTPS or
loopback redirect URIs. Most MCP clients (ChatGPT, Claude Web, Perplexity, ...)
can register themselves; this helper is for clients that require you to enter a
pre-registered Client ID manually.

Usage:
  python3 scripts/register_ai_client.py https://claude.ai/api/mcp/auth_callback --name "Claude"
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

DEFAULT_ISSUER = 'https://issuer.mcp.meadeo.com'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('callback', help='exact OAuth redirect URI used by the AI client')
    parser.add_argument('--name', default='MCP client', help='client_name shown in Meadeo consent')
    parser.add_argument('--issuer', default=DEFAULT_ISSUER)
    parser.add_argument('--scope', default='openid offline_access devices:read calls:read files:read files:write process:exec')
    args = parser.parse_args()
    issuer = args.issuer.rstrip('/')
    payload = {
        'application_type': 'web',
        'redirect_uris': [args.callback],
        'grant_types': ['authorization_code', 'refresh_token'],
        'response_types': ['code'],
        'token_endpoint_auth_method': 'none',
        'client_name': args.name,
    }
    context = None
    try:
        import certifi
        context = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        for candidate in ('/etc/ssl/cert.pem', '/private/etc/ssl/cert.pem'):
            if os.path.exists(candidate):
                try:
                    context = ssl.create_default_context(cafile=candidate)
                    break
                except OSError:
                    pass
    request = urllib.request.Request(
        issuer + '/reg', data=json.dumps(payload).encode(), method='POST',
        headers={'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=20, context=context) as response:
            body = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        sys.stderr.write(f'registration failed: HTTP {exc.code} {exc.read().decode("utf-8", "replace")}\n')
        return 1
    except urllib.error.URLError as exc:
        sys.stderr.write(f'registration failed: {exc.reason}\n')
        return 1
    print(json.dumps({
        'client_id': body['client_id'],
        'client_secret': None,
        'token_endpoint_auth_method': 'none',
        'callback': args.callback,
        'issuer': issuer,
        'mcp_url': 'https://mcp.meadeo.com/mcp',
        'authorization_endpoint': issuer + '/auth',
        'token_endpoint': issuer + '/token',
        'registration_endpoint': issuer + '/reg',
        'resource': 'https://mcp.meadeo.com/mcp',
        'scope': args.scope,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
