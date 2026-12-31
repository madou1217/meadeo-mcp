#!/usr/bin/env python3
"""Manage sign-in providers for the Meadeo issuer (run on the issuer host).

Examples:
  python3 scripts/configure_federation.py list
  python3 scripts/configure_federation.py redirect-uris
  python3 scripts/configure_federation.py set google --client-id ID --client-secret SECRET --restart
  python3 scripts/configure_federation.py remove telegram --restart

Built-in providers (google, github, linuxdo, telegram) use their official
endpoints automatically. Use --options-json for custom OIDC/OAuth2 providers.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_CONFIG = '/home/ubuntu/.local/share/meadeo-prod/roles/issuer/issuer-v1.json'
BUILTINS = ('google', 'github', 'linuxdo', 'telegram')
ISSUER = 'https://issuer.mcp.meadeo.com'


def load_config(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def save_config(path, cfg, restart=False):
    raw = json.dumps(cfg, ensure_ascii=False, indent=2)
    if len(raw.encode()) + 1 > 16384:
        raise SystemExit('issuer-v1.json would exceed the 16384-byte limit')
    p = Path(path)
    tmp = p.with_name(p.name + '.next')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(raw)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    finally:
        if tmp.exists():
            tmp.unlink()
    if restart:
        subprocess.run(['sudo', '-n', 'systemctl', 'restart', 'com.meadeo.prod.issuer'], check=True)
        print('issuer restarted')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default=os.environ.get('MEADEO_ISSUER_CONFIG', DEFAULT_CONFIG))
    sub = ap.add_subparsers(dest='action', required=True)
    sub.add_parser('list')
    sub.add_parser('redirect-uris')
    setp = sub.add_parser('set')
    setp.add_argument('provider')
    setp.add_argument('--client-id', required=True)
    setp.add_argument('--client-secret', required=True)
    setp.add_argument('--label')
    setp.add_argument('--options-json', help='JSON object with additional provider options (type, endpoints, scopes, profileKind, ...)')
    setp.add_argument('--restart', action='store_true')
    rmp = sub.add_parser('remove')
    rmp.add_argument('provider')
    rmp.add_argument('--restart', action='store_true')
    args = ap.parse_args()

    cfg = load_config(args.config)
    fed = cfg.setdefault('federation', {})
    providers = fed.setdefault('providers', {})

    if args.action == 'list':
        print(json.dumps({
            'issuer': cfg.get('issuer'),
            'autoProvision': fed.get('autoProvision', True),
            'linkVerifiedEmail': fed.get('linkVerifiedEmail', True),
            'providers': {name: {'configured': bool(p.get('clientId') and p.get('clientSecret')),
                                 'label': p.get('label', name), 'enabled': p.get('enabled', True)}
                          for name, p in providers.items()},
        }, ensure_ascii=False, indent=2))
        return 0
    if args.action == 'redirect-uris':
        names = list(dict.fromkeys([*BUILTINS, *providers.keys()]))
        base = cfg.get('issuer') or ISSUER
        for name in names:
            print(f'{name}: {base}/auth/federation/{name}/callback')
        return 0
    if args.action == 'set':
        if not args.provider.replace('_', '-').replace('-', '').isalnum():
            raise SystemExit('invalid provider name')
        entry = {}
        if args.options_json:
            try:
                entry.update(json.loads(args.options_json))
            except ValueError as exc:
                raise SystemExit('invalid --options-json: ' + str(exc))
        entry['clientId'] = args.client_id
        entry['clientSecret'] = args.client_secret
        if args.label:
            entry['label'] = args.label
        entry['enabled'] = True
        providers[args.provider] = entry
        fed['providers'] = providers
        cfg['federation'] = fed
        save_config(args.config, cfg, restart=args.restart)
        print(f'configured {args.provider}: {cfg.get("issuer")}/auth/federation/{args.provider}/callback')
        return 0
    if args.action == 'remove':
        providers.pop(args.provider, None)
        if not providers:
            # keep federation block valid if empty
            pass
        fed['providers'] = providers
        cfg['federation'] = fed
        save_config(args.config, cfg, restart=args.restart)
        print(f'removed {args.provider}')
        return 0
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
