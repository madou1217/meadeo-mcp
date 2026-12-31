"""M12 real acceptance entry; owns only evidence/m12 and m12-* runtime homes."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
E = ROOT / 'evidence/m12'
PY = str(ROOT / 'runtime/m4-r3.HSCUEJiH/venv/bin/python')
NODE = '/Users/model/.nvm/versions/node/v24.15.0/bin/node'
CHECKPOINT = 'fb29b949674e2c2ab2aa6020c7f1696678679c65'
RUN_ID = 'req_c2723ba997b49faa-r2'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-p', '22008', 'model@www.desired.cn']
os.environ['PATH'] = str(Path(NODE).parent) + ':' + str(Path(PY).parent) + ':' + os.environ['PATH']
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
os.umask(0o077)
KNOWN_SECRETS = set()

def register_secrets(value):
    """Keep exact live secrets only in memory, never in a registry file."""
    private_keys={'password','token','accesstoken','refreshtoken','clientsecret','secret','privatekey','hash','salt'}
    if isinstance(value,dict):
        for k,v in value.items():
            if k.lower().replace('_','') in private_keys and isinstance(v,str) and len(v)>=12:
                KNOWN_SECRETS.add(v)
            register_secrets(v)
    elif isinstance(value,list):
        for v in value:register_secrets(v)

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p, value):
    p = Path(p); p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    text=json.dumps(value, indent=2, ensure_ascii=False) + '\n'
    assert not any(secret in text for secret in KNOWN_SECRETS), 'Private value detected in evidence; no report published'
    p.write_text(text); p.chmod(0o600)
def redact(s):
    from meadeo_mcp.lifecycle import redact as clean
    return clean(s)
def command(argv, *, timeout=60, cwd=ROOT, inp=None, env=None, ok=True):
    p = subprocess.run(list(map(str, argv)), input=inp, capture_output=True, text=True,
                       cwd=cwd, env={**os.environ, **(env or {})}, timeout=timeout)
    row = dict(command=[redact(str(x)) for x in argv], exit=p.returncode,
               stderrExcerpt=redact(p.stderr)[:300])
    if p.returncode:
        path = E/'subprocess-failures.json'
        rows = json.loads(path.read_text()) if path.exists() else []
        rows.append(dict(**row, observedAt=time.time())); save(path, rows)
    if ok and p.returncode: raise RuntimeError(row)
    return p, row
def git(*a): return subprocess.check_output(['git', *a], cwd=ROOT)

def publications():
    import sqlite3
    import urllib.request
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro', uri=True) as db:
        key = json.loads(db.execute('SELECT value FROM app_kv WHERE key=?', ('config:server',)).fetchone()[0])['managementKey']
    def get(suffix):
        req = urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements' + suffix,
                                     headers={'Authorization': 'Bearer ' + key})
        with urllib.request.urlopen(req, timeout=15) as r: return r.status, json.loads(r.read(32*1024*1024))
    status, cards = get('')
    ids = {m['id'] for m in json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())['milestones']}
    ids.update(('req_510352db11a77525', 'req_0c3ec4d03247f11e', 'req_c4eacb8385fa13bf',
                'req_cf729594499aa773', 'req_b67a4c0cecdd4a8e', 'req_26f7028b2dfa4835'))
    rows = []
    def find(v):
        if isinstance(v, dict):
            if v.get('sourceCommit'): return v
            for x in v.values():
                result = find(x)
                if result: return result
        if isinstance(v, list):
            for x in v:
                result = find(x)
                if result: return result
    for rid in sorted(ids):
        code, receipt = get('/' + rid + '/publication'); p = find(receipt)
        assert code == 200 and receipt.get('existing') is True and p
        assert git('rev-parse', p['sourceCommit']+'^{tree}').decode().strip() == p['sourceTree']
        assert git('rev-parse', p['sourceRef']).decode().strip() == p['sourceCommit']
        git('cat-file', '-e', p['receiptRef'])
        rows.append(dict(requirementId=rid, httpStatus=code, existing=True,
                         **{k:p[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')}))
    ancestors = []
    for m in json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())['milestones']:
        p, _ = command(['git','merge-base','--is-ancestor',m['sourceCommit'],'73652e16adad837b62ed672d28e52b62a831ad07'])
        ancestors.append(dict(requirementId=m['id'], sourceCommit=m['sourceCommit'], exit=p.returncode))
    assert len(rows) == 28 and len(ancestors) == 22
    return dict(requirementsGetStatus=status, publications=rows, integrationAncestors=ancestors)

def main():
    p = argparse.ArgumentParser(); p.add_argument('--step', required=True, type=int, choices=range(1,6))
    p.add_argument('--checkpoint', default=CHECKPOINT); p.add_argument('--run-id', default=RUN_ID)
    args = p.parse_args(); assert args.checkpoint == CHECKPOINT
    from tools.m12 import acceptance
    try:
        getattr(acceptance, 'step'+str(args.step))(args)
    except BaseException:
        import traceback
        path=E/'driver-failures.json';rows=json.loads(path.read_text()) if path.exists() else []
        rows.append(dict(step=args.step,exit=1,observedAt=time.time(),
                         stderrExcerpt=redact(traceback.format_exc())[:300]))
        save(path,rows)
        raise

if __name__ == '__main__': main()
