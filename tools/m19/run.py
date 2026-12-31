"""M19 acceptance orchestration. All observations come from actual processes/HTTP."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
E = ROOT / 'evidence/m19'
PY = str(ROOT / 'runtime/m4-r3.HSCUEJiH/venv/bin/python')
NODE = '/Users/model/.nvm/versions/node/v24.15.0/bin/node'
CHECKPOINT = '75f8130acc5300a7c513418e06ab824865e4c24b'
ACCEPTED = 'fb77a7e256521549c135a4662bfd4866a92c9543'
os.environ['PATH'] = str(Path(NODE).parent) + ':' + os.environ['PATH']
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
os.umask(0o077)

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p, v):
    p = Path(p); p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    p.write_text(json.dumps(v, indent=2, ensure_ascii=False) + '\n'); p.chmod(0o600)
    register=E/'revision2-change-register.json'
    if register.exists() and p!=register and p.is_relative_to(E):
        data=json.loads(register.read_text());name=str(p.relative_to(ROOT))
        if name not in data['paths']:
            data['paths'].append(name);data['paths'].sort()
            register.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n');register.chmod(0o600)
def git(*a): return subprocess.check_output(['git', *a], cwd=ROOT)
def redact(s):
    from meadeo_mcp.lifecycle import redact as r
    return r(s)
def command(argv, *, timeout=60, env=None, cwd=ROOT, inp=None, ok=True):
    p = subprocess.run(list(map(str, argv)), cwd=cwd, env={**os.environ, **(env or {})},
                       input=inp, capture_output=True, text=True, timeout=timeout)
    row = dict(argv=list(map(str, argv)), exit=p.returncode, stderrExcerpt=redact(p.stderr)[:300])
    if p.returncode:
        f = E/'subprocess-failures.json'; rows = json.loads(f.read_text()) if f.exists() else []
        rows.append({**row, 'at':time.time()}); save(f, rows)
    if ok and p.returncode: raise RuntimeError(row)
    return p, row

def components():
    groups = {'server':list((ROOT/'meadeo_mcp/server').glob('*.py')),
              'agent':[ROOT/'meadeo_mcp'/n for n in ('agent.py','agent_protocol.py','process_protocol.py','process_output.py','file_tools.py','workspace_tools.py')],
              'bridge':[ROOT/'meadeo_mcp'/n for n in ('bridge.py','transport.py','cli.py','host_adapter.py','rpc.py')]}
    result = {}
    for name, paths in groups.items():
        rows = [dict(path=str(p.relative_to(ROOT)),sha256=sha(p)) for p in sorted(paths) if p.exists()]
        result[name] = dict(files=rows, sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
    return result

def provenance():
    rows=[]; mismatches=[]
    for line in git('ls-tree','-rz',CHECKPOINT).split(b'\0'):
        if not line: continue
        info,name=line.split(b'\t');mode,typ,blob=info.decode().split();name=name.decode();p=ROOT/name
        if not p.exists():mismatches.append(dict(path=name,reason='missing'));continue
        data=os.readlink(p).encode() if p.is_symlink() else p.read_bytes()
        actual=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        actualmode='120000' if p.is_symlink() else ('100755' if p.stat().st_mode&0o111 else '100644')
        if actual!=blob or actualmode!=mode:mismatches.append(dict(path=name,reason='content or mode'))
        rows.append(dict(path=name,blob=blob,mode=mode,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data)))
    names={r['path'] for r in rows}
    extra=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}-names
    # The exact initial gate was recorded before this revision's first edit.
    preflight=json.loads((E/'revision2-preflight.json').read_text())
    assert preflight['provenance']['checkpoint']==CHECKPOINT
    allowed={'tools/m19/run.py','evidence/m19/input-manifest.json','evidence/m19/matrix-baseline.json',
             'evidence/m19/inspector-package-lock.json','evidence/m19/subprocess-failures.json'}
    assert all(r['path'] in allowed for r in mismatches),mismatches
    assert extra <= allowed|{'evidence/m19/revision2-preflight.json'},sorted(extra)
    rows=json.loads((E/'input-manifest.json').read_text())
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
        cfg=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])
    def get(path):
        req=urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements'+path,
                                   headers={'Authorization':'Bearer '+cfg['managementKey']})
        with urllib.request.urlopen(req,timeout=15) as r:return r.status,json.loads(r.read(32*1024*1024))
    status,cards=get('');pubs=[]
    for rid in ('req_cf729594499aa773','req_b67a4c0cecdd4a8e','req_9a48f25a53633d63','req_510352db11a77525'):
        code,data=get('/'+rid+'/publication');found=[]
        def visit(v):
            if isinstance(v,dict):
                if v.get('sourceCommit'):found.append(v)
                for x in v.values():visit(x)
            elif isinstance(v,list):
                for x in v:visit(x)
        visit(data);assert code==200 and data.get('existing') is True and found
        p=found[0];commit=p['sourceCommit']
        assert git('rev-parse',commit+'^{tree}').decode().strip()==p['sourceTree']
        assert git('rev-parse',p['sourceRef']).decode().strip()==commit
        git('cat-file','-e',p['receiptRef'])
        pubs.append(dict(requirementId=rid,httpStatus=code,existing=True,**{k:p[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')}))
    ancestors=[]
    for m in json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())['milestones']:
        p,row=command(['git','merge-base','--is-ancestor',m['sourceCommit'],'73652e16adad837b62ed672d28e52b62a831ad07'])
        ancestors.append(dict(id=m['id'],sourceCommit=m['sourceCommit'],exit=p.returncode))
    assert len(ancestors)==22
    return dict(checkpoint=CHECKPOINT,acceptedCommit=ACCEPTED,inputCount=len(rows),mismatches=mismatches,extraPaths=sorted(extra),
                initialGateEvidence='evidence/m19/revision2-preflight.json',declaredStep1Changes=sorted(allowed|extra),
                acceptedDiff=git('diff','--name-status',ACCEPTED,CHECKPOINT).decode(),sharedHead=git('rev-parse','HEAD').decode().strip(),
                indexSha256=sha(ROOT/'.git/index'),requirementsGetStatus=status,publications=pubs,integrationAncestors=ancestors)

def step1():
    report=dict(requirementId='req_26f7028b2dfa4835',revision=2,runId='m19-r2-'+os.urandom(6).hex(),passed=False)
    try:
        report['provenance']=provenance();report['initialComponents']=components()
        previous=json.loads((E/'matrix-baseline.json').read_text())
        if previous.get('revision')==2:
            report['previousAttempt']=previous
            for name in previous.get('toolDirectories',[]):
                p=Path(name);assert p.parent==Path('/tmp') and p.name.startswith(('m19-inspector-','m19-npm-cache-'))
                shutil.rmtree(p,ignore_errors=True)
        install=Path(tempfile.mkdtemp(prefix='m19-inspector-',dir='/tmp'));cache=Path(tempfile.mkdtemp(prefix='m19-npm-cache-',dir='/tmp'))
        report['toolDirectories']=[str(install),str(cache)]
        env={'npm_config_cache':str(cache)};report['commands']=[]
        p,row=command(['npm','view','@modelcontextprotocol/inspector@2.21.0','version','dist.integrity','engines','--json'],env=env,timeout=60)
        report['commands'].append(row);meta=json.loads(p.stdout);assert meta['version']=='2.21.0';report['registry']=meta
        shutil.copyfile(E/'inspector-package.json',install/'package.json')
        lock=json.loads((E/'inspector-package-lock.json').read_text())
        oldkeys=list(lock['packages'])
        normalized={('node_modules/'+k.split('node_modules/',1)[1] if k else ''):v for k,v in lock['packages'].items()}
        assert len(normalized)==len(lock['packages'])
        lock['packages']=normalized
        report['lockPathNormalization']=dict(oldKeys=oldkeys,newKeys=list(normalized),versionsAndIntegrityUnchanged=True,
                                            reason='Historical --prefix lock retained private temporary path prefixes; package entries preserved verbatim.')
        save(E/'inspector-package-lock.json',lock)
        shutil.copyfile(E/'inspector-package-lock.json',install/'package-lock.json')
        locked=sha(install/'package-lock.json')
        p,row=command(['npm','ci'],cwd=install,env=env,timeout=240)
        report['commands'].append(row)
        assert sha(install/'package-lock.json')==locked
        pkg=install/'node_modules/@modelcontextprotocol/inspector';info=json.loads((pkg/'package.json').read_text())
        entry=pkg/next(iter(info['bin'].values()));assert entry.is_file()
        report['inspector']=dict(version=info['version'],packagePath=str(pkg),entry=str(entry),bin=info['bin'],lockSha256=sha(install/'package-lock.json'))
        report['inspector']['engines']=info.get('engines')
        report['inspector']['clientVersion']=json.loads((install/'node_modules/@modelcontextprotocol/client/package.json').read_text())['version']
        report['inspector']['nodeVersion']=command([NODE,'--version'])[0].stdout.strip()
        report['inspector']['engineLimitation']='Mandated Node v24.15.0 is below declared Inspector supported range; retain actual execution results and npm warnings.'
        report['installationStderrExcerpt']=redact(p.stderr)[:300]
        for name,args in [('inspector-help',['--help']),('inspector-cli-help',['--cli','--help'])]:
            p,row=command([NODE,entry,*args],env=env,ok=False,timeout=30);report['commands'].append(row)
            save(E/(name+'.json'),dict(**row,stdout=redact(p.stdout),stderr=redact(p.stderr)))
        p,row=command([PY,'-B','-c',"import importlib.metadata as m,json;print(json.dumps({k:m.version(k) for k in ('mcp','mcp-types','cryptography','websockets')}))"])
        report['pythonPackages']=json.loads(p.stdout)
        p,row=command(['codex','--version']);report['codexVersion']=p.stdout.strip()
        report['protocols']=dict(modern='2026-07-28',localAuthenticatedHandshakes=['2025-03-26','2025-11-25'],legacyHttpSSE='not_verified; old handshake does not imply legacy SSE transport')
        report['matrix']=[dict(client=c,transport=t,status='pending',auth='OAuth bearer; M16 signed context for private tools') for c,t in [('Inspector-HTTP','Streamable HTTP'),('Inspector-stdio-bridge','stdio -> Streamable HTTP'),('local Codex','Streamable HTTP')]]
        report['matrix'].append(dict(client='chatgpt.com',transport='public HTTPS remote MCP',status='manual_required',verificationStatus='not_verified',reason='User interaction and production endpoint outside isolated acceptance'))
        report['passed']=True
    finally: save(E/'matrix-baseline.json',report)
    print(json.dumps(dict(passed=report['passed'],inspector=report.get('inspector'),inputCount=report.get('provenance',{}).get('inputCount'))))

def main():
    a=argparse.ArgumentParser();a.add_argument('--step',type=int,required=True);args=a.parse_args()
    if args.step==1:return step1()
    from tools.m19 import acceptance
    return getattr(acceptance,'step'+str(args.step))()
if __name__=='__main__':main()
