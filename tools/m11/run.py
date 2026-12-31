"""M11 isolated deployment driver. Evidence is observed, never synthesized."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
EVIDENCE = ROOT / 'evidence/m11'
CHECKPOINT = 'a403b83caccb67295a9c95c9f5cddf5e66d6f5db'
SSH = ['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-p','22008','model@www.desired.cn']
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
os.environ['PATH'] = '/Users/model/.nvm/versions/node/v24.15.0/bin:' + os.environ['PATH']
os.umask(0o077)

def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def save(path, value):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n'); path.chmod(0o600)
def git(*args): return subprocess.check_output(['git', *args], cwd=ROOT)
def redact(text):
    text = re.sub(r'(?i)(authorization|cookie|set-cookie)\s*[:=][^\n]*', r'\1: <removed>', text)
    text = re.sub(r'https?://[^\s"<>]*(?:interaction|auth\?|callback\?)[^\s"<>]*', '<private-url>', text)
    return re.sub(r'(?i)(bearer\s+|(?:access_token|refresh_token|client_secret|password)["\s:=]+)[^\s",}]+',r'\1<removed>',text)
def command(argv, *, timeout=60, inp=None, cwd=ROOT, ok=True, rows=None, label=None):
    p = subprocess.run([str(x) for x in argv], input=inp, capture_output=True, text=True,
        cwd=cwd, timeout=timeout, env=os.environ)
    row = dict(label=label or str(argv[0]), exit=p.returncode,
        stdoutBytes=len(p.stdout.encode()), stderrBytes=len(p.stderr.encode()))
    if p.returncode: row['stderrExcerpt'] = redact(p.stderr)[:300]
    if rows is not None: rows.append(row)
    if ok and p.returncode: raise RuntimeError(str(row))
    return p

def preflight(args):
    EVIDENCE.mkdir(parents=True, exist_ok=True, mode=0o700)
    rows=[]; mismatch=[]
    for line in git('ls-tree','-rz',args.checkpoint).split(b'\0'):
        if not line: continue
        info, name = line.split(b'\t'); mode, typ, blob = info.decode().split(); name=name.decode(); p=ROOT/name
        if not p.is_file() or p.is_symlink(): mismatch.append(name); continue
        data=p.read_bytes(); actual=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        actualmode='100755' if p.stat().st_mode&0o111 else '100644'
        if actual!=blob or actualmode!=mode: mismatch.append(name)
        rows.append(dict(path=name, blob=blob, mode=mode, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
    names={r['path'] for r in rows}
    extra=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}-names
    unexpected=sorted(n for n in extra if not n.startswith(('tools/m11/','evidence/m11/')))
    if mismatch or unexpected: raise RuntimeError(dict(mismatches=mismatch, unexpected=unexpected))
    save(EVIDENCE/'input-manifest.json',rows)
    result=dict(requirementId='req_cf729594499aa773', revision=1, runId=args.run or time.strftime('%Y%m%dT%H%M%S')+'-'+secrets.token_hex(3),
        checkpoint=args.checkpoint, inputTree=git('rev-parse',args.checkpoint+'^{tree}').decode().strip(),
        accepted='918d2d5735cc1921a8402d82e99cf4349600299c',
        acceptedDiff=git('diff','--name-status',args.checkpoint,'918d2d5735cc1921a8402d82e99cf4349600299c').decode(),
        inputCount=len(rows), mismatches=mismatch, unexpected=unexpected,
        sharedHead=git('rev-parse','HEAD').decode().strip(), indexSha256=sha(ROOT/'.git/index'),
        project='meadeo-self', remoteRoot='/home/model/meadeo-self/m11', commands=[],
        identity=dict(source='native workflow receipt; no provider call or account switch performed', observedReceiptAvailableToDriver=False))
    result['local']={}
    for name,argv in [('disk',['df','-h',str(ROOT)]),('memory',['vm_stat']),('listeners',['lsof','-nP','-iTCP','-sTCP:LISTEN']),
                       ('docker',['sh','-c','command -v docker >/dev/null && docker info --format "{{.ServerVersion}}"'])]:
        p=command(argv,ok=False,rows=result['commands']); result['local'][name]=dict(exit=p.returncode, output=redact(p.stdout))
    ingress=Path('/Users/model/.cloudflared/proxy-meadeo.yml')
    raw=ingress.read_text();result['productionIngress']=dict(path=str(ingress),sha256=sha(ingress),
        ingressText=raw.split('ingress:',1)[1],privateHeaderOmitted=True)
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
        key=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])['managementKey']
    def get(suffix):
        req=urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements'+suffix,headers={'Authorization':'Bearer '+key})
        with urllib.request.urlopen(req,timeout=20) as response:return response.status,json.loads(response.read(32*1024*1024))
    status,_=get('');result['requirementsGetStatus']=status
    upstream=json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())
    ids=set(re.findall(r'req_[0-9a-f]{16}',json.dumps(upstream['milestones'])))
    ids.update(('req_510352db11a77525','req_0c3ec4d03247f11e','req_c4eacb8385fa13bf'))
    publications=[]
    for rid in sorted(ids):
        code,data=get('/'+rid+'/publication');found=[]; existing=[]
        def visit(x):
            if isinstance(x,dict):
                if x.get('sourceCommit'):found.append(x)
                if 'existing' in x:existing.append(x['existing'])
                for v in x.values():visit(v)
            elif isinstance(x,list):
                for v in x:visit(v)
        visit(data)
        assert code==200 and found and True in existing,(rid,code)
        p=found[0];commit=p['sourceCommit']
        assert git('rev-parse',commit+'^{tree}').decode().strip()==p['sourceTree']
        assert git('rev-parse',p['sourceRef']).decode().strip()==commit
        git('cat-file','-e',p['receiptRef'])
        ancestor=None
        if rid not in ('req_510352db11a77525','req_0c3ec4d03247f11e','req_c4eacb8385fa13bf'):
            ancestor=command(['git','merge-base','--is-ancestor',commit,'73652e16adad837b62ed672d28e52b62a831ad07']).returncode
        publications.append(dict(requirementId=rid,httpStatus=code,existing=True,integrationAncestorExit=ancestor,
            **{k:p[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')}))
    result['publications']=publications
    code="""import json,os,socket,subprocess
def run(a):
 p=subprocess.run(a,capture_output=True,text=True,timeout=20);return dict(exit=p.returncode,output=p.stdout,stderrExcerpt=p.stderr[:300] if p.returncode else '')
available=[]
for port in range(18977,19000):
 s=socket.socket()
 try:s.bind(('127.0.0.1',port));available.append(port)
 except OSError:pass
 finally:s.close()
print(json.dumps(dict(uname=run(['uname','-a']),disk=run(['df','-h','/home/model']),memory=run(['free','-m']),listeners=run(['ss','-lntp']),containers=run(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}} {{.Ports}}']),compose=run(['sudo','-n','docker','compose','version']),projects=run(['sudo','-n','docker','compose','ls','--format','json']),availablePorts=available,m11Exists=os.path.exists('/home/model/meadeo-self/m11'))))
"""
    import shlex
    p=command(SSH+['python3 -c '+shlex.quote(code)],rows=result['commands'])
    result['remote']=json.loads(p.stdout);ports=result['remote']['availablePorts'];assert len(ports)>=2
    result['ports']=dict(remoteServer=ports[0],remoteIssuer=ports[1],local='allocated per run via IPv4 loopback port 0')
    assert not any(p.get('Name')=='meadeo-self' for p in json.loads(result['remote']['projects']['output'])), 'Existing project needs ownership review'
    assert not result['remote']['m11Exists'], 'Existing remote m11 directory needs ownership review'
    result['passed']=True
    save(EVIDENCE/'preflight-inventory.json',result)
    print(json.dumps(dict(passed=True,inputCount=len(rows),publications=len(publications),runId=result['runId'],ports=result['ports'])))

def main():
    a=argparse.ArgumentParser();a.add_argument('--step',type=int,choices=range(1,6),required=True)
    a.add_argument('--run');a.add_argument('--checkpoint',default=CHECKPOINT);args=a.parse_args()
    if args.step==1:return preflight(args)
    from tools.m11 import delivery
    return getattr(delivery,'step'+str(args.step))(args)

if __name__=='__main__':main()
