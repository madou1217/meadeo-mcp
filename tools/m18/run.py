"""M18 real bundle construction and acceptance entry. Never writes tests/."""
from __future__ import annotations
import argparse
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
E=ROOT/'evidence/m18'
CHECKPOINT='0e8262d6d741e3db3f6cad30c96252d4f1be407a'
PREVIOUS='4ed66f9c59d073ce95ca2d1328f89e0555b106ea'
PY=str(ROOT/'runtime/m4-r3.HSCUEJiH/venv/bin/python')
NODE='/Users/model/.nvm/versions/node/v24.15.0/bin/node'
SSH=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-p','22008','model@www.desired.cn']
os.environ['PYTHONDONTWRITEBYTECODE']='1'
os.environ['PATH']=str(Path(NODE).parent)+':'+os.environ['PATH']
os.umask(0o077)

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p,v):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700);p.write_text(json.dumps(v,indent=2,ensure_ascii=False)+'\n');p.chmod(0o600)
def redact(t):
 from meadeo_mcp.lifecycle import redact as r
 return r(t)
def cmd(argv,rows=None,*,cwd=ROOT,inp=None,timeout=60,ok=True):
 p=subprocess.run([str(x) for x in argv],capture_output=True,text=True,input=inp,cwd=cwd,timeout=timeout)
 row=dict(argv=[str(x) for x in argv],exit=p.returncode,stderrBytes=len(p.stderr.encode()))
 if p.returncode:
  row['stderrExcerpt']=redact(p.stderr)[:300]
  row['stderrTail']=redact(p.stderr)[-300:]
  ledger=E/'subprocess-failures-r2.json'
  previous=json.loads(ledger.read_text()) if ledger.exists() else []
  previous.append({**row,'argv':[redact(x) for x in row['argv']],'observedAt':time.time()});save(ledger,previous)
 if rows is not None:rows.append(row)
 if ok and p.returncode:raise RuntimeError(str(row))
 return p
def remote(code,rows=None,**kw):return cmd(SSH+[code],rows,**kw)
def git(*a):return subprocess.check_output(['git',*a],cwd=ROOT)
def fields(p):return dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=p.stat().st_size)

def build(args):
 report=dict(passed=False,revision=2,checkpoint=args.checkpoint,previousCommit=args.previous,candidateCommit=None,commands=[])
 live=Path(tempfile.mkdtemp(prefix='m18-build-',dir=ROOT/'runtime'))
 try:
  base=live/'previous';base.mkdir(mode=0o700)
  arc=git('archive',args.previous)
  with tarfile.open(fileobj=io.BytesIO(arc)) as t:t.extractall(base,filter='data')
  from tools.m11.delivery import export
  target=live/'target';target.mkdir(mode=0o700);inputs=export(target)
  save(E/'target-source-manifest.json',inputs)
  cmd(['uv','venv','--python','/opt/homebrew/opt/python@3.13/bin/python3.13',live/'buildenv'],report['commands'])
  cmd(['uv','pip','install','--python',live/'buildenv/bin/python','--require-hashes','-r',ROOT/'deploy/m11/build-requirements.txt'],report['commands'])
  os.environ['PATH']=str(live/'buildenv/bin')+':'+os.environ['PATH']
  report['packages']=[]
  for label,src,version,schema in [('previous',base,'0.2.0a3',21),('target',target,'0.2.0a4',22)]:
   out=E/'artifacts'/label
   if out.exists():shutil.rmtree(out) # only this driver's generated bundle
   out.mkdir(mode=0o700,parents=True)
   cmd([live/'buildenv/bin/python','-B','-c','import uv_build;uv_build.build_wheel('+repr(str(out))+')'],report['commands'],cwd=src)
   wheel=next(out.glob('*.whl'))
   issuer=out/'issuer';issuer.mkdir(mode=0o700)
   for p in (src/'deploy/m3-issuer').iterdir():
    if p.is_file() and p.suffix in ('.py','.mjs','.json'):shutil.copyfile(p,issuer/p.name)
   lock=json.loads((issuer/'package-lock.json').read_text())
   for name,meta in lock['packages'].items():
    if not name or meta.get('dev'):continue
    origin=ROOT/'runtime/m3-deps'/name
    assert json.loads((origin/'package.json').read_text())['version']==meta['version'],name
    for p in origin.rglob('*'):
     if 'node_modules' in p.relative_to(origin).parts:continue
     if p.is_file() and not p.is_symlink():
      dst=issuer/name/p.relative_to(origin);dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(p,dst)
   for name in ('locks/m0/sdk.txt','locks/m4/websockets.txt'):
    p=out/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(src/name,p)
   files=[]
   for p in sorted(out.rglob('*')):
    p.chmod(0o700 if p.is_dir() else 0o600)
    if p.is_file():files.append(dict(path=str(p.relative_to(out)),sha256=sha(p),bytes=p.stat().st_size))
   with zipfile.ZipFile(wheel) as z:
    expanded=sum(n.file_size for n in z.infolist())
    modules={n:hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.endswith('.py')}
    rec=next(n for n in z.namelist() if n.endswith('/RECORD'))
    for name,digest,size in csv.reader(io.StringIO(z.read(rec).decode())):
     if digest:assert digest=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(z.read(name)).digest()).rstrip(b'=').decode()
   requirements=dict(re.findall(r'^([A-Za-z0-9_.-]+)==([^\s\\]+)', '\n'.join((src/n).read_text() for n in ('locks/m0/sdk.txt','locks/m4/websockets.txt')),re.M))
   # Both supported targets are CPython POSIX. These two locked distributions
   # have explicit emscripten/win32-only markers and must not be required there.
   assert "httpx2-jsfetch==1.0 ; sys_platform == 'emscripten'" in (src/'locks/m0/sdk.txt').read_text()
   assert "pywin32==312 ; sys_platform == 'win32'" in (src/'locks/m0/sdk.txt').read_text()
   requirements.pop('httpx2-jsfetch');requirements.pop('pywin32')
   manifest=dict(format=1,version=version,schema=schema,wheel=wheel.name,wheelSha256=sha(wheel),files=files,expandedBytes=expanded+sum(f['bytes'] for f in files),dependencies=requirements,
    sourceCommit=args.previous if label=='previous' else None,inputCheckpoint=args.checkpoint,
    candidateSourceManifest=sha(E/'target-source-manifest.json') if label=='target' else None,
    platforms=['macOS-arm64','Linux-x86_64'],excludedByLockMarkers={'httpx2-jsfetch':'emscripten only','pywin32':'win32 only'},agentCapabilities='Mac native agent; Linux installed files only, functional calls use a Mac agent',
    python='>=3.13,<3.14',node='24.15.0',migration=dict(fromSchemas=[21] if schema==22 else [],toSchema=schema,downMigration=False,restore='verified offline server+issuer+agent snapshot'),
    issuerData='managed issuer belongs exclusively to this root; external issuer remains operator-owned',pythonModules=modules)
   save(out/'manifest.json',manifest)
   report['packages'].append(dict(label=label,manifest=fields(out/'manifest.json'),wheel=fields(wheel),version=version,schema=schema,pythonModules=modules,recordVerified=True))
  a,b=report['packages'];assert a['wheel']['sha256']!=b['wheel']['sha256']
  delta=sorted(n for n in set(a['pythonModules'])|set(b['pythonModules']) if a['pythonModules'].get(n)!=b['pythonModules'].get(n))
  assert 'meadeo_mcp/lifecycle.py' in delta and 'meadeo_mcp/server/store.py' in delta and 'meadeo_mcp/server/maintenance.py' in delta
  report['differentPythonFiles']=delta;report['nonVersionOnlyChange']=True
  report['embeddedManifest']=dict(previous='original wheel unchanged: no embedded lifecycle manifest',target='meadeo_mcp/release_manifest.json; schema22 and maintenance/recovery contract')
  report['candidateSourceManifest']=fields(E/'target-source-manifest.json')
  shutil.copyfile(ROOT/'meadeo_mcp/lifecycle.py',E/'artifacts/manager.py');(E/'artifacts/manager.py').chmod(0o600)
  shutil.copyfile(ROOT/'deploy/m18/README.md',E/'artifacts/operator-guide.md');(E/'artifacts/operator-guide.md').chmod(0o600)
  report['standaloneManager']=fields(E/'artifacts/manager.py');report['operatorGuide']=fields(E/'artifacts/operator-guide.md')
  ancestors=[]
  for m in json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())['milestones']:
   p=cmd(['git','merge-base','--is-ancestor',m['sourceCommit'],'73652e16adad837b62ed672d28e52b62a831ad07'],report['commands']);ancestors.append(dict(id=m['id'],sourceCommit=m['sourceCommit'],exit=p.returncode))
  report['integrationAncestors']=ancestors;assert len(ancestors)==22
  report['passed']=True
 except BaseException as ex:
  report['error']=redact(str(ex))[:1000];raise
 finally:
  shutil.rmtree(live);report['buildTemporaryRemoved']=not live.exists();save(E/'packages-manifest.json',report)
 print(json.dumps(dict(passed=report['passed'],report='evidence/m18/packages-manifest.json',differentPythonFiles=report.get('differentPythonFiles'))))


def main():
 a=argparse.ArgumentParser();a.add_argument('--step',required=True,type=int);a.add_argument('--checkpoint',default=CHECKPOINT);a.add_argument('--previous',default=PREVIOUS);args=a.parse_args()
 if args.step==1:return build(args)
 from tools.m18 import acceptance
 return getattr(acceptance,'step'+str(args.step))(args)
if __name__=='__main__':main()
