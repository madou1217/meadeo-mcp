"""Provision only the named M18 private runtime; never start existing containers."""
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import tarfile
import tempfile
from tools.m18.run import ROOT,E,SSH,PY,cmd,remote,save,sha


def setup():
 f=E/'environment.json'
 if f.exists():
  prior=json.loads(f.read_text())
  if prior.get('revision')==2 and not prior.get('cleaned'):
   assert remote('test -d '+shlex.quote(prior['remote']),ok=False).returncode==0,'Recorded runtime no longer exists'
   return prior
 run='r2-'+secrets.token_hex(6);base='/home/model/meadeo-self/m18/'+run;rows=[]
 report=dict(revision=2,runId=run,remote=base,commands=rows)
 code="""import json,socket,subprocess,os
available=[]
for port in range(18977,19000):
 s=socket.socket()
 try:s.bind(('127.0.0.1',port));available.append(port)
 except OSError:pass
 finally:s.close()
print(json.dumps(dict(available=available,listeners=subprocess.check_output(['ss','-lntp']).decode(),containers=subprocess.check_output(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}}']).decode(),rootExists=os.path.exists(%r))))
"""%base
 before=json.loads(remote('python3 -c '+shlex.quote(code),rows).stdout);assert not before['rootExists'];report['baseline']=before
 report['ports']=before['available'][:2];assert len(report['ports'])==2
 remote('umask 077; mkdir -p '+shlex.quote(base)+'/runtime '+shlex.quote(base)+'/artifacts '+shlex.quote(base)+'/tools',rows)
 container='meadeo-m18-runtime-'+run
 try:
  image='sha256:87ea82f5c90be73eb88a37223c96294b907aa09db16f8e55f66faa2a0a7253f8'
  observed=json.loads(remote('sudo -n docker image inspect '+shlex.quote(image),rows).stdout)[0]
  assert observed['Id']==image
  report['historicalBuildImageDigest']=json.loads((ROOT/'evidence/m11/build-and-config-manifest.json').read_text())['image']['id']
  report['runtimeImageDigest']=image
  remote('sudo -n docker create --name '+container+' --entrypoint /bin/true '+shlex.quote(image),rows)
  remote('sudo -n docker cp '+container+':/usr/local/. - | tar -xf - -C '+shlex.quote(base)+'/runtime',rows,timeout=120)
 finally:remote('sudo -n docker rm '+container,rows,ok=False)
 py=base+'/runtime/bin/python3.13';report['python']=py;report['node']=base+'/runtime/bin/node'
 env='export LD_LIBRARY_PATH='+shlex.quote(base+'/runtime/lib')+'; export PATH='+shlex.quote(base+'/runtime/bin')+':$PATH; '
 report['shellEnvironment']=env
 code="import os,pathlib; r=pathlib.Path("+repr(base)+"); [(os.chmod(p,0o700 if p.is_dir() else 0o600)) for p in r.rglob('*') if not p.is_symlink()]; [(os.chmod(p,0o700)) for p in (r/'runtime/bin').iterdir() if not p.is_symlink()]"
 remote('python3 -c '+shlex.quote(code),rows)
 out=remote(env+shlex.quote(py)+" -B -c 'import sys,json,cryptography,websockets;print(json.dumps(dict(python=sys.version,crypto=cryptography.__version__,websockets=websockets.__version__)))'",rows)
 report['runtime']=json.loads(out.stdout)
 report['nodeVersion']=remote(env+shlex.quote(report['node'])+' --version',rows).stdout.strip();assert report['nodeVersion']=='v24.15.0'
 save(f,report)
 return report


def upload(env):
 archive=io.BytesIO()
 with tarfile.open(fileobj=archive,mode='w:gz') as t:
  for p in (E/'artifacts').rglob('*'):
   if p.is_file():t.add(p,arcname='artifacts/'+str(p.relative_to(E/'artifacts')))
  t.add(ROOT/'meadeo_mcp/lifecycle.py',arcname='tools/manager.py')
  t.add(ROOT/'tools/m18/probe.py',arcname='tools/probe.py')
 import subprocess
 p=subprocess.run(SSH+['umask 077; tar -xzf - -C '+shlex.quote(env['remote'])],input=archive.getvalue(),capture_output=True,timeout=60)
 row=dict(argv=['ssh','<approved-22008>','tar receive M18 artifacts and manager'],exit=p.returncode)
 if p.returncode:row['stderrExcerpt']=p.stderr.decode(errors='replace')[:300]
 env.setdefault('uploads',[]).append(row);save(E/'environment.json',env)
 if p.returncode:raise RuntimeError(row)
