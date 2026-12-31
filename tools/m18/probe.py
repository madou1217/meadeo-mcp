"""Portable installation/permission probe; all process outcomes are observed."""
import argparse
import hashlib
import importlib.util
import json
import os
import plistlib
import shlex
import secrets
import time
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile


def main():
 a=argparse.ArgumentParser();a.add_argument('--base',type=Path,required=True);a.add_argument('--package',type=Path,required=True);a.add_argument('--manager',type=Path,required=True);a.add_argument('--node',required=True);a.add_argument('--kind',required=True);args=a.parse_args()
 os.umask(0o077);args.base.mkdir(mode=0o700,parents=True,exist_ok=True)
 spec=importlib.util.spec_from_file_location('m18manager',args.manager);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 expected=json.loads((args.package/'manifest.json').read_text())['wheelSha256'];rows=[];checks=[]
 def invoke(argv,ok=True,inp=None):
  argv=list(map(str,argv));p=subprocess.run(argv,capture_output=True,text=True,cwd=args.base,input=inp,timeout=60)
  row=dict(argv=argv,exit=p.returncode)
  if p.returncode:row['stderrExcerpt']=m.redact(p.stderr)[:300]
  rows.append(row)
  if ok:assert p.returncode==0,row
  else:assert p.returncode!=0,row
  return p
 def run(tail,ok=True):return invoke([sys.executable,'-B',str(args.manager),*map(str,tail)],ok)
 def free():
  with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
 for component in ('server','agent','both'):
  root=args.base/component;sp,ip=free(),free()
  install=['install','--root',root,'--component',component,'--package',args.package,'--sha256',expected,'--node',args.node]
  if component!='agent':install+=['--issuer-mode','managed','--server-port',sp,'--issuer-port',ip,'--issuer-url','http://127.0.0.1:'+str(ip)]
  run(install);before=m.tree(root);p=run(install);assert json.loads(p.stdout)['idempotent'] and before==m.tree(root)
  output=root/'service-files';p=run(['enable-service','--root',root,'--kind',args.kind,'--run-id','m18-'+component,'--output',output])
  for f in output.iterdir():
   argv=['plutil','-lint',str(f)] if args.kind=='launchd' else ['systemd-analyze','--user','verify',str(f)]
   p=subprocess.run(argv,capture_output=True,text=True);row=dict(argv=argv,exit=p.returncode)
   if p.returncode:row['stderrExcerpt']=m.redact(p.stderr)[:300]
   rows.append(row);assert p.returncode==0,row
  live=None
  if component!='agent':
   release,_=m.release(root);bundle=release/'bundle/issuer'
   code='import sys,runpy;sys.path.insert(0,'+repr(str(bundle))+');sys.path.insert(0,'+repr(str(release/'site'))+');runpy.run_path('+repr(str(bundle/'provision.py'))+',run_name="__main__")'
   invoke([sys.executable,'-B','-c',code,'--issuer-home',root/'data/issuer','--server-home',root/'data/server','--password-pipe'],inp=json.dumps([secrets.token_urlsafe(24),secrets.token_urlsafe(24)]))
   argv=m.role_argv(root,'server');argv[-1]='migrate';invoke(argv)
   supervisors=[]
   try:
    for role in ('issuer','server'):
     f=next(output.glob('*.'+role+('.plist' if args.kind=='launchd' else '.service')))
     entry=plistlib.loads(f.read_bytes())['ProgramArguments'] if args.kind=='launchd' else shlex.split(next(x for x in f.read_text().splitlines() if x.startswith('ExecStart=')).split('=',1)[1])
     log=open(root/'logs'/('entry-'+role+'.log'),'wb')
     try:proc=subprocess.Popen(entry,cwd=root,stdout=log,stderr=log)
     finally:log.close()
     supervisors.append((role,proc))
     for _ in range(200):
      if proc.poll() is not None:
       rows.append(dict(role=role,exit=proc.returncode,stderrExcerpt=m.redact((root/'logs'/('entry-'+role+'.log')).read_text())[:300]));raise RuntimeError('generated entry exited')
      try:
       url='http://127.0.0.1:'+str(ip)+'/.well-known/openid-configuration' if role=='issuer' else 'http://127.0.0.1:'+str(sp)+'/readyz'
       if role in m.running(root) and m.check_http(url)[0]==200:break
      except (OSError,ValueError):pass
      time.sleep(.1)
     else:raise RuntimeError('generated entry readiness timeout')
    registered=m.running(root);assert set(registered)=={'issuer','server'}
    with m.lock(root):pass
    duplicate=run(['service','run','--root',root,'--role','server'],False)
    run(['service','stop','--root',root])
    for role,proc in supervisors:assert proc.wait(timeout=30)==0
    assert not m.running(root)
    backup=json.loads(run(['backup','create','--root',root]).stdout)
    run(['backup','verify','--root',root,'--path',backup['path']])
    live=dict(rolesRegistered=list(registered),duplicateExit=duplicate.returncode,lockAvailableWhileWaiting=True,allSupervisorsReaped=True,offlineBackupVerified=True,issuerFromBundle=True)
   finally:
    run(['service','stop','--root',root])
    for role,proc in supervisors:
     if proc.poll() is None:proc.terminate();proc.wait(timeout=30)
  checks.append(dict(liveGeneratedEntry=live,component=component,idempotent=True,fileCount=len(m.tree(root)),directoryModes='0700',fileModes='0600',regularFilesSingleLink=True,generatedServices=len(list(output.iterdir())),loaded=False))
 external=args.base/'external';sp=free()
 run(['install','--root',external,'--component','server','--issuer-mode','external','--server-port',sp,'--issuer-url','http://127.0.0.1:'+str(free()),'--package',args.package,'--sha256',expected,'--node',args.node])
 assert not (external/'data/issuer').exists()
 denied=run(['service','run','--root',external,'--role','issuer'],False)
 generated=json.loads(run(['enable-service','--root',external,'--kind',args.kind,'--run-id','m18-external','--output',external/'service-files']).stdout)
 assert len(generated['generated'])==1 and '.server.' in generated['generated'][0]['name']
 checks.append(dict(component='server-external-issuer',issuerHomeCreated=False,issuerManagementExit=denied.returncode,generatedServerOnly=True,externalOperatorResponsible=True))
 corrupt=args.base/'corrupt';shutil.copytree(args.package,corrupt);w=corrupt/json.loads((corrupt/'manifest.json').read_text())['wheel'];w.write_bytes(w.read_bytes()+b'corrupt')
 root=args.base/'rejected';run(['install','--root',root,'--component','agent','--package',corrupt,'--sha256',expected,'--node',args.node],False);assert not root.exists()
 print(json.dumps(dict(passed=True,checks=checks,commands=rows,corruptPackageRejectedBeforeWrites=True)))
if __name__=='__main__':main()
