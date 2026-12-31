"""Dedicated Linux server/issuer and loopback SSH forwarding to a real Mac agent."""
from contextlib import closing
import json, os, shlex, shutil, socket, subprocess, tarfile, time
from pathlib import Path
from tools.m10.acceptance import Stack,ROOT,PY
from tools.m16.harness import save_json,wait_http
SSH=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-p','22008','model@www.desired.cn']
REMOTE='/home/model/meadeo-self/req_0c3ec4d03247f11e-r1'
NODE='/home/model/.ai_home/pkg/1.0.16-linux-x64-d9b60b69/runtime/bin/node'

class RemoteStack(Stack):
 def __init__(self,label):
  super().__init__(label);self.remote=REMOTE+'/run-'+self.tag;self.remote_started=False
  # Choose the same unused loopback ports at both ends; never attach to an occupied listener.
  check="import socket,json\nr=[]\nfor p in range(18977,18997,2):\n try:\n  a=socket.socket();b=socket.socket();a.bind(('127.0.0.1',p));b.bind(('127.0.0.1',p+1));r.append(p)\n except OSError:pass\n finally:a.close();b.close()\nprint(json.dumps(r))"
  r=self.ssh('port-preflight',['python3','-c',check]);remote_ports=json.loads(r.stdout)
  chosen=None
  for p in remote_ports:
   try:
    with closing(socket.socket()) as a,closing(socket.socket()) as b:a.bind(('127.0.0.1',p));b.bind(('127.0.0.1',p+1))
    chosen=p;break
   except OSError:continue
  if chosen is None:raise RuntimeError('No dedicated common loopback port pair')
  self.base='http://127.0.0.1:'+str(chosen);self.issuer='http://127.0.0.1:'+str(chosen+1)
  self.summary.update(base=self.base,issuer=self.issuer,topology='Linux-22008-server-issuer -> SSH-loopback -> real-Mac-agent',ports=[chosen,chosen+1],remoteRoot=self.remote)
  save_json(self.live/'server/server.json',{'schemaVersion':1,'port':chosen,'issuer':self.issuer})
 def ssh(self,label,args,**kw):
  return self.run(label,[*SSH,shlex.join([str(x) for x in args])],**kw)
 def deploy(self):
  archive=self.live/'deploy.tar.gz'
  with tarfile.open(archive,'w:gz') as tf:
   for p in sorted((ROOT/'meadeo_mcp').rglob('*.py')):tf.add(p,arcname='src/'+str(p.relative_to(ROOT)),recursive=False)
   for name in ('server','issuer'):
    for p in (self.live/name).rglob('*'):
     if p.is_file():tf.add(p,arcname=str(p.relative_to(self.live)),recursive=False)
   for name in ('issuer.mjs','storage.py','direct-tls.mjs','registration.mjs'):tf.add(self.live/'deps'/name,arcname='deps/'+name)
   tf.add(ROOT/'runtime/m3-deps/node_modules',arcname='deps/node_modules')
  self.ssh('remote-run-mkdir',['mkdir','-m','700',self.remote])
  self.run('remote-copy',['scp','-o','BatchMode=yes','-o','ConnectTimeout=8','-P','22008',archive,'model@www.desired.cn:'+self.remote+'/deploy.tar.gz'],timeout=90)
  self.ssh('remote-extract',['tar','xzf',self.remote+'/deploy.tar.gz','-C',self.remote],timeout=60)
  self.ssh('remote-modes',['python3','-c',"import pathlib,os; r=pathlib.Path("+repr(self.remote)+"); [(p.chmod(0o700) if p.is_dir() else p.chmod(0o600)) for n in ('server','issuer') for p in [r/n,*list((r/n).rglob('*'))]]"])
  p=int(self.base.rsplit(':',1)[1]);forward=[*SSH[:-1],'-o','ExitOnForwardFailure=yes','-N','-L',f'127.0.0.1:{p}:127.0.0.1:{p}','-L',f'127.0.0.1:{p+1}:127.0.0.1:{p+1}',SSH[-1]]
  self.tunnel=self.start('ssh-forward',forward,self.live/'ssh-forward.log')
  time.sleep(.3);assert self.tunnel.poll() is None
  archive.unlink();self.remote_started=True
 def remote_process(self,label,args):
  pidfile=self.remote+'/'+label+'.pid';script='umask 077; echo $$ > '+shlex.quote(pidfile)+'; cd '+shlex.quote(self.remote+'/src')+'; exec '+shlex.join([str(x) for x in args])
  return self.start(label,[*SSH,script],self.live/(label+'.log'))
 def start_issuer(self):
  self.deploy()
  self.issuer_proc=self.remote_process('issuer',['env','PATH='+REMOTE+'/venv/bin:'+str(Path(NODE).parent)+':/usr/bin:/bin',NODE,self.remote+'/deps/issuer.mjs',self.remote+'/issuer/issuer-v1.json'])
  wait_http(self.issuer+'/.well-known/openid-configuration',self.issuer_proc,timeout=30)
 def start_server(self):
  self.server_proc=self.remote_process('server',[REMOTE+'/venv/bin/python','-B','-m','meadeo_mcp','--home',self.remote+'/server','server','serve'])
  wait_http(self.base+'/readyz',self.server_proc,timeout=30)
 def db_query(self,sql,params=()):
  code="import sqlite3,json; d=sqlite3.connect('file:"+self.remote+"/server/server.sqlite3?mode=ro',uri=True,timeout=3);d.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in d.execute("+repr(sql)+","+repr(tuple(params))+ ")]))"
  return json.loads(self.ssh('remote-readonly-query',['python3','-c',code],record=False).stdout)
 def close(self):
  if hasattr(self,'agent_proc'):self.stop(self.agent_proc)
  if self.remote_started:
   code='''import os,pathlib,signal,time,json,socket
root=pathlib.Path(ROOT)
rows=[]
for role in ('server','issuer'):
 p=root/(role+'.pid')
 if not p.exists():continue
 pid=int(p.read_text());cmd=pathlib.Path('/proc')/str(pid)/'cmdline'
 owned=cmd.exists() and str(root).encode() in cmd.read_bytes()
 if owned:os.kill(pid,signal.SIGTERM)
 rows.append({'role':role,'pid':pid,'ownedBeforeStop':owned})
for _ in range(80):
 if not any((pathlib.Path('/proc')/str(r['pid'])/'cmdline').exists() and str(root).encode() in (pathlib.Path('/proc')/str(r['pid'])/'cmdline').read_bytes() for r in rows):break
 time.sleep(.1)
for r in rows:
 p=pathlib.Path('/proc')/str(r['pid'])/'cmdline'
 r['exited']=not p.exists() or str(root).encode() not in p.read_bytes()
print(json.dumps(rows))
'''.replace('ROOT',repr(self.remote))
   r=self.ssh('remote-process-cleanup',['python3','-c',code],ok=False,timeout=15)
   self.summary['remoteCleanup']={'exit':r.returncode,'processes':json.loads(r.stdout) if r.returncode==0 else []}
   if r.returncode==0 and all(p['exited'] for p in self.summary['remoteCleanup']['processes']):self.ssh('remote-run-remove',['rm','-rf','--',self.remote])
  super().close()
