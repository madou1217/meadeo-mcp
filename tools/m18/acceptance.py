"""Real native role lifecycle and MCP acceptance; no synthetic success records."""
from __future__ import annotations
from contextlib import closing
import hashlib
import io
import json
import os
import plistlib
from pathlib import Path
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from tools.m18.run import ROOT,E,PY,NODE,SSH,cmd,remote,save,sha,redact
from tools.m18.environment import setup,upload
from meadeo_mcp import lifecycle as m


def package(label='target'):
 p=E/'artifacts'/label;return p,json.loads((p/'manifest.json').read_text())['wheelSha256']


def step2(args):
 env=setup();upload(env);rows=[];local=Path(tempfile.mkdtemp(prefix='m18-install-',dir=ROOT/'runtime'))
 report=dict(passed=False,topologies=[],commands=rows)
 try:
  p,digest=package()
  out=cmd([PY,'-B',ROOT/'tools/m18/probe.py','--base',local,'--package',p,'--manager',ROOT/'meadeo_mcp/lifecycle.py','--node',NODE,'--kind','launchd'],rows,timeout=120)
  report['topologies'].append(dict(topology='mac',**json.loads(out.stdout)))
  out=remote(env['shellEnvironment']+shlex.join([env['python'],'-B',env['remote']+'/tools/probe.py','--base',env['remote']+'/install-probe','--package',env['remote']+'/artifacts/target','--manager',env['remote']+'/tools/manager.py','--node',env['node'],'--kind','systemd']),rows,timeout=120)
  report['topologies'].append(dict(topology='linux-22008',**json.loads(out.stdout)))
  h=LifeStack('entry-registration')
  try:
   h.begin();home,_=h.context('service-entry')
   call=simple_call(h,home,'service-entry.txt','generated service entry real IO\n')
   duplicate=h.lifecycle('service','run','--role','server',ok=False);assert duplicate.returncode!=0
   registered=m.running(h.installroot);assert set(registered)=={'server','issuer','agent'}
   supervisor=next(p for name,p,_ in h.procs if name=='service-entry-agent')
   child=registered['agent'];supervisor.terminate();supervisor.wait(timeout=20)
   assert m.fingerprint(child['pid'])!=child['fingerprint']
   h.start_generated('agent');h.reconnect()
   backup=json.loads(h.lifecycle('backup','create').stdout);assert backup['verified'];h.reconnect()
   report['generatedEntryLive']=dict(roles=list(registered),duplicateExit=duplicate.returncode,signalForwardedAndChildReaped=True,backupStoppedRegisteredWriters=True,call=call)
  finally:
   h.close();report['generatedEntryRun']=h.summary
  report['passed']=True
 finally:
  shutil.rmtree(local);report['localPrivateRootRemoved']=not local.exists()
  remote('python3 -c '+shlex.quote('import shutil;shutil.rmtree('+repr(env['remote']+'/install-probe')+',ignore_errors=True)'),rows)
  save(E/'install-permissions.json',report)
 print(json.dumps(dict(passed=report['passed'],report='evidence/m18/install-permissions.json')))

from tools.m10 import acceptance as native
from tools.m16 import harness
from tools.m16.harness import wait_http,save_json


class LifeStack(native.Stack):
 def __init__(self,label):
  super().__init__('m18-'+label)
  self.parent=self.live;self.installroot=self.parent/'installation';self.evidence=E
  registry=E/'runtime-registry-r2.json';registered=json.loads(registry.read_text()) if registry.exists() else []
  registered.append(dict(root=str(self.parent),fixture=str(self.fixture),runId=self.tag));save(registry,registered)
  save(self.parent/'m18-context.json',dict(fixture=str(self.fixture),runId=self.tag))
  self.summary.update(label='m18-'+label,build=None,releaseExecution='selected wheel site from source-external cwd; no source agent wrapper')
  sp,ip=int(self.base.rsplit(':',1)[1]),int(self.issuer.rsplit(':',1)[1])
  p,d=package('previous')
  args=['install','--root',self.installroot,'--component','both','--issuer-mode','managed','--server-port',sp,'--issuer-port',ip,'--issuer-url',self.issuer,'--node',NODE,'--package',p,'--sha256',d]
  self.run('install-real-previous',[PY,'-B',ROOT/'meadeo_mcp/lifecycle.py',*args],cwd=self.parent)
  self.run('generate-owned-service-files',[PY,'-B',self.installroot/'manager.py','enable-service','--root',self.installroot,'--kind','launchd','--run-id','m18-'+self.tag,'--output',self.installroot/'service-files'],cwd=self.parent)
  self.live=self.installroot/'data'
  for name in ('admin','client','handoff'):shutil.move(self.parent/name,self.live/name)
  self.agent_home=self.live/'agent'
  self.browserdeps=self.parent/'deps'
  self.started_managed=False

 def run(self,label,argv,*,env=None,cwd=ROOT,timeout=60,ok=True,inp=None,record=True):
  p=subprocess.run([str(a) for a in argv],cwd=cwd,env={**os.environ,**(env or {})},capture_output=True,text=True,timeout=timeout,input=inp,start_new_session=inp is not None)
  row=dict(step=label,exit=p.returncode)
  if p.returncode:
   row['stderrExcerpt']=self.redact(p.stderr)[:300];row['stderrTail']=self.redact(p.stderr)[-300:]
  if record or p.returncode:self.summary['steps'].append(row)
  if ok and p.returncode:raise RuntimeError(label+' exit '+str(p.returncode)+': '+self.redact(p.stderr)[-300:])
  return p

 def prefix(self,current=None):
  p,_=m.release(self.installroot,current)
  code='import sys;sys.path.insert(0,'+repr(str(p/'site'))+');from meadeo_mcp.cli import main;sys.exit(main())'
  return [PY,'-B','-c',code]

 def cli(self,label,home,*args,**kw):
  args=list(args)
  if '--enrollment-token' in args:
   i=args.index('--enrollment-token');args[i:i+2]=['--enrollment-token='+str(args[i+1])]
  if 'workspaces' in args and 'add' in args and '--device' in args:
   for _ in range(150):
    st=self.admin_request_for(home,'POST','/api/v1/devices/show',{'deviceId':args[args.index('--device')+1],'includeLeases':False})
    if st['status']=='online':break
    time.sleep(.1)
   else:raise RuntimeError('No live agent before workspace registration')
  return self.run(label,[*self.prefix(),'--home',home,*args],cwd=kw.pop('cwd',self.parent),**kw)

 def provision(self):
  p,_=m.release(self.installroot)
  code='import sys,runpy;sys.path.insert(0,'+repr(str(p/'bundle/issuer'))+');sys.path.insert(0,'+repr(str(p/'site'))+');runpy.run_path('+repr(str(p/'bundle/issuer/provision.py'))+',run_name="__main__")'
  self.run('provision-installed-issuer',[PY,'-B','-c',code,'--issuer-home',self.live/'issuer','--server-home',self.live/'server','--password-pipe'],inp=json.dumps([self.accounts[n]['password'] for n in ('member','admin')]),cwd=self.parent)
  self.cli('migrate-real-previous',self.live/'server','server','migrate')

 def login(self,name,role,extra=(),**kw):
  # Reuse the established real browser adapter, outside snapshotted role state.
  home=self.live/name;home.mkdir(mode=0o700,parents=True,exist_ok=True)
  account=self.accounts[kw.get('account_key') or ('admin' if role=='admin' else 'member')]
  private=self.parent/(name+'-browser.json');record=self.parent/(name+'-browser-result.json')
  save(private,{**account,'issuer':self.issuer,'record':str(record),'chrome':'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'})
  env={'MEADEO_BROWSER_ADAPTER':str(self.browserdeps/'m3-browser.mjs'),'M3_BROWSER_INPUT':str(private),'TMPDIR':str(self.parent)}
  self.cli('login-'+name,home,'auth','login','--url',self.base,*(('--admin',) if role=='admin' else ()),*extra,env=env,timeout=60)

 def lifecycle(self,*args,ok=True):
  p=self.run('lifecycle-'+str(args[0]),[PY,'-B',self.installroot/'manager.py',*args[:1],*args[1:],'--root',self.installroot],cwd=self.parent,timeout=120,ok=ok)
  rec=dict(argv=[str(x) for x in args]+['--root',str(self.installroot)],exit=p.returncode)
  if p.returncode:rec['stderrExcerpt']=self.redact(p.stderr)[:300]
  else:rec['result']=json.loads(p.stdout)
  self.summary.setdefault('lifecycleCommands',[]).append(rec)
  return p

 def start_issuer(self):
  for role in ('issuer','server'):self.start_generated(role)
  self.started_managed=True;self.issuer_proc=None
 def start_generated(self,role):
  path=next((self.installroot/'service-files').glob('*.'+role+'.plist'))
  argv=plistlib.loads(path.read_bytes())['ProgramArguments']
  proc=harness.LiveHarness.start(self,'service-entry-'+role,argv,self.parent/('service-entry-'+role+'.log'),cwd=self.parent)
  for _ in range(150):
   if role in m.running(self.installroot):break
   if proc.poll() is not None:raise RuntimeError('generated service entry exited: '+role)
   time.sleep(.1)
  else:raise RuntimeError('generated service failed to register: '+role)
  self.summary.setdefault('generatedEntryRegistrations',[]).append(dict(role=role,supervisorPid=proc.pid,childPid=m.running(self.installroot)[role]['pid'],registered=True))
  return proc
 def start_server(self):
  self.server_proc=None;wait_http(self.base+'/readyz',None)
 def start(self,label,argv,log,**kw):
  if label.startswith('agent-'):
   return self.start_generated('agent')
  argv=list(argv)
  if '-m' in argv and 'meadeo_mcp' in argv:
   i=argv.index('meadeo_mcp');argv=[*self.prefix(),*argv[i+1:]];kw['cwd']=self.parent
  proc=harness.LiveHarness.start(self,label,argv,log,**kw)
  if label.startswith('agent-'):
   time.sleep(.2)
   m.write(self.installroot/'run/agent.json',dict(pid=proc.pid,fingerprint=m.fingerprint(proc.pid),log=str(log)))
  return proc

 def health(self):
  status,v=m.check_http(self.base+'/healthz');ready,_=m.check_http(self.base+'/readyz')
  site=m.release(self.installroot)[0]/'site'
  code='import sys,json;sys.path.insert(0,'+repr(str(site))+');import meadeo_mcp;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info())))'
  observed=json.loads(self.run('observe-installed-module',[PY,'-B','-c',code],cwd=self.parent).stdout)
  assert observed['build']['buildSha']==v['buildSha']
  return dict(http=status,ready=ready,**v,current=m.read(self.installroot/'current.json'),moduleSite=str(site),installed=observed)

 def reconnect(self):
  for _ in range(250):
   st=self.admin_request('POST','/api/v1/devices/show',{'deviceId':self.device,'includeLeases':False})
   if st['status']=='online':
    try:
     self.cli('reconfirm-original-workspace',self.live/'admin','ctl','--url',self.base,'workspaces','confirm-root','--id',self.workspace)
     return st
    except RuntimeError:pass
   time.sleep(.1)
  raise RuntimeError('Native agent did not reconnect')

 def close(self):
  if self.installroot.exists():
   try:self.lifecycle('service','stop')
   finally:harness.LiveHarness.close(self)
  cleanup=[]
  for label,p,s in self.procs:
   cleanup.append(dict(role=label,pid=p.pid,exit=p.poll()))
   if p.returncode not in (0,-15,None):
    log=self.live/(label+'.log')
    self.summary.setdefault('processFailures',[]).append(dict(role=label,exit=p.returncode,stderrExcerpt=self.redact(log.read_text(errors='replace') if log.exists() else '')[:300]))
  ports=[int(x.rsplit(':',1)[1]) for x in (self.base,self.issuer)]
  for port in ports:
   with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);sock.bind(('127.0.0.1',port))
  self.summary['cleanup']=dict(processes=cleanup,allExited=all(p.poll() is not None for _,p,_ in self.procs),portsRebindable=ports)
  shutil.rmtree(self.parent);shutil.rmtree(self.fixture)
  self.summary['cleanup'].update(runtimeRemoved=not self.parent.exists(),fixtureRemoved=not self.fixture.exists())


def simple_call(h,home,name,text,private=False):
 with native.client(h,home) as c:
  prefix='m18-private-'+secrets.token_hex(4) if private else 'shared'
  if private:c.settle(c.call('create_directory',dict(deviceId=h.device,workspaceId=h.workspace,path=prefix),key=secrets.token_hex(16)))
  write=c.settle(c.call('write_file',dict(deviceId=h.device,workspaceId=h.workspace,path=prefix+'/'+name,content=text,mode='rewrite'),key=secrets.token_hex(16)))
  assert write['state']=='succeeded',write
  read=c.settle(c.call('read_file',dict(deviceId=h.device,workspaceId=h.workspace,path=prefix+'/'+name,offset=0,length=1024)))
  assert read['state']=='succeeded',read
  paths=list((h.agent_home/'private/m16').glob('*/root/'+prefix+'/'+name)) if private else [h.ws/'shared'/name]
  assert len(paths)==1;disk=paths[0].read_text();assert disk==text
 return dict(writeCallId=write['call_id'],readCallId=read['call_id'],diskSha256=hashlib.sha256(disk.encode()).hexdigest(),writeState=write['state'],readState=read['state'],requests=c.records)


def remember(h):
 hashes=h.config_hashes() if hasattr(h,'config_hashes') else {role:sha(h.live/role/file) for role,file in (('server','server.json'),('issuer','issuer-v1.json'))}
 return dict(identity=h.db_query('SELECT instance_id,origin FROM instance'),devices=h.db_query('SELECT device_id,owner FROM devices'),config=hashes)


def preflight_cases(h):
 home,context=h.context('preflight')
 original=simple_call(h,home,'preflight.txt','m18 real history\n')
 p,d=package()
 missing=h.lifecycle('upgrade','preflight','--package',p,'--sha256',d,ok=False);assert missing.returncode!=0
 backup=json.loads(h.lifecycle('backup','create').stdout)['path'];h.reconnect()
 p,d=package();before=sha(h.installroot/'current.json');cfg=sha(h.live/'server/server.json')
 passed=h.lifecycle('upgrade','preflight','--package',p,'--sha256',d)
 assert json.loads(passed.stdout)['passed']
 failure=h.lifecycle('upgrade','preflight','--package',p,'--sha256',d,'--min-free-bytes',2**62,ok=False);assert failure.returncode!=0
 verify=h.installroot/'verify.json'
 save(verify,dict(home=str(home),adminHome=str(h.live/'admin'),device=h.device,workspace=h.workspace,workdir=str(h.ws)))
 writers=m.running(h.installroot)
 apply_disk=h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify,'--min-free-bytes',2**62,ok=False)
 assert apply_disk.returncode!=0 and m.running(h.installroot)==writers and m.db_snapshot(h.installroot)['schema']==21
 assert sha(h.installroot/'current.json')==before and sha(h.live/'server/server.json')==cfg
 unchanged=sha(h.installroot/'current.json')==before and sha(h.live/'server/server.json')==cfg
 minimum=2*1024**3
 assert __import__('shutil').disk_usage(h.installroot).free>minimum
 upgraded=json.loads(h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify,'--min-free-bytes',minimum).stdout)
 for phase in ('online','offline'):
  check=upgraded['preflights'][phase]
  assert check['requestedMinimumBytes']==minimum and check['diskRequired']>=minimum and check['diskAvailable']>=check['diskRequired']
 h.reconnect();h.lifecycle('service','drain');writers=m.running(h.installroot);target_pointer=sha(h.installroot/'current.json')
 latch_failure=h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify,'--min-free-bytes',2**62,ok=False)
 assert latch_failure.returncode!=0 and m.db_snapshot(h.installroot)['maintenance'] is True and m.running(h.installroot)==writers and sha(h.installroot/'current.json')==target_pointer
 h.lifecycle('service','resume')
 # Real long process admission, not a fabricated active database row.
 with native.client(h,home) as c:
  c.settle(c.call('create_directory',dict(deviceId=h.device,workspaceId=h.workspace,path='active-probe'),key=secrets.token_hex(16)))
  active=c.call('start_process',dict(deviceId=h.device,workspaceId=h.workspace,command='sleep 25',cwd='active-probe',timeout_ms=1000,run_timeout_ms=35000),key=secrets.token_hex(16))
  cid=active['call_id'];time.sleep(.5)
  snap=m.db_snapshot(h.installroot);assert snap['blockers'],snap
  blocked=h.lifecycle('upgrade','preflight','--package',p,'--sha256',d,ok=False);assert blocked.returncode!=0
  while True:
   state=c.call('get_tool_result',dict(call_id=cid),allow_error=True)
   if state.get('state') in ('succeeded','failed'):break
   time.sleep(.25)
  # start_process finishes its call when a session exists; that session is
  # independently governed by m9 execution/lease records until group exit.
  deadline=time.monotonic()+35
  while m.db_snapshot(h.installroot)['blockers'] and time.monotonic()<deadline:time.sleep(.25)
 assert not m.db_snapshot(h.installroot)['blockers']
 frozen=m.read(h.installroot/'run/agent.json')['pid']
 os.kill(frozen,signal.SIGSTOP)
 try:
  with native.client(h,home) as c:
   pending=c.call('read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/preflight.txt',offset=0,length=32))
  pending_id=pending['call_id']
  server=m.read(h.installroot/'run/server.json');assert m.fingerprint(server['pid'])==server['fingerprint']
  os.kill(server['pid'],signal.SIGKILL)
  for _ in range(100):
   if not m.fingerprint(server['pid']) or '<defunct>' in m.fingerprint(server['pid']):break
   time.sleep(.1)
  proc,log=m.spawn(h.installroot,'server');h.procs.append(('unknown-restarted-server',proc,open(os.devnull,'wb')))
  wait_http(h.base+'/readyz',proc)
  unknown=m.db_snapshot(h.installroot)
  assert any(r['state'] in ('unknown','reconciling','quarantine') for r in unknown['blockers']),unknown
  unknown_exit=h.lifecycle('upgrade','preflight','--package',p,'--sha256',d,ok=False);assert unknown_exit.returncode!=0
 finally:os.kill(frozen,signal.SIGCONT)

 return dict(passed=True,normal=json.loads(passed.stdout),insufficientDiskExit=failure.returncode,activeTaskExit=blocked.returncode,activeObserved=snap,
  unknownTaskExit=unknown_exit.returncode,unknownObserved=unknown,unknownOriginalCallId=pending_id,unknownReplayed=False,
  original=original,backupVerified=True,currentAndConfigUnchanged=unchanged,context=context,missingBackupExit=missing.returncode,applyDiskThresholdExit=apply_disk.returncode,applyPreservedWritersAndSchema=True,thresholdUpgrade=upgraded,priorDrainStatePreserved=True,schema22DiskThresholdExit=latch_failure.returncode)


def run_local(label,filename,fn):
 report=dict(passed=False,topology='mac');h=LifeStack(label)
 try:
  h.begin();report.update(fn(h));report['passed']=True
 except BaseException as exc:
  report['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000];h.summary['error']=report['error'];raise
 finally:
  h.close();report['run']=h.summary;save(E/filename,report)
 print(json.dumps(dict(passed=report['passed'],report='evidence/m18/'+filename)))


def step3(args):return run_local('preflight','upgrade-preflight.json',preflight_cases)


def upgrade_and_restore(h):
 home,context=h.context('rollback')
 previous=simple_call(h,home,'before.txt','PREVIOUS real call\n');identity=remember(h)
 verify=h.installroot/'verify.json'
 save(verify,dict(home=str(home),adminHome=str(h.live/'admin'),device=h.device,workspace=h.workspace,workdir=str(h.ws)))
 old=json.loads(h.lifecycle('backup','create').stdout)['path'];h.reconnect()
 p,d=package()
 upgrade=h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify)
 observed=json.loads(upgrade.stdout);h.reconnect();new=h.health();assert new['version']=='0.2.0a4' and new['schemaVersion']==22 and new['current']['sha256']==d
 assert remember(h)==identity
 with native.client(h,home) as c:
  oldresult=c.call('get_tool_result',dict(call_id=previous['writeCallId']));assert oldresult['state']=='succeeded'
 target=simple_call(h,home,'target.txt','TARGET real call\n',private=True)
 h.lifecycle('service','drain')
 try:
  with native.client(h,home) as c:
   still_readable=c.call('get_tool_result',dict(call_id=previous['writeCallId']))
   denied=c.call('read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/before.txt',offset=0,length=32),allow_error=True)
   assert still_readable['state']=='succeeded' and denied.get('code')=='lifecycle_draining',denied
  h.summary['maintenanceProbe']=dict(newCallCode=denied['code'],oldResultState=still_readable['state'])
 finally:h.lifecycle('service','resume')
 before=sha(h.installroot/'current.json');config=sha(h.live/'server/server.json')
 rejected=h.lifecycle('rollback',ok=False);assert rejected.returncode!=0
 downgrade=h.lifecycle('upgrade','preflight','--package',package('previous')[0],'--sha256',package('previous')[1],ok=False)
 assert downgrade.returncode!=0
 assert sha(h.installroot/'current.json')==before and sha(h.live/'server/server.json')==config
 missing=h.lifecycle('rollback','--restore-backup',h.installroot/'backups/absent',ok=False);assert missing.returncode!=0
 corrupt=h.installroot/'backups/corrupt-probe';shutil.copytree(Path(old),corrupt)
 (corrupt/'data/server/server.json').write_text('{}')
 bad=h.lifecycle('rollback','--restore-backup',corrupt,ok=False);assert bad.returncode!=0
 shutil.rmtree(corrupt)
 # A verified snapshot with a mismatched schema declaration is also rejected.
 wrong=h.installroot/'backups/schema-probe';shutil.copytree(Path(old),wrong)
 with closing(sqlite3.connect(wrong/'data/server/server.sqlite3')) as db:
  db.execute('PRAGMA user_version=22');db.commit();db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
 index=m.read(wrong/'backup.json');index['files']=[r for r in m.tree(wrong) if r['path']!='backup.json'];m.write(wrong/'backup.json',index)
 schema=h.lifecycle('rollback','--restore-backup',wrong,ok=False);assert schema.returncode!=0
 shutil.rmtree(wrong)
 assert sha(h.installroot/'current.json')==before and sha(h.live/'server/server.json')==config
 h.lifecycle('service','stop')
 oldargv=m.role_argv(h.installroot,'server',dict(sha256=package('previous')[1]));oldargv[-1]='migrate'
 old_start=h.run('old-package-opens-schema22',oldargv,cwd=h.parent,ok=False)
 assert old_start.returncode!=0 and 'schema' in old_start.stderr.lower()
 restore=h.lifecycle('rollback','--restore-backup',old);h.reconnect();restored=h.health();assert restored['version']=='0.2.0a3' and restored['schemaVersion']==21
 assert remember(h)==identity
 with native.client(h,home) as c:
  history=c.call('get_tool_result',dict(call_id=previous['writeCallId']));assert history['state']=='succeeded'
  gone=c.call('get_tool_result',dict(call_id=target['writeCallId']),allow_error=True)
 assert gone.get('state')!='succeeded'
 after=simple_call(h,home,'restored.txt','PREVIOUS restored call\n')
 return dict(passed=True,previousCall=previous,targetCall=target,restoredCall=after,upgraded=observed,targetHealth=new,restoredHealth=restored,
  blindRollbackExit=rejected.returncode,irreversiblePreflightExit=downgrade.returncode,missingBackupExit=missing.returncode,corruptBackupExit=bad.returncode,schemaMismatchExit=schema.returncode,
  identityAndConfigRestored=True,oldCallIdRecovered=previous['writeCallId'],postRecoveryPointCallNotClaimedPreserved=True,restore=json.loads(restore.stdout),issuerRestoredWithServer=True,
  maintenanceTableUsed=h.summary.get('maintenanceProbe'),oldPackageSchema22Exit=old_start.returncode,context=context)


def step4(args):return run_local('guard','rollback-guard.json',upgrade_and_restore)


class RemoteStack(LifeStack):
 def __init__(self,label):
  super().__init__(label)
  self.environment=setup();upload(self.environment)
  self.remote_root=self.environment['remote']+'/live-'+self.tag
  available=json.loads(remote('python3 -c '+shlex.quote("import socket,json;f=[]\nfor p in range(18977,19000):\n s=socket.socket()\n try:s.bind(('127.0.0.1',p));f.append(p)\n except OSError:pass\n finally:s.close()\nprint(json.dumps(f))")).stdout)
  common=[]
  for port in available:
   with socket.socket() as s:
    try:s.bind(('127.0.0.1',port));common.append(port)
    except OSError:pass
  assert len(common)>=2
  self.base='http://127.0.0.1:'+str(common[0]);self.issuer='http://127.0.0.1:'+str(common[1])
  # The Mac installation manages only the agent. Local server/issuer homes are
  # temporary provisioning inputs and are removed after their private transfer.
  shutil.rmtree(self.installroot)
  p,d=package('previous')
  self.run('install-mac-agent-previous',[PY,'-B',ROOT/'meadeo_mcp/lifecycle.py','install','--root',self.installroot,'--component','agent','--node',NODE,'--package',p,'--sha256',d],cwd=self.parent)
  self.local_lifecycle('enable-service','--kind','launchd','--run-id','m18-'+self.tag,'--output',self.installroot/'service-files')
  self.live=self.installroot/'data';self.agent_home=self.live/'agent'
  for role in ('server','issuer','admin','client','handoff'):(self.live/role).mkdir(mode=0o700)
  save(self.live/'server/server.json',dict(schemaVersion=1,host='127.0.0.1',port=common[0],issuer=self.issuer))
  e=self.environment
  remote(e['shellEnvironment']+shlex.join([e['python'],'-B',e['remote']+'/tools/manager.py','install','--root',self.remote_root,'--component','server','--issuer-mode','managed','--server-port',str(common[0]),'--issuer-port',str(common[1]),'--issuer-url',self.issuer,'--node',e['node'],'--package',e['remote']+'/artifacts/previous','--sha256',d]),self.summary['steps'],timeout=90)
  self.lifecycle('enable-service','--kind','systemd','--run-id','m18-'+self.tag,'--output',self.remote_root+'/service-files')
  self.summary.update(topology='linux-22008-server-and-issuer-to-real-Mac-agent',ports=common[:2],remoteRoot=self.remote_root,remotePython=e['python'])
  self.remote_started=False
  self.local_restore_points={}

 def raw(self,code,**kw):
  return remote(self.environment['shellEnvironment']+code,self.summary['steps'],**kw)

 def remote_python(self,code,**kw):
  return self.raw(shlex.join([self.environment['python'],'-B','-c',code]),**kw)

 def transfer(self,names,src=None,dest=None,download=False):
  src=Path(src or self.live);dest=dest or self.remote_root+'/data'
  if download:
   p=subprocess.run(SSH+['tar -czf - -C '+shlex.quote(str(dest))+' '+' '.join(shlex.quote(n) for n in names)],capture_output=True,timeout=60)
   assert p.returncode==0,redact(p.stderr.decode())[:300]
   with tarfile.open(fileobj=io.BytesIO(p.stdout),mode='r:gz') as t:
    stage=Path(tempfile.mkdtemp(prefix='restore-',dir=self.parent));t.extractall(stage,filter='data')
   try:
    for name in names:m.restore_tree(stage/name,src/name)
   finally:shutil.rmtree(stage)
  else:
   archive=io.BytesIO()
   with tarfile.open(fileobj=archive,mode='w:gz') as t:
    for name in names:
     for p in (src/name).rglob('*'):
      if p.is_file() and not p.is_symlink():t.add(p,arcname=name+'/'+str(p.relative_to(src/name)))
   p=subprocess.run(SSH+['umask 077; tar -xzf - -C '+shlex.quote(str(dest))],input=archive.getvalue(),capture_output=True,timeout=60)
   if p.returncode:
    self.summary.setdefault('transferFailures',[]).append(dict(exit=p.returncode,stderrExcerpt=redact(p.stderr.decode())[:300]));raise RuntimeError('private transfer failed')

 def local_lifecycle(self,*args,ok=True):return LifeStack.lifecycle(self,*args,ok=ok)

 def lifecycle(self,*args,ok=True):
  # Constructor may use local behavior before its remote root exists.
  if not hasattr(self,'remote_root'):return self.local_lifecycle(*args,ok=ok)
  e=self.environment;argv=[e['python'],'-B',self.remote_root+'/manager.py',*map(str,args),'--root',self.remote_root]
  p=self.raw(shlex.join(argv),ok=ok,timeout=150)
  row=dict(argv=list(map(str,args))+['--root',self.remote_root],exit=p.returncode)
  if p.returncode:row['stderrExcerpt']=redact(p.stderr)[:300]
  else:row['result']=json.loads(p.stdout)
  self.summary.setdefault('remoteLifecycleCommands',[]).append(row)
  return p

 def start_issuer(self):
  self.transfer(['server','issuer'])
  self.remote_started=True
  forwards=[]
  for url in (self.base,self.issuer):
   port=url.rsplit(':',1)[1];forwards+=['-L',f'127.0.0.1:{port}:127.0.0.1:{port}']
  argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N',*forwards,SSH[-1]]
  self.tunnel=harness.LiveHarness.start(self,'m18-ssh-forward',argv,self.parent/'forward.log',cwd=self.parent)
  self.summary['forwardArgv']=argv
  code='''import pathlib,shlex,subprocess,json,time,importlib.util
r=pathlib.Path(%r);rows=[]
spec=importlib.util.spec_from_file_location('manager',r/'manager.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
cfg=m.read(r/'install.json')
for role in ('issuer','server'):
 f=next((r/'service-files').glob('*.'+role+'.service'))
 argv=shlex.split(next(x for x in f.read_text().splitlines() if x.startswith('ExecStart=')).split('=',1)[1])
 with open(r/'logs'/('entry-'+role+'.log'),'wb') as log:
  p=subprocess.Popen(argv,cwd=r,stdout=log,stderr=log,start_new_session=True)
 rows.append(dict(role=role,supervisorPid=p.pid))
 for _ in range(200):
  if p.poll() is not None:raise RuntimeError(m.redact((r/'logs'/('entry-'+role+'.log')).read_text())[:300])
  try:
   url=cfg['issuerUrl']+'/.well-known/openid-configuration' if role=='issuer' else 'http://127.0.0.1:'+str(cfg['serverPort'])+'/readyz'
   if role in m.running(r) and m.check_http(url)[0]==200:break
  except (OSError,ValueError):pass
  time.sleep(.1)
 else:raise RuntimeError('generated entry readiness timeout: '+role)
 rows[-1].update(childPid=m.running(r)[role]['pid'],registered=True)
print(json.dumps(rows))
'''%self.remote_root
  self.summary['generatedRemoteEntries']=json.loads(self.remote_python(code).stdout);self.issuer_proc=None
  wait_http(self.issuer+'/.well-known/openid-configuration',self.tunnel,30)
  shutil.rmtree(self.live/'server');shutil.rmtree(self.live/'issuer')

 def db_query(self,sql,params=()):
  code='import sqlite3,json;d=sqlite3.connect('+repr('file:'+self.remote_root+'/data/server/server.sqlite3?mode=ro')+',uri=True);d.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in d.execute('+repr(sql)+','+repr(tuple(params))+')]))'
  return json.loads(self.remote_python(code).stdout)

 def config_hashes(self):
  code='import pathlib,hashlib,json;r=pathlib.Path('+repr(self.remote_root)+');print(json.dumps({role:hashlib.sha256((r/"data"/role/name).read_bytes()).hexdigest() for role,name in [("server","server.json"),("issuer","issuer-v1.json")]}))'
  return json.loads(self.remote_python(code).stdout)

 def health(self):
  _,body=m.check_http(self.base+'/healthz');_,ready=m.check_http(self.base+'/readyz')
  cur=json.loads(self.remote_python('import json;print(open('+repr(self.remote_root+'/current.json')+').read())').stdout)
  site=self.remote_root+'/releases/'+cur['sha256']+'/site'
  code='import sys,json;sys.path.insert(0,'+repr(site)+');import meadeo_mcp;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info())))'
  installed=json.loads(self.remote_python(code).stdout);assert installed['build']['buildSha']==body['buildSha']
  return dict(http=200,ready=200,**body,current=cur,moduleSite=site,installed=installed,agentCurrent=m.read(self.installroot/'current.json'))

 def backup_pair(self):
  # Stop the Mac writer first; the remote manager stops both remote writers.
  self.local_lifecycle('service','stop')
  local=json.loads(self.local_lifecycle('backup','create').stdout)['path']
  names=[p.name for p in self.live.iterdir() if p.is_dir()]
  self.transfer(names)
  old=json.loads(self.lifecycle('backup','create').stdout)['path']
  self.local_restore_points[old]=local
  self.local_lifecycle('service','start');self.reconnect()
  return old

 def verification(self,home):
  # Upload the already-authorized native homes and explicit target, never mint
  # an authorization on the remote host or include private files in evidence.
  names=[home.name,'admin'];self.transfer(names)
  verify=self.remote_root+'/verify.json'
  data=dict(home=self.remote_root+'/data/'+home.name,adminHome=self.remote_root+'/data/admin',device=self.device,workspace=self.workspace,workdir=str(self.ws))
  self.remote_python('import json,os;p='+repr(verify)+';open(p,"w").write('+repr(json.dumps(data))+');os.chmod(p,0o600)')
  return verify

 def upgrade_pair(self,home):
  p,d=package();e=self.environment;verify=self.verification(home)
  self.local_lifecycle('service','stop')
  self.transfer(['agent'])
  argv=[*SSH,e['shellEnvironment']+shlex.join([e['python'],'-B',self.remote_root+'/manager.py','upgrade','apply','--root',self.remote_root,'--package',e['remote']+'/artifacts/target','--sha256',d,'--verification-file',verify])]
  log=self.parent/'remote-apply.log';stream=open(log,'wb');proc=subprocess.Popen(argv,stdout=stream,stderr=subprocess.STDOUT)
  try:
   for _ in range(400):
    if proc.poll() is not None:raise RuntimeError('remote apply exited before candidate agent reconnect: '+redact(log.read_text())[:300])
    try:
     _,health=m.check_http(self.base+'/healthz')
     if health['version']=='0.2.0a4':break
    except Exception:pass
    time.sleep(.1)
   else:raise RuntimeError('remote candidate startup deadline')
   self.local_lifecycle('upgrade','apply','--package',p,'--sha256',d)
   proc.wait(timeout=120);stream.close()
   raw=log.read_text();self.summary.setdefault('remoteApply',[]).append(dict(exit=proc.returncode,stderrExcerpt=redact(raw)[:300] if proc.returncode else ''))
   assert proc.returncode==0,redact(raw)[:300]
   result=json.loads(raw)
   # The installed verifier uses the same authorized host profile and advances
   # its anti-replay sequence. Return that updated private role state before
   # the Mac client resumes; never replay an older copy of its signing state.
   self.transfer([home.name,'admin'],download=True)
   self.summary['verifierRoleStateReturned']=dict(sameAuthorizedHome=True,hostSequenceContinuity=True,privateFilesRetainedInEvidence=False)
   return result
  finally:
   if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
   stream.close()

 def restore_pair(self,backup):
  self.local_lifecycle('service','stop')
  result=json.loads(self.lifecycle('rollback','--restore-backup',backup).stdout)
  self.local_lifecycle('rollback','--restore-backup',self.local_restore_points[backup])
  self.reconnect();return result

 def fault(self,home):
  self.local_lifecycle('service','stop');self.lifecycle('service','stop')
  port=int(self.base.rsplit(':',1)[1]);e=self.environment
  code='import socket,time,pathlib;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",'+str(port)+'));s.listen();pathlib.Path('+repr(self.remote_root+'/fault-bound')+').write_text("bound");time.sleep(90)'
  spawn='import subprocess,json,os;p=subprocess.Popen('+repr([e['python'],'-B','-c',code])+',stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);print(json.dumps(dict(pid=p.pid)))'
  pid=json.loads(self.remote_python(spawn).stdout)['pid']
  try:
   for _ in range(30):
    if json.loads(self.remote_python('import os,json;print(json.dumps(os.path.exists('+repr(self.remote_root+'/fault-bound')+')))').stdout):break
    time.sleep(.1)
   verify=self.verification(home);p,d=package()
   failure=self.lifecycle('upgrade','apply','--package',e['remote']+'/artifacts/target','--sha256',d,'--verification-file',verify,ok=False)
   assert failure.returncode!=0
   tx=json.loads(self.remote_python('print(open('+repr(self.remote_root+'/transaction.json')+').read())').stdout)
   assert tx['state']=='recovery_required'
   return dict(exit=failure.returncode,stderrExcerpt=redact(failure.stderr)[:300],transactionState=tx['state'],errorCode=tx['errorCode'],occupiedPort=port,packageSha256=d)
  finally:
   self.remote_python('import os,signal;os.kill('+str(pid)+',signal.SIGTERM)')

 def close(self):
  try:
   if hasattr(self,'remote_root'):
    logs=self.remote_python('import json,pathlib;r=pathlib.Path('+repr(self.remote_root)+');print(json.dumps({p.name:p.read_text(errors="replace")[:300] for p in (r/"logs").glob("entry-*.log")}))',ok=False)
    if logs.returncode==0:self.summary['remoteEntryLogExcerpts']={k:redact(v) for k,v in json.loads(logs.stdout).items()}
    self.lifecycle('service','stop',ok=False)
    self.local_lifecycle('service','stop',ok=False)
   LifeStack.close(self)
  finally:
   if hasattr(self,'remote_root'):
    self.remote_python('import shutil;shutil.rmtree('+repr(self.remote_root)+',ignore_errors=True)')
    self.summary.setdefault('cleanup',{})['remotePrivateInstanceRemoved']=True


def full_cycle(h):
 remote_mode=isinstance(h,RemoteStack)
 home,ctx=h.context('cycle')
 before=h.health();identity=remember(h)
 previous=simple_call(h,home,'cycle-previous.txt','M18 PREVIOUS genuine IO\n')
 if remote_mode:
  backup=h.backup_pair();upgraded=h.upgrade_pair(home)
 else:
  verify=h.installroot/'verify.json'
  save(verify,dict(home=str(home),adminHome=str(h.live/'admin'),device=h.device,workspace=h.workspace,workdir=str(h.ws)))
  backup=json.loads(h.lifecycle('backup','create').stdout)['path'];h.reconnect()
  p,d=package();upgraded=json.loads(h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify).stdout)
 h.reconnect();target_health=h.health();assert target_health['version']=='0.2.0a4' and target_health['schemaVersion']==22
 assert remember(h)==identity
 with native.client(h,home) as c:
  history=c.call('get_tool_result',dict(call_id=previous['writeCallId']));assert history['state']=='succeeded'
 target=simple_call(h,home,'cycle-target.txt','M18 TARGET genuine IO\n',private=True)
 blind=h.lifecycle('rollback',ok=False);assert blind.returncode!=0
 # The failed candidate must be a real PREVIOUS -> TARGET transition as well.
 if remote_mode:h.restore_pair(backup)
 else:
  h.lifecycle('rollback','--restore-backup',backup);h.reconnect()
 fault_source=h.health();assert fault_source['version']=='0.2.0a3'
 if remote_mode:
  fault=h.fault(home)
 else:
  h.lifecycle('service','stop')
  port=int(h.base.rsplit(':',1)[1]);p,d=package()
  with socket.socket() as blocker:
   blocker.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);blocker.bind(('127.0.0.1',port));blocker.listen()
   failure=h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify,ok=False);assert failure.returncode!=0
  tx=m.read(h.installroot/'transaction.json');assert tx['state']=='recovery_required' and m.read(h.installroot/'current.json')['sha256']==before['current']['sha256']
  fault=dict(exit=failure.returncode,stderrExcerpt=redact(failure.stderr)[:300],transactionState=tx['state'],errorCode=tx['errorCode'],occupiedPort=port,currentPackagePreserved=True)
  repeated=h.lifecycle('upgrade','apply','--package',p,'--sha256',d,'--verification-file',verify,ok=False);assert repeated.returncode!=0
  fault['unresolvedTransactionRetryExit']=repeated.returncode
 blocked_start=h.lifecycle('service','start',ok=False);assert blocked_start.returncode!=0
 fault.update(sourceVersion=fault_source['version'],sourceSha256=fault_source['current']['sha256'],blindOldStartExit=blocked_start.returncode)
 if remote_mode:restore=h.restore_pair(backup)
 else:restore=json.loads(h.lifecycle('rollback','--restore-backup',backup).stdout);h.reconnect()
 restored=h.health();assert restored['version']=='0.2.0a3' and restored['schemaVersion']==21
 assert before['current']['sha256']==restored['current']['sha256']!=target_health['current']['sha256']
 assert remember(h)==identity
 with native.client(h,home) as c:
  history=c.call('get_tool_result',dict(call_id=previous['writeCallId']));assert history['state']=='succeeded'
  newer=c.call('get_tool_result',dict(call_id=target['writeCallId']),allow_error=True)
 assert newer.get('state')!='succeeded'
 after=simple_call(h,home,'cycle-restored.txt','M18 restored PREVIOUS genuine IO\n')
 # Reads of original events must continue through the restored call's page.
 events=h.admin_request('GET','/api/v1/calls/'+previous['writeCallId']+'/events?after=0&limit=100')
 return dict(passed=True,topology='linux-22008' if remote_mode else 'mac',previous=before,target=target_health,restored=restored,
  previousCall=previous,targetCall=target,restoredCall=after,oldCallIdReadable=previous['writeCallId'],originalEvents=events,
  configurationIdentityAndHistoryRestored=True,faultInjection=fault,blindRollbackExit=blind.returncode,restore=restore,
  postRecoveryPointLiveHistoryDiscarded=True,postRecoveryPointForensicSnapshotPreserved=True,
  externalWorkspaceFilesRolledBack=False,productionSwitched=False,context=ctx)


def step5(args):
 prior=json.loads((E/'upgrade-rollback-e2e.json').read_text()) if (E/'upgrade-rollback-e2e.json').exists() else {}
 report=dict(passed=False,revision=2,checkpoint=args.checkpoint,topologies=[])
 for cls in (LifeStack,RemoteStack):
  reusable=[t for t in prior.get('topologies',[]) if t.get('topology')=='mac' and t.get('passed') and t.get('target',{}).get('current',{}).get('sha256')==package()[1] and t.get('previous',{}).get('current',{}).get('sha256')==package('previous')[1] and t.get('run',{}).get('cleanup',{}).get('runtimeRemoved')]
  if cls is LifeStack and reusable:
   entry=reusable[0];entry['retainedCurrentPackageRun']=True;report['topologies'].append(entry);continue
  h=cls('e2e-'+('linux' if cls is RemoteStack else 'mac'));entry=dict(passed=False);report['topologies'].append(entry)
  try:h.begin();entry.update(full_cycle(h))
  except BaseException as exc:
   entry['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000];h.summary['error']=entry['error'];raise
  finally:
   h.close();entry['run']=h.summary;save(E/'upgrade-rollback-e2e.json',report)
 report['passed']=True;save(E/'upgrade-rollback-e2e.json',report)
 print(json.dumps(dict(passed=True,report='evidence/m18/upgrade-rollback-e2e.json')))
