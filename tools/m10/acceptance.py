"""M10 real-service acceptance driver; no mock or local device-operation fallback."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from tools.m16 import harness
from tools.m16.harness import LiveHarness, save_json, free_origin
from meadeo_mcp.server.config import build_info
from meadeo_mcp.server.state import open_home
from meadeo_mcp.verify import NativeClient
PY=str(ROOT/'runtime/m4-r3.HSCUEJiH/venv/bin/python')
harness.PY=PY
os.environ['PATH']=str(Path(PY).parent)+':/Users/model/.nvm/versions/node/v24.15.0/bin:'+os.environ['PATH']
os.environ['PYTHONDONTWRITEBYTECODE']='1'

class Stack(LiveHarness):
 def __init__(self,label):
  os.umask(0o077)
  self.tag=secrets.token_hex(4);self.label=label
  self.live=Path(tempfile.mkdtemp(prefix='m10-'+label+'-',dir=ROOT/'runtime'))
  self.evidence=ROOT/'evidence/m10'
  for name in ('server','issuer','admin','client','deps','handoff'):(self.live/name).mkdir(mode=0o700)
  self.fixture=Path(tempfile.mkdtemp(prefix='m10-fixture-',dir='/tmp')).resolve()
  self.agent_home=self.live/'agent';self.ws=self.fixture/'ws'
  self.ws.mkdir(mode=0o700);(self.ws/'shared').mkdir(mode=0o700)
  self.base,self.issuer=free_origin(),free_origin()
  self.procs=[];self.authenticators={}
  self.accounts={k:{'username':k,'password':secrets.token_urlsafe(24)} for k in ('member','admin')}
  self.extra_policy={'clients':[],'accounts':[],'attachments':[]}
  self.summary={'label':label,'base':self.base,'issuer':self.issuer,'build':build_info(),'steps':[],'observations':{},'realHardwareWebAuthnVerified':False,'confirmationFixture':'software-webauthn-fmt-none-unverified'}
  for name in ('issuer.mjs','storage.py','direct-tls.mjs','registration.mjs'):
   shutil.copyfile(ROOT/'deploy/m3-issuer'/name,self.live/'deps'/name)
  shutil.copyfile(ROOT/'scripts/m3-browser.mjs',self.live/'deps/m3-browser.mjs')
  (self.live/'deps/node_modules').symlink_to(ROOT/'runtime/m3-deps/node_modules')
  save_json(self.live/'server/server.json',{'schemaVersion':1,'port':int(self.base.rsplit(':',1)[1]),'issuer':self.issuer})
 def admin_request_for(self,admin_home,method,path,payload=None,*,workspace=False):
  from meadeo_mcp.server.admin import admin_request
  with open_home(admin_home,'admin') as opened:
   return admin_request(opened,self.base,method,path,payload,workspace=workspace,response_limit=1024*1024)
 def redact(self,s):
  for a in self.accounts.values():s=s.replace(a['password'],'<redacted>')
  # Error reports never include private role files or authentication bodies.
  import re
  s=re.sub(r'(?i)(bearer\s+|(?:access_token|refresh_token|controlToken|enrollmentToken|password)["\s:=]+)[^\s",}]+',r'\1<redacted>',s)
  return s
 def run(self,label,argv,*,env=None,cwd=ROOT,timeout=60,ok=True,inp=None,record=True):
  proc=subprocess.run([str(a) for a in argv],cwd=str(cwd),env={**os.environ,**(env or {})},capture_output=True,text=True,timeout=timeout,input=inp,start_new_session=inp is not None)
  rec={'step':label,'exit':proc.returncode,'stdoutSha256':hashlib.sha256(proc.stdout.encode()).hexdigest(),'stderrSha256':hashlib.sha256(proc.stderr.encode()).hexdigest()}
  if proc.returncode:rec['stderrPreview']=self.redact(proc.stderr)[:300]
  if record or proc.returncode:self.summary['steps'].append(rec)
  if ok and proc.returncode:raise RuntimeError(label+' exit '+str(proc.returncode)+': '+self.redact(proc.stderr)[:300])
  return proc
 def start(self,label,argv,log,**kw):
  if label.startswith('agent-'):
   argv=[argv[0],'-B',ROOT/'tools/m10/agent_entry.py',*argv[3:]]
  return super().start(label,argv,log,**kw)
 def cli(self,label,home,*args,**kw):
  args=list(args)
  if '--enrollment-token' in args:
   i=args.index('--enrollment-token');args[i:i+2]=['--enrollment-token='+str(args[i+1])]
  if 'workspaces' in args and 'add' in args and '--device' in args:
   device=args[args.index('--device')+1]
   for _ in range(60):
    state=self.admin_request_for(home,'POST','/api/v1/devices/show',{'deviceId':device,'includeLeases':False})
    if state['status']=='online':break
    time.sleep(.1)
   else:raise RuntimeError('Device has no live management-observed peer before workspace registration')
  return super().cli(label,home,*args,**kw)
 def provision(self):
  self.run('provision',[PY,ROOT/'deploy/m3-issuer/provision.py','--issuer-home',self.live/'issuer','--server-home',self.live/'server','--password-pipe'],inp=json.dumps([self.accounts[k]['password'] for k in ('member','admin')]))
  self.cli('server-migrate',self.live/'server','server','migrate')
 def begin(self):
  self.provision()
  path=self.live/'issuer/issuer-v1.json';cfg=json.loads(path.read_text())
  cfg['clients'].append({'id':'m10-fixture','resources':[{'uri':self.base+'/mcp','scopes':['devices:read','calls:read','files:read','files:write','process:exec']}]})
  cfg['accounts'][0]['clients'].append('m10-fixture')
  for account in cfg['accounts']:account['tenant']='m10-isolated'
  cfg['clients'].append({'id':'m10-short','resources':[{'uri':self.base+'/mcp','scopes':['devices:read'],'ttl':5}]})
  cfg['accounts'][0]['clients'].append('m10-short')
  save_json(path,cfg)
  self.apply_extra_policy()
  cfg=json.loads(path.read_text())
  for attachment in self.extra_policy['attachments']:
   for account in cfg['accounts']:
    if account['username']==attachment['username'] and attachment['client_id'] not in account['clients']:account['clients'].append(attachment['client_id'])
  save_json(path,cfg)
  self.start_issuer();self.start_server()
  self.login('client','client',('--client-id','m10-fixture','--calls-read','--files-read','--files-write','--process-exec'))
  self.login('admin','admin',('--calls-read',))
  self.setup_device()
 def close(self):
  if self.summary.get('error'):
   diagnostics=[]
   for logfile in self.live.glob('*.log'):
    for line in logfile.read_text(errors='replace').splitlines()[-30:]:
     try:row=json.loads(line)
     except ValueError:continue
     diagnostics.append({'role':logfile.stem,**{k:row[k] for k in ('event','code','reason','deviceId','epoch','requestId','error','status','exceptionType','message') if k in row}})
   self.summary['diagnosticEvents']=diagnostics
  super().close()
  self.summary['cleanup']={'processes':[{'role':label,'pid':proc.pid,'exit':proc.returncode} for label,proc,_ in self.procs],'allExited':all(p.poll() is not None for _,p,_ in self.procs)}
  for label,proc,_ in self.procs:
   if proc.returncode not in (0,-15):
    log=self.live/(label+'.log')
    self.summary.setdefault('processFailures',[]).append({'role':label,'exit':proc.returncode,'stderrPreview':self.redact(log.read_text(errors='replace') if log.exists() else '')[:300]})
  shutil.rmtree(self.live);shutil.rmtree(self.fixture)
  self.summary['cleanup']['runtimeRemoved']=not self.live.exists();self.summary['cleanup']['fixtureRemoved']=not self.fixture.exists()
 def context(self,name='main',client=None,device=None,workspace=None):
  home=client or self.clone_client(name)
  ctx=self.setup_context(home,adapter_id='m10-'+name+'-'+self.tag,host_user='fixture-owner',host_space='fixture-'+name,target_device=device,target_workspace=workspace)
  return home,ctx

@contextmanager
def client(h,home):
 with open_home(home,'client') as opened:
  c=NativeClient(opened,h.base);c.discover();yield c

def step1(h):
 home,ctx=h.context()
 from meadeo_mcp.doctor import diagnose
 with client(h,home) as c:
  contract={'server':c.records[0]['result'],'tools':[{'name':k,'inputSchema':v,'inputSchemaSha256':hashlib.sha256(json.dumps(v,sort_keys=True).encode()).hexdigest()} for k,v in c.schemas.items()]}
  from meadeo_mcp.verify import contract_mapping
  contract['mapping']=contract_mapping(c.schemas)
  assert all(r['compatibility']=='native_schema_supported' for r in contract['mapping'])
  return {'passed':True,'identity':diagnose(h.base,h.issuer),'protocolVersion':'2026-07-28','contract':contract,'context':ctx,'requests':c.records,'legacyComparisonSource':'Historical source at fixed input; no legacy service contacted','nativeOnly':True}

def step2(h):
 home,ctx=h.context()
 out=h.evidence/('verify-attempt-'+h.tag+'.json')
 proc=h.cli('native-verify',home,'verify','--url',h.base,'--issuer',h.issuer,'--node',h.device,'--workspace',h.workspace,'--workdir',h.ws,'--report',out,ok=False,timeout=120)
 report=json.loads(out.read_text());report['cliExit']=proc.returncode;report['context']=ctx
 if not report['passed']:
  h.summary['workflowFailure']=report
  raise RuntimeError('verify failed: '+json.dumps(report.get('diagnostic')))
 cid=report['workflow']['process']['final']['call_id']
 events=h.cli('ctl-calls-show-include-events',h.live/'admin','ctl','--url',h.base,'calls','show','--id',cid,'--include-events',ok=False)
 report['adminExport']={'exit':events.returncode}
 if events.returncode==0:report['adminExport']['call']=json.loads(events.stdout)
 assert events.returncode==0
 report['requestsAllThroughMCP']=True
 return report

def step3(h):
 from tools.m10.negative import run
 return run(h)

def step4(h):
 from tools.m10.control import run
 return run(h)

def step5(h):
 from tools.m10.concurrency import run
 return run(h)

def step6(h):
 home,ctx=h.context('installed')
 build=json.loads((ROOT/'evidence/m10/build-provenance.json').read_text())
 py=build['installedPython'];cwd=Path(build['cleanCwd'])
 report_path=ROOT/'evidence/m10/installed-wheel-verify.json'
 doctor=h.run('installed-wheel-doctor',[py,'-B','-m','meadeo_mcp','doctor','--url',h.base,'--issuer',h.issuer],cwd=cwd)
 cli=h.run('installed-wheel-verify',[py,'-B','-m','meadeo_mcp','--home',home,'verify','--url',h.base,'--issuer',h.issuer,'--device',h.device,'--workspace',h.workspace,'--workdir',h.ws,'--report',report_path],cwd=cwd,ok=False,timeout=120)
 report=json.loads(report_path.read_text());report['cliExit']=cli.returncode;report['context']=ctx;report['doctor']=json.loads(doctor.stdout);report['installedModule']=build['installed']['module']
 assert cli.returncode==0 and report['passed'] and report['doctor']['identity']['buildSha']==h.summary['build']['buildSha']
 return report

STEPS={1:step1,2:step2,3:step3,4:step4,5:step5,6:step6}
def main():
 p=argparse.ArgumentParser();p.add_argument('--step',type=int,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--input-checkpoint',default='4940824e781ab0448f64c6d0a4eb5bb686844f20');p.add_argument('--topology',default='mac');p.add_argument('--lanes',type=int,default=20);a=p.parse_args()
 if a.topology=='linux-to-mac':
  from tools.m10.remote import RemoteStack
  h=RemoteStack('s'+str(a.step))
 else:h=Stack('s'+str(a.step))
 result={'passed':False};rc=1
 try:
  if a.step==5:
   from tools.m10.concurrency import configure
   configure(h)
  h.begin();result=STEPS[a.step](h);rc=0 if result.get('passed') else 1
 except (Exception,KeyboardInterrupt) as exc:
  h.summary['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000]
  traceback.print_exc(limit=4)
 finally:
  h.close()
  for key in ('controlProgress','concurrencyProgress'):
   if h.summary.get(key) is result:h.summary.pop(key)
  result['run']=h.summary;result['inputCheckpoint']=a.input_checkpoint;result['formalPublication']=False
  save_json(a.report,result)
 print(json.dumps({'passed':result.get('passed',False),'report':str(a.report),'error':h.summary.get('error')}))
 return rc
if __name__=='__main__':raise SystemExit(main())
