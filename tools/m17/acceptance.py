"""Live M17 acceptance driver. Uses only disposable service/issuer/agent homes.
No mocked business execution or database-manufactured call outcomes.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
os.environ['PYTHONDONTWRITEBYTECODE']='1'
os.environ['PATH']='/Users/model/.nvm/versions/node/v24.15.0/bin:'+os.environ['PATH']
from tools.m16.harness import LiveHarness,save_json,free_origin,wait_http,PY
from meadeo_mcp.redaction import redact_text
from meadeo_mcp.server.observability import FIELDS

CHECKPOINT='778ee4c846663962fa17174713f9ad76c14048da'
SSH=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-p','22008','model@www.desired.cn']

class Harness(LiveHarness):
    def __init__(self,step,topology):
        os.umask(0o077)
        self.tag=secrets.token_hex(4);self.label=f'm17-step{step}-{topology}'
        self.live=Path(tempfile.mkdtemp(prefix='m17-r2-',dir=ROOT/'runtime'))
        self.evidence=self.live/'observed';self.evidence.mkdir(mode=0o700)
        for name in ('server','issuer','admin','client','deps','handoff'):(self.live/name).mkdir(mode=0o700)
        self.agent_home=self.live/'agent'
        self.ws=Path(tempfile.mkdtemp(prefix='m17-ws-',dir='/tmp'))
        (self.ws/'shared').mkdir(mode=0o700);(self.ws/'seed.txt').write_text('m17-live-seed\n')
        self.base,self.issuer=free_origin(),free_origin()
        self.topology=topology;self.remote=None;self.procs=[];self.authenticators={}
        self.accounts={n:{'username':n,'password':secrets.token_urlsafe(24)} for n in ('member','admin')}
        self.extra_policy={'clients':[],'accounts':[],'attachments':[]}
        self.summary=dict(label=self.label,tag=self.tag,steps=[],observations={},topology=topology,
            confirmationFixture='software-webauthn-fmt-none; real hardware not verified')
        for name in ('issuer.mjs','storage.py','direct-tls.mjs','registration.mjs'):
            shutil.copyfile(ROOT/'deploy/m3-issuer'/name,self.live/'deps'/name)
        shutil.copyfile(ROOT/'scripts/m3-browser.mjs',self.live/'deps/m3-browser.mjs')
        (self.live/'deps/node_modules').symlink_to(ROOT/'runtime/m3-deps/node_modules')
        if topology=='linux-22008':
            port_probe=self.run('remote-port-probe',SSH+['python3 -c '+__import__('shlex').quote("import socket,json; found=[]\nfor p in range(18977,18997):\n s=socket.socket()\n try:s.bind(('127.0.0.1',p));found.append(p)\n except OSError:pass\n finally:s.close()\nprint(json.dumps(found))")])
            for port in json.loads(port_probe.stdout):
                s=socket.socket()
                try:s.bind(('127.0.0.1',port));self.base='http://127.0.0.1:'+str(port);break
                except OSError:pass
                finally:s.close()
            else:raise RuntimeError('No isolated forwarding port available')
            self.remote='/home/model/meadeo-self/req_c4eacb8385fa13bf-r2/'+self.tag
        from meadeo_mcp.server.config import build_info
        self.summary.update(runtimeName=self.live.name,fixtureName=self.ws.name,base=self.base,issuer=self.issuer,build=build_info(),serverTopology='Linux 22008 server; local issuer and Mac native agents through this run loopback forwards' if self.remote else 'Mac local isolated issuer/server/agent')
        save_json(self.live/'server/server.json',{'schemaVersion':1,'port':int(self.base.rsplit(':',1)[1]),'issuer':self.issuer,**({'observability':{'errorWindowSeconds':2}} if step==3 else {'observability':{'segmentBytes':4096,'logBytes':67108864,'eventBytes':67108864,'logRetentionSeconds':86400,'eventRetentionSeconds':86400}} if step==4 else {})})

    def run(self,label,argv,*,env=None,cwd=ROOT,timeout=60,ok=True,inp=None,record=True):
        result=subprocess.run([str(a) for a in argv],cwd=cwd,env={**os.environ,**(env or {})},capture_output=True,text=True,timeout=timeout,input=inp,start_new_session=inp is not None)
        if record or result.returncode:
            item=dict(step=label,exit=result.returncode,stdoutBytes=len(result.stdout.encode()),stderrBytes=len(result.stderr.encode()))
            if result.returncode:
                item['stderrExcerpt']=redact_text(result.stderr)[:300]
                if 'dependenc' in label:item['stdoutExcerpt']=redact_text(result.stdout)[-600:]
            self.summary['steps'].append(item)
        if ok and result.returncode:raise RuntimeError(label+' exit '+str(result.returncode)+': '+redact_text(result.stderr or result.stdout)[-300:])
        return result

    def start(self,label,argv,log,**kw):
        if label.startswith('agent-'):
            # Existing exception-only wrapper; it calls the unchanged native agent.
            argv=[argv[0],'-B',ROOT/'tools/m10/agent_entry.py',*argv[3:]] if str(argv[1])=='-m' else [argv[0],'-B',ROOT/'tools/m10/agent_entry.py',*argv[4:]]
        if label=='server':argv=[argv[0],'-B',ROOT/'tools/m17/server_entry.py',*argv[3:]]
        return super().start(label,argv,log,**kw)

    def provision(self):
        self.run('provision',[PY,ROOT/'deploy/m3-issuer/provision.py','--issuer-home',self.live/'issuer','--server-home',self.live/'server','--password-pipe'],inp=json.dumps([self.accounts[n]['password'] for n in ('member','admin')]))
        self.cli('server-migrate',self.live/'server','server','migrate')

    def begin(self):
        if self.label.startswith('m17-step5'):
            self.add_account('peer',username='peer',client_id='m17-peer',resource=self.base+'/mcp',scopes=['devices:read','calls:read','files:read','files:write','process:exec'],tenant='m17-isolated')
        self.provision()
        p=self.live/'issuer/issuer-v1.json';cfg=json.loads(p.read_text())
        cfg['clients'].append({'id':'m17-fixture','resources':[{'uri':self.base+'/mcp','scopes':['devices:read','calls:read','files:read','files:write','process:exec']},{'uri':self.base+'/api/v1','scopes':['calls:read','files:read','files:write','process:exec']}]})
        cfg['accounts'][0]['clients'].append('m17-fixture')
        for account in cfg['accounts']:account['tenant']='m17-isolated'
        save_json(p,cfg)
        self.apply_extra_policy()
        cfg=json.loads(p.read_text())
        for client in cfg['clients']:
            if client['id']=='m17-peer':client['resources'].append({'uri':self.base+'/api/v1','scopes':['calls:read','files:read','files:write','process:exec']})
        save_json(p,cfg)
        self.start_issuer();self.start_server()
        self.login('client','client',('--client-id','m17-fixture','--calls-read','--files-read','--files-write','--process-exec'))
        self.login('admin','admin',('--calls-read',))
        self.setup_device()

    def cli(self,label,home,*args,**kw):
        args=list(args)
        if '--enrollment-token' in args:
            i=args.index('--enrollment-token');args[i:i+2]=['--enrollment-token='+str(args[i+1])]
        if 'workspaces' in args and 'add' in args and '--device' in args:
            device=args[args.index('--device')+1]
            for _ in range(100):
                status=self.admin_request_for(home,'POST','/api/v1/devices/show',{'deviceId':device,'includeLeases':False})
                if status['status']=='online':break
                time.sleep(.1)
        if 'workspaces' in args and ('add' in args or 'confirm-root' in args):
            options={**kw,'ok':False}
            for attempt in range(3):
                result=super().cli(label+f'-attempt{attempt+1}',home,*args,**options)
                if result.returncode==0:return result
                if 'HTTP 503' not in result.stderr:break
                time.sleep(1)
            if kw.get('ok',True):raise RuntimeError(label+': '+redact_text(result.stderr)[:300])
            return result
        return super().cli(label,home,*args,**kw)

    def admin_request_for(self,admin_home,method,path,payload=None,*,workspace=False):
        from meadeo_mcp.server.admin import admin_request
        from meadeo_mcp.server.state import open_home
        with open_home(admin_home,'admin') as opened:
            return admin_request(opened,self.base,method,path,payload,workspace=workspace,response_limit=2*1024*1024)

    def start_server(self):
        if not self.remote:return super().start_server()
        import shlex,tarfile,io
        # Deploy only this candidate, its independent state and locked dependencies.
        self.run('remote-create',SSH+['umask 077; mkdir -p '+shlex.quote(self.remote)])
        import urllib.request
        with urllib.request.urlopen('https://bootstrap.pypa.io/get-pip.py',timeout=60) as response:
            (self.live/'get-pip.py').write_bytes(response.read(4*1024*1024))
        wheels=self.live/'wheels';wheels.mkdir(mode=0o700)
        self.run('linux-wheel-download',['python3','-m','pip','download','--disable-pip-version-check','--require-hashes','--only-binary=:all:',
            '--platform','manylinux_2_34_x86_64','--platform','manylinux_2_28_x86_64','--platform','manylinux2014_x86_64','--python-version','3.14','--abi','cp314','--abi','abi3',
            '--dest',wheels,'-r',ROOT/'locks/m0/sdk.txt','-r',ROOT/'locks/m4/websockets.txt'],timeout=240)
        self.run('bootstrap-wheel',['python3','-m','pip','download','--disable-pip-version-check','--only-binary=:all:','--dest',wheels,'pip'],timeout=120)
        archive=io.BytesIO()
        with tarfile.open(fileobj=archive,mode='w:gz') as tar:
            for path in sorted((ROOT/'meadeo_mcp').rglob('*.py')):tar.add(path,arcname=str(path.relative_to(ROOT)))
            for path in (ROOT/'locks/m0/sdk.txt',ROOT/'locks/m4/websockets.txt'):tar.add(path,arcname=str(path.relative_to(ROOT)))
            tar.add(ROOT/'tools/m17/server_entry.py',arcname='tools/m17/server_entry.py')
            tar.add(self.live/'get-pip.py',arcname='get-pip.py')
            tar.add(wheels,arcname='wheels')
            for path in sorted((self.live/'server').rglob('*')):
                if path.is_file():tar.add(path,arcname='home/'+str(path.relative_to(self.live/'server')))
        result=subprocess.run(SSH+['tar -xzf - -C '+shlex.quote(self.remote)],input=archive.getvalue(),capture_output=True,timeout=30)
        if result.returncode:raise RuntimeError(redact_text(result.stderr.decode())[:300])
        self.run('remote-dependencies',SSH+[f'cd {shlex.quote(self.remote)} && chmod 700 home home/private && python3 -m venv --without-pip venv && venv/bin/python get-pip.py --disable-pip-version-check --no-cache-dir --no-index --find-links=wheels && venv/bin/pip install --disable-pip-version-check --no-cache-dir --no-index --find-links=wheels --require-hashes -r locks/m0/sdk.txt -r locks/m4/websockets.txt'],timeout=240)
        # Stdin lifetime controls only our child. EOF or signal always reaps it.
        wrapper="""import os,signal,subprocess,sys,json
p=subprocess.Popen(['venv/bin/python','-B','tools/m17/server_entry.py','--home','home','server','serve'],start_new_session=True)
def stop(*a):
 if p.poll() is None:
  os.killpg(p.pid,signal.SIGTERM)
  try:p.wait(timeout=15)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
 print(json.dumps(dict(event='m17.remote_child_exit',exit=p.returncode)),file=sys.stderr,flush=True)
 raise SystemExit(0)
signal.signal(signal.SIGHUP,stop);signal.signal(signal.SIGTERM,stop)
try:
 import select
 while p.poll() is None:
  if select.select([sys.stdin],[],[],.2)[0] and not os.read(sys.stdin.fileno(),1):break
finally:stop()
"""
        port=self.base.rsplit(':',1)[1];ip=self.issuer.rsplit(':',1)[1]
        argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-L',f'127.0.0.1:{port}:127.0.0.1:{port}',
            '-R',f'127.0.0.1:{ip}:127.0.0.1:{ip}',SSH[-1],f'cd {shlex.quote(self.remote)} && PYTHONDONTWRITEBYTECODE=1 python3 -c '+shlex.quote(wrapper)]
        self.remote_start_argv=argv
        stream=open(self.live/'server.log','ab')
        self.server_proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
        self.procs.append(('remote-server-and-forward',self.server_proc,stream))
        wait_http(self.base+'/readyz',self.server_proc,timeout=30)

    def restart_server(self):
        old_epoch=self.db_query('SELECT epoch FROM device_channels WHERE device_id=?',(self.device,))[0]['epoch']
        self.stop(self.server_proc)
        if self.remote:
            stream=open(self.live/'server.log','ab')
            self.server_proc=subprocess.Popen(self.remote_start_argv,stdin=subprocess.PIPE,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            self.procs.append(('remote-server-restarted',self.server_proc,stream))
            wait_http(self.base+'/readyz',self.server_proc,timeout=30)
        else:self.start_server()
        return old_epoch,agent_online(self,old_epoch)

    def stop(self,proc,timeout=15):
        if self.remote and proc is getattr(self,'server_proc',None) and proc.poll() is None:
            proc.stdin.close()
            try:proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:return super().stop(proc,timeout)
            return proc.returncode
        return super().stop(proc,timeout)

    def db_query(self,sql,params=()):
        if not self.remote:return super().db_query(sql,params)
        import shlex
        code="import sqlite3,json; d=sqlite3.connect('file:"+self.remote+"/home/server.sqlite3?mode=ro',uri=True);d.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in d.execute("+repr(sql)+","+repr(params)+")]))"
        return json.loads(self.run('remote-readonly-observation',SSH+['python3 -c '+shlex.quote(code)],record=False).stdout)

    def diagnostics(self):
        rows=self.db_query('SELECT envelope FROM diagnostic_records ORDER BY seq')
        return [json.loads(r['envelope']) for r in rows]

    def log_rows(self):
        if not self.remote:
            raw=''.join(p.read_text() for p in sorted((self.live/'server/diagnostics').glob('diagnostic-*.jsonl')))
        else:
            import shlex
            code="from pathlib import Path; print(''.join(p.read_text() for p in sorted(Path('"+self.remote+"/home/diagnostics').glob('diagnostic-*.jsonl'))))"
            raw=self.run('remote-log-read',SSH+['python3 -c '+shlex.quote(code)],record=False).stdout
        return [json.loads(line) for line in raw.splitlines() if line]

    def snapshot(self):return self.admin_request('GET','/api/v1/status')
    def metric(self):return self.admin_request('GET','/api/v1/metrics')
    def call(self,home,tool,args,key=None):
        args={'async':True,**args}
        if tool=='write_file':args={'mode':'rewrite',**args}
        if tool=='read_file':args={'offset':0,'length':4096,**args}
        body,headers=self.prepare_mcp(home,tool,args,key=key or '')
        status,reply=self.post_mcp(home,body,headers)
        if status!=200:raise RuntimeError(f'MCP HTTP {status} '+redact_text(json.dumps(reply))[:200])
        payload=self.payload(reply)
        cid=payload.get('call_id') or payload.get('callId')
        if not cid:
            raise RuntimeError('No durable call: '+redact_text(json.dumps(reply))[:300])
        return cid,reply

    def wait_call(self,cid,states=('succeeded','failed','unknown','reconciling'),timeout=35):
        end=time.time()+timeout
        while time.time()<end:
            rows=self.db_query('SELECT state,error,request_id AS requestId FROM call_details WHERE call_id=?',(cid,))
            if rows and rows[0]['state'] in states:return rows[0]
            time.sleep(.15)
        raise RuntimeError('Durable call did not reach '+str(states))

    def cleanup(self):
        # Unpause our fault-injected agents before requesting graceful shutdown.
        for label,proc,stream in self.procs:
            if proc.poll() is None:
                try:os.kill(proc.pid,signal.SIGCONT)
                except ProcessLookupError:pass
        self.close()
        failures=[]
        for label,proc,stream in self.procs:
            if proc.returncode not in (0,-15,-9):
                raw=(self.live/('server.log' if 'server' in label else 'issuer.log' if label=='issuer' else f'{label}.log'))
                failures.append(dict(label=label,exit=proc.returncode,stderrExcerpt=redact_text(raw.read_text(errors='replace')[:300]) if raw.exists() else 'No stderr file available'))
        if self.remote and (self.live/'server.log').exists():
            raw=(self.live/'server.log').read_text(errors='replace')
            for line in raw.splitlines():
                try:item=json.loads(line)
                except ValueError:continue
                if item.get('event')=='m17.remote_child_exit' and item.get('exit') not in (None,0):
                    failures.append(dict(label='remote-server-child',exit=item['exit'],stderrExcerpt=redact_text(raw)[:300],
                        stderrSource='registered combined server stream prefix',exitEvent=item))
        self.summary['childFailures']=failures
        self.summary['cleanup']={'allRegisteredProcessesExited':all(p.poll() is not None for _,p,_ in self.procs),'registeredProcessCount':len(self.procs)}
        if self.remote:
            import shlex
            self.run('remote-remove',SSH+['rm -rf -- '+shlex.quote(self.remote)],record=False)
            self.summary['cleanup']['remoteRunRemoved']=True
        for origin in (self.base,self.issuer):
            host,port='127.0.0.1',int(origin.rsplit(':',1)[1])
            s=socket.socket();s.settimeout(.5);busy=s.connect_ex((host,port))==0;s.close()
            if busy:self.summary['cleanup'].setdefault('conflictingPorts',[]).append(port)
        self.summary['cleanup']['portsReleased']=not self.summary['cleanup'].get('conflictingPorts')
        self.summary['cleanup']['processes']=[dict(role=label,pid=proc.pid,exit=proc.returncode) for label,proc,_ in self.procs]
        shutil.rmtree(self.live);shutil.rmtree(self.ws)
        self.summary['cleanup']['runtimeRemoved']=True
        if not self.summary['cleanup']['portsReleased']:raise RuntimeError('Registered test port has another listener after our children exited')


def seed(h):
    h.begin()
    home=h.clone_client('dialog-a')
    ctx=h.setup_context(home,adapter_id='m17-'+h.tag,host_user='fixture-user',host_space='fixture-space')
    return home,ctx


def first(h,home):
    success,_=h.call(home,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='m17-marker.txt',content='m17-real-write-'+h.tag),key='m17-write-'+h.tag)
    good=h.wait_call(success)
    fail,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='missing-'+h.tag))
    bad=h.wait_call(fail)
    assert good['state']=='succeeded' and bad['state']=='failed',(good,bad)
    end=time.time()+5
    while True:
        logs=h.log_rows()
        if any(r['callId']==fail and r['event']=='call.failed' for r in logs):break
        if time.time()>end:raise RuntimeError('Committed diagnostics not drained to log')
        time.sleep(.05)
    assert len(logs)>=10
    assert all(set(FIELDS)<=r.keys() for r in logs)
    assert all(r['actorDiagId'] and r['conversationDiagId'] and r['targetVersion'] for r in logs if r['callId'] in (success,fail))
    states={r['event'] for r in logs};assert {'call.queued','call.dispatched','call.acknowledged','call.succeeded','call.failed'}<=states,states
    refusals=[]
    for label,tool,args in [
        ('semantic_path','read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='../outside',offset=0,length=128)),
        ('absent_process','read_process_output',dict(deviceId=h.device,workspaceId=h.workspace,session_id='00000000-0000-4000-8000-000000000001',stream='stdout',mode='bytes',offset=0,length=128))]:
        body,headers=h.prepare_mcp(home,tool,args)
        status,reply=h.post_mcp(home,body,headers);payload=h.payload(reply)
        assert status==200 and reply['result']['isError'] and payload['code'] and payload['requestId'] and payload['nextAction'],reply
        assert json.loads(reply['result']['content'][0]['text'])==payload
        assert not payload.get('callId') and not payload.get('call_id')
        rows=h.db_query("SELECT envelope FROM diagnostic_access WHERE json_extract(envelope,'$.requestId')=?",(payload['requestId'],))
        assert rows and json.loads(rows[-1]['envelope'])['nextAction']
        refusals.append(dict(scenario=label,httpStatus=status,payload=payload,diagnostic=json.loads(rows[-1]['envelope']),textMatchesStructured=True))
    from meadeo_mcp.server.protocol import client_result,RESULT_LIMIT
    frame=client_result('read_file',{'content':'x'*(RESULT_LIMIT+1)},'acceptance-frame-bound')
    assert frame['truncated'] and frame['nextAction'] and frame['retainedBytes']==0
    return dict(successCallId=success,failureCallId=fail,success=good,failure=bad,logRows=len(logs),samples=logs,
        refusalResponses=refusals,responseBoundCheck=frame,responseBoundSource='direct common response encoder; live refusal paths above',
        credentialScanPassed=scan(h,[logs,refusals]),userOutputSeparated=True,migration=legacy_migration(h))


def legacy_migration(h):
    import tarfile,io
    from meadeo_mcp.server.state import open_home
    from meadeo_mcp.server.store import migrate
    baseline=h.live/'legacy-code';baseline.mkdir(mode=0o700)
    raw=subprocess.check_output(['git','archive','37581f732549b3d0be5db812bbc1d34f4409284e','meadeo_mcp'],cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:tar.extractall(baseline,filter='data')
    home=h.live/'legacy-home';home.mkdir(mode=0o700)
    result=h.run('create-v20-from-input',[PY,'-B','-m','meadeo_mcp','--home',home,'server','migrate'],cwd=baseline)
    assert json.loads(result.stdout)['schemaVersion']==20
    with sqlite3.connect(home/'server.sqlite3') as db:
        before={name:db.execute('SELECT count(*) FROM '+name).fetchone()[0] for name, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        db.backup(sqlite3.connect(h.live/'v20-backup.sqlite3'))
    with open_home(home,'server') as opened:first=migrate(opened);again=migrate(opened)
    with sqlite3.connect(home/'server.sqlite3') as db:
        after={name:db.execute('SELECT count(*) FROM '+name).fetchone()[0] for name in before}
        assert before==after
        assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    negative=h.live/'negative-home';shutil.copytree(home,negative)
    with sqlite3.connect(negative/'server.sqlite3') as db:
        db.execute('CREATE TABLE unexpected_marker(value TEXT)');db.commit()
        before_bad=hashlib.sha256(''.join(db.iterdump()).encode()).hexdigest()
    result=h.run('reject-conflicting-schema',[PY,'-B','-m','meadeo_mcp','--home',negative,'server','migrate'],ok=False)
    assert result.returncode!=0
    with sqlite3.connect(negative/'server.sqlite3') as db:after_bad=hashlib.sha256(''.join(db.iterdump()).encode()).hexdigest()
    assert before_bad==after_bad
    return dict(sourceSchema=20,targetSchema=21,originalTablesUnchanged=before==after,repeatedMigration=again['migration'],negativeExit=result.returncode,negativeRolledBack=before_bad==after_bad,backupKeptUntilCleanup=True)


def scan(h,payload):
    raw=json.dumps(payload).encode()
    secrets_to_check=[v['password'] for v in h.accounts.values()]
    for p in h.live.glob('*/private/oauth.json'):
        def collect(v):
            if isinstance(v,dict):
                for k,x in v.items():
                    if k.lower() in ('accesstoken','refreshtoken','clientsecret','token') and isinstance(x,str):secrets_to_check.append(x)
                    else:collect(x)
            elif isinstance(v,list):
                for x in v:collect(x)
        collect(json.loads(p.read_text()))
    assert not any(s and s.encode() in raw for s in secrets_to_check),'credential in projection'
    return True


def agent_online(h,old_epoch=0):
    end=time.time()+20
    while time.time()<end:
        snap=h.snapshot()
        if snap['devices'] and snap['devices'][0]['online'] and snap['devices'][0]['leaseEpoch']>old_epoch:return snap
        time.sleep(.2)
    raise RuntimeError('Agent failed to authenticate fresh lease')


def restart_agent(h):
    old=h.db_query('SELECT epoch FROM device_channels WHERE device_id=?',(h.device,))[0]['epoch']
    h.stop(h.agent_proc)
    h.agent_proc=h.start('agent-reconnected',[PY,'-B','-m','meadeo_mcp','--home',h.agent_home,'agent','run'],h.live/'agent-reconnected.log')
    return old,agent_online(h,old)


def refresh_consents(h):
    from meadeo_mcp.server.state import open_home
    from meadeo_mcp.oauth_client import run as oauth_run,save_login
    groups={};observed=[]
    for path in h.live.glob('*/private/oauth.json'):
        data=json.loads(path.read_text())
        groups.setdefault(data['refreshToken'],[]).append((path,data))
    for members in groups.values():
        path,old=members[0];binding=old['binding']
        assert binding['origin']==h.base
        with open_home(path.parent.parent,binding['role']) as opened:
            oauth_run(opened,argparse.Namespace(action='refresh',url=h.base))
        renewed=json.loads(path.read_text())
        assert renewed['binding']==binding and renewed['scope']==old['scope']
        # Clones share one existing consent; propagate its rotated credentials
        # using the product's checked private save, preserving every host key.
        for peer,data in members[1:]:
            assert data['binding']==binding and data['scope']==old['scope']
            with open_home(peer.parent.parent,binding['role']) as opened:save_login(opened,binding,renewed)
        observed.append(dict(role=binding['role'],updatedPrivateHomes=[p.parent.parent.name for p,_ in members],
            sameIdentityResourceAndConsent=True,sameScopes=True,mechanism='existing OAuth refresh-token grant'))
    return observed


def pagination_seed(h,home):
    # Two authorized workspaces, genuine MCP dispatch and native agent reads.
    other_path=h.ws/'pagination-workspace';other_path.mkdir(mode=0o700)
    (other_path/'shared').mkdir(mode=0o700);(other_path/'seed.txt').write_text('pagination-real\n')
    add=h.cli('pagination-workspace-add',h.live/'admin','ctl','--url',h.base,'workspaces','add',
        '--device',h.device,'--path',other_path,'--label','m17-pagination','--permissions','read,write,exec')
    other_workspace=json.loads(add.stdout)['workspaceId']
    h.cli('pagination-workspace-confirm',h.live/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',other_workspace)
    other=h.clone_client('pagination-other')
    h.setup_context(other,adapter_id='m17-pagination-'+h.tag,host_user='fixture-user',host_space='fixture-space',target_workspace=other_workspace)
    groups={h.workspace:[],other_workspace:[]}
    for i in range(102):
        if i==51:h.summary['grantRefresh']=refresh_consents(h)
        for client,workspace in ((home,h.workspace),(other,other_workspace)):
            cid,_=h.call(client,'read_file',dict(deviceId=h.device,workspaceId=workspace,path='seed.txt'))
            # Observe real committed state over the authenticated API; opening
            # a separate SSH connection per poll can exceed the real grant TTL.
            end=time.time()+30
            while time.time()<end:
                visible=h.admin_request('GET','/api/v1/calls/'+cid)
                if visible['state'] in ('succeeded','failed','unknown','reconciling'):break
                time.sleep(.02)
            assert visible['state']=='succeeded',visible['state']
            groups[workspace].append(cid)
    h.login('pagination-reader','admin',('--client-id','m17-fixture','--calls-read-only'),account_key='member')
    return groups,h.live/'pagination-reader'


def pagination_pages(h,home,reader,expected):
    from urllib.parse import urlencode
    def collect(ordinary=False):
        after=None;ids=[];pages=[];queue=[]
        while True:
            query=dict(includeQueue=1,workspace=h.workspace,limit=100)
            if after:query['after']=after
            path='/api/v1/calls?'+urlencode(query)
            if ordinary:
                code,page=ordinary_get(h,reader,home,path);assert code==200,(code,page)
            else:page=h.admin_request('GET',path)
            part=[r['call_id'] for r in page['calls']]
            assert part==sorted(part) and len(part)<=100
            assert all(r['workspaceId']==h.workspace for r in page['calls'])
            assert {q['callId'] for q in page['queued']}<=set(part)
            assert page['countScope']=='authorized_page' and page['counts']['scope']['visiblePage']==len(part)
            ids+=part;queue+=page['queued'];pages.append(dict(callIds=part,queued=page['queued'],hasMore=page['hasMore'],nextCursor=page['nextCursor']))
            if not page['hasMore']:break
            assert part and page['nextCursor']==part[-1]
            after=page['nextCursor']
        assert len(ids)==len(set(ids)) and set(ids)==set(expected),(len(ids),len(expected))
        assert len(pages)>=2
        return dict(pages=pages,callCount=len(ids),queued=queue,noOmissions=True,noDuplicates=True)
    return dict(privileged=collect(),ordinary=collect(True))


def step2(h,home):
    groups,reader=pagination_seed(h,home)
    idle=h.snapshot();assert idle['queueDepth']==0 and idle['active']['total']==0
    denied={}
    for name,token in [('anonymous',None),('ordinary_mcp',h.client_token(home))]:
        status,body=h.http_request('GET','/api/v1/status',token=token)
        assert status in (401,403) and 'devices' not in body
        denied[name]={'status':status,'noDetails':True}
    os.kill(h.agent_proc.pid,signal.SIGSTOP)
    try:
        calls=[]
        for i in range(6):
            cid,_=h.call(home,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='status-marker.txt',content='real-'+str(i)),key='status-'+str(i))
            calls.append(cid)
        held=h.snapshot()
        actual=h.db_query("SELECT state,count(*) AS n FROM call_queue GROUP BY state")
        q=sum(r['n'] for r in actual if r['state']=='queued')
        a=sum(r['n'] for r in actual if r['state']=='active')
        assert held['queueDepth']==q and held['active']['total']==a and q>0,(held,actual)
        cli=h.run('ctl-status-json',['python3','-B','-m','meadeo_mcp','--home',h.live/'admin',
            'ctl','--url',h.base,'status','--json'],env={'PATH':str(Path(PY).parent)+':'+os.environ['PATH']})
        cli_json=json.loads(cli.stdout);assert cli_json['queueDepth']==q
        pagination=pagination_pages(h,home,reader,groups[h.workspace]+calls)
        assert {r['callId'] for r in pagination['privileged']['queued']}==set(calls)-{
            r['callId'] for r in held['active']['items']}
    finally:os.kill(h.agent_proc.pid,signal.SIGCONT)
    for cid in calls:h.wait_call(cid)
    settled=h.snapshot();assert settled['queueDepth']==0
    bad_queries=[]
    for query in ('includeQueue=1&after=invalid','includeQueue=1&limit=101','includeQueue=1&limit=1&limit=2','includeQueue=1&unknown=1'):
        code,body=ordinary_get(h,reader,home,'/api/v1/calls?'+query);assert code==400
        bad_queries.append(dict(query=query,status=code))
    cursor=pagination['privileged']['pages'][0]['nextCursor']
    cli_page=h.cli('calls-list-page',h.live/'admin','ctl','--url',h.base,'calls','list','--workspace',h.workspace,'--include-queue','--after',cursor,'--limit','17')
    cli_data=json.loads(cli_page.stdout)
    assert [r['call_id'] for r in cli_data['calls']]==[r for r in sorted(groups[h.workspace]+calls) if r>cursor][:17]
    pagination.update(otherWorkspace=next(w for w in groups if w!=h.workspace),
        otherWorkspaceCallCount=102,invalidQueries=bad_queries,cliExit=cli_page.returncode,cliContinuationMatched=True,
        executionStateSource='authenticated live calls API; held queue counts independently compared with read-only runtime database')
    h.stop(h.agent_proc)
    for _ in range(80):
        offline=h.snapshot()
        if not offline['devices'][0]['online']:break
        time.sleep(.1)
    assert 'registered_device_offline' in offline['alerts']
    old,recovered=restart_agent(h)
    assert recovered['devices'][0]['deviceId']==h.device
    return dict(idle=idle,held=held,heldDatabaseQueueCounts=actual,cliExit=cli.returncode,cliObserved=cli_json,
        cliCommand='python3 -B -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" status --json',
        settled=settled,offline=offline,recovered=recovered,denied=denied,pagination=pagination,credentialScanPassed=scan(h,[idle,held,offline,recovered]))


def step3(h,home):
    before=h.metric()
    args=dict(deviceId=h.device,workspaceId=h.workspace,path='metrics-marker.txt',content='real-metrics-'+h.tag)
    cid,_=h.call(home,'write_file',args,key='metrics-idem');h.wait_call(cid)
    after_success=h.metric()
    replay,_=h.call(home,'write_file',args,key='metrics-idem');assert replay==cid
    after_replay=h.metric();after_repeat=h.metric()
    assert after_replay['counters']==after_repeat['counters']==after_success['counters']
    fail,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='missing-metric'))
    h.wait_call(fail);after_failure=h.metric()
    assert after_failure['counters']['failed']==before['counters']['failed']+1
    assert after_success['counters']['succeeded']==before['counters']['succeeded']+1
    assert after_success['latency']['execution']['count']>before['latency']['execution']['count']
    assert after_success['latency']['execution']['sumSeconds']>before['latency']['execution']['sumSeconds']
    assert 'recent_call_errors' in after_failure['alerts']
    time.sleep(2.2)
    recovered=h.metric();assert 'recent_call_errors' not in recovered['alerts']
    status,denied=h.http_request('GET','/api/v1/metrics');assert status==401
    with_counts=h.metric();assert with_counts['counters']['authorization_rejected']>recovered['counters']['authorization_rejected']
    old,new=restart_agent(h);reconnected=h.metric();assert reconnected['counters']['reconnections']>with_counts['counters']['reconnections']
    return dict(actualUrl=h.base+'/api/v1/metrics',format='application/json',parser='json.loads',before=before,afterSuccess=after_success,
        afterReplay=after_replay,afterFailure=after_failure,recovered=recovered,afterAuthRefusal=with_counts,afterReconnect=reconnected,
        successCallId=cid,failureCallId=fail,delta={k:after_failure['counters'][k]-before['counters'][k] for k in before['counters']},
        latencySource='committed queue started_at/finished_at real wall clock',recoveryWindowSeconds=2,defaultWindowSeconds=300,
        readiness=diagnostic_readiness(h,home),credentialScanPassed=scan(h,[before,after_failure]))


def server_filesystem(h,label,code):
    if h.remote:
        import shlex
        return h.run(label,SSH+['cd '+shlex.quote(h.remote)+' && python3 -c '+shlex.quote(code)],record=False)
    return h.run(label,[PY,'-B','-c',code.replace("Path('home')",'Path('+repr(str(h.live/'server'))+')')],record=False)


def wait_alert(h,name,present=True):
    end=time.time()+15
    while time.time()<end:
        status=h.snapshot()
        if (name in status['alerts'])==present:return status
        time.sleep(.1)
    raise RuntimeError('Diagnostic alert did not reach expected state: '+name)


def wait_ready(h,code):
    end=time.time()+15
    while time.time()<end:
        status,body=h.http_request('GET','/readyz')
        if status==code:return dict(httpStatus=status,body=body)
        time.sleep(.1)
    raise RuntimeError('Readiness did not reach HTTP '+str(code))


def diagnostic_readiness(h,home):
    # Genuine filesystem write denial; no diagnostic counters or call results
    # are manufactured. Only this run's private diagnostic directory changes.
    server_filesystem(h,'deny-diagnostic-write',"from pathlib import Path;(Path('home')/'diagnostics').chmod(0o500)")
    try:
        cid,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
        h.wait_call(cid)
        failed=wait_alert(h,'diagnostic_persistence_unavailable')
        failed_ready=wait_ready(h,503)
        assert not failed_ready['body']['ready'] and 'callId' not in failed_ready['body']
    finally:server_filesystem(h,'restore-diagnostic-write',"from pathlib import Path;(Path('home')/'diagnostics').chmod(0o700)")
    recovered=wait_alert(h,'diagnostic_persistence_unavailable',False);recovered_ready=wait_ready(h,200)
    # Shrink a real projection quota, then accept a real offline queued call.
    # Terminal projections may be discarded; the nonterminal one must survive.
    h.stop(h.server_proc)
    code="import json;from pathlib import Path;p=Path('home')/'server.json';c=json.loads(p.read_text());c['observability']['eventBytes']=128;p.write_text(json.dumps(c));p.chmod(0o600)"
    server_filesystem(h,'small-live-event-quota',code)
    h.restart_server()
    h.stop(h.agent_proc)
    end=time.time()+15
    while h.snapshot()['devices'][0]['online'] and time.time()<end:time.sleep(.1)
    pending,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
    exhausted=wait_alert(h,'diagnostic_capacity_exhausted');exhausted_ready=wait_ready(h,503)
    rows=h.db_query('SELECT seq,envelope FROM diagnostic_records WHERE call_id=?',(pending,))
    assert rows and h.db_query('SELECT state FROM call_details WHERE call_id=?',(pending,))[0]['state']=='queued'
    restart_agent(h);assert h.wait_call(pending)['state']=='succeeded'
    restored=wait_alert(h,'diagnostic_capacity_exhausted',False);restored_ready=wait_ready(h,200)
    return dict(storageFailure=dict(callId=cid,status=failed,readiness=failed_ready,recovered=recovered,recoveredReadiness=recovered_ready,source='owner diagnostic-directory mode 0500 then 0700'),
        capacityExhaustion=dict(callId=pending,status=exhausted,readiness=exhausted_ready,recovered=restored,recoveredReadiness=restored_ready,
            actualNonterminalDiagnosticBytes=sum(len(r['envelope'].encode()) for r in rows),quotaBytes=128,nonterminalEvidenceRetained=True),
        publicDisclosure='health result only; no private diagnostic reason or call/actor/conversation identifiers')


def audit_cli(h,cid,label):
    path=(ROOT/'evidence/m17'/('call-audit-'+h.topology+'-'+h.tag+'.json')) if label=='initial-audit' else h.live/(label+'.json')
    if label=='initial-audit':h.summary['auditArtifact']=str(path.relative_to(ROOT))
    proc=h.cli('audit-export-'+label,h.live/'admin','ctl','--url',h.base,'audit','export','--call',cid,'--output',path)
    exported=json.loads(path.read_text())
    st=path.stat();assert st.st_mode&0o777==0o600 and st.st_nlink==1
    assert exported['callId']==cid and exported['output']['truncated']
    assert exported['output']['originalBytes']==exported['output']['retainedBytes']+exported['output']['droppedBytes']
    assert scan(h,exported)
    return exported,path,proc.returncode


def diagnostic_files(h):
    code="""import json,os
from pathlib import Path
p=Path('home/diagnostics')
files=[dict(name=f.name,bytes=f.stat().st_size,mode=oct(f.stat().st_mode&0o777),nlink=f.stat().st_nlink) for f in sorted(p.glob('diagnostic-*.jsonl'))]
print(json.dumps(dict(files=files,cursor=json.loads((p/'cursor.json').read_text()))))
"""
    if h.remote:
        import shlex
        return json.loads(h.run('remote-diagnostic-stat',SSH+['cd '+shlex.quote(h.remote)+' && python3 -c '+shlex.quote(code)],record=False).stdout)
    return json.loads(h.run('diagnostic-stat',[PY,'-B','-c',code.replace("'home/diagnostics'",repr(str(h.live/'server/diagnostics')))],record=False).stdout)


def drained_diagnostics(h):
    # Database commits precede the independent log worker. Compare only after
    # a real drain, rather than treating the asynchronous interval as a loss.
    end=time.time()+15
    while time.time()<end:
        rows=h.log_rows()
        seqs=[r['diagnosticSeq'] for r in rows]
        expected=[r['seq'] for r in h.db_query('SELECT seq FROM diagnostic_records ORDER BY seq')]
        if seqs==expected:
            assert len(seqs)==len(set(seqs))
            return rows
        time.sleep(.1)
    raise RuntimeError('Diagnostic worker did not drain committed sequences')


def retention_restart(h,home):
    calls=[]
    for i in range(4):
        cid,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
        assert h.wait_call(cid)['state']=='succeeded';calls.append(cid)
    h.snapshot()
    before=drained_diagnostics(h);files=diagnostic_files(h)
    assert len(files['files'])>=3 and len(before)>=20
    seqs=[r['diagnosticSeq'] for r in before]
    assert len(seqs)==len(set(seqs))
    prior_epoch,_=h.restart_server()
    cid,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
    h.wait_call(cid);h.snapshot()
    normal=h.log_rows();normal_files=diagnostic_files(h)
    assert normal[:len(before)]==before
    # Crash once after a new real call event is fsynced and before its cursor.
    import shlex
    if h.remote:
        code="from pathlib import Path;p=Path('home/m17-crash-after-log');p.write_text('armed');p.chmod(0o600)"
        h.run('arm-fsync-interruption',SSH+['cd '+shlex.quote(h.remote)+' && python3 -c '+shlex.quote(code)])
    else:save_json(h.live/'server/m17-crash-after-log',{'armed':True})
    try:h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
    except Exception:pass # The transport may close after the real admission.
    end=time.time()+15
    while h.server_proc.poll() is None and time.time()<end:time.sleep(.05)
    assert h.server_proc.poll() is not None,'controlled cursor window not reached'
    interrupted=h.log_rows();interrupted_files=diagnostic_files(h)
    disk_max=max(r['diagnosticSeq'] for r in interrupted)
    assert disk_max>interrupted_files['cursor']['emitted'],interrupted_files
    # Add an explicitly incomplete tail to our private log, never to the DB.
    code="""import os
from pathlib import Path
p=sorted(Path('home/diagnostics').glob('diagnostic-*.jsonl'))[-1]
with p.open('ab') as f:f.write(b'{"incomplete":');f.flush();os.fsync(f.fileno())
"""
    if h.remote:h.run('incomplete-tail',SSH+['cd '+shlex.quote(h.remote)+' && python3 -c '+shlex.quote(code)])
    else:h.run('incomplete-tail',[PY,'-B','-c',code.replace("'home/diagnostics'",repr(str(h.live/'server/diagnostics')))])
    h.restart_server();h.snapshot()
    restored=drained_diagnostics(h);restored_files=diagnostic_files(h)
    seqs=[r['diagnosticSeq'] for r in restored]
    assert len(seqs)==len(set(seqs))
    assert restored[:len(interrupted)]==interrupted
    assert all(f['bytes']<=4096 and f['mode']=='0o600' and f['nlink']==1 for f in restored_files['files'])
    marker=h.snapshot()['retention'][0]
    assert marker['truncated'] and marker['incompleteTailBytes']==14
    return dict(beforeFiles=files,normalRestartFiles=normal_files,interruptedFiles=interrupted_files,
        interruptedDiskMaxSeq=disk_max,restoredFiles=restored_files,diagnosticSeqs=seqs,
        retainedRowsBeforeRestart=len(before),noDuplicateOrMissing=True,fullSegmentsPreserved=True,
        allSegmentsWithinQuota=True,controlledCrashWindow='after_log_fsync_before_cursor',
        incompleteTailMarker=marker)


def step4(h,home):
    restart_check=retention_restart(h,home)
    # Apply real small quotas only after retained-record restart was verified.
    cfg=dict(segmentBytes=4096,logBytes=16384,eventBytes=5000,logRetentionSeconds=2,eventRetentionSeconds=2)
    if h.remote:
        import shlex
        code="import json,os;from pathlib import Path;p=Path('home/server.json');c=json.loads(p.read_text());c['observability']="+repr(cfg)+";p.write_text(json.dumps(c));p.chmod(0o600)"
        h.run('small-quota-configuration',SSH+['cd '+shlex.quote(h.remote)+' && python3 -c '+shlex.quote(code)])
    else:
        p=h.live/'server/server.json';config=json.loads(p.read_text());config['observability']=cfg;save_json(p,config)
    h.restart_server()
    cid,_=h.call(home,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='audit-marker.txt',content='m17-audit-'+h.tag),key='audit-real')
    h.wait_call(cid)
    initial,path,rc=audit_cli(h,cid,'initial-audit')
    refused=h.cli('audit-overwrite-denied',h.live/'admin','ctl','--url',h.base,'audit','export','--call',cid,'--output',path,ok=False)
    assert refused.returncode!=0
    link=h.live/'symlink-export.json';link.symlink_to(path)
    denied=h.cli('audit-symlink-denied',h.live/'admin','ctl','--url',h.base,'audit','export','--call',cid,'--output',link,ok=False)
    assert denied.returncode!=0
    calls=[]
    for i in range(12):
        new,_=h.call(home,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='quota-marker.txt',content='quota-'+str(i)),key='quota-'+str(i))
        h.wait_call(new);calls.append(new)
    # Actual elapsed retention interval, with a write-bearing readiness probe to run maintenance.
    quota=h.snapshot();time.sleep(2.2);h.http_request('GET','/readyz');expired=h.snapshot()
    final,_,_=audit_cli(h,cid,'trimmed-audit')
    assert final['eventsTruncated'] and final['eventWatermark']['dropped_bytes']>0
    assert expired['retention'] and expired['retention'][0]['truncated']
    access=h.db_query("SELECT envelope FROM diagnostic_access WHERE json_extract(envelope,'$.event')='audit.export'")
    assert len(access)>=3
    # Original immutable replay/recovery evidence survives projection retention.
    authoritative=h.db_query('SELECT count(*) AS n FROM events WHERE call_id=?',(cid,))[0]['n']
    assert authoritative>=5
    replay,_=h.call(home,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='audit-marker.txt',content='m17-audit-'+h.tag),key='audit-real')
    assert replay==cid
    before_restart=h.metric()
    prior_epoch,reconnected=h.restart_server()
    after_restart=h.metric()
    assert after_restart['counters']['queued']==before_restart['counters']['queued']
    assert after_restart['counters']['succeeded']==before_restart['counters']['succeeded']
    restored,_,_=audit_cli(h,cid,'after-server-restart')
    assert restored['actorDiagId']==initial['actorDiagId'] and restored['revision']==initial['revision']
    assert restored['eventsTruncated'] and restored['sideEffectState']=='confirmed'
    counts=h.db_query('SELECT count(*) AS n FROM call_details')
    return dict(retainedRestart=restart_check,callId=cid,audit=initial,auditAfterRetention=final,exportExit=rc,mode='0600',nlink=1,overwriteDenied=True,symlinkDenied=True,
        quotaStatus=quota,expiredStatus=expired,retentionMarker=expired['retention'],auditAccessCount=len(access),
        authoritativeEventsRetained=authoritative,idempotentReplayPreserved=True,serverRestartPreservedAuditAndCounters=True,afterServerRestart=restored,userWorkspaceUntouchedByCleanup=True,
        scope='disposable_instance_diagnostic_projections_only',productHistoryPolicy='authoritative events and receipts preserved; diagnostic export reports missing projections explicitly',
        credentialScanPassed=scan(h,[initial,final,quota,expired]))


def agent_counts(h,cid):
    rows=[]
    for p in h.live.glob('agent-*.log'):
        for line in p.read_text(errors='replace').splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('callId',r.get('call_id'))==cid:rows.append(r)
    return dict(received=sum(r.get('event')=='agent.receive' for r in rows),
                result=sum(r.get('event')=='agent.result' for r in rows),
                executedInfo=sum(r.get('event')=='agent.executed' for r in rows))


def capture(h,cid,label):
    cli=h.cli('calls-show-'+label,h.live/'admin','ctl','--url',h.base,'calls','show','--id',cid,'--include-events')
    call=json.loads(cli.stdout)
    audit,path,rc=audit_cli(h,cid,'fault-'+label)
    records=[r for r in h.diagnostics() if r['callId']==cid]
    dispatched=h.db_query("SELECT count(*) AS n FROM events WHERE call_id=? AND type='dispatched'",(cid,))[0]['n']
    return dict(callId=cid,requestId=call['requestId'],state=call['state'],error=call.get('error'),
        callsShow=call,status=h.snapshot(),metrics=h.metric(),audit=audit,logs=records,
        dispatched=dispatched,agent=agent_counts(h,cid),nextAction=records[-1]['nextAction'] if records else 'Inspect original receipt; do not replay.')


def ordinary_get(h,reader,host,path,*,sse=False):
    from meadeo_mcp.server.state import open_home
    from meadeo_mcp.host_adapter import sign_headers
    with open_home(host,'client') as opened:
        headers=sign_headers(opened,'GET',path.split('?')[0],b'',origin=h.base)
    if sse:headers['Accept']='text/event-stream'
    return h.http_request('GET',path,headers=headers,token=h.client_token(reader,'admin'))


def step5(h,home):
    matrix=[]
    h.summary["observations"]["faultMatrix"]=matrix
    # Offline admission: accepted durable queued call, never dispatched until restore.
    h.stop(h.agent_proc)
    for _ in range(80):
        if not h.snapshot()['devices'][0]['online']:break
        time.sleep(.1)
    offline_id,_=h.call(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt'))
    time.sleep(.3)
    offline=capture(h,offline_id,'offline-before')
    assert offline['dispatched']==0 and offline['agent']['received']==0
    old,recovered=restart_agent(h);h.wait_call(offline_id)
    offline['recovery']=capture(h,offline_id,'offline-after');offline['scenario']='device_offline';offline['sideEffects']='none_read_only';matrix.append(offline)
    # Freeze immediately after observing a fresh real heartbeat, so the four
    # second execution deadline precedes the six second heartbeat timeout.
    from datetime import datetime
    for _ in range(30):
        heart=h.db_query("SELECT last_heartbeat,(julianday('now')-julianday(last_heartbeat))*86400 AS serverAge FROM device_leases WHERE device_id=? AND ended_at IS NULL",(h.device,))
        if heart and heart[0]['serverAge'] is not None and heart[0]['serverAge']<.3:break
        time.sleep(.05)
    else:raise RuntimeError('Could not observe fresh heartbeat for execution deadline fault')
    os.kill(h.agent_proc.pid,signal.SIGSTOP)
    try:
        timeout_id,_=h.call(home,'get_device_info',dict(deviceId=h.device))
        verdict=h.wait_call(timeout_id,states=('failed','reconciling','unknown'),timeout=6)
        timeout_row=capture(h,timeout_id,'timeout-before')
        assert verdict['error']=='device_timeout',verdict
    finally:os.kill(h.agent_proc.pid,signal.SIGCONT)
    time.sleep(.5)
    timeout_row.update(scenario='call_timeout',sideEffects='none_read_only',deadlineSource='server exchange four second deadline; client request completed earlier')
    timeout_row['afterLateFrame']=capture(h,timeout_id,'timeout-after');matrix.append(timeout_row)
    # Invalid auth: no call is fabricated, and no device dispatch occurs.
    before=h.metric();status,denied=h.http_request('GET','/api/v1/status',token='invalid-m17-fixture')
    after=h.metric();assert status==401
    assert after['counters']['dispatched']==before['counters']['dispatched']
    matrix.append(dict(scenario='authentication_rejected',statusCode=status,requestId=denied.get('requestId'),callId=None,
        publicError='authorization_rejected',sideEffects='none',dispatchDelta=0,status=h.snapshot(),metricsBefore=before,metricsAfter=after,
        nextAction=denied.get('nextAction'),recovery='Use independent authorized management credential; status succeeds.',auditSource='durable diagnostic_access request.refused; no call exists before authentication'))
    # Occupy exactly the existing two context slots and eight queued positions.
    # Three-second bounded background process activity lets heartbeats continue.
    process_calls=[]
    for i in range(2):
        cid,_=h.call(home,'start_process',dict(deviceId=h.device,workspaceId=h.workspace,command='sleep 4',cwd='.',timeout_ms=0,run_timeout_ms=10000),key='capacity-hold-'+str(i))
        process_calls.append(cid)
    # Pause only our file operations by taking the agent's process until the bounded batch is accepted.
    os.kill(h.agent_proc.pid,signal.SIGSTOP)
    try:
        queued=[]
        for i in range(10):
            body,headers=h.prepare_mcp(home,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='seed.txt',offset=0,length=128,**{'async':True}))
            code,reply=h.post_mcp(home,body,headers)
            payload=h.payload(reply)
            if payload.get('call_id'):queued.append(payload['call_id'])
            elif payload.get('code')=='capacity_exhausted':capacity=dict(httpStatus=code,publicCode=payload['code'],requestId=payload.get('requestId'));break
        else:raise RuntimeError('Existing context queue limit did not reject the next call')
        held=h.snapshot();assert held['queueDepth']>=8
        assert 'queue_capacity_80_percent' in held['alerts']
        refusal_audit=h.db_query("SELECT envelope FROM diagnostic_access WHERE json_extract(envelope,'$.requestId')=? AND json_extract(envelope,'$.event')='tool.refused'",(capacity['requestId'],))
        assert len(refusal_audit)==1
        assert h.metric()['counters']['admission_rejected']>=1
    finally:os.kill(h.agent_proc.pid,signal.SIGCONT)
    for cid in queued:h.wait_call(cid)
    for cid in process_calls:h.wait_call(cid)
    capacity.update(scenario='queue_capacity',contextActiveLimit=2,contextQueueLimit=8,queuedCalls=queued,refusalAudit=[json.loads(r['envelope']) for r in refusal_audit],
        statusAtRefusal=held,statusAfterRecovery=h.snapshot(),metrics=h.metric(),sideEffects='capacity refusal has no call and zero dispatch; occupying process runs are explicit fixture work',
        recovery='Allow original calls to finish; do not increase M16 limits.',auditSource='request/tool refusal plus original admitted call records')
    matrix.append(capacity)
    before_restart=h.metric();old_epoch,snap=restart_agent(h);after_restart=h.metric()
    assert after_restart['counters']['reconnections']>before_restart['counters']['reconnections']
    matrix.append(dict(scenario='agent_restart_reconnect',deviceId=h.device,oldEpoch=old_epoch,newEpoch=snap['devices'][0]['leaseEpoch'],
        sameDeviceId=True,status=snap,metricsBefore=before_restart,metricsAfter=after_restart,
        originalCall=capture(h,offline_id,'after-restart-original'),sideEffects='original read is not replayed',recovery='Authenticated original device reconnected on fresh epoch.'))
    # Same authorization, 20 separately issued trusted conversations.
    h.summary["observations"]["faultScenariosExecuted"]=len(matrix)
    conversations=[home]
    for i in range(1,20):
        new=h.clone_client('dialog-'+str(i))
        h.setup_context(new,adapter_id='m17-lane-'+str(i)+'-'+h.tag,host_user='fixture-user',host_space='fixture-space')
        conversations.append(new)
    h.summary['grantRefreshBeforeLanes']=refresh_consents(h)
    def lane(pair):
        i,client=pair;content='lane-'+str(i)+'-'+h.tag
        cid,_=h.call(client,'write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='same-name.txt',content=content),key='lane-write-'+str(i))
        h.wait_call(cid)
        read,_=h.call(client,'read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='same-name.txt'))
        r=h.wait_call(read);assert r['state']=='succeeded'
        result=json.loads(h.db_query('SELECT result FROM call_details WHERE call_id=?',(read,))[0]['result'])
        assert result.get('content')==content,(i,result)
        proc,_=h.call(client,'start_process',dict(deviceId=h.device,workspaceId=h.workspace,command='printf '+content,cwd='.',timeout_ms=0,run_timeout_ms=5000),key='lane-process-'+str(i))
        h.wait_call(proc)
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.verify import NativeClient
        with open_home(client,'client') as opened:
            native=NativeClient(opened,h.base,timeout=35)
            native.discover()
            final=native.settle(native.call('get_tool_result',{'call_id':proc},allow_error=True),process=True)
            assert final.get('exit_code')==0 and final.get('process_state')=='exited',final
            output=native.settle(native.call('read_process_output',dict(deviceId=h.device,workspaceId=h.workspace,session_id=final['session_id'],stream='stdout',mode='bytes',offset=0,length=256)))
            assert output['stdout']['data']==content
        return dict(processOutputMatched=True,lane=i,writeCallId=cid,readCallId=read,processCallId=proc,expectedSha256=hashlib.sha256(content.encode()).hexdigest(),contentMatched=True)
    with ThreadPoolExecutor(max_workers=4) as pool:lanes=list(pool.map(lane,enumerate(conversations)))
    h.summary["observations"]["lanes"]=lanes
    # A valid management-audience calls:read token is still an ordinary reader.
    h.login('member-reader','admin',('--client-id','m17-fixture','--calls-read-only'),account_key='member')
    reader=h.live/'member-reader'
    own=lanes[0]['writeCallId'];other=lanes[1]['writeCallId']
    code,body=ordinary_get(h,reader,home,'/api/v1/calls/'+own);assert code==200,(code,body)
    checks=[]
    for foreign in (other,):
        for suffix,sse in [('',False),('/events',False),('/events',True)]:
            code,body=ordinary_get(h,reader,home,'/api/v1/calls/'+foreign+suffix,sse=sse)
            assert code in (403,404) and foreign not in json.dumps(body),(code,body)
            checks.append(dict(scope='same_account_other_conversation',resource='events_sse' if sse else 'events' if suffix else 'call_details',status=code,noContent=True))
    for path in ('/api/v1/audit/calls/'+other,'/api/v1/status','/api/v1/metrics'):
        code,body=ordinary_get(h,reader,home,path);assert code==403 and 'devices' not in body
        checks.append(dict(scope='ordinary_management_audience',resource=path.split('/')[3],status=code,noContent=True))
    code,page=ordinary_get(h,reader,home,'/api/v1/calls?includeQueue=1');assert code==200
    visible={r['call_id'] for r in page['calls']};assert other not in visible and own in visible
    # Independent test subject, separately paired device, same audit manager.
    h.login('peer-client','client',('--client-id','m17-peer','--calls-read','--files-read','--files-write','--process-exec'),account_key='peer')
    peer=h.live/'peer-client';peer_dev=h.setup_device_for(peer,h.live/'peer-agent',h.ws/'peer',label='peer')
    peer_context=h.setup_context(peer,adapter_id='m17-peer-'+h.tag,host_user='peer-user',host_space='peer-space',target_device=peer_dev['deviceId'],target_workspace=peer_dev['workspaceId'])
    foreign,_=h.call(peer,'write_file',dict(deviceId=peer_dev['deviceId'],workspaceId=peer_dev['workspaceId'],path='peer.txt',content='peer-private'),key='peer-write')
    h.wait_call(foreign)
    for suffix,sse in [('',False),('/events',False),('/events',True)]:
        code,body=ordinary_get(h,reader,home,'/api/v1/calls/'+foreign+suffix,sse=sse)
        assert code in (403,404) and foreign not in json.dumps(body)
        checks.append(dict(scope='other_test_subject',resource='events_sse' if sse else 'events' if suffix else 'call_details',status=code,noContent=True))
    code,body=ordinary_get(h,reader,home,'/api/v1/audit/calls/'+foreign);assert code==403
    privileged,_,_=audit_cli(h,foreign,'privileged-peer')
    # Actual native CLI file/search/process workflow from the accepted M10 surface.
    report_path=h.live/'native-verify.json'
    native=h.cli('native-verify',home,'verify','--url',h.base,'--issuer',h.issuer,'--device',h.device,'--workspace',h.workspace,'--workdir','M17-isolated','--report',report_path,ok=False,timeout=180)
    native_report=json.loads(report_path.read_text());assert native.returncode==0,(native.returncode,native_report.get('diagnostic'))
    for item in lanes:
        ac=agent_counts(h,item['writeCallId']);assert ac['received']==1 and ac['result']==1,ac
        item['actualAgent']=ac
    diags=h.diagnostics();unique={r['conversationDiagId'] for r in diags if r['callId'] in {x['writeCallId'] for x in lanes}}
    assert len(unique)==20
    return dict(faultMatrix=matrix,concurrentConversations=lanes,conversationDiagIdCount=len(unique),sameAuthorization=True,
        isolationChecks=checks,ordinaryOwnReadStatus=200,ordinaryListVisibleCount=len(visible),listContainsOtherConversation=False,
        privilegedAudit=privileged,independentAdminAccessLogged=True,nativeCliExit=native.returncode,nativeCliPassed=native_report.get('passed'),
        credentialScanPassed=scan(h,[matrix,checks,privileged]),limitations=['Software WebAuthn fixture only; no real hardware confirmation.','Read-only timeout does not establish exactly-once for arbitrary external effects.'])


def run(args):
    h=Harness(args.step,args.topology)
    report=dict(requirementId='req_c4eacb8385fa13bf',revision=2,inputCheckpoint=args.input_checkpoint,step=args.step,passed=False)
    try:
        home,ctx=seed(h)
        report['observed']=first(h,home) if args.step==1 else globals()['step'+str(args.step)](h,home)
        report['passed']=True
    except Exception as exc:
        report['failure']={'type':type(exc).__name__,'stderrExcerpt':redact_text(str(exc))[:300]}
        # Preserve useful, bounded, redacted service error details on failed startup.
        report['diagnosticFailures']=[]
        for logfile in h.live.glob('*.log'):
            for line in logfile.read_text(errors='replace').splitlines()[-80:]:
                try:item=json.loads(line)
                except ValueError:continue
                if any(x in str(item.get('event','')) for x in ('error','exception','refused','unconfirmed','discarded','invalid','workspace')):
                    report['diagnosticFailures'].append({'role':logfile.stem,**{k:v for k,v in item.items() if k in ('event','reason','code','errorCode','exceptionType','message','requestId')}})
        for name in ('server.log','issuer.log'):

            p=h.live/name
            if p.exists():report.setdefault('failureLogs',{})[name]=redact_text(p.read_text(errors='replace')[:300])
    finally:
        try:h.cleanup()
        except Exception as exc:report['cleanupFailure']=redact_text(str(exc))[:300];report['passed']=False
        report['execution']=h.summary
        save_json(ROOT/args.report,report)
    print(json.dumps({'report':args.report,'passed':report['passed'],'failure':report.get('failure')}))
    return 0 if report['passed'] else 1

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--step',type=int,choices=range(1,6),required=True);p.add_argument('--topology',choices=('mac','linux-22008'),required=True);p.add_argument('--input-checkpoint',default=CHECKPOINT);p.add_argument('--report',required=True)
    sys.exit(run(p.parse_args()))
