"""Real Mac and Linux Compose stacks connected to the native Mac agent."""
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
import time
from tools.m11.run import ROOT,EVIDENCE,SSH,save,sha,redact
from tools.m11.delivery import state,remote,compose
from tools.m10 import acceptance as native
from tools.m16 import harness
from tools.m16.harness import save_json,wait_http

class Stack(native.Stack):
    def __init__(self,label,remote_mode=False):
        super().__init__('m11-'+label)
        self.evidence=EVIDENCE;self.remote_mode=remote_mode;self.remote_started=False
        self.build=json.loads((EVIDENCE/'run-state.json').read_text())
        self.remote=self.build['remote']
        native.PY=str(Path(self.build['local'])/'venv/bin/python');harness.PY=native.PY
        self.summary['topology']='Mac agent -> SSH IPv4 loopback -> Linux container server + issuer' if remote_mode else 'Mac venv server + issuer + native Mac agent'
        self.summary['installedPython']=native.PY
        self.context_counter=0

    def context(self,name='main',**kw):
        self.context_counter+=1
        result=super().context(name+'-'+str(self.context_counter),**kw)
        self.last_context_home=result[0]
        return result

    def start(self,label,argv,log,**kw):
        if label=='server':
            kw['cwd']=self.live
            if 'rollback' in self.label:argv=[argv[0],'-B',ROOT/'tools/m11/server_observe.py',*argv[3:]]
        return super().start(label,argv,log,**kw)

    def start_issuer(self):
        if not self.remote_mode:return super().start_issuer()
        archive=io.BytesIO()
        with tarfile.open(fileobj=archive,mode='w:gz') as tar:
            for role in ('server','issuer'):
                for p in (self.live/role).rglob('*'):
                    if p.is_file():tar.add(p,arcname=str(p.relative_to(self.live)))
        p=subprocess.run(SSH+['umask 077; tar -xzf - -C '+shlex.quote(self.remote)+'/data'],input=archive.getvalue(),capture_output=True,timeout=30)
        if p.returncode:raise RuntimeError(redact(p.stderr.decode())[:300])
        gate=json.loads((EVIDENCE/'preflight-inventory.json').read_text())
        targets=[('server',self.base,gate['ports']['remoteServer']),('issuer',self.issuer,gate['ports']['remoteIssuer'])]
        argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N']
        for _,origin,target in targets:argv+=['-L',f"127.0.0.1:{origin.rsplit(':',1)[1]}:127.0.0.1:{target}"]
        argv+=[SSH[-1]];self.summary['forwardArgv']=argv
        self.tunnel=self.start('ssh-forward',argv,self.live/'ssh-forward.log')
        self.remote_started=True
        compose(self.remote,'up -d',self.summary['steps'],timeout=90)
        self.issuer_proc=None
        wait_http(self.issuer+'/.well-known/openid-configuration',self.tunnel,timeout=30)
        info=json.loads(remote('sudo -n docker inspect meadeo-self-stack-1').stdout)[0]
        self.summary['container']=dict(id=info['Id'],pid=info['State']['Pid'],image=info['Image'],user=info['Config']['User'],
            memory=info['HostConfig']['Memory'],nanoCpus=info['HostConfig']['NanoCpus'],pidsLimit=info['HostConfig']['PidsLimit'],ports=info['HostConfig']['PortBindings'],readOnlyRoot=info['HostConfig']['ReadonlyRootfs'],capDrop=info['HostConfig']['CapDrop'],securityOpt=info['HostConfig']['SecurityOpt'])
        assert self.summary['container']['user']=='1000:1000' and self.summary['container']['memory']==1073741824

    def start_server(self):
        if not self.remote_mode:return super().start_server()
        self.server_proc=None;wait_http(self.base+'/readyz',self.tunnel,timeout=30)

    def db_query(self,sql,params=()):
        if not self.remote_mode:return super().db_query(sql,params)
        code="import sqlite3,json; d=sqlite3.connect('file:"+self.remote+"/data/server/server.sqlite3?mode=ro',uri=True,timeout=3);d.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in d.execute("+repr(sql)+","+repr(tuple(params))+")]))"
        return json.loads(remote('python3 -c '+shlex.quote(code)).stdout)

    def restart(self):
        old_epoch=self.db_query('SELECT epoch FROM device_channels WHERE device_id=?',(self.device,))[0]['epoch']
        home,_=self.context('restart')
        before=self.rpc(home,'server_info',{})
        if self.remote_mode:
            compose(self.remote,'stop',self.summary['steps']);compose(self.remote,'start',self.summary['steps'])
            wait_http(self.base+'/readyz',self.tunnel,timeout=30)
        else:
            self.stop(self.server_proc);self.stop(self.issuer_proc);self.start_issuer();self.start_server()
        for _ in range(150):
            row=self.db_query('SELECT epoch FROM device_channels WHERE device_id=?',(self.device,))
            if row and row[0]['epoch']>old_epoch:break
            time.sleep(.2)
        else:raise RuntimeError('Agent did not reconnect after restart')
        after=self.rpc(home,'server_info',{})
        assert before[0]==after[0]==0
        return dict(oldEpoch=old_epoch,newEpoch=row[0]['epoch'],before=before[1],after=after[1],originalIdentityRetained=True)

    def close(self):
        if self.summary.get('error') and (self.live/'server.log').exists():
            self.summary['readRefusalProbes']=[]
            for line in (self.live/'server.log').read_text(errors='replace').splitlines():
                try:item=json.loads(line)
                except ValueError:continue
                if str(item.get('event','')).startswith('m11.'):self.summary['readRefusalProbes'].append(item)
        if self.remote_mode and self.remote_started:
            logs=remote('sudo -n docker logs meadeo-self-stack-1',ok=False)
            self.summary['containerLogsExit']=logs.returncode
            self.summary['containerLogExcerpt']=redact(logs.stdout+'\n'+logs.stderr)[:6000]
            compose(self.remote,'down',self.summary['steps'],timeout=60)
            self.summary['composeRemoved']=True
            remote('python3 -c '+shlex.quote("import pathlib,shutil; p=pathlib.Path("+repr(self.remote)+")/'data';shutil.rmtree(p);p.mkdir(mode=0o700);(p/'server').mkdir(mode=0o700);(p/'issuer').mkdir(mode=0o700)"))
        return super().close()

def deploy(args):
    state(args);report=dict(passed=False,topologies=[])
    previous=EVIDENCE/'linux-isolated.json'
    if previous.exists():shutil.copyfile(previous,EVIDENCE/('deploy-attempt-'+str(time.time_ns())+'.json'))
    try:
        for mode in ((True,) if os.environ.get('M11_TOPOLOGIES')=='linux' else (False,True)):
            h=Stack('linux' if mode else 'mac',mode);entry=dict(topology='linux-22008' if mode else 'mac',passed=False)
            report['topologies'].append(entry)
            try:
                h.begin()
                entry['contract']=native.step1(h)
                entry['workflow']=native.step2(h)
                entry['restart']=h.restart()
                # A second complete verify is launched outside the source tree from the installed wheel.
                home,context=h.context('installed-m11')
                out=EVIDENCE/('installed-verify-'+h.tag+'.json')
                proc=h.cli('installed-wheel-verify',home,'verify','--url',h.base,'--issuer',h.issuer,
                    '--device',h.device,'--workspace',h.workspace,'--workdir',h.ws,'--report',out,cwd=h.live,timeout=120,ok=False)
                entry['installedVerify']=dict(exit=proc.returncode,report=str(out.relative_to(ROOT)),sha256=sha(out))
                assert proc.returncode==0 and json.loads(out.read_text())['passed']
                entry['passed']=True
            except BaseException as exc:
                entry['error']=redact(str(exc))[:1000];h.summary['error']=entry['error'];raise
            finally:
                h.close();entry['run']=h.summary;save(EVIDENCE/'linux-isolated.json',report)
        report['passed']=True
    finally:
        save(EVIDENCE/'linux-isolated.json',report)
        save(EVIDENCE/'deploy-and-restart.json',dict(passed=report['passed'],topologies=[dict(topology=e['topology'],passed=e['passed'],restart=e.get('restart'),container=e.get('run',{}).get('container'),cleanup=e.get('run',{}).get('cleanup'),composeRemoved=e.get('run',{}).get('composeRemoved')) for e in report['topologies']],
            restartCommands=['deploy/m11/venv.sh serve <venv> <source> <private-data>','sudo -n docker compose --env-file ../compose.env -p meadeo-self -f deploy/compose.meadeo.yml up -d'],productionSwitched=False))
        print(json.dumps(dict(passed=report['passed'],report='evidence/m11/linux-isolated.json')))
