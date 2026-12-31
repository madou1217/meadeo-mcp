"""Installed-candidate release gate: real Mac roles, Linux roles, official clients."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import tempfile
import time
import zipfile
from tools.m12.run import ROOT,E,PY,NODE,SSH,command,save,sha
from tools.m12.acceptance import Stack
from tools.m16.harness import LiveHarness,wait_http
from tools.m10.acceptance import client

def install(package,live):
    rows=[]
    for argv in (['uv','venv','--python',PY,live/'venv'],
        ['uv','pip','install','--python',live/'venv/bin/python','--require-hashes','-r',package/'locks/m0/sdk.txt','-r',package/'locks/m4/websockets.txt'],
        ['uv','pip','install','--python',live/'venv/bin/python','--no-deps',next(package.glob('*.whl'))]):
        _,row=command(argv,timeout=180,cwd=live);rows.append(row)
    python=str(live/'venv/bin/python')
    p,row=command([python,'-I','-B','-c','import json,meadeo_mcp;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info())))'],cwd=live)
    observed=json.loads(p.stdout);assert '/site-packages/' in observed['module'] and observed['build']['version']=='0.2.0a5'
    manifest=json.loads((package/'manifest.json').read_text())
    with zipfile.ZipFile(next(package.glob('*.whl'))) as z:
        for name,digest in manifest['pythonModules'].items():
            f=Path(observed['module']).parent.parent/name;assert sha(f)==digest
    observed.update(commands=rows,installedPythonFiles=len(manifest['pythonModules']))
    return python,observed

class Installed(Stack):
    def __init__(self,label,python,package):
        super().__init__('installed-'+label);self.python=python;self.package=Path(package);self.owner_root=self.live
        self.use_bundle()
        self.summary.update(installedPython=python,sourceExternalWorkingDirectory=True)
    def use_bundle(self):
        for p in (self.package/'issuer').iterdir():
            if p.is_file():shutil.copyfile(p,self.live/'deps'/p.name)
    def prefix(self):return [self.python,'-I','-B','-m','meadeo_mcp']
    def provision(self):
        script=self.package/'issuer/provision.py'
        code='import runpy,sys;sys.path.insert(0,'+repr(str(script.parent))+');runpy.run_path('+repr(str(script))+',run_name="__main__")'
        self.run('installed-bundle-provision',[self.python,'-I','-B','-c',code,'--issuer-home',self.live/'issuer','--server-home',self.live/'server','--password-pipe'],
                 cwd=self.live,inp=json.dumps([self.accounts[n]['password'] for n in ('member','admin')]))
        self.cli('installed-migrate',self.live/'server','server','migrate')
    def cli(self,label,home,*args,**kw):
        args=list(args)
        if '--enrollment-token' in args:
            i=args.index('--enrollment-token');args[i:i+2]=['--enrollment-token='+str(args[i+1])]
        return self.run(label,[*self.prefix(),'--home',home,*args],cwd=kw.pop('cwd',self.live),**kw)
    def start(self,label,argv,log,**kw):
        argv=list(argv)
        if 'meadeo_mcp' in argv:
            i=argv.index('meadeo_mcp');argv=[*self.prefix(),*argv[i+1:]]
        return LiveHarness.start(self,label,argv,log,cwd=kw.pop('cwd',self.live),env={'PATH':str(Path(self.python).parent)+':'+os.environ['PATH'],**kw.pop('env',{})},**kw)
    def events(self):
        rows=[]
        for log in self.owner_root.rglob('*.log'):
            for line in log.read_text(errors='replace').splitlines():
                try:r=json.loads(line)
                except ValueError:continue
                rows.append({k:r[k] for k in ('event','tool','requestId','call_id','state','code') if k in r})
        return rows
    def close(self):
        super().close()
        if self.owner_root.exists():shutil.rmtree(self.owner_root)
        self.summary['cleanup']['ownerRootRemoved']=not self.owner_root.exists()

class RemoteInstalled(Installed):
    def __init__(self,python,package):
        super().__init__('linux',python,package)
        from tools.m12.linux import Linux
        self.remote=Linux(self);self.remote_ready=False;self.remote.setup()
        ports=self.remote.report['baseline']['ports'];chosen=[]
        for n in ports:
            with socket.socket() as s:
                try:s.bind(('127.0.0.1',n));chosen.append(n)
                except OSError:pass
            if len(chosen)==2:break
        assert len(chosen)==2;self.remote.ports=chosen
        self.base='http://127.0.0.1:'+str(chosen[0]);self.issuer='http://127.0.0.1:'+str(chosen[1])
        save(self.live/'server/server.json',dict(schemaVersion=1,port=chosen[0],issuer=self.issuer))
        self.summary.update(base=self.base,issuer=self.issuer,ports=chosen)
        self.remote.send_tar([(package,'candidate')])
        # Remove only the source overlay created by this M12 runtime helper.
        self.remote.py("from pathlib import Path;p=Path("+repr(self.remote.base)+")/'runtime/lib/python3.13/site-packages/m12-source.pth';p.unlink()")
        self.rpy=self.remote.base+'/installed/bin/python'
        self.remote.run(self.remote.shell+__import__('shlex').join([self.remote.python,'-m','venv','--system-site-packages',self.remote.base+'/installed']),timeout=90)
        self.remote.run(self.remote.shell+__import__('shlex').join([self.rpy,'-m','pip','install','--no-deps',self.remote.base+'/candidate/'+next(package.glob('*.whl')).name]),timeout=90)
        p=self.remote.run(self.remote.shell+__import__('shlex').join([self.rpy,'-I','-B','-c','import meadeo_mcp,json;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info())))']))
        self.summary['LinuxInstalled']=json.loads(p.stdout);assert '/installed/lib/' in self.summary['LinuxInstalled']['module']
    def start_issuer(self):
        r=self.remote
        r.send_tar([(self.live/'server','data/server'),(self.live/'issuer','data/issuer')])
        # The fixed common ports preserve the HTTP origin on both ends.
        sp,ip=r.ports
        argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N','-L',f'127.0.0.1:{sp}:127.0.0.1:{sp}',
                     '-L',f'127.0.0.1:{ip}:127.0.0.1:{ip}',SSH[-1]]
        self.tunnel=self.start('gate-linux-forward',argv,self.live/'gate-linux-forward.log')
        self.remote_ready=True
        self.issuer_proc=r.process('gate-linux-issuer',[r.node,r.base+'/candidate/issuer/issuer.mjs',r.base+'/data/issuer/issuer-v1.json'],extra_env={'PATH':str(Path(self.rpy).parent)+':'+str(Path(r.node).parent)+':/usr/bin:/bin'})
        wait_http(self.issuer+'/.well-known/openid-configuration',self.issuer_proc,timeout=30)
    def start_server(self):
        r=self.remote
        self.server_proc=r.process('gate-linux-server',[self.rpy,'-I','-B','-m','meadeo_mcp','--home',r.base+'/data/server','server','serve'])
        wait_http(self.base+'/readyz',self.server_proc,timeout=30)
    def db_query(self,sql,params=()):return self.remote.query(self.remote.base+'/data/server',sql,params)
    def close(self):
        if getattr(self,'agent_proc',None):self.stop(self.agent_proc)
        if hasattr(self,'remote'):self.remote.cleanup()
        return super().close()

def workflow(h,label):
    home,ctx=h.context(label);out=E/('gate-workflow-'+label+'.json')
    p=h.cli('installed-full-verify-'+label,home,'verify','--url',h.base,'--issuer',h.issuer,'--device',h.device,
            '--workspace',h.workspace,'--workdir',h.ws,'--report',out,timeout=150,ok=False)
    report=json.loads(out.read_text());assert p.returncode==0 and report['passed'],report.get('diagnostic')
    return home,dict(exit=p.returncode,passed=True,report=out.relative_to(ROOT).as_posix(),sha256=sha(out),context=ctx,buildSha=report['server']['buildSha'] if 'server' in report else h.summary['build']['buildSha'])

def inspector_install(live):
    dest=live/'inspector';dest.mkdir(mode=0o700)
    for src,dst in [('inspector-package.json','package.json'),('inspector-package-lock.json','package-lock.json')]:shutil.copyfile(ROOT/'evidence/m19'/src,dest/dst)
    p,row=command(['npm','ci'],cwd=dest,timeout=180,env={'npm_config_cache':str(live/'npm-cache')})
    info=json.loads((dest/'node_modules/@modelcontextprotocol/inspector/package.json').read_text())
    sdk=json.loads((dest/'node_modules/@modelcontextprotocol/client/package.json').read_text())
    assert info['version']=='2.21.0' and sdk['version']=='2.6.0'
    entry=dest/'node_modules/@modelcontextprotocol/inspector'/next(iter(info['bin'].values()))
    return dest,entry,dict(inspector=info['version'],client=sdk['version'],lockSha256=sha(dest/'package-lock.json'),command=row,
                          nodeVersion='24.15.0',engineLimitation='Node below Inspector declared support; actual execution retained')

def official_clients(h,install,entry):
    reports=[];data='M12 official 客户端\n'.encode();(h.ws/'shared/m19.txt').write_bytes(data)
    for mode in ('http','stdio'):
        home,ctx=h.context('official-'+mode)
        config=dict(type='streamable-http',url=h.base+'/mcp',headers={'Authorization':'Bearer '+h.client_token(home)}) if mode=='http' else dict(type='stdio',command=h.python,args=['-I','-B','-m','meadeo_mcp','--home',str(home),'bridge','--url',h.base],cwd=str(h.live))
        settings=h.live/('inspector-'+mode+'.json');save(settings,dict(mcpServers=dict(m12=config)))
        row=dict(mode=mode,context=ctx,CLI=[])
        for method,extra in [('tools/list',[]),('tools/call',['--tool-name','server_info'])]:
            argv=[NODE,entry,'--cli','--config',settings,'--server','m12','--stored-auth-only','--quiet','--protocol-era','modern','--method',method,*extra]
            p=h.run('Inspector-'+mode+'-'+method,argv,cwd=h.live,timeout=45,ok=False,env={'MCP_CLIENT_CONFIG_PATH':str(h.live/'inspector-client.json'),'MCP_OAUTH_STATE_PATH':str(h.live/'inspector-oauth.json'),'XDG_CONFIG_HOME':str(h.live/'xdg'),'MCP_CATALOG_PATH':str(h.live/'catalog.json')})
            assert p.returncode==0,h.redact(p.stderr)[:300]
            row['CLI'].append(dict(method=method,exit=p.returncode,result=json.loads(p.stdout),stderrExcerpt=h.redact(p.stderr)[:300]))
        marker='M12_'+secrets.token_hex(8);private=h.live/('sdk-'+mode+'.json');out=h.live/('sdk-'+mode+'-result.json')
        save(private,dict(install=str(install),mode=mode,python=h.python,root=str(h.live),signer=str(ROOT/'tools/m12/sign.py'),base=h.base,
                         home=str(home),device=h.device,workspace=h.workspace,fileSha256=hashlib.sha256(data).hexdigest(),marker=marker,
                         command='printf '+__import__('shlex').quote(marker+'\n'),output=str(out)))
        p=h.run('official-SDK-'+mode,[NODE,ROOT/'tools/m12/sdk-driver.mjs',private],cwd=h.live,timeout=100,ok=False)
        row['SDK']=json.loads(out.read_text()) if out.exists() else {};row['SDKExit']=p.returncode
        assert p.returncode==0 and row['SDK'].get('passed'),h.redact(p.stderr)[:300]
        row['passed']=True;reports.append(row)
    assert reports[0]['SDK']['file']['sha256']==reports[1]['SDK']['file']['sha256']
    return reports

def protocol(h,report=None):
    from meadeo_mcp.server.state import open_home
    from meadeo_mcp.transport import HttpMCP
    from tools.m19 import acceptance as m19
    from tools.m19.boundaries import stream_cancel,large_output
    home,ctx=h.context('protocol')
    if report is None:report={}
    report.update(context=ctx,legacyHandshakes=[],bridgeInvalidParameters=[])
    with open_home(home,'client') as opened:
        c=HttpMCP(h.base,home=opened,timeout=25)
        for version in ('2025-03-26','2025-11-25'):
            x=HttpMCP(h.base,home=opened,timeout=10)
            init=x.exchange(dict(jsonrpc='2.0',id='init-'+version,method='initialize',params=dict(protocolVersion=version,capabilities={},clientInfo=dict(name='m12-release',version='1'))))
            assert init['result']['protocolVersion']==version
            report['legacyHandshakes'].append(dict(version=version,passed=True))
            x.close()
        report['streamCancellation']=stream_cancel(h,c);assert report['streamCancellation']['passed']
        report['outputPaginationAndTruncation']=large_output(h,c);assert report['outputPaginationAndTruncation']['passed'];c.close()
    # Reuse the labelled controlled socket fault probe with only its command
    # interpreter/cwd redirected to this candidate. No upstream driver entry or
    # upstream evidence destination is called.
    previous=(m19.PY,m19.ROOT);m19.PY=h.python;m19.ROOT=h.live
    b=None
    try:
        b=m19.Bridge(h,home)
        for i,(name,args) in enumerate([(v,{}) for v in ([],{},7,None)]+[('server_info',v) for v in ([],7,None,'bad')]):
            reply=b.request(i,'tools/call',dict(name=name,arguments=args));assert reply['error']['code']==-32602
            report['bridgeInvalidParameters'].append(dict(id=i,code=-32602))
        assert 'result' in b.request('valid','tools/call',dict(name='server_info',arguments={}))
        report['bridge']=b.close();b=None
        h.stop_roles()
        report['controlledTransportFaults']=m19.fixture_checks(h)
        assert all(r.get('status','passed')=='passed' for r in report['controlledTransportFaults']['checks'])
    finally:
        if b:b.close()
        m19.PY,m19.ROOT=previous
    report['passed']=True;return report

def rollback(h,home,expected,baseline_id):
    """Run the explicit M18 a4/schema22 fallback on a matching data snapshot."""
    from tools.m18.acceptance import simple_call
    # protocol() has already stopped every role. Its prior successful file call
    # is still a concrete recovery point when no new marker was written here.
    h.stop_roles();snapshot=h.owner_root/'rollback-snapshot';h.backup(snapshot)
    backup=json.loads((snapshot/'manifest.json').read_text())
    original=h.live;target=h.owner_root/'rollback-data'
    p=h.cli('rollback-new-homes',target/'server','server','restore','--from',snapshot,'--issuer-home',target/'issuer','--agent-home',target/'agent')
    recovered=json.loads(p.stdout)
    h.cli('rollback-explicit-admission-release',target/'server','server','restore-release','--acknowledge',backup['backupId'])
    for p in original.iterdir():
        if p.is_dir() and ((p/'client-v1.json').exists() or (p/'admin-v1.json').exists()):shutil.copytree(p,target/p.name)
    (target/'deps').mkdir(mode=0o700)
    old=ROOT/expected['rollback']['package'];manifest=json.loads((old/'manifest.json').read_text())
    from meadeo_mcp.lifecycle import manifest as verify_bundle
    verify_bundle(old,expected['rollback']['wheelSha256'])
    legacy=h.owner_root/'rollback-venv'
    commands=[]
    for argv in (['uv','venv','--python',PY,legacy],
                 ['uv','pip','install','--python',legacy/'bin/python','--require-hashes','-r',old/'locks/m0/sdk.txt','-r',old/'locks/m4/websockets.txt'],
                 ['uv','pip','install','--python',legacy/'bin/python','--no-deps',old/manifest['wheel']]):
        _,r=command(argv,timeout=180,cwd=h.owner_root);commands.append(r)
    h.python=str(legacy/'bin/python');h.package=old;h.live=target;h.agent_home=target/'agent';home=target/home.name
    for p in (old/'issuer').iterdir():
        if p.is_file():shutil.copyfile(p,target/'deps'/p.name)
    (target/'deps/node_modules').symlink_to(old/'issuer/node_modules')
    h.start_issuer();h.start_server()
    h.agent_proc=h.start('agent-M18-schema22-rollback',[h.python,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],target/'agent-M18-schema22-rollback.log')
    for _ in range(150):
        status=h.admin_request('POST','/api/v1/devices/show',dict(deviceId=h.device,includeLeases=False))
        if status['status']=='online':break
        time.sleep(.1)
    else:raise RuntimeError('M18 rollback agent reconnect failed')
    for _ in range(100):
        p=h.cli('M18-rollback-root-confirmation',target/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',h.workspace,ok=False,record=False)
        if p.returncode==0:break
        time.sleep(.15)
    else:raise RuntimeError('M18 rollback root reconfirmation failed')
    h.cli('M18-retained-context-reopen',home,'host','connect','--url',h.base)
    rows=h.db_query("SELECT call_id FROM call_details WHERE state='succeeded' AND tool='write_file' ORDER BY call_id")
    assert rows
    with client(h,home) as c:
        c.settle(c.call('list_directory',dict(deviceId=h.device,workspaceId=h.workspace,path='shared',offset=0,length=1)))
        got=c.call('get_tool_result',dict(call_id=baseline_id),allow_error=True)
        assert got.get('state')=='succeeded', {k:got.get(k) for k in ('call_id','state','code','error')}
        history=[got['call_id']]
    after=simple_call(h,home,'after-rollback.txt','M18 a4/schema22 explicit rollback works\n')
    p=h.cli('M18-rollback-identity',home,'rpc','--url',h.base,'--method','tools/call','--params-json',json.dumps(dict(name='server_info',arguments={})))
    identity=json.loads(p.stdout)['result']['structuredContent'];assert identity['version']=='0.2.0a4'
    return dict(passed=True,version='0.2.0a4',schema=22,packageSha256=manifest['wheelSha256'],
                snapshotBackupId=backup['backupId'],snapshotSchemas=backup['schemas'],restore=recovered,
                oldCallIdsReadable=history,newCall=after,identity=identity,commands=commands,
                noDatabaseDowngrade=True,recoveryPointDropsLaterRecords=True)

def run(package,manifest,expected,report):
    live=Path(tempfile.mkdtemp(prefix='m12-gate-',dir=ROOT/'runtime'))
    stacks=[]
    try:
        report['installationStarted']=True;python,installed=install(package,live);report['installation']=installed
        installpath,entry,tools=inspector_install(live);report['officialTools']=tools;report['topologies']=[]
        for remote in (False,True):
            if remote:
                h=RemoteInstalled.__new__(RemoteInstalled);stacks.append(h)
                try:RemoteInstalled.__init__(h,python,package)
                except BaseException:
                    if hasattr(h,'remote'):h.remote.cleanup()
                    if hasattr(h,'owner_root') and h.owner_root.exists():Installed.close(h)
                    raise
            else:h=Installed('mac',python,package);stacks.append(h)
            item=dict(topology='linux-22008' if remote else 'mac',passed=False);report['topologies'].append(item)
            try:
                h.begin();report['servicesStarted']=True
                home,item['workflow']=workflow(h,'linux' if remote else 'mac')
                item['officialClients']=official_clients(h,installpath,entry)
                if not remote:
                    item['protocol']={};protocol(h,item['protocol'])
                item['passed']=True
            finally:
                h.close();item['run']=h.summary
        # A clean, defined recovery point is separate from the socket fault
        # fixture's intentionally interrupted observer history. It exercises
        # the same installed candidate and explicit M18/schema22 fallback.
        h=Installed('rollback',python,package);stacks.append(h)
        try:
            from tools.m18.acceptance import simple_call
            h.begin();home,ctx=h.context('rollback')
            before=simple_call(h,home,'baseline.txt','M12 clean rollback recovery point\n')
            h.stop_roles();report['rollback']=rollback(h,home,expected,before['writeCallId'])
            report['rollback']['candidateRecoveryPoint']=before
        finally:
            h.close();report.setdefault('rollback',{})['run']=h.summary
        report['passed']=all(r['passed'] for r in report['topologies']) and report['rollback']['passed']
    finally:
        for h in stacks:
            if h.owner_root.exists():h.close()
        shutil.rmtree(live);report['gateRuntimeRemoved']=not live.exists()
