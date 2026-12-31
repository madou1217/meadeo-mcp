"""Disposable HTTPS fixture joining real native roles and controlled registration."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import time
from urllib.parse import urlsplit

from tools.m12.acceptance import Stack
from tools.m12.run import ROOT, E, PY, NODE, save
from tools.m11.oauth import certificates, Wire, OAuthStack, RESOURCE, ISSUER, port
from tools.m12.entry import install

class TLSStack(Stack):
    def __init__(self, label, *, python=PY, installed=False):
        super().__init__(label)
        self.python = python; self.installed = installed
        self.original_root = self.live
        if installed:
            self.guard_python = python
        else:
            # The issuer deliberately invokes Python -I. Give that interpreter
            # its own environment with explicit source/dependency paths; never
            # alter the shared venv or relax storage.py's isolated invocation.
            import sysconfig
            self.run('private-issuer-guard-venv',[PY,'-m','venv','--without-pip',self.live/'guard-venv'])
            site=next((self.live/'guard-venv/lib').glob('python*/site-packages'))
            (site/'m12-source.pth').write_text(str(ROOT)+'\n'+sysconfig.get_path('purelib')+'\n')
            (site/'m12-source.pth').chmod(0o600)
            self.guard_python=str(self.live/'guard-venv/bin/python')
        self.base = RESOURCE; self.issuer = ISSUER
        self.sp, self.ip = port(), port()
        self.mapfile = self.live/'transport-map.json'
        self.mapping = {urlsplit(RESOURCE).hostname:self.sp, urlsplit(ISSUER).hostname:self.ip}
        save(self.mapfile,self.mapping); certificates(self.live)
        self.wire = Wire(self.live/'test-ca.pem',{RESOURCE:self.sp,ISSUER:self.ip})
        self.clients = {}; self.callbacks = {}; self.regtokens = {}
        save(self.live/'server/server.json',dict(schemaVersion=1,host='127.0.0.1',port=self.sp,issuerPort=self.ip,
                                               transport='tls',externalOrigin=RESOURCE,issuer=ISSUER))
        self.summary.update(base=RESOURCE,issuer=ISSUER,ports=[self.sp,self.ip],
                            transport='whitelisted loopback mapping with real TLS/SNI/Host and disposable CA')

    @contextmanager
    def mapped(self):
        old = install(self.mapping)
        keys = {'SSL_CERT_FILE':str(self.live/'test-ca.pem'), 'NO_PROXY':'mcp.meadeo.com,issuer.mcp.meadeo.com,127.0.0.1,localhost'}
        previous = {k:os.environ.get(k) for k in keys}; os.environ.update(keys)
        try: yield
        finally:
            socket.getaddrinfo = old
            for k,v in previous.items():
                if v is None: os.environ.pop(k,None)
                else: os.environ[k]=v

    def env(self):
        return dict(M12_TRANSPORT_MAP=str(self.mapfile),SSL_CERT_FILE=str(self.live/'test-ca.pem'),
                    M12_INSTALLED='1' if self.installed else '',
                    NO_PROXY='mcp.meadeo.com,issuer.mcp.meadeo.com,127.0.0.1,localhost')

    def prefix(self): return [self.python,'-B',ROOT/'tools/m12/entry.py']

    def cli(self,label,home,*args,**kw):
        args = list(args)
        if '--enrollment-token' in args:
            i=args.index('--enrollment-token');args[i:i+2]=['--enrollment-token='+str(args[i+1])]
        env={**self.env(),**kw.pop('env',{})}
        return self.run(label,[*self.prefix(),'--home',home,*args],env=env,cwd=kw.pop('cwd',self.live),**kw)

    def start(self,label,argv,log,**kw):
        argv = list(argv)
        if 'meadeo_mcp' in argv:
            i=argv.index('meadeo_mcp');argv=[*self.prefix(),*argv[i+1:]]
        return super().start(label,argv,log,env={**self.env(),**kw.pop('env',{})},cwd=kw.pop('cwd',self.live),**kw)

    def provision(self):
        self.run('TLS-provision',[self.python,ROOT/'deploy/m3-issuer/provision.py','--issuer-home',self.live/'issuer',
                                  '--server-home',self.live/'server','--password-pipe'],
                 inp=json.dumps([self.accounts[k]['password'] for k in ('member','admin')]))
        cfg=json.loads((self.live/'issuer/issuer-v1.json').read_text());cfg['singleTenant']=True
        cfg['clients'][0]['resources'][0]['scopes'].append('process:exec')
        save(self.live/'issuer/issuer-v1.json',cfg)
        self.validator=cfg['validator']
        self.cli('TLS-migrate',self.live/'server','server','migrate')

    def start_issuer(self):
        self.issuer_proc = self.start('issuer',[NODE,self.live/'deps/issuer.mjs',self.live/'issuer/issuer-v1.json'],self.live/'issuer.log',
                                      env={'PATH':str(Path(self.guard_python).parent)+':'+os.environ['PATH']})
        self.wait(ISSUER+'/.well-known/openid-configuration',self.issuer_proc)

    def start_server(self):
        self.server_proc=self.start('server',[self.python,'-B','-m','meadeo_mcp','--home',self.live/'server','server','serve'],self.live/'server.log')
        self.wait(RESOURCE+'/readyz',self.server_proc,allow_draining=True)

    def wait(self,url,proc,allow_draining=False):
        for _ in range(200):
            if proc is not None and proc.poll() is not None: raise RuntimeError('TLS role exited '+str(proc.returncode))
            try:
                status=self.wire.send(url)[0]
                if status==200 or (allow_draining and status==503):return
            except (OSError,ValueError):pass
            time.sleep(.1)
        raise RuntimeError('TLS role startup timeout')

    def authorize(self,name,**kw):
        # The M11 interaction engine uses flat password values, adapted only at
        # the fixture boundary. No protocol implementation is replaced.
        accounts=self.accounts
        self.accounts={k:v['password'] for k,v in accounts.items()}
        try:return OAuthStack.authorize(self,name,**kw)
        finally:self.accounts=accounts

    def login(self,name,role,extra=(),**kw):
        from meadeo_mcp.oauth import discovery
        from meadeo_mcp.oauth_client import discover_resource, signed_subject, token_data, save_login
        from meadeo_mcp.server.state import open_home
        scope='openid offline_access '+('admin:manage calls:read' if role=='admin' else 'devices:read calls:read files:read files:write process:exec')
        # Use the exact advertised role scope, not a fixture alias.
        if role=='admin':
            from meadeo_mcp.oauth import ADMIN_SCOPE
            scope='openid offline_access '+ADMIN_SCOPE+' calls:read'
        account='admin' if role=='admin' else 'member';cid='meadeo-ctl' if role=='admin' else 'meadeo-rpc'
        callback='http://127.0.0.1:43891/callback'
        self.callbacks[name]=callback;self.clients[name]=cid
        with self.mapped():
            issuer,resource=discover_resource(self.base,role=='admin');assert issuer==self.issuer
            auth=self.authorize(account,client=cid,callback=callback,scope=scope,resource=resource)
            assert auth.get('code'),{k:auth.get(k) for k in ('status','error')}
            status,_,tokens,_=self.wire.send(ISSUER+'/token',form=dict(grant_type='authorization_code',client_id=cid,
                code=auth['code'],redirect_uri=callback,code_verifier=auth['verifier'],resource=resource))
            assert status==200
            subject=signed_subject(discovery(ISSUER),tokens.get('id_token'),cid,None)
            binding=dict(schemaVersion=1,authMode='oauth',role=role,clientId=cid,issuer=ISSUER,resource=resource,
                         subject=subject,origin=RESOURCE,credentialRef='private/oauth.json')
            with open_home(self.live/name,role,create=True) as home,home.lock():save_login(home,binding,token_data(tokens,binding,scope))
        self.summary['steps'].append(dict(action='real-S256-login-'+role,status=status,IDTokenVerified=True))

    def begin(self):
        self.provision();self.start_issuer();self.start_server()
        self.login('client','client');self.login('admin','admin')
        with self.mapped():self.setup_device()

    def enable_registration(self):
        self.stop(self.issuer_proc)
        path=self.live/'issuer/issuer-v1.json';cfg=json.loads(path.read_text())
        for c in cfg['clients']:
            for r in c['resources']:
                if 'process:exec' in r['scopes']:r['scopes'].remove('process:exec')
        token=secrets.token_urlsafe(32);self.regtokens['member']=token
        self.callbacks['member']='https://chatgpt.m12.invalid/oauth/callback/exact'
        cfg['registration']=dict(enabled=True,slots=[dict(redirectUri=self.callbacks['member'],
            subject=next(a['subject'] for a in cfg['accounts'] if a['username']=='member'),resource=RESOURCE+'/mcp',
            tokenSha256=hashlib.sha256(token.encode()).hexdigest())])
        save(path,cfg);self.start_issuer()
        metadata=dict(application_type='web',redirect_uris=[self.callbacks['member']],grant_types=['authorization_code','refresh_token'],response_types=['code'],token_endpoint_auth_method='none')
        status,_,obj,_=self.wire.send(ISSUER+'/reg',body=metadata,headers={'Authorization':'Bearer '+token})
        assert status==201;self.clients['member']=obj['client_id']
        return dict(clientId=obj['client_id'],redirectUri=self.callbacks['member'],registrationStatus=status)

    def exchange(self,auth,**extra):return OAuthStack.exchange(self,auth,**extra)
    def introspect(self,token):return OAuthStack.introspect(self,token)

    def http_request(self,method,path,payload=None,headers=None,token=None,timeout=10):
        h=headers or {}
        if token:h={**h,'Authorization':'Bearer '+token}
        status,_,obj,raw=self.wire.send(RESOURCE+path,method=method,body=payload,headers=h)
        return status,obj if obj is not None else raw.decode(errors='replace')[:1000]

    def close(self):
        import shutil
        from tools.m16.harness import LiveHarness
        LiveHarness.close(self)
        self.capture_secrets()
        if self.summary.get('error'):
            diagnostics=[]
            for log in self.original_root.rglob('*.log'):
                for line in log.read_text(errors='replace').splitlines()[-30:]:
                    try:r=json.loads(line)
                    except ValueError:continue
                    diagnostics.append(dict(role=log.stem,**{k:r[k] for k in ('event','code','reason','message','error','state','exceptionType') if k in r}))
            self.summary['diagnostics']=diagnostics
        self.summary['cleanup']=dict(processes=[dict(role=n,pid=p.pid,exit=p.returncode) for n,p,_ in self.procs],
                                     allExited=all(p.poll() is not None for _,p,_ in self.procs))
        self.summary['cleanup']['failures']=[]
        for name,p,_ in self.procs:
            if p.returncode not in (0,-15):
                found=list(self.original_root.rglob(name+'.log'))
                raw=found[0].read_text(errors='replace') if found else ''
                self.summary['cleanup']['failures'].append(dict(role=name,exit=p.returncode,stderrExcerpt=self.redact(raw)[:300]))
        for p in (self.original_root,self.fixture):shutil.rmtree(p,ignore_errors=True)
        self.summary['cleanup'].update(runtimeRemoved=not self.original_root.exists(),fixtureRemoved=not self.fixture.exists())
