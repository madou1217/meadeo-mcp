"""HTTPS OAuth interoperability probes using real provider interaction forms.

Transport mapping is restricted to two explicit origins. TLS verification, SNI,
Host, login, consent, code exchange and MCP authorization remain native.
"""
from __future__ import annotations
import base64
from datetime import datetime,timedelta,timezone
import hashlib
import http.client
from http.cookies import SimpleCookie
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlencode,urlsplit,urljoin,parse_qs
from tools.m11.run import ROOT,EVIDENCE,SSH,command,redact,save,sha
from tools.m11.delivery import state,compose,remote

RESOURCE='https://mcp.meadeo.com'
ISSUER='https://issuer.mcp.meadeo.com'

def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def certificates(data):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    now=datetime.now(timezone.utc)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,'M11 disposable test CA')])
    ca=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
        .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).sign(key,hashes.SHA256()))
    (data/'test-ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM));(data/'test-ca.pem').chmod(0o600)
    for role,origin in (('server',RESOURCE),('issuer',ISSUER)):
        leafkey=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,urlsplit(origin).hostname)])
        leaf=(x509.CertificateBuilder().subject_name(name).issuer_name(subject).public_key(leafkey.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leafkey.public_key()),False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(urlsplit(origin).hostname)]),False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(key,hashes.SHA256()))
        (data/role/'tls-cert.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM)+ca.public_bytes(serialization.Encoding.PEM))
        (data/role/'tls-key.pem').write_bytes(leafkey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        for p in (data/role).glob('*.pem'):p.chmod(0o600)

class Wire:
    def __init__(self,ca,mapping):
        self.ca=ca;self.mapping=mapping;self.cookies={};self.records=[]
    def send(self,url,*,form=None,body=None,headers=None,cookies=False,method=None,trust=True,sni=None):
        u=urlsplit(url);origin=u.scheme+'://'+u.netloc
        assert origin in self.mapping,'Unexpected transport target'
        h={'Host':u.netloc,'Accept':'application/json',**(headers or {})}
        if form is not None:body=urlencode(form).encode();h['Content-Type']='application/x-www-form-urlencoded'
        if isinstance(body,dict):body=json.dumps(body).encode();h['Content-Type']='application/json'
        path=u.path or '/'
        if cookies:
            chosen=[k+'='+v[0] for k,v in self.cookies.items() if path.startswith(v[1])]
            if chosen:h['Cookie']='; '.join(chosen)
        ctx=ssl.create_default_context(cafile=str(self.ca)) if trust else ssl.create_default_context()
        with socket.create_connection(('127.0.0.1',self.mapping[origin]),5) as raw:
            with ctx.wrap_socket(raw,server_hostname=sni or u.hostname) as sock:
                conn=http.client.HTTPConnection(u.hostname,timeout=5);conn.sock=sock
                conn.request(method or ('POST' if body is not None else 'GET'),path+('?' + u.query if u.query else ''),body,h)
                res=conn.getresponse();data=res.read(2*1024*1024);hs=res.headers;status=res.status
                if cookies:
                    for value in hs.get_all('Set-Cookie',[]):
                        c=SimpleCookie();c.load(value)
                        for k,v in c.items():
                            if v['max-age']=='0':self.cookies.pop(k,None)
                            else:self.cookies[k]=(v.value,v['path'] or '/')
                conn.close()
        try:obj=json.loads(data)
        except ValueError:obj=None
        self.records.append(dict(role='issuer' if origin==ISSUER else 'resource',method=method or ('POST' if body is not None else 'GET'),endpoint='interaction' if path.startswith('/interaction/') else 'authorization' if path.startswith('/auth/') else path,status=status,error=obj.get('error') if isinstance(obj,dict) and isinstance(obj.get('error'),str) else None,
            interactionAction=('login' if form and 'username' in form else 'consent' if form and 'approve' in form else None)))
        return status,hs,obj,data
    def fresh(self):
        peer=Wire(self.ca,self.mapping)
        peer.records=self.records
        return peer

class OAuthStack:
    def __init__(self,mode,*,local_build=None):
        os.umask(0o077);self.mode=mode;self.procs=[];self.steps=[]
        self.build=json.loads((EVIDENCE/'run-state.json').read_text());self.remote=self.build['remote']
        if local_build is not None:self.build['local']=str(local_build)
        self.py=str(Path(self.build['local'])/'venv/bin/python')
        self.data=Path(tempfile.mkdtemp(prefix='m11-oauth-',dir=ROOT/'runtime'))
        for role in ('server','issuer','deps'):(self.data/role).mkdir(mode=0o700)
        self.sp,self.ip=port(),port();self.remote_started=False
        self.accounts={n:secrets.token_urlsafe(24) for n in ('member','admin','second')}
        certificates(self.data)
        shutil.copyfile(self.data/'test-ca.pem',Path(self.build['local'])/'test-ca.pem')
        cfg=dict(schemaVersion=1,host='127.0.0.1',port=self.sp,issuerPort=self.ip,transport='tls',externalOrigin=RESOURCE,issuer=ISSUER)
        save(self.data/'server/server.json',cfg)
        command([self.py,ROOT/'deploy/m3-issuer/provision.py','--server-home',self.data/'server','--issuer-home',self.data/'issuer','--member','second','--password-pipe'],
            inp=json.dumps([self.accounts[n] for n in ('member','admin','second')]),rows=self.steps)
        cfg=json.loads((self.data/'issuer/issuer-v1.json').read_text());cfg['singleTenant']=True
        self.validator=cfg['validator'];self.regtokens={n:secrets.token_urlsafe(32) for n in ('member','second')}
        self.callbacks={n:'https://chatgpt.m11.invalid/oauth/callback/'+c for n,c in (('member','a'),('second','b'))}
        cfg['registration']=dict(enabled=True,slots=[dict(redirectUri=self.callbacks[n],subject=next(a['subject'] for a in cfg['accounts'] if a['username']==n),resource=RESOURCE+'/mcp',tokenSha256=hashlib.sha256(t.encode()).hexdigest()) for n,t in self.regtokens.items()])
        save(self.data/'issuer/issuer-v1.json',cfg)
        command([self.py,'-B','-m','meadeo_mcp','--home',self.data/'server','server','migrate'],cwd=self.data,rows=self.steps)
        for name in ('issuer.mjs','direct-tls.mjs','storage.py','registration.mjs'):shutil.copyfile(ROOT/'deploy/m3-issuer'/name,self.data/'deps'/name)
        (self.data/'deps/node_modules').symlink_to(ROOT/'runtime/m3-deps/node_modules')
        self.wire=Wire(self.data/'test-ca.pem',{RESOURCE:self.sp,ISSUER:self.ip})
        self.clients={};self.tokens={};self.ids={};self.remote_created=False
    def startproc(self,label,argv,**kw):
        log=open(self.data/(label+'.log'),'ab')
        p=subprocess.Popen([str(x) for x in argv],cwd=self.data,stdout=log,stderr=subprocess.STDOUT,start_new_session=True,**kw)
        self.procs.append((label,p,log));return p
    def upload(self):
        archive=io.BytesIO()
        with tarfile.open(fileobj=archive,mode='w:gz') as tar:
            for name in ('server','issuer','test-ca.pem'):
                tar.add(self.data/name,arcname=name)
        p=subprocess.run(SSH+['tar -xzf - -C '+shlex.quote(self.remote)+'/data'],input=archive.getvalue(),capture_output=True,timeout=30)
        assert p.returncode==0,redact(p.stderr.decode())[:300]
    def start(self,first=False):
        if self.mode=='mac':
            env={**os.environ,'PATH':str(Path(self.py).parent)+':'+os.environ['PATH'],'SSL_CERT_FILE':str(self.data/'test-ca.pem')}
            self.op=self.startproc('issuer',['node',self.data/'deps/issuer.mjs',self.data/'issuer/issuer-v1.json'],env=env)
            for _ in range(150):
                if self.op.poll() is not None:raise RuntimeError('Issuer exited during TLS startup')
                try:
                    if self.wire.send(ISSUER+'/.well-known/openid-configuration')[0]==200:break
                except (OSError,ssl.SSLError,http.client.HTTPException):time.sleep(.1)
            else:raise RuntimeError('Issuer TLS startup deadline')
            self.server=self.startproc('server',[self.py,'-B','-m','meadeo_mcp','--home',self.data/'server','server','serve'],env=env)
        else:
            if first:self.upload()
            if first or not getattr(self,'tunnel',None) or self.tunnel.poll() is not None:
                gate=json.loads((EVIDENCE/'preflight-inventory.json').read_text())
                targets=(self.sp,self.ip) if self.mode=='linux-venv' else (gate['ports']['remoteServer'],gate['ports']['remoteIssuer'])
                argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N','-L',f"127.0.0.1:{self.sp}:127.0.0.1:{targets[0]}",'-L',f"127.0.0.1:{self.ip}:127.0.0.1:{targets[1]}",SSH[-1]]
                self.tunnel=self.startproc('ssh-forward',argv)
            self.remote_started=True
            if self.mode=='linux-venv':
                wrapper="""import os,signal,subprocess,sys,select,json
p=subprocess.Popen(['/bin/sh',BASE+'/src/deploy/m11/venv.sh','serve',BASE+'/native-venv',BASE+'/src',BASE+'/data'],start_new_session=True)
def stop(*_):
 if p.poll() is None:
  os.killpg(p.pid,signal.SIGTERM)
  try:p.wait(timeout=20)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
 print(json.dumps(dict(event='m11.native_child_exit',pid=p.pid,exit=p.returncode)),flush=True)
 raise SystemExit(0 if p.returncode==0 else 1)
signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGHUP,stop)
try:
 while p.poll() is None:
  if select.select([sys.stdin],[],[],.2)[0] and not os.read(sys.stdin.fileno(),1):break
finally:stop()
"""
                script="BASE="+repr(self.remote)+'\n'+wrapper
                env='PATH='+self.remote+'/native-venv/bin:'+self.remote+'/native-python/bin:/usr/bin:/bin SSL_CERT_FILE='+self.remote+'/data/test-ca.pem'
                self.native_proc=self.startproc('native-venv',SSH+['cd '+shlex.quote(self.remote)+' && '+env+' '+self.remote+'/native-venv/bin/python -B -c '+shlex.quote(script)],stdin=subprocess.PIPE)
            else:compose(self.remote,'up -d',self.steps,timeout=90)
        self.ready()
        if self.mode=='linux-22008':
            remote('sudo -n docker exec meadeo-self-stack-1 python deploy/m11/stack.py health --data /data',rows=self.steps)
            info=json.loads(remote('sudo -n docker inspect meadeo-self-stack-1').stdout)[0]
            self.container=dict(id=info['Id'],image=info['Image'],pid=info['State']['Pid'],health=info['State']['Health']['Status'])
    def ready(self):
        last=None
        for _ in range(150):
            if self.mode=='mac' and self.server.poll() is not None:raise RuntimeError('Resource startup failed: '+redact((self.data/'server.log').read_text())[:300])
            try:
                a=self.wire.send(ISSUER+'/.well-known/openid-configuration')[0]
                b=self.wire.send(RESOURCE+'/readyz')[0]
                if a==b==200:return
            except (OSError,ssl.SSLError,http.client.HTTPException) as e:last=type(e).__name__+': '+str(e)
            time.sleep(.1)
        raise RuntimeError('HTTPS readiness deadline '+str(last))
    def stop(self):
        if self.mode=='mac':
            for p in (self.server,self.op):
                if p.poll() is None:p.terminate()
            for p in (self.server,self.op):
                try:p.wait(timeout=15)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        elif self.remote_started:
            if self.mode=='linux-venv':
                if self.native_proc.poll() is None:self.native_proc.stdin.close();self.native_proc.wait(timeout=30)
            else:compose(self.remote,'stop',self.steps)
    def material_fingerprints(self):
        if self.mode=='mac':
            with sqlite3.connect('file:'+str(self.data/'issuer/issuer.sqlite3')+'?mode=ro',uri=True) as db:
                return {n:hashlib.sha256(v.encode()).hexdigest() for n,v in db.execute('SELECT name,value FROM secrets')}
        code="import sqlite3,json,hashlib;d=sqlite3.connect('file:"+self.remote+"/data/issuer/issuer.sqlite3?mode=ro',uri=True);print(json.dumps({n:hashlib.sha256(v.encode()).hexdigest() for n,v in d.execute('SELECT name,value FROM secrets')}))"
        return json.loads(remote('python3 -c '+shlex.quote(code)).stdout)
    def authorize(self,name,*,client=None,scope='devices:read',resource=RESOURCE+'/mcp',callback=None,login_as=None,form_origin=ISSUER,pkce_method='S256'):
        wire=self.wire.fresh();verifier=secrets.token_urlsafe(48);state=secrets.token_urlsafe(24)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
        cb=callback or self.callbacks[name];cid=client or self.clients[name]
        params=dict(client_id=cid,response_type='code',redirect_uri=cb,scope=scope,resource=resource,state=state,
            code_challenge=challenge,code_challenge_method=pkce_method,prompt='login consent')
        url=ISSUER+'/auth?'+urlencode(params);body=None
        for _ in range(18):
            code,headers,obj,raw=wire.send(url,form=body,cookies=True,headers={'Origin':form_origin} if body else None)
            body=None;location=headers.get('Location')
            if location:
                location=urljoin(url,location)
                if location.startswith(cb+'?'):
                    q=parse_qs(urlsplit(location).query)
                    assert q.get('state')==[state]
                    assert q.get('iss')==[ISSUER]
                    return dict(status=code,error=q.get('error',[None])[0],code=q.get('code',[None])[0],verifier=verifier,callback=cb,client=cid,issMatched=True,wire=wire)
                if not location.startswith(ISSUER+'/'):return dict(status=code,error='unexpected_redirect',code=None,wire=wire)
                url=location;continue
            if code>=400:return dict(status=code,error=obj.get('error') if obj else 'interaction_refused',code=None,wire=wire)
            if code==200 and urlsplit(url).path.startswith('/interaction/'):
                if b'name="username"' in raw:
                    who=login_as or name;body=dict(username=who,password=self.accounts[who])
                else:body={'approve':'yes'}
                continue
            raise RuntimeError('Unexpected authorization response '+str(code))
        raise RuntimeError('Authorization redirect limit')
    def exchange(self,auth,**extra):
        form=dict(grant_type='authorization_code',client_id=auth['client'],code=auth['code'],redirect_uri=auth['callback'],code_verifier=auth['verifier'],resource=RESOURCE+'/mcp')
        return self.wire.send(ISSUER+'/token',form={**form,**extra})
    def introspect(self,token):
        basic=base64.b64encode((self.validator['id']+':'+self.validator['secret']).encode()).decode()
        return self.wire.send(ISSUER+'/token/introspection',form=dict(token=token,token_type_hint='access_token'),headers={'Authorization':'Basic '+basic})
    def grant_status(self,grant_id):
        home=str(self.data/'server') if self.mode=='mac' else self.remote+'/data/server' if self.mode=='linux-venv' else '/data/server'
        script="""import json,sys
from pathlib import Path
from meadeo_mcp.server.state import open_home,read_json
from meadeo_mcp.server.config import Settings
from meadeo_mcp.server.oauth import Validator
with open_home(Path(HOME),'server') as home:
 settings=Settings.parse(read_json(home.fd,'server.json'))
 with home.private() as private:binding=read_json(private,'introspection.json')
 validator=Validator(home,settings,b'fixture-nonempty',binding['resourceCert'])
 print(json.dumps(dict(active=validator.grant_status(sys.stdin.read()))))
""".replace('HOME',repr(home))
        if self.mode=='mac':
            old=os.environ.get('SSL_CERT_FILE');os.environ['SSL_CERT_FILE']=str(self.data/'test-ca.pem')
            try:p=command([self.py,'-B','-c',script],inp=grant_id,cwd=self.data,rows=self.steps)
            finally:
                if old is None:os.environ.pop('SSL_CERT_FILE',None)
                else:os.environ['SSL_CERT_FILE']=old
        elif self.mode=='linux-venv':
            p=remote('cd '+shlex.quote(self.remote)+' && SSL_CERT_FILE='+shlex.quote(self.remote+'/data/test-ca.pem')+' native-venv/bin/python -B -c '+shlex.quote(script),inp=grant_id,rows=self.steps)
        else:p=remote('sudo -n docker exec -i meadeo-self-stack-1 python -B -c '+shlex.quote(script),inp=grant_id,rows=self.steps)
        return json.loads(p.stdout)['active']
    def rpc(self,token,name='get_profile',arguments=None,method='tools/call'):
        from meadeo_mcp.rpc import envelope
        params={} if method=='tools/list' else dict(name=name,arguments=arguments or {})
        packet,headers=envelope(method,params)
        status,hs,obj,raw=self.wire.send(RESOURCE+'/mcp',body=packet,headers={**headers,'Authorization':'Bearer '+token})
        return status,obj
    def profile(self,token):
        status,obj=self.rpc(token)
        assert status==200 and 'result' in obj and not obj['result'].get('isError'), 'Profile must succeed '+str(status)
        result=obj['result'];data=result['structuredContent'];assert list(data)==['id'] and len(data['id'])==64
        assert json.loads(result['content'][0]['text'])==data
        return data['id']
    def cleanup(self):
        errors=[]
        try:
            if self.mode=='mac' and hasattr(self,'op'):self.stop()
            if self.mode!='mac' and self.remote_started:
                if self.mode=='linux-venv':self.stop()
                else:compose(self.remote,'down',self.steps)
        finally:
            for label,p,log in reversed(self.procs):
                if p.poll() is None:p.terminate()
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill();p.wait()
                log.close()
                if p.returncode not in (0,-15):errors.append(dict(role=label,exit=p.returncode,stderrExcerpt=redact((self.data/(label+'.log')).read_text(errors='replace'))[:300]))
            clean=dict(processes=[dict(role=n,pid=p.pid,exit=p.returncode) for n,p,_ in self.procs],allExited=all(p.poll() is not None for _,p,_ in self.procs),failures=errors)
            shutil.rmtree(self.data);clean['privateRuntimeRemoved']=not self.data.exists()
            if self.mode!='mac' and self.remote_started:
                remote('python3 -c '+shlex.quote("import shutil,pathlib;p=pathlib.Path("+repr(self.remote)+")/'data';shutil.rmtree(p);p.mkdir(mode=0o700);(p/'server').mkdir(mode=0o700);(p/'issuer').mkdir(mode=0o700)"))
            return clean

def check(stack,result):
    w=stack.wire;checks=result['checks']
    def record(name,passed,**data):
        checks.append(dict(check=name,passed=bool(passed),**data));assert passed,name
    metadata=w.send(ISSUER+'/.well-known/openid-configuration')
    record('HTTPS discovery',metadata[0]==200 and metadata[2]['issuer']==ISSUER and all(metadata[2][k].startswith(ISSUER+'/') for k in ('authorization_endpoint','token_endpoint','jwks_uri','introspection_endpoint','revocation_endpoint')),issuer=ISSUER)
    stack.introspection_endpoint=metadata[2]['introspection_endpoint']
    status,headers,obj,_=w.send(RESOURCE+'/.well-known/oauth-protected-resource/mcp')
    record('RFC 9728',status==200 and obj['resource']==RESOURCE+'/mcp' and obj['authorization_servers']==[ISSUER])
    status,headers,_,_=w.send(RESOURCE+'/mcp',body={})
    challenge=headers.get('WWW-Authenticate','')
    record('401 challenge',status==401 and 'resource_metadata="'+RESOURCE+'/.well-known/oauth-protected-resource/mcp"' in challenge,status=status,challengeMetadataMatches=True)
    for origin in (RESOURCE,ISSUER):
        for h in ({'Host':'wrong.m11.invalid'},{'Forwarded':'host=wrong.m11.invalid;proto=https'},{'X-Forwarded-Host':'wrong.m11.invalid'}):
            status=w.send(origin+('/readyz' if origin==RESOURCE else '/.well-known/openid-configuration'),headers=h)[0]
            record('host/forwarded refusal '+str(len(checks)),status==403,status=status)
    status=w.send(RESOURCE+'/readyz',headers={'Origin':'https://wrong.m11.invalid'})[0]
    record('wrong Origin refusal',status==403,status=status)
    for trust,sni in ((False,None),(True,'wrong.m11.invalid')):
        denied=False
        try:w.send(RESOURCE+'/readyz',trust=trust,sni=sni)
        except ssl.SSLCertVerificationError:denied=True
        record('TLS trust/SAN refusal '+str(len(checks)),denied)
    with socket.create_connection(('127.0.0.1',w.mapping[RESOURCE]),3) as raw:
        raw.sendall(b'GET /readyz HTTP/1.1\r\nHost: mcp.meadeo.com\r\nConnection: close\r\n\r\n')
        try:response=raw.recv(1024)
        except (OSError,TimeoutError):response=b''
    record('plaintext refused on TLS resource',not response.startswith(b'HTTP/1.1 200'))
    for name in ('member','second'):
        bearer=stack.regtokens[name]
        template=dict(application_type='web',redirect_uris=[stack.callbacks[name]],grant_types=['authorization_code','refresh_token'],response_types=['code'],token_endpoint_auth_method='none')
        status,_,obj,_=w.send(ISSUER+'/reg',body={**template,'redirect_uris':['https://chatgpt.m11.invalid/*']},headers={'Authorization':'Bearer '+bearer})
        record('wildcard callback registration refused '+name,status==400,status=status)
        status,_,obj,_=w.send(ISSUER+'/reg',body=template,headers={'Authorization':'Bearer '+bearer})
        record('controlled pre-registration '+name,status==201,status=status)
        stack.clients[name]=obj['client_id']
        status=w.send(ISSUER+'/reg',body=template,headers={'Authorization':'Bearer '+bearer})[0]
        record('one-time registration bearer '+name,status>=400,status=status)
    result['clients']={n:dict(clientId=c,redirectUri=stack.callbacks[n]) for n,c in stack.clients.items()}
    # Rejected requests are genuine network exchanges, never manufactured responses.
    for label,kwargs in [('unknown client',{'client':'not-registered'}),('wrong callback',{'callback':'https://chatgpt.m11.invalid/oauth/wrong'}),
                         ('scope escalation',{'scope':'devices:read process:exec'}),('wrong audience',{'resource':RESOURCE+'/api/v1'}),('wrong member',{'login_as':'second'}),
                         ('wrong interaction Origin',{'form_origin':'https://wrong.m11.invalid'}),('PKCE plain rejected',{'pkce_method':'plain'})]:
        auth=stack.authorize('member',**kwargs)
        record(label,not auth.get('code') and auth['status']>=300,status=auth['status'],error=auth.get('error'))
    for name in ('member','second'):
        auth=stack.authorize(name);record('S256 authorization '+name,bool(auth.get('code')) and auth['issMatched'],status=auth['status'],issMatched=auth.get('issMatched'))
        status,_,obj,_=stack.exchange(auth,redirect_uri='https://chatgpt.m11.invalid/wrong')
        record('wrong code callback '+name,status==400,status=status,error=obj.get('error'))
        status,_,obj,_=stack.exchange(auth,code_verifier=secrets.token_urlsafe(48))
        record('wrong verifier '+name,status==400 and obj.get('error')=='invalid_grant',status=status,error=obj.get('error'))
        status,_,obj,_=stack.exchange(auth)
        record('code exchange '+name,status==200 and 'refresh_token' in obj,status=status,tokenLengths={k:len(v) for k,v in (obj or {}).items() if k in ('access_token','refresh_token')})
        stack.tokens[name]=obj;stack.ids[name]=stack.profile(obj['access_token'])
        status,info=stack.rpc(obj['access_token'],name='server_info')
        expected=json.loads((EVIDENCE/'build-and-config-manifest.json').read_text())['installed']['build']
        live=info.get('result',{}).get('structuredContent',{})
        record('running wheel build '+name,status==200 and live.get('buildSha')==expected['buildSha'],buildSha=live.get('buildSha'),pid=live.get('pid'))
        basic=base64.b64encode((stack.validator['id']+':'+stack.validator['secret']).encode()).decode()
        code,_,claims,_=w.send(stack.introspection_endpoint,form=dict(token=obj['access_token']),headers={'Authorization':'Basic '+basic})
        record('introspection binding '+name,code==200 and claims.get('active') is True and claims.get('iss')==ISSUER and claims.get('aud')==RESOURCE+'/mcp' and claims.get('scope')=='devices:read',status=code,issuerMatched=True,resourceMatched=True,scope='devices:read')
        record('native HTTPS grant-status peer '+name,stack.grant_status(claims['grant_id']) is True)
        status,tools=stack.rpc(obj['access_token'],method='tools/list')
        names=[t['name'] for t in tools['result']['tools']]
        record('member tools least privilege '+name,status==200 and 'get_profile' in names and 'start_process' not in names,tools=names)
        status,reply=stack.rpc(obj['access_token'],'start_process',{'command':'true','timeout_ms':1000})
        record('member cannot execute '+name,status>=400 or bool(reply.get('error')) or reply.get('result',{}).get('isError') is True,status=status)
        for label,extra in (('wrong refresh client',{'client_id':stack.clients['second' if name=='member' else 'member']}),('wrong refresh resource',{'resource':RESOURCE+'/api/v1'}),('refresh scope escalation',{'scope':'devices:read process:exec'})):
            status,_,denied,_=w.send(ISSUER+'/token',form={**dict(grant_type='refresh_token',client_id=stack.clients[name],refresh_token=obj['refresh_token'],resource=RESOURCE+'/mcp'),**extra})
            record(label+' '+name,status==400,status=status,error=denied.get('error'))
        status,_,updated,_=w.send(ISSUER+'/token',form=dict(grant_type='refresh_token',client_id=stack.clients[name],refresh_token=obj['refresh_token'],resource=RESOURCE+'/mcp'))
        record('refresh '+name,status==200 and stack.profile(updated['access_token'])==stack.ids[name],status=status)
        stack.tokens[name]=updated
    record('distinct opaque profiles',stack.ids['member']!=stack.ids['second'],profiles=stack.ids)
    before=stack.material_fingerprints();result['materialsBefore']=before
    for action in ('restart','same-version-rebuild'):
        stack.stop()
        if action=='same-version-rebuild':
            if stack.mode=='mac':
                wheel=next((EVIDENCE/'artifacts').glob('*.whl'))
                command(['uv','pip','install','--python',stack.py,'--no-deps','--reinstall',wheel],rows=stack.steps)
            elif stack.mode=='linux-venv':
                remote(stack.remote+'/native-venv/bin/python -m pip install --no-deps --force-reinstall '+stack.remote+'/native-wheel/*.whl',rows=stack.steps)
            else:compose(stack.remote,'build',stack.steps,timeout=600)
        stack.start()
        record(action+' keeps signing/cookie materials',stack.material_fingerprints()==before)
        for name in ('member','second'):
            auth=stack.authorize(name)
            record(action+' keeps original client '+name,bool(auth.get('code')) and auth['callback']==stack.callbacks[name],clientId=stack.clients[name])
            status,_,obj,_=stack.exchange(auth)
            record(action+' keeps profile '+name,status==200 and stack.profile(obj['access_token'])==stack.ids[name],status=status)
            # Retain these independently issued credentials for revocation checks.
            stack.tokens[name]=obj
    # Code reuse is tested with a separate grant so it cannot contaminate the two retained grants.
    auth=stack.authorize('member');first=stack.exchange(auth);second=stack.exchange(auth)
    record('one-time authorization code',first[0]==200 and second[0]==400,status=second[0])
    for name,other in (('member','second'),('second',None)):
        obj=stack.tokens[name]
        basic=base64.b64encode((stack.validator['id']+':'+stack.validator['secret']).encode()).decode()
        _,_,before_claims,_=w.send(stack.introspection_endpoint,form=dict(token=obj['access_token']),headers={'Authorization':'Basic '+basic})
        status=w.send(ISSUER+urlsplit(metadata[2]['revocation_endpoint']).path,form=dict(token=obj['refresh_token'],client_id=stack.clients[name],token_type_hint='refresh_token'))[0]
        record('revoke '+name,status==200,status=status)
        basic=base64.b64encode((stack.validator['id']+':'+stack.validator['secret']).encode()).decode()
        code,_,claims,_=w.send(stack.introspection_endpoint,form=dict(token=obj['access_token']),headers={'Authorization':'Basic '+basic})
        record('revoked introspection '+name,code==200 and claims.get('active') is False,status=code)
        record('native revoked HTTPS grant-status '+name,stack.grant_status(before_claims['grant_id']) is False)
        status,_=stack.rpc(obj['access_token'])
        record('revoked MCP before expiry '+name,status==401,status=status,remainingLifetimeSeconds=obj['expires_in'])
        status=w.send(ISSUER+'/token',form=dict(grant_type='refresh_token',client_id=stack.clients[name],refresh_token=obj['refresh_token'],resource=RESOURCE+'/mcp'))[0]
        record('revoked refresh '+name,status==400,status=status)
        if other:record('independent member remains valid',stack.profile(stack.tokens[other]['access_token'])==stack.ids[other])
    stack.stop()
    if stack.mode=='mac':
        p=stack.data/'issuer/issuer-v1.json';cfg=json.loads(p.read_text());cfg['registration']['slots'][0]['tokenSha256']=secrets.token_hex(32);save(p,cfg)
    else:
        code="import json,pathlib,secrets;p=pathlib.Path("+repr(stack.remote)+")/'data/issuer/issuer-v1.json';c=json.loads(p.read_text());c['registration']['slots'][0]['tokenSha256']=secrets.token_hex(32);p.write_text(json.dumps(c));p.chmod(0o600)"
        remote('python3 -c '+shlex.quote(code))
    stack.start();auth=stack.authorize('member')
    record('invalidated offline slot rejects original client',not auth.get('code') and auth['status']>=300,status=auth['status'])
    result['passed']=True

def exercise(args):
    state(args);path=EVIDENCE/'oauth-and-client-persistence.json'
    if path.exists():shutil.copyfile(path,EVIDENCE/('oauth-attempt-'+str(time.time_ns())+'.json'))
    result=dict(passed=False,resourceOrigin=RESOURCE,issuerOrigin=ISSUER,productionSwitched=False,topologies=[])
    try:
        for mode in (('mac',) if os.environ.get('M11_OAUTH_MAC_ONLY') else ('mac','linux-22008','linux-venv')):
            stack=None;entry=dict(topology=mode,passed=False,checks=[]);result['topologies'].append(entry)
            try:
                stack=OAuthStack.__new__(OAuthStack);stack.__init__(mode);stack.start(first=True);check(stack,entry)
            except BaseException as exc:
                entry['error']=redact(type(exc).__name__+': '+str(exc))[:1000];raise
            finally:
                if stack:
                    entry['wire']=stack.wire.records;entry['commands']=stack.steps;entry['container']=getattr(stack,'container',None)
                    entry['transport']=dict(logicalResource=RESOURCE,logicalIssuer=ISSUER,localLoopbackMapping=stack.wire.mapping,
                        tlsTermination='native server and issuer, no HTTP reverse proxy',caExplicitlyTrusted=True,sniAndSanVerified=True,
                        privateHome=str(stack.data),remoteData=(stack.remote+'/data' if mode!='mac' else None),
                        runtime='ordinary-user venv; no sudo or Docker socket during service execution' if mode=='linux-venv' else mode)
                    entry['cleanup']=stack.cleanup()
                save(path,result)
        result['passed']=True
    finally:
        save(path,result);print(json.dumps(dict(passed=result['passed'],report=str(path.relative_to(ROOT)))))
