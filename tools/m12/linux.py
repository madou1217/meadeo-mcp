"""Owned Linux 22008 runtime; no existing service/container/tunnel mutations."""
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import tarfile

from tools.m12.run import ROOT, E, SSH, command, save, redact

class Linux:
    def __init__(self, h):
        self.h=h;self.base='/home/model/meadeo-self/m12/'+secrets.token_hex(8)
        self.created=False;self.pids=[];self.report=dict(root=self.base,commands=[])
    def run(self, code, *, inp=None, timeout=60,ok=True):
        p,row=command(SSH+[code],inp=inp,timeout=timeout,ok=ok)
        self.report['commands'].append(dict(exit=p.returncode,stderrExcerpt=redact(p.stderr)[:300]))
        return p
    def py(self,code,**kw):return self.run('python3 -B -c '+shlex.quote(code),**kw)
    def setup(self):
        code="""import json,socket,subprocess,os
ports=[]
for port in range(18977,19000):
 s=socket.socket()
 try:s.bind(('127.0.0.1',port));ports.append(port)
 except OSError:pass
 finally:s.close()
print(json.dumps(dict(ports=ports,listeners=subprocess.check_output(['ss','-lntp']).decode(),containers=subprocess.check_output(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}}']).decode(),rootExists=os.path.exists(BASE))))
""".replace('BASE',repr(self.base))
        baseline=json.loads(self.py(code).stdout);assert not baseline['rootExists'] and len(baseline['ports'])>=2
        self.report['baseline']=baseline;self.ports=baseline['ports'][:2]
        self.py("import pathlib,os;r=pathlib.Path("+repr(self.base)+");r.parent.mkdir(mode=0o700,exist_ok=True);assert r.parent.stat().st_uid==os.getuid();assert not (r.parent.stat().st_mode&0o022) or not any(r.parent.iterdir());r.parent.chmod(0o700);r.mkdir(mode=0o700);(r/'runtime').mkdir(mode=0o700);(r/'src').mkdir(mode=0o700)")
        self.created=True
        container='meadeo-m12-extract-'+self.base.rsplit('/',1)[1]
        image='sha256:87ea82f5c90be73eb88a37223c96294b907aa09db16f8e55f66faa2a0a7253f8'
        try:
            self.run(shlex.join(['sudo','-n','docker','create','--name',container,'--entrypoint','/bin/true',image]))
            self.run('sudo -n docker cp '+shlex.quote(container)+':/usr/local/. - | tar -xf - -C '+shlex.quote(self.base+'/runtime'),timeout=120)
        finally:self.run(shlex.join(['sudo','-n','docker','rm',container]),ok=False)
        self.python=self.base+'/runtime/bin/python3.13';self.node=self.base+'/runtime/bin/node'
        self.shell='export LD_LIBRARY_PATH='+shlex.quote(self.base+'/runtime/lib')+'; export PATH='+shlex.quote(self.base+'/runtime/bin')+':/usr/bin:/bin; '
        info=self.run(self.shell+shlex.join([self.python,'-I','-B','-c','import sys,json,cryptography,websockets;print(json.dumps(dict(python=sys.version,crypto=cryptography.__version__,websockets=websockets.__version__)))']))
        self.report['runtime']=json.loads(info.stdout);self.report['image']=image
        # Only the private extracted runtime's import path is changed. -I still
        # performs all issuer storage and TLS checks using the candidate source.
        self.py("from pathlib import Path;p=Path("+repr(self.base)+")/'runtime/lib/python3.13/site-packages/m12-source.pth';p.write_text("+repr(self.base+'/src\n')+");p.chmod(0o600)")
        self.upload_source()
        return self
    def send_tar(self,items):
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w:gz') as t:
            for p,name in items:t.add(p,arcname=name)
        p=subprocess.run(SSH+['umask 077; tar -xzf - -C '+shlex.quote(self.base)],input=data.getvalue(),capture_output=True,timeout=120)
        if p.returncode:raise RuntimeError(dict(exit=p.returncode,stderrExcerpt=redact(p.stderr.decode(errors='replace'))[:300]))
    def upload_source(self):
        items=[(ROOT/'meadeo_mcp','src/meadeo_mcp'),(ROOT/'tools/m12/entry.py','src/tools/m12/entry.py')]
        for n in ('issuer.mjs','storage.py','direct-tls.mjs','registration.mjs'):items.append((ROOT/'deploy/m3-issuer'/n,'deps/'+n))
        items.append((ROOT/'runtime/m3-deps/node_modules','deps/node_modules'))
        self.send_tar(items)
    def process(self,role,argv, *, extra_env=None):
        pidfile=self.base+'/'+role+'.pid'
        code='umask 077; echo $$ > '+shlex.quote(pidfile)+'; cd '+shlex.quote(self.base+'/src')+'; '+self.shell
        if extra_env:code+='export '+shlex.join([k+'='+v for k,v in extra_env.items()])+'; '
        code+='exec '+shlex.join(list(map(str,argv)))
        proc=self.h.start(role,SSH+[code],self.h.live/(role+'.log'))
        self.pids.append(role);return proc
    def stop(self,role):
        code="""import pathlib,os,signal,time,json
r=pathlib.Path(BASE);p=r/(ROLE+'.pid')
if p.exists():
 pid=int(p.read_text());cmd=pathlib.Path('/proc')/str(pid)/'cmdline'
 owned=cmd.exists() and str(r).encode() in cmd.read_bytes()
 if owned:os.kill(pid,signal.SIGTERM)
 for _ in range(150):
  if not cmd.exists() or not cmd.read_bytes():break
  time.sleep(.1)
 print(json.dumps(dict(role=ROLE,pid=pid,owned=owned,exited=not cmd.exists() or not cmd.read_bytes())))
""".replace('BASE',repr(self.base)).replace('ROLE',repr(role))
        p=self.py(code,timeout=25);r=json.loads(p.stdout) if p.stdout.strip() else dict(role=role,exited=True)
        self.report.setdefault('stops',[]).append(r);assert r['exited'];return r
    def native(self,argv, *, inp=None,ok=True):
        return self.run('cd '+shlex.quote(self.base+'/src')+'; '+self.shell+shlex.join([self.python,'-B','-m','meadeo_mcp',*map(str,argv)]),inp=inp,ok=ok)
    def query(self,home,sql,params=()):
        code="import sqlite3,json;d=sqlite3.connect("+repr('file:'+home+'/server.sqlite3?mode=ro')+",uri=True);d.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in d.execute("+repr(sql)+','+repr(tuple(params))+")]))"
        return json.loads(self.py(code).stdout)
    def cleanup(self):
        try:
            if self.created:
                for role in dict.fromkeys(self.pids):self.stop(role)
                after=json.loads(self.py("import json,subprocess;print(json.dumps(dict(listeners=subprocess.check_output(['ss','-lntp']).decode(),containers=subprocess.check_output(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}}']).decode())))").stdout)
                self.report['after']=after
                self.report['existingContainersUnchanged']=after['containers']==self.report['baseline']['containers']
                # Service-owned listener rows can include ephemeral SSH ports;
                # preserve exact pre-existing ai_home endpoint lines separately.
                def aih(s):return sorted(x for x in s.splitlines() if ':9527 ' in x or ':9528 ' in x)
                self.report['aiHomeListenersUnchanged']=aih(after['listeners'])==aih(self.report['baseline']['listeners'])
                assert self.report['existingContainersUnchanged'] and self.report['aiHomeListenersUnchanged']
        finally:
            if self.created:self.py("import pathlib,shutil;r=pathlib.Path("+repr(self.base)+");assert r.parent==pathlib.Path('/home/model/meadeo-self/m12');shutil.rmtree(r)")
            self.created=False
            self.report['runtimeRemoved']=True
            save(E/('linux-runtime-'+self.base.rsplit('/',1)[1]+'.json'),self.report)
