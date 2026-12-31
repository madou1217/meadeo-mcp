"""Build/export and deployment steps for the M11 driver."""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from tools.m11.run import ROOT,EVIDENCE,SSH,CHECKPOINT,command,redact,save,sha

PY='/opt/homebrew/opt/python@3.13/bin/python3.13'

def state(args):
    gate=json.loads((EVIDENCE/'preflight-inventory.json').read_text())
    assert not args.run or args.run==gate['runId']
    return gate

def export(dest):
    files=[]
    for base in ('meadeo_mcp','deploy','locks'):
        for p in (ROOT/base).rglob('*'):
            if p.is_file() and not p.is_symlink() and not any(c in p.parts for c in ('__pycache__','node_modules')):files.append(p)
    files += [ROOT/n for n in ('Dockerfile','.dockerignore','pyproject.toml','README.md','SECURITY.md','LICENSE','docs/M3-oauth.md','docs/M4-agent.md','docs/M10-verify.md.txt')]
    rows=[]
    for p in sorted(set(files)):
        rel=p.relative_to(ROOT);d=dest/rel;d.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,d)
        rows.append(dict(path=str(rel),sha256=sha(p),bytes=p.stat().st_size,mode='100755' if p.stat().st_mode&0o111 else '100644'))
    save(dest/'source-manifest.json',dict(inputCheckpoint=CHECKPOINT,candidateCommit=None,files=rows))
    return rows

def remote(argv,**kw):return command(SSH+[argv],**kw)
def compose(base,action,rows=None,timeout=60):
    return remote('cd '+shlex.quote(base)+'/src && sudo -n docker compose --env-file ../compose.env -p meadeo-self -f deploy/compose.meadeo.yml '+action,rows=rows,timeout=timeout)

def step2(args):
    gate=state(args);report=dict(passed=False,commands=[],failures=[],candidateCommit=None,inputCheckpoint=CHECKPOINT)
    reportpath=EVIDENCE/'build-and-config-manifest.json'
    if reportpath.exists():
        previous=json.loads(reportpath.read_text())
        save(EVIDENCE/('build-attempt-'+Path(previous['localBuildRoot']).name+'.json'),previous)
        old=Path(previous['localBuildRoot'])
        if old.parent==ROOT/'runtime' and old.name.startswith('m11-build-'):shutil.rmtree(old)
    live=Path(tempfile.mkdtemp(prefix='m11-build-',dir=ROOT/'runtime'))
    run=gate['runId'];base='/home/model/meadeo-self/m11/'+run
    report.update(localBuildRoot=str(live),remoteBuildRoot=base)
    save(EVIDENCE/'run-state.json',dict(runId=run,local=str(live),remote=base))
    try:
        src=live/'src';src.mkdir();report['sourceFiles']=export(src)
        report['sourceManifestSha256']=sha(src/'source-manifest.json')
        report['locks']=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p)) for p in (ROOT/'locks/m0/sdk.txt',ROOT/'locks/m4/websockets.txt',ROOT/'deploy/m3-issuer/package-lock.json',ROOT/'deploy/m11/build-requirements.txt')]
        command(['uv','venv','--python',PY,live/'build-venv'],rows=report['commands'])
        command(['uv','pip','install','--python',live/'build-venv/bin/python','--require-hashes','-r',ROOT/'deploy/m11/build-requirements.txt'],rows=report['commands'])
        artifact=EVIDENCE/'artifacts';artifact.mkdir(exist_ok=True)
        os.environ['PATH']=str(live/'build-venv/bin')+':'+os.environ['PATH']
        command([live/'build-venv/bin/python','-B','-c','import uv_build; uv_build.build_wheel('+repr(str(artifact))+'); uv_build.build_sdist('+repr(str(artifact))+')'],cwd=src,rows=report['commands'])
        wheel=next(artifact.glob('*.whl'));sdist=next(artifact.glob('*.tar.gz'))
        report['artifacts']=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=p.stat().st_size) for p in (wheel,sdist)]
        with zipfile.ZipFile(wheel) as archive:
            modules=[n for n in archive.namelist() if n.startswith('meadeo_mcp/') and n.endswith('.py')]
            assert all(archive.read(n)==(ROOT/n).read_bytes() for n in modules)
            report['wheelSourceVerification']=dict(pythonFiles=len(modules),allBytesMatchCandidate=True)
        command(['uv','venv','--python',PY,live/'venv'],rows=report['commands'])
        command(['uv','pip','install','--python',live/'venv/bin/python','--require-hashes','-r',ROOT/'locks/m0/sdk.txt','-r',ROOT/'locks/m4/websockets.txt'],rows=report['commands'])
        command(['uv','pip','install','--python',live/'venv/bin/python','--no-deps',wheel],rows=report['commands'])
        out=command([live/'venv/bin/python','-B','-c','import meadeo_mcp,json;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info())))'],cwd=live,rows=report['commands'])
        report['installed']=json.loads(out.stdout);assert '/site-packages/' in report['installed']['module']
        report['interpreters']=dict(python=command([PY,'--version']).stdout.strip(),node=command(['node','--version']).stdout.strip())
        remote('umask 077; mkdir -p '+shlex.quote(base)+'/src '+shlex.quote(base)+'/data/server '+shlex.quote(base)+'/data/issuer',rows=report['commands'])
        archive=io.BytesIO()
        with tarfile.open(fileobj=archive,mode='w:gz') as tar:
            for p in src.rglob('*'):
                if p.is_file():tar.add(p,arcname=str(p.relative_to(src)))
        p=subprocess.run(SSH+['tar -xzf - -C '+shlex.quote(base)+'/src'],input=archive.getvalue(),capture_output=True,timeout=60)
        assert p.returncode==0,redact(p.stderr.decode())[:300]
        env='\n'.join(f'{k}={v}' for k,v in dict(MEADEO_BUILD_ID=run,MEADEO_SOURCE_COMMIT=CHECKPOINT,
            MEADEO_MANIFEST_SHA256=report['sourceManifestSha256'],MEADEO_DATA=base+'/data',MEADEO_SERVER_PORT=gate['ports']['remoteServer'],MEADEO_ISSUER_PORT=gate['ports']['remoteIssuer']).items())+'\n'
        remote('umask 077; cat > '+shlex.quote(base)+'/compose.env',inp=env,rows=report['commands'])
        compose(base,'config --quiet',report['commands'])
        compose(base,'build',report['commands'],timeout=600)
        info=json.loads(remote('sudo -n docker image inspect meadeo-self:'+run,rows=report['commands']).stdout)[0]
        report['image']=dict(id=info['Id'],user=info['Config']['User'],labels=info['Config']['Labels'],healthcheck=info['Config']['Healthcheck'])
        assert report['image']['user']=='1000:1000'
        report['baseImages']=[
            'python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7',
            'node:24.15.0-bookworm-slim@sha256:4e6b70dd6cbfc88c8157ba19aa3d9f9cce6ba4703576d55459e45efcbc9c5f5d']
        report['passed']=True
    except BaseException as exc:
        report['error']=redact(str(exc))[:1000]
        raise
    finally:
        save(reportpath,report)
        print(json.dumps(dict(passed=report['passed'],report=str(reportpath.relative_to(ROOT)),error=report.get('error'))))

def step3(args):
    from tools.m11.live import deploy
    return deploy(args)
def step4(args):
    from tools.m11.oauth import exercise
    return exercise(args)
def step5(args):
    from tools.m11.rollback import exercise
    exercise(args)
    from tools.m11.finalize import run
    return run(args)
