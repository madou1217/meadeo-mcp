"""Construct the M18-format M12 bundle from a bounded clean source export."""
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import zipfile
from tools.m12.run import ROOT,E,PY,NODE,CHECKPOINT,command,save,sha

def components():
    from tools.m19.run import components as python_components
    result=python_components()
    rows=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p)) for p in sorted((ROOT/'deploy/m3-issuer').iterdir()) if p.is_file() and p.suffix in ('.mjs','.py','.json')]
    result['issuer']=dict(files=rows,sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
    return result

def build():
    live=Path(tempfile.mkdtemp(prefix='m12-build-',dir=ROOT/'runtime'))
    report=dict(passed=False,commands=[],inputCheckpoint=CHECKPOINT,candidateCommit=None)
    out=E/'artifacts/candidate'
    assert not out.exists(), 'Keep prior candidate artifact; use explicit archive before rebuilding'
    out.mkdir(mode=0o700,parents=True)
    try:
        source=live/'source';source.mkdir(mode=0o700);inputs=[]
        paths=[]
        for base in ('meadeo_mcp','deploy','locks'):
            paths.extend(p for p in (ROOT/base).rglob('*') if p.is_file() and not p.is_symlink()
                         and not any(x in p.parts for x in ('node_modules','__pycache__')))
        paths.extend(ROOT/n for n in ('Dockerfile','.dockerignore','pyproject.toml','README.md','SECURITY.md','LICENSE','docs/M3-oauth.md','docs/M4-agent.md','docs/M10-verify.md.txt'))
        for p in sorted(set(paths)):
            rel=p.relative_to(ROOT);dst=source/rel;dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(p,dst)
            inputs.append(dict(path=rel.as_posix(),sha256=sha(p),bytes=p.stat().st_size,mode='100755' if p.stat().st_mode&0o111 else '100644'))
        save(E/'candidate-source.json',dict(inputCheckpoint=CHECKPOINT,candidateCommit=None,files=inputs,components=components()))
        for argv in (['uv','venv','--python',PY,live/'venv'],
            ['uv','pip','install','--python',live/'venv/bin/python','--require-hashes','-r',ROOT/'deploy/m11/build-requirements.txt']):
            _,row=command(argv,timeout=120);report['commands'].append(row)
        _,row=command([live/'venv/bin/python','-B','-c','import uv_build;uv_build.build_wheel('+repr(str(out))+')'],cwd=source,env={'PATH':str(live/'venv/bin')+':'+os.environ['PATH']},timeout=120)
        report['commands'].append(row);wheel=next(out.glob('*.whl'))
        issuer=out/'issuer';issuer.mkdir(mode=0o700)
        for p in (source/'deploy/m3-issuer').iterdir():
            if p.is_file() and p.suffix in ('.py','.mjs','.json'):shutil.copyfile(p,issuer/p.name)
        lock=json.loads((issuer/'package-lock.json').read_text())
        for name,meta in lock['packages'].items():
            if not name or meta.get('dev'):continue
            origin=ROOT/'runtime/m3-deps'/name
            assert json.loads((origin/'package.json').read_text())['version']==meta['version']
            for p in origin.rglob('*'):
                if 'node_modules' in p.relative_to(origin).parts:continue
                if p.is_file() and not p.is_symlink():
                    dst=issuer/name/p.relative_to(origin);dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(p,dst)
        for name in ('locks/m0/sdk.txt','locks/m4/websockets.txt'):
            dst=out/name;dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(ROOT/name,dst)
        files=[]
        for p in sorted(out.rglob('*')):
            p.chmod(0o700 if p.is_dir() else 0o600)
            if p.is_file():files.append(dict(path=p.relative_to(out).as_posix(),sha256=sha(p),bytes=p.stat().st_size))
        with zipfile.ZipFile(wheel) as z:
            modules={n:hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.endswith('.py')}
            assert all(z.read(n)==(ROOT/n).read_bytes() for n in modules)
            expanded=sum(i.file_size for i in z.infolist())
            for n,digest,size in csv.reader(io.StringIO(z.read(next(n for n in z.namelist() if n.endswith('/RECORD'))).decode())):
                if digest:assert digest=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(z.read(n)).digest()).rstrip(b'=').decode() and len(z.read(n))==int(size)
        previous=json.loads((ROOT/'evidence/m18/artifacts/target/manifest.json').read_text())
        manifest=dict(format=1,version='0.2.0a5',schema=22,wheel=wheel.name,wheelSha256=sha(wheel),files=files,
                      expandedBytes=expanded+sum(r['bytes'] for r in files),dependencies=previous['dependencies'],
                      sourceCommit=None,inputCheckpoint=CHECKPOINT,candidateSourceManifest=sha(E/'candidate-source.json'),
                      platforms=['macOS-arm64','Linux-x86_64'],python='>=3.13,<3.14',node='24.15.0',
                      pythonModules=modules,migration=dict(fromSchemas=[21,22],toSchema=22,downMigration=False))
        save(out/'manifest.json',manifest)
        matrix=json.loads((ROOT/'evidence/m19/compatibility-matrix.json').read_text())
        mapped={k:dict(m19Sha256=matrix['components'].get(k,{}).get('sha256'),candidateSha256=v['sha256'],
                       changed=matrix['components'].get(k,{}).get('sha256')!=v['sha256'],revalidationRequired=True) for k,v in components().items()}
        expected=dict(packageSha256=sha(wheel),bundleManifestSha256=sha(out/'manifest.json'),
                      m19MatrixSha256=sha(ROOT/'evidence/m19/compatibility-matrix.json'),
                      candidateSourceSha256=sha(E/'candidate-source.json'),components=components(),m19Mapping=mapped,
                      rollback=dict(package='evidence/m18/artifacts/target',wheelSha256=previous['wheelSha256'],version=previous['version'],schema=previous['schema']))
        save(E/'candidate-package.json',expected)
        report.update(passed=True,wheel=wheel.relative_to(ROOT).as_posix(),sha256=sha(wheel),pythonFiles=len(modules),recordVerified=True,
                      m19ComponentMapping=mapped,expectedManifest='evidence/m12/candidate-package.json')
    finally:
        shutil.rmtree(live);report['buildRuntimeRemoved']=not live.exists();save(E/'package-build.json',report)
    return report
