"""Export current native sources, build real distributions and install the wheel."""
import ast, hashlib, json, os, shutil, subprocess, tempfile, zipfile, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
TOOLS=Path('/tmp/m10-buildtools-0c3ec4d0/bin/python')
OUT=ROOT/'evidence/m10/artifacts'

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(argv,cwd,rows):
 p=subprocess.run([str(x) for x in argv],cwd=cwd,env={**os.environ,'PATH':str(TOOLS.parent)+':'+os.environ['PATH']},capture_output=True,text=True,timeout=180)
 row={'argv':[str(x) for x in argv],'exit':p.returncode,'stdoutSha256':hashlib.sha256(p.stdout.encode()).hexdigest(),'stderrSha256':hashlib.sha256(p.stderr.encode()).hexdigest()}
 if p.returncode:
  row['stderrPreview']=p.stderr[:300]
  row['stderrTail']=p.stderr[-1000:]
 rows.append(row)
 if p.returncode:raise RuntimeError('Build command failed: '+p.stderr[:300])
 return p

def build():
 os.umask(0o077);OUT.mkdir(parents=True,exist_ok=True,mode=0o700)
 work=Path(tempfile.mkdtemp(prefix='m10-export-',dir='/tmp'));env=Path(tempfile.mkdtemp(prefix='m10-wheel-env-',dir='/tmp'));env.rmdir()
 invoke=Path(tempfile.mkdtemp(prefix='m10-wheel-cwd-',dir='/tmp'))
 report={'passed':False,'formalPublication':False,'candidateCommit':None,'candidateTree':None,'candidateBinding':'workflow-checkpoint-to-be-created-after-Do','commands':[]}
 try:
  paths=[]
  for base in ('meadeo_mcp','deploy','locks'):
   for p in (ROOT/base).rglob('*'):
    if p.is_file() and '__pycache__' not in p.parts and 'node_modules' not in p.parts:paths.append(p)
  paths += [ROOT/p for p in ('pyproject.toml','README.md','SECURITY.md','LICENSE','docs/M3-oauth.md','docs/M4-agent.md','docs/M10-verify.md.txt')]
  manifest=[]
  for p in sorted(set(paths)):
   name=p.relative_to(ROOT);dest=work/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
   manifest.append({'path':str(name),'sha256':digest(p),'bytes':p.stat().st_size,'gitMode':'100755' if p.stat().st_mode&0o111 else '100644'})
   if p.suffix=='.py':ast.parse(p.read_bytes())
  report['exportManifest']=manifest
  run([TOOLS,'-B','-m','build','--no-isolation','--wheel','--sdist','--outdir',OUT],work,report['commands'])
  wheel=next(OUT.glob('*.whl'));sdist=next(OUT.glob('*.tar.gz'))
  report['artifacts']=[{'path':str(p.relative_to(ROOT)),'sha256':digest(p),'bytes':p.stat().st_size} for p in (wheel,sdist)]
  with zipfile.ZipFile(wheel) as z:
   packaged={p for p in z.namelist() if p.startswith('meadeo_mcp/') and p.endswith('.py')}
   expected={str(p.relative_to(ROOT)) for p in (ROOT/'meadeo_mcp').rglob('*.py') if p.name not in ('install.py','transport.py')}
   assert packaged==expected,(packaged^expected)
   assert all(z.read(p)==(ROOT/p).read_bytes() for p in packaged)
   report['wheelPythonFiles']=len(packaged);report['wheelSourceBytesMatch']=True
  run(['uv','venv','--python',TOOLS,env],work,report['commands'])
  run(['uv','pip','install','--python',env/'bin/python',wheel],work,report['commands'])
  check=run([env/'bin/python','-B','-c','import json,meadeo_mcp;from meadeo_mcp.server.config import build_info;print(json.dumps({"module":meadeo_mcp.__file__,"build":build_info()}))'],invoke,report['commands'])
  report['installed']=json.loads(check.stdout)
  run([env/'bin/python','-B','-m','meadeo_mcp','--help'],invoke,report['commands'])
  assert '/site-packages/meadeo_mcp/' in report['installed']['module']
  from meadeo_mcp.server.config import build_info
  assert report['installed']['build']==build_info()
  report['build']=build_info();report['installedPython']=str(env/'bin/python');report['cleanCwd']=str(invoke);report['exportRoot']=str(work);report['passed']=True
 except Exception as exc:report['error']=str(exc)
 finally:
  p=ROOT/'evidence/m10/build-provenance.json';p.write_text(json.dumps(report,indent=2)+'\n');p.chmod(0o600)
 print(json.dumps({'passed':report['passed'],'report':'evidence/m10/build-provenance.json','error':report.get('error')}))
 return report
if __name__=='__main__':raise SystemExit(0 if build()['passed'] else 1)
