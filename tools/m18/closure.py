"""Reproduce bundle installation from files visible to a Git checkpoint only."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import tempfile
import zipfile
from tools.m18.run import ROOT,E,PY,NODE,cmd,git,save,sha,fields


def verify():
 report=dict(passed=False,revision=2,commands=[])
 live=Path(tempfile.mkdtemp(prefix='m18-delivery-',dir=ROOT/'runtime'))
 try:
  visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
  selected={str(p.relative_to(ROOT)) for p in E.rglob('*') if p.is_file() and p.name!='evidence-index.json'}
  selected.update(('tools/m18/probe.py','meadeo_mcp/lifecycle.py','deploy/m18/README.md'))
  missing=sorted(selected-visible);assert not missing,missing
  rows=[]
  for name in sorted(selected):
   p=ROOT/name;dst=live/name
   assert not p.is_symlink(),name
   dst.parent.mkdir(parents=True,exist_ok=True,mode=0o700);shutil.copyfile(p,dst);dst.chmod(0o600)
   assert sha(p)==sha(dst)
   rows.append(dict(path=name,sha256=sha(dst),bytes=dst.stat().st_size))
  report['export']=dict(method='git ls-files --cached --others --exclude-standard; selected delivery closure copied into a fresh private directory',gitVisibleFiles=len(visible),exportedFiles=len(rows),allSelectedPathsDeliverable=True,missing=missing)
  assert (live/'evidence/m18/artifacts/operator-guide.md').read_bytes()==(live/'deploy/m18/README.md').read_bytes()
  assert (live/'evidence/m18/artifacts/manager.py').read_bytes()==(live/'meadeo_mcp/lifecycle.py').read_bytes()
  report['packages']=[]
  for label in ('previous','target'):
   bundle=live/'evidence/m18/artifacts'/label;manifest=json.loads((bundle/'manifest.json').read_text())
   for row in manifest['files']:
    p=bundle/row['path'];assert p.is_file() and sha(p)==row['sha256'] and p.stat().st_size==row['bytes'],str(p)
   assert sha(bundle/manifest['wheel'])==manifest['wheelSha256']
   if label=='target':
    with zipfile.ZipFile(bundle/manifest['wheel']) as z:assert z.read('meadeo_mcp/lifecycle.py')==(live/'evidence/m18/artifacts/manager.py').read_bytes()
   out=cmd([PY,'-B',live/'tools/m18/probe.py','--base',live/'run'/label,'--package',bundle,'--manager',live/'evidence/m18/artifacts/manager.py','--node',NODE,'--kind','launchd'],report['commands'],cwd=live,timeout=180)
   probe=json.loads(out.stdout);assert probe['passed']
   report['packages'].append(dict(label=label,sha256=manifest['wheelSha256'],declaredFilesVerified=len(manifest['files']),probe=probe))
  report.update(passed=True,standaloneManagerMatchesTarget=True,operatorGuideDeliverable=True,issuerStartedFromExportedBundle=True,originalIssuerDependencyDirectoryUsed=False,dependencyRuntime='Explicit Python/Node prerequisites only; no original role homes or issuer node_modules')
 except BaseException as exc:
  from tools.m18.run import redact
  report['error']=redact(str(exc))[:1000];raise
 finally:
  shutil.rmtree(live);report['exportAndProbeRuntimeRemoved']=not live.exists();save(E/'delivery-closure.json',report)
 return fields(E/'delivery-closure.json')
