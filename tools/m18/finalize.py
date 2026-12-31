"""Read-only final consistency checks, private-runtime cleanup, and evidence index."""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.m18.run import ROOT,E,SSH,cmd,remote,save,sha,git,redact,fields


def publications():
 with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
  key=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])['managementKey']
 base='http://127.0.0.1:9527/v1/management/webui/requirements'
 def get(url):
  request=urllib.request.Request(url,headers={'Authorization':'Bearer '+key})
  with urllib.request.urlopen(request,timeout=20) as r:return r.status,json.load(r)
 status,data=get(base);rows=[]
 for rid in ('req_cf729594499aa773','req_c4eacb8385fa13bf','req_fbab22fc774a44cc','req_510352db11a77525'):
  code,body=get(base+'/'+rid+'/publication');found=[];existing=[]
  def walk(o):
   if isinstance(o,dict):
    if o.get('sourceCommit'):found.append(o)
    if 'existing' in o:existing.append(o['existing'])
    for v in o.values():walk(v)
   if isinstance(o,list):
    for v in o:walk(v)
  walk(body);p=found[0]
  assert code==200 and True in existing
  assert git('rev-parse',p['sourceCommit']+'^{tree}').decode().strip()==p['sourceTree']
  assert git('rev-parse',p['sourceRef']).decode().strip()==p['sourceCommit']
  git('cat-file','-e',p['receiptRef'])
  rows.append(dict(requirementId=rid,httpStatus=code,existing=True,**{k:p[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')}))
 save(E/'publications.json',dict(requirementsGetStatus=status,publications=rows))


def ingress():
 baseline=json.loads((ROOT/'evidence/m11/preflight-inventory.json').read_text())['productionIngress']
 path=Path(baseline['path']);assert sha(path)==baseline['sha256']
 rows=[]
 for name in ('ingress-candidate.diff','ingress-candidate.yml.template','ingress-rollback.yml.template'):
  source=ROOT/'evidence/m11'/name;out=E/name;shutil.copyfile(source,out);out.chmod(0o600);rows.append(fields(out))
 save(E/'production-handoff.json',dict(productionUnchanged=True,productionConfigSha256=sha(path),templates=rows,source='M11 validated candidate and rollback; byte-for-byte retained for the same unchanged production baseline',
  productionSwitched=False,manualReleaseItems=['User approval for production routing switch','Real ChatGPT web login and consent by the user'],
  issuerResponsibility='M18 managed issuer is this installation root only; external issuer operator coordinates its own consistent backup/restore; M11 data is never reused'))


def final():
 report=dict(passed=False,revision=2,checks=[],commands=[])
 publications();ingress()
 from tools.m18.closure import verify
 report['deliveryClosure']=verify()
 packages=json.loads((E/'packages-manifest.json').read_text());assert packages['passed']
 provenance=[]
 for entry in packages['packages']:
  bundle=E/'artifacts'/entry['label'];manifest=json.loads((bundle/'manifest.json').read_text())
  with zipfile.ZipFile(bundle/manifest['wheel']) as archive:
   modules=[n for n in archive.namelist() if n.startswith('meadeo_mcp/') and n.endswith('.py')]
   for name in modules:
    source=git('show',packages['previousCommit']+':'+name) if entry['label']=='previous' else (ROOT/name).read_bytes()
    assert archive.read(name)==source,(entry['label'],name)
   provenance.append(dict(label=entry['label'],pythonFiles=len(modules),allBytesMatchDeclaredSource=True,sourceCommit=packages['previousCommit'] if entry['label']=='previous' else None))
 report['packageSourceProvenance']=provenance
 actual_sources=[]
 for row in json.loads((E/'target-source-manifest.json').read_text()):
  p=ROOT/row['path'];assert sha(p)==row['sha256'],row['path'];actual_sources.append(row['path'])
 py=[]
 for p in (ROOT/'meadeo_mcp').glob('*.py'):ast.parse(p.read_text());py.append(str(p.relative_to(ROOT)))
 for p in (ROOT/'meadeo_mcp/server').glob('*.py'):ast.parse(p.read_text());py.append(str(p.relative_to(ROOT)))
 for p in (ROOT/'tools/m18').glob('*.py'):ast.parse(p.read_text())
 for p in (E/'artifacts/target').glob('*.whl'):
  with zipfile.ZipFile(p) as z:
   assert json.loads(z.read('meadeo_mcp/release_manifest.json'))['serverSchema']==22
   for n in z.namelist():
    if n.startswith('meadeo_mcp/') and n.endswith('.py'):assert z.read(n)==(ROOT/n).read_bytes(),n
 report['sourceFreeze']=dict(candidateFiles=len(actual_sources),pythonSyntax=len(py),wheelPythonMatchesWorkspace=True,embeddedSchemaManifest=22)
 for filename in ('install-permissions.json','upgrade-preflight.json','rollback-guard.json','upgrade-rollback-e2e.json'):
  data=json.loads((E/filename).read_text());assert data['passed'],filename;report['checks'].append(filename)
 expected=next(p['wheel']['sha256'] for p in packages['packages'] if p['label']=='target')
 e2e=json.loads((E/'upgrade-rollback-e2e.json').read_text())
 assert len(e2e['topologies'])==2 and all(t['target']['current']['sha256']==expected for t in e2e['topologies'])
 report['targetPackageSha256']=expected
 # Only these explicit code paths and this card's directories may differ.
 allowed={'.gitignore','meadeo_mcp/lifecycle.py','deploy/m18/README.md'}
 def permitted(name):return name in allowed or name.startswith(('tools/m18/','evidence/m18/'))
 changed=[];unexpected=[];baseline=json.loads((E/'input-manifest.json').read_text())
 for row in baseline:
  p=ROOT/row['path'];mode='100755' if p.stat().st_mode&0o111 else '100644'
  if sha(p)!=row['sha256'] or mode!=row['mode']:
   changed.append(row['path'])
   if not permitted(row['path']):unexpected.append(row['path'])
 paths=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
 extra=paths-{r['path'] for r in baseline}
 exact={'meadeo_mcp/lifecycle.py','meadeo_mcp/release_manifest.json','meadeo_mcp/server/maintenance.py'}
 unexpected+=sorted(n for n in extra if not permitted(n))
 state=json.loads((E/'input-state.json').read_text())
 assert not unexpected,unexpected
 assert git('rev-parse','HEAD').decode().strip()==state['head']
 assert sha(ROOT/'.git/index')==state['indexSha256']
 report['workspace']=dict(inputCount=len(baseline),expectedModified=changed,extraCount=len(extra),unexpected=unexpected,sharedHeadUnchanged=True,sharedIndexUnchanged=True)
 # No role process or tunnel bearing this run's unique roots may remain.
 local_ps=subprocess.check_output(['ps','-ww','-axo','pid=,command=']).decode().splitlines()
 alive=[line.strip().split(None,1)[0] for line in local_ps if str(ROOT/'runtime/m10-m18-') in line and any(s in line for s in ('from meadeo_mcp.cli import main','manager.py','agent_entry'))]
 assert not alive,alive
 report['cleanup']=dict(localOwnedProcessesRemaining=alive)
 env=json.loads((E/'environment.json').read_text())
 code='''import json,subprocess,socket,os
root=%r
live=[line.split(None,1)[0] for line in subprocess.check_output(['ps','-ww','-axo','pid=,command=']).decode().splitlines() if root in line and ('meadeo_mcp.'+'cli import main' in line or 'issuer.'+'mjs' in line)]
ports=[]
for port in %r:
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',port));s.close();ports.append(port)
print(json.dumps(dict(processes=live,portsRebindable=ports,containers=subprocess.check_output(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}}']).decode(),listeners=subprocess.check_output(['ss','-lntp']).decode())))
'''%(env['remote'],env['ports'])
 observed=json.loads(remote('python3 -c '+shlex.quote(code),report['commands']).stdout)
 assert not observed['processes']
 assert observed['containers']==env['baseline']['containers']
 before=env['baseline']['listeners']
 # Existing protected services retain the same PIDs/listeners in both snapshots.
 def protected(text):return sorted(line for line in text.splitlines() if ':9527 ' in line or ':9528 ' in line)
 assert protected(before)==protected(observed['listeners'])
 report['cleanup']['remote']=dict(processesRemaining=[],portsRebindable=observed['portsRebindable'],existingContainersUnchanged=True,protectedListenersUnchanged=True)
 # This exact run root is recorded by setup(), created only by this card.
 remote('python3 -c '+shlex.quote('import pathlib,shutil;p=pathlib.Path('+repr(env['remote'])+');assert p.parent==pathlib.Path("/home/model/meadeo-self/m18");shutil.rmtree(p);print(not p.exists())'),report['commands'])
 env['cleaned']=True;save(E/'environment.json',env)
 report['cleanup']['remoteRuntimeRemoved']=True
 registry=json.loads((E/'runtime-registry-r2.json').read_text())
 for row in registry:
  p=Path(row['root'])
  assert p.parent==ROOT/'runtime' and p.name.startswith('m10-m18-')
  if not p.exists():continue
  # Remaining directories can only be constructor failures, with no processes.
  assert not any(str(p) in line for line in local_ps)
  if (p/'m18-context.json').exists():
   data=json.loads((p/'m18-context.json').read_text());fixture=Path(data['fixture'])
   if fixture.name.startswith('m10-fixture-') and fixture.parent==Path('/private/tmp'):shutil.rmtree(fixture,ignore_errors=True)
  shutil.rmtree(p)
 report['cleanup']['localRuntimeDirectoriesRemaining']=[row['root'] for row in registry if Path(row['root']).exists()]
 assert not report['cleanup']['localRuntimeDirectoriesRemaining']
 # Retained evidence is redacted; inspect JSON values, never role secrets.
 leaks=[]
 for p in E.rglob('*.json'):
  text=p.read_text();json.loads(text)
  if re.search(r'eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}',text):leaks.append(str(p.relative_to(E)))
  if '-----BEGIN PRIVATE KEY-----' in text:leaks.append(str(p.relative_to(E)))
 assert not leaks,leaks
 report['redaction']=dict(jwtOrPrivateKeyLeaks=leaks,privateRoleFilesRetained=False)
 report['passed']=True
 save(E/'final-verification.json',report)
 files=[]
 for p in sorted(E.rglob('*')):
  if p.is_file() and p.name!='evidence-index.json':
   p.chmod(0o600);files.append(fields(p))
 visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
 assert all(r['path'] in visible and sha(ROOT/r['path'])==r['sha256'] for r in files)
 save(E/'evidence-index.json',dict(requirementId='req_b67a4c0cecdd4a8e',revision=2,checkpoint=state['checkpoint'],passed=True,
  authoritativeReports=['packages-manifest.json','install-permissions.json','upgrade-preflight.json','rollback-guard.json','upgrade-rollback-e2e.json','final-verification.json'],
  historicalAttempts='Named attempt/debug/before-fix files retain actual failures and superseded package references; only authoritative reports refer to the final delivered packages',
  packageSha256=expected,files=files,manualReleaseItems=['Production routing needs user approval','ChatGPT login/consent is a user action'],
  limitations=['No reverse schema migration; restore discards live records after the selected snapshot while retaining a forensic copy','External shared workspace content is a separate consistency/owner responsibility','Software WebAuthn fixture is not hardware or real ChatGPT consent','Linux installed agent files are checked; functional execution uses a real Mac agent'],productionSwitched=False,committed=False,pushed=False))
 print(json.dumps(dict(passed=True,indexedFiles=len(files),targetSha256=expected,report='evidence/m18/evidence-index.json')))
if __name__=='__main__':final()
