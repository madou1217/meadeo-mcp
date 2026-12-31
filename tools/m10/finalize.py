"""Read-only delivery verification and evidence index generation for the frozen sources."""
import ast, hashlib, json, os, subprocess, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT).decode().strip()
def save(path,value):path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n');path.chmod(0o600)

def finish():
 evidence=ROOT/'evidence/m10';gate=json.loads((evidence/'input-gate.json').read_text());original=json.loads((evidence/'input-manifest.json').read_text())
 allowed={'meadeo_mcp/cli.py','meadeo_mcp/verify.py','meadeo_mcp/rpc.py','meadeo_mcp/server/commands.py','meadeo_mcp/server/config.py','pyproject.toml'}
 changes=[]
 for entry in original:
  p=ROOT/entry['path'];assert p.is_file(),entry['path']
  mode='100755' if p.stat().st_mode&0o111 else '100644'
  if sha(p)!=entry['sha256'] or mode!=entry['mode']:
   assert entry['path'] in allowed,entry['path']
   changes.append({'path':entry['path'],'beforeSha256':entry['sha256'],'afterSha256':sha(p),'beforeMode':entry['mode'],'afterMode':mode})
 names={x['path'] for x in original}
 all_paths=set(git('ls-files','--cached','--others','--exclude-standard','-z').split('\0'))-{''}
 extra=all_paths-names
 assert all(p.startswith(('evidence/m10/','tools/m10/')) or p=='docs/M10-verify.md.txt' for p in extra),extra
 assert git('rev-parse','HEAD')==gate['sharedHead'];assert sha(ROOT/'.git/index')==gate['indexSha256']
 check=subprocess.run(['git','diff','--check'],cwd=ROOT,capture_output=True,text=True)
 assert check.returncode==0
 from meadeo_mcp.server.config import build_info
 build=build_info()
 report_names=['contract-probe','verify-self-hosted','negative-diagnostics','control-and-reconnect','concurrency-20-check','linux-verify','installed-wheel-verify']
 reports={n:json.loads((evidence/(n+'.json')).read_text()) for n in report_names}
 assert all(r.get('passed') is True for r in reports.values())
 assert all(r['run']['build']==build for r in reports.values())
 assert all(r['run']['cleanup']['allExited'] and r['run']['cleanup']['runtimeRemoved'] and r['run']['cleanup']['fixtureRemoved'] for r in reports.values())
 concurrency=reports['concurrency-20-check'];assert len(concurrency['lanes'])==20 and len(concurrency['continued'])==20
 assert concurrency['overlap']['acceptedUnfinished']==20
 assert all(r['passed'] for r in reports['negative-diagnostics']['matrix'])
 paths=[*sorted((ROOT/'meadeo_mcp').glob('*.py')),*sorted((ROOT/'meadeo_mcp/server').glob('*.py')),ROOT/'pyproject.toml',ROOT/'docs/M10-verify.md.txt',*sorted((ROOT/'tools/m10').glob('*.py'))]
 manifest=[]
 for p in paths:
  if p.suffix=='.py':ast.parse(p.read_bytes())
  manifest.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p),'bytes':p.stat().st_size,'gitMode':'100755' if p.stat().st_mode&0o111 else '100644'})
 save(evidence/'source-manifest.json',{'build':build,'files':manifest,'inputCheckpoint':gate['inputCheckpoint'],'candidateCommit':None,'candidateTree':None,'candidateBinding':'Exact source hashes frozen; new immutable Git checkpoint is created by workflow after Do. Input checkpoint is not claimed as the changed candidate.','formalSourcePublication':None})
 save(evidence/'workspace-diff.json',{'inputPathCount':len(original),'changes':changes,'extraPaths':sorted(extra),'sharedHeadUnchanged':True,'sharedIndexUnchanged':True,'diffCheckExit':check.returncode})
 build_report=json.loads((evidence/'build-provenance.json').read_text());assert build_report['passed'] and build_report['build']==build
 summary={'requirementId':'req_0c3ec4d03247f11e','revision':1,'phase':'do','status':'ready_for_independent_review','acceptanceClaim':'not_accepted_by_do','build':build,'reports':report_names,'concurrency':{'lanes':20,'commonUnfinishedWindow':concurrency['overlap'],'crossConversationDenials':sum(len(r['controls']) for r in concurrency['crossConversation']),'crossSubjectControls':concurrency['crossSubject']['controls']},'upstreamPublicationCount':len(gate['publications']),'candidateCommit':None,'candidateTree':None,'candidateBinding':'Workflow creates the immutable post-Do checkpoint; bind its Git IDs to source-manifest before Review. No submit/publication/Git commit/push was performed by Do.','risks':['Only the controlled Linux-to-Mac and local Mac topologies were exercised; no production routing was changed.','Software WebAuthn fmt=none is protocol wiring, not real hardware or user-presence verification.','A common window of 20 unfinished calls includes queued calls; it does not mean 20 simultaneously executing processes.','Observation loss is resumed by the original call_id; no automatic write replay.','Checkpoint candidates and local artifacts are not formal main/source publications.','The interrupted 20-lane stdin continuation attempt is retained and not accepted; the successful 20-lane batch uses bounded validation commands. Arbitrary queued-stdin throughput is not claimed.'],'manualAfterPublication':['chatgpt.com owner login and consent','Real hardware/platform user confirmation','Production mcp.meadeo.com/proxy.meadeo.com changes require separate explicit operator approval; this card performed no production deployment.']}
 save(evidence/'delivery-report.json',summary)
 # Evidence files contain no live credentials, authentication headers, or private role homes.
 prohibited=('"accessToken"','"refreshToken"','"clientSecret"','"connectionToken"','"enrollmentToken"','"controlToken"','"Authorization"','"privateKey"')
 violations=[]
 for p in evidence.glob('*.json'):
  text=p.read_text()
  for value in prohibited:
   if value in text:violations.append({'path':str(p.relative_to(ROOT)),'field':value})
 assert not violations,violations
 save(evidence/'secret-scan.json',{'privateAuthenticationFieldMatches':violations,'passed':True,'note':'Disposable business markers and public call/context/device IDs are intentionally retained.'})
 files=[]
 for p in sorted(evidence.rglob('*')):
  if p.is_file() and p.name!='evidence-index.json':
   p.chmod(0o600);files.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p),'bytes':p.stat().st_size,'gitMode':'100644','privateMode':'0600'})
 save(evidence/'evidence-index.json',{'requirementId':'req_0c3ec4d03247f11e','revision':1,'build':build,'sourceManifestSha256':sha(evidence/'source-manifest.json'),'upstreamPublications':gate['publications'],'files':files,'selfExcluded':True,'passed':True})
 for row in files:
  p=ROOT/row['path'];assert p.stat().st_size==row['bytes'] and sha(p)==row['sha256']
 print(json.dumps({'passed':True,'evidenceFiles':len(files),'changedInputFiles':len(changes),'buildSha':build['buildSha']}))
if __name__=='__main__':
 import sys
 sys.path.insert(0,str(ROOT));finish()
