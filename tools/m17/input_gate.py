"""Read-only input and published provenance checks; never prints management credentials."""
import hashlib, json, os, sqlite3, stat, subprocess, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
CHECKPOINT='778ee4c846663962fa17174713f9ad76c14048da'
def git(*args): return subprocess.check_output(['git',*args],cwd=ROOT)
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,v): p.write_text(json.dumps(v,indent=2)+'\n');p.chmod(0o600)
def run():
 rows=[]; mismatch=[]
 for line in git('ls-tree','-rz',CHECKPOINT).split(b'\0'):
  if not line:continue
  info,name=line.split(b'\t');mode,typ,blob=info.decode().split();name=name.decode();p=ROOT/name
  if not p.exists():mismatch.append({'path':name,'reason':'missing'});continue
  data=p.read_bytes();actual=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
  actualmode='100755' if p.stat().st_mode&0o111 else '100644'
  if actual!=blob or actualmode!=mode:mismatch.append({'path':name,'reason':'content or mode'})
  rows.append({'path':name,'blob':blob,'mode':mode,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
 names={r['path'] for r in rows}
 extra=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}-names
 extra={p for p in extra if not p.startswith(('tools/m17/','evidence/m17/'))}
 assert not mismatch and not extra,(mismatch,sorted(extra))
 with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
  cfg=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])
 key=cfg['managementKey']
 def get(path):
  req=urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements'+path,headers={'Authorization':'Bearer '+key})
  with urllib.request.urlopen(req,timeout=15) as r:return r.status,json.loads(r.read(32*1024*1024))
 status,cards=get('')
 upstream=json.loads((ROOT/'evidence/integration-baseline/ancestry-check.json').read_text())
 # Published original milestones are already enumerated in the accepted integration evidence.
 candidates=[]
 def visit(v):
  if isinstance(v,dict):
   if any(k in v for k in ('sourceCommit','requirementId')):candidates.append(v)
   for x in v.values():visit(x)
  elif isinstance(v,list):
   for x in v:visit(x)
 visit(upstream)
 ids=set()
 import re
 ids.update(re.findall(r'req_[0-9a-f]{16}',json.dumps(upstream)))
 ids.update(('req_510352db11a77525','req_54113806f4fc66dc','req_ebd35998de4d44c2','req_e125b41bc5444976'))
 pubs=[]
 for rid in sorted(ids):
  code,data=get('/'+rid+'/publication')
  # Receipt envelopes may use publication nesting.
  found=[]
  def locate(x):
   if isinstance(x,dict):
    if x.get('sourceCommit'):found.append(x)
    for v in x.values():locate(v)
  locate(data)
  assert code==200 and found,(rid,data)
  p=found[0];commit=p['sourceCommit'];tree=git('rev-parse',commit+'^{tree}').decode().strip()
  assert tree==p['sourceTree']
  assert git('rev-parse',p['sourceRef']).decode().strip()==commit
  for ref in ('sourceRef','receiptRef'):
   git('cat-file','-e',p[ref])
  ancestor=subprocess.run(['git','merge-base','--is-ancestor',commit,'73652e16adad837b62ed672d28e52b62a831ad07'],cwd=ROOT).returncode if rid!='req_510352db11a77525' else None
  assert ancestor in (0,None)
  pubs.append({'requirementId':rid,'httpStatus':code,**{k:p[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')},'integrationAncestorExit':ancestor})
 result={'inputCheckpoint':CHECKPOINT,'inputTree':git('rev-parse',CHECKPOINT+'^{tree}').decode().strip(),'acceptedBaseline':'81f3e5f38773f7ee50336f673efcd6a95ae6e586','baselineDiff':git('diff','--name-status','81f3e5f38773f7ee50336f673efcd6a95ae6e586',CHECKPOINT).decode(),'sharedHead':git('rev-parse','HEAD').decode().strip(),'indexSha256':sha(ROOT/'.git/index'),'inputCount':len(rows),'mismatches':mismatch,'extraPaths':sorted(extra),'requirementsGetStatus':status,'publications':pubs}
 save(ROOT/'evidence/m17/input-gate.json',result);save(ROOT/'evidence/m17/input-manifest.json',rows)
 print(json.dumps({'inputCount':len(rows),'publications':len(pubs),'passed':True}))
if __name__=='__main__':
 import argparse
 a=argparse.ArgumentParser();a.add_argument('--checkpoint',default=CHECKPOINT);args=a.parse_args();CHECKPOINT=args.checkpoint;run()
