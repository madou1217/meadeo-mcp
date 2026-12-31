"""Reclaim only this run's temporary roots and verify owned process groups are gone."""
import errno, json, os, shutil, socket, subprocess, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def main():
 evidence=ROOT/'evidence/m10';identity=json.loads((evidence/'native-identity.json').read_text());start=identity['nativeReceipt']['atMs']/1000
 groups=set();ports=set()
 def collect(v):
  if isinstance(v,dict):
   if type(v.get('pgid')) is int and v.get('pid')==v['pgid'] and v.get('uid')==os.getuid():groups.add(v['pgid'])
   for key in ('base','issuer'):
    value=v.get(key)
    if isinstance(value,str) and value.startswith('http://127.0.0.1:'):
     try:ports.add(int(value.rsplit(':',1)[1]))
     except ValueError:pass
   for item in v.values():collect(item)
  elif isinstance(v,list):
   for item in v:collect(item)
 for p in evidence.glob('*.json'):
  try:collect(json.loads(p.read_text()))
  except ValueError:continue
 observed=[]
 for pgid in sorted(groups):
  try:os.killpg(pgid,0);gone=False
  except ProcessLookupError:gone=True
  observed.append({'pgid':pgid,'gone':gone})
 assert all(r['gone'] for r in observed),observed
 removed=[]
 prefixes=('m10-export-','m10-wheel-env-','m10-wheel-cwd-')
 for p in Path('/tmp').iterdir():
  if p.name.startswith(prefixes) or p.name in ('m10-build-debug','m10-buildtools-0c3ec4d0','m10-uv-linux.tar.gz'):
   st=p.lstat();created=getattr(st,'st_birthtime',st.st_ctime)
   assert st.st_uid==os.getuid() and created>=start-120 and not p.is_symlink(),p
   if p.is_dir():shutil.rmtree(p)
   else:p.unlink()
   removed.append(str(p))
 assert not list((ROOT/'runtime').glob('m10-*'))
 states=[]
 for port in sorted(ports):
  if port in (9527,9528,18777):continue
  with socket.socket() as sock:
   sock.settimeout(.2);free=sock.connect_ex(('127.0.0.1',port))!=0
  states.append({'port':port,'noListener':free})
 assert all(s['noListener'] for s in states),states
 ssh=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-p','22008','model@www.desired.cn']
 root='/home/model/meadeo-self/req_0c3ec4d03247f11e-r1'
 code='''import pathlib,os,json,shutil,socket
root=pathlib.Path(ROOT)
ours=[]
for p in pathlib.Path('/proc').iterdir():
 if p.name.isdecimal():
  try:raw=(p/'cmdline').read_bytes()
  except OSError:continue
  # Ignore this check's own interpreter argv. Inspect executable workload roots.
  if str(root).encode() in raw and int(p.name)!=os.getpid() and (b'/issuer.mjs' in raw or b'meadeo_mcp' in raw):ours.append(int(p.name))
assert not ours,ours
ports=[]
for port in (18977,18978):
 s=socket.socket();s.settimeout(.2);ports.append({'port':port,'noListener':s.connect_ex(('127.0.0.1',port))!=0});s.close()
assert all(x['noListener'] for x in ports)
shutil.rmtree(root)
try:root.parent.rmdir()
except OSError:pass
print(json.dumps({'ownWorkloadPids':ours,'ports':ports,'dedicatedRootRemoved':not root.exists()}))
'''.replace('ROOT',repr(root))
 import shlex
 proc=subprocess.run([*ssh,shlex.join(['python3','-c',code])],capture_output=True,text=True,timeout=20)
 remote={'exit':proc.returncode}
 if proc.returncode:remote['stderrPreview']=proc.stderr[:300]
 else:remote.update(json.loads(proc.stdout))
 assert proc.returncode==0,remote
 listener=subprocess.run(['lsof','-nP','-iTCP:9527','-sTCP:LISTEN'],capture_output=True,text=True)
 assert '96882' in listener.stdout
 report={'passed':True,'observedOwnGroups':observed,'removedLocalTemporaryRoots':removed,'localTestPorts':states,'remainingM10RuntimeRoots':[],'remote':remote,'management9527':{'originalPid':96882,'samePidStillListening':True,'lifecycleOrConfigurationChanged':False},'completedAt':time.time()}
 p=evidence/'cleanup.json';p.write_text(json.dumps(report,indent=2)+'\n');p.chmod(0o600)
 print(json.dumps({'passed':True,'groupsGone':len(groups),'temporaryRootsRemoved':len(removed),'portsFree':len(states),'remoteRootRemoved':remote['dedicatedRootRemoved']}))
if __name__=='__main__':main()
