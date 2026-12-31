"""Verify only this revision's registered disposable runs; no shared services."""
import json
from pathlib import Path
import socket
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from tools.m16.harness import save_json
from tools.m17.acceptance import SSH


def run():
    directory=ROOT/'evidence/m17'
    paths=[*directory.glob('*.json'),*(directory/'attempts').glob('*.json')]
    reports=[json.loads(p.read_text()) for p in paths]
    reports=[r for r in reports if isinstance(r,dict) and r.get('revision')==2 and 'execution' in r]
    ports=set();remote_ports=set();runtime=[];fixtures=[];pids=[]
    for r in reports:
        e=r['execution'];runtime.append(e['runtimeName']);fixtures.append(e['fixtureName'])
        ports.update(int(e[k].rsplit(':',1)[1]) for k in ('base','issuer'))
        if e.get('topology')=='linux-22008':remote_ports.add(int(e['base'].rsplit(':',1)[1]))
        pids.extend(p['pid'] for p in e.get('cleanup',{}).get('processes',[]))
        assert all(e['cleanup'].get(k) for k in ('allRegisteredProcessesExited','portsReleased','runtimeRemoved'))
    listeners=[]
    for port in sorted(ports):
        with socket.socket() as s:
            s.settimeout(.3)
            if s.connect_ex(('127.0.0.1',port))==0:listeners.append(port)
    remote_code="""import json,os
from pathlib import Path
root=Path('/home/model/meadeo-self/req_c4eacb8385fa13bf-r2')
owned=[]
for p in Path('/proc').iterdir():
 if not p.name.isdigit() or int(p.name)==os.getpid():continue
 try:
  raw=(p/'cmdline').read_bytes()[:16384]
  cwd=os.readlink(p/'cwd')
  if (str(root)+'/').encode() in raw or cwd.startswith(str(root)+'/'):owned.append(int(p.name))
 except (FileNotFoundError,PermissionError,ProcessLookupError):pass
names=sorted(p.name for p in root.iterdir()) if root.exists() else []
if not owned and not names and root.exists():root.rmdir()
ports=REMOTE_PORTS
listeners=[]
for table in ('/proc/net/tcp','/proc/net/tcp6'):
 try:
  for line in Path(table).read_text().splitlines()[1:]:
   columns=line.split();port=int(columns[1].rsplit(':',1)[1],16)
   if columns[3]=='0A' and port in ports:listeners.append(port)
 except FileNotFoundError:pass
print(json.dumps(dict(registeredRootProcessIds=owned,remainingRunNames=names,cardRootRemoved=not root.exists(),checkedPorts=sorted(ports),remainingListeners=sorted(set(listeners)))))
"""
    remote_code=remote_code.replace('REMOTE_PORTS',repr(remote_ports))
    result=subprocess.run(SSH+['python3 -'],input=remote_code,text=True,capture_output=True,timeout=30)
    if result.returncode:
        from meadeo_mcp.redaction import redact_text
        save_json(ROOT/'evidence/m17/final-cleanup.json',dict(passed=False,stderrExcerpt=redact_text(result.stderr)[:300]))
        raise RuntimeError('Remote cleanup observation failed; see redacted evidence')
    remote=json.loads(result.stdout)
    remaining_runtime=[n for n in runtime if (ROOT/'runtime'/n).exists()]
    unregistered_runtime=[p.name for p in (ROOT/'runtime').glob('m17-r2-*') if p.name not in runtime]
    remaining_fixtures=[n for n in fixtures if (Path('/tmp')/n).exists()]
    ps=subprocess.run(['ps','-p',','.join(map(str,set(pids))),'-o','pid=,command='],capture_output=True,text=True)
    registered_alive=[line.split()[0] for line in ps.stdout.splitlines() if 'm17-r2-' in line or 'req_c4eacb8385fa13bf-r2/' in line]
    passed=not (listeners or remaining_runtime or unregistered_runtime or remaining_fixtures or registered_alive or remote['registeredRootProcessIds'] or remote['remainingRunNames'] or remote['remainingListeners']) and remote['cardRootRemoved']
    data=dict(passed=passed,localRuntimeDirectories=remaining_runtime,localFixtureDirectories=remaining_fixtures,
        checkedPorts=sorted(ports),remainingListeners=listeners,registeredLocalProcessesAlive=registered_alive,
        unregisteredRuntimeDirectories=unregistered_runtime,
        checkedRegisteredProcessCount=len(set(pids)),remote=remote,
        cleanupScope='only revision 2 registered disposable runs; shared services untouched')
    save_json(ROOT/'evidence/m17/final-cleanup.json',data)
    print(json.dumps(data))
    return 0 if passed else 1

if __name__=='__main__':sys.exit(run())
