"""Read-only production ingress comparison and real disposable-state rollback."""
import difflib
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import time
from urllib.parse import urlsplit
from tools.m11.run import ROOT,EVIDENCE,SSH,command,redact,save,sha
from tools.m11.delivery import state,remote,compose
from tools.m11.live import Stack
from tools.m10 import acceptance as native
from tools.m16.harness import wait_http

def ingress(gate,private):
    original=Path(gate['productionIngress']['path']);raw=original.read_text()
    assert sha(original)==gate['productionIngress']['sha256']
    start=raw.index('  - hostname: mcp.meadeo.com\n');end=raw.index('  - service: http_status:',start)
    replacement='''  - hostname: mcp.meadeo.com
    service: https://127.0.0.1:18977
    originRequest:
      httpHostHeader: mcp.meadeo.com
      originServerName: mcp.meadeo.com
      caPool: CA_FILE
  - hostname: issuer.mcp.meadeo.com
    service: https://127.0.0.1:18978
    originRequest:
      httpHostHeader: issuer.mcp.meadeo.com
      originServerName: issuer.mcp.meadeo.com
      caPool: CA_FILE
'''
    candidate=raw[:start]+replacement.replace('CA_FILE',str(private/'test-ca.pem'))+raw[end:]
    # Validation parses only; it never opens a tunnel or changes the production file.
    for name,body in (('ingress-candidate.yml',candidate),('ingress-rollback.yml',raw)):
        p=private/name;p.write_text(body);p.chmod(0o600)
    rows=[]
    for name in ('ingress-candidate.yml','ingress-rollback.yml'):
        p=command(['/opt/homebrew/bin/cloudflared','--config',private/name,'tunnel','ingress','validate'],rows=rows)
        rows[-1]['publicOutput']=redact(p.stdout)[:1000]
    # Remove deployment identifiers and private credential paths from retained templates.
    def template(text):
        lines=[]
        for line in text.splitlines(True):
            if line.startswith('tunnel:'):line='tunnel: ${TUNNEL_UUID}\n'
            elif line.startswith('credentials-file:'):line='credentials-file: ${TUNNEL_CREDENTIALS_FILE}\n'
            line=line.replace(str(private/'test-ca.pem'),'${MEADEO_CA_FILE}')
            lines.append(line)
        return ''.join(lines)
    before,after=template(raw),template(candidate)
    for name,text in (('ingress-candidate.yml.template',after),('ingress-rollback.yml.template',before)):
        (EVIDENCE/name).write_text(text);(EVIDENCE/name).chmod(0o600)
    diff=''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile='production-read-only',tofile='candidate-only'))
    (EVIDENCE/'ingress-candidate.diff').write_text(diff)
    proxy=raw[raw.index('  - hostname: proxy.meadeo.com\n'):start]
    fallback=raw[end:]
    assert proxy in candidate and candidate.endswith(fallback)
    return dict(validations=rows,productionSha256=sha(original),productionUnchanged=True,proxyBlockSha256=hashlib.sha256(proxy.encode()).hexdigest(),fallbackSha256=hashlib.sha256(fallback.encode()).hexdigest(),proxyAndFallbackByteIdentical=True,productionSwitched=False,
        candidate='evidence/m11/ingress-candidate.yml.template',rollback='evidence/m11/ingress-rollback.yml.template')

def stop_stack(h):
    if h.remote_mode:compose(h.remote,'stop',h.summary['steps'])
    else:h.stop(h.server_proc);h.stop(h.issuer_proc)
def start_stack(h):
    if h.remote_mode:
        compose(h.remote,'start',h.summary['steps']);wait_http(h.base+'/readyz',h.tunnel,timeout=30)
        rows=[]
        remote('sudo -n docker exec meadeo-self-stack-1 python deploy/m11/stack.py health --data /data',rows=rows)
        info=json.loads(remote('sudo -n docker inspect meadeo-self-stack-1').stdout)[0]
        previous=EVIDENCE/'container-healthcheck.json'
        if previous.exists() and not json.loads(previous.read_text()).get('passed'):
            shutil.copyfile(previous,EVIDENCE/'container-healthcheck-stop-race.json')
        save(previous,dict(passed=True,commands=rows,containerId=info['Id'],imageId=info['Image'],running=info['State']['Running'],
            nativeHealthProbeExit=0,user=info['Config']['User'],resourceLimits={k:info['HostConfig'][k] for k in ('Memory','NanoCpus','PidsLimit','ReadonlyRootfs','CapDrop','SecurityOpt')}))
    else:h.start_issuer();h.start_server()
    for _ in range(150):
        status=h.admin_request('POST','/api/v1/devices/show',{'deviceId':h.device,'includeLeases':False})
        if status['status']=='online':
            h.cli('rollback-revalidate-existing-root',h.live/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',h.workspace)
            if getattr(h,'rollback_home',None):
                with native.client(h,h.rollback_home) as c:
                    observed=c.settle(c.call('list_directory',dict(deviceId=h.device,workspaceId=h.workspace,path='shared',offset=0,length=1)))
                    h.summary.setdefault('recoveryReadProbes',[]).append(dict(tool='list_directory',callId=observed.get('call_id'),readOnly=True))
            return
        time.sleep(.1)
    raise RuntimeError('Native agent reconnect deadline')
def unavailable(url):
    try:
        import urllib.request
        with urllib.request.urlopen(url,timeout=2) as r:return dict(denied=r.status>=500,status=r.status)
    except Exception as exc:return dict(denied=True,exceptionType=type(exc).__name__)

def recover_call(h,home,cid):
    started=time.monotonic();observed=[]
    with native.client(h,home) as c:
        for _ in range(100):
            info=c.call('get_tool_result',{'call_id':cid},allow_error=True)
            observed.append(dict(code=info.get('code'),state=info.get('state')))
            if info.get('state')=='succeeded':return info,dict(readAttempts=len(observed),elapsedSeconds=round(time.monotonic()-started,3),observed=observed)
            time.sleep(.2)
    from meadeo_mcp.host_adapter import HOST_PROFILE
    from meadeo_mcp.server.resources import ACTIVE_GRANTS
    profile=json.loads((home/'private'/HOST_PROFILE).read_text())
    h.summary['rollbackDiagnostics']=dict(profile={k:profile.get(k) for k in ('contextId','conversationId','targetVersion','adapterId')},
        original=h.db_query('SELECT context_id,conversation,target_version,workspace_id FROM m16_calls WHERE call_id=?',(cid,)),
        activeWorkspaceGrants=h.db_query('SELECT workspace_id,revision,generation,permissions FROM ('+ACTIVE_GRANTS+')'),
        workspaceDrains=h.db_query('SELECT workspace_id,epoch,proof IS NOT NULL AS hasProof FROM workspace_drains'),
        call=h.db_query('SELECT state,permission,workspace_revision,error FROM call_details WHERE call_id=?',(cid,)))
    raise RuntimeError('Original call unavailable after reconnect '+str(observed[-1]))

def restart_agent(h):
    h.agent_proc=h.start('agent-rollback-restarted',[native.PY,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],h.live/'agent-rollback-restarted.log')

def fault(h):
    workflow=native.step2(h);home=h.last_context_home
    h.rollback_home=home
    cid=workflow['workflow']['process']['final']['call_id']
    initial,_=recover_call(h,home,cid)
    events=h.admin_request('GET','/api/v1/calls/'+cid+'/events?after=0&limit=100')
    cursor=events['events'][0]['seq']
    before=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(cid,))[0]['n']
    assert before==1
    result=dict(originalCallId=cid,cursor=cursor,dispatchesBefore=before,workflowPassed=workflow['passed'])
    config_hashes={role:sha(h.live/role/filename) for role,filename in (('server','server.json'),('issuer','issuer-v1.json'))}
    result['configurationABefore']=config_hashes
    # Snapshot both SQLite databases and configuration only after a normal shutdown.
    stop_stack(h)
    h.stop(h.agent_proc)
    snap=h.live/'snapshot-a';snap.mkdir(mode=0o700)
    shutil.copytree(h.agent_home,snap/'agent')
    result['agentSnapshotIncluded']=True
    if h.remote_mode:
        remote('cd '+shlex.quote(h.remote)+'/data && umask 077 && tar -czf ../snapshot-a.tar.gz server issuer')
        result['snapshotSha256']=remote('sha256sum '+shlex.quote(h.remote)+'/snapshot-a.tar.gz').stdout.split()[0]
        code="import json,pathlib;p=pathlib.Path("+repr(h.remote)+")/'data/server/server.json';c=json.loads(p.read_text());c['observability']={'errorWindowSeconds':3};p.write_text(json.dumps(c));p.chmod(0o600)"
        remote('python3 -c '+shlex.quote(code))
    else:
        for role in ('server','issuer'):shutil.copytree(h.live/role,snap/role)
        p=h.live/'server/server.json';cfg=json.loads(p.read_text());cfg['observability']={'errorWindowSeconds':3};save(p,cfg)
        result['snapshotFiles']=[dict(path=str(p.relative_to(snap)),sha256=sha(p)) for p in snap.rglob('*') if p.is_file()]
    restart_agent(h);start_stack(h)
    info,observation=recover_call(h,home,cid)
    result['configBOriginalResult']=dict(callId=info['call_id'],state=info['state'],observation=observation)
    # Stop the actual origin, observe transport failure, and restore it.
    stop_stack(h);result['originStopped']=unavailable(h.base+'/readyz');assert result['originStopped']['denied'];start_stack(h)
    if h.remote_mode:
        h.stop(h.tunnel);result['sshDisconnected']=unavailable(h.base+'/readyz');assert result['sshDisconnected']['denied']
        h.tunnel=h.start('ssh-forward-restored',h.summary['forwardArgv'],h.live/'ssh-forward-restored.log')
        wait_http(h.base+'/readyz',h.tunnel,timeout=30)
    else:
        # A private SSH round trip routes back to this Mac origin. It never touches a production listener.
        from tools.m11.oauth import port
        local=port();remote_port=18979
        probe="import socket;s=socket.socket();s.bind(('127.0.0.1',18979));s.close()"
        remote('python3 -c '+shlex.quote(probe))
        backend=urlsplit(h.base).port
        argv=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N','-R',f'127.0.0.1:{remote_port}:127.0.0.1:{backend}','-L',f'127.0.0.1:{local}:127.0.0.1:{remote_port}',SSH[-1]]
        tunnel=h.start('ssh-mac-roundtrip',argv,h.live/'ssh-mac-roundtrip.log');time.sleep(.5)
        def roundtrip():
            with closing(http.client.HTTPConnection('127.0.0.1',local,timeout=3)) as conn:
                conn.request('GET','/readyz',headers={'Host':urlsplit(h.base).netloc});response=conn.getresponse();response.read();return response.status
        assert roundtrip()==200;h.stop(tunnel)
        failed=False
        try:roundtrip()
        except OSError:failed=True
        assert failed
        tunnel=h.start('ssh-mac-roundtrip-restored',argv,h.live/'ssh-mac-roundtrip-restored.log');time.sleep(.5);assert roundtrip()==200
        result['sshDisconnected']=dict(denied=True,restoredStatus=200,argv=argv)
    # Restore A while all native state writers are stopped. This is a same-version restore.
    stop_stack(h)
    h.stop(h.agent_proc)
    agent_restore="import pathlib,shutil,os\nr=pathlib.Path("+repr(str(h.live))+''')
def restore(src,dst):
 for p in list(dst.iterdir()):
  if not (src/p.name).exists():
   shutil.rmtree(p) if p.is_dir() else p.unlink()
 for p in src.iterdir():
  target=dst/p.name
  if p.is_dir():
   if not target.exists():target.mkdir(mode=0o700)
   restore(p,target)
  else:
   if target.exists():target.unlink()
   shutil.copy2(p,target)
before=os.stat(r/'agent/private');restore(r/'snapshot-a/agent',r/'agent')
after=os.stat(r/'agent/private');assert (before.st_dev,before.st_ino)==(after.st_dev,after.st_ino)
'''
    h.run('restore-consistent-isolated-agent-journal',[native.PY,'-B','-c',agent_restore],cwd=h.live)
    if h.remote_mode:
        commands=['python3 -c '+shlex.quote("import pathlib,shutil;d=pathlib.Path("+repr(h.remote)+")/'data';shutil.rmtree(d/'server');shutil.rmtree(d/'issuer')"),
                  'cd '+shlex.quote(h.remote)+'/data && umask 077 && tar -xzf ../snapshot-a.tar.gz']
        for cmd in commands:remote(cmd)
        result['executedRestoreCommands']=[shlex.join(SSH+[cmd]) for cmd in commands]
    else:
        code="import pathlib,shutil;r=pathlib.Path("+repr(str(h.live))+");s=r/'snapshot-a';[(shutil.rmtree(r/n),shutil.copytree(s/n,r/n)) for n in ('server','issuer')]"
        argv=[native.PY,'-B','-c',code]
        h.run('restore-original-config-and-databases',argv,cwd=h.live)
        result['executedRestoreCommands']=[shlex.join(argv)]
    restart_agent(h);start_stack(h)
    info,observation=recover_call(h,home,cid)
    result['rollbackObservation']=observation
    with native.client(h,home) as c:
        devices=c.call('list_devices',{})
        assert info['state']=='succeeded'
    more=h.admin_request('GET','/api/v1/calls/'+cid+'/events?after='+str(cursor)+'&limit=100')
    assert [x['seq'] for x in more['events']]==list(range(cursor+1,more['latestSeq']+1))
    after=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(cid,))[0]['n']
    assert after==1
    if h.remote_mode:
        code="import pathlib,hashlib,json;d=pathlib.Path("+repr(h.remote)+")/'data';print(json.dumps({r:hashlib.sha256((d/r/n).read_bytes()).hexdigest() for r,n in [('server','server.json'),('issuer','issuer-v1.json')]}))"
        restored=json.loads(remote('python3 -c '+shlex.quote(code)).stdout)
    else:restored={role:sha(h.live/role/filename) for role,filename in (('server','server.json'),('issuer','issuer-v1.json'))}
    assert restored==config_hashes
    result['configurationARestored']=restored
    result.update(passed=True,dispatchesAfter=after,restoredOriginalCallState=info['state'],continuedEvents=more,deviceDiscoveryRestored=bool(devices),sameVersionRollback=True,writeAutomaticallyReplayed=False)
    return result

def exercise(args):
    gate=state(args);path=EVIDENCE/'ingress-and-rollback.json'
    if path.exists():shutil.copyfile(path,EVIDENCE/('rollback-attempt-'+str(time.time_ns())+'.json'))
    report=dict(passed=False,topologies=[],productionSwitched=False)
    try:
        private=Path(json.loads((EVIDENCE/'run-state.json').read_text())['local'])
        report['ingress']=ingress(gate,private)
        for mode in (False,True):
            h=Stack('rollback-linux' if mode else 'rollback-mac',mode);entry=dict(topology='linux-22008' if mode else 'mac',passed=False);report['topologies'].append(entry)
            try:h.begin();entry.update(fault(h))
            except BaseException as exc:entry['error']=redact(str(exc))[:1000];h.summary['error']=entry['error'];raise
            finally:h.close();entry['run']=h.summary;save(path,report)
        report['passed']=True
    finally:
        save(path,report);print(json.dumps(dict(passed=report['passed'],report=str(path.relative_to(ROOT)))))
