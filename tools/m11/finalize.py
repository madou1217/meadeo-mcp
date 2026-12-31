"""Bind observed receipts to candidate bytes and reclaim this run's private state."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import socket
import zipfile
from urllib.parse import urlsplit
import urllib.request
from tools.m11.run import ROOT,EVIDENCE,SSH,git,command,redact,save,sha
from tools.m11.delivery import state,remote

PRODUCT={'Dockerfile','.dockerignore','deploy/compose.meadeo.yml','pyproject.toml','meadeo_mcp/server/protocol.py','meadeo_mcp/server/oauth.py',
    'deploy/m3-issuer/issuer.mjs','deploy/m3-issuer/registration.mjs','deploy/m3-issuer/provision.py','deploy/m3-issuer/storage.py'}
def permitted(name):return name in PRODUCT or name.startswith(('tools/m11/','evidence/m11/','deploy/m11/'))

def run(args):
    gate=state(args);runstate=json.loads((EVIDENCE/'run-state.json').read_text())
    report=dict(passed=False,commands=[],productionSwitched=False)
    oauth=json.loads((EVIDENCE/'oauth-and-client-persistence.json').read_text())
    if not all(any(r.get('interactionAction')=='consent' for r in e['wire']) for e in oauth['topologies']):
        command([Path(runstate['local'])/'venv/bin/python','-B',ROOT/'tools/m11/run.py','--step','4','--run',gate['runId']],timeout=600,rows=report['commands'],label='final OAuth interaction trace')
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
        management_key=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])['managementKey']
    publications=[]
    for prior in gate['publications']:
        rid=prior['requirementId'];request=urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements/'+rid+'/publication',headers={'Authorization':'Bearer '+management_key})
        with urllib.request.urlopen(request,timeout=15) as response:status=response.status;data=json.loads(response.read(2*1024*1024))
        found=[];existing=[]
        def visit(obj):
            if isinstance(obj,dict):
                if obj.get('sourceCommit'):found.append(obj)
                if 'existing' in obj:existing.append(obj['existing'])
                for v in obj.values():visit(v)
            elif isinstance(obj,list):
                for v in obj:visit(v)
        visit(data);assert status==200 and True in existing and found
        p=found[0]
        for key in ('sourceCommit','sourceTree','sourceRef','receiptRef'):assert p[key]==prior[key]
        assert git('rev-parse',p['receiptRef']+'^{commit}').decode().strip()==p['sourceCommit']
        raw=git('cat-file','-p',p['receiptRef']).decode();tag=json.loads(raw.split('\n\n',1)[1])
        for key in ('sourceCommit','sourceTree','sourceRef','receiptRef'):assert tag[key]==p[key]
        assert tag['requirementId']==rid
        publications.append(dict(requirementId=rid,httpStatus=status,existing=True,receiptPayloadAndTargetMatch=True))
    save(EVIDENCE/'publication-recheck.json',dict(passed=True,readOnly=True,publications=publications))
    for name in ('preflight-inventory','build-and-config-manifest','linux-isolated','deploy-and-restart','oauth-and-client-persistence','ingress-and-rollback','container-healthcheck'):
        data=json.loads((EVIDENCE/(name+'.json')).read_text());assert data['passed'],name
        if name in ('linux-isolated','ingress-and-rollback'):
            assert all(e['run']['cleanup']['allExited'] and e['run']['cleanup']['runtimeRemoved'] for e in data['topologies'])
        if name=='oauth-and-client-persistence':assert all(e['cleanup']['allExited'] and e['cleanup']['privateRuntimeRemoved'] for e in data['topologies'])
    build=json.loads((EVIDENCE/'build-and-config-manifest.json').read_text())
    assert all(sha(ROOT/r['path'])==r['sha256'] for r in build['sourceFiles']), 'Candidate changed after export'
    for row in build['artifacts']:assert sha(ROOT/row['path'])==row['sha256']
    wheel=next((EVIDENCE/'artifacts').glob('*.whl'))
    with zipfile.ZipFile(wheel) as archive:
        names=[n for n in archive.namelist() if n.startswith('meadeo_mcp/') and n.endswith('.py')]
        assert all(archive.read(n)==(ROOT/n).read_bytes() for n in names)
    build['wheelSourceVerification']=dict(pythonFiles=len(names),allBytesMatchCandidate=True)
    # This read-only, network-disabled inspection container contains no role data.
    code="""import json,pathlib,hashlib,sys,subprocess,importlib.metadata as md,re
from pip._vendor.packaging.requirements import Requirement
import meadeo_mcp
from meadeo_mcp.server.config import build_info
arts=[dict(name=p.name,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),bytes=p.stat().st_size) for p in pathlib.Path('/opt/artifacts').iterdir()]
versions={d.metadata['Name'].lower().replace('_','-'):d.version for d in md.distributions()}
root=pathlib.Path('/opt/meadeo/deploy/m3-issuer');lock=json.loads((root/'package-lock.json').read_text());pkgs=[]
for name,p in lock['packages'].items():
 if not name or p.get('dev'):continue
 actual=json.loads((root/name/'package.json').read_text())['version'];assert actual==p['version'];pkgs.append(dict(path=name,version=actual))
issuer={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file() and p.suffix in ('.mjs','.py','.json')}
expected={}
for lock in pathlib.Path('/opt/locks').glob('*.txt'):
 for line in lock.read_text().splitlines():
  if re.match(r'^[A-Za-z0-9_.-]+==',line):
   req=Requirement(line.strip().rstrip(chr(92)).strip())
   if req.marker is None or req.marker.evaluate():expected[req.name.lower().replace('_','-')]=next(iter(req.specifier)).version
print(json.dumps(dict(module=meadeo_mcp.__file__,build=build_info(),python=sys.version,node=subprocess.check_output(['node','--version']).decode().strip(),artifacts=arts,pythonPackages=versions,selectedLockVersions=expected,nodePackages=pkgs,issuerSourceSha256=issuer)))
"""
    argv='sudo -n docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint python '+shlex.quote('meadeo-self:'+gate['runId'])+' -B -c '+shlex.quote(code)
    inventory=json.loads(remote(argv,rows=report['commands']).stdout)
    assert inventory['build']==build['installed']['build']
    manifest_copy=runstate['remote']+'/image-source-manifest.json'
    remote('sudo -n docker create --name meadeo-self-manifest-export --network none '+shlex.quote('meadeo-self:'+gate['runId'])+' >/dev/null && sudo -n docker cp meadeo-self-manifest-export:/opt/meadeo/source-manifest.json '+shlex.quote(manifest_copy)+' && sudo -n docker rm meadeo-self-manifest-export >/dev/null && sudo -n chown 1000:1000 '+shlex.quote(manifest_copy),rows=report['commands'])
    inventory['manifestSha256']=remote('sha256sum '+shlex.quote(manifest_copy),rows=report['commands']).stdout.split()[0]
    assert inventory['manifestSha256']==build['sourceManifestSha256']
    assert all(sha(ROOT/'deploy/m3-issuer'/name)==digest for name,digest in inventory['issuerSourceSha256'].items())
    for name,version in inventory['selectedLockVersions'].items():assert inventory['pythonPackages'][name]==version,(name,version)
    build['imageRuntimeInventory']=inventory
    build['nativeVenvModule']=json.loads(remote('cd '+shlex.quote(runstate['remote'])+' && native-venv/bin/python -B -c '+shlex.quote("import meadeo_mcp,json,os;from meadeo_mcp.server.config import build_info;print(json.dumps(dict(module=meadeo_mcp.__file__,uid=os.getuid(),build=build_info())))"),rows=report['commands']).stdout)
    assert build['nativeVenvModule']['uid']==1000 and build['nativeVenvModule']['build']==inventory['build']
    save(EVIDENCE/'build-and-config-manifest.json',build)
    inputs=json.loads((EVIDENCE/'input-manifest.json').read_text());changed=[];unexpected=[]
    for row in inputs:
        p=ROOT/row['path']
        mode='100755' if p.stat().st_mode&0o111 else '100644'
        if sha(p)!=row['sha256'] or mode!=row['mode']:
            changed.append(row['path'])
            if not permitted(row['path']):unexpected.append(row['path'])
    names={r['path'] for r in inputs}
    visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
    extras=sorted(visible-names)
    unexpected += [n for n in extras if not permitted(n)]
    assert not unexpected,unexpected
    assert git('rev-parse','HEAD').decode().strip()==gate['sharedHead'] and sha(ROOT/'.git/index')==gate['indexSha256']
    assert sha(gate['productionIngress']['path'])==gate['productionIngress']['sha256']
    report['boundary']=dict(inputCount=len(inputs),changedInputs=changed,extraPaths=extras,unexpected=[],sharedHeadUnchanged=True,indexUnchanged=True,productionIngressUnchanged=True)
    # Verify the authoritative protected listeners and every pre-existing container.
    listen=remote('ss -lntp',rows=report['commands']).stdout
    def protected(raw):return sorted(re.findall(r'127\.0\.0\.1:(9527|9528)\s+[^\n]*pid=(\d+)',raw))
    assert protected(listen)==protected(gate['remote']['listeners']['output'])
    containers=remote('sudo -n docker ps --format "{{.ID}} {{.Names}} {{.Image}} {{.Ports}}"',rows=report['commands']).stdout
    assert sorted(containers.splitlines())==sorted(gate['remote']['containers']['output'].splitlines())
    own=remote('sudo -n docker ps -aq --filter label=com.docker.compose.project=meadeo-self',rows=report['commands']).stdout.strip()
    assert not own,'Owned Compose container remains'
    local=command(['lsof','-nP','-iTCP:9527','-sTCP:LISTEN'],rows=report['commands']).stdout
    before=[line.split()[1] for line in gate['local']['listeners']['output'].splitlines() if '127.0.0.1:9527 ' in line]
    after=[line.split()[1] for line in local.splitlines()[1:]]
    assert before==after
    report['protectedServices']=dict(remoteListenersBefore=protected(gate['remote']['listeners']['output']),remoteListenersAfter=protected(listen),local9527PidBefore=before,local9527PidAfter=after,existingContainersByteIdentical=True,ownedContainersRemaining=0)
    ports=set();remote_ports={18977,18978,18979}
    for name in ('linux-isolated','ingress-and-rollback'):
        for e in json.loads((EVIDENCE/(name+'.json')).read_text())['topologies']:
            for key in ('base','issuer'):
                value=e['run'].get(key,'')
                if value.startswith('http://127.0.0.1:'):ports.add(urlsplit(value).port)
            for value in e.get('sshDisconnected',{}).get('argv',[]):
                found=re.match(r'127\.0\.0\.1:([0-9]+):127\.0\.0\.1:',value)
                if found:ports.add(int(found[1]))
    for e in json.loads((EVIDENCE/'oauth-and-client-persistence.json').read_text())['topologies']:
        mapping=e['transport']['localLoopbackMapping'];ports.update(mapping.values())
        if e['topology']=='linux-venv':remote_ports.update(mapping.values())
    occupied=[]
    for port in sorted(ports):
        with socket.socket() as sock:
            sock.settimeout(.2)
            if sock.connect_ex(('127.0.0.1',port))==0:occupied.append(port)
    assert not occupied,occupied
    active_remote={int(p) for p in re.findall(r'127\.0\.0\.1:([0-9]+)\s',listen)}
    assert not remote_ports&active_remote
    report['testPorts']=dict(localChecked=sorted(ports),remoteChecked=sorted(remote_ports),remainingListeners=[])
    processes=command(['ps','-axo','pid=,command='],rows=report['commands']).stdout
    remaining=[]
    for line in processes.splitlines():
        fields=line.strip().split(None,1)
        if len(fields)!=2 or int(fields[0]) in (os.getpid(),os.getppid()):continue
        if any(needle in fields[1] for needle in ('/runtime/m10-m11-','/runtime/m11-oauth-',runstate['local'])):remaining.append(dict(pid=int(fields[0]),command=redact(fields[1])[:300]))
    assert not remaining,remaining
    probe="""import subprocess,os,json,pathlib
base=BASE;rows=[]
for line in subprocess.check_output(['ps','-eo','pid=,args='],text=True).splitlines():
 p=line.strip().split(None,1)
 if len(p)!=2 or int(p[0]) in (os.getpid(),os.getppid()):continue
 executable=pathlib.Path(p[1].split()[0]).name
 if base in p[1] and executable in ('python','python3','python3.13','node'):rows.append(dict(pid=int(p[0]),executable=executable))
print(json.dumps(rows))
""".replace('BASE',repr(runstate['remote']))
    remote_remaining=json.loads(remote('python3 -c '+shlex.quote(probe),rows=report['commands']).stdout)
    assert not remote_remaining,remote_remaining
    report['processScan']=dict(localOwnedProcessesRemaining=remaining,remoteOwnedProcessesRemaining=remote_remaining)
    for p in list((ROOT/'tools/m11').glob('*.py'))+list((ROOT/'deploy/m11').glob('*.py'))+[ROOT/'deploy/m3-issuer/provision.py',ROOT/'deploy/m3-issuer/storage.py',ROOT/'meadeo_mcp/server/protocol.py']:ast.parse(p.read_bytes())
    for name in ('issuer.mjs','registration.mjs','direct-tls.mjs'):command(['node','--check',ROOT/'deploy/m3-issuer'/name],rows=report['commands'])
    command(['git','diff','--check','--',*sorted(PRODUCT),'deploy/m11','tools/m11'],rows=report['commands'])
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True) as db:
        management=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])['managementKey'].encode()
    suspicious=[]
    for p in EVIDENCE.rglob('*'):
        if not p.is_file():continue
        data=p.read_bytes()
        if p.suffix=='.json':json.loads(data)
        if management in data or re.search(rb'-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----',data):suspicious.append(str(p.relative_to(ROOT)))
        if p.suffix=='.json' and re.search(rb'"(?:access_token|refresh_token|clientSecret|client_secret|password)"\s*:\s*"(?!<removed>|<redacted>)[^"\n]{12,}"',data):suspicious.append(str(p.relative_to(ROOT)))
    assert not suspicious,suspicious
    report['credentialScan']=dict(passed=True,jsonParsed=True,managementKeyExactMatchCount=0,privateKeyOrCredentialFieldMatches=0)
    # All service lifetimes have already closed. Delete only this registered run.
    localroot=Path(runstate['local']);assert localroot.parent==ROOT/'runtime' and localroot.name.startswith('m11-build-')
    remote_root=runstate['remote'];assert remote_root=='/home/model/meadeo-self/m11/'+gate['runId']
    remote('python3 -c '+shlex.quote("import pathlib,shutil; p=pathlib.Path("+repr(remote_root)+");shutil.rmtree(p);parent=p.parent;parent.rmdir() if not any(parent.iterdir()) else None"),rows=report['commands'])
    shutil.rmtree(localroot)
    report['cleanup']=dict(localBuildRootRemoved=not localroot.exists(),remoteRunRemoved=True,temporaryCredentialsDestroyed=True,sourceImageRetainedForReview=build['image']['id'])
    report['passed']=True
    save(EVIDENCE/'final-verification.json',report)
    rollback=json.loads((EVIDENCE/'ingress-and-rollback.json').read_text())
    handoff=dict(requirementId='req_cf729594499aa773',revision=1,status='ready_for_independent_review',productionSwitched=False,
        artifactManifest='evidence/m11/build-and-config-manifest.json',candidate=rollback['ingress']['candidate'],rollback=rollback['ingress']['rollback'],diff='evidence/m11/ingress-candidate.diff',
        validated=dict(mac=True,linuxCompose=True,linuxOrdinaryUserVenv=True,httpsOAuth=True,sameVersionRollback=True),
        candidateNotes=['Only MCP origin replacement and independent issuer route addition','Proxy block, relative order and fallback byte-identical','Explicit Host, SNI and CA verification; no noTLSVerify'],
        recovery=['Stop both owned native roles and the disposable Mac agent normally','Restore both role directories and the same disposable agent journal from consistent snapshot A; preserve the agent private directory inode while restoring its files','Restart owned roles and agent; revalidate the existing root and perform a read-only directory observation','Resume get_tool_result with original call_id and events with original after cursor; never replay writes'],
        executedRecoveryCommands=[dict(topology=e['topology'],commands=e.get('executedRestoreCommands',[]),consistentAgentSnapshot=e.get('agentSnapshotIncluded')) for e in rollback['topologies']],
        executedRecovery=[e.get('passed') for e in rollback['topologies']],
        manualReleaseItems=['Confirm the real ChatGPT exact HTTPS callback and pre-register it; .invalid callbacks are fixtures only','The user performs chatgpt.com login/consent','Verify real public DNS/TLS and Cloudflare forwarded headers against M26 Host/Origin policy','Obtain explicit separate approval before any production ingress change'],
        limitations=['Software WebAuthn fixture covers protocol plumbing, not real hardware confirmation','Ingress syntax validation does not establish production Cloudflare compatibility','Rollback covers same-version state restoration, not a database downgrade','Private test credentials, databases, CA and run directories were destroyed; reproduction creates fresh isolated identities'])
    save(EVIDENCE/'handoff-to-m12.json',handoff)
    items=[]
    for p in sorted(EVIDENCE.rglob('*')):
        if p.is_file() and p.name!='evidence-index.json':items.append(dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=p.stat().st_size))
    save(EVIDENCE/'evidence-index.json',dict(requirementId='req_cf729594499aa773',revision=1,inputCheckpoint=gate['checkpoint'],candidateCommit=None,acceptanceClaim='Do receipts only; independent Review pending',formalPublication=False,items=items,
        historicalPolicy='attempt and failed probe files describe superseded executions; only current named final receipts establish completion. Historical artifact paths may refer to replaced build attempts.'))
    print(json.dumps(dict(passed=True,evidenceItems=len(items),cleanup=True,productionSwitched=False)))
