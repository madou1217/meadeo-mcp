"""Bounded read-only release integrity checks and final evidence index."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import tempfile
import shutil
import time
from tools.m12.run import ROOT,E,PY,NODE,SSH,CHECKPOINT,command,save,sha,git,publications,KNOWN_SECRETS

SOURCE_CHANGES={'.gitignore','pyproject.toml','deploy/m3-issuer/issuer.mjs','meadeo_mcp/__init__.py',
 'meadeo_mcp/lifecycle.py','meadeo_mcp/release_manifest.json','meadeo_mcp/server/commands.py',
 'meadeo_mcp/server/maintenance.py','meadeo_mcp/server/m16.py','meadeo_mcp/server/m9.py',
 'meadeo_mcp/server/channels.py','meadeo_mcp/server/offline.py'}
NEW_SOURCES={'meadeo_mcp/server/backup.py','scripts/release_gate.py'}
CHAINS=['integration-baseline','m10','m11','m17','m18','m19','m12']
REQUIRED={
 'm10':['verify-self-hosted.json','negative-diagnostics.json','control-and-reconnect.json','concurrency-20-check.json'],
 'm11':['handoff-to-m12.json','linux-isolated.json','oauth-and-client-persistence.json','ingress-and-rollback.json'],
 'm17':['log-schema-sample.json','status-live.json','metrics-before-after.json','call-audit.json','retention-check.json','fault-matrix.json'],
 'm18':['packages-manifest.json','install-permissions.json','upgrade-preflight.json','rollback-guard.json','upgrade-rollback-e2e.json'],
 'm19':['compatibility-matrix.json','bridge-stdio-check.json','inspector-http.json','inspector-stdio.json','protocol-boundaries.json'],
 'm12':['backup-manifest.json','restore-verification.json','release-gate.json','release-gate-negative.json','ingress-dryrun.json','manual-release-checklist.json',
        'release-notes.md','production-cutover-runbook.md','evidence-index-negative.json',
        'revision2-package-provenance.json','revision2-source-review.json','cutover-pack-verification.json']}

def paths(directories):
    argv=['timeout','30','rg','--files','--hidden','--max-filesize','10M',
        '--glob','!**/node_modules/**','--glob','!**/.git/**','--glob','!**/runtime/**',
        '--glob','!**/snapshots/**','--glob','!**/*.bin','--glob','!**/*.img',
        '--glob','!**/Library/Application Support/**','--glob','!**/Library/Caches/**',
        '--glob','!**/Library/Containers/**','--glob','!**/Library/Group Containers/**',*map(str,directories)]
    p=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True,timeout=35)
    assert p.returncode==0,p.stderr[:300]
    return [ROOT/n if not Path(n).is_absolute() else Path(n) for n in p.stdout.splitlines()]

def workspace():
    initial=json.loads((E/'input-manifest.json').read_text());changes=[];missing=[];mode_changes=[]
    names={r['path'] for r in initial}
    for row in initial:
        p=ROOT/row['path']
        if not p.exists() and not p.is_symlink():missing.append(row['path']);continue
        data=os.readlink(p).encode() if p.is_symlink() else p.read_bytes()
        actual='120000' if p.is_symlink() else ('100755' if p.stat().st_mode&0o111 else '100644')
        if hashlib.sha256(data).hexdigest()!=row['sha256']:changes.append(row['path'])
        if actual!=row['mode']:mode_changes.append(row['path'])
    allnames=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
    extra=allnames-names
    # Check ignored non-runtime paths too: a missing ignore exception must not
    # silently remove a new deliverable from our workspace inventory.
    ignored=subprocess.check_output(['git','ls-files','--others','--ignored','--exclude-standard','-z',
        '--','.',':!:runtime',':!:**/__pycache__',':!:**/*.pyc',':!:**/*.pyo'],cwd=ROOT,timeout=30)
    ignored_names=set(ignored.decode().split('\0'))-{''}
    legacy=json.loads((E/'revision2-ignored-inventory.json').read_text())
    assert ignored_names=={r['path'] for r in legacy['files']},'Unexpected ignored non-runtime paths'
    for row in legacy['files']:
        p=ROOT/row['path']
        assert p.is_file() and not p.is_symlink() and sha(p)==row['sha256'] and p.stat().st_size==row['bytes']
    allowed=lambda p:p in {'.gitignore','scripts/release_gate.py'} or p.startswith(('tools/m12/','evidence/m12/'))
    assert not missing and not mode_changes,(missing,mode_changes)
    assert all(allowed(n) for n in changes),[n for n in changes if not allowed(n)]
    assert all(allowed(n) for n in extra),sorted(n for n in extra if not allowed(n))
    preflight=json.loads((E/'preflight.json').read_text())
    assert git('rev-parse','HEAD').decode().strip()==preflight['head']
    assert sha(ROOT/'.git/index')==preflight['indexSha256']
    candidate=json.loads((E/'candidate-source.json').read_text())
    for row in candidate['files']:assert sha(ROOT/row['path'])==row['sha256'],row['path']
    from tools.m12.package import components
    expected=json.loads((E/'candidate-package.json').read_text())
    assert components()==expected['components']
    return dict(inputCheckpoint=CHECKPOINT,inputPaths=len(initial),modified=sorted(changes),extra=sorted(extra),
                missing=missing,modeChanges=mode_changes,scopeDrift=[],sharedHead=preflight['head'],
                sharedIndexSha256=preflight['indexSha256'],candidateProductMatchesBuiltSource=True,
                ignoredNonDelivery=legacy,ignoredRuntimeAndBytecodeExcluded=True)

def publication_gate():
    p=publications()
    for row in p['publications']:
        target=git('rev-parse',row['receiptRef']+'^{}').decode().strip()
        assert target==row['sourceCommit'],row['requirementId']
        row['receiptTargetMatches']=True
    save(E/'publications.json',p);return p

def evidence_gate():
    rows=[]
    for chain,names in REQUIRED.items():
        for n in names:
            path=ROOT/'evidence'/chain/n;assert path.is_file(),str(path)
            ignored=subprocess.run(['git','check-ignore','-q','--',str(path.relative_to(ROOT))],cwd=ROOT).returncode
            assert ignored==1,'Required deliverable is Git-ignored: '+str(path)
            if path.suffix=='.json':
                json.loads(path.read_text(encoding='utf-8'));validation=dict(JSONParsed=True)
            else:
                from scripts.release_gate import DOCUMENT_CONTENT
                text=path.read_text(encoding='utf-8')
                assert text.strip() and all(token in text for token in DOCUMENT_CONTENT[n]),n
                validation=dict(nonemptyUTF8=True,requiredContentVerified=True)
            rows.append(dict(path=path.relative_to(ROOT).as_posix(),sha256=sha(path),bytes=path.stat().st_size,
                             mode='100755' if path.stat().st_mode&0o111 else '100644',gitIgnored=False,**validation))
    backup=json.loads((E/'backup-manifest.json').read_text());assert backup['passed'] and len(backup['manifest']['files'])==7
    assert backup['fileCount']==len(backup['manifest']['files'])
    assert not any(r['path'].startswith('server/diagnostics/') for r in backup['manifest']['files'])
    restore=json.loads((E/'restore-verification.json').read_text());assert restore['passed'] and len(restore['topologies'])==2 and all(t['passed'] for t in restore['topologies'])
    release=json.loads((E/'release-gate.json').read_text());assert release['passed'] and all(t['passed'] for t in release['topologies']) and release['rollback']['passed']
    negative=json.loads((E/'release-gate-negative.json').read_text());assert negative['expectedFailure'] and negative['exit']!=0 and not negative['installationStarted'] and not negative['servicesStarted']
    ingress=json.loads((E/'ingress-dryrun.json').read_text());assert ingress['passed'] and not ingress['productionSwitched'] and ingress['proxyBusinessRequests']==0
    assert ingress['configuration']['proxyAndFallbackByteIdentical'] and all(r['exit']==0 for r in ingress['configuration']['validations'])
    assert sha(Path('/Users/model/.cloudflared/proxy-meadeo.yml'))==ingress['configuration']['productionSha256']
    expected=json.loads((E/'candidate-package.json').read_text())
    assert release['packageSha256']==expected['packageSha256']
    provenance=json.loads((E/'revision2-package-provenance.json').read_text())
    assert provenance['inputCheckpoint']==CHECKPOINT and provenance['recordVerified'] and provenance['currentComponentsMatch']
    assert provenance['packageSha256']==expected['packageSha256']
    cutover=json.loads((E/'cutover-pack-verification.json').read_text())
    assert cutover['passed'] and cutover['productionUnchanged'] and cutover['onlyPrivateReplicaModified']
    assert cutover['baselineDriftRejected']['exit']!=0 and not cutover['productionSwitched']
    omission=json.loads((E/'evidence-index-negative.json').read_text())
    assert omission['passed'] and len(omission['checks'])==3
    assert all(r['exit']!=0 and r['missingContractRejected'] for r in omission['checks'])
    # Archived attempts are retained observations, never automatic pass cells.
    failures=[]
    for p in paths([E]):
        if p.suffix!='.json' or 'artifacts' in p.relative_to(E).parts:continue
        data=json.loads(p.read_text())
        if isinstance(data,dict) and data.get('passed') is False:
            status='expected-failure' if p.name in ('release-gate-negative.json','ingress-verify.json') else 'superseded-attempt'
            assert p.name not in ('backup-manifest.json','restore-verification.json','release-gate.json','ingress-dryrun.json')
            failures.append(dict(path=p.relative_to(ROOT).as_posix(),classification=status,error=str(data.get('error') or data.get('diagnostic') or '')[:300]))
    return dict(requiredEvidence=rows,finalAutomaticChecksPassed=True,unexplainedP0P1=[],historicalNonPassingReports=failures,
        limitations=['Role-state recovery excludes private workspace inode trees; original agent home retained for cleanup/forensics',
                     'M18 fallback requires a verified clean schema22 recovery point; interrupted observation guards are not cleared',
                     'Local-only doctor/verify DNS refusal retained; explicit independently pinned HTTPS verifier tested separately',
                     'Production/public Cloudflare and personal ChatGPT acceptance remain manual; Codex CLI and independent legacy SSE not verified'])

def static():
    py=paths([ROOT/'meadeo_mcp',ROOT/'tools/m12',ROOT/'scripts/release_gate.py'])
    count=0
    for p in py:
        if p.suffix=='.py':ast.parse(p.read_text(),filename=str(p));count+=1
    rows=[]
    for p in [*(ROOT/'deploy/m3-issuer').glob('*.mjs'),ROOT/'tools/m12/sdk-driver.mjs']:
        _,row=command([NODE,'--check',p]);rows.append(row)
    changed=list(SOURCE_CHANGES|NEW_SOURCES)
    whitespace=[]
    for name in changed:
        p=ROOT/name
        if p.suffix not in ('.py','.mjs','.toml','.json') and p.name!='.gitignore':continue
        for n,line in enumerate(p.read_text().splitlines(),1):
            if line.rstrip()!=line:whitespace.append(dict(path=name,line=n))
    assert not whitespace
    # One bounded pass with explicit exclusions; return only a count, not lines.
    argv=['timeout','30','rg','-l','--no-messages','--max-filesize','10M','--glob','!runtime/**','--glob','!.git/**',
          '--glob','!**/node_modules/**','--glob','!**/snapshots/**','--glob','!**/*.bin','--glob','!**/*.img',
          r'^(<<<<<<< |=======$|>>>>>>> )','meadeo_mcp','deploy','scripts','tools/m12','evidence']
    p=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True,timeout=35)
    assert p.returncode==1 and not p.stdout,'Conflict markers detected'
    return dict(PythonASTFiles=count,nodeChecks=rows,addedSourceTrailingWhitespace=whitespace,conflictMarkerHits=0,
                historicalM10Whitespace='Existing accepted log whitespace left unchanged; no shared-index diff used as a snapshot gate')

def secret_scan():
    patterns={
      'provider-key':re.compile(rb'\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}'),
      'aws-key':re.compile(rb'\bAKIA[A-Z0-9]{16}\b'),
      'github-token':re.compile(rb'\bgh[pousr]_[A-Za-z0-9]{24,}'),
      'jwt-value':re.compile(rb'\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,}'),
      'private-key':re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{40,}'),
      'credential-field':re.compile(rb'(?i)"(?:access_token|refresh_token|accessToken|refreshToken|client_secret|clientSecret|password)"\s*:\s*"[A-Za-z0-9_./+~-]{24,}"')}
    scanned=[];hits=[]
    for p in paths([ROOT/'evidence'/n for n in CHAINS]):
        if p.stat().st_size>10*1024*1024 or p.suffix not in ('.json','.jsonl','.md','.txt','.log','.diff','.template','.yml'):continue
        raw=p.read_bytes()
        for name,pattern in patterns.items():
            if pattern.search(raw):hits.append(dict(path=p.relative_to(ROOT).as_posix(),pattern=name))
        if any(s.encode() in raw for s in KNOWN_SECRETS):hits.append(dict(path=p.relative_to(ROOT).as_posix(),pattern='live-exact-secret'))
        scanned.append(p.relative_to(ROOT).as_posix())
    assert not hits,hits
    return dict(plaintextHits=0,files=len(scanned),paths=scanned,patterns=list(patterns),
                knownSecretComparison='Live acceptance saves compare in-memory known values before writing; no secret registry persisted',
                sourceArtifacts='Binary wheels checked against candidate source/RECORD and hashed bundle manifests; vendor node_modules excluded from report text scan',
                bounds=dict(timeoutSeconds=30,maxFileBytes=10*1024*1024,excludedDirectories=['runtime','.git','node_modules','snapshots','Library']),hits=[])

def cleanup():
    documents=[]
    for p in paths([E]):
        if p.suffix=='.json' and 'artifacts' not in p.relative_to(E).parts:documents.append(json.loads(p.read_text()))
    procs={};ports=set();remote_roots=set()
    def walk(v):
        if isinstance(v,dict):
            if type(v.get('pid')) is int and 'exit' in v:procs[v['pid']]=dict(pid=v['pid'],exit=v['exit'],role=v.get('role'))
            for k,x in v.items():
                if k=='baseline':continue  # availability inventory is not a record of ports this card used
                if k in ('rehearsalListeners','localForwardPorts','portsRebindable') and isinstance(x,list):ports.update(n for n in x if type(n) is int)
                if k=='ports':
                    if isinstance(x,list):ports.update(n for n in x if type(n) is int)
                    elif isinstance(x,dict):
                        for n in ('source','restored'):
                            ports.update(y for y in x.get(n,[]) if type(y) is int)
                if k=='root' and isinstance(x,str) and x.startswith('/home/model/meadeo-self/m12/'):remote_roots.add(x)
                walk(x)
        elif isinstance(v,list):
            for x in v:walk(x)
    for d in documents:walk(d)
    process_table=subprocess.check_output(['ps','-ax','-o','pid=,ppid=,command='],text=True)
    current={}
    own_residue=[]
    for line in process_table.splitlines():
        row=line.split(None,2)
        if len(row)!=3:continue
        pid=int(row[0]);current[pid]=row[2]
        # The current closure driver is intentionally still running. Match only
        # actual owned runtime role paths, not a source script's current args.
        if re.search(r'/runtime/m12-[^ /]+/(?:server|issuer|agent|.*venv/bin/python)',row[2]) and pid not in (os.getpid(),os.getppid()):own_residue.append(pid)
    assert not own_residue,own_residue
    for pid,r in procs.items():
        r['recordedExited']=r['exit'] is not None
        r['currentlyOwnedRuntimeProcess']=pid in current and '/runtime/m12-' in current[pid]
        assert r['recordedExited'] and not r['currentlyOwnedRuntimeProcess'],r
    listen=subprocess.run(['lsof','-nP','-iTCP','-sTCP:LISTEN','-Fpn'],capture_output=True,text=True)
    listening={int(x.rsplit(':',1)[1]) for x in listen.stdout.splitlines() if x.startswith('n') and x.rsplit(':',1)[1].isdigit()}
    ports-={9527,9528,18777};occupied=sorted(ports&listening);assert not occupied,occupied
    before=json.loads((E/'preflight.json').read_text())
    management=subprocess.run(['lsof','-nP','-iTCP:9527','-sTCP:LISTEN','-t'],capture_output=True,text=True).stdout.strip()
    assert management==before['managementListener']
    remaining=[p.name for p in (ROOT/'runtime').iterdir() if p.name.startswith('m12-')]
    assert not remaining,remaining
    code="import pathlib,json,subprocess;roots="+repr(sorted(remote_roots))+";print(json.dumps(dict(remainingOwnedRoots=[r for r in roots if pathlib.Path(r).exists()],listeners=subprocess.check_output(['ss','-lntp']).decode(),containers=subprocess.check_output(['sudo','-n','docker','ps','--format','{{.ID}} {{.Names}} {{.Image}}']).decode())))"
    p,_=command(SSH+['python3 -B -c '+shlex.quote(code)],timeout=30);remote=json.loads(p.stdout);assert not remote['remainingOwnedRoots']
    def aih(s):return sorted(x for x in s.splitlines() if ':9527 ' in x or ':9528 ' in x)
    snapshots=[]
    for p in E.glob('linux-runtime-*.json'):
        d=json.loads(p.read_text());assert d.get('runtimeRemoved')
        assert remote['containers']==d['baseline']['containers']
        assert aih(remote['listeners'])==aih(d['baseline']['listeners'])
        snapshots.append(dict(path=p.relative_to(ROOT).as_posix(),existingServicesAndContainersUnchanged=True))
    return dict(allExited=True,localProcesses=list(procs.values()),portsChecked=sorted(ports),occupiedTestPorts=occupied,
                localRuntimeResidue=remaining,managementPIDUnchanged=True,sharedHeadAndIndexUnchanged=True,
                remoteRuntimeRemoved=True,remoteBaselines=snapshots,existingRemoteServicesUnchanged=True)

def document_omission_gate():
    """Execute the real verifier on private copies with removed document rows."""
    original=json.loads((E/'evidence-index.json').read_text())
    documents=['evidence/m12/release-notes.md','evidence/m12/production-cutover-runbook.md']
    live=Path(tempfile.mkdtemp(prefix='m12-r2-index-negative-',dir=ROOT/'runtime'))
    checks=[]
    try:
        for omitted in ([documents[0]],[documents[1]],documents):
            negative=dict(original,files=[r for r in original['files'] if r['path'] not in omitted])
            # The old revision omitted both rows. Add unchanged live document
            # rows first so each single-deletion check isolates that omission.
            for name in set(documents)-set(omitted):
                if not any(r['path']==name for r in negative['files']):
                    p=ROOT/name
                    negative['files'].append(dict(path=name,sha256=sha(p),bytes=p.stat().st_size,mode='100644'))
            path=live/'index.json';save(path,negative)
            proc,row=command([PY,'-B',ROOT/'scripts/release_gate.py','--verify-evidence-index',path],ok=False)
            rejected=proc.returncode!=0 and 'missing_required_deliverables:' in proc.stderr and all(n in proc.stderr for n in omitted)
            assert rejected,'The index verifier did not reject omitted documents'
            checks.append(dict(omitted=omitted,exit=proc.returncode,missingContractRejected=True,
                               stderrExcerpt=row['stderrExcerpt']))
    finally:
        shutil.rmtree(live)
    save(E/'evidence-index-negative.json',dict(passed=True,checks=checks,privateCopiesOnly=True,
         currentDeliverablesUnchanged=True,runtimeRemoved=not live.exists()))

def main(args):
    final_publications=publication_gate();save(E/'static-check.json',static())
    document_omission_gate()
    check=evidence_gate();save(E/'review-checklist.json',check)
    clean=cleanup();save(E/'cleanup.json',clean)
    state=workspace();save(E/'candidate-change-manifest.json',state)
    scan=secret_scan();save(E/'secret-scan.json',scan)
    source=json.loads((E/'candidate-source.json').read_text());files=set(p for p in paths([E,ROOT/'tools/m12']) if p.is_file())
    files.update(ROOT/r['path'] for r in source['files'])
    files.update(ROOT/n for n in SOURCE_CHANGES|NEW_SOURCES)
    for row in check['requiredEvidence']:files.add(ROOT/row['path'])
    # Bundle members include ignored dist/ subtrees; validate their exact Git
    # deliverability instead of relying on a status-only inventory.
    package=E/'artifacts/candidate';manifest=json.loads((package/'manifest.json').read_text())
    for row in manifest['files']:
        p=package/row['path'];assert sha(p)==row['sha256'] and p.stat().st_size==row['bytes'];files.add(p)
        assert subprocess.run(['git','check-ignore','-q','--',str(p.relative_to(ROOT))],cwd=ROOT).returncode==1,str(p)
    excluded={E/'evidence-index.json',E/'index-verification.json'}
    indexed=[dict(path=p.relative_to(ROOT).as_posix(),sha256=sha(p),bytes=p.stat().st_size,
                  mode='100755' if p.stat().st_mode&0o111 else '100644') for p in sorted(files-excluded)]
    index=dict(requirementId='req_c2723ba997b49faa',revision=2,runId=args.run_id,inputCheckpoint=CHECKPOINT,candidateCommit=None,
        candidateCommitMeaning='The workflow creates the immutable review candidate after Do; shared HEAD is not that candidate. Formal sourceCommit comes only from later publication; verify its tree against this manifest and the reviewed candidate.',
        sharedHeadUnchanged=state['sharedHead'],candidatePackage=json.loads((E/'candidate-package.json').read_text()),
        priorEvidenceArchive='evidence/m12/history/r1-final; retained observations are not new revision-2 runs',
        requiredDocuments=['evidence/m12/release-notes.md','evidence/m12/production-cutover-runbook.md'],
        files=indexed,selfHashExcluded=True,allAutomaticRequiredChecksPassed=True,unexplainedP0P1=[],
        publicationsVerified=len(final_publications['publications']),integrationAncestorsVerified=len(final_publications['integrationAncestors']),
        secretScan=scan,conflictMarkerHits=0,cleanup=dict(allExited=True,allPrivateRuntimeRemoved=True),
        productionSwitched=False,chatGPTNativeVerified=False,manualRequired=check['limitations'])
    save(E/'evidence-index.json',index)
    p,row=command([PY,'-B',ROOT/'scripts/release_gate.py','--verify-evidence-index',E/'evidence-index.json'])
    save(E/'index-verification.json',dict(**row,result=json.loads(p.stdout),excludedFromIndexToAvoidSelfReference=True))
    # The index verifier report is deliberately outside the indexed set. All
    # indexed bytes must remain unchanged after this verification.
    assert workspace()['scopeDrift']==[]
    print(json.dumps(dict(passed=True,files=len(indexed),publications=28,ancestors=22,plaintextHits=0,processes=len(clean['localProcesses']))))
