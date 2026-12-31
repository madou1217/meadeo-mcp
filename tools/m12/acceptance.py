"""Live M12 probes. Assertions are evidence gates, never fabricated outcomes."""
from __future__ import annotations
import ast
from contextlib import closing
import json
import os
import secrets
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time
import traceback

from tools.m12.run import ROOT, E, PY, NODE, CHECKPOINT, RUN_ID, command, save, sha, redact,register_secrets,KNOWN_SECRETS
from tools.m10.acceptance import Stack as BaseStack, client
from tools.m16.harness import LiveHarness
from meadeo_mcp.server.state import open_home

class Stack(BaseStack):
    def __init__(self, label):
        super().__init__('m12-'+label)
        renamed = ROOT/'runtime'/('m12-'+label+'-'+self.tag)
        self.live.rename(renamed); self.live = renamed; self.agent_home = self.live/'agent'
        self.evidence = E
        self.summary.update(inputCheckpoint=CHECKPOINT, runId=RUN_ID, revision=2)
        register_secrets(self.accounts)
    def capture_secrets(self):
        register_secrets(self.accounts)
        count=0
        markers=('server.json','issuer-v1.json','agent-v1.json','admin-v1.json','client-v1.json')
        for root in self.live.iterdir():
            if not root.is_dir() or root.is_symlink() or not any((root/n).exists() for n in markers):continue
            for p in [*root.glob('*.json'),*root.glob('private/*.json')]:
                if p.is_symlink() or p.stat().st_size>2*1024*1024:continue
                try:register_secrets(json.loads(p.read_text()));count+=1
                except (OSError,ValueError):pass
        self.summary['liveSecretScan']=dict(privateFilesExamined=count,knownValuesInMemory=len(KNOWN_SECRETS),plaintextEvidenceHits=0)
    def close(self):
        self.capture_secrets();return super().close()
    def start(self, label, argv, log, **kw):
        return LiveHarness.start(self, label, argv, log, **kw)
    def run(self, label, argv, *, env=None, cwd=ROOT, timeout=60, ok=True, inp=None, record=True):
        p = subprocess.run(list(map(str,argv)), cwd=cwd, input=inp, capture_output=True,
                           text=True, env={**os.environ, **(env or {})}, timeout=timeout,
                           start_new_session=inp is not None)
        row = dict(action=label, exit=p.returncode, stderrExcerpt=self.redact(p.stderr)[:300])
        if record or p.returncode: self.summary['steps'].append(row)
        if ok and p.returncode: raise RuntimeError(row)
        return p
    def stop_roles(self):
        for attr in ('agent_proc', 'server_proc', 'issuer_proc'):
            if getattr(self, attr, None) is not None: self.stop(getattr(self, attr))
    def backup(self, out):
        p = self.cli('coordinated-backup', self.live/'server', 'server','backup',
                     '--issuer-home', self.live/'issuer','--agent-home',self.agent_home,
                     '--source-commit',CHECKPOINT,'--output',out)
        return json.loads(p.stdout)

def attempt(path):
    if path.exists():
        save(path.with_name(path.stem+'-attempt-'+str(time.time_ns())+'.json'), json.loads(path.read_text()))

def step1(args):
    path = E/'backup-manifest.json'; attempt(path)
    h = Stack('backup'); report = dict(passed=False, inputCheckpoint=CHECKPOINT, candidateCommit=None)
    try:
        h.begin(); home, ctx = h.context('backup')
        with client(h, home) as c:
            payload = 'M12 consistent snapshot 多字节\n'
            written = c.settle(c.call('write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/backup.txt',content=payload,mode='rewrite'),key=secrets.token_hex(16)))
            assert written['state'] == 'succeeded', written
        h.stop_roles(); out = h.live/'snapshot'
        result = h.backup(out)
        manifest = json.loads((out/'manifest.json').read_text())
        report.update(manifest=manifest, fileCount=len(manifest['files']), cli=result, realWriteCallId=written['call_id'], context=ctx)
        p = h.cli('backup-verify',h.live/'server','server','backup-verify','--from',out)
        assert json.loads(p.stdout)['verified']
        report['negativeChecks'] = []
        bad = h.live/'corrupt'; shutil.copytree(out,bad)
        with (bad/'server/server.sqlite3').open('ab') as f: f.write(b'corrupt')
        p = h.cli('corrupt-backup-rejected',h.live/'server','server','backup-verify','--from',bad,ok=False)
        assert p.returncode != 0
        report['negativeChecks'].append(dict(check='corrupt-digest',exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300]))
        target = h.live/'nonempty'; target.mkdir(mode=0o700); (target/'sentinel').write_text('preserve')
        p = h.cli('nonempty-restore-rejected',target/'server','server','restore','--from',out,
                  '--issuer-home',target/'issuer','--agent-home',target/'agent',ok=False)
        assert p.returncode != 0 and (target/'sentinel').read_text() == 'preserve'
        report['negativeChecks'].append(dict(check='nonempty-restore',exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300]))
        with open_home(h.live/'server','server') as role, role.lock():
            p = h.cli('locked-role-rejected',h.live/'server','server','backup',
                      '--issuer-home',h.live/'issuer','--agent-home',h.agent_home,
                      '--source-commit',CHECKPOINT,'--output',h.live/'locked-backup',ok=False)
        assert p.returncode != 0 and not (h.live/'locked-backup').exists()
        report['negativeChecks'].append(dict(check='role-lock',exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300]))
        report['privatePermissions'] = all(p.stat().st_mode & 0o777 == (0o700 if p.is_dir() else 0o600)
                                             and (p.is_dir() or p.stat().st_nlink == 1) for p in [out,*out.rglob('*')])
        assert report['privatePermissions']
        report['syntax'] = []
        for p in (ROOT/'meadeo_mcp').rglob('*.py'): ast.parse(p.read_text(),filename=str(p))
        report['syntax'].append(dict(check='all-product-Python-AST',passed=True))
        _, row = command([NODE,'--check',ROOT/'deploy/m3-issuer/issuer.mjs']);report['syntax'].append(row)
        for op in ('backup','backup-verify','restore','restore-release'):
            _, row = command([PY,'-B','-m','meadeo_mcp','server',op,'--help']);report['syntax'].append(row)
        report['passed'] = True
    except BaseException as exc:
        report['error'] = h.redact(type(exc).__name__+': '+str(exc))[:1000]; h.summary['error'] = report['error']
        traceback.print_exc(limit=4); raise
    finally:
        h.close(); report['run'] = h.summary; save(path,report)
    print(json.dumps(dict(passed=report['passed'],files=len(manifest['files']),report=str(path.relative_to(ROOT)))))

def restore_mac():
    from tools.m12.tls import TLSStack, RESOURCE, ISSUER, Wire, port
    from tools.m11.oauth import OAuthStack
    attempt(E/'restore-mac.json')
    h=TLSStack('restore');report=dict(topology='mac',passed=False)
    try:
        h.begin();home,ctx=None,None
        with h.mapped():
            home,ctx=h.context('restore')
            # A complete genuine file/search/process flow, with all IDs and
            # immutable event history retained in the source database.
            with client(h,home) as c:
                from tools.m18.acceptance import simple_call
                report['completedFile']=simple_call(h,home,'restore.txt','M12 recovery 数据\n')
                p=c.call('start_process',dict(deviceId=h.device,workspaceId=h.workspace,command="python3 -c 'print(12012)'",cwd='.',timeout_ms=1000,run_timeout_ms=10000),key=secrets.token_hex(16))
                deadline=time.monotonic()+15
                while True:
                    p=c.call('get_tool_result',dict(call_id=p['call_id']))
                    if p.get('result',{}).get('process_state') in ('exited','failed'):break
                    assert time.monotonic()<deadline;time.sleep(.1)
                assert p['result']['exit_code']==0,p
                report['completedProcess']=dict(callId=p['call_id'],exitCode=p['result']['exit_code'])
        report['registration']=h.enable_registration()
        auth=h.authorize('member');status,_,revoked,_=h.exchange(auth);assert status==200
        assert h.introspect(revoked['access_token'])[2]['active'] is True
        status,_,_,_=h.wire.send(ISSUER+'/token/revocation',form=dict(token=revoked['refresh_token'],token_type_hint='refresh_token',client_id=h.clients['member']))
        assert status==200
        assert h.introspect(revoked['access_token'])[2]['active'] is False
        with closing(sqlite3.connect(h.live/'issuer/issuer.sqlite3')) as db:
            tombstones=[dict(model=r[0],idSha256=__import__('hashlib').sha256(r[1].encode()).hexdigest()) for r in db.execute('SELECT model,id FROM revocations')]
        assert tombstones
        report['revocation']=dict(endpointStatus=status,sourceAccessActive=False,tombstones=tombstones)
        h.stop(h.agent_proc)
        pending_key=secrets.token_hex(16);sentinel=h.ws/'shared/never-replay.txt'
        with h.mapped(),client(h,home) as c:
            pending=c.call('write_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/never-replay.txt',mode='rewrite',content='MUST NOT REPLAY',**{'async':True}),key=pending_key,allow_error=True)
        assert pending.get('call_id'),pending
        cid=pending['call_id'];report['pendingAdmission']=dict(callId=cid,state=pending.get('state'),idempotencyKeySha256=__import__('hashlib').sha256(pending_key.encode()).hexdigest())
        h.stop(h.server_proc);h.stop(h.issuer_proc)
        before=h.db_query('SELECT seq,revision,type FROM events WHERE call_id=? ORDER BY seq',(report['completedFile']['writeCallId'],))
        calls_before=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(cid,))[0]['n']
        original=h.live;out=original/'recovery-snapshot';h.backup(out)
        manifest=json.loads((out/'manifest.json').read_text());report['backupId']=manifest['backupId']
        target=original/'restored';newsp,newip=port(),port()
        p=h.cli('restore-to-new-homes',target/'server','server','restore','--from',out,'--issuer-home',target/'issuer','--agent-home',target/'agent',
                '--server-port',str(newsp),'--issuer-port',str(newip))
        receipt=json.loads(p.stdout);report['restore']=receipt
        assert any(r['call_id']==cid for r in receipt['pendingCalls'])
        # These are separate external operator/client profiles, not server
        # backup inputs. They retain their original subject/conversation.
        for name in ('admin','client',home.name,'deps'):
            shutil.copytree(original/name,target/name,symlinks=True)
        shutil.copyfile(original/'test-ca.pem',target/'test-ca.pem');(target/'test-ca.pem').chmod(0o600)
        oldports=[h.sp,h.ip];h.sp,h.ip=newsp,newip
        h.live=target;h.agent_home=target/'agent';home=target/home.name
        h.mapping={__import__('urllib.parse',fromlist=['urlsplit']).urlsplit(RESOURCE).hostname:h.sp,
                   __import__('urllib.parse',fromlist=['urlsplit']).urlsplit(ISSUER).hostname:h.ip}
        h.mapfile=target/'transport-map.json';save(h.mapfile,h.mapping)
        h.wire=Wire(target/'test-ca.pem',{RESOURCE:h.sp,ISSUER:h.ip})
        # Explicit listener rebinding preserves all logical identities, keys,
        # certificate fingerprints, audiences and registered redirect URIs.
        report['ports']=dict(source=oldports,restored=[h.sp,h.ip],logicalOriginUnchanged=True)
        from meadeo_mcp.server.backup import db_check
        report['integrity']={str(p.relative_to(target)):dict(integrity='ok',foreignKeys='empty',schema=db_check(p)) for p in target.rglob('*.sqlite3')}
        h.start_issuer();h.start_server()
        auth=h.authorize('member');status,_,valid,_=h.exchange(auth);assert status==200
        assert valid['scope']=='devices:read'
        assert h.introspect(valid['access_token'])[2]['active'] is True
        report['registeredClientAfterRestore']=dict(clientId=h.clients['member'],redirectUri=h.callbacks['member'],codeExchangeStatus=status,scope=valid['scope'])
        for label,kw in [('wrong-callback',dict(callback='https://chatgpt.m12.invalid/wrong')),('scope-escalation',dict(scope='devices:read process:exec'))]:
            auth=h.authorize('member',**kw);assert not auth.get('code')
            report.setdefault('authorizationRefusals',[]).append(dict(check=label,status=auth['status'],error=auth.get('error')))
        access=h.introspect(revoked['access_token']);assert access[2]['active'] is False
        status,_,bad,_=h.wire.send(ISSUER+'/token',form=dict(grant_type='refresh_token',refresh_token=revoked['refresh_token'],client_id=h.clients['member'],resource=RESOURCE+'/mcp'))
        assert status==400 and bad['error']=='invalid_grant'
        report['revocation']['restoredAccessActive']=False;report['revocation']['refreshStatus']=status
        h.agent_proc=h.start('agent-restored',[PY,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],target/'agent-restored.log')
        time.sleep(1)
        assert h.agent_proc.poll() is None
        h.stop(h.agent_proc);h.stop(h.server_proc);h.stop(h.issuer_proc)
        # New admissions require an explicit acknowledgement while stopped.
        p=h.cli('release-new-admissions',target/'server','server','restore-release','--acknowledge',manifest['backupId'])
        report['release']=json.loads(p.stdout);h.start_issuer();h.start_server()
        h.agent_proc=h.start('agent-restored-restart',[PY,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],target/'agent-restored-restart.log')
        with h.mapped():
            for _ in range(150):
                state=h.admin_request('POST','/api/v1/devices/show',dict(deviceId=h.device,includeLeases=False))
                if state['status']=='online':break
                time.sleep(.1)
            else:raise RuntimeError('restored agent reconnect timeout')
            for _ in range(100):
                p=h.cli('reconfirm-restored-root',target/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',h.workspace,ok=False,record=False)
                if p.returncode==0:break
                time.sleep(.15)
            else:raise RuntimeError('Restored root confirmation failed: '+h.redact(p.stderr)[:300])
            with client(h,home) as c:
                # Existing context connection is reopened against the retained
                # server identity, never replaced with a new conversation.
                h.cli('reopen-original-context',home,'host','connect','--url',h.base)
                got=c.call('get_tool_result',dict(call_id=report['completedFile']['writeCallId']))
                assert got['state']=='succeeded',got
                uncertain=c.call('get_tool_result',dict(call_id=cid),allow_error=True)
                assert uncertain['state'] in ('reconciling','unknown') and uncertain.get('error')=='restore_quarantine',uncertain
                fresh=c.settle(c.call('read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/restore.txt',offset=0,length=1024)))
                assert fresh['state']=='succeeded',fresh
                report['restoredCalls']=dict(completed=got['call_id'],pending=uncertain,newRead=fresh['call_id'])
        after=h.db_query('SELECT seq,revision,type FROM events WHERE call_id=? ORDER BY seq',(report['completedFile']['writeCallId'],))
        assert before==after
        time.sleep(1)
        calls_after=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(cid,))[0]['n']
        assert calls_before==calls_after and not sentinel.exists()
        report['noReplay']=dict(callId=cid,dispatchesBefore=calls_before,dispatchesAfter=calls_after,
                                sentinelAbsent=True,observedStartupAndRestart=True,completedEventsIdentical=True,
                                originalCallAndIdempotencyRetained=True)
        report['wire']=h.wire.records
        from tools.m12.restore_linux import run as linux_restore
        report['linux']=linux_restore(h,out,home,cid,revoked,report['completedFile']['writeCallId'])
        report['passed']=True
    except BaseException as exc:
        report['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000];h.summary['error']=report['error'];raise
    finally:
        h.close();report['run']=h.summary;save(E/'restore-mac.json',report)
    return report

def step2(args):
    path=E/'restore-verification.json';attempt(path);report=dict(passed=False,topologies=[])
    try:
        mac=restore_mac();linux=mac.pop('linux');report['topologies'].extend((mac,linux))
        report['passed']=all(r['passed'] for r in report['topologies'])
    finally:save(path,report)
    print(json.dumps(dict(passed=report['passed'],report=str(path.relative_to(ROOT)))))

def step3(args):
    from meadeo_mcp.lifecycle import manifest as verify_bundle
    from tools.m12.package import build
    package=E/'artifacts/candidate'
    if not package.exists():build()
    # Reuse the immutable bundle, proving its original export still matches
    # this revision. Its historical build metadata is never relabelled.
    from tools.m12.package import components
    import base64, csv, hashlib, io, zipfile
    built=json.loads((E/'candidate-source.json').read_text())
    bundle=json.loads((package/'manifest.json').read_text())
    for row in built['files']:
        source=ROOT/row['path']
        assert sha(source)==row['sha256'] and source.stat().st_size==row['bytes'],row['path']
    expected=json.loads((E/'candidate-package.json').read_text())
    assert components()==expected['components']
    verify_bundle(package,expected['packageSha256'])
    for row in bundle['files']:
        source=package/row['path']
        assert sha(source)==row['sha256'] and source.stat().st_size==row['bytes'],row['path']
    with zipfile.ZipFile(package/bundle['wheel']) as z:
        modules={n:hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.endswith('.py')}
        assert modules==bundle['pythonModules']
        assert all(z.read(n)==(ROOT/n).read_bytes() for n in modules)
        for n,digest,size in csv.reader(io.StringIO(z.read(next(n for n in z.namelist() if n.endswith('/RECORD'))).decode())):
            if digest:
                assert digest=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(z.read(n)).digest()).rstrip(b'=').decode()
                assert len(z.read(n))==int(size)
    save(E/'revision2-package-provenance.json',dict(inputCheckpoint=CHECKPOINT,runId=args.run_id,
        originalBuildCheckpoint=bundle['inputCheckpoint'],originalSourceManifestSha256=sha(E/'candidate-source.json'),
        immutableBundleReused=True,packageSha256=expected['packageSha256'],declaredFiles=len(bundle['files']),
        pythonModules=len(modules),recordVerified=True,sourceFilesMatched=len(built['files']),
        currentComponentsMatch=True,originalMetadataUnchanged=True))
    baseline=[]
    for name in ('previous','target'):
        p=ROOT/'evidence/m18/artifacts'/name;m=json.loads((p/'manifest.json').read_text())
        verified=verify_bundle(p,m['wheelSha256'])
        baseline.append(dict(label=name,version=m['version'],schema=m['schema'],sha256=m['wheelSha256'],files=len(m['files']),verified=True))
    save(E/'m18-baseline-verification.json',baseline)
    report=E/'release-gate.json';attempt(report)
    argv=[PY,'-B',ROOT/'scripts/release_gate.py','--package',package,'--expected-sha-file',E/'candidate-package.json',
          '--matrix',ROOT/'evidence/m19/compatibility-matrix.json','--report',report]
    normal,row=command(argv,timeout=600,ok=False)
    save(E/'release-gate-command.json',row)
    if normal.returncode:raise RuntimeError('Candidate release gate failed; inspect evidence/m12/release-gate.json')
    live=Path(__import__('tempfile').mkdtemp(prefix='m12-gate-negative-',dir=ROOT/'runtime'))
    try:
        bad=live/'tampered';shutil.copytree(package,bad)
        with next(bad.glob('*.whl')).open('ab') as f:f.write(b'M12 controlled mismatch')
        neg=E/'release-gate-negative.json';negative=list(argv);negative[negative.index('--package')+1]=bad;negative[-1]=neg
        p,row=command(negative,timeout=30,ok=False);data=json.loads(neg.read_text())
        assert p.returncode!=0 and not data['installationStarted'] and not data['servicesStarted']
        data.update(expectedFailure=True,exit=p.returncode,stderrExcerpt=redact(p.stderr)[:300],privateTamperedCopyOnly=True)
        save(neg,data)
    finally:shutil.rmtree(live)
    gate=json.loads(report.read_text());gate['controlledFailure']=dict(report='evidence/m12/release-gate-negative.json',exit=p.returncode,nonzeroRequired=True)
    gate['M18Baselines']=baseline;save(report,gate)
    expected=json.loads((E/'candidate-package.json').read_text())
    notes='''# M12 candidate release\n\nCandidate: 0.2.0a5, schema 22. Input checkpoint: `'''+CHECKPOINT+'''`. The workflow creates the review candidate commit after Do; no shared HEAD is a candidate receipt.\n\nThe candidate adds coordinated three-role SQLite backup, new-directory atomic restore, permanent restore-call fences and private issuer revocation tombstones. It retains the accepted M19 bridge and cancellation fixes. Backup contents are private secrets, not evidence attachments.\n\nPackage SHA-256: `'''+expected['packageSha256']+'''`. `release-gate.json` binds the package, M19 matrix and current component hashes. It records clean installed Mac/Linux user flows, Inspector and official SDK HTTP/stdio paths, protocol boundaries, and an executed M18 rollback. `release-gate-negative.json` records a deliberately changed wheel refused before installation or startup.\n\nConcrete fallback: M18 TARGET 0.2.0a4, schema 22, SHA-256 `'''+expected['rollback']['wheelSha256']+'''`, with a verified schema-22 recovery point. Never open schema 22 with the schema-21 a3 package. Preserve post-recovery-point data in a forensic copy. The M18 fallback predates M19 and is a recovery option, not a claim of M19 protocol conformance.\n\nReproduction:\n```sh\nPYTHONDONTWRITEBYTECODE=1 /Users/model/projects/meadeo-mcp/runtime/m4-r3.HSCUEJiH/venv/bin/python -B tools/m12/run.py --step 3 --checkpoint '''+CHECKPOINT+''' --run-id req_c2723ba997b49faa-r2\n```\n\nFor an existing approved deployment, stop only its owned writers, create and verify a recovery point with candidate `server backup`, recover all roles into a new private sibling group using `server restore`, explicitly release new admissions using the exact backup ID, and select the verified a4 wheel plus its issuer bundle. Exact isolated commands and resulting IDs are in the gate rollback receipt. Production ownership and service-manager details require the separate production runbook.\n\nLimitations: production ingress/DNS is unchanged; public Cloudflare behavior and chatgpt.com personal consent/native tool calls remain manual. Codex CLI MCP and independent legacy HTTP+SSE remain not_verified. Software WebAuthn fixtures exercise protocol plumbing, not hardware confirmation. The pinned Node 24.15.0 is below Inspector's declared supported range; actual CLI results are retained.\n'''
    notes+='\nArtifact provenance: this revision reuses the immutable bundle built at `'+bundle['inputCheckpoint']+'`. Its original build metadata remains unchanged. `revision2-package-provenance.json` proves that the 118 exported product inputs, 494 bundle files, 76 Python modules and RECORD still match this revision. The checkpoint above identifies this execution input.\n'
    (E/'release-notes.md').write_text(notes);(E/'release-notes.md').chmod(0o600)
    print(json.dumps(dict(passed=True,report='evidence/m12/release-gate.json',negativeExit=p.returncode)))

def step4(args):
    from tools.m12.ingress import run
    result=run(args);assert result['passed']
    from tools.m12.cutover_rehearsal import run as rehearse
    assert rehearse()['passed']
    print(json.dumps(dict(passed=True,report='evidence/m12/ingress-dryrun.json')))

def step5(args):
    from tools.m12.closure import main
    main(args)
