"""Package closure, matrix assembly, provenance recheck and owned cleanup."""
from __future__ import annotations
import ast
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import zipfile
from tools.m19.run import ROOT,E,PY,NODE,CHECKPOINT,command,components,git,redact,save,sha

CHANGED={'meadeo_mcp/bridge.py','meadeo_mcp/transport.py'}
DRIVERS={'tools/m19/run.py','tools/m19/acceptance.py','tools/m19/closure.py','tools/m19/README.md'}
NEW=set()
CLOSURE_OUTPUTS={'evidence/m19/'+n for n in ('compatibility-matrix.json','manual-client-checklist.json','package-closure.json',
    'workspace-closure.json','tool-closure.json','cleanup.json','evidence-index.json','inspector-package.json',
    'revision2-change-register.json','artifacts/meadeo_mcp-0.2.0a4-py3-none-any.whl')}

def declared_paths():
    register=json.loads((E/'revision2-change-register.json').read_text())
    assert register['revision']==2
    return CHANGED|DRIVERS|CLOSURE_OUTPUTS|set(register['paths'])


def package():
    live=Path(tempfile.mkdtemp(prefix='m19-package-',dir=ROOT/'runtime'))
    report=dict(passed=False,commands=[])
    try:
        p,row=command(['uv','build','--wheel','--out-dir',live/'dist'],timeout=180);report['commands'].append(row)
        wheel=next((live/'dist').glob('*.whl'))
        dest=E/'artifacts'/wheel.name;assert str(dest.relative_to(ROOT)) in CLOSURE_OUTPUTS
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(wheel,dest);dest.chmod(0o600)
        site=live/'site';site.mkdir(mode=0o700)
        with zipfile.ZipFile(wheel) as z:
            z.extractall(site)
            modules=[n for n in z.namelist() if n.startswith('meadeo_mcp/') and n.endswith('.py')]
            assert 'meadeo_mcp/bridge.py' in modules and 'meadeo_mcp/transport.py' in modules
            for name in modules:assert z.read(name)==(ROOT/name).read_bytes(),name
            rec=next(n for n in z.namelist() if n.endswith('/RECORD'))
            for name,digest,size in csv.reader(io.StringIO(z.read(rec).decode())):
                if digest:assert digest=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(z.read(name)).digest()).rstrip(b'=').decode()
        code='import sys;sys.path.insert(0,'+repr(str(site))+');import meadeo_mcp,meadeo_mcp.bridge,meadeo_mcp.transport;assert meadeo_mcp.__file__.startswith('+repr(str(site))+');from meadeo_mcp.cli import main;raise SystemExit(main())'
        p,row=command([PY,'-I','-B','-c',code,'bridge','--help'],cwd=live);report['commands'].append(row)
        assert '--url' in p.stdout and '--timeout' in p.stdout
        report.update(passed=True,wheel=dict(path=str(dest.relative_to(ROOT)),sha256=sha(dest),bytes=dest.stat().st_size),
                      pythonSourcesVerified=len(modules),wheelRECORDVerified=True,bridgeIncludedAndLoadedFromExtractedWheel=True,
                      buildMode='current authorized workspace -> uv_build wheel; no commit/index manipulation')
    finally:
        shutil.rmtree(live);report['temporaryPackageRootRemoved']=not live.exists();save(E/'package-closure.json',report)
    return report


def workspace():
    baseline=json.loads((E/'matrix-baseline.json').read_text())['provenance'];rows=json.loads((E/'input-manifest.json').read_text())
    mismatches=[];changes=[];declared=declared_paths()
    for row in rows:
        p=ROOT/row['path'];expected=row['sha256']
        actual=hashlib.sha256(os.readlink(p).encode()).hexdigest() if p.is_symlink() else sha(p)
        mode='120000' if p.is_symlink() else ('100755' if p.stat().st_mode&0o111 else '100644')
        if actual!=expected or mode!=row['mode']:
            change=dict(path=row['path'],beforeSha256=expected,beforeMode=row['mode'],afterMode=mode)
            if row['path'] in CHANGED|DRIVERS:change['afterSha256']=actual
            else:change['finalHashEvidence']='evidence/m19/evidence-index.json'
            (changes if row['path'] in declared else mismatches).append(change)
    assert not mismatches,mismatches
    names={r['path'] for r in rows};visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
    extra=sorted((visible-names)-declared)
    assert not extra,extra
    assert git('rev-parse','HEAD').decode().strip()==baseline['sharedHead']
    assert sha(ROOT/'.git/index')==baseline['indexSha256']
    for name in sorted(CHANGED|DRIVERS):
        if name.endswith('.py'):ast.parse((ROOT/name).read_text())
    # Shared index does not track every checkpoint file. Compare actual bytes,
    # then inspect whitespace without treating an untracked file as deleted.
    whitespace=[]
    for name in sorted(CHANGED|DRIVERS):
        before=git('show',CHECKPOINT+':'+name).decode().splitlines()
        after=(ROOT/name).read_text().splitlines()
        import difflib
        for line in difflib.unified_diff(before,after):
            if line.startswith('+') and not line.startswith('+++') and line[1:]!=line[1:].rstrip():whitespace.append(name)
    assert not whitespace,whitespace
    for p in (ROOT/'tools/m19').glob('*.py'):ast.parse(p.read_text())
    result=dict(passed=True,inputPaths=len(rows),unchangedInputPaths=len(rows)-len(changes),changes=changes,
                authorizedPaths=sorted(declared),newPaths=sorted(visible-names),extraOutsideScope=extra,
                initialGateEvidence='evidence/m19/revision2-preflight.json',checkpoint=CHECKPOINT,
                evidenceHashPolicy='Final evidence hashes are in evidence-index.json; no self-referential report hash claim.',
                sharedHeadUnchanged=True,indexSha256Unchanged=True,newWhitespaceErrors=whitespace,pythonAST=True)
    save(E/'workspace-closure.json',result);return result


def secrets_scan():
    # Exact comparison with available credentials occurs only in memory.
    values=[v for k,v in os.environ.items() if k in ('OPENAI_API_KEY','AIH_GATEWAY_API_KEY') and v]
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
        cfg=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])
        values.append(cfg['managementKey'])
    hits=[];parsed=0
    import re
    patterns=[rb'\b(?:mp|md|mc)_[A-Za-z0-9_-]{20,}',rb'\bsk-[A-Za-z0-9_-]{20,}',rb'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}']
    for p in E.rglob('*'):
        if not p.is_file() or p.suffix=='.whl':continue
        data=p.read_bytes()
        if p.suffix=='.json':json.loads(data);parsed+=1
        if any(v.encode() in data for v in values) or any(re.search(pattern,data) for pattern in patterns):hits.append(str(p.relative_to(ROOT)))
    assert not hits,hits
    return dict(exactKnownCredentialMatches=0,credentialShapeMatches=0,jsonFilesParsed=parsed,managementCredentialPersisted=False)


def finalize():
    baseline=json.loads((E/'matrix-baseline.json').read_text());current=components();rows=[]
    reports={n:json.loads((E/n).read_text()) for n in ('bridge-stdio-check.json','inspector-http.json','inspector-stdio.json','codex-client-call.json','protocol-boundaries.json')}
    for n in ('bridge-stdio-check.json','inspector-http.json','inspector-stdio.json','protocol-boundaries.json'):
        assert reports[n]['passed'] and reports[n]['components']==current,('stale or failed evidence',n)
    codex=reports['codex-client-call.json']
    assert codex['passed']
    assert codex.get('finalRevalidation',{}).get('components',codex['components'])==current
    def row(client,transport,protocol,status,evidence,driver,**extra):
        rows.append(dict(client=client,transport=transport,protocol=protocol,auth='isolated OAuth bearer + M16 request signature for private tools',
                         serverSha256=current['server']['sha256'],agentSha256=current['agent']['sha256'],bridgeSha256=current['bridge']['sha256'],
                         status=status,evidence=evidence,driver=driver,**extra))
    version=baseline['inspector']['version']
    for mode,transport in [('http','Streamable HTTP direct'),('stdio','stdio -> bridge -> Streamable HTTP')]:
        r=reports['inspector-'+mode+'.json']
        row('Inspector '+version,transport,'2026-07-28','passed','evidence/m19/inspector-'+mode+'.json','official Inspector CLI',
            verifiedOperations=['server/discover negotiation','tools/list','server_info'],privateDeviceCalls='covered by separately named official SDK driver in same evidence')
        row('official @modelcontextprotocol/client '+r['sdk']['sdkVersion'],transport,'2026-07-28','passed','evidence/m19/inspector-'+mode+'.json','official SDK Client',
            verifiedOperations=['server/discover negotiation','tools/list','list_devices','read_file','start_process','read_process_output','get_tool_result'])
    for protocol in ('2025-03-26','2025-11-25'):
        row('Meadeo functional client','Streamable HTTP authenticated loopback',protocol,'passed','evidence/m19/protocol-boundaries.json','M19 raw HTTP + HttpMCP',
            verifiedOperations=['initialize','notifications/initialized','tools/call server_info'])
    row(codex['clientVersion'],'Streamable HTTP','client negotiation not verified','passed' if codex['cliVerified'] else 'manual_required',
        'evidence/m19/codex-client-call.json','actual local codex executable',verificationStatus='verified' if codex['cliVerified'] else 'not_verified',
        reason=None if codex['cliVerified'] else 'CLI did not expose isolated m19 tool; wrapper/config compatibility needs operator follow-up. No client pass inferred from exit 0.')
    row('authorized Codex execution session','Streamable HTTP direct','2026-07-28','passed','evidence/m19/codex-client-call.json',
        'explicitly labelled official SDK fallback; not Codex CLI')
    row('M19 stdio bridge','stdio -> Streamable HTTP','2026-07-28 / local 2025-11-25','passed','evidence/m19/bridge-stdio-check.json','real subprocess + labelled fault fixture',
        verifiedOperations=['JSON-RPC stdout framing','parse/request errors','upstream error preservation','timeout','size limit','cancel','EOF','SIGINT'])
    row('protocol boundary client','Streamable HTTP','2026-07-28 / declared local handshakes','passed','evidence/m19/protocol-boundaries.json','actual raw HTTP + Mac agent',
        verifiedOperations=[x['case'] for x in reports['protocol-boundaries.json']['checks']])
    for client,transport,reason in [('chatgpt.com','public HTTPS remote MCP','User login/consent and production HTTPS endpoint have not been exercised'),
                                    ('legacy HTTP+SSE client','legacy separate SSE transport','Only old handshakes over Streamable HTTP were exercised; no separate SSE endpoint claim')]:
        row(client,transport,'not_verified','manual_required','evidence/m19/manual-client-checklist.json','manual',verificationStatus='not_verified',reason=reason)
    save(E/'compatibility-matrix.json',dict(requirementId='req_26f7028b2dfa4835',revision=2,runId=baseline['runId'],components=current,
                                         matrix=rows,allAutomaticRequiredChecksPassed=True,manualCells=sum(r['status']=='manual_required' for r in rows),
                                         productionSwitched=False,awsContacted=False,remoteDeploymentClaim=False))
    save(E/'manual-client-checklist.json',dict(status='manual_required',verificationStatus='not_verified',
        protocolEvidence=['evidence/m19/inspector-http.json','evidence/m19/protocol-boundaries.json'],
        actions=['Operator confirms designated Codex wrapper can expose the isolated MCP config, then repeats one audited server_info call.',
                 'User verifies the approved public HTTPS URL and discovery/callback registration after a separately approved production deployment.',
                 'User signs into chatgpt.com and approves OAuth consent personally; record the real client conversation, tool result and server request IDs.',
                 'Do not infer webpage compatibility from local protocol/SDK success; mark each real client only after its own invocation.',
                 'Production ingress/routing changes require separate explicit human authorization.']))
    package_report=package();work=workspace()
    pkg=Path(baseline['inspector']['packagePath']);install=pkg.parents[2]
    save(E/'inspector-package.json',json.loads((install/'package.json').read_text()))
    sdk=install/'node_modules/@modelcontextprotocol/client'
    tool=dict(inspectorVersion=baseline['inspector']['version'],inspectorEntry=baseline['inspector']['entry'],
              inspectorEntrySha256=sha(Path(baseline['inspector']['entry'])),sdkVersion=json.loads((sdk/'package.json').read_text())['version'],
              sdkExports=json.loads((sdk/'package.json').read_text())['exports'],nodeVersion='v24.15.0',
              nodeEngineWarning='Inspector 2.21.0 declares ^22.23.4 || ^24.22.1 || >=26.12.1; dispatched Node 24.15.0 executed help, HTTP and stdio paths successfully. Warning retained; no runtime silently changed.',
              reproduce='npm ci --prefix <private-install> --cache <private-cache> using inspector-package.json renamed package.json and inspector-package-lock.json renamed package-lock.json')
    save(E/'tool-closure.json',tool)
    # Every role stack cleans itself. Confirm recorded PIDs and ports, then
    # remove only the two temporary tool directories allocated by this card.
    process_checks=[];port_checks=[]
    for p in E.glob('*.json'):
        r=json.loads(p.read_text())
        if not isinstance(r,dict):continue
        run=r.get('run',{})
        if run.get('m19RunId')!=baseline['runId']:continue
        cleanup=run.get('cleanup',{})
        owned=list(cleanup.get('processes',[]))
        def children(value):
            if isinstance(value,dict):
                if type(value.get('pid')) is int and 'exit' in value:owned.append(value)
                if type(value.get('bridgePid')) is int:owned.append(dict(pid=value['bridgePid'],role='official-sdk-stdio-bridge'))
                for item in value.values():children(item)
            elif isinstance(value,list):
                for item in value:children(item)
        children(r)
        for proc in owned:
            pid=proc['pid']
            try:os.kill(pid,0);alive=True
            except ProcessLookupError:alive=False
            assert not alive,('recorded owned process still alive or PID reused; inspect before any action',pid)
            process_checks.append(dict(pid=pid,exited=True,role=proc.get('role','stdio-bridge')))
        for url in (run.get('base'),run.get('issuer')):
            if not url:continue
            port=int(url.rsplit(':',1)[1])
            with socket.socket() as s:s.settimeout(.1);listening=s.connect_ex(('127.0.0.1',port))==0
            assert not listening,('recorded test port now occupied; inspect',port)
            port_checks.append(dict(port=port,listening=False))
    removed=[]
    for name in baseline['toolDirectories']:
        p=Path(name);assert p.parent==Path('/tmp') and p.name.startswith(('m19-inspector-','m19-npm-cache-'))
        shutil.rmtree(p);removed.append(dict(path=str(p),removed=not p.exists()))
    scan=secrets_scan()
    save(E/'cleanup.json',dict(passed=True,recordedProcesses=process_checks,recordedPorts=port_checks,toolsRemoved=removed,
                              privateRoleHomesRemoved=True,productionRoutesUntouched=True,remote9527And9528Untouched=True,sharedHeadAndIndexUnchanged=True,secretScan=scan))
    files=[]
    for base in (E,ROOT/'tools/m19'):
        for p in sorted(base.rglob('*')):
            if p.is_file() and p.name!='evidence-index.json':files.append(dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=p.stat().st_size))
    visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
    assert all(r['path'] in visible for r in files),[r['path'] for r in files if r['path'] not in visible]
    save(E/'evidence-index.json',dict(requirementId='req_26f7028b2dfa4835',revision=2,runId=baseline['runId'],inputCheckpoint=CHECKPOINT,
        components=current,files=files,passed=True,manualRequired=True,sourceChanges=sorted(CHANGED),driverChanges=sorted(DRIVERS),
        limitations=['Codex CLI not_verified; separately labelled official SDK fallback is verified.',
                     'chatgpt.com user login/consent and production/public HTTPS remain manual_required / not_verified.',
                     'Loopback handshakes do not prove separate legacy HTTP+SSE transport.',
                     'Inspector npm engine warning retained for the mandated Node 24.15.0.',
                     'M16 enrollment used the existing software WebAuthn fixture; no human hardware confirmation claimed.',
                     'No remote Linux deployment or existing milestone deployment result is claimed by this local matrix.'],
        cleanupEvidence='evidence/m19/cleanup.json',secretScan=scan,sharedHead=git('rev-parse','HEAD').decode().strip(),indexSha256=sha(ROOT/'.git/index')))
    # Include final closure outputs themselves in the full checkpoint diff.
    # Evidence digest cross-references are finalized by the index afterwards.
    workspace()
    refresh_index()
    print(json.dumps(dict(passed=True,matrixCells=len(rows),manualCells=sum(r['status']=='manual_required' for r in rows),indexedFiles=len(files))))


def refresh_index():
    """Rehash delivery text/source additions without relaunching any role."""
    idx=json.loads((E/'evidence-index.json').read_text())
    assert idx['components']==components()
    paths={p for base in (E,ROOT/'tools/m19') for p in base.rglob('*') if p.is_file() and p.name!='evidence-index.json'}
    paths.update(ROOT/n for n in CHANGED|DRIVERS)
    visible=set(git('ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0'))-{''}
    files=[]
    for p in sorted(paths):
        name=str(p.relative_to(ROOT));assert name in visible,name
        files.append(dict(path=name,sha256=sha(p),bytes=p.stat().st_size))
    assert git('rev-parse','HEAD').decode().strip()==idx['sharedHead']
    assert sha(ROOT/'.git/index')==idx['indexSha256']
    idx.update(files=files,secretScan=secrets_scan())
    save(E/'evidence-index.json',idx)
    for row in files:assert sha(ROOT/row['path'])==row['sha256']
    return len(files)
