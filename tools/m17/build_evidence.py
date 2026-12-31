"""Assemble only existing live receipts; refuses incomplete or mixed builds."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from meadeo_mcp.server.config import build_info
from tools.m16.harness import save_json

ALLOWED={'meadeo_mcp/server/'+name+'.py' for name in ('call_api','calls','commands','protocol','observability','httpd')}
DIR=ROOT/'evidence/m17'


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def sources(stem):
    rows=[]
    for topology in ('mac','linux'):
        p=DIR/(stem+'-'+topology+'.json');data=json.loads(p.read_text())
        assert data['passed'] and data['execution']['build']==build_info(),(p.name,data.get('failure'),'build')
        rows.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p),'topology':topology,'executionBuild':data['execution']['build'],'observed':data['observed']})
    return rows


def run():
    for stem,target in [('log-schema','log-schema-sample'),('status','status-live'),('metrics','metrics-before-after'),('retention','retention-check'),('fault','fault-matrix')]:
        rows=sources(stem)
        summary={'requirementId':'req_c4eacb8385fa13bf','revision':2,'passed':True,'sources':rows,
                 'linuxTopology':'Linux 22008 resource server; isolated Mac issuer and native Mac agents using only registered loopback forwards',
                 'realHardwareWebAuthnVerified':False,'confirmationFixture':'software fmt=none; protocol wiring only'}
        if stem=='retention':
            src=ROOT/json.loads((DIR/'retention-mac.json').read_text())['execution']['auditArtifact']
            shutil.copyfile(src,DIR/'call-audit.json');(DIR/'call-audit.json').chmod(0o600)
            summary.update(auditOriginalArtifact=str(src.relative_to(ROOT)),auditSha256=sha(src),
                authoritativeRecoveryHistoryPolicy='preserved; diagnostic projections alone are pruned',
                userOutputPolicy='withheld with original/retained/dropped bytes; no arbitrary output copied into diagnostics')
        save_json(DIR/(target+'.json'),summary)
    manifest=json.loads((DIR/'input-manifest.json').read_text());changed=[]
    for r in manifest:
        p=ROOT/r['path']
        if not p.exists() or sha(p)!=r['sha256'] or ('100755' if p.stat().st_mode&0o111 else '100644')!=r['mode']:
            assert r['path'] in ALLOWED or r['path'].startswith(('tools/m17/','evidence/m17/')),('unexpected input drift',r['path']);changed.append(r['path'])
    known={r['path'] for r in manifest}
    extra=set(subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'],cwd=ROOT).decode().split('\0'))-{''}-known
    assert all(p in ALLOWED or p.startswith(('tools/m17/','evidence/m17/')) for p in extra),sorted(extra-ALLOWED)
    items=[];attempts=[]
    for p in sorted(DIR.rglob('*')):
        if not p.is_file() or p.name in ('evidence-index.json','verification.json'):continue
        assert not p.is_symlink() and p.stat().st_size<=10*1024*1024
        p.chmod(0o600)
        if 'attempt' in str(p.relative_to(DIR)):
            obj=json.loads(p.read_text());attempts.append({'path':str(p.relative_to(ROOT)),'passed':obj.get('passed'),'failure':obj.get('failure'),'historicalBuild':obj.get('execution',{}).get('build')})
    paths=[p for p in DIR.rglob('*') if p.is_file() and p.name not in ('evidence-index.json','verification.json')]
    paths.extend((ROOT/'tools/m17').glob('*'))
    paths.extend(ROOT/p for p in ALLOWED)
    for p in sorted(set(paths)):
        if not p.is_file():continue
        items.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p),'bytes':p.stat().st_size,'mode':p.stat().st_mode&0o777})
    gate=json.loads((DIR/'input-gate.json').read_text())
    index=dict(requirementId='req_c4eacb8385fa13bf',revision=2,inputCheckpoint=gate['inputCheckpoint'],build=build_info(),
        acceptanceClaim='not_accepted_by_do',status='ready_for_independent_review',changedSourcePaths=sorted(ALLOWED),
        changedInputFiles=sorted(changed),newSourcePaths=sorted(ALLOWED-known),sharedHead=gate['sharedHead'],indexSha256=gate['indexSha256'],
        items=items,historicalAttempts=attempts,actualTopologyCount=2,
        historicalEvidenceRoots=['evidence/m17/history-r1','evidence/m17/attempts'],
        historicalEvidencePolicy='Prior receipts retained byte-for-byte; only current step/topology sources establish revision 2 acceptance. Historical embedded paths describe their original run.',
        verificationReceipt='evidence/m17/verification.json',
        verificationReceiptPolicy='Written after index verification and excluded from the index to avoid a self-reference cycle.',
        limitations=['Software WebAuthn fixture only; no real hardware user confirmation claimed.',
                    'Linux receipts cover the Linux resource server with Mac agents, not a Linux native sandbox.',
                    'Arbitrary user output is withheld and marked truncated; recovery records remain authoritative.',
                    'Twenty conversations and controlled faults are concrete observations, not a universal exactly-once guarantee.',
                    'The twenty independent conversation lanes use four acceptance workers; twenty simultaneous native dispatches are not claimed.',
                    'Existing product event/receipt history is preserved; diagnostic retention does not reclaim protected recovery evidence.'],
        manualReleaseChecklist=['Independent review and requirement-managed snapshot/publication.','Separate explicit production routing approval.','User-performed chatgpt.com sign-in and consent, if used.'],
        noGitCommitOrPush=True,noProductionChanges=True,noAwsConnections=True)
    save_json(DIR/'evidence-index.json',index)
    print(json.dumps({'items':len(items),'historicalAttempts':len(attempts),'changedInputFiles':len(changed),'buildSha':index['build']['buildSha']}))

if __name__=='__main__':run()
