"""Read-only verifier for M17 live receipts and the workspace boundary."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from meadeo_mcp.redaction import redact_bytes
from meadeo_mcp.server.config import build_info


def verify(index_path):
    index=json.loads(index_path.read_text());checks=[]
    def check(value,label):
        checks.append({'check':label,'passed':bool(value)})
    for item in index['items']:
        path=ROOT/item['path']
        check(path.is_file() and not path.is_symlink(),'regular:'+item['path'])
        if not path.is_file():continue
        raw=path.read_bytes();st=path.stat()
        check(hashlib.sha256(raw).hexdigest()==item['sha256'],'digest:'+item['path'])
        check(len(raw)==item['bytes'],'bytes:'+item['path'])
        check(stat.S_IMODE(st.st_mode)==item['mode'],'mode:'+item['path'])
        if item['path'].startswith('evidence/m17/'):
            check(stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,'private:'+item['path'])
            check(redact_bytes(raw)==raw,'credential_shapes:'+item['path'])
    for step,stem in [(1,'log-schema'),(2,'status'),(3,'metrics'),(4,'retention'),(5,'fault')]:
        for topology in ('mac','linux'):
            data=json.loads((ROOT/f'evidence/m17/{stem}-{topology}.json').read_text())
            check(data['passed'],f'step{step}:{topology}:passed')
            check(data['revision']==2 and data['inputCheckpoint']==index['inputCheckpoint'],f'step{step}:{topology}:revision_input')
            cleanup=data['execution']['cleanup']
            check(all(cleanup.get(k) for k in ('allRegisteredProcessesExited','portsReleased','runtimeRemoved')),f'step{step}:{topology}:cleanup')
            check(data['execution']['build']['buildSha']==index['build']['buildSha'],f'step{step}:{topology}:candidate_build')
            if step==1:
                o=data['observed'];check(o['logRows']>=10,f'logs:{topology}:real_rows')
                check(o['migration']['sourceSchema']==20 and o['migration']['targetSchema']==21 and o['migration']['negativeRolledBack'],f'migration:{topology}')
                check(len(o['refusalResponses'])==2 and all(r['textMatchesStructured'] and r['payload']['nextAction'] and r['payload']['requestId'] for r in o['refusalResponses']),f'refusals:{topology}:common_response')
                check(o['responseBoundCheck']['truncated'] and o['responseBoundCheck']['nextAction'],f'refusals:{topology}:explicit_response_bound')
            if step==2:
                o=data['observed'];check(o['cliExit']==0 and o['held']['queueDepth']>0,f'status:{topology}:cli_live')
                check(all(r['status'] in (401,403) and r['noDetails'] for r in o['denied'].values()),f'status:{topology}:denied')
                p=o['pagination']
                check(p['otherWorkspaceCallCount']>100 and all(p[k]['callCount']>100 and p[k]['noOmissions'] and p[k]['noDuplicates'] and p[k]['queued'] for k in ('ordinary','privileged')),f'pagination:{topology}:filter_before_limit')
                check(p['cliExit']==0 and p['cliContinuationMatched'] and all(r['status']==400 for r in p['invalidQueries']),f'pagination:{topology}:cursor_cli_and_rejections')
            if step==3:
                o=data['observed'];check(o['delta']['succeeded']==1 and o['delta']['failed']==1,f'metrics:{topology}:real_delta')
                check(o['afterSuccess']['counters']==o['afterReplay']['counters'],f'metrics:{topology}:no_double_count')
                check('recent_call_errors' in o['afterFailure']['alerts'] and 'recent_call_errors' not in o['recovered']['alerts'],f'metrics:{topology}:recovery')
                r=o['readiness']
                check(all(r[k]['readiness']['httpStatus']==503 and r[k]['recoveredReadiness']['httpStatus']==200 for k in ('storageFailure','capacityExhaustion')),f'readiness:{topology}:real_failure_and_recovery')
                check(r['capacityExhaustion']['actualNonterminalDiagnosticBytes']>r['capacityExhaustion']['quotaBytes'] and r['capacityExhaustion']['nonterminalEvidenceRetained'],f'readiness:{topology}:real_capacity_retains_evidence')
            if step==4:
                o=data['observed'];check(o['mode']=='0600' and o['nlink']==1 and o['symlinkDenied'] and o['overwriteDenied'],f'export:{topology}:private')
                check(o['auditAfterRetention']['eventsTruncated'] and o['idempotentReplayPreserved'],f'retention:{topology}:explicit_and_recoverable')
                check(o['serverRestartPreservedAuditAndCounters'] and o['afterServerRestart']['sideEffectState']=='confirmed',f'retention:{topology}:real_server_restart')
                r=o['retainedRestart']
                check(r['retainedRowsBeforeRestart']>=20 and r['noDuplicateOrMissing'] and r['allSegmentsWithinQuota'],f'retention:{topology}:retained_restart')
                check(r['interruptedDiskMaxSeq']>r['interruptedFiles']['cursor']['emitted'] and r['incompleteTailMarker']['truncated'] and r['incompleteTailMarker']['incompleteTailBytes']==14,f'retention:{topology}:fsync_cursor_and_tail_recovery')
            if step==5:
                o=data['observed'];scenarios={r['scenario'] for r in o['faultMatrix']}
                cap=next(r for r in o['faultMatrix'] if r['scenario']=='queue_capacity')
                check(len(cap['refusalAudit'])==1 and cap['metrics']['counters']['admission_rejected']>=1 and 'queue_capacity_80_percent' in cap['statusAtRefusal']['alerts'],f'faults:{topology}:durable_capacity_refusal')
                check(scenarios=={'device_offline','call_timeout','authentication_rejected','queue_capacity','agent_restart_reconnect'},f'faults:{topology}:coverage')
                lanes=o['concurrentConversations'];check(len(lanes)==20 and o['conversationDiagIdCount']==20,f'isolation:{topology}:20_conversations')
                check(all(r['contentMatched'] and r['processOutputMatched'] and r['actualAgent']['received']==1 for r in lanes),f'isolation:{topology}:real_effects')
                check(all(r['status'] in (403,404) and r['noContent'] for r in o['isolationChecks']),f'isolation:{topology}:foreign_denied')
                check(o['ordinaryOwnReadStatus']==200 and not o['listContainsOtherConversation'] and o['nativeCliExit']==0,f'isolation:{topology}:positive_and_cli')
    publications=json.loads((ROOT/'evidence/m17/publication-recheck.json').read_text())
    check(publications['passed'] and len(publications['publications'])==23 and all(r['existing'] and r['httpStatus']==200 and r['sourceRefMatchesCommit'] for r in publications['publications']),'published_provenance')
    cleanup=json.loads((ROOT/'evidence/m17/final-cleanup.json').read_text())
    check(cleanup['passed'] and not cleanup['remainingListeners'] and not cleanup['remote']['remainingListeners'] and not cleanup['remote']['registeredRootProcessIds'] and cleanup['remote']['cardRootRemoved'],'final_local_and_linux_cleanup')
    gate=json.loads((ROOT/'evidence/m17/input-gate.json').read_text())
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT).decode().strip()
    check(head==gate['sharedHead'],'shared_head_unchanged')
    check(hashlib.sha256((ROOT/'.git/index').read_bytes()).hexdigest()==gate['indexSha256'],'shared_index_unchanged')
    check(index['build']==build_info(),'current_candidate_build')
    allowed=set(index['changedSourcePaths'])
    manifest=json.loads((ROOT/'evidence/m17/input-manifest.json').read_text())
    for r in manifest:
        p=ROOT/r['path']
        changed=not p.exists() or hashlib.sha256(p.read_bytes()).hexdigest()!=r['sha256'] or ('100755' if p.stat().st_mode&0o111 else '100644')!=r['mode']
        if changed:check(r['path'] in allowed or r['path'].startswith(('tools/m17/','evidence/m17/')),'authorized_change:'+r['path'])
    failed=[c for c in checks if not c['passed']]
    print(json.dumps({'readOnly':True,'passed':not failed,'checks':len(checks),'failed':failed},indent=2))
    return 1 if failed else 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--index',type=Path,required=True)
    sys.exit(verify(ROOT/p.parse_args().index))
