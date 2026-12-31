"""Execute operator commands against an owned private config replica only."""
import json
from tools.m12.run import ROOT,E,PY,command,save,sha
from tools.m12.tls import TLSStack
from tools.m12.ingress import PRODUCTION

def run():
    h=TLSStack('cutover-pack-r2')
    report=dict(passed=False,productionSwitched=False,onlyPrivateReplicaModified=True,commands=[])
    original=PRODUCTION.read_bytes();production_digest=sha(PRODUCTION)
    try:
        replica=h.live/'production-copy.yml';replica.write_bytes(original);replica.chmod(0o600)
        pack=h.live/'rendered'
        argv=[PY,'-B',ROOT/'tools/m12/cutover.py']
        base=['--production-config',replica,'--private-dir',pack]
        _,row=command([*argv,'render',*base,'--ca-file',h.live/'test-ca.pem'])
        report['commands'].append(row)
        assert (pack/'rollback.yml').read_bytes()==original
        approved=['--approval-record','isolated-fixture-only']
        _,row=command([*argv,'apply',*base,*approved]);report['commands'].append(row)
        assert replica.read_bytes()==(pack/'candidate.yml').read_bytes()
        _,row=command([*argv,'rollback',*base,*approved]);report['commands'].append(row)
        assert replica.read_bytes()==original and replica.stat().st_mode&0o777==0o600
        report['originalBytesAndModeRestoredBeforeDriftProbe']=True
        drifted=original+b'\n# isolated baseline drift probe\n';replica.write_bytes(drifted)
        proc,row=command([*argv,'apply',*base,*approved],ok=False)
        assert proc.returncode!=0 and replica.read_bytes()==drifted
        report['baselineDriftRejected']=row
        assert sha(PRODUCTION)==production_digest
        report.update(passed=True,productionUnchanged=True,productionBaselineSha256=production_digest)
    except BaseException as exc:
        h.summary['error']=h.redact(str(exc))[:300];raise
    finally:
        h.close();report['run']=h.summary;save(E/'cutover-pack-verification.json',report)
    return report

if __name__=='__main__':
    assert run()['passed']
    print(json.dumps(dict(passed=True,productionSwitched=False,baselineDriftRejected=True)))
