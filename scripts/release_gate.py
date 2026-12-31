"""Fail-closed candidate verification. No production route or requirement writes."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

# This set is an independent contract, never derived from the supplied index.
# Removing a deliverable and its index entry must still fail verification.
REQUIRED_EVIDENCE=frozenset('evidence/m12/'+name for name in (
    'backup-manifest.json','restore-verification.json','release-gate.json',
    'release-gate-negative.json','ingress-dryrun.json','manual-release-checklist.json',
    'release-notes.md','production-cutover-runbook.md'))
DOCUMENT_CONTENT={
    'release-notes.md':('0.2.0a5','schema 22','0.2.0a4','--step 3','Limitations:'),
    'production-cutover-runbook.md':('cutover.py render','cutover.py apply','cutover.py rollback',
        'server backup','server restore','non-deployment machine','ChatGPT','manual_required'),
}

def required_deliverables(rows):
    names={r['path'] for r in rows}
    missing=sorted(REQUIRED_EVIDENCE-names)
    assert not missing, 'missing_required_deliverables: '+', '.join(missing)

def main():
    from tools.m12.run import save,redact,sha
    p=argparse.ArgumentParser()
    p.add_argument('--package',type=Path);p.add_argument('--expected-sha-file',type=Path)
    p.add_argument('--matrix',type=Path);p.add_argument('--report',type=Path)
    p.add_argument('--verify-evidence-index',type=Path)
    a=p.parse_args();report=dict(passed=False,installationStarted=False,servicesStarted=False)
    try:
        if a.verify_evidence_index:
            index=json.loads(a.verify_evidence_index.read_text());rows=index['files'];seen=set()
            required_deliverables(rows)
            for row in rows:
                rel=Path(row['path']);assert not rel.is_absolute() and '..' not in rel.parts
                assert row['path'] not in seen;seen.add(row['path'])
                f=ROOT/rel;assert f.is_file() and not f.is_symlink() and sha(f)==row['sha256'] and f.stat().st_size==row['bytes'],row['path']
                mode='100755' if f.stat().st_mode&0o111 else '100644'
                assert mode==row['mode'], 'mode_mismatch: '+row['path']
                if row['path'] in REQUIRED_EVIDENCE:
                    import subprocess
                    assert subprocess.run(['git','check-ignore','-q','--',row['path']],cwd=ROOT).returncode==1, 'ignored_required_deliverable: '+row['path']
                    if f.name in DOCUMENT_CONTENT:
                        text=f.read_text(encoding='utf-8')
                        assert text.strip() and all(token in text for token in DOCUMENT_CONTENT[f.name]), 'incomplete_document: '+row['path']
            assert index['allAutomaticRequiredChecksPassed'] and index['secretScan']['plaintextHits']==0
            print(json.dumps(dict(passed=True,verifiedFiles=len(rows))));return 0
        assert all((a.package,a.expected_sha_file,a.matrix,a.report)), 'Package, expected digest, matrix and report required'
        expected=json.loads(a.expected_sha_file.read_text());manifest=json.loads((a.package/'manifest.json').read_text())
        assert sha(a.package/'manifest.json')==expected['bundleManifestSha256'], 'bundle_manifest_digest_mismatch'
        assert sha(a.matrix)==expected['m19MatrixSha256'], 'm19_matrix_digest_mismatch'
        assert sha(a.package/manifest['wheel'])==expected['packageSha256']==manifest['wheelSha256'], 'package_digest_mismatch'
        from meadeo_mcp.lifecycle import manifest as validate_bundle
        validate_bundle(a.package,expected['packageSha256'])
        matrix=json.loads(a.matrix.read_text());assert matrix['allAutomaticRequiredChecksPassed']
        report.update(packageSha256=expected['packageSha256'],version=manifest['version'],schema=manifest['schema'],
                      m19MatrixSha256=expected['m19MatrixSha256'],m19Mapping=expected['m19Mapping'],
                      manualRequired=['production DNS/TLS/Cloudflare cutover','chatgpt.com personal login and native tool invocation',
                                      'Codex CLI MCP invocation','independent legacy HTTP+SSE transport'])
        from tools.m12.gate import run
        run(a.package.resolve(),manifest,expected,report)
        assert report['passed']
    except BaseException as exc:
        report['error']=redact(type(exc).__name__+': '+str(exc))[:1000]
        import traceback
        report['failureLocation']=[dict(file=Path(f.filename).name,line=f.lineno,function=f.name) for f in traceback.extract_tb(exc.__traceback__)]
        print(json.dumps(dict(passed=False,error=report['error'])),file=sys.stderr)
        if a.report:save(a.report,report)
        return 1
    if a.report:save(a.report,report)
    print(json.dumps(dict(passed=True,report=str(a.report),packageSha256=report['packageSha256'])))
    return 0

if __name__=='__main__':raise SystemExit(main())
