"""Compare fixed input bytes/Git modes and all visible paths without Git writes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from tools.m17.build_evidence import ALLOWED
from tools.m16.harness import save_json


def run():
    gate=json.loads((ROOT/'evidence/m17/input-gate.json').read_text())
    rows=json.loads((ROOT/'evidence/m17/input-manifest.json').read_text())
    changed=[];unexpected=[]
    def permitted(name):return name in ALLOWED or name.startswith(('tools/m17/','evidence/m17/'))
    for item in rows:
        name=item['path'];p=ROOT/name
        if not p.is_file() or p.is_symlink():unexpected.append(dict(path=name,reason='missing or not regular'));continue
        mode='100755' if p.stat().st_mode&0o111 else '100644'
        if hashlib.sha256(p.read_bytes()).hexdigest()!=item['sha256'] or mode!=item['mode']:
            changed.append(name)
            if not permitted(name):unexpected.append(dict(path=name,reason='outside revision scope'))
    names={r['path'] for r in rows}
    visible=set(subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'],cwd=ROOT).decode().split('\0'))-{''}
    extra=sorted(visible-names)
    unexpected.extend(dict(path=n,reason='extra path outside revision scope') for n in extra if not permitted(n))
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT).decode().strip()
    digest=hashlib.sha256((ROOT/'.git/index').read_bytes()).hexdigest()
    data=dict(revision=2,readOnly=True,inputCheckpoint=gate['inputCheckpoint'],inputCount=len(rows),
        unchangedInputCount=len(rows)-len(changed),changedInputPaths=changed,extraPaths=extra,
        allowedProductPaths=sorted(ALLOWED),unexpected=unexpected,sharedHead=head,
        sharedHeadUnchanged=head==gate['sharedHead'],indexSha256=digest,indexUnchanged=digest==gate['indexSha256'])
    data['passed']=not unexpected and data['sharedHeadUnchanged'] and data['indexUnchanged']
    save_json(ROOT/'evidence/m17/workspace-boundary.json',data)
    print(json.dumps(dict(passed=data['passed'],inputCount=len(rows),changedInputPaths=len(changed),extraPaths=len(extra),unexpected=unexpected)))
    return 0 if data['passed'] else 1

if __name__=='__main__':sys.exit(run())
