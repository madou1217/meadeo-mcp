"""Read-only publication recheck; management credentials never leave memory."""
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import urllib.request

ROOT=Path(__file__).resolve().parents[2]

def run():
    gate=json.loads((ROOT/'evidence/m17/input-gate.json').read_text())
    with sqlite3.connect('file:/Users/model/.ai_home/aih.db?mode=ro',uri=True,timeout=5) as db:
        key=json.loads(db.execute('SELECT value FROM app_kv WHERE key=?',('config:server',)).fetchone()[0])['managementKey']
    rows=[]
    for previous in gate['publications']:
        rid=previous['requirementId']
        request=urllib.request.Request('http://127.0.0.1:9527/v1/management/webui/requirements/'+rid+'/publication',headers={'Authorization':'Bearer '+key})
        with urllib.request.urlopen(request,timeout=15) as response:
            status=response.status;data=json.loads(response.read(2*1024*1024))
        found=[];exist=[]
        def visit(obj):
            if isinstance(obj,dict):
                if 'existing' in obj:exist.append(obj['existing'])
                if 'sourceCommit' in obj:found.append(obj)
                for v in obj.values():visit(v)
            elif isinstance(obj,list):
                for v in obj:visit(v)
        visit(data)
        assert status==200 and True in exist and found,(rid,status,exist)
        publication=found[0]
        for name in ('sourceCommit','sourceTree','sourceRef','receiptRef'):assert publication[name]==previous[name],(rid,name)
        ref=subprocess.check_output(['git','rev-parse',publication['sourceRef']],cwd=ROOT).decode().strip()
        assert ref==publication['sourceCommit']
        rows.append({'requirementId':rid,'httpStatus':status,'existing':True,'sourceRefMatchesCommit':True,**{k:publication[k] for k in ('sourceCommit','sourceTree','sourceRef','receiptRef')}})
    result={'readOnly':True,'passed':True,'publications':rows}
    path=ROOT/'evidence/m17/publication-recheck.json';path.write_text(json.dumps(result,indent=2)+'\n');path.chmod(0o600)
    print(json.dumps({'passed':True,'publications':len(rows),'allExisting':True}))

if __name__=='__main__':run()
