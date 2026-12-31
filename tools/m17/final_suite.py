"""Repeat the live acceptance commands against one frozen candidate build."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
PY=ROOT/'runtime/m4-r3.HSCUEJiH/venv/bin/python'
NAMES={1:'log-schema',2:'status',3:'metrics',4:'retention',5:'fault'}

def run(topology,steps):
    suffix='mac' if topology=='mac' else 'linux'
    for step in steps:
        report=f'evidence/m17/{NAMES[step]}-{suffix}.json'
        original=ROOT/report
        if original.exists():
            attempts=ROOT/'evidence/m17/attempts';attempts.mkdir(mode=0o700,exist_ok=True)
            stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
            copy=attempts/(original.stem+'-'+stamp+'.json');shutil.copyfile(original,copy);copy.chmod(0o600)
        argv=[str(PY),'-B','tools/m17/acceptance.py','--step',str(step),'--topology',topology,'--report',report]
        result=subprocess.run(argv,cwd=ROOT,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
        print(json.dumps({'step':step,'topology':topology,'exit':result.returncode}),flush=True)
        if result.returncode:return result.returncode
    return 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--topology',choices=['mac','linux-22008'],required=True);p.add_argument('--steps',nargs='+',type=int,default=[1,2,3,4,5]);a=p.parse_args()
    sys.exit(run(a.topology,a.steps))
