"""Operator-only ingress render/apply/rollback. Do never invokes write actions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]

def sha(data):return hashlib.sha256(data).hexdigest()
def private(path,data):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def replace(path,data,mode):
    stage=path.parent/('.m12-ingress-'+secrets.token_hex(8))
    try:
        private(stage,data);stage.chmod(mode);os.replace(stage,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);os.fsync(fd);os.close(fd)
    finally:
        if stage.exists():stage.unlink()
def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('render','apply','rollback'))
    p.add_argument('--production-config',required=True,type=Path);p.add_argument('--private-dir',required=True,type=Path)
    p.add_argument('--ca-file',type=Path);p.add_argument('--approval-record')
    a=p.parse_args();cfg=a.production_config.absolute();dest=a.private_dir.absolute()
    assert not cfg.is_symlink() and cfg.is_file()
    # No symlink or other-writable ancestor is accepted for the private pack.
    for q in [dest.parent,*dest.parent.parents]:
        s=q.lstat();assert stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022
    if a.action=='render':
        assert a.ca_file and a.ca_file.is_file() and not a.ca_file.is_symlink()
        assert not dest.exists();dest.mkdir(mode=0o700)
        source=cfg.read_bytes();data=json.loads((ROOT/'evidence/m12/ingress-dryrun.json').read_text())
        assert sha(source)==data['configuration']['productionSha256'],'Production baseline changed; review a new diff'
        old=source.decode();values={}
        for line in old.splitlines():
            for key,var in [('tunnel:','TUNNEL_UUID'),('credentials-file:','TUNNEL_CREDENTIALS_FILE')]:
                if line.startswith(key):values[var]=line.split(':',1)[1].strip()
        values['MEADEO_CA_FILE']=str(a.ca_file.absolute());assert len(values)==3
        for n in ('candidate','rollback'):
            text=(ROOT/f'evidence/m12/ingress-{n}.yml.template').read_text()
            for key,value in values.items():text=text.replace('${'+key+'}',value)
            assert '${' not in text
            private(dest/(n+'.yml'),text.encode())
            subprocess.run(['/opt/homebrew/bin/cloudflared','--config',str(dest/(n+'.yml')),'tunnel','ingress','validate'],check=True)
        assert (dest/'rollback.yml').read_bytes()==source
        private(dest/'original.yml',source)
        receipt=dict(originalSha256=sha(source),candidateSha256=sha((dest/'candidate.yml').read_bytes()),
                     originalMode=stat.S_IMODE(cfg.stat().st_mode),productionConfig=str(cfg),state='rendered-not-applied')
        private(dest/'receipt.json',(json.dumps(receipt,indent=2)+'\n').encode())
    else:
        assert a.approval_record and a.approval_record.strip(),'Explicit human approval record required'
        assert stat.S_IMODE(dest.stat().st_mode)==0o700
        receipt=json.loads((dest/'receipt.json').read_text());assert receipt['productionConfig']==str(cfg)
        original=(dest/'original.yml').read_bytes();candidate=(dest/'candidate.yml').read_bytes()
        assert sha(original)==receipt['originalSha256'] and sha(candidate)==receipt['candidateSha256']
        if a.action=='apply':
            assert sha(cfg.read_bytes())==receipt['originalSha256'],'Baseline changed'
            subprocess.run(['/opt/homebrew/bin/cloudflared','--config',str(dest/'candidate.yml'),'tunnel','ingress','validate'],check=True)
            replace(cfg,candidate,receipt['originalMode'])
        else:
            assert sha(cfg.read_bytes())==receipt['candidateSha256'],'Candidate changed; preserve current bytes and review'
            replace(cfg,original,receipt['originalMode'])
    print(json.dumps(dict(action=a.action,configChanged=a.action!='render',serviceManagerInvoked=False)))
if __name__=='__main__':main()
