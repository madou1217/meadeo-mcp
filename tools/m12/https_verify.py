"""Explicit trusted HTTPS acceptance, separate from the local-only doctor CLI."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

def verify(*,url,issuer,expected_build,expected_instance,home,device,workspace,workdir=None):
    from meadeo_mcp.oauth import safe_url,document,discovery
    from meadeo_mcp.oauth_client import discover_resource
    from meadeo_mcp.verify import NativeClient,exercise
    from meadeo_mcp.server.state import open_home
    from meadeo_mcp.server.config import build_info
    # Every check through here is anonymous. No role path is opened until the
    # explicit independent build/instance/issuer reference matches over TLS.
    assert safe_url(url,origin_only=True).startswith('https://') and safe_url(issuer,origin_only=True).startswith('https://') and url!=issuer
    ready=document(url+'/readyz');local=build_info()
    assert all(ready.get(k)==v for k,v in local.items()) and ready['buildSha']==expected_build
    assert ready['instanceId']==expected_instance and ready['service']=='meadeo-server'
    assert ready['ready'] is True and ready['live'] is True and ready['schemaVersion']==22
    found,resource=discover_resource(url,False);assert found==issuer and resource==url+'/mcp'
    metadata=discovery(issuer);assert metadata['issuer']==issuer and 'S256' in metadata['code_challenge_methods_supported']
    result=dict(passed=False,identity=ready,preflight='anonymous explicit HTTPS build/instance/issuer pin',
                localDoctorRestrictionUnchanged=True,scope='real HTTPS ingress to native Mac agent',realHardwareWebAuthnVerified=False)
    with open_home(Path(home),'client') as opened:
        client=NativeClient(opened,url);result['contract']=client.discover()
        result['workflow']=exercise(client,device,workspace,workdir)
        result['requests']=client.records
    result['passed']=True;return result

def main():
    p=argparse.ArgumentParser()
    for key in ('url','issuer','expected-build','expected-instance','home','device','workspace','report'):p.add_argument('--'+key,required=True)
    a=p.parse_args();out=Path(a.report)
    from tools.m12.run import save,redact
    try:r=verify(url=a.url,issuer=a.issuer,expected_build=a.expected_build,expected_instance=a.expected_instance,home=a.home,device=a.device,workspace=a.workspace)
    except Exception as exc:save(out,dict(passed=False,error=redact(str(exc))[:300]));return 1
    save(out,r);print(json.dumps(dict(passed=True,report=str(out))));return 0
if __name__=='__main__':raise SystemExit(main())
