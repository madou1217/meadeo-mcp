"""Exception-only metadata for an owned M11 Mac origin; no behavior changes."""
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from meadeo_mcp.server import calls,m16
from meadeo_mcp.server.channels import Channels
from meadeo_mcp.server.oauth import Refusal
from meadeo_mcp.server.resources import canonical_tenant,service_key
from meadeo_mcp.cli import main

original=calls.read
def observed(db,service,actor,cid=None,**kw):
    try:return original(db,service,actor,cid,**kw)
    except Refusal:
        if cid:
            row=db.execute('SELECT c.actor,c.tenant,d.issuer,d.instance_id,d.workspace_id,d.workspace_revision FROM calls c JOIN call_details d USING(call_id) WHERE c.call_id=?',(cid,)).fetchone()
            ctx=kw.get('context')
            out=dict(event='m11.read_refusal_probe',callExists=row is not None,actorTenant=canonical_tenant(actor),serviceKey=service_key(service))
            if row:out.update(subjectMatches=row['actor']==actor.subject,tenantMatches=row['tenant']==canonical_tenant(actor),issuerMatches=row['issuer']==actor.issuer,workspace=row['workspace_id'],generation=row['workspace_revision'])
            if row and kw.get('blocked'):out['blocked']=kw['blocked'](row['workspace_id'],row['workspace_revision'])
            if ctx:out['callScope']=m16.call_scope(db,service,*ctx,actor,cid,management_read=kw.get('management',False))[0]
            print(json.dumps(out),file=sys.stderr,flush=True)
        raise
calls.read=observed
original_blocked=Channels.disclosure_blocked
def blocked(self,wid,generation):
    result=original_blocked(self,wid,generation)
    if result:print(json.dumps(dict(event='m11.disclosure_gate_probe',workspace=wid,generation=generation,rootHeld=(wid,generation) in self.root_holds,proofFence=(wid,generation) in self.proof_fences,checkingRoot=(wid,generation) in self.checking_roots)),file=sys.stderr,flush=True)
    return result
Channels.disclosure_blocked=blocked
raise SystemExit(main())
