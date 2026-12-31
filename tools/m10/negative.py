"""Live negative acceptance, separate from product tests."""
import json, time, uuid
from pathlib import Path
from meadeo_mcp.security import SafetyError
from meadeo_mcp.verify import NativeClient, diagnosis, tool_diagnostic, read_bytes
from meadeo_mcp.server.state import open_home
from tools.m16.harness import save_json

def run(h):
 home,ctx=h.context();rows=[];requests=[]
 h.summary["negativeMatrix"]=rows
 def attempt(label,fn,expect):
  try:
   value=fn(); diag=diagnosis(tool_diagnostic(value['code'])) if isinstance(value,dict) and value.get('code') else None
  except (SafetyError,OSError) as exc:diag=diagnosis(exc);value=None
  row={'scenario':label,'expectedCategory':expect,'operationStatus':diag['status'] if diag else 'unexpected_success','diagnostic':diag,'observed':value,'passed':bool(diag and diag['category']==expect)}
  rows.append(row);return row
 def cli(label,role=home,**opts):
  report=h.evidence/('negative-cli-'+label+'-'+h.tag+'.json')
  command=['verify','--url',opts.get('url',h.base),'--issuer',opts.get('issuer',h.issuer),'--node',opts.get('device',h.device),'--workspace',h.workspace,'--workdir',h.ws,'--report',report]
  if opts.get('discovery'):command+=['--discovery-only']
  proc=h.cli('negative-'+label,role,*command,ok=False,timeout=100)
  data=json.loads(report.read_text());assert proc.returncode!=0 and data['passed'] is False
  return {'scenario':label,'exit':proc.returncode,'status':data['status'],'diagnostic':data['diagnostic'],'requestCount':len(data['requests'])}
 with open_home(home,'client') as opened:
  c=NativeClient(opened,h.base);c.discover();target={'deviceId':h.device,'workspaceId':h.workspace}
  bad=NativeClient(opened,h.base,token='invalid-fixture-token')
  attempt('wrong_token',lambda:bad.exchange('tools/list',{}),'authentication_failed');requests+=bad.records
  secret=home/'private/oauth.json';original=json.loads(secret.read_text());changed={**original,'accessToken':'invalid-fixture-token','expiresAt':int(time.time())+300};save_json(secret,changed)
  bad_cli=cli('wrong-token');save_json(secret,original)
  attempt('unpaired_device',lambda:c.call('get_device_info',{'deviceId':str(uuid.uuid4())}),'target_unavailable')
  attempt('outside_workspace',lambda:c.call('read_file',{**target,'path':'../outside','offset':0,'length':8},validate=False),'permission_denied')
  attempt('legacy_node_id',lambda:c.call('read_file',{'node_id':h.device,'path':'seed.txt','start_line':1,'end_line':2},validate=False),'contract_mismatch')
  attempt('missing_capability',lambda:c.call('meadeo_missing_capability',{},validate=False),'capability_unimplemented')
  from meadeo_mcp import rpc,host_adapter
  msg,hdr=rpc.envelope('tools/list',{});msg['params']['_meta'][rpc.NAMESPACE+'protocolVersion']='2024-11-05';hdr['Mcp-Protocol-Version']='2024-11-05';body=rpc.encode_request(msg)
  hdr.update(host_adapter.sign_headers(opened,'POST','/mcp',body,origin=h.base))
  token=h.client_token(home)
  attempt('legacy_protocol',lambda:rpc.exchange(h.base,token,msg,hdr,5),'old_protocol')
  p=c.call('start_process',{**target,'command':'sleep 4','timeout_ms':100,'run_timeout_ms':1500},key=uuid.uuid4().hex)
  active=c.settle(p)
  sid=active['session_id']
  attempt('pending_final_confirmation',lambda:c.call('get_tool_result',{'call_id':p['call_id']}),'result_unconfirmed')
  attempt('execution_timeout',lambda:c.settle(p,process=True),'execution_failed')
  attempt('observation_timeout',lambda:c.exchange('tools/call',{'name':'get_tool_result','arguments':{'call_id':p['call_id']}},timeout=.00001),'observation_timeout')
  key=uuid.uuid4().hex;args={**target,'path':'idempotent.txt','mode':'rewrite','content':'once\n'}
  one=c.settle(c.call('write_file',args,key=key));two=c.settle(c.call('write_file',args,key=key))
  conflict=c.call('write_file',{**args,'content':'twice\n'},key=key,allow_error=True)
  value,_,_=read_bytes(c,target,'idempotent.txt')
  dispatch=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(one['call_id'],))[0]['n']
  idem={'scenario':'explicit_idempotency_replay','passed':one['call_id']==two['call_id'] and conflict.get('code')=='idempotency_conflict' and value==b'once\n' and dispatch==1,'first':one,'replay':two,'conflict':conflict,'dispatchCount':dispatch,'readback':value.decode(),'automaticWriteRetry':False};rows.append(idem)
  requests+=c.records
 # Natural expiry uses a real five-second access token, deliberately never refreshed.
 h.login('short','client',('--client-id','m10-short',))
 short=h.client_token(h.live/'short')
 with open_home(home,'client') as opened:
  c=NativeClient(opened,h.base,token=short);c.exchange('tools/list',{})
  time.sleep(6)
  attempt('naturally_expired_token',lambda:c.exchange('tools/list',{}),'authentication_failed');requests+=c.records
 # Limited real consent must be reported as permissions, not missing implementation.
 h.login('limited','client',())
 limited_cli=cli('scope-denied',h.live/'limited',discovery=True)
 assert limited_cli['diagnostic']['category']=='permission_denied'
 # Identity/issuer disagreement is rejected with zero signed/authenticated RPCs.
 identity_cli=cli('issuer-mismatch',issuer=h.base)
 assert identity_cli['requestCount']==0
 unknown_cli=cli('unpaired-device',device=str(uuid.uuid4()))
 h.stop(h.agent_proc)
 offline_cli=cli('offline-device')
 assert offline_cli['diagnostic']['category']=='target_unavailable'
 cli_rows=[bad_cli,limited_cli,identity_cli,unknown_cli,offline_cli]
 return {'passed':all(r['passed'] for r in rows),'matrix':rows,'cliFailures':cli_rows,'requests':requests,'context':ctx,'skipped':[],'businessFailureCount':len(rows)-1,'failureIsNotBusinessPass':True}
