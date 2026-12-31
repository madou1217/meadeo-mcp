"""Twenty real overlapping native MCP lanes with unchanged product quotas."""
from concurrent.futures import ThreadPoolExecutor
import json, shlex, threading, time, uuid
from meadeo_mcp.server.state import open_home
from meadeo_mcp.server.admin import signed_admin_request
from meadeo_mcp.verify import NativeClient,read_bytes

SCOPES=['devices:read','calls:read','files:read','files:write','process:exec']

def configure(h):
 h.add_account('other',username='m10-other',client_id='m10-other',resource=h.base+'/mcp',scopes=SCOPES,tenant='m10-isolated')
 h.extra_policy['clients'].append({'id':'m10-other-control','resources':[{'uri':h.base+'/api/v1','scopes':['calls:read']}]})
 h.extra_policy['attachments'].append({'username':'m10-other','client_id':'m10-other-control'})

def run(h):
 result={'passed':False,'lanes':[],'unchangedQuotas':True,'simultaneouslyRunningProcessClaim':False};h.summary['concurrencyProgress']=result
 lanes=[]
 # Second real OAuth subject, its own paired Mac device and separately confirmed target.
 h.login('other','client',('--client-id','m10-other','--calls-read','--files-read','--files-write','--process-exec'),account_key='other')
 h.login('other-admin','admin',('--client-id','m10-other-control','--calls-read-only'),account_key='other')
 other=h.setup_device_for(h.live/'other',h.live/'other-agent',h.fixture/'other-ws',label='m10-other')
 other_home,other_ctx=h.context('other',client=h.live/'other',device=other['deviceId'],workspace=other['workspaceId'])
 result['otherSubject']={'context':other_ctx,'deviceId':other['deviceId'],'workspaceId':other['workspaceId']}
 def setup_lane(i):
  name='lane'+str(i).zfill(2);home,ctx=h.context(name)
  return {'lane':name,'home':home,'context':ctx,'marker':'M10_'+name+'_'+h.tag}
 with ThreadPoolExecutor(max_workers=4) as pool:lanes=list(pool.map(setup_lane,range(20)))
 result['contexts']=[{'lane':r['lane'],'context':r['context']} for r in lanes]

 barrier=threading.Barrier(20);start_barrier=threading.Barrier(20)
 def submit(lane):
  with open_home(lane['home'],'client') as opened:
   c=NativeClient(opened,h.base);c.discover();barrier.wait(timeout=30)
   target={'deviceId':h.device,'workspaceId':h.workspace}
   wrote=c.settle(c.call('write_file',{**target,'path':'same.txt','mode':'rewrite','content':lane['marker']+'\n'},key=uuid.uuid4().hex),timeout=80)
   value,digest,pages=read_bytes(c,target,'same.txt',length=8)
   assert value.decode()==lane['marker']+'\n'
   start_barrier.wait(timeout=100)
   code="import pathlib,time; print(pathlib.Path('same.txt').read_text().strip(),flush=True); time.sleep(6); print('DONE',flush=True)"
   started=c.call('start_process',{**target,'command':'python3 -u -c '+shlex.quote(code),'cwd':'.','timeout_ms':0,'run_timeout_ms':120000,'async':True},key=uuid.uuid4().hex)
   assert started.get('call_id') and not started.get('code')
   return {**lane,'write':wrote,'readback':value.decode(),'readPages':pages,'sha256':digest,'started':started,'requests':c.records}
 with ThreadPoolExecutor(max_workers=20) as pool:
  lanes=list(pool.map(submit,lanes))
 result['lanes']=[{k:v for k,v in r.items() if k!='home'} for r in lanes]
 ids=[r['started']['call_id'] for r in lanes];q=','.join('?' for _ in ids)
 sample=h.db_query("SELECT d.call_id,d.state,q.state queueState,mc.context_id,c.actor,c.device_id,d.workspace_id,NOT EXISTS(SELECT 1 FROM events e WHERE e.call_id=d.call_id AND e.type='process_final') noFinal FROM call_details d JOIN calls c USING(call_id) JOIN m16_calls mc USING(call_id) JOIN call_queue q USING(call_id) WHERE d.call_id IN ("+q+")",ids)
 result['overlap']={'observedAt':time.time(),'acceptedUnfinished':len(sample),'rows':sample,'queued':sum(r['queueState']=='queued' for r in sample),'startedOrRunning':sum(r['queueState']!='queued' for r in sample)}
 assert len(sample)==20 and all(r['noFinal']==1 and r['state'] not in ('failed','reconciling','unknown') for r in sample)
 assert len({r['actor'] for r in sample})==1 and len({r['context_id'] for r in sample})==20
 def reject_control(home,admin,cid,action):
  payload={'expectedRevision':1}
  if action=='correct':payload['request']={'tool':'start_process','arguments':{'command':'printf forbidden','cwd':'.'}}
  with open_home(home,'client') as host,open_home(admin,'admin') as ctl:
   status,data=signed_admin_request(ctl,h.base,'POST','/api/v1/calls/'+cid+'/'+action,payload,host_home=host,idempotency_key=uuid.uuid4().hex)
  assert status in (403,404), (status,data)
  return {'action':action,'httpStatus':status,'code':data.get('code') or data.get('error'),'passed':True}
 cross=[]
 for i,lane in enumerate(lanes):
  victim=lanes[(i+1)%20]['started']['call_id']
  with open_home(lane['home'],'client') as opened:
   c=NativeClient(opened,h.base);c.discover();denial=c.call('get_tool_result',{'call_id':victim},allow_error=True)
   assert denial.get('code') in ('call_not_found','resource_forbidden','not_found')
   lane['requests']+=c.records
  cross.append({'lane':lane['lane'],'victimCallId':victim,'resultDenied':denial,'controls':[reject_control(lane['home'],h.live/'admin',victim,action) for action in ('pause','cancel','correct')]})
 result['crossConversation']=cross
 with open_home(other_home,'client') as opened:
  c=NativeClient(opened,h.base);c.discover();denied=c.call('get_tool_result',{'call_id':ids[0]},allow_error=True)
  assert denied.get('code') in ('call_not_found','resource_forbidden','not_found')
  result['crossSubject']={'resultDenied':denied,'controls':[reject_control(other_home,h.live/'other-admin',ids[0],action) for action in ('pause','cancel','correct')],'requests':c.records}
 def finish(lane):
  with open_home(lane['home'],'client') as opened:
   c=NativeClient(opened,h.base);c.discover();cid=lane['started']['call_id'];target={'deviceId':h.device,'workspaceId':h.workspace}
   # Obtain the existing start/session receipt; this never submits another start.
   final=c.settle(lane['started'],process=True,timeout=120);sid=final['session_id']
   assert final['exit_code']==0 and final['group_gone'] is True
   page=c.settle(c.call('read_process_output',{**target,'session_id':sid,'stream':'stdout','mode':'bytes','offset':0,'length':512}))
   assert page['stdout']['data']==lane['marker']+'\nDONE\n'
   value,_,_=read_bytes(c,target,'same.txt',length=8);assert value.decode()==lane['marker']+'\n'
   own=c.call('get_tool_result',{'call_id':lane['write']['call_id']});assert own['state']=='succeeded'
   return {'lane':lane['lane'],'callId':cid,'sessionId':sid,'final':final,'continuation':'original call_id observed to terminal, then original context read its own file and result','stdout':page['stdout'],'readback':value.decode(),'ownWriteResult':own,'requests':c.records,'passed':True}
 with ThreadPoolExecutor(max_workers=20) as pool:result['continued']=list(pool.map(finish,lanes))
 dispatch=h.db_query("SELECT call_id,count(*) n FROM events WHERE type='dispatching' AND call_id IN ("+q+") GROUP BY call_id",ids)
 assert len(dispatch)==20 and all(r['n']==1 for r in dispatch)
 result['dispatchCounts']=dispatch
 final=h.db_query("SELECT call_id,state FROM call_queue WHERE state IN ('queued','active','dispatching')")
 result['remainingQueue']=final;assert not final
 result['passed']=True
 return result
