"""Real M9 revision and observer reconnect acceptance over native product interfaces."""
from contextlib import closing
import json, shlex, time, uuid
from urllib.parse import urlsplit
from meadeo_mcp.server.state import open_home
from meadeo_mcp.verify import NativeClient, read_bytes
from tools.m16.harness import save_json

def until(fn,label,seconds=40):
 end=time.monotonic()+seconds
 while time.monotonic()<end:
  value=fn()
  if value:return value
  time.sleep(.1)
 raise RuntimeError('Observation deadline: '+label)

def run(h):
 home,ctx=h.context();result={'passed':False,'context':ctx,'controls':[]};h.summary['controlProgress']=result
 target={'deviceId':h.device,'workspaceId':h.workspace}
 def view(cid):return h.admin_request('GET','/api/v1/calls/'+cid)
 def ctl(action,cid,rev,request=None):
  args=['ctl','--url',h.base,'calls',action,'--id',cid,'--expected-revision',str(rev),'--idempotency-key',uuid.uuid4().hex,'--host-home',home,'--timeout','40']
  if request:
   path=h.live/'correction.json';save_json(path,request);args+=['--request-file',path]
  p=h.cli('m9-'+action,h.live/'admin',*args,ok=False,timeout=50)
  row={'action':action,'exit':p.returncode}
  if p.returncode==0:row['receipt']=json.loads(p.stdout)
  result['controls'].append(row);assert p.returncode==0,row
  return row['receipt']['control']
 with open_home(home,'client') as opened:
  c=NativeClient(opened,h.base);c.discover()
  code="import pathlib,sys,time; pathlib.Path('prefix.txt').write_text('PREFIX_ONCE\\n'); print('PREFIX_ONCE',flush=True); line=sys.stdin.readline(); pathlib.Path('suffix.txt').write_text(line); print('SUFFIX:'+line.strip(),flush=True); time.sleep(2); print('FINAL',flush=True)"
  command='python3 -u -c '+shlex.quote(code)
  started=c.call('start_process',{**target,'command':command,'timeout_ms':100,'run_timeout_ms':90000},key=uuid.uuid4().hex)
  cid=started['call_id'];result['callId']=cid;result['started']=started;result['command']=command
  def with_session():
   value=c.call('get_tool_result',{'call_id':cid},allow_error=True);nested=value.get('result') or {}
   return {**value,**nested} if value.get('session_id') or nested.get('session_id') else None
  active=until(with_session,'process session');sid=active['session_id'];result['sessionId']=sid
  before,digest,_=read_bytes(c,target,'prefix.txt');assert before==b'PREFIX_ONCE\n'
  result['prefixBeforeSha256']=digest
  pause=ctl('pause',cid,1);assert pause['state']=='confirmed'
  paused_view=view(cid);result['paused']=paused_view
  def output():return c.call('read_process_output',{**target,'session_id':sid,'stream':'stdout','mode':'bytes','offset':0,'length':512})
  a=output();time.sleep(.4);b=output();assert a['stdout']['data']==b['stdout']['data']
  result['pausedOutputStable']={'first':a,'second':b}
  tail=c.call('interact_with_process',{**target,'session_id':sid,'input':'OLD_SUFFIX\n','timeout_ms':100},key=uuid.uuid4().hex)
  result['unsentTail']=tail;assert tail['state']=='queued'
  corrected=ctl('correct',cid,1,{'tool':'interact_with_process','arguments':{'session_id':sid,'input':'CORRECTED_SUFFIX\n','timeout_ms':100}})
  revision=corrected['newRevision'];assert revision==2
  bound=until(lambda:(lambda v:v if v.get('m9',{}).get('currentRevision')==2 else None)(view(cid)),'revision bound')
  result['bound']=bound
  resumed=ctl('resume',cid,revision);assert resumed['state']=='confirmed'
  # Close an actual HTTP SSE stream after receiving one identified call event.
  from meadeo_mcp.oauth import connection
  token=h.client_token(h.live/'admin','admin');url=urlsplit(h.base);route='/api/v1/calls/'+cid+'/events?after=0&limit=100'
  with closing(connection(url,10)) as conn:
   conn.request('GET',route,headers={'Authorization':'Bearer '+token,'Accept':'text/event-stream'})
   response=conn.getresponse();assert response.status==200
   data=[];seq=None
   while True:
    line=response.readline(262144).decode().strip()
    if line.startswith('id:'):seq=int(line[3:].strip())
    if line.startswith('data:'):data.append(line[5:].strip())
    if not line and seq is not None and data:break
   event=json.loads('\n'.join(data));response.close()
  result['observerDisconnect']={'transport':'real-http-sse','lastSeq':seq,'event':event,'closed':True,'deviceDisconnected':False}
  final=c.settle(c.call('get_tool_result',{'call_id':cid},allow_error=True),process=True,timeout=30);result['final']=final
  after,digest2,_=read_bytes(c,target,'prefix.txt');suffix,_,_=read_bytes(c,target,'suffix.txt')
  result['prefixAfterSha256']=digest2;result['suffix']=suffix.decode()
  assert before==after and digest==digest2 and suffix==b'CORRECTED_SUFFIX\n'
  output_final=output();result['outputFinal']=output_final
  assert output_final['stdout']['data'].count('PREFIX_ONCE')==1 and 'OLD_SUFFIX' not in output_final['stdout']['data'] and 'FINAL' in output_final['stdout']['data']
  first=h.admin_request('GET',route)
  more=h.admin_request('GET','/api/v1/calls/'+cid+'/events?after='+str(seq)+'&limit=100')
  assert first['events'][0]==event
  assert [x['seq'] for x in more['events']]==list(range(seq+1,more['latestSeq']+1))
  result['reconnect']={'after':seq,'page':more,'originalHistory':first,'prefixReplayIdentical':True}
  root=view(cid);result['adminFinal']=root
  assert root['deviceId']==h.device and root['workspaceId']==h.workspace
  counts=h.db_query("SELECT call_id,count(*) n FROM events WHERE call_id IN (?,?) AND type='dispatching' GROUP BY call_id",(cid,corrected['newCallId']))
  result['dispatchCounts']=counts;assert all(row['n']==1 for row in counts) and len(counts)==2
  result['requests']=c.records;result['passed']=True
 return result
