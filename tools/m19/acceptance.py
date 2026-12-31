"""Real isolated M19 acceptance drivers (no tests/ or production changes)."""
from __future__ import annotations
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import select
import shutil
import signal
import socket
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from tools.m19.run import ROOT, E, PY, NODE, command, components, save, sha, redact
from tools.m10.acceptance import Stack as BaseStack
from tools.m16.harness import LiveHarness
from meadeo_mcp.server.state import open_home
from meadeo_mcp.transport import HttpMCP, structured


class Stack(BaseStack):
    def __init__(self, label):
        super().__init__('m19-'+label)
        renamed=ROOT/'runtime'/('m19-r2-'+label+'-'+self.tag)
        self.live.rename(renamed);self.live=renamed;self.agent_home=self.live/'agent'
        self.evidence=E
        self.summary['m19RunId']=json.loads((E/'matrix-baseline.json').read_text())['runId']
        self.requests=[]

    def start(self, label, argv, log, **kw):
        return LiveHarness.start(self, label, argv, log, **kw)

    def run(self, label, argv, *, env=None, cwd=ROOT, timeout=60, ok=True, inp=None, record=True):
        p=subprocess.run(list(map(str,argv)),cwd=cwd,env={**os.environ,**(env or {})},capture_output=True,
                         text=True,timeout=timeout,input=inp,start_new_session=inp is not None)
        row=dict(step=label,exit=p.returncode)
        if p.returncode:row['stderrExcerpt']=self.redact(p.stderr)[:300]
        if record or p.returncode:self.summary['steps'].append(row)
        if ok and p.returncode:raise RuntimeError(label+' exit '+str(p.returncode)+': '+self.redact(p.stderr)[:300])
        return p

    def observe(self, message, status, request_id):
        self.requests.append(dict(rpcId=message.get('id'),method=message['method'],
                                  tool=message.get('params',{}).get('name'),httpStatus=status,requestId=request_id))

    def events(self):
        rows=[]
        for log in self.live.glob('*.log'):
            for line in log.read_text(errors='replace').splitlines():
                try:r=json.loads(line)
                except ValueError:continue
                rows.append(dict(role=log.stem,**{k:r[k] for k in ('event','tool','requestId','call_id','messageId','deviceId','workspaceId','state','code','epoch') if k in r}))
        return rows


class Bridge:
    def __init__(self, h, home, url=None, timeout=5, worker_fault=False):
        self.argv=[PY,'-B','-m','meadeo_mcp','--home',str(home),'bridge','--url',url or h.base,'--timeout',str(timeout)]
        if worker_fault:
            code="from meadeo_mcp.transport import HttpMCP; original=HttpMCP.exchange\ndef exchange(self,message,**kw):\n if message['method']=='m19/internal-worker-fault': raise TypeError('PRIVATE_FAULT_DETAIL')\n return original(self,message,**kw)\nHttpMCP.exchange=exchange\nfrom meadeo_mcp.cli import main\nraise SystemExit(main())"
            self.argv=[PY,'-B','-c',code,*self.argv[4:]]
        self.p=subprocess.Popen(self.argv,cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.lines=[];self.stderr=[];self.q=queue.Queue()
        def read():
            for raw in self.p.stdout:
                self.lines.append(raw.decode());self.q.put(json.loads(raw))
        def errors():
            for raw in self.p.stderr:self.stderr.append(h.redact(raw.decode(errors='replace')))
        self.threads=[threading.Thread(target=read,daemon=True),threading.Thread(target=errors,daemon=True)]
        for t in self.threads:t.start()
    def send(self, v):
        self.p.stdin.write((json.dumps(v)+'\n').encode());self.p.stdin.flush()
    def request(self, i, method, params=None):
        self.send(dict(jsonrpc='2.0',id=i,method=method,params=params or {}))
        return self.receive(i)
    def receive(self, i, timeout=10):
        deadline=time.monotonic()+timeout
        while True:
            r=self.q.get(timeout=max(.01,deadline-time.monotonic()))
            if r.get('id')==i:return r
    def close(self, interrupt=False):
        if self.p.poll() is None:
            if interrupt:self.p.send_signal(signal.SIGINT)
            elif self.p.stdin and not self.p.stdin.closed:self.p.stdin.close()
        try:self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:self.p.kill();self.p.wait();raise
        for t in self.threads:t.join(timeout=2)
        for line in self.lines:
            r=json.loads(line);assert isinstance(r,dict) and r.get('jsonrpc')=='2.0'
            assert ('method' in r and 'id' not in r) or ('id' in r and ('result' in r)!=('error' in r))
            if 'error' in r:
                assert isinstance(r['error'],dict) and type(r['error'].get('code')) is int and isinstance(r['error'].get('message'),str)
        return dict(argv=self.argv,exit=self.p.returncode,stdoutLines=len(self.lines),
                    stdoutMessages=[json.loads(x) for x in self.lines],stderrExcerpt=''.join(self.stderr)[:300],
                    stderrTail=''.join(self.stderr)[-300:],
                    allStdoutLinesJSONRPC=True,pid=self.p.pid)


def step2():
    if (E/'bridge-stdio-check.json').exists():
        save(E/('bridge-attempt-'+str(time.time_ns())+'.json'),json.loads((E/'bridge-stdio-check.json').read_text()))
    h=Stack('bridge');report=dict(passed=False,components=components(),checks=[]);bridges=[]
    try:
        h.begin();home,ctx=h.context('bridge');report['context']=ctx
        b=Bridge(h,home);bridges.append(b)
        init=b.request('init','initialize',dict(protocolVersion='2025-11-25',capabilities={},clientInfo=dict(name='m19-bridge-check',version='1')))
        report['initialize']=init
        assert 'result' in init,init
        b.send(dict(jsonrpc='2.0',method='notifications/initialized'))
        report['tools']=b.request('list','tools/list')
        assert any(t['name']=='server_info' for t in report['tools']['result']['tools'])
        report['serverInfo']=b.request('info','tools/call',dict(name='server_info',arguments={}))
        assert structured(report['serverInfo']['result'])['buildSha']
        report['invalidParameters']=[]
        before=h.db_query('SELECT count(*) n FROM call_details')[0]['n']
        executes_before=sum(e.get('event')=='tool.execute' for e in h.events())
        for n,value in enumerate(([],{},7,None)):
            i='bad-name-'+str(n)
            r=b.request(i,'tools/call',dict(name=value,arguments={}))
            assert r.get('id')==i and r['error']['code']==-32602,r
            report['invalidParameters'].append(dict(case='name-'+type(value).__name__,reply=r))
        for n,value in enumerate(([],7,None,'invalid')):
            i='bad-arguments-'+str(n)
            r=b.request(i,'tools/call',dict(name='server_info',arguments=value))
            assert r.get('id')==i and r['error']['code']==-32602,r
            report['invalidParameters'].append(dict(case='arguments-'+type(value).__name__,reply=r))
        after=h.db_query('SELECT count(*) n FROM call_details')[0]['n']
        executes_after=sum(e.get('event')=='tool.execute' for e in h.events())
        assert before==after and executes_before==executes_after
        report['invalidParametersZeroDurableCalls']=dict(before=before,after=after,toolExecutionsBefore=executes_before,toolExecutionsAfter=executes_after)
        report['followingValidRequest']=b.request('after-invalid','tools/call',dict(name='server_info',arguments={}))
        assert 'result' in report['followingValidRequest']
        b.p.stdin.write(b'{broken\n');b.p.stdin.flush();assert b.receive(None)['error']['code']==-32700
        b.send([]);assert b.receive(None)['error']['code']==-32600
        report['realServer']=b.close();bridges.remove(b)
        b=Bridge(h,home);bridges.append(b)
        report['unknown']=b.request('unknown','m19/unknown');assert report['unknown']['error']['code']==-32601
        report['modernUnknown']=b.close();bridges.remove(b)
        b=Bridge(h,home,worker_fault=True);bridges.append(b)
        r=b.request('internal-fault','m19/internal-worker-fault')
        assert r['error']==dict(code=-32603,message='Internal bridge error')
        assert 'result' in b.request('after-fault','tools/call',dict(name='server_info',arguments={}))
        proc=b.close();bridges.remove(b)
        assert 'PRIVATE_FAULT_DETAIL' not in json.dumps([proc['stdoutMessages'],proc['stderrExcerpt'],proc['stderrTail']])
        report['controlledWorkerFault']=dict(kind='explicit worker exception injection, NOT self-server result',reply=r,process=proc)
        report['events']=h.events()
        h.stop(h.server_proc)
        report['controlledUpstream']=fixture_checks(h)
        report['passed']=True
    except BaseException as ex:
        report['error']=h.redact(type(ex).__name__+': '+str(ex))[:1000];h.summary['error']=report['error'];raise
    finally:
        report['unfinishedBridges']=[b.close() for b in bridges]
        h.close();report['run']=h.summary
        save(E/'bridge-stdio-check.json',report)
    print(json.dumps(dict(passed=report['passed'],report='evidence/m19/bridge-stdio-check.json')))


def fixture_checks(h):
    """Exercise transport faults on an explicitly labelled, local HTTP fixture.

    Reuse only this run's stopped server port so the private OAuth client's
    origin binding stays intact. No fake result is attributed to the server.
    """
    seen=[];signals={};signal_lock=threading.Lock()
    def events(i):
        with signal_lock:return signals.setdefault(i,(threading.Event(),threading.Event()))
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass
        def do_POST(self):
            if self.path!='/mcp':
                self.send_response(503);self.send_header('Content-Length','0');self.send_header('Connection','close');self.end_headers();self.close_connection=True;return
            raw=self.rfile.read(int(self.headers['Content-Length']));m=json.loads(raw);method=m['method'];i=m.get('id')
            entered,disconnected=events(i)
            seen.append(dict(method=method,rpcId=i))
            if method=='m19/slow' or method.startswith('m19/read-'):
                is_sse=method.endswith('sse');drip='drip' in method;post_headers=method!='m19/slow'
                if post_headers:
                    self.send_response(200)
                    self.send_header('Content-Type','text/event-stream' if is_sse else 'application/json')
                    self.send_header('Connection','close');self.end_headers();self.wfile.flush();self.close_connection=True
                entered.set();end=time.monotonic()+8
                while time.monotonic()<end:
                    ready,_,_=select.select([self.connection],[],[],.04)
                    if ready:
                        try:closed=not self.connection.recv(1,socket.MSG_PEEK)
                        except (ConnectionResetError,OSError):closed=True
                        if closed:disconnected.set();return
                    if drip:
                        try:self.wfile.write(b': keepalive\n\n' if is_sse else b' ');self.wfile.flush()
                        except (BrokenPipeError,ConnectionResetError):disconnected.set();return
                return
            reply=dict(jsonrpc='2.0',id=i)
            status=400 if method=='m19/error' else 200
            if method=='m19/error':reply['error']=dict(code=-32042,message='Controlled upstream error',data=dict(fixture=True))
            elif method=='m19/malformed-error':reply['error']=['malformed upstream error']
            elif method=='m19/tool-error':reply['result']=dict(isError=True,content=[dict(type='text',text='fixture tool error')])
            else:reply['result']={}
            body=json.dumps(reply).encode()
            if method=='m19/oversize':body=b'x'*(8*1024*1024+10)
            self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers()
            try:self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError):pass
    server=ThreadingHTTPServer(('127.0.0.1',int(h.base.rsplit(':',1)[1])),Handler)
    server.daemon_threads=True;t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    checks=[];active=[]
    try:
        b=Bridge(h,h.live/'client',timeout=.5);active.append(b)
        r=b.request('upstream-error','m19/error');assert r['error']['code']==-32042
        checks.append(dict(case='upstream-error',expected=-32042,actual=r,status='passed'))
        r=b.request('tool-error','m19/tool-error');assert r['result']['isError']
        checks.append(dict(case='tool-isError',actual=r,status='passed'))
        r=b.request('malformed','m19/malformed-error');assert r['error']['code']==-32001 and 'Invalid upstream' in r['error']['message']
        checks.append(dict(case='malformed-upstream-error',actual=r,status='passed'))
        r=b.request('large','m19/oversize');assert r['error']['code']==-32001 and 'size limit' in r['error']['message']
        checks.append(dict(case='response-size-limit',actual=r,status='passed'))
        checks.append(dict(case='fault-fixture-stdio',process=b.close()));active.remove(b)
        methods=('m19/slow','m19/read-stall-json','m19/read-stall-sse','m19/read-drip-json','m19/read-drip-sse')
        for method in methods:
            for mode in ('timeout','notification','stdin-eof','SIGINT'):
                i=method+'-'+mode;entered,disconnected=events(i)
                b=Bridge(h,h.live/'client',timeout=.5 if mode=='timeout' else 10);active.append(b)
                b.send(dict(jsonrpc='2.0',id=i,method=method,params={}))
                assert entered.wait(5),(method,mode,'fixture not entered')
                before=time.monotonic()
                if mode=='timeout':
                    r=b.receive(i,timeout=2);assert r['error']['code']==-32001 and 'timed out' in r['error']['message'],r
                    proc=b.close()
                elif mode=='notification':
                    b.send(dict(jsonrpc='2.0',method='notifications/cancelled',params=dict(requestId=i,reason='M19 acceptance')))
                    r=b.receive(i,timeout=2);assert r['error']['code']==-32800,r
                    proc=b.close()
                else:proc=b.close(interrupt=mode=='SIGINT')
                elapsed=time.monotonic()-before
                assert disconnected.wait(2) and elapsed<2,(method,mode,elapsed)
                assert proc['exit']==(130 if mode=='SIGINT' else 0),proc
                terminal=[m for m in proc['stdoutMessages'] if m.get('id')==i]
                assert len(terminal)==1 and terminal[0]['error']['code']==(-32001 if mode=='timeout' else -32800),terminal
                checks.append(dict(case=method+' / '+mode,responseConnectionClose=method!='m19/slow',
                                   readingAfterHeaders=method!='m19/slow',timeoutSeconds=.5 if mode=='timeout' else 10,
                                   elapsedSeconds=elapsed,requiredWithinSeconds=2,upstreamSocketClosed=True,
                                   terminalResponseCount=len(terminal),workerProcessExited=True,process=proc,status='passed'))
                active.remove(b)
        # Inspect in-process exchange registration as well as subprocess exits.
        with open_home(h.live/'client','client') as opened:
            for mode in ('deadline','cancel','close'):
                c=HttpMCP(h.base,home=opened,timeout=.5 if mode=='deadline' else 10)
                i='direct-'+mode;entered,disconnected=events(i);result=[]
                def exchange():
                    try:c.exchange(dict(jsonrpc='2.0',id=i,method='m19/read-stall-json',params={}))
                    except Exception as exc:result.append(dict(type=type(exc).__name__,message=str(exc)))
                worker=threading.Thread(target=exchange);worker.start();assert entered.wait(5)
                before=time.monotonic()
                if mode=='cancel':c.cancel(i)
                if mode=='close':c.close()
                worker.join(timeout=2);elapsed=time.monotonic()-before
                assert not worker.is_alive() and not c._active and disconnected.wait(2) and elapsed<2
                checks.append(dict(case='direct-active-handle-'+mode,elapsedSeconds=elapsed,activeHandles=0,workerAlive=False,
                                   upstreamSocketClosed=True,result=result,status='passed'))
                c.close()
            # Pause the real connection just before the exchange can publish
            # its socket. close() must interrupt it without a reconnect/send.
            import http.client
            original=http.client.HTTPConnection
            connected,release=threading.Event(),threading.Event()
            class PausedConnection(original):
                def connect(self):
                    super().connect();connected.set();release.wait(2)
            http.client.HTTPConnection=PausedConnection
            try:
                c=HttpMCP(h.base,home=opened,timeout=10);result=[]
                i='direct-connect-cancel-race'
                worker=threading.Thread(target=exchange);before_seen=len(seen)
                worker.start();assert connected.wait(2)
                before=time.monotonic();c.close();release.set();worker.join(timeout=2)
                assert not worker.is_alive() and not c._active and len(seen)==before_seen
                checks.append(dict(case='connect-close-before-socket-publication',kind='controlled connection scheduling around a real socket',
                                   elapsedSeconds=time.monotonic()-before,activeHandles=0,workerAlive=False,
                                   requestsSent=0,noReconnect=True,result=result,status='passed'))
            finally:
                release.set();http.client.HTTPConnection=original;c.close()
            from meadeo_mcp.transport import _HTTPExchange
            original_close=_HTTPExchange.close
            def failing_close(exchange):
                original_close(exchange)
                raise OSError('controlled cleanup failure')
            _HTTPExchange.close=failing_close
            try:
                c=HttpMCP(h.base,home=opened,timeout=2);caught=False
                try:c.exchange(dict(jsonrpc='2.0',id='direct-cleanup-fault',method='m19/error',params={}))
                except OSError:caught=True
                assert caught and not c._active
                checks.append(dict(case='cleanup-failure-always-unregisters',kind='controlled resource-close exception injection',
                                   exceptionObserved=True,activeHandles=0,status='passed'))
            finally:_HTTPExchange.close=original_close;c.close()
        return dict(kind='controlled-local-fault-fixture; NOT self-server conformance',checks=checks,requests=seen)
    finally:
        for b in active:b.close()
        server.shutdown();server.server_close();t.join(timeout=2)


def inspector(h, mode, home):
    baseline=json.loads((E/'matrix-baseline.json').read_text());entry=baseline['inspector']['entry']
    if mode=='http':
        config=dict(type='streamable-http',url=h.base+'/mcp',headers={'Authorization':'Bearer '+h.client_token(home)})
    else:
        config=dict(type='stdio',command=PY,args=['-B','-m','meadeo_mcp','--home',str(home),'bridge','--url',h.base],cwd=str(ROOT))
    path=h.live/('inspector-'+mode+'.json');save(path,dict(mcpServers=dict(m19=config)))
    rows=[]
    for method,extra in [('tools/list',[]),('tools/call',['--tool-name','server_info'])]:
        argv=[NODE,entry,'--cli','--config',str(path),'--server','m19','--stored-auth-only','--quiet',
              '--protocol-era','modern','--method',method,*extra]
        p=h.run('inspector-cli-'+mode+'-'+method,argv,ok=False,timeout=40,env={
            'MCP_CLIENT_CONFIG_PATH':str(h.live/'inspector-client.json'),
            'MCP_OAUTH_STATE_PATH':str(h.live/'inspector-oauth.json'),
            'XDG_CONFIG_HOME':str(h.live/'xdg'),'MCP_CATALOG_PATH':str(h.live/'catalog.json')})
        row=dict(argv=argv,exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300])
        try:row['result']=json.loads(p.stdout)
        except ValueError:row['stdoutExcerpt']=h.redact(p.stdout)[:300]
        rows.append(row)
    return dict(driver='official Inspector CLI',version=baseline['inspector']['version'],commands=rows,
                passed=all(r['exit']==0 for r in rows),coverage='modern server/discover negotiation (not legacy initialize), tools/list, server_info; private signed device calls use official SDK separately')


def step3():
    h=Stack('inspector');reports={};report=dict(passed=False)
    try:
        h.begin();marker='M19_'+os.urandom(10).hex();data=('M19 字节读取 '+marker+'\n').encode()
        (h.ws/'shared/m19.txt').write_bytes(data)
        baseline=json.loads((E/'matrix-baseline.json').read_text())
        install=str(Path(baseline['inspector']['packagePath']).parents[2])
        for mode in ('http','stdio'):
            home,ctx=h.context('inspector-'+mode)
            r=dict(passed=False,runId=baseline['runId'],components=components(),context=ctx,deviceId=h.device,workspaceId=h.workspace)
            reports[mode]=r
            r['inspectorCLI']=inspector(h,mode,home)
            private=h.live/('sdk-'+mode+'.json');output=h.live/('sdk-'+mode+'-result.json')
            cfg=dict(install=install,mode=mode,python=PY,root=str(ROOT),base=h.base,home=str(home),device=h.device,workspace=h.workspace,
                     fileSha256=hashlib.sha256(data).hexdigest(),marker=marker,command='printf '+shlex.quote(marker+'\n'),output=str(output))
            save(private,cfg)
            argv=[NODE,ROOT/'tools/m19/sdk-driver.mjs',private]
            p=h.run('official-sdk-'+mode,argv,ok=False,timeout=100)
            r['sdkCommand']=dict(argv=list(map(str,argv)),exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300])
            if output.exists():r['sdk']=json.loads(output.read_text())
            assert p.returncode==0 and r.get('sdk',{}).get('passed'),r
            assert r['inspectorCLI']['passed'],r['inspectorCLI']
            ids={c['payload'].get('call_id') for c in r['sdk']['calls'] if c['payload'].get('call_id')}
            r['durableCalls']=h.db_query('SELECT c.call_id,d.request_id,d.rpc_id,d.tool,d.state,c.device_id,d.workspace_id FROM calls c JOIN call_details d USING(call_id) WHERE c.call_id IN ('+','.join('?' for _ in ids)+')',tuple(ids))
            r['auditEvents']=[e for e in h.events() if e.get('call_id') in ids]
            assert r['durableCalls'] and all(c['device_id']==h.device for c in r['durableCalls'])
            r['passed']=True
        a,b=reports['http']['sdk'],reports['stdio']['sdk']
        assert a['file']['sha256']==b['file']['sha256'] and a['process']['output']==b['process']['output']
        assert a['tools']==b['tools'] and a['build']['buildSha']==b['build']['buildSha']
        report=dict(passed=True,sameFileSha256=a['file']['sha256'],sameProcessOutputSha256=a['process']['outputSha256'],sameToolList=True,
                    independentContextIds=[reports[m]['context']['contextId'] for m in ('http','stdio')])
        assert len(set(report['independentContextIds']))==2
    except BaseException as ex:
        h.summary['error']=h.redact(type(ex).__name__+': '+str(ex))[:1000];report['error']=h.summary['error'];raise
    finally:
        h.close()
        for mode,r in reports.items():
            r['run']=h.summary;r['crossPathComparison']=report
            dest=E/('inspector-'+mode+'.json')
            if dest.exists():save(E/('inspector-'+mode+'-attempt-'+str(time.time_ns())+'.json'),json.loads(dest.read_text()))
            save(dest,r)
    print(json.dumps(dict(passed=report['passed'],reports=['inspector-http.json','inspector-stdio.json'])))


def step4():
    h=Stack('codex');report=dict(passed=False,cliVerified=False,components=components())
    chome=Path(tempfile.mkdtemp(prefix='m19-codex-',dir='/tmp'));proc=None
    try:
        h.begin();token=h.client_token(h.live/'client')
        config='model = "gpt-6.1-sol"\nmodel_reasoning_effort = "high"\nservice_tier = "default"\napproval_policy = "never"\n'
        config+='[mcp_servers.m19]\nurl = '+json.dumps(h.base+'/mcp')+'\nbearer_token_env_var = "M19_MCP_TOKEN"\nstartup_timeout_sec = 15\ntool_timeout_sec = 20\n'
        config+='enabled_tools = ["server_info"]\n'
        (chome/'config.toml').write_text(config);(chome/'config.toml').chmod(0o600)
        p,row=command(['codex','--version']);report['clientVersion']=p.stdout.strip()
        p,row=command(['codex','exec','--help']);report['help']=dict(**row,stdout=redact(p.stdout))
        prompt='Use only the m19 MCP server. Call its server_info tool exactly once with {} arguments. Do not use shell, files, network tools, or any other tool. Return only the public buildSha from the actual tool result. If MCP is unavailable, report that failure; do not simulate a result.'
        argv=['codex','exec','--ephemeral','--no-subagents','--json','--sandbox','read-only','--model','gpt-6.1-sol',
              '--skip-git-repo-check','-C',str(chome),prompt]
        report['command']=argv;report['CODEX_HOME']=str(chome)
        report['authMethod']='Inherited official OPENAI_API_KEY environment from dispatched session; no login/account/provider change'
        report['requestedIdentity']=dict(model='gpt-6.1-sol',reasoningEffort='high',serviceTier='default',accountRef='acct_c016fd7eee0f64163068')
        env={**os.environ,'CODEX_HOME':str(chome),'CODEX_SQLITE_HOME':str(chome/'sqlite'),'M19_MCP_TOKEN':token}
        proc=subprocess.Popen(argv,cwd=chome,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        try:out,err=proc.communicate(timeout=100)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid,signal.SIGTERM)
            try:out,err=proc.communicate(timeout=8)
            except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);out,err=proc.communicate()
            report['timedOut']=True
        report['exit']=proc.returncode
        clean=lambda s:h.redact(s.replace(token,'<redacted>').replace(os.environ.get('OPENAI_API_KEY','\0'),'<redacted>'))
        report['stderrExcerpt']=clean(err)[:300];report['stderrTail']=clean(err)[-300:]
        events=[]
        for line in out.splitlines():
            try:
                e=json.loads(clean(line))
                if (e.get('type') in ('thread.started','turn.started','turn.completed','turn.failed','error')
                        or e.get('item',{}).get('type') in ('mcp_tool_call','agent_message','error')):
                    events.append(e)
            except ValueError:pass
        report['nativeClientEvents']=events
        actual=[]
        for event in events:
            item=event.get('item',{})
            if item.get('type')=='mcp_tool_call':actual.append(item)
        report['mcpToolEvents']=actual
        server=[e for e in h.events() if e.get('event')=='tool.execute' and e.get('tool')=='server_info']
        report['serverAudit']=server
        completed=[r for r in actual if r.get('status')=='completed' and r.get('tool')=='server_info']
        report['cliVerified']=proc.returncode==0 and bool(completed) and len(server)==1
        if report['cliVerified']:
            report['actualImplementation']='codex CLI'
            report['association']=dict(clientInvocationId=completed[0].get('id'),requestId=server[0]['requestId'],tool='server_info',
                                       arguments=completed[0].get('arguments'),durableCallId=None,
                                       reason='server_info is public local information and does not create a durable device call')
        else:
            # The task expressly permits this fallback; it is never labelled CLI success.
            baseline=json.loads((E/'matrix-baseline.json').read_text())
            private=h.live/'codex-sdk.json';output=h.live/'codex-sdk-result.json'
            save(private,dict(install=str(Path(baseline['inspector']['packagePath']).parents[2]),base=h.base,output=str(output)))
            argv=[NODE,ROOT/'tools/m19/sdk-server-info.mjs',private]
            p=h.run('authorized-session-official-sdk',argv,env={'M19_MCP_TOKEN':token},timeout=45,ok=False)
            report['fallback']=json.loads(output.read_text())
            report['fallback']['exit']=p.returncode
            report['fallback']['stderrExcerpt']=clean(p.stderr)[:300]
            assert p.returncode==0 and report['fallback']['passed']
            audits=[e for e in h.events() if e.get('event')=='tool.execute' and e.get('tool')=='server_info']
            requests=[r for r in report['fallback']['requests'] if r.get('tool')=='server_info']
            assert len(requests)==1 and requests[0]['arguments']=={}
            assert any(e.get('requestId')==requests[0]['requestId'] for e in audits)
            assert report['fallback']['result']['structuredContent']['buildSha']==h.summary['build']['buildSha']
            report['fallback']['serverAudit']=audits
            report['actualImplementation']='authorized-session official SDK; Codex CLI not_verified'
        report['passed']=report['cliVerified'] or bool(report.get('fallback'))
    except BaseException as ex:
        h.summary['error']=h.redact(type(ex).__name__+': '+str(ex))[:1000];report['error']=h.summary['error'];raise
    finally:
        if proc and proc.poll() is None:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=8)
        h.close();shutil.rmtree(chome);report['codexHomeRemoved']=not chome.exists();report['run']=h.summary
        dest=E/'codex-client-call.json'
        if dest.exists():save(E/('codex-attempt-'+str(time.time_ns())+'.json'),json.loads(dest.read_text()))
        save(dest,report)
    print(json.dumps(dict(passed=report['passed'],cliVerified=report['cliVerified'],report='evidence/m19/codex-client-call.json')))


def revalidate_codex_sdk(h):
    """Recheck the permitted fallback whenever final product sources change."""
    baseline=json.loads((E/'matrix-baseline.json').read_text());private=h.live/'codex-sdk-final.json';output=h.live/'codex-sdk-final-result.json'
    save(private,dict(install=str(Path(baseline['inspector']['packagePath']).parents[2]),base=h.base,output=str(output)))
    argv=[NODE,ROOT/'tools/m19/sdk-server-info.mjs',private]
    p=h.run('final-codex-session-official-sdk',argv,env={'M19_MCP_TOKEN':h.client_token(h.live/'client')},timeout=45,ok=False)
    result=json.loads(output.read_text());assert p.returncode==0 and result['passed']
    assert result['result']['structuredContent']['buildSha']==h.summary['build']['buildSha']
    report=json.loads((E/'codex-client-call.json').read_text())
    report['finalRevalidation']=dict(components=components(),exit=p.returncode,stderrExcerpt=h.redact(p.stderr)[:300],
                                     actualDriver='official SDK; CLI remains not_verified',sdk=result,runEvidence='evidence/m19/protocol-boundaries.json',
                                     reason='Bridge protocol validation changed product build digest; final server was restarted and the permitted fallback was rerun.')
    save(E/'codex-client-call.json',report)
    return dict(passed=True,buildSha=result['result']['structuredContent']['buildSha'],requests=result['requests'])


def step5():
    from tools.m19.boundaries import run
    from tools.m19.closure import finalize
    run();finalize()
