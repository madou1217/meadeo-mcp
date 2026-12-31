"""Protocol acceptance against a real isolated server and Mac device."""
from __future__ import annotations
import base64
import hashlib
import http.client
import json
import os
import shlex
import socket
import time
from urllib.parse import urlsplit
from tools.m19.run import E, save, components
from tools.m19.acceptance import Stack, revalidate_codex_sdk
from meadeo_mcp import rpc
from meadeo_mcp.transport import HttpMCP, structured
from meadeo_mcp.server.state import open_home
from meadeo_mcp.process_protocol import CAP, PAGE


def raw_post(h, body, headers, token=None):
    url=urlsplit(h.base)
    conn=http.client.HTTPConnection(url.hostname,url.port,timeout=10)
    try:
        hdr={**headers}
        if token is not None:hdr['Authorization']='Bearer '+token
        conn.request('POST','/mcp',body,hdr);r=conn.getresponse();raw=r.read(8*1024*1024+1)
        try:
            if 'text/event-stream' in r.getheader('content-type',''):
                frames=[json.loads(l[5:].strip()) for l in raw.decode().splitlines() if l.startswith('data:')]
                reply=next(x for x in reversed(frames) if 'id' in x)
            else:reply=json.loads(raw)
        except (ValueError,StopIteration):reply=dict(rawBytes=len(raw))
        return dict(httpStatus=r.status,requestId=r.getheader('X-Request-Id'),reply=reply),r.getheader('WWW-Authenticate')
    finally:conn.close()


def call(c, name, args):
    r=c.rpc('tools/call',dict(name=name,arguments=args));return structured(r),r.get('isError',False)


def settle(c, p, *, process=False, allow_failure=False):
    deadline=time.monotonic()+40
    while True:
        if p.get('state')=='succeeded' and (not process or p.get('processFinal')):
            return {**p,**(p.get('result') or {}),**((p.get('processFinal') or {}) if process else {})}
        if p.get('state') in ('failed','unknown','reconciling'):
            if allow_failure:return p
            raise RuntimeError('call state '+p['state']+' '+str(p.get('error')))
        if not p.get('call_id'):return p
        if time.monotonic()>deadline:raise RuntimeError('durable observation deadline')
        time.sleep(.1);p,_=call(c,'get_tool_result',dict(call_id=p['call_id']))


def run():
    if (E/'protocol-boundaries.json').exists():
        save(E/('boundaries-attempt-'+str(time.time_ns())+'.json'),json.loads((E/'protocol-boundaries.json').read_text()))
    h=Stack('boundaries');report=dict(passed=False,components=components(),checks=[])
    rows=report['checks']
    def check(name, expected, actual, matched, **extra):
        row=dict(case=name,expected=expected,actual=actual,matched=bool(matched),status='passed' if matched else 'failed',**extra)
        rows.append(row)
        save(E/'protocol-boundaries.json',report)
        assert matched,row
    try:
        h.begin();home,ctx=h.context('boundaries');report['context']=ctx
        with open_home(home,'client') as opened:
            c=HttpMCP(h.base,home=opened,on_response=h.observe,timeout=20)
            token=h.client_token(h.live/'client')
            msg,hdr=rpc.envelope('tools/call',dict(name='server_info',arguments={}));body=rpc.encode_request(msg)
            bad={**msg,'params':{**msg['params'],'_meta':{**msg['params']['_meta'],rpc.NAMESPACE+'protocolVersion':'2099-01-01'}}}
            actual,_=raw_post(h,rpc.encode_request(bad),{**hdr,'Mcp-Protocol-Version':'2099-01-01'},token)
            check('unsupported-protocol-header',dict(httpStatus=400,rpcCode=-32022),actual,
                  actual['httpStatus']==400 and actual['reply'].get('error',{}).get('code')==-32022)
            for version in ('2025-03-26','2025-11-25'):
                x=HttpMCP(h.base,home=opened,timeout=10,on_response=h.observe)
                init=x.exchange(dict(jsonrpc='2.0',id='init-'+version,method='initialize',params=dict(protocolVersion=version,capabilities={},clientInfo=dict(name='m19-boundary',version='1'))))
                selected=init.get('result',{}).get('protocolVersion')
                check('initialize-'+version,dict(protocolVersion=version),init,selected==version)
                x.exchange(dict(jsonrpc='2.0',method='notifications/initialized'))
                check('legacy-tools-'+version,dict(serverInfo=True),x.rpc('tools/call',dict(name='server_info',arguments={})),True)
            init=dict(jsonrpc='2.0',id='unsupported-init',method='initialize',params=dict(protocolVersion='2099-01-01',capabilities={},clientInfo=dict(name='m19-boundary',version='1')))
            actual,_=raw_post(h,json.dumps(init).encode(),dict(Accept='application/json, text/event-stream',**{'Content-Type':'application/json'}),token)
            check('unsupported-initialize-proposal',dict(noUnsupportedNegotiation=True,httpStatus=400),actual,
                  actual['httpStatus']==400 and 'error' in actual['reply'])
            expected_challenge='Bearer realm="meadeo-mcp", resource_metadata="'+h.base+'/.well-known/oauth-protected-resource/mcp"'
            for label,tok in [('missing-token',None),('wrong-token','m19-invalid-token')]:
                actual,challenge=raw_post(h,body,hdr,tok)
                check(label,dict(httpStatus=401,correctResourceChallenge=True),actual,
                      actual['httpStatus']==401 and challenge==expected_challenge,challengeExactMatch=challenge==expected_challenge)
            h.login('short','client',('--client-id','m10-short'))
            short=json.loads((h.live/'short/private/oauth.json').read_text())
            while time.time()<=short['expiresAt']+1:time.sleep(.2)
            actual,challenge=raw_post(h,body,hdr,short['accessToken'])
            check('expired-real-issuer-token',dict(httpStatus=401,correctResourceChallenge=True),actual,
                  actual['httpStatus']==401 and challenge==expected_challenge,challengeExactMatch=challenge==expected_challenge,
                  issuerIssued=True,expiredAt=short['expiresAt'],observedAt=time.time())
            actual,_=raw_post(h,body,{**hdr,'Origin':'https://invalid-origin.example'},token)
            check('invalid-Origin',dict(httpStatus=403),actual,actual['httpStatus']==403)
            before=h.db_query('SELECT count(*) n FROM call_details')[0]['n']
            badargs=dict(deviceId=h.device,workspaceId=h.workspace,path='shared/m19.txt',length=8193)
            b,headers=c.prepare(dict(jsonrpc='2.0',id='invalid-schema',method='tools/call',params=dict(name='read_file',arguments=badargs)))
            actual,_=raw_post(h,b,headers)
            after=h.db_query('SELECT count(*) n FROM call_details')[0]['n']
            events=[e for e in h.events() if e.get('requestId')==actual['requestId']]
            check('invalid-inputSchema',dict(httpStatus=400,rpcCode=-32602,zeroDispatch=True),actual,
                  actual['httpStatus']==400 and actual['reply'].get('error',{}).get('code')==-32602 and before==after
                  and not any(e.get('event')=='call.dispatch' for e in events),durableCallsBefore=before,durableCallsAfter=after,auditEvents=events)
            huge=json.dumps({**msg,'params':{**msg['params'],'m19_padding':'x'*(1024*1024)}}).encode()
            actual,_=raw_post(h,huge,hdr,token)
            check('HTTP-body-limit',dict(httpStatus=413,explicitRPCError=True),actual,
                  actual['httpStatus']==413 and 'error' in actual['reply'],requestBytes=len(huge))
            report['streamCancellation']=stream_cancel(h,c)
            check('SSE-disconnect-and-cancel',dict(streamClosed=True,notificationAccepted=True,ownedWorkEventuallyReleased=True),
                  report['streamCancellation'],report['streamCancellation']['passed'])
            report['oversizedOutput']=large_output(h,c)
            check('output-cap-and-pagination',dict(explicitTruncation=True,continuousByteCursors=True,exitCode=0),
                  {k:v for k,v in report['oversizedOutput'].items() if k!='pages'},report['oversizedOutput']['passed'])
            report['requests']=h.requests
            report['codexSDKFinalRevalidation']=revalidate_codex_sdk(h)
            report['passed']=True
    except BaseException as exc:
        h.summary['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000];report['error']=h.summary['error'];raise
    finally:
        h.close();report['run']=h.summary;save(E/'protocol-boundaries.json',report)
    return report


def stream_cancel(h,c):
    request_id='m19-stream-'+os.urandom(6).hex()
    args=dict(deviceId=h.device,workspaceId=h.workspace,command="python3 -c 'import time;time.sleep(12)'",cwd='.',timeout_ms=1000,run_timeout_ms=20000)
    message=dict(jsonrpc='2.0',id=request_id,method='tools/call',params=dict(name='start_process',arguments=args,_meta=dict(progressToken='m19-progress')))
    body,headers=c.prepare(message);url=urlsplit(h.base)
    conn=http.client.HTTPConnection(url.hostname,url.port,timeout=10)
    conn.request('POST','/mcp',body,headers);response=conn.getresponse()
    assert response.status==200 and 'text/event-stream' in response.getheader('content-type','')
    rid=response.getheader('X-Request-Id');progress=None
    try:
        while progress is None:
            raw=response.readline(8192)
            if not raw:raise RuntimeError('stream ended before progress')
            if raw.startswith(b'data:'):
                frame=json.loads(raw[5:])
                if frame.get('method')=='notifications/progress':progress=frame
        cid=progress['params']['message'].split()[-1]
        assert len(cid)==32
    finally:
        if conn.sock:
            try:conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        response.close();conn.close()
    notification=dict(jsonrpc='2.0',method='notifications/cancelled',params=dict(requestId=request_id,reason='M19 explicit client cancel'))
    b,hdr=c.prepare(notification);cancel,_=raw_post(h,b,hdr)
    # Durable process dispatch is deliberately independent of an HTTP observer.
    # Never infer that closing SSE reversed an accepted side effect.
    p=None;deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        p,_=call(c,'get_tool_result',dict(call_id=cid))
        if (p.get('result') or {}).get('session_id'):break
        time.sleep(.1)
    assert p and p.get('result',{}).get('session_id'),p
    session=p['result']['session_id']
    killed,error=call(c,'kill_process',dict(deviceId=h.device,workspaceId=h.workspace,session_id=session))
    terminal=settle(c,p,process=True,allow_failure=True)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        active=h.db_query("SELECT call_id,state FROM call_queue WHERE state IN ('queued','active')")
        if not active:break
        time.sleep(.1)
    events=[e for e in h.events() if e.get('call_id') in {cid,killed.get('call_id')}]
    return dict(passed=cancel['httpStatus']==202 and not active,requestId=rid,rpcId=request_id,call_id=cid,
                firstSSEFrame=progress,socketClosedMidResponse=True,cancelNotification=cancel,
                semantics='Cancellation closes the HTTP observer. An already accepted durable process is observed by call_id and explicitly terminated with kill_process; no claim that disconnect undoes side effects.',
                killResult=killed,killIsError=error,terminal=terminal,remainingActive=active,auditEvents=events)


def large_output(h,c):
    target=dict(deviceId=h.device,workspaceId=h.workspace)
    count=CAP+PAGE*2
    # Keep deterministic lines below the existing fail-closed stream redactor's
    # 1024-byte pending-line limit; a giant unbroken line is deliberately masked.
    pattern='Q'*63+'\n'
    command='python3 -c '+shlex.quote("import sys;sys.stdout.write(('Q'*63+'\\n')*"+str(count//64)+");sys.stdout.flush()")
    p,error=call(c,'start_process',dict(**target,command=command,cwd='.',timeout_ms=100,run_timeout_ms=15000));assert not error,p
    final=settle(c,p,process=True);assert final['exit_code']==0,final
    pages=[];offset=0;retained=bytearray()
    while True:
        p,error=call(c,'read_process_output',dict(**target,session_id=final['session_id'],stream='stdout',mode='bytes',offset=offset,length=PAGE))
        assert not error,p
        page=settle(c,p)['stdout'];pages.append(page)
        data=base64.b64decode(page['data']) if page['encoding']=='base64' else page['data'].encode()
        assert page['byteOffset']==offset and page['nextByte']==offset+len(data)
        retained.extend(data);offset=page['nextByte']
        assert page['truncated'] and page['droppedBytes']==count-CAP and page['totalBytes']==count
        if page['eof']:break
        assert len(pages)<100
    assert bytes(retained)==(pattern*(CAP//64)).encode() and offset==CAP
    return dict(passed=True,call_id=final['call_id'],session_id=final['session_id'],exit_code=0,
                producedBytes=count,retainedBytes=len(retained),droppedBytes=count-CAP,explicitTruncation=True,
                fixtureLineBytes=64,pageCount=len(pages),retainedSha256=hashlib.sha256(retained).hexdigest(),pages=pages)
