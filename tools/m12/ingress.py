"""Read-only production comparison and real disposable TLS ingress rehearsal."""
import difflib
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from tools.m12.run import ROOT,E,PY,command,save,sha
from tools.m12.tls import TLSStack,RESOURCE,ISSUER,Wire
from tools.m12.ingress_proxy import Front,routes
from tools.m10.acceptance import client

PRODUCTION=Path('/Users/model/.cloudflared/proxy-meadeo.yml')

def configuration(private):
    raw=PRODUCTION.read_text();gate=json.loads((ROOT/'evidence/m11/preflight-inventory.json').read_text())
    assert sha(PRODUCTION)==gate['productionIngress']['sha256']
    start=raw.index('  - hostname: mcp.meadeo.com\n');end=raw.index('  - service: http_status:',start)
    replacement='''  - hostname: mcp.meadeo.com
    service: https://127.0.0.1:18977
    originRequest:
      httpHostHeader: mcp.meadeo.com
      originServerName: mcp.meadeo.com
      caPool: ${MEADEO_CA_FILE}
  - hostname: issuer.mcp.meadeo.com
    service: https://127.0.0.1:18978
    originRequest:
      httpHostHeader: issuer.mcp.meadeo.com
      originServerName: issuer.mcp.meadeo.com
      caPool: ${MEADEO_CA_FILE}
'''
    candidate=raw[:start]+replacement+raw[end:]
    def template(text):
        return ''.join('tunnel: ${TUNNEL_UUID}\n' if l.startswith('tunnel:') else
                       'credentials-file: ${TUNNEL_CREDENTIALS_FILE}\n' if l.startswith('credentials-file:') else l
                       for l in text.splitlines(True))
    old,new=template(raw),template(candidate)
    for name,body in [('ingress-candidate.yml.template',new),('ingress-rollback.yml.template',old),
                      ('ingress-candidate.diff',''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='production-baseline',tofile='M12-candidate')))]:
        p=E/name;p.write_text(body);p.chmod(0o600)
    paths=[];validations=[]
    for name,body in [('candidate.yml',candidate.replace('${MEADEO_CA_FILE}',str(private/'test-ca.pem'))),('rollback.yml',raw)]:
        p=private/name;p.write_text(body);p.chmod(0o600);paths.append(p)
        proc,row=command(['/opt/homebrew/bin/cloudflared','--config',p,'tunnel','ingress','validate']);row['stdout']=proc.stdout[:300];validations.append(row)
    proxy=raw[raw.index('  - hostname: proxy.meadeo.com\n'):start];fallback=raw[end:]
    assert proxy in candidate and candidate.endswith(fallback)
    assert new==(ROOT/'evidence/m11/ingress-candidate.yml.template').read_text()
    return paths,dict(productionSha256=sha(PRODUCTION),productionMode=oct(PRODUCTION.stat().st_mode&0o777),
        productionUnchanged=True,proxyAndFallbackByteIdentical=True,proxyBlockSha256=hashlib.sha256(proxy.encode()).hexdigest(),
        fallbackSha256=hashlib.sha256(fallback.encode()).hexdigest(),validations=validations,
        candidate='evidence/m12/ingress-candidate.yml.template',rollback='evidence/m12/ingress-rollback.yml.template',
        diff='evidence/m12/ingress-candidate.diff',m11HandoffSha256=sha(ROOT/'evidence/m11/handoff-to-m12.json'))

def run(args):
    from tools.m12.acceptance import attempt
    attempt(E/'ingress-dryrun.json')
    h=TLSStack('ingress');front=None;old=None;thread=None;report=dict(passed=False,productionSwitched=False)
    try:
        h.begin();paths,report['configuration']=configuration(h.live)
        gate=json.loads((E/'release-gate.json').read_text())
        assert gate['passed'] and gate['installation']['build']==h.summary['build']
        class Substitute(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                body=b'{"fixture":"offline-old-origin-substitute"}'
                self.send_response(418);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        old=ThreadingHTTPServer(('127.0.0.1',0),Substitute);old.daemon_threads=True
        thread=threading.Thread(target=old.serve_forever,daemon=True);thread.start()
        rollback_rule=next(r for r in routes(paths[1].read_text()) if r.get('hostname')=='mcp.meadeo.com')
        allowed={'https://127.0.0.1:18977':(h.sp,True),'https://127.0.0.1:18978':(h.ip,True),
                 rollback_rule['service']:(old.server_address[1],False)}
        front=Front(h,paths[0],allowed)
        report['rehearsalListeners']=[h.sp,h.ip,front.port,old.server_address[1]]
        h.stop(h.agent_proc)
        h.mapping={'mcp.meadeo.com':front.port,'issuer.mcp.meadeo.com':front.port};save(h.mapfile,h.mapping)
        h.wire=Wire(h.live/'test-ca.pem',{RESOURCE:front.port,ISSUER:front.port})
        h.agent_proc=h.start('agent-through-TLS-ingress',[PY,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],h.live/'agent-through-TLS-ingress.log')
        with h.mapped():
            h.login('front-client','client');home=h.live/'front-client'
            ctx=h.setup_context(home,adapter_id='m12-ingress-'+h.tag,host_user='fixture-owner',host_space='fixture-ingress')
            for _ in range(100):
                p=h.cli('ingress-reconfirm-root',h.live/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',h.workspace,ok=False,record=False)
                if p.returncode==0:break
                time.sleep(.1)
            out=E/'ingress-user-flow.json'
            from tools.m12.https_verify import verify
            independent_instance=h.db_query('SELECT instance_id FROM instance WHERE singleton=1')[0]['instance_id']
            workflow=verify(url=RESOURCE,issuer=ISSUER,expected_build=h.summary['build']['buildSha'],expected_instance=independent_instance,
                            home=home,device=h.device,workspace=h.workspace,workdir=str(h.ws))
            assert workflow['passed'];save(out,workflow)
            report['nativeFlow']=dict(passed=True,implementation='explicit HTTPS identity pins then native product exercise',
                localOnlyCLIDNSAttempt='evidence/m12/ingress-verify.json; expected local-only refusal retained',
                report=out.relative_to(ROOT).as_posix(),sha256=sha(out),context=ctx,deviceId=h.device)
        registration=h.enable_registration();auth=h.authorize('member');status,_,tokens,_=h.exchange(auth);assert status==200
        from meadeo_mcp.rpc import envelope
        packet,headers=envelope('tools/call',dict(name='server_info',arguments={}))
        status,_,obj,_=h.wire.send(RESOURCE+'/mcp',body=packet,headers={**headers,'Authorization':'Bearer '+tokens['access_token']})
        assert status==200 and obj['result']['structuredContent']['service']=='meadeo-server'
        report['externalOAuth']=dict(registration=registration,codeExchange=200,MCPStatus=status,
                                    service=obj['result']['structuredContent'],scope=tokens['scope'],
                                    realLoginAndConsentForms=True,S256=True,TLSAndSNIValidated=True)
        assert any(r['endpoint']=='interaction' and r.get('interactionAction')=='login' for r in h.wire.records)
        h.stop(h.agent_proc)
        before=len(front.records);front.reload(paths[1])
        status,_,obj,_=h.wire.send(RESOURCE+'/healthz');assert status==418 and obj['fixture']=='offline-old-origin-substitute'
        fallback=h.wire.send(ISSUER+'/.well-known/openid-configuration')[0];assert fallback==404
        report['rollback']=dict(MCPStatus=status,oldOrigin='explicit-local-substitute; no AWS contact',
                                issuerFallbackStatus=fallback,candidateOriginNotSelected=True,requests=front.records[before:])
        assert all(r['service']!='http://127.0.0.1:9527' for r in front.records)
        report['proxyBusinessRequests']=0;report['ingressRequests']=front.records;report['OAuthRequests']=h.wire.records
        assert sha(PRODUCTION)==report['configuration']['productionSha256']
        report['passed']=True
    except BaseException as exc:
        report['error']=h.redact(type(exc).__name__+': '+str(exc))[:1000];h.summary['error']=report['error'];raise
    finally:
        if getattr(h,'agent_proc',None):h.stop(h.agent_proc)
        if front:front.close()
        if old:old.shutdown();old.server_close();thread.join(timeout=2)
        h.close();report['run']=h.summary;save(E/'ingress-dryrun.json',report)
    from tools.m12.runbook import write
    write(report)
    return report
