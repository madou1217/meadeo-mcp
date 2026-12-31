"""Local-only TLS ingress rehearsal, including native WebSocket byte relay."""
import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import re
import select
import socket
import ssl
import threading
import traceback

def routes(text):
    result=[];active=False
    for line in text.splitlines():
        if line=='ingress:':active=True;continue
        if not active:continue
        match=re.fullmatch(r'  - (hostname|service): (.+)',line)
        if match:result.append({match[1]:match[2]});continue
        match=re.fullmatch(r'    service: (.+)',line)
        if match:result[-1]['service']=match[1];continue
        match=re.fullmatch(r'      (httpHostHeader|originServerName|caPool): (.+)',line)
        if match:result[-1][match[1]]=match[2];continue
        if line=='    originRequest:' or not line.strip():continue
        raise ValueError('Unsupported rehearsal ingress directive')
    assert result and all('service' in r for r in result)
    return result

class Front:
    def __init__(self,h,candidate,allowlist):
        self.h=h;self.allowed=allowlist;self.records=[];self.active=set();self.lock=threading.Lock();self.rules=routes(Path(candidate).read_text())
        outer=self
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def do_GET(self):self.relay()
            def do_POST(self):self.relay()
            def do_DELETE(self):self.relay()
            def error(self,status):
                self.send_response(status);self.send_header('Content-Length','0');self.end_headers()
            def relay(self):
                host=self.headers.get('Host');sni=getattr(self.connection,'m12_sni',None)
                if host!=sni:return self.error(403)
                rule=next((r for r in outer.rules if r.get('hostname')==host or 'hostname' not in r),None)
                service=rule['service']
                record=dict(host=host,method=self.command,endpoint='interaction' if self.path.startswith('/interaction/') else 'authorization' if self.path.startswith('/auth') else self.path.split('?',1)[0],service=service)
                outer.records.append(record)
                if service.startswith('http_status:'):
                    status=int(service.split(':')[1]);record['status']=status;return self.error(status)
                # Deliberately exclude the existing proxy/9527 route from every
                # socket operation, even if requested by a rehearsal client.
                if service not in outer.allowed:record['status']=403;return self.error(403)
                port,tls=outer.allowed[service]
                backend=None
                try:
                    backend=socket.create_connection(('127.0.0.1',port),timeout=30)
                    if tls:
                        assert rule.get('originServerName')==host and rule.get('httpHostHeader')==host
                        assert rule.get('caPool')==str(h.live/'test-ca.pem')
                        backend=ssl.create_default_context(cafile=rule['caPool']).wrap_socket(backend,server_hostname=rule['originServerName'])
                except OSError as exc:
                    if backend:backend.close()
                    # Issuer discovery polls can arrive before its listener
                    # binds. Keep a real failed request record and return 502;
                    # readiness still requires a subsequent successful poll.
                    record.update(status=502,backendError=type(exc).__name__,
                                  stderrExcerpt=h.redact(traceback.format_exc())[:300])
                    return self.error(502)
                with outer.lock:outer.active.add(backend);outer.active.add(self.connection)
                try:
                    headers={k:v for k,v in self.headers.items() if k.lower() not in ('host','connection','content-length','transfer-encoding')}
                    headers['Host']=rule.get('httpHostHeader',host)
                    if self.headers.get('Upgrade','').lower()=='websocket':
                        headers['Connection']='Upgrade'
                        request=(self.command+' '+self.path+' HTTP/1.1\r\n'+''.join(k+': '+v+'\r\n' for k,v in headers.items())+'\r\n').encode()
                        backend.sendall(request);handshake=bytearray()
                        while not handshake.endswith(b'\r\n\r\n'):
                            part=backend.recv(1)
                            if not part or len(handshake)>16384:raise OSError('WebSocket handshake refused')
                            handshake.extend(part)
                        self.connection.sendall(handshake);record['status']=int(handshake.split(b' ',2)[1]);self.close_connection=True
                        if record['status']!=101:return
                        while True:
                            ready,_,_=select.select([backend,self.connection],[],[],.2)
                            if isinstance(backend,ssl.SSLSocket) and backend.pending():ready.append(backend)
                            if isinstance(self.connection,ssl.SSLSocket) and self.connection.pending():ready.append(self.connection)
                            for src in set(ready):
                                data=src.recv(65536)
                                if not data:return
                                (self.connection if src is backend else backend).sendall(data)
                    else:
                        length=int(self.headers.get('Content-Length','0'))
                        if not 0<=length<=1024*1024:return self.error(413)
                        body=self.rfile.read(length) if length else None
                        conn=http.client.HTTPConnection(host,timeout=30);conn.sock=backend
                        conn.request(self.command,self.path,body,headers)
                        response=conn.getresponse();data=response.read(8*1024*1024+1);assert len(data)<=8*1024*1024
                        record['status']=response.status;self.send_response(response.status)
                        for k,v in response.getheaders():
                            if k.lower() not in ('connection','transfer-encoding','content-length','server','date'):self.send_header(k,v)
                        self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);conn.close()
                finally:
                    with outer.lock:outer.active.discard(backend);outer.active.discard(self.connection)
                    backend.close()
        contexts={}
        for role,host in (('server','mcp.meadeo.com'),('issuer','issuer.mcp.meadeo.com')):
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(h.live/role/'tls-cert.pem',h.live/role/'tls-key.pem');contexts[host]=ctx
        def sni(sock,name,ctx):
            if name not in contexts:raise ssl.SSLError('Unexpected rehearsal SNI')
            sock.context=contexts[name];sock.m12_sni=name
        contexts['mcp.meadeo.com'].set_servername_callback(sni)
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler);self.server.daemon_threads=True
        self.port=self.server.server_address[1];self.server.socket=contexts['mcp.meadeo.com'].wrap_socket(self.server.socket,server_side=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def reload(self,path):self.rules=routes(Path(path).read_text())
    def close(self):
        with self.lock:
            for conn in list(self.active):
                try:conn.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                conn.close()
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)
