"""Supervise the two native roles; optional fixed-target byte relays preserve TLS."""
import argparse
import http.client
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
os.umask(0o077)

def probe(origin, port, path):
    u=urlsplit(origin)
    with socket.create_connection(('127.0.0.1',port),3) as raw:
        sock=ssl.create_default_context().wrap_socket(raw,server_hostname=u.hostname) if u.scheme=='https' else raw
        conn=http.client.HTTPConnection(u.hostname,timeout=3);conn.sock=sock
        conn.request('GET',path,headers={'Host':u.netloc})
        response=conn.getresponse();response.read();assert response.status==200
        conn.close()

def health(data):
    server=json.loads((data/'server/server.json').read_text())
    issuer=json.loads((data/'issuer/issuer-v1.json').read_text())
    for origin, port, path in ((server.get('externalOrigin',f"http://127.0.0.1:{server['port']}"),server['port'],'/readyz'),
                               (issuer['issuer'],issuer.get('issuerPort',urlsplit(issuer['issuer']).port),'/.well-known/openid-configuration')):
        probe(origin,port,path)

class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        try:self.transfer()
        except (OSError,ConnectionError):return
    def transfer(self):
        with socket.create_connection(('127.0.0.1',self.server.target),5) as upstream:
            sockets=(self.request,upstream)
            while True:
                ready,_,_=select.select(sockets,[],[],1)
                for source in ready:
                    part=source.recv(65536)
                    if not part:return
                    (upstream if source is self.request else self.request).sendall(part)

def serve(data, relay):
    cfg=json.loads((data/'server/server.json').read_text())
    op=json.loads((data/'issuer/issuer-v1.json').read_text())
    processes=[];listeners=[];stopping=threading.Event()
    def stop(*_):stopping.set()
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(sig,stop)
    try:
        processes.append(subprocess.Popen(['node',str(ROOT/'deploy/m3-issuer/issuer.mjs'),str(data/'issuer/issuer-v1.json')]))
        for _ in range(150):
            if stopping.is_set() or processes[0].poll() is not None:raise RuntimeError('Issuer unavailable')
            try:
                probe(op['issuer'],op.get('issuerPort',urlsplit(op['issuer']).port),'/.well-known/openid-configuration')
                break
            except (OSError,AssertionError,http.client.HTTPException):time.sleep(.1)
        else:raise RuntimeError('Issuer startup deadline')
        processes.append(subprocess.Popen([sys.executable,'-B','-m','meadeo_mcp','--home',str(data/'server'),'server','serve']))
        if relay:
            for front,back in ((19077,cfg['port']),(19078,op.get('issuerPort',urlsplit(op['issuer']).port))):
                listener=socketserver.ThreadingTCPServer(('0.0.0.0',front),Relay)
                listener.daemon_threads=True;listener.target=back;listeners.append(listener)
                threading.Thread(target=listener.serve_forever,daemon=True).start()
        while not stopping.wait(.2):
            if any(p.poll() is not None for p in processes):raise RuntimeError('Native role exited')
    finally:
        for p in processes:
            if p.poll() is None:p.terminate()
        for p in processes:
            try:p.wait(timeout=15)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for listener in listeners:listener.shutdown();listener.server_close()
        print(json.dumps(dict(event='m11.stack.stopped',children=[dict(pid=p.pid,exit=p.returncode) for p in processes])),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['serve','health'])
    parser.add_argument('--data',type=Path,required=True);parser.add_argument('--relay',action='store_true');args=parser.parse_args()
    if args.action=='health':health(args.data)
    else:serve(args.data.resolve(),args.relay)
