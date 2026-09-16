#!/usr/bin/env python3
"""Isolated Linux Docker acceptance. Never connects to the production deployment.
Creates disposable volumes, credentials and a loopback-only test server, then removes them.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from meadeo_mcp.install import LOCK,install_agent,free_port
from meadeo_mcp.security import state_dir
from meadeo_mcp.transport import HttpMCP,NoRedirect,structured
from meadeo_mcp.verify import Verification,exercise,http_public

class Inputs(HTMLParser):
    def __init__(self):super().__init__();self.values={}
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=="input" and attrs.get("type")=="hidden":self.values[attrs["name"]]=attrs.get("value","")

def main():
    if not sys.platform.startswith("linux"):raise RuntimeError("This isolated gateway fixture requires Linux Docker")
    suffix=secrets.token_hex(5);name="meadeo-test-"+suffix
    volumes=[name+"-data",name+"-recall"]
    api_token=secrets.token_urlsafe(40);password=secrets.token_urlsafe(30)
    env=os.environ.copy();env["NEXUS_AUTH_TOKEN"]=api_token
    v=Verification();agent=None;client=None;temp=None
    def docker(*args,stdin=None):
        r=subprocess.run(["docker",*args],env=env,input=stdin,capture_output=True,text=True,timeout=150)
        if r.returncode:raise RuntimeError("Docker fixture operation failed: "+args[0]+" (no credentials logged)")
        return r.stdout.strip()
    try:
        docker("pull",LOCK["nexusdock_image"])
        for volume in volumes:docker("volume","create","--label","meadeo.acceptance=true",volume)
        docker("run","--rm","-i","--network","none","-v",volumes[0]+":/var/lib/nexus",LOCK["nexusdock_image"],"admin","init","testadmin",stdin=password+"\n"+password+"\n")
        port=free_port();base="http://127.0.0.1:"+str(port)
        assert urllib.parse.urlsplit(base).hostname=="127.0.0.1"
        docker("run","-d","--name",name,"--network","host","--read-only","--cap-drop","ALL",
               "--security-opt","no-new-privileges","--tmpfs","/tmp:rw,nosuid,size=64m,uid=10001,gid=10001,mode=0700",
               "-e","NEXUS_HOST=127.0.0.1","-e","NEXUS_PORT="+str(port),"-e","NEXUS_AUTH_TOKEN","-e","NEXUS_REQUIRE_AUTH=true","-e","NEXUS_AUTH_ALLOW_INSECURE_HTTP=true",
               "-v",volumes[0]+":/var/lib/nexus","-v",volumes[1]+":/recall",LOCK["nexusdock_image"])
        jar=http.cookiejar.CookieJar()
        op=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPCookieProcessor(jar))
        op.addheaders=[("User-Agent","MeadeoMCP-IsolatedAcceptance/0.1.0")]
        def raw(path,body=None,token=None,form=False,headers=None):
            h={"Accept":"application/json","Origin":base}
            if body is not None:h["Content-Type"]="application/x-www-form-urlencoded" if form else "application/json"
            if token:h["Authorization"]="Bearer "+token
            h.update(headers or {})
            payload=None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
            request=urllib.request.Request(base+path,data=payload,headers=h)
            try:
                with op.open(request,timeout=15) as r:return r.status,dict(r.headers),r.read(4*1024*1024).decode()
            except urllib.error.HTTPError as e:return e.code,dict(e.headers),e.read(4*1024*1024).decode()
        def wait(check):
            for _ in range(120):
                try:
                    if check():return
                except (urllib.error.URLError,ConnectionError):pass
                time.sleep(0.5)
            raise AssertionError("Fixture readiness/reconnect timed out")
        wait(lambda:raw("/health")[0]==200)
        http_public(base,v)
        v.check("management token not accepted as MCP token",raw("/mcp",token=api_token)[0]==401)
        status,_,body=raw("/v1/settings/mcp-token",token=api_token)
        v.check("MCP token provisioned",status==200);mcp_token=json.loads(body)["token"]
        v.check("MCP token cannot manage server",raw("/v1/system/status",token=mcp_token)[0]==401)
        # All data/credentials below belong exclusively to this throwaway test server.
        v.check("login origin rejected",raw("/v1/auth/login",{"username":"testadmin","password":password},headers={"Origin":"https://wrong.example"})[0]==403)
        status,_,body=raw("/v1/auth/login",{"username":"testadmin","password":password})
        v.check("isolated admin login",status==200)
        login=json.loads(body)
        v.check("isolated admin ready",not login.get("session",{}).get("must_change_password",False))
        callback="http://127.0.0.1:19999/callback"
        status,_,body=raw("/register",{"client_name":"Isolated acceptance","redirect_uris":[callback],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"})
        v.check("OAuth client registration",status==201);client_id=json.loads(body)["client_id"]
        verifier=secrets.token_urlsafe(48)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        state=secrets.token_urlsafe(24)
        query={"response_type":"code","client_id":client_id,"redirect_uri":callback,"code_challenge":challenge,"code_challenge_method":"S256","scope":"mcp","resource":base+"/mcp","state":state}
        status,_,body=raw("/oauth/authorize?"+urllib.parse.urlencode(query))
        v.check("OAuth approval page",status==200)
        fields=Inputs();fields.feed(body);fields.values["decision"]="allow"
        status,headers,_=raw("/oauth/authorize",fields.values,form=True)
        v.check("OAuth approval redirect",status==302)
        location=headers.get("Location") or headers.get("location")
        v.check("OAuth exact callback",location.startswith(callback+"?"))
        values=urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        v.check("OAuth state",values["state"]==[state])
        exchange={"grant_type":"authorization_code","client_id":client_id,"code":values["code"][0],"redirect_uri":callback,"code_verifier":verifier,"resource":base+"/mcp"}
        status,_,body=raw("/oauth/token",exchange,form=True)
        v.check("OAuth PKCE code exchange",status==200);oauth=json.loads(body)
        oauth_client=HttpMCP(base,oauth["access_token"]);oauth_client.initialize();oauth_client.close()
        v.check("OAuth authenticated MCP",True)
        jar.clear()
        v.check("OAuth token cannot manage server",raw("/v1/system/status",token=oauth["access_token"])[0]==401)
        refresh={"grant_type":"refresh_token","client_id":client_id,"refresh_token":oauth["refresh_token"],"resource":base+"/mcp"}
        status,_,body=raw("/oauth/token",refresh,form=True)
        v.check("OAuth refresh rotation",status==200 and json.loads(body)["refresh_token"]!=oauth["refresh_token"])
        v.check("OAuth code replay denied",raw("/oauth/token",exchange,form=True)[0]==400)
        status,_,body=raw("/v1/runtime/nodes/pairing-codes",{},token=api_token)
        v.check("device pairing code issued",status==201);pair=json.loads(body)["pairing"]
        code=pair.get("code") or pair.get("pairing_code")
        temp=tempfile.TemporaryDirectory(prefix="meadeo-gateway-");tmp=temp.name
        root=Path(tmp);binary=install_agent(state_dir(root/"package"))
        node_env=os.environ.copy();node_env.update(AGENTDOCK_HOME=str(root/"state"),AGENTDOCK_DEFAULT_DIR=str(root/"work"),AGENTDOCK_HOST="127.0.0.1",AGENTDOCK_PORT=str(free_port()),AGENTDOCK_AUTH_TOKEN=secrets.token_urlsafe(32))
        paired=subprocess.run([str(binary),"nexus","pair","--endpoint",base,"--code",code,"--name","CI disposable node"],env=node_env,capture_output=True,text=True,timeout=30)
        v.check("device paired",paired.returncode==0)
        def start():return subprocess.Popen([str(binary)],env=node_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def nodes():return json.loads(raw("/v1/runtime/nodes",token=api_token)[2])["nodes"]
        agent=start();wait(lambda:any(n.get("online") for n in nodes()))
        node_id=nodes()[0]["id"];v.check("device online",True)
        client=HttpMCP(base,mcp_token);client.initialize();exercise(client,v,str(root/"work"),node_id)
        result=client.rpc("tools/call",{"name":"exec_command","arguments":{"cmd":"echo should-not-run"}})
        v.check("missing target refused",bool(result.get("isError")))
        client.close();client=None
        agent.terminate();agent.wait(timeout=15);agent=start()
        wait(lambda:any(n.get("online") and n["id"]==node_id for n in nodes()))
        v.check("device restart preserves identity",True)
        docker("restart",name)
        wait(lambda:any(n.get("online") and n["id"]==node_id for n in nodes()))
        client=HttpMCP(base,mcp_token);client.initialize()
        result=structured(client.call("exec_command",{"node_id":node_id,"cmd":"echo MEADEO_RECONNECT","execution_mode":"sync"}))
        v.check("gateway restart and routed command",result.get("exit_code")==0 and "MEADEO_RECONNECT" in result.get("stdout",""))
        agent.terminate();agent.wait(timeout=15);agent=None
        report={**v.report(),"scope":"ISOLATED_DOCKER_GATEWAY_NOT_PRODUCTION"}
    except Exception as e:
        report={**v.report(),"passed":False,"scope":"ISOLATED_DOCKER_GATEWAY_NOT_PRODUCTION","failure":str(e)}
    finally:
        if client:client.close()
        if agent and agent.poll() is None:
            agent.terminate()
            try:agent.wait(timeout=15)
            except subprocess.TimeoutExpired:agent.kill();agent.wait()
        if temp:temp.cleanup()
        subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for volume in volumes:subprocess.run(["docker","volume","rm",volume],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    Path("reports").mkdir(exist_ok=True)
    Path("reports/gateway.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    return 0 if report["passed"] else 1

if __name__=="__main__":raise SystemExit(main())
