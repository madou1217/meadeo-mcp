"""Real CRUD/command/session checks, always in a unique acceptance-test directory."""
from __future__ import annotations
import datetime
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
import urllib.request
import urllib.error
from .transport import HttpMCP, StdioMCP, ProtocolError, NoRedirect, structured
from .security import origin

class Verification:
    def __init__(self):
        self.results = []
    def check(self, name, condition, note=""):
        self.results.append({"check":name,"status":"PASS" if condition else "FAIL","note":note})
        if not condition: raise AssertionError(name)
    def report(self):
        return {"generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "checks":self.results,"passed":bool(self.results) and all(x["status"]=="PASS" for x in self.results),
                "chatgpt_native_connector":"NOT_TESTED_BY_THIS_SCRIPT"}

def http_public(base: str, v: Verification):
    base = origin(base)
    op = urllib.request.build_opener(NoRedirect())
    op.addheaders = [("User-Agent", "MeadeoMCP/0.1.0 (self-hosted MCP diagnostics)")]
    for path, expected in (("/health",200),("/login",200),("/mcp",401),
                           ("/v1/system/status",401),("/v1/nodes/connect",401),
                           ("/.well-known/oauth-authorization-server",200),
                           ("/.well-known/oauth-protected-resource/mcp",200)):
        try:
            with op.open(base+path, timeout=20) as r:
                status=r.status; data=r.read(1024*1024)
        except urllib.error.HTTPError as e: status=e.code; data=e.read(1024*1024)
        v.check("public "+path, status==expected, f"HTTP {status}")
        if path.endswith("oauth-authorization-server"):
            v.check("OAuth issuer",json.loads(data)["issuer"]==base)
        if path.endswith("oauth-protected-resource/mcp"):
            v.check("OAuth resource",json.loads(data)["resource"]==base+"/mcp")

def exercise(client, v: Verification, workdir: str, node_id: str | None = None):
    """Only files created here are edited/deleted. workdir must already exist."""
    def call(name, args):
        if node_id: args={**args,"node_id":node_id}
        return structured(client.call(name,args))
    marker="MEADEO_"+uuid.uuid4().hex
    name="meadeo-acceptance-"+uuid.uuid4().hex+".txt"
    path=workdir.rstrip("/\\")+"/"+name
    tools={t["name"]:t for t in client.tools()}
    v.check("required tools",all(n in tools for n in ("exec_command","file_edit","read_file","session_observe")))
    created=False
    try:
        call("file_edit",{"action":"add","path":path,"content":marker+"\n","overwrite":False});created=True
        v.check("file add/read",marker in call("read_file",{"path":path})["content"])
        call("file_edit",{"action":"replace","path":path,"old":marker,"new":marker+"_EDIT","expected_matches":1,"dry_run":True})
        v.check("dry-run unchanged","_EDIT" not in call("read_file",{"path":path})["content"])
        call("file_edit",{"action":"replace","path":path,"old":marker,"new":marker+"_EDIT","expected_matches":1})
        v.check("file edit",marker+"_EDIT" in call("read_file",{"path":path})["content"])
        result=call("exec_command",{"cmd":"echo "+marker,"workdir":workdir,"timeout_ms":5000,"execution_mode":"sync"})
        v.check("command execution",result.get("exit_code")==0 and marker in result.get("stdout",""))
        # Asynchronous, bounded command: validates session IDs instead of pretending the model runs forever.
        result=call("exec_command",{"cmd":"echo "+marker,"workdir":workdir,"timeout_ms":5000,"execution_mode":"async"})
        sid=result.get("session_id");v.check("async session identifier",bool(sid))
        args={"action":"status","session_id":sid}
        props=tools["session_observe"]["inputSchema"]["properties"]
        if "wait_ms" in props:args["wait_ms"]=1000
        result=None
        for _ in range(10):
            result=call("session_observe",args)
            if result.get("exit_code") is not None:break
            time.sleep(0.3)
        v.check("async session completes",result.get("exit_code")==0)
    finally:
        if created:
            call("file_edit",{"action":"delete","path":path})
            v.check("test file cleanup",True)

def local(binary: Path):
    v=Verification()
    with tempfile.TemporaryDirectory(prefix="meadeo-acceptance-") as tmp:
        env=os.environ.copy();env.update(AGENTDOCK_HOME=tmp+"/state",AGENTDOCK_DEFAULT_DIR=tmp+"/workspace")
        client=StdioMCP([str(binary),"-stdio"],env=env)
        try:
            info=client.initialize()
            v.check("native agent initialize",info["serverInfo"]["name"]=="agentdock",platform.platform())
            exercise(client,v,tmp+"/workspace")
        finally:client.close()
    return v.report()

def live(base: str, token: str, node_id: str | None, workdir: str | None):
    v=Verification();http_public(base,v)
    client=HttpMCP(base,token)
    try:
        client.initialize();v.check("authenticated MCP initialize",True)
        v.check("tool discovery",bool(client.tools()))
        context=structured(client.call("agentdock_context",{}))
        online=[n for n in context.get("nodes",[]) if n.get("online")]
        v.check("at least one online node",bool(online))
        if not node_id or not workdir:
            return {**v.report(),"passed":False,"scope":"DISCOVERY_ONLY","device_io":"NOT_TESTED: --node and --workdir required", "nodes":[{"node_id":n["node_id"],"name":n["name"]} for n in online]}
        v.check("explicit selected node",any(n["node_id"]==node_id for n in online))
        exercise(client,v,workdir,node_id)
        # New MCP session checks reconnect, not just reuse of the first HTTP request.
        client.close();client=HttpMCP(base,token);client.initialize()
        context=structured(client.call("agentdock_context",{}))
        v.check("new client session",any(n.get("node_id")==node_id and n.get("online") for n in context.get("nodes",[])))
    finally:client.close()
    return v.report()
