"""User-facing CLI; private account login and browser approvals remain with the owner."""
from __future__ import annotations
import argparse
import getpass
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import signal
import subprocess
import sys
from .install import agent_env, configure, install_agent, install_service
from .security import SafetyError, load_json, origin, private, save_json, state_dir
from .transport import HttpMCP, MAX_BODY, ProtocolError
from .verify import Verification, http_public, live, local

DEFAULT_URL = "https://mcp.meadeo.com"

def run(home):
    cfg=load_json(home/"device.json")
    handler=RotatingFileHandler(home/"agent.log",maxBytes=5*1024*1024,backupCount=3,encoding="utf-8")
    private(home/"agent.log")
    logger=logging.getLogger("meadeo.node");logger.setLevel(logging.INFO);logger.addHandler(handler)
    p=subprocess.Popen([cfg["binary"]],env=agent_env(cfg),stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    def stop(*_):
        if p.poll() is None:p.terminate()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,stop)
    try:
        for raw in iter(lambda:p.stdout.readline(65536),b""):
            line=raw.decode("utf-8",errors="replace").replace(cfg["token"],"[REDACTED]")
            logger.info(line.rstrip())
        return p.wait()
    finally:
        stop()
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.wait()
        p.stdout.close();handler.close();logger.removeHandler(handler)

def bridge(home):
    cfg=load_json(home/"client.json")
    client=HttpMCP(cfg["url"],cfg["token"])
    try:
        while True:
            line=sys.stdin.buffer.readline(MAX_BODY+1)
            if not line:break
            if len(line)>MAX_BODY:raise SafetyError("stdio request too large")
            message=json.loads(line)
            try:
                reply=client.exchange(message)
            except (ProtocolError,OSError,ValueError):
                # No response bodies, tokens or host paths are leaked to the remote model.
                reply={"jsonrpc":"2.0","id":message.get("id"),"error":{"code":-32000,"message":"Remote MCP request failed; run doctor and verify locally"}}
            if "id" in message:
                sys.stdout.write(json.dumps(reply,ensure_ascii=False)+"\n");sys.stdout.flush()
    finally:client.close()
    return 0

def main(argv=None):
    from .server.commands import CONTROL_HOME, add_commands, run as run_control
    parser=argparse.ArgumentParser(description="Meadeo self-hosted MCP onboarding and acceptance")
    parser.add_argument("--home", help=f"Override the command's state directory. "
                        f"server defaults to {CONTROL_HOME / 'server'}, ctl to {CONTROL_HOME / 'admin'}.")
    subs=parser.add_subparsers(dest="command",required=True)
    subs.add_parser("install",help="Download and verify a pinned native device agent")
    setup=subs.add_parser("setup",help="Pair using a one-time code obtained by the owner in the Web UI")
    setup.add_argument("--url",default=DEFAULT_URL);setup.add_argument("--name")
    setup.add_argument("--autostart",action="store_true")
    subs.add_parser("run",help="Run the configured node in the foreground")
    subs.add_parser("enable-service",help="Install an own-user autostart service")
    subs.add_parser("status",help="Read local pairing status without printing tokens")
    token=subs.add_parser("token",help="Store an MCP-only access token typed by the owner")
    token.add_argument("--url",default=DEFAULT_URL)
    subs.add_parser("bridge",help="Serve stdin/stdout MCP for clients without remote HTTP support")
    doctor=subs.add_parser("doctor",help="Read-only public HTTPS/authentication diagnostics")
    doctor.add_argument("--url",default=DEFAULT_URL);doctor.add_argument("--report",type=Path)
    native=subs.add_parser("verify-local",help="Real native tool tests in a temporary workspace")
    native.add_argument("--binary",type=Path);native.add_argument("--report",type=Path)
    verify=subs.add_parser("verify",help="Authorized remote acceptance; no administrator credential is collected")
    verify.add_argument("--url",default=DEFAULT_URL);verify.add_argument("--node")
    verify.add_argument("--workdir");verify.add_argument("--report",type=Path)
    add_commands(subs)
    args=parser.parse_args(argv)
    try:
        if args.command in ("server", "ctl", "rpc", "auth", "agent", "host"):
            return run_control(args)
        home=state_dir(args.home)
        if args.command=="install":
            print(install_agent(home));return 0
        if args.command=="setup":
            base=origin(args.url);binary=install_agent(home);cfg=configure(home,base,binary)
            print("Log in at "+base+"/login; Settings -> System & nodes -> Pair device.")
            print("This node executes with your OS user permissions. The workspace is NOT a security sandbox.")
            code=getpass.getpass("Paste the one-time pairing code (hidden): ").strip()
            if not code:raise SafetyError("Pairing code is required")
            cmd=[str(binary),"nexus","pair","--endpoint",base,"--code",code]
            if args.name:cmd.extend(["--name",args.name])
            result=subprocess.run(cmd,env=agent_env(cfg),capture_output=True,text=True)
            if result.returncode:raise SafetyError("Pairing failed; obtain a fresh code and check the server (credentials not logged)")
            print(result.stdout.strip())
            if args.autostart:install_service(home);print("User autostart service installed.")
            else:print("Next: python meadeo.py run (leave running), or python meadeo.py enable-service")
            return 0
        if args.command=="run":return run(home)
        if args.command=="enable-service":
            load_json(home/"device.json");print("Service installed:",install_service(home));return 0
        if args.command=="status":
            cfg=load_json(home/"device.json")
            return subprocess.call([cfg["binary"],"nexus","status","--json"],env=agent_env(cfg))
        if args.command=="token":
            value=getpass.getpass("MCP Access Token from Settings -> MCP access (hidden): ").strip()
            if not value:raise SafetyError("Empty token")
            save_json(home/"client.json",{"url":origin(args.url),"token":value})
            print("Saved privately; never place this file in Git.");return 0
        if args.command=="bridge":return bridge(home)
        if args.command=="doctor":
            v=Verification();http_public(args.url,v);report=v.report()
        elif args.command=="verify-local":
            report=local(args.binary or install_agent(home))
        elif args.command=="verify":
            base=origin(args.url)
            cfg=load_json(home/"client.json") if (home/"client.json").exists() else {}
            value=cfg.get("token") if cfg.get("url")==base else None
            value=value or os.environ.get("MEADEO_MCP_TOKEN") or getpass.getpass("MCP Access Token (hidden): ").strip()
            if not value:raise SafetyError("MCP token required; anonymous mode is never enabled")
            report=live(base,value,args.node,args.workdir)
        else:raise SafetyError("Unknown command")
        if args.report:
            args.report.parent.mkdir(parents=True,exist_ok=True)
            save_json(args.report,report)
        print(json.dumps(report,ensure_ascii=False,indent=2))
        return 0 if report["passed"] else 1
    except (SafetyError,ProtocolError,AssertionError,OSError,ValueError,subprocess.SubprocessError) as e:
        print("ERROR:",str(e),file=sys.stderr);return 1
    except KeyboardInterrupt:
        print("Cancelled.",file=sys.stderr);return 130
