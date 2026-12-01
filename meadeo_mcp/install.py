"""Pinned, checksum-verified AgentDock installation in an isolated user directory."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from urllib.parse import urlsplit
import zipfile
from .security import SafetyError, archive_path, load_json, origin, platform_key, private, save_json

LOCK = json.loads(Path(__file__).with_name("releases.json").read_text())
MAX_ARCHIVE = 160 * 1024 * 1024
MAX_UNPACKED = 600 * 1024 * 1024

class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urlsplit(newurl)
        if p.scheme != "https" or not (p.hostname == "github.com" or (p.hostname or "").endswith(".githubusercontent.com")):
            raise SafetyError("Unexpected release redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024), b""): h.update(chunk)
    return h.hexdigest()

def extract(archive: Path, target: Path):
    """Do not use extractall: reject traversal, links, duplicates, and huge payloads."""
    seen, total = set(), 0
    def write(name, size, source, directory=False):
        nonlocal total
        relative = archive_path(name)
        if str(relative).casefold() in seen: raise SafetyError("Duplicate archive path")
        seen.add(str(relative).casefold()); total += size
        if total > MAX_UNPACKED: raise SafetyError("Archive too large")
        dest = target/relative
        if directory:
            dest.mkdir(parents=True, exist_ok=True); return
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as out:
            remaining = size
            while remaining:
                chunk = source.read(min(remaining, 1024*1024))
                if not chunk: raise SafetyError("Truncated archive entry")
                out.write(chunk); remaining -= len(chunk)
        if source.read(1): raise SafetyError("Archive entry size mismatch")
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode): raise SafetyError("Archive links are not allowed")
                with z.open(info) as src:
                    write(info.filename, info.file_size, src, info.is_dir())
    else:
        with tarfile.open(archive, "r:gz") as t:
            for info in t:
                if not (info.isfile() or info.isdir()): raise SafetyError("Archive special entry refused")
                if info.isdir(): write(info.name, 0, None, True)
                else:
                    with t.extractfile(info) as src: write(info.name, info.size, src)

def install_agent(home: Path) -> Path:
    key = platform_key(); asset = LOCK["assets"][key]
    release = home/"agentdock"/LOCK["agentdock_version"]/key
    receipt = release/"meadeo-receipt.json"
    if receipt.exists():
        saved = load_json(receipt); binary = release/saved["binary"]
        if digest(binary) != saved["binary_sha256"]: raise SafetyError("Installed binary changed; inspect before replacing it")
        return binary
    if release.exists(): raise SafetyError("Partial release exists; inspect/remove it before retrying")
    release.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".download-", dir=release.parent) as tmp:
        tmp = Path(tmp); archive = tmp/asset["name"]
        url = "https://github.com/uvwt/agentdock/releases/download/v"+LOCK["agentdock_version"]+"/"+asset["name"]
        op = urllib.request.build_opener(ReleaseRedirect())
        op.addheaders = [("User-Agent", "MeadeoMCP/0.1.0 (verified installer)")]
        with op.open(url, timeout=60) as response, archive.open("wb") as f:
            size = 0
            for chunk in iter(lambda:response.read(1024*1024), b""):
                size += len(chunk)
                if size > MAX_ARCHIVE: raise SafetyError("Download too large")
                f.write(chunk)
        if digest(archive) != asset["sha256"]: raise SafetyError("Release SHA-256 mismatch")
        tree = tmp/"tree"; tree.mkdir(); extract(archive, tree)
        name = "agentdock.exe" if key.startswith("windows") else "agentdock"
        candidates = [p for p in tree.rglob(name) if p.is_file()]
        if len(candidates) != 1: raise SafetyError("Unexpected release layout")
        binary = candidates[0]
        if os.name != "nt": binary.chmod(0o755)
        save_json(tree/"meadeo-receipt.json", {"binary":str(binary.relative_to(tree)), "binary_sha256":digest(binary), "archive_sha256":asset["sha256"]})
        os.replace(tree, release)
    return release/load_json(receipt)["binary"]

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def configure(home: Path, base: str, binary: Path):
    config = home/"device.json"
    if config.exists():
        data = load_json(config)
        if data["url"] != origin(base): raise SafetyError("Refusing to silently move an existing device to another server")
        return data
    workspace = Path.home()/"MeadeoWorkspace"
    workspace.mkdir(exist_ok=True, mode=0o700)
    data = {"url":origin(base),"binary":str(binary),"port":free_port(),"token":secrets.token_urlsafe(32),
            "workspace":str(workspace),"state":str(home/"device-state")}
    save_json(config, data)
    return data

def agent_env(config):
    env = os.environ.copy()
    env.update(AGENTDOCK_HOME=config["state"], AGENTDOCK_DEFAULT_DIR=config["workspace"],
               AGENTDOCK_AUTH_TOKEN=config["token"], AGENTDOCK_HOST="127.0.0.1",
               AGENTDOCK_PORT=str(config["port"]), AGENTDOCK_BROWSER_ENABLED="false",
               AGENTDOCK_ACP_ENABLED="false")
    # Go on macOS may reject an otherwise valid public chain when the process
    # runs outside the interactive login trust context. Use a PEM bundle as
    # fallback roots instead of disabling TLS verification.
    if sys.platform == "darwin":
        cert = next((p for p in (
            "/etc/ssl/cert.pem",
            "/opt/homebrew/etc/openssl@4/cert.pem",
            "/opt/homebrew/etc/openssl@3/cert.pem",
        ) if Path(p).is_file()), None)
        if cert:
            env.setdefault("SSL_CERT_FILE", cert)
            godebug = env.get("GODEBUG", "")
            if "x509usefallbackroots=" not in godebug:
                env["GODEBUG"] = (godebug + "," if godebug else "") + "x509usefallbackroots=1"
    return env

def install_service(home: Path):
    """Only current-user services. Never changes system security policy or uses sudo."""
    app = home/"app"; app.mkdir(exist_ok=True)
    package = Path(__file__).parent
    shutil.copytree(package, app/"meadeo_mcp", dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    launcher = app/"launch.py"
    launcher.write_text("from meadeo_mcp.cli import main\nraise SystemExit(main())\n")
    args = [sys.executable, str(launcher), "--home", str(home), "run"]
    system = platform_key().split("-")[0]
    if system == "darwin":
        path = Path.home()/"Library/LaunchAgents/com.meadeo.mcp-agent.plist"
        if path.exists(): raise SafetyError("Service already registered; use restart rather than overwrite")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"Label":"com.meadeo.mcp-agent","ProgramArguments":args,"RunAtLoad":True,
                   "KeepAlive":{"SuccessfulExit":False},"ThrottleInterval":10,
                   "StandardOutPath":str(home/"launcher.log"),"StandardErrorPath":str(home/"launcher.log")}
        path.write_bytes(plistlib.dumps(payload)); private(path)
        subprocess.run(["launchctl","bootstrap",f"gui/{os.getuid()}",str(path)], check=True)
    elif system == "linux":
        path = Path.home()/".config/systemd/user/meadeo-agent.service"
        if path.exists(): raise SafetyError("Service already registered; use restart rather than overwrite")
        path.parent.mkdir(parents=True, exist_ok=True)
        def quote(s): return '"'+s.replace('\\','\\\\').replace('"','\\"').replace('%','%%')+'"'
        command = " ".join(quote(s) for s in args)
        path.write_text("[Unit]\nDescription=Meadeo AgentDock user node\n[Service]\nType=simple\nExecStart="+command+
                        "\nRestart=on-failure\nRestartSec=10\nUMask=0077\n[Install]\nWantedBy=default.target\n")
        private(path)
        subprocess.run(["systemctl","--user","daemon-reload"], check=True)
        subprocess.run(["systemctl","--user","enable","--now","meadeo-agent"], check=True)
    else:
        path = home/"register-task.ps1"
        def psquote(s): return "'"+s.replace("'", "''")+"'"
        arguments = subprocess.list2cmdline(args[1:])
        script = "$ErrorActionPreference = 'Stop'\n"
        script += "$name = 'MeadeoMCP-' + $env:USERNAME\n"
        script += "if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'Task already exists; inspect before replacing' }\n"
        script += "$a = New-ScheduledTaskAction -Execute "+psquote(args[0])+" -Argument "+psquote(arguments)+"\n"
        script += "$t = New-ScheduledTaskTrigger -AtLogOn -User ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)\n"
        script += "$p = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited\n"
        script += "$s = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries\n"
        script += "Register-ScheduledTask -TaskName $name -Action $a -Trigger $t -Principal $p -Settings $s | Out-Null\nStart-ScheduledTask -TaskName $name\n"
        path.write_text(script, encoding="utf-8-sig"); private(path)
        subprocess.run(["powershell.exe","-NoProfile","-File",str(path)], check=True)
    return system
