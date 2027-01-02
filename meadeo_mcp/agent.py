"""Foreground Mac device agent with an origin-bound private identity."""
import asyncio
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache, partial
import stat
import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:
    pwd = None
import platform
import random
import re
import secrets
import signal
import socket
import subprocess
import threading
import time

from . import __version__, agent_drain
from . import (info_receipts, execution_lease, m9_protocol, m9_receipts, os_sandbox, path_policy, private_workspace, redaction, shared_policy,
               process_observer, search_protocol, process_protocol)
from .workspace_tools import READ_TOOLS, WRITE_TOOLS
from .file_tools import FileError
from .agent_protocol import (BINDING, CHANNEL, DRAIN_HEADER, M16_HEADER, M16_VERSION, RECEIPT_HEADER, RECEIPT_VERSION, CORRELATION, EVENT_TIME_HEADER, FILE_FRAME_LIMIT, FILE_HEADER, HEARTBEAT, STALE,
                             WORKSPACE_CONFIRM_HEADER, audit, bound, check_pairing, correlation, identifier, matches, parse_frame,
                             require_channel_runtime, secret, valid_path, valid_registration, valid_root_identity)
from .oauth import EndpointRefused, document, safe_url
from .security import SafetyError
from .server.config import version_one
from .server.state import AGENT_PROFILE, exists, open_home, publish, read_json

SECRET = "device-credential.json"
REF = "private/" + SECRET
SUPERVISOR_ID = secrets.token_hex(16)


def profile(cred):
    return {"schemaVersion": 1, "origin": cred["origin"], "instanceId": cred["instanceId"],
            "deviceId": cred["deviceId"], "credentialRef": REF}


def check_device(cred, origin, instance):
    if (not bound(cred, "device", origin) or cred["instanceId"] != instance or set(cred) !=
            {"schemaVersion", "kind", "instanceId", "origin", "deviceId", "token"}
            or not identifier(cred.get("deviceId")) or not secret(cred.get("token"), "md_")):
        raise SafetyError("Invalid device credential or server identity")


def pair(home, args):
    origin = safe_url(args.url, origin_only=True)
    with open_home(args.pairing_file.parent, "handoff") as source:
        grant = read_json(source.fd, args.pairing_file.name, strict=True)
    check_pairing(grant, origin)
    with home.private(create=True) as private:
        if exists(home.fd, AGENT_PROFILE) or exists(private, SECRET):
            raise SafetyError("Agent home already contains a device identity")
        if document(origin + "/healthz").get("instanceId") != grant["instanceId"]:
            raise SafetyError("Pairing target instance mismatch")
        fields = {k: grant[k] for k in ("grantId", "origin", "instanceId", "schemaVersion")}
        cred = document(origin + "/api/v1/devices/pair", body=json.dumps(fields).encode(),
                        headers={"Content-Type": "application/json", "Authorization": "Bearer " + grant["token"]})
        check_device(cred, origin, grant["instanceId"])
        try:
            publish(private, SECRET, cred, strict=True)
            publish(home.fd, AGENT_PROFILE, profile(cred), strict=True)
        except (OSError, SafetyError):
            raise SafetyError("Local publication failed after redemption. Revoke device " + cred["deviceId"]
                              + " before issuing another grant.") from None
    return {"paired": True, "deviceId": cred["deviceId"], "instanceId": cred["instanceId"]}


def identity(home):
    cfg = read_json(home.fd, AGENT_PROFILE, strict=True)
    if not version_one(cfg):
        raise SafetyError("Invalid agent profile")
    origin = safe_url(cfg.get("origin"), origin_only=True)
    with home.private() as private:
        cred = read_json(private, SECRET, strict=True)
    check_device(cred, origin, cfg.get("instanceId"))
    if cfg != profile(cred):
        raise SafetyError("Device profile binding mismatch")
    return cred


@lru_cache(maxsize=1)
def _platform_summary():
    system = platform.system()
    if system == "Darwin":
        version = platform.mac_ver()[0] or platform.release()
        return "Darwin", (f"macOS {version}" if version else "macOS"), "macos", ""
    if system == "Linux":
        release = ""
        try:
            with open("/proc/sys/kernel/osrelease", encoding="utf-8", errors="replace") as release_file:
                release = release_file.read().strip()
        except OSError:
            pass
        lowered = release.lower()
        if "microsoft" in lowered or "wsl" in lowered:
            environment = "wsl2" if ("wsl2" in lowered or "microsoft-standard" in lowered) else "wsl1"
            for executable in ("/mnt/c/Windows/System32/cmd.exe", "cmd.exe"):
                try:
                    completed = subprocess.run([executable, "/c", "ver"], capture_output=True,
                                               stdin=subprocess.DEVNULL, timeout=3)
                    output = ((completed.stdout or b"") + (completed.stderr or b"")).decode("utf-8", "replace")
                    match = re.search(r"(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", output)
                    if match:
                        build = int(match.group(3))
                        name = "Windows 11" if build >= 22000 else ("Windows 10" if match.group(1) == "10" else "Windows")
                        return "Windows", f"{name} ({match.group(0)})", "windows", environment
                except (OSError, subprocess.SubprocessError):
                    continue
            label = "WSL2" if environment == "wsl2" else "WSL1"
            return "Windows", f"Windows ({label} {release or platform.release()})", "windows", environment
        pretty, os_id = "", "linux"
        try:
            values = {}
            with open("/etc/os-release", encoding="utf-8", errors="replace") as release_file:
                for line in release_file:
                    if "=" in line:
                        key, value = line.rstrip("\n").split("=", 1)
                        values[key] = value.strip().strip('"')
            pretty = values.get("PRETTY_NAME") or values.get("NAME") or ""
            os_id = (values.get("ID") or "linux").lower()
        except OSError:
            pass
        return "Linux", (pretty or f"Linux {platform.release()}"), os_id, ""
    if system == "Windows":
        pieces = platform.version().split(".")
        try:
            major_i, minor_i, build_i = int(pieces[0]), int(pieces[1]), int(pieces[2])
        except (IndexError, ValueError):
            major_i, minor_i, build_i = 10, 0, 0
        ubr = None
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
                try:
                    ubr = int(winreg.QueryValueEx(key, "UBR")[0])
                except OSError:
                    ubr = None
                try:
                    build_i = int(winreg.QueryValueEx(key, "CurrentBuildNumber")[0])
                except OSError:
                    pass
        except (ImportError, OSError):
            pass
        name = "Windows 11" if build_i >= 22000 else ("Windows 10" if major_i == 10 else "Windows")
        version_text = f"{major_i}.{minor_i}.{build_i}" + (f".{ubr}" if ubr is not None else "")
        return "Windows", f"{name} ({version_text})", "windows", ""
    return system, f"{system} {platform.release()}".strip(), system.lower() or "unknown", ""


def device_info():
    system, version, os_id, environment = _platform_summary()
    info = {"hostname": socket.gethostname(), "os": system, "osVersion": version, "osId": os_id,
            "architecture": platform.machine(),
            "agentVersion": __version__, "capabilities": [
                "get_device_info", "list_devices", "list_workspaces",
                "list_directory", "get_file_info", "read_file", "read_multiple_files",
                "create_directory", "write_file", "move_file", "edit_block",
                "start_search", "list_searches", "get_more_search_results", "stop_search",
                "start_process", "read_process_output", "interact_with_process",
                "list_sessions", "list_processes", "kill_process"]}
    if environment:
        info["osEnvironment"] = environment
    return info


def confirm_workspace(registration, files=False):
    if not valid_registration(registration):
        raise SafetyError("Invalid workspace registration")
    reply = {"registration": registration}
    try:
        root = Path(registration["requestedPath"]).resolve(strict=True)
        if not stat.S_ISDIR(root.stat().st_mode):
            return {**reply, "reason": "not_directory"}
        if valid_path(str(root)):
            if files:
                from .file_tools import root_handle
                with root_handle(str(root)) as fd:
                    st = os.fstat(fd)
                reply["rootIdentity"] = [st.st_dev, st.st_ino]
            return {**reply, "canonicalRoot": str(root)}
    except NotADirectoryError:
        return {**reply, "reason": "not_directory"}
    except FileNotFoundError:
        return {**reply, "reason": "root_missing"}
    except (FileError, OSError, RuntimeError, ValueError):
        pass
    return {**reply, "reason": "root_unavailable"}


STATUS = "channel-status.json"


def observe(private, binding, state, last=None):
    if private is not None:
        publish(private, STATUS, {"deviceId": binding["deviceId"], "epoch": binding["epoch"], "state": state,
                                  "lastHeartbeat": last}, replace=True, strict=True)


def channel_status(private, cred):
    if not exists(private, STATUS):
        return {"epoch": None, "status": "offline", "lastHeartbeat": None}
    row = read_json(private, STATUS, strict=True)
    if row["deviceId"] != cred["deviceId"]:
        raise SafetyError("Unexpected device status binding")
    last = row["lastHeartbeat"]
    online = row["state"] == "online" and last and 0 <= time.time()-datetime.fromisoformat(last).timestamp() < STALE
    return {"epoch": row["epoch"], "status": "online" if online else "offline", "lastHeartbeat": last}


@dataclass(frozen=True)
class BoundRoot:
    revision: int
    confirmation: dict
    invalid: bool = False
    gate: threading.RLock = field(default_factory=threading.RLock, compare=False, repr=False)


class WorkspaceBindings:
    """Owned by one authenticated connection. File tasks can only look up entries."""
    def __init__(self, journal=None, private=None):
        self.journal = journal
        self.private = private
        self.m16_capable = private is not None
        self.m9_binding = None
        self.m9_controls = None
        self.m9_supervisor = None
        self.m9_receipts = private
        self.m9_memory = {}
        self.m9_lock = threading.Lock()
        self.searches = self.processes = None
        self.lifecycle = threading.Lock()  # serialize bind/forget, not task admission
        self.entries = {}
        self.retired = {}  # keep in-flight gate until its cleanup is proved
        self.closed = False
        self.process_root_notice = False
        self.root_notices = {}  # at most one per invalid bound workspace
        self.unclean = set()
        self.receipts = set()  # separately bounded from ordinary process/file handlers
        self.lock = threading.Lock()

    @staticmethod
    def _task_paths(tool, args):
        if tool in ("write_file", "create_directory", "list_directory", "get_file_info", "read_file", "start_search"):
            return [args.get("path")] if isinstance(args.get("path"), str) else []
        if tool == "edit_block":
            return [args.get("file_path")] if isinstance(args.get("file_path"), str) else []
        if tool == "move_file":
            return [v for k in ("source", "destination") if isinstance((v := args.get(k)), str)]
        if tool == "read_multiple_files":
            return list(args.get("paths", [])) if isinstance(args.get("paths"), list) else []
        return []

    def _m16_execution(self, task, reply):
        from .file_tools import parts
        raw = task.get("m16")
        if (not isinstance(raw, dict)
                or set(raw) != {"namespace", "mode", "sharedTarget", "writable", "sharedPaths"}
                or not private_workspace.valid_namespace(raw["namespace"])
                or raw["mode"] not in ("private", "shared")
                or type(raw["writable"]) is not bool
                or not private_workspace.valid_shared_paths(raw["sharedPaths"])):
            raise FileError("m16_context_invalid")
        if self.private is None:
            raise FileError("m16_private_unavailable")
        if not self.m16_capable:
            raise FileError("os_isolation_unavailable")
        namespace, mode, shared_target = raw["namespace"], raw["mode"], raw["sharedTarget"]
        shared_paths = tuple(raw["sharedPaths"])
        writable = raw["writable"]
        if mode == "private":
            if shared_target is not None:
                raise FileError("m16_context_invalid")
            # Direct workspace mode: run file operations on the confirmed
            # canonical workspace root without the bounded private snapshot copy
            # or per-shared-path scanning. The server still enforces the signed
            # M16 target and OAuth scopes.
            return {"mode": "private", "namespace": namespace, "base": None,
                    "root": reply["canonicalRoot"], "rootIdentity": reply["rootIdentity"],
                    "canonicalRoot": reply["canonicalRoot"], "sharedTarget": None, "writable": writable}
        if not isinstance(shared_target, str) or not parts(shared_target):
            raise FileError("m16_context_invalid")
        if shared_target not in shared_paths:
            raise FileError("m16_context_invalid")
        if task["tool"] in process_protocol.SCHEMAS or task["tool"] in search_protocol.SCHEMAS:
            raise FileError("shared_boundary_conflict")
        paths = self._task_paths(task["tool"], task["arguments"])
        if not paths:
            raise FileError("shared_boundary_conflict")
        for path in paths:
            try:
                names = parts(path)
            except FileError:
                raise FileError("shared_boundary_conflict") from None
            if not names or not path_policy.within(path, shared_target):
                raise FileError("shared_boundary_conflict")
        shared_policy.verify(self.private, reply["canonicalRoot"], reply["rootIdentity"], shared_target)
        return {"mode": "shared", "namespace": namespace, "base": None, "root": reply["canonicalRoot"],
                "rootIdentity": reply["rootIdentity"], "canonicalRoot": reply["canonicalRoot"],
                "sharedTarget": shared_target, "writable": writable}

    def _sandbox_context(self, context, *, read_paths=(), read_literals=(), writable=None):
        base, namespace, root = context["base"], context["namespace"], context["root"]
        if context["mode"] != "private" or not base:
            raise FileError("shared_boundary_conflict")
        agent_private = os.path.dirname(os.path.dirname(base))
        forbidden = [context["canonicalRoot"], agent_private, "/private/tmp", "/tmp"]
        if pwd is not None:
            try:
                home = pwd.getpwuid(os.geteuid()).pw_dir
            except KeyError:
                home = None
        else:
            home = os.path.expanduser("~")
        if home:
            forbidden.append(home)
        try:
            with os.scandir(os.path.dirname(base)) as entries:
                for entry in entries:
                    if entry.name != namespace:
                        forbidden.append(entry.path)
        except OSError:
            pass
        root_writable = bool(context.get("writable", True)) if writable is None else bool(writable)
        writable_subdirs = ["home", "tmp", "cache"] + (["root"] if root_writable else [])
        try:
            os_sandbox.ensure_isolation(base, forbidden, parent_pid=os.getpid(), read_paths=read_paths,
                                        read_literals=read_literals,
                                        writable_subdirs=writable_subdirs, probe_dir=root,
                                        root_writable=root_writable)
        except os_sandbox.SandboxUnavailable:
            raise FileError("os_isolation_unavailable") from None
        profile = os_sandbox.profile(base, read_paths=read_paths, read_literals=read_literals, writable=True,
                                     writable_subdirs=writable_subdirs, exec_private=False,
                                     root_writable=root_writable)
        return {**context, "profile": profile}

    def fence(self, wid=None):
        # Socket-order cutover: queued work must recheck identity after admission.
        with self.lock:
            if wid is None:
                self.closed = True
                self.retired.update(self.entries)
                self.entries.clear()
                self.root_notices.clear()
            else:
                entry = self.entries.pop(wid, None)
                if entry:
                    self.retired[wid] = entry
                self.root_notices.pop(wid, None)

    def drain_retired(self, wid):
        with self.lock:
            targets = [(k,e) for k,e in self.retired.items() if wid is None or k == wid]
        end = time.monotonic() + 2.5
        for _, entry in targets:
            if not entry.gate.acquire(timeout=max(0, end-time.monotonic())):
                return False
            entry.gate.release()
        if not self.cleanup(wid):
            return False
        with self.lock:
            for k, e in targets:
                if self.retired.get(k) is e:
                    self.retired.pop(k)
            uncertain = bool(self.unclean) if wid is None else wid in self.unclean
        if uncertain:
            from .file_tools import MUTATION_LOCK
            if not self.journal or not MUTATION_LOCK.acquire(timeout=.25):
                return False
            try:
                if not self.journal.clear_if_absent():
                    return False
                with self.lock:
                    self.unclean.clear()
            finally:
                MUTATION_LOCK.release()
        return True

    def forget(self, wid=None):
        with self.lifecycle:
            self.fence(wid)
            return self.drain_retired(wid)

    def cleanup(self, wid):
        procs = not self.processes or self.processes.forget(wid)
        searches = not self.searches or self.searches.forget(wid)
        return procs and searches

    def bind(self, reg, revision, expected, cancelled=None):
        cancelled = cancelled or threading.Event()
        reply = confirm_workspace(reg, files=True)
        wid = reg["workspaceId"]
        with self.lifecycle:
            with self.lock:
                if self.closed or cancelled.is_set():
                    return {"registration":reg, "reason":"root_unavailable"}
                existing = self.entries.get(wid)
                if existing and existing.revision == revision and existing.invalid:
                    return {"registration": reg, "reason": "root_unavailable"}
                if reply.get("reason") == "root_unavailable":
                    return reply
                matched = ("canonicalRoot" in reply and reply["canonicalRoot"] == expected["canonicalRoot"]
                           and valid_root_identity(expected.get("rootIdentity"))
                           and expected["rootIdentity"] == reply.get("rootIdentity"))
                new = BoundRoot(revision, reply)
                if matched and existing == new:
                    return reply
            self.fence(wid)
            cleaned = self.drain_retired(wid)
            if not cleaned:
                audit("agent.workspace_cleanup_unconfirmed", workspaceId=wid, generation=revision)
                if matched:
                    return {"registration": reg, "reason": "root_unavailable"}
            if matched:
                with self.lock:
                    if self.closed or cancelled.is_set():
                        return {"registration": reg, "reason": "root_unavailable"}
                    self.entries[wid] = new
        return reply

    def execute(self, task, call_id=None, ids=None):
        from .file_tools import exact_binding, execute
        from .workspace_tools import permission as needed
        wid, revision, tool = task["workspaceId"], task["workspaceRevision"], task["tool"]
        def check_lease():
            if tool in execution_lease.TOOLS:
                execution_lease.check(task.get('leaseExpiresAt'))

        try:
            check_lease()
        except FileError as exc:
            return {'code': str(exc)}
        with self.lock:
            entry = self.entries.get(wid)
            if not entry or entry.revision != revision:
                return {"code": "workspace_registration_changed"}
            reply = entry.confirmation
            reg = reply["registration"]
            permission = needed(tool)
            if reg["subject"] != task["subject"] or permission not in reg["permissions"]:
                return {"code": "workspace_registration_changed"}
            if entry.invalid and tool != "kill_process":
                return {"code": "workspace_reregistration_required"}

        m16_context = None
        if "m16" in task:
            try:
                m16_context = self._m16_execution(task, reply)
            except FileError as exc:
                return {"code": str(exc)}
        active_root = m16_context["root"] if m16_context else reply["canonicalRoot"]
        active_identity = m16_context["rootIdentity"] if m16_context else reply["rootIdentity"]
        namespace = (m16_context["namespace"]
                     if m16_context is not None and m16_context.get("base") is not None else None)
        private_mode = m16_context is not None and m16_context["mode"] == "private"

        def lost_root():
            # Only retire the generation actually inspected. Signal owned session
            # workers; they retain the cleanup obligation until the group is gone.
            with self.lock:
                if self.entries.get(wid) is not entry:
                    raise FileError("workspace_registration_changed")
                self.entries[wid] = replace(entry, invalid=True)
                if tool == 'start_process' and ids and self.process_root_notice:
                    self.root_notices[wid] = {**ids, 'type':'process_root_invalid', 'workspaceId':wid,
                                              'workspaceRevision':revision, 'rootIdentity':reply['rootIdentity']}
            if self.searches:
                self.searches.stop_generation(wid, revision, reg["subject"], namespace)
            if self.processes:
                self.processes.stop_generation(wid, revision, reg["subject"], namespace)
            raise FileError("workspace_reregistration_required")

        @contextmanager
        def registered_root(unavailable):
            from .file_tools import approved_root
            with ExitStack() as stack:
                try:
                    root = stack.enter_context(approved_root(active_root, unavailable))
                except FileError as exc:
                    if private_mode:
                        raise FileError("m16_private_unavailable") from None
                    if str(exc) == "workspace_reregistration_required":
                        with entry.gate:
                            lost_root()
                    raise
                yield root

        @contextmanager
        def permit(fd):
            st = os.fstat(fd)
            with entry.gate:
                with self.lock:
                    if self.entries.get(wid) is not entry:
                        raise FileError('workspace_registration_changed')
                if [st.st_dev, st.st_ino] != active_identity:
                    if private_mode:
                        raise FileError("m16_private_unavailable")
                    lost_root()
                check_lease()
                try:
                    yield
                except FileError as exc:
                    if ((self.journal and self.journal.record['stage'] is not None) or
                            str(exc) == 'staging_cleanup_unconfirmed'):
                        with self.lock:
                            self.unclean.add(wid)
                    raise

        @contextmanager
        def admission():
            with registered_root('file_unavailable') as fd, permit(fd):
                yield fd

        if tool in process_protocol.SCHEMAS:
            if tool == 'start_process':
                sb = task.get('startBinding')
                if self.m9_controls is not None:
                    if (not isinstance(sb, dict) or not m9_protocol.valid_start_binding(sb)
                            or self.m9_binding is None or self.m9_supervisor is None
                            or sb['deviceEpoch'] != self.m9_binding['epoch']
                            or sb['supervisorId'] != self.m9_supervisor
                            or sb['workspaceId'] != task['workspaceId']
                            or sb['workspaceRevision'] != task['workspaceRevision']
                            or sb['callId'] != call_id):
                        return {'code': 'process_unavailable'}
                elif sb is not None:
                    return {'code': 'process_unavailable'}
            process_m16 = None
            if m16_context is not None:
                if m16_context["mode"] != "private":
                    return {"code": "shared_boundary_conflict"}
                if m16_context.get("base") is not None:
                    try:
                        process_m16 = self._sandbox_context(m16_context)
                    except FileError as exc:
                        return {"code": str(exc)}
            try:
                if tool == 'kill_process':
                    # Only an existing SID in this registration and channel.
                    # No pathname access or stream disclosure on cleanup.
                    with self.lock:
                        if self.entries.get(wid) is not entry or self.processes is None:
                            return {"code":"workspace_registration_changed"}
                        session = self.processes.lookup(task, namespace=namespace)
                        session.stop.set()
                    if not session.done.wait(2.6):
                        snapshot = session.summary()
                        if snapshot['process_state'] == 'running':
                            snapshot['code'] = 'process_cleanup_unconfirmed'
                        return snapshot
                    return session.summary()
                with registered_root('process_unavailable') as root:
                    if self.processes is None:
                        return {'code':'process_unavailable'}
                    if tool == 'start_process':
                        session = self.processes.start(root, task, call_id, permit, admission, m16=process_m16)
                    else:
                        with permit(root):
                            if tool in ('list_sessions','list_processes'):
                                return self.processes.listing(task, namespace=namespace)
                            session = self.processes.lookup(task, namespace=namespace)
                            if tool == 'interact_with_process':
                                written, error = session.write(task['arguments'], check_lease)
                if tool=='start_process':
                    session.done.wait(min(.65, task['arguments'].get('timeout_ms',1000)/1000))
                if tool=='interact_with_process':
                    if not error:
                        session.done.wait(min(.65,task['arguments'].get('timeout_ms',1000)/1000))
                    return {**session.page({}),'writtenBytes':written,**({'code':error} if error else {})}
                return session.page(task['arguments'])
            except FileError as exc:
                details = exc.details if self.process_root_notice and tool == 'start_process' else {}
                return {"code": str(exc) if str(exc) in process_protocol.ERRORS else "process_unavailable", **details}
            except OSError:
                return {"code":"process_start_failed"}
        if tool in search_protocol.SCHEMAS:
            session = None
            search_m16 = None
            if m16_context is not None:
                if m16_context["mode"] != "private":
                    return {"code": "shared_boundary_conflict"}
                if m16_context.get("base") is not None:
                    try:
                        repo_root = str(Path(__file__).resolve().parent.parent)
                        package_dir = str(Path(__file__).resolve().parent)
                        search_m16 = self._sandbox_context(
                            m16_context, read_paths=(package_dir,), read_literals=(repo_root,), writable=False)
                    except FileError as exc:
                        return {"code": str(exc)}
            try:
                with registered_root("search_unavailable") as root:
                    with permit(root):
                        manager = self.searches
                        if not manager:
                            raise FileError("search_unavailable")
                        if tool == "start_search":
                            def worker_lost():
                                with entry.gate:
                                    with self.lock:
                                        if self.entries.get(wid) is not entry:
                                            return
                                        self.root_notices[wid] = {**ids, 'workspaceId':wid,
                                            'workspaceRevision':revision, 'rootIdentity':reply['rootIdentity']}
                                    with suppress(FileError):
                                        lost_root()
                            session = manager.start(task,reply,call_id,admission,worker_lost,m16=search_m16)
                if tool == "start_search":
                    manager.await_start(session)
                    result = manager.page(session,0,task["arguments"].get("pageSize",8),True)
                else:
                    result = manager.execute(task, namespace=namespace)
                with registered_root("search_unavailable") as root, permit(root):
                    return result
            except FileError as exc:
                result = {"code": str(exc)}
                if tool == 'start_search' and str(exc) != 'search_cleanup_unconfirmed':
                    if session is None:
                        result['searchCleanup'] = 'not_spawned'
                    elif 'searchCleanup' in exc.details:
                        result['searchCleanup'] = exc.details['searchCleanup']
                return result
            except OSError as exc:
                audit("agent.search_operation_failed", call_id=call_id, errno=exc.errno, tool=tool,
                      workspaceId=wid, generation=revision)
                return {"code": "search_unavailable"}
        def publication_audit(event, **fields):
            audit(event, tool=tool, call_id=call_id, workspaceId=wid,
                  generation=revision, **fields)

        options = {"audit_event": publication_audit}
        if self.journal is not None:
            options["staging"] = partial(self.journal.staging, call_id=call_id)
        shared_mode = m16_context is not None and m16_context["mode"] == "shared"
        if shared_mode and task["tool"] in READ_TOOLS:
            try:
                with registered_root("file_unavailable") as root, permit(root):
                    with shared_policy.snapshot(self.private, m16_context["canonicalRoot"],
                                                m16_context["rootIdentity"],
                                                m16_context["sharedTarget"]) as snap:
                        @contextmanager
                        def snapshot_permit(fd):
                            check_lease()
                            yield
                        with exact_binding():
                            result = execute(snap["root"], tool, task["arguments"], snapshot_permit,
                                             check_lease=check_lease)
                        if not result.get("code"):
                            shared_policy.verify(self.private, m16_context["canonicalRoot"],
                                                 m16_context["rootIdentity"],
                                                 m16_context["sharedTarget"])
                    return result
            except FileError as exc:
                return {"code": str(exc)}
        if shared_mode:
            options["require_precondition"] = True
        result = None
        if shared_mode:
            try:
                with shared_policy.mutation(self.private, m16_context["canonicalRoot"],
                                            m16_context["rootIdentity"],
                                            m16_context["sharedTarget"], task) as shared:
                    options["expected"] = shared["expected"]
                    options["proof"] = shared["proof"]
                    options["accept"] = shared["accept"]
                    with exact_binding():
                        result = execute(active_root, tool, task["arguments"], permit,
                                         check_lease=check_lease, **options)
                    shared["result"] = result
            except FileError as exc:
                if result is None:
                    return {"code": str(exc)}
                audit("agent.publication_unconfirmed", tool=tool, call_id=call_id,
                      reason=str(exc), workspaceId=wid, generation=revision)
                return {"code": "publication_unconfirmed", **result}
        else:
            result = execute(active_root, tool, task["arguments"], permit,
                             check_lease=check_lease, **options)
        if result.get("code") in {"workspace_boundary", "unsafe_parent", "not_found", "permission_denied", "file_unavailable"}:
            try:
                with registered_root("file_unavailable") as root, permit(root):
                    pass
            except FileError as exc:
                if private_mode and str(exc) == "workspace_reregistration_required":
                    return {"code": "m16_private_unavailable"}
                return {"code": str(exc)}
        return result


async def connected(ws, cred, private=None, heartbeat_ready=None):
    welcome = parse_frame(await asyncio.wait_for(ws.recv(), 4))
    binding = {k: welcome[k] for k in BINDING}
    timed = welcome.get("eventTime") is True
    welcome_fields = {"instanceId", "eventTime"} if timed else {"instanceId"}
    durable = private is not None and timed and welcome.get("infoReceipts") is True
    if durable:
        welcome_fields.add("infoReceipts")
    confirmations = durable and welcome.get('infoConfirmations') is True
    if confirmations:
        welcome_fields.add('infoConfirmations')
    files = type(welcome.get("fileTools")) is int and welcome["fileTools"] == 2
    lease = (files and private is not None and type(welcome.get('executionLease')) is int
             and welcome['executionLease'] == execution_lease.VERSION)
    if lease:
        welcome_fields.add('executionLease')
    if files:
        welcome_fields.add("fileTools")
    searches = files and type(welcome.get("searchTools")) is int and welcome["searchTools"] == 2
    if searches:
        welcome_fields.add("searchTools")
    processes = files and type(welcome.get('processTools')) is int and welcome['processTools'] == 1
    final_ack = processes and welcome.get('processFinalAck') is True
    root_notice = processes and welcome.get('processRootNotice') is True
    if root_notice:
        welcome_fields.add('processRootNotice')
    if final_ack:
        welcome_fields.add('processFinalAck')
    if processes:
        welcome_fields.add('processTools')
    m9_controls = (processes and private is not None and process_observer.available()
                   and welcome.get("controls") is True)
    if m9_controls:
        welcome_fields.add("controls")
    ticket = welcome.get("drainTicket")
    if files and private is not None and secret(ticket, "mc_"):
        welcome_fields.add("drainTicket")
    if (not matches(welcome, binding, "connected", welcome_fields) or binding["deviceId"] != cred["deviceId"]
            or welcome["instanceId"] != cred["instanceId"]):
        raise SafetyError("Device channel identity mismatch")
    audit("agent.connected", executionLease=execution_lease.VERSION if lease else 0, **binding)
    journal = agent_drain.SessionJournal(private, cred, binding["epoch"], ticket) if ticket else None
    registrations = WorkspaceBindings(journal, private)
    if processes:
        if os.name == "nt":
            from .process_sessions_win import Processes
        else:
            from .process_sessions import Processes
        registrations.processes = Processes(private)
    registrations.m9_binding = dict(binding)
    registrations.m9_controls = (m9_protocol.parse_capabilities(m9_protocol.capability_header())
                                 if m9_controls else None)
    registrations.m9_supervisor = SUPERVISOR_ID if m9_controls else None
    registrations.process_root_notice = root_notice
    registrations.execution_lease = lease
    registrations.final_ack = final_ack
    registrations.info_confirmations = confirmations
    registrations.last_heartbeat = None
    registrations.heartbeat_ready = heartbeat_ready
    registrations.info_instance = cred["instanceId"] if durable else None
    observe(private, binding, "connecting")
    registrations.search_capable = searches
    if searches:
        from .search_sessions import SearchManager, ripgrep
        try:
            registrations.searches = SearchManager(binding, ripgrep(), private)
        except (OSError, RuntimeError):
            # Search initialization must not take other capabilities offline.
            audit("agent.search_unavailable", **binding)
    try:
        async with asyncio.TaskGroup() as tasks:
            try:
                await handle_channel(ws, binding, timed, files, tasks, registrations)
            finally:
                registrations.fence()
    except ExceptionGroup as exc:
        raise exc.exceptions[0] from None
    finally:
        if await asyncio.to_thread(registrations.forget) and journal and await asyncio.to_thread(journal.finish):
            audit("agent.session_drained", **binding)
        observe(private, binding, "offline", registrations.last_heartbeat)


def record_file_result(registrations, binding, ids, task, ticket, ack_time):
    with agent_drain.live_result(ids['call_id']):
        return _publish_file_result(registrations, binding, ids, task, ticket, ack_time)


def _publish_file_result(registrations, binding, ids, task, ticket, ack_time):
    journal = registrations.journal
    result = redaction.redact_result(task["tool"], registrations.execute(task, ids["call_id"]))
    body = {**ids, "instanceId": journal.record["instanceId"], "deviceId": binding["deviceId"],
            "epoch": binding["epoch"], "tool": task["tool"], "workspaceId": task["workspaceId"],
            "workspaceRevision": task["workspaceRevision"], "taskSha256": agent_drain.result_digest(task),
            "ackTime": ack_time, "agentTime": datetime.now(timezone.utc).isoformat(), "result": result}
    name = "file-result-" + ids["call_id"] + ".json"
    origin = journal.record["origin"]
    try:
        agent_drain.save_result(journal.private, name, {"body": body, "ticket": ticket, "origin": origin})
    except (OSError, SafetyError):
        # No verified durable copy. Try only the original observation, once;
        # do not repeat execution or fabricate a file result if delivery fails.
        audit("agent.result_not_saved", tool=task["tool"], **binding, **ids)
        try:
            agent_drain.send_result(origin, ticket, body)
        except (OSError, SafetyError):
            audit("agent.result_unconfirmed", reason="not_saved", **binding, **ids)
            return
    else:
        fingerprint = agent_drain.result_digest(body)
        audit("agent.result_saved", receiptSha256=fingerprint, tool=task["tool"], **binding, **ids)
        end = time.monotonic() + 8
        delay = .10
        while (remaining := end - time.monotonic()) > 0:
            try:
                agent_drain.deliver_result(journal.private, journal.record, name, timeout=min(remaining/2, 2))
                break
            except (OSError, SafetyError) as exc:
                status = exc.status if isinstance(exc, EndpointRefused) else None
                if status not in (None, 408, 429, 502, 503, 504):
                    audit("agent.result_unconfirmed", reason="refused", status=status, **binding, **ids)
                    return
                audit("agent.result_delivery_retry", status=status, receiptSha256=fingerprint, **binding, **ids)
                time.sleep(max(0, min(delay, end-time.monotonic())))
                delay = min(.8, 2*delay)
        else:
            audit("agent.result_unconfirmed", reason="delivery_deadline", **binding, **ids)
            return
    audit("agent.result", agentTime=body["agentTime"], tool=task["tool"], **binding, **ids)


async def file_reply(ws, binding, ids, task, registrations, ticket=None, ack_time=None):
    from .workspace_tools import READ_TOOLS
    if ticket:
        work = asyncio.create_task(asyncio.to_thread(record_file_result, registrations, binding, ids, task, ticket, ack_time))
        try:
            await asyncio.shield(work)
        except asyncio.CancelledError:
            with suppress(OSError, SafetyError, FileError, ValueError):
                await work
            raise
        except (OSError, SafetyError, FileError, ValueError) as exc:
            audit("agent.result_unconfirmed", reason=type(exc).__name__, **binding, **ids)
        finally:
            registrations.receipts.discard(ids['call_id'])
        return
    reply = await asyncio.to_thread(registrations.execute, task, ids["call_id"], ids)
    reply = redaction.redact_result(task["tool"], reply)
    result = {"type": "file_result", "workspaceId": task["workspaceId"], "workspaceRevision": task["workspaceRevision"],
              "tool": task["tool"], "result": reply, "agentTime": datetime.now(timezone.utc).isoformat()}
    raw = json.dumps({**binding, **ids, **result}, ensure_ascii=False)
    if len(raw.encode()) > FILE_FRAME_LIMIT:
        if task["tool"] not in READ_TOOLS:
            raise SafetyError("Oversize modification receipt")
        result["result"] = {"code": "result_frame_limit"}
        raw = json.dumps({**binding, **ids, **result}, ensure_ascii=False)
    await asyncio.wait_for(ws.send(raw), 2)
    if task['tool']=='start_process' and 'session_id' in reply:
        mgr=registrations.processes
        with mgr.lock:
            session=mgr.sessions.get(reply['session_id'])
            if session:
                session.published=True
    audit("agent.result", agentTime=result["agentTime"], tool=task["tool"], **binding, **ids)


async def confirm_info(ws, binding, ids, key, frame, private):
    # Finish the private-file operation before releasing the session/home lock,
    # even when the transport task is cancelled during a slow filesystem call.
    work = asyncio.create_task(asyncio.to_thread(info_receipts.confirm_evidence, private, key, frame))
    try:
        outcome = await asyncio.shield(work)
    finally:
        await work
    fields = dict(confirmationId=frame['confirmationId'], outcome=outcome)
    await asyncio.wait_for(ws.send(json.dumps({**binding, **ids, **fields, 'type': 'info_confirmation_reply'})), 2)
    audit('agent.info_confirmation', operation=frame['type'], originalEpoch=key['epoch'], **binding, **ids, **fields)


def _control_capability_label(registrations):
    return m9_protocol.capability_label(registrations.m9_controls) if registrations.m9_controls else "unsupported"


def _control_identity(frame, revision=False):
    return {
        "deviceId": frame["deviceId"], "epoch": frame["epoch"],
        "supervisorId": frame["supervisorId"], "sessionId": frame["sessionId"],
        "executionId": frame["executionId"], "lineageId": frame["lineageId"],
        "callId": frame["callId"],
        "revision": frame["currentRevision"] if revision else frame["revision"],
    }


def _control_session_match(session, frame, binding, supervisor, revision):
    start = session.start_binding
    if not isinstance(start, dict):
        return False, "control_binding_mismatch"
    if not session.identity_verified:
        return False, "unrecoverable"
    if (frame["deviceId"] != binding["deviceId"] or frame["epoch"] != binding["epoch"]
            or frame["deviceEpoch"] != binding["epoch"] or frame["supervisorId"] != supervisor
            or frame["executionId"] != session.execution_id or frame["sessionId"] != session.sid
            or frame["lineageId"] != start["lineageId"] or frame["callId"] != start["rootCallId"]
            or frame["workspaceId"] != start["workspaceId"]
            or frame["workspaceRevision"] != start["workspaceRevision"]):
        return False, "control_binding_mismatch"
    for key in ("contextId", "targetVersion", "conversation", "businessIssuer",
                "businessSubject", "businessTenant"):
        if frame[key] != start[key]:
            return False, "control_binding_mismatch"
    if revision:
        if frame["currentRevision"] != session.revision:
            return False, "control_revision_stale"
        if frame["newRevision"] <= session.revision:
            return False, "control_binding_mismatch"
    else:
        if frame["revision"] != session.revision:
            return False, "control_revision_stale"
        if frame["bindingId"] != start["bindingId"]:
            return False, "control_binding_mismatch"
    return True, None


def _control_denial(frame, revision, code, reason, registrations):
    capability = _control_capability_label(registrations)
    if capability == "unsupported":
        code = "control_unsupported"
    if revision:
        return m9_protocol.revision_result(
            frame, outcome="denied", code=code, reason=reason, capability=capability,
            group_state="unknown", group_gone=False)
    if code == "unrecoverable":
        return m9_protocol.error_result(
            frame, code="unrecoverable", reason=reason,
            unrecoverable_reason="execution_identity_unverified", capability=capability,
            group_state="unknown", group_gone=False)
    return m9_protocol.error_result(
        frame, code=code, reason=reason, capability="unsupported" if code == "control_unsupported" else capability,
        group_state="unknown", group_gone=False)


def _safe_unconfirmed_control(frame, revision, registrations, reason):
    capability = _control_capability_label(registrations)
    if revision:
        return m9_protocol.revision_result(
            frame, outcome="unknown", code="unable_to_confirm", reason=reason,
            capability=capability, group_state="unknown", group_gone=False)
    return m9_protocol.unknown_result(
        frame, code="unable_to_confirm", reason=reason, capability=capability)


def _lookup_control_receipt(registrations, frame, identity):
    with registrations.lock:
        cached = registrations.m9_memory.get(frame["controlId"])
    if cached is not None:
        if cached["messageId"] != frame["messageId"] or cached["identity"] != identity:
            raise m9_receipts.ReceiptConflict("Control receipt binding conflict")
        return cached
    return m9_receipts.lookup(registrations.m9_receipts, frame["controlId"],
                              message_id=frame["messageId"], identity=identity)


def _persist_control_receipt(registrations, frame, identity, kind, wires, binding):
    record = {"schemaVersion": 1, "controlId": frame["controlId"],
              "messageId": frame["messageId"], "kind": kind,
              "identity": identity, "wires": wires}
    m9_receipts.validate(record)
    try:
        m9_receipts.store(registrations.m9_receipts, record)
    except (m9_receipts.ReceiptConflict, SafetyError, OSError) as exc:
        audit("agent.control_receipt_unconfirmed", controlId=frame["controlId"],
              error=type(exc).__name__, **binding)
        return False
    with registrations.lock:
        if len(registrations.m9_memory) >= 64:
            registrations.m9_memory.pop(next(iter(registrations.m9_memory)))
        registrations.m9_memory[frame["controlId"]] = record
    return True


def process_control_frame(registrations, binding, frame):
    """Execute a validated M9 control/revision frame against one owned session."""
    revision = frame["type"] == m9_protocol.REVISION_TYPE
    if (registrations.m9_receipts is None or registrations.m9_supervisor is None
            or registrations.processes is None):
        return []
    identity = _control_identity(frame, revision)
    try:
        prior = _lookup_control_receipt(registrations, frame, identity)
    except m9_receipts.ReceiptConflict:
        audit("agent.control_binding_conflict", controlId=frame["controlId"], **binding)
        return []
    except (SafetyError, OSError) as exc:
        audit("agent.control_receipt_unavailable", controlId=frame["controlId"],
              error=type(exc).__name__, **binding)
        return []
    if prior is not None:
        return list(prior["wires"])
    session = registrations.processes.session_for_control(frame["sessionId"])
    if session is None:
        with registrations.m9_lock:
            try:
                prior = _lookup_control_receipt(registrations, frame, identity)
            except (m9_receipts.ReceiptConflict, SafetyError, OSError):
                return []
            if prior is not None:
                return list(prior["wires"])
            wire = _control_denial(frame, revision, "agent_execution_lost",
                                   "execution_not_found", registrations)
            if not _persist_control_receipt(registrations, frame, identity,
                                            "revision" if revision else "control", [wire], binding):
                return [_safe_unconfirmed_control(frame, revision, registrations, "receipt_store_failed")]
            return [wire]
    with session.control_lock:
        try:
            prior = _lookup_control_receipt(registrations, frame, identity)
        except (m9_receipts.ReceiptConflict, SafetyError, OSError):
            return []
        if prior is not None:
            return list(prior["wires"])
        matched, code = _control_session_match(
            session, frame, binding, registrations.m9_supervisor, revision)
        if not matched:
            wire = _control_denial(frame, revision, code, "session_binding_mismatch", registrations)
            kind = "revision" if revision else "control"
            if not _persist_control_receipt(registrations, frame, identity, kind, [wire], binding):
                return [_safe_unconfirmed_control(frame, revision, registrations, "receipt_store_failed")]
            return [wire]
        kind = "revision" if revision else "control"
        fallback = _safe_unconfirmed_control(frame, revision, registrations, "receipt_incomplete")
        try:
            with registrations.m9_lock:
                reserved = m9_receipts.reserve(
                    registrations.m9_receipts, frame["controlId"],
                    message_id=frame["messageId"], kind=kind,
                    identity=identity, fallback_wires=[fallback])
        except m9_receipts.ReceiptConflict:
            audit("agent.control_binding_conflict", controlId=frame["controlId"], **binding)
            return []
        except (SafetyError, OSError) as exc:
            audit("agent.control_receipt_unavailable", controlId=frame["controlId"],
                  error=type(exc).__name__, **binding)
            return [fallback]
        if not reserved:
            try:
                prior = _lookup_control_receipt(registrations, frame, identity)
            except m9_receipts.ReceiptConflict:
                audit("agent.control_binding_conflict", controlId=frame["controlId"], **binding)
                return []
            except (SafetyError, OSError):
                return [fallback]
            if prior is not None:
                return list(prior["wires"])
            return [fallback]
        if revision:
            result = session.bind_revision(frame)
            wires = [result]
        else:
            result, snapshots = session.apply_control(frame)
            wires = []
            if result.get("outcome") == "confirmed":
                wires.append(m9_protocol.ack_frame(frame))
            if result.get("outcome") == "confirmed" and result.get("action") == "pause":
                for stream in ("stdout", "stderr"):
                    snap = snapshots[stream]
                    wires.extend(m9_protocol.snapshot_frames(
                        frame, snapshot_id=secrets.token_hex(16), stream=stream,
                        retained=snap["data"], total_bytes=snap["totalBytes"],
                        dropped_bytes=snap["droppedBytes"], sha256_value=snap["sha256"]))
            wires.append(result)
        if not _persist_control_receipt(registrations, frame, identity, kind, wires, binding):
            return [fallback]
        return wires


async def handle_channel(ws, binding, timed, files, tasks, registrations):
    from .workspace_tools import WRITE_TOOLS, valid_args
    active = {}
    loop = asyncio.get_running_loop()
    confirmations = {}
    heartbeat_due = last_reply = loop.time()
    previous_diagnostic = None
    notice_job = None
    controls = {}
    control_order = asyncio.Lock()
    m9_jobs = {}

    async def notices_once():
        nonlocal previous_diagnostic
        with registrations.lock:
            notices = list(registrations.root_notices.values())
        for notice in notices:
            await asyncio.wait_for(ws.send(json.dumps({'type':'search_root_invalid', **binding, **notice})), 2)
        if registrations.processes:
            from .agent_protocol import audit_health
            diagnostic = audit_health()
            if registrations.final_ack and diagnostic and diagnostic != previous_diagnostic:
                await asyncio.wait_for(ws.send(json.dumps({**binding, **diagnostic, 'type':'audit_degraded'})), 2)
                previous_diagnostic = diagnostic
            for s in registrations.processes.finished(time.monotonic()):
                await asyncio.wait_for(ws.send(json.dumps({**binding,'type':'process_final',
                    'result':s.summary(),'agentTime':s.final_stamp})),2)
                if registrations.final_ack:
                    s.next_notice = time.monotonic() + s.notice_interval
                    s.notice_interval = min(8.0, s.notice_interval * 2)
                else:
                    s.notified = True  # Legacy peer has no recorded-frame capability.

    async def control(data, ids, rebind, cancelled):
        async with control_order:
            if data['type'] == 'forget_workspace':
                if not await asyncio.to_thread(registrations.forget, data['workspaceId']):
                    audit('agent.workspace_cleanup_unconfirmed', workspaceId=data['workspaceId'], **binding)
                    return
                result = {'type':'workspace_forgotten', 'messageId':data['messageId']}
                audit('agent.workspace_forgotten', workspaceId=data['workspaceId'], messageId=data['messageId'], **binding)
            else:
                if rebind:
                    reply = await asyncio.to_thread(registrations.bind, data['registration'], ids['revision'], data['expected'], cancelled)
                    audit('agent.workspace_binding', workspaceId=data['registration']['workspaceId'],
                          rootIdentity=reply.get('rootIdentity'), reason=reply.get('reason'), **binding, **ids)
                else:
                    reply = await asyncio.to_thread(confirm_workspace, data['registration'], files)
                result = {**ids, 'type':'workspace_result', 'confirmation':reply}
                audit('agent.workspace', workspaceId=reply['registration']['workspaceId'], reason=reply.get('reason'), **binding, **ids)
            await asyncio.wait_for(ws.send(json.dumps({**binding, **result})), 2)

    def schedule_control(data, ids, rebind=False):
        # An overloaded cleanup may remain unconfirmed. Never ACK an action not done.
        if len(controls) >= 16:
            audit('agent.control_unconfirmed', reason='capacity', messageId=data['messageId'], **binding)
            return
        wid = data.get('workspaceId') or data['registration']['workspaceId']
        cancelled = threading.Event()
        job = tasks.create_task(control(data, ids, rebind, cancelled))
        controls[job] = (wid, cancelled)
        job.add_done_callback(controls.pop)

    async def m9_reply(frame):
        work = asyncio.create_task(asyncio.to_thread(process_control_frame, registrations, binding, frame))
        try:
            wires = await asyncio.shield(work)
        except asyncio.CancelledError:
            with suppress(OSError, SafetyError):
                await work
            raise
        for wire in wires:
            raw = json.dumps(wire, ensure_ascii=False, separators=(",", ":"))
            if len(raw.encode()) > FILE_FRAME_LIMIT:
                raise SafetyError("Control frame too large")
            await asyncio.wait_for(ws.send(raw), 2)
        if wires:
            last = wires[-1]
            audit("agent.control", controlId=last.get("controlId"),
                  outcome=last.get("outcome"), detail=last.get("type"), **binding)

    def schedule_m9(frame):
        if len(m9_jobs) >= 16:
            audit("agent.control_unconfirmed", reason="capacity", controlId=frame.get("controlId"), **binding)
            return
        job = tasks.create_task(m9_reply(frame))
        m9_jobs[job] = frame.get("controlId")
        job.add_done_callback(m9_jobs.pop)

    while True:
        now = loop.time()
        if now - last_reply > STALE:
            raise TimeoutError
        if now >= heartbeat_due:
            await asyncio.wait_for(ws.send(json.dumps({**binding, 'type':'heartbeat'})), 2)
            if notice_job is None or notice_job.done():
                notice_job = tasks.create_task(notices_once())
            heartbeat_due = now + HEARTBEAT
        try:
            raw = await asyncio.wait_for(ws.recv(), max(0.01, heartbeat_due - loop.time()))
        except TimeoutError:
            continue
        data = parse_frame(raw, files)
        if registrations.final_ack and data.get('type') == 'process_final_recorded':
            # This is an acknowledgement, never an instruction. A late ACK
            # is neither authority for this epoch nor a reason to tear it down.
            if matches(data, binding, 'process_final_recorded', {'session_id','start_call_id','agentTime'}) and identifier(data['session_id']):
                with registrations.processes.lock:
                    session = registrations.processes.sessions.get(data['session_id'])
                    if (session and session.published and session.final_stamp and session.cid == data['start_call_id']
                            and session.final_stamp == data['agentTime'] and not session.notified):
                        session.notified = True
                        audit('process.final_recorded', start_call_id=session.cid, session_id=session.sid, **binding)
            else:
                audit('process.ack_discarded', reason='binding_or_shape', **binding)
            continue
        if ((registrations.search_capable and matches(data,binding,'search_root_recorded',{'workspaceId','messageId'}))
                or (registrations.process_root_notice and matches(data,binding,'process_root_recorded',{'workspaceId','messageId'}))):
            with registrations.lock:
                notice = registrations.root_notices.get(data['workspaceId'])
                if notice and notice['messageId'] == data['messageId']:
                    del registrations.root_notices[data['workspaceId']]
            continue
        if matches(data, binding, "heartbeat_ack"):
            last_reply = loop.time()
            if registrations.heartbeat_ready is not None:
                registrations.heartbeat_ready.set()
            registrations.last_heartbeat = datetime.now(timezone.utc).isoformat()
            observe(registrations.private, binding, "online", registrations.last_heartbeat)
            continue
        if data.get("type") in (m9_protocol.CONTROL_TYPE, m9_protocol.REVISION_TYPE):
            revision = data["type"] == m9_protocol.REVISION_TYPE
            if (not registrations.m9_controls or registrations.m9_supervisor is None
                    or registrations.processes is None or registrations.m9_receipts is None):
                audit("agent.control_discarded", reason="not_negotiated", **binding)
                continue
            valid = (m9_protocol.valid_revision_bind(data) if revision else m9_protocol.valid_handle(data))
            if (not valid or data["deviceId"] != binding["deviceId"]
                    or data["epoch"] != binding["epoch"]
                    or data["deviceEpoch"] != binding["epoch"]
                    or data["supervisorId"] != registrations.m9_supervisor):
                audit("agent.control_discarded", reason="binding_or_shape", **binding)
                continue
            schedule_m9(data)
            continue
        if registrations.info_instance and matches(data, binding, "lookup_receipt", CORRELATION | {"originalEpoch", "queryId"}):
            ids = correlation(data)
            epoch = data["originalEpoch"]
            if type(epoch) is not int or not 0 < epoch <= binding["epoch"] or not identifier(data["queryId"]):
                raise SafetyError("Invalid receipt lookup")
            original = {**binding, "epoch": epoch}
            key = info_receipts.dispatch(registrations.info_instance, original, ids)
            try:
                row = info_receipts.lookup(registrations.private, key)
            except info_receipts.BindingConflict:
                row = {'conflict': 'dispatch_binding', 'originalEpoch': epoch}
                audit('agent.receipt_conflict', originalEpoch=epoch, **binding, **ids)
            except info_receipts.STORAGE_ERRORS:
                audit("agent.receipt_unavailable", operation="lookup", **binding, **ids)
                row = None
            await ws.send(json.dumps({**binding, **ids, "type": "receipt_reply", "queryId": data["queryId"],
                                      "receipt": row}))
            audit("agent.receipt_lookup", originalEpoch=epoch, **binding, **ids)
            continue
        if registrations.info_confirmations and data['type'] in ('info_confirmed', 'receipt_committed'):
            from .server.info_history import ordered
            from re import fullmatch
            ids = correlation(data)
            if (not matches(data, binding, data['type'], CORRELATION | info_receipts.CONFIRM_FIELDS)
                    or not identifier(data['confirmationId']) or type(data['originalEpoch']) is not int
                    or not 0 < data['originalEpoch'] <= binding['epoch']
                    or (data['type'] == 'info_confirmed' and data['originalEpoch'] != binding['epoch'])
                    or not ordered(data['receivedAt'], data['executedAt']) or not isinstance(data['resultSha256'], str)
                    or not fullmatch('[0-9a-f]{64}', data['resultSha256'])):
                raise SafetyError('Invalid info confirmation')
            cid = ids['call_id']
            if cid not in confirmations and len(confirmations) < 16:
                key = info_receipts.dispatch(registrations.info_instance, dict(binding, epoch=data['originalEpoch']), ids)
                job = tasks.create_task(confirm_info(ws, binding, ids, key, data, registrations.private))
                confirmations[cid] = job
                job.add_done_callback(lambda _, cid=cid: confirmations.pop(cid, None))
            continue
        if registrations.info_instance and matches(data, binding, "receipt_committed", CORRELATION | {"originalEpoch", "resultSha256"}):
            ids = correlation(data)
            original_epoch = data["originalEpoch"]
            if type(original_epoch) is not int or not 0 < original_epoch <= binding["epoch"]:
                raise SafetyError("Invalid confirmation epoch")
            original = {**binding, "epoch": original_epoch}
            key = info_receipts.dispatch(registrations.info_instance, original, ids)
            try:
                info_receipts.confirm(registrations.private, key, data["resultSha256"])
                audit("agent.receipt_confirmed", originalEpoch=original_epoch, **binding, **ids)
            except info_receipts.STORAGE_ERRORS:
                audit("agent.receipt_unavailable", operation="reconcile_confirmation", **binding, **ids)
            continue
        if registrations.info_instance and matches(data, binding, "info_confirmed", CORRELATION | {"resultSha256"}):
            ids = correlation(data)
            key = info_receipts.dispatch(registrations.info_instance, binding, ids)
            try:
                info_receipts.confirm(registrations.private, key, data["resultSha256"])
                audit("agent.result_confirmed", **binding, **ids)
            except info_receipts.STORAGE_ERRORS:
                audit("agent.receipt_unavailable", operation="confirmation", **binding, **ids)
            continue
        if registrations.searches and matches(data,binding,"search_lease",{"search_id","renew"}):
            if not identifier(data["search_id"]) or type(data["renew"]) is not bool:
                raise SafetyError("Invalid search lease")
            if not registrations.searches.renew(data["search_id"],data["renew"]):
                await asyncio.wait_for(ws.send(json.dumps({**binding,"type":"search_finished","search_id":data["search_id"]})),2)
            continue
        if files and matches(data, binding, "forget_workspace", {"workspaceId", "messageId"}):
            if not identifier(data["workspaceId"]):
                raise SafetyError("Invalid workspace invalidation")
            for wid, cancelled in controls.values():
                if wid == data['workspaceId']:
                    cancelled.set()
            registrations.fence(data['workspaceId'])
            schedule_control(data, {})
            continue
        rebind = files and matches(data, binding, "bind_workspace", CORRELATION | {"registration", "expected"})
        registration = rebind or matches(data, binding, "confirm_workspace", CORRELATION | {"registration"})
        ticket = data.get("receiptTicket")
        extra = {"receiptTicket"} if ticket is not None else set()
        file_call = files and matches(data, binding, "file_call", CORRELATION | {"task"} | extra)
        if file_call:
            task = data["task"]
            if ticket is not None and (not registrations.journal or not secret(ticket, "mc_")
                                       or not isinstance(task, dict) or task.get("tool") not in WRITE_TOOLS):
                raise SafetyError("Invalid mutation receipt ticket")
            leased = isinstance(task, dict) and isinstance(task.get('tool'), str) and task['tool'] in execution_lease.TOOLS
            lease_field = {'leaseExpiresAt'} if leased else set()
            m16_fields = {"m16"} if isinstance(task, dict) and "m16" in task else set()
            start_binding = (task.get("startBinding")
                             if isinstance(task, dict) and task.get("tool") == "start_process" else None)
            start_binding_field = {"startBinding"} if start_binding is not None else set()
            call_id = correlation(data)["call_id"]
            if (not isinstance(task, dict)
                    or set(task) != (lease_field | {"tool", "arguments", "subject", "workspaceId", "workspaceRevision"}
                                     | m16_fields | start_binding_field)
                    or (leased and (not registrations.execution_lease or not execution_lease.valid(task.get('leaseExpiresAt'))))
                    or not identifier(task["workspaceId"]) or not isinstance(task["subject"], str)
                    or type(task["workspaceRevision"]) is not int or task["workspaceRevision"] < 1
                    or not isinstance(task["tool"], str) or (task["tool"] in WRITE_TOOLS and ticket is None)
                    or ("m16" in task and (not registrations.m16_capable
                        or not isinstance(task["m16"], dict)
                        or set(task["m16"]) != {"namespace", "mode", "sharedTarget", "writable", "sharedPaths"}
                        or not private_workspace.valid_namespace(task["m16"]["namespace"])
                        or task["m16"]["mode"] not in ("private", "shared")
                        or type(task["m16"]["writable"]) is not bool
                        or not private_workspace.valid_shared_paths(task["m16"]["sharedPaths"])))
                    or not valid_args(task["tool"], task["arguments"])
                    or (task["tool"] in process_protocol.SCHEMAS and not registrations.processes)
                    or (task["tool"] in search_protocol.SCHEMAS and not registrations.search_capable)
                    or (task["tool"] == "start_process" and registrations.m9_controls is not None
                        and start_binding is None)
                    or (start_binding is not None and (
                        registrations.m9_controls is None or registrations.m9_binding is None
                        or registrations.m9_supervisor is None
                        or not m9_protocol.valid_start_binding(start_binding)
                        or start_binding["callId"] != call_id
                        or start_binding["deviceEpoch"] != binding["epoch"]
                        or start_binding["supervisorId"] != registrations.m9_supervisor
                        or start_binding["workspaceId"] != task["workspaceId"]
                        or start_binding["workspaceRevision"] != task["workspaceRevision"]
                        or start_binding["businessSubject"] != task["subject"]))):
                raise SafetyError("Invalid file task")
        if not registration and not file_call and not matches(data, binding, "get_device_info", CORRELATION):
            raise SafetyError("Unsupported device request")
        ids = correlation(data)
        if ticket:
            if ids['call_id'] in registrations.receipts or len(registrations.receipts) >= 16:
                audit('agent.mutation_not_executed', reason='duplicate_or_capacity', **binding, **ids)
                continue
            registrations.receipts.add(ids['call_id'])
        elif file_call and sum(is_start == (task['tool'] == 'start_process') for is_start in active.values()) >= 16:
            audit('agent.not_executed', reason='capacity', **binding, **ids)
            continue
        audit("agent.receive", operation=data["type"], **binding, **ids,
              **({"leaseExpiresAt":task["leaseExpiresAt"]} if file_call and leased else {}))
        timing = {"agentTime": datetime.now(timezone.utc).isoformat()} if timed and not registration else {}
        row = None
        if registrations.info_instance and not registration and not file_call:
            key = info_receipts.dispatch(registrations.info_instance, binding, ids)
            try:
                row = info_receipts.receive(registrations.private, key)
            except info_receipts.STORAGE_ERRORS:
                audit("agent.receipt_unavailable", operation="receive", **binding, **ids)
                continue
            timing = {"agentTime": row["receivedAt"]}
        await asyncio.wait_for(ws.send(json.dumps({**binding, **ids, **timing, "type": "ack"})), 2)
        if timing:
            audit("agent.ack", **timing, **binding, **ids)
        if file_call:
            job = tasks.create_task(file_reply(ws, binding, ids, task, registrations, ticket, timing.get("agentTime")))
            if not ticket:
                active[job] = task['tool'] == 'start_process'
                job.add_done_callback(active.pop)
            continue
        if registration:
            if rebind:
                expected = data["expected"]
                if not isinstance(expected, dict) or set(expected) != {"canonicalRoot", "rootIdentity"}:
                    raise SafetyError("Invalid confirmed workspace binding")
            schedule_control(data, ids, rebind)
            continue
        elif row is not None:
            try:
                if row["state"] == "received":
                    info_receipts.update(registrations.private, row, "executing")
                    info = device_info()
                    audit("agent.executed", operation="get_device_info", **binding, **ids)
                    info_receipts.update(registrations.private, row, "executed", result=info,
                                         executedAt=datetime.now(timezone.utc).isoformat())
                if row["state"] not in ("executed", "confirmed"):
                    raise SafetyError("Device execution requires reconciliation")
            except info_receipts.STORAGE_ERRORS:
                audit("agent.receipt_unavailable", operation="execute", **binding, **ids)
                continue
            result = {"type": "result", "info": row["result"], "agentTime": row["executedAt"]}
        else:
            result = {"type": "result", "info": device_info()}
            if timed:
                result["agentTime"] = datetime.now(timezone.utc).isoformat()
        await asyncio.wait_for(ws.send(json.dumps({**binding, **ids, **result}, ensure_ascii=False)), 2)
        result_timing = {"agentTime": result["agentTime"]} if "agentTime" in result else {}
        audit("agent.result", **result_timing, **binding, **ids)


async def reconnect(cred, private=None):
    require_channel_runtime()
    from websockets.asyncio.client import connect
    from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidStatus

    class DirectConnect(connect):
        def process_redirect(self, exc):
            return exc

    from .search_sessions import ripgrep
    uri = "ws" + cred["origin"][4:] + CHANNEL
    headers = {"Authorization": "Bearer " + cred["token"], "X-Meadeo-Device": cred["deviceId"],
               "X-Meadeo-Instance": cred["instanceId"], WORKSPACE_CONFIRM_HEADER: "1", EVENT_TIME_HEADER: "1", FILE_HEADER: "2",
               search_protocol.HEADER: "2" if ripgrep() else "unavailable"}
    if private is not None:
        headers[info_receipts.HEADER] = "1"
        headers[info_receipts.CONFIRM_HEADER] = "1"
        headers[M16_HEADER] = M16_VERSION
        if os.name == "nt":
            headers[process_protocol.HEADER] = "1"
        elif all(hasattr(os,k) for k in ("waitid","WNOWAIT","P_PID","WEXITED","WNOHANG")):
            headers[process_protocol.HEADER] = "1"
            headers[process_protocol.ROOT_NOTICE_HEADER] = '1'
            headers[process_protocol.FINAL_ACK_HEADER] = "1"
            if process_observer.available():
                headers[m9_protocol.HEADER] = m9_protocol.capability_header()
                headers[m9_protocol.SUPERVISOR_HEADER] = SUPERVISOR_ID
        headers[execution_lease.HEADER] = str(execution_lease.VERSION)
        headers[DRAIN_HEADER] = "1"
        headers[RECEIPT_HEADER] = RECEIPT_VERSION
    ceiling = 0.25
    while True:
        ready = asyncio.Event()
        reason = "transport_closed"
        if private is not None and exists(private, agent_drain.RECEIPT):
            try:
                await asyncio.to_thread(agent_drain.deliver, private, cred)
            except (FileError, SafetyError, OSError) as exc:
                reason = "receipt_delivery_pending"
                audit("agent.drain_pending", deviceId=cred["deviceId"], reason=type(exc).__name__)
                delay = random.uniform(max(0.25, ceiling / 2), ceiling)
                await asyncio.sleep(delay)
                ceiling = min(5, ceiling * 2)
                continue
        try:
            async with DirectConnect(uri, origin=cred["origin"], additional_headers=headers, proxy=None,
                                     open_timeout=4, close_timeout=1, ping_interval=None, compression=None,
                                     max_size=FILE_FRAME_LIMIT, max_queue=8) as ws:
                await connected(ws, cred, private, ready)
        except InvalidStatus as exc:
            if exc.response.status_code in (401, 403):
                audit("agent.auth_refused", deviceId=cred["deviceId"], status=exc.response.status_code)
                raise SafetyError("Device authentication refused") from None
            reason = "handshake_failed"
        except (OSError, TimeoutError, ConnectionClosed, InvalidHandshake):
            pass
        if ready.is_set():
            ceiling = 0.25
        delay = random.uniform(max(0.25, ceiling / 2), ceiling)
        audit("agent.disconnected", deviceId=cred["deviceId"], reason=reason, retrySeconds=delay)
        await asyncio.sleep(delay)
        ceiling = min(5, ceiling * 2)


async def foreground(cred, private):
    stop = threading.Event()
    recovery = asyncio.create_task(asyncio.to_thread(agent_drain.recover_results, private, cred, stop))
    task = asyncio.create_task(reconnect(cred, private))
    loop = asyncio.get_running_loop()
    if os.name == "nt":
        previous = {}
        def cancel_task(*_args):
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                pass
        for sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGBREAK", None),
                    getattr(signal, "SIGTERM", None)):
            if sig is None:
                continue
            try:
                previous[sig] = signal.getsignal(sig)
                signal.signal(sig, cancel_task)
            except (OSError, ValueError, RuntimeError):
                pass
        try:
            await task
        except asyncio.CancelledError:
            pass
        finally:
            stop.set()
            await recovery
            for sig, handler in previous.items():
                try:
                    signal.signal(sig, handler)
                except (OSError, ValueError, RuntimeError):
                    pass
    else:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, task.cancel)
        try:
            await task
        except asyncio.CancelledError:
            pass
        finally:
            stop.set()
            await recovery
            for sig in (signal.SIGTERM, signal.SIGINT):
                loop.remove_signal_handler(sig)


def run(path, args):
    if args.action == "status" and not path.exists():
        print(json.dumps({"paired": False}))
        return 0
    with open_home(path, "agent", create=args.action == "pair") as home:
        if args.action == "status":
            if not exists(home.fd, AGENT_PROFILE):
                if exists(home.fd, "private"):
                    with home.private() as private:
                        if exists(private, SECRET):
                            raise SafetyError("Incomplete device profile after pairing")
                print(json.dumps({"paired": False}))
            else:
                cred = identity(home)
                with home.private() as private:
                    print(json.dumps({"paired": True, **{k: cred[k] for k in ("deviceId", "origin", "instanceId")},
                                      **channel_status(private, cred)}))
            return 0
        with home.lock():
            if args.action == "pair":
                print(json.dumps(pair(home, args)))
            else:
                with home.private() as private:
                    from .agent_protocol import enable_agent_audit
                    audit_sink = enable_agent_audit()
                    try:
                        asyncio.run(foreground(identity(home), private))
                    finally:
                        audit_sink.finish()
    return 0
