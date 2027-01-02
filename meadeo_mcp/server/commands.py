"""Argument dispatch, kept separate from the legacy agent entry points."""
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from ..security import SafetyError
from .config import DEFAULT_ORIGIN, check_origin

CONTROL_HOME = Path("~/.local/share/meadeo-control")


def add_commands(subs):
    agent = subs.add_parser("agent", help="Pair or run the native Meadeo Mac agent")
    actions = agent.add_subparsers(dest="action", required=True)
    pair = actions.add_parser("pair")
    pair.add_argument("--url", required=True)
    pair.add_argument("--pairing-file", required=True, type=Path)
    actions.add_parser("run")
    actions.add_parser("status")
    auth = subs.add_parser("auth", help="Authorize a role using the configured OAuth issuer")
    actions = auth.add_subparsers(dest="action", required=True)
    for action in ("login", "status", "refresh", "revoke"):
        op = actions.add_parser(action)
        op.add_argument("--url", required=True)
        op.add_argument("--admin", action="store_true", help="Use the separate management resource and home")
        if action == "login":
            op.add_argument('--correlation-fd', type=int, help='One-use private anonymous discovery socket')
            op.add_argument('--correlation-issuer', help='Expected isolated loopback issuer (with correlation FD)')
            scopes = op.add_mutually_exclusive_group()
            op.add_argument("--files-read", action="store_true")
            op.add_argument("--files-write", action="store_true")
            op.add_argument("--process-exec", action="store_true",
                            help="Request shell execution confined to the conversation-private OS boundary")
            scopes.add_argument("--calls-read", action="store_true", help="Also request durable call read access")
            scopes.add_argument("--calls-read-only", action="store_true", help="Request only durable call read access")
            op.add_argument("--client-id", help="Registered native OAuth client ID")
    rpc = subs.add_parser("rpc", help="Send a modern MCP request using the private client profile")
    rpc.add_argument("--url", default=DEFAULT_ORIGIN, help="Loopback origin with explicit port")
    rpc.add_argument("--correlation-fd", type=int, help="One-use private get_tool_result HTTP correlation socket")
    rpc.add_argument("--method", required=True)
    params = rpc.add_mutually_exclusive_group()
    params.add_argument("--params-json", help="JSON params object (default: {})")
    params.add_argument("--params-file", help="Read one UTF-8 JSON params object from a private file")
    params.add_argument("--params-stdin", action="store_true",
                        help="Read one UTF-8 JSON object from a pipe through EOF (1 MiB maximum, within --timeout)")
    rpc.add_argument("--idempotency-key", help="Trusted idempotency key for mutating calls")
    rpc.add_argument("--timeout", type=float, default=30, help="Total request budget in seconds (maximum 120)")
    host = subs.add_parser("host", help="Trusted host adapter and conversation target channel")
    host_actions = host.add_subparsers(dest="operation", required=True)
    host_init = host_actions.add_parser("init", help="Create the private host adapter signing profile")
    host_init.add_argument("--adapter-id", required=True)
    host_init.add_argument("--host-user", required=True)
    host_init.add_argument("--host-space", required=True)
    host_enroll = host_actions.add_parser("enroll", help="Enroll a server-issued host conversation")
    host_enroll.add_argument("--url", required=True)
    host_enroll.add_argument("--conversation-id", required=True)
    host_enroll.add_argument("--enrollment-token", required=True)
    host_connect = host_actions.add_parser("connect", help="Open a transport connection for the context")
    host_connect.add_argument("--url", required=True)
    host_webauthn = host_actions.add_parser("register-challenge",
                                             help="Request a WebAuthn platform credential challenge")
    host_webauthn.add_argument("--url", required=True)
    host_register = host_actions.add_parser("register", help="Register a platform WebAuthn credential")
    host_register.add_argument("--url", required=True)
    host_register.add_argument("--webauthn-challenge-id", required=True)
    host_register.add_argument("--control-token", required=True)
    host_register.add_argument("--attestation-file", required=True)
    host_challenge = host_actions.add_parser("challenge", help="Create a one-time target confirmation challenge")
    host_challenge.add_argument("--url", required=True)
    host_challenge.add_argument("--device", required=True)
    host_challenge.add_argument("--workspace")
    host_challenge.add_argument("--shared-path", action="append", default=[])
    host_challenge.add_argument("--expected-version", type=int)
    host_confirm = host_actions.add_parser("confirm", help="Confirm the conversation target version")
    host_confirm.add_argument("--url", required=True)
    host_confirm.add_argument("--challenge-id", required=True)
    host_confirm.add_argument("--expected-version", type=int, required=True)
    host_confirm.add_argument("--assertion-file", required=True)
    host_current = host_actions.add_parser("current", help="Read the confirmed target for this conversation")
    host_current.add_argument("--url", required=True)
    server = subs.add_parser("server", help="Manage the standalone local Meadeo service",
                             description=f"Server state defaults to {CONTROL_HOME / 'server'}.")
    actions = server.add_subparsers(dest="action", required=True)
    actions.add_parser("migrate", help="Initialize or verify the versioned database")
    for action in ('backup', 'backup-verify', 'restore', 'restore-release'):
        op = actions.add_parser(action, help='Explicit private, coordinated offline recovery')
        if action in ('backup', 'restore'):
            op.add_argument('--issuer-home', type=Path, required=True)
            op.add_argument('--agent-home', type=Path, required=True)
        if action == 'backup':
            op.add_argument('--output', type=Path, required=True)
            op.add_argument('--source-commit', required=True)
        if action in ('backup-verify', 'restore'):
            op.add_argument('--from', dest='from_backup', type=Path, required=True)
        if action == 'restore':
            op.add_argument('--server-port', type=int, help='Explicit TLS DNS-origin listener rebind')
            op.add_argument('--issuer-port', type=int, help='Explicit TLS DNS-origin listener rebind')
        if action == 'restore-release':
            op.add_argument('--acknowledge', required=True, help='Exact backup ID; enables only new calls')
    recover = actions.add_parser("recover-legacy-cleanup", help="Verify V7 cleanup on the original Mac with the service stopped")
    recover.add_argument("--workspace-id", required=True)
    recover.add_argument("--original-agent-home", required=True, type=Path)
    recover.add_argument("--original-agent-log", type=Path, help="Owner-private original V7 service log for same-boot PID verification")
    recover.add_argument("--admin-home", required=True, type=Path)
    serve = actions.add_parser("serve", help="Serve the migrated instance on loopback")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    bootstrap = actions.add_parser("bootstrap").add_subparsers(dest="operation", required=True)
    bootstrap.add_parser("revoke", help="Permanently revoke bootstrap access while offline")

    ctl = subs.add_parser("ctl", help="Administer a local Meadeo instance",
                          description=f"Admin state defaults to {CONTROL_HOME / 'admin'}.")
    ctl.add_argument("--url", default=DEFAULT_ORIGIN)
    actions = ctl.add_subparsers(dest="action", required=True)
    status = actions.add_parser("status",help="Read authorized live operational status")
    status.add_argument("--json",action="store_true")
    admin_accounts = actions.add_parser("accounts", help="List accounts observed by the server with usage totals")
    admin_accounts.add_argument("--json", action="store_true")
    admin_traffic = actions.add_parser("traffic", help="Show per-day and per-account MCP/API traffic usage")
    admin_traffic.add_argument("--days", type=int, default=14, help="Days to include (1-90)")
    admin_traffic.add_argument("--json", action="store_true")
    admin_logs = actions.add_parser("logs", help="Show recent MCP/API execution log entries")
    admin_logs.add_argument("--limit", type=int, default=50, help="Number of entries (1-500)")
    admin_logs.add_argument("--subject", help="Filter by account subject")
    admin_logs.add_argument("--tool", help="Filter by tool name")
    admin_logs.add_argument("--json", action="store_true")
    audit = actions.add_parser("audit").add_subparsers(dest="operation",required=True)
    export = audit.add_parser("export")
    export.add_argument("--call",required=True)
    export.add_argument("--output",required=True,type=Path)
    bootstrap = actions.add_parser("bootstrap").add_subparsers(dest="operation", required=True)
    importer = bootstrap.add_parser("import", help="Create the admin profile from a private handoff")
    importer.add_argument("--from-server-home", required=True, type=Path)
    issuer = bootstrap.add_parser("issue", help="Write a five-minute MCP test grant to the client home")
    issuer.add_argument("--resource", choices=["mcp"], required=True)
    issuer.add_argument("--output", type=Path, required=True)
    devices = actions.add_parser("devices").add_subparsers(dest="operation", required=True)
    grant = devices.add_parser("create-pairing")
    grant.add_argument("--name", required=True)
    grant.add_argument("--owner-subject")
    grant.add_argument("--ttl-seconds", type=int, default=300)
    grant.add_argument("--output", required=True, type=Path)
    for op in ("revoke-pairing", "revoke-device"):
        devices.add_parser(op).add_argument("--id", required=True)
    show = devices.add_parser("show")
    show.add_argument("--id", required=True)
    show.add_argument("--include-leases", action="store_true")
    calls = actions.add_parser("calls").add_subparsers(dest="operation", required=True)
    call_show = calls.add_parser("show")
    call_show.add_argument("--id", required=True)
    call_show.add_argument("--include-events", action="store_true")
    call_show.add_argument("--host-home",type=Path)
    call_list = calls.add_parser("list")
    call_list.add_argument("--host-home",type=Path)
    call_list.add_argument("--workspace")
    call_list.add_argument("--include-queue", action="store_true")
    call_list.add_argument("--after")
    call_list.add_argument("--limit", type=int, choices=range(1,101), default=100, metavar="1..100")
    calls.add_parser("reconcile").add_argument("--id", required=True)
    for operation in ("pause", "cancel", "resume"):
        control = calls.add_parser(operation)
        control.add_argument("--id", required=True)
        control.add_argument("--expected-revision", required=True, type=int)
        control.add_argument("--idempotency-key")
        control.add_argument("--host-home", type=Path,
                             help="Client host-adapter home used to sign the control conversation")
        control.add_argument("--timeout", type=float, default=60)
    correction = calls.add_parser("correct")
    correction.add_argument("--id", required=True)
    correction.add_argument("--expected-revision", required=True, type=int)
    correction.add_argument("--request-file", required=True, type=Path)
    correction.add_argument("--idempotency-key")
    correction.add_argument("--host-home", type=Path,
                            help="Client host-adapter home used to sign the control conversation")
    correction.add_argument("--timeout", type=float, default=60)
    workspaces = actions.add_parser("workspaces").add_subparsers(dest="operation", required=True)
    add = workspaces.add_parser("add")
    add.add_argument("--device", required=True)
    add.add_argument("--path", required=True)
    add.add_argument("--label", required=True)
    add.add_argument("--permissions", required=True)
    workspaces.add_parser("list").add_argument("--device", required=True)
    update = workspaces.add_parser("update")
    update.add_argument("--id", required=True)
    update.add_argument("--label")
    update.add_argument("--permissions")
    for action in ("get", "revoke", "confirm-root", "locks"):
        workspaces.add_parser(action).add_argument("--id", required=True)
    hostctl = actions.add_parser("host").add_subparsers(dest="operation", required=True)
    reg = hostctl.add_parser("register-adapter")
    reg.add_argument("--id", required=True)
    reg.add_argument("--public-key", required=True)
    reg.add_argument("--host-user", required=True)
    reg.add_argument("--host-space", required=True)
    reg.add_argument("--allowed-user", action="append", default=[])
    reg.add_argument("--allowed-space", action="append", default=[])
    hostctl.add_parser("list-adapters")
    operations = actions.add_parser("config").add_subparsers(dest="operation", required=True)
    operations.add_parser("get").add_argument("key")
    setter = operations.add_parser("set")
    setter.add_argument("key")
    setter.add_argument("value")


def _correction_request(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise SafetyError("Unable to open correction request file") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise SafetyError("Correction request file must be a bounded regular file")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(65537)
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > 65536:
        raise SafetyError("Correction request file too large")
    try:
        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = value
            return result
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SafetyError("Invalid correction request JSON") from None
    if (not isinstance(obj, dict) or set(obj) != {"tool", "arguments"}
            or obj.get("tool") not in ("start_process", "interact_with_process")
            or not isinstance(obj.get("arguments"), dict)):
        raise SafetyError("Correction input must describe only tool and arguments")
    forbidden = {"result", "status", "state", "actor", "revision", "executionId",
                 "controlId", "confirmedOutput", "expectedRevision"}
    if forbidden.intersection(obj["arguments"]):
        raise SafetyError("Correction input cannot supply state, identity or results")
    return obj


def _control_refusal(status, data):
    code = data.get("error") if isinstance(data, dict) else None
    if not isinstance(code, str) or not code:
        code = "http_" + str(status)
    detail = []
    for name in ("controlId", "state", "capability", "currentRevision",
                 "pendingRevision", "newRevision", "newCallId"):
        value = data.get(name) if isinstance(data, dict) else None
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            detail.append(f"{name}={value}")
    suffix = " (" + ", ".join(detail) + ")" if detail else ""
    raise SafetyError(f"Control refused (HTTP {status}): {code}{suffix}")


def _call_control(home, args):
    from .admin import admin_request, signed_admin_request
    from ..agent_protocol import FILE_FRAME_LIMIT

    if not re.fullmatch("[0-9a-f]{32}", args.id):
        raise SafetyError("Invalid call identifier")
    if type(args.expected_revision) is not int or args.expected_revision < 1:
        raise SafetyError("expectedRevision must be a positive integer")
    if not 1 <= args.timeout <= 300:
        raise SafetyError("timeout must be between 1 and 300 seconds")
    if args.idempotency_key is not None and not 1 <= len(args.idempotency_key) <= 128:
        raise SafetyError("Invalid idempotency key")
    operation = args.operation
    payload = {"expectedRevision": args.expected_revision}
    if operation == "correct":
        payload["request"] = _correction_request(args.request_file)
    path = "/api/v1/calls/" + args.id + "/" + operation
    remaining = max(1.0, min(args.timeout, 15.0))
    host_path = getattr(args, "host_home", None) or os.environ.get("MEADEO_HOST_HOME")
    if host_path:
        from .state import open_home
        with open_home(Path(host_path), "client") as host_home:
            status, data = signed_admin_request(
                home, args.url, "POST", path, payload,
                idempotency_key=args.idempotency_key or "", timeout=remaining,
                host_home=host_home)
    else:
        status, data = signed_admin_request(
            home, args.url, "POST", path, payload,
            idempotency_key=args.idempotency_key or "", timeout=remaining)
    if status not in (200, 202):
        _control_refusal(status, data)
    control = data.get("control")
    if not isinstance(control, dict) or not isinstance(control.get("controlId"), str):
        raise SafetyError("Invalid control response")
    if operation == "correct":
        if status != 200 or control.get("state") != "confirmed":
            raise SafetyError("Correction unconfirmed or refused")
        if (type(control.get("newRevision")) is not int
                or not re.fullmatch("[0-9a-f]{32}", str(control.get("newCallId", "")))):
            raise SafetyError("Invalid correction revision mapping")
        print(json.dumps({"control": control, "callId": args.id}))
        return 0
    control_id = control["controlId"]
    replayed = bool(data.get("replayed"))
    deadline = time.monotonic() + args.timeout
    current = None
    while control.get("state") not in ("confirmed", "denied", "unknown", "unrecoverable"):
        if time.monotonic() >= deadline:
            raise SafetyError("Control unconfirmed after %.1fs (state=%s)" % (
                args.timeout, str(control.get("state"))))
        time.sleep(min(.25, max(0.0, deadline - time.monotonic())))
        current = admin_request(home, args.url, "GET", "/api/v1/calls/" + args.id,
                                response_limit=2 * FILE_FRAME_LIMIT)
        if not isinstance(current, dict):
            raise SafetyError("Invalid call projection")
        projected = current.get("m9") if isinstance(current.get("m9"), dict) else {}
        controls = projected.get("controls") if isinstance(projected.get("controls"), list) else []
        match = next((item for item in controls
                      if isinstance(item, dict) and item.get("controlId") == control_id), None)
        if match is None:
            continue
        control = match
    if control.get("state") != "confirmed":
        code = control.get("code") or control.get("unrecoverableReason") or control.get("state")
        raise SafetyError("Control did not confirm: state=%s code=%s" % (
            str(control.get("state")), str(code)))
    if current is None:
        current = admin_request(home, args.url, "GET", "/api/v1/calls/" + args.id,
                                response_limit=2 * FILE_FRAME_LIMIT)
    projected = current.get("m9") if isinstance(current, dict) and isinstance(current.get("m9"), dict) else {}
    result = {"control": control, "callId": args.id,
              "executionState": projected.get("state"), "lineageState": projected.get("lineageState")}
    if replayed:
        result["replayed"] = True
    print(json.dumps(result))
    return 0


def run(args):
    if args.command == "agent":
        from ..agent import run as run_agent
        path = Path(args.home).expanduser() if args.home else CONTROL_HOME.expanduser() / "agent"
        return run_agent(path, args)
    if os.name != "posix":
        raise SafetyError("The local bootstrap service requires POSIX private directories")
    from .state import open_home

    if args.command == 'server' and args.action in ('backup', 'backup-verify', 'restore', 'restore-release'):
        from .backup import cli
        print(json.dumps(cli(args)))
        return 0

    if args.command == "auth":
        from ..oauth_client import run as auth
        role = "admin" if args.admin else "client"
        path = Path(args.home) if args.home else CONTROL_HOME.expanduser() / role
        try:
            with open_home(path, role, create=args.action == "login") as home, home.lock():
                print(json.dumps(auth(home, args)))
        except ModuleNotFoundError as exc:
            raise SafetyError("OAuth login requires the environment installed from locks/m0/sdk.txt") from exc
        return 0
    if args.command == "rpc":
        from ..rpc import run as rpc
        path = Path(args.home) if args.home else CONTROL_HOME.expanduser() / "client"
        with open_home(path, "client") as client:
            return rpc(client, args)
    if args.command == "host":
        from ..host_adapter import cli as host_cli
        path = Path(args.home) if args.home else CONTROL_HOME.expanduser() / "client"
        with open_home(path, "client") as client:
            print(json.dumps(host_cli(client, args)))
        return 0
    role = "server" if args.command == "server" else "admin"
    path = Path(args.home) if args.home else CONTROL_HOME.expanduser() / role
    initialize = args.action == "migrate" or getattr(args, "operation", None) == "import"
    if role == "admin":
        if args.action == "bootstrap":
            check_origin(args.url)
        else:
            from ..oauth import safe_url
            safe_url(args.url, origin_only=True)
        if initialize:
            from .admin import import_profile
            import_profile(path, args.from_server_home, args.url)
            print("Admin profile imported")
            return 0
    try:
        with open_home(path, role, create=initialize) as home:
            if role == "admin":
                import re
                if args.action in ("status","audit","accounts","traffic","logs"):
                    from .admin import admin_request
                    if args.action == "status":
                        result=admin_request(home,args.url,"GET","/api/v1/status",response_limit=1024*1024)
                        print(json.dumps(result) if args.json else json.dumps(result,indent=2))
                    elif args.action == "accounts":
                        result = admin_request(home, args.url, "GET", "/api/v1/admin/accounts", response_limit=4*1024*1024)
                        print(json.dumps(result) if args.json else json.dumps(result, indent=2))
                    elif args.action == "traffic":
                        if not 1 <= args.days <= 90:
                            raise SafetyError("days must be between 1 and 90")
                        result = admin_request(home, args.url, "GET", "/api/v1/admin/traffic?days=" + str(args.days), response_limit=4*1024*1024)
                        print(json.dumps(result) if args.json else json.dumps(result, indent=2))
                    elif args.action == "logs":
                        if not 1 <= args.limit <= 500:
                            raise SafetyError("limit must be between 1 and 500")
                        from urllib.parse import urlencode
                        query = {"limit": str(args.limit)}
                        if args.subject:
                            query["subject"] = args.subject
                        if args.tool:
                            query["tool"] = args.tool
                        result = admin_request(home, args.url, "GET", "/api/v1/admin/logs?" + urlencode(query), response_limit=4*1024*1024)
                        print(json.dumps(result) if args.json else json.dumps(result, indent=2))
                    else:
                        if not re.fullmatch('[0-9a-f]{32}',args.call):raise SafetyError('Invalid call identifier')
                        result=admin_request(home,args.url,"GET","/api/v1/audit/calls/"+args.call,response_limit=2*1024*1024)
                        from .observability import publish_export
                        publish_export(args.output,result)
                        print(json.dumps({'exported':True,'callId':args.call}))
                elif args.action == "bootstrap":
                    from .grants import issue_file
                    issue_file(home, args.url, args.output)
                    print("MCP test grant issued")
                elif args.action == "calls":
                    import re
                    from .admin import admin_request
                    from ..agent_protocol import FILE_FRAME_LIMIT
                    if args.operation == "list":
                        from urllib.parse import urlencode
                        query = {"includeQueue": "1" if args.include_queue else "0"}
                        query["limit"] = args.limit
                        if args.after is not None:
                            if not re.fullmatch('[a-f0-9]{32}',args.after):
                                raise SafetyError('Invalid call cursor')
                            query["after"] = args.after
                        if args.workspace:
                            query["workspace"] = args.workspace
                        result = admin_request(home, args.url, "GET", "/api/v1/calls?" + urlencode(query),
                                               workspace=True,host_home=getattr(args,"host_home",None))
                        print(json.dumps(result))
                    elif args.operation in ("pause", "cancel", "resume", "correct"):
                        return _call_control(home, args)
                    else:
                        if not re.fullmatch("[0-9a-f]{32}", args.id):
                            raise SafetyError("Invalid call identifier")
                        if args.operation == "reconcile":
                            result = admin_request(home, args.url, "POST", "/api/v1/calls/" + args.id + "/reconcile", {},
                                                   response_limit=2 * FILE_FRAME_LIMIT)
                        else:
                            result = admin_request(home, args.url, "GET", "/api/v1/calls/" + args.id,
                                                   response_limit=2 * FILE_FRAME_LIMIT,host_home=getattr(args,"host_home",None))
                        if getattr(args, "include_events", False):
                            events, after = [], 0
                            for _ in range(128):
                                page = admin_request(home, args.url, "GET", "/api/v1/calls/" + args.id + "/events?after=" + str(after), response_limit=2 * FILE_FRAME_LIMIT,host_home=getattr(args,"host_home",None))
                                rows = page.get("events", [])
                                events.extend(rows)
                                if not rows or not page.get("hasMore", False):
                                    break
                                after = rows[-1]["seq"]
                            else:
                                raise SafetyError("Call event pagination limit exceeded")
                            result = {**result, "exportedEvents": events}
                        print(json.dumps(result))
                elif args.action == "workspaces":
                    from .admin import workspace_cli
                    print(json.dumps(workspace_cli(home, args)))
                elif args.action == "devices":
                    from .devices import admin_cli
                    print(json.dumps(admin_cli(home, args)))
                elif args.action == "host":
                    from .admin import host_cli
                    print(json.dumps(host_cli(home, args)))
                else:
                    from .admin import configure
                    print(configure(home, args))
            else:
                from .store import migrate, revoke
                with home.lock():
                    if args.action == "serve":
                        from importlib.metadata import PackageNotFoundError, version
                        try:
                            locked = version("mcp") == "2.3.0"
                        except PackageNotFoundError:
                            locked = False
                        if not locked:
                            raise SafetyError("server serve requires the environment installed from locks/m0/sdk.txt")
                        from .httpd import serve
                        serve(home, args.host, args.port)
                    elif args.action == "recover-legacy-cleanup":
                        from .legacy_cleanup import recover
                        print(json.dumps(recover(home, args)))
                    else:
                        result = migrate(home) if initialize else revoke(home)
                        print(json.dumps(result))
    except sqlite3.Error as exc:
        raise SafetyError("Database operation failed: " + getattr(exc, "sqlite_errorname", "SQLite error")) from None
    return 0
