"""Provision the two native clients and a confidential validator for the local issuer."""
from contextlib import ExitStack
import argparse
import ctypes
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import unicodedata
import select
import stat
import sys
import time
import warnings
import uuid
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from storage import storage_acl, check_directory, existing_database, file_identity

from meadeo_mcp.oauth import FILE_SCOPES, ADMIN_SCOPE, CALL_SCOPE, MCP_SCOPE, PROCESS_SCOPE
from meadeo_mcp.security import SafetyError
from meadeo_mcp.server.direct_tls import material, transport_binding
from meadeo_mcp.server.oauth import policy_name as name, read_introspection
from meadeo_mcp.server.config import Settings
from meadeo_mcp.server.state import home_path, open_home, publish, read_json


def account(username, password, clients):
    salt = secrets.token_bytes(16)
    hashed = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return {"subject": str(uuid.uuid4()), "clients": clients, "username": username, "salt": salt.hex(), "hash": hashed.hex()}


def member_names(extra):
    names = ["member", "admin"]
    for raw in extra:
        name = raw.strip().lower()
        if (not raw.isascii() or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name)
                or name in names or len(names) >= 9):
            raise SafetyError("Invalid, reserved or duplicate member name, or member limit exceeded")
        names.append(name)
    return names


def pipe_passwords(count):
    # Darwin: named FIFOs are vnodes, not PROC_PIDFDPIPEINFO descriptors.
    if sys.stdin is None or sys.stdin.closed:
        raise SafetyError("Private anonymous password pipe required")
    fd = sys.stdin.fileno()
    anonymous = False
    if stat.S_ISFIFO(os.fstat(fd).st_mode):
        if sys.platform == 'linux':
            anonymous = re.fullmatch(r'pipe:\[[0-9]+\]', os.readlink(f'/proc/self/fd/{fd}')) is not None
        elif sys.platform == 'darwin':
            info = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidfdinfo
            buf = ctypes.create_string_buffer(1024)
            anonymous = info(os.getpid(), fd, 6, buf, len(buf)) > 0
    if not anonymous:
        raise SafetyError("Private anonymous password pipe required")
    end, data = time.monotonic() + 5, bytearray()
    while len(data) <= 8192:
        left = end - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        part = os.read(fd, 8193 - len(data))
        if time.monotonic() > end:
            break
        if not part:
            try:
                items = json.loads(data.decode("utf-8"))
            except (ValueError, RecursionError):
                break
            if isinstance(items, list) and len(items) == count:
                return items
            break
        data.extend(part)
    raise SafetyError("Invalid or incomplete password input")


def new_policy(settings, names, piped):
    if piped:
        passwords = pipe_passwords(len(names))
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                passwords = [getpass.getpass(f"Local issuer password for {n}: ") for n in names]
            except (getpass.GetPassWarning, EOFError):
                raise SafetyError("A protected terminal or explicit anonymous pipe is required") from None
    try:
        valid = all(isinstance(p, str) and len(p) >= 12 and len(p.encode()) <= 512 for p in passwords)
    except UnicodeError:
        valid = False
    if not valid:
        raise SafetyError("Passwords require at least 12 characters and at most 512 UTF-8 bytes")
    if len(set(passwords)) != len(passwords):
        raise SafetyError("Each account requires a separate password")
    accounts = [account(n, p, ["meadeo-ctl" if n == "admin" else "meadeo-rpc"])
                for n, p in zip(names, passwords, strict=True)]
    if len({a["subject"] for a in accounts}) != len(accounts):
        raise SafetyError("Subject collision; nothing provisioned")
    clients = [{"id": cid, "resources": [{"uri": uri, "scopes": scopes}]} for cid, uri, scopes in (
        ("meadeo-rpc", settings.resource, [MCP_SCOPE, CALL_SCOPE, *FILE_SCOPES]),
        ("meadeo-ctl", settings.admin_audience, [ADMIN_SCOPE, CALL_SCOPE]))]
    return {"issuer": settings.issuer, "clients": clients, "accounts": accounts,
            "validator": {"id": "meadeo-validator", "secret": secrets.token_urlsafe(48)}}


BINDING = ("transport", "issuerPort", "resourcePort", "resourceOrigin", "issuerCert", "resourceCert")


def require(ok):
    if not ok:
        raise SafetyError("Invalid issuer policy or managed resource binding")


def exact_callback(value):
    # Only needed for an enabled registration. Keep native-only policy upgrades
    # stdlib-only. Validate the original spelling, never register a repaired URI.
    from pydantic_core import Url, ValidationError
    if (not isinstance(value, str) or len(value) > 1024 or not value.startswith("https://")
            or not re.fullmatch(r"[!$%&'()+,./0-9:;=@A-Z^_a-z~|\[\]-]+", value)
            or re.search(r"%(?![0-9A-F]{2})", value)):
        return False
    try:
        u = Url(value)
        return (u.host is not None and u.username is None and u.password is None and str(u) == value
                and not any(unicodedata.category(c) == "Cc" for c in unquote(value, errors="strict"))
                and not any(re.fullmatch(r"[A-Za-z0-9._~-]", chr(int(h, 16)))
                            for h in re.findall(r"%([0-9A-F]{2})", value)))
    except (ValidationError, UnicodeError):
        return False


def check_slots(cfg, resource, rules, subjects):
    if "registration" not in cfg:
        return
    reg = cfg["registration"]
    require(isinstance(reg, dict) and not reg.keys() - {"enabled", "slots"} and type(reg.get("enabled")) is bool)
    if not reg["enabled"]:
        return
    slots = reg.get("slots")
    require(isinstance(slots, list) and 1 <= len(slots) <= 8 and resource.endswith("/mcp"))
    owners = [cid for cid, uri in rules if uri == resource]
    require(owners == ["meadeo-rpc"] and set(rules[owners[0], resource]) <= {MCP_SCOPE, CALL_SCOPE, *FILE_SCOPES, PROCESS_SCOPE})
    callbacks, tokens = set(), set()
    for slot in slots:
        require(isinstance(slot, dict) and slot.keys() == {"redirectUri", "subject", "resource", "tokenSha256"})
        cb, token, sub = slot["redirectUri"], slot["tokenSha256"], slot["subject"]
        require(slot["resource"] == resource and isinstance(sub, str) and subjects.get(sub) == ["meadeo-rpc"]
                and exact_callback(cb) and cb not in callbacks and isinstance(token, str)
                and re.fullmatch("[0-9a-f]{64}", token) and token not in tokens)
        callbacks.add(cb)
        tokens.add(token)


def policy_rules(cfg, settings):
    """Validate in memory before any edit. Resource identities are opaque here;
    deployment also checks their transport syntax against the real listeners."""
    require(isinstance(cfg, dict) and cfg.get("issuer") == settings.issuer)
    validator = cfg.get("validator")
    require(isinstance(validator, dict) and name(validator.get("id"))
            and isinstance(validator.get("secret"), str) and validator["secret"])
    clients = cfg.get("clients")
    require(isinstance(clients, list))
    ids, rules = set(), {}
    for c in clients:
        require(isinstance(c, dict) and c.keys() == {"id", "resources"} and name(c["id"])
                and c["id"] != validator["id"] and c["id"] not in ids and isinstance(c["resources"], list))
        ids.add(c["id"])
        for r in c["resources"]:
            require(isinstance(r, dict) and not r.keys() - {"uri", "scopes", "ttl"}
                    and isinstance(r.get("uri"), str) and r["uri"] and (c["id"], r["uri"]) not in rules
                    and isinstance(r.get("scopes"), list) and r["scopes"] and all(isinstance(v, str)
                        and re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", v) for v in r["scopes"])
                    and len(set(r["scopes"])) == len(r["scopes"])
                    and ("ttl" not in r or type(r["ttl"]) is int and 0 < r["ttl"] < 2**53))
            rules[c["id"], r["uri"]] = r["scopes"]
    accounts = cfg.get("accounts")
    require(isinstance(accounts, list))
    subjects, usernames = {}, set()
    for a in accounts:
        require(isinstance(a, dict) and name(a.get("username")) and a["username"] not in usernames
                and name(a.get("subject")) and a["subject"] not in subjects)
        allowed = a.get("clients")
        require(isinstance(allowed, list) and all(isinstance(v, str) and v in ids for v in allowed)
                and len(allowed) == len(set(allowed)) and all(isinstance(a.get(k), str) and re.fullmatch(p, a[k])
                    for k, p in (("salt", "[0-9a-fA-F]{32}"), ("hash", "[0-9a-fA-F]{64}"))))
        subjects[a["subject"]] = allowed
        usernames.add(a["username"])
    targets = {("meadeo-rpc", settings.resource): MCP_SCOPE,
               ("meadeo-ctl", settings.admin_audience): ADMIN_SCOPE}
    require(all(scope in rules.get(key, ()) for key, scope in targets.items()))
    check_slots(cfg, settings.resource, rules, subjects)
    return rules, targets


def check_transport(cfg, settings, binding, rules):
    require({k: cfg[k] for k in BINDING if k in cfg} == binding and all(
        type(cfg[k]) is type(v) for k, v in binding.items()))
    public = {k: v for k, v in binding.items() if k not in ("issuerCert", "resourceCert")}
    public.update(issuer=settings.issuer, resources=list(dict.fromkeys(uri for _, uri in rules)))
    if "mcpResource" in cfg:
        require(cfg["mcpResource"] == settings.resource)
        public["mcpResource"] = settings.resource
    if cfg.get("registration", {}).get("enabled"):
        if not binding and "mcpResource" not in cfg:
            raise SafetyError("Stop issuer and verify mcpResource against server.json before enabling registration")
        public["delegation"] = {"slotResources": list(dict.fromkeys(s["resource"] for s in cfg["registration"]["slots"])),
                                "scopes": rules["meadeo-rpc", settings.resource]}
    payload = json.dumps(public, ensure_ascii=False, separators=(",", ":")).encode()
    require(len(payload) <= 16384)
    try:
        result = subprocess.run(["node", Path(__file__).with_name("direct-tls.mjs").resolve()], input=payload,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        raise SafetyError("Offline issuer policy validation unavailable") from None
    if result.returncode:
        raise SafetyError("Offline issuer policy refused; verify deployment modules, locked dependencies and resource binding")


def upgrade_policy(cfg, settings, *, files=False):
    """Validate the stored policy before editing the two already-bound resource rules."""
    targets = {("meadeo-rpc", settings.resource): MCP_SCOPE,
               ("meadeo-ctl", settings.admin_audience): ADMIN_SCOPE}
    def require(ok):
        if not ok:
            raise SafetyError("Existing issuer policy is invalid or differs from the managed binding")

    def strings(values):
        return (isinstance(values, list) and all(isinstance(s, str) and s for s in values)
                and len(set(values)) == len(values))

    require(isinstance(cfg, dict) and cfg.get("issuer") == settings.issuer)
    validator = cfg.get("validator")
    require(isinstance(validator, dict) and all(isinstance(validator.get(k), str) and validator[k]
                                                for k in ("id", "secret")))
    clients = cfg.get("clients")
    require(isinstance(clients, list) and all(isinstance(c, dict) for c in clients))
    ids = [c.get("id") for c in clients]
    require(strings(ids) and validator["id"] not in ids)
    rules = {}
    for client in clients:
        resources = client.get("resources")
        require(isinstance(resources, list) and all(isinstance(r, dict) for r in resources))
        require(strings([r.get("uri") for r in resources]))
        for resource in resources:
            scopes = resource.get("scopes")
            require(strings(scopes) and all(re.fullmatch(r'[\x21\x23-\x5b\x5d-\x7e]+', s) for s in scopes))
            if "ttl" in resource:
                require(type(resource["ttl"]) is int and resource["ttl"] > 0)
            rules[(client["id"], resource["uri"])] = scopes
    accounts = cfg.get("accounts")
    require(isinstance(accounts, list) and all(isinstance(a, dict) for a in accounts))
    require(strings([a.get("subject") for a in accounts]) and strings([a.get("username") for a in accounts]))
    for account in accounts:
        require(strings(account.get("clients")) and set(account["clients"]) <= set(ids)
                and all(isinstance(account.get(k), str) and re.fullmatch(pattern, account[k])
                        for k, pattern in (("salt", "[0-9a-fA-F]{32}"), ("hash", "[0-9a-fA-F]{64}"))))
    require(all(base in rules.get(key, ()) for key, base in targets.items()))
    changes = []
    for key in targets:
        scopes = rules[key]
        requested = (FILE_SCOPES if targets[key] == MCP_SCOPE else ()) if files else (CALL_SCOPE,)
        additions = [scope for scope in requested if scope not in scopes]
        if additions:
            changes.append({"client": key[0], "resource": key[1], "before": scopes.copy(), "after": scopes + additions})
            scopes.extend(additions)
    return changes


def provision(issuer_path, server_path, *, upgrade_calls_read=False, upgrade_files=False, members=(), password_pipe=False):
    upgrading = upgrade_calls_read or upgrade_files
    names = member_names(members)
    explicit = bool(members or password_pipe)
    if explicit and upgrading:
        raise SafetyError("New-instance options cannot be used for upgrades")
    issuer_path, server_path = home_path(issuer_path), home_path(server_path)
    if issuer_path == server_path or issuer_path in server_path.parents or server_path in issuer_path.parents:
        raise SafetyError("Issuer and server homes must be disjoint")
    with (open_home(server_path, "server") as server, server.lock(),
          open_home(issuer_path, "issuer", create=not upgrading) as issuer, issuer.lock()):
        acl = storage_acl()
        check_directory(server_path, server.fd, acl)
        check_directory(issuer_path, issuer.fd, acl)
        file_identity(server.fd, "server.json", acl)
        existing = file_identity(issuer.fd, "issuer-v1.json", acl, optional=True)
        if existing_database(issuer.fd, acl) and existing is None:
            raise SafetyError("Existing issuer database requires its original configuration")
        settings = Settings.parse(read_json(server.fd, "server.json"))
        url = urlsplit(settings.issuer or "")
        if not settings.transport and (url.hostname != "127.0.0.1" or url.scheme != "http" or not url.port or url.path
                or settings.issuer == settings.origin):
            raise SafetyError("Set the local issuer in server.json before provisioning")
        tls_files = {"tls-cert.pem", "tls-key.pem"} if settings.transport else set()
        if explicit and (existing is not None or set(os.listdir(issuer.fd)) - tls_files
                         or set(os.listdir(server.fd)) - {"server.json", "private"} - tls_files
                         or settings.host != "127.0.0.1" or (not settings.transport and (settings.origin != f"http://127.0.0.1:{settings.port}"
                         or settings.issuer != f"http://127.0.0.1:{url.port}"))):
            raise SafetyError("New-instance options require fresh roles on independent IPv4 loopback origins")
        binding = transport_binding(settings)
        if settings.transport:
            _, server_fp, server_pub = material(server, settings.origin)
            _, issuer_fp, issuer_pub = material(issuer, settings.issuer)
            if server_pub == issuer_pub:
                raise SafetyError("Issuer and server require independent TLS keys")
            binding.update(issuerCert=issuer_fp, resourceCert=server_fp)
        def validate_policy(cfg):
            rules, _ = policy_rules(cfg, settings)
            check_transport(cfg, settings, binding, rules)
        changed = []
        if upgrading:
            if existing is None:
                raise SafetyError("Upgrade requires a provisioned issuer")
            cfg = read_json(issuer.fd, "issuer-v1.json", strict=True)
            validate_policy(cfg)
            changed = upgrade_policy(cfg, settings, files=upgrade_files)
            validate_policy(cfg)
        elif existing is not None:
            cfg = read_json(issuer.fd, "issuer-v1.json", strict=True)
            validate_policy(cfg)
            resources = {c["id"]: {r["uri"] for r in c["resources"]} for c in cfg["clients"]}
            if (cfg["issuer"] != settings.issuer or settings.resource not in resources.get("meadeo-rpc", set())
                    or settings.admin_audience not in resources.get("meadeo-ctl", set())):
                raise SafetyError("Existing issuer configuration differs")
        else:
            with server.private(create=True) as private, ExitStack() as rollback:
                check_directory(server_path / "private", private, acl)
                if ((explicit and os.listdir(private))
                        or file_identity(private, "introspection.json", acl, optional=True) is not None):
                    raise SafetyError("Existing private credentials; refusing fresh provision")
                cfg = {**new_policy(settings, names, password_pipe), **binding}
                if not binding:
                    cfg["mcpResource"] = settings.resource
                validate_policy(cfg)
                if len(json.dumps(cfg).encode()) + 1 > 16384:
                    raise SafetyError("Issuer configuration exceeds size limit")
                credential = {**binding, "issuer": cfg["issuer"], "clientId": cfg["validator"]["id"],
                              "clientSecret": cfg["validator"]["secret"]}
                publish(private, "introspection.json", credential, strict=True, rollback=rollback)
                publish(issuer.fd, "issuer-v1.json", cfg, strict=True, rollback=rollback)
                rollback.pop_all()
            return changed
        credential = {**binding, "issuer": cfg["issuer"], "clientId": cfg["validator"]["id"], "clientSecret": cfg["validator"]["secret"]}
        with server.private(create=not upgrading) as private:
            check_directory(server_path / "private", private, acl)
            if file_identity(private, "introspection.json", acl, optional=True) is None:
                if upgrading:
                    raise SafetyError("Upgrade requires the existing server trust binding")
                publish(private, "introspection.json", credential)
            elif read_json(private, "introspection.json") != credential:
                raise SafetyError("Server already has different introspection credentials")
        if changed:
            if len(json.dumps(cfg).encode()) + 1 > 16384:
                raise SafetyError("Upgraded issuer policy exceeds the configuration size limit")
            publish(issuer.fd, "issuer-v1.json", cfg, replace=True)
        return changed


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid provision arguments\n")


if __name__ == "__main__":
    parser = PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--issuer-home", type=Path, required=True)
    parser.add_argument("--server-home", type=Path, required=True)
    parser.add_argument("--member", action="append", default=[], help="New instance only: additional ordinary member (max 7 extra)")
    parser.add_argument("--password-pipe", action="store_true", help="Read one password array from an anonymous stdin pipe")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--upgrade-files", action="store_true", help="Allow fresh file scope consent for the native MCP client")
    group.add_argument("--upgrade-calls-read", action="store_true",
                        help="Offline: allow fresh calls:read consent on the existing native resource bindings")
    # argparse normally takes the last value; help can even exit before it
    # reaches a duplicate. Inspect option spellings before running any action.
    seen = set()
    for token in sys.argv[1:]:
        option = token.partition("=")[0]
        if option == "-h":
            option = "--help"
        elif token.startswith("-h"):
            parser.error("Invalid short option")  # no short option clusters
        if option.startswith("--") and option != "--member":
            if option in seen:
                parser.error("Duplicate option")
            seen.add(option)
    args = parser.parse_args()
    try:
        changed = provision(args.issuer_home, args.server_home, upgrade_calls_read=args.upgrade_calls_read, upgrade_files=args.upgrade_files,
                            members=args.member, password_pipe=args.password_pipe)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    if args.upgrade_calls_read or args.upgrade_files:
        print(json.dumps({"policyChanges": changed}))
    else:
        print("Local issuer and resource server provisioned")
