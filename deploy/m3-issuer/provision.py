"""Provision the two native clients and a confidential validator for the local issuer."""
import sys
if sys.flags.optimize:
    raise SystemExit('Optimized interpretation is not supported')
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import uuid
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from storage import REGULAR, private_stat, storage_acl, check_chain, check_directory, existing_database, file_identity

from meadeo_mcp.oauth import FILE_SCOPES, PROCESS_SCOPE, ADMIN_SCOPE, CALL_SCOPE, MCP_SCOPE
from meadeo_mcp.security import SafetyError
from meadeo_mcp.server.config import Settings
from meadeo_mcp.server.state import home_path, open_home, publish, object_pairs


def read_bound_json(parent, name, identity, acl):
    # Parse the checked descriptor, not a subsequent open of the filename.
    with os.fdopen(os.open(name, REGULAR, dir_fd=parent), "rb") as stream:
        st = os.fstat(stream.fileno())
        private_stat(st)
        if not os.path.samestat(st, identity):
            raise SafetyError("Provisioning file identity changed")
        acl.check(stream.fileno())
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise SafetyError("Private JSON exceeds size limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid private JSON") from None


def account(username, password, clients, tenant="local"):
    salt = secrets.token_bytes(16)
    hashed = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return {"subject": str(uuid.uuid4()), "clients": clients, "username": username, "salt": salt.hex(),
            "hash": hashed.hex(), "tenant": tenant}


def upgrade_policy(cfg, settings, *, files=False, process_exec=False):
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
        if process_exec:
            requested = (PROCESS_SCOPE,) if targets[key] == MCP_SCOPE else ()
        additions = [scope for scope in requested if scope not in scopes]
        if additions:
            changes.append({"client": key[0], "resource": key[1], "before": scopes.copy(), "after": scopes + additions})
            scopes.extend(additions)
    return changes


def provision(issuer_path, server_path, *, upgrade_calls_read=False, upgrade_files=False, upgrade_process_exec=False):
    upgrading = upgrade_calls_read or upgrade_files or upgrade_process_exec
    issuer_path, server_path = home_path(issuer_path), home_path(server_path)
    if issuer_path == server_path or issuer_path in server_path.parents or server_path in issuer_path.parents:
        raise SafetyError("Issuer and server homes must be disjoint")
    acl = storage_acl()
    check_chain(server_path, acl)
    check_chain(issuer_path, acl, allow_missing=not upgrading)
    with (open_home(server_path, "server") as server, server.lock(),
          open_home(issuer_path, "issuer", create=not upgrading) as issuer, issuer.lock()):
        check_directory(server_path, server.fd, acl)
        check_directory(issuer_path, issuer.fd, acl)
        server_config = file_identity(server.fd, "server.json", acl)
        existing = file_identity(issuer.fd, "issuer-v1.json", acl, optional=True)
        if existing_database(issuer.fd, acl) and existing is None:
            raise SafetyError("Existing issuer database requires its original configuration")
        settings = Settings.parse(read_bound_json(server.fd, "server.json", server_config, acl))
        url = urlsplit(settings.issuer or "")
        if (url.hostname != "127.0.0.1" or url.scheme != "http" or not url.port or url.path
                or settings.issuer == settings.origin):
            raise SafetyError("Set the local issuer in server.json before provisioning")
        changed = []
        if upgrading:
            if existing is None:
                raise SafetyError("Upgrade requires a provisioned issuer")
            cfg = read_bound_json(issuer.fd, "issuer-v1.json", existing, acl)
            changed = upgrade_policy(cfg, settings, files=upgrade_files, process_exec=upgrade_process_exec)
        elif existing is not None:
            cfg = read_bound_json(issuer.fd, "issuer-v1.json", existing, acl)
            resources = {c["id"]: {r["uri"] for r in c["resources"]} for c in cfg["clients"]}
            if (cfg["issuer"] != settings.issuer or settings.resource not in resources.get("meadeo-rpc", set())
                    or settings.admin_audience not in resources.get("meadeo-ctl", set())):
                raise SafetyError("Existing issuer configuration differs")
        else:
            clients, accounts = [], []
            for username, cid, resource, scope in (("member", "meadeo-rpc", settings.resource, MCP_SCOPE),
                                                    ("admin", "meadeo-ctl", settings.admin_audience, ADMIN_SCOPE)):
                password = getpass.getpass(f"Local issuer password for {username}: ")
                if len(password) < 12:
                    raise SafetyError("Use a password of at least 12 characters")
                accounts.append(account(username, password, [cid]))
                clients.append({"id": cid, "resources": [{"uri": resource, "scopes": [scope, CALL_SCOPE] + (list(FILE_SCOPES) if scope == MCP_SCOPE else [])}]})
            cfg = {"issuer": settings.issuer, "clients": clients, "accounts": accounts,
                   "validator": {"id": "meadeo-validator", "secret": secrets.token_urlsafe(48)}}
            publish(issuer.fd, "issuer-v1.json", cfg, strict=True)
            file_identity(issuer.fd, "issuer-v1.json", acl)
        credential = {"issuer": cfg["issuer"], "clientId": cfg["validator"]["id"], "clientSecret": cfg["validator"]["secret"]}
        with server.private(create=not upgrading) as private:
            check_directory(server_path / "private", private, acl)
            binding = file_identity(private, "introspection.json", acl, optional=True)
            if binding is None:
                if upgrading:
                    raise SafetyError("Upgrade requires the existing server trust binding")
                publish(private, "introspection.json", credential, strict=True)
                file_identity(private, "introspection.json", acl)
            elif read_bound_json(private, "introspection.json", binding, acl) != credential:
                raise SafetyError("Server already has different introspection credentials")
        if changed:
            if len(json.dumps(cfg).encode()) + 1 > 16384:
                raise SafetyError("Upgraded issuer policy exceeds the configuration size limit")
            publish(issuer.fd, "issuer-v1.json", cfg, replace=True, strict=True)
            file_identity(issuer.fd, "issuer-v1.json", acl)
        return changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer-home", type=Path, required=True)
    parser.add_argument("--server-home", type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--upgrade-process-exec", action="store_true",
                       help="Opt in to fresh consent for unsandboxed shell execution by trusted MCP clients")
    group.add_argument("--upgrade-files", action="store_true", help="Allow fresh file scope consent for the native MCP client")
    group.add_argument("--upgrade-calls-read", action="store_true",
                        help="Offline: allow fresh calls:read consent on the existing native resource bindings")
    args = parser.parse_args()
    try:
        changed = provision(args.issuer_home, args.server_home, upgrade_calls_read=args.upgrade_calls_read,
                            upgrade_files=args.upgrade_files, upgrade_process_exec=args.upgrade_process_exec)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    if args.upgrade_calls_read or args.upgrade_files or args.upgrade_process_exec:
        print(json.dumps({"policyChanges": changed}))
    else:
        print("Local issuer and resource server provisioned")
