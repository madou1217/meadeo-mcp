"""Five-minute, process-bound bootstrap credentials for the local MCP resource."""
from contextlib import contextmanager
import hmac
import os
from pathlib import Path
import re
import secrets
import time

from ..security import SafetyError
from .admin import admin_request
from .config import version_one
from .state import (CLIENT_PROFILE, DIR_FLAGS, ROLE_MARKERS, exists, home_path, open_home,
                    publish, read_json, validate)

TTL = 300
TOKEN = re.compile(r"m2\.([0-9]{10})\.[0-9a-f]{32}\.[0-9a-f]{64}")


class GrantIssuer:
    def __init__(self, origin, instance):
        self.origin = origin
        self.instance = instance
        self.key = secrets.token_bytes(32)

    def issue(self):
        expiry = int(time.time()) + TTL
        prefix = f"m2.{expiry}.{secrets.token_hex(16)}"
        signature = hmac.digest(self.key, prefix.encode(), "sha256").hex()
        return {"schemaVersion": 1, "kind": "bootstrap-mcp", "instanceId": self.instance,
                "resource": self.origin + "/mcp", "expiresAt": expiry, "token": prefix + "." + signature}

    def accepts(self, token):
        match = TOKEN.fullmatch(token)
        now = time.time()
        if not match or not now < int(match[1]) <= now + TTL:
            return False
        prefix, signature = token.rsplit(".", 1)
        return hmac.compare_digest(hmac.digest(self.key, prefix.encode(), "sha256").hex(), signature)


def checked_grant(data, origin):
    if (not version_one(data) or data.get("kind") != "bootstrap-mcp"
            or data.get("resource") != origin + "/mcp" or not isinstance(data.get("token"), str)
            or not isinstance(data.get("instanceId"), str) or type(data.get("expiresAt")) is not int):
        raise SafetyError("Invalid MCP grant or resource")
    match = TOKEN.fullmatch(data["token"])
    if not match or int(match[1]) != data["expiresAt"]:
        raise SafetyError("Invalid MCP grant")
    return data


@contextmanager
def grant_parent(home, ref):
    parts = Path(ref).parts if isinstance(ref, str) else ()
    if (not parts or Path(ref).is_absolute() or ".." in parts or str(Path(ref)) != ref
            or parts[-1] in (*ROLE_MARKERS, "bootstrap-admin.json")):
        raise SafetyError("Invalid MCP credential reference")
    fd = os.dup(home.fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            validate(os.fstat(fd), directory=True)
            if any(exists(fd, name) for name in ROLE_MARKERS):
                raise SafetyError("Credential reference overlaps another role")
        yield fd, parts[-1]
    finally:
        os.close(fd)


def issue_file(admin, origin, output):
    output = home_path(output)
    root = os.environ.get("CLIENT_HOME")
    path = home_path(Path(root)) if root else (output.parent.parent if output.parent.name == "private" else output.parent)
    if (path == admin.path or path in admin.path.parents or admin.path in path.parents
            or path not in output.parents):
        raise SafetyError("Grant output must be inside a separate private client home")
    ref = output.relative_to(path).as_posix()
    profile = {"schemaVersion": 1, "authMode": "bootstrap-mcp", "origin": origin, "credentialRef": ref}
    with open_home(path, "client", create=True) as client, client.lock():
        if ref.startswith("private/"):
            with client.private(create=True):
                pass
        with grant_parent(client, ref) as (parent, name):
            renewal = exists(client.fd, CLIENT_PROFILE)
            if renewal:
                saved = read_json(client.fd, CLIENT_PROFILE)
                if not version_one(saved) or saved != profile:
                    raise SafetyError("Existing client profile differs from requested grant")
                checked_grant(read_json(parent, name), origin)
            elif exists(parent, name):
                raise SafetyError("Grant output already exists")
            data = admin_request(admin, origin, "POST", "/api/v1/bootstrap/grants", {"resource": "mcp"})
            checked_grant(data, origin)
            publish(parent, name, data, replace=renewal)
            if not renewal:
                try:
                    publish(client.fd, CLIENT_PROFILE, profile)
                except BaseException:
                    if not exists(client.fd, CLIENT_PROFILE):
                        os.unlink(name, dir_fd=parent)
                        os.fsync(parent)
                    raise


def client_token(home, origin):
    saved = read_json(home.fd, CLIENT_PROFILE)
    if (not version_one(saved) or saved.get("authMode") != "bootstrap-mcp"
            or saved.get("origin") != origin):
        raise SafetyError("Invalid client profile or origin")
    with grant_parent(home, saved.get("credentialRef")) as (parent, name):
        data = checked_grant(read_json(parent, name), origin)
    if data["expiresAt"] <= time.time():
        raise SafetyError("MCP grant expired")
    return data["token"]
