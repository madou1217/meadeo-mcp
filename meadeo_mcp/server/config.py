"""Versioned startup settings and build identity for the loopback service."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

from .. import __version__
from ..security import SafetyError

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18977
DEFAULT_ORIGIN = "http://127.0.0.1:18977"
LEVELS = ("debug", "info", "warning", "error")


def loopback_origin(host, port):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise SafetyError("A literal loopback IP address is required") from None
    if not address.is_loopback or str(address) != host or "%" in host:
        raise SafetyError("A canonical loopback IP address is required")
    if type(port) is not int or not 1 <= port <= 65535:
        raise SafetyError("Invalid listen port")
    authority = f"[{host}]" if address.version == 6 else host
    return f"http://{authority}:{port}"


def check_origin(value):
    try:
        url = urlsplit(value)
        canonical = loopback_origin(url.hostname, url.port)
    except (ValueError, TypeError, AttributeError):
        raise SafetyError("Invalid bootstrap origin") from None
    if value != canonical:
        raise SafetyError("Use the exact HTTP loopback origin with explicit port")
    return value


def check_local_origin(value):
    if isinstance(value, str) and value.startswith('https://127.0.0.1:'):
        from .direct_tls import https_origin
        return https_origin(value)
    return check_origin(value)


def version_one(obj):
    return (isinstance(obj, dict) and type(obj.get("schemaVersion")) is int
            and obj["schemaVersion"] == 1)


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    origin: str

    issuer: str | None = None
    admin_audience: str | None = None

    transport: str | None = None
    issuer_port: int | None = None
    observability: dict | None = None

    @property
    def resource(self):
        return self.origin + "/mcp"

    @classmethod
    def parse(cls, data, host=None, port=None):
        fields = {"schemaVersion", "host", "port", "externalOrigin", "allowedOrigins",
                  "issuer", "resource", "adminAudience", "transport", "issuerPort", "observability"}
        if not version_one(data) or data.keys() - fields:
            raise SafetyError("Invalid static server.json fields or schemaVersion")
        from .observability import settings as diagnostic_settings
        diagnostic_cfg = diagnostic_settings(data.get("observability"))
        saved_host = data.get("host", DEFAULT_HOST)
        saved_port = data.get("port", DEFAULT_PORT)
        saved_origin = loopback_origin(saved_host, saved_port)
        tls = "transport" in data
        issuer_port = data.get("issuerPort")
        if tls:
            from .direct_tls import https_origin
            if (data["transport"] != "tls" or not data.get("issuer") or saved_host != "127.0.0.1"
                    or "host" not in data or "port" not in data or saved_port < 1024
                    or type(issuer_port) is not int or not 1024 <= issuer_port <= 65535 or issuer_port == saved_port
                    or https_origin(data.get("externalOrigin")) == https_origin(data["issuer"])):
                raise SafetyError("Invalid direct TLS origins or private listeners")
            for value, bound_port in ((data["externalOrigin"], saved_port), (data["issuer"], issuer_port)):
                url = urlsplit(value)
                if url.hostname == "127.0.0.1" and url.port != bound_port:
                    raise SafetyError("Loopback TLS origin must match its private listener")
        elif "issuerPort" in data:
            raise SafetyError("issuerPort requires explicit TLS")
        if data.get("issuer") is not None:
            from ..oauth import location, management_path, safe_url
            origin = safe_url(data.get("externalOrigin", saved_origin), origin_only=True)
            issuer = safe_url(data["issuer"], origin_only=True)
            admin = safe_url(data.get("adminAudience", origin + "/api/v1"))
            if (location(admin) != origin or admin != origin + management_path(urlsplit(admin).path)
                    or data.get("resource", origin + "/mcp") != origin + "/mcp"
                    or data.get("allowedOrigins", [origin]) != [origin]
                    or host not in (None, saved_host) or port not in (None, saved_port)):
                raise SafetyError("Inconsistent OAuth resource, origin or listener configuration")
            if not tls and (check_origin(issuer) == origin or urlsplit(issuer).hostname != "127.0.0.1"
                            or origin != saved_origin or 80 in (urlsplit(issuer).port, saved_port)):
                raise SafetyError("Expected separate canonical HTTP issuer and resource listeners")
            return cls(saved_host, saved_port, origin, issuer, admin, "tls" if tls else None, issuer_port, diagnostic_cfg)
        # M1 supports only the local bootstrap control plane.
        if (data.get("externalOrigin", saved_origin) != saved_origin
                or data.get("allowedOrigins", [saved_origin]) != [saved_origin]
                or data.get("resource", saved_origin + "/mcp") != saved_origin + "/mcp"
                or data.get("adminAudience", saved_origin + "/api/v1") != saved_origin + "/api/v1"
                or data.get("issuer") is not None):
            raise SafetyError("Static trust settings are incompatible with local bootstrap")
        host = saved_host if host is None else host
        port = saved_port if port is None else port
        return cls(host, port, loopback_origin(host, port), observability=diagnostic_cfg)


DEFAULT_STATIC = {"schemaVersion": 1, "host": DEFAULT_HOST, "port": DEFAULT_PORT}


@lru_cache(maxsize=1)
def build_info():
    # Also works in an installed wheel or an uncommitted checkout. Include names
    # and lengths so the digest identifies the exact packaged Python sources.
    package = Path(__file__).resolve().parents[1]
    sources = sorted([*package.glob("*.py"), *package.glob("server/*.py")])
    digest = hashlib.sha256()
    for source in sources:
        # Source-only compatibility modules are not part of the native distribution.
        if source.relative_to(package).as_posix() in {"install.py"}:
            continue
        data = source.read_bytes()
        digest.update(source.relative_to(package).as_posix().encode() + b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return {"service": "meadeo-server", "version": __version__,
            "buildSha": digest.hexdigest(), "buildShaType": "python-source-sha256"}
