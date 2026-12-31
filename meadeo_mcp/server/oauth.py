"""RFC 7662 authentication for the MCP and management resources."""
import asyncio
import base64
import hmac
from dataclasses import dataclass
from functools import partial
import re
import time
import sys
import unicodedata
from urllib.parse import quote, quote_plus

from .identity import digest
from ..oauth import EndpointRefused, FILE_SCOPES, ADMIN_SCOPE, MCP_SCOPE, discovery, document, endpoint
from ..security import SafetyError
from .state import read_json


class Refusal(Exception):
    def __init__(self, status, message, *, code=None, details=None):
        self.status = status
        self.message = message
        self.code = code
        self.details = dict(details or {})

    @property
    def tool_code(self):
        if self.code:
            return self.code
        return {401: "invalid_access_token", 403: "authorization_changed",
                404: "call_not_found", 503: "authorization_unavailable"}.get(self.status, "authorization_refused")


@dataclass(frozen=True)
class Principal:
    issuer: str
    subject: str
    audience: str
    scopes: frozenset
    expires_at: int
    tenant: str = ""
    grant_id: str = ""
    single_tenant: bool = False

    def require_live(self):
        if self.expires_at <= time.time():
            raise Refusal(401, "Invalid access token")


class RequestGrant:
    """Only the request and its pending exchange retain the revalidation callback."""
    def __init__(self, actor, validator, headers, *, admin=False):
        self.actor = actor
        self._check = partial(validator.check, headers, admin=admin)
        if not admin and MCP_SCOPE not in actor.scopes:
            self._check = partial(validator.check, headers, required=(*FILE_SCOPES,"process:exec"))

    async def recheck(self):
        try:
            current = await asyncio.to_thread(self._check)
        except (SafetyError, OSError) as exc:
            raise Refusal(503, "Authorization unavailable") from exc
        if current != self.actor:
            raise Refusal(403, "Authorization changed")
        current.require_live()


def principal(data, issuer, audience, required, *, allow_single_tenant=False):
    aud = data.get("aud")
    sub = data.get("sub")
    now = time.time()
    if (data.get("active") is not True or data.get("iss") != issuer
            or aud not in (audience, [audience]) or not isinstance(sub, str) or not sub.strip()
            or type(data.get("exp")) is not int or data["exp"] <= now
            or type(data.get("nbf", 0)) is not int or data.get("nbf", 0) > now
            or str(data.get("token_type", "")).lower() != "bearer" or "cnf" in data):
        raise Refusal(401, "Invalid access token")
    tenant = data.get("tenant", "")
    if (not isinstance(tenant, str) or len(tenant) > 128 or not tenant.isprintable()
            or tenant != tenant.strip() or "\0" in tenant):
        raise Refusal(401, "Invalid access token")
    single = data.get("single_tenant") is True or allow_single_tenant
    if not tenant and not single:
        raise Refusal(401, "Invalid access token")
    grant_id = data.get("grant_id", "")
    if (not isinstance(grant_id, str) or len(grant_id) > 128 or not grant_id.isprintable()
            or "\0" in grant_id):
        raise Refusal(401, "Invalid access token")
    scope = data.get("scope")
    allowed = (required,) if isinstance(required, str) else required
    if not isinstance(scope, str) or not set(allowed).intersection(scope.split(" ")):
        refusal = Refusal(403, "Insufficient scope")
        refusal.required_scope = allowed[0]
        raise refusal
    return Principal(issuer, sub, audience, frozenset(scope.split(" ")), data["exp"], tenant,
                     grant_id, single and not tenant)


def policy_name(value):
    return (isinstance(value, str) and bool(value) and value == value.strip()
            and not value.startswith("\ufeff") and not value.endswith("\ufeff")
            and not any(unicodedata.category(ch) == "Cc" for ch in value))


def read_introspection(private, settings, resource_cert):
    """Read the exact provisioned schema without creating state or contacting the issuer."""
    from .direct_tls import transport_binding
    strict = bool(settings.transport) or sys.platform == "darwin"
    if strict:
        from .mac_acl import trusted_directory
        trusted_directory(private)
    cfg = read_json(private, "introspection.json", strict=strict)
    expected = {"issuer": settings.issuer, **transport_binding(settings)}
    if settings.transport:
        fingerprint = cfg.get("issuerCert") if isinstance(cfg, dict) else None
        if (not all(isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v)
                    for v in (resource_cert, fingerprint)) or resource_cert == fingerprint):
            raise SafetyError("Invalid introspection certificate binding")
        expected.update(issuerCert=fingerprint, resourceCert=resource_cert)
    if (not isinstance(cfg, dict) or cfg.keys() != expected.keys() | {"clientId", "clientSecret"}
            or not policy_name(cfg["clientId"]) or not isinstance(cfg["clientSecret"], str) or not cfg["clientSecret"]
            or any(type(cfg[k]) is not type(v) or cfg[k] != v for k, v in expected.items())):
        raise SafetyError("Invalid introspection configuration or transport binding")
    return cfg


class Validator:
    def __init__(self, home, settings, bootstrap_digest, resource_cert=None):
        self.bootstrap_digest = bootstrap_digest
        self.home = home
        self.settings = settings
        self.resource_cert = resource_cert
        self.peer = None
        self.single_tenant = False
        if home is not None:
            try:
                with home.private() as private:
                    cfg = read_json(private, "introspection.json")
                if isinstance(cfg, dict):
                    self.single_tenant = cfg.get("singleTenant") is True
            except (OSError, SafetyError):
                pass
        self.authorization_header()
        self.url = endpoint(discovery(settings.issuer, peer=self.peer), "introspection_endpoint")

    def authorization_header(self, presented=None):
        with self.home.private() as private:
            cfg = read_introspection(private, self.settings, self.resource_cert)
        if self.settings.transport:
            from .direct_tls import IssuerPeer
            if self.peer and self.peer.fingerprint != cfg["issuerCert"]:
                raise SafetyError("Introspection TLS binding changed")
            if not self.peer:
                self.peer = IssuerPeer(self.settings, cfg["issuerCert"])
        if presented is not None and hmac.compare_digest(presented.encode(), cfg["clientSecret"].encode()):
            raise Refusal(401, "Invalid access token")
        basic = ":".join(quote(cfg[k], safe="-_.!~*'()") for k in ("clientId", "clientSecret"))
        return "Basic " + base64.b64encode(basic.encode()).decode()

    def check(self, headers, admin=False, *, required=None):
        if self.bootstrap_digest is None:
            raise Refusal(503, "Authorization unavailable")
        values = headers.getlist("authorization")
        match = re.fullmatch(r'Bearer ([A-Za-z0-9._~+/=-]{1,8192})', values[0], re.I) if len(values) == 1 else None
        if not match:
            raise Refusal(401, "Bearer access token required")
        token = match[1]
        # These namespaces are reserved by the local service. The older, unprefixed
        # bootstrap handoff is identifiable by the issuance digest retained on upgrade.
        if token.startswith(("md_", "mp_", "mc_", "m2.")) or hmac.compare_digest(
                digest(token), self.bootstrap_digest):
            raise Refusal(401, "Invalid access token")
        headers = {"Authorization": self.authorization_header()}
        deadline = time.monotonic() + 1.5
        for attempt in range(3):
            try:
                data = document(self.url, form={"token": token, "token_type_hint": "access_token"},
                                headers=headers, peer=self.peer)
                break
            except EndpointRefused as exc:
                if (exc.status < 500 or attempt == 2 or time.monotonic() >= deadline):
                    raise
            except SafetyError as exc:
                if (str(exc) != "OAuth endpoint unavailable" or attempt == 2
                        or time.monotonic() >= deadline):
                    raise
            time.sleep(0.05 * (attempt + 1))
        return principal(data, self.settings.issuer, self.settings.admin_audience if admin else self.settings.resource,
                         required or (ADMIN_SCOPE if admin else MCP_SCOPE),
                         allow_single_tenant=self.single_tenant)

    def grant_status(self, grant_id):
        """Ask the issuer whether the OAuth grant family still has live credentials."""
        if not isinstance(grant_id, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", grant_id):
            raise Refusal(401, "Invalid access token")
        target = self.settings.issuer.rstrip("/") + "/internal/grant-status"
        try:
            data = document(target, form={"grant_id": grant_id},
                            headers={"Authorization": self.authorization_header()}, peer=self.peer)
        except (EndpointRefused, SafetyError) as exc:
            raise Refusal(503, "Authorization unavailable") from exc
        if not isinstance(data, dict) or type(data.get("active")) is not bool:
            raise Refusal(503, "Authorization unavailable")
        return data["active"]
