"""Inspect local discovery only. Never open a role directory or use a token."""
from uuid import UUID

from .oauth import discovery, document, endpoint, safe_url
from .oauth_client import discover_resource
from .security import SafetyError
from .server.config import build_info, check_local_origin
from .server.store import SCHEMA


def diagnose(origin, issuer):
    for value in (origin, issuer):
        safe_url(check_local_origin(value), origin_only=True)
    if origin.partition(":")[0] != issuer.partition(":")[0] or origin == issuer:
        raise SafetyError("Configure the separate local issuer, not the server origin")

    ready = document(origin + "/readyz")
    build = build_info()
    if ready.get("service") != build["service"]:
        raise SafetyError("Not a native Meadeo server")
    if any(ready.get(key) != value for key, value in build.items()):
        raise SafetyError("Server and local Python builds differ; compare build-info before connecting")
    if (ready.get("ready") is not True or ready.get("live") is not True
            or type(ready.get("schemaVersion")) is not int or ready["schemaVersion"] != SCHEMA):
        raise SafetyError("Native server not ready or storage schema differs")
    try:
        instance = UUID(str(ready.get("instanceId")))
        if instance.version != 4 or str(instance) != ready["instanceId"]:
            raise ValueError
    except ValueError:
        raise SafetyError("Invalid service instance identity") from None

    advertised, resource = discover_resource(origin, admin=False)
    if advertised != issuer or resource != origin + "/mcp":
        raise SafetyError("Resource or issuer does not match the configured local instance")
    # Discover only the operator-provided origin, never an arbitrary advertised URL.
    metadata = discovery(issuer)
    for name in ("authorization_endpoint", "token_endpoint", "introspection_endpoint", "jwks_uri"):
        endpoint(metadata, name)
    methods = metadata.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise SafetyError("Issuer does not advertise PKCE S256")
    return {**build, "schemaVersion": SCHEMA, "instanceId": str(instance), "ready": True,
            "resource": resource, "issuer": issuer, "pkce": "S256", "check": "local-discovery-only"}
