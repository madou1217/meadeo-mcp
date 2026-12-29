"""Bootstrap handoff format shared by migration, ctl and authentication."""
import base64
import hashlib
import hmac
import re
import uuid

from ..security import SafetyError
from .config import version_one
from .state import CREDENTIAL, read_json


def digest(token):
    return hashlib.sha256(token.encode("ascii")).digest()


def credential(home, origin):
    with home.private() as private:
        obj = read_json(private, CREDENTIAL)
    if (not version_one(obj) or set(obj) != {"schemaVersion", "kind", "instanceId", "origin", "token"}
            or obj["kind"] != "bootstrap-admin" or obj["origin"] != origin
            or not isinstance(obj["token"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", obj["token"])):
        raise SafetyError("Invalid bootstrap credential or origin")
    try:
        instance = uuid.UUID(obj["instanceId"])
    except (AttributeError, TypeError, ValueError):
        raise SafetyError("Invalid bootstrap instance") from None
    canonical = base64.urlsafe_b64encode(base64.urlsafe_b64decode(obj["token"] + "=")).decode().rstrip("=")
    if instance.version != 4 or str(instance) != obj["instanceId"] or not hmac.compare_digest(obj["token"], canonical):
        raise SafetyError("Invalid bootstrap handoff")
    return obj


def match_handoff(home, row):
    obj = credential(home, row["origin"])
    if obj["instanceId"] != row["instance_id"] or not hmac.compare_digest(digest(obj["token"]), row["digest"]):
        raise SafetyError("Bootstrap handoff does not match this instance")
