"""Client-side trusted host adapter, conversation and transport connection signing."""
from __future__ import annotations

import base64
from contextlib import closing
try:
    import fcntl
except ImportError:
    fcntl = None
import http.client
import json
import os
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from .security import SafetyError
from .server import m16
from .server.state import CLIENT_PROFILE, open_home, publish, read_json, validate

HOST_PROFILE = "host-adapter.json"
HOST_CONNECTION = "host-connection.json"
SEQ_LOCK = ".host-seq.lock"


def _valid_label(value, limit=128):
    return isinstance(value, str) and 1 <= len(value) <= limit and value.isprintable() and value == value.strip() \
        and "\0" not in value


def _decode_key(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise SafetyError("Invalid host adapter private key") from None
    if len(raw) != 32:
        raise SafetyError("Invalid host adapter private key")
    return raw


def _encode_key(key):
    return base64.b64encode(key).decode()


def _new_key():
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
    public_key = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _encode_key(seed), _encode_key(public_key)


def _validate(data):
    if (not isinstance(data, dict) or data.get("schemaVersion") != 2
            or not all(_valid_label(data.get(k), l) for k, l in
                       (("adapterId", 64), ("hostUser", 128), ("hostSpace", 128)))
            or type(data.get("targetVersion")) is not int or data["targetVersion"] < 0
            or type(data.get("lastSeq", 0)) is not int or data.get("lastSeq", 0) < 0
            or not isinstance(data.get("privateKey"), str) or len(data["privateKey"]) != 44
            or not isinstance(data.get("publicKey"), str) or len(data["publicKey"]) != 44
            or not isinstance(data.get("contextPrivateKey"), str) or len(data["contextPrivateKey"]) != 44
            or not isinstance(data.get("contextPublicKey"), str) or len(data["contextPublicKey"]) != 44):
        raise SafetyError("Invalid trusted host adapter profile")
    _decode_key(data["privateKey"])
    _decode_key(data["contextPrivateKey"])
    return data


def load(home, private=None):
    if private is None:
        with home.private() as private_fd:
            return _validate(read_json(private_fd, HOST_PROFILE))
    return _validate(read_json(private, HOST_PROFILE))


def exists(home):
    try:
        with home.private() as private:
            return os.stat(HOST_PROFILE, dir_fd=private, follow_symlinks=False) is not None
    except FileNotFoundError:
        return False


def generate(home, adapter_id, host_user, host_space):
    if not host_user or not host_space:
        raise SafetyError("Host adapter requires fixed hostUser and hostSpace")
    for value, limit in ((adapter_id, 64), (host_user, 128), (host_space, 128)):
        if not _valid_label(value, limit):
            raise SafetyError("Invalid host adapter field")
    with home.private(create=True) as private:
        try:
            os.stat(HOST_PROFILE, dir_fd=private, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise SafetyError("Host adapter profile already exists")
        private_key, public_key = _new_key()
        context_private, context_public = _new_key()
        profile = {"schemaVersion": 2, "adapterId": adapter_id, "hostUser": host_user,
                   "hostSpace": host_space, "targetVersion": 0, "lastSeq": 0,
                   "privateKey": private_key, "publicKey": public_key,
                   "contextPrivateKey": context_private, "contextPublicKey": context_public,
                   "contextId": "", "conversationId": ""}
        publish(private, HOST_PROFILE, profile)
        return {k: profile[k] for k in ("adapterId", "hostUser", "hostSpace", "publicKey", "contextPublicKey")}


def set_target_version(home, version):
    if type(version) is not int or version < 0:
        raise SafetyError("Invalid target version")
    with home.private() as private:
        fd = os.open(SEQ_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=private)
        try:
            validate(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX)
            profile = _validate(read_json(private, HOST_PROFILE))
            profile["targetVersion"] = version
            publish(private, HOST_PROFILE, profile, replace=True)
            return profile
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _next_seq(private):
    fd = os.open(SEQ_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=private)
    try:
        validate(os.fstat(fd))
        fcntl.flock(fd, fcntl.LOCK_EX)
        profile = _validate(read_json(private, HOST_PROFILE))
        last = int(profile.get("lastSeq", 0)) + 1
        profile["lastSeq"] = last
        publish(private, HOST_PROFILE, profile, replace=True)
        return last
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _adapter_headers(profile, seq, method, path, body):
    expires = int(time.time()) + 300
    digest = m16.sha256_hex(body or b"")
    message = m16.adapter_signature_message(profile["adapterId"], seq, expires, method, path, digest)
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(profile["privateKey"]))
    signature = base64.b64encode(key.sign(message.encode())).decode()
    return {m16.ADAPTER_HEADER: profile["adapterId"], m16.ADAPTER_SEQ_HEADER: str(seq),
            m16.ADAPTER_EXPIRES_HEADER: str(expires), m16.ADAPTER_SIGNATURE_HEADER: signature}


def _context_headers(profile, seq, method, path, body, connection_id, connection_token,
                     target_version, idempotency_key="", *, bootstrap=False, connection_expires=None):
    expires = int(time.time()) + 300
    if not bootstrap and connection_expires is not None:
        expires = min(expires, int(connection_expires))
    digest = m16.sha256_hex(body or b"")
    message = m16.signed_message(method, path, digest, profile["contextId"], connection_id, seq, expires,
                                 target_version, idempotency_key or "")
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(profile["contextPrivateKey"]))
    signature = base64.b64encode(key.sign(message.encode())).decode()
    headers = {m16.CONTEXT_HEADER: profile["contextId"], m16.SEQ_HEADER: str(seq),
               m16.EXPIRES_HEADER: str(expires), m16.SIGNATURE_HEADER: signature,
               m16.TARGET_VERSION_HEADER: str(target_version)}
    if not bootstrap:
        headers[m16.CONNECTION_HEADER] = connection_id
        headers[m16.CONNECTION_TOKEN_HEADER] = connection_token
    if idempotency_key:
        headers[m16.IDEMPOTENCY_HEADER] = idempotency_key
    return headers


def _connection(home, profile=None):
    if home is None:
        raise SafetyError("Host connection required")
    with home.private() as private:
        data = read_json(private, HOST_CONNECTION)
    if (not isinstance(data, dict) or data.get("contextId") != profile["contextId"]
            or not _valid_label(data.get("connectionId"), 64)
            or not isinstance(data.get("connectionToken"), str)
            or type(data.get("expiresAt")) is not int or data["expiresAt"] <= time.time() + 2):
        raise SafetyError("Host connection required")
    return data


def bootstrap_headers(home, method, path, body):
    with home.private() as private:
        profile = load(home, private)
        seq = _next_seq(private)
        profile = _validate(read_json(private, HOST_PROFILE))
    adapter = _adapter_headers(profile, seq, method, path, body)
    context = _context_headers(profile, seq, method, path, body, "", "", profile["targetVersion"], bootstrap=True)
    return {**adapter, **context}


def ensure_connection(home, origin, *, force=False):
    from .oauth import connection, safe_url
    from .oauth_client import access_token
    with home.private() as private:
        profile = load(home, private)
        if not profile.get("contextId") or not profile.get("conversationId"):
            raise SafetyError("Host conversation enrollment required")
        if not force:
            try:
                return _connection(home, profile)
            except (FileNotFoundError, SafetyError):
                pass
    base = safe_url(origin, origin_only=True)
    saved = read_json(home.fd, CLIENT_PROFILE)
    if saved.get("authMode") != "oauth":
        raise SafetyError("Trusted host operations require a formal OAuth client profile")
    token = access_token(home, base)
    body = json.dumps({"contextId": profile["contextId"]}, separators=(",", ":"), sort_keys=True).encode()
    headers = {"Host": urlsplit(base).netloc, "Authorization": "Bearer " + token,
               "Content-Type": "application/json", **bootstrap_headers(home, "POST", "/api/v1/host/connections", body)}
    url = urlsplit(base)
    with closing(connection(url, 18)) as conn:
        conn.request("POST", "/api/v1/host/connections", body, headers)
        response = conn.getresponse()
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise SafetyError("Host connection response too large")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid host connection response") from None
    if response.status != 200 or not isinstance(data, dict) or data.get("contextId") != profile["contextId"]:
        raise SafetyError(f"Host connection refused (HTTP {response.status})")
    record = {k: data.get(k) for k in ("connectionId", "connectionToken", "contextId", "expiresAt")}
    if (not _valid_label(record["connectionId"], 64) or not isinstance(record["connectionToken"], str)
            or type(record["expiresAt"]) is not int):
        raise SafetyError("Invalid host connection response")
    with home.private() as private:
        publish(private, HOST_CONNECTION, record, replace=True)
    return record


def sign_headers(home, method, path, body, *, target_version=None, idempotency_key="", origin=None):
    # Resolve/refresh the transport connection before opening the profile lock:
    # ensure_connection itself takes home.private(), which must not nest.
    if origin is not None:
        connection_data = ensure_connection(home, origin)
        profile = load(home)
    else:
        profile = load(home)
        connection_data = _connection(home, profile)
    with home.private() as private:
        seq = _next_seq(private)
        profile = _validate(read_json(private, HOST_PROFILE))
    if connection_data.get("contextId") != profile.get("contextId"):
        raise SafetyError("Host connection required")
    version = profile["targetVersion"] if target_version is None else target_version
    headers = _context_headers(profile, seq, method, path, body, connection_data["connectionId"],
                               connection_data["connectionToken"], version, idempotency_key or "",
                               connection_expires=connection_data["expiresAt"])
    return headers


def _signed_request(home, origin, method, path, payload=None, *, target_version=None, idempotency_key="",
                    bootstrap=False):
    from .oauth import connection, safe_url
    from .oauth_client import access_token
    base = safe_url(origin, origin_only=True)
    saved = read_json(home.fd, CLIENT_PROFILE)
    if saved.get("authMode") != "oauth":
        raise SafetyError("Trusted host operations require a formal OAuth client profile")
    token = access_token(home, base)
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    if bootstrap:
        signed = bootstrap_headers(home, method, path, body)
    else:
        ensure_connection(home, base)
        signed = sign_headers(home, method, path, body, target_version=target_version,
                              idempotency_key=idempotency_key)
    headers = {"Host": urlsplit(base).netloc, "Authorization": "Bearer " + token, **signed}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    url = urlsplit(base)
    with closing(connection(url, 18)) as conn:
        conn.request(method, path, body if payload is not None else None, headers)
        response = conn.getresponse()
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise SafetyError("Host management response too large")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise SafetyError("Invalid host management response") from None
    if response.status != 200:
        code = data.get("error") if isinstance(data, dict) else None
        raise SafetyError(f"Host request refused (HTTP {response.status})" + (": " + str(code) if code else ""))
    return data


def enroll(home, origin, conversation_id, enrollment_token):
    profile = load(home)
    result = _signed_request(home, origin, "POST", "/api/v1/host/contexts/enroll",
                             {"conversationId": conversation_id, "enrollmentToken": enrollment_token,
                              "publicKey": profile["contextPublicKey"]}, bootstrap=True)
    context = result.get("contextId") if isinstance(result, dict) else None
    if (not isinstance(context, str) or len(context) != 32
            or result.get("conversationId") != conversation_id):
        raise SafetyError("Invalid host context enrollment response")
    with home.private() as private:
        profile = _validate(read_json(private, HOST_PROFILE))
        profile["contextId"] = context
        profile["conversationId"] = conversation_id
        publish(private, HOST_PROFILE, profile, replace=True)
        try:
            os.unlink(HOST_CONNECTION, dir_fd=private)
            os.fsync(private)
        except FileNotFoundError:
            pass
    return result


def host_request(home, origin, method, path, payload=None, *, target_version=None, idempotency_key=""):
    return _signed_request(home, origin, method, path, payload, target_version=target_version,
                           idempotency_key=idempotency_key)


def challenge(home, origin, device, workspace=None, shared_paths=None, expected_version=None):
    profile = load(home)
    version = profile["targetVersion"] if expected_version is None else expected_version
    payload = {"deviceId": device, "expectedVersion": version,
               "sharedPaths": list(shared_paths or [])}
    if workspace is not None:
        payload["workspaceId"] = workspace
    return host_request(home, origin, "POST", "/api/v1/host/targets/challenge", payload,
                        target_version=version)


def webauthn_challenge(home, origin):
    return host_request(home, origin, "POST", "/api/v1/host/webauthn/challenge", {})


def register_webauthn(home, origin, webauthn_challenge_id, control_token, attestation):
    return host_request(home, origin, "POST", "/api/v1/host/webauthn/register",
                        {"webauthnChallengeId": webauthn_challenge_id,
                         "controlToken": control_token, "attestation": attestation})


def confirm(home, origin, challenge_id, expected_version, webauthn_assertion,
            webauthn_challenge_id="", control_token=""):
    if isinstance(webauthn_assertion, dict) and "webauthnAssertion" in webauthn_assertion:
        website = webauthn_assertion
        webauthn_assertion = website["webauthnAssertion"]
        webauthn_challenge_id = website.get("webauthnChallengeId", webauthn_challenge_id)
        control_token = website.get("controlToken", control_token)
    if not webauthn_challenge_id or not control_token:
        raise SafetyError("WebAuthn challenge binding and independent user assertion required")
    result = host_request(home, origin, "POST", "/api/v1/host/targets/confirm",
                          {"challengeId": challenge_id, "expectedVersion": expected_version,
                           "webauthnChallengeId": webauthn_challenge_id,
                           "controlToken": control_token,
                           "webauthnAssertion": webauthn_assertion},
                          target_version=expected_version)
    version = result.get("version")
    if type(version) is not int or version < 1:
        raise SafetyError("Invalid target confirmation response")
    set_target_version(home, version)
    return result


def current(home, origin):
    profile = load(home)
    return host_request(home, origin, "GET", "/api/v1/host/targets/current",
                        target_version=profile["targetVersion"])


def cli(home, args):
    if args.operation == "init":
        return generate(home, args.adapter_id, args.host_user, args.host_space)
    if args.operation == "enroll":
        return enroll(home, args.url, args.conversation_id, args.enrollment_token)
    if args.operation == "connect":
        return ensure_connection(home, args.url, force=True)
    if args.operation == "register-challenge":
        return webauthn_challenge(home, args.url)
    if args.operation == "register":
        with open(args.attestation_file, "r", encoding="utf-8") as stream:
            attestation = json.load(stream)
        return register_webauthn(home, args.url, args.webauthn_challenge_id,
                                 args.control_token, attestation)
    if args.operation == "challenge":
        return challenge(home, args.url, args.device, args.workspace, args.shared_path,
                         args.expected_version)
    if args.operation == "confirm":
        with open(args.assertion_file, "r", encoding="utf-8") as stream:
            assertion = json.load(stream)
        return confirm(home, args.url, args.challenge_id, args.expected_version, assertion)
    if args.operation == "current":
        return current(home, args.url)
    raise SafetyError("Unknown host operation")
