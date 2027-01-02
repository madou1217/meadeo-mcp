"""M16 trusted conversation binding, bounded admission, idempotency and write leases."""
from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from urllib.parse import urlsplit
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .. import path_policy
from ..security import SafetyError
from ..workspace_tools import permission as needed, WRITE_TOOLS
from .resources import (ACTIVE_GRANTS, DEVICES, DeviceError, ResourceRef, Scope, canonical_tenant,
                        service_key)

SCHEMA_VERSION = 19
V14_SCHEMA_VERSION = 14
CONTEXT_HEADER = "x-meadeo-context-id"
CONNECTION_HEADER = "x-meadeo-connection-id"
CONNECTION_TOKEN_HEADER = "x-meadeo-connection-token"
ADAPTER_HEADER = "x-meadeo-host-adapter"
USER_HEADER = "x-meadeo-host-user"
SPACE_HEADER = "x-meadeo-host-space"
CONVERSATION_HEADER = "x-meadeo-conversation"
ADAPTER_SEQ_HEADER = "x-meadeo-adapter-seq"
ADAPTER_EXPIRES_HEADER = "x-meadeo-adapter-expires"
ADAPTER_SIGNATURE_HEADER = "x-meadeo-adapter-signature"
SEQ_HEADER = "x-meadeo-context-seq"
EXPIRES_HEADER = "x-meadeo-context-expires"
SIGNATURE_HEADER = "x-meadeo-context-signature"
TARGET_VERSION_HEADER = "x-meadeo-target-version"
IDEMPOTENCY_HEADER = "idempotency-key"
SIGNATURE_VERSION = "v1"
ADAPTER_SIGNATURE_VERSION = "m16-adapter-v1"
PRESENCE_VERSION = "m16-presence-v1"
MAX_CONTEXT_LIFETIME = 3600
MAX_SEQUENCE_WINDOW = 4096
PRESENCE_LIFETIME = 120

LIMITS = {
    "device_active": 8,
    "device_read_active": 4,
    "device_write_active": 2,
    "device_process_active": 2,
    "device_search_active": 2,
    "context_active": 2,
    "device_queue": 64,
    "context_queue": 8,
    "server_active": 32,
    "server_queue": 512,
    "subject_active": 12,
    "subject_queue": 128,
    "workspace_active": 4,
    "workspace_queue": 32,
}
READ_CLASSES = ("info", "read", "search")
CLASSES = ("info", "read", "search", "write", "process")
PERMISSION_SCOPES = {"read": "files:read", "write": "files:write", "exec": "process:exec"}

TABLES = (
    """CREATE TABLE host_adapters (
        adapter_id TEXT PRIMARY KEY NOT NULL,
        public_key BLOB NOT NULL CHECK(length(public_key)=32),
        allowed_users TEXT,
        allowed_spaces TEXT,
        status TEXT NOT NULL CHECK(status IN ('active','revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        CHECK((status='revoked')=(revoked_at IS NOT NULL)))""",
    """CREATE TABLE trusted_contexts (
        context_id TEXT PRIMARY KEY NOT NULL,
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq>=0),
        UNIQUE(adapter_id,host_user,host_space,conversation))""",
    """CREATE TABLE context_requests (
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        seq INTEGER NOT NULL CHECK(seq>0),
        request_digest TEXT NOT NULL,
        received_at TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY(context_id,seq))""",
    """CREATE TABLE target_challenges (
        challenge_id TEXT PRIMARY KEY NOT NULL,
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        host_user TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL,
        workspace_id TEXT,
        shared_paths TEXT NOT NULL,
        expected_version INTEGER NOT NULL CHECK(expected_version>=0),
        created_at TEXT NOT NULL,
        expires_at REAL NOT NULL,
        used_at TEXT)""",
    """CREATE TABLE conversation_targets (
        context_id TEXT PRIMARY KEY NOT NULL REFERENCES trusted_contexts(context_id),
        version INTEGER NOT NULL CHECK(version>=1),
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL,
        workspace_id TEXT,
        workspace_revision INTEGER NOT NULL DEFAULT 0,
        shared_paths TEXT NOT NULL,
        permissions TEXT NOT NULL,
        confirmed_by_host_user TEXT NOT NULL,
        confirmed_at TEXT NOT NULL,
        challenge_id TEXT NOT NULL UNIQUE REFERENCES target_challenges(challenge_id))""",
    """CREATE TABLE target_history (
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        version INTEGER NOT NULL CHECK(version>=1),
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL,
        workspace_id TEXT,
        workspace_revision INTEGER NOT NULL DEFAULT 0,
        shared_paths TEXT NOT NULL,
        permissions TEXT NOT NULL,
        confirmed_by_host_user TEXT NOT NULL,
        confirmed_at TEXT NOT NULL,
        challenge_id TEXT NOT NULL,
        PRIMARY KEY(context_id,version))""",
    """CREATE TABLE m16_calls (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL,
        adapter_id TEXT NOT NULL,
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL,
        workspace_id TEXT,
        workspace_revision INTEGER NOT NULL DEFAULT 0,
        permission_class TEXT NOT NULL CHECK(permission_class IN ('info','read','search','write','process')),
        tool TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        idempotency_key TEXT,
        shared_target TEXT,
        private_namespace TEXT,
        created_at TEXT NOT NULL)""",
    """CREATE TABLE idempotency_keys (
        context_id TEXT NOT NULL,
        target_version INTEGER NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        key TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        call_id TEXT NOT NULL UNIQUE REFERENCES calls(call_id),
        created_at TEXT NOT NULL,
        PRIMARY KEY(context_id,target_version,business_issuer,business_subject,business_tenant,key))""",
    """CREATE TABLE call_queue (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        workspace_id TEXT,
        permission_class TEXT NOT NULL CHECK(permission_class IN ('info','read','search','write','process')),
        fairness_seq INTEGER NOT NULL UNIQUE,
        state TEXT NOT NULL CHECK(state IN ('queued','active','finished','cancelled','failed','revoked')),
        enqueued_at REAL NOT NULL,
        started_at REAL,
        finished_at REAL,
        blocked_on TEXT,
        error TEXT,
        retry_after REAL)""",
    """CREATE TABLE workspace_write_leases (
        lease_id TEXT PRIMARY KEY NOT NULL,
        lock_key TEXT NOT NULL,
        shared_target TEXT,
        device_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        context_id TEXT NOT NULL,
        call_id TEXT NOT NULL REFERENCES calls(call_id),
        owner TEXT NOT NULL,
        device_epoch INTEGER NOT NULL CHECK(device_epoch>=0),
        lease_epoch INTEGER NOT NULL CHECK(lease_epoch>0),
        state TEXT NOT NULL CHECK(state IN ('active','released','quarantine','unknown')),
        acquired_at TEXT NOT NULL,
        heartbeat_at TEXT NOT NULL,
        expires_at REAL NOT NULL,
        released_at TEXT,
        release_reason TEXT,
        CHECK((state='released')=(released_at IS NOT NULL)),
        CHECK((released_at IS NULL)=(release_reason IS NULL)))""",
    """CREATE TABLE workspace_shares (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
        relative_path TEXT NOT NULL,
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL,
        permission TEXT NOT NULL CHECK(permission IN ('read','write')),
        confirmed_at TEXT NOT NULL,
        PRIMARY KEY(workspace_id,relative_path,context_id,target_version))""",
    """CREATE TABLE call_side_effects (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        intent TEXT NOT NULL,
        intent_digest TEXT NOT NULL,
        target_before TEXT,
        target_after TEXT,
        receipt_state TEXT NOT NULL CHECK(receipt_state IN ('intent','sent','confirmed','unknown')),
        updated_at TEXT NOT NULL)""",
)

INDEXES = (
    "CREATE INDEX context_request_expiry ON context_requests(expires_at)",
    """CREATE UNIQUE INDEX active_workspace_write_lock ON workspace_write_leases(lock_key)
        WHERE state IN ('active','quarantine','unknown')""",
    "CREATE INDEX workspace_write_call ON workspace_write_leases(call_id)",
    "CREATE INDEX workspace_write_target ON workspace_write_leases(workspace_id,shared_target)",
    "CREATE INDEX call_queue_dispatch ON call_queue(state,fairness_seq)",
    "CREATE INDEX call_queue_device ON call_queue(device_id,state,permission_class)",
    "CREATE INDEX call_queue_context ON call_queue(context_id,state)",
    "CREATE INDEX m16_calls_context ON m16_calls(context_id,target_version)",
)

# V15 extends the V14 draft without rewriting its frozen table DDL.
V15_TABLES = (
    """CREATE TABLE dispatch_attempts (
        attempt_id TEXT PRIMARY KEY NOT NULL,
        call_id TEXT NOT NULL REFERENCES calls(call_id),
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL,
        adapter_id TEXT NOT NULL,
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL,
        device_epoch INTEGER,
        workspace_id TEXT,
        permission_class TEXT NOT NULL CHECK(permission_class IN ('info','read','search','write','process')),
        tool TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        message_id TEXT UNIQUE,
        state TEXT NOT NULL CHECK(state IN ('intent','sending','sent','receipt','failed','unknown','abandoned')),
        intent_at TEXT NOT NULL,
        sent_at TEXT,
        receipt_at TEXT,
        result_digest TEXT,
        error TEXT)""",
    """CREATE TABLE call_principals (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        issuer TEXT NOT NULL,
        subject TEXT NOT NULL,
        tenant TEXT NOT NULL DEFAULT '',
        audience TEXT NOT NULL,
        scopes TEXT NOT NULL,
        expires_at INTEGER NOT NULL)""",
    """CREATE TABLE call_arguments (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        arguments TEXT NOT NULL,
        created_at TEXT NOT NULL)""",
)

# V16 binds idempotency to the authorization grant generation and keeps the
# private namespace/lock key scoped to the full verified target binding.
V16_IDEMPOTENCY = """CREATE TABLE idempotency_keys (
        context_id TEXT NOT NULL,
        target_version INTEGER NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL DEFAULT '',
        grant_generation INTEGER NOT NULL DEFAULT 0,
        key TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        call_id TEXT NOT NULL UNIQUE REFERENCES calls(call_id),
        created_at TEXT NOT NULL,
        PRIMARY KEY(context_id,target_version,business_issuer,business_subject,business_tenant,grant_generation,key))"""

V15_INDEXES = (
    "CREATE INDEX dispatch_attempt_call ON dispatch_attempts(call_id)",
    "CREATE INDEX dispatch_attempt_state ON dispatch_attempts(state)",
    "CREATE INDEX call_queue_workspace ON call_queue(workspace_id,state)",
)

# V17 closes the M16 review gaps without rewriting any frozen table DDL:
# tenant ownership on device/pairing/workspace/call resources, fixed host
# identity on adapters, per-conversation signing keys, and independent
# user-presence confirmation authority bound to each host adapter.
V17_ALTERS = (
    "ALTER TABLE host_adapters ADD COLUMN host_user TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE host_adapters ADD COLUMN host_space TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE host_adapters ADD COLUMN last_seq INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE trusted_contexts ADD COLUMN public_key BLOB",
    "ALTER TABLE target_challenges ADD COLUMN permissions TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE target_challenges ADD COLUMN workspace_revision INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE pairings ADD COLUMN tenant TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE workspaces ADD COLUMN tenant TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE calls ADD COLUMN tenant TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE call_details ADD COLUMN tenant TEXT NOT NULL DEFAULT ''",
)

V17_TABLES = (
    """CREATE TABLE host_confirmers (
        confirmer_id TEXT PRIMARY KEY NOT NULL,
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        public_key BLOB NOT NULL CHECK(length(public_key)=65),
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('active','revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        CHECK((status='revoked')=(revoked_at IS NOT NULL)))""",
    """CREATE TABLE host_presence_nonces (
        nonce TEXT PRIMARY KEY NOT NULL,
        confirmer_id TEXT NOT NULL REFERENCES host_confirmers(confirmer_id),
        purpose TEXT NOT NULL CHECK(purpose IN ('context_enroll','target_confirm')),
        payload_digest TEXT NOT NULL,
        used_at TEXT NOT NULL)""",
)

V17_INDEXES = (
    "CREATE INDEX host_confirmers_adapter ON host_confirmers(adapter_id,status)",
    "CREATE INDEX trusted_context_adapter ON trusted_contexts(adapter_id)",
)

# V18 closes the remaining M16 authority gaps without rewriting frozen DDL:
# server-issued conversation bindings, WebAuthn platform-user confirmation,
# and the OAuth grant-family reference carried by accepted calls.
V18_ALTERS = (
    "ALTER TABLE call_principals ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''",
)

V18_TABLES = (
    """CREATE TABLE host_conversations (
        conversation_id TEXT PRIMARY KEY NOT NULL,
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        enrollment_digest BLOB NOT NULL UNIQUE CHECK(length(enrollment_digest)=32),
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at REAL NOT NULL,
        enrolled_at TEXT,
        revoked_at TEXT,
        CHECK((enrolled_at IS NULL) OR (enrolled_at IS NOT NULL AND enrolled_at>=created_at)))""",
    """CREATE TABLE host_webauthn_credentials (
        credential_id TEXT PRIMARY KEY NOT NULL,
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        user_handle BLOB NOT NULL CHECK(length(user_handle)>=16 AND length(user_handle)<=64),
        public_key BLOB NOT NULL,
        algorithm INTEGER NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0 CHECK(sign_count>=0),
        transports TEXT,
        status TEXT NOT NULL CHECK(status IN ('active','revoked')),
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        revoked_at TEXT,
        CHECK((status='revoked')=(revoked_at IS NOT NULL)))""",
    """CREATE TABLE host_webauthn_challenges (
        challenge_id TEXT PRIMARY KEY NOT NULL,
        purpose TEXT NOT NULL CHECK(purpose IN ('register','target_confirm')),
        target_challenge_id TEXT REFERENCES target_challenges(challenge_id),
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        challenge BLOB NOT NULL CHECK(length(challenge)=32),
        snapshot_digest TEXT NOT NULL CHECK(length(snapshot_digest)=64),
        control_token_digest BLOB NOT NULL CHECK(length(control_token_digest)=32),
        rp_id TEXT NOT NULL,
        origin TEXT NOT NULL,
        expires_at REAL NOT NULL,
        used_at TEXT,
        credential_id TEXT,
        assertion_digest TEXT,
        CHECK((purpose='target_confirm')=(target_challenge_id IS NOT NULL)))""",
)

V18_INDEXES = (
    "CREATE INDEX host_conversations_adapter ON host_conversations(adapter_id,expires_at)",
    "CREATE INDEX host_webauthn_credentials_scope ON host_webauthn_credentials(adapter_id,host_user,host_space,status)",
    "CREATE INDEX host_webauthn_challenge_scope ON host_webauthn_challenges(adapter_id,expires_at)",
    "CREATE INDEX calls_tenant_actor ON calls(tenant,actor)",
    "CREATE INDEX workspaces_tenant_owner ON workspaces(tenant,device_id,subject)",
)

V19_ALTERS = (
    "ALTER TABLE trusted_contexts ADD COLUMN conversation_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE target_challenges ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE target_challenges ADD COLUMN snapshot_digest TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE conversation_targets ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE target_history ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE call_principals ADD COLUMN single_tenant INTEGER NOT NULL DEFAULT 0 CHECK(single_tenant IN (0,1))",
    "ALTER TABLE m16_calls ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''",
)

V19_TABLES = (
    """CREATE TABLE host_connections (
        connection_id TEXT PRIMARY KEY NOT NULL,
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        adapter_id TEXT NOT NULL REFERENCES host_adapters(adapter_id),
        token_digest BLOB NOT NULL UNIQUE CHECK(length(token_digest)=32),
        created_at TEXT NOT NULL,
        expires_at REAL NOT NULL,
        revoked_at TEXT,
        last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq>=0),
        CHECK(revoked_at IS NULL OR revoked_at>=created_at))""",
    """CREATE TABLE host_connection_requests (
        connection_id TEXT NOT NULL REFERENCES host_connections(connection_id),
        seq INTEGER NOT NULL CHECK(seq>0),
        request_digest TEXT NOT NULL,
        received_at TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY(connection_id,seq))""",
    """CREATE TABLE call_send_permits (
        call_id TEXT PRIMARY KEY NOT NULL REFERENCES calls(call_id),
        message_id TEXT NOT NULL UNIQUE,
        context_id TEXT NOT NULL REFERENCES trusted_contexts(context_id),
        target_version INTEGER NOT NULL,
        adapter_id TEXT NOT NULL,
        host_user TEXT NOT NULL,
        host_space TEXT NOT NULL,
        conversation TEXT NOT NULL,
        business_issuer TEXT NOT NULL,
        business_subject TEXT NOT NULL,
        business_tenant TEXT NOT NULL CHECK(length(business_tenant)>0),
        grant_id TEXT NOT NULL CHECK(length(grant_id)>0),
        device_id TEXT NOT NULL,
        device_epoch INTEGER NOT NULL CHECK(device_epoch>=0),
        workspace_id TEXT,
        request_digest TEXT NOT NULL,
        granted_at TEXT NOT NULL,
        revoked_at TEXT)""",
)

V19_INDEXES = (
    "CREATE INDEX host_connections_context ON host_connections(context_id,expires_at)",
    "CREATE INDEX host_connection_requests_expiry ON host_connection_requests(expires_at)",
    "CREATE INDEX call_send_permits_device ON call_send_permits(device_id,device_epoch)",
)


class ContextError(Exception):
    def __init__(self, code, status=403, **details):
        super().__init__(code)
        self.code = code
        self.status = status
        self.details = details


class CapacityError(Exception):
    def __init__(self, code="capacity_exhausted", retry_after=1.0, **details):
        super().__init__(code)
        self.code = code
        self.retry_after = max(0.1, float(retry_after))
        self.details = details


def utc():
    return datetime.now(timezone.utc).isoformat()


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,4096}", value):
        raise ContextError("invalid_webauthn_encoding", 400)
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        raise ContextError("invalid_webauthn_encoding", 400) from None


def _cbor_item(data, pos=0):
    if pos >= len(data):
        raise ValueError("truncated cbor")
    initial = data[pos]
    pos += 1
    major, additional = initial >> 5, initial & 31
    if additional < 24:
        value = additional
    elif additional == 24:
        if pos + 1 > len(data):
            raise ValueError("truncated cbor")
        value = data[pos]
        pos += 1
    elif additional == 25:
        if pos + 2 > len(data):
            raise ValueError("truncated cbor")
        value = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    elif additional == 26:
        if pos + 4 > len(data):
            raise ValueError("truncated cbor")
        value = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
    elif additional == 27:
        if pos + 8 > len(data):
            raise ValueError("truncated cbor")
        value = struct.unpack(">Q", data[pos:pos + 8])[0]
        pos += 8
    else:
        raise ValueError("indefinite cbor unsupported")
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major in (2, 3):
        if pos + value > len(data):
            raise ValueError("truncated cbor")
        raw = data[pos:pos + value]
        if major == 3:
            try:
                return raw.decode("utf-8"), pos + value
            except UnicodeDecodeError:
                raise ValueError("invalid utf-8 cbor") from None
        return raw, pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = _cbor_item(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(value):
            key, pos = _cbor_item(data, pos)
            item, pos = _cbor_item(data, pos)
            if not isinstance(key, (int, str)) or key in mapping:
                raise ValueError("unsupported cbor map key")
            mapping[key] = item
        return mapping, pos
    if major == 7 and value in (20, 21, 22):
        return {20: False, 21: True, 22: None}[value], pos
    raise ValueError("unsupported cbor type")


def _cbor_decode(data):
    item, pos = _cbor_item(data, 0)
    if pos != len(data):
        raise ValueError("trailing cbor data")
    return item


def _cose_public_key(cose):
    if not isinstance(cose, dict):
        raise ContextError("webauthn_key_invalid", 400)
    kty, alg = cose.get(1), cose.get(3)
    try:
        if kty == 2 and alg == -7 and cose.get(-1) == 1:
            x, y = cose.get(-2), cose.get(-3)
            if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
                raise ValueError()
            public = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                                   ec.SECP256R1()).public_key()
            raw = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            return raw, -7
        if kty == 1 and alg == -8 and cose.get(-1) == 6:
            x = cose.get(-2)
            if not isinstance(x, bytes) or len(x) != 32:
                raise ValueError()
            Ed25519PublicKey.from_public_bytes(x)
            return x, -8
    except ValueError:
        pass
    raise ContextError("webauthn_key_unsupported", 400)


def _parse_auth_data(raw):
    if not isinstance(raw, bytes) or len(raw) < 37:
        raise ContextError("webauthn_authenticator_data_invalid", 400)
    flags = raw[32]
    sign_count = struct.unpack(">I", raw[33:37])[0]
    result = {"rp_id_hash": raw[:32], "flags": flags, "up": bool(flags & 0x01),
              "uv": bool(flags & 0x04), "sign_count": sign_count}
    pos = 37
    if flags & 0x40:
        if pos + 18 > len(raw):
            raise ContextError("webauthn_authenticator_data_invalid", 400)
        credential_length = struct.unpack(">H", raw[pos + 16:pos + 18])[0]
        pos += 18
        if not 16 <= credential_length <= 1024 or pos + credential_length > len(raw):
            raise ContextError("webauthn_credential_invalid", 400)
        result["credential_id"] = raw[pos:pos + credential_length]
        pos += credential_length
        try:
            cose, consumed = _cbor_item(raw, pos)
        except ValueError:
            raise ContextError("webauthn_key_invalid", 400) from None
        result["cose_key"] = cose
        result["extensions"] = raw[pos + consumed:]
    return result


def _webauthn_client_data(value, expected_type, challenge, origin):
    raw = b64url_decode(value) if isinstance(value, str) else value
    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ContextError("webauthn_client_data_invalid", 400)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ContextError("webauthn_client_data_invalid", 400) from None
    if (not isinstance(data, dict) or data.get("type") != expected_type
            or not isinstance(data.get("challenge"), str) or data["challenge"] != b64url_encode(challenge)
            or data.get("origin") != origin or data.get("crossOrigin") is True):
        raise ContextError("webauthn_assertion_mismatch", 403)
    return raw, sha256_hex(raw)


def _webauthn_public_key(raw, algorithm):
    if algorithm == -7:
        if not isinstance(raw, bytes) or len(raw) != 65 or raw[0] != 4:
            raise ContextError("webauthn_key_invalid", 400)
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        except ValueError:
            raise ContextError("webauthn_key_invalid", 400) from None
    if algorithm == -8:
        if not isinstance(raw, bytes) or len(raw) != 32:
            raise ContextError("webauthn_key_invalid", 400)
        try:
            return Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            raise ContextError("webauthn_key_invalid", 400) from None
    raise ContextError("webauthn_key_unsupported", 400)


def verify_registration(attestation, challenge, rp_id, origin):
    if not isinstance(attestation, dict) or attestation.get("type") != "public-key":
        raise ContextError("webauthn_registration_invalid", 400)
    response = attestation.get("response")
    if not isinstance(response, dict) or set(response) != {"clientDataJSON", "attestationObject"}:
        raise ContextError("webauthn_registration_invalid", 400)
    _, _ = _webauthn_client_data(response["clientDataJSON"], "webauthn.create", challenge, origin)
    try:
        obj = _cbor_decode(b64url_decode(response["attestationObject"]))
    except (ValueError, ContextError):
        raise ContextError("webauthn_registration_invalid", 400) from None
    if (not isinstance(obj, dict) or obj.get("fmt") != "none" or obj.get("attStmt") != {}
            or not isinstance(obj.get("authData"), bytes)):
        raise ContextError("webauthn_attestation_unsupported", 400)
    auth = _parse_auth_data(obj["authData"])
    if (auth["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest() or not auth["up"] or not auth["uv"]
            or "credential_id" not in auth or "cose_key" not in auth):
        raise ContextError("webauthn_registration_invalid", 400)
    public_key, algorithm = _cose_public_key(auth["cose_key"])
    raw_id = b64url_decode(attestation.get("rawId"))
    if raw_id != auth["credential_id"] or attestation.get("id") != b64url_encode(raw_id):
        raise ContextError("webauthn_credential_mismatch", 403)
    return {"credentialId": b64url_encode(raw_id), "publicKey": public_key, "algorithm": algorithm,
            "signCount": auth["sign_count"]}


def verify_assertion(assertion, challenge, rp_id, origin, credential, *, user_handle=None):
    if not isinstance(assertion, dict) or assertion.get("type") != "public-key":
        raise ContextError("webauthn_assertion_invalid", 400)
    response = assertion.get("response")
    if (not isinstance(response, dict)
            or not {"clientDataJSON", "authenticatorData", "signature"} <= set(response)
            or set(response) - {"clientDataJSON", "authenticatorData", "signature", "userHandle"}):
        raise ContextError("webauthn_assertion_invalid", 400)
    raw_id = b64url_decode(assertion.get("rawId"))
    credential_id = credential["credential_id"]
    if (not isinstance(credential_id, str) or b64url_encode(raw_id) != credential_id
            or assertion.get("id") != credential_id):
        raise ContextError("webauthn_credential_mismatch", 403)
    client_raw, client_digest = _webauthn_client_data(response["clientDataJSON"], "webauthn.get", challenge, origin)
    auth_raw = b64url_decode(response["authenticatorData"])
    auth = _parse_auth_data(auth_raw)
    if (auth["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest() or not auth["up"] or not auth["uv"]):
        raise ContextError("webauthn_user_verification_required", 403)
    if user_handle is not None:
        supplied = response.get("userHandle")
        if supplied is not None and b64url_decode(supplied) != user_handle:
            raise ContextError("webauthn_user_mismatch", 403)
    if auth["sign_count"] < credential["sign_count"] or (
            credential["sign_count"] != 0 and auth["sign_count"] == credential["sign_count"]):
        raise ContextError("webauthn_counter_replay", 403)
    signature = b64url_decode(response["signature"])
    signed = auth_raw + hashlib.sha256(client_raw).digest()
    public_key = _webauthn_public_key(credential["public_key"], credential["algorithm"])
    try:
        if credential["algorithm"] == -7:
            public_key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        else:
            public_key.verify(signature, signed)
    except (InvalidSignature, ValueError):
        raise ContextError("webauthn_signature_invalid", 403) from None
    return {"signCount": auth["sign_count"], "assertionDigest": sha256_hex(encode(assertion))}


def context_id(adapter_id, host_user, host_space, conversation):
    material = "\0".join(("m16-context-v1", adapter_id, host_user, host_space, conversation))
    return sha256_hex(material)


def safe_label(value, limit=128):
    return (isinstance(value, str) and 1 <= len(value) <= limit and value.isprintable()
            and value == value.strip() and "\0" not in value)


def migrate(db):
    for ddl in TABLES:
        db.execute(ddl)
    for ddl in INDEXES:
        db.execute(ddl)
    db.execute(f"PRAGMA user_version={V14_SCHEMA_VERSION}")


def migrate_v15(db):
    for ddl in V15_TABLES:
        db.execute(ddl)
    for ddl in V15_INDEXES:
        db.execute(ddl)
    db.execute("PRAGMA user_version=15")


def migrate_v16(db):
    """Rebuild idempotency keys with grant_generation; old rows are not visible."""
    before = db.execute("SELECT count(*) FROM idempotency_keys").fetchone()[0]
    # Rename the old table first and create the final table directly from the
    # canonical DDL. SQLite rewrites a renamed table's stored SQL with a quoted
    # name, which would otherwise make the exact schema identity differ.
    db.execute("ALTER TABLE idempotency_keys RENAME TO idempotency_keys_previous")
    db.execute(V16_IDEMPOTENCY)
    db.execute("""INSERT INTO idempotency_keys(context_id,target_version,business_issuer,
        business_subject,business_tenant,grant_generation,key,request_digest,call_id,created_at)
        SELECT context_id,target_version,business_issuer,business_subject,business_tenant,-1,key,
               request_digest,call_id,created_at FROM idempotency_keys_previous""")
    db.execute("DROP TABLE idempotency_keys_previous")
    after = db.execute("SELECT count(*) FROM idempotency_keys").fetchone()[0]
    if after != before:
        raise SafetyError("Row counts changed during V16 migration")
    db.execute("PRAGMA user_version=16")


def migrate_v17(db):
    """Bind tenant ownership, fixed host identity, per-conversation keys and presence confirmation."""
    for statement in V17_ALTERS:
        db.execute(statement)
    for ddl in V17_TABLES:
        db.execute(ddl)
    for ddl in V17_INDEXES:
        db.execute(ddl)
    db.execute("PRAGMA user_version=17")


def migrate_v18(db):
    """Bind conversations to a trusted issuance, user gestures to WebAuthn and calls to OAuth grants."""
    for statement in V18_ALTERS:
        db.execute(statement)
    for ddl in V18_TABLES:
        db.execute(ddl)
    for ddl in V18_INDEXES:
        db.execute(ddl)
    db.execute("PRAGMA user_version=18")


def migrate_v19(db):
    """Persist server-issued conversation/connection binding and send permits."""
    for statement in V19_ALTERS:
        db.execute(statement)
    for ddl in V19_TABLES:
        db.execute(ddl)
    for ddl in V19_INDEXES:
        db.execute(ddl)
    db.execute("PRAGMA user_version=19")


def verify_schema(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        raise SafetyError("Incomplete or inconsistent M16 schema version")
    actual = {row[0]: row[1] for row in db.execute("SELECT name,sql FROM sqlite_schema WHERE type='table'")}
    missing = {"host_confirmers", "host_presence_nonces", "host_conversations",
               "host_webauthn_credentials", "host_webauthn_challenges", "host_connections",
               "host_connection_requests", "call_send_permits"} - set(actual)
    if missing:
        raise SafetyError("Incomplete or inconsistent M16 schema")
    required_columns = {
        "host_adapters": {"host_user", "host_space", "last_seq"},
        "trusted_contexts": {"public_key", "conversation_id"},
        "target_challenges": {"permissions", "workspace_revision", "snapshot_digest", "grant_id"},
        "conversation_targets": {"grant_id"},
        "target_history": {"grant_id"},
        "pairings": {"tenant"},
        "workspaces": {"tenant"},
        "calls": {"tenant"},
        "call_details": {"tenant"},
        "call_principals": {"grant_id", "single_tenant"},
        "m16_calls": {"grant_id"},
    }
    for table, columns in required_columns.items():
        present = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        if not columns <= present:
            raise SafetyError("Incomplete or inconsistent M16 tenant schema")
    indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL")}
    required = {ddl.split(" ON ")[0].split()[-1]
                for ddl in (*INDEXES, *V15_INDEXES, *V17_INDEXES, *V18_INDEXES, *V19_INDEXES)}
    if not required <= indexes:
        raise SafetyError("Incomplete or inconsistent M16 indexes")


def public_key_bytes(value):
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            raise ContextError("invalid_adapter_key", 400) from None
    else:
        raise ContextError("invalid_adapter_key", 400)
    if len(raw) != 32:
        raise ContextError("invalid_adapter_key", 400)
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise ContextError("invalid_adapter_key", 400) from None
    return raw


def p256_public_key(value):
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            raise ContextError("invalid_confirmer_key", 400) from None
    else:
        raise ContextError("invalid_confirmer_key", 400)
    if len(raw) != 65 or raw[0] != 4:
        raise ContextError("invalid_confirmer_key", 400)
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise ContextError("invalid_confirmer_key", 400) from None
    return raw, key


def verify_p256_signature(public_key, signature, payload):
    if isinstance(signature, str):
        try:
            signature = base64.b64decode(signature, validate=True)
        except (ValueError, TypeError):
            return False
    if not isinstance(signature, bytes) or not 64 <= len(signature) <= 80:
        return False
    try:
        public_key.verify(signature, payload.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def register_adapter(db, adapter_id, public_key, host_user, host_space, allowed_users=None, allowed_spaces=None):
    if not safe_label(adapter_id, 64) or not safe_label(host_user) or not safe_label(host_space):
        raise ContextError("invalid_adapter_id", 400)
    raw = public_key_bytes(public_key)
    for values in (allowed_users, allowed_spaces):
        if values is not None:
            if (not isinstance(values, list) or not values or len(values) > 128
                    or any(not safe_label(v) for v in values)):
                raise ContextError("invalid_adapter_scope", 400)
    if allowed_users is not None and host_user not in allowed_users:
        raise ContextError("invalid_adapter_scope", 400)
    if allowed_spaces is not None and host_space not in allowed_spaces:
        raise ContextError("invalid_adapter_scope", 400)
    existing = db.execute("SELECT * FROM host_adapters WHERE adapter_id=?", (adapter_id,)).fetchone()
    if existing is not None and (existing["host_user"] != host_user or existing["host_space"] != host_space
                                 or (existing["status"] == "active" and existing["public_key"] != raw)):
        raise ContextError("adapter_identity_conflict", 409)
    db.execute("""INSERT INTO host_adapters(adapter_id,public_key,allowed_users,allowed_spaces,status,created_at,host_user,host_space,last_seq)
        VALUES(?,?,?,?, 'active',?,?,?,0)
        ON CONFLICT(adapter_id) DO UPDATE SET public_key=excluded.public_key,allowed_users=excluded.allowed_users,
            allowed_spaces=excluded.allowed_spaces,status='active',revoked_at=NULL,host_user=excluded.host_user,host_space=excluded.host_space""",
        (adapter_id, raw, encode(allowed_users) if allowed_users is not None else None,
         encode(allowed_spaces) if allowed_spaces is not None else None, utc(), host_user, host_space))
    return adapter_view(db, adapter_id)


def register_confirmer(db, adapter_id, confirmer_id, public_key, host_user, host_space):
    if not safe_label(adapter_id, 64) or not safe_label(confirmer_id, 64) or not safe_label(host_user) or not safe_label(host_space):
        raise ContextError("invalid_confirmer", 400)
    raw, _ = p256_public_key(public_key)
    adapter = db.execute("SELECT * FROM host_adapters WHERE adapter_id=? AND status='active'", (adapter_id,)).fetchone()
    if adapter is None:
        raise ContextError("trusted_adapter_unavailable", 404)
    if adapter["host_user"] != host_user or adapter["host_space"] != host_space:
        raise ContextError("confirmer_scope_mismatch", 409)
    if raw == adapter["public_key"]:
        raise ContextError("confirmer_not_independent", 409)
    db.execute("""INSERT INTO host_confirmers(confirmer_id,adapter_id,public_key,host_user,host_space,status,created_at)
        VALUES(?,?,?,?,?,'active',?)
        ON CONFLICT(confirmer_id) DO UPDATE SET adapter_id=excluded.adapter_id,public_key=excluded.public_key,
            host_user=excluded.host_user,host_space=excluded.host_space,status='active',revoked_at=NULL""",
        (confirmer_id, adapter_id, raw, host_user, host_space, utc()))
    return confirmer_view(db, confirmer_id)


def revoke_confirmer(db, confirmer_id):
    updated = db.execute("UPDATE host_confirmers SET status='revoked',revoked_at=? WHERE confirmer_id=? AND status='active'",
                         (utc(), confirmer_id))
    if updated.rowcount != 1:
        raise ContextError("confirmer_not_found", 404)
    return {"confirmerId": confirmer_id, "revoked": True}


def confirmer_view(db, confirmer_id=None):
    sql = "SELECT confirmer_id,adapter_id,public_key,host_user,host_space,status,created_at,revoked_at FROM host_confirmers"
    rows = db.execute(sql + (" WHERE confirmer_id=?" if confirmer_id else "") + " ORDER BY confirmer_id",
                      (confirmer_id,) if confirmer_id else ()).fetchall()
    result = [{"confirmerId": r["confirmer_id"], "adapterId": r["adapter_id"],
               "publicKey": base64.b64encode(r["public_key"]).decode(), "hostUser": r["host_user"],
               "hostSpace": r["host_space"], "status": r["status"], "createdAt": r["created_at"],
               "revokedAt": r["revoked_at"]} for r in rows]
    return result[0] if confirmer_id and result else (None if confirmer_id else result)


def revoke_adapter(db, adapter_id):
    updated = db.execute("UPDATE host_adapters SET status='revoked',revoked_at=? WHERE adapter_id=? AND status='active'",
                         (utc(), adapter_id))
    if updated.rowcount != 1:
        raise ContextError("adapter_not_found", 404)
    stamp = utc()
    db.execute("UPDATE trusted_contexts SET revoked_at=? WHERE adapter_id=? AND revoked_at IS NULL", (stamp, adapter_id))
    db.execute("UPDATE host_conversations SET revoked_at=? WHERE adapter_id=? AND revoked_at IS NULL", (stamp, adapter_id))
    db.execute("UPDATE host_connections SET revoked_at=? WHERE adapter_id=? AND revoked_at IS NULL", (stamp, adapter_id))
    db.execute("UPDATE host_webauthn_credentials SET status='revoked',revoked_at=? WHERE adapter_id=? AND status='active'",
               (stamp, adapter_id))
    return {"adapterId": adapter_id, "revoked": True}


def adapter_view(db, adapter_id=None):
    sql = "SELECT adapter_id,public_key,allowed_users,allowed_spaces,status,created_at,revoked_at,host_user,host_space,last_seq FROM host_adapters"
    rows = db.execute(sql + (" WHERE adapter_id=?" if adapter_id else "") + " ORDER BY adapter_id",
                      (adapter_id,) if adapter_id else ()).fetchall()
    result = []
    for row in rows:
        result.append({"adapterId": row["adapter_id"],
                       "publicKey": base64.b64encode(row["public_key"]).decode(),
                       "hostUser": row["host_user"], "hostSpace": row["host_space"],
                       "allowedUsers": json.loads(row["allowed_users"]) if row["allowed_users"] else None,
                       "allowedSpaces": json.loads(row["allowed_spaces"]) if row["allowed_spaces"] else None,
                       "status": row["status"], "createdAt": row["created_at"], "revokedAt": row["revoked_at"]})
    return result[0] if adapter_id and result else (None if adapter_id else result)


def signed_message(method, path, body_sha256, context_id_value, connection_id_value, seq, expires,
                   target_version=0, idempotency_key=""):
    return "\n".join((SIGNATURE_VERSION, context_id_value, connection_id_value, str(seq), str(expires),
                      str(target_version), idempotency_key or "", method.upper(), path, body_sha256))


def adapter_signature_message(adapter_id, seq, expires, method, path, body_sha256):
    return "\n".join((ADAPTER_SIGNATURE_VERSION, adapter_id, str(seq), str(expires),
                      method.upper(), path, body_sha256))


def _raw_header(headers, name):
    return headers.getlist(name) if hasattr(headers, "getlist") else ([headers.get(name)] if headers.get(name) is not None else [])


def parse_adapter_headers(headers):
    values = {}
    for key, name in ((ADAPTER_HEADER, "adapter_id"), (ADAPTER_SEQ_HEADER, "seq"),
                      (ADAPTER_EXPIRES_HEADER, "expires"), (ADAPTER_SIGNATURE_HEADER, "signature")):
        raw = _raw_header(headers, key)
        if len(raw) != 1:
            raise ContextError("trusted_adapter_required", 401)
        values[name] = raw[0]
    if not safe_label(values["adapter_id"], 64):
        raise ContextError("invalid_trusted_context", 401)
    if not re.fullmatch(r"[1-9][0-9]{0,18}", values["seq"]) or not re.fullmatch(r"[0-9]{1,12}", values["expires"]):
        raise ContextError("invalid_trusted_context", 401)
    values["seq"], values["expires"] = int(values["seq"]), int(values["expires"])
    try:
        values["signature"] = base64.b64decode(values["signature"], validate=True)
    except (ValueError, TypeError):
        raise ContextError("invalid_adapter_signature", 401) from None
    if len(values["signature"]) != 64:
        raise ContextError("invalid_adapter_signature", 401)
    return values


def verify_adapter_request(db, headers, method, path, body, *, now=None):
    ctx = parse_adapter_headers(headers)
    now = time.time() if now is None else now
    if ctx["expires"] <= now or ctx["expires"] > now + MAX_CONTEXT_LIFETIME + 60:
        raise ContextError("trusted_adapter_expired", 401)
    adapter = db.execute("SELECT * FROM host_adapters WHERE adapter_id=?", (ctx["adapter_id"],)).fetchone()
    if not adapter or adapter["status"] != "active" or not adapter["host_user"] or not adapter["host_space"]:
        raise ContextError("trusted_adapter_unavailable", 401)
    digest = sha256_hex(body or b"")
    message = adapter_signature_message(adapter["adapter_id"], ctx["seq"], ctx["expires"], method, path, digest)
    try:
        Ed25519PublicKey.from_public_bytes(adapter["public_key"]).verify(ctx["signature"], message.encode())
    except InvalidSignature:
        raise ContextError("invalid_adapter_signature", 401) from None
    updated = db.execute("UPDATE host_adapters SET last_seq=? WHERE adapter_id=? AND last_seq<?",
                         (ctx["seq"], adapter["adapter_id"], ctx["seq"]))
    if updated.rowcount != 1:
        raise ContextError("adapter_sequence_replay", 401)
    return {"adapter_id": adapter["adapter_id"], "host_user": adapter["host_user"],
            "host_space": adapter["host_space"], "public_key": adapter["public_key"]}


def parse_context_headers(headers, *, require_connection=True):
    # Self-asserted identity labels are never authority. Reject them explicitly
    # instead of silently ignoring a caller that still tries to supply them.
    for forbidden in (USER_HEADER, SPACE_HEADER, CONVERSATION_HEADER):
        if _raw_header(headers, forbidden):
            raise ContextError("trusted_context_label_forbidden", 403)
    values = {}
    fields = [(CONTEXT_HEADER, "context_id"), (SEQ_HEADER, "seq"),
              (EXPIRES_HEADER, "expires"), (SIGNATURE_HEADER, "signature")]
    if require_connection:
        fields.extend(((CONNECTION_HEADER, "connection_id"), (CONNECTION_TOKEN_HEADER, "connection_token")))
    else:
        for key in (CONNECTION_HEADER, CONNECTION_TOKEN_HEADER):
            if _raw_header(headers, key):
                raise ContextError("invalid_trusted_context", 401)
        values["connection_id"] = ""
        values["connection_token"] = ""
    for key, name in fields:
        raw = _raw_header(headers, key)
        if len(raw) != 1:
            raise ContextError("trusted_context_required", 401)
        values[name] = raw[0]
    if not re.fullmatch(r"[0-9a-f]{32}", values["context_id"]):
        raise ContextError("invalid_trusted_context", 401)
    if require_connection:
        if not re.fullmatch(r"[0-9a-f]{32}", values["connection_id"]):
            raise ContextError("invalid_trusted_context", 401)
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", values["connection_token"]):
            raise ContextError("invalid_trusted_context", 401)
    if not re.fullmatch(r"[1-9][0-9]{0,18}", values["seq"]) or not re.fullmatch(r"[0-9]{1,12}", values["expires"]):
        raise ContextError("invalid_trusted_context", 401)
    values["seq"], values["expires"] = int(values["seq"]), int(values["expires"])
    target = _raw_header(headers, TARGET_VERSION_HEADER)
    if len(target) > 1 or (target and not re.fullmatch(r"[0-9]{1,12}", target[0])):
        raise ContextError("invalid_target_version", 400)
    values["target_version"] = int(target[0]) if target else 0
    keys = _raw_header(headers, IDEMPOTENCY_HEADER)
    if len(keys) > 1 or (keys and not safe_label(keys[0], 128)):
        raise ContextError("invalid_idempotency_key", 400)
    values["idempotency_key"] = keys[0] if keys else ""
    try:
        values["signature"] = base64.b64decode(values["signature"], validate=True)
    except (ValueError, TypeError):
        raise ContextError("invalid_trusted_context_signature", 401) from None
    if len(values["signature"]) != 64:
        raise ContextError("invalid_trusted_context_signature", 401)
    return values


def _context_binding(db, row, now):
    if row["revoked_at"] is not None:
        raise ContextError("trusted_context_revoked", 403)
    if not row["public_key"] or len(row["public_key"]) != 32:
        raise ContextError("trusted_context_unbound", 403)
    adapter = db.execute("SELECT * FROM host_adapters WHERE adapter_id=?", (row["adapter_id"],)).fetchone()
    if (not adapter or adapter["status"] != "active" or not adapter["host_user"] or not adapter["host_space"]
            or adapter["host_user"] != row["host_user"] or adapter["host_space"] != row["host_space"]):
        raise ContextError("trusted_adapter_unavailable", 401)
    conversation_id = row["conversation_id"] or ""
    if not re.fullmatch(r"[0-9a-f]{32}", conversation_id) or row["conversation"] != conversation_id:
        raise ContextError("trusted_context_unbound", 403)
    conversation = db.execute("SELECT * FROM host_conversations WHERE conversation_id=?",
                              (conversation_id,)).fetchone()
    if (conversation is None or conversation["adapter_id"] != row["adapter_id"]
            or conversation["host_user"] != row["host_user"] or conversation["host_space"] != row["host_space"]
            or conversation["revoked_at"] is not None or conversation["enrolled_at"] is None):
        raise ContextError("trusted_conversation_unavailable", 403)
    if conversation["enrolled_at"] is None and conversation["expires_at"] <= now:
        raise ContextError("trusted_conversation_expired", 401)
    return adapter, conversation


def verify_bound_context(db, row, now=None):
    return _context_binding(db, row, time.time() if now is None else now)


def _consume_context_sequence(db, ctx, row, digest, now):
    if ctx["seq"] <= row["last_seq"] - MAX_SEQUENCE_WINDOW:
        raise ContextError("trusted_context_sequence_stale", 401)
    if db.execute("SELECT 1 FROM context_requests WHERE context_id=? AND seq=?",
                  (ctx["context_id"], ctx["seq"])).fetchone():
        raise ContextError("trusted_context_replay", 401)
    db.execute("INSERT INTO context_requests(context_id,seq,request_digest,received_at,expires_at) VALUES(?,?,?,?,?)",
               (ctx["context_id"], ctx["seq"], digest, utc(), ctx["expires"]))
    db.execute("UPDATE trusted_contexts SET last_seq=max(last_seq,?) WHERE context_id=?", (ctx["seq"], ctx["context_id"]))
    if ctx["seq"] % 128 == 0 or secrets.randbelow(64) == 0:
        db.execute("DELETE FROM context_requests WHERE expires_at<=?", (int(now),))


def verify_context_bootstrap(db, headers, method, path, body, *, now=None):
    ctx = parse_context_headers(headers, require_connection=False)
    now = time.time() if now is None else now
    if ctx["expires"] <= now:
        raise ContextError("trusted_context_expired", 401)
    if ctx["expires"] > now + MAX_CONTEXT_LIFETIME + 60:
        raise ContextError("trusted_context_lifetime", 401)
    row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?", (ctx["context_id"],)).fetchone()
    if row is None:
        raise ContextError("trusted_context_required", 401)
    adapter, conversation = _context_binding(db, row, now)
    digest = sha256_hex(body or b"")
    message = signed_message(method, path, digest, ctx["context_id"], "", ctx["seq"], ctx["expires"],
                             ctx["target_version"], ctx["idempotency_key"])
    try:
        Ed25519PublicKey.from_public_bytes(row["public_key"]).verify(ctx["signature"], message.encode())
    except InvalidSignature:
        raise ContextError("invalid_trusted_context_signature", 401) from None
    _consume_context_sequence(db, ctx, row, digest, now)
    ctx.update(adapter_id=row["adapter_id"], host_user=row["host_user"], host_space=row["host_space"],
               conversation=conversation["conversation_id"], adapter_status=adapter["status"])
    return ctx


def verify_context(db, headers, method, path, body, *, now=None):
    ctx = parse_context_headers(headers, require_connection=True)
    now = time.time() if now is None else now
    if ctx["expires"] <= now:
        raise ContextError("trusted_context_expired", 401)
    if ctx["expires"] > now + MAX_CONTEXT_LIFETIME + 60:
        raise ContextError("trusted_context_lifetime", 401)
    row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?", (ctx["context_id"],)).fetchone()
    if row is None:
        raise ContextError("trusted_context_required", 401)
    adapter, conversation = _context_binding(db, row, now)
    connection = db.execute("SELECT * FROM host_connections WHERE connection_id=?", (ctx["connection_id"],)).fetchone()
    if (connection is None or connection["revoked_at"] is not None or connection["expires_at"] <= now
            or connection["context_id"] != row["context_id"] or connection["adapter_id"] != row["adapter_id"]):
        raise ContextError("trusted_connection_unavailable", 401)
    token_digest = hashlib.sha256(ctx["connection_token"].encode()).digest()
    if not hmac.compare_digest(connection["token_digest"], token_digest):
        raise ContextError("trusted_connection_unavailable", 401)
    digest = sha256_hex(body or b"")
    message = signed_message(method, path, digest, ctx["context_id"], ctx["connection_id"], ctx["seq"],
                             ctx["expires"], ctx["target_version"], ctx["idempotency_key"])
    try:
        Ed25519PublicKey.from_public_bytes(row["public_key"]).verify(ctx["signature"], message.encode())
    except InvalidSignature:
        raise ContextError("invalid_trusted_context_signature", 401) from None
    if ctx["seq"] <= connection["last_seq"] - MAX_SEQUENCE_WINDOW:
        raise ContextError("trusted_context_sequence_stale", 401)
    if db.execute("SELECT 1 FROM host_connection_requests WHERE connection_id=? AND seq=?",
                  (ctx["connection_id"], ctx["seq"])).fetchone():
        raise ContextError("trusted_context_replay", 401)
    db.execute("""INSERT INTO host_connection_requests(connection_id,seq,request_digest,received_at,expires_at)
        VALUES(?,?,?,?,?)""", (ctx["connection_id"], ctx["seq"], digest, utc(), ctx["expires"]))
    db.execute("UPDATE host_connections SET last_seq=max(last_seq,?) WHERE connection_id=?",
               (ctx["seq"], ctx["connection_id"]))
    if ctx["seq"] % 128 == 0 or secrets.randbelow(64) == 0:
        db.execute("DELETE FROM host_connection_requests WHERE expires_at<=?", (int(now),))
        db.execute("DELETE FROM host_connections WHERE expires_at<=? AND revoked_at IS NOT NULL", (now,))
    ctx.update(adapter_id=row["adapter_id"], host_user=row["host_user"], host_space=row["host_space"],
               conversation=conversation["conversation_id"], adapter_status=adapter["status"])
    return ctx


def context_view(row):
    return {"contextId": row["context_id"], "adapterId": row["adapter_id"], "hostUser": row["host_user"],
            "hostSpace": row["host_space"], "conversation": row["conversation"],
            "conversationId": row["conversation_id"]}


def create_host_conversation(db, actor, adapter_id, *, ttl=600, now=None):
    now = time.time() if now is None else now
    if not safe_label(adapter_id, 64) or type(ttl) is not int or not 60 <= ttl <= 3600:
        raise ContextError("invalid_host_conversation", 400)
    adapter = db.execute("SELECT * FROM host_adapters WHERE adapter_id=? AND status='active'", (adapter_id,)).fetchone()
    if adapter is None:
        raise ContextError("trusted_adapter_unavailable", 404)
    conversation_id = uuid.uuid4().hex
    token = secrets.token_urlsafe(32)
    db.execute("""INSERT INTO host_conversations(conversation_id,adapter_id,host_user,host_space,
        enrollment_digest,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)""",
        (conversation_id, adapter_id, adapter["host_user"], adapter["host_space"],
         hashlib.sha256(token.encode()).digest(), f"{actor.issuer}\0{actor.subject}", utc(), now + ttl))
    return {"conversationId": conversation_id, "adapterId": adapter_id,
            "hostUser": adapter["host_user"], "hostSpace": adapter["host_space"],
            "enrollmentToken": token, "expiresAt": now + ttl}


def host_conversations_view(db, adapter_id=None):
    sql = """SELECT conversation_id,adapter_id,host_user,host_space,created_by,created_at,expires_at,
        enrolled_at,revoked_at FROM host_conversations"""
    args = ()
    if adapter_id is not None:
        sql += " WHERE adapter_id=?"
        args = (adapter_id,)
    rows = db.execute(sql + " ORDER BY created_at", args).fetchall()
    return [{"conversationId": row["conversation_id"], "adapterId": row["adapter_id"],
             "hostUser": row["host_user"], "hostSpace": row["host_space"],
             "createdBy": row["created_by"], "createdAt": row["created_at"],
             "expiresAt": row["expires_at"], "enrolledAt": row["enrolled_at"],
             "revokedAt": row["revoked_at"]} for row in rows]


def issue_host_connection(db, headers, method, path, raw_body, body, *, now=None):
    now = int(time.time()) if now is None else now
    adapter = verify_adapter_request(db, headers, method, path, raw_body, now=now)
    if not isinstance(body, dict) or set(body) != {"contextId"}:
        raise ContextError("invalid_host_connection", 400)
    ctx = verify_context_bootstrap(db, headers, method, path, raw_body, now=now)
    if ctx["context_id"] != body["contextId"] or ctx["adapter_id"] != adapter["adapter_id"]:
        raise ContextError("trusted_context_mismatch", 403)
    connection_id = uuid.uuid4().hex
    token = secrets.token_urlsafe(32)
    expires = int(min(now + 300, ctx["expires"] + 60))
    db.execute("""INSERT INTO host_connections(connection_id,context_id,adapter_id,token_digest,
        created_at,expires_at,last_seq) VALUES(?,?,?,?,?,?,0)""",
        (connection_id, ctx["context_id"], adapter["adapter_id"],
         hashlib.sha256(token.encode()).digest(), utc(), expires))
    return {"connectionId": connection_id, "connectionToken": token,
            "contextId": ctx["context_id"], "expiresAt": expires}


def _consume_presence_nonce(db, nonce, confirmer_id, purpose, payload_digest, *, now=None):
    if not safe_label(nonce, 128) or not re.fullmatch(r"[A-Za-z0-9_.:-]{16,128}", nonce):
        raise ContextError("invalid_presence_nonce", 400)
    try:
        db.execute("INSERT INTO host_presence_nonces(nonce,confirmer_id,purpose,payload_digest,used_at) VALUES(?,?,?,?,?)",
                   (nonce, confirmer_id, purpose, payload_digest, utc()))
    except sqlite3.IntegrityError:
        raise ContextError("presence_replayed", 409) from None


def verify_presence(db, confirmer_id, payload, presence, *, purpose, now=None):
    now = time.time() if now is None else now
    if not isinstance(presence, dict) or not {"confirmerId", "nonce", "expiresAt", "signature"} <= set(presence):
        raise ContextError("presence_proof_required", 403)
    if presence["confirmerId"] != confirmer_id:
        raise ContextError("presence_confirmer_mismatch", 403)
    nonce, expires = presence.get("nonce"), presence.get("expiresAt")
    if not isinstance(nonce, str) or type(expires) is not int:
        raise ContextError("presence_proof_required", 403)
    if expires <= now or expires > now + PRESENCE_LIFETIME + 30:
        raise ContextError("presence_expired", 409)
    confirmer = db.execute("SELECT * FROM host_confirmers WHERE confirmer_id=?", (confirmer_id,)).fetchone()
    if confirmer is None or confirmer["status"] != "active":
        raise ContextError("presence_confirmer_unavailable", 403)
    full = {**payload, "nonce": nonce, "expiresAt": expires}
    canonical = encode(full)
    _, public_key = p256_public_key(confirmer["public_key"])
    if not verify_p256_signature(public_key, presence.get("signature"), canonical):
        raise ContextError("presence_signature_invalid", 403)
    _consume_presence_nonce(db, nonce, confirmer_id, purpose, sha256_hex(canonical), now=now)
    return confirmer, full, canonical


def enroll_context(db, headers, method, path, raw_body, body, *, now=None):
    adapter = verify_adapter_request(db, headers, method, path, raw_body, now=now)
    if not isinstance(body, dict) or set(body) != {"conversationId", "enrollmentToken", "publicKey"}:
        raise ContextError("invalid_context_enrollment", 400)
    conversation_id = body.get("conversationId")
    token = body.get("enrollmentToken")
    if (not re.fullmatch(r"[0-9a-f]{32}", str(conversation_id))
            or not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)):
        raise ContextError("invalid_context_enrollment", 400)
    context_key = public_key_bytes(body.get("publicKey"))
    now = time.time() if now is None else now
    conversation = db.execute("""SELECT * FROM host_conversations WHERE conversation_id=? AND adapter_id=?
        AND host_user=? AND host_space=?""",
        (conversation_id, adapter["adapter_id"], adapter["host_user"], adapter["host_space"])).fetchone()
    digest = hashlib.sha256(token.encode()).digest()
    if (conversation is None or conversation["revoked_at"] is not None or conversation["enrolled_at"] is not None
            or conversation["expires_at"] <= now
            or not hmac.compare_digest(conversation["enrollment_digest"], digest)):
        raise ContextError("conversation_enrollment_invalid", 403)
    updated = db.execute("""UPDATE host_conversations SET enrolled_at=? WHERE conversation_id=?
        AND enrolled_at IS NULL AND revoked_at IS NULL AND expires_at>?""", (utc(), conversation_id, now))
    if updated.rowcount != 1:
        raise ContextError("conversation_enrollment_invalid", 409)
    context_value = uuid.uuid4().hex
    try:
        db.execute("""INSERT INTO trusted_contexts(context_id,adapter_id,host_user,host_space,conversation,
            created_at,public_key,conversation_id) VALUES(?,?,?,?,?,?,?,?)""",
            (context_value, adapter["adapter_id"], adapter["host_user"], adapter["host_space"],
             conversation_id, utc(), context_key, conversation_id))
    except sqlite3.IntegrityError:
        raise ContextError("context_already_enrolled", 409) from None
    row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?", (context_value,)).fetchone()
    return context_view(row)


def current_context(db, context_id_value):
    row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?", (context_id_value,)).fetchone()
    if row is None:
        raise ContextError("trusted_context_required", 403)
    _context_binding(db, row, time.time())
    return row


def target_row(db, context):
    cid = context["context_id"] if isinstance(context, (dict, sqlite3.Row)) else context
    row = db.execute("SELECT * FROM conversation_targets WHERE context_id=?", (cid,)).fetchone()
    return row


def target_view(row):
    if row is None:
        return None
    return {"contextId": row["context_id"], "version": row["version"], "businessIssuer": row["business_issuer"],
            "businessSubject": row["business_subject"], "businessTenant": row["business_tenant"],
            "deviceId": row["device_id"], "workspaceId": row["workspace_id"],
            "workspaceRevision": row["workspace_revision"],
            "sharedPaths": json.loads(row["shared_paths"]), "permissions": row["permissions"],
            "confirmedByHostUser": row["confirmed_by_host_user"], "confirmedAt": row["confirmed_at"],
            "challengeId": row["challenge_id"]}


def context_target(db, ctx, actor=None, *, require_version=True):
    if not isinstance(ctx, dict) or not ctx.get("context_id"):
        raise ContextError("trusted_context_required", 401)
    row = current_context(db, ctx["context_id"])
    for field in ("adapter_id", "host_user", "host_space", "conversation"):
        if ctx.get(field) is not None and ctx[field] != row[field]:
            raise ContextError("trusted_context_mismatch", 403)
    target = target_row(db, row["context_id"])
    if target is None:
        raise ContextError("target_not_confirmed", 403)
    if target["confirmed_by_host_user"] != row["host_user"]:
        raise ContextError("target_host_mismatch", 403)
    if actor is not None and (target["business_issuer"] != actor.issuer
                              or target["business_subject"] != actor.subject
                              or not target["business_tenant"]
                              or target["business_tenant"] != canonical_tenant(actor)):
        raise ContextError("target_principal_mismatch", 403)
    if require_version and ctx.get("target_version") != target["version"]:
        raise ContextError("target_version_conflict", 409, currentVersion=target["version"])
    return target


def owner_label(owner):
    return "owner-" + sha256_hex(owner)[:12]


def mark_blocked(db, call_id, blocked_on, retry_after=None):
    db.execute("UPDATE call_queue SET blocked_on=?,retry_after=? WHERE call_id=? AND state='queued'",
               (blocked_on, retry_after, call_id))


def normalize_shared_paths(shared_paths):
    if shared_paths is None:
        return []
    if not isinstance(shared_paths, list) or len(shared_paths) > 128:
        raise ContextError("invalid_shared_paths", 400)
    result = []
    for value in shared_paths:
        try:
            if path_policy.shared_path(value) != value:
                raise path_policy.InvalidPath("invalid_path")
        except (path_policy.InvalidPath, TypeError):
            raise ContextError("invalid_shared_paths", 400)
        result.append(value)
    if len(set(result)) != len(result):
        raise ContextError("invalid_shared_paths", 400)
    ordered = sorted(result)
    for index, left in enumerate(ordered):
        for right in ordered[index + 1:]:
            if path_policy.within(right, left):
                raise ContextError("invalid_shared_paths", 400)
            if path_policy.alias_overlap(left, right):
                raise ContextError("shared_path_alias", 409)
    return ordered


def norm_path(path):
    try:
        path_policy.relative_parts(path)
    except (path_policy.InvalidPath, TypeError):
        raise DeviceError("invalid_path")
    return path


def is_shared(shared_paths, path):
    try:
        path = norm_path(path)
    except DeviceError:
        raise ContextError("invalid_path", 400) from None
    for shared in shared_paths:
        if path_policy.within(path, shared):
            return shared
    return None


def classify(tool):
    if tool in ("get_device_info", "list_devices", "get_tool_result", "list_remote_tool_calls"):
        return "info"
    if tool == "start_search":
        return "search"
    if tool in ("get_more_search_results", "stop_search"):
        return "read"
    kind = needed(tool) if tool in __import__("meadeo_mcp.workspace_tools", fromlist=["SCHEMAS"]).SCHEMAS else None
    return {"read": "read", "write": "write", "exec": "process"}.get(kind, "info")


def read_class(sql_class):
    return sql_class in READ_CLASSES


def call_target_paths(tool, args):
    paths = []
    if tool in ("write_file", "create_directory", "list_directory", "start_search"):
        if "path" in args:
            paths.append(args["path"])
    elif tool == "edit_block":
        paths.append(args["file_path"])
    elif tool == "move_file":
        paths.extend((args["source"], args["destination"]))
    elif tool == "read_file":
        paths.append(args["path"])
    elif tool == "read_multiple_files":
        paths.extend(args.get("paths", []))
    if tool != "start_search" and not paths and isinstance(args.get("path"), str):
        paths.append(args["path"])
    try:
        return [norm_path(p) for p in paths if p != "."]
    except DeviceError:
        raise ContextError("invalid_path", 400) from None


def shared_target_for(tool, args, shared_paths):
    mode, target = execution_mode(tool, args, shared_paths)
    return target


def execution_mode(tool, args, shared_paths):
    """Return (mode, shared_target) for the durable target snapshot.

    Private paths always execute against the conversation-private working
    copy. Only paths explicitly confirmed as shared execute on the canonical
    root. A single tool call may not straddle the shared/private boundary.
    """
    if tool in ("get_device_info", "list_devices", "get_tool_result", "list_remote_tool_calls"):
        return "none", None
    if tool in ("start_process", "list_sessions", "list_processes", "interact_with_process",
                "read_process_output", "kill_process"):
        return "private", None
    if tool == "start_search":
        for path in call_target_paths(tool, args):
            if any(path_policy.alias_overlap(path, shared) for shared in shared_paths):
                raise ContextError("shared_path_alias", 409)
        return "private", None
    paths = call_target_paths(tool, args)
    if not paths:
        return "private", None
    for path in paths:
        if any(path_policy.alias_overlap(path, shared) for shared in shared_paths):
            raise ContextError("shared_path_alias", 409)
    roots = [is_shared(shared_paths, path) for path in paths]
    if not any(roots):
        return "private", None
    if all(roots):
        shared_roots = sorted(set(roots))
        if len(shared_roots) != 1:
            raise ContextError("shared_boundary_conflict", 409)
        return "shared", shared_roots[0]
    raise ContextError("shared_boundary_conflict", 409)


def target_generation(target):
    if not target:
        return 0
    try:
        workspace_id = target["workspace_id"]
        revision = target["workspace_revision"]
    except (KeyError, IndexError):
        return 0
    return int(revision or 0) if workspace_id else 0


def _physical_scope(device_id, canonical_root):
    if not isinstance(canonical_root, str) or not canonical_root.startswith("/"):
        raise ContextError("workspace_forbidden", 403)
    return sha256_hex(f"m16-workspace\0{device_id}\0{canonical_root}")[:32]


def lock_key_for(ctx, target, actor, tool, args, shared_paths, canonical_root=None):
    descriptors = lock_descriptors(ctx, target, actor, tool, args, shared_paths,
                                   canonical_root=canonical_root)
    if not descriptors:
        return None, None
    return descriptors[0]["lock_key"], descriptors[0]["shared_target"]


def lock_descriptors(ctx, target, actor, tool, args, shared_paths, canonical_root=None, *, process_writable=None):
    """Shared writes lock the physical workspace target; private work uses a private key."""
    workspace_id = target["workspace_id"]
    namespace = private_namespace(ctx, target, actor)
    if tool in WRITE_TOOLS:
        paths = call_target_paths(tool, args)
        mode, _ = execution_mode(tool, args, shared_paths)
        if mode == "shared":
            shared_roots = sorted({is_shared(shared_paths, p) for p in paths if is_shared(shared_paths, p)})
            scope = _physical_scope(target["device_id"], canonical_root)
            return [{"lock_key": f"shared:{scope}:{root}", "physical_scope": scope,
                     "shared_target": root, "path": root} for root in shared_roots]
        return [{"lock_key": f"private:{namespace}:{workspace_id}", "shared_target": None, "path": None}]
    if tool == "start_process":
        # A writable process (write+exec) keeps one private key per
        # conversation/workspace so it never overlaps a private write.
        # An exec-only target runs read-only and takes no write lease.
        writable = ("write" in target["permissions"].split(",")
                    if process_writable is None else bool(process_writable))
        if not writable:
            return []
        return [{"lock_key": f"private:{namespace}:{workspace_id}",
                 "shared_target": None, "path": None}]
    return []


def private_namespace(ctx, target, actor):
    binding = {
        "contextId": ctx["context_id"],
        "targetVersion": target["version"],
        "businessIssuer": actor.issuer,
        "businessSubject": actor.subject,
        "businessTenant": canonical_tenant(actor),
        "grantGeneration": target_generation(target),
        "deviceId": target["device_id"],
        "workspaceId": target["workspace_id"],
    }
    return sha256_hex("m16-private-v2\0" + encode(binding))[:32]


def verify_target_access(db, service, actor, target, required=None):
    if not target:
        raise ContextError("target_not_confirmed", 403)
    if target["business_issuer"] != actor.issuer or target["business_subject"] != actor.subject:
        raise ContextError("target_principal_mismatch", 403)
    tenant = canonical_tenant(actor)
    if not target["business_tenant"] or target["business_tenant"] != tenant:
        raise ContextError("target_tenant_mismatch", 403)
    # A confirmed target is bound to the principal/issuer/tenant and exact
    # device/workspace. Web MCP clients re-authorize with fresh OAuth grants;
    # require a live grant but do not pin the target to one historical grant id.
    if not _grant_identity(actor):
        raise ContextError("target_authorization_changed", 403)
    try:
        device_rows = db.execute(DEVICES + " AND p.tenant=? AND d.device_id=? AND d.owner=?",
                                 (*service_key(service), tenant, target["device_id"], actor.subject)).fetchall()
    except sqlite3.Error:
        device_rows = []
    if not device_rows:
        raise ContextError("target_device_forbidden", 403)
    if not target["workspace_id"]:
        if required is not None:
            raise ContextError("target_permission_denied", 403)
        return target
    perms = [p for p in target["permissions"].split(",") if p]
    if not perms:
        raise ContextError("target_permission_denied", 403)
    actor_scopes = getattr(actor, "scopes", frozenset()) or frozenset()
    held = {p for p, scope in PERMISSION_SCOPES.items() if scope in actor_scopes}
    if required is not None:
        if required not in perms or required not in held:
            raise ContextError("target_permission_denied", 403)
        usable = [required]
    else:
        usable = [p for p in ("read", "write", "exec") if p in perms and p in held]
        if not usable:
            raise ContextError("target_permission_denied", 403)
    permission = None
    for candidate in usable:
        ref = ResourceRef(service.instance, actor.issuer, actor.subject, Scope.WORKSPACE, target["device_id"],
                          target["workspace_id"], candidate, target["workspace_revision"] or None)
        try:
            ref.authorize(db, service, actor)
            permission = candidate
            break
        except DeviceError:
            continue
    if permission is None:
        raise ContextError("target_authorization_changed", 403)
    if permission not in perms:
        raise ContextError("target_permission_denied", 403)
    try:
        grant_row = db.execute(f"SELECT generation,revision FROM ({ACTIVE_GRANTS}) WHERE workspace_id=?",
                               (target["workspace_id"],)).fetchone()
    except sqlite3.Error:
        grant_row = None
    if not grant_row or target["workspace_revision"] != grant_row["generation"]:
        raise ContextError("target_authorization_changed", 403)
    return target


def call_target(db, service, actor, base_target, device_id, workspace_id):
    """Resolve a call-scoped target for an owned device/workspace.

    The trusted conversation target supplies identity and version binding;
    the concrete device/workspace may be any active owned target for the same
    principal, so one member can use every registered device and workspace.
    """
    if base_target is None:
        raise ContextError("target_not_confirmed", 403)
    if not isinstance(device_id, str) or not device_id:
        raise ContextError("target_device_forbidden", 403)
    base = dict(base_target)
    same_workspace = (base.get("workspace_id") or None) == (workspace_id or None)
    if base.get("device_id") == device_id and same_workspace:
        return verify_target_access(db, service, actor, base)
    tenant = canonical_tenant(actor)
    try:
        device_rows = db.execute(DEVICES + " AND p.tenant=? AND d.device_id=? AND d.owner=?",
                                 (*service_key(service), tenant, device_id, actor.subject)).fetchall()
    except sqlite3.Error:
        device_rows = []
    if not device_rows:
        raise ContextError("target_device_forbidden", 403)
    base["device_id"] = device_id
    base["workspace_id"] = workspace_id or None
    if not workspace_id:
        base["workspace_revision"] = 0
        base["permissions"] = ""
        base["shared_paths"] = "[]"
        return verify_target_access(db, service, actor, base)
    ws = db.execute("""SELECT permissions,status FROM workspaces
        WHERE workspace_id=? AND device_id=? AND issuer=? AND owner=? AND tenant=?""",
        (workspace_id, device_id, actor.issuer, actor.subject, tenant)).fetchone()
    if ws is None or ws["status"] != "active":
        raise ContextError("workspace_forbidden", 403)
    root = db.execute("SELECT state FROM workspace_roots WHERE workspace_id=?", (workspace_id,)).fetchone()
    root_state = root["state"] if root is not None else "missing"
    if root_state != "confirmed":
        raise ContextError("workspace_root_confirmation_required" if root_state == "needs_confirmation"
                           else "workspace_reregistration_required", 409)
    grant = db.execute(f"SELECT generation FROM ({ACTIVE_GRANTS}) WHERE workspace_id=?",
                       (workspace_id,)).fetchone()
    if grant is None:
        raise ContextError("target_authorization_changed", 403)
    actor_scopes = getattr(actor, "scopes", frozenset()) or frozenset()
    held = {p for p, scope in PERMISSION_SCOPES.items() if scope in actor_scopes}
    granted = [p for p in (ws["permissions"] or "").split(",") if p]
    usable = [p for p in ("read", "write", "exec") if p in granted and p in held]
    if not usable:
        raise ContextError("target_permission_denied", 403)
    base["workspace_revision"] = grant["generation"]
    base["permissions"] = ",".join(granted)
    base["shared_paths"] = "[]"
    return verify_target_access(db, service, actor, base)


def target_permissions(target):
    return [p for p in (target["permissions"] or "").split(",") if p]


def effective_target_permissions(db, service, actor, target):
    """Return the permissions this actor may still exercise on the target snapshot."""
    verify_target_access(db, service, actor, target)
    if not target["workspace_id"]:
        return []
    effective = []
    for permission in target_permissions(target):
        if PERMISSION_SCOPES.get(permission) not in actor.scopes:
            continue
        ref = ResourceRef(service.instance, actor.issuer, actor.subject, Scope.WORKSPACE,
                          target["device_id"], target["workspace_id"], permission,
                          target["workspace_revision"] or None)
        try:
            ref.authorize(db, service, actor)
            effective.append(permission)
        except DeviceError:
            continue
    if not effective:
        raise ContextError("target_permission_denied", 403)
    return effective


def verify_tool_access(db, service, actor, target, tool):
    """Resolve the full read/write/exec set for one tool against current authority."""
    if not target["workspace_id"]:
        return verify_target_access(db, service, actor, target)
    effective = effective_target_permissions(db, service, actor, target)
    permission = needed(tool)
    if permission not in effective:
        raise ContextError("target_permission_denied", 403)
    # start_process runs read-only with exec alone and becomes writable only
    # when both write and exec remain effective for this target and actor.
    return target


def _rp_origin(service):
    origin = (service.settings.origin or "").rstrip("/")
    parts = urlsplit(origin)
    loopback = parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")
    if (parts.scheme != "https" and not loopback) or not parts.hostname or parts.username or parts.password \
            or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ContextError("webauthn_origin_unavailable", 503)
    return origin, parts.hostname


def _grant_identity(actor):
    return getattr(actor, "grant_id", "") or ""


def effective_workspace_permissions(db, service, actor, device_id, workspace_id):
    """Resolve the live read/write/exec intersection for one target snapshot."""
    if workspace_id is None:
        ref = ResourceRef(service.instance, actor.issuer, actor.subject, Scope.DEVICE, device_id)
        try:
            ref.authorize(db, service, actor)
        except DeviceError:
            raise ContextError("target_forbidden", 403) from None
        return [], 0, 0
    ws = db.execute("SELECT permissions,status FROM workspaces WHERE workspace_id=?",
                    (workspace_id,)).fetchone()
    if not ws or ws["status"] != "active":
        raise ContextError("workspace_forbidden", 403)
    granted = set((ws["permissions"] or "").split(","))
    scopes = getattr(actor, "scopes", frozenset()) or frozenset()
    effective = [p for p in ("read", "write", "exec")
                 if p in granted and PERMISSION_SCOPES[p] in scopes]
    if not effective:
        raise ContextError("target_permission_denied", 403)
    grant = db.execute(f"SELECT generation,revision FROM ({ACTIVE_GRANTS}) WHERE workspace_id=?",
                       (workspace_id,)).fetchone()
    if grant is None:
        raise ContextError("target_authorization_changed", 403)
    for candidate in effective:
        ref = ResourceRef(service.instance, actor.issuer, actor.subject, Scope.WORKSPACE, device_id,
                          workspace_id, candidate, grant["generation"])
        try:
            ref.authorize(db, service, actor)
            return effective, grant["generation"], grant["revision"]
        except DeviceError:
            continue
    raise ContextError("target_forbidden", 403)


def target_snapshot_digest(ctx, actor, *, device_id, workspace_id, workspace_revision, grant_revision,
                           permissions, shared_paths, version):
    perms = sorted(permissions if isinstance(permissions, (list, tuple))
                   else [p for p in (permissions or "").split(",") if p])
    shared = sorted(shared_paths if isinstance(shared_paths, (list, tuple))
                    else json.loads(shared_paths or "[]"))
    return sha256_hex(encode({
        "adapterId": ctx["adapter_id"], "hostUser": ctx["host_user"], "hostSpace": ctx["host_space"],
        "conversationId": ctx["conversation"],
        "businessIssuer": actor.issuer, "businessSubject": actor.subject,
        "businessTenant": canonical_tenant(actor), "grantId": _grant_identity(actor),
        "deviceId": device_id, "workspaceId": workspace_id,
        "workspaceRevision": workspace_revision, "grantRevision": grant_revision,
        "permissions": perms, "sharedPaths": shared, "targetVersion": version,
    }))


def _user_handle(ctx):
    return hashlib.sha256("\0".join(("m16-user-v1", ctx["adapter_id"], ctx["host_user"],
                                     ctx["host_space"])).encode()).digest()


def _create_webauthn_challenge(db, service, ctx, purpose, snapshot_digest, *,
                               target_challenge_id=None, now=None):
    now = time.time() if now is None else now
    origin, rp_id = _rp_origin(service)
    challenge_id = uuid.uuid4().hex
    raw_challenge = secrets.token_bytes(32)
    control_token = secrets.token_urlsafe(32)
    expires = now + 120
    db.execute("""INSERT INTO host_webauthn_challenges(challenge_id,purpose,target_challenge_id,context_id,
        adapter_id,host_user,host_space,challenge,snapshot_digest,control_token_digest,rp_id,origin,expires_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (challenge_id, purpose, target_challenge_id, ctx["context_id"], ctx["adapter_id"], ctx["host_user"],
         ctx["host_space"], raw_challenge, snapshot_digest,
         hashlib.sha256(control_token.encode()).digest(), rp_id, origin, expires))
    row = db.execute("SELECT * FROM host_webauthn_challenges WHERE challenge_id=?",
                     (challenge_id,)).fetchone()
    return row, control_token


def _registration_snapshot(ctx):
    return sha256_hex(encode({"purpose": "register", "adapterId": ctx["adapter_id"],
                              "hostUser": ctx["host_user"], "hostSpace": ctx["host_space"],
                              "conversationId": ctx["conversation"]}))


def create_webauthn_registration_challenge(db, service, ctx, *, now=None):
    snapshot = _registration_snapshot(ctx)
    row, control = _create_webauthn_challenge(db, service, ctx, "register", snapshot, now=now)
    handle = _user_handle(ctx)
    return {"webauthnChallengeId": row["challenge_id"], "controlToken": control,
            "snapshotDigest": snapshot, "expiresAt": row["expires_at"],
            "webauthn": {
                "challenge": b64url_encode(row["challenge"]),
                "rp": {"id": row["rp_id"], "name": "Meadeo MCP"},
                "user": {"id": b64url_encode(handle), "name": ctx["host_user"],
                         "displayName": ctx["host_user"]},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7},
                                     {"type": "public-key", "alg": -8}],
                "authenticatorSelection": {"userVerification": "required",
                                           "residentKey": "preferred"},
                "timeout": 120000, "attestation": "none"}}


def register_webauthn_credential(db, service, ctx, body, *, now=None):
    now = time.time() if now is None else now
    if not isinstance(body, dict) or set(body) != {"webauthnChallengeId", "controlToken", "attestation"}:
        raise ContextError("invalid_webauthn_registration", 400)
    if not re.fullmatch(r"[0-9a-f]{32}", str(body.get("webauthnChallengeId"))) \
            or not isinstance(body.get("controlToken"), str):
        raise ContextError("invalid_webauthn_registration", 400)
    row = db.execute("SELECT * FROM host_webauthn_challenges WHERE challenge_id=?",
                     (body["webauthnChallengeId"],)).fetchone()
    if (row is None or row["purpose"] != "register" or row["context_id"] != ctx["context_id"]
            or row["adapter_id"] != ctx["adapter_id"] or row["host_user"] != ctx["host_user"]
            or row["host_space"] != ctx["host_space"]):
        raise ContextError("webauthn_challenge_not_found", 404)
    if row["used_at"] is not None:
        raise ContextError("webauthn_challenge_used", 409)
    if row["expires_at"] <= now:
        raise ContextError("webauthn_challenge_expired", 409)
    expected_control = hashlib.sha256(body["controlToken"].encode()).digest()
    if not hmac.compare_digest(row["control_token_digest"], expected_control):
        raise ContextError("webauthn_control_mismatch", 403)
    snapshot = _registration_snapshot(ctx)
    if not hmac.compare_digest(row["snapshot_digest"], snapshot):
        raise ContextError("webauthn_challenge_stale", 409)
    registered = verify_registration(body["attestation"], row["challenge"], row["rp_id"], row["origin"])
    updated = db.execute("""UPDATE host_webauthn_challenges SET used_at=?,credential_id=?,assertion_digest=?
        WHERE challenge_id=? AND used_at IS NULL""",
        (utc(), registered["credentialId"], sha256_hex(encode(body["attestation"])),
         body["webauthnChallengeId"]))
    if updated.rowcount != 1:
        raise ContextError("webauthn_challenge_used", 409)
    handle = _user_handle(ctx)
    try:
        db.execute("""INSERT INTO host_webauthn_credentials(credential_id,adapter_id,host_user,host_space,
            user_handle,public_key,algorithm,sign_count,status,created_at)
            VALUES(?,?,?,?,?,?,?,?,'active',?)""",
            (registered["credentialId"], ctx["adapter_id"], ctx["host_user"], ctx["host_space"],
             handle, registered["publicKey"], registered["algorithm"], registered["signCount"], utc()))
    except sqlite3.IntegrityError:
        raise ContextError("webauthn_credential_exists", 409) from None
    return {"credentialId": registered["credentialId"], "algorithm": registered["algorithm"],
            "signCount": registered["signCount"], "adapterId": ctx["adapter_id"],
            "hostUser": ctx["host_user"], "hostSpace": ctx["host_space"]}


def create_challenge(db, service, actor, ctx, body, *, now=None):
    if not isinstance(body, dict):
        raise ContextError("invalid_target_challenge", 400)
    allowed = {"deviceId", "workspaceId", "sharedPaths", "expectedVersion"}
    if set(body) - allowed or not safe_label(body.get("deviceId"), 128):
        raise ContextError("invalid_target_challenge", 400)
    wid = body.get("workspaceId")
    if wid is not None and (not safe_label(wid, 128)):
        raise ContextError("invalid_target_challenge", 400)
    shared = normalize_shared_paths(body.get("sharedPaths", []))
    if wid is None and shared:
        raise ContextError("invalid_shared_paths", 400)
    current = target_row(db, ctx)
    current_version = current["version"] if current else 0
    expected = body.get("expectedVersion", current_version)
    if type(expected) is not int or expected != current_version:
        raise ContextError("target_version_conflict", 409, currentVersion=current_version)
    grant_id = _grant_identity(actor)
    if service.oauth is not None and not grant_id:
        raise ContextError("authorization_grant_required", 403)
    effective, generation, grant_revision = effective_workspace_permissions(
        db, service, actor, body["deviceId"], wid)
    permissions_text = ",".join(effective)
    snapshot = target_snapshot_digest(
        ctx, actor, device_id=body["deviceId"], workspace_id=wid, workspace_revision=generation,
        grant_revision=grant_revision, permissions=effective, shared_paths=shared, version=expected)
    now = time.time() if now is None else now
    challenge_id = uuid.uuid4().hex
    expires = now + 120
    db.execute("""INSERT INTO target_challenges(challenge_id,context_id,host_user,business_issuer,business_subject,
        business_tenant,device_id,workspace_id,shared_paths,expected_version,created_at,expires_at,
        grant_id,permissions,workspace_revision,snapshot_digest)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (challenge_id, ctx["context_id"], ctx["host_user"], actor.issuer, actor.subject,
         canonical_tenant(actor), body["deviceId"], wid, encode(shared),
         expected, utc(), expires, grant_id, permissions_text, generation, snapshot))
    webauthn_row, control = _create_webauthn_challenge(
        db, service, ctx, "target_confirm", snapshot, target_challenge_id=challenge_id, now=now)
    credentials = db.execute("""SELECT credential_id,transports FROM host_webauthn_credentials
        WHERE adapter_id=? AND host_user=? AND host_space=? AND status='active'""",
        (ctx["adapter_id"], ctx["host_user"], ctx["host_space"])).fetchall()
    return {"challengeId": challenge_id, "expiresAt": expires, "currentVersion": current_version,
            "contextId": ctx["context_id"], "deviceId": body["deviceId"], "workspaceId": wid,
            "sharedPaths": shared, "permissions": effective, "snapshotDigest": snapshot,
            "webauthnChallengeId": webauthn_row["challenge_id"], "controlToken": control,
            "webauthn": {"challenge": b64url_encode(webauthn_row["challenge"]),
                         "rpId": webauthn_row["rp_id"], "origin": webauthn_row["origin"],
                         "userVerification": "required", "timeout": 120000,
                         "allowCredentials": [{"type": "public-key", "id": row["credential_id"],
                                               **({"transports": json.loads(row["transports"])}
                                                  if row["transports"] else {})}
                                              for row in credentials]}}


def confirm_target(db, service, actor, ctx, body, *, now=None):
    allowed = {"challengeId", "expectedVersion", "webauthnChallengeId", "controlToken", "webauthnAssertion"}
    if (not isinstance(body, dict) or set(body) != allowed
            or not re.fullmatch(r"[0-9a-f]{32}", str(body.get("challengeId")))
            or not re.fullmatch(r"[0-9a-f]{32}", str(body.get("webauthnChallengeId")))
            or type(body.get("expectedVersion")) is not int
            or not isinstance(body.get("controlToken"), str)):
        raise ContextError("invalid_target_confirmation", 400)
    now = time.time() if now is None else now
    challenge = db.execute("SELECT * FROM target_challenges WHERE challenge_id=? AND context_id=?",
                           (body["challengeId"], ctx["context_id"])).fetchone()
    if challenge is None or challenge["host_user"] != ctx["host_user"]:
        raise ContextError("target_challenge_not_found", 404)
    if challenge["used_at"] is not None:
        raise ContextError("target_challenge_used", 409)
    if challenge["expires_at"] <= now:
        raise ContextError("target_challenge_expired", 409)
    if (challenge["business_issuer"] != actor.issuer or challenge["business_subject"] != actor.subject
            or challenge["business_tenant"] != canonical_tenant(actor)):
        raise ContextError("target_confirmation_principal_mismatch", 403)
    if _grant_identity(actor) != challenge["grant_id"]:
        raise ContextError("target_authorization_changed", 409)
    current = target_row(db, ctx)
    current_version = current["version"] if current else 0
    if body["expectedVersion"] != current_version or challenge["expected_version"] != current_version:
        raise ContextError("target_version_conflict", 409, currentVersion=current_version)
    effective, generation, grant_revision = effective_workspace_permissions(
        db, service, actor, challenge["device_id"], challenge["workspace_id"])
    if ",".join(effective) != challenge["permissions"] or generation != challenge["workspace_revision"]:
        raise ContextError("target_authorization_changed", 409)
    snapshot = target_snapshot_digest(
        ctx, actor, device_id=challenge["device_id"], workspace_id=challenge["workspace_id"],
        workspace_revision=generation, grant_revision=grant_revision, permissions=effective,
        shared_paths=challenge["shared_paths"], version=current_version)
    if not hmac.compare_digest(snapshot, challenge["snapshot_digest"]):
        raise ContextError("target_authorization_changed", 409)
    webauthn = db.execute("""SELECT * FROM host_webauthn_challenges
        WHERE challenge_id=? AND purpose='target_confirm' AND target_challenge_id=?
        AND context_id=? AND adapter_id=?""",
        (body["webauthnChallengeId"], challenge["challenge_id"], ctx["context_id"],
         ctx["adapter_id"])).fetchone()
    if webauthn is None or webauthn["host_user"] != ctx["host_user"] or webauthn["host_space"] != ctx["host_space"]:
        raise ContextError("webauthn_challenge_not_found", 404)
    if webauthn["used_at"] is not None:
        raise ContextError("webauthn_challenge_used", 409)
    if webauthn["expires_at"] <= now:
        raise ContextError("webauthn_challenge_expired", 409)
    expected_control = hashlib.sha256(body["controlToken"].encode()).digest()
    if not hmac.compare_digest(webauthn["control_token_digest"], expected_control):
        raise ContextError("webauthn_control_mismatch", 403)
    if not hmac.compare_digest(webauthn["snapshot_digest"], snapshot):
        raise ContextError("target_authorization_changed", 409)
    assertion = body.get("webauthnAssertion")
    if not isinstance(assertion, dict) or not isinstance(assertion.get("rawId"), str):
        raise ContextError("webauthn_assertion_required", 403)
    credential_id = b64url_encode(b64url_decode(assertion["rawId"]))
    credential = db.execute("""SELECT * FROM host_webauthn_credentials WHERE credential_id=?
        AND adapter_id=? AND host_user=? AND host_space=? AND status='active'""",
        (credential_id, ctx["adapter_id"], ctx["host_user"], ctx["host_space"])).fetchone()
    if credential is None:
        raise ContextError("webauthn_credential_unavailable", 403)
    verified = verify_assertion(assertion, webauthn["challenge"], webauthn["rp_id"], webauthn["origin"],
                                credential, user_handle=credential["user_handle"])
    used_webauthn = db.execute("""UPDATE host_webauthn_challenges SET used_at=?,credential_id=?,assertion_digest=?
        WHERE challenge_id=? AND used_at IS NULL""",
        (utc(), credential_id, verified["assertionDigest"], webauthn["challenge_id"]))
    if used_webauthn.rowcount != 1:
        raise ContextError("webauthn_challenge_used", 409)
    db.execute("""UPDATE host_webauthn_credentials SET sign_count=?,last_used_at=?
        WHERE credential_id=? AND status='active'""",
        (verified["signCount"], utc(), credential_id))
    updated = db.execute("UPDATE target_challenges SET used_at=? WHERE challenge_id=? AND used_at IS NULL",
                         (utc(), challenge["challenge_id"]))
    if updated.rowcount != 1:
        raise ContextError("target_challenge_used", 409)
    new_version = current_version + 1
    candidate = {"business_issuer": challenge["business_issuer"], "business_subject": challenge["business_subject"],
                 "business_tenant": challenge["business_tenant"], "device_id": challenge["device_id"],
                 "workspace_id": challenge["workspace_id"], "shared_paths": challenge["shared_paths"],
                 "permissions": challenge["permissions"], "workspace_revision": generation,
                 "grant_id": challenge["grant_id"]}
    if current is not None:
        db.execute("DELETE FROM conversation_targets WHERE context_id=?", (ctx["context_id"],))
    db.execute("""INSERT INTO conversation_targets(context_id,version,business_issuer,business_subject,business_tenant,
        device_id,workspace_id,workspace_revision,shared_paths,permissions,confirmed_by_host_user,confirmed_at,
        challenge_id,grant_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ctx["context_id"], new_version, candidate["business_issuer"], candidate["business_subject"],
         candidate["business_tenant"], candidate["device_id"], candidate["workspace_id"], candidate["workspace_revision"],
         candidate["shared_paths"], candidate["permissions"], ctx["host_user"], utc(),
         challenge["challenge_id"], candidate["grant_id"]))
    db.execute("""INSERT INTO target_history(context_id,version,business_issuer,business_subject,business_tenant,
        device_id,workspace_id,workspace_revision,shared_paths,permissions,confirmed_by_host_user,confirmed_at,
        challenge_id,grant_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ctx["context_id"], new_version, candidate["business_issuer"], candidate["business_subject"],
         candidate["business_tenant"], candidate["device_id"], candidate["workspace_id"], candidate["workspace_revision"],
         candidate["shared_paths"], candidate["permissions"], ctx["host_user"], utc(),
         challenge["challenge_id"], candidate["grant_id"]))
    if challenge["workspace_id"]:
        db.execute("DELETE FROM workspace_shares WHERE context_id=? AND target_version<?",
                   (ctx["context_id"], new_version))
        for path in json.loads(candidate["shared_paths"]):
            db.execute("""INSERT INTO workspace_shares(workspace_id,relative_path,context_id,target_version,permission,confirmed_at)
                VALUES(?,?,?,?,?,?)""",
                (challenge["workspace_id"], path, ctx["context_id"], new_version,
                 "write" if "write" in candidate["permissions"].split(",") else "read", utc()))
    cancel_old_calls(db, ctx["context_id"], new_version)
    return target_view(target_row(db, ctx))


def fail_unsent(db, call_id, reason, *, queue_state, prepared_error="dispatch_not_sent"):
    """Terminally close an M16 call that provably never obtained a send permit."""
    from . import calls
    row = db.execute("""SELECT q.state AS queue_state,d.* FROM call_queue q
        JOIN call_details d USING(call_id) WHERE q.call_id=?""", (call_id,)).fetchone()
    if row is None:
        return False
    if db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (call_id,)).fetchone() is not None:
        return False
    if row["state"] == "dispatching" and row["message_id"] is not None and row["epoch"] is not None:
        calls.transition(db, call_id, "failed",
                         binding={"deviceId": row["device_id"], "epoch": row["epoch"]},
                         ids={"call_id": call_id, "requestId": row["request_id"],
                              "revision": row["wire_revision"] or 1, "messageId": row["message_id"]},
                         error=prepared_error, delivery="not_sent")
    elif row["state"] == "queued" and row["message_id"] is None:
        calls.transition(db, call_id, "failed", error=reason, delivery="not_sent")
    else:
        return False
    db.execute("""UPDATE call_queue SET state=?,finished_at=?,blocked_on=NULL,error=?
        WHERE call_id=?""", (queue_state, time.time(), reason, call_id))
    release_leases_for_call(db, call_id, "never_dispatched")
    finish_latest_attempt(db, call_id, "abandoned", error=reason)
    return True


def cancel_old_calls(db, context_id_value, new_version):
    rows = db.execute("""SELECT q.call_id
        FROM call_queue q JOIN m16_calls c USING(call_id) JOIN call_details d USING(call_id)
        WHERE q.context_id=? AND q.target_version<? AND q.state IN ('queued','active')""",
        (context_id_value, new_version)).fetchall()
    for row in rows:
        fail_unsent(db, row["call_id"], "target_changed", queue_state="cancelled")


def revoke_workspace_calls(db, workspace_id, reason="workspace_revoked"):
    """Fail only queued calls that were never sent; in-flight calls finish or reconcile."""
    rows = db.execute("""SELECT q.call_id
        FROM call_queue q JOIN call_details d USING(call_id)
        WHERE q.workspace_id=? AND q.state IN ('queued','active')""", (workspace_id,)).fetchall()
    cancelled = []
    for row in rows:
        if fail_unsent(db, row["call_id"], reason, queue_state="revoked"):
            cancelled.append(row["call_id"])
    db.execute("DELETE FROM workspace_shares WHERE workspace_id=?", (workspace_id,))
    return cancelled


def validate_idempotency_key(key):
    if key is None:
        return None
    if not safe_label(key, 128):
        raise ContextError("invalid_idempotency_key", 400)
    return key


def requires_idempotency(tool):
    return tool in WRITE_TOOLS or tool in ("start_process", "interact_with_process", "start_search")


def request_digest(tool, args):
    """Digest the normalized effect, excluding transport-only arguments."""
    if not isinstance(args, dict):
        raise ContextError("invalid_arguments", 400)
    effect = {k: v for k, v in args.items()
              if k not in ("deviceId", "workspaceId", "async", "timeout_ms")}
    return sha256_hex(encode({"tool": tool, "arguments": effect}))


def find_idempotent(db, ctx, target, actor, key, request_digest):
    if key is None:
        return None
    row = db.execute("""SELECT * FROM idempotency_keys WHERE context_id=? AND target_version=? AND business_issuer=?
        AND business_subject=? AND business_tenant=? AND grant_generation=? AND key=?""",
        (ctx["context_id"], target["version"], actor.issuer, actor.subject,
         canonical_tenant(actor), target_generation(target), key)).fetchone()
    if row is None:
        return None
    if row["request_digest"] != request_digest:
        raise ContextError("idempotency_conflict", 409, callId=row["call_id"])
    return row["call_id"]


def idempotent_row(db, ctx, target, actor, key):
    if key is None:
        return None
    return db.execute("""SELECT * FROM idempotency_keys WHERE context_id=? AND target_version=? AND business_issuer=?
        AND business_subject=? AND business_tenant=? AND grant_generation=? AND key=?""",
        (ctx["context_id"], target["version"], actor.issuer, actor.subject,
         canonical_tenant(actor), target_generation(target), key)).fetchone()


def store_idempotent(db, ctx, target, actor, key, request_digest, call_id):
    if key is None:
        return
    db.execute("""INSERT INTO idempotency_keys(context_id,target_version,business_issuer,business_subject,business_tenant,
        grant_generation,key,request_digest,call_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (ctx["context_id"], target["version"], actor.issuer, actor.subject, canonical_tenant(actor),
         target_generation(target), key, request_digest, call_id, utc()))


def record_call(db, call_id, ctx, target, actor, tool, request_digest, permission_class, *,
                idempotency_key=None, shared_target=None, arguments=None, track_m9=True):
    ns = private_namespace(ctx, target, actor)
    db.execute("""INSERT INTO m16_calls(call_id,context_id,target_version,adapter_id,host_user,host_space,conversation,
        business_issuer,business_subject,business_tenant,device_id,workspace_id,workspace_revision,permission_class,tool,
        request_digest,idempotency_key,shared_target,private_namespace,created_at,grant_id)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (call_id, ctx["context_id"], target["version"], ctx["adapter_id"], ctx["host_user"], ctx["host_space"],
         ctx["conversation"], actor.issuer, actor.subject, canonical_tenant(actor), target["device_id"],
         target["workspace_id"], target["workspace_revision"], permission_class, tool, request_digest,
         idempotency_key, shared_target, ns, utc(), getattr(actor, "grant_id", "") or ""))
    from .observability import bound_call
    bound_call(db, call_id)
    if track_m9:
        from . import m9
        m9.on_call_accepted(db, call_id, tool,
                            arguments if isinstance(arguments, dict) else (load_arguments(db, call_id) or {}),
                            ctx, target, actor)


def record_principal(db, call_id, actor):
    db.execute("""INSERT INTO call_principals(call_id,issuer,subject,tenant,audience,scopes,expires_at,
        grant_id,single_tenant) VALUES(?,?,?,?,?,?,?,?,?)""",
        (call_id, actor.issuer, actor.subject, canonical_tenant(actor), actor.audience,
         " ".join(sorted(actor.scopes)), actor.expires_at, getattr(actor, "grant_id", "") or "",
         1 if getattr(actor, "single_tenant", False) else 0))


def load_principal(db, call_id):
    from .oauth import Principal
    row = db.execute("SELECT * FROM call_principals WHERE call_id=?", (call_id,)).fetchone()
    if row is None:
        return None
    return Principal(row["issuer"], row["subject"], row["audience"], frozenset(row["scopes"].split()),
                     row["expires_at"], row["tenant"], row["grant_id"] or "",
                     bool(row["single_tenant"]))


class DbGrant:
    """Restart-safe revalidation for accepted calls with no live HTTP request."""
    def __init__(self, service, call_id):
        self.service = service
        self.call_id = call_id
        with service.session() as (db, _):
            self.actor = load_principal(db, call_id)

    async def check_oauth(self):
        from .oauth import Refusal
        if self.actor is None:
            raise Refusal(403, "Authorization changed")
        self.actor.require_live()
        grant_id = getattr(self.actor, "grant_id", "") or ""
        if not grant_id:
            raise Refusal(403, "Authorization changed")
        if self.service.oauth is not None:
            try:
                active = await asyncio.to_thread(self.service.oauth.grant_status, grant_id)
            except Refusal as exc:
                raise Refusal(503, exc.message) from None
            except (SafetyError, OSError) as exc:
                raise Refusal(503, "Authorization unavailable") from exc
            if active is not True:
                raise Refusal(403, "Authorization revoked")
        return grant_id

    async def recheck(self):
        from .oauth import Refusal
        grant_id = await self.check_oauth()
        def verify():
            with self.service.session() as (db, _):
                call = db.execute("SELECT * FROM m16_calls WHERE call_id=?", (self.call_id,)).fetchone()
                base_target = db.execute("SELECT * FROM conversation_targets WHERE context_id=?",
                                         (call["context_id"],)).fetchone() if call is not None else None
                if call is None or base_target is None or base_target["version"] != call["target_version"]:
                    raise Refusal(403, "Authorization changed")
                if not call["grant_id"] or call["grant_id"] != grant_id:
                    raise Refusal(403, "Authorization changed")
                ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                                     (call["context_id"],)).fetchone()
                if ctx_row is None:
                    raise Refusal(403, "trusted_context_revoked")
                try:
                    _context_binding(db, ctx_row, time.time())
                    if (call["adapter_id"] != ctx_row["adapter_id"]
                            or call["host_user"] != ctx_row["host_user"]
                            or call["host_space"] != ctx_row["host_space"]
                            or call["conversation"] != ctx_row["conversation"]
                            or call["business_issuer"] != self.actor.issuer
                            or call["business_subject"] != self.actor.subject
                            or call["business_tenant"] != canonical_tenant(self.actor)):
                        raise ContextError("trusted_context_mismatch", 403)
                    selected = call_target(db, self.service, self.actor, base_target,
                                           call["device_id"], call["workspace_id"] or None)
                    verify_tool_access(db, self.service, self.actor, selected, call["tool"])
                except (ContextError, DeviceError) as exc:
                    raise Refusal(403, getattr(exc, "code", None) or str(exc)) from None
        await asyncio.to_thread(verify)


def record_attempt(db, attempt_id, call_id, ctx, target, permission_class, tool, digest_value,
                   device_epoch=None):
    db.execute("""INSERT INTO dispatch_attempts(attempt_id,call_id,context_id,target_version,adapter_id,
        host_user,host_space,conversation,business_issuer,business_subject,business_tenant,device_id,
        device_epoch,workspace_id,permission_class,tool,request_digest,state,intent_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'intent',?)""",
        (attempt_id, call_id, ctx["context_id"], target["version"], ctx["adapter_id"], ctx["host_user"],
         ctx["host_space"], ctx["conversation"], target["business_issuer"], target["business_subject"],
         target["business_tenant"], target["device_id"], device_epoch, target["workspace_id"],
         permission_class, tool, digest_value, utc()))


def grant_send_permit(db, service, call_id, message_id, device_epoch, revision=None, *, now=None):
    """Durable linearization point immediately before a single transport send.

    Returns True for non-M16 calls (legacy path unchanged) or once the permit is
    durably granted. Returns False when the call already left the pre-send state.
    A revoked/invalid authority raises ContextError and prevents the send.
    """
    from .oauth import Refusal
    from . import maintenance
    maintenance.call_admit(db, call_id)
    now = time.time() if now is None else now
    row = db.execute("""SELECT c.*,d.state AS call_state,d.message_id AS wire_message,
            d.epoch AS wire_epoch,d.wire_revision AS wire_revision,d.request_id AS call_request_id,
            q.state AS queue_state,q.context_id AS q_context_id,q.target_version AS q_target_version,
            q.device_id AS q_device_id,q.workspace_id AS q_workspace_id
        FROM m16_calls c JOIN call_details d USING(call_id)
        LEFT JOIN call_queue q USING(call_id)
        WHERE c.call_id=?""", (call_id,)).fetchone()
    if row is None:
        return True
    existing = db.execute("SELECT * FROM call_send_permits WHERE call_id=?", (call_id,)).fetchone()
    if existing is not None:
        if existing["revoked_at"] is not None:
            raise ContextError("send_permit_revoked", 403)
        if existing["message_id"] != message_id or existing["device_epoch"] != device_epoch:
            raise ContextError("send_permit_conflict", 409)
        if row["call_state"] not in ("dispatching", "dispatched", "acknowledged"):
            return False
        return True
    if row["queue_state"] != "active":
        raise ContextError("call_cancelled", 409)
    if (row["call_state"] != "dispatching" or row["wire_message"] != message_id
            or row["wire_epoch"] != device_epoch
            or (revision is not None and row["wire_revision"] != revision)):
        return False
    if (row["q_context_id"] != row["context_id"] or row["q_target_version"] != row["target_version"]
            or row["q_device_id"] != row["device_id"] or row["q_workspace_id"] != row["workspace_id"]):
        raise ContextError("dispatch_binding_invalid", 409)
    base_target = target_row(db, row["context_id"])
    if base_target is None or base_target["version"] != row["target_version"]:
        raise ContextError("target_changed", 409)
    ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                         (row["context_id"],)).fetchone()
    if ctx_row is None:
        raise ContextError("trusted_context_revoked", 403)
    try:
        verify_bound_context(db, ctx_row, now)
    except ContextError as exc:
        raise ContextError(exc.code, exc.status) from None
    if (ctx_row["adapter_id"] != row["adapter_id"] or ctx_row["host_user"] != row["host_user"]
            or ctx_row["host_space"] != row["host_space"] or ctx_row["conversation"] != row["conversation"]):
        raise ContextError("trusted_context_mismatch", 403)
    actor = load_principal(db, call_id)
    if actor is None:
        raise ContextError("authorization_changed", 403)
    grant_id = _grant_identity(actor)
    if (not grant_id or row["grant_id"] != grant_id
            or row["business_issuer"] != actor.issuer or row["business_subject"] != actor.subject
            or row["business_tenant"] != canonical_tenant(actor)):
        raise ContextError("authorization_changed", 403)
    device = db.execute("SELECT epoch FROM device_channels WHERE device_id=? AND revoked=0",
                        (row["device_id"],)).fetchone()
    if device is None or device["epoch"] != device_epoch:
        raise ContextError("device_disconnected", 409)
    try:
        actor.require_live()
        target = call_target(db, service, actor, base_target, row["device_id"], row["workspace_id"] or None)
        verify_tool_access(db, service, actor, target, row["tool"])
        effective = (effective_target_permissions(db, service, actor, target)
                     if target["workspace_id"] else [])
    except Refusal as exc:
        raise ContextError(exc.tool_code, 403) from None
    except (ContextError, DeviceError) as exc:
        raise ContextError(getattr(exc, "code", None) or str(exc), 403) from None
    args = load_arguments(db, call_id)
    if args is None or request_digest(row["tool"], args) != row["request_digest"]:
        raise ContextError("dispatch_binding_invalid", 409)
    if row["workspace_id"]:
        ws = db.execute("SELECT canonical_root,status FROM workspaces WHERE workspace_id=?",
                        (row["workspace_id"],)).fetchone()
        if ws is None or ws["status"] != "active":
            raise ContextError("workspace_forbidden", 403)
        shared = json.loads(target["shared_paths"] or "[]")
        descriptors = lock_descriptors(ctx_row, target, actor, row["tool"], args, shared,
                                       canonical_root=ws["canonical_root"],
                                       process_writable=("write" in effective and "exec" in effective))
        for descriptor in descriptors:
            lease = db.execute("""SELECT device_epoch,expires_at FROM workspace_write_leases
                WHERE call_id=? AND lock_key=? AND state='active'""",
                (call_id, descriptor["lock_key"])).fetchone()
            if lease is None or lease["device_epoch"] != device_epoch or lease["expires_at"] <= now:
                raise ContextError("workspace_lease_unavailable", 409)
    from . import m9
    m9.check_send_permit(db, call_id, message_id, device_epoch)
    db.execute("""INSERT INTO call_send_permits(call_id,message_id,context_id,target_version,adapter_id,
        host_user,host_space,conversation,business_issuer,business_subject,business_tenant,grant_id,
        device_id,device_epoch,workspace_id,request_digest,granted_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (call_id, message_id, row["context_id"], row["target_version"], row["adapter_id"],
         row["host_user"], row["host_space"], row["conversation"], row["business_issuer"],
         row["business_subject"], row["business_tenant"], row["grant_id"], row["device_id"],
         device_epoch, row["workspace_id"], row["request_digest"], utc()))
    return True


def mark_attempt(db, attempt_id, state, *, message_id=None, device_epoch=None, result_digest=None, error=None):
    if state not in ("sending", "sent", "receipt", "failed", "unknown", "abandoned"):
        raise SafetyError("Invalid dispatch attempt state")
    db.execute("""UPDATE dispatch_attempts SET state=?,message_id=coalesce(?,message_id),
        device_epoch=coalesce(?,device_epoch),
        sent_at=CASE WHEN ?='sent' THEN coalesce(sent_at,?) ELSE sent_at END,
        receipt_at=CASE WHEN ?='receipt' THEN coalesce(receipt_at,?) ELSE receipt_at END,
        result_digest=coalesce(?,result_digest),error=coalesce(?,error) WHERE attempt_id=?""",
        (state, message_id, device_epoch, state, utc(), state, utc(), result_digest, error, attempt_id))


def finish_latest_attempt(db, call_id, state, *, result_digest=None, error=None):
    row = db.execute("""SELECT attempt_id FROM dispatch_attempts WHERE call_id=?
        ORDER BY intent_at DESC, rowid DESC LIMIT 1""", (call_id,)).fetchone()
    if row is None:
        return
    mark_attempt(db, row["attempt_id"], state, result_digest=result_digest, error=error)


def attempts_for_call(db, call_id):
    return [dict(row) for row in db.execute("""SELECT attempt_id AS attemptId,state,message_id AS messageId,
        device_epoch AS deviceEpoch,intent_at AS intentAt,sent_at AS sentAt,receipt_at AS receiptAt,
        result_digest AS resultDigest,error FROM dispatch_attempts WHERE call_id=? ORDER BY intent_at""",
        (call_id,)).fetchall()]


def queue_limits(db, ctx, target, actor=None):
    device_id = target["device_id"]
    device_queue = db.execute("SELECT count(*) FROM call_queue WHERE device_id=? AND state='queued'", (device_id,)).fetchone()[0]
    context_queue = db.execute("SELECT count(*) FROM call_queue WHERE context_id=? AND state='queued'",
                               (ctx["context_id"],)).fetchone()[0]
    total_queue = db.execute("SELECT count(*) FROM call_queue WHERE state='queued'").fetchone()[0]
    subject_queue = workspace_queue = 0
    subject = actor or {
        "issuer": target["business_issuer"], "subject": target["business_subject"],
        "tenant": target["business_tenant"]}
    if hasattr(subject, "issuer"):
        issuer, subj, tenant = subject.issuer, subject.subject, canonical_tenant(subject)
    else:
        issuer, subj, tenant = subject["issuer"], subject["subject"], subject["tenant"]
    subject_queue = db.execute("""SELECT count(*) FROM call_queue q JOIN m16_calls c USING(call_id)
        WHERE q.state='queued' AND c.business_issuer=? AND c.business_subject=? AND c.business_tenant=?""",
        (issuer, subj, tenant)).fetchone()[0]
    if target["workspace_id"]:
        workspace_queue = db.execute("""SELECT count(*) FROM call_queue WHERE state='queued' AND workspace_id=?""",
                                     (target["workspace_id"],)).fetchone()[0]
    checks = (
        (device_queue, LIMITS["device_queue"], "device_queue", 1.0),
        (context_queue, LIMITS["context_queue"], "conversation_queue", 0.25),
        (subject_queue, LIMITS["subject_queue"], "subject_queue", 0.5),
        (workspace_queue, LIMITS["workspace_queue"], "workspace_queue", 0.5),
        (total_queue, LIMITS["server_queue"], "server_queue", 0.5),
    )
    for current, limit, resource, retry in checks:
        if current >= limit:
            raise CapacityError("capacity_exhausted", retry, resource=resource, limit=limit, current=current,
                                retryAfter=retry)


def enqueue(db, call_id, ctx, target, permission_class, *, actor=None, now=None):
    now = time.time() if now is None else now
    queue_limits(db, ctx, target, actor)
    seq = db.execute("SELECT coalesce(max(fairness_seq),0)+1 FROM call_queue").fetchone()[0]
    db.execute("""INSERT INTO call_queue(call_id,context_id,target_version,device_id,workspace_id,permission_class,
        fairness_seq,state,enqueued_at) VALUES(?,?,?,?,?,?,?,'queued',?)""",
        (call_id, ctx["context_id"], target["version"], target["device_id"], target["workspace_id"],
         permission_class, seq, now))
    return seq


def remember_arguments(db, call_id, args):
    db.execute("""INSERT INTO call_arguments(call_id,arguments,created_at) VALUES(?,?,?)
        ON CONFLICT(call_id) DO NOTHING""", (call_id, encode(args), utc()))


def load_arguments(db, call_id):
    row = db.execute("SELECT arguments FROM call_arguments WHERE call_id=?", (call_id,)).fetchone()
    return json.loads(row["arguments"]) if row else None


ACTIVE_CALL_STATES = "('queued','dispatching','dispatched','acknowledged')"
PRE_EFFECT_ERRORS = frozenset({
    "dispatch_not_sent", "authorization_revoked", "send_permit_revoked",
    "os_isolation_unavailable", "m16_capability_required", "m16_private_unavailable",
    "m16_private_copy_limited", "m16_context_invalid", "shared_boundary_conflict",
    "shared_binding_changed",
    "digest_required", "digest_mismatch", "workspace_boundary", "workspace_forbidden",
    "workspace_registration_changed", "workspace_reregistration_required",
    "workspace_root_confirmation_required", "workspace_revision_changed", "workspace_not_found",
    "invalid_path", "invalid_arguments", "invalid_cwd", "pty_unsupported", "process_unavailable",
    "process_busy", "process_session_not_found", "search_unavailable", "search_busy",
    "search_unsupported", "search_not_found", "search_expired", "search_session_lost",
    "permission_denied", "target_permission_denied", "target_principal_mismatch",
    "target_tenant_mismatch", "target_device_forbidden", "target_authorization_changed",
    "target_changed", "target_version_conflict", "authorization_changed",
    "trusted_context_revoked", "resource_forbidden", "device_revoked", "device_not_found",
    "not_found", "unsafe_parent", "wrong_type", "already_exists", "unsafe_file",
    "volume_boundary", "file_too_large", "file_changed", "permission_preservation_failed",
    "offset_out_of_range", "invalid_character_offset", "length_below_character_size",
    "directory_scan_limit", "invalid_utf8", "file_unavailable", "exclusive_rename_unsupported",
    "exchange_rename_unsupported",
    "not_text", "invalid_edit", "content_too_large", "match_count_mismatch", "diff_too_large",
    "invalid_regex", "invalid_cursor", "execution_lease_expired",
})




def active_counts(db, target, ctx, actor=None):
    # An active slot is occupied while a call can consume the device, including
    # a running process whose durable write lease outlives its start call. The
    # union is keyed by call_id so a process with several locks takes one slot,
    # and a call that is still in call_queue is never counted twice.
    slots = db.execute(f"""WITH active_slots AS (
            SELECT q.call_id,q.permission_class,q.context_id,q.device_id,q.workspace_id,
                   coalesce(c.business_issuer,'') AS business_issuer,
                   coalesce(c.business_subject,'') AS business_subject,
                   coalesce(c.business_tenant,'') AS business_tenant
            FROM call_queue q JOIN call_details d USING(call_id)
            LEFT JOIN m16_calls c USING(call_id)
            WHERE q.state='active' AND d.state IN {ACTIVE_CALL_STATES}
            UNION
            SELECT l.call_id,c.permission_class,l.context_id,l.device_id,l.workspace_id,
                   c.business_issuer,c.business_subject,c.business_tenant
            FROM workspace_write_leases l JOIN m16_calls c USING(call_id)
            JOIN call_queue q USING(call_id)
            WHERE l.state IN ('active','quarantine','unknown') AND q.state!='active')
        SELECT * FROM active_slots""").fetchall()
    device_slots = [row for row in slots if row["device_id"] == target["device_id"]]
    counts = {}
    for row in device_slots:
        counts[row["permission_class"]] = counts.get(row["permission_class"], 0) + 1
    summary = {"device_total": len(device_slots), "device_classes": counts,
               "context": sum(1 for row in slots if row["context_id"] == ctx["context_id"]),
               "server": len(slots), "subject": 0, "workspace": 0,
               "workspace_id": target["workspace_id"]}
    subject = actor or {"issuer": target["business_issuer"], "subject": target["business_subject"],
                        "tenant": target["business_tenant"]}
    if hasattr(subject, "issuer"):
        issuer, subj, tenant = subject.issuer, subject.subject, canonical_tenant(subject)
    else:
        issuer, subj, tenant = subject["issuer"], subject["subject"], subject["tenant"]
    summary["subject"] = sum(1 for row in slots if row["business_issuer"] == issuer
                             and row["business_subject"] == subj and row["business_tenant"] == tenant)
    if target["workspace_id"]:
        summary["workspace"] = sum(1 for row in slots if row["workspace_id"] == target["workspace_id"])
    return summary


PROCESS_CONTROL_TOOLS = ("list_sessions", "list_processes", "read_process_output",
                         "interact_with_process", "kill_process")


def capacity_allows(summary, permission_class, tool=None):
    counts = summary["device_classes"]
    control = permission_class == "process" and tool in PROCESS_CONTROL_TOOLS
    if summary["device_total"] >= LIMITS["device_active"]:
        return False, "device_active"
    if summary["server"] >= LIMITS["server_active"]:
        return False, "server_active"
    if control:
        # Monitoring and cancelling an already-running process must stay possible
        # when the process's own durable lease fills the process/conversation quota.
        return True, None
    if summary["context"] >= LIMITS["context_active"]:
        return False, "conversation_active"
    if summary["subject"] >= LIMITS["subject_active"]:
        return False, "subject_active"
    if summary["workspace_id"] and summary["workspace"] >= LIMITS["workspace_active"]:
        return False, "workspace_active"
    if permission_class in READ_CLASSES:
        if permission_class == "search" and counts.get("search", 0) >= LIMITS["device_search_active"]:
            return False, "device_search_active"
        total = sum(counts.get(name, 0) for name in READ_CLASSES)
        if total >= LIMITS["device_read_active"]:
            return False, "device_read_active"
    elif permission_class == "write":
        if counts.get("write", 0) >= LIMITS["device_write_active"]:
            return False, "device_write_active"
    elif permission_class == "process":
        if counts.get("process", 0) >= LIMITS["device_process_active"]:
            return False, "device_process_active"
    return True, None


def fairness_order(db):
    return db.execute("""SELECT q.* FROM call_queue q LEFT JOIN m16_calls c ON c.call_id=q.call_id
        WHERE q.state='queued'
        ORDER BY
          coalesce((SELECT max(a.started_at) FROM call_queue a
                    WHERE a.context_id=q.context_id AND a.started_at IS NOT NULL),0) ASC,
          coalesce((SELECT max(a.started_at) FROM call_queue a JOIN m16_calls b USING(call_id)
                    WHERE b.business_issuer=c.business_issuer AND b.business_subject=c.business_subject
                      AND b.business_tenant=c.business_tenant AND a.started_at IS NOT NULL),0) ASC,
          coalesce((SELECT max(a.started_at) FROM call_queue a
                    WHERE a.workspace_id=q.workspace_id AND a.started_at IS NOT NULL),0) ASC,
          q.fairness_seq ASC""").fetchall()


def queue_position(db, call_id):
    rows = fairness_order(db)
    queued = [r["call_id"] for r in rows if r["call_id"] == call_id]
    if not queued:
        return 0
    return [r["call_id"] for r in rows].index(call_id) + 1


def held_leases(db, workspace_id):
    return db.execute("""SELECT * FROM workspace_write_leases WHERE workspace_id=?
        AND state IN ('active','quarantine','unknown')""", (workspace_id,)).fetchall()


def paths_overlap(left, right):
    return (left == right or left.startswith(right + "/") or right.startswith(left + "/")
            or path_policy.alias_overlap(left, right))


def lease_conflict(db, target, lock_key, shared_target, path, *, physical_scope=None, exclude_call_id=None):
    if shared_target is None:
        rows = db.execute("""SELECT * FROM workspace_write_leases WHERE lock_key=?
            AND state IN ('active','quarantine','unknown')""", (lock_key,)).fetchall()
    else:
        rows = list(db.execute("""SELECT * FROM workspace_write_leases WHERE device_id=?
            AND shared_target IS NOT NULL AND state IN ('active','quarantine','unknown')
            AND (lock_key LIKE ? OR workspace_id=?)""",
            (target["device_id"], f"shared:{physical_scope}:%" if physical_scope else "shared:%",
             target["workspace_id"])).fetchall())
        # Rows created before the physical-scope key carry their original
        # workspace id. Resolve that workspace's physical root so an upgraded
        # lock still blocks the same real target and never blocks another root.
        for row in db.execute("""SELECT l.*,w.canonical_root AS lease_canonical_root
            FROM workspace_write_leases l LEFT JOIN workspaces w ON w.workspace_id=l.workspace_id
            WHERE l.device_id=? AND l.shared_target IS NOT NULL
            AND l.state IN ('active','quarantine','unknown')""", (target["device_id"],)).fetchall():
            if any(row["lease_id"] == seen["lease_id"] for seen in rows):
                continue
            if row["workspace_id"] == target["workspace_id"]:
                rows.append(row)
                continue
            if not physical_scope or not row["lease_canonical_root"]:
                continue
            if _physical_scope(row["device_id"], row["lease_canonical_root"]) == physical_scope:
                rows.append(row)
    for row in rows:
        if exclude_call_id is not None and row["call_id"] == exclude_call_id:
            continue
        if row["lock_key"] == lock_key:
            return row
        if shared_target and row["shared_target"] and paths_overlap(shared_target, row["shared_target"]):
            return row
    return None


def acquire_leases_for_call(db, call_id, ctx, target, descriptors, device_epoch, *, ttl=30.0, now=None):
    """Atomically acquire every lock for one call, or none of them.

    An existing row for this call is reusable only while it is still active.
    Quarantined or unknown obligations block the call; they are never replayed
    or silently replaced.
    """
    now = time.time() if now is None else now
    if not descriptors:
        return {"acquired": [], "conflict": None}
    ordered = sorted(descriptors, key=lambda item: item["lock_key"])
    existing = {}
    for descriptor in ordered:
        row = db.execute("""SELECT * FROM workspace_write_leases WHERE call_id=? AND lock_key=?
            AND state IN ('active','quarantine','unknown')""", (call_id, descriptor["lock_key"])).fetchone()
        if row is None:
            continue
        if row["state"] != "active":
            return {"acquired": [], "conflict": row}
        existing[descriptor["lock_key"]] = row
    acquired = list(existing.values())
    missing = [item for item in ordered if item["lock_key"] not in existing]
    for descriptor in missing:
        conflict = lease_conflict(db, target, descriptor["lock_key"], descriptor["shared_target"],
                                  descriptor["path"], physical_scope=descriptor.get("physical_scope"),
                                  exclude_call_id=call_id)
        if conflict is not None:
            return {"acquired": [], "conflict": conflict}
    stamp = utc()
    for descriptor in missing:
        if existing:
            db.execute("""UPDATE workspace_write_leases SET heartbeat_at=?,expires_at=?
                WHERE call_id=? AND state='active'""", (stamp, now + ttl, call_id))
        epoch = db.execute("""SELECT coalesce(max(lease_epoch),0)+1 FROM workspace_write_leases
            WHERE workspace_id=?""", (target["workspace_id"],)).fetchone()[0]
        lease_id = uuid.uuid4().hex
        owner = f"{ctx['adapter_id']}:{ctx['host_user']}:{ctx['host_space']}:{ctx['conversation']}"
        db.execute("""INSERT INTO workspace_write_leases(lease_id,lock_key,shared_target,device_id,workspace_id,
            context_id,call_id,owner,device_epoch,lease_epoch,state,acquired_at,heartbeat_at,expires_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,'active',?,?,?)""",
            (lease_id, descriptor["lock_key"], descriptor["shared_target"], target["device_id"],
             target["workspace_id"], ctx["context_id"], call_id, owner, device_epoch, epoch, stamp, stamp, now + ttl))
        acquired.append(db.execute("SELECT * FROM workspace_write_leases WHERE lease_id=?", (lease_id,)).fetchone())
    if existing and not missing:
        db.execute("""UPDATE workspace_write_leases SET heartbeat_at=?,expires_at=?
            WHERE call_id=? AND state='active'""", (stamp, now + ttl, call_id))
        acquired = db.execute("""SELECT * FROM workspace_write_leases WHERE call_id=?
            AND state='active' ORDER BY acquired_at""", (call_id,)).fetchall()
    return {"acquired": acquired, "conflict": None}


def acquire_lease(db, call_id, ctx, target, lock_key, shared_target, path, device_epoch, *, ttl=30.0, now=None):
    result = acquire_leases_for_call(db, call_id, ctx, target,
                                     [{"lock_key": lock_key, "shared_target": shared_target, "path": path}],
                                     device_epoch, ttl=ttl, now=now)
    if result["acquired"]:
        return result["acquired"][0], True
    return result["conflict"], False


def _lease_authority(db, service, call_id, now):
    """Revalidate the full M16 authority chain for one active lease."""
    from .oauth import Refusal
    row = db.execute("""SELECT l.lease_id,l.call_id AS call_id,l.context_id AS lease_context,l.device_id AS lease_device,
            l.device_epoch AS lease_device_epoch,l.workspace_id AS lease_workspace,l.expires_at,
            c.context_id AS call_context,c.target_version,c.grant_id AS call_grant_id,c.tool,
            c.workspace_id AS call_workspace,c.device_id AS call_device,c.adapter_id AS call_adapter,
            c.host_user AS call_user,c.host_space AS call_space,c.conversation AS call_conversation,
            d.state AS call_state,q.state AS queue_state
        FROM workspace_write_leases l
        LEFT JOIN m16_calls c ON c.call_id=l.call_id
        JOIN call_details d ON d.call_id=l.call_id
        LEFT JOIN call_queue q ON q.call_id=l.call_id
        WHERE l.call_id=?""", (call_id,)).fetchone()
    if (row is None or row["call_context"] is None
            or row["lease_context"] != row["call_context"]
            or row["lease_device"] != row["call_device"]
            or row["lease_workspace"] != row["call_workspace"]):
        return "dispatch_binding_invalid", row
    if row["call_state"] in ("failed", "reconciling", "unknown"):
        return "call_not_renewable", row
    if row["call_state"] == "succeeded" and row["tool"] != "start_process":
        return "call_terminal", row
    if row["call_state"] not in ("queued", "dispatching", "dispatched", "acknowledged", "succeeded"):
        return "call_not_renewable", row
    ctx_row = db.execute("SELECT * FROM trusted_contexts WHERE context_id=?",
                         (row["call_context"],)).fetchone()
    if ctx_row is None:
        return "trusted_context_revoked", row
    try:
        verify_bound_context(db, ctx_row, now)
    except ContextError as exc:
        return exc.code, row
    if (ctx_row["adapter_id"] != row["call_adapter"] or ctx_row["host_user"] != row["call_user"]
            or ctx_row["host_space"] != row["call_space"]
            or ctx_row["conversation"] != row["call_conversation"]):
        return "trusted_context_mismatch", row
    base_target = target_row(db, row["call_context"])
    if base_target is None or base_target["version"] != row["target_version"]:
        return "target_changed", row
    actor = load_principal(db, call_id)
    if actor is None:
        return "authorization_changed", row
    try:
        actor.require_live()
    except Refusal as exc:
        return exc.tool_code, row
    grant_id = _grant_identity(actor)
    if not grant_id or row["call_grant_id"] != grant_id:
        return "authorization_changed", row
    try:
        target = call_target(db, service, actor, base_target, row["call_device"], row["call_workspace"] or None)
        verify_tool_access(db, service, actor, target, row["tool"])
    except (ContextError, DeviceError) as exc:
        return getattr(exc, "code", None) or str(exc), row
    if row["expires_at"] <= now:
        return "lease_expired", row
    return "ok", row


def _stop_or_skip_lease(db, row, reason):
    """Cancel an unsent call on lost authority; never rewrite a permitted send."""
    if row is None:
        return False
    call_id = row["call_id"]
    if db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (call_id,)).fetchone() is not None:
        return False
    if row["call_state"] not in ("queued", "dispatching"):
        return False
    queue_state = row["queue_state"] if row["queue_state"] in ("cancelled", "revoked", "failed") else "cancelled"
    return fail_unsent(db, call_id, reason, queue_state=queue_state, prepared_error="dispatch_not_sent")


def active_grant_ids_for_device(db, device_id, device_epoch):
    return [row[0] for row in db.execute("""SELECT DISTINCT c.grant_id FROM workspace_write_leases l
        JOIN m16_calls c USING(call_id)
        WHERE l.device_id=? AND l.device_epoch=? AND l.state='active'""",
        (device_id, device_epoch)).fetchall()]


def active_grant_ids_for_call(db, call_id):
    return [row[0] for row in db.execute("""SELECT DISTINCT c.grant_id FROM workspace_write_leases l
        JOIN m16_calls c USING(call_id)
        WHERE l.call_id=? AND l.state='active'""", (call_id,)).fetchall()]


def active_grant_ids_for_online(db, online):
    ids = []
    for device_id, device_epoch in online.items():
        ids.extend(active_grant_ids_for_device(db, device_id, device_epoch))
    return sorted(set(ids))


def check_grant_verdicts(service, grant_ids):
    """Query issuer grant status outside any SQLite write transaction."""
    verdicts = {}
    for grant_id in grant_ids:
        if not grant_id:
            verdicts[grant_id] = False
        elif service.oauth is None:
            verdicts[grant_id] = True
        else:
            try:
                verdicts[grant_id] = service.oauth.grant_status(grant_id) is True
            except Exception:
                verdicts[grant_id] = None
    return verdicts


def renew_leases_for_call(db, service, call_id, *, grant_verdicts=None, ttl=30.0, now=None):
    now = time.time() if now is None else now
    status, row = _lease_authority(db, service, call_id, now)
    if status != "ok":
        _stop_or_skip_lease(db, row, status)
        return 0
    if service.oauth is not None:
        # A caller must supply a fresh issuer verdict obtained outside this
        # write transaction. A missing or unavailable verdict never extends a
        # lease; an explicit revocation closes an unsent call.
        verdict = (grant_verdicts or {}).get(row["call_grant_id"])
        if verdict is False:
            _stop_or_skip_lease(db, row, "authorization_revoked")
            return 0
        if verdict is not True:
            return 0
    updated = db.execute("""UPDATE workspace_write_leases SET heartbeat_at=?,expires_at=?
        WHERE call_id=? AND state='active'""", (utc(), now + ttl, call_id))
    return updated.rowcount


def renew_leases_for_online(db, service, online, *, grant_verdicts, ttl=30.0, now=None):
    """Renew active leases only after OAuth, context, target and epoch revalidation."""
    now = time.time() if now is None else now
    stamp = utc()
    renewed = 0
    rows = db.execute("""SELECT l.lease_id,l.call_id,l.device_id,l.device_epoch,c.grant_id
        FROM workspace_write_leases l JOIN m16_calls c USING(call_id)
        WHERE l.state='active'""").fetchall()
    for lease in rows:
        if online.get(lease["device_id"]) != lease["device_epoch"]:
            continue
        status, row = _lease_authority(db, service, lease["call_id"], now)
        if status != "ok":
            _stop_or_skip_lease(db, row, status)
            continue
        verdict = True if service.oauth is None else (grant_verdicts or {}).get(lease["grant_id"])
        if verdict is False:
            _stop_or_skip_lease(db, row, "authorization_revoked")
            continue
        if verdict is not True:
            continue
        updated = db.execute("""UPDATE workspace_write_leases SET heartbeat_at=?,expires_at=?
            WHERE lease_id=? AND call_id=? AND state='active'""",
            (stamp, now + ttl, lease["lease_id"], lease["call_id"]))
        renewed += updated.rowcount
    return renewed


def renew_lease(db, service, lease_id, call_id, *, grant_verdicts=None, ttl=30.0, now=None):
    now = time.time() if now is None else now
    status, row = _lease_authority(db, service, call_id, now)
    if status != "ok":
        _stop_or_skip_lease(db, row, status)
        return False
    if service.oauth is not None:
        verdict = (grant_verdicts or {}).get(row["call_grant_id"])
        if verdict is False:
            _stop_or_skip_lease(db, row, "authorization_revoked")
        if verdict is not True:
            return False
    updated = db.execute("""UPDATE workspace_write_leases SET heartbeat_at=?,expires_at=?
        WHERE lease_id=? AND call_id=? AND state='active'""", (utc(), now + ttl, lease_id, call_id))
    return updated.rowcount == 1


def renew_device_leases(db, service, device_id, device_epoch, *, grant_verdicts=None, ttl=30.0, now=None):
    """Synchronous fallback: revalidate OAuth and the full local authority chain."""
    now = time.time() if now is None else now
    if grant_verdicts is None:
        grant_verdicts = check_grant_verdicts(service, active_grant_ids_for_device(db, device_id, device_epoch))
    return renew_leases_for_online(db, service, {device_id: device_epoch}, grant_verdicts=grant_verdicts,
                                   ttl=ttl, now=now)


def quarantine_device_leases(db, device_id, device_epoch, reason="device_disconnected"):
    """A lost owner is never treated as a free lock. Reconciliation decides."""
    updated = db.execute("""UPDATE workspace_write_leases SET state='quarantine'
        WHERE device_id=? AND device_epoch<=? AND state='active'""", (device_id, device_epoch))
    return updated.rowcount


def release_leases_for_call(db, call_id, reason="completed"):
    stamp = utc()
    db.execute("""UPDATE workspace_write_leases SET state='released',released_at=?,release_reason=?
        WHERE call_id=? AND state IN ('active','quarantine','unknown')""", (stamp, reason, call_id))


def quarantine_leases_for_call(db, call_id, reason="owner_disconnected"):
    db.execute("""UPDATE workspace_write_leases SET state='unknown'
        WHERE call_id=? AND state='active'""", (call_id,))


def lease_view(db, workspace_id):
    leases = []
    workspace_queued = db.execute("""SELECT call_id FROM call_queue WHERE workspace_id=?
        AND state='queued' ORDER BY fairness_seq""", (workspace_id,)).fetchall()
    rank = {row["call_id"]: index + 1 for index, row in enumerate(workspace_queued)}
    for row in db.execute("""SELECT * FROM workspace_write_leases WHERE workspace_id=?
        AND state IN ('active','quarantine','unknown') ORDER BY acquired_at""", (workspace_id,)).fetchall():
        lock_prefix = None
        if row["lock_key"].startswith("shared:"):
            prefix_parts = row["lock_key"].split(":", 2)
            if len(prefix_parts) == 3:
                lock_prefix = f"{prefix_parts[0]}:{prefix_parts[1]}:"
        if lock_prefix is None:
            waiters = db.execute("""SELECT q.call_id,q.permission_class,q.enqueued_at,q.blocked_on,
                q.fairness_seq FROM call_queue q WHERE q.state='queued' AND q.blocked_on=?
                ORDER BY q.fairness_seq""", (row["lock_key"],)).fetchall()
        else:
            waiters = db.execute("""SELECT q.call_id,q.permission_class,q.enqueued_at,q.blocked_on,
                q.fairness_seq FROM call_queue q WHERE q.state='queued' AND (q.blocked_on=? OR q.blocked_on LIKE ?)
                ORDER BY q.fairness_seq""", (row["lock_key"], lock_prefix + "%")).fetchall()
        waiters = [dict(w) for w in waiters if w["blocked_on"] == row["lock_key"] or
                   (lock_prefix is not None and row["shared_target"] and w["blocked_on"]
                    and w["blocked_on"].startswith(lock_prefix)
                    and paths_overlap(row["shared_target"], w["blocked_on"].split(":", 2)[2]))]
        waiting = [{"callId": w["call_id"], "permissionClass": w["permission_class"],
                    "enqueuedAt": w["enqueued_at"],
                    "blockedOn": w["blocked_on"], "fairnessSeq": w["fairness_seq"],
                    "queuePosition": rank.get(w["call_id"], 0)} for w in waiters]
        leases.append({"lockKey": row["lock_key"], "sharedTarget": row["shared_target"],
                       "path": row["shared_target"],
                       "ownerLabel": owner_label(row["owner"]), "callId": row["call_id"],
                       "deviceId": row["device_id"], "workspaceId": row["workspace_id"],
                       "deviceEpoch": row["device_epoch"], "leaseEpoch": row["lease_epoch"],
                       "state": row["state"], "acquiredAt": row["acquired_at"], "heartbeatAt": row["heartbeat_at"],
                       "renewedAt": row["heartbeat_at"],
                       "expiresAt": row["expires_at"], "expired": row["expires_at"] <= time.time(),
                       "releasedAt": row["released_at"], "releaseReason": row["release_reason"],
                       "waiters": waiting})
    counts = {"active": db.execute("SELECT count(*) FROM call_queue WHERE workspace_id=? AND state='active'",
                                   (workspace_id,)).fetchone()[0],
              "queued": db.execute("SELECT count(*) FROM call_queue WHERE workspace_id=? AND state='queued'",
                                   (workspace_id,)).fetchone()[0],
              "heldLocks": len(leases)}
    return {"workspaceId": workspace_id, "leases": leases, "limits": LIMITS, "counts": counts, "observedAt": utc()}


def _process_final_detail(db, call_id):
    row = db.execute("""SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq)
        WHERE e.call_id=? AND e.type='process_final' ORDER BY e.seq DESC LIMIT 1""", (call_id,)).fetchone()
    if row is None:
        return None
    try:
        value = json.loads(row["detail"])
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _process_lease_disposition(db, row):
    try:
        initial = json.loads(row["call_result"]) if row["call_result"] else {}
    except (ValueError, TypeError):
        return "unknown", None
    final = _process_final_detail(db, row["call_id"])
    if final is not None:
        state, gone = final.get("process_state"), final.get("group_gone")
        if state == "cleanup_unconfirmed" or gone is not True:
            return "unknown", None
        return "release", "process_final"
    if initial.get("process_state") != "running":
        return "release", "process_exited"
    return "hold", None


def reconcile_leases(db, now=None, *, restart=False):
    """Never steal a held lock. Clean only calls proven unsent or terminal.

    A running process keeps its private lease until a terminal process_final
    observation or a drained previous device session proves cleanup.
    """
    from . import calls
    now = time.time() if now is None else now
    stamp = utc()
    rows = db.execute("""SELECT l.*,d.state AS call_state,d.message_id,d.error AS call_error,
        d.workspace_revision,
        d.permission,d.tool,d.result AS call_result,q.state AS queue_state,q.error AS queue_error,
        EXISTS(SELECT 1 FROM m16_calls mc WHERE mc.call_id=l.call_id) AS is_m16,
        (SELECT epoch FROM device_leases dl WHERE dl.device_id=l.device_id AND dl.ended_at IS NULL) AS current_epoch,
        (SELECT drained FROM session_drains sd WHERE sd.device_id=l.device_id AND sd.epoch=l.device_epoch) AS drained,
        (SELECT proof FROM workspace_drains wd WHERE wd.workspace_id=l.workspace_id
            AND wd.generation=d.workspace_revision AND wd.device_id=l.device_id
            AND wd.epoch=l.device_epoch) AS workspace_drained
        FROM workspace_write_leases l JOIN call_details d USING(call_id)
        LEFT JOIN call_queue q USING(call_id)
        WHERE l.state IN ('active','quarantine','unknown')""").fetchall()
    for row in rows:
        def release(reason):
            db.execute("""UPDATE workspace_write_leases SET state='released',released_at=?,release_reason=?
                WHERE lease_id=?""", (stamp, reason, row["lease_id"]))

        def mark_unknown():
            if row["state"] in ("active", "quarantine"):
                db.execute("UPDATE workspace_write_leases SET state='unknown' WHERE lease_id=?", (row["lease_id"],))

        permit = db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (row["call_id"],)).fetchone()
        dispatched = (permit is not None) if row["is_m16"] else (row["message_id"] is not None)
        if row["call_state"] == "succeeded":
            if row["tool"] == "start_process":
                action, reason = _process_lease_disposition(db, row)
                if action == "release":
                    release(reason)
                elif action == "unknown":
                    mark_unknown()
                elif action == "hold":
                    # A running process keeps its lock only while the owning
                    # device epoch is live. A disconnected owner becomes a
                    # quarantine obligation; only M14 drain proves it safe to
                    # release. Never steal or silently clear an active lock.
                    if row["workspace_drained"] is not None:
                        # A confirmed workspace forget/drain proves every
                        # process in that workspace generation stopped and
                        # its group is gone, even after the grant was revoked
                        # (where late process_final metadata is refused).
                        release("workspace_drained")
                    elif row["current_epoch"] == row["device_epoch"]:
                        continue
                    elif row["drained"] == 1:
                        release("drained_after_reconnect")
                    elif row["state"] == "active":
                        db.execute("UPDATE workspace_write_leases SET state='quarantine' WHERE lease_id=?",
                                   (row["lease_id"],))
            else:
                release("call_succeeded")
        elif row["call_state"] == "failed":
            if not dispatched:
                release("never_dispatched")
            elif row["call_error"] in PRE_EFFECT_ERRORS:
                release("refused_before_effect")
            else:
                # A dispatched call failed without a proof that no effect
                # occurred (including publication_unconfirmed). Retain the
                # unknown obligation; never release or replay it.
                mark_unknown()
        elif row["call_state"] in ("reconciling", "unknown"):
            mark_unknown()
        elif row["call_state"] == "queued" and not dispatched:
            if row["queue_state"] == "active" and not restart:
                # Claimed and about to send under a live dispatcher. The lease
                # was acquired before the queue row became active.
                continue
            if row["queue_state"] in ("cancelled", "revoked", "failed"):
                release(row["queue_error"] or "call_cancelled")
            elif row["queue_state"] == "queued" or (row["queue_state"] == "active" and restart):
                release("never_dispatched")
        elif row["call_state"] in ("dispatching", "dispatched", "acknowledged"):
            if row["queue_state"] == "active" and not restart:
                # An in-flight live dispatch keeps its lease active. Its own
                # receipt path or dispatcher error decides the disposition.
                continue
            if not dispatched and restart:
                release("never_dispatched_restart")
            elif not dispatched and row["is_m16"]:
                # No permit means no transport write was authorized. A vanished
                # dispatcher cannot have sent the payload; close it safely.
                release("never_dispatched")
                if row["call_state"] == "dispatching" and row["queue_state"] == "active":
                    fail_unsent(db, row["call_id"], "dispatcher_lost_before_send",
                                queue_state="failed", prepared_error="dispatch_not_sent")
            else:
                # A lost dispatcher/connection proves cleanup of the owner,
                # not the absence of a side effect. Keep the obligation.
                mark_unknown()
        else:
            mark_unknown()
    if restart:
        # A claimed slot whose dispatch never produced a message ID is safe to
        # requeue: no agent notification exists. Everything already sent is not.
        db.execute("""UPDATE call_queue SET state='queued',started_at=NULL,blocked_on='restart_requeue'
            WHERE state='active' AND call_id IN (
                SELECT call_id FROM call_details WHERE state='queued' AND message_id IS NULL)""")
        db.execute("""UPDATE call_queue SET state='queued',started_at=NULL,blocked_on='restart_requeue'
            WHERE state='active' AND call_id IN (
                SELECT d.call_id FROM call_details d JOIN m16_calls m USING(call_id)
                WHERE d.state='dispatching' AND NOT EXISTS (
                    SELECT 1 FROM call_send_permits p WHERE p.call_id=d.call_id))""")
        db.execute("""UPDATE call_details SET state='queued',message_id=NULL,epoch=NULL,wire_revision=NULL,error=NULL
            WHERE state='dispatching' AND call_id IN (SELECT call_id FROM m16_calls)
            AND NOT EXISTS (SELECT 1 FROM call_send_permits p WHERE p.call_id=call_details.call_id)
            AND EXISTS (SELECT 1 FROM call_queue q WHERE q.call_id=call_details.call_id AND q.state='queued')""")
        db.execute("""UPDATE call_queue SET state='finished',finished_at=?,blocked_on=NULL
            WHERE call_id IN (SELECT call_id FROM call_details WHERE state='succeeded')""", (now,))
        db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,
            error=coalesce((SELECT error FROM call_details d WHERE d.call_id=call_queue.call_id),'restart_call_failed')
            WHERE call_id IN (SELECT call_id FROM call_details WHERE state='failed')""", (now,))
        db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,
            error='restart_dispatch_uncertain'
            WHERE state='active'""", (now,))
        db.execute("""UPDATE dispatch_attempts SET state='abandoned',error='requeued_before_send'
            WHERE state IN ('intent','sending') AND call_id IN (
                SELECT call_id FROM call_details WHERE state='queued')""")
        db.execute("""UPDATE dispatch_attempts SET state='unknown',error='restart_during_dispatch'
            WHERE state IN ('intent','sending','sent') AND call_id IN (
                SELECT call_id FROM call_details WHERE message_id IS NOT NULL
                AND state NOT IN ('succeeded','failed'))""")


def after_call_transition(db, call_id, state, *, error=None, result=None, tool=None):
    """Keep the bounded queue and write leases consistent with durable call state."""
    now = time.time()
    if state == "succeeded":
        db.execute("""UPDATE call_queue SET state='finished',finished_at=?,blocked_on=NULL,error=NULL
            WHERE call_id=? AND state IN ('active','queued','failed')""", (now, call_id))
        if tool == "start_process":
            mark_side_effect(db, call_id, "sent")
            running = isinstance(result, dict) and result.get("process_state") == "running"
            if running:
                # The private copy stays leased for the lifetime of the process.
                return
        release_leases_for_call(db, call_id, "call_succeeded")
        if tool in WRITE_TOOLS and isinstance(result, dict) and result.get("afterSha256") and not result.get("code"):
            mark_side_effect(db, call_id, "confirmed", target_before=result.get("beforeSha256"),
                             target_after=result.get("afterSha256"))
    elif state == "failed":
        if error == "publication_unconfirmed":
            db.execute("UPDATE workspace_write_leases SET state='unknown' WHERE call_id=? AND state IN ('active','quarantine')",
                       (call_id,))
            mark_side_effect(db, call_id, "unknown")
        elif error == "dispatch_not_sent":
            release_leases_for_call(db, call_id, "never_dispatched")
        else:
            row = db.execute("SELECT message_id FROM call_details WHERE call_id=?", (call_id,)).fetchone()
            is_m16 = db.execute("SELECT 1 FROM m16_calls WHERE call_id=?", (call_id,)).fetchone() is not None
            permit = db.execute("SELECT 1 FROM call_send_permits WHERE call_id=?", (call_id,)).fetchone() is not None
            sent = permit if is_m16 else (row is not None and row["message_id"] is not None)
            if sent and error not in PRE_EFFECT_ERRORS:
                db.execute("UPDATE workspace_write_leases SET state='unknown' WHERE call_id=? AND state IN ('active','quarantine')",
                           (call_id,))
                if tool not in WRITE_TOOLS:
                    mark_side_effect(db, call_id, "unknown")
            else:
                release_leases_for_call(db, call_id, "refused_before_effect" if sent else "never_dispatched")
        db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,error=?
            WHERE call_id=? AND state IN ('active','queued')""", (now, error or "call_failed", call_id))
    elif state in ("reconciling", "unknown"):
        db.execute("UPDATE workspace_write_leases SET state='unknown' WHERE call_id=? AND state IN ('active','quarantine')",
                   (call_id,))
        mark_side_effect(db, call_id, "unknown")
        db.execute("""UPDATE call_queue SET state='failed',finished_at=?,blocked_on=NULL,error=?
            WHERE call_id=? AND state IN ('active','queued')""", (now, error or state, call_id))


def on_device_revoked(db, device_id):
    """Release never-sent leases and keep possible in-flight side effects unknown."""
    from . import calls
    db.execute("""UPDATE workspace_write_leases SET state='quarantine'
        WHERE device_id=? AND state='active'""", (device_id,))
    rows = db.execute("""SELECT q.call_id,d.state AS call_state,d.message_id,
        EXISTS (SELECT 1 FROM m16_calls m WHERE m.call_id=q.call_id) AS is_m16
        FROM call_queue q
        JOIN call_details d USING(call_id) WHERE q.device_id=? AND q.state IN ('queued','active')
        AND NOT EXISTS (SELECT 1 FROM call_send_permits p WHERE p.call_id=q.call_id)
        AND (d.message_id IS NULL OR EXISTS (SELECT 1 FROM m16_calls m WHERE m.call_id=q.call_id))""",
        (device_id,)).fetchall()
    for row in rows:
        if row["is_m16"]:
            fail_unsent(db, row["call_id"], "device_revoked", queue_state="revoked",
                        prepared_error="dispatch_not_sent")
        else:
            db.execute("""UPDATE call_queue SET state='revoked',finished_at=?,blocked_on=NULL,error='device_revoked'
                WHERE call_id=?""", (time.time(), row["call_id"]))
            calls.transition(db, row["call_id"], "failed", error="dispatch_not_sent")
    reconcile_leases(db, restart=False)


def side_effect_intent(db, call_id, tool, args, target_version=None, target_path=None):
    if tool not in WRITE_TOOLS and tool not in ("start_process", "interact_with_process", "kill_process"):
        return
    intent = {"tool": tool, "arguments": args, "targetVersion": target_version, "targetPath": target_path}
    digest_value = sha256_hex(encode(intent))
    db.execute("""INSERT INTO call_side_effects(call_id,intent,intent_digest,receipt_state,updated_at)
        VALUES(?,?,?,'intent',?) ON CONFLICT(call_id) DO NOTHING""",
        (call_id, encode(intent), digest_value, utc()))


def mark_side_effect(db, call_id, state, *, target_before=None, target_after=None):
    if state not in ("intent", "sent", "confirmed", "unknown"):
        raise SafetyError("Invalid side effect state")
    db.execute("""UPDATE call_side_effects SET receipt_state=?,target_before=coalesce(?,target_before),
        target_after=coalesce(?,target_after),updated_at=? WHERE call_id=?""",
        (state, target_before, target_after, utc(), call_id))


def call_metadata(db, call_id):
    row = db.execute("""SELECT c.*,q.state AS queue_state,q.fairness_seq,q.enqueued_at,q.started_at,
        q.finished_at,q.blocked_on,q.error AS queue_error,q.retry_after,
        (SELECT count(*) FROM call_queue q2 WHERE q2.state='queued' AND q2.fairness_seq<=q.fairness_seq) AS queue_ahead
        FROM m16_calls c LEFT JOIN call_queue q USING(call_id) WHERE c.call_id=?""", (call_id,)).fetchone()
    if row is None:
        return None
    data = {"contextId": row["context_id"], "targetVersion": row["target_version"],
            "hostUser": row["host_user"], "hostSpace": row["host_space"], "conversation": row["conversation"],
            "businessIssuer": row["business_issuer"], "businessSubject": row["business_subject"],
            "businessTenant": row["business_tenant"], "permissionClass": row["permission_class"],
            "sharedTarget": row["shared_target"], "privateNamespace": row["private_namespace"],
            "idempotencyKey": row["idempotency_key"]}
    if row["queue_state"] is not None:
        data["queue"] = {"state": row["queue_state"], "enqueuedAt": row["enqueued_at"],
                         "startedAt": row["started_at"], "finishedAt": row["finished_at"],
                         "blockedOn": row["blocked_on"], "error": row["queue_error"],
                         "retryAfter": row["retry_after"], "fairnessSeq": row["fairness_seq"]}
        if row["queue_state"] == "queued":
            data["queue"]["position"] = queue_position(db, call_id)
            data["queue"]["ahead"] = max(0, data["queue"]["position"] - 1)
    return data


def context_visible_call(db, ctx, target, call_id):
    if not target:
        return False
    row = db.execute("""SELECT c.* FROM m16_calls c JOIN call_details d USING(call_id)
        WHERE c.call_id=? AND c.context_id=? AND c.target_version=?
        AND c.adapter_id=? AND c.host_user=? AND c.host_space=? AND c.conversation=?
        AND c.business_issuer=? AND c.business_subject=? AND c.business_tenant=?
        AND c.device_id=? AND c.workspace_id IS ?""",
        (call_id, ctx["context_id"], target["version"], ctx["adapter_id"], ctx["host_user"], ctx["host_space"],
         ctx["conversation"], target["business_issuer"], target["business_subject"], target["business_tenant"],
         target["device_id"], target["workspace_id"])).fetchone()
    return row is not None


def context_filter_sql(ctx, target):
    return ("""EXISTS (SELECT 1 FROM m16_calls mc WHERE mc.call_id=c.call_id AND mc.context_id=?
        AND mc.target_version=? AND mc.adapter_id=? AND mc.host_user=? AND mc.host_space=? AND mc.conversation=?
        AND mc.business_issuer=? AND mc.business_subject=? AND mc.business_tenant=?)""",
            (ctx["context_id"], target["version"], ctx["adapter_id"], ctx["host_user"], ctx["host_space"],
             ctx["conversation"], target["business_issuer"], target["business_subject"], target["business_tenant"]))


def call_scope(db, service, ctx, target, actor, call_id, *, management_read=False):
    """Return (state, detail) where state is visible, resource_forbidden or missing."""
    row = db.execute("SELECT * FROM m16_calls WHERE call_id=?", (call_id,)).fetchone()
    if row is None:
        return "missing", None
    if (row["context_id"] != ctx["context_id"] or target is None
            or row["target_version"] != target["version"] or row["adapter_id"] != ctx["adapter_id"]
            or row["host_user"] != ctx["host_user"] or row["host_space"] != ctx["host_space"]
            or row["conversation"] != ctx["conversation"] or row["business_issuer"] != actor.issuer
            or row["business_subject"] != actor.subject
            or row["business_tenant"] != canonical_tenant(actor)):
        return "missing", None
    try:
        if not management_read:
            selected = target
            if (row["device_id"] != target["device_id"]
                    or (row["workspace_id"] or None) != (target["workspace_id"] or None)):
                selected = call_target(db, service, actor, target, row["device_id"], row["workspace_id"] or None)
            verify_target_access(db, service, actor, selected)
        # Management calls:read has its own audience/grant. The caller
        # must apply current device/workspace ACLs after this binding check.
    except ContextError as exc:
        return "resource_forbidden", exc.code
    except DeviceError as exc:
        return "resource_forbidden", str(exc)
    return "visible", row


def list_calls_filter(db, workspace_id=None, include_queue=False, limit=200, *, detailed=False, tenant=None):
    params = []
    sql = """SELECT d.call_id,d.tool,d.state,d.error,d.workspace_id,d.permission,d.workspace_revision,
        d.epoch,d.message_id,c.context_id,c.target_version,c.device_id,c.permission_class,
        c.request_digest,c.idempotency_key,
        q.state AS queue_state,q.fairness_seq,q.enqueued_at,q.started_at,q.finished_at,q.blocked_on,q.error AS queue_error,
        q.retry_after
        FROM call_details d LEFT JOIN m16_calls c USING(call_id)
        LEFT JOIN call_queue q USING(call_id)
        """
    where = []
    if workspace_id is not None:
        where.append("d.workspace_id=?")
        params.append(workspace_id)
    if tenant is not None:
        where.append("d.tenant=?")
        params.append(tenant)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY coalesce(q.fairness_seq, 9223372036854775807), d.call_id LIMIT ?"
    params.append(limit)
    queued = fairness_order(db)
    if workspace_id is not None:
        queued = [item for item in queued if item["workspace_id"] == workspace_id]
    if tenant is not None:
        tenant_calls = {row[0] for row in db.execute(
            "SELECT call_id FROM m16_calls WHERE business_tenant=?", (tenant,)).fetchall()}
        queued = [item for item in queued if item["call_id"] in tenant_calls]
    rank = {row["call_id"]: index + 1 for index, row in enumerate(queued)}
    result = []
    for row in db.execute(sql, params).fetchall():
        entry = {"callId": row["call_id"], "tool": row["tool"], "state": row["state"], "error": row["error"],
                 "workspaceId": row["workspace_id"], "permission": row["permission"],
                 "permissionClass": row["permission_class"], "deviceId": row["device_id"],
                 "epoch": row["epoch"], "messageId": row["message_id"],
                 "contextRef": sha256_hex(row["context_id"])[:12] if row["context_id"] else None}
        if detailed:
            entry.update({
                "targetVersion": row["target_version"],
                "requestDigestSha256": row["request_digest"],
                "idempotencyKeySha256": sha256_hex(row["idempotency_key"]) if row["idempotency_key"] else None})
        if include_queue:
            leases = [dict(item) for item in db.execute("""SELECT lease_id,lock_key,shared_target,owner,device_epoch,
                lease_epoch,state,acquired_at,heartbeat_at,expires_at FROM workspace_write_leases
                WHERE call_id=? AND state IN ('active','quarantine','unknown') ORDER BY acquired_at""",
                (row["call_id"],)).fetchall()]
            attempt_rows = db.execute("""SELECT state FROM dispatch_attempts WHERE call_id=?
                ORDER BY intent_at,rowid""", (row["call_id"],)).fetchall()
            entry.update({
                "attemptStates": [a["state"] for a in attempt_rows],
                "dispatchAttempts": len(attempt_rows),
                "queue": None if row["queue_state"] is None else {
                    "state": row["queue_state"], "position": rank.get(row["call_id"]),
                    "fairnessSeq": row["fairness_seq"], "blockedOn": row["blocked_on"],
                    "enqueuedAt": row["enqueued_at"], "startedAt": row["started_at"],
                    "finishedAt": row["finished_at"], "retryAfter": row["retry_after"],
                    "error": row["queue_error"]},
                "leases": [{"leaseId": l["lease_id"], "lockKey": l["lock_key"],
                            "sharedTarget": l["shared_target"], "ownerLabel": owner_label(l["owner"]),
                            "deviceEpoch": l["device_epoch"], "leaseEpoch": l["lease_epoch"],
                            "state": l["state"], "acquiredAt": l["acquired_at"],
                            "heartbeatAt": l["heartbeat_at"], "renewedAt": l["heartbeat_at"],
                            "expiresAt": l["expires_at"],
                            "expired": l["expires_at"] <= time.time()} for l in leases]})
        result.append(entry)
    scope_where, scope_args = [], []
    if tenant is not None:
        scope_where.append("c.business_tenant=?")
        scope_args.append(tenant)
    if workspace_id is not None:
        scope_where.append("q.workspace_id=?")
        scope_args.append(workspace_id)
    scope_sql = " FROM call_queue q LEFT JOIN m16_calls c USING(call_id)"
    if scope_where:
        scope_sql += " WHERE " + " AND ".join(scope_where)
    def scoped_state_count(state):
        sql = "SELECT count(*)" + scope_sql
        args = list(scope_args)
        if scope_where:
            sql += " AND q.state=?"
        else:
            sql += " WHERE q.state=?"
        args.append(state)
        return db.execute(sql, args).fetchone()[0]
    counts = {
        "scope": {"active": scoped_state_count("active"), "queued": scoped_state_count("queued")},
        "activeByClass": {r[0]: r[1] for r in db.execute(
            "SELECT q.permission_class,count(*)" + scope_sql +
            (" AND " if scope_where else " WHERE ") + "q.state='active' GROUP BY q.permission_class",
            scope_args)},
        "queuedByClass": {r[0]: r[1] for r in db.execute(
            "SELECT q.permission_class,count(*)" + scope_sql +
            (" AND " if scope_where else " WHERE ") + "q.state='queued' GROUP BY q.permission_class",
            scope_args)},
    }
    if detailed and workspace_id is None:
        counts["global"] = {
            "active": db.execute("SELECT count(*) FROM call_queue WHERE state='active'").fetchone()[0],
            "queued": db.execute("SELECT count(*) FROM call_queue WHERE state='queued'").fetchone()[0],
        }
    if workspace_id is not None:
        counts["workspace"] = {
            "active": db.execute("SELECT count(*) FROM call_queue WHERE workspace_id=? AND state='active'",
                                 (workspace_id,)).fetchone()[0],
            "queued": db.execute("SELECT count(*) FROM call_queue WHERE workspace_id=? AND state='queued'",
                                 (workspace_id,)).fetchone()[0],
            "heldLocks": db.execute("""SELECT count(*) FROM workspace_write_leases WHERE workspace_id=?
                AND state IN ('active','quarantine','unknown')""", (workspace_id,)).fetchone()[0]}
    output = {"calls": result, "limits": LIMITS, "counts": counts}
    if include_queue:
        output["queued"] = [{
            "callId": q["call_id"], "contextRef": sha256_hex(q["context_id"])[:12],
            "workspaceId": q["workspace_id"],
            "permissionClass": q["permission_class"], "position": rank.get(q["call_id"]),
            "fairnessSeq": q["fairness_seq"], "blockedOn": q["blocked_on"],
            "retryAfter": q["retry_after"], "enqueuedAt": q["enqueued_at"],
            "startedAt": q["started_at"]} for q in queued]
        if workspace_id is not None:
            output["locks"] = lease_view(db, workspace_id)["leases"]
    return output


def next_dispatchable(db):
    from . import maintenance
    if db.execute('SELECT draining FROM lifecycle_control WHERE singleton=1').fetchone()[0]:
        return None
    rows = fairness_order(db)
    return rows[0] if rows else None
