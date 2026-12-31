"""OAuth discovery and bounded direct HTTP requests. Credentials never follow redirects."""
from contextlib import closing
import http.client
import json
import re
import socket
import threading
from urllib.parse import urlencode, urlsplit

from .security import SafetyError
from .server.state import object_pairs

FILE_SCOPES = ("files:read", "files:write")
PROCESS_SCOPE = "process:exec"
MCP_SCOPE = "devices:read"
CALL_SCOPE = "calls:read"
ADMIN_SCOPE = "admin:manage"
META = "/.well-known/oauth-protected-resource"
LIMIT = 128 * 1024


def safe_url(value, *, origin_only=False):
    if not isinstance(value, str) or not value.isascii() or re.search(r'[\x00-\x20\x7f\\?#"<>]', value):
        raise SafetyError("Invalid OAuth URL")
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        raise SafetyError("Invalid OAuth authority") from None
    if (not host or not re.fullmatch(r"[a-zA-Z0-9.:_-]+", host)
            or url.username is not None or url.password is not None or url.netloc.endswith(":") or port == 0
            or url.scheme not in ("https", "http") or (origin_only and url.path)
            or (url.scheme == "http" and host not in ("127.0.0.1", "::1"))):
        raise SafetyError("OAuth requires HTTPS or a literal local loopback URL")
    return value


def management_path(path):
    # Compare the wire spelling everywhere. An escape may not stand in for
    # a literal pchar, a delimiter, a control, or the start of another escape.
    pchar = r"[A-Za-z0-9._~!$&'()*+,;=:@-]"
    segment = rf"(?:{pchar}|%[0-9A-F]{{2}})+"
    if (not isinstance(path, str) or path in ("/mcp", "/mcp/")
            or not re.fullmatch(rf"(?:/{segment})+/?", path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise SafetyError("Expected an unambiguous management resource path")
    for escape in re.findall(r"%([0-9A-F]{2})", path):
        octet = int(escape, 16)
        if octet < 32 or octet == 127 or chr(octet) in "/\\?#%" or re.fullmatch(pchar, chr(octet)):
            raise SafetyError("Ambiguous management resource escape")
    return path


def location(value):
    url = urlsplit(safe_url(value))
    return f"{url.scheme}://{url.netloc}"


def connection(url, timeout):
    cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    return cls(url.hostname, url.port, timeout=timeout)


def fetch(url, *, query=None, form=None, headers=None, method=None, body=None, timeout=3, peer=None):
    """Return status, headers and bounded bytes. Never expose an issuer response in errors."""
    dest = urlsplit(safe_url(url))
    target = dest.path or "/"
    if query is not None:
        # A fresh public authorization preflight only. Keep arbitrary query strings
        # out of configured endpoints; never combine a query with secrets or a body.
        if (headers is not None or form is not None or body is not None or method not in (None, "GET")
                or not isinstance(query, dict) or not query):
            raise SafetyError("Invalid OAuth discovery query")
        target += "?" + urlencode(query)
    fields = {"Accept": "application/json", **(headers or {})}
    if form is not None:
        body = urlencode(form).encode("ascii")
        fields["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        with closing(peer.connect(dest, timeout) if peer else connection(dest, timeout)) as conn:
            if not peer:
                conn.connect()
            sock = conn.sock

            def abort():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            timer = threading.Timer(timeout, abort)
            timer.daemon = True
            timer.start()
            try:
                conn.request(method or ("POST" if body is not None else "GET"), target, body, fields)
                with conn.getresponse() as response:
                    raw = response.read(LIMIT + 1)
                    if len(raw) > LIMIT:
                        raise SafetyError("OAuth response too large")
                    return response.status, response.headers, raw
            finally:
                timer.cancel()
                timer.join()
    except (OSError, http.client.HTTPException):
        raise SafetyError("OAuth endpoint unavailable") from None


class EndpointRefused(SafetyError):
    def __init__(self, status):
        super().__init__(f"OAuth endpoint refused request (HTTP {status})")
        self.status = status


def document(url, *, media=("application/json",), **kwargs):
    status, headers, raw = fetch(url, **kwargs)
    if status != 200 or headers.get_content_type() not in media:
        raise EndpointRefused(status)
    try:
        obj = json.loads(raw, object_pairs_hook=object_pairs)
        if not isinstance(obj, dict):
            raise ValueError
        return obj
    except (ValueError, RecursionError):
        raise SafetyError("Invalid OAuth JSON document") from None


def discovery(issuer, *, peer=None):
    origin = location(issuer)
    path = urlsplit(issuer).path.rstrip("/")
    for url in (origin + "/.well-known/oauth-authorization-server" + path,
                issuer.rstrip("/") + "/.well-known/openid-configuration"):
        try:
            data = document(url, peer=peer)
        except SafetyError:
            if url.endswith("/openid-configuration"):
                raise
            continue
        if data.get("issuer") != issuer:
            raise SafetyError("Issuer discovery identity mismatch")
        return data
    raise SafetyError("Issuer discovery failed")


def endpoint(metadata, name):
    value = metadata.get(name)
    if location(value) != location(metadata["issuer"]):
        raise SafetyError("OAuth endpoint outside configured issuer origin")
    return value
