"""Native authorization-code login, explicit token lifecycle and role-bound private storage."""
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import subprocess
import re
import secrets
import threading
import time
from urllib.parse import urlencode, urlsplit
import webbrowser

from .oauth import FILE_SCOPES, PROCESS_SCOPE, ADMIN_SCOPE, CALL_SCOPE, MCP_SCOPE, META, discovery, document, endpoint, fetch, location, management_path, safe_url
from .oauth_callback import adapter, response as callback_response
from .security import SafetyError
from .server.config import check_origin, version_one
from .server.direct_tls import https_origin
from .server.state import CLIENT_PROFILE, PROFILE, exists, publish, read_json

SECRET = "oauth.json"


def profile_name(home):
    return PROFILE if home.role == "admin" else CLIENT_PROFILE


def discover_resource(origin, admin, *, link=None, expected_issuer=None):
    safe_url(origin, origin_only=True)
    if admin:
        code, headers, _ = fetch(origin + "/api/v1/version")
    else:
        from .rpc import envelope
        msg, hdr = envelope("tools/list", {})
        code, headers, _ = fetch(origin + "/mcp", body=json.dumps(msg).encode(), headers=hdr)
    # This native product advertises one Bearer challenge for the actual
    # endpoint and role. Do not choose among challenges, realms or audiences.
    challenges = headers.get_all("WWW-Authenticate", [])
    realm = "meadeo-admin" if admin else "meadeo-mcp"
    match = (re.fullmatch(rf'Bearer realm="{realm}", resource_metadata="([^"]+)"', challenges[0])
             if len(challenges) == 1 else None)
    if code != 401 or not match:
        raise SafetyError("Resource did not advertise unambiguous role metadata")
    url = safe_url(match[1])
    prefix = origin + META
    if not url.startswith(prefix + "/"):
        raise SafetyError("Invalid resource metadata location")
    if link is not None:
        from .request_link import require
        path = '/api/v1' if admin else '/mcp'
        realm = 'meadeo-admin' if admin else 'meadeo-mcp'
        require(url == origin + META + path and headers.get_all('Location') is None and
                headers.get_all('WWW-Authenticate') == [f'Bearer realm="{realm}", resource_metadata="{url}"'])
    data = document(url)
    resource = origin + ("/api/v1" if admin else "/mcp")
    issuers = data.get("authorization_servers")
    scopes = data.get("scopes_supported")
    if (data.get("resource") != resource or not isinstance(issuers, list) or len(issuers) != 1
            or not isinstance(scopes, list) or (ADMIN_SCOPE if admin else MCP_SCOPE) not in scopes):
        raise SafetyError("Protected resource metadata mismatch")
    if link is not None:
        from .request_link import publish
        require(issuers == [expected_issuer] and resource == origin + path and
                scopes == ([ADMIN_SCOPE, CALL_SCOPE] if admin else [MCP_SCOPE, CALL_SCOPE, *FILE_SCOPES, PROCESS_SCOPE]) and
                data.get('bearer_methods_supported') == ['header'])
        publish(link, headers, login=True)
    return safe_url(issuers[0]), resource


def browser_code(metadata, resource, client_id, scope):
    from mcp.client.auth.oauth2 import PKCEParameters
    pkce = PKCEParameters.generate()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    result = {}

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            accepted = callback_response(self.path, self.headers.get_all("Host"), authority, state,
                                         metadata["issuer"], metadata.get("authorization_response_iss_parameter_supported") is True)
            if accepted and not result:
                result.update(accepted)
            self.send_response(200 if accepted and "code" in accepted else 400)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(b"You may close this window.")

    class Listener(HTTPServer):
        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(2)
            return sock, addr

        def handle_error(self, *args):
            pass

    with Listener(("127.0.0.1", 0), Callback) as listener:
        listener.timeout = 0.25
        authority = f"127.0.0.1:{listener.server_port}"
        redirect = f"http://{authority}/callback"
        query = {"client_id": client_id, "response_type": "code", "redirect_uri": redirect,
                 "scope": scope, "state": state, "nonce": nonce, "resource": resource, "prompt": "login consent",
                 "code_challenge": pkce.code_challenge, "code_challenge_method": "S256"}
        url = endpoint(metadata, "authorization_endpoint") + "?" + urlencode(query)
        private_adapter = "MEADEO_BROWSER_ADAPTER" in os.environ or "M3_BROWSER_INPUT" in os.environ
        launch_finished = threading.Event()

        def launch():
            try:
                if private_adapter:
                    if adapter(url, listener):
                        return
                elif webbrowser.get().open(url):
                    return
            except (webbrowser.Error, OSError, KeyError, ValueError, subprocess.SubprocessError):
                pass
            launch_finished.set()
        launcher = threading.Thread(target=launch, daemon=True)
        launcher.start()
        deadline = time.monotonic() + 180
        while not result and not launch_finished.is_set() and time.monotonic() < deadline:
            listener.handle_request()
    if private_adapter:
        launcher.join(timeout=56)
        if launcher.is_alive() or launch_finished.is_set():
            raise SafetyError("Private browser did not complete authorization")
    if not result.get("code"):
        raise SafetyError("Authorization denied, browser unavailable or callback expired")
    return {"grant_type": "authorization_code", "code": result["code"], "redirect_uri": redirect,
            "code_verifier": pkce.code_verifier, "client_id": client_id, "resource": resource}, nonce


def signed_subject(metadata, token, client_id, nonce):
    import jwt
    try:
        header = jwt.get_unverified_header(token)
        keys = document(endpoint(metadata, "jwks_uri"), media=("application/json", "application/jwk-set+json")).get("keys")
        key, = [j for j in keys if j.get("kid") == header.get("kid") and j.get("kty") == "RSA"
                and j.get("use", "sig") == "sig" and j.get("alg", "RS256") == "RS256"]
        claims = jwt.decode(token, jwt.PyJWK.from_dict(key, algorithm="RS256").key, algorithms=["RS256"],
                            audience=client_id, issuer=metadata["issuer"],
                            options={"require": ["iss", "sub", "aud", "exp", "iat"], "strict_aud": True})
        if (not isinstance(claims["sub"], str) or not claims["sub"].strip()
                or (nonce is not None and claims.get("nonce") != nonce)
                or claims.get("azp", client_id) != client_id):
            raise ValueError
        return claims["sub"]
    except (ValueError, TypeError, KeyError, AttributeError, jwt.PyJWTError) as exc:
        raise SafetyError("Issuer ID token failed validation (" + type(exc).__name__ + ")") from None


def token_data(response, binding, requested_scope, previous=None):
    scope = response.get("scope", requested_scope)
    access = response.get("access_token")
    refresh = response.get("refresh_token", (previous or {}).get("refreshToken"))
    if (not isinstance(access, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,8192}", access)
            or not isinstance(refresh, str) or not refresh or str(response.get("token_type")).lower() != "bearer"
            or type(response.get("expires_in")) is not int or response["expires_in"] <= 0
            or not isinstance(scope, str) or not set(scope.split()) <= set(requested_scope.split())
            or not (set(requested_scope.split()) & {ADMIN_SCOPE, MCP_SCOPE, CALL_SCOPE, PROCESS_SCOPE, *FILE_SCOPES}) <= set(scope.split())
            or not set(scope.split()).intersection({ADMIN_SCOPE if binding["role"] == "admin" else MCP_SCOPE, CALL_SCOPE})):
        raise SafetyError("Invalid issuer token response")
    return {"binding": binding, "accessToken": access, "refreshToken": refresh, "scope": scope,
            "expiresAt": int(time.time()) + response["expires_in"], "updatedAt": datetime.now(timezone.utc).isoformat()}


def saved(home, origin):
    profile = read_json(home.fd, profile_name(home))
    if (not version_one(profile) or profile.get("authMode") != "oauth" or profile.get("origin") != origin
            or profile.get("role") != home.role or profile.get("credentialRef") != "private/" + SECRET
            or location(profile.get("resource")) != origin or (profile["resource"] == origin + "/mcp") != (home.role == "client")
            or not isinstance(profile.get("subject"), str) or not profile["subject"]):
        raise SafetyError("OAuth profile does not match role and origin")
    with home.private() as private:
        data = read_json(private, SECRET)
    if data.get("binding") != profile:
        raise SafetyError("OAuth credential binding mismatch")
    return profile, data


def access_token(home, origin):
    _, data = saved(home, origin)
    if data.get("revoked") or data["expiresAt"] <= time.time():
        raise SafetyError("OAuth credential revoked or expired")
    return data["accessToken"]


def save_login(home, binding, data):
    name = profile_name(home)
    with home.private(create=True) as private:
        if exists(private, SECRET) and read_json(private, SECRET).get("binding") != binding:
            raise SafetyError("Use a separate role home for this OAuth identity")
        publish(private, SECRET, data, replace=exists(private, SECRET))
        if not exists(home.fd, name):
            publish(home.fd, name, binding)


def status(binding, data):
    now = time.time()
    return {"issuer": binding["issuer"], "resource": binding["resource"], "role": binding["role"],
            "subjectHash": hashlib.sha256((binding["issuer"] + "\0" + binding["subject"]).encode()).hexdigest()[:16],
            "scope": data["scope"], "updatedAt": data["updatedAt"], "expiresAt": data["expiresAt"],
            "expired": now >= data["expiresAt"], "revokedLocally": data.get("revoked", False)}


def run(home, args):
    origin = safe_url(args.url, origin_only=True)
    fd = getattr(args, 'correlation_fd', None)
    expected = getattr(args, 'correlation_issuer', None)
    if fd is not None or expected is not None:
        from .request_link import local, require
        local(origin); local(expected)
        require(fd is not None and origin != expected and args.action == 'login' and
                home.role in ('admin','client') and not exists(home.fd, profile_name(home)) and
                args.admin == (home.role == 'admin') and args.calls_read and
                args.process_exec == (home.role == 'client') and not any((args.client_id, args.files_read,
                args.files_write, args.calls_read_only)))
    old = None
    if exists(home.fd, profile_name(home)) or args.action != "login":
        old, data = saved(home, origin)
    if args.action == "status":
        return status(old, data)
    if args.action == "login":
        if fd is None:
            issuer, resource = discover_resource(origin, home.role == "admin")
        else:
            from .request_link import channel
            with channel(fd, origin) as link:
                issuer, resource = discover_resource(origin, args.admin, link=link, expected_issuer=expected)
        if old and (old["issuer"], old["resource"]) != (issuer, resource):
            raise SafetyError("Issuer or resource differs from saved profile")
    else:
        # A stopped resource server must not prevent revocation at the original issuer.
        issuer, resource = old["issuer"], old["resource"]
    metadata = discovery(issuer)
    if args.action == "login":
        if "S256" not in metadata.get("code_challenge_methods_supported", []):
            raise SafetyError("Issuer must support PKCE S256")
        client_id = args.client_id or ("meadeo-ctl" if home.role == "admin" else "meadeo-rpc")
        role_scope = ADMIN_SCOPE if home.role == "admin" else MCP_SCOPE
        scope = "openid offline_access " + (CALL_SCOPE if args.calls_read_only else role_scope)
        if args.calls_read:
            scope += " " + CALL_SCOPE
        if args.process_exec:
            if home.role != "client" or args.calls_read_only:
                raise SafetyError("Process execution requires explicit MCP client consent")
            scope += " " + PROCESS_SCOPE
        if args.files_read or args.files_write:
            if home.role == "admin" or args.calls_read_only:
                raise SafetyError("File scopes require an MCP client login")
            for enabled, name in zip((args.files_read, args.files_write), FILE_SCOPES):
                if enabled:
                    scope += " " + name
        form, nonce = browser_code(metadata, resource, client_id, scope)
        response = document(endpoint(metadata, "token_endpoint"), form=form)
        subject = signed_subject(metadata, response.get("id_token"), client_id, nonce)
        binding = {"schemaVersion": 1, "authMode": "oauth", "role": home.role, "clientId": client_id,
                   "issuer": issuer, "resource": resource, "subject": subject, "origin": origin,
                   "credentialRef": "private/" + SECRET}
        if old and binding != old:
            raise SafetyError("Use a separate role home for this OAuth identity")
        data = token_data(response, binding, scope)
        save_login(home, binding, data)
    else:
        binding = old
        with home.private() as private:
            if args.action == "refresh":
                if data.get("revoked"):
                    raise SafetyError("OAuth credential revoked")
                form = {"client_id": old["clientId"], "resource": resource, "grant_type": "refresh_token",
                        "refresh_token": data["refreshToken"]}
                response = document(endpoint(metadata, "token_endpoint"), form=form)
                if ("id_token" in response and
                        signed_subject(metadata, response["id_token"], old["clientId"], None) != old["subject"]):
                    raise SafetyError("Refresh subject mismatch")
                data = token_data(response, old, data["scope"], data)
            elif not data.get("revoked"):
                for key, hint in (("refreshToken", "refresh_token"), ("accessToken", "access_token")):
                    code, _, _ = fetch(endpoint(metadata, "revocation_endpoint"),
                                       form={"client_id": old["clientId"], "token": data[key], "token_type_hint": hint})
                    if code != 200:
                        raise SafetyError(f"Issuer revocation failed (HTTP {code})")
                data = {k: v for k, v in data.items() if k not in ("accessToken", "refreshToken")}
                data["revoked"] = True
            publish(private, SECRET, data, replace=True)
    return status(binding, data)
