"""Run the M2 loopback acceptance against one disposable migrated M1 instance."""
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime"
SDK = RUNTIME / "m0-check/sdk"
INSPECTOR = Path("runtime/m0-check/inspector/node_modules/.bin/mcp-inspector")
VERSION = "2026-07-28"
PV = "io.modelcontextprotocol/protocolVersion"
CALL = {"name": "server_info", "arguments": {}}


def write_private(path, obj):
    with os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(obj, stream)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_digest():
    h = hashlib.sha256()
    package = ROOT / "meadeo_mcp"
    for path in sorted([*package.glob("*.py"), *package.glob("server/*.py")]):
        data = path.read_bytes()
        h.update(path.relative_to(package).as_posix().encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return h.hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def probe(root, evidence):
    server, admin, client, inspector_home = (root / name for name in ("server", "admin", "client", "inspector"))
    for path in (server, admin, client, inspector_home):
        path.mkdir(mode=0o700)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    output = client / "private/m2-acceptance.grant"
    config = inspector_home / "inspect.json"
    env = {**os.environ, "CLIENT_HOME": str(client), "HOME": str(inspector_home), "TMPDIR": str(root),
           "MCP_INSPECTOR_SECRET_STORE": "memory",
           "PATH": f"{SDK}/bin:/opt/homebrew/bin:" + os.environ["PATH"], "NO_PROXY": "*", "no_proxy": "*"}
    aliases = {str(server): "$SERVER_HOME", str(admin): "$ADMIN_HOME", str(client): "$CLIENT_HOME",
               str(output): "$MCP_GRANT_FILE", str(config): "$INSPECTOR_CONFIG", origin: "$MCP_BASE"}
    commands, exchanges, secrets = [], [], []

    def clean(raw):
        for secret in secrets:
            if secret in raw:
                raise AssertionError("Credential appeared in process output or evidence")
        return raw

    def run(argv, expected=0):
        argv = list(map(str, argv))
        started = time.monotonic()
        p = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=25)
        record = {"argv": [aliases.get(a, a) for a in argv], "exit": p.returncode,
                  "stdout": clean(p.stdout), "stderr": clean(p.stderr), "ms": round((time.monotonic()-started)*1000, 2)}
        commands.append(record)
        if p.returncode != expected:
            raise AssertionError(f"Command {len(commands)} returned {p.returncode}: {record['stderr'][:300]}")
        return p.stdout

    def cli(home, *args, expected=0):
        return run(["python3", "-m", "meadeo_mcp", "--home", home, *args], expected)

    def rpc(method, params, *args, expected=0):
        raw = cli(client, "rpc", "--url", origin, "--method", method, "--params-json",
                  json.dumps(params, separators=(",", ":")), *args, expected=expected)
        return json.loads(raw)["result"] if raw else None

    locks = {}
    for name in ("package.json", "package-lock.json"):
        data = (ROOT / "locks/m0" / name).read_bytes()
        assert data == (INSPECTOR.parents[2] / name).read_bytes()
        locks[name] = digest(data)
    locks["sdk.txt"] = digest((ROOT / "locks/m0/sdk.txt").read_bytes())
    assert run([INSPECTOR, "--cli", "--version"]).strip() == "2.17.0"
    assert run(["python3", "-c", "from importlib.metadata import version; print(version('mcp'))"]).strip() == "2.3.0"
    write_private(server / "server.json", {"schemaVersion": 1, "port": port})
    migrated = json.loads(cli(server, "server", "migrate"))
    cli(admin, "ctl", "--url", origin, "bootstrap", "import", "--from-server-home", server)
    secrets.append(json.loads((admin / "private/bootstrap-admin.json").read_bytes())["token"])

    serve = ["python3", "-m", "meadeo_mcp", "--home", str(server), "server", "serve"]
    audit = root / "service.stderr"
    with audit.open("x") as err, subprocess.Popen(serve, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                                 stderr=err, text=True) as proc:
        try:
            assert select.select([proc.stdout], [], [], 20)[0], "server startup timed out"
            startup = json.loads(proc.stdout.readline())
            assert proc.pid == startup["pid"] and migrated["instanceId"] == startup["instanceId"]
            t0 = int(time.time())
            issue = ["ctl", "--url", origin, "bootstrap", "issue", "--resource", "mcp", "--output", output]
            cli(admin, *issue)
            grant = json.loads(output.read_bytes())
            token = grant["token"]
            secrets.append(token)
            assert grant["instanceId"] == migrated["instanceId"] and grant["resource"] == origin + "/mcp"
            assert t0 + 300 <= grant["expiresAt"] <= int(time.time()) + 300
            write_private(config, {"mcpServers": {"meadeo-self": {"type": "streamable-http", "url": origin + "/mcp",
                                                                  "headers": {"Authorization": "Bearer " + token}}}})
            modes = {str(p.relative_to(root)): oct(stat.S_IMODE(p.stat().st_mode)) for p in
                     (client, client / "private", output, client / "client-v1.json", inspector_home, config)}
            assert set(modes.values()) == {"0o600", "0o700"} and all(
                stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (config, output, client / "client-v1.json"))

            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                assert resp.status == 200
                health = json.loads(resp.read())
            discover = rpc("server/discover", {})
            assert discover["supportedVersions"] == [VERSION] and discover["capabilities"] == {"tools": {"listChanged": False}}
            assert discover["_meta"]["io.modelcontextprotocol/serverInfo"] == {"name": health["service"], "version": health["version"]}
            tools = rpc("tools/list", {})["tools"]
            assert [t["name"] for t in tools] == ["server_info"]
            info = rpc("tools/call", CALL)["structuredContent"]
            inspector = [INSPECTOR, "--cli", "--protocol-era", "modern", "--config", config, "--server", "meadeo-self"]
            listed = json.loads(run([*inspector, "--method", "tools/list"]))
            called = json.loads(run([*inspector, "--method", "tools/call", "--tool-name", "server_info"]))
            assert listed["tools"] == tools and called["structuredContent"] == info
            assert all(info[k] == value for k, value in health.items() if k != "live")
            assert info["pid"] == proc.pid and info["buildSha"] == build_digest()
            assert info["capabilities"] == discover["capabilities"] and info["protocolVersion"] == VERSION
            assert datetime.fromisoformat(info["startedAt"]).timestamp() <= time.time()

            meta = {PV: VERSION, "io.modelcontextprotocol/clientInfo": {"name": "accept-m2", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {}}
            baseline = {"jsonrpc": "2.0", "id": 71, "method": "tools/call", "params": {**CALL, "_meta": meta}}
            headers = {"Authorization": "Bearer " + token, "Origin": origin, "Content-Type": "application/json",
                       "Accept": "application/json, text/event-stream", "Mcp-Method": "tools/call",
                       "Mcp-Name": "server_info", "MCP-Protocol-Version": VERSION}

            def wire(label, *, updated=None, omit=(), msg=None, body=None, method="POST", path="/mcp",
                     status, code=None, slow=False, change):
                hdr = {**headers, **(updated or {})}
                for key in omit:
                    hdr.pop(key)
                data = json.dumps(msg or baseline, separators=(",", ":")).encode() if body is None else body
                t = time.monotonic()
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
                    if slow:
                        conn.putrequest(method, path)
                        for k, v in hdr.items():
                            conn.putheader(k, v)
                        conn.putheader("Content-Length", str(len(data)))
                        conn.endheaders(data[:1])
                    else:
                        conn.request(method, path, data, hdr)
                    r = conn.getresponse()
                    raw = clean(r.read().decode())
                    record = {"case": label, "change": change, "requestMethod": method, "path": path,
                              "requestHeaders": {k: v for k, v in hdr.items() if k != "Authorization"},
                              "credential": "none" if "Authorization" not in hdr else
                              ("mcp" if hdr["Authorization"] == headers["Authorization"] else "admin"),
                              "requestBytes": len(data), "requestSha256": digest(data),
                              "http": r.status, "headers": dict(r.getheaders()), "body": raw,
                              "ms": round((time.monotonic()-t)*1000, 2)}
                    exchanges.append(record)
                    assert r.status == status, f"{label}: HTTP {r.status}"
                    if code is not None:
                        assert json.loads(raw)["error"]["code"] == code, label
                    if path == "/mcp":
                        assert r.getheader("X-Request-Id") and not r.getheader("Mcp-Session-Id"), label
                    return record

            base = wire("authorized call", status=200, change="baseline")
            assert json.loads(base["body"])["result"]["structuredContent"] == info
            origin_case = wire("authorized invalid Origin", updated={"Origin": "https://invalid.example"},
                               status=403, change="Origin only")
            assert origin_case["requestSha256"] == base["requestSha256"]
            assert [k for k in headers if k != "Authorization" and
                    base["requestHeaders"][k] != origin_case["requestHeaders"][k]] == ["Origin"]
            wire("no MCP grant", omit=["Authorization"], status=401, change="omit authorization")
            wire("admin on MCP", updated={"Authorization": "Bearer " + secrets[0]}, status=401, change="credential audience")
            wire("MCP on admin", method="GET", path="/api/v1/version", status=401, change="administrative audience")
            wire("GET", method="GET", status=405, change="HTTP method")
            wire("DELETE", method="DELETE", status=405, change="HTTP method")
            wire("non-JSON media type", updated={"Content-Type": "text/plain"}, status=415, change="Content-Type")
            wire("Accept JSON only", updated={"Accept": "application/json"}, status=406, change="Accept")
            wire("routing header", updated={"Mcp-Method": "tools/list"}, status=400, code=-32020, change="Mcp-Method only")
            wire("tool header", updated={"Mcp-Name": "absent"}, status=400, code=-32020, change="Mcp-Name only")
            wire("missing version header", omit=["MCP-Protocol-Version"], status=400, code=-32020, change="omit protocol header")
            for version in ("2099-01-01", "2025-11-25"):
                msg = deepcopy(baseline)
                msg["params"]["_meta"][PV] = version
                rec = wire("unsupported " + version, updated={"MCP-Protocol-Version": version}, msg=msg,
                           status=400, code=-32022, change="negotiated version in both required carriers")
                assert json.loads(rec["body"])["error"]["data"]["supported"] == [VERSION]
            msg = deepcopy(baseline)
            del msg["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
            wire("missing capabilities", msg=msg, status=400, code=-32602, change="omit one metadata field")
            msg = deepcopy(baseline)
            msg["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = []
            wire("invalid capabilities", msg=msg, status=400, code=-32602, change="capabilities type")
            msg = {**baseline, "method": "method/absent"}
            wire("unknown method", updated={"Mcp-Method": msg["method"]}, msg=msg, status=404, code=-32601,
                 change="RPC method in both required carriers")
            msg = deepcopy(baseline)
            msg["params"]["name"] = "absent"
            wire("unknown tool", updated={"Mcp-Name": "absent"}, msg=msg, status=400, code=-32602,
                 change="tool name in both required carriers")
            msg = deepcopy(baseline)
            msg["params"]["arguments"] = {"extra": True}
            wire("tool schema", msg=msg, status=400, code=-32602, change="one extra argument")
            data = json.dumps(baseline, separators=(",", ":")).encode()
            wire("malformed JSON", body=data[:-1], status=400, code=-32700, change="remove final closing brace")
            oversized = data.ljust(1024 * 1024 + 1, b" ")
            wire("body limit", body=oversized, status=413, change="pad same JSON to limit + 1")
            slow = wire("upload deadline", slow=True, status=408, change="withhold body after first byte")
            assert 4500 <= slow["ms"] < 10000
            progress = deepcopy(baseline)
            progress["params"]["_meta"]["progressToken"] = "observe"
            stream = wire("progress SSE", msg=progress, status=200, change="request progress")
            frames = [json.loads(s[6:]) for s in stream["body"].splitlines() if s.startswith("data: ")]
            assert frames[0]["params"]["progressToken"] == "observe" and frames[-1]["id"] == baseline["id"]
            assert frames[-1]["result"]["structuredContent"] == info
            assert rpc("tools/call", progress["params"])["structuredContent"] == info

            curl_body = evidence / "invalid-origin-body.json"
            curl = ["curl", "--silent", "--show-error", "--output", curl_body, "--write-out", "%{http_code}\\n",
                    "-H", "Origin: https://invalid.example", "-H", "Content-Type: application/json",
                    "--data", '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}', origin + "/mcp"]
            assert run(curl).strip() == "403"
            combined_body = clean(curl_body.read_text())
            assert json.loads(combined_body)["error"] == "Invalid Origin"

            os.kill(proc.pid, signal.SIGSTOP)
            try:
                rpc("tools/list", {}, "--timeout", "0.25", expected=1)
                assert "deadline exceeded" in commands[-1]["stderr"] and commands[-1]["ms"] < 3000
            finally:
                os.kill(proc.pid, signal.SIGCONT)
            assert rpc("tools/list", {})["tools"] == tools
            rpc("method/absent", {}, expected=1)
            rpc("tools/call", {"name": "server_info", "arguments": {"extra": 1}}, expected=1)

            # Use the original bearer and unchanged wire request across its real expiry.
            # Split the wait so this probe can be interrupted promptly.
            print(f"Live checks passed; waiting for original grant expiry at {grant['expiresAt']} UTC epoch", flush=True)
            while (remaining := grant["expiresAt"] - time.time()) > 0:
                time.sleep(min(remaining, 15))
            expired_at = time.time()
            wire("elapsed grant", status=401, change="elapsed time only")
            cli(client, "rpc", "--url", origin, "--method", "tools/list", expected=1)
            assert "expired" in commands[-1]["stderr"]
            cli(admin, *issue)
            fresh = json.loads(output.read_bytes())["token"]
            assert fresh != token
            secrets.append(fresh)
            assert rpc("tools/list", {})["tools"] == tools
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                out, _ = proc.communicate(timeout=9)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
    assert proc.returncode == 0 and json.loads(out)["event"] == "stopped"
    events = [json.loads(line) for line in clean(audit.read_text()).splitlines()]
    executed = {event["requestId"] for event in events if event.get("event") == "tool.execute"}
    for rec in exchanges:
        rid = rec["headers"].get("x-request-id")
        rec["executed"] = rid in executed
        assert rec["executed"] == (rec["case"] in {"authorized call", "progress SSE"})
    assert len(executed) == 5  # RPC, Inspector, wire baseline, wire SSE and RPC SSE.
    result = {"requirement": "req_f018e644ced0a114", "revision": 1, "utc": now(), "locks": locks,
              "origin": origin, "startup": startup, "health": health, "independentSourceSha256": build_digest(),
              "serverExit": proc.returncode, "grantLifetimeSeconds": 300,
              "grantExpiresAt": grant["expiresAt"], "expiredRequestAt": expired_at, "privateModes": modes, "commands": commands,
              "httpExchanges": exchanges, "combinedOriginCurlBody": combined_body, "toolEvents": events}
    clean(json.dumps(result))
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run acceptance with assertions enabled")
    os.chdir(ROOT)
    evidence = Path(tempfile.mkdtemp(prefix="m2-evidence.", dir=RUNTIME))
    with tempfile.TemporaryDirectory(prefix="m2-instance.", dir=RUNTIME) as temp:
        result = probe(Path(temp), evidence)
    raw = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    (evidence / "m2-acceptance.json").write_text(raw)
    print(json.dumps({"evidence": str(evidence), "commands": len(result["commands"]),
                      "httpExchanges": len(result["httpExchanges"]), "serverExit": result["serverExit"],
                      "buildSha": result["independentSourceSha256"], "sha256": digest(raw.encode())}))
