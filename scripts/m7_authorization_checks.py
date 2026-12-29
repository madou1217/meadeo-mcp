"""Controlled timing at the disposable issuer, with the unmodified server and two paired agents."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import time

from accept_m4 import events, require, save
from meadeo_mcp.oauth import fetch
from meadeo_mcp.rpc import envelope


def instrument_issuer(run):
    path = run.deps / "issuer.mjs"
    source = path.read_text()
    marker = "  if (!/^\\/interaction"
    require(source.count(marker) == 1, "Issuer route marker")
    # Gate one introspection before oidc-provider handles it. The fixture never
    # examines authorization headers, token bodies, or introspection responses.
    hook = """
  if (req.url === '/token/introspection' && existsSync(join(dir, 'gate'))) {
    const gate = join(dir, 'gate');
    const remaining = Number(readFileSync(gate, 'utf8')) - 1;
    if (remaining > 0) writeFileSync(gate, String(remaining));
    else {
      unlinkSync(gate);
      writeFileSync(join(dir, 'arrived'), String(Date.now()));
      const until = Date.now() + 2500;
      while (!existsSync(join(dir, 'release')) && Date.now() < until)
        await new Promise(resolve => setTimeout(resolve, 5));
      const observed = existsSync(join(dir, 'release')) ? readFileSync(join(dir, 'release'), 'utf8') : 'timeout';
      const allow = ['valid', 'expired', 'revoked'].includes(observed);
      const decision = {state: observed, action: allow ? 'introspect' : 'disconnect', at: Date.now()};
      writeFileSync(join(dir, 'decision'), JSON.stringify(decision));
      console.log(JSON.stringify({event: 'fixture.introspection', reason: decision.action, status: observed, at: decision.at}));
      if (!allow) return req.socket.destroy();
    }
  }
"""
    path.write_text("import {existsSync, unlinkSync, writeFileSync} from 'node:fs';\n" + source.replace(marker, hook + marker))
    run.check("local issuer timing fixture", sourceSha256=hashlib.sha256(source.encode()).hexdigest(),
              instrumentedSha256=hashlib.sha256(path.read_bytes()).hexdigest())


def request(run, role, token):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    device = run.devices[""]
    if role == "client":
        msg, protocol = envelope("tools/call", {"name": "get_device_info", "arguments": {"deviceId": device}})
        path = "/mcp"
        headers.update(protocol)
    else:
        path = "/api/v1/workspaces"
        msg = {"deviceId": device, "label": "authorization-control", "path": str(run.alias), "permissions": ["read"]}
    status, response, raw = fetch(run.base + path, headers=headers, body=json.dumps(msg).encode(), timeout=10)
    return status, response["X-Request-Id"], json.loads(raw)


def exercise(run, role, boundary, state):
    home = f"{role}-{boundary}-{state}"
    run.accounts[home] = run.accounts[role]
    run.login(role, home)
    credentials = run.credentials(home)
    token = credentials["accessToken"]
    run.sensitive.extend([token, credentials["refreshToken"]])
    claims = run.introspect(token)
    require(claims["active"] and claims["sub"] == run.subjects[role], "Boundary probe formal principal")
    before = run.delivery_counts()
    if state == "expired":
        # Exercise in-request refusal within the device tool's one-second synchronous wait.
        # The issuer gate below still holds introspection until the token has actually expired.
        lead = 0.65 if role == "client" else 1.25
        time.sleep(max(0, claims["exp"] - time.time() - lead))
    ordinal = {"send": 3, "receive": 4, "return": 5}[boundary]
    gate, arrived, release = [run.op / name for name in ("gate", "arrived", "release")]
    decision = run.op / "decision"
    for path in (arrived, release, decision):
        path.unlink(missing_ok=True)
    gate.write_text(str(ordinal))
    with ThreadPoolExecutor(max_workers=1) as worker:
        response = worker.submit(request, run, role, token)
        try:
            end = time.monotonic() + 3
            while not arrived.exists():
                require(not response.done() and time.monotonic() < end, "Introspection gate not reached")
                time.sleep(0.005)
            if state == "expired":
                time.sleep(max(0, claims["exp"] - time.time()) + 0.04)
            if state == "revoked":
                status, _, _ = fetch(run.results["discovery"]["revocation_endpoint"], form={
                    "client_id": credentials["binding"]["clientId"], "token": token, "token_type_hint": "access_token"})
                require(status == 200, "Issuer revocation request")
            active = run.introspect(token)["active"]
            require(active == (state in ("valid", "unavailable")), "Observed issuer state at boundary")
        finally:
            # Publish a complete control value before the issuer can see its name.
            pending = run.op / "release.pending"
            pending.write_text(state)
            pending.replace(release)
        status, rid, body = response.result(timeout=8)
    observed = json.loads(decision.read_bytes())
    require(observed["state"] == state and observed["action"] ==
            ("disconnect" if state == "unavailable" else "introspect"), "Issuer timing fixture decision")
    after = run.delivery_counts()
    delivered = int(state == "valid" or boundary != "send")
    delta = {k: v-before[k] for k, v in after.items()}
    require(delta == {"server": delivered, "agent": delivered, "agent-b": 0}, "Boundary delivery totals")
    server = events(run.log, requestId=rid)
    target = events(run.root/"agent.log", requestId=rid)
    require(not events(run.root/"agent-b.log", requestId=rid), "Other agent received boundary call")
    sent = [e for e in server if e["event"] == "call.dispatch"]
    seen = [e for e in target if e["event"] == "agent.receive"]
    require(len(sent) == len(seen) == delivered, "Correlated boundary deliveries")
    if sent:
        require(all(sent[0][k] == seen[0][k] for k in ("epoch", "deviceId", "call_id", "revision", "messageId")),
                "Boundary call association")
    error = wid = None
    history = []
    if role == "client":
        result = body["result"]
        data = result["structuredContent"]
        error = data.get("code")
        require(status == 200 and data["requestId"] == rid and bool(result.get("isError")) == (state != "valid")
                and sum(e["event"] == "tool.execute" for e in server) == int(state == "valid"), "Boundary MCP result")
        if state == "valid":
            require(data["deviceId"] == run.devices[""] and data["os"] == "Darwin", "Live MCP control")
        else:
            require(error == ("authorization_unavailable" if state == "unavailable" else "invalid_access_token"),
                    "Boundary MCP refusal")
    else:
        rows = run.rows("SELECT workspace_id FROM workspace_events WHERE request_id=? ORDER BY seq", (rid,))
        require(len(rows) == 2 and rows[0] == rows[1], "Boundary registration history")
        wid = rows[0][0]
        history = run.history(wid)
        require(history[0]["status"] == "pending", "Boundary registration entry")
        if state == "valid":
            require(status == 200 and body["workspaceId"] == wid, "Boundary management control")
            run.confirmed("", body, ["read"])
        else:
            error = body["error"]
            require(status == (503 if state == "unavailable" else 401) and history[-1]["status"] == "rejected"
                    and history[-1]["canonicalRoot"] is None, "Failed registration retained")
    results = [e for e in server if e["event"] in ("call.result", "workspace.result")]
    require(len(results) == int(state == "valid" or boundary == "return"), "Reply acceptance boundary")
    run.check("live authorization boundary", role=role, boundary=boundary, state=state, introspectionOrdinal=ordinal,
              issuerDecision=observed, issuerActive=active, expiresAt=claims["exp"], gateReachedMs=int(arrived.read_text()),
              http=status, error=error, requestId=rid, workspaceId=wid, history=history,
              before=before, after=after, delta=delta, server=server, agent=target)


def boundary_cases(run, policy):
    config = json.loads(policy.read_bytes())
    for client in config["clients"]:
        for resource in client["resources"]:
            resource["ttl"] = 10
    short = run.op / "bounded-ttl-policy.json"
    save(short, config)
    instrument_issuer(run)
    with run.stack("formal identities with controlled issuer timing", short), run.agent(""), run.agent("-b"):
        run.state("", "online")
        run.state("-b", "online")
        for role in ("client", "admin"):
            for state in ("valid", "expired", "revoked", "unavailable"):
                exercise(run, role, "send", state)
            for boundary in ("receive", "return"):
                exercise(run, role, boundary, "revoked")
