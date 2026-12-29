"""Check both OAuth ingress paths using on-disk device identities issued before and after upgrade."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

from accept_m3 import ROOT, require, running, save, utc
from accept_m4 import Acceptance, events
from meadeo_mcp.oauth import fetch
from meadeo_mcp.rpc import envelope


BASELINE = "661aa3b8c0d8b1ec9d77ff8abaf1382fac5035e4"


class Isolation(Acceptance):
    def serve(self):
        return running([sys.executable, "-m", "meadeo_mcp", "--home", str(self.server), "server", "serve"],
                       self.source, self.log)

    def add_counter(self):
        # Install this hook only in this run's disposable issuer copy. Never inspect headers or bodies.
        path = self.deps / "issuer.mjs"
        source = path.read_text()
        marker = "server.listen(Number(url.port), url.hostname);"
        require(source.count(marker) == 1, "Unexpected issuer listen entry")
        hook = """import {writeFileSync} from 'node:fs';
let introspections = 0;
const counterFile = join(dir, 'introspection-count');
writeFileSync(counterFile, '0');
server.prependListener('request', req => {
  if (req.url.split('?')[0] === '/token/introspection') {
    writeFileSync(counterFile, String(++introspections));
  }
});
"""
        path.write_text(source.replace(marker, hook + marker))
        self.results["countingIssuerSha256"] = hashlib.sha256(path.read_bytes()).hexdigest()

    def counter(self):
        require(self.results["discovery"]["introspection_endpoint"] == self.issuer + "/token/introspection"
                and urlsplit(self.issuer).hostname == "127.0.0.1", "Counter must observe the local discovery endpoint")
        return int((self.op / "introspection-count").read_text())

    def ingress(self, label, token, operation, device_id, expected):
        count = self.counter()
        grants = self.rows("SELECT count(*) FROM pairings")[0][0]
        headers = {"Authorization": "Bearer " + token}
        body = None
        if operation in ("list_devices", "get_device_info"):
            path = "/mcp"
            args = {"deviceId": device_id} if operation == "get_device_info" else {}
            msg, rpc_headers = envelope("tools/call", {"name": operation, "arguments": args})
            headers.update(rpc_headers)
            body = json.dumps(msg).encode()
        elif operation == "create-pairing":
            path = "/api/v1/devices/pairings"
            headers["Content-Type"] = "application/json"
            body = b'{"name":"denied","owner":"isolation-fixture"}'
        else:
            path = "/api/v1/config/logLevel"
        status, hdr, raw = fetch(self.base + path, headers=headers, body=body)
        end = self.counter()
        rid = hdr["X-Request-Id"]
        after = self.rows("SELECT count(*) FROM pairings")[0][0]
        seen = events(self.log, requestId=rid)
        executed = sum(e["event"] == "tool.execute" for e in seen)
        dispatched = sum(e["event"] == "call.dispatch" for e in seen)
        require(status == expected and grants == after, label + " status or pairing state")
        response = json.loads(raw)
        if expected == 401:
            require(end == count and [e["event"] for e in seen] == ["request.refused"]
                    and response == {"error": "Invalid access token"}, label + " local rejection")
        else:
            require(end > count and executed == int(path == "/mcp"), label + " positive counter control")
            if path == "/mcp":
                require(device_id in [d["deviceId"] for d in response["result"]["structuredContent"]["devices"]],
                        "Authorized list response")
            else:
                require(response["key"] == "logLevel", "Authorized management read")
        self.check(label, operation=operation, path=path, http=status, requestId=rid, deviceId=device_id,
                   introspectionsBefore=count, introspectionsAfter=end, introspectionDelta=end-count,
                   toolExecutions=executed, dispatches=dispatched, grantsBefore=grants, grantsAfter=after,
                   error=response.get("error"))

    def issue(self, name):
        path, grant = self.grant(name)
        paired = json.loads(self.cli(name, *self.pair_args(path)))
        identity = self.device_credential(name)
        require(paired["deviceId"] == identity["deviceId"], "Device identity not persisted")
        self.check("credential issued", role=name, deviceId=identity["deviceId"], grantId=grant["grantId"],
                   instanceId=identity["instanceId"], serverPid=self.results["serverPid"])
        return identity

    def exercise(self):
        previous = self.root / "previous"
        previous.mkdir()
        packed = subprocess.check_output(["git", "archive", BASELINE, "--", "meadeo_mcp", "pyproject.toml"], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(packed)) as archive:
            archive.extractall(previous, filter="data")
        self.add_counter()
        current = self.results["build"]
        self.source = previous
        self.results["baseline"] = BASELINE
        self.results["build"] = json.loads(subprocess.check_output([sys.executable, "-c",
            "import json; from meadeo_mcp.server.config import build_info; print(json.dumps(build_info()))"], cwd=previous))
        self.results["previousBuild"] = self.results["build"]
        self.provision()
        with self.stack("issue existing device on fixed candidate", self.formal):
            self.login("client")
            self.login("admin")
            old = self.issue("previous-device")
        self.source = ROOT
        self.results["build"] = current
        self.cli("server", "server", "migrate")
        with self.stack("reopen instance with local bearer isolation", self.formal):
            require(old == self.device_credential("previous-device"), "Old device identity changed on upgrade")
            # Prove the unchanged credential still authenticates on its own endpoint.
            with self.socket(old) as ws:
                welcome = json.loads(ws.recv(timeout=3))
                require(welcome["type"] == "connected" and welcome["deviceId"] == old["deviceId"], "Existing channel")
                self.check("existing credential on its own channel", deviceId=old["deviceId"], epoch=welcome["epoch"],
                           peer="protocol fixture", serverPid=self.results["serverPid"])
            new = self.issue("current-device")
            self.ingress("valid OAuth member", self.credentials("client")["accessToken"], "list_devices", old["deviceId"], 200)
            self.ingress("valid OAuth administrator", self.credentials("admin")["accessToken"], "config get", None, 200)
            def reject(label, token, device_id):
                for operation in ("list_devices", "get_device_info", "config get", "create-pairing"):
                    self.ingress(label, token, operation, device_id, 401)

            reject("existing device", old["token"], old["deviceId"])
            reject("new device", new["token"], new["deviceId"])
            _, pairing = self.grant("unused-pairing")
            reject("unredeemed pairing grant", pairing["token"], new["deviceId"])
            self.cli("admin", "ctl", "--url", self.base, "devices", "revoke-device", "--id", old["deviceId"])
            reject("revoked existing device", old["token"], old["deviceId"])
            self.ingress("final OAuth control", self.credentials("client")["accessToken"], "list_devices", new["deviceId"], 200)
        self.scan(("client", "admin"), ("previous-device", "current-device"), self.formal)
        self.results["finishedAt"] = utc()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF") == "acct_a02b6010ad8185f9b2d8",
            "Local execution account binding")
    os.umask(0o077)
    dest = Path(tempfile.mkdtemp(prefix="m4-isolation-", dir=ROOT/"runtime"))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory(dir=dest) as private:
        run = Isolation(Path(private))
        run.exercise()
        output = dest / "checks.json"
        save(output, run.results)
        if args.report:
            with args.report.open("xb") as target:
                target.write(output.read_bytes())
        print(len(run.results["checks"]), "checks", hashlib.sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
