"""Generate the manual production handoff from measured ingress evidence."""
from tools.m12.run import E,save,CHECKPOINT,RUN_ID

def write(report):
    digest=report['configuration']['productionSha256']
    body='''# M12 production cutover and rollback runbook

This is an executable handoff after separate, recorded human approval. Do did not change ingress, DNS, a production tunnel, or ChatGPT authorization. The old public endpoint is reported offline/530; restoring its old route does not restore AWS availability. Never connect to an AWS host.

The reviewed baseline SHA-256 is `BASELINE_SHA`. `ingress-candidate.diff` is the exact sanitized diff. Only the MCP origin/TLS options and the independent issuer route change. The proxy block and final fallback retain their exact bytes and order. Production tunnel UUID, credential file and CA paths stay only in the private rendered pack.

These commands select a newly owned foreground cloudflared process. Production service-manager ownership has not been verified in this revision. Before approval the operator must confirm that this config/tunnel is theirs to run and that no existing tunnel process owns the same deployment. Existing ai_home services and all unrelated tunnels/routes remain out of scope.

Run from the reviewed repository on the approved tunnel host. The candidate origins must already be deployed there on TLS loopback 18977/18978 from the reviewed 0.2.0a5 bundle, with real unexpired certificates for mcp.meadeo.com and issuer.mcp.meadeo.com and a trusted CA. If the origin is on approved Linux22008, establish only a separately approved owned loopback transport to it; do not reuse or change an existing tunnel. Verify ownership, instance ID and actual origin listeners first. Test CA material was destroyed and is never a production certificate.

```sh
export M12_PY=/Users/model/projects/meadeo-mcp/runtime/m4-r3.HSCUEJiH/venv/bin/python
export M12_CFG=/Users/model/.cloudflared/proxy-meadeo.yml
# Set these to approved private absolute paths and an actual approval record.
export M12_PACK=/Users/model/projects/meadeo-mcp/runtime/m12-production-approved
export M12_CA=/absolute/approved/ca.pem
export M12_APPROVAL=record-the-human-approval-id
export M12_TUNNEL=the-operator-confirmed-tunnel-uuid

$M12_PY -B scripts/release_gate.py --verify-evidence-index evidence/m12/evidence-index.json
$M12_PY -B tools/m12/cutover.py render --production-config "$M12_CFG" --private-dir "$M12_PACK" --ca-file "$M12_CA"
diff -u "$M12_PACK/rollback.yml" "$M12_PACK/candidate.yml"
# diff exits 1 for the expected reviewed change; inspect it before apply.

curl --fail --cacert "$M12_CA" --connect-to mcp.meadeo.com:443:127.0.0.1:18977 https://mcp.meadeo.com/healthz
curl --fail --cacert "$M12_CA" --connect-to issuer.mcp.meadeo.com:443:127.0.0.1:18978 https://issuer.mcp.meadeo.com/.well-known/openid-configuration
curl --fail --cacert "$M12_CA" --connect-to mcp.meadeo.com:443:127.0.0.1:18977 https://mcp.meadeo.com/.well-known/oauth-protected-resource/mcp
```

Compare the anonymous health service/version/buildSha/instanceId to independent approved records. Discovery must identify the exact HTTPS issuer/resource, S256, and controlled precise callback policy. Confirm the proxy and fallback hashes from `ingress-dryrun.json`; do not send business probes to proxy's 9527 origin. Keep client secrets and headers out of shell history or evidence.

Before any route change create a recovery point with all three owned role writers stopped normally and admission drained. The CLI itself requires exclusive three-role locks and refuses a live process or unfinished agent journal. Private homes, backup and recovery parents need 0700; files need 0600 and a single link. Use an approved private sibling group, never default role homes or /tmp on Mac. Back up workspace contents separately under their owner's policy; this snapshot covers role state and necessary agent configuration, not inode-bound private workspace trees.

```sh
# Explicitly fill these approved role paths, after stopping only owned writers.
$M12_PY -B -m meadeo_mcp --home "$M12_SERVER_HOME" server backup --issuer-home "$M12_ISSUER_HOME" --agent-home "$M12_AGENT_HOME" --source-commit "$M12_APPROVED_SOURCE_COMMIT" --output "$M12_DATA_BACKUP"
$M12_PY -B -m meadeo_mcp --home "$M12_SERVER_HOME" server backup-verify --from "$M12_DATA_BACKUP"

# Only after the separate production approval and the preceding checks:
$M12_PY -B tools/m12/cutover.py apply --production-config "$M12_CFG" --private-dir "$M12_PACK" --approval-record "$M12_APPROVAL"
# Run in a dedicated operator terminal. Keep its PID/session under operator control.
/opt/homebrew/bin/cloudflared --config "$M12_CFG" tunnel run "$M12_TUNNEL"
```

Do not publish the private rendered config, role databases, keys, account configuration or backup. The original config bytes/mode and digest remain in the private pack. `apply` uses a same-directory fsynced atomic replace and refuses baseline drift. It does not invoke a service manager.

From a non-deployment machine, verify public DNS/TLS and native discovery. Public Cloudflare may supply forwarding headers that direct-TLS mode rejects; a 403 or failed OAuth is a cutover failure, not permission to disable Host/forwarding/certificate checks. Use the approved ingress architecture or roll back.

```sh
dig +short mcp.meadeo.com
curl --fail --show-error https://mcp.meadeo.com/healthz
curl --fail --show-error https://mcp.meadeo.com/.well-known/oauth-protected-resource/mcp
curl --fail --show-error https://issuer.mcp.meadeo.com/.well-known/openid-configuration
# With a separate private native client home and the owner's real consent:
meadeo-mcp --home "$M12_CLIENT_HOME" auth login --url https://mcp.meadeo.com --calls-read --files-read --files-write --process-exec
$M12_PY -B tools/m12/https_verify.py --url https://mcp.meadeo.com --issuer https://issuer.mcp.meadeo.com --expected-build "$M12_EXPECTED_BUILD" --expected-instance "$M12_EXPECTED_INSTANCE" --home "$M12_CLIENT_HOME" --device "$M12_CONFIRMED_DEVICE" --workspace "$M12_CONFIRMED_WORKSPACE" --report "$M12_PRIVATE_VERIFY_REPORT"
```

The native doctor/verify CLI remains limited to loopback origins. The separate HTTPS verifier above pins an independently approved build and instance before opening the client home, and then uses the product's native MCP exercise. Use the same reviewed candidate Python sources/package on the non-deployment machine and an owner-confirmed host context; these variables are independent trusted inputs, not values learned and blindly accepted from the endpoint.

Roll back immediately for a build/instance mismatch, rejected discovery/authentication, a nonzero HTTPS verifier, unexpected proxy/fallback drift, elevated errors, or unconfirmed side effects. Stop only the newly owned foreground cloudflared process with Ctrl-C in its terminal. Preserve candidate logs and any post-recovery-point state privately. Then:

```sh
$M12_PY -B tools/m12/cutover.py rollback --production-config "$M12_CFG" --private-dir "$M12_PACK" --approval-record "$M12_APPROVAL"
/opt/homebrew/bin/cloudflared --config "$M12_CFG" tunnel ingress validate
# Relaunch the same owned foreground tunnel only if the operator approves its old origin.
/opt/homebrew/bin/cloudflared --config "$M12_CFG" tunnel run "$M12_TUNNEL"
```

Data recovery is distinct from route rollback. Preserve the original agent home for inode-bound cleanup/forensics; never rewrite old inode evidence. Restore only a verified complete recovery point to new empty sibling homes. Pending calls remain reconciling, retaining call IDs/idempotency/events; ordinary resume cannot replay them. Explicit release enables only new admissions. The tested fallback is M18 TARGET 0.2.0a4/schema22 with a matching clean recovery point, never the schema21 a3 wheel against schema22 data. A recovery point made after interrupted private-workspace observations can remain safely blocked; choose and verify a clean recovery point instead of clearing its guards.

```sh
$M12_PY -B -m meadeo_mcp --home "$M12_NEW_GROUP/server" server restore --from "$M12_DATA_BACKUP" --issuer-home "$M12_NEW_GROUP/issuer" --agent-home "$M12_NEW_GROUP/agent"
$M12_PY -B -m meadeo_mcp --home "$M12_NEW_GROUP/server" server restore-release --acknowledge "$M12_BACKUP_ID"
# Set M12_ROLLBACK_ENV to a new private environment path under the approved group.
export M12_FALLBACK_BUNDLE="$PWD/evidence/m18/artifacts/target"
"$M12_PY" -B -c 'import json; from pathlib import Path; from meadeo_mcp.lifecycle import manifest; e=json.loads(Path("evidence/m12/candidate-package.json").read_text()); manifest(Path(e["rollback"]["package"]), e["rollback"]["wheelSha256"])'
uv venv --python "$M12_PY" "$M12_ROLLBACK_ENV"
uv pip install --python "$M12_ROLLBACK_ENV/bin/python" --require-hashes -r "$M12_FALLBACK_BUNDLE/locks/m0/sdk.txt" -r "$M12_FALLBACK_BUNDLE/locks/m4/websockets.txt"
uv pip install --python "$M12_ROLLBACK_ENV/bin/python" --no-deps "$M12_FALLBACK_BUNDLE/meadeo_mcp-0.2.0a4-py3-none-any.whl"
# Select this Python plus M12_FALLBACK_BUNDLE/issuer for the three owned roles.
# Keep logical HTTPS identity, matching schema22 keys/config and the old state.
# Start only these recovered roles with their explicit new homes and approved TLS.
```

The user personally completes the following native ChatGPT acceptance in the already authorized Edge/ChatGPT workspace after approved production cutover. Do not delegate consent, invent success, or substitute SDK success for this record.

1. Confirm the signed-in ChatGPT workspace/account and ownership of the target device. Open native connector/app settings and add `https://mcp.meadeo.com/mcp` using the current supported remote MCP UI.
2. Confirm the issuer is `https://issuer.mcp.meadeo.com`. The owner pre-registers the exact actual HTTPS callback in its approved slot; the `.invalid` callback in dry-run evidence is a fixture and must never be used in production. The user performs login and consent personally.
3. Verify the endpoint is visible, selectable for the intended conversation and connected to the expected service/version/build/instance. Device online/binding and workspace confirmation are separate checks.
4. Select the connector, inspect its actual native tools, make a harmless service information call and an authorized read of a fixture on the confirmed real Mac. Compare the real request/call ID to owner-authorized server audit. Record actual statuses only; do not retain tokens, callback codes, headers or login links.
5. Confirm the exact delegated scopes. Controlled dynamic registration currently delegates devices:read; do not claim it grants file/process scope or bypass target confirmation. If the requested native action is unavailable, record that limitation and use the supported approved policy, never broaden silently.

Production route change, public Cloudflare behavior and personal ChatGPT native login/tool invocation remain manual_required. The isolated rehearsal verifies routing/TLS/OAuth/MCP/Mac execution and rollback selection; it cannot establish these public/manual outcomes.
'''.replace('BASELINE_SHA',digest)
    body+='\nRevision 2 execution input: `'+CHECKPOINT+'`; run: `'+RUN_ID+'`.\n'
    body+='\nExact reviewed sanitized ingress diff:\n```diff\n'+(E/'ingress-candidate.diff').read_text()+'```\n'
    p=E/'production-cutover-runbook.md';p.write_text(body);p.chmod(0o600)
    save(E/'manual-release-checklist.json',dict(productionSwitched=False,chatGPTNativeVerified=False,
          items=[dict(name=n,status='manual_required') for n in ('production ownership and explicit approval','public DNS TLS and Cloudflare behavior',
                    'actual ChatGPT callback registration','personal Edge ChatGPT login and consent','connector visible selectable native actual call and audit correlation')],
          serviceManagerObservation=dict(checkedThisRevision=False,ownershipConfirmation='manual_required',
              selectedMode='operator-owned foreground cloudflared; no existing restart')))
