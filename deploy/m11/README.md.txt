M11 isolated deployment (candidate only)

This repository builds its own Python MCP server and Node issuer. The image
runs both native roles as UID/GID 1000, with independent owner-private role
directories under an explicitly supplied data root. Only the two fixed TCP
relays listen on the container interface; they forward unmodified bytes to
the roles' IPv4 loopback listeners. TLS terminates at the native roles.

Build inputs: Python 3.13, Node 24.15.0, Dockerfile-pinned base image digests,
locks/m0/sdk.txt, locks/m4/websockets.txt, deploy/m11/build-requirements.txt,
and deploy/m3-issuer/package-lock.json. The image contains only the reviewed native service.
The OCI revision label identifies the input checkpoint. The adjacent source
manifest digest identifies the actual uncommitted candidate bytes. It is not
a workflow-generated candidate commit, a source publication, or a deployment.

Reproduce the recorded run from the authorized repository:
  python3.13 -B tools/m11/run.py --step 1 --checkpoint INPUT_CHECKPOINT
  python3.13 -B tools/m11/run.py --step 2 --run RUN_ID
  PRIVATE_BUILD/venv/bin/python -B tools/m11/run.py --step 3 --run RUN_ID
  PRIVATE_BUILD/venv/bin/python -B tools/m11/run.py --step 4 --run RUN_ID
  PRIVATE_BUILD/venv/bin/python -B tools/m11/run.py --step 5 --run RUN_ID

The driver accepts no default product home. On Darwin, private role homes must
be under the repository's ignored runtime/m11-* directories, created as 0700.
/tmp and symlinked /var ancestors fail the storage policy; only non-secret
text fixtures use /tmp. All private JSON/PEM/database files must be 0600 and
single-link. Linux private state belongs in /home/model/meadeo-self/m11 under
an individual run directory. Never reuse or remove another run's directory.
Fresh runs recheck ports and refuse an existing Compose project.

Ordinary-user operation does not require docker.sock:
  sh deploy/m11/venv.sh install PRIVATE_VENV SOURCE_ROOT REVIEWED_WHEEL
  # Explicitly provision fresh server.json, separate TLS certificate/key pairs
  # and separate member passwords through provision.py --password-pipe.
  PRIVATE_VENV/bin/python deploy/m3-issuer/provision.py \
    --server-home PRIVATE_DATA/server --issuer-home PRIVATE_DATA/issuer \
    --member second --password-pipe
  PRIVATE_VENV/bin/python -m meadeo_mcp --home PRIVATE_DATA/server server migrate
  SSL_CERT_FILE=PRIVATE_CA PATH=PRIVATE_VENV/bin:NODE24_BIN:$PATH \
    sh deploy/m11/venv.sh serve PRIVATE_VENV SOURCE_ROOT PRIVATE_DATA

Install requires an explicitly selected Python 3.13 and Node 24.15.0 on PATH.
The run records a Linux ordinary-user runtime extracted from the same reviewed
image, a venv using the locked dependencies, and actual subsequent launches
without sudo, Docker access, or a Docker socket mount. The same wheel is
reinstalled for the same-version rebuild check. SIGTERM/INT/HUP shuts down
both native children; Compose uses a read-only root, dropped capabilities,
no-new-privileges, 1 CPU, 1 GiB RAM, 256 PIDs and bounded container logs.

Compose operator commands, from the run's src directory:
  sudo -n docker compose --env-file ../compose.env -p meadeo-self \
    -f deploy/compose.meadeo.yml config --quiet
  sudo -n docker compose --env-file ../compose.env -p meadeo-self \
    -f deploy/compose.meadeo.yml up -d
  sudo -n docker compose --env-file ../compose.env -p meadeo-self \
    -f deploy/compose.meadeo.yml stop
  sudo -n docker compose --env-file ../compose.env -p meadeo-self \
    -f deploy/compose.meadeo.yml start
  # down removes only this owned project; never use a global prune.

HTTPS fixtures identify https://mcp.meadeo.com and
https://issuer.mcp.meadeo.com while dialing only explicit loopback ports.
The client supplies its temporary CA, checks SNI/SAN and Host, and follows
only issuer interaction forms. It never follows the .invalid callbacks.
Registration uses one-use offline slots bound to one exact callback and one
ordinary member. Refresh delegation remains only devices:read; it does not
grant process:exec, wildcard callbacks, remote metadata or automatic enrolment.
Disabling a slot prevents further dynamic authorization; it does not itself
bulk-revoke already issued access tokens. Revoke grants explicitly.

Rollback is same-version only: stop both roles and the disposable Mac agent
normally, snapshot both role directories and the agent journal, then make a
non-permission configuration change in the isolated copy. Stop the writers,
restore the original role directories and agent files, preserving the agent's
private directory inode, and start again. Revalidate the existing workspace
root and perform a read-only directory observation before reading history. Resume
reads using the original call_id and event cursor; never replay file writes
or process creation automatically. No database downgrade is claimed.

Production ingress remains unchanged. Retained ingress files are parameterized
templates. Validate a private resolved copy with cloudflared tunnel ingress
validate; do not start a tunnel. Proxy route text, route order and final fallback
must remain byte-identical. CA verification stays enabled.

M12 manual release gates: user confirms the actual ChatGPT exact callback and
performs chatgpt.com login/consent; validate public DNS/TLS and Cloudflare's
actual forwarded headers against the native M26 boundary; obtain separate
approval before changing mcp.meadeo.com or proxy.meadeo.com. Config validation
does not establish public endpoint compatibility or authorize a route switch.
