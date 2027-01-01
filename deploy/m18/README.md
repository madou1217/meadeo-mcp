# Native server / agent lifecycle (0.2.0a4)

All operations require an explicit, empty, owner-private installation root.
The manager never invokes launchctl, systemctl, Docker, or another service manager.
It only controls recorded processes with matching birth time and managed arguments.
Do not use existing third-party gateways, production service homes, or service names.

Runtime prerequisites: macOS arm64 or Linux x86_64; a private Python 3.13
runtime containing the dependencies from `locks/m0/sdk.txt` and
`locks/m4/websockets.txt` (install with `uv pip install --require-hashes -r ...`).
Managed issuer requires Node **24.15.0**. Issuer JavaScript dependencies are
included as pure JS companion files and enumerated by SHA-256 in each bundle.
The wheel code is extracted into a package-SHA directory; the selected dependency
interpreter is recorded explicitly. The lifecycle manager is copied outside that
release, so an original 0.2.0a3 wheel can be installed and restored unchanged.
Python and Node runtime security updates are an operator responsibility.

On Mac, use an owner-private `runtime/m18-<random>` directory under this
repository; /tmp and /var contain unsafe ancestors for issuer/agent storage.
On Linux 22008 use `/home/model/meadeo-self/m18/<runId>/<instance>`.
All managed directories are 0700, regular files 0600, nlink=1. Code and state
are separate. `current.json` records the effective package SHA and version.

Example (substitute explicit paths, SHA, and unoccupied loopback ports):

```sh
python -B /reviewed/lifecycle.py install --root /private/m18-instance \
  --package /reviewed/bundle/previous --sha256 <wheel-SHA256> \
  --component both --issuer-mode managed --server-port <port> \
  --issuer-port <other-port> --issuer-url http://127.0.0.1:<other-port> \
  --node /private/node24/bin/node
python -B /private/m18-instance/manager.py enable-service \
  --root /private/m18-instance --kind launchd --run-id m18-example \
  --output /private/m18-instance/service-files
```

`--component` is server, agent, or both. `--issuer-mode external` manages no
issuer home, process, or secrets; the external issuer operator must separately
coordinate and validate a matching recovery point. `managed` owns only
`<root>/data/issuer`, which is unrelated to M11 or any pre-existing issuer.
Installation does not mint accounts or pair a device: use the reviewed issuer
`bundle/issuer/provision.py`, `server migrate`, role-specific OAuth login,
owner-approved pairing and workspace authorization from M3/M4/M10.
Never treat installation, doctor, or generated service files as authorization.

`enable-service --kind systemd` generates named user units; launchd generates
plists. Names are restricted to `com.meadeo.self.<run-id>.<role>`.
Use `--dry-run` to print them. Persistent LaunchAgents/LaunchDaemons/systemd
output directories are refused. Review and validate generated files using
`plutil -lint` or `systemd-analyze --user verify`; loading them is a separate
operator action. No existing service is enabled, loaded, overwritten, or stopped.

The generated foreground `service run` entry supervises a child registered in
`run/<role>.json`, using the same spawn and identity checks as `service start`.
Its lifecycle lock is released before waiting. Stop/backup/upgrade can therefore
find and terminate that writer, and the supervisor forwards termination signals,
reaps its child and removes only its own unchanged registration. Duplicate roles
and a package/schema mismatch are refused before spawning a writer.

Before upgrade, finish all active calls and process executions. Unknown,
reconciling, queued, quarantined leases and unfinished execution groups block
upgrade; never delete or replay them to force drain. Inspect their original
receipts. Preflight is read-only, walks all blocker pages, verifies package
RECORD, platform/runtime, installed files, supported version/schema direction,
verified backup and free space. Required free bytes are
max(1 GiB, expanded target + current state + 512 MiB, explicit minimum).
Connection leases are reported separately from execution leases.

```sh
python -B <root>/manager.py backup create --root <root>
python -B <root>/manager.py backup verify --root <root> --path <backup>
python -B <root>/manager.py upgrade preflight --root <root> \
  --package <target-bundle> --sha256 <target-wheel-SHA256>
python -B <root>/manager.py upgrade apply --root <root> \
  --package <target-bundle> --sha256 <target-wheel-SHA256> \
  --verification-file <root>/verify.json
```

Both preflight and apply accept `--min-free-bytes <bytes>`. Apply passes this
minimum to its online and stopped-instance preflight, and records both checks
in its result/transaction. A failed preflight preserves the current release and
the prior admission latch; an explicit minimum cannot be bypassed by apply.

The private 0600 verification JSON has exactly `home`, `adminHome`, `device`,
`workspace`, `workdir`: existing authorized native client/admin homes and the
explicit confirmed device/workspace. Apply waits for a live device lease,
reconfirms the original workspace root and performs the installed native
`verify` flow (files, pagination/search, edit/readback and a real Mac process).
The MCP authorization checks remain in force. It commits the current pointer
only after healthy startup, matching version/schema and that real workflow.

Apply holds an exclusive root lock. Schema22 uses a persisted
`lifecycle_control` admission latch; receipts/results still work while draining.
Schema21 has no online latch: stop normally and recheck the complete task and
lease state offline before backup/migration. The consistency backup includes
server configuration/SQLite/diagnostics, issuer configuration/SQLite/signing and
cookie materials/TLS, agent journals and private identities, plus startup
configuration and the original package reference. Every file is hashed and
SQLite quick_check/foreign_key_check must pass. Missing or corrupt backup
material fails before restoration changes live state. The immutable old release
is verified alongside the backup. Copy private material only through authorized
private channels; evidence retains hashes and public outcomes, never credentials.

For Linux server + Mac agent, the operator stops the Mac agent, snapshots its
home, then stops server/issuer and creates their consistent backup. Restore the
matching Mac snapshot while all writers remain stopped, preserving the original
agent/private directory inode. The acceptance driver exercises this procedure;
it does not claim a remote Linux agent can perform Mac native operations.

Schema21→22 creates a real, used maintenance table; there is **no down migration**.
A blind rollback is refused before an old process starts. Explicit recovery:

```sh
python -B <root>/manager.py rollback --root <root> --restore-backup <verified-previous-backup>
```

Rollback verifies hashes, schema, ownership and SQLite integrity first. It keeps
a separate forensic TARGET snapshot, preserves existing agent directory inodes,
restores the PREVIOUS package/config/data as a unit and starts the old version.
The recovery point is the snapshot time: later TARGET-only call records are not
present in the restored live database; they remain in the forensic snapshot and
sanitized evidence. Never claim snapshot restoration preserves newer records.
`transaction.json` records backed_up/migrated/healthy/committed or
recovery_required states. An interrupted/failed candidate requires explicit
recovery; rerunning apply cannot silently discard an unresolved transaction.
Never start PREVIOUS against schema22, even if current.json still points to it.

Fault drills run exclusively in this card's disposable copies. Production
mcp.meadeo.com/proxy.meadeo.com configuration remains read-only. M11 candidate
and rollback templates are reused by hash; a production cutover and real
ChatGPT web login/consent require the user's separate release action.

Evidence reproduction: `tools/m18/run.py --step 1..5`; steps build real bundles,
probe both installations, exercise live preflight refusals, restore schema21,
and run complete Mac/Linux server to real Mac agent upgrade/failure/rollback.
Use the dependency Python environment for live probes. Build inputs changing
requires rebuilding TARGET and rerunning all package-dependent acceptance.

Workspace boundary: external user workspace contents are not part of a role
state backup. Restoring older shared-policy pins while retaining newer shared
files correctly yields `file_changed`; do not delete those pins or bypass the
guard. Coordinate a separately authorized consistent workspace restore or have
the owner review the changed share. The acceptance uses conversation-private
TARGET writes, preserving the pre-upgrade external shared recovery point.

On schema22, `service drain --root <root>` explicitly closes admission and
`service resume --root <root>` reopens it. Result retrieval remains available;
new device/workspace work receives `lifecycle_draining`. Schema21 refuses these
online operations and always requires the offline recheck instead.
