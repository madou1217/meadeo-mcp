# M19 isolated acceptance

The entry point is `runtime/m4-r3.HSCUEJiH/venv/bin/python -B tools/m19/run.py --step N` (N = 1…5). These are real acceptance drivers, not tests under `tests/`. Every role stack uses private homes below the repository's ignored `runtime/`, dynamic loopback ports, and a real Mac agent. Workspaces and tool caches use private temporary directories. Each stack stops its own roles in `finally`. No production routes, shared Git index, requirement state, remote existing service or AWS host is changed.

Revision 2 uses checkpoint `75f8130acc5300a7c513418e06ab824865e4c24b`. `revision2-preflight.json` records the exact initial gate: all 8,515 paths matched content and Git mode, with no extra visible paths. The input manifest preserves those initial bytes, including historical M19 evidence. Step 1 records this revision's tool restoration and fresh publication GETs. Do not rerun the initial gate after product changes. `workspace-closure.json` compares every input with an explicit source/driver set and the exact evidence paths in `revision2-change-register.json`; final evidence hashes are in `evidence-index.json`.

## Product bridge

```sh
python3 -m meadeo_mcp --home <private-client-home> bridge --url <explicit-server-origin> --timeout 35
```

The client home must have an origin-bound OAuth login. Device/workspace tools additionally require the existing registered host adapter, enrolled conversation, and confirmed target. The bridge reads credentials from that home, signs the final encoded HTTP body, creates a fresh idempotency key for an effectful request, and never retries execution automatically. Ordinary requests and protocol notifications are newline-delimited UTF-8 JSON-RPC. stdout is protocol only; diagnostics use stderr. `notifications/cancelled` closes the matching upstream socket and returns `-32800` for the pending request. Closing stdin or SIGINT cancels outstanding observers and exits; it does not undo an accepted durable effect.

The wheel in `evidence/m19/artifacts/` contains both bridge and transport modules. Its source/RECORD check and source-external CLI import are in `package-closure.json`. It is a review artifact, not a production release or commit receipt.

Revision 2 validates `tools/call` names and arguments before signing or idempotency selection. Invalid types return `-32602`; unexpected worker exceptions return a generic `-32603`, with diagnostics only on stderr. Every Future is observed, and terminal replies are claimed before writing. An active HTTP exchange retains its actual socket across `getresponse()` even when `Connection: close` transfers ownership to the response. Cancellation shuts down that socket; the worker then closes the response and connection in `finally`, avoiding concurrent `HTTPResponse.fp` cleanup. The labelled fault fixture covers JSON/SSE stalled and dripping response bodies, a 0.5-second total timeout, notification cancellation, EOF, SIGINT, empty active handles, and cancellation before socket publication. All exit checks require completion within two seconds. These fixtures do not stand in for the real server/agent paths.

## Official tool paths

Inspector is locked to **2.21.0**, including its actual official `@modelcontextprotocol/client` **2.6.0** dependency. To restore the removed tool installation, create a private installation directory, copy `evidence/m19/inspector-package.json` to its `package.json` and `inspector-package-lock.json` to its `package-lock.json`, then run `npm ci --prefix <install> --cache <private-cache>`. Use the fixed Node recorded in the evidence. The package's engine warning is retained: these paths worked on the mandated Node 24.15.0, which is below Inspector's declared supported Node 24 range.

The actual Inspector CLI command shape is:

```sh
node <install>/node_modules/@modelcontextprotocol/inspector/clients/launcher/build/index.js --cli --config <private-session.json> --server m19 --stored-auth-only --quiet --protocol-era modern --method tools/list
```

The private config's `mcpServers.m19` is either `{type:"streamable-http",url:"<origin>/mcp",headers:{Authorization:"Bearer <temporary-token>"}}` or a `stdio` command running the bridge with its private home. Never put a real token in a public command, evidence file or shell history. Modern official SDK clients use `server/discover` negotiation rather than legacy `initialize`; the evidence labels that distinction explicitly.

The official CLI verifies negotiation, listing and `server_info` on both paths. `sdk-driver.mjs <private-settings.json>` separately uses the official SDK Client to read `shared/m19.txt` and execute/read a deterministic process on the same real Mac device. HTTP fetch sends directly to the server; `sign.py` only supplies headers over a private subprocess pipe. The stdio SDK path spawns the product bridge. Settings fields, exact executable paths, final tool calls and real call/request IDs are in the two `inspector-*.json` reports. The settings contain only paths, identifiers and the expected fixture digest; OAuth credentials remain in the role home.

## Limits and manual cells

The installed `codex` entry delegates through an AIH wrapper. The attempted isolated CLI run exited 0 but did not expose/call `m19`; it is **not_verified**. Its events, wrapper finding and the expressly permitted official SDK fallback are separate in `codex-client-call.json`. The wrapper, global config and account were not modified. `sdk-server-info.mjs` identifies itself as a session SDK driver, never as a successful Codex CLI invocation.

The cancellation check closes a live SSE response after its accepted-call progress frame, sends the cancellation notification, then observes the original `call_id`. A durable process may survive its HTTP observer, so the driver explicitly calls `kill_process`, verifies `process_cancelled`/`group_gone`, and checks that the queue is empty. The large-output fixture uses 64-byte lines: existing redaction intentionally masks unbroken pending lines over 1,024 bytes. Pagination checks 278,528 produced bytes, 262,144 retained bytes, 16,384 dropped bytes, explicit truncation and 32 continuous byte pages.

`chatgpt.com` user login/consent, public HTTPS/Cloudflare deployment, and a separate legacy HTTP+SSE transport remain **manual_required / not_verified**. Local old-version handshakes do not establish those client/transport results. The operator checklist is `evidence/m19/manual-client-checklist.json`.

Historical failed attempts are retained and inventoried in `revision2-preflight.json`; they cannot establish a passing result for a new digest. The historical npm lock used temporary directory prefixes in its package keys. Revision 2 normalizes only those keys, preserves all package versions and integrity values, and completes an actual `npm ci` in the independent installation directory. The original lock is available in the input checkpoint and its hash is retained. Only final reports matching `evidence-index.json` support passing matrix cells. Cleanup checks only this revision's recorded processes and ports, avoiding stale historical PID reuse. Tool installations, role homes and runtime logs are intentionally removed at delivery; JSON evidence, the npm lock and wheel remain.
