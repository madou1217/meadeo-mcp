# Security model

This repository supplies an onboarding/transport/verification layer. It does not replace OS access controls and is not a sandbox.

## Boundaries

AgentDock executes as its OS user. The default workspace is a convenience, not a filesystem allowlist. Use a dedicated unprivileged OS account or a container with explicitly selected mounts for stronger isolation. Browser automation and delegated coding agents are disabled in the generated node configuration.

Production NexusDock remains authenticated and behind HTTPS. The loopback HTTP exception in the disposable CI fixture is not applied to production. Tests create fresh credentials and temporary devices rather than importing real accounts.

Administrator passwords, management tokens, MCP access tokens and device credentials have different purposes. Never give an AI client the administrator password or management token. The CLI asks the owner for a one-time pairing code or an MCP-only token; it does not read browser sessions or sign in as the owner.

## Handling secrets

State is written atomically with private POSIX permissions or current-user Windows ACLs. Do not commit state, credentials, archives of production state, or raw process logs. The Git ignore rules are a convenience, not a secret scanner.

Downloads use pinned hashes and bounded extraction; path traversal, special entries, archive links and duplicates are refused. Authenticated HTTP requests never follow redirects to another origin. HTTPS verification remains enabled. The client identifies itself truthfully as MeadeoMCP.

## Known limits

The stdio adapter handles ordinary request/response MCP and JSON/SSE responses. It does not claim support for all bidirectional MCP extensions. User-service registration depends on normal OS permissions and has not been validated on every desktop configuration.

Production authenticated end-to-end verification and the native ChatGPT connector are not yet signed off. Passing isolated CI is not equivalent to production acceptance. Mobile controller access is not unrestricted mobile-device execution.

For an incident, disable affected nodes or stop the public tunnel, then rotate relevant credentials. Removing a client configuration alone is not proof of server-side token revocation.

## Third-party licenses

MIT covers this repository's original code only. AgentDock and NexusDock retain their own terms. NexusDock's standalone license status needs verification before source redistribution or derivative distribution.
