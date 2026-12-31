# Connecting AI clients to Meadeo MCP

This is the standard onboarding guide for connecting any AI web or CLI client to the hosted Meadeo MCP server.

## Universal endpoint and OAuth facts

| Item | Value |
| --- | --- |
| MCP endpoint | `https://mcp.meadeo.com/mcp` |
| OAuth issuer | `https://issuer.mcp.meadeo.com` |
| Authorization Server Metadata | `https://issuer.mcp.meadeo.com/.well-known/oauth-authorization-server` (also OIDC discovery) |
| Protected Resource Metadata | `https://mcp.meadeo.com/.well-known/oauth-protected-resource/mcp` and `https://mcp.meadeo.com/.well-known/oauth-protected-resource` |
| Authorization endpoint | `https://issuer.mcp.meadeo.com/auth` |
| Token endpoint | `https://issuer.mcp.meadeo.com/token` |
| Registration endpoint | `https://issuer.mcp.meadeo.com/reg` |
| Resource / audience | `https://mcp.meadeo.com/mcp` |
| Token endpoint auth method | `none` (public client, **no client secret**) |
| Scopes | `openid offline_access devices:read calls:read files:read files:write process:exec` |
| Interactive onboarding page | `https://issuer.mcp.meadeo.com/connect` |

### Zero-config onboarding

1. In the AI client, add a remote MCP server / custom connector with URL `https://mcp.meadeo.com/mcp`.
2. Choose **OAuth**.
3. If the client supports Dynamic Client Registration (DCR), connect directly. The issuer accepts DCR for any exact HTTPS redirect URI or loopback HTTP redirect URI and creates a public client bound to the Meadeo member account.
4. Sign in as `member`, review the requested scopes, and click **Allow**.
5. Verify `tools/list` exposes the 25 Meadeo tools and call `list_workspaces` / `list_directory` to confirm device access.

No callback pre-registration, slot editing, server restart, or manual Client ID is required for DCR-capable clients. Dynamic client creation has a cap of 64 clients; every authorization still requires member login and explicit consent.

### Clients that only accept a pre-registered Client ID

Use the helper against the public registration endpoint:

```bash
python3 scripts/register_ai_client.py https://claude.ai/api/mcp/auth_callback --name "Claude"
```

It prints the `client_id`, with `client_secret: null` and `token_endpoint_auth_method: none`, plus all endpoint values. The exact callback shown by the client must be used.

### Manual endpoint fallback

If a client asks for OAuth endpoints manually, fill:

| UI field | Value |
| --- | --- |
| Authorization URL / 授权网址 | `https://issuer.mcp.meadeo.com/auth` |
| Token URL | `https://issuer.mcp.meadeo.com/token` |
| Registration URL / 注册地址 | `https://issuer.mcp.meadeo.com/reg` |
| Authorization Server Base URL / 授权服务器基础地址 | `https://issuer.mcp.meadeo.com` |
| Resource / 资源 | `https://mcp.meadeo.com/mcp` |
| Scopes | `openid offline_access devices:read calls:read files:read files:write process:exec` |

## Per-platform notes

Status reflects what was actually exercised on the production EC2 deployment on 2026-12-31.

| Platform | Status | Onboarding |
| --- | --- | --- |
| **ChatGPT Web** | Verified end-to-end | Settings → Plugins → Add custom MCP server → URL `https://mcp.meadeo.com/mcp` → Authentication OAuth → Advanced OAuth settings → Registration method **Dynamic Client Registration (DCR)**. Confirm endpoints above if prefilled fields look wrong. Create the connector, click Connect, sign in as member, click Allow. ChatGPT currently uses fixed callback `https://chatgpt.com/connector_platform_oauth_redirect` (and may show a per-connector `https://chatgpt.com/connector/oauth/<id>` callback); both work through dynamic DCR. |
| **Gemini Web** | Verified end-to-end | Gemini Apps Developer Mode / custom MCP app → add MCP server URL `https://mcp.meadeo.com/mcp` → OAuth. Uses the Google custom-app callback; handled by dynamic DCR. |
| **Claude Web** | Not verified live (no account on this deployment) | Claude → Connectors → Add custom connector → URL `https://mcp.meadeo.com/mcp` → login method OAuth → choose **Automatic registration (DCR)** (or Your own OAuth client with callback `https://claude.ai/api/mcp/auth_callback`). |
| **Perplexity Web** | Vendor docs only | Perplexity → Add custom remote connector → MCP server URL `https://mcp.meadeo.com/mcp` → OAuth (or use API key only if the server supports it; Meadeo uses OAuth). |
| **Kimi Web / Kimi Work** | Vendor docs only | Kimi Plugins → connect existing MCP server / create plugin → URL `https://mcp.meadeo.com/mcp` → OAuth. |
| **豆包工作台** | Vendor docs only | 插件·技能·伙伴 → 新建自定义连接器 → 类型 HTTP → URL `https://mcp.meadeo.com/mcp`. Use OAuth if offered; static headers are not supported by Meadeo OAuth. |
| **Mistral Le Chat** | Vendor docs only | Connectors in AI Studio / Le Chat with custom MCP server URL `https://mcp.meadeo.com/mcp`; OAuth may require workspace/admin setup. |
| **Grok (grok.com)** | Vendor docs only | Business/Enterprise: team admin adds a custom MCP server in console.x.ai → Grok → Connectors → Other/custom MCP URL `https://mcp.meadeo.com/mcp`; users then connect at grok.com/connectors. |
| **Microsoft Copilot Studio** | Vendor docs only | Agent Tools → Add Model Context Protocol server → Streamable HTTP URL `https://mcp.meadeo.com/mcp`; OAuth/DCR availability depends on Copilot Studio configuration. |
| **Codex CLI / ChatGPT desktop Codex / Codex IDE** | Standard MCP config; CLI path verified by docs, not live authorized on this deployment | `codex mcp add meadeo --url https://mcp.meadeo.com/mcp`, or in `~/.codex/config.toml`: `[mcp_servers.meadeo]\nurl = "https://mcp.meadeo.com/mcp"\nauth = "oauth"`. If a pre-registered callback/client is requested, register its printed callback with `scripts/register_ai_client.py` and pass the returned ID via `--oauth-client-id`. |
| **Claude Code CLI** | Vendor docs only | `claude mcp add --transport http meadeo https://mcp.meadeo.com/mcp\n` then authorize OAuth on first use. Use the exact callback printed by the client if pre-registration is requested. |
| **Self-hosted web UIs (LibreChat, LobeChat, Open WebUI, Dify, Chatbox)** | Not live verified | Add remote Streamable HTTP MCP server `https://mcp.meadeo.com/mcp`; use OAuth discovery if supported, otherwise configure the manual endpoints/register the callback with the helper. |

## Troubleshooting

| Symptom | Cause / resolution |
| --- | --- |
| Login succeeds, then consent page says **Request could not be verified** | Old browser JS bug (fixed in commit `7841bef`): disabling the Allow button hid `approve=yes`. Refresh with the current issuer and start a fresh connection from the AI app. |
| Error page says "Gemini" while using ChatGPT | Fixed in commit `fbb11a2`; current pages use neutral wording. Start a fresh connection to avoid a cached old error page. |
| DCR returns `invalid_client_metadata` | Redirect URI must be a single exact URL: HTTPS, no fragment/query, exact spelling, or a loopback HTTP URL (`127.0.0.1` / `localhost`). |
| DCR returns `invalid_client` / 401 | This was the old initial-access-token policy (commit `29ca614` + `620636f` removed the requirement for dynamic callbacks). Ensure you are talking to the current issuer. |
| Tools list succeeds, `list_devices`/`list_workspaces` succeed, but `list_directory`/`start_process` return `authorization_changed` | Old M16 dispatch target-grant binding; fixed in commit `0d4a403`. Server restart/redeploy is required. |
| Client remembers old error or stale client registration | Start a fresh connection from the app; if the app reuses a cached client with an outdated callback, remove/reconnect the connector in the app. |

## Verification checklist

- `tools/list` returns 25 tools.
- `list_devices` shows the Meadeo Mac device online.
- `list_workspaces` returns the confirmed workspace.
- `list_directory` returns entries.
- `read_file` works, and `start_process` returns `process_state=exited` with the expected exit code.
- Do not grant more scopes than needed; all scopes are consented explicitly.

## Related code and docs

- Issuer registration policy / DCR: `deploy/m3-issuer/registration.mjs`
- Issuer pages: `deploy/m3-issuer/issuer.mjs` (also served at `/connect`)
- Protected resource metadata: `meadeo_mcp/server/httpd.py`
- Helper: `scripts/register_ai_client.py`
- Accounts and social sign-in: `docs/accounts-and-federation.md`, `scripts/configure_federation.py`
