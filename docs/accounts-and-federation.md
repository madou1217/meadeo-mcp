# 账号体系与外部登录（Google / GitHub / Linux.do / Telegram）

Meadeo issuer 现在有独立的账号存储与外部身份登录能力，不再只有写死在 `issuer-v1.json` 中的 member/admin 两个本地账号。

## 账号模型

- 账号保存在 `issuer.sqlite3` 的 `accounts` 表：`subject`（UUID，即 OIDC `sub`）、`username`、`display_name`、`email`、`avatar`、`clients`（权限客户端）、`source`（`config` / `federated`）、`disabled` 等。
- 原有 `issuer-v1.json` 的本地账号（member/admin）启动时同步进表，密码仍使用 scrypt 哈希，可继续用用户名密码登录。
- 外部身份保存在 `account_identities` 表：`(provider, provider_subject) -> subject`。同一账号可以绑定多个登录方式。
- 首次通过外部 provider 登录时：
  - 若该 provider 身份已绑定账号，直接登录；
  - 若 provider 返回已验证邮箱且已有同邮箱账号，自动绑定到该账号；
  - 否则自动创建一个 member 账号（`clients=["meadeo-rpc"]`，用户名由 provider 用户名/邮箱生成并去重）。
- 禁用配置：`federation.autoProvision=false` 可关闭自动建号（只允许已绑定的身份）；`federation.linkVerifiedEmail=false` 可关闭按邮箱自动合并。
- 登录页显示已配置 provider 的按钮；授权同页面显示 `Signed in as ...`。

## 已内置的 provider

| provider | 协议 | 授权端点 | 默认 scopes | 回调地址（需登记到 provider） |
| --- | --- | --- | --- | --- |
| `google` | OIDC (userinfo) | `https://accounts.google.com/o/oauth2/v2/auth` | `openid email profile` | `https://issuer.mcp.meadeo.com/auth/federation/google/callback` |
| `github` | OAuth2 | `https://github.com/login/oauth/authorize` | `read:user user:email` | `https://issuer.mcp.meadeo.com/auth/federation/github/callback` |
| `linuxdo` | OAuth2 | `https://connect.linux.do/oauth2/authorize` | `user` | `https://issuer.mcp.meadeo.com/auth/federation/linuxdo/callback` |
| `telegram` | OIDC (id_token) | `https://oauth.telegram.org/auth` | `openid profile` | `https://issuer.mcp.meadeo.com/auth/federation/telegram/callback` |

说明：

- GitHub 使用 `/user` + `/user/emails`（取 verified primary email）；Linux.do 使用 `https://connect.linux.do/api/user`（返回 `id/username/name/avatar_template`）；Telegram 使用 `https://oauth.telegram.org/.well-known/jwks.json` 验签 id_token（无 userinfo 端点）。
- Telegram 在 BotFather 的 Login Widget / Allowed URLs 中同时登记 `https://issuer.mcp.meadeo.com` 与回调地址，Client ID/Secret 来自 BotFather。
- Google 在 Google Cloud Console 创建 OAuth Client（Web application），Authorized redirect URI 填上表回调；GitHub 创建 OAuth App；Linux.do 在 Connect.Linux.Do 申请应用。

## 配置

编辑生产 issuer 配置 `/home/ubuntu/.local/share/meadeo-prod/roles/issuer/issuer-v1.json`，增加 `federation` 顶层字段（保持 0600 权限，配置总大小仍受 16384 字节限制）：

```json
{
  "federation": {
    "autoProvision": true,
    "linkVerifiedEmail": true,
    "providers": {
      "google": {"clientId": "xxx.apps.googleusercontent.com", "clientSecret": "GOCSPX-..."},
      "github": {"clientId": "Iv1....", "clientSecret": "..."},
      "linuxdo": {"clientId": "...", "clientSecret": "..."},
      "telegram": {"clientId": "123456789", "clientSecret": "..."}
    }
  }
}
```

只配置有凭据的 provider；缺少 `clientId`/`clientSecret` 的条目会被忽略（`enabled=true` 但缺凭据会拒绝启动，避免静默失效）。修改后重启：

```bash
sudo systemctl restart com.meadeo.prod.issuer
```

也可以使用仓库脚本（在 issuer 所在主机运行）：

```bash
python3 scripts/configure_federation.py redirect-uris
python3 scripts/configure_federation.py set google --client-id ID --client-secret SECRET --restart
python3 scripts/configure_federation.py set github --client-id ID --client-secret SECRET --restart
python3 scripts/configure_federation.py set linuxdo --client-id ID --client-secret SECRET --restart
python3 scripts/configure_federation.py set telegram --client-id ID --client-secret SECRET --restart
python3 scripts/configure_federation.py list
```

### 自定义 OIDC / OAuth2 provider（"and so on"）

`providers` 中任意 key 都可以配置自定义 provider：

```json
{
  "my-oidc": {
    "type": "oidc",
    "label": "My SSO",
    "clientId": "...",
    "clientSecret": "...",
    "discoveryUrl": "https://sso.example.com/.well-known/openid-configuration",
    "scopes": ["openid", "profile", "email"]
  },
  "my-oauth2": {
    "type": "oauth2",
    "label": "My OAuth",
    "clientId": "...",
    "clientSecret": "...",
    "authorizeUrl": "https://oauth.example.com/authorize",
    "tokenUrl": "https://oauth.example.com/token",
    "userApi": "https://oauth.example.com/api/me",
    "scopes": ["profile"],
    "profileKind": "generic-oauth2",
    "subField": "id",
    "usernameField": "username",
    "nameField": "name",
    "emailField": "email",
    "avatarField": "avatar_url"
  }
}
```

支持 `authorizeUrl/tokenUrl/userinfoUrl/jwksUrl/discoveryUrl/issuer/scopes/pkce/tokenAuth`（`post` 或 `basic`）等覆盖项；测试可临时把端点指向回环 HTTP mock（生产请使用 HTTPS）。

## 多账号与已有客户端

- 通过动态注册/预登记回调的 AI 客户端（ChatGPT、Gemini 等）现在允许任意 member 账号登录并授权；他们各自得到独立 `sub` 的 token/refresh token，不再只限于最初 member 账号。
- 新账号没有设备和已确认工作区，需要管理员调用 `ctl devices create-pairing --owner-subject <subject>` 配对设备并登记工作区。
- 可靠上下文（M16）的 AI 客户端 bridge target 仍绑定原始 member（`17bd66e2-...`）的设备/工作区；如果要用新账号通过 ChatGPT/Gemini 操作其设备，需要为该账号建立独立的 host adapter/target（当前未自动创建）。
- `issuer-v1.json` 中的本地 `admin` 仍拥有 `meadeo-ctl` 管理权限；外部登录默认只创建 member 账号（`meadeo-rpc`）。

## 实测记录（2026-12-31/2027-01-01）

在 EC2 生产 issuer 上用临时 mock OIDC/OAuth2 provider 走通 4 个 provider 的真实端到端：
登录页 provider 按钮（Google/GitHub/Linux.do/Telegram）→ 外部登录回调 → 自动建号 → consent 页显示 `Signed in as Mock ...` → 回调 `code/state` → token exchange 200 → refresh 200；测试账号和 mock provider 配置已清理恢复。生产配置目前未填真实 OAuth 凭据，所以线上登录页暂时只显示本地用户名/密码，填入任何一组真实凭据并重启后即出现对应按钮。
