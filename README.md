<p align="center">
  <img src="deploy/brand/meadeo-logo.svg" width="88" alt="Meadeo Remote" />
</p>

<h1 align="center">Meadeo Remote</h1>

<p align="center"><b>让你的 AI 助手安全地操作你自己的电脑</b><br/>读取与编辑文件 · 浏览目录 · 执行命令，一切都在你授权的范围内。</p>

<p align="center">
  <a href="https://client.mcp.meadeo.com"><b>打开网页客户端</b></a> ·
  <a href="docs/connecting-ai-clients.md">连接 AI 客户端</a> ·
  <a href="docs/accounts-and-federation.md">账号与登录</a> ·
  <a href="#快速开始">快速开始</a>
</p>

![Meadeo Remote 概览](docs/images/overview.png)

## 这是什么

**Meadeo Remote** 把你自己的电脑接入 AI 客户端。你在 ChatGPT、Claude、Gemini、Codex 等支持 MCP 的 AI 里添加一个服务地址并完成登录授权，就可以让 AI 查看你登记的设备和 workspace，在授予的权限内浏览目录、读写文件、执行命令。

- **电脑不需要公网 IP，不开放入站端口**：设备端主动向服务端建立出站连接。
- **权限最小化**：只有你显式登记并授权的工作区才对 AI 可见、可写。
- **标准协议**：MCP（Streamable HTTP）+ OAuth 2.1 + PKCE，主流 AI 客户端零配置接入。
- **随时可撤销**：在服务端撤销设备、工作区或授权，立即生效。

## 界面一览

**登录**：支持 Google、GitHub、Linux.do、Telegram，以及自定义 OIDC / OAuth2 登录。

![登录](docs/images/login.png)

**文件**：在当前已授权工作区中浏览目录、预览文本文件，支持行号、自动换行、放大预览与大文件分段加载；多工作区可随时切换。

![文件](docs/images/workspace-files.png)

**MCP 工具**：列出当前账号可调用的全部 MCP 工具，支持搜索。

![工具](docs/images/tools.png)

**其他视图**：概览（如上图）显示在线设备、已登记工作区与可用工具数量；设备与工作区页展示在线状态、工作区路径、权限与确认状态；账户页展示登录身份、端点、Client ID、权限范围，并支持重新登录与退出。

## 工作原理

![Meadeo Remote 架构](docs/images/architecture.svg)

1. AI 客户端连接 `https://mcp.meadeo.com/mcp`，通过 OAuth 2.1 在 `https://issuer.mcp.meadeo.com` 完成登录授权。
2. 服务端校验令牌后，把 MCP 请求按**设备 + 工作区**派发给你电脑上的设备端。
3. 设备端从你的电脑**主动出站**连接服务端，因此不需要端口映射或公网地址。
4. 设备端只在已登记、已确认且授予对应权限的工作区内执行文件与命令操作。
5. 网页客户端 `https://client.mcp.meadeo.com` 用同一套账号登录，随时查看设备、文件与工具。

## 快速开始

### 1. 在 AI 客户端里连接

在客户端中添加远程 MCP 服务器，地址填：

```
https://mcp.meadeo.com/mcp
```

按提示登录并同意授权即可，无需填写 Client ID 或密钥（动态客户端注册会自动完成）。

```bash
# Codex CLI
codex mcp add meadeo --url https://mcp.meadeo.com/mcp

# Claude Code
claude mcp add --transport http meadeo https://mcp.meadeo.com/mcp
```

ChatGPT、Gemini、Claude、Perplexity、Kimi 等平台的详细步骤与排障见 [连接 AI 客户端](docs/connecting-ai-clients.md)。

### 2. 打开客户端查看

**在线版**：直接访问 <https://client.mcp.meadeo.com>，用同一账号登录。

**本机版**（零依赖，只需要 Node.js）：

```bash
cd meadeo-mcp
./client/start.sh          # 打开 http://127.0.0.1:9610
```

说明与全部环境变量见 [客户端文档](docs/local-client.md)。

### 3. 接入你的电脑（设备端）

服务端与设备端来自同一个 Python 包 `meadeo-mcp`。完整安装、服务部署、一次性配对与工作区授权的命令见：

- [本机授权与部署](docs/M3-oauth.md) — 启动 issuer 与 server
- [设备配对、工作区与撤权](docs/M4-agent.md) — `agent pair`、`agent run`、`ctl workspaces add`
- [Windows 设备接入（原生 / WSL2）](docs/windows-device.md)

## 部署与运维

当前生产环境部署在一台云服务器上，由 systemd 管理四个服务：

| 服务 | 作用 |
| --- | --- |
| `com.meadeo.prod.issuer` | OAuth 2.1 / OIDC 授权服务（`issuer.mcp.meadeo.com`） |
| `com.meadeo.prod.server` | MCP 服务端（`mcp.meadeo.com/mcp`） |
| `com.meadeo.prod.ingress` | Caddy 反向代理与自动 HTTPS 证书（ACME / ARI 自动续期） |
| `com.meadeo.prod.client` | Meadeo Remote 网页客户端（`client.mcp.meadeo.com`） |

**证书与配置备份**：`com.meadeo.prod.caddy-backup.timer` 每天 03:40 UTC 备份 Caddy 配置、ACME 证书与账户数据（保留最近 14 份，含 SHA-256 校验）。手动触发：

```bash
sudo systemctl start com.meadeo.prod.caddy-backup.service
```

## 项目结构

```
meadeo_mcp/         Python 服务端、设备端、CLI 与 MCP 工具
client/             Meadeo Remote 网页客户端（Node.js + 原生 SPA）
deploy/
  m3-issuer/        OAuth 2.1 / OIDC 授权服务（oidc-provider）
  chatgpt/          MCP 客户端连接配置与说明
  brand/            品牌资源
docs/               使用、部署与验收文档
scripts/            账号合并、客户端注册与验收脚本
locks/              依赖版本与哈希锁
tests/              Python 测试
```

## 文档

| 主题 | 文档 |
| --- | --- |
| 连接各类 AI 客户端与排障 | [docs/connecting-ai-clients.md](docs/connecting-ai-clients.md) |
| 账号体系与外部登录（Google / GitHub / Linux.do / Telegram） | [docs/accounts-and-federation.md](docs/accounts-and-federation.md) |
| OAuth 授权、issuer 与 server 部署 | [docs/M3-oauth.md](docs/M3-oauth.md) |
| Mac 设备配对、工作区与撤权 | [docs/M4-agent.md](docs/M4-agent.md) |
| 网页客户端（在线 / 本机） | [docs/local-client.md](docs/local-client.md) |
| 工具架构与扩展新工具 | [docs/tools-architecture.md](docs/tools-architecture.md) |
| 管理后台、流量统计与 MCP 执行日志 | [docs/admin-and-telemetry.md](docs/admin-and-telemetry.md) |
| Windows 设备接入（原生 / WSL2） | [docs/windows-device.md](docs/windows-device.md) |
| 安全边界 | [SECURITY.md](SECURITY.md) |

## 安全边界

设备、登录和工作区权限不能替代同账号多对话隔离。请在独立且仅属当前用户的目录中保存服务端、issuer、设备端与各客户端配置和令牌，不要把管理员令牌或配对文件交给 AI 客户端；只授予必要的文件权限，并在设备或授权泄露时及时在服务端撤销。详见 [SECURITY.md](SECURITY.md)。

## License

[MIT](LICENSE)
