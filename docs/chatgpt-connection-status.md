# ChatGPT 新 MCP 连接状态

更新：2026-09-17。Meadeo MCP 已通过实际 Chrome 界面创建、完成 OAuth，并成功同步服务端工具。

## 已完成

- ChatGPT 应用名称：**Meadeo MCP**。
- 连接地址：`https://mcp.meadeo.com/mcp`；使用 OAuth，不是匿名接口。
- 已在 NexusDock 的真实授权页批准 ChatGPT 的 MCP 访问，未导出浏览器凭据。
- ChatGPT 原生 `refresh_actions` 从 HTTP 424 / 上游 403 修复为 HTTP 200。
- 设置页已显示文件、终端、节点和任务工具及真实输入架构。
- 应用保持默认“允许低风险操作”，没有调整全局或旧 RDC 权限。

## 发现并修复的问题

此前健康检查和未认证 401 均可成功，但 OAuth 后的请求会进入 Go MCP SDK 的本机 Host 校验，收到 `Forbidden: invalid Host header "mcp.meadeo.com"`。
这不是 Cloudflare 拦截，也不是账号密码错误。没有更改 Cloudflare 安全配置。

现在链路为：

`Cloudflare Tunnel → 127.0.0.1:18778（严格 Host 代理）→ 127.0.0.1:18777（NexusDock）`

代理只接受 `mcp.meadeo.com`，向后端发送本机 Host，并固定受信任的 `X-Forwarded-Host` 和 `X-Forwarded-Proto`。OAuth 资源地址仍为公网域名；没有关闭认证或 SDK Host 防护。

## 运维与回滚

- 代理：用户服务 `nexus-ingress.service`；配置 `~/.local/share/meadeo-ingress/Caddyfile`。
- 启停与日志：`systemctl --user status nexus-ingress`、`journalctl --user -u nexus-ingress -n 50`。
- 隧道：`nexus-cloudflare.service`，已有代理启动依赖；两个服务均已启用且只监听回环地址。
- 旧隧道配置备份：`~/.cloudflared/nexus-config.pre-ingress-20260917T150758Z.yml`。
- 回滚配置前先确认文件；将服务上游从 18778 恢复到 18777 并重启隧道会恢复旧行为，包括旧 Host 错误，不能作为正常修复。
- Caddy v2.10.2 安装包已校验 SHA-256：`5c218bc34c9197369263da7e9317a83acdbd80ef45d94dca5eff76e727c67cdd`。
- 配置模板见 `deploy/ingress/`，不含隧道凭据。

## 不混淆的状态

此次通过的是 ChatGPT 原生 OAuth 和工具发现；当前正在生成的回复尚未加载新工具命名空间，因此还没有在本轮通过新工具执行 Mac 命令。当前会话的应用选择亦未获得确认，不能标记为已切换完成。

已安装应用无需重复创建或再次配对 Mac。下一次发送消息时应使用已连接的 Meadeo MCP；实际工具调用成功后再关闭生产验收 Issue #1。

证据：`reports/chatgpt-connection-acceptance.json`、`reports/production-public-after-ingress.json`。
