# 管理后台、流量统计与 MCP 执行日志

## 现状概览

Meadeo 目前没有独立的管理员 Web 控制台；管理能力由三部分组成：

1. **Issuer（`issuer.mcp.meadeo.com`）**：账号、外部登录绑定（Google / GitHub / Linux.do / Telegram）与 OAuth 令牌签发；账号资料在 `roles/issuer/issuer.sqlite3` 的 `accounts` 表，当前没有对外暴露账号管理 API。
2. **Server 管理 API（`admin:manage` scope）**：`/api/v1/status`、`/api/v1/metrics`、`/api/v1/audit/calls/<id>`、`/api/v1/calls`、设备/工作区管理，以及本次新增的流量与执行日志接口。
3. **`meadeo-mcp ctl` CLI**：管理员通过 admin profile 调用上述 API（`ctl status` / `ctl audit export` / `ctl calls list` / `ctl traffic` / `ctl accounts` / `ctl logs` 等）。

## 按账号流量统计与执行日志

### 服务端采集（`meadeo_mcp/server/telemetry.py`）

- 独立的 `telemetry.sqlite3`（位于 server home，0600，不修改主执行数据库 schema），异步批量写入，队列满或异常时静默降级，绝不影响工具调用。
- 记录每次 HTTP/MCP 请求（含 `/mcp` 与 `/api/v1/_*`，排除健康检查）：时间、账号 `subject`/`issuer`、`kind`（mcp/api/admin）、HTTP 方法、MCP 方法或路径、工具名、HTTP 状态、成功标记、错误码、耗时、请求字节数、响应字节数、`request_id`、`call_id`、脱敏参数预览（`content/new_string/old_string/input` 仅记录字符数，其余经 `redaction.redact_text` 脱敏并截断）。
- 汇总表：`daily_usage`（按 UTC 日期 + 账号的请求数、MCP 请求数、工具调用数、错误数、上下行字节）与 `accounts`（账号首次/最近出现时间与累计值）。
- 保留策略：`requests` 明细保留 30 天且最多 20000 条，`daily_usage` 保留 30 天。

### 管理员接口与命令

| API（需要 `admin:manage` token） | CLI | 内容 |
| --- | --- | --- |
| `GET /api/v1/admin/accounts` | `meadeo-mcp ctl accounts [--json]` | 每个账号的请求数、工具调用数、错误数、上下行字节、最近活跃时间 |
| `GET /api/v1/admin/traffic?days=14` | `meadeo-mcp ctl traffic [--days N] [--json]` | 按日汇总与按账号汇总（`requests/mcpRequests/toolCalls/errors/bytesIn/bytesOut`）及区间总计，`days` 范围 1–90 |
| `GET /api/v1/admin/logs?limit=100&subject=&tool=&before=` | `meadeo-mcp ctl logs [--limit N] [--subject S] [--tool T] [--json]` | 最近请求/工具执行明细（分页游标 `nextBefore`） |

> 注：字节数为应用层 HTTP 请求/响应体字节（`/mcp` JSON-RPC 与 API 负载），不含 TLS/TCP 协议头与 Caddy 层开销；账号显示名/邮箱等资料仍由 issuer `accounts` 表维护。

## 用户侧：MCP 调用日志透明化

- **API**：`GET /api/v1/me/calls` 与 `/api/v1/me/calls/<call_id>`（OAuth 用户 token，需要 `calls:read` scope）。只返回 `calls.read(actor, admin=False)` 作用域下当前账号自己的持久调用，结果沿用现有 `visible_snapshot` 权限投影脱敏（shell 输出、他人工作区、已撤权工作区不会泄露）；调用参数来自 `call_arguments` 并经脱敏预览；详情包含事件时间线与耗时。
- **客户端代理**：`client/server.mjs` 暴露 `GET /api/me/calls` 与 `GET /api/me/calls/<id>`，用浏览器会话令牌向上游 MCP server 拉取（401 自动刷新后重试一次）。
- **界面**：客户端新增「调用」导航页（桌面侧栏 / 移动端底部导航；概览页快捷入口也可进入）。列表显示状态徽标、四语言本地化工具名、耗时、相对时间与脱敏参数预览；点击展开调用 ID、工作区、请求 ID、格式化参数/结果与事件时间线。切换语言时列表与已展开详情原地重渲染，不丢失展开状态。

## 隐私与安全边界

- 管理员接口使用与 `/api/v1/status` 相同的 `admin:manage` OAuth audience，未授权请求返回 401/403 并计入 `diagnostic_access`/telemetry。
- 普通用户只能访问自己的调用记录；工具参数/结果在写入前经过现有脱敏规则与会话级权限投影。
