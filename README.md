# Meadeo MCP

**2026-12-03 实测**：公网 `mcp.meadeo.com/mcp` 和 OAuth 发现端点均返回 404。本仓库在 Mac 回环环境运行自有 server 与 agent。旧设备仍可使用 AgentDock 接入命令。M0 交付的是[架构决策](docs/M0-architecture.md)、[协议与版本锁](docs/M0-protocol.md)、[接口与迁移契约](docs/M0-target-contract.md)以及[路由观测与切流门禁](docs/M0-rollout.md)，待独立 Review。

> **2026-09-17 连接更新：**ChatGPT 的 Meadeo MCP 应用已实际创建并完成 OAuth，已修复认证后 `invalid Host header` 造成的 403，原生工具发现通过。实际 Mac 工具执行和本轮会话切换仍需独立确认。详见 [ChatGPT 连接状态](docs/chatgpt-connection-status.md)。


旧部署在 AWS 运行 NexusDock，设备端使用 AgentDock。下方列出其管理地址和 MCP 地址。

**管理后台：** https://mcp.meadeo.com/login  
**MCP 地址：** `https://mcp.meadeo.com/mcp`

[完整操作手册](docs/操作手册.md) · [平台与验收矩阵](docs/平台与验收.md) · [安全说明](SECURITY.md) · [自动测试](https://github.com/madou1217/meadeo-mcp/actions)

## 本机自有服务

Mac 正式服务与自有 agent 使用同一个 CPython 3.13 环境，需按 SDK 和 WebSocket 两份锁安装。已有 M3 实例先停止自己的服务进程，保留角色目录，安装依赖后执行迁移。参见[环境安装、升级、设备配对与在线查询](docs/M4-agent.md)。

M13 的 workspace 搜索使用 V9 存储。升级时先运行 `server migrate`。Mac agent 需要已安装的 `rg`，可从 `/opt/homebrew/bin` 或 `/usr/local/bin` 等系统程序目录发现。客户端需有 `files:read` 和已确认的 workspace 读权限。用 `start_search` 启动文件名或内容搜索，再将响应中的 `search_id`、`nextCursor` 传给 `get_more_search_results`。同一游标可重读。按 `hasMore` 翻页，按 `searchState` 和 `reason` 判断扫描结局。用 `list_searches` 查看当前 workspace 的会话，以 `stop_search` 取消运行中的搜索。终态页保留 120 秒。

M3 在 Mac 上通过自托管 OAuth/OIDC issuer 分别授权 MCP 客户端和管理员。部署、登录、刷新、撤销与验收命令见[本机 OAuth 操作说明](docs/M3-oauth.md)。

M2 的回环服务通过 MCP 2026-07-28 提供发现、工具列表和 `server_info`。启动、签发五分钟测试授权和使用 `rpc` 的命令见[本机 MCP 操作说明](docs/M2-local-mcp.md)。

## 接入旧 AgentDock 设备

安装 Python 3.10+，下载并解压本仓库，进入目录。Mac / Linux：

```bash
python3 meadeo.py setup --name my-device --autostart
```

Windows PowerShell：`py -3 meadeo.py setup --name my-pc --autostart`。
先在后台生成一次性配对码，再按终端提示输入；工具不读取管理员密码。

## 验收

```bash
python3 meadeo.py doctor
python3 meadeo.py verify-local
python3 meadeo.py token
python3 meadeo.py verify --node NODE_ID --workdir /absolute/test/directory --report reports/local-acceptance.json
```

未提供节点和目录的 `verify` 只发现设备，会返回未完成，不能当成读写验收。ChatGPT 原生连接器需要另行实测。

## 本次迭代

六种桌面 OS/CPU 的固定版本安装、SHA-256 校验和防路径穿越解压；用户级常驻服务；HTTP/SSE 与 stdio 适配；文件读写、同步命令、异步会话与隔离网关验收；跨平台 CI；日志轮转与私密配置。

CI 使用一次性账户、容器和设备，不连接生产站点，不存储生产凭据。生产公网报告与隔离网关报告分别保存，不能互相代替。

手机和平板作为网页控制端，不等于能读取整个手机系统。支持范围和未验收项见平台矩阵。

本仓库自己的代码采用 MIT；依赖软件保留各自许可证，未复制或重新许可 NexusDock 服务端源码。
