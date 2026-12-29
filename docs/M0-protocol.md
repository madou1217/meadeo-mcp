# M0 · 首发协议与依赖锁

首发选择 **MCP 2026-07-28 / Streamable HTTP**。M2 接入官方 Python SDK `mcp==2.3.0`，使用 Inspector `2.17.0` 的 modern 模式进行独立验收。SDK 的版本表和 modern HTTP 处理器覆盖该版；项目自身的协议互通仍须在 M2 和 M19 上线前实测。0.1.0 的客户端与安装入口继续使用标准库。版本依据见[正式规范](https://modelcontextprotocol.io/specification/2026-07-28)、[SDK 标签源码](https://github.com/modelcontextprotocol/python-sdk/blob/v2.3.0/src/mcp/server/_streamable_http_modern.py)、[版本表](https://github.com/modelcontextprotocol/python-sdk/blob/v2.3.0/src/mcp-types/mcp_types/version.py)和[同版 Inspector CLI](https://github.com/modelcontextprotocol/inspector/blob/2.17.0/clients/cli/README.md)。

| 决策 | 首发 2026-07-28 | legacy 2025-11-25（M19 兼容验收） |
| --- | --- | --- |
| 建立和发现 | 每个请求自述版本、客户端和能力。可调用 `server/discover`；无需初始化握手。未知现代版本按 `-32022` 返回可支持版本。 | 先 `initialize`，检查返回版本，发送 `notifications/initialized`；协商失败则结束。现有 `HttpMCP.initialize` 提议的是更早的 2025-03-26，单列测试。 |
| HTTP 路由 | 每条请求独立 POST 到 `/mcp`，Accept 同时含 JSON 和 SSE。`params._meta` 使用规范命名空间的 protocolVersion、clientInfo、clientCapabilities；`MCP-Protocol-Version` 与 body 一致，`Mcp-Method` 及工具调用的 `Mcp-Name` 与载荷互校。缺失或不一致依规范报错；非法 Origin 返回 403。 | 初始化后每次 HTTP 请求带协商版本。server 可发 `Mcp-Session-Id`，客户端后续回传；有状态会话过期 404 时重新初始化，服务端可允许 DELETE 清理。GET 可提供独立 SSE，未提供时返回 405。 |
| 消息与断开 | POST 返回单个 JSON 或仅与该请求有关的 SSE，最终回复匹配 RPC id。无独立 GET 流、协议 session 或 Last-Event-ID 续接。关闭响应流取消该请求；stdio 用 `notifications/cancelled` 指明 requestId。 | SSE 断开本身不意味着取消；显式发送 `notifications/cancelled`，不得取消 initialize。实现有事件 ID 时可选择支持流恢复。只有实际启用对应任务协议才用其 tasks/cancel。 |
| 持久任务 | M8 的异步操作返回产品 `call_id`、状态与查询路径，按控制平面持久事件重连。首发只声明实现的 tools，无标准 Tasks 扩展承诺。 | 旧会话只参与传输。应用的 call、process、search 与暂停/恢复均使用产品 ID；不声明 2025 实验性 Tasks。 |

两个协议年代由明确的适配器分流。M2 新 rpc 和 Inspector 验收显式选 modern。M19 单测 legacy 握手、stdio 转接及实际旧客户端，记录版本、授权、请求/调用 ID 和失败原因。在公开兼容声明前，逐格保存真实响应。401/403、超时和副作用请求失败均不得触发带旧 token 的协议降级或重放。[现代版本选择](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)、[现代 HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)、[现代取消](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation)、[旧生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)、[旧 HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)、[旧取消](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation)。

实装探针对锁定 SDK 发送一次进程内 ASGI `server/discover`。返回的 `result.supportedVersions` 包含 2026-07-28，serverInfo 位于 `result._meta["io.modelcontextprotocol/serverInfo"]`。按顶层字段读取的首次断言失败已保留，按现代结构复验退出 0。该探针没有监听套接字；Inspector 本轮仅验安装与 CLI 版本。[原始探针输入、输出、退出码与锁摘要](../reports/m0-protocol-check.json)

### 等待和取消

新 rpc 的连接预算 5 秒、请求总预算默认 30 秒，单次可配置，硬上限 120 秒；进度通知不延长硬上限。同步控制面查询在 deadline 到达时释放等待资源。M8 起设备操作先在事务中受理，默认最多等待 1 秒，`async:true` 持久化后立即返回。进程工具的 `timeout_ms` 限定本次等待窗口；执行器的总运行限额独立设置，超时须终止本次自有进程组并记录原因。单次 RPC 请求取消即停止该请求的处理；受理前可中止，受理后停止观察，已提交的独立 call 继续按自己的 deadline 执行。丢失受理响应时按同一幂等键或授权调用列表对账。显式取消 call 经 ACL、expectedRevision 和 agent 确认后才落终态。事件查询使用 `after`（不含该序号）；已裁剪的游标返回过期和最早可用位置。

### 按锁复装

从仓库根目录运行，使用 CPython 3.13.17、uv 0.12.7、Node 26.14.0、npm 11.21.3。选择空的工作区私有目录。Python 锁包含各条件依赖和发行文件 SHA-256，npm 锁为 lockfileVersion 3，记录传递依赖及 integrity。Mac ARM64 是 M0 实装平台；AWS/Linux 使用同锁的匹配 wheel，运行验证留给 M11。

```sh
export UV_CACHE_DIR="$PWD/runtime/m0-check/uv-cache"
uv --no-config venv runtime/m0-check/sdk --python python3.13
uv --no-config pip sync --python runtime/m0-check/sdk/bin/python --require-hashes --only-binary :all: --default-index https://pypi.org/simple locks/m0/sdk.txt
runtime/m0-check/sdk/bin/python -c 'from mcp.types.version import LATEST_MODERN_VERSION, LATEST_HANDSHAKE_VERSION; print(LATEST_MODERN_VERSION, LATEST_HANDSHAKE_VERSION)'

# Mac 本机经版本核对的 Homebrew Node 在默认 PATH 的 Node 22.21.0 之前
export PATH="/opt/homebrew/bin:$PATH"
export npm_config_cache="$PWD/runtime/m0-check/npm-cache"
mkdir -p runtime/m0-check/inspector
cp locks/m0/package.json locks/m0/package-lock.json runtime/m0-check/inspector/
npm ci --prefix runtime/m0-check/inspector --ignore-scripts --engine-strict --no-fund --no-audit
runtime/m0-check/inspector/node_modules/.bin/mcp-inspector --cli --version
```

M2/M19 直接调用上述已锁定的本地 `mcp-inspector --cli --protocol-era modern --config "$INSPECTOR_CONFIG" --server meadeo-self --method tools/list`；legacy 格显式改为 legacy 并选相应端点/bridge。验收用同一 lock 安装的二进制替代草案中的联网 npx，避免重新解析依赖。仅在升级评审时用 `uv pip compile locks/m0/sdk.in --python python3.13 --universal --generate-hashes` 或 npm 的 package-lock-only 流程重新解析并审阅差异。
