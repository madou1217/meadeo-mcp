# M2 本机 MCP

自有服务使用 M0 锁定的 CPython 3.13.17 环境；标准库 rpc 可用系统 Python 3.10+。按 [M0 复装说明](M0-protocol.md) 准备依赖并执行 `source runtime/m0-check/sdk/bin/activate`。服务持有 M1 的实例锁，使用签发管理身份时的回环 origin。作为管理员，在三个分离的 owner-only home 上执行：

```sh
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" bootstrap import --from-server-home "$SERVER_HOME"
# 在单独终端运行，沿用同一 SERVER_HOME
python3 -m meadeo_mcp --home "$SERVER_HOME" server serve

export CLIENT_HOME
MCP_GRANT_FILE="$CLIENT_HOME/private/local-test.json"
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" bootstrap issue --resource mcp --output "$MCP_GRANT_FILE"
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/list --params-json '{}'
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json '{"name":"server_info","arguments":{}}'
```

首次签发写入私有的 client-v1.json 与凭据文件。以同一输出路径续签可原子替换凭据。每份授权自签发起有效 300 秒，重启服务会提前使已有授权失效。服务端每次独立校验签发实例、管理状态和 MCP grant。M2 的设置仅允许本机 bootstrap 模式。M3 接入正式 OAuth 时，正式模式须同时关闭签发和兑换两个入口。

`/mcp` 仅接受 modern POST。请求标明固定协议 2026-07-28，路由头和载荷由锁定 SDK 互校。工具结果无进度时为单个 JSON；在调用的 `params._meta` 中提供 `progressToken` 会在该请求的 SSE 上传递关联进度和最终 RPC 回复。每条请求独立认证。GET、DELETE 不创建或回收会话。legacy 握手、旧版流恢复和 stdio 桥接的兼容验收属于 M19。

关闭响应流会取消该 POST 上等待中的 handler。客户端的总期限包括进度传输。M2 的 server_info 为同步只读操作。M8 在受理事务提交前可取消处理；提交后只取消本次观察，已持久化的 call 按其 call_id 和自身期限继续。重连按产品事件序号查询，显式取消需单独授权并确认，不从 HTTP 断开或 session 推断。

## 复验

在仓库根目录执行 `python3 scripts/accept_m2.py`。脚本在 runtime 中新建隔离实例，以 M0 锁环境启动进程，分别用上述 rpc 和锁定 Inspector 调用同一注册表。Inspector 2.17.0 的独立 0600 配置使用 `mcpServers.meadeo-self`，其 `type` 为 `streamable-http`，`url` 为完整的 `$MCP_BASE/mcp`，`headers` 从私有授权生成。脚本退出时清理实例和私有配置，输出保留脱敏响应的证据目录。

```sh
runtime/m0-check/inspector/node_modules/.bin/mcp-inspector --cli --protocol-era modern \
  --config "$INSPECTOR_CONFIG" --server meadeo-self --method tools/list
```

rpc 的 `--timeout` 以秒计，默认 30，允许大于 0 且至多 120，建立连接另受 5 秒上限约束。服务的单个 MCP 请求体上限为 1 MiB，上传期限为 5 秒。

完整验收约需五分钟。脚本在同一服务进程上等到首次授权真实到期，重发原始请求验证 401，再经管理 CLI 续签并复验。
