# Mac 安装与生产节点接入状态

检查时间：2026-09-17 02:10 UTC；结果：Mac 安装、生产配对、节点回连和设备身份读取已完成。

## 已完成

- AgentDock 0.8.3，darwin-arm64；安装包使用固定 SHA-256 校验。
- 独立目录：`~/.local/share/meadeo-mcp`；现有 Remote Desktop Commander 保持不变。
- 工作目录：`~/MeadeoWorkspace`。此目录不是安全沙箱，命令权限来自当前 macOS 用户。
- Core Skills 已初始化；Git、Node.js、Python 在常驻服务环境中可用。
- 常驻服务：`com.meadeo.mcp-agent`；用户登录后自动启动，失败时重启。
- 本机只监听 `127.0.0.1:58832` 并要求认证；私密配置权限为 0600。
- 设备名称：`Meadeo Mac mini`。
- 服务端：`https://mcp.meadeo.com`。
- 节点 ID：`node_f0c8906eb3fa29ab7092d892a79b6a32`。
- 配对状态 `paired=true`；设备令牌已持久化，未输出令牌内容。
- 通过日志确认 `NexusDock node connected`；实际重启常驻服务后自动回连，节点身份不变。
- 重启后通过本机 AgentDock，使用节点身份读取生产 NexusDock Recall API 成功；仅查询唯一不存在的测试路径，未读取已有文档。
- 本轮 18 项检查通过；此前的 9 项原生检查与 13 项常驻服务检查单独保留。

## 无需重复操作

不要重新运行 setup、重新生成配对码或重复安装常驻服务。日常查看：`python3 meadeo.py status`。
需要重启时：`launchctl kickstart -k "gui/$(id -u)/com.meadeo.mcp-agent"`。
本机日志：`~/.local/share/meadeo-mcp/agent.log`。

## 验收边界

本轮证据：[`reports/macos-node-acceptance.json`](../reports/macos-node-acceptance.json)。这是实际生产节点和设备到服务端的认证读取，不是隔离环境测试。

仍未验收：外部 MCP 客户端经公网 `/mcp` 路由到 Mac 的文件/命令调用，以及 ChatGPT 原生连接器中的调用。本机尚未配置该入口专用的 MCP 客户端授权；设备配对身份不能代替 MCP 客户端身份。
本轮生产 Recall 写入测试被工具执行检查拦截，未执行；只读诊断和重启恢复已经实际通过。没有关闭认证或绕过权限。
手机/其他 AI 客户端的接入范围仍按操作手册的平台矩阵执行，不能将本轮 Mac 节点通过推广成所有客户端已验收。
