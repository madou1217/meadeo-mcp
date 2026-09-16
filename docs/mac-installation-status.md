# Mac 安装状态

检查时间：2026-09-16 22:33 UTC。

## 已完成

- 安装 AgentDock 0.8.3，darwin-arm64；使用固定 SHA-256 校验安装包。
- 独立状态目录：`~/.local/share/meadeo-mcp`；未改动现有 RDC。
- 用户工作目录：`~/MeadeoWorkspace`。工作目录不是安全沙箱。
- Core Skills 已初始化。
- LaunchAgent：`com.meadeo.mcp-agent`；用户登录后自动启动，失败时重启。
- 仅监听 `127.0.0.1:58832`；本机 MCP 需要认证，配置权限为 0600。
- 9 项独立原生工具测试通过；13 项常驻服务测试通过，包括重启和重新认证。
- Git、Node.js、Python 在常驻服务的命令环境中可用。

## 未完成

生产管理 API 的认证请求被执行平台阻止，未能自动签发一次性配对码。
当前 `paired=false`，尚未产生 NexusDock 节点 ID，不应算作节点添加成功。
生产公网到本机的路由调用、ChatGPT 原生连接器验收未执行。

## 完成配对

在 `https://mcp.meadeo.com/login` 的“设置 → 系统与节点 → 配对设备”生成一次性配对码。
运行 `python3 meadeo.py setup --url https://mcp.meadeo.com --name Meadeo-Mac-mini` 并在隐藏输入提示中填写配对码。
然后执行 `launchctl kickstart -k gui/$(id -u)/com.meadeo.mcp-agent`，再用 `python3 meadeo.py status` 检查身份。
已安装服务，不要再次使用 `--autostart` 安装重复服务。不要将管理员密码、API Token 或设备 Token 提交 Git。
验收证据：`reports/macos-install-acceptance.json`、`reports/macos-service-acceptance.json`。
