# Meadeo MCP

> **2026-09-17 连接更新：**ChatGPT 的 Meadeo MCP 应用已实际创建并完成 OAuth，已修复认证后 `invalid Host header` 造成的 403，原生工具发现通过。实际 Mac 工具执行和本轮会话切换仍需独立确认。详见 [ChatGPT 连接状态](docs/chatgpt-connection-status.md)。


自托管多设备 MCP 接入工具、可重复验收与操作手册。AWS 运行 NexusDock 服务端，各设备运行 AgentDock；不是官方 Remote Desktop Commander 云服务。

**管理后台：** https://mcp.meadeo.com/login  
**MCP 地址：** `https://mcp.meadeo.com/mcp`

[完整操作手册](docs/操作手册.md) · [平台与验收矩阵](docs/平台与验收.md) · [安全说明](SECURITY.md) · [自动测试](https://github.com/madou1217/meadeo-mcp/actions)

## 接入一台设备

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
