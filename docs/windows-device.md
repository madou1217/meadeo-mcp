# Windows 设备接入（WSL2）

当前 `0.2.0a5` 设备端（agent）原生只支持 macOS arm64 与 Linux x86_64；Windows 原生文件/进程适配尚未完成。Windows 电脑可以通过 **WSL2 Linux** 运行同一个设备端，再用 Windows 登录计划任务拉起。

## 前提

- Windows 已安装 WSL2 发行版（例如 `Ubuntu-22.04`），并启用 systemd：
  `/etc/wsl.conf` 中设置 `[boot]` `systemd=true`，执行 `wsl.exe --shutdown` 后重新进入。
- WSL 用户可免密使用 `sudo`（默认 Ubuntu 用户具备）。
- 有管理员签发的**一次性配对文件** `pairing.json`（由 Meadeo 管理员在服务端用 `ctl devices create-pairing` 生成，绑定目标 member 账号，默认 300 秒内有效）。

## 一键安装

在 Windows 上打开 PowerShell（普通权限即可）：

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\setup-wsl-device.ps1 `
  -PairingFile C:\path\to\pairing.json
```

可选参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-Distro` | `Ubuntu-22.04` | WSL 发行版名称 |
| `-WslUser` | `ubuntu` | WSL 内运行 agent 的用户 |
| `-Workspace` | `/home/ubuntu/MeadeoWorkspace` | 设备端工作区目录（自动创建 0700） |
| `-WheelUrl` | `https://mcp.meadeo.com/downloads/meadeo_mcp-0.2.0a5-py3-none-any.whl` | 安装包下载地址 |
| `-PairingFile` | 空 | 首次配对必填；已配对后可省略 |

脚本会执行：

1. 在 WSL 内安装 `uv` 与 Python 3.13，建立 `~/.local/share/meadeo-device` 私有目录。
2. 下载并安装 `meadeo-mcp` wheel。
3. 首次运行时用配对文件执行 `agent pair`（配对文件用后即删）。
4. 写入并启动 systemd 服务 `com.meadeo.device.agent`。
5. 注册 Windows 计划任务 `MeadeoDeviceAgent`：登录时启动 WSL 并拉起该服务，随后保持 WSL 运行。

安装成功会输出 `DEVICE_ID=...`。同一台 Windows 重复运行该脚本是幂等的（保留已有设备身份并更新包/服务/计划任务）。

## 服务端登记工作区

设备上线后，由 Meadeo 管理员登记工作区并确认根目录：

```bash
meadeo-mcp --home "$ADMIN_HOME" ctl --url https://mcp.meadeo.com \
  workspaces add --device <DEVICE_ID> --path /home/ubuntu/MeadeoWorkspace \
  --label Windows --permissions read,write,exec
```

确认后可通过管理接口 `devices show` 看到 `status=online`，工作区为 `active/confirmed`。

## 运维命令（Windows）

```powershell
# 查看计划任务
Get-ScheduledTask -TaskName MeadeoDeviceAgent | Format-List TaskName,State
Start-ScheduledTask -TaskName MeadeoDeviceAgent

# 查看/重启 WSL 内服务
wsl.exe -d Ubuntu-22.04 -u ubuntu -e bash -lc "systemctl status com.meadeo.device.agent --no-pager"
wsl.exe -d Ubuntu-22.04 -u ubuntu -e bash -lc "sudo systemctl restart com.meadeo.device.agent"
```

日志：`~/.local/share/meadeo-device/logs/agent.log`（WSL 内）。

## 限制与说明

- 工作区路径使用 WSL 路径；Windows 盘符可通过 `/mnt/c/...` 访问，但请先在 `/mnt/c` 下验证文件操作，或把项目放在 WSL 文件系统内。
- 当前 MCP 会话的确认目标（target）绑定到单个设备/工作区；在 AI 客户端里使用新 Windows 设备前，需要把 target 切换到该设备的已确认工作区（或后续扩展多设备目标）。
- 原生 Windows agent 需要的文件/进程/锁适配尚未实现；如果必须原生运行，需要另开移植任务。
