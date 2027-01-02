# Windows 设备接入（原生 / WSL2）

Windows 有两种接入方式：

- **原生 Windows（推荐）**：直接在 Windows 上运行设备端，不依赖 WSL。
- **WSL2**：在 WSL2 Linux 中运行同一设备端，适合需要 Linux 工具链或 macOS libproc 进程控制的场景。

## 原生 Windows

### 前提

- Windows 10/11 x64，当前用户可登录桌面。
- 已安装 [uv](https://docs.astral.sh/uv/) 或 Python 3.13（脚本优先使用 uv 自动安装 Python 3.13）。
- 有管理员签发的**一次性配对文件** `pairing.json`（服务端 `ctl devices create-pairing` 生成，默认 300 秒内有效）。

### 一键安装

把仓库中的 `deploy/windows/setup-native-device.ps1` 复制到 Windows，然后打开 PowerShell：

```powershell
powershell -ExecutionPolicy Bypass -File .\setup-native-device.ps1 `
  -PairingFile C:\path\to\pairing.json `
  -Workspace C:\Users\<你的用户名>\MeadeoWorkspace
```

可选参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-PairingFile` | 空 | 首次配对必填；已配对后可省略 |
| `-Workspace` | `%USERPROFILE%\MeadeoWorkspace` | 设备端工作区目录（自动创建） |
| `-InstallDir` | `%USERPROFILE%\.local\share\meadeo-device` | agent 运行目录（venv、身份、日志） |
| `-WheelUrl` | `https://mcp.meadeo.com/downloads/meadeo_mcp-0.2.0a5-py3-none-any.whl` | 安装包地址；也可传本地 `.whl` 路径 |
| `-TaskName` | `MeadeoDeviceAgentNative` | Windows 计划任务名称 |
| `-NoStart` | 关 | 只安装，不立即启动计划任务 |

脚本会执行：

1. 创建安装目录、工作区，并收紧安装目录 ACL（仅当前用户与 SYSTEM）。
2. 用 uv/Python 3.13 创建虚拟环境并安装 `meadeo-mcp` wheel。
3. 首次运行时执行 `meadeo-mcp agent pair`（配对文件用后即删）。
4. 生成 `run-agent.ps1` 与 `run-agent.vbs`；计划任务通过 `wscript.exe` 隐藏启动 PowerShell 与 agent（`CREATE_NO_WINDOW`，运行期间不弹出终端窗口，失败自动重启）。
5. 启动计划任务并输出 `DEVICE_ID=...`。

重复运行是幂等的：保留已有设备身份，只更新包、启动脚本和计划任务。

### 服务端登记工作区

设备上线后，由 Meadeo 管理员登记工作区并确认根目录：

```bash
meadeo-mcp --home "$ADMIN_HOME" ctl --url https://mcp.meadeo.com \
  workspaces add --device <DEVICE_ID> --path 'C:\Users\<user>\MeadeoWorkspace' \
  --label "Windows Native" --permissions read,write,exec
```

Windows 工作区路径使用盘符根目录的规范路径（如 `C:\Users\alice\MeadeoWorkspace`），会拒绝盘符根目录、系统目录和重解析点（符号链接/联接点）。确认成功后设备卡片显示 `Windows 11 (10.0.xxxxx.yyyyy)` 与 Windows 图标，工作区卡片显示 Windows 图标和该路径。

### 运维命令

```powershell
# 查看/启动/重启原生计划任务
Get-ScheduledTask -TaskName MeadeoDeviceAgentNative | Format-List TaskName,State
Start-ScheduledTask -TaskName MeadeoDeviceAgentNative
Stop-ScheduledTask -TaskName MeadeoDeviceAgentNative

# 查看设备端状态与日志
& "$env:USERPROFILE\.local\share\meadeo-device\venv\Scripts\meadeo-mcp.exe" `
  --home "$env:USERPROFILE\.local\share\meadeo-device\agent" agent status
Get-Content "$env:USERPROFILE\.local\share\meadeo-device\logs\agent.log" -Tail 40
```

### 能力与限制（原生 Windows）

- 支持：设备配对与在线状态、工作区确认、文件列表/信息/读取（含分页与大文件预览）、写入/追加、`edit_block`、创建目录、移动文件，以及对应的持久化回执与连接 drain。
- 支持进程会话：`start_process`、`read_process_output`、`interact_with_process`、`list_sessions`、`list_processes`、`kill_process`（通过 `cmd.exe /c` 执行，停止时使用进程树终止）。
- 支持工作区搜索：`start_search`（文件名/内容、固定字符串/正则、include/exclude、分页游标）、`get_more_search_results`、`list_searches`、`stop_search`；原生 Windows 使用进程内扫描，不依赖 ripgrep。
- 不支持 PTY（`pty: true` 返回 `pty_unsupported`）；M9 的暂停/恢复/取消控制（依赖 macOS `libproc`）在原生 Windows 上不可用。
- 符号链接、目录联接点和其他重解析点会被拒绝，读/写只允许工作区内普通文件。

## WSL2 方式

需要 Windows 已安装 WSL2 发行版（例如 `Ubuntu-22.04`），并启用 systemd：`/etc/wsl.conf` 中设置 `[boot]` `systemd=true`，执行 `wsl.exe --shutdown` 后重新进入。WSL 用户需可免密使用 `sudo`。

### 一键安装

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\setup-wsl-device.ps1 `
  -PairingFile C:\path\to\pairing.json
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-Distro` | `Ubuntu-22.04` | WSL 发行版名称 |
| `-WslUser` | `ubuntu` | WSL 内运行 agent 的用户 |
| `-Workspace` | `/home/ubuntu/MeadeoWorkspace` | 设备端工作区目录（自动创建 0700） |
| `-WheelUrl` | `https://mcp.meadeo.com/downloads/meadeo_mcp-0.2.0a5-py3-none-any.whl` | 安装包下载地址 |
| `-PairingFile` | 空 | 首次配对必填；已配对后可省略 |

脚本会在 WSL 内安装 uv/Python 3.13 和 wheel，运行 `agent pair`，写入并启动 systemd 服务 `com.meadeo.device.agent`，并注册 Windows 计划任务 `MeadeoDeviceAgent`（登录时启动 WSL 并保活）。

### 服务端登记工作区

```bash
meadeo-mcp --home "$ADMIN_HOME" ctl --url https://mcp.meadeo.com \
  workspaces add --device <DEVICE_ID> --path /home/ubuntu/MeadeoWorkspace \
  --label Windows --permissions read,write,exec
```

### 运维命令（WSL）

```powershell
Get-ScheduledTask -TaskName MeadeoDeviceAgent | Format-List TaskName,State
Start-ScheduledTask -TaskName MeadeoDeviceAgent
wsl.exe -d Ubuntu-22.04 -u ubuntu -e bash -lc "systemctl status com.meadeo.device.agent --no-pager"
wsl.exe -d Ubuntu-22.04 -u ubuntu -e bash -lc "sudo systemctl restart com.meadeo.device.agent"
```

日志：WSL 内 `~/.local/share/meadeo-device/logs/agent.log`。WSL2 设备会上报 `osEnvironment=wsl2`，客户端设备标题显示 `Windows 11 (...) · WSL2`；原生 Windows 不显示 `WSL2` 后缀。

## 说明

- 原生 Windows 与 WSL2 计划任务名称不同（`MeadeoDeviceAgentNative` / `MeadeoDeviceAgent`），可以并存；如果只保留原生方式，可执行 `Unregister-ScheduledTask -TaskName MeadeoDeviceAgent -Confirm:$false` 后停用 WSL 内 systemd 服务。
- 当前 MCP 会话的确认目标（target）默认绑定到单个设备/工作区；在 AI 客户端里使用新 Windows 设备前，需要把 target 切换到该设备的已确认工作区。
