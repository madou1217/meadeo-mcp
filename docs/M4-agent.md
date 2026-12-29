# M4 Mac 设备配对与只读查询

## 安装正式服务与自有 agent 的环境

在仓库根目录执行。示例使用已安装的 CPython 3.13.17 和 uv，在新的私有虚拟环境中按两份锁安装依赖。已有 M3 实例先停止该实例的 server，保留原 server、issuer、admin 和 client home。

```sh
umask 077
mkdir -p runtime
SERVICE_ENV="$(mktemp -d "$PWD/runtime/service-env.XXXXXXXX")"
uv --no-config venv --python python3.13 "$SERVICE_ENV"
. "$SERVICE_ENV/bin/activate"
uv --no-config pip sync --python "$VIRTUAL_ENV/bin/python" --require-hashes --only-binary :all: locks/m0/sdk.txt locks/m4/websockets.txt
python3 -c "from importlib.metadata import version; print(version('mcp'), version('websockets'))"
```

版本应为 `2.3.0 17.4`。每个新终端都要激活上述环境。全新实例接着按 [M3 部署说明](M3-oauth.md)配置 issuer、两类 audience 并登录。升级既有正式实例时，沿用原 `SERVER_HOME` 和 issuer，再执行以下命令。第一次迁移将 schema 1 升为 2，保留实例 ID、原动态配置与 bootstrap 撤销状态。第二次验证 schema。

```sh
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
python3 -m meadeo_mcp --home "$SERVER_HOME" server serve
```

## 配对并查询

管理者使用独立管理 audience 的 `admin:manage` 授权。将 `MEADEO_PAIRING_OWNER_SUBJECT` 设为目标 MCP 用户在同一 issuer 下的 subject，也可向签发命令传入 `--owner-subject`。准备独立的 0700 交接目录，将 `PAIRING_FILE` 指向其中的新文件。Mac agent 使用独立的 `AGENT_HOME`，默认位于 `~/.local/share/meadeo-control/agent`。

```sh
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" devices create-pairing --name mac-acceptance --output "$PAIRING_FILE"
python3 -m meadeo_mcp --home "$AGENT_HOME" agent pair --url "$MCP_BASE" --pairing-file "$PAIRING_FILE"
python3 -m meadeo_mcp --home "$AGENT_HOME" agent status
python3 -m meadeo_mcp --home "$AGENT_HOME" agent run
```

配对文件默认有效期为 300 秒，仅限指定 origin 和实例兑换一次。成功后服务端分配 deviceId，agent 在 0600 私有文件中保存运行凭据。agent run 在前台建立出站连接，回环验收使用 WS，HTTPS origin 使用验证证书的 WSS。agent status 显示本地配对身份，在线状态通过 MCP 查询。

```sh
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json '{"name":"list_devices","arguments":{}}'
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json "{\"name\":\"get_device_info\",\"arguments\":{\"deviceId\":\"$DEVICE_ID\"}}"
```

两个工具均要求 `devices:read` 与本实例中的设备所有权。请从列表中取得 `DEVICE_ID`。列表返回在线状态、连接代次和 `agentEventTime`。该能力在每次握手时协商，在线时为布尔值，离线时为 null。保留原 agent home 重启可恢复同一设备身份，新连接取得更高的 epoch。

### 持久调用与事件时间

`get_device_info` 仅需设备 ID。当前连接支持设备时间时，传入 `async: true` 可在受理事务提交后取得服务端分配的 `call_id`。旧版 M4/M7 agent 仍可配对并执行同步查询。向已在线且未协商设备时间的 agent 请求异步查询，会在派发前收到 `agent_event_time_unsupported`。执行时服务会再次核对实际连接。同步查询最多等待后台任务一秒，已完成时返回设备字段，仍在进行时返回调用状态和 ID。

同一主体可用 `get_tool_result` 和 `list_remote_tool_calls` 查看持久状态，管理者可通过 `ctl calls show --id ID` 读取所管理设备的调用。读取需要相应 audience、`calls:read` 和资源授权。管理 API 的 `GET /api/v1/calls/{id}/events?after=K&limit=N` 返回该调用中序号大于 K 的事件。使用 SSE 可订阅同一资源。观察端断开后以最后已读序号恢复。每次执行的 revision 从 1 开始，事件按独立 seq 排序。

事件的 `serverTime` 是服务端记录时间。`source=agent` 表示已匹配的设备回执，`detail.agentTime` 和 `detail.epoch` 分别给出设备发送帧时的 UTC 时间及连接代次。旧 agent 的同步回执使用 `source=server_observed_receipt`，可观察到服务端记录时间及 epoch，设备时间未知。`source=server` 表示服务端受理、派发或恢复等动作。历史 V4/V5 回执按已有字段展示来源，保留原有时间。派发后缺少已确认结果的调用在重启时进入 `reconciling`，等待对账。

管理者可用 `ctl --url "$MCP_BASE" devices revoke-pairing --id "$GRANT_ID"` 撤回尚未消费的配对授权。已建设备使用 `devices revoke-device --id "$DEVICE_ID"` 撤销。此操作使其连接与在途请求失效，重新配对需要新的授权和独立的 agent home。若兑换成功后本地文件发布失败，使用错误消息中的 deviceId 撤销该设备。

`scripts/accept_m4.py` 使用真实本机 issuer、server、agent 和独立 rpc 客户端运行回环验收。它复用项目的 M3 issuer 和浏览器依赖，要求锁定的 Python 环境在 PATH 前端，且 `node` 为 M3 规定的版本。报告中标有 negative protocol fixture 的记录来自第二台逻辑设备的协议客户端，用于控制迟到回包、撤销和断线的时序。

设备凭据和配对授权提交到 OAuth 管理或 MCP 入口时，服务在本地返回 401。运行 `python3 scripts/accept_m4_isolation.py` 可用隔离的回环 issuer 复验升级前后的设备凭据，并从逐请求计数核对 introspection 调用。

### 既有授权策略与中断恢复

升级 M4/M7 实例时，先停止该实例的 issuer 和 server。保留原有两个 home，执行一次显式授权策略升级，再启动原服务。

```sh
python3 deploy/m3-issuer/provision.py --issuer-home "$ISSUER_HOME" --server-home "$SERVER_HOME" --upgrade-calls-read
```

命令核对服务器与 issuer 的既有信任绑定，为两个原生客户端各自绑定的资源增加可申请的 `calls:read`，并输出变更项。重复执行返回空变更列表。旧登录继续使用原授权。重新登录时，`auth login --calls-read-only` 仅请求调用读取权限，`--calls-read` 在原角色权限上追加读取权限。管理 audience 使用 `--admin`。在各自的 audience 下，前者允许调用所有者通过 MCP 查看自己的调用，或允许原配对管理者通过管理 API/CLI 查看其配对设备的调用。设备发现和派发仍需 `devices:read`，管理配置仍需 `admin:manage`。

服务在取得实例独占锁后检查已受理的调用。若只存在首条 `queued` 事件且没有派发绑定，启动事务将调用置为 `failed`，在同一 revision 追加原因为 `restart_before_first_dispatch` 的事件。再次启动可读回同一结果。若 queued 状态与绑定或事件历史矛盾，启动报错并回滚。已有派发意图、尚无确认结果的调用进入 `reconciling`。恢复过程不会向设备重新派发。

### 已登记工作区的文件工具

升级到文件工具版本时，停用本实例的 issuer 和 server，保留现有角色目录。在已安装锁定依赖的环境中执行以下管理命令，然后启动 issuer、server 和新版 agent。V6 迁移保留设备、旧调用和事件。策略升级只给 MCP 客户端增加可申请的文件权限。

```sh
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
python3 deploy/m3-issuer/provision.py --issuer-home "$ISSUER_HOME" --server-home "$SERVER_HOME" --upgrade-files
```

客户端重新登录时按需选择文件权限。管理员在配对设备上登记实际目录，从返回的 active 记录取得 workspaceId。

```sh
python3 -m meadeo_mcp --home "$CLIENT_HOME" auth login --url "$MCP_BASE" --files-read --files-write --calls-read
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" workspaces add --device "$DEVICE_ID" --path "$FIXTURE_ROOT" --label files --permissions read,write
```

八项工具都需要 deviceId、workspaceId 和相对路径。单文件上限为 1 MiB。路径解析逐级拒绝符号链接，文件操作只接受同卷、单硬链接的普通文件。输入的 `.` 表示工作区根目录。

| 工具 | 调用约定 |
| --- | --- |
| `list_directory` | `depth` 最大 8，遍历上限 4096 项，每页最多 128 项。按 `nextOffset` 续页。 |
| `get_file_info` | 返回类型、大小和模式，普通文件另有 SHA-256 与内容类型。 |
| `read_file` | `offset`、`length` 按字节计，每次最多 8192 字节。有效且无 NUL 的 UTF-8 返回文本，其他内容返回 base64。 |
| `read_multiple_files` | 最多 8 个路径共享 8192 字节。每个成功项都有自己的 `hasMore` 和 `nextOffset`，可用 `read_file` 续读。当剩余预算不足以容纳首个字符时，该项返回零字节并保留游标。 |
| `create_directory` | 在既有父目录中创建叶目录。 |
| `write_file` | `mode` 接受 `rewrite` 和 `append`，既有文件必须提供当前完整文件的 `expected_sha256`。内容为 UTF-8 字符串，每次输入上限 8192 字节。 |
| `edit_block` | `old_string` 必须恰好出现一次，`expected_replacements` 填 1，可附加 `expected_sha256`。成功返回修改前后的字节数和摘要。查看 unified diff 还需 `files:read` 和工作区读权限。 |
| `move_file` | `source`、`destination` 指向同一工作区，目标已存在时拒绝。 |

异步请求传入 `async: true`，用 `get_tool_result` 查询最终状态。获取文件调用结果需要当前工作区授权，MCP 客户端还需要对应的文件 scope 和 `calls:read`。工作区撤销后，旧调用的文件内容也会被过滤。对 `reconciling` 的写入，先核对实际文件再决定下一次操作。

文件协议 v2 在每次连接上按已确认的工作区重新登记，核对根目录身份、主体、权限和授权版本。仅修改标签保留原调用的可见性。旧 agent 对已确认登记的权限更新返回 `root_identity_unsupported`，原权限和根身份保留到支持该协议的 agent 重连。同步调用已受理、随后因授权变化而无法返回文件结果时，原提交者可用响应中的 `call_id` 和 `requestId` 核对请求。

仅具写权限时，编辑成功的即时与历史结果省略正文，返回 `contentRedacted`。`receiptSha256` 标识完整成功回执，`resultSha256` 标识实际可见的结果。仅具写权限的调用者查看变更失败时收到通用错误，管理事件使用对应的可见摘要。

变更已有普通文件先以本机有效身份取得读写描述符，再检查内容前置条件。原子替换核对所有者、组、访问模式和安全元数据，遇到无法安全保留的 ACL 或属性时在发布前拒绝。写任务出队后重新核验授权，直至发布或清理自己的暂存文件才释放授权锁。若已撤销服务端访问而设备清理尚无法确认，管理请求返回 `503 workspace_invalidation_unconfirmed`，管理员可在设备重连后重试撤销。外部进程在最终检查与重命名之间竞争修改仍属 M16 范围。

### M5 文件工具的工作区根身份

schema 7 为文件工具单独保存管理批准的目录身份（设备号和 inode）。运行
`server migrate` 后，以 `ctl ... workspaces get --id <workspace-id>` 查看
`rootStatus`。旧登记如缺少初次批准时的目录身份，状态为
`needs_confirmation`，文件调用在受理前返回 `workspace_root_confirmation_required`。
负责该设备的管理员核对登记的设备、主体及目录后，运行
`ctl --url <origin> workspaces confirm-root --id <workspace-id>`。
管理 API 使用 `POST /api/v1/workspaces/{id}/confirm-root`，JSON 请求体为 `{}`，
要求管理 audience 和 `admin:manage`。设备需在线并支持文件工具协议。

重复确认会核对当前目录。相同身份保留原授权代次和首次确认记录。仅修改标签时仍可读取
原调用。权限更新及重连均校验既有身份。遇到 `workspace_reregistration_required`，
请撤销旧登记并通过管理入口新建登记。撤销后的工作区不能通过确认恢复。

### M5 的 V7 旧写调用恢复（Mac）

管理接口返回 `workspace_invalidation_unconfirmed` 后可以重试原请求。旧 V7 agent 尚无会话清理票据。此类等待项可由原设备管理员在原配对 Mac 上恢复。停止该实例的服务和原 agent，保持 OAuth issuer 可用，在本机执行：

```sh
python3 -m meadeo_mcp --home "$SERVER_HOME" server recover-legacy-cleanup \
  --workspace-id "$WORKSPACE_ID" --original-agent-home "$ORIGINAL_AGENT_HOME" \
  --original-agent-log "$PRIVATE_AGENT_LOG" --admin-home "$ADMIN_HOME"
```

`ORIGINAL_AGENT_HOME` 必须由本机管理者从原启动配置确认。V7 没有记录该目录的 inode，恢复不能使用备份、另配的身份或复制目录。命令检查服务和 agent 的独占锁、原管理主体和设备配对凭据，以及登记时的目录身份。同一系统启动周期内，还需用原 agent 私有日志的 call、request、message、时间与服务端已确认事件关联，并由内核核验原 PID 已退出。若本机已在旧派发之后重启，可以省略日志。它在旧 workspace 逐目录只读检查暂存名，遇到身份变化、无法遍历、疑似遗留暂存时即保留等待项。扫描使用临时数据库保存目录队列，每 1024 项报告进度，结束前重新核验目录身份和变更时间。中断后重试会重新扫描。需由管理员核对来源的文件保持原状。每条回执包含工作区、旧 epoch、授权代次和等待项 ID。设备级联涉及多个工作区时逐个恢复。已有会话票据的写入继续使用原 agent 的票据流程。

重启服务，按原请求重试工作区撤销、降权或设备撤销。完成清理不会启用已撤销的设备，也不会将未获确认的文件调用改为成功。

文件内容已原子发布后，如果父目录同步或暂存日志清除失败，原调用保存为 `reconciling`，原因是 `publication_unconfirmed`。有读写授权的主体可查原调用的变更摘要，并通过新的 `read_file` 调用核对当前字节。只写主体收到同一状态和原因。重启保留原回执；读取当前文件和设备清理确认均不会重放原写入，也不会证明当时的数据已持久化。

支持持久回执的 agent 在原派发上取得单次调用专用票据，把实际变更回执写入配对身份的私有目录，再发往原服务。服务核对实例、设备、连接代次、授权代次、请求、消息和任务摘要，只向该票据返回接收确认。超时或重启后，原调用可以追加有证据的结果；重复送达同一回执只确认一次。缺少设备证明的调用继续等待核对。管理员和调用方查询历史时仍使用当前授权。

旧 V7 工作区的本机核验可跨越管理员访问令牌的自然到期。扫描完成时，恢复命令在原管理员身份下使用当前授权或向原 issuer 刷新令牌，再确认原清理义务。撤销或刷新失败时保留待核对状态。
