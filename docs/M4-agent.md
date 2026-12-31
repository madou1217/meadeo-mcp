# Mac 设备配对、工作区与撤权

先按 [安装与识别](../README.md#安装与识别) 在源码外安装同版 wheel 和锁定依赖，并按 [本机 OAuth 授权](M3-oauth.md) 启动 issuer、服务，在首次登录前选好本次需要的用户与管理权限，各自在独立 home 授权一次。在每个终端进入同一个 `RUN_DIR`、激活同一个 `ENV_DIR`，沿用已确认的 `MCP_BASE` 和角色目录。以下全部使用这个 wheel 的 `meadeo-mcp`；不另装 agent，不另建只含依赖的环境。

## 配对并查询

以下只适用于本机新 provision 的实例，且操作者获准在此实例私下核对目标用户。签发用管理 audience 的 `admin:manage`，owner 却是**目标 MCP 用户**的真实 subject：既不是管理员、用户名，也不是 `auth status` 的 `subjectHash`。身份、issuer、客户端或资源不一致即停止，不从列表猜 owner。

在第三个终端确认 doctor 与已授权 `server_info` 的实例、构建一致，且 client 的 `auth status` 未过期、未本地撤销。关闭命令跟踪；不要打印配置、读取令牌文件、把主体写入参数或长期导出。以下示例只在本机用这次登录已验签的 `client-v1.json` 和同一新 issuer 的配置核对默认 member、`meadeo-rpc` 及其 resource 策略；核对成功才把 owner 放进单次签发进程的环境。不要对其他实例使用此示例。

```sh
set -eu
set +x
umask 077
cd "$RUN_DIR"
. "$ENV_DIR/bin/activate"
export AGENT_HOME="$RUN_DIR/agent" PAIRING_FILE="$RUN_DIR/handoff/pairing"
mkdir -m 700 "$RUN_DIR/handoff"
"$ENV_DIR/bin/python" -I -B - <<'PAIR'
import json, os
from pathlib import Path
v = os.environ
profile = json.loads((Path(v['CLIENT_HOME']) / 'client-v1.json').read_bytes())
policy = json.loads((Path(v['ISSUER_HOME']) / 'issuer-v1.json').read_bytes())
origin, issuer, client = v['MCP_BASE'], v['ISSUER_ORIGIN'], 'meadeo-rpc'
resource = origin + '/mcp'
accounts = [a for a in policy['accounts'] if a['username'] == 'member' and client in a['clients']]
clients = [c for c in policy['clients'] if c['id'] == client]
if not (profile['authMode'] == 'oauth' and profile['role'] == 'client'
        and profile['origin'] == origin and profile['resource'] == resource
        and profile['issuer'] == issuer == policy['issuer'] and profile['clientId'] == client
        and len(accounts) == len(clients) == 1 and profile['subject'] == accounts[0]['subject']
        and any(r['uri'] == resource and 'devices:read' in r['scopes'] for r in clients[0]['resources'])):
    raise SystemExit('Pairing owner or resource binding mismatch')
cli = str(Path(v['ENV_DIR']) / 'bin' / 'meadeo-mcp')
os.execve(cli, [cli, '--home', v['ADMIN_HOME'], 'ctl', '--url', origin, 'devices',
                'create-pairing', '--name', 'local-mac', '--output', v['PAIRING_FILE']],
          dict(v, MEADEO_PAIRING_OWNER_SUBJECT=profile['subject']))
PAIR
meadeo-mcp --home "$AGENT_HOME" agent pair --url "$MCP_BASE" --pairing-file "$PAIRING_FILE"
meadeo-mcp --home "$AGENT_HOME" agent status
```

签发回执含 `origin`、`instanceId`、`grantId`、`expiresAt`，不回显 owner。一次性文件默认有效 300 秒（`--ttl-seconds` 可设 1–300）；不得展示文件。`agent pair` 成功回执含 `paired`、`deviceId`、`instanceId`。在本机把签发和配对的 `instanceId` 都与 doctor 的值比对；私下记下配对所得 `DEVICE_ID`。`agent status` 只读本地配对身份，不证明在线。

另开一个终端，沿用 `RUN_DIR`、`ENV_DIR` 和 `AGENT_HOME`，执行 `cd "$RUN_DIR"`、`. "$ENV_DIR/bin/activate"`，再运行 `meadeo-mcp --home "$AGENT_HOME" agent run`，保持其前台出站连接。在操作终端运行：

```sh
: "${DEVICE_ID:?set deviceId from the verified pairing receipt}"
meadeo-mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json '{"name":"list_devices","arguments":{}}'
meadeo-mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json "{\"name\":\"get_device_info\",\"arguments\":{\"deviceId\":\"$DEVICE_ID\"}}"
```

在 `result.structuredContent.devices` 中查找**与配对回执相同**的设备，等待 `status=online`。列表只表明当前主体可见哪些设备，及其名称、状态、`epoch`、`agentEventTime`（在线时为协商的布尔值，离线时为 null）；列表不返回 owner 或实例 ID。`get_device_info` 查指定在线设备的实际平台。保留同一个 agent home 重连，核对相同 `deviceId`、在线状态和更高的 `epoch`。

## 登记与使用工作区

`WORKSPACE_ROOT` 必须是设备上已获准且实际存在的私有目录的规范绝对路径，不是角色目录或其祖先。示例可在可信的 `RUN_DIR` 下新建独立空目录 `mkdir -m 700 "$RUN_DIR/workspace"`，设 `WORKSPACE_ROOT="$RUN_DIR/workspace"`。搜索还要求路径通过设备的安全检查；不要选系统临时区、用户主目录根、Library 或挂载点。保持 agent 在线。本例复用[首登时选择的授权](M3-oauth.md#首次登录先选用途再授权一次)：用户须已获读、写及调用回执权限，管理员须已获管理权限。若首登仅选了读取，就只登记 `read` 并跳过写入；未选调用历史权限则跳过回执查询。权限不足时不要再次登录覆盖旧令牌；确需变更，先按[变更授权与清退](M3-oauth.md#变更授权与清退)处理原授权。

```sh
: "${WORKSPACE_ROOT:?set approved private directory on the device}"
meadeo-mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" workspaces add --device "$DEVICE_ID" --path "$WORKSPACE_ROOT" --label files --permissions read,write
```

在私有终端核对 **`workspaces add` 的管理回执**（不是 MCP 设备列表）：`issuer`、`instanceId`、`deviceId` 对应先前绑定，`owner` 与 `subject` 都是已核实的目标主体；`canonicalRoot`、`permissions` 与批准值一致，`status=active` 且 `rootStatus=confirmed`。不要记录原始回执。随后使用这里的 `workspaceId`；任一项不符即停止。既有登记若为 `needs_confirmation`，须先由管理员独立核实根目录身份，才用 `ctl … workspaces confirm-root --id ID` 并重新核对。

文件工具使用 deviceId、workspaceId 和相对路径。单文件上限为 1 MiB。路径解析逐级拒绝符号链接，文件操作只接受同卷、单硬链接的普通文件。输入的 `.` 表示工作区根目录。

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

搜索用 `start_search` 指定设备、工作区、相对 `path`、`pattern`、`searchType`，用 `pageSize` 限制每页。续页只传同一 `search_id`、上次返回的 `nextCursor`（参数名 `cursor`）及可选 `length`，不传设备或工作区参数；取消用 `stop_search` 和 `search_id`。保留尚未耗尽的游标，直到 `completed=true` 且 `hasMore=false`，并检查 `truncated` 和终态原因。

支持异步的设备/文件调用可传入 `async: true`，用 `get_tool_result` 查询最终状态。获取文件调用结果需要当前工作区授权，MCP 客户端还需要对应的文件 scope 和 `calls:read`。工作区撤销后，旧调用的文件内容也会被过滤。对 `reconciling` 的写入，先核对实际文件再决定下一次操作。

文件协议 v2 在每次连接上按已确认的工作区重新登记，核对根目录身份、主体、权限和授权版本。仅修改标签保留原调用的可见性。旧 agent 对已确认登记的权限更新返回 `root_identity_unsupported`，原权限和根身份保留到支持该协议的 agent 重连。同步调用已受理、随后因授权变化而无法返回文件结果时，原提交者可用响应中的 `call_id` 和 `requestId` 核对请求。

仅具写权限时，编辑成功的即时与历史结果省略正文，返回 `contentRedacted`。`receiptSha256` 标识完整成功回执，`resultSha256` 标识实际可见的结果。仅具写权限的调用者查看变更失败时收到通用错误，管理事件使用对应的可见摘要。

变更已有普通文件先以本机有效身份取得读写描述符，再检查内容前置条件。原子替换核对所有者、组、访问模式和安全元数据，遇到无法安全保留的 ACL 或属性时在发布前拒绝。写任务出队后重新核验授权，直至发布或清理自己的暂存文件才释放授权锁。若已撤销服务端访问而设备清理尚无法确认，管理请求返回 `503 workspace_invalidation_unconfirmed`，管理员可在设备重连后重试撤销。外部进程在最终检查与重命名之间竞争修改不在本机隔离保证内。

## 清退

先核对并记录需要保留的回执。管理员用 `ctl … workspaces revoke --id ID` 撤销工作区，用 `ctl … devices revoke-device --id ID` 撤销设备；未消费的配对授权用 `ctl … devices revoke-pairing --id ID` 撤回。等待设备清理确认，再按[授权清退说明](M3-oauth.md#变更授权与清退)分别撤销用户和管理授权，停止本实例进程。只清退本实例的私有目录，不触碰其他实例。撤权操作的成功回执不等于已验证后续访问被拒绝。
