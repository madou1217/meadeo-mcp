# M0 · 自主 server/agent 目标契约与验收

**修订 3，待独立 Review。以下所有自有接口均待实现。** 现有 CLI 的 10 个入口及其帮助见[真实基线](../reports/m0-baseline.json)。本契约落实批次草案的 targetContract；首发地点、发行物复用和公网门禁遵循[架构决策](M0-architecture.md)。协议依赖及两个年代的行为按[协议锁](M0-protocol.md)实现。

## 入口、配置和错误

CLI 统一前缀为 `python3 -m meadeo_mcp --home DIR`，全局参数在子命令之前。server、agent、管理员、MCP 客户端分别使用 `SERVER_HOME`、`AGENT_HOME`、`ADMIN_HOME`、`CLIENT_HOME`。新命令的默认 origin 为 `http://127.0.0.1:18977`；`--url` 接收 origin，客户端只追加一次协议或 API 路径。18978 预留给同机隔离 ingress；设备通道复用 server 监听，通过路径区分。对外 URL 根据明确配置生成，禁止从任意 Host/转发头派生。

| 界面 | 版本、配置与边界 |
| --- | --- |
| 数据库 | `SERVER_HOME/server.sqlite3`，新建空库 user_version=0，M1 首个原子迁移到 1；后续结构变更逐版登记、事务提交、启动校验，未知较新版本拒绝写入。唯一键保护事件序号、配对消费和幂等键。 |
| 自有配置 | `server.json`、`agent-v1.json`、`client-v1.json`、`admin-v1.json` 分 home，顶层整数 `schemaVersion: 1`。只保存本角色配置，秘密用私有文件或 OS 密钥存储引用；目录 0700，文件 0600，原子写入。未知 major 显式报错。server.json 只持久化静态启动与信任设置 host、port、externalOrigin、allowedOrigins、issuer、resource、adminAudience；授权前校验 URL、回调与 allowlist。 |
| 产品协议 | 管理 REST 前缀 `/api/v1`；设备通道 `/agent/v1/connect`，帧以 `schemaVersion=1` 携带 type、deviceId、epoch，任务帧再带 call_id、revision、messageId；ACK 关联原 messageId。工具定义使用 MCP 的 JSON Schema，产品参数/结果 schema v1。附加可选字段向后兼容，破坏性变更升 major。 |
| 事件与错误 | 每条事件包含 call_id、revision、seq、type、服务端 UTC 时间，设备事件另含 agent 时间和 epoch。按 `(call_id,seq)` 唯一排序。权限/资源/版本冲突/超额分别映射 401 或 403、404、409、413 或 429。无权知晓的资源以 404 隐藏。JSON-RPC 无效方法/参数按协议出错；已找到工具的执行失败用 `isError:true` 和结构化错误码，CLI 非零退出。进程退出 7 时保留 7，成功受理只代表可跟踪。 |

M1 管理身份的建立、使用与失效见下节。M2 通过管理员签发的短时、限回环、仅发现和 `server_info` 的测试授权验证真实 MCP；M3 启用正式 OAuth 时禁用该入口。测试授权与管理凭据分开。M3 用自托管标准 issuer、授权码 + PKCE S256、resource indicator、受保护资源元数据和 issuer discovery。resource 为 `<externalOrigin>/mcp`，管理身份使用独立 audience。每次验证 issuer、audience、有效期、所需 scope 及撤销状态；本契约使用 issuer 的已认证 introspection 检查 active，超时拒绝授权。客户端绑定 issuer、resource 和 subject 存储私有凭据，刷新/撤销走 issuer 端点。元数据发现或 200 不能证明已授权。[官方授权规范](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)

凭据与权限分四组。MCP scope 为 `devices:read`、`files:read`、`files:write`、`process:exec`、`calls:read`；另叠加资源 ACL。管理员使用独立 `admin:manage`，审计导出另需 `audit:read`。配对 grant 短时、一次消费、限目标 origin，运行凭据仅限绑定 device 的出站连接。进程/文件/搜索以认证主体绑定明确 deviceId/workspaceId；后续传 handle 的操作从服务端记录还原两者并重验 ACL。列表按所有权过滤。过期、撤销和不同 audience 在派发前拒绝，错误与日志只保留诊断字段。

## M1 双 home 管理认证

**生成。** 同一位受信任的 Mac 服务所有者以普通 OS 用户分别持有全新的 SERVER_HOME 和 ADMIN_HOME。首次 `server migrate` 初始化库时分配实例 UUIDv4，用系统 CSPRNG 生成 32 字节的管理 bearer，以无填充 base64url 编码。它将交接文件独占创建于 `$SERVER_HOME/private/bootstrap-admin.json`，仅该服务所有者可将其导入本机管理员角色。文件为 UTF-8 JSON 对象，字段和类型固定如下。

| 字段 | 值或约束 |
| --- | --- |
| schemaVersion、kind | 整数 1、字符串 `bootstrap-admin` |
| instanceId、origin | 实例 UUID 字符串、迁移时确定的规范回环 origin（本链固定 `http://127.0.0.1:18977`） |
| token | 43 个 base64url 字符的管理秘密，只存在于两角色的私有凭据文件及认证请求内存中 |

SQLite 保存 instanceId、origin、凭据摘要与签发状态。迁移持独占锁，先登记 pending、独占发布私有文件、核对摘要后才置 active。中断重试只可完成与 pending 匹配的交接；尚未发布文件时可废弃 pending 后重新签发。遇到无法匹配的已有文件则非零退出。active 时重复 migrate 或重启沿用原凭据；当前文件缺失、被篡改或权限不符时报告故障，拒绝 bootstrap 管理。已签发记录不能因文件缺失而自动重发。

**导入。** 唯一约定的参数顺序为 `python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" bootstrap import --from-server-home "$SERVER_HOME"`。此命令在本机打开固定相对路径 `private/bootstrap-admin.json`，验证格式和 origin，再独占创建 `$ADMIN_HOME/private/bootstrap-admin.json`（同一格式），最后发布 `$ADMIN_HOME/admin-v1.json`。profile 的 v1 内容为 `{"schemaVersion":1,"authMode":"bootstrap","origin":"http://127.0.0.1:18977","credentialRef":"private/bootstrap-admin.json"}`。ctl 相对 ADMIN_HOME 解析固定的 credentialRef，每次将 --url 与两文件中的 origin 精确匹配。导入是本地文件操作；第一次受保护的 config get 才验证该凭据在运行实例上有效。

两个 home 使用不同的规范目录，home 与 private/ 都必须是当前 UID 拥有的 0700 目录，凭据和 profile 为同 UID 的 0600 普通文件。migrate/import 各自在本角色 home 中创建缺失的 private/。使用受信目录句柄打开，拒绝符号链接、凭据硬链接、路径跳出、角色 home 重叠。并发导入在 ADMIN_HOME 加锁，临时文件同样私有，发布采用独占创建；任一目标已存在就非零退出并保留原件。失败仅可清理本次创建的文件，崩溃留下的半次导入不能用于认证，排查后可换空 ADMIN_HOME 重试。禁止通过剪贴板、公共临时目录、CLI 值参数、环境变量或命令替换转交秘密。stdout/stderr、日志、异常、进程参数及审查证据均不得含 token、认证头或凭据文件内容。

**使用与失效。** ctl 直接连接固定回环字面 IP，不用代理、不跟随重定向；在应用内从凭据文件构造 Authorization bearer。服务端每次校验传输 peer 为 loopback、Host 与签发时的 authority 一致、凭据记录 active、实例与摘要匹配（常量时间比较），且服务端私有文件仍有效。原生 ctl 可省略 Origin；如有 Origin，必须精确等于该回环 origin，拒绝 null、通配及其他值；拒绝转发头。错误 Host/Origin 拒绝访问，缺失或无效凭据返回 401。公开 ingress 不转发 bootstrap 管理入口。M1 管理凭据跨正常重启有效；服务所有者可在停机后用 `server bootstrap revoke` 在库中永久撤销本次签发，即使原文件仍在也拒绝。正式 OAuth 模式禁用 bootstrap；M3 起另行取得管理 audience 身份。M2 单独签发的 5 分钟 MCP 测试 grant 仅能访问获准的 MCP 方法。任何模式均禁止用 MCP、设备或 provider token 补作管理凭据。

### 配置持久化与启动顺序

1. 按显式 --home 打开对应实例，读取、校验静态 server.json；首次 migrate 在空 home 写入 v1 静态缺省配置。host、port 的解析顺序为显式 serve 参数 → server.json → 内置回环默认。CLI 覆盖仅对本次启动有效；bootstrap 模式下最终监听地址、端口必须与签发 origin 一致。损坏、未知版本或不安全的既有配置直接报错。
2. 打开同一 SERVER_HOME/server.sqlite3，检查 schema 和实例状态。M1 的动态键 logLevel **只以 SQLite 已提交值为准**，白名单为 debug、info、warning、error。初始迁移仅对缺失键插入 warning。重复 migrate 不覆盖已有键；serve 不重播种默认值。就绪库缺行属于损坏，报告未就绪。server.json 出现 logLevel 为配置错误，ctl 不写回 JSON。静态信任键禁止经 config set 修改。
3. `ctl config set logLevel info` 向 `/api/v1/config/logLevel` PUT JSON 对象 `{"value":"info"}`，经认证并提交事务后才返回 200。GET 同一路径返回含 key、value 的 JSON 对象，ctl get 成功时仅打印单行值；CLI 遇 HTTP、授权或提交错误非零退出。因此空库的 warning 与重启后读回的 info 可以区分。

### M1 未来验收命令链

以下命令在 M1 实现后由 Mac 服务所有者从仓库根目录执行，使用 POSIX sh 和新建的私有目录。M0 只检查命令与契约的一致性。保留两个 home 供复核，只将非秘密的命令、进程/监听、配置值和退出码纳入证据。

```sh
set -eu
umask 077
mkdir -p runtime
run_dir=$(mktemp -d "$PWD/runtime/m1-acceptance.XXXXXXXX")
SERVER_HOME="$run_dir/server"
ADMIN_HOME="$run_dir/admin"
MCP_BASE=http://127.0.0.1:18977
mkdir -m 700 "$SERVER_HOME" "$ADMIN_HOME"
server_pid=
trap 'if [ -n "$server_pid" ]; then kill -TERM "$server_pid" 2>/dev/null || true; wait "$server_pid" || true; fi' EXIT

start_server() {
    python3 -m meadeo_mcp --home "$SERVER_HOME" server serve --host 127.0.0.1 --port 18977 &
    server_pid=$!
    attempt=0
    until curl -q --noproxy '*' -fsS --max-time 1 "$MCP_BASE/readyz" >/dev/null 2>&1; do
        kill -0 "$server_pid" && [ "$attempt" -lt 20 ] || return 1
        attempt=$((attempt + 1))
        sleep 1
    done
    lsof -nP -a -p "$server_pid" -iTCP:18977 -sTCP:LISTEN
    curl -q --noproxy '*' -fsS --max-time 2 "$MCP_BASE/healthz"
    curl -q --noproxy '*' -fsS --max-time 2 "$MCP_BASE/readyz"
}
stop_server() {
    kill -TERM "$server_pid"
    wait "$server_pid"
    server_pid=
    python3 -c 'import errno, socket; s=socket.socket(); s.settimeout(2); assert s.connect_ex(("127.0.0.1",18977)) == errno.ECONNREFUSED'
}
expect_level() {
    level=$(python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" config get logLevel)
    printf '%s\n' "$level"
    test "$level" = "$1"
}

python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
start_server
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" bootstrap import --from-server-home "$SERVER_HOME"
expect_level warning
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" config set logLevel info
expect_level info
stop_server
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
start_server
expect_level info
stop_server
```

| 原 M1 步骤 | 认证前置接入点及验证 |
| --- | --- |
| M1-a1 | 保留 serve/migrate、状态目录和回环监听。CLI 按上例解析角色 home、origin 与新增的本地 import。 |
| M1-a2 | 原验收第 1 组 migrate 初始化 schema、实例、bootstrap 交接和缺省动态键；第二次 migrate 验证幂等与保留已提交值。 |
| M1-a3 | 原第 2 组 serve 和第 3 组 healthz/readyz 先行。原第 4 组 set/get 之前增加本地 import 和首次认证 get；另验空 admin、无效凭据、非法 Origin/Host 被拒，无配置变更。 |
| M1-a4 | 保留 SIGTERM 排空、监听关闭、启动锁与故障非零路径。加入凭据文件权限错误、目标已存在、凭据失效的拒绝检查；重复导入后原 profile 仍可用。 |
| M1-a5 | 从两个空 home 实跑整链；记录两次 PID/监听、版本、schema、warning → info → 重启后 info 与各退出码，重启无需再次导入。 |

## CLI 与 HTTP 对照

表中每条 HTTP 路径均从 origin 根开始，可直接拼到 MCP_BASE。健康探针用 `/healthz`、`/readyz`，MCP 用 `/mcp`；设备 WebSocket 和 OAuth 发现各使用自己的根路径。只有管理 REST 位于 `/api/v1`。本地生命周期与管理员凭据导入直接操作相应私有 home；远程 `ctl --url "$MCP_BASE" …` 与 `rpc --url "$MCP_BASE" …` 没有设备执行回退路径。

| 交付 | 命令或客户端入口 | HTTP / 操作 |
| --- | --- | --- |
| M1 | `server migrate`、`server serve --host 127.0.0.1 --port 18977`；`ctl config set <key> <value>`、`ctl config get <key>` | GET `/healthz` 返回存活/构建，GET `/readyz` 仅在配置、库与迁移可用时 200，否则 503；GET/PUT `/api/v1/config/{key}` 仅对持有效管理凭据的请求开放，键须在可读写白名单内。 |
| M2 | `rpc --method tools/list --params-json '{}'`；`rpc --method tools/call --params-json …`；Inspector | POST `/mcp`，含 `server/discover` 和 `server_info`；自有 rpc 与 Inspector 必须都发现实际注册表。 |
| M3 | `auth login --url ORIGIN`、`auth status --url ORIGIN` | 401 Bearer challenge 指向 `/.well-known/oauth-protected-resource/mcp`；issuer metadata 提供授权、token 等端点。status 仅显示脱敏授权信息。 |
| M4、M14 | `ctl devices create-pairing --name NAME --output FILE`、`agent pair --url ORIGIN --pairing-file FILE`、`agent run/status`；`ctl devices show --id ID --include-leases` | POST `/api/v1/devices/pairings`，POST `/api/v1/devices/pair` 事务兑换；GET `/api/v1/devices/{id}`；`/agent/v1/connect` WebSocket 握手、出站身份验证、心跳/ack/result/replay。 |
| M7、M16 | `ctl workspaces add --device ID --path ROOT --label NAME --permissions read,write,exec`；`list --device ID`、`update --id ID`、`revoke --id ID`、`locks --id ID` | POST/GET `/api/v1/workspaces`，PATCH/DELETE `/api/v1/workspaces/{id}`，GET `/api/v1/workspaces/{id}/locks`。revoke 保留历史引用并撤销授权。 |
| M8、M9、M14、M16 | `ctl calls show --id ID [--include-events]`、`list --workspace ID --include-queue`、`reconcile --id ID`；`pause/correct/resume/cancel --id ID --expected-revision N`，correct 加 `--request-file FILE` | GET `/api/v1/calls`、`/api/v1/calls/{id}`，GET `/api/v1/calls/{id}/events?after=0&limit=100`，同资源以 Accept 选 SSE 订阅。POST `/api/v1/calls/{id}/{pause,correct,resume,cancel,reconcile}`，控制写入用 Idempotency-Key；带 expectedRevision 的操作拒绝 stale。 |
| M16、M17 | `rpc --method tools/call --params-file FILE --idempotency-key KEY`，`ctl status --json`、`ctl audit export --call ID --output FILE` | RPC 的 JSON 输入二选一；幂等键在产品请求上下文传递至数据库。GET `/api/v1/status`、`/api/v1/metrics`、`/api/v1/audit?call=ID`，对管理授权开放，禁止返回认证头。 |
| M10、M19 | `verify --url ORIGIN --node DEVICE_ID --workdir ROOT --report FILE`、`bridge` | 明确选 self/legacy 配置。self 将已给的设备和 canonical root 匹配到唯一授权 workspaceId，通过 MCP 操作；不唯一即失败。stdio 每行一个 JSON-RPC 消息，日志走 stderr。 |
| M11、M18、M12 | 同源发行物、`install --component server\|agent --version V`、`enable-service --component …`、`upgrade --to V --drain`、`rollback --to PREVIOUS`、`server backup --output FILE`、`server restore --input FILE --offline` | 安装与恢复限定自有组件/目录。空参数旧 install/enable-service 保留原义。恢复目标需离线、隔离，核对 schema、备份摘要与数据可读性。 |

## 工具 v1

M2 沿用 M1 已导入的 ADMIN_HOME 管理身份，本机验收约定 `ctl --url ORIGIN bootstrap issue --resource mcp --output FILE`（POST `/api/v1/bootstrap/grants`）。需独立 bootstrap 管理身份，服务端限定回环与有效期 5 分钟，仅将授权写入 CLIENT_HOME 的私有凭据文件；Inspector 从独立私有配置载入。进入 M3 正式模式时拒绝签发和兑换这类 grant。

工具名在 `tools/list` 中按实际交付公布。M2 同时校验 `server/discover` 的 capabilities，显式关闭未接入功能，避免直接沿用上游空实例的默认声明。文件、进程和搜索启动请求必须提供 deviceId 和 workspaceId。路径以工作区为根，跨根移动拒绝；结果分页携带范围、游标、hasMore 或截断说明。表内字段为协议名称。

| 交付 / 授权 | 工具与输入 / 输出 |
| --- | --- |
| M2–M4、M7 / 身份 | `server_info` 返回真实构建与能力；`who_am_i` 返回脱敏主体；`list_devices` 只列可见设备；`get_device_info(deviceId)` 经 agent 返回实际平台、版本和连接代次。 |
| M5 / read | `list_directory(path,depth)` 有界列目录；`get_file_info(path)` 返回类型、长度及元数据；`read_file(path,offset,length)`、`read_multiple_files(paths)` 按字节限额，文本在完整字符边界给 nextOffset，二进制显式编码/限额。 |
| M5 / write | `create_directory(path)`、`write_file(path,content,mode)` 支持 rewrite/append；新建拒绝意外覆盖，替换使用预期摘要。`edit_block(file_path,old_string,new_string,expected_replacements)` 精确计数；`move_file(source,destination)` 默认拒绝目标存在。返回变更摘要和前后 hash；冲突无写入。 |
| M6、M9 / exec | `start_process(command,timeout_ms)` 返回 session_id、自有 PID 和状态，command 明确为经 exec 授权的命令文本。`read_process_output(session_id,offset,length)`、`interact_with_process(session_id,input,timeout_ms)` 返回各流、游标与退出信息；`list_sessions`、`list_processes` 限可见自有会话。`kill_process`、`force_terminate` 只接受已鉴别自有 session，分别请求终止和有界升级清理。 |
| M13 / read | `start_search(path,pattern,searchType,maxFileSize,timeout_ms,pageSize)` 支持文件名/内容模式、显式 regex 与 include/exclude。默认超时 5 秒、每文件 1 MiB、最多 1000 项，排除 .git、node_modules、缓存、快照、镜像/二进制，拒绝根目录和用户 home。`get_more_search_results(search_id,cursor,length)`、`list_searches`、`stop_search(search_id)` 提供可重读页与停止确认。 |
| M8 / calls:read + ACL | `get_tool_result(call_id)`、`list_remote_tool_calls` 返回当前状态、revision、错误或已确认结果。设备工具接受 `async:true`，先返回真实 call_id，恢复查询依赖持久事件。 |
| M1、M17、M12 / 管理 | 对照能力 `get_config`、`get_usage_stats`、`get_recent_tool_calls` 分别由 config、metrics、calls API/ctl 交付。管理接口不作为普通用户的 MCP 工具公开。 |

## 旧配置的渐进迁移

| 来源（无 schemaVersion 的 0.1.0 格式） | 旧命令 | 自有模式的显式迁移 |
| --- | --- | --- |
| client.json 的 url、token | bridge/verify 继续按旧 origin 读；token 命令仍写旧文件。 | 只把 url 当作供用户确认的地址提示。按新 resource/issuer 重新 PKCE 登录，写独立 client-v1.json。即使 hostname 相同也拒绝复制 token；禁止回退到旧环境变量 MEADEO_MCP_TOKEN。 |
| device.json 的 url、workspace、binary、port、token、state | 旧 run/status/setup 继续使用旧 binary 和 AgentDock 状态路径；保留原 --home 与系统默认目录。 | 只读识别格式；url、workspace 仅作候选。用户确认后重新配对，分配新 deviceId；agent 现场确认 canonical root、管理员显式授予权限后产生新 workspaceId。旧 token、配对 grant、外部设备身份、ACL、binary、port、state 和自启动注册均不导入。 |

旧 home 与新 home 可以并存。首次自有启动、读到损坏文件或新 schema 都不得就地改写旧状态；拒绝混用角色，给出可操作的错误。迁移先核对旧版帮助及配置读兼容，再在新 home 登录、配对、登记 workspace、实测，最后才由所有者选择停用旧进程。回退使用保留的旧 CLI、原 home 与原 endpoint；若原 endpoint 不可用须报告阻塞。无需读取任何实际用户令牌完成 M0。

## M1–M19 交付与放行证据

表序为需求批次调度顺序。每项均为未来验收，依赖需独立 Review 通过并有提交证据。设备上的被测文件读写、进程启动/控制、搜索必须由真实 MCP 客户端调用工具，经自有 server 路由给已授权 agent。服务端生命周期、配置、配对、安装和发布使用本契约的管理 CLI/ctl；M1 在 M2 提供 /mcp 之前即可验收。独立观察可只读核对文件差异、PID、监听、退出码、事件和审计。禁止验收脚本用本地 shell、SSH、管理 REST 或直接调用 agent 代做设备动作；设备、调用、进程和搜索 ID 均取自真实响应。

| 卡 | 验收要求 |
| --- | --- |
| M1 | 按上文双 home 验收链迁移、启动、导入管理身份、写入非默认值、优雅重启并回读；记录 PID、监听、schema 与退出码。 |
| M2 | 同一 Mac server 上 rpc 与固定 Inspector 的真实发现、server_info、异常版本/Origin/超时。 |
| M3 | 实际 OAuth 登录、撤销、错误 audience/scope 拒绝，隔离管理员、用户、设备身份。 |
| M4 | 本仓库 Mac agent 真实配对、出站、重启再连、get_device_info；核对两端身份。 |
| M7 | agent 确认工作区，注册、授权、撤销和拒绝派发均有证据。 |
| M8 | 用 M4 的 get_device_info 验异步受理、重启、游标补拉；不依赖文件或进程工具。 |
| M5 | 在授权 fixture 通过 MCP 建、写、改、移、读回，并核对摘要。 |
| M6 | 真实进程、stdin、分页 stdout/stderr、退出 7 和限时终止。 |
| M13 | 有界搜索真实命中、重读游标、停止确认及资源回收。 |
| M14 | 中断设备通道、重连与旧 epoch 拒绝；回放回执，未知副作用保留待对账。 |
| M9 | 有确认的暂停/纠偏/恢复/终止，保留输入、输出和 revision 历史。 |
| M15 | owner、撤权、只读、路径和符号链接检查均有拒绝及 fixture 完整性证据。 |
| M16 | 实际重叠调用、写租约、重复幂等键冲突、输出隔离。 |
| M17 | 故障与真实指标、审计、状态和脱敏导出可关联。 |
| M10 | 首个可用版本在 Mac 用自有 server + agent 走完 MCP 文件/命令、权限隔离、断线补拉、纠偏流程。保留所测 wheel、版本、源码 SHA/摘要，以及真实调用证据。 |
| M11 | AWS 隔离复用同一 wheel，核对平台依赖和镜像 digest；经 SSH 转发或隔离域完成 AWS→Mac 真调用、隔离、断线恢复与候选回滚。 |
| M18 | 由真实发行物安装、排空升级、失败后回滚；若候选变化，按新 digest 重验 Mac 和 AWS。 |
| M19 | Inspector HTTP、Inspector→stdio、rpc、获授权 Codex 分格记录版本和结果，legacy 与 modern 分验，未测格注明原因。 |
| M12 | 在新目录恢复并回读；验证同一发行物、MCP 真调用、权限、断线恢复和回滚证据齐备后才允许增量切 mcp。保留 proxy 路由并核对健康；公网复验失败即回滚。 |

## 执行修订记录

修订 2 确定 Mac 双进程首验、同一发行物复用及切流门禁。修订 3 针对独立 Review 的 P1 补齐 M1 管理身份交接、动态配置优先级、绝对路由和验收动作边界，仅重开目标契约与 rollout 复核。M0 基线、架构决策、协议锁和原批次五步继续沿用。
