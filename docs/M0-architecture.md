# ADR M0 · 自主服务、设备执行与迁移

**决策状态：执行修订 2，待独立 Review 冻结。** 仓库现可运行的是 0.1.0 接入 CLI。下文是 M1 起的实现约定。M0 的证据限于仓库基线、上游工具版本、只读环境观测及依赖审阅。

## 首发路径与验收顺序

1. 在一台 Mac 上用不同的私有 home 启动本仓库的 server 和 agent。server 仅监听回环，agent 主动连回 server。真实 MCP 客户端必须通过这条链路读写授权 fixture、运行真实命令、核对返回的退出码，并能在断线后补读事件。Mac 验收同时验证跨身份、撤销和越界请求未产生副作用。
2. 为通过上述验证的源码记录 commit、协议锁、包名、版本、wheel SHA-256。M10 将实际使用的通用 Python wheel 与清单留作候选，M11 的 AWS 隔离实例安装**同一个 wheel**，Linux 镜像记录自身 digest、平台依赖和内含 wheel 摘要。平台二进制依各自的锁安装。摘要无法对应就停在隔离环境。M18 做安装、升级和包回滚演练。
3. M11 先经隔离地址完成 AWS → Mac 的真实调用、权限、租约重连与 origin/路由回滚演练。M12 只有在这些证据、M18 回滚、M19 客户端矩阵及隔离备份恢复通过 Review 后才能切换 `mcp.meadeo.com`。保留 `proxy.meadeo.com` 及兜底路由，比较切前切后健康；公网验证失败即恢复原有效配置。

## 信任与存储边界

```mermaid
flowchart LR
    Client["MCP 客户端 / rpc"] -->|OAuth 授权码 + PKCE| AS["自托管标准 OAuth issuer"]
    Client -->|访问令牌 · /mcp| RS["自有 MCP resource server"]
    RS -->|验证 issuer、audience、scope、撤销| AS
    Admin["ctl 管理身份"] -->|/api/v1| CP["自有控制平面 · ACL / 调度 / 审计"]
    RS -->|已鉴别主体与请求| CP
    CP --> DB[("server.sqlite3 · 权威状态 / 有序事件")]
    Agent["自有 agent · 私有凭据 / 回执日志"] -->|出站 WSS · 心跳 / ACK / 结果| Channel["/agent/v1/connect"]
    CP <-->|授权派发 / 对账| Channel
    Channel -->|已建立连接上的命令| Agent
    Agent --> Exec["Mac 或 Linux 执行器 · 本机 OS 用户"]
    Exec --> WS["已登记目录 / 自有进程组 / 有界搜索"]
```

MCP 入口接收并验证 JSON-RPC，绑定主体；管理 API 和工具适配器共用控制平面的授权与事务。issuer 持有登录及刷新凭据，resource server 仅持验证所需的信任配置。server 无权在自身主机代为执行设备命令。设备仅需出站网络，跨机用 WSS/TLS，纯回环隔离环境可用 WS。server 向已认证的连接发送命令，agent 检查 device、workspace、操作权限、revision 和租约。读写、搜索在执行端用授权根目录句柄逐组件解析并拒绝逃逸。exec 需单独授权，以 OS 用户实际权限运行；cwd 无法限制该用户对其他目录的访问。

控制面单写入边界为 SQLite 事务。接纳请求时一并记录授权主体、请求摘要、call 和首条事件；派发在提交后进行。所有权、授权、当前 revision 和连接 epoch 在派发、接收结果以及查询/订阅时重验。agent 在本地私有日志记录接收、执行中及结果回执；server 按操作标识去重并持久化结果和事件后才确认。断开后 agent 以稳定 device 身份重连并取得新 epoch，按未确认回执重传。观察端按每个 call 的单调事件序号续读。结果无法确认时进入对账，禁止自动重发会产生副作用的操作。

| 对象 | 主键、归属与生命周期 |
| --- | --- |
| device | server 消费一次性配对 grant 时分配 UUIDv4，返回 `deviceId`；绑定 owner 与设备凭据。重启保留 ID，每次连接更新 epoch。online → offline → online，revoked 为终态，待配对 grant 有独立过期时间。 |
| workspace | UUIDv4 `workspaceId` 绑定 device、owner/授权主体、agent 确认的 canonical root 和 read/write/exec。注册 pending → active 或 rejected；active → revoked，重授创建新 ID。离线是设备状态，注册待确认期间拒绝派发。 |
| call | server 创建 UUIDv4 `call_id`，保存 actor、工具、device/workspace（按工具需要）、revision、请求摘要和因果关系。queued → dispatched → running → succeeded/failed；可在执行前取消，运行中经 cancelling → cancelled/failed。失联的已派发请求进入 reconciling，回执可确定才落终态，否则标 unknown 待显式对账。 |
| process | agent 分配 UUIDv4 `session_id`，绑定 call、revision、device/workspace、owner、自有进程组和启动标记。starting → running → exited/failed，可经 pausing/paused/resuming 或 terminating → terminated。保存退出码、信号、stdout/stderr 各自游标。进程身份无法验证时标 lost，拒绝按旧 PID 发信号。 |
| search | agent 分配 UUIDv4 `search_id`，同样绑定 owner、device/workspace 和 call。running → completed/failed/timed_out，或 stopping → stopped；页游标限定本次 search，超限标 truncated，结果保留期结束标 expired。 |
| revision | `(call_id, revision)` 为复合键，正整数从 1 开始。每次纠偏在事务中比较 expectedRevision，保存旧输入、已确认输出、保留/重做范围、发起人和时间；旧版 superseded，新版 current。运行中的动作先收到暂停或终止确认；处于不可逆副作用的不确定区间时保持 blocked/unknown 供对账。终态输出只追加审计，不覆盖历史。 |

暂停流程为 running → pause_requested → paused；恢复同样等待执行器确认。未支持暂停的执行器返回明确错误。迟到的旧 revision/epoch 回执只用于审计或有界对账。JSON-RPC id 只匹配请求和响应，不能恢复 call，也不能充当操作幂等键。控制命令与写操作的幂等键按主体、目标和操作域唯一；相同键与相同摘要返回原 handle，不同摘要返回冲突。

## 旧运行链与修订记录

0.1.0 的 `install` 下载并校验外部 AgentDock 0.8.3，`setup` 调其 `nexus pair`，`run/status/enable-service` 执行或托管该二进制。`bridge` 透传 HTTP MCP，`verify-local` 测外部原生工具，`verify` 使用旧网关工具。CI 的 native 矩阵为 Linux/macOS/Windows × Python 3.10/3.13，gateway 作业运行 `scripts/integration_nexus.py`。这些入口继续服务旧配置。自有 server、agent、issuer、设备传输和执行器的启动链中均排除 NexusDock 镜像、AgentDock 二进制和 DC 连接器。

| 执行修订 | 已确认并保留 | 本次变化 |
| --- | --- | --- |
| 1 | 基线 HEAD、两份原始报告摘要、10 个 CLI 命令和 24 项测试逐条输出见 [基线证据](../reports/m0-baseline.json)。 | 测试范围为 URL/平台、归档/私有文件、SSE/结构化返回与重定向规则。自有监听、鉴权、执行、恢复和部署均待交付。 |
| 2 | 复核两份输入摘要及 HEAD 与修订 1 一致。 | 从架构步骤起固定 Mac 双进程 → 同一发行物 AWS 隔离 → 满足门禁后公网切流，设备出站连接和事件补拉随首发路径验收。 |
