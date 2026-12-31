# M6：配对设备上的进程会话

`process:exec` 允许受信任主体在已确认的 workspace 上运行 shell 命令。M16 私有执行要求 agent 通过真实 OS 内核沙箱（本机 macOS 为 `sandbox-exec`）运行命令，并在执行前用探针确认：写入仅限本对话允许目录，外部 stat/读取、本地 TCP 连接及向域外父进程发信号均被拒绝；Unix domain socket 只允许在本对话私有目录内绑定和连接，探针验证同域往返可用且跨对话连接与绑定被拒绝。workspace 与 `cwd` 只选择授权和起始目录，不是安全边界；OS 沙箱不可用或探针失败时返回 `os_isolation_unavailable`，不会退回仅 `cwd` 或仅 `exec` 授权执行。不要给不受信任的用户这个 scope；请只声明实际探针验证过的边界。

V12 在发送根观察前写入持久重证标记；服务重启后，在同一审批代次完成重新绑定前拒绝披露相关历史。协议 `searchTools:2` 才可承接搜索；worker 确认登记根失效时通知 agent，撤销旧代次不依赖客户端继续翻页。搜索派发时持久登记该代次的观察责任；设备换连接后，整连接清理回执不代表根身份已重证。agent 的审计输出通过有界队列投递，不能代替进程组清理证明。

## 开通与启动

1. 停服后在隔离备份上验证 `server migrate`（当前目标为 V12，兼容 V9/V10/V11 离线迁移；重复迁移只验证）；服务不会通过启动自动更改旧库。原 issuer 默认不授予 exec：管理员须显式使用 `deploy/m3-issuer/provision.py --upgrade-process-exec` 并指定 issuer/server home。
2. 通过 `auth login --url … --process-exec --calls-read` 重新同意，给指定主体的设备登记含 `exec` 权限的 workspace。文件权限、管理身份、仅有 `calls:read` 或旧设备协议均不能代替 exec。
3. 使用产品 RPC `tools/call`。六项工具都要求显式 `deviceId`、`workspaceId`。`start_process` 接受 `command`、相对 `cwd`（默认 `.`）、`timeout_ms` 和 `run_timeout_ms`。拒绝父目录、符号链接及根身份替换。命令本身是有意授权的 `/bin/sh -c` 文本；不要把不可信文本拼入命令。用 `interact_with_process.input` 作为数据输入。仅支持管道，`pty:true` 明确拒绝。

| 标识 | 归属及用途 |
|---|---|
| `call_id` | server 持久调用 ID。start、写入、读取、取消各是不同调用。`state=succeeded` 表示该调用已经得到回执，不表示进程已正常退出。 |
| `session_id` | agent 实际启动后生成，用于后续交互、读取、取消。每次校验主体、设备、工作区注册代次和连接 epoch。不接收任意 PID 作为控制句柄。 |
| `pid`、`pgid`、`uid` | 设备 OS 上的观察数据，Linux 容器内为对应 PID 命名空间的值。不得用持久 PID 重新发送信号。 |

`timeout_ms` 为本次观察预算（0–3000 ms；同步 server 等待最多 1 秒），不是执行期限。短等待可能只有 call ID；用 `get_tool_result` 续查，勿重发 start/stdin。`run_timeout_ms` 是进程独立期限，默认 60000，上限 120000。客户端断开不会取消已受理的操作。`process_state` 与 `exit_code` / `signal` 由 agent 报告；非零退出、信号、取消和超时产生错误，不凭 HTTP 状态判断。持久调用读取返回的是观察记录；`processFinal`（如已收取）是后来的终态，缺少它不代表完成。若同步返回前已记录后来的终态，同步响应以终态为准；不要将较早 running 页当作最终输出。

已派发且 agent 已启动的进程不会因原调用授权到期而重发。服务端在有效设备连接和原工作区登记下，独立核验对应的 ACK 与启动回执，仅持久保存进程身份、状态等元数据；未关联的终态通知不能创建路由。原授权失效后不返回 SID 或设备输出。同一主体重新合法授权后，可通过 `get_tool_result`（还需 `calls:read`）或 `list_sessions` 找回原会话，再读取或取消。

派发前和普通设备交换的预算为 4 秒。启动的 dispatching 事务提交后，该连接另有最多 16 个启动回执关联位，最多保留 130 秒；调用方不用保持连接。发送结果不确定或发送后记账失败不重发；经原关联核对的 ACK 可在同一事务补记派发。若 SQLite 暂时忙，仅在原关联期限内重试已收到帧的记账，不重发设备操作；设备接收循环不等待写锁。先到的终态只暂存于原派发关联，不能自行建路由。断线或关联到期不重试启动，未能确认的派发进入待核对状态，不能推断进程已结束。

原根移动或被替换后不能再通过此登记启动、读输出或写 stdin。检测到根失效时，服务端在同一事务将原登记标为 invalid 并登记清理义务，即使启动尚未返回 SID。按原连接、登记和清理消息请求 agent 回收该登记自有的组；缺少匹配回执时清理仍未确认。不会从迟到回执恢复授权或输出。根失效被记录前，合法的原 SID 也可只请求清理，无需重开目录。设备、epoch 或登记代次失效时不走这条例外。

已建路由的终态与 workspace 清理回执分别最多暂存 16 项，在原连接上用不等待锁的短事务最多重试 8 秒。普通 ACK 和结果在各自调用的原 4 秒预算内按序记账。普通调用超期后，服务端还会用独立的有界预算记录失败或待核对状态；预算耗尽仅审计 call.disposition_unconfirmed。超时或容量不足仅留下对应的未确认记录，不重发操作；终态缺失时，旧 running 快照只代表上次观测。

## 交互与输出

`interact_with_process` 串行写入 UTF-8 字节；检查 `writtenBytes`，可显式 `close_stdin`。忙、关闭和部分写入不能自动重试。`list_sessions` 包含本注册下仍保留的会话；`list_processes` 只列其中活跃的进程，不是系统进程表。每连接最多 16 个会话；已确认清理的会话保留约 120 秒供回读，随后不再可用。

`read_process_output` 按 `stream=stdout|stderr|both` 分流，各有自己的游标。默认以字节传 `offset/length`；行模式传 `mode=lines`，下一次用同一流的 `nextOffset`、`nextLineOffset` 分别作为 `offset`、`line_offset`。长行可以跨页；分别续两条流时应分别发请求。每流每页最多 8192 原始字节，每流保留最早 262144 字节，超限仍排空。`totalBytes/retainedBytes/droppedBytes/truncated` 区分实际输出、可读范围与丢弃量；`eof` 指已关闭且本页已到保留末端。`encoding` 为 `utf-8` 或无损 `base64`。输出只在 agent 的有界缓存中；有关联、退出等元数据的 server 事件不保存流正文。客户端应按敏感数据处理命令及输出。

## 取消与故障

`kill_process` 按 session 取消自有组，先 TERM，约 500 ms 后仍需清理则 KILL。组长未回收时才发信号；回收后仅观察。只有确认组消失及管道关闭才报告已清理。端点不承诺捕获主动脱组或改变身份的程序。Linux 容器需要能回收孤儿的 PID 1（如 `--init`）；残留僵尸也属于未确认清理，不能作为取消成功。agent 崩溃或无法证明组消失时，私有未清理标记阻止提交成功 drain 回执；须由可信管理员核对，不能按旧 PID 盲杀、删除标记或把客户端超时当作清理完成。此卡不交付 PTY、系统级进程枚举或后续控制工具。

撤销工作区、推进权限代次或撤销设备时，旧授权先失效；所有有派发记录的启动（即使还没有 SID）均按原设备、epoch、工作区及代次纳入清理。服务等待最多 5 秒，只有匹配的工作区清理回执或该 epoch 的整连接清理回执才能确认。HTTP 503 `workspace_invalidation_unconfirmed` 表示旧权限已撤销，但清理未获确认；可幂等重查，不能以断线、超时或 PID 消失代替回执。离线 `server migrate` 在 V11 补登记 exec 义务，V12 将派发后未能证明清理的搜索（含失败回执）也纳入清理。回执丢失不代表未派生。

### 根观察与调用受理

打开已登记根发现原路径不存在、不是目录、经过链接或目录身份不符，和在有效根下找不到 cwd、创建子进程失败不同。前者封住原登记并停止原代次已追踪的组，不会使其它登记失效。已关联的设备失效回执按原请求、epoch、登记代次及批准证明记账，不需要调用者的授权继续有效；对外读取仍须独立授权。失效记账争锁时先封住该代次，有界重试，未取得清理回执不算已清理。

受理的写事务不等待 SQLite 锁。事务未提交时 `device_busy` 带 requestId、没有 call_id，也不派发；有 call_id 表示已受理，而不表示进程已启动或成功。不得重放不确定的 start 或 stdin。

普通工作区调用与原根重绑在派发前预留安全观察位（每设备最多 16 个，12 秒）。该窗口独立于普通调用的 4 秒期限：只消费原请求、原 epoch 和登记代次匹配的失效事实，不续期授权、不返回旧正文。窗口耗尽时只记录观察未确认，撤去该代次的连接绑定缓存；不凭孤立回执建路由或确认组已清理。不能确认目录身份、搜索临时资源不可用，与实际确认根缺失不同。

已派发的文件写操作不因 HTTP 回执争锁重新执行。agent 在独立有界槽中投递同一条已保存的回执，8 秒内退避重投；确认丢失时服务按原派发和回执摘要去重。耗尽或永久拒绝只记未确认并保留可恢复原件。未能保存时最多尝试一次直接投递原观察，不能以磁盘文件已经改变代替服务端结果确认。这些失败都不要求终止同一设备上的其它进程。

显式 `confirm-root` 对已确认登记也预留安全观察位。标签修订号用于关联管理请求，只有原审批代次、根身份及设备 epoch 仍匹配时，迟到的负观察才可使根失效。临时不可用不是失效。安全观察到期后，受影响代次的结果、事件和 SID 不予披露。合法工作区调用可以重新证明根；在原启动关联期内，匹配的启动回执只等候新证明，不重发命令或缓存输出正文。关联期耗尽仍为未确认。

每个 agent 连接最多两个已运行的搜索收集者。请求只能占用空闲收集者；预留、运行、停止及未确认清理均占用两个活动名额，连同保留结果最多八个会话。没有名额立即拒绝，不排队。收集者亲自创建、读取并回收 worker；派生后不启动收集线程。提交完整任务前再次检查原登记、权限、期限和取消；worker 不执行缺少提交换行的任务。没有有效最终帧不能报正常完成。回收使用同组身份、继承 fence、句柄关闭和组消失证明，限时内无法确认则返回 `search_cleanup_unconfirmed`。文件回执恢复独立于设备连接，只重投私有收件箱中已校验的原回执；单笔失败退避，不替代旧 epoch 清理证明、不重做写入。

### 启动观察与终态确认（R14）

`start_process` 在派发事务中为原消息留下根观察记录。等待、退出或客户端断开不是重证。服务重启时，未结清的观察（包括旧版没有记录但派发结果不明的启动）先封住对应登记代次的历史详情、事件与控制。只有匹配的根证明才能恢复正常读取；负面证明不恢复权限。单笔启动成功只删除自己的记录。

`X-Meadeo-Process-Final-Ack: 1` 在双方通过 welcome 协商后启用：agent 重投原终态元数据与同一时间戳，不重发命令或 stdin；server 在原路由上提交唯一终态事件后才确认。不同 epoch 或不匹配的确认不结清本地待办。重试限于原连接、16 个会话槽及 120 秒保留期。查原 call 时，首次 `result` 是历史回执；若它为 running 且没有可信终态，`terminalObservation=unconfirmed`，不能据此判断进程仍活着。请凭 SID 读取实时状态，不要再次启动。旧端没有入账确认能力。

启动握手与组回收不占用注册表或进程表锁。副作用在原代次入口重新核对，撤销先封住后续准入，再等待已进入操作；无可靠证明仍为清理未确认。心跳不等待工作区确认、文件写入、进程启动或终态重投。进程审计降级诊断不要求设备具有搜索能力。M16 私有执行使用已验证的 OS 沙箱；观察记录、`cwd` 或 `exec` scope 本身都不是 OS 隔离证明。

### 并发重证与单笔启动回执

同一连接上，需要重证的调用只在主体、issuer/audience、scope、设备 epoch、审批代次、权限、批准根及屏障版本一致时共用在途的目录证明。每台设备最多 16 个等候者；等待时间有界。共享的是目录证明，不是授权或工具结果。每个等待者在派发自己的操作前仍须用自己的授权复验；若出现新的否定观察、撤权或代次变化，不使用旧证明。重证不会重发 start 或 stdin。

已派发启动的 ACK 及不含 SID、PID、输出的失败回执，按原请求和持久登记独立记账。单个等待者超时不会把设备已经收到的兄弟回执判为未派发；有数据的回执仍受披露屏障约束。`startCleanup=unconfirmed` 表示清理未证实，不因观察到根失效就结清该笔义务。旧 epoch 的文件回执可以结算原写入，但不能作废新登记；负面回执无法确认当前根时，不删除原写入的重启保护。

### 启动预留、目录复检与状态观察

启动所有者在派生前用当前批准根重新解析原相对 cwd（不跟随链接），与已持目录描述符核对设备号和 inode。健康根下子目录变更只拒绝本次启动；根身份失效沿原登记路径处理。`cwd` 只是起始目录检查，不限制或替代进程运行时的 OS 边界；M16 私有执行必须通过真实 OS 沙箱探针，否则拒绝启动。

握手就绪不等于 SID 已交付。等待方在预算内选择交付，否则放弃并请求停止。双方按同一对象归还已放弃且清理已确认的预留；可见终态仍保留 120 秒，未确认的清理义务不因等待结束释放。agent 的有界诊断事件 `process.reservation` 在预留、交付决定、释放和正常过保留期时记录原 start call、当时的握手/派生/交付状态、清理确认和本 epoch 占用槽数，不含命令、路径或流内容。诊断缺失不是未派生或已清理证明。

列表使用与单会话相同的终态、退出码、信号和错误原因校验。stdin 写入错误只属于交互调用，取消等待未确认也不替进程发布终态；按原 SID 续查进程自己的终态。

### Dispatch authority and observation (execution lease v1)

* The agent advertises `X-Meadeo-Execution-Lease: 1`; the server echoes integer
  `executionLease: 1` in the authenticated welcome. This is independent of
  `processFinalAck`. Without agreement the server refuses `start_process`,
  `interact_with_process`, `start_search`, and the four file mutations; an agent
  does not execute an unnegotiated protected task. Each protected frame carries
  exactly one positive integer UTC `leaseExpiresAt` from the original grant.
* Introspection happens outside the device writer. Waiting for that writer
  invalidates the authorization sample; route/epoch, deadline, registration and
  dispatch intent are checked at send. The device checks the lease before new
  side effects; expiration is a tool error (`execution_lease_expired`), not a
  successful write. A stdin receipt can report bytes already written. Cleanup
  is not subject to this deadline. Nothing here replays a command, changes the
  process runtime limit or treats its working directory as an OS sandbox. M16
  private command workers require the real OS sandbox probe to pass.
* A management event stream keeps its original authorization. Each call or
  pagination frame is freshly authorized and projected at the last sent cursor,
  after transport backpressure. Loss of access ends only the subscription; it
  neither cancels the session nor retracts bytes already written to transport.

A committed dispatch intent is not evidence of a socket write. Route and ledger
I/O run outside the device writer. Final admission checks the same peer,
workspace authority version, OAuth sample and deadline without disk I/O. A
proved `dispatch_not_sent` disposition cancels only the original request's
receipt eligibility and observation guard. Once the transport write has begun,
a missing reply is uncertain; the server never replays the operation.

`read_process_output` returns live pages only to the reauthorized invocation.
`pageStatus: not_delivered` is not an empty or successful page: use `call_id`
for its durable status, or `continueWith` for a new **read** at the original
SID and cursor. Output bytes are not a ledger field. A correlated stdin result
records `writtenBytes` (UTF-8 bytes, not characters) and its operation error
without the input or stream contents. Only an authorized original subject can
read that effect; it is not the start call's process-final event.

**Receipt handling (schema 12).** Receiving a correlated observation does not
wait for a SQLite commit. Ordinary guard retirement, authenticated negative
observations and heartbeat checks use separately bounded work lanes. An ACK
of a worker's negative observation follows durable validation of its dispatch,
not merely receipt of its frame. A wait ending, a full lane or a shutdown is
not proof of cleanup. Exact message/request/device/epoch keys prevent one
receipt deleting a sibling's guard. Rebinding does not bulk-delete everything
absent from a snapshot of pending requests: it can retire only matching
settled markers covered by that proof. Missing confirmation can require a
fresh directory proof or management reconciliation. A reproof never replays
a process command or stdin. These are service-side rules, not OS isolation or
a measured latency guarantee for a slow filesystem.

An output projection uses the original principal and the device/workspace
versions of the rows it discloses, including the lookahead row of a list.
Authorization is checked again after the database read. A compatible directory
proof does not itself revoke a permission. Observation retirement checks the
original operation, SID, cursor or path and result before releasing an exact
reservation. Pending retirement keeps its bounded slot; confirmation/rebind has
separate capacity and an explicit `proof:` namespace. Neither a timeout nor an
unconfirmed shutdown constitutes an acknowledgement of cleanup.

For isolated CLI audit only, `auth login --correlation-fd FD --correlation-issuer ORIGIN`
and `rpc --correlation-fd FD` (only `get_tool_result`) accept an inherited,
unnamed AF_UNIX stream from their own controller. The former sends the original
anonymous challenge's 32 ASCII bytes and write EOF, then waits for a single
release byte `1` and EOF before OAuth starts. The latter sends the current HTTP
response ID and EOF, **not** the submitting request ID in the snapshot. No
credential, payload, or authority is conveyed; default CLI behavior is unchanged.

**Do03 delivery accounting.** The loop reserves compensation capacity before the
prepare worker (32 ordinary, 4 registration). It does not turn an uncertain
transport write into a known non-send. Known non-sends and completed search
sends use instance-bound, private redo records containing correlation, not
commands, stream pages or bearer credentials. Recovery under the server lock
precedes restart reconciliation. A power loss before durable evidence remains
uncertain; there is no device replay. Search ACKs also consolidate the exact
intent into an epoch-specific watch. Process observation retirement follows
committed route/effect accounting; invalid identities, incomplete cleanup and
unaccounted late replies are not positive proof. A management subscription
can end after handshake without delivering another page. None of these
accounting records authorizes disclosure or establishes OS isolation.

### R23 Do04：接收、授权与关闭的界线

同一连接、工作区和登记代次的每次观察到期都会使更早的目录证明失效；即使第一次到期已移除内存登记，也不能用在途旧证明重新授权。查询同时取样其实际依赖的设备、工作区及代次。

stdin 的原 ACK 与经原参数校验的结果在接收路径配对。在调用者消失或登记被撤销后，接收窗口仍属原派发；只核算该次操作的已写字节、错误和既有进程身份，不保存输入或双流，不修改 start 或 process_final。独立槽位上限 16；迟到超出原观察窗口不凭空补账。结果披露仍须当前授权。

已证未发、已证发送的搜索转换，以及上述 stdin 效果，在各自容量内精确结清或交给实例私有 redo；写入、文件及目录同步未经确认不是持久移交。启动恢复只做本地核算，不重发设备操作；关停未确认不发 `stopped` 成功回执。cwd 和同 UID 的不同 HOME 均不是 OS 沙箱。

**原派发的回执与读取权限。** `start_process` 在最终发送前预留接收槽；每台设备最多 16 个，换 epoch 不重新获得旧回执占用的名额。130 秒是接收窗口，不是子进程期限。已收到的 ACK 或结果由独立记账者处理；ACK 只证明送达，不生成 SID 或清理证明。结果按原主体、设备、epoch、工作区批准代次和原派发事件核对；迟到结果不能在新一代建立路由。先到的终态必须与原启动身份一致，不能单独创建会话。请求断开、服务停机、重连都不是进程退出的证明。

stdin 效果以原请求 SID 的持久启动身份和原输入字节上界为准。可核实的身份、字节或终态冲突只在该调用记一笔 `receipt_conflict`；不保存冲突载荷，不删除保护，不重发。无法核实原始存储与已证实冲突不同：写忙只重试本地结算，完整性或持久交接不明则留作未确认，不能正常宣告关停。所有对外读取仍须当前授权；内部记账不是 grant，重启恢复不会启动进程或再次写入 stdin。

同一原派发的不同回执不是重复派发。启动结果与早到终态各自最多保留四个最小候选，先以已入账的启动确定身份，再核对终态。独立迟到终态只核对原 epoch 的已提交启动及其事件；不凭终态建路由。stdin 在原槽内逐笔核对不同的效果和时间；只有该帧的效果入账并重新通过授权，才可对外披露。容量以外的证据明确记未确认，不把第一份回执的持久交接当作整队已结清。以上是协议行为说明，不是双端实测结果。

每笔 `interact_with_process` 在设备派发前独占一个 stdin 见证名额（服务总上限 16）。名额已满会在启动本次写入的派发事务之前拒绝，原 call 记为 `failed/device_busy`；异步受理或短等待返回的 call ID 不是已写入的证明。具体结果须按原权限续查，不自动重发。读、列举和取消不申请该名额。

见证预留本身不证明写入。原派发、ACK、启动身份和最小效果已核实入账后，同一个名额才用于原 12 秒窗口余下时间内的迟到核对；此时不再占普通观察或效果结算槽。相同字节而结果时间不同也算冲突，只对原调用记幂等事件，不改变结果或补发给等待者。已知未发释放自己的预留；已开始发送但结果不明不是未发。已收未结算、待落库冲突不因断连或窗口到期取消；无法证明结清或交接不能报告正常关停。干净的提交后见证到期只释放名额，不会撤权。以上不代表已实跑容量边界。
