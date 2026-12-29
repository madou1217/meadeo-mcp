# M0 · 环境基线、迁移门禁与依赖

2026-12-03 从授权 Mac 对本机、SSH 别名 `aws` 和公网做只读观测。逐项 UTC 时间、实际命令、退出码、端口及 HTTP 状态在[环境证据](../reports/m0-environment.json)。这些检查没有启动自有服务或改动路由。

| 边界 | 本次结果 | 对部署的约束 |
| --- | --- | --- |
| Mac | lsof 显示 9527、9528；挂载警告使全机清单可能不全。netstat 未提供可用记录。无载荷 TCP 连接复核两端口 IPv4 可连，候选 18977/18978 的 IPv4/IPv6 回环均 ECONNREFUSED。pgrep 未见 cloudflared。 | 首次本机进程使用独立 home 和回环端口，保留 AI Home 的 9527/9528。启动当时重新检查并以实际 bind 结果为准。 |
| AWS | 指定 `ssh -o BatchMode=yes -o ConnectTimeout=8 aws 'ss -ltn'` 退出 0，监听表有 9527/9528、18777，无 18977/18978。存在 `/home/ubuntu/meadeo-nexus/compose.yaml`，候选项目目录当前不可见。 | M11 候选项目名 `meadeo-self`，根目录 `/home/ubuntu/meadeo-self`，Compose 路径 `deploy/compose.meadeo.yml`，独立状态卷 `meadeo-self-state`。server 发布到 127.0.0.1:18977，若需要 ingress 则用 127.0.0.1:18978。冲突时停止该次部署。 |
| 旧容器 | 普通账号读取 Docker socket 被拒。仅用 `sudo -n docker ps -a` 投影名称、镜像、状态和端口：三个 Nexus 容器均使用 `agentdockio/nexusdock:latest`，主容器 `meadeo-nexus-nexusdock-1` 为 healthy，发布 127.0.0.1:18777；两个 run 容器各为 healthy/unhealthy，均未发布宿主端口。 | 外部镜像及其健康检查仅描述旧系统。部署、升级和备份须限定新项目，禁止重建、停止或接管旧容器。 |
| Cloudflare / proxy | cloudflared 单元 active，服务参数匹配 `/etc/cloudflared/config.yml`。对两个主机执行 ingress rule：proxy.meadeo.com → `http://127.0.0.1:9527`（规则 0），mcp.meadeo.com → `http_status:404`（规则 1）。公网 proxy 的 /health 与 AWS 回环源站同路径均为 404。 | 以实际配置的路由顺序为基线。保留 proxy 原规则、域名与兜底。proxy 的 404 只提供比较基线，不能证明业务健康，正式切换前另取获授权的成功业务探针。 |
| 公网 MCP | 匿名 GET /health、/healthz、/mcp、/.well-known/oauth-authorization-server、/.well-known/oauth-protected-resource/mcp 全部返回 404。curl 的退出 0 仅表示收到了 HTTP 响应。 | 公网自有 MCP 未通过可用性验收。旧报告与仓库中 18778 → 18777 的严格 Host Caddy 配置只作历史参考。 |

## 候选部署、备份和回滚

修订 3 重查了 Mac 回环、AWS 监听和容器、Cloudflare 匹配及公网状态。18977/18978 均未发现监听，旧主容器继续发布 127.0.0.1:18777，proxy 仍匹配 9527，mcp 命中 404 兜底。公网 /mcp、OAuth 发现以及 proxy 的 /health 仍返回 404。每个观测的时间和退出码见[修订 3 证据](../reports/m0-revision-3.json)。

M1 在 Mac 使用[双 home 管理认证与验收命令链](M0-target-contract.md#m1-未来验收命令链)建立本地管理员，验证配置重启后回读。M2 才以该管理员签发单独的测试 grant 连接 /mcp；M3 正式模式禁用 bootstrap，后续管理调用使用对应实例的管理 audience。M11 只复用发行物，禁止把 Mac 的角色 home 或 bootstrap 凭据装入镜像、转交 AWS 或放入 ingress。M12 隔离恢复须保留 SQLite 的动态配置与撤销状态，凭据交接文件不进入发布物、公开备份或证据，禁止恢复过程自动重新签发。设备动作仍须经过 MCP，发布、备份、恢复使用冻结的管理入口。

1. M10 在 Mac 双进程上留存实际 wheel、SHA-256、版本、源码 SHA、协议锁和验收关联 ID。M11 把同一 wheel 安装到 AWS 隔离镜像，记录 image digest、内含 wheel 摘要和平台依赖。Mac 的自有服务名预留 `com.meadeo.self-agent`，Linux 使用 `meadeo-self-server.service`；均与旧服务分开。先用 SSH 转发或独立测试域完成闭环，M0 不创建这些目录、单元或域。
2. M11/M12 变更前再检查监听与有效配置。计划将当时的 `/etc/cloudflared/config.yml` 私下备份到 `/home/ubuntu/meadeo-self/backups/<change-id>/cloudflared.config.before.yml`，记录摘要、原属主/权限和服务使用的路径。候选文件放 `/home/ubuntu/meadeo-self/candidates/<change-id>/config.yml`；备份目录 0700、文件 0600。证据仅记录脱敏路由差异与摘要。M0 未创建备份或执行恢复。
3. 候选只在原 404 兜底之前插入 `mcp.meadeo.com` 到自有隔离 ingress，保持既有规则的内容与相对顺序。验证 candidate ingress 语法和两个 hostname 的匹配；测试实际 TLS 外部 origin、OAuth audience、MCP SSE/取消、AWS → Mac 权限隔离与事件恢复。M11 在隔离入口演练恢复上一候选，保留失败与回滚证据。已存在的 `scripts/backup-server.sh` 指向旧容器并会停服，不适用此路径。
4. M12 在新 `RESTORE_HOME` 离线恢复自有 SQLite 一致性备份与密钥引用，核验 integrity_check、设备/调用/事件及 access control。升级失败通过 M18 保留的旧发行物和兼容状态回滚；schema 不兼容则使用已实测的备份恢复，先对账未确认副作用。实际切流仅在下表依赖全部 Review 并提交、Mac/AWS 同一发行物验证以及业务探针成立后执行。
5. 切流时比较待替换配置与备份时摘要，漂移则停止。仅应用已 Review 的增量，随后验证公网真实 MCP → Mac、撤权拒绝、重连补拉和 proxy 业务探针。任何一项失败，使用本次变更前已校验的备份原子恢复原路径/权限；按实际生效方式重载，复核 proxy 与 fallback 匹配、源站及公网探针。保留所用备份 SHA 与结果。历史 `~/.cloudflared/nexus-config.pre-ingress-*.yml` 与当前有效路径不同。

## 20 项有向依赖

下表的前置条件取自原批次的 `dependsOnKeys`，行序为其 `sequentialOrder`。使用 Python `graphlib.TopologicalSorter` 检查无环，并逐边验证前置项在列序中严格靠前。共 20 个唯一节点、55 条直接依赖、唯一根 M0。Mac 优先通过 M10→M11、M11→M18→M19→M12 的验收条件落实，未修改批次输入或需求状态。

| 卡 | 直接前置 |
| --- | --- |
| M0 | — |
| M1 | M0 |
| M2 | M1 |
| M3 | M2 |
| M4 | M1, M3 |
| M7 | M3, M4 |
| M8 | M1, M4 |
| M5 | M2, M7, M8 |
| M6 | M2, M7, M8 |
| M13 | M5, M8 |
| M14 | M4, M8 |
| M9 | M6, M8, M14 |
| M15 | M5, M6, M7, M13 |
| M16 | M5, M6, M8, M13, M14 |
| M17 | M8, M14, M16 |
| M10 | M2, M3, M5, M6, M9, M13, M14, M15, M16 |
| M11 | M10, M17 |
| M18 | M11, M17 |
| M19 | M11, M18 |
| M12 | M10, M11, M15, M17, M18, M19 |

M0 执行交付物为契约、版本锁与观测证据。再次独立 Review 须按修订 3 核对 M1-a1 至 a5 与四组验收命令的对应关系、凭据私有交接及失效、非默认值重启回读、管理与设备动作边界。同时沿用已确认的基线、SDK 探针和 Mac 优先架构，核对本轮路由与 DAG。只有 Review 通过且产生真实提交凭证，需求管理流程才可派发 M1。
