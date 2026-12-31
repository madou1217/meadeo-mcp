# M3 本机 OAuth 授权

Meadeo 使用受保护资源元数据发布 MCP resource，以 OIDC discovery 定位自托管 issuer。MCP 和管理入口先在本地拒绝设备凭据与配对授权，再对 OAuth bearer 执行已认证的 introspection。随仓库提供的本机部署使用 oidc-provider 9.16.0，issuer 与 Meadeo 是两个独立的回环进程。协议入口、授权码、刷新令牌和撤销由标准 issuer 实现。[oidc-provider](https://github.com/panva/node-oidc-provider) · [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) · [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)

## 启动一个新实例

在仓库根目录先按[自有服务环境安装](M4-agent.md)创建并激活 CPython 3.13 环境，同时安装 SDK 和 WebSocket 两份锁。issuer 需要 Node.js 24 或更高的 LTS。本次验收的实际版本记在报告中。以下示例选择两个空闲回环端口，并在工作区创建新的私有目录。

```sh
umask 077
RUN_DIR="$(mktemp -d "$PWD/runtime/m3-local.XXXXXXXX")"
export SERVER_HOME="$RUN_DIR/server" ISSUER_HOME="$RUN_DIR/issuer"
export CLIENT_HOME="$RUN_DIR/client" ADMIN_HOME="$RUN_DIR/admin"
export MCP_BASE=http://127.0.0.1:18977
mkdir "$SERVER_HOME"
cat > "$SERVER_HOME/server.json" <<'JSON'
{
  "schemaVersion": 1,
  "host": "127.0.0.1",
  "port": 18977,
  "externalOrigin": "http://127.0.0.1:18977",
  "issuer": "http://127.0.0.1:18979",
  "resource": "http://127.0.0.1:18977/mcp",
  "adminAudience": "http://127.0.0.1:18977/api/v1"
}
JSON
mkdir -p runtime/m3-deps
cp deploy/m3-issuer/package*.json deploy/m3-issuer/issuer.mjs deploy/m3-issuer/direct-tls.mjs deploy/m3-issuer/registration.mjs deploy/m3-issuer/accounts.mjs deploy/m3-issuer/federation.mjs deploy/m3-issuer/storage.py runtime/m3-deps/
npm ci --prefix runtime/m3-deps --ignore-scripts --omit=dev
python3 deploy/m3-issuer/provision.py --issuer-home "$ISSUER_HOME" --server-home "$SERVER_HOME"
python3 -m meadeo_mcp --home "$SERVER_HOME" server migrate
```

`provision.py` 分别提示设置本机 issuer 的两个测试账户 `member` 和 `admin` 的密码。issuer 以独立 UUID 标识主体，分别保存加盐 scrypt 密码摘要与客户端授权策略。机密 introspection 客户端的资料写入服务的 `private/introspection.json`。issuer 的配置、签名密钥、授权与会话存储在自己的私有目录中。

在两个终端分别激活同一 Python 环境，沿用上面的环境变量。先启动 issuer，使资源端可以在启动时验证 discovery 中的 issuer 并取得 introspection 端点。

```sh
node runtime/m3-deps/issuer.mjs "$ISSUER_HOME/issuer-v1.json"
```

```sh
python3 -m meadeo_mcp --home "$SERVER_HOME" server serve
```

升级原 M1/M2 实例时，先停止该实例，保留原 server home、配置及数据库。在原 `server.json` 指定 issuer 及两类 audience，执行相同的 provision 和 migrate。迁移在事务中保留实例 ID、动态配置并永久撤销库中的 bootstrap 身份。新建正式实例直接初始化为禁用 bootstrap。旧交接文件如仍在磁盘，正式服务拒绝其使用和导入。M2 签发入口亦关闭。

## 修订 2 的 issuer 存储条件

入口仍为 `node issuer.mjs CONFIG`。Node 在读取配置或打开 SQLite 前调用同目录的 `storage.py`。在 Mac 本地文件系统上，检查程序从根目录逐级以目录描述符打开真实目录，拒绝符号链接、所有者不是 root 或当前有效用户的祖先，以及组或其他用户可写的祖先。issuer 目录须由当前用户拥有，权限为 0700。Darwin 扩展 ACL 逐项检查，拒绝 allow 条目（含可继承条目），允许系统默认的 deny 条目。

配置文件、issuer.sqlite3 和已存在的 -journal、-wal、-shm 必须是当前用户拥有的 0600 普通文件，且硬链接数为 1。缺失的数据库仅在完成检查、确认没有孤立的 sidecar 后排他创建。配置和数据库在交给使用方时复核设备号与 inode。Node 持有 issuer 目录的排他锁直至 SQLite 关闭，涵盖恢复、写入与关停。SQLite 在 0077 umask 和私有目录内管理合法日志的创建、回放和清理。中断后的事务保留由 SQLite 决定。[SQLite 日志与临时文件](https://sqlite.org/tempfiles.html)

部署须使用可信的本地文件系统及运行账号。root 和同一 UID 的其他程序能够访问该账号的私有状态；目录锁用于协调遵守该锁的进程。Linux 新建、升级和启动复用签发器的逐级检查；从 `/` 到角色目录的每级可见目录，以及配置、信任文件和已有数据库相关文件，均按打开的 FD 核对。使用本进程 `fdinfo` 的 `mnt_id` 匹配 `mountinfo`，仅接受本地 tmpfs、ext4 或 XFS；存在 access/default ACL、无法查询 POSIX ACL、关闭 ACL 或挂载类型未知均拒绝。仅将角色目录挂在私有 tmpfs 上不能使 overlay 根合规。独立部署仍须同时分发 `storage.py` 和 Node 入口。此准入不提供 OS 沙箱，也不保护免受 root、同 UID 或恶意挂载管理者影响。其他平台无法建立等价检查时拒绝启动。历史 Mac 验收含拒绝不安全权限、链接和 ACL 的隔离进程，以及热回滚日志和未检查点 WAL 的实际恢复。其他 UID 文件的所有者检查在代码中执行，普通账号的本轮验收没有创建其他 UID 拥有的样本。

## issuer 输出与错误契约

`issuer.mjs` 为锁定的 oidc-provider 9.16.0 显式提供 TTL、`clientBasedCORS`、`renderError` 与 `rpInitiatedLogout` 渲染回调，保持锁定版本的期限、状态码、响应头、内容协商、重定向和拒绝语义；资源专属 `accessTokenTTL` 仍优先于 `ttl.AccessToken`。正常启动、登录、同意、刷新、撤销与登出流程的 issuer `stdout` 必须为空。

`stderr` 仅允许明确设计的单行 JSON 事件 `{"event":"interaction.refused","phase":"..."}`，用于自定义交互校验拒绝。交互响应沿用锁定版本的 `Cache-Control: no-store`；已知 OAuth/OIDC 协议错误按原协议状态码、响应体与内容协商返回（HTML 错误页或 JSON），不转记为交互拒绝。意外存储、编程或运行异常必须保持失败并以服务端错误或断开连接结束，不得转为成功或普通拒绝。未知、额外或重复输出均使业务流程失败，不设日志白名单。

## 登录与调用

在已激活的 Python 环境下运行。登录会打开浏览器并要求认证和同意，回调使用临时的本机端口。MCP 用户使用 member，管理操作使用 admin。两个角色使用分开的 home。

```sh
python3 -m meadeo_mcp --home "$CLIENT_HOME" auth login --url "$MCP_BASE"
python3 -m meadeo_mcp --home "$CLIENT_HOME" auth status --url "$MCP_BASE"
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/list
python3 -m meadeo_mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/call --params-json '{"name":"server_info","arguments":{}}'
python3 -m meadeo_mcp --home "$ADMIN_HOME" auth login --admin --url "$MCP_BASE"
python3 -m meadeo_mcp --home "$ADMIN_HOME" ctl --url "$MCP_BASE" config get logLevel
python3 -m meadeo_mcp --home "$CLIENT_HOME" auth refresh --url "$MCP_BASE"
python3 -m meadeo_mcp --home "$CLIENT_HOME" auth revoke --url "$MCP_BASE"
```

`auth status` 显示上次保存在本地的 scope、主体摘要、有效期和本地撤销标记。issuer 的实时撤销状态由资源端逐请求查询。rpc 和 ctl 使用当前 access token。刷新与重新登录需要显式命令。角色 home 绑定 issuer、client ID、resource 和已验证的 ID Token 主体，拒绝覆盖为不同身份。目录权限为 0700，文件为 0600。设备运行凭据的正式签发与交叉验收归 M4。

## 资源与授权策略

| 接口 | resource / audience | 必需 scope |
| --- | --- | --- |
| MCP 的发现、tools/list 与 server_info | 实际配置的 externalOrigin 加 /mcp | devices:read |
| 管理 API | 独立配置的 adminAudience，默认 externalOrigin 加 /api/v1 | admin:manage |

匿名 MCP 请求的 401 Bearer challenge 指向本实例的 `/.well-known/oauth-protected-resource/mcp`。客户端校验资源 URL 和元数据位置，再从 issuer discovery 读取授权、换码、刷新与撤销所用端点。此部署将端点限制在 issuer 的 origin，并使用 RS256 验证 ID Token 的签名、issuer、audience、有效期与登录 nonce。两类访问令牌均须通过已认证的 introspection，响应须声明 active、匹配 issuer、绑定单一目标 audience、有效期、Bearer 类型、主体与所需 scope。授权后的请求携带 issuer 与主体，供后续所有权检查使用。无效身份返回 401，缺 scope 或非法 Origin 返回 403，后端不可用或验证配置错误使受保护请求失败。本机部署仅绑定回环。

## 复验

下列命令安装包含 Playwright 的验收依赖。完整验收在指定 Mac 执行账号上创建新目录，使用独立无头 Chrome 会话完成真实登录、同意与回调。默认浏览器程序是系统 Google Chrome，可用 `M3_CHROME` 选择另一已安装的 Chromium 可执行文件。受控反例使用独立测试主体和额外注册的客户端。在单独测试配置中使用替代 resource、缩短的有效期和附加 scope。正式 member 与 admin 的资格映射保持原样，最终 CLI 验收重新加载 provision.py 生成的正式配置。

```sh
npm ci --prefix runtime/m3-deps --ignore-scripts --include=dev
python3 scripts/accept_m3.py --stage 4 --report reports/m3-acceptance-r2.json
```

报告包含实际 CLI 参数和退出码、匿名 challenge、服务进程和构建、请求关联号、各对照的 HTTP 状态及工具执行次数。MCP 撤销对照保留原客户端文件，并在自然到期前重试。私密运行目录在 Git 忽略的 runtime 下。[修订 2 验收记录](../reports/m3-acceptance-r2.json) · [保留的修订 1 记录（候选已被拒绝）](../reports/m3-acceptance.json)
