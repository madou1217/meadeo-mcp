# Meadeo Remote 客户端

Meadeo Remote 的图形客户端：通过 OAuth 2.1 + PKCE 登录 Meadeo issuer，登录后可查看在线设备、工作区、工作区文件与 MCP 工具。同一套代码既部署在线上，也可以在本机运行。

- **在线版**：<https://client.mcp.meadeo.com>（部署在云服务器，由 Caddy 终止 TLS 并反向代理到本服务）
- **本机版**：`http://127.0.0.1:9610`

## 本机启动

零依赖，只需要 Node.js：

```bash
cd meadeo-mcp
./client/start.sh
# 打开 http://127.0.0.1:9610
```

默认监听 `127.0.0.1:9610`（避免与本机其他服务常用的 9527/9528 冲突），会话与动态注册信息保存在 `~/.meadeo-client/`（0600）。

环境变量：

- `MEADEO_CLIENT_PORT`：监听端口，默认 `9610`
- `MEADEO_CLIENT_HOST`：监听地址，默认 `127.0.0.1`
- `MEADEO_CLIENT_HOME`：数据目录，默认 `~/.meadeo-client`
- `MEADEO_ISSUER`：issuer 地址，默认 `https://issuer.mcp.meadeo.com`
- `MEADEO_MCP_URL`：MCP 端点，默认 `https://mcp.meadeo.com/mcp`

## 登录

点击「使用 Meadeo 账号登录」→ 跳转 issuer 登录页（Google / GitHub / Linux.do / Telegram 或自定义账号）→ 同意授权 → 回调 → 保存令牌并进入客户端。

- 首次启动自动向 issuer 的 `/reg` 动态注册公共客户端（无 client secret；本机回调为 `http://127.0.0.1:9610/callback`，线上部署为 `https://client.mcp.meadeo.com/callback`）。
- access token 过期前自动使用 refresh token 续期（轮换后的 refresh token 会写回会话存储，并发刷新会合并）。
- 账户页可查看身份、端点、Client ID 与权限范围；支持重新登录与退出登录（清除当前浏览器会话）。
- 会话按浏览器隔离：随机 sid 存在 `sessions.json`（0600），浏览器通过 HttpOnly、SameSite=Lax Cookie 标识；HTTPS 部署自动加 Secure。本机 `127.0.0.1` 访问且只有一个会话时会自动沿用，便于重启后保持登录。

## 远程部署（EC2）

当前生产部署：`https://client.mcp.meadeo.com`（systemd `com.meadeo.prod.client.service`，监听 `127.0.0.1:9610`，由 Caddy 终止 TLS 并反代）。

远程环境变量：

```bash
MEADEO_CLIENT_PUBLIC_ORIGIN=https://client.mcp.meadeo.com
MEADEO_CLIENT_REDIRECT=https://client.mcp.meadeo.com/callback
MEADEO_CLIENT_HOME=/home/ubuntu/.local/share/meadeo-prod/roles/client
```

远程模式下未登录请求只返回登录页与 `authenticated:false`，`/api/mcp` 返回 401；每个浏览器都必须通过 issuer 登录后才能读取设备、工作区与文件。

## 功能

- **概览**：问候语、在线设备 / 工作区 / 工具数量、设备与工作区卡片、快速入口。
- **设备**：设备在线状态、epoch、设备 ID 复制、事件上报能力。
- **工作区**：工作区路径、权限、root 确认状态、更新时间；每张卡片提供「浏览文件」直接进入该工作区的文件根目录。
- **文件**：顶部显示当前已授权工作区的名称与绝对路径（明确标识「已授权工作区」，不再显示含义模糊的“根目录”），多工作区时可通过下拉框切换并跳到对应工作区根目录；面包屑根节点显示工作区名称。列表支持 `list_directory` 浏览，`read_file` 分段预览文本文件（行号、自动换行、放大/还原预览、Esc 还原、进度条与按需加载更多、≤ 256 KB 可一键全部加载、单文件上限 1 MB、复制已加载内容）。
- **工具**：列出当前账号可用的 MCP 工具并支持名称/描述搜索。
- **账户**：账号资料、issuer / MCP 端点、Client ID、scope 与令牌到期时间。

## 前端版本与新版本感知

客户端前端版本由 `client/public/version.json`（语义版本，如 `1.0.0`）和静态资源内容哈希（10 位 `build`）共同组成，完整标识形如 `1.0.0+a1b2c3d4e5`。即使只改了 `app.js` 或 `styles.css` 而忘记修改 `version.json`，`build` 哈希也会变化，客户端依然能感知到新版本。

版本号展示位置：
- 桌面侧边栏底部版本胶囊（版本号、短 build、最新/可更新状态，点击可检查更新或立即更新）；
- 概览页底部版本行（移动端同样可见）；
- 「账户 → 连接信息」中的「前端版本」面板（含完整版本复制、「检查更新 / 立即更新」按钮）；
- 登录页底部。

发布新版本后已打开页面的感知机制（前端零定时轮询）：
- 服务端通过 `fs.watch`（150ms 防抖）+ 每 15s 本地文件 stat 兜底（仅读本地磁盘，不发外部请求）监测 `client/public/` 下全部静态资源与 `version.json`；
- 发现版本标识变化时，立即通过已有 SSE `/api/events` 向所有已连接浏览器推送 `event: version`；SSE 每次（重）连建立时也会先下发一次当前版本；
- 同时提供公开 `GET /api/version`（返回 `{ ok: true, frontend: { version, build, full, label, releasedAt } }`），并在 `/api/session` 中附带 `frontend` 字段，在 `index.html` 的 `<meta name="meadeo-frontend">` 中写入页面加载时的真实版本；
- 浏览器端在 SSE 推送、SSE 重连成功、窗口重新聚焦、标签页重新可见（3s 节流）时核对版本，不做 `setInterval` API 轮询。

客户端感知到新版本后的体验：
- **当前标签页可见**：右下角（移动端在底部导航上方）弹出圆角「新版本已发布」浮层，展示「当前版本 → 新版本」，提供「立即更新」和「稍后」；同时侧栏版本胶囊与账户面板切换为「可更新 / 新版本」高亮态，稍后也可随时点击更新，不遮挡正在进行的预览与操作；
- **标签页在后台（不可见）或更新待处理时切到后台**：自动静默刷新到新版本（使用 `sessionStorage` 记录已更新目标版本防止循环刷新），切回来时直接就是新版；
- 更新跳转使用 `location.replace('/?_v=' + build)` 并配合静态资源 `Cache-Control: no-store` 确保拿到最新文件，进入后自动清理 URL 上的 `_v` 参数。

发布步骤：
1. 修改 `client/public/version.json` 中的 `version`（如 `1.0.0` → `1.0.1`；`build` 默认自动计算，也可显式指定如 git short SHA）。只改静态文件不改 `version` 也会因 build 变化而被识别。
2. 把 `client/public/` 下更新的文件同步到服务端 `client/public/`：
   - **仅静态资源 / version.json 变更**：无需重启 `server.mjs`，也不会断开设备 SSE；服务端数秒内（通常 150ms 内）检测到文件变化并主动推送 `version` 事件。
   - **`server.mjs` 自身变更**：同步后重启客户端服务（线上为 `sudo systemctl restart com.meadeo.prod.client.service`），SSE 重连时会立即完成版本核对。

## 安全说明

- 所有 MCP 调用由服务端携带 Bearer token 转发，浏览器端不接触令牌。
- 会话存储权限为 0600；退出登录会删除当前会话并从存储移除；HTTPS 部署 Cookie 带 Secure，未认证访问不会暴露任何设备或工作区数据。
- POST API 校验 Origin，仅接受来自客户端自身来源（本机地址或 `MEADEO_CLIENT_PUBLIC_ORIGIN`）的请求；HTML 响应带 CSP、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。

## 回归测试

大文件预览的分页与工作区选择逻辑分别在 `client/public/preview-core.mjs`、`client/public/workspace-core.mjs`，使用 Node 内置测试运行：

```bash
node --test tests/client-preview.test.mjs tests/workspace-core.test.mjs tests/client-icons.test.mjs
```

### 端到端浏览器测试（多工作区切换）

使用真实 Chrome/Edge（通过 CDP，无需安装额外依赖），在本地启动 fixture 服务与两个真实工作区目录，验证工作区卡片跳转、多工作区下拉切换、工作区作用域参数、面包屑回到工作区根目录、大文件预览加载与刷新后选择保留。Windows 上运行时会使用真实的 Windows 路径与文件。CI 在 ubuntu-latest 与 windows-latest 上持续运行该测试。

```bash
python3 tests/e2e_workspace_switch.py
python3 tests/e2e_workspace_switch.py --browser "C:/Program Files/Google/Chrome/Application/chrome.exe"
```
