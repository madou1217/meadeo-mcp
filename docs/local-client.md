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
- **工具**：列出当前账号可用的 MCP 工具并支持名称/描述搜索；工具名称与描述由 `client/public/tool-i18n.mjs` 按当前界面语言本地化（中/英/俄/哈四语言），每个参数也带服务端下发的英文 JSON Schema 描述。
- **调用**：展示当前账号的 MCP 工具调用日志（时间、本地化工具名、状态、耗时、脱敏参数预览），点击任意记录展开调用 ID、工作区、请求 ID、参数、结果与事件时间线；数据来自服务端 `GET /api/v1/me/calls`，仅返回本人可见的调用且结果按权限投影脱敏。
- **账户**：账号资料、issuer / MCP 端点、Client ID、scope 与令牌到期时间。

## 前端版本、更新日志与新版本感知

### 版本组成与更新日志数据源

`client/public/version.json` 是前端版本与发布说明的唯一数据源：

- `version`：语义版本号（如 `1.0.1`）；
- `date`：发布日期（YYYY-MM-DD）；
- `notes`：本版本更新条目，类型为 `feat`（新增）/ `improve`（优化）/ `fix`（修复）；
- `history`：历史版本数组（每项含 `version/date/notes`），最多随接口返回 20 个版本；
- 可选 `build`：默认按全部静态资源 + `version.json` 的内容哈希自动计算 10 位短哈希；也可显式指定 git short SHA。

完整版本标识为 `<version>+<build>`（如 `1.0.1+a1b2c3d4e5`）。即使只改静态文件忘记改 `version`，`build` 变化也会触发客户端更新提示。

### 版本与更新日志查看入口

- **侧边栏底部版本胶囊**：显示版本号、短 build、最新/可更新状态；点击打开「版本与更新日志」弹窗（不再直接刷新页面）。
- **概览页底部版本行**：点击打开弹窗（移动端同样可用）。
- **账户 → 连接信息 → 前端版本面板**：提供「日志」按钮打开弹窗，以及「检查更新 / 立即更新」按钮（窄屏下自动分行、按钮等宽对齐）。
- **新版本提醒卡片**：「更新日志」按钮可先打开弹窗阅读新版本条目再决定是否更新；卡片内另有「稍后」「立即更新」。
- 登录页底部展示当前前端版本号。

弹窗排版约定：
- 顶部固定标题、当前运行/线上最新摘要条；中部按版本分组扁平排列（版本号 + 单一状态徽标「当前版本」或「最新」+ 右侧日期，下接「分类胶囊 + 正文」对齐列表，细分隔线分隔，不做卡片套卡片或色块堆砌）；底部固定构建号与操作按钮；
- 内容超出时仅中间列表滚动；弹窗层级高于新版本提醒卡片，Esc 或点击遮罩关闭。

### 线上感知与更新机制（前端零定时轮询）

- 服务端通过 `fs.watch`（150ms 防抖）+ 每 15s 本地文件 stat 兜底监测 `client/public/`；版本标识变化时通过已有 SSE `/api/events` 向所有连接推送 `event: version`（含完整 `releases` 更新日志），SSE 建立连接时也会先下发一次当前版本；
- 接口 `GET /api/version`、`/api/session` 的 `frontend` 字段以及 `index.html` 的 `<meta name="meadeo-frontend">` 同步提供版本信息；
- 浏览器端在 SSE 推送、SSE 重连成功、窗口聚焦、标签页可见（3s 节流）时核对版本，不使用 `setInterval` 拉接口；
- 更新体验：可见页弹出规整的双行「新版本已发布」卡片（含更新内容条数提示与「更新日志」入口），不自动打断当前操作；后台不可见标签页（或待更新时切到后台）自动静默刷新；跳转采用 `location.replace('/?_v=' + build)` 并自动清理参数，`sessionStorage` 防重复刷新。

### 灰度通道底座（Stable / Canary）

客户端服务端支持在同一进程内按浏览器/账号把请求分到「稳定通道」与「灰度通道」，无需双实例，不影响 OAuth 登录状态：

- **目录与配置**：
  - 环境变量 `MEADEO_CLIENT_STABLE_DIR` 指定稳定通道 `public` 目录（默认仍是 `client/public`）；
  - 环境变量 `MEADEO_CLIENT_CANARY_DIR` 指定灰度通道 `public` 目录（不设置或目录缺少 `index.html/app.js/version.json` 时自动只走稳定通道）；
  - 数据目录下 `canary.json` 为灰度配置（热加载，修改后无需重启进程）：
    - `percent`（0–100）：按用户 `sub`（或会话 `sid`）做 SHA-256 哈希分桶的比例；
    - `subjects`（字符串数组）：直接进入灰度的账号 subject 白名单；
    - `paused`（布尔）：为 `true` 时强制所有人走稳定通道（覆盖一切手动 Cookie 与白名单），并立即通过 SSE 通知灰度中的浏览器切回稳定版本。
- **线上 systemd 配置方式**：在 `/etc/systemd/system/com.meadeo.prod.client.service.d/10-canary-dirs.conf` 写入 drop-in（无需改动原 unit），然后执行 `sudo systemctl daemon-reload && sudo systemctl restart com.meadeo.prod.client`：

```ini
[Service]
Environment=MEADEO_CLIENT_STABLE_DIR=/home/ubuntu/.local/share/meadeo-prod/client/channels/stable/public
Environment=MEADEO_CLIENT_CANARY_DIR=/home/ubuntu/.local/share/meadeo-prod/client/channels/canary/public
```

- **分组优先级**：手动 Cookie（`meadeo_fe_variant=stable|canary`，或 `POST /api/variant` 传 `{ "variant": "canary|stable|auto" }`）之外，`paused` 优先短路一切灰度；随后是显式 Cookie `canary` > 白名单 `subjects` > 哈希分桶 `percent`；Cookie `stable` 始终回到稳定通道。未登录请求默认走稳定通道（显式手动 Cookie 除外）。同一用户哈希固定，HTML/JS/CSS 请求稳定命中同一目录。
- **版本隔离与精准 SSE**：两个目录各自独立计算内容哈希与更新日志；`/api/version`、`/api/session` 和 SSE `version` 事件均只下发当前客户端所属通道的版本（响应带 `X-Meadeo-Channel` 头，`index.html` 写入 `<meta name="meadeo-channel">`）。某通道发布新版本、调整比例、加入白名单或暂停灰度时，只有受影响连接的 SSE 会收到推送。
- **界面入口**：灰度用户在侧栏版本胶囊和账户「前端版本」面板看到「灰度」标识；「版本与更新日志」弹窗内有一行「发布通道」栏，可手动「加入灰度」「退出灰度」或对已手动指定的选择点「重置」恢复自动分组（切换成功后会重新加载页面以加载对应通道静态文件）。

### 发布步骤

1. 更新 `client/public/version.json`：修改 `version/date/notes`，并把上一版本移到 `history` 顶部。
2. 同步到服务端 `client/public/`：
   - **仅前端静态资源 / version.json 变更**：无需重启 `server.mjs`，服务端自动检测并通过 SSE 推送新版本（如纯静态资源热更新）；
   - **`server.mjs` 自身变更**：重启 `com.meadeo.prod.client.service`，浏览器 SSE 自动重连后立即收到当前版本并核对。

## 多语言（标准 i18n）与全局字体

### 多语言（i18n）

- **标准运行时与词典**：`client/public/i18n.mjs`（零依赖纯函数模块，服务端与浏览器共用）+ 四套词典 `client/public/locales/zh-CN.mjs`、`en-US.mjs`、`ru-RU.mjs`、`kk-KZ.mjs`。遵循 BCP 47 语言标签、RFC 9110 `Accept-Language` 权重（q 值）协商；复数、数字、日期分别使用原生 ECMA-402 `Intl.PluralRules`、`Intl.NumberFormat`、`Intl.DateTimeFormat`；消息支持 ICU MessageFormat 语法的 `{name}` 插值和 `{count, plural, ...}`；缺失词条自动回退到另一语言。
- **语言识别优先级**：`?lang=zh-CN|en-US|ru-RU|kk-KZ`（也接受 `ru` / `kk` 等短标签）URL 参数（进入后自动写入偏好并清理参数） > 本机 `localStorage.meadeo_locale` > Cookie `meadeo_locale`（服务端据此输出 `<html lang>` 和 `<meta name="meadeo-locale">`） > `Accept-Language` / `navigator.language`（`zh*`→`zh-CN`，`en*`→`en-US`，`ru*`→`ru-RU`，`kk*`→`kk-KZ`，其他语言回退英文）。
- **切换入口与体验**：
  - 登录后顶部栏的地球图标下拉菜单（所有页面与移动端可用，列出 简体中文 / English / Русский / Қазақша）；
  - 登录页右上角的语言下拉胶囊（同一四语言菜单）。
  - 切换语言**不刷新页面**，即时原位更新导航、标题、卡片、按钮、版本弹窗与 `document.title`；同时写入 `localStorage` 并调用 `POST /api/locale` 保存 Cookie（下次打开或 SSR 首屏直接命中所选语言）。
- **文件预览与工作区兜底文案**：`preview-core.mjs`、`workspace-core.mjs` 支持可选语言参数（默认仍为中文以保持原接口兼容）。
- **多语更新日志**：`version.json` 的 `notes` 项支持 `{ "type": "feat", "text": "中文说明", "en": "English note", "ru": "…", "kk": "…" }`；界面为 `ru-RU` / `kk-KZ` 时优先展示对应语种否则回退 `en` / `text`。
- **工具描述本地化**：`client/public/tool-i18n.mjs` 为 25 个内置 MCP 工具提供四语言标题与描述；工具搜索同时匹配协议名与本地化描述，未知/第三方工具回退服务端英文 `description`。

### 全局自托管字体（Inter + JetBrains Mono）

- **自托管、不走外部 CDN**：字体位于 `client/public/fonts/`（Inter Variable 与 JetBrains Mono Variable 的 latin / latin-ext woff2 子集，SIL Open Font License 1.1，附带 `LICENSE-Inter.txt` 与 `LICENSE-JetBrainsMono.txt`）。
  - 不依赖 Google Fonts 等外部服务，国内访问稳定、不泄露访问元数据，天然符合 CSP `default-src 'self'`；
  - `unicode-range` 按需加载（latin 合计约 88KB，仅当页面出现扩展拉丁字符时才拉取 latin-ext）+ `<link rel="preload">` + `font-display: swap`，避免字体闪烁与排版跳动；
  - woff2 响应带 `Cache-Control: public, max-age=31536000, immutable`。
- **统一字体变量**：`--font-sans`（Inter Variable + PingFang SC / Microsoft YaHei UI / Noto Sans CJK 等系统中文）与 `--font-mono`（JetBrains Mono Variable）应用到正文、所有按钮/输入框/下拉框、路径、ID、版本号与代码预览；启用 `tabular-nums` 等宽数字避免实时计数抖动，连续字重 100–900 避免系统字体伪粗体。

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
