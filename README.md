# Meadeo MCP · 自研本机版

这里交付的是 **Meadeo 服务端、Mac 设备端、授权客户端和管理工具**。服务端接收 MCP 请求，按授权主体和工作区派发给主动连接的 Mac 设备端。设备端不需要入站监听。两端来自同一个 Python 安装包，不需要第三方设备代理、旧网关或旧账号。标准协议库与独立的 OAuth 授权服务仍使用开源依赖。

这是本机候选，不是 ChatGPT 已接入的声明。没有预置公网地址。不要将回环地址填到远程客户端，也不要把既有域名、旧登录页或 `401` 当作服务身份的证明。

## 安装与识别

以下只安装本机候选 `0.2.0a3`。先从可信交付人取得同一批 wheel、sdist、独立的摘要清单、两份锁所需的 wheel 介质；核对两份归档的文件名、大小和 SHA-256。仅版本号相同不能说明来自同一批。自研 CLI、服务和设备端由 wheel 提供；标准 MCP SDK `2.3.0`、WebSocket 库 `websockets 17.4` 和授权服务的 `oidc-provider 9.16.0` 是独立开源依赖，不是自研组件。

在源码目录**之外**操作。设置 `DIST_DIR`、`WHEELHOUSE` 为已核对的本地介质绝对路径，`PRIVATE_PARENT` 为当前用户独占的可信 Mac 本地目录（祖先不可被组或其他用户写入，不经过符号链接）。使用 CPython 3.13.18 和 uv 0.12.7；以下任一步失败即停止。只从 sdist 取两份锁、七个 issuer 部署文件和五个插件文件，不解出 Python 包、不在源码根目录启动命令。

```sh
set -eu
umask 077
: "${DIST_DIR:?set release directory}" "${WHEELHOUSE:?set local wheel directory}" "${PRIVATE_PARENT:?set private parent}"
RUN_DIR="$(mktemp -d "$PRIVATE_PARENT/meadeo.XXXXXXXX")"
cd "$RUN_DIR"
REL=meadeo_mcp-0.2.0a3
export RUN_DIR ENV_DIR="$RUN_DIR/venv" ISSUER_DIR="$RUN_DIR/$REL/deploy/m3-issuer"
export PLUGIN_DIR="$RUN_DIR/$REL/deploy/chatgpt"
unset PYTHONPATH PYTHONHOME
for item in locks/m0/sdk.txt locks/m4/websockets.txt deploy/m3-issuer/issuer.mjs \
    deploy/m3-issuer/direct-tls.mjs deploy/m3-issuer/registration.mjs deploy/m3-issuer/accounts.mjs deploy/m3-issuer/federation.mjs \
    deploy/m3-issuer/storage.py deploy/m3-issuer/provision.py \
    deploy/m3-issuer/package.json deploy/m3-issuer/package-lock.json deploy/chatgpt/README.md \
    deploy/chatgpt/package_plugin.py deploy/chatgpt/plugin.json deploy/chatgpt/assets/meadeo.png \
    deploy/chatgpt/skills/meadeo-devices/SKILL.md; do
  tar -xzf "$DIST_DIR/$REL.tar.gz" "$REL/$item"
done
uv --offline --no-config --no-cache venv --python python3.13 "$ENV_DIR"
. "$ENV_DIR/bin/activate"
uv --offline --no-config --no-cache pip install --python "$ENV_DIR/bin/python" --no-index \
  --find-links "$WHEELHOUSE" --only-binary :all: --require-hashes \
  -r "$REL/locks/m0/sdk.txt" -r "$REL/locks/m4/websockets.txt"
uv --offline --no-config --no-cache pip install --python "$ENV_DIR/bin/python" --no-index --no-deps \
  "$DIST_DIR/$REL-py3-none-any.whl"
uv --offline --no-config --no-cache pip check --python "$ENV_DIR/bin/python"
meadeo-mcp build-info
```

记录并在后续终端复用 `RUN_DIR`、`ENV_DIR`、`ISSUER_DIR`，进入同一个 `RUN_DIR` 并激活同一个环境，不另建环境。`build-info` 是 Python 源码摘要，不是归档摘要。

1. 按[本机授权说明](docs/M3-oauth.md)创建专用角色目录、配置两个回环端口、初始化 issuer 并执行 `server migrate`，再分别启动 issuer 和 `server serve`。授权服务需要 Node.js，部署文件来自上面同版 sdist，不在 wheel 中。不要复用其他项目或账号的数据目录。
2. 用部署时**独立确认**的地址执行 `meadeo-mcp doctor --url http://127.0.0.1:18977 --issuer http://127.0.0.1:18979`。命令不读令牌，只比对本地 Python 构建、就绪状态、存储版本、MCP 资源、issuer 和 S256 发现信息。它不能证明授权成功或设备在线。
3. 按[首登用途表](docs/M3-oauth.md#首次登录先选用途再授权一次)为本次全部操作选最小权限，每个所需角色在独立 home 中只登录一次。对于具备设备或文件权限的用户，`meadeo-mcp --home "$CLIENT_HOME" rpc --url "$MCP_BASE" --method tools/list` 显示当前授权可见的工具。
4. 按[设备配对说明](docs/M4-agent.md)签发一次性配对文件，执行 `agent pair` 和 `agent run`。经 `list_devices` 选定设备，用 `get_device_info` 核对目标。只对显式登记、已确认且授予相应权限的工作区操作。复用首登选定的文件权限，不在登记工作区时再登录。

搜索需要设备上安装 `rg`。用 `start_search` 开始，按 `hasMore` 和 `nextCursor` 调用 `get_more_search_results`，以 `searchState` 和 `reason` 判断结果，或用 `stop_search` 取消。终态页保留 120 秒。

## 连接客户端

公网/远程 AI 客户端接入（ChatGPT、Gemini、Claude、Perplexity、Kimi、Codex/Claude Code 等）的标准步骤、端点与故障排查见[连接 AI 客户端](docs/connecting-ai-clients.md)。

Windows 设备端当前通过 WSL2 Linux 运行，一键安装脚本与说明见[Windows 设备接入（WSL2）](docs/windows-device.md)。

账号体系与外部登录（Google / GitHub / Linux.do / Telegram 及自定义 OIDC/OAuth2）见[账号与外部登录](docs/accounts-and-federation.md)。

本机图形客户端（OAuth 登录 + 设备 / 工作区 / 文件 / 工具界面）见[本机客户端](docs/local-client.md)，启动：`./client/start.sh`（默认 http://127.0.0.1:9610）。

启用 OAuth 的独立回环实例可处理 `2025-03-26` 和 `2025-11-25` 握手，原生 CLI 使用 `2026-07-28`。不同版本使用各自的请求格式。协议不匹配应停止排查，不通过改头重试或降级。默认只启动本机原生授权；如需核对受控预登记的客户端，见[授权部署](docs/M3-oauth.md#受控预登记)和[只读插件](deploy/chatgpt/README.md)。不要把已启动的本机实例暴露到公网。

## 交付边界

设备、登录和工作区权限不能替代同账号多对话隔离。本版本不提供远程终端，不作为多会话并发写入、公网握手或公开插件的验收依据。正式接入还要验证受信会话、HTTPS 授权回调、目标用户的原生工具调用和撤权。[安全边界](SECURITY.md)
