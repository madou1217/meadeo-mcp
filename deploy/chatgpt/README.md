# Meadeo MCP · ChatGPT 插件候选

这是自研服务的只读设备连接插件，不是设备代理或网关。**当前只完成本机打包预览，未在 ChatGPT 安装或发布。** 仅使用 `server_info`、`list_devices`、`get_device_info`。它不能代替终端、文件操作或共享记忆检索。未确认的对话只能检查服务，不能访问设备。技能中的操作说明不是授权控制；可信对话、账号、项目和设备的绑定必须由服务端和设备端强制执行，未通过隔离验收不得接入用户数据。

## 预览

在装有对应自研 wheel 的独立 CPython 3.13 环境中运行。`python -I` 从安装环境加载代码，不从当前目录导入。两个模式都必须先完成[管理方受控预登记](../../docs/M3-oauth.md#受控预登记)，没有原生客户端回退。负责人从独立的部署记录取得实例、构建、服务源及独立 issuer 源（无路径和尾斜线），从同一部署的登记回执取得公开客户端 ID，使用管理方预先批准的精确回调。不从待验证服务响应中抄取预期值。

在私有操作进程中，用子进程的匿名标准输入管道交接。下面是调用方式；`deployment`、`registration`、`plugin_dir`、`installed_python` 和 `approved_callback` 是管理进程内已核准的对象或路径，不是要求设置的环境变量。`plugin_dir` 来自[安装步骤](../../README.md#安装与识别)。

```python
payload = {"instanceId": deployment.instance_id, "clientId": registration.public_id,
           "redirectUri": approved_callback}
subprocess.run([installed_python, "-IB", str(plugin_dir / "package_plugin.py"),
                "preview-local", "--origin", deployment.origin, "--issuer", deployment.issuer,
                "--build", deployment.build_sha],
               input=json.dumps(payload).encode("utf-8"), check=True)
```

使用标准库 `json`、`subprocess`。仅传这三个非空字符串字段；管理进程独占管道写端，须在 5 秒内发送不超过 4096 字节的单个 UTF-8 JSON 对象并关闭写端。不要将三项值写入参数、环境、命令替换、文件或日志，不接受终端、重定向文件或命名 FIFO。不要发送初始登记凭据、令牌或登录链接。输入错误即停止，不访问部署或组包。

`preview-local` 仅接受两个显式端口的 IPv4 回环源，回调只接受 `.invalid` 保留域名下的 HTTPS 规范路径，无转义、尾斜线、查询、片段或端口；不得修补错配值。预览核对服务身份、资源、issuer 和登记，只在内存生成并读回 ZIP，不执行登记、登录或设备操作，不产生可安装的远程包。

带预登记的核对会以新状态和 S256 向核准的授权端点匿名请求 `prompt=none`，只接受返回到精确回调、原状态及发行者一致的 `login_required`，不携带会话、不跟随重定向、不换令牌。`callbackVerified: true` 仅表示本次请求通过此核对，不表示真人已登录、授权成功、数据归属正确或隔离已完成。缺少任一确认时先检查登记是否属于当前 issuer 和资源，核对目标连接的实际回调及数据库，不重放旧授权链接。

## 正式接入前

1. 从已批准的源码和锁构建独立部署。发布负责人须核对域名、TLS、路由、同版运行的服务和设备端；在隔离入口验证自研的受控登记、精确回调、S256、撤权、真实客户端握手、最小权限及 20 路对话隔离。不能以 401、服务自报身份或发现文档代替这些步骤。
2. 在获准的部署上用上面的命令将模式改为 `candidate-https`，指定两个独立的 HTTPS 域名源和对应的真实构建、实例。只使用受信部署配置；打包命令会直接访问指定的地址，不是任意输入的网络探测工具。仍须由管理进程通过同一专用管道提供三项登记输入，回调仅接受 `https://chatgpt.com` 上精确登记的规范路径。要求 OIDC 发现、同源且不同的授权和令牌端点及上面的回调核对。使用预登记公开客户端（`provided`、`none`），只请求 `devices:read`，默认范围为空。插件不负责自动动态注册，不包含任何注册授权或客户端密钥。不在打包时登记，也不写入任何用户信息。若工具报错先核对真实部署，不改用匿名模式或其他服务。首次写入在当前私有输出目录生成 `meadeo-mcp-candidate-<sha256>.zip`；不覆盖旧文件。
3. ZIP 根目录是 `plugin.json`、生成的 `mcp.json`、`skills/meadeo-devices/SKILL.md` 和 `assets/meadeo.png`。更改清单、图标或技能需同时审查并更新打包器的 `INPUTS` 摘要。清单中的版本是插件版本，服务构建另行比对。不要把此源码目录直接上传或用作安装目录。
4. 目标工作区的自定义连接独立创建：获准后在 ChatGPT 插件页用 **Add custom MCP server → Create as a plugin**，填入已核实的服务源加 `/mcp`，使用 OAuth 和受控预登记的自定义公开客户端，按界面核准实际回调。用户本人重新授权，在新对话核对连接、工具和实际设备响应。若出现不匹配的授权页或工具，停止连接。自定义连接不会自动安装这里的技能。需要分发技能时另审 ZIP；个人连接、工作区发布与公共目录提交是不同动作。

[插件结构与 OAuth 字段](https://developers.openai.com/plugins/build/plugins) · [提交边界](https://developers.openai.com/plugins/deploy/submission)
