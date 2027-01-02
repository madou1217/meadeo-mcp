# MCP 工具架构与扩展指南

Meadeo MCP 的工具由**自描述的声明对象**构成，由抽象基类 + 注册表统一驱动所有派生视图，不再以分散的字典/if-else 维护。

## 设计模式

- **Template Method / 抽象基类**：`meadeo_mcp/toolset/base.py` 定义抽象类 `Tool`，声明工具的元数据（`name`、`capability`、`permission_kind`、`scope_kind`、`read_tool`、`write_tool`、`lease_required`、`inject_workspace_params`、`description`、`description_key`、`schema_spec`），并以抽象方法 `validate_args` / `validate_result` 约束校验契约。
- **Strategy（能力基类）**：`FileTool` / `SearchTool` / `ProcessTool` / `ServerTool` 分别把参数/结果校验委托给对应协议模块（`file_tools`、`search_protocol`、`process_protocol`），具体工具只需声明元数据与 schema；`ProcessTool` 还负责 `interact_with_process` 的输入字节数观测校验。
- **Registry（单一事实源）**：`meadeo_mcp/toolset/registry.py` 的 `REGISTRY` 按固定顺序注册全部 25 个内置工具，并从注册表派生：
  - MCP `tools/list`（`server/protocol.py` 的 `wire_tool` 将 `Tool` 投影为 SDK `types.Tool`，按 capability 注入 `deviceId/workspaceId/async` 参数说明与前缀描述）；
  - `workspace_tools.SCHEMAS / READ_TOOLS / WRITE_TOOLS / permission() / valid_args() / valid_result() / observation_validator()`（全部来自 `REGISTRY`）；
  - `execution_lease.TOOLS`（`REGISTRY.lease_tools()`）；
  - 各协议模块的 `SCHEMAS`（`file_tools` / `search_protocol` / `process_protocol` 从 `toolset.file/search/process` 导入）；
  - 每个工具参数都带英文 `description`，客户端再用 `tool-i18n.mjs` 做中/英/俄/哈展示本地化。

## 新增一个工具需要改哪里

1. **定义工具类**：在 `meadeo_mcp/toolset/file.py`（或 `search.py` / `process.py` / `server.py`）新增一个子类，例如：

```python
class ReadHeaderTool(FileTool):
    name = 'read_header'
    permission_kind = 'read'
    read_tool = True              # 若属于 READ_TOOLS
    # write_tool = True           # 文件写工具
    # lease_required = True       # 需要 X-Meadeo-Execution-Lease
    description = 'Read the first N bytes of a workspace-relative file.'
    schema_spec = schema(['path'], path=P_PATH, length=bounded(1, 4096, 'Bytes to read.'))
```

2. **注册**：把实例加入所在模块的元组（`FILE_TOOLS` / `SEARCH_TOOLS` / `PROCESS_TOOLS` / `SERVER_TOOLS`）。`Tool.__init_subclass__` 会自动生成 `description_key = 'tool.<name>'`。
3. **校验**：若新工具需要超出 JSON Schema 的语义校验，在对应协议模块（如 `file_tools.py`）的 `valid_args` / `valid_result` 中实现；基类默认委托已生效。
4. **执行端**：在设备侧执行器（`file_tools.execute` / `agent.py` / `channels.py`）补充实际执行分支；权限集合由 `permission_kind` / `read_tool` / `write_tool` / `lease_required` 自动推导，无需再改散落清单。
5. **客户端描述本地化**：在 `client/public/tool-i18n.mjs` 添加四语言 `title/desc`（缺失时回退服务端英文 `description`）。
6. **透明与审计**：新工具调用会自动出现在用户「调用日志」页与管理员 `/api/v1/admin/logs`（通过 `protocol.py` 的 `meadeo.telemetry` 钩子记录工具名与脱敏参数预览）。

## 现有能力划分

| capability | 工具数 | 权限 | 说明 |
| --- | --- | --- | --- |
| file | 8 | read（4）/ write（4，均需 lease） | 文件读写、目录浏览与精确块编辑 |
| search | 4 | read（start_search 需 lease） | 文件名/内容搜索会话与分页 |
| process | 6 | exec（start_process / interact_with_process 需 lease） | 管道式进程会话 |
| server | 7 | 元数据/设备发现/持久调用查询 | `server_info`、`get_profile`、`list_devices`、`list_workspaces`、`get_device_info`、`get_tool_result`、`list_remote_tool_calls` |
