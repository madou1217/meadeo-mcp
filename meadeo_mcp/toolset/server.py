"""Server-side tool declarations (metadata/identity/device discovery/durable calls)."""
from .base import Tool
from .schema import schema

P_DEVICE_ID = {"type": "string", "maxLength": 128, "description": "Device identifier returned by list_devices."}
P_ASYNC = {"type": "boolean", "description": "Queue the call asynchronously when the connected device supports agentEventTime."}
P_RESUME_CALL_ID = {"type": "string", "pattern": "^[0-9a-f]{32}$", "maxLength": 32,
                    "description": "Resume an unconfirmed async call by its 32-char hex call identifier."}
P_CALL_ID = {"type": "string", "pattern": "^[0-9a-f]{32}$", "maxLength": 32,
             "description": "Durable 32-char hex call identifier returned by a previous tool result."}
P_AFTER = {"type": "string", "pattern": "^[0-9a-f]{32}$", "maxLength": 32,
           "description": "Cursor: return calls whose call identifier sorts after this one."}
P_LIMIT = {"type": "integer", "minimum": 1, "maximum": 100,
           "description": "Maximum number of calls to return (1-100)."}
EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}


class ServerTool(Tool):
    capability = 'server'

    def validate_args(self, args):
        return isinstance(args, dict) and set(args) <= set(self.schema_spec.get('properties', {}))

    def validate_result(self, args, result):
        return True


class ServerInfoTool(ServerTool):
    name = 'server_info'
    scope_kind = 'none'
    inject_workspace_params = False
    description = 'Running Meadeo server build, start time and capabilities.'
    schema_spec = EMPTY


class GetProfileTool(ServerTool):
    name = 'get_profile'
    scope_kind = 'profile'
    inject_workspace_params = False
    description = 'Identify the authenticated member on this connection.'
    schema_spec = EMPTY


class ListDevicesTool(ServerTool):
    name = 'list_devices'
    scope_kind = 'owned_devices'
    inject_workspace_params = False
    description = 'List devices owned by the authenticated subject.'
    schema_spec = EMPTY


class ListWorkspacesTool(ServerTool):
    name = 'list_workspaces'
    scope_kind = 'owned_devices'
    inject_workspace_params = False
    description = 'List authorized workspaces (workspaceId, path, label, permissions, root status) for the confirmed device.'
    schema_spec = EMPTY


class DeviceInfoTool(ServerTool):
    name = 'get_device_info'
    scope_kind = 'device'
    inject_workspace_params = False
    description = 'Read platform information from a connected device.'
    schema_spec = schema(['deviceId'], deviceId=P_DEVICE_ID, resume_call_id=P_RESUME_CALL_ID, **{'async': P_ASYNC})


class GetToolResultTool(ServerTool):
    name = 'get_tool_result'
    scope_kind = 'calls'
    inject_workspace_params = False
    description = 'Read a durable call and its confirmed result.'
    schema_spec = schema(['call_id'], call_id=P_CALL_ID)


class ListRemoteToolCallsTool(ServerTool):
    name = 'list_remote_tool_calls'
    scope_kind = 'calls'
    inject_workspace_params = False
    description = 'List visible durable calls.'
    schema_spec = schema([], after=P_AFTER, limit=P_LIMIT)


SERVER_TOOLS = (ServerInfoTool(), GetProfileTool(), ListDevicesTool(), ListWorkspacesTool(),
                DeviceInfoTool(), GetToolResultTool(), ListRemoteToolCallsTool())

SCHEMAS = {t.name: t.schema() for t in SERVER_TOOLS}
