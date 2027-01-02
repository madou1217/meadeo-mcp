"""Declarative Tool ABC, capability base classes and capability-agnostic registry."""
from __future__ import annotations

from abc import ABC, abstractmethod
from copy import deepcopy


OBSERVATION_KEYS = ('path', 'paths', 'file_path', 'source', 'destination', 'offset', 'length',
                    'stream', 'line_offset', 'mode', 'session_id', 'search_id', 'pageSize')


class Tool(ABC):
    """One self-describing tool contract.

    Subclasses declare metadata as class attributes and implement
    validate_args and validate_result. Protocol modules keep the low-level
    validators; capability base classes delegate to them so the tool
    declaration stays the single source of truth for registration, schemas,
    permissions, lease requirements and MCP tools/list output.
    """

    name: str = ''
    capability: str = 'server'
    permission_kind: str | None = None   # read | write | exec | None
    scope_kind: str = 'workspace'        # workspace|device|owned_devices|calls|profile|none
    read_tool: bool = False              # member of READ_TOOLS (read-only inspection tools)
    write_tool: bool = False             # member of WRITE_TOOLS (mutating file tools)
    lease_required: bool = False         # requires X-Meadeo-Execution-Lease before side effects
    inject_workspace_params: bool = True # server injects deviceId/workspaceId/async in tools/list
    description: str = ''
    description_key: str = ''
    schema_spec: dict = {}

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.name and not cls.description_key:
            cls.description_key = 'tool.' + cls.name

    def __init__(self):
        if not type(self).name:
            raise TypeError('Tool subclass must declare a non-empty name')
        if not isinstance(type(self).schema_spec, dict) or type(self).schema_spec.get('type') != 'object':
            raise TypeError('Tool ' + str(type(self).name) + ' must declare an object schema_spec')
        self.name = type(self).name

    @property
    def is_write(self):
        return self.permission_kind == 'write'

    @property
    def permission(self):
        return self.permission_kind

    def schema(self):
        return deepcopy(self.schema_spec)

    def mcp_schema(self, extra_properties=None):
        spec = self.schema()
        if extra_properties:
            spec['properties'].update(deepcopy(extra_properties))
            spec['required'] = [*spec['required'], *extra_properties.keys()]
        return spec

    def observation_validator(self, args):
        context = {k: args[k] for k in OBSERVATION_KEYS if k in args}
        return lambda result: self.validate_result(context, result)

    @abstractmethod
    def validate_args(self, args):
        """Return True when args satisfy this tool semantic contract."""

    @abstractmethod
    def validate_result(self, args, result):
        """Return True when result is a valid response for this tool."""


class CapabilityError(ValueError):
    pass


class ToolRegistry:
    """Ordered registry: registers tool declarations and derives every view.

    All existing consumers (MCP tools/list, workspace schema maps, permission
    checks, execution-lease sets, validation) read from this registry, so a new
    tool only needs a declaration plus registration.
    """

    def __init__(self):
        self._tools: dict[str, Tool] = {}

    def register(self, *tools):
        for tool in tools:
            if not isinstance(tool, Tool):
                raise CapabilityError('registry entries must be Tool instances')
            if tool.name in self._tools:
                raise CapabilityError('duplicate tool registration: ' + tool.name)
            self._tools[tool.name] = tool
        return self

    def get(self, name):
        return self._tools.get(name)

    def require(self, name):
        tool = self._tools.get(name)
        if tool is None:
            raise CapabilityError('unknown tool: ' + name)
        return tool

    def names(self):
        return tuple(self._tools)

    def all(self):
        return tuple(self._tools.values())

    def by_capability(self, *capabilities):
        return tuple(t for t in self._tools.values() if t.capability in capabilities)

    def workspace_tools(self):
        return self.by_capability('file', 'search', 'process')

    def schemas(self, *capabilities):
        source = self.by_capability(*capabilities) if capabilities else tuple(self._tools.values())
        return {t.name: t.schema() for t in source}

    def protocol_module(self, name):
        """Return the low-level protocol module providing validators for a tool."""
        tool = self._tools.get(name)
        capability = tool.capability if tool else 'file'
        if capability == 'process':
            from .. import process_protocol
            return process_protocol
        if capability == 'search':
            from .. import search_protocol
            return search_protocol
        from .. import file_tools
        return file_tools

    def permission(self, name):
        tool = self._tools.get(name)
        if tool is None:
            return 'write'
        if tool.permission_kind in ('read', 'write', 'exec'):
            return tool.permission_kind
        return 'write'

    def read_tools(self):
        return frozenset(t.name for t in self._tools.values() if t.read_tool)

    def write_tools(self):
        return frozenset(t.name for t in self._tools.values() if t.write_tool)

    def lease_tools(self):
        return frozenset(t.name for t in self._tools.values() if t.lease_required)

    def valid_args(self, name, args):
        return self.require(name).validate_args(args)

    def valid_result(self, name, args, result):
        return self.require(name).validate_result(args, result)

    def observation_validator(self, name, args):
        return self.require(name).observation_validator(args)
