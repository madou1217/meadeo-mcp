"""Workspace tool facade derived from the declarative tool registry."""
from .toolset import REGISTRY as _REGISTRY

_WORKSPACE_CAPABILITIES = ('file', 'search', 'process')

SCHEMAS = _REGISTRY.schemas(*_WORKSPACE_CAPABILITIES)
READ_TOOLS = _REGISTRY.read_tools()
WRITE_TOOLS = _REGISTRY.write_tools()


def permission(tool):
    return _REGISTRY.permission(tool)


def protocol(tool):
    return _REGISTRY.protocol_module(tool)


def valid_args(tool, args):
    item = _REGISTRY.get(tool)
    if item is None:
        return False
    return item.validate_args(args)


def valid_result(tool, args, result):
    item = _REGISTRY.get(tool)
    if item is None:
        return False
    return item.validate_result(args, result)


def observation_validator(tool, args):
    """Only request fields needed by the receipt validator, transient until deadline."""
    item = _REGISTRY.get(tool)
    if item is None:
        keys = ('path', 'paths', 'file_path', 'source', 'destination', 'offset', 'length', 'stream', 'line_offset', 'mode',
                'session_id', 'search_id', 'pageSize')
        context = {k: args[k] for k in keys if k in args}
        return lambda result: valid_result(tool, context, result)
    return item.observation_validator(args)
