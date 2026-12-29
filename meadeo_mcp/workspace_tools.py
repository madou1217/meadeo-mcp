"""Negotiated workspace tools; process execution never inherits file scopes."""
from . import file_tools, process_protocol, search_protocol

SCHEMAS = {**file_tools.SCHEMAS, **search_protocol.SCHEMAS, **process_protocol.SCHEMAS}
READ_TOOLS = file_tools.READ_TOOLS.union(search_protocol.SCHEMAS)
WRITE_TOOLS = file_tools.SCHEMAS.keys() - file_tools.READ_TOOLS


def permission(tool):
    if tool in process_protocol.SCHEMAS:
        return 'exec'
    return 'read' if tool in READ_TOOLS else 'write'


def protocol(tool):
    if tool in process_protocol.SCHEMAS:
        return process_protocol
    return search_protocol if tool in search_protocol.SCHEMAS else file_tools


def valid_args(tool, args):
    return protocol(tool).valid_args(tool, args)


def valid_result(tool, args, result):
    return protocol(tool).valid_result(tool, args, result)


def observation_validator(tool, args):
    """Only request fields needed by the receipt validator, transient until deadline."""
    keys = ('path', 'paths', 'file_path', 'source', 'destination', 'offset', 'length', 'stream', 'line_offset', 'mode',
            'session_id', 'search_id', 'pageSize')
    context = {k: args[k] for k in keys if k in args}
    if tool == 'interact_with_process':
        size = len(args['input'].encode())
        return lambda result: process_protocol.valid_result(tool, context, result, input_bytes=size)
    return lambda result: valid_result(tool, context, result)
