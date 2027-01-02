"""Pipe-only process session tool declarations (exec permission)."""
from .base import Tool
from .schema import (PATH, PROCESS_CAP, PROCESS_PAGE, enum, schema)

P_SESSION_ID = {"type": "string", "minLength": 36, "maxLength": 36,
                "description": "Process session identifier (UUID) returned by start_process."}
P_WAIT = {"type": "integer", "minimum": 0, "maximum": 3000,
          "description": "Maximum time in milliseconds to wait for output or exit before returning (0-3000)."}
P_COMMAND = {"type": "string", "minLength": 1, "maxLength": 8192,
             "description": "Shell command line to execute in the workspace-relative cwd."}
P_CWD = {**PATH, "description": "Workspace-relative working directory (use . for the workspace root)."}
P_RUN_TIMEOUT = {"type": "integer", "minimum": 1, "maximum": 3600000, "default": 300000,
                 "description": "Maximum total run time in milliseconds before the process is terminated."}
P_PTY = {"type": "boolean", "description": "Request a pseudo-terminal when supported (not supported on native Windows)."}
P_STREAM = enum(['stdout', 'stderr', 'both'], "Stream to read from the process session.")
P_MODE = enum(['lines', 'bytes'], "Offset/length units: line counts or byte offsets.")
P_OFFSET = {"type": "integer", "minimum": 0, "maximum": PROCESS_CAP, "description": "0-based byte offset (mode=bytes)."}
P_LINE_OFFSET = {"type": "integer", "minimum": 0, "maximum": PROCESS_CAP, "description": "0-based line offset (mode=lines)."}
P_LENGTH = {"type": "integer", "minimum": 1, "maximum": PROCESS_PAGE, "description": "Maximum units to return (bytes <= 8192, lines <= 100)."}
P_INPUT = {"type": "string", "maxLength": 8192, "description": "UTF-8 text written to the process stdin."}
P_CLOSE_STDIN = {"type": "boolean", "description": "Close the process stdin after writing input."}


class ProcessTool(Tool):
    capability = 'process'
    scope_kind = 'workspace'
    permission_kind = 'exec'

    def validate_args(self, args):
        from .. import process_protocol
        return process_protocol.valid_args(self.name, args)

    def validate_result(self, args, result):
        from .. import process_protocol
        return process_protocol.valid_result(self.name, args, result)

    def observation_validator(self, args):
        context = {k: args[k] for k in ('session_id',) if k in args}
        if self.name == 'interact_with_process' and 'input' in args:
            size = len(args['input'].encode())
            return lambda result: _process_valid_result(self.name, context, result, input_bytes=size)
        return lambda result: self.validate_result(context, result)


def _process_valid_result(name, args, result, input_bytes=None):
    from .. import process_protocol
    return process_protocol.valid_result(name, args, result, input_bytes=input_bytes)


class StartProcessTool(ProcessTool):
    name = 'start_process'
    lease_required = True
    description = 'Run a shell command (bash) in a workspace-relative cwd, e.g. git/go/npm/tests or rm to delete files. Returns session_id/process_state; pass async=true for long-running commands.'
    schema_spec = schema(['command'], command=P_COMMAND, cwd=P_CWD, timeout_ms=P_WAIT,
                         run_timeout_ms=P_RUN_TIMEOUT, pty=P_PTY)


class ReadProcessOutputTool(ProcessTool):
    name = 'read_process_output'
    description = 'Read stdout/stderr pages by session_id; repeat with offset/line_offset until eof, then inspect process_state/exit_code.'
    schema_spec = schema(['session_id'], session_id=P_SESSION_ID, stream=P_STREAM, mode=P_MODE,
                         offset=P_OFFSET, line_offset=P_LINE_OFFSET, length=P_LENGTH)


class InteractWithProcessTool(ProcessTool):
    name = 'interact_with_process'
    lease_required = True
    description = 'Send stdin text to a running process session or set close_stdin=true.'
    schema_spec = schema(['session_id', 'input'], session_id=P_SESSION_ID, input=P_INPUT,
                         timeout_ms=P_WAIT, close_stdin=P_CLOSE_STDIN)


class ListSessionsTool(ProcessTool):
    name = 'list_sessions'
    description = 'List live process sessions for this workspace.'
    schema_spec = schema([])


class ListProcessesTool(ProcessTool):
    name = 'list_processes'
    description = 'List processes owned by the live process sessions.'
    schema_spec = schema([])


class KillProcessTool(ProcessTool):
    name = 'kill_process'
    description = 'Terminate a process session by session_id.'
    schema_spec = schema(['session_id'], session_id=P_SESSION_ID)


PROCESS_TOOLS = (StartProcessTool(), ReadProcessOutputTool(), InteractWithProcessTool(),
                 ListSessionsTool(), ListProcessesTool(), KillProcessTool())

SCHEMAS = {t.name: t.schema() for t in PROCESS_TOOLS}
