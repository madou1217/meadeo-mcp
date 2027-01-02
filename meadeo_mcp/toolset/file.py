"""File workspace tool declarations (read and write capabilities)."""
from .base import Tool
from .schema import (CONTENT, MAX_CONTENT, MAX_FILE, MAX_PATH, MAX_SCAN, PATH, SHA, WINDOW, schema)

P_PATH = PATH
P_DEPTH = {"type": "integer", "minimum": 1, "maximum": 8, "description": "Maximum directory depth to traverse (1-8; default 1)."}
P_OFFSET_SCAN = {"type": "integer", "minimum": 0, "maximum": MAX_SCAN, "description": "0-based offset into the directory entry scan for pagination."}
P_LENGTH_SCAN = {"type": "integer", "minimum": 1, "maximum": 128, "description": "Maximum number of directory entries to return (1-128)."}
P_PATHS = {"type": "array", "minItems": 1, "maxItems": 8, "items": PATH, "description": "List of workspace-relative file paths to read (1-8 items)."}
P_MODE_WRITE = {"enum": ["rewrite", "append"], "description": "Write mode: rewrite replaces the file, append adds to the end."}
P_OLD = {**CONTENT, "minLength": 1, "description": "Exact existing text block to replace (must occur exactly once)."}
P_NEW = {**CONTENT, "description": "Replacement text for old_string."}
P_EXPECT_ONE = {"type": "integer", "const": 1, "description": "Must be 1: exactly one occurrence of old_string must match."}


class FileTool(Tool):
    capability = 'file'
    scope_kind = 'workspace'

    def validate_args(self, args):
        from .. import file_tools
        return file_tools.valid_args(self.name, args)

    def validate_result(self, args, result):
        from .. import file_tools
        return file_tools.valid_result(self.name, args, result)


class ListDirectoryTool(FileTool):
    name = 'list_directory'
    permission_kind = 'read'
    read_tool = True
    description = 'List entries in a workspace directory. Path is relative to the workspace root; use "." for the workspace root.'
    schema_spec = schema(['path'], path=P_PATH, depth=P_DEPTH, offset=P_OFFSET_SCAN, length=P_LENGTH_SCAN)


class GetFileInfoTool(FileTool):
    name = 'get_file_info'
    permission_kind = 'read'
    read_tool = True
    description = 'Get metadata for a file or directory at a workspace-relative path.'
    schema_spec = schema(['path'], path=P_PATH)


class ReadFileTool(FileTool):
    name = 'read_file'
    permission_kind = 'read'
    read_tool = True
    description = 'Read a UTF-8 text file at a workspace-relative path.'
    schema_spec = schema(['path'], path=P_PATH, **WINDOW)


class ReadMultipleFilesTool(FileTool):
    name = 'read_multiple_files'
    permission_kind = 'read'
    read_tool = True
    description = 'Read multiple workspace-relative files in one call.'
    schema_spec = schema(['paths'], paths=P_PATHS)


class CreateDirectoryTool(FileTool):
    name = 'create_directory'
    permission_kind = 'write'
    write_tool = True
    lease_required = True
    description = 'Create a directory at a workspace-relative path.'
    schema_spec = schema(['path'], path=P_PATH)


class WriteFileTool(FileTool):
    name = 'write_file'
    permission_kind = 'write'
    write_tool = True
    lease_required = True
    description = 'Write or append a file at a workspace-relative path with mode rewrite or append.'
    schema_spec = schema(['path', 'content', 'mode'], path=P_PATH, content=CONTENT, mode=P_MODE_WRITE, expected_sha256=SHA)


class MoveFileTool(FileTool):
    name = 'move_file'
    permission_kind = 'write'
    write_tool = True
    lease_required = True
    description = 'Move or rename a workspace-relative file or directory.'
    schema_spec = schema(['source', 'destination'], source=P_PATH, destination=P_PATH, expected_sha256=SHA)


class EditBlockTool(FileTool):
    name = 'edit_block'
    permission_kind = 'write'
    write_tool = True
    lease_required = True
    description = 'Replace one exact text block in a workspace-relative file.'
    schema_spec = schema(['file_path', 'old_string', 'new_string', 'expected_replacements'],
                         file_path=P_PATH, old_string=P_OLD, new_string=P_NEW,
                         expected_replacements=P_EXPECT_ONE, expected_sha256=SHA)


FILE_TOOLS = (
    ListDirectoryTool(), GetFileInfoTool(), ReadFileTool(), ReadMultipleFilesTool(),
    CreateDirectoryTool(), WriteFileTool(), MoveFileTool(), EditBlockTool(),
)

SCHEMAS = {t.name: t.schema() for t in FILE_TOOLS}
READ_TOOLS = frozenset(t.name for t in FILE_TOOLS if t.read_tool)
