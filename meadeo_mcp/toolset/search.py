"""Workspace search tool declarations (read-only inspection with durable sessions)."""
from .base import Tool
from .schema import (PATH, SEARCH_MAX_RESULTS, bounded, enum, schema)

P_GLOBS = {"type": "array", "minItems": 0, "maxItems": 16,
           "items": {"type": "string", "minLength": 1, "maxLength": 256},
           "description": "Case-insensitive glob filters applied to workspace-relative path segments."}
P_SEARCH_ID = {"type": "string", "minLength": 36, "maxLength": 36,
               "description": "Search session identifier (UUID) returned by start_search."}
P_CURSOR = {"type": "string", "minLength": 1, "maxLength": 128,
            "description": "Opaque pagination cursor returned as nextCursor by the previous page."}
P_PATTERN = {"type": "string", "minLength": 1, "maxLength": 512,
             "description": "Filename glob or content pattern (literal substring unless regex is true)."}
P_SEARCH_TYPE = enum(['filename', 'content'], "Search filenames/paths (filename) or file contents (content).")
P_REGEX = {"type": "boolean", "default": False, "description": "Treat pattern as a regular expression when searching content."}


class SearchTool(Tool):
    capability = 'search'
    scope_kind = 'workspace'
    permission_kind = 'read'
    read_tool = True

    def validate_args(self, args):
        from .. import search_protocol
        return search_protocol.valid_args(self.name, args)

    def validate_result(self, args, result):
        from .. import search_protocol
        return search_protocol.valid_result(self.name, args, result)


class StartSearchTool(SearchTool):
    name = 'start_search'
    lease_required = True
    description = 'Start a filename or content search inside a workspace-relative path; poll with get_more_search_results.'
    schema_spec = schema(['path', 'pattern', 'searchType'],
                         path=PATH, pattern=P_PATTERN, searchType=P_SEARCH_TYPE, regex=P_REGEX,
                         include=P_GLOBS, exclude=P_GLOBS,
                         maxFileSize=bounded(1048576, 1048576, "Maximum file size in bytes to read while searching content."),
                         maxResults=bounded(SEARCH_MAX_RESULTS, SEARCH_MAX_RESULTS, "Maximum number of matching results to collect."),
                         timeout_ms=bounded(300000, 30000, "Overall search timeout in milliseconds."),
                         pageSize=bounded(16, 8, "Default number of results returned per page."))


class ListSearchesTool(SearchTool):
    name = 'list_searches'
    description = 'List search sessions for this workspace.'
    schema_spec = schema([])


class GetMoreSearchResultsTool(SearchTool):
    name = 'get_more_search_results'
    inject_workspace_params = False
    description = 'Fetch the next page of a search using search_id and cursor.'
    schema_spec = schema(['search_id', 'cursor'], search_id=P_SEARCH_ID, cursor=P_CURSOR,
                         length=bounded(16, 8, "Maximum number of results to return in this page (1-16)."))


class StopSearchTool(SearchTool):
    name = 'stop_search'
    inject_workspace_params = False
    description = 'Stop a running search session.'
    schema_spec = schema(['search_id'], search_id=P_SEARCH_ID)


SEARCH_TOOLS = (StartSearchTool(), ListSearchesTool(), GetMoreSearchResultsTool(), StopSearchTool())

SCHEMAS = {t.name: t.schema() for t in SEARCH_TOOLS}
