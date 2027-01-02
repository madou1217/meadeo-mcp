"""Shared JSON-schema primitives for tool declarations (pure constants)."""

MAX_PATH = 4096
MAX_FILE = 1024 * 1024
MAX_CONTENT = 8192
MAX_SCAN = 4096

PATH_MAX = MAX_PATH
PATH = {"type": "string", "minLength": 1, "maxLength": MAX_PATH,
        "description": "Workspace-relative path using / separators; . refers to the workspace root where supported."}

WINDOW = {
    "offset": {"type": "integer", "minimum": 0, "maximum": MAX_FILE, "description": "0-based byte offset to start reading from."},
    "length": {"type": "integer", "minimum": 1, "maximum": MAX_CONTENT, "description": "Maximum number of bytes to return (at most 8192)."},
}

SHA = {"type": "string", "pattern": "^[a-f0-9]{64}$", "maxLength": 64,
       "description": "Expected lowercase SHA-256 hex digest of the current target before mutating."}
CONTENT = {"type": "string", "maxLength": MAX_CONTENT,
           "description": "UTF-8 text payload (at most 8192 bytes in length limits)."}

SEARCH_MAX_RESULTS = 1000
SEARCH_MAX_DEPTH = 64
SEARCH_MAX_ENTRIES = 100000
SEARCH_MAX_READ = 256 * 1024 * 1024
SEARCH_MAX_RETAINED = 2 * 1024 * 1024
SEARCH_MAX_PAGE_BYTES = 48 * 1024
SEARCH_RETENTION = 120

PROCESS_CAP = 256 * 1024
PROCESS_PAGE = 8192
PROCESS_MAX_SESSIONS = 16


def schema(required, **properties):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


def bounded(maximum, default, description):
    return {"type": "integer", "minimum": 1, "maximum": maximum, "default": default, "description": description}


def enum(values, description):
    return {"enum": list(values), "description": description}


def describe(base, description):
    out = dict(base)
    out["description"] = description
    return out
