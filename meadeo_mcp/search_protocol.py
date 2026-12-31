"""Workspace search contracts shared by the authenticated channel endpoints."""
from .agent_protocol import identifier
from .file_tools import FileError, PATH, parts, schema, valid_args as validate

MAX_RESULTS = 1000
MAX_DEPTH = 64
MAX_ENTRIES = 100000
MAX_READ = 256 * 1024 * 1024
MAX_RETAINED = 2 * 1024 * 1024
MAX_PAGE_BYTES = 48 * 1024
RETENTION = 120
DIRECTORIES = frozenset((".git", "node_modules", "cache", ".cache", "caches", "__pycache__", "snapshots", ".test-artifacts"))
EXTENSIONS = (".bin", ".img", ".iso", ".dmg", ".sparseimage", ".sparsebundle", ".qcow2", ".vmdk",
              ".exe", ".dll", ".dylib", ".so", ".zip", ".gz", ".pdf", ".png", ".jpg", ".mp4")
HEADER = "X-Meadeo-Search"
HANDLES = {"get_more_search_results", "stop_search"}


def bounded(maximum, default):
    return {"type": "integer", "minimum": 1, "maximum": maximum, "default": default}


GLOBS = {"type": "array", "minItems": 0, "maxItems": 16,
         "items": {"type": "string", "minLength": 1, "maxLength": 256}}
ID = {"type": "string", "minLength": 36, "maxLength": 36}
CURSOR = {"type": "string", "minLength": 1, "maxLength": 128}
SCHEMAS = {
    "start_search": schema(["path", "pattern", "searchType"], path=PATH,
        pattern={"type": "string", "minLength": 1, "maxLength": 512},
        searchType={"enum": ["filename", "content"]}, regex={"type": "boolean", "default": False},
        include=GLOBS, exclude=GLOBS, maxFileSize=bounded(1048576, 1048576),
        maxResults=bounded(MAX_RESULTS, MAX_RESULTS), timeout_ms=bounded(300000, 30000), pageSize=bounded(16, 8)),
    "list_searches": schema([]),
    "get_more_search_results": schema(["search_id", "cursor"], search_id=ID, cursor=CURSOR, length=bounded(16, 8)),
    "stop_search": schema(["search_id"], search_id=ID),
}


def valid_args(tool, args):
    if not validate(tool, args, SCHEMAS):
        return False
    if tool in HANDLES:
        return identifier(args["search_id"])
    if tool == "start_search":
        try:
            parts(args["path"])
            for pattern in [*args.get("include", []), *args.get("exclude", [])]:
                if not parts(pattern):
                    return False
        except (FileError, UnicodeError):
            return False
        return all(c not in args["pattern"] for c in ("\0", "\n", "\r"))
    return True


def excluded(names):
    folded = [n.casefold() for n in names]
    return (any(n in DIRECTORIES or n.endswith(".sparsebundle") for n in folded)
            or any(a == "library" and b in ("application support", "containers", "group containers")
                   for a, b in zip(folded, folded[1:]))
            or bool(folded and folded[-1].endswith(EXTENSIONS)))


ERRORS = frozenset("""execution_lease_expired search_unsupported search_unavailable search_busy search_not_found search_expired
search_session_lost invalid_cursor invalid_regex workspace_registration_changed workspace_reregistration_required
workspace_boundary directory_changed permission_denied not_found search_cleanup_unconfirmed result_frame_limit
os_isolation_unavailable m16_private_unavailable m16_private_copy_limited m16_context_invalid m16_capability_required""".split())


def valid_result(tool, args, obj):
    try:
        return check_result(tool, args, obj)
    except (KeyError, TypeError, ValueError, UnicodeError):
        return False


def check_result(tool, args, obj):
    if not isinstance(obj, dict):
        return False
    if "code" in obj:
        if obj['code'] not in ERRORS:
            return False
        return (set(obj) == {'code'} or (tool == 'start_search' and set(obj) == {'code','searchCleanup'}
                and obj['code'] != 'search_cleanup_unconfirmed' and obj['searchCleanup'] in ('not_spawned','reaped')))
    if tool == "list_searches":
        return (set(obj) == {"searches"} and isinstance(obj["searches"], list) and len(obj["searches"]) <= 8
                and all(valid_summary(s) for s in obj["searches"]))
    if not valid_summary({k: obj.get(k) for k in SUMMARY}):
        return False
    if tool in HANDLES and obj["search_id"] != args["search_id"]:
        return False
    if set(obj) != SUMMARY | {"results", "nextCursor", "hasMore"}:
        return False
    rows = obj["results"]
    if (not isinstance(rows, list) or len(rows) > args.get("length", args.get("pageSize", 16))
            or type(obj["hasMore"]) is not bool or not isinstance(obj["nextCursor"], str)
            or not 0 < len(obj["nextCursor"]) <= 128):
        return False
    return all(valid_row(row) for row in rows)


def valid_row(row):
    if not isinstance(row, dict) or set(row) not in ({"path", "truncated", "snippet"},
                                                     {"path", "truncated", "snippet", "lineNumber"}):
        return False
    try:
        return (bool(parts(row["path"])) and type(row["truncated"]) is bool
                and isinstance(row["snippet"], str) and len(row["snippet"].encode()) <= 512
                and type(row.get("lineNumber", 1)) is int and row.get("lineNumber", 1) >= 1)
    except (FileError, UnicodeError, TypeError):
        return False


SUMMARY = {"search_id", "searchState", "completed", "truncated", "reason", "resultCount", "skipped", "entries", "readBytes"}
STATES = {"running", "stopping", "completed", "truncated", "cancelled", "timed_out", "failed"}
REASONS = ERRORS | {"no_match", "max_results", "depth_limit", "entry_limit", "read_limit", "result_bytes_limit",
                     "cancelled", "timed_out", None}
SKIPS = {"excluded", "filtered", "oversize", "binary", "sparse", "unsafe"}


def valid_summary(obj):
    return (isinstance(obj, dict) and set(obj) == SUMMARY and identifier(obj["search_id"])
            and obj["searchState"] in STATES and obj["completed"] is (obj["searchState"] not in ("running", "stopping"))
            and type(obj["truncated"]) is bool and obj["reason"] in REASONS
            and isinstance(obj["skipped"], dict) and obj["skipped"].keys() <= SKIPS
            and all(type(v) is int and 0 <= v <= MAX_ENTRIES for v in obj["skipped"].values())
            and all(type(obj[k]) is int and 0 <= obj[k] <= n for k,n in
                    (("resultCount", MAX_RESULTS), ("entries", MAX_ENTRIES), ("readBytes", MAX_READ))))
