"""Wire contract for permission to begin a side effect, independent of result delivery."""
import time

from .file_tools import FileError, READ_TOOLS, SCHEMAS

HEADER = 'X-Meadeo-Execution-Lease'
VERSION = 1
TOOLS = (SCHEMAS.keys() - READ_TOOLS) | {'start_process', 'interact_with_process', 'start_search'}


def valid(expiry):
    return type(expiry) is int and 0 < expiry <= 2**53 - 1


def check(expiry):
    if not valid(expiry) or time.time() >= expiry:
        raise FileError('execution_lease_expired')
