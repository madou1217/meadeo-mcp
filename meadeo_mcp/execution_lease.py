"""Wire contract for permission to begin a side effect, independent of result delivery."""
import time

from .file_tools import FileError
from .toolset import REGISTRY

HEADER = 'X-Meadeo-Execution-Lease'
VERSION = 1
TOOLS = REGISTRY.lease_tools()


def valid(expiry):
    return type(expiry) is int and 0 < expiry <= 2**53 - 1


def check(expiry):
    if not valid(expiry) or time.time() >= expiry:
        raise FileError('execution_lease_expired')
