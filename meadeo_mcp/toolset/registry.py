"""Built-in tool registry: the single source for tool declarations."""
from .base import ToolRegistry
from .file import FILE_TOOLS
from .search import SEARCH_TOOLS
from .process import PROCESS_TOOLS
from .server import SERVER_TOOLS

_registry = None


def register_builtin_tools():
    global _registry
    if _registry is None:
        _registry = ToolRegistry()
        _registry.register(*(FILE_TOOLS + SEARCH_TOOLS + PROCESS_TOOLS + SERVER_TOOLS))
    return _registry


REGISTRY = register_builtin_tools()
