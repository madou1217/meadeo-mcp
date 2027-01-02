"""Extensible tool contracts for Meadeo MCP.

A declarative Tool abstract base class, capability base classes and a
ToolRegistry (Strategy + Registry + Template Method) make each tool a
single self-describing object. Adding a tool means adding one subclass and
registering it; tool schemas, permissions, execution-lease sets, MCP
tools/list entries and validation all derive from that one declaration.
"""
from .base import Tool, ToolRegistry
from .registry import REGISTRY

__all__ = ["Tool", "ToolRegistry", "REGISTRY"]
