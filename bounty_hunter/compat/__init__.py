"""Compatibility layer for optional agent-builder integration.

If agent-builder is installed, use its full functionality.
Otherwise, use stubs that provide minimal implementations.
"""

from typing import Any

# Track what's available
AGENT_BUILDER_AVAILABLE = False

try:
    import agent_builder
    AGENT_BUILDER_AVAILABLE = True
except ImportError:
    pass


def get_agent_builder_module(module_path: str, fallback: Any = None) -> Any:
    """Get a module from agent-builder if available, otherwise return fallback."""
    if not AGENT_BUILDER_AVAILABLE:
        return fallback

    try:
        parts = module_path.split(".")
        module = agent_builder
        for part in parts[1:]:  # Skip "agent_builder"
            module = getattr(module, part)
        return module
    except (AttributeError, ImportError):
        return fallback
