"""MCP protocol adapter for Easley.

``build_mcp(config)`` returns an :class:`MCPTransport`. Include ``router`` once
at application construction, then enter
``async with transport.run(database, oauth, hosting=hosting)`` in the
application lifespan so the stateless Streamable HTTP session manager runs while
requests are served.
"""

from __future__ import annotations

from .transport import MCPTransport, build_mcp

__all__ = ["MCPTransport", "build_mcp"]
