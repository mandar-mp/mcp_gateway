"""Common process startup behavior for MCP HTTP services."""

from __future__ import annotations

import logging
from typing import Any

from mcp_gateway.config import http_settings


def run_http_server(server: Any, *, service: str, port_variable: str, default_port: int) -> None:
    """Start a FastMCP server with validated settings and consistent logging."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = http_settings(port_variable, default_port)
    logging.getLogger(service).info(
        "Starting %s on %s:%d using Streamable HTTP", service, settings.host, settings.port
    )
    server.run(transport="http", host=settings.host, port=settings.port)
