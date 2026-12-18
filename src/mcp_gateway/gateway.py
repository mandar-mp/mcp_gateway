"""Backward-compatible entry point for the MCP gateway service."""

from mcp_gateway.api.gateway import build_gateway, create_application, main

__all__ = ["build_gateway", "create_application", "main"]
