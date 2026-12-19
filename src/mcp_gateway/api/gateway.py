"""Authenticated gateway, token endpoint, and app bootstrap."""

from __future__ import annotations

import logging
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from mcp.server.auth.routes import create_protected_resource_routes
from pydantic import AnyHttpUrl

from fastmcp import FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.middleware import AuthMiddleware

from mcp_gateway.auth.authorization import server_access_check
from mcp_gateway.auth.oauth_provider import (
    PUBLIC_TOOL_SCOPE,
    GatewayOAuthProvider,
)
from mcp_gateway.config import http_settings, required_http_url
from mcp_gateway.middleware.rate_limit import McpRateLimitMiddleware
from mcp_gateway.storage.database import GatewayDatabase

logger = logging.getLogger(__name__)


def build_gateway(database: GatewayDatabase, oauth_provider: GatewayOAuthProvider) -> FastMCP:
    """Create a protected MCP server and mount both upstream services."""
    hello_url = required_http_url("HELLO_MCP_URL", "http://127.0.0.1:8001/mcp")
    datetime_url = required_http_url("DATETIME_MCP_URL", "http://127.0.0.1:8002/mcp")

    # The inner proxy supplies distinct hello_ and datetime_ tool prefixes.
    proxy = create_proxy(
        {
            "mcpServers": {
                "hello": {"url": hello_url, "transport": "http"},
                "datetime": {"url": datetime_url, "transport": "http"},
            }
        },
        name="Upstream MCP Services",
    )

    gateway = FastMCP(
        "MCP Gateway",
        auth=oauth_provider,
        middleware=[AuthMiddleware(auth=server_access_check(database))],
    )
    gateway.mount(proxy)
    return gateway


def create_application(database: GatewayDatabase) -> Any:
    """Build the public and enterprise MCP endpoints plus OAuth-compatible APIs."""
    public_base_url = required_http_url("GATEWAY_PUBLIC_URL", "http://127.0.0.1:8000")
    oauth_provider = GatewayOAuthProvider(database, public_base_url)
    gateway = build_gateway(database, oauth_provider)
    mcp_app = gateway.http_app(path="/")
    # Keep anonymous tools on their own MCP endpoint. FastMCP's regular auth
    # provider protects every request on an endpoint, so this separate public
    # server lets hello_world work without weakening authentication on /mcp.
    hello_url = required_http_url("HELLO_MCP_URL", "http://127.0.0.1:8001/mcp")
    public_gateway = create_proxy(
        {"mcpServers": {"hello": {"url": hello_url, "transport": "http"}}},
        name="Public MCP Tools",
    )
    public_mcp_app = public_gateway.http_app(path="/")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Run both FastMCP lifespans so each proxy owns its HTTP connections."""
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(mcp_app.lifespan(app))
            await stack.enter_async_context(public_mcp_app.lifespan(app))
            yield

    api = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @api.post("/api/v1/token")
    @api.post("/oauth/token")
    async def reject_machine_token_grants() -> JSONResponse:
        """Reject the legacy API grant that bypasses interactive sign-in."""
        return JSONResponse(
            status_code=400,
            content={
                "error": "unsupported_grant_type",
                "error_description": (
                    "Protected MCP access requires Authorization Code with PKCE "
                    "and Meri Pehchaan user authentication."
                ),
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    @api.get("/health")
    async def health() -> dict[str, str]:
        """Basic liveness check; it intentionally does not expose DB details."""
        return {"status": "ok"}

    # Expose FastMCP's standard authorization server routes at the gateway root:
    # discovery, dynamic client registration, authorize, token, revoke, and login.
    # The MCP sub-app also contains these routes for clients using /mcp-prefixed
    # discovery URLs, while root routes are what hosted apps commonly discover.
    for route in oauth_provider.get_routes(mcp_path="/mcp"):
        api.router.routes.append(route)

    # Public tools remain anonymous by default, but enterprise users can opt in
    # to OAuth sign-in for their organization's public policy. Publish separate
    # resource metadata so clients know to request only the public scope.
    api.router.routes.extend(
        create_protected_resource_routes(
            resource_url=AnyHttpUrl(f"{public_base_url.rstrip('/')}/mcp/public"),
            authorization_servers=[AnyHttpUrl(public_base_url)],
            scopes_supported=[PUBLIC_TOOL_SCOPE],
        )
    )

    # FastMCP owns /mcp and its auth lifecycle. Mounting at / keeps the public
    # path at /mcp while preserving /api/v1/token and /health on this app.
    # Starlette mounts match prefixes in route order. Register the longer public
    # path first so /mcp does not capture /mcp/public before its route is checked.
    api.mount("/mcp/public", public_mcp_app)
    api.mount("/mcp", mcp_app)

    # Rate limiting runs outside the protocol handler so over-limit requests
    # receive a real HTTP 429 with Retry-After instead of a tool error.
    return McpRateLimitMiddleware(api, database)


def main() -> None:
    """Initialize persistent state and serve the gateway with Uvicorn."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    database = GatewayDatabase()
    database.initialize()
    settings = http_settings("GATEWAY_PORT", 8000)
    logger.info("Starting authenticated MCP gateway on %s:%d", settings.host, settings.port)
    uvicorn.run(
        create_application(database),
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
    )
