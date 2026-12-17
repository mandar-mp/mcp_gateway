"""Authenticated gateway, token endpoint, and app bootstrap."""

from __future__ import annotations

import asyncio
import base64
import logging
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from fastmcp import FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.middleware import AuthMiddleware

from mcp_gateway.auth import server_access_check
from mcp_gateway.config import http_settings, required_http_url
from mcp_gateway.database import GatewayDatabase
from mcp_gateway.oauth_provider import EnterpriseOAuthProvider
from mcp_gateway.rate_limit import McpRateLimitMiddleware

logger = logging.getLogger(__name__)


class TokenRequest(BaseModel):
    """JSON credentials accepted by the app-token endpoint."""

    model_config = ConfigDict(extra="forbid")

    client_id: str = Field(min_length=1, max_length=128)
    client_secret: SecretStr = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    """Five-minute bearer token response."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    expires_at: str


def build_gateway(database: GatewayDatabase, oauth_provider: EnterpriseOAuthProvider) -> FastMCP:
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
    oauth_provider = EnterpriseOAuthProvider(database, public_base_url)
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

    @api.post("/api/v1/token", response_model=TokenResponse)
    async def issue_app_token(
        credentials: TokenRequest, request: Request, response: Response
    ) -> TokenResponse:
        """Exchange a client ID and secret for a short-lived bearer token."""
        remote_address = request.client.host if request.client else "unknown"
        try:
            exchange_limit = await asyncio.to_thread(
                database.consume_token_exchange_limit,
                remote_address,
            )
        except Exception as exc:
            logger.exception("Could not apply the token endpoint rate limit")
            raise HTTPException(status_code=503, detail="Token service unavailable") from exc
        if not exchange_limit.allowed:
            raise HTTPException(
                status_code=429,
                detail="Too many token requests",
                headers={"Retry-After": str(exchange_limit.retry_after)},
            )

        try:
            result = await asyncio.to_thread(
                database.authenticate_and_issue_token,
                credentials.client_id,
                credentials.client_secret.get_secret_value(),
            )
        except Exception as exc:
            logger.exception("Token issuance failed")
            raise HTTPException(status_code=503, detail="Token service unavailable") from exc

        if result is None:
            # Do not reveal whether the client ID or secret was incorrect.
            raise HTTPException(status_code=401, detail="Invalid client credentials")

        token, expires_at = result
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc)
        return TokenResponse(
            access_token=token,
            expires_in=300,
            expires_at=expiry.isoformat().replace("+00:00", "Z"),
        )

    @api.post("/oauth/token")
    async def oauth_token(request: Request, response: Response) -> dict[str, Any]:
        """OAuth 2.0 client-credentials token endpoint for enterprise applications.

        OAuth token requests use form encoding. A confidential enterprise client
        may authenticate with HTTP Basic or client_id/client_secret form fields.
        This grant represents the enterprise application itself; it does not
        represent a human citizen or an employee who signed in interactively.
        """
        media_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if media_type != "application/x-www-form-urlencoded":
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_request", "error_description": "Expected form encoding"},
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        body = await request.body()
        if len(body) > 8192:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_request"},
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=False)
        except UnicodeDecodeError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_request"},
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        if fields.get("grant_type", [""])[0] != "client_credentials":
            return JSONResponse(
                status_code=400,
                content={"error": "unsupported_grant_type"},
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        client_id = ""
        client_secret = ""
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(
                    authorization.split(" ", 1)[1], validate=True
                ).decode("utf-8")
                client_id, client_secret = decoded.split(":", 1)
            except (ValueError, UnicodeDecodeError):
                return JSONResponse(
                    status_code=401,
                    content={"error": "invalid_client"},
                    headers={"WWW-Authenticate": 'Basic realm="oauth-token"'},
                )
        else:
            client_id = fields.get("client_id", [""])[0]
            client_secret = fields.get("client_secret", [""])[0]

        if not client_id or not client_secret:
            return JSONResponse(
                status_code=401,
                content={"error": "invalid_client"},
                headers={"WWW-Authenticate": 'Basic realm="oauth-token"'},
            )
        remote_address = request.client.host if request.client else "unknown"
        limited = await asyncio.to_thread(database.consume_token_exchange_limit, remote_address)
        if not limited.allowed:
            return JSONResponse(
                status_code=429,
                content={"error": "slow_down"},
                headers={
                    "Retry-After": str(limited.retry_after),
                    "Cache-Control": "no-store",
                },
            )
        issued = await asyncio.to_thread(
            database.authenticate_and_issue_token, client_id, client_secret
        )
        if issued is None:
            # OAuth deliberately uses a generic error so callers cannot discover
            # whether a client ID exists by comparing error messages.
            return JSONResponse(
                status_code=401,
                content={"error": "invalid_client"},
                headers={"WWW-Authenticate": 'Basic realm="oauth-token"'},
            )
        token, expires_at = issued
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": max(0, expires_at - int(datetime.now(timezone.utc).timestamp())),
        }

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
