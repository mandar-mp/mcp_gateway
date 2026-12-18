"""ASGI middleware for per-client MCP request limits stored in SQLite."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from mcp_gateway.storage.database import GatewayDatabase

logger = logging.getLogger(__name__)


class McpRateLimitMiddleware:
    """Apply each client's configured fixed-window limit to MCP HTTP requests."""

    def __init__(self, app: Any, database: GatewayDatabase) -> None:
        self.app = app
        self.database = database

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        # Mounted FastMCP apps serve their root path. Normalize the optional
        # trailing slash so canonical MCP URLs and their slash variants receive
        # the same policy checks.
        path = scope.get("path", "").rstrip("/") or "/"
        if scope["type"] == "http" and path == "/mcp/public":
            client = scope.get("client")
            remote_address = client[0] if client else "unknown"
            headers = dict(scope.get("headers", []))
            authorization = headers.get(b"authorization", b"").decode("latin-1")
            scheme, _, supplied_token = authorization.partition(" ")
            token = supplied_token.strip() if scheme.lower() == "bearer" else None
            if authorization and (scheme.lower() != "bearer" or not token):
                await self._respond(
                    send,
                    401,
                    {"error": "invalid_token"},
                    response_headers=[(b"www-authenticate", b"Bearer")],
                )
                return
            try:
                decision = await asyncio.to_thread(
                    self.database.consume_public_rate_limit, remote_address, token
                )
            except Exception:
                logger.exception("Could not apply the public MCP rate limit")
                await self._respond(send, 503, {"error": "Policy service unavailable"})
                return
            if not decision.allowed:
                if token and not decision.known_token:
                    await self._respond(
                        send,
                        401,
                        {"error": "invalid_token"},
                        response_headers=[(b"www-authenticate", b'Bearer error="invalid_token"')],
                    )
                    return
                await self._respond(
                    send,
                    429,
                    {"error": "Public request limit exceeded"},
                    retry_after=decision.retry_after,
                )
                return

        if scope["type"] == "http" and path == "/mcp":
            headers = dict(scope.get("headers", []))
            authorization = headers.get(b"authorization", b"").decode("latin-1")
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() == "bearer" and token:
                try:
                    decision = await asyncio.to_thread(
                        self.database.consume_rate_limit, token.strip()
                    )
                except Exception:
                    # Fail closed when the policy store cannot be consulted.
                    logger.exception("Could not apply the MCP client rate limit")
                    await self._respond(send, 503, {"error": "Policy service unavailable"})
                    return

                if decision.known_token and not decision.allowed:
                    await self._respond(
                        send,
                        429,
                        {"error": "Client rate limit exceeded"},
                        retry_after=decision.retry_after,
                    )
                    return

        await self.app(scope, receive, send)

    @staticmethod
    async def _respond(
        send: Any,
        status: int,
        body: dict[str, str],
        *,
        retry_after: int | None = None,
        response_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        payload = json.dumps(body).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
        ]
        headers.extend(response_headers or [])
        if retry_after is not None:
            headers.append((b"retry-after", str(retry_after).encode()))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": payload})
