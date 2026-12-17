"""FastMCP bearer-token verification and database-backed authorization checks."""

from __future__ import annotations

import asyncio

from fastmcp.server.auth import AccessToken, AuthCheck, AuthContext, TokenVerifier

from mcp_gateway.database import GatewayDatabase


class DatabaseTokenVerifier(TokenVerifier):
    """Validate opaque app tokens against their hashed SQLite records."""

    def __init__(self, database: GatewayDatabase) -> None:
        super().__init__()
        self.database = database

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return authenticated client identity only for active, unexpired tokens."""
        identity = await asyncio.to_thread(self.database.get_token_identity, token)
        if identity is None:
            return None
        return AccessToken(
            token=token,
            client_id=identity.client_id,
            subject=identity.client_id,
            scopes=[],
            expires_at=identity.expires_at,
            claims={"sub": identity.client_id},
        )


def server_access_check(database: GatewayDatabase) -> AuthCheck:
    """Build an authorization callback that checks the tool's upstream policy."""

    async def check(context: AuthContext) -> bool:
        if context.token is None or context.component is None:
            return False

        # The gateway's multi-server proxy prefixes names with the upstream key.
        component_name = getattr(context.component, "name", "")
        server_name = component_name.partition("_")[0]
        if server_name not in {"hello", "datetime"}:
            return False

        # Hosted OAuth tokens identify the registered application in client_id;
        # policy decisions must use the enterprise that signed in (the subject).
        enterprise_id = (
            context.token.claims.get("enterprise_client_id")
            or context.token.subject
            or context.token.client_id
        )
        return await asyncio.to_thread(
            database.client_can_access,
            enterprise_id,
            server_name,
        )

    return check
