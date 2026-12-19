"""FastMCP bearer-token verification and database-backed authorization checks."""

from __future__ import annotations

import asyncio

from fastmcp.server.auth import AccessToken, AuthCheck, AuthContext, TokenVerifier

from mcp_gateway.storage.database import GatewayDatabase


class DatabaseTokenVerifier(TokenVerifier):
    """Validate opaque app tokens against their hashed SQLite records."""

    def __init__(self, database: GatewayDatabase) -> None:
        super().__init__()
        self.database = database

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return a verified federated human identity for an active gateway token."""
        details = await asyncio.to_thread(self.database.federated_token_details, token)
        if details is None:
            return None
        principal_type, principal_id, expires_at, scopes = details
        return AccessToken(
            token=token,
            client_id=principal_id,
            subject=principal_id,
            scopes=scopes,
            expires_at=expires_at,
            claims={"principal_type": principal_type, "principal_id": principal_id},
        )


def server_access_check(database: GatewayDatabase) -> AuthCheck:
    """Build an authorization callback that checks the tool's upstream policy."""

    async def check(context: AuthContext) -> bool:
        if context.token is None or context.component is None:
            return False
        if "mcp:tools" not in context.token.scopes:
            return False

        # The gateway's multi-server proxy prefixes names with the upstream key.
        component_name = getattr(context.component, "name", "")
        server_name = component_name.partition("_")[0]
        if server_name not in {"hello", "datetime"}:
            return False

        # The registered OAuth client identifies the calling app. Authorization
        # always uses the human principal established by Meri Pehchaan and mapped
        # by an operator to an enterprise or citizen policy record.
        principal_type = context.token.claims.get("principal_type")
        principal_id = context.token.claims.get("principal_id")
        if principal_type and principal_id:
            return await asyncio.to_thread(
                database.principal_can_access,
                principal_type,
                principal_id,
                server_name,
            )
        return False

    return check
