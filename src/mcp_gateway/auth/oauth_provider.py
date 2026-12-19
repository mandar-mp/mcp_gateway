"""OAuth authorization server for public enterprise and protected MCP tools.

FastMCP provides OAuth discovery, client registration, authorization-code/PKCE,
token exchange, refresh, and revocation. Public-tool enterprise login is
federated to the configured enterprise OIDC provider; protected-tool login is
federated to Meri Pehchaan. The gateway issues separate, scope-limited tokens.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from contextlib import closing
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi.responses import HTMLResponse, RedirectResponse
from fastmcp.server.auth import AccessToken, OAuthProvider
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.routing import Route

from mcp_gateway.auth.meri_pehchaan import (
    MeriPehchaanClient,
    MeriPehchaanSettings,
    create_code_challenge,
    create_code_verifier,
)
from mcp_gateway.auth.enterprise_idp import (
    EnterpriseIdentityProviderClient,
    EnterpriseIdentityProviderSettings,
)
from mcp_gateway.storage.database import GatewayDatabase, hash_token

AUTH_CODE_TTL_SECONDS = 120
ACCESS_TOKEN_TTL_SECONDS = 300
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60
PROTECTED_TOOL_SCOPE = "mcp:tools"
PUBLIC_TOOL_SCOPE = "mcp:public"
SUPPORTED_SCOPES = [PROTECTED_TOOL_SCOPE, PUBLIC_TOOL_SCOPE]


class GatewayOAuthProvider(OAuthProvider):
    """OAuth server with separate identity providers and scopes per access level."""

    def __init__(self, database: GatewayDatabase, public_base_url: str) -> None:
        self.database = database
        meri_settings = MeriPehchaanSettings.from_environment()
        if meri_settings is not None:
            expected_callback = (
                f"{public_base_url.rstrip('/')}/oauth/meri-pehchaan/callback"
            )
            if meri_settings.callback_url != expected_callback:
                raise ValueError(
                    "MERI_PEHCHAAN_CALLBACK_URL must exactly match "
                    "GATEWAY_PUBLIC_URL + /oauth/meri-pehchaan/callback"
                )
        self.meri_pehchaan = (
            MeriPehchaanClient(meri_settings) if meri_settings is not None else None
        )
        enterprise_settings = EnterpriseIdentityProviderSettings.from_environment()
        if enterprise_settings is not None:
            expected_callback = (
                f"{public_base_url.rstrip('/')}/oauth/enterprise-idp/callback"
            )
            if enterprise_settings.callback_url != expected_callback:
                raise ValueError(
                    "ENTERPRISE_IDP_CALLBACK_URL must exactly match "
                    "GATEWAY_PUBLIC_URL + /oauth/enterprise-idp/callback"
                )
        self.enterprise_idp = (
            EnterpriseIdentityProviderClient(enterprise_settings)
            if enterprise_settings is not None
            else None
        )
        super().__init__(
            base_url=public_base_url,
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=SUPPORTED_SCOPES,
                default_scopes=[PROTECTED_TOOL_SCOPE],
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=[PROTECTED_TOOL_SCOPE],
        )

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        """Expose both identity-provider callbacks alongside standard OAuth routes."""
        return [
            *super().get_routes(mcp_path=mcp_path),
            Route(
                "/oauth/meri-pehchaan/login",
                self._start_provider_login,
                methods=["GET"],
                name="meri-pehchaan-login",
            ),
            Route(
                "/oauth/meri-pehchaan/callback",
                self._provider_callback,
                methods=["GET"],
                name="meri-pehchaan-callback",
            ),
            Route(
                "/oauth/enterprise-idp/login",
                self._start_enterprise_idp_login,
                methods=["GET"],
                name="enterprise-idp-login",
            ),
            Route(
                "/oauth/enterprise-idp/callback",
                self._enterprise_idp_callback,
                methods=["GET"],
                name="enterprise-idp-callback",
            ),
        ]

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        """Load a dynamically registered hosted MCP client."""
        return await asyncio.to_thread(self._get_client, client_id)

    def _get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with closing(self.database._connect()) as connection:
            row = connection.execute(
                "SELECT client_json FROM oauth_clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        return OAuthClientInformationFull.model_validate_json(row["client_json"])

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """Persist the OAuth client record generated by FastMCP's DCR handler."""
        await asyncio.to_thread(self._register_client, client_info)

    def _register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.client_id or not client_info.redirect_uris:
            raise ValueError("OAuth registration requires a client ID and redirect URI")
        with closing(self.database._connect()) as connection:
            connection.execute(
                "INSERT INTO oauth_clients (client_id, client_json, created_at) VALUES (?, ?, ?)",
                (client_info.client_id, client_info.model_dump_json(), int(time.time())),
            )

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        """Start the IdP flow that matches the requested, restricted scope."""
        scopes = params.scopes or [PROTECTED_TOOL_SCOPE]
        if any(scope not in SUPPORTED_SCOPES for scope in scopes) or len(scopes) != 1:
            raise AuthorizeError(error="invalid_scope")
        provider_key = (
            "enterprise-idp" if scopes[0] == PUBLIC_TOOL_SCOPE else "meri-pehchaan"
        )
        if self._identity_provider(provider_key) is None:
            raise AuthorizeError(error="temporarily_unavailable")
        if not params.code_challenge or params.code_challenge_method != "S256":
            raise AuthorizeError(error="invalid_request")
        params = params.model_copy(update={"scopes": scopes})
        request_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + 600
        params_json = params.model_dump_json()
        await asyncio.to_thread(
            self._save_login_request,
            request_id,
            client.client_id,
            params_json,
            hash_token(csrf_token),
            expires_at,
        )
        return (
            f"{str(self.base_url).rstrip('/')}/oauth/{provider_key}/login?"
            f"{urlencode({'request_id': request_id, 'csrf': csrf_token})}"
        )

    def _save_login_request(
        self, request_id: str, client_id: str, params_json: str, csrf_hash: str, expires_at: int
    ) -> None:
        with closing(self.database._connect()) as connection:
            connection.execute(
                """INSERT INTO oauth_login_requests
                   (request_hash, client_id, params_json, csrf_hash, expires_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (hash_token(request_id), client_id, params_json, csrf_hash, expires_at),
            )

    async def _start_provider_login(self, request: Request) -> RedirectResponse | HTMLResponse:
        """Begin the protected-tool Meri Pehchaan login."""
        return await self._start_external_login(request, "meri-pehchaan")

    async def _start_enterprise_idp_login(
        self, request: Request
    ) -> RedirectResponse | HTMLResponse:
        """Begin enterprise sign-in for enterprise-specific public-tool policies."""
        return await self._start_external_login(request, "enterprise-idp")

    async def _start_external_login(
        self, request: Request, provider_key: str
    ) -> RedirectResponse | HTMLResponse:
        """Start an external login with one-time state, PKCE, and OIDC nonce."""
        identity_provider = self._identity_provider(provider_key)
        if identity_provider is None:
            return HTMLResponse("Identity sign-in is not configured.", status_code=503)
        request_id = request.query_params.get("request_id", "")
        csrf = request.query_params.get("csrf", "")
        login_request = await asyncio.to_thread(self._get_login_request, request_id)
        if (
            login_request is None
            or not secrets.compare_digest(login_request["csrf_hash"], hash_token(csrf))
        ):
            return HTMLResponse(
                "Login request expired. Restart the MCP connection.",
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        limit = await asyncio.to_thread(
            self.database.consume_token_exchange_limit,
            request.client.host if request.client else "unknown",
        )
        if not limit.allowed:
            return HTMLResponse(
                "Too many sign-in attempts. Please wait and try again.",
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(limit.retry_after)},
            )

        verifier = create_code_verifier()
        nonce = secrets.token_urlsafe(32) if provider_key == "enterprise-idp" else ""
        state = f"{request_id}.{csrf}"
        await asyncio.to_thread(
            self._create_provider_session,
            state,
            request_id,
            provider_key,
            verifier,
            nonce,
            login_request["expires_at"],
        )
        challenge = create_code_challenge(verifier)
        if provider_key == "enterprise-idp":
            target_url = identity_provider.authorization_url(
                state=state, nonce=nonce, code_challenge=challenge
            )
        else:
            target_url = identity_provider.authorization_url(
                state=state, code_challenge=challenge
            )
        return RedirectResponse(
            target_url, status_code=303, headers={"Cache-Control": "no-store"}
        )

    async def _provider_callback(self, request: Request) -> HTMLResponse | RedirectResponse:
        """Complete the protected-tool Meri Pehchaan login."""
        return await self._complete_external_login(request, "meri-pehchaan")

    async def _enterprise_idp_callback(
        self, request: Request
    ) -> HTMLResponse | RedirectResponse:
        """Complete enterprise OIDC login and return a public-only gateway code."""
        return await self._complete_external_login(request, "enterprise-idp")

    async def _complete_external_login(
        self, request: Request, expected_provider: str
    ) -> HTMLResponse | RedirectResponse:
        """Validate external identity and resume the gateway OAuth code flow."""
        identity_provider = self._identity_provider(expected_provider)
        if identity_provider is None:
            return HTMLResponse("Identity sign-in is not configured.", status_code=503)
        state = request.query_params.get("state", "")
        provider_code = request.query_params.get("code", "")
        if request.query_params.get("error"):
            return HTMLResponse(
                "Sign-in was cancelled or denied. Restart the connection.", status_code=400
            )
        request_id, separator, csrf = state.partition(".")
        if not separator or not request_id or not csrf or not provider_code:
            return HTMLResponse(
                "Sign-in could not be completed. Restart the connection.", status_code=400
            )

        login_request = await asyncio.to_thread(self._get_login_request, request_id)
        if (
            login_request is None
            or not secrets.compare_digest(login_request["csrf_hash"], hash_token(csrf))
        ):
            return HTMLResponse("Sign-in request expired. Restart the connection.", status_code=400)
        params = AuthorizationParams.model_validate_json(login_request["params_json"])
        expected_scope = (
            PUBLIC_TOOL_SCOPE if expected_provider == "enterprise-idp" else PROTECTED_TOOL_SCOPE
        )
        if params.scopes != [expected_scope]:
            return HTMLResponse("Requested access does not match the sign-in method.", status_code=400)
        provider_session = await asyncio.to_thread(
            self._consume_provider_session, state, request_id
        )
        if provider_session is None:
            return HTMLResponse("Sign-in request has already been used.", status_code=400)
        provider_key, verifier, nonce = provider_session
        if provider_key != expected_provider:
            return HTMLResponse("Sign-in provider did not match the request.", status_code=400)

        try:
            if expected_provider == "enterprise-idp":
                claims = await identity_provider.exchange_code(provider_code, verifier, nonce)
                idp_settings = self.enterprise_idp.settings
                external_subject = f"{idp_settings.issuer}|{claims['_gateway_tenant_id']}"
                principal = await asyncio.to_thread(
                    self.database.resolve_external_identity,
                    "enterprise-idp",
                    external_subject,
                )
                if principal is not None and principal[0] != "enterprise":
                    principal = None
            else:
                claims = await identity_provider.exchange_code(provider_code, verifier)
                principal = await asyncio.to_thread(
                    self.database.resolve_external_identity,
                    "meri-pehchaan",
                    claims["sub"],
                )
        except Exception:
            # Provider errors and tokens must never appear in browser responses.
            return HTMLResponse("Identity verification failed. Please try again.", status_code=401)

        if principal is None:
            return HTMLResponse(
                "This verified account is not enabled for MCP access. Contact the service administrator.",
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        principal_type, principal_id = principal
        code_value = secrets.token_urlsafe(32)
        scopes = params.scopes or [PROTECTED_TOOL_SCOPE]
        code = AuthorizationCode(
            code=code_value,
            scopes=scopes,
            expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
            client_id=login_request["client_id"],
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            subject=self._encode_principal_subject(principal_type, principal_id),
        )
        await asyncio.to_thread(self._save_authorization_code, code, principal_type, principal_id)
        query = {"code": code_value}
        if params.state:
            query["state"] = params.state
        redirect = urlsplit(str(params.redirect_uri))
        callback_query = parse_qsl(redirect.query, keep_blank_values=True) + list(query.items())
        callback_url = urlunsplit(
            (redirect.scheme, redirect.netloc, redirect.path, urlencode(callback_query), redirect.fragment)
        )
        return RedirectResponse(callback_url, status_code=303, headers={"Cache-Control": "no-store"})

    def _create_provider_session(
        self,
        state: str,
        request_id: str,
        provider_key: str,
        verifier: str,
        nonce: str,
        expires_at: int,
    ) -> None:
        with closing(self.database._connect()) as connection:
            connection.execute(
                """INSERT INTO oauth_provider_sessions
                   (state_hash, request_hash, provider_key, code_verifier, nonce, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (hash_token(state), hash_token(request_id), provider_key, verifier, nonce or None, expires_at),
            )

    def _consume_provider_session(
        self, state: str, request_id: str
    ) -> tuple[str, str, str] | None:
        """Atomically consume one provider state and its PKCE verifier."""
        now = int(time.time())
        with closing(self.database._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT provider_key, code_verifier, nonce FROM oauth_provider_sessions
                   WHERE state_hash = ? AND request_hash = ? AND expires_at > ?""",
                (hash_token(state), hash_token(request_id), now),
            ).fetchone()
            if row is None:
                connection.rollback()
                return None
            connection.execute(
                "DELETE FROM oauth_provider_sessions WHERE state_hash = ?", (hash_token(state),)
            )
            connection.execute(
                "DELETE FROM oauth_login_requests WHERE request_hash = ? AND expires_at > ?",
                (hash_token(request_id), now),
            )
            connection.commit()
            return row["provider_key"], row["code_verifier"], row["nonce"] or ""

    def _identity_provider(self, provider_key: str) -> Any | None:
        """Resolve only the provider selected by the validated OAuth scope."""
        if provider_key == "meri-pehchaan":
            return self.meri_pehchaan
        if provider_key == "enterprise-idp":
            return self.enterprise_idp
        return None

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        """Load a still-valid code only for the OAuth client it was issued to."""
        return await asyncio.to_thread(self._load_authorization_code, client, authorization_code)

    def _load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with closing(self.database._connect()) as connection:
            row = connection.execute(
                """SELECT code_json FROM oauth_federated_authorization_codes
                   WHERE code_hash = ? AND oauth_client_id = ? AND expires_at > ?""",
                (hash_token(authorization_code), client.client_id, int(time.time())),
            ).fetchone()
        if row is None:
            return None
        # The raw one-time code is supplied by FastMCP and is not persisted.
        stored = AuthorizationCode.model_validate_json(row["code_json"])
        return stored.model_copy(update={"code": authorization_code})

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        """Consume a one-time code and issue short-lived access and refresh tokens."""
        return await asyncio.to_thread(self._exchange_authorization_code, client, authorization_code)

    def _exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        raw_access_token = secrets.token_urlsafe(48)
        raw_refresh_token = secrets.token_urlsafe(48)
        now = int(time.time())
        access_expiry = now + ACCESS_TOKEN_TTL_SECONDS
        refresh_expiry = now + REFRESH_TOKEN_TTL_SECONDS
        code_hash = hash_token(authorization_code.code)
        access_hash = hash_token(raw_access_token)
        refresh_hash = hash_token(raw_refresh_token)
        principal = self._decode_principal_subject(authorization_code.subject or "")
        if principal is None:
            raise TokenError(error="invalid_grant")
        principal_type, principal_id = principal

        connection = self.database._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            active_principal = connection.execute(
                """SELECT 1 FROM principals
                   WHERE principal_type = ? AND principal_id = ? AND is_active = 1""",
                (principal_type, principal_id),
            ).fetchone()
            if active_principal is None:
                raise TokenError(error="invalid_grant")
            # Deleting the code inside this transaction makes it single-use even
            # when two token requests race to redeem the same authorization code.
            deleted = connection.execute(
                """DELETE FROM oauth_federated_authorization_codes
                   WHERE code_hash = ? AND oauth_client_id = ? AND expires_at > ?""",
                (code_hash, client.client_id, now),
            ).rowcount
            if not deleted:
                raise TokenError(error="invalid_grant")
            connection.execute(
                """INSERT INTO oauth_federated_access_tokens
                   (token_hash, oauth_client_id, principal_type, principal_id, scopes_json, resource, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    access_hash,
                    client.client_id,
                    principal_type,
                    principal_id,
                    json.dumps(authorization_code.scopes),
                    authorization_code.resource,
                    access_expiry,
                ),
            )
            connection.execute(
                """INSERT INTO oauth_federated_refresh_tokens
                   (token_hash, oauth_client_id, principal_type, principal_id, scopes_json, resource, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    refresh_hash,
                    client.client_id,
                    principal_type,
                    principal_id,
                    json.dumps(authorization_code.scopes),
                    authorization_code.resource,
                    refresh_expiry,
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

        return OAuthToken(
            access_token=raw_access_token,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(authorization_code.scopes),
            refresh_token=raw_refresh_token,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        """Load a refresh token for its original OAuth client, if still current."""
        return await asyncio.to_thread(self._load_refresh_token, client, refresh_token)

    def _load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        now = int(time.time())
        with closing(self.database._connect()) as connection:
            row = connection.execute(
                """SELECT principal_type, principal_id, scopes_json, resource, expires_at
                   FROM oauth_federated_refresh_tokens
                   WHERE token_hash = ? AND oauth_client_id = ? AND expires_at > ?""",
                (hash_token(refresh_token), client.client_id, now),
            ).fetchone()
        if row is None:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=client.client_id,
            scopes=json.loads(row["scopes_json"]),
            expires_at=row["expires_at"],
            subject=self._encode_principal_subject(row["principal_type"], row["principal_id"]),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        """Rotate refresh credentials, so an old refresh token cannot be replayed."""
        return await asyncio.to_thread(
            self._exchange_refresh_token, client, refresh_token, scopes
        )

    def _exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        requested_scopes: list[str],
    ) -> OAuthToken:
        granted_scopes = requested_scopes or refresh_token.scopes
        if any(scope not in refresh_token.scopes for scope in granted_scopes):
            raise TokenError(error="invalid_scope")
        now = int(time.time())
        access = secrets.token_urlsafe(48)
        next_refresh = secrets.token_urlsafe(48)
        connection = self.database._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            prior = connection.execute(
                """SELECT resource FROM oauth_federated_refresh_tokens
                   WHERE token_hash = ? AND oauth_client_id = ? AND expires_at > ?""",
                (hash_token(refresh_token.token), client.client_id, now),
            ).fetchone()
            principal = self._decode_principal_subject(refresh_token.subject or "")
            if prior is None or principal is None:
                raise TokenError(error="invalid_grant")
            principal_type, principal_id = principal
            active = connection.execute(
                """SELECT is_active FROM principals
                   WHERE principal_type = ? AND principal_id = ?""",
                (principal_type, principal_id),
            ).fetchone()
            if active is None or not active["is_active"]:
                raise TokenError(error="invalid_grant")
            resource = prior["resource"]
            consumed = connection.execute(
                "DELETE FROM oauth_federated_refresh_tokens WHERE token_hash = ? AND oauth_client_id = ? AND expires_at > ?",
                (hash_token(refresh_token.token), client.client_id, now),
            ).rowcount
            if not consumed:
                raise TokenError(error="invalid_grant")
            connection.execute(
                """INSERT INTO oauth_federated_access_tokens
                   (token_hash, oauth_client_id, principal_type, principal_id, scopes_json, resource, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    hash_token(access), client.client_id, principal_type, principal_id,
                    json.dumps(granted_scopes), resource,
                    now + ACCESS_TOKEN_TTL_SECONDS,
                ),
            )
            connection.execute(
                """INSERT INTO oauth_federated_refresh_tokens
                   (token_hash, oauth_client_id, principal_type, principal_id, scopes_json, resource, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    hash_token(next_refresh), client.client_id, principal_type, principal_id,
                    json.dumps(granted_scopes), resource,
                    now + REFRESH_TOKEN_TTL_SECONDS,
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(granted_scopes),
            refresh_token=next_refresh,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        """Validate gateway tokens and expose principal identity to policy checks."""
        row = await asyncio.to_thread(self._load_oauth_token, token)
        if row is not None and row["is_active"]:
            return AccessToken(
                token=token,
                client_id=row["oauth_client_id"],
                subject=row["principal_id"],
                scopes=json.loads(row["scopes_json"]),
                expires_at=row["expires_at"],
                resource=row["resource"],
                claims={
                    "principal_type": row["principal_type"],
                    "principal_id": row["principal_id"],
                },
            )
        return None

    def _load_oauth_token(self, token: str) -> Any | None:
        with closing(self.database._connect()) as connection:
            row = connection.execute(
                """SELECT a.oauth_client_id, a.principal_type, a.principal_id,
                          a.scopes_json, a.resource, a.expires_at, p.is_active
                   FROM oauth_federated_access_tokens AS a
                   JOIN principals AS p ON p.principal_type = a.principal_type
                     AND p.principal_id = a.principal_id
                   WHERE a.token_hash = ? AND a.expires_at > ?""",
                (hash_token(token), int(time.time())),
            ).fetchone()
            return row

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Revoke a token by deleting its hashed record from the appropriate table."""
        await asyncio.to_thread(self._revoke_token, token)

    def _revoke_token(self, token: AccessToken | RefreshToken) -> None:
        legacy_table = "oauth_refresh_tokens" if isinstance(token, RefreshToken) else "oauth_access_tokens"
        federated_table = (
            "oauth_federated_refresh_tokens"
            if isinstance(token, RefreshToken)
            else "oauth_federated_access_tokens"
        )
        with closing(self.database._connect()) as connection:
            token_hash = hash_token(token.token)
            connection.execute(f"DELETE FROM {federated_table} WHERE token_hash = ?", (token_hash,))
            connection.execute(f"DELETE FROM {legacy_table} WHERE token_hash = ?", (token_hash,))

    def _get_login_request(self, request_id: str) -> Any | None:
        with closing(self.database._connect()) as connection:
            return connection.execute(
                """SELECT client_id, params_json, csrf_hash, expires_at
                   FROM oauth_login_requests WHERE request_hash = ? AND expires_at > ?""",
                (hash_token(request_id), int(time.time())),
            ).fetchone()

    def _save_authorization_code(
        self, code: AuthorizationCode, principal_type: str, principal_id: str
    ) -> None:
        with closing(self.database._connect()) as connection:
            connection.execute(
                """INSERT INTO oauth_federated_authorization_codes
                   (code_hash, code_json, oauth_client_id, principal_type, principal_id, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    hash_token(code.code),
                    code.model_copy(update={"code": ""}).model_dump_json(),
                    code.client_id,
                    principal_type,
                    principal_id,
                    int(code.expires_at),
                ),
            )

    @staticmethod
    def _encode_principal_subject(principal_type: str, principal_id: str) -> str:
        """Store both policy dimensions in MCP auth's string subject field."""
        if principal_type not in {"enterprise", "citizen"} or not principal_id:
            raise ValueError("Invalid policy principal")
        return f"{principal_type}|{principal_id}"

    @staticmethod
    def _decode_principal_subject(subject: str) -> tuple[str, str] | None:
        """Parse a typed subject; untyped legacy subjects are never trusted."""
        principal_type, separator, principal_id = subject.partition("|")
        if not separator or principal_type not in {"enterprise", "citizen"} or not principal_id:
            return None
        return principal_type, principal_id


# Keep the historical import name available for applications embedding this package.
EnterpriseOAuthProvider = GatewayOAuthProvider
