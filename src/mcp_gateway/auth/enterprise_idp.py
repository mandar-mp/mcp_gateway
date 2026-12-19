"""OIDC client for enterprise sign-in used to obtain public-tool policies.

These credentials belong to the gateway's confidential OIDC client and stay in
the gateway's deployment secret store. Hosted MCP applications never receive
the enterprise identity-provider client secret or its tokens.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from jwt import PyJWKClient


@dataclass(frozen=True, slots=True)
class EnterpriseIdentityProviderSettings:
    """OIDC endpoints and trust settings supplied by the enterprise IdP admin."""

    authorization_url: str
    token_url: str
    callback_url: str
    client_id: str
    client_secret: str
    issuer: str
    jwks_url: str
    tenant_claim: str
    scopes: tuple[str, ...]
    allowed_algorithms: tuple[str, ...]
    token_auth_method: str

    @classmethod
    def from_environment(cls) -> EnterpriseIdentityProviderSettings | None:
        """Load complete enterprise IdP settings, or leave this login option off."""
        enabled = os.getenv("ENTERPRISE_IDP_ENABLED", "false").strip().lower()
        if enabled not in {"true", "1", "yes"}:
            return None

        names = {
            "authorization_url": "ENTERPRISE_IDP_AUTHORIZATION_URL",
            "token_url": "ENTERPRISE_IDP_TOKEN_URL",
            "callback_url": "ENTERPRISE_IDP_CALLBACK_URL",
            "client_id": "ENTERPRISE_IDP_CLIENT_ID",
            "client_secret": "ENTERPRISE_IDP_CLIENT_SECRET",
            "issuer": "ENTERPRISE_IDP_ISSUER",
            "jwks_url": "ENTERPRISE_IDP_JWKS_URL",
        }
        values = {field: os.getenv(name, "").strip() for field, name in names.items()}
        missing = [names[field] for field, value in values.items() if not value]
        if missing:
            raise ValueError(
                "Enterprise IdP is enabled but required settings are missing: "
                + ", ".join(missing)
            )
        for field in names:
            parsed = urlsplit(values[field]) if field.endswith(("url", "issuer")) else None
            if parsed is not None and (parsed.scheme != "https" or not parsed.netloc):
                raise ValueError(f"{names[field]} must be an absolute HTTPS URL")

        tenant_claim = os.getenv("ENTERPRISE_IDP_TENANT_CLAIM", "tid").strip()
        if not tenant_claim or len(tenant_claim) > 128:
            raise ValueError("ENTERPRISE_IDP_TENANT_CLAIM must be a valid claim name")
        scopes = tuple(
            scope
            for scope in os.getenv("ENTERPRISE_IDP_SCOPES", "openid profile email").split()
            if scope
        )
        if "openid" not in scopes:
            raise ValueError("ENTERPRISE_IDP_SCOPES must include openid")
        allowed_algorithms = tuple(
            algorithm
            for algorithm in os.getenv("ENTERPRISE_IDP_ALLOWED_ALGORITHMS", "RS256").split()
            if algorithm
        )
        if not allowed_algorithms or any(
            algorithm not in {"RS256", "RS384", "RS512", "ES256", "ES384"}
            for algorithm in allowed_algorithms
        ):
            raise ValueError(
                "ENTERPRISE_IDP_ALLOWED_ALGORITHMS contains an unsupported signing algorithm"
            )
        token_auth_method = os.getenv(
            "ENTERPRISE_IDP_TOKEN_AUTH_METHOD", "client_secret_basic"
        ).strip()
        if token_auth_method not in {"client_secret_basic", "client_secret_post"}:
            raise ValueError(
                "ENTERPRISE_IDP_TOKEN_AUTH_METHOD must be client_secret_basic or client_secret_post"
            )
        return cls(
            **values,
            tenant_claim=tenant_claim,
            scopes=scopes,
            allowed_algorithms=allowed_algorithms,
            token_auth_method=token_auth_method,
        )


class EnterpriseIdentityProviderClient:
    """Start enterprise OIDC login and validate the resulting ID token."""

    def __init__(self, settings: EnterpriseIdentityProviderSettings) -> None:
        self.settings = settings
        self._jwks_client = PyJWKClient(settings.jwks_url, cache_jwk_set=True)

    def authorization_url(
        self, *, state: str, nonce: str, code_challenge: str
    ) -> str:
        """Build a standards-based OIDC Authorization Code + PKCE request."""
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.settings.client_id,
                "redirect_uri": self.settings.callback_url,
                "scope": " ".join(self.settings.scopes),
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        separator = "&" if "?" in self.settings.authorization_url else "?"
        return f"{self.settings.authorization_url}{separator}{query}"

    async def exchange_code(
        self, code: str, code_verifier: str, expected_nonce: str
    ) -> dict[str, Any]:
        """Redeem the IdP code and return claims only after full ID-token checks."""
        form_data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings.callback_url,
            "code_verifier": code_verifier,
        }
        basic_auth = None
        if self.settings.token_auth_method == "client_secret_basic":
            basic_auth = (self.settings.client_id, self.settings.client_secret)
        else:
            form_data["client_id"] = self.settings.client_id
            form_data["client_secret"] = self.settings.client_secret
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
            response = await client.post(
                self.settings.token_url,
                auth=basic_auth,
                data=form_data,
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            token_response = response.json()
        if str(token_response.get("token_type", "")).lower() != "bearer":
            raise ValueError("Enterprise IdP returned an unsupported token type")
        id_token = token_response.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise ValueError("Enterprise IdP response did not contain an OIDC ID token")
        return await asyncio.to_thread(self._validate_id_token, id_token, expected_nonce)

    def _validate_id_token(self, id_token: str, expected_nonce: str) -> dict[str, Any]:
        """Validate issuer, audience, signature, time claims, nonce, and tenant."""
        signing_key = self._jwks_client.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=list(self.settings.allowed_algorithms),
            audience=self.settings.client_id,
            issuer=self.settings.issuer,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
            leeway=60,
        )
        audience = claims.get("aud")
        if isinstance(audience, list) and len(audience) > 1:
            authorized_party = claims.get("azp")
            if authorized_party != self.settings.client_id:
                raise ValueError("Enterprise IdP ID token has an invalid authorized party")
        returned_nonce = claims.get("nonce")
        if not isinstance(returned_nonce, str) or not hmac.compare_digest(
            returned_nonce, expected_nonce
        ):
            raise ValueError("Enterprise IdP ID token nonce does not match the login request")
        subject = claims.get("sub")
        tenant_id = claims.get(self.settings.tenant_claim)
        if not isinstance(subject, str) or not subject.strip():
            raise ValueError("Enterprise IdP ID token has no valid subject")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError(
                "Enterprise IdP ID token is missing the configured tenant claim"
            )
        claims["_gateway_tenant_id"] = tenant_id.strip()
        return claims


def create_code_verifier() -> str:
    """Generate a high-entropy RFC 7636 verifier."""
    return base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode("ascii")


def create_code_challenge(verifier: str) -> str:
    """Derive an S256 challenge from a PKCE verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
