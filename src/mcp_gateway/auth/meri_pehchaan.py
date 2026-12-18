"""OAuth/OIDC client for the approved Meri Pehchaan partner integration.

Provider URLs and credentials are deployment configuration because Meri
Pehchaan assigns service-specific client details during partner onboarding.
The gateway exchanges authorization codes server-side and accepts identity
only after validating the signed ID token against the configured issuer,
audience, and JWKS signing keys.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient


@dataclass(frozen=True, slots=True)
class MeriPehchaanSettings:
    """Service-specific endpoints and trust settings from partner onboarding."""

    authorization_url: str
    token_url: str
    callback_url: str
    client_id: str
    client_secret: str
    issuer: str
    jwks_url: str

    @classmethod
    def from_environment(cls) -> MeriPehchaanSettings | None:
        """Load complete settings or remain disabled for public-only deployments."""
        enabled = os.getenv("MERI_PEHCHAAN_ENABLED", "false").strip().lower()
        if enabled not in {"true", "1", "yes"}:
            return None

        names = {
            "authorization_url": "MERI_PEHCHAAN_AUTHORIZATION_URL",
            "token_url": "MERI_PEHCHAAN_TOKEN_URL",
            "callback_url": "MERI_PEHCHAAN_CALLBACK_URL",
            "client_id": "MERI_PEHCHAAN_CLIENT_ID",
            "client_secret": "MERI_PEHCHAAN_CLIENT_SECRET",
            "issuer": "MERI_PEHCHAAN_ISSUER",
            "jwks_url": "MERI_PEHCHAAN_JWKS_URL",
        }
        values = {field: os.getenv(variable, "").strip() for field, variable in names.items()}
        missing = [names[field] for field, value in values.items() if not value]
        if missing:
            raise ValueError(
                "Meri Pehchaan is enabled but required settings are missing: "
                + ", ".join(missing)
            )
        for field in (
            "authorization_url",
            "token_url",
            "callback_url",
            "issuer",
            "jwks_url",
        ):
            if not values[field].startswith("https://"):
                raise ValueError(f"{names[field]} must use HTTPS")
        return cls(**values)


class MeriPehchaanClient:
    """Perform the provider's authorization-code exchange and ID-token checks."""

    def __init__(self, settings: MeriPehchaanSettings) -> None:
        self.settings = settings
        # PyJWKClient caches keys and refreshes its JWKS document when a signing
        # key rotates or an unknown key ID appears.
        self._jwks_client = PyJWKClient(settings.jwks_url, cache_jwk_set=True)

    def authorization_url(self, *, state: str, code_challenge: str) -> str:
        """Build an Authorization Code + PKCE request with the identity scope."""
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.settings.client_id,
                "redirect_uri": self.settings.callback_url,
                "state": state,
                "scope": "openid",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        separator = "&" if "?" in self.settings.authorization_url else "?"
        return f"{self.settings.authorization_url}{separator}{query}"

    async def exchange_code(self, code: str, code_verifier: str) -> dict[str, Any]:
        """Redeem a one-time provider code and return its verified identity claims."""
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
            response = await client.post(
                self.settings.token_url,
                auth=(self.settings.client_id, self.settings.client_secret),
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.settings.callback_url,
                    "code_verifier": code_verifier,
                },
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            token_response = response.json()
        if str(token_response.get("token_type", "")).lower() != "bearer":
            raise ValueError("Meri Pehchaan token response has an unsupported token type")
        id_token = token_response.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise ValueError("Meri Pehchaan response did not contain an OIDC ID token")
        return await asyncio.to_thread(self._validate_id_token, id_token)

    def _validate_id_token(self, id_token: str) -> dict[str, Any]:
        """Validate signature and mandatory OIDC identity claims before trust."""
        signing_key = self._jwks_client.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=self.settings.client_id,
            issuer=self.settings.issuer,
            options={"require": ["iss", "sub", "aud", "exp", "iat"]},
            leeway=60,
        )
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise ValueError("Meri Pehchaan ID token has no valid subject")
        return claims


def create_code_verifier() -> str:
    """Return a high-entropy PKCE verifier using the RFC 7636 character set."""
    return base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode("ascii")


def create_code_challenge(verifier: str) -> str:
    """Return the S256 challenge corresponding to a stored PKCE verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
