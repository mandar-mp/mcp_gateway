# Authentication mechanism: citizens, enterprises, and MCP tools

This guide describes the implemented gateway design in plain language. It separates proving a user's identity (authentication) from deciding which tools and request limits apply (authorization and rate limiting).

## The roles

- **MCP client:** a custom application such as LangGraph or CrewAI, or a hosted product such as Claude or ChatGPT.
- **MCP gateway:** exposes the public and protected MCP endpoints and is the OAuth authorization server for clients.
- **Meri Pehchaan:** the identity provider used to authenticate people when they need protected tools. The gateway uses its approved OIDC/OAuth integration.
- **Principal:** the gateway's policy record for a person or organization. It is classified as `citizen` or `enterprise` by an administrator-managed subject mapping.
- **MCP tool policy:** decides which upstream server's tools a principal can use and how many gateway requests it can make per minute.

Meri Pehchaan confirms the user's identity. It does not assert enterprise membership. An administrator explicitly maps a verified Meri Pehchaan `sub` to an active citizen or enterprise principal. Enterprise membership and policy classification therefore come from that managed mapping.

## OAuth APIs at a glance

| API | Purpose |
| --- | --- |
| OAuth metadata GET endpoints | Let clients discover the gateway's OAuth authorization and token URLs. Clients should use discovery rather than hard-code metadata locations. |
| `POST /register` | Dynamic Client Registration (DCR), when the client uses DCR. The gateway records the app's client ID and allowed callback URI. |
| `GET /authorize` | Begins the gateway's OAuth 2.0 Authorization Code flow. PKCE with `S256` is required. |
| Meri Pehchaan authorization URL | The gateway redirects the browser to the provider using Authorization Code + PKCE and the `openid` scope. The exact URL is assigned during partner onboarding. |
| Meri Pehchaan token URL | The gateway exchanges the provider authorization code server-to-server, using its partner credentials and PKCE verifier. The exact URL is assigned during partner onboarding. |
| `GET /oauth/meri-pehchaan/callback` | Receives the provider response, validates the signed ID token, looks up the subject mapping, and resumes the gateway authorization. |
| `POST /token` | Exchanges a gateway authorization code for a gateway access token and refresh token, or rotates a refresh token. |
| `POST /revoke` | Revokes a gateway token when the client supports revocation. |
| MCP `POST /mcp/public/` and `POST /mcp/` | Public and protected Streamable HTTP MCP endpoints, respectively. |

The OAuth authorization server endpoints are published at the gateway origin. FastMCP also exposes discovery routes associated with the protected resource. Use the metadata discovered from the configured MCP URL.

## Public tools: no identity-provider login

Public tools are deliberately hosted at a separate endpoint. A person does not need a Meri Pehchaan account or OAuth token to use them.

1. **The app connects to `/mcp/public/`.** It sends MCP `initialize`, `tools/list`, and `tools/call` requests as needed, without an `Authorization` header.
   - **OAuth mechanism:** none. This is anonymous MCP access.
   - **API:** MCP Streamable HTTP at `POST /mcp/public/`.
2. **The gateway exposes only public tools and applies the anonymous rate limit.** The default limit is 60 requests per minute per source address and is configurable with `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE`.
   - **OAuth mechanism:** none; gateway-side rate limiting.
   - **API:** requests to `/mcp/public/`; over-limit requests receive HTTP `429` and a `Retry-After` header.
3. **If the app supplies a valid gateway bearer token, the gateway uses that principal's rate policy instead.** This is optional for public tools and does not grant access to protected tools through this endpoint.
   - **OAuth mechanism:** bearer access-token validation; no new grant.
   - **API:** same MCP `/mcp/public/` endpoint, with `Authorization: Bearer <gateway-token>`.
4. **An invalid bearer token is rejected.** The caller can omit it to use anonymous public access.
   - **OAuth mechanism:** bearer-token validation.
   - **API:** HTTP `401` from `/mcp/public/`.

## Protected tools: citizen or enterprise user

The same human sign-in flow applies to citizens and enterprise users. Their different policies come from the principal mapping and records, not from a different OAuth grant.

1. **The user chooses a protected feature in the MCP app.** The app discovers OAuth metadata from the protected MCP URL. If needed, it registers as an OAuth client and records the app's callback URL.
   - **OAuth mechanisms:** OAuth metadata discovery and optionally Dynamic Client Registration.
   - **APIs:** metadata GET endpoints and `POST /register` when DCR is used.
2. **The app starts Authorization Code with PKCE.** It creates a high-entropy verifier, derives an `S256` challenge, and opens the browser at the gateway's authorization endpoint. The app also supplies a one-time `state` value.
   - **OAuth mechanism:** OAuth 2.0 Authorization Code with PKCE (`S256`).
   - **API:** `GET /authorize` with `client_id`, registered `redirect_uri`, `state`, requested scope, `code_challenge`, and `code_challenge_method=S256`.
3. **The gateway sends the browser to Meri Pehchaan.** It stores the short-lived gateway OAuth transaction and a separate provider PKCE verifier. It redirects the browser with `response_type=code`, `scope=openid`, `state`, and the provider `S256` challenge.
   - **OAuth/OIDC mechanism:** provider Authorization Code with PKCE; OIDC `openid` scope.
   - **API:** configured `MERI_PEHCHAAN_AUTHORIZATION_URL`. Its hostname and exact parameters come from approved partner onboarding.
4. **The person signs in at Meri Pehchaan.** The gateway does not ask the app or user to send their Meri Pehchaan password to the MCP service.
   - **OAuth mechanism:** the provider's interactive user authentication step.
   - **API:** provider-hosted web sign-in, reached via its authorization endpoint.
5. **Meri Pehchaan returns a one-time authorization code.** The gateway checks the one-time state, then redeems the code server-to-server with its provider client credentials and PKCE verifier.
   - **OAuth mechanism:** provider authorization-code exchange.
   - **API:** `GET /oauth/meri-pehchaan/callback`, followed by a server-side `POST` to configured `MERI_PEHCHAAN_TOKEN_URL`.
6. **The gateway validates the identity response.** It validates the ID-token signature against the configured JWKS, and checks the allowed algorithm, issuer, audience, expiry, issued-at time, and non-empty subject. It then looks up that exact subject in the administrator-managed mapping and requires the mapped principal to be active.
   - **OAuth/OIDC mechanism:** OIDC ID-token validation followed by the gateway's policy-principal lookup.
   - **API:** configured `MERI_PEHCHAAN_JWKS_URL` and `MERI_PEHCHAAN_ISSUER`; internal lookup in `external_identities` and `principals`.
7. **The gateway returns a one-time authorization code to the app.** The gateway code is bound to the OAuth client, callback URI, PKCE challenge, and mapped principal. Unmapped or disabled identities are denied.
   - **OAuth mechanism:** gateway Authorization Code with PKCE.
   - **API:** browser redirect to the app's registered `redirect_uri`, including the gateway code and original OAuth `state`.
8. **The app redeems its code.** It submits the original PKCE verifier. The gateway verifies the verifier and consumes the one-time code, then returns an opaque gateway access token and rotating refresh token.
   - **OAuth mechanism:** gateway authorization-code token exchange.
   - **API:** `POST /token` with `grant_type=authorization_code`, the code, `redirect_uri`, and `code_verifier`.
9. **The app calls protected tools.** It sends the gateway access token as a bearer token. The gateway checks that the token is valid and its principal is active, applies that principal's rate limit, and checks the requested tool's upstream-server policy. Tool discovery omits disallowed tools, and direct calls are denied too.
   - **OAuth mechanism:** gateway bearer access-token use; no new grant per MCP request.
   - **API:** MCP `POST /mcp/` with `Authorization: Bearer <gateway-access-token>`; tool policy comes from `principal_server_access`.
10. **The app renews or revokes its session.** Access tokens last five minutes. Refresh tokens can last up to 30 days and rotate on each successful use. The app must replace the old refresh token with the new one. A refresh avoids repeating provider sign-in while valid; it does not extend the refresh token's maximum lifetime.
    - **OAuth mechanisms:** Refresh Token grant with rotation, or token revocation.
    - **APIs:** `POST /token` with `grant_type=refresh_token`; optional `POST /revoke`.

## How citizens and enterprise users get different policies

- **Anonymous caller:** can use public tools only. Uses `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE`, keyed by source address.
- **Authenticated citizen:** can use public tools without signing in, or sign in through Meri Pehchaan to use permitted protected tools. A citizen principal has its own rate and server-access policy.
- **Enterprise user:** uses the same Meri Pehchaan login. The administrator maps the verified subject to an enterprise principal and sets that principal's allowed servers and rate limit.
- **Hosted versus custom client:** changes how the OAuth client is registered and how its browser is opened. It does not change the Meri Pehchaan identity check or the gateway's policy checks.

Create or configure policy principals with the operator CLI, then link the provider subject only after verifying it through the approved identity administration process:

```powershell
mcp-admin create-enterprise --client-id acme --requests-per-minute 120 --allow-server hello --allow-server datetime
mcp-admin set-principal-policy --principal-type citizen --principal-id citizen-001 --requests-per-minute 30 --allow-server hello
mcp-admin link-identity --subject '<verified-sub>' --principal-type enterprise --principal-id acme
mcp-admin link-identity --subject '<verified-sub>' --principal-type citizen --principal-id citizen-001
```

The exact same provider subject must not be linked to two principals. The unique mapping is an explicit administrator decision. Disable a principal to reject future authentication and revoke its active gateway tokens:

```powershell
mcp-admin set-principal-active --principal-type citizen --principal-id citizen-001 --active false
```

## Configure Meri Pehchaan

Protected sign-in stays disabled until the gateway is registered and approved as a Meri Pehchaan partner application. The published partner specification describes Authorization Code, PKCE, and `openid`; service-specific URLs, callback registration, client credentials, issuer, and signing-key details must be supplied by the approved integration package. Do not guess the issuer or JWKS endpoint.

Configure the gateway's environment (use a secret manager for the client secret):

```dotenv
MERI_PEHCHAAN_ENABLED=true
MERI_PEHCHAAN_AUTHORIZATION_URL=https://<assigned-host>.meripehchaan.gov.in/public/oauth2/1/authorize
MERI_PEHCHAAN_TOKEN_URL=https://<assigned-host>.meripehchaan.gov.in/public/oauth2/2/token
MERI_PEHCHAAN_CALLBACK_URL=https://gateway.example.com/oauth/meri-pehchaan/callback
MERI_PEHCHAAN_CLIENT_ID=<partner-client-id>
MERI_PEHCHAAN_CLIENT_SECRET=<partner-client-secret>
MERI_PEHCHAAN_ISSUER=<exact-issuer-from-partner-configuration>
MERI_PEHCHAAN_JWKS_URL=<HTTPS-signing-key-endpoint-from-partner-configuration>
```

`MERI_PEHCHAAN_CALLBACK_URL` must exactly equal `GATEWAY_PUBLIC_URL/oauth/meri-pehchaan/callback` and must be registered with the provider. Public tools remain available if provider sign-in is disabled. Protected sign-in fails closed if provider configuration, token validation, subject mapping, principal status, or tool policy checks fail.

## Important distinction

The OAuth client ID identifies the software client (Claude, ChatGPT, LangGraph, CrewAI, or another app). The Meri Pehchaan subject identifies the person. The gateway policy principal identifies the citizen or enterprise policy grouping. These are separate identities and should not be mixed together.

Sources: [Meri Pehchaan API specification](https://meripehchaan.gov.in/assets/img/chose/Meri_Pehchaan%20API_Specificationv1.pdf), [Meri Pehchaan application onboarding](https://meripehchaan.gov.in/applicationonboarding), [NeGD project page](https://negd.gov.in/our_projects/meri-pehchaan-nsso/).
