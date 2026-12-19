# Authentication mechanism: public and protected MCP tools

This guide explains how custom and hosted MCP apps connect to the gateway, how identity is checked, and how the gateway chooses a policy. In simple terms, authentication checks who signed in; authorization decides which tools that identity may use.

## The main parts

- **MCP app:** a custom client such as LangGraph or CrewAI, or a hosted product such as Claude or ChatGPT.
- **MCP gateway:** the OAuth authorization server and the service that checks tool policies and rate limits.
- **Enterprise identity provider:** the organization's OIDC sign-in service. This is used only when an enterprise user wants enterprise-specific policies for public tools.
- **Meri Pehchaan:** the identity provider every user must use before calling protected tools.
- **Policy principal:** the gateway record that says whether an authenticated person belongs to a citizen or enterprise policy group.

The identity providers prove identity. The gateway validates their signed ID tokens, maps trusted identity values to policy principals, and issues its own gateway access tokens. Apps never receive the identity providers' client secrets.

## At a glance

| What the user wants | Sign-in | OAuth scope | MCP endpoint | Gateway decision |
| --- | --- | --- | --- | --- |
| Public tools without sign-in | None | None | `/mcp/public/` | Anonymous rate limit and public tool set |
| Public tools with enterprise policy | Enterprise OIDC sign-in (optional) | `mcp:public` | `/mcp/public/` | Enterprise public policy and rate limit |
| Protected tools | Meri Pehchaan sign-in (required for all users) | `mcp:tools` | `/mcp/` | Mapped citizen or enterprise tool policy and rate limit |

## Public tools

### Anonymous access

1. The app connects to `/mcp/public/` without a bearer token.
   - **OAuth mechanism:** none.
   - **MCP API:** `POST /mcp/public/` with normal MCP messages such as `initialize`, `tools/list`, and `tools/call`.
2. The gateway exposes only public tools and applies `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE`, keyed by source address.
   - **OAuth mechanism:** none; this is gateway rate limiting.
   - **API behavior:** over-limit requests receive HTTP `429` and `Retry-After`.

### Enterprise-specific public access

Public tools remain available without sign-in. An enterprise user can optionally sign in through the enterprise identity provider when they want the gateway to use enterprise-specific public policies.

1. The app discovers the gateway's OAuth endpoints. If needed, it registers as an OAuth client with `POST /register`.
   - **OAuth mechanisms:** authorization-server metadata discovery and optionally Dynamic Client Registration.
   - **API:** metadata GET endpoints and `POST /register`.
2. The app starts OAuth Authorization Code with PKCE, asking for the single scope `mcp:public`.
   - **OAuth mechanism:** OAuth 2.0 Authorization Code with PKCE using `S256`.
   - **API:** `GET /authorize` with the client's redirect URI, state, and PKCE challenge.
3. The gateway redirects the user's browser to the configured enterprise identity provider. The user signs in with their company account.
   - **Identity mechanism:** OIDC Authorization Code with PKCE; the gateway sends a nonce and checks it in the ID token.
   - **API:** gateway `/oauth/enterprise-idp/login`, then the configured enterprise IdP authorization endpoint.
4. The identity provider returns an authorization code to the gateway. The gateway exchanges it server-to-server and validates the ID token's signature, issuer, audience, expiry, nonce, and configured tenant claim.
   - **OAuth/OIDC mechanisms:** authorization-code exchange and ID-token validation.
   - **APIs:** `/oauth/enterprise-idp/callback`, configured `ENTERPRISE_IDP_TOKEN_URL`, and configured `ENTERPRISE_IDP_JWKS_URL`.
5. The gateway combines the verified issuer and tenant ID and looks up the administrator-managed enterprise mapping. It returns a one-time gateway authorization code to the app.
   - **Authorization decision:** only a mapped, active enterprise principal is accepted.
   - **API:** internal `external_identities` and `principals` lookup, followed by redirect to the app's registered callback.
6. The app redeems its code and PKCE verifier at `POST /token`. The gateway returns a short-lived gateway token with only `mcp:public` scope.
   - **OAuth mechanism:** gateway authorization-code token exchange.
   - **API:** `POST /token` with `grant_type=authorization_code`.
7. The app calls `/mcp/public/` with `Authorization: Bearer <gateway-token>`. The gateway applies the mapped enterprise principal's rate policy.
   - **OAuth mechanism:** gateway bearer-token use; no new OAuth grant per MCP request.
   - **MCP API:** `POST /mcp/public/`.

The enterprise IdP client ID and secret are credentials for the gateway's OIDC client. They are stored in the gateway's deployment environment or secret manager and are never sent to the hosted or custom MCP app. If enterprise sign-in is disabled, or a hosted product cannot request `mcp:public`, public calls still work anonymously and receive the anonymous policy.

## Protected tools

Every user, citizen or enterprise, must authenticate through Meri Pehchaan before using protected tools.

1. The app discovers the gateway's OAuth endpoints and registers if required.
   - **OAuth mechanisms:** metadata discovery and optionally Dynamic Client Registration.
   - **APIs:** metadata GET endpoints and `POST /register`.
2. The app requests the single scope `mcp:tools` with Authorization Code and PKCE.
   - **OAuth mechanism:** OAuth 2.0 Authorization Code with PKCE (`S256`).
   - **API:** gateway `GET /authorize`.
3. The gateway redirects the user's browser to Meri Pehchaan. The user signs in there.
   - **Identity mechanism:** Meri Pehchaan's approved OIDC/OAuth sign-in.
   - **APIs:** gateway `/oauth/meri-pehchaan/login`, then the configured Meri Pehchaan authorization endpoint.
4. Meri Pehchaan returns an authorization code. The gateway exchanges it and validates the ID token's signature, issuer, audience, expiry, and subject using its configured JWKS trust settings.
   - **OAuth/OIDC mechanisms:** provider authorization-code exchange and ID-token validation.
   - **APIs:** `/oauth/meri-pehchaan/callback`, configured `MERI_PEHCHAAN_TOKEN_URL`, and `MERI_PEHCHAAN_JWKS_URL`.
5. The gateway maps the verified subject to an active citizen or enterprise principal. An operator manages this mapping; Meri Pehchaan does not by itself decide enterprise membership.
   - **Authorization decision:** gateway policy lookup for the mapped principal.
   - **API:** internal identity and principal lookup, then redirect to the app's registered callback with a one-time code.
6. The app redeems the code and verifier at `POST /token`. The gateway issues a short-lived token with only `mcp:tools` scope and a rotating refresh token.
   - **OAuth mechanisms:** authorization-code exchange and, later, refresh-token rotation.
   - **API:** `POST /token` with `grant_type=authorization_code` or `grant_type=refresh_token`.
7. The app sends the gateway token to `/mcp/`. The gateway checks token scope, principal status, rate limit, and tool/server policy.
   - **OAuth mechanism:** gateway bearer-token use.
   - **MCP API:** `POST /mcp/` with `Authorization: Bearer <gateway-token>`.

A token with `mcp:public` cannot access `/mcp/`. The protected MCP server requires `mcp:tools`, and the gateway checks the principal's tool policy for each protected operation.

## How enterprise and citizen policies are selected

- **Anonymous caller:** no identity is known; public requests use the anonymous policy. The gateway cannot prove that an anonymous caller is a citizen.
- **Enterprise public caller:** enterprise IdP verifies the user's sign-in. The gateway maps the exact OIDC issuer and configured tenant claim to an enterprise principal and applies that enterprise policy.
- **Citizen protected caller:** Meri Pehchaan verifies the person. The administrator maps the provider `sub` to a citizen principal and the gateway applies that policy.
- **Enterprise protected caller:** the user also signs in through Meri Pehchaan for protected access. The verified subject must be mapped by an administrator to an enterprise principal; the public enterprise IdP token alone is not enough.
- **Hosted versus custom app:** both use the same gateway OAuth flows. They differ in how they open the browser and handle their callback. Enterprise public sign-in requires the client to request `mcp:public`; if a hosted product cannot do that, its public calls stay anonymous.

Create enterprise and citizen principals, then map identity values only after verifying them through the appropriate identity-provider administration process:

```powershell
mcp-admin create-enterprise --client-id acme --requests-per-minute 120 --allow-server hello --allow-server datetime
mcp-admin set-principal-policy --principal-type citizen --principal-id citizen-001 --requests-per-minute 30 --allow-server hello
mcp-admin link-identity --provider enterprise-idp --subject 'https://idp.example.com/<issuer>|<tenant-id>' --principal-type enterprise --principal-id acme
mcp-admin link-identity --provider meri-pehchaan --subject '<verified-sub>' --principal-type citizen --principal-id citizen-001
```

For Meri Pehchaan, the mapping key is the verified `sub`. For enterprise OIDC, it is the exact configured issuer followed by `|` and the verified tenant claim. The tenant claim defaults to `tid` and can be changed to match the provider.

## Provider configuration placeholders

The actual provider URLs, issuer values, client registrations, secrets, and signing-key endpoints must come from the relevant identity-provider administrator or approved onboarding. Leave each provider disabled until those values are available. The enterprise IdP client credentials are for the gateway only; they are not app credentials.

Enterprise OIDC settings use `ENTERPRISE_IDP_*`; protected Meri Pehchaan settings use `MERI_PEHCHAAN_*`. See `.env.example` and the README configuration table for the full list. Callback URLs must exactly match `GATEWAY_PUBLIC_URL` plus `/oauth/enterprise-idp/callback` or `/oauth/meri-pehchaan/callback`, respectively. Production URLs must use HTTPS.

Sources: [Meri Pehchaan API specification](https://meripehchaan.gov.in/assets/img/chose/Meri_Pehchaan%20API_Specificationv1.pdf), [Meri Pehchaan application onboarding](https://meripehchaan.gov.in/applicationonboarding), [NeGD project page](https://negd.gov.in/our_projects/meri-pehchaan-nsso/).
