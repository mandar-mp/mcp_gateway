# FastMCP Gateway

A beginner-friendly Python example of an MCP gateway. It connects two MCP servers (hello and current date/time), exposes separate public and protected MCP endpoints, and applies SQLite-backed citizen and enterprise access and rate policies.

This project supports enterprise users and citizens through custom MCP clients and hosted MCP applications. Public tools work without identity-provider sign-in under an anonymous rate limit. Protected tools require an interactive Meri Pehchaan sign-in, after which the gateway applies administrator-managed principal and tool policies.

## 1. What runs, and what the gateway exposes

| Service | Default port | Purpose |
| --- | ---: | --- |
| Hello MCP server | 8001 | Provides `hello_world` |
| Date/time MCP server | 8002 | Provides `current_datetime` in UTC |
| MCP gateway | 8000 | Exposes tools and applies authentication and enterprise policies |

The gateway exposes two MCP connections:

- `/mcp/public/` exposes only `hello_hello_world`. It does not require an identity-provider sign-in. The gateway applies an anonymous rate limit, or a mapped principal's limit when a valid optional bearer token is supplied.
- `/mcp/` exposes protected hello and date/time tools. A valid gateway token from the Meri Pehchaan OAuth flow is required. The gateway checks the signed-in citizen or enterprise principal's server-access and request-rate policies.

The protected gateway prefixes tool names with the upstream server name: `hello_hello_world` and `datetime_current_datetime`.

## 2. Main gateway APIs

| Path | What it is for |
| --- | --- |
| OAuth metadata endpoint(s) | Describe the gateway authorization server and protected MCP resource so OAuth clients can find the right URLs. FastMCP publishes the standard metadata. |
| `POST /register` | Dynamic client registration: a hosted application registers its OAuth client details and callback URL. |
| `GET /authorize` | Starts Authorization Code with PKCE. Scope `mcp:public` selects the enterprise IdP; scope `mcp:tools` selects Meri Pehchaan. |
| `POST /token` | Exchanges an authorization code or rotates a refresh token. |
| `POST /revoke` | Revokes an OAuth access or refresh token when the hosted client signs out or discards it. |
| `GET /oauth/meri-pehchaan/login` and `/oauth/meri-pehchaan/callback` | Sign in through Meri Pehchaan for protected tools. |
| `GET /oauth/enterprise-idp/login` and `/oauth/enterprise-idp/callback` | Sign in through the configured enterprise OIDC provider for enterprise-specific public-tool policies. |
| `POST /oauth/token`, `POST /api/v1/token` | Retired machine-token endpoints. They return `unsupported_grant_type`; protected access requires a user authorization-code flow. |
| `/mcp/` | Protected MCP endpoint. It expects a bearer access token. |
| `/mcp/public/` | Public MCP endpoint with the hello tool only. |
| `GET /health` | Basic liveness check. |

The OAuth paths above are provided by FastMCP at the gateway origin. The metadata path can include the MCP resource path depending on the server's mounted URL; clients should discover it instead of hard-coding metadata URLs. Hosted MCP clients discover OAuth from the protected MCP URL, such as `https://gateway.example.com/mcp`, and use the product's built-in OAuth setup.

## 3. Project layout

The Python source uses packages grouped by responsibility. Deployment and tool configuration files remain at the repository root so local development and Docker Compose use the same settings.

```text
.
|-- src/mcp_gateway/
|   |-- api/gateway.py           # FastAPI app, MCP mounts, OAuth routes
|   |-- auth/
|   |   |-- authorization.py     # Per-tool access policy
|   |   |-- meri_pehchaan.py     # Provider OAuth/OIDC integration
|   |   `-- oauth_provider.py    # Gateway OAuth authorization server
|   |-- cli/admin.py             # mcp-admin operator command
|   |-- middleware/rate_limit.py # Public and authenticated request limits
|   |-- servers/                 # Upstream MCP services and shared runtime
|   |-- storage/database.py      # SQLite schema and persistence
|   |-- config.py                # Environment loading and validation
|   |-- gateway.py               # Backward-compatible gateway import
|   `-- admin.py                 # Backward-compatible admin import
|-- notebooks/authentication_scenarios.ipynb
|-- data/                        # Local SQLite data (created at runtime)
|-- .env                         # Local settings and secrets; do not commit
|-- .env.example                 # Safe configuration template
|-- compose.yaml                 # Three-service deployment configuration
|-- Dockerfile
`-- pyproject.toml                # Dependencies, package discovery, CLI entries
```

The main dependency direction is: API and CLI layers call authentication, middleware, and storage components; MCP service modules share the server runtime and configuration. Database access stays in `storage`, while OAuth and tool authorization stay in `auth`.

The detailed flow for public tools, protected tools, enterprise clients, and citizens is in [authentication mechanism.md](authentication%20mechanism.md).

## 4. Install and run locally

Requires Python 3.11 or later. In PowerShell, from the project folder:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
Copy-Item .env.example .env
```

Start the three services in three terminals. Activate the virtual environment in each terminal:

```powershell
python -m mcp_gateway.servers.hello
```

```powershell
python -m mcp_gateway.servers.datetime
```

```powershell
mcp-gateway
```

By default, services bind to `127.0.0.1`. The gateway creates the SQLite database at `data/gateway.sqlite3` the first time it starts. The `.env` file is for local configuration and should not contain secrets that are committed to Git.

### Run the example notebook

Install the optional notebook dependencies, then start JupyterLab:

```powershell
python -m pip install -e ".[notebook]"
jupyter lab
```

Open `notebooks/authentication_scenarios.ipynb`. It demonstrates anonymous public access and protected OAuth with Authorization Code and PKCE. Protected examples require Meri Pehchaan onboarding and an operator-managed identity mapping. Enterprise-specific public sign-in also requires an enterprise OIDC provider configuration and tenant mapping.

## 5. Create policy principals and map identity-provider values

The gateway does not infer enterprise membership from a citizen identity token. An operator links each verified Meri Pehchaan `sub` claim to a policy principal. This lets the gateway apply separate enterprise and citizen tool permissions and request limits.

Create an enterprise principal. The command creates a gateway policy record and does not create login credentials:

```powershell
mcp-admin create-enterprise --client-id acme --requests-per-minute 120 --allow-server hello --allow-server datetime
```

Create a citizen principal and set its policies:

```powershell
mcp-admin set-principal-policy --principal-type citizen --principal-id citizen-001 --requests-per-minute 30 --allow-server hello
```

Link a verified Meri Pehchaan subject to one of those principals. Obtain the exact stable `sub` through an approved enrollment or identity administration process. Do not copy an unverified claim from an unsigned or decoded-only token:

```powershell
mcp-admin link-identity --subject '<verified-sub>' --principal-type enterprise --principal-id acme
mcp-admin link-identity --subject '<verified-sub>' --principal-type citizen --principal-id citizen-001
```

For public-tool enterprise sign-in, map the enterprise identity provider's exact issuer and tenant ID to the enterprise principal. The tenant claim name is configurable; the gateway uses its verified issuer plus that claim as the mapping key:

```powershell
mcp-admin link-identity --provider enterprise-idp --subject 'https://idp.example.com/<issuer>|<tenant-id>' --principal-type enterprise --principal-id acme
```

This mapping is only trusted when the gateway has validated the enterprise IdP's signed ID token. Do not use a client ID or an unverified company name as the enterprise identity.

A subject must be linked before that user can sign in for protected tools. Disabling a principal revokes its federated gateway tokens:

```powershell
mcp-admin set-principal-active --principal-type citizen --principal-id citizen-001 --active false
mcp-admin disable-client --client-id acme
```

## 6. Custom apps: public and protected tools

A custom app such as LangGraph or CrewAI can call public tools anonymously. If an enterprise user wants enterprise-specific public policies, the app starts OAuth 2.0 Authorization Code with PKCE using scope `mcp:public`. The gateway sends the browser to the configured enterprise identity provider, validates the ID token, maps its issuer and tenant to an enterprise principal, and issues a gateway token limited to public tools. The gateway's enterprise IdP client credentials stay in the gateway's environment; the app never receives them.

For protected tools, the same app uses scope `mcp:tools`. The gateway sends the browser to Meri Pehchaan, validates the returned identity, maps the stable provider subject to an active citizen or enterprise principal, and issues a gateway token for protected tools. The gateway checks the token's scope, principal, rate limit, and tool policy at `/mcp/`.

For both sign-in choices, the custom app discovers OAuth metadata, registers through `POST /register` if needed, uses `GET /authorize` with PKCE, and redeems its one-time code at `POST /token`. Access tokens last five minutes; rotating refresh tokens can keep a session active for up to 30 days. Public-only tokens cannot call `/mcp/`.

## 7. Hosted apps: public and protected tools

Hosted apps such as Claude or ChatGPT use the same gateway OAuth flows and never receive either identity provider's client secret. Public tools remain available without sign-in. To get enterprise-specific public policies, the hosted app must support OAuth scope `mcp:public`; the gateway then redirects the user to the enterprise IdP and returns a public-only gateway token. If the hosted product cannot request that scope, public calls use the anonymous policy.

For protected tools, the hosted app requests scope `mcp:tools`; the gateway redirects the user to Meri Pehchaan and returns a gateway token only after the administrator-managed subject mapping succeeds. The hosted product receives a gateway token, not a provider password or raw provider ID token.

The gateway issues access tokens for five minutes and refresh tokens for up to 30 days. Refresh tokens rotate on use. Identity-provider SSO may avoid another credential prompt. New sign-in is needed when the refresh session expires, is revoked, or reauthentication is required.

## 8. Public tools: no Meri Pehchaan sign-in

Public tools are on a separate MCP endpoint (`/mcp/public/`). Anyone can use them anonymously without signing in. Anonymous requests are rate-limited by source address using `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE` (60 per minute by default). An enterprise user can optionally sign in through the enterprise IdP to receive enterprise-specific public policies and rate limits.

The enterprise sign-in uses OAuth scope `mcp:public` and the gateway's enterprise OIDC client. The gateway validates the signed ID token, including issuer, audience, expiry, nonce, and configured tenant claim, then finds the issuer-plus-tenant mapping. It issues its own short-lived gateway token. The app sends that token to `/mcp/public/`; the gateway applies the mapped enterprise principal's rate limit. A previously issued Meri Pehchaan gateway token may also be sent optionally to use that signed-in user's policy. Public-only tokens cannot access protected tools.

When a user selects a protected feature, the application must start the OAuth/Meri Pehchaan flow above and call `/mcp/` using its gateway token. Public and protected tools are not mixed on one endpoint, so a caller cannot use the anonymous endpoint to discover or invoke protected tools.

## 9. Meri Pehchaan configuration and onboarding

Register the gateway as an approved Meri Pehchaan application before enabling protected sign-in. The official partner specification documents OAuth 2.0 Authorization Code, PKCE, and an `openid` scope that returns an ID token. Its service-specific authorization and token URLs, callback registration, client credentials, issuer, and signing-key/JWKS details must come from the approved partner integration package. [Meri Pehchaan API specification](https://meripehchaan.gov.in/assets/img/chose/Meri_Pehchaan%20API_Specificationv1.pdf), [Meri Pehchaan application onboarding](https://meripehchaan.gov.in/applicationonboarding)

Set the provider values in the deployment environment or local `.env` file. Never commit the client secret. `MERI_PEHCHAAN_CALLBACK_URL` must exactly match `GATEWAY_PUBLIC_URL` plus `/oauth/meri-pehchaan/callback`; both must use the public HTTPS origin in production.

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

The gateway fails closed for protected sign-in if Meri Pehchaan is disabled, misconfigured, cannot validate the ID token, or returns a subject with no active policy mapping. Meri Pehchaan identifies a person; the administrator-managed mapping determines the citizen or enterprise policy.

## Enterprise identity provider configuration

Enterprise public-tool sign-in is optional. Until the organization selects an OIDC provider and supplies its integration values, leave `ENTERPRISE_IDP_ENABLED=false`. The enterprise IdP client ID and secret below belong only to the gateway's confidential OIDC client and must be stored in a deployment secret manager. They are never given to custom or hosted MCP apps. Configure the provider's exact issuer, HTTPS endpoints, signing-key URL, and tenant claim with the identity administrator. Register the callback as `GATEWAY_PUBLIC_URL/oauth/enterprise-idp/callback`.

After configuration, map each verified issuer and tenant ID to an enterprise principal with `mcp-admin link-identity --provider enterprise-idp --subject '<issuer>|<tenant-id>' --principal-type enterprise --principal-id <enterprise-id>`. The tenant claim defaults to `tid` and can be changed to match the provider's validated ID token.
## 10. How the gateway policies work

- **Authentication:** gateway access tokens are random bearer strings. SQLite stores their hashes. Unknown, expired, revoked, or disabled-principal tokens are rejected.
- **Five-minute access tokens:** custom and hosted apps use the same OAuth Authorization Code with PKCE flow and receive short-lived access tokens plus rotating refresh tokens. There is no client-credentials bypass for protected human tools.
- **Principal and tool access:** an operator maps a verified Meri Pehchaan subject to an active `enterprise` or `citizen` principal. SQLite policies determine which upstream servers' tools that principal can discover and call.
- **Principal rate limit:** `requests_per_minute` counts HTTP requests to authenticated MCP endpoints, including initialization and tool discovery. Enterprise and signed-in citizen principals can have different limits.
- **Anonymous public rate limit:** `/mcp/public/` permits the configured `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE` (60 by default) per source address. A valid optional gateway bearer instead uses its mapped principal's limit.
- **Sign-in attempt limit:** Meri Pehchaan sign-in attempts are limited per source address. A failed identity check does not expose provider tokens or responses in the browser page.
- **Live policy changes:** principal status, tool access, and rate policies are checked against SQLite during requests, so updates apply to existing tokens. Disabling a principal invalidates its access and refresh tokens.

The default rate-limit windows use SQLite and are suitable for a single gateway instance with a persistent local volume. SQLite is not a shared policy store for a multi-node deployment; use a shared database and rate-limit service if you scale to multiple gateway instances.

When the gateway is behind a reverse proxy, it normally sees the proxy's address as the source. Apply network-level rate limiting at the proxy as well. Forwarded client-address headers should only be trusted when the proxy is configured to overwrite them; otherwise a caller could forge them.

## 11. Run with Docker Compose

Build and start all three services:

```sh
docker compose up --build -d
```

By default only the gateway is published, bound to `127.0.0.1:8000`; the upstream MCP servers stay on the private Compose network. SQLite is persisted in the `gateway-data` volume. Create an enterprise client inside the gateway container:

```sh
docker compose exec gateway mcp-admin create-enterprise --client-id acme --requests-per-minute 120 --allow-server hello --allow-server datetime
```

Stop the services with `docker compose down`. The database volume remains. Keep it if you want to retain clients and policies. Remove it only when you intend to delete that data.

For hosted apps, terminate TLS at a reverse proxy or load balancer, set `GATEWAY_PUBLIC_URL` to the public HTTPS URL, and publish the gateway through that proxy. Put provider values in `.env` or a deployment secret manager; Compose passes the configured `MERI_PEHCHAAN_*` and `ENTERPRISE_IDP_*` values only to the gateway. The default Compose port is localhost-only. Change `GATEWAY_BIND_ADDRESS` only when the host firewall and TLS proxy control external access. The gateway and its sign-in page must not receive identity-provider credentials over public plain HTTP.

## 12. Configuration reference

Set values in `.env` for local development or in the deployment environment. Environment variables take precedence over `.env` values.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_HOST` | `127.0.0.1` | Listener address shared by the local services |
| `HELLO_PORT` | `8001` | Hello MCP server port |
| `DATETIME_PORT` | `8002` | Date/time MCP server port |
| `GATEWAY_PORT` | `8000` | Gateway port |
| `GATEWAY_PUBLIC_URL` | `http://127.0.0.1:8000` | Public gateway origin used in OAuth links and discovery; use HTTPS in deployment |
| `HELLO_MCP_URL` | `http://127.0.0.1:8001/mcp` | Hello upstream URL used by the gateway |
| `DATETIME_MCP_URL` | `http://127.0.0.1:8002/mcp` | Date/time upstream URL used by the gateway |
| `DATABASE_PATH` | `data/gateway.sqlite3` | SQLite database path |
| `GATEWAY_BIND_ADDRESS` | `127.0.0.1` | Host-side address used by Docker Compose to publish the gateway |
| `PUBLIC_ANONYMOUS_RATE_LIMIT_PER_MINUTE` | `60` | Anonymous request limit for the public MCP endpoint |
| `MERI_PEHCHAAN_ENABLED` | `false` | Enables the configured Meri Pehchaan OIDC sign-in flow |
| `MERI_PEHCHAAN_AUTHORIZATION_URL` | unset | Authorization endpoint assigned during partner onboarding |
| `MERI_PEHCHAAN_TOKEN_URL` | unset | Token endpoint assigned during partner onboarding |
| `MERI_PEHCHAAN_CALLBACK_URL` | unset | Public HTTPS callback registered for the gateway |
| `MERI_PEHCHAAN_CLIENT_ID` | unset | Gateway's provider client identifier |
| `MERI_PEHCHAAN_CLIENT_SECRET` | unset | Gateway's provider client secret; keep in a secret store |
| `MERI_PEHCHAAN_ISSUER` | unset | Exact OIDC issuer assigned during partner onboarding |
| `MERI_PEHCHAAN_JWKS_URL` | unset | HTTPS signing-key URL assigned during partner onboarding |
| `ENTERPRISE_IDP_ENABLED` | `false` | Enables enterprise OIDC login for enterprise-specific public-tool policies |
| `ENTERPRISE_IDP_AUTHORIZATION_URL` | unset | Enterprise IdP authorization endpoint |
| `ENTERPRISE_IDP_TOKEN_URL` | unset | Enterprise IdP token endpoint |
| `ENTERPRISE_IDP_CALLBACK_URL` | unset | Public HTTPS callback; must match gateway public URL plus `/oauth/enterprise-idp/callback` |
| `ENTERPRISE_IDP_CLIENT_ID` | unset | Gateway's confidential OIDC client ID at the enterprise IdP |
| `ENTERPRISE_IDP_CLIENT_SECRET` | unset | Gateway-only OIDC client secret; keep in a deployment secret manager |
| `ENTERPRISE_IDP_ISSUER` | unset | Exact OIDC issuer configured by the enterprise IdP administrator |
| `ENTERPRISE_IDP_JWKS_URL` | unset | HTTPS signing-key URL used to validate enterprise ID tokens |
| `ENTERPRISE_IDP_TENANT_CLAIM` | `tid` | ID-token claim containing the enterprise tenant/organization ID |
| `ENTERPRISE_IDP_SCOPES` | `openid profile email` | OIDC scopes requested by the gateway |
| `ENTERPRISE_IDP_ALLOWED_ALGORITHMS` | `RS256` | Explicit ID-token signing algorithms accepted from this provider |
| `ENTERPRISE_IDP_TOKEN_AUTH_METHOD` | `client_secret_basic` | Token endpoint client authentication (`client_secret_basic` or `client_secret_post`) |

The upstream MCP servers do not authenticate requests. Keep them on a private network reachable only by the gateway.
