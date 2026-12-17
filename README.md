# FastMCP Gateway

A beginner-friendly Python example of an MCP gateway. The gateway connects two MCP servers (hello and current date/time), exposes public and protected MCP endpoints, and applies SQLite-backed enterprise access and rate policies.

This project demonstrates two different enterprise login patterns:

1. A **custom application** keeps its enterprise secret on its own backend and exchanges it for a short-lived gateway token.
2. A **hosted MCP application** uses OAuth authorization code with PKCE. The gateway opens an interactive sign-in page and asks the user for the enterprise credentials. The hosted product does not receive the enterprise secret.

In this setup, the gateway is the OAuth authorization server for hosted apps. The enterprise ID and secret are the identity it verifies. This is organization-level identity: it does not identify which individual employee signed in.

## 1. What runs, and what the gateway exposes

| Service | Default port | Purpose |
| --- | ---: | --- |
| Hello MCP server | 8001 | Provides `hello_world` |
| Date/time MCP server | 8002 | Provides `current_datetime` in UTC |
| MCP gateway | 8000 | Exposes tools and applies authentication and enterprise policies |

The gateway creates two MCP connections:

- `/mcp/public` exposes only `hello_hello_world`. It does not require an access token. The gateway still applies an anonymous rate limit.
- `/mcp` exposes the protected hello and date/time tools. A valid token is required. The gateway checks the enterprise's server-access and request-rate policies before allowing access.

The protected gateway prefixes tool names with the upstream server name: `hello_hello_world` and `datetime_current_datetime`.

## 2. Main gateway APIs

| Path | What it is for |
| --- | --- |
| `POST /oauth/token` | Custom application's OAuth `client_credentials` token exchange. |
| `POST /api/v1/token` | Older JSON token exchange retained for existing custom clients. |
| OAuth metadata endpoint(s) | Describe the gateway authorization server and protected MCP resource so OAuth clients can find the right URLs. FastMCP publishes the standard metadata. |
| `POST /register` | Dynamic client registration: a hosted application registers its OAuth client details and callback URL. |
| `GET /authorize` | Starts authorization. FastMCP validates the hosted client's request and sends the browser to the gateway sign-in page. |
| `POST /token` | OAuth token endpoint used by hosted apps to exchange a one-time authorization code, or rotate a refresh token. This is distinct from the custom app endpoint `/oauth/token`. |
| `POST /revoke` | Revokes an OAuth access or refresh token when the hosted client signs out or discards it. |
| `GET /oauth/enterprise-login` | Shows the gateway's enterprise sign-in form during hosted-app authorization. |
| `POST /oauth/enterprise-login` | Checks submitted enterprise credentials and continues the OAuth flow. |
| `/mcp` | Protected MCP endpoint. It expects a bearer access token. |
| `/mcp/public` | Public MCP endpoint with the hello tool only. |
| `GET /health` | Basic liveness check. |

The OAuth paths above are provided by FastMCP at the gateway origin. The metadata path can include the MCP resource path depending on the server's mounted URL; clients should discover it instead of hard-coding metadata URLs. A hosted MCP client normally discovers the authorization server from the protected resource metadata; configure the client with the MCP URL, such as `https://gateway.example.com/mcp`, and use its built-in OAuth setup. The exact setup screen depends on the hosted product.

## 3. Project layout

```text
.
├── src/mcp_gateway/
│   ├── admin.py             # Operator CLI to create clients and change policies
│   ├── auth.py              # Per-tool access policy checks
│   ├── config.py            # Environment configuration and validation
│   ├── database.py          # SQLite schema, credentials, tokens, and policies
│   ├── gateway.py           # MCP endpoints, custom token APIs, and app startup
│   ├── oauth_provider.py    # Hosted-app OAuth authorization server and sign-in page
│   ├── rate_limit.py        # SQLite-backed HTTP rate limiting
│   ├── runtime.py           # Shared upstream server startup
│   └── servers/
│       ├── hello.py         # Hello MCP server
│       └── datetime.py      # Current date/time MCP server
├── notebooks/
│   └── authentication_scenarios.ipynb  # Commented custom MCP agent examples
├── compose.yaml             # Three-service local deployment with persistent DB
├── Dockerfile
├── pyproject.toml
└── .env.example
```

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

Open `notebooks/authentication_scenarios.ipynb`. It uses FastMCP's Python client as a small custom agent to list and call tools. Set `MCP_CLIENT_ID` and `MCP_CLIENT_SECRET` in the notebook process environment for the client-credentials example. The hosted OAuth example opens an interactive browser sign-in and is intended to be run when a browser can reach the gateway.

## 5. Create an enterprise client and its policies

An operator creates enterprise client credentials with `mcp-admin`. The command also creates the client's policies in SQLite:

- **Allowed MCP servers:** `hello` and/or `datetime`.
- **Request limit:** maximum authenticated MCP HTTP requests per minute.

For example, create a client allowed to use both upstream services, with a limit of 60 requests per minute:

```powershell
mcp-admin create-client --client-id sample-app --requests-per-minute 60 --allow-server hello --allow-server datetime
```

The CLI generates a random client secret and displays it once. Save it in a secret manager. The database stores a salted PBKDF2 hash of the secret, not the original. Do not put the secret in source control, logs, or a browser application's source. If you omit all `--allow-server` options, the client starts with no upstream access.

Change a client's policies later. This example allows only the hello service and raises the limit to 120 requests per minute:

```powershell
mcp-admin set-policy --client-id sample-app --requests-per-minute 120 --allow-server hello
```

Rotate a secret or disable a client to revoke its active tokens. Enable a disabled client again with:

```powershell
mcp-admin rotate-secret --client-id sample-app
mcp-admin disable-client --client-id sample-app
mcp-admin enable-client --client-id sample-app
```

## 6. Enterprise flow for custom applications

Use this flow when a custom application's **backend** can safely store the enterprise secret. Never put the secret in a browser or mobile app: those applications cannot keep it private.

### Step 1: Exchange the secret for a token

The application sends a form-encoded OAuth request. HTTP Basic authentication carries the client ID and secret:

```sh
curl --fail-with-body \
  -u 'sample-app:<stored-secret>' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'grant_type=client_credentials' \
  https://gateway.example.com/oauth/token
```

The gateway checks the credentials against SQLite and returns an opaque bearer token with a five-minute lifetime. “Opaque” means the application treats the token as a random string; it does not decode it. The gateway stores only a hash of the token.

### Step 2: Send the token with MCP requests

The custom application sends the token in the HTTP `Authorization` header:

```sh
curl -H 'Authorization: Bearer <access-token>' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  https://gateway.example.com/mcp
```

The gateway verifies the token, looks up the enterprise policies, and returns only tools the enterprise is allowed to use. Each tool call is checked again, so a caller cannot bypass policy by guessing a hidden tool name. When the token expires, the custom application repeats Step 1.

The `client_credentials` grant represents the enterprise application/account. It is not a sign-in for a particular employee.

## 7. Enterprise flow for hosted MCP applications

Hosted apps often run on a vendor's servers, so the end user cannot safely give them the enterprise secret. These clients use an interactive OAuth flow instead.

### What happens during hosted sign-in

1. Add the protected gateway MCP URL to the hosted product, for example `https://gateway.example.com/mcp`.
2. The hosted app discovers the gateway's OAuth authorization server and registers itself as an OAuth client. This registration describes the hosted application and its callback URL; it is separate from the enterprise client ID.
3. The hosted app starts authorization-code login with PKCE. PKCE is a proof that the application redeeming the authorization code is the same application that started the login. It helps prevent stolen authorization codes from being reused.
4. A browser opens the gateway's enterprise sign-in page. The user enters the enterprise client ID and secret there. The secret goes to the gateway over HTTPS; it is not entered into the hosted app's MCP settings.
5. The gateway checks the credentials and redirects a short-lived, one-use authorization code back to the registered hosted-app callback.
6. The hosted app exchanges that code for an access token. The access token lasts five minutes. A refresh token can be exchanged for a new access token without asking the user to sign in again; refresh tokens rotate when used.
7. The hosted app sends the access token with MCP calls. The gateway applies the same enterprise server-access and rate-limit policies as it does for a custom app.

To make the hosted flow work outside your development computer, deploy the gateway behind HTTPS and set `GATEWAY_PUBLIC_URL` to its externally reachable origin, without a trailing path. For example:

```dotenv
GATEWAY_PUBLIC_URL=https://gateway.example.com
```

The hosted MCP product must support OAuth authorization code with PKCE and dynamic client registration. Hosted product configuration screens differ, so follow its instructions for connecting to an OAuth-protected MCP server. Keep the enterprise secret only with the enterprise operator and gateway sign-in flow.

### Important identity limitation

The current gateway verifies the enterprise's shared client ID and secret. Therefore, it knows which **enterprise account** has access, but it cannot tell which employee entered the credentials. The gateway's tool and rate policies are applied to that enterprise. For individual employee sign-in, per-person audit logs, or employee offboarding, connect a real enterprise identity provider such as the organization's SSO system instead of sharing one enterprise secret with employees.

## 8. Public tools and citizen access

The public hello tool can be used without a token or anonymous credential:

```sh
curl -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  https://gateway.example.com/mcp/public
```

Public and protected tools use separate MCP endpoints. This keeps the public endpoint limited to the explicitly public hello tool while the protected endpoint requires authentication. Anonymous public access is still rate limited to reduce accidental or abusive traffic.

Citizen sign-in for protected tools is not implemented yet. Meri Pehchaan partner onboarding has not been completed, so the project does not have the approved integration endpoints, credentials, or token-verification details. Do not treat an unverified or merely decoded identity token as proof of a citizen's identity. After onboarding, the integration must validate the provider's signature, issuer, audience, expiry, and other official requirements before issuing a gateway token. See the [official Meri Pehchaan API specification](https://meripehchaan.gov.in/assets/img/chose/Meri_Pehchaan%20API_Specificationv1.pdf).

Until that citizen integration exists, citizens can use the anonymous public hello tool; protected tools require enterprise credentials through one of the flows above.

## 9. How the gateway policies work

- **Authentication:** access tokens are random bearer strings. SQLite stores token hashes. Unknown, expired, revoked, or disabled-enterprise tokens are rejected.
- **Five-minute access tokens:** both custom and hosted enterprise access tokens last five minutes. Custom applications obtain another token with client credentials. Hosted apps can use their rotating refresh token.
- **Server access:** SQLite records whether each enterprise may use the hello and/or date/time MCP server. The gateway hides disallowed tools during tool discovery and denies direct attempts to call them.
- **Enterprise rate limit:** `requests_per_minute` counts HTTP requests to the authenticated MCP endpoint, including initialization and tool discovery as well as tool calls. Exceeding the configured limit returns HTTP 429 with a `Retry-After` header.
- **Public rate limit:** `/mcp/public` permits up to 60 requests per source address per minute. The database stores a hash of the address rather than the address itself.
- **Credential attempt limit:** token and hosted sign-in attempts are limited to 20 per source address per minute. A failed login uses a generic error so callers cannot tell whether an enterprise ID exists.
- **Live policy changes:** access and rate policies are checked against SQLite during requests, so policy changes apply to already-issued tokens. Disabling an enterprise revokes its tokens.

The default rate-limit windows use SQLite and are suitable for a single gateway instance with a persistent local volume. SQLite is not a shared policy store for a multi-node deployment; use a shared database and rate-limit service if you scale to multiple gateway instances.

When the gateway is behind a reverse proxy, it normally sees the proxy's address as the source. Apply network-level rate limiting at the proxy as well. Forwarded client-address headers should only be trusted when the proxy is configured to overwrite them; otherwise a caller could forge them.

## 10. Run with Docker Compose

Build and start all three services:

```sh
docker compose up --build -d
```

By default only the gateway is published, bound to `127.0.0.1:8000`; the upstream MCP servers stay on the private Compose network. SQLite is persisted in the `gateway-data` volume. Create an enterprise client inside the gateway container:

```sh
docker compose exec gateway mcp-admin create-client --client-id sample-app --requests-per-minute 60 --allow-server hello --allow-server datetime
```

Stop the services with `docker compose down`. The database volume remains. Keep it if you want to retain clients and policies. Remove it only when you intend to delete that data.

For hosted apps, terminate TLS at a reverse proxy or load balancer, set `GATEWAY_PUBLIC_URL` to the public HTTPS URL, and publish the gateway through that proxy. The default Compose port is localhost-only. Change `GATEWAY_BIND_ADDRESS` only when the host firewall and TLS proxy control external access. The gateway and its sign-in page must not receive enterprise credentials over public plain HTTP.

## 11. Configuration reference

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

The upstream MCP servers do not authenticate requests. Keep them on a private network reachable only by the gateway.
