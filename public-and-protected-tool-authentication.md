# Public and protected tool authentication

Custom apps and hosted apps connect to the MCP gateway. The gateway checks identity and applies the policy for the requested tools.

## Public tools: optional enterprise sign-in

Anyone can call public tools at `/mcp/public/` without signing in. Those calls use the anonymous rate limit.

An enterprise user can choose to sign in with their organization's identity provider to receive enterprise-specific public-tool policies. The app starts OAuth 2.0 Authorization Code with PKCE at the gateway and requests the `mcp:public` scope. The gateway signs the user in with the configured enterprise OIDC provider, validates its response, maps the verified issuer and tenant ID to an enterprise policy, and gives the app a short-lived **gateway** token. The app sends that token to `/mcp/public/`; the gateway applies the enterprise policy.

The enterprise identity-provider client ID and secret are configured only on the gateway. Hosted apps never receive them. If the user does not sign in, or the hosted app cannot request the `mcp:public` scope, the gateway applies the anonymous policy.

## Protected tools: Meri Pehchaan sign-in

Every person must sign in through Meri Pehchaan before using a protected tool. The app requests the `mcp:tools` scope using OAuth 2.0 Authorization Code with PKCE. The gateway redirects the user's browser to Meri Pehchaan, validates the response, and maps the verified subject to an active citizen or enterprise policy. The gateway then gives the app its own gateway token for protected tools.

When the app calls `/mcp/`, the gateway checks that token, the principal's tool permissions, and the principal's rate limit. The enterprise-IdP token for public tools cannot be used on this protected endpoint.

## Keep the tokens separate

- A token with `mcp:public` is for public tools only.
- A token with `mcp:tools` is issued only after Meri Pehchaan sign-in and the gateway's policy check.
- Both hosted and custom apps use the gateway's OAuth flow. The app receives a gateway token; it does not receive the provider's raw token or client secret.
- Meri Pehchaan and the enterprise IdP must be configured before their respective sign-in flows can be used. Anonymous public access remains available while either provider is unconfigured.
