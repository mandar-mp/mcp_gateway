"""Command-line administration for client credentials and SQLite policies."""

from __future__ import annotations

import argparse
import re
import secrets
import sys

from mcp_gateway.database import (
    ALLOWED_SERVERS,
    GatewayDatabase,
    hash_client_secret,
)

_CLIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
_MAX_REQUESTS_PER_MINUTE = 1_000_000


def _validate_values(client_id: str, requests_per_minute: int | None = None) -> None:
    if not _CLIENT_ID_PATTERN.fullmatch(client_id):
        raise ValueError("Client ID must be 1-128 characters: letters, digits, . _ : @ -")
    if (
        requests_per_minute is not None
        and not 1 <= requests_per_minute <= _MAX_REQUESTS_PER_MINUTE
    ):
        raise ValueError(f"Rate limit must be between 1 and {_MAX_REQUESTS_PER_MINUTE} per minute")


def _new_secret() -> str:
    return secrets.token_urlsafe(32)


def main() -> None:
    """Manage client IDs and policies without adding a public admin API."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create-client", help="Create client credentials and policies")
    create.add_argument("--client-id", required=True)
    create.add_argument("--requests-per-minute", type=int, required=True)
    create.add_argument(
        "--allow-server", choices=sorted(ALLOWED_SERVERS), action="append", default=[]
    )

    policy = commands.add_parser("set-policy", help="Replace an existing client's policies")
    policy.add_argument("--client-id", required=True)
    policy.add_argument("--requests-per-minute", type=int, required=True)
    policy.add_argument(
        "--allow-server",
        choices=sorted(ALLOWED_SERVERS),
        action="append",
        default=[],
        help="Repeat once per allowed server; omit all flags to deny all servers",
    )

    rotate = commands.add_parser("rotate-secret", help="Rotate a secret and revoke old tokens")
    rotate.add_argument("--client-id", required=True)

    disable = commands.add_parser("disable-client", help="Disable a client and revoke its tokens")
    disable.add_argument("--client-id", required=True)

    enable = commands.add_parser("enable-client", help="Enable a disabled client")
    enable.add_argument("--client-id", required=True)

    args = parser.parse_args()
    database = GatewayDatabase()
    database.initialize()

    try:
        if args.command == "create-client":
            _validate_values(args.client_id, args.requests_per_minute)
            secret = _new_secret()
            database.create_client(
                args.client_id,
                hash_client_secret(secret),
                args.requests_per_minute,
                set(args.allow_server),
            )
            print(f"Client ID: {args.client_id}")
            print(f"Client secret (shown once): {secret}")
        elif args.command == "set-policy":
            _validate_values(args.client_id, args.requests_per_minute)
            database.update_client_policy(
                args.client_id,
                args.requests_per_minute,
                set(args.allow_server),
            )
            print(f"Policies updated for {args.client_id}.")
        elif args.command == "rotate-secret":
            _validate_values(args.client_id)
            secret = _new_secret()
            database.rotate_client_secret(args.client_id, hash_client_secret(secret))
            print(f"Client ID: {args.client_id}")
            print(f"New client secret (shown once): {secret}")
        elif args.command in {"disable-client", "enable-client"}:
            _validate_values(args.client_id)
            database.set_client_active(args.client_id, args.command == "enable-client")
            state = "enabled" if args.command == "enable-client" else "disabled"
            print(f"Client {args.client_id} is now {state}.")
    except Exception as exc:
        # Do not print secrets or SQL details to operator terminals by default.
        print(f"Administration failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
