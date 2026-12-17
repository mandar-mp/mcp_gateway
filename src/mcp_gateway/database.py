"""SQLite storage for client credentials, short-lived tokens, and policies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


# The admin CLI also reads DATABASE_PATH from a local developer .env file.
load_dotenv()

TOKEN_TTL_SECONDS = 300
RATE_WINDOW_SECONDS = 60
TOKEN_EXCHANGE_LIMIT_PER_MINUTE = 20
PASSWORD_HASH_ITERATIONS = 310_000
ALLOWED_SERVERS = frozenset({"hello", "datetime"})


@dataclass(frozen=True, slots=True)
class ClientIdentity:
    """Identity and expiry for a verified app token."""

    client_id: str
    expires_at: int


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result of atomically checking and consuming one client request."""

    known_token: bool
    allowed: bool
    retry_after: int = 0


def hash_token(token: str) -> str:
    """Hash high-entropy bearer tokens before they are written to disk."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_client_secret(secret: str, *, salt: bytes | None = None) -> str:
    """Create a salted PBKDF2 hash for client credentials."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PASSWORD_HASH_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_client_secret(secret: str, encoded_hash: str) -> bool:
    """Verify a secret using constant-time comparison."""
    try:
        algorithm, rounds, salt_text, digest_text = encoded_hash.split("$", maxsplit=3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        candidate = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, int(rounds))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, expected)


class GatewayDatabase:
    """Small SQLite repository; each operation owns a short-lived connection."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path or os.getenv("DATABASE_PATH", "data/gateway.sqlite3"))

    def _connect(self) -> sqlite3.Connection:
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                try:
                    file_descriptor = os.open(
                        self.path,
                        os.O_CREAT | os.O_EXCL | os.O_RDWR,
                        0o600,
                    )
                except FileExistsError:
                    pass
                else:
                    os.close(file_descriptor)
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def initialize(self) -> None:
        """Create database tables and enable SQLite's write-ahead log."""
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    secret_hash TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS client_policies (
                    client_id TEXT PRIMARY KEY REFERENCES clients(client_id) ON DELETE CASCADE,
                    requests_per_minute INTEGER NOT NULL CHECK (requests_per_minute > 0)
                );

                CREATE TABLE IF NOT EXISTS client_server_access (
                    client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
                    server_name TEXT NOT NULL CHECK (server_name IN ('hello', 'datetime')),
                    PRIMARY KEY (client_id, server_name)
                );

                CREATE TABLE IF NOT EXISTS app_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_app_tokens_expiry ON app_tokens(expires_at);

                CREATE TABLE IF NOT EXISTS client_rate_windows (
                    client_id TEXT PRIMARY KEY REFERENCES clients(client_id) ON DELETE CASCADE,
                    window_id INTEGER NOT NULL,
                    request_count INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS token_exchange_windows (
                    peer_hash TEXT PRIMARY KEY,
                    window_id INTEGER NOT NULL,
                    attempt_count INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS anonymous_rate_windows (
                    peer_hash TEXT PRIMARY KEY,
                    window_id INTEGER NOT NULL,
                    request_count INTEGER NOT NULL
                );

                -- OAuth client registrations are the hosted MCP applications (for
                -- example, a hosted assistant). They are distinct from enterprise
                -- client IDs, which are the organization identity used for policy.
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_login_requests (
                    request_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    params_json TEXT NOT NULL,
                    csrf_hash TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
                    code_hash TEXT PRIMARY KEY,
                    code_json TEXT NOT NULL,
                    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    enterprise_client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    enterprise_client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
                    scopes_json TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    enterprise_client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
                    scopes_json TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL
                );
                """
            )

    def create_client(
        self,
        client_id: str,
        secret_hash: str,
        requests_per_minute: int,
        allowed_servers: set[str],
    ) -> None:
        """Create a client and its initial rate/access policies atomically."""
        invalid = allowed_servers - ALLOWED_SERVERS
        if invalid:
            raise ValueError(f"Unsupported MCP server name(s): {', '.join(sorted(invalid))}")
        now = int(time.time())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO clients (client_id, secret_hash, created_at) VALUES (?, ?, ?)",
                (client_id, secret_hash, now),
            )
            connection.execute(
                "INSERT INTO client_policies (client_id, requests_per_minute) VALUES (?, ?)",
                (client_id, requests_per_minute),
            )
            connection.executemany(
                "INSERT INTO client_server_access (client_id, server_name) VALUES (?, ?)",
                [(client_id, server) for server in sorted(allowed_servers)],
            )
            connection.commit()

    def update_client_policy(
        self, client_id: str, requests_per_minute: int, allowed_servers: set[str]
    ) -> None:
        """Replace a client's rate and server access policies atomically."""
        invalid = allowed_servers - ALLOWED_SERVERS
        if invalid:
            raise ValueError(f"Unsupported MCP server name(s): {', '.join(sorted(invalid))}")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                "UPDATE client_policies SET requests_per_minute = ? WHERE client_id = ?",
                (requests_per_minute, client_id),
            ).rowcount
            if not updated:
                connection.rollback()
                raise ValueError(f"Unknown client: {client_id}")
            connection.execute("DELETE FROM client_server_access WHERE client_id = ?", (client_id,))
            connection.executemany(
                "INSERT INTO client_server_access (client_id, server_name) VALUES (?, ?)",
                [(client_id, server) for server in sorted(allowed_servers)],
            )
            connection.commit()

    def set_client_active(self, client_id: str, is_active: bool) -> None:
        """Enable or disable a client; disabling it invalidates its tokens."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                "UPDATE clients SET is_active = ? WHERE client_id = ?",
                (int(is_active), client_id),
            ).rowcount
            if not updated:
                connection.rollback()
                raise ValueError(f"Unknown client: {client_id}")
            if not is_active:
                connection.execute("DELETE FROM app_tokens WHERE client_id = ?", (client_id,))
                connection.execute("DELETE FROM oauth_access_tokens WHERE enterprise_client_id = ?", (client_id,))
                connection.execute("DELETE FROM oauth_refresh_tokens WHERE enterprise_client_id = ?", (client_id,))
            connection.commit()

    def rotate_client_secret(self, client_id: str, secret_hash: str) -> None:
        """Replace a client secret hash and revoke the client's existing tokens."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                "UPDATE clients SET secret_hash = ? WHERE client_id = ?",
                (secret_hash, client_id),
            ).rowcount
            if not updated:
                connection.rollback()
                raise ValueError(f"Unknown client: {client_id}")
            connection.execute("DELETE FROM app_tokens WHERE client_id = ?", (client_id,))
            connection.execute("DELETE FROM oauth_access_tokens WHERE enterprise_client_id = ?", (client_id,))
            connection.execute("DELETE FROM oauth_refresh_tokens WHERE enterprise_client_id = ?", (client_id,))
            connection.commit()

    def authenticate_and_issue_token(
        self, client_id: str, client_secret: str
    ) -> tuple[str, int] | None:
        """Verify client credentials and store a hashed five-minute app token."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT secret_hash, is_active FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()

        # Run an equivalent password hash for unknown/inactive IDs to reduce timing leakage.
        secret_hash = row["secret_hash"] if row else hash_client_secret(
            "constant-time-dummy", salt=b"gateway-dummy!"
        )
        valid_secret = verify_client_secret(client_secret, secret_hash)
        if row is None or not row["is_active"] or not valid_secret:
            return None

        token = secrets.token_urlsafe(32)
        now = int(time.time())
        expires_at = now + TOKEN_TTL_SECONDS
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM app_tokens WHERE expires_at <= ?", (now,))
            connection.execute(
                "INSERT INTO app_tokens (token_hash, client_id, expires_at, created_at) "
                "VALUES (?, ?, ?, ?)",
                (hash_token(token), client_id, expires_at, now),
            )
            connection.commit()
        return token, expires_at

    def verify_client_credentials(self, client_id: str, client_secret: str) -> bool:
        """Verify enterprise credentials without issuing a machine-to-machine token."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT secret_hash, is_active FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        secret_hash = row["secret_hash"] if row else hash_client_secret(
            "constant-time-dummy", salt=b"gateway-dummy!"
        )
        valid_secret = verify_client_secret(client_secret, secret_hash)
        return bool(row is not None and row["is_active"] and valid_secret)

    def get_token_identity(self, token: str) -> ClientIdentity | None:
        """Return a token's client identity if it is active and unexpired."""
        now = int(time.time())
        with self._connect() as connection:
            row = connection.execute(
                """SELECT t.client_id, t.expires_at
                   FROM app_tokens AS t JOIN clients AS c ON c.client_id = t.client_id
                   WHERE t.token_hash = ? AND t.expires_at > ? AND c.is_active = 1""",
                (hash_token(token), now),
            ).fetchone()
        if row is None:
            return None
        return ClientIdentity(client_id=row["client_id"], expires_at=row["expires_at"])

    def client_can_access(self, client_id: str, server_name: str) -> bool:
        """Check whether the current policy grants access to an upstream server."""
        with self._connect() as connection:
            row = connection.execute(
                """SELECT 1 FROM client_server_access AS a
                   JOIN clients AS c ON c.client_id = a.client_id
                   WHERE a.client_id = ? AND a.server_name = ? AND c.is_active = 1""",
                (client_id, server_name),
            ).fetchone()
        return row is not None

    def consume_rate_limit(self, token: str) -> RateLimitDecision:
        """Atomically count an authenticated HTTP request against its client policy."""
        now = int(time.time())
        window_id = now // RATE_WINDOW_SECONDS
        retry_after = RATE_WINDOW_SECONDS - (now % RATE_WINDOW_SECONDS)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT t.client_id, t.expires_at, c.is_active, p.requests_per_minute
                   FROM app_tokens AS t
                   JOIN clients AS c ON c.client_id = t.client_id
                   JOIN client_policies AS p ON p.client_id = c.client_id
                   WHERE t.token_hash = ?
                   UNION ALL
                   SELECT t.enterprise_client_id AS client_id, t.expires_at,
                          c.is_active, p.requests_per_minute
                   FROM oauth_access_tokens AS t
                   JOIN clients AS c ON c.client_id = t.enterprise_client_id
                   JOIN client_policies AS p ON p.client_id = c.client_id
                   WHERE t.token_hash = ?""",
                (hash_token(token), hash_token(token)),
            ).fetchone()
            if row is None or row["expires_at"] <= now or not row["is_active"]:
                connection.rollback()
                return RateLimitDecision(known_token=False, allowed=False)

            current = connection.execute(
                "SELECT window_id, request_count FROM client_rate_windows WHERE client_id = ?",
                (row["client_id"],),
            ).fetchone()
            count = current["request_count"] if current and current["window_id"] == window_id else 0
            if count >= row["requests_per_minute"]:
                connection.rollback()
                return RateLimitDecision(
                    known_token=True, allowed=False, retry_after=retry_after
                )

            connection.execute(
                """INSERT INTO client_rate_windows (client_id, window_id, request_count)
                   VALUES (?, ?, 1)
                   ON CONFLICT(client_id) DO UPDATE SET
                     window_id = excluded.window_id,
                     request_count = CASE
                       WHEN client_rate_windows.window_id = excluded.window_id
                       THEN client_rate_windows.request_count + 1
                       ELSE 1
                     END""",
                (row["client_id"], window_id),
            )
            connection.commit()
            return RateLimitDecision(known_token=True, allowed=True)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def consume_token_exchange_limit(self, remote_address: str) -> RateLimitDecision:
        """Limit credential exchange attempts by source address without storing the IP."""
        now = int(time.time())
        window_id = now // RATE_WINDOW_SECONDS
        retry_after = RATE_WINDOW_SECONDS - (now % RATE_WINDOW_SECONDS)
        peer_hash = hashlib.sha256(remote_address.encode("utf-8")).hexdigest()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT window_id, attempt_count FROM token_exchange_windows WHERE peer_hash = ?",
                (peer_hash,),
            ).fetchone()
            count = row["attempt_count"] if row and row["window_id"] == window_id else 0
            if count >= TOKEN_EXCHANGE_LIMIT_PER_MINUTE:
                connection.rollback()
                return RateLimitDecision(known_token=True, allowed=False, retry_after=retry_after)

            connection.execute(
                """INSERT INTO token_exchange_windows (peer_hash, window_id, attempt_count)
                   VALUES (?, ?, 1)
                   ON CONFLICT(peer_hash) DO UPDATE SET
                     window_id = excluded.window_id,
                     attempt_count = CASE
                       WHEN token_exchange_windows.window_id = excluded.window_id
                       THEN token_exchange_windows.attempt_count + 1
                       ELSE 1
                     END""",
                (peer_hash, window_id),
            )
            connection.commit()
            return RateLimitDecision(known_token=True, allowed=True)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def consume_public_rate_limit(self, remote_address: str) -> RateLimitDecision:
        """Limit anonymous public MCP traffic by a non-reversible address hash."""
        now = int(time.time())
        window_id = now // RATE_WINDOW_SECONDS
        retry_after = RATE_WINDOW_SECONDS - (now % RATE_WINDOW_SECONDS)
        peer_hash = hashlib.sha256(remote_address.encode("utf-8")).hexdigest()
        max_requests = 60
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT window_id, request_count FROM anonymous_rate_windows WHERE peer_hash = ?",
                (peer_hash,),
            ).fetchone()
            count = row["request_count"] if row and row["window_id"] == window_id else 0
            if count >= max_requests:
                connection.rollback()
                return RateLimitDecision(known_token=True, allowed=False, retry_after=retry_after)
            connection.execute(
                """INSERT INTO anonymous_rate_windows (peer_hash, window_id, request_count)
                   VALUES (?, ?, 1)
                   ON CONFLICT(peer_hash) DO UPDATE SET
                     window_id = excluded.window_id,
                     request_count = CASE
                       WHEN anonymous_rate_windows.window_id = excluded.window_id
                       THEN anonymous_rate_windows.request_count + 1
                       ELSE 1
                     END""",
                (peer_hash, window_id),
            )
            connection.commit()
            return RateLimitDecision(known_token=True, allowed=True)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
