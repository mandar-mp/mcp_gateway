"""Environment-based runtime configuration shared by all services."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv


# Local .env settings are optional; deployment environment variables override them.
load_dotenv()


_HOST_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]+$")


@dataclass(frozen=True, slots=True)
class HttpSettings:
    """HTTP listener settings for one MCP service."""

    host: str
    port: int


def http_settings(port_variable: str, default_port: int) -> HttpSettings:
    """Read and validate shared host and service-specific port settings."""
    host = os.getenv("MCP_HOST", "127.0.0.1").strip()
    raw_port = os.getenv(port_variable, str(default_port)).strip()

    if not host or not _HOST_PATTERN.fullmatch(host):
        raise ValueError("MCP_HOST must be a valid hostname or IP address")

    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError(f"{port_variable} must be an integer") from exc

    if not 1 <= port <= 65535:
        raise ValueError(f"{port_variable} must be between 1 and 65535")

    return HttpSettings(host=host, port=port)


def required_http_url(variable: str, default: str) -> str:
    """Read an HTTP(S) upstream URL and reject malformed configuration early."""
    value = os.getenv(variable, default).strip()
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{variable} must be a valid HTTP or HTTPS URL")
    return value
