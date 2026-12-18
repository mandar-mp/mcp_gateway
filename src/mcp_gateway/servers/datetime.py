"""Current date and time MCP server."""

from datetime import datetime, timezone

from fastmcp import FastMCP

from mcp_gateway.servers.runtime import run_http_server

mcp = FastMCP("Current Date and Time Server")


@mcp.tool
def current_datetime() -> str:
    """Return the current date and time in ISO 8601 UTC format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def main() -> None:
    """Run the date and time server as an HTTP MCP service."""
    run_http_server(
        mcp,
        service="datetime-server",
        port_variable="DATETIME_PORT",
        default_port=8002,
    )


if __name__ == "__main__":
    main()
