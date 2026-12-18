"""Public hello-world MCP server."""

from fastmcp import FastMCP

from mcp_gateway.servers.runtime import run_http_server

mcp = FastMCP("Public Hello Server")


@mcp.tool
def hello_world(name: str = "world") -> str:
    """Return a friendly greeting for the supplied name."""
    cleaned_name = name.strip()
    if not cleaned_name:
        cleaned_name = "world"
    return f"Hello, {cleaned_name}!"


def main() -> None:
    """Run the hello server as an HTTP MCP service."""
    run_http_server(mcp, service="hello-server", port_variable="HELLO_PORT", default_port=8001)


if __name__ == "__main__":
    main()
