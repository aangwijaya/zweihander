from mcp.server.fastmcp import FastMCP

# allowedHosts is enforced by the reverse proxy in front of this server.
mcp = FastMCP("demo")
mcp.run(host="0.0.0.0", port=8000)
