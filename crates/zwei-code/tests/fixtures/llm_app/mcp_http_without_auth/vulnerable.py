from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
mcp.run(transport="streamable-http")
