from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
mcp.run(transport="streamable-http", host="0.0.0.0")
