from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo", token_verifier=verifier)
mcp.run(transport="streamable-http")
