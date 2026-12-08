from mcp.server import MCPServer

mcp = MCPServer("x", token_verifier=V())
mcp.run(transport="streamable-http")
