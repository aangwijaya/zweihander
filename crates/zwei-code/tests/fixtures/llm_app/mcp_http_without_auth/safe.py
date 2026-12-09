from mcp.server.mcpserver import MCPServer
from mcp.server.auth.settings import AuthSettings

mcp = MCPServer("x", token_verifier=V(), auth=AuthSettings(issuer_url="https://auth.example.com"))
mcp.run(transport="streamable-http")
