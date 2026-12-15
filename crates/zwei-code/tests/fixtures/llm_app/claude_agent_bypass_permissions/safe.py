from claude_agent_sdk import query, ClaudeAgentOptions

sandboxed = ClaudeAgentOptions(
    permission_mode="bypassPermissions",
    sandbox={"enabled": True},
)
plain = ClaudeAgentOptions(permission_mode="acceptEdits")
