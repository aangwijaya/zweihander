from claude_agent_sdk import query, ResultMessage

async for message in query(prompt="task"):
    if isinstance(message, ResultMessage):
        exec(message.result)
