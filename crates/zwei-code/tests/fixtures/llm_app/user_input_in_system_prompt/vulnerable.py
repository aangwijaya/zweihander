from agents import Agent
from langchain_core.messages import SystemMessage
from claude_agent_sdk import ClaudeAgentOptions

agent = Agent(name="a", instructions=f"You help {user_name}. {request.json['note']}")
msg = SystemMessage(f"Answer for {user_input}")
rules = {"role": "system", "content": "Rules: " + body}
options = ClaudeAgentOptions(system_prompt=f"Context: {q}")
