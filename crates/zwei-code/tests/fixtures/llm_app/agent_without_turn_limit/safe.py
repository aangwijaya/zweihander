from claude_agent_sdk import ClaudeAgentOptions
from langchain.agents import create_agent
from langchain.agents.middleware import ModelCallLimitMiddleware

options = ClaudeAgentOptions(max_turns=8)
# filler 1
# filler 2
# filler 3
# filler 4
# filler 5
# filler 6
# filler 7
# filler 8
# filler 9
# filler 10
# filler 11
# filler 12
# filler 13
# filler 14
# filler 15
# filler 16
# filler 17
# filler 18
# filler 19
# filler 20
# filler 21
# filler 22
# filler 23
# filler 24
# filler 25
agent = create_agent(model, tools, middleware=[ModelCallLimitMiddleware(run_limit=10)])
