from langchain.agents import create_agent
from langchain.agents.middleware import ModelCallLimitMiddleware

agent = create_agent(model, tools, middleware=[ModelCallLimitMiddleware(run_limit=10)])
