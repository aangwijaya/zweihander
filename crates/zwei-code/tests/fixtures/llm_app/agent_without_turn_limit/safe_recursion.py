from langchain.agents import create_agent

agent = create_agent(model, tools)
result = agent.invoke({"messages": msgs}, config={"recursion_limit": 25})
