from agents import Agent, ShellTool, CodeInterpreterTool

agent_a = Agent(name="a", tools=[ShellTool(environment={"type": "container_auto"})])
agent_b = Agent(name="b", tools=[CodeInterpreterTool()])
