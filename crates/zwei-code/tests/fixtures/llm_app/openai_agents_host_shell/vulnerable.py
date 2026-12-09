from agents import Agent, ShellTool, LocalShellTool

agent_a = Agent(name="a", tools=[ShellTool(executor=run_shell)])
agent_b = Agent(name="b", tools=[ShellTool(environment={"type": "local"})])
agent_c = Agent(name="c", tools=[LocalShellTool(executor=run_shell)])
