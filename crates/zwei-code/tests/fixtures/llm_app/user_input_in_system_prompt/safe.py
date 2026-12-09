from agents import Agent, Runner

agent = Agent(name="a", instructions="You are a helpful assistant.")
result = Runner.run_sync(agent, f"Question from {user_name}: {question}")
messages = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": f"<input>{user_input}</input>"},
]
prompt = ChatPromptTemplate.from_messages([("system", "You are helpful."), ("user", f"{q}")])
