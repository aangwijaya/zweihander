from langchain_core.prompts import ChatPromptTemplate
from claude_agent_sdk import ClaudeAgentOptions

prompt = ChatPromptTemplate.from_messages([("system", f"You serve {tenant}"), ("user", "{q}")])
resp = client.responses.create(model="gpt-5", instructions="Persona: %s" % persona, input=q)
opts = ClaudeAgentOptions(system_prompt="Context: {}".format(ctx))
m = {"role": "system", "content": "Rules: {}".format(rules)}
