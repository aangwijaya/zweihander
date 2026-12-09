import subprocess
from agents import Agent, Runner

result = Runner.run_sync(Agent(name="a"), "task")
exec(result.final_output)
subprocess.run(llm_command, shell=True)
eval(response.output_text)
