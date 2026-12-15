import subprocess
from agents import Agent, Runner

result = Runner.run_sync(Agent(name="a"), "task")
print(result.final_output)
subprocess.run(["ls", "-l"])
eval(x)
