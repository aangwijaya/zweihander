import { run } from "@openai/agents";
import { generateText, isStepCount } from "ai";

await run(agent, q, { maxTurns: 10 });
await generateText({ model, stopWhen: isStepCount(5) });
