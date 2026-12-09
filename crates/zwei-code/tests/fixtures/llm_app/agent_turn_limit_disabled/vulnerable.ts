import { run } from "@openai/agents";
import { generateText, isLoopFinished, isStepCount } from "ai";

await run(agent, q, { maxTurns: null });
await generateText({ model, stopWhen: isLoopFinished() });
await generateText({ model, stopWhen: isStepCount(500) });
await graph.invoke(state, { recursionLimit: 100000 });
