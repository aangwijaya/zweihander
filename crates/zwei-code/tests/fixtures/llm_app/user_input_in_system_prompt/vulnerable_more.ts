import { generateText } from "ai";
import { createAgent } from "langchain";

const agent = createAgent({ model, tools, systemPrompt: `You serve ${tenant}` });
await generateText({ model, system: "Persona: " + persona });
const m = { role: "system", content: "Rules: " + body };
