import { generateText } from "ai";

await generateText({ model, instructions: `Answer as ${req.body.persona}` });
const m = { role: 'system', content: `Rules: ${body}` };
