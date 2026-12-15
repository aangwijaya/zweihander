import { query } from "@anthropic-ai/claude-agent-sdk";

export const run = () => query({ prompt: "hi", options: { maxTurns: 3 } });
