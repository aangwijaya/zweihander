import { query } from "@anthropic-ai/claude-agent-sdk";

const options = {
  permissionMode: "bypassPermissions",
  sandbox: { enabled: true },
};
export const run = () => query({ prompt: "hi", options });
