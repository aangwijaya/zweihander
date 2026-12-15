import { createAgent } from "langchain";

const agent = createAgent({ model, tools });
await agent.invoke({ messages }, { recursionLimit: 25 });
