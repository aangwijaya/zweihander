import { createAgent, modelCallLimitMiddleware } from "langchain";

const agent = createAgent({ model, tools, middleware: [modelCallLimitMiddleware({ runLimit: 10 })] });
