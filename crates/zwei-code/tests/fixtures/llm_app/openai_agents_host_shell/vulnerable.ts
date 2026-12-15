import { Agent, shellTool } from '@openai/agents';

const agent = new Agent({
  name: 'a',
  tools: [shellTool({ shell: myShell })],
});
