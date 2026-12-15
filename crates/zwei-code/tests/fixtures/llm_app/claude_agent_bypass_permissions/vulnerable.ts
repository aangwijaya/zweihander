import { query } from '@anthropic-ai/claude-agent-sdk';

for await (const m of query({ prompt: 'go', options: { permissionMode: 'bypassPermissions' } })) {}
