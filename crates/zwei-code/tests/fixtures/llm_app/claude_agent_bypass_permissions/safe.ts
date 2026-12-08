import { query } from '@anthropic-ai/claude-agent-sdk';

const options = {
  permissionMode: 'bypassPermissions',
  sandbox: { enabled: true },
};
const other = { permissionMode: 'acceptEdits' };
