import { createMcpHandler } from 'mcp-handler';
import { requireBearerAuth } from '@modelcontextprotocol/express';

const guard = requireBearerAuth({ verifier });
export const handler = createMcpHandler((server) => {});
