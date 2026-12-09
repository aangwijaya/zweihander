import { createMcpHandler } from '@modelcontextprotocol/server';
import { requireBearerAuth } from '@modelcontextprotocol/express';

const guard = requireBearerAuth({ verifier });
export const handler = createMcpHandler((server) => {});
