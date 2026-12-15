import { createMcpExpressApp } from '@modelcontextprotocol/express';

const app = createMcpExpressApp({ host: '0.0.0.0', allowedHosts: ['api.example.com'] });
