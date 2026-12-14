import { sign } from 'node:crypto';

// Signing with an existing ed25519 key; no RSA or EC key is generated.
const signature = sign(null, Buffer.from('payload'), privateKey);
