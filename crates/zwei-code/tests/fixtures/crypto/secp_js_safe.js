import { ed25519 } from '@noble/curves/ed25519.js';

const privateKey = ed25519.utils.randomPrivateKey();
const publicKey = ed25519.getPublicKey(privateKey);
