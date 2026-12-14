import { ec as EC } from 'elliptic';

// Only the `new EC('secp256k1')` constructor names the curve.
const curve = new EC('secp256k1');
