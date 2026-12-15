import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sign } from '@noble/secp256k1';
import elliptic from 'elliptic';

const curve = new elliptic.ec('secp256k1');
const other = new EC('secp256k1');
const pair = secp256k1.utils.randomPrivateKey();
