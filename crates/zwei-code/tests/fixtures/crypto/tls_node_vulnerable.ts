import tls from 'node:tls';

// Explicit group list without X25519MLKEM768.
const context = tls.createSecureContext({
  ecdhCurve: 'X25519:P-256',
});
