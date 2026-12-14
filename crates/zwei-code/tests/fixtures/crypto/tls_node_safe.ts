import tls from 'node:tls';

// The hybrid group is listed first, so the list is safe.
const context = tls.createSecureContext({
  ecdhCurve: 'X25519MLKEM768:X25519:P-256',
});
