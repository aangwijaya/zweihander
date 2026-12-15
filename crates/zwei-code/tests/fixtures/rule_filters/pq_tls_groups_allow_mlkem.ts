import tls from 'node:tls';

// The list contains MLKEM, so only the allow filter drops it.
const context = tls.createSecureContext({
  ecdhCurve: 'X25519MLKEM768:X25519',
});
