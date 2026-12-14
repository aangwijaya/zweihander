import tls from 'node:tls';

// No explicit group list: the library default is left in place.
const context = tls.createSecureContext({
  minVersion: 'TLSv1.3',
});
