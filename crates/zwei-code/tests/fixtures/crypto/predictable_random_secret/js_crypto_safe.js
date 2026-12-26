export function makeCsrf() {
  const token = crypto.randomBytes(32).toString('hex');
  return token;
}
