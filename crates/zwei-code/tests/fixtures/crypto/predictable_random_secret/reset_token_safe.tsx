export function NewPassword() {
  const resetToken = crypto.randomBytes(16).toString('hex');
  return <div>{resetToken}</div>;
}
