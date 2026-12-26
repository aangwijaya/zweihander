export function NewPassword() {
  const resetToken = Math.random().toString(36).slice(2);
  return <div>{resetToken}</div>;
}
