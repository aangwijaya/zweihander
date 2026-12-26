export function randomColor() {
  const color = Math.random();
  return Math.floor(color * 0xffffff);
}
