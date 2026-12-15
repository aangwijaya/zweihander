export function Bubble({ message }) {
  return message.parts.map((part) =>
    part.type === 'text' ? <span>{part.text}</span> : null);
}
