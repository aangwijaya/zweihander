export function Bubble({ message }) {
  return <div dangerouslySetInnerHTML={{ __html: message.content }} />;
}
