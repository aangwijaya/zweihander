import Markdown from "react-markdown";

export const View = ({ text }) => (
  <Markdown disallowedElements={["img"]}>{text}</Markdown>
);
