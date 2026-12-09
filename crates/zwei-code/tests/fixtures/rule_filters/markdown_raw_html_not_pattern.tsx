import Markdown from "react-markdown";
import rehypeRaw from "rehype-raw";
import rehypeSanitize from "rehype-sanitize";

export const View = ({ text }) => (
  <Markdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{text}</Markdown>
);
