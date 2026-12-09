import Markdown from 'react-markdown'
import rehypeRaw from 'rehype-raw'
import rehypeSanitize from 'rehype-sanitize'

export const A = ({ t }) => <Markdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{t}</Markdown>
