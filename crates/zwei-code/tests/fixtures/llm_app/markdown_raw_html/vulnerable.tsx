import Markdown from 'react-markdown'
import rehypeRaw from 'rehype-raw'

export const A = ({ t }) => <Markdown rehypePlugins={[rehypeRaw]}>{t}</Markdown>
export const B = ({ t }) => <Markdown urlTransform={(url) => url}>{t}</Markdown>
