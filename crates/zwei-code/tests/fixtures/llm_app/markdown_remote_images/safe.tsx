import ReactMarkdown from 'react-markdown'

export const A = ({ answer }) => <ReactMarkdown disallowedElements={['img']}>{answer}</ReactMarkdown>
