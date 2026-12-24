import DOMPurify from 'isomorphic-dompurify';
import { marked } from 'marked';
import { getPost } from '../../lib/posts';

export default async function Page({ searchParams }: { searchParams: { id: string; q: string } }) {
  const post = await getPost(searchParams.id);
  const html = marked.parse(post.body) as string;
  const clean = DOMPurify.sanitize(html);
  return (
    <article>
      <h1>{searchParams.q}</h1>
      <div dangerouslySetInnerHTML={{ __html: html }} />
      <div dangerouslySetInnerHTML={{ __html: clean }} />
      <a href={searchParams.q}>source</a>
      <a href={`/search?q=${encodeURIComponent(searchParams.q)}`}>again</a>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(post) }} />
    </article>
  );
}
