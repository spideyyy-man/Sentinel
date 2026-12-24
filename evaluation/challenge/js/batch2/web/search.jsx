import { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';

const highlight = (text, term) => text.replace(term, `<mark>${term}</mark>`);

export function Results({ items }) {
  const term = new URLSearchParams(window.location.search).get('q') || '';
  return (
    <ul>
      {items.map((item) => (
        <li key={item.id} dangerouslySetInnerHTML={{ __html: highlight(item.title, term) }} />
      ))}
      <li>{term}</li>
    </ul>
  );
}

export function Profile() {
  const [bio, setBio] = useState('');
  useEffect(() => {
    fetch('/api/bio').then((r) => r.text()).then(setBio);
  }, []);
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />;
}

export function goBack() {
  const to = new URLSearchParams(location.search).get('back');
  if (to) window.location = to;
}

export function goBackSafe() {
  const to = new URLSearchParams(location.search).get('back');
  const url = new URL(to || '/', location.origin);
  if (url.origin === location.origin) window.location.assign(url.pathname);
}
