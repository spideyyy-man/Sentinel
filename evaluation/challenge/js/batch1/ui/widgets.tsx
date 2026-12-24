import { useEffect, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';

const stripScripts = (s: string) => s.replace(/<script.*?>.*?<\/script>/g, '');
const escapeHtml = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function Flash() {
  const [params] = useSearchParams();
  const msg = params.get('msg') ?? '';
  return <div dangerouslySetInnerHTML={{ __html: stripScripts(msg) }} />;
}

export function FlashSafe() {
  const [params] = useSearchParams();
  const msg = params.get('msg') ?? '';
  return <div dangerouslySetInnerHTML={{ __html: `<b>${escapeHtml(msg)}</b>` }} />;
}

export function Anchor() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const hash = decodeURIComponent(window.location.hash.slice(1));
    ref.current!.innerHTML = `<h2>${hash}</h2>`;
  }, []);
  return <div ref={ref} />;
}

export function AnchorSafe() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const hash = decodeURIComponent(window.location.hash.slice(1));
    ref.current!.textContent = hash;
  }, []);
  return <div ref={ref} />;
}

export function Listener() {
  useEffect(() => {
    window.addEventListener('message', (event) => {
      document.getElementById('out')!.innerHTML = event.data.html;
    });
  }, []);
  return <div id="out" />;
}
