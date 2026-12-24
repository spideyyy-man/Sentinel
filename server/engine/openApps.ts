/**
 * An application with no notion of who is calling (a public API, a sample) has no authorization to be missing.
 * Each app is judged by what it imports, so a sibling sample that does sign users in says nothing about it.
 */
import path from 'node:path';

const APP = /\b(?:express\s*\(\s*\)|new\s+Koa\b|fastify\s*\(|Fastify\s*\(|NestFactory\.create|createServer\s*\(|\.listen\s*\()/;
const AUTH = /\b(?:passport|jsonwebtoken|jwt|express-jwt|koa-jwt|express-session|koa-session|cookie-session|next-auth|@clerk|auth0|firebase-admin|isAuthenticated|authorization)\b|\b(?:req|ctx|request)\.(?:session|user)\b|@UseGuards/i;
const IMPORT = /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"](\.{1,2}\/[^'"]*)['"]/g;

export function findOpenAppFiles(files: { path: string; content: string }[]): Set<string> {
  const byPath = new Map(files.map((f) => [f.path.replace(/\\/g, '/'), f]));
  const resolve = (from: string, spec: string) => {
    const base = path.posix.join(path.posix.dirname(from), spec).replace(/\.[cm]?js$/, '');
    return ['', '.ts', '.js', '.tsx', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.js'].map((e) => base + e).find((p) => byPath.has(p));
  };
  const open = new Set<string>();
  const guarded = new Set<string>();
  for (const [root, file] of byPath) {
    if (!/\.[cm]?[jt]sx?$/.test(root) || !APP.test(file.content)) continue;
    const closure = new Set([root]);
    for (const current of closure) {
      for (const match of byPath.get(current)!.content.matchAll(IMPORT)) {
        const next = resolve(current, match[1]);
        if (next) closure.add(next);
      }
    }
    const into = [...closure].some((p) => AUTH.test(byPath.get(p)!.content)) ? guarded : open;
    for (const p of closure) into.add(byPath.get(p)!.path);
  }
  for (const p of guarded) open.delete(p);
  return open;
}
