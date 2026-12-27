/**
 * An application with no notion of who is calling (a public API, a sample) has no authorization to be missing.
 * Each app is judged by what it imports, so a sibling sample that does sign users in says nothing about it.
 */
import path from 'node:path';

const APP = /\b(?:express\s*\(\s*\)|new\s+Koa\b|fastify\s*\(|Fastify\s*\(|NestFactory\.create|createServer\s*\(|\.listen\s*\()/;
// Code that identifies a caller; the word "authorization" in a comment or a library's docs does not.
const AUTH = /['"](?:passport(?:-[\w-]+)?|jsonwebtoken|express-jwt|koa-jwt|express-session|koa-session|cookie-session|@fastify\/(?:jwt|session|auth)|@nestjs\/(?:passport|jwt)|next-auth|@clerk\/[\w-]+|express-openid-connect|firebase-admin(?:\/auth)?|authorization)['"]|\bheaders\??\.authorization\b|\b(?:req|ctx|request)\??\.(?:session|user)\b|\bisAuthenticated\s*\(|@UseGuards|\bcookies?\??(?:\.|\[\s*['"]|\.get\(\s*['"]|\([^()'"]*['"])(?:session|sid\b|user|uid\b|auth|jwt|token|log(?:ged|in))/i;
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
    const into = [...closure].some((p) => AUTH.test(byPath.get(p)!.content.replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, ''))) ? guarded : open;
    for (const p of closure) into.add(byPath.get(p)!.path);
  }
  for (const p of guarded) open.delete(p);
  return open;
}
