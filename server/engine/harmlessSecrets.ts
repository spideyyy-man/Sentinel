/** Values that look like credentials and open nothing: expired tokens, invented ones, accounts of a demo somebody has to switch on. */
import type { IngestedFile } from '../../shared/types';

/** A signed token states until when it is valid; a server refuses it afterwards. Without `exp` it is valid for ever. */
export function isExpiredToken(token: string): boolean {
  try {
    const { exp } = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp?: unknown };
    return typeof exp === 'number' && exp > 0 && exp * 1000 < Date.now();
  } catch {
    return false;
  }
}

const INVENTED_TEXT = /^\s*(?:export\s+)?(?:(?:const|let|var)\s+)?(?:\w*_)?(?:fake|dummy|bait|decoy)(?:_\w*)?(?:\s*:\s*\w+)?\s*=\s*[rRfFbB]{0,2}("""|'''|`)/i;

/** Lines of a longer text whose own name says it is invented: `_FAKE_CONTEXT = """…"""`. */
function inventedText(lines: string[]): number[] {
  const inside: number[] = [];
  let quote = '';
  lines.forEach((line, i) => {
    const open = quote ? null : INVENTED_TEXT.exec(line);
    if (quote || open) inside.push(i + 1);
    const rest = open ? line.slice(open[0].length) : line;
    if (open) quote = open[1];
    if (quote && rest.includes(quote)) quote = '';
  });
  return inside;
}

const indent = (line: string) => line.length - line.trimStart().length;
const COMPOSE = /(?:^|\/)(?:docker-)?compose[^/]*\.ya?ml$/i;

/** Settings of a compose service that only serves tests: `db-test-e2e:`. */
function testServices(path: string, lines: string[]): number[] {
  if (!COMPOSE.test(path)) return [];
  let test = false;
  const depth = /^\s+(?=[\w.-]+:)/m.exec(lines.filter((l) => l.trim()).join('\n'))?.[0].replace(/^[\s\S]*\n/, '').length ?? 2;
  return lines.flatMap((line, i) => {
    const service = indent(line) === depth ? /^\s+([\w.-]+):\s*$/.exec(line) : null;
    if (service || /^\S/.test(line)) test = /(?:^|[_.-])(?:e2e|tests?|ci)(?:$|[_.-])/i.test(service?.[1] ?? '');
    return test ? [i + 1] : [];
  });
}

const python = (files: IngestedFile[]) => files.filter((f) => /\.py$/i.test(f.path));

/** The statement at `at` runs only where a condition asks for the demo, or inside another function of the demo. */
function onlyForDemo(lines: string[], at: number): boolean {
  if (/^\s*if\b(?!\s+not\b)[^:]*demo[^:]*:/i.test(lines[at])) return true;
  let depth = indent(lines[at]);
  for (let i = at - 1; i >= 0 && depth > 0; i--) {
    if (!lines[i].trim() || indent(lines[i]) >= depth) continue;
    depth = indent(lines[i]);
    if (/^\s*(?:if|elif)\b(?!\s+not\b).*demo/i.test(lines[i]) || /^\s*(?:async\s+)?def\s+\w*demo/i.test(lines[i])) return true;
  }
  return false;
}

/** Bodies of `def install_demo()` when every call of it is behind the demo switch. */
function demoAccounts(file: IngestedFile, lines: string[], files: IngestedFile[]): number[] {
  if (!/\.py$/i.test(file.path)) return [];
  return lines.flatMap((line, i) => {
    const name = /^(?:async\s+)?def\s+(\w*demo\w*)\s*\(/i.exec(line)?.[1];
    if (!name) return [];
    const call = new RegExp(`(?<!def\\s+)\\b${name}\\s*\\(`);
    const calls = python(files).filter((f) => f.content.includes(name)).flatMap((f) => {
      const code = f.content.split(/\r?\n/);
      return code.flatMap((l, n) => (call.test(l) ? [onlyForDemo(code, n)] : []));
    });
    if (!calls.length || calls.includes(false)) return [];
    const end = lines.findIndex((l, n) => n > i && /^\S/.test(l) && !/^[)\]}#]/.test(l));
    return lines.slice(i, end < 0 ? undefined : end).map((_, n) => i + n + 1);
  });
}

/** Lines of a file where a credential opens nothing that is deployed. */
export function harmlessSecretLines(file: IngestedFile, lines: string[], files: IngestedFile[]): Set<number> {
  return new Set([...inventedText(lines), ...testServices(file.path.replace(/\\/g, '/'), lines), ...demoAccounts(file, lines, files)]);
}
