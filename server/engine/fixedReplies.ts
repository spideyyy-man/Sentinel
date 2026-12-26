/** `$.post('login', data).done((r) => { box.innerHTML = r.message })`: harmless when that route answers only with texts written in the code. */
import { posix } from 'node:path';
import type { IngestedFile } from '../../shared/types';

const uncommented = (code: string) => code.replace(/\/\*[\s\S]*?\*\/|(?<![:'"\\])\/\/[^\n]*/g, '');

/** The body of the handler a route names: `app.post('/login', user.login)` with `user` loaded from another file. */
function handlerOf(files: IngestedFile[], url: string): string | null {
  const path = `/${url.replace(/^\/|[?#].*$/g, '')}`.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const found = files.flatMap((f) => (/\.[cm]?js$/.test(f.path) ? [...uncommented(f.content).matchAll(new RegExp(`\\.(?:get|post|all)\\(\\s*['"]${path}['"]\\s*,\\s*(\\w+)\\.(\\w+)\\s*\\)`, 'g'))].map((m) => ({ f, m })) : []));
  if (found.length !== 1) return null;
  const [{ f, m: [, object, method] }] = found;
  const from = new RegExp(`\\b${object}\\s*=\\s*require\\(\\s*['"](\\.[^'"]+)['"]`).exec(f.content)?.[1];
  const target = from && posix.join(posix.dirname(f.path.replace(/\\/g, '/')), from).replace(/\.js$/, '');
  const code = uncommented(files.find((x) => x.path.replace(/\\/g, '/').replace(/\.js$/, '') === target)?.content ?? '');
  const at = code.search(new RegExp(`\\bexports\\.${method}\\s*=`));
  return at < 0 ? null : code.slice(at).split(/\n(?=(?:module\.)?exports\.)/)[0];
}

/** Every successful answer is an object that spells the field out or leaves it away. */
function answersFixed(handler: string, field: string): boolean {
  const response = /=\s*(?:async\s*)?(?:function\s*\w*\s*)?\(\s*\w+\s*,\s*(\w+)/.exec(handler)?.[1];
  // Handed to somebody else, or answered in a way not read here.
  if (!response || new RegExp(`[(,]\\s*${response}\\s*[,)]`).test(handler.slice(handler.indexOf('{')))) return false;
  const answers = [...handler.matchAll(new RegExp(`\\b${response}((?:\\s*\\.\\s*status\\([^()]*\\))?)\\s*\\.\\s*(?:send|json|end|write|render|sendFile)\\(\\s*(\\{[^{}]*\\})?`, 'g'))]
    // jQuery hands a refused request to `.fail`.
    .filter((m) => !/[45]\d\d/.test(m[1]));
  const value = new RegExp(`['"]?\\b${field}\\b['"]?\\s*(?::(?!\\s*(?:"[^"]*"|'[^']*')\\s*[,}])|[,}])`);
  return answers.length > 0 && answers.every((m) => m[2] && !m[2].includes('...') && !value.test(m[2]));
}

export function isFixedReply(files: IngestedFile[], code: string, start: number, expression: string): boolean {
  const [, name, dotted, quoted] = /^(\w+)(?:\.(\w+)|\[['"](\w+)['"]\])$/.exec(expression) ?? [];
  if (!name) return false;
  const before = code.slice(Math.max(0, start - 1500), start);
  const call = [...before.matchAll(/\$\.(?:post|get|getJSON)\(\s*['"]([^'"]+)['"]/g)].pop();
  if (!call || !new RegExp(`(?:\\.done\\(|,)\\s*(?:function\\s*)?\\(?\\s*${name}\\b`).test(before.slice(call.index))) return false;
  const handler = handlerOf(files, call[1]);
  return !!handler && answersFixed(handler, dotted ?? quoted);
}
