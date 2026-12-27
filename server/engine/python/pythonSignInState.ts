/** How a project remembers who is signed in, across its functions: the login cookie, tokens that outlive everything, accounts written into the source. */
import { codeLines, extractConstString, type PyAstNode, type PyDict } from './pythonAstParser';
import type { PyFunctionSymbol, PyModuleInfo, PythonProjectGraph } from './pythonModuleGraph';
import { refusingConditions } from './pythonCallerClaims';
import { joined } from './pythonMoneyRules';
import { rule, type Emit } from './pythonStructuralAnalyzer';

const EDITABLE_COOKIE = () => rule('PY-COOKIE-IDENTITY', 'cookie-identity', 'Login cookie holds the bare user name', 'Broken Authentication', 'CWE-565', 'High', 'Keep who is signed in in a signed or server-side session.', 'Needs Review');
const NO_EXPIRY = () => rule('PY-JWT-POLICY', 'token-without-expiry', 'Access tokens never expire', 'Broken Authentication', 'CWE-613', 'Medium', 'Remove JWT_ACCESS_TOKEN_EXPIRES = False and give tokens a short life.', 'Needs Review');
const LOGOUT_KEEPS = () => rule('PY-SESSION-NOT-ENDED', 'session-not-ended', 'Signing out leaves the token valid for ever', 'Broken Authentication', 'CWE-613', 'Medium', 'Record the token id in a blocklist on sign-out, and let tokens expire.', 'Needs Review');
const BLOCK_IGNORED = () => rule('PY-SESSION-NOT-ENDED', 'session-not-ended', 'A blocked account keeps its access: the flag is only read at sign-in', 'Broken Authentication', 'CWE-613', 'Medium', 'Check the flag for every request (user_lookup_loader, token_in_blocklist_loader), and let tokens expire.', 'Needs Review');
const ACCOUNT_TABLE = () => rule('PY-HARDCODED-SECRET', 'py-hardcoded-secret', 'User names with clear-text passwords in the source', 'Exposed Credentials & Secrets', 'CWE-798', 'High', 'Keep accounts in a database with hashed passwords.', 'Needs Review');

interface Part { mod: PyModuleInfo; fn: PyFunctionSymbol; raw: string; text: string }

/** What a string says is not code: `f"{name}|token"` signs nothing. */
const withoutText = (code: string) => code.replace(/(["'])(?:\\.|(?!\1)[^\\\n])*\1/g, (s) => [...s.matchAll(/\{([^{}]*)\}/g)].map((m) => m[1]).join(' '));
/** Calls that only change how a value is written. */
const REWRITES = /^(?:b64encode|urlsafe_b64encode|standard_b64encode|encode|decode|str|dumps|format|get|lower|strip|quote|quote_plus|hexlify|hex|dict|bytes)$/;
const WHO = /\b\w*(?:user(?:_?name|_?id)?|e?mail|login|account(?:_?id)?|uid)\b/i;
const PROVEN = /unsign|get_signed_cookie|get_secure_cookie|\bhmac\b|signer|serializer|\bjwt\b|decrypt|fernet|\bverify|\bvalidate|\bsession\b|compare_digest/i;

/** `resp.set_cookie("user", b64encode(username))` at sign-in, and another handler that takes the cookie at its word. */
function editableCookie(parts: Part[], emitIn: (mod: PyModuleInfo) => Emit): void {
  // A constant and the text it holds are the same cookie.
  const nameOf = (mod: PyModuleInfo, token: string) => /^['"]/.test(token) ? token.slice(1, -1) : extractConstString(mod.topLevelAssigns.get(token)?.value) ?? extractConstString([...parts].map((p) => p.mod.topLevelAssigns.get(token.split('.').pop()!)?.value).find(Boolean)) ?? token;
  const readers = parts.flatMap((p) => [...p.text.matchAll(/(?:\b(\w+)\s*=\s*)?\b(?:self\.)?request\.(?:cookies|COOKIES)(?:\.get\(\s*|\[\s*)(['"][\w-]+['"]|[A-Za-z_][\w.]*)/g)].map((m) => ({ ...p, held: m[1], cookie: nameOf(p.mod, m[2]) })));
  for (const p of parts) {
    if (!/passw|\bpwd\b/i.test(p.text)) continue;
    for (const m of p.text.matchAll(/\.set_cookie\(\s*(?:key\s*=\s*)?(['"][\w-]+['"]|[A-Za-z_][\w.]*)\s*,\s*([^\n]*)/g)) {
      const cookie = nameOf(p.mod, m[1]);
      if (/last|recent|prefill|theme|lang/i.test(cookie)) continue;
      // Up to the comma that ends the value.
      let depth = 0;
      let end = 0;
      for (; end < m[2].length && !(depth === 0 && /[,)]/.test(m[2][end])); end++) depth += /[([{]/.test(m[2][end]) ? 1 : /[)\]}]/.test(m[2][end]) ? -1 : 0;
      let value = m[2].slice(0, end).replace(/^value\s*=\s*/, '');
      const before = p.text.slice(0, m.index);
      for (let hop = 0; hop < 2 && /^\w+$/.test(value.trim()); hop++) {
        const made = [...before.matchAll(new RegExp(`\\b${value.trim()}\\s*=(?!=)\\s*([^\\n]*)`, 'g'))].pop()?.[1];
        if (!made || /\brequest\.|\bdata\b/.test(made)) break;
        value = made;
      }
      const code = withoutText(value);
      const calls = [...code.matchAll(/(?:([\w.]+)\.)?(\w+)\s*\(/g)];
      const rewrites = calls.every((c) => REWRITES.test(c[2]) && (c[2] !== 'dumps' || /(?:^|\.)json$/.test(c[1] ?? 'json')));
      if (!rewrites || !(WHO.test(code) || calls.some((c) => c[2] === 'get') && /['"](?:user\w*|login|e?mail)['"]/i.test(value))) continue;
      const believed = readers.some((r) => {
        if (r.cookie !== cookie || r.fn === p.fn || PROVEN.test(r.text) || /passw|\bpwd\b/i.test(r.text)) return false;
        // The value itself or something unpacked from it decides, or picks the record.
        const names = new Set([r.held].filter(Boolean));
        for (const a of r.text.matchAll(/^[ \t]*(\w+)\s*=(?!=)([^\n]*)$/gm)) if ([...names].some((n) => new RegExp(`\\b${n}\\b`).test(a[2])) || a[2].includes('cookies')) names.add(a[1]);
        const used = new RegExp(`\\b(?:${[...names].join('|') || '(?!)'})\\b`);
        return refusingConditions(r.text).some((c) => used.test(c)) || r.text.split('\n').some((l) => (/^\s*(?:if|elif)\b[^\n]*[=!]=/.test(l) || /\.(?:get|filter|filter_by|execute|find_one|query)\([^\n]*|\bget_\w*user\w*\(/.test(l) && !/cookies|COOKIES/.test(l)) && used.test(l));
      });
      if (believed) emitIn(p.mod)(EDITABLE_COOKIE(), p.fn.line + p.raw.slice(0, m.index).split('\n').length - 1);
    }
  }
}

const ENDS_TOKEN = /revoke|block_?list|black_?list|deny_?list|redis|\bjti\b|\.delete\(|\bDELETE\b|token_version|session/i;
const BLOCKED = /\.(is_blocked|blocked|is_banned|banned|is_suspended|suspended|is_disabled|disabled|is_locked|locked|is_active|active|is_enabled|enabled)\b/;

/** With tokens that never expire, sign-out and blocking have to be looked at on every request. */
function endlessTokens(parts: Part[], mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  let endless = false;
  for (const mod of mods) {
    codeLines(mod.parsed).forEach((l, i) => {
      if (!/\bJWT_ACCESS_TOKEN_EXPIRES\b['"\]]*\s*[=:]\s*False\b/.test(l)) return;
      endless = true;
      emitIn(mod)(NO_EXPIRY(), i + 1);
    });
    if (/create_access_token\([^\n]*expires_delta\s*=\s*False/.test(joined(mod.parsed.content))) endless = true;
  }
  const code = mods.map((m) => m.parsed.content.replace(/^\s*#.*$/gm, '')).join('\n');
  // A loader that is asked for every token.
  if (!endless || /token_in_block_?list_loader|token_in_blacklist_loader|user_(?:lookup|loader_callback)_loader|token_verification_loader/.test(code)) return;
  for (const { mod, fn, raw, text } of parts) {
    const about = `${fn.name} ${fn.decorators.map((d) => extractConstString(d.callNode?.args[0]) ?? '').join(' ')}`;
    if (/log_?-?out|sign_?-?out/i.test(about) && fn.decorators.some((d) => /jwt_required/.test(d.rawName)) && !ENDS_TOKEN.test(text.slice(text.indexOf('def ')))) emitIn(mod)(LOGOUT_KEEPS(), fn.line);
    if (!/create_access_token\(/.test(text)) continue;
    const check = refusingConditions(text).find((c) => BLOCKED.test(c));
    const flag = check && BLOCKED.exec(check)![1];
    if (!flag || !new RegExp(`\\.${flag}\\s*=(?!=)`).test(code)) continue;
    if (parts.some((p) => p.fn !== fn && !/create_access_token\(/.test(p.text) && refusingConditions(p.text).some((c) => new RegExp(`\\.${flag}\\b`).test(c)))) continue;
    emitIn(mod)(BLOCK_IGNORED(), fn.line + raw.slice(0, text.indexOf(check!)).split('\n').length - 1);
  }
}

const HASHED = /^(?:\$|[0-9a-f]{32,}$|(?:pbkdf2|scrypt|argon2|bcrypt|sha\d*|md5)\b)/i;
/** `USERS = {"ann": "secret"}` compared with what somebody typed. */
function accountTables(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  for (const mod of mods) for (const [name, { value, line }] of mod.topLevelAssigns) {
    const values = value._type === 'Dict' ? (value as PyDict).values.map((v: PyAstNode) => extractConstString(v)) : [];
    if (!values.length || !values.every((v) => v && v.length > 2 && !HASHED.test(v))) continue;
    const entry = `\\b${name}(?:\\.get\\(\\s*|\\[\\s*)[\\w.]+(?:\\s*,[^)\\]]*)?[)\\]]`;
    const typed = '\\w*(?:passw\\w*|pwd|passphrase)\\b(?![(.])';
    const code = codeLines(mod.parsed).join('\n');
    const held = new RegExp(`\\b(\\w+)\\s*=\\s*${entry}\\s*$`, 'm').exec(code)?.[1];
    const stored = held ? `(?:${entry}|\\b${held}\\b)` : entry;
    if (new RegExp(`${stored}\\s*[!=]=\\s*${typed}|\\b${typed}\\s*[!=]=\\s*${stored}|compare_digest\\([^\\n]*${stored}`, 'i').test(code)) emitIn(mod)(ACCOUNT_TABLE(), line);
  }
}

export function checkSignInState(graph: PythonProjectGraph, mods: PyModuleInfo[], textOf: (mod: PyModuleInfo, fn: PyFunctionSymbol) => string, emitIn: (mod: PyModuleInfo) => Emit): void {
  accountTables(mods, emitIn);
  if (!graph.routes.length) return;
  const parts = mods.flatMap((mod) => mod.allFunctions.map((fn) => {
    const raw = textOf(mod, fn);
    return { mod, fn, raw, text: joined(raw) };
  }));
  editableCookie(parts, emitIn);
  endlessTokens(parts, mods, emitIn);
}
