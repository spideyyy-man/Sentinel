import type { IngestedFile } from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding } from './extendedRules';
import type { RawDetection } from './layer1ConfigSecrets';

const SCANNED = /\.(?:[cm]?[jt]sx?|py|svelte|vue|json|ya?ml|toml|ini|conf|cfg|properties|sql|txt)$|(?:^|\/)\.env(?:\.[\w-]+)*$|(?:^|\/)(?:docker-compose[^/]*|Dockerfile[^/]*)$/i;
const CONFIG = /\.(?:ya?ml|toml|ini|conf|cfg|properties)$|(?:^|\/)(?:Dockerfile[^/]*|\.env(?:\.[\w-]+)*)$/i;
const SKIPPED_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|examples?|docs?|locales?|i18n|lang|translations?|\.github)\/|\.(?:test|spec|example|sample|template)\.|\.(?:example|sample|template|dist)$|(?:^|\/)(?:package(?:-lock)?\.json|openapi[^/]*|swagger[^/]*)$/i;
/** The name has to END in the credential word, so `passwordField` or `secretName` do not match. */
const SECRET_KEY = /(?:^|[_.-])(?:password|passwd|pwd|secret|api_?key|secret_?key|access_?key|secret_?access_?key|session_?token|private_?key|client_?secret|auth_?token|access_?token|db_?pass)$|[a-z](?:Password|Passwd|Secret|ApiKey|SecretKey|SecretAccessKey|AccessToken|AuthToken|SessionToken)$|^(?:apiKey|secretKey|secretAccessKey|clientSecret|privateKey|authToken|accessToken|sessionToken)$/i;
const PLACEHOLDER = /\$\{|\{\{|<[^>]*>|%[sd(]|process\.env|os\.environ|^(?:x+|\*+|\.+|-+)$|^(?:your|my)[_-]|example|placeholder|change[_-]?me$|dummy|redacted|^todo|^(?:https?:|\/|\.\/)|^(?:password|passwd|pwd|secret|token|key|string|str|text|hidden|required|optional|true|false|null|none|undefined|new-password|current-password)$/i;

/** `name: 'value'`, `name = "value"`, `['NAME'] = 'value'`. */
const QUOTED = /([A-Za-z_][\w.-]*)["']?\]?\s*(?::|=)\s*(["'`])((?:(?!\2)[^\\\n])+)\2/g;
/** Unquoted value of a YAML / compose / properties entry. */
const BARE = /^\s*(?:-\s+|ENV\s+)?([\w.-]+)\s*[:=]\s*([^\s"'#$&*|>{[][^\s#]*)\s*$/;
/** Literal key handed straight to a signing or encryption call. */
const KEY_ARGUMENT = /(?:\bjwt\.(?:sign|verify|encode|decode)\((?:[^,()]|\((?:[^()]|\([^()]*\))*\))+,\s*|\bFernet\(\s*b?)(["'`])([^"'`\n]{3,})\1/g;

function looksLikeValue(name: string, value: string): boolean {
  if (value.length < 3 || /\s/.test(value) || PLACEHOLDER.test(value)) return false;
  // `password: 'Password'`, `apiKey: 'API_KEY'` and `secret: 'config.secret'` are labels or references.
  const flat = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  return flat(name) !== flat(value) && !/^(?:[A-Z][A-Z_]+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/.test(value) && !/^[a-z]+(?:\.[A-Za-z_]+)+$/.test(value);
}

/** `jwtSecret: process.env.JWT_SECRET || 'literal'`: the committed fallback is the secret. */
const FALLBACK = /([A-Za-z_][\w.-]*)["']?\]?\s*[:=]\s*(?:process\.env(?:\.\w+|\[[^\]]*\])|[\w.]*(?:req|request|config|env|options|opts)\b[\w.]*)\s*(?:\|\||\?\?|\||\bor\b)\s*(["'`])([^"'`\\\n]+)\2/g;
/** A secret-named value compared with a literal is a password written into the check. */
const COMPARED = /(\.?)\b([A-Za-z_]\w*)(?:["']\])?\s*(?:===|!==|==|!=)\s*(["'])([^"'\\\n]+)\3/g;
const COMPARED_NAME = /(?:password|passwd|pwd|secret|api_?key|admin_?key|master_?key|secret_?key|private_?key|auth_?token|access_?token|client_?secret)$/i;
/** `var token = '<40 random characters>'`: too generic a name unless the value looks generated. */
const TOKEN_ASSIGN = /\b(\w*token)["']?\s*[:=]\s*(["'`])([A-Za-z0-9_+/=-]{20,})\2/gi;
/** A literal handed to a password hasher is a password someone wrote down. */
const HASHED = /\b(?:hash_?password|generate_password_hash|make_password|set_password|hashpw|bcrypt\.hash(?:Sync)?|argon2\.hash|encrypt_?password)\(\s*b?(["'])([^"'\\\n$<{%]{3,})\1/gi;
const PASSWORD_PAIR = /(?<![\w-])["']?(?:pass|passwd|password|pwd)["']?\s*[:=]\s*(["'])([^"'\\\n\s$<{]{3,})\1/i;
/** `name:` also labels form fields, so it only counts on the password's own line. */
const NAMED_PAIR = /(?<![\w-])["']?name["']?\s*:\s*(["'])(?!pass|pwd)[^"'\\\n]{2,}\1/i;
const IDENTITY_PAIR = /(?<![\w-])["']?(user|username|user_name|email|login)["']?\s*[:=]\s*(["'])([^"'\\\n]{2,})\2/i;
const SEED_TUPLES = /^\s*\w*(?:user|account|credential)\w*\s*=\s*\[\s*\(/i;
const DOCKER_ENV = /^\s*(?:ENV|ARG)\s+(\w*(?:SECRET|PASSWORD|PASSWD|SECRET_KEY|API_?KEY))(?:=|\s+)(["']?)([^\s"'$]+)\2\s*$/i;
const CHPASSWD = /\becho\s+["']?[\w-]+:([^\s"'$|]+)["']?\s*\|\s*(?:sudo\s+)?chpasswd\b/;
const TEXT_ENTRY = /^\s*[\w-]*(?:secret|password|passwd|api[_-]?key|token)\s*[:=]\s*(\S{16,})\s*$/i;
const SQL_INSERT = /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+[`"\[]?\w*(?:user|account|admin|login|credential|member)\w*[`"\]]?\s*(?:\(([^()]*)\)\s*)?VALUES\s*\(([^()]*)\)/gi;

const entropy = (s: string) => [...new Set(s)].reduce((sum, c) => {
  const p = s.split(c).length - 1;
  return sum - (p / s.length) * Math.log2(p / s.length);
}, 0);
const generated = (s: string) => /\d/.test(s) && /[A-Za-z]/.test(s) && entropy(s) >= 3.5;

/** Passwords written into the rows that seed a users table. */
function seededSqlRows(content: string): [number, string][] {
  const found: [number, string][] = [];
  for (const m of content.matchAll(SQL_INSERT)) {
    const values = m[2].match(/\s*(?:'[^'\n]*'|"[^"\n]*"|[^,]+)/g)?.map((v) => v.trim()) ?? [];
    const literal = (v = '') => /^(['"])[^'"]*\1$/.test(v) && !/[{}$%?<]/.test(v) ? v.slice(1, -1) : '';
    let secret = '';
    if (m[1]) {
      const column = m[1].split(',').findIndex((c) => /^\W*(?:pass|passwd|password|pwd)(?:_?hash)?\W*$/i.test(c));
      secret = literal(values[column]);
    } else {
      // Without column names: at least a name and a second bare word, and no address that would make the row contact data.
      const words = values.map(literal).filter(Boolean);
      if (words.length >= 2 && !words.some((w) => /\S@\S+\.\w/.test(w))) secret = words[1];
    }
    // A stored digest is not the password.
    if (secret.length < 3 || /^\$(?:2[aby]|argon|pbkdf)|^(?:pbkdf2|scrypt|sha\d*):|^[0-9a-f]{32,}$/i.test(secret)) continue;
    const at = m.index! + m[0].lastIndexOf(secret);
    found.push([content.slice(0, at).split('\n').length, secret]);
  }
  return found;
}

export function findHardcodedCredentials(file: IngestedFile, skipLines: ReadonlySet<number>): RawDetection[] {
  const path = file.path.replace(/\\/g, '/');
  if (!SCANNED.test(path) || SKIPPED_PATH.test(path)) return [];
  const lines = file.content.split(/\r?\n/);
  if (lines.some((l) => l.length > 2000)) return []; // minified bundle
  const hits = new Map<number, string[]>();
  const add = (line: number, value: string) => hits.set(line, [...(hits.get(line) ?? []), value]);
  const text = /\.txt$/i.test(path);
  const docker = /(?:^|\/)Dockerfile[^/]*$/i.test(path);
  lines.forEach((line, i) => {
    const n = i + 1;
    if (text) {
      const m = TEXT_ENTRY.exec(line);
      if (m && generated(m[1])) add(n, m[1]);
      return;
    }
    if (/^\s*(?:\/\/|#|\*)/.test(line)) {
      // A real secret left in a comment is still committed; only values shaped like one, not documentation words.
      if (/^\s*(?:\/\/|#)/.test(line)) for (const m of line.matchAll(QUOTED)) {
        if (SECRET_KEY.test(m[1].replace(/^.*\s/, '')) || /\b(?:secret|password)\b[^:=]*[:=]/i.test(line)) {
          if (m[3].length >= 8 && /[a-z]/.test(m[3]) && /[A-Z]/.test(m[3]) && /\d/.test(m[3]) && looksLikeValue(m[1], m[3]) && !/password\d*$/i.test(m[3])) add(n, m[3]);
        }
      }
      return;
    }
    for (const m of line.matchAll(QUOTED)) {
      if (SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[3])) add(n, m[3]);
    }
    for (const m of line.matchAll(KEY_ARGUMENT)) if (looksLikeValue('key', m[2])) add(n, m[2]);
    for (const m of line.matchAll(FALLBACK)) if (SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[3])) add(n, m[3]);
    for (const m of line.matchAll(COMPARED)) {
      const [, dot, name, , value] = m;
      // A bare `key` or `token` is often a map or keyboard key, so it needs a value with letters and digits.
      const loose = !dot && /^(?:key|token)$/i.test(name) && value.length >= 6 && /\d/.test(value) && /[a-z]/i.test(value);
      if ((COMPARED_NAME.test(name) || loose) && value.length >= 4 && looksLikeValue(name, value)) add(n, value);
    }
    for (const m of line.matchAll(TOKEN_ASSIGN)) if (generated(m[3]) && !PLACEHOLDER.test(m[3])) add(n, m[3]);
    for (const m of line.matchAll(HASHED)) add(n, m[2]);

    // A password beside a literal user name is an account, however weak or generic the password reads.
    const pair = PASSWORD_PAIR.exec(line);
    if (pair) {
      const near = [line, ...lines.slice(Math.max(0, i - 3), i).reverse(), ...lines.slice(i + 1, i + 3)];
      const identity = near.map((l) => IDENTITY_PAIR.exec(l)).find(Boolean);
      const flat = (v: string) => v.toLowerCase().replace(/[^a-z0-9]/g, '');
      if ((identity ? flat(identity[1]) !== flat(identity[3]) : NAMED_PAIR.test(line)) && !/^(?:\*+|x+|your.*|example|placeholder|redacted)$/i.test(pair[2])) add(n, pair[2]);
    }
    if (SEED_TUPLES.test(line)) for (const m of line.matchAll(/\(\s*(["'])[^"']+\1\s*,\s*(["'])([^"']*\d[^"']*)\2\s*\)/g)) add(n, m[3]);

    if (docker) {
      const env = DOCKER_ENV.exec(line);
      if (env && looksLikeValue(env[1], env[3])) add(n, env[3]);
      const chpasswd = CHPASSWD.exec(line);
      if (chpasswd) add(n, chpasswd[1]);
    }
    if (CONFIG.test(path)) {
      const m = BARE.exec(line);
      if (m && SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[2])) add(n, m[2]);
    }
  });
  if (!text) for (const [line, value] of seededSqlRows(lines.join('\n'))) add(line, value);
  // Every value found is masked first, so one finding's context lines cannot reveal another's.
  const masked = { ...file, content: lines.map((l, i) => (hits.get(i + 1) ?? []).reduce((out, v) => out.split(v).join('[REDACTED]'), l)).join('\n') };
  return [...hits.keys()].filter((line) => !skipLines.has(line)).map((line) => ({
    ...extendedFinding('SEC-HARDCODED-CREDENTIAL', line),
    engine: 'Layer 1 — Config & Secret Analyzer',
    file: file.path,
    line,
    evidence: buildCodeEvidence(masked, line, 'Layer 1 — Config & Secret Analyzer'),
  }));
}
