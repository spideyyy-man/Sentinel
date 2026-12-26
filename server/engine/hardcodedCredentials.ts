import type { IngestedFile } from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding } from './extendedRules';
import { isNotShipped, looksGenerated } from './filePurpose';
import { isExpiredToken } from './harmlessSecrets';
import type { RawDetection } from './layer1ConfigSecrets';

const SCANNED = /\.(?:[cm]?[jt]sx?|py|svelte|vue|json|ya?ml|toml|ini|conf|cfg|properties|sql|txt)$|(?:^|\/)\.env(?:\.[\w-]+)*$|(?:^|\/)(?:docker-compose[^/]*|Dockerfile[^/]*)$/i;
const CONFIG = /\.(?:ya?ml|toml|ini|conf|cfg|properties)$|(?:^|\/)(?:Dockerfile[^/]*|\.env(?:\.[\w-]+)*)$/i;
const SKIPPED_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|examples?|docs?|locales?|i18n|lang|translations?|\.github)\/|(?:^|\/)(?:tests|test_[\w-]+|[\w-]+_tests?|conftest)\.py$|\.(?:test|spec|example|sample|template)\.|[.-](?:example|exemple|sample|template|dist)$|(?:^|\/)(?:package(?:-lock)?\.json|openapi[^/]*|swagger[^/]*|(?:i18n|locales?|translations?)[^/]*\.json)$/i;
/** The name has to END in the credential word, so `passwordField` or `secretName` do not match. */
const SECRET_KEY = /(?:^|[_.-])(?:password|passwd|pwd|secret|api_?key|secret_?key|access_?key|secret_?access_?key|session_?token|secret_?token|private_?key|(?:encryption|signing|jwt|hmac)_?key|(?:token|password|secret)_?salt|client_?secret|auth_?token|access_?token|db_?pass)$|[a-z](?:Password|Passwd|Secret|ApiKey|SecretKey|SecretAccessKey|AccessToken|AuthToken|SessionToken)$|^(?:apiKey|secretKey|secretAccessKey|clientSecret|privateKey|authToken|accessToken|sessionToken)$/i;
const PLACEHOLDER = /(?:^|[_-])not[_-](?:a[_-])?real(?:$|[_-])|x{4,}|^[.#][a-z][\w-]*$|^\{[\w.]+\}$|\(\?[=!<:]|^\w+:\/\/|\$\{|\{\{|<[^>]*>|%[sd(]|process\.env|os\.environ|^(?:x+|\*+|\.+|-+)$|^(?:your|my|invalid|per-user|replace)[_-]|^\(\w+\)$|^[a-z]+:\d{1,3}$|^[a-z_]+=[a-z_]+$|(?:^|-)no-key|-managed$|^(?:bg|text|border|ring|fill|stroke)-[a-z]+-\d{2,3}$|example|placeholder|change[_-]?me$|^change[_-]?(?:this|it)|(?:must|should)_(?:be|have)_|…$|\.{3}$|[^ -~]|^pk\.eyJ|^pk_(?:live|test)_|dummy|redacted|^todo|^(?:https?:|\/|\.\/)|^(?:password|passwd|pwd|secret|token|key|string|str|text|hidden|required|optional|true|false|null|none|undefined|boolean|number|object|function|new-password|current-password)$/i;

/** `name: 'value'`, `name = "value"`, `['NAME'] = 'value'`. */
const QUOTED = /([A-Za-z_][\w.-]*)["']?\]?\s*(?::|=)\s*(["'`])((?:(?!\2)[^\\\n])+)\2/g;
/** Unquoted value of a YAML / compose / properties entry. */
const BARE = /^\s*(?:-\s+|ENV\s+)?([\w.-]+)\s*[:=]\s*([^\s"'#$&*|>{[][^\s#]*)\s*$/;
/** Literal key handed straight to a signing or encryption call; commas inside the claims object do not end the first argument. */
const KEY_ARGUMENT = /(?:\bjwt\.(?:sign|verify|encode|decode)\((?:[^,(){}]|\((?:[^()]|\([^()]*\))*\)|\{(?:[^{}]|\{[^{}]*\})*\})+,\s*|\bFernet\(\s*b?)(["'`])([^"'`\n]{3,})\1/g;

/** A stored digest is not the password. */
const DIGEST = /^\$(?:2[abxy]?|argon2\w*|scrypt|pbkdf2[\w-]*|[156])\$|^(?:pbkdf2|scrypt|sha\d*)[:_$]|^[0-9a-f]{32,}$/i;

/** Salted, slow digests cannot be turned back; an unsalted hex digest of a weak password can. */
const ADAPTIVE = /^\$(?:2[abxy]?|argon2\w*|scrypt|pbkdf2[\w-]*)\$/i;

const lastWords = (s: string, count: number) => s.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).slice(-count).join('_');

/** `HEADER = 'x-access-key'`, `STORED_AS = 'vault:s3_secret_key'`, `{ password: 'sshPassword' }`: where the credential is kept, not its value. */
export function namesACredential(name: string, value: string, entry = false): boolean {
  // Clients of a local model server insist on a key that nobody checks.
  if (/api_?key$/i.test(name) && /^(?:local|unused|none|ollama|lm-?studio|not[-_]?(?:needed|used|required)|no[-_]?(?:key|auth))$/i.test(value)) return true;
  // `closing_date_no_password: 'refuse'` says what happens without one.
  if (/(?:^|_)(?:no|without|missing)_(?:password|token|secret|key)$/i.test(name)) return true;
  if (/^x-[a-z]+(?:-[a-z]+)+$/i.test(value)) return true;
  // `KEPT_PRIVATE_FLAG_KEY = 'kept_private_flag'`
  if (value.split('_').length > 2 && (name.toLowerCase().startsWith(`${value}_`) || name.toLowerCase().endsWith(`_${value}`))) return true;
  if (/^[a-z]+(?:_[a-z\d]+){3,}$/.test(value) && lastWords(name, 2) === lastWords(value, 2)) return true;
  // `KEYCLOAK_SECRET=DEV-KEYCLOAK-SECRET`: the name again, marked as a stand-in.
  const flat = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (/^(?:dev|test|local)[-_]/i.test(value) && flat(value.replace(/^[a-z]+[-_]/i, '')) === flat(name)) return true;
  // `my_secret_key` and `rootPassword` are what people type as the password itself.
  if (/\d/.test(value) || /^(?:my|our|the|super|very|just|root|admin|default|dev|test|top|strong|hard|insecure|secret|password)/i.test(value)) return false;
  if (/^[a-z]+[:.][a-z]+(?:_[a-z]+)+$/.test(value) && lastWords(name, 2) === lastWords(value, 2)) return true;
  // A table from one field name to another.
  return entry && /^(?:[a-z]+(?:[A-Z][a-z]+)+|[a-z]+(?:_[a-z]+)+|[A-Z]+(?:_[A-Z]+)+)$/.test(value) && lastWords(name, 1) === lastWords(value, 1);
}

function looksLikeValue(name: string, value: string): boolean {
  // `'Password': 'Updated.'` is a message, `please_choose_a_long_value` an instruction.
  if (/^[A-Z][a-z]+[.!]$|^(?:please|you_(?:must|should)|choose|replace|enter|insert|generate)[_-][a-z]+[_-]/i.test(value)) return false;
  if (value.length < 3 || /\s/.test(value) || PLACEHOLDER.test(value)) return false;
  // `password: 'Password'`, `apiKey: 'API_KEY'` and `secret: 'config.secret'` are labels or references.
  const flat = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  return flat(name) !== flat(value) && !/^(?:[A-Z][A-Z_]+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/.test(value) && !/^[a-z][A-Za-z]*(?:\.[A-Za-z_]+)+$/.test(value) && !/^(?:test|dev)-only-/i.test(value);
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
/** `email: 'Correo electrónico'` labels the field, so the password beside it is a label as well. */
const isLabel = (m: RegExpExecArray) => /^email$/i.test(m[1]) && /\s/.test(m[3]) && !m[3].includes('@');
const IDENTITY_PAIR = /(?<![\w-])["']?(user|username|user_name|email|login)["']?\s*[:=]\s*(["'])([^"'\\\n]{2,})\2/i;
const SEED_TUPLES = /^\s*\w*(?:user|account|credential)\w*\s*=\s*\[\s*\(/i;
const DOCKER_ENV = /^\s*(?:ENV|ARG)\s+(\w*(?:SECRET|PASSWORD|PASSWD|SECRET_KEY|API_?KEY))(?:=|\s+)(["']?)([^\s"'$]+)\2\s*$/i;
const CHPASSWD = /\becho\s+["']?[\w-]+:([^\s"'$|]+)["']?\s*\|\s*(?:sudo\s+)?chpasswd\b/;
const TEXT_ENTRY = /^\s*[\w-]*(?:secret|password|passwd|api[_-]?key|token)\s*[:=]\s*(\S{16,})\s*$/i;
const SQL_INSERT = /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+[`"\[]?\w*(?:user|account|admin|login|credential|member|employee|customer|staff)\w*[`"\]]?\s*(?:\(([^()]*)\)\s*)?VALUES\s*\(([^()]*)\)/gi;

const ACCOUNT_INSERT = /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+[`"\[]?\w*(?:user|account|admin|login|credential|member|employee|customer|staff)\w*[`"\]]?\s*\(([^()]*)\)\s*VALUES\b/gi;
const ACCOUNT_TABLE = /\binsert\s+(?:or\s+\w+\s+)?into\s+[`"'[]?\w*(?:user|account|admin|login|credential|member|employee|customer|staff)/i;
const PASSWORD_COLUMN = /^\W*(?:hashed_?)?(?:pass|passwd|password|pwd)(?:_?hash)?\W*$/i;
/** `('admin', 'admin123', 0)` or `['Admin', 'a@b.c', 'admin123']`: one row, items split later. */
const ROW = /[[(]\s*((?:'[^'\n]*'|"[^"\n]*"|-?[\w.]+(?:\(\))?)(?:\s*,\s*(?:'[^'\n]*'|"[^"\n]*"|-?[\w.]+(?:\(\))?))+)\s*,?\s*[\])]/g;
/** `md5("jupiter")`, `hash('letmein')`: a digest function fed a literal; its own algorithm name is not one. */
const DIGESTED = /\b(?:\w*[hH]ash(?:_?[pP]ass\w*)?|md5|sha(?:1|256|512)|pbkdf2(?:Sync)?|scrypt(?:Sync)?)\(\s*b?(["'])(?!(?:md5|sha-?\d+|ripemd\d*|blake\w*)["'])([^"'\\\s$<{]{3,})\1/g;
/** `username === 'guest' && password === 'guest'`: whatever the words, this pair opens the door. */
const LOGIN_PAIR = /\b(?:user_?name|user|email|login)(?:["']\])?\s*={2,3}\s*[\w"'@.-]+\s*(?:&&|and)\s*\(?\s*[\w.[\]"']*(?:password|passwd|pwd)(?:["']\])?\s*={2,3}\s*(?:(["'])([^"'\n]{3,})\1|([A-Z][A-Z0-9_]*)\b)/i;
/** The request that logs a client in: its password belongs to the script's caller, not to this program. */
const LOGIN_REQUEST = /\b(?:fetch|request|post|axios|goto)\s*\(\s*(["'`])[^"'`\s]*\/(?:log-?in|sign-?in|auth\w*|register|sign-?up|token)\1\s*,\s*\{/i;
const SIGNING_ENV = /^\s*\w*(?:JWT|SESSION|COOKIE|AUTH|SIGNING|ENCRYPTION|DJANGO|APP|FLASK)_(?:SECRET|KEY|SECRET_KEY)\s*=\s*["']?([\w+/=.~-]{32,})["']?\s*$/;

const entropy = (s: string) => [...new Set(s)].reduce((sum, c) => {
  const p = s.split(c).length - 1;
  return sum - (p / s.length) * Math.log2(p / s.length);
}, 0);
const generated = (s: string) => /\d/.test(s) && /[A-Za-z]/.test(s) && entropy(s) >= 3.5;

/** `insertUser.run('admin@x.io', hash('admin123'))`, `new User('mike', 'qwerty').create()` */
function seededByCall(content: string): [number, string][] {
  const at = (index: number) => content.slice(0, index).split('\n').length;
  const literal = String.raw`\s*(["'])[^"'\n]+\1\s*,\s*`;
  const found: [number, string][] = [];
  for (const m of content.matchAll(new RegExp(String.raw`\.(?:run|execute)\(${literal}(?:await\s+)?[\w.]*(?:hash\w*|pw|passw\w*|crypt\w*)\(\s*(["'])([^"'\n]{3,})\2`, 'gi'))) found.push([at(m.index), m[3]]);
  for (const m of content.matchAll(new RegExp(String.raw`\b\w*(?:user|account|admin)\w*\.run\(${literal}(["'])([^"'\n@]{3,})\2`, 'gi'))) found.push([at(m.index), m[3]]);
  // The second text could as well be a surname, unless one of them is a password everybody knows.
  const made = [...content.matchAll(new RegExp(String.raw`\bnew\s+(?:User|Account|Admin|Member)\(${literal}(["'])([^"'\n@]{3,})\2`, 'g'))];
  if (made.some((m) => /^(?:p[a@]ss(?:w[o0]rd)?\d*|qwerty\w*|\d{4,10}|admin\d*|letmein|iloveyou|welcome\d*|secret\d*|changeme)$/i.test(m[3])) && /\.(?:create|save|insert|persist)\w*\(/.test(content)) for (const m of made) found.push([at(m.index), m[3]]);
  return found;
}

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
      // The second word of a staff table is a first name.
      if (words.length >= 2 && !/^INSERT[^(]*\b\w*(?:employee|customer|staff)/i.test(m[0]) && !words.some((w) => /\S@\S+\.\w/.test(w))) secret = words[1];
    }
    // A stored digest is not the password.
    if (secret.length < 3 || DIGEST.test(secret)) continue;
    const at = m.index! + m[0].lastIndexOf(secret);
    found.push([content.slice(0, at).split('\n').length, secret]);
  }
  return found;
}

/** Literal account rows bound to `INSERT INTO users (name, password) VALUES (?, ?)`, or listed after its VALUES. */
function seededParameterRows(content: string, sqlFile: boolean): [number, string][] {
  const found: [number, string][] = [];
  for (const m of content.matchAll(ACCOUNT_INSERT)) {
    const columns = m[1].split(',');
    const at = columns.findIndex((c) => PASSWORD_COLUMN.test(c));
    if (at < 0) continue;
    const end = m.index! + m[0].length;
    // The rows belong to the call that runs the statement, so stop where its bracket closes.
    let depth = 0;
    let stop = end;
    for (; stop < Math.min(content.length, end + 1500) && depth >= 0; stop++) depth += /[([]/.test(content[stop]) ? 1 : /[)\]]/.test(content[stop]) ? -1 : 0;
    const after = content.slice(end, stop).split(/\bINSERT\b|;\s*\n/i)[0];
    const start = Math.max(0, m.index! - 1500);
    const before = content.slice(start, m.index!);
    const cut = Math.max(before.search(/\b(?:INSERT|CREATE)\b(?![\s\S]*\b(?:INSERT|CREATE)\b)/i), 0);
    const rows = (text: string, offset: number) => [...text.matchAll(ROW)].flatMap((row) => {
      // `flash("saved", "success")` is a call, not a row.
      // Neither is `methods=["GET", "POST"]`.
      if (/[\w$=]\s*$/.test(text.slice(0, row.index!))) return [];
      const values = row[1].match(/'[^'\n]*'|"[^"\n]*"|-?[\w.]+/g) ?? [];
      const quoted = values.filter((v) => /^['"]/.test(v)).length;
      const value = /^['"]/.test(values[at] ?? '') ? values[at].slice(1, -1) : '';
      if (quoted < 2 || values.length < 2 || Math.abs(values.length - columns.length) > 2) return [];
      // In a .sql seed the digest itself is what every installation gets, so the account is open to whoever cracks or knows it.
      // `'" + user.password + "'` is put together from what the request sent.
      if (value.length < 3 || /\s|[{}%]|^[?:]|^\$\d+$|^["'`]\s*\+|\+\s*["'`]$/.test(value) || (DIGEST.test(value) && !(sqlFile && /^\$2/.test(value)))) return [];
      return [[content.slice(0, offset + row.index! + row[0].indexOf(value)).split('\n').length, value] as [number, string]];
    });
    const later = rows(after, end);
    const earlier = later.length ? [] : rows(before.slice(cut), start + cut);
    // A list above the statement counts only when it looks like a table of accounts.
    found.push(...later, ...(earlier.length >= 2 ? earlier : []));
  }
  return found;
}

/** Lines of Python docstrings: a string that is a statement of its own is documentation. */
export function docstringLines(path: string, lines: string[]): ReadonlySet<number> {
  const inside = new Set<number>();
  if (!/\.py$/i.test(path)) return inside;
  let quote = '';
  lines.forEach((line, i) => {
    if (quote) {
      inside.add(i + 1);
      if (line.includes(quote)) quote = '';
      return;
    }
    const open = /^\s*[rRuU]?("{3}|'{3})/.exec(line);
    if (!open) return;
    // The closing quotes of an assigned string also start a line, so the statement must follow a header or open the file.
    const previous = lines.slice(0, i).reverse().find((l) => l.trim() && !/^\s*#/.test(l)) ?? '';
    if (previous && !/:\s*(?:#.*)?$/.test(previous)) return;
    inside.add(i + 1);
    if (!line.slice(open[0].length).includes(open[1])) quote = open[1];
  });
  return inside;
}

/** `"Example of a valid password: 'Abc1!'"`: a quoted word in a sentence. SQL keywords do introduce real assignments. */
function insideSentence(line: string, at: number, quote: string): boolean {
  const before = line.slice(0, at);
  const outer = quote === '"' ? "'" : '"';
  return before.split(outer).length % 2 === 0 && /[A-Za-z]\s+$/.test(before) && !/\b(?:SET|AND|OR|WHERE|BY|WITH)\s+$/i.test(before);
}

/** `print("Password:", paint["x"](made))`: the quote after the name ends the text, and code follows. */
function closesText(line: string, m: RegExpMatchArray): boolean {
  const open = line.slice(0, m.index! + m[0].indexOf(m[2])).split(m[2]).length % 2 === 0;
  return open && /^\s*[,)\]+]/.test(m[3]);
}

export function findHardcodedCredentials(file: IngestedFile, skipLines: ReadonlySet<number>): RawDetection[] {
  const path = file.path.replace(/\\/g, '/');
  const lines = file.content.split(/\r?\n/);
  const hits = new Map<number, string[]>();
  // Outside the app itself only a value a machine made can be a live credential.
  const shipped = !isNotShipped(path);
  // The template of a cluster secret, filled in at deployment: `client-secret: secret-key`.
  const manifest = /\.ya?ml$/i.test(path) && /^kind:\s*Secret\b/m.test(file.content);
  const add = (line: number, value: string) => !isExpiredToken(value) && !(manifest && /^(?:secret|api|client|access|webhook)[-_](?:key|id|secret|token)$/i.test(value)) && (shipped || looksGenerated(value)) && hits.set(line, [...(hits.get(line) ?? []), value]);
  if (!SCANNED.test(path)) return [];
  if (/(?:^|\/)\.env\.(?:example|sample|template)$/i.test(path)) {
    // An example that carries a generated signing key instead of a placeholder ends up in every copy of the file.
    lines.forEach((line, i) => {
      const value = SIGNING_ENV.exec(line)?.[1];
      if (value && generated(value) && /[a-z]/.test(value) && !PLACEHOLDER.test(value) && entropy(value) >= 4) add(i + 1, value);
    });
    return report(file, lines, hits, skipLines);
  }
  if (SKIPPED_PATH.test(path)) return [];
  if (!/\.sql$/i.test(path) && lines.some((l) => l.length > 2000)) return []; // minified bundle
  const docs = docstringLines(path, lines);
  const constants = new Map([...file.content.matchAll(/^\s*(?:export\s+)?(?:const\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(["'])([^"'\n]{3,})\2/gm)].map((m) => [m[1], m[3]]));
  const text = /\.txt$/i.test(path);
  const code = /\.(?:[cm]?[jt]sx?|py|vue|svelte)$/i.test(path);
  const docker = /(?:^|\/)Dockerfile[^/]*$/i.test(path);
  lines.forEach((line, i) => {
    const n = i + 1;
    if (docs.has(n)) return;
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
    const loginRequest = /pass|pwd/i.test(line) && lines.slice(Math.max(0, i - 3), n).some((l) => LOGIN_REQUEST.test(l));
    for (const m of line.matchAll(QUOTED)) {
      const before = line.slice(0, m.index!);
      // `wrong ? 'bad_password' : 'no_user'`, `x = 'password' in data` and `:has-password="expr"` assign nothing.
      if (closesText(line, m) || /\?\s*["'`]?$|(?:^|\s)(?:v-bind)?:$/.test(before) || /^\s+in\b/.test(line.slice(m.index! + m[0].length))) continue;
      if (namesACredential(m[1], m[3], code && /^["']?\s*:/.test(m[0].slice(m[1].length)))) continue;
      if (!SECRET_KEY.test(m[1]) || !looksLikeValue(m[1], m[3]) || ADAPTIVE.test(m[3]) || insideSentence(line, m.index!, m[2]) || loginRequest) continue;
      // Migration tools set a stand-in so that loading the server's settings succeeds; the server never reads this file.
      if (/^process\.env\./.test(m[1]) && /(?:^|\/)(?:knexfile|[\w.-]+\.config)\.[cm]?[jt]s$/.test(path)) continue;
      add(n, m[3]);
    }
    for (const m of line.matchAll(KEY_ARGUMENT)) if (looksLikeValue('key', m[2])) add(n, m[2]);
    // `process.env.JWT_SECRET || 'your-secret'` signs tokens with a string everybody can read whenever the variable is unset.
    for (const m of line.matchAll(FALLBACK)) if (SECRET_KEY.test(m[1]) && !namesACredential(m[1], m[3]) && (looksLikeValue(m[1], m[3]) || (/(?:jwt|session|cookie|signing)_?secret(?:_?key)?$/i.test(m[1]) && /^(?:your|my|change|replace|default|secret)[\w-]*$/i.test(m[3])))) add(n, m[3]);
    for (const m of line.matchAll(COMPARED)) {
      const [, dot, name, , value] = m;
      // A bare `key` or `token` is often a map or keyboard key, so it needs a value with letters and digits.
      const loose = !dot && /^(?:key|token)$/i.test(name) && value.length >= 6 && /\d/.test(value) && /[a-z]/i.test(value) &&
        // `key === 'plan_5_1'` picks an entry.
        (!/^[a-z]+(?:[-_][a-z\d]+)+$/.test(value) || /secret|pass|key|admin/.test(value));
      if ((COMPARED_NAME.test(name) || loose) && value.length >= 4 && looksLikeValue(name, value)) add(n, value);
    }
    const login = LOGIN_PAIR.exec(line);
    const opened = login && (login[2] ?? constants.get(login[3]));
    if (opened) add(n, opened);
    for (const m of line.matchAll(TOKEN_ASSIGN)) if (generated(m[3]) && !PLACEHOLDER.test(m[3])) add(n, m[3]);
    // `DUMMY_HASH = hashPassword('…')` keeps the time of a failed login even; no account has it.
    for (const m of line.matchAll(HASHED)) if (!/dummy/i.test(line.slice(0, m.index) + m[2])) add(n, m[2]);
    if (ACCOUNT_TABLE.test(lines.slice(Math.max(0, i - 6), n).join(' '))) {
      for (const m of line.matchAll(DIGESTED)) add(n, m[2]);
    }

    // A password beside a literal user name is an account, however weak or generic the password reads.
    const pair = PASSWORD_PAIR.exec(line);
    if (pair && !ADAPTIVE.test(pair[2]) && !loginRequest && !(code && namesACredential('password', pair[2], true))) {
      const near = [line, ...lines.slice(Math.max(0, i - 3), i).reverse(), ...lines.slice(i + 1, i + 3)];
      const identity = near.map((l) => IDENTITY_PAIR.exec(l)).find((m) => m && !isLabel(m));
      const flat = (v: string) => v.toLowerCase().replace(/[^a-z0-9]/g, '');
      if ((identity ? flat(identity[1]) !== flat(identity[3]) : NAMED_PAIR.test(line)) && !/^(?:\*+|x+|your.*|example|placeholder|redacted)$/i.test(pair[2])) add(n, pair[2]);
    }
    // `CREATE USER 'app' IDENTIFIED BY 'word'`, `CREATE ROLE app LOGIN PASSWORD 'word'`
    const role = /\.sql$/i.test(path) ? /\b(?:CREATE|ALTER)\s+(?:USER|ROLE)\b.*\b(?:IDENTIFIED\s+(?:WITH\s+\w+\s+)?BY|PASSWORD)\s+'([^'\n]{3,})'/i.exec(line)?.[1] : undefined;
    if (role && !PLACEHOLDER.test(role) && !DIGEST.test(role)) add(n, role);
    if (SEED_TUPLES.test(line)) for (const m of line.matchAll(/\(\s*(["'])[^"']+\1\s*,\s*(["'])([^"']*\d[^"']*)\2\s*\)/g)) add(n, m[3]);

    if (docker) {
      const env = DOCKER_ENV.exec(line);
      if (env && looksLikeValue(env[1], env[3])) add(n, env[3]);
      const chpasswd = CHPASSWD.exec(line);
      if (chpasswd) add(n, chpasswd[1]);
    }
    if (CONFIG.test(path)) {
      const m = BARE.exec(line);
      // In a committed .env the word `password` is the password.
      if (m && /(?:^|\/)\.env$/.test(path) && /_(?:PASSWORD|PASSWD)$/.test(m[1]) && /^(?:password|passwd|secret)$/i.test(m[2])) add(n, m[2]);
      if (m && SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[2])) add(n, m[2]);
    }
  });
  if (!text) {
    const content = lines.join('\n');
    const seeded = [...seededSqlRows(content), ...seededByCall(content), ...seededParameterRows(content, /\.sql$/i.test(path))];
    for (const [line, value] of seeded) if (!hits.get(line)?.includes(value)) add(line, value);
  }
  return report(file, lines, hits, skipLines);
}

function report(file: IngestedFile, lines: string[], hits: Map<number, string[]>, skipLines: ReadonlySet<number>): RawDetection[] {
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
