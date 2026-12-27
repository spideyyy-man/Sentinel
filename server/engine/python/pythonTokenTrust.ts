/** Token checks that let the token decide how it is checked, and sign-ins that ask for nothing. */
import { rule } from './pythonStructuralAnalyzer';

type Report = (r: ReturnType<typeof rule>, index: number) => void;

const KEY_IN_TOKEN = () => rule('PY-JWT-KEY-FROM-TOKEN', 'jwt-key-from-token', 'Token checked with a key that the token itself brings', 'Broken Authentication', 'CWE-347', 'Critical', 'Take the key from your own configuration or a fixed key-set address, chosen by `kid`.', 'Needs Review');
const PUBLIC_AS_SECRET = () => rule('PY-JWT-ALG-CONFUSION', 'jwt-alg-confusion', 'Public key accepted as the shared secret of an HMAC signature', 'Broken Authentication', 'CWE-347', 'Critical', 'Name the one asymmetric algorithm you sign with and refuse every other.', 'Needs Review');
const NONE_ACCEPTED = () => rule('PY-JWT-NONE', 'jwt-none', 'Token without a signature accepted', 'Broken Authentication', 'CWE-347', 'Critical', 'Refuse `alg: none`; check the signature of every token.', 'Needs Review');
const EXPIRY_OFF = () => rule('PY-JWT-EXPIRY-OFF', 'jwt-expiry-off', 'Expired tokens are accepted', 'Broken Authentication', 'CWE-613', 'High', 'Leave the expiry check on.', 'Needs Review');
const ASKS_NOTHING = () => rule('PY-LOGIN-WITHOUT-PROOF', 'login-without-proof', 'Sign-in route gives out a token without asking who is there', 'Broken Authentication', 'CWE-306', 'Critical', 'Require a password or another proof before issuing the token.', 'Needs Review');
const LOCAL_BY_NAME = () => rule('PY-HOST-HEADER-AUTH', 'host-header-auth', 'Caller taken for local because of the Host header', 'Broken Authentication', 'CWE-290', 'High', 'Compare the address of the connection, or require a sign-in.', 'Needs Review');

const FORWARDED = () => rule('PY-FORWARDED-ADDRESS-AUTH', 'forwarded-address-auth', 'Address list compared with a header the caller writes', 'Broken Authentication', 'CWE-290', 'High', 'Compare the address of the connection; behind a proxy of your own let ProxyFix (or the proxy) set it.', 'Needs Review');
const LONG_WAIT = () => rule('PY-LOGIN-DELAY', 'login-delay', 'Failed sign-ins hold a worker for a time that doubles without end', 'Denial of Service', 'CWE-400', 'Medium', 'Cap the delay, or answer 429 at once until it has passed.', 'Needs Review');

const OWNER_UNREAD = () => rule('PY-IDOR-BOLA', 'idor-bola', 'Record of somebody else returned by its id', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Add the signed-in user to the condition of the query, or compare the owner before answering.', 'Needs Review');
const OPEN_LOG = () => rule('PY-BROKEN-ACCESS', 'broken-access', "Log of everybody's actions and addresses shown to any signed-in user", 'Broken Access Control', 'CWE-862', 'Medium', 'Ask for the administrator role before showing the log.', 'Needs Review');
const FIXED_ADMIN = () => rule('PY-SEEDED-ADMIN', 'seeded-admin', 'Administrator created with a password written in the source', 'Exposed Credentials & Secrets', 'CWE-798', 'High', 'Read the first password from the environment, or make a random one and show it once.', 'Needs Review');

const LISTED = /\b(?:not\s+)?in\s+[\w.]*(?:allow|trust|known|valid|permit|issuers|accepted)\w*|\.startswith\(|\b(?:is_|check_|validate_)\w*(?:allowed|trusted|url|issuer)\w*\(/i;
const VERIFIES = /\b(?:decode|verify\w*)\s*\(/;

/** `header["jwk"]`, or a key set fetched from the address the unverified token names. */
function keyFromToken(text: string): number {
  if (!/get_unverified_|verify_signature['"]?\s*:\s*False|b64\w*decode/i.test(text) || LISTED.test(text)) return -1;
  const own = /\b\w*headers?\w*\s*(?:\[\s*|\.get\(\s*)['"](?:jwk|jku|x5c|x5u)['"]/.exec(text);
  if (own && !/request\.headers?\s*(?:\[|\.get)/.test(own[0]) && /from_jwk|public_key\(|load_\w+|PyJWK\w*\(|urlopen|\.get\(|construct\(/.test(text) && VERIFIES.test(text.slice(own.index))) return own.index;
  const issuer = /\b(\w+)\s*=\s*\w+(?:\.get\(\s*|\[\s*)['"]iss['"]/.exec(text);
  const address = issuer && new RegExp(`f['"][^'"\\n]*\\{\\s*${issuer[1]}\\b[^'"\\n]*(?:jwks|well-known|certs|keys)`, 'i').exec(text);
  return address && /urlopen|requests\.|httpx\.|PyJWKClient|\.get\(/.test(text.slice(address.index)) && VERIFIES.test(text.slice(address.index)) ? address.index : -1;
}

/** `decode(token, RSA_PUBLIC_PEM, algorithms=["HS256"])` */
function publicAsSecret(text: string): number {
  for (const m of text.matchAll(/decode\w*\s*\(\s*[\w.]+\s*,\s*(?:key\s*=\s*)?([\w.]+)\s*,\s*algorithms\s*=\s*\[([^\]]*)\]/g)) {
    if (!/['"]HS\d/.test(m[2])) continue;
    if (/(?:^|[_.])pub(?:lic)?(?:_|$)/i.test(m[1]) || new RegExp(`\\b${m[1].replace(/\./g, '\\.')}\\s*=[^\\n]*\\.public_bytes\\(`).test(text)) return m.index;
  }
  return -1;
}

/** `if alg == "none": return payload` in a check written by hand. */
function noneAccepted(text: string): number {
  if (!/['"]alg['"]/.test(text)) return -1;
  const lines = text.split('\n');
  let index = 0;
  for (let i = 0; i < lines.length; index += lines[i].length + 1, i++) {
    if (!/^\s*(?:if|elif)\b.*\balg\w*(?:['"]\s*(?:,\s*['"]\w*['"]\s*)?[)\]])*(?:\.\w+\(\))*\s*(?:==|in)\s*[[({]?\s*['"]none['"]/i.test(lines[i])) continue;
    const depth = /^\s*/.exec(lines[i])![0].length;
    for (let j = i + 1; j < lines.length && (!lines[j].trim() || /^\s*/.exec(lines[j])![0].length > depth); j++) {
      if (/\braise\b|\babort\(/.test(lines[j])) break;
      // `claims = payload` for the code further down, with the checking of the signature left to the `else`.
      if (/^\s*(?:claims|user|current_user|payload|decoded|g\.\w+)\s*=\s*(?:payload|claims|data|decoded)\b/i.test(lines[j]) && /^\s*else\s*:/m.test(lines.slice(j + 1).join('\n'))) return index;
      if (/\breturn\b/.test(lines[j]) && !/\b40[13]\b/.test(lines[j])) {
        if (/\breturn\s+(?!None\b|False\b)\w*(?:payload|claims|data|user|decoded|body|True)\b/i.test(lines[j])) return index;
        break;
      }
    }
  }
  return -1;
}

/** A refresh or sign-out may read an expired token, and so may code that looks at `exp` itself. */
function expiryOff(about: string, text: string): number {
  if (/refresh|renew|expire|log_?out|sign_?out|revoke/i.test(about) || /(?:\[|\.get\()\s*['"]exp['"]/.test(text)) return -1;
  const off = /['"]verify_exp['"]\s*:\s*False/.exec(text);
  return !off || /verify_signature['"]\s*:\s*False/.test(text) ? -1 : off.index;
}

const ISSUES = /\b_*(?:issue|create|make|sign|generate|encode|build)\w*(?:token|jwt)\w*\s*\(|\bjwt\.encode\(|\blogin_user\(/i;
/** Anything of the request that could prove who is there, read here or handed on. */
const ASKS = /passw|credential|get_(?:body_)?argument|\bevent\b|request\.(?!method\b|path\b|url\b|remote_addr\b)\w+|\(\s*request\s*[,)]|\b(?:passw\w*|credentials?|code|otp|form|body|payload_in|secret|ticket)\b\s*[:=,)]|\bcurrent_user\b|\bsession\b|\bg\.\w+|\boauth/i;

function asksNothing(path: string, params: string[], text: string): number {
  if (!/\/(?:log-?in|sign-?in|token|authenticate)(?:\/\w+)?\/?$/i.test(path) || /dev|test|guest|anonym|demo|callback|refresh/i.test(path)) return -1;
  if (params.some((p) => !/^(?:self|request|db|response|settings)$/.test(p)) || !ISSUES.test(text) || ASKS.test(text.replace(/^\s*(?:async\s+)?def\b[^\n]*/m, ''))) return -1;
  return Math.max(0, text.search(/\bdef\b/));
}

/** One route opened for "local" callers. The same test for the whole program is a guard against DNS rebinding. */
function localByName(text: string): number {
  if (/remote_addr|client\.host|REMOTE_ADDR/.test(text)) return -1;
  const read = /\b(\w+)\s*=\s*[^\n]*(?:request\.headers(?:\.get\(\s*|\[\s*)['"]host['"]|request\.host\b|request\.get_host\(\))/i.exec(text);
  if (!read) return -1;
  const test = new RegExp(`^\\s*if\\s+(?:not\\s+)?${read[1]}\\b[^\\n]*(?:127\\.0\\.0\\.1|localhost)[^\\n]*:`, 'm').exec(text);
  return test && /\b40[134]\b|\babort\(|PermissionDenied/.test(text.slice(test.index, test.index + 400)) ? read.index : -1;
}

/** `ip = request.headers.get("X-Forwarded-For", request.remote_addr)`, then `if ip not in ALLOWED: abort(403)`. */
function forwardedAddress(text: string): number {
  const read = /^[ \t]*(\w+)\s*(?::\s*\w+)?\s*=(?!=)[^\n]*(?:\brequest\.headers(?:\.get\(\s*|\[\s*)['"](?:X-Forwarded-For|X-Real-IP|X-Client-IP|True-Client-IP)['"]|\bMETA(?:\.get\(\s*|\[\s*)['"]HTTP_X_(?:FORWARDED_FOR|REAL_IP)['"]|\brequest\.access_route\[0\])/im.exec(text);
  if (!read || /trusted_?prox|proxy_?(?:count|fix|ips)|num_proxies/i.test(text)) return -1;
  // `ip = forwarded.split(",")[0].strip()` is still what the caller wrote.
  const names = new Set([read[1]]);
  for (const m of text.slice(read.index).matchAll(/^[ \t]*(\w+)\s*=(?!=)([^\n]*)$/gm)) if ([...names].some((n) => new RegExp(`\\b${n}\\b`).test(m[2]))) names.add(m[1]);
  const listed = new RegExp(`^\\s*if\\s[^\\n]*\\b(?:${[...names].join('|')})\\b[^\\n]*?(?:\\bnot\\s+in\\b\\s+[\\w.[({]|!=\\s*['"\\w])[^\\n]*:`, 'm').exec(text.slice(read.index));
  if (!listed || /remote_addr|client\.host/.test(listed[0]) || /block|deny|ban|count|limit|attempt/i.test(listed[0])) return -1;
  return /\b40[13]\b|\babort\(|PermissionDenied|HttpResponseForbidden|unauthori[sz]ed|forbidden/i.test(text.slice(read.index + listed.index, read.index + listed.index + 300)) ? read.index + read[0].search(/\S/) : -1;
}

/** `time.sleep(base ** attempts)` with attempts counted per user name: anybody can raise them. */
function longWait(about: string, text: string): number {
  if (!/log_?in|sign_?in|auth|attempt|passw/i.test(about) || /\bmin\(|\bfor\b[^\n]*\brange\(|\bwhile\b|retr(?:y|ies)|backoff|^[ \t]*(?:async\s+)?def\s[^\n]*\bmax_/im.test(text)) return -1;
  const grows = /\*\*\s*\(?\s*\w*(?:attempt|fail|tries|count)\w*|\bpow\([^\n]*(?:attempt|fail|tries|count)/i;
  const sleep = /\b(?:time\.)?sleep\(\s*([^\n]*)\)/.exec(text);
  if (!sleep) return -1;
  const made = /^\w+$/.test(sleep[1]) ? new RegExp(`\\b${sleep[1]}\\s*=(?!=)([^\\n]*)`).exec(text)?.[1] ?? '' : sleep[1];
  // A limit that ends the request before it waits.
  return grows.test(made) && !/\bif\b[^\n]*(?:attempt|fail|tries|count)\w*\s*>/i.test(text) ? sleep.index : -1;
}

export function checkTokenTrust(name: string, text: string, report: Report): void {
  report(KEY_IN_TOKEN(), keyFromToken(text));
  report(PUBLIC_AS_SECRET(), publicAsSecret(text));
  report(NONE_ACCEPTED(), noneAccepted(text));
  report(EXPIRY_OFF(), expiryOff(name, text));
  report(FORWARDED(), forwardedAddress(text));
  report(LONG_WAIT(), longWait(name, text));
}

const ROLE_ASKED = /role|admin|staff|superuser|permission|privilege|\bcan_|\bowns?_|scope/i;

/** `SELECT id, content, owner_id FROM files WHERE id=?` behind a sign-in, and who signed in is never looked at. */
function ownerUnread(guards: string, text: string): number {
  if (!/log_?in|auth|sign_?in/i.test(guards) || ROLE_ASKED.test(guards + text) || !/\brequest\.|\bdef\s+\w+\([^)]*\bid\b|_id\b/.test(text)) return -1;
  // Any mention of the caller, or a comparison with the owner.
  if (/\bg\.\w+|current_user|\bsession\b|request\.user|\buser_?id\s*(?:==|!=)|(?:==|!=)\s*\w*(?:user|owner)/i.test(text)) return -1;
  const query = /\bSELECT\s+((?:(?!\bFROM\b)[\s\S])*?\b(?:owner_?id|user_?id|owner)\b(?:(?!\bFROM\b)[\s\S])*?)\bFROM\s+\w+\s+WHERE\s+(?:\w+\.)?\w*id\s*=\s*(?:\?|%s|:\w+)\s*["']/i.exec(text);
  return query && !/public|published|visib|shared/i.test(text) ? query.index : -1;
}

function openLog(guards: string, text: string): number {
  if (!/log_?in|auth|sign_?in/i.test(guards) || ROLE_ASKED.test(guards + text)) return -1;
  const query = /\bSELECT\s+((?:(?!\bFROM\b)[^"'])*)\bFROM\s+(?:events|audit\w*|\w*_logs?|logs|activit\w+)\b([^"']*)/i.exec(text);
  return query && /\bip(?:_?addr\w*)?\b/i.test(query[1]) && !/\bWHERE\b/i.test(query[2]) ? query.index : -1;
}

/** `for name, pw, role in ACCOUNTS: insert(name, hash(pw), role)` over a list with an administrator in it. */
export function seededAdmin(code: string): number {
  for (const loop of code.matchAll(/\bfor\s+([\w \t,()]+?)\s+in\s+(\w+)\s*:/g)) {
    const at = loop[1].replace(/[()\s]/g, '').split(',').findIndex((n) => /^(?:pw|pwd|pass|password|passwd|plain\w*)$/i.test(n));
    // Made-up accounts of a database that is gone when the program ends.
    if (/:memory:|mode=memory/.test(code.slice(Math.max(0, code.slice(0, loop.index).search(/^(?:async\s+)?def (?![\s\S]*^(?:async\s+)?def )/m)), loop.index))) continue;
    if (at < 0 || /demo|test|sample|example/i.test(loop[2]) || !/INSERT\s+INTO|create_user|\.add\(|set_password|insert_one/i.test(code.slice(loop.index, loop.index + 700))) continue;
    const list = new RegExp(`^[ \\t]*${loop[2]}\\s*(?::[^=\\n]+)?=\\s*[[(]([\\s\\S]*?)^[ \\t]*[\\])]`, 'm').exec(code);
    for (const row of list?.[1].matchAll(/^[ \t]*\(([^\n]*)\)[ \t]*,?[ \t]*(?:#[^\n]*)?$/gm) ?? []) {
      const cells = row[1].match(/"[^"]*"|'[^']*'|[^,\s][^,]*/g) ?? [];
      if (/^["'][^"']{4,}["']$/.test(cells[at] ?? '') && cells.some((c, i) => i !== at && /^["'](?:admin\w*|superuser|root)["']$/i.test(c))) return list!.index + list![0].indexOf(row[0]) + row[0].search(/\S/);
    }
  }
  return -1;
}

export const checkSeeds = (code: string, report: Report) => report(FIXED_ADMIN(), seededAdmin(code));

export function checkSignInRoute(path: string, params: string[], text: string, report: Report, guards: string): void {
  report(OWNER_UNREAD(), ownerUnread(guards, text));
  report(OPEN_LOG(), openLog(guards, text));
  report(ASKS_NOTHING(), asksNothing(path, params, text));
  report(LOCAL_BY_NAME(), localByName(text));
}
