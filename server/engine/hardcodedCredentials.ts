import type { IngestedFile } from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding } from './extendedRules';
import type { RawDetection } from './layer1ConfigSecrets';

const SCANNED = /\.(?:[cm]?[jt]sx?|py|svelte|vue|json|ya?ml|toml|ini|conf|cfg|properties)$|(?:^|\/)(?:docker-compose[^/]*|Dockerfile[^/]*)$/i;
const CONFIG = /\.(?:ya?ml|toml|ini|conf|cfg|properties)$|(?:^|\/)Dockerfile[^/]*$/i;
const SKIPPED_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|examples?|docs?|locales?|i18n|lang|translations?|\.github)\/|\.(?:test|spec|example|sample|template)\.|(?:^|\/)(?:package(?:-lock)?\.json|openapi[^/]*|swagger[^/]*)$/i;
/** The name has to END in the credential word, so `passwordField` or `secretName` do not match. */
const SECRET_KEY = /(?:^|[_.-])(?:password|passwd|pwd|secret|api_?key|secret_?key|access_?key|private_?key|client_?secret|auth_?token|access_?token|db_?pass)$|[a-z](?:Password|Passwd|Secret|ApiKey|SecretKey|AccessToken|AuthToken)$|^(?:apiKey|secretKey|clientSecret|privateKey|authToken|accessToken)$/i;
const PLACEHOLDER = /\$\{|\{\{|<[^>]*>|%[sd(]|process\.env|os\.environ|^(?:x+|\*+|\.+|-+)$|^(?:your|my)[_-]|example|placeholder|change[_-]?me$|dummy|redacted|^todo|^(?:https?:|\/|\.\/)|^(?:password|passwd|pwd|secret|token|key|string|str|text|hidden|required|optional|true|false|null|none|undefined|new-password|current-password)$/i;

/** `name: 'value'`, `name = "value"`, `['NAME'] = 'value'`. */
const QUOTED = /([A-Za-z_][\w.-]*)["']?\]?\s*(?::|=)\s*(["'`])((?:(?!\2)[^\\\n])+)\2/g;
/** Unquoted value of a YAML / compose / properties entry. */
const BARE = /^\s*(?:-\s+|ENV\s+)?([\w.-]+)\s*[:=]\s*([^\s"'#$&*|>{[][^\s#]*)\s*$/;
/** Literal key handed straight to a signing or encryption call. */
const KEY_ARGUMENT = /(?:\bjwt\.(?:sign|verify|encode|decode)\([^,()]+,\s*|\bFernet\(\s*b?)(["'`])([^"'`\n]{3,})\1/g;

function looksLikeValue(name: string, value: string): boolean {
  if (value.length < 3 || /\s/.test(value) || PLACEHOLDER.test(value)) return false;
  // `password: 'Password'`, `apiKey: 'API_KEY'` and `secret: 'config.secret'` are labels or references.
  const flat = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  return flat(name) !== flat(value) && !/^[A-Z][A-Z0-9_]+$/.test(value) && !/^[a-z]+(?:\.[A-Za-z_]+)+$/.test(value);
}

export function findHardcodedCredentials(file: IngestedFile, skipLines: ReadonlySet<number>): RawDetection[] {
  const path = file.path.replace(/\\/g, '/');
  if (!SCANNED.test(path) || SKIPPED_PATH.test(path)) return [];
  const lines = file.content.split(/\r?\n/);
  if (lines.some((l) => l.length > 2000)) return []; // minified bundle
  const hits = new Map<number, string>();
  lines.forEach((line, i) => {
    if (/^\s*(?:\/\/|#|\*)/.test(line)) return;
    for (const m of line.matchAll(QUOTED)) {
      if (SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[3])) hits.set(i + 1, m[3]);
    }
    for (const m of line.matchAll(KEY_ARGUMENT)) if (looksLikeValue('key', m[2])) hits.set(i + 1, m[2]);
    if (CONFIG.test(path)) {
      const m = BARE.exec(line);
      if (m && SECRET_KEY.test(m[1]) && looksLikeValue(m[1], m[2])) hits.set(i + 1, m[2]);
    }
  });
  // Every value found is masked first, so one finding's context lines cannot reveal another's.
  const masked = { ...file, content: lines.map((l, i) => (hits.has(i + 1) ? l.split(hits.get(i + 1)!).join('[REDACTED]') : l)).join('\n') };
  return [...hits.keys()].filter((line) => !skipLines.has(line)).map((line) => ({
    ...extendedFinding('SEC-HARDCODED-CREDENTIAL', line),
    engine: 'Layer 1 — Config & Secret Analyzer',
    file: file.path,
    line,
    evidence: buildCodeEvidence(masked, line, 'Layer 1 — Config & Secret Analyzer'),
  }));
}
