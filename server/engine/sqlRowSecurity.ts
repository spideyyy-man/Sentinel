/**
 * Databases that the browser talks to directly (Supabase, PostgREST): the migrations are the access control. A table,
 * function or bucket they leave open is open to whoever copies the public key out of the page.
 */
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding, type ExtendedRuleId } from './extendedRules';
import { isNotShipped } from './filePurpose';
import type { RawDetection } from './layer1ConfigSecrets';

const ENGINE = 'Layer 1 — Config & Secret Analyzer';
interface SqlFile { path: string; content: string; size: number }

/** Rows about a person: the owner's id, or an address to reach them. */
const PERSONAL = /^\s*"?(?:(?:user|owner|author|customer|patient|member|student|employee|sender|recipient|profile|account|tenant|org(?:anization)?)_?id|created_by|e?-?mail|phone\w*|ssn)"?\s|\breferences\s+auth\.users\b/im;
const PRIVATE_FILES = /invoice|receipt|document|contract|passport|identity|medical|prescription|private|attachment|resume|\bcvs?\b|statement|payslip|backup|export/i;
const MAYBE_PRIVATE = /^(?:user[-_]?)?(?:uploads?|files?)$/i;
const ASKS = /\bauth\.(?:uid|jwt|role|email)\s*\(|current_setting\s*\(|request\.jwt|\braise\s+exception\b/i;

/** Comments blanked out, every position kept. */
const plain = (sql: string) => sql.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, ' '));
const quoted = (name: string) => `(?:"?public"?\\s*\\.\\s*)?"?${name}"?(?![\\w"])`;

export function rowSecurity(files: SqlFile[]): RawDetection[] {
  const sql = files.filter((f) => /\.sql$/i.test(f.path) && !isNotShipped(f.path) && !/(?:^|[/._-])(?:down|rollback|revert)(?:[/._-]|$)/i.test(f.path) && f.content.length < 1_000_000)
    .sort((a, b) => (a.path < b.path ? -1 : 1)).map((f) => ({ file: f, text: plain(f.content) }));
  const all = sql.map((s) => s.text).join('\n;\n');
  if (!/\bauth\.uid\s*\(|\bstorage\.buckets\b|\bto\s+(?:anon|authenticated)\b/i.test(all) && !sql.some((s) => /(?:^|\/)supabase\//.test(s.file.path))) return [];

  const out: RawDetection[] = [];
  const report = (rule: ExtendedRuleId, at: { file: SqlFile; text: string }, index: number, more: Partial<RawDetection> = {}) => {
    const line = at.text.slice(0, index).split('\n').length;
    out.push({ ...extendedFinding(rule, line), engine: ENGINE, file: at.file.path, line, evidence: buildCodeEvidence(at.file, line, ENGINE), ...more });
  };

  const protects = /\benable\s+row\s+level\s+security\b/i.test(all);
  // `execute format('alter table %I enable row level security', t)` names its tables while it runs.
  const dynamic = /\bformat\s*\(\s*'[^']*enable\s+row\s+level\s+security/i.test(all);
  const app = files.filter((f) => /\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(f.path) && !isNotShipped(f.path)).map((f) => f.content).join('\n');
  const publicKey = /SUPABASE_(?:ANON|PUBLISHABLE)\w*KEY/.test(app);
  const personal = new Set<string>();
  const seen = new Set<string>();
  for (const s of sql) {
    for (const m of s.text.matchAll(/\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?(\w+)"?\s*\.\s*)?"?(\w+)"?\s*\(([\s\S]*?)\)\s*;/gi)) {
      const [, schema, name, body] = m;
      if ((schema && schema.toLowerCase() !== 'public') || !PERSONAL.test(body.replace(/,/g, ',\n'))) continue;
      personal.add(name);
      if (seen.has(name)) continue;
      seen.add(name);
      const t = quoted(name);
      if (dynamic || new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${t}\\s+(?:enable|force)\\s+row\\s+level\\s+security`, 'i').test(all) ||
        new RegExp(`\\bdrop\\s+table\\s+(?:if\\s+exists\\s+)?${t}[^;]*;(?![\\s\\S]*\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?${t})|\\brevoke\\s+(?:all|select)[^;]*\\bon\\s+(?:table\\s+)?${t}[^;]*\\banon\\b|\\brevoke\\s+all\\s+on\\s+all\\s+tables[^;]*\\banon\\b|\\balter\\s+table\\s+${t}\\s+(?:rename|set\\s+schema)`, 'i').test(all)) continue;
      // Other tables are covered, or the app itself reads this one with the public key.
      if (protects || (publicKey && new RegExp(`\\.from\\(\\s*['"\`]${name}['"\`]`).test(app))) report('SQL-RLS-MISSING', s, m.index);
    }
  }

  const functions = new Map<string, { at: (typeof sql)[number]; index: number; head: string; body: string }>();
  for (const at of sql) for (const m of at.text.matchAll(/\bcreate\s+(?:or\s+replace\s+)?function\s+(?:"?public"?\s*\.\s*)?"?(\w+)"?\s*\(([\s\S]*?)\bas\s+(\$\w*\$)([\s\S]*?)\3([^;]*);/gi)) {
    functions.set(m[1], { at, index: m.index, head: `${m[2]} ${m[5]}`, body: m[4] });
  }
  for (const [name, f] of functions) {
    if (!/\bsecurity\s+definer\b/i.test(f.head) || /\breturns\s+trigger\b/i.test(f.head) || ASKS.test(f.body)) continue;
    const to = (verb: string, who: string) => new RegExp(`\\b${verb}\\s+(?:execute|all)[^;]*\\bon\\s+function\\s+${quoted(name)}[^;]*\\b${verb === 'grant' ? 'to' : 'from'}\\b[^;]*\\b${who}\\b`, 'i').test(all);
    if (!to('grant', '(?:anon|public)') || to('revoke', 'anon')) continue;
    const writes = /\b(?:insert\s+into|update|delete\s+from)\s/i.test(f.body);
    if (!writes && /\breturns\s+(?:bool\w*|int\w*|bigint|numeric)\b/i.test(f.head)) continue;
    // Whoever holds the link may open what it points to.
    if (/\b(?:\w*token|slug|\w*code|\w*hash|\w*secret)\s*=/i.test(f.body)) continue;
    if ([...personal].some((t) => new RegExp(`\\b(?:from|join|update|into)\\s+${quoted(t)}`, 'i').test(f.body))) report('SQL-DEFINER-ANON', f.at, f.index);
  }

  for (const s of sql) for (const m of s.text.matchAll(/\binsert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*([^;]*)/gi)) {
    const at = m[1].split(',').map((c) => c.trim().replace(/"/g, '').toLowerCase());
    if (!at.includes('public')) continue;
    for (const row of m[2].matchAll(/\(([^()]*)\)/g)) {
      const values = row[1].split(',').map((v) => v.trim());
      const name = (values[at.indexOf('id')] ?? values[at.indexOf('name')] ?? '').replace(/'/g, '');
      if (values[at.indexOf('public')]?.toLowerCase() !== 'true' || !(PRIVATE_FILES.test(name) || MAYBE_PRIVATE.test(name))) continue;
      if (new RegExp(`\\bupdate\\s+storage\\.buckets\\s+set\\s+public\\s*=\\s*false[^;]*'${name.replace(/[^\w-]/g, '.')}'`, 'i').test(all)) continue;
      report('SQL-BUCKET-PUBLIC', s, m.index, PRIVATE_FILES.test(name) ? {} : { confidence: 'Low' });
    }
  }
  return out;
}
