/**
 * Who a stored record belongs to, read from the project's own table and model definitions. "Missing owner check"
 * only means something for records that have an owner: a company's stock list or price table has none.
 */
import { isNotShipped } from './filePurpose';

interface Table { names: Set<string>; body: string; account: boolean }

/** A column that names a person or a group of people. */
const OWNER_COLUMN = /(?:^|[^A-Za-z])\w*?(?:user|owner|author|creator|created_?by|uploaded_?by|posted_?by|tenant|organi[sz]ation|org_?id|workspace|team|member|assignee|recipient|sender|patient|student|uid\b|buyer|seller)\w*["'`\]]?\s*(?:[:=]|\s[A-Za-z])/i;
const PASSWORD_COLUMN = /\b(?:password|passwd|pwd|pass|pw)(?:_?(?:hash|digest|salt|encrypted))?\b|\b(?:hashed|encrypted)_?password\b/i;
const ACCOUNT_NAME = /^(?:auth_?)?(?:app_?)?(?:custom_?)?(?:users?|members?|accounts?_?users?|profiles?|people|persons?)$/i;
const SCHEMA_FILE = /\.(?:py|sql|prisma|[cm]?[jt]s)$/i;

/** From the opening bracket to the one that closes it. */
function block(text: string, open: number): string {
  const [a, b] = text[open] === '(' ? ['(', ')'] : ['{', '}'];
  let depth = 0;
  for (let i = open; i < text.length && i < open + 20_000; i++) {
    if (text[i] === a) depth++;
    else if (text[i] === b && --depth === 0) return text.slice(open + 1, i);
  }
  return text.slice(open + 1, open + 20_000);
}

function definitions(path: string, text: string): { names: string[]; body: string }[] {
  const out: { names: string[]; body: string }[] = [];
  const each = (pattern: RegExp, found: (m: RegExpMatchArray, body: string) => string[]) => {
    for (const m of text.matchAll(pattern)) {
      const body = block(text, m.index + m[0].length - 1);
      out.push({ names: found(m, body), body });
    }
  };
  if (!/\.prisma$/i.test(path)) each(/\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["'`[]?(?:\w+["'`\]]?\.["'`[]?)?(\w+)["'`\]]?\s*\(/gi, (m) => [m[1]]);
  if (/\.prisma$/i.test(path)) each(/^\s*model\s+(\w+)\s*\{/gm, (m, body) => [m[1], ...(/@@map\(\s*"(\w+)"/.exec(body)?.slice(1) ?? [])]);
  if (/\.py$/i.test(path)) {
    for (const m of text.matchAll(/^class\s+(\w+)\s*(?:\(([^)]*)\))?\s*:[^\n]*\n((?:[ \t]+[^\n]*\n|[ \t]*\r?\n|\)[^\n]*\n)*)/gm)) {
      if (!/\bColumn\(|\bmapped_column\(|\bmodels\.\w+\(|\bfields\.\w+Field\(|\btable\s*=\s*True\b|\b(?:String|Reference|Int|Object[iI]d)Field\(/.test(`${m[2]}\n${m[3]}`)) continue;
      out.push({ names: [m[1], ...(/__tablename__\s*=\s*['"](\w+)/.exec(m[3])?.slice(1) ?? [])], body: m[3] });
    }
  } else {
    each(/\b(\w+)\s*=\s*(?:pg|mysql|sqlite)Table\(/g, (m, body) => [m[1], ...(/^\s*['"`](\w+)/.exec(body)?.slice(1) ?? [])]);
    each(/\b(\w+)\s*(?::[^=\n]+)?=\s*new\s+(?:mongoose\.)?Schema(?:<[^>]*>)?\(/g, (m) => [m[1], ...[...text.matchAll(/\bmodel(?:<[^>]*>)?\(\s*['"`](\w+)['"`]\s*,\s*(\w+)/g)].filter((x) => x[2] === m[1]).map((x) => x[1])]);
    each(/\bdefine\(\s*['"`](\w+)['"`]\s*,\s*\{/g, (m) => [m[1]]);
    each(/\b([A-Z]\w*)\.init\(\s*\{/g, (m) => [m[1]]);
    each(/@Entity\(([^)]*)\)[^{]*?class\s+(\w+)[^{]*\{/g, (m) => [m[2], ...(/['"`](\w+)/.exec(m[1])?.slice(1) ?? [])]);
  }
  return out;
}

/** `invoices`, `Invoice` and `invoice_` are the same thing. */
const stem = (name: string) => name.replace(/_/g, '').toLowerCase().replace(/ies$/, 'y').replace(/(?:es|s)$/, '');

export interface RecordOwners {
  /** Every record this code touches is defined in the project and none of them belongs to anybody. */
  shared(code: string): boolean;
}

export function recordOwners(files: { path: string; content: string }[]): RecordOwners {
  const tables: Table[] = [];
  for (const file of files) {
    if (!SCHEMA_FILE.test(file.path) || isNotShipped(file.path)) continue;
    for (const d of definitions(file.path, file.content)) {
      tables.push({ names: new Set(d.names), body: d.body.replace(/(?:^|\s)(?:#|--|\/\/)[^\n]*/g, ''), account: d.names.some((n) => ACCOUNT_NAME.test(n)) || PASSWORD_COLUMN.test(d.body) });
    }
  }
  // What is defined twice (a migration and a model) counts once, and one owner column anywhere is enough.
  const owned = new Set<string>();
  const known = new Set<string>();
  for (const t of tables) for (const n of t.names) {
    known.add(stem(n));
    if (t.account || OWNER_COLUMN.test(t.body)) owned.add(stem(n));
  }
  // An order line belongs to whoever the order belongs to.
  const refers = tables.map((t) => {
    const to = new Set<string>();
    for (const m of t.body.matchAll(/\b(\w+?)_?[iI]d\b|(?:ForeignKey|OneToOneField|ManyToManyField|ReferenceField|references|REFERENCES|ref)\s*[(:]?\s*(?:\(\)\s*=>\s*)?["'`]?(?:\w+\.(?=[A-Z]))?(\w+)|=>\s*(\w+)|^\s*\w+\s+([A-Z]\w*)\??/gm)) {
      const name = stem(m[1] ?? m[2] ?? m[3] ?? m[4]);
      if (known.has(name)) to.add(name);
    }
    return { names: [...t.names].map(stem), to };
  });
  for (let size = -1; size !== owned.size;) {
    size = owned.size;
    for (const r of refers) if ([...r.to].some((n) => owned.has(n))) r.names.forEach((n) => owned.add(n));
  }
  const identifiers = new Map<string, string>();
  for (const t of tables) for (const n of t.names) identifiers.set(n, stem(n));

  return {
    shared(code) {
      if (known.size === 0) return false;
      const used = new Set<string>();
      for (const m of code.matchAll(/(?<!:\s*)\b[A-Z]\w*\b/g)) {
        // `user: User` names a type. Lower-case names are everyday words (`items`, `jobs`) unless used as a table, below.
        const name = identifiers.get(m[0]);
        if (name) used.add(name);
      }
      for (const m of code.matchAll(/\b(?:FROM|INTO|UPDATE|JOIN)\s+["'`[]?(?:\w+["'`\]]?\.["'`[]?)?(\w+)/g)) used.add(stem(m[1]));
      for (const m of code.matchAll(/\bprisma\w*\.(\w+)\.\w+\(|\bquery\.(\w+)\.find\w*\(|\.(?:from|insert|update|delete|into)\(\s*(\w+)\s*\)/g)) used.add(stem(m[1] ?? m[2] ?? m[3]));
      return used.size > 0 && [...used].every((n) => known.has(n) && !owned.has(n));
    },
  };
}
