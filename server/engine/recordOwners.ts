/**
 * Who a stored record belongs to, read from the project's own table and model definitions. "Missing owner check"
 * only means something for records that have an owner: a company's stock list or price table has none.
 */
import { isNotShipped } from './filePurpose';

interface Table { names: Set<string>; fields: string[]; account: boolean }

/** A column that names a person or a group of people: `user_id`, `authorId`, `created_by`, not `user_agent`. */
const OWNER_COLUMN = /^\s*["'`]?(?:\w+_|[a-z]+(?=[A-Z]))?(?:users?|user_?name|owner|author|creator|(?:created|uploaded|posted|added|submitted)_?by|tenant|organi[sz]ation|org|workspace|team|member|assignee|recipient|sender|receiver|patient|student|buyer|seller|uid)(?:_?(?:id|uuid|pk|ref|email|user))?["'`]?\s*(?:[:=]|[ \t]+["'`[]?[A-Za-z])/i;
const PASSWORD_COLUMN = /^\s*["'`]?(?:\w+_)?(?:password|passwd|pwd|pass)(?:_?(?:hash|digest|salt|encrypted))?["'`]?\s*(?:[:=]|[ \t]+["'`[]?[A-Za-z])/i;
const ACCOUNT_NAME = /^(?:auth_?)?(?:app_?)?(?:custom_?)?(?:users?|members?|accounts?_?users?|profiles?|people|persons?)$/i;
const SCHEMA_FILE = /\.(?:py|sql|prisma|[cm]?[jt]s)$/i;

/** A route on which strangers make themselves an account. */
const SIGN_UP = /(?:\.post|@Post|\bpath|\burl)\(\s*r?["'`][^"'`\n]*(?:sign-?_?up|register|registration)\b|\.route\(\s*["'`][^"'`\n]*(?:sign-?_?up|register|registration)\b[^\n]*POST/i;
const WRITES = /\.(?:delete|remove|destroy|save|update|create|insert|commit|findOneAnd|findByIdAnd)\w*\(|\b(?:INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b/i;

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

/** One entry per column, however many lines it takes. */
function fieldsOf(body: string, python: boolean): string[] {
  const text = body.replace(python ? /("""|''')[\s\S]*?\1|#[^\n]*/g : /\/\*[\s\S]*?\*\/|(?:--|\/\/)[^\n]*/g, '');
  // `pgTable('notes', { ... })` and `new Schema({ ... })` keep the columns in an object.
  const object = python ? -1 : text.search(/^\s*(?:["'`]\w+["'`]\s*,\s*)?\{/);
  const inner = object < 0 ? text : block(text, text.indexOf('{'));
  const out = [''];
  let depth = 0;
  for (const c of inner) {
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    if (depth === 0 && (c === '\n' || (c === ',' && !python))) out.push('');
    else out[out.length - 1] += c;
  }
  return out.filter((f) => f.trim());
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
const stem = (name: string) => name.replace(/_/g, '').toLowerCase().replace(/ies$/, 'y').replace(/([^s])s$/, '$1').replace(/e$/, '');

export interface RecordOwners {
  /**
   * Every record this code touches is defined in the project and none of them belongs to anybody. Where strangers can
   * sign up, that excuses reading only: a price list has no owner, yet not every customer may change it.
   */
  shared(code: string): boolean;
  /** Belongs to a person, by a column of its own or through the record it is part of. */
  belongs(name: string): boolean;
  /** The columns of a table, or the keys of a list the program keeps in memory; undefined for a name nobody defines. */
  columns(name: string): string | undefined;
  /** The database itself compares rows with the caller (`auth.uid()`), so there are callers to tell apart. */
  byCaller: boolean;
  /** Names of lists of people's records kept in memory (`const USERS = [{ email, password }]`). */
  inMemory: Set<string>;
}

/** `const ACCOUNTS: Account[] = [{ userId: 1, balance: 5 }]`, `{ notes: [{ user_id: 'a' }] }` */
const IN_MEMORY = /([A-Za-z_$][\w$]*)['"]?\s*(?::[^=\n]{0,80}=|[=:])\s*\[(?:\s|\/\/[^\n]*\n)*\{/g;
const PERSON_KEY = /^(?:user_?id|owner_?id|password|ssn|balance|iban|account_?id)$/i;

function memoryLists(files: { path: string; content: string }[]): Map<string, string> {
  const lists = new Map<string, string>();
  for (const f of files) {
    if (!/\.[cm]?[jt]sx?$/i.test(f.path) || /\.(?:test|spec)\.|(?:^|\/)(?:tests?|__tests__)\//i.test(f.path) || f.content.length > 250_000) continue;
    for (const m of f.content.matchAll(IN_MEMORY)) {
      const keys = [...block(f.content, m.index + m[0].length - 1).matchAll(/(?:^|[,{\n])\s*['"]?([\w$]+)['"]?\s*:/g)].map((k) => k[1]);
      if (keys.some((k) => PERSON_KEY.test(k)) && !/^(?:columns|fields|headers|rows|data|items|default|children)$/i.test(m[1])) lists.set(m[1], keys.join('\n'));
    }
  }
  return lists;
}

export function recordOwners(files: { path: string; content: string }[]): RecordOwners {
  const tables: Table[] = [];
  const strangers = files.some((f) => /\.(?:py|[cm]?[jt]s)$/i.test(f.path) && !isNotShipped(f.path) && SIGN_UP.test(f.content));
  for (const file of files) {
    if (!SCHEMA_FILE.test(file.path) || isNotShipped(file.path)) continue;
    for (const d of definitions(file.path, file.content)) {
      const fields = fieldsOf(d.body, /\.py$/i.test(file.path));
      tables.push({ names: new Set(d.names), fields, account: d.names.some((n) => ACCOUNT_NAME.test(n)) || fields.some((f) => PASSWORD_COLUMN.test(f)) });
    }
  }
  // What is defined twice (a migration and a model) counts once, and one owner column anywhere is enough.
  const owned = new Set<string>();
  const known = new Set<string>();
  for (const t of tables) for (const n of t.names) {
    known.add(stem(n));
    if (t.account || t.fields.some((f) => OWNER_COLUMN.test(f))) owned.add(stem(n));
  }
  // An order line belongs to whoever the order belongs to.
  const refers = tables.map((t) => {
    const to = new Set<string>();
    for (const line of t.fields) {
      // An optional link points at something related; a required one at what the record is part of.
      if (/\brelationship\(|\bback_populates\b|\bnull(?:able)?\s*[=:]\s*true\b|\bOptional\[|\|\s*None\b|^\s*\w+\s+\w+\?|\.nullable\(\)/i.test(line)) continue;
      for (const m of line.matchAll(/\b(\w+?)_?[iI]d\b|(?:ForeignKey|OneToOneField|ManyToManyField|ReferenceField|references|REFERENCES|ref)\s*[(:]?\s*(?:\(\)\s*=>\s*)?["'`]?(?:\w+\.(?=[A-Z]))?(\w+)|=>\s*(\w+)|^\s*\w+\s+([A-Z]\w*)/g)) {
        const name = stem(m[1] ?? m[2] ?? m[3] ?? m[4]);
        if (known.has(name)) to.add(name);
      }
    }
    return { names: [...t.names].map(stem), to };
  });
  // Two steps: an account, what it has, and the parts of that. Further away everything hangs together somehow.
  for (let step = 0; step < 2; step++) {
    const before = new Set(owned);
    for (const r of refers) if ([...r.to].some((n) => before.has(n))) r.names.forEach((n) => owned.add(n));
  }
  const identifiers = new Map<string, string>();
  for (const t of tables) for (const n of t.names) identifiers.set(n, stem(n));

  const lists = memoryLists(files);
  return {
    byCaller: files.some((f) => /\.sql$/i.test(f.path) && /\bauth\.uid\(\)/.test(f.content)),
    inMemory: new Set(lists.keys()),
    belongs: (name) => owned.has(stem(name)) || lists.has(name),
    columns(name) {
      const found = tables.filter((t) => [...t.names].some((n) => stem(n) === stem(name))).flatMap((t) => t.fields);
      return found.length ? found.join('\n') : lists.get(name);
    },
    shared(code) {
      if (known.size === 0 || (strangers && WRITES.test(code))) return false;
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
