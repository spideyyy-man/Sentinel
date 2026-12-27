/**
 * Records of people that anybody can read or change, judged by the handler alone: it touches what belongs to somebody
 * and never looks at who is calling. No guarded sibling is needed, so it also speaks where a whole project forgot to ask.
 * Quiet where the question has no meaning: a tool for one person, a project without accounts, records nobody owns.
 */
import { nodeText, walkAst, type AstNode } from './astParser';
import type { RecordOwners } from './recordOwners';

/** What this module needs to know about a route of the access model. */
export interface OpenRoute { kind: string; method: string; path: string; name: string; own: string; text: string; blind: boolean; params: string;
  /** A guard asked for a sign-in and the handler never says who it was, in a project that keeps people apart elsewhere. */
  signedIn?: boolean }

/** Tables whose rows are about one person or one person's money, whatever else the schema says. */
const PERSONS = /^(?:users?|customers?|patients?|employees?|(?:bank|user)_?accounts?|accounts?|transactions?|transfers?|payments?|payouts?|invoices?|wallets?|balances?|credits?|credit_?cards?|payslips?|salar(?:y|ies)|medical_?records?|prescriptions?|orders?)$/i;
/** Private once a column names the owner; without one it may be a guest book or a help page. */
const OWNED = /^(?:(?:private_?|user_?|direct_?|chat_?)?(?:notes?|drafts?|messages?|profiles?|documents?|tickets?|appointments?|address(?:es)?|chats?|conversations?|uploads?|subscriptions?|files?|secrets?))$/i;
const SENSITIVE = /\b(?:ssn|password\w*|iban|balance|salary|phone\w*|date_?of_?birth|dob|diagnosis|card_?number|cvv|api_?key)\b/i;
/** What the writer meant for everybody: a board, a blog. */
const PUBLISHED = /^\W*(?:is_?)?(?:public\w*|published\w*|visib\w*|slug|title)\b/im;
/** An expense has a title like an article has, and an amount like no article. */
const AMOUNT = /^\W*(?:amount|balance|salary|total_?(?:amount|price))\b/im;
const MONEY_STORE = /^(?:transactions?|transfers?|payments?|payouts?)$/i;
/** `MOCK_USERS`, `db_users`, `runtimeTransactions`, `COLLECTION_USERS`, `USERS_TABLE` */
const bare = (name: string) => name.replace(/^(?:mock|fake|demo|seed|runtime|all|db|tbl|(?:collection|table|coll)_)_?(?=[A-Za-z])/i, '').replace(/_(?:collection|table|coll)$/i, '');
/** What two people wrote to each other is private, whatever the table is called. */
const TALK = /conversation(?!s?_?(?:total|count))|\binbox\b|(?:direct|private)_?-?messages?|chat_?-?(?:history|logs?)\b|\$push\s*:\s*\{\s*['"]?messages/i;

/** Any sign that the caller is identified, or that a secret in the request opens the door. */
const LOOKS = /\b(?:session\w*|cookies?|current_?user|viewer|principal|passport|jwt\w*|authorization|signature|x-[\w-]*(?:key|token|secret)|api_?key|constructEvent|supabase)\b|\bauth\w*\s*(?:\(|\.|\?)|(?:verify|validate|decode|check|require|assert|ensure|parse)\w*(?:Token|Session|Auth\w*|User|Admin|Access|Permissions?|Role|Owner|Login|Secret|Key|Jwt)\s*\(|\bget\w*(?:Token|Session|Auth|CurrentUser)\w*\s*\(|\bgetUser\(\s*(?:\)|req|request|ctx|token|cookies)|from_?(?:Token|Session|Request|Cookies?)\b|guard\b|permission|\bprocess\.env\.\w*(?:SECRET|TOKEN|KEY|PASSWORD)|NODE_ENV|\bpassw\w*\s*===?|compare(?:Sync)?\(/i;
const OPEN_TO_ALL = /log-?(?:in|out|off)\b|sign-?(?:in|up|out)|regist(?:er|ration)|\bo?auth|sso|callback|forg[eo]t|reset|verif|confirm|activat|public|\/open\/|health|csrf|captcha|refresh|setup|install|guest|share|preview|embed|\bfeed|sitemap|check|exist|availab|(?<!ac)count|stat(?:s|us)\b|metric|unsubscri/i;
const OPEN_TO_POST = /hook|contact|subscri|newsletter|feedback|cron|track|checkout|donat|view|like|vote/i;
/** Picked by something only the right person was given. */
const BY_SECRET = /\b(?:\w*[tT]oken|slug|(?<!\.)(?:share\w*|public_?)[iI][dD]\b(?!\s*:\s*\w+\.)|\w*[hH]ash|\w*[sS]ecret|(?:invite|access|share|otp)\w*[cC]ode|code|nonce)\b\s*(?:[:,)}\]]|===?|\})|(?:token|slug|code|hash)\s*=\s*(?:\?|\$|:)/;

const CHANGES = /([\w$.\])]*)\.(?:update\w*|delete\w*|destroy|remove|findByIdAnd\w+|findOneAnd\w+|softDelete)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+[\w"'`.]+\s+SET\b/gi;
const NOT_A_STORE = /cookies?|session|cache|map|set|headers|params|storage|\w*[rR]ef|classList|FormData|hash|hmac|createHmac\([^)]*\)|crypto\w*|cipher|emitter|bus$/i;
const MONEY = '\\w*(?:balance|credits?|funds)\\w*';
const TAKES = new RegExp(`\\b${MONEY}(?:\\[[^\\]]*\\])?\\s*(?:-=|=\\s*[^;=\\n]*${MONEY}[^;=\\n]*\\s-\\s)|(?:balance|credits?)\\w*\\s*:\\s*\\{\\s*decrement`, 'i');
const GIVES = new RegExp(`\\b${MONEY}(?:\\[[^\\]]*\\])?\\s*(?:\\+=|=\\s*[^;=\\n]*${MONEY}[^;=\\n]*\\+)|(?:balance|credits?)\\w*\\s*:\\s*\\{\\s*increment|\\$inc\\s*:\\s*\\{[^}]*(?:balance|credits)|(?:add|grant|increment)Credits\\s*\\(`, 'i');
/** A page view or a like is counted for every visitor. */
export const COUNTS_UP = /\b(?:views?|likes?|downloads?|hits|clicks)\w*\b[^;]{0,30}(?:increment|\+\s*1)|\$inc\s*:\s*\{\s*['"]?[\w.$]*(?:views?|likes?|downloads?|hits|clicks)\w*['"]?\s*:/i;
const KEY = /\b(?:\w*[a-z_]?(?:Id|ID|_id)|id|email|user_?[nN]ame|iban|account\w*)\b/;

/** Tables, models and in-memory lists the code names. */
function stores(text: string, owners: RecordOwners): Set<string> {
  const found = new Set<string>();
  for (const m of text.matchAll(/\b(?:FROM|INTO|UPDATE|JOIN)\s+["'`[]?(?:\w+["'`\]]?\.["'`[]?)?(\w+)/g)) found.add(m[1]);
  for (const m of text.matchAll(/\b(?:select\b[^;'"`]{0,200}\bfrom|insert\s+into|delete\s+from|update)\s+["[]?(?:\w+\.)?(\w+)/gi)) found.add(m[1]);
  for (const m of text.matchAll(/\b(?:\w*prisma\w*|db|tx|database|store)\.(?:query\.)?(\w+)\b(?!\s*\()/gi)) found.add(m[1]);
  for (const m of text.matchAll(/\b([A-Z]\w*)\.(?:find\w*|aggregate|update\w*|delete\w*|destroy|create|insert\w*|scan|query)\s*\(/g)) found.add(m[1]);
  for (const m of text.matchAll(/\b(\w+)\.push\(/g)) found.add(m[1]);
  for (const m of text.matchAll(/\b(\w+?)_?(?:Repo(?:sitory)?|Model|Collection)\.\w+\s*\(/g)) found.add(m[1]);
  for (const m of text.matchAll(/\.(?:from|insert|update|delete|into|collection|table)\(\s*['"`]?(\w+)['"`]?\s*\)/g)) found.add(m[1]);
  // The name as code, not as a word of a page or an address.
  for (const name of owners.inMemory) if (new RegExp(`(?<![\\w/'"\`-]|(?<!\\.\\.)\\.)${name.replace(/\$/g, '\\$')}\\s*(?:[.[),;}?\\n]|$)`).test(text)) found.add(name);
  return found;
}

/** The stores a change lands in: named next to it, or where the changed record came from. Null when nothing is changed. */
function changedStores(text: string, owners: RecordOwners): string[] | null {
  const found: string[] = [];
  let changes = false;
  for (const m of text.matchAll(CHANGES)) {
    const receiver = m[1]?.split('.').pop() || m[1];
    if (receiver !== undefined && NOT_A_STORE.test(receiver)) continue;
    changes = true;
    found.push(...stores(text.slice(Math.max(0, m.index - (m[1] === undefined ? 0 : 60)), m.index + m[0].length + 60), owners));
    const origin = receiver && /^\w+$/.test(receiver) ? new RegExp(`\\b${receiver}\\s*=\\s*([^;\\n]+)`).exec(text)?.[1] : undefined;
    if (origin) found.push(...stores(origin, owners));
  }
  return changes ? found : null;
}

export function openRecords(owners: RecordOwners, code: string) {
  // One password for the whole tool is not an account: there have to be people to keep apart.
  const people = owners.byCaller || (/(?:compare|verify|check)\w*\([^)\n]*passw|passw\w*\s*===?|sign-?in|log-?in|create_?session|jwt|next-auth|@clerk|passport|better-auth|WHERE[^;\n]*passw/i.test(code) &&
    (['users', 'user', 'accounts', 'customers', 'members', 'profiles'].some((n) => owners.columns(n)) || [...owners.inMemory].some((n) => PERSONS.test(bare(n))) || /\b(?:FROM|INTO)\s+["'`]?users?\b|\bprisma\.user\b|\bUser\.(?:find|create)|\bcollection\(\s*['"`]?(?:\w*_)?users?\b/i.test(code)));

  const personal = (name: string) => {
    const plain = bare(name);
    const columns = owners.columns(name) ?? owners.columns(plain);
    const owned = owners.belongs(name) || owners.belongs(plain);
    if (PERSONS.test(plain)) return columns === undefined || owned || SENSITIVE.test(columns);
    return owned && ((OWNED.test(plain) && !(/^\w*messages?$/i.test(plain) ? PUBLISHED : /is_?public|published|visib|slug/i).test(columns ?? '')) || (columns !== undefined && SENSITIVE.test(columns)));
  };

  /** The handler asks nobody anything and nothing about it says that it is meant for everyone. */
  const open = (r: OpenRoute) => people && !r.blind && !LOOKS.test(r.text) && !OPEN_TO_ALL.test(`${r.path} ${r.name} `);

  // Handlers of this app ask `if (!req.session.user)` themselves, so one that does not has forgotten it.
  const asksItself = (code.match(/\bif\s*\(\s*!\s*(?:req|request)\.session\??\.\w+/g) ?? []).length >= 3;

  return {
    people,
    /** What a stranger can do through this handler, if anything. */
    exposed(r: OpenRoute): string | null {
      if (!open(r)) return null;
      const used = [...stores(r.text, owners)];
      const about = `${r.path} ${r.name} `;
      const posted = r.method !== 'get' && OPEN_TO_POST.test(about);
      const fromClient = takesFromClient(r);
      if (asksItself && fromClient && !posted && /(?<![.\w])(?:child_process\.|cp\.)?(?:exec|spawn)(?:Sync|File|FileSync)?\(|\bfs(?:\.promises)?\.(?:readFile|writeFile|unlink|createReadStream|readdir)\w*\(/.test(r.own)) return 'Commands or Files Reached Without Asking Who Is Calling';
      if (!posted && fromClient && KEY.test(r.params + r.own)) {
        if ((TAKES.test(r.text) || (used.some((n) => MONEY_STORE.test(bare(n))) && /\b(?:from_?account|sender|source|payer)\w*/i.test(r.own) && /\.(?:push|create|insert\w*|save)\(|INSERT\s+INTO/i.test(r.text))) && /amount/i.test(r.own)) return 'Money Moved Without Asking Who Is Calling';
        const changed = changedStores(r.text, owners);
        if (changed && !COUNTS_UP.test(r.text) && !BY_SECRET.test(r.own) && changed.some((n) => personal(n) || (owners.belongs(n) && /\b(?:delete|destroy|remove|DELETE)/.test(r.text)))) return 'Stored Records Changed Without Asking Who Is Calling';
        if (changed && !TALK.test(`${r.name} ${r.path} ${r.text}`)) return null;
      }
      if (fromClient && KEY.test(r.params + r.own) && TALK.test(`${r.name} ${r.path} ${r.text}`) && /\.(?:find\w*|updateOne|updateMany|query|execute|get|all)\s*\(/.test(r.text) && !BY_SECRET.test(r.own)) return 'Conversations of Others Open Without Asking Who Is Calling';
      if (/\.(?:create|insert|save)\w*\(|INSERT\s+INTO/i.test(r.text) && r.method !== 'get') return null;
      // `JOIN users u` for the writer's name is not a read of the accounts.
      const read = [...stores(r.text.replace(/\bJOIN\s+\S+/gi, ''), owners)].filter(personal);
      if (!read.length || !answersWithRecord(r.own) || BY_SECRET.test(r.own) || !wholeRow(r.text, read)) return null;
      return 'Personal Records Returned Without Asking Who Is Calling';
    },
    /** The same for reading: one record named by the request, or a list that no condition narrows. */
    anyRead(r: OpenRoute): string | null {
      if (!people || r.method !== 'get' || (!r.signedIn && !callerUnused(r.own)) || !answersWithRecord(r.own) || BY_SECRET.test(r.own.replace(/\btoken\b/g, ''))) return null;
      // `JOIN users u` only adds the writer's name.
      const read = [...stores(r.text.replace(/\bJOIN\s+\S+/gi, ''), owners)].filter((n) => personal(n) || (owners.belongs(n) && !SHARED.test(bare(n)) && (!PUBLISHED.test(owners.columns(n) ?? '') || AMOUNT.test(owners.columns(n) ?? ''))));
      if (!read.length || !wholeRow(r.text, read)) return null;
      if (takesFromClient(r) && (/\b(?:id|\w*(?:Id|ID|_id))\b/.test(r.params + r.own) || /\/[:{][^/]*$/.test(r.path))) return 'Any Signed-In User Can Read Anybody\'s Record';
      return /\bwhere\b/i.test(r.own) ? null : 'Any Signed-In User Can List Everybody\'s Records';
    },
    /**
     * `const caller = verify(token); if (!caller) throw ...; update(args.userId)`: signed in is all that is asked,
     * while the request itself says whose record is changed.
     */
    anyRecord(r: OpenRoute): boolean {
      if (!people || !callerUnused(r.own) || !takesFromClient(r) || !/\b(?!token\b)\w*(?:Id|ID|_id|_?account\w*)\b|\bid\b/.test(r.params + r.own)) return false;
      return !BY_SECRET.test(r.own.replace(/\btoken\b/g, '')) && (changedStores(r.text, owners) ?? []).some((n) => personal(n) || owners.belongs(n));
    },
  };
}

/** Written to be read by others. */
const SHARED = /^(?:posts?|articles?|comments?|reviews?|replies|ratings?|products?|items?|recipes?|questions?|answers?|listings?|events?|books?|threads?|topics?|tags?|likes?|follow\w*|votes?)$/i;

function takesFromClient(r: OpenRoute): boolean {
  if (r.kind === 'action' || r.kind === 'graphql') return r.params.length > 0;
  return /\bsearchParams\b|nextUrl|\b(?:req|request|ctx|ctx\.request|c\.req)\??\.(?:query|body|params?|json|formData)\b|\bparams\b|@(?:Param|Query|Body|Args)\(/.test(r.own + r.params);
}

/** Answers with what it found, not with whether it found something or how many. */
function answersWithRecord(own: string): boolean {
  const body = own.replace(/(['"])(?:(?!\1)[^\\\n]|\\.)*\1/g, "''");
  // `({ id }) => load(id)`
  if (/=>(?!\s*\{)[\s\S]*\w\(/.test(body.slice(0, 400)) && !/\breturn\b/.test(body)) return true;
  const names = new Set<string>();
  // `db.query(sql, (err, rows) => res.json(rows))`
  for (const m of body.matchAll(/\(\s*e(?:rr(?:or)?)?\s*,\s*(\w+)[^()]*\)\s*(?:=>|\{)/g)) names.add(m[1]);
  for (let round = 0; round < 3; round++) {
    for (const m of body.matchAll(/\b(?:const|let|var)\s+(?:(\w+)|[[{]\s*([^\]}=]+?)\s*[\]}])\s*(?::[^=\n]+)?=\s*([^;]*?)(?=;|\n\s*\n|\n\s*(?:const|let|if|return|res)\b|$)/g)) {
      if (/\.(?:length|count)\b|\b(?:count\w*|exists|searchParams|headers|URL)\s*\(|\bCOUNT\(|^(?:parse(?:Int|Float)|Number)\(/i.test(m[3])) continue;
      if (/\bawait\b|\.(?:find|filter|get|all|query|map)\w*\(|\bget\w*\(|\w+\([^)]*\)|\[\w+\]/.test(m[3]) && !/\bnew\s+URL\b|\.json\(\)/.test(m[3])) for (const n of (m[1] ?? m[2]).split(',')) names.add(n.split(':').pop()!.trim());
    }
    // `for (const row of rows) csv += `${row.email}\n``
    for (const m of body.matchAll(/\bfor\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(\w+)/g)) if (names.has(m[2])) names.add(m[1]);
    for (const m of body.matchAll(/(?<![.\w])(\w+)\s*\+?=(?![=>])\s*([^;]*)/g)) if ([...names].some((n) => n && new RegExp(`\\b${n}\\.(?!length|count)\\w|\\$\\{${n}\\}`).test(m[2]))) names.add(m[1]);
  }
  // `rows.forEach((row) => sheet.addRow({ total: row.total })); await workbook.xlsx.write(res);`
  if (/\.(?:write|pipe)\(\s*(?:res|reply|response)\b/.test(body) && [...body.matchAll(/(?<![.\w])(\w+)\.(?:forEach|map)\(\s*\(?\s*(\w+)[^=]*=>([\s\S]{0,600})/g)].some((m) => names.has(m[1]) && new RegExp(`\\.(?:add\\w*|text|write\\w*|push)\\([^;]*\\b${m[2]}\\b`).test(m[3]))) return true;
  for (const m of body.matchAll(/(?:\breturn\b|\.(?:json|send|render|end)\s*\()([^;]*)/g)) {
    // `return res.json(await User.findById(id))`
    if (/\bawait\s+[\w.]*(?:find|get|query|select|list|load)\w*\(|\b(?:get|find|list|load|fetch)[A-Z]\w*\(|\b\w*[qQ]uery\w*\(/.test(m[1])) return true;
    if ([...names].some((n) => n && new RegExp(`(?<![.!\\w])${n}\\b(?!\\s*(?:\\.(?:length|count|message|id)\\b|:|\\?(?![.?])\\s*(?:true|'')))`).test(m[1]))) return true;
  }
  return false;
}

/** People's names are shown everywhere; a row with everything in it, or its private columns, is not. */
function wholeRow(text: string, read: string[]): boolean {
  if (!read.every((n) => /^(?:users?|customers?|profiles?|members?)$/i.test(bare(n)))) return true;
  const chosen = [...text.matchAll(/\bselect\s*:\s*\{([^{}]*)\}|\.select\(\s*['"`{]([^)]*)\)|\bSELECT\s+([\s\S]{1,300}?)\s+FROM\b|\battributes\s*:\s*\[([^\]]*)\]/gi)].map((m) => m[1] ?? m[2] ?? m[3] ?? m[4]);
  return !chosen.length || chosen.some((c) => /\*|\b(?:e-?mail|phone|address|ssn|balance|passw\w*|birth\w*|salary|iban)\b/i.test(c.replace(/-(?:e-?mail|passw\w*)\b|passw\w*\s*:\s*false/gi, '')));
}

/** Columns a site shows with every post: how somebody is called and how much is there. */
const SHOWN = /^(?:id|uuid|user_?name|handle|display_?name|nick_?name|emoji|avatar\w*|bio|slug|content|(?:created|updated|followed|joined|posted)_?at|(?:author|post|follower|following)_?id|\w+_?count|count|(?:total|num)_(?!amount|price|spen|paid|balance|earn|revenue|sales|cost)\w+)$/i;
const SOCIAL = /^(?:users?|accounts?|profiles?|members?|followers?|following|follows?|posts?|comments?|likes?|tags?)$/i;

/** Every query names its columns and picks only what the pages of a social site print: no `*`, no address, no role. */
export function picksShownColumns(text: string): boolean {
  if (/\.(?:find(?:One|Many|All|By\w+|Unique|First)|aggregate|from|select)\s*\(/.test(text)) return false;
  const queries = [...text.matchAll(/\bSELECT\s+([^;`]*?)\s+FROM\s+([^;`]*)/g)];
  if (!queries.length || queries.length !== (text.match(/\bSELECT\b/g) ?? []).length) return false;
  const columns = queries.flatMap((q) => q[1].split(',').map((c) => /^COUNT\([^)]*\)/i.test(c.trim()) ? 'count' : c.trim().replace(/^(?:\w+\.)?(\w+)(?:\s+as\s+\w+)?$/i, '$1')));
  const tables = queries.flatMap((q) => [...`FROM ${q[2]}`.matchAll(/\b(?:FROM|JOIN)\s+(\w+)/g)].map((m) => m[1]));
  return columns.every((c) => SHOWN.test(c)) && tables.every((t) => SOCIAL.test(t)) &&
    // A list of login names alone is what somebody guessing passwords looks for.
    columns.some((c) => /^(?:handle|display_?name|emoji|avatar\w*|bio|\w+_?count|count|total_\w+)$/i.test(c));
}

export const CALLER = /^(?:\w+\.)*(?:auth|get(?:Server)?Session|(?:get)?current_?User|(?:require|verify|validate|authenticate|decode)(?:User|Auth\w*|Session|Login|Token|Jwt|Request)\w*|(?:get_?)?(?:user|session|claims|payload)_?From\w*|get(?:Auth\w*|Session)User|jwt\w*\.(?:verify|decode))$/i;

const DIRECT = '(?:req|request|ctx(?:\\.state)?)\\??\\.(?:session|user|auth)\\b(?!\\??\\.(?:destroy|save|regenerate))(?:\\??\\.\\w+)*';

/** The caller is looked up, at most asked whether it is there, and never used again. */
export function callerUnused(own: string): boolean {
  let body = own;
  const names: string[] = [];
  for (const m of own.matchAll(/\b(?:const|let|var)\s+(\w+|\{[^{}]*\})\s*(?::[^=\n]+)?=\s*(?:await\s+)?([\w.]+)\s*\([^\n;]*\)?;?/g)) {
    if (!CALLER.test(m[2]) || /admin|role|owner/i.test(m[2])) continue;
    names.push(...m[1].replace(/[{}\s]/g, '').split(',').map((n) => n.split(':').pop()!).filter(Boolean));
    body = body.replace(m[0], '');
  }
  // `const id = req.session.userId; if (!id) return res.sendStatus(401);`
  for (const m of own.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\w+|\\{[^{}]*\\})\\s*=\\s*${DIRECT}\\s*(?=[;\\n])`, 'g'))) {
    names.push(...m[1].replace(/[{}\s]/g, '').split(',').map((n) => n.split(':').pop()!).filter(Boolean));
    body = body.replace(m[0], '');
  }
  const refused = /\b40[13]\b|unauthori[sz]ed|redirect\s*\(|\bthrow\b/i.test(own);
  const left = body.replace(new RegExp(`!\\s*${DIRECT}|\\bif\\s*\\(\\s*${DIRECT}\\s*\\)|${DIRECT}\\s*[!=]==?\\s*(?:null|undefined|true)\\b`, 'g'), '');
  if (new RegExp(DIRECT).test(left)) return false;
  if (!names.length && left !== body && refused) return !/\b(?:\w+\.)*\w*(?:admin|role|owner|permission|authorize|ability|access|current_?user|get_?user)\w*\s*\(/i.test(left);
  body = left;
  // `await requireUser(request);`: the answer is thrown away, and nothing else asks what the caller may do.
  if (!names.length) {
    const asked = [...own.matchAll(/(?:^|[;{}\n])\s*(?:await\s+)?([\w.]+)\s*\([^\n;]*\)\s*;/g)].map((m) => m[1]).filter((n) => CALLER.test(n));
    // `if (!token || !verifyBearer(token)) return 401`
    if (/authorization|bearer|cookie|session/i.test(own)) for (const m of own.matchAll(/!\s*(?:\(\s*)?(?:await\s+)?((?:verify|validate|check|decode|authenticate|is(?:Auth|Logged|Signed))\w*)\(\s*(?:\w*(?:token|jwt|session|cookie)\w*|req|request)\s*\)/gi)) if (!/signature|captcha|csrf|webhook|invit|reset|rate/i.test(m[1])) asked.push(m[1]);
    return asked.length > 0 && !/\b(?:\w+\.)*\w*(?:admin|role|owner|permission|authorize|ability|access|current_?user|get_?user|session)\w*\s*\(/i.test(own.replace(new RegExp(`\\b(?:${asked.map((n) => n.replace(/\./g, '\\.')).join('|')})\\s*\\(`, 'g'), ''));
  }
  const any = `(?:${names.join('|')})`;
  body = body.replace(new RegExp(`!\\s*${any}(?:\\??\\.\\w+)*\\b(?!\\s*\\()`, 'g'), '').replace(new RegExp(`\\b${any}(?:\\??\\.\\w+)*\\s*===?\\s*(?:null|undefined)`, 'g'), '');
  return !new RegExp(`(?<![.\\w])${any}\\b`).test(body);
}

/** `{ role: 'user', ...input }`: what the client sends comes last, so it wins. */
export function overriddenByClient(fn: AstNode, code: string, fromClient: Set<string>): AstNode[] {
  const out: AstNode[] = [];
  walkAst(fn, (n) => {
    if (n.type !== 'ObjectExpression') return;
    const props = (n.properties as AstNode[]) ?? [];
    const at = props.findIndex((p) => p.type === 'ObjectProperty' && /^(?:roles?|is_?admin|is_?staff|permissions|balance|credits|is_?verified|verified|plan)$/i.test(nodeText(code, p.key as AstNode).replace(/['"]/g, '')));
    if (at < 0) return;
    const key = nodeText(code, props[at].key as AstNode);
    const spread = props.findIndex((p, i) => i > at && p.type === 'SpreadElement' && fromClient.has(nodeText(code, p.argument as AstNode)));
    if (spread < 0 || props.slice(spread).some((p) => p.type === 'ObjectProperty' && nodeText(code, p.key as AstNode) === key)) return;
    out.push(n);
  });
  return out;
}

/** A provider sends the same event again whenever it gets no quick answer; adding to a balance twice is adding twice. */
export function creditsTwice(own: string, text: string): number {
  const event = /['"`](?:checkout\.session\.completed|payment_intent\.succeeded|invoice\.(?:paid|payment_succeeded)|charge\.succeeded|payment\.captured|order\.paid|PAYMENT\.CAPTURE\.COMPLETED|order_created)['"`]/.exec(own);
  if (!event || !GIVES.test(text)) return -1;
  if (/\bevent\??\.id\b|event_?id\b|idempotency_?key|processed_?\w*(?:event|payment|session|webhook|at)|already|(?:session|intent|invoice|charge|object|payment)\??\.id\b|ON\s+CONFLICT|upsert|duplicate|payment_?intent_?id|session_?id/i.test(text)) return -1;
  return event.index;
}
