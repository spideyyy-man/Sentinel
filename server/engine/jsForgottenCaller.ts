/**
 * Functions that are told who is calling and still load or change somebody's record by the id alone:
 * `getStatus(ctx, args)`, `update(id, dto, userId)`. They may be reached by a tool, a queue or a resolver, so no route is needed.
 */
import { nodeLine, nodeText, type AstNode } from './astParser';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding } from './extendedRules';
import type { RawDetection } from './layer1ConfigSecrets';
import type { RecordOwners } from './recordOwners';
import type { ParsedModule } from './taintGraph';

const ENGINE = 'Layer 3 — Project Route Access Model';
const CALLER_PARAM = /^_?(?:ctx|context|user_?id|user|current_?user(?:_?id)?|caller(?:_?id)?|actor(?:_?id)?|viewer(?:_?id)?|principal|requester(?:_?id)?|tenant_?id|owner_?id)$/i;
/** `ctx` of a web framework or a job runner is the request, not a person. */
const NOT_A_PERSON = /ExecutionContext|\bContext\b(?!<)|Request|Response|Transaction|CanvasRendering|Koa|Hono/;
/** Written to be read by others, or joined by whoever is told its id. */
const FOR_OTHERS = /^(?:users?|accounts?|profiles?|members?|people|posts?|articles?|comments?|reviews?|products?|items?|listings?|recipes?|questions?|answers?|threads?|topics?|tags?|likes?|follow\w*|votes?|books?|teams?|groups?|rooms?|channels?|events?|invit\w*|plans?|org\w*|compan\w*|tenants?|workspaces?|courses?|class\w*|jobs?|sessions?|tokens?|files?|images?)$/i;
const STAFF = /\brole\b|is_?admin|admin|permission|\bcan[A-Z]\w*\(|authori[sz]e|ability|policy|system|cron|webhook/i;
const ASSURES = /\b(?:assert|check|ensure|verify|require|authori[sz]e|validate|owns?|can|is)(?:[A-Z]\w*)?(?:Owner\w*|Access|Permission\w*|Belongs\w*|Member\w*|Allowed|Own\w*)\w*\s*\(|\bowns\w*\(|OwnerGuard|\bcan\(/;
/** `eq(orders.organizationId, organizationId)`: the rows of one tenant, whoever of its people is asking. */
const ONE_TENANT = /(?<![.\w])(?:\w+\.)?(?:org|organi[sz]ation|tenant|workspace|company|team)_?id\b\s*(?:[,)}]|$)/im;
/** `withRLS(userId, …)`, `eventForOrganization(organizationId, eventId)`, `assertVisible(tx, toActor(actor), …)`, `visibleTo(ctx, deals)` */
const SETTLES = String.raw`(?:\b(?:assert|check|ensure|require|verify|authori[sz]e|guard)\w*|\w*(?:RLS|[vV]isib\w*|[sS]cope[dD]?\w*|[aA]ccessible\w*|For(?:User|Org\w*|Tenant|Workspace)))\s*\((?:[^;{}]|\{[^{}]*\})*?`;
const JOB = /(?:^|[/\\])(?:jobs?|workers?|queues?|cron)[/\\]|\.(?:job|worker|processor)\.[jt]s$/i;
const QUERY = /(?:(?:\b(?:[\w$]+\.)*[\w$]+\s*)?\.(?:from|update|delete)\(\s*(\w+)\s*\)[^;]*?\.where|\b(?:this\.)?(?:[\w$]+\.)*(\w+)\.(find\w*|update\w*|delete\w*|remove|destroy|query|execute|get|all|run))\s*(?:<[^>\n]*>)?\(/g;

/** Text between the bracket at `open` and the one that closes it. */
function inside(text: string, open: number): string {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i);
  }
  return '';
}

const quiet = (t: string) => t.replace(/\/\*[\s\S]*?\*\/|(?<![:'"`\\\w/])\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, ' '));

export function forgottenCaller(mods: ParsedModule[], owners: RecordOwners, known: RawDetection[]): RawDetection[] {
  const out: RawDetection[] = [];
  const all = mods.flatMap((mod) => [...new Set([...mod.functionsByName.values(), ...[...mod.methodsByOwner.values()].flatMap((m) => [...m.values()])])].map((fn) => ({ mod, fn, text: quiet(nodeText(mod.file.content, fn.node)) })));
  for (const { mod, fn, text } of all) {
    // What a queue hands to its worker is nobody's request.
    if (JOB.test(mod.file.path)) continue;
    const params = ((fn.node.params as AstNode[]) ?? []).map((p) => nodeText(mod.file.content, p));
    const caller = params.find((p) => CALLER_PARAM.test(/^\w*/.exec(p)![0]) && !NOT_A_PERSON.test(p));
    if (!caller || params.length < 2 || STAFF.test(`${fn.name} ${fn.ownerObject ?? ''} ${text}`)) continue;
    const who = /^\w+/.exec(caller)![0];
    const me = `(?<![.\\w])${who}\\b`;
    if (new RegExp(`[!=]==?\\s*(?:\\w+\\()?${me}|${me}(?:\\??\\.\\w+)*\\)?\\s*[!=]==?(?![=\\s]*(?:null|undefined)\\b)|(?:equals|includes|has)\\(\\s*${me}`).test(text)) continue;
    if (new RegExp(`${SETTLES}${me}`).test(text)) continue;
    const body = text.slice(Math.max(0, ((fn.node.body as AstNode).start ?? 0) - (fn.node.start ?? 0)));
    const statements = body.split(/;|\n\s*\n/);
    // What the client sends: the other parameters and what is computed from them without asking the database.
    const sent = new Set(params.filter((p) => p !== caller).flatMap((p) => (p.startsWith('{') ? p.replace(/\}\s*:[\s\S]*$/, '').match(/\w+/g) ?? [] : [/^\w*/.exec(p)![0]])).filter((p) => p && !/^(?:db|tx|trx|em|manager|res|next|options|logger|i18n)$/i.test(p)));
    for (const m of body.matchAll(/\b(?:const|let)\s+(\w+)\s*(?::[^=\n]+)?=\s*([^;]+);/g)) if (!/\bawait\b/.test(m[2]) && [...sent].some((s) => new RegExp(`(?<![.\\w])${s}\\b`).test(m[2]))) sent.add(m[1]);
    for (const m of body.matchAll(QUERY)) {
      const all = inside(body, m.index + m[0].length - 1);
      const sql = /\b(?:FROM|UPDATE|INTO)\s+["'`[]?(\w+)[\s\S]*?\bWHERE\b/i.exec(all);
      if (/^(?:query|execute|get|all|run)$/.test(m[3] ?? '') && !sql) continue;
      const table = (sql?.[1] ?? m[1] ?? m[2]).replace(/(?:_?Repo(?:sitory)?|Model|Collection|Table)$/i, '');
      if (!owners.belongs(table) || FOR_OTHERS.test(table)) continue;
      const condition = sql || m[1] ? all : /\bwhere\s*:\s*(\{[\s\S]*?\}\s*)(?:,|\}|$)/.exec(all)?.[1] ?? all.split(/,\s*\{\s*(?:populate|include|select|\$set|data)\b/)[0];
      const key = [...condition.matchAll(/(?<![.\w])(\w+)\b(?!\s*:)((?:\??\.\w+)*)/g)].find((k) => sent.has(k[1]) && /(?:^|_|[a-z](?=I))ids?$/i.test(k[2] ? k[2].split('.').pop()! : k[1]))?.[0];
      if (!key || new RegExp(me).test(condition) || ONE_TENANT.test(condition) || /session_?id$/i.test(key)) continue;
      // `owned.hostId`, with `owned` looked up through the caller or its tenant
      const root = /^\w+/.exec(key)![0];
      const found = new RegExp(`\\b(?:const|let)\\s+\\[?\\s*${root}\\s*\\]?\\s*(?::[^=\\n]+)?=[^;]*`).exec(body)?.[0];
      if (found && (new RegExp(me).test(found) || ONE_TENANT.test(found))) continue;
      // The caller and the id, or the caller and the record, meet in another statement: that is the check.
      const result = /\b(?:const|let)\s+\[?\s*(\w+)\s*\]?\s*(?::[^=\n]+)?=\s*[^;]*$/.exec(body.slice(0, m.index))?.[1];
      const about = [key, ...(result ? [result] : [])].map((k) => `(?<![.\\w])${k.replace(/[.?]/g, '\\$&')}\\b`).join('|');
      if (statements.some((s) => new RegExp(me).test(s) && new RegExp(about).test(s) && !/\.(?:insert|create)\(|^\s*(?:return\b|this\.logger|logger|console)/.test(s))) continue;
      // Looked up only to see whether it is there: `if (!row)`, `if (taken) throw`.
      const reads = !/^(?:update|delete|remove|destroy)/.test(m[3] ?? (/\.(update|delete)\(/.exec(m[0])?.[1] ?? '')) && !/\b(?:UPDATE|DELETE)\b/.test(all);
      const uses = result ? (body.slice(m.index + m[0].length).replace(new RegExp(`!\\s*${result}\\b|\\bif\\s*\\(\\s*${result}\\s*\\)\\s*\\{?\\s*throw\\b|\\b${result}\\??\\.length`, 'g'), '').match(new RegExp(`(?<![.\\w])${result}\\b`, 'g')) ?? []).length : /\breturn\s+[^;]*$/.test(body.slice(0, m.index)) ? 1 : 0;
      if (reads && !uses) continue;
      // Whoever calls the function, or a guard above it, may have settled the matter.
      if (mods.some((x) => (!fn.ownerObject || x.file.content.includes(fn.ownerObject)) && new RegExp(`\\b${fn.name}\\(`).test(x.file.content) && ASSURES.test(quiet(x.file.content)))) continue;
      const line = nodeLine(fn.node) + text.slice(0, text.length - body.length + m.index).split('\n').length - 1;
      if (known.some((d) => /IDOR|AUTHZ/.test(d.ruleId) && (d.reaches?.includes(condition) || (d.file === mod.file.path && Math.abs(d.line - line) < 4)))) continue;
      out.push({ ...extendedFinding('BE-MISSING-AUTHZ', line), ruleId: 'BE-BOLA-IDOR', cweId: 'CWE-639', vulnFamily: 'bola-idor', sinkKey: `bola:caller:line:${line}`,
        title: 'The Caller Is Known Here but Not Compared With the Record', engine: ENGINE, file: mod.file.path, line,
        evidence: buildCodeEvidence(mod.file, line, ENGINE, { note: `The record is picked by ${key} alone` }) });
    }
  }
  return out;
}
