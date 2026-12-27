/** Balances and stock that are read, checked and written back: what two requests at once, or an amount that is no number, do to them. */
import { refusingConditions } from './pythonCallerClaims';
import { rule } from './pythonStructuralAnalyzer';

type Report = (r: ReturnType<typeof rule>, index: number) => void;

const LOST_UPDATE = () => rule('PY-LOST-UPDATE', 'lost-update', 'Balance read, then written back without a lock', 'Race Condition', 'CWE-362', 'High', 'Lock the row (select_for_update, with_for_update), or change it in one statement whose condition holds the check: UPDATE ... SET balance = balance - ? WHERE id = ? AND balance >= ?.', 'Needs Review');
const NOT_A_NUMBER = () => rule('PY-NAN-AMOUNT', 'nan-amount', 'Amount "nan" passes every check', 'Improper Input Validation', 'CWE-20', 'Medium', 'Refuse amounts for which math.isfinite() is false, or parse them as Decimal.', 'Needs Review');

/** What must not be spent twice. */
const HELD = '(?:\\w+_)?(?:balance|credits?|funds|stock|inventory|shares|points|coins|total_value|available_(?:quantity|seats|tickets)|(?:seats|tickets)_(?:left|available)|uses_left|remaining_uses)';
export const LOCKED = /for_?update|\bFOR\s+UPDATE\b|\w*lock\w*\s*\(|\b(?:async\s+)?with\s+[\w.]*(?:lock|mutex)\w*|\.acquire\s*\(|SERIALIZABLE|\bBEGIN\s+(?:IMMEDIATE|EXCLUSIVE)\b|\.watch\s*\(|\bversion\b/i;
/** A row of the database, as opposed to an object of the program. */
const LOADS = /\.query\b|\.objects\b|\b\w*(?:session|db)\.(?:get|scalars?|execute|query|exec)\s*\(|\bget_object_or_404\s*\(|\b_*(?:get|load|find|fetch)_\w+\s*\(|\bselect\s*\(|\.(?:filter|filter_by|find_one|get_or_none|get_or_404|first_or_404)\s*\(|\.objects\.get\(/;
const KEEPS = /\b(?:commit|save|asave|flush|begin|atomic|bulk_update|update_one)\b/;

/** Line breaks inside brackets become blanks, so that every statement is one line of the same length. */
export function joined(text: string): string {
  let depth = 0;
  let quote = '';
  let out = '';
  for (const c of text) {
    if (quote) quote = c === quote || c === '\n' ? '' : quote;
    else if (c === '"' || c === "'") quote = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    out += c === '\n' && depth > 0 ? ' ' : c;
  }
  return out;
}

/** Names whose value was computed from one of `names`. */
function derived(text: string, names: string[]): string {
  const known = new Set(names);
  for (let pass = 0; pass < 2; pass++) for (const m of text.matchAll(/^[ \t]*(\w+)(?:\s*:\s*[\w.[\]]+)?\s*=(?!=)([^\n]*)$/gm)) {
    if ([...known].some((n) => new RegExp(`(?<![\\w.])${n}(?!\\w)`).test(m[2]))) known.add(m[1]);
  }
  return [...known].join('|');
}

function lostUpdate(text: string, guardedByConstraint: boolean): number {
  if (LOCKED.test(text)) return -1;
  // `account = Account.query.get(id)`, then `account.balance = account.balance - amount`
  const rows = [...text.matchAll(/^[ \t]*(\w+)\s*(?::\s*[\w.[\] |"']+)?=(?!=)\s*([^\n]*)$/gm)].filter((m) => LOADS.test(m[2])).map((m) => m[1]);
  for (const row of new Set(rows)) for (const write of text.matchAll(new RegExp(`^[ \\t]*${row}\\.(${HELD})\\s*(?:([-+])=|=(?!=))([^\\n]*)$`, 'gm'))) {
    const field = `${row}\\.${write[1]}`;
    const from = new RegExp(`(?<![\\w.])(?:${derived(text.slice(0, write.index), [field])})(?!\\w)`);
    if (/\bF\(/.test(write[3]) || !KEEPS.test(text) || !(write[2] || (/[-+]/.test(write[3]) || !/[(\[]/.test(write[3])) && from.test(write[3]))) continue;
    // A clean-up that sets what it read (`x.stock = max(x.stock, 0)`) moves nothing.
    if (!write[2] && !/[-+]/.test(write[3]) && !new RegExp(`=[^=\\n]*(?:${field}|(?:${derived(text.slice(0, write.index), [field])}))[^\\n]*[-+]`).test(text.slice(0, write.index))) continue;
    return write.index + /^\s*/.exec(write[0])![0].length;
  }
  // The check is made here and the statement subtracts whatever is there by then, or stores a sum computed here.
  for (const write of text.matchAll(new RegExp(`\\bUPDATE\\s+[\\w."'\`{}]+\\s+SET\\s+[^\\n]*?\\b(${HELD})\\s*=\\s*(\\1\\s*-|[?:%$@{])([^\\n]*)`, 'gi'))) {
    const where = new RegExp(`\\bWHERE\\b[^\\n]*\\b${write[1]}\\s*(?:>|=)`, 'i').test(write[3]);
    const subtracts = /-\s*$/.test(write[2]);
    if (where || (subtracts && guardedByConstraint)) continue;
    const before = text.slice(0, write.index);
    const read = new RegExp(`\\bSELECT\\b[^\\n;]*\\b${write[1]}\\b[^\\n;]*\\bFROM\\b`, 'i').exec(before);
    const fetched = read ? [...before.matchAll(/^[ \t]*(\w+)\s*=(?!=)\s*(?:await\s+)?([^\n]*(?:fetchone|fetchrow|fetchval|scalar\w*|first|one)\([^\n]*)$/gm)].filter((m) => m.index + m[0].length > read.index).map((m) => m[1]) : [];
    const names = derived(before, [...rows.map((r) => `${r}\\.${write[1]}`), `\\w+\\.${write[1]}`, ...fetched]);
    if (!names) continue;
    const known = new RegExp(`(?<![\\w.])(?:${names})(?!\\w)`);
    if (subtracts ? refusingConditions(before).some((c) => known.test(c) && /[<>]/.test(c)) : known.test(write[3]) && new RegExp(`^[^=\\n]*=[^\\n]*(?:${names})[^\\n]*[-+]|(?:${names})[\\w\\])'"]*\\s*[-+]`, 'm').test(before + write[3])) return write.index;
  }
  return -1;
}

/** `float("nan") <= 0` and `balance < float("nan")` are both false. */
function notANumber(text: string): number {
  for (const m of text.matchAll(/^[ \t]*(\w*(?:amount|quantity|price|value|sum))\s*=\s*float\(\s*(\w+)[^\n]*$/gm)) {
    const sent = /request|data|payload|body|form/.test(m[2]) || new RegExp(`\\b${m[2]}\\s*=[^\\n]*(?:request\\.|(?:data|payload|body|form)(?:\\.get\\(|\\[))`).test(text.slice(0, m.index));
    const rest = text.slice(m.index + m[0].length);
    const name = m[1];
    const moves = new RegExp(`${HELD}['"\\]]*\\s*(?:[-+]=\\s*${name}\\b|=(?!=)[^\\n]*[-+]\\s*${name}\\b)`).exec(rest);
    if (!sent || !moves) continue;
    const tests = refusingConditions(rest.slice(0, moves.index)).filter((c) => new RegExp(`\\b${name}\\b`).test(c));
    // `not amount > 0` and `amount > 0 and ...` do refuse it.
    if (!tests.length || /isfinite|isnan|is_finite|\bnan\b/i.test(text) || tests.some((c) => /\bnot\b/.test(c)) || new RegExp(`^\\s*(?:if|elif|assert)\\s[^\\n]*(?:\\b${name}\\s*>|<=?\\s*${name}\\b)`, 'm').test(rest.replace(new RegExp(tests.map((t) => t.replace(/[.*+?^\${}()|[\]\\]/g, '\\$&')).join('|'), 'g'), ''))) continue;
    return m.index + /^\s*/.exec(m[0])![0].length;
  }
  return -1;
}

export function checkMoney(source: string, constrained: boolean, report: Report): void {
  const text = joined(source);
  report(LOST_UPDATE(), lostUpdate(text, constrained));
  report(NOT_A_NUMBER(), notANumber(text));
}

/** The database itself serialises the transactions, compares versions, or refuses a balance below zero. */
export const serialised = (code: string) => /isolation_level\W+[^\n]*SERIALIZABLE|\bversion_id_col\b/i.test(code);
export const neverNegative = (code: string) => new RegExp(`\\bCHECK\\s*\\(\\s*${HELD}\\s*>=|CheckConstraint\\([^\\n]*${HELD}(?:__gte|\\s*>=)|${HELD}\\s*=\\s*[\\w.]*Positive\\w*IntegerField`, 'i').test(code);
