/** A record tied to the caller by the query itself or by a helper of the same file: `const order = mine(req)`. */
const CALLER = String.raw`\b(?:req|request)\??\.(?:user|session|auth)\b`;
const OWNER = String.raw`\b(?:\w+\.)?(?:user|owner|customer|author|account|member|creator|created_by|tenant|merchant)(?:_?id)?`;
const QUERY = /(['"`])\s*((?:SELECT|UPDATE|DELETE)\b(?:(?!\1)[\s\S])*?\bWHERE\b(?:(?!\1)[\s\S])*)\1([^;]*)/gi;

/** Every query with a condition names the owner in it, and the caller is among the values. */
function queriesByOwner(text: string, caller = CALLER, column = OWNER): boolean {
  const queries = [...text.matchAll(QUERY)];
  return queries.length > 0 && queries.every(([, , sql, values]) =>
    new RegExp(`${column}\\s*=\\s*(?:\\?|\\$\\d)`, 'i').test(sql.slice(sql.search(/\bWHERE\b/i))) && !/\bOR\b/i.test(sql) && new RegExp(caller).test(values));
}

/** The text of `const name = (req) => …` or `function name(req) …`. */
function helperText(file: string, name: string): string {
  const start = new RegExp(`\\b(?:const\\s+${name}\\s*=\\s*(?:async\\s*)?(?:function\\s*)?|function\\s+${name}\\s*)\\((?:req|request)\\b`).exec(file);
  if (!start) return '';
  const lines = file.slice(start.index).split('\n');
  const margin = /[^\n]*$/.exec(file.slice(0, start.index))![0].length;
  const end = lines.findIndex((l, i) => i > 0 && l.trim() !== '' && l.length - l.trimStart().length <= margin);
  return lines.slice(0, end < 0 ? lines.length : end + 1).join('\n');
}

/** The helper turns away whoever does not own the record. */
function refusesOthers(file: string, name: string, depth = 0): boolean {
  const text = helperText(file, name);
  if (depth > 2 || !/\bthrow\b|\bfail\w*\(|\babort\(|\b40[34]\b/.test(text)) return false;
  if (new RegExp(`${OWNER}\\s*!==?\\s*${CALLER}|${CALLER}[\\w.?]*\\s*!==?\\s*[\\w.]*${OWNER}`, 'i').test(text) || queriesByOwner(text)) return true;
  // `const shop = own(req); … WHERE id = ? AND shop_id = ?` with `shop.id`
  const via = /\b(?:const|let)\s+(\w+)\s*=\s*(?:await\s+)?(\w+)\((?:req|request)\)/.exec(text);
  return !!via && refusesOthers(file, via[2], depth + 1) && queriesByOwner(text, `\\b${via[1]}\\.`, String.raw`\b(?!id\b)\w+_?id`);
}

export function boundToCaller(route: string, file: string): boolean {
  // With two keys in the path the check of one says nothing about the other.
  if ((/^[^'"`]*(['"`])([^'"`]*)\1/.exec(route)?.[2].match(/:/g) ?? []).length !== 1) return false;
  if (queriesByOwner(route)) return true;
  return [...route.matchAll(/\b(\w+)\((?:req|request)\)/g)].some((m) => /\bparams\b|\bid\(/i.test(helperText(file, m[1])) && refusesOthers(file, m[1]));
}
