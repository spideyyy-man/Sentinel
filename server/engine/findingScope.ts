import type { RawDetection } from './layer1ConfigSecrets';
import { isTestPath } from './securityConfigAnalyzer';

/** Rules about what the code does with a value. Secrets, settings and access rules decide about their own paths. */
const CODE_WEAKNESS = /^(?:BE|TAINT|PY)-(?:DYNAMIC-CODE-EXEC|CODE-EXEC|SQL-INJECTION|NOSQL-INJECTION|CMD-INJECTION|COMMAND-INJECTION|PATH-TRAVERSAL|SSRF|OPEN-REDIRECT|UNRESTRICTED-UPLOAD|FILE-UPLOAD|PROTOTYPE-POLLUTION|FORMAT-STRING|UNSAFE-DESER\w*|WEAK-\w+(?:-\w+)*|INSECURE-RANDOM|INSECURE-TEMP|TLS-DISABLED|JWT-[\w-]+|TIMING-COMPARE|REDOS|XXE)$/;

/** Code nobody deploys: tests, examples, documentation, and the project's own developer scripts. */
function isSupportPath(path: string): 'other' | 'script' | null {
  const lower = path.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();
  if (isTestPath(lower) || /(?:^|\/)(?:__mocks__|examples?)\/|(?:^|\/)conftest\.py$|^docs?\//.test(lower)) return 'other';
  // `public/scripts/x.js` is served to browsers, and `src/scripts` is often part of the program.
  const scripts = /^(.*?)(?:^|\/)scripts?\//.exec(lower);
  return scripts && (lower.endsWith('.py') || !/(?:^|\/)(?:public|static|assets|templates|src|client|www|js|javascripts?)(?:\/|$)/.test(scripts[1])) ? 'script' : null;
}

const fromRequest = (d: RawDetection) => d.taintPath?.some((s) => s.role === 'source' && /\breq(?:uest)?\b|\bHTTP\b|route parameter|FastAPI/i.test(`${s.label} ${s.snippet}`));

/** Leaves out code weaknesses in files that do not ship, and the line-based repeat of what the Python syntax tree already reported. */
export function scopeDetections(raw: RawDetection[]): { kept: RawDetection[]; notShipped: number } {
  const parsed = raw.filter((d) => d.engine === 'Python AST Security Engine');
  let notShipped = 0;
  const kept = raw.filter((d) => {
    if (d.engine.startsWith('Layer 1') && d.ruleId.startsWith('PY-') &&
      parsed.some((p) => p.ruleId === d.ruleId && p.file === d.file && p.line <= d.line && d.line - p.line <= 6)) return false;
    if (!CODE_WEAKNESS.test(d.ruleId)) return true;
    const support = isSupportPath(d.file);
    // A script that answers requests is a server, wherever it is kept.
    if (!support || (support === 'script' && fromRequest(d))) return true;
    notShipped++;
    return false;
  });
  return { kept, notShipped };
}
