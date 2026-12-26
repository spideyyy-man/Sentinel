/** Controllers and route files that nothing in the program loads: `// require('./routes/upload')(app)`. */
import type { IngestedFile } from '../../shared/types';

const HANDLERS = /(?:^|\/)(?:controllers?|routes?|routers?)\/(?:[\w.-]+\/)*[\w.-]+\.(?:c|m)?js$/i;
const SCRIPT = /\.[cm]?[jt]sx?$/;
/** A folder read as a whole or a path put together at run time may load any file. */
const LOADS_ANY = /\breaddir(?:Sync)?\(|\bglob\w*[.(]|\brequire\(\s*(?!['"][^'"]*['"]\s*\))|\bimport\(\s*(?!['"])|\b(?:autoload|requireDir|consign|express-load|require-all|include-all)\b/i;

export function unloadedControllers(files: IngestedFile[]): Set<string> {
  const scripts = files.filter((f) => SCRIPT.test(f.path)).map((f) => ({
    path: f.path.replace(/\\/g, '/'), file: f.path,
    code: f.content.replace(/\/\*[\s\S]*?\*\/|(?<![:'"\\])\/\/[^\n]*/g, ''),
  }));
  const candidates = scripts.filter((s) => HANDLERS.test(s.path));
  // A framework that finds controllers by their place has no `require` for any of them.
  if (!candidates.length || !scripts.some((s) => /\brequire\(\s*['"][^'"]*(?:controllers?|routes?)\//i.test(s.code)) || scripts.some((s) => LOADS_ANY.test(s.code))) return new Set();
  const unloaded = new Set(candidates);
  let live = scripts.filter((s) => !unloaded.has(s));
  while (live.length) {
    const next = [...unloaded].filter((c) => {
      const parts = c.path.replace(/\.\w+$/, '').split('/');
      const name = parts.pop()!;
      // `index.js` is loaded by the name of its folder. Any mention counts, a route may name its controller in a text.
      const mention = new RegExp(`(?<![\\w-])${(name === 'index' ? parts.pop() ?? '' : name).replace(/[.$]/g, '\\$&')}(?![\\w-])`);
      return live.some((l) => mention.test(l.code));
    });
    next.forEach((c) => unloaded.delete(c));
    live = next;
  }
  return new Set([...unloaded].map((s) => s.file));
}
