// Strips `//# V class` / `@V class` markers from new corpus files and appends them to manifest.json.
import { readFileSync, writeFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const root = import.meta.dirname;
const manifestPath = join(root, 'manifest.json');
const manifest = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : { cases: [] };
const marker = /[ \t]*(?:\/\/# ([VS]) ([a-z-]+)|\{\/\* @([VS]) ([a-z-]+) \*\/\}|<!-- @([VS]) ([a-z-]+) -->)/;

const walk = (dir) => readdirSync(dir).flatMap((n) => {
  const p = join(dir, n);
  return statSync(p).isDirectory() ? walk(p) : [p];
});

for (const file of walk(join(root, process.argv[2]))) {
  const rel = relative(root, file).replaceAll('\\', '/');
  const lines = readFileSync(file, 'utf8').split('\n');
  lines.forEach((line, i) => {
    const m = line.match(marker);
    if (!m) return;
    const [kind, cls] = m.slice(1).filter(Boolean);
    lines[i] = line.replace(marker, '');
    manifest.cases.push({ file: rel, line: i + 1, class: cls, label: kind === 'V' ? 'vulnerable' : 'safe' });
  });
  writeFileSync(file, lines.join('\n'));
}
writeFileSync(manifestPath, JSON.stringify(manifest, null, 1) + '\n');
console.log(manifest.cases.length, 'cases,', manifest.cases.filter((c) => c.label === 'vulnerable').length, 'vulnerable');
