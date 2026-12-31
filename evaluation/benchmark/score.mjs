// Scores every tool with one matching rule. Usage:
//   node evaluation/benchmark/score.mjs <reports-dir> [--unlabelled]     (BENCH_SET=set2 scores the second set)
//   node evaluation/benchmark/score.mjs --self-test
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.join(HERE, process.env.BENCH_SET ?? '.');
const load = (name, fallback) => fs.existsSync(path.join(DATA, name)) ? JSON.parse(fs.readFileSync(path.join(DATA, name), 'utf8')) : fallback;

// A finding can match a ground-truth entry only if one of its CWEs is listed for the entry's class.
const CLASS_CWES = {
  sqli: [89, 564], nosqli: [943, 89], cmdi: [78, 77, 88], codei: [94, 95, 96, 917, 1336], template: [1336, 94, 95, 134, 73, 22],
  deser: [502, 94, 95], xss: [79, 80, 83, 87, 116], path: [22, 23, 36, 73, 99], upload: [434, 22, 73], ssrf: [918], redirect: [601],
  xxe: [611, 776, 827], xpath: [643], ldapi: [90], xmlinj: [91, 116, 79], headerinj: [113, 93], proto: [1321, 915],
  massassign: [915, 269, 284, 639, 862, 863], access: [284, 285, 306, 425, 566, 639, 732, 862, 863],
  authn: [287, 290, 306, 345, 347, 384, 565, 807], jwt: [287, 327, 345, 347, 613, 757], session: [384, 613],
  secret: [259, 321, 540, 547, 798], crypto: [326, 327, 328, 759, 760, 780, 916], random: [330, 335, 337, 338, 340, 1241],
  csrf: [352, 346, 1385], cors: [346, 942], cookie: [315, 614, 1004, 1275], debug: [11, 209, 215, 489, 497],
  exposure: [200, 201, 203, 204, 209, 213, 359, 497, 522, 524, 525, 532, 538, 540, 598], logging: [93, 117, 312, 532],
  cleartext: [256, 257, 312, 313, 315, 316, 319, 522, 922], redos: [185, 400, 730, 1333], dos: [400, 770, 834, 1333],
  timing: [208], logic: [20, 472, 602, 840], postmessage: [201, 345, 346, 359, 942],
};
// Hardening advice, ignored for every tool: missing SRI, security headers/clickjacking, container root, request timeouts.
// Dependency advisories are out of scope (only some tools do them).
const NEUTRAL_CWES = [353, 693, 1021, 250];
const DEPENDENCY_CWES = [937, 1035, 1104, 1395];
const EXCLUDED = /(^|\/)(test|tests|__tests__|docs|\.github|node_modules|exploits|payloads|postman|openapi_specs|mocks)\/|(^|\/)(package-lock\.json|sarif\.json|example111\.json)$/;
const SLACK = 2;
// BENCH_STRICT=1 keeps only Sentinel's high-confidence findings, as its strict mode does.
const STRICT = process.env.BENCH_STRICT === '1';
// BENCH_EXCLUDE=<project>,<project> leaves projects out for every tool (set 9 names one in its LOCK.md).
const LEFT_OUT = new Set((process.env.BENCH_EXCLUDE ?? '').split(',').filter(Boolean));

const cweNumbers = (value) => [...[value].flat().join(' ').matchAll(/CWE[-_/ ]?0*(\d+)/gi)].map((m) => Number(m[1]));
const near = (finding, location) => finding.file === location[0] && finding.line >= location[1] - SLACK && finding.line <= location[2] + SLACK;
const matches = (finding, entry) => finding.project === entry.project
  && finding.cwes.some((c) => CLASS_CWES[entry.class].includes(c) || entry.cwes?.includes(c))
  && entry.locations.some((l) => near(finding, l));
const classesOf = (cwes) => Object.keys(CLASS_CWES).filter((k) => cwes.some((c) => CLASS_CWES[k].includes(c)));
const keyOf = (f) => `${f.project}|${f.file}|${f.line}|${classesOf(f.cwes).join(',') || 'cwe' + f.cwes.join(',')}`;

const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
// Rules whose own CWE tag names a different weakness than the one the rule reports (added after the first run).
const CWE_OVERRIDES = {
  'node-postgres-sqli': [89], avoid_hardcoded_config_SECRET_KEY: [798], 'js/clear-text-cookie': [614],
  B102: [94], B307: [94], B313: [611], B314: [611], B315: [611], B316: [611], B317: [611], B318: [611], B319: [611], B320: [611],
};

const PARSERS = {
  sentinel: (d) => d.filter((f) => !STRICT || f.confidence === 'High').map((f) => ({ file: f.file, line: f.line, cwes: cweNumbers(f.cwe), rule: f.rule || f.title })),
  semgrep: (d) => d.results.map((r) => ({ file: r.path, line: r.start.line, cwes: cweNumbers(r.extra.metadata?.cwe ?? ''), rule: r.check_id })),
  codeql: (d) => d.runs.flatMap((run) => {
    const rules = [run.tool.driver, ...(run.tool.extensions ?? [])].flatMap((c) => c.rules ?? []);
    const byId = new Map(rules.map((r) => [r.id, r]));
    return (run.results ?? []).map((r) => {
      const loc = r.locations?.[0]?.physicalLocation;
      return { file: decodeURIComponent(loc?.artifactLocation?.uri ?? ''), line: loc?.region?.startLine ?? 0, cwes: cweNumbers(byId.get(r.ruleId)?.properties?.tags ?? []), rule: r.ruleId };
    });
  }),
  // Flask debug=True is filed by Bandit under CWE-94; it is scored as the debug setting it is.
  bandit: (d) => d.results.map((r) => ({ file: r.filename.replace(/^\.\//, ''), line: r.line_number, cwes: r.test_id === 'B201' ? [489] : [r.issue_cwe?.id].filter(Boolean), rule: r.test_id })),
  njsscan: (d) => ['nodejs', 'templates'].flatMap((section) => Object.entries(d[section] ?? {}).flatMap(([rule, r]) =>
    (r.files ?? []).map((f) => ({ file: f.file_path.replace(/^\.\//, ''), line: [f.match_lines].flat()[0] ?? 0, cwes: cweNumbers(r.metadata?.cwe ?? ''), rule })))),
};
const TOOLS = { sentinel: 'sentinel', semgrep: 'semgrep', codeql: 'codeql', 'codeql-extended': 'codeql', bandit: 'bandit', njsscan: 'njsscan' };

export function selfTest() {
  const entry = { project: 'p', class: 'sqli', locations: [['a.py', 10, 12]] };
  const finding = { project: 'p', file: 'a.py', line: 14, cwes: [89] };
  assert(matches(finding, entry));
  assert(!matches({ ...finding, line: 15 }, entry));
  assert(!matches({ ...finding, cwes: [79] }, entry));
  assert(!matches({ ...finding, project: 'q' }, entry));
  assert.deepStrictEqual(cweNumbers(['external/cwe/cwe-089', 'CWE-79: x']), [89, 79]);
  assert(EXCLUDED.test('tests/a.js') && EXCLUDED.test('bad/payloads/x.js') && !EXCLUDED.test('src/attest/a.js'));
}

function collect(reports, targets) {
  const out = {};
  for (const [tool, parser] of Object.entries(TOOLS)) {
    out[tool] = { findings: [], languages: new Set(), projects: new Set() };
    for (const target of targets) {
      const file = path.join(reports, tool, `${target.name}.json`);
      if (!fs.existsSync(file)) continue;
      out[tool].languages.add(target.language);
      out[tool].projects.add(target.name);
      const seen = new Set();
      for (const f of PARSERS[parser](readJson(file))) {
        const finding = { ...f, cwes: CWE_OVERRIDES[f.rule.split('.').pop()] ?? f.cwes, file: f.file.replace(/\\/g, '/'), project: target.name };
        if (EXCLUDED.test(finding.file) || finding.cwes.some((c) => DEPENDENCY_CWES.includes(c))) continue;
        const key = keyOf(finding);
        if (!seen.has(key)) { seen.add(key); out[tool].findings.push({ ...finding, key }); }
      }
    }
  }
  return out;
}

function main(reports, listUnlabelled) {
  const targets = fs.readFileSync(path.join(DATA, 'targets.txt'), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'))
    .map((l) => { const [name, repo, commit, language, maintained] = l.trim().split(/\s+/); return { name, repo, commit, language, maintained: !!maintained }; }).filter((t) => !LEFT_OUT.has(t.name));
  const truth = load('ground-truth.json');
  // triage.json: additions = real issues the ground truth missed; aliases = more places or CWEs for an existing
  // entry; verdicts = { key: { verdict: 'fp' | 'debatable', why } }. A key is shared by every tool that reports it.
  const triage = load('triage.json', { additions: [], aliases: {}, verdicts: {} });
  const widened = truth.entries.map((e) => {
    const extra = triage.aliases[e.id];
    return extra ? { ...e, locations: [...e.locations, ...(extra.locations ?? [])], cwes: [...(e.cwes ?? []), ...(extra.cwes ?? [])] } : e;
  });
  const entries = [...widened, ...triage.additions].filter((e) => !LEFT_OUT.has(e.project));
  const results = collect(reports, targets);
  const language = Object.fromEntries(targets.map((t) => [t.name, t.language]));

  const label = (f) => {
    if (entries.some((e) => matches(f, e))) return 'tp';
    if (truth.neutral.some((e) => matches(f, e)) || f.cwes.some((c) => NEUTRAL_CWES.includes(c))) return 'debatable';
    return triage.verdicts[f.key]?.verdict ?? 'unlabelled';
  };

  if (listUnlabelled) {
    const open = new Map();
    for (const [tool, r] of Object.entries(results)) for (const f of r.findings) {
      if (label(f) !== 'unlabelled') continue;
      const row = open.get(f.key) ?? { key: f.key, tools: [], rules: [] };
      row.tools.push(tool); row.rules.push(f.rule.split('.').pop());
      open.set(f.key, row);
    }
    for (const row of [...open.values()].sort((a, b) => a.key.localeCompare(b.key))) console.log(`${row.key}\t${row.tools.join('+')}\t${[...new Set(row.rules)].join(' ')}`);
    console.log(`unlabelled: ${open.size}`);
    return;
  }

  const pct = (a, b) => b ? `${Math.round((100 * a) / b)}% (${a}/${b})` : 'n/a';
  const score = (tool, filter) => {
    const r = results[tool];
    const inScope = (p) => r.projects.has(p) && filter(p);
    const findings = r.findings.filter((f) => inScope(f.project));
    const labels = findings.map(label);
    const count = (l) => labels.filter((x) => x === l).length;
    const hit = (list) => list.filter((e) => inScope(e.project) && findings.some((f) => matches(f, e)));
    const all = (list) => list.filter((e) => inScope(e.project)).length;
    const tp = count('tp'); const fp = count('fp');
    const recall = hit(entries).length / (all(entries) || 1); const precision = tp / (tp + fp || 1);
    return `| ${tool} | ${pct(hit(truth.entries).length, all(truth.entries))} | ${pct(hit(entries).length, all(entries))} | ${pct(tp, tp + fp)} | ${fp} | ${count('debatable')} | ${tp + recall ? Math.round((200 * precision * recall) / (precision + recall || 1)) : 0} |${count('unlabelled') ? ` UNLABELLED ${count('unlabelled')}` : ''}`;
  };
  const table = (title, filter, tools) => {
    console.log(`\n### ${title}\n\n| Tool | Recall, pre-registered | Recall, with additions | Precision | False positives | Debatable | F1 |\n|---|---|---|---|---|---|---|`);
    for (const tool of tools) console.log(score(tool, filter));
  };
  const maintained = new Set(targets.filter((t) => t.maintained).map((t) => t.name));
  const counts = (lang) => `${targets.filter((t) => t.language === lang && !t.maintained).length} vulnerable apps, ${targets.filter((t) => t.language === lang && t.maintained).length} maintained`;
  table(`JavaScript / TypeScript (${counts('javascript')})`, (p) => language[p] === 'javascript', ['sentinel', 'semgrep', 'codeql', 'codeql-extended', 'njsscan']);
  table(`Python (${counts('python')})`, (p) => language[p] === 'python', ['sentinel', 'semgrep', 'codeql', 'codeql-extended', 'bandit']);
  table('Both languages', () => true, ['sentinel', 'semgrep', 'codeql', 'codeql-extended']);

  console.log('\n### Recall on entries located in .js, .ts or .py files\n\n| Tool | JavaScript / TypeScript | Python |\n|---|---|---|');
  const inSource = entries.filter((e) => e.locations.some((l) => /\.(js|ts|py)$/.test(l[0])));
  for (const [tool, r] of Object.entries(results)) console.log(`| ${tool} | ${['javascript', 'python'].map((lang) => {
    const mine = inSource.filter((e) => language[e.project] === lang && r.projects.has(e.project));
    return pct(mine.filter((e) => r.findings.some((f) => matches(f, e))).length, mine.length);
  }).join(' | ')} |`);

  console.log(`\n### False alarms on fixed or maintained code (${[...maintained].join(', ')}, any good/ folder and clean seeds)\n\n| Tool | False positives |\n|---|---|`);
  const fixed = (f) => maintained.has(f.project) || f.file.startsWith('good/') || f.file.startsWith('sast/seeds/clean-');
  for (const [tool, r] of Object.entries(results)) console.log(`| ${tool} | ${r.findings.filter((f) => fixed(f) && label(f) === 'fp').length} |`);

  console.log('\n### Recall per project (with additions)\n');
  const names = Object.keys(results);
  console.log(`| Project | Entries | ${names.join(' | ')} |\n|---|---|${names.map(() => '---|').join('')}`);
  for (const t of targets) {
    const mine = entries.filter((e) => e.project === t.name);
    console.log(`| ${t.name} | ${mine.length} | ${names.map((n) => results[n].projects.has(t.name) ? mine.filter((e) => results[n].findings.some((f) => matches(f, e))).length : '-').join(' | ')} |`);
  }

  console.log('\n### Recall per class (with additions)\n');
  console.log(`| Class | Entries | ${names.join(' | ')} |\n|---|---|${names.map(() => '---|').join('')}`);
  for (const cls of Object.keys(CLASS_CWES)) {
    const mine = entries.filter((e) => e.class === cls);
    if (mine.length) console.log(`| ${cls} | ${mine.length} | ${names.map((n) => mine.filter((e) => results[n].findings.some((f) => matches(f, e))).length).join(' | ')} |`);
  }

  console.log('\n### Sentinel misses\n');
  for (const e of entries.filter((e) => !results.sentinel.findings.some((f) => matches(f, e)))) {
    const others = names.filter((n) => n !== 'sentinel' && results[n].findings.some((f) => matches(f, e)));
    console.log(`- ${e.class} | ${e.id} | ${e.locations[0][0]} | ${e.note} | found by: ${others.join(', ') || 'none'}`);
  }
}

const args = process.argv.slice(2);
selfTest();
if (args[0] !== '--self-test') main(args[0], args.includes('--unlabelled'));
