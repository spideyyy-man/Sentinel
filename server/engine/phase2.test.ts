import assert from 'node:assert/strict';
import test from 'node:test';
import type { IngestedFile, IngestionResult } from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';
import { correlateFindings } from './layer5Correlator';
import { runScanPipeline } from './scanOrchestrator';
import { getRulePerspectives } from './threatMappingRegistry';

function makeFile(path: string, content: string): IngestedFile {
  return {
    path,
    content,
    size: Buffer.byteLength(content, 'utf8'),
  };
}

function makeIngestion(name: string, files: IngestedFile[]): IngestionResult {
  return {
    projectName: name,
    sourceType: 'folder',
    sourceLabel: name,
    files,
    skippedFiles: 0,
    skippedReasons: [],
    totalFilesSeen: files.length,
    totalBytes: files.reduce((sum, f) => sum + f.size, 0),
  };
}

async function scanFiles(name: string, files: IngestedFile[], mode: 'frontend' | 'backend' | 'fullstack' = 'fullstack') {
  return runScanPipeline(makeIngestion(name, files), mode, {
    fastMode: true,
    osvOptions: { allowOfflineFallback: false },
  });
}

// ── A. NoSQL Injection Detection ─────────────────────────────────────────────
test('Phase 2A: NoSQL injection detects raw req.body, unvalidated filter props, and $where while ignoring safe scalar queries & Array.find', async () => {
  const vulnerable = makeFile(
    'server/routes/mongo.ts',
    `import mongoose from 'mongoose';
import express from 'express';
const router = express.Router();
const User = mongoose.model('User');

router.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json({ ok: Boolean(user) });
});

router.post('/search', async (req, res) => {
  const results = await User.find(req.body);
  res.json(results);
});

router.get('/advanced', async (req, res) => {
  const filter = req.query.expr;
  const rows = await User.find({ $where: \`this.name == '\${filter}'\` });
  res.json(rows);
});
`,
  );

  const safe = makeFile(
    'server/routes/mongoSafe.ts',
    `import mongoose from 'mongoose';
import express from 'express';
const router = express.Router();
const User = mongoose.model('User');

router.post('/safe-login', async (req, res) => {
  if (typeof req.body.username !== 'string') return res.status(400).end();
  const user = await User.findOne({ username: String(req.body.username), active: true });
  const list = [{ id: 1 }, { id: 2 }];
  const found = list.find((item) => item.id === 1);
  res.json({ user, found });
});

router.get('/const-query', async (_req, res) => {
  const activeUsers = await User.find({ active: true });
  res.json(activeUsers);
});
`,
  );

  const vulnRes = await scanFiles('nosql-vuln', [vulnerable], 'backend');
  const nosqlFindings = vulnRes.findings.filter((f) => f.cweId === 'CWE-943');
  assert.ok(nosqlFindings.length >= 3, `Expected >=3 NoSQL findings, got ${nosqlFindings.length}`);
  assert.ok(nosqlFindings.every((f) => f.verificationStatus === 'Strong Evidence'));

  const safeRes = await scanFiles('nosql-safe', [safe], 'backend');
  const safeNosql = safeRes.findings.filter((f) => f.cweId === 'CWE-943');
  assert.equal(safeNosql.length, 0, `Expected 0 NoSQL false positives on safe code, got ${safeNosql.map((f) => f.title).join(', ')}`);
});

// ── B. Unsafe Deserialization & Dynamic Code Execution ───────────────────────
test('Phase 2B: Dynamic code execution & unsafe deserialization detect eval/Function/vm/unserialize/yaml while ignoring JSON.parse & safe YAML', async () => {
  const vulnFile = makeFile(
    'server/services/evalDeser.ts',
    `import vm from 'node:vm';
import yaml from 'js-yaml';
import serialize from 'node-serialize';
import express from 'express';

const router = express.Router();

router.post('/calc', (req, res) => {
  const out = eval(req.body.formula);
  const fn = new Function('x', req.body.body);
  const sandboxed = vm.runInNewContext(req.body.script, {});
  const loaded = require(req.body.plugin);
  res.json({ out, fn: fn(1), sandboxed, loaded });
});

router.post('/import', (req, res) => {
  const profile = serialize.unserialize(req.body.payload);
  const doc = yaml.unsafeLoad(req.body.yaml);
  const maybeYaml = yaml.load(req.body.rawYaml);
  res.json({ profile, doc, maybeYaml });
});

export function unknownDynamicEval(expr: string) {
  return eval(expr);
}
`,
  );

  const safeFile = makeFile(
    'server/services/safeParse.ts',
    `import yaml from 'js-yaml';
import path from 'node:path';

export function parseSafe(rawJson: string, rawYaml: string) {
  const parsed = JSON.parse(rawJson);
  const config = yaml.load(rawYaml, { schema: yaml.JSON_SCHEMA });
  const constantEval = eval('1 + 1');
  const joined = path.join('a', 'b');
  return { parsed, config, constantEval, joined };
}
`,
  );

  const vulnRes = await scanFiles('deser-vuln', [vulnFile], 'backend');
  const cwe95 = vulnRes.findings.filter((f) => f.cweId === 'CWE-95');
  const cwe502 = vulnRes.findings.filter((f) => f.cweId === 'CWE-502');
  assert.ok(cwe95.length >= 4, `Expected >=4 dynamic exec findings (eval, Function, vm, require, unknown), got ${cwe95.length}`);
  assert.ok(cwe502.length >= 3, `Expected >=3 unsafe deserialization findings, got ${cwe502.length}`);

  // Unknown dynamic eval without traced untrusted source must be Needs Review (not Confirmed)
  const unknownEvalFinding = cwe95.find((f) => f.primaryLine >= 22);
  assert.ok(unknownEvalFinding, 'Expected unknownDynamicEval to be flagged');
  assert.equal(unknownEvalFinding!.verificationStatus, 'Needs Review');

  const safeRes = await scanFiles('deser-safe', [safeFile], 'backend');
  assert.equal(safeRes.findings.filter((f) => f.cweId === 'CWE-95' || f.cweId === 'CWE-502').length, 0);
});

// ── C. CSRF Protection Analysis ──────────────────────────────────────────────
test('Phase 2C: CSRF analysis detects unprotected cookie-auth routes, state-changing GET, and late middleware while ignoring Bearer-only APIs and protected apps', async () => {
  const vulnCookieApp = makeFile(
    'server/app.ts',
    `import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
const app = express();
app.use(helmet());
app.use(session({ secret: process.env.SESSION_SECRET! }));

app.post('/api/transfer', (req, res) => {
  transfer(req.session.userId, req.body.to);
  res.json({ transferred: true });
});

app.get('/api/delete-account', async (req, res) => {
  await db.query('DELETE FROM users WHERE id = $1', [req.session.userId]);
  res.json({ deleted: true });
});
`,
  );

  const lateCsrfApp = makeFile(
    'server/lateCsrf.ts',
    `import express from 'express';
import session from 'express-session';
import csurf from 'csurf';
import helmet from 'helmet';
const app = express();
app.use(helmet());
app.use(session({ secret: process.env.SESSION_SECRET! }));

app.post('/api/early-mutation', (req, res) => {
  res.json({ ok: true });
});

app.use(csurf());
`,
  );

  const bearerOnlyApi = makeFile(
    'server/bearerApi.ts',
    `import express from 'express';
import helmet from 'helmet';
const app = express();
app.use(helmet());

app.use((req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) return res.status(401).end();
  next();
});

app.post('/api/orders', (req, res) => {
  res.json({ ok: true });
});
`,
  );

  const protectedCookieApp = makeFile(
    'server/protectedApp.ts',
    `import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import { doubleCsrf } from 'csrf-csrf';
const app = express();
app.use(helmet());
app.use(session({ secret: process.env.SESSION_SECRET! }));
const { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET! });
app.use(doubleCsrfProtection);

app.post('/api/transfer', (req, res) => {
  res.json({ ok: true });
});
`,
  );

  const vulnRes = await scanFiles('csrf-vuln', [vulnCookieApp], 'backend');
  const csrfVulns = vulnRes.findings.filter((f) => f.cweId === 'CWE-352');
  assert.ok(csrfVulns.length >= 2, `Expected missing CSRF + state-changing GET findings, got ${csrfVulns.length}`);
  assert.ok(csrfVulns.some((f) => f.title.includes('Missing CSRF')));
  assert.ok(csrfVulns.some((f) => f.title.includes('GET Route')));

  const lateRes = await scanFiles('csrf-late', [lateCsrfApp], 'backend');
  assert.ok(lateRes.findings.some((f) => f.cweId === 'CWE-352' && f.title.includes('After State-Changing Route')));

  const bearerRes = await scanFiles('csrf-bearer', [bearerOnlyApi], 'backend');
  assert.equal(bearerRes.findings.filter((f) => f.cweId === 'CWE-352').length, 0, 'Bearer-only API must not false-positive on CSRF');

  const protRes = await scanFiles('csrf-protected', [protectedCookieApp], 'backend');
  assert.equal(protRes.findings.filter((f) => f.cweId === 'CWE-352').length, 0, 'Globally CSRF-protected app must have 0 CSRF findings');
});

// ── D. Security Header Analysis ──────────────────────────────────────────────
test('Phase 2D: Security headers detect missing Express middleware (Needs Review), disabled Helmet controls (Confirmed), weak CSP (Confirmed), and allow clean Helmet/custom setups', async () => {
  const missingHeadersApp = makeFile(
    'server/noHeaders.ts',
    `import express from 'express';
const app = express();
app.get('/health', (_req, res) => res.json({ ok: true }));
`,
  );

  const disabledHelmetApp = makeFile(
    'server/weakHelmet.ts',
    `import express from 'express';
import helmet from 'helmet';
const app = express();
app.use(helmet({ contentSecurityPolicy: false, frameguard: false }));
app.use((_req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src *; script-src 'unsafe-inline' 'unsafe-eval'");
  res.setHeader('X-Frame-Options', 'ALLOWALL');
  next();
});
`,
  );

  const cleanHelmetApp = makeFile(
    'server/cleanHelmet.ts',
    `import express from 'express';
import helmet from 'helmet';
const app = express();
app.use(helmet());
app.get('/health', (_req, res) => res.json({ ok: true }));
`,
  );

  const missRes = await scanFiles('headers-missing', [missingHeadersApp], 'backend');
  const missFinding = missRes.findings.find((f) => f.title.includes('Missing Express Security Header Middleware'));
  assert.ok(missFinding, 'Expected missing security header middleware finding');
  assert.equal(missFinding!.verificationStatus, 'Needs Review', 'Missing headers must be Needs Review due to potential reverse-proxy/CDN headers');
  assert.match(missFinding!.verificationRationale, /reverse proxies|CDN/i);

  const weakRes = await scanFiles('headers-weak', [disabledHelmetApp], 'backend');
  const disabledFinding = weakRes.findings.find((f) => f.title.includes('Explicitly Disabled'));
  const weakCspFinding = weakRes.findings.find((f) => f.title.includes('Content-Security-Policy'));
  const weakFrameFinding = weakRes.findings.find((f) => f.title.includes('X-Frame-Options'));
  assert.ok(disabledFinding && disabledFinding.verificationStatus === 'Confirmed');
  assert.ok(weakCspFinding && weakCspFinding.verificationStatus === 'Confirmed');
  assert.ok(weakFrameFinding && weakFrameFinding.verificationStatus === 'Confirmed');

  const cleanRes = await scanFiles('headers-clean', [cleanHelmetApp], 'backend');
  assert.equal(cleanRes.findings.filter((f) => f.cweId === 'CWE-693' || f.cweId === 'CWE-1021').length, 0);
});

// ── E. DOM-Based XSS Detection ───────────────────────────────────────────────
test('Phase 2E: DOM XSS detects location/postMessage/API sources into DOM sinks while allowing DOMPurify, constant HTML, textContent, and normal React JSX', async () => {
  const vulnClient = makeFile(
    'src/components/SearchResults.tsx',
    `import React, { useEffect } from 'react';

export function SearchResults() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('q') || '';
    const box = document.getElementById('results');
    if (box) box.innerHTML = q;

    window.addEventListener('message', (event) => {
      const msg = event.data;
      document.getElementById('feed')?.insertAdjacentHTML('beforeend', msg);
    });
  }, []);

  const hashHtml = window.location.hash.slice(1);
  return <div dangerouslySetInnerHTML={{ __html: hashHtml }} />;
}
`,
  );

  const safeClient = makeFile(
    'src/components/SafeResults.tsx',
    `import React, { useEffect } from 'react';
import DOMPurify from 'dompurify';

export function SafeResults() {
  const params = new URLSearchParams(window.location.search);
  const q = params.get('q') || '';
  const sanitized = DOMPurify.sanitize(q);

  useEffect(() => {
    const box = document.getElementById('results');
    if (box) {
      box.textContent = q;
      box.innerHTML = DOMPurify.sanitize(q);
      box.outerHTML = '<span>Static constant</span>';
    }
  }, [q]);

  return (
    <div>
      <p>{q}</p>
      <div dangerouslySetInnerHTML={{ __html: sanitized }} />
      <div dangerouslySetInnerHTML={{ __html: '<strong>Static Developer HTML</strong>' }} />
    </div>
  );
}
`,
  );

  const vulnRes = await scanFiles('dom-xss-vuln', [vulnClient], 'frontend');
  const xssFindings = vulnRes.findings.filter((f) => f.cweId === 'CWE-79');
  assert.equal(xssFindings.length, 3, `Expected 3 correlated DOM XSS findings (innerHTML, insertAdjacentHTML, dangerouslySetInnerHTML), got ${xssFindings.length}`);
  assert.ok(xssFindings.every((f) => f.verificationStatus === 'Strong Evidence'));
  assert.ok(xssFindings.every((f) => f.taintPath && f.taintPath.length >= 2));

  const safeRes = await scanFiles('dom-xss-safe', [safeClient], 'frontend');
  assert.equal(safeRes.findings.filter((f) => f.cweId === 'CWE-79').length, 0, 'Safe DOMPurify / JSX / constant HTML must produce 0 XSS findings');
});

// ── F. Bounded Inter-Procedural Taint Analysis Engine ────────────────────────
test('Phase 2F: Inter-procedural taint tracks assignments, field-sensitive objects, destructuring, cross-file calls, return values, and context-sensitive sanitizers', async () => {
  const serviceFile = makeFile(
    'server/services/userService.ts',
    `export function normalizeId(raw: string) {
  let clean = raw;
  clean = clean.trim();
  return clean;
}

export async function runUnsafeUpdate(db: any, payload: { userId: string; role: string }) {
  // Clean sibling property MUST NOT trigger SQLi
  await db.query(\`SELECT * FROM roles WHERE name = '\${payload.role}'\`);
  // Tainted property MUST trigger SQLi with cross-file taint path
  await db.query(\`SELECT * FROM users WHERE id = '\${payload.userId}'\`);
}

export function recursiveSafe(x: string, depth: number): string {
  if (depth <= 0) return x;
  return recursiveSafe(x, depth - 1);
}
`,
  );

  const routeFile = makeFile(
    'server/routes/users.ts',
    `import express from 'express';
import { exec } from 'node:child_process';
import DOMPurify from 'dompurify';
import { normalizeId, runUnsafeUpdate, recursiveSafe } from '../services/userService';

const router = express.Router();

router.post('/update', async (req, res) => {
  // Assignment + alias + function return value
  let rawId = 'initial';
  rawId = req.body.userId;
  const processedId = normalizeId(rawId);

  // Field-sensitive object propagation across module boundary
  const payload = { userId: processedId, role: 'viewer' };
  await runUnsafeUpdate(req.app.locals.db, payload);

  // Reassignment to clean constant clears taint
  let cleared = req.body.note;
  cleared = 'constant_safe_value';
  await req.app.locals.db.query(\`SELECT * FROM notes WHERE body = '\${cleared}'\`);

  // Context-sensitive sanitizer: DOMPurify ONLY sanitizes HTML, NOT SQL or shell!
  const htmlClean = DOMPurify.sanitize(req.body.cmd);
  exec(\`echo \${htmlClean}\`);

  // Context-sensitive sanitizer: encodeURIComponent does NOT sanitize SQL!
  const encoded = encodeURIComponent(req.body.tag);
  await req.app.locals.db.query(\`SELECT * FROM tags WHERE slug = '\${encoded}'\`);

  // Dynamic dispatch must not crash or fabricate a flow
  const handlers: Record<string, (v: string) => void> = {};
  handlers[req.body.action]?.(req.body.userId);

  // Recursion must terminate cleanly
  const looped = recursiveSafe(req.body.userId, 5);
  res.json({ ok: Boolean(looped) });
});
`,
  );

  const res = await scanFiles('taint-interproc', [serviceFile, routeFile], 'backend');
  const sqli = res.findings.filter((f) => f.cweId === 'CWE-89');
  const cmdi = res.findings.filter((f) => f.cweId === 'CWE-78');

  // Expect exactly 2 SQLi: (1) cross-file payload.userId in userService.ts, (2) encodeURIComponent(req.body.tag) in users.ts
  // Must NOT flag payload.role or cleared='constant_safe_value'!
  assert.equal(sqli.length, 2, `Expected exactly 2 SQLi findings, got ${sqli.length}: ${sqli.map((f) => `${f.primaryFile}:${f.primaryLine}`).join(', ')}`);

  const crossFileSqli = sqli.find((f) => f.primaryFile === 'server/services/userService.ts');
  assert.ok(crossFileSqli, 'Expected cross-file SQLi inside userService.ts');
  assert.equal(crossFileSqli!.primaryLine, 11, 'SQLi should be on payload.userId line 11, NOT clean payload.role line 9');
  assert.ok(crossFileSqli!.taintPath && crossFileSqli!.taintPath.length >= 4, 'Expected multi-step cross-file taint path');
  assert.ok(
    crossFileSqli!.taintPath!.some((s) => s.file === 'server/routes/users.ts') &&
      crossFileSqli!.taintPath!.some((s) => s.file === 'server/services/userService.ts'),
    'Cross-file taintPath must span both caller and callee files',
  );

  // DOMPurify must NOT suppress command injection
  assert.equal(cmdi.length, 1, 'DOMPurify.sanitize must NOT suppress OS Command Injection');
});

// ── G. Fixed Variable-Specific Path Traversal Analysis ───────────────────────
test('Phase 2G: Path traversal tracks variable-specific containment, rejects naive prefix checks without path.sep, handles nested assignments & multiple sinks', async () => {
  const pathFile = makeFile(
    'server/routes/files.ts',
    `import fs from 'node:fs';
import path from 'node:path';
import express from 'express';

const router = express.Router();
const UPLOAD_DIR = '/srv/uploads';

// 1. Safe separator-terminated containment + unrelated UNSAFE sink in the SAME function!
router.get('/mixed', (req, res) => {
  const safePath = path.resolve(UPLOAD_DIR, String(req.query.safe));
  if (!safePath.startsWith(UPLOAD_DIR + path.sep)) return res.status(403).end();
  const safeData = fs.readFileSync(safePath, 'utf8');

  const unsafePath = path.resolve(UPLOAD_DIR, String(req.query.other));
  const leaked = fs.readFileSync(unsafePath, 'utf8');
  res.json({ safeData, leaked });
});

// 2. Weak prefix check WITHOUT trailing path.sep (sibling directory bypass: /srv/uploads_secret)
router.get('/weak-prefix', (req, res) => {
  const target = path.resolve(UPLOAD_DIR, String(req.query.file));
  if (!target.startsWith(UPLOAD_DIR)) return res.status(403).end();
  res.send(fs.readFileSync(target, 'utf8'));
});

// 3. Valid path.relative containment check -> MUST BE SAFE
router.get('/relative-safe', (req, res) => {
  const resolved = path.resolve(UPLOAD_DIR, String(req.query.file));
  const rel = path.relative(UPLOAD_DIR, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.status(403).end();
  res.send(fs.readFileSync(resolved, 'utf8'));
});

// 4. Nested assignments & multiple independent sinks on adjacent lines
router.get('/nested-multi', (req, res) => {
  let name = req.query.doc;
  name = path.join(UPLOAD_DIR, String(name));
  const finalTarget = name;
  const a = fs.readFileSync(finalTarget, 'utf8');
  const b = fs.readFileSync(path.join(UPLOAD_DIR, String(req.query.second)), 'utf8');
  res.json({ a, b });
});

// 5. path.basename() alone without canonical resolve + boundary -> Needs Review (not blindly safe)
router.get('/basename-only', (req, res) => {
  const base = path.basename(String(req.query.img));
  res.send(fs.readFileSync(path.join(UPLOAD_DIR, base), 'utf8'));
});
`,
  );

  const res = await scanFiles('path-traversal-suite', [pathFile], 'backend');
  const ptFindings = res.findings.filter((f) => f.cweId === 'CWE-22');
  const lines = ptFindings.map((f) => f.primaryLine).sort((a, b) => a - b);

  // Safe lines 12 (safePath) and 31 (relative-safe) MUST NOT be flagged
  assert.ok(!lines.includes(12), 'Valid startsWith(UPLOAD_DIR + path.sep) must NOT be flagged');
  assert.ok(!lines.includes(31), 'Valid path.relative guard must NOT be flagged');

  // Line 15 (unsafePath in same function as safePath) MUST be flagged!
  assert.ok(lines.includes(15), `Unrelated safePath boundary check MUST NOT suppress unsafePath at line 15 (got lines: ${lines.join(',')})`);

  // Line 23 (weak startsWith without path.sep) MUST be flagged with sibling bypass explanation!
  const weakFinding = ptFindings.find((f) => f.primaryLine === 23);
  assert.ok(weakFinding, 'Weak startsWith(UPLOAD_DIR) without path.sep MUST be flagged');
  assert.match(weakFinding!.description, /sibling-directory|separator/i);

  // Adjacent lines 39 & 40 MUST BOTH be flagged (NOT collapsed by line/2 bucketing!)
  assert.ok(lines.includes(39) && lines.includes(40), `Both adjacent sinks at lines 39 and 40 must be preserved (got lines: ${lines.join(',')})`);

  // Line 47 (basename-only) must be Needs Review
  const baseFinding = ptFindings.find((f) => f.primaryLine === 47);
  assert.ok(baseFinding, `path.basename() without canonical confinement should emit Needs Review (got lines: ${lines.join(',')})`);
  assert.equal(baseFinding!.verificationStatus, 'Needs Review');
});

// ── H. Correlation & Deduplication Semantics ─────────────────────────────────
test('Phase 2H: Correlator merges duplicate cross-engine sinks, never merges adjacent-line distinct findings, preserves multi-CVE packages and stable IDs', () => {
  const f = makeFile('server/app.ts', 'line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\nline11\nline12\n');

  const mkRaw = (overrides: Partial<RawDetection>): RawDetection => ({
    ruleId: 'TEST',
    vulnFamily: 'sql-injection',
    title: 'Test',
    description: 'Desc',
    vulnerabilityCategory: 'Injection',
    cweId: 'CWE-89',
    severity: 'High',
    confidence: 'Medium',
    verificationStatus: 'Needs Review',
    verificationRationale: 'Rationale',
    engine: 'Engine A',
    file: 'server/app.ts',
    line: 10,
    evidence: buildCodeEvidence(f, overrides.line ?? 10, overrides.engine ?? 'Engine A'),
    perspectives: getRulePerspectives('BE-SQL-INJECTION'),
    userFriendlyExplanation: 'u',
    technicalExplanation: 't',
    attackScenario: 'a',
    potentialImpact: 'p',
    recommendedRemediation: 'r',
    verificationMethod: 'v',
    references: [{ standard: 'CWE', id: 'CWE-89', label: 'SQLi' }],
    affectedComponents: ['API'],
    ...overrides,
  });

  const raw: RawDetection[] = [
    // Duplicate cross-engine detection for the EXACT same sink (line 10, same sinkKey)
    mkRaw({ engine: 'Layer 2 AST', line: 10, sinkKey: 'sql:query:line:10', verificationStatus: 'Needs Review', severity: 'High' }),
    mkRaw({
      engine: 'Layer 3 Taint',
      line: 10,
      sinkKey: 'sql:query:line:10',
      verificationStatus: 'Strong Evidence',
      severity: 'Critical',
      confidence: 'High',
      taintPath: [
        { role: 'source', label: 'req.body.id', file: 'server/app.ts', line: 8, snippet: 'req.body.id' },
        { role: 'sink', label: 'db.query', file: 'server/app.ts', line: 10, snippet: 'db.query(...)' },
      ],
    }),
    // Distinct vulnerability on ADJACENT line 11 (previously wrongly merged by Math.floor(10/2) === Math.floor(11/2)!)
    mkRaw({ engine: 'Layer 3 Taint', line: 11, sinkKey: 'sql:query:line:11', severity: 'Critical' }),
    // Distinct vulnerability family on the EXACT SAME line 11
    mkRaw({ engine: 'Layer 2 AST', line: 11, vulnFamily: 'excessive-api-data', sinkKey: 'select-star:line:11', cweId: 'CWE-213', severity: 'Medium' }),
    // Multiple CVEs on the same package in package-lock.json on the same line
    mkRaw({
      file: 'package-lock.json',
      line: 5,
      vulnFamily: 'vulnerable-dep-lodash-4.17.15-GHSA-1',
      sinkKey: 'osv:lodash@4.17.15:GHSA-1',
      cweId: 'CWE-1395',
      perspectives: getRulePerspectives('OSV-VULN'),
    }),
    mkRaw({
      file: 'package-lock.json',
      line: 5,
      vulnFamily: 'vulnerable-dep-lodash-4.17.15-GHSA-2',
      sinkKey: 'osv:lodash@4.17.15:GHSA-2',
      cweId: 'CWE-1395',
      perspectives: getRulePerspectives('OSV-VULN'),
    }),
  ];

  const correlatedA = correlateFindings(raw);
  const correlatedB = correlateFindings([...raw].reverse());

  // 6 raw -> 5 unique (only the two line-10 duplicates merge!)
  assert.equal(correlatedA.length, 5, `Expected 5 unique findings, got ${correlatedA.length}`);

  // Merged line-10 finding retains both engines, both evidence items, Critical severity, Strong Evidence, and taintPath
  const line10 = correlatedA.find((x) => x.primaryFile === 'server/app.ts' && x.primaryLine === 10);
  assert.ok(line10);
  assert.equal(line10!.detectionMethods.length, 2);
  assert.equal(line10!.evidence.length, 2);
  assert.equal(line10!.severity, 'Critical');
  assert.equal(line10!.verificationStatus, 'Strong Evidence');
  assert.equal(line10!.taintPath?.length, 2);

  // Adjacent line 11 SQLi and same-line CWE-213 remain distinct
  assert.ok(correlatedA.some((x) => x.primaryLine === 11 && x.cweId === 'CWE-89'));
  assert.ok(correlatedA.some((x) => x.primaryLine === 11 && x.cweId === 'CWE-213'));

  // Both OSV CVEs on the same package remain distinct
  assert.equal(correlatedA.filter((x) => x.primaryFile === 'package-lock.json').length, 2);

  // Deterministic IDs regardless of input ordering
  assert.deepEqual(
    correlatedA.map((x) => ({ id: x.id, fp: x.fingerprint })),
    correlatedB.map((x) => ({ id: x.id, fp: x.fingerprint })),
  );
});

// ── I. Threat Taxonomy Mapping Accuracy ──────────────────────────────────────
test('Phase 2I: Threat mapping separates DB creds from Supply Chain/Financial Fraud, Stripe keys map to BT-01/SC-05, and XSS/SSRF/OSV map accurately', async () => {
  const dbCredsFile = makeFile(
    'server/db.ts',
    `export const DATABASE_URL = "postgres://admin:SuperSecretPass123@db.internal:5432/prod";
export const JWT_SECRET = "hardcoded_jwt_signing_secret_987654321";
`,
  );

  const stripeFile = makeFile(
    'server/billing.ts',
    `export const STRIPE_KEY = "sk_live_51TestSecretKeyValue1234567890";
`,
  );

  const dbRes = await scanFiles('taxonomy-db', [dbCredsFile], 'backend');
  const dbFinding = dbRes.findings.find((f) => f.title.includes('Database Connection String'));
  assert.ok(dbFinding, 'Expected DB connection string finding');
  const dbPersp = dbFinding!.perspectives;
  assert.ok(dbPersp.some((p) => p.perspective === 'infrastructure' && p.categoryCode === 'IT-01'));
  assert.ok(dbPersp.some((p) => p.perspective === 'data' && p.categoryCode === 'DT-01'));
  assert.ok(dbPersp.some((p) => p.perspective === 'business' && p.categoryCode === 'BT-06'));
  assert.ok(!dbPersp.some((p) => p.perspective === 'supply_chain'), 'Internal DB credentials MUST NOT map to Supply Chain');
  assert.ok(!dbPersp.some((p) => p.categoryCode === 'BT-01'), 'Internal DB credentials MUST NOT map to Financial Loss (BT-01)');

  const jwtFinding = dbRes.findings.find((f) => f.title.includes('JWT'));
  assert.ok(jwtFinding);
  assert.ok(!jwtFinding!.perspectives.some((p) => p.perspective === 'supply_chain'), 'JWT secret MUST NOT map to Supply Chain');
  assert.ok(!jwtFinding!.perspectives.some((p) => p.categoryCode === 'BT-01'), 'JWT secret MUST NOT map to Financial Loss');

  const stripeRes = await scanFiles('taxonomy-stripe', [stripeFile], 'backend');
  const stripeFinding = stripeRes.findings.find((f) => f.title.includes('Stripe'));
  assert.ok(stripeFinding);
  assert.ok(stripeFinding!.perspectives.some((p) => p.perspective === 'business' && p.categoryCode === 'BT-01'));
  assert.ok(stripeFinding!.perspectives.some((p) => p.perspective === 'supply_chain' && p.categoryCode === 'SC-05'));

  // Verify registry mappings for XSS, SSRF, OSV, and role-only sensitive field
  const xssMap = getRulePerspectives('FE-DOM-XSS');
  assert.ok(xssMap.some((p) => p.perspective === 'user' && p.categoryCode === 'UT-07'));
  assert.ok(!xssMap.some((p) => p.perspective === 'supply_chain'));

  const ssrfMap = getRulePerspectives('TAINT-SSRF');
  assert.ok(ssrfMap.some((p) => p.perspective === 'hacker' && p.categoryCode === 'HT-06'));
  assert.ok(ssrfMap.some((p) => p.perspective === 'infrastructure' && p.categoryCode === 'IT-04'));
  assert.ok(!ssrfMap.some((p) => p.perspective === 'supply_chain'));

  const roleOnlyMap = getRulePerspectives('FS-CLIENT-TRUSTED-SENSITIVE-FIELDS', {
    isPaymentOrFinancial: false,
    isAuthOrPrivilege: true,
  });
  assert.ok(roleOnlyMap.some((p) => p.categoryCode === 'BT-07'));
  assert.ok(!roleOnlyMap.some((p) => p.categoryCode === 'BT-01'));
});

// ── J. Proxy Headers, CommonJS Cross-File Taint, Malformed JS & Performance ──
test('Phase 2J: Proxy config headers, CommonJS cross-file taint, API->DOM XSS, malformed syntax resilience, and 60-file performance bound', async () => {
  // 1. Reverse proxy nginx.conf providing core security headers prevents BE-SEC-HEADERS-MISSING false positive
  const appFile = makeFile(
    'server/index.ts',
    `import express from 'express';
const app = express();
app.get('/ping', (_req, res) => res.json({ pong: true }));
`,
  );
  const nginxSafe = makeFile(
    'nginx.conf',
    `add_header Content-Security-Policy "default-src 'self'; script-src 'self'";
add_header X-Content-Type-Options "nosniff";
add_header X-Frame-Options "DENY";
`,
  );
  const proxyRes = await scanFiles('proxy-headers-safe', [appFile, nginxSafe], 'backend');
  assert.equal(
    proxyRes.findings.filter((f) => f.cweId === 'CWE-693' || f.cweId === 'CWE-1021').length,
    0,
    'Strict nginx.conf security headers should satisfy Express header check without false positives',
  );

  // 2. CommonJS cross-file taint + destructuring + API response -> document.write DOM XSS
  const cjsHelper = makeFile(
    'server/helpers/queryHelper.js',
    `function runRaw(db, { userId, role }) {
  db.query(\`SELECT * FROM audit WHERE role = '\${role}'\`);
  db.query(\`SELECT * FROM accounts WHERE id = '\${userId}'\`);
}
module.exports = { runRaw };
`,
  );
  const cjsRoute = makeFile(
    'server/routes/cjsRoute.js',
    `const express = require('express');
const { runRaw } = require('../helpers/queryHelper');
const router = express.Router();
router.post('/account', (req, res) => {
  const payload = { userId: req.body.accountId, role: 'member' };
  runRaw(req.app.locals.db, payload);
  res.json({ ok: true });
});
`,
  );
  const apiDomFile = makeFile(
    'src/components/ApiBanner.tsx',
    `export async function loadBanner() {
  const res = await fetch('/api/banner');
  const html = await res.text();
  document.write(html);
}
`,
  );
  const brokenFile = makeFile('src/broken.ts', 'export function bad( { const x = ;;; {{{');

  const combinedRes = await scanFiles('cjs-dom-broken', [cjsHelper, cjsRoute, apiDomFile, brokenFile], 'fullstack');
  const cjsSqli = combinedRes.findings.filter((f) => f.cweId === 'CWE-89');
  assert.equal(cjsSqli.length, 1, 'CommonJS cross-file destructuring should flag tainted userId only, not clean role');
  assert.equal(cjsSqli[0].primaryFile, 'server/helpers/queryHelper.js');
  assert.equal(cjsSqli[0].primaryLine, 3);

  const docWriteXss = combinedRes.findings.find((f) => f.cweId === 'CWE-79' && f.primaryFile === 'src/components/ApiBanner.tsx');
  assert.ok(docWriteXss && docWriteXss.verificationStatus === 'Strong Evidence', 'API response -> document.write must be detected with Strong Evidence');

  // 3. 60-file bounded performance benchmark
  const bulkFiles: IngestedFile[] = [];
  for (let i = 0; i < 60; i++) {
    bulkFiles.push(
      makeFile(
        `server/modules/mod_${i}.ts`,
        `export function compute_${i}(input: string) {
  const step1 = input.trim();
  const step2 = { safe: 'ok', val: step1 };
  return step2.safe;
}
`,
      ),
    );
  }
  const t0 = Date.now();
  const perfRes = await scanFiles('perf-60-files', bulkFiles, 'fullstack');
  const elapsedMs = Date.now() - t0;
  assert.equal(perfRes.findings.length, 0, 'Clean 60-file project should produce 0 findings');
  assert.ok(elapsedMs < 3000, `Expected 60-file scan to complete in <3000ms, took ${elapsedMs}ms`);
});

