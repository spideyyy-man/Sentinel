import type { SyntheticFixtureCase } from '../../types';

/**
 * GENUINE INDEPENDENT BLIND HELD-OUT EVALUATION CORPUS (heldout-v2)
 *
 * GOVERNANCE RULES (STRICT):
 * 1. Authored independently from first-principles real-world JavaScript/TypeScript
 *    application architectures BEFORE Phase 7 scanner rule modifications.
 * 2. Frozen with immutable SHA-256 manifest hashes before measuring scanner performance.
 * 3. NEVER used to tune detection rules while reported as a blind held-out dataset.
 *    If any Phase 8+ rule is tuned using failures observed here, heldout-v2 must be
 *    reclassified as exposed_validation and replaced with heldout-v3.
 * 4. Contains 32 previously unseen multi-file applications (16 vulnerable, 16 clean controls)
 *    covering diverse architectures, coding styles, async/Promise flows, middleware chains,
 *    superficially vulnerable clean code, and realistic sanitization/authorization controls.
 */
export const HELDOUT_V2_CORPUS: SyntheticFixtureCase[] = [
  // =========================================================================
  // 01. Async/Await + Promise Repository SQL Injection vs Parameterized Query
  // =========================================================================
  {
    id: 'HO2-01-SQLI-ASYNC-VULN',
    title: 'Async Controller to Repository SQL Injection via Promise Return Value',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Express route calls async parser helper returning user filter, awaited and interpolated into SQL in a separate repository class.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-01-SQLI-ASYNC-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/repositories/auditRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'this.pool.query(`SELECT * FROM audit_logs WHERE actor = \'${actor}\'`)',
    files: [
      {
        path: 'src/utils/requestFilters.ts',
        content: `import type { Request } from 'express';
export async function resolveActorFilter(req: Request): Promise<string> {
  const raw = req.query.actor;
  return typeof raw === 'string' ? raw.trim() : '';
}
`,
      },
      {
        path: 'src/repositories/auditRepo.ts',
        content: `export class AuditRepository {
  constructor(private readonly pool: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {}

  async findByActor(actor: string) {
    const queryText = \`SELECT id, action, created_at FROM audit_logs WHERE actor = '\${actor}' ORDER BY id DESC\`;
    return this.pool.query(queryText);
  }
}
`,
      },
      {
        path: 'src/routes/auditRoutes.ts',
        content: `import express from 'express';
import { resolveActorFilter } from '../utils/requestFilters';
import { AuditRepository } from '../repositories/auditRepo';

export function buildAuditRouter(pool: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {
  const router = express.Router();
  const repo = new AuditRepository(pool);

  router.get('/audit', async (req, res) => {
    const actor = await resolveActorFilter(req);
    const records = await repo.findByActor(actor);
    res.json({ records });
  });

  return router;
}
`,
      },
    ],
  },
  {
    id: 'HO2-01-SQLI-ASYNC-CLEAN',
    title: 'Async Controller to Repository Parameterized SQL Query (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Uses strict placeholder binding ($1) and constant column map in repository class.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-01-SQLI-ASYNC-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/repositories/auditRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedEvidence: 'this.pool.query("SELECT ... WHERE actor = $1", [actor])',
    files: [
      {
        path: 'src/utils/requestFilters.ts',
        content: `import type { Request } from 'express';
export async function resolveActorFilter(req: Request): Promise<string> {
  const raw = req.query.actor;
  return typeof raw === 'string' ? raw.trim() : '';
}
`,
      },
      {
        path: 'src/repositories/auditRepo.ts',
        content: `export class AuditRepository {
  constructor(private readonly pool: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {}

  async findByActor(actor: string) {
    return this.pool.query(
      'SELECT id, action, created_at FROM audit_logs WHERE actor = $1 ORDER BY id DESC',
      [actor],
    );
  }
}
`,
      },
      {
        path: 'src/routes/auditRoutes.ts',
        content: `import express from 'express';
import { resolveActorFilter } from '../utils/requestFilters';
import { AuditRepository } from '../repositories/auditRepo';

export function buildAuditRouter(pool: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {
  const router = express.Router();
  const repo = new AuditRepository(pool);

  router.get('/audit', async (req, res) => {
    const actor = await resolveActorFilter(req);
    const records = await repo.findByActor(actor);
    res.json({ records });
  });

  return router;
}
`,
      },
    ],
  },

  // =========================================================================
  // 02. Multi-File NoSQL Injection via Service Layer vs Scalar Coercion
  // =========================================================================
  {
    id: 'HO2-02-NOSQL-SERVICE-VULN',
    title: 'Multi-File MongoDB Operator Injection Through Account Lookup Service',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Express route forwards raw JSON body fields into imported MongoDB service calling collection.findOne().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-02-NOSQL-SERVICE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/services/memberStore.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedSeverity: 'Critical',
    expectedEvidence: 'members.findOne({ email: lookupEmail, inviteCode: code })',
    files: [
      {
        path: 'src/services/memberStore.ts',
        content: `export class MemberStore {
  constructor(private readonly db: any) {}

  async findInvite(lookupEmail: unknown, code: unknown) {
    const members = this.db.collection('members');
    return members.findOne({ email: lookupEmail, inviteCode: code });
  }
}
`,
      },
      {
        path: 'src/controllers/inviteController.ts',
        content: `import type { Request, Response } from 'express';
import { MemberStore } from '../services/memberStore';

export function makeInviteHandler(db: any) {
  const store = new MemberStore(db);
  return async function verifyInvite(req: Request, res: Response) {
    const { email, inviteCode } = req.body;
    const match = await store.findInvite(email, inviteCode);
    if (!match) return res.status(404).json({ ok: false });
    return res.json({ ok: true, memberId: match._id });
  };
}
`,
      },
      {
        path: 'src/routes/invites.ts',
        content: `import express from 'express';
import { makeInviteHandler } from '../controllers/inviteController';
export function mountInvites(app: express.Application, db: any) {
  app.post('/api/invites/verify', makeInviteHandler(db));
}
`,
      },
    ],
  },
  {
    id: 'HO2-02-NOSQL-SERVICE-CLEAN',
    title: 'Multi-File MongoDB Query with Explicit Scalar Type Guards (Clean Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Rejects non-string JSON payloads before querying MongoDB with primitive strings.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-02-NOSQL-SERVICE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/services/memberStore.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'typeof email !== "string" -> return 400; members.findOne({ email, inviteCode })',
    files: [
      {
        path: 'src/services/memberStore.ts',
        content: `export class MemberStore {
  constructor(private readonly db: any) {}

  async findInvite(lookupEmail: string, code: string) {
    const members = this.db.collection('members');
    return members.findOne({ email: String(lookupEmail), inviteCode: String(code) });
  }
}
`,
      },
      {
        path: 'src/controllers/inviteController.ts',
        content: `import type { Request, Response } from 'express';
import { MemberStore } from '../services/memberStore';

export function makeInviteHandler(db: any) {
  const store = new MemberStore(db);
  return async function verifyInvite(req: Request, res: Response) {
    const { email, inviteCode } = req.body;
    if (typeof email !== 'string' || typeof inviteCode !== 'string') {
      return res.status(400).json({ error: 'Invalid input' });
    }
    const match = await store.findInvite(email, inviteCode);
    if (!match) return res.status(404).json({ ok: false });
    return res.json({ ok: true, memberId: match._id });
  };
}
`,
      },
    ],
  },

  // =========================================================================
  // 03. Command Injection Across Conditional Branch Reassignment vs execFile
  // =========================================================================
  {
    id: 'HO2-03-CMDI-BRANCH-VULN',
    title: 'Command Injection Built Across Conditional Branch Into Imported Runner',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Optional request parameter is appended to shell command inside an if-branch and passed to child_process.exec in a worker module.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-03-CMDI-BRANCH-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/workers/gitCli.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec(fullCmd, cb)',
    files: [
      {
        path: 'src/workers/gitCli.ts',
        content: `import { exec } from 'child_process';
export function runGitInspect(fullCmd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    exec(fullCmd, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}
`,
      },
      {
        path: 'src/routes/repos.ts',
        content: `import express from 'express';
import { runGitInspect } from '../workers/gitCli';

const router = express.Router();
router.get('/repos/log', async (req, res) => {
  let command = 'git log -n 5';
  if (req.query.ref) {
    command += ' ' + String(req.query.ref);
  }
  const output = await runGitInspect(command);
  res.type('text/plain').send(output);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-03-CMDI-BRANCH-CLEAN',
    title: 'Safe execFile() with Allowlisted Git Ref Pattern (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Uses execFile with constant executable, array arguments, shell: false, and regex ref validation.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-03-CMDI-BRANCH-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/workers/gitCli.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'execFile("git", args, { shell: false })',
    files: [
      {
        path: 'src/workers/gitCli.ts',
        content: `import { execFile } from 'child_process';
export function runGitLog(ref: string): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile('git', ['log', '-n', '5', ref], { shell: false }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}
`,
      },
      {
        path: 'src/routes/repos.ts',
        content: `import express from 'express';
import { runGitLog } from '../workers/gitCli';

const router = express.Router();
router.get('/repos/log', async (req, res) => {
  const ref = String(req.query.ref || 'HEAD');
  if (!/^[a-zA-Z0-9._/-]{1,64}$/.test(ref) || ref.startsWith('-')) {
    return res.status(400).json({ error: 'Invalid ref' });
  }
  const output = await runGitLog(ref);
  return res.type('text/plain').send(output);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 04. Multi-File Path Traversal via Export Download Service vs Confinement
  // =========================================================================
  {
    id: 'HO2-04-PATH-STREAM-VULN',
    title: 'Multi-File Path Traversal Into fs.createReadStream via Barrel Helper',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'User filename flows through re-exported storage helper into fs.createReadStream without base directory containment.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-04-PATH-STREAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/storage/fileStreamer.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedSeverity: 'High',
    expectedEvidence: 'fs.createReadStream(resolved)',
    files: [
      {
        path: 'src/storage/pathBuilder.ts',
        content: `import path from 'path';
export function resolveExportFile(relativeName: string): string {
  return path.join('/var/app/exports', relativeName);
}
`,
      },
      {
        path: 'src/storage/index.ts',
        content: `export { resolveExportFile } from './pathBuilder';
export { openExportStream } from './fileStreamer';
`,
      },
      {
        path: 'src/storage/fileStreamer.ts',
        content: `import fs from 'fs';
export function openExportStream(filePath: string) {
  return fs.createReadStream(filePath);
}
`,
      },
      {
        path: 'src/routes/exports.ts',
        content: `import express from 'express';
import { resolveExportFile, openExportStream } from '../storage';

const router = express.Router();
router.get('/exports/download', (req, res) => {
  const filePath = resolveExportFile(String(req.query.name || ''));
  openExportStream(filePath).pipe(res);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-04-PATH-STREAM-CLEAN',
    title: 'Multi-File Path Confinement Using path.basename & Prefix Verification (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Strips directory components with path.basename and verifies resolved prefix stays within EXPORT_ROOT.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-04-PATH-STREAM-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/routes/exports.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedEvidence: 'path.basename(...) + resolved.startsWith(EXPORT_ROOT + path.sep)',
    files: [
      {
        path: 'src/storage/fileStreamer.ts',
        content: `import fs from 'fs';
import path from 'path';

const EXPORT_ROOT = path.resolve('/var/app/exports');

export function openSafeExportStream(requestedName: string) {
  const cleanName = path.basename(requestedName);
  const fullPath = path.resolve(EXPORT_ROOT, cleanName);
  if (!fullPath.startsWith(EXPORT_ROOT + path.sep)) {
    throw new Error('Blocked path escape');
  }
  return fs.createReadStream(fullPath);
}
`,
      },
      {
        path: 'src/routes/exports.ts',
        content: `import express from 'express';
import { openSafeExportStream } from '../storage/fileStreamer';

const router = express.Router();
router.get('/exports/download', (req, res) => {
  const stream = openSafeExportStream(String(req.query.name || ''));
  stream.pipe(res);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 05. SSRF Across Metadata Preview Service vs Host Allowlist
  // =========================================================================
  {
    id: 'HO2-05-SSRF-PREVIEW-VULN',
    title: 'Multi-File SSRF via Link Preview Metadata Fetcher',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Controller passes req.body.link into imported linkPreview service calling global fetch() without host restrictions.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-05-SSRF-PREVIEW-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/services/linkPreview.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedSeverity: 'High',
    expectedEvidence: 'await fetch(targetUrl)',
    files: [
      {
        path: 'src/services/linkPreview.ts',
        content: `export async function fetchOpenGraph(targetUrl: string): Promise<string> {
  const response = await fetch(targetUrl);
  return response.text();
}
`,
      },
      {
        path: 'src/controllers/previewController.ts',
        content: `import type { Request, Response } from 'express';
import { fetchOpenGraph } from '../services/linkPreview';

export async function previewLink(req: Request, res: Response) {
  const url = String(req.body.link || '');
  const html = await fetchOpenGraph(url);
  res.json({ length: html.length });
}
`,
      },
    ],
  },
  {
    id: 'HO2-05-SSRF-PREVIEW-CLEAN',
    title: 'Multi-File Outbound Fetch Restricted to Allowlisted CDN Hosts (Clean Control)',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Validates HTTPS protocol and exact hostname membership in a fixed allowlist Set before fetching.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-05-SSRF-PREVIEW-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/controllers/previewController.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedEvidence: 'TRUSTED_HOSTS.has(parsed.hostname)',
    files: [
      {
        path: 'src/services/linkPreview.ts',
        content: `const TRUSTED_HOSTS = new Set(['cdn.acme.example', 'media.acme.example']);

export async function fetchTrustedAsset(rawUrl: string): Promise<string> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !TRUSTED_HOSTS.has(parsed.hostname)) {
    throw new Error('Disallowed outbound host');
  }
  const response = await fetch(parsed.toString());
  return response.text();
}
`,
      },
      {
        path: 'src/controllers/previewController.ts',
        content: `import type { Request, Response } from 'express';
import { fetchTrustedAsset } from '../services/linkPreview';

export async function previewLink(req: Request, res: Response) {
  const html = await fetchTrustedAsset(String(req.body.link || ''));
  res.json({ length: html.length });
}
`,
      },
    ],
  },

  // =========================================================================
  // 06. Open Redirect via Cross-File Helper & Switch Branch vs Relative Guard
  // =========================================================================
  {
    id: 'HO2-06-REDIRECT-HELPER-VULN',
    title: 'Cross-File Open Redirect Through Imported Redirect Resolver Helper',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Auth callback delegates redirect target selection to an imported helper that returns req.query.next unchanged into res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-06-REDIRECT-HELPER-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/routes/authCallback.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.redirect(nextLocation)',
    files: [
      {
        path: 'src/utils/redirectResolver.ts',
        content: `import type { Request } from 'express';

export function pickPostLoginTarget(req: Request): string {
  let target = '/home';
  switch (req.query.flow) {
    case 'billing':
      target = '/billing';
      break;
    default:
      if (req.query.next) {
        target = String(req.query.next);
      }
      break;
  }
  return target;
}
`,
      },
      {
        path: 'src/routes/authCallback.ts',
        content: `import express from 'express';
import { pickPostLoginTarget } from '../utils/redirectResolver';

const router = express.Router();
router.get('/auth/complete', (req, res) => {
  const nextLocation = pickPostLoginTarget(req);
  return res.redirect(nextLocation);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-06-REDIRECT-HELPER-CLEAN',
    title: 'Cross-File Open Redirect Blocked by Strict Relative Regex Guard (Clean Control)',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Imported helper enforces /^\\/(?!\\/)[^\\s\\\\]*$/ and falls back to /home for external URLs.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-06-REDIRECT-HELPER-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/routes/authCallback.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedEvidence: 'if (!raw.startsWith("/") || raw.startsWith("//")) return "/home"',
    files: [
      {
        path: 'src/utils/redirectResolver.ts',
        content: `import type { Request } from 'express';

export function pickSafePostLoginTarget(req: Request): string {
  const raw = String(req.query.next || '/home');
  if (!raw.startsWith('/') || raw.startsWith('//')) {
    return '/home';
  }
  return raw;
}
`,
      },
      {
        path: 'src/routes/authCallback.ts',
        content: `import express from 'express';
import { pickSafePostLoginTarget } from '../utils/redirectResolver';

const router = express.Router();
router.get('/auth/complete', (req, res) => {
  const nextLocation = pickSafePostLoginTarget(req);
  return res.redirect(nextLocation);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 07. Browser postMessage Missing Origin Validation vs Strict Origin Check
  // =========================================================================
  {
    id: 'HO2-07-POSTMSG-VULN',
    title: 'Cross-Origin postMessage Handler Writing Unvalidated Data to DOM innerHTML',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Browser widget registers a window message listener without verifying event.origin and injects event.data.bannerHtml into innerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-07-POSTMSG-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/client/embedBridge.ts',
    expectedRuleIds: ['FE-POSTMESSAGE-ORIGIN', 'TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['postmessage-origin', 'dom-xss'],
    expectedCwe: 'CWE-346',
    expectedSeverity: 'High',
    expectedEvidence: 'window.addEventListener("message", (event) => { container.innerHTML = event.data.bannerHtml; })',
    files: [
      {
        path: 'src/client/domMount.ts',
        content: `export function getBannerContainer(): HTMLElement | null {
  return document.getElementById('promo-banner');
}
`,
      },
      {
        path: 'src/client/embedBridge.ts',
        content: `import { getBannerContainer } from './domMount';

export function initEmbedBridge() {
  window.addEventListener('message', (event: MessageEvent) => {
    const container = getBannerContainer();
    if (container && event.data && event.data.bannerHtml) {
      container.innerHTML = event.data.bannerHtml;
    }
  });
}
`,
      },
    ],
  },
  {
    id: 'HO2-07-POSTMSG-CLEAN',
    title: 'postMessage Listener with Exact Origin Check and textContent Rendering (Clean Control)',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Validates event.origin against an exact trusted origin constant and renders plain text via textContent.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-07-POSTMSG-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/client/embedBridge.ts',
    expectedRuleIds: ['FE-POSTMESSAGE-ORIGIN', 'TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['postmessage-origin', 'dom-xss'],
    expectedEvidence: 'if (event.origin !== TRUSTED_ORIGIN) return; container.textContent = ...',
    files: [
      {
        path: 'src/client/domMount.ts',
        content: `export function getBannerContainer(): HTMLElement | null {
  return document.getElementById('promo-banner');
}
`,
      },
      {
        path: 'src/client/embedBridge.ts',
        content: `import { getBannerContainer } from './domMount';

const TRUSTED_ORIGIN = 'https://portal.acme.example';

export function initEmbedBridge() {
  window.addEventListener('message', (event: MessageEvent) => {
    if (event.origin !== TRUSTED_ORIGIN) return;
    const container = getBannerContainer();
    if (container && typeof event.data?.bannerText === 'string') {
      container.textContent = event.data.bannerText;
    }
  });
}
`,
      },
    ],
  },

  // =========================================================================
  // 08. Multi-File React DOM XSS via Hash Utility vs Cross-File Sanitizer
  // =========================================================================
  {
    id: 'HO2-08-DOMXSS-HASH-VULN',
    title: 'Multi-File React DOM XSS via Hash Fragment Helper & Markdown Formatter',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Reads window.location.hash in a utility, passes through a formatting module, and renders via dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-08-DOMXSS-HASH-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/client/components/ReleaseNotes.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-XSS-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'dangerouslySetInnerHTML={{ __html: rendered }}',
    files: [
      {
        path: 'src/client/utils/hashReader.ts',
        content: `export function getHashSummary(): string {
  return decodeURIComponent(window.location.hash.slice(1));
}
`,
      },
      {
        path: 'src/client/utils/formatMarkup.ts',
        content: `export function wrapReleaseHtml(input: string): string {
  return '<article class="notes">' + input + '</article>';
}
`,
      },
      {
        path: 'src/client/components/ReleaseNotes.tsx',
        content: `import React from 'react';
import { getHashSummary } from '../utils/hashReader';
import { wrapReleaseHtml } from '../utils/formatMarkup';

export function ReleaseNotes() {
  const raw = getHashSummary();
  const rendered = wrapReleaseHtml(raw);
  return <div dangerouslySetInnerHTML={{ __html: rendered }} />;
}
`,
      },
    ],
  },
  {
    id: 'HO2-08-DOMXSS-HASH-CLEAN',
    title: 'Multi-File React Component Using Imported DOMPurify Sanitizer Helper (Clean Control)',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Imported formatter sanitizes markup via DOMPurify.sanitize() before returning HTML to dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-08-DOMXSS-HASH-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/client/components/ReleaseNotes.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-XSS-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedEvidence: 'DOMPurify.sanitize(input) inside imported sanitizer module',
    files: [
      {
        path: 'src/client/utils/hashReader.ts',
        content: `export function getHashSummary(): string {
  return decodeURIComponent(window.location.hash.slice(1));
}
`,
      },
      {
        path: 'src/client/utils/safeHtml.ts',
        content: `import DOMPurify from 'dompurify';
export function sanitizeReleaseMarkup(input: string): string {
  return DOMPurify.sanitize('<article class="notes">' + input + '</article>');
}
`,
      },
      {
        path: 'src/client/components/ReleaseNotes.tsx',
        content: `import React from 'react';
import { getHashSummary } from '../utils/hashReader';
import { sanitizeReleaseMarkup } from '../utils/safeHtml';

export function ReleaseNotes() {
  const raw = getHashSummary();
  const rendered = sanitizeReleaseMarkup(raw);
  return <div dangerouslySetInnerHTML={{ __html: rendered }} />;
}
`,
      },
    ],
  },

  // =========================================================================
  // 09. Dynamic Code Execution via Promise Chain vs Safe Rule Evaluator
  // =========================================================================
  {
    id: 'HO2-09-CODEEXEC-PROMISE-VULN',
    title: 'Dynamic Code Execution Across Promise.then() Chain Into eval()',
    category: 'Injection',
    subcategory: 'Code Injection',
    description: 'User expression resolves through a Promise helper and is executed via eval() inside a .then() callback.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-09-CODEEXEC-PROMISE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/routes/rules.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-DYNAMIC-CODE-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedCwe: 'CWE-95',
    expectedSeverity: 'Critical',
    expectedEvidence: 'eval(normalizedExpr)',
    files: [
      {
        path: 'src/services/exprLoader.ts',
        content: `export function normalizeExpression(raw: string): Promise<string> {
  return Promise.resolve(raw.trim());
}
`,
      },
      {
        path: 'src/routes/rules.ts',
        content: `import express from 'express';
import { normalizeExpression } from '../services/exprLoader';

const router = express.Router();
router.post('/rules/eval', (req, res) => {
  const expr = String(req.body.expression || '0');
  normalizeExpression(expr).then((normalizedExpr) => {
    const result = eval(normalizedExpr);
    res.json({ result });
  });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-09-CODEEXEC-PROMISE-CLEAN',
    title: 'Safe Operations Lookup Map Without eval() (Clean Control)',
    category: 'Injection',
    subcategory: 'Code Injection',
    description: 'Evaluates named operations through a static operator map instead of eval or Function constructor.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-09-CODEEXEC-PROMISE-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/routes/rules.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-DYNAMIC-CODE-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedEvidence: 'Static Record<string, (a: number, b: number) => number> dispatch',
    files: [
      {
        path: 'src/services/safeOps.ts',
        content: `const OPS: Record<string, (a: number, b: number) => number> = {
  add: (a, b) => a + b,
  sub: (a, b) => a - b,
  mul: (a, b) => a * b,
};

export function runSafeOp(op: string, a: number, b: number): number {
  const fn = Object.prototype.hasOwnProperty.call(OPS, op) ? OPS[op] : undefined;
  if (!fn) throw new Error('Unsupported operator');
  return fn(a, b);
}
`,
      },
      {
        path: 'src/routes/rules.ts',
        content: `import express from 'express';
import { runSafeOp } from '../services/safeOps';

const router = express.Router();
router.post('/rules/eval', (req, res) => {
  const op = String(req.body.op || 'add');
  const result = runSafeOp(op, Number(req.body.a), Number(req.body.b));
  res.json({ result });
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 10. Cross-File BOLA/IDOR on Authenticated Resource vs Owner-Scoped DAO
  // =========================================================================
  {
    id: 'HO2-10-IDOR-INVOICE-VULN',
    title: 'Cross-File BOLA/IDOR Loading Invoice by req.params.id Without Owner Enforcement',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Authenticated Express route uses req.params.invoiceId to load another user’s invoice via InvoiceDAO without checking session ownership.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-10-IDOR-INVOICE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/routes/billing.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'router.get("/billing/invoices/:invoiceId", requireLogin, billingController.getInvoice)',
    files: [
      {
        path: 'src/middleware/requireLogin.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireLogin(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session?.userId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/dao/invoiceDao.ts',
        content: `export class InvoiceDAO {
  constructor(private readonly db: any) {}
  async findById(invoiceId: string) {
    return this.db.collection('invoices').findOne({ _id: invoiceId });
  }
}
`,
      },
      {
        path: 'src/controllers/billingController.ts',
        content: `import type { Request, Response } from 'express';
import { InvoiceDAO } from '../dao/invoiceDao';

export function createBillingController(db: any) {
  const dao = new InvoiceDAO(db);
  return {
    async getInvoice(req: Request, res: Response) {
      const invoice = await dao.findById(String(req.params.invoiceId));
      return res.json(invoice);
    },
  };
}
`,
      },
      {
        path: 'src/routes/billing.ts',
        content: `import express from 'express';
import { requireLogin } from '../middleware/requireLogin';
import { createBillingController } from '../controllers/billingController';

export function mountBilling(app: express.Application, db: any) {
  const ctrl = createBillingController(db);
  app.get('/billing/invoices/:invoiceId', requireLogin, ctrl.getInvoice);
}
`,
      },
    ],
  },
  {
    id: 'HO2-10-IDOR-INVOICE-CLEAN',
    title: 'Cross-File Owner-Scoped Invoice DAO Enforcing req.session.userId (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'DAO query scopes invoice lookup to both invoiceId and authenticated req.session.userId.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-10-IDOR-INVOICE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/routes/billing.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'findOne({ _id: invoiceId, ownerId: userId })',
    files: [
      {
        path: 'src/middleware/requireLogin.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireLogin(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session?.userId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/dao/invoiceDao.ts',
        content: `export class InvoiceDAO {
  constructor(private readonly db: any) {}
  async findByIdForOwner(invoiceId: string, ownerId: string) {
    return this.db.collection('invoices').findOne({ _id: String(invoiceId), ownerId: String(ownerId) });
  }
}
`,
      },
      {
        path: 'src/controllers/billingController.ts',
        content: `import type { Request, Response } from 'express';
import { InvoiceDAO } from '../dao/invoiceDao';

export function createBillingController(db: any) {
  const dao = new InvoiceDAO(db);
  return {
    async getInvoice(req: Request, res: Response) {
      const userId = String((req as any).session.userId);
      const invoice = await dao.findByIdForOwner(String(req.params.invoiceId), userId);
      if (!invoice) return res.status(404).end();
      return res.json(invoice);
    },
  };
}
`,
      },
      {
        path: 'src/routes/billing.ts',
        content: `import express from 'express';
import { requireLogin } from '../middleware/requireLogin';
import { createBillingController } from '../controllers/billingController';

export function mountBilling(app: express.Application, db: any) {
  const ctrl = createBillingController(db);
  app.get('/billing/invoices/:invoiceId', requireLogin, ctrl.getInvoice);
}
`,
      },
    ],
  },

  // =========================================================================
  // 11. JWT Algorithm None / Unverified Decode vs Strict RS256 Verify
  // =========================================================================
  {
    id: 'HO2-11-JWT-NONE-VULN',
    title: 'JWT Verification Allowing "none" Algorithm in Auth Middleware',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Shared token verifier passes algorithms: ["none", "HS256"] allowing signature bypass.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-11-JWT-NONE-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/auth/jwtVerifier.ts',
    expectedRuleIds: ['BE-JWT-ALG-NONE', 'BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: 'jwt.verify(token, secret, { algorithms: ["none", "HS256"] })',
    files: [
      {
        path: 'src/auth/jwtVerifier.ts',
        content: `import jwt from 'jsonwebtoken';
export function verifySessionJwt(token: string) {
  return jwt.verify(token, process.env.JWT_PUBLIC_KEY || '', { algorithms: ['none', 'HS256'] as any });
}
`,
      },
      {
        path: 'src/middleware/auth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
import { verifySessionJwt } from '../auth/jwtVerifier';
export function authenticate(req: Request, res: Response, next: NextFunction) {
  const token = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  (req as any).user = verifySessionJwt(token);
  next();
}
`,
      },
    ],
  },
  {
    id: 'HO2-11-JWT-NONE-CLEAN',
    title: 'Strict RS256 JWT Verification with Environment Key (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Verifies JWTs strictly with RS256 and public key loaded from environment configuration.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-11-JWT-NONE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/auth/jwtVerifier.ts',
    expectedRuleIds: ['BE-JWT-ALG-NONE', 'BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedEvidence: 'jwt.verify(token, key, { algorithms: ["RS256"] })',
    files: [
      {
        path: 'src/auth/jwtVerifier.ts',
        content: `import jwt from 'jsonwebtoken';
export function verifySessionJwt(token: string) {
  const publicKey = process.env.JWT_PUBLIC_KEY;
  if (!publicKey) throw new Error('Missing JWT_PUBLIC_KEY');
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}
`,
      },
      {
        path: 'src/middleware/auth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
import { verifySessionJwt } from '../auth/jwtVerifier';
export function authenticate(req: Request, res: Response, next: NextFunction) {
  const token = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  (req as any).user = verifySessionJwt(token);
  next();
}
`,
      },
    ],
  },

  // =========================================================================
  // 12. Permissive CORS with Credentials vs Explicit Allowlist
  // =========================================================================
  {
    id: 'HO2-12-CORS-CREDS-VULN',
    title: 'Express CORS Reflecting Arbitrary Origin with Credentials Enabled',
    category: 'Configuration',
    subcategory: 'CORS Misconfiguration',
    description: 'Server setup enables cors({ origin: true, credentials: true }) allowing any site to issue credentialed cross-origin requests.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-12-CORS-CREDS-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/config/cors.ts',
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS', 'CFG-CORS-PERMISSIVE'],
    expectedVulnFamilies: ['cors-misconfiguration'],
    expectedCwe: 'CWE-942',
    expectedSeverity: 'High',
    expectedEvidence: 'cors({ origin: true, credentials: true })',
    files: [
      {
        path: 'src/config/cors.ts',
        content: `import cors from 'cors';
export const apiCors = cors({
  origin: true,
  credentials: true,
});
`,
      },
      {
        path: 'src/server.ts',
        content: `import express from 'express';
import helmet from 'helmet';
import { apiCors } from './config/cors';

const app = express();
app.use(helmet());
app.use(apiCors);
app.get('/api/profile', (_req, res) => res.json({ status: 'ok' }));
export default app;
`,
      },
    ],
  },
  {
    id: 'HO2-12-CORS-CREDS-CLEAN',
    title: 'Express CORS Restricted to Exact Trusted Frontend Origins (Clean Control)',
    category: 'Configuration',
    subcategory: 'CORS Misconfiguration',
    description: 'Restricts CORS origin to explicit trusted origins array alongside helmet security headers.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-12-CORS-CREDS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/config/cors.ts',
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS', 'CFG-CORS-PERMISSIVE'],
    expectedVulnFamilies: ['cors-misconfiguration'],
    expectedEvidence: 'cors({ origin: ["https://app.acme.example"], credentials: true })',
    files: [
      {
        path: 'src/config/cors.ts',
        content: `import cors from 'cors';
export const apiCors = cors({
  origin: ['https://app.acme.example'],
  credentials: true,
});
`,
      },
      {
        path: 'src/server.ts',
        content: `import express from 'express';
import helmet from 'helmet';
import { apiCors } from './config/cors';

const app = express();
app.use(helmet());
app.use(apiCors);
app.get('/api/profile', (_req, res) => res.json({ status: 'ok' }));
export default app;
`,
      },
    ],
  },

  // =========================================================================
  // 13. Unsafe Deserialization (node-serialize / js-yaml) vs Safe JSON.parse
  // =========================================================================
  {
    id: 'HO2-13-DESER-YAML-VULN',
    title: 'Unsafe Deserialization via node-serialize.unserialize on Cookie Payload',
    category: 'Injection',
    subcategory: 'Insecure Deserialization',
    description: 'Multi-file preference loader passes user cookie value into serialize.unserialize(), enabling remote code execution via IIFE gadget.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-13-DESER-YAML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/services/prefsCodec.ts',
    expectedRuleIds: ['BE-UNSAFE-DESERIALIZATION', 'TAINT-UNSAFE-DESERIALIZATION'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedSeverity: 'Critical',
    expectedEvidence: 'serialize.unserialize(rawPayload)',
    files: [
      {
        path: 'src/services/prefsCodec.ts',
        content: `import serialize from 'node-serialize';
export function decodeUserPrefs(rawPayload: string) {
  return serialize.unserialize(rawPayload);
}
`,
      },
      {
        path: 'src/routes/prefs.ts',
        content: `import express from 'express';
import { decodeUserPrefs } from '../services/prefsCodec';

const router = express.Router();
router.get('/prefs', (req, res) => {
  const raw = String(req.cookies?.prefs || '{}');
  const prefs = decodeUserPrefs(raw);
  res.json(prefs);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-13-DESER-YAML-CLEAN',
    title: 'Safe JSON.parse with Explicit Schema Allowlist (Clean Control)',
    category: 'Injection',
    subcategory: 'Insecure Deserialization',
    description: 'Parses cookie preferences with JSON.parse and picks only expected scalar keys.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-13-DESER-YAML-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/services/prefsCodec.ts',
    expectedRuleIds: ['BE-UNSAFE-DESERIALIZATION', 'TAINT-UNSAFE-DESERIALIZATION'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedEvidence: 'JSON.parse(rawPayload) with allowlisted fields',
    files: [
      {
        path: 'src/services/prefsCodec.ts',
        content: `export function decodeUserPrefs(rawPayload: string): { theme: string; density: string } {
  const parsed = JSON.parse(rawPayload) as Record<string, unknown>;
  return {
    theme: parsed.theme === 'light' ? 'light' : 'dark',
    density: parsed.density === 'compact' ? 'compact' : 'comfortable',
  };
}
`,
      },
      {
        path: 'src/routes/prefs.ts',
        content: `import express from 'express';
import { decodeUserPrefs } from '../services/prefsCodec';

const router = express.Router();
router.get('/prefs', (req, res) => {
  const raw = String(req.cookies?.prefs || '{}');
  const prefs = decodeUserPrefs(raw);
  res.json(prefs);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 14. Unrestricted File Upload (multer without limits/fileFilter) vs Hardened
  // =========================================================================
  {
    id: 'HO2-14-UPLOAD-UNRESTRICTED-VULN',
    title: 'Unrestricted Multer File Upload Without File Type Filter or Size Limit',
    category: 'API & Backend',
    subcategory: 'Unrestricted File Upload',
    description: 'Upload middleware configures multer({ dest: "public/uploads" }) with no fileFilter and no fileSize limit, allowing arbitrary executable/HTML uploads.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-14-UPLOAD-UNRESTRICTED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/middleware/upload.ts',
    expectedRuleIds: ['BE-UNRESTRICTED-UPLOAD'],
    expectedVulnFamilies: ['unrestricted-file-upload'],
    expectedCwe: 'CWE-434',
    expectedSeverity: 'High',
    expectedEvidence: 'multer({ dest: "public/uploads" }) without fileFilter or limits',
    files: [
      {
        path: 'src/middleware/upload.ts',
        content: `import multer from 'multer';
export const avatarUpload = multer({ dest: 'public/uploads/' });
`,
      },
      {
        path: 'src/routes/avatars.ts',
        content: `import express from 'express';
import { avatarUpload } from '../middleware/upload';

const router = express.Router();
router.post('/avatars', avatarUpload.single('file'), (req, res) => {
  res.json({ stored: req.file?.filename });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-14-UPLOAD-UNRESTRICTED-CLEAN',
    title: 'Hardened Multer Upload with MIME Allowlist and Strict Size Cap (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Unrestricted File Upload',
    description: 'Configures multer with memoryStorage, strict 2 MB size cap, and PNG/JPEG MIME allowlist fileFilter.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-14-UPLOAD-UNRESTRICTED-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/middleware/upload.ts',
    expectedRuleIds: ['BE-UNRESTRICTED-UPLOAD'],
    expectedVulnFamilies: ['unrestricted-file-upload'],
    expectedEvidence: 'multer({ storage: multer.memoryStorage(), limits: { fileSize: 2097152 }, fileFilter })',
    files: [
      {
        path: 'src/middleware/upload.ts',
        content: `import multer from 'multer';
const ALLOWED_MIME = new Set(['image/png', 'image/jpeg']);
export const avatarUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    cb(null, ALLOWED_MIME.has(file.mimetype));
  },
});
`,
      },
      {
        path: 'src/routes/avatars.ts',
        content: `import express from 'express';
import { avatarUpload } from '../middleware/upload';

const router = express.Router();
router.post('/avatars', avatarUpload.single('file'), (req, res) => {
  res.json({ bytes: req.file?.size || 0 });
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 15. Insecure Browser Token Storage vs Benign UI Preference Storage
  // =========================================================================
  {
    id: 'HO2-15-STORAGE-TOKEN-VULN',
    title: 'Storing Session Access Token in Browser localStorage Across Client Modules',
    category: 'Frontend',
    subcategory: 'Insecure Browser Storage',
    description: 'Client auth helper persists bearer access_token in localStorage, exposing credentials to any XSS payload.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-15-STORAGE-TOKEN-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/client/auth/sessionStore.ts',
    expectedRuleIds: ['FE-INSECURE-TOKEN-STORAGE'],
    expectedVulnFamilies: ['insecure-browser-storage'],
    expectedCwe: 'CWE-922',
    expectedSeverity: 'Medium',
    expectedEvidence: 'localStorage.setItem("access_token", token)',
    files: [
      {
        path: 'src/client/auth/sessionStore.ts',
        content: `export function saveAuthToken(token: string) {
  window.localStorage.setItem('access_token', token);
}
export function loadAuthToken(): string | null {
  return window.localStorage.getItem('access_token');
}
`,
      },
      {
        path: 'src/client/auth/loginClient.ts',
        content: `import { saveAuthToken } from './sessionStore';
export async function submitLogin(email: string, password: string) {
  const resp = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = await resp.json();
  saveAuthToken(data.token);
}
`,
      },
    ],
  },
  {
    id: 'HO2-15-STORAGE-TOKEN-CLEAN',
    title: 'Storing Non-Sensitive Theme Preference in localStorage (Clean Control)',
    category: 'Frontend',
    subcategory: 'Insecure Browser Storage',
    description: 'Uses localStorage strictly for UI theme and sidebar layout while authentication relies on HttpOnly cookies.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-15-STORAGE-TOKEN-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/client/ui/themeStore.ts',
    expectedRuleIds: ['FE-INSECURE-TOKEN-STORAGE'],
    expectedVulnFamilies: ['insecure-browser-storage'],
    expectedEvidence: 'localStorage.setItem("ui_theme", mode)',
    files: [
      {
        path: 'src/client/ui/themeStore.ts',
        content: `export function saveThemePreference(mode: 'light' | 'dark') {
  window.localStorage.setItem('ui_theme', mode);
}
export function loadSidebarCollapsed(): boolean {
  return window.localStorage.getItem('sidebar_collapsed') === 'true';
}
`,
      },
    ],
  },

  // =========================================================================
  // 16. Sequelize Raw SQL Injection vs Clean ORM + Array Lookalike Controls
  // =========================================================================
  {
    id: 'HO2-16-SEQUELIZE-RAW-VULN',
    title: 'Multi-File Sequelize Raw SQL Query Interpolation in Search Service',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Next.js/Express search endpoint forwards user keyword to imported catalog repository invoking sequelize.query() with template literal interpolation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO2-16-LOOKALIKE-ORM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/repositories/catalogRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'sequelize.query(`SELECT * FROM products WHERE title LIKE \'%${term}%\'`)',
    files: [
      {
        path: 'src/repositories/catalogRepo.ts',
        content: `import { sequelize } from '../db/sequelize';

export async function searchCatalogRaw(term: string) {
  return sequelize.query(\`SELECT id, title, price FROM products WHERE title LIKE '%\${term}%'\`);
}
`,
      },
      {
        path: 'src/routes/catalog.ts',
        content: `import express from 'express';
import { searchCatalogRaw } from '../repositories/catalogRepo';

const router = express.Router();
router.get('/catalog/search', async (req, res) => {
  const term = String(req.query.q || '');
  const items = await searchCatalogRaw(term);
  res.json({ items });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO2-16-LOOKALIKE-ORM-CLEAN',
    title: 'Clean TypeORM, Prisma, Array.find and Constant SQL Lookalike (Negative Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Combines TypeORM { where }, Array.find, Map.get, and constant SQL strings with zero user interpolation; tests false-positive resilience.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO2-16-SEQUELIZE-RAW-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/repositories/catalogRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION', 'TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection', 'nosql-injection'],
    expectedEvidence: 'repo.findOne({ where: { slug } }) + CONSTANT_LIST.find(...)',
    files: [
      {
        path: 'src/repositories/catalogRepo.ts',
        content: `import { productRepo } from '../db/typeorm';

const FEATURED_SLUGS = [{ slug: 'starter', label: 'Starter' }, { slug: 'pro', label: 'Pro' }];

export async function findCatalogItem(slug: string) {
  const featured = FEATURED_SLUGS.find((entry) => entry.slug === slug);
  if (featured) return featured;
  return productRepo.findOne({ where: { slug } });
}
`,
      },
      {
        path: 'src/routes/catalog.ts',
        content: `import express from 'express';
import { findCatalogItem } from '../repositories/catalogRepo';

const router = express.Router();
router.get('/catalog/:slug', async (req, res) => {
  const slug = String(req.params.slug || '');
  const item = await findCatalogItem(slug);
  if (!item) return res.status(404).end();
  return res.json(item);
});
export default router;
`,
      },
    ],
  },
];
