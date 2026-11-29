import type { SyntheticFixtureCase } from '../../types';

/**
 * GENUINE INDEPENDENT BLIND HELD-OUT EVALUATION CORPUS (heldout-v3)
 *
 * GOVERNANCE RULES (STRICT):
 * 1. Authored independently from first-principles real-world JavaScript/TypeScript
 *    application architectures to replace `heldout-v2` (which was reclassified to
 *    `exposed_validation` in Phase 8 after investigating HO2-03 & HO2-10).
 * 2. Frozen with immutable SHA-256 manifest hashes BEFORE evaluating the frozen
 *    Phase 8 engine.
 * 3. NEVER used to tune detection rules while reported as `blind_heldout`.
 *    Any Phase 9+ tuning using failures observed here requires reclassifying
 *    `heldout-v3` as `exposed_validation` and creating `heldout-v4`.
 * 4. Contains 24 previously unseen multi-file applications (12 vulnerable, 12 clean controls)
 *    spanning command injection edge cases, multi-tier IDOR & tenant isolation,
 *    SQL/NoSQL injection, SSRF, path traversal, DOM XSS, open redirect, and JWT auth.
 */
export const HELDOUT_V3_CORPUS: SyntheticFixtureCase[] = [
  // =========================================================================
  // 01. Branch/Ternary Command Construction Into Promisified exec vs Allowlist
  // =========================================================================
  {
    id: 'HO3-01-CMDI-TERNARY-VULN',
    title: 'Ternary Command Selection Flowing Into Promisified child_process.exec',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Controller constructs command via ternary/logical fallback from req.query.branch and passes it to an imported promisified exec runner.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-01-CMDI-TERNARY-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/lib/shellRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'runExec(cmd)',
    files: [
      {
        path: 'src/lib/shellRunner.ts',
        content: `import cp from 'node:child_process';
import { promisify } from 'node:util';

const runExec = promisify(cp.exec);

export async function runDiffCommand(cmd: string): Promise<string> {
  const result = await runExec(cmd, { timeout: 5000 });
  return result.stdout;
}
`,
      },
      {
        path: 'src/routes/diff.ts',
        content: `import express from 'express';
import { runDiffCommand } from '../lib/shellRunner';

const router = express.Router();
router.get('/api/diff', async (req, res) => {
  const target = req.query.branch ? String(req.query.branch) : 'main';
  const cmd = req.query.stat ? \`git diff --stat \${target}\` : 'git status';
  const out = await runDiffCommand(cmd);
  res.type('text/plain').send(out);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-01-CMDI-TERNARY-CLEAN',
    title: 'Strict Allowlist Enum Mapping Before Promisified exec (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Maps user-requested preset through a fixed constant object allowlist so no untrusted string reaches exec.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-01-CMDI-TERNARY-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/lib/shellRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'Constant command map lookup with fixed fallback',
    files: [
      {
        path: 'src/lib/shellRunner.ts',
        content: `import cp from 'node:child_process';
import { promisify } from 'node:util';

const runExec = promisify(cp.exec);

export async function runDiffCommand(cmd: string): Promise<string> {
  const result = await runExec(cmd, { timeout: 5000 });
  return result.stdout;
}
`,
      },
      {
        path: 'src/routes/diff.ts',
        content: `import express from 'express';
import { runDiffCommand } from '../lib/shellRunner';

const PRESET_COMMANDS: Record<string, string> = {
  short: 'git status --short',
  branch: 'git branch --list',
};

const router = express.Router();
router.get('/api/diff', async (req, res) => {
  const key = String(req.query.preset || 'short');
  const cmd = Object.prototype.hasOwnProperty.call(PRESET_COMMANDS, key)
    ? PRESET_COMMANDS[key]
    : 'git status';
  const out = await runDiffCommand(cmd);
  res.type('text/plain').send(out);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 02. Wrapped spawn({ shell: true }) vs Safe execFile Argument Array
  // =========================================================================
  {
    id: 'HO3-02-CMDI-SPAWN-SHELL-VULN',
    title: 'Cross-File spawnSync With shell: true Receiving Tainted Media Parameter',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Route passes request body preset into media helper invoking spawnSync with shell: true.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-02-CMDI-SPAWN-SHELL-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/workers/mediaProc.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'spawnSync("ffmpeg", ["-i", "in.mp4", "-vf", filter], { shell: true })',
    files: [
      {
        path: 'src/workers/mediaProc.ts',
        content: `import { spawnSync } from 'child_process';

export function transcodeClip(filter: string) {
  return spawnSync('ffmpeg', ['-i', 'in.mp4', '-vf', filter, 'out.mp4'], {
    shell: true,
    encoding: 'utf8',
  });
}
`,
      },
      {
        path: 'src/routes/media.ts',
        content: `import express from 'express';
import { transcodeClip } from '../workers/mediaProc';

const router = express.Router();
router.post('/api/media/transcode', (req, res) => {
  const filter = String(req.body.filter || 'scale=640:360');
  const result = transcodeClip(filter);
  res.json({ code: result.status });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-02-CMDI-SPAWN-SHELL-CLEAN',
    title: 'Cross-File spawnSync With Fixed Binary and shell: false (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Route validates filter syntax with strict regex and helper invokes spawnSync with shell: false.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-02-CMDI-SPAWN-SHELL-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/workers/mediaProc.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'spawnSync("ffmpeg", [...], { shell: false })',
    files: [
      {
        path: 'src/workers/mediaProc.ts',
        content: `import { spawnSync } from 'child_process';

export function transcodeClip(filter: string) {
  return spawnSync('ffmpeg', ['-i', 'in.mp4', '-vf', filter, 'out.mp4'], {
    shell: false,
    encoding: 'utf8',
  });
}
`,
      },
      {
        path: 'src/routes/media.ts',
        content: `import express from 'express';
import { transcodeClip } from '../workers/mediaProc';

const router = express.Router();
router.post('/api/media/transcode', (req, res) => {
  const filter = String(req.body.filter || 'scale=640:360');
  if (!/^[a-zA-Z0-9=:_-]{1,40}$/.test(filter)) {
    return res.status(400).json({ error: 'Invalid filter' });
  }
  const result = transcodeClip(filter);
  return res.json({ code: result.status });
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 03. Shell Interpreter (`bash -c`) via Switch vs Numeric Coercion + execFile
  // =========================================================================
  {
    id: 'HO3-03-CMDI-BASHC-VULN',
    title: 'spawn("bash", ["-c", ...]) Constructed Inside Switch Branch',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Switch branch appends user argument to shell snippet passed to bash -c via spawn.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-03-CMDI-BASHC-CLEAN',
    complexity: 'reassignment',
    scanMode: 'backend',
    expectedFile: 'src/routes/backups.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'spawn("bash", ["-c", script])',
    files: [
      {
        path: 'src/routes/backups.ts',
        content: `import express from 'express';
import { spawn } from 'child_process';

const router = express.Router();
router.post('/api/backups/verify', (req, res) => {
  let script = 'ls -la /var/backups';
  switch (req.body.scope) {
    case 'archive':
      script = 'tar -tzf /var/backups/' + String(req.body.archiveName || 'latest.tar.gz');
      break;
    default:
      script = 'ls -la /var/backups';
  }
  const proc = spawn('bash', ['-c', script]);
  proc.on('close', (code) => res.json({ code }));
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-03-CMDI-BASHC-CLEAN',
    title: 'Numeric Coercion With Direct execFileSync (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Coerces input via Number.parseInt and invokes fixed binary directly with execFileSync and shell: false.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-03-CMDI-BASHC-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/backups.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'execFileSync("tail", ["-n", String(lines), "/var/log/backup.log"], { shell: false })',
    files: [
      {
        path: 'src/routes/backups.ts',
        content: `import express from 'express';
import { execFileSync } from 'child_process';

const router = express.Router();
router.get('/api/backups/log', (req, res) => {
  const lines = Number.parseInt(String(req.query.lines || '20'), 10);
  if (!Number.isFinite(lines) || lines < 1 || lines > 200) {
    return res.status(400).json({ error: 'Invalid line count' });
  }
  const out = execFileSync('tail', ['-n', String(lines), '/var/log/backup.log'], {
    shell: false,
    encoding: 'utf8',
  });
  return res.type('text/plain').send(out);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 04. Multi-Tier IDOR via router.use(auth) -> Controller -> Service -> Repo
  // =========================================================================
  {
    id: 'HO3-04-IDOR-STATEMENT-VULN',
    title: 'Multi-Tier Authenticated Statement Lookup Missing Tenant/Owner Enforcement',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'router.use(authenticateJwt) authenticates caller, then GET /statements/:statementId loads financial statement via service and repository without owner/tenant scoping.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-04-IDOR-STATEMENT-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/statements.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'router.get("/statements/:statementId", ctrl.fetchStatement)',
    files: [
      {
        path: 'src/middleware/authenticateJwt.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function authenticateJwt(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user?.id || !(req as any).user?.orgId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  return next();
}
`,
      },
      {
        path: 'src/repositories/statementRepo.ts',
        content: `export class StatementRepository {
  constructor(private readonly db: any) {}
  async getById(statementId: string) {
    return this.db.collection('statements').findOne({ _id: statementId });
  }
}
`,
      },
      {
        path: 'src/services/statementService.ts',
        content: `import { StatementRepository } from '../repositories/statementRepo';
export class StatementService {
  private readonly repo: StatementRepository;
  constructor(db: any) {
    this.repo = new StatementRepository(db);
  }
  async loadStatement(statementId: string) {
    return this.repo.getById(statementId);
  }
}
`,
      },
      {
        path: 'src/routes/statements.ts',
        content: `import express from 'express';
import { authenticateJwt } from '../middleware/authenticateJwt';
import { StatementService } from '../services/statementService';

export function createStatementRouter(db: any) {
  const router = express.Router();
  const service = new StatementService(db);
  router.use(authenticateJwt);
  router.get('/statements/:statementId', async (req, res) => {
    const statement = await service.loadStatement(String(req.params.statementId));
    if (!statement) return res.status(404).end();
    return res.json(statement);
  });
  return router;
}
`,
      },
    ],
  },
  {
    id: 'HO3-04-IDOR-STATEMENT-CLEAN',
    title: 'Multi-Tier Tenant-Scoped Financial Statement Lookup (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Service passes authenticated req.user.orgId to repository query filtering by both _id and orgId.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-04-IDOR-STATEMENT-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/statements.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'findOne({ _id: String(statementId), orgId: String(orgId) })',
    files: [
      {
        path: 'src/middleware/authenticateJwt.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function authenticateJwt(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user?.id || !(req as any).user?.orgId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  return next();
}
`,
      },
      {
        path: 'src/repositories/statementRepo.ts',
        content: `export class StatementRepository {
  constructor(private readonly db: any) {}
  async getByIdForOrg(statementId: string, orgId: string) {
    return this.db.collection('statements').findOne({ _id: String(statementId), orgId: String(orgId) });
  }
}
`,
      },
      {
        path: 'src/services/statementService.ts',
        content: `import { StatementRepository } from '../repositories/statementRepo';
export class StatementService {
  private readonly repo: StatementRepository;
  constructor(db: any) {
    this.repo = new StatementRepository(db);
  }
  async loadStatement(statementId: string, orgId: string) {
    return this.repo.getByIdForOrg(statementId, orgId);
  }
}
`,
      },
      {
        path: 'src/routes/statements.ts',
        content: `import express from 'express';
import { authenticateJwt } from '../middleware/authenticateJwt';
import { StatementService } from '../services/statementService';

export function createStatementRouter(db: any) {
  const router = express.Router();
  const service = new StatementService(db);
  router.use(authenticateJwt);
  router.get('/statements/:statementId', async (req, res) => {
    const orgId = String((req as any).user.orgId);
    const statement = await service.loadStatement(String(req.params.statementId), orgId);
    if (!statement) return res.status(404).end();
    return res.json(statement);
  });
  return router;
}
`,
      },
    ],
  },

  // =========================================================================
  // 05. Authenticated DELETE IDOR With Non-Privileged Role vs Owner Check
  // =========================================================================
  {
    id: 'HO3-05-IDOR-DELETE-DOC-VULN',
    title: 'Authenticated DELETE /documents/:docId With Only Non-Privileged Role Check',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Any authenticated user with role === "user" can delete arbitrary documents by ID without ownership verification.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-05-IDOR-DELETE-DOC-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/documents.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'router.delete("/api/documents/:docId", requireUserRole, ...)',
    files: [
      {
        path: 'src/middleware/roles.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireUserRole(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).auth?.userId || (req as any).auth.role !== 'user') {
    return res.status(403).end();
  }
  return next();
}
`,
      },
      {
        path: 'src/dao/docDao.ts',
        content: `export class DocumentDAO {
  constructor(private readonly db: any) {}
  async deleteById(docId: string) {
    return this.db.collection('documents').deleteOne({ _id: docId });
  }
}
`,
      },
      {
        path: 'src/routes/documents.ts',
        content: `import express from 'express';
import { requireUserRole } from '../middleware/roles';
import { DocumentDAO } from '../dao/docDao';

export function mountDocuments(app: express.Application, db: any) {
  const dao = new DocumentDAO(db);
  app.delete('/api/documents/:docId', requireUserRole, async (req, res) => {
    await dao.deleteById(String(req.params.docId));
    return res.status(204).end();
  });
}
`,
      },
    ],
  },
  {
    id: 'HO3-05-IDOR-DELETE-DOC-CLEAN',
    title: 'Authenticated DELETE /documents/:docId With Explicit Owner Check (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Verifies loaded document ownerId matches req.auth.userId before deleting.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-05-IDOR-DELETE-DOC-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/documents.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'doc.ownerId !== (req as any).auth.userId',
    files: [
      {
        path: 'src/middleware/roles.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireUserRole(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).auth?.userId || (req as any).auth.role !== 'user') {
    return res.status(403).end();
  }
  return next();
}
`,
      },
      {
        path: 'src/dao/docDao.ts',
        content: `export class DocumentDAO {
  constructor(private readonly db: any) {}
  async findById(docId: string) {
    return this.db.collection('documents').findOne({ _id: docId });
  }
  async deleteByIdForOwner(docId: string, ownerId: string) {
    return this.db.collection('documents').deleteOne({ _id: String(docId), ownerId: String(ownerId) });
  }
}
`,
      },
      {
        path: 'src/routes/documents.ts',
        content: `import express from 'express';
import { requireUserRole } from '../middleware/roles';
import { DocumentDAO } from '../dao/docDao';

export function mountDocuments(app: express.Application, db: any) {
  const dao = new DocumentDAO(db);
  app.delete('/api/documents/:docId', requireUserRole, async (req, res) => {
    const userId = String((req as any).auth.userId);
    const doc = await dao.findById(String(req.params.docId));
    if (!doc || doc.ownerId !== userId) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    await dao.deleteByIdForOwner(String(req.params.docId), userId);
    return res.status(204).end();
  });
}
`,
      },
    ],
  },

  // =========================================================================
  // 06. IDOR on Private Export Download vs Cross-File Policy Helper
  // =========================================================================
  {
    id: 'HO3-06-IDOR-EXPORT-VULN',
    title: 'Authenticated Export Download Route Missing Owner Validation',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Authenticated route fetches export metadata by req.params.exportId and streams the file without validating export.userId.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-06-IDOR-EXPORT-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/exports.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'router.get("/api/exports/:exportId", requireSession, ...)',
    files: [
      {
        path: 'src/middleware/session.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireSession(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session?.accountId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/routes/exports.ts',
        content: `import express from 'express';
import { requireSession } from '../middleware/session';

export function buildExportRouter(db: any) {
  const router = express.Router();
  router.get('/api/exports/:exportId', requireSession, async (req, res) => {
    const job = await db.collection('exports').findOne({ _id: String(req.params.exportId) });
    if (!job) return res.status(404).end();
    return res.json({ downloadUrl: job.signedUrl, rows: job.rows });
  });
  return router;
}
`,
      },
    ],
  },
  {
    id: 'HO3-06-IDOR-EXPORT-CLEAN',
    title: 'Authenticated Export Download Protected by Cross-File Policy Helper (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Delegates ownership verification to cross-file canAccessExport(job, accountId) before returning response.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-06-IDOR-EXPORT-VULN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/exports.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'canAccessExport checks job.accountId === accountId',
    files: [
      {
        path: 'src/middleware/session.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireSession(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session?.accountId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/auth/exportPolicy.ts',
        content: `export function canAccessExport(job: { accountId: string } | null, accountId: string): boolean {
  return Boolean(job && job.accountId === accountId);
}
`,
      },
      {
        path: 'src/routes/exports.ts',
        content: `import express from 'express';
import { requireSession } from '../middleware/session';
import { canAccessExport } from '../auth/exportPolicy';

export function buildExportRouter(db: any) {
  const router = express.Router();
  router.get('/api/exports/:exportId', requireSession, async (req, res) => {
    const job = await db.collection('exports').findOne({ _id: String(req.params.exportId) });
    const accountId = String((req as any).session.accountId);
    if (!canAccessExport(job, accountId)) return res.status(403).end();
    return res.json({ downloadUrl: job.signedUrl, rows: job.rows });
  });
  return router;
}
`,
      },
    ],
  },

  // =========================================================================
  // 07. SQL Injection Through Try/Catch Query Builder vs Parameterized Query
  // =========================================================================
  {
    id: 'HO3-07-SQLI-TRYCATCH-VULN',
    title: 'Multi-File SQL Injection Constructed Inside Try/Catch Block',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Route extracts filter in try/catch and forwards to repository interpolating SQL string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-07-SQLI-TRYCATCH-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/db/ticketRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'this.client.query(`SELECT * FROM tickets WHERE status = \'${status}\'`)',
    files: [
      {
        path: 'src/db/ticketRepo.ts',
        content: `export class TicketRepo {
  constructor(private readonly client: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {}
  async listByStatus(status: string) {
    return this.client.query(\`SELECT id, subject FROM tickets WHERE status = '\${status}'\`);
  }
}
`,
      },
      {
        path: 'src/routes/tickets.ts',
        content: `import express from 'express';
import { TicketRepo } from '../db/ticketRepo';

export function mountTickets(app: express.Application, client: any) {
  const repo = new TicketRepo(client);
  app.get('/api/tickets', async (req, res) => {
    let status = 'open';
    try {
      if (req.query.status) status = String(req.query.status);
    } catch {
      status = 'open';
    }
    const rows = await repo.listByStatus(status);
    res.json(rows);
  });
}
`,
      },
    ],
  },
  {
    id: 'HO3-07-SQLI-TRYCATCH-CLEAN',
    title: 'Parameterized SQL Query Inside Try/Catch Flow (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Uses positional placeholder $1 with parameter array in TicketRepo.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-07-SQLI-TRYCATCH-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/db/ticketRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedEvidence: 'this.client.query("SELECT id, subject FROM tickets WHERE status = $1", [status])',
    files: [
      {
        path: 'src/db/ticketRepo.ts',
        content: `export class TicketRepo {
  constructor(private readonly client: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {}
  async listByStatus(status: string) {
    return this.client.query('SELECT id, subject FROM tickets WHERE status = $1', [status]);
  }
}
`,
      },
      {
        path: 'src/routes/tickets.ts',
        content: `import express from 'express';
import { TicketRepo } from '../db/ticketRepo';

export function mountTickets(app: express.Application, client: any) {
  const repo = new TicketRepo(client);
  app.get('/api/tickets', async (req, res) => {
    let status = 'open';
    try {
      if (req.query.status) status = String(req.query.status);
    } catch {
      status = 'open';
    }
    const rows = await repo.listByStatus(status);
    res.json(rows);
  });
}
`,
      },
    ],
  },

  // =========================================================================
  // 08. Cross-File SSRF Through Branch Assignment vs Host Allowlist
  // =========================================================================
  {
    id: 'HO3-08-SSRF-BRANCH-VULN',
    title: 'Cross-File SSRF via Branch-Assigned Endpoint Into fetch()',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Conditionally overrides default webhook URL with req.body.callbackUrl and fetches via helper.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-08-SSRF-BRANCH-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/lib/httpClient.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedSeverity: 'High',
    expectedEvidence: 'fetch(targetUrl)',
    files: [
      {
        path: 'src/lib/httpClient.ts',
        content: `export async function probeWebhook(targetUrl: string) {
  const resp = await fetch(targetUrl);
  return resp.status;
}
`,
      },
      {
        path: 'src/routes/webhooks.ts',
        content: `import express from 'express';
import { probeWebhook } from '../lib/httpClient';

const router = express.Router();
router.post('/api/webhooks/test', async (req, res) => {
  let endpoint = 'https://hooks.example.com/default';
  if (req.body.callbackUrl) {
    endpoint = String(req.body.callbackUrl);
  }
  const code = await probeWebhook(endpoint);
  res.json({ code });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-08-SSRF-BRANCH-CLEAN',
    title: 'Cross-File Webhook Probe With Strict Host Allowlist (Clean Control)',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Validates parsed URL hostname against a fixed allowlist Set before fetching.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-08-SSRF-BRANCH-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/lib/httpClient.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedEvidence: 'ALLOWED_HOSTS.has(parsed.hostname)',
    files: [
      {
        path: 'src/lib/httpClient.ts',
        content: `const ALLOWED_HOSTS = new Set(['hooks.example.com', 'api.partner.example']);
export async function probeWebhook(targetUrl: string) {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error('Disallowed webhook host');
  }
  const resp = await fetch(parsed.toString());
  return resp.status;
}
`,
      },
      {
        path: 'src/routes/webhooks.ts',
        content: `import express from 'express';
import { probeWebhook } from '../lib/httpClient';

const router = express.Router();
router.post('/api/webhooks/test', async (req, res) => {
  const endpoint = String(req.body.callbackUrl || 'https://hooks.example.com/default');
  const code = await probeWebhook(endpoint);
  res.json({ code });
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 09. Cross-File Path Traversal via decodeURIComponent vs Containment
  // =========================================================================
  {
    id: 'HO3-09-PATH-DECODE-VULN',
    title: 'Cross-File Path Traversal via decodeURIComponent Into fs.promises.readFile',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Decodes query parameter and joins into base directory without prefix containment check.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-09-PATH-DECODE-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/storage/templateLoader.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedSeverity: 'High',
    expectedEvidence: 'fs.promises.readFile(targetPath, "utf8")',
    files: [
      {
        path: 'src/storage/templateLoader.ts',
        content: `import fs from 'fs';
import path from 'path';

const TEMPLATE_DIR = '/srv/app/templates';

export async function loadTemplateFile(name: string): Promise<string> {
  const targetPath = path.join(TEMPLATE_DIR, name);
  return fs.promises.readFile(targetPath, 'utf8');
}
`,
      },
      {
        path: 'src/routes/templates.ts',
        content: `import express from 'express';
import { loadTemplateFile } from '../storage/templateLoader';

const router = express.Router();
router.get('/api/templates', async (req, res) => {
  const file = decodeURIComponent(String(req.query.name || 'welcome.html'));
  const content = await loadTemplateFile(file);
  res.type('text/plain').send(content);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-09-PATH-DECODE-CLEAN',
    title: 'Cross-File Path Containment With path.resolve + startsWith (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Resolves canonical path and enforces prefix containment within TEMPLATE_DIR before reading.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-09-PATH-DECODE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/storage/templateLoader.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedEvidence: 'resolved.startsWith(BASE + path.sep)',
    files: [
      {
        path: 'src/storage/templateLoader.ts',
        content: `import fs from 'fs';
import path from 'path';

const TEMPLATE_DIR = path.resolve('/srv/app/templates');

export async function loadTemplateFile(name: string): Promise<string> {
  const resolved = path.resolve(TEMPLATE_DIR, path.basename(name));
  if (!resolved.startsWith(TEMPLATE_DIR + path.sep)) {
    throw new Error('Invalid template path');
  }
  return fs.promises.readFile(resolved, 'utf8');
}
`,
      },
      {
        path: 'src/routes/templates.ts',
        content: `import express from 'express';
import { loadTemplateFile } from '../storage/templateLoader';

const router = express.Router();
router.get('/api/templates', async (req, res) => {
  const file = decodeURIComponent(String(req.query.name || 'welcome.html'));
  const content = await loadTemplateFile(file);
  res.type('text/plain').send(content);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 10. Cross-File DOM XSS via location.hash vs DOMPurify.sanitize
  // =========================================================================
  {
    id: 'HO3-10-DOMXSS-HASH-VULN',
    title: 'Cross-File DOM XSS Writing location.hash Into dangerouslySetInnerHTML',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description: 'Helper module reads window.location.hash and returns it unsanitized into a React component rendering dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-10-DOMXSS-HASH-CLEAN',
    complexity: 'cross_file',
    scanMode: 'frontend',
    expectedFile: 'src/client/Banner.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-XSS-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'dangerouslySetInnerHTML={{ __html: bannerHtml }}',
    files: [
      {
        path: 'src/client/hashReader.ts',
        content: `export function readHashBanner(): string {
  return decodeURIComponent(window.location.hash.slice(1));
}
`,
      },
      {
        path: 'src/client/Banner.tsx',
        content: `import React from 'react';
import { readHashBanner } from './hashReader';

export function Banner() {
  const bannerHtml = readHashBanner();
  return <div dangerouslySetInnerHTML={{ __html: bannerHtml }} />;
}
`,
      },
    ],
  },
  {
    id: 'HO3-10-DOMXSS-HASH-CLEAN',
    title: 'Cross-File DOMPurify Sanitized location.hash Banner (Clean Control)',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description: 'Helper module sanitizes decoded hash with DOMPurify.sanitize() before React dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-10-DOMXSS-HASH-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'frontend',
    expectedFile: 'src/client/Banner.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-XSS-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedEvidence: 'DOMPurify.sanitize(...) proven across modules',
    files: [
      {
        path: 'src/client/hashReader.ts',
        content: `import DOMPurify from 'dompurify';

export function readHashBanner(): string {
  const raw = decodeURIComponent(window.location.hash.slice(1));
  return DOMPurify.sanitize(raw);
}
`,
      },
      {
        path: 'src/client/Banner.tsx',
        content: `import React from 'react';
import { readHashBanner } from './hashReader';

export function Banner() {
  const bannerHtml = readHashBanner();
  return <div dangerouslySetInnerHTML={{ __html: bannerHtml }} />;
}
`,
      },
    ],
  },

  // =========================================================================
  // 11. Open Redirect via Promise.then() Chain vs Relative-Path Allowlist
  // =========================================================================
  {
    id: 'HO3-11-REDIRECT-PROMISE-VULN',
    title: 'Open Redirect Propagated Through Promise.resolve().then() Chain',
    category: 'Injection',
    subcategory: 'Open Redirect',
    description: 'req.query.next flows through Promise.resolve().then() directly into res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-11-REDIRECT-PROMISE-CLEAN',
    complexity: 'function_arg_return',
    scanMode: 'backend',
    expectedFile: 'src/routes/sso.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.redirect(dest)',
    files: [
      {
        path: 'src/routes/sso.ts',
        content: `import express from 'express';

const router = express.Router();
router.get('/sso/callback', (req, res) => {
  Promise.resolve(String(req.query.next || '/home')).then((dest) => {
    res.redirect(dest);
  });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'HO3-11-REDIRECT-PROMISE-CLEAN',
    title: 'Open Redirect Prevented via Static Route Map (Clean Control)',
    category: 'Injection',
    subcategory: 'Open Redirect',
    description: 'Maps user redirect key through a fixed map of internal routes before calling res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-11-REDIRECT-PROMISE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/sso.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedEvidence: 'Static route allowlist map',
    files: [
      {
        path: 'src/routes/sso.ts',
        content: `import express from 'express';

const SAFE_DESTINATIONS: Record<string, string> = {
  home: '/home',
  billing: '/billing',
  settings: '/settings',
};

const router = express.Router();
router.get('/sso/callback', (req, res) => {
  const key = String(req.query.next || 'home');
  const dest = Object.prototype.hasOwnProperty.call(SAFE_DESTINATIONS, key)
    ? SAFE_DESTINATIONS[key]
    : '/home';
  res.redirect(dest);
});
export default router;
`,
      },
    ],
  },

  // =========================================================================
  // 12. JWT Unverified Decode vs Strict RS256 Verification
  // =========================================================================
  {
    id: 'HO3-12-JWT-DECODE-VULN',
    title: 'Auth Middleware Trusting jwt.decode() Without Signature Verification',
    category: 'Auth & Authz',
    subcategory: 'JWT Verification',
    description: 'Uses jwt.decode() instead of jwt.verify() to populate req.user from Bearer header.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO3-12-JWT-DECODE-CLEAN',
    complexity: 'direct',
    scanMode: 'backend',
    expectedFile: 'src/middleware/jwtGuard.ts',
    expectedRuleIds: ['BE-JWT-UNVERIFIED'],
    expectedVulnFamilies: ['jwt-unverified'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: 'jwt.decode(token)',
    files: [
      {
        path: 'src/middleware/jwtGuard.ts',
        content: `import jwt from 'jsonwebtoken';
import type { Request, Response, NextFunction } from 'express';

export function jwtGuard(req: Request, res: Response, next: NextFunction) {
  const token = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  const claims = jwt.decode(token);
  if (!claims) return res.status(401).end();
  (req as any).user = claims;
  return next();
}
`,
      },
    ],
  },
  {
    id: 'HO3-12-JWT-DECODE-CLEAN',
    title: 'Auth Middleware Enforcing jwt.verify() With Pinned RS256 Algorithm (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'JWT Verification',
    description: 'Verifies Bearer token signature with jwt.verify() and explicit algorithms: ["RS256"].',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO3-12-JWT-DECODE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/middleware/jwtGuard.ts',
    expectedRuleIds: ['BE-JWT-UNVERIFIED', 'BE-JWT-ALG-NONE'],
    expectedVulnFamilies: ['jwt-unverified'],
    expectedEvidence: 'jwt.verify(token, publicKey, { algorithms: ["RS256"] })',
    files: [
      {
        path: 'src/middleware/jwtGuard.ts',
        content: `import jwt from 'jsonwebtoken';
import type { Request, Response, NextFunction } from 'express';

export function jwtGuard(publicKey: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const token = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
    try {
      const claims = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
      (req as any).user = claims;
      return next();
    } catch {
      return res.status(401).end();
    }
  };
}
`,
      },
    ],
  },
];
