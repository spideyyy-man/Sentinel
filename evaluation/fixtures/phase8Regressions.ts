import type { SyntheticFixtureCase } from '../types';

/**
 * Phase 8 Permanent Development Regression Fixtures (`synthetic-v4` additions).
 *
 * Covers:
 * 1. Converted regression pairs from the two exposed `heldout-v2` misses
 *    (`HO2-03-CMDI-BRANCH-VULN` and `HO2-10-IDOR-INVOICE-VULN`), kept separate
 *    from frozen `heldout-v2` and frozen `synthetic-v3`.
 * 2. Branch-sensitive command injection & Node.js `child_process` execution semantics:
 *    - `switch` fallthrough, dead/unreachable branch pruning (`if (false)`),
 *    - `util.promisify(exec)`, `spawn(..., { shell: true })` vs `spawn` safe array,
 *    - `execFile('sh', ['-c', ...])` vs strict anchored allowlist regex.
 * 3. Cross-file authorization relationship modeling & IDOR:
 *    - Multi-tier router -> middleware -> controller -> service -> DAO,
 *    - Tenant-scoped queries, privileged admin vs non-privileged horizontal role checks,
 *    - Post-disclosure authorization check, cross-file authorization helper,
 *    - Public unauthenticated `:id` catalog route (non-FP control).
 */
export const PHASE8_REGRESSION_FIXTURES: SyntheticFixtureCase[] = [
  // ── 1. Converted HO2-03 Regression Pair (Branch + Promise Executor Command Injection) ──
  {
    id: 'P8-HO203-CMDI-PROMISE-VULN',
    title: 'Branch-Dependent Shell Command Into Imported Promise-Wrapped exec() (Vulnerable)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description:
      'Converted from exposed heldout-v2 HO2-03: conditional += append of req.query.ref flows into imported helper wrapping child_process.exec inside new Promise executor.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-HO203-CMDI-EXECFILE-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/workers/repoRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec(fullCmd, (err, stdout) => ...)',
    files: [
      {
        path: 'src/workers/repoRunner.ts',
        content: `import { exec } from 'child_process';

export function inspectHistory(fullCmd: string): Promise<string> {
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
        path: 'src/routes/history.ts',
        content: `import express from 'express';
import { inspectHistory } from '../workers/repoRunner';

const router = express.Router();
router.get('/history', async (req, res) => {
  let command = 'git log -n 5';
  if (req.query.ref) {
    command += ' ' + String(req.query.ref);
  }
  const output = await inspectHistory(command);
  res.type('text/plain').send(output);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-HO203-CMDI-EXECFILE-CLEAN',
    title: 'Safe execFile() With Constant Executable, shell: false, and Strict Regex (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description:
      'Clean counterpart to P8-HO203-CMDI-PROMISE-VULN: validates ref with strict anchored regex and passes discrete arg array to execFile with shell: false.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-HO203-CMDI-PROMISE-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/workers/repoRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'execFile("git", ["log", "-n", "5", ref], { shell: false })',
    files: [
      {
        path: 'src/workers/repoRunner.ts',
        content: `import { execFile } from 'child_process';

export function inspectHistorySafe(ref: string): Promise<string> {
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
        path: 'src/routes/history.ts',
        content: `import express from 'express';
import { inspectHistorySafe } from '../workers/repoRunner';

const router = express.Router();
router.get('/history', async (req, res) => {
  const ref = String(req.query.ref || 'HEAD');
  if (!/^[a-zA-Z0-9._/-]{1,64}$/.test(ref) || ref.startsWith('-')) {
    return res.status(400).json({ error: 'Invalid ref' });
  }
  const output = await inspectHistorySafe(ref);
  return res.type('text/plain').send(output);
});
export default router;
`,
      },
    ],
  },

  // ── 2. Converted HO2-10 Regression Pair (Cross-File Invoice IDOR vs Owner-Scoped DAO) ──
  {
    id: 'P8-HO210-IDOR-INVOICE-VULN',
    title: 'Cross-File Authenticated Invoice Route Missing Owner Check (Vulnerable)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description:
      'Converted from exposed heldout-v2 HO2-10: requireLogin checks (req as any).session?.userId, factory controller delegates req.params.invoiceId to InvoiceDAO without owner scoping.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-HO210-IDOR-INVOICE-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/invoices.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'app.get("/api/invoices/:invoiceId", requireLogin, ctrl.getInvoice)',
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
        path: 'src/controllers/invoiceController.ts',
        content: `import type { Request, Response } from 'express';
import { InvoiceDAO } from '../dao/invoiceDao';

export function createInvoiceController(db: any) {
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
        path: 'src/routes/invoices.ts',
        content: `import express from 'express';
import { requireLogin } from '../middleware/requireLogin';
import { createInvoiceController } from '../controllers/invoiceController';

export function mountInvoices(app: express.Application, db: any) {
  const ctrl = createInvoiceController(db);
  app.get('/api/invoices/:invoiceId', requireLogin, ctrl.getInvoice);
}
`,
      },
    ],
  },
  {
    id: 'P8-HO210-IDOR-INVOICE-CLEAN',
    title: 'Cross-File Authenticated Invoice Route With Owner-Scoped DAO (Clean)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description:
      'Clean counterpart to P8-HO210-IDOR-INVOICE-VULN: passes session userId alongside invoiceId into owner-scoped DAO query.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-HO210-IDOR-INVOICE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/invoices.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'findOne({ _id: String(invoiceId), ownerId: String(ownerId) })',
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
        path: 'src/controllers/invoiceController.ts',
        content: `import type { Request, Response } from 'express';
import { InvoiceDAO } from '../dao/invoiceDao';

export function createInvoiceController(db: any) {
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
        path: 'src/routes/invoices.ts',
        content: `import express from 'express';
import { requireLogin } from '../middleware/requireLogin';
import { createInvoiceController } from '../controllers/invoiceController';

export function mountInvoices(app: express.Application, db: any) {
  const ctrl = createInvoiceController(db);
  app.get('/api/invoices/:invoiceId', requireLogin, ctrl.getInvoice);
}
`,
      },
    ],
  },

  // ── 3. Command Injection: Switch Fallthrough, Dead Branch, Promisify, spawn shell:true vs safe array ──
  {
    id: 'P8-CMDI-SWITCH-FALLTHROUGH-VULN',
    title: 'Command Injection Through Switch Fallthrough Into promisify(exec) (Vulnerable)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Switch case falls through and builds shell command string passed to util.promisify(exec).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-CMDI-SWITCH-ALLOWLIST-CLEAN',
    complexity: 'reassignment',
    scanMode: 'backend',
    expectedFile: 'src/routes/diag.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'execAsync(cmd)',
    files: [
      {
        path: 'src/routes/diag.ts',
        content: `import express from 'express';
import { exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);
const router = express.Router();

router.get('/diag', async (req, res) => {
  let cmd = 'uptime';
  switch (req.query.mode) {
    case 'full':
    case 'host':
      cmd = 'ping -c 1 ' + String(req.query.target || '127.0.0.1');
      break;
    default:
      cmd = 'uptime';
  }
  const { stdout } = await execAsync(cmd);
  res.send(stdout);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-SWITCH-ALLOWLIST-CLEAN',
    title: 'Constant Switch Allowlist Passed to promisify(exec) (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'User input only selects among hardcoded constant commands; no attacker string enters execAsync.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-CMDI-SWITCH-FALLTHROUGH-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/routes/diag.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'Only static literal command strings reach execAsync()',
    files: [
      {
        path: 'src/routes/diag.ts',
        content: `import express from 'express';
import { exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);
const router = express.Router();

router.get('/diag', async (req, res) => {
  let cmd = 'uptime';
  switch (req.query.mode) {
    case 'disk':
      cmd = 'df -h';
      break;
    case 'mem':
      cmd = 'free -m';
      break;
    default:
      cmd = 'uptime';
  }
  const { stdout } = await execAsync(cmd);
  res.send(stdout);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-DEAD-BRANCH-CLEAN',
    title: 'Dead Unreachable Branch Taint Assignment Must Not Flag exec() (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Statically unreachable if (false) branch assigns user input; reachable path executes constant command.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/routes/healthCheck.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'Dead branch pruned statically',
    files: [
      {
        path: 'src/routes/healthCheck.ts',
        content: `import express from 'express';
import { execSync } from 'child_process';

const router = express.Router();
router.get('/health/version', (req, res) => {
  let cmd = 'node -v';
  if (false) {
    cmd = 'echo ' + String(req.query.tag);
  }
  const out = execSync(cmd, { encoding: 'utf8' });
  res.send(out);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-SPAWN-SHELL-TRUE-VULN',
    title: 'child_process.spawn() With shell: true and Tainted Arg (Vulnerable)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Fixed executable passed to spawn(), but shell: true causes untrusted arg array element to undergo shell interpretation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-CMDI-SPAWN-SAFE-ARRAY-CLEAN',
    complexity: 'direct',
    scanMode: 'backend',
    expectedFile: 'src/routes/convert.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'spawn("convert", [inputName, "out.png"], { shell: true })',
    files: [
      {
        path: 'src/routes/convert.ts',
        content: `import express from 'express';
import { spawn } from 'child_process';

const router = express.Router();
router.post('/convert', (req, res) => {
  const format = String(req.body.format || 'png');
  const child = spawn('convert', ['input.bmp', format], { shell: true });
  child.on('close', () => res.json({ ok: true }));
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-SPAWN-SAFE-ARRAY-CLEAN',
    title: 'child_process.spawn() With Fixed Binary and Shell Disabled (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Fixed executable passed to spawn() with discrete argument array and shell omitted (disabled by default in Node.js).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-CMDI-SPAWN-SHELL-TRUE-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/routes/convert.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'spawn("convert", ["input.bmp", format]) without shell',
    files: [
      {
        path: 'src/routes/convert.ts',
        content: `import express from 'express';
import { spawn } from 'child_process';

const router = express.Router();
router.post('/convert', (req, res) => {
  const format = String(req.body.format || 'png');
  const child = spawn('convert', ['input.bmp', format]);
  child.on('close', () => res.json({ ok: true }));
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-SH-DASH-C-VULN',
    title: 'execFile("sh", ["-c", tainted]) Shell Interpreter Bypass (Vulnerable)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Uses execFile with shell: false, but invokes /bin/sh -c directly with user input.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-CMDI-STRICT-REGEX-CLEAN',
    complexity: 'direct',
    scanMode: 'backend',
    expectedFile: 'src/routes/runTask.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'execFile("/bin/sh", ["-c", script])',
    files: [
      {
        path: 'src/routes/runTask.ts',
        content: `import express from 'express';
import { execFile } from 'child_process';

const router = express.Router();
router.post('/tasks/run', (req, res) => {
  const job = String(req.body.job || '');
  execFile('/bin/sh', ['-c', 'run-job ' + job], (err, stdout) => {
    if (err) return res.status(500).end();
    return res.send(stdout);
  });
});
export default router;
`,
      },
    ],
  },
  {
    id: 'P8-CMDI-STRICT-REGEX-CLEAN',
    title: 'Strict Anchored Allowlist Regex Guarding Shell Argument (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Validates user job ID strictly against /^[a-zA-Z0-9_-]{1,32}$/ with early return before running command.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-CMDI-SH-DASH-C-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/runTask.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'Early return regex guard /^[a-zA-Z0-9_-]{1,32}$/',
    files: [
      {
        path: 'src/routes/runTask.ts',
        content: `import express from 'express';
import { exec } from 'child_process';

const router = express.Router();
router.post('/tasks/run', (req, res) => {
  const job = String(req.body.job || '');
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(job)) {
    return res.status(400).json({ error: 'Invalid job ID' });
  }
  exec('run-job ' + job, (err, stdout) => {
    if (err) return res.status(500).end();
    return res.send(stdout);
  });
});
export default router;
`,
      },
    ],
  },

  // ── 4. Authorization Relationship Modeling & IDOR ──
  {
    id: 'P8-IDOR-WRONG-ROLE-VULN',
    title: 'Non-Privileged Role Check Does Not Prevent Horizontal IDOR (Vulnerable)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Route verifies req.user.role === "member" (non-privileged horizontal role) without checking order ownership.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-IDOR-ADMIN-ROLE-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/orders.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'Non-privileged role check without object ownership verification',
    files: [
      {
        path: 'src/middleware/auth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireMember(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user || (req as any).user.role !== 'member') {
    return res.status(403).end();
  }
  return next();
}
`,
      },
      {
        path: 'src/services/orderRepo.ts',
        content: `export class OrderRepo {
  constructor(private readonly db: any) {}
  async findOrder(orderId: string) {
    return this.db.collection('orders').findOne({ _id: orderId });
  }
}
`,
      },
      {
        path: 'src/routes/orders.ts',
        content: `import express from 'express';
import { requireMember } from '../middleware/auth';
import { OrderRepo } from '../services/orderRepo';

export function buildOrderRoutes(db: any) {
  const router = express.Router();
  const repo = new OrderRepo(db);
  router.get('/api/orders/:orderId', requireMember, async (req, res) => {
    const order = await repo.findOrder(String(req.params.orderId));
    return res.json(order);
  });
  return router;
}
`,
      },
    ],
  },
  {
    id: 'P8-IDOR-ADMIN-ROLE-CLEAN',
    title: 'Privileged Admin Role Middleware Protecting Admin Order Lookup (Clean)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Middleware enforces privileged role === "admin" before loading any order by ID.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-IDOR-WRONG-ROLE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/orders.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'requireAdmin middleware restricts route to admin role',
    files: [
      {
        path: 'src/middleware/auth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user || (req as any).user.role !== 'admin') {
    return res.status(403).end();
  }
  return next();
}
`,
      },
      {
        path: 'src/services/orderRepo.ts',
        content: `export class OrderRepo {
  constructor(private readonly db: any) {}
  async findOrder(orderId: string) {
    return this.db.collection('orders').findOne({ _id: orderId });
  }
}
`,
      },
      {
        path: 'src/routes/orders.ts',
        content: `import express from 'express';
import { requireAdmin } from '../middleware/auth';
import { OrderRepo } from '../services/orderRepo';

export function buildOrderRoutes(db: any) {
  const router = express.Router();
  const repo = new OrderRepo(db);
  router.get('/api/admin/orders/:orderId', requireAdmin, async (req, res) => {
    const order = await repo.findOrder(String(req.params.orderId));
    return res.json(order);
  });
  return router;
}
`,
      },
    ],
  },
  {
    id: 'P8-IDOR-POST-DISCLOSURE-VULN',
    title: 'Ownership Check Executed After Response Disclosure (Vulnerable)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Controller sends res.json(record) BEFORE checking record.ownerId !== req.user.id.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P8-IDOR-TENANT-SCOPE-CLEAN',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/records.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'res.json(record) precedes ownership comparison',
    files: [
      {
        path: 'src/middleware/requireAuth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user?.id) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/routes/records.ts',
        content: `import express from 'express';
import { requireAuth } from '../middleware/requireAuth';

export function mountRecordRoutes(app: express.Application, db: any) {
  app.get('/api/records/:recordId', requireAuth, async (req, res) => {
    const record = await db.collection('records').findOne({ _id: String(req.params.recordId) });
    res.json(record);
    if (record && record.ownerId !== (req as any).user.id) {
      console.warn('Unauthorized access attempt');
    }
  });
}
`,
      },
    ],
  },
  {
    id: 'P8-IDOR-TENANT-SCOPE-CLEAN',
    title: 'Tenant-Scoped Cross-File Repository Query (Clean)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Authenticated controller extracts req.user.tenantId and scopes the repository lookup by both recordId and tenantId.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P8-IDOR-POST-DISCLOSURE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/records.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'findOne({ _id: String(recordId), tenantId: String(tenantId) })',
    files: [
      {
        path: 'src/middleware/requireAuth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user?.tenantId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/dao/recordDao.ts',
        content: `export class RecordDAO {
  constructor(private readonly db: any) {}
  async findInTenant(recordId: string, tenantId: string) {
    return this.db.collection('records').findOne({ _id: String(recordId), tenantId: String(tenantId) });
  }
}
`,
      },
      {
        path: 'src/routes/records.ts',
        content: `import express from 'express';
import { requireAuth } from '../middleware/requireAuth';
import { RecordDAO } from '../dao/recordDao';

export function mountRecordRoutes(app: express.Application, db: any) {
  const dao = new RecordDAO(db);
  app.get('/api/records/:recordId', requireAuth, async (req, res) => {
    const tenantId = String((req as any).user.tenantId);
    const record = await dao.findInTenant(String(req.params.recordId), tenantId);
    if (!record) return res.status(404).end();
    return res.json(record);
  });
}
`,
      },
    ],
  },
  {
    id: 'P8-IDOR-CROSSFILE-AUTH-HELPER-CLEAN',
    title: 'Cross-File Authorization Helper Verifying Resource Ownership (Clean)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Controller loads invoice via DAO and delegates ownership verification to imported assertInvoiceAccess helper before returning response.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'cross_file',
    scanMode: 'backend',
    expectedFile: 'src/routes/receipts.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'assertReceiptOwner(receipt, userId) compares receipt.ownerId !== userId',
    files: [
      {
        path: 'src/middleware/auth.ts',
        content: `import type { Request, Response, NextFunction } from 'express';
export function requireSession(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session?.userId) return res.status(401).end();
  return next();
}
`,
      },
      {
        path: 'src/auth/receiptPolicy.ts',
        content: `export function assertReceiptOwner(receipt: { ownerId: string } | null, userId: string): boolean {
  if (!receipt) return false;
  return receipt.ownerId === userId;
}
`,
      },
      {
        path: 'src/routes/receipts.ts',
        content: `import express from 'express';
import { requireSession } from '../middleware/auth';
import { assertReceiptOwner } from '../auth/receiptPolicy';

export function mountReceipts(app: express.Application, db: any) {
  app.get('/api/receipts/:receiptId', requireSession, async (req, res) => {
    const receipt = await db.collection('receipts').findOne({ _id: String(req.params.receiptId) });
    const userId = String((req as any).session.userId);
    if (!assertReceiptOwner(receipt, userId)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    return res.json(receipt);
  });
}
`,
      },
    ],
  },
  {
    id: 'P8-IDOR-PUBLIC-CATALOG-CLEAN',
    title: 'Public Unauthenticated Product Catalog Route With :id Param (Clean)',
    category: 'Auth & Authz',
    subcategory: 'Broken Object Level Authorization (IDOR)',
    description: 'Public read-only product listing by :id has no authenticated principal or protected private resource boundary and must not trigger IDOR.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/routes/catalog.ts',
    expectedRuleIds: ['TAINT-IDOR-BOLA', 'BE-IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor-bola'],
    expectedEvidence: 'Public catalog read without private user/tenant boundary',
    files: [
      {
        path: 'src/routes/catalog.ts',
        content: `import express from 'express';

export function mountCatalog(app: express.Application, db: any) {
  app.get('/api/public/catalog/:productId', async (req, res) => {
    const item = await db.collection('catalog_products').findOne({ _id: String(req.params.productId), published: true });
    if (!item) return res.status(404).json({ error: 'Not found' });
    return res.json(item);
  });
}
`,
      },
    ],
  },
];
