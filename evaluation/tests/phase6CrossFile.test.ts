import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { IngestedFile } from '../../shared/types';
import { buildProjectTaintGraph } from '../../server/engine/taintGraph';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import {
  computeScannerIdentity,
  ensureVersionedDatasetManifests,
  getHeldoutV1Fixtures,
  getSyntheticV1Fixtures,
  getSyntheticV2Fixtures,
} from '../datasets/datasetRegistry';
import { compareEvaluationRuns, aggregateSyntheticMetrics } from '../runners/metricsEngine';
import type { EvaluationRunReport, FixtureCaseOutcome } from '../types';

function makeFile(filePath: string, content: string): IngestedFile {
  return {
    path: filePath,
    content,
    size: Buffer.byteLength(content, 'utf8'),
  };
}

function makeIngestion(name: string, files: IngestedFile[]) {
  return {
    projectName: name,
    sourceType: 'zip' as const,
    sourceLabel: name,
    files,
    totalFilesSeen: files.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: files.reduce((s, f) => s + f.size, 0),
  };
}

describe('Phase 6 — Evaluation Integrity & Dataset Versioning', () => {
  it('enforces frozen dataset manifests (synthetic-v1, heldout-v1, official-benchmarks-v1) without drift', () => {
    const { manifests } = ensureVersionedDatasetManifests();
    assert.equal(manifests['synthetic-v1'].frozen, true);
    assert.equal(manifests['synthetic-v1'].totalCases, 54);
    assert.equal(manifests['synthetic-v1'].supportedCases, 52);
    assert.equal(manifests['synthetic-v1'].excludedCases, 2);

    assert.equal(manifests['heldout-v1'].frozen, true);
    assert.equal(manifests['heldout-v1'].totalCases, 16);
    assert.equal(manifests['heldout-v1'].supportedCases, 16);

    assert.equal(manifests['official-benchmarks-v1'].frozen, true);
    assert.equal(manifests['official-benchmarks-v1'].totalCases, 23);

    // synthetic-v2 expands with Stage C REG-* (7) + Phase 6 XF-* (14) = 75 total (73 supported)
    assert.equal(manifests['synthetic-v2'].totalCases, 75);
    assert.equal(manifests['synthetic-v2'].supportedCases, 73);
    assert.equal(getSyntheticV1Fixtures().length, 54);
    assert.equal(getSyntheticV2Fixtures().length, 75);
    assert.equal(getHeldoutV1Fixtures().length, 16);

    const identity = computeScannerIdentity();
    assert.match(identity.engineSourceSha256, /^[0-9a-f]{64}$/);
    assert.ok(identity.engineFilesHashed >= 10);
  });

  it('computes matched-fixture deltas and warns on unequal synthetic corpus sizes', () => {
    const mkCase = (
      id: string,
      classification: FixtureCaseOutcome['classification'],
      expectedResult: 'vulnerable' | 'clean' = 'vulnerable',
    ): FixtureCaseOutcome => ({
      fixtureId: id,
      title: id,
      category: 'Injection',
      subcategory: 'SQL Injection',
      complexity: 'direct',
      supportStatus: 'supported',
      expectedResult,
      classification,
      matchedFindings:
        classification === 'TP'
          ? [{ id: 'f1', title: 'SQL Injection', file: 'a.ts', line: 1, severity: 'Critical', fingerprint: 'fp1' }]
          : [],
      unexpectedFindings:
        classification === 'FP'
          ? [{ id: 'f2', title: 'SQL Injection', file: 'a.ts', line: 1, severity: 'Critical', fingerprint: 'fp2' }]
          : [],
      durationMs: 1,
      notes: '',
    });

    const mkReport = (runId: string, cases: FixtureCaseOutcome[]): EvaluationRunReport => {
      const agg = aggregateSyntheticMetrics(cases);
      return {
        runId,
        createdAt: new Date().toISOString(),
        profile: 'synthetic',
        randomSeed: 20260401,
        offlineOsv: true,
        sentinelVersion: '1.1.0-phase6',
        environment: { nodeVersion: process.version, platform: process.platform, arch: process.arch, externalTools: [] },
        syntheticMetrics: {
          overallSupported: agg.overallSupported,
          byCategory: agg.byCategory,
          byComplexity: agg.byComplexity,
          cases,
        },
        benchmarkMetrics: {
          overallSupportedStatic: agg.overallSupported,
          byRepository: {},
          byKind: {},
          outcomes: [],
        },
        repositories: [],
        categoryCoverage: [],
        prioritizedWeaknesses: [],
        operationalStats: {
          totalScanDurationMs: 10,
          syntheticDurationMs: 10,
          repositoriesDurationMs: 0,
          repositoriesAttempted: 0,
          repositoriesSucceeded: 0,
          repositoriesFailed: 0,
          totalFilesAnalyzed: 3,
          totalFindingsEmitted: 2,
          peakMemoryMb: 50,
        },
      } as unknown as EvaluationRunReport;
    };

    const baseReport = mkReport('base', [
      mkCase('A', 'FN'),
      mkCase('B', 'TP'),
      mkCase('C', 'TN', 'clean'),
    ]);
    const candReport = mkReport('cand', [
      mkCase('A', 'TP'),
      mkCase('B', 'TP'),
      mkCase('C', 'TN', 'clean'),
      mkCase('D-NEW', 'TP'),
    ]);

    const cmp = compareEvaluationRuns(baseReport, candReport);
    assert.ok(cmp.matchedSyntheticDelta);
    assert.equal(cmp.matchedSyntheticDelta.matchedSupportedCases, 3);
    assert.deepEqual(cmp.matchedSyntheticDelta.candidateOnlyFixtureIds, ['D-NEW']);
    assert.deepEqual(cmp.matchedSyntheticDelta.baselineOnlyFixtureIds, []);
    assert.equal(cmp.matchedSyntheticDelta.before.tp, 1);
    assert.equal(cmp.matchedSyntheticDelta.before.fn, 1);
    assert.equal(cmp.matchedSyntheticDelta.after.tp, 2);
    assert.equal(cmp.matchedSyntheticDelta.after.fn, 0);
    assert.ok(
      cmp.matchedSyntheticDelta.corpusSizeMismatchWarning &&
        cmp.matchedSyntheticDelta.corpusSizeMismatchWarning.includes('Corpus size/label difference'),
    );
  });
});

describe('Phase 6 — Cross-File Module Indexing, Taint & Authorization Intelligence', () => {
  it('resolves re-exports, tsconfig path aliases, CJS constructor instances, and records unresolved imports cleanly', () => {
    const files: IngestedFile[] = [
      makeFile(
        'tsconfig.json',
        `{
          // comment allowed in tsconfig
          "compilerOptions": {
            "baseUrl": ".",
            "paths": { "@core/*": ["src/core/*"] }
          }
        }`,
      ),
      makeFile('src/core/sql.ts', `export function runRaw(q: string) { return db.query("SELECT * FROM t WHERE x = '" + q + "'"); }`),
      makeFile('src/core/index.ts', `export { runRaw as execLookup } from './sql';`),
      makeFile(
        'src/routes/entry.ts',
        `import { execLookup } from '@core/index';
         import { missingMod } from './does-not-exist';
         export function handle(req: any, res: any) {
           return res.json(execLookup(req.query.q));
         }`,
      ),
    ];

    const res = runLayer3SourceToSink(files, 'backend');
    assert.ok(res.metrics.pathAliasesResolved >= 1);
    assert.ok(res.metrics.reExportsResolved >= 1);
    assert.equal(res.metrics.unresolvedLocalImports, 1);
    assert.ok(res.limitations.some((l) => l.includes('could not be resolved')));
    assert.ok(
      res.detections.some((d) => d.ruleId === 'TAINT-SQL-INJECTION' && d.file === 'src/core/sql.ts'),
      'Expected cross-file SQLi through @core/* alias and barrel re-export',
    );
  });

  it('detects cross-file CommonJS constructor DAO NoSQLi and stays silent when scalar-coerced (mutation test)', () => {
    const makeDaoFiles = (coerced: boolean): IngestedFile[] => [
      makeFile(
        'app/routes/auth.js',
        `const UserDAO = require('../data/user-dao').UserDAO;
         function SessionHandler(db) {
           const userDAO = new UserDAO(db);
           this.login = (req, res) => {
             const { userName } = req.body;
             const safeName = ${coerced ? 'String(userName)' : 'userName'};
             userDAO.validateLogin(safeName, (_err, u) => res.json(u));
           };
         }
         module.exports = SessionHandler;`,
      ),
      makeFile(
        'app/data/user-dao.js',
        `function UserDAO(db) {
           const usersCol = db.collection('users');
           this.validateLogin = (userName, cb) => {
             usersCol.findOne({ userName: userName }, cb);
           };
         }
         module.exports = { UserDAO };`,
      ),
    ];

    const vulnRes = runLayer3SourceToSink(makeDaoFiles(false), 'backend');
    const hit = vulnRes.detections.find(
      (d) => d.ruleId === 'TAINT-NOSQL-INJECTION' && d.file === 'app/data/user-dao.js',
    );
    assert.ok(hit, 'Expected cross-file TAINT-NOSQL-INJECTION in app/data/user-dao.js');
    assert.ok((hit?.taintPath?.length || 0) >= 3, 'Expected multi-step cross-file taint trace');

    const cleanRes = runLayer3SourceToSink(makeDaoFiles(true), 'backend');
    assert.equal(
      cleanRes.detections.filter((d) => d.vulnFamily === 'nosql-injection').length,
      0,
      'Scalar coercion String(userName) must suppress NoSQL injection',
    );
  });

  it('distinguishes cross-file IDOR, cross-file ownership middleware, DAO owner-scoping, and unresolved middleware (Needs Review)', () => {
    const buildIdorApp = (variant: 'vuln' | 'mw-owner-check' | 'dao-owner-scope' | 'unresolved-mw'): IngestedFile[] => {
      const mwLine =
        variant === 'mw-owner-check'
          ? `const { ensureOwner } = require('./ownerMw'); app.get('/allocations/:userId', ensureOwner, handler.show);`
          : variant === 'unresolved-mw'
            ? `const { customPolicy } = require('./external-policy'); app.get('/allocations/:userId', customPolicy, handler.show);`
            : `const isLoggedIn = session.isLoggedIn; app.get('/allocations/:userId', isLoggedIn, handler.show);`;

      const handlerBody =
        variant === 'dao-owner-scope'
          ? `const { userId } = req.params; dao.getForUser(userId, req.session.userId, (_e, r) => res.json(r));`
          : `const { userId } = req.params; dao.getForUser(userId, (_e, r) => res.json(r));`;

      const daoBody =
        variant === 'dao-owner-scope'
          ? `this.getForUser = (userId, actorId, cb) => { col.find({ userId, ownerId: actorId }).toArray(cb); };`
          : `this.getForUser = (userId, cb) => { col.find({ userId: parseInt(userId, 10) }).toArray(cb); };`;

      return [
        makeFile(
          'app/routes/index.js',
          `const Session = require('./session');
           const Handler = require('./allocations');
           module.exports = (app, db) => {
             const session = new Session();
             const handler = new Handler(db);
             ${mwLine}
           };`,
        ),
        makeFile(
          'app/routes/session.js',
          `function Session() {
             this.isLoggedIn = (req, res, next) => {
               if (req.session.userId) return next();
               return res.status(401).end();
             };
           }
           module.exports = Session;`,
        ),
        makeFile(
          'app/routes/ownerMw.js',
          `function ensureOwner(req, res, next) {
             if (String(req.params.userId) !== String(req.session.userId)) return res.status(403).end();
             return next();
           }
           module.exports = { ensureOwner };`,
        ),
        makeFile(
          'app/routes/allocations.js',
          `const DAO = require('../data/allocations-dao').AllocationsDAO;
           function Handler(db) {
             const dao = new DAO(db);
             this.show = (req, res) => { ${handlerBody} };
           }
           module.exports = Handler;`,
        ),
        makeFile(
          'app/data/allocations-dao.js',
          `function AllocationsDAO(db) {
             const col = db.collection('allocations');
             ${daoBody}
           }
           module.exports = { AllocationsDAO };`,
        ),
      ];
    };

    // 1. Vulnerable cross-file IDOR -> Strong Evidence
    const vuln = runLayer3SourceToSink(buildIdorApp('vuln'), 'backend');
    const idorHit = vuln.detections.find((d) => d.ruleId === 'BE-BOLA-IDOR');
    assert.ok(idorHit, 'Expected cross-file BE-BOLA-IDOR on allocations route');
    assert.equal(idorHit?.file, 'app/routes/allocations.js');
    assert.equal(idorHit?.verificationStatus, 'Strong Evidence');

    // 2. Ownership check in separate middleware -> CLEAN
    const mwClean = runLayer3SourceToSink(buildIdorApp('mw-owner-check'), 'backend');
    assert.equal(
      mwClean.detections.filter((d) => d.vulnFamily === 'bola-idor').length,
      0,
      'Separate ownership middleware must prevent IDOR false positive',
    );

    // 3. Ownership scoped in cross-file DAO -> CLEAN
    const daoClean = runLayer3SourceToSink(buildIdorApp('dao-owner-scope'), 'backend');
    assert.equal(
      daoClean.detections.filter((d) => d.vulnFamily === 'bola-idor').length,
      0,
      'Owner-scoped DAO query must prevent IDOR false positive',
    );

    // 4. Unresolved custom middleware -> Needs Review (honest uncertainty!)
    const unresolved = runLayer3SourceToSink(buildIdorApp('unresolved-mw'), 'backend');
    const unresolvedHit = unresolved.detections.find((d) => d.ruleId === 'BE-BOLA-IDOR');
    assert.ok(unresolvedHit, 'Expected BE-BOLA-IDOR with Needs Review for unresolved middleware');
    assert.equal(unresolvedHit?.verificationStatus, 'Needs Review');
  });

  it('flips re-exported path helper from clean to path-traversal when separator boundary check is mutated out', () => {
    const makePathFiles = (withSepCheck: boolean): IngestedFile[] => [
      makeFile(
        'src/fs/safeRead.ts',
        `import fs from 'fs';
         import path from 'path';
         const BASE = '/srv/docs';
         export function loadDoc(name: string) {
           const target = path.resolve(BASE, name);
           ${withSepCheck ? 'if (!target.startsWith(BASE + path.sep)) throw new Error("Denied");' : ''}
           return fs.readFileSync(target, 'utf8');
         }`,
      ),
      makeFile('src/fs/index.ts', `export * from './safeRead';`),
      makeFile(
        'src/routes/docs.ts',
        `import express from 'express';
         import { loadDoc } from '../fs';
         const router = express.Router();
         router.get('/doc/:name', (req, res) => res.send(loadDoc(req.params.name)));`,
      ),
    ];

    const cleanRes = runLayer3SourceToSink(makePathFiles(true), 'backend');
    assert.equal(cleanRes.detections.filter((d) => d.vulnFamily === 'path-traversal').length, 0);

    const vulnRes = runLayer3SourceToSink(makePathFiles(false), 'backend');
    assert.ok(
      vulnRes.detections.some((d) => d.ruleId === 'TAINT-PATH-TRAVERSAL' && d.file === 'src/fs/safeRead.ts'),
      'Removing path.sep boundary check must trigger TAINT-PATH-TRAVERSAL',
    );
  });
});

describe('Phase 6 — Stress, Edge-Case, Budget & Cancellation Reliability (Part E)', () => {
  it('handles circular dependency rings, malformed imports, and duplicate exports without crashing or looping', () => {
    const files: IngestedFile[] = [];
    for (let i = 0; i < 10; i++) {
      const next = (i + 1) % 10;
      files.push(
        makeFile(
          `src/ring/m${i}.ts`,
          `import { step${next} } from './m${next}';
           export { step${next} } from './m${next}';
           export function step${i}(val: string) { return step${next}(val); }`,
        ),
      );
    }
    files.push(
      makeFile(
        'src/ring/entry.ts',
        `import express from 'express';
         import { step0 } from './m0';
         import { broken } from './nonexistent';
         const router = express.Router();
         router.get('/ring', (req, res) => res.json({ a: step0(req.query.q), b: broken }));`,
      ),
    );
    files.push(makeFile('src/ring/malformed.ts', `import { from 'broken syntax {{{`));

    const start = Date.now();
    const res = runLayer3SourceToSink(files, 'backend');
    const elapsed = Date.now() - start;

    assert.ok(elapsed < 3000, `Circular ring took too long (${elapsed}ms)`);
    assert.ok(res.metrics.modulesParsed >= 11);
    assert.ok(res.metrics.unresolvedLocalImports >= 1);
  });

  it('handles deep 12-level import hierarchy, dense 40-module graph, and 80 Express routes within budget', () => {
    // 1. Deep 12-level import chain
    const deepFiles: IngestedFile[] = [];
    for (let i = 0; i < 12; i++) {
      deepFiles.push(
        makeFile(
          `src/deep/l${i}.ts`,
          i < 11
            ? `import { fn${i + 1} } from './l${i + 1}'; export function fn${i}(x: string) { return fn${i + 1}(x); }`
            : `declare const db: any; export function fn11(x: string) { return db.query("SELECT " + x); }`,
        ),
      );
    }
    deepFiles.push(
      makeFile(
        'src/deep/route.ts',
        `import { fn0 } from './l0'; export const h = (req: any, res: any) => res.json(fn0(req.query.q));`,
      ),
    );
    const deepRes = runLayer3SourceToSink(deepFiles, 'backend', { maxCallDepth: 4 });
    assert.ok(deepRes.metrics.totalDurationMs < 3000);
    assert.ok(deepRes.metrics.crossFileCallEdgesTraversed >= 4);

    // 2. Dense 40-module graph + 80 Express routes
    const largeFiles: IngestedFile[] = [];
    for (let i = 0; i < 40; i++) {
      const next = (i + 1) % 40;
      largeFiles.push(
        makeFile(
          `src/mod/svc${i}.ts`,
          `import { helper${next} } from './svc${next}';
           export function helper${i}(v: string) { return v.trim(); }
           export function run${i}(req: any, res: any) { return res.json({ v: helper${next}(String(req.query.q || '')) }); }`,
        ),
      );
    }
    const routeLines: string[] = [`import express from 'express';`];
    for (let i = 0; i < 40; i++) {
      routeLines.push(`import { run${i} } from './mod/svc${i}';`);
    }
    routeLines.push(`const app = express();`);
    for (let i = 0; i < 80; i++) {
      routeLines.push(`app.get('/api/v1/resource${i}/:id', run${i % 40});`);
    }
    largeFiles.push(makeFile('src/routes.ts', routeLines.join('\n')));

    const t0 = Date.now();
    const largeRes = runLayer3SourceToSink(largeFiles, 'backend');
    const largeMs = Date.now() - t0;
    assert.ok(largeMs < 5000, `80-route 41-module app took ${largeMs}ms`);
    assert.equal(largeRes.metrics.expressRoutesIndexed, 80);
    assert.equal(largeRes.metrics.expressRoutesResolved, 80);
  });

  it('enforces tight budgets and AbortSignal cancellation, recording explicit coverage limitations', async () => {
    const files: IngestedFile[] = Array.from({ length: 12 }, (_, i) =>
      makeFile(`src/m${i}.ts`, `export function f${i}(req: any) { return req.query.x; }`),
    );

    // Tight module budget
    const capped = runLayer3SourceToSink(files, 'backend', { maxModules: 4 });
    assert.equal(capped.metrics.modulesParsed, 4);
    assert.equal(capped.metrics.modulesSkippedByBudget, 8);
    assert.ok(capped.metrics.budgetExhaustedReasons.length > 0);
    assert.ok(capped.limitations.some((l) => l.includes('Module index budget')));

    // AbortSignal cancellation
    const controller = new AbortController();
    controller.abort();
    const abortedGraph = buildProjectTaintGraph(files, { abortSignal: controller.signal });
    assert.equal(abortedGraph.metrics.cancelled, true);
    assert.equal(abortedGraph.metrics.modulesParsed, 0);

    // End-to-end scanOrchestrator surfaces unresolved local import limitations cleanly
    const scanRes = await runScanPipeline(
      makeIngestion('BudgetLimitationApp', [
        makeFile('src/app.ts', `import { ghost } from './ghost'; export const x = (req: any) => ghost(req.query.a);`),
      ]),
      'backend',
      { fastMode: true, osvOptions: { allowOfflineFallback: true } },
    );
    assert.ok(scanRes.limitations.some((l) => l.includes('could not be resolved')));
  });
});
