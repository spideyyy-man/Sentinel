import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { SYNTHETIC_CORPUS } from '../fixtures/syntheticCorpus';
import { BENCHMARK_GROUND_TRUTH } from '../ground-truth/benchmarkGroundTruth';
import { loadManifest } from '../repositories/acquisitionEngine';
import { DEFAULT_EVAL_CONFIG } from '../config/evalConfig';
import type { BenchmarkGroundTruthCase, SyntheticFixtureCase } from '../types';
import { HELDOUT_V1_CORPUS } from './heldout-v1/corpus';
import { HELDOUT_V2_CORPUS } from './heldout-v2/corpus';
import { HELDOUT_V3_CORPUS } from './heldout-v3/corpus';
import { PHASE7_REGRESSION_FIXTURES } from '../fixtures/phase7Regressions';
import { PHASE8_REGRESSION_FIXTURES } from '../fixtures/phase8Regressions';
import { PYTHON_SYNTHETIC_V1_CORPUS } from './python-synthetic-v1/corpus';
import { PYTHON_SYNTHETIC_V2_CORPUS } from './python-synthetic-v2/corpus';
import { PYTHON_HELDOUT_V1_CORPUS } from './python-heldout-v1/corpus';
import { PYTHON_HELDOUT_V2_CORPUS } from './python-heldout-v2/corpus';
import { PYTHON_BENCHMARK_GROUND_TRUTH } from './python-official-benchmarks-v1/groundTruth';
import { SECURITY_CONFIG_SYNTHETIC_V1_CORPUS } from './security-config-synthetic-v1/corpus';
import { PYTHON_HELDOUT_V3_CORPUS } from './python-heldout-v3/corpus';
import { JS_TS_HELDOUT_V1_CORPUS } from './js-ts-heldout-v1/corpus';

export type DatasetId =
  | 'synthetic-v1'
  | 'synthetic-v2'
  | 'synthetic-v3'
  | 'synthetic-v4'
  | 'official-benchmarks-v1'
  | 'heldout-v1'
  | 'heldout-v2'
  | 'heldout-v3'
  | 'python-synthetic-v1'
  | 'python-synthetic-v2'
  | 'python-heldout-v1'
  | 'python-heldout-v2'
  | 'python-official-benchmarks-v1'
  | 'security-config-synthetic-v1'
  | 'python-heldout-v3'
  | 'js-ts-heldout-v1';

export type DatasetExposureStatus =
  | 'development'
  | 'exposed_validation'
  | 'blind_heldout'
  | 'official_benchmark';

export interface FixtureManifestEntry {
  id: string;
  title: string;
  category: string;
  subcategory: string;
  complexity: string;
  supportStatus: string;
  expectedResult: string;
  expectedFile: string;
  expectedRuleIds: string[];
  expectedVulnFamilies: string[];
  expectedEvidence: string;
  fileCount: number;
  contentSha256: string;
}

export interface BenchmarkManifestEntry {
  id: string;
  repository: string;
  commitSha: string;
  title: string;
  category: string;
  kind: string;
  supportStatus: string;
  file?: string;
  expectedRuleIds: string[];
  expectedVulnFamilies: string[];
  evidenceSource: string;
  contentSha256: string;
}

export interface DatasetRevisionRecord {
  revision: string;
  date: string;
  author: string;
  summary: string;
  changedCaseIds: string[];
}

export interface VersionedDatasetManifest {
  datasetId: DatasetId;
  version: string;
  kind: 'synthetic' | 'heldout' | 'official-benchmarks';
  exposureStatus?: DatasetExposureStatus;
  classificationNote?: string;
  frozen: boolean;
  purpose: string;
  groundTruthVersion: string;
  createdAt: string;
  totalCases: number;
  supportedCases: number;
  excludedCases: number;
  excludedReasons: { id: string; reason: string }[];
  manifestSha256: string;
  revisions: DatasetRevisionRecord[];
  fixtures?: FixtureManifestEntry[];
  benchmarkCases?: BenchmarkManifestEntry[];
}

export interface ScannerIdentity {
  sentinelVersion: string;
  gitCommit: string | null;
  gitAvailable: boolean;
  engineSourceSha256: string;
  engineFilesHashed: number;
}

function sha256(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function hashSyntheticFixture(f: SyntheticFixtureCase): string {
  const canonical = JSON.stringify({
    id: f.id,
    category: f.category,
    subcategory: f.subcategory,
    supportStatus: f.supportStatus,
    expectedResult: f.expectedResult,
    expectedFile: f.expectedFile,
    expectedRuleIds: f.expectedRuleIds,
    expectedVulnFamilies: f.expectedVulnFamilies,
    expectedEvidence: f.expectedEvidence,
    files: f.files.map((file) => ({ path: file.path, content: file.content })),
  });
  return sha256(canonical);
}

export function hashBenchmarkCase(c: BenchmarkGroundTruthCase, commitSha: string): string {
  const canonical = JSON.stringify({
    id: c.id,
    repository: c.repository,
    commitSha,
    kind: c.kind,
    supportStatus: c.supportStatus,
    file: c.file || null,
    expectedRuleIds: c.expectedRuleIds,
    expectedVulnFamilies: c.expectedVulnFamilies,
    evidenceSource: c.evidenceSource,
  });
  return sha256(canonical);
}

/**
 * Frozen original 54-case corpus (52 supported + 2 unsupported) that was executed
 * during baseline-clean (20261125-172755-baseline-clean).
 */
export function getSyntheticV1Fixtures(): SyntheticFixtureCase[] {
  return SYNTHETIC_CORPUS.filter(
    (f) => !f.id.startsWith('REG-') && !f.id.startsWith('XF-'),
  );
}

/**
 * Expanded Phase 6 synthetic corpus (frozen at 75 total / 73 supported).
 */
export function getSyntheticV2Fixtures(): SyntheticFixtureCase[] {
  return [...SYNTHETIC_CORPUS];
}

/**
 * Exposed validation corpus (originally blind heldout-v1 prior to Phase 6;
 * reclassified as exposed_validation in Phase 7 after HO-05 & HO-06 failure reports).
 */
export function getHeldoutV1Fixtures(): SyntheticFixtureCase[] {
  return [...HELDOUT_V1_CORPUS];
}

/**
 * Exposed validation corpus (originally blind heldout-v2 in Phase 7;
 * reclassified as exposed_validation in Phase 8 after forensic analysis of HO2-03 & HO2-10).
 */
export function getHeldoutV2Fixtures(): SyntheticFixtureCase[] {
  return [...HELDOUT_V2_CORPUS];
}

/**
 * Genuine independent blind held-out corpus (heldout-v3: 24 multi-file apps, frozen prior to Phase 8 evaluation).
 */
export function getHeldoutV3Fixtures(): SyntheticFixtureCase[] {
  return [...HELDOUT_V3_CORPUS];
}

let phase7ExtraFixturesProvider: (() => SyntheticFixtureCase[]) | null = null;
export function registerPhase7RegressionFixtures(provider: () => SyntheticFixtureCase[]): void {
  phase7ExtraFixturesProvider = provider;
}

export function getSyntheticV3Fixtures(): SyntheticFixtureCase[] {
  const extra = phase7ExtraFixturesProvider
    ? phase7ExtraFixturesProvider()
    : PHASE7_REGRESSION_FIXTURES;
  return [...SYNTHETIC_CORPUS, ...extra];
}

export function getSyntheticV4Fixtures(): SyntheticFixtureCase[] {
  return [...getSyntheticV3Fixtures(), ...PHASE8_REGRESSION_FIXTURES];
}

export function getPythonSyntheticV1Fixtures(): SyntheticFixtureCase[] {
  return [...PYTHON_SYNTHETIC_V1_CORPUS];
}

export function getPythonSyntheticV2Fixtures(): SyntheticFixtureCase[] {
  return [...PYTHON_SYNTHETIC_V2_CORPUS];
}

export function getPythonHeldoutV1Fixtures(): SyntheticFixtureCase[] {
  return [...PYTHON_HELDOUT_V1_CORPUS];
}

export function getPythonHeldoutV2Fixtures(): SyntheticFixtureCase[] {
  return [...PYTHON_HELDOUT_V2_CORPUS];
}

export function getSecurityConfigSyntheticV1Fixtures(): SyntheticFixtureCase[] {
  return [...SECURITY_CONFIG_SYNTHETIC_V1_CORPUS];
}

export function getPythonHeldoutV3Fixtures(): SyntheticFixtureCase[] {
  return [...PYTHON_HELDOUT_V3_CORPUS];
}

export function getJsTsHeldoutV1Fixtures(): SyntheticFixtureCase[] {
  return [...JS_TS_HELDOUT_V1_CORPUS];
}

export function getDatasetFixtures(
  datasetId:
    | 'synthetic-v1'
    | 'synthetic-v2'
    | 'synthetic-v3'
    | 'synthetic-v4'
    | 'heldout-v1'
    | 'heldout-v2'
    | 'heldout-v3'
    | 'python-synthetic-v1'
    | 'python-synthetic-v2'
    | 'python-heldout-v1'
    | 'python-heldout-v2'
    | 'security-config-synthetic-v1'
    | 'python-heldout-v3'
    | 'js-ts-heldout-v1',
): SyntheticFixtureCase[] {
  if (datasetId === 'synthetic-v1') return getSyntheticV1Fixtures();
  if (datasetId === 'synthetic-v2') return getSyntheticV2Fixtures();
  if (datasetId === 'synthetic-v3') return getSyntheticV3Fixtures();
  if (datasetId === 'synthetic-v4') return getSyntheticV4Fixtures();
  if (datasetId === 'heldout-v1') return getHeldoutV1Fixtures();
  if (datasetId === 'heldout-v2') return getHeldoutV2Fixtures();
  if (datasetId === 'heldout-v3') return getHeldoutV3Fixtures();
  if (datasetId === 'python-synthetic-v1') return getPythonSyntheticV1Fixtures();
  if (datasetId === 'python-synthetic-v2') return getPythonSyntheticV2Fixtures();
  if (datasetId === 'python-heldout-v1') return getPythonHeldoutV1Fixtures();
  if (datasetId === 'python-heldout-v2') return getPythonHeldoutV2Fixtures();
  if (datasetId === 'security-config-synthetic-v1') return getSecurityConfigSyntheticV1Fixtures();
  if (datasetId === 'python-heldout-v3') return getPythonHeldoutV3Fixtures();
  return getJsTsHeldoutV1Fixtures();
}

export function computeScannerIdentity(rootDir = process.cwd()): ScannerIdentity {
  let gitCommit: string | null = null;
  let gitAvailable = false;
  try {
    const out = execSync('git rev-parse HEAD', {
      cwd: rootDir,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    })
      .toString('utf8')
      .trim();
    if (/^[0-9a-f]{40}$/i.test(out)) {
      gitCommit = out;
      gitAvailable = true;
    }
  } catch {
    gitAvailable = false;
  }

  const dirsToHash = [
    path.join(rootDir, 'server', 'engine'),
    path.join(rootDir, 'server', 'engine', 'adapters'),
    path.join(rootDir, 'server', 'engine', 'python'),
    path.join(rootDir, 'server', 'ingestion'),
  ];
  const extraFiles = [path.join(rootDir, 'shared', 'ingestionFilter.ts')];

  const filePaths: string[] = [];
  for (const dir of dirsToHash) {
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir).sort()) {
      if (
        (entry.endsWith('.ts') && !entry.endsWith('.test.ts')) ||
        entry.endsWith('.py')
      ) {
        filePaths.push(path.join(dir, entry));
      }
    }
  }
  for (const f of extraFiles) {
    if (fs.existsSync(f)) filePaths.push(f);
  }
  filePaths.sort();

  const h = crypto.createHash('sha256');
  for (const fp of filePaths) {
    const rel = path.relative(rootDir, fp).replace(/\\/g, '/');
    h.update(`FILE:${rel}\n`);
    h.update(fs.readFileSync(fp, 'utf8'));
    h.update('\n');
  }

  return {
    sentinelVersion: '1.6.0-phase11',
    gitCommit,
    gitAvailable,
    engineSourceSha256: h.digest('hex'),
    engineFilesHashed: filePaths.length,
  };
}

function buildSyntheticManifest(options: {
  datasetId:
    | 'synthetic-v1'
    | 'synthetic-v2'
    | 'synthetic-v3'
    | 'synthetic-v4'
    | 'heldout-v1'
    | 'heldout-v2'
    | 'heldout-v3'
    | 'python-synthetic-v1'
    | 'python-synthetic-v2'
    | 'python-heldout-v1'
    | 'python-heldout-v2'
    | 'security-config-synthetic-v1'
    | 'python-heldout-v3'
    | 'js-ts-heldout-v1';
  version: string;
  kind: 'synthetic' | 'heldout';
  exposureStatus: DatasetExposureStatus;
  classificationNote?: string;
  frozen: boolean;
  purpose: string;
  groundTruthVersion: string;
  fixtures: SyntheticFixtureCase[];
  revisions: DatasetRevisionRecord[];
}): VersionedDatasetManifest {
  const entries: FixtureManifestEntry[] = options.fixtures.map((f) => ({
    id: f.id,
    title: f.title,
    category: f.category,
    subcategory: f.subcategory,
    complexity: f.complexity,
    supportStatus: f.supportStatus,
    expectedResult: f.expectedResult,
    expectedFile: f.expectedFile,
    expectedRuleIds: f.expectedRuleIds,
    expectedVulnFamilies: f.expectedVulnFamilies,
    expectedEvidence: f.expectedEvidence,
    fileCount: f.files.length,
    contentSha256: hashSyntheticFixture(f),
  }));

  const excludedReasons = options.fixtures
    .filter((f) => f.supportStatus === 'unsupported')
    .map((f) => ({
      id: f.id,
      reason: f.unsupportedReason || 'Explicitly unsupported vulnerability class in Sentinel V1.',
    }));

  const manifestSha256 = sha256(
    JSON.stringify(entries.map((e) => ({ id: e.id, hash: e.contentSha256 }))),
  );

  return {
    datasetId: options.datasetId,
    version: options.version,
    kind: options.kind,
    exposureStatus: options.exposureStatus,
    classificationNote: options.classificationNote,
    frozen: options.frozen,
    purpose: options.purpose,
    groundTruthVersion: options.groundTruthVersion,
    createdAt:
      options.datasetId === 'security-config-synthetic-v1' ||
      options.datasetId === 'python-heldout-v3' ||
      options.datasetId === 'js-ts-heldout-v1'
        ? '2026-11-27T10:00:00.000Z'
        : options.datasetId === 'python-synthetic-v2' || options.datasetId === 'python-heldout-v2'
          ? '2026-11-27T03:45:00.000Z'
          : options.datasetId === 'python-synthetic-v1' || options.datasetId === 'python-heldout-v1'
            ? '2026-11-26T21:55:00.000Z'
            : options.datasetId === 'heldout-v3' || options.datasetId === 'synthetic-v4'
              ? '2026-11-26T18:15:00.000Z'
              : options.datasetId === 'heldout-v2' || options.datasetId === 'synthetic-v3'
                ? '2026-11-25T19:15:00.000Z'
                : '2026-11-25T17:27:55.000Z',
    totalCases: entries.length,
    supportedCases: entries.length - excludedReasons.length,
    excludedCases: excludedReasons.length,
    excludedReasons,
    manifestSha256,
    revisions: options.revisions,
    fixtures: entries,
  };
}

function buildOfficialBenchmarksManifest(): VersionedDatasetManifest {
  const repoManifest = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
  const shaByRepo = new Map<string, string>();
  for (const r of repoManifest.repositories) {
    if (r.commitSha) shaByRepo.set(r.fullName.toLowerCase(), r.commitSha);
  }

  const cases: BenchmarkManifestEntry[] = BENCHMARK_GROUND_TRUTH.map((c) => {
    const commitSha = shaByRepo.get(c.repository.toLowerCase()) || 'not-downloaded-in-quick-profile';
    return {
      id: c.id,
      repository: c.repository,
      commitSha,
      title: c.title,
      category: c.category,
      kind: c.kind,
      supportStatus: c.supportStatus,
      file: c.file,
      expectedRuleIds: c.expectedRuleIds,
      expectedVulnFamilies: c.expectedVulnFamilies,
      evidenceSource: c.evidenceSource,
      contentSha256: hashBenchmarkCase(c, commitSha),
    };
  });

  const excludedReasons = BENCHMARK_GROUND_TRUTH.filter(
    (c) =>
      c.supportStatus === 'unsupported' ||
      c.kind === 'runtime_only' ||
      c.kind === 'business_logic' ||
      c.kind === 'unsupported',
  ).map((c) => ({
    id: c.id,
    reason: c.unsupportedReason || `Kind=${c.kind} excluded from static supported recall.`,
  }));

  const manifestSha256 = sha256(
    JSON.stringify(cases.map((e) => ({ id: e.id, commitSha: e.commitSha, hash: e.contentSha256 }))),
  );

  return {
    datasetId: 'official-benchmarks-v1',
    version: '1.1.0',
    kind: 'official-benchmarks',
    exposureStatus: 'official_benchmark',
    frozen: true,
    purpose: 'Evidence-backed ground truth for pinned official intentionally-vulnerable benchmark repositories.',
    groundTruthVersion: 'gt-benchmarks-v1.1',
    createdAt: '2026-11-25T17:27:55.000Z',
    totalCases: cases.length,
    supportedCases: cases.length - excludedReasons.length,
    excludedCases: excludedReasons.length,
    excludedReasons,
    manifestSha256,
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial official benchmark ground truth catalog for NodeGoat, Juice Shop, DVWA, crAPI, WebGoat, BenchmarkJava.',
        changedCaseIds: BENCHMARK_GROUND_TRUTH.map((c) => c.id),
      },
      {
        revision: '1.1.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary:
          'Calibrated against pinned snapshots prior to baseline-clean: NG-HASH-01 reclassified as unsupported plaintext storage; NG-CSRF-01 file aligned to app/routes/index.js; non-vulnerable NG-DOCKER-01 removed; JS-JWT-01 updated to jws.decode/jws.verify evidence.',
        changedCaseIds: ['NG-HASH-01', 'NG-CSRF-01', 'NG-DOCKER-01', 'JS-JWT-01'],
      },
    ],
    benchmarkCases: cases,
  };
}

function buildPythonOfficialBenchmarksManifest(): VersionedDatasetManifest {
  const repoManifest = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
  const shaByRepo = new Map<string, string>();
  for (const r of repoManifest.repositories) {
    if (r.commitSha) shaByRepo.set(r.fullName.toLowerCase(), r.commitSha);
  }

  const cases: BenchmarkManifestEntry[] = PYTHON_BENCHMARK_GROUND_TRUTH.map((c) => {
    const commitSha = shaByRepo.get(c.repository.toLowerCase()) || 'not-acquired';
    return {
      id: c.id,
      repository: c.repository,
      commitSha,
      title: c.title,
      category: c.category,
      kind: c.kind,
      supportStatus: c.supportStatus,
      file: c.file,
      expectedRuleIds: c.expectedRuleIds,
      expectedVulnFamilies: c.expectedVulnFamilies,
      evidenceSource: c.evidenceSource,
      contentSha256: hashBenchmarkCase(c, commitSha),
    };
  });

  const excludedReasons = PYTHON_BENCHMARK_GROUND_TRUTH.filter(
    (c) =>
      c.supportStatus === 'unsupported' ||
      c.kind === 'runtime_only' ||
      c.kind === 'business_logic' ||
      c.kind === 'unsupported',
  ).map((c) => ({
    id: c.id,
    reason: c.unsupportedReason || `Kind=${c.kind} excluded from static supported recall.`,
  }));

  const manifestSha256 = sha256(
    JSON.stringify(cases.map((e) => ({ id: e.id, commitSha: e.commitSha, hash: e.contentSha256 }))),
  );

  return {
    datasetId: 'python-official-benchmarks-v1',
    version: '1.0.0',
    kind: 'official-benchmarks',
    exposureStatus: 'official_benchmark',
    frozen: true,
    purpose:
      'Evidence-backed ground truth for pinned official intentionally-vulnerable Python benchmark repositories (OWASP PyGoat & Vulnerable-Flask-App).',
    groundTruthVersion: 'gt-python-benchmarks-v1.0',
    createdAt: '2026-11-26T21:55:00.000Z',
    totalCases: cases.length,
    supportedCases: cases.length - excludedReasons.length,
    excludedCases: excludedReasons.length,
    excludedReasons,
    manifestSha256,
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-26',
        author: 'Sentinel Evaluation Lab',
        summary:
          'Initial frozen Python official benchmark ground truth catalog verified directly from pinned OWASP PyGoat and we45/Vulnerable-Flask-App snapshots prior to baseline execution.',
        changedCaseIds: PYTHON_BENCHMARK_GROUND_TRUTH.map((c) => c.id),
      },
    ],
    benchmarkCases: cases,
  };
}

/**
 * Materialize and verify all versioned dataset manifests on disk.
 * Enforces immutability: if a frozen dataset manifest already exists with a different
 * manifestSha256, throws an error instead of silently overwriting it.
 */
export function ensureVersionedDatasetManifests(rootDir = process.cwd()): {
  manifests: Record<DatasetId, VersionedDatasetManifest>;
  registryPath: string;
} {
  const datasetsRoot = path.join(rootDir, 'evaluation', 'datasets');
  const manifestsRoot = path.join(rootDir, 'evaluation', 'manifests');
  fs.mkdirSync(datasetsRoot, { recursive: true });
  fs.mkdirSync(manifestsRoot, { recursive: true });

  const syntheticV1 = buildSyntheticManifest({
    datasetId: 'synthetic-v1',
    version: '1.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: true,
    purpose: 'Frozen original 54-case synthetic evaluation corpus (52 supported, 2 unsupported) used in baseline-clean.',
    groundTruthVersion: 'gt-synthetic-v1.0',
    fixtures: getSyntheticV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Frozen baseline synthetic corpus (52 supported + 2 unsupported LDAP/SSTI cases). Immutable.',
        changedCaseIds: getSyntheticV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const syntheticV2 = buildSyntheticManifest({
    datasetId: 'synthetic-v2',
    version: '2.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: true,
    purpose: 'Frozen Phase 6 development & regression synthetic corpus (75 total / 73 supported: synthetic-v1 + Stage C REG-* + Phase 6 XF-*).',
    groundTruthVersion: 'gt-synthetic-v2.0',
    fixtures: getSyntheticV2Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Inherited all 54 immutable cases from synthetic-v1.',
        changedCaseIds: [],
      },
      {
        revision: '1.1.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Added 7 Stage C regression fixtures (REG-REDIRECT-01-VULN/CLEAN, REG-SSRF-NEEDLE-01-VULN, REG-JWS-DECODE-01-VULN, REG-XSS-REFLECTED-01-CLEAN, REG-NOSQL-ORM-FP-01-CLEAN, REG-DOC-SECRET-FP-01-CLEAN).',
        changedCaseIds: getSyntheticV2Fixtures()
          .filter((f) => f.id.startsWith('REG-'))
          .map((f) => f.id),
      },
      {
        revision: '2.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Added Phase 6 cross-file positive & negative adversarial fixtures (XF-*). Frozen at end of Phase 6.',
        changedCaseIds: getSyntheticV2Fixtures()
          .filter((f) => f.id.startsWith('XF-'))
          .map((f) => f.id),
      },
    ],
  });

  const syntheticV3 = buildSyntheticManifest({
    datasetId: 'synthetic-v3',
    version: '3.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: true,
    purpose: 'Frozen Phase 7 development & regression corpus (frozen synthetic-v2 + Phase 7 P7-* positive/negative regressions including converted HO-05/HO-06 cases).',
    groundTruthVersion: 'gt-synthetic-v3.0',
    fixtures: getSyntheticV3Fixtures(),
    revisions: [
      {
        revision: '3.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Inherits frozen synthetic-v2 (75 cases) and adds Phase 7 positive & negative regression fixtures. Frozen at end of Phase 7.',
        changedCaseIds: getSyntheticV3Fixtures()
          .filter((f) => f.id.startsWith('P7-'))
          .map((f) => f.id),
      },
    ],
  });

  const syntheticV4 = buildSyntheticManifest({
    datasetId: 'synthetic-v4',
    version: '4.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: false,
    purpose: 'Phase 8 development & regression corpus (frozen synthetic-v3 + Phase 8 P8-* positive/negative regressions covering branch-sensitive command injection, child_process semantics, and cross-file IDOR/authorization modeling).',
    groundTruthVersion: 'gt-synthetic-v4.0',
    fixtures: getSyntheticV4Fixtures(),
    revisions: [
      {
        revision: '4.0.0',
        date: '2026-11-26',
        author: 'Sentinel Evaluation Lab',
        summary: 'Inherits frozen synthetic-v3 and adds Phase 8 P8-* positive & negative regression fixtures including converted HO2-03 & HO2-10 pairs.',
        changedCaseIds: getSyntheticV4Fixtures()
          .filter((f) => f.id.startsWith('P8-'))
          .map((f) => f.id),
      },
    ],
  });

  const officialBenchmarksV1 = buildOfficialBenchmarksManifest();

  const heldoutV1 = buildSyntheticManifest({
    datasetId: 'heldout-v1',
    version: '1.0.0',
    kind: 'heldout',
    exposureStatus: 'exposed_validation',
    classificationNote:
      'Originally blind prior to Phase 6; reclassified as exposed_validation in Phase 7 because HO-05-DOMXSS-CLEAN and HO-06-REDIRECT-VULN failures were publicly reported and investigated. Original frozen manifest & SHA-256 preserved untouched.',
    frozen: true,
    purpose:
      'Exposed validation corpus (originally blind heldout-v1 in Phase 6: 16 multi-file apps). Frozen and preserved for historical continuity; no longer reported as permanently blind.',
    groundTruthVersion: 'gt-heldout-v1.0',
    fixtures: getHeldoutV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen blind held-out evaluation dataset created prior to Phase 6 cross-file engine changes.',
        changedCaseIds: getHeldoutV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const heldoutV2 = buildSyntheticManifest({
    datasetId: 'heldout-v2',
    version: '2.0.0',
    kind: 'heldout',
    exposureStatus: 'exposed_validation',
    classificationNote:
      'Originally blind during Phase 7 (scored 14/16 recall, 100% precision); reclassified as exposed_validation in Phase 8 after HO2-03-CMDI-BRANCH-VULN and HO2-10-IDOR-INVOICE-VULN were forensically investigated. Original frozen manifest & SHA-256 preserved untouched.',
    frozen: true,
    purpose:
      'Exposed validation corpus (originally blind heldout-v2 in Phase 7: 32 multi-file realistic JS/TS applications: 16 vulnerable, 16 clean controls). Frozen and preserved untouched.',
    groundTruthVersion: 'gt-heldout-v2.0',
    fixtures: getHeldoutV2Fixtures(),
    revisions: [
      {
        revision: '2.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen 32-case blind held-out corpus authored independently prior to Phase 7 detection improvements.',
        changedCaseIds: getHeldoutV2Fixtures().map((f) => f.id),
      },
    ],
  });

  const heldoutV3 = buildSyntheticManifest({
    datasetId: 'heldout-v3',
    version: '3.0.0',
    kind: 'heldout',
    exposureStatus: 'blind_heldout',
    classificationNote:
      'Genuinely unseen 24-case multi-file blind held-out corpus authored independently for Phase 8 generalisation validation after freezing the Phase 8 engine. Never used for rule tuning.',
    frozen: true,
    purpose:
      'Blind generalisation evaluation corpus (24 multi-file realistic JS/TS applications: 12 vulnerable, 12 clean controls) replacing exposed heldout-v2 in Phase 8.',
    groundTruthVersion: 'gt-heldout-v3.0',
    fixtures: getHeldoutV3Fixtures(),
    revisions: [
      {
        revision: '3.0.0',
        date: '2026-11-26',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen 24-case blind held-out corpus authored independently to validate Phase 8 generalisation without tuning.',
        changedCaseIds: getHeldoutV3Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonSyntheticV1 = buildSyntheticManifest({
    datasetId: 'python-synthetic-v1',
    version: '1.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: false,
    purpose:
      'Phase 9 Python development & regression synthetic corpus (48 multi-file Python apps: 24 vulnerable + 24 clean controls across Flask, Django, FastAPI, General Python, and Rules A–L + IDOR/BOLA).',
    groundTruthVersion: 'gt-python-synthetic-v1.0',
    fixtures: getPythonSyntheticV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-26',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial 48-case Phase 9 Python synthetic corpus covering Flask, Django, FastAPI, General Python, and cross-file taint/auth.',
        changedCaseIds: getPythonSyntheticV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonHeldoutV1 = buildSyntheticManifest({
    datasetId: 'python-heldout-v1',
    version: '1.0.0',
    kind: 'heldout',
    exposureStatus: 'exposed_validation',
    classificationNote:
      'Originally blind during Phase 9 (scored 11/12 recall, 100% precision); reclassified as exposed_validation in Phase 10 after PYHO-03-SQLI-DJANGO-FORMAT-VULN was forensically investigated. Original frozen manifest & SHA-256 preserved untouched.',
    frozen: true,
    purpose:
      'Exposed Python validation corpus (originally blind python-heldout-v1 in Phase 9: 24 multi-file realistic Python applications: 12 vulnerable + 12 clean controls). Frozen and preserved untouched.',
    groundTruthVersion: 'gt-python-heldout-v1.0',
    fixtures: getPythonHeldoutV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-26',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen 24-case blind Python held-out corpus locked prior to evaluation.',
        changedCaseIds: getPythonHeldoutV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonSyntheticV2 = buildSyntheticManifest({
    datasetId: 'python-synthetic-v2',
    version: '2.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: false,
    purpose:
      'Phase 10 Python development & regression corpus (38 multi-file Python apps: 23 vulnerable + 15 clean controls covering Django SQLi construction, Jinja2 templates, Django templates, and Python XXE).',
    groundTruthVersion: 'gt-python-synthetic-v2.0',
    fixtures: getPythonSyntheticV2Fixtures(),
    revisions: [
      {
        revision: '2.0.0',
        date: '2026-11-27',
        author: 'Sentinel Evaluation Lab',
        summary:
          'Initial 38-case Phase 10 development & regression corpus covering generalized Django SQLi, Jinja2 & Django template security, and Python XXE across lxml/sax/ElementTree/minidom/expat/defusedxml.',
        changedCaseIds: getPythonSyntheticV2Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonHeldoutV2 = buildSyntheticManifest({
    datasetId: 'python-heldout-v2',
    version: '2.0.0',
    kind: 'heldout',
    exposureStatus: 'exposed_validation',
    classificationNote:
      'Originally blind during Phase 10 (scored 15/16 recall, 100% precision); reclassified as exposed_validation in Phase 11 after PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN was forensically investigated. Original frozen manifest & SHA-256 preserved untouched.',
    frozen: true,
    purpose:
      'Exposed Python validation corpus (originally blind python-heldout-v2 in Phase 10: 32 multi-file realistic Python applications: 16 vulnerable + 16 clean controls). Frozen and preserved untouched.',
    groundTruthVersion: 'gt-python-heldout-v2.0',
    fixtures: getPythonHeldoutV2Fixtures(),
    revisions: [
      {
        revision: '2.0.0',
        date: '2026-11-27',
        author: 'Sentinel Evaluation Lab',
        summary:
          'Initial frozen 32-case blind Phase 10 Python held-out corpus locked with SHA-256 prior to single-shot evaluation.',
        changedCaseIds: getPythonHeldoutV2Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonOfficialBenchmarksV1 = buildPythonOfficialBenchmarksManifest();

  const securityConfigSyntheticV1 = buildSyntheticManifest({
    datasetId: 'security-config-synthetic-v1',
    version: '1.0.0',
    kind: 'synthetic',
    exposureStatus: 'development',
    frozen: false,
    purpose:
      'Phase 11 contextual security configuration & regression corpus (28 multi-file apps: 14 vulnerable + 14 clean controls covering Django/Flask/FastAPI/Express config, cross-file base->prod overrides, Django event-handler XSS, and partial open redirect validation).',
    groundTruthVersion: 'gt-security-config-v1.0',
    fixtures: getSecurityConfigSyntheticV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-27',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial 28-case Phase 11 contextual configuration & regression development corpus.',
        changedCaseIds: getSecurityConfigSyntheticV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const pythonHeldoutV3 = buildSyntheticManifest({
    datasetId: 'python-heldout-v3',
    version: '3.0.0',
    kind: 'heldout',
    exposureStatus: 'blind_heldout',
    classificationNote:
      'Genuinely unseen 40-case multi-file blind held-out Python corpus authored independently for Phase 11 generalisation validation and frozen with SHA-256 BEFORE single-shot evaluation. Never used for rule tuning.',
    frozen: true,
    purpose:
      'Independent blind generalisation corpus for Phase 11 Python analysis (40 multi-file realistic Python applications: 20 vulnerable + 20 clean controls across contextual config, Django/Jinja2 templates, XXE, SQLi, CMDi, SSRF, path traversal, redirect, and IDOR).',
    groundTruthVersion: 'gt-python-heldout-v3.0',
    fixtures: getPythonHeldoutV3Fixtures(),
    revisions: [
      {
        revision: '3.0.0',
        date: '2026-11-27',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen 40-case blind Phase 11 Python held-out corpus locked with SHA-256 prior to single-shot evaluation.',
        changedCaseIds: getPythonHeldoutV3Fixtures().map((f) => f.id),
      },
    ],
  });

  const jsTsHeldoutV1 = buildSyntheticManifest({
    datasetId: 'js-ts-heldout-v1',
    version: '1.0.0',
    kind: 'heldout',
    exposureStatus: 'blind_heldout',
    classificationNote:
      'Genuinely unseen 30-case multi-file blind held-out JS/TS corpus authored independently for Phase 11 generalisation validation and frozen with SHA-256 BEFORE single-shot evaluation. Never used for rule tuning.',
    frozen: true,
    purpose:
      'Independent blind generalisation corpus for Phase 11 JS/TS analysis (30 multi-file realistic Express/React/Node applications: 15 vulnerable + 15 clean controls across contextual config, CORS, cookies, trust proxy, middleware order, SQLi, CMDi, XSS, path traversal, SSRF, redirect, IDOR, and NoSQLi).',
    groundTruthVersion: 'gt-js-ts-heldout-v1.0',
    fixtures: getJsTsHeldoutV1Fixtures(),
    revisions: [
      {
        revision: '1.0.0',
        date: '2026-11-27',
        author: 'Sentinel Evaluation Lab',
        summary: 'Initial frozen 30-case blind Phase 11 JS/TS held-out corpus locked with SHA-256 prior to single-shot evaluation.',
        changedCaseIds: getJsTsHeldoutV1Fixtures().map((f) => f.id),
      },
    ],
  });

  const manifests: Record<DatasetId, VersionedDatasetManifest> = {
    'synthetic-v1': syntheticV1,
    'synthetic-v2': syntheticV2,
    'synthetic-v3': syntheticV3,
    'synthetic-v4': syntheticV4,
    'official-benchmarks-v1': officialBenchmarksV1,
    'heldout-v1': heldoutV1,
    'heldout-v2': heldoutV2,
    'heldout-v3': heldoutV3,
    'python-synthetic-v1': pythonSyntheticV1,
    'python-synthetic-v2': pythonSyntheticV2,
    'python-heldout-v1': pythonHeldoutV1,
    'python-heldout-v2': pythonHeldoutV2,
    'python-official-benchmarks-v1': pythonOfficialBenchmarksV1,
    'security-config-synthetic-v1': securityConfigSyntheticV1,
    'python-heldout-v3': pythonHeldoutV3,
    'js-ts-heldout-v1': jsTsHeldoutV1,
  };

  for (const [id, manifest] of Object.entries(manifests) as [DatasetId, VersionedDatasetManifest][]) {
    const dir = path.join(datasetsRoot, id);
    fs.mkdirSync(dir, { recursive: true });
    const targetPath = path.join(dir, 'manifest.json');
    if (fs.existsSync(targetPath) && manifest.frozen) {
      const existing = JSON.parse(fs.readFileSync(targetPath, 'utf8')) as VersionedDatasetManifest;
      if (existing.manifestSha256 && existing.manifestSha256 !== manifest.manifestSha256) {
        throw new Error(
          `Immutability violation: frozen dataset "${id}" manifest SHA-256 changed (${existing.manifestSha256.slice(0, 12)} -> ${manifest.manifestSha256.slice(0, 12)}). Create a new dataset version instead of modifying a frozen dataset.`,
        );
      }
      // Keep original manifest on disk untouched if identical
      continue;
    }
    fs.writeFileSync(targetPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  }

  const registryPath = path.join(manifestsRoot, 'dataset-registry.json');
  const registryPayload = {
    schemaVersion: 2,
    updatedAt: new Date().toISOString(),
    scannerIdentity: computeScannerIdentity(rootDir),
    datasets: Object.values(manifests).map((m) => ({
      datasetId: m.datasetId,
      version: m.version,
      kind: m.kind,
      exposureStatus: m.exposureStatus || 'development',
      classificationNote: m.classificationNote,
      frozen: m.frozen,
      groundTruthVersion: m.groundTruthVersion,
      totalCases: m.totalCases,
      supportedCases: m.supportedCases,
      excludedCases: m.excludedCases,
      manifestSha256: m.manifestSha256,
      manifestPath: `evaluation/datasets/${m.datasetId}/manifest.json`,
    })),
  };
  fs.writeFileSync(registryPath, JSON.stringify(registryPayload, null, 2) + '\n', 'utf8');

  return { manifests, registryPath };
}
