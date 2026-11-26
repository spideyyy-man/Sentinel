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

export type DatasetId =
  | 'synthetic-v1'
  | 'synthetic-v2'
  | 'synthetic-v3'
  | 'official-benchmarks-v1'
  | 'heldout-v1'
  | 'heldout-v2';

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
 * Genuine independent blind held-out corpus (heldout-v2: 32 multi-file apps, frozen prior to Phase 7 tuning).
 */
export function getHeldoutV2Fixtures(): SyntheticFixtureCase[] {
  return [...HELDOUT_V2_CORPUS];
}

let phase7ExtraFixturesProvider: (() => SyntheticFixtureCase[]) | null = null;
export function registerPhase7RegressionFixtures(provider: () => SyntheticFixtureCase[]): void {
  phase7ExtraFixturesProvider = provider;
}

export function getSyntheticV3Fixtures(): SyntheticFixtureCase[] {
  const extra = phase7ExtraFixturesProvider ? phase7ExtraFixturesProvider() : [];
  return [...SYNTHETIC_CORPUS, ...extra];
}

export function getDatasetFixtures(
  datasetId: 'synthetic-v1' | 'synthetic-v2' | 'synthetic-v3' | 'heldout-v1' | 'heldout-v2',
): SyntheticFixtureCase[] {
  if (datasetId === 'synthetic-v1') return getSyntheticV1Fixtures();
  if (datasetId === 'synthetic-v2') return getSyntheticV2Fixtures();
  if (datasetId === 'synthetic-v3') return getSyntheticV3Fixtures();
  if (datasetId === 'heldout-v1') return getHeldoutV1Fixtures();
  return getHeldoutV2Fixtures();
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
    path.join(rootDir, 'server', 'ingestion'),
  ];
  const extraFiles = [path.join(rootDir, 'shared', 'ingestionFilter.ts')];

  const filePaths: string[] = [];
  for (const dir of dirsToHash) {
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir).sort()) {
      if (entry.endsWith('.ts') && !entry.endsWith('.test.ts')) {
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
    sentinelVersion: '1.1.0-phase6',
    gitCommit,
    gitAvailable,
    engineSourceSha256: h.digest('hex'),
    engineFilesHashed: filePaths.length,
  };
}

function buildSyntheticManifest(options: {
  datasetId: 'synthetic-v1' | 'synthetic-v2' | 'synthetic-v3' | 'heldout-v1' | 'heldout-v2';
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
    createdAt: options.datasetId === 'heldout-v2' || options.datasetId === 'synthetic-v3'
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
    frozen: false,
    purpose: 'Phase 7 development & regression corpus (frozen synthetic-v2 + Phase 7 P7-* positive/negative regressions including converted HO-05/HO-06 cases).',
    groundTruthVersion: 'gt-synthetic-v3.0',
    fixtures: getSyntheticV3Fixtures(),
    revisions: [
      {
        revision: '3.0.0',
        date: '2026-11-25',
        author: 'Sentinel Evaluation Lab',
        summary: 'Inherits frozen synthetic-v2 (75 cases) and adds Phase 7 positive & negative regression fixtures.',
        changedCaseIds: getSyntheticV3Fixtures()
          .filter((f) => f.id.startsWith('P7-'))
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
    exposureStatus: 'blind_heldout',
    classificationNote:
      'Genuinely unseen 32-case multi-file blind held-out corpus created and frozen prior to Phase 7 detection changes. Never used for rule tuning.',
    frozen: true,
    purpose:
      'Blind generalisation evaluation corpus (32 multi-file realistic JS/TS applications: 16 vulnerable, 16 clean controls). Frozen prior to Phase 7 scanner changes.',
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

  const manifests: Record<DatasetId, VersionedDatasetManifest> = {
    'synthetic-v1': syntheticV1,
    'synthetic-v2': syntheticV2,
    'synthetic-v3': syntheticV3,
    'official-benchmarks-v1': officialBenchmarksV1,
    'heldout-v1': heldoutV1,
    'heldout-v2': heldoutV2,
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
