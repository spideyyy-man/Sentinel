import path from 'path';
import type { EvalProfile } from '../types';

export interface EvalLabConfig {
  rootDir: string;
  repositoriesDir: string;
  snapshotsDir: string;
  manifestPath: string;
  resultsDir: string;
  defaultRandomSeed: number;
  maxConcurrentDownloads: number;
  maxConcurrentScans: number;
  maxArchiveBytes: number;
  maxBenchmarkArchiveBytes: number;
  maxUncompressedBytes: number;
  maxFileBytes: number;
  maxFilesPerRepo: number;
  maxEntriesPerArchive: number;
  downloadTimeoutMs: number;
  apiTimeoutMs: number;
  perRepoScanTimeoutMs: number;
  enableLiveOsvInEval: boolean;
  quickRandomSampleCount: number;
  fullRandomSampleCount: number;
}

export const EVALUATION_ROOT = path.resolve(process.cwd(), 'evaluation');

export const DEFAULT_EVAL_CONFIG: EvalLabConfig = {
  rootDir: EVALUATION_ROOT,
  repositoriesDir: path.join(EVALUATION_ROOT, 'repositories'),
  snapshotsDir: path.join(EVALUATION_ROOT, 'repositories', 'snapshots'),
  manifestPath: path.join(EVALUATION_ROOT, 'repositories', 'manifest.json'),
  resultsDir: path.join(EVALUATION_ROOT, 'results'),
  defaultRandomSeed: 20260401,
  maxConcurrentDownloads: 2,
  maxConcurrentScans: 2,
  maxArchiveBytes: 20 * 1024 * 1024, // 20 MB for random repos
  maxBenchmarkArchiveBytes: 45 * 1024 * 1024, // 45 MB ceiling for larger official benchmarks
  maxUncompressedBytes: 60 * 1024 * 1024,
  maxFileBytes: 1.5 * 1024 * 1024,
  maxFilesPerRepo: 800,
  maxEntriesPerArchive: 20_000,
  downloadTimeoutMs: 45_000,
  apiTimeoutMs: 12_000,
  perRepoScanTimeoutMs: 60_000,
  enableLiveOsvInEval: false, // Deterministic offline advisory baseline unless explicitly opted in
  quickRandomSampleCount: 10,
  fullRandomSampleCount: 14,
};

export interface ProfileSettings {
  profile: EvalProfile;
  runSyntheticFixtures: boolean;
  runBenchmarks: boolean;
  runRandomSample: boolean;
  randomSampleCount: number;
  includeAllBenchmarks: boolean;
  description: string;
}

export function getProfileSettings(
  profile: EvalProfile,
  config: EvalLabConfig = DEFAULT_EVAL_CONFIG,
): ProfileSettings {
  switch (profile) {
    case 'fixtures':
      return {
        profile,
        runSyntheticFixtures: true,
        runBenchmarks: false,
        runRandomSample: false,
        randomSampleCount: 0,
        includeAllBenchmarks: false,
        description: 'Controlled synthetic positive/negative fixtures only (fast deterministic check).',
      };
    case 'benchmarks':
      return {
        profile,
        runSyntheticFixtures: false,
        runBenchmarks: true,
        runRandomSample: false,
        randomSampleCount: 0,
        includeAllBenchmarks: true,
        description: 'Official known-vulnerable benchmark repositories with ground-truth mapping.',
      };
    case 'random':
      return {
        profile,
        runSyntheticFixtures: false,
        runBenchmarks: false,
        runRandomSample: true,
        randomSampleCount: config.quickRandomSampleCount,
        includeAllBenchmarks: false,
        description: 'Seeded real-world GitHub discovery repositories (candidates requiring review).',
      };
    case 'regression':
      return {
        profile,
        runSyntheticFixtures: true,
        runBenchmarks: true,
        runRandomSample: true,
        randomSampleCount: config.quickRandomSampleCount,
        includeAllBenchmarks: false,
        description: 'Re-run recorded manifest commits + full synthetic corpus for before/after regression comparison.',
      };
    case 'full':
      return {
        profile,
        runSyntheticFixtures: true,
        runBenchmarks: true,
        runRandomSample: true,
        randomSampleCount: config.fullRandomSampleCount,
        includeAllBenchmarks: true,
        description: 'Full security evaluation lab: synthetic corpus + all curated benchmarks + 14 seeded real-world GitHub repos.',
      };
    case 'quick':
    default:
      return {
        profile: 'quick',
        runSyntheticFixtures: true,
        runBenchmarks: true,
        runRandomSample: true,
        randomSampleCount: config.quickRandomSampleCount,
        includeAllBenchmarks: false,
        description: 'Quick repeatable evaluation: synthetic corpus + primary JS/TS benchmarks (NodeGoat, Juice Shop) + 10 seeded GitHub repos.',
      };
  }
}
