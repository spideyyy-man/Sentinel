import type { Confidence, Finding, ScanMode, ScanResult, Severity } from '../shared/types';

export type EvalProfile = 'quick' | 'full' | 'fixtures' | 'benchmarks' | 'random' | 'regression';

export type SupportStatus = 'supported' | 'unsupported';

export type VulnerabilityClassKind =
  | 'static_detectable'
  | 'runtime_only'
  | 'config_deployment'
  | 'business_logic'
  | 'unsupported';

export type FixtureComplexity =
  | 'direct'
  | 'reassignment'
  | 'function_arg_return'
  | 'object_property'
  | 'destructuring'
  | 'multi_file'
  | 'cross_file'
  | 'sanitizer_valid'
  | 'sanitizer_invalid_context'
  | 'false_positive_control'
  | 'config_manifest'
  | 'single_file'
  | 'regression';

export interface SyntheticFixtureFile {
  path: string;
  content: string;
}

export interface SyntheticFixtureCase {
  id: string;
  title: string;
  category: string;
  subcategory: string;
  description: string;
  supportStatus: SupportStatus;
  unsupportedReason?: string;
  expectedResult: 'vulnerable' | 'clean' | 'unsupported';
  controlPairId?: string;
  complexity: FixtureComplexity;
  scanMode?: ScanMode;
  expectedFile: string;
  expectedLine?: number;
  expectedRuleIds: string[];
  expectedVulnFamilies: string[];
  expectedCwe?: string;
  expectedSeverity?: Severity;
  expectedEvidence: string;
  files: SyntheticFixtureFile[];
}

export interface BenchmarkGroundTruthCase {
  id: string;
  repository: string; // owner/repo
  title: string;
  category: string;
  kind: VulnerabilityClassKind;
  supportStatus: SupportStatus;
  unsupportedReason?: string;
  file?: string;
  lineRange?: [number, number];
  expectedCwe?: string;
  expectedVulnFamilies: string[];
  expectedRuleIds: string[];
  evidenceSource: string; // URL, challenge doc, or exact file reference
  notes: string;
}

export interface BenchmarkRepoSpec {
  id: string;
  owner: string;
  repo: string;
  url: string;
  name: string;
  primaryPurpose: string;
  primaryLanguages: string[];
  sentinelSupport: 'full' | 'partial' | 'unsupported';
  supportNotes: string;
  downloadInQuickProfile: boolean;
  downloadInFullProfile: boolean;
  maxArchiveBytesOverride?: number;
}

export interface AcquiredRepositoryRecord {
  id: string;
  owner: string;
  repo: string;
  fullName: string;
  url: string;
  dataset: 'benchmark' | 'random' | 'targeted';
  language: string;
  languagesDetected?: string[];
  license: string;
  sizeKb: number;
  stars: number;
  updatedAt: string;
  defaultBranch: string;
  commitSha: string;
  acquiredAt: string;
  snapshotDir: string;
  archiveBytes: number;
  extractedFilesCount: number;
  skippedEntriesCount: number;
  skippedReasons: string[];
  seed?: number;
  queryTag?: string;
  status: 'acquired' | 'skipped' | 'failed';
  error?: string;
}

export interface AcquisitionManifest {
  schemaVersion: number;
  updatedAt: string;
  randomSeed: number;
  repositories: AcquiredRepositoryRecord[];
}

export interface SecurityTestArtifact {
  file: string;
  category:
    | 'security_unit_test'
    | 'integration_test'
    | 'auth_authz_test'
    | 'injection_test'
    | 'xss_csrf_test'
    | 'api_security_test'
    | 'dependency_check'
    | 'secret_scanning_config'
    | 'semgrep_rule'
    | 'codeql_workflow'
    | 'sast_dast_workflow'
    | 'vulnerable_fixture'
    | 'cve_advisory_ref';
  title: string;
  description: string;
  testNames: string[];
  cveRefs: string[];
  cweRefs: string[];
}

export interface RepositorySecurityTestInventory {
  repository: string;
  commitSha: string;
  scannedAt: string;
  totalArtifacts: number;
  artifacts: SecurityTestArtifact[];
  summaryByCategory: Record<string, number>;
  cveReferences: string[];
  notes: string[];
}

export interface ExternalToolAvailability {
  id: 'semgrep' | 'gitleaks' | 'osv-scanner' | 'trivy' | 'codeql' | 'owasp-zap';
  name: string;
  purpose: string;
  available: boolean;
  binaryPath?: string;
  version?: string;
  installHint: string;
  windowsNotes: string;
}

export interface NormalizedExternalFinding {
  toolId: ExternalToolAvailability['id'];
  originalRuleId: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  evidence: string;
  cweId?: string;
}

export interface ExternalToolRunResult {
  toolId: ExternalToolAvailability['id'];
  repository: string;
  status: 'executed' | 'unavailable' | 'skipped' | 'failed';
  durationMs: number;
  findings: NormalizedExternalFinding[];
  notes: string;
}

export interface BinaryClassificationMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  unsupportedExcluded: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  specificity: number | null;
  fpr: number | null;
  fnr: number | null;
  precisionDisplay: string;
  recallDisplay: string;
  f1Display: string;
  specificityDisplay: string;
  fprDisplay: string;
  fnrDisplay: string;
}

export interface FixtureCaseOutcome {
  fixtureId: string;
  title: string;
  category: string;
  subcategory: string;
  complexity: FixtureComplexity;
  supportStatus: SupportStatus;
  expectedResult: 'vulnerable' | 'clean' | 'unsupported';
  classification: 'TP' | 'FP' | 'TN' | 'FN' | 'UNSUPPORTED';
  matchedFindings: {
    id: string;
    title: string;
    file: string;
    line: number;
    cweId?: string;
    severity: Severity;
    fingerprint: string;
  }[];
  unexpectedFindings: {
    id: string;
    title: string;
    file: string;
    line: number;
    cweId?: string;
    severity: Severity;
    fingerprint: string;
  }[];
  durationMs: number;
  notes: string;
}

export interface BenchmarkCaseOutcome {
  caseId: string;
  repository: string;
  title: string;
  category: string;
  kind: VulnerabilityClassKind;
  supportStatus: SupportStatus;
  classification: 'TP' | 'FN' | 'UNSUPPORTED' | 'NOT_STATICALLY_EVALUABLE';
  matchedFindingIds: string[];
  matchedLocations: string[];
  evidenceSource: string;
  notes: string;
}

export interface RepositoryScanEvaluation {
  repository: string;
  url: string;
  dataset: 'benchmark' | 'random' | 'targeted';
  commitSha: string;
  language: string;
  sizeKb: number;
  stars: number;
  status: 'completed' | 'partial' | 'failed' | 'skipped';
  error?: string;
  ingestionDurationMs: number;
  scanDurationMs: number;
  memoryDeltaBytes: number;
  filesDiscovered: number;
  filesAnalyzed: number;
  filesSkipped: number;
  skippedReasons: string[];
  rulesExecutedSummary: string[];
  uniqueFindingsCount: number;
  findingsWithUsableEvidence: number;
  findingsWithActionableRemediation: number;
  severityTotals: Record<Severity, number>;
  findings: Finding[];
  scanMeta?: {
    languages: ScanResult['project']['languages'];
    frameworks: ScanResult['project']['frameworks'];
    engines: ScanResult['engines'];
    limitations: string[];
    coverage: ScanResult['coverage'];
  };
  securityTestInventory?: RepositorySecurityTestInventory;
  benchmarkOutcomes?: BenchmarkCaseOutcome[];
  externalToolResults?: ExternalToolRunResult[];
  /** For random repos without ground truth: all findings are candidates requiring review */
  groundTruthStatus: 'verified_benchmark' | 'unverified_discovery_candidates';
}

export interface CategoryCoverageSummary {
  category: string;
  supportedFixtures: number;
  unsupportedFixtures: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  metrics: BinaryClassificationMetrics;
  benchmarkTp: number;
  benchmarkFn: number;
  benchmarkExcluded: number;
  randomCandidateFindings: number;
}

export interface DatasetEvaluationBlock {
  datasetId: string;
  datasetVersion: string;
  groundTruthVersion: string;
  manifestSha256: string;
  frozen: boolean;
  overallSupported: BinaryClassificationMetrics;
  byCategory: Record<string, BinaryClassificationMetrics>;
  byComplexity: Record<string, BinaryClassificationMetrics>;
  totalFixtures: number;
  supportedFixtures: number;
  unsupportedFixtures: number;
  excludedCases: { id: string; reason: string }[];
  cases: FixtureCaseOutcome[];
}

export interface EvaluationRunReport {
  schemaVersion: number;
  runId: string;
  label: string;
  profile: EvalProfile;
  startedAt: string;
  completedAt: string;
  totalDurationMs: number;
  randomSeed: number;
  sentinelVersion: string;
  scannerIdentity?: {
    sentinelVersion: string;
    gitCommit: string | null;
    gitAvailable: boolean;
    engineSourceSha256: string;
    engineFilesHashed: number;
  };
  datasetProvenance?: {
    syntheticDatasetId: string;
    syntheticVersion: string;
    syntheticManifestSha256: string;
    syntheticGroundTruthVersion: string;
    frozenBaselineDatasetId: string;
    frozenBaselineManifestSha256: string;
    heldoutDatasetId: string;
    heldoutManifestSha256: string;
    benchmarkDatasetId: string;
    benchmarkManifestSha256: string;
    benchmarkGroundTruthVersion: string;
  };
  nodeVersion: string;
  platform: string;
  dynamicAnalysisStatus: {
    executed: boolean;
    reason: string;
  };
  externalToolAvailability: ExternalToolAvailability[];
  syntheticMetrics: {
    overallSupported: BinaryClassificationMetrics;
    byCategory: Record<string, BinaryClassificationMetrics>;
    byComplexity: Record<string, BinaryClassificationMetrics>;
    totalFixtures: number;
    supportedFixtures: number;
    unsupportedFixtures: number;
    cases: FixtureCaseOutcome[];
  };
  frozenV1SyntheticMetrics?: DatasetEvaluationBlock;
  heldoutMetrics?: DatasetEvaluationBlock;
  benchmarkMetrics: {
    overallSupportedStatic: BinaryClassificationMetrics;
    byRepository: Record<string, BinaryClassificationMetrics>;
    totalCases: number;
    staticSupportedCases: number;
    excludedNonStaticOrUnsupportedCases: number;
    outcomes: BenchmarkCaseOutcome[];
  };
  repositories: RepositoryScanEvaluation[];
  coverageByCategory: CategoryCoverageSummary[];
  coverageByTechnology: Record<
    string,
    {
      repositoriesScanned: number;
      filesAnalyzed: number;
      findingsProduced: number;
      sentinelSupport: string;
    }
  >;
  operationalStats: {
    totalReposAttempted: number;
    totalReposCompleted: number;
    totalReposFailed: number;
    totalFilesDiscovered: number;
    totalFilesAnalyzed: number;
    totalFilesSkipped: number;
    totalScanDurationMs: number;
    peakRssBytes: number;
    crashes: number;
    timeouts: number;
  };
  limitations: string[];
  prioritizedWeaknesses: {
    rank: number;
    area: string;
    impact: 'Critical' | 'High' | 'Medium' | 'Low';
    evidence: string;
    recommendedAction: string;
  }[];
}

export interface MatchedSyntheticDelta {
  matchedTotalCases: number;
  matchedSupportedCases: number;
  matchedUnsupportedExcluded: number;
  baselineOnlyFixtureIds: string[];
  candidateOnlyFixtureIds: string[];
  changedLabelFixtureIds: string[];
  corpusSizeMismatchWarning?: string;
  before: BinaryClassificationMetrics;
  after: BinaryClassificationMetrics;
  tpDelta: number;
  fpDelta: number;
  tnDelta: number;
  fnDelta: number;
  newlyDetectedFixtures: string[];
  newlyMissedFixtures: string[];
  newlyIntroducedFpFixtures: string[];
  eliminatedFpFixtures: string[];
}

export interface RegressionComparisonReport {
  baselineRunId: string;
  candidateRunId: string;
  comparedAt: string;
  sameSeed: boolean;
  baselineSeed: number;
  candidateSeed: number;
  matchedSyntheticDelta: MatchedSyntheticDelta;
  syntheticDelta: {
    tpDelta: number;
    fpDelta: number;
    tnDelta: number;
    fnDelta: number;
    precisionBefore: number | null;
    precisionAfter: number | null;
    recallBefore: number | null;
    recallAfter: number | null;
    f1Before: number | null;
    f1After: number | null;
    newlyDetectedFixtures: string[];
    newlyMissedFixtures: string[];
    newlyIntroducedFpFixtures: string[];
    eliminatedFpFixtures: string[];
  };
  benchmarkDelta: {
    tpDelta: number;
    fnDelta: number;
    newlyDetectedCases: string[];
    newlyMissedCases: string[];
  };
  repositoryDeltas: {
    repository: string;
    sameCommitSha: boolean;
    baselineSha: string;
    candidateSha: string;
    findingsBefore: number;
    findingsAfter: number;
    durationBeforeMs: number;
    durationAfterMs: number;
    newlyDetectedFingerprints: string[];
    noLongerDetectedFingerprints: string[];
  }[];
  performanceDelta: {
    totalScanDurationBeforeMs: number;
    totalScanDurationAfterMs: number;
    durationDeltaMs: number;
  };
}
