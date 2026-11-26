export type ScanMode = 'frontend' | 'backend' | 'fullstack';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

export type Confidence = 'High' | 'Medium' | 'Low';

export type VerificationStatus =
  | 'Confirmed'
  | 'Strong Evidence'
  | 'Needs Review'
  | 'Not Tested';

export type ThreatPerspectiveId =
  | 'user'
  | 'hacker'
  | 'business'
  | 'infrastructure'
  | 'data'
  | 'supply_chain';

export type PerspectiveTier = 'primary' | 'secondary';

export interface ThreatSubcategory {
  code: string;
  name: string;
  description: string;
  v1Implemented: boolean;
}

export interface ThreatPerspectiveDefinition {
  id: ThreatPerspectiveId;
  name: string;
  shortName: string;
  tier: PerspectiveTier;
  summary: string;
  v1CoverageNote: string;
  geometryMotif: string;
  subcategories: ThreatSubcategory[];
}

export interface ThreatMapping {
  perspective: ThreatPerspectiveId;
  categoryCode: string;
  categoryName: string;
}

export interface TaintStep {
  role: 'source' | 'propagator' | 'sink';
  label: string;
  file: string;
  line: number;
  snippet: string;
}

export interface CodeEvidenceLocation {
  file: string;
  line: number;
  column?: number;
  endLine?: number;
  snippet: string;
  contextBefore?: { line: number; text: string }[];
  contextAfter?: { line: number; text: string }[];
  engine: string;
  note?: string;
}

export interface FindingReference {
  standard: 'OWASP' | 'CWE' | 'ASVS' | 'OSV' | 'Guidance';
  id: string;
  label: string;
  url?: string;
}

export interface AdvisoryMetadata {
  id: string;
  packageName: string;
  ecosystem: string;
  resolvedVersion: string;
  dependencyType: 'direct' | 'transitive';
  affectedRanges: string[];
  fixedVersions: string[];
  lockfileSource?: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  title: string;
  description: string;
  vulnerabilityCategory: string;
  cweId?: string;
  owaspCategory?: string;
  perspectives: ThreatMapping[];
  severity: Severity;
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  verificationRationale: string;
  detectionMethods: string[];
  primaryFile: string;
  primaryLine: number;
  evidence: CodeEvidenceLocation[];
  taintPath?: TaintStep[];
  advisory?: AdvisoryMetadata;
  userFriendlyExplanation: string;
  technicalExplanation: string;
  attackScenario: string;
  potentialImpact: string;
  recommendedRemediation: string;
  remediationExample?: {
    beforeLabel: string;
    afterCode: string;
  };
  verificationMethod: string;
  references: FindingReference[];
  affectedComponents: string[];
  relatedFindingIds: string[];
  aiEnriched?: {
    generatedAt: string;
    model: string;
    plainEnglish: string;
    technicalDeepDive: string;
    remediationSteps: string[];
    impactSummary: string;
  };
}

export interface CodeQualitySignal {
  id: string;
  title: string;
  category:
    | 'Code Duplication'
    | 'Generic Error Handling'
    | 'Type Safety Erosion'
    | 'Boilerplate & Complexity'
    | 'Unused Declarations';
  file: string;
  line: number;
  snippet: string;
  explanation: string;
  recommendation: string;
}

export type EngineStatus = 'executed' | 'partial' | 'skipped' | 'unavailable' | 'failed';

export interface EngineExecutionRecord {
  id: string;
  name: string;
  layer: string;
  status: EngineStatus;
  filesAnalyzed: number;
  findingsProduced: number;
  durationMs: number;
  notes: string;
}

export interface DetectedRoute {
  method: string;
  path: string;
  file: string;
  line: number;
  hasAuthMiddleware: boolean;
}

export interface ProjectIntelligence {
  projectName: string;
  sourceType: 'zip' | 'folder' | 'github' | 'fixture';
  sourceLabel: string;
  totalFilesIngested: number;
  analyzableFiles: number;
  skippedFiles: number;
  skippedReasons: string[];
  totalBytes: number;
  languages: { name: string; fileCount: number; supported: 'full' | 'partial' | 'unsupported' }[];
  frameworks: { name: string; layer: 'frontend' | 'backend' | 'fullstack' | 'build'; version?: string }[];
  databases: { name: string; evidence: string }[];
  dependencyCount: number;
  devDependencyCount: number;
  lockfiles: string[];
  configFiles: string[];
  routes: DetectedRoute[];
  middlewareFiles: string[];
  authMechanisms: string[];
  fileOperationCount: number;
  externalIntegrations: string[];
  unsupportedEcosystemWarnings: string[];
}

export interface PerspectiveSummary {
  id: ThreatPerspectiveId;
  uniqueFindingCount: number;
  severityCounts: Record<Severity, number>;
  verificationCounts: Record<VerificationStatus, number>;
  coverageStatus: 'Evaluated' | 'Partial (V1 Scope)' | 'Skipped for Mode' | 'Not Tested';
  coverageDetail: string;
  subcategoryCounts: Record<string, number>;
}

export type ScanStageId =
  | 'ingestion'
  | 'technology_detection'
  | 'structure_analysis'
  | 'frontend_analysis'
  | 'backend_analysis'
  | 'dependency_config'
  | 'threat_classification'
  | 'report_generation';

export interface ScanStageState {
  id: ScanStageId;
  label: string;
  status: 'pending' | 'running' | 'completed' | 'skipped' | 'partial' | 'failed';
  detail: string;
  startedAt?: number;
  completedAt?: number;
}

export interface FileProcessingCoverage {
  totalFilesSeen: number;
  supportedFilesAnalyzed: number;
  skippedFiles: number;
  unsupportedFiles: number;
  skippedReasons: string[];
}

export interface EngineExecutionCoverage {
  totalEngines: number;
  availableEngines: number;
  executedEngines: number;
  partialEngines: number;
  unavailableEngines: number;
  skippedEngines: number;
  failedEngines: number;
}

export interface SecurityCheckCoverage {
  applicableChecks: number;
  executedChecks: number;
  triggeredChecks: number;
  passedChecks: number;
  notTestedChecks: number;
  unsupportedChecks: number;
  denominatorLabel: string;
}

export interface ClassificationCoverageEntry {
  perspectiveId: ThreatPerspectiveId;
  name: string;
  tier: PerspectiveTier;
  status: PerspectiveSummary['coverageStatus'];
  implementedCategories: number;
  totalCategories: number;
  notTestedCategories: number;
}

export interface AnalysisCompleteness {
  filesDiscovered: number;
  filesFiltered: number;
  filesParsedSuccessfully: number;
  filesParsedUnsuccessfully: number;
  filesFullyAnalyzed: number;
  filesPartiallyAnalyzed: number;
  modulesResolved: number;
  modulesUnresolved: number;
  functionsAnalyzed: number;
  crossFileFlowsFollowed: number;
  flowsSkippedDueToBudgets: number;
  rulesUnavailable: string[];
  unsupportedCategories: string[];
  isCompleteAudit: boolean;
  completenessStatement: string;
}

export interface CoverageSummary {
  mode: ScanMode;
  analyzableFilesScanned: number;
  totalFilesIngested: number;
  enginesExecuted: number;
  enginesTotal: number;
  enginesPartialOrUnavailable: number;
  testedAreas: string[];
  untestedOrLimitedAreas: string[];
  fileProcessing: FileProcessingCoverage;
  engineExecution: EngineExecutionCoverage;
  securityChecks: SecurityCheckCoverage;
  classificationCoverage: ClassificationCoverageEntry[];
  analysisCompleteness?: AnalysisCompleteness;
}

export type ScanStatus = 'running' | 'completed' | 'partial' | 'failed' | 'interrupted';

export interface ScanResult {
  scanId: string;
  createdAt: string;
  completedAt: string;
  durationMs: number;
  status: 'completed' | 'partial' | 'failed' | 'interrupted';
  error?: string;
  mode: ScanMode;
  project: ProjectIntelligence;
  findings: Finding[];
  codeQualitySignals: CodeQualitySignal[];
  severityTotals: Record<Severity, number>;
  verificationTotals: Record<VerificationStatus, number>;
  perspectives: Record<ThreatPerspectiveId, PerspectiveSummary>;
  engines: EngineExecutionRecord[];
  stages: ScanStageState[];
  coverage: CoverageSummary;
  limitations: string[];
  aiAvailable: boolean;
}

export interface ScanSummaryItem {
  scanId: string;
  projectName: string;
  sourceType: 'zip' | 'folder' | 'github' | 'fixture';
  mode: ScanMode;
  status: ScanStatus;
  createdAt: string;
  completedAt?: string;
  uniqueFindingCount: number;
  criticalCount: number;
  highCount: number;
}

export interface IngestedFile {
  path: string;
  content: string;
  size: number;
}

export interface IngestionResult {
  projectName: string;
  sourceType: 'zip' | 'folder' | 'github' | 'fixture';
  sourceLabel: string;
  files: IngestedFile[];
  totalFilesSeen: number;
  skippedFiles: number;
  skippedReasons: string[];
  totalBytes: number;
}
