export type ScanMode = 'frontend' | 'backend' | 'fullstack';

export type ScanSourceType = 'zip' | 'folder' | 'github' | 'fixture' | 'sample';

export type LanguageSelectionMode = 'auto' | 'javascript_typescript' | 'python';

export interface SampleProjectMetadata {
  id: string;
  name: string;
  language: 'JavaScript / TypeScript' | 'Python';
  languageId: 'javascript_typescript' | 'python';
  framework: string;
  projectType: 'vulnerable' | 'secure';
  typeLabel: string;
  fileCount: number;
  totalBytes: number;
  shortDescription: string;
  demonstratesLabel: string;
  recommendedMode: ScanMode;
}

export interface SampleProjectFilePreview {
  path: string;
  size: number;
  language: string;
  content: string;
}

export interface SampleProjectDetail {
  sample: SampleProjectMetadata;
  files: SampleProjectFilePreview[];
}

export interface LanguageSelectionSummary {
  selectedMode: LanguageSelectionMode;
  detectedLanguages: {
    id: 'javascript_typescript' | 'python';
    label: string;
    sourceFiles: number;
    manifestFiles: string[];
    confidence: 'high' | 'medium' | 'low';
  }[];
  isMixedProject: boolean;
  confidence: 'high' | 'medium' | 'low';
  confidenceReason: string;
  activeAdapters: string[];
  skippedAdapters: string[];
  filesAssignedByAdapter: Record<string, number>;
  excludedByLanguageSelection: {
    count: number;
    languages: { name: string; fileCount: number }[];
    note: string;
  };
  unsupportedFiles: {
    count: number;
    languages: { name: string; fileCount: number }[];
  };
  timingsMs: {
    fileDiscoveryMs: number;
    languageDetectionMs: number;
    jsTsParsingMs: number;
    pythonParsingMs: number;
    totalScanMs: number;
  };
}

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
  /** Advisory human review, separate from scanner evidence and severity. */
  review?: import('./findingReview').FindingReview;
  reviewHistory?: import('./findingReview').FindingReview[];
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
  /** Primary source language (e.g., 'javascript', 'typescript', 'python', 'config') */
  language?: string;
  /** Detected framework context when applicable (e.g., 'Express', 'Flask', 'Django', 'FastAPI') */
  framework?: string;
  /** Phase 10: Template security context metadata for Jinja2 / Django Templates findings */
  templateMetadata?: {
    engine: 'Jinja2' | 'Django Templates' | 'Unknown';
    templateFile?: string;
    templateLine?: number;
    context:
      | 'html_text'
      | 'html_attribute'
      | 'url_attribute'
      | 'javascript'
      | 'css'
      | 'raw_html'
      | 'template_source'
      | 'environment_config';
    autoescapeState: 'enabled' | 'disabled' | 'bypassed' | 'unresolved';
    autoescapeEvidence: string;
    inheritanceChain?: string[];
    sourceFile?: string;
    sourceLine?: number;
  };
  /** Phase 10: XML parser / XXE analysis metadata */
  xmlMetadata?: {
    library: string;
    parserCall: string;
    externalEntityRisk: 'xxe_enabled' | 'entity_expansion_dos' | 'dtd_loading' | 'unresolved_config';
    parserConfigEvidence: string;
    inputSource?: string;
  };
  /** Phase 11: Primary rule identifier for traceability and remediation intelligence */
  ruleId?: string;
  /** Phase 10: Explicit analysis limitations or uncertainties for this finding */
  analysisLimitations?: string[];
  /** Phase 11: Contextual security configuration & relationship metadata */
  configContext?: SecurityConfigContextMetadata;
  /** Phase 11: Evidence-backed remediation plan (populated on demand or during scan) */
  remediationPlan?: RemediationPlan;
  /** Phase 11: Latest verified remediation workflow result (only populated after real rescan) */
  remediationVerification?: RemediationVerificationResult;
  aiEnriched?: {
    generatedAt: string;
    model: string;
    plainEnglish: string;
    technicalDeepDive: string;
    remediationSteps: string[];
    impactSummary: string;
  };
}

export type ConfigEnvironmentKind =
  | 'production'
  | 'staging'
  | 'development'
  | 'testing'
  | 'unknown';

export type SecurityHeaderState =
  | 'explicitly_configured'
  | 'middleware_configured'
  | 'proxy_configured'
  | 'absent_in_app_code'
  | 'weak_configuration'
  | 'unknown';

export interface SecurityConfigContextMetadata {
  environment: ConfigEnvironmentKind;
  environmentEvidence: string;
  effectiveConfigConfidence: Confidence;
  configCategory:
    | 'debug_mode'
    | 'secret_management'
    | 'cors_policy'
    | 'cookie_security'
    | 'security_headers'
    | 'host_validation'
    | 'proxy_trust'
    | 'transport_https'
    | 'middleware_order'
    | 'csrf_config'
    | 'database_transport';
  configRelationshipChain: string[];
  resolvedValues: Record<string, string>;
  importedConfigSources: string[];
  middlewareOrder?: string[];
  unresolvedValues?: string[];
  headerStates?: Record<string, SecurityHeaderState>;
  exploitabilityConditions: string;
}

export interface RemediationPatchProposal {
  file: string;
  originalCode: string;
  proposedCode: string;
  unifiedDiff: string;
  changeExplanations: string[];
  environmentTargetNote?: string;
  canAutoPatch: boolean;
  uncertaintyReason?: string;
}

export interface RemediationPlan {
  findingId: string;
  ruleId: string;
  framework: string;
  file: string;
  line: number;
  codePattern: string;
  whatIsWrong: string;
  whyItMatters: string;
  sourceAndSink: string;
  howItCanArise: string;
  whatToChange: string[];
  whyFixAddressesIssue: string;
  codeExample: {
    beforeLabel: string;
    afterCode: string;
  };
  verificationCriteria: string[];
  remainingLimitations: string[];
  patchProposal?: RemediationPatchProposal;
  generatedAt: string;
  generationDurationMs: number;
}

export type RemediationVerificationStatus =
  | 'Verified Fixed'
  | 'Finding Still Present'
  | 'Partially Fixed'
  | 'New Security Issue Introduced'
  | 'Verification Incomplete'
  | 'Unable to Verify';

export interface RemediationRegressionCheck {
  name: string;
  kind: 'positive_control' | 'negative_control' | 'coverage_guard' | 'parser_guard';
  passed: boolean;
  detail: string;
}

export interface RemediationVerificationResult {
  findingId: string;
  status: RemediationVerificationStatus;
  verifiedAt: string;
  patchedFiles: string[];
  unifiedDiff?: string;
  targetFindingResolved: boolean;
  affectedFileReanalyzed: boolean;
  coverageMaintained: boolean;
  originalFindingCount: number;
  updatedFindingCount: number;
  newFindingsIntroduced: {
    id: string;
    title: string;
    severity: Severity;
    file: string;
    line: number;
  }[];
  remainingRelatedFindings: number;
  regressionChecksPassed: boolean;
  regressionChecks: RemediationRegressionCheck[];
  rationale: string;
  limitations: string[];
  timingsMs: {
    patchApplyMs: number;
    rescanMs: number;
    regressionMs: number;
    totalVerificationMs: number;
  };
}

export interface ConfigurationCoverageSummary {
  configFilesDiscovered: number;
  configFilesAnalyzed: number;
  configFilesFailed?: number;
  environmentsDetected: ConfigEnvironmentKind[];
  relationshipsTraced: number;
  crossFileOverridesResolved?: number;
  middlewareStacksAnalyzed: number;
  headersEvaluated: Record<string, SecurityHeaderState>;
  unresolvedConfigValues: number;
  circularConfigImportsDetected?: number;
  budgetExhaustionReasons: string[];
  timingsMs: {
    discoveryMs: number;
    resolutionMs: number;
    totalConfigMs: number;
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

export interface DependencyInventoryEntry {
  ecosystem: 'pypi' | 'npm' | string;
  packageName: string;
  declaredSpec?: string;
  resolvedVersion?: string;
  dependencyType: 'direct' | 'transitive' | 'unknown';
  sourceFile: string;
  line?: number;
  isPinned: boolean;
  isUnresolvedConstraint?: boolean;
}

export interface DependencyInventoryReport {
  ecosystem: 'pypi' | 'npm' | string;
  manifestFiles: string[];
  lockfiles: string[];
  entries: DependencyInventoryEntry[];
  directCount: number;
  transitiveCount: number;
  unresolvedConstraintCount: number;
  parseErrors: { file: string; message: string }[];
  note: string;
  /** Phase 10: Optional opt-in online OSV.dev advisory lookup record (never claimed when offline) */
  advisoryLookup?: {
    mode: 'offline' | 'online_osv';
    attempted: boolean;
    completed: boolean;
    checkedAt?: string;
    queriedPackages: number;
    skippedUnresolvedConstraints: number;
    advisoriesFound: number;
    error?: string;
    advisories?: {
      packageName: string;
      resolvedVersion: string;
      advisoryId: string;
      summary: string;
      severity: string;
      fixedVersions: string[];
      sourceFile: string;
    }[];
  };
}

export interface ProjectIntelligence {
  /** Local identity of admitted text only; absent on legacy records. */
  assessedSnapshot?: import('./snapshotIdentity').AssessedSnapshotIdentity;
  /** Optional scoped raw-content comparison for unskipped folder uploads. */
  monitorContent?: import('./snapshotIdentity').MonitorContentIdentity;
  projectName: string;
  sourceType: ScanSourceType;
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
  /** Phase 9: Ecosystem dependency inventories (reported distinctly from confirmed CVE advisories) */
  dependencyInventories?: DependencyInventoryReport[];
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
  status: 'pending' | 'running' | 'completed' | 'skipped' | 'partial' | 'failed' | 'cancelled';
  detail: string;
  startedAt?: number;
  completedAt?: number;
}

export interface ScanLiveTelemetry {
  filesDiscovered: number;
  filesAnalyzed: number;
  filesSkipped: number;
  detectedLanguages: string[];
  activeEngines: string[];
  startedAtMs: number;
  warnings: string[];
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

export interface LanguageCompletenessReport {
  language: string;
  adapterId: string;
  status: EngineStatus;
  supportedLanguageVersion: string;
  runtimeVersion?: string;
  supportedFrameworks: string[];
  detectedFrameworks: string[];
  supportedCategories: string[];
  filesDiscovered: number;
  filesParsedSuccessfully: number;
  filesParsedUnsuccessfully: number;
  filesFullyAnalyzed: number;
  filesPartiallyAnalyzed: number;
  modulesResolved: number;
  modulesUnresolved: number;
  functionsAnalyzed: number;
  routesAnalyzed: number;
  crossFileFlowsFollowed: number;
  flowsSkippedDueToBudgets: number;
  unresolvedAuthHelpers: number;
  findingsSuppressedBySanitizer: number;
  unsupportedConstructs: string[];
  parserFailures: { file: string; line?: number; message: string }[];
  budgetExhaustionReasons: string[];
  stageTimingsMs?: Record<string, number>;
  /** Phase 10: Template & XML/XXE completeness metrics for Python projects */
  templatesDiscovered?: number;
  templatesParsedSuccessfully?: number;
  templatesParsedUnsuccessfully?: number;
  templateInheritanceResolved?: number;
  unresolvedDynamicTemplates?: number;
  xmlParsersAnalyzed?: number;
  unresolvedXmlConfigs?: number;
  completenessStatement: string;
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
  /** Phase 8: Express/HTTP routes analyzed for authorization & data-flow */
  routesAnalyzed?: number;
  /** Phase 8: Protected resource authorization relationships traced */
  protectedResourceRelationships?: number;
  /** Phase 8: Authorization helpers or middlewares that could not be statically resolved */
  unresolvedAuthHelpers?: number;
  /** Phase 8: Candidate findings suppressed by verified context-appropriate sanitizers or ownership checks */
  findingsSuppressedBySanitizer?: number;
  /** Phase 8: Detailed budget exhaustion reasons if any static bound was reached */
  budgetExhaustionReasons?: string[];
  /** Phase 8: Per-stage analysis timing breakdown (ms) */
  stageTimingsMs?: {
    indexingMs: number;
    taintControlFlowMs: number;
    cmdiAnalysisMs: number;
    authAnalysisMs: number;
    totalLayer3Ms: number;
  };
  /** Phase 9: Per-language structured completeness reports (kept strictly separate per language) */
  languageReports?: LanguageCompletenessReport[];
  /** Phase 11: Contextual security configuration analysis coverage & timings */
  configurationCoverage?: ConfigurationCoverageSummary;
  rulesUnavailable: string[];
  unsupportedCategories: string[];
  isCompleteAudit: boolean;
  completenessStatement: string;
}

export interface CoverageSummary {
  /** Scanner/rule version that produced this result; absent on legacy records. */
  scannerVersion?: string;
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
  /** Phase 9.5: Selected language mode, detected languages, active/skipped adapters, excluded files & timings */
  languageSelection?: LanguageSelectionSummary;
}

export type ScanStatus =
  | 'queued'
  | 'initializing'
  | 'running'
  | 'cancelling'
  | 'completed'
  | 'partial'
  | 'failed'
  | 'interrupted'
  | 'cancelled';

export interface ScanResult {
  scanId: string;
  createdAt: string;
  completedAt: string;
  durationMs: number;
  status: 'completed' | 'partial' | 'failed' | 'interrupted' | 'cancelled';
  error?: string;
  mode: ScanMode;
  /** Phase 9.5: User-selected language mode ('auto' | 'javascript_typescript' | 'python') */
  languageMode?: LanguageSelectionMode;
  /** Phase 9.5: Structured language detection, adapter activation & exclusion attribution */
  languageSelection?: LanguageSelectionSummary;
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
  sourceType: ScanSourceType;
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
  sourceType: ScanSourceType;
  sourceLabel: string;
  files: IngestedFile[];
  totalFilesSeen: number;
  skippedFiles: number;
  skippedReasons: string[];
  totalBytes: number;
  /** Optional Phase 9.5 file discovery duration measured during ingestion */
  discoveryDurationMs?: number;
}
