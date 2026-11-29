/**
 * Phase 9 Multi-Language Security Engine Architecture — Core Language Adapter Contract.
 *
 * Separates the 13 static-analysis concerns across language ecosystems without forcing
 * one language's AST, module semantics, or execution model onto another:
 *   1. File discovery             (adapter.selectFiles)
 *   2. Language identification    (adapter.capabilities)
 *   3. Parsing                    (adapter-specific AST bridge/parser)
 *   4. Symbol indexing            (adapter-specific module/symbol index)
 *   5. Module resolution          (adapter-specific relative/package resolver)
 *   6. Source identification      (framework/request input registry)
 *   7. Sink identification        (language-native dangerous API registry)
 *   8. Taint propagation          (inter-procedural, branch-aware taint engine)
 *   9. Sanitizer recognition      (context-matched validation/escaping registry)
 *  10. Vulnerability rules        (evidence-backed rules & auth/IDOR analyzer)
 *  11. Finding normalization      (shared RawDetection -> layer5Correlator Finding)
 *  12. Analysis completeness      (structured LanguageCompletenessReport)
 *  13. Reporting                  (scanOrchestrator + shared/reportBuilder)
 *
 * Future language adapters (e.g., a future PHP adapter using a PHP-Parser AST bridge,
 * PSR-4/Composer module resolver, Laravel/Symfony framework index, and PHP-native taint
 * rules) implement this exact `SecurityLanguageAdapter` contract and register with
 * `LanguageAdapterRegistry` without rewriting the core Sentinel pipeline.
 */

import type {
  DependencyInventoryReport,
  DetectedRoute,
  EngineExecutionRecord,
  IngestedFile,
  LanguageCompletenessReport,
  ScanMode,
} from '../../../shared/types';
import type { RawDetection } from '../layer1ConfigSecrets';

export type SupportedLanguageId = 'javascript_typescript' | 'python';

export interface LanguageAdapterCapabilities {
  adapterId: string;
  languageId: SupportedLanguageId;
  displayName: string;
  fileExtensions: string[];
  manifestFiles: string[];
  supportedLanguageVersion: string;
  supportedFrameworks: string[];
  supportedSourcePatterns: string[];
  supportedSinks: string[];
  supportedVulnerabilityCategories: string[];
  crossFileAnalysis: boolean;
  unsupportedConstructs: string[];
}

export interface LanguageAdapterContext {
  files: IngestedFile[];
  mode: ScanMode;
  signal?: AbortSignal;
  /** Explicitly opt-in to online OSV.dev PyPI advisory queries for exact resolved Python packages (default: false / offline). */
  onlinePyPiOsvLookup?: boolean;
}

export interface LanguageFrameworkDetection {
  name: string;
  layer: 'frontend' | 'backend' | 'fullstack' | 'build';
  version?: string;
}

export interface LanguageAdapterRunResult {
  adapterId: string;
  languageId: SupportedLanguageId;
  detections: RawDetection[];
  engineRecords: EngineExecutionRecord[];
  completeness: LanguageCompletenessReport;
  detectedFrameworks: LanguageFrameworkDetection[];
  detectedDatabases: { name: string; evidence: string }[];
  detectedAuthMechanisms: string[];
  routes: DetectedRoute[];
  dependencyInventory?: DependencyInventoryReport;
  limitations: string[];
}

export interface SecurityLanguageAdapter {
  readonly capabilities: LanguageAdapterCapabilities;
  /** Discover all source/manifest files belonging to this language ecosystem. */
  selectFiles(files: IngestedFile[]): IngestedFile[];
  /** Execute the language-specific static security analysis pipeline. */
  analyze(ctx: LanguageAdapterContext): Promise<LanguageAdapterRunResult>;
}

export class LanguageAdapterRegistry {
  private readonly adapters = new Map<string, SecurityLanguageAdapter>();

  register(adapter: SecurityLanguageAdapter): void {
    this.adapters.set(adapter.capabilities.adapterId, adapter);
  }

  get(adapterId: string): SecurityLanguageAdapter | undefined {
    return this.adapters.get(adapterId);
  }

  list(): SecurityLanguageAdapter[] {
    return Array.from(this.adapters.values());
  }

  listCapabilities(): LanguageAdapterCapabilities[] {
    return this.list().map((a) => a.capabilities);
  }
}
