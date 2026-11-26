import {
  resolvePostgresSettings,
  type RuntimeConfigSummary,
} from '../config/runtimeConfig';
import { PostgresScanRepository } from './postgresScanRepository';
import {
  SqliteScanRepository,
  type CreateScanRecordInput,
  type FindingQueryFilters,
  type PersistedScanRecord,
  type ScanRepository,
  type StorageReadiness,
} from './scanRepository';
import type {
  CoverageSummary,
  Finding,
  ScanResult,
  ScanStageState,
  ScanStatus,
  ScanSummaryItem,
} from '../../shared/types';

/**
 * Fail-closed repository used when production storage configuration is missing or invalid.
 * Prevents silent fallback to ephemeral local SQLite in production.
 */
export class UnconfiguredScanRepository implements ScanRepository {
  private readonly detail: string;

  constructor(errors: string[]) {
    this.detail =
      errors.join(' ') ||
      'Storage is not configured for production. Provide PostgreSQL connection settings or explicitly opt into single-instance SQLite.';
  }

  async isReady(): Promise<StorageReadiness> {
    return {
      ok: false,
      engine: 'unconfigured',
      location: 'unconfigured',
      detail: this.detail,
      migrationVersion: null,
    };
  }

  private fail(): never {
    throw new Error(this.detail);
  }

  async getOrCreateWorkspaceByTokenHash(): Promise<string> {
    this.fail();
  }
  async findWorkspaceByTokenHash(): Promise<string | null> {
    this.fail();
  }
  async createScan(_input: CreateScanRecordInput): Promise<PersistedScanRecord> {
    this.fail();
  }
  async updateScanProgress(_scanId: string, _stages: ScanStageState[], _status?: ScanStatus): Promise<void> {
    this.fail();
  }
  async saveScanResult(_scanId: string, _result: ScanResult): Promise<void> {
    this.fail();
  }
  async saveScanFailure(): Promise<void> {
    this.fail();
  }
  async markInFlightScansInterrupted(): Promise<number> {
    return 0;
  }
  async updateFindingAiEnrichment(): Promise<boolean> {
    this.fail();
  }
  async getScan(): Promise<PersistedScanRecord | null> {
    this.fail();
  }
  async listScansByOwner(): Promise<ScanSummaryItem[]> {
    this.fail();
  }
  async getScanFindings(_scanId: string, _filters?: FindingQueryFilters): Promise<Finding[]> {
    this.fail();
  }
  async getFinding(): Promise<Finding | null> {
    this.fail();
  }
  async getScanCoverage(): Promise<CoverageSummary | null> {
    this.fail();
  }
  async countActiveScans(): Promise<number> {
    return 0;
  }
  async deleteScan(): Promise<boolean> {
    this.fail();
  }
  async deleteExpiredScans(): Promise<number> {
    return 0;
  }
  async close(): Promise<void> {
    // Nothing to close
  }
}

export async function createConfiguredRepository(
  config: RuntimeConfigSummary,
  options?: { dbPath?: string; env?: NodeJS.ProcessEnv },
): Promise<ScanRepository> {
  const env = options?.env ?? process.env;

  if (config.storageProvider === 'postgres') {
    const pgInfo = resolvePostgresSettings(env);
    if (!pgInfo.configured) {
      return new UnconfiguredScanRepository(config.errors);
    }
    const repo = new PostgresScanRepository(pgInfo.settings);
    try {
      await repo.initialize();
    } catch {
      // Readiness probe will report exact non-secret connectivity failure without crashing liveness
    }
    return repo;
  }

  // SQLite selected
  if (config.isProd && !config.allowSingleInstanceSqliteInProd) {
    return new UnconfiguredScanRepository(config.errors);
  }

  return new SqliteScanRepository(options?.dbPath);
}
