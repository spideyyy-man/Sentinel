import React, { useCallback, useEffect, useRef, useState } from 'react';
import { appendRuntimeSample, type RuntimeSample } from '../app/runtimeHistory';
import { OperationalHealthPanel } from './OperationalHealthPanel';
import { MonitoringDashboardPanel } from './MonitoringDashboardPanel';
import { StorageMaintenancePanel } from './StorageMaintenancePanel';
import type { InventoryState } from '../app/storageOverview';
import {
  CheckCircle2,
  Database,
  HardDrive,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  WifiOff,
  X,
} from 'lucide-react';

interface OptionalNetworkFeature {
  feature: string;
  destination: string;
  dataSent: string;
  enabled: boolean;
}

interface LocalDiagnosticsResponse {
  service: string;
  appVersion: string;
  schemaVersion: string;
  environment: string;
  offlineMode: boolean;
  runtime: {
    nodeVersion: string;
    platform: string;
    arch: string;
    uptimeSec: number;
    pid: number;
    rssMb: number;
    heapUsedMb: number;
    activeScans: number;
    activePythonWorkers: number;
  };
  python: {
    available: boolean;
    version: string | null;
    command: string | null;
    reason: string | null;
  };
  storage: {
    ready: boolean;
    engine: string;
    databasePath: string;
    backupDir: string | null;
    backupCount: number;
    walMode: boolean;
    foreignKeysEnabled: boolean;
    integrityOk: boolean;
    sizeBytes: number;
    walSizeBytes: number;
    counts: {
      workspaces: number;
      scans: number;
      findings: number;
      remediationHistory: number;
      preferences: number;
    } | null;
  };
  engines: Record<string, string>;
  privacy: {
    deploymentModel: string;
    bindsLoopbackByDefault: boolean;
    executesScannedCode: boolean;
    modifiesScannedProjects: boolean;
    autoScansDisk: boolean;
    tempDirectoryRoot: string;
    optionalNetworkFeatures: OptionalNetworkFeature[];
  };
}

interface BackupEntry {
  filename: string;
  createdAt: string;
  sizeBytes: number;
  sha256: string;
  schemaVersion: string;
  isRecoveryBackup: boolean;
  counts: {
    scans: number;
    findings: number;
  };
}

interface LocalStatusPrivacyModalProps {
  open: boolean;
  onClose: () => void;
  buildApiHeaders: (extra?: Record<string, string>) => Record<string, string>;
  buildMutatingHeaders: (extra?: Record<string, string>) => Promise<Record<string, string>>;
  onDataRestored?: () => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const LocalStatusPrivacyModal: React.FC<LocalStatusPrivacyModalProps> = ({
  open,
  onClose,
  buildApiHeaders,
  buildMutatingHeaders,
  onDataRestored,
}) => {
  const [diag, setDiag] = useState<LocalDiagnosticsResponse | null>(null);
  const [history, setHistory] = useState<RuntimeSample[]>([]);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const [stale, setStale] = useState(false);
  const inFlight = useRef(false);
  const [backups, setBackups] = useState<BackupEntry[]>([]);
  const [backupsSupported, setBackupsSupported] = useState(false);
  const [inventory, setInventory] = useState<InventoryState>('unknown');
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [confirmRestoreFile, setConfirmRestoreFile] = useState<string | null>(null);

  const loadDiagnostics = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setLoading(true);
    setStale(false);
    try {
      const headers = buildApiHeaders();
      const [diagResp, backupsResp] = await Promise.all([
        fetch('/api/diagnostics', { headers, credentials: 'same-origin' }),
        fetch('/api/storage/backups', { headers, credentials: 'same-origin' }),
      ]);
      if (diagResp.ok) {
        const next = (await diagResp.json()) as LocalDiagnosticsResponse;
        const at = Date.now();
        setDiag(next);
        setHistory(prev => appendRuntimeSample(prev, next.runtime, at));
        setLastUpdated(at);
      } else {
        setStale(true);
        setStatusMessage({kind:'err', text:'Local diagnostics refresh failed.'});
      }
      if (backupsResp.ok) {
        const bData = (await backupsResp.json()) as {
          supported: boolean;
          backups: BackupEntry[];
        };
        const validList = Array.isArray(bData.backups);
        setBackupsSupported(bData.supported === true && validList);
        setInventory(bData.supported === false ? 'unsupported' : bData.supported === true && validList ? 'ready' : 'unavailable');
        setBackups(bData.supported === true && validList ? bData.backups : []);
      } else {
        setBackupsSupported(false);
        setInventory('unavailable');
        setBackups([]);
        setStatusMessage({kind:'err', text:'Backup listing unavailable; refresh to retry.'});
      }
    } catch {
      setStale(true);
      setBackupsSupported(false);
      setInventory('unavailable');
      setBackups([]);
      setStatusMessage({ kind: 'err', text: 'Unable to load local diagnostics from the Sentinel backend.' });
    } finally {
      inFlight.current = false;
      setLoading(false);
    }
  }, [buildApiHeaders]);

  useEffect(() => {
    if (open) {
      setStatusMessage(null);
      setConfirmRestoreFile(null);
      void loadDiagnostics();
    }
  }, [open, loadDiagnostics]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const handleCreateBackup = async () => {
    setBusyAction('backup');
    setStatusMessage(null);
    try {
      const headers = await buildMutatingHeaders({ 'Content-Type': 'application/json' });
      const resp = await fetch('/api/storage/backup', {
        method: 'POST',
        headers,
        credentials: 'same-origin',
        body: JSON.stringify({}),
      });
      const body = (await resp.json().catch(() => ({}))) as {
        backup?: BackupEntry;
        error?: string;
      };
      if (!resp.ok) {
        setStatusMessage({ kind: 'err', text: body.error || 'Backup creation failed.' });
      } else {
        setStatusMessage({
          kind: 'ok',
          text: `Verified SQLite backup created: ${body.backup?.filename || 'saved'} (${formatBytes(body.backup?.sizeBytes || 0)}).`,
        });
        await loadDiagnostics();
      }
    } catch {
      setStatusMessage({ kind: 'err', text: 'Could not reach local backend to create backup.' });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRestoreBackup = async (filename: string) => {
    setBusyAction(`restore:${filename}`);
    setStatusMessage(null);
    try {
      const headers = await buildMutatingHeaders({ 'Content-Type': 'application/json' });
      const resp = await fetch('/api/storage/restore', {
        method: 'POST',
        headers,
        credentials: 'same-origin',
        body: JSON.stringify({ filename }),
      });
      const body = (await resp.json().catch(() => ({}))) as { error?: string };
      if (!resp.ok) {
        setStatusMessage({ kind: 'err', text: body.error || 'Backup restore failed.' });
      } else {
        setConfirmRestoreFile(null);
        setStatusMessage({
          kind: 'ok',
          text: `Restored verified backup ${filename}. A pre-restore recovery snapshot was saved automatically.`,
        });
        await loadDiagnostics();
        onDataRestored?.();
      }
    } catch {
      setStatusMessage({ kind: 'err', text: 'Could not reach local backend to restore backup.' });
    } finally {
      setBusyAction(null);
    }
  };

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="local-status-privacy-title"
      className="animate-sentinel-fade fixed inset-0 z-50 flex items-center justify-center bg-[#060A0E]/80 p-4 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[88vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl border border-[#2C3650] bg-[#121726] text-[#EEF1F8] shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#2C3650] bg-[#16222B] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-[#75DDB1]" aria-hidden="true" />
            <div>
              <h2 id="local-status-privacy-title" className="font-display text-base font-semibold text-[#EEF1F8]">
                Sentinel Command Center
              </h2>
              <p className="text-xs text-[#9BB0BA]">
                Local runtime, privacy and maintenance
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadDiagnostics()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#121726] px-2.5 py-1.5 text-xs font-medium text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Local Status and Privacy"
              className="rounded-lg p-1.5 text-[#9BB0BA] hover:bg-[#252E44] hover:text-[#EEF1F8] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-sm">
          {statusMessage && (
            <div
              className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                statusMessage.kind === 'ok'
                  ? 'border-[#9DB0FF]/40 bg-[#143027] text-[#BCC9FF]'
                  : 'border-[#F07178]/40 bg-[#2C181C] text-[#F5A5AA]'
              }`}
            >
              {statusMessage.text}
            </div>
          )}

          {diag ? <OperationalHealthPanel runtime={diag.runtime} storage={diag.storage} history={history} lastUpdated={lastUpdated} stale={stale}/> :
            <p role="status" className="rounded-lg border border-[#2C3650] p-3 text-xs text-[#9BB0BA]">{loading?'Loading operational health…':'No diagnostic snapshot available. Refresh to retry.'}</p>}

          {diag && <StorageMaintenancePanel storage={diag.storage} backups={backups} inventory={inventory} stale={stale} loading={loading} lastUpdated={lastUpdated}/>}

          <MonitoringDashboardPanel />

          {/* Section 1: Runtime & Engine Readiness */}
          <section className="space-y-2.5">
            <h3 className="flex items-center gap-2 font-display text-xs font-semibold uppercase tracking-[0.08em] text-[#9BB0BA]">
              <HardDrive className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
              Local Environment & Engines
            </h3>
            {diag ? (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3">
                  <div className="text-[11px] text-[#8792AB]">Runtime & Mode</div>
                  <div className="mt-1 font-mono text-xs text-[#EEF1F8]">
                    Node {diag.runtime.nodeVersion} · {diag.runtime.platform}/{diag.runtime.arch}
                  </div>
                  <div className="mt-1 text-[11px] text-[#9BB0BA]">
                    v{diag.appVersion} ({diag.environment}) · Schema v{diag.schemaVersion}
                  </div>
                </div>
                <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3">
                  <div className="text-[11px] text-[#8792AB]">Python AST Engine</div>
                  <div className="mt-1 font-mono text-xs text-[#EEF1F8]">
                    {diag.python.available
                      ? `Available — Python ${diag.python.version}`
                      : 'Unavailable (JS/TS still active)'}
                  </div>
                  <div className="mt-1 text-[11px] text-[#9BB0BA]">
                    {diag.python.available
                      ? `Isolated stdlib ast.parse (${diag.python.command})`
                      : diag.python.reason || 'Install Python 3.8+ to enable .py analysis.'}
                  </div>
                </div>
                <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3">
                  <div className="text-[11px] text-[#8792AB]">SQLite Database Integrity</div>
                  <div className={`mt-1 flex items-center gap-1.5 font-mono text-xs ${diag.storage.ready && diag.storage.integrityOk && !stale ? 'text-[#75DDB1]' : 'text-[#F6C177]'}`}>
                    {diag.storage.ready && diag.storage.integrityOk && !stale && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
                    <span>
                      {diag.storage.engine} · WAL={diag.storage.walMode ? 'ON' : 'OFF'} ·{' '}
                      {stale ? 'Last reading' : !diag.storage.ready ? 'Unavailable' : diag.storage.integrityOk ? 'Integrity OK' : 'Check Needed'}
                    </span>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-[#8792AB]" title={diag.storage.databasePath}>
                    {diag.storage.databasePath}
                  </div>
                </div>
                <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3">
                  <div className="text-[11px] text-[#8792AB]">Network & Optional Tools</div>
                  <div className="mt-1 flex items-center gap-1.5 font-mono text-xs text-[#EEF1F8]">
                    {diag.offlineMode && <WifiOff className="h-3.5 w-3.5 text-[#F6C177]" aria-hidden="true" />}
                    <span>{diag.offlineMode ? 'Strict Offline Mode Active' : 'Local-First (Optional Online)'}</span>
                  </div>
                  <div className="mt-1 text-[11px] text-[#9BB0BA]">
                    Semgrep: {diag.engines.semgrepCli} · Gitleaks: {diag.engines.gitleaksCli}
                  </div>
                </div>
              </div>
            ) : (
              <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3 text-xs text-[#8792AB]">
                Loading local diagnostics…
              </div>
            )}
          </section>

          {/* Section 2: Local Privacy & Data Lifecycle */}
          <section className="space-y-2.5">
            <h3 className="flex items-center gap-2 font-display text-xs font-semibold uppercase tracking-[0.08em] text-[#9BB0BA]">
              <Lock className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
              Local Privacy & Safety Guarantees
            </h3>
            <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3.5 text-xs leading-relaxed text-[#C4D1D7] space-y-2">
              <p>
                <strong className="text-[#EEF1F8]">Strict local execution:</strong> Sentinel binds to{' '}
                <code className="font-mono text-[#75DDB1]">127.0.0.1</code> by default, analyzes only projects you explicitly select, never executes scanned project code, never installs scanned dependencies, and never modifies your project files on disk.
              </p>
              <p>
                <strong className="text-[#EEF1F8]">Where data lives:</strong> Scan results, findings, and remediation verification history are stored locally in your SQLite database (with secret redaction on structured logs). Temporary scanner directories are confined to OS temp and cleaned automatically.
              </p>
              {diag?.privacy.optionalNetworkFeatures && (
                <div className="border-t border-[#252E44] pt-2">
                  <div className="mb-1.5 text-[11px] font-semibold text-[#9BB0BA]">
                    Optional Network Features (all disabled when Offline Mode is enabled):
                  </div>
                  <ul className="space-y-1 text-[11px] text-[#9BB0BA]">
                    {diag.privacy.optionalNetworkFeatures.map((item) => (
                      <li key={item.feature} className="flex items-start justify-between gap-3">
                        <span>
                          <span className="text-[#DCE6EA]">{item.feature}:</span> {item.dataSent}
                        </span>
                        <span
                          className={`shrink-0 font-mono ${
                            item.enabled ? 'text-[#88BCE8]' : 'text-[#8792AB]'
                          }`}
                        >
                          {item.enabled ? 'Available' : 'Off'}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </section>

          {/* Section 3: Verified SQLite Backups & Restore */}
          <section className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 font-display text-xs font-semibold uppercase tracking-[0.08em] text-[#9BB0BA]">
                <Database className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                Local SQLite Backups ({inventory === 'ready' ? backups.length : 'unknown'})
              </h3>
              {backupsSupported && (
                <button
                  type="button"
                  onClick={() => void handleCreateBackup()}
                  disabled={busyAction !== null || loading || stale || !diag?.storage.ready}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#9DB0FF]/45 bg-[#1E2750] px-3 py-1.5 text-xs font-semibold text-[#9DB0FF] hover:bg-[#2A3670] cursor-pointer disabled:opacity-50"
                >
                  <Database className="h-3.5 w-3.5" aria-hidden="true" />
                  {busyAction === 'backup' ? 'Creating…' : 'Create Verified Backup'}
                </button>
              )}
            </div>

            <div className="rounded-lg border border-[#263540] bg-[#0B0E17] p-3">
              {!backupsSupported ? (
                <p className="text-xs text-[#8792AB]">
                  {inventory === 'unsupported' ? 'Local SQLite backup/restore requires file-backed SQLite storage.' : 'Backup inventory unavailable. Refresh to retry.'}
                </p>
              ) : backups.length === 0 ? (
                <p className="text-xs text-[#8792AB]">
                  No local backups created yet. Click &ldquo;Create Verified Backup&rdquo; to save a WAL-safe snapshot with SHA-256 verification.
                </p>
              ) : (
                <ul className="divide-y divide-[#1D2B35]">
                  {backups.slice(0, 6).map((b) => (
                    <li key={b.filename} className="flex items-center justify-between gap-3 py-2 first:pt-0 last:pb-0">
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs text-[#EEF1F8]" title={b.filename}>
                          {b.filename}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#8792AB]">
                          {formatBytes(b.sizeBytes)} · {b.counts.scans} scan(s) · {b.counts.findings} finding(s) · SHA {b.sha256.slice(0, 10)}
                        </div>
                      </div>
                      <div className="shrink-0">
                        {confirmRestoreFile === b.filename ? (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleRestoreBackup(b.filename)}
                              disabled={busyAction !== null}
                              className="rounded border border-[#F6C177]/50 bg-[#2E2416] px-2 py-1 text-[11px] font-semibold text-[#F6C177] hover:bg-[#3B2E1B] cursor-pointer"
                            >
                              Confirm Restore
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmRestoreFile(null)}
                              className="rounded border border-[#2C3650] px-2 py-1 text-[11px] text-[#9BB0BA] hover:text-[#EEF1F8] cursor-pointer"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRestoreFile(b.filename)}
                            disabled={busyAction !== null || loading || stale || !diag || diag.runtime.activeScans > 0}
                            className="inline-flex items-center gap-1 rounded border border-[#2C3650] bg-[#121726] px-2.5 py-1 text-[11px] font-medium text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] cursor-pointer disabled:opacity-40"
                            title="Restore this verified SQLite backup (saves a recovery backup first)"
                          >
                            <RotateCcw className="h-3 w-3" aria-hidden="true" />
                            Restore
                          </button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
