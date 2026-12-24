import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { promisify } from 'util';
import type { EngineExecutionRecord, IngestedFile } from '../../shared/types';
import { buildCodeEvidence, redactSecretsInText } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';

const execFileAsync = promisify(execFile);

const NATIVE_SCANNER_TIMEOUT_MS = 25_000;
const NATIVE_SCANNER_MAX_BUFFER_BYTES = 4 * 1024 * 1024;

export interface NativeScannerCapabilities {
  semgrep: { installed: boolean; binaryPath: string | null };
  gitleaks: { installed: boolean; binaryPath: string | null };
  enabledByConfig: boolean;
}

export interface NativeScannerRunResult {
  detections: RawDetection[];
  engineRecord: EngineExecutionRecord;
}

export function findExecutableOnPath(binaryName: string, pathEnv = process.env.PATH || ''): string | null {
  if (!/^[a-zA-Z0-9._-]+$/.test(binaryName)) return null;
  const fileName = process.platform === 'win32' && !path.extname(binaryName) ? `${binaryName}.exe` : binaryName;
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, fileName);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // Continue searching PATH
    }
  }
  return null;
}

export function getNativeScannerCapabilities(
  env: NodeJS.ProcessEnv = process.env,
): NativeScannerCapabilities {
  const semgrepPath = findExecutableOnPath('semgrep', env.PATH || '');
  const gitleaksPath = findExecutableOnPath('gitleaks', env.PATH || '');
  return {
    semgrep: { installed: Boolean(semgrepPath), binaryPath: semgrepPath },
    gitleaks: { installed: Boolean(gitleaksPath), binaryPath: gitleaksPath },
    enabledByConfig: env.SENTINEL_ENABLE_NATIVE_SCANNERS !== 'false',
  };
}

function materializeIsolatedWorkspace(files: IngestedFile[]): string {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-native-'));
  fs.chmodSync(tempRoot, 0o700);

  for (const file of files) {
    const safeRel = file.path.replace(/^\/+/, '').replace(/\\/g, '/');
    if (!safeRel || safeRel.includes('..') || path.isAbsolute(safeRel)) continue;
    const dest = path.resolve(tempRoot, safeRel);
    if (!dest.startsWith(tempRoot + path.sep)) continue;
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, file.content, { encoding: 'utf8', mode: 0o600 });
  }

  return tempRoot;
}

/**
 * Safely executes optional pre-installed native CLI scanners (Semgrep / Gitleaks) if present.
 * Security guarantees:
 * - Never invokes a shell (uses execFile with static argument arrays only).
 * - Never downloads binaries or runs uploaded project code.
 * - Uses isolated temporary workspace cleaned unconditionally in finally.
 * - Disables Semgrep telemetry/network (--metrics=off) and masks all secret values before returning.
 * - Honestly reports 'unavailable' when binaries are not installed.
 */
/**
 * Removes orphaned temporary workspaces created by previous Sentinel runs that exited abruptly.
 * Strictly confined to os.tmpdir() entries prefixed with `sentinel-native-`.
 */
export function cleanupOrphanedSentinelTempDirs(maxAgeMs = 0): { removed: number; errors: number } {
  const tmpRoot = os.tmpdir();
  let removed = 0;
  let errors = 0;
  const now = Date.now();
  try {
    for (const entry of fs.readdirSync(tmpRoot)) {
      if (!entry.startsWith('sentinel-native-')) continue;
      const fullPath = path.join(tmpRoot, entry);
      try {
        const stat = fs.lstatSync(fullPath);
        if (!stat.isDirectory() || stat.isSymbolicLink()) continue;
        if (maxAgeMs > 0 && now - stat.mtimeMs < maxAgeMs) continue;
        fs.rmSync(fullPath, { recursive: true, force: true });
        removed++;
      } catch {
        errors++;
      }
    }
  } catch {
    errors++;
  }
  return { removed, errors };
}

export async function runOptionalNativeScanners(
  files: IngestedFile[],
  options?: {
    env?: NodeJS.ProcessEnv;
    timeoutMs?: number;
    signal?: AbortSignal;
  },
): Promise<NativeScannerRunResult> {
  const env = options?.env ?? process.env;
  const caps = getNativeScannerCapabilities(env);
  const startedAt = Date.now();

  if (!caps.semgrep.installed && !caps.gitleaks.installed) {
    return {
      detections: [],
      engineRecord: {
        id: 'external-semgrep-gitleaks',
        name: 'External Semgrep / Gitleaks CLI Binaries',
        layer: 'Layer 4 — External CLI Tools',
        status: 'unavailable',
        filesAnalyzed: 0,
        findingsProduced: 0,
        durationMs: 0,
        notes:
          'Semgrep and Gitleaks native binaries are not installed in this runtime environment. Sentinel executed its built-in @babel/parser TypeScript/JSX AST engine, bounded inter-procedural taint tracer, and deterministic secret rules instead.',
      },
    };
  }

  if (!caps.enabledByConfig) {
    return {
      detections: [],
      engineRecord: {
        id: 'external-semgrep-gitleaks',
        name: 'External Semgrep / Gitleaks CLI Binaries',
        layer: 'Layer 4 — External CLI Tools',
        status: 'skipped',
        filesAnalyzed: 0,
        findingsProduced: 0,
        durationMs: 0,
        notes: 'Optional native scanners disabled by SENTINEL_ENABLE_NATIVE_SCANNERS=false.',
      },
    };
  }

  const timeoutMs = options?.timeoutMs ?? NATIVE_SCANNER_TIMEOUT_MS;
  const fileMap = new Map(files.map((f) => [f.path.replace(/^\/+/, '').replace(/\\/g, '/'), f]));
  const detections: RawDetection[] = [];
  const notes: string[] = [];
  let hadFailure = false;
  let ranAny = false;
  let semgrepSkipped = false;

  const tempDir = materializeIsolatedWorkspace(files);
  try {
    // 1. Optional Gitleaks execution (no-git mode over materialized static files only)
    if (caps.gitleaks.binaryPath) {
      ranAny = true;
      const reportPath = path.join(tempDir, '.sentinel-gitleaks-report.json');
      try {
        await execFileAsync(
          caps.gitleaks.binaryPath,
          [
            'detect',
            '--no-git',
            '--source',
            tempDir,
            '--report-format',
            'json',
            '--report-path',
            reportPath,
            '--exit-code',
            '0',
            '--redact',
          ],
          {
            timeout: timeoutMs,
            maxBuffer: NATIVE_SCANNER_MAX_BUFFER_BYTES,
            signal: options?.signal,
            windowsHide: true,
            env: { PATH: env.PATH || '' },
          },
        );

        // A missing or unreadable report means "not scanned", never "no secrets".
        if (!fs.existsSync(reportPath)) throw new Error('Gitleaks produced no report file.');
        {
          const rawJson = fs.readFileSync(reportPath, 'utf8');
          const parsed = JSON.parse(rawJson) as Array<{
            RuleID?: string;
            Description?: string;
            File?: string;
            StartLine?: number;
            Match?: string;
          }>;
          if (!Array.isArray(parsed)) throw new Error('Gitleaks report was not a JSON array.');
          if (parsed.length > 100) {
            hadFailure = true;
            notes.push(`Gitleaks reported ${parsed.length} matches; only the first 100 are listed.`);
          }
          {
            for (const item of parsed.slice(0, 100)) {
              const relFile = path.relative(tempDir, item.File || '').replace(/\\/g, '/');
              if (!relFile || relFile.startsWith('..') || relFile === '.sentinel-gitleaks-report.json') {
                continue;
              }
              const line = Math.max(1, Number(item.StartLine) || 1);
              const matchedFile = fileMap.get(relFile);
              const evidence = matchedFile
                ? buildCodeEvidence(matchedFile, line, 'external-gitleaks', { redact: true })
                : {
                    file: relFile,
                    line,
                    snippet: redactSecretsInText(item.Match || '[REDACTED SECRET MATCH]'),
                    engine: 'external-gitleaks',
                  };

              detections.push({
                ruleId: `gitleaks-${item.RuleID || 'secret'}`,
                vulnFamily: 'hardcoded-secret',
                sinkKey: `gitleaks:${item.RuleID || 'secret'}:line:${line}`,
                title: `Gitleaks Secret Match: ${item.Description || item.RuleID || 'Exposed Credential'}`,
                description:
                  'External Gitleaks binary identified a credential-like pattern in static source files. Raw secret material is masked.',
                vulnerabilityCategory: 'Hardcoded Secret Exposure',
                cweId: 'CWE-798',
                owaspCategory: 'A07:2021 Identification and Authentication Failures',
                perspectives: [
                  { perspective: 'hacker', categoryCode: 'HT-11', categoryName: 'Hardcoded Secrets' },
                  { perspective: 'data', categoryCode: 'DT-05', categoryName: 'Credential Exposure' },
                ],
                severity: 'Critical',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'Confirmed by pre-installed Gitleaks native CLI scanner.',
                engine: 'external-gitleaks',
                file: relFile,
                line,
                evidence,
                affectedComponents: [relFile],
                userFriendlyExplanation:
                  'A credential or API key appears to be hardcoded directly in your repository.',
                technicalExplanation:
                  'Static secret scanning detected a high-confidence secret pattern that should be stored in a secret manager.',
                attackScenario:
                  'Anyone with read access to the repository or build artifacts can extract and abuse the credential.',
                potentialImpact: 'Unauthorized access to external services or production infrastructure.',
                recommendedRemediation:
                  'Rotate and revoke the exposed credential immediately and load secrets via runtime environment injection.',
                verificationMethod: 'Remove the literal, rotate the key, and re-run Sentinel.',
                references: [{ standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' }],
              });
            }
          }
        }
        notes.push('Gitleaks CLI executed safely with --no-git and --redact.');
      } catch (err) {
        hadFailure = true;
        notes.push(
          `Gitleaks execution failed: ${err instanceof Error ? err.message : 'unknown error'}`,
        );
      }
    } else {
      notes.push('Gitleaks binary unavailable.');
    }

    // 2. Optional Semgrep execution (offline/no-telemetry local config only if configured)
    if (caps.semgrep.binaryPath) {
      const semgrepConfig = env.SENTINEL_SEMGREP_CONFIG?.trim();
      if (semgrepConfig && /^[a-zA-Z0-9._:/-]+$/.test(semgrepConfig)) {
        ranAny = true;
        try {
          const { stdout } = await execFileAsync(
            caps.semgrep.binaryPath,
            ['scan', '--json', '--metrics=off', '--quiet', '--config', semgrepConfig, tempDir],
            {
              timeout: timeoutMs,
              maxBuffer: NATIVE_SCANNER_MAX_BUFFER_BYTES,
              signal: options?.signal,
              windowsHide: true,
              env: { PATH: env.PATH || '', SEMGREP_SEND_METRICS: 'off' },
            },
          );
          const parsed = JSON.parse(stdout || '{}') as {
            errors?: unknown[];
            results?: Array<{
              check_id?: string;
              path?: string;
              start?: { line?: number };
              extra?: { message?: string; severity?: string; lines?: string };
            }>;
          };
          if (!Array.isArray(parsed.results)) throw new Error('Semgrep returned no results array.');
          if (parsed.errors?.length) {
            hadFailure = true;
            notes.push(`Semgrep reported ${parsed.errors.length} rule or file error(s); coverage is incomplete.`);
          }
          if (parsed.results.length > 100) {
            hadFailure = true;
            notes.push(`Semgrep reported ${parsed.results.length} matches; only the first 100 are listed.`);
          }
          for (const r of parsed.results.slice(0, 100)) {
            const relFile = path.relative(tempDir, r.path || '').replace(/\\/g, '/');
            if (!relFile || relFile.startsWith('..')) continue;
            const line = Math.max(1, Number(r.start?.line) || 1);
            const matchedFile = fileMap.get(relFile);
            const evidence = matchedFile
              ? buildCodeEvidence(matchedFile, line, 'external-semgrep', { redact: true })
              : {
                  file: relFile,
                  line,
                  snippet: redactSecretsInText(r.extra?.lines || ''),
                  engine: 'external-semgrep',
                };
            const sev =
              r.extra?.severity === 'ERROR'
                ? 'High'
                : r.extra?.severity === 'WARNING'
                  ? 'Medium'
                  : 'Low';
            detections.push({
              ruleId: `semgrep-${r.check_id || 'rule'}`,
              vulnFamily: `semgrep-${r.check_id || 'pattern'}`,
              sinkKey: `semgrep:${r.check_id || 'rule'}:line:${line}`,
              title: `Semgrep Rule: ${r.check_id || 'Security Pattern'}`,
              description: r.extra?.message || 'External Semgrep rule matched static code.',
              vulnerabilityCategory: 'Static Analysis Rule Match',
              perspectives: [
                { perspective: 'hacker', categoryCode: 'HT-02', categoryName: 'Code Injection & Unsafe Patterns' },
              ],
              severity: sev,
              confidence: 'Medium',
              verificationStatus: 'Strong Evidence',
              verificationRationale: 'Matched by pre-installed Semgrep CLI using configured local ruleset.',
              engine: 'external-semgrep',
              file: relFile,
              line,
              evidence,
              affectedComponents: [relFile],
              userFriendlyExplanation:
                r.extra?.message || 'Semgrep identified a potentially unsafe coding pattern.',
              technicalExplanation:
                r.extra?.message || 'Matched static Semgrep rule in analyzed source file.',
              attackScenario: 'Untrusted inputs reaching this pattern may allow exploitation.',
              potentialImpact: 'Application integrity or security boundary bypass.',
              recommendedRemediation: 'Review the flagged code line and apply the rule remediation guidance.',
              verificationMethod: 'Fix the flagged pattern and re-run Sentinel.',
              references: [],
            });
          }
          notes.push('Semgrep CLI executed safely with --metrics=off.');
        } catch (err) {
          hadFailure = true;
          notes.push(
            `Semgrep execution failed: ${err instanceof Error ? err.message : 'unknown error'}`,
          );
        }
      } else {
        semgrepSkipped = true;
        notes.push(
          'Semgrep binary detected, but SENTINEL_SEMGREP_CONFIG local ruleset path is not configured; skipped to avoid external registry downloads.',
        );
      }
    } else {
      notes.push('Semgrep binary unavailable.');
    }
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of isolated workspace
    }
  }

  const allInstalled = caps.semgrep.installed && caps.gitleaks.installed;
  const status: EngineExecutionRecord['status'] = !ranAny
    ? 'unavailable'
    : hadFailure || semgrepSkipped || !allInstalled
      ? 'partial'
      : 'executed';

  return {
    detections,
    engineRecord: {
      id: 'external-semgrep-gitleaks',
      name: 'External Semgrep / Gitleaks CLI Binaries',
      layer: 'Layer 4 — External CLI Tools',
      status,
      filesAnalyzed: ranAny ? files.length : 0,
      findingsProduced: detections.length,
      durationMs: Date.now() - startedAt,
      notes: notes.join(' '),
    },
  };
}
