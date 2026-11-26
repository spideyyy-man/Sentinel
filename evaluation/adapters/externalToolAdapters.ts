import { execFile } from 'child_process';
import { promisify } from 'util';
import type { Severity } from '../../shared/types';
import type {
  ExternalToolAvailability,
  ExternalToolRunResult,
  NormalizedExternalFinding,
} from '../types';

const execFileAsync = promisify(execFile);

interface ToolSpec {
  id: ExternalToolAvailability['id'];
  name: string;
  binaries: string[];
  versionArgs: string[];
  purpose: string;
  installHint: string;
  windowsNotes: string;
}

const TOOL_SPECS: ToolSpec[] = [
  {
    id: 'semgrep',
    name: 'Semgrep',
    binaries: ['semgrep'],
    versionArgs: ['--version'],
    purpose: 'Static code security rules (JS/TS/Python/Java/Go/PHP)',
    installHint: 'pip install semgrep (or run via WSL2 on Windows)',
    windowsNotes: 'Semgrep recommends WSL2 on Windows for full rule-engine support.',
  },
  {
    id: 'gitleaks',
    name: 'Gitleaks',
    binaries: ['gitleaks'],
    versionArgs: ['version'],
    purpose: 'High-signal secret & credential detection across files',
    installHint: 'winget install Gitleaks.Gitleaks  (or choco install gitleaks)',
    windowsNotes: 'Native Windows single binary available via winget/GitHub Releases.',
  },
  {
    id: 'osv-scanner',
    name: 'OSV-Scanner',
    binaries: ['osv-scanner'],
    versionArgs: ['--version'],
    purpose: 'Open-source dependency vulnerability scanning via OSV database',
    installHint: 'go install github.com/google/osv-scanner/cmd/osv-scanner@latest  (or GitHub Releases .exe)',
    windowsNotes: 'Native Windows binary available on GitHub Releases.',
  },
  {
    id: 'trivy',
    name: 'Trivy',
    binaries: ['trivy'],
    versionArgs: ['--version'],
    purpose: 'Dependency, IaC, Dockerfile, and secret vulnerability scanning',
    installHint: 'winget install AquaSecurity.Trivy  (or scoop install trivy)',
    windowsNotes: 'Native Windows binary available via winget/scoop.',
  },
  {
    id: 'codeql',
    name: 'CodeQL CLI',
    binaries: ['codeql'],
    versionArgs: ['version', '--format=terse'],
    purpose: 'Advanced inter-procedural dataflow & semantic static analysis',
    installHint: 'Download CodeQL bundle from https://github.com/github/codeql-action/releases',
    windowsNotes: 'Native Windows zip bundle available; requires adding codeql/ to PATH.',
  },
  {
    id: 'owasp-zap',
    name: 'OWASP ZAP',
    binaries: ['zap.sh', 'zaproxy', 'zap.bat'],
    versionArgs: ['-version'],
    purpose: 'Controlled dynamic web application security testing (approved benchmarks only)',
    installHint: 'winget install OWASP.ZAP  (or isolated container)',
    windowsNotes: 'Only permitted against explicitly approved local benchmark containers with strict network/host isolation.',
  },
];

async function probeBinary(
  binaries: string[],
  versionArgs: string[],
): Promise<{ available: boolean; binaryPath?: string; version?: string }> {
  const locator = process.platform === 'win32' ? 'where' : 'which';
  for (const bin of binaries) {
    try {
      const { stdout } = await execFileAsync(locator, [bin], {
        timeout: 3_000,
        windowsHide: true,
      });
      const resolved = stdout.trim().split(/\r?\n/)[0]?.trim();
      if (!resolved) continue;

      let version = 'installed';
      try {
        const ver = await execFileAsync(resolved, versionArgs, {
          timeout: 5_000,
          windowsHide: true,
        });
        version = (ver.stdout || ver.stderr || 'installed').trim().split(/\r?\n/)[0].slice(0, 80);
      } catch {
        version = 'installed (version query timed out)';
      }

      return { available: true, binaryPath: resolved, version };
    } catch {
      // Binary not found in PATH
    }
  }
  return { available: false };
}

export async function detectExternalTools(): Promise<ExternalToolAvailability[]> {
  const results: ExternalToolAvailability[] = [];
  for (const spec of TOOL_SPECS) {
    const probe = await probeBinary(spec.binaries, spec.versionArgs);
    results.push({
      id: spec.id,
      name: spec.name,
      purpose: spec.purpose,
      available: probe.available,
      binaryPath: probe.binaryPath,
      version: probe.version,
      installHint: spec.installHint,
      windowsNotes: spec.windowsNotes,
    });
  }
  return results;
}

export async function checkDynamicIsolationCapability(): Promise<{
  executed: boolean;
  reason: string;
}> {
  const dockerProbe = await probeBinary(['docker'], ['--version']);
  if (!dockerProbe.available) {
    return {
      executed: false,
      reason:
        'Dynamic analysis skipped: no disposable container runtime (Docker) is installed in this environment. Per safety policy, untrusted or benchmark apps are never executed directly on the host OS.',
    };
  }
  return {
    executed: false,
    reason:
      'Dynamic analysis skipped by default in static evaluation profiles. Even when Docker is installed, dynamic execution is restricted strictly to explicitly approved benchmark targets (never random repositories) with --network=none, non-root user, memory/CPU caps, and disposable workspace.',
  };
}

function mapSeverity(raw?: string): Severity {
  const norm = (raw || '').toUpperCase();
  if (norm.includes('CRIT')) return 'Critical';
  if (norm.includes('ERROR') || norm.includes('HIGH')) return 'High';
  if (norm.includes('WARN') || norm.includes('MED')) return 'Medium';
  if (norm.includes('LOW')) return 'Low';
  return 'Informational';
}

function normalizeRelativeFile(snapshotDir: string, filePath: string): string {
  const normSnap = snapshotDir.replace(/\\/g, '/').replace(/\/+$/, '') + '/';
  const normFile = filePath.replace(/\\/g, '/');
  if (normFile.startsWith(normSnap)) return normFile.slice(normSnap.length);
  return normFile.replace(/^\/+/, '');
}

async function runSemgrepOnSnapshot(
  binaryPath: string,
  snapshotDir: string,
  repository: string,
): Promise<ExternalToolRunResult> {
  const start = Date.now();
  try {
    const { stdout } = await execFileAsync(
      binaryPath,
      ['--config', 'auto', '--json', '--quiet', '--metrics=off', '--timeout', '30', snapshotDir],
      { timeout: 60_000, maxBuffer: 15 * 1024 * 1024, windowsHide: true },
    );
    const parsed = JSON.parse(stdout || '{}') as {
      results?: {
        check_id?: string;
        path?: string;
        start?: { line?: number };
        extra?: { message?: string; severity?: string; lines?: string; metadata?: { cwe?: string[] | string } };
      }[];
    };
    const findings: NormalizedExternalFinding[] = (parsed.results || []).map((r) => {
      const cweRaw = r.extra?.metadata?.cwe;
      const cweStr = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
      return {
        toolId: 'semgrep',
        originalRuleId: r.check_id || 'semgrep-rule',
        title: r.extra?.message || r.check_id || 'Semgrep finding',
        category: 'Static Analysis (Semgrep)',
        severity: mapSeverity(r.extra?.severity),
        confidence: 'Medium',
        file: normalizeRelativeFile(snapshotDir, r.path || ''),
        line: r.start?.line || 1,
        evidence: (r.extra?.lines || '').trim().slice(0, 180),
        cweId: cweStr ? cweStr.match(/CWE-\d+/i)?.[0] : undefined,
      };
    });
    return {
      toolId: 'semgrep',
      repository,
      status: 'executed',
      durationMs: Date.now() - start,
      findings,
      notes: `Semgrep completed with ${findings.length} finding(s).`,
    };
  } catch (err) {
    return {
      toolId: 'semgrep',
      repository,
      status: 'failed',
      durationMs: Date.now() - start,
      findings: [],
      notes: `Semgrep invocation failed: ${err instanceof Error ? err.message.slice(0, 200) : 'error'}`,
    };
  }
}

async function runGitleaksOnSnapshot(
  binaryPath: string,
  snapshotDir: string,
  repository: string,
): Promise<ExternalToolRunResult> {
  const start = Date.now();
  try {
    const { stdout } = await execFileAsync(
      binaryPath,
      [
        'detect',
        '--no-git',
        '--source',
        snapshotDir,
        '--redact',
        '--report-format',
        'json',
        '--report-path',
        '-',
        '--exit-code',
        '0',
      ],
      { timeout: 30_000, maxBuffer: 10 * 1024 * 1024, windowsHide: true },
    );
    const parsed = JSON.parse(stdout || '[]') as {
      RuleID?: string;
      Description?: string;
      File?: string;
      StartLine?: number;
      Match?: string;
    }[];
    const findings: NormalizedExternalFinding[] = (Array.isArray(parsed) ? parsed : []).map((r) => ({
      toolId: 'gitleaks',
      originalRuleId: r.RuleID || 'gitleaks-secret',
      title: r.Description || r.RuleID || 'Gitleaks secret finding',
      category: 'Exposed Credentials & Secrets',
      severity: 'High',
      confidence: 'High',
      file: normalizeRelativeFile(snapshotDir, r.File || ''),
      line: r.StartLine || 1,
      evidence: (r.Match || '[REDACTED]').slice(0, 120),
      cweId: 'CWE-798',
    }));
    return {
      toolId: 'gitleaks',
      repository,
      status: 'executed',
      durationMs: Date.now() - start,
      findings,
      notes: `Gitleaks completed with ${findings.length} finding(s) (redacted).`,
    };
  } catch (err) {
    return {
      toolId: 'gitleaks',
      repository,
      status: 'failed',
      durationMs: Date.now() - start,
      findings: [],
      notes: `Gitleaks invocation failed: ${err instanceof Error ? err.message.slice(0, 200) : 'error'}`,
    };
  }
}

async function runOsvScannerOnSnapshot(
  binaryPath: string,
  snapshotDir: string,
  repository: string,
): Promise<ExternalToolRunResult> {
  const start = Date.now();
  try {
    const { stdout } = await execFileAsync(
      binaryPath,
      ['scan', '--format', 'json', '-r', snapshotDir],
      { timeout: 30_000, maxBuffer: 10 * 1024 * 1024, windowsHide: true },
    );
    const parsed = JSON.parse(stdout || '{}') as {
      results?: {
        source?: { path?: string };
        packages?: {
          package?: { name?: string; version?: string };
          vulnerabilities?: { id?: string; summary?: string }[];
        }[];
      }[];
    };
    const findings: NormalizedExternalFinding[] = [];
    for (const res of parsed.results || []) {
      const file = normalizeRelativeFile(snapshotDir, res.source?.path || 'package-lock.json');
      for (const pkg of res.packages || []) {
        for (const v of pkg.vulnerabilities || []) {
          findings.push({
            toolId: 'osv-scanner',
            originalRuleId: v.id || 'OSV',
            title: `${pkg.package?.name || 'package'}@${pkg.package?.version || '?'}: ${v.summary || v.id}`,
            category: 'Vulnerable Dependencies',
            severity: 'High',
            confidence: 'High',
            file,
            line: 1,
            evidence: `${pkg.package?.name}@${pkg.package?.version} (${v.id})`,
          });
        }
      }
    }
    return {
      toolId: 'osv-scanner',
      repository,
      status: 'executed',
      durationMs: Date.now() - start,
      findings,
      notes: `OSV-Scanner completed with ${findings.length} finding(s).`,
    };
  } catch (err) {
    return {
      toolId: 'osv-scanner',
      repository,
      status: 'failed',
      durationMs: Date.now() - start,
      findings: [],
      notes: `OSV-Scanner invocation failed: ${err instanceof Error ? err.message.slice(0, 200) : 'error'}`,
    };
  }
}

async function runTrivyOnSnapshot(
  binaryPath: string,
  snapshotDir: string,
  repository: string,
): Promise<ExternalToolRunResult> {
  const start = Date.now();
  try {
    const { stdout } = await execFileAsync(
      binaryPath,
      ['fs', '--format', 'json', '--quiet', '--scanners', 'vuln,secret,misconfig', snapshotDir],
      { timeout: 45_000, maxBuffer: 15 * 1024 * 1024, windowsHide: true },
    );
    const parsed = JSON.parse(stdout || '{}') as {
      Results?: {
        Target?: string;
        Vulnerabilities?: { VulnerabilityID?: string; PkgName?: string; Title?: string; Severity?: string }[];
        Misconfigurations?: { ID?: string; Title?: string; Severity?: string }[];
        Secrets?: { RuleID?: string; Title?: string; Severity?: string; StartLine?: number }[];
      }[];
    };
    const findings: NormalizedExternalFinding[] = [];
    for (const r of parsed.Results || []) {
      const target = normalizeRelativeFile(snapshotDir, r.Target || '');
      for (const v of r.Vulnerabilities || []) {
        findings.push({
          toolId: 'trivy',
          originalRuleId: v.VulnerabilityID || 'TRIVY-VULN',
          title: `${v.PkgName}: ${v.Title || v.VulnerabilityID}`,
          category: 'Vulnerable Dependencies',
          severity: mapSeverity(v.Severity),
          confidence: 'High',
          file: target,
          line: 1,
          evidence: v.VulnerabilityID || '',
        });
      }
      for (const m of r.Misconfigurations || []) {
        findings.push({
          toolId: 'trivy',
          originalRuleId: m.ID || 'TRIVY-MISCONFIG',
          title: m.Title || m.ID || 'Trivy misconfiguration',
          category: 'Configuration Misconfiguration',
          severity: mapSeverity(m.Severity),
          confidence: 'Medium',
          file: target,
          line: 1,
          evidence: m.ID || '',
        });
      }
      for (const s of r.Secrets || []) {
        findings.push({
          toolId: 'trivy',
          originalRuleId: s.RuleID || 'TRIVY-SECRET',
          title: s.Title || s.RuleID || 'Trivy secret',
          category: 'Exposed Credentials & Secrets',
          severity: mapSeverity(s.Severity),
          confidence: 'High',
          file: target,
          line: s.StartLine || 1,
          evidence: '[REDACTED]',
          cweId: 'CWE-798',
        });
      }
    }
    return {
      toolId: 'trivy',
      repository,
      status: 'executed',
      durationMs: Date.now() - start,
      findings,
      notes: `Trivy completed with ${findings.length} finding(s).`,
    };
  } catch (err) {
    return {
      toolId: 'trivy',
      repository,
      status: 'failed',
      durationMs: Date.now() - start,
      findings: [],
      notes: `Trivy invocation failed: ${err instanceof Error ? err.message.slice(0, 200) : 'error'}`,
    };
  }
}

export async function runAvailableExternalToolsOnSnapshot(
  availability: ExternalToolAvailability[],
  snapshotDir: string,
  repository: string,
): Promise<ExternalToolRunResult[]> {
  const results: ExternalToolRunResult[] = [];
  for (const tool of availability) {
    if (!tool.available || !tool.binaryPath) {
      results.push({
        toolId: tool.id,
        repository,
        status: 'unavailable',
        durationMs: 0,
        findings: [],
        notes: `${tool.name} is not installed in PATH. Install: ${tool.installHint}`,
      });
      continue;
    }

    if (tool.id === 'semgrep') {
      results.push(await runSemgrepOnSnapshot(tool.binaryPath, snapshotDir, repository));
    } else if (tool.id === 'gitleaks') {
      results.push(await runGitleaksOnSnapshot(tool.binaryPath, snapshotDir, repository));
    } else if (tool.id === 'osv-scanner') {
      results.push(await runOsvScannerOnSnapshot(tool.binaryPath, snapshotDir, repository));
    } else if (tool.id === 'trivy') {
      results.push(await runTrivyOnSnapshot(tool.binaryPath, snapshotDir, repository));
    } else if (tool.id === 'codeql') {
      results.push({
        toolId: 'codeql',
        repository,
        status: 'skipped',
        durationMs: 0,
        findings: [],
        notes: 'CodeQL requires language-specific database creation and query packs; run manually when CodeQL packs are installed.',
      });
    } else if (tool.id === 'owasp-zap') {
      results.push({
        toolId: 'owasp-zap',
        repository,
        status: 'skipped',
        durationMs: 0,
        findings: [],
        notes: 'OWASP ZAP dynamic scanning is disabled for static snapshot scans and never permitted on random repositories.',
      });
    }
  }
  return results;
}
