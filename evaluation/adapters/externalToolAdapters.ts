import fs from 'fs';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import type { Finding, Severity } from '../../shared/types';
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
    windowsNotes: 'Semgrep recommends WSL2 on Windows for full rule-engine support; or place wrapper in evaluation/tools/bin.',
  },
  {
    id: 'gitleaks',
    name: 'Gitleaks',
    binaries: ['gitleaks', 'gitleaks.exe'],
    versionArgs: ['version'],
    purpose: 'High-signal secret & credential detection across files',
    installHint: 'winget install Gitleaks.Gitleaks  (or place official binary in evaluation/tools/bin/)',
    windowsNotes: 'Native Windows single binary available via winget or GitHub Releases.',
  },
  {
    id: 'osv-scanner',
    name: 'OSV-Scanner',
    binaries: ['osv-scanner', 'osv-scanner.exe'],
    versionArgs: ['--version'],
    purpose: 'Open-source dependency vulnerability scanning via OSV database',
    installHint: 'go install github.com/google/osv-scanner/cmd/osv-scanner@latest  (or GitHub Releases .exe in evaluation/tools/bin/)',
    windowsNotes: 'Native Windows binary available on GitHub Releases.',
  },
  {
    id: 'trivy',
    name: 'Trivy',
    binaries: ['trivy', 'trivy.exe'],
    versionArgs: ['--version'],
    purpose: 'Dependency, IaC, Dockerfile, and secret vulnerability scanning',
    installHint: 'winget install AquaSecurity.Trivy  (or scoop install trivy)',
    windowsNotes: 'Native Windows binary available via winget/scoop or evaluation/tools/bin/.',
  },
  {
    id: 'codeql',
    name: 'CodeQL CLI',
    binaries: ['codeql', 'codeql.exe'],
    versionArgs: ['version', '--format=terse'],
    purpose: 'Advanced inter-procedural dataflow & semantic static analysis',
    installHint: 'Download CodeQL bundle from https://github.com/github/codeql-action/releases',
    windowsNotes: 'Native Windows zip bundle available; add codeql/ to PATH or SENTINEL_EVAL_TOOLS_DIR.',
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

/**
 * Local tool search directories (never downloads unverified binaries or alters global system config).
 */
export function getLocalToolSearchDirs(rootDir = process.cwd()): string[] {
  const dirs: string[] = [];
  if (process.env.SENTINEL_EVAL_TOOLS_DIR?.trim()) {
    dirs.push(path.resolve(process.env.SENTINEL_EVAL_TOOLS_DIR.trim()));
  }
  dirs.push(path.join(rootDir, 'evaluation', 'tools', 'bin'));
  return dirs;
}

async function queryVersion(resolvedPath: string, versionArgs: string[]): Promise<string> {
  try {
    const ver = await execFileAsync(resolvedPath, versionArgs, {
      timeout: 5_000,
      windowsHide: true,
    });
    return (ver.stdout || ver.stderr || 'installed').trim().split(/\r?\n/)[0].slice(0, 80);
  } catch {
    return 'installed (version query timed out)';
  }
}

async function probeBinary(
  binaries: string[],
  versionArgs: string[],
  localDirs: string[],
): Promise<{ available: boolean; binaryPath?: string; version?: string; source?: 'local_eval_dir' | 'system_path' }> {
  // 1. Check project-local evaluation/tools/bin or SENTINEL_EVAL_TOOLS_DIR first (no global modification needed)
  for (const dir of localDirs) {
    if (!fs.existsSync(dir)) continue;
    for (const bin of binaries) {
      const candidate = path.join(dir, bin);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        const version = await queryVersion(candidate, versionArgs);
        return { available: true, binaryPath: candidate, version, source: 'local_eval_dir' };
      }
    }
  }

  // 2. Check existing system PATH
  const locator = process.platform === 'win32' ? 'where' : 'which';
  for (const bin of binaries) {
    try {
      const { stdout } = await execFileAsync(locator, [bin], {
        timeout: 3_000,
        windowsHide: true,
      });
      const resolved = stdout.trim().split(/\r?\n/)[0]?.trim();
      if (!resolved) continue;
      const version = await queryVersion(resolved, versionArgs);
      return { available: true, binaryPath: resolved, version, source: 'system_path' };
    } catch {
      // Binary not found in PATH
    }
  }
  return { available: false };
}

export async function detectExternalTools(rootDir = process.cwd()): Promise<ExternalToolAvailability[]> {
  const localDirs = getLocalToolSearchDirs(rootDir);
  const results: ExternalToolAvailability[] = [];
  for (const spec of TOOL_SPECS) {
    const probe = await probeBinary(spec.binaries, spec.versionArgs, localDirs);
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
  const dockerProbe = await probeBinary(['docker', 'docker.exe'], ['--version'], []);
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

/**
 * Normalize an external tool finding (by CWE, rule ID, or title) into a Sentinel-compatible
 * canonical vulnerability category while always preserving the original rule ID and evidence.
 */
export function mapExternalFindingToSentinelCategory(finding: {
  toolId: ExternalToolAvailability['id'];
  originalRuleId: string;
  title: string;
  cweId?: string;
  rawCategory?: string;
}): string {
  const cwe = (finding.cweId || '').toUpperCase();
  const hay = `${finding.originalRuleId} ${finding.title} ${finding.rawCategory || ''}`.toLowerCase();

  if (finding.toolId === 'gitleaks' || cwe === 'CWE-798' || /\b(?:secret|credential|api[_-]?key|private[_-]?key|token)\b/.test(hay)) {
    return 'Exposed Credentials & Secrets';
  }
  if (finding.toolId === 'osv-scanner' || /\b(?:cve-|ghsa-|dependency|vulnerable package)\b/.test(hay)) {
    return 'Vulnerable Dependencies';
  }
  if (cwe === 'CWE-89' || /\bsql[\s_-]?injection|\bsqli\b/.test(hay)) return 'SQL Injection';
  if (cwe === 'CWE-943' || /\bnosql\b|\bmongodb.*injection/.test(hay)) return 'NoSQL Injection';
  if (cwe === 'CWE-78' || /\bcommand[\s_-]?injection|\bchild_process|\bexec\b/.test(hay)) return 'Command Injection';
  if (cwe === 'CWE-79' || /\bxss\b|cross-site scripting|dangerouslysetinnerhtml|innerhtml/.test(hay)) return 'Cross-Site Scripting (XSS)';
  if (cwe === 'CWE-22' || /\bpath[\s_-]?traversal|directory[\s_-]?traversal/.test(hay)) return 'Path Traversal & Arbitrary File Access';
  if (cwe === 'CWE-918' || /\bssrf\b|server-side request forgery/.test(hay)) return 'Server-Side Request Forgery (SSRF)';
  if (cwe === 'CWE-601' || /\bopen[\s_-]?redirect/.test(hay)) return 'Open Redirect';
  if (cwe === 'CWE-95' || cwe === 'CWE-94' || /\beval\b|code[\s_-]?injection/.test(hay)) return 'Dynamic Code Execution';
  if (cwe === 'CWE-502' || /deserializ/.test(hay)) return 'Unsafe Deserialization';
  if (cwe === 'CWE-347' || /\bjwt\b/.test(hay)) return 'Authentication & JWT Security';
  if (cwe === 'CWE-942' || /\bcors\b/.test(hay)) return 'CORS Misconfiguration';
  if (cwe === 'CWE-352' || /\bcsrf\b/.test(hay)) return 'Cross-Site Request Forgery (CSRF)';
  if (cwe === 'CWE-327' || cwe === 'CWE-328' || /\bmd5\b|\bsha1\b|weak[\s_-]?hash/.test(hay)) return 'Weak Cryptography';
  if (cwe === 'CWE-250' || /dockerfile|container|misconfig/.test(hay)) return 'Configuration Misconfiguration';
  return finding.rawCategory || 'Other Static Analysis Finding';
}

export function parseSemgrepJsonOutput(
  stdout: string,
  snapshotDir: string,
): NormalizedExternalFinding[] {
  const parsed = JSON.parse(stdout || '{}') as {
    results?: {
      check_id?: string;
      path?: string;
      start?: { line?: number };
      extra?: { message?: string; severity?: string; lines?: string; metadata?: { cwe?: string[] | string } };
    }[];
  };
  return (parsed.results || []).map((r) => {
    const cweRaw = r.extra?.metadata?.cwe;
    const cweStr = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
    const cweId = cweStr ? cweStr.match(/CWE-\d+/i)?.[0]?.toUpperCase() : undefined;
    const originalRuleId = r.check_id || 'semgrep-rule';
    const title = r.extra?.message || originalRuleId;
    return {
      toolId: 'semgrep',
      originalRuleId,
      title,
      category: mapExternalFindingToSentinelCategory({
        toolId: 'semgrep',
        originalRuleId,
        title,
        cweId,
        rawCategory: 'Static Analysis (Semgrep)',
      }),
      severity: mapSeverity(r.extra?.severity),
      confidence: 'Medium',
      file: normalizeRelativeFile(snapshotDir, r.path || ''),
      line: r.start?.line || 1,
      evidence: (r.extra?.lines || '').trim().slice(0, 180),
      cweId,
    };
  });
}

export function parseGitleaksJsonOutput(
  stdout: string,
  snapshotDir: string,
): NormalizedExternalFinding[] {
  const parsed = JSON.parse(stdout || '[]') as {
    RuleID?: string;
    Description?: string;
    File?: string;
    StartLine?: number;
    Match?: string;
  }[];
  return (Array.isArray(parsed) ? parsed : []).map((r) => ({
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
}

export function parseOsvScannerJsonOutput(
  stdout: string,
  snapshotDir: string,
): NormalizedExternalFinding[] {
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
  return findings;
}

export function parseTrivyJsonOutput(
  stdout: string,
  snapshotDir: string,
): NormalizedExternalFinding[] {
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
  return findings;
}

export interface CrossToolComparisonSummary {
  repository: string;
  toolId: ExternalToolAvailability['id'];
  toolStatus: ExternalToolRunResult['status'];
  sentinelFindingCount: number;
  externalFindingCount: number;
  matchedOverlapCount: number;
  sentinelOnlyCount: number;
  externalOnlyCount: number;
  matchedPairs: {
    file: string;
    sentinelFindingId: string;
    sentinelCategory: string;
    externalRuleId: string;
    externalCategory: string;
    lineDelta: number;
  }[];
  interpretationNote: string;
}

/**
 * Compare Sentinel findings against normalized external tool findings on the same snapshot.
 * Matches on normalized file path + line proximity (<=10 lines) and compatible CWE or category.
 * Explicitly avoids claiming superiority from raw finding counts.
 */
export function compareSentinelVsExternalTool(
  repository: string,
  sentinelFindings: Finding[],
  externalRun: ExternalToolRunResult,
): CrossToolComparisonSummary {
  if (externalRun.status !== 'executed') {
    return {
      repository,
      toolId: externalRun.toolId,
      toolStatus: externalRun.status,
      sentinelFindingCount: sentinelFindings.length,
      externalFindingCount: 0,
      matchedOverlapCount: 0,
      sentinelOnlyCount: sentinelFindings.length,
      externalOnlyCount: 0,
      matchedPairs: [],
      interpretationNote: `Cross-tool overlap could not be measured because ${externalRun.toolId} status was "${externalRun.status}". ${externalRun.notes}`,
    };
  }

  const matchedSentinel = new Set<string>();
  const matchedExternal = new Set<number>();
  const matchedPairs: CrossToolComparisonSummary['matchedPairs'] = [];

  for (let ei = 0; ei < externalRun.findings.length; ei++) {
    const ext = externalRun.findings[ei];
    const extFile = ext.file.replace(/\\/g, '/').toLowerCase();
    for (const sf of sentinelFindings) {
      if (matchedSentinel.has(sf.id)) continue;
      const sfFile = sf.primaryFile.replace(/\\/g, '/').toLowerCase();
      if (sfFile !== extFile) continue;
      const lineDelta = Math.abs((sf.primaryLine || 1) - (ext.line || 1));
      const cweMatch = Boolean(sf.cweId && ext.cweId && sf.cweId.toUpperCase() === ext.cweId.toUpperCase());
      const catMatch =
        sf.vulnerabilityCategory.toLowerCase().includes(ext.category.toLowerCase().slice(0, 12)) ||
        ext.category.toLowerCase().includes(sf.vulnerabilityCategory.toLowerCase().slice(0, 12));
      if (lineDelta <= 10 && (cweMatch || catMatch)) {
        matchedSentinel.add(sf.id);
        matchedExternal.add(ei);
        matchedPairs.push({
          file: sf.primaryFile,
          sentinelFindingId: sf.id,
          sentinelCategory: sf.vulnerabilityCategory,
          externalRuleId: ext.originalRuleId,
          externalCategory: ext.category,
          lineDelta,
        });
        break;
      }
    }
  }

  return {
    repository,
    toolId: externalRun.toolId,
    toolStatus: externalRun.status,
    sentinelFindingCount: sentinelFindings.length,
    externalFindingCount: externalRun.findings.length,
    matchedOverlapCount: matchedPairs.length,
    sentinelOnlyCount: sentinelFindings.length - matchedSentinel.size,
    externalOnlyCount: externalRun.findings.length - matchedExternal.size,
    matchedPairs,
    interpretationNote:
      'Raw finding count differences reflect differing rule scopes and false-positive/false-negative trade-offs; manual verification against ground truth is required before drawing superiority conclusions.',
  };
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
    const findings = parseSemgrepJsonOutput(stdout, snapshotDir);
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
    const findings = parseGitleaksJsonOutput(stdout, snapshotDir);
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
    const findings = parseOsvScannerJsonOutput(stdout, snapshotDir);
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
    const findings = parseTrivyJsonOutput(stdout, snapshotDir);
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
        notes: `${tool.name} is not installed in PATH or evaluation/tools/bin. Install: ${tool.installHint}`,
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
