import fs from 'fs';
import path from 'path';
import type {
  RepositorySecurityTestInventory,
  SecurityTestArtifact,
} from '../types';

const TEST_NAME_RE =
  /\b(?:it|test|describe|suite|context)\s*\(\s*['"`]([^'"`\n]{4,140})['"`]/g;
const PY_TEST_RE = /^\s*def\s+(test_[a-zA-Z0-9_]{3,80})\s*\(/gm;
const JAVA_TEST_RE = /@Test[\s\S]{0,120}?(?:public|void)\s+([a-zA-Z0-9_]{3,80})\s*\(/g;
const CVE_RE = /\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/gi;
const CWE_RE = /\bCWE-\d{1,5}\b/gi;

const SECURITY_KEYWORD_RE =
  /\b(?:sql[\s_-]?inject|sqli|nosql|xss|cross[\s_-]?site|csrf|xsrf|idor|bola|ssrf|path[\s_-]?travers|lfi|rce|command[\s_-]?inject|deserializ|jwt|authz|authn|authorization|authentication|privilege|access[\s_-]?control|sanitiz|escape|helmet|csp|cors|secret|credential|password|brute[\s_-]?force|rate[\s_-]?limit|open[\s_-]?redirect|xxe|prototype[\s_-]?pollution|security|vuln|exploit|challenge)\b/i;

function extractMatches(re: RegExp, text: string, cap = 25): string[] {
  const out = new Set<string>();
  const cloned = new RegExp(re.source, re.flags);
  let m: RegExpExecArray | null;
  while ((m = cloned.exec(text)) !== null) {
    const val = (m[1] || m[0]).trim();
    if (val) out.add(val);
    if (out.size >= cap) break;
  }
  return Array.from(out);
}

function classifySecurityArtifact(
  relPath: string,
  content: string,
): {
  category: SecurityTestArtifact['category'];
  title: string;
  description: string;
} | null {
  const lower = relPath.toLowerCase();
  const base = path.posix.basename(lower);

  // 1. Secret scanning configs
  if (
    base.includes('gitleaks') ||
    base.includes('trufflehog') ||
    base.includes('detect-secrets') ||
    base === '.secrets.baseline'
  ) {
    return {
      category: 'secret_scanning_config',
      title: `Secret scanning config (${base})`,
      description: 'Repository defines automated secret detection configuration.',
    };
  }

  // 2. Semgrep rules
  if (
    base.includes('semgrep') ||
    lower.includes('/.semgrep/') ||
    lower.includes('/semgrep/')
  ) {
    return {
      category: 'semgrep_rule',
      title: `Semgrep rule/config (${relPath})`,
      description: 'Custom or repository-level Semgrep static analysis rule configuration.',
    };
  }

  // 3. CodeQL workflows / configs
  if (
    lower.includes('codeql') &&
    (lower.includes('.github/workflows/') || lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    return {
      category: 'codeql_workflow',
      title: `CodeQL workflow/config (${base})`,
      description: 'GitHub CodeQL SAST workflow or query configuration.',
    };
  }

  // 4. GitHub Actions SAST / DAST / Dependency workflows
  if (lower.startsWith('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
    if (/\b(?:snyk|dependabot|audit|trivy|semgrep|gitleaks|zap|dast|sast|owasp|security|osv-scanner|npm audit)\b/i.test(content)) {
      return {
        category: /\b(?:dependabot|npm audit|yarn audit|snyk|osv|trivy)\b/i.test(content)
          ? 'dependency_check'
          : 'sast_dast_workflow',
        title: `Security CI workflow (${base})`,
        description: 'CI workflow running automated dependency, SAST, or DAST checks.',
      };
    }
  }

  if (base === 'dependabot.yml' || base === 'dependabot.yaml' || base === '.snyk' || base === 'renovate.json') {
    return {
      category: 'dependency_check',
      title: `Dependency security policy (${base})`,
      description: 'Automated dependency update or vulnerability monitoring config.',
    };
  }

  // 5. Security-specific tests & challenge specs
  const isTestFile =
    /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|security|challenges?)\//i.test(lower) ||
    /\.(?:test|spec)\.(?:[jt]sx?|mjs|cjs|py|java|go|rb|php)$/i.test(lower) ||
    base.includes('challenge');

  if (isTestFile) {
    if (!SECURITY_KEYWORD_RE.test(lower) && !SECURITY_KEYWORD_RE.test(content.slice(0, 12_000))) {
      return null;
    }

    if (/\b(?:sql|nosql|inject|sqli|command|rce|eval|xxe)\b/i.test(lower) || /\b(?:sql[\s_-]?inject|nosql[\s_-]?inject|command[\s_-]?inject)\b/i.test(content)) {
      return {
        category: 'injection_test',
        title: `Injection security test/spec (${base})`,
        description: 'Test or challenge specification referencing SQL, NoSQL, command, or code injection.',
      };
    }
    if (/\b(?:xss|csrf|xsrf|csp|cors|sanitize|dompurify)\b/i.test(lower) || /\b(?:cross[\s_-]?site|csrf|xss)\b/i.test(content)) {
      return {
        category: 'xss_csrf_test',
        title: `XSS/CSRF security test (${base})`,
        description: 'Test or spec covering XSS, CSRF, CSP, or output encoding.',
      };
    }
    if (/\b(?:auth|jwt|login|session|rbac|acl|idor|bola|permission|role|access)\b/i.test(lower)) {
      return {
        category: 'auth_authz_test',
        title: `Auth/Access-control test (${base})`,
        description: 'Test suite exercising authentication, JWT, session, or authorization controls.',
      };
    }
    if (/\b(?:api|route|endpoint|rate|limit|upload)\b/i.test(lower)) {
      return {
        category: 'api_security_test',
        title: `API security test (${base})`,
        description: 'API endpoint or input-validation security test.',
      };
    }
    if (/\b(?:fixture|vuln|vulnerable|exploit|payload)\b/i.test(lower)) {
      return {
        category: 'vulnerable_fixture',
        title: `Vulnerable test fixture (${base})`,
        description: 'Fixture or challenge payload definition used for security verification.',
      };
    }
    if (/\b(?:e2e|integration)\b/i.test(lower)) {
      return {
        category: 'integration_test',
        title: `Security integration test (${base})`,
        description: 'End-to-end or integration test with security assertions.',
      };
    }
    return {
      category: 'security_unit_test',
      title: `Security unit test (${base})`,
      description: 'Unit test referencing security behaviors or validation.',
    };
  }

  // 6. Security advisories / SECURITY.md / CVE references in docs or patches
  if (
    base === 'security.md' ||
    lower.includes('advisories') ||
    lower.includes('challenges.yml') ||
    CVE_RE.test(content.slice(0, 16_000))
  ) {
    const cves = extractMatches(CVE_RE, content, 10);
    if (cves.length > 0 || base === 'security.md' || lower.includes('challenges.yml')) {
      return {
        category: 'cve_advisory_ref',
        title: `Security advisory / challenge reference (${relPath})`,
        description:
          cves.length > 0
            ? `Document or source referencing ${cves.length} CVE/GHSA identifier(s).`
            : 'Repository security policy or challenge catalog metadata.',
      };
    }
  }

  return null;
}

/**
 * Statically inspect a downloaded repository snapshot to discover security tests,
 * SAST/DAST workflows, secret configs, vulnerable fixtures, and CVE references.
 * NEVER executes any repository code, test runner, or script.
 */
export function discoverRepositorySecurityTests(
  snapshotDir: string,
  repository: string,
  commitSha: string,
): RepositorySecurityTestInventory {
  const artifacts: SecurityTestArtifact[] = [];
  const summaryByCategory: Record<string, number> = {};
  const allCves = new Set<string>();
  const notes: string[] = [
    'Static read-only inspection only: no downloaded test suites, build scripts, or package hooks were executed.',
    'Presence of a security test does not automatically establish Sentinel ground truth; each benchmark expectation is validated independently.',
  ];

  const root = path.resolve(snapshotDir);
  if (!fs.existsSync(root)) {
    return {
      repository,
      commitSha,
      scannedAt: new Date().toISOString(),
      totalArtifacts: 0,
      artifacts: [],
      summaryByCategory: {},
      cveReferences: [],
      notes: [...notes, `Snapshot directory missing: ${root}`],
    };
  }

  const maxArtifacts = 120;

  const walk = (dir: string) => {
    if (artifacts.length >= maxArtifacts) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (artifacts.length >= maxArtifacts) return;
      if (entry.name === '.snapshot-complete.json') continue;
      if (entry.isSymbolicLink()) continue;

      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'dist') continue;
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;

      const stat = fs.statSync(full);
      if (stat.size > 512 * 1024) continue; // Keep discovery fast and bounded

      let content = '';
      try {
        content = fs.readFileSync(full, 'utf8');
      } catch {
        continue;
      }

      const relPath = path.relative(root, full).replace(/\\/g, '/');
      const classified = classifySecurityArtifact(relPath, content);
      if (!classified) continue;

      const testNames = [
        ...extractMatches(TEST_NAME_RE, content, 15),
        ...extractMatches(PY_TEST_RE, content, 10),
        ...extractMatches(JAVA_TEST_RE, content, 10),
      ].slice(0, 20);

      const cveRefs = extractMatches(CVE_RE, content, 15).map((s) => s.toUpperCase());
      const cweRefs = extractMatches(CWE_RE, content, 15).map((s) => s.toUpperCase());
      for (const c of cveRefs) allCves.add(c);

      artifacts.push({
        file: relPath,
        category: classified.category,
        title: classified.title,
        description: classified.description,
        testNames,
        cveRefs,
        cweRefs,
      });
      summaryByCategory[classified.category] = (summaryByCategory[classified.category] || 0) + 1;
    }
  };

  walk(root);

  return {
    repository,
    commitSha,
    scannedAt: new Date().toISOString(),
    totalArtifacts: artifacts.length,
    artifacts,
    summaryByCategory,
    cveReferences: Array.from(allCves).sort(),
    notes,
  };
}
