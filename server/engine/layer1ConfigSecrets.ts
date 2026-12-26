import type {
  AdvisoryMetadata,
  Confidence,
  IngestedFile,
  ScanMode,
  Severity,
  ThreatMapping,
  VerificationStatus,
} from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import { getRulePerspectives } from './threatMappingRegistry';
import { extendedFinding, findExtendedTextHits } from './extendedRules';
import { rowSecurity } from './sqlRowSecurity';
import { findHardcodedCredentials } from './hardcodedCredentials';
import { harmlessSecretLines, isExpiredToken } from './harmlessSecrets';
import { isNotShipped, looksGenerated } from './filePurpose';

export interface RawDetection {
  ruleId: string;
  vulnFamily: string;
  /** Semantic operation/sink identifier used for exact deduplication instead of fragile line-bucketing. */
  sinkKey?: string;
  /** One habit seen in many places (`error-text`): repeats in a file become one finding that lists them all. */
  repeats?: string;
  title: string;
  description: string;
  vulnerabilityCategory: string;
  cweId?: string;
  owaspCategory?: string;
  severity: Severity;
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  verificationRationale: string;
  engine: string;
  file: string;
  line: number;
  column?: number;
  evidence: ReturnType<typeof buildCodeEvidence>;
  /** Source of the code that reaches the record, for findings that say its owner is not checked. */
  reaches?: string;
  /** Additional cross-file evidence locations (e.g., route registration, unverified DAO/sink, branch condition) */
  additionalEvidence?: ReturnType<typeof buildCodeEvidence>[];
  perspectives: ThreatMapping[];
  userFriendlyExplanation: string;
  technicalExplanation: string;
  attackScenario: string;
  potentialImpact: string;
  recommendedRemediation: string;
  remediationExample?: { beforeLabel: string; afterCode: string };
  verificationMethod: string;
  references: { standard: 'OWASP' | 'CWE' | 'ASVS' | 'OSV' | 'Guidance'; id: string; label: string; url?: string }[];
  affectedComponents: string[];
  taintPath?: { role: 'source' | 'propagator' | 'sink'; label: string; file: string; line: number; snippet: string }[];
  advisory?: AdvisoryMetadata;
  /** Primary source language (e.g., 'javascript', 'typescript', 'python', 'config') */
  language?: string;
  /** Detected framework context when applicable (e.g., 'Flask', 'Django', 'FastAPI', 'Express') */
  framework?: string;
  /** Phase 10: Template security context metadata */
  templateMetadata?: import('../../shared/types').Finding['templateMetadata'];
  /** Phase 10: XML parser / XXE analysis metadata */
  xmlMetadata?: import('../../shared/types').Finding['xmlMetadata'];
  /** Phase 10: Explicit analysis limitations or uncertainties for this finding */
  analysisLimitations?: string[];
  /** Phase 11: Contextual security configuration metadata */
  configContext?: import('../../shared/types').SecurityConfigContextMetadata;
}

interface SecretPattern {
  id: string;
  name: string;
  regex: RegExp;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  attackScenario: string;
  potentialImpact: string;
  envVarExample: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'SEC-STRIPE-KEY',
    name: 'Hardcoded Stripe Secret Key',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/,
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario:
      'An attacker extracts the live Stripe key from source or compiled client bundles and issues unauthorized refunds, charges, or customer payouts.',
    potentialImpact: 'Direct financial fraud, unauthorized payment API operations, and exposure of customer billing records.',
    envVarExample: 'STRIPE_SECRET_KEY',
  },
  {
    id: 'SEC-AWS-KEY',
    name: 'Hardcoded AWS Access Key ID',
    // Keys ending in EXAMPLE are the ones AWS publishes for documentation.
    regex: /\b(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE\b)[0-9A-Z]{16}\b/,
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario:
      'An attacker uses the exposed AWS credential to enumerate IAM permissions, access S3 buckets, or provision unauthorized cloud compute.',
    potentialImpact: 'Cloud account compromise, proprietary asset theft, and operational service disruption.',
    envVarExample: 'AWS_ACCESS_KEY_ID',
  },
  {
    id: 'SEC-GITHUB-TOKEN',
    name: 'Hardcoded GitHub Personal Access Token',
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario:
      'An attacker uses the leaked GitHub token to clone private repositories, modify CI workflows, or push backdoored releases.',
    potentialImpact: 'Source code theft and software supply-chain compromise.',
    envVarExample: 'GITHUB_TOKEN',
  },
  {
    id: 'SEC-PRIVATE-KEY',
    name: 'Committed Private Cryptographic Key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-321',
    attackScenario:
      'An attacker extracts the committed private key to impersonate TLS/SSH servers, decrypt traffic, or forge cryptographic signatures.',
    potentialImpact: 'Cryptographic identity compromise, unauthorized infrastructure access, and privilege escalation.',
    envVarExample: 'PRIVATE_KEY_PEM',
  },
  {
    id: 'SEC-SIGNED-TOKEN',
    name: 'Hardcoded Signed Token (JWT)',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/,
    severity: 'High',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario: 'An attacker replays the committed token against the service and acts as the account it names.',
    potentialImpact: 'Account takeover for as long as the token or its signing key stays valid.',
    envVarExample: 'API_TOKEN',
  },
  {
    id: 'SEC-DB-CONN',
    name: 'Database Connection String with Embedded Password',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^:\s/]+:[^@\s/${}]{4,}@[^\s"'`]+/i,
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario:
      'An attacker with access to the repository or artifact extracts the database URI and connects directly to read or modify application tables.',
    potentialImpact: 'Direct unauthorized database access, customer data confidentiality breach, and record tampering.',
    envVarExample: 'DATABASE_URL',
  },
  {
    id: 'SEC-JWT-LITERAL',
    name: 'Hardcoded JWT or Signing Secret',
    regex: /\b(?:JWT_SECRET|SESSION_SECRET|SIGNING_SECRET|APP_SECRET)\s*[:=]\s*["'`](?!MY_|CHANGE_ME|YOUR_|example|placeholder)([^"'`\s]{10,})["'`]/i,
    severity: 'High',
    confidence: 'High',
    cwe: 'CWE-798',
    attackScenario:
      'An attacker who reads the hardcoded signing key forges arbitrary JWTs or session cookies with elevated administrative claims.',
    potentialImpact: 'Authentication bypass, session impersonation, and administrative privilege takeover.',
    envVarExample: 'JWT_SECRET',
  },
];

const CONNECTION = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/([^:\s/]+):([^@\s/${}]{4,})@(\[[^\]\s]*\]|[^\s"'`:/?,)]*)/gi;
const GUESSABLE = /(?:^|[_-])(?:pass(?:word|wd)?|pwd|secret|change_?me|change_?this)$|^(?:root|admin|postgres|mysql|mongo|test|guest|default|toor|letmein|qwerty|\d{1,8})\d*$/i;

/** How sure it is that a connection string holds a password somebody could use, or null for a form to fill in. */
function connectionConfidence(line: string, notShipped: boolean): Confidence | null {
  let result: Confidence | null = null;
  for (const [, user, pass, host] of line.matchAll(CONNECTION)) {
    if (/[<>[\]*]|\.{3}|x{4,}/i.test(`${user} ${pass}`) || /^(?:your|my)[_-]|example|placeholder|dummy/i.test(pass)) continue;
    if (/^(?:user(?:name)?|u)$/i.test(user) && /^(?:pass(?:word|wd)?|pwd|secret)$/i.test(pass)) continue;
    if (/^(?:<.*|\[?host(?:name)?\]?|.*\.(?:example|invalid)|(?:.*\.)?example\.(?:com|org|net))$/i.test(host)) continue;
    const generated = looksGenerated(pass);
    if (notShipped && !generated) continue;
    const local = /^(?:localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i.test(host);
    // `wemo:wemo@localhost` opens a database on the reader's own machine and nothing else.
    if (local && (GUESSABLE.test(pass) || pass.toLowerCase() === user.toLowerCase())) continue;
    // A one-word host is a neighbour in the same compose network, a dotted one can be reached from elsewhere.
    if (generated || (!local && host.includes('.'))) return 'High';
    result = 'Medium';
  }
  return result;
}

/** `placeholder="-----BEGIN PRIVATE KEY-----"` and a check for that header hold no key; a key continues with base64. */
function holdsKeyMaterial(path: string, lines: string[], index: number): boolean {
  if (index === 0 && /\.(?:key|pem)$/i.test(path)) return true;
  const after = lines.slice(index, index + 8).join('\n').split(/-----BEGIN [A-Z ]*PRIVATE KEY-----/)[1] ?? '';
  return /^(?:\s|\\[nr]|["'`+,#]|(?:Proc-Type|DEK-Info):[^\n\\]*)*[A-Za-z0-9+/=]{40,}/.test(after);
}

/** The anonymous key of a hosted backend is handed to every browser by design. */
function isPublicToken(token: string): boolean {
  return /"role"\s*:\s*"anon"/.test(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
}

function isClientSideFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return (
    lower.includes('/client/') ||
    lower.includes('/frontend/') ||
    lower.includes('/components/') ||
    lower.includes('/pages/') ||
    lower.endsWith('.tsx') ||
    lower.endsWith('.jsx')
  );
}

export function runLayer1ConfigAndSecrets(
  files: IngestedFile[],
  mode: ScanMode,
): { detections: RawDetection[]; filesAnalyzed: number } {
  const detections: RawDetection[] = [];
  if (mode !== 'frontend') detections.push(...rowSecurity(files));
  let filesAnalyzed = 0;
  let rootImages: RawDetection | undefined;

  for (const file of files) {
    const lowerPath = file.path.toLowerCase();
    const basename = lowerPath.split('/').pop() || lowerPath;
    const isExampleEnv = /[.-](?:example|exemple|sample|template)$|^\.env\.(?:dist|schema)$|^(?:template|example|sample)\.env$/.test(basename);
    const isFrontend = isClientSideFile(file.path);
    const isTestContext = isNotShipped(file.path);

    // Respect scan mode boundaries
    if (mode === 'frontend' && !isFrontend && basename !== 'package.json' && !basename.startsWith('.env')) {
      continue;
    }
    if (mode === 'backend' && isFrontend && basename !== 'package.json') {
      continue;
    }

    filesAnalyzed++;
    const lines = file.content.split(/\r?\n/);
    const harmless = harmlessSecretLines(file, lines, files);

    for (const hit of findExtendedTextHits(file.path, lines)) {
      detections.push({
        ...extendedFinding(hit.ruleId, hit.line),
        engine: 'Layer 1 — Config & Secret Analyzer',
        file: file.path,
        line: hit.line,
        evidence: buildCodeEvidence(file, hit.line, 'Layer 1 — Config & Secret Analyzer'),
      });
    }

    // 1. Committed .env file containing real configuration values
    // The finding is the secret, so report its line; a file of ports and flags exposes nothing.
    const secretLine = lines.findIndex((l) => /^\s*(?:export\s+)?\w*(?:SECRET|PASSWORD|PASSWD|_PASS\b|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)\w*\s*=\s*(?!\s*(?:['"]{2}|['"]?(?:x{3,}|\*+|on|off|true|false)['"]?\s*$|null\b|undefined\b|changeme\b|your[_-]|<|\$|#|$))\S|^\s*(?:export\s+)?\w+\s*=\s*['"]?[a-z][\w+.-]*:\/\/[^\s:@/]+:[^\s@/$<]+@(?!localhost\b|127\.)/i.test(l)) + 1;
    if (secretLine > 0 && !isTestContext && (basename === '.env' || (basename.startsWith('.env.') && !isExampleEnv))) {
      detections.push({
        ruleId: 'CFG-COMMITTED-ENV',
        vulnFamily: 'committed-env-file',
        sinkKey: 'config:committed-env',
        title: 'Committed Environment File (.env) Included in Project',
        description: `Environment file "${file.path}" was included in the submitted project archive or repository.`,
        vulnerabilityCategory: 'Sensitive Configuration Exposure',
        cweId: 'CWE-312',
        owaspCategory: 'A05:2021 Security Misconfiguration',
        severity: 'High',
        confidence: 'High',
        verificationStatus: 'Confirmed',
        verificationRationale: 'Confirmed directly by the presence of a non-template .env file inside the project workspace.',
        engine: 'Layer 1 — Config & Secret Analyzer',
        file: file.path,
        line: secretLine,
        evidence: buildCodeEvidence(file, secretLine, 'Layer 1 — Config & Secret Analyzer', {
          note: 'Secrets within snippet have been masked by Sentinel.',
        }),
        perspectives: getRulePerspectives('CFG-COMMITTED-ENV'),
        userFriendlyExplanation:
          'Your .env file contains private configuration such as database passwords and API keys. Keeping it inside your repository or shared ZIP exposes those credentials to anyone who can view the source.',
        technicalExplanation:
          'Non-example dotenv files are meant strictly for local runtime injection or secret managers. Committing them embeds operational secrets into version history and build artifacts.',
        attackScenario:
          'An attacker or unauthorized contractor who gains read access to the repository or build bundle extracts live database and payment credentials directly from .env.',
        potentialImpact:
          'Full compromise of external service accounts, database takeover, and unauthorized billing charges.',
        recommendedRemediation:
          'Remove .env from version control, add `.env` and `.env.*` (except `.env.example`) to `.gitignore`, rotate every exposed credential, and inject secrets via your deployment platform’s secret manager.',
        remediationExample: {
          beforeLabel: '.gitignore',
          afterCode: '.env\n.env.local\n.env.*.local\n!.env.example',
        },
        verificationMethod: 'Confirm `.env` is absent from `git ls-files` and all credentials inside it have been rotated.',
        references: [
          { standard: 'CWE', id: 'CWE-312', label: 'Cleartext Storage of Sensitive Information' },
          { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
        ],
        affectedComponents: ['Environment Configuration'],
      });
    }

    // 2. Scan lines for secrets & dangerous env flags (skip .env.example placeholders)
    const isDocFile = lowerPath.endsWith('.md') || lowerPath.endsWith('.txt');
    if (!isExampleEnv) {
      lines.forEach((rawLine, idx) => {
        const lineNum = idx + 1;
        for (const pattern of SECRET_PATTERNS) {
          if (isDocFile && (pattern.id === 'SEC-DB-CONN' || pattern.id === 'SEC-JWT-LITERAL' || pattern.id === 'SEC-SIGNED-TOKEN')) {
            continue;
          }
          const found = harmless.has(lineNum) ? null : pattern.regex.exec(rawLine);
          let confidence: Confidence | null = pattern.confidence;
          if (found && pattern.id === 'SEC-DB-CONN') confidence = connectionConfidence(rawLine, isTestContext);
          if (found && pattern.id === 'SEC-PRIVATE-KEY') // A key pasted into the source of a test signs nothing outside it; a key file next to the tests may be in use.
            confidence = !holdsKeyMaterial(file.path, lines, idx) || (isTestContext && /\.(?:[cm]?[jt]sx?|py)$/i.test(file.path)) ? null : isTestContext ? 'Medium' : 'High';
          if (found && pattern.id === 'SEC-SIGNED-TOKEN') confidence = [...rawLine.matchAll(new RegExp(pattern.regex, 'g'))].every(([token]) => isPublicToken(token) || isExpiredToken(token)) || /^\s*\*/.test(rawLine) ? null : isTestContext ? 'Medium' : 'High';
          // Tests plant tokens to see them masked or refused; `sk_live_abcdef...` was typed, not issued.
          if (found && isTestContext && /^SEC-(?:GITHUB|STRIPE)/.test(pattern.id)) {
            const value = (found[0].match(/[\w-]{16,}/g) ?? []).sort((a, b) => b.length - a.length)[0] ?? '';
            if (!looksGenerated(value.replace(/^(?:[a-z]+_(?:test|live)_|gh[a-z]_|github_pat_)/, ''))) confidence = null;
          }
          // `SESSION_SECRET="${random(16)}"` writes a fresh value.
          if (found && pattern.id === 'SEC-JWT-LITERAL' && /\$\{/.test(found[1])) confidence = null;
          // `JWT_SECRET = 'JWT_SECRET'` is the name under which the value is looked up.
          if (found && pattern.id === 'SEC-JWT-LITERAL' && found[0].startsWith(found[1])) confidence = null;
          if (found && pattern.id === 'SEC-JWT-LITERAL' && isTestContext && !looksGenerated(found[1])) confidence = null;
          if (found && confidence) {
            const clientMultiplier = isFrontend ? ' in Client-Side Bundle' : '';
            detections.push({
              ruleId: pattern.id,
              vulnFamily: `secret-${pattern.id.toLowerCase()}`,
              sinkKey: `secret:${pattern.id}:line:${lineNum}`,
              title: `${pattern.name}${clientMultiplier}`,
              description: `Detected a credential matching ${pattern.name} in ${file.path} at line ${lineNum}. Value has been masked in this report.`,
              vulnerabilityCategory: 'Exposed Credentials & Secrets',
              cweId: pattern.cwe,
              owaspCategory: 'A07:2021 Identification and Authentication Failures',
              severity: pattern.severity,
              confidence,
              verificationStatus: 'Strong Evidence',
              verificationRationale:
                'Deterministic secret pattern match found in source/config text. Sentinel does not call external APIs to verify whether the credential is currently active.' + (isTestContext ? ' The file is in a test or fixture context; the literal may be synthetic, but this is not proof that it is safe.' : ''),
              ...(isTestContext ? { analysisLimitations: ['Test/fixture context detected. Review provenance before treating this as an actual exposure; severity is retained.'] } : {}),
              engine: 'Layer 1 — Config & Secret Analyzer (Gitleaks fallback)',
              file: file.path,
              line: lineNum,
              evidence: buildCodeEvidence(file, lineNum, 'Layer 1 — Config & Secret Analyzer', {
                note: 'Sensitive literal masked automatically before report rendering.',
              }),
              perspectives: getRulePerspectives(pattern.id, { isFrontend }),
              userFriendlyExplanation: isFrontend
                ? 'A private secret key is written directly inside frontend code. Everything in frontend JavaScript is sent to every visitor’s browser, where anyone can copy it in seconds.'
                : 'A private credential or signing secret is hardcoded in your files instead of loaded securely from environment variables.',
              technicalExplanation:
                'Embedding high-privilege API keys, database passwords, or JWT signing secrets directly in source files couples secret lifecycle to code distribution and allows trivial extraction from bundles or git history.',
              attackScenario: pattern.attackScenario,
              potentialImpact: pattern.potentialImpact,
              recommendedRemediation: isTestContext
                ? 'Verify the literal is a deliberately generated, nonfunctional test value. If it is real or its provenance is uncertain, revoke and rotate it and use runtime secret injection. Never use operational credentials in tests.'
                : 'Immediately revoke and rotate the exposed credential. Move secret usage exclusively to server-side `process.env` variables injected at runtime.',
              remediationExample: {
                beforeLabel: 'Server-side secret lookup',
                afterCode: `const secret = process.env.${pattern.envVarExample};\nif (!secret) throw new Error("Missing ${pattern.envVarExample}");`,
              },
              verificationMethod:
                'Verify the literal is removed from code and git history, confirm rotation in the provider console, and re-scan with Sentinel.',
              references: [
                { standard: 'CWE', id: pattern.cwe, label: 'Use of Hard-coded Credentials' },
                { standard: 'OWASP', id: 'ASVS-2.10.4', label: 'No hardcoded secrets in source code' },
              ],
              affectedComponents: [isFrontend ? 'Frontend Bundle' : 'Backend / Configuration'],
            });
          }
        }

        // Disabled TLS verification
        const checksOff = /NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?/.test(rawLine) || /rejectUnauthorized\s*:\s*false/.test(rawLine);
        const onlyWritten = isTestContext || isDocFile || /^\s*(?:\/\/|\*|#|echo\b)/.test(rawLine);
        // A probe that reads the certificate afterwards has to accept it first.
        if (checksOff && !onlyWritten && !lines.slice(idx, idx + 25).some((l) => /\bgetPeerCertificate\(/.test(l))) {
          // `sslmode === 'require'` is the operator asking for encryption without the check.
          const optional = /[^?]\?[^?.:][^:]*rejectUnauthorized/.test(rawLine) ||
            lines.slice(Math.max(0, idx - 3), idx + 1).some((l) => /\bssl_?mode\s*===?|\bcase\s+["']require["']/i.test(l));
          detections.push({
            ruleId: 'CFG-TLS-DISABLED',
            vulnFamily: 'tls-verification-disabled',
            sinkKey: `config:tls-disabled:line:${lineNum}`,
            title: 'TLS Certificate Verification Explicitly Disabled',
            description: 'Outbound TLS certificate validation is disabled, allowing man-in-the-middle interception.',
            vulnerabilityCategory: 'Transport Security Misconfiguration',
            cweId: 'CWE-295',
            owaspCategory: 'A02:2021 Cryptographic Failures',
            severity: 'High',
            confidence: optional ? 'Medium' : 'High',
            verificationStatus: optional ? 'Needs Review' : 'Confirmed',
            verificationRationale: optional ? 'Certificate verification is turned off only when a condition next to it holds.' : 'Confirmed explicit configuration disabling Node.js TLS certificate verification.',
            engine: 'Layer 1 — Config & Secret Analyzer',
            file: file.path,
            line: lineNum,
            evidence: buildCodeEvidence(file, lineNum, 'Layer 1 — Config & Secret Analyzer'),
            perspectives: getRulePerspectives('CFG-TLS-DISABLED'),
            userFriendlyExplanation:
              'Your application has turned off HTTPS certificate checks. That means it will blindly trust any server pretending to be your database or API.',
            technicalExplanation:
              'Setting `NODE_TLS_REJECT_UNAUTHORIZED=0` or `rejectUnauthorized: false` disables X.509 certificate chain and hostname verification process-wide or per socket.',
            attackScenario:
              'An attacker positioned on the network path presents a self-signed certificate and intercepts or modifies API tokens and database queries in transit.',
            potentialImpact: 'Credential interception, tampered API responses, and silent data exfiltration.',
            recommendedRemediation:
              'Remove `NODE_TLS_REJECT_UNAUTHORIZED=0` and keep `rejectUnauthorized: true`. If connecting to an internal CA, supply its certificate via `NODE_EXTRA_CA_CERTS`.',
            verificationMethod: 'Verify TLS verification remains enabled in staging and production environments.',
            references: [
              { standard: 'CWE', id: 'CWE-295', label: 'Improper Certificate Validation' },
              { standard: 'OWASP', id: 'A02:2021', label: 'Cryptographic Failures' },
            ],
            affectedComponents: ['Transport & TLS Layer'],
          });
        }

        // Wildcard debug flag
        if (/^DEBUG\s*=\s*\*/.test(rawLine.trim())) {
          detections.push({
            ruleId: 'CFG-DEBUG-WILDCARD',
            vulnFamily: 'debug-wildcard',
            title: 'Unrestricted Debug Logging Enabled (DEBUG=*)',
            description: 'Wildcard debug mode is enabled in environment configuration, which can leak internal routes, tokens, and SQL queries to logs.',
            vulnerabilityCategory: 'Security Misconfiguration',
            cweId: 'CWE-489',
            owaspCategory: 'A05:2021 Security Misconfiguration',
            severity: 'Low',
            confidence: 'High',
            verificationStatus: 'Strong Evidence',
            verificationRationale: 'Direct configuration entry `DEBUG=*` detected in environment file.',
            engine: 'Layer 1 — Config & Secret Analyzer',
            file: file.path,
            line: lineNum,
            evidence: buildCodeEvidence(file, lineNum, 'Layer 1 — Config & Secret Analyzer'),
            perspectives: [
              { perspective: 'hacker', categoryCode: 'HT-01', categoryName: 'Reconnaissance & Information Exposure' },
              { perspective: 'hacker', categoryCode: 'HT-14', categoryName: 'Logging, Monitoring & Exception Abuse' },
              { perspective: 'infrastructure', categoryCode: 'IT-01', categoryName: 'Infrastructure Configuration Exposure' },
            ],
            userFriendlyExplanation:
              'Setting `DEBUG=*` turns on maximum internal diagnostic logging across every library, which often prints headers, sessions, or queries into log files.',
            technicalExplanation:
              'Verbose debug namespaces frequently emit request payloads, authorization headers, and internal module internals unsuitable for production environments.',
            attackScenario: 'Log aggregators or exposed stdout consoles capture sensitive session headers or query parameters.',
            potentialImpact: 'Unintended disclosure of internal architecture and user tokens in operational logs.',
            recommendedRemediation: 'Remove `DEBUG=*` from production environment files and use structured, redacted logging.',
            verificationMethod: 'Verify production deployment env vars do not set wildcard DEBUG.',
            references: [{ standard: 'CWE', id: 'CWE-489', label: 'Active Debug Code' }],
            affectedComponents: ['Environment Configuration'],
          });
        }
      });
    }

    if (!lowerPath.endsWith('.md')) {
      const reported = new Set(detections.filter((d) => d.file === file.path && (d.vulnFamily.startsWith('secret-') || d.ruleId === 'CFG-COMMITTED-ENV')).map((d) => d.line));
      detections.push(...findHardcodedCredentials(file, new Set([...reported, ...harmless])));
    }

    // 3. .npmrc token check
    if (basename === '.npmrc') {
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx].trim();
        if (!line || /^[#;]/.test(line)) continue;
        const match = /(?:^|:)_authToken\s*=\s*(.*)$/i.exec(line);
        if (!match) continue;
        const value = match[1].trim().replace(/^(["'])(.*)\1$/, '$2');
        if (!value || /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(value)) continue;
        const tokenLine = idx + 1;
      detections.push({
        ruleId: 'SC-NPMRC-TOKEN',
        vulnFamily: 'npmrc-exposed-token',
        title: 'Exposed Package Registry Token in .npmrc',
        description: 'An npm registry authentication token is present in `.npmrc`.',
        vulnerabilityCategory: 'Supply Chain Credential Exposure',
        cweId: 'CWE-798',
        owaspCategory: 'A08:2021 Software and Data Integrity Failures',
        severity: 'Critical',
        confidence: 'High',
        verificationStatus: 'Strong Evidence',
        verificationRationale: 'A nonempty registry authentication value is stored in an active `_authToken` directive; it is not solely an environment variable reference. Its validity has not been verified.',
        engine: 'Layer 1 — Config & Secret Analyzer',
        file: file.path,
        line: Math.max(1, tokenLine),
        evidence: buildCodeEvidence(file, Math.max(1, tokenLine), 'Layer 1 — Config & Secret Analyzer'),
        perspectives: [
          { perspective: 'supply_chain', categoryCode: 'SC-02', categoryName: 'Exposed Package Credentials' },
          { perspective: 'hacker', categoryCode: 'HT-13', categoryName: 'Supply Chain & Software Integrity Attacks' },
          { perspective: 'business', categoryCode: 'BT-08', categoryName: 'Third-Party & Ecosystem Compromise' },
        ],
        userFriendlyExplanation:
          'A package-registry token inside `.npmrc` could allow someone to publish malicious updates to your organization’s packages or download private source packages.',
        technicalExplanation:
          'Hardcoded `_authToken` entries in `.npmrc` grant registry access to anyone with repository read permission.',
        attackScenario: 'An attacker uses the leaked token to publish a trojanized package version.',
        potentialImpact: 'Downstream supply-chain compromise across dependent applications.',
        recommendedRemediation: 'Replace the literal token with `${NPM_TOKEN}` environment interpolation and revoke the leaked token.',
        verificationMethod: 'Confirm token revocation in npm registry settings.',
        references: [{ standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' }],
        affectedComponents: ['Package Registry Config'],
        });
      }
    }

    // 4. Dockerfile checks (Backend / Full Stack)
    if (mode !== 'frontend' && !isTestContext && /^dockerfile[\w.-]*$/.test(basename) && !/\.(?:dockerignore|[cm]?[jt]s|py|sh|md)$/.test(basename)) {
      const fromLineIdx = lines.findIndex((l) => /^FROM\s+/i.test(l.trim()));
      const hasUserDirective = lines.some((l) => /^USER\s+(?!root\b)\S+/i.test(l.trim()));

      if (fromLineIdx >= 0 && /:latest\b/i.test(lines[fromLineIdx])) {
        detections.push({
          ruleId: 'INFRA-DOCKER-LATEST',
          vulnFamily: 'dockerfile-unpinned-latest',
          title: 'Container Base Image Uses Unpinned :latest Tag',
          description: `Dockerfile references a mutable ":latest" base image tag at line ${fromLineIdx + 1}.`,
          vulnerabilityCategory: 'Container Configuration Weakness',
          cweId: 'CWE-1104',
          owaspCategory: 'A05:2021 Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: 'Directly verified in Dockerfile FROM instruction.',
          engine: 'Layer 1 — Config & Secret Analyzer',
          file: file.path,
          line: fromLineIdx + 1,
          evidence: buildCodeEvidence(file, fromLineIdx + 1, 'Layer 1 — Config & Secret Analyzer'),
          perspectives: [
            { perspective: 'infrastructure', categoryCode: 'IT-03', categoryName: 'Container Configuration Weaknesses' },
            { perspective: 'supply_chain', categoryCode: 'SC-04', categoryName: 'Lockfile & Dependency Integrity' },
            { perspective: 'business', categoryCode: 'BT-08', categoryName: 'Third-Party & Ecosystem Compromise' },
          ],
          userFriendlyExplanation:
            'Using `:latest` in a Dockerfile means every build can pull a different operating system or Node version without warning, making deployments unpredictable and harder to audit.',
          technicalExplanation:
            'Mutable tags prevent reproducible builds and may silently introduce breaking or vulnerable base image layers.',
          attackScenario: 'An unexpected upstream base image change or compromised mutable tag enters production during routine rebuilds.',
          potentialImpact: 'Unverified runtime packages and non-reproducible security posture.',
          recommendedRemediation: 'Pin the base image to an explicit minor version and SHA-256 digest, e.g. `FROM node:22-alpine@sha256:...`.',
          verificationMethod: 'Inspect Dockerfile FROM statements for pinned versions/digests.',
          references: [{ standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' }],
          affectedComponents: ['Container Runtime'],
        });
      }

      const instructions = lines.filter((l) => !/^\s*#/.test(l));
      const finalBase = instructions.filter((l) => /^\s*FROM\s/i.test(l)).pop() ?? '';
      const startScripts = files.filter((f) => /\.sh$/i.test(f.path) && instructions.some((l) => l.includes(f.path.split('/').pop()!)));
      const dropsRoot = /nonroot|unprivileged|rootless/i.test(finalBase) ||
        [...instructions, ...startScripts.flatMap((f) => f.content.split(/\r?\n/))].some((l) => !/^\s*#/.test(l) && /\b(?:gosu|su-exec|setpriv|runuser|s6-setuidgid)\b/.test(l));
      // One missing habit, however many images share it.
      if (!hasUserDirective && !dropsRoot && rootImages) {
        rootImages.description += ` The same holds for ${file.path}.`;
        (rootImages.additionalEvidence ??= []).push(buildCodeEvidence(file, Math.max(1, lines.length), 'Layer 1 — Config & Secret Analyzer'));
      } else if (!hasUserDirective && !dropsRoot) {
        rootImages = {
          ruleId: 'INFRA-DOCKER-ROOT',
          vulnFamily: 'dockerfile-runs-as-root',
          title: 'Container Executes Application as Root User',
          description: 'Dockerfile does not define a non-root `USER` directive, so the application runs with root privileges inside the container.',
          vulnerabilityCategory: 'Container Privilege Configuration',
          cweId: 'CWE-250',
          owaspCategory: 'A05:2021 Security Misconfiguration',
          severity: 'Medium',
          confidence: 'Medium',
          verificationStatus: 'Needs Review',
          verificationRationale: 'No non-root USER instruction and no privilege drop in the start script. The orchestrator may still set the user.',
          engine: 'Layer 1 — Config & Secret Analyzer',
          file: file.path,
          line: Math.max(1, lines.length),
          evidence: buildCodeEvidence(file, Math.max(1, lines.length), 'Layer 1 — Config & Secret Analyzer'),
          perspectives: [
            { perspective: 'infrastructure', categoryCode: 'IT-03', categoryName: 'Container Configuration Weaknesses' },
            { perspective: 'hacker', categoryCode: 'HT-12', categoryName: 'Security Misconfiguration Exploitation' },
            { perspective: 'business', categoryCode: 'BT-07', categoryName: 'Privileged Control & Governance Compromise' },
          ],
          userFriendlyExplanation:
            'Because the container runs as `root`, any code-execution bug in your app immediately gains full administrator power inside the container.',
          technicalExplanation:
            'Running Node.js workloads as UID 0 violates least privilege and expands the blast radius of container escape or filesystem overwrite vulnerabilities.',
          attackScenario:
            'An attacker exploiting an RCE or path traversal vulnerability overwrites system files or leverages root capabilities to probe host mounts.',
          potentialImpact: 'Elevated post-exploitation impact and potential container breakout.',
          recommendedRemediation: 'Switch to a non-root user such as `USER node` before the final `CMD`/`ENTRYPOINT`.',
          remediationExample: {
            beforeLabel: 'Dockerfile least privilege',
            afterCode: 'USER node\nCMD ["node", "dist/server.js"]',
          },
          verificationMethod: 'Run `docker run --rm <image> id` and confirm UID is non-zero.',
          references: [{ standard: 'CWE', id: 'CWE-250', label: 'Execution with Unnecessary Privileges' }],
          affectedComponents: ['Container Runtime'],
        };
        detections.push(rootImages);
      }
    }

    // 5. package.json unsafe lifecycle scripts
    if (basename === 'package.json') {
      try {
        const pkg = JSON.parse(file.content) as { scripts?: Record<string, string> };
        const scripts = pkg.scripts || {};
        for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
          const cmd = scripts[hook];
          if (cmd && /(curl\s+|wget\s+|\|\s*(?:sh|bash)|powershell|node\s+-e|eval\s+)/i.test(cmd)) {
            const hookLine = lines.findIndex((l) => l.includes(`"${hook}"`)) + 1;
            detections.push({
              ruleId: 'SC-UNSAFE-LIFECYCLE-SCRIPT',
              vulnFamily: 'unsafe-lifecycle-script',
              sinkKey: `npm-lifecycle:${hook}`,
              title: `Suspicious Remote Execution in package.json "${hook}" Script`,
              description: `Lifecycle hook "${hook}" runs a shell command fetching or piping remote code during dependency installation.`,
              vulnerabilityCategory: 'Supply Chain Lifecycle Risk',
              cweId: 'CWE-829',
              owaspCategory: 'A08:2021 Software and Data Integrity Failures',
              severity: 'High',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: 'Confirmed directly from package.json scripts definition. Sentinel never executes uploaded lifecycle scripts.',
              engine: 'Layer 1 — Config & Secret Analyzer',
              file: file.path,
              line: Math.max(1, hookLine),
              evidence: buildCodeEvidence(file, Math.max(1, hookLine), 'Layer 1 — Config & Secret Analyzer'),
              perspectives: getRulePerspectives('CFG-NPM-LIFECYCLE'),
              userFriendlyExplanation:
                'Running `npm install` automatically executes install scripts. Piping a remote URL directly into `sh` lets whatever is hosted at that URL run arbitrary commands on developer laptops and CI servers.',
              technicalExplanation:
                'Remote shell execution in npm lifecycle hooks bypasses package integrity hashes and executes unverified code during dependency installation.',
              attackScenario:
                'If the remote endpoint is compromised or hijacked, every developer and CI pipeline installing the project silently executes attacker code.',
              potentialImpact: 'Developer workstation compromise, stolen CI/CD secrets, and poisoned production artifacts.',
              recommendedRemediation:
                'Remove remote shell downloads from lifecycle scripts, inspect all install hooks, and run `npm ci --ignore-scripts` in untrusted CI stages.',
              verificationMethod: 'Verify `package.json` scripts contain no remote download-and-execute pipelines.',
              references: [
                { standard: 'CWE', id: 'CWE-829', label: 'Inclusion of Functionality from Untrusted Control Sphere' },
                { standard: 'OWASP', id: 'A08:2021', label: 'Software and Data Integrity Failures' },
              ],
              affectedComponents: ['Build & Package Pipeline'],
            });
          }
        }
      } catch {
        // Ignore invalid JSON here; handled by Layer 4
      }
    }
  }

  return { detections, filesAnalyzed };
}
