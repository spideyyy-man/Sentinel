import type {
  Confidence,
  Severity,
  ThreatPerspectiveDefinition,
  ThreatPerspectiveId,
  VerificationStatus,
} from './types';

export const SEVERITY_ORDER: Severity[] = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
];

export const SEVERITY_META: Record<
  Severity,
  { color: string; bg: string; border: string; weight: number; marker: string }
> = {
  Critical: {
    color: '#F07178',
    bg: 'rgba(240, 113, 120, 0.14)',
    border: 'rgba(240, 113, 120, 0.36)',
    weight: 5,
    marker: 'CRIT',
  },
  High: {
    color: '#E99A68',
    bg: 'rgba(233, 154, 104, 0.14)',
    border: 'rgba(233, 154, 104, 0.34)',
    weight: 4,
    marker: 'HIGH',
  },
  Medium: {
    color: '#E5C36D',
    bg: 'rgba(229, 195, 109, 0.13)',
    border: 'rgba(229, 195, 109, 0.32)',
    weight: 3,
    marker: 'MED',
  },
  Low: {
    color: '#83B8E5',
    bg: 'rgba(131, 184, 229, 0.13)',
    border: 'rgba(131, 184, 229, 0.3)',
    weight: 2,
    marker: 'LOW',
  },
  Informational: {
    color: '#A5B3BB',
    bg: 'rgba(165, 179, 187, 0.11)',
    border: 'rgba(165, 179, 187, 0.26)',
    weight: 1,
    marker: 'INFO',
  },
};

export const VERIFICATION_STATUS_META: Record<
  VerificationStatus,
  { color: string; explanation: string }
> = {
  Confirmed: {
    color: '#F07178',
    explanation:
      'Supported by deterministic verification (such as an exact vulnerable package/version match in OSV or an explicit insecure security configuration).',
  },
  'Strong Evidence': {
    color: '#E99A68',
    explanation:
      'Backed by concrete AST patterns or source-to-sink data flow in source code. Static analysis did not execute the exploit at runtime; review context before shipping.',
  },
  'Needs Review': {
    color: '#88BCE8',
    explanation:
      'Suspicious security indicator detected statically that depends on runtime context, middleware outside analyzed files, or deployment controls.',
  },
  'Not Tested': {
    color: '#82939C',
    explanation:
      'This area or check was not executed during this scan (due to scan mode, unsupported language, or unavailable external intelligence).',
  },
};

export const CONFIDENCE_META: Record<Confidence, { label: string; description: string }> = {
  High: {
    label: 'High confidence',
    description: 'Direct AST match, verified taint flow, or exact advisory match with low false-positive rate.',
  },
  Medium: {
    label: 'Medium confidence',
    description: 'Clear pattern match whose exploitability depends on surrounding validation or runtime configuration.',
  },
  Low: {
    label: 'Low confidence',
    description: 'Heuristic or structural indicator requiring manual developer inspection.',
  },
};

export const THREAT_PERSPECTIVES: Record<ThreatPerspectiveId, ThreatPerspectiveDefinition> = {
  user: {
    id: 'user',
    name: 'User Threats',
    shortName: 'User',
    tier: 'primary',
    summary:
      'Risks that directly harm end users: account takeover, personal data exposure, session hijacking, malicious browser execution, and unauthorised actions.',
    v1CoverageNote: 'Full V1 static AST, source-to-sink, and configuration mapping across UT-01 through UT-09.',
    geometryMotif: 'Concentric identity rings and protected user core',
    subcategories: [
      { code: 'UT-01', name: 'Account & Identity Compromise', description: 'Weak credential storage, broken authentication, or hardcoded auth secrets enabling account takeover.', v1Implemented: true },
      { code: 'UT-02', name: 'Unauthorised Personal Data Access', description: 'Missing ownership or authorization checks allowing one user to view or modify another user’s records.', v1Implemented: true },
      { code: 'UT-03', name: 'Session & Identity Impersonation', description: 'Insecure token storage, weak JWT validation, or unprotected cookies allowing session hijacking.', v1Implemented: true },
      { code: 'UT-04', name: 'Privacy & Sensitive Data Exposure', description: 'Over-broad API responses, leaked secrets, or unprotected sensitive personal fields.', v1Implemented: true },
      { code: 'UT-05', name: 'Unauthorised User Actions', description: 'Missing CSRF defenses, privilege escalation, or client-trusted role fields enabling forced actions.', v1Implemented: true },
      { code: 'UT-06', name: 'Financial & Transaction Harm', description: 'Client-controlled prices, quantities, or unverified transaction state.', v1Implemented: true },
      { code: 'UT-07', name: 'Malicious Browser Execution', description: 'Cross-site scripting (XSS), unsafe HTML injection, or open redirects executing in a user’s browser.', v1Implemented: true },
      { code: 'UT-08', name: 'Unsafe File Interaction', description: 'Unrestricted file uploads or path traversal exposing or overwriting user files.', v1Implemented: true },
      { code: 'UT-09', name: 'User Availability & Resource Abuse', description: 'Missing upload limits or unbounded execution paths that degrade user access.', v1Implemented: true },
    ],
  },
  hacker: {
    id: 'hacker',
    name: 'Hacker Threats',
    shortName: 'Hacker',
    tier: 'primary',
    summary:
      'Exploitable attacker techniques and entry points: injection, access-control bypass, SSRF, RCE, credential abuse, and misconfiguration exploitation.',
    v1CoverageNote: 'Full V1 static AST, source-to-sink, and configuration mapping across HT-01 through HT-14.',
    geometryMotif: 'Fractured geometric monoliths and incoming attack vectors',
    subcategories: [
      { code: 'HT-01', name: 'Reconnaissance & Information Exposure', description: 'Stack traces, debug configs, or committed environment files leaking internal details.', v1Implemented: true },
      { code: 'HT-02', name: 'Authentication & Credential Attacks', description: 'Weak password hashing, plaintext credential checks, or flawed token verification.', v1Implemented: true },
      { code: 'HT-03', name: 'Access Control Exploitation', description: 'BOLA/IDOR, missing auth middleware, and mass assignment allowing unauthorized access.', v1Implemented: true },
      { code: 'HT-04', name: 'Injection Attacks', description: 'SQL injection, NoSQL operator injection, and query concatenation sinks.', v1Implemented: true },
      { code: 'HT-05', name: 'Browser & Client-Side Exploitation', description: 'DOM XSS, dangerouslySetInnerHTML, eval sinks, and open redirects.', v1Implemented: true },
      { code: 'HT-06', name: 'Server-Side Request Forgery', description: 'Untrusted URLs passed to server-side HTTP clients without host allowlisting.', v1Implemented: true },
      { code: 'HT-07', name: 'File & Path Exploitation', description: 'Directory traversal in filesystem reads/writes and unconstrained file upload sinks.', v1Implemented: true },
      { code: 'HT-08', name: 'Code Execution & Unsafe Deserialization', description: 'OS command injection, shell invocation with user data, or unsafe dynamic execution.', v1Implemented: true },
      { code: 'HT-09', name: 'API Abuse & Resource Exhaustion', description: 'Unbounded file upload buffers or missing payload size constraints.', v1Implemented: true },
      { code: 'HT-10', name: 'Business Logic & Race Condition Attacks', description: 'Client-trusted pricing, roles, or workflow invariants.', v1Implemented: true },
      { code: 'HT-11', name: 'Cryptographic & Secret Exploitation', description: 'Hardcoded keys, weak hash algorithms (MD5/SHA1), or disabled TLS checks.', v1Implemented: true },
      { code: 'HT-12', name: 'Security Misconfiguration Exploitation', description: 'Permissive CORS with credentials, insecure cookies, or missing security headers.', v1Implemented: true },
      { code: 'HT-13', name: 'Supply Chain & Software Integrity Attacks', description: 'Known vulnerable packages or suspicious package install lifecycle scripts.', v1Implemented: true },
      { code: 'HT-14', name: 'Logging, Monitoring & Exception Abuse', description: 'Raw exception details returned to clients or silent security failure handling.', v1Implemented: true },
    ],
  },
  business: {
    id: 'business',
    name: 'Business Threats',
    shortName: 'Business',
    tier: 'primary',
    summary:
      'Organisational and operational consequences: revenue fraud, data integrity manipulation, regulatory exposure, service outage, and trust erosion.',
    v1CoverageNote: 'Full V1 static mapping of technical findings to commercial impact categories BT-01 through BT-11.',
    geometryMotif: 'Interlocking precision mechanisms and transaction rings',
    subcategories: [
      { code: 'BT-01', name: 'Financial Loss & Revenue Fraud', description: 'Exploitable payment/pricing logic, exposed payment keys, or unauthorised transactions.', v1Implemented: true },
      { code: 'BT-02', name: 'Business Workflow & Commercial Abuse', description: 'Mass assignment or missing authorization bypassing intended product rules.', v1Implemented: true },
      { code: 'BT-03', name: 'Operational Disruption & Service Availability', description: 'Remote command execution, unconstrained uploads, or fatal crash vectors.', v1Implemented: true },
      { code: 'BT-04', name: 'Business Data Integrity & Record Manipulation', description: 'SQL/NoSQL injection or BOLA allowing unauthorized alteration of business records.', v1Implemented: true },
      { code: 'BT-05', name: 'Intellectual Property & Strategic Asset Theft', description: 'Path traversal, SSRF, or exposed repository/cloud credentials leaking proprietary assets.', v1Implemented: true },
      { code: 'BT-06', name: 'Customer & Commercial Confidentiality', description: 'Database breaches, excessive API exposure, or leaked tokens compromising customer data.', v1Implemented: true },
      { code: 'BT-07', name: 'Privileged Control & Governance Compromise', description: 'Privilege escalation via role tampering, weak JWT checks, or root container runtime.', v1Implemented: true },
      { code: 'BT-08', name: 'Third-Party & Ecosystem Compromise', description: 'Vulnerable third-party libraries or compromised build/install scripts.', v1Implemented: true },
      { code: 'BT-09', name: 'Legal, Regulatory & Contractual Exposure', description: 'Weak personal data protection, plaintext secrets, or credential exposure triggering compliance liability.', v1Implemented: true },
      { code: 'BT-10', name: 'Reputation & Customer Trust Damage', description: 'Client-side XSS, account takeover, or public customer data leaks.', v1Implemented: true },
      { code: 'BT-11', name: 'Business Continuity & Recovery Failure', description: 'Destructive command execution or full database compromise threatening recovery.', v1Implemented: true },
    ],
  },
  infrastructure: {
    id: 'infrastructure',
    name: 'Infrastructure Threats',
    shortName: 'Infrastructure',
    tier: 'secondary',
    summary:
      'Server, container, transport, and deployment configuration risks observable from application files.',
    v1CoverageNote:
      'Limited V1 static scope: checks Dockerfile configuration, TLS verification disables, CORS/cookie transport flags, Express security middleware, and committed environment files. Live cloud/network infrastructure is not scanned.',
    geometryMotif: 'Branching circuit lattice',
    subcategories: [
      { code: 'IT-01', name: 'Infrastructure Configuration Exposure', description: 'Committed .env files, cloud credentials, or debug settings in repository config.', v1Implemented: true },
      { code: 'IT-02', name: 'Unsafe Server Configuration Indicators', description: 'Permissive CORS, missing Helmet/security headers, or raw error exposure.', v1Implemented: true },
      { code: 'IT-03', name: 'Container Configuration Weaknesses', description: 'Dockerfile running as root user, unpinned :latest images, or embedded secrets.', v1Implemented: true },
      { code: 'IT-04', name: 'Exposed Service Configuration', description: 'Internal SSRF sinks or unencrypted outbound service URLs.', v1Implemented: true },
      { code: 'IT-05', name: 'TLS & Transport Configuration Indicators', description: 'NODE_TLS_REJECT_UNAUTHORIZED=0, rejectUnauthorized: false, or non-Secure cookies.', v1Implemented: true },
      { code: 'IT-06', name: 'Live Cloud & Network Posture', description: 'Cloud IAM, firewall rules, and live Kubernetes/VPC posture (not tested in V1 static scan).', v1Implemented: false },
    ],
  },
  data: {
    id: 'data',
    name: 'Data Threats',
    shortName: 'Data',
    tier: 'secondary',
    summary:
      'Direct risks to stored, serialized, and transmitted application data and database query integrity.',
    v1CoverageNote:
      'Limited V1 static scope: checks SQL/NoSQL injection sinks, excessive API responses, unsafe serialization, weak password hashing, and sensitive data in browser storage. Runtime database encryption and retention policies are not verified.',
    geometryMotif: 'Layered crystalline vault',
    subcategories: [
      { code: 'DT-01', name: 'Sensitive Data Exposure', description: 'Hardcoded secrets, credentials, or sensitive user attributes returned directly in responses.', v1Implemented: true },
      { code: 'DT-02', name: 'Unsafe Data Serialization', description: 'Dangerous deserialization or dynamic evaluation of serialized payloads.', v1Implemented: true },
      { code: 'DT-03', name: 'Excessive API Data Exposure', description: 'Broad SELECT * queries or serializing raw database models containing internal fields.', v1Implemented: true },
      { code: 'DT-04', name: 'Unprotected Sensitive Storage Indicators', description: 'Auth tokens written to localStorage/sessionStorage or weakly hashed passwords.', v1Implemented: true },
      { code: 'DT-05', name: 'Data Integrity Weaknesses', description: 'SQL/NoSQL injection, mass assignment, or unverified ownership allowing record tampering.', v1Implemented: true },
      { code: 'DT-06', name: 'Data-at-Rest & Retention Compliance', description: 'Database disk encryption, backups, and automated retention enforcement (not tested in V1).', v1Implemented: false },
    ],
  },
  supply_chain: {
    id: 'supply_chain',
    name: 'Supply Chain Threats',
    shortName: 'Supply Chain',
    tier: 'secondary',
    summary:
      'Third-party dependency vulnerabilities, package integrity, lockfile hygiene, and build lifecycle scripts.',
    v1CoverageNote:
      'Limited V1 static scope: queries OSV.dev for npm package advisories (when online), inspects package.json lifecycle scripts, checks lockfile presence/integrity, and flags exposed registry tokens. SBOM signing and transitive binary verification are not tested in V1.',
    geometryMotif: 'Interconnected modular assemblies',
    subcategories: [
      { code: 'SC-01', name: 'Vulnerable Packages', description: 'Direct dependencies matching known advisories in the OSV vulnerability database.', v1Implemented: true },
      { code: 'SC-02', name: 'Exposed Package Credentials', description: 'Committed .npmrc auth tokens or registry secrets.', v1Implemented: true },
      { code: 'SC-03', name: 'Unsafe Package Lifecycle Scripts', description: 'Suspicious preinstall/postinstall scripts invoking shell downloads or dynamic execution.', v1Implemented: true },
      { code: 'SC-04', name: 'Lockfile & Dependency Integrity', description: 'Missing lockfiles, wildcard version ranges (*), or unpinned external script URLs.', v1Implemented: true },
      { code: 'SC-05', name: 'Third-Party Integration Risks', description: 'Unvalidated external webhook fetches or hardcoded third-party secret keys.', v1Implemented: true },
      { code: 'SC-06', name: 'Build Provenance & Artifact Signing', description: 'SLSA provenance and cryptographic release verification (not tested in V1).', v1Implemented: false },
    ],
  },
};

export const PRIMARY_PERSPECTIVES: ThreatPerspectiveId[] = ['user', 'hacker', 'business'];
export const SECONDARY_PERSPECTIVES: ThreatPerspectiveId[] = [
  'infrastructure',
  'data',
  'supply_chain',
];
export const ALL_PERSPECTIVES: ThreatPerspectiveId[] = [
  ...PRIMARY_PERSPECTIVES,
  ...SECONDARY_PERSPECTIVES,
];
