import type { BenchmarkRepoSpec } from '../types';

/**
 * Curated official intentionally-vulnerable benchmark corpus.
 * Support levels are strictly honest: Sentinel V1 performs AST & interprocedural taint
 * analysis for JavaScript/TypeScript/Node.js/React/Express + config/secret/npm-dependency checks.
 * Java, PHP, Go, and Python codebases are explicitly classified as unsupported or partial so they
 * are never misrepresented as false negatives.
 */
export const BENCHMARK_CATALOG: BenchmarkRepoSpec[] = [
  {
    id: 'owasp-nodegoat',
    owner: 'OWASP',
    repo: 'NodeGoat',
    url: 'https://github.com/OWASP/NodeGoat',
    name: 'OWASP NodeGoat',
    primaryPurpose: 'Node.js / Express / MongoDB OWASP Top 10 deliberately vulnerable application',
    primaryLanguages: ['JavaScript', 'Node.js', 'Express', 'MongoDB'],
    sentinelSupport: 'full',
    supportNotes:
      'Primary Sentinel target stack (Node.js, Express, MongoDB/Mongoose, cookies/sessions, eval, SSRF, redirects, XSS).',
    downloadInQuickProfile: true,
    downloadInFullProfile: true,
  },
  {
    id: 'owasp-juice-shop',
    owner: 'juice-shop',
    repo: 'juice-shop',
    url: 'https://github.com/juice-shop/juice-shop',
    name: 'OWASP Juice Shop',
    primaryPurpose: 'Modern TypeScript/JavaScript/Express/Angular application with 100+ deliberate vulnerabilities',
    primaryLanguages: ['TypeScript', 'JavaScript', 'Express', 'Sequelize/SQLite', 'Angular'],
    sentinelSupport: 'full',
    supportNotes:
      'Primary JS/TS benchmark. Contains many static-detectable flaws (SQLi, NoSQLi, XXE, eval/code exec, JWT, weak hashing, secrets, path traversal) alongside runtime-only, business-logic, and Angular-template-specific challenges.',
    downloadInQuickProfile: true,
    downloadInFullProfile: true,
    maxArchiveBytesOverride: 45 * 1024 * 1024,
  },
  {
    id: 'dvwa',
    owner: 'digininja',
    repo: 'DVWA',
    url: 'https://github.com/digininja/DVWA',
    name: 'Damn Vulnerable Web Application (DVWA)',
    primaryPurpose: 'Deliberately vulnerable PHP/MySQL web application with minor client-side JS',
    primaryLanguages: ['PHP', 'HTML', 'JavaScript', 'SQL'],
    sentinelSupport: 'unsupported',
    supportNotes:
      'Core DVWA vulnerability lessons are implemented in PHP, which Sentinel V1 does not statically parse for AST/taint analysis. Only generic config/secret checks and minimal client-side JS apply.',
    downloadInQuickProfile: true,
    downloadInFullProfile: true,
  },
  {
    id: 'owasp-crapi',
    owner: 'OWASP',
    repo: 'crAPI',
    url: 'https://github.com/OWASP/crAPI',
    name: 'OWASP crAPI',
    primaryPurpose: 'Completely Ridiculous API — OWASP API Security Top 10 multi-language microservice suite',
    primaryLanguages: ['Java', 'Go', 'Python', 'JavaScript', 'React'],
    sentinelSupport: 'partial',
    supportNotes:
      'Multi-language microservices: backend API flaws live in Java (identity), Go (community), and Python (workshop) which are unsupported by Sentinel V1 AST; React frontend JS, Dockerfiles, and config/secret files are evaluated.',
    downloadInQuickProfile: false,
    downloadInFullProfile: true,
  },
  {
    id: 'owasp-webgoat',
    owner: 'WebGoat',
    repo: 'WebGoat',
    url: 'https://github.com/WebGoat/WebGoat',
    name: 'OWASP WebGoat',
    primaryPurpose: 'Deliberately insecure Java Spring Boot educational web application',
    primaryLanguages: ['Java', 'HTML', 'JavaScript'],
    sentinelSupport: 'unsupported',
    supportNotes:
      'Primary vulnerability lessons are implemented in Java (Spring Boot), which is unsupported by Sentinel V1 AST/taint engines.',
    downloadInQuickProfile: false,
    downloadInFullProfile: true,
    maxArchiveBytesOverride: 45 * 1024 * 1024,
  },
  {
    id: 'owasp-benchmark-java',
    owner: 'OWASP-Benchmark',
    repo: 'BenchmarkJava',
    url: 'https://github.com/OWASP-Benchmark/BenchmarkJava',
    name: 'OWASP Benchmark Java',
    primaryPurpose: '2,740 labeled Java test cases with CSV expected results for Java SAST accuracy scoring',
    primaryLanguages: ['Java'],
    sentinelSupport: 'unsupported',
    supportNotes:
      '100% Java servlet test suite. Sentinel V1 does not analyze Java bytecode or Java AST. Explicitly excluded from Sentinel FN counts.',
    downloadInQuickProfile: false,
    downloadInFullProfile: true,
    maxArchiveBytesOverride: 45 * 1024 * 1024,
  },
];

export function findBenchmarkSpec(ownerSlashRepo: string): BenchmarkRepoSpec | undefined {
  const norm = ownerSlashRepo.trim().toLowerCase();
  return BENCHMARK_CATALOG.find(
    (b) => `${b.owner}/${b.repo}`.toLowerCase() === norm || b.id.toLowerCase() === norm,
  );
}
