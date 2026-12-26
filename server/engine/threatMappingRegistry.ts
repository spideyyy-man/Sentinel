import { THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type { ThreatMapping, ThreatPerspectiveId } from '../../shared/types';

export interface ThreatMappingContext {
  isFrontend?: boolean;
  isPaymentOrFinancial?: boolean;
  isAuthOrPrivilege?: boolean;
}

function tm(perspective: ThreatPerspectiveId, categoryCode: string): ThreatMapping {
  const def = THREAT_PERSPECTIVES[perspective];
  const sub = def.subcategories.find((s) => s.code === categoryCode);
  return {
    perspective,
    categoryCode,
    categoryName: sub ? sub.name : categoryCode,
  };
}

/**
 * Explicit, evidence-based rule-to-threat-perspective registry.
 * Separates:
 *  - Technical vulnerability & attack technique (Hacker)
 *  - Direct user harm (User)
 *  - Realistic organizational/business consequence (Business)
 *  - Affected asset layer (Infrastructure, Data, Supply Chain)
 *
 * Avoids over-mapping unrelated perspectives (e.g., internal DB credentials do NOT
 * map to Supply Chain or Financial Fraud unless payment credentials are involved).
 */
export function getRulePerspectives(
  ruleId: string,
  ctx: ThreatMappingContext = {},
): ThreatMapping[] {
  const isFrontend = Boolean(ctx.isFrontend);

  switch (ruleId) {
    // ── Layer 1: Secrets & Configuration ───────────────────────────────────
    case 'SEC-STRIPE-KEY':
      return [
        tm('hacker', 'HT-11'),
        tm('business', 'BT-01'),
        tm('data', 'DT-01'),
        tm('supply_chain', 'SC-05'),
        isFrontend ? tm('user', 'UT-04') : tm('infrastructure', 'IT-01'),
      ];

    case 'SEC-DB-CONN':
      return [
        tm('hacker', 'HT-11'),
        tm('infrastructure', 'IT-01'),
        tm('data', 'DT-01'),
        tm('business', 'BT-06'),
        tm('business', 'BT-04'),
      ];

    case 'SEC-JWT-LITERAL':
      return [
        tm('hacker', 'HT-02'),
        tm('hacker', 'HT-11'),
        tm('user', 'UT-01'),
        tm('user', 'UT-03'),
        tm('business', 'BT-07'),
        tm('infrastructure', 'IT-01'),
      ];

    case 'SEC-AWS-KEY':
      return [
        tm('hacker', 'HT-11'),
        tm('infrastructure', 'IT-01'),
        tm('data', 'DT-01'),
        tm('business', 'BT-05'),
        tm('business', 'BT-03'),
      ];

    case 'SEC-GITHUB-TOKEN':
      return [
        tm('hacker', 'HT-11'),
        tm('supply_chain', 'SC-02'),
        tm('business', 'BT-05'),
      ];

    case 'SEC-PRIVATE-KEY':
      return [
        tm('hacker', 'HT-11'),
        tm('infrastructure', 'IT-01'),
        tm('data', 'DT-01'),
        tm('business', 'BT-05'),
        tm('business', 'BT-07'),
      ];

    case 'CFG-COMMITTED-ENV':
      return [
        tm('hacker', 'HT-01'),
        tm('hacker', 'HT-11'),
        tm('infrastructure', 'IT-01'),
        tm('data', 'DT-01'),
        tm('business', 'BT-06'),
      ];

    case 'CFG-TLS-DISABLED':
      return [
        tm('hacker', 'HT-11'),
        tm('infrastructure', 'IT-05'),
        tm('user', 'UT-04'),
        tm('business', 'BT-06'),
      ];

    case 'CFG-DOCKER-ROOT':
      return [
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-03'),
        tm('business', 'BT-07'),
      ];

    case 'CFG-DOCKER-LATEST':
      return [
        tm('infrastructure', 'IT-03'),
        tm('supply_chain', 'SC-04'),
        tm('business', 'BT-08'),
      ];

    case 'CFG-NPM-LIFECYCLE':
      return [
        tm('hacker', 'HT-13'),
        tm('supply_chain', 'SC-03'),
        tm('business', 'BT-08'),
      ];

    // ── Layer 2 & 3: Frontend / Browser Execution ──────────────────────────
    case 'FE-DANGEROUS-HTML':
    case 'FE-EJS-UNESCAPED':
    case 'FE-DOM-XSS':
    case 'FE-POSTMESSAGE-ORIGIN':
    case 'TAINT-DOM-XSS':
    case 'TAINT-REFLECTED-XSS':
      return [
        tm('user', 'UT-07'),
        tm('user', 'UT-03'),
        tm('hacker', 'HT-05'),
        tm('business', 'BT-10'),
      ];

    case 'FE-TOKEN-STORAGE':
      return [
        tm('user', 'UT-03'),
        tm('hacker', 'HT-05'),
        tm('data', 'DT-04'),
        tm('business', 'BT-10'),
      ];

    case 'FE-OPEN-REDIRECT':
    case 'TAINT-OPEN-REDIRECT':
      return [
        tm('user', 'UT-07'),
        tm('hacker', 'HT-05'),
        tm('business', 'BT-10'),
      ];

    // ── Layer 2 & 3: Injection, Execution & Deserialization ────────────────
    case 'BE-SQL-INJECTION':
    case 'TAINT-SQL-INJECTION':
      return [
        tm('hacker', 'HT-04'),
        tm('data', 'DT-05'),
        tm('data', 'DT-01'),
        tm('user', 'UT-02'),
        tm('business', 'BT-04'),
        tm('business', 'BT-06'),
      ];

    case 'BE-NOSQL-INJECTION':
    case 'TAINT-NOSQL-INJECTION':
      return [
        tm('hacker', 'HT-04'),
        tm('hacker', 'HT-02'),
        tm('data', 'DT-05'),
        tm('user', 'UT-02'),
        tm('business', 'BT-04'),
        tm('business', 'BT-06'),
      ];

    case 'BE-CMD-INJECTION':
    case 'TAINT-CMD-INJECTION':
      return [
        tm('hacker', 'HT-08'),
        tm('infrastructure', 'IT-02'),
        tm('business', 'BT-03'),
        tm('business', 'BT-07'),
        tm('business', 'BT-11'),
      ];

    case 'FE-EVAL-EXEC':
    case 'BE-DYNAMIC-CODE-EXEC':
    case 'TAINT-DYNAMIC-CODE-EXEC':
      return isFrontend
        ? [
            tm('user', 'UT-07'),
            tm('hacker', 'HT-05'),
            tm('hacker', 'HT-08'),
            tm('business', 'BT-10'),
          ]
        : [
            tm('hacker', 'HT-08'),
            tm('infrastructure', 'IT-02'),
            tm('business', 'BT-03'),
            tm('business', 'BT-07'),
          ];

    case 'BE-UNSAFE-DESERIALIZATION':
    case 'TAINT-UNSAFE-DESERIALIZATION':
      return [
        tm('hacker', 'HT-08'),
        tm('data', 'DT-02'),
        tm('business', 'BT-03'),
        tm('business', 'BT-07'),
      ];

    // ── Layer 2 & 3: Filesystem, Network & Web Controls ────────────────────
    case 'BE-PATH-TRAVERSAL':
    case 'TAINT-PATH-TRAVERSAL':
      return [
        tm('hacker', 'HT-07'),
        tm('user', 'UT-08'),
        tm('data', 'DT-01'),
        tm('business', 'BT-05'),
      ];

    case 'BE-SSRF':
    case 'TAINT-SSRF':
      return [
        tm('hacker', 'HT-06'),
        tm('infrastructure', 'IT-04'),
        tm('business', 'BT-05'),
        tm('business', 'BT-06'),
      ];

    case 'BE-CSRF-MISSING':
    case 'BE-CSRF-STATE-CHANGING-GET':
    case 'BE-CSRF-MISCONFIGURED':
      return [
        tm('user', 'UT-05'),
        tm('hacker', 'HT-03'),
        tm('hacker', 'HT-12'),
        tm('business', 'BT-02'),
      ];

    case 'BE-SEC-HEADERS-MISSING':
    case 'BE-SEC-HEADERS-WEAK-CSP':
    case 'BE-SEC-HEADERS-HELMET-DISABLED':
    case 'BE-SEC-HEADERS-WEAK-FRAME':
      return [
        tm('user', 'UT-07'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
      ];

    // ── Layer 2: Auth, Access Control, Crypto, API Hygiene ─────────────────
    case 'BE-BOLA-IDOR':
    case 'SQL-RLS-MISSING':
    case 'SQL-DEFINER-ANON':
    case 'SQL-BUCKET-PUBLIC':
      return [
        tm('user', 'UT-02'),
        tm('hacker', 'HT-03'),
        tm('data', 'DT-05'),
        tm('business', 'BT-06'),
      ];

    case 'BE-WEAK-HASH':
      return [
        tm('user', 'UT-01'),
        tm('hacker', 'HT-02'),
        tm('hacker', 'HT-11'),
        tm('data', 'DT-04'),
        tm('business', 'BT-09'),
      ];

    case 'BE-JWT-DECODE-UNVERIFIED':
    case 'BE-JWT-ALG-NONE':
    case 'BE-JWT-NONE-ALG':
      return [
        tm('user', 'UT-01'),
        tm('user', 'UT-03'),
        tm('hacker', 'HT-02'),
        tm('business', 'BT-07'),
      ];

    case 'BE-CORS-CREDS-WILDCARD':
      return [
        tm('user', 'UT-03'),
        tm('user', 'UT-04'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
      ];

    case 'BE-INSECURE-RANDOM':
    case 'BE-PREDICTABLE-SESSION-ID':
    case 'PY-INSECURE-RANDOM':
    case 'BE-WEAK-KEY-SIZE':
    case 'BE-SHORT-SECRET':
    case 'BE-TIMING-COMPARE':
    case 'PY-WEAK-HASH':
      return [tm('user', 'UT-01'), tm('hacker', 'HT-02'), tm('hacker', 'HT-11'), tm('data', 'DT-04')];

    case 'PY-JWT-UNVERIFIED':
    case 'PY-UNSIGNED-COOKIE':
    case 'PY-COOKIE-IDENTITY':
    case 'PY-SECRET-LOGGING':
      return [tm('user', 'UT-01'), tm('user', 'UT-03'), tm('hacker', 'HT-02'), tm('business', 'BT-07')];

    case 'PY-TLS-DISABLED':
      return [tm('hacker', 'HT-12'), tm('infrastructure', 'IT-05')];

    case 'BE-PROTOTYPE-POLLUTION':
      return [tm('user', 'UT-05'), tm('hacker', 'HT-03'), tm('business', 'BT-07')];

    case 'BE-SCRIPT-JSON-INJECTION':
      return [tm('user', 'UT-03'), tm('user', 'UT-07'), tm('hacker', 'HT-12')];

    case 'CI-GHA-SCRIPT-INJECTION':
    case 'CI-GHA-PWN-REQUEST':
      return [tm('supply_chain', 'SC-02'), tm('hacker', 'HT-11'), tm('infrastructure', 'IT-01'), tm('business', 'BT-05')];

    case 'BE-INSECURE-COOKIE':
      return [
        tm('user', 'UT-03'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-05'),
      ];

    case 'BE-UNRESTRICTED-UPLOAD':
      return [
        tm('user', 'UT-08'),
        tm('user', 'UT-09'),
        tm('hacker', 'HT-07'),
        tm('hacker', 'HT-09'),
        tm('business', 'BT-03'),
      ];

    case 'BE-MASS-ASSIGNMENT':
      return [
        tm('user', 'UT-05'),
        tm('hacker', 'HT-03'),
        tm('data', 'DT-05'),
        tm('business', 'BT-02'),
      ];

    case 'BE-ERROR-EXPOSURE':
      return [
        tm('hacker', 'HT-01'),
        tm('hacker', 'HT-14'),
        tm('infrastructure', 'IT-02'),
      ];

    case 'FS-CLIENT-TRUSTED-SENSITIVE-FIELDS': {
      const mappings: ThreatMapping[] = [
        tm('hacker', 'HT-10'),
        tm('business', 'BT-02'),
      ];
      if (ctx.isPaymentOrFinancial) {
        mappings.push(tm('user', 'UT-06'), tm('business', 'BT-01'));
      }
      if (ctx.isAuthOrPrivilege) {
        mappings.push(tm('user', 'UT-05'), tm('business', 'BT-07'));
      }
      return mappings;
    }

    case 'BE-EXCESSIVE-USER-DATA':
      return [
        tm('user', 'UT-04'),
        tm('data', 'DT-03'),
        tm('business', 'BT-06'),
      ];

    // ── Layer 4: Supply Chain & Dependencies ───────────────────────────────
    case 'OSV-VULN':
      return [
        tm('supply_chain', 'SC-01'),
        tm('hacker', 'HT-13'),
        tm('business', 'BT-08'),
      ];

    case 'SC-MISSING-LOCKFILE':
      return [
        tm('supply_chain', 'SC-04'),
        tm('business', 'BT-08'),
      ];

    case 'SC-MALFORMED-LOCKFILE':
    case 'SC-UNSUPPORTED-LOCKFILE':
    case 'SC-WILDCARD-VERSION':
    case 'SC-MALFORMED-PACKAGE-JSON':
      return [tm('supply_chain', 'SC-04')];

    // ── Phase 9: Python Security Engine Rules ──────────────────────────────
    case 'PY-HARDCODED-SECRET':
      return [tm('hacker', 'HT-11'), tm('data', 'DT-01'), tm('infrastructure', 'IT-01')];
    case 'PY-CMD-INJECTION':
      return [
        tm('hacker', 'HT-06'),
        tm('hacker', 'HT-07'),
        tm('infrastructure', 'IT-03'),
        tm('business', 'BT-04'),
      ];

    case 'PY-SQL-INJECTION':
      return [
        tm('hacker', 'HT-05'),
        tm('data', 'DT-01'),
        tm('data', 'DT-02'),
        tm('user', 'UT-04'),
        tm('business', 'BT-05'),
      ];

    case 'PY-NOSQL-INJECTION':
      return [
        tm('hacker', 'HT-05'),
        tm('data', 'DT-01'),
        tm('data', 'DT-02'),
        tm('user', 'UT-04'),
      ];

    case 'PY-SSRF':
      return [
        tm('hacker', 'HT-08'),
        tm('infrastructure', 'IT-02'),
        tm('infrastructure', 'IT-04'),
        tm('data', 'DT-01'),
      ];

    case 'PY-PATH-TRAVERSAL':
      return [
        tm('hacker', 'HT-09'),
        tm('data', 'DT-01'),
        tm('infrastructure', 'IT-03'),
      ];

    case 'PY-UNSAFE-DESER':
    case 'PY-CODE-EXEC':
      return [
        tm('hacker', 'HT-07'),
        tm('hacker', 'HT-06'),
        tm('infrastructure', 'IT-03'),
        tm('business', 'BT-04'),
      ];

    case 'PY-SSTI':
      return [
        tm('hacker', 'HT-07'),
        tm('hacker', 'HT-06'),
        tm('user', 'UT-07'),
        tm('infrastructure', 'IT-03'),
      ];

    case 'PY-XSS':
    case 'PY-TEMPLATE-XSS':
      return [
        tm('user', 'UT-03'),
        tm('user', 'UT-07'),
        tm('hacker', 'HT-04'),
      ];

    case 'PY-XXE':
      return [
        tm('hacker', 'HT-09'),
        tm('data', 'DT-01'),
        tm('infrastructure', 'IT-02'),
        tm('infrastructure', 'IT-04'),
        tm('business', 'BT-05'),
      ];

    case 'PY-OPEN-REDIRECT':
      return [
        tm('user', 'UT-07'),
        tm('user', 'UT-09'),
        tm('hacker', 'HT-04'),
      ];

    case 'PY-FILE-UPLOAD':
      return [
        tm('user', 'UT-08'),
        tm('user', 'UT-09'),
        tm('hacker', 'HT-07'),
        tm('hacker', 'HT-09'),
        tm('business', 'BT-03'),
      ];

    case 'PY-INSECURE-CONFIG':
      return [
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
        tm('infrastructure', 'IT-05'),
      ];

    case 'PY-BROKEN-ACCESS':
    case 'PY-PASSWORD-IGNORED':
    case 'PY-RESET-WITHOUT-PROOF':
    case 'PY-SHARED-LOGIN':
    case 'PY-MASS-ASSIGNMENT':
    case 'PY-IDOR-BOLA':
      return [
        tm('user', 'UT-02'),
        tm('hacker', 'HT-03'),
        tm('data', 'DT-05'),
        tm('business', 'BT-06'),
      ];

    // ── Phase 11: Contextual Security Configuration Rules ──────────────────
    case 'CFG-CTX-DEBUG':
      return [
        tm('hacker', 'HT-01'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
      ];

    case 'CFG-CTX-SECRET':
      return [
        tm('hacker', 'HT-11'),
        tm('data', 'DT-04'),
        tm('infrastructure', 'IT-01'),
        tm('business', 'BT-07'),
      ];

    case 'CFG-CTX-CORS':
      return [
        tm('user', 'UT-03'),
        tm('user', 'UT-04'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
      ];

    case 'CFG-CTX-COOKIE':
      return [
        tm('user', 'UT-03'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-05'),
      ];

    case 'CFG-CTX-HEADERS':
      return [
        tm('user', 'UT-07'),
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
      ];

    case 'CFG-CTX-HOSTS':
    case 'CFG-CTX-PROXY':
    case 'CFG-CTX-HTTPS':
    case 'CFG-CTX-MIDDLEWARE':
      return [
        tm('hacker', 'HT-12'),
        tm('infrastructure', 'IT-02'),
        tm('infrastructure', 'IT-05'),
      ];

    case 'CFG-CTX-CSRF':
      return [
        tm('user', 'UT-05'),
        tm('hacker', 'HT-03'),
        tm('hacker', 'HT-12'),
      ];

    default:
      return [tm('hacker', 'HT-12')];
  }
}
