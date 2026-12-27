/**
 * Phase 9 — Python Cross-File Authentication & IDOR/BOLA Analyzer.
 *
 * Traces the end-to-end authorization pipeline across Flask, Django (including DRF),
 * and FastAPI applications:
 *   Route -> Identity/Auth -> Resource Identifier -> Ownership / Tenant / Role Check
 *         -> DB / File / Repository Access -> Protected Operation
 *
 * Explicitly distinguishes:
 *  - Authenticated vs unauthenticated endpoints.
 *  - Object-level ownership scoping (`owner_id == user.id`, `filter(id=pk, user=request.user)`).
 *  - Tenant-level scoping (`tenant_id == user.tenant_id`, `org_id == current_user.org_id`).
 *  - Privileged admin/staff role enforcement vs non-privileged horizontal role checks.
 *  - Public catalog/content routes with `:id` parameters (non-FP).
 *  - Unresolved custom authorization decorators/dependencies (reported conservatively as `Needs Review`).
 */

import type { Confidence, Severity, TaintStep, VerificationStatus } from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import type { RawDetection } from '../layer1ConfigSecrets';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  extractConstString,
  getDottedName,
  getKeywordArg,
  getPySnippet,
  walkPyAst,
  type PyAssign,
  type PyAstNode,
  type PyCall,
  type PyCompare,
  type PyDict,
  type PyListOrTuple,
} from './pythonAstParser';
import { hasOneAccount, narrowedParams, PERSONAL } from './pythonAccessModel';
import {
  resolvePythonCallable,
  type PyFunctionSymbol,
  type PyRouteRecord,
  type PythonProjectGraph,
} from './pythonModuleGraph';

export interface PythonAuthAnalysisResult {
  detections: RawDetection[];
  routesAnalyzed: number;
  protectedResourceRelationships: number;
  unresolvedAuthHelpers: number;
  findingsSuppressedByOwnershipCheck: number;
  authDurationMs: number;
}

const PRIVATE_RESOURCE_RE =
  /(?:invoice|order|account|document|doc|report|payment|billing|patient|medical|record|secret|profile|user|ticket|message|note|project|workspace|tenant|org|organization|file|download|receipt|statement|wallet|transaction|subscription|contract|payroll|employee|customer|cart|checkout|shipment)/i;

const PUBLIC_RESOURCE_RE =
  /(?:product|item|catalog|catalogue|post|article|blog|news|public|docs|documentation|health|healthz|ready|status|category|categories|tag|tags|search|page|faq|asset|static|ping|version|metrics|feed|sitemap|listing|course|lesson|movie|book|song|recipe)/i;

const OWNERSHIP_FIELD_RE =
  /(?:owner|owner_id|user|user_id|created_by|created_by_id|author|author_id|account_id|customer_id|member_id|assignee_id|tenant|tenant_id|org|org_id|organization_id|company_id|workspace_id)/i;

const IDENTITY_EXPR_RE =
  /(?:current_user|request\.user|req\.user|g\.user|g\.current_user|session\[|session\.get|auth_user|logged_in_user|caller|actor|principal|user\.id|user\.pk|user\.tenant_id|user\.org_id|user_id|tenant_id|org_id)/i;

const PRIVILEGED_ROLE_RE =
  /(?:is_admin|is_staff|is_superuser|is_superadmin|admin_required|permission_required|staff_member_required|require_admin|superuser_required|IsAdminUser|has_perm|has_object_permission|(?:current_user|request\.user|\bg\.user)\.admin$)/i;

const PRIVILEGED_ROLE_STRING_RE = /^(?:admin|administrator|superadmin|superuser|staff|root|owner|system_admin)$/i;

interface ResourceAccessHit {
  file: string;
  line: number;
  callee: string;
  snippet: string;
  isScopedByOwnerOrTenant: boolean;
  isWriteOrDelete: boolean;
  steps: TaintStep[];
}

interface AuthInspection {
  hasAuth: boolean;
  hasPrivilegedAdminRole: boolean;
  hasOwnershipOrTenantCheck: boolean;
  hasUnresolvedHelper: boolean;
  unresolvedHelperNames: string[];
  accessHits: ResourceAccessHit[];
}

const ownText = (graph: PythonProjectGraph, fn: PyFunctionSymbol) => (graph.modules.get(fn.file)?.parsed.lines ?? []).slice(fn.line - 1, fn.endLine).join('\n');

/** Answering that there is no such record says nothing about who may see it. */
const NOT_A_REFUSAL = /\braise\s+(?:\w+\.)*(?:\w*NotFound\w*|Http404|\w*BadRequest\w*|\w*InvalidRequest\w*|\w*DoesNotExist|ValueError|KeyError|TypeError)\b|\babort\s*\(\s*4(?:00|04|10|22)\b|\braise\s+HTTPException\(\s*(?:status_code\s*=\s*)?(?:status\.HTTP_)?4(?:00|04|10|22)/g;

/** The handler, or a helper it calls, turns somebody away; without that `session.get("user")` only personalises the page. */
function refuses(graph: PythonProjectGraph, fn: PyFunctionSymbol): boolean {
  const own = ownText(graph, fn).replace(NOT_A_REFUSAL, '');
  if (/\babort\s*\(|\bredirect\s*\(|\b40[13]\b|\braise\b|unauthori[sz]ed|forbidden|return[^\n]*(?:error|denied|log ?in)/i.test(own)) return true;
  let found = false;
  walkPyAst(fn.node, (n) => {
    if (found || n._type !== 'Call') return;
    const helper = resolvePythonCallable(graph, fn.file, getDottedName((n as PyCall).func) || '', fn.className).fn;
    if (helper) walkPyAst(helper.node, (m) => {
      if ((m._type === 'Raise' || m._type === 'Call') && new RegExp(NOT_A_REFUSAL.source).test((graph.modules.get(helper.file)?.parsed.lines[(m.lineno || 1) - 1] ?? ''))) return;
      if (m._type === 'Raise' || (m._type === 'Call' && /(?:^|\.)abort$/.test(getDottedName((m as PyCall).func) || ''))) found = true;
    });
  });
  return found;
}

export function runPythonAuthAnalysis(graph: PythonProjectGraph): PythonAuthAnalysisResult {
  const start = Date.now();
  const detections: RawDetection[] = [];
  let routesAnalyzed = 0;
  let protectedResourceRelationships = 0;
  let unresolvedAuthHelpers = 0;
  let findingsSuppressedByOwnershipCheck = 0;

  const oneAccount = hasOneAccount(graph);
  const reported = new Set<string>();
  for (const route of graph.routes) {
    if (!route.handlerFunction) continue;
    routesAnalyzed++;
    // Neither another service nor the only account has a neighbour whose records it could reach.
    if (route.serviceOnly || oneAccount || staffManaged(graph, route)) continue;

    // Only inspect routes that access a specific resource identifier via path param or query/body ID
    const resourceParam = findResourceIdentifierParam(route);
    if (!resourceParam) continue;

    const pathLower = route.path.toLowerCase();
    // `"owner_id": company.owner_id` in the answer: the record is somebody's.
    const isPrivatePath = PRIVATE_RESOURCE_RE.test(pathLower) || PRIVATE_RESOURCE_RE.test(route.handlerName) ||
      (!PUBLIC_RESOURCE_RE.test(pathLower) && /['"]owner_?id['"]\s*:/i.test(ownText(graph, route.handlerFunction)));
    const isPublicPath = PUBLIC_RESOURCE_RE.test(pathLower) && !isPrivatePath;

    const inspection = inspectRouteAuthorization(graph, route, resourceParam);
    if (inspection.hasAuth && !route.authMarkers.length && !route.dependencyCallables.length && !inspection.hasPrivilegedAdminRole && !refuses(graph, route.handlerFunction)) {
      inspection.hasAuth = false;
    }

    if (inspection.hasUnresolvedHelper) {
      unresolvedAuthHelpers++;
    }

    // Public catalog/article route with no authentication and not a private resource -> skip (anti-FP)
    if (isPublicPath && !inspection.hasAuth) {
      continue;
    }
    // Reading a post or a product by id is what the page is for, signed in or not, unless it changes it or shows something private.
    if (isPublicPath && !inspection.accessHits.some((h) => h.isWriteOrDelete) && !route.methods.some((m) => /^(?:PUT|PATCH|DELETE)$/.test(m)) && !/\.delete\(|\.save\(|\bDELETE\s+FROM|\bUPDATE\s|secret|private|passw/i.test(ownText(graph, route.handlerFunction))) {
      continue;
    }

    if (inspection.accessHits.length === 0) {
      continue;
    }

    protectedResourceRelationships++;

    // Safe if privileged admin role OR ownership/tenant scoping in query OR explicit ownership check
    const allHitsScoped = inspection.accessHits.every((h) => h.isScopedByOwnerOrTenant);
    if (inspection.hasPrivilegedAdminRole || inspection.hasOwnershipOrTenantCheck || allHitsScoped) {
      findingsSuppressedByOwnershipCheck++;
      continue;
    }

    // If route is neither authenticated nor targeting a recognized private resource, do not speculate
    if (!inspection.hasAuth && !isPrivatePath) {
      continue;
    }

    const primaryHit = inspection.accessHits[0];
    const handlerFn = route.handlerFunction;
    const handlerMod = graph.modules.get(handlerFn.file);
    const hitMod = graph.modules.get(primaryHit.file);
    if (!handlerMod || !hitMod) continue;
    // An app's own urls.py and the project's `include()` name the same view twice.
    const once = `${handlerFn.file}:${handlerFn.line}:${primaryHit.file}:${primaryHit.line}`;
    if (reported.has(once)) continue;
    reported.add(once);

    const isCrossFile = primaryHit.file !== handlerFn.file;
    const isMutating = primaryHit.isWriteOrDelete || route.methods.some((m) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(m));

    let severity: Severity = isMutating ? 'Critical' : 'High';
    let confidence: Confidence = 'High';
    let verificationStatus: VerificationStatus = inspection.hasAuth ? 'Confirmed' : 'Strong Evidence';
    let rationale = '';

    if (inspection.hasUnresolvedHelper) {
      severity = 'Medium';
      confidence = 'Low';
      verificationStatus = 'Needs Review';
      rationale = `Route \`${route.methods.join('|')} ${route.path}\` accesses resource via \`${primaryHit.callee}\` (${primaryHit.file}:${primaryHit.line}) without an observable ownership/tenant check, but custom authorization helper(s) (${inspection.unresolvedHelperNames.join(', ')}) could not be statically resolved.`;
    } else if (inspection.hasAuth) {
      rationale = `Authenticated ${route.framework} route \`${route.methods.join('|')} ${route.path}\` resolves resource identifier \`${resourceParam}\` via \`${primaryHit.callee}\` at ${primaryHit.file}:${primaryHit.line}${isCrossFile ? ' (cross-file repository/service call)' : ''} without verifying object ownership, tenant scoping, or admin privileges.`;
    } else {
      severity = isMutating ? 'Critical' : 'High';
      confidence = 'Medium';
      verificationStatus = 'Strong Evidence';
      rationale = `${route.framework} route \`${route.methods.join('|')} ${route.path}\` exposes private resource lookup \`${primaryHit.callee}\` at ${primaryHit.file}:${primaryHit.line} with no detected authentication guard or object-level ownership check.`;
    }

    const taintPath: TaintStep[] = [
      {
        role: 'source',
        label: `${route.framework} route \`${route.methods.join('|')} ${route.path}\` identifier \`${resourceParam}\``,
        file: handlerFn.file,
        line: handlerFn.line,
        snippet: getPySnippet(handlerMod.parsed.lines, handlerFn.line),
      },
      ...primaryHit.steps,
      {
        role: 'sink',
        label: `Unscoped resource access \`${primaryHit.callee}\``,
        file: primaryHit.file,
        line: primaryHit.line,
        snippet: primaryHit.snippet,
      },
    ];

    const additionalEvidence = [];
    if (isCrossFile || primaryHit.line > handlerFn.line + 3) {
      const hitFileObj = {
        path: primaryHit.file,
        content: hitMod.parsed.content,
        size: Buffer.byteLength(hitMod.parsed.content, 'utf8'),
      };
      additionalEvidence.push(
        buildCodeEvidence(hitFileObj, primaryHit.line, 'Python Cross-File Authorization Analyzer', {
          note: `Unscoped resource lookup/mutation in ${primaryHit.callee}`,
        }),
      );
    }

    const handlerFileObj = {
      path: handlerFn.file,
      content: handlerMod.parsed.content,
      size: Buffer.byteLength(handlerMod.parsed.content, 'utf8'),
    };

    detections.push({
      ruleId: 'PY-IDOR-BOLA',
      reaches: [handlerFn, ...inspection.accessHits.map((h) => graph.modules.get(h.file)?.allFunctions.find((f) => h.line >= f.line && h.line <= f.endLine))].map((f) => (f ? ownText(graph, f) : '')).join('\n'),
      vulnFamily: 'idor-bola',
      sinkKey: `py-idor:${route.path}:${handlerFn.qualifiedName}:${primaryHit.file}:${primaryHit.line}`,
      title: `Broken Object-Level Authorization (IDOR) in ${route.framework} route ${route.path}`,
      description: `Endpoint \`${route.methods.join('|')} ${route.path}\` retrieves or modifies a protected resource using client-supplied identifier \`${resourceParam}\` without verifying that the authenticated principal owns the resource or belongs to its tenant.`,
      vulnerabilityCategory: 'Broken Object Level Authorization (IDOR / BOLA)',
      cweId: 'CWE-639',
      owaspCategory: 'A01:2021 - Broken Access Control',
      severity,
      confidence,
      verificationStatus,
      verificationRationale: rationale,
      engine: 'Python Cross-File Authorization Analyzer',
      file: handlerFn.file,
      line: handlerFn.line,
      evidence: buildCodeEvidence(handlerFileObj, handlerFn.line, 'Python Cross-File Authorization Analyzer', {
        note: `Route handler lacking object-level authorization (${route.methods.join('|')} ${route.path})`,
      }),
      additionalEvidence,
      perspectives: getRulePerspectives('PY-IDOR-BOLA'),
      userFriendlyExplanation: `An authenticated user can change the \`${resourceParam}\` identifier in requests to \`${route.path}\` to view or modify another user's private records.`,
      technicalExplanation: rationale,
      attackScenario: `User A authenticates normally and requests \`${route.path}\` with User B's \`${resourceParam}\`. Because \`${primaryHit.callee}\` queries solely by resource ID and neither the route nor downstream service validates ownership or tenant membership, User B's record is returned or modified.`,
      potentialImpact: 'Horizontal or cross-tenant privilege escalation, unauthorized exposure of customer/invoice/account data, or unauthorized record modification.',
      recommendedRemediation:
        'Scope database lookups directly to the authenticated principal (e.g., `filter(id=resource_id, owner_id=current_user.id)` or `tenant_id=current_user.tenant_id`) and/or explicitly assert ownership before returning or mutating the record.',
      remediationExample: {
        beforeLabel: 'Owner-scoped query & authorization check',
        afterCode: `record = get_object_or_404(Invoice, id=invoice_id, owner_id=current_user.id)`,
      },
      verificationMethod: 'Python 3 AST cross-file route-to-repository authorization analysis',
      references: [
        { standard: 'CWE', id: 'CWE-639', label: 'CWE-639: Authorization Bypass Through User-Controlled Key' },
        { standard: 'OWASP', id: 'API1:2023', label: 'OWASP API1:2023 - Broken Object Level Authorization' },
      ],
      affectedComponents: [handlerFn.file, ...(isCrossFile ? [primaryHit.file] : [])],
      taintPath,
      language: 'python',
      framework: route.framework,
    });
  }

  return {
    detections,
    routesAnalyzed,
    protectedResourceRelationships,
    unresolvedAuthHelpers,
    findingsSuppressedByOwnershipCheck,
    authDurationMs: Date.now() - start,
  };
}

function findResourceIdentifierParam(route: PyRouteRecord): string | null {
  // `/setup/<token>`: whoever holds the secret link is the one it was made for.
  if (/(?:^|_)(?:token|secret|signature)$/i.test(route.pathParams[0] ?? '')) return null;
  if (route.pathParams.length > 0) {
    return route.pathParams[0];
  }
  const fn = route.handlerFunction;
  if (!fn) return null;
  for (const p of fn.params) {
    if (/(?:^|_)(?:id|pk|uuid|invoice_id|order_id|account_id|doc_id|document_id|report_id|user_id|file_id|record_id)$/i.test(p)) {
      return p;
    }
  }
  return null;
}

function inspectRouteAuthorization(
  graph: PythonProjectGraph,
  route: PyRouteRecord,
  resourceParam: string,
): AuthInspection {
  const fn = route.handlerFunction!;
  const result: AuthInspection = {
    hasAuth: route.authMarkers.length > 0,
    hasPrivilegedAdminRole: false,
    hasOwnershipOrTenantCheck: false,
    hasUnresolvedHelper: route.hasUnresolvedAuthHelper,
    unresolvedHelperNames: [...route.unresolvedAuthHelperNames],
    accessHits: [],
  };

  // 1. Check route auth markers (decorators & Django CBV mixins / permission_classes)
  for (const marker of route.authMarkers) {
    if (PRIVILEGED_ROLE_RE.test(marker)) {
      result.hasPrivilegedAdminRole = true;
      result.hasAuth = true;
    }
    if (/(?:owner|ownership|tenant|object_perm)/i.test(marker)) {
      result.hasOwnershipOrTenantCheck = true;
      result.hasAuth = true;
    }
  }

  // A decorator of the project's own that can refuse the request counts for what it checks, whatever it is called.
  for (const dec of fn.decorators) {
    const target = resolvePythonCallable(graph, fn.file, dec.rawName).fn;
    if (target) creditRefusingHelper(graph, target, result);
  }

  // 2. Inspect FastAPI Depends() / Security() callables cross-file
  for (const dep of route.dependencyCallables) {
    const depLower = dep.name.toLowerCase();
    if (/(?:user|auth|token|jwt|session|security|oauth|bearer|login|principal)/i.test(depLower)) {
      result.hasAuth = true;
    }
    // `Depends(require_permission("contract:manage"))`: somebody was given that right over all of them.
    if (PRIVILEGED_ROLE_RE.test(dep.name) || /(?:require|request|check|has)_?\w*permission|rbac|super_?user/i.test(dep.name)) {
      result.hasPrivilegedAdminRole = true;
      result.hasAuth = true;
    }
    // `Depends(require_team_access)` looks at the record named in the path.
    if (/(?:owner|ownership|tenant|(?:require|check|verify|ensure)_(?!api|admin|user|login)\w+_(?:access|membership)$|authorize_invoice|authorize_resource|check_owner)/i.test(depLower)) {
      result.hasOwnershipOrTenantCheck = true;
      result.hasAuth = true;
    }
    const resolved = resolvePythonCallable(graph, dep.file, dep.name);
    if (resolved.fn) {
      inspectHelperForAuthAndRole(graph, resolved.fn, result, new Set([resolved.fn.id]), 0);
    } else if (/(?:authorize|check_access|verify_perm|policy|guard|permission)/i.test(depLower)) {
      result.hasUnresolvedHelper = true;
      if (!result.unresolvedHelperNames.includes(dep.name)) {
        result.unresolvedHelperNames.push(dep.name);
      }
    }
  }

  if (tellsHelperWhoAsks(graph, route, resourceParam)) result.hasOwnershipOrTenantCheck = true;

  // 3. Walk handler body (and cross-file helpers/services) for auth checks, ownership checks, and resource lookups
  inspectFunctionForResourceAndAuth(
    graph,
    fn,
    new Set([resourceParam]),
    result,
    new Set([fn.id]),
    [],
    0,
  );

  return result;
}

const STAFF_DEPENDENCY = /admin|staff|super_?user|permission|rbac/i;

/** Boards, devices, maps that only staff create and change are shown to every account; reading one takes nothing from a neighbour. */
function staffManaged(graph: PythonProjectGraph, route: PyRouteRecord): boolean {
  if (route.methods.some((m) => m !== 'GET') || PERSONAL.test(route.path.replace(/\{[^}]*\}|<[^>]*>/g, ''))) return false;
  const root = /^(.*?\/[\w-]+)\/[{<]/.exec(route.path)?.[1];
  if (!root) return false;
  const changes = graph.routes.filter((r) => r.methods.some((m) => m !== 'GET') && (r.path === root || r.path.startsWith(`${root}/`)));
  return changes.length > 1 && changes.every((r) => [...r.authMarkers, ...r.dependencyCallables.map((d) => d.name)].some((name) => STAFF_DEPENDENCY.test(name)));
}

const CALLER_EXPR = /^(?:flask_login\.)?current_user\b|^(?:self\.)?request\.user\b|^g\.(?!(?:db|conn\w*|cursor|session|lang\w*|locale|config|request_id)\b)\w+/;
/** Calls that keep a note of who did it, or make something new, decide nothing about the record. */
const KEEPS_A_NOTE = /log|audit|track|notif|event|record|emit|send|publish|create|add|insert|print|render|respon|jsonify|dict|str|int|format/i;

/** `load_owned(session_id, actor)`, `votes.get(user_id=user.id, revision=review["id"])`: the lookup is told both which record and for whom. */
function tellsHelperWhoAsks(graph: PythonProjectGraph, route: PyRouteRecord, resourceParam: string): boolean {
  const fn = route.handlerFunction!;
  const callers = new Set(route.callerParams ?? []);
  if (route.authMarkers.length) for (const p of fn.params) if (/^(?:current_)?user$/.test(p)) callers.add(p);
  const narrowed = narrowedParams(graph, fn);
  for (const p of narrowed) callers.add(p);
  const wanted = new Set([resourceParam]);
  const mentions = (node: PyAstNode | null | undefined, names: Set<string>, caller = false): boolean => {
    let hit = nodeReferencesAnyVar(node, names);
    if (!hit && caller) walkPyAst(node, (n) => {
      if ((n._type === 'Attribute' || n._type === 'Name') && CALLER_EXPR.test(getDottedName(n) || '')) hit = true;
      // `_actor(request)`
      const call = n._type === 'Call' ? (n as PyCall) : null;
      const target = call?.args.some((a) => getDottedName(a) === 'request') ? resolvePythonCallable(graph, fn.file, getDottedName(call.func) || '').fn : undefined;
      if (target && /\brequest\.user\b/.test(ownText(graph, target))) hit = true;
    });
    return hit;
  };
  // What is derived from the caller or fetched by the id stands for it further down.
  for (let pass = 0; pass < 2; pass++) walkPyAst(fn.node, (n) => {
    if (n._type !== 'Assign') return;
    const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
    for (const names of [callers, wanted]) {
      if (!mentions(a.value, names, names === callers)) continue;
      for (const t of a.targets) walkPyAst(t, (x) => { if (x._type === 'Name') names.add((x as unknown as { id: string }).id); });
    }
  });
  let told = false;
  for (const stmt of fn.node.body) walkPyAst(stmt, (n) => {
    if (told || n._type !== 'Call') return;
    const call = n as PyCall;
    const name = (getDottedName(call.func) || '').split('.').pop() || '';
    if (!name || KEEPS_A_NOTE.test(name)) return;
    const values = [...(call.args || []), ...(call.keywords || []).map((k) => k.value)];
    // `rows.get(letter_id)` on rows that are the caller's already.
    if (narrowed.includes((getDottedName(call.func) || '').split('.')[0])) values.unshift((call.func as unknown as { value: PyAstNode }).value);
    // Two different arguments: `f(record)` alone names no caller even when the record was fetched with one.
    if (values.some((v, i) => mentions(v, callers, true) && values.some((w, j) => i !== j && mentions(w, wanted)))) told = true;
  });
  return told;
}

/** `helper(row)` that compares the owner or role and aborts is an authorization check. */
function creditRefusingHelper(graph: PythonProjectGraph, fn: PyFunctionSymbol, acc: AuthInspection): void {
  let refuses = false;
  walkPyAst(fn.node, (n) => {
    if (n._type === 'Raise' || (n._type === 'Call' && /(?:^|\.)abort$/.test(getDottedName((n as PyCall).func) || ''))) refuses = true;
  });
  if (!refuses) return;
  walkPyAst(fn.node, (n) => {
    if (n._type !== 'Compare' && n._type !== 'If') return;
    const test = (n._type === 'If' ? (n as unknown as { test: PyAstNode }).test : n) as PyCompare;
    if (test._type === 'Compare' && compareEnforcesOwnership(test)) acc.hasOwnershipOrTenantCheck = true;
    if (/(?:is_admin|is_staff|is_superuser|"attr":"admin")/.test(JSON.stringify(test))) acc.hasPrivilegedAdminRole = true;
  });
}

function inspectHelperForAuthAndRole(
  graph: PythonProjectGraph,
  fn: PyFunctionSymbol,
  acc: AuthInspection,
  visited: Set<string>,
  depth: number,
): void {
  if (depth > 3) return;
  walkPyAst(fn.node, (n) => {
    if (n._type === 'Attribute') {
      const d = getDottedName(n) || '';
      if (PRIVILEGED_ROLE_RE.test(d)) acc.hasPrivilegedAdminRole = true;
      if (IDENTITY_EXPR_RE.test(d)) acc.hasAuth = true;
    } else if (n._type === 'Compare') {
      const cmp = n as PyCompare;
      if (compareEnforcesPrivilegedRole(cmp)) acc.hasPrivilegedAdminRole = true;
      if (compareEnforcesOwnership(cmp)) acc.hasOwnershipOrTenantCheck = true;
    } else if (n._type === 'Call') {
      const d = getDottedName((n as PyCall).func) || '';
      if (d) {
        const target = resolvePythonCallable(graph, fn.file, d, fn.className);
        if (target.fn && !visited.has(target.fn.id)) {
          visited.add(target.fn.id);
          inspectHelperForAuthAndRole(graph, target.fn, acc, visited, depth + 1);
        }
      }
    }
  });
}

function inspectFunctionForResourceAndAuth(
  graph: PythonProjectGraph,
  fn: PyFunctionSymbol,
  idVars: Set<string>,
  acc: AuthInspection,
  visited: Set<string>,
  steps: TaintStep[],
  depth: number,
): void {
  if (depth > 4) return;
  const mod = graph.modules.get(fn.file);
  if (!mod) return;

  walkPyAst(fn.node, (node) => {
    // Detect inline authentication references (`current_user`, `request.user`, `session['user_id']`, `g.user`)
    if (node._type === 'Attribute' || node._type === 'Name') {
      const d = getDottedName(node) || '';
      if (/^(?:current_user|request\.user|g\.user|session)$/.test(d)) {
        acc.hasAuth = true;
      }
      if (PRIVILEGED_ROLE_RE.test(d)) {
        acc.hasPrivilegedAdminRole = true;
        acc.hasAuth = true;
      }
    }

    // Detect explicit ownership / tenant / admin role comparisons
    if (node._type === 'Compare') {
      const cmp = node as PyCompare;
      if (compareEnforcesPrivilegedRole(cmp)) {
        acc.hasPrivilegedAdminRole = true;
        acc.hasAuth = true;
      }
      if (compareEnforcesOwnership(cmp)) {
        acc.hasOwnershipOrTenantCheck = true;
      }
    }

    // Detect calls: DB/ORM lookups, file accesses, or cross-file service/repository/auth helpers
    if (node._type === 'Call') {
      const call = node as PyCall;
      const dotted = getDottedName(call.func) || '';
      const short = dotted.split('.').pop() || '';
      const line = call.lineno || fn.line;
      const snippet = getPySnippet(mod.parsed.lines, line);

      // Check if call is an explicit ownership/policy guard helper
      if (/(?:assert_owner|check_owner|verify_owner|ensure_owner|require_owner|can_access|check_tenant|verify_tenant|authorize_)/i.test(short)) {
        const target = resolvePythonCallable(graph, fn.file, dotted, fn.className);
        if (target.fn && !visited.has(target.fn.id)) {
          visited.add(target.fn.id);
          inspectHelperForAuthAndRole(graph, target.fn, acc, visited, 0);
        } else if (!target.fn) {
          acc.hasUnresolvedHelper = true;
          if (!acc.unresolvedHelperNames.includes(dotted)) acc.unresolvedHelperNames.push(dotted);
        }
      }

      const helper = dotted ? resolvePythonCallable(graph, fn.file, dotted, fn.className).fn : undefined;
      if (helper) creditRefusingHelper(graph, helper, acc);

      // Check if call is a DB / ORM / Repository resource lookup or mutation
      // `SELECT 1 FROM ...` only asks whether a row exists; none of its contents leave.
      if (/^\s*SELECT\s+1\s+FROM\b/i.test(extractConstString(call.args[0]) || '')) return;

      const isOrmOrDbCall =
        short === 'get' ||
        short === 'get_object_or_404' ||
        short === 'filter' ||
        short === 'filter_by' ||
        short === 'first' ||
        short === 'one' ||
        short === 'one_or_none' ||
        short === 'find_one' ||
        short === 'find_by_id' ||
        short === 'delete_one' ||
        short === 'update_one' ||
        short === 'execute' ||
        short === 'send_file' ||
        short === 'FileResponse' ||
        dotted.includes('.objects.') ||
        dotted.includes('.query.');

      const callUsesId = callReferencesAnyVar(call, idVars);

      if (isOrmOrDbCall && callUsesId) {
        const scoped = callHasOwnershipOrTenantScoping(call, snippet) || queryTextIsScoped(fn, call) || belongsToOwned(fn, dotted);
        const isWrite =
          short === 'delete_one' ||
          short === 'update_one' ||
          short === 'delete' ||
          short === 'update' ||
          /\b(?:UPDATE|DELETE)\b/i.test(snippet);

        // Ignore generic dict `.get('key')` unless it's ORM/DB/session/repo (`db.get`, `Model.objects.get`, `session.get(Model, id)`)
        const isLikelyDbLookup =
          short !== 'get' ||
          dotted.includes('.objects.get') ||
          dotted.includes('.query.get') ||
          /^(?:db|session|repo|store|invoices|orders|users|records|documents|accounts|models?)\./i.test(dotted) ||
          call.args.length >= 2; // SQLAlchemy `session.get(Invoice, invoice_id)`

        if (isLikelyDbLookup) {
          acc.accessHits.push({
            file: fn.file,
            line,
            callee: dotted || short,
            snippet,
            isScopedByOwnerOrTenant: scoped,
            isWriteOrDelete: isWrite,
            steps: [...steps],
          });
        }
      }

      // Follow cross-file service / repository / helper calls that receive the resource ID!
      if (dotted && callUsesId) {
        const target = resolvePythonCallable(graph, fn.file, dotted, fn.className);
        if (target.fn && !visited.has(target.fn.id)) {
          const callee = target.fn;
          const nextVisited = new Set(visited);
          nextVisited.add(callee.id);

          const nextIdVars = new Set<string>();
          const startIdx = callee.params[0] === 'self' || callee.params[0] === 'cls' ? 1 : 0;
          for (let i = 0; i < (call.args || []).length; i++) {
            if (nodeReferencesAnyVar(call.args[i], idVars) && callee.params[startIdx + i]) {
              nextIdVars.add(callee.params[startIdx + i]);
            }
          }
          for (const kw of call.keywords || []) {
            if (kw.arg && nodeReferencesAnyVar(kw.value, idVars)) {
              nextIdVars.add(kw.arg);
            }
          }

          if (nextIdVars.size > 0) {
            inspectFunctionForResourceAndAuth(
              graph,
              callee,
              nextIdVars,
              acc,
              nextVisited,
              [
                ...steps,
                {
                  role: 'propagator',
                  label: `Calls \`${callee.qualifiedName}\` with resource identifier`,
                  file: fn.file,
                  line,
                  snippet,
                },
              ],
              depth + 1,
            );
          }
        }
      }
    }
  });
}

function compareEnforcesOwnership(cmp: PyCompare): boolean {
  // `user["sub"]` names the same thing as `user.sub`.
  const name = (n: PyAstNode): string => {
    if (n._type !== 'Subscript') return getDottedName(n) || '';
    const { value, slice } = n as unknown as { value: PyAstNode; slice: PyAstNode };
    const key = extractConstString(slice);
    return key ? `${getDottedName(value)}.${key}` : '';
  };
  const leftStr = name(cmp.left);
  const rightStrs = (cmp.comparators || []).map(name);
  const all = [leftStr, ...rightStrs];

  const hasOwnerAttr = all.some((s) => OWNERSHIP_FIELD_RE.test(s));
  const hasIdentity = all.some((s) => IDENTITY_EXPR_RE.test(s));
  if (hasOwnerAttr && hasIdentity) return true;

  // Also check `record.user_id != user_id` or `doc.owner == current_user`
  if (leftStr && rightStrs.some(Boolean)) {
    const leftOwner = /\.(?:owner|owner_id|user|user_id|tenant_id|org_id|created_by|account_id)$/i.test(leftStr);
    const rightOwner = rightStrs.some((r) =>
      /\.(?:owner|owner_id|user|user_id|tenant_id|org_id|created_by|account_id)$/i.test(r),
    );
    if (leftOwner || rightOwner) return true;
  }
  return false;
}

function compareEnforcesPrivilegedRole(cmp: PyCompare): boolean {
  const leftStr = getDottedName(cmp.left) || '';
  if (!/(?:role|roles|is_admin|is_staff|is_superuser|tier|level|group)/i.test(leftStr)) {
    return false;
  }
  for (const comp of cmp.comparators || []) {
    const lit = extractConstString(comp);
    if (lit && PRIVILEGED_ROLE_STRING_RE.test(lit)) return true;
    if (comp._type === 'Set' || comp._type === 'List' || comp._type === 'Tuple') {
      const elts = (comp as PyListOrTuple).elts || [];
      if (elts.length > 0 && elts.every((e) => {
        const s = extractConstString(e);
        return s !== null && PRIVILEGED_ROLE_STRING_RE.test(s);
      })) {
        return true;
      }
    }
  }
  return false;
}

/** `query = "... AND user_id = ?"; cursor.execute(query, ...)`: the latest assignment before the call decides. */
function queryTextIsScoped(fn: PyFunctionSymbol, call: PyCall): boolean {
  const name = call.args[0]?._type === 'Name' ? getDottedName(call.args[0]) : null;
  if (!name) return false;
  let text = '';
  let at = 0;
  walkPyAst(fn.node, (n) => {
    if (n._type !== 'Assign') return;
    const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode; lineno?: number };
    const line = a.lineno || 0;
    if (line <= (call.lineno || 0) && line >= at && a.targets.some((t) => getDottedName(t) === name)) {
      at = line;
      text = extractConstString(a.value) || '';
    }
  });
  return /\b(?:WHERE|AND)\s+(?:[a-z_]+\.)?(?:owner|owner_id|user_id|tenant_id|org_id|account_id|created_by)\s*=/i.test(text);
}

/** `board = Board.get(owner_id=user.id)`, then `board.widgets.filter(id=…)`: only what hangs on the caller's own record. */
function belongsToOwned(fn: PyFunctionSymbol, callee: string): boolean {
  const [root, relation, method] = callee.split('.');
  if (!method || relation === 'objects' || relation === 'query') return false;
  let owned = false;
  let loads = 0;
  walkPyAst(fn.node, (n) => {
    if (n._type !== 'Assign' || !(n as PyAssign).targets.some((t) => getDottedName(t) === root)) return;
    loads++;
    walkPyAst((n as PyAssign).value, (c) => {
      if (c._type === 'Call' && (c as PyCall).keywords.some((k) => k.arg && OWNERSHIP_FIELD_RE.test(k.arg) && /^(?:current_user|request\.user|g\.user|user)\./.test(getDottedName(k.value) || ''))) owned = true;
    });
  });
  return owned && loads === 1;
}

function callHasOwnershipOrTenantScoping(call: PyCall, snippet: string): boolean {
  // 1. Keyword arguments like `owner=request.user`, `user_id=current_user.id`, `tenant_id=user.tenant_id`
  for (const kw of call.keywords || []) {
    if (kw.arg && OWNERSHIP_FIELD_RE.test(kw.arg)) {
      return true;
    }
  }
  // 2. Positional args containing SQLAlchemy equality (`Invoice.owner_id == user.id`), Mongo dict `{"owner_id": ...}`, or SQL `AND owner_id =`
  for (const arg of call.args || []) {
    if (arg._type === 'Dict') {
      const d = arg as PyDict;
      if (d.keys.some((k) => {
        const ks = extractConstString(k);
        return ks !== null && OWNERSHIP_FIELD_RE.test(ks);
      })) {
        return true;
      }
    }
    const lit = extractConstString(arg);
    if (lit && /\bAND\s+(?:[a-z_]+\.)?(?:owner_id|user_id|tenant_id|org_id|account_id|created_by)\s*=/i.test(lit)) {
      return true;
    }
    let foundCmp = false;
    walkPyAst(arg, (n) => {
      if (foundCmp) return false;
      if (n._type === 'Compare' && compareEnforcesOwnership(n as PyCompare)) {
        foundCmp = true;
        return false;
      }
    });
    if (foundCmp) return true;
  }

  // `get_object_or_404(request.user.boats.all(), ...)`, `filter(fleet__in=self.get_accessible_fleets())`
  if (/\b(?:request\.user|current_user)\.\w+\.(?:all|filter|get|filter_by|exclude|select_related|prefetch_related)\(|\bget_(?:accessible|visible|permitted|allowed|owned|own)_\w+\(/.test(snippet)) return true;

  // 3. Fallback snippet check for chained `.filter_by(owner_id=...)` / `.filter(Model.user_id == ...)`
  if (/\b(?:owner_id|owner|user_id|tenant_id|org_id|organization_id|created_by)\s*(?:=|==)/i.test(snippet)) {
    return true;
  }

  return false;
}

function nodeReferencesAnyVar(node: PyAstNode | null | undefined, vars: Set<string>): boolean {
  if (!node) return false;
  let found = false;
  walkPyAst(node, (n) => {
    if (found) return false;
    if (n._type === 'Name' && vars.has((n as { id: string }).id)) {
      found = true;
      return false;
    }
  });
  return found;
}

function callReferencesAnyVar(call: PyCall, vars: Set<string>): boolean {
  for (const a of call.args || []) {
    if (nodeReferencesAnyVar(a, vars)) return true;
  }
  for (const kw of call.keywords || []) {
    if (nodeReferencesAnyVar(kw.value, vars)) return true;
  }
  return false;
}
