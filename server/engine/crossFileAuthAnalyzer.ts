import type { Confidence, IngestedFile, TaintStep, VerificationStatus } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeCol,
  nodeLine,
  nodeText,
  walkAst,
} from './astParser';
import { unwrapTsExpr } from './commandInjectionAnalyzer';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding, type ExtendedRuleId } from './extendedRules';
import type { RawDetection } from './layer1ConfigSecrets';
import {
  type ExpressRouteRecord,
  type IndexedFunction,
  type ParsedModule,
  type ProjectTaintGraph,
  resolveStaticCallee,
} from './taintGraph';
import { getRulePerspectives } from './threatMappingRegistry';

export interface CrossFileAuthMetrics {
  routesAnalyzed: number;
  protectedResourceRelationships: number;
  routesProvenAuthorized: number;
  unresolvedAuthHelpers: number;
}

export interface CrossFileAuthAnalysisResult {
  detections: RawDetection[];
  metrics: CrossFileAuthMetrics;
  /** `file:line` keys for Express routes proven authorized (owner/tenant/privileged-admin) by Layer 3 */
  provenAuthorizedRoutes: string[];
}

const DB_ACCESS_METHODS = new Set([
  'find',
  'findOne',
  'findById',
  'findByPk',
  'findUnique',
  'findFirst',
  'findMany',
  'findAll',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'update',
  'updateOne',
  'updateMany',
  'delete',
  'deleteOne',
  'deleteMany',
  'replaceOne',
  'destroy',
  'remove',
  'query',
  'execute',
  'get',
  'all',
]);

const FILE_DOWNLOAD_METHODS = new Set([
  'download',
  'sendFile',
  'readFile',
  'readFileSync',
  'createReadStream',
  'getObject',
]);

const RESPONSE_DISCLOSURE_METHODS = new Set([
  'json',
  'send',
  'render',
  'download',
  'sendFile',
  'end',
]);

const STATE_CHANGING_DB_METHODS = new Set([
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'update',
  'updateOne',
  'updateMany',
  'delete',
  'deleteOne',
  'deleteMany',
  'replaceOne',
  'destroy',
  'remove',
]);

// A lookup keyed by a reset token or invite code is authorised by knowing the secret.
const SECRET_PARAM_RE = /(?:token|secret|signature|nonce|otp|hash|code)$/i;

const ORM_METHODS = new Set([
  'findOne', 'findById', 'findByPk', 'findUnique', 'findFirst', 'findByIdAndUpdate', 'findByIdAndDelete',
  'findOneAndUpdate', 'findOneAndDelete', 'updateOne', 'deleteOne', 'destroy',
]);

const CALLER_IDENTITY_RE =
  /\b(?:req|request|ctx|ctx\.state)\??\.(?:user|session|auth)\b|\bres\.locals\b|\b(?:currentUser|userId|ownerId|isAdmin)\b|\.role\b/;
const WRITES_RE =
  /\.(?:create|insert\w*|save|delete\w*|destroy|remove|update\w*|findByIdAnd\w+|findOneAnd\w+|push)\s*\(/;
const READS_RE = /\.(?:find\w*|query|execute|select|aggregate|count\w*|scan)\s*\(|\bSELECT\s/i;
// Routes anyone signed in may post to without owning anything.
const SELF_SERVICE_RE = /login|logout|sign-?(?:in|up)|register|auth|password|token|validate|verify|search|preview|calculate|check|upload|contact|subscribe|webhook|callback/i;
// A record owner named by the request body: `create({ user: req.body.user })`.
const OWNER_KEY_RE = /^(?:userId|user_id|user|ownerId|owner_id|owner|authorId|author_id|author|createdBy|customerId)$/;

/** `create({ author: req.body.user })` in a signed-in route lets the caller write as someone else. */
function ownerFromBody(code: string, body: AstNode): number | null {
  const fromBody = new Set<string>();
  walkAst(body, (n) => {
    if (n.type !== 'VariableDeclarator' || !n.init) return;
    const init = nodeText(code, n.init as AstNode);
    const id = n.id as AstNode;
    if (id.type === 'ObjectPattern' && /^(?:req|request|ctx\.request)\.body$/.test(init)) {
      for (const p of (id.properties as AstNode[]) ?? []) {
        if (p.type === 'ObjectProperty' && (p.value as AstNode).type === 'Identifier') fromBody.add(String((p.value as AstNode).name));
      }
    } else if (id.type === 'Identifier' && /^(?:req|request|ctx\.request)\.body\.\w+$/.test(init)) {
      fromBody.add(String(id.name));
    }
  });
  let line: number | null = null;
  walkAst(body, (n) => {
    const call = n.type === 'NewExpression' || (n.type === 'CallExpression' && /(?:^|\.)(?:create|insert|insertOne|insertMany|build)$/.test(nodeText(code, n.callee as AstNode)));
    if (!call || line !== null) return;
    const first = ((n.arguments as AstNode[]) ?? [])[0];
    const object = first?.type === 'ObjectExpression' && (first.properties as AstNode[]).find((p) => (p.key as AstNode | undefined)?.name === 'data');
    const literal = object ? (object.value as AstNode) : first;
    if (literal?.type !== 'ObjectExpression') return;
    for (const p of (literal.properties as AstNode[]) ?? []) {
      if (p.type !== 'ObjectProperty' || !OWNER_KEY_RE.test(String((p.key as AstNode).name ?? getStringValue(p.key as AstNode)))) continue;
      const value = nodeText(code, p.value as AstNode);
      if (/^(?:req|request|ctx\.request)\.body\.\w+$/.test(value) || fromBody.has(value)) line = nodeLine(p);
    }
  });
  return line;
}

const SKIPPED_PUBLIC_ROUTE_RE =
  /^\/(?:health|healthz|ready|status|metrics|public|static|assets|login|logout|signin|signup|register|favicon|robots|docs|swagger)\b/i;

const KNOWN_OWNERSHIP_MW_RE =
  /(?:requireOwner|ensureOwner|checkOwnership|authorizeOwner|ensureSelf|requireSelf|verifyOwner|assertOwner|requireTenant|ensureTenant|checkTenant|verifyTenant)/i;

const KNOWN_ADMIN_MW_RE =
  /(?:requireAdmin|isAdmin|adminOnly|superAdmin|requireSuperAdmin|staffOnly|requireStaff|requireInternal)/i;

const KNOWN_AUTH_ONLY_MW_RE =
  /(?:isLoggedIn|requireAuth|authenticate|ensureAuthenticated|authMiddleware|verifyToken|verifyJwt|expressJwt|passport\.authenticate|protect|checkAuth|requireLogin|requireSession|jwtAuth|authGuard)/i;

const AUTH_HELPER_NAME_RE =
  /(?:assert|ensure|verify|check|require|authorize|canAccess|hasAccess|isOwner|owns|checkOwner|guard|policy|permit)/i;

const PRIVILEGED_ROLE_LITERAL_RE =
  /\b(?:admin|superadmin|super_admin|root|staff|operator|support|auditor|moderator|system|internal|platform_admin|owner_admin|manage_all|read:any|write:any|\*:any)\b/i;

const NON_PRIVILEGED_ROLE_LITERAL_RE =
  /\b(?:user|member|customer|client|viewer|billing|basic|standard|guest|reader|subscriber|account_holder|patient|student|employee)\b/i;

const RECORD_OWNER_OR_TENANT_FIELD_RE =
  /\.(?:userId|user_id|ownerId|owner_id|createdBy|created_by|authorId|author_id|accountId|account_id|memberId|member_id|customerId|customer_id|tenantId|tenant_id|orgId|org_id|organizationId|organization_id|workspaceId|workspace_id|companyId|company_id|teamId|team_id|recipientId|patientId|assigneeId)\b/;

const PRINCIPAL_ATTR_RE =
  /^(?:id|_id|sub|uid|userId|user_id|ownerId|owner_id|accountId|account_id|customerId|customer_id|memberId|member_id|tenantId|tenant_id|orgId|org_id|organizationId|organization_id|workspaceId|workspace_id|companyId|company_id|teamId|team_id|email)$/i;

const TENANT_ATTR_RE =
  /(?:tenantId|tenant_id|orgId|org_id|organizationId|organization_id|workspaceId|workspace_id|companyId|company_id|teamId|team_id)/i;

const SENSITIVE_RESOURCE_PATH_RE =
  /(?:user|account|profile|order|invoice|payment|billing|allocation|contribution|memo|benefit|document|doc|file|record|message|chat|inbox|cart|basket|wallet|card|address|ticket|project|workspace|org|organization|team|member|patient|customer|employee|secret|token|setting|preference|private|statement|report|receipt|payroll|export|download|subscription|contract|vault)/i;

const SENSITIVE_OBJECT_PARAM_RE =
  /(?:userId|accountId|ownerId|customerId|orderId|memberId|profileId|invoiceId|allocationId|docId|documentId|fileId|recordId|ticketId|paymentId|statementId|reportId|receiptId|projectId|orgId|tenantId|workspaceId|patientId|employeeId|contractId)/i;

const ATTACKER_INPUT_EXPR_RE =
  /\b(?:req|request)\s*(?:as\s+[^)]+\)?\s*)?\??\.\s*(?:body|query|params|headers|cookies)\b/;

const SCALAR_WRAPPER_FNS = new Set(['String', 'Number', 'parseInt', 'parseFloat', 'ObjectId']);

export interface PrincipalRef {
  kind: 'user' | 'tenant' | 'principal';
  expr: string;
}

/**
 * Normalizes an AST expression by unwrapping TypeScript assertions (`req as any`, `req.user!`),
 * parenthesized expressions, and harmless scalar wrappers (`String(...)`, `Number(...)`, `.toString()`).
 */
function unwrapAuthExpr(node: AstNode | null | undefined): AstNode | undefined {
  let cur = unwrapTsExpr(node);
  while (cur) {
    if (cur.type === 'CallExpression' || cur.type === 'OptionalCallExpression') {
      const callee = unwrapTsExpr(cur.callee as AstNode | undefined);
      const args = (cur.arguments as AstNode[] | undefined) || [];
      if (
        callee?.type === 'Identifier' &&
        typeof callee.name === 'string' &&
        SCALAR_WRAPPER_FNS.has(callee.name) &&
        args.length >= 1
      ) {
        cur = unwrapTsExpr(args[0]);
        continue;
      }
      if (
        (callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') &&
        getMemberName(callee) === 'toString' &&
        callee.object
      ) {
        cur = unwrapTsExpr(callee.object as AstNode);
        continue;
      }
    }
    break;
  }
  return cur;
}

/**
 * Extracts a normalized dot-chain from a MemberExpression / OptionalMemberExpression
 * while transparently unwrapping TypeScript casts like `(req as any).session.userId`
 * or `(req as AuthRequest).user?.orgId`!
 */
export function extractMemberChain(node: AstNode | null | undefined): string[] | null {
  const cur = unwrapAuthExpr(node);
  if (!cur) return null;
  if (cur.type === 'Identifier' && typeof cur.name === 'string') {
    return [cur.name];
  }
  if (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression') {
    const prop = getMemberName(cur);
    if (!prop) return null;
    const objChain = extractMemberChain(cur.object as AstNode | undefined);
    if (!objChain) return null;
    return [...objChain, prop];
  }
  return null;
}

/**
 * AST-aware authenticated principal recognizer.
 * Correctly recognizes `(req as any).session.userId`, `(req as AuthRequest).user?.id`,
 * `req.user!.tenantId`, `res.locals.user.orgId`, middleware-populated `req.<prop>`,
 * and tracked local principal variables — while strictly rejecting attacker-controlled
 * `req.params`, `req.query`, `req.body`, and `req.headers`.
 */
export function extractPrincipalRef(
  node: AstNode | null | undefined,
  code: string,
  trackedPrincipalVars: Set<string>,
  customReqPrincipalProps?: Set<string>,
): PrincipalRef | null {
  const unwrapped = unwrapAuthExpr(node);
  if (!unwrapped) return null;

  // Reject attacker-controlled inputs immediately
  const rawTxt = nodeText(code, unwrapped).trim();
  if (ATTACKER_INPUT_EXPR_RE.test(rawTxt)) {
    return null;
  }

  const chain = extractMemberChain(unwrapped);
  if (chain && chain.length > 0) {
    const root = chain[0];
    // 1. Tracked local principal variable (`userId`, `currentUser`, `actor.id`, `actor.orgId`)
    if (trackedPrincipalVars.has(root)) {
      const joined = chain.join('.');
      return {
        kind: TENANT_ATTR_RE.test(joined) ? 'tenant' : 'user',
        expr: joined,
      };
    }

    // 2. `req.*` / `request.*` authenticated containers
    if ((root === 'req' || root === 'request') && chain.length >= 2) {
      const second = chain[1];
      if (['body', 'query', 'params', 'headers', 'cookies'].includes(second)) {
        return null;
      }
      if (
        second === 'user' ||
        second === 'auth' ||
        second === 'jwt' ||
        second === 'principal' ||
        second === 'currentUser' ||
        second === 'actor' ||
        second === 'identity' ||
        second === 'account' ||
        second === 'context' ||
        second === 'ctx' ||
        TENANT_ATTR_RE.test(second) ||
        customReqPrincipalProps?.has(second)
      ) {
        const joined = chain.join('.');
        return {
          kind: TENANT_ATTR_RE.test(joined) ? 'tenant' : 'user',
          expr: joined,
        };
      }
      if (second === 'session' && chain.length >= 3) {
        const third = chain[2];
        if (
          third === 'user' ||
          third === 'account' ||
          third === 'principal' ||
          PRINCIPAL_ATTR_RE.test(third) ||
          TENANT_ATTR_RE.test(third)
        ) {
          const joined = chain.join('.');
          return {
            kind: TENANT_ATTR_RE.test(joined) ? 'tenant' : 'user',
            expr: joined,
          };
        }
      }
    }

    // 3. `res.locals.user*` / `res.locals.currentUser*` / `res.locals.auth*` / `res.locals.tenantId`
    if ((root === 'res' || root === 'response') && chain[1] === 'locals' && chain.length >= 3) {
      const third = chain[2];
      if (
        /^(?:user|currentUser|auth|principal|actor|session|account)$/i.test(third) ||
        PRINCIPAL_ATTR_RE.test(third) ||
        TENANT_ATTR_RE.test(third)
      ) {
        const joined = chain.join('.');
        return {
          kind: TENANT_ATTR_RE.test(joined) ? 'tenant' : 'user',
          expr: joined,
        };
      }
    }
  }

  return null;
}

/**
 * Distinguishes privileged cross-user role guards (admin/staff/auditor) from
 * non-privileged horizontal roles (`user`, `member`, `customer`, `billing`, `viewer`).
 */
export function classifyRoleCheckText(text: string): {
  hasPrivilegedRole: boolean;
  hasNonPrivilegedRoleOnly: boolean;
} {
  const hasAdminPattern =
    KNOWN_ADMIN_MW_RE.test(text) ||
    /\b(?:isAdmin|is_admin|isSuperAdmin|isStaff)\b/.test(text);

  if (hasAdminPattern) {
    return { hasPrivilegedRole: true, hasNonPrivilegedRoleOnly: false };
  }

  const factory = /^\s*\w*(?:authori[sz]|permit|allow|restrict|grant|role)\w*\(\s*\[?\s*(?:['"]|\w*Roles?\.)/i.test(text);

  const mentionsRoleCheck =
    factory ||
    /\b(?:requireRole|hasRole|checkRole|allowRoles|roles?\.includes|role\s*(?:===|!==|==|!=)|roles?\s*\[)\b/i.test(
      text,
    );
  if (!mentionsRoleCheck) {
    return { hasPrivilegedRole: false, hasNonPrivilegedRoleOnly: false };
  }

  const mentionsPrivilegedLiteral = PRIVILEGED_ROLE_LITERAL_RE.test(text);
  const mentionsNonPrivilegedLiteral = NON_PRIVILEGED_ROLE_LITERAL_RE.test(text);

  if (mentionsPrivilegedLiteral && !mentionsNonPrivilegedLiteral) {
    return { hasPrivilegedRole: true, hasNonPrivilegedRoleOnly: false };
  }
  if (mentionsNonPrivilegedLiteral && !mentionsPrivilegedLiteral) {
    return { hasPrivilegedRole: false, hasNonPrivilegedRoleOnly: true };
  }
  if (mentionsPrivilegedLiteral && mentionsNonPrivilegedLiteral) {
    // e.g. `requireRole('admin', 'member')` — non-privileged members can still reach this route!
    return { hasPrivilegedRole: false, hasNonPrivilegedRoleOnly: true };
  }

  return { hasPrivilegedRole: false, hasNonPrivilegedRoleOnly: false };
}

interface MiddlewareAssessment {
  hasAuthOnlyGuard: boolean;
  hasOwnershipGuard: boolean;
  hasPrivilegedRoleGuard: boolean;
  hasNonPrivilegedRoleOnly: boolean;
  hasUnknownUnresolved: boolean;
  resolvedAuthStep?: TaintStep;
  unresolvedNames: string[];
  populatedReqProps: Set<string>;
}

function extractRouteParamNames(routePath: string): string[] {
  const params: string[] = [];
  const matches = routePath.matchAll(/:([a-zA-Z_$][a-zA-Z0-9_$]*)/g);
  for (const m of matches) {
    if (m[1]) params.push(m[1]);
  }
  return params;
}

function isObjectIdentifierParam(paramName: string): boolean {
  if (SECRET_PARAM_RE.test(paramName)) return false;
  return /(?:^id$|id$|Id$|_id$|uuid$|slug$|key$|account|user|order|doc|record|profile|allocation|invoice|project|file|report|statement|ticket|payment|contract|patient|member)/i.test(
    paramName,
  );
}

function collectPopulatedReqPropsInMiddleware(bodyNode: AstNode): Set<string> {
  const props = new Set<string>();
  walkAst(bodyNode, (node) => {
    if (node.type !== 'AssignmentExpression') return;
    const chain = extractMemberChain(node.left as AstNode | undefined);
    if (chain && chain.length >= 2 && (chain[0] === 'req' || chain[0] === 'request')) {
      const prop = chain[1];
      if (!['body', 'query', 'params', 'headers', 'cookies'].includes(prop)) {
        props.add(prop);
      }
    }
  });
  return props;
}

function collectPrincipalVarsInBody(
  code: string,
  bodyNode: AstNode,
  customReqPrincipalProps?: Set<string>,
): Set<string> {
  const vars = new Set<string>();

  const scanPass = () => {
    let added = false;
    walkAst(bodyNode, (node) => {
      if (node.type !== 'VariableDeclarator') return;
      const id = node.id as AstNode | undefined;
      const init = node.init as AstNode | undefined;
      if (!id || !init) return;

      if (id.type === 'Identifier' && typeof id.name === 'string') {
        if (extractPrincipalRef(init, code, vars, customReqPrincipalProps)) {
          if (!vars.has(id.name)) {
            vars.add(id.name);
            added = true;
          }
        }
      } else if (id.type === 'ObjectPattern') {
        // e.g., `const { userId, orgId } = (req as any).session;` or `const { id: currentUserId } = req.user;`
        const initRef = extractPrincipalRef(init, code, vars, customReqPrincipalProps);
        const initChain = extractMemberChain(init);
        const isSessionDestructure =
          initChain &&
          (initChain[0] === 'req' || initChain[0] === 'request') &&
          initChain[1] === 'session';
        if (initRef || isSessionDestructure) {
          for (const p of (id.properties as AstNode[] | undefined) || []) {
            if (p.type !== 'ObjectProperty') continue;
            const keyName = String((p.key as AstNode | undefined)?.name || '');
            const valNode = p.value as AstNode | undefined;
            const target =
              valNode?.type === 'AssignmentPattern' ? (valNode.left as AstNode) : valNode;
            const localName = target?.type === 'Identifier' ? String(target.name) : keyName;
            if ((PRINCIPAL_ATTR_RE.test(keyName) || TENANT_ATTR_RE.test(keyName)) && localName) {
              if (!vars.has(localName)) {
                vars.add(localName);
                added = true;
              }
            }
          }
        }
      }
    });
    return added;
  };

  // Run two quick passes to resolve 1-hop principal aliases (`const u = req.user; const uid = u.id;`)
  if (scanPass()) scanPass();
  return vars;
}

interface OwnershipComparisonResult {
  validOwnershipCheck: boolean;
  flaw?: {
    kind: 'wrong-identity-comparison' | 'post-disclosure-check' | 'wrong-object-check';
    line: number;
    detail: string;
  };
}

/**
 * Inspects ownership/tenant comparisons in a function body, explicitly rejecting:
 * 1) Wrong-identity comparisons (`invoice.ownerId !== req.body.ownerId` / `req.query.userId`)
 * 2) Post-disclosure checks (`res.json(invoice)` BEFORE `if (invoice.ownerId !== req.user.id)`)
 * 3) Unrelated-object checks (`if (otherObj.userId === req.user.id)` when `invoice` is the fetched object)
 */
function inspectOwnershipComparisons(
  code: string,
  bodyNode: AstNode,
  trackedParamVars: Set<string>,
  trackedPrincipalVars: Set<string>,
  fetchedRecordVars: Set<string>,
  firstDisclosureLine: number | null,
  customReqPrincipalProps?: Set<string>,
): OwnershipComparisonResult {
  let validOwnershipCheck = false;
  let flaw: OwnershipComparisonResult['flaw'];

  const isAttackerControlledExpr = (n: AstNode | undefined): boolean => {
    const unwrapped = unwrapAuthExpr(n);
    if (!unwrapped) return false;
    const txt = nodeText(code, unwrapped).trim();
    if (ATTACKER_INPUT_EXPR_RE.test(txt)) return true;
    return false;
  };

  const isParamOrOwnerFieldExpr = (
    n: AstNode | undefined,
  ): { matched: boolean; isRecordField: boolean; rootObj?: string } => {
    const unwrapped = unwrapAuthExpr(n);
    if (!unwrapped) return { matched: false, isRecordField: false };
    const txt = nodeText(code, unwrapped).trim();
    const chain = extractMemberChain(unwrapped);

    if (RECORD_OWNER_OR_TENANT_FIELD_RE.test(txt) || (chain && chain[0] !== 'req' && /^(?:owner|author|user)$/.test(chain[chain.length - 1]))) {
      return { matched: true, isRecordField: true, rootObj: chain?.[0] };
    }
    if (/\b(?:req|request)\s*(?:as\s+[^)]+\)?\s*)?\??\.\s*(?:params|query|body)\b/.test(txt)) {
      return { matched: true, isRecordField: false };
    }
    if (unwrapped.type === 'Identifier' && typeof unwrapped.name === 'string' && trackedParamVars.has(unwrapped.name)) {
      return { matched: true, isRecordField: false, rootObj: unwrapped.name };
    }
    return { matched: false, isRecordField: false };
  };

  const evaluatePair = (left: AstNode | undefined, right: AstNode | undefined, cmpLine: number) => {
    const leftPrincipal = extractPrincipalRef(left, code, trackedPrincipalVars, customReqPrincipalProps);
    const rightPrincipal = extractPrincipalRef(right, code, trackedPrincipalVars, customReqPrincipalProps);
    const leftTarget = isParamOrOwnerFieldExpr(left);
    const rightTarget = isParamOrOwnerFieldExpr(right);

    // Flaw A: Owner/tenant field compared against attacker-controlled req.body/req.query instead of authenticated principal!
    if (
      !leftPrincipal &&
      !rightPrincipal &&
      ((leftTarget.isRecordField && isAttackerControlledExpr(right)) ||
        (rightTarget.isRecordField && isAttackerControlledExpr(left)))
    ) {
      if (!flaw) {
        flaw = {
          kind: 'wrong-identity-comparison',
          line: cmpLine,
          detail: 'Ownership/tenant field is compared against attacker-controlled request input rather than the authenticated principal.',
        };
      }
      return;
    }

    const matchedTarget =
      leftPrincipal && rightTarget.matched
        ? rightTarget
        : rightPrincipal && leftTarget.matched
          ? leftTarget
          : null;

    if (!matchedTarget) return;

    // Flaw B: Ownership check happens AFTER sensitive data has already been written to the HTTP response!
    if (firstDisclosureLine !== null && cmpLine > firstDisclosureLine) {
      if (!flaw) {
        flaw = {
          kind: 'post-disclosure-check',
          line: cmpLine,
          detail: `Ownership check at line ${cmpLine} executes AFTER response disclosure at line ${firstDisclosureLine}.`,
        };
      }
      return;
    }

    // Flaw C: If we know the exact fetched resource variable(s) (e.g. `invoice`), ensure a record-field check
    // applies to that fetched resource (or a param), NOT to a completely unrelated variable (e.g. `sessionProfile`).
    if (
      matchedTarget.isRecordField &&
      fetchedRecordVars.size > 0 &&
      matchedTarget.rootObj &&
      !fetchedRecordVars.has(matchedTarget.rootObj) &&
      !trackedParamVars.has(matchedTarget.rootObj)
    ) {
      // Allow `row` / `doc` / `record` / `item` / `entity` generic aliases, reject clearly different domain objects
      if (!/^(?:row|doc|record|item|entity|result|data|obj|target)$/i.test(matchedTarget.rootObj)) {
        if (!flaw) {
          flaw = {
            kind: 'wrong-object-check',
            line: cmpLine,
            detail: `Ownership check inspects "${matchedTarget.rootObj}" rather than the fetched target resource (${Array.from(fetchedRecordVars).join(', ')}).`,
          };
        }
        return;
      }
    }

    validOwnershipCheck = true;
  };

  walkAst(bodyNode, (node) => {
    if (validOwnershipCheck) return;
    const line = nodeLine(node);

    // 1. Equality / inequality comparison
    if (
      node.type === 'BinaryExpression' &&
      (node.operator === '===' || node.operator === '!==' || node.operator === '==' || node.operator === '!=')
    ) {
      evaluatePair(node.left as AstNode | undefined, node.right as AstNode | undefined, line);
      return;
    }

    // 2. Method comparison (`record.ownerId.equals(req.user.id)`, `allowedOrgIds.includes(record.orgId)`)
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = node.callee as AstNode | undefined;
      const args = (node.arguments as AstNode[] | undefined) || [];
      if (
        (callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') &&
        (getMemberName(callee) === 'equals' ||
          getMemberName(callee) === 'includes' ||
          getMemberName(callee) === 'has') &&
        args.length >= 1
      ) {
        evaluatePair(callee.object as AstNode | undefined, args[0], line);
      }
    }
  });

  return { validOwnershipCheck, flaw };
}

function findFirstResponseDisclosureLine(code: string, bodyNode: AstNode, fetchedRecordVars: Set<string>): number | null {
  let firstLine: number | null = null;
  walkAst(bodyNode, (node) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
    const callee = node.callee as AstNode | undefined;
    if (!callee || (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression')) return;
    const mName = getMemberName(callee);
    if (!mName || !RESPONSE_DISCLOSURE_METHODS.has(mName)) return;
    const objText = nodeText(code, callee.object as AstNode).trim();
    if (!/^(?:res|response|reply)(?:\.status\([^)]*\))?$/.test(objText)) return;
    // Ignore error responses like `res.status(403).json({ error: ... })` or `res.status(404).send(...)`
    if (/\.status\s*\(\s*(?:4\d\d|5\d\d)\s*\)/.test(objText)) return;
    const args = (node.arguments as AstNode[] | undefined) || [];
    if (args.length === 0) return;

    const line = nodeLine(node);
    const argsText = args.map((a) => nodeText(code, a)).join(' ');
    const disclosesFetched =
      fetchedRecordVars.size === 0 ||
      Array.from(fetchedRecordVars).some((v) => new RegExp(`\\b${v}\\b`).test(argsText));

    if (disclosesFetched && (firstLine === null || line < firstLine)) {
      firstLine = line;
    }
  });
  return firstLine;
}

function assessMiddlewares(route: ExpressRouteRecord, regMod: ParsedModule | undefined): MiddlewareAssessment {
  const result: MiddlewareAssessment = {
    hasAuthOnlyGuard: false,
    hasOwnershipGuard: false,
    hasPrivilegedRoleGuard: false,
    hasNonPrivilegedRoleOnly: false,
    hasUnknownUnresolved: false,
    unresolvedNames: [],
    populatedReqProps: new Set(),
  };

  // Only include router-level `.use(...)` middlewares registered on the same router object or `app`
  const routerUses = (regMod?.routerUseMiddlewares || []).filter(
    (mw) => !mw.routerObject || mw.routerObject === route.routerObject || mw.routerObject === 'app',
  );
  const allMws = [...routerUses, ...route.middlewares];

  for (const mw of allMws) {
    // Check inline call-site role literals first (e.g., `requireRole('admin')` vs `requireRole('member')`)
    const callSiteRole = classifyRoleCheckText(mw.exprText);
    if (callSiteRole.hasPrivilegedRole) {
      result.hasPrivilegedRoleGuard = true;
    } else if (callSiteRole.hasNonPrivilegedRoleOnly) {
      result.hasNonPrivilegedRoleOnly = true;
      result.hasAuthOnlyGuard = true;
    }

    if (mw.resolved) {
      const mwFile = mw.resolved.targetMod.file;
      const mwCode = mwFile.content;
      const mwFn = mw.resolved.fn;
      const mwText = nodeText(mwCode, mwFn.node);

      for (const prop of collectPopulatedReqPropsInMiddleware(mwFn.body)) {
        result.populatedReqProps.add(prop);
      }

      const principalVars = collectPrincipalVarsInBody(mwCode, mwFn.body, result.populatedReqProps);
      const bodyRole = classifyRoleCheckText(mwText);

      const comparesRole = /\broles?\.(?:includes|indexOf|some)\(\s*[\w.?!]*\.role\b/.test(mwText);
      if (KNOWN_ADMIN_MW_RE.test(mwFn.name) || bodyRole.hasPrivilegedRole || (comparesRole && !callSiteRole.hasNonPrivilegedRoleOnly)) {
        result.hasPrivilegedRoleGuard = true;
      } else if (bodyRole.hasNonPrivilegedRoleOnly) {
        result.hasNonPrivilegedRoleOnly = true;
        result.hasAuthOnlyGuard = true;
      }

      const ownRes = inspectOwnershipComparisons(
        mwCode,
        mwFn.body,
        new Set(),
        principalVars,
        new Set(),
        null,
        result.populatedReqProps,
      );
      if (ownRes.validOwnershipCheck || KNOWN_OWNERSHIP_MW_RE.test(mwFn.name)) {
        result.hasOwnershipGuard = true;
      }

      // Check if middleware performs an owner/tenant-scoped DB lookup using req.params AND principal
      if (
        /\b(?:req|request)\s*(?:as\s+[^)]+\)?\s*)?\??\.\s*params\b/.test(mwText) &&
        (principalVars.size > 0 || expressionContainsPrincipal(mwCode, mwFn.body, principalVars, result.populatedReqProps)) &&
        /\b(?:findOne|findById|findUnique|query|execute|where)\b/.test(mwText)
      ) {
        result.hasOwnershipGuard = true;
      }

      if (
        !result.hasOwnershipGuard &&
        !result.hasPrivilegedRoleGuard &&
        (principalVars.size > 0 ||
          result.populatedReqProps.size > 0 ||
          expressionContainsPrincipal(mwCode, mwFn.body, principalVars, result.populatedReqProps) ||
          /isAuthenticated|jwt\.verify|authorization/i.test(mwText) ||
          KNOWN_AUTH_ONLY_MW_RE.test(mwFn.name))
      ) {
        result.hasAuthOnlyGuard = true;
        if (!result.resolvedAuthStep) {
          result.resolvedAuthStep = {
            role: 'propagator',
            label: result.hasNonPrivilegedRoleOnly
              ? `Middleware "${mwFn.name}" checks non-privileged role/authentication only (does not prevent horizontal IDOR)`
              : `Middleware "${mwFn.name}" checks session/authentication only (no object ownership check)`,
            file: mwFile.path,
            line: mwFn.line,
            snippet: mwText.split('\n')[0].trim().slice(0, 140),
          };
        }
      }
    } else {
      // Unresolved middleware expression — inspect its name conservatively
      if (KNOWN_OWNERSHIP_MW_RE.test(mw.exprText)) {
        result.hasOwnershipGuard = true;
      } else if (KNOWN_ADMIN_MW_RE.test(mw.exprText) || callSiteRole.hasPrivilegedRole) {
        result.hasPrivilegedRoleGuard = true;
      } else if (KNOWN_AUTH_ONLY_MW_RE.test(mw.exprText) || callSiteRole.hasNonPrivilegedRoleOnly) {
        result.hasAuthOnlyGuard = true;
      } else if (
        !/^(?:express\.|cors|helmet|morgan|compression|bodyParser|cookieParser|rateLimit|multer|json|urlencoded|csrf|csurf|validate|limiter)/i.test(
          mw.exprText.trim(),
        )
      ) {
        result.hasUnknownUnresolved = true;
        result.unresolvedNames.push(mw.exprText.slice(0, 60));
      }
    }
  }

  return result;
}

interface ObjectIdBinding {
  varName: string;
  paramName: string;
  sourceKind: 'params' | 'query' | 'body';
  line: number;
  snippet: string;
}

function extractObjectIdBindings(
  code: string,
  bodyNode: AstNode,
  routeParams: string[],
  allowQueryAndBodyIds: boolean,
  isMutatingMethod: boolean,
): {
  bindings: ObjectIdBinding[];
  directUses: Array<{ paramName: string; sourceKind: 'params' | 'query' | 'body'; line: number; snippet: string }>;
} {
  const bindings: ObjectIdBinding[] = [];
  const directUses: Array<{
    paramName: string;
    sourceKind: 'params' | 'query' | 'body';
    line: number;
    snippet: string;
  }> = [];
  const routeParamSet = new Set(routeParams);

  const isAllowedSourceKey = (sourceKind: 'params' | 'query' | 'body', keyName: string): boolean => {
    if (SECRET_PARAM_RE.test(keyName)) return false;
    if (sourceKind === 'params') {
      return routeParamSet.size === 0 || routeParamSet.has(keyName);
    }
    if (!allowQueryAndBodyIds) return false;
    if (sourceKind === 'query') return SENSITIVE_OBJECT_PARAM_RE.test(keyName);
    if (sourceKind === 'body') return isMutatingMethod && (SENSITIVE_OBJECT_PARAM_RE.test(keyName) || keyName === 'id');
    return false;
  };

  walkAst(bodyNode, (node) => {
    // 1. Variable declarations: `const { invoiceId } = req.params;` or `const id = String((req as any).params.invoiceId);`
    if (node.type === 'VariableDeclarator') {
      const id = node.id as AstNode | undefined;
      const init = node.init as AstNode | undefined;
      if (!id || !init) return;
      const initChain = extractMemberChain(init);

      if (
        id.type === 'ObjectPattern' &&
        initChain &&
        initChain.length === 2 &&
        (initChain[0] === 'req' || initChain[0] === 'request') &&
        (initChain[1] === 'params' || initChain[1] === 'query' || initChain[1] === 'body')
      ) {
        const sourceKind = initChain[1] as 'params' | 'query' | 'body';
        for (const p of (id.properties as AstNode[] | undefined) || []) {
          if (p.type !== 'ObjectProperty') continue;
          const keyName = String((p.key as AstNode | undefined)?.name || '');
          const valNode = p.value as AstNode | undefined;
          const target =
            valNode?.type === 'AssignmentPattern' ? (valNode.left as AstNode) : valNode;
          const localName = target?.type === 'Identifier' ? String(target.name) : keyName;
          if (keyName && localName && isAllowedSourceKey(sourceKind, keyName)) {
            bindings.push({
              varName: localName,
              paramName: keyName,
              sourceKind,
              line: nodeLine(node),
              snippet: nodeText(code, node).slice(0, 120),
            });
          }
        }
      } else if (
        id.type === 'Identifier' &&
        typeof id.name === 'string' &&
        initChain &&
        initChain.length >= 3 &&
        (initChain[0] === 'req' || initChain[0] === 'request') &&
        (initChain[1] === 'params' || initChain[1] === 'query' || initChain[1] === 'body')
      ) {
        const sourceKind = initChain[1] as 'params' | 'query' | 'body';
        const keyName = initChain[2];
        if (keyName && isAllowedSourceKey(sourceKind, keyName)) {
          bindings.push({
            varName: id.name,
            paramName: keyName,
            sourceKind,
            line: nodeLine(node),
            snippet: nodeText(code, node).slice(0, 120),
          });
        }
      }
    }

    // 2. Direct member accesses: `req.params.invoiceId`, `(req as any).params.invoiceId`
    if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const chain = extractMemberChain(node);
      if (
        chain &&
        chain.length === 3 &&
        (chain[0] === 'req' || chain[0] === 'request') &&
        (chain[1] === 'params' || chain[1] === 'query' || chain[1] === 'body')
      ) {
        const sourceKind = chain[1] as 'params' | 'query' | 'body';
        const keyName = chain[2];
        if (keyName && isAllowedSourceKey(sourceKind, keyName)) {
          directUses.push({
            paramName: keyName,
            sourceKind,
            line: nodeLine(node),
            snippet: nodeText(code, node).slice(0, 120),
          });
        }
      }
    }
  });

  return { bindings, directUses };
}

interface DataAccessTraceResult {
  ownershipVerified: boolean;
  unresolvedAuthHelpers: string[];
  incompleteAuthFlaw?: OwnershipComparisonResult['flaw'];
  unverifiedDbSink?: {
    file: IngestedFile;
    line: number;
    column: number;
    methodName: string;
    isStateChanging: boolean;
    snippet: string;
    steps: TaintStep[];
    byModelName: boolean;
  };
}

function expressionReferencesAnyVar(code: string, expr: AstNode | undefined, vars: Set<string>): boolean {
  if (!expr || vars.size === 0) return false;
  let matched = false;
  walkAst(expr, (n) => {
    if (matched) return;
    if (n.type === 'Identifier' && typeof n.name === 'string' && vars.has(n.name)) {
      matched = true;
    }
  });
  if (matched) return true;
  const txt = nodeText(code, expr);
  for (const v of vars) {
    if (
      txt.includes(`params.${v}`) ||
      txt.includes(`query.${v}`) ||
      txt.includes(`body.${v}`)
    ) {
      return true;
    }
  }
  return false;
}

function expressionContainsPrincipal(
  code: string,
  expr: AstNode | undefined,
  principalVars: Set<string>,
  customReqPrincipalProps?: Set<string>,
): boolean {
  if (!expr) return false;
  if (extractPrincipalRef(expr, code, principalVars, customReqPrincipalProps)) return true;
  let matched = false;
  walkAst(expr, (n) => {
    if (matched) return;
    if (
      n.type === 'Identifier' ||
      n.type === 'MemberExpression' ||
      n.type === 'OptionalMemberExpression'
    ) {
      if (extractPrincipalRef(n, code, principalVars, customReqPrincipalProps)) {
        matched = true;
      }
    }
  });
  return matched;
}

function looksLikeDbOrFileReceiver(
  code: string,
  receiverNode: AstNode | undefined,
  fileContent: string,
  methodName: string,
): boolean {
  if (!receiverNode) return false;
  const objText = nodeText(code, receiverNode).trim();

  if (FILE_DOWNLOAD_METHODS.has(methodName)) {
    if (/^(?:res|response|fs|fsPromises|fsp|s3|storage|bucket|blob)$/i.test(objText)) {
      return true;
    }
  }

  if (
    /^(?:res|response|req|request|app|router|headers|params|query|cookies|Math|JSON|Object|Array|String|Number|console|axios|fetch|http|https|got|needle|superagent)$/i.test(
      objText,
    )
  ) {
    return false;
  }
  if (
    /(?:db|pool|knex|prisma|sequelize|mongoose|mongo|col|collection|repo|repository|dao|store|model|table|client|users|orders|allocations|accounts|documents|records|items|profiles|invoices|projects|payments|statements|tickets|reports|files|contracts|patients|members|subscriptions|workspaces)/i.test(
      objText,
    )
  ) {
    return true;
  }
  return /\b(?:mongoose|mongodb|MongoClient|pg|mysql|sqlite|prisma|sequelize|typeorm|knex|\.collection\()\b/i.test(
    fileContent,
  );
}

function traceDataAccessInFunction(
  graph: ProjectTaintGraph,
  mod: ParsedModule,
  fn: IndexedFunction,
  taintedVars: Set<string>,
  principalVars: Set<string>,
  stepsSoFar: TaintStep[],
  depth: number,
  visitedFns: Set<string>,
  customReqPrincipalProps: Set<string>,
): DataAccessTraceResult {
  const code = mod.file.content;

  const localTainted = new Set(taintedVars);
  const localPrincipals = new Set([
    ...principalVars,
    ...collectPrincipalVarsInBody(code, fn.body, customReqPrincipalProps),
  ]);
  const fetchedRecordVars = new Set<string>();
  const unresolvedAuthHelpers: string[] = [];

  // Track local aliases & fetched resource variables (e.g., `const invoice = await dao.findById(invoiceId)`)
  const propagatePass = () => {
    walkAst(fn.body, (node) => {
      if (node.type === 'VariableDeclarator') {
        const id = node.id as AstNode | undefined;
        const init = node.init as AstNode | undefined;
        if (id?.type === 'Identifier' && typeof id.name === 'string' && init) {
          if (expressionReferencesAnyVar(code, init, localTainted)) {
            localTainted.add(id.name);
            const unwrappedInit = unwrapTsExpr(init);
            const callExpr =
              unwrappedInit?.type === 'AwaitExpression'
                ? unwrapTsExpr(unwrappedInit.argument as AstNode | undefined)
                : unwrappedInit;
            if (callExpr?.type === 'CallExpression' || callExpr?.type === 'OptionalCallExpression') {
              const calleeTxt = nodeText(code, callExpr.callee as AstNode);
              if (
                !SCALAR_WRAPPER_FNS.has(calleeTxt) &&
                !/^(?:String|Number|parseInt|parseFloat|trim|toLowerCase)$/i.test(calleeTxt)
              ) {
                fetchedRecordVars.add(id.name);
              }
            }
          }
          if (expressionContainsPrincipal(code, init, localPrincipals, customReqPrincipalProps)) {
            localPrincipals.add(id.name);
          }
        }
      }
    });
  };
  propagatePass();
  propagatePass();

  const firstDisclosureLine = findFirstResponseDisclosureLine(code, fn.body, fetchedRecordVars);

  // Check if this function enforces a privileged role guard OR valid ownership/tenant comparison
  const bodyRole = classifyRoleCheckText(nodeText(code, fn.body));
  if (bodyRole.hasPrivilegedRole) {
    return { ownershipVerified: true, unresolvedAuthHelpers };
  }
  // Knowing the account's current password authorises acting on that account.
  if (/\b(?:bcrypt\w*\.compare(?:Sync)?|argon2\.verify|(?:compare|verify|check|match)Password)\([^)]*(?:password|passwd|pwd)/i.test(nodeText(code, fn.body))) {
    return { ownershipVerified: true, unresolvedAuthHelpers };
  }

  const ownCheck = inspectOwnershipComparisons(
    code,
    fn.body,
    localTainted,
    localPrincipals,
    fetchedRecordVars,
    firstDisclosureLine,
    customReqPrincipalProps,
  );
  if (ownCheck.validOwnershipCheck) {
    return { ownershipVerified: true, unresolvedAuthHelpers };
  }

  let candidateSink: DataAccessTraceResult['unverifiedDbSink'] | undefined;
  let incompleteAuthFlaw = ownCheck.flaw;

  const calls: AstNode[] = [];
  walkAst(fn.body, (node) => {
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      calls.push(node);
    }
  });

  for (const call of calls) {
    const callee = call.callee as AstNode | undefined;
    const args = (call.arguments as AstNode[] | undefined) || [];
    if (!callee) continue;

    const callLine = nodeLine(call);
    const callCol = nodeCol(call);
    const callSnippet = nodeText(code, call).slice(0, 140);
    const calleeName =
      callee.type === 'Identifier'
        ? String(callee.name)
        : callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression'
          ? getMemberName(callee) || ''
          : '';

    // 1. Cross-file / local static callee resolution (services, DAOs, AND cross-file authorization helpers!)
    if (depth < graph.budget.maxCallDepth) {
      const resolved = resolveStaticCallee(graph, mod, callee, fn.ownerObject);
      if (resolved && !visitedFns.has(resolved.fn.id)) {
        const argTaintedIndexes: number[] = [];
        const argPrincipalIndexes: number[] = [];

        for (let i = 0; i < args.length; i++) {
          if (expressionReferencesAnyVar(code, args[i], localTainted)) {
            argTaintedIndexes.push(i);
          }
          if (expressionContainsPrincipal(code, args[i], localPrincipals, customReqPrincipalProps)) {
            argPrincipalIndexes.push(i);
          }
        }

        if (argTaintedIndexes.length > 0 || (AUTH_HELPER_NAME_RE.test(calleeName) && argPrincipalIndexes.length > 0)) {
          const nextTainted = new Set<string>();
          const nextPrincipals = new Set<string>();
          for (const idx of argTaintedIndexes) {
            const p = resolved.fn.params[idx];
            if (p?.type === 'Identifier' && typeof p.name === 'string') nextTainted.add(p.name);
            else if (p?.type === 'AssignmentPattern' && (p.left as AstNode | undefined)?.type === 'Identifier') {
              nextTainted.add(String((p.left as AstNode).name));
            }
          }
          for (const idx of argPrincipalIndexes) {
            const p = resolved.fn.params[idx];
            if (p?.type === 'Identifier' && typeof p.name === 'string') nextPrincipals.add(p.name);
            else if (p?.type === 'AssignmentPattern' && (p.left as AstNode | undefined)?.type === 'Identifier') {
              nextPrincipals.add(String((p.left as AstNode).name));
            }
          }

          if (nextTainted.size > 0 || nextPrincipals.size > 0) {
            const nextVisited = new Set(visitedFns);
            nextVisited.add(resolved.fn.id);
            const nextSteps: TaintStep[] = [
              ...stepsSoFar,
              {
                role: 'propagator',
                label: `Forwarded object/principal reference to ${resolved.fn.ownerObject ? `${resolved.fn.ownerObject}.` : ''}${resolved.fn.name}() in ${resolved.fn.file.path}`,
                file: mod.file.path,
                line: callLine,
                snippet: callSnippet,
              },
            ];
            const sub = traceDataAccessInFunction(
              graph,
              resolved.targetMod,
              resolved.fn,
              nextTainted,
              nextPrincipals,
              nextSteps,
              depth + 1,
              nextVisited,
              customReqPrincipalProps,
            );
            unresolvedAuthHelpers.push(...sub.unresolvedAuthHelpers);
            if (sub.ownershipVerified) {
              // Ensure an auth helper call wasn't invoked AFTER response disclosure!
              if (firstDisclosureLine !== null && callLine > firstDisclosureLine) {
                incompleteAuthFlaw = {
                  kind: 'post-disclosure-check',
                  line: callLine,
                  detail: `Authorization helper "${resolved.fn.name}()" at line ${callLine} executes AFTER response disclosure at line ${firstDisclosureLine}.`,
                };
              } else {
                return { ownershipVerified: true, unresolvedAuthHelpers };
              }
            }
            if (sub.incompleteAuthFlaw && !incompleteAuthFlaw) {
              incompleteAuthFlaw = sub.incompleteAuthFlaw;
            }
            if (sub.unverifiedDbSink && !candidateSink) {
              candidateSink = sub.unverifiedDbSink;
            }
          }
        }
      } else if (
        !resolved &&
        calleeName &&
        AUTH_HELPER_NAME_RE.test(calleeName) &&
        args.some((a) => expressionReferencesAnyVar(code, a, localTainted)) &&
        args.some((a) => expressionContainsPrincipal(code, a, localPrincipals, customReqPrincipalProps))
      ) {
        // Unresolved authorization helper (external policy library / dynamic helper) -> record for conservative downgrade!
        unresolvedAuthHelpers.push(`${calleeName}@${mod.file.path}:${callLine}`);
      }
    }

    // 2. Check direct DB/DAO/File data-access sink in this function
    if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
      const mName = getMemberName(callee);
      if (mName && (DB_ACCESS_METHODS.has(mName) || FILE_DOWNLOAD_METHODS.has(mName)) && args.length >= 1) {
        const known = looksLikeDbOrFileReceiver(code, callee.object as AstNode | undefined, code, mName);
        // `Review.findById(id)`: an ORM verb on a capitalised name is a model, wherever the model is defined.
        const byModelName = !known && ORM_METHODS.has(mName) && /^[A-Z]\w*$/.test(nodeText(code, callee.object as AstNode).trim());
        if (!known && !byModelName) continue;
        // Skip Array.prototype.find(cb) where first arg is a callback
        if (
          mName === 'find' &&
          (args[0].type === 'ArrowFunctionExpression' || args[0].type === 'FunctionExpression')
        ) {
          continue;
        }

        const touchesTainted = args.some((a) => expressionReferencesAnyVar(code, a, localTainted));
        if (!touchesTainted) continue;

        // If the DB query ALSO scopes by authenticated principal (ownerId/userId OR tenantId/orgId), ownership/tenant boundary IS enforced!
        const scopedByPrincipal = args.some((a) =>
          expressionContainsPrincipal(code, a, localPrincipals, customReqPrincipalProps),
        );
        if (scopedByPrincipal) {
          return { ownershipVerified: true, unresolvedAuthHelpers };
        }

        if (!candidateSink) {
          candidateSink = {
            file: mod.file,
            line: callLine,
            column: callCol,
            methodName: mName,
            isStateChanging: STATE_CHANGING_DB_METHODS.has(mName),
            byModelName,
            snippet: callSnippet,
            steps: [
              ...stepsSoFar,
              {
                role: 'sink',
                label: FILE_DOWNLOAD_METHODS.has(mName)
                  ? `File access \`.${mName}()\` keyed by untrusted object identifier without ownership check`
                  : `Database lookup \`.${mName}()\` keyed by untrusted object identifier without ownership/tenant predicate`,
                file: mod.file.path,
                line: callLine,
                snippet: callSnippet,
              },
            ],
          };
        }
      }
    }
  }

  return {
    ownershipVerified: false,
    unresolvedAuthHelpers,
    incompleteAuthFlaw,
    unverifiedDbSink: candidateSink,
  };
}

/**
 * Conservative, relationship-aware cross-file BOLA / IDOR analyzer.
 *
 * Traces Request -> Router -> Middleware -> Controller -> Service -> DAO/Repository -> DB/File -> Response
 * across module boundaries with AST-unwrapping principal tracking (supporting TS casts, optional chaining,
 * tenant/org boundaries, cross-file authorization helpers, and incomplete/bypassable authz checks).
 */
export function runCrossFileAuthorizationAnalysis(
  graph: ProjectTaintGraph,
): CrossFileAuthAnalysisResult {
  const detections: RawDetection[] = [];
  const emittedKeys = new Set<string>();
  const provenAuthorizedRoutes: string[] = [];
  let routesAnalyzed = 0;
  let protectedResourceRelationships = 0;
  let routesProvenAuthorized = 0;
  let unresolvedAuthHelpersTotal = 0;

  // Roles exist in this project: at least one route is restricted to some of its users.
  const assessments = graph.expressRoutes.map((route) => assessMiddlewares(route, graph.modulesByPath.get(route.registrationFile)));
  const projectHasRoles = assessments.some((a) => a.hasPrivilegedRoleGuard);
  const functionLevel: { route: ExpressRouteRecord; why: string }[] = [];
  const objectLevel = new Set<ExpressRouteRecord>();
  const flagRoute = (route: ExpressRouteRecord, line: number, ruleId: ExtendedRuleId, why: string) => {
    const mod = graph.modulesByPath.get(route.registrationFile);
    if (!mod) return;
    detections.push({
      ...extendedFinding(ruleId, line),
      title: why,
      engine: 'Layer 3 — Cross-File Authorization & Taint Engine',
      file: route.registrationFile,
      line,
      evidence: buildCodeEvidence(mod.file, line, 'Layer 3 — Cross-File Authorization & Taint Engine'),
    });
  };

  for (const [routeIndex, route] of graph.expressRoutes.entries()) {
    if (graph.budget.abortSignal?.aborted) break;
    if (SKIPPED_PUBLIC_ROUTE_RE.test(route.routePath)) continue;

    const handlerRef = route.handler?.resolved;
    if (!handlerRef) continue;
    routesAnalyzed++;

    const regMod = graph.modulesByPath.get(route.registrationFile);
    const mwAssessment = assessments[routeIndex];
    if (mwAssessment.hasUnknownUnresolved) {
      unresolvedAuthHelpersTotal += mwAssessment.unresolvedNames.length;
    }

    const handlerMod = handlerRef.targetMod;
    const handlerFn = handlerRef.fn;
    const handlerCode = handlerMod.file.content;

    // Case A: Ownership or privileged admin guard verified in middleware -> CLEAN
    if (mwAssessment.hasOwnershipGuard || mwAssessment.hasPrivilegedRoleGuard) {
      routesProvenAuthorized++;
      provenAuthorizedRoutes.push(`${route.registrationFile}:${route.registrationLine}`);
      provenAuthorizedRoutes.push(`${handlerMod.file.path}:${handlerFn.line}`);
      continue;
    }

    if (mwAssessment.hasAuthOnlyGuard && !mwAssessment.hasUnknownUnresolved) {
      const text = nodeText(handlerCode, handlerFn.node);
      const writes = WRITES_RE.test(text);
      const admin = /\/admin\b/i.test(route.routePath) || /(?:^|\/)admin[\w.-]*\.[cm]?[jt]s$|(?:^|\/)admin\/[^/]*rout/i.test(route.registrationFile);
      if (admin && (writes || READS_RE.test(text)) && !classifyRoleCheckText(text).hasPrivilegedRole && !/\.role\b|isAdmin|is_admin|\.admin\b/.test(text)) {
        functionLevel.push({ route, why: 'Administrative Route Requires Only a Signed-In User [admin-path]' });
      } else if (projectHasRoles && route.method !== 'get' && writes && !CALLER_IDENTITY_RE.test(text) && !SELF_SERVICE_RE.test(route.routePath)) {
        functionLevel.push({ route, why: 'Shared Records Changed Without the Role Check Other Routes Use [role-convention]' });
      }
      const spoofed = route.method === 'post' ? ownerFromBody(handlerCode, handlerFn.body) : null;
      if (spoofed !== null) {
        const mod = handlerMod.file;
        detections.push({
          ...extendedFinding('BE-MASS-ASSIGNMENT', spoofed),
          title: 'Record Owner Taken From the Request Body [body-owner]',
          engine: 'Layer 3 — Cross-File Authorization & Taint Engine',
          file: mod.path,
          line: spoofed,
          evidence: buildCodeEvidence(mod, spoofed, 'Layer 3 — Cross-File Authorization & Taint Engine'),
        });
      }
    }

    const routeParams = extractRouteParamNames(route.routePath).filter(isObjectIdentifierParam);
    const isMutatingMethod = route.method === 'post' || route.method === 'put' || route.method === 'patch' || route.method === 'delete';
    const isSensitivePath = SENSITIVE_RESOURCE_PATH_RE.test(route.routePath);

    // Extract untrusted object identifiers from req.params, sensitive req.query, or mutating req.body
    const allowQueryAndBody = mwAssessment.hasAuthOnlyGuard || isSensitivePath;
    const { bindings, directUses } = extractObjectIdBindings(
      handlerCode,
      handlerFn.body,
      routeParams,
      allowQueryAndBody,
      isMutatingMethod,
    );

    if (bindings.length === 0 && directUses.length === 0) {
      // Handler does not read an untrusted object identifier (e.g. uses `req.session.userId` only) -> CLEAN
      continue;
    }

    const principalVars = collectPrincipalVarsInBody(
      handlerCode,
      handlerFn.body,
      mwAssessment.populatedReqProps,
    );
    const hasSecurityBoundary =
      mwAssessment.hasAuthOnlyGuard ||
      mwAssessment.hasNonPrivilegedRoleOnly ||
      principalVars.size > 0;

    const isSensitiveResource =
      isSensitivePath ||
      routeParams.some((p) => SENSITIVE_OBJECT_PARAM_RE.test(p)) ||
      bindings.some((b) => SENSITIVE_OBJECT_PARAM_RE.test(b.paramName)) ||
      directUses.some((d) => SENSITIVE_OBJECT_PARAM_RE.test(d.paramName));

    // Conservative filter: skip unauthenticated read-only GET endpoints on public non-user resources
    // (e.g., GET /posts/:id, GET /products/:id, GET /articles/:id) to avoid noisy public-catalog FPs.
    if (route.method === 'get' && !hasSecurityBoundary && !isSensitiveResource) {
      continue;
    }

    protectedResourceRelationships++;

    const taintedVars = new Set<string>(bindings.map((b) => b.varName));
    for (const d of directUses) taintedVars.add(d.paramName);

    const firstParamLine = bindings[0]?.line ?? directUses[0]?.line ?? handlerFn.line;
    const firstParamName = bindings[0]?.paramName ?? directUses[0]?.paramName ?? routeParams[0] ?? 'id';
    const firstSourceKind = bindings[0]?.sourceKind ?? directUses[0]?.sourceKind ?? 'params';
    const firstParamSnippet =
      bindings[0]?.snippet ?? directUses[0]?.snippet ?? `req.${firstSourceKind}.${firstParamName}`;

    const initialSteps: TaintStep[] = [
      {
        role: 'source',
        label: `Express route ${route.method.toUpperCase()} "${route.routePath}" registered with handler ${handlerFn.ownerObject ? `${handlerFn.ownerObject}.` : ''}${handlerFn.name}`,
        file: route.registrationFile,
        line: route.registrationLine,
        snippet: `${route.routerObject}.${route.method}("${route.routePath}", ...)`,
      },
    ];
    if (mwAssessment.resolvedAuthStep) {
      initialSteps.push(mwAssessment.resolvedAuthStep);
    }
    initialSteps.push({
      role: 'propagator',
      label: `Untrusted object identifier "${firstParamName}" read from req.${firstSourceKind}`,
      file: handlerMod.file.path,
      line: firstParamLine,
      snippet: firstParamSnippet,
    });

    const trace = traceDataAccessInFunction(
      graph,
      handlerMod,
      handlerFn,
      taintedVars,
      principalVars,
      initialSteps,
      0,
      new Set([handlerFn.id]),
      mwAssessment.populatedReqProps,
    );

    if (trace.unresolvedAuthHelpers.length > 0) {
      unresolvedAuthHelpersTotal += trace.unresolvedAuthHelpers.length;
    }

    if (trace.ownershipVerified) {
      routesProvenAuthorized++;
      provenAuthorizedRoutes.push(`${route.registrationFile}:${route.registrationLine}`);
      provenAuthorizedRoutes.push(`${handlerMod.file.path}:${handlerFn.line}`);
      continue;
    }

    // A public demo that deletes by id has no caller to authorise.
    if (trace.unverifiedDbSink?.byModelName && !hasSecurityBoundary) continue;

    if (!trace.unverifiedDbSink) {
      // No reachable DB/file sink -> CLEAN
      continue;
    }

    const isCrossFile =
      route.registrationFile !== handlerMod.file.path ||
      handlerMod.file.path !== trace.unverifiedDbSink.file.path;

    const dedupKey = `${handlerMod.file.path}::bola-idor::${route.method}:${route.routePath}:${firstParamLine}`;
    if (emittedKeys.has(dedupKey)) continue;
    emittedKeys.add(dedupKey);

    // Conservative 5-criteria classification (Stage C4)
    const hasUnresolvedGuard =
      mwAssessment.hasUnknownUnresolved || trace.unresolvedAuthHelpers.length > 0;
    const hasConfirmedBoundary = hasSecurityBoundary || Boolean(trace.incompleteAuthFlaw);
    const hasIncompleteEvidence = hasUnresolvedGuard || !hasConfirmedBoundary;

    const verificationStatus: VerificationStatus = hasIncompleteEvidence
      ? 'Needs Review'
      : 'Strong Evidence';
    const confidence: Confidence = hasIncompleteEvidence ? 'Medium' : 'High';

    const rationaleParts: string[] = [
      `Cross-file authorization analysis traced \`${route.method.toUpperCase()} ${route.routePath}\` (${route.registrationFile}:${route.registrationLine})`,
      `into handler \`${handlerFn.name}\` (${handlerMod.file.path}:${handlerFn.line})`,
      `and data sink \`.${trace.unverifiedDbSink.methodName}()\` (${trace.unverifiedDbSink.file.path}:${trace.unverifiedDbSink.line})`,
      `using untrusted \`req.${firstSourceKind}.${firstParamName}\` without valid object-level or tenant-scoped authorization.`,
    ];
    if (trace.incompleteAuthFlaw) {
      rationaleParts.push(`Incomplete authorization detected: ${trace.incompleteAuthFlaw.detail}`);
    }
    if (mwAssessment.hasNonPrivilegedRoleOnly) {
      rationaleParts.push(
        'Route middleware checks a non-privileged role only, which does not prevent horizontal cross-user access.',
      );
    } else if (mwAssessment.hasAuthOnlyGuard) {
      rationaleParts.push(
        'Authentication middleware verifies login status only and does not check object ownership or tenant scope.',
      );
    }
    if (mwAssessment.hasUnknownUnresolved) {
      rationaleParts.push(
        `Unresolved middleware (${mwAssessment.unresolvedNames.join(', ')}) prevented complete static proof — marked Needs Review.`,
      );
    }
    if (trace.unresolvedAuthHelpers.length > 0) {
      rationaleParts.push(
        `Unresolved authorization helper(s) (${trace.unresolvedAuthHelpers.join(', ')}) prevented complete static proof — marked Needs Review.`,
      );
    }

    // Attach cross-file evidence locations (route registration + unverified DAO/sink) alongside handler evidence
    const additionalEvidence: ReturnType<typeof buildCodeEvidence>[] = [];
    if (regMod && route.registrationFile !== handlerMod.file.path) {
      additionalEvidence.push(
        buildCodeEvidence(
          regMod.file,
          route.registrationLine,
          'Layer 3 — Cross-File Authorization & Taint Engine',
          { note: `Route registration: ${route.method.toUpperCase()} ${route.routePath}` },
        ),
      );
    }
    if (trace.unverifiedDbSink.file.path !== handlerMod.file.path) {
      additionalEvidence.push(
        buildCodeEvidence(
          trace.unverifiedDbSink.file,
          trace.unverifiedDbSink.line,
          'Layer 3 — Cross-File Authorization & Taint Engine',
          {
            column: trace.unverifiedDbSink.column,
            note: `Unscoped data/file sink: .${trace.unverifiedDbSink.methodName}()`,
          },
        ),
      );
    }

    const actionWord = trace.unverifiedDbSink.isStateChanging
      ? 'modifies/deletes'
      : 'retrieves';

    objectLevel.add(route);
    detections.push({
      ruleId: 'BE-BOLA-IDOR',
      vulnFamily: 'bola-idor',
      sinkKey: `bola:${route.method}:${route.routePath}:line:${firstParamLine}`,
      title: `${isCrossFile ? 'Cross-File ' : ''}Missing Object-Level Authorization (BOLA / IDOR) on "${route.routePath}"`,
      description: `Route \`${route.method.toUpperCase()} ${route.routePath}\` ${actionWord} a protected resource via \`.${trace.unverifiedDbSink.methodName}()\` (${trace.unverifiedDbSink.file.path}:${trace.unverifiedDbSink.line}) keyed by untrusted \`req.${firstSourceKind}.${firstParamName}\` without enforcing ownership or tenant isolation.`,
      vulnerabilityCategory: 'Broken Object Level Authorization (BOLA / IDOR)',
      cweId: 'CWE-639',
      owaspCategory: 'A01:2021 Broken Access Control',
      severity: 'High',
      confidence,
      verificationStatus,
      verificationRationale: rationaleParts.join(' '),
      engine: 'Layer 3 — Cross-File Authorization & Taint Engine',
      file: handlerMod.file.path,
      line: firstParamLine,
      column: 1,
      evidence: buildCodeEvidence(
        handlerMod.file,
        firstParamLine,
        'Layer 3 — Cross-File Authorization & Taint Engine',
        { note: `Untrusted object identifier read from req.${firstSourceKind}.${firstParamName}` },
      ),
      additionalEvidence: additionalEvidence.length > 0 ? additionalEvidence : undefined,
      taintPath: trace.unverifiedDbSink.steps,
      perspectives: getRulePerspectives('BE-BOLA-IDOR'),
      userFriendlyExplanation: `This endpoint ${actionWord} records using the \`${firstParamName}\` identifier supplied by the caller without proving the authenticated user or tenant is allowed to access that specific object.`,
      technicalExplanation: rationaleParts.join(' '),
      attackScenario: `An authenticated user replaces \`${firstParamName}\` in \`${route.method.toUpperCase()} ${route.routePath}\` with another user's or tenant's identifier and accesses or alters unauthorized records.`,
      potentialImpact: 'Unauthorized horizontal or cross-tenant access to private customer, financial, or account records.',
      recommendedRemediation:
        'Constrain the repository/database query by BOTH the object identifier and the authenticated owner/tenant identity (`{ _id: id, ownerId: req.user.id }` or `WHERE id = $1 AND tenant_id = $2`), or verify ownership before disclosing or mutating the record.',
      remediationExample: {
        beforeLabel: 'Enforce owner/tenant-scoped lookup',
        afterCode: `const record = await repository.findOne({\n  _id: String(req.${firstSourceKind}.${firstParamName}),\n  ownerId: String(req.user.id),\n});\nif (!record) return res.status(404).json({ error: 'Not found' });`,
      },
      verificationMethod: `Authenticate as User A and invoke \`${route.method.toUpperCase()} ${route.routePath}\` with User B's \`${firstParamName}\`; verify HTTP 403 or 404 is returned.`,
      references: [
        { standard: 'CWE', id: 'CWE-639', label: 'Authorization Bypass Through User-Controlled Key' },
        { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
      ],
      affectedComponents: ['Authorization Middleware', 'Route Handler', 'Database Access Layer'],
    });
  }

  for (const { route, why } of functionLevel) {
    if (!objectLevel.has(route)) flagRoute(route, route.registrationLine, 'BE-MISSING-AUTHZ', why);
  }

  return {
    detections,
    metrics: {
      routesAnalyzed,
      protectedResourceRelationships,
      routesProvenAuthorized,
      unresolvedAuthHelpers: unresolvedAuthHelpersTotal,
    },
    provenAuthorizedRoutes,
  };
}
