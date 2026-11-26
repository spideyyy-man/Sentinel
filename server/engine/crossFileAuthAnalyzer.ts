import type { IngestedFile, TaintStep } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeCol,
  nodeLine,
  nodeText,
  walkAst,
} from './astParser';
import { buildCodeEvidence } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';
import {
  type ExpressRouteRecord,
  type IndexedFunction,
  type ParsedModule,
  type ProjectTaintGraph,
  resolveStaticCallee,
} from './taintGraph';
import { getRulePerspectives } from './threatMappingRegistry';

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
  'updateOne',
  'updateMany',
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

const SKIPPED_PUBLIC_ROUTE_RE =
  /^\/(?:health|healthz|ready|status|metrics|public|static|assets|login|logout|signin|signup|register|favicon|robots|docs|swagger)\b/i;

const KNOWN_ROLE_OR_OWNERSHIP_MW_RE =
  /(?:requireAdmin|isAdmin|adminOnly|requireRole|hasRole|requireOwner|ensureOwner|checkOwnership|authorizeOwner|ensureSelf|requireSelf|checkPermission|hasPermission|canAccess)/i;

const KNOWN_AUTH_ONLY_MW_RE =
  /(?:isLoggedIn|requireAuth|authenticate|ensureAuthenticated|authMiddleware|verifyToken|verifyJwt|expressJwt|passport\.authenticate|protect|checkAuth|requireLogin|requireSession)/i;

const AUTH_PRINCIPAL_EXPR_RE =
  /\b(?:req|request)\.(?:user(?:\.[a-zA-Z0-9_$]+)?|session\.(?:userId|user_id|user(?:\.[a-zA-Z0-9_$]+)?)|auth(?:\.[a-zA-Z0-9_$]+)?)|res\.locals\.(?:user|currentUser)(?:\.[a-zA-Z0-9_$]+)?\b/;

const ROLE_CHECK_EXPR_RE =
  /\b(?:req|request)\.(?:user|session|auth)\.(?:isAdmin|is_admin|admin|role|roles|permissions|scopes)\b|\bisAdmin\b|\bhasRole\s*\(|\bhasPermission\s*\(|\bcheckRole\s*\(/;

const RECORD_OWNER_FIELD_RE =
  /\.(?:userId|user_id|ownerId|owner_id|createdBy|created_by|authorId|author_id|accountId|account_id|memberId|member_id|customerId|customer_id)\b/;

interface MiddlewareAssessment {
  hasAuthOnlyGuard: boolean;
  hasOwnershipGuard: boolean;
  hasRoleGuard: boolean;
  hasUnknownUnresolved: boolean;
  resolvedAuthStep?: TaintStep;
  unresolvedNames: string[];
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
  return /(?:^id$|id$|Id$|_id$|uuid$|slug$|key$|account|user|order|doc|record|profile|allocation|invoice|project)/i.test(
    paramName,
  );
}

function containsAuthenticatedPrincipalComparison(
  code: string,
  bodyNode: AstNode,
  trackedParamVars: Set<string>,
  trackedPrincipalVars: Set<string>,
): boolean {
  let foundOwnershipCheck = false;

  const isPrincipalExpr = (n: AstNode | undefined): boolean => {
    if (!n) return false;
    const txt = nodeText(code, n).trim();
    if (AUTH_PRINCIPAL_EXPR_RE.test(txt)) return true;
    if (n.type === 'Identifier' && typeof n.name === 'string' && trackedPrincipalVars.has(n.name)) {
      return true;
    }
    // Wrapped coercion like `String(req.user.id)` or `Number(currentUserId)`
    if (n.type === 'CallExpression' && Array.isArray(n.arguments) && n.arguments.length >= 1) {
      return isPrincipalExpr(n.arguments[0] as AstNode);
    }
    return false;
  };

  const isParamOrOwnerFieldExpr = (n: AstNode | undefined): boolean => {
    if (!n) return false;
    const txt = nodeText(code, n).trim();
    if (RECORD_OWNER_FIELD_RE.test(txt)) return true;
    if (/\b(?:req|request)\.params\b/.test(txt)) return true;
    if (n.type === 'Identifier' && typeof n.name === 'string' && trackedParamVars.has(n.name)) {
      return true;
    }
    if (n.type === 'CallExpression' && Array.isArray(n.arguments) && n.arguments.length >= 1) {
      return isParamOrOwnerFieldExpr(n.arguments[0] as AstNode);
    }
    return false;
  };

  walkAst(bodyNode, (node) => {
    if (foundOwnershipCheck) return;

    // 1. Direct equality / inequality check comparing untrusted param or fetched owner field against authenticated principal
    if (
      node.type === 'BinaryExpression' &&
      (node.operator === '===' || node.operator === '!==' || node.operator === '==' || node.operator === '!=')
    ) {
      const left = node.left as AstNode | undefined;
      const right = node.right as AstNode | undefined;
      if (
        (isPrincipalExpr(left) && isParamOrOwnerFieldExpr(right)) ||
        (isPrincipalExpr(right) && isParamOrOwnerFieldExpr(left))
      ) {
        foundOwnershipCheck = true;
        return;
      }
    }

    // 2. Method comparison like `record.ownerId.equals(req.user.id)` or `ownerId.toString() === ...`
    if (node.type === 'CallExpression') {
      const callee = node.callee as AstNode | undefined;
      const args = (node.arguments as AstNode[] | undefined) || [];
      if (
        callee?.type === 'MemberExpression' &&
        (getMemberName(callee) === 'equals' || getMemberName(callee) === 'includes' || getMemberName(callee) === 'has') &&
        args.length >= 1
      ) {
        const obj = callee.object as AstNode | undefined;
        if (
          (isPrincipalExpr(obj) && isParamOrOwnerFieldExpr(args[0])) ||
          (isParamOrOwnerFieldExpr(obj) && isPrincipalExpr(args[0]))
        ) {
          foundOwnershipCheck = true;
          return;
        }
      }
    }
  });

  return foundOwnershipCheck;
}

function collectPrincipalVarsInBody(code: string, bodyNode: AstNode): Set<string> {
  const vars = new Set<string>();
  walkAst(bodyNode, (node) => {
    if (node.type !== 'VariableDeclarator') return;
    const id = node.id as AstNode | undefined;
    const init = node.init as AstNode | undefined;
    if (!id || !init) return;
    const initText = nodeText(code, init).trim();

    if (id.type === 'Identifier' && typeof id.name === 'string') {
      if (AUTH_PRINCIPAL_EXPR_RE.test(initText)) {
        vars.add(id.name);
      }
    } else if (id.type === 'ObjectPattern') {
      // e.g., `const { userId } = req.session;` or `const { id: currentUserId } = req.user;`
      if (/^(?:req|request)\.(?:session|user|auth)\b|^res\.locals\.user\b/.test(initText)) {
        for (const p of (id.properties as AstNode[] | undefined) || []) {
          if (p.type !== 'ObjectProperty') continue;
          const keyName = String((p.key as AstNode | undefined)?.name || '');
          const localName = String((p.value as AstNode | undefined)?.name || keyName);
          if (/^(?:id|_id|sub|userId|user_id|uid|accountId)$/i.test(keyName) && localName) {
            vars.add(localName);
          }
        }
      }
    }
  });
  return vars;
}

function assessMiddlewares(route: ExpressRouteRecord, regMod: ParsedModule | undefined): MiddlewareAssessment {
  const result: MiddlewareAssessment = {
    hasAuthOnlyGuard: false,
    hasOwnershipGuard: false,
    hasRoleGuard: false,
    hasUnknownUnresolved: false,
    unresolvedNames: [],
  };

  const allMws = [...(regMod?.routerUseMiddlewares || []), ...route.middlewares];

  for (const mw of allMws) {
    if (mw.resolved) {
      const mwFile = mw.resolved.targetMod.file;
      const mwCode = mwFile.content;
      const mwFn = mw.resolved.fn;
      const mwText = nodeText(mwCode, mwFn.node);
      const principalVars = collectPrincipalVarsInBody(mwCode, mwFn.body);

      if (ROLE_CHECK_EXPR_RE.test(mwText) || KNOWN_ROLE_OR_OWNERSHIP_MW_RE.test(mwFn.name)) {
        result.hasRoleGuard = true;
      }

      if (containsAuthenticatedPrincipalComparison(mwCode, mwFn.body, new Set(), principalVars)) {
        result.hasOwnershipGuard = true;
      }

      // Also check if middleware performs an owner-scoped DB lookup using req.params AND principal
      if (
        /\b(?:req|request)\.params\b/.test(mwText) &&
        (AUTH_PRINCIPAL_EXPR_RE.test(mwText) || principalVars.size > 0) &&
        /\b(?:findOne|findById|findUnique|query|execute|where)\b/.test(mwText)
      ) {
        result.hasOwnershipGuard = true;
      }

      if (
        !result.hasOwnershipGuard &&
        !result.hasRoleGuard &&
        (AUTH_PRINCIPAL_EXPR_RE.test(mwText) ||
          /isAuthenticated|jwt\.verify|authorization/i.test(mwText) ||
          KNOWN_AUTH_ONLY_MW_RE.test(mwFn.name))
      ) {
        result.hasAuthOnlyGuard = true;
        if (!result.resolvedAuthStep) {
          result.resolvedAuthStep = {
            role: 'propagator',
            label: `Middleware "${mwFn.name}" checks session/authentication only (no object ownership check)`,
            file: mwFile.path,
            line: mwFn.line,
            snippet: mwText.split('\n')[0].trim().slice(0, 140),
          };
        }
      }
    } else {
      // Unresolved middleware expression — inspect its name conservatively
      if (KNOWN_ROLE_OR_OWNERSHIP_MW_RE.test(mw.exprText)) {
        result.hasRoleGuard = true;
      } else if (KNOWN_AUTH_ONLY_MW_RE.test(mw.exprText)) {
        result.hasAuthOnlyGuard = true;
      } else if (
        !/^(?:express\.|cors|helmet|morgan|compression|bodyParser|cookieParser|rateLimit|multer|json|urlencoded)/i.test(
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

interface ParamBinding {
  varName: string;
  paramName: string;
  line: number;
  snippet: string;
}

function extractReqParamsBindings(
  code: string,
  bodyNode: AstNode,
  routeParams: string[],
): { bindings: ParamBinding[]; directUses: Array<{ paramName: string; line: number; snippet: string }> } {
  const bindings: ParamBinding[] = [];
  const directUses: Array<{ paramName: string; line: number; snippet: string }> = [];
  const routeParamSet = new Set(routeParams);

  walkAst(bodyNode, (node) => {
    // 1. Variable declarations: `const { userId } = req.params;` or `const id = req.params.id;`
    if (node.type === 'VariableDeclarator') {
      const id = node.id as AstNode | undefined;
      const init = node.init as AstNode | undefined;
      if (!id || !init) return;
      const initText = nodeText(code, init).trim();

      if (id.type === 'ObjectPattern' && /^(?:req|request)\.params$/.test(initText)) {
        for (const p of (id.properties as AstNode[] | undefined) || []) {
          if (p.type !== 'ObjectProperty') continue;
          const keyName = String((p.key as AstNode | undefined)?.name || '');
          const valNode = p.value as AstNode | undefined;
          const target =
            valNode?.type === 'AssignmentPattern' ? (valNode.left as AstNode) : valNode;
          const localName = target?.type === 'Identifier' ? String(target.name) : keyName;
          if (keyName && localName && (routeParamSet.size === 0 || routeParamSet.has(keyName))) {
            bindings.push({
              varName: localName,
              paramName: keyName,
              line: nodeLine(node),
              snippet: nodeText(code, node).slice(0, 120),
            });
          }
        }
      } else if (id.type === 'Identifier' && typeof id.name === 'string') {
        const m = initText.match(/^(?:(?:Number|parseInt|String)\s*\(\s*)?(?:req|request)\.params\.([a-zA-Z0-9_$]+)/);
        if (m && m[1] && (routeParamSet.size === 0 || routeParamSet.has(m[1]))) {
          bindings.push({
            varName: id.name,
            paramName: m[1],
            line: nodeLine(node),
            snippet: nodeText(code, node).slice(0, 120),
          });
        }
      }
    }

    // 2. Direct member accesses: `req.params.userId`
    if (node.type === 'MemberExpression' && !node.computed) {
      const txt = nodeText(code, node).trim();
      const m = txt.match(/^(?:req|request)\.params\.([a-zA-Z0-9_$]+)$/);
      if (m && m[1] && (routeParamSet.size === 0 || routeParamSet.has(m[1]))) {
        directUses.push({
          paramName: m[1],
          line: nodeLine(node),
          snippet: txt,
        });
      }
    }
  });

  return { bindings, directUses };
}

interface DataAccessTraceResult {
  ownershipVerified: boolean;
  unverifiedDbSink?: {
    file: IngestedFile;
    line: number;
    column: number;
    methodName: string;
    snippet: string;
    steps: TaintStep[];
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
    if (txt.includes(`req.params.${v}`) || txt.includes(`request.params.${v}`)) return true;
  }
  return false;
}

function expressionReferencesPrincipal(
  code: string,
  expr: AstNode | undefined,
  principalVars: Set<string>,
): boolean {
  if (!expr) return false;
  const txt = nodeText(code, expr);
  if (AUTH_PRINCIPAL_EXPR_RE.test(txt)) return true;
  if (principalVars.size === 0) return false;
  let matched = false;
  walkAst(expr, (n) => {
    if (matched) return;
    if (n.type === 'Identifier' && typeof n.name === 'string' && principalVars.has(n.name)) {
      matched = true;
    }
  });
  return matched;
}

function looksLikeDbReceiver(code: string, receiverNode: AstNode | undefined, fileContent: string): boolean {
  if (!receiverNode) return false;
  const objText = nodeText(code, receiverNode).trim();
  // Exclude obvious array / map / express / response / HTTP client methods
  if (
    /^(?:res|response|req|request|app|router|headers|params|query|cookies|Math|JSON|Object|Array|String|Number|console|axios|fetch|http|https|got|needle|superagent)$/i.test(
      objText,
    )
  ) {
    return false;
  }
  if (
    /(?:db|pool|knex|prisma|sequelize|mongoose|mongo|col|collection|repo|repository|dao|store|model|table|client|knex|users|orders|allocations|accounts|documents|records|items|profiles|invoices|projects)/i.test(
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
): DataAccessTraceResult {
  const code = mod.file.content;

  // Propagate simple local variable aliases (`const parsedUserId = parseInt(userId)`, `const criteria = { userId }`, `const searchCriteria = () => ...`)
  const localTainted = new Set(taintedVars);
  const localPrincipals = new Set([...principalVars, ...collectPrincipalVarsInBody(code, fn.body)]);

  walkAst(fn.body, (node) => {
    if (node.type === 'VariableDeclarator') {
      const id = node.id as AstNode | undefined;
      const init = node.init as AstNode | undefined;
      if (id?.type === 'Identifier' && typeof id.name === 'string' && init) {
        if (expressionReferencesAnyVar(code, init, localTainted)) {
          localTainted.add(id.name);
        }
        if (expressionReferencesPrincipal(code, init, localPrincipals)) {
          localPrincipals.add(id.name);
        }
      }
    }
  });

  // Check if this function itself enforces ownership or role/admin check!
  if (
    ROLE_CHECK_EXPR_RE.test(nodeText(code, fn.body)) ||
    containsAuthenticatedPrincipalComparison(code, fn.body, localTainted, localPrincipals)
  ) {
    return { ownershipVerified: true };
  }

  let candidateSink: DataAccessTraceResult['unverifiedDbSink'] | undefined;

  // Walk call expressions in this function body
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

    // 1. Check cross-file / local static callee resolution FIRST (e.g., `allocationsDAO.getByUserIdAndThreshold(userId, ...)`)
    if (depth < graph.budget.maxCallDepth) {
      const resolved = resolveStaticCallee(graph, mod, callee, fn.ownerObject);
      if (resolved && !visitedFns.has(resolved.fn.id)) {
        const argTaintedIndexes: number[] = [];
        const argPrincipalIndexes: number[] = [];

        for (let i = 0; i < args.length; i++) {
          if (expressionReferencesAnyVar(code, args[i], localTainted)) {
            argTaintedIndexes.push(i);
          }
          if (expressionReferencesPrincipal(code, args[i], localPrincipals)) {
            argPrincipalIndexes.push(i);
          }
        }

        if (argTaintedIndexes.length > 0) {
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
          }

          if (nextTainted.size > 0) {
            const nextVisited = new Set(visitedFns);
            nextVisited.add(resolved.fn.id);
            const nextSteps: TaintStep[] = [
              ...stepsSoFar,
              {
                role: 'propagator',
                label: `Forwarded route identifier to ${resolved.fn.ownerObject ? `${resolved.fn.ownerObject}.` : ''}${resolved.fn.name}() in ${resolved.fn.file.path}`,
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
            );
            if (sub.ownershipVerified) {
              return { ownershipVerified: true };
            }
            if (sub.unverifiedDbSink && !candidateSink) {
              candidateSink = sub.unverifiedDbSink;
            }
          }
        }
      }
    }

    // 2. Check direct DB/DAO data-access sink in this function
    if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
      const mName = getMemberName(callee);
      if (mName && DB_ACCESS_METHODS.has(mName) && args.length >= 1) {
        if (!looksLikeDbReceiver(code, callee.object as AstNode | undefined, code)) continue;
        // Skip Array.prototype.find(cb) where first arg is a callback
        if (
          mName === 'find' &&
          (args[0].type === 'ArrowFunctionExpression' || args[0].type === 'FunctionExpression')
        ) {
          continue;
        }

        const touchesTainted = args.some((a) => expressionReferencesAnyVar(code, a, localTainted));
        if (!touchesTainted) continue;

        // If the DB query ALSO scopes by authenticated principal (e.g., `WHERE id = $1 AND user_id = $2` or `{ _id: id, ownerId: actorId }`), ownership IS enforced!
        const scopedByPrincipal = args.some((a) =>
          expressionReferencesPrincipal(code, a, localPrincipals),
        );
        if (scopedByPrincipal) {
          return { ownershipVerified: true };
        }

        // Also check SQL string literal or filter object explicitly referencing `req.user` / `req.session`
        const fullCallText = nodeText(code, call);
        if (AUTH_PRINCIPAL_EXPR_RE.test(fullCallText)) {
          return { ownershipVerified: true };
        }

        if (!candidateSink) {
          candidateSink = {
            file: mod.file,
            line: callLine,
            column: callCol,
            methodName: mName,
            snippet: callSnippet,
            steps: [
              ...stepsSoFar,
              {
                role: 'sink',
                label: `Database lookup \`.${mName}()\` keyed by untrusted route parameter without ownership predicate`,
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
    unverifiedDbSink: candidateSink,
  };
}

/**
 * Conservative cross-file BOLA / IDOR analyzer.
 *
 * Traces Express route registrations (`app.get('/allocations/:userId', isLoggedIn, handler)`)
 * across module boundaries through middleware chains, imported/instantiated controller handlers,
 * and downstream services/DAOs to detect missing object-level ownership enforcement while
 * distinguishing own-object session access, cross-file ownership checks, role guards,
 * and incomplete/unresolved middleware chains (`Needs Review`).
 */
export function runCrossFileAuthorizationAnalysis(
  graph: ProjectTaintGraph,
): RawDetection[] {
  const detections: RawDetection[] = [];
  const emittedKeys = new Set<string>();

  for (const route of graph.expressRoutes) {
    if (graph.budget.abortSignal?.aborted) break;
    if (SKIPPED_PUBLIC_ROUTE_RE.test(route.routePath)) continue;

    const routeParams = extractRouteParamNames(route.routePath).filter(isObjectIdentifierParam);
    if (routeParams.length === 0) continue;

    const handlerRef = route.handler?.resolved;
    if (!handlerRef) continue;

    const regMod = graph.modulesByPath.get(route.registrationFile);
    const mwAssessment = assessMiddlewares(route, regMod);

    // Case 3: Ownership or role/admin guard verified in middleware (same file or cross-file) -> CLEAN
    if (mwAssessment.hasOwnershipGuard || mwAssessment.hasRoleGuard) {
      continue;
    }

    // Conservative filter: skip unauthenticated read-only GET endpoints on public non-user resources
    // (e.g., GET /posts/:id, GET /products/:id, GET /articles/:id) to avoid noisy public-catalog FPs.
    const isSensitiveResource =
      /(?:user|account|profile|order|invoice|payment|billing|allocation|contribution|memo|benefit|document|doc|file|record|message|chat|inbox|cart|basket|wallet|card|address|ticket|project|workspace|org|team|member|patient|customer|employee|secret|token|setting|preference|private)/i.test(
        route.routePath,
      ) ||
      routeParams.some((p) =>
        /(?:userId|accountId|ownerId|customerId|orderId|memberId|profileId|invoiceId|allocationId|docId|documentId)/i.test(p),
      );
    if (route.method === 'get' && !mwAssessment.hasAuthOnlyGuard && !isSensitiveResource) {
      continue;
    }

    const handlerMod = handlerRef.targetMod;
    const handlerFn = handlerRef.fn;
    const handlerCode = handlerMod.file.content;

    // Extract untrusted route param bindings in handler
    const { bindings, directUses } = extractReqParamsBindings(handlerCode, handlerFn.body, routeParams);
    if (bindings.length === 0 && directUses.length === 0) {
      // Case 1: Handler does not use untrusted `req.params` (e.g., uses `req.session.userId` instead) -> CLEAN
      continue;
    }

    const taintedVars = new Set<string>(bindings.map((b) => b.varName));
    for (const d of directUses) taintedVars.add(d.paramName);
    const principalVars = collectPrincipalVarsInBody(handlerCode, handlerFn.body);

    const firstParamLine = bindings[0]?.line ?? directUses[0]?.line ?? handlerFn.line;
    const firstParamName = bindings[0]?.paramName ?? directUses[0]?.paramName ?? routeParams[0];
    const firstParamSnippet = bindings[0]?.snippet ?? directUses[0]?.snippet ?? `req.params.${firstParamName}`;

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
      label: `Untrusted object identifier "${firstParamName}" read from req.params`,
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
    );

    if (trace.ownershipVerified || !trace.unverifiedDbSink) {
      // Case 3 (ownership verified in handler/service/DAO) OR no DB lookup reached -> CLEAN
      continue;
    }

    // Only emit when cross-file OR when handler is separate from route registration OR when DB lookup is in a separate DAO/service
    // (Inline same-file routes are also covered accurately here with deeper ownership analysis; correlator deduplicates by file + bola-idor)
    const isCrossFile =
      route.registrationFile !== handlerMod.file.path ||
      handlerMod.file.path !== trace.unverifiedDbSink.file.path;

    const dedupKey = `${handlerMod.file.path}::bola-idor::${firstParamLine}`;
    if (emittedKeys.has(dedupKey)) continue;
    emittedKeys.add(dedupKey);

    const hasIncompleteEvidence = mwAssessment.hasUnknownUnresolved || !mwAssessment.hasAuthOnlyGuard;
    const verificationStatus = hasIncompleteEvidence ? 'Needs Review' : 'Strong Evidence';
    const confidence = hasIncompleteEvidence ? 'Medium' : 'High';

    const rationaleParts: string[] = [
      `Cross-file route analysis traced \`${route.method.toUpperCase()} ${route.routePath}\` (${route.registrationFile}:${route.registrationLine})`,
      `into handler \`${handlerFn.name}\` (${handlerMod.file.path}:${handlerFn.line})`,
      `and database sink \`.${trace.unverifiedDbSink.methodName}()\` (${trace.unverifiedDbSink.file.path}:${trace.unverifiedDbSink.line})`,
      `using untrusted \`req.params.${firstParamName}\` without an observable ownership predicate or role guard.`,
    ];
    if (mwAssessment.hasUnknownUnresolved) {
      rationaleParts.push(
        `Unresolved middleware (${mwAssessment.unresolvedNames.join(', ')}) prevented complete static proof — marked Needs Review.`,
      );
    } else if (mwAssessment.hasAuthOnlyGuard) {
      rationaleParts.push(
        'Authentication middleware verifies login status only and does not check object ownership.',
      );
    }

    detections.push({
      ruleId: 'BE-BOLA-IDOR',
      vulnFamily: 'bola-idor',
      sinkKey: `bola:${route.method}:${route.routePath}:line:${firstParamLine}`,
      title: `${isCrossFile ? 'Cross-File ' : ''}Missing Object-Level Ownership Check (BOLA / IDOR) on "${route.routePath}"`,
      description: `Route \`${route.method.toUpperCase()} ${route.routePath}\` passes untrusted \`req.params.${firstParamName}\` into database query \`.${trace.unverifiedDbSink.methodName}()\` (${trace.unverifiedDbSink.file.path}:${trace.unverifiedDbSink.line}) without verifying that the authenticated user owns the requested object.`,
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
      ),
      taintPath: trace.unverifiedDbSink.steps,
      perspectives: getRulePerspectives('BE-BOLA-IDOR'),
      userFriendlyExplanation: `This endpoint fetches records using the \`${firstParamName}\` parameter from the URL without checking whether the logged-in user is allowed to access that record.`,
      technicalExplanation: `The route \`${route.method.toUpperCase()} ${route.routePath}\` extracts \`req.params.${firstParamName}\` and forwards it to \`${trace.unverifiedDbSink.file.path}:${trace.unverifiedDbSink.line}\` without comparing it to the authenticated session/user identity or scoping the query by owner ID.`,
      attackScenario: `An authenticated user replaces \`${firstParamName}\` in \`${route.routePath}\` with another user's identifier and retrieves or modifies records belonging to other accounts.`,
      potentialImpact: 'Unauthorized horizontal access to other users’ private data or account records.',
      recommendedRemediation:
        'Verify object ownership against the authenticated session/user identity (`req.session.userId` / `req.user.id`) before querying, or scope the database query directly by the authenticated user ID rather than trusting `req.params`.',
      remediationExample: {
        beforeLabel: 'Enforce authenticated user identity',
        afterCode: `if (String(req.params.${firstParamName}) !== String(req.session.userId)) {\n  return res.status(403).json({ error: 'Forbidden' });\n}`,
      },
      verificationMethod: `Authenticate as User A and request \`${route.routePath}\` with User B's \`${firstParamName}\`; verify HTTP 403 or 404 is returned.`,
      references: [
        { standard: 'CWE', id: 'CWE-639', label: 'Authorization Bypass Through User-Controlled Key' },
        { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
      ],
      affectedComponents: ['Authorization Middleware', 'Route Handler', 'Database Access Layer'],
    });
  }

  return detections;
}
