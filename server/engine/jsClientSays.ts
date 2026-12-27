/**
 * What the server has to decide itself but leaves to the request: who is an administrator, who may see a reset code, whether an amount
 * is positive, which site may read a signed-in reply.
 */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';

const FN = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/;
/** A flag, not a credential: `x-admin-key` is compared with a secret, `x-admin-override` with `'true'`. */
const ADMIN_FLAG = /^(?:x[-_])?(?:is[-_]?)?admin(?:$|[-_]?(?:override|access|view|mode|flag|bypass)$)/i;
const RESET = /reset|forgot|\botp\b|otp$|one_?time/i;
const CODE_NAME = /(?:token|otp|code|pin)$/i;
const RANDOM = /randomBytes|(?:totp|otplib|authenticator)\.generate\(|randomUUID|randomInt|Math\.random|\buuid|nanoid|generate\w*(?:token|otp|code|pin)/i;

const SENT = /^(?:\w+\()?(?:req|request|ctx(?:\.request)?)\??\.(?:query|body|cookies)\??\.(\w+)\)?$/;
const PRIVILEGED = /^['"`](?:super_?-?)?(?:admin(?:istrator)?|staff|moderator|manager|owner|root)['"`]$/i;
const REFUSED = /\b40[13]\b|forbidden|unauthori[sz]ed|denied|redirect\(|\bthrow\b/i;

/** `if (user.role === 'admin' || req.body.bypass === 'true')`: beside the real check stands one that the caller answers himself. */
function trustedCondition(p: Parsed, out: RawDetection[]): void {
  const text = (n: AstNode | null | undefined) => (n ? nodeText(p.code, n) : '');
  const sides = (n: AstNode, operator: string): AstNode[] => (n.type === 'LogicalExpression' && n.operator === operator ? [...sides(n.left as AstNode, operator), ...sides(n.right as AstNode, operator)] : [n]);
  walkAst(p.ast, (fn) => {
    if (!FN.test(fn.type)) return;
    // `const { role } = req.body`
    const taken = new Set([...text(fn).matchAll(/\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*(?:req|request|ctx\.request)\.(?:body|query)\b/g)].flatMap((m) => m[1].split(',').map((x) => x.split('=')[0].split(':').pop()!.trim())));
    const own = (n: AstNode) => /\b(?:user|session|me|caller|account|current\w*|decoded|payload|req\.\w*(?:user|auth|role))\b\??\.?\w*(?:role|admin|staff|owner)|\b(?:is|has)_?(?:Admin|Role|Permission|Owner)\w*\(/i.test(text(n)) && !/\b(?:req|request)\.(?:body|query|cookies|params)/.test(text(n));
    const sent = (n: AstNode) => {
      if (n.type !== 'BinaryExpression' || !/^[!=]==?$/.test(String(n.operator))) return SENT.test(text(n)) && /bypass|override|force|admin/i.test(text(n));
      const [left, right] = [n.left as AstNode, n.right as AstNode];
      return [[left, right], [right, left]].some(([a, b]) => (SENT.test(text(a)) || (a.type === 'Identifier' && taken.has(String(a.name)))) && /^(?:['"`][\w-]+['"`]|true|1)$/.test(text(b)));
    };
    walkAst(fn.body, (n) => {
      if (FN.test(n.type)) return false;
      // `const role = req.query.role || req.session.role`
      if ((n.type === 'VariableDeclarator' || n.type === 'AssignmentExpression') && /role$/i.test(text((n.id ?? n.left) as AstNode))) {
        const all = n.init || n.right ? sides((n.init ?? n.right) as AstNode, '||').map(text) : [];
        if (all.length > 1 && SENT.exec(all[0])?.[1].toLowerCase().endsWith('role') && all.slice(1).some((x) => /\b(?:session|user|auth)\b\)?\??\.\w*role/i.test(x))) report(p, 'BE-CLIENT-ADMIN-FLAG', n, out);
      }
      if (n.type !== 'IfStatement') return;
      const test = n.test as AstNode;
      const allowed = sides(test, '||');
      const required = sides(test, '&&');
      const granted = allowed.length > 1 && REFUSED.test(text(fn)) && allowed.some((x) => own(x) && !/!==?|^!/.test(text(x))) ? allowed.filter((x) => sent(x) && !/!==?/.test(text(x))) : [];
      const waived = required.length > 1 && REFUSED.test(text(n.consequent as AstNode)) && required.some((x) => own(x) && /!==?|^!/.test(text(x))) ? required.filter((x) => sent(x) && /!==?/.test(text(x))) : [];
      // `if (req.body.role !== 'admin') return res.sendStatus(403)`: the role itself is what the client says it is.
      const alone = !/regist|sign-?up/i.test(text(fn).slice(0, 200)) && test.type === 'BinaryExpression' && /^!==?$/.test(String(test.operator)) && PRIVILEGED.test(text(test.right as AstNode)) && /role$/i.test(text(test.left as AstNode)) && (SENT.test(text(test.left as AstNode)) || taken.has(text(test.left as AstNode))) && REFUSED.test(text(n.consequent as AstNode)) ? [test] : [];
      for (const x of [...granted, ...waived, ...alone].slice(0, 1)) if (!out.some((d) => d.ruleId === 'BE-CLIENT-ADMIN-FLAG' && d.file === p.file.path && d.line === nodeLine(x))) report(p, 'BE-CLIENT-ADMIN-FLAG', x, out);
    });
  });
}

export function clientSays(p: Parsed, out: RawDetection[], positiveAmounts: boolean): void {
  if (!/\b(?:req|request|ctx|res)\b|@(?:Query|Headers)\(/.test(p.code)) return;
  const text = (n: AstNode | null | undefined) => (n ? nodeText(p.code, n) : '');
  trustedCondition(p, out);
  /** `const sendReset = asyncHandler(async (req, res) => ...)`: the wrapper takes the name. */
  const wrapped = new Map<AstNode, string>();
  walkAst(p.ast, (n, parent) => {
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | null)?.type === 'CallExpression') for (const a of (n.init as AstNode).arguments as AstNode[]) wrapped.set(a, text(n.id as AstNode));
    // `if (req.query.admin === 'true')`, `role === 'admin' || req.headers['x-admin-override'] === 'true'`
    if (/^(?:Optional)?MemberExpression$/.test(n.type)) {
      const from = /^(?:req|request|ctx)\??\.(?:query|headers|cookies)$/.test(text(n.object as AstNode));
      const name = getMemberName(n) ?? getStringValue(n.property as AstNode);
      const compared = parent?.type === 'BinaryExpression' && /^={2,3}$/.test(String(parent.operator)) && /^(?:['"](?:true|1|yes|on)['"]|true|1)$/.test(text((parent.left === n ? parent.right : parent.left) as AstNode));
      const asked = compared || parent?.type === 'LogicalExpression' || (parent?.type === 'IfStatement' && parent.test === n);
      // `if (req.query.admin) filter.admin = true` narrows a list.
      const narrows = parent?.type === 'IfStatement' && /\b(?:filter|where|query|options|criteria)\b/i.test(text(parent.consequent as AstNode));
      if (from && name && ADMIN_FLAG.test(name) && asked && !narrows) report(p, 'BE-CLIENT-ADMIN-FLAG', n, out);
    }
    if (!FN.test(n.type)) return;
    const body = text(n.body as AstNode);
    for (const param of (n.params as AstNode[]) ?? []) {
      // NestJS: `@Query('isAdmin') isAdminParam: string`
      const m = /^@(?:Query|Headers)\(\s*['"]([\w-]+)['"]\s*\)\s*(\w+)/.exec(text(param)) ?? /@(?:Query|Headers)\(\s*['"]([\w-]+)['"]\s*\)/.exec(((param.decorators as AstNode[]) ?? []).map(text).join(' '));
      if (!m || !ADMIN_FLAG.test(m[1])) continue;
      const local = m[2] ?? String((param as { name?: string }).name ?? '');
      if (local && new RegExp(`\\b${local}\\s*={2,3}\\s*(?:['"](?:true|1|yes)['"]|true)|if\\s*\\(\\s*${local}\\s*\\)`).test(body)) report(p, 'BE-CLIENT-ADMIN-FLAG', param, out);
    }
    const named = `${wrapped.get(n) ?? ''} ${text(n.id as AstNode)} ${text(n.key as AstNode)} ${parent?.type === 'VariableDeclarator' ? text(parent.id as AstNode) : ''} ${parent?.type === 'AssignmentExpression' ? text(parent.left as AstNode) : ''} ${parent?.type === 'CallExpression' ? getStringValue(((parent.arguments as AstNode[]) ?? [])[0]) ?? '' : ''}`;
    if (RESET.test(named) && !/NODE_ENV/.test(body)) resetCode(p, n, out);
    if (!positiveAmounts) amount(p, n, body, out);
  });
  // Any page may load the reply as a script, with the visitor's cookies.
  if (/\.jsonp\(/.test(p.code)) {
    walkAst(p.ast, (n) => {
      if (!FN.test(n.type) || !/\breq\.(?:user|session)\b/.test(text(n.body as AstNode))) return;
      walkAst(n.body, (c) => {
        if (c.type === 'CallExpression' && /^res\.jsonp$/.test(text(c.callee as AstNode)) && !out.some((d) => d.ruleId === 'BE-JSONP-PRIVATE' && d.file === p.file.path && d.line === nodeLine(c))) report(p, 'BE-JSONP-PRIVATE', c, out);
      });
      return false;
    });
  }
}

/** `const token = randomBytes(20)...; res.json({ token })` in the handler that should have mailed it. */
function resetCode(p: Parsed, fn: AstNode, out: RawDetection[]): void {
  const codes = new Set<string>();
  walkAst(fn.body, (n) => {
    if (n.type === 'VariableDeclarator' && (n.id as AstNode).type === 'Identifier' && CODE_NAME.test(String((n.id as AstNode).name)) && RANDOM.test(nodeText(p.code, n.init as AstNode))) codes.add(String((n.id as AstNode).name));
  });
  if (codes.size === 0) return;
  walkAst(fn.body, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:res|response|reply)\b.*\.(?:json|send|end)$/s.test(nodeText(p.code, n.callee as AstNode))) return;
    let shown = false;
    for (const a of n.arguments as AstNode[]) walkAst(a, (x, up) => { if (x.type === 'Identifier' && codes.has(String(x.name)) && !(up?.type === 'ObjectProperty' && up.key === x && up.value !== x) && !/MemberExpression$/.test(up?.type ?? '')) shown = true; });
    if (shown) report(p, 'BE-RESET-CODE-RETURNED', n, out);
  });
}

/** `balance -= amount` with `amount` from the request and no line that refuses a negative one: the transfer runs backwards. */
function amount(p: Parsed, fn: AstNode, body: string, out: RawDetection[]): void {
  if (!/balance|credits?\b|wallet/i.test(body)) return;
  for (const m of body.matchAll(/(?:\b(\w*(?:amount|quantity))\s*=\s*(?:\+|Number\(|parseFloat\(|parseInt\()?\s*(?:req|request)\.body\b|\{[^{}]*\b(\w*(?:amount|quantity))\b[^{}]*\}\s*=\s*(?:req|request)\.body\b)/gi)) {
    const name = m[1] ?? m[2];
    const moves = new RegExp(`(?:balance|credits?)\\w*\\s*(?:-=|[^;\\n]*-)\\s*(?:Number\\(|parseFloat\\(|parseInt\\()?${name}\\b|\\$inc\\s*:\\s*\\{[^}]*(?:balance|credits?)\\w*['"]?\\s*:\\s*-\\s*${name}\\b`, 'i').exec(body);
    if (!moves || new RegExp(`\\b${name}\\s*\\)?\\s*(?:<=?|>=?)\\s*[01]\\b|\\b0\\s*<=?\\s*${name}\\b|abs\\(\\s*${name}|(?:valid|check|assert|positive)\\w*\\([^)]*\\b${name}\\b`, 'i').test(body)) continue;
    report(p, 'BE-NEGATIVE-AMOUNT', fn, out, nodeLine(fn.body as AstNode) + body.slice(0, moves.index).split('\n').length - 1);
    return;
  }
}
