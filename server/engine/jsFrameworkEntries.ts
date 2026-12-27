/**
 * Request handlers that receive untrusted input without an Express `req`:
 * NestJS decorated parameters, GraphQL resolver arguments, Next.js route handlers, server actions and pages.
 */
import { type AstNode, getStringValue, nodeLine, nodeText, walkAst } from './astParser';

/** `typed`: another service of the same project fills in a declared type. */
export interface EntrySeed { name: string; label: string; line: number; typed?: boolean; schema?: AstNode; key?: string }
export interface FrameworkEntry {
  seeds: EntrySeed[];
  /** A protected handler that never looks at who is calling: a lookup by id alone inside it is an IDOR. */
  unowned: boolean;
  /** Name of the parameter that holds the HTTP request, when it is not called `req`. */
  request?: string;
  /** `@Redirect()` handler. */
  redirects?: boolean;
}

/** The handler compares or filters by the caller: a bare `if (!session)` does not count. */
const IDENTITY = /\b(?:user|userId|currentUser|viewer|ownerId|authorId|tenantId|isAdmin|role|roles|permissions?|authorize\w*|can[A-Z]\w*)\b|\b(?:session|claims)\??\.\w+/;
const AUTH_CALL = /\b(?:getSession|getServerSession|currentUser|requireAuth|requireUser|verifySession|auth)\s*\(/;
const PROJECT_AUTH = /\b(?:getSession|getServerSession|next-auth|@clerk|passport|jsonwebtoken)\b|\bauth\(\)|@UseGuards|\b(?:context|ctx)\??\.user\b/;
const NEST_SOURCES: Record<string, string> = { Body: 'req.body', Query: 'req.query', Param: 'req.params', Headers: 'req.headers', Args: 'req.body', Payload: 'req.body (message)', MessageBody: 'req.body (message)' };
/** Handlers that a gRPC call or a broker message reaches: the first plain parameter is the sender's. */
const NEST_MESSAGE = /^(?:GrpcMethod|GrpcStreamMethod|MessagePattern|EventPattern|SubscribeMessage)$/;
/** The resolver signature every GraphQL server shares: `(parent, args, context)`. */
const isResolver = (names: string[]) => /^(?:_+|_?(?:parent|root|obj|source|parentValue))$/.test(names[0] ?? '') && (/^_?args$/.test(names[1] ?? '') || /^_?(?:context|ctx|info)$/.test(names[2] ?? ''));
/** A job the application itself put on its own queue. */
export const QUEUED_JOB = 'req.body (queued job)';
/** Arguments of a tool that a language model calls. */
export const MODEL_TOOL = 'req.body (tool argument chosen by a model)';
const HTTP_EXPORT = /^(?:GET|POST|PUT|PATCH|DELETE)$/;

/** Nest guards that load the record named in the address and decide by its owner, password or token. */
export function guardsOfRecords(sources: string[]): Set<string> {
  const found = new Set<string>();
  for (const s of sources) {
    if (!/\bcanActivate\b/.test(s)) continue;
    for (const part of s.split(/(?=\bclass\s+\w+)/).slice(1)) {
      if (/\bcanActivate\b/.test(part) && /\bparams\b/.test(part) && /\.(?:find|get|load|query)\w*\(/.test(part) && /(?:creator|owner|author|user|tenant)_?Id\b|passw|[tT]oken\b/.test(part) && /\bthrow\b|return\s+false/.test(part)) found.add(/\w+/.exec(part.slice(5))![0]);
    }
  }
  return found;
}

export function usesAuthentication(sources: string[]): boolean {
  return sources.some((s) => PROJECT_AUTH.test(s));
}

const decorators = (n: AstNode) => ((n.decorators as AstNode[] | undefined) ?? []).map((d) => d.expression as AstNode);
const decoratorName = (e: AstNode) => String(((e.callee as AstNode | undefined) ?? e).name ?? '');

/** Local names bound by a parameter: `x`, `x = 1`, `{ a, b: c, ...rest }`. */
function boundNames(p: AstNode | undefined): string[] {
  if (!p) return [];
  if (p.type === 'Identifier') return [String(p.name)];
  if (p.type === 'AssignmentPattern') return boundNames(p.left as AstNode);
  if (p.type === 'RestElement') return boundNames(p.argument as AstNode);
  if (p.type === 'ObjectPattern') return ((p.properties as AstNode[]) ?? []).flatMap((x) => boundNames((x.value ?? x.argument) as AstNode));
  return [];
}

/** `{...} satisfies Actions` */
const unwrapObject = (n: AstNode | undefined): AstNode | undefined => (n?.type.startsWith('TS') ? unwrapObject(n.expression as AstNode) : n?.type === 'ObjectExpression' ? n : undefined);

export function findFrameworkEntries(ast: AstNode, code: string, filePath: string, hasAuth: boolean, graphqlRoots: Set<string> = new Set(), recordGuards: Set<string> = new Set()): Map<AstNode, FrameworkEntry> {
  const entries = new Map<AstNode, FrameworkEntry>();
  const path = filePath.replace(/\\/g, '/');
  const add = (fn: AstNode, params: (AstNode | undefined)[], label: string, protectedRead: boolean) => {
    const seeds = params.flatMap((p) => boundNames(p).map((name) => ({ name, label, line: nodeLine(p!) })));
    const body = nodeText(code, fn.body as AstNode);
    const mutates = /\.(?:delete|update|destroy|remove)\w*\s*\(/.test(body);
    entries.set(fn, { seeds, unowned: hasAuth && (protectedRead || mutates) && !IDENTITY.test(body) });
  };
  const params = (fn: AstNode) => (fn.params as AstNode[] | undefined) ?? [];

  const program = ast.program as AstNode | undefined;
  const serverActions = ((program?.directives as AstNode[] | undefined) ?? []).some((d) => (d.value as AstNode | undefined)?.value === 'use server');
  const isRoute = /(?:^|\/)app\/(?:.*\/)?route\.[jt]sx?$/.test(path);
  const isPage = /(?:^|\/)app\/(?:.*\/)?(?:page|layout)\.[jt]sx?$/.test(path);
  // Remix / React Router routes and SvelteKit endpoints run on the server and get the request inside one object.
  const isLoaderFile = /(?:^|\/)app\/(?:routes\/.*|root|entry\.server)\.[jt]sx?$|(?:^|\/)\+(?:server|page\.server|layout\.server)\.[jt]s$/.test(path);
  const loader = (fn: AstNode) => {
    const bag = params(fn)[0];
    const parts = bag?.type === 'ObjectPattern' ? ((bag.properties as AstNode[]) ?? []) : [];
    const part = (key: string) => parts.find((p) => (p.key as AstNode | undefined)?.name === key)?.value as AstNode | undefined;
    add(fn, [part('params')], 'req.params', AUTH_CALL.test(nodeText(code, fn)));
    const address = part('url');
    if (address) entries.get(fn)!.seeds.push({ name: String(address.name), label: 'req.query', line: nodeLine(address) });
    entries.get(fn)!.request = String(part('request')?.name ?? 'request');
  };
  for (const stmt of (program?.body as AstNode[] | undefined) ?? []) {
    if (!/^Export(?:Named|Default)Declaration$/.test(stmt.type)) continue;
    const decl = stmt.declaration as AstNode | undefined;
    const declared = decl?.type === 'VariableDeclaration'
      ? ((decl.declarations as AstNode[]) ?? []).map((d) => ({ name: String((d.id as AstNode).name), fn: d.init as AstNode | undefined }))
      : [{ name: String((decl?.id as AstNode | undefined)?.name ?? ''), fn: decl }];
    for (const { name, fn } of declared) {
      // `export const actions = { default: async ({ request }) => ... }`
      if (isLoaderFile && name === 'actions' && fn) for (const p of (unwrapObject(fn)?.properties as AstNode[] | undefined) ?? []) { const run = (p.type === 'ObjectMethod' ? p : p.value) as AstNode | undefined; if (run && /Function|ObjectMethod/.test(run.type)) loader(run); }
      if (!fn || !/Function/.test(fn.type)) continue;
      if (serverActions) add(fn, params(fn), 'req.body', AUTH_CALL.test(nodeText(code, fn)));
      else if (isLoaderFile && /^(?:loader|action|load|GET|POST|PUT|PATCH|DELETE)$/.test(name)) loader(fn);
      else if (isRoute && HTTP_EXPORT.test(name)) add(fn, [params(fn)[1]], 'req.params', AUTH_CALL.test(nodeText(code, fn)));
      else if (isPage && stmt.type === 'ExportDefaultDeclaration') add(fn, [params(fn)[0]], 'req.query', false);
    }
  }

  // Messages: a socket, broker or job handler receives what a client or another service sent.
  const sockets = /['"](?:ws|express-ws|socket\.io|uWebSockets\.js)['"]|\.ws\(\s*['"]\//.test(code);
  const brokers = /['"](?:amqplib|amqp-connection-manager|kafkajs|bullmq|bull|bee-queue|mqtt|nats|sqs-consumer|redis|ioredis)['"]/.test(code);
  const message = (fn: AstNode | undefined, index: number, label = 'req.body (message)') => {
    if (fn && /^(?:Arrow)?FunctionExpression$/.test(fn.type)) add(fn, [params(fn)[index]], label, false);
  };
  // The application queued the job itself; nobody is signed in while it runs.
  const job = (fn: AstNode | undefined) => {
    message(fn, 0, QUEUED_JOB);
    if (fn && entries.has(fn)) entries.get(fn)!.unowned = false;
  };
  if (sockets || brokers) {
    walkAst(ast, (n) => {
      if (n.type === 'CallExpression') {
        const callee = n.callee as AstNode;
        const method = callee.type === 'MemberExpression' ? String((callee.property as AstNode).name ?? '') : '';
        const list = (n.arguments as AstNode[]) ?? [];
        const event = getStringValue(list[0]) ?? '';
        if (method === 'consume') message(list[1], 0);
        // `socket.on('message', (data) => ...)`, socket.io events, `mqtt.on('message', (topic, payload) => ...)`.
        if (method === 'on' && !/^(?:error|close|open|connect|connection|disconnect|end|exit|ready|drain|listening|finish)$/.test(event)) {
          const receiver = nodeText(code, callee.object as AstNode);
          if (sockets && /socket|ws|conn|client|peer/i.test(receiver) && !/server|wss|^io$/i.test(receiver)) message(list[1], 0);
          if (brokers && event === 'message') message(list[1], /mqtt/.test(code) ? 1 : 0);
        }
        if (method === 'process' && brokers) job(list[list.length - 1]);
      }
      if (n.type === 'ObjectProperty' && (n.key as AstNode).name === 'eachMessage') message(n.value as AstNode, 0);
      if (n.type === 'ObjectMethod' && (n.key as AstNode).name === 'eachMessage') add(n, [params(n)[0]], 'req.body (message)', false);
      if (n.type === 'NewExpression' && brokers && /^Worker$/.test(nodeText(code, n.callee as AstNode))) job((n.arguments as AstNode[])[1]);
    });
  }

  /** Functions of an object, written in place or by name. */
  let functions: Map<string, AstNode> | undefined;
  const members = (obj: AstNode): AstNode[] => ((obj.properties as AstNode[]) ?? []).flatMap((prop) => {
    const value = prop.type === 'ObjectMethod' ? prop : (prop.value as AstNode | undefined);
    if (value?.type !== 'Identifier') return value && /Function|ObjectMethod/.test(value.type) ? [value] : [];
    if (!functions) {
      functions = new Map();
      walkAst(ast, (f) => {
        const [id, fn] = f.type === 'FunctionDeclaration' ? [f.id, f] : f.type === 'VariableDeclarator' ? [f.id, f.init] : [];
        if ((id as AstNode | undefined)?.name && /Function/.test((fn as AstNode | undefined)?.type ?? '')) functions!.set(String((id as AstNode).name), fn as AstNode);
      });
    }
    const fn = functions.get(String(value.name));
    return fn ? [fn] : [];
  });
  // Who may call it is settled by the schema or a wrapper, which this file does not show.
  const resolver = (fn: AstNode, index: number) => {
    add(fn, [params(fn)[index]], 'req.params (GraphQL argument)', false);
    entries.get(fn)!.unowned = false;
  };
  const isFunction = (fn: AstNode | undefined) => Boolean(fn && /^(?:Arrow)?FunctionExpression$/.test(fn.type));

  /** What a language model puts into a tool call follows any text it has read, so it is no safer than a request. */
  const modelTool = (fn: AstNode | undefined, schema: AstNode | undefined) => {
    const given = fn && params(fn)[0];
    // Running the commands it is given is the purpose of a shell tool.
    if (!given || entries.has(fn) || !schema || /\b(?:command|cmd|script|shell|sql|query)\s*:/i.test(nodeText(code, schema))) return;
    const names = given.type === 'ObjectPattern' ? ((given.properties as AstNode[]) ?? []).flatMap((p) => boundNames((p.value ?? p.argument) as AstNode).map((name) => ({ name, key: String((p.key as AstNode | undefined)?.name ?? '') }))) : boundNames(given).map((name) => ({ name, key: '' }));
    entries.set(fn, { seeds: names.map((x) => ({ ...x, label: MODEL_TOOL, line: nodeLine(given), schema })), unowned: false });
  };
  const usesModelTools = /['"](?:ai|@openai\/agents\w*|@langchain\/[\w/]+|langchain[\w/]*|@modelcontextprotocol\/[\w./-]+|@mastra\/[\w/]+|@anthropic-ai\/[\w/-]+|genkit|fastmcp)['"]/.test(code);

  walkAst(ast, (n) => {
    // `tool({ parameters: z.object({…}), execute: async (args) => … })`, `server.tool('name', { … }, async (args) => …)`
    if (usesModelTools && n.type === 'CallExpression') {
      const list = (n.arguments as AstNode[]) ?? [];
      const callee = nodeText(code, n.callee as AstNode);
      const schemaOf = (o: AstNode | undefined) => ((o?.properties as AstNode[] | undefined) ?? []).find((p) => /^(?:parameters|inputSchema|schema|input)$/.test(String((p.key as AstNode | undefined)?.name)))?.value as AstNode | undefined;
      const options = list.find((a) => a.type === 'ObjectExpression' && schemaOf(a));
      if (/^(?:\w*[tT]ool|\w+\.(?:tool|registerTool|addTool|defineTool))$/.test(callee)) {
        const run = ((options?.properties as AstNode[] | undefined) ?? []).find((p) => /^(?:execute|handler|func|run)$/.test(String((p.key as AstNode | undefined)?.name)));
        const last = list[list.length - 1];
        modelTool(run ? (run.type === 'ObjectMethod' ? run : run.value as AstNode) : isFunction(last) ? last : isFunction(list[0]) ? list[0] : undefined, schemaOf(options) ?? list.slice(1).find((a) => a.type === 'ObjectExpression'));
      }
    }
    // `app.get('/x', (request_, reply) => ...)`, `http.createServer((q, s) => ...)`, `server.on('request', ...)`
    if (n.type === 'CallExpression') {
      const callee = n.callee as AstNode;
      const method = callee.type === 'MemberExpression' ? String((callee.property as AstNode).name ?? '') : String(callee.name ?? '');
      const list = (n.arguments as AstNode[]) ?? [];
      const routed = /^(?:get|post|put|patch|delete|all|use)$/.test(method) && callee.type === 'MemberExpression' && (method === 'use' || getStringValue(list[0])?.startsWith('/') || list[0]?.type === 'RegExpLiteral');
      const served = (method === 'createServer' && /['"](?:node:)?https?['"]/.test(code)) || (method === 'on' && getStringValue(list[0]) === 'request');
      if (routed || served) {
        for (const fn of list.filter(isFunction)) {
          const names = params(fn).map((p) => boundNames(p)[0] ?? '');
          // An error handler has the error first.
          const request = names.length === 4 ? names[1] : names.length >= 2 ? names[0] : '';
          if (request && !/^(?:req|request|ctx|c|context|err|error)$/.test(request)) entries.set(fn, { seeds: entries.get(fn)?.seeds ?? [], unowned: entries.get(fn)?.unowned ?? false, request });
        }
      }
    }
    // `rootValue` of a GraphQL server: every member receives the client's arguments first.
    const root = n.type === 'ObjectProperty' && (n.key as AstNode).name === 'rootValue' ? (n.value as AstNode)
      : n.type === 'VariableDeclarator' && graphqlRoots.has(String((n.id as AstNode).name)) ? (n.init as AstNode | undefined)
        : n.type === 'AssignmentExpression' && graphqlRoots.has(String(((n.left as AstNode).property as AstNode | undefined)?.name)) ? (n.right as AstNode) : undefined;
    if (root?.type === 'ObjectExpression') for (const fn of members(root)) resolver(fn, 0);
    if (/^(?:FunctionDeclaration|(?:Arrow)?FunctionExpression|ObjectMethod|ClassMethod)$/.test(n.type) && !entries.has(n) && isResolver(params(n).map((p) => String(p.name ?? '')))) {
      resolver(n, 1);
    }
    if (n.type === 'ClassDeclaration') {
      const guarded = decorators(n).some((d) => decoratorName(d) === 'UseGuards');
      for (const m of ((n.body as AstNode).body as AstNode[]) ?? []) {
        if (m.type !== 'ClassMethod') continue;
        const seeds: EntrySeed[] = [];
        for (const p of params(m)) {
          for (const d of decorators(p)) {
            const label = NEST_SOURCES[decoratorName(d)];
            // A validation pipe such as ParseIntPipe turns the value into something else.
            const piped = ((d.arguments as AstNode[] | undefined) ?? []).some((a) => /Pipe\b/.test(nodeText(code, a)));
            if (label && !piped) seeds.push(...boundNames(p).map((name) => ({ name, label, line: nodeLine(p) })));
          }
        }
        if (decorators(m).some((d) => NEST_MESSAGE.test(decoratorName(d))) && params(m)[0] && decorators(params(m)[0]).length === 0) {
          const typed = decorators(m).some((d) => /^(?:Message|Event)Pattern$/.test(decoratorName(d))) && /:\s*(?!any\b|unknown\b|object\b|Record\b|Object\b)[\w{]/.test(nodeText(code, params(m)[0]));
          seeds.push(...boundNames(params(m)[0]).filter((name) => !/^(?:client|socket|context|ctx)$/.test(name)).map((name) => ({ name, label: 'req.body (message)', line: nodeLine(m), typed })));
        }
        if (seeds.length === 0) continue;
        const protectedHere = guarded || decorators(m).some((d) => decoratorName(d) === 'UseGuards');
        // `@Roles('admin')`: staff may open any record.
        const staff = [...decorators(n), ...decorators(m)].some((d) => decoratorName(d) === 'Roles' && /admin|staff|moderator|manager|super/i.test(nodeText(code, d)));
        // `ShareOwnerGuard`, `AdminGuard`: the guard has looked at the caller already.
        const asked = [...decorators(n), ...decorators(m)].some((d) => decoratorName(d) === 'UseGuards' && (nodeText(code, d).match(/\w+/g) ?? []).some((g) => /owner|admin/i.test(g) || recordGuards.has(g)));
        const signature = params(m).map((p) => nodeText(code, p)).join(' ');
        const identified = IDENTITY.test(nodeText(code, m.body as AstNode)) || /@(?:Req|User|CurrentUser|Request)\b/.test(signature);
        entries.set(m, { seeds, unowned: protectedHere && !identified && !staff && !asked, redirects: decorators(m).some((d) => decoratorName(d) === 'Redirect') });
      }
    }
    // graphql-js field config: `{ args: {...}, resolve(parent, args, context) {...} }`
    if (n.type === 'ObjectExpression') {
      const props = (n.properties as AstNode[]) ?? [];
      const named = (key: string) => props.find((p) => (p.key as AstNode | undefined)?.name === key);
      const resolve = named('resolve');
      const fn = resolve?.type === 'ObjectMethod' ? resolve : (resolve?.value as AstNode | undefined);
      if (named('args') && fn && /Function|ObjectMethod/.test(fn.type)) add(fn, [params(fn)[1]], 'req.body (GraphQL argument)', false);
    }
    // `Query: { thing: (parent, args, context) => ... }`
    if (n.type === 'ObjectProperty' && /^(?:Query|Mutation|Subscription)$/.test(String((n.key as AstNode).name ?? getStringValue(n.key as AstNode))) && (n.value as AstNode).type === 'ObjectExpression') {
      for (const fn of members(n.value as AstNode)) {
        // Schema-typed arguments are scalars, like route params.
        add(fn, [params(fn)[1]], 'req.params (GraphQL argument)', /\b(?:context|ctx)\b/.test(params(fn)[2] ? nodeText(code, params(fn)[2]) : ''));
      }
    }
  });
  return entries;
}
