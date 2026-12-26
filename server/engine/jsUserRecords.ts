/**
 * Account records that leave the server whole. A record counts as sent only when the row itself (not one of its
 * fields) reaches a response: through names, `rows[0]`, spreads, callbacks and helpers of the same file.
 */
import { getMemberName, nodeText, walkAst, type AstNode } from './astParser';

export interface SourceFile { ast: AstNode; code: string }

const list = (value: unknown) => ((value as (AstNode | null)[] | undefined) ?? []).filter((x): x is AstNode => !!x);
const isFn = (n: AstNode | undefined) => !!n && /Function(?:Expression|Declaration)$|ArrowFunctionExpression|ObjectMethod|ClassMethod/.test(n.type);
const nameOf = (n: AstNode | undefined | null): string => (n?.type === 'Identifier' ? String(n.name) : n?.type === 'AssignmentPattern' ? nameOf(n.left as AstNode) : '');
const keyOf = (n: AstNode) => String((n.key as AstNode | undefined)?.name ?? (n.key as AstNode | undefined)?.value ?? '');
/** Fields of a driver's answer that still hold the rows. */
const ROWS = /^(?:rows|recordset|results?|data|dataValues|_doc)$/;
const SAME_ROWS = /^(?:toObject|toJSON|filter|find|slice|sort|reverse|concat|at|first|get|lean|exec|limit|skip|all|then|catch)$/;
const DROPS_PASSWORD = /\bdelete\s+[\w.?[\]]+\.(?:password|passwordHash|password_hash|hash)\b|\.(?:password|passwordHash|password_hash|hash)\s*=\s*(?:undefined|null|''|"")/;
const SECRET_FIELD = /^(?:password|passwd|pwd|password_?hash|hashed_?password)$/i;

function functionsOf(ast: AstNode): AstNode[] {
  const found: AstNode[] = [];
  walkAst(ast, (n) => {
    if (isFn(n)) found.push(n);
  });
  return found;
}
const within = (outer: AstNode, inner: AstNode) => outer.start! <= inner.start! && outer.end! >= inner.end!;

/** Follows a stored record through one function. */
class RecordFlow {
  private readonly names = new Set<string>();
  constructor(private readonly file: SourceFile, private readonly scope: AstNode, private readonly source: (n: AstNode) => boolean, seeds: string[] = [], private readonly copies: ReadonlySet<string> = new Set()) {
    seeds.forEach((s) => this.names.add(s));
    // A few passes settle `const rows = await q(); const user = rows[0];` whatever the order of declarations.
    for (let size = -1; size !== this.names.size && !DROPS_PASSWORD.test(nodeText(file.code, scope)); ) {
      size = this.names.size;
      this.bind();
    }
  }

  whole = (n: AstNode | null | undefined): boolean => {
    if (!n) return false;
    if (this.source(n)) return true;
    switch (n.type) {
      case 'Identifier': return this.names.has(String(n.name));
      case 'AwaitExpression': return this.whole(n.argument as AstNode);
      case 'TSAsExpression': case 'TSNonNullExpression': case 'ParenthesizedExpression': return this.whole(n.expression as AstNode);
      case 'MemberExpression': case 'OptionalMemberExpression': {
        if (!this.whole(n.object as AstNode)) return false;
        return n.computed ? (n.property as AstNode).type !== 'StringLiteral' : ROWS.test(getMemberName(n) ?? '');
      }
      case 'CallExpression': case 'OptionalCallExpression': {
        const callee = n.callee as AstNode;
        if (/^JSON\.(?:stringify|parse)$/.test(nodeText(this.file.code, callee))) return this.whole(list(n.arguments)[0]);
        if (this.copies.has(nameOf(callee))) return this.whole(list(n.arguments)[0]);
        return SAME_ROWS.test(getMemberName(callee) ?? '') && !list(n.arguments).some((a) => a.type === 'StringLiteral') && this.whole(callee.object as AstNode);
      }
      case 'ConditionalExpression': return this.whole(n.consequent as AstNode) || this.whole(n.alternate as AstNode);
      case 'LogicalExpression': return this.whole(n.right as AstNode) || (n.operator !== '&&' && this.whole(n.left as AstNode));
      case 'ArrayExpression': return list(n.elements).some(this.whole);
      case 'ObjectExpression': {
        const fields = list(n.properties);
        // `{ ...user, password: undefined }` takes the hash out again.
        if (fields.some((x) => SECRET_FIELD.test(keyOf(x)))) return false;
        return fields.some((x) => this.whole((x.type === 'SpreadElement' ? x.argument : x.value) as AstNode));
      }
      default: return false;
    }
  };

  private add(target: AstNode | undefined | null) {
    if (!target) return;
    if (nameOf(target)) this.names.add(nameOf(target));
    if (target.type === 'ArrayPattern') this.add(list(target.elements)[0]);
    if (target.type === 'ObjectPattern') list(target.properties).filter((x) => ROWS.test(keyOf(x))).forEach((x) => this.add(x.value as AstNode));
  }

  private bind() {
    walkAst(this.scope, (n) => {
      if (n.type === 'VariableDeclarator' && this.whole(n.init as AstNode)) this.add(n.id as AstNode);
      if (n.type === 'AssignmentExpression' && n.operator === '=' && this.whole(n.right as AstNode)) {
        // `result.users = users` is reported where it is written, by the rule that follows held objects.
        this.add(n.left as AstNode);
      }
      if (n.type !== 'CallExpression') return;
      const callback = list(n.arguments).find(isFn);
      if (!callback) return;
      const callee = n.callee as AstNode;
      const params = list(callback.params);
      if (getMemberName(callee) === 'then') {
        if (this.whole(callee.object as AstNode)) this.add(params[0]);
      } else if (!SAME_ROWS.test(getMemberName(callee) ?? '') || params.length > 1) {
        // `db.query(sql, (err, rows) => ...)`
        if (this.source(n)) this.add(params[1]);
      }
    });
  }

  /** Calls that hand the record to the client. */
  sinks(answers: boolean): AstNode[] {
    if (DROPS_PASSWORD.test(nodeText(this.file.code, this.scope))) return [];
    const found: AstNode[] = [];
    walkAst(this.scope, (n) => {
      if (n.type === 'AssignmentExpression' && /^ctx\.(?:response\.)?body$/.test(nodeText(this.file.code, n.left as AstNode)) && this.whole(n.right as AstNode)) found.push(n);
      if (n.type !== 'CallExpression' && n.type !== 'NewExpression') return;
      const callee = nodeText(this.file.code, n.callee as AstNode);
      const values = list(n.arguments);
      if (/^(?:res|response|reply)\b[\s\S]*\.(?:json|send|end|jsonp|write)$/.test(callee) || /^(?:Next)?Response(?:\.json)?$/.test(callee)) {
        if (this.whole(values[0])) found.push(n);
      } else if (answers && nameOf(n.callee as AstNode) && values.some((a) => /^(?:res|response|reply)$/.test(nameOf(a)))) {
        // `login(res, user)`: see what the helper does with it.
        const at = values.findIndex((a) => this.whole(a));
        const helper = at < 0 ? undefined : localFunction(this.file, nameOf(n.callee as AstNode));
        const param = nameOf(list(helper?.params)[at]);
        if (helper && param && new RecordFlow(this.file, helper, () => false, [param]).sinks(false).length) found.push(n);
      }
    });
    return found;
  }

  returns(): boolean {
    if (DROPS_PASSWORD.test(nodeText(this.file.code, this.scope))) return false;
    let found = this.scope.type === 'ArrowFunctionExpression' && this.whole(this.scope.body as AstNode);
    walkAst(this.scope.body as AstNode, (n) => {
      if (isFn(n)) return false;
      if (n.type === 'ReturnStatement' && this.whole(n.argument as AstNode)) found = true;
    });
    return found;
  }
}

function localFunction(file: SourceFile, name: string): AstNode | undefined {
  let found: AstNode | undefined;
  walkAst(file.ast, (n) => {
    if (n.type === 'FunctionDeclaration' && nameOf(n.id as AstNode) === name) found = n;
    if (n.type === 'VariableDeclarator' && nameOf(n.id as AstNode) === name && isFn(n.init as AstNode)) found = n.init as AstNode;
  });
  return found;
}

/** The last statement that returns something other than nothing. */
function returned(fn: AstNode): AstNode | undefined {
  let last: AstNode | undefined;
  walkAst(fn.body as AstNode, (n) => {
    if (isFn(n)) return false;
    if (n.type === 'ReturnStatement' && n.argument && (n.argument as AstNode).type !== 'NullLiteral') last = n;
  });
  return last;
}

/** Whether the rows of the query that `literal` holds reach a response as rows. */
export function queryResultIsSent(file: SourceFile, literal: AstNode): boolean {
  // The whole request handler: the callback that receives the rows sits inside it.
  const scope = functionsOf(file.ast).find((f) => within(f, literal) && /\b(?:res|response|reply)\b/.test(list(f.params).map((x) => nodeText(file.code, x)).join())) ?? functionsOf(file.ast).filter((f) => within(f, literal)).pop();
  if (!scope) return false;
  const statement = new Set<string>();
  walkAst(scope, (n) => {
    if (n.type === 'VariableDeclarator' && n.init && within(n.init as AstNode, literal) && /^(?:StringLiteral|TemplateLiteral|BinaryExpression|ObjectExpression)$/.test((n.init as AstNode).type)) statement.add(nameOf(n.id as AstNode));
  });
  const holds = (a: AstNode) => within(a, literal) && !isFn(a) || statement.has(nameOf(a));
  // `publicUser(db.get('SELECT * …'))` picks the fields; the row itself stays inside.
  const picks = (n: AstNode) => /^\w*(?:public|safe|sanitiz|strip|view|dto|omit|without|pick)\w*$/i.test(nameOf(n.callee as AstNode)) && !list(n.arguments).some((a) => a === literal);
  const runs = (n: AstNode) => n.type === 'CallExpression' && !picks(n) && !/^(?:res|response|reply|console|logger)\b/.test(nodeText(file.code, n.callee as AstNode)) && list(n.arguments).some(holds);
  return new RecordFlow(file, scope, runs).sinks(true).length > 0;
}

/** Tables and models with a password column that nothing hides. */
function accountTables(files: SourceFile[]): Set<string> {
  const tables = new Set<string>();
  for (const { ast, code } of files) {
    if (!/passw/i.test(code) || /select\s*:\s*false|@Exclude\(|toJSON\s*[(:=]/.test(code)) continue;
    walkAst(ast, (n) => {
      if (n.type === 'VariableDeclarator' && /^(?:pg|mysql|sqlite)Table\(/.test(nodeText(code, n.init as AstNode)) && /\bpassword(?:Hash|_hash)?\s*:/i.test(nodeText(code, n.init as AstNode))) tables.add(nameOf(n.id as AstNode));
      if (n.type === 'ClassDeclaration' && list(n.decorators).some((d) => /^@Entity\b/.test(nodeText(code, d))) && list((n.body as AstNode).body).some((m) => /^(?:ClassProperty|ClassAccessorProperty)$/.test(m.type) && SECRET_FIELD.test(keyOf(m)))) tables.add(nameOf(n.id as AstNode));
    });
  }
  return tables;
}

const LOADS_ACCOUNT = /(?:prisma|db)\.user\.(?:create|update|upsert|findUnique|findFirst|findUniqueOrThrow|findFirstOrThrow)$/;

/**
 * A NestJS controller that returns what a service method gave it, `{ token, user }` with the row as it came from the
 * database. Serialisation by class needs an instance, so a plain Prisma row goes out with every column.
 */
export function forwardedAccounts(files: SourceFile[], found: (file: SourceFile, n: AstNode) => void): void {
  if (!files.some((f) => /@nestjs\/common/.test(f.code)) || files.some((f) => /\bomit\s*:\s*\{[^}]*passw|@Exclude\(/.test(f.code) && /ClassSerializerInterceptor/.test(f.code))) return;
  /** `AuthService.signUp`: two services may each have a method of that name. */
  const leaking = new Set<string>();
  for (const file of files) if (!/@Controller\(/.test(file.code) && /\.user\./.test(file.code)) walkAst(file.ast, (owner) => {
    if (owner.type !== 'ClassDeclaration') return;
    for (const fn of list((owner.body as AstNode).body)) {
      const loads = (n: AstNode) => n.type === 'CallExpression' && LOADS_ACCOUNT.test(nodeText(file.code, n.callee as AstNode)) && !/\b(?:select|omit)\s*:/.test(nodeText(file.code, n));
      if (fn.type === 'ClassMethod' && new RecordFlow(file, fn, loads).returns()) leaking.add(`${nameOf(owner.id as AstNode)}.${keyOf(fn)}`);
    }
  });
  for (const file of files) {
    if (!/@Controller\(/.test(file.code)) continue;
    for (const fn of functionsOf(file.ast)) {
      if (fn.type !== 'ClassMethod' || !list(fn.decorators).some((d) => /^@(?:Get|Post|Put|Patch|Delete)\(/.test(nodeText(file.code, d)))) continue;
      const calls = (n: AstNode) => {
        const [, held, method] = n.type === 'CallExpression' ? /^this\.(\w+)\.(\w+)$/.exec(nodeText(file.code, n.callee as AstNode)) ?? [] : [];
        return !!held && leaking.has(`${new RegExp(`\\b${held}\\s*:\\s*(\\w+)`).exec(file.code)?.[1]}.${method}`);
      };
      if (new RecordFlow(file, fn, calls).returns()) found(file, returned(fn) ?? fn);
    }
  }
}

export interface RecordLeaks {
  check(file: SourceFile, found: (n: AstNode) => void): void;
}

export function accountRecordLeaks(files: SourceFile[]): RecordLeaks {
  const tables = accountTables(files);
  /** `rel: UserEntity` or `() => UserEntity` on an entity: joining it loads the hash too. */
  const relations = new Set<string>();
  const declared = new Map<string, number>();
  for (const { ast, code } of files) {
    walkAst(ast, (n) => {
      if (n.type === 'ClassProperty') {
        const type = [...tables].find((t) => new RegExp(`=>\\s*${t}\\b`).test(list(n.decorators).map((d) => nodeText(code, d)).join()));
        if (type) relations.add(keyOf(n));
      }
      const name = n.type === 'FunctionDeclaration' || (n.type === 'VariableDeclarator' && isFn(n.init as AstNode)) ? nameOf(n.id as AstNode) : '';
      if (name) declared.set(name, (declared.get(name) ?? 0) + 1);
    });
  }
  const loads = (code: string) => (n: AstNode): boolean => {
    if (n.type !== 'CallExpression') return false;
    // Drizzle: `db.select().from(users)`, with nothing named in `select()`.
    if (getMemberName(n.callee as AstNode) === 'from' && tables.has(nameOf(list(n.arguments)[0]))) return /\.select\(\s*\)\s*\.from$/.test(nodeText(code, n.callee as AstNode));
    return /^(?:where|limit|offset|orderBy|groupBy|execute)$/.test(getMemberName(n.callee as AstNode) ?? '') && loads(code)((n.callee as AstNode).object as AstNode);
  };
  const hasPassword = (init: AstNode | undefined) => init?.type === 'ArrayExpression' && list(init.elements).some((e) => e.type === 'ObjectExpression' && list(e.properties).some((x) => SECRET_FIELD.test(keyOf(x)) && /Literal$/.test((x.value as AstNode).type)));
  /** Accounts kept in a list that other files import: `export const USERS = [{ email, password }]`. */
  const shared = new Set<string>();
  /** `const plain = (v) => JSON.parse(JSON.stringify(v))` hands back what it is given. */
  const copies = new Set<string>();
  for (const { ast, code } of files) walkAst(ast, (n) => {
    if (n.type === 'ExportNamedDeclaration') for (const d of list((n.declaration as AstNode | undefined)?.declarations)) if (hasPassword(d.init as AstNode)) shared.add(nameOf(d.id as AstNode));
    const fn = n.type === 'FunctionDeclaration' ? n : n.type === 'VariableDeclarator' && isFn(n.init as AstNode) ? n.init as AstNode : undefined;
    if (fn && new RegExp(`^\\{?\\s*(?:return\\s+)?JSON\\.parse\\(JSON\\.stringify\\(${nameOf(list(fn.params)[0]) || '\\0'}\\)\\)(?:\\s+as\\s+\\w+)?;?\\s*\\}?$`).test(nodeText(code, fn.body as AstNode))) copies.add(nameOf(n.id as AstNode));
  });
  const imported = (code: string) => [...shared].filter((name) => new RegExp(`import\\s*(?:type\\s*)?\\{[^}]*\\b${name}\\b[^}]*\\}|\\{[^}]*\\b${name}\\b[^}]*\\}\\s*=\\s*require\\(`).test(code));
  const helpers = new Set<string>();
  if (tables.size) {
    for (const file of files) {
      if (!/\.from\(/.test(file.code)) continue;
      for (const fn of functionsOf(file.ast)) {
        const name = fn.type === 'FunctionDeclaration' ? nameOf(fn.id as AstNode) : '';
        if (name && declared.get(name) === 1 && new RecordFlow(file, fn, loads(file.code)).returns()) helpers.add(name);
      }
    }
  }
  return {
    check(file, found) {
      const { ast, code } = file;
      const seen = new Set<AstNode>();
      const emit = (n: AstNode) => {
        if (!seen.has(n)) found(n);
        seen.add(n);
      };
      /** `const users = [{ name: 'a', password: 'x' }]` */
      const literals = new Set<string>(imported(code));
      walkAst(ast, (n) => {
        if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ArrayExpression' && list((n.init as AstNode).elements).some((e) => e.type === 'ObjectExpression' && list(e.properties).some((x) => SECRET_FIELD.test(keyOf(x))))) literals.add(nameOf(n.id as AstNode));
        // An ORM join selects every column of the joined account.
        if (n.type === 'CallExpression' && /^(?:left|inner)JoinAndSelect$/.test(getMemberName(n.callee as AstNode) ?? '') && relations.has(String(list(n.arguments)[0]?.value ?? '').split('.').pop()!)) {
          const fn = functionsOf(ast).filter((f) => within(f, n)).pop();
          if (fn && /\breturn\b[^;]*\w/.test(nodeText(code, fn)) && !DROPS_PASSWORD.test(nodeText(code, fn))) emit(n);
        }
      });
      // A server action's return value is sent to the browser that called it.
      if (literals.size && /^\s*(?:\/\*[\s\S]*?\*\/\s*|\/\/[^\n]*\n\s*)*['"]use server['"]/.test(code)) {
        walkAst(ast, (n) => {
          if (n.type !== 'ExportNamedDeclaration') return;
          const d = n.declaration as AstNode | undefined;
          for (const fn of [d, ...list(d?.declarations).map((x) => x.init as AstNode)]) {
            if (fn && isFn(fn) && new RecordFlow(file, fn, (x) => x.type === 'Identifier' && literals.has(String(x.name)), [], copies).returns()) emit(returned(fn) ?? fn);
          }
        });
      }
      if (!/\b(?:res|response|reply|Response)\b/.test(code)) return;
      const source = (n: AstNode): boolean => loads(code)(n)
        || (n.type === 'Identifier' && literals.has(String(n.name)))
        || (n.type === 'CallExpression' && helpers.has(nameOf(n.callee as AstNode)));
      for (const fn of functionsOf(ast)) {
        if (!list(fn.params).some((x) => /^(?:res|response|reply|_?req|request)$/.test(nameOf(x) || nodeText(code, x).split(/[:=\s]/)[0])) && !/\bResponse(?:\.json)?\(/.test(nodeText(code, fn))) continue;
        /** Names whose stored password is compared here hold the full account record. */
        const compared = new Set<string>();
        walkAst(fn, (n) => {
          if (n.type !== 'CallExpression' || !/(?:^|\.)(?:compare|compareSync|verify|verifyPassword|comparePassword\w*)$/.test(nodeText(code, n.callee as AstNode))) return;
          for (const a of list(n.arguments)) {
            const owner = a.type === 'MemberExpression' && SECRET_FIELD.test(getMemberName(a) ?? '') ? nameOf(a.object as AstNode) : '';
            if (owner && !/^(?:req|request|body|input|data|this)$/.test(owner)) compared.add(owner);
          }
        });
        new RecordFlow(file, fn, source, [...compared], copies).sinks(true).forEach(emit);
      }
    },
  };
}
