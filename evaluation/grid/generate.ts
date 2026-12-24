/**
 * Deterministic JS/TS test grid: vulnerability class x input source x propagation x protection, with the sink
 * and sanitizer spelling rotated. The expected result follows from the dimensions, never from the engine.
 * Every identifier a rule could latch on to is drawn from a seeded generator.
 */

export type Protection = 'none' | 'good' | 'fake';

export interface GridCase {
  id: string;
  vuln: string;
  source: string;
  propagation: string;
  protection: Protection;
  variant: string;
  cwes: number[];
  vulnerable: boolean;
  files: Record<string, string>;
}

/** Small seeded generator (mulberry32): the same seed gives the same grid. */
function random(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Sink {
  /** Statements that pass the expression `x` to the sink. */
  use: (x: string) => string;
  imports?: string;
}

interface Guard {
  name: string;
  /** Replaces the value: `const clean = <wrap(x)>`. */
  wrap?: (x: string) => string;
  /** Rejects the request unless the condition holds. */
  unless?: (x: string) => string;
  /** A safe form of the sink itself (bound parameters, argument vector, safe loader). */
  sink?: (x: string) => string;
  declare?: string;
}

interface Vuln {
  id: string;
  cwes: number[];
  sinks: Sink[];
  good: Guard[];
  fake: Guard[];
  /** Only meaningful when the value answers an HTTP request. */
  httpOnly?: boolean;
  /** Turning the value into a string removes the weakness (operator injection needs an object). */
  needsObject?: boolean;
}

/** Sanitizers that look like protection and remove nothing that matters. */
const WEAK: Guard[] = [
  { name: 'trim', wrap: (x) => `String(${x}).trim()` },
  { name: 'non-empty', unless: (x) => `${x}` },
  { name: 'length', unless: (x) => `String(${x}).length < 200` },
  { name: 'lowercase', wrap: (x) => `String(${x}).toLowerCase()` },
];

const ALLOW = (name: string): Guard[] => [
  { name: 'allow-list', declare: `const ${name} = ['alpha', 'beta'];`, unless: (x) => `${name}.includes(${x})` },
];

function vulns(n: (k: string) => string): Vuln[] {
  const table = n('table');
  const column = n('column');
  const list = n('list').toUpperCase();
  return [
    {
      id: 'sqli', cwes: [89, 564],
      sinks: [
        { use: (x) => `await db.query(\`SELECT * FROM ${table} WHERE ${column} = '\${${x}}'\`);`, imports: "const db = require('pg').Pool && new (require('pg').Pool)();" },
        { use: (x) => `await pool.query("SELECT * FROM ${table} WHERE ${column} = " + ${x});`, imports: "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool(process.env.DATABASE_URL);" },
        { use: (x) => `await sequelize.query(\`DELETE FROM ${table} WHERE ${column} = '\${${x}}'\`);`, imports: "const { Sequelize } = require('sequelize');\nconst sequelize = new Sequelize(process.env.DATABASE_URL);" },
        { use: (x) => `await knex.raw('SELECT * FROM ${table} WHERE ${column} = ' + ${x});`, imports: "const knex = require('knex')({ client: 'pg' });" },
        { use: (x) => `await prisma.$queryRawUnsafe(\`SELECT * FROM ${table} WHERE ${column} = '\${${x}}'\`);`, imports: "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();" },
      ],
      good: [
        { name: 'bound-parameter', sink: (x) => `await db.query('SELECT * FROM ${table} WHERE ${column} = $1', [${x}]);` },
        { name: 'number', wrap: (x) => `Number(${x})` },
        { name: 'parse-int', wrap: (x) => `parseInt(${x}, 10)` },
        { name: 'regex', unless: (x) => `/^[a-zA-Z0-9]+$/.test(${x})` },
        ...ALLOW(list),
      ],
      fake: [...WEAK, { name: 'single-quote-replace', wrap: (x) => `String(${x}).replace("'", '')` }],
    },
    {
      id: 'nosqli', cwes: [943, 89], needsObject: true,
      sinks: [
        { use: (x) => `await Model.find({ ${column}: ${x} });`, imports: "const mongoose = require('mongoose');\nconst Model = mongoose.model('Thing');" },
        { use: (x) => `await db.collection('${table}').findOne({ ${column}: ${x} });`, imports: "const { MongoClient } = require('mongodb');\nconst db = new MongoClient(process.env.MONGO_URL).db();" },
        { use: (x) => `await Account.findOne({ ${column}: ${x}, active: true });`, imports: "const Account = require('mongoose').model('Account');" },
      ],
      good: [
        { name: 'string', wrap: (x) => `String(${x})` },
        { name: 'typeof', unless: (x) => `typeof ${x} === 'string'` },
        { name: 'eq-operator', sink: (x) => `await Model.find({ ${column}: { $eq: ${x} } });` },
      ],
      fake: [{ name: 'non-empty', unless: (x) => `${x}` }],
    },
    {
      id: 'cmdi', cwes: [78, 77, 88],
      sinks: [
        { use: (x) => `exec(\`ping -c 1 \${${x}}\`);`, imports: "const { exec } = require('child_process');" },
        { use: (x) => `execSync('ls ' + ${x});`, imports: "const { execSync } = require('child_process');" },
        { use: (x) => `spawn('sh', ['-c', ${x}]);`, imports: "const { spawn } = require('child_process');" },
        { use: (x) => `childProcess.exec('convert ' + ${x} + ' out.png');`, imports: "const childProcess = require('child_process');" },
        { use: (x) => `await run(\`git log \${${x}}\`);`, imports: "const util = require('util');\nconst run = util.promisify(require('child_process').exec);" },
      ],
      good: [
        { name: 'argument-vector', sink: (x) => `require('child_process').execFile('ping', ['-c', '1', '--', ${x}]);` },
        { name: 'regex', unless: (x) => `/^[a-zA-Z0-9]+$/.test(${x})` },
        { name: 'number', wrap: (x) => `Number(${x})` },
        ...ALLOW(list),
      ],
      fake: [...WEAK, { name: 'semicolon-replace', wrap: (x) => `String(${x}).replace(';', '')` }],
    },
    {
      id: 'codei', cwes: [94, 95, 96, 917, 1336],
      sinks: [
        { use: (x) => `eval(${x});` },
        { use: (x) => `new Function('a', ${x})(1);` },
        { use: (x) => `vm.runInNewContext(${x}, {});`, imports: "const vm = require('vm');" },
        { use: (x) => `eval('(' + ${x} + ')');` },
      ],
      good: [
        { name: 'number', wrap: (x) => `Number(${x})` },
        ...ALLOW(list),
        { name: 'json-parse', sink: (x) => `JSON.parse(${x});` },
      ],
      fake: [...WEAK],
    },
    {
      id: 'path', cwes: [22, 23, 36, 73, 99],
      sinks: [
        { use: (x) => `await fs.promises.readFile(path.join('/srv/files', ${x}), 'utf8');`, imports: "const fs = require('fs');\nconst path = require('path');" },
        { use: (x) => `fs.readFileSync(\`./uploads/\${${x}}\`);`, imports: "const fs = require('fs');" },
        { use: (x) => `fs.unlinkSync('/var/data/' + ${x});`, imports: "const fs = require('fs');" },
        { use: (x) => `fs.createWriteStream(path.resolve('/srv/files', ${x}));`, imports: "const fs = require('fs');\nconst path = require('path');" },
      ],
      good: [
        { name: 'prefix-check', declare: "const root = require('path').resolve('/srv/files');", wrap: (x) => `require('path').resolve(root, ${x})`, unless: (x) => `${x}.startsWith(root + require('path').sep)` },
        { name: 'regex', unless: (x) => `/^[a-zA-Z0-9]+$/.test(${x})` },
        { name: 'number', wrap: (x) => `Number(${x})` },
        ...ALLOW(list),
      ],
      fake: [
        ...WEAK,
        { name: 'normalize', wrap: (x) => `require('path').normalize(String(${x}))` },
        { name: 'dot-dot-replace', wrap: (x) => `String(${x}).replace('../', '')` },
      ],
    },
    {
      id: 'ssrf', cwes: [918],
      sinks: [
        { use: (x) => `await fetch(${x});` },
        { use: (x) => `await axios.get(${x});`, imports: "const axios = require('axios');" },
        { use: (x) => `http.get(${x});`, imports: "const http = require('http');" },
        { use: (x) => `await axios({ url: ${x}, method: 'get' });`, imports: "const axios = require('axios');" },
        { use: (x) => `await got(${x});`, imports: "const got = require('got');" },
      ],
      good: [
        { name: 'allow-list', declare: `const ${list} = ['https://api.example.com/a', 'https://api.example.com/b'];`, unless: (x) => `${list}.includes(${x})` },
        { name: 'host-allow-list', declare: `const ${list} = ['api.example.com'];`, unless: (x) => `${list}.includes(new URL(${x}).hostname)` },
        { name: 'fixed-origin', wrap: (x) => `'https://api.example.com/items/' + encodeURIComponent(${x})` },
      ],
      fake: [...WEAK, { name: 'scheme-check', unless: (x) => `String(${x}).startsWith('http')` }, { name: 'encode-uri', wrap: (x) => `encodeURI(${x})` }],
    },
    {
      id: 'xss', cwes: [79, 80, 83, 87, 116], httpOnly: true,
      sinks: [{ use: (x) => `__HTML__('<h1>' + ${x} + '</h1>')` }, { use: (x) => `__HTML__(\`<p>\${${x}}</p>\`)` }, { use: (x) => `__HTML__(${x})` }],
      good: [
        { name: 'escape-html', declare: "const escapeHtml = require('escape-html');", wrap: (x) => `escapeHtml(${x})` },
        { name: 'replace-lt', wrap: (x) => `String(${x}).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')` },
        { name: 'number', wrap: (x) => `Number(${x})` },
        { name: 'encode-uri-component', wrap: (x) => `encodeURIComponent(${x})` },
      ],
      fake: [...WEAK, { name: 'script-replace', wrap: (x) => `String(${x}).replace('<script>', '')` }],
    },
    {
      id: 'redirect', cwes: [601], httpOnly: true,
      sinks: [{ use: (x) => `__REDIRECT__(${x})` }],
      good: [
        { name: 'allow-list', declare: `const ${list} = ['/home', '/help'];`, unless: (x) => `${list}.includes(${x})` },
        { name: 'relative-only', unless: (x) => `String(${x}).startsWith('/') && !String(${x}).startsWith('//')` },
        { name: 'fixed-prefix', wrap: (x) => `'/items/' + encodeURIComponent(${x})` },
      ],
      fake: [...WEAK, { name: 'leading-slash', unless: (x) => `String(${x}).startsWith('/')` }, { name: 'contains-domain', unless: (x) => `String(${x}).includes('example.com')` }],
    },
    {
      id: 'deser', cwes: [502, 94, 95],
      sinks: [
        { use: (x) => `serialize.unserialize(${x});`, imports: "const serialize = require('node-serialize');" },
      ],
      good: [{ name: 'json-parse', sink: (x) => `JSON.parse(${x});` }, ...ALLOW(list)],
      fake: [...WEAK],
    },
    {
      id: 'xxe', cwes: [611, 776, 827],
      sinks: [
        { use: (x) => `libxmljs.parseXml(${x}, { noent: true });`, imports: "const libxmljs = require('libxmljs');" },
        { use: (x) => `libxmljs.parseXmlString(${x}, { noent: true, noblanks: true });`, imports: "const libxmljs = require('libxmljs2');" },
      ],
      good: [{ name: 'entities-off', sink: (x) => `require('libxmljs').parseXml(${x}, { noent: false });` }],
      fake: [...WEAK],
    },
    {
      id: 'xpath', cwes: [643],
      sinks: [
        { use: (x) => `xpath.select(\`//user[name='\${${x}}']\`, doc);`, imports: "const xpath = require('xpath');\nconst doc = require('./doc');" },
        { use: (x) => `xpath.select1("//item[@id='" + ${x} + "']", doc);`, imports: "const xpath = require('xpath');\nconst doc = require('./doc');" },
      ],
      good: [{ name: 'regex', unless: (x) => `/^[a-zA-Z0-9]+$/.test(${x})` }, ...ALLOW(list)],
      fake: [...WEAK],
    },
    {
      id: 'ldapi', cwes: [90],
      sinks: [
        { use: (x) => `client.search('dc=example,dc=com', { filter: \`(uid=\${${x}})\` }, () => {});`, imports: "const ldap = require('ldapjs');\nconst client = ldap.createClient({ url: process.env.LDAP_URL });" },
        { use: (x) => `client.search('dc=example,dc=com', { filter: '(cn=' + ${x} + ')', scope: 'sub' }, () => {});`, imports: "const ldap = require('ldapjs');\nconst client = ldap.createClient({ url: process.env.LDAP_URL });" },
      ],
      good: [{ name: 'regex', unless: (x) => `/^[a-zA-Z0-9]+$/.test(${x})` }, ...ALLOW(list)],
      fake: [...WEAK],
    },
    {
      id: 'regexp', cwes: [185, 400, 730, 1333],
      sinks: [{ use: (x) => `new RegExp(${x}).test('some text');` }, { use: (x) => `'some text'.match(new RegExp(${x}, 'i'));` }],
      good: [
        { name: 'escape', declare: "const escapeStringRegexp = require('escape-string-regexp');", wrap: (x) => `escapeStringRegexp(${x})` },
        { name: 'escape-inline', wrap: (x) => `String(${x}).replace(/[.*+?^\${}()|[\\]\\\\]/g, '\\\\$&')` },
        ...ALLOW(list),
      ],
      fake: [...WEAK],
    },
  ];
}

interface Parts { imports: string; declare: string; body: string; extra: Record<string, string> }

interface Source {
  id: string;
  http: boolean;
  /** Text the sink can always be given; false for operator-controlled input. */
  untrusted: boolean;
  /** The raw value, and the object it is a property of. */
  value: (key: string) => string;
  container: string;
  reject: string;
  html?: (x: string) => string;
  redirect?: (x: string) => string;
  /** File path and text of the entry module around the handler body. */
  wrap: (parts: Parts, n: (k: string) => string) => Record<string, string>;
}

const head = (p: Parts, extra: string) => [extra, p.imports, p.declare].filter(Boolean).join('\n');

const SOURCES: Source[] = [
  {
    id: 'express', http: true, untrusted: true, container: 'req.query', value: (k) => `req.query.${k}`,
    reject: "return res.status(400).end();",
    html: (x) => `res.send(${x});`, redirect: (x) => `res.redirect(${x});`,
    wrap: (p, n) => ({ [`src/routes/${n('file')}.js`]: `${head(p, "const express = require('express');")}\nconst router = express.Router();\n\nrouter.get('/${n('route')}', async (req, res) => {\n${p.body}\n  res.end();\n});\n\nmodule.exports = router;\n` }),
  },
  {
    id: 'fastify', http: true, untrusted: true, container: 'request.body', value: (k) => `request.body.${k}`,
    reject: 'return reply.code(400).send();',
    html: (x) => `reply.type('text/html').send(${x});`, redirect: (x) => `reply.redirect(${x});`,
    wrap: (p, n) => ({ [`src/${n('file')}.ts`]: `${head(p, "import Fastify from 'fastify';")}\nconst fastify = Fastify();\n\nfastify.post('/${n('route')}', async (request: any, reply) => {\n${p.body}\n  return { ok: true };\n});\n\nexport default fastify;\n` }),
  },
  {
    id: 'koa', http: true, untrusted: true, container: 'ctx.query', value: (k) => `ctx.query.${k}`,
    reject: 'return ctx.throw(400);',
    html: (x) => `ctx.body = ${x};`, redirect: (x) => `ctx.redirect(${x});`,
    wrap: (p, n) => ({ [`src/${n('file')}.js`]: `${head(p, "const Router = require('@koa/router');")}\nconst router = new Router();\n\nrouter.get('/${n('route')}', async (ctx) => {\n${p.body}\n  ctx.status = 200;\n});\n\nmodule.exports = router;\n` }),
  },
  {
    id: 'nestjs', http: true, untrusted: true, container: 'query', value: (k) => `query.${k}`,
    reject: "throw new BadRequestException();",
    html: (x) => `res.send(${x});`, redirect: (x) => `res.redirect(${x});`,
    wrap: (p, n) => ({ [`src/${n('file')}.controller.ts`]: `${head(p, "import { BadRequestException, Controller, Get, Query, Res } from '@nestjs/common';")}\n\n@Controller('${n('route')}')\nexport class ${n('class')}Controller {\n  @Get()\n  async ${n('method')}(@Query() query: any, @Res() res: any) {\n${p.body}\n    return { ok: true };\n  }\n}\n` }),
  },
  {
    id: 'nextjs', http: true, untrusted: true, container: 'payload', value: (k) => `payload.${k}`,
    reject: "return new Response('bad', { status: 400 });",
    html: (x) => `return new Response(${x}, { headers: { 'content-type': 'text/html' } });`, redirect: (x) => `return NextResponse.redirect(${x});`,
    wrap: (p, n) => ({ [`app/api/${n('route')}/route.ts`]: `${head(p, "import { NextResponse } from 'next/server';")}\n\nexport async function POST(request: Request) {\n  const payload = await request.json();\n${p.body}\n  return NextResponse.json({ ok: true });\n}\n` }),
  },
  {
    id: 'graphql', http: false, untrusted: true, container: 'args', value: (k) => `args.${k}`,
    reject: "throw new Error('bad input');",
    wrap: (p, n) => ({ [`src/graphql/${n('file')}.js`]: `${head(p, "const { gql } = require('apollo-server');")}\n\nconst resolvers = {\n  Query: {\n    ${n('method')}: async (_parent, args) => {\n${p.body}\n      return true;\n    },\n  },\n};\n\nmodule.exports = { resolvers };\n` }),
  },
  {
    id: 'websocket', http: false, untrusted: true, container: 'message', value: (k) => `message.${k}`,
    reject: 'return;',
    wrap: (p, n) => ({ [`src/${n('file')}.js`]: `${head(p, "const { WebSocketServer } = require('ws');")}\nconst wss = new WebSocketServer({ port: 8080 });\n\nwss.on('connection', (socket) => {\n  socket.on('message', async (data) => {\n    const message = JSON.parse(data.toString());\n${p.body}\n    socket.send('ok');\n  });\n});\n` }),
  },
  {
    id: 'queue', http: false, untrusted: true, container: 'job', value: (k) => `job.${k}`,
    reject: 'return;',
    wrap: (p, n) => ({ [`src/workers/${n('file')}.js`]: `${head(p, "const amqp = require('amqplib');")}\n\nasync function start() {\n  const connection = await amqp.connect(process.env.AMQP_URL);\n  const channel = await connection.createChannel();\n  await channel.consume('${n('route')}', async (msg) => {\n    const job = JSON.parse(msg.content.toString());\n${p.body}\n    channel.ack(msg);\n  });\n}\n\nstart();\n` }),
  },
  {
    id: 'env', http: false, untrusted: false, container: 'process.env', value: (k) => `process.env.${k.toUpperCase()}`,
    reject: 'return;',
    wrap: (p, n) => ({ [`scripts/${n('file')}.js`]: `${head(p, '')}\n\nasync function main() {\n${p.body}\n}\n\nmain();\n` }),
  },
  {
    id: 'config-file', http: false, untrusted: false, container: 'settings', value: (k) => `settings.${k}`,
    reject: 'return;',
    wrap: (p, n) => ({ [`scripts/${n('file')}.js`]: `${head(p, "const settings = JSON.parse(require('fs').readFileSync('./settings.json', 'utf8'));")}\n\nasync function main() {\n${p.body}\n}\n\nmain();\n` }),
  },
];

interface Flow {
  /** Statements before the protection that leave the value in `v`, or nothing when the source is used directly. */
  before?: (v: string, src: Source, key: string, n: (k: string) => string) => string;
  /** The value expression handed to protection and sink. */
  expr?: (v: string, src: Source, key: string) => string;
  declare?: (n: (k: string) => string) => string;
  /** Surrounds the protected sink statements, rebinding the value. */
  around?: (inner: (x: string) => string, v: string, n: (k: string) => string) => string;
  /** Moves the sink into another function or module. */
  call?: 'method' | 'module' | 'module-class' | 'local-function';
  /** The value reaches the sink as a string. */
  stringifies?: boolean;
}

const FLOWS: Record<string, Flow> = {
  direct: { expr: (_v, src, key) => src.value(key) },
  variable: { before: (v, src, key) => `const ${v} = ${src.value(key)};` },
  reassigned: { before: (v, src, key) => `let ${v} = 'none';\n${v} = ${src.value(key)};` },
  destructure: { before: (v, src, key) => (src.id === 'env' ? `const { ${key.toUpperCase()}: ${v} } = ${src.container};` : `const { ${key}: ${v} } = ${src.container};`) },
  spread: { before: (v, src, key, n) => `const ${n('spread')} = { limit: 10, ...${src.container} };\nconst ${v} = ${n('spread')}.${src.id === 'env' ? key.toUpperCase() : key};` },
  template: { before: (v, src, key) => `const ${v} = \`\${${src.value(key)}}\`;`, stringifies: true },
  concat: { before: (v, src, key) => `const ${v} = '' + ${src.value(key)};`, stringifies: true },
  helper: { declare: (n) => `function ${n('helper')}(value) {\n  return value;\n}`, before: (v, src, key, n) => `const ${v} = ${n('helper')}(${src.value(key)});` },
  'helper-object': { declare: (n) => `function ${n('helper')}(value) {\n  return { item: value, at: Date.now() };\n}`, before: (v, src, key, n) => `const { item: ${v} } = ${n('helper')}(${src.value(key)});` },
  'arrow-helper': { declare: (n) => `const ${n('helper')} = (value) => value;`, before: (v, src, key, n) => `const ${v} = ${n('helper')}(${src.value(key)});` },
  'local-sink': { before: (v, src, key) => `const ${v} = ${src.value(key)};`, call: 'local-function' },
  'imported-sink': { before: (v, src, key) => `const ${v} = ${src.value(key)};`, call: 'module' },
  'imported-class': { before: (v, src, key) => `const ${v} = ${src.value(key)};`, call: 'module-class' },
  'class-method': { before: (v, src, key) => `const ${v} = ${src.value(key)};`, call: 'method' },
  'class-field': { declare: (n) => `class ${n('class')}Box {\n  constructor(value) {\n    this.held = value;\n  }\n  read() {\n    return this.held;\n  }\n}`, before: (v, src, key, n) => `const ${v} = new ${n('class')}Box(${src.value(key)}).read();` },
  callback: {
    declare: (n) => `function ${n('each')}(value, done) {\n  return done(value);\n}`,
    before: (v, src, key) => `const ${v} = ${src.value(key)};`,
    around: (inner, v, n) => `await ${n('each')}(${v}, async (${n('inner')}) => {\n${inner(n('inner'))}\n});`,
  },
  'promise-await': { before: (v, src, key) => `const ${v} = await Promise.resolve(${src.value(key)});` },
  'async-helper': { declare: (n) => `async function ${n('helper')}(value) {\n  await new Promise((done) => setTimeout(done, 1));\n  return value;\n}`, before: (v, src, key, n) => `const ${v} = await ${n('helper')}(${src.value(key)});` },
  'promise-then': {
    before: (v, src, key) => `const ${v} = ${src.value(key)};`,
    around: (inner, v, n) => `await Promise.resolve(${v}).then(async (${n('inner')}) => {\n${inner(n('inner'))}\n});`,
  },
  array: { before: (v, src, key, n) => `const ${n('arr')} = [${src.value(key)}];\nconst ${v} = ${n('arr')}[0];` },
  'array-push': { before: (v, src, key, n) => `const ${n('arr')} = [];\n${n('arr')}.push(${src.value(key)});\nconst ${v} = ${n('arr')}.join(' ');`, stringifies: true },
  'array-map': { before: (v, src, key, n) => `const [${v}] = [${src.value(key)}].map((${n('inner')}) => ${n('inner')});` },
  object: { before: (v, src, key, n) => `const ${n('obj')} = { held: ${src.value(key)}, other: 1 };\nconst ${v} = ${n('obj')}.held;` },
  'map-get': { before: (v, src, key, n) => `const ${n('obj')} = new Map();\n${n('obj')}.set('k', ${src.value(key)});\nconst ${v} = ${n('obj')}.get('k');` },
  loop: {
    before: (v, src, key) => `const ${v} = ${src.value(key)};`,
    around: (inner, v, n) => `for (const ${n('inner')} of [${v}]) {\n${inner(n('inner'))}\n}`,
  },
  'for-each': {
    before: (v, src, key) => `const ${v} = ${src.value(key)};`,
    around: (inner, v, n) => `[${v}].forEach((${n('inner')}) => {\n${inner(n('inner')).replace(/\bawait /g, '').replace(/return [^;]*;/g, 'return;')}\n});`,
  },
  conditional: { before: (v, src, key) => `const ${v} = ${src.value(key)} ? ${src.value(key)} : 'none';` },
  'logical-or': { before: (v, src, key) => `const ${v} = ${src.value(key)} || 'none';` },
  'if-block': { before: (v, src, key, n) => `let ${v} = 'none';\nif (Date.now() > ${n('limit').length}) {\n  ${v} = ${src.value(key)};\n}` },
  'try-catch': { before: (v, src, key) => `let ${v};\ntry {\n  ${v} = ${src.value(key)};\n} catch {\n  ${v} = 'none';\n}` },
  'switch-case': { before: (v, src, key, n) => `let ${v} = 'none';\nswitch (${n('limit').length}) {\n  case 0:\n    break;\n  default:\n    ${v} = ${src.value(key)};\n}` },
};

const indent = (code: string, pad: string) => code.split('\n').map((l) => (l ? pad + l : l)).join('\n');

const WORDS = ['zor', 'vex', 'quil', 'mab', 'tun', 'fep', 'lor', 'gan', 'pib', 'dak', 'nul', 'ryn', 'sov', 'wim', 'jex', 'hod'];

/** One stable random name per role within a case. */
function namer(next: () => number) {
  const made = new Map<string, string>();
  return (role: string) => {
    let name = made.get(role);
    if (!name) {
      const pick = () => WORDS[Math.floor(next() * WORDS.length)];
      name = `${pick()}${pick()[0].toUpperCase()}${pick().slice(1)}${made.size}`;
      made.set(role, name);
    }
    return name;
  };
}

function compose(vuln: Vuln, source: Source, flowId: string, protection: Protection, sink: Sink, guard: Guard | undefined, n: (k: string) => string): Record<string, string> {
  const flow = FLOWS[flowId];
  const key = n('key');
  const value = n('value');
  const before = flow.before?.(value, source, key, n) ?? '';
  const expr = flow.expr?.(value, source, key) ?? value;
  const declare = [flow.declare?.(n), guard?.declare].filter(Boolean).join('\n');

  const concreteSink = (x: string) => {
    const text = guard?.sink ? guard.sink(x) : sink.use(x);
    return text
      .replace(/^__HTML__\(([\s\S]*)\)$/, (_m, a: string) => source.html!(a))
      .replace(/^__REDIRECT__\(([\s\S]*)\)$/, (_m, a: string) => source.redirect!(a));
  };

  /** Protection followed by `after` on the protected value. */
  const protect = (x: string, after: (y: string) => string, reject: string): string => {
    if (!guard || guard.sink) return after(x);
    const lines: string[] = [];
    let y = x;
    if (guard.wrap) {
      y = n('clean');
      lines.push(`const ${y} = ${guard.wrap(x)};`);
    }
    if (guard.unless) lines.push(`if (!(${guard.unless(y)})) {\n  ${reject}\n}`);
    lines.push(after(y));
    return lines.join('\n');
  };

  const extra: Record<string, string> = {};
  let imports = sink.imports ?? '';
  let extraDeclare = '';
  let body: string;
  const moved = concreteSink('input');
  if (flow.call && !moved.startsWith('res.') && !/^(?:reply|ctx)\.|^return /.test(moved)) {
    const fn = n('helper');
    const cls = `${n('class')}Store`;
    if (flow.call === 'local-function') {
      extraDeclare = `async function ${fn}(input) {\n  ${moved}\n}`;
      body = protect(expr, (y) => `await ${fn}(${y});`, source.reject);
    } else if (flow.call === 'method') {
      extraDeclare = `class ${cls} {\n  async ${fn}(input) {\n    ${moved}\n  }\n}\nconst ${n('obj')} = new ${cls}();`;
      body = protect(expr, (y) => `await ${n('obj')}.${fn}(${y});`, source.reject);
    } else {
      const lib = n('lib');
      const directory = 'scripts/';
      const where = Object.keys(source.wrap({ imports: '', declare: '', body: '', extra: {} }, n))[0];
      const folder = where.slice(0, where.lastIndexOf('/') + 1) || directory;
      const esm = where.endsWith('.ts');
      const extension = esm ? 'ts' : 'js';
      const libImports = imports;
      if (flow.call === 'module') {
        extra[`${folder}${lib}.${extension}`] = `${libImports}\n\n${esm ? 'export ' : ''}async function ${fn}(input) {\n  ${moved}\n}\n${esm ? '' : `\nmodule.exports = { ${fn} };\n`}`;
        imports = esm ? `import { ${fn} } from './${lib}';` : `const { ${fn} } = require('./${lib}');`;
        body = protect(expr, (y) => `await ${fn}(${y});`, source.reject);
      } else {
        extra[`${folder}${lib}.${extension}`] = `${libImports}\n\n${esm ? 'export ' : ''}class ${cls} {\n  async ${fn}(input) {\n    ${moved}\n  }\n}\n${esm ? '' : `\nmodule.exports = ${cls};\n`}`;
        imports = esm ? `import { ${cls} } from './${lib}';` : `const ${cls} = require('./${lib}');`;
        extraDeclare = `const ${n('obj')} = new ${cls}();`;
        body = protect(expr, (y) => `await ${n('obj')}.${fn}(${y});`, source.reject);
      }
    }
  } else if (flow.around) {
    body = flow.around((x) => indent(protect(x, concreteSink, source.reject), '  '), value, n);
  } else {
    body = protect(expr, concreteSink, source.reject);
  }

  const pad = source.id === 'nestjs' ? '    ' : source.id === 'graphql' ? '      ' : source.id === 'websocket' || source.id === 'queue' ? '    ' : '  ';
  const files = source.wrap({ imports, declare: [declare, extraDeclare].filter(Boolean).join('\n'), body: indent([before, body].filter(Boolean).join('\n'), pad), extra }, n);
  return { ...files, ...extra };
}

export function buildGrid(seed = 1): GridCase[] {
  const next = random(seed);
  const cases: GridCase[] = [];
  let index = 0;
  const flows = Object.keys(FLOWS);
  const vulnIds = vulns((k) => k).map((v) => v.id);
  for (const vulnId of vulnIds) {
    for (const source of SOURCES) {
      for (const flowId of flows) {
        for (const protection of ['none', 'good', 'fake'] as Protection[]) {
          const n = namer(next);
          const vuln = vulns(n).find((v) => v.id === vulnId)!;
          if (vuln.httpOnly && !source.http) continue;
          // `process.env.X` and settings objects have no request to spread or destructure differently: keep one in three.
          if (!source.untrusted && (protection !== 'none' || index++ % 3 !== 0)) continue;
          // Compiling or deserializing anything that is not a literal is worth a review, whoever wrote the value.
          if (!source.untrusted && /^(?:codei|deser|xxe)$/.test(vulnId)) continue;
          const flow = FLOWS[flowId];
          // Returning a response from inside a callback or loop body does not answer the request.
          if (flow.around && vuln.httpOnly && (source.id === 'nextjs' || flowId === 'for-each')) continue;
          const turn = cases.length;
          const sink = vuln.sinks[turn % vuln.sinks.length];
          const pool = protection === 'good' ? vuln.good : protection === 'fake' ? vuln.fake : [];
          const guard = pool.length ? pool[(turn >> 1) % pool.length] : undefined;
          const stringified = !!flow.stringifies && !!vuln.needsObject;
          // Route params typed as strings aside, operator injection needs an object-valued source.
          const scalar = !!vuln.needsObject && (!source.untrusted || source.id === 'graphql'); // schema-typed arguments are scalars
          cases.push({
            id: `${vulnId}/${source.id}/${flowId}/${protection}`,
            vuln: vulnId, source: source.id, propagation: flowId, protection,
            variant: guard?.name ?? 'sink',
            cwes: vuln.cwes,
            vulnerable: source.untrusted && protection !== 'good' && !stringified && !scalar,
            files: compose(vuln, source, flowId, protection, sink, guard, n),
          });
        }
      }
    }
  }
  return cases;
}
