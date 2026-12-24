/** Grid cells for weaknesses that are not a source-to-sink flow: unsafe and safe spellings of the same code. */
import type { GridCase } from './generate';

interface Spec {
  id: string;
  cwes: number[];
  /** `name: files` for code that has the weakness, and code that does not. */
  bad: Record<string, Record<string, string>>;
  ok: Record<string, Record<string, string>>;
}

function specs(n: (k: string) => string): Spec[] {
  const item = n('item');
  const Item = item[0].toUpperCase() + item.slice(1);
  const route = n('route');
  const file = n('file');
  const express = "const express = require('express');\nconst app = express();\n";
  const post = (body: string, before = '') => ({ [`src/${file}.js`]: `${express}${before}\napp.post('/${route}', async (req, res) => {\n  ${body}\n});\n\napp.listen(3000);\n` });
  const js = (code: string) => ({ [`src/${file}.js`]: code });
  const session = "const session = require('express-session');\n";
  const jwt = "const jwt = require('jsonwebtoken');\n";
  const crypto = "const crypto = require('crypto');\n";
  const nest = (guards: string, klass = '', req = '', where = 'id') => ({
    [`src/${file}.controller.ts`]: `import { Controller, Delete, Get, Param, Req, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from './auth.guard';\n\n${klass}@Controller('${route}')\nexport class ${Item}Controller {\n  ${guards}\n  @Delete(':id')\n  async remove(@Param('id') id: string${req ? `, ${req}` : ''}) {\n    await this.repo.delete(${where});\n  }\n\n  @UseGuards(AuthGuard)\n  @Get('mine')\n  mine() {\n    return [];\n  }\n}\n`,
  });
  const koa = (mw: string, check = '') => js(`const Koa = require('koa');\nconst Router = require('@koa/router');\nconst jwt = require('koa-jwt');\nconst app = new Koa();\nconst router = new Router();\nconst requireAuth = jwt({ secret: process.env.JWT_SECRET });\n\nrouter.get('/me', requireAuth, async (ctx) => { ctx.body = ctx.state.user; });\nrouter.delete('/${route}/:id', ${mw}async (ctx) => {\n  ${check}\n  await ${Item}.deleteOne({ _id: ctx.params.id });\n  ctx.status = 204;\n});\n\napp.use(router.routes());\napp.listen(3000);\n`);
  const protectedApp = (mw: string, check = '') => js(`${express}const passport = require('passport');\nconst requireAuth = passport.authenticate('jwt', { session: false });\n\napp.get('/me', requireAuth, (req, res) => res.json({ id: req.user.id }));\napp.delete('/${route}/:id', ${mw}async (req, res) => {\n  ${check}\n  await ${Item}.deleteOne({ _id: req.params.id });\n  res.sendStatus(204);\n});\n\napp.listen(3000);\n`);
  const publicApp = (framework: string) => ({ [`examples/${file}.js`]: framework === 'express'
    ? `${express}app.get('/${route}', async (req, res) => res.json(await ${Item}.find()));\napp.post('/${route}', async (req, res) => res.json(await ${Item}.create({ title: String(req.body.title) })));\napp.delete('/${route}/:id', async (req, res) => {\n  await ${Item}.deleteOne({ _id: String(req.params.id) });\n  res.sendStatus(204);\n});\napp.listen(3000);\n`
    : `const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\nconst router = new Router();\nrouter.get('/${route}/:id', async (ctx) => { ctx.body = await ${Item}.findById(ctx.params.id); });\nrouter.delete('/${route}/:id', async (ctx) => {\n  await ${Item}.deleteOne({ _id: ctx.params.id });\n  ctx.status = 204;\n});\napp.use(router.routes());\napp.listen(3000);\n` });
  // The same public demo beside an unrelated sample that does authenticate: separate programs, not one app.
  const sibling = () => ({
    [`samples/${n('dirA')}/app.js`]: publicApp('koa')[`examples/${file}.js`],
    [`samples/${n('dirB')}/app.js`]: `const Koa = require('koa');\nconst jwt = require('jsonwebtoken');\nconst app = new Koa();\napp.use(async (ctx, next) => { ctx.state.user = jwt.verify(ctx.headers.authorization, process.env.KEY); await next(); });\napp.listen(3001);\n`,
  });

  return [
    {
      id: 'authz', cwes: [862, 863, 639, 285, 284, 306],
      bad: {
        express: protectedApp(''), koa: koa(''), nest: nest(''),
      },
      ok: {
        express: protectedApp('requireAuth, ', `const found = await ${Item}.findOne({ _id: req.params.id, ownerId: req.user.id });\n  if (!found) return res.sendStatus(404);`),
        'express-owner': protectedApp('requireAuth, ', `if (req.params.id !== String(req.user.id)) return res.sendStatus(403);`),
        koa: koa('requireAuth, ', `if (ctx.params.id !== ctx.state.user.id) ctx.throw(403);`),
        nest: nest('@UseGuards(AuthGuard)', '', "@Req() req: any", '{ id, ownerId: req.user.id }'),
        'public-express': publicApp('express'),
        'public-koa': publicApp('koa'),
        'sibling-samples': sibling(),
      },
    },
    {
      id: 'csrf', cwes: [352, 1385, 346],
      bad: {
        session: post(`${Item}.create({ owner: req.session.userId, title: String(req.body.title) });\n  res.sendStatus(201);`, `${session}app.use(session({ secret: process.env.KEY, cookie: { secure: true, httpOnly: true } }));`),
      },
      ok: {
        csurf: post(`${Item}.create({ owner: req.session.userId });\n  res.sendStatus(201);`, `${session}const csrf = require('csurf');\napp.use(session({ secret: process.env.KEY, cookie: { secure: true, sameSite: 'strict' } }));\napp.use(csrf());`),
        bearer: post(`const token = req.headers.authorization;\n  ${Item}.create({ by: verify(token) });\n  res.sendStatus(201);`),
        'same-site': post(`${Item}.create({ owner: req.session.userId });\n  res.sendStatus(201);`, `${session}app.use(session({ secret: process.env.KEY, cookie: { secure: true, sameSite: 'strict' } }));`),
      },
    },
    {
      id: 'jwt', cwes: [287, 327, 345, 347, 613, 757, 798, 321],
      bad: {
        'none-algorithm': js(`${jwt}module.exports = (token) => jwt.verify(token, process.env.KEY, { algorithms: ['none'] });\n`),
        'hard-coded-key': js(`${jwt}module.exports = (user) => jwt.sign({ id: user.id }, 'Kq8#mP2$vL9!xR4z', { expiresIn: '1h' });\n`),
        'key-constant': js(`${jwt}const ${n('key')} = 'Kq8#mP2$vL9!xR4z';\nmodule.exports = (token) => jwt.verify(token, ${n('key')});\n`),
        fallback: js(`${jwt}module.exports = (token) => jwt.verify(token, process.env.KEY || 'changeme-please');\n`),
        'ignore-expiry': js(`${jwt}module.exports = (token) => jwt.verify(token, process.env.KEY, { ignoreExpiration: true });\n`),
        'no-expiry': js(`${jwt}module.exports = (user) => jwt.sign({ id: user.id }, process.env.KEY);\n`),
        'decode-only': post(`const claims = jwt.decode(req.headers.authorization);\n  if (claims.admin) await ${Item}.deleteMany({});\n  res.json(claims);`, jwt),
      },
      ok: {
        verify: js(`${jwt}module.exports = (token) => jwt.verify(token, process.env.KEY, { algorithms: ['HS256'] });\n`),
        sign: js(`${jwt}module.exports = (user) => jwt.sign({ id: user.id }, process.env.KEY, { expiresIn: '1h' });\n`),
        'exp-claim': js(`${jwt}module.exports = (user) => jwt.sign({ id: user.id, exp: Math.floor(Date.now() / 1000) + 600 }, process.env.KEY);\n`),
      },
    },
    {
      id: 'cookie', cwes: [315, 614, 1004, 1275],
      bad: {
        flags: post(`res.cookie('session', await issue(req.body.code));\n  res.end();`),
        insecure: post(`res.cookie('session', await issue(req.body.code), { httpOnly: false, secure: false });\n  res.end();`),
        middleware: js(`${express}${session}app.use(session({ secret: process.env.KEY, cookie: { secure: false, httpOnly: false } }));\napp.listen(3000);\n`),
      },
      ok: {
        flags: post(`res.cookie('session', await issue(req.body.code), { httpOnly: true, secure: true, sameSite: 'lax' });\n  res.end();`),
        options: post(`res.cookie('session', await issue(req.body.code), ${n('opts')});\n  res.end();`, `const ${n('opts')} = { httpOnly: true, secure: true, sameSite: 'strict' };`),
        clear: post(`res.clearCookie('session');\n  res.end();`),
      },
    },
    {
      id: 'session', cwes: [384, 613],
      bad: {
        fixation: post(`const user = await ${Item}.findOne({ name: String(req.body.name) });\n  if (user && (await bcrypt.compare(req.body.password, user.hash))) req.session.userId = user.id;\n  res.end();`, `const bcrypt = require('bcrypt');\n${session}`),
      },
      ok: {
        regenerate: post(`const user = await ${Item}.findOne({ name: String(req.body.name) });\n  if (user && (await bcrypt.compare(req.body.password, user.hash))) {\n    return req.session.regenerate(() => {\n      req.session.userId = user.id;\n      res.end();\n    });\n  }\n  res.end();`, `const bcrypt = require('bcrypt');\n${session}`),
      },
    },
    {
      id: 'logging', cwes: [532, 312, 117, 93],
      bad: {
        password: post(`console.log('login', req.body.password);\n  res.end();`),
        body: post(`logger.info(\`request \${JSON.stringify(req.body)}\`);\n  res.end();`, "const logger = require('pino')();"),
        token: post(`const token = await issue(req.body.code);\n  console.info('issued ' + token);\n  res.end();`),
        destructured: post(`const { password: ${n('a')} } = req.body;\n  console.log(${n('a')});\n  res.end();`),
      },
      ok: {
        count: post(`const rows = await ${Item}.find();\n  console.log('rows', rows.length);\n  res.end();`),
        boot: js(`${express}app.listen(3000, () => console.log('listening on 3000'));\n`),
        'password-flag': post(`console.log('password changed for account', req.user.id);\n  res.end();`),
        masked: post(`console.log('login attempt', { password: '[redacted]' });\n  res.end();`),
      },
    },
    {
      id: 'massassign', cwes: [915],
      bad: {
        create: post(`await ${Item}.create(req.body);\n  res.end();`),
        update: post(`await ${Item}.findByIdAndUpdate(req.user.id, req.body);\n  res.end();`),
        spread: post(`await ${Item}.create({ ...req.body, at: Date.now() });\n  res.end();`),
        constructed: post(`const row = new ${Item}(req.body);\n  await row.save();\n  res.end();`),
        assign: post(`const row = await ${Item}.findById(req.user.id);\n  Object.assign(row, req.body);\n  await row.save();\n  res.end();`),
        alias: post(`const ${n('a')} = req.body;\n  await ${Item}.create(${n('a')});\n  res.end();`),
        role: post(`await ${Item}.create({ name: String(req.body.name), role: req.body.role });\n  res.end();`),
      },
      ok: {
        fields: post(`await ${Item}.create({ name: String(req.body.name), color: String(req.body.color) });\n  res.end();`),
        picked: post(`const { name, color } = req.body;\n  await ${Item}.create({ name, color });\n  res.end();`),
        fresh: post(`const row = Object.assign({}, defaults, { name: String(req.body.name) });\n  await ${Item}.create(row);\n  res.end();`),
      },
    },
    {
      id: 'proto', cwes: [1321, 915],
      bad: {
        'nested-write': post(`const { a, b, value } = req.body;\n  ${n('store')}[a][b] = value;\n  res.end();`, `const ${n('store')} = {};`),
        merge: post(`${n('merge')}(${n('store')}, req.body);\n  res.end();`, `const ${n('store')} = {};\nfunction ${n('merge')}(target, patch) {\n  for (const key in patch) {\n    if (typeof patch[key] === 'object') ${n('merge')}(target[key] || (target[key] = {}), patch[key]);\n    else target[key] = patch[key];\n  }\n  return target;\n}`),
        lodash: post(`_.merge(${n('store')}, req.body);\n  res.end();`, `const _ = require('lodash');\nconst ${n('store')} = {};`),
        'lodash-set': post(`_.set(${n('store')}, req.body.path, req.body.value);\n  res.end();`, `const _ = require('lodash');\nconst ${n('store')} = {};`),
      },
      ok: {
        'key-check': post(`const { a, b, value } = req.body;\n  if (a === '__proto__' || a === 'constructor' || b === '__proto__') return res.sendStatus(400);\n  ${n('store')}[a][b] = value;\n  res.end();`, `const ${n('store')} = {};`),
        map: post(`${n('store')}.set(String(req.body.a), req.body.value);\n  res.end();`, `const ${n('store')} = new Map();`),
        'safe-merge': post(`${n('merge')}(${n('store')}, req.body);\n  res.end();`, `const ${n('store')} = {};\nfunction ${n('merge')}(target, patch) {\n  for (const key of Object.keys(patch)) {\n    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n    target[key] = patch[key];\n  }\n  return target;\n}`),
        'literal-merge': post(`_.merge(${n('store')}, { limit: 10 });\n  res.end();`, `const _ = require('lodash');\nconst ${n('store')} = {};`),
      },
    },
    {
      id: 'upload', cwes: [434],
      bad: {
        'no-limits': js(`${express}const multer = require('multer');\nconst upload = multer({ dest: 'uploads/' });\napp.post('/${route}', upload.single('file'), (req, res) => res.end());\napp.listen(3000);\n`),
      },
      ok: {
        limits: js(`${express}const multer = require('multer');\nconst upload = multer({ dest: 'uploads/', limits: { fileSize: 1024 * 1024 }, fileFilter: (req, file, done) => done(null, file.mimetype === 'image/png') });\napp.post('/${route}', upload.single('file'), (req, res) => res.end());\napp.listen(3000);\n`),
      },
    },
    {
      id: 'cors', cwes: [942, 346],
      bad: {
        reflect: js(`${express}const cors = require('cors');\napp.use(cors({ origin: true, credentials: true }));\napp.listen(3000);\n`),
        header: post(`res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n  res.end();`),
      },
      ok: {
        fixed: js(`${express}const cors = require('cors');\napp.use(cors({ origin: 'https://app.example.com', credentials: true }));\napp.listen(3000);\n`),
        list: js(`${express}const cors = require('cors');\napp.use(cors({ origin: ['https://app.example.com'], credentials: true }));\napp.listen(3000);\n`),
      },
    },
    {
      id: 'secret', cwes: [798, 259, 321, 540, 547],
      bad: {
        'aws-key': js(`module.exports = { accessKeyId: 'AKIAZ7QK4MXP2LDN8RTV', region: 'eu-west-1' };\n`),
        stripe: js(`const stripe = require('stripe')('sk_live_${'4eC39HqLyjWDarjtT1zdp7dc'}');\n`),
        password: js(`const mysql = require('mysql2');\nmodule.exports = mysql.createConnection({ host: 'db', user: 'root', password: 'S3cr3t-Pa55w0rd!' });\n`),
        connection: js(`const { Pool } = require('pg');\nmodule.exports = new Pool({ connectionString: 'postgres://admin:S3cr3tPa55@db.internal:5432/app' });\n`),
        'session-key': js(`${express}${session}app.use(session({ secret: 'keyboard cat 9f8a7b', cookie: { secure: true } }));\napp.listen(3000);\n`),
      },
      ok: {
        env: js(`const mysql = require('mysql2');\nmodule.exports = mysql.createConnection({ host: 'db', user: 'root', password: process.env.DB_PASSWORD });\n`),
        placeholder: js(`module.exports = { password: '', apiKey: '<your-api-key>' };\n`),
        labels: js(`module.exports = { passwordLabel: 'Enter your password', tokenHeader: 'x-auth-token', secretName: 'prod/db/password' };\n`),
        connection: js(`const { Pool } = require('pg');\nmodule.exports = new Pool({ connectionString: process.env.DATABASE_URL || 'postgres://localhost:5432/app' });\n`),
      },
    },
    {
      id: 'password-hash', cwes: [916, 327, 328, 759, 760, 256, 312, 319],
      bad: {
        md5: post(`const hashed = crypto.createHash('md5').update(req.body.password).digest('hex');\n  await ${Item}.create({ hashed });\n  res.end();`, crypto),
        sha1: post(`const { password } = req.body;\n  const hashed = crypto.createHash('sha1').update(password).digest('hex');\n  await ${Item}.create({ hashed });\n  res.end();`, crypto),
        plain: post(`await ${Item}.create({ name: String(req.body.name), password: req.body.password });\n  res.end();`),
      },
      ok: {
        bcrypt: post(`const hashed = await bcrypt.hash(req.body.password, 12);\n  await ${Item}.create({ password: hashed });\n  res.end();`, "const bcrypt = require('bcrypt');"),
        checksum: js(`${crypto}module.exports = (buffer) => crypto.createHash('sha1').update(buffer).digest('hex');\n`),
        etag: js(`${crypto}module.exports = (value) => crypto.createHash('md5').update(JSON.stringify(value)).digest('base64');\n`),
      },
    },
    {
      id: 'random', cwes: [330, 335, 337, 338, 340, 1241],
      bad: {
        token: js(`exports.createResetToken = () => Math.random().toString(36).slice(2);\n`),
        session: post(`const sessionId = String(Math.random());\n  await ${Item}.create({ sessionId });\n  res.json({ sessionId });`),
        otp: js(`exports.generate = () => {\n  const otp = Math.floor(100000 + Math.random() * 900000);\n  return otp;\n};\n`),
      },
      ok: {
        crypto: js(`${crypto}exports.createResetToken = () => crypto.randomBytes(32).toString('hex');\n`),
        jitter: js(`exports.delay = (base) => base + Math.random() * 100;\n`),
        colour: js(`exports.pick = (colours) => colours[Math.floor(Math.random() * colours.length)];\n`),
      },
    },
    {
      id: 'cipher', cwes: [327, 326, 329],
      bad: {
        des: js(`${crypto}exports.seal = (text, key, iv) => crypto.createCipheriv('des-ecb', key, iv).update(text);\n`),
        ecb: js(`${crypto}exports.seal = (text, key) => crypto.createCipheriv('aes-256-ecb', key, null).update(text);\n`),
        legacy: js(`${crypto}exports.seal = (text) => crypto.createCipher('aes-256-cbc', process.env.KEY).update(text);\n`),
      },
      ok: {
        gcm: js(`${crypto}exports.seal = (text, key) => crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12)).update(text);\n`),
      },
    },
    {
      id: 'tls', cwes: [295, 319],
      bad: {
        agent: js(`const https = require('https');\nmodule.exports = new https.Agent({ rejectUnauthorized: false });\n`),
        env: js(`process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n`),
      },
      ok: { agent: js(`const https = require('https');\nmodule.exports = new https.Agent({ rejectUnauthorized: true, keepAlive: true });\n`) },
    },
    {
      id: 'error-exposure', cwes: [209, 200, 497],
      bad: {
        stack: post(`try {\n    await ${Item}.create({ a: 1 });\n  } catch (error) {\n    return res.status(500).send(error.stack);\n  }\n  res.end();`),
        object: post(`try {\n    await ${Item}.create({ a: 1 });\n  } catch (err) {\n    return res.status(500).json({ error: err });\n  }\n  res.end();`),
        env: post(`res.json(process.env);`),
      },
      ok: {
        generic: post(`try {\n    await ${Item}.create({ a: 1 });\n  } catch (error) {\n    console.error(error);\n    return res.status(500).json({ error: 'failed' });\n  }\n  res.end();`),
        next: post(`try {\n    await ${Item}.create({ a: 1 });\n  } catch (error) {\n    return next(error);\n  }\n  res.end();`),
      },
    },
  ];
}

export function buildRuleGrid(seed = 1): GridCase[] {
  const cases: GridCase[] = [];
  // Two independently named copies of every spelling, so a rule that leans on a name shows up as a split.
  for (let round = 0; round < 2; round++) {
    let counter = seed * 7919 + round * 104729;
    const made = new Map<string, string>();
    const syllables = ['zor', 'vex', 'quil', 'mab', 'tun', 'fep', 'lor', 'gan', 'pib', 'dak', 'nul', 'ryn'];
    const n = (role: string) => {
      let name = made.get(role);
      if (!name) {
        counter = (counter * 48271) % 2147483647;
        name = `${syllables[counter % syllables.length]}${syllables[(counter >> 5) % syllables.length]}${made.size}`;
        made.set(role, name);
      }
      return name;
    };
    for (const spec of specs(n)) {
      for (const [vulnerable, list] of [[true, spec.bad], [false, spec.ok]] as const) {
        for (const [variant, files] of Object.entries(list)) {
          cases.push({
            id: `${spec.id}/${vulnerable ? 'unsafe' : 'safe'}/${variant}/${round}`,
            vuln: spec.id, source: 'rule', propagation: variant, protection: vulnerable ? 'none' : 'good',
            variant, cwes: spec.cwes, vulnerable, files,
          });
        }
      }
    }
  }
  return cases;
}
