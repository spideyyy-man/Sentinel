import Fastify from 'fastify';
import { readClaims, verifyClaims } from './tokens';
import { audit, redact } from './audit';

const app = Fastify();

app.get('/me', async (req, reply) => {
  const claims = readClaims(req.headers.authorization!.slice(7));
  if (claims.role !== 'admin') return reply.code(403).send();
  return { sub: claims.sub };
});

app.get('/me-safe', async (req) => ({ sub: verifyClaims(req.headers.authorization!.slice(7)).sub }));

app.post('/pay', async (req) => {
  audit('payment', req.headers);
  return { ok: true };
});

app.post('/pay-safe', async (req) => {
  audit('payment', redact(req.headers));
  return { ok: true };
});

app.post('/reset', async (req) => {
  const { newPassword: value, userId } = req.body as any;
  req.log.info({ userId, value }, 'password reset');
  req.log.info({ userId, length: value.length }, 'password reset');
  return { ok: true };
});

app.get('/boot', async () => {
  console.log('db', process.env.DATABASE_PASSWORD);
  console.log('db password configured:', Boolean(process.env.DATABASE_PASSWORD));
  return {};
});
