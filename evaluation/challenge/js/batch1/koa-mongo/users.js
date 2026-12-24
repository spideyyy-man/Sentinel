import Router from '@koa/router';
import { pickFilter, stringFilter, escapeRegex } from './filters.js';
import { User } from './model.js';

export const router = new Router();

router.post('/login', async (ctx) => {
  const user = await User.findOne(pickFilter(ctx.request.body));
  ctx.body = { ok: Boolean(user) };
});

router.post('/login-safe', async (ctx) => {
  const user = await User.findOne(stringFilter(ctx.request.body));
  ctx.body = { ok: Boolean(user) };
});

router.get('/find', async (ctx) => {
  const { name } = ctx.query;
  ctx.body = await User.find({ name: new RegExp(name, 'i') });
});

router.get('/find-safe', async (ctx) => {
  const { name } = ctx.query;
  ctx.body = await User.find({ name: new RegExp(escapeRegex(String(name)), 'i') });
});

router.post('/report', async (ctx) => {
  const { expr } = ctx.request.body;
  ctx.body = await User.find({ $where: `this.score > ${expr}` });
});

router.post('/update', async (ctx) => {
  await User.updateOne({ _id: ctx.state.user.id }, ctx.request.body);
  ctx.body = 'ok';
});

router.post('/update-safe', async (ctx) => {
  const { displayName } = ctx.request.body;
  await User.updateOne({ _id: ctx.state.user.id }, { $set: { displayName: String(displayName) } });
  ctx.body = 'ok';
});
