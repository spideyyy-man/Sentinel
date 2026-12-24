const express = require('express');
const pino = require('pino');
const { Account, Note } = require('./models');
const { requireLogin } = require('./auth');

const log = pino();
const router = express.Router();

function describe(account) {
  return { id: account.id, apiKey: account.apiKey };
}

router.post('/rotate', requireLogin, async (req, res) => {
  const account = await Account.findById(req.user.id);
  log.info(describe(account), 'rotated');
  log.info({ id: account.id }, 'rotated');
  res.sendStatus(204);
});

router.post('/signup', async (req, res) => {
  const credentials = { email: req.body.email, password: req.body.password };
  log.debug({ credentials }, 'signup');
  log.debug({ email: credentials.email }, 'signup');
  res.sendStatus(201);
});

router.get('/notes/:id', requireLogin, async (req, res) => {
  const note = await Note.findById(req.params.id);
  res.json(note);
});

router.get('/notes-safe/:id', requireLogin, async (req, res) => {
  const note = await Note.findById(req.params.id);
  if (!note || String(note.owner) !== req.user.id) return res.sendStatus(404);
  res.json(note);
});

router.post('/profile', requireLogin, async (req, res) => {
  const account = await Account.findById(req.user.id);
  Object.assign(account, req.body);
  await account.save();
  res.sendStatus(204);
});

router.post('/profile-safe', requireLogin, async (req, res) => {
  const account = await Account.findById(req.user.id);
  account.bio = String(req.body.bio);
  await account.save();
  res.sendStatus(204);
});

router.post('/flags', requireLogin, (req, res) => {
  const flags = {};
  for (const { group, name, on } of req.body.flags) {
    flags[group] = flags[group] || {};
    flags[group][name] = on;
  }
  res.json(flags);
});

router.post('/flags-safe', requireLogin, (req, res) => {
  const flags = new Map();
  for (const { group, on } of req.body.flags) flags.set(group, Boolean(on));
  res.json([...flags]);
});

router.post('/clone', requireLogin, (req, res) => {
  const copy = {};
  const walk = (to, from) => {
    Object.keys(from).forEach((k) => {
      if (from[k] && typeof from[k] === 'object') walk((to[k] ||= {}), from[k]);
      else to[k] = from[k];
    });
  };
  walk(copy, req.body);
  res.json(copy);
});

module.exports = router;
