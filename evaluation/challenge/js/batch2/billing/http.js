const Router = require('express').Router;
const jwt = require('jsonwebtoken');
const store = require('./store');

const router = Router();

router.post('/search', async (req, res) => res.json(await store.search(req.body)));
router.get('/status', async (req, res) => res.json(await store.searchStatus(req.query.s)));
router.get('/ordered', async (req, res) => res.json(await store.ordered(req.query.by)));
router.get('/page', async (req, res) => res.json(await store.page(req.query.size)));
router.get('/ref/:ref', async (req, res) => res.json(await store.byRef(req.params.ref)));

function authenticate(req, res, next) {
  const raw = req.get('authorization').split(' ')[1];
  const header = JSON.parse(Buffer.from(raw.split('.')[0], 'base64url'));
  req.user = jwt.verify(raw, process.env.KEY, { algorithms: [header.alg] });
  next();
}

function authenticateFixed(req, res, next) {
  const raw = req.get('authorization').split(' ')[1];
  req.user = jwt.verify(raw, process.env.KEY, { algorithms: ['RS256'], audience: 'billing' });
  next();
}

function session(req) {
  const claims = JSON.parse(Buffer.from(req.cookies.t.split('.')[1], 'base64url'));
  return claims.userId;
}

module.exports = { router, authenticate, authenticateFixed, session };
