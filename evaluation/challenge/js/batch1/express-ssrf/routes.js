const express = require('express');
const { fetchPreview, fetchPartner, fetchPrefixed, pingHost, getUser, client } = require('./httpClient');

const router = express.Router();

router.post('/preview', async (req, res) => {
  const { url } = req.body;
  res.json((await fetchPreview(url)).data);
});
router.post('/partner', async (req, res) => res.json((await fetchPartner(req.body.url)).data));
router.post('/prefixed', async (req, res) => res.json(await fetchPrefixed(req.body.url)));
router.get('/ping', async (req, res) => {
  await pingHost(req.query);
  res.send('ok');
});
router.get('/user/:id', async (req, res) => res.json(await getUser(req.params.id)));
router.post('/hook', async (req, res) => {
  const job = { destination: req.body.callbackUrl, body: { ok: true } };
  await client.post(job.destination, job.body);
  res.sendStatus(202);
});

module.exports = router;
