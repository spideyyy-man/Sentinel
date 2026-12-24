import express from 'express';
import _ from 'lodash';
import { merge, mergeSafe, setPath, tally } from './deep.js';

const app = express();
const defaults = { theme: 'light' };
const store = {};

app.post('/prefs', (req, res) => res.json(merge({}, req.body)));
app.post('/prefs-safe', (req, res) => res.json(mergeSafe({}, req.body)));
app.post('/path', (req, res) => {
  setPath(store, req.body.key, req.body.value);
  res.send('ok');
});
app.post('/words', (req, res) => res.json([...tally(req.body.words)]));
app.post('/lodash', (req, res) => {
  res.json(_.merge(defaults, req.body));
});
app.post('/lodash-safe', (req, res) => {
  res.json(_.merge({}, defaults, { theme: String(req.body.theme) }));
});
app.post('/slot', (req, res) => {
  const { user, field, value } = req.body;
  store[user] ??= {};
  store[user][field] = value;
  res.send('ok');
});
