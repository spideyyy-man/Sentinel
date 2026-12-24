const express = require('express');
const fs = require('fs');
const path = require('path');
const { BASE, stripDots, within, startsBase } = require('./paths');

const app = express();

const readers = {
  text(file) {
    return fs.readFileSync(file, 'utf8');
  },
};

app.get('/a', (req, res) => {
  const file = [BASE, req.query.f].join('/');
  res.send(readers.text(file));
});
app.get('/b', (req, res) => {
  fs.readFile(`${BASE}/${stripDots(req.query.f)}`, (err, data) => res.end(data));
});
app.get('/c', (req, res) => {
  fs.readFile(within(req.query.f), (err, data) => res.end(data));
});
app.get('/d', (req, res) => {
  fs.createReadStream(startsBase(req.query.f)).pipe(res);
});
app.post('/upload', async (req, res) => {
  const [first] = req.body.files;
  await fs.promises.writeFile(path.join(BASE, first.name), first.data);
  res.end();
});
app.post('/upload-safe', async (req, res) => {
  const ext = req.body.kind === 'png' ? 'png' : 'jpg';
  await fs.promises.writeFile(path.join(BASE, `${Date.now()}.${ext}`), req.body.data);
  res.end();
});
