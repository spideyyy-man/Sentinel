const express = require('express');
const app = express();

const esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

app.get('/hello', (req, res) => {
  const greeting = buildGreeting(req.query.name);
  res.send(greeting);
});

app.get('/hello-safe', (req, res) => {
  res.send(`<h1>Hello ${esc(req.query.name)}</h1>`);
});

app.get('/hello-json', (req, res) => {
  res.json({ greeting: req.query.name });
});

function buildGreeting(who) {
  return '<h1>Hello ' + who + '</h1>';
}
