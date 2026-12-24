import { exec, execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import express from 'express';

const run = promisify(exec);
const runFile = promisify(execFile);
const app = express();

class Converter {
  options: { input: string; format: string };
  constructor(input: string, format: string) {
    this.options = { input, format };
  }
  command() {
    const { input, format } = this.options;
    return ['convert', input, `out.${format}`].join(' ');
  }
  async unsafe() {
    return run(this.command());
  }
  async safe() {
    const { input, format } = this.options;
    return runFile('convert', ['--', input, `out.${format}`]);
  }
}

app.post('/convert', async (req, res) => {
  await new Converter(req.body.input, req.body.format).unsafe();
  res.send('ok');
});
app.post('/convert-safe', async (req, res) => {
  await new Converter(req.body.input, req.body.format).safe();
  res.send('ok');
});
app.post('/zip', (req, res) => {
  spawn('zip', ['-r', 'a.zip', req.body.dir], { shell: true });
  res.send('ok');
});
app.get('/go', (req, res) => {
  const next = req.query.next as string;
  if (next.startsWith('/')) return res.redirect(next);
  res.redirect('/');
});
app.get('/go-safe', (req, res) => {
  const next = new URL(req.query.next as string, 'https://app.example');
  if (next.origin !== 'https://app.example') return res.redirect('/');
  res.redirect(next.toString());
});
app.post('/calc', (req, res) => {
  const fn = new Function('x', `return ${req.body.formula}`);
  res.json(fn(1));
});
app.post('/calc-safe', (req, res) => {
  res.json(JSON.parse(req.body.formula));
});
