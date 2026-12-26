import assert from 'node:assert/strict';
import test from 'node:test';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

/**
 * Ordinary ways in which code carries a value from the request to a dangerous call.
 * IN is one field of the request and ALL the whole body; SINK(x) uses x. Every shape also runs with fixed values, where nothing may be reported.
 */
const HEAD = `const express=require('express');const fs=require('fs');const cp=require('child_process');const axios=require('axios');const util=require('util');
const app=express();const db=require('mysql').createConnection({});const defaults={n:'a'};\n`;
const SINKS: Record<string, [(x: string) => string, string]> = {
  sql: [(x) => `db.query("SELECT * FROM t WHERE n='"+${x}+"'")`, 'TAINT-SQL-INJECTION'],
  command: [(x) => `cp.exec('ls '+${x})`, 'TAINT-CMD-INJECTION'],
  path: [(x) => `fs.readFileSync('/data/'+${x})`, 'TAINT-PATH-TRAVERSAL'],
  ssrf: [(x) => `axios.get(${x})`, 'TAINT-SSRF'],
};
const route = (body: string, before = '') => ({ 'server/app.js': `${HEAD}${before}\napp.post('/x',(req,res)=>{ ${body} });` });
const SHAPES: Record<string, Record<string, string>> = {
  'field of a new object': route('const o=new M({n:IN}); SINK(o.n);', 'const M=function(d){this.n=d.n;};'),
  'constructor function': route('const o=new M(IN); SINK(o.n);', 'function M(n){this.n=n;}'),
  'class': route('const o=new M(IN); SINK(o.n);', 'class M{constructor(n){this.n=n;}}'),
  'class with a method': route('const o=new M(IN); o.run();', 'class M{constructor(n){this.n=n;} run(){ SINK(this.n); }}'),
  'method that returns a field': route('const o=new M(IN); SINK(o.get());', 'class M{constructor(n){this.n=n;} get(){ return this.n; }}'),
  'setter': route('const o=new M(); o.set(IN); o.run();', 'class M{set(n){this.n=n;} run(){ SINK(this.n); }}'),
  'prototype method': route('new M(IN).run();', 'function M(n){this.n=n;}\nM.prototype.run=function(){ SINK(this.n); };'),
  'prototype object': route('const o=new M(IN); o.run();', 'function M(n){this.n=n;}\nM.prototype={ run(){ SINK(this.n); } };'),
  'function attached to a model': route('M.find(new M(ALL));', 'const M=function(d){this.n=d.n;};\nM.find=(o)=>{ SINK(o.n); };'),
  'model that starts as an empty object': {
    'server/model.js': `${HEAD}const M={};\nM.find=async (n)=>{ SINK(n); };\nmodule.exports=M;`,
    'server/app.js': `${HEAD}const M=require('./model');\napp.post('/x',async (req,res)=>{ await M.find(IN); });`,
  },
  'model that is the exports object': {
    'server/model.js': `${HEAD}const M=module.exports={};\nM.find=(n)=>{ SINK(n); };`,
    'server/app.js': `${HEAD}const M=require('./model');\napp.post('/x',(req,res)=>{ M.find(IN); });`,
  },
  'model in another file': {
    'server/model.js': `${HEAD}const M=function(d){this.n=d.n;};\nM.find=(o,cb)=>{ SINK(o.n); };\nmodule.exports=M;`,
    'server/app.js': `${HEAD}const M=require('./model');\napp.post('/x',(req,res)=>{ const o=new M({n:IN}); M.find(o,()=>{}); });`,
  },
  'class in another file': {
    'server/job.js': `${HEAD}class Job{constructor(n){this.n=n;} run(){ SINK(this.n); }}\nmodule.exports=Job;`,
    'server/app.js': `${HEAD}const Job=require('./job');\napp.post('/x',(req,res)=>{ const job=new Job(IN); job.run(); });`,
  },
  'typed parameter property': {
    'server/app.ts': `import express from 'express';import fs from 'fs';import cp from 'child_process';import axios from 'axios';import mysql from 'mysql';
const db=mysql.createConnection({});const defaults={n:'a'};class Job{constructor(private n:string){} run(){ SINK(this.n); }}\nexpress().post('/x',(req,res)=>{ new Job(IN).run(); });`,
  },
  'nested destructuring': route('const {body:{n}}=REQ; SINK(n);'),
  'rest parameter': route('run(1,IN);', 'function run(...all){ SINK(all[1]); }'),
  'concat': route("SINK('x'.concat(IN));"),
  'util.format': route("SINK(util.format('x%s',IN));"),
  'reduce': route("SINK(Object.keys(ALL).reduce((s,k)=>s+k+'=1',''));"),
  'fromEntries': route('const o=Object.fromEntries(Object.entries(ALL)); SINK(o.n);'),
  'request property set by a middleware': route('SINK(req.wanted);', 'app.use((req,res,next)=>{ req.wanted=IN; next(); });'),
  'res.locals': route('SINK(res.locals.n);', 'app.use((req,res,next)=>{ res.locals.n=IN; next(); });'),
  'variable of the module': route('last=IN; run();', "let last='';\nfunction run(){ SINK(last); }"),
  'then chain': route('Promise.resolve(IN).then((n)=>{ SINK(n); });'),
  'list': route('const a=[]; a.push(IN); SINK(a[0]);'),
  'spread': route('const o={...ALL}; SINK(o.n);'),
};

/** The weaker rule about a function that pastes its own parameter does not follow the value, so it proves nothing here. */
const rules = (files: Record<string, string>) =>
  runLayer3SourceToSink(Object.entries(files).map(([path, content]) => ({ path, content, size: content.length })) as never, 'fullstack').detections.filter((d) => !d.title.startsWith('Function Pastes Its Parameter')).map((d) => d.ruleId);
const fill = (files: Record<string, string>, sink: (x: string) => string, harmful: boolean) => Object.fromEntries(Object.entries(files).map(([path, code]) => [path, code
  .replace(/SINK\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)/g, (_, x) => sink(x))
  .replace(/\bIN\b/g, harmful ? 'req.body.n' : 'process.env.NAME').replace(/\bALL\b/g, harmful ? 'req.body' : 'defaults').replace(/\bREQ\b/g, harmful ? 'req' : '{body:defaults}')]));

for (const [kind, [sink, rule]] of Object.entries(SINKS)) {
  test(`JavaScript: every carrying shape reaches a ${kind} call, and fixed values stay silent`, () => {
    const missed = Object.keys(SHAPES).filter((name) => !rules(fill(SHAPES[name], sink, true)).includes(rule));
    const noisy = Object.keys(SHAPES).filter((name) => rules(fill(SHAPES[name], sink, false)).length > 0);
    assert.deepEqual({ missed, noisy }, { missed: [], noisy: [] });
  });
}

const DB = "import Database from 'better-sqlite3';\nexport const db=new Database('x');";
const query = (n: string) => `db.prepare(\`SELECT * FROM t WHERE n='\${${n}}'\`).all()`;
const handlers: Record<string, [string, string, string]> = {
  'Remix loader': ['app/routes/a.tsx', `export async function loader({request}){ const url=new URL(request.url); return ${query("url.searchParams.get('n')")}; }`, `export async function loader({request}){ return ${query('process.env.N')}; }`],
  'Remix params': ['app/routes/a.$id.tsx', `export const loader=async({params})=>${query('params.id')};`, `export const loader=async({params})=>db.prepare('SELECT * FROM t WHERE n=?').all(params.id);`],
  'Remix form': ['app/routes/a.tsx', `export async function action({request}){ const f=await request.formData(); const n=f.get('n'); return ${query('n')}; }`, `export async function action({request}){ const f=await request.formData(); const n=Number(f.get('n')); return ${query('n')}; }`],
  'SvelteKit endpoint': ['src/routes/a/+server.ts', `export const GET=async({url})=>${query("url.searchParams.get('n')")};`, `export const GET=async({url})=>${query('LIMIT')};`],
  'SvelteKit form action': ['src/routes/a/+page.server.ts', `export const actions={ default: async({request})=>{ const d=await request.formData(); return ${query("d.get('n')")}; } } satisfies Actions;`, `export const actions={ default: async({request})=>${query('LIMIT')} };`],
  'Nuxt handler': ['server/api/a.post.ts', `export default defineEventHandler(async(event)=>{ const body=await readBody(event); return ${query('body.n')}; });`, `export default defineEventHandler(async(event)=>${query('LIMIT')});`],
};
test('JavaScript: handlers of Remix, SvelteKit and Nuxt receive input', () => {
  for (const [name, [path, bad, good]] of Object.entries(handlers)) {
    const run = (code: string) => rules({ [path.replace(/[^/]+\/[^/]+$/, 'db.server.ts')]: DB, [path]: `import {db} from '../db.server';\nconst LIMIT='a';\n${code}` });
    assert.ok(run(bad).includes('TAINT-SQL-INJECTION'), `${name}: missed`);
    assert.deepEqual(run(good), [], `${name}: harmless version reported`);
  }
});

test('JavaScript: a checked or replaced value stays silent in every carrier', () => {
  const quiet: Record<string, Record<string, string>> = {
    'number in a constructor': route('const o=new M(IN); SINK(o.n);', 'class M{constructor(n){this.n=parseInt(n,10);}}'),
    'another field': route('const o=new M(IN); SINK(o.kind);', "class M{constructor(n){this.n=n;this.kind='a';}}"),
    'request property from the session': route('SINK(req.wanted);', 'app.use((req,res,next)=>{ req.wanted=lookup(IN); next(); });'),
    'request property with two writers': route('SINK(req.wanted);', "app.use((req,res,next)=>{ req.wanted=IN; next(); });\napp.use((req,res,next)=>{ req.wanted=pick(req.wanted); next(); });"),
    'module variable hidden by a parameter': route('last=IN; run();', "let last='';\nfunction run(){ use('a'); }\nfunction use(last){ SINK(last); }"),
  };
  for (const [name, files] of Object.entries(quiet)) assert.deepEqual(rules(fill(files, SINKS.sql[0], true)), [], name);
});
