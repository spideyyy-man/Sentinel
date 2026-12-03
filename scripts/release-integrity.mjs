import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

async function digest(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

/** Enumerate actual output files; do not follow links or paths supplied by a receipt. */
export async function inventory(root) {
  if (!(await fs.lstat(root)).isDirectory()) throw new Error('Build directory is not a regular directory.');
  const files = [];
  async function walk(dir, prefix = '') {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const relative = prefix + entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full, relative + '/');
      else if (entry.isFile()) {
        const before = await fs.lstat(full);
        if (!before.isFile()) throw new Error('Build entry changed during inventory.');
        const sha256 = await digest(full);
        const after = await fs.lstat(full);
        if (!after.isFile() || before.size !== after.size || before.mtimeMs !== after.mtimeMs) throw new Error('Build entry changed during inventory.');
        files.push({ path: relative, bytes: after.size, sha256 });
      } else throw new Error('Build directory contains a link or unsupported entry.');
    }
  }
  await walk(root);
  return files.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

export function compareInventories(expected, actual) {
  if (!Array.isArray(expected) || !Array.isArray(actual)) throw new Error('Invalid inventory.');
  function indexed(items) {
    const map = new Map();
    for (const file of items) {
      if (!file || typeof file.path !== 'string' || !file.path || !Number.isSafeInteger(file.bytes) || file.bytes < 0 ||
          typeof file.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(file.sha256) || map.has(file.path)) throw new Error('Invalid or duplicate inventory entry.');
      map.set(file.path, file);
    }
    return map;
  }
  const old = indexed(expected), now = indexed(actual);
  const missing = [...old.keys()].filter(p => !now.has(p));
  const added = [...now.keys()].filter(p => !old.has(p));
  const changed = [...old.keys()].filter(p => now.has(p) &&
    (old.get(p).sha256 !== now.get(p).sha256 || old.get(p).bytes !== now.get(p).bytes));
  return { matches: !missing.length && !added.length && !changed.length, missing, added, changed };
}

async function main() {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const dist = path.join(root, 'dist');
  const [mode, receiptPath, ...extra] = process.argv.slice(2);
  if (extra.length || !['create','verify'].includes(mode) || (mode === 'create' && receiptPath) || (mode === 'verify' && !receiptPath)) {
    throw new Error('Usage: release-integrity.mjs create | verify <receipt.json>');
  }
  const files = await inventory(dist);
  for (const required of ['index.html','server.mjs']) {
    if (!files.some(f => f.path === required && f.bytes > 0)) throw new Error('Required build output missing: ' + required);
  }
  const inputDigests = {};
  for (const name of ['package.json','bun.lock']) inputDigests[name] = await digest(path.join(root,name));
  if (mode === 'create') {
    const directory = path.join(root,'evaluation','results','release-receipts');
    await fs.mkdir(directory,{recursive:true});
    const createdAt = new Date().toISOString();
    const destination = path.join(directory, 'build-' + createdAt.replace(/[:.]/g,'-') + '.json');
    const receipt = { format: 'sentinel-build-inventory-v1', createdAt, node: process.version, platform: process.platform,
      inputDigests, files, scope: 'Unsigned local file inventory; not an attestation of source, dependency installation, or production safety.' };
    await fs.writeFile(destination, JSON.stringify(receipt,null,2)+'\n', {flag:'wx'});
    console.log(JSON.stringify({ status:'CREATED', receipt:path.relative(root,destination), files:files.length, bytes:files.reduce((n,f)=>n+f.bytes,0) }));
  } else {
    const receipt = JSON.parse(await fs.readFile(path.resolve(receiptPath),'utf8'));
    if (receipt?.format !== 'sentinel-build-inventory-v1' || !receipt.inputDigests) throw new Error('Unsupported receipt format.');
    const result = compareInventories(receipt.files,files);
    const changedInputs = Object.keys(inputDigests).filter(k => receipt.inputDigests[k] !== inputDigests[k]);
    const environmentMatches = receipt.node === process.version && receipt.platform === process.platform;
    const pass = result.matches && !changedInputs.length && environmentMatches;
    console.log(JSON.stringify({ status:pass?'PASS':'FAIL', files:files.length, ...result, changedInputs, environmentMatches }));
    if (!pass) process.exitCode=1;
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(err => { console.error(err instanceof Error ? err.message : String(err)); process.exitCode=1; });
}
