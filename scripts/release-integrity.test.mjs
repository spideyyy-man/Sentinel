import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { inventory, compareInventories } from './release-integrity.mjs';

async function withFixture(run) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-build-receipt-'));
  try {
    await fs.mkdir(path.join(dir,'assets'));
    await fs.writeFile(path.join(dir,'index.html'),'hello');
    await fs.writeFile(path.join(dir,'assets','index.js'),'export const greeting = "hello";');
    await run(dir);
  } finally { await fs.rm(dir,{recursive:true,force:true}); }
}
test('release inventory is deterministic and uses relative paths',async()=>withFixture(async dir=>{
  const first=await inventory(dir);
  assert.deepEqual(first,await inventory(dir));
  assert.deepEqual(first.map(f=>f.path),['assets/index.js','index.html']);
  assert.equal(first[1].sha256,'2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
  assert.equal(compareInventories(first,first).matches,true);
}));
test('release inventory identifies changed, absent and extra outputs',async()=>withFixture(async dir=>{
  const first=await inventory(dir);
  await fs.writeFile(path.join(dir,'index.html'),'world');
  await fs.unlink(path.join(dir,'assets','index.js'));
  await fs.writeFile(path.join(dir,'new.txt'),'new');
  assert.deepEqual(compareInventories(first,await inventory(dir)),{matches:false,missing:['assets/index.js'],added:['new.txt'],changed:['index.html']});
}));
test('release comparison rejects malformed and duplicate inventory entries',async()=>withFixture(async dir=>{
  const files=await inventory(dir);
  assert.throws(()=>compareInventories([...files,files[0]],files),/duplicate/);
  assert.throws(()=>compareInventories([{...files[0],sha256:'invalid'}],files),/Invalid/);
  assert.throws(()=>compareInventories(null,files),/Invalid/);
  assert.equal(compareInventories([{...files[0],path:'../outside.txt'}],files).matches,false);
}));
test('release inventory rejects linked directories instead of traversing them',async()=>withFixture(async dir=>{
  const outside=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-build-outside-'));
  try {
    await fs.symlink(outside,path.join(dir,'linked'),'junction');
    await assert.rejects(()=>inventory(dir),/link or unsupported/);
    await fs.unlink(path.join(dir,'linked'));
  } finally {await fs.rm(outside,{recursive:true,force:true});}
}));
