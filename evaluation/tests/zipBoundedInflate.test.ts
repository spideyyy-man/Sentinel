import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { ingestZipBuffer } from '../../server/ingestion/safeIngest';

async function zipOf(files: Record<string, string>): Promise<Buffer> {
  const zip = new JSZip();
  for (const [name, content] of Object.entries(files)) zip.file(name, content, { createFolders: false });
  return zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
}

/** Overwrites a 4-byte field in the central directory record of the first entry. */
function patchCentral(buffer: Buffer, fieldOffset: number, value: number): Buffer {
  buffer.writeUInt32LE(value, buffer.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])) + fieldOffset);
  return buffer;
}

test('an entry inflating past its declared size is rejected', async () => {
  const bomb = patchCentral(await zipOf({ 'a.ts': 'A'.repeat(4_000_000) }), 24, 10);
  await assert.rejects(() => ingestZipBuffer(bomb, 'bomb.zip'), /Corrupted or unsupported ZIP/);
});

test('CRC mismatch on an analyzed entry is rejected', async () => {
  const bad = patchCentral(await zipOf({ 'a.ts': 'export const a = 1;' }), 16, 0x12345678);
  await assert.rejects(() => ingestZipBuffer(bad, 'bad.zip'), /Corrupted or unsupported ZIP/);
});

test('ignored entries are never inflated, and accepted content round-trips', async () => {
  const zip = patchCentral(
    await zipOf({ 'node_modules/x.js': 'x', 'a.ts': 'export const a = 1;' }),
    16,
    0x12345678,
  );
  // The first central record belongs to the ignored entry, so its bad CRC is never read.
  const result = await ingestZipBuffer(zip, 'ok.zip');
  assert.deepEqual(result.files.map((f) => [f.path, f.content]), [['a.ts', 'export const a = 1;']]);
});
