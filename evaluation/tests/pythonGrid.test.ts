/**
 * Regression slice of the Python case grid (the whole grid runs in the "Python grid" workflow).
 * Every 17th composed case plus every adapter-level policy case, all with fixed seeds.
 */
import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGrid } from '../grid/python/generate';
import { judge } from '../grid/python/judge';

// CSRF configuration rules are cross-language; these two shapes are not implemented yet.
const KNOWN_GAPS = /^policy\/csrf\/(?:django-exempt|tornado-off)$/;

test('Python grid: sampled and policy cases still give the expected result', async () => {
  const cases = buildGrid(1).filter((c, i) => (c.dims.source === 'policy' || i % 17 === 0) && !KNOWN_GAPS.test(c.id));
  const wrong: string[] = [];
  for (const c of cases) {
    const { ok, got } = await judge(c);
    if (!ok) wrong.push(`${c.expected ? 'MISS' : 'FP'} ${c.id} ${got.join(' ')}`);
  }
  assert.deepEqual(wrong, []);
});

test('a numeric id does not vouch for text read out of the response fetched with it', async () => {
  const code = [
    'import requests', 'from fastapi import APIRouter', 'from sqlalchemy import text', 'router = APIRouter()',
    'def fetch(order_id):', '    return requests.get(f"http://delivery.local/{order_id}").json()',
    '@router.get("/orders/{order_id}")', 'def status(order_id: int, db=None):',
    '    data = fetch(order_id)', '    value = data["status"]',
    '    db.execute(text(f"UPDATE orders SET status = \'{value}\' WHERE id = {order_id}"))',
  ].join('\n');
  const { ok, got } = await judge({ id: 'x', dims: { source: 'x', propagation: 'x', class: 'sqli', sink: 'x', protection: 'none' }, files: { 'app.py': code }, expected: true, cwes: ['CWE-89'] });
  assert.ok(ok, got.join(' '));
});
