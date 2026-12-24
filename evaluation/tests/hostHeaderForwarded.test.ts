import test from 'node:test';
import assert from 'node:assert/strict';
import type { Request, Response } from 'express';
import { localHostHeaderGuard } from '../../server/security/workspaceAuth';

function run(headers: Record<string, string>): number {
  let status = 200;
  const res = {
    status(code: number) {
      status = code;
      return this;
    },
    json() {
      return this;
    },
  };
  localHostHeaderGuard(
    { headers, method: 'GET', path: '/diagnostics' } as unknown as Request,
    res as unknown as Response,
    () => {},
  );
  return status;
}

test('X-Forwarded-Host cannot override a rejected Host (DNS rebinding)', () => {
  assert.equal(run({ host: 'evil.example:3000', 'x-forwarded-host': 'localhost' }), 403);
  assert.equal(run({ host: 'localhost:3000', 'x-forwarded-host': 'evil.example' }), 403);
  assert.equal(run({ host: 'localhost:3000', 'x-forwarded-host': 'localhost' }), 200);
  assert.equal(run({ host: '127.0.0.1:3000' }), 200);
});
