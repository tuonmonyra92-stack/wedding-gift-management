'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { accountInsert, deriveAccountHash, parseDatabaseCount } = require('./setup-accounts.cjs');

test('reads Wrangler D1 count output with progress messages', () => {
  const output = `D1 migration complete\n${JSON.stringify([{ results: [{ count: 2 }], success: true }])}\n`;
  assert.equal(parseDatabaseCount(output), 2);
});

test('account seeding SQL contains salted hashes, not plaintext passwords', () => {
  const password = 'private setup test password';
  const entry = accountInsert({ email: 'setup@example.test', password });
  assert.match(entry.sql, /INSERT INTO users/);
  assert.match(entry.sql, /SELECT '[0-9a-f-]{36}', 'setup@example\.test', '[0-9a-f]{32}', '[0-9a-f]{64}', 310000/);
  assert.doesNotMatch(entry.sql, new RegExp(password));
});

test('setup password hashes match the Worker verifier', async () => {
  const { derivePasswordHash } = await import('./worker.mjs');
  const password = 'matching password test';
  const salt = '0123456789abcdef0123456789abcdef';
  assert.equal(deriveAccountHash(password, salt), await derivePasswordHash(password, salt));
});
