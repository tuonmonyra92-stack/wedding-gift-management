'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { parseDatabaseId } = require('./config.cjs');

test('rejects the placeholder D1 ID before a production deployment', () => {
  assert.throws(
    () => parseDatabaseId('database_id = "00000000-0000-0000-0000-000000000000"'),
    /D1 is not configured/
  );
});

test('accepts a configured D1 UUID', () => {
  assert.equal(
    parseDatabaseId('database_id = "12345678-1234-1234-1234-123456789abc"'),
    '12345678-1234-1234-1234-123456789abc'
  );
});
