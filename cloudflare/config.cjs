'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const CONFIG_FILE = path.join(ROOT, 'wrangler.toml');

function parseDatabaseId(config) {
  const match = config.match(/^\s*database_id\s*=\s*"([^"]+)"/m);
  const databaseId = match && match[1];
  if (!databaseId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(databaseId) ||
      databaseId === '00000000-0000-0000-0000-000000000000') {
    throw new Error('D1 is not configured. Create the D1 database and set its database_id in wrangler.toml.');
  }
  return databaseId;
}

function getDatabaseId() {
  return parseDatabaseId(fs.readFileSync(CONFIG_FILE, 'utf8'));
}

module.exports = { CONFIG_FILE, getDatabaseId, parseDatabaseId, ROOT };
