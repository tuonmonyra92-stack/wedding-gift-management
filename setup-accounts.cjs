'use strict';

const { spawnSync } = require('node:child_process');
const { pbkdf2Sync, randomBytes, randomUUID } = require('node:crypto');
const path = require('node:path');
const { getDatabaseId, ROOT } = require('./config.cjs');

const DATABASE_NAME = 'weddinggiftmanagement';
const PASSWORD_ITERATIONS = 310_000;

function prompt(label, { secret = false } = {}) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    return Promise.reject(new Error('Run setup in an interactive terminal so passwords can be entered safely.'));
  }

  process.stdout.write(label);
  process.stdin.setRawMode(true);
  process.stdin.setEncoding('utf8');
  process.stdin.resume();

  return new Promise((resolve, reject) => {
    let value = '';
    const cleanup = () => {
      process.stdin.removeListener('data', onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdout.write('\n');
    };
    const onData = chunk => {
      for (const char of chunk) {
        if (char === '\u0003') {
          cleanup();
          reject(new Error('Setup cancelled.'));
          return;
        }
        if (char === '\r' || char === '\n') {
          cleanup();
          resolve(value);
          return;
        }
        if (char === '\u007f' || char === '\b') {
          if (value.length) {
            value = value.slice(0, -1);
            process.stdout.write('\b \b');
          }
          continue;
        }
        if (char >= ' ') {
          value += char;
          process.stdout.write(secret ? '*' : char);
        }
      }
    };
    process.stdin.on('data', onData);
  });
}

async function collectAccount(number) {
  const email = (await prompt(`Account ${number} email: `)).trim().toLowerCase();
  const password = await prompt(`Account ${number} password (min 12 characters): `, { secret: true });
  const confirmation = await prompt('Confirm password: ', { secret: true });
  if (password !== confirmation) throw new Error('Passwords do not match.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    throw new Error('Enter a valid email address.');
  }
  if (password.length < 12 || password.length > 1024) {
    throw new Error('Passwords must be between 12 and 1024 characters.');
  }
  return { email, password };
}

function sqlString(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function deriveAccountHash(password, salt) {
  return pbkdf2Sync(password, Buffer.from(salt, 'hex'), PASSWORD_ITERATIONS, 32, 'sha256').toString('hex');
}

function accountInsert(account) {
  const salt = randomBytes(16).toString('hex');
  const passwordHash = deriveAccountHash(account.password, salt);
  const id = randomUUID();
  const createdAt = new Date().toISOString();
  return {
    email: account.email,
    sql: `INSERT INTO users (id, email, salt, password_hash, password_iterations, created_at) SELECT ${sqlString(id)}, ${sqlString(account.email)}, ${sqlString(salt)}, ${sqlString(passwordHash)}, ${PASSWORD_ITERATIONS}, ${sqlString(createdAt)}`
  };
}

function findCount(value) {
  if (Array.isArray(value)) {
    for (const item of value) {
      const count = findCount(item);
      if (count !== null) return count;
    }
    return null;
  }
  if (!value || typeof value !== 'object') return null;
  if (Number.isInteger(value.count)) return value.count;
  for (const item of Object.values(value)) {
    const count = findCount(item);
    if (count !== null) return count;
  }
  return null;
}

function parseDatabaseCount(output) {
  for (let start = 0; start < output.length; start += 1) {
    if (output[start] !== '[' && output[start] !== '{') continue;
    for (let end = output.length; end > start; end -= 1) {
      const last = output[end - 1];
      if (last !== ']' && last !== '}') continue;
      try {
        const count = findCount(JSON.parse(output.slice(start, end)));
        if (count !== null) return count;
      } catch {
        continue;
      }
    }
  }
  throw new Error('Could not read the D1 user count from Wrangler output.');
}

function runWrangler(args) {
  const executable = path.join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const result = spawnSync(process.execPath, [executable, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    windowsHide: true
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    throw new Error(`Wrangler exited with status ${result.status}.`);
  }
  return result.stdout || '';
}

function getUserCount(target) {
  const output = runWrangler([
    'd1', 'execute', DATABASE_NAME, target, '--json',
    '--command', 'SELECT COUNT(*) AS count FROM users'
  ]);
  return parseDatabaseCount(output);
}

function seedAccounts(accounts, target) {
  const first = accountInsert(accounts[0]);
  const second = accountInsert(accounts[1]);
  const statements = [
    `${first.sql} WHERE (SELECT COUNT(*) FROM users) = 0;`,
    `${second.sql} WHERE (SELECT COUNT(*) FROM users) = 1 AND EXISTS (SELECT 1 FROM users WHERE email = ${sqlString(first.email)} COLLATE NOCASE);`,
    'SELECT COUNT(*) AS count FROM users;'
  ];
  const output = runWrangler([
    'd1', 'execute', DATABASE_NAME, target, '--json',
    '--command', statements.join(' ')
  ]);
  return parseDatabaseCount(output);
}

async function main() {
  const target = process.argv.includes('--local') ? '--local' : '--remote';
  if (target === '--remote') getDatabaseId();
  const configuredUsers = getUserCount(target);
  if (configuredUsers > 1) {
    throw new Error('The D1 database already contains configured accounts. Setup only accepts an empty or partially initialized database.');
  }

  console.log(`This configures the ${target === '--local' ? 'local test' : 'remote Cloudflare'} D1 database.`);
  console.log('Only salted password hashes are sent to D1; plaintext passwords are not placed in Wrangler commands or printed.');
  const first = await collectAccount(1);
  const second = await collectAccount(2);
  if (first.email === second.email) throw new Error('The two accounts must use different email addresses.');
  if (first.password === second.password) throw new Error('Use different passwords for the two accounts.');

  const finalCount = seedAccounts([first, second], target);
  if (finalCount !== 2) {
    throw new Error(`D1 now contains ${finalCount} account(s), not exactly two. Check D1 before retrying setup.`);
  }
  console.log('Two accounts configured in the Cloudflare D1 database.');
}

if (require.main === module) {
  main().catch(error => {
    console.error(`Cloudflare account setup failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = {
  accountInsert,
  deriveAccountHash,
  findCount,
  parseDatabaseCount,
  seedAccounts
};
