'use strict';

const { addUser, openDatabase } = require('./db');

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
  return { email, password };
}

async function main() {
  const db = openDatabase();
  try {
    if (db.prepare('SELECT COUNT(*) AS count FROM users').get().count !== 0) {
      throw new Error('Accounts are already configured. Setup only runs on a new database.');
    }

    console.log('Create the only two accounts allowed to access the shared wedding database.');
    const first = await collectAccount(1);
    const second = await collectAccount(2);
    if (first.email === second.email) throw new Error('The two accounts must use different email addresses.');
    if (first.password === second.password) throw new Error('Use different passwords for the two accounts.');

    db.exec('BEGIN IMMEDIATE');
    try {
      addUser(db, first.email, first.password);
      addUser(db, second.email, second.password);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }

    console.log('Two accounts configured. Passwords were stored as salted hashes.');
  } finally {
    db.close();
  }
}

main().catch(error => {
  console.error(`Setup failed: ${error.message}`);
  process.exitCode = 1;
});
