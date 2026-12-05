'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');

class FakeStatement {
  constructor(database, sql) {
    this.database = database;
    this.sql = sql.replace(/\s+/g, ' ').trim().toUpperCase();
    this.values = [];
  }

  bind(...values) {
    this.values = values;
    return this;
  }

  first() {
    return this.database.first(this.sql, this.values);
  }

  all() {
    return this.database.all(this.sql, this.values);
  }

  run() {
    return this.database.run(this.sql, this.values);
  }
}

class FakeD1 {
  constructor(users) {
    this.users = users;
    this.sessions = new Map();
    this.records = new Map();
    this.guests = new Map();
    this.attempts = [];
  }

  prepare(sql) {
    return new FakeStatement(this, sql);
  }

  first(sql, values) {
    if (sql === 'SELECT COUNT(*) AS COUNT FROM USERS') return { count: this.users.length };
    if (sql.startsWith('SELECT COUNT(*) AS COUNT FROM LOGIN_ATTEMPTS')) {
      return { count: this.attempts.filter(row => row.ipHash === values[0] && row.attemptedAt > values[1]).length };
    }
    if (sql.startsWith('SELECT ID, EMAIL, SALT, PASSWORD_HASH, PASSWORD_ITERATIONS FROM USERS')) {
      return this.users.find(user => user.email.toLowerCase() === String(values[0]).toLowerCase()) || null;
    }
    if (sql.startsWith('SELECT SESSIONS.TOKEN_HASH, USERS.ID, USERS.EMAIL FROM SESSIONS')) {
      const session = this.sessions.get(values[0]);
      if (!session || session.expiresAt <= values[1]) return null;
      const user = this.users.find(candidate => candidate.id === session.userId);
      return user ? { token_hash: values[0], id: user.id, email: user.email } : null;
    }
    throw new Error(`Unexpected D1 first() query: ${sql}`);
  }

  all(sql) {
    if (sql === 'SELECT PAYLOAD FROM RECORDS') return { results: [...this.records.values()].map(row => ({ payload: row.payload })) };
    if (sql === 'SELECT PAYLOAD FROM GUESTS') return { results: [...this.guests.values()].map(row => ({ payload: row.payload })) };
    throw new Error(`Unexpected D1 all() query: ${sql}`);
  }

  run(sql, values) {
    if (sql.startsWith('DELETE FROM LOGIN_ATTEMPTS WHERE ATTEMPTED_AT')) {
      this.attempts = this.attempts.filter(row => row.attemptedAt > values[0]);
    } else if (sql.startsWith('INSERT INTO LOGIN_ATTEMPTS')) {
      this.attempts.push({ ipHash: values[0], attemptedAt: values[1] });
    } else if (sql.startsWith('DELETE FROM LOGIN_ATTEMPTS WHERE IP_HASH')) {
      this.attempts = this.attempts.filter(row => row.ipHash !== values[0]);
    } else if (sql.startsWith('DELETE FROM SESSIONS WHERE EXPIRES_AT')) {
      for (const [hash, session] of this.sessions) {
        if (session.expiresAt <= values[0]) this.sessions.delete(hash);
      }
    } else if (sql.startsWith('INSERT INTO SESSIONS')) {
      this.sessions.set(values[0], { userId: values[1], expiresAt: values[2] });
    } else if (sql.startsWith('DELETE FROM SESSIONS WHERE TOKEN_HASH')) {
      this.sessions.delete(values[0]);
    } else if (sql.startsWith('INSERT INTO RECORDS')) {
      this.records.set(values[0], { payload: values[1], updatedAt: values[2] });
    } else if (sql === 'DELETE FROM RECORDS') {
      this.records.clear();
    } else if (sql.startsWith('DELETE FROM RECORDS WHERE ID')) {
      this.records.delete(values[0]);
    } else if (sql.startsWith('INSERT INTO GUESTS')) {
      this.guests.set(String(values[0]).toLowerCase(), { payload: values[1], updatedAt: values[2] });
    } else if (sql === 'DELETE FROM GUESTS') {
      this.guests.clear();
    } else if (sql.startsWith('DELETE FROM GUESTS WHERE NAME')) {
      this.guests.delete(String(values[0]).toLowerCase());
    } else {
      throw new Error(`Unexpected D1 run() query: ${sql}`);
    }
    return { success: true };
  }
}

async function createEnvironment() {
  const { default: worker, derivePasswordHash } = await import('./worker.mjs');
  const users = [];
  for (const [index, [email, password]] of [
    ['first@example.test', 'first test password for cloudflare'],
    ['second@example.test', 'second test password for cloudflare']
  ].entries()) {
    const salt = `${index + 1}`.padStart(32, '0');
    users.push({
      id: `user-${index + 1}`,
      email,
      salt,
      password_hash: await derivePasswordHash(password, salt),
      password_iterations: 310_000
    });
  }

  const db = new FakeD1(users);
  const env = {
    DB: db,
    ASSETS: {
      async fetch(request) {
        const path = new URL(request.url).pathname;
        return new Response(`asset:${path}`, { headers: { 'Content-Type': 'text/html' } });
      }
    }
  };
  return { worker, env, db };
}

async function signIn(worker, env, email, password, ip = '192.0.2.1') {
  const url = 'https://wedding.example/api/login';
  return worker.fetch(new Request(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Origin': 'https://wedding.example',
      'CF-Connecting-IP': ip
    },
    body: JSON.stringify({ email, password })
  }), env);
}

test('requires authentication and does not expose built assets directly', async () => {
  const { worker, env } = await createEnvironment();
  const home = await worker.fetch(new Request('https://wedding.example/'), env);
  assert.equal(home.status, 303);
  assert.equal(home.headers.get('Location'), '/login');

  const data = await worker.fetch(new Request('https://wedding.example/api/records'), env);
  assert.equal(data.status, 401);

  const privateAsset = await worker.fetch(new Request('https://wedding.example/index.html'), env);
  assert.equal(privateAsset.status, 404);

  const login = await worker.fetch(new Request('https://wedding.example/login'), env);
  assert.equal(login.status, 200);
  assert.equal(await login.text(), 'asset:/login.html');
});

test('authenticates two configured users and shares record and guest data', async () => {
  const { worker, env } = await createEnvironment();
  const firstLogin = await signIn(worker, env, 'first@example.test', 'first test password for cloudflare');
  assert.equal(firstLogin.status, 200);
  const firstCookie = firstLogin.headers.get('Set-Cookie').split(';')[0];

  const registration = await worker.fetch(new Request('https://wedding.example/api/register', {
    method: 'POST',
    headers: {
      Cookie: firstCookie,
      Origin: 'https://wedding.example',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ email: 'third@example.test' })
  }), env);
  assert.equal(registration.status, 404);
  assert.equal(env.DB.users.length, 2);

  const app = await worker.fetch(new Request('https://wedding.example/', {
    headers: { Cookie: firstCookie }
  }), env);
  assert.equal(await app.text(), 'asset:/index.html');

  const session = await worker.fetch(new Request('https://wedding.example/api/session', {
    headers: { Cookie: firstCookie }
  }), env);
  assert.deepEqual(await session.json(), {
    user: { email: 'first@example.test' },
    storage: 'D1'
  });

  const record = {
    id: 'record-1',
    date: '2026-12-05',
    name: 'Cloudflare Test Guest',
    amount: 25,
    currency: 'USD'
  };
  const saveRecord = await worker.fetch(new Request('https://wedding.example/api/records/record-1', {
    method: 'PUT',
    headers: {
      Cookie: firstCookie,
      Origin: 'https://wedding.example',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(record)
  }), env);
  assert.equal(saveRecord.status, 204);

  const guest = { name: 'Cloudflare Test Guest', relationship: 'ខាងប្រុស' };
  const saveGuest = await worker.fetch(new Request('https://wedding.example/api/guests/Cloudflare%20Test%20Guest', {
    method: 'PUT',
    headers: {
      Cookie: firstCookie,
      Origin: 'https://wedding.example',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(guest)
  }), env);
  assert.equal(saveGuest.status, 204);

  const secondLogin = await signIn(worker, env, 'second@example.test', 'second test password for cloudflare', '192.0.2.2');
  assert.equal(secondLogin.status, 200);
  const secondCookie = secondLogin.headers.get('Set-Cookie').split(';')[0];
  const sharedRecords = await worker.fetch(new Request('https://wedding.example/api/records', {
    headers: { Cookie: secondCookie }
  }), env);
  assert.deepEqual(await sharedRecords.json(), [record]);

  const sharedGuests = await worker.fetch(new Request('https://wedding.example/api/guests', {
    headers: { Cookie: secondCookie }
  }), env);
  assert.deepEqual(await sharedGuests.json(), [guest]);
});

test('rejects cross-origin writes and invalidates the session on logout', async () => {
  const { worker, env } = await createEnvironment();
  const login = await signIn(worker, env, 'first@example.test', 'first test password for cloudflare');
  const cookie = login.headers.get('Set-Cookie').split(';')[0];
  const rejected = await worker.fetch(new Request('https://wedding.example/api/records/record-2', {
    method: 'PUT',
    headers: {
      Cookie: cookie,
      Origin: 'https://other.example',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ id: 'record-2', date: '2026-12-05', name: 'Rejected', amount: 1, currency: 'USD' })
  }), env);
  assert.equal(rejected.status, 403);

  const logout = await worker.fetch(new Request('https://wedding.example/api/logout', {
    method: 'POST',
    headers: { Cookie: cookie, Origin: 'https://wedding.example' }
  }), env);
  assert.equal(logout.status, 200);
  const afterLogout = await worker.fetch(new Request('https://wedding.example/api/records', {
    headers: { Cookie: cookie }
  }), env);
  assert.equal(afterLogout.status, 401);
});
