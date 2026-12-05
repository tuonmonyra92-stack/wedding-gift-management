'use strict';

const assert = require('node:assert/strict');
const { after, before, test } = require('node:test');
const { addUser } = require('./db');
const { createApplicationServer } = require('./server');

const application = createApplicationServer({ dbPath: ':memory:' });
let baseUrl;

before(async () => {
  addUser(application.db, 'one@example.test', 'first secure test password');
  addUser(application.db, 'two@example.test', 'second secure test password');
  await new Promise(resolve => application.server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${application.server.address().port}`;
});

after(async () => {
  await new Promise(resolve => application.server.close(resolve));
  application.close();
});

async function signIn(email, password) {
  const response = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl },
    body: JSON.stringify({ email, password })
  });
  return {
    cookie: (response.headers.get('set-cookie') || '').split(';')[0],
    response
  };
}

test('requires authentication before serving private app or data', async () => {
  const page = await fetch(baseUrl, { redirect: 'manual' });
  assert.equal(page.status, 303);
  assert.equal(page.headers.get('location'), '/login');

  const api = await fetch(`${baseUrl}/api/records`);
  assert.equal(api.status, 401);

  const privateImage = await fetch(`${baseUrl}/QR.jpg`);
  assert.equal(privateImage.status, 404);
});

test('only configured accounts can sign in and share records', async () => {
  const badLogin = await signIn('one@example.test', 'wrong password');
  assert.equal(badLogin.response.status, 401);

  const firstLogin = await signIn('one@example.test', 'first secure test password');
  assert.equal(firstLogin.response.status, 200);
  assert.ok(firstLogin.cookie.startsWith('wg_session='));

  const servedApp = await fetch(baseUrl, { headers: { Cookie: firstLogin.cookie } });
  assert.equal(servedApp.status, 200);
  assert.match(await servedApp.text(), /WEDDING GIFT MANAGEMENT/);

  const record = {
    id: 'record-1',
    date: '2026-12-05',
    name: 'Test Guest',
    gender: '',
    relationship: 'ខាងប្រុស',
    location: '',
    amount: 25,
    currency: 'USD',
    note: '',
    updatedAt: new Date().toISOString()
  };
  const save = await fetch(`${baseUrl}/api/records/record-1`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Cookie: firstLogin.cookie,
      Origin: baseUrl
    },
    body: JSON.stringify(record)
  });
  assert.equal(save.status, 204);

  const secondLogin = await signIn('two@example.test', 'second secure test password');
  const sharedRecords = await fetch(`${baseUrl}/api/records`, {
    headers: { Cookie: secondLogin.cookie }
  });
  assert.deepEqual(await sharedRecords.json(), [record]);

  const guest = { name: 'Test Guest', relationship: 'ខាងប្រុស', location: '', addedAt: new Date().toISOString() };
  const addGuest = await fetch(`${baseUrl}/api/guests/Test%20Guest`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Cookie: secondLogin.cookie,
      Origin: baseUrl
    },
    body: JSON.stringify(guest)
  });
  assert.equal(addGuest.status, 204);

  const sharedGuests = await fetch(`${baseUrl}/api/guests`, {
    headers: { Cookie: firstLogin.cookie }
  });
  assert.deepEqual(await sharedGuests.json(), [guest]);
});

test('rejects cross-origin writes and clears sessions on logout', async () => {
  const { cookie, response } = await signIn('one@example.test', 'first secure test password');
  assert.equal(response.status, 200);

  const crossOrigin = await fetch(`${baseUrl}/api/records/record-2`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookie,
      Origin: 'https://attacker.example'
    },
    body: JSON.stringify({
      id: 'record-2',
      date: '2026-12-05',
      name: 'Bad Write',
      amount: 1,
      currency: 'USD'
    })
  });
  assert.equal(crossOrigin.status, 403);

  const logout = await fetch(`${baseUrl}/api/logout`, {
    method: 'POST',
    headers: { Cookie: cookie, Origin: baseUrl }
  });
  assert.equal(logout.status, 200);

  const afterLogout = await fetch(`${baseUrl}/api/records`, { headers: { Cookie: cookie } });
  assert.equal(afterLogout.status, 401);
});
