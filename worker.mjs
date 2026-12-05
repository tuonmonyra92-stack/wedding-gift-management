const SESSION_COOKIE = 'wg_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const PASSWORD_ITERATIONS = 310_000;
const MAX_USERS = 2;
const DUMMY_SALT = '8f5c2d7b4e1a9036c3b9e8d1f6a0c742';
const DUMMY_HASH = '0'.repeat(64);

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function securityHeaders(request) {
  const headers = new Headers({
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY'
  });
  if (new URL(request.url).protocol === 'https:') {
    headers.set('Strict-Transport-Security', 'max-age=31536000');
  }
  return headers;
}

function secureResponse(response, request) {
  const headers = new Headers(response.headers);
  for (const [name, value] of securityHeaders(request)) headers.set(name, value);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function jsonResponse(request, status, value, extraHeaders = {}) {
  const headers = securityHeaders(request);
  headers.set('Content-Type', 'application/json; charset=utf-8');
  for (const [name, value] of Object.entries(extraHeaders)) headers.set(name, value);
  return new Response(JSON.stringify(value), { status, headers });
}

function redirectResponse(request, location, extraHeaders = {}) {
  const headers = securityHeaders(request);
  headers.set('Location', location);
  for (const [name, value] of Object.entries(extraHeaders)) headers.set(name, value);
  return new Response(null, { status: 303, headers });
}

async function digestHex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return bytesToHex(new Uint8Array(digest));
}

function bytesToHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(value) {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(value)) {
    throw new Error('Stored credential data is invalid.');
  }
  return Uint8Array.from(value.match(/.{2}/g) || [], byte => parseInt(byte, 16));
}

function constantTimeEqual(left, right) {
  const length = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;
  for (let index = 0; index < length; index += 1) {
    difference |= (left[index] || 0) ^ (right[index] || 0);
  }
  return difference === 0;
}

export async function derivePasswordHash(password, saltHex, iterations = PASSWORD_ITERATIONS) {
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 2_000_000) {
    throw new Error('Stored password work factor is invalid.');
  }
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    hash: 'SHA-256',
    salt: hexToBytes(saltHex),
    iterations
  }, key, 256);
  return bytesToHex(new Uint8Array(bits));
}

async function readJson(request) {
  const contentType = request.headers.get('Content-Type') || '';
  if (!contentType.toLowerCase().startsWith('application/json')) {
    throw httpError(415, 'Expected a JSON request.');
  }

  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > MAX_BODY_BYTES) throw httpError(413, 'Request body is too large.');

  const reader = request.body?.getReader();
  if (!reader) throw httpError(400, 'Request body is required.');
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw httpError(413, 'Request body is too large.');
    }
    chunks.push(value);
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const value = JSON.parse(new TextDecoder().decode(bytes));
    if (!value || Array.isArray(value) || typeof value !== 'object') {
      throw new Error('Expected a JSON object.');
    }
    return value;
  } catch {
    throw httpError(400, 'Invalid JSON request.');
  }
}

function sameOrigin(request) {
  const origin = request.headers.get('Origin');
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

function requestToken(request) {
  const cookies = (request.headers.get('Cookie') || '').split(';');
  for (const cookie of cookies) {
    const separator = cookie.indexOf('=');
    if (separator < 0) continue;
    if (cookie.slice(0, separator).trim() === SESSION_COOKIE) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return '';
}

async function getSession(db, request) {
  const token = requestToken(request);
  if (!token) return null;

  const tokenHash = await digestHex(token);
  const row = await db.prepare(`
    SELECT sessions.token_hash, users.id, users.email
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).bind(tokenHash, Date.now()).first();
  if (!row) {
    await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return null;
  }
  return { tokenHash, user: { id: row.id, email: row.email } };
}

function makeSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function sessionCookie(request, token, clear = false) {
  const attributes = [
    `${SESSION_COOKIE}=${clear ? '' : token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${clear ? 0 : SESSION_TTL_MS / 1000}`
  ];
  if (new URL(request.url).protocol === 'https:') attributes.push('Secure');
  return attributes.join('; ');
}

async function assetResponse(request, env, assetPath) {
  if (!env.ASSETS) throw new Error('Cloudflare static asset binding is missing.');
  const assetUrl = new URL(assetPath, request.url);
  const response = await env.ASSETS.fetch(new Request(assetUrl, { method: 'GET' }));
  return secureResponse(response, request);
}

async function signIn(request, env) {
  if (!sameOrigin(request)) {
    return jsonResponse(request, 403, { error: 'Request origin was rejected.' });
  }

  const cutoff = Date.now() - 15 * 60 * 1000;
  const ipHash = await digestHex(request.headers.get('CF-Connecting-IP') || 'unknown');
  await env.DB.prepare('DELETE FROM login_attempts WHERE attempted_at <= ?').bind(cutoff).run();
  const attempts = await env.DB.prepare(`
    SELECT COUNT(*) AS count FROM login_attempts
    WHERE ip_hash = ? AND attempted_at > ?
  `).bind(ipHash, cutoff).first();
  if (Number(attempts?.count || 0) >= 5) {
    return jsonResponse(request, 429, { error: 'Too many sign-in attempts. Try again later.' });
  }

  const input = await readJson(request);
  const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
  const password = typeof input.password === 'string' ? input.password : '';
  const userCount = await env.DB.prepare('SELECT COUNT(*) AS count FROM users').first();
  if (Number(userCount?.count || 0) !== MAX_USERS) {
    return jsonResponse(request, 503, { error: 'Two accounts must be configured before sign-in.' });
  }

  const user = await env.DB.prepare(`
    SELECT id, email, salt, password_hash, password_iterations
    FROM users WHERE email = ? COLLATE NOCASE
  `).bind(email).first();
  const passwordMatches = constantTimeEqual(
    hexToBytes(await derivePasswordHash(
      password.slice(0, 1024),
      user ? user.salt : DUMMY_SALT,
      user ? Number(user.password_iterations) : PASSWORD_ITERATIONS
    )),
    hexToBytes(user ? user.password_hash : DUMMY_HASH)
  );
  if (!user || !passwordMatches || password.length > 1024) {
    await env.DB.prepare('INSERT INTO login_attempts (ip_hash, attempted_at) VALUES (?, ?)')
      .bind(ipHash, Date.now()).run();
    return jsonResponse(request, 401, { error: 'Email or password is incorrect.' });
  }

  await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash = ?').bind(ipHash).run();
  const token = makeSessionToken();
  const tokenHash = await digestHex(token);
  const expiresAt = Date.now() + SESSION_TTL_MS;
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(Date.now()).run();
  await env.DB.prepare(`
    INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)
  `).bind(tokenHash, user.id, expiresAt).run();

  return jsonResponse(request, 200, { user: { email: user.email } }, {
    'Set-Cookie': sessionCookie(request, token)
  });
}

function validateRecord(record, pathId) {
  if (!record || Array.isArray(record) || typeof record !== 'object' ||
      typeof record.id !== 'string' || record.id !== pathId ||
      typeof record.name !== 'string' || !record.name.trim() || record.name.length > 180 ||
      typeof record.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(record.date) ||
      !['USD', 'KHR'].includes(record.currency) ||
      !Number.isFinite(Number(record.amount)) || Number(record.amount) < 0) {
    throw httpError(400, 'Gift record is invalid.');
  }
}

function validateGuest(guest, pathName) {
  if (!guest || Array.isArray(guest) || typeof guest !== 'object' ||
      typeof guest.name !== 'string' || !guest.name.trim() || guest.name.length > 180 ||
      guest.name.toLowerCase() !== pathName.toLowerCase()) {
    throw httpError(400, 'Guest entry is invalid.');
  }
}

function decodePathPart(value, message) {
  try {
    return decodeURIComponent(value);
  } catch {
    throw httpError(400, message);
  }
}

async function allPayloads(db, table) {
  const result = await db.prepare(`SELECT payload FROM ${table}`).all();
  return (result.results || []).map(row => JSON.parse(row.payload));
}

async function handleRequest(request, env) {
  const { pathname } = new URL(request.url);

  if (request.method === 'POST' && pathname === '/api/login') {
    return signIn(request, env);
  }

  if (request.method === 'POST' && pathname === '/api/logout') {
    if (!sameOrigin(request)) {
      return jsonResponse(request, 403, { error: 'Request origin was rejected.' });
    }
    const session = await getSession(env.DB, request);
    if (session) {
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(session.tokenHash).run();
    }
    return jsonResponse(request, 200, { ok: true }, {
      'Set-Cookie': sessionCookie(request, '', true)
    });
  }

  if (request.method === 'GET' && pathname === '/login') {
    if (await getSession(env.DB, request)) return redirectResponse(request, '/');
    return assetResponse(request, env, '/login.html');
  }

  if (request.method === 'GET' && pathname === '/') {
    if (!(await getSession(env.DB, request))) return redirectResponse(request, '/login');
    return assetResponse(request, env, '/index.html');
  }

  if (!pathname.startsWith('/api/')) {
    return jsonResponse(request, 404, { error: 'Not found.' });
  }

  const session = await getSession(env.DB, request);
  if (!session) return jsonResponse(request, 401, { error: 'Sign-in required.' });

  if (request.method === 'GET' && pathname === '/api/session') {
    return jsonResponse(request, 200, { user: { email: session.user.email }, storage: 'D1' });
  }
  if (request.method === 'GET' && pathname === '/api/records') {
    return jsonResponse(request, 200, await allPayloads(env.DB, 'records'));
  }
  if (request.method === 'GET' && pathname === '/api/guests') {
    return jsonResponse(request, 200, await allPayloads(env.DB, 'guests'));
  }

  if (!sameOrigin(request)) {
    return jsonResponse(request, 403, { error: 'Request origin was rejected.' });
  }

  const recordMatch = pathname.match(/^\/api\/records\/([^/]+)$/);
  if (request.method === 'PUT' && recordMatch) {
    const id = decodePathPart(recordMatch[1], 'Gift record id is invalid.');
    const record = await readJson(request);
    validateRecord(record, id);
    await env.DB.prepare(`
      INSERT INTO records (id, payload, updated_at) VALUES (?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at
    `).bind(id, JSON.stringify(record), new Date().toISOString()).run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }
  if (request.method === 'DELETE' && pathname === '/api/records') {
    await env.DB.prepare('DELETE FROM records').run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }
  if (request.method === 'DELETE' && recordMatch) {
    const id = decodePathPart(recordMatch[1], 'Gift record id is invalid.');
    await env.DB.prepare('DELETE FROM records WHERE id = ?').bind(id).run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }

  const guestMatch = pathname.match(/^\/api\/guests\/([^/]+)$/);
  if (request.method === 'PUT' && guestMatch) {
    const name = decodePathPart(guestMatch[1], 'Guest name is invalid.');
    const guest = await readJson(request);
    validateGuest(guest, name);
    const normalizedGuest = { ...guest, name: guest.name.trim() };
    await env.DB.prepare(`
      INSERT INTO guests (name, payload, updated_at) VALUES (?, ?, ?)
      ON CONFLICT(name) DO UPDATE SET name = excluded.name, payload = excluded.payload, updated_at = excluded.updated_at
    `).bind(normalizedGuest.name, JSON.stringify(normalizedGuest), new Date().toISOString()).run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }
  if (request.method === 'DELETE' && pathname === '/api/guests') {
    await env.DB.prepare('DELETE FROM guests').run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }
  if (request.method === 'DELETE' && guestMatch) {
    const name = decodePathPart(guestMatch[1], 'Guest name is invalid.');
    await env.DB.prepare('DELETE FROM guests WHERE name = ?').bind(name).run();
    return new Response(null, { status: 204, headers: securityHeaders(request) });
  }

  return jsonResponse(request, 404, { error: 'API route not found.' });
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      const status = Number.isInteger(error.status) ? error.status : 500;
      if (status >= 500) console.error(`Worker request failed: ${error.message}`);
      return jsonResponse(request, status, {
        error: status >= 500 ? 'A server error occurred.' : error.message
      });
    }
  }
};

export { handleRequest };
