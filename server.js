'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomBytes } = require('node:crypto');
const { createServer } = require('node:http');
const { addUser, openDatabase, verifyPassword, MAX_USERS } = require('./db');

const APP_FILE = path.join(__dirname, 'Wedding_Gift_Management.html');
const LOGIN_FILE = path.join(__dirname, 'login.html');
const SESSION_COOKIE = 'wg_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const DUMMY_SALT = '8f5c2d7b4e1a9036c3b9e8d1f6a0c742';
const DUMMY_HASH = '0'.repeat(128);

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function requestToken(req) {
  const cookies = String(req.headers.cookie || '').split(';');
  for (const cookie of cookies) {
    const [name, ...rest] = cookie.trim().split('=');
    if (name === SESSION_COOKIE) return rest.join('=');
  }
  return '';
}

function getSession(db, req) {
  const token = requestToken(req);
  if (!token) return null;

  const tokenHash = sha256(token);
  const row = db.prepare(`
    SELECT sessions.token_hash, users.id, users.email
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(tokenHash, Date.now());
  if (!row) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  return { tokenHash, user: { id: row.id, email: row.email } };
}

function appendSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function sendJson(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...headers
  });
  res.end(body);
}

function sendEmpty(res, status, headers = {}) {
  res.writeHead(status, headers);
  res.end();
}

function sendFile(res, filename, contentType) {
  const body = fs.readFileSync(filename);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': body.length
  });
  res.end(body);
}

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    let tooLarge = false;

    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return reject(httpError(413, 'Request body is too large.'));
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) {
        return reject(httpError(415, 'Expected a JSON request.'));
      }
      try {
        const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!value || Array.isArray(value) || typeof value !== 'object') {
          throw new Error('Expected a JSON object.');
        }
        resolve(value);
      } catch {
        reject(httpError(400, 'Invalid JSON request.'));
      }
    });
    req.on('error', () => reject(httpError(400, 'Request could not be read.')));
  });
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin || !req.headers.host) return false;
  try {
    const parsed = new URL(origin);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.host.toLowerCase() === String(req.headers.host).toLowerCase();
  } catch {
    return false;
  }
}

function makeCookie(token, secure) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}${secure ? '; Secure' : ''}`;
}

function clearCookie(secure) {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`;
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
      guest.name.toLocaleLowerCase() !== pathName.toLocaleLowerCase()) {
    throw httpError(400, 'Guest entry is invalid.');
  }
}

function createApplicationServer({ dbPath, secureCookies = process.env.NODE_ENV === 'production' } = {}) {
  const db = openDatabase(dbPath);
  const loginAttempts = new Map();
  const records = db.prepare('SELECT payload FROM records');
  const guests = db.prepare('SELECT payload FROM guests');

  function canAttemptLogin(ip) {
    const now = Date.now();
    const attempt = loginAttempts.get(ip);
    if (!attempt || attempt.resetAt <= now) {
      loginAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
      return true;
    }
    if (attempt.count >= 5) return false;
    attempt.count += 1;
    return true;
  }

  async function handle(req, res) {
    appendSecurityHeaders(res);
    const url = new URL(req.url, 'http://localhost');
    const { pathname } = url;

    if (req.method === 'POST' && pathname === '/api/login') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Request origin was rejected.' });
      const ip = req.socket.remoteAddress || 'unknown';
      if (!canAttemptLogin(ip)) return sendJson(res, 429, { error: 'Too many sign-in attempts. Try again later.' });

      const input = await readJson(req);
      const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
      const password = typeof input.password === 'string' ? input.password : '';
      const userCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
      if (userCount !== MAX_USERS) return sendJson(res, 503, { error: 'Two accounts must be configured before sign-in.' });

      const user = db.prepare('SELECT id, email, salt, password_hash FROM users WHERE email = ?').get(email);
      const passwordMatches = verifyPassword(
        password.slice(0, 1024),
        user ? user.salt : DUMMY_SALT,
        user ? user.password_hash : DUMMY_HASH
      );
      if (!user || !passwordMatches || password.length > 1024) {
        return sendJson(res, 401, { error: 'Email or password is incorrect.' });
      }

      loginAttempts.delete(ip);
      const token = randomBytes(32).toString('base64url');
      db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
      db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
        .run(sha256(token), user.id, Date.now() + SESSION_TTL_MS);
      return sendJson(res, 200, { user: { email: user.email } }, {
        'Set-Cookie': makeCookie(token, secureCookies)
      });
    }

    if (req.method === 'POST' && pathname === '/api/logout') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Request origin was rejected.' });
      const session = getSession(db, req);
      if (session) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.tokenHash);
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookie(secureCookies) });
    }

    if (req.method === 'GET' && pathname === '/login') {
      if (getSession(db, req)) {
        res.writeHead(303, { Location: '/' });
        return res.end();
      }
      return sendFile(res, LOGIN_FILE, 'text/html; charset=utf-8');
    }

    if (req.method === 'GET' && pathname === '/') {
      if (!getSession(db, req)) {
        res.writeHead(303, { Location: '/login' });
        return res.end();
      }
      return sendFile(res, APP_FILE, 'text/html; charset=utf-8');
    }

    if (!pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'Not found.' });

    const session = getSession(db, req);
    if (!session) return sendJson(res, 401, { error: 'Sign-in required.' });

    if (req.method === 'GET' && pathname === '/api/session') {
      return sendJson(res, 200, { user: { email: session.user.email } });
    }
    if (req.method === 'GET' && pathname === '/api/records') {
      return sendJson(res, 200, records.all().map(row => JSON.parse(row.payload)));
    }
    if (req.method === 'GET' && pathname === '/api/guests') {
      return sendJson(res, 200, guests.all().map(row => JSON.parse(row.payload)));
    }

    if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Request origin was rejected.' });

    const recordMatch = pathname.match(/^\/api\/records\/([^/]+)$/);
    if (req.method === 'PUT' && recordMatch) {
      let id;
      try {
        id = decodeURIComponent(recordMatch[1]);
      } catch {
        throw httpError(400, 'Gift record id is invalid.');
      }
      const record = await readJson(req);
      validateRecord(record, id);
      db.prepare(`
        INSERT INTO records (id, payload, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at
      `).run(id, JSON.stringify(record), new Date().toISOString());
      return sendEmpty(res, 204);
    }
    if (req.method === 'DELETE' && pathname === '/api/records') {
      db.exec('DELETE FROM records');
      return sendEmpty(res, 204);
    }
    if (req.method === 'DELETE' && recordMatch) {
      const id = decodeURIComponent(recordMatch[1]);
      db.prepare('DELETE FROM records WHERE id = ?').run(id);
      return sendEmpty(res, 204);
    }

    const guestMatch = pathname.match(/^\/api\/guests\/([^/]+)$/);
    if (req.method === 'PUT' && guestMatch) {
      let name;
      try {
        name = decodeURIComponent(guestMatch[1]);
      } catch {
        throw httpError(400, 'Guest name is invalid.');
      }
      const guest = await readJson(req);
      validateGuest(guest, name);
      db.prepare(`
        INSERT INTO guests (name, payload, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET name = excluded.name, payload = excluded.payload, updated_at = excluded.updated_at
      `).run(guest.name.trim(), JSON.stringify({ ...guest, name: guest.name.trim() }), new Date().toISOString());
      return sendEmpty(res, 204);
    }
    if (req.method === 'DELETE' && pathname === '/api/guests') {
      db.exec('DELETE FROM guests');
      return sendEmpty(res, 204);
    }
    if (req.method === 'DELETE' && guestMatch) {
      const name = decodeURIComponent(guestMatch[1]);
      db.prepare('DELETE FROM guests WHERE name = ?').run(name);
      return sendEmpty(res, 204);
    }

    return sendJson(res, 404, { error: 'API route not found.' });
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(error => {
      if (res.headersSent) return res.destroy();
      const status = Number.isInteger(error.status) ? error.status : 500;
      if (status >= 500) console.error(`Request failed: ${error.message}`);
      sendJson(res, status, { error: status >= 500 ? 'A server error occurred.' : error.message });
    });
  });

  return {
    close() {
      db.close();
    },
    db,
    server
  };
}

if (require.main === module) {
  const application = createApplicationServer();
  const accountCount = application.db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  if (accountCount !== MAX_USERS) {
    console.error('Set up exactly two accounts first by running: npm run setup');
    application.close();
    process.exitCode = 1;
  } else {
    const port = Number(process.env.PORT || 3000);
    const host = process.env.HOST || '127.0.0.1';
    application.server.listen(port, host, () => {
      console.log(`Wedding Gift Management is listening on ${host}:${port}`);
    });
    const shutdown = () => application.server.close(() => {
      application.close();
      process.exit(0);
    });
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  }
}

module.exports = { createApplicationServer };
