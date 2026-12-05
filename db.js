'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { randomBytes, scryptSync, timingSafeEqual } = require('node:crypto');

const DATA_HOME = process.env.LOCALAPPDATA ||
  process.env.XDG_DATA_HOME ||
  path.join(os.homedir(), '.local', 'share');
const DEFAULT_DB_PATH = path.join(DATA_HOME, 'WeddingGiftManagement', 'wedding.db');
const MAX_USERS = 2;
const PASSWORD_BYTES = 64;

function openDatabase(dbPath = process.env.WEDDING_DB_PATH || DEFAULT_DB_PATH) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true, mode: 0o700 });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS records (
      id TEXT PRIMARY KEY,
      payload TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS guests (
      name TEXT PRIMARY KEY COLLATE NOCASE,
      payload TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  if (dbPath !== ':memory:') {
    try {
      fs.chmodSync(dbPath, 0o600);
    } catch (error) {
      if (process.platform !== 'win32') throw error;
    }
  }

  return db;
}

function makePasswordDigest(password) {
  const salt = randomBytes(16).toString('hex');
  const passwordHash = scryptSync(password, salt, PASSWORD_BYTES).toString('hex');
  return { salt, passwordHash };
}

function verifyPassword(password, salt, storedHash) {
  const expected = Buffer.from(storedHash, 'hex');
  const actual = scryptSync(password, salt, PASSWORD_BYTES);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function addUser(db, email, password) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail) || normalizedEmail.length > 254) {
    throw new Error('Enter a valid email address.');
  }
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024) {
    throw new Error('Passwords must be between 12 and 1024 characters.');
  }
  if (db.prepare('SELECT COUNT(*) AS count FROM users').get().count >= MAX_USERS) {
    throw new Error('The two allowed accounts are already configured.');
  }

  const { salt, passwordHash } = makePasswordDigest(password);
  db.prepare(`
    INSERT INTO users (email, salt, password_hash, created_at)
    VALUES (?, ?, ?, ?)
  `).run(normalizedEmail, salt, passwordHash, new Date().toISOString());
}

module.exports = {
  DEFAULT_DB_PATH,
  MAX_USERS,
  addUser,
  openDatabase,
  verifyPassword
};
