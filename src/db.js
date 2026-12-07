'use strict';

const fs = require('fs');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const config = require('./config');
const { scanCaddyRoutes } = require('./caddy-parser');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(password || ''), salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function timingSafeTextEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a || '')).digest();
  const hashB = crypto.createHash('sha256').update(String(b || '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function generateRandomPassword(length = 16) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function initDatabase() {
  fs.mkdirSync(config.DATA_DIR, { recursive: true, mode: 0o700 });
  const db = new Database(config.DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      username TEXT NOT NULL DEFAULT 'admin',
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      user_agent TEXT DEFAULT '',
      ip TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS groups (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      icon TEXT NOT NULL DEFAULT '📁',
      color TEXT NOT NULL DEFAULT '#6366f1',
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS servers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      host TEXT DEFAULT '',
      location TEXT DEFAULT '',
      color TEXT NOT NULL DEFAULT '#10b981',
      notes TEXT DEFAULT '',
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS services (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      description TEXT DEFAULT '',
      group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
      server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
      icon TEXT DEFAULT '🔗',
      accent_color TEXT DEFAULT '#6366f1',
      source TEXT NOT NULL DEFAULT 'manual',
      caddy_key TEXT DEFAULT '',
      caddy_domain TEXT DEFAULT '',
      caddy_path TEXT DEFAULT '',
      upstream TEXT DEFAULT '',
      tags TEXT NOT NULL DEFAULT '[]',
      notes TEXT DEFAULT '',
      is_pinned INTEGER NOT NULL DEFAULT 0,
      open_in_new_tab INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      last_status TEXT NOT NULL DEFAULT 'unknown',
      last_status_code INTEGER DEFAULT NULL,
      last_latency_ms INTEGER DEFAULT NULL,
      last_checked_at INTEGER DEFAULT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_services_group ON services(group_id);
    CREATE INDEX IF NOT EXISTS idx_services_server ON services(server_id);
    CREATE INDEX IF NOT EXISTS idx_services_caddy_key ON services(caddy_key);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
  `);

  // Safe migration: add username column to sessions if upgrading from older DB
  const sessionCols = db.prepare('PRAGMA table_info(sessions)').all().map((c) => c.name);
  if (!sessionCols.includes('username')) {
    db.exec("ALTER TABLE sessions ADD COLUMN username TEXT NOT NULL DEFAULT 'admin'");
  }

  const now = Date.now();
  const getSetting = db.prepare('SELECT value FROM settings WHERE key = ?');
  const setSetting = db.prepare(
    'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  );

  const curTitle = getSetting.get('site_title');
  if (!curTitle || curTitle.value === 'Lvyrix Service Hub' || curTitle.value === 'Waygate') {
    setSetting.run('site_title', 'Webgate');
  }
  if (!getSetting.get('site_subtitle')) {
    setSetting.run('site_subtitle', '统一服务传送门与多节点路由管理');
  }
  if (!getSetting.get('caddyfile_path')) {
    setSetting.run('caddyfile_path', config.CADDYFILE_PATH);
  }
  if (!getSetting.get('admin_username')) {
    setSetting.run('admin_username', config.ADMIN_USERNAME_ENV || 'admin');
  }

  // Ensure admin password exists
  let generatedInitialCredentials = null;
  if (!getSetting.get('admin_password_hash')) {
    let initialPassword = config.ADMIN_PASSWORD_ENV;
    if (!initialPassword && fs.existsSync(config.LEGACY_INITIAL_PASSWORD_FILE)) {
      initialPassword = fs.readFileSync(config.LEGACY_INITIAL_PASSWORD_FILE, 'utf8').trim();
    }
    if (!initialPassword) {
      initialPassword = generateRandomPassword(16);
    }
    const initialUsername = getSetting.get('admin_username').value;
    setSetting.run('admin_password_hash', hashPassword(initialPassword));
    generatedInitialCredentials = { username: initialUsername, password: initialPassword };
    try {
      fs.writeFileSync(
        config.INITIAL_CREDENTIALS_FILE,
        `username=${initialUsername}\npassword=${initialPassword}\n`,
        { mode: 0o600 }
      );
      if (fs.existsSync(config.LEGACY_INITIAL_PASSWORD_FILE)) {
        fs.unlinkSync(config.LEGACY_INITIAL_PASSWORD_FILE);
      }
    } catch (_) {
      // ignore if read-only
    }
  }

  // Seed default groups, servers, and auto-import Caddy routes once
  const isSeeded = getSetting.get('initialized_seed');
  if (!isSeeded) {
    const insertGroup = db.prepare(
      'INSERT OR IGNORE INTO groups (name, slug, icon, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    );
    const defaultGroups = [
      ['AI 与模型网关', 'ai-gateways', '⚡', '#6366f1', 10],
      ['运维与工具', 'ops-tools', '🛠️', '#0ea5e9', 20],
      ['应用服务', 'apps', '📦', '#10b981', 30],
      ['其他服务器', 'remote-servers', '🌍', '#f59e0b', 40],
      ['本机 Caddy 其他', 'caddy-local', '🔗', '#8b5cf6', 50],
    ];
    for (const [name, slug, icon, color, sortOrder] of defaultGroups) {
      insertGroup.run(name, slug, icon, color, sortOrder, now);
    }

    const insertServer = db.prepare(
      'INSERT OR IGNORE INTO servers (name, slug, host, location, color, notes, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    const defaultServers = [
      ['本机主节点 (CA)', 'local', 'lvyrix.com', 'Canada / Local Caddy', '#10b981', '当前运行 Caddy 反代与核心容器的主机', 10],
      ['美国节点 (US)', 'remote-us', 'codex.lvyrix.com/us', 'United States', '#3b82f6', '远程 US 节点服务', 20],
      ['其他远程服务器', 'remote-other', '', 'Remote VPS', '#f59e0b', '其他独立服务器上的服务', 30],
    ];
    for (const [name, slug, host, location, color, notes, sortOrder] of defaultServers) {
      insertServer.run(name, slug, host, location, color, notes, sortOrder, now);
    }

    const groupBySlug = new Map(
      db.prepare('SELECT id, slug FROM groups').all().map((g) => [g.slug, g.id])
    );
    const serverBySlug = new Map(
      db.prepare('SELECT id, slug FROM servers').all().map((s) => [s.slug, s.id])
    );

    const scan = scanCaddyRoutes(config.CADDYFILE_PATH, { selfDomain: config.SELF_DOMAIN });
    if (scan.ok && scan.routes.length > 0) {
      const insertService = db.prepare(`
        INSERT INTO services (
          name, url, description, group_id, server_id, icon, accent_color,
          source, caddy_key, caddy_domain, caddy_path, upstream, tags,
          notes, is_pinned, open_in_new_tab, sort_order, created_at, updated_at
        ) VALUES (
          @name, @url, @description, @group_id, @server_id, @icon, @accent_color,
          'caddy', @caddy_key, @caddy_domain, @caddy_path, @upstream, @tags,
          '', @is_pinned, 1, @sort_order, @now, @now
        )
      `);

      const groupColors = {
        'ai-gateways': '#6366f1',
        'ops-tools': '#0ea5e9',
        'apps': '#10b981',
        'remote-servers': '#f59e0b',
        'caddy-local': '#8b5cf6',
      };

      const tx = db.transaction((routes) => {
        routes.forEach((r, idx) => {
          const groupId = groupBySlug.get(r.group_slug) || groupBySlug.get('caddy-local') || null;
          const serverId = serverBySlug.get(r.server_hint) || serverBySlug.get('local') || null;
          insertService.run({
            name: r.name,
            url: r.url,
            description: r.description,
            group_id: groupId,
            server_id: serverId,
            icon: r.icon || '🔗',
            accent_color: groupColors[r.group_slug] || '#6366f1',
            caddy_key: r.caddy_key,
            caddy_domain: r.caddy_domain,
            caddy_path: r.caddy_path,
            upstream: r.upstream || '',
            tags: JSON.stringify(r.tags || []),
            is_pinned: idx < 4 ? 1 : 0,
            sort_order: (idx + 1) * 10,
            now,
          });
        });
      });
      tx(scan.routes);
    }

    setSetting.run('initialized_seed', '1');
  }

  return { db, generatedInitialCredentials };
}

module.exports = {
  initDatabase,
  hashPassword,
  verifyPassword,
  timingSafeTextEqual,
  hashToken,
  generateRandomPassword,
};
