'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const net = require('net');
const express = require('express');
const config = require('./config');
const {
  initDatabase,
  hashPassword,
  verifyPassword,
  timingSafeTextEqual,
  hashToken,
} = require('./db');
const { LoginRateLimiter } = require('./rate-limit');
const { scanCaddyRoutes } = require('./caddy-parser');

const { db, generatedInitialCredentials } = initDatabase();
const rateLimiter = new LoginRateLimiter(db);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(express.json({ limit: '2mb' }));

// Security headers for every response
app.use((req, res, next) => {
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet, noimageindex');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  next();
});

// Simple cookie parser
function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch (_) {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

function isSecureRequest(req) {
  if (req.secure) return true;
  const xfProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  return xfProto.includes('https');
}

function setSessionCookie(req, res, token) {
  const maxAgeSec = Math.floor(config.SESSION_TTL_MS / 1000);
  const parts = [
    `${config.SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isSecureRequest(req)) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req, res) {
  const parts = [
    `${config.SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (isSecureRequest(req)) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function getClientIp(req) {
  return String(
    req.headers['cf-connecting-ip'] ||
      req.headers['x-real-ip'] ||
      req.ip ||
      req.socket?.remoteAddress ||
      'unknown'
  ).slice(0, 128);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Prepared statements
const stmtGetSetting = db.prepare('SELECT value FROM settings WHERE key = ?');
const stmtSetSetting = db.prepare(
  'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
);
const stmtGetSession = db.prepare('SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?');
const stmtInsertSession = db.prepare(
  'INSERT INTO sessions (token_hash, username, created_at, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?)'
);
const stmtDeleteSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
const stmtPruneSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');

function getSetting(key, fallback = '') {
  const row = stmtGetSetting.get(key);
  return row ? row.value : fallback;
}

function getAuthenticatedSession(req) {
  const cookies = parseCookies(req);
  const rawToken = cookies[config.SESSION_COOKIE_NAME];
  if (!rawToken) return null;
  const tokenHash = hashToken(rawToken);
  const session = stmtGetSession.get(tokenHash, Date.now());
  return session || null;
}

function requireAuth(req, res, next) {
  const session = getAuthenticatedSession(req);
  if (!session) {
    return res.status(401).json({ error: 'Unauthorized', authenticated: false });
  }
  req.session = session;
  return next();
}

function slugify(input, prefix = 'item') {
  const cleaned = String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!cleaned) return `${prefix}-${Date.now().toString(36)}`;
  return cleaned.slice(0, 48);
}

function parseTags(raw) {
  if (Array.isArray(raw)) {
    return raw.map((t) => String(t).trim()).filter(Boolean).slice(0, 12);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) {
          return parsed.map((t) => String(t).trim()).filter(Boolean).slice(0, 12);
        }
      } catch (_) {
        // fall through
      }
    }
    return trimmed
      .split(/[,，\s]+/)
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 12);
  }
  return [];
}

function formatServiceRow(row) {
  let tags = [];
  try {
    tags = JSON.parse(row.tags || '[]');
    if (!Array.isArray(tags)) tags = [];
  } catch (_) {
    tags = [];
  }
  return {
    ...row,
    tags,
    is_pinned: Boolean(row.is_pinned),
    open_in_new_tab: Boolean(row.open_in_new_tab),
  };
}

function isValidHttpUrl(str) {
  try {
    const u = new URL(str);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function isValidUsername(str) {
  return /^[A-Za-z0-9._-]{3,32}$/.test(str);
}

function removeInitialCredentialFiles() {
  for (const fp of [config.INITIAL_CREDENTIALS_FILE, config.LEGACY_INITIAL_PASSWORD_FILE]) {
    try {
      if (fs.existsSync(fp)) fs.unlinkSync(fp);
    } catch (_) {
      // ignore
    }
  }
}

// ============================================================
// Auth API (public: only status + login; leaks zero portal data)
// ============================================================

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

app.get('/api/auth/status', (req, res) => {
  const session = getAuthenticatedSession(req);
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    authenticated: Boolean(session),
    title: session ? getSetting('site_title', 'Webgate') : 'Webgate',
    ...(session ? { username: getSetting('admin_username', 'admin') } : {}),
  });
});

app.post('/api/auth/login', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const ip = getClientIp(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  // Check multi-layer rate limit & lockouts before doing heavy crypto
  const limit = rateLimiter.check(ip, username);
  if (!limit.allowed) {
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    return res.status(429).json({
      error: `${limit.reason}（请 ${limit.retryAfterSec} 秒后重试）`,
      retry_after: limit.retryAfterSec,
    });
  }

  const storedUsername = getSetting('admin_username', 'admin');
  const storedHash = getSetting('admin_password_hash');

  // Always run both timing-safe checks to prevent username enumeration
  const userMatch = timingSafeTextEqual(username.toLowerCase(), storedUsername.toLowerCase());
  const passMatch = verifyPassword(password, storedHash);

  if (!username || !password || !userMatch || !passMatch) {
    const failInfo = rateLimiter.recordFailure(ip, username);
    // Jittered delay (300-600ms) to slow down automated brute-force
    await sleep(300 + crypto.randomInt(0, 300));

    if (failInfo.lockedSec > 0) {
      res.setHeader('Retry-After', String(failInfo.lockedSec));
      return res.status(429).json({
        error: `连续失败次数过多，已触发安全锁定，请 ${failInfo.lockedSec} 秒后重试`,
        retry_after: failInfo.lockedSec,
      });
    }

    const hint =
      failInfo.remainingBeforeLock > 0 && failInfo.remainingBeforeLock <= 3
        ? `（还可尝试 ${failInfo.remainingBeforeLock} 次）`
        : '';
    return res.status(401).json({ error: `账号或密码不正确${hint}` });
  }

  rateLimiter.recordSuccess(ip, storedUsername);
  stmtPruneSessions.run(Date.now());

  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashToken(rawToken);
  const now = Date.now();
  const expiresAt = now + config.SESSION_TTL_MS;
  const userAgent = String(req.headers['user-agent'] || '').slice(0, 255);

  stmtInsertSession.run(tokenHash, storedUsername, now, expiresAt, userAgent, ip);
  setSessionCookie(req, res, rawToken);

  return res.json({ ok: true, authenticated: true, username: storedUsername });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  stmtDeleteSession.run(req.session.token_hash);
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

function handleUpdateCredentials(req, res) {
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newUsernameRaw = typeof req.body?.newUsername === 'string' ? req.body.newUsername.trim() : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

  const storedUsername = getSetting('admin_username', 'admin');
  const storedHash = getSetting('admin_password_hash');

  if (!verifyPassword(currentPassword, storedHash)) {
    return res.status(400).json({ error: '当前密码不正确' });
  }

  const nextUsername = newUsernameRaw || storedUsername;
  if (!isValidUsername(nextUsername)) {
    return res.status(400).json({ error: '管理员账号须为 3-32 位字母、数字或 . _ -' });
  }

  if (newPassword && newPassword.length < 8) {
    return res.status(400).json({ error: '新密码长度至少为 8 位' });
  }

  if (!newPassword && nextUsername === storedUsername) {
    return res.status(400).json({ error: '请输入新账号或新密码' });
  }

  if (nextUsername !== storedUsername) {
    stmtSetSetting.run('admin_username', nextUsername);
    db.prepare('UPDATE sessions SET username = ? WHERE token_hash = ?').run(
      nextUsername,
      req.session.token_hash
    );
  }
  if (newPassword) {
    stmtSetSetting.run('admin_password_hash', hashPassword(newPassword));
  }

  // Revoke all other sessions after credential change
  db.prepare('DELETE FROM sessions WHERE token_hash != ?').run(req.session.token_hash);
  removeInitialCredentialFiles();

  return res.json({ ok: true, username: nextUsername });
}

app.post('/api/auth/credentials', requireAuth, handleUpdateCredentials);
app.post('/api/auth/password', requireAuth, handleUpdateCredentials);

app.post('/api/auth/revoke-others', requireAuth, (req, res) => {
  const info = db.prepare('DELETE FROM sessions WHERE token_hash != ?').run(req.session.token_hash);
  res.json({ ok: true, revoked: info.changes });
});

app.post('/api/auth/clear-locks', requireAuth, (req, res) => {
  const cleared = rateLimiter.clearAllLocks();
  res.json({ ok: true, cleared });
});

// ============================================================
// Protected Portal Data API
// ============================================================

app.get('/api/bootstrap', requireAuth, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const groups = db.prepare('SELECT * FROM groups ORDER BY sort_order ASC, id ASC').all();
  const servers = db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC').all();
  const services = db
    .prepare('SELECT * FROM services ORDER BY is_pinned DESC, sort_order ASC, id ASC')
    .all()
    .map(formatServiceRow);
  const activeSessions = db
    .prepare('SELECT COUNT(*) AS count FROM sessions WHERE expires_at > ?')
    .get(Date.now()).count;
  const security = rateLimiter.getSecurityStats();

  res.json({
    account: {
      username: getSetting('admin_username', 'admin'),
    },
    settings: {
      site_title: getSetting('site_title', 'Webgate'),
      site_subtitle: getSetting('site_subtitle', '统一服务传送门与多节点路由管理'),
      caddyfile_path: getSetting('caddyfile_path', config.CADDYFILE_PATH),
    },
    stats: {
      total_services: services.length,
      caddy_services: services.filter((s) => s.source === 'caddy').length,
      manual_services: services.filter((s) => s.source !== 'caddy').length,
      total_groups: groups.length,
      total_servers: servers.length,
      active_sessions: activeSessions,
      failed_logins_24h: security.failed_24h,
      active_locks: security.active_locks.length,
    },
    groups,
    servers,
    services,
  });
});

app.put('/api/settings', requireAuth, (req, res) => {
  const { site_title, site_subtitle, caddyfile_path } = req.body || {};
  if (typeof site_title === 'string' && site_title.trim()) {
    stmtSetSetting.run('site_title', site_title.trim().slice(0, 80));
  }
  if (typeof site_subtitle === 'string') {
    stmtSetSetting.run('site_subtitle', site_subtitle.trim().slice(0, 160));
  }
  if (typeof caddyfile_path === 'string' && caddyfile_path.trim()) {
    stmtSetSetting.run('caddyfile_path', caddyfile_path.trim().slice(0, 260));
  }
  res.json({
    ok: true,
    settings: {
      site_title: getSetting('site_title'),
      site_subtitle: getSetting('site_subtitle'),
      caddyfile_path: getSetting('caddyfile_path'),
    },
  });
});

// ============================================================
// Services CRUD
// ============================================================

app.post('/api/services', requireAuth, (req, res) => {
  const body = req.body || {};
  const name = String(body.name || '').trim();
  const url = String(body.url || '').trim();
  if (!name) return res.status(400).json({ error: '服务名称不能为空' });
  if (!url || !isValidHttpUrl(url)) {
    return res.status(400).json({ error: '请输入有效的 http:// 或 https:// 地址' });
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch (_) {
    return res.status(400).json({ error: 'URL 格式无效' });
  }

  const now = Date.now();
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM services').get().m;
  const info = db
    .prepare(
      `INSERT INTO services (
        name, url, description, group_id, server_id, icon, accent_color,
        source, caddy_key, caddy_domain, caddy_path, upstream, tags,
        notes, is_pinned, open_in_new_tab, sort_order, created_at, updated_at
      ) VALUES (
        @name, @url, @description, @group_id, @server_id, @icon, @accent_color,
        @source, @caddy_key, @caddy_domain, @caddy_path, @upstream, @tags,
        @notes, @is_pinned, @open_in_new_tab, @sort_order, @now, @now
      )`
    )
    .run({
      name: name.slice(0, 100),
      url: url.slice(0, 500),
      description: String(body.description || '').trim().slice(0, 300),
      group_id: body.group_id ? Number(body.group_id) : null,
      server_id: body.server_id ? Number(body.server_id) : null,
      icon: String(body.icon || '🔗').trim().slice(0, 120) || '🔗',
      accent_color: String(body.accent_color || '#6366f1').trim().slice(0, 32),
      source: body.source === 'caddy' ? 'caddy' : 'manual',
      caddy_key: String(body.caddy_key || '').trim().slice(0, 200),
      caddy_domain: String(body.caddy_domain || parsedUrl.host).trim().slice(0, 150),
      caddy_path: String(body.caddy_path || parsedUrl.pathname || '/').trim().slice(0, 200),
      upstream: String(body.upstream || '').trim().slice(0, 160),
      tags: JSON.stringify(parseTags(body.tags)),
      notes: String(body.notes || '').trim().slice(0, 2000),
      is_pinned: body.is_pinned ? 1 : 0,
      open_in_new_tab: body.open_in_new_tab === false ? 0 : 1,
      sort_order: Number.isFinite(Number(body.sort_order)) ? Number(body.sort_order) : maxOrder + 10,
      now,
    });

  const created = db.prepare('SELECT * FROM services WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json({ ok: true, service: formatServiceRow(created) });
});

app.put('/api/services/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '服务不存在' });

  const body = req.body || {};
  const name = body.name !== undefined ? String(body.name).trim() : existing.name;
  const url = body.url !== undefined ? String(body.url).trim() : existing.url;

  if (!name) return res.status(400).json({ error: '服务名称不能为空' });
  if (!url || !isValidHttpUrl(url)) {
    return res.status(400).json({ error: '请输入有效的 http:// 或 https:// 地址' });
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch (_) {
    return res.status(400).json({ error: 'URL 格式无效' });
  }

  db.prepare(
    `UPDATE services SET
      name = @name,
      url = @url,
      description = @description,
      group_id = @group_id,
      server_id = @server_id,
      icon = @icon,
      accent_color = @accent_color,
      caddy_domain = @caddy_domain,
      caddy_path = @caddy_path,
      upstream = @upstream,
      tags = @tags,
      notes = @notes,
      is_pinned = @is_pinned,
      open_in_new_tab = @open_in_new_tab,
      sort_order = @sort_order,
      updated_at = @now
     WHERE id = @id`
  ).run({
    id,
    name: name.slice(0, 100),
    url: url.slice(0, 500),
    description:
      body.description !== undefined ? String(body.description).trim().slice(0, 300) : existing.description,
    group_id:
      body.group_id !== undefined ? (body.group_id ? Number(body.group_id) : null) : existing.group_id,
    server_id:
      body.server_id !== undefined ? (body.server_id ? Number(body.server_id) : null) : existing.server_id,
    icon: body.icon !== undefined ? String(body.icon || '🔗').trim().slice(0, 120) : existing.icon,
    accent_color:
      body.accent_color !== undefined
        ? String(body.accent_color || '#6366f1').trim().slice(0, 32)
        : existing.accent_color,
    caddy_domain:
      body.caddy_domain !== undefined
        ? String(body.caddy_domain).trim().slice(0, 150)
        : parsedUrl.host,
    caddy_path:
      body.caddy_path !== undefined
        ? String(body.caddy_path).trim().slice(0, 200)
        : parsedUrl.pathname || '/',
    upstream:
      body.upstream !== undefined ? String(body.upstream).trim().slice(0, 160) : existing.upstream,
    tags: body.tags !== undefined ? JSON.stringify(parseTags(body.tags)) : existing.tags,
    notes: body.notes !== undefined ? String(body.notes).trim().slice(0, 2000) : existing.notes,
    is_pinned: body.is_pinned !== undefined ? (body.is_pinned ? 1 : 0) : existing.is_pinned,
    open_in_new_tab:
      body.open_in_new_tab !== undefined ? (body.open_in_new_tab ? 1 : 0) : existing.open_in_new_tab,
    sort_order:
      body.sort_order !== undefined && Number.isFinite(Number(body.sort_order))
        ? Number(body.sort_order)
        : existing.sort_order,
    now: Date.now(),
  });

  const updated = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  res.json({ ok: true, service: formatServiceRow(updated) });
});

app.patch('/api/services/:id/pin', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '服务不存在' });
  const nextPinned = existing.is_pinned ? 0 : 1;
  db.prepare('UPDATE services SET is_pinned = ?, updated_at = ? WHERE id = ?').run(
    nextPinned,
    Date.now(),
    id
  );
  const updated = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  res.json({ ok: true, service: formatServiceRow(updated) });
});

app.delete('/api/services/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM services WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: '服务不存在' });
  res.json({ ok: true });
});

// ============================================================
// Groups CRUD
// ============================================================

app.post('/api/groups', requireAuth, (req, res) => {
  const body = req.body || {};
  const name = String(body.name || '').trim();
  if (!name) return res.status(400).json({ error: '分组名称不能为空' });

  let slug = slugify(body.slug || name, 'group');
  if (db.prepare('SELECT id FROM groups WHERE slug = ?').get(slug)) {
    slug = `${slug}-${Date.now().toString(36).slice(-4)}`;
  }

  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM groups').get().m;
  const info = db
    .prepare(
      'INSERT INTO groups (name, slug, icon, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    )
    .run(
      name.slice(0, 60),
      slug,
      String(body.icon || '📁').trim().slice(0, 16) || '📁',
      String(body.color || '#6366f1').trim().slice(0, 32),
      Number.isFinite(Number(body.sort_order)) ? Number(body.sort_order) : maxOrder + 10,
      Date.now()
    );

  const created = db.prepare('SELECT * FROM groups WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json({ ok: true, group: created });
});

app.put('/api/groups/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM groups WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '分组不存在' });

  const body = req.body || {};
  const name = body.name !== undefined ? String(body.name).trim() : existing.name;
  if (!name) return res.status(400).json({ error: '分组名称不能为空' });

  db.prepare(
    'UPDATE groups SET name = ?, icon = ?, color = ?, sort_order = ? WHERE id = ?'
  ).run(
    name.slice(0, 60),
    body.icon !== undefined ? String(body.icon || '📁').trim().slice(0, 16) : existing.icon,
    body.color !== undefined ? String(body.color || '#6366f1').trim().slice(0, 32) : existing.color,
    body.sort_order !== undefined && Number.isFinite(Number(body.sort_order))
      ? Number(body.sort_order)
      : existing.sort_order,
    id
  );

  const updated = db.prepare('SELECT * FROM groups WHERE id = ?').get(id);
  res.json({ ok: true, group: updated });
});

app.delete('/api/groups/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM groups WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: '分组不存在' });
  res.json({ ok: true });
});

// ============================================================
// Servers CRUD
// ============================================================

app.post('/api/servers', requireAuth, (req, res) => {
  const body = req.body || {};
  const name = String(body.name || '').trim();
  if (!name) return res.status(400).json({ error: '服务器名称不能为空' });

  let slug = slugify(body.slug || name, 'srv');
  if (db.prepare('SELECT id FROM servers WHERE slug = ?').get(slug)) {
    slug = `${slug}-${Date.now().toString(36).slice(-4)}`;
  }

  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM servers').get().m;
  const info = db
    .prepare(
      'INSERT INTO servers (name, slug, host, location, color, notes, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    )
    .run(
      name.slice(0, 80),
      slug,
      String(body.host || '').trim().slice(0, 160),
      String(body.location || '').trim().slice(0, 100),
      String(body.color || '#10b981').trim().slice(0, 32),
      String(body.notes || '').trim().slice(0, 500),
      Number.isFinite(Number(body.sort_order)) ? Number(body.sort_order) : maxOrder + 10,
      Date.now()
    );

  const created = db.prepare('SELECT * FROM servers WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json({ ok: true, server: created });
});

app.put('/api/servers/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '服务器不存在' });

  const body = req.body || {};
  const name = body.name !== undefined ? String(body.name).trim() : existing.name;
  if (!name) return res.status(400).json({ error: '服务器名称不能为空' });

  db.prepare(
    'UPDATE servers SET name = ?, host = ?, location = ?, color = ?, notes = ?, sort_order = ? WHERE id = ?'
  ).run(
    name.slice(0, 80),
    body.host !== undefined ? String(body.host).trim().slice(0, 160) : existing.host,
    body.location !== undefined ? String(body.location).trim().slice(0, 100) : existing.location,
    body.color !== undefined ? String(body.color || '#10b981').trim().slice(0, 32) : existing.color,
    body.notes !== undefined ? String(body.notes).trim().slice(0, 500) : existing.notes,
    body.sort_order !== undefined && Number.isFinite(Number(body.sort_order))
      ? Number(body.sort_order)
      : existing.sort_order,
    id
  );

  const updated = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  res.json({ ok: true, server: updated });
});

app.delete('/api/servers/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM servers WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: '服务器不存在' });
  res.json({ ok: true });
});

// ============================================================
// Caddyfile Auto-Scan & Sync
// ============================================================

app.get('/api/caddy/scan', requireAuth, (req, res) => {
  const caddyfilePath = getSetting('caddyfile_path', config.CADDYFILE_PATH);
  const scan = scanCaddyRoutes(caddyfilePath, { selfDomain: config.SELF_DOMAIN });
  if (!scan.ok) {
    return res.status(400).json({ ok: false, error: scan.error });
  }

  const existingServices = db.prepare('SELECT * FROM services').all();
  const byCaddyKey = new Map();
  const byUrl = new Map();
  for (const svc of existingServices) {
    if (svc.caddy_key) byCaddyKey.set(svc.caddy_key, svc);
    byUrl.set(svc.url.replace(/\/$/, '').toLowerCase(), svc);
  }

  const scannedKeys = new Set();
  const items = scan.routes.map((r) => {
    scannedKeys.add(r.caddy_key);
    const match = byCaddyKey.get(r.caddy_key) || byUrl.get(r.url.replace(/\/$/, '').toLowerCase());
    let status = 'new';
    if (match) {
      status = match.upstream !== r.upstream ? 'upstream_changed' : 'synced';
    }
    return {
      ...r,
      sync_status: status,
      existing_id: match ? match.id : null,
      existing_name: match ? match.name : null,
      existing_upstream: match ? match.upstream : null,
    };
  });

  const missingInCaddy = existingServices
    .filter((s) => s.source === 'caddy' && s.caddy_key && !scannedKeys.has(s.caddy_key))
    .map((s) => ({
      id: s.id,
      name: s.name,
      url: s.url,
      caddy_key: s.caddy_key,
      upstream: s.upstream,
    }));

  res.json({
    ok: true,
    caddyfile_path: caddyfilePath,
    items,
    missing_in_caddy: missingInCaddy,
  });
});

app.post('/api/caddy/sync', requireAuth, (req, res) => {
  const caddyfilePath = getSetting('caddyfile_path', config.CADDYFILE_PATH);
  const scan = scanCaddyRoutes(caddyfilePath, { selfDomain: config.SELF_DOMAIN });
  if (!scan.ok) {
    return res.status(400).json({ ok: false, error: scan.error });
  }

  const selectedKeys = Array.isArray(req.body?.keys) ? new Set(req.body.keys) : null;
  const updateUpstreams = req.body?.updateUpstreams !== false;

  const groupBySlug = new Map(
    db.prepare('SELECT id, slug FROM groups').all().map((g) => [g.slug, g.id])
  );
  const serverBySlug = new Map(
    db.prepare('SELECT id, slug FROM servers').all().map((s) => [s.slug, s.id])
  );
  const fallbackGroupId = groupBySlug.get('caddy-local') || db.prepare('SELECT id FROM groups LIMIT 1').get()?.id || null;
  const fallbackServerId = serverBySlug.get('local') || db.prepare('SELECT id FROM servers LIMIT 1').get()?.id || null;

  const existingServices = db.prepare('SELECT * FROM services').all();
  const byCaddyKey = new Map();
  const byUrl = new Map();
  for (const svc of existingServices) {
    if (svc.caddy_key) byCaddyKey.set(svc.caddy_key, svc);
    byUrl.set(svc.url.replace(/\/$/, '').toLowerCase(), svc);
  }

  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM services').get().m;
  const now = Date.now();
  let added = 0;
  let updated = 0;

  const insertStmt = db.prepare(`
    INSERT INTO services (
      name, url, description, group_id, server_id, icon, accent_color,
      source, caddy_key, caddy_domain, caddy_path, upstream, tags,
      notes, is_pinned, open_in_new_tab, sort_order, created_at, updated_at
    ) VALUES (
      @name, @url, @description, @group_id, @server_id, @icon, @accent_color,
      'caddy', @caddy_key, @caddy_domain, @caddy_path, @upstream, @tags,
      '', 0, 1, @sort_order, @now, @now
    )
  `);

  const updateStmt = db.prepare(
    'UPDATE services SET upstream = ?, caddy_key = ?, caddy_domain = ?, caddy_path = ?, updated_at = ? WHERE id = ?'
  );

  const tx = db.transaction(() => {
    scan.routes.forEach((r, idx) => {
      if (selectedKeys && !selectedKeys.has(r.caddy_key)) return;
      const match = byCaddyKey.get(r.caddy_key) || byUrl.get(r.url.replace(/\/$/, '').toLowerCase());
      if (!match) {
        insertStmt.run({
          name: r.name,
          url: r.url,
          description: r.description,
          group_id: groupBySlug.get(r.group_slug) || fallbackGroupId,
          server_id: serverBySlug.get(r.server_hint) || fallbackServerId,
          icon: r.icon || '🔗',
          accent_color: '#6366f1',
          caddy_key: r.caddy_key,
          caddy_domain: r.caddy_domain,
          caddy_path: r.caddy_path,
          upstream: r.upstream || '',
          tags: JSON.stringify(r.tags || []),
          sort_order: maxOrder + (idx + 1) * 10,
          now,
        });
        added++;
      } else if (updateUpstreams && (match.upstream !== r.upstream || !match.caddy_key)) {
        updateStmt.run(r.upstream || '', r.caddy_key, r.caddy_domain, r.caddy_path, now, match.id);
        updated++;
      }
    });
  });
  tx();

  res.json({ ok: true, added, updated });
});

// ============================================================
// Service Health Check
// ============================================================

function probeTcp(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port: Number(port) });
    let done = false;
    const finish = (status) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ status, statusCode: null, latencyMs: Date.now() - start });
    };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish('up'));
    socket.on('timeout', () => finish('down'));
    socket.on('error', () => finish('down'));
  });
}

function probeHttp(targetUrl, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const start = Date.now();
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (_) {
      return resolve({ status: 'down', statusCode: null, latencyMs: 0 });
    }

    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'GET',
        timeout: timeoutMs,
        rejectUnauthorized: false,
        headers: {
          'User-Agent': 'Webgate-Probe/1.0',
          Accept: '*/*',
        },
      },
      (res) => {
        res.resume();
        const code = res.statusCode || 0;
        const isUp = code > 0 && code < 500;
        resolve({
          status: isUp ? 'up' : 'down',
          statusCode: code,
          latencyMs: Date.now() - start,
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({ status: 'down', statusCode: null, latencyMs: Date.now() - start });
    });
    req.on('error', () => {
      resolve({ status: 'down', statusCode: null, latencyMs: Date.now() - start });
    });
    req.end();
  });
}

async function checkServiceHealth(svc) {
  if (svc.upstream && /^(127\.0\.0\.1|localhost):\d+$/.test(svc.upstream.trim())) {
    const [host, port] = svc.upstream.trim().split(':');
    const tcpRes = await probeTcp(host, port, 2000);
    if (tcpRes.status === 'down') {
      return tcpRes;
    }
    const httpRes = await probeHttp(`http://${host}:${port}/`, 2500);
    if (httpRes.statusCode !== null) {
      return {
        status: httpRes.statusCode < 500 ? 'up' : 'down',
        statusCode: httpRes.statusCode,
        latencyMs: httpRes.latencyMs,
      };
    }
    return tcpRes;
  }

  return probeHttp(svc.url, 4000);
}

app.post('/api/services/:id/check', requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  const svc = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  if (!svc) return res.status(404).json({ error: '服务不存在' });

  const result = await checkServiceHealth(svc);
  const now = Date.now();
  db.prepare(
    'UPDATE services SET last_status = ?, last_status_code = ?, last_latency_ms = ?, last_checked_at = ? WHERE id = ?'
  ).run(result.status, result.statusCode, result.latencyMs, now, id);

  const updated = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  res.json({ ok: true, service: formatServiceRow(updated) });
});

app.post('/api/services/check-all', requireAuth, async (req, res) => {
  const services = db.prepare('SELECT * FROM services').all();
  const updateStmt = db.prepare(
    'UPDATE services SET last_status = ?, last_status_code = ?, last_latency_ms = ?, last_checked_at = ? WHERE id = ?'
  );

  const results = [];
  const concurrency = 6;
  for (let i = 0; i < services.length; i += concurrency) {
    const batch = services.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(async (svc) => {
        const r = await checkServiceHealth(svc);
        const now = Date.now();
        updateStmt.run(r.status, r.statusCode, r.latencyMs, now, svc.id);
        return { id: svc.id, ...r, checked_at: now };
      })
    );
    results.push(...batchResults);
  }

  res.json({ ok: true, results });
});

// ============================================================
// JSON Backup Export & Import
// ============================================================

app.get('/api/backup/export', requireAuth, (req, res) => {
  const payload = {
    version: 1,
    exported_at: new Date().toISOString(),
    settings: {
      site_title: getSetting('site_title'),
      site_subtitle: getSetting('site_subtitle'),
      caddyfile_path: getSetting('caddyfile_path'),
    },
    groups: db.prepare('SELECT * FROM groups ORDER BY sort_order ASC, id ASC').all(),
    servers: db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC').all(),
    services: db
      .prepare('SELECT * FROM services ORDER BY sort_order ASC, id ASC')
      .all()
      .map(formatServiceRow),
  };
  res.setHeader('Content-Disposition', 'attachment; filename="webgate-backup.json"');
  res.json(payload);
});

app.post('/api/backup/import', requireAuth, (req, res) => {
  const data = req.body;
  if (!data || !Array.isArray(data.services)) {
    return res.status(400).json({ error: '无效的备份 JSON 格式' });
  }
  const replace = Boolean(data.replace);
  const now = Date.now();

  const tx = db.transaction(() => {
    if (replace) {
      db.prepare('DELETE FROM services').run();
      db.prepare('DELETE FROM groups').run();
      db.prepare('DELETE FROM servers').run();
    }

    const groupIdMap = new Map();
    const serverIdMap = new Map();

    if (Array.isArray(data.groups)) {
      const insertGroup = db.prepare(
        'INSERT OR IGNORE INTO groups (name, slug, icon, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      );
      const getGroupBySlug = db.prepare('SELECT id FROM groups WHERE slug = ?');
      for (const g of data.groups) {
        const slug = slugify(g.slug || g.name, 'group');
        insertGroup.run(
          String(g.name || '未命名分组').slice(0, 60),
          slug,
          String(g.icon || '📁').slice(0, 16),
          String(g.color || '#6366f1').slice(0, 32),
          Number(g.sort_order || 0),
          now
        );
        const row = getGroupBySlug.get(slug);
        if (row && g.id !== undefined) groupIdMap.set(g.id, row.id);
      }
    }

    if (Array.isArray(data.servers)) {
      const insertServer = db.prepare(
        'INSERT OR IGNORE INTO servers (name, slug, host, location, color, notes, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      );
      const getServerBySlug = db.prepare('SELECT id FROM servers WHERE slug = ?');
      for (const s of data.servers) {
        const slug = slugify(s.slug || s.name, 'srv');
        insertServer.run(
          String(s.name || '未命名服务器').slice(0, 80),
          slug,
          String(s.host || '').slice(0, 160),
          String(s.location || '').slice(0, 100),
          String(s.color || '#10b981').slice(0, 32),
          String(s.notes || '').slice(0, 500),
          Number(s.sort_order || 0),
          now
        );
        const row = getServerBySlug.get(slug);
        if (row && s.id !== undefined) serverIdMap.set(s.id, row.id);
      }
    }

    const insertSvc = db.prepare(`
      INSERT INTO services (
        name, url, description, group_id, server_id, icon, accent_color,
        source, caddy_key, caddy_domain, caddy_path, upstream, tags,
        notes, is_pinned, open_in_new_tab, sort_order, created_at, updated_at
      ) VALUES (
        @name, @url, @description, @group_id, @server_id, @icon, @accent_color,
        @source, @caddy_key, @caddy_domain, @caddy_path, @upstream, @tags,
        @notes, @is_pinned, @open_in_new_tab, @sort_order, @now, @now
      )
    `);

    const existingUrls = new Set(
      db.prepare('SELECT url FROM services').all().map((r) => r.url.toLowerCase())
    );

    let importedCount = 0;
    for (const s of data.services) {
      if (!s.name || !s.url || !isValidHttpUrl(s.url)) continue;
      if (!replace && existingUrls.has(s.url.toLowerCase())) continue;
      existingUrls.add(s.url.toLowerCase());
      insertSvc.run({
        name: String(s.name).slice(0, 100),
        url: String(s.url).slice(0, 500),
        description: String(s.description || '').slice(0, 300),
        group_id: groupIdMap.get(s.group_id) || null,
        server_id: serverIdMap.get(s.server_id) || null,
        icon: String(s.icon || '🔗').slice(0, 120),
        accent_color: String(s.accent_color || '#6366f1').slice(0, 32),
        source: s.source === 'caddy' ? 'caddy' : 'manual',
        caddy_key: String(s.caddy_key || '').slice(0, 200),
        caddy_domain: String(s.caddy_domain || '').slice(0, 150),
        caddy_path: String(s.caddy_path || '').slice(0, 200),
        upstream: String(s.upstream || '').slice(0, 160),
        tags: JSON.stringify(parseTags(s.tags)),
        notes: String(s.notes || '').slice(0, 2000),
        is_pinned: s.is_pinned ? 1 : 0,
        open_in_new_tab: s.open_in_new_tab === false ? 0 : 1,
        sort_order: Number(s.sort_order || 0),
        now,
      });
      importedCount++;
    }
    return importedCount;
  });

  const imported = tx();
  res.json({ ok: true, imported });
});

// ============================================================
// Static Frontend (shell contains zero sensitive service data)
// ============================================================

const PUBLIC_DIR = path.join(config.ROOT_DIR, 'public');
app.use(
  express.static(PUBLIC_DIR, {
    etag: true,
    setHeaders(res, filePath) {
      if (filePath.endsWith('.html')) {
        res.setHeader('Cache-Control', 'no-store');
      } else {
        res.setHeader('Cache-Control', 'no-cache');
      }
    },
  })
);

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

const server = app.listen(config.PORT, config.HOST, () => {
  console.log(`[webgate] Listening on http://${config.HOST}:${config.PORT}`);
  if (generatedInitialCredentials) {
    console.log(
      `[webgate] Initial credentials saved to ${config.INITIAL_CREDENTIALS_FILE} (username: ${generatedInitialCredentials.username})`
    );
  }
});

function gracefulShutdown(signal) {
  console.log(`[webgate] Received ${signal}, shutting down...`);
  server.close(() => {
    try {
      db.close();
    } catch (_) {
      // ignore
    }
    process.exit(0);
  });
  setTimeout(() => {
    try {
      db.close();
    } catch (_) {
      // ignore
    }
    process.exit(0);
  }, 3000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
