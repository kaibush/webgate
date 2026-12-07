'use strict';

/**
 * Multi-layer SQLite-backed login rate limiter & brute-force protector.
 *
 * Layers:
 * 1. Short-term burst limit per IP (max 8 attempts / 60s)
 * 2. Progressive failed-login lockout per IP:
 *      - >= 5 failures in 15m  -> 5m lock
 *      - >= 10 failures in 60m -> 30m lock
 *      - >= 15 failures in 24h -> 2h lock
 * 3. Distributed brute-force protection per target username:
 *      - >= 12 failures across all IPs in 15m -> 15m lock for that username
 */
class LoginRateLimiter {
  constructor(db) {
    this.db = db;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS login_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT '',
        success INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS login_locks (
        lock_key TEXT PRIMARY KEY,
        reason TEXT NOT NULL DEFAULT '',
        locked_until INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_login_events_ip_time ON login_events(ip, created_at);
      CREATE INDEX IF NOT EXISTS idx_login_events_user_time ON login_events(username, created_at);
      CREATE INDEX IF NOT EXISTS idx_login_locks_until ON login_locks(locked_until);
    `);

    this.stmtGetLock = db.prepare('SELECT * FROM login_locks WHERE lock_key = ? AND locked_until > ?');
    this.stmtSetLock = db.prepare(`
      INSERT INTO login_locks (lock_key, reason, locked_until, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(lock_key) DO UPDATE SET
        reason = excluded.reason,
        locked_until = MAX(login_locks.locked_until, excluded.locked_until),
        updated_at = excluded.updated_at
    `);
    this.stmtInsertEvent = db.prepare(
      'INSERT INTO login_events (ip, username, success, created_at) VALUES (?, ?, ?, ?)'
    );
    this.stmtCountIpAll = db.prepare(
      'SELECT COUNT(*) AS c FROM login_events WHERE ip = ? AND created_at > ?'
    );
    this.stmtCountIpFails = db.prepare(
      'SELECT COUNT(*) AS c FROM login_events WHERE ip = ? AND success = 0 AND created_at > ?'
    );
    this.stmtCountUserFails = db.prepare(
      'SELECT COUNT(*) AS c FROM login_events WHERE username = ? AND success = 0 AND created_at > ?'
    );
    this.stmtClearIpFails = db.prepare(
      'DELETE FROM login_events WHERE ip = ? AND success = 0'
    );
    this.stmtDeleteLock = db.prepare('DELETE FROM login_locks WHERE lock_key = ?');
    this.stmtPruneEvents = db.prepare('DELETE FROM login_events WHERE created_at <= ?');
    this.stmtPruneLocks = db.prepare('DELETE FROM login_locks WHERE locked_until <= ?');
  }

  prune(now = Date.now()) {
    this.stmtPruneEvents.run(now - 24 * 60 * 60 * 1000);
    this.stmtPruneLocks.run(now);
  }

  check(ip, username = '') {
    const now = Date.now();
    const normIp = String(ip || 'unknown').slice(0, 128);
    const normUser = String(username || '').trim().toLowerCase().slice(0, 64);

    // 1. Check active IP lock
    const ipLock = this.stmtGetLock.get(`ip:${normIp}`, now);
    if (ipLock) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((ipLock.locked_until - now) / 1000)),
        reason: ipLock.reason || '当前 IP 登录失败次数过多，已临时锁定',
      };
    }

    // 2. Check active username lock (distributed brute-force protection)
    if (normUser) {
      const userLock = this.stmtGetLock.get(`user:${normUser}`, now);
      if (userLock) {
        return {
          allowed: false,
          retryAfterSec: Math.max(1, Math.ceil((userLock.locked_until - now) / 1000)),
          reason: userLock.reason || '该账号短时间内登录失败过多，已临时保护锁定',
        };
      }
    }

    // 3. Check 1-minute burst limit per IP (max 8 attempts / 60s)
    const burstCount = this.stmtCountIpAll.get(normIp, now - 60 * 1000).c;
    if (burstCount >= 8) {
      return {
        allowed: false,
        retryAfterSec: 60,
        reason: '请求过于频繁，请 1 分钟后再试',
      };
    }

    return { allowed: true };
  }

  recordFailure(ip, username = '') {
    const now = Date.now();
    const normIp = String(ip || 'unknown').slice(0, 128);
    const normUser = String(username || '').trim().toLowerCase().slice(0, 64);

    this.stmtInsertEvent.run(normIp, normUser, 0, now);

    const fails15m = this.stmtCountIpFails.get(normIp, now - 15 * 60 * 1000).c;
    const fails60m = this.stmtCountIpFails.get(normIp, now - 60 * 60 * 1000).c;
    const fails24h = this.stmtCountIpFails.get(normIp, now - 24 * 60 * 60 * 1000).c;

    let lockedSec = 0;
    if (fails24h >= 15) {
      lockedSec = 2 * 60 * 60;
      this.stmtSetLock.run(`ip:${normIp}`, '24 小时内失败次数过多，已锁定 2 小时', now + lockedSec * 1000, now);
    } else if (fails60m >= 10) {
      lockedSec = 30 * 60;
      this.stmtSetLock.run(`ip:${normIp}`, '1 小时内失败次数过多，已锁定 30 分钟', now + lockedSec * 1000, now);
    } else if (fails15m >= 5) {
      lockedSec = 5 * 60;
      this.stmtSetLock.run(`ip:${normIp}`, '连续登录失败 5 次，已锁定 5 分钟', now + lockedSec * 1000, now);
    }

    if (normUser) {
      const userFails15m = this.stmtCountUserFails.get(normUser, now - 15 * 60 * 1000).c;
      if (userFails15m >= 12) {
        this.stmtSetLock.run(
          `user:${normUser}`,
          '该账号短时间内多端失败过多，已触发 15 分钟保护锁定',
          now + 15 * 60 * 1000,
          now
        );
      }
    }

    // Periodic cleanup
    if (Math.random() < 0.1) {
      this.prune(now);
    }

    const remainingBeforeLock = Math.max(0, 5 - fails15m);
    return { fails15m, remainingBeforeLock, lockedSec };
  }

  recordSuccess(ip, username = '') {
    const now = Date.now();
    const normIp = String(ip || 'unknown').slice(0, 128);
    const normUser = String(username || '').trim().toLowerCase().slice(0, 64);

    this.stmtClearIpFails.run(normIp);
    this.stmtDeleteLock.run(`ip:${normIp}`);
    if (normUser) {
      this.stmtDeleteLock.run(`user:${normUser}`);
    }
    this.stmtInsertEvent.run(normIp, normUser, 1, now);
    this.prune(now);
  }

  getSecurityStats() {
    const now = Date.now();
    this.prune(now);
    const failed24h = this.db
      .prepare('SELECT COUNT(*) AS c FROM login_events WHERE success = 0 AND created_at > ?')
      .get(now - 24 * 60 * 60 * 1000).c;
    const activeLocks = this.db
      .prepare('SELECT lock_key, reason, locked_until FROM login_locks WHERE locked_until > ? ORDER BY locked_until DESC')
      .all(now);
    return { failed_24h: failed24h, active_locks: activeLocks };
  }

  clearAllLocks() {
    const info = this.db.prepare('DELETE FROM login_locks').run();
    this.db.prepare('DELETE FROM login_events WHERE success = 0').run();
    return info.changes;
  }
}

module.exports = { LoginRateLimiter };
