'use strict';

const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT_DIR, 'data');

module.exports = {
  ROOT_DIR,
  DATA_DIR,
  DB_PATH: process.env.DB_PATH || path.join(DATA_DIR, 'webgate.db'),
  INITIAL_CREDENTIALS_FILE: path.join(DATA_DIR, '.initial-credentials'),
  LEGACY_INITIAL_PASSWORD_FILE: path.join(DATA_DIR, '.initial-password'),
  HOST: process.env.HOST || '127.0.0.1',
  PORT: Number(process.env.PORT || 18092),
  CADDYFILE_PATH: process.env.CADDYFILE_PATH || '/etc/caddy/Caddyfile',
  SELF_DOMAIN: process.env.SELF_DOMAIN || 'hub.lvyrix.com',
  SESSION_COOKIE_NAME: 'wg_session',
  SESSION_TTL_MS: Number(process.env.SESSION_TTL_DAYS || 30) * 24 * 60 * 60 * 1000,
  ADMIN_USERNAME_ENV: process.env.ADMIN_USERNAME || 'admin',
  ADMIN_PASSWORD_ENV: process.env.ADMIN_PASSWORD || '',
};
