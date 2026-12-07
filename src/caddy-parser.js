'use strict';

const fs = require('fs');
const path = require('path');

/**
 * Strip inline/full-line comments while preserving quoted strings.
 */
function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\' && (inSingle || inDouble)) {
      i++;
      continue;
    }
    if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '#' && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Expand `import /path/to/file` directives recursively.
 */
function loadCaddyfileExpanded(filePath, visited = new Set()) {
  const resolved = path.resolve(filePath);
  if (visited.has(resolved) || !fs.existsSync(resolved)) {
    return '';
  }
  visited.add(resolved);

  const raw = fs.readFileSync(resolved, 'utf8');
  const lines = raw.split(/\r?\n/);
  const output = [];

  for (const rawLine of lines) {
    const clean = stripComment(rawLine).trim();
    const importMatch = clean.match(/^import\s+([^\s]+)$/);
    if (importMatch) {
      const target = importMatch[1];
      // File import (absolute, relative, or contains .caddy / slash)
      if (target.includes('/') || target.endsWith('.caddy')) {
        const importPath = path.isAbsolute(target)
          ? target
          : path.resolve(path.dirname(resolved), target);
        if (fs.existsSync(importPath)) {
          output.push(loadCaddyfileExpanded(importPath, new Set(visited)));
          continue;
        }
      }
    }
    output.push(rawLine);
  }

  return output.join('\n');
}

/**
 * Extract top-level blocks from expanded Caddyfile text.
 * Returns { snippets: Map<string, string>, sites: Array<{ header: string, body: string }> }
 */
function parseTopLevelBlocks(text) {
  const snippets = new Map();
  const sites = [];

  const lines = text.split(/\r?\n/);
  let currentHeader = '';
  let depth = 0;
  let bodyLines = [];

  for (const rawLine of lines) {
    const clean = stripComment(rawLine).trim();
    if (!clean && depth === 0) continue;

    if (depth === 0) {
      if (clean.endsWith('{')) {
        currentHeader = clean.slice(0, -1).trim();
        depth = 1;
        bodyLines = [];
      }
      continue;
    }

    // Track brace depth inside block
    let opens = 0;
    let closes = 0;
    for (const ch of clean) {
      if (ch === '{') opens++;
      else if (ch === '}') closes++;
    }

    const nextDepth = depth + opens - closes;
    if (nextDepth <= 0) {
      // Block ended
      const snippetMatch = currentHeader.match(/^\(([^)]+)\)$/);
      const bodyText = bodyLines.join('\n');
      if (snippetMatch) {
        snippets.set(snippetMatch[1].trim(), bodyText);
      } else if (currentHeader) {
        sites.push({ header: currentHeader, body: bodyText });
      }
      currentHeader = '';
      bodyLines = [];
      depth = 0;
    } else {
      bodyLines.push(rawLine);
      depth = nextDepth;
    }
  }

  return { snippets, sites };
}

/**
 * Expand named snippet imports inside a site body.
 */
function expandSnippets(body, snippets, seen = new Set()) {
  const lines = body.split(/\r?\n/);
  const result = [];
  for (const rawLine of lines) {
    const clean = stripComment(rawLine).trim();
    const m = clean.match(/^import\s+([A-Za-z0-9_.-]+)$/);
    if (m && snippets.has(m[1]) && !seen.has(m[1])) {
      const nextSeen = new Set(seen);
      nextSeen.add(m[1]);
      result.push(expandSnippets(snippets.get(m[1]), snippets, nextSeen));
    } else {
      result.push(rawLine);
    }
  }
  return result.join('\n');
}

/**
 * Parse sub-blocks (handle, handle_path, reverse_proxy) inside a site body.
 */
function parseSiteRoutes(domain, body) {
  const lines = body.split(/\r?\n/);
  const matchers = new Map(); // @name -> string[] paths
  const redirs = new Set(); // paths with trailing slash redirect

  // First pass: collect matchers and trailing-slash redirs at top level of site
  let depth = 0;
  for (const rawLine of lines) {
    const clean = stripComment(rawLine).trim();
    if (!clean) continue;

    if (depth === 0) {
      const matcherMatch = clean.match(/^(@[A-Za-z0-9_-]+)\s+path\s+(.+)$/);
      if (matcherMatch) {
        matchers.set(matcherMatch[1], matcherMatch[2].trim().split(/\s+/));
      }
      const redirMatch = clean.match(/^redir\s+(\/[^\s]+)\s+(\/[^\s]+)\s+\d+$/);
      if (redirMatch && redirMatch[2] === `${redirMatch[1]}/`) {
        redirs.add(redirMatch[1]);
      }
    }

    for (const ch of clean) {
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
    }
  }

  // Second pass: extract top-level directives/blocks in the site
  const blocks = [];
  let inBlock = false;
  let blockDepth = 0;
  let blockHeader = '';
  let blockBody = [];
  let directReverseProxy = null;

  for (const rawLine of lines) {
    const clean = stripComment(rawLine).trim();
    if (!clean) continue;

    if (!inBlock) {
      const rpInline = clean.match(/^reverse_proxy\s+([^\s{]+)/);
      if (rpInline && !clean.endsWith('{')) {
        directReverseProxy = rpInline[1];
        continue;
      }
      if (clean.endsWith('{')) {
        blockHeader = clean.slice(0, -1).trim();
        inBlock = true;
        blockDepth = 1;
        blockBody = [];
      }
      continue;
    }

    let opens = 0;
    let closes = 0;
    for (const ch of clean) {
      if (ch === '{') opens++;
      else if (ch === '}') closes++;
    }
    const nextDepth = blockDepth + opens - closes;
    if (nextDepth <= 0) {
      blocks.push({ header: blockHeader, body: blockBody.join('\n') });
      inBlock = false;
      blockDepth = 0;
      blockHeader = '';
      blockBody = [];
    } else {
      blockBody.push(rawLine);
      blockDepth = nextDepth;
    }
  }

  const routes = [];
  let hasRootBlock = false;
  let rootUpstream = directReverseProxy;

  for (const b of blocks) {
    const rpMatch = b.body.match(/reverse_proxy\s+([^\s{]+)/);
    const upstream = rpMatch ? rpMatch[1] : null;

    if (b.header.startsWith('reverse_proxy ')) {
      const directTarget = b.header.replace(/^reverse_proxy\s+/, '').trim().split(/\s+/)[0];
      rootUpstream = rootUpstream || directTarget;
      hasRootBlock = true;
      continue;
    }

    // handle_path /prefix/* { ... }
    const hpMatch = b.header.match(/^handle_path\s+(\/[^\s]*)$/);
    if (hpMatch) {
      const rawPath = hpMatch[1].replace(/\/\*$/, '');
      const normalizedPath = redirs.has(rawPath) ? `${rawPath}/` : rawPath || '/';
      routes.push({
        domain,
        path: normalizedPath,
        matcherName: rawPath.replace(/^\//, ''),
        upstream: upstream || '',
      });
      continue;
    }

    // handle @matcher { ... }
    const handleMatcher = b.header.match(/^handle\s+(@[A-Za-z0-9_-]+)$/);
    if (handleMatcher) {
      const mName = handleMatcher[1];
      const paths = matchers.get(mName) || [];
      if (shouldSkipMatcher(mName, paths, b.body)) {
        continue;
      }
      const primaryPath = pickPrimaryPath(paths, redirs);
      if (primaryPath) {
        if (primaryPath === '/') {
          hasRootBlock = true;
          rootUpstream = rootUpstream || upstream || (b.body.includes('file_server') ? 'static' : '');
        } else {
          routes.push({
            domain,
            path: primaryPath,
            matcherName: mName.replace(/^@/, ''),
            upstream: upstream || '',
          });
        }
      }
      continue;
    }

    // bare `handle { ... }`
    if (b.header === 'handle') {
      if (upstream) {
        hasRootBlock = true;
        rootUpstream = rootUpstream || upstream;
      }
    }
  }

  // If this site has a real root UI (not just 404 fallback), include root route
  if (hasRootBlock && (rootUpstream || routes.length === 0)) {
    // Only include root static portal if it's a real site (e.g. gateway/codex root or standalone app)
    const isStandaloneApp = routes.length === 0;
    if (isStandaloneApp) {
      routes.unshift({
        domain,
        path: '/',
        matcherName: domain.split('.')[0],
        upstream: rootUpstream || '',
      });
    }
  }

  return routes;
}

function shouldSkipMatcher(matcherName, paths, body) {
  const lower = matcherName.toLowerCase();
  // Skip scanners, static asset passthroughs, legacy redirects, pure API splits
  if (/scanner|static|legacy|nav|login|api$|model_api|workbuddy_api|gate$|root$/.test(lower)) {
    return true;
  }
  if (/respond\s+["']?Not Found/i.test(body) || /respond\s+404/.test(body)) {
    return true;
  }
  if (paths.length === 0) return true;
  if (paths.every((p) => p.startsWith('/assets') || p.startsWith('/v1') || p.startsWith('/.env'))) {
    return true;
  }
  return false;
}

function pickPrimaryPath(paths, redirs) {
  const cleaned = paths
    .map((p) => p.replace(/\/\*$/, ''))
    .filter((p) => p && !p.includes('.'));
  if (cleaned.length === 0) return null;
  // Prefer shortest clean prefix
  cleaned.sort((a, b) => a.length - b.length);
  const best = cleaned[0] || '/';
  if (best !== '/' && redirs.has(best)) {
    return `${best}/`;
  }
  return best;
}

const KNOWN_METADATA = {
  'codex.lvyrix.com|/ca': {
    name: 'Codex Omni (CA 本机)',
    icon: '⚡',
    groupSlug: 'ai-gateways',
    description: 'Codex Omni 本机实例 (/ca)',
    tags: ['codex', 'ai', 'ca'],
    serverHint: 'local',
  },
  'codex.lvyrix.com|/us': {
    name: 'Codex Omni (US 节点)',
    icon: '🌐',
    groupSlug: 'ai-gateways',
    description: 'Codex Omni 转发至美国节点 (/us)',
    tags: ['codex', 'ai', 'us'],
    serverHint: 'remote-us',
  },
  'gateway.lvyrix.com|/cpa': {
    name: 'Oh My CPA 控制台',
    icon: '🧠',
    groupSlug: 'ai-gateways',
    description: 'CPA 模型代理与管理面板',
    tags: ['cpa', 'api', 'gateway'],
    serverHint: 'local',
  },
  'gateway.lvyrix.com|/workbuddy': {
    name: 'WorkBuddy Panel',
    icon: '🤖',
    groupSlug: 'ai-gateways',
    description: 'WorkBuddy2API 管理与网关服务',
    tags: ['workbuddy', 'api', 'gateway'],
    serverHint: 'local',
  },
  'gateway.lvyrix.com|/grok': {
    name: 'Grok2API',
    icon: '🚀',
    groupSlug: 'ai-gateways',
    description: 'Grok 接口代理与控制台',
    tags: ['grok', 'api', 'gateway'],
    serverHint: 'local',
  },
  'harness.lvyrix.com|/': {
    name: 'DeepSeek Harness',
    icon: '🔬',
    groupSlug: 'ai-gateways',
    description: 'DeepSeek Harness Web UI',
    tags: ['deepseek', 'harness', 'ai'],
    serverHint: 'local',
  },
  'magpieca.lvyrix.com|/': {
    name: 'Magpie CA',
    icon: '🐦',
    groupSlug: 'ai-gateways',
    description: 'Magpie 网关与用量面板 (CA)',
    tags: ['magpie', 'api', 'ca'],
    serverHint: 'local',
  },
  'harbor.lvyrix.com|/': {
    name: 'KeyHarbor 密钥管理',
    icon: '🔐',
    groupSlug: 'ops-tools',
    description: '私有凭据与密钥仓库',
    tags: ['security', 'vault', 'keys'],
    serverHint: 'local',
  },
  'xy.lvyrix.com|/': {
    name: '闲鱼超级管家',
    icon: '🐟',
    groupSlug: 'apps',
    description: 'Xianyu Super Butler 服务面板',
    tags: ['xianyu', 'automation'],
    serverHint: 'local',
  },
  'studio.lvyrix.com|/guacamole/': {
    name: 'Guacamole 远程桌面',
    icon: '🖥️',
    groupSlug: 'ops-tools',
    description: 'Web 远程桌面 / SSH 网关',
    tags: ['rdp', 'ssh', 'remote'],
    serverHint: 'local',
  },
  'studio.lvyrix.com|/agy-proxy/': {
    name: 'AGY Proxy Manager',
    icon: '🛰️',
    groupSlug: 'ops-tools',
    description: 'AGY 代理节点与配额管理',
    tags: ['agy', 'proxy'],
    serverHint: 'local',
  },
  'studio.lvyrix.com|/r2/': {
    name: 'R2Drop 文件传输',
    icon: '📦',
    groupSlug: 'apps',
    description: 'Cloudflare R2 文件上传与分享',
    tags: ['r2', 'storage', 'files'],
    serverHint: 'local',
  },
  'studio.lvyrix.com|/outlook': {
    name: 'Outlook Mail Reader',
    icon: '📬',
    groupSlug: 'apps',
    description: '轻量 Outlook 邮件查看器',
    tags: ['mail', 'outlook'],
    serverHint: 'local',
  },
  'studio.lvyrix.com|/nodriver/': {
    name: 'Grok Nodriver',
    icon: '🧭',
    groupSlug: 'ops-tools',
    description: 'Grok Go Nodriver 自动化控制台',
    tags: ['grok', 'nodriver', 'automation'],
    serverHint: 'local',
  },
};

function prettifyName(domain, routePath, matcherName) {
  if (routePath && routePath !== '/') {
    const seg = routePath.replace(/^\/|\/$/g, '');
    return seg
      .split(/[-_/]+/)
      .filter(Boolean)
      .map((s) => s.charAt(0).toUpperCase() + s.slice(1))
      .join(' ');
  }
  const sub = domain.split('.')[0] || matcherName || domain;
  return sub.charAt(0).toUpperCase() + sub.slice(1);
}

/**
 * Scan Caddyfile and return normalized service entries.
 */
function scanCaddyRoutes(caddyfilePath, options = {}) {
  const selfDomain = (options.selfDomain || 'hub.lvyrix.com').toLowerCase();
  if (!caddyfilePath || !fs.existsSync(caddyfilePath)) {
    return { ok: false, error: `Caddyfile not found: ${caddyfilePath}`, routes: [] };
  }

  try {
    const expanded = loadCaddyfileExpanded(caddyfilePath);
    const { snippets, sites } = parseTopLevelBlocks(expanded);
    const discovered = [];
    const seenKeys = new Set();

    for (const site of sites) {
      const hosts = site.header
        .split(/[,\s]+/)
        .map((h) => h.trim())
        .filter(Boolean);

      for (const rawHost of hosts) {
        // Skip local loopback, IP-only, or port-only blocks
        if (/^(https?:\/\/)?(127\.0\.0\.1|localhost|:\d+)/i.test(rawHost)) {
          continue;
        }
        const domain = rawHost.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
        if (!domain || domain.toLowerCase() === selfDomain) {
          continue;
        }

        const fullBody = expandSnippets(site.body, snippets);
        const siteRoutes = parseSiteRoutes(domain, fullBody);

        for (const r of siteRoutes) {
          const normPath = r.path || '/';
          const key = `${domain.toLowerCase()}|${normPath}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);

          const known = KNOWN_METADATA[key] || KNOWN_METADATA[`${domain.toLowerCase()}|${normPath.replace(/\/$/, '')}`];
          const url = normPath === '/' ? `https://${domain}` : `https://${domain}${normPath}`;

          discovered.push({
            caddy_key: key,
            caddy_domain: domain,
            caddy_path: normPath,
            url,
            upstream: r.upstream || '',
            name: known ? known.name : prettifyName(domain, normPath, r.matcherName),
            icon: known ? known.icon : '🔗',
            group_slug: known ? known.groupSlug : 'caddy-local',
            description: known ? known.description : `Caddy 路由 ${domain}${normPath === '/' ? '' : normPath}`,
            tags: known ? known.tags : [domain.split('.')[0]],
            server_hint: known ? known.serverHint : 'local',
          });
        }
      }
    }

    return { ok: true, caddyfilePath, routes: discovered };
  } catch (err) {
    return { ok: false, error: err.message, routes: [] };
  }
}

module.exports = {
  scanCaddyRoutes,
};
