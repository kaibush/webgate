(() => {
  'use strict';

  const state = {
    authenticated: false,
    account: { username: 'admin' },
    settings: { site_title: 'Webgate', site_subtitle: '', caddyfile_path: '' },
    stats: {},
    groups: [],
    servers: [],
    services: [],
    filters: {
      search: '',
      groupId: 'all', // 'all' | 'pinned' | number
      serverId: 'all', // 'all' | number
    },
    viewMode: localStorage.getItem('sh_view') || 'grid',
    showUpstream: localStorage.getItem('sh_show_upstream') !== '0',
    theme: localStorage.getItem('sh_theme') || 'dark',
    caddyScanItems: [],
  };

  const EMOJI_PRESETS = ['⚡', '🚀', '🌐', '🧠', '🤖', '🔐', '🖥️', '📦', '📬', '🛰️', '🔧', '📊', '🐟', '🔗'];
  const COLOR_PRESETS = ['#6366f1', '#0ea5e9', '#10b981', '#f59e0b', '#ec4899', '#8b5cf6', '#ef4444', '#14b8a6'];

  // ==================== Helpers ====================

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg, type = 'success') {
    const container = $('toast-container');
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.2s';
      setTimeout(() => el.remove(), 220);
    }, 3000);
  }

  async function api(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      showAuthView();
      throw new Error('登录已失效，请重新登录');
    }
    if (!res.ok) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  function applyTheme(theme) {
    state.theme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('sh_theme', theme);
  }

  function openModal(id) {
    $(id).classList.remove('hidden');
  }

  function closeModal(id) {
    $(id).classList.add('hidden');
  }

  function formatRouteDisplay(svc) {
    try {
      const u = new URL(svc.url);
      const pathPart = u.pathname && u.pathname !== '/' ? u.pathname : '';
      const hostHtml = escapeHtml(u.host);
      const pathHtml = pathPart ? `<span class="route-path-hl">${escapeHtml(pathPart)}</span>` : '';
      return `${hostHtml}${pathHtml}`;
    } catch (_) {
      return escapeHtml(svc.url);
    }
  }

  function getGroupMap() {
    return new Map(state.groups.map((g) => [g.id, g]));
  }

  function getServerMap() {
    return new Map(state.servers.map((s) => [s.id, s]));
  }

  // ==================== Auth Flow ====================

  function showAuthView() {
    state.authenticated = false;
    $('app-view').classList.add('hidden');
    $('auth-view').classList.remove('hidden');
    document.title = 'Webgate';
    setTimeout(() => $('login-username')?.focus(), 50);
  }

  function showAppView() {
    state.authenticated = true;
    $('auth-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
  }

  async function checkAuthAndBoot() {
    applyTheme(state.theme);
    try {
      const status = await api('/api/auth/status');
      if (!status.authenticated) {
        showAuthView();
        return;
      }
      await loadBootstrap();
      showAppView();
    } catch (err) {
      showAuthView();
    }
  }

  async function loadBootstrap() {
    const data = await api('/api/bootstrap');
    state.account = data.account || { username: 'admin' };
    state.settings = data.settings;
    state.stats = data.stats;
    state.groups = data.groups;
    state.servers = data.servers;
    state.services = data.services;
    renderAll();
  }

  // ==================== Filtering & Rendering ====================

  function getFilteredServices() {
    const q = state.filters.search.trim().toLowerCase();
    const groupMap = getGroupMap();
    const serverMap = getServerMap();

    return state.services.filter((svc) => {
      if (state.filters.groupId === 'pinned' && !svc.is_pinned) return false;
      if (typeof state.filters.groupId === 'number' && svc.group_id !== state.filters.groupId) {
        return false;
      }
      if (typeof state.filters.serverId === 'number' && svc.server_id !== state.filters.serverId) {
        return false;
      }
      if (!q) return true;

      const grp = groupMap.get(svc.group_id);
      const srv = serverMap.get(svc.server_id);
      const haystack = [
        svc.name,
        svc.url,
        svc.caddy_domain,
        svc.caddy_path,
        svc.upstream,
        svc.description,
        svc.notes,
        (svc.tags || []).join(' '),
        grp?.name || '',
        srv?.name || '',
        srv?.host || '',
        srv?.location || '',
      ]
        .join(' ')
        .toLowerCase();

      return haystack.includes(q);
    });
  }

  function renderAll() {
    document.title = state.settings.site_title || 'Webgate';
    $('site-title').textContent = state.settings.site_title || 'Webgate';
    $('site-subtitle').textContent = state.settings.site_subtitle || '';
    $('stats-badge').textContent = `${state.services.length} 服务 · ${state.servers.length} 节点`;
    $('toggle-upstream').checked = state.showUpstream;
    $('view-grid').classList.toggle('active', state.viewMode === 'grid');
    $('view-table').classList.toggle('active', state.viewMode === 'table');

    renderFilters();
    renderServices();
  }

  function renderFilters() {
    const groupCounts = new Map();
    const serverCounts = new Map();
    let pinnedCount = 0;

    for (const s of state.services) {
      if (s.is_pinned) pinnedCount++;
      if (s.group_id) groupCounts.set(s.group_id, (groupCounts.get(s.group_id) || 0) + 1);
      if (s.server_id) serverCounts.set(s.server_id, (serverCounts.get(s.server_id) || 0) + 1);
    }

    const groupHtml = [
      `<button class="chip ${state.filters.groupId === 'all' ? 'active' : ''}" data-filter-group="all">全部 <span class="chip-count">${state.services.length}</span></button>`,
      pinnedCount > 0
        ? `<button class="chip ${state.filters.groupId === 'pinned' ? 'active' : ''}" data-filter-group="pinned">★ 置顶 <span class="chip-count">${pinnedCount}</span></button>`
        : '',
      ...state.groups.map(
        (g) => `
        <button class="chip ${state.filters.groupId === g.id ? 'active' : ''}" data-filter-group="${g.id}">
          <span>${escapeHtml(g.icon)}</span>
          <span>${escapeHtml(g.name)}</span>
          <span class="chip-count">${groupCounts.get(g.id) || 0}</span>
        </button>`
      ),
    ].join('');
    $('group-filters').innerHTML = groupHtml;

    const serverHtml = [
      `<button class="chip ${state.filters.serverId === 'all' ? 'active' : ''}" data-filter-server="all">全部节点</button>`,
      ...state.servers.map(
        (s) => `
        <button class="chip ${state.filters.serverId === s.id ? 'active' : ''}" data-filter-server="${s.id}">
          <span class="chip-dot" style="background:${escapeHtml(s.color || '#10b981')}"></span>
          <span>${escapeHtml(s.name)}</span>
          <span class="chip-count">${serverCounts.get(s.id) || 0}</span>
        </button>`
      ),
    ].join('');
    $('server-filters').innerHTML = serverHtml;
  }

  function renderStatusButton(svc) {
    const statusClass =
      svc.last_status === 'up' ? 'dot-up' : svc.last_status === 'down' ? 'dot-down' : 'dot-unknown';
    const label =
      svc.last_status === 'up'
        ? `${svc.last_latency_ms ?? 0}ms`
        : svc.last_status === 'down'
          ? '离线'
          : '';
    const title =
      svc.last_status === 'up'
        ? `在线 (${svc.last_status_code ? `HTTP ${svc.last_status_code}, ` : ''}${svc.last_latency_ms}ms) — 点击重新探测`
        : svc.last_status === 'down'
          ? '探测不可达 — 点击重试'
          : '点击探测服务在线状态';

    return `
      <button class="status-dot" data-action="check" data-id="${svc.id}" title="${escapeHtml(title)}">
        <span class="dot ${statusClass}"></span>
        ${label ? `<span>${escapeHtml(label)}</span>` : ''}
      </button>`;
  }

  function renderServiceCard(svc, groupMap, serverMap) {
    const grp = groupMap.get(svc.group_id);
    const srv = serverMap.get(svc.server_id);
    const targetAttr = svc.open_in_new_tab ? 'target="_blank" rel="noopener noreferrer"' : '';
    const accent = svc.accent_color || grp?.color || '#6366f1';

    return `
      <article class="service-card" style="--accent:${escapeHtml(accent)}">
        <div class="card-top">
          <a class="card-title-group" href="${escapeHtml(svc.url)}" ${targetAttr}>
            <div class="card-icon">${escapeHtml(svc.icon || '🔗')}</div>
            <div class="card-heading">
              <div class="card-name-row">
                <span class="card-name" title="${escapeHtml(svc.name)}">${escapeHtml(svc.name)}</span>
              </div>
              ${renderStatusButton(svc)}
            </div>
          </a>
          <div class="card-actions">
            <button class="card-action-btn ${svc.is_pinned ? 'pinned' : ''}" data-action="pin" data-id="${svc.id}" title="${svc.is_pinned ? '取消置顶' : '置顶收藏'}">${svc.is_pinned ? '★' : '☆'}</button>
            <button class="card-action-btn" data-action="copy" data-url="${escapeHtml(svc.url)}" title="复制访问地址">⧉</button>
            <button class="card-action-btn" data-action="edit" data-id="${svc.id}" title="编辑服务">✎</button>
            <button class="card-action-btn danger" data-action="delete" data-id="${svc.id}" title="删除服务">✕</button>
          </div>
        </div>

        <div class="card-route-bar">
          <a class="route-pill" href="${escapeHtml(svc.url)}" ${targetAttr} title="${escapeHtml(svc.url)}">
            ${formatRouteDisplay(svc)}
          </a>
          ${state.showUpstream && svc.upstream ? `<span class="upstream-pill" title="本地/上游 Upstream">${escapeHtml(svc.upstream)}</span>` : ''}
        </div>

        ${svc.description ? `<p class="card-desc" title="${escapeHtml(svc.description)}">${escapeHtml(svc.description)}</p>` : ''}
        ${svc.notes ? `<div class="card-notes" title="${escapeHtml(svc.notes)}">${escapeHtml(svc.notes)}</div>` : ''}

        <div class="card-footer">
          <div class="card-meta-badges">
            ${
              srv
                ? `<span class="meta-badge"><span class="chip-dot" style="background:${escapeHtml(srv.color || '#10b981')}"></span>${escapeHtml(srv.name)}</span>`
                : ''
            }
            <span class="source-badge ${svc.source === 'caddy' ? 'source-caddy' : 'source-manual'}">
              ${svc.source === 'caddy' ? 'Caddy' : '手动'}
            </span>
          </div>
          <a class="open-link" href="${escapeHtml(svc.url)}" ${targetAttr}>打开 ↗</a>
        </div>
      </article>
    `;
  }

  function renderTableView(services, groupMap, serverMap) {
    const rows = services
      .map((svc) => {
        const grp = groupMap.get(svc.group_id);
        const srv = serverMap.get(svc.server_id);
        const targetAttr = svc.open_in_new_tab ? 'target="_blank" rel="noopener noreferrer"' : '';
        return `
          <tr>
            <td>${renderStatusButton(svc)}</td>
            <td>
              <div class="table-svc-cell">
                <span class="table-svc-icon">${escapeHtml(svc.icon || '🔗')}</span>
                <div>
                  <a class="table-svc-name" href="${escapeHtml(svc.url)}" ${targetAttr}>${escapeHtml(svc.name)}</a>
                  ${svc.description ? `<div class="table-svc-sub">${escapeHtml(svc.description)}</div>` : ''}
                </div>
              </div>
            </td>
            <td>
              <a class="route-pill" href="${escapeHtml(svc.url)}" ${targetAttr}>${formatRouteDisplay(svc)}</a>
            </td>
            <td>
              ${
                srv
                  ? `<span class="meta-badge"><span class="chip-dot" style="background:${escapeHtml(srv.color || '#10b981')}"></span>${escapeHtml(srv.name)}</span>`
                  : '<span class="muted">-</span>'
              }
            </td>
            <td>${grp ? `${escapeHtml(grp.icon)} ${escapeHtml(grp.name)}` : '-'}</td>
            <td class="mono">${svc.upstream ? `<span class="upstream-pill">${escapeHtml(svc.upstream)}</span>` : '-'}</td>
            <td>
              <div class="table-actions">
                <button class="card-action-btn ${svc.is_pinned ? 'pinned' : ''}" data-action="pin" data-id="${svc.id}" title="置顶">${svc.is_pinned ? '★' : '☆'}</button>
                <button class="card-action-btn" data-action="copy" data-url="${escapeHtml(svc.url)}" title="复制链接">⧉</button>
                <button class="card-action-btn" data-action="edit" data-id="${svc.id}" title="编辑">✎</button>
                <button class="card-action-btn danger" data-action="delete" data-id="${svc.id}" title="删除">✕</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    return `
      <div class="table-card">
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th style="width:82px">状态</th>
                <th>服务名称</th>
                <th>域名与子路径</th>
                <th>服务器节点</th>
                <th>分组</th>
                <th>Upstream</th>
                <th style="width:130px">操作</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderServices() {
    const filtered = getFilteredServices();
    const groupMap = getGroupMap();
    const serverMap = getServerMap();
    const pinnedSection = $('pinned-section');
    const container = $('services-container');
    const emptyState = $('empty-state');

    if (filtered.length === 0) {
      pinnedSection.classList.add('hidden');
      container.innerHTML = '';
      emptyState.classList.remove('hidden');
      return;
    }

    emptyState.classList.add('hidden');

    if (state.viewMode === 'table') {
      pinnedSection.classList.add('hidden');
      container.innerHTML = renderTableView(filtered, groupMap, serverMap);
      return;
    }

    // Grid View: show Pinned block only when viewing all without search
    const showPinnedSeparately =
      !state.filters.search.trim() &&
      state.filters.groupId === 'all' &&
      state.filters.serverId === 'all';

    if (showPinnedSeparately) {
      const pinned = filtered.filter((s) => s.is_pinned);
      if (pinned.length > 0) {
        pinnedSection.classList.remove('hidden');
        $('pinned-count').textContent = `${pinned.length}`;
        $('pinned-grid').innerHTML = pinned.map((s) => renderServiceCard(s, groupMap, serverMap)).join('');
      } else {
        pinnedSection.classList.add('hidden');
      }
    } else {
      pinnedSection.classList.add('hidden');
    }

    // Group cards by Group
    const buckets = new Map();
    const ungrouped = [];
    for (const svc of filtered) {
      if (svc.group_id && groupMap.has(svc.group_id)) {
        if (!buckets.has(svc.group_id)) buckets.set(svc.group_id, []);
        buckets.get(svc.group_id).push(svc);
      } else {
        ungrouped.push(svc);
      }
    }

    const sectionsHtml = [];
    for (const g of state.groups) {
      const list = buckets.get(g.id);
      if (!list || list.length === 0) continue;
      sectionsHtml.push(`
        <div class="section-block">
          <div class="section-head">
            <h2><span>${escapeHtml(g.icon)}</span> ${escapeHtml(g.name)}</h2>
            <span class="section-count">${list.length}</span>
          </div>
          <div class="cards-grid">
            ${list.map((s) => renderServiceCard(s, groupMap, serverMap)).join('')}
          </div>
        </div>
      `);
    }

    if (ungrouped.length > 0) {
      sectionsHtml.push(`
        <div class="section-block">
          <div class="section-head">
            <h2>📂 未分组服务</h2>
            <span class="section-count">${ungrouped.length}</span>
          </div>
          <div class="cards-grid">
            ${ungrouped.map((s) => renderServiceCard(s, groupMap, serverMap)).join('')}
          </div>
        </div>
      `);
    }

    container.innerHTML = sectionsHtml.join('');
  }

  // ==================== Service Add/Edit Modal ====================

  function populateServiceSelects(selectedGroupId = '', selectedServerId = '') {
    $('svc-group').innerHTML = [
      '<option value="">（无分组）</option>',
      ...state.groups.map(
        (g) =>
          `<option value="${g.id}" ${Number(selectedGroupId) === g.id ? 'selected' : ''}>${escapeHtml(g.icon)} ${escapeHtml(g.name)}</option>`
      ),
    ].join('');

    $('svc-server').innerHTML = [
      '<option value="">（未指定节点）</option>',
      ...state.servers.map(
        (s) =>
          `<option value="${s.id}" ${Number(selectedServerId) === s.id ? 'selected' : ''}>${escapeHtml(s.name)}${s.location ? ` (${escapeHtml(s.location)})` : ''}</option>`
      ),
    ].join('');
  }

  function openServiceModal(svc = null) {
    $('service-form-error').classList.add('hidden');
    if (svc) {
      $('modal-service-title').textContent = `编辑服务 · ${svc.name}`;
      $('svc-id').value = svc.id;
      $('svc-name').value = svc.name || '';
      $('svc-url').value = svc.url || '';
      $('svc-upstream').value = svc.upstream || '';
      $('svc-icon').value = svc.icon || '🔗';
      $('svc-color').value = svc.accent_color || '#6366f1';
      $('svc-sort').value = svc.sort_order ?? 100;
      $('svc-desc').value = svc.description || '';
      $('svc-tags').value = (svc.tags || []).join(', ');
      $('svc-notes').value = svc.notes || '';
      $('svc-pinned').checked = Boolean(svc.is_pinned);
      $('svc-newtab').checked = svc.open_in_new_tab !== false;
      populateServiceSelects(svc.group_id || '', svc.server_id || '');
      $('btn-delete-in-modal').classList.remove('hidden');
    } else {
      $('modal-service-title').textContent = '新增服务';
      $('svc-id').value = '';
      $('service-form').reset();
      $('svc-icon').value = '🔗';
      $('svc-color').value = '#6366f1';
      $('svc-sort').value = (state.services.length + 1) * 10;
      $('svc-newtab').checked = true;
      const defaultGroup = typeof state.filters.groupId === 'number' ? state.filters.groupId : (state.groups[0]?.id || '');
      const defaultServer = typeof state.filters.serverId === 'number' ? state.filters.serverId : (state.servers[0]?.id || '');
      populateServiceSelects(defaultGroup, defaultServer);
      $('btn-delete-in-modal').classList.add('hidden');
    }
    openModal('modal-service');
    setTimeout(() => $('svc-name').focus(), 40);
  }

  async function saveServiceForm(e) {
    e.preventDefault();
    const errEl = $('service-form-error');
    errEl.classList.add('hidden');

    const id = $('svc-id').value;
    const payload = {
      name: $('svc-name').value.trim(),
      url: $('svc-url').value.trim(),
      group_id: $('svc-group').value ? Number($('svc-group').value) : null,
      server_id: $('svc-server').value ? Number($('svc-server').value) : null,
      upstream: $('svc-upstream').value.trim(),
      icon: $('svc-icon').value.trim() || '🔗',
      accent_color: $('svc-color').value || '#6366f1',
      sort_order: Number($('svc-sort').value || 100),
      description: $('svc-desc').value.trim(),
      tags: $('svc-tags').value.trim(),
      notes: $('svc-notes').value.trim(),
      is_pinned: $('svc-pinned').checked,
      open_in_new_tab: $('svc-newtab').checked,
    };

    try {
      if (id) {
        await api(`/api/services/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
        toast('服务已更新');
      } else {
        await api('/api/services', { method: 'POST', body: JSON.stringify(payload) });
        toast('服务已添加');
      }
      closeModal('modal-service');
      await loadBootstrap();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  }

  async function deleteServiceById(id) {
    const svc = state.services.find((s) => s.id === Number(id));
    if (!svc) return;
    if (!confirm(`确定删除服务「${svc.name}」吗？`)) return;
    try {
      await api(`/api/services/${svc.id}`, { method: 'DELETE' });
      toast('已删除服务');
      closeModal('modal-service');
      await loadBootstrap();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // ==================== Caddy Sync Modal ====================

  async function openCaddySyncModal() {
    openModal('modal-caddy');
    await scanCaddyRoutesUI();
  }

  async function scanCaddyRoutesUI() {
    const statusEl = $('caddy-sync-status');
    const tbody = $('caddy-routes-tbody');
    const missingBox = $('caddy-missing-box');
    statusEl.textContent = '正在扫描本机 Caddyfile...';
    tbody.innerHTML = '';
    missingBox.classList.add('hidden');

    try {
      const data = await api('/api/caddy/scan');
      $('caddy-path-hint').textContent = data.caddyfile_path;
      state.caddyScanItems = data.items || [];

      const newCount = state.caddyScanItems.filter((i) => i.sync_status === 'new').length;
      const changedCount = state.caddyScanItems.filter((i) => i.sync_status === 'upstream_changed').length;
      statusEl.textContent = `扫描完成：共发现 ${state.caddyScanItems.length} 条 Caddy 路由（新发现 ${newCount} 条，Upstream 变更 ${changedCount} 条）。同步不会覆盖你手动修改过的名称和备注。`;

      tbody.innerHTML = state.caddyScanItems
        .map((item) => {
          const badge =
            item.sync_status === 'new'
              ? '<span class="sync-badge sync-new">新发现</span>'
              : item.sync_status === 'upstream_changed'
                ? '<span class="sync-badge sync-changed">端口变更</span>'
                : '<span class="sync-badge sync-ok">已同步</span>';
          const checked = item.sync_status !== 'synced' ? 'checked' : '';
          return `
            <tr>
              <td><input type="checkbox" class="caddy-row-chk" value="${escapeHtml(item.caddy_key)}" ${checked} /></td>
              <td>${badge}</td>
              <td>${escapeHtml(item.icon)} ${escapeHtml(item.existing_name || item.name)}</td>
              <td class="mono">${escapeHtml(item.url)}</td>
              <td class="mono">${escapeHtml(item.upstream || '-')}</td>
            </tr>
          `;
        })
        .join('');

      const missing = data.missing_in_caddy || [];
      if (missing.length > 0) {
        missingBox.classList.remove('hidden');
        $('caddy-missing-list').innerHTML = missing
          .map(
            (m) => `
            <div class="missing-row">
              <span><strong>${escapeHtml(m.name)}</strong> <span class="mono">(${escapeHtml(m.url)})</span></span>
              <button class="btn btn-danger btn-sm" data-delete-missing="${m.id}">从门户移除</button>
            </div>`
          )
          .join('');
      }
    } catch (err) {
      statusEl.textContent = `扫描失败：${err.message}`;
    }
  }

  async function applyCaddySync() {
    const selected = Array.from(document.querySelectorAll('.caddy-row-chk:checked')).map((el) => el.value);
    if (selected.length === 0) {
      toast('请至少勾选一条需要同步的路由', 'error');
      return;
    }
    try {
      const res = await api('/api/caddy/sync', {
        method: 'POST',
        body: JSON.stringify({ keys: selected, updateUpstreams: true }),
      });
      toast(`同步完成：新增 ${res.added} 条，更新 ${res.updated} 条`);
      await loadBootstrap();
      await scanCaddyRoutesUI();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // ==================== Management Modal (Groups / Servers / Backup / Security) ====================

  function openManageModal(defaultTab = 'tab-groups') {
    switchManageTab(defaultTab);
    renderManageGroups();
    renderManageServers();
    $('set-title').value = state.settings.site_title || '';
    $('set-subtitle').value = state.settings.site_subtitle || '';
    $('set-caddyfile').value = state.settings.caddyfile_path || '';
    $('session-count').textContent = state.stats.active_sessions ?? 1;
    $('sec-failed-24h').textContent = state.stats.failed_logins_24h ?? 0;
    $('sec-active-locks').textContent = state.stats.active_locks ?? 0;
    $('password-form').reset();
    $('cred-username').value = state.account?.username || 'admin';
    $('password-form-error').classList.add('hidden');
    openModal('modal-manage');
  }

  function switchManageTab(tabId) {
    document.querySelectorAll('#modal-manage .tab-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabId);
    });
    document.querySelectorAll('#modal-manage .tab-panel').forEach((panel) => {
      panel.classList.toggle('hidden', panel.id !== tabId);
    });
  }

  function renderManageGroups() {
    const counts = new Map();
    for (const s of state.services) {
      if (s.group_id) counts.set(s.group_id, (counts.get(s.group_id) || 0) + 1);
    }
    $('groups-manage-list').innerHTML = state.groups
      .map(
        (g) => `
        <div class="manage-item">
          <div class="manage-item-info">
            <span class="chip-dot" style="background:${escapeHtml(g.color)}"></span>
            <span style="font-size:18px">${escapeHtml(g.icon)}</span>
            <div>
              <div class="manage-item-title">${escapeHtml(g.name)}</div>
              <div class="manage-item-sub">排序 ${g.sort_order} · ${counts.get(g.id) || 0} 个服务</div>
            </div>
          </div>
          <div class="manage-item-actions">
            <button class="btn btn-secondary btn-sm" data-edit-group="${g.id}">编辑</button>
            <button class="btn btn-danger btn-sm" data-del-group="${g.id}">删除</button>
          </div>
        </div>`
      )
      .join('');
  }

  function resetGroupForm() {
    $('grp-id').value = '';
    $('grp-name').value = '';
    $('grp-icon').value = '📁';
    $('grp-color').value = '#6366f1';
    $('grp-sort').value = (state.groups.length + 1) * 10;
    $('grp-submit-btn').textContent = '添加分组';
    $('grp-cancel-btn').classList.add('hidden');
  }

  function renderManageServers() {
    const counts = new Map();
    for (const s of state.services) {
      if (s.server_id) counts.set(s.server_id, (counts.get(s.server_id) || 0) + 1);
    }
    $('servers-manage-list').innerHTML = state.servers
      .map(
        (s) => `
        <div class="manage-item">
          <div class="manage-item-info">
            <span class="chip-dot" style="background:${escapeHtml(s.color)}"></span>
            <div>
              <div class="manage-item-title">${escapeHtml(s.name)} ${s.location ? `<span class="pill-muted">${escapeHtml(s.location)}</span>` : ''}</div>
              <div class="manage-item-sub">
                ${s.host ? `<span class="mono">${escapeHtml(s.host)}</span> · ` : ''}${counts.get(s.id) || 0} 个服务${s.notes ? ` · ${escapeHtml(s.notes)}` : ''}
              </div>
            </div>
          </div>
          <div class="manage-item-actions">
            <button class="btn btn-secondary btn-sm" data-edit-server="${s.id}">编辑</button>
            <button class="btn btn-danger btn-sm" data-del-server="${s.id}">删除</button>
          </div>
        </div>`
      )
      .join('');
  }

  function resetServerForm() {
    $('srv-id').value = '';
    $('srv-name').value = '';
    $('srv-host').value = '';
    $('srv-location').value = '';
    $('srv-notes').value = '';
    $('srv-color').value = '#10b981';
    $('srv-sort').value = (state.servers.length + 1) * 10;
    $('srv-submit-btn').textContent = '添加服务器';
    $('srv-cancel-btn').classList.add('hidden');
  }

  // ==================== Event Bindings ====================

  function initPresets() {
    $('emoji-presets').innerHTML = EMOJI_PRESETS.map(
      (e) => `<button type="button" class="emoji-pick" data-emoji="${e}">${e}</button>`
    ).join('');
    $('color-presets').innerHTML = COLOR_PRESETS.map(
      (c) => `<button type="button" class="color-swatch" style="background:${c}" data-color="${c}"></button>`
    ).join('');

    $('emoji-presets').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-emoji]');
      if (btn) $('svc-icon').value = btn.dataset.emoji;
    });
    $('color-presets').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-color]');
      if (btn) $('svc-color').value = btn.dataset.color;
    });
  }

  function bindEvents() {
    // Login
    $('toggle-login-pwd').addEventListener('click', () => {
      const input = $('login-password');
      input.type = input.type === 'password' ? 'text' : 'password';
    });

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('login-error');
      const submitBtn = $('login-submit');
      errEl.classList.add('hidden');
      submitBtn.disabled = true;
      try {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('login-username').value.trim(),
            password: $('login-password').value,
          }),
        });
        $('login-password').value = '';
        await loadBootstrap();
        showAppView();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      } finally {
        submitBtn.disabled = false;
      }
    });

    $('btn-logout').addEventListener('click', async () => {
      try {
        await api('/api/auth/logout', { method: 'POST' });
      } catch (_) {
        // ignore
      }
      showAuthView();
      toast('已安全退出登录');
    });

    // Search & Filters
    $('search-input').addEventListener('input', (e) => {
      state.filters.search = e.target.value;
      renderServices();
    });

    $('group-filters').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-filter-group]');
      if (!btn) return;
      const val = btn.dataset.filterGroup;
      state.filters.groupId = val === 'all' || val === 'pinned' ? val : Number(val);
      renderAll();
    });

    $('server-filters').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-filter-server]');
      if (!btn) return;
      const val = btn.dataset.filterServer;
      state.filters.serverId = val === 'all' ? 'all' : Number(val);
      renderAll();
    });

    $('toggle-upstream').addEventListener('change', (e) => {
      state.showUpstream = e.target.checked;
      localStorage.setItem('sh_show_upstream', state.showUpstream ? '1' : '0');
      renderServices();
    });

    $('view-grid').addEventListener('click', () => {
      state.viewMode = 'grid';
      localStorage.setItem('sh_view', 'grid');
      renderAll();
    });

    $('view-table').addEventListener('click', () => {
      state.viewMode = 'table';
      localStorage.setItem('sh_view', 'table');
      renderAll();
    });

    $('btn-theme').addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });

    $('btn-reset-filters').addEventListener('click', () => {
      state.filters = { search: '', groupId: 'all', serverId: 'all' };
      $('search-input').value = '';
      renderAll();
    });

    // Topbar action buttons
    $('btn-add-service').addEventListener('click', () => openServiceModal(null));
    $('btn-empty-add').addEventListener('click', () => openServiceModal(null));
    $('btn-caddy-sync').addEventListener('click', openCaddySyncModal);
    $('btn-manage').addEventListener('click', () => openManageModal('tab-groups'));

    $('btn-check-all').addEventListener('click', async () => {
      const btn = $('btn-check-all');
      btn.disabled = true;
      btn.textContent = '探测中...';
      try {
        const res = await api('/api/services/check-all', { method: 'POST' });
        const upCount = (res.results || []).filter((r) => r.status === 'up').length;
        await loadBootstrap();
        toast(`探测完成：${upCount}/${(res.results || []).length} 个服务在线`);
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = '● 在线探测';
      }
    });

    // Delegated card/table actions
    document.querySelector('.main-content').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      e.preventDefault();
      e.stopPropagation();

      const action = btn.dataset.action;
      const id = Number(btn.dataset.id);

      if (action === 'copy') {
        try {
          await navigator.clipboard.writeText(btn.dataset.url);
          toast('已复制访问地址');
        } catch (_) {
          toast('复制失败，请手动复制', 'error');
        }
      } else if (action === 'edit') {
        const svc = state.services.find((s) => s.id === id);
        if (svc) openServiceModal(svc);
      } else if (action === 'delete') {
        await deleteServiceById(id);
      } else if (action === 'pin') {
        try {
          await api(`/api/services/${id}/pin`, { method: 'PATCH' });
          await loadBootstrap();
        } catch (err) {
          toast(err.message, 'error');
        }
      } else if (action === 'check') {
        try {
          const res = await api(`/api/services/${id}/check`, { method: 'POST' });
          const idx = state.services.findIndex((s) => s.id === id);
          if (idx !== -1) state.services[idx] = res.service;
          renderServices();
          toast(
            res.service.last_status === 'up'
              ? `${res.service.name} 在线 (${res.service.last_latency_ms}ms)`
              : `${res.service.name} 探测不可达`,
            res.service.last_status === 'up' ? 'success' : 'error'
          );
        } catch (err) {
          toast(err.message, 'error');
        }
      }
    });

    // Service Modal
    $('service-form').addEventListener('submit', saveServiceForm);
    $('btn-delete-in-modal').addEventListener('click', () => {
      const id = $('svc-id').value;
      if (id) deleteServiceById(id);
    });

    // Caddy Sync Modal
    $('btn-caddy-rescan').addEventListener('click', scanCaddyRoutesUI);
    $('btn-caddy-apply').addEventListener('click', applyCaddySync);
    $('caddy-select-all').addEventListener('change', (e) => {
      document.querySelectorAll('.caddy-row-chk').forEach((chk) => {
        chk.checked = e.target.checked;
      });
    });
    $('caddy-missing-list').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-delete-missing]');
      if (!btn) return;
      await deleteServiceById(btn.dataset.deleteMissing);
      await scanCaddyRoutesUI();
    });

    // Manage Modal Tabs
    document.querySelectorAll('#modal-manage .tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchManageTab(btn.dataset.tab));
    });

    // Groups CRUD
    $('group-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('grp-id').value;
      const payload = {
        name: $('grp-name').value.trim(),
        icon: $('grp-icon').value.trim() || '📁',
        color: $('grp-color').value || '#6366f1',
        sort_order: Number($('grp-sort').value || 50),
      };
      try {
        if (id) {
          await api(`/api/groups/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
          toast('分组已更新');
        } else {
          await api('/api/groups', { method: 'POST', body: JSON.stringify(payload) });
          toast('分组已添加');
        }
        await loadBootstrap();
        renderManageGroups();
        resetGroupForm();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('grp-cancel-btn').addEventListener('click', resetGroupForm);

    $('groups-manage-list').addEventListener('click', async (e) => {
      const editBtn = e.target.closest('[data-edit-group]');
      if (editBtn) {
        const g = state.groups.find((x) => x.id === Number(editBtn.dataset.editGroup));
        if (!g) return;
        $('grp-id').value = g.id;
        $('grp-name').value = g.name;
        $('grp-icon').value = g.icon;
        $('grp-color').value = g.color;
        $('grp-sort').value = g.sort_order;
        $('grp-submit-btn').textContent = '保存修改';
        $('grp-cancel-btn').classList.remove('hidden');
        return;
      }
      const delBtn = e.target.closest('[data-del-group]');
      if (delBtn) {
        const g = state.groups.find((x) => x.id === Number(delBtn.dataset.delGroup));
        if (!g || !confirm(`确定删除分组「${g.name}」吗？（其下服务将变为未分组，不会被删除）`)) return;
        try {
          await api(`/api/groups/${g.id}`, { method: 'DELETE' });
          toast('分组已删除');
          await loadBootstrap();
          renderManageGroups();
        } catch (err) {
          toast(err.message, 'error');
        }
      }
    });

    // Servers CRUD
    $('server-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('srv-id').value;
      const payload = {
        name: $('srv-name').value.trim(),
        host: $('srv-host').value.trim(),
        location: $('srv-location').value.trim(),
        notes: $('srv-notes').value.trim(),
        color: $('srv-color').value || '#10b981',
        sort_order: Number($('srv-sort').value || 40),
      };
      try {
        if (id) {
          await api(`/api/servers/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
          toast('服务器节点已更新');
        } else {
          await api('/api/servers', { method: 'POST', body: JSON.stringify(payload) });
          toast('服务器节点已添加');
        }
        await loadBootstrap();
        renderManageServers();
        resetServerForm();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('srv-cancel-btn').addEventListener('click', resetServerForm);

    $('servers-manage-list').addEventListener('click', async (e) => {
      const editBtn = e.target.closest('[data-edit-server]');
      if (editBtn) {
        const s = state.servers.find((x) => x.id === Number(editBtn.dataset.editServer));
        if (!s) return;
        $('srv-id').value = s.id;
        $('srv-name').value = s.name;
        $('srv-host').value = s.host || '';
        $('srv-location').value = s.location || '';
        $('srv-notes').value = s.notes || '';
        $('srv-color').value = s.color || '#10b981';
        $('srv-sort').value = s.sort_order;
        $('srv-submit-btn').textContent = '保存修改';
        $('srv-cancel-btn').classList.remove('hidden');
        return;
      }
      const delBtn = e.target.closest('[data-del-server]');
      if (delBtn) {
        const s = state.servers.find((x) => x.id === Number(delBtn.dataset.delServer));
        if (!s || !confirm(`确定删除服务器节点「${s.name}」吗？（关联服务不会被删除）`)) return;
        try {
          await api(`/api/servers/${s.id}`, { method: 'DELETE' });
          toast('服务器节点已删除');
          await loadBootstrap();
          renderManageServers();
        } catch (err) {
          toast(err.message, 'error');
        }
      }
    });

    // Backup Export & Import
    $('btn-export-json').addEventListener('click', () => {
      window.location.href = '/api/backup/export';
    });

    $('btn-import-json').addEventListener('click', async () => {
      const file = $('import-file').files?.[0];
      if (!file) {
        toast('请先选择 JSON 备份文件', 'error');
        return;
      }
      const replace = $('import-replace').checked;
      if (replace && !confirm('确定清空并覆盖现有全部数据吗？此操作不可撤销。')) {
        return;
      }
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        parsed.replace = replace;
        const res = await api('/api/backup/import', {
          method: 'POST',
          body: JSON.stringify(parsed),
        });
        toast(`导入成功，共导入 ${res.imported} 条服务`);
        $('import-file').value = '';
        await loadBootstrap();
        renderManageGroups();
        renderManageServers();
      } catch (err) {
        toast(`导入失败：${err.message}`, 'error');
      }
    });

    // Settings & Password
    $('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({
            site_title: $('set-title').value.trim(),
            site_subtitle: $('set-subtitle').value.trim(),
            caddyfile_path: $('set-caddyfile').value.trim(),
          }),
        });
        await loadBootstrap();
        toast('门户设置已保存');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('password-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('password-form-error');
      errEl.classList.add('hidden');
      const newUsername = $('cred-username').value.trim();
      const currentPassword = $('pwd-current').value;
      const newPassword = $('pwd-new').value;
      const confirmPassword = $('pwd-confirm').value;
      if (newPassword && newPassword !== confirmPassword) {
        errEl.textContent = '两次输入的新密码不一致';
        errEl.classList.remove('hidden');
        return;
      }
      try {
        await api('/api/auth/credentials', {
          method: 'POST',
          body: JSON.stringify({ newUsername, currentPassword, newPassword }),
        });
        $('password-form').reset();
        await loadBootstrap();
        $('cred-username').value = state.account?.username || newUsername;
        $('session-count').textContent = state.stats.active_sessions ?? 1;
        toast('账号与密码已更新，其他设备会话已下线');
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      }
    });

    $('btn-clear-locks').addEventListener('click', async () => {
      try {
        const res = await api('/api/auth/clear-locks', { method: 'POST' });
        await loadBootstrap();
        $('sec-failed-24h').textContent = state.stats.failed_logins_24h ?? 0;
        $('sec-active-locks').textContent = state.stats.active_locks ?? 0;
        toast(`已清理 ${res.cleared} 条限流锁定记录`);
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btn-revoke-others').addEventListener('click', async () => {
      try {
        const res = await api('/api/auth/revoke-others', { method: 'POST' });
        await loadBootstrap();
        $('session-count').textContent = state.stats.active_sessions ?? 1;
        toast(`已下线 ${res.revoked} 个其他会话`);
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    // Modal closing
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
    });
    document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) backdrop.classList.add('hidden');
      });
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if (!state.authenticated) return;
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-backdrop:not(.hidden)').forEach((m) => m.classList.add('hidden'));
        return;
      }
      const tag = document.activeElement?.tagName;
      const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
      if ((e.key === '/' && !isTyping) || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k')) {
        e.preventDefault();
        $('search-input').focus();
        $('search-input').select();
      }
    });
  }

  initPresets();
  bindEvents();
  checkAuthAndBoot();
})();
