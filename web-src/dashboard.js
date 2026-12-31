'use strict';
// Единый источник UI (этап 3.2): этот же файл используется живым сервером
// (данные подтягиваются из /api/*) и статическим снимком из reports.py
// (данные встроены в window.NCHECK_EMBEDDED).
const EMBEDDED = window.NCHECK_EMBEDDED || null;
const STATIC_MODE = Boolean(EMBEDDED);
const PAGE_SIZES = [25, 50, 100, 250];
// Порог «проблемных» устройств (направление 2, п. 2.2): доступность
// ниже этого процента за окно 30 дней — кандидат на проверку.
const AVAILABILITY_PROBLEM_PCT = 90;

const state = {
  tab: 'devices',
  busy: false,
  devices: { items: [], total: 0, limit: 100, offset: 0, q: '', status: '', sort: '', group: '', problem: false, hasPorts: false },
  scans: { items: [], total: 0, limit: 20, offset: 0 },
  events: { items: [], total: 0, limit: 50, offset: 0, type: '', state: '' },
  agents: { items: [], total: 0, limit: 100, offset: 0, status: '' },
  stats: null,
  audit: { items: [], total: 0, limit: 50, offset: 0, error: '' },
  compare: { result: null, error: '' },
  notifications: { data: null, error: '' },
  freeips: { data: null, error: '' },
  enrichment: { data: null, error: '' },
  reports: { scans: [], error: '' },
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function td(child, className) {
  const cell = el('td', className || '');
  if (typeof child === 'string' || typeof child === 'number') cell.textContent = String(child);
  else if (child) cell.appendChild(child);
  return cell;
}
function lines(primary, secondary, mono) {
  const wrap = document.createDocumentFragment();
  wrap.appendChild(el('div', 'strong' + (mono ? ' mono' : ''), primary || '—'));
  if (secondary) wrap.appendChild(el('div', 'small', secondary));
  return wrap;
}
function formatNumber(value) { return Number(value || 0).toLocaleString('ru-RU'); }
function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return '—';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ', 'ПБ'];
  let size = n, idx = 0;
  while (size >= 1024 && idx < units.length - 1) { size /= 1024; idx++; }
  return size.toFixed(idx >= 3 ? 1 : 0) + ' ' + units[idx];
}
function formatTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function formatDuration(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 60) return n.toFixed(1) + ' с';
  const mins = Math.floor(n / 60), sec = Math.round(n % 60);
  if (mins < 60) return mins + ' мин ' + sec + ' с';
  return Math.floor(mins / 60) + ' ч ' + (mins % 60) + ' мин';
}
function statusInfo(status) {
  switch (status) {
    case 'занят': case 'online': return { text: status === 'online' ? 'Онлайн' : 'В сети', kind: 'ok' };
    case 'конфликт': return { text: 'Конфликт', kind: 'danger' };
    case 'не в сети': return { text: 'Не в сети', kind: 'warn' };
    case 'свободен': return { text: 'Свободен', kind: 'muted' };
    case 'offline': return { text: 'Нет связи', kind: 'danger' };
    case 'pending': return { text: 'Ожидает отчёт', kind: 'warn' };
    default: return { text: status || 'Неизвестно', kind: 'muted' };
  }
}
// Ячейка доступности в списке активов (п. 2.2): % сканов «в сети»
// за окно; без сканов в окне — «—» (честно: данных нет).
function availabilityCell(device) {
  const pct = device.availability_pct;
  if (pct == null) return el('div', 'small', '—');
  const kind = pct >= 90 ? 'ok' : pct >= 70 ? 'warn' : 'danger';
  const node = el('span', 'badge ' + kind, pct.toFixed(1) + '%');
  node.title = 'Онлайн в ' + formatNumber(device.availability_scans || 0) + ' сканах за 30 дней';
  return node;
}
// Ячейка открытых портов в списке активов (ступень 1): до трёх бейджей
// «порт · сервис», остальные — счётчиком; полный список в подсказке.
function portsCell(device) {
  const ports = device.open_ports || [];
  if (!ports.length) return el('div', 'small', '—');
  const wrap = el('div', 'ports-cell');
  wrap.title = ports
    .map((p) => p.port + (p.service ? ' (' + p.service + ')' : ''))
    .join(', ');
  ports.slice(0, 3).forEach((p) => {
    wrap.appendChild(el('span', 'badge info',
      p.port + (p.service ? ' · ' + p.service : '')));
  });
  if (ports.length > 3) {
    wrap.appendChild(el('span', 'small', '+' + (ports.length - 3)));
  }
  return wrap;
}
function badge(status) {
  const info = statusInfo(status);
  return el('span', 'badge ' + info.kind, info.text);
}
const EVENT_TYPES = {
  IP_CONFLICT: { text: 'Конфликт IP', kind: 'danger' },
  DEVICE_NEW: { text: 'Новое устройство', kind: 'info' },
  DEVICE_OFFLINE: { text: 'Ушло из сети', kind: 'warn' },
  DEVICE_ONLINE: { text: 'Вернулось в сеть', kind: 'ok' },
  CERT_EXPIRING: { text: 'Истекает сертификат', kind: 'warn' },
  API_KEY_EXPIRING: { text: 'Истекает API-ключ', kind: 'warn' },
  CHANGE: { text: 'Изменение', kind: 'muted' },
};
function eventBadge(type) {
  const info = EVENT_TYPES[type] || { text: type || '—', kind: 'muted' };
  return el('span', 'badge ' + info.kind, info.text);
}
const EVENT_STATE_INFO = {
  open: { text: 'Открыто', kind: 'warn' },
  ack: { text: 'Принято', kind: 'info' },
  resolved: { text: 'Восстановлено', kind: 'ok' },
};
function eventStateBadge(state) {
  const info = EVENT_STATE_INFO[state] || EVENT_STATE_INFO.open;
  return el('span', 'badge ' + info.kind, info.text);
}
function showError(message) {
  const banner = $('error-banner');
  banner.textContent = 'Ошибка обновления: ' + message;
  banner.classList.remove('hidden');
  $('status-dot').classList.add('error');
  $('updated-at').textContent = 'Нет связи с API';
}
function hideError() {
  $('error-banner').classList.add('hidden');
  $('status-dot').classList.remove('error');
}
// --- Аутентификация: серверная сессия (пункт 4.8) ---------------------------
// Вход по API-ключу (POST /api/login): сервер проверяет ключ RBAC и
// создаёт серверную сессию; браузеру отдаётся только httpOnly-cookie
// ncheck_session (TTL с продлением по активности). API-ключ в браузере
// НЕ хранится: localStorage для ключа больше не используется. Все
// запросы дашборда идут с cookie-сессией. Обратная совместимость:
// сервер по-прежнему принимает заголовок Authorization: Bearer <ключ>
// (API-клиенты/скрипты); UI-путь дашборда — только сессия, fallback
// заголовочного ключа выключен. В статическом снимке API не
// опрашивается, поэтому сессия не нужна.
const FALLBACK_API_KEY = '';
let sessionInfo = null;

function authHeaders() {
  const headers = {};
  if (FALLBACK_API_KEY) headers['Authorization'] = 'Bearer ' + FALLBACK_API_KEY;
  return headers;
}
async function getJSON(url) {
  const headers = Object.assign({ 'Accept': 'application/json' }, authHeaders());
  const response = await fetch(url, { cache: 'no-store', headers });
  if (!response.ok) {
    let detail = 'HTTP ' + response.status;
    try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
    if (response.status === 401 && !STATIC_MODE) {
      showLoginForm();
      detail += '. Войдите по API-ключу — сервер создаст сессию.';
    }
    throw new Error(detail);
  }
  return response.json();
}
async function postJSON(url, body) {
  const headers = Object.assign(
    { 'Accept': 'application/json', 'Content-Type': 'application/json' },
    authHeaders(),
  );
  const response = await fetch(url, {
    method: 'POST', cache: 'no-store', headers, body: JSON.stringify(body || {}),
  });
  if (!response.ok) {
    let detail = 'HTTP ' + response.status;
    try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
    throw new Error(detail);
  }
  return response.json();
}
// --- Состояние сессии: форма входа / индикатор «вошли как» -------------------
function showLoginForm() {
  sessionInfo = null;
  const controls = $('login-controls');
  if (controls) controls.classList.remove('hidden');
  const info = $('session-info');
  if (info) info.classList.add('hidden');
  const logout = $('logout-btn');
  if (logout) logout.classList.add('hidden');
}
function showSession(info) {
  sessionInfo = info || {};
  const controls = $('login-controls');
  if (controls) controls.classList.add('hidden');
  const actor = $('session-actor');
  if (actor) actor.textContent = sessionInfo.label || sessionInfo.role || '—';
  const box = $('session-info');
  if (box) box.classList.remove('hidden');
  const logout = $('logout-btn');
  if (logout) logout.classList.remove('hidden');
}
function hideAuthControls() {
  ['login-controls', 'session-info', 'logout-btn'].forEach((id) => {
    const node = $(id);
    if (node) node.classList.add('hidden');
  });
}
async function checkSession() {
  if (STATIC_MODE) return null;
  try {
    const data = await getJSON('/api/session');
    if (data.auth_required === false) {
      // Открытый режим (server.auth_required = false): вход не нужен.
      hideAuthControls();
      return data;
    }
    if (data.authenticated) showSession(data);
    else showLoginForm();
    return data;
  } catch (_) {
    showLoginForm();
    return null;
  }
}
async function submitLogin() {
  const input = $('login-key-input');
  if (!input) return;
  const key = String(input.value || '').trim();
  if (!key) { input.focus(); return; }
  const button = $('login-btn');
  if (button) button.disabled = true;
  try {
    const data = await postJSON('/api/login', { api_key: key });
    input.value = '';
    showSession(data);
    hideError();
    await loadAll(false);
  } catch (error) {
    const banner = $('error-banner');
    banner.textContent = 'Вход не выполнен: ' + (error.message || String(error));
    banner.classList.remove('hidden');
  } finally {
    if (button) button.disabled = false;
  }
}
async function submitLogout() {
  try { await postJSON('/api/logout', {}); } catch (_) {}
  showLoginForm();
  hideError();
}
// --- Пагинация -------------------------------------------------------------
function renderPager(containerId, tabKey) {
  const page = state[tabKey];
  const container = $(containerId);
  clear(container);
  if (STATIC_MODE) return;
  const from = page.total === 0 ? 0 : page.offset + 1;
  const to = Math.min(page.offset + page.limit, page.total);
  const info = el('span', '', page.total ? (formatNumber(from) + '–' + formatNumber(to) + ' из ' + formatNumber(page.total)) : 'нет записей');
  const prev = el('button', 'btn', '← Назад');
  prev.type = 'button';
  prev.disabled = page.offset <= 0;
  prev.addEventListener('click', () => { page.offset = Math.max(0, page.offset - page.limit); loadTab(tabKey); });
  const next = el('button', 'btn', 'Вперёд →');
  next.type = 'button';
  next.disabled = page.offset + page.limit >= page.total;
  next.addEventListener('click', () => { page.offset += page.limit; loadTab(tabKey); });
  const size = el('select', 'select');
  size.setAttribute('aria-label', 'Записей на страницу');
  PAGE_SIZES.forEach((value) => {
    const option = el('option', '', value);
    option.value = String(value);
    if (value === page.limit) option.selected = true;
    size.appendChild(option);
  });
  size.addEventListener('change', () => {
    page.limit = Number(size.value) || page.limit;
    page.offset = 0;
    loadTab(tabKey);
  });
  container.appendChild(prev);
  container.appendChild(info);
  container.appendChild(next);
  container.appendChild(size);
}

// --- Загрузка данных -------------------------------------------------------
function embeddedDevicesPage() {
  const page = state.devices;
  const all = (EMBEDDED && EMBEDDED.devices && EMBEDDED.devices.items) || [];
  let rows = all.slice();
  if (page.status) rows = rows.filter((d) => d.status === page.status);
  if (page.problem) rows = rows.filter((d) => d.availability_pct != null && d.availability_pct < AVAILABILITY_PROBLEM_PCT);
  if (page.q) {
    const q = page.q.toLowerCase();
    rows = rows.filter((d) => [d.ip, d.mac, d.hostname, d.friendly_name, d.manufacturer, d.device_type, d.model, d.os, d.inventory_number, d.location, d.responsible_person].filter(Boolean).join(' ').toLowerCase().includes(q));
  }
  if (page.sort) {
    const descending = page.sort.startsWith('-');
    const field = descending ? page.sort.slice(1) : page.sort;
    rows.sort((a, b) => String(a[field] || '').localeCompare(String(b[field] || ''), 'ru') * (descending ? -1 : 1));
  }
  return { items: rows, total: rows.length };
}

async function loadTab(tabKey) {
  if (tabKey === 'devices') {
    if (STATIC_MODE) {
      const page = embeddedDevicesPage();
      state.devices.items = page.items;
      state.devices.total = page.total;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.devices.limit));
      params.set('offset', String(state.devices.offset));
      if (state.devices.q) params.set('q', state.devices.q);
      if (state.devices.status) params.set('status', state.devices.status);
      if (state.devices.sort) params.set('sort', state.devices.sort);
      if (state.devices.problem) params.set('availability_below', String(AVAILABILITY_PROBLEM_PCT));
      if (state.devices.hasPorts) params.set('has_ports', '1');
      const data = await getJSON('/api/devices?' + params.toString());
      state.devices.items = data.items || [];
      state.devices.total = data.total || 0;
    }
    renderDevices();
    return;
  }
  if (tabKey === 'scans') {
    const source = STATIC_MODE ? (EMBEDDED.scans || {}) : await getJSON('/api/scans?limit=' + state.scans.limit + '&offset=' + state.scans.offset);
    state.scans.items = source.items || [];
    state.scans.total = source.total || (source.items || []).length;
    renderScans();
    return;
  }
  if (tabKey === 'events') {
    if (STATIC_MODE) {
      const source = EMBEDDED.events || {};
      let rows = (source.items || []).slice();
      if (state.events.type) rows = rows.filter((e) => e.event_type === state.events.type);
      if (state.events.state) rows = rows.filter((e) => (e.ack_state || 'open') === state.events.state);
      state.events.items = rows;
      state.events.total = rows.length;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.events.limit));
      params.set('offset', String(state.events.offset));
      if (state.events.type) params.set('event_type', state.events.type);
      if (state.events.state) params.set('state', state.events.state);
      const data = await getJSON('/api/events?' + params.toString());
      state.events.items = data.items || [];
      state.events.total = data.total || 0;
    }
    renderEvents();
    return;
  }
  if (tabKey === 'stats') {
    state.stats = STATIC_MODE ? (EMBEDDED.stats || null) : await getJSON('/api/stats');
    renderStats(state.stats || {});
    return;
  }
  if (tabKey === 'agents') {
    if (STATIC_MODE) {
      let rows = ((EMBEDDED.agents || {}).items || []).slice();
      if (state.agents.status) rows = rows.filter((a) => a.status === state.agents.status);
      state.agents.items = rows;
      state.agents.total = rows.length;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.agents.limit));
      params.set('offset', String(state.agents.offset));
      if (state.agents.status) params.set('status', state.agents.status);
      const data = await getJSON('/api/agents?' + params.toString());
      state.agents.items = data.items || [];
      state.agents.total = data.total || 0;
    }
    renderAgents();
    return;
  }
  if (tabKey === 'notifications') {
    if (STATIC_MODE) {
      state.notifications.data = null;
      state.notifications.error = '';
    } else {
      try {
        state.notifications.data = await getJSON('/api/notifications');
        state.notifications.error = '';
      } catch (error) {
        state.notifications.data = null;
        state.notifications.error = error.message || String(error);
      }
    }
    renderNotifications();
    return;
  }
  if (tabKey === 'reports') {
    if (STATIC_MODE) {
      state.reports.scans = [];
      state.reports.error = '';
    } else {
      try {
        const data = await getJSON('/api/scans?limit=50');
        state.reports.scans = data.items || [];
        state.reports.error = '';
      } catch (error) {
        state.reports.scans = [];
        state.reports.error = error.message || String(error);
      }
    }
    renderReports();
    return;
  }
  if (tabKey === 'freeips') {
    if (STATIC_MODE) {
      state.freeips.data = null;
      state.freeips.error = 'Статический снимок не содержит отчёта о свободных IP — выполните ncheck free-ips или откройте живой дашборд.';
    } else {
      try {
        state.freeips.data = await getJSON('/api/free-ips');
        state.freeips.error = '';
      } catch (error) {
        state.freeips.data = null;
        state.freeips.error = error.message || String(error);
      }
    }
    renderFreeIps();
    return;
  }
  if (tabKey === 'enrichment') {
    if (STATIC_MODE) {
      state.enrichment.data = null;
      state.enrichment.error = 'Отчёт о обогащении доступен в живом режиме дашборда (API сервера).';
    } else {
      try {
        state.enrichment.data = await getJSON('/api/enrichment-gaps');
        state.enrichment.error = '';
      } catch (error) {
        state.enrichment.data = null;
        state.enrichment.error = error.message || String(error);
      }
    }
    renderEnrichment();
    return;
  }
  if (tabKey === 'audit') {
    if (STATIC_MODE) {
      state.audit.items = [];
      state.audit.total = 0;
      state.audit.error = '';
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.audit.limit));
      params.set('offset', String(state.audit.offset));
      try {
        const data = await getJSON('/api/audit?' + params.toString());
        state.audit.items = data.items || [];
        state.audit.total = data.total || 0;
        state.audit.error = '';
      } catch (error) {
        state.audit.items = [];
        state.audit.total = 0;
        state.audit.error = error.message || String(error);
      }
    }
    renderAudit();
  }
}

async function loadOverview() {
  if (STATIC_MODE) {
    if (EMBEDDED.overview) renderOverview(EMBEDDED.overview);
    if (EMBEDDED.version) $('app-version').textContent = 'v' + EMBEDDED.version;
    renderHealthStats(null);
    return;
  }
  renderOverview(await getJSON('/api/overview'));
}

async function loadAll(silent) {
  if (state.busy) return;
  state.busy = true;
  $('refresh-btn').disabled = true;
  if (!silent) $('updated-at').textContent = 'Обновление…';
  try {
    if (STATIC_MODE) {
      await loadOverview();
      for (const tabKey of ['devices', 'scans', 'events', 'agents', 'freeips', 'enrichment']) await loadTab(tabKey);
      updateTabCounts();
      hideError();
      $('updated-at').textContent = 'Статический снимок · ' + formatTime((EMBEDDED || {}).time);
      return;
    }
    const [overview, health] = await Promise.all([getJSON('/api/overview'), getJSON('/api/health')]);
    renderOverview(overview);
    $('app-version').textContent = health.version ? 'v' + health.version : '';
    try {
      renderHealthStats(await getJSON('/api/health-stats'));
    } catch (statsError) {
      // Виджет опционален: старый сервер без /api/health-stats не должен
      // ронять обновление дашборда.
      renderHealthStats(null);
    }
    await loadTab(state.tab);
    updateTabCounts();
    hideError();
    $('updated-at').textContent = 'Обновлено ' + new Date().toLocaleTimeString('ru-RU');
  } catch (error) {
    showError(error.message || String(error));
  } finally {
    state.busy = false;
    $('refresh-btn').disabled = false;
  }
}

function updateTabCounts() {
  $('tab-count-devices').textContent = '(' + formatNumber(state.devices.total) + ')';
  $('tab-count-scans').textContent = '(' + formatNumber(state.scans.total) + ')';
  $('tab-count-events').textContent = '(' + formatNumber(state.events.total) + ')';
  $('tab-count-agents').textContent = '(' + formatNumber(state.agents.total) + ')';
}

// --- Рендер вкладок --------------------------------------------------------
function pluralKeys(n) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return 'ключ';
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return 'ключа';
  return 'ключей';
}

function renderApiKeysBanner(overview) {
  const banner = $('api-keys-banner');
  if (!banner) return;
  const apiKeys = overview.api_keys || {};
  const count = Number(apiKeys.expiring_soon) || 0;
  if (count > 0) {
    const warnDays = Number(apiKeys.warn_days) || 7;
    banner.textContent = count + ' ' + pluralKeys(count) + ' истека' + (count === 1 ? 'ет' : 'ют') + ' в ближайшие ' + warnDays + ' дней. Перевыпустите ключ: ncheck-server key create.';
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

function formatUptime(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days) return days + 'д ' + hours + 'ч';
  if (hours) return hours + 'ч ' + minutes + 'м';
  if (minutes) return minutes + 'м ' + secs + 'с';
  return secs + 'с';
}

// Виджет «Здоровье сервера» (пункт 3.2): аптайм процесса, число сканов и
// доставок уведомлений из /api/health-stats (метрики Prometheus, публичный
// /metrics — для скрейпинга; дашборду удобнее JSON). Статический снимок
// и старый сервер метрик не имеют — виджет показывает «нет данных».
function renderHealthStats(stats) {
  const value = $('kpi-health');
  const sub = $('kpi-health-sub');
  if (!value || !sub) return;
  if (!stats) {
    value.textContent = '—';
    sub.textContent = 'нет данных';
    return;
  }
  value.textContent = formatUptime(stats.uptime_seconds);
  const scans = stats.scans || {};
  const notes = stats.notifications || {};
  sub.textContent =
    'Сканов: ' + formatNumber(scans.total || 0) +
    ' (ошибок ' + formatNumber(scans.error || 0) + ')' +
    ' · уведомлений: ' + formatNumber(notes.total || 0) +
    ' (ошибок ' + formatNumber(notes.error || 0) + ')' +
    (stats.devices_total == null
      ? ''
      : ' · устройств: ' + formatNumber(stats.devices_total));
}

function renderOverview(overview) {
  $('kpi-devices').textContent = formatNumber(overview.devices.total);
  $('kpi-devices-sub').textContent = 'В сети: ' + formatNumber(overview.devices.online) + ' · не в сети: ' + formatNumber(overview.devices.offline);
  $('kpi-online').textContent = formatNumber(overview.devices.online);
  $('kpi-agents').textContent = formatNumber(overview.agents.online) + ' / ' + formatNumber(overview.agents.total);
  $('kpi-agents-sub').textContent = 'Онлайн: ' + formatNumber(overview.agents.online) + ' · нет связи: ' + formatNumber(overview.agents.offline) + ' · ожидают: ' + formatNumber(overview.agents.pending);
  $('kpi-conflicts').textContent = formatNumber(overview.devices.conflict);
  const last = overview.scans.last;
  $('kpi-last-scan').textContent = last ? formatTime(last.finished_at || last.started_at) : 'Ещё не было';
  $('kpi-last-scan-sub').textContent = last ? ('Всего запусков: ' + formatNumber(overview.scans.total) + ' · онлайн: ' + formatNumber(last.online_count)) : 'Запустите скан или включите auto_scan';
  renderApiKeysBanner(overview);
}

function renderDevices() {
  const body = $('devices-body');
  clear(body);
  $('devices-count').textContent = formatNumber(state.devices.total);
  renderPager('devices-pager', 'devices');
  const rows = state.devices.items;
  if (!rows.length) {
    const tr = el('tr'); const cell = td(state.devices.total ? 'Ничего не найдено по запросу' : 'В базе пока нет устройств. Запустите сетевое сканирование или зарегистрируйте агента.', 'empty'); cell.colSpan = 12; tr.appendChild(cell); body.appendChild(tr); return;
  }
  let lastGroup = null;
  rows.forEach((device) => {
    if (state.devices.group) {
      const group = deviceGroupLabel(device, state.devices.group);
      if (group !== lastGroup) {
        lastGroup = group;
        const groupRow = el('tr', 'group-row');
        const groupCell = td(group, '');
        groupCell.colSpan = 12;
        groupRow.appendChild(groupCell);
        body.appendChild(groupRow);
      }
    }
    const tr = el('tr', 'row-clickable');
    tr.title = 'Открыть карточку устройства';
    tr.addEventListener('click', () => openDeviceDialog(device));
    tr.appendChild(td(el('div', 'strong mono', device.ip || '—')));
    tr.appendChild(td(badge(device.status)));
    tr.appendChild(td(lines(device.friendly_name || device.hostname || '—', device.hostname && device.friendly_name ? device.hostname : '', false)));
    tr.appendChild(td(el('div', '', device.device_type || '—')));
    const vendor = device.manufacturer || '—';
    tr.appendChild(td(lines(vendor, device.model || '', false)));
    tr.appendChild(td(el('div', '', device.os || '—')));
    tr.appendChild(td(portsCell(device)));
    tr.appendChild(td(el('div', 'mono', device.mac || '—')));
    tr.appendChild(td(el('div', '', formatTime(device.last_seen))));
    tr.appendChild(td(availabilityCell(device)));
    const assetBits = [device.inventory_number, device.location, device.responsible_person].filter(Boolean);
    tr.appendChild(td(el('div', assetBits.length ? '' : 'small', assetBits.length ? assetBits.join(' · ') : 'Не заполнен')));
    const actionCell = el('td');
    const detailsButton = el('button', 'btn btn-link', 'Детали');
    detailsButton.type = 'button';
    detailsButton.addEventListener('click', (event) => {
      event.stopPropagation();
      openDeviceDialog(device);
    });
    actionCell.appendChild(detailsButton);
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function renderScans() {
  const body = $('scans-body');
  clear(body);
  $('scans-count').textContent = formatNumber(state.scans.total);
  renderPager('scans-pager', 'scans');
  if (!state.scans.items.length) {
    const tr = el('tr'); const cell = td('Сетевые сканирования ещё не выполнялись.', 'empty'); cell.colSpan = 8; tr.appendChild(cell); body.appendChild(tr); return;
  }
  state.scans.items.forEach((scan) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(scan.finished_at || scan.started_at))));
    tr.appendChild(td(el('div', 'mono', scan.subnet || '—')));
    tr.appendChild(td(el('div', '', scan.mode || '—')));
    tr.appendChild(td(el('div', '', formatNumber(scan.total_hosts))));
    tr.appendChild(td(el('div', '', formatNumber(scan.online_count))));
    tr.appendChild(td(el('div', '', formatNumber(scan.offline_count))));
    const conflicts = el('span', 'badge ' + (scan.conflict_count ? 'danger' : 'muted'), formatNumber(scan.conflict_count));
    tr.appendChild(td(conflicts));
    tr.appendChild(td(el('div', '', formatDuration(scan.duration_sec))));
    body.appendChild(tr);
  });
  populateCompareSelects();
}

// --- Свободные IP (направление 1 плана развития) -------------------------------
const FREEIPS_MAX_ROWS = 200;

// Пробелы обогащения (пункт 2.7): заполненность полей карточки по
// сети и устройства с наименьшей полнотой.
function renderEnrichment() {
  const note = $('enrichment-note');
  const fieldsBox = $('enrichment-fields');
  const worstBody = $('enrichment-worst-body');
  clear(fieldsBox);
  clear(worstBody);
  const data = state.enrichment.data;
  if (state.enrichment.error || !data) {
    note.textContent = state.enrichment.error || 'Отчёт недоступен';
    note.classList.remove('hidden');
    $('enrichment-summary').textContent = '';
    return;
  }
  note.classList.add('hidden');
  const total = (data.fields || [])[0] ? data.fields[0].total : 12;
  $('enrichment-summary').textContent =
    'Устройств: ' + data.devices_total + ' · Средняя полнота: '
    + data.avg_filled + ' из ' + total + ' полей';
  (data.fields || []).forEach((field) => {
    const row = el('div', 'enrichment-row');
    row.appendChild(el('span', 'enrichment-label',
      field.label + ' (' + field.source_label + ')'));
    const bar = el('div', 'enrichment-bar');
    const cls = field.pct >= 75 ? 'hi' : (field.pct >= 40 ? 'mid' : 'lo');
    const fill = el('div', 'enrichment-fill ' + cls);
    fill.style.width = field.pct + '%';
    bar.appendChild(fill);
    row.appendChild(bar);
    row.appendChild(el('span', 'small',
      field.filled + '/' + field.total + ' (' + field.pct + '%)'));
    fieldsBox.appendChild(row);
  });
  const worst = data.worst || [];
  if (!worst.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.className = 'empty';
    td.colSpan = 4;
    td.textContent = '—';
    tr.appendChild(td);
    worstBody.appendChild(tr);
    return;
  }
  worst.forEach((item) => {
    const tr = document.createElement('tr');
    const name = item.friendly_name || item.hostname || '—';
    [name, item.ip || '—', item.filled + ' / ' + total,
      (item.missing_labels || []).join(', ') || '—'].forEach((text) => {
      const td = document.createElement('td');
      td.textContent = text;
      tr.appendChild(td);
    });
    worstBody.appendChild(tr);
  });
}

function freeipsEmptyRow(body, colSpan, message) {
  clear(body);
  const tr = el('tr');
  const cell = td(message, 'empty');
  cell.colSpan = colSpan;
  tr.appendChild(cell);
  body.appendChild(tr);
}

function renderFreeIps() {
  const note = $('freeips-note');
  clear(note);
  note.classList.add('hidden');
  clear($('freeips-generated'));
  const summaryBody = $('freeips-body');
  const blocksBody = $('freeips-blocks-body');
  const suspectsBody = $('freeips-suspects-body');

  const data = state.freeips.data;
  if (!data) {
    note.textContent = state.freeips.error || 'Отчёт недоступен';
    note.classList.remove('hidden');
    freeipsEmptyRow(summaryBody, 8, '—');
    freeipsEmptyRow(blocksBody, 4, '—');
    freeipsEmptyRow(suspectsBody, 3, '—');
    return;
  }
  $('freeips-generated').textContent = 'Отчёт сформирован: ' + formatTime(data.generated_at);
  const subnets = data.subnets || [];
  if (!subnets.length) {
    freeipsEmptyRow(summaryBody, 8, 'Подсети не заданы: заполните scan.subnets в конфигурации сервера.');
    freeipsEmptyRow(blocksBody, 4, '—');
    freeipsEmptyRow(suspectsBody, 3, '—');
    return;
  }

  subnets.forEach((sub) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'strong mono', sub.subnet || '—')));
    if (sub.status !== 'ok') {
      // IPv6 и прочие неподдерживаемые случаи — честно показываем причину.
      for (let i = 0; i < 5; i++) tr.appendChild(td('—'));
      tr.appendChild(td(el('span', 'badge warn', 'нет данных')));
      tr.appendChild(td(el('div', 'small', sub.note || '—')));
      summaryBody.appendChild(tr);
      return;
    }
    tr.appendChild(td(formatNumber(sub.total)));
    tr.appendChild(td(formatNumber(sub.occupied)));
    tr.appendChild(td(el('span', 'badge ' + (sub.suspect ? 'warn' : 'muted'), formatNumber(sub.suspect))));
    tr.appendChild(td(formatNumber(sub.reserved)));
    tr.appendChild(td(el('span', 'badge ' + (sub.free ? 'ok' : 'muted'), formatNumber(sub.free))));
    const busyWrap = el('div', 'busy-bar');
    const pct = Number(sub.busy_pct);
    const bar = el('div', 'bar' + (Number.isFinite(pct) && pct >= 85 ? ' bar-high' : ''));
    const fill = el('div');
    fill.style.width = (Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0) + '%';
    bar.appendChild(fill);
    busyWrap.appendChild(bar);
    busyWrap.appendChild(el('span', 'small', Number.isFinite(pct) ? pct + '%' : '—'));
    tr.appendChild(td(busyWrap));
    const scan = sub.latest_scan;
    tr.appendChild(td(scan
      ? el('div', 'small', '#' + scan.id + ' · ' + formatTime(scan.started_at))
      : el('div', 'small', 'Сканов не было')));
    summaryBody.appendChild(tr);
  });

  let blockRows = 0;
  subnets.forEach((sub) => {
    (sub.free_blocks || []).forEach((block) => {
      if (blockRows >= FREEIPS_MAX_ROWS) return;
      blockRows++;
      const tr = el('tr');
      tr.appendChild(td(el('div', 'mono', sub.subnet || '—')));
      tr.appendChild(td(el('div', 'mono', block.start || '—')));
      tr.appendChild(td(el('div', 'mono', block.end && block.end !== block.start ? block.end : (block.start || '—'))));
      tr.appendChild(td(formatNumber(block.count)));
      blocksBody.appendChild(tr);
    });
  });
  if (!blockRows) freeipsEmptyRow(blocksBody, 4, 'Свободных блоков нет');
  else if (blockRows >= FREEIPS_MAX_ROWS) {
    const tr = el('tr');
    const cell = td('Показаны первые ' + FREEIPS_MAX_ROWS + ' блоков — полная выгрузка в CSV/XLSX.', 'small');
    cell.colSpan = 4;
    tr.appendChild(cell);
    blocksBody.appendChild(tr);
  }

  let suspectRows = 0;
  subnets.forEach((sub) => {
    (sub.suspect_addresses || []).forEach((item) => {
      if (suspectRows >= FREEIPS_MAX_ROWS) return;
      suspectRows++;
      const tr = el('tr');
      tr.appendChild(td(el('div', 'mono', sub.subnet || '—')));
      tr.appendChild(td(el('div', 'mono', item.ip || '—')));
      tr.appendChild(td(item.device || '—'));
      suspectsBody.appendChild(tr);
    });
  });
  if (!suspectRows) freeipsEmptyRow(suspectsBody, 3, 'Подозрительных адресов нет');
  else if (suspectRows >= FREEIPS_MAX_ROWS) {
    const tr = el('tr');
    const cell = td('Показаны первые ' + FREEIPS_MAX_ROWS + ' адресов — полная выгрузка в CSV/XLSX.', 'small');
    cell.colSpan = 3;
    tr.appendChild(cell);
    suspectsBody.appendChild(tr);
  }
}

// --- Сравнение сканов (направление развития дашборда) ------------------------
const COMPARE_FIELD_NAMES = {
  status: 'Статус', hostname: 'Имя хоста', macs: 'MAC-адреса',
  ports: 'Порты', manufacturer: 'Производитель', model: 'Модель', os: 'ОС',
  device_type: 'Тип устройства',
};
const SCAN_STATUS_RU = {
  occupied: 'занят', conflict: 'конфликт', offline: 'не в сети',
  free: 'свободен',
};

function populateCompareSelects() {
  const selA = $('compare-a');
  const selB = $('compare-b');
  [selA, selB].forEach((sel) => clear(sel));
  state.scans.items.forEach((scan) => {
    const label = '#' + scan.id + ' · '
      + formatTime(scan.finished_at || scan.started_at)
      + (scan.subnet ? ' · ' + scan.subnet : '');
    [selA, selB].forEach((sel) => {
      const option = el('option', '', label);
      option.value = String(scan.id);
      sel.appendChild(option);
    });
  });
  // По умолчанию: B — самый свежий скан страницы, A — предшествующий ему.
  const items = state.scans.items;
  if (items.length >= 2) {
    selB.value = String(items[0].id);
    selA.value = String(items[1].id);
  } else if (items.length === 1) {
    selB.value = String(items[0].id);
  }
}

async function compareScans() {
  const idA = $('compare-a').value;
  const idB = $('compare-b').value;
  if (!idA || !idB) {
    showError('Сравнение: выберите оба скана.');
    return;
  }
  if (idA === idB) {
    showError('Сравнение: выберите разные сканы (A и B).');
    return;
  }
  try {
    const params = new URLSearchParams();
    params.set('a', idA);
    params.set('b', idB);
    const data = await getJSON('/api/scans/compare?' + params.toString());
    state.compare.result = data;
    state.compare.error = '';
  } catch (error) {
    state.compare.result = null;
    state.compare.error = error.message || String(error);
  }
  renderCompare();
}

function renderCompareList(containerId, title, items, withChanges) {
  const container = $(containerId);
  container.appendChild(el('h3', '', title + ' — ' + items.length));
  if (!items.length) {
    container.appendChild(el('div', 'small', 'Нет изменений.'));
    return;
  }
  const wrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const headRow = el('tr');
  ['IP', 'Имя', 'MAC', 'Статус']
    .concat(withChanges ? ['Изменения'] : [])
    .forEach((text) => headRow.appendChild(el('th', '', text)));
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = el('tbody');
  items.forEach((item) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'mono', item.ip || '—')));
    tr.appendChild(td(el('div', '', item.hostname || '—')));
    tr.appendChild(td(el('div', 'mono small', (item.macs || []).join(', ') || '—')));
    tr.appendChild(td(badge(SCAN_STATUS_RU[item.status] || item.status)));
    if (withChanges) {
      const frag = document.createDocumentFragment();
      (item.changes || []).forEach((change) => {
        const name = COMPARE_FIELD_NAMES[change.field] || change.field;
        const isList = change.field === 'macs' || change.field === 'ports';
        const from = isList
          ? (change.from || []).join(', ') || '—'
          : (change.from || '—');
        const to = isList
          ? (change.to || []).join(', ') || '—'
          : (change.to || '—');
        frag.appendChild(el('div', 'small', name + ': ' + from + ' → ' + to));
      });
      tr.appendChild(td(frag));
    }
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  container.appendChild(wrap);
}

function renderCompare() {
  ['compare-summary', 'compare-added', 'compare-removed', 'compare-changed']
    .forEach((id) => clear($(id)));
  const box = $('compare-box');
  if (state.compare.error) {
    box.classList.remove('hidden');
    $('compare-summary').textContent =
      'Не удалось сравнить сканы: ' + state.compare.error;
    return;
  }
  const data = state.compare.result;
  if (!data) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  const runA = data.run_a || {};
  const runB = data.run_b || {};
  $('compare-summary').textContent =
    'Скан A #' + runA.id + ' (' + formatTime(runA.finished_at || runA.started_at)
    + ', ' + (runA.subnet || '—') + ')  →  Скан B #' + runB.id + ' ('
    + formatTime(runB.finished_at || runB.started_at) + ', '
    + (runB.subnet || '—') + ')';
  renderCompareList('compare-added', 'Новые в скане B', data.added || [], false);
  renderCompareList('compare-removed', 'Исчезли в скане B', data.removed || [], false);
  renderCompareList('compare-changed', 'Изменились', data.changed || [], true);
}

async function exportCompare(format) {
  const idA = $('compare-a').value;
  const idB = $('compare-b').value;
  if (!idA || !idB || idA === idB) {
    showError('Экспорт сравнения: выберите два разных скана (A и B).');
    return;
  }
  const params = new URLSearchParams();
  params.set('a', idA);
  params.set('b', idB);
  params.set('format', format);
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/scans/compare/export?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : 'compare.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError('Экспорт сравнения: ' + (error.message || String(error)));
  }
}

// --- Уведомления о событиях (каналы и тест доставки) --------------------------
function notifBadge(configured) {
  return el('span', 'badge ' + (configured ? 'ok' : 'muted'),
            configured ? 'Настроен' : 'Не настроен');
}

function renderNotifications() {
  const summary = $('notif-summary');
  clear(summary);
  const body = $('notifications-body');
  clear(body);
  if (state.notifications.error) {
    const denied = state.notifications.error.includes('403') || state.notifications.error.includes('Недостаточно прав');
    const message = denied
      ? 'Управление уведомлениями доступно API-ключу с ролью operator.'
      : 'Не удалось загрузить состояние уведомлений: ' + state.notifications.error;
    const tr = el('tr');
    const cell = td(message, 'empty');
    cell.colSpan = 6;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  const data = state.notifications.data;
  if (!data) {
    const tr = el('tr');
    const cell = td('Нет данных.', 'empty');
    cell.colSpan = 6;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  summary.appendChild(el('span', 'badge ' + (data.enabled ? 'ok' : 'warn'),
                         'Уведомления: ' + (data.enabled ? 'включены' : 'выключены')));
  const meta = [];
  if (data.dedup_window_hours) meta.push('дедупликация: ' + data.dedup_window_hours + ' ч');
  if ((data.event_types || []).length) meta.push('типы: ' + data.event_types.join(', '));
  meta.push('ожидают доставки: ' + (data.pending_events || 0));
  summary.appendChild(el('div', '', meta.join(' · ')));
  (data.config_errors || []).forEach((text) => {
    summary.appendChild(el('div', 'small notif-error', '⚠ ' + text));
  });
  (data.channels || []).forEach((channel) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'strong', channel.title || channel.name)));
    tr.appendChild(td(notifBadge(channel.configured)));
    tr.appendChild(td(el('div', 'mono small', channel.detail || '—')));
    tr.appendChild(td(el('div', '', formatNumber(channel.delivered || 0))));
    tr.appendChild(td(el('div', '', formatTime(channel.last_sent_at))));
    const actionCell = el('td');
    if (!STATIC_MODE && channel.configured) {
      const button = el('button', 'btn btn-link', 'Проверить');
      button.type = 'button';
      button.addEventListener('click', () => testNotificationChannel(channel.name, button));
      actionCell.appendChild(button);
    } else if (!channel.configured && channel.hint) {
      actionCell.appendChild(el('div', 'small', channel.hint));
    }
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

async function testNotificationChannel(channelName, button) {
  button.disabled = true;
  const original = button.textContent;
  button.textContent = 'Отправка…';
  try {
    await postJSON('/api/notifications/test', { channel: channelName });
    button.textContent = 'Доставлено ✓';
  } catch (error) {
    showError('Тест канала ' + channelName + ': ' + (error.message || String(error)));
    button.textContent = original;
  } finally {
    button.disabled = false;
    if (button.textContent === 'Доставлено ✓') {
      setTimeout(() => { button.textContent = original; }, 2500);
    }
  }
}

// --- Отчёты (генерация файлов на сервере) -------------------------------------
function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = el('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function populateReportScanSelects() {
  const sel = $('report-scan');
  clear(sel);
  state.reports.scans.forEach((scan) => {
    const label = '#' + scan.id + ' · '
      + formatTime(scan.finished_at || scan.started_at)
      + (scan.subnet ? ' · ' + scan.subnet : '');
    const option = el('option', '', label);
    option.value = String(scan.id);
    sel.appendChild(option);
  });
  if (state.reports.scans.length) {
    sel.value = String(state.reports.scans[0].id);
  }
}

function renderReports() {
  const sel = $('report-scan');
  if (state.reports.error) {
    clear(sel);
    sel.appendChild(el('option', '', 'Ошибка: ' + state.reports.error));
    return;
  }
  populateReportScanSelects();
}

async function downloadReport(format) {
  const scanId = $('report-scan').value;
  if (!scanId) {
    showError('Отчёт: выберите скан в списке.');
    return;
  }
  const params = new URLSearchParams();
  params.set('scan_id', scanId);
  params.set('format', format);
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/reports/download?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : 'report.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError('Отчёт: ' + (error.message || String(error)));
  }
}

function renderEvents() {
  const body = $('events-body');
  clear(body);
  $('events-count').textContent = formatNumber(state.events.total);
  renderPager('events-pager', 'events');
  if (!state.events.items.length) {
    const tr = el('tr'); const cell = td(state.events.total ? 'Ничего не найдено по выбранному типу.' : 'Событий пока нет. Конфликты IP и новые устройства появятся здесь после сканирования.', 'empty'); cell.colSpan = 7; tr.appendChild(cell); body.appendChild(tr); return;
  }
  state.events.items.forEach((event) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(event.created_at))));
    tr.appendChild(td(eventBadge(event.event_type)));
    tr.appendChild(td(el('div', 'mono', event.ip || '—')));
    const deviceName = [event.friendly_name, event.hostname].filter(Boolean).join(' · ');
    tr.appendChild(td(el('div', '', deviceName || (event.device_id ? ('устройство #' + event.device_id) : '—'))));
    tr.appendChild(td(el('div', 'small', event.details || '—')));
    tr.appendChild(td(eventStateBadge(event.ack_state || 'open')));
    const actionCell = el('td');
    if (!STATIC_MODE) {
      const currentState = event.ack_state || 'open';
      const actions = [];
      if (currentState !== 'ack') actions.push(['ack', 'Принять']);
      if (currentState !== 'resolved') actions.push(['resolved', 'Восстановить']);
      if (currentState !== 'open') actions.push(['open', 'Открыть снова']);
      actions.forEach((pair) => {
        const button = el('button', 'btn btn-link', pair[1]);
        button.type = 'button';
        button.addEventListener('click', () => setEventState(event.id, pair[0]));
        actionCell.appendChild(button);
      });
    }
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function renderAgents() {
  const query = $('agent-search').value.trim().toLowerCase();
  const body = $('agents-body');
  clear(body);
  $('agents-count').textContent = formatNumber(state.agents.total);
  renderPager('agents-pager', 'agents');
  const rows = state.agents.items.filter((agent) => {
    if (!query) return true;
    const inv = agent.inventory || {};
    const hay = [agent.hostname, agent.agent_id, agent.last_ip, inv.hostname, inv.fqdn, inv.domain, inv.os_name, inv.os_version, inv.manufacturer, inv.model, inv.cpu_model, inv.primary_ip, (inv.macs || []).join(' ')].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(query);
  });
  if (!rows.length) {
    const tr = el('tr'); const cell = td(state.agents.items.length ? 'Ничего не найдено по запросу' : 'Агенты ещё не регистрировались. Запустите ncheck-agent enroll на компьютере, затем одобрите заявку: ncheck-server agent pending / approve.', 'empty'); cell.colSpan = 8; tr.appendChild(cell); body.appendChild(tr); return;
  }
  rows.forEach((agent) => {
    const inv = agent.inventory || {};
    const tr = el('tr');
    const name = inv.hostname || agent.hostname || 'Без имени';
    tr.appendChild(td(lines(name, inv.fqdn && inv.fqdn !== name ? inv.fqdn : agent.agent_id, false)));
    const domain = inv.domain || '—';
    const domainSub = inv.domain ? (inv.part_of_domain ? 'Домен' : 'Рабочая группа / DNS-суффикс') : '';
    tr.appendChild(td(lines(domain, domainSub, false)));
    const osName = [inv.os_name, inv.os_version].filter(Boolean).join(' ') || '—';
    tr.appendChild(td(lines(osName, [inv.architecture, inv.kernel].filter(Boolean).join(' · '), false)));
    const ips = inv.primary_ip || agent.last_ip || '—';
    const macs = (inv.macs || []).join(', ') || '—';
    tr.appendChild(td(lines(ips, macs, true)));
    const cpuWrap = el('div', 'truncate', inv.cpu_model || '—');
    if (inv.cpu_model) cpuWrap.title = inv.cpu_model;
    const cpuFrag = document.createDocumentFragment();
    cpuFrag.appendChild(cpuWrap);
    cpuFrag.appendChild(el('div', 'small', (inv.cpu_logical_count ? inv.cpu_logical_count + ' лог. ядер · ' : '') + 'ОЗУ ' + formatBytes(inv.memory_total_bytes)));
    tr.appendChild(td(cpuFrag));
    tr.appendChild(td(lines(formatTime(agent.last_seen), agent.latest_collected_at ? 'Собрано: ' + formatTime(agent.latest_collected_at) : 'Отчётов ещё нет', false)));
    tr.appendChild(td(badge(agent.status)));
    const actionCell = el('td');
    const button = el('button', 'btn btn-link', 'Детали');
    button.type = 'button';
    button.addEventListener('click', () => openAgent(agent));
    actionCell.appendChild(button);
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function detail(label, value, mono) {
  const wrapper = el('div', 'detail');
  wrapper.appendChild(el('div', 'detail-label', label));
  wrapper.appendChild(el('div', 'detail-value' + (mono ? ' mono' : ''), value || '—'));
  return wrapper;
}

// --- Журнал аудита (роль admin) ----------------------------------------------
function renderAudit() {
  const body = $('audit-body');
  clear(body);
  renderPager('audit-pager', 'audit');
  if (state.audit.error) {
    const denied = state.audit.error.includes('403') || state.audit.error.includes('Недостаточно прав');
    const message = denied
      ? 'Журнал аудита доступен API-ключу с ролью admin.'
      : 'Не удалось загрузить журнал аудита: ' + state.audit.error;
    const tr = el('tr');
    const cell = td(message, 'empty');
    cell.colSpan = 5;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  if (!state.audit.items.length) {
    const tr = el('tr');
    const cell = td('Журнал аудита пуст.', 'empty');
    cell.colSpan = 5;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  state.audit.items.forEach((entry) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(entry.created_at))));
    tr.appendChild(td(el('div', '', entry.actor || '—')));
    tr.appendChild(td(el('div', 'mono', entry.action || '—')));
    tr.appendChild(td(el('div', 'small', entry.details || '—')));
    tr.appendChild(td(el('div', 'mono', entry.ip || '—')));
    body.appendChild(tr);
  });
}

// --- Экспорт CSV/JSON/XLSX (этап 3.4: /api/export/*, роль operator) ----------
async function exportData(kind, format) {
  const params = new URLSearchParams();
  params.set('format', format);
  if (kind === 'devices') {
    if (state.devices.q) params.set('q', state.devices.q);
    if (state.devices.status) params.set('status', state.devices.status);
    if (state.devices.sort) params.set('sort', state.devices.sort);
  } else if (kind === 'events') {
    if (state.events.type) params.set('event_type', state.events.type);
  }
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/export/' + kind + '?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : kind + '.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError('Экспорт: ' + (error.message || String(error)));
  }
}

function listRow(label, value, mono) {
  const row = el('div', 'dialog-row');
  row.appendChild(el('span', '', label));
  row.appendChild(el('span', mono ? 'mono' : '', value || '—'));
  return row;
}
function openAgent(agent) {
  const inv = agent.inventory || {};
  $('agent-dialog-title').textContent = inv.hostname || agent.hostname || 'Компьютер';
  $('agent-dialog-id').textContent = agent.agent_id;
  const details = $('agent-details'); clear(details);
  const items = [
    ['Статус', statusInfo(agent.status).text],
    ['FQDN', inv.fqdn],
    ['Домен', inv.domain],
    ['Участник домена', inv.part_of_domain ? 'Да' : 'Нет / не определено'],
    ['ОС', [inv.os_name, inv.os_version].filter(Boolean).join(' ')],
    ['Ядро / архитектура', [inv.kernel, inv.architecture].filter(Boolean).join(' · ')],
    ['Производитель / модель', [inv.manufacturer, inv.model].filter(Boolean).join(' · ')],
    ['CPU', inv.cpu_model],
    ['Логических ядер', inv.cpu_logical_count == null ? '' : formatNumber(inv.cpu_logical_count)],
    ['ОЗУ', formatBytes(inv.memory_total_bytes)],
    ['Uptime', inv.uptime_seconds == null ? '' : formatDuration(inv.uptime_seconds)],
    ['Hardware ID (SHA-256)', inv.hardware_id, true],
    ['Последний отчёт серверу', formatTime(agent.last_seen)],
    ['Собрано агентом', formatTime(agent.latest_collected_at)],
    ['Версия агента', agent.agent_version],
    ['Последний IP', agent.last_ip || inv.primary_ip],
  ];
  items.forEach((item) => details.appendChild(detail(item[0], item[1], item[2])));

  const disks = $('agent-disks'); clear(disks);
  const diskList = Array.isArray(inv.disks) ? inv.disks : [];
  if (!diskList.length) disks.appendChild(el('div', 'small', 'Нет данных о дисках'));
  diskList.forEach((disk) => {
    const total = Number(disk.total_bytes || 0), used = Number(disk.used_bytes || 0);
    const pct = total > 0 ? Math.min(100, Math.max(0, used * 100 / total)) : 0;
    const row = el('div', 'dialog-row');
    const left = el('span', '', (disk.mountpoint || '—') + ' · ' + formatBytes(used) + ' из ' + formatBytes(total) + ' (' + pct.toFixed(0) + '%)');
    row.appendChild(left); row.appendChild(el('span', '', 'свободно ' + formatBytes(disk.free_bytes)));
    const wrap = el('div'); wrap.style.width = '100%';
    wrap.appendChild(row);
    const bar = el('div', 'bar'); const fill = el('div'); fill.style.width = pct.toFixed(1) + '%'; bar.appendChild(fill); wrap.appendChild(bar);
    disks.appendChild(wrap);
  });

  const ifaces = $('agent-interfaces'); clear(ifaces);
  const ifaceList = Array.isArray(inv.network_interfaces) ? inv.network_interfaces : [];
  if (!ifaceList.length) ifaces.appendChild(el('div', 'small', 'Нет данных о сетевых интерфейсах'));
  ifaceList.forEach((iface) => {
    const ips = Array.isArray(iface.ips) ? iface.ips.join(', ') : '';
    ifaces.appendChild(listRow((iface.name || 'Интерфейс') + ' · ' + (iface.mac || 'без MAC'), ips || '—', true));
  });
  if (!Array.isArray(inv.network_interfaces) && inv.primary_ip) {
    ifaces.appendChild(listRow('Основной IP', inv.primary_ip, true));
  }

  const dialog = $('agent-dialog');
  if (typeof dialog.showModal === 'function') dialog.showModal();
  else dialog.setAttribute('open', '');
}

// --- Графики (чистый SVG, без внешних библиотек) ----------------------------
const SVG_NS = 'http://www.w3.org/2000/svg';
// Палитра графиков — CSS-переменные: цвет меняется вместе с темой.
const CHART_COLORS = {
  online: 'var(--chart-online)', offline: 'var(--chart-offline)',
  conflict: 'var(--chart-conflict)', accent: 'var(--chart-accent)',
  info: 'var(--chart-info)',
};
function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs || {}).forEach((pair) => node.setAttribute(pair[0], String(pair[1])));
  return node;
}
function chartEmpty(container, text) {
  clear(container);
  container.appendChild(el('div', 'empty-chart', text || 'Недостаточно данных'));
}
function renderLineChart(container, timeline) {
  clear(container);
  if (!Array.isArray(timeline) || !timeline.length) { chartEmpty(container); return; }
  const width = 640, height = 190, padL = 34, padR = 10, padT = 12, padB = 26;
  const series = [
    { key: 'online_count', label: 'Онлайн', color: CHART_COLORS.online },
    { key: 'offline_count', label: 'Не в сети', color: CHART_COLORS.offline },
    { key: 'conflict_count', label: 'Конфликты', color: CHART_COLORS.conflict },
  ];
  let maxValue = 1;
  timeline.forEach((point) => series.forEach((s) => {
    maxValue = Math.max(maxValue, Number(point[s.key] || 0));
  }));
  const plotW = width - padL - padR, plotH = height - padT - padB;
  const xFor = (index) => timeline.length === 1
    ? padL + plotW / 2
    : padL + (plotW * index) / (timeline.length - 1);
  const yFor = (value) => padT + plotH - (plotH * Number(value || 0)) / maxValue;
  const svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, role: 'img' });
  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    svg.appendChild(svgEl('line', { x1: padL, y1: y, x2: width - padR, y2: y, style: 'stroke:var(--chart-grid)', 'stroke-width': 1 }));
    const label = svgEl('text', { x: padL - 6, y: y + 4, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
    label.textContent = String(Math.round(maxValue * (1 - i / 3)));
    svg.appendChild(label);
  }
  series.forEach((s) => {
    const points = timeline.map((point, index) => xFor(index) + ',' + yFor(point[s.key])).join(' ');
    svg.appendChild(svgEl('polyline', { points, style: 'fill:none;stroke:' + s.color, 'stroke-width': 2 }));
    timeline.forEach((point, index) => {
      const dot = svgEl('circle', { cx: xFor(index), cy: yFor(point[s.key]), r: 2.5, style: 'fill:' + s.color });
      const title = svgEl('title');
      title.textContent = s.label + ': ' + (point[s.key] || 0) + ' · ' + formatTime(point.started_at);
      dot.appendChild(title);
      svg.appendChild(dot);
    });
  });
  const first = svgEl('text', { x: padL, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10 });
  first.textContent = formatTime(timeline[0].started_at).slice(0, 10);
  svg.appendChild(first);
  const last = svgEl('text', { x: width - padR, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
  last.textContent = formatTime(timeline[timeline.length - 1].started_at).slice(0, 10);
  svg.appendChild(last);
  container.appendChild(svg);
}
function renderHBars(container, items, labelKey, countKey) {
  clear(container);
  const rows = (items || []).filter(Boolean);
  if (!rows.length) { chartEmpty(container); return; }
  const max = Math.max.apply(null, rows.map((row) => Number(row[countKey] || 0)).concat([1]));
  rows.forEach((row) => {
    const wrap = el('div', 'hbar-row');
    const label = el('div', 'truncate', row[labelKey] || '—');
    label.title = String(row[labelKey] || '');
    const track = el('div', 'hbar-track');
    const fill = el('div', 'hbar-fill');
    fill.style.width = Math.max(2, (Number(row[countKey] || 0) * 100) / max) + '%';
    track.appendChild(fill);
    wrap.appendChild(label);
    wrap.appendChild(track);
    wrap.appendChild(el('div', 'hbar-count', formatNumber(row[countKey])));
    container.appendChild(wrap);
  });
}
function renderDailyChart(container, daily) {
  clear(container);
  const rows = daily || [];
  if (!rows.length) { chartEmpty(container); return; }
  const width = 640, height = 170, padL = 30, padR = 8, padT = 10, padB = 24;
  const maxValue = Math.max.apply(null, rows.map((row) => Number(row.count || 0)).concat([1]));
  const plotW = width - padL - padR, plotH = height - padT - padB;
  const slot = plotW / rows.length;
  const barW = Math.max(3, Math.min(26, slot * 0.6));
  const svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, role: 'img' });
  rows.forEach((row, index) => {
    const value = Number(row.count || 0);
    const barH = (plotH * value) / maxValue;
    const x = padL + slot * index + (slot - barW) / 2;
    const rect = svgEl('rect', {
      x, y: padT + plotH - barH, width: barW,
      height: value > 0 ? Math.max(1, barH) : 0, rx: 2, style: 'fill:' + CHART_COLORS.accent,
    });
    const title = svgEl('title');
    title.textContent = row.day + ': ' + value;
    rect.appendChild(title);
    svg.appendChild(rect);
    if (rows.length <= 16 || index % Math.ceil(rows.length / 8) === 0) {
      const label = svgEl('text', { x: padL + slot * index + slot / 2, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 9, 'text-anchor': 'middle' });
      label.textContent = String(row.day || '').slice(5);
      svg.appendChild(label);
    }
  });
  svg.appendChild(svgEl('line', { x1: padL, y1: padT + plotH, x2: width - padR, y2: padT + plotH, style: 'stroke:var(--chart-grid)', 'stroke-width': 1 }));
  container.appendChild(svg);
}
function renderStats(data) {
  renderLineChart($('chart-timeline'), data.timeline);
  const legend = $('chart-timeline-legend');
  clear(legend);
  [['Онлайн', CHART_COLORS.online], ['Не в сети', CHART_COLORS.offline], ['Конфликты', CHART_COLORS.conflict]].forEach((pair) => {
    const item = el('span', 'legend-item');
    const swatch = el('span', 'legend-swatch');
    swatch.style.background = pair[1];
    item.appendChild(swatch);
    item.appendChild(el('span', '', pair[0]));
    legend.appendChild(item);
  });
  const devices = data.devices || {};
  const statusItems = Object.entries(devices.by_status || {}).map((pair) => ({ name: pair[0], count: pair[1] }));
  renderHBars($('chart-status'), statusItems, 'name', 'count');
  renderHBars($('chart-os'), devices.by_os, 'name', 'count');
  renderHBars($('chart-vendor'), devices.by_manufacturer, 'name', 'count');
  renderHBars($('chart-type'), devices.by_type, 'name', 'count');
  const events = data.events || {};
  renderDailyChart($('chart-events-daily'), events.daily);
  renderHBars(
    $('chart-events-type'),
    (events.by_type || []).map((row) => ({
      name: (EVENT_TYPES[row.type] || {}).text || row.type,
      count: row.count,
    })),
    'name', 'count',
  );
  renderHBars($('chart-agents-os'), (data.agents || {}).by_os, 'name', 'count');
}

// --- Карточка устройства -----------------------------------------------------
function deviceGroupLabel(device, group) {
  if (group === 'status') return statusInfo(device.status).text;
  if (group === 'subnet') {
    const parts = String(device.ip || '').split('.');
    return parts.length === 4 ? parts.slice(0, 3).join('.') + '.0/24' : 'Без IP';
  }
  if (group === 'manufacturer') return device.manufacturer || 'Неизвестно';
  if (group === 'os') return device.os || 'Неизвестно';
  return '';
}
async function openDeviceDialog(device) {
  $('device-dialog-title').textContent = device.friendly_name || device.hostname || device.ip || 'Устройство';
  $('device-dialog-sub').textContent = [device.ip, device.mac].filter(Boolean).join(' · ');
  const details = $('device-details'); clear(details);
  const items = [
    ['Статус', statusInfo(device.status).text],
    ['Имя', device.friendly_name],
    ['Имя хоста', device.hostname],
    ['Тип', device.device_type],
    ['Производитель / модель', [device.manufacturer, device.model].filter(Boolean).join(' · ')],
    ['ОС', device.os],
    ['MAC', device.mac, true],
    ['Достоверность', device.confidence == null ? '' : device.confidence],
    ['Первый раз', formatTime(device.first_seen)],
    ['Последний раз', formatTime(device.last_seen)],
    ['Инвентарный номер', device.inventory_number],
    ['Расположение', device.location],
    ['Ответственный', device.responsible_person],
  ];
  items.forEach((item) => details.appendChild(detail(item[0], item[1], item[2])));

  const portsBox = $('device-ports'); clear(portsBox);
  const availabilityBox = $('device-availability'); clear(availabilityBox);
  const changesBox = $('device-changes'); clear(changesBox);
  const changeLogBox = $('device-change-log'); clear(changeLogBox);
  const historyBox = $('device-history'); clear(historyBox);
  const eventsBox = $('device-events'); clear(eventsBox);

  if (STATIC_MODE) {
    const note = 'История, изменения, метрика доступности и события доступны в живом режиме дашборда (API сервера).';
    [portsBox, availabilityBox, changesBox, changeLogBox, historyBox, eventsBox].forEach((box) => box.appendChild(el('div', 'small', note)));
  } else {
    changesBox.appendChild(el('div', 'small', 'Загрузка…'));
    try {
      const data = await getJSON('/api/devices/' + device.id);
      renderDevicePorts(portsBox, device, data);
      renderDeviceAvailability(availabilityBox, data);
      renderDeviceChanges(changesBox, data);
      renderDeviceChangeLog(changeLogBox, data);
      renderDeviceHistory(historyBox, data);
      renderDeviceEvents(eventsBox, data);
      if (data.completeness) {
        const comp = data.completeness;
        details.appendChild(detail('Заполнено карточки',
          comp.filled + ' из ' + comp.total
          + (comp.missing_labels.length
            ? ' · пробелы: ' + comp.missing_labels.join(', ')
            : '')));
      }
    } catch (error) {
      changesBox.appendChild(el('div', 'small', 'Не удалось загрузить: ' + (error.message || error)));
    }
  }
  const dialog = $('device-dialog');
  if (typeof dialog.showModal === 'function') dialog.showModal();
  else dialog.setAttribute('open', '');
}
// Открытые порты в карточке (ступень 1): текущий список портов и история
// по сканам (какие порты были у устройства на каждом скане).
function renderDevicePorts(box, device, data) {
  clear(box);
  const current = device.open_ports || [];
  if (!current.length) {
    box.appendChild(el('div', 'small', 'Открытых портов не найдено. '
      + 'Порты собирает скан с --enable-ports или server.auto_scan_ports = true.'));
  } else {
    current.forEach((p) => {
      const row = el('div', 'dialog-row');
      row.appendChild(el('span', 'strong mono', String(p.port)));
      row.appendChild(el('span', 'small', p.service || ''));
      box.appendChild(row);
    });
  }
  const history = (data && data.history) || [];
  const withPorts = history.filter((h) => (h.ports || []).length);
  if (withPorts.length) {
    box.appendChild(el('div', 'small', 'История портов по сканам:'));
    withPorts.slice(0, 10).forEach((h) => {
      const row = el('div', 'dialog-row');
      row.appendChild(el('span', 'small',
        formatTime(h.started_at || h.finished_at)));
      row.appendChild(el('span', 'mono small',
        (h.ports || []).map((p) => p.port).join(', ')));
      box.appendChild(row);
    });
  }
}
// Метрика доступности в карточке (п. 2.2): сводка + полоса точек
// «один скан — одна точка» (зелёная — устройство в сети, красная — нет).
function renderDeviceAvailability(box, data) {
  clear(box);
  const av = data.availability || {};
  if (!av.scans_total) {
    box.appendChild(el('div', 'small', 'Сканов сервера за окно ' + (av.window_days || 30) + ' дней ещё не было — метрика доступности недоступна.'));
    return;
  }
  const summary = el('div', 'dialog-row');
  summary.appendChild(el('span', 'strong', 'Онлайн ' + Number(av.online_pct).toFixed(1) + '%'));
  summary.appendChild(el('span', 'small', av.scans_online + ' из ' + av.scans_total + ' сканов · последний раз в сети: ' + formatTime(av.last_online)));
  box.appendChild(summary);
  const strip = el('div', 'avail-strip');
  (av.points || []).forEach((point) => {
    const dot = el('span', 'avail-dot ' + (point.online ? 'online' : 'offline'));
    dot.title = formatTime(point.at) + ' · ' + (point.ip || '—') + ' · ' + (point.status || '');
    strip.appendChild(dot);
  });
  box.appendChild(strip);
  if (av.points_truncated) {
    box.appendChild(el('div', 'small', 'На полосе показаны последние ' + (av.points || []).length + ' сканов окна; проценты считаются по всем сканам.'));
  }
}
function renderDeviceChanges(box, data) {
  clear(box);
  if (!data.appearances) {
    box.appendChild(el('div', 'small', 'Устройство ещё не попадало в сканы сервера (данные только от агентов).'));
    return;
  }
  if (data.appearances === 1) {
    box.appendChild(el('div', 'small', 'Первое появление в сканах — сравнивать пока не с чем.'));
    return;
  }
  if (!data.changes || !data.changes.length) {
    box.appendChild(el('div', 'small', 'Изменений с прошлого скана нет.'));
    return;
  }
  data.changes.forEach((change) => {
    box.appendChild(listRow(change.label + ': ', (change.old || '—') + ' → ' + (change.new || '—'), true));
  });
}
const CHANGE_FIELD_LABELS = {
  ip: 'IP',
  hostname: 'Имя хоста',
  friendly_name: 'Понятное имя',
  macs: 'MAC',
  status: 'Статус',
  os: 'ОС',
  ports: 'Порты',
};
function renderDeviceChangeLog(box, data) {
  clear(box);
  const rows = data.change_log || [];
  if (!rows.length) {
    box.appendChild(el('div', 'small', 'Зафиксированных изменений полей нет: журнал накапливается после каждого скана сервера.'));
    return;
  }
  rows.forEach((row) => {
    const wrap = el('div', 'dialog-row');
    wrap.appendChild(el('span', 'small', formatTime(row.changed_at)));
    const label = CHANGE_FIELD_LABELS[row.field] || row.field;
    const value = label + ': ' + (row.old_value || '—') + ' → ' + (row.new_value || '—');
    wrap.appendChild(el('span', 'mono', value));
    box.appendChild(wrap);
  });
  const total = data.change_total || rows.length;
  if (total > rows.length) {
    box.appendChild(el('div', 'small', 'Показаны последние ' + rows.length + ' из ' + total + '. Полная история: GET /api/device-changes?device_id=' + data.device.id + '.'));
  }
}
function renderDeviceHistory(box, data) {
  clear(box);
  const rows = (data.history || []).slice(0, 20);
  if (!rows.length) {
    box.appendChild(el('div', 'small', 'Сканов сервера с этим устройством ещё не было.'));
    return;
  }
  rows.forEach((row) => {
    const wrap = el('div', 'dialog-row');
    wrap.appendChild(el('span', '', formatTime(row.started_at || row.finished_at)));
    const right = el('span', 'mono', (row.ip || '—') + ' · ');
    right.appendChild(badge(row.status));
    wrap.appendChild(right);
    box.appendChild(wrap);
  });
}
function renderDeviceEvents(box, data) {
  clear(box);
  const rows = data.events || [];
  if (!rows.length) {
    box.appendChild(el('div', 'small', 'Событий по устройству нет.'));
    return;
  }
  rows.forEach((event) => {
    const wrap = el('div', 'dialog-row');
    const left = el('span', '', '');
    left.appendChild(eventBadge(event.event_type));
    left.appendChild(document.createTextNode(' ' + formatTime(event.created_at)));
    wrap.appendChild(left);
    wrap.appendChild(el('span', 'small', event.details || ''));
    box.appendChild(wrap);
  });
}

// --- Workflow событий (ack/resolve) ------------------------------------------
async function setEventState(eventId, newState) {
  try {
    await postJSON('/api/events/' + eventId + '/state', { state: newState });
    await loadTab('events');
  } catch (error) {
    showError(error.message || String(error));
  }
}

// --- Тема оформления (светлая/тёмная) ----------------------------------------
const THEME_STORAGE = 'ncheck_theme';

function getStoredTheme() {
  try {
    const value = localStorage.getItem(THEME_STORAGE);
    if (value === 'light' || value === 'dark') return value;
  } catch (_) {}
  return null;
}

function systemTheme() {
  try {
    if (window.matchMedia
        && window.matchMedia('(prefers-color-scheme: light)').matches) {
      return 'light';
    }
  } catch (_) {}
  return 'dark';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const btn = $('theme-btn');
  if (btn) {
    btn.textContent = theme === 'dark' ? 'Светлая тема' : 'Тёмная тема';
    btn.title = 'Сейчас ' + (theme === 'dark' ? 'тёмная' : 'светлая')
      + ' тема — нажмите, чтобы переключить';
    btn.setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
  }
  // Графики перечитывают палитру из CSS-переменных.
  if (state.stats) renderStats(state.stats);
}

function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'light'
    ? 'dark' : 'light';
  try { localStorage.setItem(THEME_STORAGE, next); } catch (_) {}
  applyTheme(next);
}

// --- Вкладки и обработчики --------------------------------------------------
function switchTab(tabKey) {
  state.tab = tabKey;
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabKey);
  });
  ['devices', 'scans', 'events', 'agents', 'notifications', 'reports', 'freeips', 'enrichment', 'stats', 'audit'].forEach((key) => {
    $('tab-' + key).classList.toggle('hidden', key !== tabKey);
  });
}

let deviceSearchTimer = null;
function onDeviceSearchInput() {
  clearTimeout(deviceSearchTimer);
  deviceSearchTimer = setTimeout(() => {
    state.devices.q = $('device-search').value.trim();
    state.devices.offset = 0;
    loadTab('devices');
  }, 300);
}

function bindControls() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchTab(btn.dataset.tab);
      loadTab(state.tab);
    });
  });
  $('refresh-btn').addEventListener('click', () => loadAll(false));
  const themeButton = $('theme-btn');
  if (themeButton) themeButton.addEventListener('click', toggleTheme);
  const intervalSelect = $('refresh-interval');
  if (intervalSelect) {
    intervalSelect.value = String(getRefreshInterval());
    intervalSelect.addEventListener('change', () => {
      try {
        localStorage.setItem(REFRESH_STORAGE, intervalSelect.value);
      } catch (_) {}
      scheduleRefresh();
    });
  }
  // Пункт 4.8: форма входа по API-ключу (серверная сессия) и logout.
  const loginButton = $('login-btn');
  if (loginButton) loginButton.addEventListener('click', submitLogin);
  const loginInput = $('login-key-input');
  if (loginInput) {
    loginInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') submitLogin();
    });
  }
  const logoutButton = $('logout-btn');
  if (logoutButton) logoutButton.addEventListener('click', submitLogout);
  $('device-search').addEventListener('input', onDeviceSearchInput);
  $('device-status').addEventListener('change', () => {
    state.devices.status = $('device-status').value;
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-sort').addEventListener('change', () => {
    state.devices.sort = $('device-sort').value;
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-problem-btn').addEventListener('click', () => {
    state.devices.problem = !state.devices.problem;
    const btn = $('device-problem-btn');
    btn.textContent = state.devices.problem ? 'Проблемные ✓' : 'Проблемные';
    btn.setAttribute('aria-pressed', state.devices.problem ? 'true' : 'false');
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-ports-btn').addEventListener('click', () => {
    state.devices.hasPorts = !state.devices.hasPorts;
    const btn = $('device-ports-btn');
    btn.textContent = state.devices.hasPorts ? 'С портами ✓' : 'С портами';
    btn.setAttribute('aria-pressed', state.devices.hasPorts ? 'true' : 'false');
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('event-type').addEventListener('change', () => {
    state.events.type = $('event-type').value;
    state.events.offset = 0;
    loadTab('events');
  });
  $('event-state').addEventListener('change', () => {
    state.events.state = $('event-state').value;
    state.events.offset = 0;
    loadTab('events');
  });
  $('device-group').addEventListener('change', () => {
    state.devices.group = $('device-group').value;
    loadTab('devices');
  });
  document.querySelectorAll('[data-export]').forEach((button) => {
    button.addEventListener('click', () => exportData(button.dataset.export, button.dataset.format));
  });
  document.querySelectorAll('[data-report-format]').forEach((button) => {
    button.addEventListener('click', () => downloadReport(button.dataset.reportFormat));
  });
  $('compare-btn').addEventListener('click', compareScans);
  document.querySelectorAll('[data-compare-export]').forEach((button) => {
    button.addEventListener('click', () => exportCompare(button.dataset.compareExport));
  });
  $('device-dialog-close').addEventListener('click', () => $('device-dialog').close());
  $('device-dialog').addEventListener('click', (event) => { if (event.target === $('device-dialog')) $('device-dialog').close(); });
  $('agent-status').addEventListener('change', () => {
    state.agents.status = $('agent-status').value;
    state.agents.offset = 0;
    loadTab('agents');
  });
  $('agent-search').addEventListener('input', renderAgents);
  $('agent-dialog-close').addEventListener('click', () => $('agent-dialog').close());
  $('agent-dialog').addEventListener('click', (event) => { if (event.target === $('agent-dialog')) $('agent-dialog').close(); });
}

// --- Интервал автообновления (направление развития дашборда) ------------------
const REFRESH_STORAGE = 'ncheck_refresh_interval_ms';
const REFRESH_OPTIONS = [0, 15000, 30000, 60000, 300000];
let refreshTimer = null;

function getRefreshInterval() {
  try {
    const raw = localStorage.getItem(REFRESH_STORAGE);
    if (raw !== null) {
      const value = Number(raw);
      if (Number.isFinite(value) && REFRESH_OPTIONS.includes(value)) return value;
    }
  } catch (_) {}
  return 30000;
}

function refreshIntervalLabel(ms) {
  if (!ms) return 'Автообновление выключено';
  if (ms >= 60000 && ms % 60000 === 0) {
    return 'Автообновление каждые ' + (ms / 60000) + ' мин';
  }
  return 'Автообновление каждые ' + Math.round(ms / 1000) + ' секунд';
}

function scheduleRefresh() {
  if (refreshTimer !== null) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  if (STATIC_MODE) {
    $('footer-mode').textContent = 'Статический снимок · автообновление отключено';
    return;
  }
  const ms = getRefreshInterval();
  if (!ms) {
    $('footer-mode').textContent = refreshIntervalLabel(0);
    return;
  }
  refreshTimer = setInterval(() => loadAll(true), ms);
  $('footer-mode').textContent = refreshIntervalLabel(ms);
}

function initStaticMode() {
  // Пункт 4.8: в снимке нет ни формы входа, ни индикатора сессии.
  hideAuthControls();
  const auditTab = document.querySelector('[data-tab="audit"]');
  if (auditTab) auditTab.classList.add('hidden');
  const notifTab = document.querySelector('[data-tab="notifications"]');
  if (notifTab) notifTab.classList.add('hidden');
  const reportsTab = document.querySelector('[data-tab="reports"]');
  if (reportsTab) reportsTab.classList.add('hidden');
  const intervalSelect = $('refresh-interval');
  if (intervalSelect) intervalSelect.classList.add('hidden');
  document.querySelectorAll('.export-group').forEach((node) => node.classList.add('hidden'));
  const problemBtn = $('device-problem-btn');
  if (problemBtn) {
    problemBtn.disabled = true;
    problemBtn.title = 'Метрика доступности недоступна в статическом снимке';
  }
  const note = $('static-note');
  note.textContent = 'Статический снимок дашборда: сформирован из того же шаблона, что и живой интерфейс. Данные встроены в файл, API не опрашивается.';
  note.classList.remove('hidden');
  $('footer-mode').textContent = 'Статический снимок · автообновление отключено';
  $('updated-at').textContent = 'Снимок';
}

bindControls();
if (STATIC_MODE) initStaticMode();
applyTheme(getStoredTheme() || systemTheme());
if (STATIC_MODE) {
  loadAll(false);
} else {
  // Пункт 4.8: сначала состояние серверной сессии, затем данные.
  checkSession().then(() => loadAll(false), () => loadAll(false));
}
scheduleRefresh();