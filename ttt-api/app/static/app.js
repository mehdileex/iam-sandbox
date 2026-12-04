/* iam-sandbox frontend — vanilla JS, no build step */
'use strict';

const TTT = location.origin;                 // simulated TTT API Symfony
const IAM = 'http://localhost:8000';         // IAM Python
const ADMIN_EMAIL = 'admin@ir.example';
const ADMIN_PASSWORD = 'Sandbox-Admin-123!';

const state = {
  accessToken: null,
  refreshToken: null,
  expiresAt: null,      // ms epoch
  user: null,
  adminToken: null,     // admin session token for /ttt-api/admin/*
  exchanges: [],        // inspector
  scenarios: [],
};

/* ---------- helpers ---------- */
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const now = () => Date.now();

const REDACT_KEYS = new Set(['password','new_password','client_secret','secret','secret_hash','password_hash','token','access_token','refresh_token','authorization','api_key','x-api-key','private_key','activation_token']);
const JWT_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
function sanitize(o) {
  if (Array.isArray(o)) return o.map(sanitize);
  if (o && typeof o === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(o)) out[k] = REDACT_KEYS.has(k.toLowerCase()) ? '***REDACTED***' : sanitize(v);
    return out;
  }
  if (typeof o === 'string') return o.replace(JWT_RE, '***JWT-REDACTED***');
  return o;
}

function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.style.display = 'block';
  clearTimeout(t._t); t._t = setTimeout(() => (t.style.display = 'none'), 2200);
}

/* ---------- tabs ---------- */
document.querySelectorAll('nav.side button').forEach((b) => {
  b.addEventListener('click', () => {
    document.querySelectorAll('nav.side button').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    document.querySelectorAll('.tab').forEach((t) => (t.style.display = 'none'));
    $('tab-' + b.dataset.tab).style.display = 'block';
    if (b.dataset.tab === 'inspector') renderInspector();
    if (b.dataset.tab === 'users') loadUsers();
    if (b.dataset.tab === 'profiles') loadProfiles();
    if (b.dataset.tab === 'roles') loadRoles();
    if (b.dataset.tab === 'tenants') loadTenants();
    if (b.dataset.tab === 'service') loadServiceAccounts();
    if (b.dataset.tab === 'settings') { loadCfg(); loadAdminState(); }
    if (b.dataset.tab === 'authz') loadPermMap();
  });
});

/* ---------- HTTP + inspector ---------- */
async function api(url, { method = 'GET', body, token, raw = false } = {}) {
  const headers = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers['authorization'] = 'Bearer ' + token;
  const start = performance.now();
  let resp, data, errText;
  try {
    resp = await fetch(url, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await resp.text();
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  } catch (e) {
    errText = String(e);
  }
  const duration = performance.now() - start;
  const record = {
    seq: state.exchanges.length + 1,
    initiated_by: 'TTT Admin frontend',
    to: url.startsWith(TTT + '/ttt-api') ? 'TTT API Symfony (simulated)' : (url.startsWith(IAM) ? 'IAM Python' : 'other'),
    transport: 'http',
    request: { method, url, headers: sanitize(headers), body: sanitize(body ?? null) },
    response: { status: resp ? resp.status : null, body: sanitize(errText ? { error: errText } : data) },
    duration_ms: Math.round(duration * 100) / 100,
    note: 'direct browser call',
  };
  state.exchanges.push(record);
  renderInspector();
  if (raw) return { ok: resp?.ok, status: resp?.status, data, error: errText };
  return data;
}

function renderInspector() {
  const list = $('ins-list'); if (!list) return;
  $('ins-count').textContent = `${state.exchanges.length} exchanges`;
  list.innerHTML = state.exchanges.map(renderHop).join('');
  list.querySelectorAll('.ex-head').forEach((h) => h.addEventListener('click', () => h.parentElement.classList.toggle('open')));
  if ($('ins-autoscroll').checked) window.scrollTo(0, document.body.scrollHeight);
}

function badgeFor(status) {
  if (status == null) return '<span class="badge err">ERR</span>';
  if (status >= 500) return `<span class="badge err">${status}</span>`;
  if (status >= 400) return `<span class="badge warn">${status}</span>`;
  return `<span class="badge ok">${status}</span>`;
}

function renderHop(h) {
  const req = h.request || {}; const resp = h.response || {};
  const flags = [];
  if (h.jwt_validated_by) flags.push(`<span class="tag">JWT ✓ ${esc(h.jwt_validated_by)}</span>`);
  if (h.permission_checked_by) flags.push(`<span class="tag">perm ✓ ${esc(h.permission_checked_by)}</span>`);
  if (h.error_handled_by) flags.push(`<span class="tag">err ⚑ ${esc(h.error_handled_by)}</span>`);
  flags.push(`<span class="tag">${esc(h.transport || 'http')}</span>`);
  return `<div class="ex">
    <div class="ex-head">
      <span class="seq">#${h.seq}</span>
      ${badgeFor(resp.status)}
      <span class="method">${esc(req.method || '')}</span>
      <span class="route">${esc((req.url || '').replace(TTT, '').replace(IAM, 'IAM'))}</span>
      <span class="muted small">${esc(h.initiated_by || '')} → ${esc(h.to || '')}</span>
      <span class="spacer"></span><span class="muted small">${h.duration_ms ?? 0} ms</span>
    </div>
    <div class="ex-body">
      <div class="flags">${flags.join('')}</div>
      ${h.note ? `<div class="note">${esc(h.note)}</div>` : ''}
      <div class="ex-cols">
        <div><h3>request</h3><pre class="json">${esc(JSON.stringify(sanitize(req), null, 2))}</pre></div>
        <div><h3>response</h3><pre class="json">${esc(JSON.stringify(sanitize(resp), null, 2))}</pre></div>
      </div>
    </div></div>`;
}

$('ins-clear').addEventListener('click', () => { state.exchanges = []; renderInspector(); });

/* ---------- JWT ---------- */
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  try { return decodeURIComponent(escape(atob(s))); } catch { try { return atob(s); } catch { return ''; } }
}
function decodeJwt(token) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) return null;
  try {
    return { header: JSON.parse(b64urlDecode(parts[0])), payload: JSON.parse(b64urlDecode(parts[1])), signature: parts[2], raw: { header: parts[0], payload: parts[1], signature: parts[2] } };
  } catch { return null; }
}

function renderJwt(token) {
  const out = $('jwt-out'); const roles = $('jwt-roles');
  const d = decodeJwt(token);
  if (!d) { out.innerHTML = '<p class="muted">Not a valid JWT (header.payload.signature).</p>'; roles.innerHTML = ''; return; }
  const p = d.payload;
  const expMs = (p.exp || 0) * 1000;
  const ttl = Math.max(0, Math.round((expMs - now()) / 1000));
  out.innerHTML = `
    <div class="card"><h3>Header</h3><pre class="json">${esc(JSON.stringify(d.header, null, 2))}</pre></div>
    <div class="card"><h3>Payload (claims)</h3><pre class="json">${esc(JSON.stringify(p, null, 2))}</pre></div>
    <div class="card"><h3>Encoded</h3>
      <div class="jwt-part jwt-h">${esc(d.raw.header)}</div><div class="muted small">.</div>
      <div class="jwt-part jwt-p">${esc(d.raw.payload)}</div><div class="muted small">.</div>
      <div class="jwt-part jwt-s">${esc(d.raw.signature.slice(0, 24))}…</div></div>
    <div class="card"><h3>Expiration</h3>
      <div>iat: ${p.iat ? new Date(p.iat * 1000).toISOString() : '—'}</div>
      <div>exp: ${p.exp ? new Date(p.exp * 1000).toISOString() : '—'}</div>
      <div>valid for <b>${ttl}s</b> from now · signature verified server-side (RS256/JWKS)</div></div>`;
  roles.innerHTML = `<h3>Roles</h3>${(p.roles || []).map((r) => `<span class="tag aptitude">${esc(r)}</span>`).join('') || '<span class="muted small">none</span>'}
    <span class="muted small">kind=${esc(p.kind || '')} profile=${esc(p.profile || '')} tid=${esc(p.tid || '')}</span>`;
}

$('jwt-decode').addEventListener('click', () => renderJwt($('jwt-input').value.trim()));

/* countdown */
setInterval(() => {
  const el = $('countdown'); if (!el) return;
  if (!state.expiresAt) { el.textContent = '—'; el.className = 'countdown'; return; }
  const secs = Math.max(0, Math.round((state.expiresAt - now()) / 1000));
  const m = String(Math.floor(secs / 60)).padStart(2, '0'); const s = String(secs % 60).padStart(2, '0');
  el.textContent = `${m}:${s}`;
  el.className = 'countdown ' + (secs === 0 ? 'expired' : secs < 60 ? 'warn' : 'safe');
}, 250);

/* ---------- login simulator ---------- */
function applyTokens(data) {
  state.accessToken = data.access_token;
  state.refreshToken = data.refresh_token;
  state.expiresAt = now() + (data.expires_in || 0) * 1000;
  state.user = data.user;
  $('token-view').value = data.access_token || '';
  $('jwt-input').value = data.access_token || '';
  renderJwt(data.access_token);
  $('session-info').innerHTML = `Logged in as <b>${esc(data.user?.email || '')}</b><br>
    profile=<b>${esc(data.user?.profile_slug || '')}</b> status=${esc(data.user?.status || '')}<br>
    roles: ${(data.user?.roles || []).map((r) => `<span class="tag aptitude">${esc(r)}</span>`).join('') || '<span class="muted">none</span>'}`;
  renderJwtIntoTokenView();
}

function renderJwtIntoTokenView() {}

$('btn-login').addEventListener('click', async () => {
  const r = await api(TTT + '/ttt-api/backoffice/login', { method: 'POST', body: { email: $('login-email').value, password: $('login-password').value, tenant: $('login-tenant').value } });
  if (r.result && r.result.access_token) { applyTokens(r.result); toast('logged in'); }
  else toast('login failed: ' + JSON.stringify(r.result || r).slice(0, 120));
  renderExchangesInto('scen-exchanges', r.exchanges || []);
});

$('btn-refresh').addEventListener('click', async () => {
  if (!state.refreshToken) return toast('no refresh token');
  const r = await api(TTT + '/ttt-api/backoffice/refresh', { method: 'POST', body: { refresh_token: state.refreshToken } });
  if (r.result && r.result.access_token) { applyTokens(r.result); toast('token refreshed (rotated)'); }
  else toast('refresh failed');
});

$('btn-logout').addEventListener('click', async () => {
  if (state.refreshToken) await api(TTT + '/ttt-api/backoffice/logout', { method: 'POST', body: { refresh_token: state.refreshToken } });
  state.accessToken = state.refreshToken = state.expiresAt = state.user = null;
  $('token-view').value = ''; $('session-info').textContent = 'Not logged in.'; $('countdown').textContent = '—';
  toast('logged out; refresh token revoked');
});

$('btn-me').addEventListener('click', async () => {
  const r = await api(IAM + '/auth/me', { token: state.accessToken });
  toast('GET /auth/me → ' + (r ? JSON.stringify(r).slice(0, 100) : 'error'));
});

/* ---------- scenarios ---------- */
async function loadScenarios() {
  const r = await api(TTT + '/ttt-api/scenarios', { raw: true });
  state.scenarios = r.data?.scenarios || [];
  $('scen-list').innerHTML = state.scenarios.map((s) => `
    <div class="card"><h4>${esc(s.title)}</h4><p>${esc(s.description)}</p>
    <button class="btn small primary" data-scen="${esc(s.name)}">Run scenario</button></div>`).join('');
  document.querySelectorAll('[data-scen]').forEach((b) => b.addEventListener('click', () => runScenario(b.dataset.scen, b)));
}

async function runScenario(name, btn) {
  if (btn) { btn.disabled = true; btn.textContent = 'Running…'; }
  const before = state.exchanges.length;
  const r = await api(TTT + '/ttt-api/scenarios/' + name, { method: 'POST', body: {} , raw: true });
  const data = r.data || {};
  // merge server-recorded hops into inspector (replace the browser-level meta hop)
  const serverHops = data.exchanges || [];
  state.exchanges.splice(before, 1); // drop our wrapper record; keep server hops
  state.exchanges.push(...serverHops.map((h) => ({ ...h, seq: 0 })));
  renumber(); renderInspector();
  renderExchangesInto('scen-exchanges', serverHops);
  toast(`${name}: ${data.ok ? 'ok' : 'finished'}`);
  if (btn) { btn.disabled = false; btn.textContent = 'Run scenario'; }
}

function renumber() { state.exchanges.forEach((h, i) => (h.seq = i + 1)); }

function renderExchangesInto(elId, hops) {
  const el = $(elId); if (!el) return;
  el.innerHTML = hops.length ? hops.map(renderHop).join('') : '<span class="muted">no exchanges</span>';
  el.querySelectorAll('.ex-head').forEach((h) => h.addEventListener('click', () => h.parentElement.classList.toggle('open')));
}

/* ---------- password reset ---------- */
$('fp-send').addEventListener('click', async () => {
  const r = await api(IAM + '/auth/forgot-password', { method: 'POST', body: { email: $('fp-email').value, tenant: 'ir' } });
  $('fp-out').textContent = JSON.stringify(r, null, 2);
});
$('rs-send').addEventListener('click', async () => {
  const r = await api(IAM + '/auth/reset-password', { method: 'POST', body: { token: $('rs-token').value, new_password: $('rs-password').value } });
  $('rs-out').textContent = JSON.stringify(r, null, 2);
});

/* ---------- admin (through simulated TTT API) ---------- */
async function adminApi(path, { method = 'GET', body } = {}) {
  if (!state.adminToken) { toast('login as admin first'); return null; }
  return api(TTT + '/ttt-api/admin/' + path, { method, body, token: state.adminToken });
}

async function loadAdminState() {
  $('adm-status').textContent = state.adminToken ? 'admin logged in' : 'not logged in';
}
$('adm-login').addEventListener('click', async () => {
  const r = await api(TTT + '/ttt-api/backoffice/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, tenant: 'ir' } });
  if (r.result?.access_token) { state.adminToken = r.result.access_token; toast('admin logged in'); }
  else toast('admin login failed');
  loadAdminState();
});

/* ---- users ---- */
async function loadUsers() {
  const q = $('u-q').value.trim();
  const role = $('u-role').value; const status = $('u-status').value;
  const params = new URLSearchParams(); if (q) params.set('q', q); if (status) params.set('status', status);
  const r = await adminApi('users' + (params.toString() ? '?' + params : ''));
  let users = r?.result || [];
  if (role) users = users.filter((u) => (u.roles || []).includes(role));
  $('u-count').textContent = users.length + ' users';
  $('u-table').querySelector('tbody').innerHTML = users.map((u) => `<tr>
    <td>${esc(u.email)}</td><td>${esc(u.full_name)}</td><td>${esc(u.profile_slug)}</td>
    <td>${(u.roles || []).map((x) => `<span class="tag aptitude">${esc(x)}</span>`).join('') || '<span class="muted">—</span>'}</td>
    <td><span class="badge ${u.status === 'active' ? 'ok' : u.status === 'disabled' ? 'err' : 'warn'}">${esc(u.status)}</span></td>
    <td><button class="btn small" data-prof="${esc(u.id)}">change profile</button>
        <button class="btn small ${u.status === 'disabled' ? 'primary' : 'danger'}" data-toggle="${esc(u.id)}" data-status="${esc(u.status)}">${u.status === 'disabled' ? 'enable' : 'disable'}</button></td></tr>`).join('');
  $('u-table').querySelectorAll('[data-toggle]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.dataset.toggle; const act = b.dataset.status === 'disabled' ? 'activate' : 'deactivate';
    await adminApi(`users/${id}/${act}`, { method: 'POST' }); loadUsers();
  }));
  $('u-table').querySelectorAll('[data-prof]').forEach((b) => b.addEventListener('click', async () => {
    const slug = prompt('profile slug or id'); if (!slug) return;
    await adminApi(`users/${b.dataset.prof}/profile`, { method: 'PUT', body: { profile: slug } }); loadUsers();
  }));
}
$('u-reload').addEventListener('click', loadUsers);
$('u-q').addEventListener('input', () => { clearTimeout(window._uq); window._uq = setTimeout(loadUsers, 300); });
$('u-role').addEventListener('change', loadUsers);
$('u-status').addEventListener('change', loadUsers);
$('u-create').addEventListener('click', async () => {
  const body = { email: $('u-email').value, full_name: $('u-name').value, profile: $('u-profile').value, status: $('u-newstatus').value, send_activation_email: true };
  if ($('u-password').value) body.password = $('u-password').value;
  const r = await adminApi('users', { method: 'POST', body });
  if (r) toast('user created'); loadUsers();
});

async function loadProfileOptions() {
  const r = await adminApi('profiles');
  const profiles = r?.result || [];
  const opts = profiles.map((p) => `<option value="${esc(p.id)}">${esc(p.slug)}</option>`).join('');
  $('u-profile').innerHTML = opts;
  const rolesSel = $('u-role');
  const roleNames = [...new Set(profiles.flatMap((p) => p.roles))].sort();
  rolesSel.innerHTML = '<option value="">any role/aptitude</option>' + roleNames.map((x) => `<option>${esc(x)}</option>`).join('');
}

/* ---- profiles ---- */
async function loadProfiles() {
  const r = await adminApi('profiles');
  const profiles = r?.result || [];
  $('p-list').innerHTML = profiles.map((p) => `<div class="card">
    <div class="row"><b>${esc(p.name)}</b><span class="muted small">${esc(p.slug)}</span><span class="spacer"></span><span class="muted small">${p.user_count} users</span></div>
    <div class="muted small">${esc(p.description)}</div>
    <h3>Roles</h3><div id="roles-${esc(p.id)}">${p.roles.map((x) => `<span class="tag aptitude">${esc(x)}</span>`).join('')}</div>
    <div class="row tight" style="margin-top:8px"><input id="addrole-${esc(p.id)}" placeholder="role name"/><button class="btn small" data-addrole="${esc(p.id)}">add role</button><button class="btn small danger" data-rmerol="${esc(p.id)}">remove role</button></div>
    <pre class="json" id="prolerr-${esc(p.id)}" style="display:none"></pre></div>`).join('');
  profiles.forEach((p) => {
    const el = document.querySelector(`[data-addrole="${p.id}"]`);
    el?.addEventListener('click', async () => { await setProfileRoles(p.id, [...p.roles, document.getElementById('addrole-' + p.id).value.trim()].filter(Boolean)); });
    document.querySelector(`[data-rmerol="${p.id}"]`)?.addEventListener('click', async () => { const name = prompt('role name to remove'); if (name) await setProfileRoles(p.id, p.roles.filter((x) => x !== name)); });
  });
}
async function setProfileRoles(id, roles) {
  // through simulated TTT API so TTT's aptitude-removal guard applies
  const r = await api(TTT + '/ttt-api/admin/profiles/' + id + '/roles', { method: 'PUT', body: { roles }, token: state.adminToken });
  const errEl = document.getElementById('prolerr-' + id);
  if (r?.detail) { if (errEl) { errEl.style.display = 'block'; errEl.textContent = JSON.stringify(r, null, 2); } toast(r.detail); }
  else { toast('roles updated'); }
  loadProfiles();
}
$('p-create').addEventListener('click', async () => { await adminApi('profiles', { method: 'POST', body: { slug: $('p-slug').value, name: $('p-name').value, description: $('p-desc').value, tenant: 'ir', roles: [] } }); loadProfiles(); });

/* ---- roles ---- */
async function loadRoles() {
  const r = await adminApi('roles');
  const roles = r?.result || [];
  $('r-table').querySelector('tbody').innerHTML = roles.map((x) => `<tr><td>${esc(x.name)}</td><td>${esc(x.label)}</td>
    <td>${x.is_aptitude ? '<span class="badge ok">aptitude</span>' : '<span class="muted">—</span>'}</td><td class="muted small">${esc(x.description)}</td>
    <td><button class="btn small danger" data-rdel="${esc(x.id)}">delete</button></td></tr>`).join('');
  $('r-table').querySelectorAll('[data-rdel]').forEach((b) => b.addEventListener('click', async () => { await adminApi('roles/' + b.dataset.rdel, { method: 'DELETE' }); loadRoles(); }));
}
$('r-create').addEventListener('click', async () => { await adminApi('roles', { method: 'POST', body: { name: $('r-name').value, label: $('r-label').value || $('r-name').value, is_aptitude: $('r-aptitude').checked } }); loadRoles(); });

/* ---- tenants ---- */
async function loadTenants() {
  const r = await adminApi('tenants');
  const tenants = r?.result || [];
  $('t-table').querySelector('tbody').innerHTML = tenants.map((t) => `<tr><td>${esc(t.slug)}</td><td>${esc(t.name)}</td><td>${esc(t.kind)}</td><td class="muted small">${esc(t.id)}</td></tr>`).join('');
}
$('t-create').addEventListener('click', async () => { await adminApi('tenants', { method: 'POST', body: { slug: $('t-slug').value, name: $('t-name').value, kind: $('t-kind').value } }); loadTenants(); });

/* ---- service accounts ---- */
async function loadServiceAccounts() {
  const r = await adminApi('service-accounts');
  const sas = r?.result || [];
  $('sa-table').querySelector('tbody').innerHTML = sas.map((sa) => `<tr><td class="mono">${esc(sa.client_id)}</td><td>${esc(sa.name)}</td>
    <td>${(sa.scopes || []).map((x) => `<span class="tag">${esc(x)}</span>`).join('')}</td><td>${sa.active}</td>
    <td><button class="btn small" data-rotate="${esc(sa.id)}">rotate secret</button></td></tr>`).join('');
  $('sa-table').querySelectorAll('[data-rotate]').forEach((b) => b.addEventListener('click', async () => {
    const rr = await adminApi(`service-accounts/${b.dataset.rotate}/rotate-secret`, { method: 'POST' });
    if (rr?.result) { $('sa-created').style.display = 'block'; $('sa-created').textContent = JSON.stringify(rr.result, null, 2); }
    loadServiceAccounts();
  }));
}
$('sa-create').addEventListener('click', async () => {
  const scopes = $('sa-scopes').value.split(',').map((s) => s.trim()).filter(Boolean);
  const r = await adminApi('service-accounts', { method: 'POST', body: { name: $('sa-name').value, client_id: $('sa-client-id').value || undefined, scopes, tenant: 'ir' } });
  if (r?.result) { $('sa-created').style.display = 'block'; $('sa-created').textContent = JSON.stringify(r.result, null, 2) + '\n\n# secret shown ONCE'; }
  loadServiceAccounts();
});

/* ---- settings ---- */
async function loadCfg() {
  const r = await api(TTT + '/ttt-api/config', { raw: true });
  const cfg = r.data || {};
  $('cfg-latency').value = cfg.latency_ms ?? 0;
  $('cfg-failure').value = cfg.iam_failure_mode ?? 'none';
  $('cfg-iam-up').checked = cfg.iam_available !== false;
  $('cfg-view').textContent = JSON.stringify(sanitize(cfg), null, 2);
  // IAM runtime TTL (IAM /auth/config)
  const iamCfg = await api(IAM + '/auth/config', { token: state.adminToken, raw: true });
  if (iamCfg.data?.access_token_ttl_seconds) $('cfg-ttl').value = iamCfg.data.access_token_ttl_seconds;
}
$('cfg-save').addEventListener('click', async () => {
  await api(TTT + '/ttt-api/config', { method: 'PUT', body: { latency_ms: +$('cfg-latency').value, iam_failure_mode: $('cfg-failure').value, iam_available: $('cfg-iam-up').checked } });
  loadCfg(); toast('saved');
});
$('cfg-reload').addEventListener('click', loadCfg);
$('cfg-ttl-save').addEventListener('click', async () => {
  const r = await api(IAM + '/auth/config', { method: 'PUT', token: state.adminToken, body: { access_token_ttl_seconds: +$('cfg-ttl').value } });
  toast(r?.detail ? 'failed: ' + JSON.stringify(r) : 'token TTL applied'); loadCfg();
});

/* ---- endpoint authorization ---- */
async function loadPermMap() {
  const r = await api(TTT + '/ttt-api/permission-map', { raw: true });
  $('az-map').textContent = JSON.stringify(r.data?.permission_map || {}, null, 2);
}
$('az-run').addEventListener('click', async () => {
  const token = $('az-token').value.trim() || state.accessToken;
  const r = await api(TTT + '/ttt-api/authorize', { method: 'POST', body: { token, method: $('az-method').value, endpoint: $('az-endpoint').value, universe: $('az-universe').value || undefined } });
  const allowed = r.allowed;
  $('az-result').innerHTML = `<div class="card"><div class="row"><span class="badge ${allowed ? 'ok' : 'err'}">${allowed ? 'ALLOWED' : 'DENIED'}</span>
    <span class="badge ${r.status >= 400 ? 'err' : 'ok'}">simulated HTTP ${esc(r.status)}</span><b>${esc(r.code)}</b></div>
    <pre class="json">${esc(JSON.stringify(r.steps || [], null, 2))}</pre></div>` + renderHopsHtml(r.exchanges || []);
});

function renderHopsHtml(hops) {
  const div = document.createElement('div'); div.innerHTML = hops.map(renderHop).join('');
  const s = div.innerHTML; return s;
}

/* ---------- health ---------- */
async function checkHealth() {
  try { const r = await fetch(TTT + '/ttt-api/health'); const d = await r.json(); $('pill-ttt').textContent = 'TTT-API ok'; $('pill-ttt').className = 'pill ok'; }
  catch { $('pill-ttt').textContent = 'TTT-API down'; $('pill-ttt').className = 'pill err'; }
  try { const r = await fetch(IAM + '/health'); const d = await r.json(); $('pill-iam').textContent = 'IAM ok'; $('pill-iam').className = 'pill ok'; }
  catch { $('pill-iam').textContent = 'IAM down'; $('pill-iam').className = 'pill err'; }
}
$('ttt-docs').addEventListener('click', (e) => { e.preventDefault(); window.open(TTT + '/docs'); });

/* ---------- boot ---------- */
(async function boot() {
  await checkHealth(); setInterval(checkHealth, 5000);
  await loadScenarios();
  // admin auto-login for management tabs (synthetic sandbox)
  try {
    const r = await api(TTT + '/ttt-api/backoffice/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, tenant: 'ir' } });
    if (r.result?.access_token) state.adminToken = r.result.access_token;
  } catch {}
  await loadProfileOptions();
  renderInspector();
})();
