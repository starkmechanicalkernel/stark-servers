// Stark Servers — the manager's web page. No libraries; everything is built with DOM calls (no innerHTML with data).
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.
'use strict';

const app = document.getElementById('app');
let me = null, timer = null;

// ---------- helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: 'same-origin',
    headers: { 'x-stark': '1', ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  // A session that ends while you're using the page sends you back to sign in (only once, not on the first check).
  if (r.status === 401 && me && path !== '/api/login') { me = null; go('#/login'); throw new Error(data.error || 'sign in first'); }
  if (!r.ok) throw new Error(data.error || `error ${r.status}`);
  return data;
}
const pct = x => x == null ? '–' : Math.round(x * 100) + '%';
const gb = b => b == null ? '–' : (b / 1e9).toFixed(b < 1e10 ? 1 : 0) + ' GB';
function ago(t) { if (!t) return 'never'; const s = Math.max(0, Date.now() / 1000 - t); if (s < 60) return 'just now'; if (s < 3600) return Math.floor(s / 60) + ' min ago'; if (s < 86400) return Math.floor(s / 3600) + ' h ago'; return Math.floor(s / 86400) + ' d ago'; }
function dur(s) { if (s == null) return '–'; const d = Math.floor(s / 86400), hr = Math.floor(s % 86400 / 3600); return d ? `${d} d ${hr} h` : `${hr} h ${Math.floor(s % 3600 / 60)} min`; }
const when = t => t ? new Date(t * 1000).toLocaleString() : '';
const bar = (x, hot) => h('div', { class: 'bar' + (hot ? ' hot' : '') }, h('i', { style: null, 'data-w': x }));
function sizeBars(root) { root.querySelectorAll('.bar i').forEach(i => { i.style.width = Math.min(100, Math.max(0, (+i.dataset.w || 0) * 100)) + '%'; }); }
const can = role => me && ({ owner: 3, admin: 2, viewer: 1 }[me.role] >= { owner: 3, admin: 2, viewer: 1 }[role]);
function show(...nodes) { app.replaceChildren(...nodes); sizeBars(app); }
function errorBox(e) { return h('p', { class: 'err', role: 'alert' }, e.message || String(e)); }

function confirmRun(title, text, cmd, yes = 'Run') {
  const d = document.getElementById('confirm');
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-text').textContent = text;
  const pre = document.getElementById('confirm-cmd');
  pre.hidden = !cmd; pre.textContent = cmd || '';
  document.getElementById('confirm-yes').textContent = yes;
  d.returnValue = '';
  d.showModal();
  return new Promise(res => d.addEventListener('close', () => res(d.returnValue === 'yes'), { once: true }));
}

// ---------- routing ----------
function go(hash) { if (location.hash !== hash) location.hash = hash; else route(); }
window.addEventListener('hashchange', route);
async function route() {
  clearInterval(timer); timer = null;
  const [, page, id] = (location.hash || '#/').split('/');
  if (!me) { try { me = await api('GET', '/api/me'); } catch { me = null; } }
  document.getElementById('top').hidden = !me;
  if (!me) return loginPage();
  document.querySelectorAll('[data-min]').forEach(a => { a.hidden = !can(a.dataset.min); });
  document.querySelectorAll('[data-nav]').forEach(a => a.toggleAttribute('aria-current', a.dataset.nav === (page || 'servers') || (page === 'server' && a.dataset.nav === 'servers')));
  updateAlertCount();
  try {
    if (page === 'server' && id) return await serverPage(+id);
    if (page === 'add') return await addPage();
    if (page === 'alerts') return await alertsPage();
    if (page === 'log') return await logPage();
    if (page === 'settings') return await settingsPage();
    if (page === 'job' && id) return await jobPage(+id);
    return await listPage();
  } catch (e) { show(errorBox(e)); }
}
async function updateAlertCount() {
  try { const a = await api('GET', '/api/alerts'); document.getElementById('alert-count').textContent = a.filter(x => !x.closed).length || ''; } catch {}
}
document.getElementById('signout').addEventListener('click', async () => { try { await api('POST', '/api/logout'); } catch {} me = null; go('#/login'); });

// ---------- pages ----------
function loginPage() {
  // Shown only when this app is connected to Stark ID.
  const sso = h('p', { class: 'alt-sign', hidden: true }, h('a', { class: 'button-like', href: '/auth/stark-id/start' }, 'Sign in with Stark ID'));
  fetch('/auth/stark-id/enabled').then(r => r.json()).then(j => { sso.hidden = !j.enabled; }).catch(() => {});
  const name = h('input', { id: 'n', autocomplete: 'username', required: true });
  const pass = h('input', { id: 'p', type: 'password', autocomplete: 'current-password', required: true });
  const msg = h('div');
  const form = h('form', { class: 'login', onsubmit: async e => {
    e.preventDefault(); msg.replaceChildren();
    try { me = await api('POST', '/api/login', { name: name.value.trim(), password: pass.value }); go('#/'); }
    catch (err) { msg.replaceChildren(errorBox(err)); pass.value = ''; pass.focus(); }
  } }, h('h1', {}, 'Stark ', h('i', {}, 'Servers')), h('p', { class: 'muted' }, 'Sign in to manage your servers.'),
    h('label', { for: 'n' }, 'Name'), name, h('label', { for: 'p' }, 'Password'), pass, msg, h('button', { type: 'submit' }, 'Sign in'), sso);
  show(form); name.focus();
}

async function listPage() {
  const render = list => {
    const rows = list.map(s => {
      const hot = (s.disk || 0) >= 0.9;
      return h('a', { class: 'srv', href: `#/server/${s.id}` },
        h('span', { class: 'dot' + (s.online ? ' on' : '') + (s.alerts ? ' alert' : ''), title: s.online ? 'online' : 'offline' }),
        h('div', {}, h('b', {}, s.name), h('small', {}, s.online ? (s.os || s.hostname || '') : `offline · seen ${ago(s.last_seen)}`)),
        h('div', { class: 'hide-s' }, h('span', { class: 'num' }, s.cpu == null ? '–' : Math.round(s.cpu) + '%'), bar((s.cpu || 0) / 100)),
        h('div', { class: 'hide-s' }, h('span', { class: 'num' }, pct(s.mem)), bar(s.mem || 0)),
        h('div', {}, h('span', { class: 'num' }, pct(s.disk)), bar(s.disk || 0, hot)),
        h('span', { class: 'num hide-s' }, s.online ? dur(s.uptime) : '–'),
        h('span', {}, s.alerts ? h('span', { class: 'tag bad' }, s.alerts + (s.alerts > 1 ? ' alerts' : ' alert')) : s.online ? h('span', { class: 'tag' }, 'OK') : h('span', { class: 'tag' }, 'offline')));
    });
    const online = list.filter(s => s.online).length;
    show(h('div', { class: 'row' }, h('h1', { style: null }, 'Servers'), h('span', { class: 'muted' }, `${online} of ${list.length} online`)),
      h('p', { class: 'lead' }, 'Every server you manage, updated every few seconds.'),
      list.length ? h('div', { class: 'servers' },
        h('div', { class: 'srv head' }, h('span'), h('span', {}, 'Server'), h('span', { class: 'hide-s' }, 'CPU'), h('span', { class: 'hide-s' }, 'Memory'), h('span', {}, 'Disk'), h('span', { class: 'hide-s' }, 'Uptime'), h('span', {}, 'Status')), rows)
        : h('p', { class: 'empty' }, 'No servers yet. Add your first one to start.'),
      can('admin') ? h('div', { class: 'row' }, h('button', { onclick: () => go('#/add') }, 'Add a server')) : '');
  };
  render(await api('GET', '/api/servers'));
  timer = setInterval(async () => { try { render(await api('GET', '/api/servers')); } catch {} }, 4000);
}

function spark(history) {
  const W = 600, H = 70;
  if (!history || history.length < 2) return h('p', { class: 'muted' }, 'Collecting data…');
  const n = history.length, x = i => (i / (n - 1)) * W;
  const line = (f) => history.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${(H - 2 - f(p) * (H - 4)).toFixed(1)}`).join(' ');
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('class', 'spark');
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'CPU and memory over the last minutes');
  for (const [cls, f] of [['cpu', p => p[1] / 100], ['mem', p => p[2]]]) {
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', line(p => Math.min(1, Math.max(0, f(p))))); path.setAttribute('class', cls); svg.append(path);
  }
  return h('div', {}, svg, h('p', { class: 'legend' }, 'Solid line: CPU · dotted line: memory · last 10 minutes'));
}

async function serverPage(id) {
  let s = await api('GET', `/api/servers/${id}`);
  const out = h('div');
  const runAction = async (action, title, text, cmd) => {
    if (!await confirmRun(title, text, cmd)) return;
    try { const r = await api('POST', `/api/servers/${id}/actions`, { action }); go(`#/job/${r.job}`); }
    catch (e) { out.replaceChildren(errorBox(e)); }
  };
  const render = () => {
    const m = s.metrics;
    const facts = h('div', { class: 'facts' },
      h('div', { class: 'fact' }, h('span', {}, 'Status'), h('b', {}, s.online ? 'Online' : 'Offline')),
      h('div', { class: 'fact' }, h('span', {}, 'CPU'), h('b', {}, s.cpu == null ? '–' : Math.round(s.cpu) + '%')),
      h('div', { class: 'fact' }, h('span', {}, 'Memory'), h('b', {}, m ? `${gb(m.mem_used)} / ${gb(m.mem_total)}` : '–')),
      h('div', { class: 'fact' }, h('span', {}, 'Load'), h('b', {}, m ? m.load.map(x => x.toFixed(2)).join(' ') : '–')),
      h('div', { class: 'fact' }, h('span', {}, 'Uptime'), h('b', {}, s.online ? dur(s.uptime) : '–')));
    const disks = m && m.disks.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Disk'), h('th', {}, 'Used'), h('th', {}, 'Size'), h('th', {}, ''))),
      h('tbody', {}, m.disks.map(d => h('tr', {}, h('td', { class: 'mono' }, d.mount), h('td', { class: 'num' }, `${gb(d.used)} (${pct(d.used / d.total)})`), h('td', { class: 'num' }, gb(d.total)), h('td', { style: null }, bar(d.used / d.total, d.used / d.total >= 0.9)))))) : h('p', { class: 'muted' }, s.online ? 'Waiting for data…' : 'Offline.');
    const svcs = !m ? '' : !m.services_supported ? h('p', { class: 'muted' }, 'This system has no systemd, so services aren\'t tracked.')
      : h('div', {},
        m.failed_services.length ? h('table', {}, h('tbody', {}, m.failed_services.map(sv => h('tr', {}, h('td', { class: 'mono' }, sv), h('td', {}, h('span', { class: 'tag bad' }, 'failed')),
          h('td', {}, can('admin') && s.online ? h('button', { class: 'small', onclick: () => runAction({ kind: 'restart-service', name: sv }, `Restart ${sv}?`, 'The service is stopped and started again.', `systemctl restart ${sv}`) }, 'Restart') : ''))))) : h('p', { class: 'muted' }, 'No failed services.'),
        m.watched.length ? h('table', {}, h('tbody', {}, m.watched.map(([sv, st]) => h('tr', {}, h('td', { class: 'mono' }, sv), h('td', {}, h('span', { class: 'tag' + (st === 'active' ? '' : ' bad') }, st)),
          h('td', {}, can('admin') && s.online ? h('button', { class: 'small', onclick: () => runAction({ kind: 'restart-service', name: sv }, `Restart ${sv}?`, 'The service is stopped and started again.', `systemctl restart ${sv}`) }, 'Restart') : ''))))) : '');
    const svcInput = h('input', { placeholder: 'Service name, e.g. nginx', 'aria-label': 'Service name' });
    const cmdInput = h('input', { placeholder: s.allow_commands ? 'A command, e.g. df -h' : 'Commands are turned off on this server', disabled: !s.allow_commands, 'aria-label': 'Command' });
    const actions = can('admin') && s.online ? h('div', {},
      h('h3', {}, 'Actions'),
      h('div', { class: 'actions' },
        h('button', { class: 'ghost', onclick: () => runAction({ kind: 'update-packages' }, 'Update packages?', 'Installs all available updates for this server\'s software.', '') }, 'Update packages'),
        h('button', { class: 'ghost', onclick: () => runAction({ kind: 'cleanup' }, 'Free disk space?', 'Removes old packages and caches, and trims system logs to 14 days.', '') }, 'Free disk space'),
        h('button', { class: 'danger', onclick: () => runAction({ kind: 'reboot' }, `Reboot ${s.name}?`, 'The server restarts. It will be offline for a minute or two.', '', 'Reboot') }, 'Reboot')),
      h('div', { class: 'cmd' }, svcInput, h('button', { class: 'ghost', onclick: () => { const n = svcInput.value.trim(); if (n) runAction({ kind: 'restart-service', name: n }, `Restart ${n}?`, 'The service is stopped and started again.', `systemctl restart ${n}`); } }, 'Restart service')),
      h('div', { class: 'cmd' }, cmdInput, h('button', { class: 'ghost', disabled: !s.allow_commands, onclick: () => { const c = cmdInput.value.trim(); if (c) runAction({ kind: 'command', line: c }, 'Run this command?', `It runs on ${s.name} as the agent's user, and is logged.`, c); } }, 'Run'))) : '';
    const jobs = s.jobs.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'What'), h('th', {}, 'Who'), h('th', {}, 'When'), h('th', {}, 'Result'))),
      h('tbody', {}, s.jobs.map(j => h('tr', {}, h('td', {}, h('a', { href: `#/job/${j.id}` }, j.label)), h('td', {}, j.user || ''), h('td', { class: 'muted' }, ago(j.created)), h('td', {}, h('span', { class: 'tag' + (j.status === 'ok' || j.status === 'running' ? '' : ' bad') }, j.status === 'ok' ? 'done' : j.status))))))
      : h('p', { class: 'muted' }, 'Nothing run yet.');
    const admin = can('admin') ? h('div', { class: 'row', style: null },
      h('button', { class: 'small', onclick: async () => { const n = prompt('New name for this server:', s.name); if (n && n.trim()) { try { await api('POST', `/api/servers/${id}/rename`, { name: n.trim() }); s = await api('GET', `/api/servers/${id}`); render(); } catch (e) { out.replaceChildren(errorBox(e)); } } } }, 'Rename'),
      h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove ${s.name}?`, 'It disappears from Stark Servers and its agent is disconnected. You can add it again later with a new join code.', '', 'Remove')) { try { await api('DELETE', `/api/servers/${id}`); go('#/'); } catch (e) { out.replaceChildren(errorBox(e)); } } } }, 'Remove server')) : '';
    show(h('p', {}, h('a', { href: '#/' }, '← All servers')),
      h('h1', {}, s.name),
      h('p', { class: 'lead' }, [s.info ? `${s.info.os} · ${s.info.arch} · ${s.info.cpus} CPUs` : (s.os || ''), s.hostname ? ` · ${s.hostname}` : '', s.online ? '' : ` · last seen ${ago(s.last_seen)}`].join('')),
      s.open_alerts.length ? h('div', {}, s.open_alerts.map(a => h('p', { class: 'err' }, a.message, h('span', { class: 'muted' }, ` · since ${ago(a.opened)}`)))) : '',
      out, facts, h('h3', {}, 'Activity'), spark(s.history), h('h3', {}, 'Disks'), disks, h('h3', {}, 'Services'), svcs, actions,
      h('h3', {}, 'Recent jobs'), jobs, h('h3', {}, 'Manage'), admin,
      h('p', { class: 'muted', style: null }, `Agent ${s.version || '–'} · commands ${s.allow_commands ? 'allowed' : 'off'} · added ${when(s.created)}`));
  };
  render();
  timer = setInterval(async () => {
    if (document.activeElement && document.activeElement.tagName === 'INPUT') return; // don't wipe what you're typing
    try { s = await api('GET', `/api/servers/${id}`); render(); } catch {}
  }, 5000);
}

async function jobPage(id) {
  const render = j => show(h('p', {}, h('a', { href: `#/server/${j.server}` }, '← Back to the server')),
    h('h1', {}, j.label), h('p', { class: 'lead' }, `Started by ${j.user || '?'} · ${when(j.created)}`),
    h('p', { class: j.status === 'failed' || j.status === 'interrupted' ? 'err' : 'ok' },
      j.status === 'running' ? 'Running…' : j.status === 'ok' ? 'Finished successfully.' : j.status === 'failed' ? `Failed${j.exit != null ? ` (exit code ${j.exit})` : ''}.` : 'Interrupted.',
      j.note ? ` ${j.note}` : ''),
    h('pre', { class: 'out', 'aria-live': 'polite' }, j.output || (j.status === 'running' ? 'Waiting for output…' : '(no output)')));
  let j = await api('GET', `/api/jobs/${id}`);
  render(j);
  if (j.status === 'running') timer = setInterval(async () => {
    try { j = await api('GET', `/api/jobs/${id}`); render(j); const pre = app.querySelector('pre.out'); pre.scrollTop = pre.scrollHeight; if (j.status !== 'running') clearInterval(timer); } catch {}
  }, 1000);
}

async function addPage() {
  const name = h('input', { placeholder: 'e.g. Web server', 'aria-label': 'Server name' });
  const out = h('div');
  show(h('p', {}, h('a', { href: '#/' }, '← All servers')), h('h1', {}, 'Add a server'),
    h('p', { class: 'lead' }, 'Make a one-time join code, then run one command on the server. The agent connects out to this manager, so the server needs no open ports.'),
    h('div', { class: 'cmd' }, name, h('button', { onclick: async () => {
      try {
        const r = await api('POST', '/api/join-codes', { name: name.value.trim() || null });
        out.replaceChildren(
          h('h3', {}, 'Join code'), h('p', { class: 'code' }, r.code), h('p', { class: 'muted' }, `Works once, until ${when(r.expires)}.`),
          h('h3', {}, '1. Install Stark Servers on the server'), h('pre', { class: 'out' }, 'curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-servers/main/install.sh | sh'),
          h('h3', {}, '2. Join (run as root to manage services and updates)'), h('pre', { class: 'out' }, r.command),
          h('p', { class: 'muted' }, 'Add --allow-commands to let admins run their own commands, and --watch nginx to watch a service.'),
          h('h3', {}, '3. Keep it running'), h('pre', { class: 'out' }, 'stark-servers agent-service | sudo tee /etc/systemd/system/stark-servers-agent.service\nsudo systemctl daemon-reload && sudo systemctl enable --now stark-servers-agent'));
      } catch (e) { out.replaceChildren(errorBox(e)); }
    } }, 'Make join code')), out);
}

async function alertsPage() {
  const list = await api('GET', '/api/alerts');
  const open = list.filter(a => !a.closed), closed = list.filter(a => a.closed);
  const table = rows => h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'Problem'), h('th', {}, 'Since'), h('th', {}, 'Resolved'))),
    h('tbody', {}, rows.map(a => h('tr', {}, h('td', {}, h('a', { href: `#/server/${a.server}` }, a.server_name)), h('td', {}, a.message), h('td', { class: 'muted' }, when(a.opened)), h('td', { class: 'muted' }, a.closed ? when(a.closed) : '')))));
  show(h('h1', {}, 'Alerts'), h('p', { class: 'lead' }, 'A server that goes offline, a disk over 90% full, or a service that fails. Set an alert address in Settings to get them in Slack, Discord or another chat.'),
    h('h3', {}, `Open (${open.length})`), open.length ? table(open) : h('p', { class: 'muted' }, 'Nothing needs attention.'),
    h('h3', {}, 'Recently resolved'), closed.length ? table(closed.slice(0, 50)) : h('p', { class: 'muted' }, 'None yet.'));
  timer = setInterval(async () => { try { await alertsPage(); } catch {} }, 15000);
}

async function logPage() {
  const rows = await api('GET', '/api/audit');
  show(h('h1', {}, 'Log'), h('p', { class: 'lead' }, 'Everything people and servers did here: sign-ins, actions, changes.'),
    h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What'))),
      h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'muted' }, when(r.ts)), h('td', {}, r.user || ''), h('td', {}, r.what))))));
}

async function settingsPage() {
  const msg = h('div');
  const oldp = h('input', { type: 'password', placeholder: 'Current password', autocomplete: 'current-password', 'aria-label': 'Current password' });
  const newp = h('input', { type: 'password', placeholder: 'New password (10+ characters)', autocomplete: 'new-password', 'aria-label': 'New password' });
  const parts = [h('h1', {}, 'Settings'), h('p', { class: 'lead' }, `Signed in as ${me.name} (${me.role}).`), msg,
    h('h3', {}, 'Your password'), h('div', { class: 'cmd' }, oldp, newp, h('button', { onclick: async () => {
      try { await api('POST', '/api/me/password', { old: oldp.value, new: newp.value }); me = null; go('#/login'); } catch (e) { msg.replaceChildren(errorBox(e)); }
    } }, 'Change'))];
  if (can('owner')) {
    const st = await api('GET', '/api/settings');
    const hook = h('input', { value: st.webhook || '', placeholder: 'https://hooks.slack.com/… or a Discord webhook', 'aria-label': 'Alert address' });
    parts.push(h('h3', {}, 'Alert address'), h('p', { class: 'muted' }, 'Alerts are posted here. Works with Slack, Discord, Mattermost and most chat webhooks.'),
      h('div', { class: 'cmd' }, hook,
        h('button', { onclick: async () => { try { await api('PUT', '/api/settings', { webhook: hook.value }); msg.replaceChildren(h('p', { class: 'ok' }, 'Saved.')); } catch (e) { msg.replaceChildren(errorBox(e)); } } }, 'Save'),
        h('button', { class: 'ghost', onclick: async () => { try { await api('POST', '/api/settings/test'); msg.replaceChildren(h('p', { class: 'ok' }, 'Test alert sent.')); } catch (e) { msg.replaceChildren(errorBox(e)); } } }, 'Test')));
    const users = await api('GET', '/api/users');
    const uname = h('input', { placeholder: 'Name', 'aria-label': 'New user name' });
    const urole = h('select', { 'aria-label': 'Role' }, h('option', { value: 'viewer' }, 'Viewer: can look'), h('option', { value: 'admin' }, 'Admin: can run actions'), h('option', { value: 'owner' }, 'Owner: everything'));
    parts.push(h('h3', {}, 'People'),
      h('table', {}, h('tbody', {}, users.map(u => h('tr', {}, h('td', {}, u.name), h('td', {}, h('span', { class: 'tag' }, u.role)), h('td', { class: 'muted' }, `added ${when(u.created)}`),
        h('td', {}, u.name === me.name ? '' : h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove ${u.name}?`, 'They can no longer sign in.', '', 'Remove')) { try { await api('DELETE', `/api/users/${u.id}`); settingsPage(); } catch (e) { msg.replaceChildren(errorBox(e)); } } } }, 'Remove')))))),
      h('div', { class: 'cmd' }, uname, urole, h('button', { onclick: async () => {
        try { const r = await api('POST', '/api/users', { name: uname.value.trim(), role: urole.value }); await settingsPage(); app.querySelector('div').replaceChildren(h('p', { class: 'ok' }, `${r.name} can sign in with the temporary password `, h('b', { class: 'mono' }, r.password), '. Give it to them privately; they should change it.')); } catch (e) { msg.replaceChildren(errorBox(e)); }
      } }, 'Add person')));
  }
  show(...parts);
}

route();
