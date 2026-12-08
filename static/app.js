'use strict';
const root = document.getElementById('app');
const state = { me: null, users: [], q: '', gateway: false, require2fa: false, recovery: 0, version: '',
  audit: { filter: '', q: '', offset: 0, limit: 25, total: 0, entries: [] } };
const API = '/_auth/api';
// When served at any URL outside /_auth/, we are the login gate in front of the proxied app.
const GATE = !location.pathname.startsWith('/_auth');

/* ---------- helpers ---------- */
const ICONS = {
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v6M14 11v6"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M16 7l3 3"/></svg>',
  out: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>',
  logo: '<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="var(--primary)"/><path d="M16 6l8 3v6c0 5-3.4 8.6-8 11-4.6-2.4-8-6-8-11V9z" fill="none" stroke="var(--on-primary)" stroke-width="2" stroke-linejoin="round"/><path d="M12.5 16l2.5 2.5 4.5-5" fill="none" stroke="var(--on-primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
};
const icon = n => { const s = document.createElement('span'); s.style.display = 'contents'; s.innerHTML = ICONS[n]; return s.firstChild; };

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(kid));
  return el;
}

async function api(method, url, body) {
  const r = await fetch(url, {
    method, credentials: 'same-origin',
    headers: { 'X-Requested-With': 'fetch', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok) { const e = new Error(data.error || 'Request failed (' + r.status + ')'); e.status = r.status; throw e; }
  return data;
}

function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), 3500);
}

function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('theme', t); } catch (e) {}
  document.cookie = 'hl_theme=' + t + '; Path=/; Max-Age=31536000; SameSite=Lax' + (location.protocol === 'https:' ? '; Secure' : '');
}

function themeSwitch() {
  const b = h('button', { class: 'switch', type: 'button', role: 'switch', title: 'Toggle dark mode' }, h('span', { class: 'knob' }));
  const paint = () => {
    const dark = document.documentElement.dataset.theme === 'dark';
    b.setAttribute('aria-checked', dark);
    b.setAttribute('aria-label', dark ? 'Dark mode on' : 'Dark mode off');
    b.firstChild.replaceChildren(icon(dark ? 'moon' : 'sun'));
  };
  b.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next); paint();
    if (state.me) api('POST', API + '/me/theme', { theme: next }).catch(() => {});  // remember per user
  });
  paint();
  return b;
}

function openDialog({ title, fields, submit, danger, onSubmit }) {
  const err = h('div', { class: 'err' });
  const btn = h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), type: 'submit' }, submit);
  const dlg = h('dialog');
  const form = h('form', { class: 'form', method: 'dialog' }, h('h2', null, title), fields, err,
    h('div', { class: 'dlg-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'), btn));
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    err.textContent = ''; btn.disabled = true;
    try { await onSubmit(); dlg.close(); } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
  });
  dlg.append(form);
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  const first = dlg.querySelector('input:not([readonly]):not([type=checkbox])');
  if (first) first.focus();
}

const initial = u => (u.display_name || u.username).trim().charAt(0).toUpperCase();
const fmtDateTime = ts => new Date(ts * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });
const fmtDate = ts => ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'Never';

/* ---------- login ---------- */
function setMe(d) {
  state.me = d.user; state.gateway = d.gateway; state.require2fa = !!d.require_2fa; state.recovery = d.recovery_remaining || 0; state.version = d.version || '';
}
async function reloadMe() { setMe(await api('GET', API + '/me')); await renderDashboard(); }

async function finishLogin(d) {
  if (d.user.theme) applyTheme(d.user.theme);
  if (GATE) return location.reload();           // now authenticated: the same URL is proxied to the app
  if (d.redirect) return location.replace(d.redirect);
  await reloadMe();
}

function loginShell(title, sub, form, focus) {
  root.replaceChildren(h('div', { class: 'login' },
    h('div', { class: 'corner' }, themeSwitch()),
    h('div', { class: 'card' },
      h('div', { class: 'logo' }, icon('logo'), 'Homelab Auth'),
      h('h1', null, title),
      h('p', { class: 'muted' }, sub),
      form)));
  if (focus) focus.focus();
}

function renderLogin(rd) {
  const err = h('div', { class: 'err', role: 'alert' });
  const user = h('input', { type: 'text', autocomplete: 'username', required: true, autocapitalize: 'none' });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Sign in');
  const form = h('form', { class: 'form' },
    h('label', null, 'Username', user), h('label', null, 'Password', pass), err, btn);
  form.addEventListener('submit', async ev => {
    ev.preventDefault(); err.textContent = ''; btn.disabled = true;
    try {
      const d = await api('POST', API + '/login', { username: user.value, password: pass.value, rd });
      if (d.mfa_required) return renderMfa(d.mfa_token, rd);
      await finishLogin(d);
    } catch (e) { err.textContent = e.message; pass.value = ''; pass.focus(); }
    finally { btn.disabled = false; }
  });
  loginShell('Welcome back', 'Sign in to continue', form, user);
}

function renderMfa(token, rd) {
  const err = h('div', { class: 'err', role: 'alert' });
  const code = h('input', { type: 'text', autocomplete: 'one-time-code', required: true, autocapitalize: 'none', spellcheck: false, placeholder: '123456', 'aria-label': 'Authentication code' });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Verify');
  const form = h('form', { class: 'form' },
    h('label', null, 'Authentication code', code,
      h('span', { class: 'hint' }, 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.')),
    err, btn, h('button', { class: 'btn ghost', type: 'button', onclick: () => renderLogin(rd) }, 'Back'));
  form.addEventListener('submit', async ev => {
    ev.preventDefault(); err.textContent = ''; btn.disabled = true;
    try { await finishLogin(await api('POST', API + '/login/2fa', { mfa_token: token, code: code.value, rd })); }
    catch (e) { err.textContent = e.message; code.value = ''; code.focus(); }
    finally { btn.disabled = false; }
  });
  loginShell('Two-factor authentication', 'Confirm it is you to continue', form, code);
}

/* ---------- dashboard ---------- */
async function renderDashboard() {
  const me = state.me;
  if (me.theme && me.theme !== document.documentElement.dataset.theme) applyTheme(me.theme);
  if (me.is_admin) await loadUsers();
  const top = h('header', { class: 'topbar' },
    h('div', { class: 'logo' }, icon('logo'), 'Homelab Auth'),
    h('div', { class: 'right' }, state.gateway ? h('a', { class: 'btn', href: '/' }, 'Open app') : null, themeSwitch(),
      h('div', { class: 'who' }, h('div', { class: 'avatar' }, initial(me)),
        h('div', { class: 'txt' }, h('div', { class: 'name' }, me.display_name || me.username), h('div', { class: 'sub' }, me.is_admin ? 'Administrator' : 'User'))),
      h('button', { class: 'btn', onclick: signOut }, icon('out'), 'Sign out')));

  const main = h('main');
  if (me.pw_default) {
    main.append(h('div', { class: 'banner' }, h('span', null, 'You are still using the default password. Please change it.'),
      h('button', { class: 'btn', onclick: ownPasswordDialog }, icon('key'), 'Change password')));
  }
  if (state.require2fa && !me.totp_enabled) {
    main.append(h('div', { class: 'banner' }, h('span', null, 'Two-factor authentication is required. Turn it on to access your apps.'),
      h('button', { class: 'btn', onclick: enable2faDialog }, icon('key'), 'Turn on')));
  }
  main.append(h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', null, 'My account'),
      h('button', { class: 'btn', onclick: ownPasswordDialog }, icon('key'), 'Change password')),
    h('div', { class: 'card-body kv' },
      kv('Username', me.username), kv('Name', me.display_name || '—'), kv('Email', me.email || '—'),
      kv('Groups', me.groups.length ? me.groups.join(', ') : '—'), kv('Last sign-in', fmtDate(me.last_login)))));
  main.append(twofaCard());
  if (me.is_admin) main.append(usersCard(), auditCard());
  const v = state.version;
  const footer = h('footer', { class: 'footer' }, 'Homelab Auth' + (v ? ' ' + (/^\d/.test(v) ? 'v' + v : v) : ''));
  root.replaceChildren(top, main, footer);
}
const kv = (k, v) => h('div', null, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v));

async function loadUsers() { state.users = (await api('GET', API + '/users')).users; }

async function signOut() { try { await api('POST', API + '/logout'); } catch (e) {} location.replace('/_auth/'); }

function usersCard() {
  const body = h('div', { class: 'table-wrap' });
  const search = h('input', { type: 'search', placeholder: 'Search users…', value: state.q, 'aria-label': 'Search users' });
  search.addEventListener('input', () => { state.q = search.value; paint(); });
  function paint() {
    const q = state.q.toLowerCase();
    const list = state.users.filter(u => !q || [u.username, u.display_name, u.email, ...u.groups].join(' ').toLowerCase().includes(q));
    if (!list.length) return body.replaceChildren(h('div', { class: 'empty' }, 'No users found'));
    body.replaceChildren(h('table', null,
      h('thead', null, h('tr', null, ['User', 'Email', 'Groups', 'Role', 'Status', 'Last sign-in', ''].map(t => h('th', null, t)))),
      h('tbody', null, list.map(u => h('tr', null,
        h('td', null, h('div', { class: 'person' }, h('div', { class: 'avatar' }, initial(u)),
          h('div', null, h('div', { class: 'n' }, u.display_name || u.username), h('div', { class: 'muted' }, '@' + u.username)))),
        h('td', null, u.email || '—'),
        h('td', null, u.groups.length ? u.groups.map(g => h('span', { class: 'chip' }, g)) : '—'),
        h('td', null, h('span', { class: u.is_admin ? 'role-admin' : '' }, u.is_admin ? 'Admin' : 'User'), u.totp_enabled ? h('span', { class: 'chip chip-gap', title: 'Two-factor authentication is on' }, '2FA') : null),
        h('td', null, h('span', { class: 'badge' }, h('span', { class: 'dot' + (u.disabled ? ' off' : '') }), u.disabled ? 'Disabled' : 'Active')),
        h('td', { class: 'muted' }, fmtDate(u.last_login)),
        h('td', { class: 'actions' },
          h('button', { class: 'btn sm ghost', title: 'Edit', 'aria-label': 'Edit ' + u.username, onclick: () => userDialog(u) }, icon('edit')),
          u.id === state.me.id ? null : h('button', { class: 'btn sm ghost danger', title: 'Delete', 'aria-label': 'Delete ' + u.username, onclick: () => deleteDialog(u) }, icon('trash'))))))));
  }
  paint();
  return h('section', { class: 'card', id: 'users-card' },
    h('div', { class: 'card-head' }, h('h2', null, 'Users'),
      h('div', { class: 'toolbar' }, search, h('button', { class: 'btn primary', onclick: () => userDialog(null) }, icon('plus'), 'Add user'))),
    body);
}

async function refresh() {
  await loadUsers();
  document.getElementById('users-card').replaceWith(usersCard());
  const a = document.getElementById('audit-card'); if (a) a.reload();   // changes just made show up in the log
}

function userDialog(u) {
  const edit = !!u;
  const f = {
    username: h('input', { type: 'text', value: edit ? u.username : '', readOnly: edit, required: true, autocapitalize: 'none', autocomplete: 'off' }),
    name: h('input', { type: 'text', value: edit ? u.display_name : '', autocomplete: 'off' }),
    email: h('input', { type: 'email', value: edit ? u.email : '', autocomplete: 'off' }),
    groups: h('input', { type: 'text', value: edit ? u.groups.join(', ') : '', autocomplete: 'off', placeholder: 'media, admins' }),
    password: h('input', { type: 'password', required: !edit, autocomplete: 'new-password', minLength: 8 }),
    admin: h('input', { type: 'checkbox', checked: edit && u.is_admin, disabled: edit && u.id === state.me.id }),
    disabled: h('input', { type: 'checkbox', checked: edit && u.disabled, disabled: edit && u.id === state.me.id }),
    reset2fa: edit && u.totp_enabled && u.id !== state.me.id ? h('input', { type: 'checkbox' }) : null
  };
  openDialog({
    title: edit ? 'Edit ' + u.username : 'Add user', submit: edit ? 'Save changes' : 'Create user',
    fields: [
      h('label', null, 'Username', f.username),
      h('label', null, 'Display name', f.name),
      h('label', null, 'Email', f.email),
      h('label', null, 'Groups', f.groups, h('span', { class: 'hint' }, 'Comma separated. Used for per-app access (e.g. ?group=media).')),
      h('label', null, edit ? 'New password' : 'Password', f.password, h('span', { class: 'hint' }, edit ? 'Leave blank to keep the current password. Minimum 8 characters.' : 'Minimum 8 characters.')),
      h('label', { class: 'check' }, f.admin, 'Administrator'),
      edit ? h('label', { class: 'check' }, f.disabled, 'Disabled (cannot sign in)') : null,
      f.reset2fa ? h('label', { class: 'check' }, f.reset2fa, 'Reset two-factor authentication (they must set it up again)') : null
    ],
    onSubmit: async () => {
      const payload = { display_name: f.name.value, email: f.email.value, groups: f.groups.value, is_admin: f.admin.checked };
      if (f.password.value) payload.password = f.password.value;
      if (f.reset2fa && f.reset2fa.checked) payload.reset_2fa = true;
      if (edit) { payload.disabled = f.disabled.checked; await api('PATCH', API + '/users/' + u.id, payload); }
      else { payload.username = f.username.value; await api('POST', API + '/users', payload); }
      toast(edit ? 'User updated' : 'User created');
      await refresh();
    }
  });
}

function deleteDialog(u) {
  openDialog({
    title: 'Delete user?', submit: 'Delete', danger: true,
    fields: h('p', { class: 'muted' }, 'This permanently removes @' + u.username + ' and signs them out everywhere.'),
    onSubmit: async () => { await api('DELETE', API + '/users/' + u.id); toast('User deleted'); await refresh(); }
  });
}

function ownPasswordDialog() {
  const cur = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  const nw = h('input', { type: 'password', required: true, minLength: 8, autocomplete: 'new-password' });
  const again = h('input', { type: 'password', required: true, minLength: 8, autocomplete: 'new-password' });
  openDialog({
    title: 'Change password', submit: 'Update password',
    fields: [h('label', null, 'Current password', cur), h('label', null, 'New password', nw, h('span', { class: 'hint' }, 'Minimum 8 characters.')), h('label', null, 'Repeat new password', again)],
    onSubmit: async () => {
      if (nw.value !== again.value) throw new Error('New passwords do not match');
      await api('POST', API + '/me/password', { current: cur.value, new: nw.value });
      state.me.pw_default = false; toast('Password updated'); await renderDashboard();
    }
  });
}

/* ---------- two-factor authentication ---------- */
function twofaCard() {
  const me = state.me, on = me.totp_enabled;
  const low = on && state.recovery <= 2;
  return h('section', { class: 'card', id: 'twofa-card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Two-factor authentication'),
        h('div', { class: 'muted small' }, 'Ask for a code from an authenticator app when you sign in')),
      h('span', { class: 'tag ' + (on ? 'ok' : '') }, on ? 'On' : 'Off')),
    h('div', { class: 'card-body row' },
      h('div', { class: 'muted' }, on
        ? (state.recovery + ' recovery code' + (state.recovery === 1 ? '' : 's') + ' left' + (low ? '. Consider generating new ones.' : ''))
        : 'Works with any authenticator app (Aegis, Google Authenticator, Authy, 1Password, Bitwarden…).'),
      h('div', { class: 'toolbar' }, on
        ? [h('button', { class: 'btn', onclick: recoveryDialog }, 'New recovery codes'),
           h('button', { class: 'btn danger', onclick: disable2faDialog }, 'Turn off')]
        : h('button', { class: 'btn primary', onclick: enable2faDialog }, icon('key'), 'Turn on'))));
}

function enable2faDialog() {
  const pw = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  openDialog({
    title: 'Turn on two-factor authentication', submit: 'Continue',
    fields: [h('p', { class: 'muted' }, 'Confirm your password to begin.'), h('label', null, 'Password', pw)],
    onSubmit: async () => { const d = await api('POST', API + '/me/2fa/setup', { password: pw.value }); setTimeout(() => scanDialog(d), 0); }
  });
}

function scanDialog(d) {
  const canvas = h('canvas', { class: 'qr', role: 'img', 'aria-label': 'QR code for your authenticator app' });
  let scanned = true;
  try { QR.draw(canvas, d.uri); } catch (e) { scanned = false; }
  const code = h('input', { type: 'text', required: true, autocomplete: 'one-time-code', maxLength: 7, placeholder: '123456', pattern: '[0-9 ]{6,7}' });
  code.setAttribute('inputmode', 'numeric');
  openDialog({
    title: 'Set up your authenticator app', submit: 'Verify and turn on',
    fields: [
      h('p', { class: 'muted' }, scanned ? 'Scan this QR code with your authenticator app, then enter the 6-digit code it shows.'
                                        : 'Enter this key in your authenticator app, then enter the 6-digit code it shows.'),
      scanned ? canvas : null,
      h('div', { class: 'muted small center' }, scanned ? 'Cannot scan? Type this key instead:' : 'Key:'),
      h('code', { class: 'secret' }, d.secret.match(/.{1,4}/g).join(' ')),
      h('label', null, 'Code', code)
    ],
    onSubmit: async () => {
      const r = await api('POST', API + '/me/2fa/enable', { code: code.value });
      await reloadMe();
      setTimeout(() => codesDialog(r.recovery_codes), 0);
    }
  });
}

function codesDialog(codes) {
  const text = codes.join('\n');
  const pre = h('pre', { class: 'codes' }, text);
  const copy = h('button', { class: 'btn', type: 'button', onclick: async () => {
    try { await navigator.clipboard.writeText(text); toast('Copied'); }
    catch (e) { const r = document.createRange(); r.selectNodeContents(pre); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); toast('Selected. Press Ctrl+C to copy'); }
  } }, 'Copy');
  const save = h('button', { class: 'btn', type: 'button', onclick: () => {
    const a = h('a', { href: URL.createObjectURL(new Blob(['Homelab Auth recovery codes for ' + state.me.username + '\n\n' + text + '\n'], { type: 'text/plain' })), download: 'homelab-auth-recovery-codes.txt' });
    document.body.append(a); a.click(); a.remove();
  } }, 'Download');
  openDialog({
    title: 'Save your recovery codes', submit: 'I have saved them',
    fields: [h('p', { class: 'muted' }, 'If you lose your authenticator app, each of these codes lets you sign in once. They will not be shown again.'),
             pre, h('div', { class: 'toolbar' }, copy, save)],
    onSubmit: async () => {}
  });
}

function reauthDialog({ title, submit, danger, hint, path, done }) {
  const pw = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  const code = h('input', { type: 'text', required: true, autocomplete: 'one-time-code', autocapitalize: 'none', spellcheck: false, placeholder: '123456 or a recovery code' });
  openDialog({
    title, submit, danger,
    fields: [h('p', { class: 'muted' }, hint), h('label', null, 'Password', pw),
             h('label', null, 'Authentication code', code, h('span', { class: 'hint' }, 'From your app, or one of your recovery codes.'))],
    onSubmit: async () => { const r = await api('POST', API + path, { password: pw.value, code: code.value }); await reloadMe(); setTimeout(() => done(r), 0); }
  });
}
const disable2faDialog = () => reauthDialog({ title: 'Turn off two-factor authentication', submit: 'Turn off', danger: true,
  hint: 'Your account will be protected by your password only.', path: '/me/2fa/disable', done: () => toast('Two-factor authentication is off') });
const recoveryDialog = () => reauthDialog({ title: 'New recovery codes', submit: 'Generate',
  hint: 'This replaces all of your existing recovery codes.', path: '/me/2fa/recovery', done: r => codesDialog(r.recovery_codes) });

/* ---------- audit log ---------- */
const AUDIT_LABELS = {
  'login.success': ['Signed in', 'ok'], 'login.failed': ['Login failed', 'bad'], 'login.blocked': ['Login blocked', 'bad'],
  'logout': ['Signed out', ''], 'password.change': ['Password changed', ''], 'user.create': ['User created', ''],
  'user.update': ['User updated', ''], 'user.delete': ['User deleted', 'bad'], 'audit.clear': ['Log cleared', 'warn'],
  '2fa.enable': ['2FA enabled', 'ok'], '2fa.disable': ['2FA disabled', 'warn'], '2fa.recovery': ['Recovery codes renewed', '']
};

function auditCard() {
  const A = state.audit;
  const body = h('div', { class: 'table-wrap' });
  const pager = h('div', { class: 'pager' });
  const sel = h('select', { 'aria-label': 'Filter events', onchange: () => { A.filter = sel.value; A.offset = 0; load(); } },
    [['', 'All events'], ['failed', 'Failed logins'], ['login', 'Sign-ins & sign-outs'], ['user', 'User changes']]
      .map(([v, t]) => h('option', { value: v, selected: v === A.filter }, t)));
  const search = h('input', { type: 'search', placeholder: 'Search IP, user, details…', value: A.q, 'aria-label': 'Search audit log' });
  let timer;
  search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { A.q = search.value; A.offset = 0; load(); }, 300); });

  async function load() {
    try {
      const qs = new URLSearchParams({ limit: A.limit, offset: A.offset, filter: A.filter, q: A.q });
      const d = await api('GET', API + '/audit?' + qs);
      A.entries = d.entries; A.total = d.total;
      if (!d.entries.length && d.total && A.offset) { A.offset = Math.floor((d.total - 1) / A.limit) * A.limit; return load(); }
      paint();
    } catch (e) { body.replaceChildren(h('div', { class: 'empty' }, e.message)); pager.replaceChildren(); }
  }

  function paint() {
    if (!A.entries.length) {
      body.replaceChildren(h('div', { class: 'empty' }, A.q || A.filter ? 'No matching entries' : 'The audit log is empty'));
      return pager.replaceChildren();
    }
    body.replaceChildren(h('table', null,
      h('thead', null, h('tr', null, ['Time', 'Event', 'User', 'Target', 'IP address', 'Details'].map(t => h('th', null, t)))),
      h('tbody', null, A.entries.map(e => {
        const [label, kind] = AUDIT_LABELS[e.action] || [e.action, ''];
        return h('tr', null,
          h('td', { class: 'muted' }, fmtDateTime(e.ts)),
          h('td', null, h('span', { class: 'tag ' + kind }, label)),
          h('td', null, e.actor || '—'),
          h('td', null, e.target || '—'),
          h('td', { class: 'mono' }, e.ip || '—'),
          h('td', { class: 'wrap muted' }, e.detail || '—'));
      }))));
    const from = A.offset + 1, to = A.offset + A.entries.length;
    pager.replaceChildren(
      h('span', { class: 'muted' }, from + '–' + to + ' of ' + A.total),
      h('div', { class: 'toolbar' },
        h('button', { class: 'btn sm', disabled: A.offset === 0, onclick: () => { A.offset = Math.max(0, A.offset - A.limit); load(); } }, 'Newer'),
        h('button', { class: 'btn sm', disabled: to >= A.total, onclick: () => { A.offset += A.limit; load(); } }, 'Older')));
  }

  function clearDialog() {
    openDialog({
      title: 'Clear audit log?', submit: 'Clear logs', danger: true,
      fields: h('p', { class: 'muted' }, 'This permanently deletes all ' + A.total + ' audit entries. The clearing itself will be recorded.'),
      onSubmit: async () => { const r = await api('DELETE', API + '/audit'); toast(r.removed + ' entries removed'); A.offset = 0; await load(); }
    });
  }

  const sec = h('section', { class: 'card', id: 'audit-card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Audit log'), h('div', { class: 'muted small' }, 'Sign-ins, failed attempts and account changes')),
      h('div', { class: 'toolbar' }, sel, search,
        h('button', { class: 'btn', onclick: () => load() }, 'Refresh'),
        h('button', { class: 'btn danger', onclick: clearDialog }, icon('trash'), 'Clear logs'))),
    body, pager);
  sec.reload = load;
  load();
  return sec;
}

/* ---------- boot ---------- */
(async function boot() {
  const rd = new URLSearchParams(location.search).get('rd') || '';
  if (GATE) return renderLogin('');
  try {
    const d = await api('GET', API + '/me' + (rd ? '?rd=' + encodeURIComponent(rd) : ''));
    if (d.redirect) return location.replace(d.redirect);
    setMe(d); await renderDashboard();
  } catch (e) {
    if (e.status === 401) renderLogin(rd);
    else root.replaceChildren(h('div', { class: 'login' }, h('div', { class: 'card' }, e.message)));
  }
})();
