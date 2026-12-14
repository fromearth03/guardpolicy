'use strict';

const byId = id => document.getElementById(id);
const dateTime = new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'short'});
const secretNames = {gemini_api_key: 'Gemini API key', github_token: 'GitHub token', webhook_secret: 'Webhook secret'};
const settingNames = {
  llm_models: 'Model order', llm_daily_cap: 'Daily request cap', llm_timeout_seconds: 'Request timeout',
  llm_cooldown_minutes: 'Cool-down', auto_merge: 'Automatic merge', scan_interval_seconds: 'Scan interval',
};
const limits = {
  llm_daily_cap: [1, 500], llm_timeout_seconds: [10, 300], llm_cooldown_minutes: [0, 1440], scan_interval_seconds: [60, 86400],
};
const modelPattern = /^[a-z0-9.-]{3,60}$/;
let session = null;
let config = null;
let models = [];
let policyChecked = null;

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined && text !== null) item.textContent = text;
  if (className) item.className = className;
  return item;
}

function when(value) {
  const date = value ? new Date(value) : null;
  return date && !Number.isNaN(date.getTime()) ? dateTime.format(date) : 'never';
}

function message(text, tone = 'warn') {
  const box = byId('admin-message');
  box.textContent = text || '';
  box.dataset.tone = tone;
  box.hidden = !text;
}

class ApiError extends Error {
  constructor(status, body) {
    super(body?.error || `Request failed (${status})`);
    this.status = status;
    this.body = body;
  }
}

async function api(path, {method = 'GET', body} = {}) {
  const headers = {Accept: 'application/json'};
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    if (session?.csrf) headers['X-CSRF-Token'] = session.csrf;
  }
  const response = await fetch('/admin/api/' + path, {
    method, headers, credentials: 'same-origin', cache: 'no-store',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (response.status === 401) {
    showGate('Your session ended. Sign in again to continue.');
    throw new ApiError(401, data);
  }
  if (!response.ok) throw new ApiError(response.status, data);
  return data;
}

function showGate(detail, disabled = false) {
  byId('admin-app').hidden = true;
  byId('sign-out').hidden = true;
  byId('admin-user').hidden = true;
  byId('admin-gate').hidden = false;
  byId('gate-detail').textContent = detail;
  byId('gate-login').hidden = disabled;
}

function showUser() {
  const user = byId('admin-user');
  const initial = node('span', (session.login || '?').slice(0, 1).toUpperCase(), 'avatar');
  initial.setAttribute('aria-hidden', 'true');
  user.replaceChildren(initial, node('span', session.login));
  user.hidden = false;
  byId('sign-out').hidden = false;
}

/* Tabs */
const tabs = [...document.querySelectorAll('.admin-tab')];
function selectTab(tab, focus = false) {
  for (const item of tabs) {
    const active = item === tab;
    item.setAttribute('aria-selected', String(active));
    item.tabIndex = active ? 0 : -1;
    byId(item.getAttribute('aria-controls')).hidden = !active;
  }
  if (focus) tab.focus();
  history.replaceState(null, '', '#' + tab.id.slice(2));
  if (tab.id === 't-audit') loadAudit();
}
for (const tab of tabs) {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', event => {
    const step = {ArrowRight: 1, ArrowLeft: -1}[event.key];
    if (!step) return;
    event.preventDefault();
    selectTab(tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length], true);
  });
}

/* Field errors */
function clearErrors(form) {
  for (const item of form.querySelectorAll('[data-error]')) item.textContent = '';
  for (const item of form.querySelectorAll('[aria-invalid]')) item.removeAttribute('aria-invalid');
}

function showErrors(form, fields) {
  for (const [key, text] of Object.entries(fields || {})) {
    const target = form.querySelector(`[data-error="${CSS.escape(key)}"]`);
    if (target) target.textContent = text;
    form.querySelector(`[name="${CSS.escape(key)}"]`)?.setAttribute('aria-invalid', 'true');
  }
}

function saveState(form, text, tone = 'neutral') {
  const state = form.querySelector('.save-state');
  if (!state) return;
  state.textContent = text;
  state.dataset.tone = tone;
}

/* Settings */
function renderModels() {
  const list = byId('model-list');
  list.replaceChildren(...models.map((name, index) => {
    const row = node('li', undefined, 'model-row');
    const rank = node('span', String(index + 1).padStart(2, '0'), 'model-rank');
    const label = node('code', name);
    const actions = node('span', undefined, 'model-actions');
    const button = (text, label, disabled, action) => {
      const item = node('button', text, 'icon-button');
      item.type = 'button';
      item.disabled = disabled;
      item.setAttribute('aria-label', label);
      item.addEventListener('click', action);
      return item;
    };
    actions.append(
      button('↑', `Move ${name} up`, index === 0, () => { [models[index - 1], models[index]] = [models[index], models[index - 1]]; renderModels(); }),
      button('↓', `Move ${name} down`, index === models.length - 1, () => { [models[index + 1], models[index]] = [models[index], models[index + 1]]; renderModels(); }),
      button('×', `Remove ${name}`, models.length === 1, () => { models.splice(index, 1); renderModels(); }),
    );
    row.append(rank, label, actions);
    return row;
  }));
  byId('model-add').disabled = models.length >= 5;
}

byId('model-add').addEventListener('click', () => {
  const input = byId('model-new');
  const name = input.value.trim().toLowerCase();
  const error = document.querySelector('[data-error="llm_models"]');
  if (!modelPattern.test(name)) { error.textContent = 'Use the model id, for example gemini-2.5-flash.'; return; }
  if (models.includes(name)) { error.textContent = 'That model is already in the list.'; return; }
  error.textContent = '';
  models.push(name);
  input.value = '';
  renderModels();
});
byId('model-new').addEventListener('keydown', event => {
  if (event.key === 'Enter') { event.preventDefault(); byId('model-add').click(); }
});

function appliesText(key) {
  return config?.applies?.[key] === 'restart' ? 'Takes effect after the agent restarts.' : 'Takes effect on the next run.';
}

function renderConfig() {
  const {settings, llm_usage: usage = {}, secrets = {}} = config;
  models = [...(settings.llm_models || [])];
  renderModels();
  for (const form of [byId('repair-form'), byId('agent-form')]) {
    for (const input of form.querySelectorAll('input[name]')) {
      if (!(input.name in settings)) continue;
      if (input.type === 'checkbox') input.checked = Boolean(settings[input.name]);
      else input.value = settings[input.name];
    }
  }
  for (const item of document.querySelectorAll('[data-applies]')) item.textContent = appliesText(item.dataset.applies);
  const cap = usage.cap || settings.llm_daily_cap || 0;
  const used = usage.attempts || 0;
  byId('usage-date').textContent = usage.date ? `UTC day ${usage.date}` : '';
  byId('usage-bar').style.width = cap ? Math.min(100, used / cap * 100) + '%' : '0';
  byId('usage-bar').dataset.full = String(cap > 0 && used >= cap);
  byId('usage-text').replaceChildren(node('strong', String(used)), ` of ${cap} requests used`);
  const cooldown = usage.cooldown_until && new Date(usage.cooldown_until) > new Date();
  byId('usage-cooldown').textContent = cooldown ? `Paused after failures until ${when(usage.cooldown_until)}.` : 'Not paused.';
  for (const form of document.querySelectorAll('.secret-form')) {
    const info = secrets[form.dataset.secret] || {};
    const status = form.querySelector('.secret-status');
    status.textContent = info.set
      ? ['Set', info.hint ? `ends in ${info.hint.replace(/^…/, '')}` : '', info.updated_at ? `changed ${when(info.updated_at)}` : ''].filter(Boolean).join(' · ')
      : 'Not set';
    status.dataset.tone = info.set ? 'neutral' : 'warn';
  }
}

function collect(form) {
  const values = {};
  for (const input of form.querySelectorAll('input[name]')) {
    if (input.type === 'checkbox') values[input.name] = input.checked;
    else if (input.type === 'number') values[input.name] = input.value === '' ? NaN : Number(input.value);
  }
  return values;
}

function checkLimits(values) {
  const errors = {};
  for (const [key, value] of Object.entries(values)) {
    const range = limits[key];
    if (range && (!Number.isInteger(value) || value < range[0] || value > range[1])) {
      errors[key] = `Enter a whole number from ${range[0]} to ${range[1]}.`;
    }
  }
  return errors;
}

async function saveSettings(form, values) {
  clearErrors(form);
  const errors = checkLimits(values);
  if (Object.keys(errors).length) { showErrors(form, errors); saveState(form, 'Fix the highlighted fields.', 'warn'); return; }
  const changed = Object.fromEntries(Object.entries(values)
    .filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(config.settings[key])));
  if (!Object.keys(changed).length) { saveState(form, 'No changes to save.'); return; }
  saveState(form, 'Saving…');
  try {
    config = await api('config', {method: 'PUT', body: {settings: changed}});
    renderConfig();
    saveState(form, 'Saved. ' + Object.keys(changed).map(key => settingNames[key] || key).join(', ') + ' updated.', 'good');
  } catch (error) {
    if (error.status === 422) showErrors(form, error.body?.fields);
    saveState(form, error.message, 'warn');
  }
}

byId('repair-form').addEventListener('submit', event => {
  event.preventDefault();
  saveSettings(event.currentTarget, {llm_models: [...models], ...collect(event.currentTarget)});
});
byId('agent-form').addEventListener('submit', event => {
  event.preventDefault();
  saveSettings(event.currentTarget, collect(event.currentTarget));
});

/* Secrets: write only */
for (const form of document.querySelectorAll('.secret-form')) {
  const name = form.dataset.secret;
  const input = form.querySelector('input[name="value"]');
  const result = form.querySelector('.test-result');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    clearErrors(form);
    if (!input.value.trim()) { showErrors(form, {value: 'Enter the new value first.'}); return; }
    try {
      await api(`secrets/${name}`, {method: 'PUT', body: {value: input.value.trim()}});
      input.value = '';
      config = await api('config');
      renderConfig();
      if (result) result.textContent = '';
      message(`${secretNames[name]} replaced.`, 'good');
    } catch (error) {
      showErrors(form, {value: error.status === 422 ? (error.body?.fields?.value || 'This value has the wrong format.') : error.message});
    }
  });
  form.querySelector('[data-action="test"]')?.addEventListener('click', async event => {
    const button = event.currentTarget;
    button.disabled = true;
    result.dataset.tone = 'neutral';
    result.textContent = 'Testing with one small request…';
    try {
      const body = input.value.trim() ? {value: input.value.trim()} : {};
      const test = await api(`secrets/${name}/test`, {method: 'POST', body});
      result.dataset.tone = test.ok ? 'good' : 'warn';
      result.textContent = test.ok ? `Key works. ${test.model} answered in ${test.elapsed_ms} ms.`
        : `Key test failed: ${test.error || 'no answer'}.`;
    } catch (error) {
      result.dataset.tone = 'warn';
      result.textContent = error.status === 429 ? 'Wait a few seconds between tests.' : error.message;
    } finally {
      button.disabled = false;
    }
  });
}

/* Policy editor */
const policyText = byId('policy-text');
function renderGutter(errorLines = new Set()) {
  const count = policyText.value.split('\n').length;
  const gutter = byId('policy-gutter');
  gutter.replaceChildren(...Array.from({length: count}, (_, index) => {
    const line = node('span', String(index + 1));
    if (errorLines.has(index + 1)) line.className = 'has-error';
    return line;
  }));
  gutter.scrollTop = policyText.scrollTop;
}
policyText.addEventListener('input', () => {
  policyChecked = null;
  byId('policy-save').disabled = true;
  byId('policy-state').textContent = 'Changed. Check the rules before saving.';
  renderGutter();
});
policyText.addEventListener('scroll', () => { byId('policy-gutter').scrollTop = policyText.scrollTop; });
policyText.addEventListener('keydown', event => {
  if (event.key !== 'Tab' || event.shiftKey) return;
  event.preventDefault();
  policyText.setRangeText('  ', policyText.selectionStart, policyText.selectionEnd, 'end');
  policyText.dispatchEvent(new Event('input'));
});

function renderRules(rules) {
  byId('policy-rules').replaceChildren(...(rules || []).map(rule => {
    const item = node('li', undefined, 'rule-row');
    item.append(node('span', String(rule.number).padStart(2, '0'), 'rule-number'), node('span', rule.name));
    return item;
  }));
}

function renderPolicy(policy) {
  policyText.value = policy.text || '';
  byId('policy-meta').textContent = `${policy.source === 'custom' ? 'Custom policy' : 'Default policy'} · ${(policy.rules || []).length} rules · changed ${when(policy.updated_at)}`;
  byId('policy-diagnostics').replaceChildren();
  byId('policy-summary').textContent = 'Current saved rules.';
  renderRules(policy.rules);
  renderGutter();
  policyChecked = null;
  byId('policy-save').disabled = true;
  byId('policy-state').textContent = '';
}

async function checkPolicy() {
  const text = policyText.value;
  byId('policy-state').textContent = 'Checking with the policy parser…';
  try {
    const result = await api('policy/validate', {method: 'POST', body: {text}});
    const diagnostics = result.diagnostics || [];
    byId('policy-diagnostics').replaceChildren(...diagnostics.map(item => {
      const row = node('li', undefined, 'diagnostic');
      const jump = node('button', `Line ${item.line}${item.column ? ':' + item.column : ''}`, 'diagnostic-line');
      jump.type = 'button';
      jump.addEventListener('click', () => jumpTo(item.line));
      row.append(jump, node('span', item.message));
      return row;
    }));
    renderRules(result.rules);
    renderGutter(new Set(diagnostics.map(item => item.line)));
    byId('policy-summary').textContent = result.valid
      ? `Valid. ${(result.rules || []).length} rules parsed.`
      : `${diagnostics.length} ${diagnostics.length === 1 ? 'problem' : 'problems'} found.`;
    policyChecked = result.valid ? text : null;
    byId('policy-save').disabled = !result.valid;
    byId('policy-state').textContent = result.valid ? 'Ready to save.' : 'Fix the problems, then check again.';
  } catch (error) {
    byId('policy-state').textContent = error.message;
  }
}

function jumpTo(line) {
  const lines = policyText.value.split('\n');
  const start = lines.slice(0, line - 1).reduce((sum, item) => sum + item.length + 1, 0);
  policyText.focus();
  policyText.setSelectionRange(start, start + (lines[line - 1] || '').length);
}

byId('policy-validate').addEventListener('click', checkPolicy);
byId('policy-save').addEventListener('click', async () => {
  if (policyChecked !== policyText.value) return;
  byId('policy-state').textContent = 'Saving…';
  try {
    renderPolicy(await api('policy', {method: 'PUT', body: {text: policyText.value}}));
    byId('policy-state').textContent = 'Saved. The agent uses it on its next run.';
  } catch (error) {
    byId('policy-state').textContent = error.message;
  }
});

/* Audit */
function auditValue(entry, side) {
  const value = entry[side];
  if (entry.action === 'secret_changed') return side === 'new' ? 'replaced' : 'hidden';
  if (value === null || value === undefined) return '–';
  return typeof value === 'string' ? value : JSON.stringify(value);
}

async function loadAudit() {
  const rows = byId('audit-rows');
  try {
    const {entries = []} = await api('audit?limit=50');
    rows.replaceChildren(...entries.map(entry => {
      const row = node('tr');
      const cell = (value, className) => { const item = node('td', value, className); return item; };
      const change = node('td');
      change.append(node('strong', (entry.action || '').replaceAll('_', ' ')), node('small', secretNames[entry.target] || settingNames[entry.target] || entry.target || '', 'secondary'));
      const actions = node('td');
      if (['settings_changed', 'policy_changed'].includes(entry.action)) {
        const undo = node('button', 'Roll back', 'button button-small');
        undo.type = 'button';
        undo.addEventListener('click', async () => {
          undo.disabled = true;
          try {
            await api(`audit/${encodeURIComponent(entry.id)}/rollback`, {method: 'POST', body: {}});
            config = await api('config');
            renderConfig();
            renderPolicy(await api('policy'));
            message('Change rolled back.', 'good');
            loadAudit();
          } catch (error) {
            message(error.message);
            undo.disabled = false;
          }
        });
        actions.append(undo);
      }
      row.append(cell(when(entry.at), 'nowrap'), cell(entry.actor || '–'), change,
        cell(auditValue(entry, 'old'), 'audit-value secondary'), cell(auditValue(entry, 'new'), 'audit-value'), actions);
      return row;
    }));
    if (!entries.length) {
      const empty = node('td', 'No changes recorded yet.', 'empty');
      empty.colSpan = 6;
      const row = node('tr');
      row.append(empty);
      rows.replaceChildren(row);
    }
  } catch (error) {
    if (error.status !== 401) message(error.message);
  }
}

/* Session */
byId('sign-out').addEventListener('click', async () => {
  try { await api('logout', {method: 'POST', body: {}}); } catch { /* the session may already be gone */ }
  session = null;
  showGate('You signed out.');
});

async function start() {
  const error = new URLSearchParams(location.search).get('error');
  if (error) {
    message(error === 'not_allowed' ? 'This GitHub account does not have write access to the project repository, so it cannot change settings.'
      : 'GitHub sign-in did not complete. Try again.');
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    session = await api('session');
  } catch {
    showGate('The settings service is not reachable right now.', true);
    return;
  }
  if (!session.enabled) { showGate('GitHub sign-in is not configured on this server yet.', true); return; }
  if (!session.authenticated) { showGate(session.repo ? `Anyone with write access to ${session.repo} on GitHub can change settings. The rest of the dashboard stays public and read-only.` : 'Anyone with write access to the project repository on GitHub can change settings. The rest of the dashboard stays public and read-only.'); return; }
  byId('admin-gate').hidden = true;
  byId('admin-app').hidden = false;
  showUser();
  try {
    const [loadedConfig, policy] = await Promise.all([api('config'), api('policy')]);
    config = loadedConfig;
    renderConfig();
    renderPolicy(policy);
  } catch (failure) {
    if (failure.status !== 401) message(failure.message);
  }
  const wanted = tabs.find(tab => tab.id === 't-' + location.hash.slice(1));
  selectTab(wanted || tabs[0]);
}

start();
