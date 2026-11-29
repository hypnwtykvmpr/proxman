import { normalizeDomain, providerLabel, isRoutableIn, stalenessNotice } from './lib/routing.js';
import { PAUSE_REASONS } from './lib/pause.js';
import { applyReloadRequest } from './lib/reload-request.js';
const $ = selector => document.querySelector(selector);
let state, portInitialized = false, lastPreparedId;
// A background refresh can land between a click and its save completing, and render() would then
// repaint the checkbox from the pre-save state — the toggle appears to revert and a UI test (or a
// user) sees a control that ignored the click. Hold the user's choice until the save settles.
let pendingEnabled = null;
let protonStarting = false;
const accountTests = new Map();

async function send(message) {
  const response = await chrome.runtime.sendMessage(message);
  if (!response?.ok) throw new Error(response?.error || 'The extension worker is unavailable. Reload the extension.');
  return response.value;
}
function notice(text, error = false) {
  $('#notice').hidden = false;
  $('#notice').textContent = text;
  $('#notice').className = error ? 'error' : 'success';
}
async function task(callback, success) {
  try { const value = await callback(); if (value?.config) { state = value; render(); } if (success) notice(success); }
  catch (error) {
    if (state) try { state = await send({ type: 'state' }); render(); } catch {}
    notice(error.message, true);
  }
}
function node(tag, text, className) { const el = document.createElement(tag); if (text) el.textContent = text; if (className) el.className = className; return el; }
function button(text, action, className = 'text-button') { const el = node('button', text, className); el.type = 'button'; el.addEventListener('click', () => task(action)); return el; }
function orderedAccounts() {
  const rank = id => { const n = state.config.accountOrder.indexOf(id); return n < 0 ? 1000 : n; };
  return [...(state.snapshot?.accounts || [])].sort((a,b) => rank(a.id) - rank(b.id));
}
function available(account) { return isRoutableIn(account, state.snapshot, state.config); }
function isDisabled(account) { return !account.enabled || state.config.disabledAccounts.includes(account.id); }
async function save(patch) { return send({ type: 'save', revision: state.revision, config: { ...state.config, ...patch } }); }
function renderDiagnosis(ready) {
  const banner = $('#diagnosis');
  const diagnosis = state.diagnosis || state.snapshot?.diagnosis;
  // Staleness outranks the generic "no available exit": an old snapshot is the reason there is none,
  // and saying only "no exit" sends the owner to re-add an account that already exists.
  const stale = stalenessNotice(state);
  let level = '', message = '';
  if (stale) { level = stale.level; message = stale.message; }
  else if (state.config.enabled && ready === 0) {
    level = 'error';
    message = state.config.fallback === 'direct'
      ? 'No exit is available. Matched sites without an account pin use your direct connection. Pinned sites remain blocked.'
      : 'Routing is on with no available exit. Every matched site is being blocked. Add the free provider route to restore access.';
  } else if (state.config.enabled && diagnosis?.message) { level = diagnosis.level || 'warn'; message = diagnosis.message; }
  banner.hidden = !message;
  banner.className = `diagnosis ${level}`;
  if (message) $('#diagnosis-message').textContent = message;
  $('#diagnosis-add-provider').hidden = !(state.config.enabled && ready === 0);
}

function render() {
  renderProton();
  if (pendingEnabled === null) $('#enabled').checked = state.config.enabled;
  $('#mode').value = state.config.mode;
  $('#fallback').value = state.config.fallback || 'block';
  if (!portInitialized) { $('#helper-port').value = state.helperPort; portInitialized = true; }
  $('#connection').textContent = state.error ? 'Helper needs attention' : state.paired ? 'Helper paired' : 'Helper not paired';
  $('#connection').className = `pill ${state.paired && !state.error ? 'positive' : ''}`;
  const scope = state.config.mode === 'global'
    ? 'Sites without a rule use the automatic pool.'
    : 'Only sites with rules use Proxman. Other sites connect directly.';
  const fallback = state.config.fallback === 'direct'
    ? 'Sites using the pool connect directly if it is exhausted. Pins always block when their account is unavailable.'
    : 'Sites using the pool block if it is exhausted. Pins block when their account is unavailable.';
  $('#routing-description').textContent = state.config.enabled ? `${scope} ${fallback}` : 'Routing is off. Your existing browser network settings apply.';
  const incognito = state.incognito;
  let privateStatus = 'Incognito is off. Turn on Allow in Incognito under Proxman’s details in Chrome Extensions.';
  if (incognito?.allowed) {
    if (incognito.error) privateStatus = `Incognito routing is unavailable. ${incognito.error}`;
    else if (incognito.active) privateStatus = 'Incognito routing is on. It uses this profile’s scope, rules, and accounts.';
    else privateStatus = 'Chrome allows Proxman in Incognito. Enable routing to use it in both regular and Incognito windows.';
  }
  $('#incognito-status').textContent = privateStatus;
  if (state.error) notice(state.error, true);
  if (state.config.enabled && state.control !== 'controlled_by_this_extension') notice('Proxman does not control the browser proxy. Another extension or policy may be routing your traffic.', true);
  const accounts = orderedAccounts();
  const ready = accounts.filter(available).length;
  $('#account-count').textContent = `${ready} / ${accounts.length} available`;
  renderDiagnosis(ready);
  $('#accounts').replaceChildren();
  $('#empty-accounts').hidden = accounts.length > 0;
  for (const [index, account] of accounts.entries()) {
    const row = node('article', '', 'account');
    const info = node('div', '', 'account-info');
    const endpoint = account.provider === 'proxy' ? `${account.host}:${account.port}` : `127.0.0.1:${account.port}`;
    const place = [...new Set([account.region, account.country?.toUpperCase()].filter(Boolean))].join(' · ');
    info.append(node('strong', account.name));
    info.append(node('p', `${providerLabel(account)}${place ? ` · ${place}` : ''} · ${endpoint}`, 'hint'));
    info.append(node('p', available(account) ? `${account.exitIp || 'Connected'} · ${account.latencyMs || '—'} ms` : isDisabled(account) ? 'Disabled' : account.error || 'Unavailable or health expired', 'hint'));
    const previousTest = accountTests.get(account.id);
    const testResult = node('p', previousTest?.text, `hint test-result ${previousTest?.style || ''}`);
    testResult.hidden = !previousTest;
    const test = node('button', 'Test', 'text-button'); test.type = 'button'; test.title = 'Send one HTTPS request through this exit';
    test.disabled = previousTest?.pending === true;
    test.addEventListener('click', async () => {
      accountTests.set(account.id, { pending: true, text: 'Testing through this exit…' });
      render();
      try {
        const result = await send({ type: 'test-account', id: account.id });
        const text = result?.healthy ? `${result.exitIp || 'Exit IP unknown'} · ${result.country || 'country unknown'} · ${Number.isFinite(result.latencyMs) ? `${result.latencyMs} ms` : '— ms'}` : result?.error || 'No HTTPS route through this exit.';
        accountTests.set(account.id, { text, style: result?.healthy ? 'positive-text' : 'danger-text' });
      } catch (error) { accountTests.set(account.id, { text: error.message, style: 'danger-text' }); }
      render();
    });
    info.append(testResult);
    const actions = node('div', '', 'account-actions');
    actions.append(node('span', available(account) ? 'Available' : isDisabled(account) ? 'Disabled' : 'Unavailable', `status ${available(account) ? 'positive' : ''}`));
    const up = button('↑', async () => {
      const ids = accounts.map(a => a.id); [ids[index - 1], ids[index]] = [ids[index], ids[index - 1]]; return save({ accountOrder: ids });
    }); up.disabled = index === 0; up.title = 'Move earlier in account priority'; up.setAttribute('aria-label', `Move ${account.name} up`);
    const toggle = button(isDisabled(account) ? 'Enable' : 'Disable', async () => {
      const enable = isDisabled(account);
      if (account.enabled !== enable) await send({ type: 'toggle-account', id: account.id, enabled: enable });
      const current = await send({ type: 'state' });
      const disabledAccounts = current.config.disabledAccounts.filter(id => id !== account.id);
      if (!enable) disabledAccounts.push(account.id);
      return send({ type: 'save', revision: current.revision, config: { ...current.config, disabledAccounts } });
    });
    toggle.disabled = account.provider === 'windscribe';
    const remove = button('Remove', async () => {
      const value = await send({ type: 'remove-account', id: account.id });
      accountTests.delete(account.id);
      if (!state.config.disabledAccounts.includes(account.id)) return value;
      const current = await send({ type: 'state' });
      return send({ type: 'save', revision: current.revision, config: { ...current.config, disabledAccounts: current.config.disabledAccounts.filter(id => id !== account.id) } });
    }, 'text-button danger');
    actions.append(up, test, toggle, remove);
    row.append(info, actions); $('#accounts').append(row);
  }
  const previous = $('#rule-account').value;
  $('#rule-account').replaceChildren(new Option('Automatic account pool', 'auto'));
  for (const account of accounts) $('#rule-account').add(new Option(account.name, account.id));
  if ([...$('#rule-account').options].some(option => option.value === previous)) $('#rule-account').value = previous;
  $('#rules').replaceChildren();
  $('#empty-rules').hidden = state.config.rules.length > 0;
  for (const rule of state.config.rules) {
    const row = node('div', '', 'rule');
    const text = node('div'); text.append(node('strong', rule.domain), node('span', rule.accountId === 'auto' ? 'Automatic pool' : accounts.find(a => a.id === rule.accountId)?.name || 'Missing account · route blocked', 'hint'));
    row.append(text, button('Remove', () => save({ rules: state.config.rules.filter(x => x.domain !== rule.domain) })));
    $('#rules').append(row);
  }
}

const setupText = {
  opening: 'Opening the authorized Proton tab…', signup: 'Submit the free signup in the Proton tab to continue.', password: 'Setting the password saved in the private local helper…',
  verification: 'Complete the CAPTCHA, SMS or two-factor prompt in the Proton tab. The email verification link is opened for you (at most three times a day). Setup resumes automatically.', login: 'Signing in with the saved address. Only the password and any human check are yours; setup continues automatically.',
  generating: 'Generating a free WireGuard configuration…', waiting: 'Waiting for a recognized Proton setup step. The agent API can inspect this job.', unconfirmed: 'The signup page has not changed since you submitted it. Proton may refuse a signup without showing an error. Check the Proton tab. Setup continues if the page advances.', attention: 'Setup needs attention. Check the Proton tab, resolve the prompt, then Resume.', importing: 'Importing the generated configuration…',
  complete: 'WireGuard profile imported. Check the account’s connection status above. Routing keeps your chosen setting.', cancelled: 'Setup cancelled. Saved sign-in details remain available below.', expired: 'Authorization expired after one hour. Sign-in details remain saved; start a new authorized setup to continue.',
  'payment-required': 'Setup stopped because this Proton path requires payment information. To continue, start a new setup on Proton Free.'
};
function renderProton() {
  const s = state.proton;
  $('#profile-id').textContent = state.profileId || 'Connecting…';
  $('#proton-blocker').hidden = state.snapshot?.accounts.some(account => account.provider === 'proton') === true;
  const active = s && !['complete', 'cancelled', 'expired', 'payment-required'].includes(s.stage);
  const tabUnavailable = s && ['closed', 'left'].includes(s.tabState);
  const canResume = active && !tabUnavailable && s.tabId != null;
  $('#proton-authorize').disabled = protonStarting || Boolean(canResume);
  $('#proton-job').hidden = !s;
  if (s) {
    // D20: say exactly what the flow is waiting for, not just which stage it is in. The pause point
    // comes from the shared machine in the tab, through the worker's allowlist.
    const pause = active && s.pausePoint ? PAUSE_REASONS[s.pausePoint] : '';
    const message = active && tabUnavailable ? 'The setup tab is unavailable. Authorize again to open a new tab.' :
      pause ? `Waiting for you — ${pause}` : (setupText[s.stage] || s.stage);
    $('#proton-status').textContent = `${s.name}: ${message}`;
    $('#proton-resume').hidden = !canResume;
    $('#proton-cancel').hidden = !active;
    $('#proton-focus').hidden = !canResume;
    $('#proton-decision').textContent = s.decision ? s.decision.available ? `Local Decision Service: ${s.decision.choice.replaceAll('_', ' ')} (${Math.round(s.decision.confidence * 100)}% confidence).` : 'Decision Service is unavailable; recognized setup steps can still run.' : '';
  }
  if (state.preparedProton && state.preparedProton.id !== lastPreparedId && !active && document.activeElement?.closest('#proton-form') === null) {
    $('#proton-panel').open = true;
    for (const key of ['email','name','mode']) $(`#proton-${key}`).value = state.preparedProton[key];
    renderProtonMode();
    lastPreparedId = state.preparedProton.id;
  }
}

function protonFeedback(text, error = false) {
  const line = $('#proton-feedback');
  line.textContent = text;
  line.hidden = false;
  line.className = `hint ${error ? 'danger-text' : ''}`;
  $('#proton-helper-link').hidden = !text.includes('local helper in Set up Proxman');
}

$('#proton-form').addEventListener('submit', async event => {
  event.preventDefault(); // `restart` is the owner's own re-arm: this press is his, so it may replace a record left by a tab he closed. Agents cannot pass it.
  if (protonStarting) return;
  const email = $('#proton-email');
  const mode = $('#proton-mode').value;
  if (!email.value.trim() || email.validity.typeMismatch) {
    protonFeedback(mode === 'existing' ? 'Enter the email address for your existing Proton account.' : 'Enter a recovery email address for the new Proton Free account.', true);
    email.focus();
    return;
  }
  protonStarting = true;
  $('#proton-authorize').disabled = true;
  protonFeedback('Opening the Proton setup tab…');
  try {
    state = await send({ type: 'proton-start', mode, email: email.value.trim(), name: $('#proton-name').value.trim(), restart: true });
    protonFeedback('Proton setup authorized. Continue in the Proton tab.');
  } catch (error) {
    protonFeedback(error.message, true);
  } finally {
    protonStarting = false;
    if (state) render();
    else $('#proton-authorize').disabled = false;
  }
});
for (const action of ['focus','resume','cancel']) $(`#proton-${action}`).addEventListener('click', () => task(() => send({ type: `proton-${action}` })));
function renderProtonMode() {
  const existing = $('#proton-mode').value === 'existing';
  $('#proton-email-label').textContent = existing ? 'Account email address' : 'Recovery email address';
  $('#proton-mode-help').textContent = existing
    ? 'Use the email address of your existing Proton account. Enter your password in the Proton tab when asked. Proxman generates and imports the free WireGuard profile.'
    : 'Use a non-Proton email address you can access. Proxman fills the signup form and saves a generated password in the local helper. Submit the signup in the Proton tab and complete any required verification.';
}
$('#proton-mode').addEventListener('change', renderProtonMode);
renderProtonMode();
$('#signin-refresh').addEventListener('click', () => task(async () => {
  const result = await send({ type: 'proton-signins' });
  $('#proton-signins').replaceChildren();
  for (const s of result.setups) {
    const row = node('div', '', 'rule'); row.append(node('span', `${s.name} · ${s.email}${s.accountId ? ' · imported' : ' · setup'}`), button('Show sign-in', async () => {
      const value = await send({ type: 'proton-credentials', id: s.id });
      $('#signin-secret').textContent = `Email: ${value.email}\nPassword: ${value.password || '(existing account; sign in with your own password)'}`;
      $('#signin-secret').hidden = false; $('#signin-hide').hidden = false;
    })); $('#proton-signins').append(row);
  }
}));
$('#signin-hide').addEventListener('click', () => { $('#signin-secret').textContent = ''; $('#signin-secret').hidden = true; $('#signin-hide').hidden = true; });

$('#enabled').addEventListener('change', () => {
  if ($('#enabled').checked && !state.paired) {
    $('#enabled').checked = false;
    notice('Pair the local helper before enabling routing.', true);
    $('#token').focus();
    $('#token').scrollIntoView({ block: 'center' });
    return;
  }
  pendingEnabled = $('#enabled').checked;
  task(() => save({ enabled: pendingEnabled })).finally(() => { pendingEnabled = null; });
});
$('#mode').addEventListener('change', () => task(() => save({ mode: $('#mode').value })));
$('#fallback').addEventListener('change', () => task(() => save({ fallback: $('#fallback').value }), 'Fallback updated.'));
function addTor() {
  const country = ($('#tor-country')?.value || '').trim().toLowerCase();
  if (country && !/^[a-z]{2}$/.test(country)) { notice('Use a two-letter exit country such as nl, or leave it empty.', true); return; }
  return task(() => send({ type: 'add-tor', country }), country ? `Tor last-resort route requested with ${country.toUpperCase()} exits.` : 'Tor last-resort route requested. The helper launches Tor; the first probe can take a minute.');
}
// The primary setup action adds the account-free RiseupVPN route.
function addRiseup() {
  const country = ($('#riseup-country')?.value || 'ca').trim().toLowerCase();
  if (country !== 'ca') { notice('The RiseupVPN route is available in Montreal, Canada.', true); return; }
  const name = 'RiseupVPN · Montreal CA';
  return task(() => send({ type: 'add-account', account: { name, provider: 'riseup', country } }), `Free provider route requested: ${name}. The helper fetches an anonymous certificate and starts the tunnel; the first probe can take a minute.`);
}
$('#add-riseup').addEventListener('click', addRiseup);
// VPN Gate is a fallback, never the call to action: volunteer exits can observe traffic.
function addVpngate() {
  const country = ($('#vpngate-country')?.value || 'jp').trim().toLowerCase();
  if (!['jp', 'ca', 'ro'].includes(country)) { notice('VPN Gate relays are available in Japan, Canada and Romania.', true); return; }
  const name = `VPN Gate · ${country.toUpperCase()}`;
  return task(() => send({ type: 'add-account', account: { name, provider: 'vpngate', country } }), `Fallback route requested: ${name}. The helper fetches a relay profile and starts the tunnel; volunteer exits can see traffic, so keep RiseupVPN enabled and first.`);
}
$('#add-vpngate').addEventListener('click', addVpngate);
$('#diagnosis-add-provider').addEventListener('click', addRiseup);
$('#add-tor').addEventListener('click', addTor);
$('#refresh').addEventListener('click', () => task(() => send({ type: 'refresh' }), 'Checks requested. Results update when the HTTPS probes finish.'));
$('#quick-setup').addEventListener('click', async () => {
  const button = $('#quick-setup');
  button.disabled = true;
  try {
    await task(async () => {
      if (!await chrome.permissions.request({ permissions: ['nativeMessaging'] })) {
        throw new Error('Allow local helper access to start it from Chrome.');
      }
      return send({ type: 'setup-free', includeVpnGate: $('#quick-vpn-gate').checked });
    }, 'Free routes set up. Browser routing is off.');
  } finally {
    button.disabled = false;
  }
});
$('#disconnect-helper').addEventListener('click', () => task(
  () => send({ type: 'disconnect-helper' }), 'Local helper disconnected.'));
$('#reset').addEventListener('click', () => task(() => send({ type: 'reset' }), 'Account retries reset.'));
$('#pair-form').addEventListener('submit', event => {
  event.preventDefault(); task(async () => { const value = await send({ type: 'pair', token: $('#token').value.trim(), port: Number($('#helper-port').value) }); $('#token').value = ''; return value; }, 'Local helper paired.');
});
$('#rule-form').addEventListener('submit', event => {
  event.preventDefault(); task(async () => {
    const domain = normalizeDomain($('#rule-domain').value);
    const rules = [...state.config.rules.filter(rule => rule.domain !== domain), { domain, accountId: $('#rule-account').value }];
    const value = await save({ rules }); $('#rule-domain').value = ''; return value;
  }, 'Site rule saved.');
});
$('#preset').addEventListener('click', () => task(() => {
  const domains = ['pornhub.com', 'pornhub.org', 'xhamster.com', 'xvideos.com', 'xnxx.com'];
  return save({ rules: [...state.config.rules, ...domains.filter(domain => !state.config.rules.some(rule => rule.domain === domain)).map(domain => ({ domain, accountId: 'auto' }))] });
}, 'Starter rules added. CDN coverage can change; use browser-wide mode if a resource is missed.'));

function providerChanged() {
  const provider = $('#provider').value;
  $('#wg-field').hidden = provider !== 'wireguard';
  $('#wg-file').required = provider === 'wireguard';
  $('#proxy-field').hidden = provider !== 'proxy';
  $('#proxy-host').required = provider === 'proxy';
  $('#account-port').required = provider !== 'wireguard';
  $('#account-port').min = provider === 'proxy' ? '1' : '1024';
  if (provider === 'tor') $('#account-port').value = '9050';
  else if (provider === 'proxy' && !$('#account-port').value) $('#account-port').value = '1080';
  else if (provider === 'wireguard') $('#account-port').value = '';
  $('#provider-help').textContent = provider === 'wireguard' ? 'Single-peer full-tunnel WireGuard .conf (numeric Endpoint, DNS, IPv4 0.0.0.0/0): Proton Free, another free tier, or your own server. The helper runs a userspace tunnel for this browser profile; no desktop VPN app or OS network change is needed.' : provider === 'proxy' ? 'A remote HTTP CONNECT or SOCKS5 endpoint. The helper routes this profile through it and checks it with an HTTPS request.' : 'Enter the loopback SOCKS5 port of a Tor daemon you run yourself (commonly 9050). For the built-in route, use Add automatic Tor route above. Proxman does not configure or launch other browsers, or change OS proxy settings.';
}
$('#provider').addEventListener('change', providerChanged); providerChanged();
$('#account-form').addEventListener('submit', event => {
  event.preventDefault(); task(async () => {
    const provider = $('#provider').value;
    const account = { provider, name: $('#account-name').value.trim(), region: $('#region').value.trim() };
    if (provider === 'proxy') {
      account.host = $('#proxy-host').value.trim();
      account.port = Number($('#account-port').value);
      account.scheme = $('#proxy-scheme').value;
    } else if ($('#account-port').value) account.port = Number($('#account-port').value);
    if (provider === 'wireguard') {
      const file = $('#wg-file').files[0]; if (!file || file.size > 65536) throw new Error('Choose a WireGuard .conf file smaller than 64 KB.');
      account.wireguard = await file.text();
    }
    const value = await send({ type: 'add-account', account });
    $('#account-form').reset(); providerChanged(); $('#add-panel').open = false; return value;
  }, 'Account added. Its first HTTPS probe may take a minute.');
});
$('#export').addEventListener('click', () => task(async () => {
  const value = await send({ type: 'export' });
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
  const link = node('a'); link.href = url; link.download = 'proxman-rules.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}, 'Rules exported without keys or pairing tokens. Account IDs refer to the same helper account store.'));
$('#import').addEventListener('change', event => task(async () => {
  const file = event.target.files[0]; if (!file) return; if (file.size > 200000) throw new Error('Preferences file is too large.');
  return send({ type: 'import', revision: state.revision, value: JSON.parse(await file.text()) });
}, 'Rules imported. Routing is off until you enable it.'));
await task(async () => { state = await send({ type: 'state' }); render(); });
// An agent (or the owner) can apply a code update by opening
// chrome-extension://<id>/options.html?reload-extension=1 — see lib/reload-request.js.
applyReloadRequest({
  search: location.search,
  pathname: location.pathname,
  hash: location.hash,
  replace: url => history.replaceState(null, '', url),
  reload: () => chrome.runtime.reload(),
}).then(requested => {
  if (requested && $('#notice')) notice('Reloading Proxman with the current code…');
}).catch(() => {});

setInterval(() => task(async () => { state = await send({ type: state?.paired ? 'agent-poll' : 'state' }); render(); }), 2000);
