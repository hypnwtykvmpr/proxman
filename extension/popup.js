import { decideRoute, normalizeDomain, isRoutableIn } from './lib/routing.js';
const $ = selector => document.querySelector(selector);
let state, tab, host;
async function send(message) { const response = await chrome.runtime.sendMessage(message); if (!response?.ok) throw new Error(response?.error || 'Worker unavailable.'); return response.value; }
async function act(callback) {
  try { state = await callback(); render(); $('#notice').hidden = true; }
  catch (error) {
    if (state) try { state = await send({ type: 'state' }); render(); } catch {}
    $('#notice').hidden = false; $('#notice').textContent = error.message; $('#notice').className = 'error';
  }
}
function render() {
  const privateTab = tab?.incognito === true;
  $('#enabled').checked = state.config.enabled;
  $('#enable-label').textContent = privateTab ? 'Enable routing for this profile' : 'Enable routing';
  const available = state.snapshot ? state.snapshot.accounts.filter(a => isRoutableIn(a, state.snapshot, state.config)).length : 0;
  const blocked = state.config.enabled && available === 0;
  $('#pool').textContent = blocked ? `0 exits · ${state.config.fallback === 'direct' ? 'direct' : 'blocked'}` : `${available} available`;
  $('#pool').className = blocked ? 'pill blocked' : 'pill';
  $('#site').textContent = host || 'Open a website to add a rule';
  const route = host ? decideRoute(state.config, state.snapshot, privateTab ? {} : state.rotations, host) : null;
  let description = 'Routing is off.';
  if (state.config.enabled) {
    if (!route || route.direct) description = 'Uses your direct connection.';
    else if (route.proxies.length) description = `Via ${route.proxies.map(a => a.name).join(' → ')}`;
    else if (route.pinned) description = 'Route blocked because the pinned account is unavailable.';
    else if (state.config.fallback === 'direct') description = 'No exit is available. This site uses your direct connection.';
    else description = 'Route blocked because no account is available. Add the free provider route in options.';
  }
  $('#route').textContent = state.error || description;
  if (state.config.enabled) {
    if (privateTab && !state.incognito?.active) $('#route').textContent = state.incognito?.error || 'Incognito routing is unavailable.';
    if (!privateTab && state.control !== 'controlled_by_this_extension') $('#route').textContent = 'Proxman does not control the browser proxy. Resolve the extension or policy conflict.';
  }
  $('#add').disabled = privateTab || !host;
  $('#next').disabled = privateTab || !route || route.direct || Boolean(route.pinned) || !route.proxies.length;
  $('#reset').disabled = privateTab;
}
$('#enabled').addEventListener('change', () => act(() => send({ type: 'save', revision: state.revision, config: { ...state.config, enabled: $('#enabled').checked } })));
$('#add').addEventListener('click', () => act(() => send({ type: 'save', revision: state.revision, config: { ...state.config, enabled: true, rules: [...state.config.rules.filter(r => r.domain !== host), { domain: host, accountId: 'auto' }] } })));
$('#next').addEventListener('click', () => act(() => send({ type: 'rotate', host, tabId: tab.id, url: tab.url })));
$('#reset').addEventListener('click', () => act(() => send({ type: 'reset' })));
$('#options').addEventListener('click', () => chrome.runtime.openOptionsPage());
await act(async () => {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try { host = normalizeDomain(tab?.url); } catch { host = null; }
  return send({ type: 'state' });
});
