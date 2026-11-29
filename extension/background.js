import { defaults, validateConfig, validateSnapshot, buildPac, decideRoute, rotateRoute, isRoutableIn } from './lib/routing.js';
import { ProtonSetup, isProtonUrl, protonTabState } from './lib/onboarding.js';
import { startNativeHelper, stopNativeHelper } from './lib/native-helper.js';

const PROTON_MESSAGES = ['proton-connect', 'proton-check', 'proton-progress', 'proton-pause', 'proton-import', 'proton-decide'];
const INCOGNITO_SCOPE = 'incognito_persistent';
const CAN_CONTROL = ['controllable_by_this_extension', 'controlled_by_this_extension'];
// What this worker can do. A watcher polls this list, so a code update is detectable without a reload
// click: the moment the new worker answers, `capabilities` contains the new command names.
export const CAPABILITIES = ['proton-start:existing', 'reload-extension', 'pause-machine', 'setup-free'];
function parseUrl(value) {
  try { return new URL(String(value || '')); } catch { return null; }
}

export function senderChannel(message, sender) {
  const url = String(sender?.url || '');
  if (url.startsWith('chrome-extension://')) return 'own';
  if (!sender?.tab?.incognito && isProtonUrl(url) && PROTON_MESSAGES.includes(message?.type)) return 'proton';
  return false;
}

export class Controller {
  constructor(chromeApi, fetcher = globalThis.fetch) {
    this.chrome = chromeApi;
    this.fetcher = fetcher.bind(globalThis);
    this.config = defaults();
    this.revision = 0;
    this.snapshot = null;
    this.rotations = {};
    this.pairing = null;
    this.error = '';
    this.incognitoError = '';
    this.queue = Promise.resolve();
    this.proton = new ProtonSetup(chromeApi, (...args) => this.api(...args));
  }

  enqueue(task) {
    const result = this.queue.then(task);
    this.queue = result.catch(() => {});
    return result;
  }

  async init() {
    const [local, session] = await Promise.all([this.chrome.storage.local.get(null), this.chrome.storage.session.get(null)]);
    await this.chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    this.config = validateConfig(local.config || defaults());
    this.revision = Number.isSafeInteger(local.revision) && local.revision >= 0 ? local.revision : 0;
    this.pairing = local.pairing || null;
    this.profileId = local.profileId || crypto.randomUUID().replaceAll('-', '');
    await this.chrome.storage.local.set({ profileId: this.profileId });
    await this.proton.init();
    if (session.snapshot) this.snapshot = validateSnapshot(session.snapshot);
    this.rotations = session.rotations || {};
    await this.apply();
  }

  async apply() {
    const api = this.chrome;
    const { webRTCIPHandlingPolicy, networkPredictionEnabled } = api.privacy.network;
    const proxy = api.proxy.settings;
    const settings = [proxy, webRTCIPHandlingPolicy, networkPredictionEnabled];
    const clearScope = scope => Promise.all(settings.map(setting => setting.clear({ scope })));
    const applyScope = async (scope, incognito, rotations) => {
      for (const setting of settings) {
        const info = await setting.get({ incognito });
        if (!CAN_CONTROL.includes(info.levelOfControl)) {
          throw new Error('Another extension or browser policy controls proxy or privacy settings.');
        }
      }
      await webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp', scope });
      await networkPredictionEnabled.set({ value: false, scope });
      await proxy.set({ value: { mode: 'pac_script', pacScript: {
        data: buildPac(this.config, this.snapshot, rotations), mandatory: true
      } }, scope });
    };
    if (!this.config.enabled) {
      await clearScope(INCOGNITO_SCOPE);
      await clearScope('regular_only');
      await clearScope('regular');
    } else {
      await applyScope('regular_only', false, this.rotations);
      // Remove this extension's earlier inheritable overrides only after the
      // replacement regular-profile route is installed. Other profiles are untouched.
      await clearScope('regular');
      const info = await proxy.get({ incognito: false });
      if (!CAN_CONTROL.includes(info.levelOfControl)) throw new Error('Proxman lost control of browser proxy settings.');
    }
    this.incognitoError = '';
    if (this.config.enabled && await this.incognitoAllowed()) {
      try {
        // Reuse the saved rules and health, without including transient retry
        // hostnames in the Incognito proxy preferences persisted by Chrome.
        await applyScope(INCOGNITO_SCOPE, true, {});
      } catch (error) {
        this.incognitoError = error.message;
      }
    } else if (this.config.enabled) {
      await clearScope(INCOGNITO_SCOPE);
    }
    await this.badge();
  }

  async incognitoAllowed() {
    return (await this.chrome.extension?.isAllowedIncognitoAccess?.()) === true;
  }

  async badge() {
    const now = Date.now();
    const control = await this.chrome.proxy.settings.get({ incognito: false });
    const controlError = this.config.enabled && control.levelOfControl !== 'controlled_by_this_extension' ? 'Proxman does not control the browser proxy. Check other proxy extensions or browser policies.' : '';
    const count = this.snapshot ? this.snapshot.accounts.filter(a => isRoutableIn(a, this.snapshot, this.config, now)).length : 0;
    const covered = count > 0;
    const uncovered = this.config.enabled && !covered;
    const blocked = uncovered ? this.config.fallback === 'direct'
      ? 'No tunnel is available. Matched sites without an account pin use your direct connection. Pinned sites remain blocked.'
      : 'Routing is on but no tunnel is usable, so matched sites are being BLOCKED. Add the free provider route or run Test on an account.' : '';
    const text = this.error || controlError ? '!' : !this.config.enabled ? 'OFF' : covered ? String(count) : this.config.fallback === 'direct' ? '0' : 'BLK';
    await this.chrome.action.setBadgeText({ text });
    await this.chrome.action.setBadgeBackgroundColor({ color: this.error || controlError || blocked ? '#cf5c4f' : this.config.enabled ? '#147d73' : '#647078' });
    await this.chrome.action.setTitle({ title: this.error || controlError || blocked || `Proxman: ${this.config.enabled ? `${count} available accounts` : 'routing off'}` });
  }

  async api(path, method = 'GET', body, timeout = 12000) {
    if (!this.pairing?.token) throw new Error('Start the local helper and pair it below.');
    const response = await this.fetcher(`http://127.0.0.1:${this.pairing.port}${path}`, {
      method, headers: { Authorization: `Bearer ${this.pairing.token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(timeout), cache: 'no-store', credentials: 'omit', redirect: 'error'
    });
    const value = await response.json();
    if (!response.ok) throw new Error(value.error || `Helper error ${response.status}.`);
    return value;
  }

  async setupFreeRoutes(includeVpnGate) {
    if (typeof includeVpnGate !== 'boolean') throw new Error('Choose whether to include the VPN Gate fallback.');
    if (this.config.enabled) throw new Error('Turn off routing before running local setup.');
    const seed = () => this.api('/v1/providers/defaults', 'POST', { includeVpnGate });
    const previousPairing = this.pairing;
    if (previousPairing?.token) {
      try {
        await seed();
        return await this.refresh();
      } catch (error) {
        if (this.nativeConnection || !/fetch|unreachable/i.test(error.message)) throw error;
      }
    }

    const result = await startNativeHelper(this.chrome.runtime, connection => {
      this.enqueue(async () => {
        if (this.nativeConnection !== connection) return;
        this.nativeConnection = null;
        await this.clearPairing();
      }).catch(() => {});
    });
    this.nativeConnection = result.connection;
    this.pairing = { token: result.token, port: result.port };
    try {
      await seed();
      const state = await this.refresh();
      await this.chrome.storage.local.remove('pairing');
      return state;
    } catch (error) {
      this.nativeConnection = null;
      this.pairing = previousPairing;
      this.snapshot = null;
      await stopNativeHelper(result.connection);
      await this.chrome.storage.session.remove('snapshot');
      await this.apply();
      throw error;
    }
  }

  async clearPairing() {
    const connection = this.nativeConnection;
    this.nativeConnection = null;
    if (connection) await stopNativeHelper(connection);
    this.pairing = null;
    this.snapshot = null;
    this.rotations = {};
    this.error = '';
    await this.chrome.storage.local.remove('pairing');
    await this.chrome.storage.session.remove(['snapshot', 'rotations']);
    await this.apply();
    return this.state();
  }

  async refresh() {
    try {
      const snapshot = validateSnapshot(await this.api('/v1/status'));
      this.snapshot = snapshot;
      this.error = '';
      await this.chrome.storage.session.set({ snapshot });
      await this.apply();
      return this.state();
    } catch (error) {
      this.error = error.message.includes('fetch') || error.name === 'TimeoutError' ? 'Local helper unreachable. Start it and check the pairing token and port.' : error.message;
      await this.apply().catch(() => {});
      await this.badge();
      throw error;
    }
  }

  async save(value, expectedRevision = this.revision) {
    if (expectedRevision !== this.revision) throw new Error('Routing settings changed in another window. Refresh and retry your change.');
    const next = validateConfig(value), previous = this.config;
    this.config = next;
    try {
      await this.apply();
      await this.chrome.storage.local.set({ config: next, revision: this.revision + 1 });
      this.revision++;
    } catch (error) {
      this.config = previous;
      await this.apply().catch(() => {});
      throw error;
    }
    return this.state();
  }

  async state() {
    const control = await this.chrome.proxy.settings.get({ incognito: false });
    const allowed = await this.incognitoAllowed();
    const privateProxy = allowed ? await this.chrome.proxy.settings.get({ incognito: true }).catch(() => null) : null;
    const active = this.config.enabled && !this.incognitoError && privateProxy?.incognitoSpecific === true
      && privateProxy.levelOfControl === 'controlled_by_this_extension'
      && privateProxy.value?.mode === 'pac_script' && privateProxy.value.pacScript?.mandatory === true;
    const incognito = { allowed, active, error: allowed && this.config.enabled && !active
      ? (this.incognitoError || 'Proxman does not control the Incognito proxy.') : '' };
    const proton = this.proton.public();
    if (proton?.tabId != null) {
      // A signed-in browser answers /login with the account dashboard, where the content script has
      // nothing to do; send that tab to the WireGuard generator once so the flow can finish.
      await this.proton.maybeNudge().catch(() => {});
      // Where the authorized tab actually is. A content script can only speak while it is
      // authorized, so a tab that redirected somewhere unexpected (a signed-in dashboard, an error
      // page) looks exactly like a flow that never started — the worker can always see the tab.
      const tab = await this.chrome.tabs.get(proton.tabId).catch(() => null);
      proton.tabState = protonTabState(tab);
      if (tab?.url && isProtonUrl(tab.url)) {
        const page = parseUrl(tab.url);
        proton.tabUrl = `${page.origin}${page.pathname}`.slice(0, 200);
      } else {
        proton.tabUrl = '';
      }
      Object.assign(proton, this.proton.public() || {});
    }
    return { config: this.config, revision: this.revision, snapshot: this.snapshot, diagnosis: this.snapshot?.diagnosis || null, rotations: this.rotations, paired: Boolean(this.pairing?.token), helperPort: this.pairing?.port || 8765, error: this.error, control: control.levelOfControl, incognito, profileId: this.profileId, proton, preparedProton: this.proton.prepared, capabilities: CAPABILITIES };
  }

  async pollAgents() {
    if (!this.pairing) return this.state();
    const state = await this.state();
    // Heartbeats stay small even for the maximum 500 long domain rules. The
    // explicit state command returns the full UI state when an agent needs it.
    const { rotations, ...metadata } = state;
    const summary = { ...metadata, rotationCount: Object.keys(rotations).length, config: { enabled: state.config.enabled, mode: state.config.mode } };
    const result = await this.api('/v1/browser/poll', 'POST', { profileId: this.profileId, state: summary });
    for (const job of result.commands || []) {
      if (!Number.isFinite(job.expiresAt) || job.expiresAt <= Date.now()) continue;
      let response;
      try { response = { ok: true, value: await this.handle(job.command, true) }; }
      catch (error) { response = { ok: false, error: error.message }; }
      if (response.value?.rotations && JSON.stringify(response).length > 200000) {
        const { rotations: retries, ...value } = response.value;
        response.value = { ...value, rotationCount: Object.keys(retries).length, omittedFields: ['rotations'] };
      }
      await this.api('/v1/browser/results', 'POST', { profileId: this.profileId, id: job.id, result: response });
    }
    return this.state();
  }

  async rotate(host, tabId, expectedUrl) {
    const current = decideRoute(this.config, this.snapshot, this.rotations, host);
    const only = current.proxies.length === 1 ? current.proxies[0] : null;
    // A single managed Tor exit is rotated by asking Tor for a new circuit. Excluding it
    // would leave the site with no route at all, which is how "next exit" used to break.
    if (only && only.provider === 'tor' && only.managed) {
      await this.api(`/v1/accounts/${only.id}/newcircuit`, 'POST', {});
      await this.api('/v1/refresh', 'POST', {}).catch(() => {});
      if (Number.isInteger(tabId) && tabId >= 0 && expectedUrl) {
        const tab = await this.chrome.tabs.get(tabId).catch(() => null);
        if (tab && (tab.pendingUrl || tab.url) === expectedUrl) await this.chrome.tabs.reload(tabId);
      }
      return this.refresh().catch(() => this.state());
    }
    const previous = this.rotations;
    this.rotations = rotateRoute(this.config, this.snapshot, this.rotations, host);
    try {
      await this.apply();
      await this.chrome.storage.session.set({ rotations: this.rotations });
    } catch (error) {
      this.rotations = previous;
      await this.apply().catch(() => {});
      throw error;
    }
    const route = decideRoute(this.config, this.snapshot, this.rotations, host);
    if (Number.isInteger(tabId) && tabId >= 0 && route.proxies.length && expectedUrl) {
      const tab = await this.chrome.tabs.get(tabId).catch(() => null);
      if (tab && (tab.pendingUrl || tab.url) === expectedUrl) await this.chrome.tabs.reload(tabId);
    }
    return this.state();
  }

  async handle(message, agent = false) {
    switch (message.type) {
      case 'state': return this.state();
      case 'setup-free':
        if (agent && !this.pairing?.token) throw new Error('Start the helper from Proxman settings first.');
        return this.setupFreeRoutes(message.includeVpnGate);
      case 'disconnect-helper':
        if (agent || this.config.enabled) throw new Error('Turn off routing and disconnect from Proxman settings.');
        return this.clearPairing();
      case 'agent-poll': if (agent) throw new Error('Unsupported agent command.'); return this.pollAgents();
      case 'proton-prepare':
        this.proton.prepared = { id: crypto.randomUUID(), email: String(message.email || '').slice(0,254), name: String(message.name || 'Proton Free').slice(0,120), mode: message.mode === 'existing' ? 'existing' : 'create' };
        return this.state();
      case 'reload-extension':
        // A code update should not need a human click on chrome://extensions. Answer first, then reload
        // so the reply is not lost with the worker.
        setTimeout(() => this.chrome.runtime.reload(), 250);
        return { ok: true, reloading: true };
      case 'proton-start':
        // D20 (owner ruling 2026-11-21): an EXISTING-account sign-in needs no consent click — the page
        // asks him only for his password or a CAPTCHA, and those pause the flow. Create-mode signup
        // keeps the human submit (Proton ToS), so the authorize button stays the only way in for it.
        if (agent && message.mode !== 'existing') throw new Error('Agents can start sign-in for an existing account only. To create an account, click Authorize Proton setup in Proxman settings.');
        if (agent && message.restart !== undefined) throw new Error('To replace a closed tab, click Authorize Proton setup in Proxman settings.');
        await this.proton.start(message); this.proton.prepared = null; return this.state();
      case 'proton-resume': await this.proton.resume(); return this.state();
      case 'proton-cancel': await this.proton.cancel(); return this.state();
      case 'proton-focus': await this.proton.focus(); return this.state();
      case 'proton-signins': return this.api('/v1/proton/setups');
      case 'proton-credentials':
        // Revealing a saved password is a human action from the options page; the
        // agent mailbox must not be able to extract it.
        if (agent) throw new Error('Revealing a saved sign-in is a human action in Proxman settings.');
        if (!/^[a-f0-9]{32}$/.test(message.id)) throw new Error('Choose a saved sign-in.');
        return this.api(`/v1/proton/setups/${message.id}`);
      case 'save': return this.save(message.config, message.revision);
      case 'refresh':
        await this.api('/v1/refresh', 'POST', {});
        return this.refresh();
      case 'pair': {
        if (this.nativeConnection) throw new Error('Disconnect the browser-started helper before pairing a different one.');
        if (typeof message.token !== 'string' || !/^[\w-]{32,128}$/.test(message.token) || !Number.isInteger(message.port) || message.port < 1024 || message.port > 65535) throw new Error('Enter the helper token and a valid port.');
        const previous = this.pairing;
        this.pairing = { token: message.token, port: message.port };
        try {
          await this.refresh();
          await this.chrome.storage.local.set({ pairing: this.pairing });
        } catch (error) { this.pairing = previous; throw error; }
        return this.state();
      }
      case 'add-account':
        await this.api('/v1/accounts', 'POST', message.account);
        return this.refresh();
      case 'add-tor': {
        const account = await this.api('/v1/providers/tor', 'POST', {
          name: typeof message.name === 'string' && message.name.trim() ? message.name.trim().slice(0, 120) : 'Tor exit',
          country: typeof message.country === 'string' ? message.country.trim().toLowerCase().slice(0, 2) : ''
        });
        await this.api('/v1/refresh', 'POST', {});
        const state = await this.refresh();
        return { ...state, added: account };
      }
      case 'test-account': {
        if (!/^[a-zA-Z0-9_-]{1,80}$/.test(message.id)) throw new Error('Invalid account.');
        // A cold managed Tor route may need most of a minute to bootstrap, so this call
        // gets a longer budget than ordinary control traffic.
        const probe = await this.api(`/v1/accounts/${message.id}/test`, 'POST', {}, 120000);
        const state = await this.refresh();
        return { ...state, ...probe };
      }
      case 'new-circuit': {
        if (!/^[a-zA-Z0-9_-]{1,80}$/.test(message.id)) throw new Error('Invalid account.');
        await this.api(`/v1/accounts/${message.id}/newcircuit`, 'POST', {});
        await this.api('/v1/refresh', 'POST', {}).catch(() => {});
        return this.refresh();
      }
      case 'toggle-account':
        if (!/^[a-zA-Z0-9_-]{1,80}$/.test(message.id) || typeof message.enabled !== 'boolean') throw new Error('Invalid account.');
        await this.api(`/v1/accounts/${message.id}`, 'PATCH', { enabled: message.enabled });
        return this.refresh();
      case 'remove-account':
        if (!/^[a-zA-Z0-9_-]{1,80}$/.test(message.id)) throw new Error('Invalid account.');
        await this.api(`/v1/accounts/${message.id}`, 'DELETE');
        return this.refresh();
      case 'rotate': {
        if (Number.isInteger(message.tabId) && message.tabId >= 0) {
          const tab = await this.chrome.tabs.get(message.tabId).catch(() => null);
          if (tab?.incognito) throw new Error('Site retries are unavailable in Incognito.');
        }
        return this.rotate(message.host, message.tabId, message.url);
      }
      case 'reset':
        this.rotations = {};
        await this.chrome.storage.session.set({ rotations: {} });
        await this.apply();
        return this.state();
      case 'export': return { version: 1, config: this.config };
      case 'import':
        if (message.value?.version !== 1) throw new Error('Unsupported preferences file.');
        return this.save({ ...message.value.config, enabled: false }, message.revision);
      default: throw new Error('Unknown command.');
    }
  }

  async retry(details) {
    if (details.type !== 'main_frame' || details.tabId < 0 || !this.config.enabled) return;
    const eligible = details.statusCode === 451 || /^net::ERR_(PROXY_CONNECTION_FAILED|SOCKS_CONNECTION_FAILED|TUNNEL_CONNECTION_FAILED|CONNECTION_TIMED_OUT|CONNECTION_RESET)$/.test(details.error || '');
    if (!eligible) return;
    const tab = await this.chrome.tabs.get(details.tabId).catch(() => null);
    if (!tab || tab.incognito || (tab.pendingUrl || tab.url) !== details.url) return;
    let host;
    try { host = new URL(details.url).hostname; } catch { return; }
    const route = decideRoute(this.config, this.snapshot, this.rotations, host);
    if (route.direct || route.pinned || !route.proxies.length) return;
    // A single managed Tor exit is not rotated automatically: changing the exit IP
    // mid-session is what makes a site treat the visit as suspicious. The owner can
    // still request one explicitly with Next exit.
    if (route.proxies.length === 1 && route.proxies[0].provider === 'tor' && route.proxies[0].managed) return;
    // Each retry removes one candidate for ten minutes; exhaustion never reloads.
    try {
      await this.rotate(host, details.tabId, details.url);
    } catch (error) {
      // Running out of alternative exits is a normal stop, not a failure to surface.
      if (!/only one exit|No more available accounts/i.test(error.message || '')) throw error;
    }
  }
}

if (globalThis.chrome?.runtime?.id) {
  const controller = new Controller(chrome);
  const ready = controller.init().catch(error => { controller.error = error.message; return controller.badge(); });
  const run = task => controller.enqueue(async () => { await ready; return task(); });
  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (sender.id !== chrome.runtime.id) return false;
    const own = sender.url?.startsWith(chrome.runtime.getURL(''));
    const channel = senderChannel(message, sender);
    if (!channel || (channel === 'own' && !own)) return false;
    run(async () => {
      if (channel === 'own') return controller.handle(message);
      const value = await controller.proton.content(message, sender);
      if (message.type === 'proton-import') await controller.refresh().catch(() => {});
      return value;
    }).then(value => reply({ ok: true, value }), error => reply({ ok: false, error: error.message }));
    return true;
  });
  chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === 'health' && controller.pairing) run(() => controller.refresh()).catch(() => {});
    if (alarm.name === 'agents' && controller.pairing) run(() => controller.pollAgents()).catch(() => {});
  });
  chrome.webRequest.onCompleted.addListener(details => { run(() => controller.retry(details)).catch(() => {}); }, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] });
  chrome.webRequest.onErrorOccurred.addListener(details => { run(() => controller.retry(details)).catch(() => {}); }, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] });
  chrome.proxy.settings.onChange.addListener(() => { run(() => controller.badge()).catch(() => {}); });
  // A closed signup tab is the owner's decision, so record it as closed and clear the pause point.
  chrome.tabs.onRemoved.addListener((tabId) => {
    if (controller.proton?.tab && controller.proton.tab.tabId === tabId) {
      controller.proton.rememberTab(tabId, true).catch(() => {});
    }
  });
  chrome.alarms.create('health', { periodInMinutes: 1 });
  chrome.alarms.create('agents', { periodInMinutes: 0.5 });
  ready.then(() => { if (controller.pairing) run(() => controller.refresh()).catch(() => {}); });
}
