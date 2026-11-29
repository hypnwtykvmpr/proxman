const ORIGINS = new Set(['https://account.protonvpn.com', 'https://account.proton.me']);
// `payment-required` is deliberately absent from ACTIVE: the gate is terminal for the attempt —
// no resume, no expiry back into a live state — even if the payment form later disappears.
const ACTIVE = new Set(['opening', 'signup', 'password', 'verification', 'login', 'generating', 'waiting', 'attention', 'unconfirmed', 'importing']);
const STAGES = new Set(['signup', 'password', 'verification', 'login', 'generating', 'waiting', 'attention', 'unconfirmed', 'payment-required']);
// What the authorized tab may say about the page it is on: flags and a handful of button labels,
// never a field value. Without it "stage: login" cannot distinguish "waiting for the form to
// render" from "pressed Continue and nothing moved", and staging a live flow means guessing.
export function pageDetail(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const flag = key => value[key] === true;
  return {
    path: typeof value.path === 'string' && value.path.startsWith('/') ? value.path.slice(0, 80) : '',
    emailField: flag('emailField'),
    passwordField: flag('passwordField'),
    submit: flag('submit'),
    clicked: flag('clicked'),
    error: typeof value.error === 'string' ? value.error.slice(0, 120) : '',
    buttons: Array.isArray(value.buttons)
      ? value.buttons.filter(label => typeof label === 'string' && label).slice(0, 6).map(label => label.slice(0, 32))
      : [],
  };
}
const TTL = 60 * 60 * 1000;
// How long a signed-in Proton tab may sit on a page the login branch cannot use before the worker
// sends it to the WireGuard generator.
const NUDGE_AFTER_MS = 15000;
// The only pause points the shared machine can report (D20). An allowlist, not free text: the
// content script sees arbitrary page copy, and a pause reason is published in the UI and in the
// agent state, so anything outside this set must be refused rather than stored.
export const PAUSE_POINTS = new Set(['password', 'captcha', 'terms']);

export function isProtonUrl(value) { try { return ORIGINS.has(new URL(value).origin); } catch { return false; } }
export function protonTabState(tab) {
  if (!tab) return 'closed';
  const url = tab.pendingUrl || tab.url || '';
  if (isProtonUrl(url)) return 'live';
  return !url || url === 'about:blank' || url.startsWith('chrome://newtab') ? 'pending' : 'left';
}
export class ProtonSetup {
  constructor(chrome, api) { this.chrome = chrome; this.api = api; this.session = null; this.prepared = null; }
  async init() {
    const value = await this.chrome.storage.session.get('protonSetup');
    this.session = value.protonSetup || null;
    // The setup record expires with its stage; this does not. It is what stops a second window.
    let local = {};
    try { local = (await this.chrome.storage?.local?.get?.('protonTab')) || {}; } catch { local = {}; }
    this.tab = local?.protonTab && Number.isInteger(local.protonTab.tabId) ? local.protonTab : null;
  }
  /** Remember which tab this flow opened, and whether the owner closed it. */
  async rememberTab(tabId, closed = false) {
    // The stage travels with the record because `storage.session` does not survive a browser restart:
    // with only {tabId, closed} left, the guard could not tell a finished flow from a live one and
    // opened a second window over a restored tab.
    this.tab = { tabId, closed, stage: this.session?.stage ?? this.tab?.stage ?? null };
    try { await this.chrome.storage?.local?.set?.({ protonTab: this.tab }); } catch { /* storage optional in tests */ }
  }
  /**
   * Forget the tracked tab entirely. The closed marker exists to stop a duplicate window inside a
   * live flow; once that flow is over it is history, and keeping it made a closed tab block every
   * later setup for ever (an agent could never start a second one, which is what the browser suite
   * caught on 2026-11-22).
   */
  async forgetTab() {
    this.tab = null;
    try { await this.chrome.storage?.local?.remove?.('protonTab'); } catch { /* storage optional in tests */ }
  }
  /**
   * Where the tracked tab actually stands, asked of the browser rather than of a record:
   * `live` (on a Proton page), `pending` (the blank tab `start` made and has not navigated yet, or a
   * tab whose URL the browser did not report), `left` (open, but the owner navigated it somewhere that
   * is not Proton) or `closed`. Without `left`, a tab the owner sent to another site counted as a live
   * setup tab: Resume refused it and said "closed", while Authorize only re-focused that page, so the
   * owner was stuck until he closed a tab Proxman would not replace.
   */
  async trackedTabState() {
    if (!this.tab || !Number.isInteger(this.tab.tabId)) return 'none';
    const tab = await this.chrome.tabs.get(this.tab.tabId).catch(() => null);
    return protonTabState(tab);
  }
  async persist() {
    await this.chrome.storage.session.set({ protonSetup: this.session });
    // Keep the persisted stage in step with the session so a browser restart cannot downgrade a live
    // flow to "unknown" (which the guard would then read as finished and reopen).
    if (this.tab && Number.isInteger(this.tab.tabId)) {
      const stage = this.session?.stage ?? null;
      if (this.tab.stage !== stage) {
        this.tab = { ...this.tab, stage };
        try { await this.chrome.storage?.local?.set?.({ protonTab: this.tab }); } catch { /* storage optional */ }
      }
    }
  }
  // A browser that is already signed in to Proton answers /login with the account dashboard, where
  // the login branch has nothing to do: no address field, no password field, no "Continue". The
  // content script then reports nothing and the setup sits at stage `login` while the tab is on
  // https://account.protonvpn.com/dashboardV2 — measured live on 2026-11-21. The worker can see the
  // tab, so after NUDGE_AFTER_MS it sends that tab to the WireGuard generator once. Once only: if
  // Proton bounces /downloads back to /login we must not loop.
  async maybeNudge(now = Date.now()) {
    const s = this.session;
    if (!s || s.nudged || s.pausePoint || s.tabId == null || !ACTIVE.has(s.stage)) return null;
    if (s.stage !== 'opening' && s.stage !== 'login') return null;
    if (now - s.createdAt < NUDGE_AFTER_MS) return null;
    const tab = await this.chrome.tabs.get(s.tabId).catch(() => null);
    let target = null;
    try { target = new URL(String(tab?.url || '')); } catch { return null; }
    if (!ORIGINS.has(target.origin) || !/^\/dashboard(?:V2)?\/?$/.test(target.pathname)) return null;
    s.nudged = true; s.stage = 'generating'; s.pausePoint = null;
    await this.persist();
    await this.chrome.tabs.update(s.tabId, { url: `${target.origin}/downloads?language=en` }).catch(() => {});
    return s.tabId;
  }
  public() {
    if (!this.session) return null;
    const s = { ...this.session };
    if (ACTIVE.has(s.stage) && Date.now() > s.expiresAt) s.stage = 'expired';
    return s;
  }
  async start(value = {}) {
    // A crash between creating the tab and remembering it leaves the tab id in the session only;
    // adopting it keeps the retry from opening a second window over the tab that is already there.
    if (!this.tab && Number.isInteger(this.session?.tabId)) {
      this.tab = { tabId: this.session.tabId, closed: false, stage: this.session.stage ?? null };
    }
    const tabState = await this.trackedTabState();
    // `public()` applies the one-hour expiry, so an hour-old setup that is still marked `password`
    // counts as over: it can be resumed by nobody and must not hold the next setup hostage. When the
    // session is gone (a Chrome restart clears `storage.session`) the stage persisted beside the tab
    // record answers instead, because otherwise both conditions below read false and the guard
    // forgot the owner's closure and opened a window.
    const stage = this.public()?.stage ?? this.tab?.stage ?? null;
    // Only a flow that ENDED may clear the record: anything else — active, aged out, attention, or
    // unknown — still stands for a setup that did not finish. `payment-required` ended too: the
    // gate is terminal for the attempt, so its dead tab must not hold the next setup hostage.
    const unfinished = stage !== 'complete' && stage !== 'cancelled' && stage !== 'payment-required';
    if (this.session && ACTIVE.has(stage)) {
      // Only a recorded session can be resumed or cancelled, so this message is for that case. With
      // the session gone (a browser restart) a live tab is simply re-focused below: the guard's job
      // is to open no second window, not to offer a Resume that cannot work.
      if (tabState === 'live' || tabState === 'pending') {
        throw new Error('A Proton setup is already active. Resume or cancel it first.');
      }
    }
    // A live tab is re-focused, a tab the owner closed is
    // refused while its setup is still unfinished, and nothing here ever opens a second window.
    let reusableTab;
    if (this.tab && Number.isInteger(this.tab.tabId) && tabState !== 'none') {
      if (tabState === 'live' || tabState === 'pending') {
        if (value.restart !== true) {
          await this.chrome.tabs.update(this.tab.tabId, { active: true });
          return this.public();
        }
        reusableTab = this.tab.tabId;
      } else if (tabState === 'left') {
        // Open, but no longer a Proton tab: Resume cannot work in it and re-focusing it (what this
        // branch used to do) left the owner on the wrong page with no way forward. Stop tracking it
        // and let the explicit press below open one fresh sign-in tab.
        await this.forgetTab();
      } else if (!value.restart && unfinished) {
        // Anything unfinished — including `expired`, a stage the browser session no longer carries
        // after a restart, or a record written before stages were persisted — means the tab that went
        // away belonged to a live flow, and the owner's close does not expire with the record. Only
        // the owner's own Authorize press passes `restart`; without this branch an agent retry after
        // the TTL, or after any browser restart, opened a fresh window (measured 2026-11-22, the
        // 18:40 window-spam class).
        await this.rememberTab(this.tab.tabId, true);
        throw new Error("The Proton tab was closed. Press 'Authorize Proton setup' again to open a new one; Proxman will not reopen a tab you closed.");
      } else {
        // Finished setup, closed tab: nothing is being resumed, so the record is history rather than
        // a guard. Keeping it refused every later setup whose predecessor's tab the owner had closed.
        await this.forgetTab();
      }
    }
    const mode = value.mode === 'existing' ? 'existing' : 'create';
    const email = typeof value.email === 'string' ? value.email.trim() : '';
    const name = (typeof value.name === 'string' ? value.name.trim() : '') || 'Proton Free';
    if (!/^[^\s@]{1,128}@[^\s@.]+(?:\.[^\s@.]+)+$/.test(email) || email.length > 254 || name.length > 120) throw new Error('Enter an email address and a label (up to 120 characters).');
    try { await this.api('/v1/status'); }
    catch { throw new Error('Start or reconnect the local helper in Set up Proxman, then authorize again.'); }
    const saved = await this.api('/v1/proton/setups', 'POST', { email, name, mode });
    this.session = { id: saved.id, email, name, mode, tabId: null, stage: 'opening', pausePoint: null, createdAt: Date.now(), expiresAt: Date.now() + TTL, attempt: 0 };
    await this.persist();
    try {
      // Open blank first so authorization exists before the content script runs.
      const tabId = reusableTab ?? (await this.chrome.tabs.create({ url: 'about:blank', active: true })).id;
      this.session.tabId = tabId; await this.persist();
      await this.rememberTab(tabId);
      const target = mode === 'create' ? 'https://account.protonvpn.com/signup?plan=free&language=en' : 'https://account.protonvpn.com/login?language=en';
      // A tab that stays on about:blank leaves the setup in `opening` for its whole hour. The
      // browser suite saw that as a 45 s timeout on roughly one run in three, with the created
      // tab still blank. Chrome can drop a URL change issued while the tab is still starting, so
      // wait for the blank document to finish loading before navigating.
      for (let wait = 0; wait < 12; wait += 1) {
        const current = await this.chrome.tabs.get(tabId).catch(() => null);
        if (!current || !current.status || current.status === 'complete') break;
        await new Promise(resolve => setTimeout(resolve, 250));
      }
      await this.chrome.tabs.update(tabId, { url: target, active: true });
    } catch {
      this.session.stage = 'attention'; await this.persist(); throw new Error('Could not open the Proton tab. Saved sign-in details remain in the helper.');
    }
    return this.public();
  }
  async authorize(sender) {
    const s = this.public();
    if (!s || !ACTIVE.has(s.stage) || s.stage === 'attention' || sender.frameId !== 0 || sender.tab?.incognito || sender.tab?.id !== s.tabId || !isProtonUrl(sender.url)) throw new Error('This is not an authorized Proton setup tab.');
    const tab = await this.chrome.tabs.get(s.tabId).catch(() => null);
    if (!tab || tab.url !== sender.url || tab.incognito) throw new Error('This is not the current authorized Proton document.');
    return s;
  }
  async content(message, sender) {
    const s = await this.authorize(sender);
    switch (message.type) {
      case 'proton-check': return s;
      case 'proton-connect': {
        const saved = await this.api(`/v1/proton/setups/${s.id}`);
        // The generated password is returned to the authorized tab only: `persist()` writes to
        // extension storage, so it may never be added to `this.session` (it is not).
        return { ...s, password: s.mode === 'create' ? saved.password : '' };
      }
      case 'proton-progress':
        if (!STAGES.has(message.stage)) throw new Error('Invalid setup stage.');
        this.session.stage = message.stage;
        // A terminal payment gate supersedes any human prompt the flow was paused on: keeping the
        // old point would tell the agent state the setup is waiting for a password it can never use.
        if (message.stage === 'payment-required') this.session.pausePoint = null;
        // Only a bounded, sanitised shape reaches state: page copy is not a message bus.
        this.session.detail = Object.prototype.hasOwnProperty.call(message, 'detail') ? pageDetail(message.detail) : this.session.detail || null;
        await this.persist(); return this.public();
      case 'proton-pause': {
        // D20: the page's pause point is published so the options page and an agent can say what
        // the flow is waiting for without a CDP read of the closed-off page. Allowlisted, so page
        // copy can never be smuggled into state.
        const point = message.point == null ? null : String(message.point);
        if (point !== null && !PAUSE_POINTS.has(point)) throw new Error('Invalid pause point.');
        this.session.pausePoint = point; await this.persist(); return this.public();
      }
      case 'proton-decide': {
        const decision = await this.api('/v1/decisions/proton', 'POST', message.features);
        this.session.decision = decision; await this.persist(); return decision;
      }
      case 'proton-import': {
        if (typeof message.wireguard !== 'string' || message.wireguard.length > 60000 || !message.wireguard.includes('[Interface]') || !message.wireguard.includes('[Peer]')) throw new Error('No generated WireGuard configuration was found.');
        this.session.stage = 'importing'; this.session.pausePoint = null; await this.persist();
        try {
          const account = await this.api('/v1/accounts', 'POST', { provider: 'proton', name: s.name, region: '', wireguard: message.wireguard, setupId: s.id });
          this.session.stage = 'complete'; this.session.accountId = account.id; await this.persist();
          return this.public();
        } catch {
          this.session.stage = 'attention'; await this.persist(); throw new Error('Configuration import failed. Check the helper and resume; retries cannot duplicate this account.');
        }
      }
      default: throw new Error('Unsupported Proton setup message.');
    }
  }
  async cancel() { if (this.session) { this.session.stage = 'cancelled'; this.session.pausePoint = null; this.session.detail = null; await this.persist(); } return this.public(); }
  async resume() {
    const s = this.public();
    if (!s || !ACTIVE.has(s.stage)) throw new Error("No active authorization. Press 'Authorize Proton setup' to begin a new one.");
    // Validate the tab BEFORE mutating: a refused resume used to reset the stage to `waiting` first,
    // so a refusal left the setup looking freshly active with no tab behind it.
    const tab = await this.chrome.tabs.get(this.session?.tabId).catch(() => null);
    if (!tab) {
      if (this.session?.tabId) await this.rememberTab(this.session.tabId, true);
      throw new Error("The setup tab was closed. Press 'Authorize Proton setup' to open a new one; Proxman will not reopen a tab you closed.");
    }
    // A tab the owner navigated elsewhere was reported as "closed", and the record was marked closed
    // with it, so the button the message names could not re-arm without the human-only `restart`. It
    // is a different state: nothing was closed, the page just is not Proton any more.
    if (!isProtonUrl(tab.url)) throw new Error("The setup tab has left Proton. Press 'Authorize Proton setup' to open a new one.");
    this.session.stage = 'waiting'; this.session.pausePoint = null; this.session.attempt++; await this.persist();
    await this.focus();
    await this.chrome.tabs.sendMessage(this.session.tabId, { type: 'proton-resumed' }).catch(() => {});
    return this.public();
  }
  async focus() {
    if (!this.session?.tabId) throw new Error('The Proton tab is unavailable.');
    const tab = await this.chrome.tabs.get(this.session.tabId).catch(() => null);
    if (!tab) throw new Error("The setup tab was closed. Press 'Authorize Proton setup' to open a new one.");
    if (!isProtonUrl(tab.url)) throw new Error("The setup tab has left Proton. Press 'Authorize Proton setup' to open a new one.");
    await this.chrome.tabs.update(this.session.tabId, { active: true }); return this.public();
  }
}
