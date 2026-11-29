export const BLOCK = 'PROXY 127.0.0.1:1';
export const MAX_AGE = 180000;
export const ROTATION_TTL = 600000;
// 'windscribe' is retained only so older helper snapshots stay readable; it is
// always forced disabled. 'proxy' is a remote HTTP CONNECT or SOCKS5 endpoint; a
// TLS-to-proxy ('https') scheme is not implemented and is refused below rather than
// being silently downgraded to plaintext.
const providers = new Set(['proton', 'wireguard', 'riseup', 'vpngate', 'tor', 'proxy', 'windscribe']);
const schemes = new Set(['http', 'https', 'socks5']);

// One label per provider. Kept here rather than in the options page so a provider the UI
// was never taught about cannot surface as a raw slug — and the product's own call-to-action
// providers (RiseupVPN, VPN Gate) always read as what they are.
const PROVIDER_LABELS = {
  proton: 'Proton Free', wireguard: 'WireGuard', riseup: 'RiseupVPN', vpngate: 'VPN Gate',
  tor: 'Tor', proxy: 'Proxy', windscribe: 'Legacy desktop gateway (disabled)',
};

export function providerLabel(account) {
  const provider = account && account.provider;
  const name = PROVIDER_LABELS[provider];
  // Loud rather than a raw slug on screen: a provider added to the snapshot validator without
  // a label here must fail its test, not quietly render as "riseup" to the owner.
  if (!name) throw new Error(`No display label for provider ${String(provider)}.`);
  if (provider === 'tor') return account.managed ? 'Tor · managed' : 'Tor';
  if (provider === 'proxy') return `${String(account.scheme || 'http').toUpperCase()} proxy`;
  return name;
}

// An exit territory is only acceptable if the blocked sites can actually be served from it.
// These are the jurisdictions where the destination is unlawful, SNI-blocked, or subject to the
// age-verification state bans this tool exists to escape; an exit there cannot do the product's
// job. `uk` is not an ISO code (the UK is `gb`) and is rejected rather than guessed.
export const BLOCKED_COUNTRIES = new Set(['us', 'fr', 'gb', 'uk', 'au', 'kr', 'th', 'ru']);

// The exit country must be measured, not assumed: an unlabelled account is ineligible. The
// helper labels a healthy exit from Cloudflare's `loc=` field (Tor reports the pseudo-code T1).
export function countryAllowed(account) {
  const code = account && account.country;
  return typeof code === 'string' && /^[a-z]{2}$/.test(code) && code !== 't1' && !BLOCKED_COUNTRIES.has(code);
}

export function eligibleProtonFreeServer(name) {
  const match = /^([A-Z]{2})-FREE[#-]\d+$/i.exec(name);
  return Boolean(match && countryAllowed({ country: match[1].toLowerCase() }));
}

export function defaults() {
  return { enabled: false, mode: 'sites', fallback: 'block', accountOrder: [], disabledAccounts: [], rules: [] };
}

export function normalizeDomain(value) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('Enter a domain or website URL.');
  let input = value.trim().replace(/^\*\./, '');
  if (!input || /[\s;"'\\<>]/.test(input)) throw new Error('Invalid domain.');
  let url;
  try { url = new URL(input.includes('://') ? input : `https://${input}`); }
  catch { throw new Error('Invalid domain.'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.port) throw new Error('Use a website domain without credentials or a port.');
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (host.length > 253 || !host.includes('.') || /^[\d.]+$/.test(host) || host.endsWith('.localhost') || host.endsWith('.local') || !host.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label))) throw new Error('Enter a public website domain.');
  return host;
}

export function validateConfig(value) {
  if (!value || typeof value !== 'object' || typeof value.enabled !== 'boolean' || !['sites', 'global'].includes(value.mode)) throw new Error('Invalid routing settings.');
  const result = { enabled: value.enabled, mode: value.mode, fallback: value.fallback === 'direct' ? 'direct' : 'block' };
  for (const key of ['accountOrder', 'disabledAccounts']) {
    if (!Array.isArray(value[key]) || value[key].length > 100 || value[key].some(x => typeof x !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(x))) throw new Error('Invalid account list.');
    result[key] = [...new Set(value[key])];
  }
  if (!Array.isArray(value.rules) || value.rules.length > 500) throw new Error('Maximum 500 site rules.');
  result.rules = value.rules.map(rule => {
    if (!rule || typeof rule.accountId !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(rule.accountId)) throw new Error('Invalid account in rule.');
    return { domain: normalizeDomain(rule.domain), accountId: rule.accountId };
  });
  if (new Set(result.rules.map(rule => rule.domain)).size !== result.rules.length) throw new Error('Each domain can have only one rule.');
  return result;
}

/** Human-readable age of a snapshot, for the one place that has to say how blind it is. */
export function describeSnapshotAge(snapshot, now = Date.now()) {
  if (!snapshot || !Number.isFinite(snapshot.generatedAt)) return 'no health data yet';
  const seconds = Math.max(0, Math.round((now - snapshot.generatedAt) / 1000));
  if (seconds < 90) return `${seconds} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  return `${(seconds / 3600).toFixed(seconds < 36000 ? 1 : 0)} h`;
}

/**
 * Say out loud when routing is on but the data behind it is stale.
 *
 * A refused snapshot leaves the worker holding its previous one, and every `isRoutableIn` check then
 * fails — so the page showed "Routing is on" with a full account list and routed nothing, which is
 * exactly how a fourteen-hour-old snapshot from an out-of-date extension build looked normal. The
 * age is the fact the owner needs; the cause is named when the worker knows it.
 */
export function stalenessNotice(state, now = Date.now()) {
  if (!state || !state.config || !state.config.enabled) return null;
  const snapshot = state.snapshot;
  const age = snapshot && Number.isFinite(snapshot.generatedAt) ? Math.max(0, now - snapshot.generatedAt) : null;
  if (age !== null && age <= MAX_AGE) return null;
  const suffix = typeof state.error === 'string' && state.error ? ` (${state.error})` : '';
  return {
    level: 'error',
    message: age === null
      ? `Routing is on, but the helper has returned no health data yet${suffix}.`
      : `The last exit check is ${describeSnapshotAge(snapshot, now)} old${suffix}. Proxman needs fresh results before it can use an exit. Check that the helper is running and matches your extension version.`,
  };
}

export function validateSnapshot(value, now = Date.now()) {
  if (!value || !Number.isFinite(value.generatedAt) || value.generatedAt > now + 30000 || !Array.isArray(value.accounts) || value.accounts.length > 100) throw new Error('Invalid companion response.');
  const seen = new Set();
  // Name the offending account instead of one anonymous refusal. A single unreadable account makes
  // the whole snapshot unusable and the worker keeps its previous one, so the owner used to see only
  // "Invalid account from companion." while a fourteen-hour-old snapshot stayed on screen — the
  // commonest cause being an extension build older than the helper's provider list. The refusal
  // itself is unchanged (fail-closed); only the message carries the diagnosis.
  const refuse = (account, reason) => {
    const provider = account && typeof account.provider === 'string' ? account.provider.slice(0, 40) : 'unknown';
    const label = account && typeof account.name === 'string' ? account.name.slice(0, 40) : 'unnamed';
    return new Error(`Invalid account from companion (${label}, provider ${provider}): ${reason}.`);
  };
  const accounts = value.accounts.map(account => {
    if (!account || typeof account !== 'object') throw refuse(account, 'not an object');
    if (typeof account.id !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(account.id)) throw refuse(account, 'account id is not a token');
    if (seen.has(account.id)) throw refuse(account, 'duplicate account id');
    if (!providers.has(account.provider)) throw refuse(account, 'this extension build may be older than the helper, or the provider is not one it supports');
    if (typeof account.name !== 'string' || account.name.length > 120) throw refuse(account, 'account name is missing or too long');
    if (!Number.isInteger(account.port) || account.port < 1 || account.port > 65535 || (account.provider !== 'proxy' && account.port < 1024)) throw refuse(account, 'port is out of range');
    if (typeof account.enabled !== 'boolean' || typeof account.healthy !== 'boolean') throw refuse(account, 'enabled/healthy are not booleans');
    if (!Number.isFinite(account.checkedAt) || account.checkedAt > now + 30000) throw refuse(account, 'checkedAt is not a past timestamp');
    seen.add(account.id);
    // Only metadata is accepted; arbitrary hosts or remote PAC code are never used.
    const result = { id: account.id, name: account.name, provider: account.provider, port: account.port, enabled: account.enabled, healthy: account.healthy, checkedAt: account.checkedAt };
    if (account.provider === 'proxy') {
      if (typeof account.host !== 'string' || !/^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/.test(account.host) || !schemes.has(account.scheme)) throw new Error('Invalid proxy endpoint from companion.');
      // A remote proxy on 80/443 is normal and is why the port rule above exempts `proxy`; a
      // LOOPBACK proxy endpoint is not: it would point the route at a service on this machine
      // (Crush, 2026-11-21), which no provider ever needs and a tampered snapshot could use.
      // The check runs on the CANONICAL host, because 127.1, 2130706433, 0x7f000001 and 0x7f.1 all
      // reach 127.0.0.1 and a plain string test let every one of them through (Crush, same review).
      const canonical = canonicalHost(account.host);
      if (!canonical) throw refuse(account, 'proxy endpoint is not a valid host');
      if (loopback(canonical) || canonical === '0.0.0.0' || /\.(local|localdomain|internal|home\.arpa)$/i.test(canonical)) throw refuse(account, 'proxy endpoint must not be a loopback address');
      result.host = canonical;
      result.scheme = account.scheme;
      if (account.scheme === 'https') {
        // We only implement plaintext CONNECT and SOCKS5. Downgrading a TLS proxy to
        // plaintext would be a silent security downgrade, so disable the exit instead.
        result.enabled = false;
        result.healthy = false;
        result.error = 'HTTPS proxies are not supported. Re-add this endpoint as HTTP CONNECT or SOCKS5.';
      }
    }
    if (account.managed === true) result.managed = true;
    if (typeof account.country === 'string' && /^[a-z]{2}$/.test(account.country)) result.country = account.country;
    // Territory verdicts travel with the account so the gate below cannot be argued away by a
    // label alone: an exit the helper proved ineligible, blocked or unconfirmed stays refused
    // even if a snapshot from another (or older) helper only sent `healthy: true` and a code.
    if ('eligible' in account) result.eligible = account.eligible === true;
    if (account.territoryUnconfirmed === true) result.territoryUnconfirmed = true;
    if (account.territoryBlocked === true) result.territoryBlocked = true;
    if (account.territory && typeof account.territory === 'object' && !Array.isArray(account.territory)) {
      result.territory = {};
      for (const [source, code] of Object.entries(account.territory).slice(0, 8)) {
        if (!/^[A-Za-z0-9_-]{1,40}$/.test(source) || ['constructor', 'prototype', '__proto__'].includes(source)) continue;
        if (typeof code === 'string' && /^[A-Za-z]{2}$/.test(code)) result.territory[source] = code.toLowerCase();
      }
    }
    for (const key of ['region', 'exitIp', 'error', 'latencyMs']) if (account[key] !== undefined) result[key] = typeof account[key] === 'string' ? account[key].slice(0,240) : account[key];
    if (result.provider === 'windscribe') {
      result.enabled = false;
      result.healthy = false;
      result.error = 'Desktop VPN gateway disabled: browser-profile isolation is required.';
    }
    if (Object.hasOwn(account, 'oracle')) {
      result.enabled = false;
      result.healthy = false;
      result.error = 'Oracle route disabled because signup requires payment information.';
    }
    return result;
  });
  const result = { accounts, generatedAt: value.generatedAt };
  if (value.diagnosis && typeof value.diagnosis === 'object' && ['ok', 'warn', 'error'].includes(value.diagnosis.level) && typeof value.diagnosis.message === 'string') {
    result.diagnosis = { level: value.diagnosis.level, code: String(value.diagnosis.code || '').slice(0, 40), message: value.diagnosis.message.slice(0, 300) };
  }
  return result;
}

// WHATWG URL parses the old IPv4 spellings the way a resolver does: 127.1, 2130706433, 0x7f000001,
// 0x7f.1 and 017700000001 all become 127.0.0.1. Comparing the canonical form is the only way a
// string test cannot be walked past (Crush, 2026-11-21). Returns null for anything that is not a
// bare host — credentials, a port, a path, a query.
function canonicalHost(value) {
  try {
    const parsed = new URL(`http://${value}`);
    if (parsed.username || parsed.password || parsed.port || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    return parsed.hostname.replace(/^\[|\]$/g, '');
  } catch { return null; }
}

function loopback(host) {
  return host === 'localhost' || host.endsWith('.localhost') || /^127\.\d+\.\d+\.\d+$/.test(host) || host === '::1' || host === '[::1]';
}

function routingHost(value) {
  if (typeof value !== 'string' || !value || value.length > 253 || /[\s\/\\@?#;"'<>]/.test(value)) throw new Error('Invalid routing host.');
  const input = value.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  try {
    const url = new URL(`http://${input.includes(':') ? `[${input}]` : input}/`);
    return url.hostname.replace(/^\[|\]$/g, '');
  } catch { throw new Error('Invalid routing host.'); }
}

// The one rule for "this exit can serve traffic right now": enabled, healthy, fresh, not in the
// user's disabled list, and territory-eligible. Exported because the options page, the popup and
// the toolbar badge each used to recompute a weaker version and displayed "1 available" while
// `decideRoute` returned no route at all.
export function isRoutable(account, config = defaults(), now = Date.now()) {
  if (!account || account.enabled !== true || account.healthy !== true) return false;
  if (account.eligible === false || account.territoryUnconfirmed === true || account.territoryBlocked === true) return false;
  if (!Number.isFinite(account.checkedAt) || now - account.checkedAt > MAX_AGE) return false;
  if ((config.disabledAccounts || []).includes(account.id)) return false;
  return countryAllowed(account);
}

// Snapshot-scoped form of the same rule: an account is only routable while the snapshot that
// described it is fresh. Every surface (router, badge, popup, options) uses this one, so none of
// them can report an exit the router would refuse — Crush caught options.js skipping the age check.
export function isRoutableIn(account, snapshot, config = defaults(), now = Date.now()) {
  if (!snapshot || !Number.isFinite(snapshot.generatedAt) || now - snapshot.generatedAt > MAX_AGE) return false;
  return isRoutable(account, config, now);
}

export function decideRoute(config, snapshot, rotations, host, now = Date.now()) {
  host = host ? routingHost(host) : '';
  if (!config.enabled || loopback(host)) return { direct: true, proxies: [], key: host };
  const rule = [...config.rules].sort((a,b) => b.domain.length - a.domain.length).find(rule => host === rule.domain || host.endsWith(`.${rule.domain}`));
  if (!rule && config.mode !== 'global') return { direct: true, proxies: [], key: host };
  const key = rule?.domain || host;
  const pinned = rule && rule.accountId !== 'auto' ? rule.accountId : null;
  let accounts = snapshot ? snapshot.accounts.filter(account => isRoutableIn(account, snapshot, config, now)) : [];
  // isRoutable already refuses a helper verdict of ineligible/blocked/unconfirmed and any country
  // the destination cannot be served from (D9), so the pool here is exactly what may route.
  const rank = id => { const index = config.accountOrder.indexOf(id); return index === -1 ? 1000 : index; };
  // D8: Tor cannot sustain a location, so it ranks below every other provider. A user's
  // explicit order still decides among the real providers, and a pin still overrides this.
  // VPN Gate is operator-controlled but its exits are volunteers who can observe traffic, so
  // it is a fallback: above Tor, below every provider with an accountable operator.
  const providerTier = account => account.provider === 'tor' ? 2 : account.provider === 'vpngate' ? 1 : 0;
  accounts.sort((a,b) => providerTier(a) - providerTier(b) || rank(a.id) - rank(b.id));
  if (pinned) accounts = accounts.filter(account => account.id === pinned);
  const rotation = rotations[key];
  if (rotation && rotation.until > now && !pinned) accounts = accounts.filter(account => !rotation.excluded.includes(account.id));
  return { direct: false, proxies: accounts, key, pinned };
}

export function rotateRoute(config, snapshot, rotations, host, now = Date.now()) {
  host = routingHost(host);
  const route = decideRoute(config, snapshot, rotations, host, now);
  if (route.direct) throw new Error('This site has no active proxy rule.');
  if (route.pinned) throw new Error('This rule is pinned. Select the automatic pool to rotate accounts.');
  if (!route.proxies.length) throw new Error('No more available accounts. Reset retries or wait for recovery.');
  // Excluding the last remaining exit would block the site for the whole retry window.
  if (route.proxies.length < 2) throw new Error('This site has only one exit. Add another route to switch exits.');
  const previous = rotations[route.key];
  return { ...rotations, [route.key]: { excluded: [...new Set([...(previous?.until > now ? previous.excluded : []), route.proxies[0].id])], until: now + ROTATION_TTL } };
}

export function proxyString(account) {
  // Remote proxies carry their own scheme; loopback tunnels are always SOCKS5.
  if (account.provider === 'proxy') return `${account.scheme === 'socks5' ? 'SOCKS5' : 'PROXY'} ${account.host}:${account.port}`;
  return `SOCKS5 127.0.0.1:${account.port}`;
}

export function buildPac(config, snapshot, rotations = {}, now = Date.now()) {
  config = validateConfig(config);
  if (snapshot) snapshot = validateSnapshot(snapshot, now);
  // Keep each account's deadline in the PAC. One stale account must not block a fresh one.
  const routeData = route => route.direct ? null : route.proxies.map(account => [
    proxyString(account), Math.min(snapshot.generatedAt, account.checkedAt) + MAX_AGE
  ]);
  const proxy = host => routeData(decideRoute(config, snapshot, rotations, host, now));
  // A pin is an explicit constraint, so it never falls back to the direct connection.
  const rules = [...config.rules].sort((a,b) => b.domain.length - a.domain.length).map(rule => [rule.domain, proxy(rule.domain), true, rule.accountId !== 'auto']);
  // In global mode rotations for unlisted hosts also need their own PAC entry.
  if (config.mode === 'global') for (const host of Object.keys(rotations)) {
    if (rotations[host].until > now && !rules.some(([domain]) => domain === host)) rules.push([routingHost(host), proxy(host), false, false]);
  }
  rules.sort((a,b) => b[0].length - a[0].length);
  // An empty host cannot collide with any validated site rule or retry key.
  const fallback = config.enabled && config.mode === 'global' ? proxy('') : null;
  // 'block' keeps a failed route from silently leaking traffic out directly.
  const exhausted = config.fallback === 'direct' ? 'DIRECT' : BLOCK;
  return `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, '').replace(/^\\[|\\]$/g, '');
  if (host === 'localhost' || /\\.localhost$/.test(host) || /^127\\.\\d+\\.\\d+\\.\\d+$/.test(host) || host === '::1' || host === '[::1]') return 'DIRECT';
  var rules = ${JSON.stringify(rules)};
  function available(entries, pinned) {
    if (entries === null) return 'DIRECT';
    var result = [];
    for (var n = 0; n < entries.length; n++) if (Date.now() <= entries[n][1]) result.push(entries[n][0]);
    if (result.length) return result.join('; ');
    return pinned ? ${JSON.stringify(BLOCK)} : ${JSON.stringify(exhausted)};
  }
  for (var i = 0; i < rules.length; i++) {
    var d = rules[i][0];
    if (host === d || (rules[i][2] && host.slice(-(d.length + 1)) === '.' + d)) return available(rules[i][1], rules[i][3]);
  }
  return available(${JSON.stringify(fallback)}, false);
}`;
}
