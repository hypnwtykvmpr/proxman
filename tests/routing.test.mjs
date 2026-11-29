import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { normalizeDomain, validateConfig, validateSnapshot, buildPac, decideRoute, rotateRoute, defaults, BLOCK, MAX_AGE, countryAllowed, providerLabel, stalenessNotice, describeSnapshotAge } from '../extension/lib/routing.js';

const now = 1800000000000;
const accounts = [
  { id: 'a', name: 'NL free', provider: 'proton', port: 18080, enabled: true, healthy: true, checkedAt: now, country: 'nl' },
  { id: 'b', name: 'CA free', provider: 'tor', port: 18081, enabled: true, healthy: true, checkedAt: now, country: 'ca' }
];
const snapshot = { accounts, generatedAt: now };
const config = { ...defaults(), enabled: true, rules: [{ domain: 'example.com', accountId: 'auto' }] };
function pac(configValue = config, snapshotValue = snapshot, rotations = {}, executionTime = now) {
  const context = vm.createContext({ Date: { now: () => executionTime } });
  vm.runInContext(buildPac(configValue, snapshotValue, rotations, now), context);
  return host => context.FindProxyForURL(`https://${host}/`, host);
}

test('a marked Oracle route from an older helper stays disabled in the browser', () => {
  const oldRoute = { ...accounts[0], id: 'old-cloud', provider: 'wireguard', oracle: { region: 'ca' } };
  const oldSnapshot = { accounts: [oldRoute], generatedAt: now };
  const [route] = validateSnapshot(oldSnapshot, now).accounts;
  assert.equal(route.enabled, false);
  assert.equal(route.healthy, false);
  assert.match(route.error, /payment information/i);
  assert.equal('oracle' in route, false);
  assert.equal(pac(config, oldSnapshot)('example.com'), BLOCK);
});

test('normalizes URLs, wildcards, IDNs and trailing dots without accepting code', () => {
  assert.equal(normalizeDomain('https://WWW.Example.com/video'), 'www.example.com');
  assert.equal(normalizeDomain('*.Example.com.'), 'example.com');
  assert.equal(normalizeDomain('bücher.de'), 'xn--bcher-kva.de');
  for (const value of ['a.com;return "DIRECT"', '*', 'foo bar', 'http://user:pw@site.test', '127.0.0.1', 'localhost', 'https://']) {
    assert.throws(() => normalizeDomain(value));
  }
});
test('routes exact domains and true subdomains only', () => {
  const run = pac();
  assert.equal(run('example.com'), 'SOCKS5 127.0.0.1:18080; SOCKS5 127.0.0.1:18081');
  assert.equal(run('media.example.com'), run('example.com'));
  assert.equal(run('example.com.attacker.test'), 'DIRECT');
  assert.equal(run('notexample.com'), 'DIRECT');
});
test('longest matching domain wins and unavailable pinned accounts block', () => {
  const run = pac({ ...config, rules: [...config.rules, { domain: 'video.example.com', accountId: 'missing' }] });
  assert.equal(run('video.example.com'), BLOCK);
  assert.equal(run('example.com').startsWith('SOCKS5'), true);
});
test('a disabled account is never chosen, even when the order names it first', () => {
  // Row 01 of the ledger: the PAC-level test above checks disabledAccounts, not the account's own
  // `enabled` flag, so removing that half of the filter left every test green. decideRoute is the
  // function that ships the decision, so it is asserted directly.
  const off = { ...accounts[0], id: 'off', enabled: false };
  const on = { ...accounts[0], id: 'on', enabled: true };
  const snap = { accounts: [off, on], generatedAt: now };
  const cfg = { ...defaults(), enabled: true, accountOrder: ['off', 'on'], rules: [{ domain: 'example.com', accountId: 'auto' }] };
  assert.deepEqual(decideRoute(cfg, snap, {}, 'example.com', now).proxies.map(a => a.id), ['on']);
  assert.equal(decideRoute(cfg, { accounts: [off], generatedAt: now }, {}, 'example.com', now).proxies.length, 0,
               'a pool of only disabled accounts must route nowhere');
});
test('stale, disabled and failed accounts never enter a route', () => {
  assert.equal(pac(config, { accounts: accounts.map(a => ({ ...a, healthy: false })), generatedAt: now })('example.com'), BLOCK);
  assert.equal(pac(config, { ...snapshot, accounts: accounts.map(a => ({ ...a, checkedAt: now - 180001 })) })('example.com'), BLOCK);
  assert.equal(pac(config, { ...snapshot, generatedAt: now - 180001 })('example.com'), BLOCK);
  assert.equal(pac({ ...config, disabledAccounts: ['a'] })('example.com'), 'SOCKS5 127.0.0.1:18081');
});
test('global mode proxies CDNs but keeps loopback API direct', () => {
  const run = pac({ ...config, mode: 'global' });
  assert.equal(run('cdn.other.test').startsWith('SOCKS5'), true);
  for (const host of ['localhost', 'foo.localhost', '127.0.0.1', '127.1.2.3', '::1', '[::1]']) assert.equal(run(host), 'DIRECT');
});
test('VPN Gate ranks above Tor and below every operator-controlled provider', () => {
  // Volunteer relays can observe traffic, so they are a fallback: after Riseup/Proton/WireGuard,
  // before Tor, whatever order the user stored.
  const pool = { accounts: [
    { id: 'z-tor', name: 'Tor', provider: 'tor', port: 19050, enabled: true, healthy: true, checkedAt: now, country: 'ca' },
    { id: 'y-vg', name: 'VPN Gate JP', provider: 'vpngate', port: 18090, enabled: true, healthy: true, checkedAt: now, country: 'jp' },
    { id: 'x-riseup', name: 'Riseup', provider: 'riseup', port: 18080, enabled: true, healthy: true, checkedAt: now, country: 'ca' }
  ], generatedAt: now };
  const order = { ...config, accountOrder: ['z-tor', 'y-vg', 'x-riseup'] };
  assert.deepEqual(decideRoute(order, pool, {}, 'example.com', now).proxies.map(a => a.id), ['x-riseup', 'y-vg', 'z-tor']);
  assert.equal(pac(order, pool)('example.com'), 'SOCKS5 127.0.0.1:18080; SOCKS5 127.0.0.1:18090; SOCKS5 127.0.0.1:19050');
  // A snapshot carrying a vpngate account must validate; an unknown-provider rejection here
  // would blank every route, the same defect the riseup allowlist once caused.
  assert.equal(validateSnapshot(pool, now).accounts.length, 3);
});
test('account preference order and per-domain rotation never exhaust the pool', () => {
  // Tor ranks below every real provider (D8), so a user order that puts Tor first
  // still routes through the non-Tor exit first.
  assert.equal(pac({ ...config, accountOrder: ['b', 'a'] })('example.com').startsWith('SOCKS5 127.0.0.1:18080'), true);
  assert.deepEqual(decideRoute(config, snapshot, {}, 'example.com', now).proxies.map(a => a.id), ['a', 'b']);
  const first = rotateRoute(config, snapshot, {}, 'example.com', now);
  assert.deepEqual(first['example.com'].excluded, ['a']);
  assert.equal(pac(config, snapshot, first)('example.com'), 'SOCKS5 127.0.0.1:18081');
  // Excluding the only remaining exit would block the site for the whole retry window.
  assert.throws(() => rotateRoute(config, snapshot, first, 'example.com', now), /only one exit/i);
  assert.equal(pac(config, snapshot, first)('example.com'), 'SOCKS5 127.0.0.1:18081');
  assert.equal(pac(config, snapshot, first)('other.test'), 'DIRECT');
  assert.equal(decideRoute(config, snapshot, first, 'media.example.com', now).proxies.length, 1);
});
test('pins never silently rotate to a different account', () => {
  const pinned = { ...config, rules: [{ domain: 'example.com', accountId: 'a' }] };
  assert.throws(() => rotateRoute(pinned, snapshot, {}, 'example.com', now), /pinned/i);
});
test('a pinned rule never falls back to a direct connection', () => {
  const pinned = { ...config, rules: [{ domain: 'pinned.test', accountId: 'missing' }] };
  for (const fallback of ['block', 'direct']) {
    assert.equal(pac({ ...pinned, fallback })('pinned.test'), BLOCK, `fallback=${fallback}`);
  }
  // An automatic rule still honours the explicit fallback choice.
  assert.equal(pac({ ...config, fallback: 'direct' }, { accounts: [], generatedAt: now })('example.com'), 'DIRECT');
});
test('validates companion endpoints and imported browser settings', () => {
  assert.deepEqual(validateSnapshot(snapshot, now), snapshot);
  for (const bad of [
    { ...snapshot, accounts: [{ ...accounts[0], port: 0 }] },
    { ...snapshot, accounts: [{ ...accounts[0], provider: 'random-free-proxy' }] },
    { ...snapshot, accounts: [accounts[0], accounts[0]] },
    { ...snapshot, accounts: [{ ...accounts[0], id: null }] },
    { ...snapshot, accounts: [{ ...accounts[0], id: 123 }] },
    { ...snapshot, accounts: [{ ...accounts[0], id: undefined }] },
    { ...snapshot, generatedAt: now + 600000 }
  ]) assert.throws(() => validateSnapshot(bad, now));
  assert.throws(() => validateConfig({ ...config, mode: 'bogus' }));
  assert.throws(() => validateConfig({ ...config, rules: [{ domain: 'example.com;alert(1)', accountId: 'auto' }] }));
});

test('exits in a blocked or unmeasured territory are never routed', () => {
  // D9: territory is eligibility. Without the country filter every one of these
  // cases returned a working SOCKS5 route, i.e. the browser exited wherever the
  // pool felt like — including France for a "GB" endpoint.
  const only = country => ({ accounts: [{ ...accounts[0], country }], generatedAt: now });
  for (const country of ['us', 'fr', 'gb', 'uk', 'au', 'kr', 'th', 'ru', 't1', undefined, null, '']) {
    assert.equal(countryAllowed({ country }), false, `country=${String(country)} must be ineligible`);
    assert.equal(pac(config, only(country))('example.com'), BLOCK, `country=${String(country)} must not route`);
    assert.equal(decideRoute(config, only(country), {}, 'example.com', now).proxies.length, 0);
  }
  // A measured, acceptable territory still routes, and the eligible exit is the one used.
  assert.equal(countryAllowed({ country: 'nl' }), true);
  assert.equal(pac(config, { accounts: [{ ...accounts[0], country: 'nl' }, { ...accounts[1], country: 'us' }], generatedAt: now })('example.com'), 'SOCKS5 127.0.0.1:18080');
});

test('a healthy exit the owner disabled never routes', () => {
  // Ledger row 01: dropping `account.enabled &&` from the pool filter left every test green,
  // because no case had a healthy-but-disabled account. Healthy is not permission.
  const disabled = { accounts: [{ ...accounts[0], enabled: false, healthy: true, country: 'nl' }], generatedAt: now };
  assert.equal(decideRoute(config, disabled, {}, 'example.com', now).proxies.length, 0);
  assert.equal(pac(config, disabled)('example.com'), BLOCK);
  // The same account while enabled still routes, so the guard is about `enabled` alone.
  const enabled = { accounts: [{ ...accounts[0], enabled: true, healthy: true, country: 'nl' }], generatedAt: now };
  assert.equal(decideRoute(config, enabled, {}, 'example.com', now).proxies.length, 1);
});

test('the starter rule preset never re-adds a host known to be dead', () => {
  // Ledger row 28: `phncdn.com` was removed from the preset because it returns nothing even on a
  // direct connection, and nothing pinned the list — re-adding it shipped silently.
  const source = readFileSync(new URL('../extension/options.js', import.meta.url), 'utf8');
  const preset = source.match(/const domains = \[([^\]]*)\]/);
  assert.ok(preset, 'the starter preset must stay a literal list so it can be checked');
  const domains = [...preset[1].matchAll(/'([^']+)'/g)].map(match => match[1]);
  assert.ok(domains.length >= 3, 'the preset must still offer starter rules');
  for (const dead of ['phncdn.com']) assert.ok(!domains.includes(dead), `${dead} is dead on a direct connection`);
});

test('a helper verdict of ineligible, blocked or unconfirmed is never argued away by a country label', () => {
  // Crush 09:09 — validateSnapshot dropped `eligible`/`territory`/`territoryUnconfirmed`, so an
  // exit the helper had proven unusable still routed whenever its country code happened to look
  // acceptable. The verdict must survive normalization and gate the route before the label does.
  const base = { id: 'v1', name: 'Riseup', provider: 'riseup', port: 18081, enabled: true, healthy: true, checkedAt: now, country: 'nl' };
  for (const verdict of [{ eligible: false }, { territoryUnconfirmed: true }, { territoryBlocked: true }]) {
    const snapshotWith = { accounts: [{ ...base, ...verdict }], generatedAt: now };
    const key = Object.keys(verdict)[0];
    assert.deepEqual({ ...validateSnapshot(snapshotWith, now).accounts[0] }[key], verdict[key], `${key} must survive normalization`);
    const normalized = validateSnapshot(snapshotWith, now);
    assert.equal(decideRoute(config, normalized, {}, 'example.com', now).proxies.length, 0, `${key} must not route`);
    assert.equal(pac(config, snapshotWith)('example.com'), BLOCK, `${key} must block the site`);
  }
  // A helper that positively confirmed the exit still routes, and the verdict travels intact.
  const confirmed = validateSnapshot({ accounts: [{ ...base, eligible: true, territory: { 'ip-api': 'NL', 'country-is': 'nl' } }], generatedAt: now }, now);
  assert.equal(confirmed.accounts[0].eligible, true);
  assert.deepEqual(confirmed.accounts[0].territory, { 'ip-api': 'nl', 'country-is': 'nl' });
  assert.equal(pac(config, confirmed)('example.com'), 'SOCKS5 127.0.0.1:18081');
  // Junk in the territory map is dropped rather than published to the page.
  const junk = validateSnapshot({ accounts: [{ ...base, territory: { 'bad key!': 'nl', ok: 'FRA', other: 'fr' } }], generatedAt: now }, now);
  assert.deepEqual(junk.accounts[0].territory, { other: 'fr' });
});

test('every surface counts availability with the routing predicate, never its own copy', () => {
  // Crush 09:44: options.js called isRoutable without the snapshot-age check the badge and popup
  // applied, so a stale snapshot showed "1 available" while the router had nothing. One predicate,
  // one freshness rule, everywhere.
  const nowMs = Date.now();
  const stale = { accounts: [{ ...accounts[0], country: 'nl', enabled: true, healthy: true, checkedAt: nowMs }], generatedAt: nowMs - MAX_AGE - 1 };
  assert.equal(decideRoute(config, stale, {}, 'example.com', nowMs).proxies.length, 0, 'a stale snapshot cannot route');
  const fresh = { ...stale, generatedAt: nowMs };
  assert.equal(decideRoute(config, fresh, {}, 'example.com', nowMs).proxies.length, 1);
  for (const file of ['options.js', 'popup.js', 'background.js']) {
    const source = readFileSync(new URL(`../extension/${file}`, import.meta.url), 'utf8');
    assert.match(source, /isRoutableIn\(/, `${file} must count availability through isRoutableIn`);
    assert.doesNotMatch(source, /a\.enabled\s*&&\s*a\.healthy|account\.enabled\s*&&\s*account\.healthy/, `${file} must not keep a private availability rule`);
  }
});

test('a pinned exit in a blocked territory blocks instead of leaking', () => {
  const settings = { ...config, fallback: 'direct', rules: [{ domain: 'example.com', accountId: 'a' }] };
  assert.equal(pac(settings, { accounts: [{ ...accounts[0], country: 'us' }], generatedAt: now })('example.com'), BLOCK);
});

test('a riseup account is a valid companion exit and routes like a tunnel', () => {
  const normalized = validateSnapshot({ accounts: [{ id: 'r1', name: 'RiseupVPN · Montreal CA', provider: 'riseup', port: 18081, enabled: true, healthy: true, checkedAt: now, country: 'ca', managed: true }], generatedAt: now }, now);
  assert.equal(normalized.accounts[0].provider, 'riseup');
  assert.equal(pac(config, normalized)('example.com'), 'SOCKS5 127.0.0.1:18081');
});

test('PAC expires cached health even if the service worker is suspended', () => {
  assert.equal(pac(config, snapshot, {}, now + 180001)('example.com'), BLOCK);
  assert.equal(pac(config, snapshot, {}, now + 180001)('other.test'), 'DIRECT');
  assert.equal(pac({ ...config, mode: 'global' }, snapshot, {}, now + 180001)('cdn.other.test'), BLOCK);
});

test('global defaults cannot inherit a rule for an internal sentinel domain', () => {
  const settings = { ...config, mode: 'global', rules: [{ domain: 'unlisted.invalid', accountId: 'missing' }] };
  assert.equal(pac(settings)('other.test'), 'SOCKS5 127.0.0.1:18080; SOCKS5 127.0.0.1:18081');
  assert.equal(pac(settings)('unlisted.invalid'), BLOCK);
});

test('global rotations apply to that exact host and PAC agrees with policy', () => {
  const settings = { ...config, mode: 'global', rules: [] };
  const rotations = rotateRoute(settings, snapshot, {}, 'example.com', now);
  assert.equal(pac(settings, snapshot, rotations)('example.com'), 'SOCKS5 127.0.0.1:18081');
  assert.equal(pac(settings, snapshot, rotations)('media.example.com'), 'SOCKS5 127.0.0.1:18080; SOCKS5 127.0.0.1:18081');
});

test('an old unrelated account does not expire fresh pinned or automatic routes', () => {
  const settings = { ...config, rules: [{ domain: 'example.com', accountId: 'b' }, { domain: 'auto.test', accountId: 'auto' }] };
  const mixed = { ...snapshot, accounts: [{ ...accounts[0], checkedAt: now - 179999 }, accounts[1]] };
  assert.equal(pac(settings, mixed, {}, now + 2)('example.com'), 'SOCKS5 127.0.0.1:18081');
  assert.equal(pac(settings, mixed, {}, now + 2)('auto.test'), 'SOCKS5 127.0.0.1:18081');
});

test('global-mode retries support IPs, IPv6 and intranet hostnames', () => {
  const settings = { ...config, mode: 'global', rules: [] };
  for (const host of ['192.168.1.1', 'intranet', '[2001:db8::1]']) {
    const rotations = rotateRoute(settings, snapshot, {}, host, now);
    assert.equal(pac(settings, snapshot, rotations)(host), 'SOCKS5 127.0.0.1:18081');
    assert.equal(pac(settings, snapshot, rotations)('other.test'), 'SOCKS5 127.0.0.1:18080; SOCKS5 127.0.0.1:18081');
  }
});
test('legacy desktop VPN gateways remain disabled even with an older helper', () => {
  const normalized = validateSnapshot({ ...snapshot, accounts: [{ ...accounts[1], provider: 'windscribe' }] }, now);
  assert.equal(normalized.accounts[0].enabled, false);
  assert.equal(normalized.accounts[0].healthy, false);
  assert.equal(pac(config, normalized)('example.com'), BLOCK);
});

test('remote proxies keep their own scheme in the PAC', () => {
  const remote = [
    { id: 'p1', name: 'Remote HTTP', provider: 'proxy', host: 'proxy.example.com', port: 8080, scheme: 'http', enabled: true, healthy: true, checkedAt: now, country: 'de' },
    { id: 'p2', name: 'Remote SOCKS', provider: 'proxy', host: 'socks.example.com', port: 1080, scheme: 'socks5', enabled: true, healthy: true, checkedAt: now, country: 'nl' }
  ];
  const remoteSnapshot = { accounts: remote, generatedAt: now };
  assert.equal(validateSnapshot(remoteSnapshot, now).accounts[0].host, 'proxy.example.com');
  assert.equal(pac(config, remoteSnapshot)('example.com'), 'PROXY proxy.example.com:8080; SOCKS5 socks.example.com:1080');
  assert.throws(() => validateSnapshot({ accounts: [{ ...remote[0], host: undefined }], generatedAt: now }, now));
  assert.throws(() => validateSnapshot({ accounts: [{ ...remote[0], scheme: 'ftp' }], generatedAt: now }, now));
  assert.throws(() => validateSnapshot({ accounts: [{ ...remote[0], host: 'bad host;alert(1)' }], generatedAt: now }, now));
});

test('fallback policy decides what happens when every exit is exhausted', () => {
  const stale = { accounts: accounts.map(account => ({ ...account, healthy: false })), generatedAt: now };
  assert.equal(pac(config, stale)('example.com'), BLOCK);
  assert.equal(pac({ ...config, fallback: 'direct' }, stale)('example.com'), 'DIRECT');
  assert.equal(validateConfig({ ...config, fallback: 'bogus' }).fallback, 'block');
});

test('a legacy https proxy is disabled rather than downgraded to plaintext', () => {
  const legacy = { accounts: [{ id: 'h1', name: 'Legacy TLS proxy', provider: 'proxy', host: 'proxy.example.com', port: 8443, scheme: 'https', enabled: true, healthy: true, checkedAt: now }], generatedAt: now };
  const normalized = validateSnapshot(legacy, now);
  assert.equal(normalized.accounts[0].enabled, false);
  assert.equal(normalized.accounts[0].healthy, false);
  assert.match(normalized.accounts[0].error, /HTTPS proxies are not supported/i);
  assert.equal(pac(config, normalized)('example.com'), BLOCK);
});

test('every provider the helper can send has a real display label', () => {
  // The options page used to keep its own name map, so the two free providers this product
  // leads with rendered as raw slugs ("riseup", "vpngate") in the account list.
  for (const provider of ['proton', 'wireguard', 'riseup', 'vpngate', 'tor', 'proxy', 'windscribe']) {
    assert.ok(providerLabel({ provider }).length > 0, provider);
  }
  assert.equal(providerLabel({ provider: 'riseup' }), 'RiseupVPN');
  assert.equal(providerLabel({ provider: 'vpngate' }), 'VPN Gate');
  assert.equal(providerLabel({ provider: 'tor' }), 'Tor');
  assert.equal(providerLabel({ provider: 'tor', managed: true }), 'Tor · managed');
  assert.equal(providerLabel({ provider: 'proxy', scheme: 'socks5' }), 'SOCKS5 proxy');
  // A provider without a label must fail loudly instead of reaching the page as a slug.
  assert.throws(() => providerLabel({ provider: 'made-up' }), /No display label/);
});

test('a refused snapshot names the account and the reason, so a stale build is visible', () => {
  // One unreadable account makes the whole snapshot unusable and the worker keeps its previous one.
  // The old text was the same sentence for every cause, so a build that did not know `riseup`
  // displayed "Invalid account from companion." against a fourteen-hour-old snapshot instead of
  // saying why — the owner had no way to learn that the extension needed updating.
  const unknown = { ...snapshot, accounts: [{ ...accounts[0], provider: 'psiphon', id: 'r1' }] };
  assert.throws(() => validateSnapshot(unknown, now), error => {
    assert.match(error.message, /psiphon/, 'the provider is named');
    assert.match(error.message, /older than the helper/, 'the actual cause is named');
    return true;
  });
  assert.throws(() => validateSnapshot({ ...snapshot, accounts: [{ ...accounts[0], name: 'Riseup Montreal', port: 70000 }] }, now),
    /Riseup Montreal.*port is out of range/s);
  // The refusal itself is unchanged: a snapshot with one bad account is still rejected entirely.
  assert.throws(() => validateSnapshot({ ...snapshot, accounts: [...snapshot.accounts, { ...accounts[0], id: 'ok2', provider: 'not-a-provider' }] }, now));
});

test('routing that is on but blind says how old its data is', () => {
  // The live failure: an out-of-date extension refused every snapshot, kept a fourteen-hour-old one,
  // and the options page still read "Routing is on" with a Tor account listed. Nothing was routed
  // because every routability check fails on an old snapshot, and nothing said so.
  const on = { ...config, enabled: true };
  const stateWith = (snapshotValue, extra = {}) => ({ config: on, snapshot: snapshotValue, ...extra });
  assert.equal(stalenessNotice(stateWith(snapshot), now), null, 'fresh data is not a warning');
  assert.equal(stalenessNotice({ config: { ...config, enabled: false }, snapshot: { ...snapshot, generatedAt: 0 } }, now), null,
    'routing off has nothing to warn about');
  assert.equal(stalenessNotice(stateWith(null), now).message, 'Routing is on, but the helper has returned no health data yet.');
  const old = stalenessNotice(stateWith({ ...snapshot, generatedAt: now - 14 * 3600 * 1000 }, { error: 'Invalid account from companion (Riseup Montreal, provider riseup): this extension build does not know that provider, so it is older than the helper.' }), now);
  assert.equal(old.level, 'error');
  assert.match(old.message, /14 h old/, 'the age is stated');
  assert.match(old.message, /older than the helper/, 'the worker\'s cause is carried through');
  assert.match(old.message, /needs fresh results before it can use an exit/, 'the consequence is stated');
  assert.equal(describeSnapshotAge({ generatedAt: now - 30 * 1000 }, now), '30 s');
  assert.equal(describeSnapshotAge({ generatedAt: now - 5 * 60 * 1000 }, now), '5 min');
});

test('a proxy exit may use port 80 but may never point at this machine', () => {
  // Crush, 2026-11-21: the proxy exemption from the privileged-port rule is right (remote HTTP
  // proxies listen on 80/443) but it also let a loopback endpoint through — a route aimed at a
  // service on this Mac, which no provider needs and a tampered snapshot could use.
  const base = { id: 'px1', name: 'HTTP proxy', provider: 'proxy', scheme: 'http', enabled: true, healthy: true, checkedAt: now };
  const ok = validateSnapshot({ accounts: [{ ...base, host: 'proxy.example.com', port: 80 }], generatedAt: now }, now);
  assert.equal(ok.accounts[0].port, 80, 'a remote proxy on 80 is legitimate');
  for (const host of ['127.0.0.1', 'localhost', 'localhost.localdomain', '0.0.0.0']) {
    assert.throws(() => validateSnapshot({ accounts: [{ ...base, host, port: 8080 }], generatedAt: now }, now), /loopback/i, `${host} must be refused`);
  }
});

test('every old IPv4 spelling of loopback is recognised as this machine', () => {
  // Crush, 2026-11-21: a plain string check let 127.1, 2130706433, 0x7f000001, 0x7f.1 and
  // 017700000001 through, all of which resolve to 127.0.0.1. The refusal runs on the canonical host.
  const base = { id: 'px2', name: 'HTTP proxy', provider: 'proxy', scheme: 'http', enabled: true, healthy: true, checkedAt: now, port: 8080 };
  for (const host of ['127.0.0.1', '127.1', '127.0.1', '2130706433', '0x7f000001', '0x7f.1', '017700000001', 'localhost', '0.0.0.0']) {
    assert.throws(() => validateSnapshot({ accounts: [{ ...base, host }], generatedAt: now }, now), /loopback|valid host/i, `${host} must be refused`);
  }
  // A real remote endpoint still passes, and its spelling is canonicalised rather than trusted.
  assert.equal(validateSnapshot({ accounts: [{ ...base, host: 'Proxy.Example.com' }], generatedAt: now }, now).accounts[0].host, 'proxy.example.com');
  assert.equal(validateSnapshot({ accounts: [{ ...base, host: '8.8.8.8' }], generatedAt: now }, now).accounts[0].host, '8.8.8.8');
});
