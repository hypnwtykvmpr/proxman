// Property-based tests for the routing core.
//
// These assert invariants that must hold for *every* valid input, not just the
// examples the unit suite happens to use. Generators are shaped like real data
// (public domains, real ports, realistic account pools) so a counterexample is
// something a user could actually hit. fast-check prints the seed and shrinks a
// failure to the smallest reproducing input, so every failure is replayable.
//
// Every property is wrapped in `counted()`, and the last test fails if a property
// generated fewer cases than it declares. A property that stops running is a
// false negative; the Python suite shipped thirteen of them once.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fc from 'fast-check';
import { normalizeDomain, validateConfig, validateSnapshot, buildPac, decideRoute, rotateRoute, defaults, BLOCK, MAX_AGE, countryAllowed } from '../extension/lib/routing.js';

const RUNS = Number(process.env.PROXMAN_PROPERTY_RUNS || 300);
// A seed makes a run reproducible. Without one every run samples a different corner of the input
// space, so "it passed" only ever meant "it passed this time" — a false negative that hid for a
// whole suite once. Sweep with FC_SEED=1..N, and pin any seed that fails as a named regression.
const SEED = process.env.FC_SEED ? Number(process.env.FC_SEED) : undefined;
if (Number.isFinite(SEED)) fc.configureGlobal({ seed: SEED });
const now = 1800000000000;

const generated = {};
function counted(name, property) {
  return (...args) => {
    generated[name] = (generated[name] || 0) + 1;
    return property(...args);
  };
}

const label = fc.stringMatching(/^[a-z][a-z0-9-]{0,14}[a-z0-9]$/);
// xn-- labels are decoded as Punycode. An arbitrary suffix can make an invalid domain.
const asciiDnsLabel = label.filter(value => !value.startsWith('xn--'));
const tld = fc.constantFrom('com', 'net', 'org', 'test', 'co.uk', 'de', 'nl');
// A public domain shape the validator accepts.
const publicDomain = fc.tuple(asciiDnsLabel, fc.oneof(fc.constant(''), asciiDnsLabel.map(value => `${value}.`)), tld)
  .map(([first, middle, end]) => `${first}.${middle}${end}`);
const port = fc.integer({ min: 1024, max: 65535 });
// Territories the helper can measure, including ones that must never be routed to.
const acceptable = fc.constantFrom('nl', 'ca', 'de', 'jp', 'ro', 'pl', 'ch', 'sg', 'mx');
const blocked = fc.constantFrom('us', 'fr', 'gb', 'uk', 'au', 'kr', 'th', 'ru', 't1');
const account = (id, overrides = {}) => ({ id, name: `exit ${id}`, provider: 'tor', port: 19050, enabled: true, healthy: true, checkedAt: now, country: 'nl', ...overrides });
// Real snapshots never carry two accounts on one port: the helper enforces it.
const accounts = fc.uniqueArray(fc.tuple(label, port), { minLength: 0, maxLength: 4, selector: t => t[1] })
  .map(list => list.map(([id, p], index) => account(`${id}${index}`, { port: p, healthy: index % 2 === 0 })));
// A pool that always has at least two eligible exits, so rotation is exercised
// rather than skipped. The earlier property returned early whenever the pool was
// too small, which made ~37% of its cases vacuous.
const eligiblePool = fc.uniqueArray(fc.tuple(label, port), { minLength: 2, maxLength: 4, selector: t => t[1] })
  .map(list => list.map(([id, p], index) => account(`${id}${index}`, { port: p, country: index % 2 ? 'ca' : 'nl' })));
// A pool whose territory is drawn from both sets, so the policy is exercised, not assumed.
// Uniqueness is enforced on the PORT by fast-check, and on the ID here. A pool with two accounts
// sharing an id is not a pool the helper can produce — the store is keyed by id — and the PAC
// indexes exits by id, so a duplicate silently collapsed two exits into one and made this suite
// fail on seed -853033360 with [a-1 (nl), a-1 (us)]. Suffixing the index keeps ids unique for
// every generated list, which is what a real snapshot guarantees.
const mixedPool = fc.uniqueArray(fc.record({ id: label, port, country: fc.oneof(acceptable, blocked) }), { maxLength: 4, selector: t => t.port })
  .map(list => list.map(({ id, port: p, country }, index) => account(`${id}${index}`, { port: p, country })));

function runPac(config, snapshot, rotations = {}, time = now) {
  const context = vm.createContext({ Date: { now: () => time } });
  vm.runInContext(buildPac(config, snapshot, rotations, time), context);
  return host => context.FindProxyForURL(`https://${host}/`, host);
}

// Anything the PAC can return must be one of these shapes; a crafted domain must
// never be able to smuggle a third form out of the script. A route may list
// several fallback candidates separated by "; ".
const SAFE_RESULT = /^(?:DIRECT|PROXY 127\.0\.0\.1:1|(?:(?:PROXY|SOCKS5) [a-z0-9.-]{1,253}:\d{1,5})(?:; (?:PROXY|SOCKS5) [a-z0-9.-]{1,253}:\d{1,5})*)$/;

test('property: normalizeDomain is idempotent and never yields scheme or whitespace', () => {
  fc.assert(fc.property(publicDomain, counted('normalize-idempotent', domain => {
    const normalized = normalizeDomain(domain);
    assert.equal(normalizeDomain(normalized), normalized);
    assert.doesNotMatch(normalized, /[\s:/@?#;"'<>\\]/);
  })), { numRuns: RUNS });
});

test('property: hostile strings are rejected rather than normalized', () => {
  const hostile = fc.oneof(
    fc.tuple(publicDomain, fc.constantFrom('\n', ';', '"', "'", '\\', '<', '>', ' ', '@')).map(([d, c]) => d + c + 'return "DIRECT"'),
    fc.constantFrom('example.com;return "DIRECT"', 'javascript:alert(1)', 'http://user:pw@example.com', '127.0.0.1', 'localhost', '*.', '')
  );
  fc.assert(fc.property(hostile, counted('hostile-rejected', value => assert.throws(() => normalizeDomain(value)))), { numRuns: RUNS });
});

test('property: a subdomain matches its rule, a lookalike prefix never does', () => {
  fc.assert(fc.property(publicDomain, publicDomain, counted('subdomain-match', (rule, other) => {
    fc.pre(rule !== other && !other.endsWith(`.${rule}`) && !other.startsWith(`${rule}.`));
    const config = { ...defaults(), enabled: true, rules: [{ domain: rule, accountId: 'auto' }] };
    const snapshot = { accounts: [account('a')], generatedAt: now };
    const run = runPac(config, snapshot);
    assert.notEqual(run(`media.${rule}`), 'DIRECT', `${rule} should route its subdomain`);
    assert.equal(run(`not${rule}`), 'DIRECT', `${rule} must not match a prefixed lookalike`);
    assert.equal(run(`${rule}.${other}`), 'DIRECT', `${rule} must not match a suffix lookalike`);
  })), { numRuns: RUNS });
});

test('property: the PAC only ever returns a well-formed route token', () => {
  fc.assert(fc.property(accounts, publicDomain, fc.boolean(), counted('pac-token-shape', (pool, domain, global) => {
    const config = { ...defaults(), enabled: true, mode: global ? 'global' : 'sites', rules: [{ domain, accountId: 'auto' }] };
    const snapshot = { accounts: pool, generatedAt: now };
    const run = runPac(validateConfig(config), validateSnapshot(snapshot, now));
    for (const host of [domain, `x.${domain}`, 'unrelated.test', 'localhost', '127.0.0.1']) {
      assert.match(run(host), SAFE_RESULT, `unexpected route for ${host}`);
    }
    // A site with a rule must never fall through to the user's own connection,
    // whatever the pool looks like: with no usable exit the PAC must block.
    if (!global) assert.notEqual(run(domain), 'DIRECT', `rule for ${domain} leaked DIRECT on an empty pool`);
  })), { numRuns: RUNS });
});

test('property: buildPac is deterministic for identical inputs', () => {
  fc.assert(fc.property(accounts, publicDomain, counted('pac-deterministic', (pool, domain) => {
    const config = { ...defaults(), enabled: true, rules: [{ domain, accountId: 'auto' }] };
    const snapshot = { accounts: pool, generatedAt: now };
    const first = buildPac(config, snapshot, {}, now);
    const second = buildPac(config, snapshot, {}, now);
    assert.equal(first, second);
    assert.equal(normalizeDomain(domain), normalizeDomain(domain));
  })), { numRuns: RUNS });
});

test('property: a disabled config never proxies anything', () => {
  fc.assert(fc.property(accounts, publicDomain, counted('disabled-direct', (pool, domain) => {
    const config = { ...defaults(), enabled: false, mode: 'global', rules: [{ domain, accountId: 'auto' }] };
    const run = runPac(config, { accounts: pool, generatedAt: now });
    for (const host of [domain, 'anything.test']) assert.equal(run(host), 'DIRECT');
  })), { numRuns: RUNS });
});

test('property: a routed exit always has a measured, acceptable territory', () => {
  // D9 as an invariant over arbitrary pools: no PAC result may name an exit whose
  // country is blocked or unmeasured.
  fc.assert(fc.property(mixedPool, publicDomain, counted('territory-eligible', (pool, domain) => {
    const config = { ...defaults(), enabled: true, rules: [{ domain, accountId: 'auto' }] };
    const eligible = pool.filter(account => countryAllowed(account)).map(account => `SOCKS5 127.0.0.1:${account.port}`);
    const run = runPac(config, { accounts: pool, generatedAt: now });
    const result = run(domain);
    if (!eligible.length) { assert.equal(result, BLOCK); return; }
    for (const proxy of result.split('; ')) assert.ok(eligible.includes(proxy), `routed to ineligible exit ${proxy}`);
  })), { numRuns: RUNS });
});

test('property: a stale snapshot never routes to a live proxy', () => {
  fc.assert(fc.property(accounts, publicDomain, counted('stale-blocks', (pool, domain) => {
    const config = { ...defaults(), enabled: true, rules: [{ domain, accountId: 'auto' }] };
    const stale = { accounts: pool, generatedAt: now - MAX_AGE - 1 };
    const run = runPac(config, validateSnapshot(stale, now), {}, now);
    if (pool.length) assert.equal(run(domain), BLOCK);
  })), { numRuns: RUNS });
});

test('property: a pin is always fail-closed regardless of fallback', () => {
  fc.assert(fc.property(accounts, publicDomain, fc.constantFrom('block', 'direct'), counted('pin-fail-closed', (pool, domain, fallback) => {
    const config = { ...defaults(), enabled: true, fallback, rules: [{ domain, accountId: 'no-such-account' }] };
    const run = runPac(config, { accounts: pool, generatedAt: now });
    assert.equal(run(domain), BLOCK);
  })), { numRuns: RUNS });
});

test('property: rotation removes exactly one exit and never the last usable one', () => {
  fc.assert(fc.property(eligiblePool, publicDomain, counted('rotation-keeps-exit', (pool, domain) => {
    const config = { ...defaults(), enabled: true, rules: [{ domain, accountId: 'auto' }] };
    const snapshot = { accounts: pool, generatedAt: now };
    const before = decideRoute(config, snapshot, {}, domain, now).proxies.length;
    assert.ok(before >= 2, `generator promised two eligible exits, saw ${before}`);
    const rotations = rotateRoute(config, snapshot, {}, domain, now);
    const after = decideRoute(config, snapshot, rotations, domain, now).proxies;
    assert.ok(after.length >= 1, 'rotation emptied the pool');
    assert.equal(after.length, before - 1);
  })), { numRuns: RUNS });
});

test('property: validateConfig is idempotent over its own output', () => {
  const rule = fc.record({ domain: publicDomain, accountId: fc.constantFrom('auto', 'a', 'b-1') });
  fc.assert(fc.property(fc.array(rule, { maxLength: 5 }), fc.constantFrom('block', 'direct'), counted('config-idempotent', (rules, fallback) => {
    const unique = [...new Map(rules.map(r => [r.domain, r])).values()];
    const once = validateConfig({ ...defaults(), enabled: true, fallback, rules: unique });
    assert.deepEqual(validateConfig(once), once);
  })), { numRuns: RUNS });
});

test('property: legacy payment-required routes cannot enter the PAC pool', () => {
  const marker = fc.oneof(fc.constant(null), fc.constant({}), fc.record({ region: acceptable }), fc.string());
  fc.assert(fc.property(eligiblePool, publicDomain, marker, counted('legacy-payment-excluded', (pool, domain, oracle) => {
    const [old, ...allowed] = pool;
    const snapshot = { accounts: [{ ...old, provider: 'wireguard', oracle }, ...allowed], generatedAt: now };
    const config = { ...defaults(), enabled: true, accountOrder: [old.id], rules: [{ domain, accountId: 'auto' }] };
    const expected = allowed.map(entry => `SOCKS5 127.0.0.1:${entry.port}`).sort();
    assert.deepEqual(runPac(config, snapshot)(domain).split('; ').sort(), expected);
    const pinned = { ...config, rules: [{ domain, accountId: old.id }] };
    assert.equal(runPac(pinned, snapshot)(domain), BLOCK);
  })), { numRuns: RUNS });
});

// Must stay last: it reports the properties that silently stopped generating.
test('property: a generated pool never carries two exits with one id', () => {
  // The PAC indexes exits by id, so a duplicate id collapses two exits into one and the surviving
  // entry's territory decides the route. The helper keys its store by id, so a duplicate is not a
  // pool it can produce and the generator must not invent one.
  fc.assert(fc.property(mixedPool, (pool => {
    const ids = pool.map(account => account.id);
    assert.equal(new Set(ids).size, ids.length, `duplicate account id in ${JSON.stringify(ids)}`);
    const ports = pool.map(account => account.port);
    assert.equal(new Set(ports).size, ports.length, `duplicate port in ${JSON.stringify(ports)}`);
  })), { numRuns: RUNS });
});

test('regression: territory invariant at seed -853033360, which once generated a duplicate id', () => {
  // Captured from a real failure: pool [a-1 nl @1024, a-1 us @1025] on aa.com. The PAC kept the
  // last entry for that id, so the routed port belonged to the blocked exit. Pinned so the seed
  // and the input shape stay covered even if the generator is rewritten again.
  fc.assert(fc.property(mixedPool, publicDomain, counted('territory-eligible-pinned', (pool, domain) => {
    const config = { ...defaults(), enabled: true, rules: [{ domain, accountId: 'auto' }] };
    const eligible = pool.filter(entry => countryAllowed(entry)).map(entry => `SOCKS5 127.0.0.1:${entry.port}`);
    const run = runPac(config, { accounts: pool, generatedAt: now });
    const result = run(domain);
    if (!eligible.length) { assert.equal(result, BLOCK); return; }
    // The PAC answers with a fallback list, so every entry must be eligible — an exact match would
    // fail on a correct two-exit answer and blame the product for the test's own assumption.
    for (const proxy of result.split('; ')) assert.ok(eligible.includes(proxy), `routed to ineligible exit ${proxy}`);
  })), { numRuns: RUNS, seed: -853033360 });
});

test('property: every property generated the cases it declares', () => {
  const short = Object.entries(generated).filter(([, count]) => count < RUNS);
  assert.deepEqual(short, [], `properties generated fewer than ${RUNS} cases`);
  assert.ok(Object.keys(generated).length >= 12, 'a property disappeared from the suite');
});
