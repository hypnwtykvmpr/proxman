import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import fc from 'fast-check';
import { Controller } from '../extension/background.js';
import { BLOCK, buildPac, defaults, MAX_AGE } from '../extension/lib/routing.js';
import { observeUi } from './ui-coverage.mjs';

function fixture({ config = defaults(), snapshot = null, proxyControl = 'controllable_by_this_extension', failSet = false, allowIncognito = false, incognitoConflict = false } = {}) {
  const local = { config, pairing: { token: 'test-token', port: 8765 } }, session = { snapshot };
  const calls = [];
  const setting = name => {
    let privateValue;
    return {
      get: async ({ incognito = false } = {}) => ({
        levelOfControl: incognito ? incognitoConflict ? 'controlled_by_other_extensions'
          : privateValue === undefined ? 'controllable_by_this_extension' : 'controlled_by_this_extension' : proxyControl,
        value: incognito ? privateValue : {}, incognitoSpecific: incognito && privateValue !== undefined
      }),
      set: async value => {
        if (failSet && name === 'proxy') throw new Error('setting failed');
        if (value.scope === 'incognito_persistent') privateValue = value.value;
        calls.push([name, 'set', value]);
      },
      clear: async value => {
        if (value.scope === 'incognito_persistent') privateValue = undefined;
        calls.push([name, 'clear', value]);
      }
    };
  };
  const chrome = {
    storage: Object.fromEntries([['local', local], ['session', session]].map(([key, data]) => [key, { get: async () => structuredClone(data), set: async value => Object.assign(data, structuredClone(value)), setAccessLevel: async () => {} }])),
    proxy: { settings: setting('proxy') },
    privacy: { network: { webRTCIPHandlingPolicy: setting('webrtc'), networkPredictionEnabled: setting('prediction') } },
    extension: { isAllowedIncognitoAccess: async () => allowIncognito },
    action: { setBadgeText: async value => calls.push(['badge', value.text]), setBadgeBackgroundColor: async () => {}, setTitle: async value => calls.push(['title', value.title]) },
    tabs: { reload: async id => calls.push(['reload', id]), get: async () => ({ url: 'https://new.example.net/' }) }
  };
  const fetcher = async () => ({ ok: true, json: async () => ({ generatedAt: Date.now(), accounts: [] }) });
  return { controller: new Controller(chrome, fetcher), calls, local, session, setIncognitoAccess: value => { allowIncognito = value; } };
}

test('disabled startup releases owned settings without claiming the proxy', async () => {
  const f = fixture();
  await f.controller.init();
  assert.ok(f.calls.some(c => c[0] === 'proxy' && c[1] === 'clear'));
  assert.equal(f.calls.some(c => c[0] === 'proxy' && c[1] === 'set'), false);
  for (const name of ['proxy', 'webrtc', 'prediction']) {
    assert.ok(f.calls.some(call => call[0] === name && call[1] === 'clear' && call[2].scope === 'regular_only'));
    assert.ok(f.calls.some(call => call[0] === name && call[1] === 'clear' && call[2].scope === 'regular'));
  }
});
test('proxy and privacy settings apply only to the targeted regular profile', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true, mode: 'global' } });
  await f.controller.init();
  const writes = f.calls.filter(call => call[1] === 'set');
  assert.equal(writes.length, 3);
  for (const call of writes) assert.equal(call[2].scope, 'regular_only');
  const manifest = JSON.parse(await readFile(new URL('../extension/manifest.json', import.meta.url)));
  assert.equal(manifest.incognito, 'spanning');
});
test('property: Incognito routing requires both Chrome permission and enabled routing', async () => {
  await fc.assert(fc.asyncProperty(fc.boolean(), fc.boolean(), fc.constantFrom('sites', 'global'),
    async (allowIncognito, enabled, mode) => {
      const f = fixture({ config: { ...defaults(), enabled, mode }, allowIncognito });
      await f.controller.init();
      const state = await f.controller.state();
      const setPrivate = f.calls.filter(call => call[1] === 'set' && call[2].scope === 'incognito_persistent');
      assert.equal(setPrivate.length, allowIncognito && enabled ? 3 : 0);
      assert.deepEqual(state.incognito, { allowed: allowIncognito, active: allowIncognito && enabled, error: '' });
      if (setPrivate.length) {
        const proxy = setPrivate.find(call => call[0] === 'proxy')[2].value;
        assert.equal(proxy.pacScript.mandatory, true);
        f.setIncognitoAccess(false);
        await f.controller.apply();
        assert.equal((await f.controller.state()).incognito.active, false);
        assert.ok(f.calls.some(call => call[0] === 'proxy' && call[1] === 'clear' && call[2].scope === 'incognito_persistent'));
      }
    }), { numRuns: 48 });
});
test('an Incognito settings conflict leaves regular routing enabled and reports the conflict', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true }, allowIncognito: true, incognitoConflict: true });
  await f.controller.init();
  const state = await f.controller.state();
  assert.equal(state.config.enabled, true);
  assert.ok(f.calls.some(call => call[0] === 'proxy' && call[1] === 'set' && call[2].scope === 'regular_only'));
  assert.equal(state.incognito.active, false);
  assert.match(state.incognito.error, /controls proxy or privacy settings/i);
});
test('failures in Incognito never save a private hostname in the regular retry state', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true, mode: 'global' }, allowIncognito: true });
  const now = Date.now();
  const account = { provider: 'riseup', country: 'ca', enabled: true, healthy: true, checkedAt: now };
  const host = 'private.example.test';
  const url = `https://${host}/`;
  f.controller.chrome.tabs.get = async () => ({ incognito: true, url });
  await f.controller.init();
  f.controller.snapshot = { generatedAt: now, accounts: [
    { ...account, id: 'first', name: 'First', port: 18764 },
    { ...account, id: 'second', name: 'Second', port: 18765 }
  ] };
  await f.controller.retry({ type: 'main_frame', tabId: 12, url, statusCode: 451 });
  await assert.rejects(f.controller.handle({ type: 'rotate', host, tabId: 12, url }), /incognito/i);
  assert.deepEqual(f.controller.rotations, {});
  assert.equal(f.session.rotations, undefined);
  assert.ok(!f.calls.some(call => call[0] === 'reload'));

  const regularHost = 'regular-retry.example.test';
  f.controller.rotations = { [regularHost]: { excluded: ['first'], until: now + 10000 } };
  await f.controller.apply();
  const proxyFor = scope => f.calls.findLast(call => call[0] === 'proxy' && call[1] === 'set' && call[2].scope === scope)[2].value.pacScript.data;
  assert.ok(proxyFor('regular_only').includes(regularHost));
  assert.ok(!proxyFor('incognito_persistent').includes(regularHost));
});
test('enabled worker restart installs mandatory blocked PAC before polling', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true, mode: 'global' } });
  await f.controller.init();
  const call = f.calls.find(c => c[0] === 'proxy' && c[1] === 'set');
  assert.equal(call[2].value.pacScript.mandatory, true);
  assert.match(call[2].value.pacScript.data, /127\.0\.0\.1:1/);
  assert.ok(f.calls.some(c => c[0] === 'webrtc' && c[1] === 'set'));
});
test('enterprise or competing extension control is surfaced and not overwritten', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true }, proxyControl: 'controlled_by_other_extensions' });
  await assert.rejects(f.controller.init(), /control/i);
  assert.equal(f.calls.some(c => c[0] === 'proxy' && c[1] === 'set'), false);
});
test('losing proxy control after enable changes the badge to an error', async () => {
  const f = fixture({ config: { ...defaults(), enabled: true }, proxyControl: 'controlled_by_other_extensions' });
  await assert.rejects(f.controller.init(), /control/i);
  await f.controller.badge();
  assert.ok(f.calls.some(c => c[0] === 'badge' && c[1] === '!'));
});
test('the badge counts only exits that can actually route', async () => {
  // Crush 09:40: the badge, the popup and the options page each recomputed a weaker "available"
  // count, so a snapshot whose only exit was territory-ineligible showed "1 available" while
  // decideRoute returned no route at all.
  const base = { enabled: true, healthy: true, checkedAt: Date.now(), provider: 'riseup', port: 18081 };
  const f = fixture({ config: { ...defaults(), enabled: true, mode: 'global' }, proxyControl: 'controlled_by_this_extension' });
  await f.controller.init();
  f.calls.length = 0;
  f.controller.snapshot = { generatedAt: Date.now(), accounts: [{ ...base, id: 'x', name: 'X', country: 'nl', eligible: false }] };
  await f.controller.badge();
  assert.ok(f.calls.some(c => c[0] === 'badge' && c[1] === 'BLK'), 'an ineligible-only pool must show BLK, not a count');
  f.calls.length = 0;
  f.controller.snapshot = { generatedAt: Date.now(), accounts: [{ ...base, id: 'y', name: 'Y', country: 'fr' }] };
  await f.controller.badge();
  assert.ok(f.calls.some(c => c[0] === 'badge' && c[1] === 'BLK'), 'a blocked-country exit is not available');
  f.calls.length = 0;
  f.controller.snapshot = { generatedAt: Date.now(), accounts: [{ ...base, id: 'z', name: 'Z', country: 'ca', eligible: true }] };
  await f.controller.badge();
  assert.ok(f.calls.some(c => c[0] === 'badge' && c[1] === '1'), 'a confirmed exit is counted');
});
test('failed enable does not persist a false enabled state', async () => {
  const f = fixture({ failSet: true });
  await f.controller.init();
  await assert.rejects(f.controller.save({ ...defaults(), enabled: true }), /failed/);
  assert.equal(f.local.config.enabled, false);
});
test('pairing and transport secrets are never part of exported preferences', async () => {
  const f = fixture();
  await f.controller.init();
  const exported = await f.controller.handle({ type: 'export' });
  assert.equal(JSON.stringify(exported).includes('test-token'), false);
  assert.deepEqual(exported.config, defaults());
});
test('helper fetch retains the global Web API receiver', async () => {
  const f = fixture();
  const receiverSensitiveFetch = function () {
    assert.equal(this, globalThis);
    return Promise.resolve({ ok: true, json: async () => ({ accounts: [], generatedAt: Date.now() }) });
  };
  const controller = new Controller(f.controller.chrome, receiverSensitiveFetch);
  await controller.init();
  await controller.refresh();
});
test('rejects malicious companion responses instead of persisting them', async () => {
  const f = fixture();
  await f.controller.init();
  f.controller.fetcher = async () => ({ ok: true, json: async () => ({ generatedAt: Date.now(), accounts: [{ id: 'a', name: 'bad', provider: 'untrusted', port: 8888 }] }) });
  await assert.rejects(f.controller.refresh(), /invalid/i);
  assert.equal(f.session.snapshot, null);
});
test('delayed failure cannot reload a tab that navigated elsewhere', async () => {
  const now = Date.now();
  const f = fixture({ config: { ...defaults(), enabled: true, rules: [{ domain: 'example.com', accountId: 'auto' }] }, snapshot: { generatedAt: now, accounts: [
    { id: 'a', name: 'one', provider: 'proton', port: 18080, enabled: true, healthy: true, checkedAt: now },
    { id: 'b', name: 'two', provider: 'proton', port: 18081, enabled: true, healthy: true, checkedAt: now }
  ] } });
  await f.controller.init();
  await f.controller.retry({ type: 'main_frame', tabId: 12, url: 'https://example.com/', statusCode: 451 });
  assert.equal(f.calls.some(c => c[0] === 'reload'), false);
});
test('HTTP 451 retries only remaining accounts and stops on exhaustion', async () => {
  const now = Date.now();
  const f = fixture({ config: { ...defaults(), enabled: true, rules: [{ domain: 'example.com', accountId: 'auto' }] }, snapshot: { generatedAt: now, accounts: [
    { id: 'a', name: 'one', provider: 'proton', port: 18080, enabled: true, healthy: true, checkedAt: now, country: 'nl' },
    { id: 'b', name: 'two', provider: 'proton', port: 18081, enabled: true, healthy: true, checkedAt: now, country: 'ca' }
  ] } });
  f.controller.chrome.tabs.get = async () => ({ url: 'https://example.com/' });
  await f.controller.init();
  const event = { type: 'main_frame', tabId: 12, url: 'https://example.com/', statusCode: 451 };
  await f.controller.retry(event);
  await f.controller.retry(event);
  await f.controller.retry(event);
  // The last remaining exit is never excluded: doing that blocked the site outright.
  assert.deepEqual(f.controller.rotations['example.com'].excluded, ['a']);
  assert.equal(f.calls.filter(c => c[0] === 'reload').length, 1);
});

test('a stale options window cannot overwrite newer toolbar routing changes', async () => {
  const f = fixture();
  await f.controller.init();
  const stale = await f.controller.state();
  await f.controller.handle({ type: 'save', revision: stale.revision, config: { ...stale.config, enabled: true, rules: [{ domain: 'example.com', accountId: 'auto' }] } });
  await assert.rejects(f.controller.handle({ type: 'save', revision: stale.revision, config: { ...stale.config, mode: 'global' } }), /changed|refresh/i);
  assert.equal(f.controller.config.enabled, true);
  assert.equal(f.controller.config.rules[0].domain, 'example.com');
});
test('an expired delivered agent command cannot mutate browser state', async () => {
  const f = fixture(); await f.controller.init();
  f.controller.fetcher = async () => ({ok:true,json:async()=>({commands:[{id:'stale',expiresAt:Date.now()-1,command:{type:'proton-prepare',email:'stale@example.test'}}]})});
  await f.controller.pollAgents();
  assert.equal(f.controller.proton.prepared,null);
});
test('large valid rule sets use compact agent heartbeats',async()=>{
 const f=fixture();await f.controller.init();
 const label='a'.repeat(60);const rules=Array.from({length:500},(_,i)=>({domain:`${i}.${label}.${label}.${label}.test`,accountId:'auto'}));
 await f.controller.save({...defaults(),rules});
 f.controller.rotations=Object.fromEntries(Array.from({length:2000},(_,i)=>[`${i}.example.test`,{until:0,excluded:['a'.repeat(80)]}]));
 let heartbeat;
 f.controller.fetcher=async(url,options)=>{heartbeat=JSON.parse(options.body);return {ok:true,json:async()=>({commands:[]})};};
 await f.controller.pollAgents();
 assert.ok(JSON.stringify(heartbeat).length<30000);
 assert.equal(heartbeat.state.config.rules,undefined);
 assert.equal((await f.controller.state()).config.rules.length,500);
});

test('a lone managed Tor exit is never rotated automatically', async () => {
  const now = Date.now();
  const f = fixture({ config: { ...defaults(), enabled: true, rules: [{ domain: 'example.com', accountId: 'auto' }] }, snapshot: { generatedAt: now, accounts: [
    { id: 't1', name: 'Tor', provider: 'tor', port: 19050, enabled: true, healthy: true, checkedAt: now, managed: true, country: 'nl' }
  ] } });
  f.controller.chrome.tabs.get = async () => ({ url: 'https://example.com/' });
  await f.controller.init();
  const urls = [];
  f.controller.fetcher = async url => { urls.push(String(url)); return { ok: true, json: async () => ({ generatedAt: Date.now(), accounts: [] }) }; };
  await f.controller.retry({ type: 'main_frame', tabId: 3, url: 'https://example.com/', statusCode: 451 });
  assert.equal(urls.some(u => u.includes('newcircuit')), false, 'an automatic exit change makes a session look erratic');
  assert.equal(f.calls.filter(c => c[0] === 'reload').length, 0);
});

test('state names where the authorized Proton tab actually is', async () => {
  // A content script can only speak while it is authorized, so a tab that redirected somewhere
  // else (a signed-in dashboard, an error page) is indistinguishable from a flow that never
  // started — which is exactly how a live staging run looked "opening" for minutes.
  const f = fixture();
  await f.controller.init();
  f.controller.proton.session = { id: 'a'.repeat(32), email: 'person@example.test', name: 'Proton Free', mode: 'existing', tabId: 77, stage: 'opening', pausePoint: null, createdAt: Date.now(), expiresAt: Date.now() + 60000 };
  f.controller.chrome.tabs.get = async id => id === 77 ? { id, url: 'https://account.protonvpn.com/dashboardV2?language=en' } : null;
  let state = await f.controller.state();
  assert.equal(state.proton.tabUrl, 'https://account.protonvpn.com/dashboardV2');
  // Only a Proton origin is named; anything else (an error page, another site) reports blank.
  f.controller.chrome.tabs.get = async () => ({ id: 77, url: 'https://example.net/redirected' });
  state = await f.controller.state();
  assert.equal(state.proton.tabUrl, '');
  // A closed tab reports blank rather than inventing a URL.
  f.controller.chrome.tabs.get = async () => { throw new Error('No tab with id'); };
  state = await f.controller.state();
  assert.equal(state.proton.tabUrl, '');
});

test('a signed-in Proton tab is sent to the generator once, and never to another origin', async () => {
  // Live 2026-11-21: Chrome already had a Proton session, so /login answered with
  // https://account.protonvpn.com/dashboardV2 and the setup stayed at stage `login` for minutes
  // while the tab showed the dashboard. One nudge, then never again (a bounce back to /login must
  // not loop), and never when the tab is on another site.
  const f = fixture();
  await f.controller.init();
  const opened = [];
  f.controller.chrome.tabs.update = async (id, value) => { opened.push([id, value]); return { id }; };
  const session = () => ({ id: 'a'.repeat(32), email: 'person@example.test', name: 'Proton Free', mode: 'existing', tabId: 77, stage: 'login', pausePoint: null, createdAt: Date.now() - 20000, expiresAt: Date.now() + 60000 });
  f.controller.proton.session = session();
  f.controller.chrome.tabs.get = async id => ({ id, url: 'https://account.protonvpn.com/dashboardV2?language=en' });
  let state = await f.controller.state();
  assert.deepEqual(opened, [[77, { url: 'https://account.protonvpn.com/downloads?language=en' }]], 'exactly one navigation, to the generator');
  assert.equal(state.proton.stage, 'generating');
  assert.equal(state.proton.tabUrl, 'https://account.protonvpn.com/dashboardV2');
  await f.controller.state();
  assert.equal(opened.length, 1, 'a second state pass must not navigate again');
  // The real loop risk: Proton bounces /downloads back to /login and the content script reports
  // `login` again. The one-shot flag, not the stage, is what prevents a second navigation.
  f.controller.proton.session.stage = 'login';
  await f.controller.state();
  assert.equal(opened.length, 1, 'a bounce back to /login must not trigger a second navigation');
  // A fresh session on a foreign origin is left alone.
  f.controller.proton.session = session();
  f.controller.chrome.tabs.get = async id => ({ id, url: 'https://example.net/phish' });
  await f.controller.state();
  assert.equal(opened.length, 1, 'only a Proton origin may be redirected');
  // Nothing happens before the grace window, or once the flow has moved on by itself.
  f.controller.proton.session = { ...session(), createdAt: Date.now() - 1000 };
  f.controller.chrome.tabs.get = async id => ({ id, url: 'https://account.protonvpn.com/dashboardV2' });
  await f.controller.state();
  assert.equal(opened.length, 1, 'the content script gets its chance first');
});

test('exhausted-routing badge copy matches the chosen fallback and never recommends Tor', async () => {
  const unavailable = fc.constantFrom('unhealthy', 'disabled', 'ineligible', 'stale', 'territory');
  await fc.assert(fc.asyncProperty(fc.constantFrom('block', 'direct'), fc.constantFrom('sites', 'global'),
    fc.array(unavailable, { maxLength: 6 }), fc.boolean(), async (fallback, mode, reasons, pinned) => {
    const domain = 'example.com';
    const config = { ...defaults(), enabled: true, mode, fallback, rules: [{ domain, accountId: pinned ? 'exit-0' : 'auto' }] };
    const f = fixture({ config, proxyControl: 'controlled_by_this_extension' });
    await f.controller.init();
    f.calls.length = 0;
    const now = Date.now();
    f.controller.snapshot = { generatedAt: now, accounts: reasons.map((reason, index) => ({
      id: `exit-${index}`, name: `Exit ${index}`, port: 18080 + index, provider: 'riseup',
      healthy: reason !== 'unhealthy', enabled: reason !== 'disabled', eligible: reason !== 'ineligible',
      country: reason === 'territory' ? 'fr' : 'ca', checkedAt: reason === 'stale' ? now - MAX_AGE - 1 : now,
    })) };
    const pac = buildPac(config, f.controller.snapshot, {}, now);
    const result = runInNewContext(pac + '\nFindProxyForURL("https://example.com/", "example.com")');
    assert.equal(result, fallback === 'direct' && !pinned ? 'DIRECT' : BLOCK);
    await f.controller.badge();
    const title = String(f.calls.find(c => c[0] === 'title')?.[1] || '');
    assert.doesNotMatch(title, /\btor\b/i, `${fallback}: the badge must not point at Tor`);
    const text = f.calls.find(c => c[0] === 'badge')?.[1];
    if (fallback === 'block') {
      assert.match(title, /BLOCKED/i);
      assert.equal(text, 'BLK');
    } else {
      assert.match(title, /direct/i);
      assert.match(title, /pinned.*blocked/i);
      assert.notEqual(text, 'BLK', 'the direct fallback is not a blocked state');
    }
  }), { numRuns: 80, examples: [['block', 'sites', [], false], ['direct', 'global', [], true]] });
});

async function loadPopup({ config, snapshot, url = 'https://example.com/' }) {
  const elements = new Map();
  const el = selector => {
    if (!elements.has(selector)) elements.set(selector, { addEventListener: () => {}, textContent: '', className: '', hidden: false, disabled: false, checked: false });
    return elements.get(selector);
  };
  loadPopup.counter = (loadPopup.counter || 0) + 1;
  globalThis.document = { querySelector: el };
  globalThis.chrome = {
    tabs: { query: async () => [{ id: 1, url }] },
    runtime: {
      sendMessage: async () => ({ ok: true, value: { config, snapshot, rotations: {}, revision: 1, control: 'controlled_by_this_extension', error: null } }),
      openOptionsPage: async () => {}
    }
  };
  await import(`../extension/popup.js?popup=${loadPopup.counter}`);
  return { el };
}

test('the popup pool pill tells the truth for each exhaustion fallback', async () => {
  // The pill claimed "0 exits · blocked" for either fallback; with `direct` the
  // matched sites still connect, so only `block` may say blocked — and neither
  // may suggest Tor (D8).
  for (const fallback of ['block', 'direct']) {
    const rules = [{ domain: 'example.com', accountId: 'auto' }];
    const { el } = await loadPopup({ config: { ...defaults(), enabled: true, fallback, rules }, snapshot: { generatedAt: Date.now(), accounts: [] } });
    const pool = el('#pool'), route = el('#route');
    const copy = `${pool.textContent} ${route.textContent}`;
    assert.doesNotMatch(copy, /\btor\b/i, `${fallback}: popup exhaustion copy must not recommend Tor`);
    if (fallback === 'block') {
      assert.match(pool.textContent, /blocked/i);
      assert.match(route.textContent, /blocked/i);
    } else {
      assert.ok(!/blocked/i.test(pool.textContent), 'direct fallback must not call the pool blocked');
      assert.match(pool.textContent, /direct/i);
      assert.match(route.textContent, /direct connection/i);
    }
  }
  const config = { ...defaults(), enabled: true, fallback: 'direct',
                   rules: [{ domain: 'example.com', accountId: 'missing-exit' }] };
  const pinned = await loadPopup({ config, snapshot: null });
  assert.match(pinned.el('#route').textContent, /blocked.*pinned/i);
  const unrelated = await loadPopup({ config: { ...config, fallback: 'block' }, snapshot: null, url: 'https://elsewhere.test/' });
  assert.match(unrelated.el('#route').textContent, /direct connection/i);
});

test('UI coverage ignores a partially parsed summary and inventories the completed control', async () => {
  const summary = { matches: selector => selector === 'summary', textContent: '' };
  const events = new Map();
  let mutations;
  const scope = {
    location: { protocol: 'chrome-extension:', pathname: '/options.html' },
    document: {
      readyState: 'loading',
      querySelectorAll: () => [summary],
      addEventListener: (event, callback) => events.set(event, callback),
    },
    sessionStorage: { getItem: () => null },
    MutationObserver: class {
      constructor(callback) { mutations = callback; }
      observe() {}
    },
  };
  await observeUi({ addInitScript: script => runInNewContext(`(${script})()`, scope) });
  mutations();
  assert.equal(scope.proxmanUiCoverage().controls.length, 0);
  summary.textContent = 'Manual helper connection';
  scope.document.readyState = 'interactive';
  events.get('DOMContentLoaded')();
  assert.deepEqual(Array.from(scope.proxmanUiCoverage().controls), ['options.html:summary Manual helper connection']);
});
