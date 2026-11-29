// Proton tab guard (Crush recheck 20:22, item 2).
//
// The Oracle flow got a persisted-tab guard; Proton still created a tab on every start, so a second
// start — a double click, a retried agent command, a resumed setup whose session had expired — opened
// another window. Same rule as Oracle: a live tracked tab is re-focused, a tab the owner closed stays
// closed unless the caller explicitly re-arms it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { ProtonSetup } from '../extension/lib/onboarding.js';
import { eligibleProtonFreeServer } from '../extension/lib/routing.js';

const EMAIL = 'owner@example.com';

test('Proton server choices exclude paid plans, unknown labels and blocked countries', () => {
  const blocked = ['US', 'FR', 'GB', 'UK', 'AU', 'KR', 'TH', 'RU'];
  const allowed = ['NL', 'JP', 'RO', 'PL', 'CH', 'CA'];
  const examples = [...blocked, ...allowed].flatMap(country =>
    ['FREE', 'PLUS', 'UNKNOWN'].map(tier => [country, tier, '#', 1]));
  fc.assert(fc.property(
    fc.constantFrom(...blocked, ...allowed), fc.constantFrom('FREE', 'PLUS', 'UNKNOWN'),
    fc.constantFrom('#', '-'), fc.nat(),
    (country, tier, separator, ordinal) => {
      const label = `${country}-${tier}${separator}${ordinal}`;
      assert.equal(eligibleProtonFreeServer(label), tier === 'FREE' && allowed.includes(country));
      assert.equal(eligibleProtonFreeServer(`unrecognized ${label}`), false);
    }
  ), { numRuns: 180, examples });
});

function harness({ local = {} } = {}) {
  const live = new Map();
  const store = { ...local };
  const calls = { create: [], update: [], get: [] };
  let nextId = 500;
  let nextSetup = 1;
  const chrome = {
    storage: {
      local: {
        get: async keys => (typeof keys === 'string' ? { [keys]: store[keys] } : { ...store }),
        set: async value => { Object.assign(store, structuredClone(value)); },
        remove: async key => { delete store[key]; },
      },
      session: { get: async () => ({}), set: async () => {} },
    },
    tabs: {
      create: async ({ url }) => { const tab = { id: nextId++, url, status: 'complete' }; calls.create.push(url); live.set(tab.id, tab); return tab; },
      get: async id => { calls.get.push(id); if (!live.has(id)) throw new Error('No tab with id: ' + id); return live.get(id); },
      update: async (id, props) => {
        calls.update.push(id);
        if (!live.has(id)) throw new Error('No tab with id: ' + id);
        return Object.assign(live.get(id), props);
      },
      query: async () => [],
    },
  };
  const api = async () => ({ id: 'setup-' + nextSetup++, email: EMAIL });
  const setup = new ProtonSetup(chrome, api);
  return { setup, calls, live, store, close: id => live.delete(id) };
}

test('a second start re-focuses the Proton tab instead of opening another', async () => {
  const { setup, calls } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  assert.equal(calls.create.length, 1, 'the first start opens exactly one tab');

  // The active-stage refusal is not the guard under test: an ENDED setup (expired/complete) is what
  // used to sail past it and open another window.
  setup.session.stage = 'expired';
  await setup.start({ mode: 'existing', email: EMAIL });
  assert.equal(calls.create.length, 1, 'the second start must not open a tab');
  assert.ok(calls.update.includes(500), 'it re-focuses the tracked tab instead');
});

test('every Proton stage and tab condition respects the owner and agent start rules', async () => {
  const stages = ['opening', 'signup', 'password', 'verification', 'login', 'generating',
    'waiting', 'attention', 'unconfirmed', 'importing', 'complete', 'cancelled', 'expired'];
  const tabs = ['live', 'pending', 'left', 'closed'];
  const examples = stages.flatMap(stage => tabs.flatMap(tab =>
    [false, true].flatMap(restart => [false, true].map(existing => [stage, tab, restart, existing, 1]))));
  await fc.assert(fc.asyncProperty(
    fc.constantFrom(...stages), fc.constantFrom(...tabs), fc.boolean(), fc.boolean(),
    fc.integer({ min: 1, max: 999999 }),
    async (stage, tab, restart, existing, sequence) => {
      const { setup, live, calls, close } = harness();
      await setup.start({ mode: 'existing', email: EMAIL });
      const prior = setup.public();
      setup.session.stage = stage;
      if (tab === 'closed') close(prior.tabId);
      if (tab === 'left') live.get(prior.tabId).url = 'https://example.test/';
      if (tab === 'pending') live.get(prior.tabId).url = 'about:blank';
      const attached = tab === 'live' || tab === 'pending';
      const terminal = ['complete', 'cancelled', 'expired'].includes(stage);
      const finished = ['complete', 'cancelled'].includes(stage);
      const mode = existing ? 'existing' : 'create';
      const email = `person-${sequence}@example.test`;
      const start = setup.start({ mode, email, restart });
      if ((attached && !terminal) || (tab === 'closed' && !finished && !restart)) {
        await assert.rejects(start, attached ? /already active/ : /was closed/);
        assert.equal(setup.public().id, prior.id);
        assert.equal(calls.create.length, 1);
      } else if (attached && !restart) {
        assert.equal((await start).id, prior.id);
        assert.equal(calls.create.length, 1);
      } else {
        const current = await start;
        assert.notEqual(current.id, prior.id);
        assert.equal(current.email, email);
        assert.equal(current.mode, mode);
        assert.equal(calls.create.length, attached ? 1 : 2);
        assert.match(live.get(current.tabId).url, existing ? /\/login\?/ : /\/signup\?plan=free/);
      }
    }
  ), { numRuns: 450, examples });
});

test('the dashboard recovery only advances a known dashboard without a human pause', async () => {
  await fc.assert(fc.asyncProperty(
    fc.constantFrom('/login', '/login/password', '/downloads', '/dashboard', '/dashboardV2', '/verify'),
    fc.constantFrom(null, 'password', 'captcha', 'terms', 'card'),
    fc.integer({ min: 15000, max: 3599999 }),
    async (pathname, pausePoint, age) => {
      const { setup, live, calls } = harness();
      await setup.start({ mode: 'existing', email: EMAIL });
      const tab = live.get(setup.session.tabId);
      tab.url = new URL(pathname, tab.url).href;
      const before = calls.update.length;
      Object.assign(setup.session, { stage: 'login', pausePoint });
      await setup.maybeNudge(setup.session.createdAt + age);
      const mayAdvance = ['/dashboard', '/dashboardV2'].includes(pathname) && pausePoint === null;
      assert.equal(calls.update.length, before + Number(mayAdvance));
      assert.equal(setup.public().pausePoint, pausePoint);
    }
  ), { numRuns: 120, examples: [[ '/login', 'password', 15000 ], [ '/dashboardV2', null, 15000 ]] });
});

test('only the current authorized Proton document can use a setup', async () => {
  const stages = ['opening', 'login', 'generating', 'attention', 'complete', 'cancelled', 'expired'];
  const documents = ['current', 'navigated', 'different-origin', 'different-tab', 'closed'];
  const examples = stages.flatMap(stage => documents.flatMap(document =>
    [0, 1].flatMap(frameId => [false, true].map(incognito => [stage, document, frameId, incognito, 1]))));
  await fc.assert(fc.asyncProperty(
    fc.constantFrom(...stages), fc.constantFrom(...documents), fc.integer({ min: 0, max: 1 }),
    fc.boolean(), fc.nat(),
    async (stage, document, frameId, incognito, sequence) => {
      const { setup, live, close } = harness();
      const job = await setup.start({ mode: 'existing', email: EMAIL });
      const url = `https://account.protonvpn.com/downloads?view=${sequence}`;
      live.get(job.tabId).url = document === 'navigated' ? url + '&later=1' : url;
      if (document === 'closed') close(job.tabId);
      setup.session.stage = stage;
      if (stage === 'expired') {
        setup.session.stage = 'login';
        setup.session.expiresAt = Date.now() - 1000;
      }
      const sender = {
        frameId,
        tab: { id: job.tabId + Number(document === 'different-tab'), incognito },
        url: document === 'different-origin' ? 'https://account.protonvpn.com.example.test/downloads' : url
      };
      const eligible = ['opening', 'login', 'generating'].includes(stage) &&
        document === 'current' && frameId === 0 && !incognito;
      if (eligible) assert.equal((await setup.authorize(sender)).id, job.id);
      else await assert.rejects(setup.authorize(sender), /authorized Proton/);
    }
  ), { numRuns: 250, examples });
});

test('an active setup refuses a second start instead of opening another tab', async () => {
  const { setup, calls } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });   // stage `opening`, its tab is live
  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }), /already active/);
  assert.equal(calls.create.length, 1, 'the refusal opens nothing');
});

test('a tab the owner closed is refused, not reopened', async () => {
  const { setup, calls, close } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  close(500);
  // An UNFINISHED setup: its tab is the resumable one, and reopening it would fight the owner.
  setup.session.stage = 'password';

  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }), /will not reopen a tab you closed/);
  assert.equal(calls.create.length, 1, 'nothing is opened by the refusal');
  assert.equal(setup.tab.closed, true, 'the closure is recorded, not just noticed');
});

test('a mid-flow close does not forget itself when the setup record ages out', async () => {
  // Crush, 2026-11-22: `public()` reports an hour-old active stage as `expired`, and the closed-record
  // branch only refused while the stage was still ACTIVE — so an agent retry after the TTL forgot the
  // closure and opened a new window with no owner press (reproduced before the fix: 2 tabs). The
  // owner's close outlives the setup's TTL; only the owner's own `restart` re-arm lifts it.
  const { setup, calls, close } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  close(500);
  setup.session.stage = 'password';
  setup.session.expiresAt = Date.now() - 61 * 60 * 1000;
  assert.equal(setup.public().stage, 'expired', 'the setup itself has aged out');

  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }), /will not reopen a tab you closed/);
  assert.equal(calls.create.length, 1, 'no window is opened by the aged-out retry');

  await setup.start({ mode: 'existing', email: EMAIL, restart: true });
  assert.equal(calls.create.length, 2, "the owner's own press still opens exactly one fresh tab");
});

test('a browser restart that clears the session still refuses a closed mid-flow tab', async () => {
  // Crush, 2026-11-22: the stage lived only in `storage.session`, which a Chrome restart clears, and
  // the local record carried {tabId, closed} alone — so after a restart the guard read "unknown" as
  // finished, forgot the closure and opened a window (with a restored tab it produced a second one).
  // The stage now travels with the record.
  const { setup, calls, close, store } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  setup.session.stage = 'password';
  await setup.persist();
  assert.equal(store.protonTab.stage, 'password', 'the stage is persisted beside the tab record');
  close(500);

  const restarted = harness({ local: store });     // storage.session gone, storage.local kept
  await restarted.setup.init();
  assert.equal(restarted.setup.session, null, 'the restart really cleared the session');

  await assert.rejects(restarted.setup.start({ mode: 'existing', email: EMAIL }), /will not reopen a tab you closed/);
  assert.equal(restarted.calls.create.length, 0, 'no window is opened after the restart');
});

test('a live setup whose local tab record was lost is not duplicated', async () => {
  // A crash between `tabs.create` and `rememberTab` leaves the tab id only in the session; before the
  // fix the retry saw no record, read the active stage as unguarded (`tabState: none`) and created a
  // second tab. The session's own tab id is now adopted.
  const { setup, calls, live } = harness();
  setup.session = { id: 's1', email: EMAIL, name: 'Proton Free', mode: 'existing', tabId: 500,
    stage: 'opening', pausePoint: null, createdAt: Date.now(), expiresAt: Date.now() + 3600000, attempt: 0 };
  live.set(500, { id: 500, url: 'https://account.protonvpn.com/login?language=en', status: 'complete' });

  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }), /already active/);
  assert.equal(calls.create.length, 0, 'the live tab is not duplicated');
  assert.equal(setup.tab.tabId, 500, 'and it becomes the tracked tab again');
});

test('a closed tab left by a finished setup does not block the next one', async () => {
  // Found by the browser suite on 2026-11-22: the guard refused every later setup whose
  // predecessor's tab had been closed, so a second Proton setup (the existing-account check) failed
  // with "The Proton tab was closed" — the record outlived the flow it protected.
  const { setup, calls, close, store } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  setup.session.stage = 'complete';
  close(500);

  await setup.start({ mode: 'existing', email: EMAIL });
  assert.equal(calls.create.length, 2, 'a finished setup opens its own tab');
  assert.equal(setup.tab.tabId, 501, 'and the old record is forgotten, not kept as a closed marker');
  assert.equal(setup.tab.closed, false);
  assert.equal(store.protonTab.tabId, 501, 'the stored record is the new tab, not the dead one');
});

test('an explicit restart is the only way past a closed record', async () => {
  const { setup, calls, close } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  close(500);
  setup.session.stage = 'password';
  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }));

  await setup.start({ mode: 'existing', email: EMAIL, restart: true });
  assert.equal(calls.create.length, 2, 'the human re-arm opens one fresh tab, once');
  assert.equal(setup.tab.closed, false);
});

test('a tab navigated off Proton is not mistaken for a live setup tab', async () => {
  const { setup, calls, live } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  const tab = live.get(500);
  tab.url = 'https://account.protonvpn.com/login?language=en';
  setup.session.stage = 'password';
  assert.equal(await setup.trackedTabState(), 'live', 'a Proton page is a live tab');

  // The owner sends the tab somewhere else. It is open, so the old rule called it live: Resume
  // refused it and Authorize only re-focused that page — a stuck state with no way out.
  tab.url = 'https://example.com/';
  assert.equal(await setup.trackedTabState(), 'left');
  await setup.start({ mode: 'existing', email: EMAIL });
  assert.equal(calls.create.length, 2, 'the press opens one fresh Proton tab');
  assert.equal(setup.tab.tabId, 501, 'and tracks the new tab, not the abandoned one');
  assert.equal(setup.tab.closed, false);
});

test('a resume on a tab that left Proton says so and changes nothing', async () => {
  const { setup, live } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  setup.session.stage = 'password';
  live.get(500).url = 'https://example.com/';
  await assert.rejects(setup.resume(), error => {
    assert.match(error.message, /left Proton/);
    assert.doesNotMatch(error.message, /was closed/, 'nothing was closed, so the copy must not claim it');
    assert.match(error.message, /Authorize Proton setup/, 'and it names the control that can recover');
    return true;
  });
  assert.equal(setup.public().stage, 'password', 'a refusal must not reset the stage');
  assert.equal(setup.tab.closed, false, 'a navigated tab is not recorded as closed');
});

test('the tracked tab survives a worker suspension', async () => {
  const first = harness();
  await first.setup.start({ mode: 'existing', email: EMAIL });

  // A fresh worker instance reads the record back and still refuses to duplicate the window.
  const restarted = harness({ local: first.store });
  await restarted.setup.init();
  assert.equal(restarted.setup.tab.tabId, 500, 'the tab is remembered outside the expiring session');
  restarted.live.set(500, { id: 500, status: 'complete' });
  await restarted.setup.start({ mode: 'existing', email: EMAIL });
  assert.equal(restarted.calls.create.length, 0, 'a restart re-focuses the existing tab');
});

test('the Proton submit is the re-arm its own error message names', async () => {
  // D13: the refusal told the owner to press Start again, but the submit never passed `restart`,
  // so the action it named could not succeed. The owner's press now carries it; agents cannot.
  const options = await (await import('node:fs/promises')).readFile(new URL('../extension/tests'.replace('/tests', '/options.js'), import.meta.url), 'utf8');
  const submit = options.slice(options.indexOf("type: 'proton-start'") - 200, options.indexOf("type: 'proton-start'") + 260);
  assert.match(submit, /restart: true/, 'the owner submit must pass restart');
});
test('every control an error message names is a real button label', async () => {
  // D13: two strings told the owner to press Start, and no such control exists — the button is
  // "Authorize Proton setup". This asserts the copy and the page agree, from the page itself.
  const fs = await import('node:fs/promises');
  const [html, onboarding] = await Promise.all([
    fs.readFile(new URL('../extension/options.html', import.meta.url), 'utf8'),
    fs.readFile(new URL('../extension/lib/onboarding.js', import.meta.url), 'utf8'),
  ]);
  const labels = new Set([...html.matchAll(/<button[^>]*>([^<]+)<\/button>/g)].map(m => m[1].trim()));
  const named = new Set([...onboarding.matchAll(/Press '([^']+)'/g)].map(m => m[1]));
  assert.ok(named.size > 0, 'the messages should name the control to press');
  for (const name of named) {
    assert.ok(labels.has(name), `"${name}" is not a button on the options page: ${[...labels].join(', ')}`);
  }
});

test('a closed tab mid-flow offers the re-arm, not Resume', async () => {
  const { setup, close } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  close(500);
  // Stage is still active, but the tab is gone: Resume cannot work, so the message must not offer it.
  setup.session.stage = 'password';
  await assert.rejects(setup.start({ mode: 'existing', email: EMAIL }), error => {
    assert.match(error.message, /Authorize Proton setup/);
    assert.doesNotMatch(error.message, /Resume or cancel/);
    return true;
  });
});

test('a refused resume leaves the stage exactly as it was', async () => {
  const { setup, close } = harness();
  await setup.start({ mode: 'existing', email: EMAIL });
  setup.session.stage = 'password';
  close(500);
  await assert.rejects(setup.resume(), /Authorize Proton setup/);
  assert.equal(setup.public().stage, 'password', 'a refusal must not reset the stage to waiting');
  assert.equal(setup.tab.closed, true, 'the closure is recorded so the re-arm path applies');
});
