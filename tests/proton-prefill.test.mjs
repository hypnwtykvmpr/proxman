// Guards for the Proton signup prefill (D18/D10).
//
// The extension fills the signup form from the owner profile and stops. Proton's terms forbid
// automated account creation, so the human presses submit and solves the CAPTCHA; everything after
// that (password, WireGuard generation, import) runs automatically. These tests pin three things:
// the projection is narrow, the personal details never reach extension storage, and the content
// script never submits the signup itself.

import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ProtonSetup } from '../extension/lib/onboarding.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const source = readFileSync(join(root, 'extension', 'proton-content.js'), 'utf8');

test('proton-connect never touches the retired owner-profile endpoint', async () => {
  const stored = [];
  const chrome = {
    storage: { session: {
      get: async () => ({}),
      set: async value => { stored.push(value); },
    } },
    tabs: { get: async id => ({ id, url: 'https://account.protonvpn.com/signup?plan=free&language=en' }) },
  };
  const api = async (path) => {
    if (path.startsWith('/v1/proton/setups/')) return { password: 'generated-password' };
    throw new Error(`unexpected ${path}`);
  };
  const setup = new ProtonSetup(chrome, api);
  setup.session = { id: 'a'.repeat(32), email: 'setup@example.test', name: 'Proton Free', mode: 'create',
                    tabId: 7, stage: 'signup', createdAt: Date.now(), expiresAt: Date.now() + 3600000, attempt: 0 };
  const sender = { frameId: 0, tab: { id: 7, incognito: false },
                   url: 'https://account.protonvpn.com/signup?plan=free&language=en' };

  const reply = await setup.content({ type: 'proton-connect' }, sender);
  assert.equal(reply.password, 'generated-password', 'the generated password still reaches the authorized tab');
  assert.equal(reply.email, 'setup@example.test', 'the owner-selected email still reaches the tab');
  assert.equal('owner' in reply, false, 'the retired profile must not travel with the connect reply');

  // The generated password may never be persisted: `persist()` writes the session to extension
  // storage. (The owner-chosen setup email legitimately travels with the session — it is the
  // account label, not secret profile data.)
  await setup.persist();
  const written = JSON.stringify(stored);
  assert.equal(written.includes('generated-password'), false, 'the password must not be persisted to storage');
});

test('the owner-profile projection is gone with the endpoint', async () => {
  const onboarding = await import('../extension/lib/onboarding.js');
  assert.equal('protonPrefillFields' in onboarding, false, 'the projection is dead with its endpoint');
  assert.equal('OWNER_PREFILL' in onboarding, false);
  assert.doesNotMatch(readFileSync(join(root, 'extension', 'lib', 'onboarding.js'), 'utf8'), /\/v1\/owner\/profile/);
});

test('the content script fills the owner-chosen email and never submits the signup itself', () => {
  // The submit press is the human's (Proton ToS), so no code path may click it.
  assert.doesNotMatch(source, /click\(signup/, 'the signup button must never be clicked by automation');
  assert.match(source, /never submits a signup/);
  // The only prefill left is the email the owner chose for this setup; the retired owner
  // profile must not be read anywhere in the flow.
  assert.doesNotMatch(source, /session\.owner|owner\.firstName|owner\.lastName|owner\.phone|owner\.postalCode|owner\.city/,
    'the retired owner profile is gone from the signup flow');
  assert.match(source, /fill\(email, session\.email\)/, 'the owner-chosen email is still pre-filled');
  // It must still refuse to act on a screen that is not the Free plan.
  assert.match(source, /does not confirm a Proton Free plan/);
});

test('the refusal clock starts on the human submit and never stops the setup', () => {
  // Crush's finding (2026-11-21): the clock used to start when the filled form was first seen, so
  // a form nobody had submitted was reported as a refusal ~20 s later, and the report stopped the
  // loop, so the human's real submit minutes later was ignored until a Resume.
  assert.doesNotMatch(source, /signupSince/, 'the seen-once clock must be gone');
  assert.match(source, /function armSubmit\(event\)/, 'submission is detected by an event, not by a timer');
  assert.match(source, /if \(!event\.isTrusted \|\| submitAt\) return;/, 'only a trusted human gesture arms the clock');
  assert.match(source, /document\.addEventListener\('submit', armSubmit, true\)/);
  assert.match(source, /document\.addEventListener\('click', armSubmit, true\)/);
  assert.match(source, /const stalled = submitAt && Date\.now\(\) - submitAt > SIGNUP_STALL_MS;/, 'the stall is measured from the submit');
  assert.match(source, /progress\('unconfirmed'/, 'a stall is its own stage, so it cannot block the authorized tab');
  const stallStart = source.indexOf('const stalled =');
  const stallEnd = source.indexOf('const downloadLink', stallStart);
  assert.ok(stallStart >= 0 && stallEnd > stallStart, 'the stall section must have valid bounds');
  const stall = source.slice(stallStart, stallEnd);
  assert.doesNotMatch(stall, /stopped = true/, 'a stall must not stop the loop: the same page can still advance');
  // `attention` blocks every later message from the tab (onboarding.js refuses content messages in
  // that stage), so the stall stage must be active in the state machine or a late advance is lost.
  const onboarding = readFileSync(join(root, 'extension', 'lib', 'onboarding.js'), 'utf8');
  const active = onboarding.match(/const ACTIVE = new Set\(\[([^\]]*)\]\)/)?.[1] || '';
  assert.match(active, /'unconfirmed'/, 'the stall stage must stay authorized');
});

// ---- D13: the stall clock must start on the human's press, never on the form appearing ----------
test('the stall clock is armed only by a trusted press on the signup control', () => {
  // A filled form nobody has submitted is "waiting for you", not a refusal: arming the clock when
  // the form is first seen made a slow human look like a Proton refusal at t+21 s (Crush 10:3x).
  assert.match(source, /document\.addEventListener\('submit', armSubmit, true\)/,
               'the observer must be capture-phase');
  assert.match(source, /document\.addEventListener\('click', armSubmit, true\)/);
  assert.match(source, /!event\.isTrusted/, 'synthetic events must never arm the clock');
  assert.match(source, /submitAt = Date\.now\(\)/, 'the clock starts at the observed press');
  // No other place may arm it: every other mention must be a reset (`submitAt = 0`).
  const assignments = [...source.matchAll(/submitAt\s*=\s*([^,;]+)/g)].map(m => m[1].trim());
  assert.equal(assignments.filter(value => value === 'Date.now()').length, 1,
               'exactly one place may arm the clock, and it is the observed press');
  assert.ok(assignments.filter(value => value === '0').length >= 2,
            'the clock must be cleared on a new attempt and on the next document');
  assert.equal(assignments.every(value => value === '0' || value === 'Date.now()'), true,
               'no other value may arm or reset the clock');
  assert.doesNotMatch(source, /preventDefault/, 'observing a submit must not alter it');
});

test('the stall decision needs a submission, and a late submission is honoured immediately', () => {
  const STALL = 20000;
  // Mirrors the shipped expression `submitAt && Date.now() - submitAt > SIGNUP_STALL_MS`.
  const stalled = (submitAt, now) => Boolean(submitAt) && now - submitAt > STALL;
  assert.equal(stalled(0, 5 * 60 * 1000), false, 'a slow human is never a refusal, however long');
  assert.equal(stalled(31_000, 31_000 + STALL - 1), false, 'a late press starts its own window');
  assert.equal(stalled(31_000, 31_000 + STALL + 1), true, 'only a passed window after the press stalls');
  assert.match(source, /const stalled = submitAt && Date\.now\(\) - submitAt > SIGNUP_STALL_MS;/,
               'the shipped comparison must stay submission-anchored');
});

test('a stalled signup keeps watching so it resumes itself when the page advances', () => {
  // It must not park in `attention`/`stopped`: the observer clears submitAt on the next document
  // and the loop keeps ticking, so a page that advances continues without a manual Resume.
  const branch = source.slice(source.indexOf('const stalled ='), source.indexOf('const downloadLink'));
  assert.doesNotMatch(branch, /stopped = true/, 'a stall must not stop the automation');
  assert.match(branch, /keeps watching|continues without Resume/,
               'the message must say automation is still watching');
  assert.match(source, /submitAt = 0;/, 'the next document must reset the clock');
});

// ---- the prefill fills the owner-chosen email and nothing else ------------------------------
test('the owner-chosen email is filled and personal-profile fields stay empty', async () => {
  const vm = await import('node:vm');
  const fields = ['email', 'firstName', 'lastName', 'phone', 'city', 'postalCode'];
  // The script sets values through the native accessor on HTMLInputElement.prototype, exactly as
  // a real page requires; the stub has to expose the same shape or fill() throws and the tick dies.
  class FakeHTMLInput {
    constructor() { this._value = ''; }
    get value() { return this._value; }
    set value(next) { this._value = next; }
    dispatchEvent() {}
  }
  const makeInput = id => Object.assign(new FakeHTMLInput(), {
    id, hidden: false,
    getBoundingClientRect: () => ({ width: 200, height: 30 }),
    closest: () => null,
  });
  const inputs = Object.fromEntries(fields.map(id => [id, makeInput(id)]));
  const form = { querySelectorAll: () => [], closest: () => null };
  const submitButton = { textContent: 'Start using Proton VPN', value: '', disabled: false,
                         getBoundingClientRect: () => ({ width: 120, height: 30 }), closest: () => form };
  const documentElement = { append() {}, dataset: {} };
  const document = {
    documentElement,
    body: { innerText: 'Your Proton Free plan' },
    getElementById: id => inputs[id] || null,
    querySelectorAll: selector => (selector.includes('button') ? [submitButton] : []),
    createElement: () => ({ id: '', style: {}, attachShadow: () => ({ innerHTML: '', append() {} }),
                            setAttribute() {}, append() {}, addEventListener() {} }),
    addEventListener() {},
  };
  const session = { id: 'a'.repeat(32), email: 'setup@example.test', name: 'Proton Free', mode: 'create',
                    tabId: 7, stage: 'signup', attempt: 0 };
  const context = {
    window: { top: {}, addEventListener() {} },
    document,
    location: { pathname: '/signup' },
    HTMLInputElement: FakeHTMLInput,
    Event: class { constructor(type) { this.type = type; } },
    WeakSet, Date, URL, JSON, Math, Object, Array, String, Number, Boolean, Error, Promise, RegExp, console,
    setInterval: () => 0, clearInterval: () => {},
    getComputedStyle: () => ({ visibility: 'visible' }),
    chrome: { runtime: {
      sendMessage: async message => {
        if (message.type === 'proton-connect') return { ok: true, value: session };
        return { ok: true, value: session };
      },
      onMessage: { addListener() {} },
    } },
  };
  context.window.top = context.window;
  vm.createContext(context);
  vm.runInContext(source, context, { filename: 'proton-content.js' });
  await new Promise(resolve => setTimeout(resolve, 120));

  assert.equal(inputs.email.value, 'setup@example.test', 'the owner-chosen email is pre-filled');
  for (const id of ['firstName', 'lastName', 'phone', 'city', 'postalCode']) {
    assert.equal(inputs[id].value, '', `${id} stays empty: the retired profile no longer fills it`);
  }
  assert.equal(submitButton.disabled, false, 'the human still presses submit themselves');
});

// D20: a recoverable page state must not end the setup. These read the shipped source the way the
// rest of this file does — the human-only contract lives in prose the extension obeys, and a branch
// that regains `stopped = true` would need a Resume press the owner was told he would not need.
function branch(marker, length = 520) {
  const at = source.indexOf(marker);
  assert.notEqual(at, -1, `branch not found: ${marker}`);
  return source.slice(at, at + length);
}

test('a validation error waits for the owner in place instead of stopping the setup', () => {
  // Anchor on the branch opening, not the message text: progress('waiting' precedes the message.
  const block = branch('if (errors.length) {', 700);
  assert.equal(/stopped = true/.test(block), false, 'a fixable error must not end the flow');
  assert.match(block, /progress\('waiting'/, "the state must be 'waiting', which the worker accepts");
  assert.doesNotMatch(block, /progress\('attention'/, "'attention' would make the worker refuse later updates");
  assert.doesNotMatch(source, /then use Resume in Proxman/, 'no Resume instruction for a recoverable error');
});

test('a required-payment gate stops the attempt permanently at the payment-required stage', () => {
  const block = branch("progress('payment-required'", 400);
  // The terminal stage the browser fixture keys on. Once it is set the worker refuses every
  // later message from the tab, so the attempt cannot resume even if the form disappears.
  assert.match(block, /stopped = true/, 'the content loop ends with the attempt');
  assert.match(block, /never enters a card|never pays/i, 'the status must say why, in bounded extension copy');
  const onboarding = readFileSync(join(root, 'extension', 'lib', 'onboarding.js'), 'utf8');
  const stages = onboarding.match(/const STAGES = new Set\(\[([^\]]*)\]\)/)?.[1] || '';
  const active = onboarding.match(/const ACTIVE = new Set\(\[([^\]]*)\]\)/)?.[1] || '';
  assert.match(stages, /'payment-required'/, 'the tab must be allowed to publish the terminal stage');
  assert.doesNotMatch(active, /'payment-required'/, 'terminal means not resumable and never expiring back to active');
});

test('optional paid-plan advertising is dismissed once through its own benign control', () => {
  const payment = source.slice(source.indexOf('const paymentInputs'), source.indexOf('const configName'));
  assert.match(payment, /paymentGate\(/, 'the verdict comes from the pure machine, not inline guessing');
  assert.match(payment, /verdict\.action === 'dismiss'/, 'optional advertising is closed, not stopped for');
  assert.match(payment, /verdict\.action === 'wait'/, 'a dismissal in progress is awaited');
  assert.doesNotMatch(payment.slice(0, payment.indexOf('verdict')), /click\(/,
    'nothing is clicked before the machine has ruled the surface optional');
});

test('the offer escape accepts only native type=button controls inside the offer container', () => {
  const payment = source.slice(source.indexOf('const paymentInputs'), source.indexOf('const configName'));
  const candidates = payment.split('\n').find(line => line.includes('const candidates ='));
  assert.equal(candidates?.trim(), "const candidates = !offer ? [] : elements('button', offer)");
  assert.match(payment, /e\.type === 'button'/, 'a submit-capable button could post the card form');
});

test('the payment gate outranks verification prompts and validation errors', () => {
  // A verification input or a validation error beside a genuine payment surface must not mask
  // the terminal gate: those are recoverable waits, the gate is not. The detection therefore
  // runs before both branches in step().
  const paymentAt = source.indexOf('const paymentInputs');
  const humanAt = source.indexOf('const human =');
  const errorsAt = source.indexOf('const errors =');
  assert.ok(paymentAt !== -1 && humanAt !== -1 && errorsAt !== -1, 'all three branches exist');
  assert.ok(paymentAt < humanAt, 'the payment gate must run before the verification prompt reading');
  assert.ok(paymentAt < errorsAt, 'the payment gate must run before the validation error reading');
});

test('genuine non-card payment controls count as payment surfaces; marketing copy does not', () => {
  const selectorLine = source.match(/const paymentInputs = elements\('([^']+)'\)/)?.[1] || '';
  assert.ok(selectorLine, 'the payment control selector exists');
  for (const control of ['input[autocomplete="cc-exp"]', 'input[autocomplete="cc-csc"]',
                         'iframe[src*="paypal.com"]', 'select[name*="payment" i]', 'input[type="radio"][name*="payment" i]']) {
    assert.ok(selectorLine.includes(control), `${control} is a genuine payment control`);
  }
  // Marketing is text and links: the selector holds no text matching and no anchor matching,
  // so a "Pay with PayPal" heading or an upgrade link can never raise the gate by itself.
  assert.doesNotMatch(selectorLine, /a\[|textContent|innerText/, 'bare marketing must stay inert');
});

test('a terminal stop clears the generated password from content-script memory', () => {
  const gate = branch("progress('payment-required'", 260);
  assert.match(gate, /credentials = null/, 'the terminal gate must drop the generated password');
  for (const marker of ['has not shown a free server in a supported exit country', 'does not confirm a Proton Free plan']) {
    const block = branch(marker, 260);
    assert.match(block, /credentials = null/, `the terminal "${marker.slice(0, 30)}…" stop must drop the password`);
  }
});

test('the decision-service human branch keeps polling rather than ending the turn', () => {
  const block = branch('Complete the prompt in this tab to continue');
  assert.equal(/stopped = true/.test(block), false);
  assert.match(block, /resumes automatically/);
});

test('setup stops when no supported free server is visible', () => {
  const block = branch('has not shown a free server in a supported exit country');
  assert.match(block, /stopped = true/, 'the paid-plan refusal must stay terminal');
});

// ---- payment-required as a worker state transition ------------------------------------------
test('payment-required clears any pause point, refuses the tab, and cannot be resumed', async () => {
  const chrome = {
    storage: { session: { get: async () => ({}), set: async () => {} } },
    tabs: { get: async id => ({ id, url: 'https://account.protonvpn.com/signup?plan=free&language=en' }) },
  };
  const api = async path => { if (path.startsWith('/v1/proton/setups/')) return { password: 'pw' }; throw new Error(`unexpected ${path}`); };
  const setup = new ProtonSetup(chrome, api);
  setup.session = { id: 'a'.repeat(32), email: 'setup@example.test', name: 'Proton Free', mode: 'create',
                    tabId: 7, stage: 'verification', pausePoint: 'captcha', createdAt: Date.now(), expiresAt: Date.now() + 3600000, attempt: 0 };
  const sender = { frameId: 0, tab: { id: 7, incognito: false }, url: 'https://account.protonvpn.com/signup?plan=free&language=en' };

  const state = await setup.content({ type: 'proton-progress', stage: 'payment-required' }, sender);
  assert.equal(state.stage, 'payment-required');
  assert.equal(state.pausePoint, null, 'a terminal gate supersedes the human prompt it was paused on');

  // Terminal: further messages from the tab are refused even if the payment form disappears,
  // and neither resume nor cancel-free reactivation is possible for the attempt.
  await assert.rejects(setup.content({ type: 'proton-check' }, sender), /not an authorized Proton setup tab/);
  await assert.rejects(setup.resume(), /No active authorization/);
});

test('a verification input beside a card form ends at the gate, with nothing clicked', async () => {
  // The coordinator's browser fixture shape: a required card form carrying a verification code
  // input, plus a benign-looking dismissal outside the offer container. Ordering must put the
  // terminal gate ahead of the recoverable verification wait, and the unrelated control must
  // never be clicked. (In the vm harness the lib import cannot resolve, so the machine fails
  // closed to the gate — which is itself the safe behavior being pinned here.)
  const vm = await import('node:vm');
  const clicks = [];
  const make = (props) => Object.assign({
    hidden: false, disabled: false, type: 'button', tagName: 'BUTTON',
    getBoundingClientRect: () => ({ width: 100, height: 30 }),
    closest: () => null, click() { clicks.push(this); }, dispatchEvent() {},
    textContent: '', value: '', getAttribute: () => null,
  }, props);
  const cardInput = make({ tagName: 'INPUT', autocomplete: 'cc-number', name: 'cardnumber' });
  const codeInput = make({ tagName: 'INPUT', autocomplete: 'one-time-code' });
  const unrelated = make({ textContent: 'Not now' });
  const sent = [];
  const documentElement = { append() {}, dataset: {} };
  const document = {
    documentElement,
    body: { innerText: 'Payment required' },
    getElementById: () => null,
    querySelectorAll: selector => {
      if (selector.includes('cc-number')) return [cardInput];
      if (selector.includes('one-time-code')) return [codeInput];
      if (selector.includes('button')) return [unrelated];
      return [];
    },
    createElement: () => ({ id: '', style: {}, attachShadow: () => ({ innerHTML: '', append() {} }),
                            setAttribute() {}, append() {}, addEventListener() {} }),
    addEventListener() {},
  };
  const session = { id: 'a'.repeat(32), email: 'setup@example.test', name: 'Proton Free', mode: 'create',
                    tabId: 7, stage: 'verification', attempt: 0 };
  const context = {
    window: { top: {}, addEventListener() {} },
    document,
    location: { pathname: '/signup/payment' },
    HTMLInputElement: class {},
    Event: class { constructor(type) { this.type = type; } },
    WeakSet, Date, URL, JSON, Math, Object, Array, String, Number, Boolean, Error, Promise, RegExp, console,
    setInterval: () => 0, clearInterval: () => {},
    setTimeout, clearTimeout,
    getComputedStyle: () => ({ visibility: 'visible' }),
    chrome: { runtime: {
      sendMessage: async message => { sent.push(message); return { ok: true, value: session }; },
      getURL: path => path,
      onMessage: { addListener() {} },
    } },
  };
  context.window.top = context.window;
  vm.createContext(context);
  vm.runInContext(source, context, { filename: 'proton-content.js' });
  await new Promise(resolve => setTimeout(resolve, 150));

  const stages = sent.filter(m => m.type === 'proton-progress').map(m => m.stage);
  assert.ok(stages.includes('payment-required'), `the terminal gate must win over verification, saw: ${stages.join(',')}`);
  assert.ok(!stages.includes('verification') || stages.indexOf('payment-required') < stages.indexOf('verification'),
    'the gate must precede any verification stage report');
  assert.equal(clicks.length, 0, 'nothing may be clicked: not the checkout, not the unrelated dismissal');
});
