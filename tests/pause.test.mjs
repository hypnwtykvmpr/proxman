// Every pause point and every resume trigger in the D20 machine (no planted defects — D12 pauses
// falsification runs until the owner approves them). These cases are written against the false
// positives that actually wedge a flow: a legal footer, a site-wide reCAPTCHA badge, an invisible
// reCAPTCHA iframe, and a page that navigates but keeps the same human control.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PAUSE_POINTS, PAUSE_REASONS, classifyScreen, shouldResume, nextAction, describeScreen, paymentGate, paymentDismissLabel, PAYMENT_DISMISS_GRACE_MS } from '../extension/lib/pause.js';

const point = PAUSE_POINTS;

test('a Proton sign-in page pauses at the password field, not at the word "password"', () => {
  const real = classifyScreen({ path: '/login', text: 'Welcome back. Forgot password?', hasPasswordField: true });
  assert.equal(real.paused, true);
  assert.equal(real.point, point.PASSWORD);

  // The trap: "forgot password" text on a page with no password field must NOT pause.
  const reset = classifyScreen({ path: '/reset', text: 'Forgot password? Reset it here.' });
  assert.equal(reset.paused, false);
});

test('an email-only sign-in page does not pause: the extension fills the email itself', () => {
  const emailStep = classifyScreen({ path: '/login', text: 'Sign in to continue', hasEmailField: true });
  assert.equal(emailStep.paused, false, 'filling the email is automation, not an owner step');
});

test('describeScreen reports the email field, so "email-only" is observable rather than assumed', () => {
  const fake = {
    location: { pathname: '/login' },
    body: { innerText: 'Sign in' },
    querySelectorAll: selector => (selector.includes('type="email"') ? [{}] : []),
  };
  const screen = describeScreen(fake);
  assert.equal(screen.hasEmailField, true);
  assert.equal(screen.hasPasswordField, false);
  assert.equal(classifyScreen(screen).paused, false);
});

test('a legal footer never pauses: "Terms of Service" links are on every page', () => {
  const footer = classifyScreen({
    path: '/signup',
    text: 'Create your free account. By continuing you agree to our Terms of Service and Privacy Policy.',
    hasEmailField: true,
  });
  assert.equal(footer.paused, false, 'a legal footer link is not an acceptance step');
});

test('a site-wide reCAPTCHA badge never pauses', () => {
  const badge = classifyScreen({ path: '/dashboard', text: 'Your account · Protected by reCAPTCHA · Privacy · Terms' });
  assert.equal(badge.paused, false, 'a badge is not a human check');
});

test('an invisible reCAPTCHA holder is not a human check; a visible one is', () => {
  const holder = (width, height, hidden = false) => ({
    hidden,
    getBoundingClientRect: () => ({ width, height }),
  });
  const invisible = {
    location: { pathname: '/signup' },
    body: { innerText: 'Create account' },
    querySelectorAll: selector => (/iframe|captcha|sitekey/.test(selector) ? [holder(0, 0)] : []),
  };
  assert.equal(describeScreen(invisible).hasCaptcha, false, 'a zero-size iframe is invisible reCAPTCHA');
  assert.equal(classifyScreen(describeScreen(invisible)).paused, false);

  const visible = {
    location: { pathname: '/signup' },
    body: { innerText: 'Create account' },
    querySelectorAll: selector => (/iframe|captcha|sitekey/.test(selector) ? [holder(302, 76)] : []),
  };
  assert.equal(describeScreen(visible).hasCaptcha, true);
  assert.equal(classifyScreen(describeScreen(visible)).point, point.CAPTCHA);
});

test('a CAPTCHA pauses at the human check and outranks a password field beside it', () => {
  const both = classifyScreen({ hasPasswordField: true, hasCaptcha: true, path: '/signup' });
  assert.equal(both.point, point.CAPTCHA);
  const frameOnly = classifyScreen({ text: "Verify you're human to continue" });
  assert.equal(frameOnly.point, point.CAPTCHA);
  const hcaptchaCopy = classifyScreen({ text: 'Please complete the human check to continue' });
  assert.equal(hcaptchaCopy.point, point.CAPTCHA);
});

test('a card field never pauses: entering payment details is not an owner step in this product', () => {
  // A provider that requires payment is disqualified, so the machine must never invite the owner
  // to type a card. The content script handles card surfaces as a payment gate instead.
  const screen = classifyScreen({ hasCardField: true, hasTermsCheckbox: true, text: 'Accept the terms' });
  assert.notEqual(screen.point, point.CARD, 'card is not a pause point');
  assert.equal(screen.point, point.TERMS, 'the terms control underneath still classifies');
  assert.equal('CARD' in point, false, 'the card pause point itself is gone');
});

test('terms alone pause at terms, from the checkbox or the first-person agreement', () => {
  const screen = classifyScreen({ text: 'I agree to the Terms of Service and Privacy Policy', hasTermsCheckbox: true });
  assert.equal(screen.point, point.TERMS);
  const typed = classifyScreen({ text: 'I have read and agree to the terms' });
  assert.equal(typed.point, point.TERMS);
});

test('every pause point is reachable and carries an instruction the owner can act on', () => {
  const reachable = {
    [point.PASSWORD]: { hasPasswordField: true },
    [point.CAPTCHA]: { hasCaptcha: true },
    [point.TERMS]: { hasTermsCheckbox: true },
  };
  assert.deepEqual(Object.keys(reachable).sort(), Object.values(point).sort(), 'a declared point with no reachable screen is dead');
  for (const value of Object.values(point)) {
    const reason = PAUSE_REASONS[value];
    assert.ok(reason && reason.length > 10, `missing reason for ${value}`);
    assert.doesNotMatch(reason, /open the site|sign in to proton|start the signup|click here to begin/i,
      `${value} asks the owner to do automation's job`);
    assert.equal(classifyScreen(reachable[value]).point, value, `${value} is not classified from its control`);
  }
});

test('resume: the blocking control disappearing is a resume', () => {
  const paused = classifyScreen({ hasPasswordField: true, path: '/login' });
  const after = classifyScreen({ path: '/dashboard', text: 'Two-factor enabled' });
  assert.equal(shouldResume(paused, after), true);
});

test('no resume while the same control is still on screen, even on a new path', () => {
  const paused = classifyScreen({ hasPasswordField: true, path: '/login' });
  const sameControlNewPage = classifyScreen({ hasPasswordField: true, path: '/login/2fa' });
  assert.equal(shouldResume(paused, sameControlNewPage), false,
    'a navigated page that still asks for the password is another pause, not a resume');
});

test('a different human step is reported as a pause at the new point, never as a resume', () => {
  const paused = classifyScreen({ path: '/signup', hasCaptcha: true });
  const action = nextAction({ paused: { point: paused.point } }, { path: '/signup', hasTermsCheckbox: true });
  assert.equal(action.action, 'pause');
  assert.equal(action.point, point.TERMS, 'automation must not run inside a new human step');
  assert.equal(action.reason, PAUSE_REASONS[point.TERMS]);
});

test('nextAction drives a full Proton passthrough: fill, pause, resume, continue', () => {
  // 1. signed-out landing page: automation fills the email
  let state = {};
  let action = nextAction(state, { path: '/login', text: 'Sign in', hasEmailField: true });
  assert.equal(action.action, 'continue');

  // 2. password page: pause
  action = nextAction(state, { path: '/login', text: 'Welcome', hasPasswordField: true });
  assert.equal(action.action, 'pause');
  assert.equal(action.point, point.PASSWORD);
  state.paused = { point: action.point };

  // 3. still waiting
  action = nextAction(state, { path: '/login', text: 'Welcome', hasPasswordField: true });
  assert.equal(action.action, 'pause');

  // 4. the owner typed it and the page moved on: resume automatically
  action = nextAction(state, { path: '/dashboard', text: 'Your plan' });
  assert.equal(action.action, 'resume');
  assert.equal(action.point, point.PASSWORD);
  state.paused = null;

  // 5. automation continues on its own
  action = nextAction(state, { path: '/dashboard', text: 'Free plan', stage: 'generating' });
  assert.equal(action.action, 'continue');
});

test('nextAction covers a captcha-then-terms chain, each still a pause', () => {
  let state = {};
  let action = nextAction(state, { path: '/signup', text: 'Create account', hasEmailField: true });
  assert.equal(action.action, 'continue');

  action = nextAction(state, { path: '/signup', hasCaptcha: true });
  assert.equal(action.action, 'pause');
  state.paused = { point: action.point };

  // human solved the captcha; the acceptance checkbox remains — still the owner's step
  action = nextAction(state, { path: '/signup', hasTermsCheckbox: true, text: 'I agree' });
  assert.equal(action.action, 'pause');
  assert.equal(action.point, point.TERMS);
  state.paused = { point: action.point };

  // terms accepted: nothing left for the human, so the flow resumes by itself
  action = nextAction(state, { path: '/console', text: 'Welcome to your cloud account' });
  assert.equal(action.action, 'resume');
  assert.equal(nextAction({}, { path: '/console', text: 'Welcome to your cloud account' }).action, 'continue');
});

test('describeScreen reads the live DOM shapes the content scripts actually meet', () => {
  const fake = {
    location: { pathname: '/login' },
    body: { innerText: 'Welcome back' },
    querySelectorAll: selector => (selector.includes('password') ? [{}] : []),
  };
  const screen = describeScreen(fake);
  assert.equal(screen.path, '/login');
  assert.equal(screen.hasPasswordField, true);
  assert.equal(classifyScreen(screen).point, point.PASSWORD);
});

test('a document with no body does not throw: the first tick can run before parsing', () => {
  assert.doesNotThrow(() => describeScreen({ location: { pathname: '/' }, querySelectorAll: () => [] }));
  assert.equal(classifyScreen({}).paused, false);
});

// ---- required-vs-optional payment detection -----------------------------------------------
// The pause machine never pauses on a card, so the content script needs its own verdict for a
// card-entry surface: a benign dismissal makes it optional advertising (close it once and carry
// on); anything else is a required-payment gate, and the attempt ends. The verdict is pure so
// the boundary is testable without a browser.

test('no card surface means no payment action at all', () => {
  assert.deepEqual(paymentGate({ cardVisible: false, dismissLabels: ['Not now'] }), { action: 'none' });
  assert.deepEqual(paymentGate(), { action: 'none' });
});

test('an exact explicit free-path label makes the offer optional advertising', () => {
  for (const label of ['Continue with free', 'Continue with the free plan', 'Stay on free', 'Keep free', 'Keep the free plan']) {
    const verdict = paymentGate({ cardVisible: true, dismissLabels: [label] });
    assert.equal(verdict.action, 'dismiss', `"${label}" must close the offer`);
    assert.equal(verdict.label, label.trim().toLowerCase(), 'the verdict echoes the matched label, normalized');
  }
});

test('generic dismissals, wallets, trials and payment-positive labels are never clicked', () => {
  for (const label of ['Not now', 'Maybe later', 'No thanks', 'Skip', 'Dismiss', 'Close', '×',
                       'Continue', 'Next', 'Upgrade', 'Pay now', 'Subscribe', 'Get premium', 'Add card',
                       'Confirm', 'Start trial', 'Start free trial', 'Pay with PayPal', 'Google Pay', '']) {
    assert.equal(paymentDismissLabel([label]), null, `"${label}" must never be clicked as a dismissal`);
    const verdict = paymentGate({ cardVisible: true, dismissLabels: [label] });
    assert.equal(verdict.action, 'gate', `"${label}" leaves the gate required`);
  }
});

test('label matching is case-insensitive and whitespace-tolerant but exact', () => {
  assert.equal(paymentDismissLabel(['  CONTINUE WITH FREE  ']), 'continue with free');
  assert.equal(paymentDismissLabel(['continue with free now']),
    null, 'near-miss copy is not a free path: only exact explicit labels');
  assert.equal(paymentDismissLabel(['Stay free']), null, 'dropping a word is not the exact label');
});

test('the first free-path label wins among page candidates', () => {
  assert.equal(paymentDismissLabel(['Upgrade now', 'Close', 'Stay on free']), 'stay on free');
  assert.equal(paymentDismissLabel(['Upgrade now', 'Close']), null, 'generic labels alone cannot open the escape');
});

test('a card surface with no dismissal is a required-payment gate', () => {
  assert.deepEqual(paymentGate({ cardVisible: true, dismissLabels: [] }), { action: 'gate' });
  assert.deepEqual(paymentGate({ cardVisible: true }), { action: 'gate' });
});

test('a dismissal in progress waits out its grace, then a stuck offer gates', () => {
  const clickedAt = 100000;
  assert.equal(paymentGate({ cardVisible: true, dismissLabels: ['Not now'], dismissalAt: clickedAt, now: clickedAt + 1000 }).action,
    'wait', 'the dismissal click needs a moment to close the offer');
  assert.equal(paymentGate({ cardVisible: true, dismissLabels: ['Not now'], dismissalAt: clickedAt, now: clickedAt + PAYMENT_DISMISS_GRACE_MS - 1 }).action, 'wait');
  assert.equal(paymentGate({ cardVisible: true, dismissLabels: ['Not now'], dismissalAt: clickedAt, now: clickedAt + PAYMENT_DISMISS_GRACE_MS + 1 }).action,
    'gate', 'an offer still visible after the grace is stuck — the card is effectively required');
});

test('a dismissal already attempted is never offered again', () => {
  const verdict = paymentGate({ cardVisible: true, dismissLabels: ['Not now'], dismissalAt: 5000, now: 6000 });
  assert.equal(verdict.action, 'wait');
  assert.equal('label' in verdict, false, 'one dismissal per attempt: no click loop');
});
