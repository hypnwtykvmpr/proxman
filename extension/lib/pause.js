// Proton pause and resume rules. Passwords, CAPTCHA and explicit acceptance pause for the owner.
// The state machine takes a screen description so these transitions can be tested without a browser.
//
// Two rules are load-bearing, because getting either wrong makes the flow wedge on a page where no
// human action is needed:
//   * Detect by control, not by wording. A real `input[type=password]` pauses; the words "Forgot
//     password?" in a footer do not. Text fallbacks exist only for the provider's literal imperative
//     copy ("Verify you're human"), never for a site-wide badge or a legal footer link.
//   * Only a *visible* control counts. Pages carry invisible reCAPTCHA iframes and `[data-sitekey]`
//     holders for form protection; treating those as a human check pauses every page forever.

export const PAUSE_POINTS = Object.freeze({
  PASSWORD: 'password',
  CAPTCHA: 'captcha',
  TERMS: 'terms',
});

// What the owner must do at each point, in the words the UI shows. Never "open the site" or "sign in":
// those are automation's job now (D20). There is deliberately no card point: entering payment
// details is never an owner step in this product — a provider that requires payment is disqualified,
// and a card surface is a payment gate (below), not a pause.
export const PAUSE_REASONS = Object.freeze({
  [PAUSE_POINTS.PASSWORD]: 'Type your password for this account.',
  [PAUSE_POINTS.CAPTCHA]: 'Solve the human check on the page.',
  [PAUSE_POINTS.TERMS]: 'Accept the provider terms.',
});

// First-person agreement only. Footers carry "Terms of Service · Privacy Policy" on every page, and
// legal blurbs say "by continuing you agree" without asking for anything — neither is a pause.
const TERMS = /\bi (?:have read (?:and |& )?)?(?:agree|accept)\b|accept the terms|agree to the (?:terms|user agreement)/i;
// The provider's literal imperative copy. The bare words captcha/hcaptcha/recaptcha/turnstile are
// deliberately absent: they appear in site-wide badges ("protected by reCAPTCHA") that are not a step.
const CAPTCHA = /(?:verify|confirm) (?:that )?you(?:'|’| a)?re (?:a )?human|i'?m not a robot|human verification|complete the (?:captcha|human check)|solve the (?:captcha|puzzle)|are you (?:a )?human/i;

/**
 * Describe what the caller can see. Keeping this a plain object (not a DOM) is what makes the machine
 * testable; callers build it from the page with `describeScreen(document)`.
 *
 * `hasEmailField` is reported so a caller can tell an email-only sign-in step (automation fills it)
 * from a password step (the owner types it). It is not a pause point by itself.
 *
 * @param {{path?: string, text?: string, hasEmailField?: boolean, hasPasswordField?: boolean,
 *          hasCaptcha?: boolean, hasTermsCheckbox?: boolean,
 *          stage?: string, submitting?: boolean}} screen
 */
export function classifyScreen(screen = {}, options = {}) {
  const text = String(screen.text || '');
  const path = String(screen.path || '');
  // `ignore` is for a point the caller owns with its own credential — on Proton's create flow the
  // password is one the tool generated and stores privately, so it is automation, not the owner's.
  const ignored = new Set(options.ignore || []);
  // Order matters: a CAPTCHA outranks a password field because signup pages routinely show both
  // and the human check unblocks the rest. A card field is deliberately absent here: it is a
  // payment-gate concern for the caller, never a pause inviting the owner to pay.
  if (!ignored.has(PAUSE_POINTS.CAPTCHA) && (screen.hasCaptcha || CAPTCHA.test(text))) return pauseAt(PAUSE_POINTS.CAPTCHA, path);
  if (!ignored.has(PAUSE_POINTS.PASSWORD) && screen.hasPasswordField) return pauseAt(PAUSE_POINTS.PASSWORD, path);
  if (!ignored.has(PAUSE_POINTS.TERMS) && (screen.hasTermsCheckbox || TERMS.test(text))) return pauseAt(PAUSE_POINTS.TERMS, path);
  return { paused: false, point: null, reason: '' };
}

function pauseAt(point, path) {
  return { paused: true, point, reason: PAUSE_REASONS[point], path: String(path || '') };
}

/**
 * Should the flow resume from a paused state?
 *
 * Only when no human-required control remains on screen. A page that navigated but still shows a
 * password field, a CAPTCHA or the card form is a *new* pause point, not a resume — treating it as a
 * resume is how automation ends up clicking inside a step that belongs to the owner. The tick loop
 * re-reads the screen every second, so "the control is gone" is the one trigger that needs no clock.
 *
 * @param {{point: string}|null} paused  what we paused on
 * @param {ReturnType<typeof classifyScreen>} now  what the next observation says
 */
export function shouldResume(paused, now) {
  if (!paused || !paused.point) return true;
  return !now || now.paused === false;
}

/**
 * One tick of the machine: the single decision point both content scripts use.
 * Returns `{ action: 'continue' | 'pause' | 'resume', point, reason, screen }`.
 *
 * `pause` means "do not advance the flow": no clicks, no submission, no acceptance. Filling fields the
 * owner already gave us (his email, name, phone) is still automation and stays with the caller.
 */
export function nextAction(state, screen, options = {}) {
  const now = classifyScreen(screen, options);
  const paused = state && state.paused && state.paused.point ? state.paused : null;
  if (!now.paused) {
    // The machine and the single resume predicate must agree; a caller that re-implements "did the
    // control go away" is how the two providers drifted apart before.
    const resume = Boolean(paused) && shouldResume(paused, now);
    return { action: resume ? 'resume' : 'continue', point: paused ? paused.point : null, reason: '', screen: now };
  }
  // Still blocked. The same point keeps waiting; a different point is a new human step and must be
  // reported as a pause at *that* point, never as a resume.
  return { action: 'pause', point: now.point, reason: now.reason, screen: now };
}

/** Visible in the layout: a zero-size or hidden node is not something a human is being asked to use. */
function visible(element) {
  if (!element || element.hidden) return false;
  const rect = element.getBoundingClientRect && element.getBoundingClientRect();
  if (rect && (rect.width === 0 || rect.height === 0)) return false;
  const style = (element.ownerDocument && element.ownerDocument.defaultView && element.ownerDocument.defaultView.getComputedStyle)
    ? element.ownerDocument.defaultView.getComputedStyle(element)
    : null;
  return !style || (style.visibility !== 'hidden' && style.display !== 'none');
}

/** Build the screen description from a live document, so callers stay dumb. */
export function describeScreen(document, extra = {}) {
  const text = document && document.body ? String(document.body.innerText || '').slice(0, 4000) : '';
  const pick = selector => {
    if (!document || !document.querySelectorAll) return null;
    return [...document.querySelectorAll(selector)].find(visible) || null;
  };
  return {
    path: (document && document.location && document.location.pathname) || '',
    text,
    hasEmailField: Boolean(pick('input[type="email"], input[name*="email" i], input#email')),
    hasPasswordField: Boolean(pick('input[type="password"]')),
    hasCaptcha: Boolean(pick(
      'iframe[src*="hcaptcha"], iframe[src*="recaptcha"], iframe[title*="captcha" i], [data-sitekey]:not([data-size="invisible"])')),
    hasTermsCheckbox: Boolean(pick('input[type="checkbox"][name*="terms" i], input[type="checkbox"][id*="terms" i]')),
    ...extra,
  };
}

// ---- required-vs-optional payment detection --------------------------------------------------
// A card-entry surface on a free signup is never an owner step. It is either optional paid-plan
// advertising — a benign dismissal exists, automation closes it once and carries on — or a
// required-payment gate, which ends the attempt: the product never enters a card and never pays.

// Exact explicit free-path labels. Exactness is the whole defence: generic copy like "Skip",
// "Close" or "Not now" is ambiguous — it can advance a checkout, collapse the offer into a
// required-payment page, or dismiss unrelated UI — so only a control that names the free plan
// in the first person of the flow is ever clicked. Trials, wallets and checkout copy never match.
export const PAYMENT_FREE_PATH_LABELS = Object.freeze(new Set([
  'continue with free', 'continue with the free plan', 'stay on free', 'keep free', 'keep the free plan',
]));

/** The first exact explicit free-path label among candidates, normalized, or null. */
export function paymentDismissLabel(labels = []) {
  for (const label of labels) {
    const normalized = String(label ?? '').trim().toLowerCase();
    if (PAYMENT_FREE_PATH_LABELS.has(normalized)) return normalized;
  }
  return null;
}

// How long automation waits for a dismissal click to close the offer before calling it stuck.
export const PAYMENT_DISMISS_GRACE_MS = 4000;

/**
 * Verdict for a card-entry surface: `none` (no card surface), `dismiss` (optional advertising —
 * close the matched control once), `wait` (a dismissal click is still being given its grace), or
 * `gate` (payment is effectively required — the attempt must end). One dismissal per attempt:
 * after the grace a still-visible offer is stuck, and stuck is indistinguishable from required.
 */
export function paymentGate({ cardVisible = false, dismissLabels = [], dismissalAt = 0, now = Date.now() } = {}) {
  if (!cardVisible) return { action: 'none' };
  if (!dismissalAt) {
    const label = paymentDismissLabel(dismissLabels);
    return label ? { action: 'dismiss', label } : { action: 'gate' };
  }
  if (now - dismissalAt < PAYMENT_DISMISS_GRACE_MS) return { action: 'wait' };
  return { action: 'gate' };
}
